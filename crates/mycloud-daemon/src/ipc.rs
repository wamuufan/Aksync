use base64::Engine;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::process::Command;
use tokio::sync::{watch, RwLock};
use tracing::{info, warn};
use zeroize::Zeroize;

use crate::config::DaemonConfig;
use crate::folder_settings::{
    check_delete_threshold, check_trash_limits, FolderSettings, FolderSettingsEntry, OwnSettings,
};
use mycloud_crypto::{CryptoEngine, KeyDerivation};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

#[derive(Error, Debug)]
pub enum IpcError {
    #[error("IO error on UDS socket: {0}")]
    Io(#[from] std::io::Error),

    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

/// Represents the high-level synchronization state of the client
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SyncState {
    SetupRequired,
    Locked,
    Connecting,
    Idle,
    Syncing,
    Paused,
    Error(String),
    Offline,
}

/// Information about initial setup progress
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SetupStatusPayload {
    pub is_complete: bool,
    pub rclone_configured: bool,
    pub vault_initialized: bool,
    pub remote_name: String,
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub provider_display_name: String,
    #[serde(default)]
    pub root_prefix: Option<String>,
}

/// Multi-provider cloud storage configuration request (secrets are zeroized after provisioning).
#[derive(Clone, Serialize, Deserialize, Default)]
pub struct CloudProviderConfigRequest {
    pub provider: String,
    #[serde(default)]
    pub remote_name: Option<String>,
    #[serde(default)]
    pub root_prefix: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub s3_provider: Option<String>,
    #[serde(default)]
    pub s3_endpoint: Option<String>,
    #[serde(default)]
    pub s3_region: Option<String>,
    #[serde(default)]
    pub s3_access_key_id: Option<String>,
    #[serde(default)]
    pub s3_secret_access_key: Option<String>,
    #[serde(default)]
    pub webdav_url: Option<String>,
    #[serde(default)]
    pub webdav_vendor: Option<String>,
    #[serde(default)]
    pub webdav_user: Option<String>,
    #[serde(default)]
    pub webdav_password: Option<String>,
}

impl CloudProviderConfigRequest {
    /// Zeroizes all secret fields in memory.
    pub fn scrub_secrets(&mut self) {
        if let Some(ref mut s) = self.client_secret {
            s.zeroize();
        }
        if let Some(ref mut s) = self.s3_secret_access_key {
            s.zeroize();
        }
        if let Some(ref mut s) = self.webdav_password {
            s.zeroize();
        }
        self.client_secret = None;
        self.s3_secret_access_key = None;
        self.webdav_password = None;
    }
}

impl Drop for CloudProviderConfigRequest {
    fn drop(&mut self) {
        self.scrub_secrets();
    }
}

impl std::fmt::Debug for CloudProviderConfigRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CloudProviderConfigRequest")
            .field("provider", &self.provider)
            .field("remote_name", &self.remote_name)
            .field("root_prefix", &self.root_prefix)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("s3_provider", &self.s3_provider)
            .field("s3_endpoint", &self.s3_endpoint)
            .field("s3_region", &self.s3_region)
            .field("s3_access_key_id", &self.s3_access_key_id)
            .field(
                "s3_secret_access_key",
                &self.s3_secret_access_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("webdav_url", &self.webdav_url)
            .field("webdav_vendor", &self.webdav_vendor)
            .field("webdav_user", &self.webdav_user)
            .field(
                "webdav_password",
                &self.webdav_password.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Active cloud provider status and discovered rclone remotes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct CloudProviderStatusPayload {
    pub configured: bool,
    pub provider: String,
    pub provider_display_name: String,
    pub remote_name: String,
    #[serde(default)]
    pub root_prefix: Option<String>,
    #[serde(default)]
    pub available_rclone_remotes: Vec<String>,
}

/// Transfer speeds and storage statistics for IPC clients
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct TransferStatsPayload {
    pub upload_speed: u64,
    pub download_speed: u64,
    pub storage_used: u64,
    pub storage_total: u64,
}

/// Custom Google Drive API credentials for rclone
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct DriveApiCredentialsPayload {
    #[serde(alias = "clientId")]
    pub client_id: String,
    #[serde(alias = "clientSecret")]
    pub client_secret: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CloudVaultMetadata {
    pub vault_name: String,
    pub wrapped_dmk_recovery: String,
    pub vault_verification_tag: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InitVaultRequest {
    pub vault_name: String,
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerifyRecoveryKeyPayload {
    pub vault_name: String,
    pub recovery_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecoverCloudVaultPayload {
    pub vault_name: String,
    pub recovery_key: String,
    pub new_password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChangePassphrasePayload {
    pub current_password: String,
    pub new_password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecoverVaultPayload {
    pub recovery_key: String,
    pub new_password: String,
}

/// Storage safety and Trash lifecycle settings payload
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StorageSafetySettingsPayload {
    pub trash_retention_days: u32,
    pub trash_max_size_mb: u64,
    pub max_delete_threshold: u32,
}

/// Settings and use of the old versions in the vault Trash
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VersionSettingsPayload {
    pub is_enabled: bool,
    pub retention_days: u32,
    pub max_size_mb: u64,
    pub file_count: u64,
    pub total_bytes: u64,
    /// Whether the cloud can copy files by itself; `None` while nobody has asked it
    pub is_supported: Option<bool>,
}

/// Vault Trash usage statistics payload
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct TrashStatsPayload {
    pub file_count: u64,
    pub total_bytes: u64,
}

/// Automatic vault unlock status returned by `GetAutoUnlock` and `SetAutoUnlock`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct AutoUnlockStatusPayload {
    pub enabled: bool,
    pub available: bool,
}

/// Bandwidth limit and metered-connection settings payload
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct NetworkSettingsPayload {
    pub upload_limit_kbps: u64,
    pub download_limit_kbps: u64,
    pub pause_on_metered: bool,
    pub is_currently_metered: bool,
}

/// IPC commands received from CLI or UI clients
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", content = "data")]
pub enum IpcCommand {
    GetStatus,
    GetSyncDetails,
    CheckSetupStatus,
    GetTransferStats,
    /// The files that are being transferred now or wait for it
    GetTransfers,
    GetSyncFolders,
    SetSyncFolders(Vec<String>),
    GetCustomSyncFolders,
    AddCustomSyncFolder {
        alias: String,
        local_path: String,
    },
    ToggleCustomSyncFolder {
        alias: String,
        enabled: bool,
    },
    RemoveCustomSyncFolder {
        alias: String,
    },
    /// Chooses whether a folder is only uploaded, or synced in both directions
    SetUploadOnly {
        /// `home` or `custom`
        scope: String,
        /// Relative path of a home folder or alias of a custom one
        folder: String,
        upload_only: bool,
    },
    /// Whether newly added folders are only uploaded
    GetNewFoldersUploadOnly,
    SetNewFoldersUploadOnly(bool),
    /// Whether the cloud drive and vault are exposed as local WebDAV places in the file manager
    GetFileManagerPlaces,
    SetFileManagerPlaces(bool),
    /// New folders that the vault already has files of
    GetDirectionQuestions,
    AnswerDirectionQuestions(Vec<crate::direction::DirectionAnswer>),
    /// Settings that single folders have instead of the general ones
    GetFolderSettings,
    /// Replaces all settings of one folder
    SetFolderSettings(FolderSettingsEntry),
    GetSyncHiddenFiles,
    SetSyncHiddenFiles(bool),
    GetDriveApiCredentials,
    GetStorageSafetySettings,
    SetStorageSafetySettings(StorageSafetySettingsPayload),
    GetNetworkSettings,
    SetNetworkSettings {
        upload_limit_kbps: u64,
        download_limit_kbps: u64,
        pause_on_metered: bool,
    },
    GetTrashStats,
    /// Deletes the deleted files for good. Old versions stay.
    EmptyTrash,
    GetVersionSettings,
    SetVersionSettings {
        is_enabled: bool,
        retention_days: u32,
        max_size_mb: u64,
    },
    DeleteOldVersions,
    GetSyncActivity,
    ClearSyncActivity,
    GetCloudProviderStatus,
    ConfigureCloudProvider(Box<CloudProviderConfigRequest>),
    InitializeVaultWithConfig(InitVaultRequest),
    ListRemoteVaults,
    VerifyCloudVaultRecoveryKey(VerifyRecoveryKeyPayload),
    RecoverCloudVault(RecoverCloudVaultPayload),
    /// Whether the vault opens automatically at daemon startup using the desktop key store
    GetAutoUnlock,
    SetAutoUnlock(bool),
    UnlockVault(String),
    ChangePassphrase(ChangePassphrasePayload),
    RecoverVault(RecoverVaultPayload),
    LockVault,
    SetPaused(bool),
    TriggerSync,
    Shutdown,
}

impl IpcCommand {
    /// Returns true for commands that change nothing and are still answered during a shutdown.
    fn is_read_only(&self) -> bool {
        matches!(
            self,
            Self::GetStatus
                | Self::GetSyncDetails
                | Self::CheckSetupStatus
                | Self::GetTransferStats
                | Self::GetTransfers
                | Self::GetSyncFolders
                | Self::GetCustomSyncFolders
                | Self::GetNewFoldersUploadOnly
                | Self::GetFileManagerPlaces
                | Self::GetDirectionQuestions
                | Self::GetFolderSettings
                | Self::GetSyncHiddenFiles
                | Self::GetDriveApiCredentials
                | Self::GetStorageSafetySettings
                | Self::GetNetworkSettings
                | Self::GetTrashStats
                | Self::GetVersionSettings
                | Self::GetSyncActivity
                | Self::GetCloudProviderStatus
                | Self::GetAutoUnlock
                | Self::Shutdown
        )
    }
}

/// IPC responses sent back to clients
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", content = "data")]
pub enum IpcResponse {
    Status {
        state: SyncState,
        rclone_pid: Option<u32>,
        fuse_pid: Option<u32>,
        raw_mount_path: String,
        target_mount_path: String,
        #[serde(default)]
        sync: crate::home_sync::SyncSummary,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        auto_unlock_waiting: bool,
    },
    SyncDetails(crate::home_sync::SyncDetails),
    SetupStatus(SetupStatusPayload),
    TransferStats(TransferStatsPayload),
    Transfers(crate::transfers::Transfers),
    SyncFolders(Vec<crate::home_sync::SyncFolderInfo>),
    CustomSyncFolders(Vec<crate::config::CustomSyncFolder>),
    NewFoldersUploadOnly(bool),
    FileManagerPlaces(bool),
    DirectionQuestions(Vec<crate::direction::DirectionQuestion>),
    FolderSettings(FolderSettingsPayload),
    SyncHiddenFiles(bool),
    DriveApiCredentials(DriveApiCredentialsPayload),
    StorageSafetySettings(StorageSafetySettingsPayload),
    NetworkSettings(NetworkSettingsPayload),
    TrashStats(TrashStatsPayload),
    VersionSettings(VersionSettingsPayload),
    SyncActivity(Vec<crate::home_sync::SyncActivityEntry>),
    CloudProviderStatus(CloudProviderStatusPayload),
    AutoUnlock(AutoUnlockStatusPayload),
    RemoteVaults(Vec<String>),
    Ok(String),
    Err(String),
}

pub const MAX_IPC_LINE_BYTES: usize = 64 * 1024;

/// The socket file that this daemon has created
#[derive(Debug)]
pub struct BoundSocket {
    path: PathBuf,
    /// Device and inode, which tell it apart from the socket of a newer daemon at the same path
    id: (u64, u64),
}

impl BoundSocket {
    fn new(path: PathBuf) -> std::io::Result<Self> {
        Ok(Self {
            id: Self::id_of(&path)?,
            path,
        })
    }

    fn id_of(path: &std::path::Path) -> std::io::Result<(u64, u64)> {
        use std::os::unix::fs::MetadataExt;
        std::fs::symlink_metadata(path).map(|meta| (meta.dev(), meta.ino()))
    }

    fn remove(self) {
        if Self::id_of(&self.path).is_ok_and(|id| id == self.id) {
            if let Err(e) = std::fs::remove_file(&self.path) {
                warn!("Could not remove the socket {:?}: {}", self.path, e);
            }
        }
    }
}

/// Shared state accessible by the IPC server
#[derive(Debug)]
pub struct DaemonSharedState {
    pub sync_state: watch::Sender<SyncState>,
    /// Pending files and problems of the synced folders
    pub sync_status: crate::home_sync::SyncStatusBoard,
    pub rclone_pid: Arc<RwLock<Option<u32>>>,
    pub fuse_pid: Arc<RwLock<Option<u32>>>,
    pub raw_mount_path: Arc<RwLock<PathBuf>>,
    pub target_mount_path: PathBuf,
    pub config_path: PathBuf,
    pub daemon_config: Arc<RwLock<DaemonConfig>>,
    pub shutdown_sender: tokio::sync::mpsc::Sender<()>,
    pub rclone_stats: Arc<RwLock<TransferStatsPayload>>,
    pub rclone_bin: String,
    pub master_key: Arc<RwLock<Option<zeroize::Zeroizing<[u8; 32]>>>>,
    pub vault_init_lock: tokio::sync::Mutex<()>,
    /// Held while the services of the vault are started or stopped, and while the storage is changed
    pub services_lock: tokio::sync::Mutex<()>,
    /// Whether any of these services runs, also one without a PID in the status
    pub has_services: AtomicBool,
    /// The socket file of this daemon, until it was removed
    pub socket: std::sync::Mutex<Option<BoundSocket>>,
    /// Set once by `begin_shutdown`, never cleared. Unlike `SyncState::Offline` nothing can overwrite it.
    pub shutting_down: AtomicBool,
    /// Notified when `file_manager_places` changes so the supervisor applies it immediately
    pub places_changed: Arc<tokio::sync::Notify>,
    pub device_key_store: Arc<dyn crate::device_key_store::DeviceKeyStore>,
    pub store_timeouts: crate::device_key_store::StoreTimeouts,
    pub auto_unlock: crate::device_key_store::AutoUnlockState,
    /// Serializes enabling and disabling automatic unlock across IPC connections
    pub auto_unlock_lock: tokio::sync::Mutex<()>,
    pub optimizations: crate::config::OptimizationConfig,
    pub rc_addr: String,
    pub rc_user: String,
    pub rc_pass: String,
}

#[cfg(unix)]
pub fn mlock_key_slice(key: &[u8; 32]) {
    // SAFETY: `key` is a valid, aligned reference to 32 bytes of initialized memory for this call.
    unsafe {
        let _ = libc::mlock(key.as_ptr() as *const libc::c_void, key.len());
    }
}

#[cfg(not(unix))]
pub fn mlock_key_slice(_key: &[u8; 32]) {}

#[cfg(unix)]
pub fn munlock_key_slice(key: &[u8; 32]) {
    // SAFETY: `key` is a valid, aligned reference to 32 bytes of initialized memory for this call.
    unsafe {
        let _ = libc::munlock(key.as_ptr() as *const libc::c_void, key.len());
    }
}

#[cfg(not(unix))]
pub fn munlock_key_slice(_key: &[u8; 32]) {}

impl DaemonSharedState {
    /// Removes the socket file of this daemon. The launcher takes it as a sign that a daemon is running. Open
    /// connections go on.
    fn remove_socket(&self) {
        let socket = self
            .socket
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(socket) = socket {
            socket.remove();
        }
    }

    /// Makes the daemon refuse further work and wipes the vault key. The socket file goes first.
    pub async fn begin_shutdown(&self) {
        self.remove_socket();
        self.shutting_down.store(true, Ordering::SeqCst);
        self.auto_unlock.cancel();
        self.sync_status.clear();
        self.sync_state.send_replace(SyncState::Offline);
        crate::home_sync::cancel_active_home_sync();
        self.set_master_key(None).await;
    }

    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
    }

    /// Publishes a new state, unless the daemon is shutting down.
    pub fn set_sync_state(&self, next: SyncState) {
        match next {
            // The vault is closed, or it was opened again and may be another one
            SyncState::Locked | SyncState::SetupRequired | SyncState::Connecting => {
                self.sync_status.clear();
            }
            SyncState::Idle
            | SyncState::Syncing
            | SyncState::Paused
            | SyncState::Error(_)
            | SyncState::Offline => {}
        }
        self.sync_state.send_if_modified(|current| {
            // Checked under the lock of the channel: `Offline` is published after the flag is set
            if self.is_shutting_down() {
                return false;
            }
            *current = next;
            true
        });
    }

    /// Replaces the vault key in memory, keeping the current one out of swap and wiping the old one.
    /// A daemon that is shutting down takes no new key, e.g. from an unlock that was still running.
    pub async fn set_master_key(&self, key: Option<zeroize::Zeroizing<[u8; 32]>>) {
        let mut guard = self.master_key.write().await;
        let key = key.filter(|_| !self.is_shutting_down());
        if let Some(ref old) = *guard {
            munlock_key_slice(old);
        }
        *guard = key;
        if let Some(ref new) = *guard {
            mlock_key_slice(new);
        }
    }

    /// Changes the configuration and saves it. If `change` or saving fails, nothing changes in memory
    /// either. The lock is held throughout, so that concurrent commands cannot overwrite each other.
    pub(crate) async fn update_config<T>(
        &self,
        change: impl FnOnce(&mut DaemonConfig) -> Result<T, String>,
    ) -> Result<T, String> {
        let mut cfg = self.daemon_config.write().await;
        let mut next = cfg.clone();
        let value = change(&mut next)?;
        let (to_save, path) = (next.clone(), self.config_path.clone());
        tokio::task::spawn_blocking(move || to_save.save_to(&path))
            .await
            .map_err(|e| format!("Config save task failed: {e}"))?
            .map_err(|e| format!("Failed to save config: {e}"))?;
        *cfg = next;
        Ok(value)
    }
}

/// Best-effort deletion of a vault's device key from the desktop key store.
async fn best_effort_delete_device_key(state: &Arc<DaemonSharedState>, vault_id: &str) {
    if vault_id.trim().is_empty() {
        return;
    }
    if let Err(err) = crate::device_key_store::delete_with_timeout(
        &*state.device_key_store,
        vault_id,
        state.store_timeouts.delete,
    )
    .await
    {
        warn!("Could not delete the device key from the key store: {err}");
    }
}

async fn enable_auto_unlock(state: &Arc<DaemonSharedState>) -> IpcResponse {
    let dmk = {
        let state_now = state.sync_state.borrow().clone();
        if matches!(
            state_now,
            SyncState::Locked | SyncState::SetupRequired | SyncState::Offline
        ) {
            return IpcResponse::Err("auto_unlock_vault_locked".to_string());
        }
        match state.master_key.read().await.clone() {
            Some(key) => key,
            None => return IpcResponse::Err("auto_unlock_vault_locked".to_string()),
        }
    };

    let storage_of = |cfg: &DaemonConfig| {
        (
            cfg.storage_id.clone(),
            cfg.rclone_remote.clone(),
            cfg.rclone_root_prefix.clone(),
        )
    };
    let (storage, vault_id, already_enabled) = {
        let cfg = state.daemon_config.read().await;
        (
            storage_of(&cfg),
            cfg.vault_verification_tag
                .clone()
                .filter(|s| !s.trim().is_empty()),
            cfg.wrapped_dmk_device.is_some(),
        )
    };
    let Some(vault_id) = vault_id else {
        return IpcResponse::Err("auto_unlock_no_vault_id".to_string());
    };
    if already_enabled {
        let available = crate::device_key_store::check_available(
            &*state.device_key_store,
            state.store_timeouts.availability,
        )
        .await;
        return IpcResponse::AutoUnlock(AutoUnlockStatusPayload {
            enabled: true,
            available,
        });
    }

    let device_key = crate::device_key_store::DeviceKey::generate();
    let wrapped = match KeyDerivation::wrap_key(device_key.as_bytes(), &dmk) {
        Ok(wrapped) => wrapped,
        Err(_) => return IpcResponse::Err("auto_unlock_wrap_failed".to_string()),
    };
    drop(dmk);

    if let Err(err) = crate::device_key_store::save_with_timeout(
        &*state.device_key_store,
        &vault_id,
        &device_key,
        state.store_timeouts.save,
    )
    .await
    {
        warn!("Could not save the device key in the key store: {err}");
        best_effort_delete_device_key(state, &vault_id).await;
        return IpcResponse::Err(err.code().to_string());
    }

    let read_back = match crate::device_key_store::load_with_timeout(
        &*state.device_key_store,
        &vault_id,
        state.store_timeouts.load,
    )
    .await
    {
        Ok(Some(key)) => key,
        Ok(None) => {
            best_effort_delete_device_key(state, &vault_id).await;
            return IpcResponse::Err("auto_unlock_verify_failed".to_string());
        }
        Err(err) => {
            warn!("Could not read back the device key from the key store: {err}");
            best_effort_delete_device_key(state, &vault_id).await;
            return IpcResponse::Err(err.code().to_string());
        }
    };
    let verified = read_back.ct_eq(&device_key);
    drop(read_back);
    drop(device_key);
    if !verified {
        best_effort_delete_device_key(state, &vault_id).await;
        return IpcResponse::Err("auto_unlock_verify_failed".to_string());
    }

    let still_open = !state.is_shutting_down()
        && state.master_key.read().await.is_some()
        && !matches!(
            *state.sync_state.borrow(),
            SyncState::Locked | SyncState::SetupRequired | SyncState::Offline
        );
    if !still_open {
        best_effort_delete_device_key(state, &vault_id).await;
        return IpcResponse::Err("auto_unlock_vault_locked".to_string());
    }

    let saved = state
        .update_config(|cfg| {
            let locked = matches!(
                *state.sync_state.borrow(),
                SyncState::Locked | SyncState::SetupRequired | SyncState::Offline
            );
            if locked || state.is_shutting_down() {
                return Err("auto_unlock_vault_locked".to_string());
            }
            if cfg.vault_verification_tag.as_deref() != Some(vault_id.as_str())
                || storage_of(cfg) != storage
            {
                return Err("auto_unlock_vault_changed".to_string());
            }
            cfg.wrapped_dmk_device = Some(wrapped);
            Ok(())
        })
        .await;
    if let Err(err) = saved {
        warn!("Failed to save automatic unlock configuration: {err}");
        best_effort_delete_device_key(state, &vault_id).await;
        let code = if err == "auto_unlock_vault_changed" || err == "auto_unlock_vault_locked" {
            err
        } else {
            "auto_unlock_config_save_failed".to_string()
        };
        return IpcResponse::Err(code);
    }

    IpcResponse::AutoUnlock(AutoUnlockStatusPayload {
        enabled: true,
        available: true,
    })
}

async fn disable_auto_unlock(state: &Arc<DaemonSharedState>) -> IpcResponse {
    state.auto_unlock.cancel();
    let vault_id = match state
        .update_config(|cfg| {
            cfg.wrapped_dmk_device = None;
            Ok(cfg.vault_verification_tag.clone())
        })
        .await
    {
        Ok(tag) => tag,
        Err(err) => {
            warn!("Failed to disable automatic unlock in config: {err}");
            return IpcResponse::Err("auto_unlock_config_save_failed".to_string());
        }
    };

    if let Some(tag) = vault_id.filter(|s| !s.trim().is_empty()) {
        if let Err(err) = crate::device_key_store::delete_with_timeout(
            &*state.device_key_store,
            &tag,
            state.store_timeouts.delete,
        )
        .await
        {
            warn!("Automatic unlock disabled, but removing the key store entry failed: {err}");
            return IpcResponse::Err("auto_unlock_off_delete_failed".to_string());
        }
    }

    let available = crate::device_key_store::check_available(
        &*state.device_key_store,
        state.store_timeouts.availability,
    )
    .await;
    IpcResponse::AutoUnlock(AutoUnlockStatusPayload {
        enabled: false,
        available,
    })
}

/// Starts the single background automatic unlock attempt when enabled in `config.toml`.
/// Sets the pending flag before returning so `GetStatus` reflects it immediately.
pub async fn spawn_startup_auto_unlock(state: Arc<DaemonSharedState>) {
    if *state.sync_state.borrow() != SyncState::Locked || state.is_shutting_down() {
        return;
    }
    let (vault_id, wrapped) = {
        let cfg = state.daemon_config.read().await;
        if !cfg.vault_initialized {
            return;
        }
        match (
            cfg.vault_verification_tag
                .clone()
                .filter(|s| !s.trim().is_empty()),
            cfg.wrapped_dmk_device
                .clone()
                .filter(|s| !s.trim().is_empty()),
        ) {
            (Some(id), Some(wrapped)) => (id, wrapped),
            _ => return,
        }
    };
    let Some((gen, mut gen_rx)) = state.auto_unlock.begin_once() else {
        return;
    };
    tokio::spawn(async move {
        run_startup_auto_unlock(state, gen, &mut gen_rx, vault_id, wrapped).await;
    });
}

async fn run_startup_auto_unlock(
    state: Arc<DaemonSharedState>,
    gen: u64,
    gen_rx: &mut tokio::sync::watch::Receiver<u64>,
    vault_id: String,
    wrapped: String,
) {
    let loaded = tokio::select! {
        biased;
        _ = gen_rx.wait_for(|g| *g != gen) => return,
        res = crate::device_key_store::load_when_started(
            &*state.device_key_store,
            &vault_id,
            state.store_timeouts.load,
        ) => res,
    };

    let device_key = match loaded {
        Ok(Some(key)) => key,
        Ok(None) => {
            info!("Automatic unlock skipped: no device key found in the desktop key store");
            state.auto_unlock.finish_if_current(gen);
            return;
        }
        Err(err) => {
            warn!("Automatic unlock failed: {err}");
            state.auto_unlock.finish_if_current(gen);
            return;
        }
    };

    let dmk = match KeyDerivation::unwrap_key(device_key.as_bytes(), &wrapped) {
        Ok(key) => key,
        Err(_) => {
            drop(device_key);
            warn!("Automatic unlock failed: wrapped key could not be unwrapped");
            state.auto_unlock.finish_if_current(gen);
            return;
        }
    };
    drop(device_key);

    let verified = {
        let engine = CryptoEngine::from_key(*dmk);
        engine.verify_vault_token(&vault_id)
    };
    if !verified {
        warn!("Automatic unlock failed: vault verification failed");
        state.auto_unlock.finish_if_current(gen);
        return;
    }

    let still_matches = {
        let cfg = state.daemon_config.read().await;
        cfg.vault_initialized
            && cfg.vault_verification_tag.as_deref() == Some(vault_id.as_str())
            && cfg.wrapped_dmk_device.as_deref() == Some(wrapped.as_str())
    };
    if !still_matches {
        state.auto_unlock.finish_if_current(gen);
        return;
    }

    let unlocked = {
        let mut guard = state.master_key.write().await;
        let mut accepted = false;
        state.sync_state.send_if_modified(|current| {
            if state.is_shutting_down()
                || *current != SyncState::Locked
                || !state.auto_unlock.complete_if_current(gen)
            {
                return false;
            }
            state.sync_status.clear();
            *current = SyncState::Connecting;
            accepted = true;
            true
        });
        if accepted {
            if let Some(ref old) = *guard {
                munlock_key_slice(old);
            }
            *guard = Some(dmk);
            if let Some(ref new) = *guard {
                mlock_key_slice(new);
            }
        }
        accepted
    };
    if unlocked {
        info!("Vault unlocked automatically using the desktop key store");
    } else {
        state.auto_unlock.finish_if_current(gen);
    }
}

/// Marks a folder that becomes selected, before the configuration is saved: files that were deleted here while
/// it was not selected must not be deleted in the vault.
fn mark_selected(manifest_path: &std::path::Path) -> Result<(), String> {
    crate::home_sync::mark_selected_again(manifest_path)
        .map_err(|e| format!("Could not prepare the folder for syncing: {e}"))
}

/// Remembers that a new folder is only uploaded by default, before the configuration is saved.
fn mark_new_direction(
    vault: &std::path::Path,
    folder: &crate::home_sync::FolderKey,
) -> Result<(), String> {
    crate::direction::mark_new(vault, folder)
        .map_err(|e| format!("Could not prepare the folder for syncing: {e}"))
}

/// The settings of old versions and how many there are
async fn version_settings(state: &Arc<DaemonSharedState>) -> Result<IpcResponse, String> {
    let is_unlocked = is_vault_unlocked(state).await;
    let stats = if is_unlocked {
        let vault = state.target_mount_path.clone();
        tokio::task::spawn_blocking(move || crate::home_sync::compute_trash_stats(&vault))
            .await
            .map_err(|e| format!("Trash stats task failed: {e}"))??
    } else {
        crate::home_sync::TrashStats::default()
    };
    let mount = crate::process::RAW_MOUNT.current();
    let dates = mount.and_then(|mount| mount.known_dates());
    let cfg = state.daemon_config.read().await;
    Ok(IpcResponse::VersionSettings(VersionSettingsPayload {
        is_enabled: cfg.keep_versions,
        retention_days: cfg.version_retention_days,
        max_size_mb: cfg.version_max_size_mb,
        file_count: stats.version_count,
        total_bytes: stats.version_bytes,
        is_supported: dates.map(|dates| dates.copies),
    }))
}

async fn set_version_settings(
    state: &Arc<DaemonSharedState>,
    is_enabled: bool,
    retention_days: u32,
    max_size_mb: u64,
) -> Result<IpcResponse, String> {
    check_trash_limits(retention_days, max_size_mb)?;
    state
        .update_config(|cfg| {
            cfg.keep_versions = is_enabled;
            cfg.version_retention_days = retention_days;
            cfg.version_max_size_mb = max_size_mb;
            Ok(())
        })
        .await?;
    // The next cycle applies the limits
    crate::home_sync::reset_trash_prune_throttle();
    version_settings(state).await
}

async fn delete_old_versions(state: &Arc<DaemonSharedState>) -> Result<IpcResponse, String> {
    if !is_vault_unlocked(state).await {
        return Err("Cannot empty trash while vault is locked or unmounted".to_string());
    }
    let vault = state.target_mount_path.clone();
    let require_fuse = state.rclone_bin != "true";
    let removed = tokio::task::spawn_blocking(move || {
        let part = crate::home_sync::TrashPart::OldVersions;
        crate::home_sync::empty_vault_trash(&vault, part, require_fuse)
    })
    .await
    .map_err(|e| format!("Empty trash task failed: {e}"))??;
    info!("Deleted {} old versions", removed.file_count);
    if removed.failed_count > 0 {
        return Err(format!(
            "{} file(s) could not be removed from the trash",
            removed.failed_count
        ));
    }
    version_settings(state).await
}

/// The general settings and those that single folders have of their own
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FolderSettingsPayload {
    pub general: FolderSettings,
    pub folders: Vec<FolderSettingsEntry>,
}

async fn folder_settings(state: &Arc<DaemonSharedState>) -> IpcResponse {
    let cfg = state.daemon_config.read().await;
    IpcResponse::FolderSettings(FolderSettingsPayload {
        general: FolderSettings::general(&cfg),
        folders: cfg.folder_settings.clone(),
    })
}

async fn set_folder_settings(
    state: &Arc<DaemonSharedState>,
    entry: FolderSettingsEntry,
) -> Result<IpcResponse, String> {
    let FolderSettingsEntry {
        scope,
        folder,
        settings,
    } = entry;
    settings.check()?;
    let key = crate::direction::parse_folder(&scope, &folder)?;
    let has_switched_off = state
        .update_config(|cfg| {
            if scope == "custom" && !cfg.custom_sync_folders.iter().any(|c| c.alias == folder) {
                return Err(format!("Custom sync folder '{folder}' not found"));
            }
            let before = cfg.clone();
            cfg.set_folder_settings(&key, settings);
            note_name_filters(&state.target_mount_path, &before, cfg)
        })
        .await?;
    if has_switched_off {
        cancel_cycle_with_old_folders();
    }
    apply_new_limits(state).await;
    info!("Changed the settings of the folder '{scope}/{folder}'");
    if is_vault_unlocked(state).await {
        spawn_sync_from_state(state).await;
    }
    Ok(folder_settings(state).await)
}

/// Called before a configuration is saved that may sync hidden files or excluded names in other folders than before. Where they are
/// synced from now on, known ones may have been deleted while nobody looked at them, which is no deletion in the
/// vault. Returns true if they are no longer synced in some folder: a running cycle has to stop then, because the user
/// may delete them now.
fn note_name_filters(
    vault: &std::path::Path,
    before: &DaemonConfig,
    after: &DaemonConfig,
) -> Result<bool, String> {
    let home = after.selected_sync_folders.iter().map(|folder| {
        let path = crate::home_sync::get_manifest_path(vault, folder);
        (crate::home_sync::FolderKey::home(folder), path)
    });
    let custom = after.custom_sync_folders.iter().map(|custom| {
        let path = crate::home_sync::get_custom_manifest_path(vault, &custom.alias);
        (crate::home_sync::FolderKey::custom(&custom.alias), path)
    });
    use crate::home_sync::NameFilter;
    let mut has_switched_off = false;
    for (folder, manifest_path) in home.chain(custom) {
        let (before, after) = (before.name_filter(&folder), after.name_filter(&folder));
        // True if one leaves out something that the other one syncs
        let leaves_out_more = |one: NameFilter<'_>, other: NameFilter<'_>| {
            (!one.sync_hidden && other.sync_hidden)
                || one
                    .excluded
                    .iter()
                    .any(|name| !other.excluded.contains(name))
        };
        if leaves_out_more(before, after) {
            mark_selected(&manifest_path)?;
        }
        has_switched_off |= leaves_out_more(after, before);
    }
    Ok(has_switched_off)
}

/// Lets the next cycle apply new limits to the Trash; it knows whether what the vault shows can be trusted. Also ends
/// the error state after blocked deletions, which may be allowed now.
async fn apply_new_limits(state: &Arc<DaemonSharedState>) {
    crate::home_sync::reset_trash_prune_throttle();
    let current = state.sync_state.borrow().clone();
    let is_blocked =
        matches!(&current, SyncState::Error(msg) if msg.starts_with("Mass deletion blocked"));
    if is_blocked && is_vault_unlocked(state).await {
        state.set_sync_state(SyncState::Idle);
    }
}

/// Forgets the question about the direction of a folder. If that fails, the user is asked once more.
fn forget_direction_question(vault: &std::path::Path, folder: &crate::home_sync::FolderKey) {
    if let Err(e) = crate::direction::forget(vault, folder) {
        warn!("Could not forget the question about {folder:?}: {e}");
    }
}

/// The selected folders that are only uploaded
fn selected_upload_only(cfg: &DaemonConfig) -> Vec<crate::home_sync::FolderKey> {
    let custom = cfg.custom_sync_folders.iter().filter(|c| c.enabled);
    let selected = crate::home_sync::folder_keys(&cfg.selected_sync_folders, custom);
    let custom = cfg.custom_sync_folders.iter().filter(|c| c.upload_only);
    let upload_only = crate::home_sync::folder_keys(&cfg.upload_only_folders, custom);
    selected.intersection(&upload_only).cloned().collect()
}

fn set_upload_only(
    cfg: &mut DaemonConfig,
    scope: &str,
    folder: &str,
    upload_only: bool,
) -> Result<(), String> {
    match scope {
        "home" if crate::home_sync::is_valid_sync_folder_rel_path(folder) => {
            cfg.upload_only_folders.retain(|known| known != folder);
            if upload_only {
                cfg.upload_only_folders.push(folder.to_string());
            }
            Ok(())
        }
        "custom" => {
            let mut folders = cfg.custom_sync_folders.iter_mut();
            let custom = folders
                .find(|custom| custom.alias == folder)
                .ok_or_else(|| format!("Custom sync folder '{folder}' not found"))?;
            custom.upload_only = upload_only;
            Ok(())
        }
        _ => Err(format!("Unknown sync folder '{scope}/{folder}'")),
    }
}

/// Stops a running cycle after a folder was deselected. The user may delete its files now, which must not look
/// like a deletion in the vault. The next cycle syncs the other folders.
fn cancel_cycle_with_old_folders() {
    crate::home_sync::note_deselection();
}

/// Runs a non-interactive rclone command and gives up after `timeout_secs`.
async fn run_rclone(
    rclone_bin: &str,
    args: &[&str],
    timeout_secs: u64,
) -> Result<std::process::Output, String> {
    let output = Command::new(rclone_bin)
        .args(args)
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true)
        .output();
    tokio::time::timeout(std::time::Duration::from_secs(timeout_secs), output)
        .await
        .map_err(|_| format!("Cloud storage did not answer within {timeout_secs} seconds"))?
        .map_err(|e| format!("Failed to execute rclone binary: {e}"))
}

/// rclone's exit code for "directory not found"
const RCLONE_EXIT_DIR_NOT_FOUND: i32 = 3;

impl DaemonSharedState {
    /// Returns true if the decrypted vault is mounted and may be used.
    pub(crate) async fn is_vault_open(self: &Arc<Self>) -> bool {
        is_vault_unlocked(self).await && !self.is_shutting_down()
    }
}

async fn is_vault_unlocked(state: &Arc<DaemonSharedState>) -> bool {
    let current = state.sync_state.borrow().clone();
    state.fuse_pid.read().await.is_some()
        && !matches!(current, SyncState::Locked | SyncState::SetupRequired)
}

/// The settings of one sync cycle
struct SyncJob {
    state: Arc<DaemonSharedState>,
    selected: Vec<String>,
    custom_folders: Vec<crate::config::CustomSyncFolder>,
    upload_only: std::collections::BTreeSet<crate::home_sync::FolderKey>,
    sync_hidden: bool,
    safety_policy: crate::home_sync::SyncSafetyPolicy,
    /// The number of deselections before these settings were read
    selection: u64,
}

impl SyncJob {
    /// Reads the current settings; `None` if no folder is selected.
    async fn new(state: &Arc<DaemonSharedState>) -> Option<Self> {
        // Before the settings: a folder that is deselected from now on stops this cycle
        let selection = crate::home_sync::deselections();
        let cfg = state.daemon_config.read().await;
        select_folders(state, &cfg);
        if cfg.selected_sync_folders.is_empty()
            && !cfg.custom_sync_folders.iter().any(|c| c.enabled)
        {
            return None;
        }
        Some(Self {
            state: Arc::clone(state),
            selected: cfg.selected_sync_folders.clone(),
            custom_folders: cfg.custom_sync_folders.clone(),
            upload_only: crate::home_sync::folder_keys(
                &cfg.upload_only_folders,
                cfg.custom_sync_folders.iter().filter(|c| c.upload_only),
            ),
            sync_hidden: cfg.sync_hidden_files,
            safety_policy: crate::home_sync::SyncSafetyPolicy {
                trash_retention_days: cfg.trash_retention_days,
                trash_max_size_mb: cfg.trash_max_size_mb,
                max_delete_threshold: cfg.max_delete_threshold,
                versions: crate::versions::VersionPolicy {
                    is_enabled: cfg.keep_versions,
                    retention_days: cfg.version_retention_days,
                    max_size_mb: cfg.version_max_size_mb,
                },
                own: OwnSettings::new(&cfg.folder_settings),
            },
            selection,
        })
    }

    async fn run(self) {
        let state = &self.state;
        let raw_mount_path = state.raw_mount_path.read().await.clone();
        // An error is logged and becomes part of the published state
        let _ = crate::home_sync::execute_home_sync_with_state(
            &state.sync_state,
            &state.sync_status,
            &state.rclone_bin,
            &state.target_mount_path,
            &raw_mount_path,
            &self.selected,
            &self.custom_folders,
            self.upload_only,
            self.sync_hidden,
            &state.rc_addr,
            &state.rc_user,
            &state.rc_pass,
            self.safety_policy,
            self.selection,
        )
        .await;
    }
}

/// Tells the status which folders are selected, so that it forgets the others. The caller holds the lock of the
/// configuration, so that the newest selection comes last.
fn select_folders(state: &DaemonSharedState, cfg: &DaemonConfig) {
    let custom = cfg.custom_sync_folders.iter().filter(|c| c.enabled);
    let selection = crate::home_sync::folder_keys(&cfg.selected_sync_folders, custom);
    state.sync_status.select(selection);
}

/// Runs a sync cycle with the current settings and returns when it has ended. That is at once if another one is
/// running or the vault is locked or paused.
pub async fn run_sync_from_state(state: &Arc<DaemonSharedState>) {
    if let Some(job) = SyncJob::new(state).await {
        job.run().await;
    }
}

/// Takes the uploads that are recorded as not confirmed into the status, for the time without a sync cycle.
pub async fn report_recorded_uploads(state: &Arc<DaemonSharedState>) {
    if let Some(job) = SyncJob::new(state).await {
        let custom = job.custom_folders.iter().filter(|c| c.enabled);
        let folders = crate::home_sync::folder_keys(&job.selected, custom);
        let vault = &state.target_mount_path;
        crate::home_sync::report_recorded_uploads(&state.sync_status, vault, folders).await;
    }
}

/// Like `run_sync_from_state`, but in the background
pub async fn spawn_sync_from_state(state: &Arc<DaemonSharedState>) {
    if let Some(job) = SyncJob::new(state).await {
        tokio::spawn(job.run());
    }
}

/// Generates a random 32-character alphanumeric secret
pub fn generate_random_token() -> String {
    use rand::Rng;
    rand::rngs::OsRng
        .sample_iter(&rand::distributions::Alphanumeric)
        .take(32)
        .map(char::from)
        .collect()
}

use crate::process::{VAULT_IDENTITY_FILE, VAULT_METADATA_FILE as VAULT_METADATA_FILENAME};
use crate::vault_identity::{StoredIdentity, VaultIdentity};

/// How long to wait for an answer that only shows whether a storage works
const STORAGE_ANSWER_SECS: u64 = 20;

/// Finds the directories below `cache_part` where rclone keeps files of `root` on a remote, whatever options it was
/// started with. `name` is what rclone calls the remote.
fn dirs_of_remote(
    cache_part: &std::path::Path,
    name: &str,
    root: &str,
) -> std::io::Result<Vec<PathBuf>> {
    let name = name.split_once('{').map_or(name, |(name, _)| name);
    let entries = match std::fs::read_dir(cache_part) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut dirs = Vec::new();
    for entry in entries {
        let entry = entry?.file_name();
        let is_of_remote = entry.to_str().is_some_and(|entry| {
            let rest = entry.strip_prefix(name);
            rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('{') && rest.ends_with('}'))
        });
        if is_of_remote {
            dirs.push(cache_part.join(entry).join(root.trim_start_matches('/')));
        }
    }
    Ok(dirs)
}

/// Access to the vault folders on an rclone remote
struct CloudStorage {
    rclone_bin: String,
    /// The rclone configuration that has the remote, if not the user's own one
    config: Option<PathBuf>,
    remote: String,
    root_prefix: Option<String>,
}

impl CloudStorage {
    fn spec(&self, subpath: &str) -> String {
        crate::process::format_remote_spec(&self.remote, self.root_prefix.as_deref(), Some(subpath))
    }

    fn vault_file_spec(&self, vault_name: &str, file: &str) -> String {
        let vault_path = crate::process::get_remote_vault_path(vault_name);
        self.spec(&format!("{vault_path}/{file}"))
    }

    fn metadata_spec(&self, vault_name: &str) -> String {
        self.vault_file_spec(vault_name, VAULT_METADATA_FILENAME)
    }

    async fn rclone(
        &self,
        args: &[&str],
        timeout_secs: u64,
    ) -> Result<std::process::Output, String> {
        let config = self.config.as_ref().map(|path| path.to_string_lossy());
        let mut args = args.to_vec();
        if let Some(config) = &config {
            args.extend(["--config", config]);
        }
        run_rclone(&self.rclone_bin, &args, timeout_secs).await
    }

    /// Returns true if the storage answers at the moment. A folder that is missing is an answer, too.
    async fn answers(&self, vault_name: &str) -> bool {
        let spec = self.spec(&crate::process::get_remote_vault_path(vault_name));
        let args = [
            "lsf",
            "--max-depth",
            "1",
            "--retries",
            "1",
            "--low-level-retries",
            "2",
            &spec,
        ];
        self.rclone(&args, STORAGE_ANSWER_SECS)
            .await
            .is_ok_and(|out| {
                matches!(out.status.code(), Some(0))
                    || out.status.code() == Some(RCLONE_EXIT_DIR_NOT_FOUND)
            })
    }

    /// Looks for the identity file of a vault. Returns `None` if it certainly does not exist.
    async fn stored_identity(&self, vault_name: &str) -> Result<Option<StoredIdentity>, String> {
        let spec = self.vault_file_spec(vault_name, VAULT_IDENTITY_FILE);
        let out = self.rclone(&["lsjson", "--stat", &spec], 60).await?;
        if out.status.code() == Some(RCLONE_EXIT_DIR_NOT_FOUND) {
            return Ok(None);
        }
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        let item = serde_json::from_slice(&out.stdout).map_err(|e| e.to_string())?;
        StoredIdentity::parse(&item).map(Some)
    }

    async fn fetch_identity(&self, vault_name: &str) -> Result<Vec<u8>, String> {
        let spec = self.vault_file_spec(vault_name, VAULT_IDENTITY_FILE);
        let out = self.rclone(&["cat", &spec], 60).await?;
        if out.status.success() {
            Ok(out.stdout)
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }

    /// Finds the directories with the notes of rclone about its cached files of the vault. They do not depend on a
    /// running rclone. There can be several: rclone adds a hash of the options to the name of the remote, for example
    /// `aksync_drive{atwem}`, and the options may have been others before.
    async fn vault_cache_notes(
        &self,
        vault_name: &str,
        storage_id: Option<&str>,
    ) -> std::io::Result<Vec<PathBuf>> {
        let Some(cache) = crate::process::vault_cache_dir(storage_id) else {
            return Ok(Vec::new());
        };
        let notes = cache.join("vfsMeta");
        let vault_path = crate::process::get_remote_vault_path(vault_name);
        // An alias keeps its files under the name of the remote that it stands for
        let fs = format!("fs={}", self.spec(&vault_path));
        let args = ["rc", "--loopback", "operations/fsinfo", &fs];
        let info = match self.rclone(&args, STORAGE_ANSWER_SECS).await {
            Ok(out) if out.status.success() => {
                serde_json::from_slice::<serde_json::Value>(&out.stdout).ok()
            }
            Ok(_) | Err(_) => None,
        };
        let field = |name: &str| Some(info.as_ref()?.get(name)?.as_str()?.to_string());
        let (name, root) = field("Name").zip(field("Root")).unwrap_or_else(|| {
            let spec = self.spec(&vault_path);
            let (name, root) = spec.split_once(':').unwrap_or((&spec, ""));
            (name.to_string(), root.to_string())
        });
        dirs_of_remote(&notes, &name, &root)
    }

    /// Sets aside the uploads that an earlier vault with the name of a new one has left in the cache of rclone. They
    /// would end up in the new vault, which could not be read then.
    async fn set_aside_leftovers(
        &self,
        vault_name: &str,
        storage_id: Option<&str>,
    ) -> Result<(), String> {
        let failed = |e| format!("Could not set aside the uploads of an earlier vault: {e}");
        let Some(cache) = crate::process::vault_cache_dir(storage_id) else {
            return Ok(());
        };
        let all_notes = self
            .vault_cache_notes(vault_name, storage_id)
            .await
            .map_err(failed)?;
        let set_aside = move |notes: PathBuf| -> std::io::Result<()> {
            if crate::process::cached_uploads(&notes)?.is_empty() {
                return Ok(());
            }
            let vault_dir = notes.strip_prefix(cache.join("vfsMeta")).ok();
            let files = vault_dir.map(|dir| cache.join("vfs").join(dir));
            let suffix = format!("replaced-{}", new_storage_id());
            // The notes first: without them rclone uploads nothing
            for dir in std::iter::once(notes).chain(files) {
                let mut name = dir.file_name().unwrap_or_default().to_os_string();
                name.push(format!(".{suffix}"));
                warn!("Setting aside the uploads that an earlier vault has left: {dir:?} becomes {name:?}");
                match std::fs::rename(&dir, dir.with_file_name(name)) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
                    Ok(()) | Err(_) => {}
                }
            }
            Ok(())
        };
        tokio::task::spawn_blocking(move || all_notes.into_iter().try_for_each(set_aside))
            .await
            .unwrap_or_else(|e| Err(std::io::Error::other(e)))
            .map_err(failed)
    }

    /// Lists the entries of a folder. A folder that does not exist is empty; any other failure is an error.
    async fn list(&self, subpath: &str, dirs_only: bool) -> Result<Vec<String>, String> {
        let spec = self.spec(subpath);
        let mut args = vec!["lsf", "--max-depth", "1", &spec];
        if dirs_only {
            args.push("--dirs-only");
        }
        let out = self.rclone(&args, 60).await?;
        if out.status.code() == Some(RCLONE_EXIT_DIR_NOT_FOUND) {
            return Ok(Vec::new());
        }
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        Ok(String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(|l| l.trim().trim_end_matches('/').to_string())
            .filter(|l| !l.is_empty())
            .collect())
    }

    async fn fetch_metadata(&self, vault_name: &str) -> Result<CloudVaultMetadata, String> {
        let spec = self.metadata_spec(vault_name);
        let out = self.rclone(&["cat", &spec], 60).await?;
        if !out.status.success() {
            return Err(format!(
                "Cloud vault metadata not found or inaccessible: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        serde_json::from_slice(&out.stdout)
            .map_err(|e| format!("Invalid cloud vault metadata format: {e}"))
    }

    /// Looks for a vault. `None` is only returned if the folder is certainly free: writing new metadata over
    /// an existing vault would destroy the only cloud copy of its key.
    async fn find_vault(&self, vault_name: &str) -> Result<Option<CloudVaultMetadata>, String> {
        let entries = self
            .list(&crate::process::get_remote_vault_path(vault_name), false)
            .await
            .map_err(|e| format!("Could not check cloud storage for an existing vault: {e}"))?;
        if entries.iter().any(|e| e == VAULT_METADATA_FILENAME) {
            return self.fetch_metadata(vault_name).await.map(Some);
        }
        if entries.iter().any(|e| e != ".nomedia" && e != ".directory") {
            return Err(format!(
                "The cloud folder 'Aksync/{vault_name}' already contains files that belong to no known vault. Please choose a different name."
            ));
        }
        Ok(None)
    }

    async fn upload_metadata(&self, meta: &CloudVaultMetadata) -> Result<(), String> {
        let spec = self.metadata_spec(&meta.vault_name);
        let tmp_path = crate::process::expand_cache_dir("meta_tmp")
            .join(format!("vault_{}.json", generate_random_token()));
        let json = serde_json::to_string_pretty(meta).map_err(|e| e.to_string())?;
        crate::process::write_file_atomic_0600(&tmp_path, &json).map_err(|e| e.to_string())?;

        info!("Uploading cloud vault metadata to '{}'", spec);
        let result = self
            .rclone(&["copyto", &tmp_path.to_string_lossy(), &spec], 90)
            .await;
        let _ = std::fs::remove_file(&tmp_path);
        let out = result?;
        if out.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }

    /// Uploads the identity file of a vault. Never replaces one.
    async fn upload_identity(
        &self,
        vault_name: &str,
        identity: &VaultIdentity,
    ) -> Result<(), String> {
        let spec = self.vault_file_spec(vault_name, VAULT_IDENTITY_FILE);
        let tmp_path = crate::process::expand_cache_dir("meta_tmp")
            .join(format!("identity_{}", generate_random_token()));
        std::fs::write(&tmp_path, identity.content()).map_err(|e| e.to_string())?;
        info!("Uploading the vault identity to '{}'", spec);
        let source = tmp_path.to_string_lossy();
        let result = self
            .rclone(&["copyto", "--ignore-existing", &source, &spec], 90)
            .await;
        // Best effort: it lies in memory and is no secret
        let _ = std::fs::remove_file(&tmp_path);
        let out = result?;
        if out.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }

    /// Takes back the metadata of a vault whose creation failed, so that its name can be used again.
    async fn discard_metadata(&self, vault_name: &str) {
        let spec = self.metadata_spec(vault_name);
        if let Err(e) = self.rclone(&["deletefile", &spec], 30).await {
            warn!("Could not remove unused vault metadata '{}': {}", spec, e);
        }
    }
}

/// A copy of `rclone.conf` in which a remote is set up and tried out. The real file, which running rclone processes
/// read again when their login expires, gets the remote only when everything else is ready for it.
struct StagedRcloneConfig {
    dir: PathBuf,
    path: PathBuf,
}

impl StagedRcloneConfig {
    fn new(content: &str) -> Result<Self, String> {
        let dir = crate::process::expand_cache_dir("rclone_conf").join(generate_random_token());
        let staged = Self {
            path: dir.join("rclone.conf"),
            dir,
        };
        crate::process::write_file_atomic_0600(&staged.path, content)
            .map_err(|e| format!("Could not prepare the rclone configuration: {e}"))?;
        Ok(staged)
    }
}

impl Drop for StagedRcloneConfig {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_dir_all(&self.dir) {
            warn!("Could not remove {:?}: {}", self.dir, e);
        }
    }
}

/// Files that rclone has not uploaded to the storage that is about to be left
#[derive(Debug, Default, PartialEq, Eq)]
struct LeftFiles {
    count: usize,
    /// The caches that hold them
    caches: Vec<PathBuf>,
}

impl LeftFiles {
    /// What the user has to know about them
    fn notice(&self) -> Option<String> {
        let caches: Vec<String> = self
            .caches
            .iter()
            .map(|c| c.display().to_string())
            .collect();
        (self.count > 0).then(|| {
            format!(
                "{} files were not uploaded to the previous storage, which did not answer. They are kept in {}",
                self.count,
                caches.join(" and ")
            )
        })
    }
}

pub(crate) const STORAGE_ID_LEN: usize = 12;

/// Makes an ID for a storage that is configured from now on.
fn new_storage_id() -> String {
    let mut id = generate_random_token();
    id.truncate(STORAGE_ID_LEN);
    id
}

/// Limit for stopping the vault before its storage changes: the time that stopping may take, and a reserve
const SWITCH_STOP_LIMIT: std::time::Duration = std::time::Duration::from_secs(30);

/// Unix Domain Socket (UDS) Server for IPC communication
pub struct IpcServer {
    socket_path: PathBuf,
    shared_state: Arc<DaemonSharedState>,
}

impl IpcServer {
    pub fn new(socket_path: PathBuf, shared_state: Arc<DaemonSharedState>) -> Self {
        Self {
            socket_path,
            shared_state,
        }
    }

    /// Starts the UDS listener and processes client connections
    pub async fn run(
        &self,
        mut shutdown_rx: tokio::sync::broadcast::Receiver<()>,
    ) -> Result<(), IpcError> {
        // Clean up stale socket file if it exists
        if self.socket_path.exists() {
            let _ = std::fs::remove_file(&self.socket_path);
        }

        if let Some(parent) = self.socket_path.parent() {
            std::fs::create_dir_all(parent)?;
            #[cfg(unix)]
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }

        let listener = UnixListener::bind(&self.socket_path)?;
        #[cfg(unix)]
        let _ = std::fs::set_permissions(&self.socket_path, std::fs::Permissions::from_mode(0o600));
        let socket = BoundSocket::new(self.socket_path.clone())?;
        *self
            .shared_state
            .socket
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(socket);
        if self.shared_state.is_shutting_down() {
            // Told to stop before the socket was there
            self.shared_state.remove_socket();
        }
        info!("UDS IPC Server listening at {:?}", self.socket_path);

        loop {
            tokio::select! {
                accepted = listener.accept() => match accepted {
                    Ok((stream, _)) => {
                        let state = Arc::clone(&self.shared_state);
                        tokio::spawn(async move {
                            if let Err(e) = Self::handle_connection(stream, state).await {
                                warn!("IPC client connection error: {}", e);
                            }
                        });
                    }
                    Err(e) => {
                        // For example out of file descriptors: keep serving once that is over
                        warn!("Failed to accept an IPC connection: {}", e);
                        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                    }
                },
                _ = shutdown_rx.recv() => {
                    info!("UDS IPC Server received shutdown signal");
                    break;
                }
            }
        }

        // Usually done already
        self.shared_state.remove_socket();

        Ok(())
    }

    /// Handles an individual client connection over UDS
    async fn handle_connection(
        mut stream: UnixStream,
        state: Arc<DaemonSharedState>,
    ) -> Result<(), IpcError> {
        let (reader, mut writer) = stream.split();
        let mut buf_reader = BufReader::new(reader);
        let mut line = String::new();

        loop {
            line.zeroize();
            let bytes_read = match (&mut buf_reader)
                .take((MAX_IPC_LINE_BYTES + 1) as u64)
                .read_line(&mut line)
                .await
            {
                Ok(n) => n,
                Err(e) => {
                    line.zeroize();
                    return Err(e.into());
                }
            };

            if bytes_read == 0 {
                line.zeroize();
                break;
            }

            if line.len() > MAX_IPC_LINE_BYTES {
                line.zeroize();
                let err_resp = IpcResponse::Err(
                    "IPC request exceeds maximum allowed size (64 KiB)".to_string(),
                );
                let mut resp_json = serde_json::to_string(&err_resp)?;
                resp_json.push('\n');
                writer.write_all(resp_json.as_bytes()).await?;
                writer.flush().await?;
                return Ok(());
            }

            let trimmed = line.trim();
            if trimmed.is_empty() {
                line.zeroize();
                continue;
            }

            let command: Result<IpcCommand, _> = serde_json::from_str(trimmed);
            line.zeroize();

            let response = match command {
                Ok(ref command) if state.is_shutting_down() && !command.is_read_only() => {
                    IpcResponse::Err("AkSync is shutting down".to_string())
                }
                Ok(IpcCommand::GetStatus) => {
                    let current_state = state.sync_state.borrow().clone();
                    let r_pid = *state.rclone_pid.read().await;
                    let f_pid = *state.fuse_pid.read().await;
                    let raw_path = state.raw_mount_path.read().await.display().to_string();
                    let mut sync = state.sync_status.summary();
                    if current_state == SyncState::Connecting && sync.pending_files == 0 {
                        // No cycle has run yet, and rclone may need minutes for these files before it mounts
                        let mount = crate::process::RAW_MOUNT.current();
                        sync.opening = mount.and_then(|mount| mount.opening());
                        sync.pending_files = sync.opening.map_or(0, |opening| opening.left);
                    }
                    IpcResponse::Status {
                        state: current_state,
                        rclone_pid: r_pid,
                        fuse_pid: f_pid,
                        raw_mount_path: raw_path,
                        target_mount_path: state.target_mount_path.display().to_string(),
                        sync,
                        auto_unlock_waiting: state.auto_unlock.is_pending(),
                    }
                }
                Ok(IpcCommand::GetSyncDetails) => {
                    IpcResponse::SyncDetails(state.sync_status.details())
                }
                Ok(IpcCommand::CheckSetupStatus) => {
                    let cfg = state.daemon_config.read().await;
                    let provider_display_name =
                        crate::config::get_provider_display_name_for_config(&cfg);
                    IpcResponse::SetupStatus(SetupStatusPayload {
                        is_complete: cfg.is_setup_complete(),
                        rclone_configured: cfg.rclone_configured,
                        vault_initialized: cfg.vault_initialized,
                        remote_name: cfg.rclone_remote.clone(),
                        provider: cfg.cloud_provider.clone(),
                        provider_display_name,
                        root_prefix: cfg.rclone_root_prefix.clone(),
                    })
                }
                Ok(IpcCommand::GetTransferStats) => {
                    let stats = state.rclone_stats.read().await.clone();
                    IpcResponse::TransferStats(stats)
                }
                Ok(IpcCommand::GetTransfers) => {
                    let (vault, mount) = if is_vault_unlocked(&state).await {
                        let mount = crate::process::RAW_MOUNT.current();
                        (&state.target_mount_path, mount)
                    } else {
                        (&state.target_mount_path, None)
                    };
                    let status = &state.sync_status;
                    let mut transfers =
                        crate::home_sync::current_transfers(status, vault, mount).await;
                    if *state.sync_state.borrow() == SyncState::Connecting
                        && transfers.uploads.total == 0
                    {
                        // Their names cannot be decrypted before the vault is open
                        let opening = crate::process::RAW_MOUNT
                            .current()
                            .and_then(|mount| mount.opening());
                        transfers.uploads.total = opening.map_or(0, |opening| opening.left);
                    }
                    IpcResponse::Transfers(transfers)
                }
                Ok(IpcCommand::GetSyncFolders) => {
                    let (selected, upload_only) = {
                        let cfg = state.daemon_config.read().await;
                        (
                            cfg.selected_sync_folders.clone(),
                            cfg.upload_only_folders.clone(),
                        )
                    };
                    let folders = crate::home_sync::get_user_home_folders(&selected, &upload_only);
                    IpcResponse::SyncFolders(folders)
                }
                Ok(IpcCommand::SetSyncFolders(folders)) => {
                    let sanitized_folders: Vec<String> = folders
                        .into_iter()
                        .filter(|f| crate::home_sync::is_valid_sync_folder_rel_path(f))
                        .collect();
                    let vault = &state.target_mount_path;
                    let saved = state
                        .update_config(|cfg| {
                            let is_new =
                                |folder: &&String| !cfg.selected_sync_folders.contains(folder);
                            for folder in sanitized_folders.iter().filter(is_new) {
                                crate::home_sync::check_home_folder_overlap(
                                    folder,
                                    &sanitized_folders,
                                    &cfg.custom_sync_folders,
                                )?;
                            }
                            for folder in sanitized_folders.iter().filter(is_new) {
                                mark_selected(&crate::home_sync::get_manifest_path(vault, folder))?;
                                if cfg.new_folders_upload_only
                                    && !cfg.upload_only_folders.contains(folder)
                                    && !crate::direction::was_set_up(vault, folder)
                                {
                                    let key = crate::home_sync::FolderKey::home(folder);
                                    mark_new_direction(vault, &key)?;
                                    cfg.upload_only_folders.push(folder.clone());
                                }
                            }
                            let is_deselected =
                                |folder: &String| !sanitized_folders.contains(folder);
                            let has_deselected =
                                cfg.selected_sync_folders.iter().any(is_deselected);
                            cfg.selected_sync_folders = sanitized_folders.clone();
                            Ok(has_deselected)
                        })
                        .await;
                    match saved {
                        Ok(has_deselected) => {
                            if has_deselected {
                                cancel_cycle_with_old_folders();
                            }
                            info!("Updated home sync folders: {:?}", sanitized_folders);
                            if is_vault_unlocked(&state).await {
                                spawn_sync_from_state(&state).await;
                            }
                            IpcResponse::Ok(format!(
                                "Configured {} sync folders",
                                sanitized_folders.len()
                            ))
                        }
                        Err(e) => IpcResponse::Err(e),
                    }
                }
                Ok(IpcCommand::GetCustomSyncFolders) => {
                    let custom = {
                        let cfg = state.daemon_config.read().await;
                        cfg.custom_sync_folders.clone()
                    };
                    IpcResponse::CustomSyncFolders(custom)
                }
                Ok(IpcCommand::AddCustomSyncFolder { alias, local_path }) => {
                    let (existing_custom, selected_folders) = {
                        let cfg = state.daemon_config.read().await;
                        (
                            cfg.custom_sync_folders.clone(),
                            cfg.selected_sync_folders.clone(),
                        )
                    };
                    let target_mount = state.target_mount_path.clone();
                    let validation_res = tokio::task::spawn_blocking(move || {
                        let xdg_folders =
                            crate::home_sync::get_user_home_folders(&selected_folders, &[]);
                        crate::home_sync::validate_custom_sync_folder(
                            &alias,
                            &local_path,
                            &target_mount,
                            &existing_custom,
                            &xdg_folders,
                        )
                    })
                    .await;

                    match validation_res {
                        Ok(Ok(validated)) => {
                            let add_res = state
                                .update_config(|cfg| {
                                    if cfg.custom_sync_folders.iter().any(|c| {
                                        c.alias.eq_ignore_ascii_case(&validated.alias)
                                            || c.local_path == validated.local_path
                                    }) {
                                        return Err(
                                            "A custom folder with this path or alias already exists"
                                                .to_string(),
                                        );
                                    }
                                    mark_selected(&crate::home_sync::get_custom_manifest_path(
                                        &state.target_mount_path,
                                        &validated.alias,
                                    ))?;
                                    let key = crate::home_sync::FolderKey::custom(&validated.alias);
                                    let upload_only = cfg.new_folders_upload_only;
                                    if upload_only {
                                        mark_new_direction(&state.target_mount_path, &key)?;
                                    }
                                    cfg.custom_sync_folders
                                        .push(crate::config::CustomSyncFolder {
                                            upload_only,
                                            ..validated
                                        });
                                    Ok(cfg.custom_sync_folders.clone())
                                })
                                .await;
                            match add_res {
                                Ok(updated_list) => {
                                    info!(
                                        "Added custom sync folder (total: {})",
                                        updated_list.len()
                                    );
                                    if is_vault_unlocked(&state).await {
                                        spawn_sync_from_state(&state).await;
                                    }
                                    IpcResponse::CustomSyncFolders(updated_list)
                                }
                                Err(e) => IpcResponse::Err(e),
                            }
                        }
                        Ok(Err(e)) => IpcResponse::Err(e),
                        Err(e) => IpcResponse::Err(format!("Custom folder validation failed: {e}")),
                    }
                }
                Ok(IpcCommand::ToggleCustomSyncFolder { alias, enabled }) => {
                    let toggle_res = state
                        .update_config(|cfg| {
                            let folder = cfg
                                .custom_sync_folders
                                .iter_mut()
                                .find(|c| c.alias == alias)
                                .ok_or_else(|| format!("Custom sync folder '{alias}' not found"))?;
                            if enabled && !folder.enabled {
                                mark_selected(&crate::home_sync::get_custom_manifest_path(
                                    &state.target_mount_path,
                                    &alias,
                                ))?;
                            }
                            folder.enabled = enabled;
                            Ok(cfg.custom_sync_folders.clone())
                        })
                        .await;
                    match toggle_res {
                        Ok(updated_list) => {
                            if !enabled {
                                cancel_cycle_with_old_folders();
                            }
                            info!("Toggled custom sync folder '{}' to {}", alias, enabled);
                            select_folders(&state, &*state.daemon_config.read().await);
                            if enabled && is_vault_unlocked(&state).await {
                                spawn_sync_from_state(&state).await;
                            }
                            IpcResponse::CustomSyncFolders(updated_list)
                        }
                        Err(e) => IpcResponse::Err(e),
                    }
                }
                Ok(IpcCommand::SetUploadOnly {
                    scope,
                    folder,
                    upload_only,
                }) => {
                    let changed = state
                        .update_config(|cfg| set_upload_only(cfg, &scope, &folder, upload_only))
                        .await;
                    match changed {
                        Ok(()) => {
                            if let Ok(key) = crate::direction::parse_folder(&scope, &folder) {
                                forget_direction_question(&state.target_mount_path, &key);
                            }
                            if upload_only {
                                // The running cycle may still change the folder
                                cancel_cycle_with_old_folders();
                            }
                            info!("Folder '{scope}/{folder}' is only uploaded: {upload_only}");
                            if is_vault_unlocked(&state).await {
                                spawn_sync_from_state(&state).await;
                            }
                            IpcResponse::Ok("Sync direction updated".to_string())
                        }
                        Err(e) => IpcResponse::Err(e),
                    }
                }
                Ok(IpcCommand::GetNewFoldersUploadOnly) => {
                    let cfg = state.daemon_config.read().await;
                    IpcResponse::NewFoldersUploadOnly(cfg.new_folders_upload_only)
                }
                Ok(IpcCommand::SetNewFoldersUploadOnly(upload_only)) => {
                    let saved = state
                        .update_config(|cfg| {
                            cfg.new_folders_upload_only = upload_only;
                            Ok(())
                        })
                        .await;
                    match saved {
                        Ok(()) => IpcResponse::NewFoldersUploadOnly(upload_only),
                        Err(e) => IpcResponse::Err(e),
                    }
                }
                Ok(IpcCommand::GetFileManagerPlaces) => {
                    let cfg = state.daemon_config.read().await;
                    IpcResponse::FileManagerPlaces(cfg.file_manager_places)
                }
                Ok(IpcCommand::SetFileManagerPlaces(enabled)) => {
                    let saved = state
                        .update_config(|cfg| {
                            cfg.file_manager_places = enabled;
                            Ok(())
                        })
                        .await;
                    match saved {
                        Ok(()) => {
                            state.places_changed.notify_one();
                            IpcResponse::FileManagerPlaces(enabled)
                        }
                        Err(e) => IpcResponse::Err(e),
                    }
                }
                Ok(IpcCommand::GetDirectionQuestions) => {
                    let folders = selected_upload_only(&*state.daemon_config.read().await);
                    let vault = &state.target_mount_path;
                    IpcResponse::DirectionQuestions(crate::direction::questions(vault, &folders))
                }
                Ok(IpcCommand::AnswerDirectionQuestions(answers)) => {
                    let changed = state
                        .update_config(|cfg| {
                            let mut keys = Vec::with_capacity(answers.len());
                            for answer in &answers {
                                let (scope, folder) = (&answer.scope, &answer.folder);
                                keys.push(crate::direction::parse_folder(scope, folder)?);
                                set_upload_only(cfg, scope, folder, !answer.download)?;
                            }
                            Ok(keys)
                        })
                        .await;
                    match changed {
                        Ok(keys) => {
                            for key in &keys {
                                forget_direction_question(&state.target_mount_path, key);
                            }
                            info!("The direction of {} new folders is decided", keys.len());
                            if is_vault_unlocked(&state).await {
                                spawn_sync_from_state(&state).await;
                            }
                            IpcResponse::Ok("Sync direction updated".to_string())
                        }
                        Err(e) => IpcResponse::Err(e),
                    }
                }
                Ok(IpcCommand::RemoveCustomSyncFolder { alias }) => {
                    let remove_res = state
                        .update_config(|cfg| {
                            let before_len = cfg.custom_sync_folders.len();
                            cfg.custom_sync_folders.retain(|c| c.alias != alias);
                            if cfg.custom_sync_folders.len() == before_len {
                                return Err(format!("Custom sync folder '{alias}' not found"));
                            }
                            // Another folder may get this name later
                            let key = crate::home_sync::FolderKey::custom(&alias);
                            cfg.set_folder_settings(&key, FolderSettings::default());
                            Ok(cfg.custom_sync_folders.clone())
                        })
                        .await;
                    match remove_res {
                        Ok(updated_list) => {
                            cancel_cycle_with_old_folders();
                            // If this fails, the mark of the next selection still protects the vault files
                            let _ =
                                std::fs::remove_file(crate::home_sync::get_custom_manifest_path(
                                    &state.target_mount_path,
                                    &alias,
                                ));
                            forget_direction_question(
                                &state.target_mount_path,
                                &crate::home_sync::FolderKey::custom(&alias),
                            );
                            info!("Removed custom sync folder '{}'", alias);
                            select_folders(&state, &*state.daemon_config.read().await);
                            IpcResponse::CustomSyncFolders(updated_list)
                        }
                        Err(e) => IpcResponse::Err(e),
                    }
                }
                Ok(IpcCommand::GetFolderSettings) => folder_settings(&state).await,
                Ok(IpcCommand::SetFolderSettings(entry)) => {
                    match set_folder_settings(&state, entry).await {
                        Ok(reply) => reply,
                        Err(e) => IpcResponse::Err(e),
                    }
                }
                Ok(IpcCommand::GetSyncHiddenFiles) => {
                    let sync_hidden = {
                        let cfg = state.daemon_config.read().await;
                        cfg.sync_hidden_files
                    };
                    IpcResponse::SyncHiddenFiles(sync_hidden)
                }
                Ok(IpcCommand::SetSyncHiddenFiles(enabled)) => {
                    let vault = &state.target_mount_path;
                    let saved = state
                        .update_config(|cfg| {
                            let before = cfg.clone();
                            cfg.sync_hidden_files = enabled;
                            note_name_filters(vault, &before, cfg)
                        })
                        .await;
                    match saved {
                        Ok(is_switched_off) => {
                            if is_switched_off {
                                cancel_cycle_with_old_folders();
                            }
                            info!("Updated sync_hidden_files setting to: {}", enabled);
                            if is_vault_unlocked(&state).await {
                                spawn_sync_from_state(&state).await;
                            }
                            IpcResponse::Ok(format!("Sync hidden files set to {enabled}"))
                        }
                        Err(e) => IpcResponse::Err(e),
                    }
                }
                Ok(IpcCommand::GetDriveApiCredentials) => {
                    let (mut client_id, mut client_secret, remote_name) = {
                        let cfg = state.daemon_config.read().await;
                        // The stored credentials belong to Google Drive, not to the other OAuth providers
                        let is_drive = cfg.cloud_provider.eq_ignore_ascii_case("drive");
                        let stored = |value: &Option<String>| {
                            value.clone().filter(|_| is_drive).unwrap_or_default()
                        };
                        (
                            stored(&cfg.custom_client_id),
                            stored(&cfg.custom_client_secret),
                            cfg.rclone_remote.clone(),
                        )
                    };

                    // If not found in DaemonConfig, attempt to read from rclone config show
                    if client_id.is_empty() && client_secret.is_empty() {
                        if let Ok(output) =
                            run_rclone(&state.rclone_bin, &["config", "show", &remote_name], 10)
                                .await
                        {
                            if output.status.success() {
                                let stdout = String::from_utf8_lossy(&output.stdout);
                                for line in stdout.lines() {
                                    let trimmed = line.trim();
                                    if let Some((k, v)) = trimmed.split_once('=') {
                                        let key = k.trim();
                                        let val = v.trim();
                                        if key == "client_id" && client_id.is_empty() {
                                            client_id = val.to_string();
                                        } else if key == "client_secret" && client_secret.is_empty()
                                        {
                                            client_secret = val.to_string();
                                        }
                                    }
                                }
                            }
                        }
                    }

                    IpcResponse::DriveApiCredentials(DriveApiCredentialsPayload {
                        client_id,
                        client_secret,
                    })
                }
                Ok(IpcCommand::GetStorageSafetySettings) => {
                    let cfg = state.daemon_config.read().await;
                    IpcResponse::StorageSafetySettings(StorageSafetySettingsPayload {
                        trash_retention_days: cfg.trash_retention_days,
                        trash_max_size_mb: cfg.trash_max_size_mb,
                        max_delete_threshold: cfg.max_delete_threshold,
                    })
                }
                Ok(IpcCommand::SetStorageSafetySettings(payload)) => {
                    let checked =
                        check_trash_limits(payload.trash_retention_days, payload.trash_max_size_mb)
                            .and_then(|()| check_delete_threshold(payload.max_delete_threshold));
                    if let Err(e) = checked {
                        IpcResponse::Err(e)
                    } else {
                        let saved = state
                            .update_config(|cfg| {
                                cfg.trash_retention_days = payload.trash_retention_days;
                                cfg.trash_max_size_mb = payload.trash_max_size_mb;
                                cfg.max_delete_threshold = payload.max_delete_threshold;
                                Ok(())
                            })
                            .await;
                        if let Err(e) = saved {
                            IpcResponse::Err(e)
                        } else {
                            apply_new_limits(&state).await;
                            IpcResponse::Ok("Storage safety settings saved".to_string())
                        }
                    }
                }
                Ok(IpcCommand::GetNetworkSettings) => {
                    let (upload_limit_kbps, download_limit_kbps, pause_on_metered) = {
                        let cfg = state.daemon_config.read().await;
                        (
                            cfg.upload_limit_kbps,
                            cfg.download_limit_kbps,
                            cfg.pause_on_metered,
                        )
                    };
                    let is_currently_metered = crate::process::is_metered_connection().await;
                    IpcResponse::NetworkSettings(NetworkSettingsPayload {
                        upload_limit_kbps,
                        download_limit_kbps,
                        pause_on_metered,
                        is_currently_metered,
                    })
                }
                Ok(IpcCommand::SetNetworkSettings {
                    upload_limit_kbps,
                    download_limit_kbps,
                    pause_on_metered,
                }) => {
                    if upload_limit_kbps > 10_485_760 || download_limit_kbps > 10_485_760 {
                        IpcResponse::Err(
                            "Bandwidth limit must be between 0 and 10485760 KB/s".to_string(),
                        )
                    } else {
                        let saved = state
                            .update_config(|cfg| {
                                cfg.upload_limit_kbps = upload_limit_kbps;
                                cfg.download_limit_kbps = download_limit_kbps;
                                cfg.pause_on_metered = pause_on_metered;
                                Ok(())
                            })
                            .await;
                        if let Err(e) = saved {
                            IpcResponse::Err(e)
                        } else {
                            let rate = crate::process::format_rclone_bwlimit(
                                upload_limit_kbps,
                                download_limit_kbps,
                            );
                            info!(
                                "Updated network settings (bwlimit='{}', pause_on_metered={})",
                                rate, pause_on_metered
                            );
                            if state.rclone_bin != "true" {
                                let rc_addr = state.rc_addr.clone();
                                let webdav_rc_addr =
                                    state.optimizations.process.webdav_rc_bind_addr.clone();
                                let rc_user = state.rc_user.clone();
                                let rc_pass = state.rc_pass.clone();
                                tokio::spawn(async move {
                                    crate::process::apply_rclone_bwlimit(
                                        &rc_addr,
                                        &webdav_rc_addr,
                                        &rc_user,
                                        &rc_pass,
                                        &rate,
                                    )
                                    .await;
                                });
                            }
                            IpcResponse::Ok("Network settings saved".to_string())
                        }
                    }
                }
                Ok(IpcCommand::GetTrashStats) => {
                    if !is_vault_unlocked(&state).await {
                        IpcResponse::TrashStats(TrashStatsPayload::default())
                    } else {
                        let target_mount = state.target_mount_path.clone();
                        match tokio::task::spawn_blocking(move || {
                            crate::home_sync::compute_trash_stats(&target_mount)
                        })
                        .await
                        {
                            Ok(Ok(stats)) => IpcResponse::TrashStats(TrashStatsPayload {
                                file_count: stats.file_count,
                                total_bytes: stats.total_bytes,
                            }),
                            Ok(Err(e)) => IpcResponse::Err(e),
                            Err(e) => IpcResponse::Err(format!("Trash stats task failed: {e}")),
                        }
                    }
                }
                Ok(IpcCommand::GetVersionSettings) => version_settings(&state)
                    .await
                    .unwrap_or_else(IpcResponse::Err),
                Ok(IpcCommand::SetVersionSettings {
                    is_enabled,
                    retention_days,
                    max_size_mb,
                }) => set_version_settings(&state, is_enabled, retention_days, max_size_mb)
                    .await
                    .unwrap_or_else(IpcResponse::Err),
                Ok(IpcCommand::DeleteOldVersions) => delete_old_versions(&state)
                    .await
                    .unwrap_or_else(IpcResponse::Err),
                Ok(IpcCommand::EmptyTrash) => {
                    if !is_vault_unlocked(&state).await {
                        IpcResponse::Err(
                            "Cannot empty trash while vault is locked or unmounted".to_string(),
                        )
                    } else {
                        let target_mount = state.target_mount_path.clone();
                        let require_fuse = state.rclone_bin != "true";
                        match tokio::task::spawn_blocking(move || {
                            let part = crate::home_sync::TrashPart::DeletedFiles;
                            crate::home_sync::empty_vault_trash(&target_mount, part, require_fuse)
                        })
                        .await
                        {
                            Ok(Ok(purged)) => {
                                info!(
                                    "Emptied vault trash: {} file(s), {} bytes removed",
                                    purged.file_count, purged.total_bytes
                                );
                                if purged.failed_count > 0 {
                                    IpcResponse::Err(format!(
                                        "{} file(s) could not be removed from the trash",
                                        purged.failed_count
                                    ))
                                } else {
                                    IpcResponse::TrashStats(TrashStatsPayload::default())
                                }
                            }
                            Ok(Err(e)) => IpcResponse::Err(e),
                            Err(e) => IpcResponse::Err(format!("Empty trash task failed: {e}")),
                        }
                    }
                }
                Ok(IpcCommand::GetSyncActivity) => {
                    let target_mount = state.target_mount_path.clone();
                    match tokio::task::spawn_blocking(move || {
                        crate::home_sync::load_activity_log(&target_mount)
                    })
                    .await
                    {
                        Ok(entries) => IpcResponse::SyncActivity(entries),
                        Err(e) => IpcResponse::Err(format!("Sync activity load task failed: {e}")),
                    }
                }
                Ok(IpcCommand::ClearSyncActivity) => {
                    let target_mount = state.target_mount_path.clone();
                    match tokio::task::spawn_blocking(move || {
                        crate::home_sync::clear_activity_log(&target_mount)
                    })
                    .await
                    {
                        Ok(Ok(())) => IpcResponse::Ok("Sync activity log cleared".to_string()),
                        Ok(Err(e)) => {
                            IpcResponse::Err(format!("Failed to clear sync activity log: {e}"))
                        }
                        Err(e) => IpcResponse::Err(format!("Sync activity clear task failed: {e}")),
                    }
                }
                Ok(IpcCommand::GetCloudProviderStatus) => {
                    Self::handle_get_cloud_provider_status(&state).await
                }
                Ok(IpcCommand::ConfigureCloudProvider(mut req)) => {
                    Self::handle_configure_cloud_provider(&state, &mut req).await
                }
                Ok(IpcCommand::InitializeVaultWithConfig(req)) => {
                    Self::handle_initialize_vault_with_config(&state, req).await
                }
                Ok(IpcCommand::ListRemoteVaults) => Self::handle_list_remote_vaults(&state).await,
                Ok(IpcCommand::VerifyCloudVaultRecoveryKey(payload)) => {
                    Self::handle_verify_cloud_vault_recovery_key(&state, payload).await
                }
                Ok(IpcCommand::RecoverCloudVault(payload)) => {
                    Self::handle_recover_cloud_vault(&state, payload).await
                }
                Ok(IpcCommand::GetAutoUnlock) => Self::handle_get_auto_unlock(&state).await,
                Ok(IpcCommand::SetAutoUnlock(enabled)) => {
                    Self::handle_set_auto_unlock(&state, enabled).await
                }
                Ok(IpcCommand::UnlockVault(password)) => {
                    Self::handle_unlock_vault(&state, password).await
                }
                Ok(IpcCommand::ChangePassphrase(payload)) => {
                    Self::handle_change_passphrase(&state, payload).await
                }
                Ok(IpcCommand::RecoverVault(payload)) => {
                    Self::handle_recover_vault(&state, payload).await
                }
                Ok(IpcCommand::LockVault) => {
                    let current = state.sync_state.borrow().clone();
                    if current == SyncState::SetupRequired {
                        IpcResponse::Err("Cannot lock vault before setup is complete".to_string())
                    } else {
                        state.auto_unlock.cancel();
                        state.set_master_key(None).await;
                        state.set_sync_state(SyncState::Locked);
                        crate::home_sync::cancel_active_home_sync();
                        IpcResponse::Ok("Vault locked successfully".to_string())
                    }
                }
                Ok(IpcCommand::SetPaused(paused)) => {
                    let current = state.sync_state.borrow().clone();
                    match current {
                        SyncState::Locked | SyncState::SetupRequired => IpcResponse::Err(
                            "Cannot pause or resume while vault is locked or setup is required"
                                .to_string(),
                        ),
                        SyncState::Error(err) if state.fuse_pid.read().await.is_none() => {
                            IpcResponse::Err(format!(
                                "Cannot change pause state while daemon is in error state: {err}"
                            ))
                        }
                        _ => {
                            if paused {
                                state.set_sync_state(SyncState::Paused);
                                crate::home_sync::cancel_active_home_sync();
                            } else if current == SyncState::Paused {
                                state.set_sync_state(SyncState::Idle);
                                // Files may have changed during the pause. If the vault is not mounted, the first
                                // cycle comes after that.
                                if is_vault_unlocked(&state).await {
                                    spawn_sync_from_state(&state).await;
                                }
                            }
                            IpcResponse::Ok(format!("Sync paused set to {paused}"))
                        }
                    }
                }
                Ok(IpcCommand::TriggerSync) => {
                    let current = state.sync_state.borrow().clone();
                    match current {
                        SyncState::Locked | SyncState::SetupRequired => IpcResponse::Err(
                            "Cannot trigger sync while vault is locked or setup is required"
                                .to_string(),
                        ),
                        SyncState::Paused => {
                            IpcResponse::Err("Cannot trigger sync while it is paused".to_string())
                        }
                        // With the vault still mounted the error came from a sync run, so allow a retry
                        SyncState::Error(err) if state.fuse_pid.read().await.is_none() => {
                            IpcResponse::Err(format!(
                                "Cannot trigger sync while daemon is in error state: {err}"
                            ))
                        }
                        SyncState::Connecting => IpcResponse::Ok(
                            "The first sync starts when the vault is mounted".to_string(),
                        ),
                        _ => {
                            spawn_sync_from_state(&state).await;
                            IpcResponse::Ok("Sync triggered".to_string())
                        }
                    }
                }
                Ok(IpcCommand::Shutdown) => {
                    crate::home_sync::cancel_active_home_sync();
                    let _ = state.shutdown_sender.send(()).await;
                    IpcResponse::Ok("Shutdown scheduled".to_string())
                }
                Err(err) => IpcResponse::Err(format!("Invalid command JSON: {err}")),
            };

            let mut resp_json = serde_json::to_string(&response)?;
            resp_json.push('\n');
            let sent = writer.write_all(resp_json.as_bytes()).await;
            // The response to a vault creation contains the recovery key
            resp_json.zeroize();
            sent?;
            writer.flush().await?;
        }

        line.zeroize();
        Ok(())
    }

    /// Storage location of the configured vaults
    async fn current_storage(state: &Arc<DaemonSharedState>) -> CloudStorage {
        Self::storage_of(state, &*state.daemon_config.read().await)
    }

    fn storage_of(state: &DaemonSharedState, cfg: &DaemonConfig) -> CloudStorage {
        CloudStorage {
            rclone_bin: state.rclone_bin.clone(),
            config: None,
            remote: cfg.rclone_remote.clone(),
            root_prefix: cfg.rclone_root_prefix.clone(),
        }
    }

    async fn handle_list_remote_vaults(state: &Arc<DaemonSharedState>) -> IpcResponse {
        // A failure must be visible: "no vaults" would suggest creating a new one
        match Self::current_storage(state)
            .await
            .list("Aksync", true)
            .await
        {
            Ok(vaults) => IpcResponse::RemoteVaults(vaults),
            Err(e) => {
                warn!("Listing cloud vaults failed: {}", e);
                IpcResponse::Err(format!("Could not list the vaults in cloud storage: {e}"))
            }
        }
    }

    async fn handle_verify_cloud_vault_recovery_key(
        state: &Arc<DaemonSharedState>,
        mut payload: VerifyRecoveryKeyPayload,
    ) -> IpcResponse {
        let storage = Self::current_storage(state).await;
        let meta = match storage.fetch_metadata(&payload.vault_name).await {
            Ok(m) => m,
            Err(e) => {
                payload.recovery_key.zeroize();
                return IpcResponse::Err(e);
            }
        };

        let rec_kek = match KeyDerivation::derive_kek_from_recovery(&payload.recovery_key) {
            Ok(k) => k,
            Err(_) => {
                payload.recovery_key.zeroize();
                return IpcResponse::Err("Invalid recovery key".to_string());
            }
        };
        payload.recovery_key.zeroize();

        let dmk = match KeyDerivation::unwrap_key(&rec_kek, &meta.wrapped_dmk_recovery) {
            Ok(k) => k,
            Err(_) => {
                return IpcResponse::Err("Invalid recovery key".to_string());
            }
        };

        let engine = CryptoEngine::from_key(*dmk);
        if !engine.verify_vault_token(&meta.vault_verification_tag) {
            return IpcResponse::Err("Invalid recovery key".to_string());
        }

        IpcResponse::Ok("Recovery key verified".to_string())
    }

    async fn handle_recover_cloud_vault(
        state: &Arc<DaemonSharedState>,
        mut payload: RecoverCloudVaultPayload,
    ) -> IpcResponse {
        let _init_guard = state.vault_init_lock.lock().await;

        if payload.new_password.trim().len() < 8 {
            payload.recovery_key.zeroize();
            payload.new_password.zeroize();
            return IpcResponse::Err(
                "New master password must be at least 8 characters long".to_string(),
            );
        }

        let storage = Self::current_storage(state).await;
        let meta = match storage.fetch_metadata(&payload.vault_name).await {
            Ok(m) => m,
            Err(e) => {
                payload.recovery_key.zeroize();
                payload.new_password.zeroize();
                return IpcResponse::Err(e);
            }
        };

        let rec_kek = match KeyDerivation::derive_kek_from_recovery(&payload.recovery_key) {
            Ok(k) => k,
            Err(_) => {
                payload.recovery_key.zeroize();
                payload.new_password.zeroize();
                return IpcResponse::Err("Invalid recovery key".to_string());
            }
        };
        payload.recovery_key.zeroize();

        let dmk = match KeyDerivation::unwrap_key(&rec_kek, &meta.wrapped_dmk_recovery) {
            Ok(k) => k,
            Err(_) => {
                payload.new_password.zeroize();
                return IpcResponse::Err("Invalid recovery key".to_string());
            }
        };

        let engine = CryptoEngine::from_key(*dmk);
        if !engine.verify_vault_token(&meta.vault_verification_tag) {
            payload.new_password.zeroize();
            return IpcResponse::Err("Invalid recovery key".to_string());
        }

        let new_salt_bytes = KeyDerivation::generate_salt();
        let new_salt_clone = new_salt_bytes;
        let new_pass = payload.new_password.clone();
        let new_kek_res = tokio::task::spawn_blocking(move || {
            let mut p = new_pass;
            let res = KeyDerivation::derive_key(&p, &new_salt_clone);
            p.zeroize();
            res
        })
        .await;
        payload.new_password.zeroize();

        let new_kek = match new_kek_res {
            Ok(Ok(k)) => k,
            Ok(Err(e)) => return IpcResponse::Err(format!("Key derivation failed: {e}")),
            Err(e) => return IpcResponse::Err(format!("Task execution failed: {e}")),
        };

        let new_wrapped = match KeyDerivation::wrap_key(&new_kek, &dmk) {
            Ok(w) => w,
            Err(e) => return IpcResponse::Err(format!("Failed to wrap DMK: {e}")),
        };

        let new_salt_b64 = base64::engine::general_purpose::STANDARD.encode(new_salt_bytes);

        let clean_subpath = crate::process::get_remote_vault_path(&payload.vault_name);
        let vault_folder_name = clean_subpath.trim_start_matches("Aksync/").to_string();

        // Before the configuration changes: a late automatic unlock would use the key of the previous vault
        state.auto_unlock.cancel();
        if let Err(e) = Self::forget_previous_sync(state).await {
            return IpcResponse::Err(e);
        }
        let saved = state
            .update_config(|cfg| {
                let old_tag = cfg
                    .wrapped_dmk_device
                    .take()
                    .and_then(|_| cfg.vault_verification_tag.clone());
                cfg.vault_name = vault_folder_name;
                cfg.vault_initialized = true;
                cfg.vault_salt_base64 = Some(new_salt_b64);
                cfg.vault_verification_tag = Some(meta.vault_verification_tag);
                cfg.wrapped_dmk = Some(new_wrapped);
                cfg.wrapped_dmk_recovery = Some(meta.wrapped_dmk_recovery);
                Ok(old_tag)
            })
            .await;
        let old_auto_unlock_tag = match saved {
            Ok(old_tag) => old_tag,
            Err(e) => return IpcResponse::Err(e),
        };
        if let Some(old_tag) = old_auto_unlock_tag {
            best_effort_delete_device_key(state, &old_tag).await;
        }

        state.set_master_key(Some(dmk)).await;
        state.set_sync_state(SyncState::Connecting);
        IpcResponse::Ok("Vault recovered and unlocked successfully".to_string())
    }

    async fn handle_initialize_vault_with_config(
        state: &Arc<DaemonSharedState>,
        mut req: InitVaultRequest,
    ) -> IpcResponse {
        let _init_guard = state.vault_init_lock.lock().await;

        if state.daemon_config.read().await.vault_initialized {
            req.password.zeroize();
            return IpcResponse::Err("Vault is already initialized".to_string());
        }

        if req.password.trim().len() < 8 {
            req.password.zeroize();
            return IpcResponse::Err(
                "Master password must be at least 8 characters long".to_string(),
            );
        }

        let clean_subpath = crate::process::get_remote_vault_path(&req.vault_name);
        let v_name = clean_subpath.trim_start_matches("Aksync/").to_string();
        let storage = Self::current_storage(state).await;
        match storage.find_vault(&v_name).await {
            Ok(None) => {}
            Ok(Some(_)) => {
                req.password.zeroize();
                return IpcResponse::Err(
                    "A vault with this name already exists in cloud storage. Please choose a different name or recover the existing vault.".to_string(),
                );
            }
            Err(e) => {
                req.password.zeroize();
                return IpcResponse::Err(e);
            }
        }

        if state.rclone_bin != "true" {
            let storage_id = state.daemon_config.read().await.storage_id.clone();
            if let Err(e) = storage
                .set_aside_leftovers(&v_name, storage_id.as_deref())
                .await
            {
                req.password.zeroize();
                return IpcResponse::Err(e);
            }
        }

        let salt_bytes = KeyDerivation::generate_salt();
        let salt_clone = salt_bytes;
        let pass_clone = req.password.clone();
        let kek_res = tokio::task::spawn_blocking(move || {
            let mut p = pass_clone;
            let res = KeyDerivation::derive_key(&p, &salt_clone);
            p.zeroize();
            res
        })
        .await;
        req.password.zeroize();

        let kek = match kek_res {
            Ok(Ok(k)) => k,
            Ok(Err(e)) => return IpcResponse::Err(format!("Key derivation failed: {e}")),
            Err(e) => return IpcResponse::Err(format!("Task execution failed: {e}")),
        };

        let dmk = KeyDerivation::generate_master_key();

        let wrapped_dmk = match KeyDerivation::wrap_key(&kek, &dmk) {
            Ok(w) => w,
            Err(e) => return IpcResponse::Err(format!("Failed to wrap DMK: {e}")),
        };

        let recovery_key = KeyDerivation::generate_recovery_key();
        let rec_kek = match KeyDerivation::derive_kek_from_recovery(&recovery_key) {
            Ok(k) => k,
            Err(e) => {
                return IpcResponse::Err(format!("Failed to derive KEK from recovery key: {e}"))
            }
        };

        let wrapped_dmk_recovery = match KeyDerivation::wrap_key(&rec_kek, &dmk) {
            Ok(w) => w,
            Err(e) => {
                return IpcResponse::Err(format!("Failed to wrap DMK with recovery key: {e}"))
            }
        };

        let engine = CryptoEngine::from_key(*dmk);
        let v_token = match engine.generate_vault_verification_token() {
            Ok(t) => t,
            Err(e) => return IpcResponse::Err(format!("Failed to generate vault token: {e}")),
        };

        // Before the configuration changes: a late automatic unlock would use the key of the previous vault
        state.auto_unlock.cancel();
        if let Err(e) = Self::forget_previous_sync(state).await {
            return IpcResponse::Err(e);
        }

        // From here on a failure must take the metadata back: the recovery key was never shown, so the vault
        // could not be recovered and would only block its name.
        let meta = CloudVaultMetadata {
            vault_name: v_name.clone(),
            wrapped_dmk_recovery: wrapped_dmk_recovery.clone(),
            vault_verification_tag: v_token.clone(),
        };
        if let Err(e) = storage.upload_metadata(&meta).await {
            storage.discard_metadata(&v_name).await;
            return IpcResponse::Err(format!("Failed to upload cloud vault metadata: {e}"));
        }

        let salt_b64 = base64::engine::general_purpose::STANDARD.encode(salt_bytes);
        let saved = state
            .update_config(|cfg| {
                let old_tag = cfg
                    .wrapped_dmk_device
                    .take()
                    .and_then(|_| cfg.vault_verification_tag.clone());
                cfg.vault_name = v_name.clone();
                cfg.vault_initialized = true;
                cfg.vault_salt_base64 = Some(salt_b64);
                cfg.vault_verification_tag = Some(v_token);
                cfg.wrapped_dmk = Some(wrapped_dmk);
                cfg.wrapped_dmk_recovery = Some(wrapped_dmk_recovery);
                cfg.sync_hidden_files = state.optimizations.sync.default_sync_hidden_files;
                Ok(old_tag)
            })
            .await;
        let old_auto_unlock_tag = match saved {
            Ok(old_tag) => old_tag,
            Err(e) => {
                storage.discard_metadata(&v_name).await;
                return IpcResponse::Err(e);
            }
        };
        if let Some(old_tag) = old_auto_unlock_tag {
            best_effort_delete_device_key(state, &old_tag).await;
        }

        state.set_master_key(None).await;
        state.set_sync_state(SyncState::Locked);

        IpcResponse::Ok(format!(
            "Vault initialized successfully. Recovery Key: {}",
            *recovery_key
        ))
    }

    /// Drops the sync state of a vault used before on this computer, whose files must not look deleted
    async fn forget_previous_sync(state: &Arc<DaemonSharedState>) -> Result<(), String> {
        crate::home_sync::forget_sync_state(&state.target_mount_path)
            .await
            .map_err(|e| format!("Failed to reset the previous sync state: {e}"))
    }

    async fn handle_get_auto_unlock(state: &Arc<DaemonSharedState>) -> IpcResponse {
        let enabled = state
            .daemon_config
            .read()
            .await
            .wrapped_dmk_device
            .is_some();
        let available = crate::device_key_store::check_available(
            &*state.device_key_store,
            state.store_timeouts.availability,
        )
        .await;
        IpcResponse::AutoUnlock(AutoUnlockStatusPayload { enabled, available })
    }

    async fn handle_set_auto_unlock(state: &Arc<DaemonSharedState>, enable: bool) -> IpcResponse {
        let _guard = state.auto_unlock_lock.lock().await;
        if enable {
            enable_auto_unlock(state).await
        } else {
            disable_auto_unlock(state).await
        }
    }

    async fn handle_unlock_vault(
        state: &Arc<DaemonSharedState>,
        mut password: String,
    ) -> IpcResponse {
        let (is_init, salt_opt, wrapped_opt, token_opt) = {
            let cfg = state.daemon_config.read().await;
            (
                cfg.vault_initialized,
                cfg.vault_salt_base64.clone(),
                cfg.wrapped_dmk.clone(),
                cfg.vault_verification_tag.clone(),
            )
        };

        if !is_init || salt_opt.is_none() {
            password.zeroize();
            return IpcResponse::Err("Vault is not initialized".to_string());
        }

        let salt_b64 = salt_opt.unwrap();
        let salt_bytes = match base64::engine::general_purpose::STANDARD.decode(salt_b64.trim()) {
            Ok(b) => b,
            Err(e) => {
                password.zeroize();
                return IpcResponse::Err(format!("Corrupt salt in configuration: {e}"));
            }
        };

        let pass_clone = password.clone();
        let kek_res = tokio::task::spawn_blocking(move || {
            let mut p = pass_clone;
            let res = KeyDerivation::derive_key(&p, &salt_bytes);
            p.zeroize();
            res
        })
        .await;
        password.zeroize();

        let kek = match kek_res {
            Ok(Ok(k)) => k,
            Ok(Err(e)) => {
                return IpcResponse::Err(format!("Key derivation failed: {e}"));
            }
            Err(e) => {
                return IpcResponse::Err(format!("Task execution failed: {e}"));
            }
        };

        let dmk = if let Some(ref w_dmk) = wrapped_opt {
            let dmk = match KeyDerivation::unwrap_key(&kek, w_dmk) {
                Ok(k) => k,
                Err(_) => {
                    return IpcResponse::Err("Invalid master password".to_string());
                }
            };
            match token_opt {
                Some(ref token) => {
                    let engine = CryptoEngine::from_key(*dmk);
                    if !engine.verify_vault_token(token) {
                        return IpcResponse::Err("Invalid master password".to_string());
                    }
                }
                None => {
                    return IpcResponse::Err(
                        "Vault has no verification token (legacy vault); password cannot be verified safely.".to_string(),
                    );
                }
            }
            dmk
        } else {
            // Stage 5 migration: no wrapped DMK present
            match token_opt {
                Some(ref token) => {
                    let engine = CryptoEngine::from_key(*kek);
                    if !engine.verify_vault_token(token) {
                        return IpcResponse::Err("Invalid master password".to_string());
                    }
                }
                None => {
                    return IpcResponse::Err(
                        "Vault has no verification token (legacy vault); password cannot be verified safely.".to_string(),
                    );
                }
            }
            let dmk = kek.clone();
            if let Ok(wrapped) = KeyDerivation::wrap_key(&kek, &dmk) {
                let saved = state
                    .update_config(|cfg| {
                        cfg.wrapped_dmk = Some(wrapped);
                        Ok(())
                    })
                    .await;
                if let Err(e) = saved {
                    warn!("Could not store the wrapped vault key yet: {}", e);
                }
            }
            dmk
        };

        state.auto_unlock.cancel();
        state.set_master_key(Some(dmk)).await;

        let current_sync = state.sync_state.borrow().clone();
        if current_sync == SyncState::Locked {
            state.set_sync_state(SyncState::Connecting);
        }

        IpcResponse::Ok("Vault unlocked successfully".to_string())
    }

    async fn handle_change_passphrase(
        state: &Arc<DaemonSharedState>,
        mut payload: ChangePassphrasePayload,
    ) -> IpcResponse {
        if payload.new_password.trim().len() < 8 {
            payload.current_password.zeroize();
            payload.new_password.zeroize();
            return IpcResponse::Err(
                "New master password must be at least 8 characters long".to_string(),
            );
        }

        let (is_init, salt_opt, wrapped_opt, token_opt) = {
            let cfg = state.daemon_config.read().await;
            (
                cfg.vault_initialized,
                cfg.vault_salt_base64.clone(),
                cfg.wrapped_dmk.clone(),
                cfg.vault_verification_tag.clone(),
            )
        };

        if !is_init || salt_opt.is_none() {
            payload.current_password.zeroize();
            payload.new_password.zeroize();
            return IpcResponse::Err("Vault is not initialized".to_string());
        }

        let old_salt_bytes =
            match base64::engine::general_purpose::STANDARD.decode(salt_opt.unwrap().trim()) {
                Ok(b) => b,
                Err(e) => {
                    payload.current_password.zeroize();
                    payload.new_password.zeroize();
                    return IpcResponse::Err(format!("Corrupt salt in configuration: {e}"));
                }
            };

        let cur_pass = payload.current_password.clone();
        let old_kek_res = tokio::task::spawn_blocking(move || {
            let mut p = cur_pass;
            let res = KeyDerivation::derive_key(&p, &old_salt_bytes);
            p.zeroize();
            res
        })
        .await;
        payload.current_password.zeroize();

        let old_kek = match old_kek_res {
            Ok(Ok(k)) => k,
            _ => {
                payload.new_password.zeroize();
                return IpcResponse::Err("Invalid current master password".to_string());
            }
        };

        let dmk = if let Some(ref w_dmk) = wrapped_opt {
            let dmk = match KeyDerivation::unwrap_key(&old_kek, w_dmk) {
                Ok(k) => k,
                Err(_) => {
                    payload.new_password.zeroize();
                    return IpcResponse::Err("Invalid current master password".to_string());
                }
            };
            match token_opt {
                Some(ref token) => {
                    let engine = CryptoEngine::from_key(*dmk);
                    if !engine.verify_vault_token(token) {
                        payload.new_password.zeroize();
                        return IpcResponse::Err("Invalid current master password".to_string());
                    }
                }
                None => {
                    payload.new_password.zeroize();
                    return IpcResponse::Err(
                        "Vault has no verification token (legacy vault); password cannot be verified safely.".to_string(),
                    );
                }
            }
            dmk
        } else {
            match token_opt {
                Some(ref token) => {
                    let engine = CryptoEngine::from_key(*old_kek);
                    if !engine.verify_vault_token(token) {
                        payload.new_password.zeroize();
                        return IpcResponse::Err("Invalid current master password".to_string());
                    }
                }
                None => {
                    payload.new_password.zeroize();
                    return IpcResponse::Err(
                        "Vault has no verification token (legacy vault); password cannot be verified safely.".to_string(),
                    );
                }
            }
            old_kek.clone()
        };

        let new_salt_bytes = KeyDerivation::generate_salt();
        let new_salt_clone = new_salt_bytes;
        let new_pass = payload.new_password.clone();
        let new_kek_res = tokio::task::spawn_blocking(move || {
            let mut p = new_pass;
            let res = KeyDerivation::derive_key(&p, &new_salt_clone);
            p.zeroize();
            res
        })
        .await;
        payload.new_password.zeroize();

        let new_kek = match new_kek_res {
            Ok(Ok(k)) => k,
            Ok(Err(e)) => return IpcResponse::Err(format!("Key derivation failed: {e}")),
            Err(e) => return IpcResponse::Err(format!("Task execution failed: {e}")),
        };

        let new_wrapped = match KeyDerivation::wrap_key(&new_kek, &dmk) {
            Ok(w) => w,
            Err(e) => return IpcResponse::Err(format!("Failed to wrap DMK: {e}")),
        };

        let new_salt_b64 = base64::engine::general_purpose::STANDARD.encode(new_salt_bytes);
        // The key itself and the copy in the cloud, which only the recovery key opens, stay the same
        let saved = state
            .update_config(|cfg| {
                cfg.vault_salt_base64 = Some(new_salt_b64);
                cfg.wrapped_dmk = Some(new_wrapped);
                Ok(())
            })
            .await;
        if let Err(e) = saved {
            return IpcResponse::Err(e);
        }

        IpcResponse::Ok("Master passphrase changed successfully".to_string())
    }

    async fn handle_recover_vault(
        state: &Arc<DaemonSharedState>,
        mut payload: RecoverVaultPayload,
    ) -> IpcResponse {
        if payload.new_password.trim().len() < 8 {
            payload.recovery_key.zeroize();
            payload.new_password.zeroize();
            return IpcResponse::Err(
                "New master password must be at least 8 characters long".to_string(),
            );
        }

        let (is_init, wrapped_recovery_opt, token_opt) = {
            let cfg = state.daemon_config.read().await;
            (
                cfg.vault_initialized,
                cfg.wrapped_dmk_recovery.clone(),
                cfg.vault_verification_tag.clone(),
            )
        };

        if !is_init {
            payload.recovery_key.zeroize();
            payload.new_password.zeroize();
            return IpcResponse::Err("Vault is not initialized".to_string());
        }

        let wrapped_recovery = match wrapped_recovery_opt {
            Some(w) => w,
            None => {
                payload.recovery_key.zeroize();
                payload.new_password.zeroize();
                return IpcResponse::Err("No recovery key configured for this vault".to_string());
            }
        };

        let rec_kek = match KeyDerivation::derive_kek_from_recovery(&payload.recovery_key) {
            Ok(k) => k,
            Err(_) => {
                payload.recovery_key.zeroize();
                payload.new_password.zeroize();
                return IpcResponse::Err("Invalid recovery key".to_string());
            }
        };
        payload.recovery_key.zeroize();

        let dmk = match KeyDerivation::unwrap_key(&rec_kek, &wrapped_recovery) {
            Ok(k) => k,
            Err(_) => {
                payload.new_password.zeroize();
                return IpcResponse::Err("Invalid recovery key".to_string());
            }
        };

        match token_opt {
            Some(ref token) => {
                let engine = CryptoEngine::from_key(*dmk);
                if !engine.verify_vault_token(token) {
                    payload.new_password.zeroize();
                    return IpcResponse::Err("Invalid recovery key".to_string());
                }
            }
            None => {
                payload.new_password.zeroize();
                return IpcResponse::Err(
                    "Vault has no verification token (legacy vault); password cannot be verified safely.".to_string(),
                );
            }
        }

        let new_salt_bytes = KeyDerivation::generate_salt();
        let new_salt_clone = new_salt_bytes;
        let new_pass = payload.new_password.clone();
        let new_kek_res = tokio::task::spawn_blocking(move || {
            let mut p = new_pass;
            let res = KeyDerivation::derive_key(&p, &new_salt_clone);
            p.zeroize();
            res
        })
        .await;
        payload.new_password.zeroize();

        let new_kek = match new_kek_res {
            Ok(Ok(k)) => k,
            Ok(Err(e)) => return IpcResponse::Err(format!("Key derivation failed: {e}")),
            Err(e) => return IpcResponse::Err(format!("Task execution failed: {e}")),
        };

        let new_wrapped = match KeyDerivation::wrap_key(&new_kek, &dmk) {
            Ok(w) => w,
            Err(e) => return IpcResponse::Err(format!("Failed to wrap DMK: {e}")),
        };

        let new_salt_b64 = base64::engine::general_purpose::STANDARD.encode(new_salt_bytes);
        let saved = state
            .update_config(|cfg| {
                cfg.vault_salt_base64 = Some(new_salt_b64);
                cfg.wrapped_dmk = Some(new_wrapped);
                Ok(())
            })
            .await;
        if let Err(e) = saved {
            return IpcResponse::Err(e);
        }

        state.auto_unlock.cancel();
        state.set_master_key(Some(dmk)).await;

        let current_sync = state.sync_state.borrow().clone();
        if current_sync == SyncState::Locked {
            state.set_sync_state(SyncState::Connecting);
        }

        IpcResponse::Ok("Vault recovered and passphrase updated successfully".to_string())
    }

    async fn list_available_rclone_remotes(rclone_bin: &str) -> Vec<String> {
        if rclone_bin == "true" {
            return Vec::new();
        }
        let mut cmd = Command::new(rclone_bin);
        cmd.arg("listremotes")
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true);
        if let Ok(Ok(out)) =
            tokio::time::timeout(std::time::Duration::from_secs(5), cmd.output()).await
        {
            if out.status.success() {
                let stdout = String::from_utf8_lossy(&out.stdout);
                let remotes: Vec<String> = stdout
                    .lines()
                    .map(|l| l.trim().trim_end_matches(':').to_string())
                    .filter(|l| !l.is_empty())
                    .collect();
                if !remotes.is_empty() {
                    return remotes;
                }
            }
        }
        let conf_path = crate::config::resolve_rclone_config_path(rclone_bin).await;
        std::fs::read_to_string(conf_path)
            .map(|c| crate::config::parse_rclone_remote_names(&c))
            .unwrap_or_default()
    }

    async fn handle_get_cloud_provider_status(state: &Arc<DaemonSharedState>) -> IpcResponse {
        let (configured, provider, display_name, remote_name, root_prefix) = {
            let cfg = state.daemon_config.read().await;
            (
                cfg.rclone_configured,
                cfg.cloud_provider.clone(),
                crate::config::get_provider_display_name_for_config(&cfg),
                cfg.rclone_remote.clone(),
                cfg.rclone_root_prefix.clone(),
            )
        };
        let available_rclone_remotes = Self::list_available_rclone_remotes(&state.rclone_bin).await;
        IpcResponse::CloudProviderStatus(CloudProviderStatusPayload {
            configured,
            provider,
            provider_display_name: display_name,
            remote_name,
            root_prefix,
            available_rclone_remotes,
        })
    }

    async fn obscure_password_via_stdin(
        rclone_bin: &str,
        password: &str,
    ) -> Result<zeroize::Zeroizing<String>, String> {
        let mut child = Command::new(rclone_bin)
            .arg("obscure")
            .arg("-")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("Failed to spawn rclone obscure: {e}"))?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(password.as_bytes())
                .await
                .map_err(|e| format!("Failed to write password to rclone obscure: {e}"))?;
            stdin
                .flush()
                .await
                .map_err(|e| format!("Failed to flush rclone obscure stdin: {e}"))?;
            drop(stdin);
        }

        let output =
            tokio::time::timeout(std::time::Duration::from_secs(10), child.wait_with_output())
                .await
                .map_err(|_| "Timed out waiting for rclone obscure".to_string())?
                .map_err(|e| format!("Failed reading rclone obscure output: {e}"))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("rclone obscure failed: {}", stderr.trim()));
        }

        let obscured =
            zeroize::Zeroizing::new(String::from_utf8_lossy(&output.stdout).trim().to_string());
        if obscured.is_empty() {
            return Err("rclone obscure returned an empty token".to_string());
        }
        Ok(obscured)
    }

    async fn verify_rclone_connectivity(
        rclone_bin: &str,
        config: Option<&StagedRcloneConfig>,
        target_root: &str,
    ) -> Result<(), String> {
        let mut cmd = Command::new(rclone_bin);
        if let Some(config) = config {
            cmd.arg("--config").arg(&config.path);
        }
        cmd.arg("lsf")
            .arg("--max-depth")
            .arg("1")
            .arg(target_root)
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true);
        match tokio::time::timeout(std::time::Duration::from_secs(15), cmd.output()).await {
            Ok(Ok(out)) if out.status.success() => Ok(()),
            Ok(Ok(out)) => {
                let stderr = String::from_utf8_lossy(&out.stderr);
                let msg = stderr.trim();
                if msg.is_empty() {
                    Err(format!(
                        "Connectivity check failed for '{}' (exit code {:?})",
                        target_root,
                        out.status.code()
                    ))
                } else {
                    Err(format!("Connectivity check failed: {msg}"))
                }
            }
            Ok(Err(e)) => Err(format!("Failed to execute rclone binary: {e}")),
            Err(_) => Err(format!(
                "Connectivity check timed out after 15s for '{}'",
                target_root
            )),
        }
    }

    fn validate_no_ini_breaks(label: &str, value: &str) -> Result<(), String> {
        if value.contains('\n') || value.contains('\r') || value.contains('\0') {
            return Err(format!("{label} cannot contain newline or NUL characters"));
        }
        Ok(())
    }

    async fn handle_configure_cloud_provider(
        state: &Arc<DaemonSharedState>,
        req: &mut CloudProviderConfigRequest,
    ) -> IpcResponse {
        // Only one at a time: it replaces rclone's configuration and may move the vault
        let _guard = state.vault_init_lock.lock().await;
        let result = match Self::requested_remote_name(req) {
            Ok(remote) => Self::configure_cloud_provider_inner(state, req, &remote).await,
            Err(e) => Err(e),
        };
        req.scrub_secrets();
        match result {
            Ok(msg) => IpcResponse::Ok(msg),
            Err(err) => IpcResponse::Err(err),
        }
    }

    /// Returns the rclone remote to use for a provider: the requested one, or AkSync's own by default
    fn requested_remote_name(req: &CloudProviderConfigRequest) -> Result<String, String> {
        let requested = req
            .remote_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let provider = req.provider.trim().to_ascii_lowercase();
        match requested {
            Some(name) => crate::config::validate_remote_name(name),
            None if provider == "existing" => {
                Err("Please select an existing rclone remote".to_string())
            }
            None => crate::config::validate_remote_name(&format!("aksync_{provider}")),
        }
    }

    /// Makes sure the configured vault can be used on another storage location before switching to it. `identity` is
    /// the known identity of its root.
    async fn prepare_vault_on(
        storage: &CloudStorage,
        cfg: &DaemonConfig,
        identity: Option<&VaultIdentity>,
    ) -> Result<(), String> {
        let different = || {
            format!(
                "The new storage already contains a different vault named '{}'",
                cfg.vault_name
            )
        };
        match storage.find_vault(&cfg.vault_name).await? {
            Some(meta)
                if Some(&meta.vault_verification_tag) == cfg.vault_verification_tag.as_ref() => {}
            Some(_) => return Err(different()),
            // An empty location: without the metadata the recovery key could not open the vault there
            None => match (&cfg.wrapped_dmk_recovery, &cfg.vault_verification_tag) {
                (Some(wrapped), Some(tag)) => {
                    storage
                        .upload_metadata(&CloudVaultMetadata {
                            vault_name: cfg.vault_name.clone(),
                            wrapped_dmk_recovery: wrapped.clone(),
                            vault_verification_tag: tag.clone(),
                        })
                        .await?;
                }
                _ => return Ok(()),
            },
        }

        let Some(identity) = identity else {
            return Ok(());
        };
        let failed = |e| format!("Could not check cloud storage for an existing vault: {e}");
        if storage
            .stored_identity(&cfg.vault_name)
            .await
            .map_err(failed)?
            .is_some()
        {
            let content = storage.fetch_identity(&cfg.vault_name).await;
            return if content.map_err(failed)? == identity.content() {
                Ok(())
            } else {
                Err(different())
            };
        }
        let vault_path = crate::process::get_remote_vault_path(&cfg.vault_name);
        let entries = storage.list(&vault_path, false).await.map_err(failed)?;
        if entries.iter().any(|e| mycloud_crypto::looks_encrypted(e)) {
            // With the vault key, the next start finds out whether the identity fits to these names
            return Ok(());
        }
        storage
            .upload_identity(&cfg.vault_name, identity)
            .await
            .map_err(|e| format!("Failed to upload the vault identity: {e}"))
    }

    /// Returns true if `new` is certainly the storage that is configured now, so that everything can stay as it is.
    async fn is_same_storage(
        cfg: &DaemonConfig,
        new: &CloudStorage,
        old_conf: &str,
        new_conf: &str,
    ) -> bool {
        if cfg.rclone_remote != new.remote || cfg.rclone_root_prefix != new.root_prefix {
            return false;
        }
        if crate::config::is_same_storage_section(old_conf, new_conf, &new.remote) {
            return true;
        }
        // After a new login only the cloud can tell whether it is still the same account
        match (
            VaultIdentity::known(cfg),
            new.stored_identity(&cfg.vault_name).await,
        ) {
            (Some(known), Ok(Some(stored))) => known.is_same_file(&stored),
            _ => false,
        }
    }

    /// Finds the files that would be missing after a switch: written directly into the vault or into the cloud
    /// drive, and not uploaded yet. Files of synced folders are uploaded again from there.
    async fn files_left_behind(
        state: &DaemonSharedState,
        cfg: &DaemonConfig,
    ) -> Result<LeftFiles, String> {
        let storage_id = cfg.storage_id.as_deref();
        let failed = |e| format!("Could not check for files that are not uploaded: {e}");
        let vault_notes = Self::storage_of(state, cfg)
            .vault_cache_notes(&cfg.vault_name, storage_id)
            .await
            .map_err(failed)?;
        let vault_cache = crate::process::vault_cache_dir(storage_id);
        let cloud_cache = crate::process::cloud_place_cache_dir(storage_id);
        let (vault, cfg) = (state.target_mount_path.clone(), cfg.clone());
        let find = move || -> std::io::Result<LeftFiles> {
            let mut left = LeftFiles::default();
            if let Some(cache) = vault_cache {
                let synced = crate::home_sync::uploads_from_synced_folders(&vault, &cfg);
                let mut uploads = std::collections::BTreeSet::new();
                for notes in &vault_notes {
                    uploads.append(&mut crate::process::cached_uploads(notes)?);
                }
                uploads.retain(|path| {
                    let name = path
                        .rsplit_once('/')
                        .map_or(path.as_str(), |(_, name)| name);
                    !crate::home_sync::is_vault_marker(name) && !synced.contains(path)
                });
                if !uploads.is_empty() {
                    left.count += uploads.len();
                    left.caches.push(cache);
                }
            }
            let uploads = crate::process::cached_uploads(&cloud_cache.join("vfsMeta"))?;
            if !uploads.is_empty() {
                left.count += uploads.len();
                left.caches.push(cloud_cache);
            }
            Ok(left)
        };
        tokio::task::spawn_blocking(find)
            .await
            .unwrap_or_else(|e| Err(std::io::Error::other(e)))
            .map_err(failed)
    }

    /// Refuses to leave a storage that still answers before it has all files. Returns the files that are left behind
    /// if it does not answer any more.
    async fn check_files_left_behind(
        state: &DaemonSharedState,
        cfg: &DaemonConfig,
    ) -> Result<LeftFiles, String> {
        let left = Self::files_left_behind(state, cfg).await?;
        if left.count > 0 && Self::storage_of(state, cfg).answers(&cfg.vault_name).await {
            return Err(format!(
                "{} files are not uploaded to the current storage yet. Wait until the upload is finished, or move \
                 these files out of the vault, and try again",
                left.count
            ));
        }
        Ok(left)
    }

    /// Stops the vault and everything that works with the current storage, forgets what was synced with it, and only
    /// then saves the new storage with `commit`. A file that is missing in the new storage was never deleted there.
    ///
    /// Whatever step this ends at, the old state of the sync is never used with the new storage.
    async fn switch_storage(
        state: &Arc<DaemonSharedState>,
        cfg: &DaemonConfig,
        commit: impl AsyncFnOnce() -> Result<(), String>,
    ) -> Result<LeftFiles, String> {
        state.auto_unlock.cancel();
        state.set_master_key(None).await;
        state.set_sync_state(SyncState::Locked);
        crate::home_sync::cancel_active_home_sync();
        let deadline = tokio::time::Instant::now() + SWITCH_STOP_LIMIT;
        // As long as this is held, the supervisor starts nothing, even if the vault is unlocked now
        let _services = loop {
            let stopped = async {
                let services = state.services_lock.lock().await;
                let is_running = state.has_services.load(Ordering::SeqCst)
                    || state.fuse_pid.read().await.is_some()
                    || state.rclone_pid.read().await.is_some();
                (!is_running).then_some(services)
            };
            if let Ok(Some(services)) = tokio::time::timeout_at(deadline, stopped).await {
                break services;
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(
                    "The vault could not be stopped, so the storage was not changed. Try again"
                        .to_string(),
                );
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        };
        // Files may have been written until the vault was stopped
        let left = if state.rclone_bin == "true" {
            LeftFiles::default()
        } else {
            Self::check_files_left_behind(state, cfg).await?
        };
        Self::forget_previous_sync(state).await?;
        commit().await?;
        Ok(left)
    }

    async fn configure_cloud_provider_inner(
        state: &Arc<DaemonSharedState>,
        req: &CloudProviderConfigRequest,
        remote_name: &str,
    ) -> Result<String, String> {
        let remote_name = remote_name.to_string();
        let provider = req.provider.trim().to_ascii_lowercase();
        let is_oauth = matches!(
            provider.as_str(),
            "drive" | "onedrive" | "dropbox" | "pcloud" | "box"
        );
        if !is_oauth && provider != "s3" && provider != "webdav" && provider != "existing" {
            return Err(format!(
                "Unsupported cloud provider '{}'",
                req.provider.trim()
            ));
        }

        let root_prefix =
            crate::config::validate_root_prefix(req.root_prefix.as_deref(), provider == "s3")?;

        let old_cfg = state.daemon_config.read().await.clone();
        let (existing_drive_cid, existing_drive_cs) =
            (&old_cfg.custom_client_id, &old_cfg.custom_client_secret);
        let uses_rclone = state.rclone_bin != "true";
        if uses_rclone {
            crate::process::check_rclone_version(&state.rclone_bin).await?;
        }
        let is_elsewhere =
            old_cfg.rclone_remote != remote_name || old_cfg.rclone_root_prefix != root_prefix;
        if old_cfg.vault_initialized && uses_rclone && is_elsewhere {
            // Before the user logs in for nothing
            Self::check_files_left_behind(state, &old_cfg).await?;
        }

        let conf_path = crate::config::resolve_rclone_config_path(&state.rclone_bin).await;
        let staged_conf = if uses_rclone && provider != "existing" {
            let content = crate::config::read_rclone_conf(&conf_path)?;
            Some(StagedRcloneConfig::new(&content)?)
        } else {
            None
        };

        let effective_provider: String;

        if is_oauth {
            let cid = match req.client_id.as_deref() {
                Some(v) => v.trim().to_string(),
                None if provider == "drive" => existing_drive_cid
                    .as_deref()
                    .unwrap_or("")
                    .trim()
                    .to_string(),
                None => String::new(),
            };
            let cs = zeroize::Zeroizing::new(match req.client_secret.as_deref() {
                Some(v) => v.trim().to_string(),
                None if provider == "drive" => existing_drive_cs
                    .as_deref()
                    .unwrap_or("")
                    .trim()
                    .to_string(),
                None => String::new(),
            });
            Self::validate_no_ini_breaks("Client ID", &cid)?;
            Self::validate_no_ini_breaks("Client Secret", &cs)?;

            if let Some(staged) = &staged_conf {
                crate::process::cleanup_stale_rclone_oauth();
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;

                info!(
                    "Triggering rclone OAuth for provider '{}' (remote '{}')",
                    provider, remote_name
                );

                let mut cmd = Command::new(&state.rclone_bin);
                cmd.arg("config")
                    .arg("create")
                    .arg(&remote_name)
                    .arg(&provider)
                    .arg("config_is_local")
                    .arg("true")
                    .arg("--config")
                    .arg(&staged.path)
                    .stdin(std::process::Stdio::null())
                    .kill_on_drop(true);

                if !cid.is_empty() {
                    cmd.arg("client_id").arg(&cid);
                }
                if !cs.is_empty() {
                    let remote_env_key = format!(
                        "RCLONE_CONFIG_{}_CLIENT_SECRET",
                        remote_name.to_ascii_uppercase().replace('-', "_")
                    );
                    let provider_env_key =
                        format!("RCLONE_{}_CLIENT_SECRET", provider.to_ascii_uppercase());
                    cmd.env(&remote_env_key, cs.as_str());
                    cmd.env(&provider_env_key, cs.as_str());
                }

                let output =
                    tokio::time::timeout(std::time::Duration::from_secs(175), cmd.output())
                        .await
                        .map_err(|_| "OAuth authorization timed out".to_string())?
                        .map_err(|e| format!("Failed to execute rclone binary: {e}"))?;

                if !output.status.success() {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    warn!("rclone config create failed: {}", stderr);
                    return Err(format!("rclone config failed: {}", stderr.trim()));
                }

                // Persist custom OAuth credentials into rclone.conf safely (never via CLI args)
                if !cid.is_empty() || !cs.is_empty() {
                    let cid_opt = if cid.is_empty() {
                        None
                    } else {
                        Some(cid.as_str())
                    };
                    let cs_opt = if cs.is_empty() {
                        None
                    } else {
                        Some(cs.as_str())
                    };
                    crate::config::update_rclone_conf_keys(
                        &staged.path,
                        &remote_name,
                        &[("client_id", cid_opt), ("client_secret", cs_opt)],
                    )?;
                }
            }

            effective_provider = provider.clone();
        } else if provider == "s3" {
            let raw_s3_provider = req
                .s3_provider
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("AWS");
            Self::validate_no_ini_breaks("S3 provider", raw_s3_provider)?;
            let rclone_s3_provider = match raw_s3_provider.to_ascii_lowercase().as_str() {
                "aws" => "AWS",
                "cloudflare" => "Cloudflare",
                "minio" => "Minio",
                "wasabi" => "Wasabi",
                "backblaze" | "other" => "Other",
                _ => raw_s3_provider,
            };

            let endpoint = req.s3_endpoint.as_deref().map(str::trim).unwrap_or("");
            Self::validate_no_ini_breaks("S3 endpoint", endpoint)?;
            if endpoint.chars().any(char::is_whitespace) {
                return Err("Endpoint URL cannot contain whitespace".to_string());
            }
            if !rclone_s3_provider.eq_ignore_ascii_case("AWS") && endpoint.is_empty() {
                return Err("Endpoint URL is required for non-AWS S3 providers".to_string());
            }

            let region_default = if rclone_s3_provider.eq_ignore_ascii_case("Cloudflare") {
                "auto"
            } else {
                ""
            };
            let region = req
                .s3_region
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(region_default);
            Self::validate_no_ini_breaks("S3 region", region)?;

            let access_key = req
                .s3_access_key_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "Access Key ID is required for S3 storage".to_string())?;
            Self::validate_no_ini_breaks("S3 Access Key ID", access_key)?;

            let secret_key = zeroize::Zeroizing::new(
                req.s3_secret_access_key
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "Secret Access Key is required for S3 storage".to_string())?
                    .to_string(),
            );
            Self::validate_no_ini_breaks("S3 Secret Access Key", &secret_key)?;

            if let Some(staged) = &staged_conf {
                let mut entries: Vec<(&str, &str)> = vec![
                    ("type", "s3"),
                    ("provider", rclone_s3_provider),
                    ("env_auth", "false"),
                    ("access_key_id", access_key),
                    ("secret_access_key", secret_key.as_str()),
                ];
                if !region.is_empty() {
                    entries.push(("region", region));
                }
                if !endpoint.is_empty() {
                    entries.push(("endpoint", endpoint));
                }

                crate::config::upsert_rclone_conf_section(&staged.path, &remote_name, &entries)?;
                let target_root =
                    crate::process::format_remote_spec(&remote_name, root_prefix.as_deref(), None);
                Self::verify_rclone_connectivity(&state.rclone_bin, Some(staged), &target_root)
                    .await?;
            }

            effective_provider = "s3".to_string();
        } else if provider == "webdav" {
            let url = req
                .webdav_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "WebDAV URL is required".to_string())?;
            Self::validate_no_ini_breaks("WebDAV URL", url)?;
            if url.chars().any(char::is_whitespace)
                || (!url.starts_with("https://") && !url.starts_with("http://"))
            {
                return Err("WebDAV URL must start with http:// or https://".to_string());
            }

            let vendor_raw = req
                .webdav_vendor
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("other")
                .to_ascii_lowercase();
            let vendor = match vendor_raw.as_str() {
                "nextcloud" => "nextcloud",
                "owncloud" => "owncloud",
                "other" => "other",
                _ => {
                    return Err(
                        "WebDAV vendor must be 'nextcloud', 'owncloud', or 'other'".to_string()
                    )
                }
            };

            let user = req
                .webdav_user
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "Username is required for WebDAV".to_string())?;
            Self::validate_no_ini_breaks("WebDAV username", user)?;

            let pass = zeroize::Zeroizing::new(
                req.webdav_password
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "Password is required for WebDAV".to_string())?
                    .to_string(),
            );
            Self::validate_no_ini_breaks("WebDAV password", &pass)?;

            if let Some(staged) = &staged_conf {
                let obscured = Self::obscure_password_via_stdin(&state.rclone_bin, &pass).await?;

                let entries = [
                    ("type", "webdav"),
                    ("url", url),
                    ("vendor", vendor),
                    ("user", user),
                    ("pass", obscured.as_str()),
                ];
                let write_res =
                    crate::config::upsert_rclone_conf_section(&staged.path, &remote_name, &entries);
                drop(obscured);
                write_res?;

                let target_root =
                    crate::process::format_remote_spec(&remote_name, root_prefix.as_deref(), None);
                Self::verify_rclone_connectivity(&state.rclone_bin, Some(staged), &target_root)
                    .await?;
            }

            effective_provider = "webdav".to_string();
        } else {
            // "existing"
            if state.rclone_bin != "true" {
                let available = Self::list_available_rclone_remotes(&state.rclone_bin).await;
                if !available.iter().any(|r| r == &remote_name) {
                    return Err(format!(
                        "Remote '{remote_name}:' was not found in rclone listremotes"
                    ));
                }
                let target_root =
                    crate::process::format_remote_spec(&remote_name, root_prefix.as_deref(), None);
                Self::verify_rclone_connectivity(&state.rclone_bin, None, &target_root).await?;
                effective_provider = crate::config::get_rclone_remote_type(&remote_name)
                    .unwrap_or_else(|| "custom".to_string());
            } else {
                effective_provider = "custom".to_string();
            }
        }

        // Login tokens may have been renewed since the remote was set up
        let staged_content = match &staged_conf {
            Some(staged) => Some(crate::config::read_rclone_conf(&staged.path)?),
            None => None,
        };
        let new_storage = CloudStorage {
            rclone_bin: state.rclone_bin.clone(),
            config: staged_conf.as_ref().map(|staged| staged.path.clone()),
            remote: remote_name.clone(),
            root_prefix: root_prefix.clone(),
        };
        // The vault may have been mounted for the first time during the login
        let old_cfg = state.daemon_config.read().await.clone();
        let is_switch = old_cfg.vault_initialized && {
            let old_conf = crate::config::read_rclone_conf(&conf_path).unwrap_or_default();
            let new_conf = staged_content.as_ref().unwrap_or(&old_conf);
            !Self::is_same_storage(&old_cfg, &new_storage, &old_conf, new_conf).await
        };
        let mut identity = VaultIdentity::known(&old_cfg).cloned();
        if old_cfg.vault_initialized {
            if is_switch && uses_rclone {
                Self::check_files_left_behind(state, &old_cfg).await?;
                if identity.is_none() {
                    // Not mounted since AkSync keeps a copy. Without one the new storage gets a new identity.
                    let name = &old_cfg.vault_name;
                    let content = Self::storage_of(state, &old_cfg).fetch_identity(name).await;
                    let tag = old_cfg.vault_verification_tag.as_ref();
                    identity = tag
                        .zip(content.ok())
                        .and_then(|(tag, content)| VaultIdentity::new(tag, &content, None));
                }
            }
            // Even with the same remote name this may be another account now, so always check
            Self::prepare_vault_on(&new_storage, &old_cfg, identity.as_ref()).await?;
        }

        let non_empty = |value: &str| Some(value.trim().to_string()).filter(|v| !v.is_empty());
        // From the configuration at that moment, automatic unlock may have been switched on during the checks
        let dropped_auto_unlock_tag = std::sync::Mutex::new(None);
        let save = async || {
            let change = |cfg: &mut DaemonConfig| {
                cfg.rclone_remote = remote_name.clone();
                cfg.cloud_provider = effective_provider.clone();
                cfg.rclone_root_prefix = root_prefix.clone();
                cfg.rclone_configured = true;
                if is_switch {
                    cfg.storage_id = Some(new_storage_id());
                    cfg.vault_identity = identity.map(VaultIdentity::for_new_storage);
                    *dropped_auto_unlock_tag
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()) = cfg
                        .wrapped_dmk_device
                        .take()
                        .and_then(|_| cfg.vault_verification_tag.clone());
                }
                if provider == "drive" {
                    if let Some(ref cid) = req.client_id {
                        cfg.custom_client_id = non_empty(cid);
                    }
                    if let Some(ref cs) = req.client_secret {
                        cfg.custom_client_secret = non_empty(cs);
                    }
                }
                Ok(())
            };
            state.update_config(change).await?;
            // Last: until now the remote is the old storage, for which a new cache and no sync state do no harm
            let Some(content) = &staged_content else {
                return Ok(());
            };
            if let Err(e) =
                crate::config::copy_rclone_conf_section(&conf_path, content, &remote_name)
            {
                let restore = |cfg: &mut DaemonConfig| {
                    *cfg = old_cfg.clone();
                    Ok(())
                };
                if let Err(e) = state.update_config(restore).await {
                    warn!("Could not go back to the previous storage: {}", e);
                }
                return Err(e);
            }
            Ok(())
        };
        let left = if is_switch {
            let left = Self::switch_storage(state, &old_cfg, save).await?;
            let dropped_tag = dropped_auto_unlock_tag
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take();
            if let Some(old_tag) = dropped_tag {
                best_effort_delete_device_key(state, &old_tag).await;
            }
            left
        } else {
            save().await?;
            LeftFiles::default()
        };

        let (setup_complete, display_name) = {
            let cfg = state.daemon_config.read().await;
            (
                cfg.is_setup_complete(),
                crate::config::get_provider_display_name_for_config(&cfg),
            )
        };
        info!(
            "Cloud provider '{}' (remote '{}', prefix {:?}) configured successfully",
            display_name, remote_name, root_prefix
        );

        if setup_complete && !is_switch {
            let is_unlocked = state.master_key.read().await.is_some();
            if is_unlocked {
                // Remount, because the running rclone processes still use the old credentials
                state.set_sync_state(SyncState::Connecting);
            } else {
                state.set_sync_state(SyncState::Locked);
            }
        }

        let mut message = format!(
            "Cloud provider '{display_name}' (remote '{remote_name}') configured successfully"
        );
        if let Some(notice) = left.notice() {
            warn!("{}", notice);
            crate::home_sync::send_desktop_notification("AkSync: Files Not Uploaded", &notice);
            message = format!("{message}. {notice}");
        }
        Ok(message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::Duration;

    #[test]
    fn test_sync_state_serialization() {
        let state = SyncState::SetupRequired;
        let serialized = serde_json::to_string(&state).expect("serialize failed");
        assert_eq!(serialized, "\"setup_required\"");

        let deserialized: SyncState =
            serde_json::from_str(&serialized).expect("deserialize failed");
        assert_eq!(deserialized, SyncState::SetupRequired);

        let err_state = SyncState::Error("network connection lost".to_string());
        let err_serialized =
            serde_json::to_string(&err_state).expect("serialize error state failed");
        assert!(err_serialized.contains("network connection lost"));
    }

    #[tokio::test]
    async fn test_ipc_server_roundtrip() {
        let _lock = crate::home_sync::TEST_SYNC_MUTEX.lock().await;
        let temp_sock =
            std::env::temp_dir().join(format!("test_mycloud_{}.sock", std::process::id()));
        let temp_cfg =
            std::env::temp_dir().join(format!("test_mycloud_cfg_{}.toml", std::process::id()));
        let (sync_state_tx, _sync_state_rx) = watch::channel(SyncState::Idle);
        let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
        let (app_shutdown_tx, _app_shutdown_rx) = tokio::sync::mpsc::channel(1);

        let test_daemon_cfg = DaemonConfig {
            rclone_remote: "test_mock_remote".to_string(),
            ..DaemonConfig::default()
        };

        let shared_state = Arc::new(DaemonSharedState {
            sync_state: sync_state_tx,
            rclone_pid: Arc::new(RwLock::new(Some(1234))),
            fuse_pid: Arc::new(RwLock::new(Some(5678))),
            raw_mount_path: Arc::new(RwLock::new(PathBuf::from("/tmp/raw"))),
            target_mount_path: PathBuf::from("/tmp/target"),
            config_path: temp_cfg.clone(),
            daemon_config: Arc::new(RwLock::new(test_daemon_cfg)),
            shutdown_sender: app_shutdown_tx,
            rclone_stats: Arc::new(RwLock::new(TransferStatsPayload::default())),
            rclone_bin: "true".to_string(),
            master_key: Arc::new(RwLock::new(None)),
            vault_init_lock: tokio::sync::Mutex::new(()),
            services_lock: tokio::sync::Mutex::new(()),
            has_services: AtomicBool::new(false),
            shutting_down: AtomicBool::new(false),
            places_changed: Arc::new(tokio::sync::Notify::new()),
            device_key_store: Arc::new(crate::device_key_store::UnavailableDeviceKeyStore),
            store_timeouts: crate::device_key_store::StoreTimeouts::default(),
            auto_unlock: crate::device_key_store::AutoUnlockState::default(),
            auto_unlock_lock: tokio::sync::Mutex::new(()),
            socket: std::sync::Mutex::default(),
            sync_status: crate::home_sync::SyncStatusBoard::default(),
            optimizations: crate::config::OptimizationConfig::default(),
            rc_addr: "127.0.0.1:5572".to_string(),
            rc_user: "mycloud".to_string(),
            rc_pass: "testpass".to_string(),
        });

        let server = IpcServer::new(temp_sock.clone(), Arc::clone(&shared_state));
        let server_shutdown_rx = shutdown_tx.subscribe();
        let server_handle = tokio::spawn(async move {
            server.run(server_shutdown_rx).await.unwrap();
        });

        // Give the listener a moment to bind
        tokio::time::sleep(Duration::from_millis(100)).await;

        let mut client = UnixStream::connect(&temp_sock)
            .await
            .expect("failed to connect to socket");
        let (reader, mut writer) = client.split();
        let mut buf_reader = BufReader::new(reader);

        // Send CheckSetupStatus command
        let req = serde_json::to_string(&IpcCommand::CheckSetupStatus).unwrap() + "\n";
        writer.write_all(req.as_bytes()).await.unwrap();
        writer.flush().await.unwrap();

        let mut response_line = String::new();
        buf_reader.read_line(&mut response_line).await.unwrap();
        let resp: IpcResponse = serde_json::from_str(response_line.trim()).unwrap();

        match resp {
            IpcResponse::SetupStatus(payload) => {
                assert!(!payload.is_complete);
                assert!(!payload.rclone_configured);
                assert!(!payload.vault_initialized);
            }
            _ => panic!("Unexpected response: {:?}", resp),
        }

        // Send InitializeVault command
        let init_req =
            serde_json::to_string(&IpcCommand::InitializeVaultWithConfig(InitVaultRequest {
                vault_name: "Vault".to_string(),
                password: "supersecret123".to_string(),
            }))
            .unwrap()
                + "\n";
        writer.write_all(init_req.as_bytes()).await.unwrap();
        writer.flush().await.unwrap();

        response_line.clear();
        buf_reader.read_line(&mut response_line).await.unwrap();
        let init_resp: IpcResponse = serde_json::from_str(response_line.trim()).unwrap();
        match init_resp {
            IpcResponse::Ok(msg) => assert!(msg.contains("Vault initialized")),
            _ => panic!("Expected Ok response, got {:?}", init_resp),
        }

        // Verify master key is cleared on initialization (vault remains Locked until unlocked)
        assert!(shared_state.master_key.read().await.is_none());

        // Check socket permissions (0o600)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = std::fs::metadata(&temp_sock).expect("socket metadata");
            let mode = meta.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "Socket permissions should be 0600");
        }

        // Test 1: Re-initialization attempt should be rejected
        let reinit_req =
            serde_json::to_string(&IpcCommand::InitializeVaultWithConfig(InitVaultRequest {
                vault_name: "Vault".to_string(),
                password: "anothertoken123".to_string(),
            }))
            .unwrap()
                + "\n";
        writer.write_all(reinit_req.as_bytes()).await.unwrap();
        writer.flush().await.unwrap();

        response_line.clear();
        buf_reader.read_line(&mut response_line).await.unwrap();
        let reinit_resp: IpcResponse = serde_json::from_str(response_line.trim()).unwrap();
        match reinit_resp {
            IpcResponse::Err(msg) => assert!(msg.contains("already initialized")),
            _ => panic!("Expected Err for re-initialization, got {:?}", reinit_resp),
        }

        // Test 2: Unlock with WRONG password should be rejected
        let bad_unlock_req =
            serde_json::to_string(&IpcCommand::UnlockVault("wrong_pass_here".to_string())).unwrap()
                + "\n";
        writer.write_all(bad_unlock_req.as_bytes()).await.unwrap();
        writer.flush().await.unwrap();

        response_line.clear();
        buf_reader.read_line(&mut response_line).await.unwrap();
        let bad_unlock_resp: IpcResponse = serde_json::from_str(response_line.trim()).unwrap();
        match bad_unlock_resp {
            IpcResponse::Err(msg) => assert!(msg.contains("Invalid master password")),
            _ => panic!("Expected Err for wrong password, got {:?}", bad_unlock_resp),
        }

        // Test 3: Unlock with CORRECT password succeeds
        let unlock_req =
            serde_json::to_string(&IpcCommand::UnlockVault("supersecret123".to_string())).unwrap()
                + "\n";
        writer.write_all(unlock_req.as_bytes()).await.unwrap();
        writer.flush().await.unwrap();

        response_line.clear();
        buf_reader.read_line(&mut response_line).await.unwrap();
        let unlock_resp: IpcResponse = serde_json::from_str(response_line.trim()).unwrap();
        match unlock_resp {
            IpcResponse::Ok(msg) => assert!(msg.contains("Vault unlocked")),
            _ => panic!("Expected Ok response, got {:?}", unlock_resp),
        }

        assert!(shared_state.master_key.read().await.is_some());

        // Test 4: State guards under Locked/Error states
        let _ = shared_state.sync_state.send(SyncState::Locked);
        let trigger_req = serde_json::to_string(&IpcCommand::TriggerSync).unwrap() + "\n";
        writer.write_all(trigger_req.as_bytes()).await.unwrap();
        writer.flush().await.unwrap();

        response_line.clear();
        buf_reader.read_line(&mut response_line).await.unwrap();
        let trigger_resp: IpcResponse = serde_json::from_str(response_line.trim()).unwrap();
        match trigger_resp {
            IpcResponse::Err(msg) => assert!(msg.contains("Cannot trigger sync")),
            _ => panic!(
                "Expected Err for TriggerSync while locked, got {:?}",
                trigger_resp
            ),
        }

        // Test 5: Custom Google Drive API Credentials Roundtrip
        {
            let mut cfg = shared_state.daemon_config.write().await;
            cfg.custom_client_id = Some("custom-id-123.apps.googleusercontent.com".to_string());
            cfg.custom_client_secret = Some("custom-secret-abc".to_string());
        }

        let get_creds_req =
            serde_json::to_string(&IpcCommand::GetDriveApiCredentials).unwrap() + "\n";
        writer.write_all(get_creds_req.as_bytes()).await.unwrap();
        writer.flush().await.unwrap();

        response_line.clear();
        buf_reader.read_line(&mut response_line).await.unwrap();
        let get_creds_resp: IpcResponse = serde_json::from_str(response_line.trim()).unwrap();
        match get_creds_resp {
            IpcResponse::DriveApiCredentials(creds) => {
                assert_eq!(creds.client_id, "custom-id-123.apps.googleusercontent.com");
                assert_eq!(creds.client_secret, "custom-secret-abc");
            }
            _ => panic!(
                "Expected DriveApiCredentials response, got {:?}",
                get_creds_resp
            ),
        }

        // Test 6: Storage Safety Settings & Trash Stats / EmptyTrash Roundtrip
        let set_safety_cmd = IpcCommand::SetStorageSafetySettings(StorageSafetySettingsPayload {
            trash_retention_days: 14,
            trash_max_size_mb: 2048,
            max_delete_threshold: 50,
        });
        let set_safety_req = serde_json::to_string(&set_safety_cmd).unwrap() + "\n";
        writer.write_all(set_safety_req.as_bytes()).await.unwrap();
        writer.flush().await.unwrap();

        response_line.clear();
        buf_reader.read_line(&mut response_line).await.unwrap();
        let set_safety_resp: IpcResponse = serde_json::from_str(response_line.trim()).unwrap();
        match set_safety_resp {
            IpcResponse::Ok(msg) => assert!(msg.contains("Storage safety settings saved")),
            _ => panic!(
                "Expected Ok for SetStorageSafetySettings, got {:?}",
                set_safety_resp
            ),
        }

        let get_safety_req =
            serde_json::to_string(&IpcCommand::GetStorageSafetySettings).unwrap() + "\n";
        writer.write_all(get_safety_req.as_bytes()).await.unwrap();
        writer.flush().await.unwrap();

        response_line.clear();
        buf_reader.read_line(&mut response_line).await.unwrap();
        let get_safety_resp: IpcResponse = serde_json::from_str(response_line.trim()).unwrap();
        match get_safety_resp {
            IpcResponse::StorageSafetySettings(payload) => {
                assert_eq!(payload.trash_retention_days, 14);
                assert_eq!(payload.trash_max_size_mb, 2048);
                assert_eq!(payload.max_delete_threshold, 50);
            }
            _ => panic!("Expected StorageSafetySettings, got {:?}", get_safety_resp),
        }

        let bad_safety_cmd = IpcCommand::SetStorageSafetySettings(StorageSafetySettingsPayload {
            trash_retention_days: 9999,
            trash_max_size_mb: 2048,
            max_delete_threshold: 50,
        });
        let bad_safety_req = serde_json::to_string(&bad_safety_cmd).unwrap() + "\n";
        writer.write_all(bad_safety_req.as_bytes()).await.unwrap();
        writer.flush().await.unwrap();

        response_line.clear();
        buf_reader.read_line(&mut response_line).await.unwrap();
        let bad_safety_resp: IpcResponse = serde_json::from_str(response_line.trim()).unwrap();
        match bad_safety_resp {
            IpcResponse::Err(msg) => assert!(msg.contains("3650")),
            _ => panic!(
                "Expected Err for invalid retention_days, got {:?}",
                bad_safety_resp
            ),
        }

        // Test 7: Network & Bandwidth Settings Roundtrip
        let set_net_cmd = IpcCommand::SetNetworkSettings {
            upload_limit_kbps: 512,
            download_limit_kbps: 2048,
            pause_on_metered: true,
        };
        let set_net_req = serde_json::to_string(&set_net_cmd).unwrap() + "\n";
        writer.write_all(set_net_req.as_bytes()).await.unwrap();
        writer.flush().await.unwrap();

        response_line.clear();
        buf_reader.read_line(&mut response_line).await.unwrap();
        let set_net_resp: IpcResponse = serde_json::from_str(response_line.trim()).unwrap();
        match set_net_resp {
            IpcResponse::Ok(msg) => assert!(msg.contains("Network settings saved")),
            _ => panic!("Expected Ok for SetNetworkSettings, got {:?}", set_net_resp),
        }

        let get_net_req = serde_json::to_string(&IpcCommand::GetNetworkSettings).unwrap() + "\n";
        writer.write_all(get_net_req.as_bytes()).await.unwrap();
        writer.flush().await.unwrap();

        response_line.clear();
        buf_reader.read_line(&mut response_line).await.unwrap();
        let get_net_resp: IpcResponse = serde_json::from_str(response_line.trim()).unwrap();
        match get_net_resp {
            IpcResponse::NetworkSettings(payload) => {
                assert_eq!(payload.upload_limit_kbps, 512);
                assert_eq!(payload.download_limit_kbps, 2048);
                assert!(payload.pause_on_metered);
            }
            _ => panic!("Expected NetworkSettings, got {:?}", get_net_resp),
        }

        let bad_net_cmd = IpcCommand::SetNetworkSettings {
            upload_limit_kbps: 99_999_999,
            download_limit_kbps: 0,
            pause_on_metered: false,
        };
        let bad_net_req = serde_json::to_string(&bad_net_cmd).unwrap() + "\n";
        writer.write_all(bad_net_req.as_bytes()).await.unwrap();
        writer.flush().await.unwrap();

        response_line.clear();
        buf_reader.read_line(&mut response_line).await.unwrap();
        let bad_net_resp: IpcResponse = serde_json::from_str(response_line.trim()).unwrap();
        match bad_net_resp {
            IpcResponse::Err(msg) => assert!(msg.contains("10485760")),
            _ => panic!(
                "Expected Err for out-of-bounds bandwidth limit, got {:?}",
                bad_net_resp
            ),
        }

        // Clean up
        let _ = shutdown_tx.send(());
        let _ = server_handle.await;
        let _ = std::fs::remove_file(&temp_sock);
        let _ = std::fs::remove_file(&temp_cfg);
    }

    #[tokio::test]
    async fn test_ipc_passphrase_change_and_recovery() {
        let _lock = crate::home_sync::TEST_SYNC_MUTEX.lock().await;
        use std::time::Duration;

        let temp_sock =
            std::env::temp_dir().join(format!("mycloud_ipc_test2_{}.sock", std::process::id()));
        let temp_cfg =
            std::env::temp_dir().join(format!("mycloud_cfg_test2_{}.toml", std::process::id()));
        let (sync_state_tx, _sync_state_rx) = watch::channel(SyncState::SetupRequired);
        let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
        let (app_shutdown_tx, _app_shutdown_rx) = tokio::sync::mpsc::channel(1);

        let test_daemon_cfg = DaemonConfig {
            rclone_configured: true,
            ..DaemonConfig::default()
        };

        let shared_state = Arc::new(DaemonSharedState {
            sync_state: sync_state_tx,
            rclone_pid: Arc::new(RwLock::new(Some(1234))),
            fuse_pid: Arc::new(RwLock::new(Some(5678))),
            raw_mount_path: Arc::new(RwLock::new(PathBuf::from("/tmp/raw"))),
            target_mount_path: PathBuf::from("/tmp/target"),
            config_path: temp_cfg.clone(),
            daemon_config: Arc::new(RwLock::new(test_daemon_cfg)),
            shutdown_sender: app_shutdown_tx,
            rclone_stats: Arc::new(RwLock::new(TransferStatsPayload::default())),
            rclone_bin: "true".to_string(),
            master_key: Arc::new(RwLock::new(None)),
            vault_init_lock: tokio::sync::Mutex::new(()),
            services_lock: tokio::sync::Mutex::new(()),
            has_services: AtomicBool::new(false),
            shutting_down: AtomicBool::new(false),
            places_changed: Arc::new(tokio::sync::Notify::new()),
            device_key_store: Arc::new(crate::device_key_store::UnavailableDeviceKeyStore),
            store_timeouts: crate::device_key_store::StoreTimeouts::default(),
            auto_unlock: crate::device_key_store::AutoUnlockState::default(),
            auto_unlock_lock: tokio::sync::Mutex::new(()),
            socket: std::sync::Mutex::default(),
            sync_status: crate::home_sync::SyncStatusBoard::default(),
            optimizations: crate::config::OptimizationConfig::default(),
            rc_addr: "127.0.0.1:5572".to_string(),
            rc_user: "mycloud".to_string(),
            rc_pass: "testpass".to_string(),
        });

        let server = IpcServer::new(temp_sock.clone(), Arc::clone(&shared_state));
        let server_shutdown_rx = shutdown_tx.subscribe();
        let server_handle = tokio::spawn(async move {
            server.run(server_shutdown_rx).await.unwrap();
        });

        tokio::time::sleep(Duration::from_millis(100)).await;

        let mut client = UnixStream::connect(&temp_sock)
            .await
            .expect("failed to connect to socket");
        let (reader, mut writer) = client.split();
        let mut buf_reader = BufReader::new(reader);
        let mut response_line = String::new();

        // 1. Initialize vault and extract Recovery Key
        let init_req =
            serde_json::to_string(&IpcCommand::InitializeVaultWithConfig(InitVaultRequest {
                vault_name: "Vault".to_string(),
                password: "supersecret123".to_string(),
            }))
            .unwrap()
                + "\n";
        writer.write_all(init_req.as_bytes()).await.unwrap();
        writer.flush().await.unwrap();

        response_line.clear();
        buf_reader.read_line(&mut response_line).await.unwrap();
        let init_resp: IpcResponse = serde_json::from_str(response_line.trim()).unwrap();
        let recovery_key = match init_resp {
            IpcResponse::Ok(msg) => {
                assert!(msg.contains("Vault initialized successfully. Recovery Key: "));
                let parts: Vec<&str> = msg.split("Recovery Key: ").collect();
                assert_eq!(parts.len(), 2);
                parts[1].trim().to_string()
            }
            _ => panic!(
                "Expected Ok response from InitializeVault, got {:?}",
                init_resp
            ),
        };
        assert_eq!(recovery_key.len(), 52);
        assert!(shared_state.master_key.read().await.is_none());

        // Unlock vault to load master key into memory
        let unlock_req =
            serde_json::to_string(&IpcCommand::UnlockVault("supersecret123".to_string())).unwrap()
                + "\n";
        writer.write_all(unlock_req.as_bytes()).await.unwrap();
        writer.flush().await.unwrap();

        response_line.clear();
        buf_reader.read_line(&mut response_line).await.unwrap();
        let unlock_resp: IpcResponse = serde_json::from_str(response_line.trim()).unwrap();
        match unlock_resp {
            IpcResponse::Ok(msg) => assert!(msg.contains("Vault unlocked")),
            _ => panic!(
                "Expected Ok response from UnlockVault, got {:?}",
                unlock_resp
            ),
        }

        // Record DMK before changes
        let dmk_before = shared_state
            .master_key
            .read()
            .await
            .as_ref()
            .unwrap()
            .clone();

        // 2. Change passphrase: supersecret123 -> new_ultra_secret_456
        let change_cmd = IpcCommand::ChangePassphrase(ChangePassphrasePayload {
            current_password: "supersecret123".to_string(),
            new_password: "new_ultra_secret_456".to_string(),
        });
        let change_req = serde_json::to_string(&change_cmd).unwrap() + "\n";
        writer.write_all(change_req.as_bytes()).await.unwrap();
        writer.flush().await.unwrap();

        response_line.clear();
        buf_reader.read_line(&mut response_line).await.unwrap();
        let change_resp: IpcResponse = serde_json::from_str(response_line.trim()).unwrap();
        match change_resp {
            IpcResponse::Ok(msg) => assert!(msg.contains("passphrase changed successfully")),
            _ => panic!(
                "Expected Ok response from ChangePassphrase, got {:?}",
                change_resp
            ),
        }

        // 3. Unlock with old password must fail
        let old_unlock_req =
            serde_json::to_string(&IpcCommand::UnlockVault("supersecret123".to_string())).unwrap()
                + "\n";
        writer.write_all(old_unlock_req.as_bytes()).await.unwrap();
        writer.flush().await.unwrap();

        response_line.clear();
        buf_reader.read_line(&mut response_line).await.unwrap();
        let old_unlock_resp: IpcResponse = serde_json::from_str(response_line.trim()).unwrap();
        match old_unlock_resp {
            IpcResponse::Err(msg) => assert!(msg.contains("Invalid master password")),
            _ => panic!(
                "Expected Err for old password unlock, got {:?}",
                old_unlock_resp
            ),
        }

        // 4. Unlock with new password must succeed
        let new_unlock_req =
            serde_json::to_string(&IpcCommand::UnlockVault("new_ultra_secret_456".to_string()))
                .unwrap()
                + "\n";
        writer.write_all(new_unlock_req.as_bytes()).await.unwrap();
        writer.flush().await.unwrap();

        response_line.clear();
        buf_reader.read_line(&mut response_line).await.unwrap();
        let new_unlock_resp: IpcResponse = serde_json::from_str(response_line.trim()).unwrap();
        match new_unlock_resp {
            IpcResponse::Ok(msg) => assert!(msg.contains("Vault unlocked")),
            _ => panic!(
                "Expected Ok response for new password unlock, got {:?}",
                new_unlock_resp
            ),
        }

        let dmk_after_change = shared_state
            .master_key
            .read()
            .await
            .as_ref()
            .unwrap()
            .clone();
        assert_eq!(dmk_after_change, dmk_before);

        // 5. Recover vault with recovery key -> recovered_pass_789
        let recover_cmd = IpcCommand::RecoverVault(RecoverVaultPayload {
            recovery_key: recovery_key.clone(),
            new_password: "recovered_pass_789".to_string(),
        });
        let recover_req = serde_json::to_string(&recover_cmd).unwrap() + "\n";
        writer.write_all(recover_req.as_bytes()).await.unwrap();
        writer.flush().await.unwrap();

        response_line.clear();
        buf_reader.read_line(&mut response_line).await.unwrap();
        let recover_resp: IpcResponse = serde_json::from_str(response_line.trim()).unwrap();
        match recover_resp {
            IpcResponse::Ok(msg) => assert!(msg.contains("Vault recovered")),
            _ => panic!(
                "Expected Ok response from RecoverVault, got {:?}",
                recover_resp
            ),
        }

        // 6. Unlock with recovered password succeeds and DMK remains identical
        let rec_unlock_req =
            serde_json::to_string(&IpcCommand::UnlockVault("recovered_pass_789".to_string()))
                .unwrap()
                + "\n";
        writer.write_all(rec_unlock_req.as_bytes()).await.unwrap();
        writer.flush().await.unwrap();

        response_line.clear();
        buf_reader.read_line(&mut response_line).await.unwrap();
        let rec_unlock_resp: IpcResponse = serde_json::from_str(response_line.trim()).unwrap();
        match rec_unlock_resp {
            IpcResponse::Ok(msg) => assert!(msg.contains("Vault unlocked")),
            _ => panic!(
                "Expected Ok response for recovered password unlock, got {:?}",
                rec_unlock_resp
            ),
        }

        let dmk_after_recovery = shared_state
            .master_key
            .read()
            .await
            .as_ref()
            .unwrap()
            .clone();
        assert_eq!(dmk_after_recovery, dmk_before);

        // 7. Lock vault command must zeroize/drop DMK and set state to Locked
        let lock_req = serde_json::to_string(&IpcCommand::LockVault).unwrap() + "\n";
        writer.write_all(lock_req.as_bytes()).await.unwrap();
        writer.flush().await.unwrap();

        response_line.clear();
        buf_reader.read_line(&mut response_line).await.unwrap();
        let lock_resp: IpcResponse = serde_json::from_str(response_line.trim()).unwrap();
        match lock_resp {
            IpcResponse::Ok(msg) => assert!(msg.contains("Vault locked")),
            _ => panic!("Expected Ok response for LockVault, got {:?}", lock_resp),
        }

        assert!(shared_state.master_key.read().await.is_none());
        assert_eq!(*shared_state.sync_state.borrow(), SyncState::Locked);

        // Clean up
        let _ = shutdown_tx.send(());
        let _ = server_handle.await;
        let _ = std::fs::remove_file(&temp_sock);
        let _ = std::fs::remove_file(&temp_cfg);
    }

    #[tokio::test]
    async fn test_vault_password_never_stored_in_webdav_password() {
        let _lock = crate::home_sync::TEST_SYNC_MUTEX.lock().await;
        let temp_sock = std::env::temp_dir().join(format!(
            "mycloud_ipc_test_pw_leak_{}.sock",
            std::process::id()
        ));
        let temp_cfg = std::env::temp_dir().join(format!(
            "mycloud_cfg_test_pw_leak_{}.toml",
            std::process::id()
        ));
        let (sync_state_tx, _sync_state_rx) = watch::channel(SyncState::SetupRequired);
        let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
        let (app_shutdown_tx, _app_shutdown_rx) = tokio::sync::mpsc::channel(1);

        let test_daemon_cfg = DaemonConfig {
            rclone_configured: true,
            ..DaemonConfig::default()
        };

        let shared_state = Arc::new(DaemonSharedState {
            sync_state: sync_state_tx,
            rclone_pid: Arc::new(RwLock::new(Some(1234))),
            fuse_pid: Arc::new(RwLock::new(Some(5678))),
            raw_mount_path: Arc::new(RwLock::new(PathBuf::from("/tmp/raw"))),
            target_mount_path: PathBuf::from("/tmp/target"),
            config_path: temp_cfg.clone(),
            daemon_config: Arc::new(RwLock::new(test_daemon_cfg)),
            shutdown_sender: app_shutdown_tx,
            rclone_stats: Arc::new(RwLock::new(TransferStatsPayload::default())),
            rclone_bin: "true".to_string(),
            master_key: Arc::new(RwLock::new(None)),
            vault_init_lock: tokio::sync::Mutex::new(()),
            services_lock: tokio::sync::Mutex::new(()),
            has_services: AtomicBool::new(false),
            shutting_down: AtomicBool::new(false),
            places_changed: Arc::new(tokio::sync::Notify::new()),
            device_key_store: Arc::new(crate::device_key_store::UnavailableDeviceKeyStore),
            store_timeouts: crate::device_key_store::StoreTimeouts::default(),
            auto_unlock: crate::device_key_store::AutoUnlockState::default(),
            auto_unlock_lock: tokio::sync::Mutex::new(()),
            socket: std::sync::Mutex::default(),
            sync_status: crate::home_sync::SyncStatusBoard::default(),
            optimizations: crate::config::OptimizationConfig::default(),
            rc_addr: "127.0.0.1:5572".to_string(),
            rc_user: "mycloud".to_string(),
            rc_pass: "testpass".to_string(),
        });

        let server = IpcServer::new(temp_sock.clone(), Arc::clone(&shared_state));
        let server_shutdown_rx = shutdown_tx.subscribe();
        let server_handle = tokio::spawn(async move {
            server.run(server_shutdown_rx).await.unwrap();
        });

        tokio::time::sleep(Duration::from_millis(100)).await;

        let mut client = UnixStream::connect(&temp_sock)
            .await
            .expect("failed to connect to socket");
        let (reader, mut writer) = client.split();
        let mut buf_reader = BufReader::new(reader);
        let mut response_line = String::new();

        let master_pass = "SuperSecretMasterPass123!";
        let init_req =
            serde_json::to_string(&IpcCommand::InitializeVaultWithConfig(InitVaultRequest {
                vault_name: "Vault".to_string(),
                password: master_pass.to_string(),
            }))
            .unwrap()
                + "\n";
        writer.write_all(init_req.as_bytes()).await.unwrap();
        writer.flush().await.unwrap();

        response_line.clear();
        buf_reader.read_line(&mut response_line).await.unwrap();
        let init_resp: IpcResponse = serde_json::from_str(response_line.trim()).unwrap();
        match init_resp {
            IpcResponse::Ok(msg) => assert!(msg.contains("Vault initialized successfully")),
            _ => panic!(
                "Expected Ok response from InitializeVault, got {:?}",
                init_resp
            ),
        }

        // Read config.toml from disk
        let raw_toml = std::fs::read_to_string(&temp_cfg).expect("Failed to read config.toml");
        assert!(
            !raw_toml.contains("SuperSecretMasterPass123!"),
            "Plaintext master password leaked in config.toml!"
        );

        let loaded_cfg = DaemonConfig::load_from(&temp_cfg).expect("Failed to load config.toml");
        assert_ne!(loaded_cfg.webdav_password.as_deref(), Some(master_pass));
        assert_eq!(generate_random_token().len(), 32);

        // Clean up
        let _ = shutdown_tx.send(());
        let _ = server_handle.await;
        let _ = std::fs::remove_file(&temp_sock);
        let _ = std::fs::remove_file(&temp_cfg);
    }

    #[tokio::test]
    async fn test_ipc_rejects_oversized_line() {
        let temp_sock = std::env::temp_dir().join(format!(
            "mycloud_ipc_test_oversize_{}.sock",
            std::process::id()
        ));
        let temp_cfg = std::env::temp_dir().join(format!(
            "mycloud_cfg_test_oversize_{}.toml",
            std::process::id()
        ));
        let (sync_state_tx, _sync_state_rx) = watch::channel(SyncState::Idle);
        let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
        let (app_shutdown_tx, _app_shutdown_rx) = tokio::sync::mpsc::channel(1);

        let shared_state = Arc::new(DaemonSharedState {
            sync_state: sync_state_tx,
            rclone_pid: Arc::new(RwLock::new(None)),
            fuse_pid: Arc::new(RwLock::new(None)),
            raw_mount_path: Arc::new(RwLock::new(PathBuf::from("/tmp/raw"))),
            target_mount_path: PathBuf::from("/tmp/target"),
            config_path: temp_cfg.clone(),
            daemon_config: Arc::new(RwLock::new(DaemonConfig::default())),
            shutdown_sender: app_shutdown_tx,
            rclone_stats: Arc::new(RwLock::new(TransferStatsPayload::default())),
            rclone_bin: "true".to_string(),
            master_key: Arc::new(RwLock::new(None)),
            vault_init_lock: tokio::sync::Mutex::new(()),
            services_lock: tokio::sync::Mutex::new(()),
            has_services: AtomicBool::new(false),
            shutting_down: AtomicBool::new(false),
            places_changed: Arc::new(tokio::sync::Notify::new()),
            device_key_store: Arc::new(crate::device_key_store::UnavailableDeviceKeyStore),
            store_timeouts: crate::device_key_store::StoreTimeouts::default(),
            auto_unlock: crate::device_key_store::AutoUnlockState::default(),
            auto_unlock_lock: tokio::sync::Mutex::new(()),
            socket: std::sync::Mutex::default(),
            sync_status: crate::home_sync::SyncStatusBoard::default(),
            optimizations: crate::config::OptimizationConfig::default(),
            rc_addr: "127.0.0.1:5572".to_string(),
            rc_user: "mycloud".to_string(),
            rc_pass: "testpass".to_string(),
        });

        let server = IpcServer::new(temp_sock.clone(), Arc::clone(&shared_state));
        let server_shutdown_rx = shutdown_tx.subscribe();
        let server_handle = tokio::spawn(async move {
            server.run(server_shutdown_rx).await.unwrap();
        });

        tokio::time::sleep(Duration::from_millis(100)).await;

        let mut client = UnixStream::connect(&temp_sock)
            .await
            .expect("failed to connect to socket");
        let (reader, mut writer) = client.split();
        let mut buf_reader = BufReader::new(reader);

        let oversized_payload = format!("{}\n", "a".repeat(MAX_IPC_LINE_BYTES + 1024));
        writer
            .write_all(oversized_payload.as_bytes())
            .await
            .unwrap();
        writer.flush().await.unwrap();

        let mut response_line = String::new();
        buf_reader.read_line(&mut response_line).await.unwrap();
        let resp: IpcResponse = serde_json::from_str(response_line.trim()).unwrap();
        match resp {
            IpcResponse::Err(msg) => assert!(msg.contains("64 KiB")),
            _ => panic!("Expected Err for oversized IPC line, got {:?}", resp),
        }

        let _ = shutdown_tx.send(());
        let _ = server_handle.await;
        let _ = std::fs::remove_file(&temp_sock);
        let _ = std::fs::remove_file(&temp_cfg);
    }

    #[tokio::test]
    async fn test_ipc_multi_provider_status_and_validation() {
        let _lock = crate::home_sync::TEST_SYNC_MUTEX.lock().await;
        let temp_sock = std::env::temp_dir().join(format!(
            "mycloud_ipc_test_provider_{}.sock",
            std::process::id()
        ));
        let temp_cfg = std::env::temp_dir().join(format!(
            "mycloud_cfg_test_provider_{}.toml",
            std::process::id()
        ));
        let (sync_state_tx, _sync_state_rx) = watch::channel(SyncState::SetupRequired);
        let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
        let (app_shutdown_tx, _app_shutdown_rx) = tokio::sync::mpsc::channel(1);

        let shared_state = Arc::new(DaemonSharedState {
            sync_state: sync_state_tx,
            rclone_pid: Arc::new(RwLock::new(None)),
            fuse_pid: Arc::new(RwLock::new(None)),
            raw_mount_path: Arc::new(RwLock::new(PathBuf::from("/tmp/raw"))),
            target_mount_path: PathBuf::from("/tmp/target"),
            config_path: temp_cfg.clone(),
            daemon_config: Arc::new(RwLock::new(DaemonConfig::default())),
            shutdown_sender: app_shutdown_tx,
            rclone_stats: Arc::new(RwLock::new(TransferStatsPayload::default())),
            rclone_bin: "true".to_string(),
            master_key: Arc::new(RwLock::new(None)),
            vault_init_lock: tokio::sync::Mutex::new(()),
            services_lock: tokio::sync::Mutex::new(()),
            has_services: AtomicBool::new(false),
            shutting_down: AtomicBool::new(false),
            places_changed: Arc::new(tokio::sync::Notify::new()),
            device_key_store: Arc::new(crate::device_key_store::UnavailableDeviceKeyStore),
            store_timeouts: crate::device_key_store::StoreTimeouts::default(),
            auto_unlock: crate::device_key_store::AutoUnlockState::default(),
            auto_unlock_lock: tokio::sync::Mutex::new(()),
            socket: std::sync::Mutex::default(),
            sync_status: crate::home_sync::SyncStatusBoard::default(),
            optimizations: crate::config::OptimizationConfig::default(),
            rc_addr: "127.0.0.1:5572".to_string(),
            rc_user: "mycloud".to_string(),
            rc_pass: "testpass".to_string(),
        });

        let server = IpcServer::new(temp_sock.clone(), Arc::clone(&shared_state));
        let server_shutdown_rx = shutdown_tx.subscribe();
        let server_handle = tokio::spawn(async move {
            server.run(server_shutdown_rx).await.unwrap();
        });

        tokio::time::sleep(Duration::from_millis(100)).await;

        let mut client = UnixStream::connect(&temp_sock)
            .await
            .expect("failed to connect to socket");
        let (reader, mut writer) = client.split();
        let mut buf_reader = BufReader::new(reader);
        let mut response_line = String::new();

        // 1. Initial GetCloudProviderStatus
        let get_req = serde_json::to_string(&IpcCommand::GetCloudProviderStatus).unwrap() + "\n";
        writer.write_all(get_req.as_bytes()).await.unwrap();
        writer.flush().await.unwrap();
        buf_reader.read_line(&mut response_line).await.unwrap();
        let status_resp: IpcResponse = serde_json::from_str(response_line.trim()).unwrap();
        match status_resp {
            IpcResponse::CloudProviderStatus(st) => {
                assert!(!st.configured);
                assert_eq!(st.provider, "drive");
                assert_eq!(st.remote_name, "mycloud_drive");
            }
            _ => panic!("Expected CloudProviderStatus, got {:?}", status_resp),
        }

        // 2. Reject invalid remote_name & traversal root_prefix
        let mut bad_remote = CloudProviderConfigRequest::default();
        bad_remote.provider = "s3".to_string();
        bad_remote.remote_name = Some("bad remote!".to_string());
        bad_remote.root_prefix = Some("bucket".to_string());
        bad_remote.s3_access_key_id = Some("AKIA".to_string());
        bad_remote.s3_secret_access_key = Some("SECRET".to_string());
        let bad_remote_req =
            serde_json::to_string(&IpcCommand::ConfigureCloudProvider(Box::new(bad_remote)))
                .unwrap()
                + "\n";
        writer.write_all(bad_remote_req.as_bytes()).await.unwrap();
        writer.flush().await.unwrap();
        response_line.clear();
        buf_reader.read_line(&mut response_line).await.unwrap();
        let bad_remote_resp: IpcResponse = serde_json::from_str(response_line.trim()).unwrap();
        assert!(matches!(bad_remote_resp, IpcResponse::Err(_)));

        let mut bad_prefix = CloudProviderConfigRequest::default();
        bad_prefix.provider = "s3".to_string();
        bad_prefix.root_prefix = Some("../escape".to_string());
        bad_prefix.s3_access_key_id = Some("AKIA".to_string());
        bad_prefix.s3_secret_access_key = Some("SECRET".to_string());
        let bad_prefix_req =
            serde_json::to_string(&IpcCommand::ConfigureCloudProvider(Box::new(bad_prefix)))
                .unwrap()
                + "\n";
        writer.write_all(bad_prefix_req.as_bytes()).await.unwrap();
        writer.flush().await.unwrap();
        response_line.clear();
        buf_reader.read_line(&mut response_line).await.unwrap();
        let bad_prefix_resp: IpcResponse = serde_json::from_str(response_line.trim()).unwrap();
        assert!(matches!(bad_prefix_resp, IpcResponse::Err(_)));

        // 3. Configure valid S3 provider (mock rclone_bin = "true")
        let mut s3_cfg = CloudProviderConfigRequest::default();
        s3_cfg.provider = "s3".to_string();
        s3_cfg.root_prefix = Some("/my-aksync-bucket/".to_string());
        s3_cfg.s3_provider = Some("AWS".to_string());
        s3_cfg.s3_region = Some("us-east-1".to_string());
        s3_cfg.s3_access_key_id = Some("AKIAEXAMPLE".to_string());
        s3_cfg.s3_secret_access_key = Some("supersecretkey".to_string());
        let s3_req = serde_json::to_string(&IpcCommand::ConfigureCloudProvider(Box::new(s3_cfg)))
            .unwrap()
            + "\n";
        writer.write_all(s3_req.as_bytes()).await.unwrap();
        writer.flush().await.unwrap();
        response_line.clear();
        buf_reader.read_line(&mut response_line).await.unwrap();
        let s3_resp: IpcResponse = serde_json::from_str(response_line.trim()).unwrap();
        assert!(matches!(s3_resp, IpcResponse::Ok(_)));

        // Confirm DaemonConfig updated and normalized root_prefix
        response_line.clear();
        writer.write_all(get_req.as_bytes()).await.unwrap();
        writer.flush().await.unwrap();
        buf_reader.read_line(&mut response_line).await.unwrap();
        let after_resp: IpcResponse = serde_json::from_str(response_line.trim()).unwrap();
        match after_resp {
            IpcResponse::CloudProviderStatus(st) => {
                assert!(st.configured);
                assert_eq!(st.provider, "s3");
                assert_eq!(st.remote_name, "aksync_s3");
                assert_eq!(st.root_prefix.as_deref(), Some("my-aksync-bucket"));
            }
            _ => panic!("Expected CloudProviderStatus, got {:?}", after_resp),
        }

        // Verify Debug redacts secrets and scrub_secrets clears them
        let mut req_dbg = CloudProviderConfigRequest::default();
        req_dbg.provider = "s3".to_string();
        req_dbg.s3_secret_access_key = Some("topsecretvalue".to_string());
        req_dbg.webdav_password = Some("webdavpass".to_string());
        req_dbg.client_secret = Some("oauthsecret".to_string());
        let dbg_str = format!("{req_dbg:?}");
        assert!(!dbg_str.contains("topsecretvalue"));
        assert!(!dbg_str.contains("webdavpass"));
        assert!(!dbg_str.contains("oauthsecret"));
        assert!(dbg_str.contains("[REDACTED]"));
        req_dbg.scrub_secrets();
        assert!(req_dbg.s3_secret_access_key.is_none());
        assert!(req_dbg.webdav_password.is_none());
        assert!(req_dbg.client_secret.is_none());

        let _ = shutdown_tx.send(());
        let _ = server_handle.await;
        let _ = std::fs::remove_file(&temp_sock);
        let _ = std::fs::remove_file(&temp_cfg);
    }

    /// State of a locked daemon without a real rclone; all its files are below `dir`
    fn test_state(dir: &std::path::Path) -> Arc<DaemonSharedState> {
        Arc::new(DaemonSharedState {
            sync_state: watch::channel(SyncState::Locked).0,
            rclone_pid: Arc::new(RwLock::new(None)),
            fuse_pid: Arc::new(RwLock::new(None)),
            raw_mount_path: Arc::new(RwLock::new(dir.join("raw"))),
            target_mount_path: dir.join("vault"),
            config_path: dir.join("config.toml"),
            daemon_config: Arc::new(RwLock::new(DaemonConfig {
                rclone_configured: true,
                ..DaemonConfig::default()
            })),
            shutdown_sender: tokio::sync::mpsc::channel(1).0,
            rclone_stats: Arc::new(RwLock::new(TransferStatsPayload::default())),
            rclone_bin: "true".to_string(),
            master_key: Arc::new(RwLock::new(None)),
            vault_init_lock: tokio::sync::Mutex::new(()),
            services_lock: tokio::sync::Mutex::new(()),
            has_services: AtomicBool::new(false),
            shutting_down: AtomicBool::new(false),
            places_changed: Arc::new(tokio::sync::Notify::new()),
            device_key_store: Arc::new(crate::device_key_store::UnavailableDeviceKeyStore),
            store_timeouts: crate::device_key_store::StoreTimeouts::default(),
            auto_unlock: crate::device_key_store::AutoUnlockState::default(),
            auto_unlock_lock: tokio::sync::Mutex::new(()),
            socket: std::sync::Mutex::default(),
            sync_status: crate::home_sync::SyncStatusBoard::default(),
            optimizations: crate::config::OptimizationConfig::default(),
            rc_addr: "127.0.0.1:1".to_string(),
            rc_user: "mycloud".to_string(),
            rc_pass: "testpass".to_string(),
        })
    }

    #[tokio::test]
    async fn test_status_shows_pending_files_and_problems_until_the_lock() {
        let _lock = crate::home_sync::TEST_SYNC_MUTEX.lock().await;
        let dir = std::env::temp_dir().join(format!("mycloud_ipc_status_{}", std::process::id()));
        let local = dir.join("local");
        for name in ["raw", "vault", "local"] {
            std::fs::create_dir_all(dir.join(name)).unwrap();
        }
        let identity = crate::process::VAULT_IDENTITY_FILE;
        std::fs::write(dir.join("raw").join(identity), "identity").unwrap();
        for name in ["a.txt", "b.part"] {
            std::fs::write(local.join(name), "content").unwrap();
        }
        let state = test_state(&dir);
        state.daemon_config.write().await.custom_sync_folders =
            vec![crate::config::CustomSyncFolder {
                alias: "Work".to_string(),
                local_path: local.to_string_lossy().to_string(),
                enabled: true,
                upload_only: false,
            }];
        let (client, server) = UnixStream::pair().unwrap();
        tokio::spawn(IpcServer::handle_connection(server, Arc::clone(&state)));
        let mut client = BufReader::new(client);
        let mut ask = async |command: &str| -> serde_json::Value {
            let line = format!("{{\"cmd\":\"{command}\"}}\n");
            client.write_all(line.as_bytes()).await.unwrap();
            let mut line = String::new();
            client.read_line(&mut line).await.unwrap();
            serde_json::from_str(&line).unwrap()
        };
        let nothing = json!({ "pending_files": 0, "pending_bytes": 0, "verifying_files": 0, "verifying_bytes": 0, "problems": 0, "skipped": 0,
            "cloud_unreachable": false, "last_complete_secs": null });
        let no_details = json!({ "status": "SyncDetails",
            "data": { "summary": nothing, "problems": [], "skipped": [] } });
        assert_eq!(ask("GetStatus").await["data"]["sync"], nothing);
        assert_eq!(ask("GetSyncDetails").await, no_details);

        // Unlocked
        state.sync_state.send_replace(SyncState::Idle);
        crate::home_sync::require_vault_check(&state.target_mount_path);
        crate::home_sync::take_cancel_request();
        run_sync_from_state(&state).await;
        assert_eq!(*state.sync_state.borrow(), SyncState::Idle);
        let sync = ask("GetStatus").await["data"]["sync"].clone();
        assert_eq!(
            (&sync["skipped"], &sync["problems"]),
            (&json!(1), &json!(0))
        );
        // Without rclone nothing is ever pending
        assert!(sync["last_complete_secs"].is_u64());
        let details = ask("GetSyncDetails").await;
        let skipped = json!([{ "scope": "custom", "folder": "Work", "path": "b.part",
            "code": "temporary_name" }]);
        assert_eq!(details["data"]["skipped"], skipped);
        assert_eq!(details["data"]["summary"], sync);

        // The folder is gone while nothing else has changed
        std::fs::remove_dir_all(&local).unwrap();
        run_sync_from_state(&state).await;
        let problems = json!([{ "scope": "custom", "folder": "Work", "path": "",
            "code": "folder_missing" }]);
        assert_eq!(ask("GetSyncDetails").await["data"]["problems"], problems);

        assert_eq!(ask("LockVault").await["status"], "Ok");
        assert_eq!(ask("GetStatus").await["data"]["sync"], nothing);
        assert_eq!(ask("GetSyncDetails").await, no_details);
        // A cycle that is started now does nothing
        run_sync_from_state(&state).await;
        assert_eq!(ask("GetSyncDetails").await, no_details);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_shutdown_removes_the_socket_first_but_never_that_of_another_daemon() {
        for is_replaced in [false, true] {
            let _lock = crate::home_sync::TEST_SYNC_MUTEX.lock().await;
            let dir = std::env::temp_dir().join(format!(
                "mycloud_ipc_socket_{is_replaced}_{}",
                std::process::id()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let state = test_state(&dir);
            let path = dir.join("daemon.sock");
            let server = IpcServer::new(path.clone(), Arc::clone(&state));
            let (_stop, stop_rx) = tokio::sync::broadcast::channel(1);
            let running = tokio::spawn(async move { server.run(stop_rx).await });
            while !path.exists() || state.socket.lock().unwrap().is_none() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            if is_replaced {
                std::fs::rename(&path, dir.join("old.sock")).unwrap();
                std::fs::write(&path, "of a newer daemon").unwrap();
            }
            // Something slow: the key is in use
            let key = state.master_key.read().await;
            let stopping = Arc::clone(&state);
            let stopping = tokio::spawn(async move { stopping.begin_shutdown().await });
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(!stopping.is_finished());
            assert_eq!(path.exists(), is_replaced);
            drop(key);
            stopping.await.unwrap();
            running.abort();
            crate::home_sync::take_cancel_request();
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[tokio::test]
    async fn test_new_settings_leave_the_trash_alone_and_the_end_of_a_pause_starts_a_cycle() {
        let _lock = crate::home_sync::TEST_SYNC_MUTEX.lock().await;
        let dir = std::env::temp_dir().join(format!("mycloud_ipc_pause_{}", std::process::id()));
        let trashed = dir.join("vault/Trash/old.bin");
        for name in ["raw", "vault/Trash", "local"] {
            std::fs::create_dir_all(dir.join(name)).unwrap();
        }
        let identity = crate::process::VAULT_IDENTITY_FILE;
        std::fs::write(dir.join("raw").join(identity), "identity").unwrap();
        std::fs::write(dir.join("local/a.txt"), "content").unwrap();
        std::fs::write(&trashed, vec![0; 2 * 1024 * 1024]).unwrap();
        let state = test_state(&dir);
        state.daemon_config.write().await.custom_sync_folders =
            vec![crate::config::CustomSyncFolder {
                alias: "Work".to_string(),
                local_path: dir.join("local").to_string_lossy().to_string(),
                enabled: true,
                upload_only: false,
            }];
        *state.fuse_pid.write().await = Some(1);
        state.sync_state.send_replace(SyncState::Paused);
        crate::home_sync::require_vault_check(&state.target_mount_path);
        let (client, server) = UnixStream::pair().unwrap();
        tokio::spawn(IpcServer::handle_connection(server, Arc::clone(&state)));
        let mut client = BufReader::new(client);
        let mut ask = async |command: serde_json::Value| {
            client
                .write_all(format!("{command}\n").as_bytes())
                .await
                .unwrap();
            let mut line = String::new();
            client.read_line(&mut line).await.unwrap();
            assert!(line.contains(r#""status":"Ok""#), "{line}");
        };
        let settings = json!({ "trash_retention_days": 0, "trash_max_size_mb": 1,
            "max_delete_threshold": 100 });
        ask(json!({ "cmd": "SetStorageSafetySettings", "data": settings })).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(trashed.exists());

        ask(json!({ "cmd": "SetPaused", "data": false })).await;
        let uploaded = dir.join("vault/custom/Work/a.txt");
        for _ in 0..100 {
            if uploaded.exists() && !trashed.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // The cycle knows that the vault can be trusted, and prunes
        assert!(uploaded.exists() && !trashed.exists());
        while crate::home_sync::is_cycle_running() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_settings_that_stop_a_cycle_or_wait_for_the_vault() {
        let _lock = crate::home_sync::TEST_SYNC_MUTEX.lock().await;
        let dir = std::env::temp_dir().join(format!("mycloud_ipc_hidden_{}", std::process::id()));
        std::fs::create_dir_all(dir.join("local")).unwrap();
        let state = test_state(&dir);
        {
            let mut config = state.daemon_config.write().await;
            config.sync_hidden_files = true;
            config.custom_sync_folders = vec![crate::config::CustomSyncFolder {
                alias: "Work".to_string(),
                local_path: dir.join("local").to_string_lossy().to_string(),
                enabled: true,
                upload_only: false,
            }];
        }
        let (client, server) = UnixStream::pair().unwrap();
        tokio::spawn(IpcServer::handle_connection(server, Arc::clone(&state)));
        let mut client = BufReader::new(client);
        let mut send = async |command: &str, data: bool| {
            let line = format!("{}\n", json!({ "cmd": command, "data": data }));
            client.write_all(line.as_bytes()).await.unwrap();
            let mut line = String::new();
            client.read_line(&mut line).await.unwrap();
            assert!(line.contains(r#""status":"Ok""#), "{line}");
        };
        // Only switching it off has to stop a cycle that still syncs hidden files
        for (enabled, is_stopped) in [(true, false), (false, true), (false, false)] {
            crate::home_sync::take_cancel_request();
            let before = crate::home_sync::deselections();
            send("SetSyncHiddenFiles", enabled).await;
            assert_eq!(crate::home_sync::take_cancel_request(), is_stopped);
            assert_eq!(crate::home_sync::deselections() != before, is_stopped);
        }

        // The vault is unlocked, but still being mounted
        state.sync_state.send_replace(SyncState::Paused);
        let mut changes = state.sync_state.subscribe();
        send("SetPaused", false).await;
        changes.changed().await.unwrap();
        assert_eq!(*changes.borrow_and_update(), SyncState::Idle);
        let changed = tokio::time::timeout(Duration::from_millis(200), changes.changed()).await;
        assert!(changed.is_err(), "a cycle has started");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_settings_of_a_folder_replace_the_general_ones() {
        let _lock = crate::home_sync::TEST_SYNC_MUTEX.lock().await;
        let dir = std::env::temp_dir().join(format!("mycloud_ipc_own_{}", std::process::id()));
        std::fs::create_dir_all(dir.join("local")).unwrap();
        let state = test_state(&dir);
        state.daemon_config.write().await.custom_sync_folders =
            vec![crate::config::CustomSyncFolder {
                alias: "Work".to_string(),
                local_path: dir.join("local").to_string_lossy().to_string(),
                enabled: true,
                upload_only: false,
            }];
        let mark = crate::home_sync::get_custom_manifest_path(&state.target_mount_path, "Work")
            .with_extension("selected");
        let set = async |folder: &str, settings| {
            let entry = FolderSettingsEntry {
                scope: "custom".to_string(),
                folder: folder.to_string(),
                settings,
            };
            set_folder_settings(&state, entry).await
        };
        crate::home_sync::take_cancel_request();
        let hidden = FolderSettings {
            sync_hidden_files: Some(true),
            max_delete_threshold: Some(7),
            ..FolderSettings::default()
        };
        assert!(set("Other", hidden.clone()).await.is_err());
        let refused = FolderSettings {
            trash_retention_days: Some(9999),
            ..hidden.clone()
        };
        assert!(set("Work", refused).await.is_err());
        assert!(!mark.exists());

        let Ok(IpcResponse::FolderSettings(reply)) = set("Work", hidden.clone()).await else {
            panic!("unexpected reply");
        };
        assert_eq!(reply.general.sync_hidden_files, Some(false));
        assert_eq!(reply.folders[0].settings, hidden);
        assert!(mark.exists());
        assert!(!crate::home_sync::take_cancel_request());
        let saved = DaemonConfig::load_from(&state.config_path).unwrap();
        assert_eq!(saved.folder_settings, reply.folders);

        // The folder does not follow the general setting any more, so nothing changes for it
        std::fs::remove_file(&mark).unwrap();
        for enabled in [true, false] {
            let vault = &state.target_mount_path;
            let changed = state.update_config(|cfg| {
                let before = cfg.clone();
                cfg.sync_hidden_files = enabled;
                note_name_filters(vault, &before, cfg)
            });
            assert_eq!(changed.await, Ok(false));
        }
        assert!(!mark.exists());

        // A running cycle must not take hidden files that are deleted from now on for deletions
        set("Work", FolderSettings::default()).await.unwrap();
        assert!(crate::home_sync::take_cancel_request());
        assert!(state.daemon_config.read().await.folder_settings.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_no_cycle_can_be_triggered_before_the_vault_is_mounted() {
        let _lock = crate::home_sync::TEST_SYNC_MUTEX.lock().await;
        let dir = std::env::temp_dir().join(format!("mycloud_ipc_trigger_{}", std::process::id()));
        std::fs::create_dir_all(dir.join("local")).unwrap();
        let state = test_state(&dir);
        state.daemon_config.write().await.custom_sync_folders =
            vec![crate::config::CustomSyncFolder {
                alias: "Work".to_string(),
                local_path: dir.join("local").to_string_lossy().to_string(),
                enabled: true,
                upload_only: false,
            }];
        state.sync_state.send_replace(SyncState::Connecting);
        let mut changes = state.sync_state.subscribe();
        let (mut client, server) = UnixStream::pair().unwrap();
        tokio::spawn(IpcServer::handle_connection(server, Arc::clone(&state)));
        client
            .write_all(b"{\"cmd\":\"TriggerSync\"}\n")
            .await
            .unwrap();
        let mut line = String::new();
        BufReader::new(client).read_line(&mut line).await.unwrap();
        assert!(line.contains(r#""status":"Ok""#), "{line}");
        // A cycle would change the state, and end with an error
        let changed = tokio::time::timeout(Duration::from_millis(200), changes.changed()).await;
        assert!(changed.is_err());
        assert_eq!(*state.sync_state.borrow(), SyncState::Connecting);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_older_and_newer_programs_understand_the_status() {
        #[derive(Deserialize)]
        #[serde(tag = "status", content = "data")]
        enum OldResponse {
            Status {
                state: SyncState,
                rclone_pid: Option<u32>,
                target_mount_path: String,
            },
        }
        let status = IpcResponse::Status {
            state: SyncState::Idle,
            rclone_pid: Some(1),
            fuse_pid: None,
            raw_mount_path: "/r".to_string(),
            target_mount_path: "/t".to_string(),
            sync: crate::home_sync::SyncSummary {
                pending_files: 12,
                last_complete_secs: Some(1_798_390_000),
                ..Default::default()
            },
            auto_unlock_waiting: false,
        };
        let mut json = serde_json::to_value(&status).unwrap();
        let OldResponse::Status {
            state,
            rclone_pid,
            target_mount_path,
        } = serde_json::from_value(json.clone()).unwrap();
        assert_eq!((state, rclone_pid), (SyncState::Idle, Some(1)));
        assert_eq!(target_mount_path, "/t");
        assert_eq!(json["data"]["sync"]["last_complete_secs"], 1_798_390_000);

        // A field that is missing has its default, as well as the whole object
        json["data"]["sync"] = json!({ "problems": 2 });
        let IpcResponse::Status { sync, .. } = serde_json::from_value(json.clone()).unwrap() else {
            panic!("not a status");
        };
        assert_eq!((sync.problems, sync.pending_files), (2, 0));
        json["data"].as_object_mut().unwrap().remove("sync");
        assert!(serde_json::from_value::<IpcResponse>(json).is_ok());
    }

    #[tokio::test]
    async fn test_shutdown_cannot_be_undone_over_open_connections() {
        let _lock = crate::home_sync::TEST_SYNC_MUTEX.lock().await;
        let dir = std::env::temp_dir().join(format!("mycloud_ipc_shutdown_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let state = test_state(&dir);
        // Every client keeps its connection, as the server only stops accepting new ones
        let connect = || {
            let (client, server) = UnixStream::pair().unwrap();
            tokio::spawn(IpcServer::handle_connection(server, Arc::clone(&state)));
            BufReader::new(client)
        };
        async fn send(client: &mut BufReader<UnixStream>, command: &IpcCommand) {
            let line = serde_json::to_string(command).unwrap() + "\n";
            client.write_all(line.as_bytes()).await.unwrap();
        }
        async fn receive(client: &mut BufReader<UnixStream>) -> IpcResponse {
            let mut line = String::new();
            client.read_line(&mut line).await.unwrap();
            serde_json::from_str(&line).unwrap()
        }
        let init = IpcCommand::InitializeVaultWithConfig(InitVaultRequest {
            vault_name: "Vault".to_string(),
            password: "a long password".to_string(),
        });
        let unlock = IpcCommand::UnlockVault("a long password".to_string());

        let mut client = connect();
        send(&mut client, &init).await;
        assert!(matches!(receive(&mut client).await, IpcResponse::Ok(_)));
        send(&mut client, &unlock).await;
        assert!(matches!(receive(&mut client).await, IpcResponse::Ok(_)));
        assert!(state.master_key.read().await.is_some());
        assert_eq!(*state.sync_state.borrow(), SyncState::Connecting);

        // Two commands that have already started when the shutdown begins; each waits for a lock
        let (mut unlocking, mut creating) = (connect(), connect());
        let mut config = state.daemon_config.write().await;
        let init_lock = state.vault_init_lock.lock().await;
        send(&mut unlocking, &unlock).await;
        send(&mut creating, &init).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        state.begin_shutdown().await;
        // Lets the creation succeed, which ends by publishing `Locked`
        let configured = config.clone();
        drop(config);
        assert!(matches!(receive(&mut unlocking).await, IpcResponse::Ok(_)));
        config = state.daemon_config.write().await;
        *config = DaemonConfig {
            vault_initialized: false,
            ..configured
        };
        drop(config);
        drop(init_lock);
        assert!(matches!(receive(&mut creating).await, IpcResponse::Ok(_)));

        for command in [
            IpcCommand::LockVault,
            unlock.clone(),
            IpcCommand::SetPaused(true),
            init.clone(),
            IpcCommand::RecoverCloudVault(RecoverCloudVaultPayload {
                vault_name: "Vault".to_string(),
                recovery_key: "key".to_string(),
                new_password: "another password".to_string(),
            }),
            IpcCommand::TriggerSync,
        ] {
            send(&mut client, &command).await;
            match receive(&mut client).await {
                IpcResponse::Err(e) => assert!(e.contains("shutting down"), "{e}"),
                other => panic!("{command:?} was accepted: {other:?}"),
            }
        }
        send(&mut client, &IpcCommand::GetStatus).await;
        assert!(matches!(
            receive(&mut client).await,
            IpcResponse::Status {
                state: SyncState::Offline,
                ..
            }
        ));
        assert!(state.master_key.read().await.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_direction_of_a_folder_is_kept_in_the_configuration() {
        // A configuration of an older version knows no direction
        let old =
            "[[custom_sync_folders]]\nalias = \"Work\"\nlocal_path = \"/w\"\nenabled = true\n";
        let mut cfg: DaemonConfig = toml::from_str(old).unwrap();
        assert!(!cfg.custom_sync_folders[0].upload_only);
        assert!(cfg.upload_only_folders.is_empty());
        assert!(cfg.new_folders_upload_only, "only for folders added later");

        for _ in 0..2 {
            set_upload_only(&mut cfg, "home", "Documents", true).unwrap();
            set_upload_only(&mut cfg, "custom", "Work", true).unwrap();
        }
        let saved = toml::to_string(&cfg).unwrap();
        let mut cfg: DaemonConfig = toml::from_str(&saved).unwrap();
        assert_eq!(cfg.upload_only_folders, ["Documents"]);
        assert!(cfg.custom_sync_folders[0].upload_only);
        for (scope, folder) in [("custom", "None"), ("home", "../x"), ("other", "Work")] {
            assert!(set_upload_only(&mut cfg, scope, folder, true).is_err());
        }
        set_upload_only(&mut cfg, "home", "Documents", false).unwrap();
        set_upload_only(&mut cfg, "custom", "Work", false).unwrap();
        assert!(cfg.upload_only_folders.is_empty());
        assert!(!cfg.custom_sync_folders[0].upload_only);

        let command =
            r#"{"cmd":"SetUploadOnly","data":{"scope":"home","folder":"D","upload_only":true}}"#;
        assert!(serde_json::from_str::<IpcCommand>(command).is_ok());
    }

    #[tokio::test]
    async fn test_only_new_folders_get_the_default_direction() {
        let _lock = crate::home_sync::TEST_SYNC_MUTEX.lock().await;
        let dir = std::env::temp_dir().join(format!("mycloud_ipc_default_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let photos = dir.join("photos");
        std::fs::create_dir_all(&photos).unwrap();
        std::fs::create_dir_all(dir.join("sync_state")).unwrap();
        let state = test_state(&dir);
        let vault = state.target_mount_path.clone();
        // Synced in both directions before, then deselected
        std::fs::write(crate::home_sync::get_manifest_path(&vault, "Music"), "{}").unwrap();
        state.daemon_config.write().await.selected_sync_folders = vec!["Documents".to_string()];
        let (client, server) = UnixStream::pair().unwrap();
        tokio::spawn(IpcServer::handle_connection(server, Arc::clone(&state)));
        let client = tokio::sync::Mutex::new(BufReader::new(client));
        let send = |command: IpcCommand| {
            let client = &client;
            async move {
                let mut client = client.lock().await;
                let line = serde_json::to_string(&command).unwrap() + "\n";
                client.write_all(line.as_bytes()).await.unwrap();
                let mut line = String::new();
                client.read_line(&mut line).await.unwrap();
                serde_json::from_str::<IpcResponse>(&line).unwrap()
            }
        };
        let select = |names: &[&str]| {
            IpcCommand::SetSyncFolders(names.iter().map(|name| name.to_string()).collect())
        };

        send(select(&["Documents", "Music", "Pictures", "Videos"])).await;
        let config = || async { state.daemon_config.read().await.clone() };
        assert_eq!(config().await.upload_only_folders, ["Pictures", "Videos"]);
        send(IpcCommand::AddCustomSyncFolder {
            alias: "Photos".to_string(),
            local_path: photos.to_string_lossy().to_string(),
        })
        .await;
        assert!(config().await.custom_sync_folders[0].upload_only);

        // The vault has files of three of them
        let keys = selected_upload_only(&config().await);
        crate::direction::look_for_questions(&vault, &keys, |_| Ok(true)).unwrap();
        let questions = |reply| match reply {
            IpcResponse::DirectionQuestions(list) => {
                list.into_iter().map(|q| q.folder).collect::<Vec<_>>()
            }
            other => panic!("{other:?}"),
        };
        let asked = questions(send(IpcCommand::GetDirectionQuestions).await);
        assert_eq!(asked, ["Photos", "Pictures", "Videos"]);
        let answer = |scope: &str, folder: &str, download| crate::direction::DirectionAnswer {
            scope: scope.to_string(),
            folder: folder.to_string(),
            download,
        };
        // One wrong answer changes nothing
        let wrong = vec![answer("home", "Videos", true), answer("custom", "No", true)];
        let reply = send(IpcCommand::AnswerDirectionQuestions(wrong)).await;
        assert!(matches!(reply, IpcResponse::Err(_)));
        assert_eq!(config().await.upload_only_folders, ["Pictures", "Videos"]);
        let answers = vec![
            answer("home", "Pictures", true),
            answer("home", "Videos", false),
            answer("custom", "Photos", true),
        ];
        let reply = send(IpcCommand::AnswerDirectionQuestions(answers)).await;
        assert!(matches!(reply, IpcResponse::Ok(_)));
        assert_eq!(config().await.upload_only_folders, ["Videos"]);
        assert!(!config().await.custom_sync_folders[0].upload_only);
        let asked = questions(send(IpcCommand::GetDirectionQuestions).await);
        assert!(asked.is_empty());

        // The other default
        send(IpcCommand::SetNewFoldersUploadOnly(false)).await;
        send(select(&[
            "Documents",
            "Music",
            "Pictures",
            "Videos",
            "Desktop",
        ]))
        .await;
        assert_eq!(config().await.upload_only_folders, ["Videos"]);
        assert!(!config().await.new_folders_upload_only);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_file_manager_places_defaults_off_and_updates_via_ipc() {
        let old = "vault_name = \"Default\"\nrclone_configured = true\n";
        let cfg: DaemonConfig = toml::from_str(old).unwrap();
        assert!(!cfg.file_manager_places);
        assert!(!DaemonConfig::default().file_manager_places);
        assert!(IpcCommand::GetFileManagerPlaces.is_read_only());
        assert!(!IpcCommand::SetFileManagerPlaces(true).is_read_only());

        let dir = std::env::temp_dir().join(format!("mycloud_ipc_places_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let state = test_state(&dir);
        let (client, server) = UnixStream::pair().unwrap();
        tokio::spawn(IpcServer::handle_connection(server, Arc::clone(&state)));
        let mut client = BufReader::new(client);
        let mut send = async |command: IpcCommand| {
            let line = serde_json::to_string(&command).unwrap() + "\n";
            client.write_all(line.as_bytes()).await.unwrap();
            let mut reply = String::new();
            client.read_line(&mut reply).await.unwrap();
            serde_json::from_str::<IpcResponse>(&reply).unwrap()
        };

        assert!(matches!(
            send(IpcCommand::GetFileManagerPlaces).await,
            IpcResponse::FileManagerPlaces(false)
        ));
        assert!(matches!(
            send(IpcCommand::SetFileManagerPlaces(true)).await,
            IpcResponse::FileManagerPlaces(true)
        ));
        assert!(state.daemon_config.read().await.file_manager_places);
        let saved = std::fs::read_to_string(&state.config_path).unwrap();
        let reloaded: DaemonConfig = toml::from_str(&saved).unwrap();
        assert!(reloaded.file_manager_places);

        assert!(matches!(
            send(IpcCommand::SetFileManagerPlaces(false)).await,
            IpcResponse::FileManagerPlaces(false)
        ));
        assert!(!state.daemon_config.read().await.file_manager_places);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_cache_of_a_remote_is_found_with_every_set_of_options() {
        let dir = std::env::temp_dir().join(format!("mycloud_ipc_dirs_{}", std::process::id()));
        for name in ["r", "r{atwem}", "r{yKcAd}", "r2{atwem}", "other"] {
            std::fs::create_dir_all(dir.join(name)).unwrap();
        }
        for name in ["r", "r{fgHij}"] {
            let mut found = dirs_of_remote(&dir, name, "/Aksync/V").unwrap();
            found.sort();
            let expected = ["r", "r{atwem}", "r{yKcAd}"].map(|n| dir.join(n).join("Aksync/V"));
            assert_eq!(found, expected);
        }
        assert!(dirs_of_remote(&dir.join("none"), "r", "")
            .unwrap()
            .is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_new_storage_is_saved_only_after_the_old_state_is_forgotten() {
        let _lock = crate::home_sync::TEST_SYNC_MUTEX.lock().await;
        let dir = std::env::temp_dir().join(format!("mycloud_ipc_switch_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = test_state(&dir);
        state
            .set_master_key(Some(zeroize::Zeroizing::new([7; 32])))
            .await;
        state.sync_state.send_replace(SyncState::Idle);
        // A WebDAV server alone has no PID in the status
        state.has_services.store(true, Ordering::SeqCst);
        let manifest = crate::home_sync::get_manifest_path(&state.target_mount_path, "Documents");
        crate::home_sync::save_manifest(&manifest, &Default::default()).unwrap();
        let cfg = state.daemon_config.read().await.clone();

        let stop_vault = async {
            let mut changes = state.sync_state.subscribe();
            changes
                .wait_for(|now| *now == SyncState::Locked)
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(manifest.exists(), "the vault is still running");
            state.has_services.store(false, Ordering::SeqCst);
        };
        // As if the daemon was killed at the moment when the new storage would be saved
        let commit = async || {
            assert!(!manifest.exists());
            assert!(state.master_key.read().await.is_none());
            assert!(
                state.services_lock.try_lock().is_err(),
                "nothing can be mounted now"
            );
            Err("killed".to_string())
        };
        let (switched, ()) =
            tokio::join!(IpcServer::switch_storage(&state, &cfg, commit), stop_vault);
        assert_eq!(switched, Err("killed".to_string()));
        assert!(state.services_lock.try_lock().is_ok());
        crate::home_sync::take_cancel_request();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_after_a_new_login_only_the_file_id_proves_the_same_account() {
        let dir = std::env::temp_dir().join(format!("mycloud_ipc_id_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let rclone = dir.join("rclone");
        let script =
            "#!/bin/sh\necho '{\"Path\":\"f\",\"Size\":64,\"IsDir\":false,\"ID\":\"id-1\"}'\n";
        std::fs::write(&rclone, script).unwrap();
        std::fs::set_permissions(&rclone, std::fs::Permissions::from_mode(0o755)).unwrap();
        let engine = CryptoEngine::from_key([7; 32]);
        let (header, _) = engine.create_v3_header();
        let cfg = |id: Option<&str>| DaemonConfig {
            rclone_remote: "r".to_string(),
            vault_verification_tag: Some("tag".to_string()),
            vault_identity: VaultIdentity::new("tag", &header, id.map(str::to_string)),
            ..DaemonConfig::default()
        };
        let storage = |prefix: Option<&str>| CloudStorage {
            rclone_bin: rclone.to_string_lossy().to_string(),
            config: None,
            remote: "r".to_string(),
            root_prefix: prefix.map(str::to_string),
        };
        let conf = "[r]\ntype = drive\ntoken = {}\n";
        for (id, prefix, expected) in [
            (Some("id-1"), None, true),
            (Some("id-2"), None, false),
            (None, None, false),
            (Some("id-1"), Some("elsewhere"), false),
        ] {
            let is_same = IpcServer::is_same_storage(&cfg(id), &storage(prefix), conf, conf).await;
            assert_eq!(is_same, expected, "{id:?} {prefix:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_folders_are_marked_when_they_become_selected() {
        let _lock = crate::home_sync::TEST_SYNC_MUTEX.lock().await;
        let dir = std::env::temp_dir().join(format!("mycloud_ipc_select_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let photos = dir.join("photos");
        std::fs::create_dir_all(&photos).unwrap();
        let state = test_state(&dir);
        let (client, server) = UnixStream::pair().unwrap();
        tokio::spawn(IpcServer::handle_connection(server, Arc::clone(&state)));
        let client = tokio::sync::Mutex::new(BufReader::new(client));
        // Sends a command and returns the marks that it has set
        let marks = |command: IpcCommand| {
            let (client, dir) = (&client, &dir);
            async move {
                let mut client = client.lock().await;
                let line = serde_json::to_string(&command).unwrap() + "\n";
                client.write_all(line.as_bytes()).await.unwrap();
                let mut line = String::new();
                client.read_line(&mut line).await.unwrap();
                let reply: IpcResponse = serde_json::from_str(&line).unwrap();
                assert!(!matches!(reply, IpcResponse::Err(_)), "{command:?}: {line}");
                let mut marks = Vec::new();
                for entry in std::fs::read_dir(dir.join("sync_state"))
                    .into_iter()
                    .flatten()
                {
                    let path = entry.unwrap().path();
                    if path.extension().is_some_and(|e| e == "selected") {
                        let name = path.file_stem().unwrap().to_string_lossy().to_string();
                        marks.push(name.split("_").take(2).collect::<Vec<_>>().join("_"));
                        std::fs::remove_file(path).unwrap();
                    }
                }
                marks.sort();
                marks
            }
        };
        let select = |names: &[&str]| {
            IpcCommand::SetSyncFolders(names.iter().map(|name| name.to_string()).collect())
        };
        let toggle = |enabled| IpcCommand::ToggleCustomSyncFolder {
            alias: "Photos".to_string(),
            enabled,
        };

        assert_eq!(marks(select(&["Documents"])).await, ["Documents"]);
        let both = marks(select(&["Documents", "Music"])).await;
        assert_eq!(both, ["Music"], "Documents was selected all the time");
        assert!(marks(select(&["Music"])).await.is_empty());
        assert_eq!(marks(select(&["Documents", "Music"])).await, ["Documents"]);

        let add = IpcCommand::AddCustomSyncFolder {
            alias: "Photos".to_string(),
            local_path: photos.to_string_lossy().to_string(),
        };
        assert_eq!(marks(add).await, ["custom_Photos"]);
        assert!(marks(toggle(true)).await.is_empty(), "it was on already");
        assert!(marks(toggle(false)).await.is_empty());

        // Known hidden files were not looked at, either
        let all = ["Documents", "Music", "custom_Photos"];
        assert!(marks(IpcCommand::SetSyncHiddenFiles(false))
            .await
            .is_empty());
        assert_eq!(marks(IpcCommand::SetSyncHiddenFiles(true)).await, all);
        assert!(marks(IpcCommand::SetSyncHiddenFiles(true)).await.is_empty());
        assert!(marks(IpcCommand::SetSyncHiddenFiles(false))
            .await
            .is_empty());

        assert_eq!(marks(toggle(true)).await, ["custom_Photos"]);

        // A running cycle ends as soon as a folder is not selected any more
        let remove = IpcCommand::RemoveCustomSyncFolder {
            alias: "Photos".to_string(),
        };
        crate::home_sync::take_cancel_request();
        for (command, is_cancelled) in [
            (select(&["Documents", "Music"]), false),
            (select(&["Documents", "Music", "Videos"]), false),
            (select(&["Videos"]), true),
            (toggle(true), false),
            (toggle(false), true),
            (remove, true),
        ] {
            let name = format!("{command:?}");
            marks(command).await;
            let was_cancelled = crate::home_sync::take_cancel_request();
            assert_eq!(was_cancelled, is_cancelled, "{name}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn auto_unlock_fixture(
        dir: &std::path::Path,
        store: Arc<crate::device_key_store::fake::FakeDeviceKeyStore>,
        timeouts: crate::device_key_store::StoreTimeouts,
        with_passphrase: bool,
    ) -> (Arc<DaemonSharedState>, zeroize::Zeroizing<[u8; 32]>, String) {
        let _ = std::fs::remove_dir_all(dir);
        std::fs::create_dir_all(dir).unwrap();
        let dmk = KeyDerivation::generate_master_key();
        let engine = CryptoEngine::from_key(*dmk);
        let tag = engine.generate_vault_verification_token().unwrap();
        let salt = [0x44u8; 16];
        let wrapped_dmk = if with_passphrase {
            let kek = KeyDerivation::derive_key("correct-pass-123", &salt).unwrap();
            Some(KeyDerivation::wrap_key(&kek, &dmk).unwrap())
        } else {
            None
        };
        let cfg = DaemonConfig {
            rclone_configured: true,
            rclone_remote: "remote_a".to_string(),
            vault_initialized: true,
            vault_salt_base64: Some(base64::engine::general_purpose::STANDARD.encode(salt)),
            vault_verification_tag: Some(tag.clone()),
            wrapped_dmk,
            ..DaemonConfig::default()
        };
        cfg.save_to(&dir.join("config.toml")).unwrap();
        let state = Arc::new(DaemonSharedState {
            sync_state: watch::channel(SyncState::Locked).0,
            rclone_pid: Arc::new(RwLock::new(None)),
            fuse_pid: Arc::new(RwLock::new(None)),
            raw_mount_path: Arc::new(RwLock::new(dir.join("raw"))),
            target_mount_path: dir.join("vault"),
            config_path: dir.join("config.toml"),
            daemon_config: Arc::new(RwLock::new(cfg)),
            shutdown_sender: tokio::sync::mpsc::channel(1).0,
            rclone_stats: Arc::new(RwLock::new(TransferStatsPayload::default())),
            rclone_bin: "true".to_string(),
            master_key: Arc::new(RwLock::new(None)),
            vault_init_lock: tokio::sync::Mutex::new(()),
            services_lock: tokio::sync::Mutex::new(()),
            has_services: AtomicBool::new(false),
            shutting_down: AtomicBool::new(false),
            places_changed: Arc::new(tokio::sync::Notify::new()),
            device_key_store: store,
            store_timeouts: timeouts,
            auto_unlock: crate::device_key_store::AutoUnlockState::default(),
            auto_unlock_lock: tokio::sync::Mutex::new(()),
            socket: std::sync::Mutex::default(),
            sync_status: crate::home_sync::SyncStatusBoard::default(),
            optimizations: crate::config::OptimizationConfig::default(),
            rc_addr: "127.0.0.1:1".to_string(),
            rc_user: "mycloud".to_string(),
            rc_pass: "testpass".to_string(),
        });
        (state, dmk, tag)
    }

    async fn ipc_call(client: &mut BufReader<UnixStream>, command: IpcCommand) -> IpcResponse {
        let line = serde_json::to_string(&command).unwrap() + "\n";
        client.get_mut().write_all(line.as_bytes()).await.unwrap();
        client.get_mut().flush().await.unwrap();
        let mut response = String::new();
        client.read_line(&mut response).await.unwrap();
        serde_json::from_str(response.trim()).unwrap()
    }

    fn assert_no_secret_in(haystack: &str, secret: &[u8; 32], label: &str) {
        let hex_lower = hex::encode(secret);
        let hex_upper = hex_lower.to_ascii_uppercase();
        let b64 = base64::engine::general_purpose::STANDARD.encode(secret);
        assert!(
            !haystack.contains(&hex_lower),
            "hex secret leaked in {label}"
        );
        assert!(
            !haystack.contains(&hex_upper),
            "HEX secret leaked in {label}"
        );
        assert!(!haystack.contains(&b64), "base64 secret leaked in {label}");
    }

    fn fast_timeouts() -> crate::device_key_store::StoreTimeouts {
        crate::device_key_store::StoreTimeouts {
            availability: Duration::from_millis(50),
            save: Duration::from_millis(50),
            delete: Duration::from_millis(50),
            load: Duration::from_millis(50),
        }
    }

    #[tokio::test]
    async fn test_auto_unlock_enable_disable_and_no_secret_leaks() {
        let dir =
            std::env::temp_dir().join(format!("mycloud_ipc_auto_on_off_{}", std::process::id()));
        let store = Arc::new(crate::device_key_store::fake::FakeDeviceKeyStore::new());
        let (state, dmk, tag) =
            auto_unlock_fixture(&dir, Arc::clone(&store), fast_timeouts(), false);
        assert!(IpcCommand::GetAutoUnlock.is_read_only());
        assert!(!IpcCommand::SetAutoUnlock(true).is_read_only());

        let (client, server) = UnixStream::pair().unwrap();
        tokio::spawn(IpcServer::handle_connection(server, Arc::clone(&state)));
        let mut client = BufReader::new(client);

        // Old config has auto-unlock disabled and Status omits auto_unlock_waiting.
        let old_cfg: DaemonConfig =
            toml::from_str("vault_name = \"Default\"\nrclone_configured = true\n").unwrap();
        assert!(old_cfg.wrapped_dmk_device.is_none());
        let status_json = serde_json::to_string(&IpcResponse::Status {
            state: SyncState::Locked,
            rclone_pid: None,
            fuse_pid: None,
            raw_mount_path: String::new(),
            target_mount_path: String::new(),
            sync: crate::home_sync::SyncSummary::default(),
            auto_unlock_waiting: false,
        })
        .unwrap();
        assert!(!status_json.contains("auto_unlock_waiting"));

        // Enabling while locked must fail.
        let locked_err = ipc_call(&mut client, IpcCommand::SetAutoUnlock(true)).await;
        assert!(matches!(locked_err, IpcResponse::Err(ref c) if c == "auto_unlock_vault_locked"));
        assert!(!store.has_item(&tag));

        // Unlock in memory, then enable auto-unlock.
        state.set_master_key(Some(dmk.clone())).await;
        state.set_sync_state(SyncState::Idle);
        let enabled = ipc_call(&mut client, IpcCommand::SetAutoUnlock(true)).await;
        assert!(matches!(
            enabled,
            IpcResponse::AutoUnlock(AutoUnlockStatusPayload {
                enabled: true,
                available: true
            })
        ));
        let (device_key, item_meta) = store.inspect(|s| {
            let item = s.items.get(&tag).expect("device key saved");
            (
                item.key.clone(),
                (
                    item.label.clone(),
                    item.application.clone(),
                    item.vault.clone(),
                ),
            )
        });
        assert_eq!(
            item_meta,
            (
                crate::device_key_store::ITEM_LABEL.to_string(),
                crate::device_key_store::ATTR_APPLICATION_VALUE.to_string(),
                tag.clone()
            )
        );
        assert_eq!(
            store.inspect(|s| s.load_calls),
            1,
            "must read back and verify"
        );

        let cfg_text = std::fs::read_to_string(dir.join("config.toml")).unwrap();
        assert!(cfg_text.contains("wrapped_dmk_device"));
        assert_no_secret_in(&cfg_text, device_key.as_bytes(), "config.toml");
        assert_no_secret_in(&cfg_text, &dmk, "config.toml");
        let cfg_dbg = format!("{:?}", *state.daemon_config.read().await);
        assert_no_secret_in(&cfg_dbg, device_key.as_bytes(), "DaemonConfig Debug");
        assert_no_secret_in(&cfg_dbg, &dmk, "DaemonConfig Debug");
        assert_no_secret_in(
            &format!("{device_key:?}"),
            device_key.as_bytes(),
            "DeviceKey Debug",
        );

        // Disable when store deletion fails: option is still turned off in config first.
        store.with_state(|s| {
            s.delete_error = Some(crate::device_key_store::DeviceKeyStoreError::Failed)
        });
        let off_err = ipc_call(&mut client, IpcCommand::SetAutoUnlock(false)).await;
        assert!(matches!(off_err, IpcResponse::Err(ref c) if c == "auto_unlock_off_delete_failed"));
        assert!(state
            .daemon_config
            .read()
            .await
            .wrapped_dmk_device
            .is_none());
        assert!(matches!(
            ipc_call(&mut client, IpcCommand::GetAutoUnlock).await,
            IpcResponse::AutoUnlock(AutoUnlockStatusPayload {
                enabled: false,
                available: true
            })
        ));

        // Clear error and disable again cleans up item.
        store.with_state(|s| s.delete_error = None);
        let off_ok = ipc_call(&mut client, IpcCommand::SetAutoUnlock(false)).await;
        assert!(matches!(
            off_ok,
            IpcResponse::AutoUnlock(AutoUnlockStatusPayload {
                enabled: false,
                available: true
            })
        ));
        assert!(!store.has_item(&tag));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_auto_unlock_enable_cleans_up_on_readback_mismatch_and_save_timeout() {
        let dir =
            std::env::temp_dir().join(format!("mycloud_ipc_auto_rollback_{}", std::process::id()));
        let store = Arc::new(crate::device_key_store::fake::FakeDeviceKeyStore::new());
        let (state, dmk, tag) =
            auto_unlock_fixture(&dir, Arc::clone(&store), fast_timeouts(), false);
        state.set_master_key(Some(dmk)).await;
        state.set_sync_state(SyncState::Idle);

        let (client, server) = UnixStream::pair().unwrap();
        tokio::spawn(IpcServer::handle_connection(server, Arc::clone(&state)));
        let mut client = BufReader::new(client);

        // Read-back mismatch removes saved item and does not write config.
        store.with_state(|s| {
            s.corrupt_on_readback =
                Some(crate::device_key_store::DeviceKey::from_bytes([0xee; 32]));
        });
        let err = ipc_call(&mut client, IpcCommand::SetAutoUnlock(true)).await;
        assert!(matches!(err, IpcResponse::Err(ref c) if c == "auto_unlock_verify_failed"));
        assert!(!store.has_item(&tag));
        assert!(state
            .daemon_config
            .read()
            .await
            .wrapped_dmk_device
            .is_none());

        // Save timeout triggers best-effort delete and returns key_store_timeout.
        store.with_state(|s| {
            s.corrupt_on_readback = None;
            s.save_hang = true;
        });
        let deletes_before = store.inspect(|s| s.delete_calls);
        let err = ipc_call(&mut client, IpcCommand::SetAutoUnlock(true)).await;
        assert!(matches!(err, IpcResponse::Err(ref c) if c == "key_store_timeout"));
        assert_eq!(store.inspect(|s| s.delete_calls), deletes_before + 1);
        assert!(state
            .daemon_config
            .read()
            .await
            .wrapped_dmk_device
            .is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_auto_unlock_startup_succeeds_and_lock_stays_locked() {
        let _lock = crate::home_sync::TEST_SYNC_MUTEX.lock().await;
        let dir =
            std::env::temp_dir().join(format!("mycloud_ipc_auto_start_{}", std::process::id()));
        let store = Arc::new(crate::device_key_store::fake::FakeDeviceKeyStore::new());
        let (state, dmk, tag) =
            auto_unlock_fixture(&dir, Arc::clone(&store), fast_timeouts(), false);
        let device_key = crate::device_key_store::DeviceKey::generate();
        let wrapped = KeyDerivation::wrap_key(device_key.as_bytes(), &dmk).unwrap();
        store.insert_item(&tag, device_key);
        state
            .update_config(|cfg| {
                cfg.wrapped_dmk_device = Some(wrapped);
                Ok(())
            })
            .await
            .unwrap();

        let (client, server) = UnixStream::pair().unwrap();
        tokio::spawn(IpcServer::handle_connection(server, Arc::clone(&state)));
        let mut client = BufReader::new(client);

        let mut changes = state.sync_state.subscribe();
        spawn_startup_auto_unlock(Arc::clone(&state)).await;
        tokio::time::timeout(Duration::from_secs(2), changes.changed())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(*state.sync_state.borrow(), SyncState::Connecting);
        assert_eq!(
            state.master_key.read().await.as_deref(),
            Some(&*dmk),
            "unwrapped DMK must match"
        );
        assert!(!state.auto_unlock.is_pending());

        // Lock vault stays locked and never triggers auto-unlock again in this daemon run.
        let lock = ipc_call(&mut client, IpcCommand::LockVault).await;
        assert!(matches!(lock, IpcResponse::Ok(_)));
        assert_eq!(*state.sync_state.borrow(), SyncState::Locked);
        assert!(state.master_key.read().await.is_none());
        let loads_before = store.inspect(|s| s.load_calls);
        spawn_startup_auto_unlock(Arc::clone(&state)).await;
        tokio::task::yield_now().await;
        assert_eq!(*state.sync_state.borrow(), SyncState::Locked);
        assert_eq!(store.inspect(|s| s.load_calls), loads_before);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_auto_unlock_startup_failures_stay_locked_without_deleting() {
        #[derive(Clone, Copy)]
        enum Case {
            Missing,
            WrongKey,
            OtherVault,
            HangTimeout,
            PromptDismissed,
        }
        for (idx, case) in [
            Case::Missing,
            Case::WrongKey,
            Case::OtherVault,
            Case::HangTimeout,
            Case::PromptDismissed,
        ]
        .into_iter()
        .enumerate()
        {
            let dir = std::env::temp_dir().join(format!(
                "mycloud_ipc_auto_fail_{idx}_{}",
                std::process::id()
            ));
            let store = Arc::new(crate::device_key_store::fake::FakeDeviceKeyStore::new());
            let (state, dmk, tag) =
                auto_unlock_fixture(&dir, Arc::clone(&store), fast_timeouts(), false);
            let real_key = crate::device_key_store::DeviceKey::generate();
            let wrapped = KeyDerivation::wrap_key(real_key.as_bytes(), &dmk).unwrap();
            match case {
                Case::Missing => {}
                Case::WrongKey => {
                    store.insert_item(&tag, crate::device_key_store::DeviceKey::generate());
                }
                Case::OtherVault => {
                    store.insert_item("other-vault-tag", real_key);
                }
                Case::HangTimeout => {
                    store.insert_item(&tag, real_key);
                    store.with_state(|s| s.load_hang = true);
                }
                Case::PromptDismissed => {
                    store.insert_item(&tag, real_key);
                    store.with_state(|s| {
                        s.load_error =
                            Some(crate::device_key_store::DeviceKeyStoreError::PromptDismissed)
                    });
                }
            }
            state
                .update_config(|cfg| {
                    cfg.wrapped_dmk_device = Some(wrapped.clone());
                    Ok(())
                })
                .await
                .unwrap();

            spawn_startup_auto_unlock(Arc::clone(&state)).await;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while state.auto_unlock.is_pending() && tokio::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert!(!state.auto_unlock.is_pending());
            assert_eq!(*state.sync_state.borrow(), SyncState::Locked);
            assert!(state.master_key.read().await.is_none());
            assert_eq!(
                store.inspect(|s| s.delete_calls),
                0,
                "failure must never delete"
            );
            assert_eq!(
                state
                    .daemon_config
                    .read()
                    .await
                    .wrapped_dmk_device
                    .as_deref(),
                Some(wrapped.as_str()),
                "failure must keep config"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn test_auto_unlock_waits_for_a_key_store_that_starts_later() {
        use crate::device_key_store::{load_when_started, DeviceKey, DeviceKeyStoreError};
        let store = crate::device_key_store::fake::FakeDeviceKeyStore::new();
        store.insert_item("tag", DeviceKey::generate());
        store.with_state(|s| s.load_error = Some(DeviceKeyStoreError::Unavailable));
        let limit = Duration::from_secs(20);
        assert_eq!(
            load_when_started(&store, "tag", limit).await.err(),
            Some(DeviceKeyStoreError::Unavailable),
            "a key store that never starts ends the wait"
        );

        let late = store.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(10)).await;
            late.with_state(|s| s.load_error = None);
        });
        assert!(matches!(
            load_when_started(&store, "tag", limit).await,
            Ok(Some(_))
        ));
    }

    #[tokio::test]
    async fn test_auto_unlock_does_not_start_after_an_early_lock() {
        let dir =
            std::env::temp_dir().join(format!("mycloud_ipc_auto_early_{}", std::process::id()));
        let store = Arc::new(crate::device_key_store::fake::FakeDeviceKeyStore::new());
        let (state, dmk, tag) =
            auto_unlock_fixture(&dir, Arc::clone(&store), fast_timeouts(), false);
        let key = crate::device_key_store::DeviceKey::generate();
        let wrapped = KeyDerivation::wrap_key(key.as_bytes(), &dmk).unwrap();
        store.insert_item(&tag, key);
        state
            .update_config(|cfg| {
                cfg.wrapped_dmk_device = Some(wrapped);
                Ok(())
            })
            .await
            .unwrap();

        state.auto_unlock.cancel();
        spawn_startup_auto_unlock(Arc::clone(&state)).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(store.inspect(|s| s.load_calls), 0);
        assert_eq!(*state.sync_state.borrow(), SyncState::Locked);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_auto_unlock_typed_passphrase_wins_while_loading() {
        let _lock = crate::home_sync::TEST_SYNC_MUTEX.lock().await;
        let dir =
            std::env::temp_dir().join(format!("mycloud_ipc_auto_race_{}", std::process::id()));
        let store = Arc::new(crate::device_key_store::fake::FakeDeviceKeyStore::new());
        let timeouts = crate::device_key_store::StoreTimeouts {
            availability: Duration::from_secs(1),
            save: Duration::from_secs(1),
            delete: Duration::from_secs(1),
            load: Duration::from_secs(5),
        };
        let (state, dmk, tag) = auto_unlock_fixture(&dir, Arc::clone(&store), timeouts, true);
        let device_key = crate::device_key_store::DeviceKey::generate();
        let wrapped = KeyDerivation::wrap_key(device_key.as_bytes(), &dmk).unwrap();
        let started = Arc::new(tokio::sync::Notify::new());
        let gate = Arc::new(tokio::sync::Notify::new());
        store.insert_item(&tag, device_key);
        store.with_state(|s| {
            s.load_started = Some(Arc::clone(&started));
            s.load_gate = Some(Arc::clone(&gate));
        });
        state
            .update_config(|cfg| {
                cfg.wrapped_dmk_device = Some(wrapped);
                Ok(())
            })
            .await
            .unwrap();

        let (client, server) = UnixStream::pair().unwrap();
        tokio::spawn(IpcServer::handle_connection(server, Arc::clone(&state)));
        let mut client = BufReader::new(client);

        spawn_startup_auto_unlock(Arc::clone(&state)).await;
        started.notified().await;

        // IPC answers immediately while background load waits.
        match ipc_call(&mut client, IpcCommand::GetStatus).await {
            IpcResponse::Status {
                state: sync_state,
                auto_unlock_waiting,
                ..
            } => {
                assert_eq!(sync_state, SyncState::Locked);
                assert!(auto_unlock_waiting);
            }
            other => panic!("unexpected status: {other:?}"),
        }

        // Typed passphrase succeeds immediately and cancels the in-flight load.
        let unlocked = ipc_call(
            &mut client,
            IpcCommand::UnlockVault("correct-pass-123".to_string()),
        )
        .await;
        assert!(matches!(unlocked, IpcResponse::Ok(_)));
        assert_eq!(*state.sync_state.borrow(), SyncState::Connecting);
        assert!(!state.auto_unlock.is_pending());

        // Lock vault, then release the old gate: the cancelled load must never re-unlock.
        let locked = ipc_call(&mut client, IpcCommand::LockVault).await;
        assert!(matches!(locked, IpcResponse::Ok(_)));
        gate.notify_waiters();
        tokio::task::yield_now().await;
        assert_eq!(*state.sync_state.borrow(), SyncState::Locked);
        assert!(state.master_key.read().await.is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_auto_unlock_kept_on_passphrase_change_and_removed_on_provider_switch() {
        let _lock = crate::home_sync::TEST_SYNC_MUTEX.lock().await;
        let dir =
            std::env::temp_dir().join(format!("mycloud_ipc_auto_switch_{}", std::process::id()));
        let store = Arc::new(crate::device_key_store::fake::FakeDeviceKeyStore::new());
        let (state, dmk, tag) =
            auto_unlock_fixture(&dir, Arc::clone(&store), fast_timeouts(), true);
        state.set_master_key(Some(dmk)).await;
        state.set_sync_state(SyncState::Idle);

        let (client, server) = UnixStream::pair().unwrap();
        tokio::spawn(IpcServer::handle_connection(server, Arc::clone(&state)));
        let mut client = BufReader::new(client);

        let on = ipc_call(&mut client, IpcCommand::SetAutoUnlock(true)).await;
        assert!(matches!(
            on,
            IpcResponse::AutoUnlock(AutoUnlockStatusPayload { enabled: true, .. })
        ));
        assert!(store.has_item(&tag));

        // Changing passphrase keeps both config entry and key store item.
        let changed = ipc_call(
            &mut client,
            IpcCommand::ChangePassphrase(ChangePassphrasePayload {
                current_password: "correct-pass-123".to_string(),
                new_password: "new-strong-pass-456".to_string(),
            }),
        )
        .await;
        assert!(matches!(changed, IpcResponse::Ok(_)));
        assert!(state
            .daemon_config
            .read()
            .await
            .wrapped_dmk_device
            .is_some());
        assert!(store.has_item(&tag));

        // Switching provider/storage removes both parts.
        let mut switch = CloudProviderConfigRequest::default();
        switch.provider = "s3".to_string();
        switch.remote_name = Some("remote_b".to_string());
        switch.root_prefix = Some("bucket-b".to_string());
        switch.s3_provider = Some("AWS".to_string());
        switch.s3_region = Some("us-east-1".to_string());
        switch.s3_access_key_id = Some("AKIAEXAMPLE".to_string());
        switch.s3_secret_access_key = Some("secret-value".to_string());
        let switched = ipc_call(
            &mut client,
            IpcCommand::ConfigureCloudProvider(Box::new(switch)),
        )
        .await;
        assert!(matches!(switched, IpcResponse::Ok(_)), "{switched:?}");
        assert!(state
            .daemon_config
            .read()
            .await
            .wrapped_dmk_device
            .is_none());
        assert!(!store.has_item(&tag));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
