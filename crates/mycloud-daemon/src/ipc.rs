use base64::Engine;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::process::Command;
use tokio::sync::{watch, RwLock};
use tracing::{info, warn};
use zeroize::Zeroize;

use crate::config::DaemonConfig;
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
    pub files_synced: u64,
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultInitPayload {
    pub message: String,
    pub recovery_key: String,
}

/// Storage safety and Trash lifecycle settings payload
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StorageSafetySettingsPayload {
    pub trash_retention_days: u32,
    pub trash_max_size_mb: u64,
    pub max_delete_threshold: u32,
}

/// Vault Trash usage statistics payload
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct TrashStatsPayload {
    pub file_count: u64,
    pub total_bytes: u64,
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
    CheckSetupStatus,
    GetTransferStats,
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
    GetSyncHiddenFiles,
    SetSyncHiddenFiles(bool),
    GetDriveApiCredentials,
    SetDriveApiCredentials(DriveApiCredentialsPayload),
    GetStorageSafetySettings,
    SetStorageSafetySettings(StorageSafetySettingsPayload),
    GetNetworkSettings,
    SetNetworkSettings {
        upload_limit_kbps: u64,
        download_limit_kbps: u64,
        pause_on_metered: bool,
    },
    GetTrashStats,
    EmptyTrash,
    GetSyncActivity,
    ClearSyncActivity,
    GetCloudProviderStatus,
    ConfigureCloudProvider(Box<CloudProviderConfigRequest>),
    TriggerDriveAuth,
    InitializeVault(String),
    InitializeVaultWithConfig(InitVaultRequest),
    ListRemoteVaults,
    VerifyCloudVaultRecoveryKey(VerifyRecoveryKeyPayload),
    RecoverCloudVault(RecoverCloudVaultPayload),
    UnlockVault(String),
    ChangePassphrase(ChangePassphrasePayload),
    RecoverVault(RecoverVaultPayload),
    LockVault,
    SetPaused(bool),
    TriggerSync,
    Shutdown,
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
    },
    SetupStatus(SetupStatusPayload),
    TransferStats(TransferStatsPayload),
    SyncFolders(Vec<crate::home_sync::SyncFolderInfo>),
    CustomSyncFolders(Vec<crate::config::CustomSyncFolder>),
    SyncHiddenFiles(bool),
    DriveApiCredentials(DriveApiCredentialsPayload),
    StorageSafetySettings(StorageSafetySettingsPayload),
    NetworkSettings(NetworkSettingsPayload),
    TrashStats(TrashStatsPayload),
    SyncActivity(Vec<crate::home_sync::SyncActivityEntry>),
    CloudProviderStatus(CloudProviderStatusPayload),
    RemoteVaults(Vec<String>),
    Ok(String),
    Err(String),
}

pub const MAX_IPC_LINE_BYTES: usize = 64 * 1024;

/// Shared state accessible by the IPC server
#[derive(Debug)]
pub struct DaemonSharedState {
    pub sync_state: watch::Sender<SyncState>,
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

async fn save_config_snapshot(cfg: DaemonConfig, path: PathBuf) -> Result<(), String> {
    tokio::task::spawn_blocking(move || cfg.save_to(&path))
        .await
        .map_err(|e| format!("Config save task failed: {e}"))?
        .map_err(|e| format!("Failed to save config: {e}"))
}

async fn is_vault_unlocked(state: &Arc<DaemonSharedState>) -> bool {
    let current = state.sync_state.borrow().clone();
    state.fuse_pid.read().await.is_some()
        && !matches!(current, SyncState::Locked | SyncState::SetupRequired)
}

async fn spawn_sync_from_state(state: &Arc<DaemonSharedState>) {
    let (selected, custom_folders, sync_hidden, safety_policy) = {
        let cfg = state.daemon_config.read().await;
        (
            cfg.selected_sync_folders.clone(),
            cfg.custom_sync_folders.clone(),
            cfg.sync_hidden_files,
            crate::home_sync::SyncSafetyPolicy {
                trash_retention_days: cfg.trash_retention_days,
                trash_max_size_mb: cfg.trash_max_size_mb,
                max_delete_threshold: cfg.max_delete_threshold,
            },
        )
    };
    if selected.is_empty() && !custom_folders.iter().any(|c| c.enabled) {
        return;
    }
    let rclone_bin = state.rclone_bin.clone();
    let target_mount_path = state.target_mount_path.clone();
    let sync_state = state.sync_state.clone();
    let opt = state.optimizations.clone();
    let rc_addr = state.rc_addr.clone();
    let rc_user = state.rc_user.clone();
    let rc_pass = state.rc_pass.clone();
    tokio::spawn(async move {
        let _ = crate::home_sync::execute_home_sync_with_state(
            &sync_state,
            &rclone_bin,
            &target_mount_path,
            &selected,
            &custom_folders,
            sync_hidden,
            opt.sync.transfers,
            &rc_addr,
            &opt.process.vault_rc_bind_addr,
            &rc_user,
            &rc_pass,
            safety_policy,
        )
        .await;
    });
}

fn generate_random_webdav_password() -> String {
    use rand::Rng;
    rand::thread_rng()
        .sample_iter(&rand::distributions::Alphanumeric)
        .take(32)
        .map(char::from)
        .collect()
}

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
        info!("UDS IPC Server listening at {:?}", self.socket_path);

        loop {
            tokio::select! {
                Ok((stream, _)) = listener.accept() => {
                    let state = Arc::clone(&self.shared_state);
                    tokio::spawn(async move {
                        if let Err(e) = Self::handle_connection(stream, state).await {
                            warn!("IPC client connection error: {}", e);
                        }
                    });
                }
                _ = shutdown_rx.recv() => {
                    info!("UDS IPC Server received shutdown signal");
                    break;
                }
            }
        }

        // Clean up socket file on graceful exit
        if self.socket_path.exists() {
            let _ = std::fs::remove_file(&self.socket_path);
        }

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
                Ok(IpcCommand::GetStatus) => {
                    let current_state = state.sync_state.borrow().clone();
                    let r_pid = *state.rclone_pid.read().await;
                    let f_pid = *state.fuse_pid.read().await;
                    let raw_path = state.raw_mount_path.read().await.display().to_string();
                    IpcResponse::Status {
                        state: current_state,
                        rclone_pid: r_pid,
                        fuse_pid: f_pid,
                        raw_mount_path: raw_path,
                        target_mount_path: state.target_mount_path.display().to_string(),
                    }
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
                Ok(IpcCommand::GetSyncFolders) => {
                    let selected = {
                        let cfg = state.daemon_config.read().await;
                        cfg.selected_sync_folders.clone()
                    };
                    let folders = crate::home_sync::get_user_home_folders(&selected);
                    IpcResponse::SyncFolders(folders)
                }
                Ok(IpcCommand::SetSyncFolders(folders)) => {
                    let sanitized_folders: Vec<String> = folders
                        .into_iter()
                        .filter(|f| crate::home_sync::is_valid_sync_folder_rel_path(f))
                        .collect();
                    let cfg_snapshot = {
                        let mut cfg = state.daemon_config.write().await;
                        cfg.selected_sync_folders = sanitized_folders.clone();
                        cfg.clone()
                    };
                    if let Err(e) =
                        save_config_snapshot(cfg_snapshot, state.config_path.clone()).await
                    {
                        warn!("Failed to persist selected sync folders: {}", e);
                    }

                    info!(
                        "Updated selected home sync folders: {:?}",
                        sanitized_folders
                    );

                    if is_vault_unlocked(&state).await {
                        spawn_sync_from_state(&state).await;
                    }

                    IpcResponse::Ok(format!(
                        "Configured {} sync folders",
                        sanitized_folders.len()
                    ))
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
                            crate::home_sync::get_user_home_folders(&selected_folders);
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
                            let add_res = {
                                let mut cfg = state.daemon_config.write().await;
                                if cfg.custom_sync_folders.iter().any(|c| {
                                    c.alias.eq_ignore_ascii_case(&validated.alias)
                                        || c.local_path == validated.local_path
                                }) {
                                    Err("A custom folder with this path or alias already exists"
                                        .to_string())
                                } else {
                                    cfg.custom_sync_folders.push(validated);
                                    Ok((cfg.clone(), cfg.custom_sync_folders.clone()))
                                }
                            };
                            match add_res {
                                Ok((cfg_snapshot, updated_list)) => {
                                    if let Err(e) = save_config_snapshot(
                                        cfg_snapshot,
                                        state.config_path.clone(),
                                    )
                                    .await
                                    {
                                        IpcResponse::Err(e)
                                    } else {
                                        info!(
                                            "Added custom sync folder (total: {})",
                                            updated_list.len()
                                        );
                                        if is_vault_unlocked(&state).await {
                                            spawn_sync_from_state(&state).await;
                                        }
                                        IpcResponse::CustomSyncFolders(updated_list)
                                    }
                                }
                                Err(e) => IpcResponse::Err(e),
                            }
                        }
                        Ok(Err(e)) => IpcResponse::Err(e),
                        Err(e) => IpcResponse::Err(format!("Custom folder validation failed: {e}")),
                    }
                }
                Ok(IpcCommand::ToggleCustomSyncFolder { alias, enabled }) => {
                    let toggle_res = {
                        let mut cfg = state.daemon_config.write().await;
                        if let Some(entry) = cfg
                            .custom_sync_folders
                            .iter_mut()
                            .find(|c| c.alias == alias)
                        {
                            entry.enabled = enabled;
                            Ok((cfg.clone(), cfg.custom_sync_folders.clone()))
                        } else {
                            Err(format!("Custom sync folder '{}' not found", alias))
                        }
                    };
                    match toggle_res {
                        Ok((cfg_snapshot, updated_list)) => {
                            if let Err(e) =
                                save_config_snapshot(cfg_snapshot, state.config_path.clone()).await
                            {
                                IpcResponse::Err(e)
                            } else {
                                info!("Toggled custom sync folder '{}' to {}", alias, enabled);
                                if enabled && is_vault_unlocked(&state).await {
                                    spawn_sync_from_state(&state).await;
                                }
                                IpcResponse::CustomSyncFolders(updated_list)
                            }
                        }
                        Err(e) => IpcResponse::Err(e),
                    }
                }
                Ok(IpcCommand::RemoveCustomSyncFolder { alias }) => {
                    let remove_res = {
                        let mut cfg = state.daemon_config.write().await;
                        let before_len = cfg.custom_sync_folders.len();
                        cfg.custom_sync_folders.retain(|c| c.alias != alias);
                        if cfg.custom_sync_folders.len() == before_len {
                            Err(format!("Custom sync folder '{}' not found", alias))
                        } else {
                            Ok((cfg.clone(), cfg.custom_sync_folders.clone()))
                        }
                    };
                    match remove_res {
                        Ok((cfg_snapshot, updated_list)) => {
                            if let Err(e) =
                                save_config_snapshot(cfg_snapshot, state.config_path.clone()).await
                            {
                                IpcResponse::Err(e)
                            } else {
                                let target_mount = state.target_mount_path.clone();
                                let alias_owned = alias.clone();
                                let _ = tokio::task::spawn_blocking(move || {
                                    let manifest_path = crate::home_sync::get_custom_manifest_path(
                                        &target_mount,
                                        &alias_owned,
                                    );
                                    let _ = std::fs::remove_file(manifest_path);
                                })
                                .await;
                                info!("Removed custom sync folder '{}'", alias);
                                IpcResponse::CustomSyncFolders(updated_list)
                            }
                        }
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
                    let cfg_snapshot = {
                        let mut cfg = state.daemon_config.write().await;
                        cfg.sync_hidden_files = enabled;
                        cfg.clone()
                    };
                    if let Err(e) =
                        save_config_snapshot(cfg_snapshot, state.config_path.clone()).await
                    {
                        warn!("Failed to persist sync_hidden_files: {}", e);
                    }

                    info!("Updated sync_hidden_files setting to: {}", enabled);

                    if is_vault_unlocked(&state).await {
                        spawn_sync_from_state(&state).await;
                    }

                    IpcResponse::Ok(format!("Sync hidden files set to {enabled}"))
                }
                Ok(IpcCommand::GetDriveApiCredentials) => {
                    let (cfg_client_id, cfg_client_secret, remote_name) = {
                        let cfg = state.daemon_config.read().await;
                        (
                            cfg.custom_client_id.clone(),
                            cfg.custom_client_secret.clone(),
                            cfg.rclone_remote.clone(),
                        )
                    };

                    let mut client_id = cfg_client_id.unwrap_or_default();
                    let mut client_secret = cfg_client_secret.unwrap_or_default();

                    // If not found in DaemonConfig, attempt to read from rclone config show
                    if client_id.is_empty() && client_secret.is_empty() {
                        if let Ok(output) = Command::new(&state.rclone_bin)
                            .arg("config")
                            .arg("show")
                            .arg(&remote_name)
                            .output()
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
                Ok(IpcCommand::SetDriveApiCredentials(mut payload)) => {
                    let cid = payload.client_id.trim().to_string();
                    let cs = payload.client_secret.trim().to_string();
                    if cid.contains('\n')
                        || cid.contains('\r')
                        || cid.contains('\0')
                        || cs.contains('\n')
                        || cs.contains('\r')
                        || cs.contains('\0')
                    {
                        payload.client_secret.zeroize();
                        IpcResponse::Err(
                            "Credentials cannot contain newline or NUL characters".to_string(),
                        )
                    } else {
                        let (cfg_snapshot, remote_name) = {
                            let mut cfg = state.daemon_config.write().await;
                            cfg.custom_client_id = if cid.is_empty() {
                                None
                            } else {
                                Some(cid.clone())
                            };
                            cfg.custom_client_secret = if cs.is_empty() {
                                None
                            } else {
                                Some(cs.clone())
                            };
                            (cfg.clone(), cfg.rclone_remote.clone())
                        };
                        let save_res =
                            save_config_snapshot(cfg_snapshot, state.config_path.clone()).await;

                        if state.rclone_bin != "true" {
                            info!(
                                "Updating custom Google Drive API credentials for remote '{}'",
                                remote_name
                            );
                            let conf_path =
                                crate::config::resolve_rclone_config_path(&state.rclone_bin).await;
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
                            if let Err(e) = crate::config::update_rclone_conf_keys(
                                &conf_path,
                                &remote_name,
                                &[("client_id", cid_opt), ("client_secret", cs_opt)],
                            ) {
                                warn!("Failed to update rclone.conf OAuth credentials: {}", e);
                            }
                        }

                        payload.client_secret.zeroize();
                        match save_res {
                            Ok(()) => IpcResponse::Ok(
                                "Google Drive API credentials updated successfully".to_string(),
                            ),
                            Err(e) => IpcResponse::Err(e),
                        }
                    }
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
                    if payload.trash_retention_days > 3650 {
                        IpcResponse::Err(
                            "Trash retention days must be between 0 and 3650".to_string(),
                        )
                    } else if payload.trash_max_size_mb > 1_048_576 {
                        IpcResponse::Err(
                            "Max trash size must be between 0 and 1048576 MiB".to_string(),
                        )
                    } else if payload.max_delete_threshold > 1_000_000 {
                        IpcResponse::Err(
                            "Max delete threshold must be between 0 and 1000000".to_string(),
                        )
                    } else {
                        let cfg_snapshot = {
                            let mut cfg = state.daemon_config.write().await;
                            cfg.trash_retention_days = payload.trash_retention_days;
                            cfg.trash_max_size_mb = payload.trash_max_size_mb;
                            cfg.max_delete_threshold = payload.max_delete_threshold;
                            cfg.clone()
                        };
                        if let Err(e) =
                            save_config_snapshot(cfg_snapshot, state.config_path.clone()).await
                        {
                            IpcResponse::Err(e)
                        } else {
                            crate::home_sync::reset_trash_prune_throttle();

                            let current = state.sync_state.borrow().clone();
                            let is_unlocked = state.fuse_pid.read().await.is_some()
                                && !matches!(current, SyncState::Locked | SyncState::SetupRequired);

                            if is_unlocked {
                                if matches!(&current, SyncState::Error(msg) if msg.starts_with("Mass deletion blocked"))
                                {
                                    let _ = state.sync_state.send(SyncState::Idle);
                                }

                                if payload.trash_retention_days > 0 || payload.trash_max_size_mb > 0
                                {
                                    let target_mount = state.target_mount_path.clone();
                                    let require_fuse = state.rclone_bin != "true";
                                    let retention_days = payload.trash_retention_days;
                                    let max_size_mb = payload.trash_max_size_mb;
                                    let rc_addr = state.rc_addr.clone();
                                    let vault_rc_addr =
                                        state.optimizations.process.vault_rc_bind_addr.clone();
                                    let rc_user = state.rc_user.clone();
                                    let rc_pass = state.rc_pass.clone();

                                    tokio::spawn(async move {
                                        let prune_res = tokio::task::spawn_blocking(move || {
                                            let expected_dev =
                                                crate::home_sync::verify_active_fuse_mount(
                                                    &target_mount,
                                                    require_fuse,
                                                )?;
                                            crate::home_sync::enforce_trash_policy(
                                                &target_mount,
                                                retention_days,
                                                max_size_mb,
                                                expected_dev,
                                                &|| Ok(()),
                                            )
                                        })
                                        .await;

                                        match prune_res {
                                            Ok(Ok(purged)) => {
                                                if purged > 0 {
                                                    info!(
                                                        "Immediate trash policy enforcement purged {} file(s)",
                                                        purged
                                                    );
                                                    crate::home_sync::refresh_vfs_caches(
                                                        &rc_addr,
                                                        &vault_rc_addr,
                                                        &rc_user,
                                                        &rc_pass,
                                                    )
                                                    .await;
                                                }
                                            }
                                            Ok(Err(e)) => {
                                                warn!(
                                                    "Immediate trash policy enforcement skipped: {}",
                                                    e
                                                );
                                            }
                                            Err(e) => {
                                                warn!("Immediate trash policy task failed: {}", e);
                                            }
                                        }
                                    });
                                }
                            }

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
                        let cfg_snapshot = {
                            let mut cfg = state.daemon_config.write().await;
                            cfg.upload_limit_kbps = upload_limit_kbps;
                            cfg.download_limit_kbps = download_limit_kbps;
                            cfg.pause_on_metered = pause_on_metered;
                            cfg.clone()
                        };
                        if let Err(e) =
                            save_config_snapshot(cfg_snapshot, state.config_path.clone()).await
                        {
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
                                let vault_rc_addr =
                                    state.optimizations.process.vault_rc_bind_addr.clone();
                                let rc_user = state.rc_user.clone();
                                let rc_pass = state.rc_pass.clone();
                                tokio::spawn(async move {
                                    crate::process::apply_rclone_bwlimit(
                                        &rc_addr,
                                        &vault_rc_addr,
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
                    let current = state.sync_state.borrow().clone();
                    let is_unlocked = state.fuse_pid.read().await.is_some()
                        && !matches!(current, SyncState::Locked | SyncState::SetupRequired);

                    if !is_unlocked {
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
                Ok(IpcCommand::EmptyTrash) => {
                    let current = state.sync_state.borrow().clone();
                    let is_unlocked = state.fuse_pid.read().await.is_some()
                        && !matches!(current, SyncState::Locked | SyncState::SetupRequired);

                    if !is_unlocked {
                        IpcResponse::Err(
                            "Cannot empty trash while vault is locked or unmounted".to_string(),
                        )
                    } else {
                        let target_mount = state.target_mount_path.clone();
                        let require_fuse = state.rclone_bin != "true";
                        match tokio::task::spawn_blocking(move || {
                            crate::home_sync::empty_vault_trash(&target_mount, require_fuse)
                        })
                        .await
                        {
                            Ok(Ok(purged)) => {
                                info!(
                                    "Emptied vault trash: {} file(s), {} bytes removed",
                                    purged.file_count, purged.total_bytes
                                );
                                if state.rclone_bin != "true" {
                                    crate::home_sync::refresh_vfs_caches(
                                        &state.rc_addr,
                                        &state.optimizations.process.vault_rc_bind_addr,
                                        &state.rc_user,
                                        &state.rc_pass,
                                    )
                                    .await;
                                }
                                IpcResponse::TrashStats(TrashStatsPayload {
                                    file_count: 0,
                                    total_bytes: 0,
                                })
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
                Ok(IpcCommand::TriggerDriveAuth) => {
                    let (remote_name, root_prefix, custom_id, custom_secret) = {
                        let cfg = state.daemon_config.read().await;
                        (
                            cfg.rclone_remote.clone(),
                            cfg.rclone_root_prefix.clone(),
                            cfg.custom_client_id.clone(),
                            cfg.custom_client_secret.clone(),
                        )
                    };
                    let mut req = CloudProviderConfigRequest {
                        provider: "drive".to_string(),
                        remote_name: Some(remote_name),
                        root_prefix,
                        client_id: custom_id,
                        client_secret: custom_secret,
                        s3_provider: None,
                        s3_endpoint: None,
                        s3_region: None,
                        s3_access_key_id: None,
                        s3_secret_access_key: None,
                        webdav_url: None,
                        webdav_vendor: None,
                        webdav_user: None,
                        webdav_password: None,
                    };
                    Self::handle_configure_cloud_provider(&state, &mut req).await
                }
                Ok(IpcCommand::InitializeVault(password)) => {
                    Self::handle_initialize_vault(&state, password).await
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
                        crate::home_sync::cancel_active_home_sync();
                        {
                            let mut guard = state.master_key.write().await;
                            if let Some(ref k) = *guard {
                                munlock_key_slice(k);
                            }
                            *guard = None;
                        }
                        let _ = state.sync_state.send(SyncState::Locked);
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
                        SyncState::Error(err) => IpcResponse::Err(format!(
                            "Cannot change pause state while daemon is in error state: {err}"
                        )),
                        _ => {
                            let next = if paused {
                                SyncState::Paused
                            } else {
                                SyncState::Idle
                            };
                            let _ = state.sync_state.send(next);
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
                        SyncState::Error(err) => IpcResponse::Err(format!(
                            "Cannot trigger sync while daemon is in error state: {err}"
                        )),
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
            if let Err(e) = writer.write_all(resp_json.as_bytes()).await {
                line.zeroize();
                return Err(e.into());
            }
            if let Err(e) = writer.flush().await {
                line.zeroize();
                return Err(e.into());
            }
        }

        line.zeroize();
        Ok(())
    }

    async fn upload_vault_metadata(
        state: &Arc<DaemonSharedState>,
        vault_name: &str,
        meta: &CloudVaultMetadata,
    ) -> Result<(), String> {
        if state.rclone_bin == "true" {
            return Ok(());
        }

        let (remote_name, root_prefix) = {
            let cfg = state.daemon_config.read().await;
            (cfg.rclone_remote.clone(), cfg.rclone_root_prefix.clone())
        };
        let vault_subpath = crate::process::get_remote_vault_path(vault_name);
        let target_remote = crate::process::format_remote_spec(
            &remote_name,
            root_prefix.as_deref(),
            Some(&format!("{vault_subpath}/.aksync_vault.json")),
        );

        let pid = std::process::id();
        let rand_val = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let meta_tmp_dir = crate::process::expand_cache_dir("meta_tmp");
        let _ = std::fs::create_dir_all(&meta_tmp_dir);
        let tmp_path = meta_tmp_dir.join(format!(".aksync_vault_{}_{}.json", pid, rand_val));

        let json_str = serde_json::to_string_pretty(meta).map_err(|e| e.to_string())?;
        crate::process::write_file_atomic_0600(&tmp_path, &json_str).map_err(|e| e.to_string())?;

        info!("Uploading cloud vault metadata to '{}'", target_remote);
        let mut cmd = Command::new(&state.rclone_bin);
        cmd.arg("copyto").arg(&tmp_path).arg(&target_remote);

        let output_res = cmd.output().await;
        let _ = std::fs::remove_file(&tmp_path);

        match output_res {
            Ok(out) if out.status.success() => Ok(()),
            Ok(out) => {
                let err = String::from_utf8_lossy(&out.stderr);
                warn!("rclone copyto metadata failed: {}", err);
                Err(err.trim().to_string())
            }
            Err(e) => {
                warn!("Failed to execute rclone for metadata copy: {}", e);
                Err(e.to_string())
            }
        }
    }

    async fn fetch_cloud_vault_metadata(
        state: &Arc<DaemonSharedState>,
        vault_name: &str,
    ) -> Result<CloudVaultMetadata, String> {
        if state.rclone_bin == "true" {
            return Err("Mock rclone environment: cannot fetch cloud vault metadata".to_string());
        }

        let (remote_name, root_prefix) = {
            let cfg = state.daemon_config.read().await;
            (cfg.rclone_remote.clone(), cfg.rclone_root_prefix.clone())
        };
        let vault_subpath = crate::process::get_remote_vault_path(vault_name);
        let meta_remote = crate::process::format_remote_spec(
            &remote_name,
            root_prefix.as_deref(),
            Some(&format!("{vault_subpath}/.aksync_vault.json")),
        );

        let output = Command::new(&state.rclone_bin)
            .arg("cat")
            .arg(&meta_remote)
            .output()
            .await
            .map_err(|e| format!("Failed to execute rclone cat: {}", e))?;

        if !output.status.success() {
            let err = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "Cloud vault metadata not found or inaccessible: {}",
                err.trim()
            ));
        }

        serde_json::from_slice::<CloudVaultMetadata>(&output.stdout)
            .map_err(|e| format!("Invalid cloud vault metadata format: {}", e))
    }

    async fn handle_list_remote_vaults(state: &Arc<DaemonSharedState>) -> IpcResponse {
        if state.rclone_bin == "true" {
            return IpcResponse::RemoteVaults(vec![]);
        }

        let (remote_name, root_prefix) = {
            let cfg = state.daemon_config.read().await;
            (cfg.rclone_remote.clone(), cfg.rclone_root_prefix.clone())
        };
        let aksync_remote = crate::process::format_remote_spec(
            &remote_name,
            root_prefix.as_deref(),
            Some("Aksync"),
        );

        // 1. Ensure remote Aksync directory exists
        let _ = Command::new(&state.rclone_bin)
            .arg("mkdir")
            .arg(&aksync_remote)
            .output()
            .await;

        // 2. List directories inside Aksync/
        let output = Command::new(&state.rclone_bin)
            .arg("lsf")
            .arg("--dirs-only")
            .arg(&aksync_remote)
            .output()
            .await;

        match output {
            Ok(out) if out.status.success() => {
                let text = String::from_utf8_lossy(&out.stdout);
                let vaults: Vec<String> = text
                    .lines()
                    .map(|l| l.trim().trim_end_matches('/').to_string())
                    .filter(|l| !l.is_empty())
                    .collect();
                IpcResponse::RemoteVaults(vaults)
            }
            Ok(out) => {
                let err = String::from_utf8_lossy(&out.stderr);
                warn!("rclone lsf failed: {}", err);
                IpcResponse::RemoteVaults(vec![])
            }
            Err(e) => {
                warn!("Failed to execute rclone lsf: {}", e);
                IpcResponse::RemoteVaults(vec![])
            }
        }
    }

    async fn handle_verify_cloud_vault_recovery_key(
        state: &Arc<DaemonSharedState>,
        mut payload: VerifyRecoveryKeyPayload,
    ) -> IpcResponse {
        let meta = match Self::fetch_cloud_vault_metadata(state, &payload.vault_name).await {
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

        let meta = match Self::fetch_cloud_vault_metadata(state, &payload.vault_name).await {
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

        let effective_webdav_pass = {
            let existing = state.daemon_config.read().await.webdav_password.clone();
            if let Some(pass) = existing {
                pass
            } else if state.rclone_bin != "true" {
                crate::process::read_kwallet_webdav_password(
                    "mycloud",
                    &state.optimizations.process.webdav_bind_addr,
                    &state.optimizations.process.vault_webdav_bind_addr,
                )
                .unwrap_or_else(generate_random_webdav_password)
            } else {
                generate_random_webdav_password()
            }
        };
        if state.rclone_bin != "true" {
            let _ = crate::process::write_htpasswd_file("mycloud", &effective_webdav_pass);
        }

        let cfg_snapshot = {
            let mut cfg = state.daemon_config.write().await;
            cfg.vault_name = vault_folder_name;
            cfg.vault_initialized = true;
            cfg.vault_salt_base64 = Some(new_salt_b64);
            cfg.vault_verification_tag = Some(meta.vault_verification_tag.clone());
            cfg.wrapped_dmk = Some(new_wrapped);
            cfg.wrapped_dmk_recovery = Some(meta.wrapped_dmk_recovery.clone());
            cfg.webdav_password = Some(effective_webdav_pass);
            cfg.clone()
        };
        if let Err(e) = save_config_snapshot(cfg_snapshot, state.config_path.clone()).await {
            return IpcResponse::Err(e);
        }

        {
            let mut guard = state.master_key.write().await;
            if let Some(ref old_k) = *guard {
                munlock_key_slice(old_k);
            }
            *guard = Some(dmk);
            if let Some(ref k) = *guard {
                mlock_key_slice(k);
            }
        }

        let _ = state.sync_state.send(SyncState::Connecting);
        IpcResponse::Ok("Vault recovered and unlocked successfully".to_string())
    }

    async fn handle_initialize_vault_with_config(
        state: &Arc<DaemonSharedState>,
        mut req: InitVaultRequest,
    ) -> IpcResponse {
        let _init_guard = state.vault_init_lock.lock().await;

        let clean_subpath = crate::process::get_remote_vault_path(&req.vault_name);
        let v_name = clean_subpath.trim_start_matches("Aksync/").to_string();

        if state.rclone_bin != "true"
            && Self::fetch_cloud_vault_metadata(state, &v_name)
                .await
                .is_ok()
        {
            req.password.zeroize();
            return IpcResponse::Err(
                "A vault with this name already exists in cloud storage. Please choose a different name or recover the existing vault.".to_string(),
            );
        }

        let is_already_init = {
            let cfg = state.daemon_config.read().await;
            cfg.vault_initialized
        };
        if is_already_init {
            req.password.zeroize();
            return IpcResponse::Err("Vault is already initialized".to_string());
        }

        if req.password.trim().len() < 8 {
            req.password.zeroize();
            return IpcResponse::Err(
                "Master password must be at least 8 characters long".to_string(),
            );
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

        let effective_webdav_pass = {
            let existing = state.daemon_config.read().await.webdav_password.clone();
            if let Some(pass) = existing {
                pass
            } else if state.rclone_bin != "true" {
                crate::process::read_kwallet_webdav_password(
                    "mycloud",
                    &state.optimizations.process.webdav_bind_addr,
                    &state.optimizations.process.vault_webdav_bind_addr,
                )
                .unwrap_or_else(generate_random_webdav_password)
            } else {
                generate_random_webdav_password()
            }
        };
        if state.rclone_bin != "true" {
            let _ = crate::process::write_htpasswd_file("mycloud", &effective_webdav_pass);
        }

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

        // Upload cloud vault metadata
        let meta = CloudVaultMetadata {
            vault_name: v_name.clone(),
            wrapped_dmk_recovery: wrapped_dmk_recovery.clone(),
            vault_verification_tag: v_token.clone(),
        };
        if let Err(e) = Self::upload_vault_metadata(state, &v_name, &meta).await {
            return IpcResponse::Err(format!("Failed to upload cloud vault metadata: {e}"));
        }

        let salt_b64 = base64::engine::general_purpose::STANDARD.encode(salt_bytes);
        let cfg_snapshot = {
            let mut cfg = state.daemon_config.write().await;
            if cfg.vault_initialized {
                return IpcResponse::Err("Vault is already initialized".to_string());
            }
            cfg.vault_name = v_name;
            cfg.vault_initialized = true;
            cfg.vault_salt_base64 = Some(salt_b64);
            cfg.vault_verification_tag = Some(v_token);
            cfg.wrapped_dmk = Some(wrapped_dmk);
            cfg.wrapped_dmk_recovery = Some(wrapped_dmk_recovery);
            cfg.webdav_password = Some(effective_webdav_pass);
            cfg.sync_hidden_files = state.optimizations.sync.default_sync_hidden_files;
            cfg.clone()
        };
        if let Err(e) = save_config_snapshot(cfg_snapshot, state.config_path.clone()).await {
            return IpcResponse::Err(e);
        }

        {
            let mut guard = state.master_key.write().await;
            if let Some(ref old_k) = *guard {
                munlock_key_slice(old_k);
            }
            *guard = None;
        }

        let _ = state.sync_state.send(SyncState::Locked);

        IpcResponse::Ok(format!(
            "Vault initialized successfully. Recovery Key: {}",
            *recovery_key
        ))
    }

    async fn handle_initialize_vault(
        state: &Arc<DaemonSharedState>,
        mut password: String,
    ) -> IpcResponse {
        let _init_guard = state.vault_init_lock.lock().await;

        let is_already_init = {
            let cfg = state.daemon_config.read().await;
            cfg.vault_initialized
        };
        if is_already_init {
            password.zeroize();
            return IpcResponse::Err("Vault is already initialized".to_string());
        }

        if password.trim().len() < 8 {
            password.zeroize();
            return IpcResponse::Err(
                "Master password must be at least 8 characters long".to_string(),
            );
        }

        let salt_bytes = KeyDerivation::generate_salt();
        let salt_clone = salt_bytes;
        let pass_clone = password.clone();
        let kek_res = tokio::task::spawn_blocking(move || {
            let mut p = pass_clone;
            let res = KeyDerivation::derive_key(&p, &salt_clone);
            p.zeroize();
            res
        })
        .await;

        let effective_webdav_pass = {
            let existing = state.daemon_config.read().await.webdav_password.clone();
            if let Some(pass) = existing {
                pass
            } else if state.rclone_bin != "true" {
                crate::process::read_kwallet_webdav_password(
                    "mycloud",
                    &state.optimizations.process.webdav_bind_addr,
                    &state.optimizations.process.vault_webdav_bind_addr,
                )
                .unwrap_or_else(generate_random_webdav_password)
            } else {
                generate_random_webdav_password()
            }
        };
        if state.rclone_bin != "true" {
            let _ = crate::process::write_htpasswd_file("mycloud", &effective_webdav_pass);
        }

        password.zeroize();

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

        let salt_b64 = base64::engine::general_purpose::STANDARD.encode(salt_bytes);
        let vault_name = {
            let cfg = state.daemon_config.read().await;
            cfg.vault_name.clone()
        };
        let meta = CloudVaultMetadata {
            vault_name: vault_name.clone(),
            wrapped_dmk_recovery: wrapped_dmk_recovery.clone(),
            vault_verification_tag: v_token.clone(),
        };
        if let Err(e) = Self::upload_vault_metadata(state, &vault_name, &meta).await {
            return IpcResponse::Err(format!("Failed to upload cloud vault metadata: {e}"));
        }
        let cfg_snapshot = {
            let mut cfg = state.daemon_config.write().await;
            if cfg.vault_initialized {
                return IpcResponse::Err("Vault is already initialized".to_string());
            }
            cfg.vault_initialized = true;
            cfg.vault_salt_base64 = Some(salt_b64);
            cfg.vault_verification_tag = Some(v_token);
            cfg.wrapped_dmk = Some(wrapped_dmk);
            cfg.wrapped_dmk_recovery = Some(wrapped_dmk_recovery);
            cfg.webdav_password = Some(effective_webdav_pass);
            cfg.sync_hidden_files = state.optimizations.sync.default_sync_hidden_files;
            cfg.clone()
        };
        if let Err(e) = save_config_snapshot(cfg_snapshot, state.config_path.clone()).await {
            return IpcResponse::Err(e);
        }

        {
            let mut guard = state.master_key.write().await;
            if let Some(ref old_k) = *guard {
                munlock_key_slice(old_k);
            }
            *guard = None;
        }

        let _ = state.sync_state.send(SyncState::Locked);

        IpcResponse::Ok(format!(
            "Vault initialized successfully. Recovery Key: {}",
            *recovery_key
        ))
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
                let cfg_snapshot = {
                    let mut cfg = state.daemon_config.write().await;
                    cfg.wrapped_dmk = Some(wrapped);
                    cfg.clone()
                };
                let _ = save_config_snapshot(cfg_snapshot, state.config_path.clone()).await;
            }
            dmk
        };

        let effective_webdav_pass = {
            let existing = state.daemon_config.read().await.webdav_password.clone();
            if let Some(pass) = existing {
                pass
            } else if state.rclone_bin != "true" {
                crate::process::read_kwallet_webdav_password(
                    "mycloud",
                    &state.optimizations.process.webdav_bind_addr,
                    &state.optimizations.process.vault_webdav_bind_addr,
                )
                .unwrap_or_else(generate_random_webdav_password)
            } else {
                generate_random_webdav_password()
            }
        };

        if state.rclone_bin != "true" {
            let _ = crate::process::write_htpasswd_file("mycloud", &effective_webdav_pass);
        }

        let cfg_snapshot = {
            let mut cfg = state.daemon_config.write().await;
            cfg.webdav_password = Some(effective_webdav_pass);
            cfg.clone()
        };
        let _ = save_config_snapshot(cfg_snapshot, state.config_path.clone()).await;

        {
            let mut guard = state.master_key.write().await;
            if let Some(ref old_k) = *guard {
                munlock_key_slice(old_k);
            }
            *guard = Some(dmk);
            if let Some(ref k) = *guard {
                mlock_key_slice(k);
            }
        }

        let current_sync = state.sync_state.borrow().clone();
        if current_sync == SyncState::Locked {
            let _ = state.sync_state.send(SyncState::Connecting);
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
        let cfg_snapshot = {
            let mut cfg = state.daemon_config.write().await;
            cfg.vault_salt_base64 = Some(new_salt_b64);
            cfg.wrapped_dmk = Some(new_wrapped);
            cfg.clone()
        };
        if let Err(e) = save_config_snapshot(cfg_snapshot, state.config_path.clone()).await {
            return IpcResponse::Err(e);
        }

        let current_sync = state.sync_state.borrow().clone();
        if !matches!(current_sync, SyncState::Locked | SyncState::SetupRequired) {
            let mut guard = state.master_key.write().await;
            if let Some(ref old_k) = *guard {
                munlock_key_slice(old_k);
            }
            *guard = Some(dmk);
            if let Some(ref k) = *guard {
                mlock_key_slice(k);
            }
        }

        let (vault_name, rec_wrap, v_tok) = {
            let cfg = state.daemon_config.read().await;
            (
                cfg.vault_name.clone(),
                cfg.wrapped_dmk_recovery.clone().unwrap_or_default(),
                cfg.vault_verification_tag.clone().unwrap_or_default(),
            )
        };
        let meta = CloudVaultMetadata {
            vault_name: vault_name.clone(),
            wrapped_dmk_recovery: rec_wrap,
            vault_verification_tag: v_tok,
        };
        if let Err(e) = Self::upload_vault_metadata(state, &vault_name, &meta).await {
            warn!("Failed to upload cloud vault metadata: {}", e);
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
        let cfg_snapshot = {
            let mut cfg = state.daemon_config.write().await;
            cfg.vault_salt_base64 = Some(new_salt_b64);
            cfg.wrapped_dmk = Some(new_wrapped);
            cfg.clone()
        };
        if let Err(e) = save_config_snapshot(cfg_snapshot, state.config_path.clone()).await {
            return IpcResponse::Err(e);
        }

        {
            let mut guard = state.master_key.write().await;
            if let Some(ref old_k) = *guard {
                munlock_key_slice(old_k);
            }
            *guard = Some(dmk);
            if let Some(ref k) = *guard {
                mlock_key_slice(k);
            }
        }

        let current_sync = state.sync_state.borrow().clone();
        if current_sync == SyncState::Locked {
            let _ = state.sync_state.send(SyncState::Connecting);
        }

        let (vault_name, rec_wrap, v_tok) = {
            let cfg = state.daemon_config.read().await;
            (
                cfg.vault_name.clone(),
                cfg.wrapped_dmk_recovery.clone().unwrap_or_default(),
                cfg.vault_verification_tag.clone().unwrap_or_default(),
            )
        };
        let meta = CloudVaultMetadata {
            vault_name: vault_name.clone(),
            wrapped_dmk_recovery: rec_wrap,
            vault_verification_tag: v_tok,
        };
        if let Err(e) = Self::upload_vault_metadata(state, &vault_name, &meta).await {
            warn!("Failed to upload cloud vault metadata: {}", e);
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

    async fn verify_rclone_connectivity(rclone_bin: &str, target_root: &str) -> Result<(), String> {
        let mut cmd = Command::new(rclone_bin);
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
        let result = Self::configure_cloud_provider_inner(state, req).await;
        req.scrub_secrets();
        match result {
            Ok(msg) => IpcResponse::Ok(msg),
            Err(err) => IpcResponse::Err(err),
        }
    }

    async fn configure_cloud_provider_inner(
        state: &Arc<DaemonSharedState>,
        req: &CloudProviderConfigRequest,
    ) -> Result<String, String> {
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

        let remote_name = if provider == "existing" {
            let raw = req
                .remote_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "Please select an existing rclone remote".to_string())?;
            crate::config::validate_remote_name(raw)?
        } else if let Some(raw) = req
            .remote_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            crate::config::validate_remote_name(raw)?
        } else {
            format!("aksync_{provider}")
        };

        let root_prefix =
            crate::config::validate_root_prefix(req.root_prefix.as_deref(), provider == "s3")?;

        let (old_remote, old_provider, old_root_prefix, existing_drive_cid, existing_drive_cs) = {
            let cfg = state.daemon_config.read().await;
            (
                cfg.rclone_remote.clone(),
                cfg.cloud_provider.clone(),
                cfg.rclone_root_prefix.clone(),
                cfg.custom_client_id.clone(),
                cfg.custom_client_secret.clone(),
            )
        };

        struct RcloneConfBackup {
            path: PathBuf,
            original: Option<String>,
        }
        impl RcloneConfBackup {
            fn capture(path: PathBuf) -> Self {
                let original = std::fs::read_to_string(&path).ok();
                Self { path, original }
            }
            fn restore(&self) {
                match self.original {
                    Some(ref content) => {
                        let _ = crate::config::write_file_atomic_0600(&self.path, content);
                    }
                    None => {
                        let _ = std::fs::remove_file(&self.path);
                    }
                }
            }
        }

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

            if state.rclone_bin != "true" {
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
                    let conf_path =
                        crate::config::resolve_rclone_config_path(&state.rclone_bin).await;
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
                    let _ = crate::config::update_rclone_conf_keys(
                        &conf_path,
                        &remote_name,
                        &[("client_id", cid_opt), ("client_secret", cs_opt)],
                    );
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

            if state.rclone_bin != "true" {
                let conf_path = crate::config::resolve_rclone_config_path(&state.rclone_bin).await;
                let backup = RcloneConfBackup::capture(conf_path.clone());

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

                crate::config::upsert_rclone_conf_section(&conf_path, &remote_name, &entries)?;
                let target_root =
                    crate::process::format_remote_spec(&remote_name, root_prefix.as_deref(), None);
                if let Err(e) =
                    Self::verify_rclone_connectivity(&state.rclone_bin, &target_root).await
                {
                    backup.restore();
                    return Err(e);
                }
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

            if state.rclone_bin != "true" {
                let obscured = Self::obscure_password_via_stdin(&state.rclone_bin, &pass).await?;
                let conf_path = crate::config::resolve_rclone_config_path(&state.rclone_bin).await;
                let backup = RcloneConfBackup::capture(conf_path.clone());

                let entries = [
                    ("type", "webdav"),
                    ("url", url),
                    ("vendor", vendor),
                    ("user", user),
                    ("pass", obscured.as_str()),
                ];
                let write_res =
                    crate::config::upsert_rclone_conf_section(&conf_path, &remote_name, &entries);
                drop(obscured);
                write_res?;

                let target_root =
                    crate::process::format_remote_spec(&remote_name, root_prefix.as_deref(), None);
                if let Err(e) =
                    Self::verify_rclone_connectivity(&state.rclone_bin, &target_root).await
                {
                    backup.restore();
                    return Err(e);
                }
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
                Self::verify_rclone_connectivity(&state.rclone_bin, &target_root).await?;
                effective_provider = crate::config::get_rclone_remote_type(&remote_name)
                    .unwrap_or_else(|| "custom".to_string());
            } else {
                effective_provider = "custom".to_string();
            }
        }

        let is_remote_changed = old_remote != remote_name
            || old_provider != effective_provider
            || old_root_prefix != root_prefix;
        let was_unlocked = state.master_key.read().await.is_some();

        if is_remote_changed && was_unlocked {
            crate::home_sync::cancel_active_home_sync();
            {
                let mut guard = state.master_key.write().await;
                if let Some(ref k) = *guard {
                    munlock_key_slice(k);
                }
                *guard = None;
            }
            let _ = state.sync_state.send(SyncState::Locked);
            if state.rclone_bin != "true" {
                let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
                while tokio::time::Instant::now() < deadline {
                    if state.fuse_pid.read().await.is_none()
                        && state.rclone_pid.read().await.is_none()
                    {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            }
        }

        let (cfg_snapshot, setup_complete, display_name) = {
            let mut cfg = state.daemon_config.write().await;
            cfg.rclone_remote = remote_name.clone();
            cfg.cloud_provider = effective_provider.clone();
            cfg.rclone_root_prefix = root_prefix.clone();
            cfg.rclone_configured = true;
            if provider == "drive" {
                if let Some(ref cid) = req.client_id {
                    let trimmed = cid.trim();
                    cfg.custom_client_id = if trimmed.is_empty() {
                        None
                    } else {
                        Some(trimmed.to_string())
                    };
                }
                if let Some(ref cs) = req.client_secret {
                    let trimmed = cs.trim();
                    cfg.custom_client_secret = if trimmed.is_empty() {
                        None
                    } else {
                        Some(trimmed.to_string())
                    };
                }
            }
            let display = crate::config::get_provider_display_name_for_config(&cfg);
            (cfg.clone(), cfg.is_setup_complete(), display)
        };
        save_config_snapshot(cfg_snapshot, state.config_path.clone()).await?;

        info!(
            "Cloud provider '{}' (remote '{}', prefix {:?}) configured successfully",
            display_name, remote_name, root_prefix
        );

        if setup_complete && !is_remote_changed {
            let is_unlocked = state.master_key.read().await.is_some();
            if is_unlocked {
                let _ = state.sync_state.send(SyncState::Idle);
            } else {
                let _ = state.sync_state.send(SyncState::Locked);
            }
        } else if setup_complete && !was_unlocked {
            let _ = state.sync_state.send(SyncState::Locked);
        }

        Ok(format!(
            "Cloud provider '{display_name}' (remote '{remote_name}') configured successfully"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
            serde_json::to_string(&IpcCommand::InitializeVault("supersecret123".to_string()))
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
            serde_json::to_string(&IpcCommand::InitializeVault("anothertoken123".to_string()))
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
        let set_creds_cmd = IpcCommand::SetDriveApiCredentials(DriveApiCredentialsPayload {
            client_id: "custom-id-123.apps.googleusercontent.com".to_string(),
            client_secret: "custom-secret-abc".to_string(),
        });
        let set_creds_req = serde_json::to_string(&set_creds_cmd).unwrap() + "\n";
        writer.write_all(set_creds_req.as_bytes()).await.unwrap();
        writer.flush().await.unwrap();

        response_line.clear();
        buf_reader.read_line(&mut response_line).await.unwrap();
        let set_creds_resp: IpcResponse = serde_json::from_str(response_line.trim()).unwrap();
        match set_creds_resp {
            IpcResponse::Ok(msg) => assert!(msg.contains("credentials updated")),
            _ => panic!(
                "Expected Ok response for SetDriveApiCredentials, got {:?}",
                set_creds_resp
            ),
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
            serde_json::to_string(&IpcCommand::InitializeVault("supersecret123".to_string()))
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
        let init_req = serde_json::to_string(&IpcCommand::InitializeVault(master_pass.to_string()))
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
        let webdav_pw = loaded_cfg
            .webdav_password
            .expect("webdav_password must be present");
        assert_ne!(webdav_pw, master_pass);
        assert_eq!(webdav_pw.len(), 32);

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
}
