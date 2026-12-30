use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tauri::{
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    window::Color,
    Emitter, Manager, WebviewUrl, WebviewWindowBuilder,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tracing::info;

mod single_instance;

const TRAY_ID: &str = "main-tray";

/// High-level synchronization states matching mycloud-daemon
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

/// Summary of pending work, problems, and skipped items returned inside `GetStatus`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct SyncSummary {
    pub pending_files: u64,
    pub pending_bytes: u64,
    pub verifying_files: u64,
    pub verifying_bytes: u64,
    pub problems: u64,
    pub skipped: u64,
    pub cloud_unreachable: bool,
    pub last_complete_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub opening: Option<OpeningProgress>,
}

/// The uploads of earlier runs that are left while the vault opens
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct OpeningProgress {
    pub total: u64,
    pub left: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining_secs: Option<u64>,
}

/// Single problem or skipped item returned by `GetSyncDetails`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncIssueEntry {
    pub scope: String,
    pub folder: String,
    #[serde(default)]
    pub path: String,
    pub code: String,
    #[serde(default)]
    pub count: Option<u64>,
    #[serde(default)]
    pub limit: Option<u64>,
}

/// Response payload for `GetSyncDetails`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SyncDetailsPayload {
    #[serde(default)]
    pub summary: SyncSummary,
    #[serde(default)]
    pub problems: Vec<SyncIssueEntry>,
    #[serde(default)]
    pub skipped: Vec<SyncIssueEntry>,
}

/// Daemon status response payload
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStatusPayload {
    pub state: SyncState,
    pub rclone_pid: Option<u32>,
    pub fuse_pid: Option<u32>,
    pub raw_mount_path: String,
    pub target_mount_path: String,
    #[serde(default)]
    pub sync: Option<SyncSummary>,
    #[serde(default)]
    pub auto_unlock_waiting: bool,
}

/// Setup status response payload
#[derive(Debug, Clone, Serialize, Deserialize)]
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

/// Multi-provider cloud storage configuration request
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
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

/// Active cloud provider status and discovered rclone remotes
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

/// Folder item metadata for home folders sync selection
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncFolderInfo {
    pub name: String,
    pub rel_path: String,
    pub abs_path: String,
    pub selected: bool,
    pub icon: String,
    #[serde(default)]
    pub upload_only: bool,
}

/// User-configured custom directory outside standard XDG home folders
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CustomSyncFolder {
    pub alias: String,
    pub local_path: String,
    pub enabled: bool,
    #[serde(default)]
    pub upload_only: bool,
}

/// A new folder that the vault already has files of
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirectionQuestion {
    pub scope: String,
    pub folder: String,
}

/// Whether the files that the vault has of a new folder are wanted here
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirectionAnswer {
    pub scope: String,
    pub folder: String,
    pub download: bool,
}

/// Custom Google Drive API credentials for rclone
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct DriveApiCredentialsPayload {
    #[serde(alias = "client_id")]
    pub client_id: String,
    #[serde(alias = "client_secret")]
    pub client_secret: String,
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
pub struct VersionSettings {
    pub is_enabled: bool,
    pub retention_days: u32,
    pub max_size_mb: u64,
    pub file_count: u64,
    pub total_bytes: u64,
    /// `None` while nobody has asked the cloud
    pub is_supported: Option<bool>,
}

/// The settings of one folder. `None`: the general setting applies
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct FolderSettings {
    pub sync_hidden_files: Option<bool>,
    pub max_delete_threshold: Option<u32>,
    pub trash_retention_days: Option<u32>,
    pub trash_max_size_mb: Option<u64>,
    pub keep_versions: Option<bool>,
    pub version_retention_days: Option<u32>,
    pub version_max_size_mb: Option<u64>,
    /// Names of files and folders that are not synced
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub excluded_names: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FolderSettingsEntry {
    pub scope: String,
    pub folder: String,
    #[serde(flatten)]
    pub settings: FolderSettings,
}

/// The general settings and those that single folders have of their own
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AllFolderSettings {
    pub general: FolderSettings,
    pub folders: Vec<FolderSettingsEntry>,
}

/// Vault Trash usage statistics payload
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct TrashStatsPayload {
    pub file_count: u64,
    pub total_bytes: u64,
}

/// Kind of synchronization event recorded in the bounded Sync Activity changelog
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SyncActivityKind {
    Uploaded,
    Downloaded,
    Trashed,
    DeletedLocal,
    Conflict,
    Blocked,
    ReplacedInVault,
    ReplacedLocal,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TransferState {
    Running,
    Verifying,
    Waiting,
    Retrying,
    VerificationPending,
    #[serde(other)]
    Unknown,
}

/// One file that is being transferred or waits for it
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransferItem {
    /// Path in the vault
    pub path: String,
    pub state: TransferState,
    pub size_bytes: u64,
    #[serde(default)]
    pub percent: Option<u8>,
}

/// The first files of a list, and how many there are
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransferList {
    pub total: u64,
    #[serde(default)]
    pub verification_total: u64,
    pub items: Vec<TransferItem>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Transfers {
    pub uploads: TransferList,
    pub downloads: TransferList,
}

/// Single synchronization activity entry returned from daemon IPC
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncActivityEntry {
    pub timestamp_secs: u64,
    pub kind: SyncActivityKind,
    pub scope: String,
    pub folder: String,
    pub rel_path: String,
    pub size_bytes: u64,
    pub detail: Option<String>,
    #[serde(default)]
    pub count: Option<u64>,
    #[serde(default)]
    pub limit: Option<u64>,
}

/// Automatic vault unlock status returned by `GetAutoUnlock` and `SetAutoUnlock`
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

/// Compile-time application metadata for the Settings About section
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AboutInfoPayload {
    pub app_name: String,
    pub version: String,
    pub license: String,
    pub repository_url: String,
    pub rustc_version: String,
    pub build_timestamp: String,
    pub target_triple: String,
    pub tech_stack: String,
}

/// Result of an explicit manual GitHub Releases update check
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateCheckPayload {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release_url: String,
    pub published_at: Option<String>,
}

/// Generic Daemon IPC response
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", content = "data")]
pub enum DaemonIpcResponse {
    Status(DaemonStatusPayload),
    SetupStatus(SetupStatusPayload),
    TransferStats(TransferStats),
    Transfers(Transfers),
    SyncFolders(Vec<SyncFolderInfo>),
    CustomSyncFolders(Vec<CustomSyncFolder>),
    NewFoldersUploadOnly(bool),
    FileManagerPlaces(bool),
    DirectionQuestions(Vec<DirectionQuestion>),
    SyncHiddenFiles(bool),
    DriveApiCredentials(DriveApiCredentialsPayload),
    StorageSafetySettings(StorageSafetySettingsPayload),
    NetworkSettings(NetworkSettingsPayload),
    TrashStats(TrashStatsPayload),
    VersionSettings(VersionSettings),
    FolderSettings(AllFolderSettings),
    SyncActivity(Vec<SyncActivityEntry>),
    SyncDetails(SyncDetailsPayload),
    CloudProviderStatus(CloudProviderStatusPayload),
    AutoUnlock(AutoUnlockStatusPayload),
    RemoteVaults(Vec<String>),
    Ok(String),
    Err(String),
}

/// Transfer speeds and storage statistics for frontend dashboard
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferStats {
    pub upload_speed: u64,   // Bytes per second
    pub download_speed: u64, // Bytes per second
    pub storage_used: u64,   // Bytes used
    pub storage_total: u64,  // Total quota bytes (e.g. 100 GB)
}

/// Translated labels for the system tray context menu.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrayLabels {
    pub open_window: String,
    pub hide_window: String,
    pub open_folder: String,
    pub sync_now: String,
    pub pause: String,
    pub resume: String,
    pub quit: String,
    #[serde(default)]
    pub status_tooltip: Option<String>,
}

impl Default for TrayLabels {
    fn default() -> Self {
        Self {
            open_window: "Open Dashboard".to_string(),
            hide_window: "Hide Dashboard".to_string(),
            open_folder: "Open Vault Folder".to_string(),
            sync_now: "Sync Now".to_string(),
            pause: "Pause Sync".to_string(),
            resume: "Resume Sync".to_string(),
            quit: "Quit AkSync".to_string(),
            status_tooltip: None,
        }
    }
}

fn format_tray_tooltip(status: Option<&str>) -> String {
    match status.map(str::trim).filter(|s| !s.is_empty()) {
        Some(text) => {
            let short: String = text.chars().take(200).collect();
            format!("AkSync — {short}")
        }
        None => "AkSync".to_string(),
    }
}

fn merge_tray_label(dst: &mut String, candidate: &str) {
    let trimmed = candidate.trim();
    if !trimmed.is_empty() {
        dst.clear();
        dst.extend(trimmed.chars().take(128));
    }
}

/// Shared state inside the Tauri GUI application
pub struct GuiState {
    pub socket_path: PathBuf,
    pub is_paused: AtomicBool,
    pub is_window_open: AtomicBool,
    pub dashboard_item: std::sync::Mutex<Option<MenuItem<tauri::Wry>>>,
    pub folder_item: std::sync::Mutex<Option<MenuItem<tauri::Wry>>>,
    pub sync_item: std::sync::Mutex<Option<MenuItem<tauri::Wry>>>,
    pub pause_item: std::sync::Mutex<Option<MenuItem<tauri::Wry>>>,
    pub quit_item: std::sync::Mutex<Option<MenuItem<tauri::Wry>>>,
    pub tray_labels: std::sync::Mutex<TrayLabels>,
}

impl Default for GuiState {
    fn default() -> Self {
        Self::new()
    }
}

impl GuiState {
    pub fn new() -> Self {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
        let default_sock = PathBuf::from(home).join(".cache/mycloud/mycloud.sock");
        let socket_path = std::env::var("MYCLOUD_SOCKET_PATH")
            .map(PathBuf::from)
            .unwrap_or(default_sock);

        Self {
            socket_path,
            is_paused: AtomicBool::new(false),
            is_window_open: AtomicBool::new(true),
            dashboard_item: std::sync::Mutex::new(None),
            folder_item: std::sync::Mutex::new(None),
            sync_item: std::sync::Mutex::new(None),
            pause_item: std::sync::Mutex::new(None),
            quit_item: std::sync::Mutex::new(None),
            tray_labels: std::sync::Mutex::new(TrayLabels::default()),
        }
    }

    fn current_tray_labels(&self) -> TrayLabels {
        self.tray_labels
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    /// Stores translated tray menu labels and applies them immediately to all menu items.
    pub fn set_tray_labels(&self, incoming: TrayLabels) {
        let labels = {
            let mut guard = match self.tray_labels.lock() {
                Ok(g) => g,
                Err(_) => return,
            };
            let before = guard.clone();
            merge_tray_label(&mut guard.open_window, &incoming.open_window);
            merge_tray_label(&mut guard.hide_window, &incoming.hide_window);
            merge_tray_label(&mut guard.open_folder, &incoming.open_folder);
            merge_tray_label(&mut guard.sync_now, &incoming.sync_now);
            merge_tray_label(&mut guard.pause, &incoming.pause);
            merge_tray_label(&mut guard.resume, &incoming.resume);
            merge_tray_label(&mut guard.quit, &incoming.quit);
            // Only the status has changed, which is not in the menu. An open menu must not be redrawn for that.
            if *guard == before {
                return;
            }
            guard.clone()
        };

        let is_open = self.is_window_open.load(Ordering::SeqCst);
        let is_paused = self.is_paused.load(Ordering::SeqCst);

        if let Ok(guard) = self.dashboard_item.lock() {
            if let Some(ref item) = *guard {
                let text = if is_open {
                    &labels.hide_window
                } else {
                    &labels.open_window
                };
                let _ = item.set_text(text);
            }
        }
        if let Ok(guard) = self.folder_item.lock() {
            if let Some(ref item) = *guard {
                let _ = item.set_text(&labels.open_folder);
            }
        }
        if let Ok(guard) = self.sync_item.lock() {
            if let Some(ref item) = *guard {
                let _ = item.set_text(&labels.sync_now);
            }
        }
        if let Ok(guard) = self.pause_item.lock() {
            if let Some(ref item) = *guard {
                let text = if is_paused {
                    &labels.resume
                } else {
                    &labels.pause
                };
                let _ = item.set_text(text);
            }
        }
        if let Ok(guard) = self.quit_item.lock() {
            if let Some(ref item) = *guard {
                let _ = item.set_text(&labels.quit);
            }
        }
    }

    /// Dynamically updates the Pause / Resume tray menu label using the stored translations.
    pub fn update_pause_item_label(&self, is_paused: bool) {
        let labels = self.current_tray_labels();
        if let Ok(guard) = self.pause_item.lock() {
            if let Some(ref item) = *guard {
                let label = if is_paused {
                    &labels.resume
                } else {
                    &labels.pause
                };
                let _ = item.set_text(label);
            }
        }
    }

    /// Dynamically updates open/hide dashboard tray menu label using the stored translations.
    pub fn update_dashboard_item_label(&self, is_open: bool) {
        self.is_window_open.store(is_open, Ordering::SeqCst);
        let labels = self.current_tray_labels();
        if let Ok(guard) = self.dashboard_item.lock() {
            if let Some(ref item) = *guard {
                let label = if is_open {
                    &labels.hide_window
                } else {
                    &labels.open_window
                };
                let _ = item.set_text(label);
            }
        }
    }

    /// Dynamically updates enabled/disabled state of tray actions. `mounted` tells whether the vault is still
    /// mounted in the `Error` state, i.e. only a sync run failed and can be repeated.
    pub fn update_tray_state(&self, state: &SyncState, mounted: bool) {
        let labels = self.current_tray_labels();
        let is_unlocked = match state {
            SyncState::Idle | SyncState::Syncing | SyncState::Paused => true,
            SyncState::Error(_) => mounted,
            _ => false,
        };
        if let Ok(guard) = self.folder_item.lock() {
            if let Some(ref item) = *guard {
                let _ = item.set_enabled(is_unlocked);
            }
        }
        if let Ok(guard) = self.sync_item.lock() {
            if let Some(ref item) = *guard {
                let _ = item.set_enabled(is_unlocked && !matches!(state, SyncState::Paused));
            }
        }
        if let Ok(guard) = self.pause_item.lock() {
            if let Some(ref item) = *guard {
                let _ = item.set_enabled(is_unlocked);
                let is_paused = matches!(state, SyncState::Paused);
                let label = if is_paused {
                    &labels.resume
                } else {
                    &labels.pause
                };
                let _ = item.set_text(label);
            }
        }
    }

    /// Queries the daemon via Unix Domain Socket
    pub async fn query_daemon(&self, cmd: &str) -> Result<String, String> {
        if !self.socket_path.exists() {
            return Err("Daemon socket does not exist (offline)".to_string());
        }

        tokio::time::timeout(ipc_timeout(cmd), async {
            let mut stream = UnixStream::connect(&self.socket_path)
                .await
                .map_err(|e| format!("Failed to connect to UDS: {e}"))?;

            let (reader, mut writer) = stream.split();
            let mut buf_reader = BufReader::new(reader);

            let mut command_line = cmd.to_string();
            if !command_line.ends_with('\n') {
                command_line.push('\n');
            }

            writer
                .write_all(command_line.as_bytes())
                .await
                .map_err(|e| format!("UDS write error: {e}"))?;
            writer
                .flush()
                .await
                .map_err(|e| format!("UDS flush error: {e}"))?;

            let mut response = String::new();
            buf_reader
                .read_line(&mut response)
                .await
                .map_err(|e| format!("UDS read error: {e}"))?;

            Ok(response.trim().to_string())
        })
        .await
        .map_err(|_| "Daemon IPC request timed out".to_string())?
    }
}

/// How long to wait for the daemon's answer to a command.
///
/// Commands that wait for the cloud must outlast the daemon's own limits. For a new vault this is vital: the
/// answer contains the recovery key, which is shown only once.
fn ipc_timeout(cmd: &str) -> std::time::Duration {
    const SLOW: [&str; 4] = [
        "ListRemoteVaults",
        "InitializeVaultWithConfig",
        "VerifyCloudVaultRecoveryKey",
        "RecoverCloudVault",
    ];
    // Only the command name counts, not text the user typed into the payload
    let head = cmd.split("\"data\"").next().unwrap_or(cmd);
    let secs = if head.contains("ConfigureCloudProvider") {
        // Browser login, connection check, vault check and stopping the vault before the storage changes
        900
    } else if SLOW.iter().any(|name| head.contains(name)) {
        240
    } else if head.contains("EmptyTrash") {
        // One request per file
        900
    } else if head.contains("GetTrashStats") {
        120
    } else if head.contains("SetAutoUnlock") {
        // The desktop may ask for its own password, or to create a wallet
        240
    } else {
        30
    };
    std::time::Duration::from_secs(secs)
}

/// Starts a program without waiting for it, but reaps it so that it does not stay behind as a zombie.
fn spawn_detached(program: &str, arg: &str) -> std::io::Result<()> {
    let mut child = std::process::Command::new(program).arg(arg).spawn()?;
    std::thread::spawn(move || child.wait());
    Ok(())
}

// ----------------- Tauri Commands -----------------

pub mod commands {
    use super::*;

    /// Returns the current synchronization status from mycloud-daemon
    #[tauri::command]
    pub async fn get_sync_state(
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<DaemonStatusPayload, String> {
        match state.query_daemon("{\"cmd\":\"GetStatus\"}").await {
            Ok(raw_json) => {
                let parsed: DaemonIpcResponse = serde_json::from_str(&raw_json)
                    .map_err(|e| format!("JSON parse error: {e}"))?;
                match parsed {
                    DaemonIpcResponse::Status(status) => {
                        let is_paused = matches!(status.state, SyncState::Paused);
                        state.is_paused.store(is_paused, Ordering::SeqCst);
                        state.update_tray_state(&status.state, status.fuse_pid.is_some());
                        Ok(status)
                    }
                    _ => Err("Unexpected response type from daemon".to_string()),
                }
            }
            Err(_) => {
                state.update_tray_state(&SyncState::Offline, false);
                let home = std::env::var("HOME").unwrap_or_default();
                Ok(DaemonStatusPayload {
                    state: SyncState::Offline,
                    rclone_pid: None,
                    fuse_pid: None,
                    raw_mount_path: format!("{home}/.cache/mycloud/raw_vault"),
                    target_mount_path: format!("{home}/.local/share/mycloud/vault"),
                    sync: None,
                    auto_unlock_waiting: false,
                })
            }
        }
    }

    /// Checks whether the initial setup (Drive OAuth & Vault) is complete
    #[tauri::command]
    pub async fn check_setup_status(
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<SetupStatusPayload, String> {
        match state.query_daemon("{\"cmd\":\"CheckSetupStatus\"}").await {
            Ok(raw_json) => {
                let parsed: DaemonIpcResponse = serde_json::from_str(&raw_json)
                    .map_err(|e| format!("JSON parse error: {e}"))?;
                match parsed {
                    DaemonIpcResponse::SetupStatus(payload) => Ok(payload),
                    DaemonIpcResponse::Err(e) => Err(e),
                    _ => Err("Unexpected response type from daemon".to_string()),
                }
            }
            Err(e) => Err(format!("Daemon offline: {e}")),
        }
    }

    /// Retrieves the active cloud storage provider status and discovered rclone remotes
    #[tauri::command]
    pub async fn get_cloud_provider_status(
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<CloudProviderStatusPayload, String> {
        match state
            .query_daemon("{\"cmd\":\"GetCloudProviderStatus\"}")
            .await
        {
            Ok(raw_json) => {
                let parsed: DaemonIpcResponse = serde_json::from_str(&raw_json)
                    .map_err(|e| format!("JSON parse error: {e}"))?;
                match parsed {
                    DaemonIpcResponse::CloudProviderStatus(payload) => Ok(payload),
                    DaemonIpcResponse::Err(e) => Err(e),
                    _ => Err("Unexpected response type from daemon".to_string()),
                }
            }
            Err(e) => Err(format!("Daemon offline: {e}")),
        }
    }

    /// Configures or switches the active cloud storage provider via rclone
    #[tauri::command]
    pub async fn configure_cloud_provider(
        request: CloudProviderConfigRequest,
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<String, String> {
        let provider = request.provider.trim().to_ascii_lowercase();
        let valid_provider = matches!(
            provider.as_str(),
            "drive" | "onedrive" | "dropbox" | "pcloud" | "box" | "s3" | "webdav" | "existing"
        );
        if !valid_provider {
            return Err(format!(
                "Unsupported cloud provider '{}'",
                request.provider.trim()
            ));
        }
        if let Some(ref remote) = request.remote_name {
            let trimmed = remote.trim().trim_end_matches(':');
            if !trimmed.is_empty()
                && (trimmed.len() > 64
                    || trimmed.starts_with('-')
                    || !trimmed
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'))
            {
                return Err(
                    "Remote name may only contain ASCII letters, digits, '_' and '-' (max 64 chars)"
                        .to_string(),
                );
            }
        }
        if let Some(ref prefix) = request.root_prefix {
            if prefix.contains('\0')
                || prefix.contains('\n')
                || prefix.contains('\r')
                || prefix.contains("..")
            {
                return Err("Invalid root prefix".to_string());
            }
        }

        let cmd = serde_json::to_string(&serde_json::json!({
            "cmd": "ConfigureCloudProvider",
            "data": request
        }))
        .map_err(|e| e.to_string())?;

        match state.query_daemon(&cmd).await {
            Ok(raw_json) => {
                let parsed: DaemonIpcResponse = serde_json::from_str(&raw_json)
                    .map_err(|e| format!("JSON parse error: {e}"))?;
                match parsed {
                    DaemonIpcResponse::Ok(msg) => Ok(msg),
                    DaemonIpcResponse::Err(e) => Err(e),
                    _ => Err("Unexpected response type from daemon".to_string()),
                }
            }
            Err(e) => Err(format!("Failed to contact daemon: {e}")),
        }
    }

    /// Unlocks an existing initialized cryptographic vault with master password
    #[tauri::command]
    pub async fn unlock_vault(
        password: String,
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<String, String> {
        let cmd = serde_json::to_string(&serde_json::json!({
            "cmd": "UnlockVault",
            "data": password
        }))
        .map_err(|e| e.to_string())?;

        match state.query_daemon(&cmd).await {
            Ok(raw_json) => {
                let parsed: DaemonIpcResponse = serde_json::from_str(&raw_json)
                    .map_err(|e| format!("JSON parse error: {e}"))?;
                match parsed {
                    DaemonIpcResponse::Ok(msg) => {
                        state.update_tray_state(&SyncState::Connecting, false);
                        Ok(msg)
                    }
                    DaemonIpcResponse::Err(e) => Err(e),
                    _ => Err("Unexpected response type from daemon".to_string()),
                }
            }
            Err(e) => Err(format!("Failed to contact daemon: {e}")),
        }
    }

    /// Locks cryptographic vault and drops master key from memory
    #[tauri::command]
    pub async fn lock_vault(state: tauri::State<'_, Arc<GuiState>>) -> Result<String, String> {
        match state.query_daemon("{\"cmd\":\"LockVault\"}").await {
            Ok(raw_json) => {
                let parsed: DaemonIpcResponse = serde_json::from_str(&raw_json)
                    .map_err(|e| format!("JSON parse error: {e}"))?;
                match parsed {
                    DaemonIpcResponse::Ok(msg) => {
                        state.update_tray_state(&SyncState::Locked, false);
                        Ok(msg)
                    }
                    DaemonIpcResponse::Err(e) => Err(e),
                    _ => Err("Unexpected response type from daemon".to_string()),
                }
            }
            Err(e) => Err(format!("Failed to contact daemon: {e}")),
        }
    }

    /// Changes cryptographic vault master passphrase in 0.01s via DEK/KEK wrapping
    #[tauri::command]
    pub async fn change_passphrase(
        current_password: String,
        new_password: String,
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<String, String> {
        let cmd = serde_json::to_string(&serde_json::json!({
            "cmd": "ChangePassphrase",
            "data": {
                "current_password": current_password,
                "new_password": new_password
            }
        }))
        .map_err(|e| e.to_string())?;

        match state.query_daemon(&cmd).await {
            Ok(raw_json) => {
                let parsed: DaemonIpcResponse = serde_json::from_str(&raw_json)
                    .map_err(|e| format!("JSON parse error: {e}"))?;
                match parsed {
                    DaemonIpcResponse::Ok(msg) => Ok(msg),
                    DaemonIpcResponse::Err(e) => Err(e),
                    _ => Err("Unexpected response type from daemon".to_string()),
                }
            }
            Err(e) => Err(format!("Failed to contact daemon: {e}")),
        }
    }

    /// Recovers vault using 52-character recovery key and sets new master password
    #[tauri::command]
    pub async fn recover_vault(
        recovery_key: String,
        new_password: String,
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<String, String> {
        let cmd = serde_json::to_string(&serde_json::json!({
            "cmd": "RecoverVault",
            "data": {
                "recovery_key": recovery_key,
                "new_password": new_password
            }
        }))
        .map_err(|e| e.to_string())?;

        match state.query_daemon(&cmd).await {
            Ok(raw_json) => {
                let parsed: DaemonIpcResponse = serde_json::from_str(&raw_json)
                    .map_err(|e| format!("JSON parse error: {e}"))?;
                match parsed {
                    DaemonIpcResponse::Ok(msg) => {
                        state.update_tray_state(&SyncState::Connecting, false);
                        Ok(msg)
                    }
                    DaemonIpcResponse::Err(e) => Err(e),
                    _ => Err("Unexpected response type from daemon".to_string()),
                }
            }
            Err(e) => Err(format!("Failed to contact daemon: {e}")),
        }
    }

    /// Lists all remote vaults in Google Drive under Aksync/
    #[tauri::command]
    pub async fn list_remote_vaults(
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<Vec<String>, String> {
        match state.query_daemon("{\"cmd\":\"ListRemoteVaults\"}").await {
            Ok(raw_json) => {
                let parsed: DaemonIpcResponse = serde_json::from_str(&raw_json)
                    .map_err(|e| format!("JSON parse error: {e}"))?;
                match parsed {
                    DaemonIpcResponse::RemoteVaults(vaults) => Ok(vaults),
                    DaemonIpcResponse::Err(e) => Err(e),
                    _ => Err("Unexpected response type from daemon".to_string()),
                }
            }
            Err(e) => Err(format!("Failed to contact daemon: {e}")),
        }
    }

    /// Initializes a new vault with custom name and password
    #[tauri::command]
    pub async fn initialize_vault_named(
        vault_name: String,
        password: String,
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<String, String> {
        let cmd = serde_json::to_string(&serde_json::json!({
            "cmd": "InitializeVaultWithConfig",
            "data": {
                "vault_name": vault_name,
                "password": password
            }
        }))
        .map_err(|e| e.to_string())?;

        match state.query_daemon(&cmd).await {
            Ok(raw_json) => {
                let parsed: DaemonIpcResponse = serde_json::from_str(&raw_json)
                    .map_err(|e| format!("JSON parse error: {e}"))?;
                match parsed {
                    DaemonIpcResponse::Ok(msg) => {
                        state.update_tray_state(&SyncState::Locked, false);
                        Ok(msg)
                    }
                    DaemonIpcResponse::Err(e) => Err(e),
                    _ => Err("Unexpected response type from daemon".to_string()),
                }
            }
            Err(e) => Err(format!("Failed to contact daemon: {e}")),
        }
    }

    /// Verifies 52-char recovery key against cloud vault metadata
    #[tauri::command]
    pub async fn verify_cloud_vault_recovery_key(
        vault_name: String,
        recovery_key: String,
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<String, String> {
        let cmd = serde_json::to_string(&serde_json::json!({
            "cmd": "VerifyCloudVaultRecoveryKey",
            "data": {
                "vault_name": vault_name,
                "recovery_key": recovery_key
            }
        }))
        .map_err(|e| e.to_string())?;

        match state.query_daemon(&cmd).await {
            Ok(raw_json) => {
                let parsed: DaemonIpcResponse = serde_json::from_str(&raw_json)
                    .map_err(|e| format!("JSON parse error: {e}"))?;
                match parsed {
                    DaemonIpcResponse::Ok(msg) => Ok(msg),
                    DaemonIpcResponse::Err(e) => Err(e),
                    _ => Err("Unexpected response type from daemon".to_string()),
                }
            }
            Err(e) => Err(format!("Failed to contact daemon: {e}")),
        }
    }

    /// Recovers cloud vault with recovery key and new local password
    #[tauri::command]
    pub async fn recover_cloud_vault(
        vault_name: String,
        recovery_key: String,
        new_password: String,
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<String, String> {
        let cmd = serde_json::to_string(&serde_json::json!({
            "cmd": "RecoverCloudVault",
            "data": {
                "vault_name": vault_name,
                "recovery_key": recovery_key,
                "new_password": new_password
            }
        }))
        .map_err(|e| e.to_string())?;

        match state.query_daemon(&cmd).await {
            Ok(raw_json) => {
                let parsed: DaemonIpcResponse = serde_json::from_str(&raw_json)
                    .map_err(|e| format!("JSON parse error: {e}"))?;
                match parsed {
                    DaemonIpcResponse::Ok(msg) => {
                        state.update_tray_state(&SyncState::Connecting, false);
                        Ok(msg)
                    }
                    DaemonIpcResponse::Err(e) => Err(e),
                    _ => Err("Unexpected response type from daemon".to_string()),
                }
            }
            Err(e) => Err(format!("Failed to contact daemon: {e}")),
        }
    }

    /// Returns live transfer speeds and storage statistics
    #[tauri::command]
    pub async fn get_transfer_stats(
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<TransferStats, String> {
        match state.query_daemon("{\"cmd\":\"GetTransferStats\"}").await {
            Ok(raw_json) => {
                let parsed: DaemonIpcResponse = serde_json::from_str(&raw_json)
                    .map_err(|e| format!("JSON parse error: {e}"))?;
                match parsed {
                    DaemonIpcResponse::TransferStats(stats) => Ok(stats),
                    DaemonIpcResponse::Err(e) => Err(e),
                    _ => Err("Unexpected response type from daemon".to_string()),
                }
            }
            Err(_) => Ok(TransferStats {
                upload_speed: 0,
                download_speed: 0,
                storage_used: 0,
                storage_total: 0,
            }),
        }
    }

    /// Reads the daemon's answer to a command that returns only a message
    fn parse_ok_response(raw_json: &str) -> Result<String, String> {
        match serde_json::from_str(raw_json).map_err(|e| format!("JSON parse error: {e}"))? {
            DaemonIpcResponse::Ok(msg) => Ok(msg),
            DaemonIpcResponse::Err(e) => Err(e),
            _ => Err("Unexpected response type from daemon".to_string()),
        }
    }

    /// Toggles sync pause / resume via daemon IPC
    #[tauri::command]
    pub async fn toggle_pause(
        paused: bool,
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<String, String> {
        let cmd = format!("{{\"cmd\":\"SetPaused\",\"data\":{paused}}}");
        let msg = parse_ok_response(&state.query_daemon(&cmd).await?)?;
        state.is_paused.store(paused, Ordering::SeqCst);
        state.update_pause_item_label(paused);
        Ok(msg)
    }

    /// Triggers a manual synchronization cycle via daemon IPC
    #[tauri::command]
    pub async fn trigger_sync(state: tauri::State<'_, Arc<GuiState>>) -> Result<String, String> {
        parse_ok_response(&state.query_daemon("{\"cmd\":\"TriggerSync\"}").await?)
    }

    /// Unescapes octal sequences (e.g. \040, \011, \012, \134) in /proc/self/mountinfo paths.
    pub fn unescape_mountinfo_path(raw: &str) -> std::path::PathBuf {
        let bytes = raw.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'\\' && i + 3 < bytes.len() {
                let d0 = bytes[i + 1];
                let d1 = bytes[i + 2];
                let d2 = bytes[i + 3];
                if (b'0'..=b'3').contains(&d0)
                    && (b'0'..=b'7').contains(&d1)
                    && (b'0'..=b'7').contains(&d2)
                {
                    let val = ((d0 - b'0') << 6) | ((d1 - b'0') << 3) | (d2 - b'0');
                    out.push(val);
                    i += 4;
                    continue;
                }
            }
            out.push(bytes[i]);
            i += 1;
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            std::path::PathBuf::from(std::ffi::OsString::from_vec(out))
        }
        #[cfg(not(unix))]
        {
            std::path::PathBuf::from(String::from_utf8_lossy(&out).into_owned())
        }
    }

    /// Resolves the active vault mount directory and opens it in the desktop file manager.
    pub async fn open_cloud_folder_impl(gui_state: &GuiState) -> Result<(), String> {
        let home = std::env::var("HOME").map_err(|e| e.to_string())?;
        let default_path = format!("{home}/.local/share/mycloud/vault");
        let mut path = match gui_state.query_daemon("{\"cmd\":\"GetStatus\"}").await {
            Ok(raw_json) => match serde_json::from_str::<DaemonIpcResponse>(&raw_json) {
                Ok(DaemonIpcResponse::Status(status))
                    if !status.target_mount_path.trim().is_empty() =>
                {
                    status.target_mount_path
                }
                _ => default_path,
            },
            Err(_) => default_path,
        };
        if let Some(rest) = path.strip_prefix("~/") {
            path = format!("{home}/{rest}");
        }

        let target_path = std::path::Path::new(&path);

        let is_mounted = tokio::fs::read_to_string("/proc/self/mountinfo")
            .await
            .map(|info| {
                info.lines().any(|line| {
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    if parts.len() < 7 {
                        return false;
                    }
                    let mp = unescape_mountinfo_path(parts[4]);
                    if mp.as_path() != target_path {
                        return false;
                    }
                    if let Some(dash_idx) = parts.iter().position(|&p| p == "-") {
                        if dash_idx + 1 < parts.len() {
                            return parts[dash_idx + 1].starts_with("fuse");
                        }
                    }
                    false
                })
            })
            .unwrap_or(false);

        if !is_mounted {
            return Err(
                "Encrypted vault is not mounted yet. Please unlock your vault first.".to_string(),
            );
        }

        spawn_detached("xdg-open", &path).map_err(|e| format!("Failed to open folder: {e}"))
    }

    /// Opens the user-facing decrypted target mount directory in the desktop file manager
    #[tauri::command]
    pub async fn open_cloud_folder(state: tauri::State<'_, Arc<GuiState>>) -> Result<(), String> {
        open_cloud_folder_impl(&state).await
    }

    /// Retrieves discoverable user home directories and their sync status
    #[tauri::command]
    pub async fn get_sync_folders(
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<Vec<SyncFolderInfo>, String> {
        match state.query_daemon("{\"cmd\":\"GetSyncFolders\"}").await {
            Ok(raw_json) => {
                let parsed: DaemonIpcResponse = serde_json::from_str(&raw_json)
                    .map_err(|e| format!("JSON parse error: {e}"))?;
                match parsed {
                    DaemonIpcResponse::SyncFolders(folders) => Ok(folders),
                    DaemonIpcResponse::Err(e) => Err(e),
                    _ => Err("Unexpected response type from daemon".to_string()),
                }
            }
            Err(e) => Err(format!("Daemon offline: {e}")),
        }
    }

    /// Sets user home directories to synchronize with Google Drive
    #[tauri::command]
    pub async fn set_sync_folders(
        folders: Vec<String>,
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<String, String> {
        let cmd = serde_json::to_string(&serde_json::json!({
            "cmd": "SetSyncFolders",
            "data": folders
        }))
        .map_err(|e| e.to_string())?;

        match state.query_daemon(&cmd).await {
            Ok(raw_json) => {
                let parsed: DaemonIpcResponse = serde_json::from_str(&raw_json)
                    .map_err(|e| format!("JSON parse error: {e}"))?;
                match parsed {
                    DaemonIpcResponse::Ok(msg) => Ok(msg),
                    DaemonIpcResponse::Err(e) => Err(e),
                    _ => Err("Unexpected response type from daemon".to_string()),
                }
            }
            Err(e) => Err(format!("Failed to contact daemon: {e}")),
        }
    }

    async fn parse_custom_folders_response(
        raw_json: &str,
    ) -> Result<Vec<CustomSyncFolder>, String> {
        let parsed: DaemonIpcResponse =
            serde_json::from_str(raw_json).map_err(|e| format!("JSON parse error: {e}"))?;
        match parsed {
            DaemonIpcResponse::CustomSyncFolders(folders) => Ok(folders),
            DaemonIpcResponse::Err(e) => Err(e),
            _ => Err("Unexpected response type from daemon".to_string()),
        }
    }

    /// Retrieves user-configured custom sync folders
    #[tauri::command]
    pub async fn get_custom_sync_folders(
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<Vec<CustomSyncFolder>, String> {
        match state
            .query_daemon("{\"cmd\":\"GetCustomSyncFolders\"}")
            .await
        {
            Ok(raw_json) => parse_custom_folders_response(&raw_json).await,
            Err(e) => Err(format!("Daemon offline: {e}")),
        }
    }

    /// Validates and adds a new custom folder for bidirectional vault sync
    #[tauri::command]
    pub async fn add_custom_sync_folder(
        alias: String,
        local_path: String,
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<Vec<CustomSyncFolder>, String> {
        let cmd = serde_json::to_string(&serde_json::json!({
            "cmd": "AddCustomSyncFolder",
            "data": {
                "alias": alias,
                "local_path": local_path
            }
        }))
        .map_err(|e| e.to_string())?;

        match state.query_daemon(&cmd).await {
            Ok(raw_json) => parse_custom_folders_response(&raw_json).await,
            Err(e) => Err(format!("Failed to contact daemon: {e}")),
        }
    }

    /// Enables or disables synchronization for an existing custom folder
    #[tauri::command]
    pub async fn toggle_custom_sync_folder(
        alias: String,
        enabled: bool,
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<Vec<CustomSyncFolder>, String> {
        let cmd = serde_json::to_string(&serde_json::json!({
            "cmd": "ToggleCustomSyncFolder",
            "data": {
                "alias": alias,
                "enabled": enabled
            }
        }))
        .map_err(|e| e.to_string())?;

        match state.query_daemon(&cmd).await {
            Ok(raw_json) => parse_custom_folders_response(&raw_json).await,
            Err(e) => Err(format!("Failed to contact daemon: {e}")),
        }
    }

    /// Removes a custom folder from sync tracking without deleting user files
    #[tauri::command]
    pub async fn remove_custom_sync_folder(
        alias: String,
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<Vec<CustomSyncFolder>, String> {
        let cmd = serde_json::to_string(&serde_json::json!({
            "cmd": "RemoveCustomSyncFolder",
            "data": {
                "alias": alias
            }
        }))
        .map_err(|e| e.to_string())?;

        match state.query_daemon(&cmd).await {
            Ok(raw_json) => parse_custom_folders_response(&raw_json).await,
            Err(e) => Err(format!("Failed to contact daemon: {e}")),
        }
    }

    /// Switches a synced folder between two-way sync and upload-only backup
    #[tauri::command]
    pub async fn set_upload_only(
        scope: String,
        folder: String,
        upload_only: bool,
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<String, String> {
        if !matches!(scope.as_str(), "home" | "custom") || folder.is_empty() {
            return Err(format!("Unknown sync folder '{scope}/{folder}'"));
        }
        let cmd = serde_json::to_string(&serde_json::json!({
            "cmd": "SetUploadOnly",
            "data": {
                "scope": scope,
                "folder": folder,
                "upload_only": upload_only
            }
        }))
        .map_err(|e| e.to_string())?;

        match state.query_daemon(&cmd).await {
            Ok(raw_json) => {
                let parsed: DaemonIpcResponse = serde_json::from_str(&raw_json)
                    .map_err(|e| format!("JSON parse error: {e}"))?;
                match parsed {
                    DaemonIpcResponse::Ok(msg) => Ok(msg),
                    DaemonIpcResponse::Err(e) => Err(e),
                    _ => Err("Unexpected response type from daemon".to_string()),
                }
            }
            Err(e) => Err(format!("Failed to contact daemon: {e}")),
        }
    }

    /// Sends a command to the daemon and returns its answer, with an error answer as `Err`
    async fn ask_daemon(
        state: &GuiState,
        command: &serde_json::Value,
    ) -> Result<DaemonIpcResponse, String> {
        let raw_json = state
            .query_daemon(&command.to_string())
            .await
            .map_err(|e| format!("Failed to contact daemon: {e}"))?;
        match serde_json::from_str(&raw_json).map_err(|e| format!("JSON parse error: {e}"))? {
            DaemonIpcResponse::Err(e) => Err(e),
            reply => Ok(reply),
        }
    }

    fn unexpected_reply<T>() -> Result<T, String> {
        Err("Unexpected response type from daemon".to_string())
    }

    /// Returns whether newly added folders are only uploaded
    #[tauri::command]
    pub async fn get_new_folders_upload_only(
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<bool, String> {
        let command = serde_json::json!({ "cmd": "GetNewFoldersUploadOnly" });
        match ask_daemon(&state, &command).await? {
            DaemonIpcResponse::NewFoldersUploadOnly(upload_only) => Ok(upload_only),
            _ => unexpected_reply(),
        }
    }

    /// Chooses the direction of folders that are added from now on
    #[tauri::command]
    pub async fn set_new_folders_upload_only(
        upload_only: bool,
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<bool, String> {
        let command = serde_json::json!({ "cmd": "SetNewFoldersUploadOnly", "data": upload_only });
        match ask_daemon(&state, &command).await? {
            DaemonIpcResponse::NewFoldersUploadOnly(upload_only) => Ok(upload_only),
            _ => unexpected_reply(),
        }
    }

    /// Returns whether the cloud drive and vault are shown as local WebDAV places in the file manager
    #[tauri::command]
    pub async fn get_file_manager_places(
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<bool, String> {
        let command = serde_json::json!({ "cmd": "GetFileManagerPlaces" });
        match ask_daemon(&state, &command).await? {
            DaemonIpcResponse::FileManagerPlaces(enabled) => Ok(enabled),
            _ => unexpected_reply(),
        }
    }

    /// Shows or hides the cloud drive and vault as local WebDAV places in the file manager
    #[tauri::command]
    pub async fn set_file_manager_places(
        enabled: bool,
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<bool, String> {
        let command = serde_json::json!({ "cmd": "SetFileManagerPlaces", "data": enabled });
        match ask_daemon(&state, &command).await? {
            DaemonIpcResponse::FileManagerPlaces(enabled) => Ok(enabled),
            _ => unexpected_reply(),
        }
    }

    /// Returns whether automatic startup unlock is enabled and whether a desktop key store is available
    #[tauri::command]
    pub async fn get_auto_unlock(
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<AutoUnlockStatusPayload, String> {
        let command = serde_json::json!({ "cmd": "GetAutoUnlock" });
        match ask_daemon(&state, &command).await? {
            DaemonIpcResponse::AutoUnlock(payload) => Ok(payload),
            _ => unexpected_reply(),
        }
    }

    /// Enables or disables automatic startup unlock via the desktop key store
    #[tauri::command]
    pub async fn set_auto_unlock(
        enabled: bool,
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<AutoUnlockStatusPayload, String> {
        let command = serde_json::json!({ "cmd": "SetAutoUnlock", "data": enabled });
        match ask_daemon(&state, &command).await? {
            DaemonIpcResponse::AutoUnlock(payload) => Ok(payload),
            _ => unexpected_reply(),
        }
    }

    async fn ask_about_versions(
        state: &GuiState,
        command: &serde_json::Value,
    ) -> Result<VersionSettings, String> {
        match ask_daemon(state, command).await? {
            DaemonIpcResponse::VersionSettings(settings) => Ok(settings),
            _ => unexpected_reply(),
        }
    }

    /// Returns how old versions are kept and how many there are
    #[tauri::command]
    pub async fn get_version_settings(
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<VersionSettings, String> {
        ask_about_versions(&state, &serde_json::json!({ "cmd": "GetVersionSettings" })).await
    }

    #[tauri::command]
    pub async fn set_version_settings(
        is_enabled: bool,
        retention_days: u32,
        max_size_mb: u64,
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<VersionSettings, String> {
        let command = serde_json::json!({
            "cmd": "SetVersionSettings",
            "data": {
                "is_enabled": is_enabled,
                "retention_days": retention_days,
                "max_size_mb": max_size_mb,
            }
        });
        ask_about_versions(&state, &command).await
    }

    /// Deletes all old versions for good and returns what is left
    #[tauri::command]
    pub async fn delete_old_versions(
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<VersionSettings, String> {
        ask_about_versions(&state, &serde_json::json!({ "cmd": "DeleteOldVersions" })).await
    }

    async fn ask_about_folder_settings(
        state: &GuiState,
        command: &serde_json::Value,
    ) -> Result<AllFolderSettings, String> {
        match ask_daemon(state, command).await? {
            DaemonIpcResponse::FolderSettings(settings) => Ok(settings),
            _ => unexpected_reply(),
        }
    }

    /// Returns the settings that single folders have of their own, and the general ones
    #[tauri::command]
    pub async fn get_folder_settings(
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<AllFolderSettings, String> {
        let command = serde_json::json!({ "cmd": "GetFolderSettings" });
        ask_about_folder_settings(&state, &command).await
    }

    /// Replaces all settings of one folder
    #[tauri::command]
    pub async fn set_folder_settings(
        scope: String,
        folder: String,
        settings: FolderSettings,
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<AllFolderSettings, String> {
        let entry = FolderSettingsEntry {
            scope,
            folder,
            settings,
        };
        let command = serde_json::json!({ "cmd": "SetFolderSettings", "data": entry });
        ask_about_folder_settings(&state, &command).await
    }

    /// Returns the files that are being transferred now or wait for it
    #[tauri::command]
    pub async fn get_transfers(
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<Transfers, String> {
        let command = serde_json::json!({ "cmd": "GetTransfers" });
        match ask_daemon(&state, &command).await? {
            DaemonIpcResponse::Transfers(transfers) => Ok(transfers),
            _ => unexpected_reply(),
        }
    }

    /// Returns the new folders that the vault already has files of
    #[tauri::command]
    pub async fn get_direction_questions(
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<Vec<DirectionQuestion>, String> {
        let command = serde_json::json!({ "cmd": "GetDirectionQuestions" });
        match ask_daemon(&state, &command).await? {
            DaemonIpcResponse::DirectionQuestions(questions) => Ok(questions),
            _ => unexpected_reply(),
        }
    }

    /// Decides for all these folders at once
    #[tauri::command]
    pub async fn answer_direction_questions(
        answers: Vec<DirectionAnswer>,
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<(), String> {
        let command = serde_json::json!({ "cmd": "AnswerDirectionQuestions", "data": answers });
        match ask_daemon(&state, &command).await? {
            DaemonIpcResponse::Ok(_) => Ok(()),
            _ => unexpected_reply(),
        }
    }

    async fn try_folder_picker(bin: &str, args: &[&str]) -> Result<Option<Option<String>>, String> {
        match tokio::process::Command::new(bin).args(args).output().await {
            Ok(output) => {
                if output.status.success() {
                    let selected = String::from_utf8_lossy(&output.stdout).trim().to_string();
                    if selected.is_empty() {
                        Ok(Some(None))
                    } else {
                        Ok(Some(Some(selected)))
                    }
                } else if output.status.code() == Some(1) {
                    Ok(Some(None))
                } else {
                    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                    Err(if stderr.is_empty() {
                        format!("Folder picker '{bin}' exited with status {}", output.status)
                    } else {
                        format!("Folder picker '{bin}' failed: {stderr}")
                    })
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("Failed to launch '{bin}': {e}")),
        }
    }

    /// Opens a native Linux folder picker dialog (kdialog on KDE, zenity fallback) without blocking the UI
    #[tauri::command]
    pub async fn pick_local_folder() -> Result<Option<String>, String> {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/".to_string());
        let desktop_raw = std::env::var("XDG_CURRENT_DESKTOP")
            .unwrap_or_default()
            .to_uppercase();
        let is_kde = desktop_raw.contains("KDE")
            || desktop_raw.contains("PLASMA")
            || std::env::var("KDE_FULL_SESSION").is_ok();

        let kdialog_args = [
            "--getexistingdirectory",
            &home,
            "--title",
            "Select Folder to Sync",
        ];
        let zenity_args = [
            "--file-selection",
            "--directory",
            "--title=Select Folder to Sync",
        ];
        let mut candidates: [(&str, &[&str]); 2] =
            [("kdialog", &kdialog_args), ("zenity", &zenity_args)];
        if !is_kde {
            candidates.reverse();
        }

        for (bin, args) in candidates {
            if let Some(result) = try_folder_picker(bin, args).await? {
                return Ok(result);
            }
        }

        Err(
            "No native folder picker (kdialog/zenity) found; please type the folder path manually."
                .to_string(),
        )
    }

    /// Updates the translated system tray menu labels and applies them immediately.
    #[tauri::command]
    pub fn set_tray_labels(
        app: tauri::AppHandle,
        labels: TrayLabels,
        state: tauri::State<'_, Arc<GuiState>>,
    ) {
        let tooltip = format_tray_tooltip(labels.status_tooltip.as_deref());
        state.set_tray_labels(labels);
        if let Some(tray) = app.tray_by_id(TRAY_ID) {
            let _ = tray.set_tooltip(Some(&tooltip));
        }
    }

    /// Retrieves whether hidden files should be synchronized
    #[tauri::command]
    pub async fn get_sync_hidden_files(
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<bool, String> {
        match state.query_daemon("{\"cmd\":\"GetSyncHiddenFiles\"}").await {
            Ok(raw_json) => {
                let parsed: DaemonIpcResponse = serde_json::from_str(&raw_json)
                    .map_err(|e| format!("JSON parse error: {e}"))?;
                match parsed {
                    DaemonIpcResponse::SyncHiddenFiles(val) => Ok(val),
                    DaemonIpcResponse::Err(e) => Err(e),
                    _ => Err("Unexpected response type from daemon".to_string()),
                }
            }
            Err(e) => Err(format!("Daemon offline: {e}")),
        }
    }

    /// Sets whether hidden files should be synchronized
    #[tauri::command]
    pub async fn set_sync_hidden_files(
        enabled: bool,
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<String, String> {
        let cmd = serde_json::to_string(&serde_json::json!({
            "cmd": "SetSyncHiddenFiles",
            "data": enabled
        }))
        .map_err(|e| e.to_string())?;

        match state.query_daemon(&cmd).await {
            Ok(raw_json) => {
                let parsed: DaemonIpcResponse = serde_json::from_str(&raw_json)
                    .map_err(|e| format!("JSON parse error: {e}"))?;
                match parsed {
                    DaemonIpcResponse::Ok(msg) => Ok(msg),
                    DaemonIpcResponse::Err(e) => Err(e),
                    _ => Err("Unexpected response type from daemon".to_string()),
                }
            }
            Err(e) => Err(format!("Failed to contact daemon: {e}")),
        }
    }

    /// Retrieves custom Google Drive API credentials
    #[tauri::command]
    pub async fn get_drive_api_credentials(
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<DriveApiCredentialsPayload, String> {
        match state
            .query_daemon("{\"cmd\":\"GetDriveApiCredentials\"}")
            .await
        {
            Ok(raw_json) => {
                let parsed: DaemonIpcResponse = serde_json::from_str(&raw_json)
                    .map_err(|e| format!("JSON parse error: {e}"))?;
                match parsed {
                    DaemonIpcResponse::DriveApiCredentials(payload) => Ok(payload),
                    DaemonIpcResponse::Err(e) => Err(e),
                    _ => Err("Unexpected response type from daemon".to_string()),
                }
            }
            Err(e) => Err(format!("Daemon offline: {e}")),
        }
    }

    /// Retrieves Trash lifecycle and mass-deletion threshold settings
    #[tauri::command]
    pub async fn get_storage_safety_settings(
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<StorageSafetySettingsPayload, String> {
        match state
            .query_daemon("{\"cmd\":\"GetStorageSafetySettings\"}")
            .await
        {
            Ok(raw_json) => {
                let parsed: DaemonIpcResponse = serde_json::from_str(&raw_json)
                    .map_err(|e| format!("JSON parse error: {e}"))?;
                match parsed {
                    DaemonIpcResponse::StorageSafetySettings(payload) => Ok(payload),
                    DaemonIpcResponse::Err(e) => Err(e),
                    _ => Err("Unexpected response type from daemon".to_string()),
                }
            }
            Err(e) => Err(format!("Daemon offline: {e}")),
        }
    }

    /// Updates Trash lifecycle and mass-deletion threshold settings
    #[tauri::command]
    pub async fn set_storage_safety_settings(
        trash_retention_days: u32,
        trash_max_size_mb: u64,
        max_delete_threshold: u32,
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<String, String> {
        if trash_retention_days > 3650 {
            return Err("Trash retention days must be between 0 and 3650".to_string());
        }
        if trash_max_size_mb > 1_048_576 {
            return Err("Max trash size must be between 0 and 1048576 MiB".to_string());
        }
        if max_delete_threshold > 1_000_000 {
            return Err("Max delete threshold must be between 0 and 1000000".to_string());
        }

        let cmd = serde_json::to_string(&serde_json::json!({
            "cmd": "SetStorageSafetySettings",
            "data": {
                "trash_retention_days": trash_retention_days,
                "trash_max_size_mb": trash_max_size_mb,
                "max_delete_threshold": max_delete_threshold
            }
        }))
        .map_err(|e| e.to_string())?;

        match state.query_daemon(&cmd).await {
            Ok(raw_json) => {
                let parsed: DaemonIpcResponse = serde_json::from_str(&raw_json)
                    .map_err(|e| format!("JSON parse error: {e}"))?;
                match parsed {
                    DaemonIpcResponse::Ok(msg) => Ok(msg),
                    DaemonIpcResponse::Err(e) => Err(e),
                    _ => Err("Unexpected response type from daemon".to_string()),
                }
            }
            Err(e) => Err(format!("Failed to contact daemon: {e}")),
        }
    }

    /// Retrieves on-demand Trash file count and total size
    #[tauri::command]
    pub async fn get_trash_stats(
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<TrashStatsPayload, String> {
        match state.query_daemon("{\"cmd\":\"GetTrashStats\"}").await {
            Ok(raw_json) => {
                let parsed: DaemonIpcResponse = serde_json::from_str(&raw_json)
                    .map_err(|e| format!("JSON parse error: {e}"))?;
                match parsed {
                    DaemonIpcResponse::TrashStats(stats) => Ok(stats),
                    DaemonIpcResponse::Err(e) => Err(e),
                    _ => Err("Unexpected response type from daemon".to_string()),
                }
            }
            Err(e) => Err(format!("Daemon offline: {e}")),
        }
    }

    /// Permanently empties the vault Trash directory
    #[tauri::command]
    pub async fn empty_trash(
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<TrashStatsPayload, String> {
        match state.query_daemon("{\"cmd\":\"EmptyTrash\"}").await {
            Ok(raw_json) => {
                let parsed: DaemonIpcResponse = serde_json::from_str(&raw_json)
                    .map_err(|e| format!("JSON parse error: {e}"))?;
                match parsed {
                    DaemonIpcResponse::TrashStats(stats) => Ok(stats),
                    DaemonIpcResponse::Err(e) => Err(e),
                    _ => Err("Unexpected response type from daemon".to_string()),
                }
            }
            Err(e) => Err(format!("Failed to contact daemon: {e}")),
        }
    }

    /// Retrieves detailed lists of sync problems and skipped items from the daemon
    #[tauri::command]
    pub async fn get_sync_details(
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<SyncDetailsPayload, String> {
        match state.query_daemon("{\"cmd\":\"GetSyncDetails\"}").await {
            Ok(raw_json) => {
                let parsed: DaemonIpcResponse = serde_json::from_str(&raw_json)
                    .map_err(|e| format!("JSON parse error: {e}"))?;
                match parsed {
                    DaemonIpcResponse::SyncDetails(payload) => Ok(payload),
                    DaemonIpcResponse::Err(e) => Err(e),
                    _ => Err("Unexpected response type from daemon".to_string()),
                }
            }
            Err(e) => Err(format!("Daemon offline: {e}")),
        }
    }

    /// Retrieves the bounded synchronization activity changelog from the daemon
    #[tauri::command]
    pub async fn get_sync_activity(
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<Vec<SyncActivityEntry>, String> {
        match state.query_daemon("{\"cmd\":\"GetSyncActivity\"}").await {
            Ok(raw_json) => {
                let parsed: DaemonIpcResponse = serde_json::from_str(&raw_json)
                    .map_err(|e| format!("JSON parse error: {e}"))?;
                match parsed {
                    DaemonIpcResponse::SyncActivity(entries) => Ok(entries),
                    DaemonIpcResponse::Err(e) => Err(e),
                    _ => Err("Unexpected response type from daemon".to_string()),
                }
            }
            Err(e) => Err(format!("Daemon offline: {e}")),
        }
    }

    /// Clears the synchronization activity changelog on the daemon
    #[tauri::command]
    pub async fn clear_sync_activity(
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<String, String> {
        match state.query_daemon("{\"cmd\":\"ClearSyncActivity\"}").await {
            Ok(raw_json) => {
                let parsed: DaemonIpcResponse = serde_json::from_str(&raw_json)
                    .map_err(|e| format!("JSON parse error: {e}"))?;
                match parsed {
                    DaemonIpcResponse::Ok(msg) => Ok(msg),
                    DaemonIpcResponse::Err(e) => Err(e),
                    _ => Err("Unexpected response type from daemon".to_string()),
                }
            }
            Err(e) => Err(format!("Failed to contact daemon: {e}")),
        }
    }

    pub fn parse_semver_tuple(version: &str) -> Option<(u64, u64, u64)> {
        let clean = version.trim().trim_start_matches(['v', 'V']);
        let core = clean.split(['-', '+']).next().unwrap_or("");
        if core.is_empty() {
            return None;
        }
        let mut parts = core.split('.');
        let major = parts.next()?.parse::<u64>().ok()?;
        let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
        let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
        Some((major, minor, patch))
    }

    pub fn is_newer_version(current: &str, latest: &str) -> bool {
        match (parse_semver_tuple(current), parse_semver_tuple(latest)) {
            (Some(c), Some(l)) => l > c,
            _ => false,
        }
    }

    pub fn validate_external_url(url: &str) -> Result<String, String> {
        let trimmed = url.trim();
        if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err("Invalid URL".to_string());
        }
        if trimmed == "https://github.com/wamuufan/Aksync"
            || trimmed.starts_with("https://github.com/wamuufan/Aksync/")
        {
            Ok(trimmed.to_string())
        } else {
            Err("URL is outside the allowed AkSync GitHub repository".to_string())
        }
    }

    /// Retrieves bandwidth limit and metered-connection settings from the daemon
    #[tauri::command]
    pub async fn get_network_settings(
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<NetworkSettingsPayload, String> {
        match state.query_daemon("{\"cmd\":\"GetNetworkSettings\"}").await {
            Ok(raw_json) => {
                let parsed: DaemonIpcResponse = serde_json::from_str(&raw_json)
                    .map_err(|e| format!("JSON parse error: {e}"))?;
                match parsed {
                    DaemonIpcResponse::NetworkSettings(payload) => Ok(payload),
                    DaemonIpcResponse::Err(e) => Err(e),
                    _ => Err("Unexpected response type from daemon".to_string()),
                }
            }
            Err(e) => Err(format!("Daemon offline: {e}")),
        }
    }

    /// Updates bandwidth limits and metered-connection pause toggle on the daemon
    #[tauri::command]
    pub async fn set_network_settings(
        upload_limit_kbps: u64,
        download_limit_kbps: u64,
        pause_on_metered: bool,
        state: tauri::State<'_, Arc<GuiState>>,
    ) -> Result<String, String> {
        if upload_limit_kbps > 10_485_760 || download_limit_kbps > 10_485_760 {
            return Err("Bandwidth limit must be between 0 and 10485760 KB/s".to_string());
        }

        let cmd = serde_json::to_string(&serde_json::json!({
            "cmd": "SetNetworkSettings",
            "data": {
                "upload_limit_kbps": upload_limit_kbps,
                "download_limit_kbps": download_limit_kbps,
                "pause_on_metered": pause_on_metered
            }
        }))
        .map_err(|e| e.to_string())?;

        match state.query_daemon(&cmd).await {
            Ok(raw_json) => {
                let parsed: DaemonIpcResponse = serde_json::from_str(&raw_json)
                    .map_err(|e| format!("JSON parse error: {e}"))?;
                match parsed {
                    DaemonIpcResponse::Ok(msg) => Ok(msg),
                    DaemonIpcResponse::Err(e) => Err(e),
                    _ => Err("Unexpected response type from daemon".to_string()),
                }
            }
            Err(e) => Err(format!("Failed to contact daemon: {e}")),
        }
    }

    /// Returns compile-time build metadata and application information
    #[tauri::command]
    pub fn get_about_info() -> AboutInfoPayload {
        AboutInfoPayload {
            app_name: "AkSync".to_string(),
            version: env!("CARGO_PKG_VERSION_MAJOR").to_string(),
            license: "BSD-2-Clause".to_string(),
            repository_url: "https://github.com/wamuufan/Aksync".to_string(),
            rustc_version: env!("AKSYNC_RUSTC_VERSION").to_string(),
            build_timestamp: env!("AKSYNC_BUILD_TIMESTAMP").to_string(),
            target_triple: env!("AKSYNC_TARGET_TRIPLE").to_string(),
            tech_stack: "Rust • Tauri v2 • Leptos 0.6 (WASM) • fuser • XChaCha20-Poly1305 + Argon2id (AKS3) • rclone VFS".to_string(),
        }
    }

    /// Queries GitHub Releases on explicit user request to check for a newer AkSync release
    #[tauri::command]
    pub async fn check_for_updates() -> Result<UpdateCheckPayload, String> {
        // Releases are tagged with the major version only: v5, v6, ...
        let current_version = env!("CARGO_PKG_VERSION_MAJOR").to_string();
        let fallback_releases_url = "https://github.com/wamuufan/Aksync/releases".to_string();

        let output = tokio::process::Command::new("curl")
            .args([
                "-sSL",
                "--max-time",
                "8",
                "-w",
                "\n%{http_code}",
                "-H",
                "Accept: application/vnd.github+json",
                "-H",
                "User-Agent: AkSync-UpdateChecker",
                "https://api.github.com/repos/wamuufan/Aksync/releases/latest",
            ])
            .kill_on_drop(true)
            .output()
            .await
            .map_err(|e| format!("Failed to invoke curl for update check: {e}"))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(if stderr.is_empty() {
                format!("Update check failed (curl status {})", output.status)
            } else {
                format!("Update check failed: {stderr}")
            });
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        let (body, status_str) = stdout
            .trim_end()
            .rsplit_once('\n')
            .unwrap_or(("", stdout.trim()));
        let status_code = status_str
            .trim()
            .parse::<u16>()
            .map_err(|_| "Unexpected HTTP status from GitHub Releases API".to_string())?;

        if status_code == 404 {
            return Ok(UpdateCheckPayload {
                current_version: current_version.clone(),
                latest_version: current_version,
                update_available: false,
                release_url: fallback_releases_url,
                published_at: None,
            });
        }

        if status_code != 200 {
            return Err(format!("GitHub Releases API returned HTTP {status_code}"));
        }

        let json: serde_json::Value = serde_json::from_str(body)
            .map_err(|e| format!("Failed to parse GitHub release metadata: {e}"))?;
        let tag_name = json
            .get("tag_name")
            .and_then(|v| v.as_str())
            .unwrap_or(&current_version)
            .trim();
        let latest_version = tag_name.trim_start_matches(['v', 'V']).to_string();
        let update_available = is_newer_version(&current_version, tag_name);
        let release_url = json
            .get("html_url")
            .and_then(|v| v.as_str())
            .and_then(|u| validate_external_url(u).ok())
            .unwrap_or(fallback_releases_url);
        let published_at = json
            .get("published_at")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        Ok(UpdateCheckPayload {
            current_version,
            latest_version,
            update_available,
            release_url,
            published_at,
        })
    }

    /// Opens an external AkSync GitHub URL in the user's browser, enforcing a strict URL allowlist
    #[tauri::command]
    pub fn open_external_url(url: String) -> Result<(), String> {
        let validated = validate_external_url(&url)?;
        spawn_detached("xdg-open", &validated).map_err(|e| format!("Failed to open URL: {e}"))
    }
}

// ----------------- System Cloud Tray Icon Resolution -----------------

fn load_or_render_icon(
    path: &std::path::Path,
    is_dark: bool,
) -> Option<tauri::image::Image<'static>> {
    let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
    if ext.eq_ignore_ascii_case("png") {
        if let Ok(bytes) = std::fs::read(path) {
            if let Ok(img) = tauri::image::Image::from_bytes(&bytes) {
                return Some(img);
            }
        }
    } else if ext.eq_ignore_ascii_case("svg") {
        let path_str = path.to_string_lossy();
        if path_str.contains("cloudstatus") || path_str.contains("folder-cloud") {
            let rgba = render_breeze_cloudstatus_rgba(24, 24, is_dark);
            return Some(tauri::image::Image::new_owned(rgba, 24, 24));
        }

        // Try rsvg-convert (standard in GNOME / librsvg)
        if let Ok(out) = std::process::Command::new("rsvg-convert")
            .args(["-w", "24", "-h", "24"])
            .arg(path)
            .output()
        {
            if out.status.success() && !out.stdout.is_empty() {
                if let Ok(img) = tauri::image::Image::from_bytes(&out.stdout) {
                    return Some(img);
                }
            }
        }

        // Try ImageMagick convert
        if let Ok(out) = std::process::Command::new("convert")
            .args(["-background", "none", "-resize", "24x24"])
            .arg(path)
            .arg("png:-")
            .output()
        {
            if out.status.success() && !out.stdout.is_empty() {
                if let Ok(img) = tauri::image::Image::from_bytes(&out.stdout) {
                    return Some(img);
                }
            }
        }
    }
    None
}

/// Locates cloud and sync icons from active system icon themes (KDE Breeze, GNOME Adwaita, etc.)
pub fn find_system_cloud_icon(is_dark: bool) -> Option<tauri::image::Image<'static>> {
    let home = std::env::var("HOME").unwrap_or_default();

    // 1. Detect active desktop icon theme name
    let mut theme_names = Vec::new();

    // Check KDE Plasma icon theme
    let kdeglobals = format!("{home}/.config/kdeglobals");
    if let Ok(content) = std::fs::read_to_string(&kdeglobals) {
        let mut in_icons = false;
        for line in content.lines() {
            let t = line.trim();
            if t == "[Icons]" {
                in_icons = true;
            } else if t.starts_with('[') {
                in_icons = false;
            } else if in_icons && t.starts_with("Theme=") {
                let name = t.trim_start_matches("Theme=").trim();
                if !name.is_empty() {
                    theme_names.push(name.to_string());
                }
            }
        }
    }

    // Check GTK icon theme
    for ini in &[
        format!("{home}/.config/gtk-3.0/settings.ini"),
        format!("{home}/.config/gtk-4.0/settings.ini"),
    ] {
        if let Ok(content) = std::fs::read_to_string(ini) {
            for line in content.lines() {
                if let Some((k, v)) = line.trim().split_once('=') {
                    if k.trim() == "gtk-icon-theme-name" {
                        let name = v.trim();
                        if !name.is_empty() && !theme_names.contains(&name.to_string()) {
                            theme_names.push(name.to_string());
                        }
                    }
                }
            }
        }
    }

    // Add standard fallback themes
    if is_dark {
        theme_names.push("breeze-dark".to_string());
        theme_names.push("Adwaita".to_string());
        theme_names.push("Yaru-dark".to_string());
        theme_names.push("Papirus-Dark".to_string());
    } else {
        theme_names.push("breeze".to_string());
        theme_names.push("Adwaita".to_string());
        theme_names.push("Yaru".to_string());
        theme_names.push("Papirus".to_string());
    }
    theme_names.push("hicolor".to_string());

    let search_roots = [
        format!("{home}/.local/share/icons"),
        format!("{home}/.icons"),
        "/usr/share/icons".to_string(),
        "/usr/share/pixmaps".to_string(),
    ];

    let icon_candidates = [
        "cloudstatus",
        "cloudstatus-symbolic",
        "folder-cloud-symbolic",
        "folder-cloud",
        "cloud-upload-symbolic",
        "cloud-upload",
        "cloud-download-symbolic",
        "cloud-download",
        "state-sync",
        "emblem-synchronizing",
        "emblem-synchronizing-symbolic",
    ];

    let subdirs = [
        "22x22/status",
        "24x24/status",
        "scalable/status",
        "status/22",
        "status/24",
        "status/scalable",
        "status/symbolic",
        "22x22/places",
        "24x24/places",
        "32x32/places",
        "places/22",
        "places/32",
        "places/scalable",
        "places/symbolic",
        "scalable/places",
        "22x22/actions",
        "actions/22",
        "actions/scalable",
        "22x22/apps",
        "24x24/apps",
        "32x32/apps",
        "apps/22",
        "apps/24",
        "apps/scalable",
        "scalable/apps",
        "scalable/emblems",
        "emblems/22",
        "emblems/scalable",
    ];

    for theme in &theme_names {
        for root in &search_roots {
            let theme_dir = std::path::Path::new(root).join(theme);
            if !theme_dir.exists() {
                continue;
            }

            for icon_name in &icon_candidates {
                for sub in &subdirs {
                    let dir = theme_dir.join(sub);
                    for ext in &["png", "svg"] {
                        let path = dir.join(format!("{icon_name}.{ext}"));
                        if path.exists() {
                            if let Some(img) = load_or_render_icon(&path, is_dark) {
                                tracing::info!("Resolved system cloud tray icon: {:?}", path);
                                return Some(img);
                            }
                        }
                    }
                }
            }
        }
    }

    // Direct /usr/share/pixmaps check
    for icon_name in &icon_candidates {
        for ext in &["png", "svg"] {
            let path =
                std::path::Path::new("/usr/share/pixmaps").join(format!("{icon_name}.{ext}"));
            if path.exists() {
                if let Some(img) = load_or_render_icon(&path, is_dark) {
                    tracing::info!("Resolved system pixmap tray icon: {:?}", path);
                    return Some(img);
                }
            }
        }
    }

    None
}

/// Renders the exact KDE Breeze cloudstatus geometry as raw RGBA bytes with supersampling anti-aliasing
pub fn render_breeze_cloudstatus_rgba(width: u32, height: u32, is_dark: bool) -> Vec<u8> {
    let mut rgba = vec![0u8; (width * height * 4) as usize];
    let (r, g, b) = if is_dark {
        (252, 252, 252) // KDE Breeze Dark ColorScheme-Text #fcfcfc
    } else {
        (35, 38, 41) // KDE Breeze Light ColorScheme-Text #232629
    };

    let scale = (width.min(height) as f32) / 24.0;
    let offset_x = (width as f32 - 22.0 * scale) / 2.0;
    let offset_y = (height as f32 - 22.0 * scale) / 2.0;

    for y in 0..height {
        for x in 0..width {
            let mut inside_count = 0;
            const SAMPLES: usize = 4;
            for sy in 0..SAMPLES {
                for sx in 0..SAMPLES {
                    let px = (x as f32 + (sx as f32 + 0.5) / (SAMPLES as f32) - offset_x) / scale;
                    let py = (y as f32 + (sy as f32 + 0.5) / (SAMPLES as f32) - offset_y) / scale;

                    // Breeze cloudstatus outer geometry
                    let outer_d1 = (px - 11.0).hypot(py - 10.0) <= 6.0;
                    let outer_d2 = (px - 6.0).hypot(py - 14.0) <= 4.0;
                    let outer_d3 = (px - 15.0).hypot(py - 13.0) <= 5.0;
                    let outer_mid = (6.0..=15.0).contains(&px) && (10.0..=18.0).contains(&py);
                    let is_outer = outer_d1 || outer_d2 || outer_d3 || outer_mid;

                    // Breeze cloudstatus inner cutout geometry
                    let inner_d1 = (px - 11.0).hypot(py - 10.0) < 4.9;
                    let inner_d2 = (px - 6.0).hypot(py - 14.0) < 2.9;
                    let inner_d3 = (px - 15.0).hypot(py - 13.0) < 3.9;
                    let inner_mid = (6.0..=15.0).contains(&px) && (10.0..=17.0).contains(&py);
                    let is_inner = inner_d1 || inner_d2 || inner_d3 || inner_mid;

                    if is_outer && !is_inner {
                        inside_count += 1;
                    }
                }
            }

            let alpha =
                ((inside_count as f32) / ((SAMPLES * SAMPLES) as f32) * 255.0).round() as u8;
            let idx = ((y * width + x) * 4) as usize;
            rgba[idx] = r;
            rgba[idx + 1] = g;
            rgba[idx + 2] = b;
            rgba[idx + 3] = alpha;
        }
    }
    rgba
}

/// Generates a clean procedural cloud-sync tray icon matching the system dark/light theme
pub fn generate_cloud_sync_icon(is_dark: bool) -> tauri::image::Image<'static> {
    let rgba = render_breeze_cloudstatus_rgba(24, 24, is_dark);
    tauri::image::Image::new_owned(rgba, 24, 24)
}

fn tray_icon(is_dark: bool) -> tauri::image::Image<'static> {
    find_system_cloud_icon(is_dark).unwrap_or_else(|| generate_cloud_sync_icon(is_dark))
}

/// Opens the window in the colors of the desktop. Both the background and the script keep the first frame from
/// flashing white.
fn create_main_window(
    app: &tauri::App,
    theme: &mycloud_theme::SystemTheme,
) -> Result<(), Box<dyn std::error::Error>> {
    let json = serde_json::to_string(theme)?;
    let background = theme.palette.window;
    WebviewWindowBuilder::new(app, "main", WebviewUrl::default())
        .title("AkSync")
        .inner_size(860.0, 580.0)
        .min_inner_size(740.0, 500.0)
        .background_color(Color(background.0, background.1, background.2, 255))
        .initialization_script(format!("window.__SYSTEM_THEME__ = {json};"))
        .build()?;
    Ok(())
}

/// Tells the interface and the tray about changes of the desktop's look. Must be called on the main thread.
fn follow_system_theme(app: tauri::AppHandle, is_dark: bool) {
    let was_dark = std::cell::Cell::new(is_dark);
    let watch = mycloud_theme::detect::watch(move |theme| {
        if was_dark.replace(theme.is_dark) != theme.is_dark {
            if let Some(tray) = app.tray_by_id(TRAY_ID) {
                if let Err(e) = tray.set_icon(Some(tray_icon(theme.is_dark))) {
                    tracing::warn!("Failed to change the tray icon: {e}");
                }
            }
        }
        if let Err(e) = app.emit("system-theme-changed", theme) {
            tracing::warn!("Failed to report the new theme: {e}");
        }
    });
    // The watchers are bound to this thread and are needed until the program ends
    std::mem::forget(watch);
}

fn show_main_window(app: &tauri::AppHandle) -> bool {
    let state: tauri::State<'_, Arc<GuiState>> = app.state();
    let Some(window) = app
        .get_webview_window("main")
        .or_else(|| app.webview_windows().values().next().cloned())
    else {
        return false;
    };
    let _ = window.show();
    let _ = window.unminimize();
    let _ = window.set_focus();
    state.update_dashboard_item_label(true);
    true
}

fn show_main_window_on_main_thread(app: &tauri::AppHandle) -> bool {
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let handle = app.clone();
    if app
        .run_on_main_thread(move || {
            let shown = show_main_window(&handle);
            let _ = tx.send(shown);
        })
        .is_err()
    {
        return false;
    }
    rx.recv_timeout(std::time::Duration::from_secs(2))
        .unwrap_or(false)
}

// ----------------- Application Entrypoint -----------------

pub fn run() {
    // Warnings and errors go to the log file of the launcher
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn,fuser=error"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout()))
        .init();
    info!("Starting AkSync GUI with System Tray");

    let instance_guard = match single_instance::acquire_or_notify(
        single_instance::Config::default_for_dir(single_instance::default_instance_dir()),
    ) {
        single_instance::Acquisition::NotifiedExisting => {
            info!("Existing AkSync window notified; exiting");
            return;
        }
        single_instance::Acquisition::Primary(guard) => Some(Arc::new(guard)),
        single_instance::Acquisition::StartWithoutLock => None,
    };

    let gui_state = Arc::new(GuiState::new());
    let guard_for_setup = instance_guard.clone();

    let app = tauri::Builder::default()
        .manage(Arc::clone(&gui_state))
        .setup({
            let gui_state = Arc::clone(&gui_state);
            move |app| {
                let system_theme = mycloud_theme::detect::detect();
                create_main_window(app, &system_theme)?;

                // Build Tray Context Menu
                let is_initially_visible = app
                    .get_webview_window("main")
                    .and_then(|w| w.is_visible().ok())
                    .unwrap_or(true);
                gui_state
                    .is_window_open
                    .store(is_initially_visible, Ordering::SeqCst);
                let defaults = gui_state.current_tray_labels();
                let initial_label = if is_initially_visible {
                    defaults.hide_window.as_str()
                } else {
                    defaults.open_window.as_str()
                };
                let settings_item =
                    MenuItem::with_id(app, "settings", initial_label, true, None::<&str>)?;
                let folder_item = MenuItem::with_id(
                    app,
                    "open_folder",
                    defaults.open_folder.as_str(),
                    false,
                    None::<&str>,
                )?;
                let sync_item = MenuItem::with_id(
                    app,
                    "trigger_sync",
                    defaults.sync_now.as_str(),
                    false,
                    None::<&str>,
                )?;
                let pause_item = MenuItem::with_id(
                    app,
                    "toggle_pause",
                    defaults.pause.as_str(),
                    false,
                    None::<&str>,
                )?;
                let quit_item =
                    MenuItem::with_id(app, "quit", defaults.quit.as_str(), true, None::<&str>)?;

                // Store menu item handles in GuiState for dynamic state synchronization
                if let Ok(mut guard) = gui_state.dashboard_item.lock() {
                    *guard = Some(settings_item.clone());
                }
                if let Ok(mut guard) = gui_state.folder_item.lock() {
                    *guard = Some(folder_item.clone());
                }
                if let Ok(mut guard) = gui_state.sync_item.lock() {
                    *guard = Some(sync_item.clone());
                }
                if let Ok(mut guard) = gui_state.pause_item.lock() {
                    *guard = Some(pause_item.clone());
                }
                if let Ok(mut guard) = gui_state.quit_item.lock() {
                    *guard = Some(quit_item.clone());
                }

                if let Some(ref guard) = guard_for_setup {
                    let app_handle = app.handle().clone();
                    if guard.set_on_show(move || show_main_window_on_main_thread(&app_handle)) {
                        show_main_window(app.handle());
                    }
                }

                let menu = Menu::with_items(
                    app,
                    &[
                        &settings_item,
                        &folder_item,
                        &sync_item,
                        &pause_item,
                        &quit_item,
                    ],
                )?;

                // Setup System Tray with system cloud/sync icon
                let _tray = TrayIconBuilder::with_id(TRAY_ID)
                    .icon(tray_icon(system_theme.is_dark))
                    .menu(&menu)
                    .tooltip("AkSync")
                    .on_menu_event(|app, event| match event.id.as_ref() {
                        "settings" => {
                            let state: tauri::State<'_, Arc<GuiState>> = app.state();
                            if let Some(window) = app
                                .get_webview_window("main")
                                .or_else(|| app.webview_windows().values().next().cloned())
                            {
                                let is_visible = window.is_visible().unwrap_or(false);
                                let is_minimized = window.is_minimized().unwrap_or(false);
                                if is_visible && !is_minimized {
                                    let _ = window.hide();
                                    state.update_dashboard_item_label(false);
                                } else {
                                    show_main_window(app);
                                }
                            }
                        }
                        "open_folder" => {
                            let state: tauri::State<'_, Arc<GuiState>> = app.state();
                            let state_clone = Arc::clone(&state);
                            tauri::async_runtime::spawn(async move {
                                if let Err(e) = commands::open_cloud_folder_impl(&state_clone).await
                                {
                                    tracing::warn!("Failed to open cloud folder from tray: {e}");
                                }
                            });
                        }
                        "trigger_sync" => {
                            let state: tauri::State<'_, Arc<GuiState>> = app.state();
                            let state_clone = Arc::clone(&state);
                            tauri::async_runtime::spawn(async move {
                                let _ = state_clone.query_daemon("{\"cmd\":\"TriggerSync\"}").await;
                            });
                        }
                        "toggle_pause" => {
                            let state: tauri::State<'_, Arc<GuiState>> = app.state();
                            let current = state.is_paused.load(Ordering::SeqCst);
                            let app = app.clone();
                            tauri::async_runtime::spawn(async move {
                                if let Err(e) = commands::toggle_pause(!current, app.state()).await
                                {
                                    tracing::warn!("Failed to toggle pause from tray: {e}");
                                }
                            });
                        }
                        "quit" => {
                            app.exit(0);
                        }
                        _ => {}
                    })
                    .on_tray_icon_event(|tray, event| {
                        // One click reports both the press and the release of the button
                        if let TrayIconEvent::Click {
                            button: MouseButton::Left,
                            button_state: MouseButtonState::Up,
                            ..
                        } = event
                        {
                            let app = tray.app_handle();
                            let state: tauri::State<'_, Arc<GuiState>> = app.state();
                            if let Some(window) = app
                                .get_webview_window("main")
                                .or_else(|| app.webview_windows().values().next().cloned())
                            {
                                let is_visible = window.is_visible().unwrap_or(false);
                                let is_minimized = window.is_minimized().unwrap_or(false);
                                if is_visible && !is_minimized {
                                    let _ = window.hide();
                                    state.update_dashboard_item_label(false);
                                } else {
                                    show_main_window(app);
                                }
                            }
                        }
                    })
                    .build(app)?;

                follow_system_theme(app.handle().clone(), system_theme.is_dark);
                Ok(())
            }
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
                let state: tauri::State<'_, Arc<GuiState>> = window.state();
                state.update_dashboard_item_label(false);
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_sync_state,
            commands::check_setup_status,
            commands::get_cloud_provider_status,
            commands::configure_cloud_provider,
            commands::unlock_vault,
            commands::get_transfer_stats,
            commands::toggle_pause,
            commands::set_tray_labels,
            commands::trigger_sync,
            commands::open_cloud_folder,
            commands::get_sync_folders,
            commands::set_sync_folders,
            commands::get_custom_sync_folders,
            commands::add_custom_sync_folder,
            commands::toggle_custom_sync_folder,
            commands::remove_custom_sync_folder,
            commands::set_upload_only,
            commands::get_new_folders_upload_only,
            commands::set_new_folders_upload_only,
            commands::get_file_manager_places,
            commands::set_file_manager_places,
            commands::get_auto_unlock,
            commands::set_auto_unlock,
            commands::get_direction_questions,
            commands::get_transfers,
            commands::get_version_settings,
            commands::get_folder_settings,
            commands::set_folder_settings,
            commands::set_version_settings,
            commands::delete_old_versions,
            commands::answer_direction_questions,
            commands::pick_local_folder,
            commands::get_sync_hidden_files,
            commands::set_sync_hidden_files,
            commands::get_drive_api_credentials,
            commands::get_storage_safety_settings,
            commands::set_storage_safety_settings,
            commands::get_network_settings,
            commands::set_network_settings,
            commands::get_about_info,
            commands::check_for_updates,
            commands::open_external_url,
            commands::get_trash_stats,
            commands::empty_trash,
            commands::get_sync_activity,
            commands::get_sync_details,
            commands::clear_sync_activity,
            commands::lock_vault,
            commands::change_passphrase,
            commands::recover_vault,
            commands::list_remote_vaults,
            commands::initialize_vault_named,
            commands::verify_cloud_vault_recovery_key,
            commands::recover_cloud_vault
        ])
        .build(tauri::generate_context!())
        .expect("error while building tauri application");

    let guard_for_exit = instance_guard;
    app.run(move |_app_handle, event| {
        if let tauri::RunEvent::Exit = event {
            if let Some(ref guard) = guard_for_exit {
                guard.cleanup();
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_and_save_cloud_icons() {
        let base = std::env::temp_dir().join(format!("mycloud_test_icons_{}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();

        // 32x32
        let rgba32 = render_breeze_cloudstatus_rgba(32, 32, true);
        image::save_buffer_with_format(
            base.join("32x32.png"),
            &rgba32,
            32,
            32,
            image::ColorType::Rgba8,
            image::ImageFormat::Png,
        )
        .unwrap();

        // 128x128
        let rgba128 = render_breeze_cloudstatus_rgba(128, 128, true);
        image::save_buffer_with_format(
            base.join("128x128.png"),
            &rgba128,
            128,
            128,
            image::ColorType::Rgba8,
            image::ImageFormat::Png,
        )
        .unwrap();

        // 128x128@2x (256x256)
        let rgba256 = render_breeze_cloudstatus_rgba(256, 256, true);
        image::save_buffer_with_format(
            base.join("128x128@2x.png"),
            &rgba256,
            256,
            256,
            image::ColorType::Rgba8,
            image::ImageFormat::Png,
        )
        .unwrap();

        // icon.png (512x512)
        let rgba512 = render_breeze_cloudstatus_rgba(512, 512, true);
        image::save_buffer_with_format(
            base.join("icon.png"),
            &rgba512,
            512,
            512,
            image::ColorType::Rgba8,
            image::ImageFormat::Png,
        )
        .unwrap();

        println!("Successfully generated all cloudstatus icons in {:?}", base);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_ipc_timeout_depends_on_the_command_only() {
        let secs = |cmd: &str| ipc_timeout(cmd).as_secs();
        assert_eq!(secs(r#"{"cmd":"GetStatus"}"#), 30);
        // Longer than the daemon's own limits: 60s check + 90s upload + 30s cleanup
        assert!(secs(r#"{"cmd":"InitializeVaultWithConfig","data":{}}"#) > 180);
        assert!(secs(r#"{"cmd":"ConfigureCloudProvider","data":{}}"#) > 175 + 180);
        assert!(secs(r#"{"cmd":"SetAutoUnlock","data":true}"#) >= 110);
        assert_eq!(secs(r#"{"cmd":"UnlockVault","data":"EmptyTrash"}"#), 30);
    }

    #[test]
    fn test_unescape_mountinfo_path() {
        assert_eq!(
            commands::unescape_mountinfo_path("/home/user\\040name/my\\011vault\\012line\\134dir"),
            std::path::PathBuf::from("/home/user name/my\tvault\nline\\dir")
        );
        assert_eq!(
            commands::unescape_mountinfo_path("/home/user/.local/share/mycloud/vault"),
            std::path::PathBuf::from("/home/user/.local/share/mycloud/vault")
        );
    }

    #[test]
    fn test_is_newer_version() {
        assert!(commands::is_newer_version("5", "v6"));
        assert!(commands::is_newer_version("9", "v10"));
        assert!(!commands::is_newer_version("5", "v5"));
        assert!(!commands::is_newer_version("5", "v4"));
        assert!(!commands::is_newer_version("5", "invalid"));
    }

    #[test]
    fn test_sync_protocol_backward_compatibility_and_unknown_codes() {
        let legacy_status: DaemonStatusPayload = serde_json::from_str(
            r#"{"state":"idle","rclone_pid":null,"fuse_pid":null,"raw_mount_path":"/a","target_mount_path":"/b"}"#,
        )
        .unwrap();
        assert!(legacy_status.sync.is_none());

        let new_status: DaemonStatusPayload = serde_json::from_str(
            r#"{"state":"idle","rclone_pid":1,"fuse_pid":2,"raw_mount_path":"/a","target_mount_path":"/b","sync":{"pending_files":3,"pending_bytes":1024,"problems":2,"skipped":1,"cloud_unreachable":true,"last_complete_secs":null}}"#,
        )
        .unwrap();
        let sync = new_status.sync.unwrap();
        assert_eq!(sync.pending_files, 3);
        assert_eq!(sync.pending_bytes, 1024);
        assert_eq!(sync.verifying_files, 0);
        assert_eq!(sync.verifying_bytes, 0);
        assert_eq!(sync.problems, 2);
        assert_eq!(sync.skipped, 1);
        assert!(sync.cloud_unreachable);
        assert_eq!(sync.last_complete_secs, None);

        let verifying_state: TransferState = serde_json::from_str(r#""verifying""#).unwrap();
        let pending_state: TransferState =
            serde_json::from_str(r#""verification_pending""#).unwrap();
        let legacy_state: TransferState = serde_json::from_str(r#""confirming""#).unwrap();
        let future_state: TransferState = serde_json::from_str(r#""some_future_state""#).unwrap();
        assert_eq!(verifying_state, TransferState::Verifying);
        assert_eq!(pending_state, TransferState::VerificationPending);
        assert_eq!(legacy_state, TransferState::Unknown);
        assert_eq!(future_state, TransferState::Unknown);

        let details: DaemonIpcResponse = serde_json::from_str(
            r#"{"status":"SyncDetails","data":{"summary":{"problems":1,"skipped":1},"problems":[{"scope":"home","folder":"Documents","path":"x.txt","code":"future_unknown_code"}],"skipped":[{"scope":"home","folder":"Documents","path":"a.part","code":"temporary_name"}]}}"#,
        )
        .unwrap();
        match details {
            DaemonIpcResponse::SyncDetails(payload) => {
                assert_eq!(payload.problems.len(), 1);
                assert_eq!(payload.problems[0].code, "future_unknown_code");
                assert_eq!(payload.skipped.len(), 1);
                assert_eq!(payload.skipped[0].code, "temporary_name");
            }
            _ => panic!("expected SyncDetails response"),
        }

        let blocked_new: SyncActivityEntry = serde_json::from_str(
            r#"{"timestamp_secs":1,"kind":"blocked","scope":"home","folder":"Documents","rel_path":"","size_bytes":0,"detail":null,"count":150,"limit":100}"#,
        )
        .unwrap();
        assert_eq!(blocked_new.count, Some(150));
        assert_eq!(blocked_new.limit, Some(100));

        let blocked_old: SyncActivityEntry = serde_json::from_str(
            r#"{"timestamp_secs":1,"kind":"blocked","scope":"home","folder":"Documents","rel_path":"","size_bytes":0,"detail":"legacy detail"}"#,
        )
        .unwrap();
        assert_eq!(blocked_old.count, None);
        assert_eq!(blocked_old.detail.as_deref(), Some("legacy detail"));
    }

    #[test]
    fn test_open_external_url_allowlist() {
        assert!(commands::validate_external_url("https://github.com/wamuufan/Aksync").is_ok());
        assert!(commands::validate_external_url(
            "https://github.com/wamuufan/Aksync/releases/tag/v0.2.0"
        )
        .is_ok());
        assert!(commands::validate_external_url("https://github.com/wamuufan/AksyncEvil").is_err());
        assert!(commands::validate_external_url("https://example.com/").is_err());
        assert!(commands::validate_external_url("file:///etc/passwd").is_err());
        assert!(commands::validate_external_url("javascript:alert(1)").is_err());
        assert!(commands::open_external_url("https://evil.example.org".to_string()).is_err());
    }

    #[test]
    fn test_upload_only_defaults_and_serializes() {
        let legacy_home: SyncFolderInfo = serde_json::from_str(
            r#"{"name":"Documents","rel_path":"Documents","abs_path":"/home/u/Documents","selected":true,"icon":"folder"}"#,
        )
        .unwrap();
        assert!(!legacy_home.upload_only);
        let home_json: serde_json::Value = serde_json::to_value(&legacy_home).unwrap();
        assert_eq!(
            home_json.get("upload_only"),
            Some(&serde_json::json!(false))
        );

        let upload_only_home: SyncFolderInfo = serde_json::from_str(
            r#"{"name":"Pictures","rel_path":"Pictures","abs_path":"/home/u/Pictures","selected":true,"icon":"image","upload_only":true}"#,
        )
        .unwrap();
        assert!(upload_only_home.upload_only);

        let legacy_custom: CustomSyncFolder =
            serde_json::from_str(r#"{"alias":"Work","local_path":"/data/Work","enabled":true}"#)
                .unwrap();
        assert!(!legacy_custom.upload_only);
        let custom_json: serde_json::Value = serde_json::to_value(&legacy_custom).unwrap();
        assert_eq!(
            custom_json.get("upload_only"),
            Some(&serde_json::json!(false))
        );

        let upload_only_custom: CustomSyncFolder = serde_json::from_str(
            r#"{"alias":"Archive","local_path":"/data/Archive","enabled":true,"upload_only":true}"#,
        )
        .unwrap();
        assert!(upload_only_custom.upload_only);
    }

    #[test]
    fn test_format_tray_tooltip_handles_empty_and_long_status() {
        assert_eq!(format_tray_tooltip(None), "AkSync");
        assert_eq!(format_tray_tooltip(Some("   ")), "AkSync");
        assert_eq!(
            format_tray_tooltip(Some("Tüm dosyalar güncel")),
            "AkSync — Tüm dosyalar güncel"
        );
        let long = "a".repeat(250);
        let formatted = format_tray_tooltip(Some(&long));
        assert!(formatted.starts_with("AkSync — "));
        assert_eq!(formatted.chars().count(), "AkSync — ".chars().count() + 200);
    }
}
