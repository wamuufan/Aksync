use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SyncDetailsPayload {
    #[serde(default)]
    pub summary: SyncSummary,
    #[serde(default)]
    pub problems: Vec<SyncIssueEntry>,
    #[serde(default)]
    pub skipped: Vec<SyncIssueEntry>,
}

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

#[derive(Serialize)]
struct ConfigureCloudProviderArgs {
    request: CloudProviderConfigRequest,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferStats {
    pub upload_speed: u64,
    pub download_speed: u64,
    pub storage_used: u64,
    pub storage_total: u64,
}

#[derive(Serialize)]
struct TogglePauseArgs {
    paused: bool,
}

#[derive(Serialize)]
struct InitVaultArgs {
    password: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ChangePassphraseArgs {
    current_password: String,
    new_password: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RecoverVaultArgs {
    recovery_key: String,
    new_password: String,
}

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = ["window", "__TAURI__", "core"], js_name = invoke, catch)]
    async fn tauri_invoke(cmd: &str, args: JsValue) -> Result<JsValue, JsValue>;
}

fn js_error_to_string(e: JsValue) -> String {
    if let Some(s) = e.as_string() {
        s
    } else if let Some(err) = e.dyn_ref::<js_sys::Error>() {
        String::from(err.message())
    } else {
        let debug_str = format!("{e:?}");
        if let Some(inside) = debug_str.strip_prefix("JsValue(\"") {
            if let Some(clean) = inside.strip_suffix("\")") {
                return clean.to_string();
            }
        }
        debug_str
    }
}

pub async fn get_sync_state() -> Result<DaemonStatusPayload, String> {
    let empty_args = JsValue::from_str("{}");
    match tauri_invoke("get_sync_state", empty_args).await {
        Ok(js_val) => serde_wasm_bindgen::from_value(js_val)
            .map_err(|e| format!("Failed to parse sync state: {e}")),
        Err(e) => Err(js_error_to_string(e)),
    }
}

pub async fn check_setup_status() -> Result<SetupStatusPayload, String> {
    let empty_args = JsValue::from_str("{}");
    match tauri_invoke("check_setup_status", empty_args).await {
        Ok(js_val) => serde_wasm_bindgen::from_value(js_val)
            .map_err(|e| format!("Failed to parse setup status: {e}")),
        Err(e) => Err(js_error_to_string(e)),
    }
}

pub async fn get_cloud_provider_status() -> Result<CloudProviderStatusPayload, String> {
    let empty_args = JsValue::from_str("{}");
    match tauri_invoke("get_cloud_provider_status", empty_args).await {
        Ok(js_val) => serde_wasm_bindgen::from_value(js_val)
            .map_err(|e| format!("Failed to parse cloud provider status: {e}")),
        Err(e) => Err(js_error_to_string(e)),
    }
}

pub async fn configure_cloud_provider(
    request: CloudProviderConfigRequest,
) -> Result<String, String> {
    let args = serde_wasm_bindgen::to_value(&ConfigureCloudProviderArgs { request })
        .map_err(|e| format!("Failed to serialize arguments: {e}"))?;
    match tauri_invoke("configure_cloud_provider", args).await {
        Ok(js_val) => serde_wasm_bindgen::from_value(js_val)
            .map_err(|e| format!("Failed to parse response: {e}")),
        Err(e) => Err(js_error_to_string(e)),
    }
}

pub async fn unlock_vault(password: String) -> Result<String, String> {
    let args = serde_wasm_bindgen::to_value(&InitVaultArgs { password }).unwrap_or(JsValue::NULL);
    match tauri_invoke("unlock_vault", args).await {
        Ok(js_val) => serde_wasm_bindgen::from_value(js_val)
            .map_err(|e| format!("Failed to parse response: {e}")),
        Err(e) => Err(js_error_to_string(e)),
    }
}

pub async fn lock_vault() -> Result<String, String> {
    let empty_args = JsValue::from_str("{}");
    match tauri_invoke("lock_vault", empty_args).await {
        Ok(js_val) => serde_wasm_bindgen::from_value(js_val)
            .map_err(|e| format!("Failed to parse response: {e}")),
        Err(e) => Err(js_error_to_string(e)),
    }
}

pub async fn change_passphrase(
    current_password: String,
    new_password: String,
) -> Result<String, String> {
    let args = serde_wasm_bindgen::to_value(&ChangePassphraseArgs {
        current_password,
        new_password,
    })
    .unwrap_or(JsValue::NULL);
    match tauri_invoke("change_passphrase", args).await {
        Ok(js_val) => serde_wasm_bindgen::from_value(js_val)
            .map_err(|e| format!("Failed to parse response: {e}")),
        Err(e) => Err(js_error_to_string(e)),
    }
}

pub async fn recover_vault(recovery_key: String, new_password: String) -> Result<String, String> {
    let args = serde_wasm_bindgen::to_value(&RecoverVaultArgs {
        recovery_key,
        new_password,
    })
    .unwrap_or(JsValue::NULL);
    match tauri_invoke("recover_vault", args).await {
        Ok(js_val) => serde_wasm_bindgen::from_value(js_val)
            .map_err(|e| format!("Failed to parse response: {e}")),
        Err(e) => Err(js_error_to_string(e)),
    }
}

pub async fn get_transfer_stats() -> TransferStats {
    let dummy = TransferStats {
        upload_speed: 0,
        download_speed: 0,
        storage_used: 0,
        storage_total: 0,
    };

    let empty_args = JsValue::from_str("{}");
    match tauri_invoke("get_transfer_stats", empty_args).await {
        Ok(js_val) => serde_wasm_bindgen::from_value(js_val).unwrap_or(dummy),
        Err(_) => dummy,
    }
}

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

#[derive(Serialize)]
struct SetTrayLabelsArgs {
    labels: TrayLabels,
}

pub async fn set_tray_labels(labels: TrayLabels) -> Result<(), String> {
    let args = serde_wasm_bindgen::to_value(&SetTrayLabelsArgs { labels })
        .map_err(|e| format!("Failed to serialize arguments: {e}"))?;
    match tauri_invoke("set_tray_labels", args).await {
        Ok(_) => Ok(()),
        Err(e) => Err(js_error_to_string(e)),
    }
}

pub async fn toggle_pause(paused: bool) -> Result<String, String> {
    let args = serde_wasm_bindgen::to_value(&TogglePauseArgs { paused })
        .map_err(|e| format!("Failed to serialize arguments: {e}"))?;
    match tauri_invoke("toggle_pause", args).await {
        Ok(js_val) => serde_wasm_bindgen::from_value(js_val)
            .map_err(|e| format!("Failed to parse response: {e}")),
        Err(e) => Err(js_error_to_string(e)),
    }
}

pub async fn trigger_sync() -> Result<String, String> {
    let empty_args = JsValue::from_str("{}");
    match tauri_invoke("trigger_sync", empty_args).await {
        Ok(js_val) => serde_wasm_bindgen::from_value(js_val)
            .map_err(|e| format!("Failed to parse response: {e}")),
        Err(e) => Err(js_error_to_string(e)),
    }
}

pub async fn open_cloud_folder() -> Result<(), String> {
    let empty_args = JsValue::from_str("{}");
    match tauri_invoke("open_cloud_folder", empty_args).await {
        Ok(_) => Ok(()),
        Err(e) => Err(js_error_to_string(e)),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncFolderInfo {
    pub name: String,
    pub rel_path: String,
    pub abs_path: String,
    pub selected: bool,
    pub icon: String,
    #[serde(default)]
    pub upload_only: bool,
}

#[derive(Serialize)]
struct SetSyncFoldersArgs {
    folders: Vec<String>,
}

pub async fn get_sync_folders() -> Result<Vec<SyncFolderInfo>, String> {
    let empty_args = JsValue::from_str("{}");
    match tauri_invoke("get_sync_folders", empty_args).await {
        Ok(js_val) => serde_wasm_bindgen::from_value(js_val)
            .map_err(|e| format!("Failed to parse sync folders: {e}")),
        Err(e) => Err(js_error_to_string(e)),
    }
}

pub async fn set_sync_folders(folders: Vec<String>) -> Result<String, String> {
    let args =
        serde_wasm_bindgen::to_value(&SetSyncFoldersArgs { folders }).unwrap_or(JsValue::NULL);
    match tauri_invoke("set_sync_folders", args).await {
        Ok(js_val) => serde_wasm_bindgen::from_value(js_val)
            .map_err(|e| format!("Failed to parse response: {e}")),
        Err(e) => Err(js_error_to_string(e)),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CustomSyncFolder {
    pub alias: String,
    pub local_path: String,
    pub enabled: bool,
    #[serde(default)]
    pub upload_only: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AddCustomSyncFolderArgs {
    alias: String,
    local_path: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ToggleCustomSyncFolderArgs {
    alias: String,
    enabled: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RemoveCustomSyncFolderArgs {
    alias: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SetUploadOnlyArgs {
    scope: String,
    folder: String,
    upload_only: bool,
}

pub async fn get_custom_sync_folders() -> Result<Vec<CustomSyncFolder>, String> {
    let empty_args = JsValue::from_str("{}");
    match tauri_invoke("get_custom_sync_folders", empty_args).await {
        Ok(js_val) => serde_wasm_bindgen::from_value(js_val)
            .map_err(|e| format!("Failed to parse custom sync folders: {e}")),
        Err(e) => Err(js_error_to_string(e)),
    }
}

pub async fn add_custom_sync_folder(
    alias: String,
    local_path: String,
) -> Result<Vec<CustomSyncFolder>, String> {
    let args = serde_wasm_bindgen::to_value(&AddCustomSyncFolderArgs { alias, local_path })
        .map_err(|e| format!("Failed to serialize arguments: {e}"))?;
    match tauri_invoke("add_custom_sync_folder", args).await {
        Ok(js_val) => serde_wasm_bindgen::from_value(js_val)
            .map_err(|e| format!("Failed to parse custom folders: {e}")),
        Err(e) => Err(js_error_to_string(e)),
    }
}

pub async fn toggle_custom_sync_folder(
    alias: String,
    enabled: bool,
) -> Result<Vec<CustomSyncFolder>, String> {
    let args = serde_wasm_bindgen::to_value(&ToggleCustomSyncFolderArgs { alias, enabled })
        .map_err(|e| format!("Failed to serialize arguments: {e}"))?;
    match tauri_invoke("toggle_custom_sync_folder", args).await {
        Ok(js_val) => serde_wasm_bindgen::from_value(js_val)
            .map_err(|e| format!("Failed to parse custom folders: {e}")),
        Err(e) => Err(js_error_to_string(e)),
    }
}

pub async fn remove_custom_sync_folder(alias: String) -> Result<Vec<CustomSyncFolder>, String> {
    let args = serde_wasm_bindgen::to_value(&RemoveCustomSyncFolderArgs { alias })
        .map_err(|e| format!("Failed to serialize arguments: {e}"))?;
    match tauri_invoke("remove_custom_sync_folder", args).await {
        Ok(js_val) => serde_wasm_bindgen::from_value(js_val)
            .map_err(|e| format!("Failed to parse custom folders: {e}")),
        Err(e) => Err(js_error_to_string(e)),
    }
}

pub async fn set_upload_only(
    scope: String,
    folder: String,
    upload_only: bool,
) -> Result<String, String> {
    let args = serde_wasm_bindgen::to_value(&SetUploadOnlyArgs {
        scope,
        folder,
        upload_only,
    })
    .map_err(|e| format!("Failed to serialize arguments: {e}"))?;
    match tauri_invoke("set_upload_only", args).await {
        Ok(js_val) => serde_wasm_bindgen::from_value(js_val)
            .map_err(|e| format!("Failed to parse response: {e}")),
        Err(e) => Err(js_error_to_string(e)),
    }
}

/// A new folder that the vault already has files of
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirectionQuestion {
    pub scope: String,
    pub folder: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DirectionAnswer {
    pub scope: String,
    pub folder: String,
    pub download: bool,
}

/// Calls a command of the native shell and reads its reply.
async fn call<A: Serialize, R: serde::de::DeserializeOwned>(
    command: &str,
    args: &A,
) -> Result<R, String> {
    let args = args
        .serialize(&serde_wasm_bindgen::Serializer::json_compatible())
        .map_err(|e| format!("Failed to serialize arguments: {e}"))?;
    let reply = tauri_invoke(command, args)
        .await
        .map_err(js_error_to_string)?;
    serde_wasm_bindgen::from_value(reply).map_err(|e| format!("Failed to parse response: {e}"))
}

#[derive(Serialize)]
struct NoArgs {}

pub async fn get_new_folders_upload_only() -> Result<bool, String> {
    call("get_new_folders_upload_only", &NoArgs {}).await
}

pub async fn set_new_folders_upload_only(upload_only: bool) -> Result<bool, String> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args {
        upload_only: bool,
    }
    call("set_new_folders_upload_only", &Args { upload_only }).await
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct AutoUnlockStatusPayload {
    pub enabled: bool,
    pub available: bool,
}

pub async fn get_auto_unlock() -> Result<AutoUnlockStatusPayload, String> {
    call("get_auto_unlock", &NoArgs {}).await
}

pub async fn set_auto_unlock(enabled: bool) -> Result<AutoUnlockStatusPayload, String> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args {
        enabled: bool,
    }
    call("set_auto_unlock", &Args { enabled }).await
}

pub async fn get_file_manager_places() -> Result<bool, String> {
    call("get_file_manager_places", &NoArgs {}).await
}

pub async fn set_file_manager_places(enabled: bool) -> Result<bool, String> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args {
        enabled: bool,
    }
    call("set_file_manager_places", &Args { enabled }).await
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

pub async fn get_version_settings() -> Result<VersionSettings, String> {
    call("get_version_settings", &NoArgs {}).await
}

pub async fn set_version_settings(
    is_enabled: bool,
    retention_days: u32,
    max_size_mb: u64,
) -> Result<VersionSettings, String> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args {
        is_enabled: bool,
        retention_days: u32,
        max_size_mb: u64,
    }
    let args = Args {
        is_enabled,
        retention_days,
        max_size_mb,
    };
    call("set_version_settings", &args).await
}

pub async fn delete_old_versions() -> Result<VersionSettings, String> {
    call("delete_old_versions", &NoArgs {}).await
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

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct FolderSettingsEntry {
    pub scope: String,
    pub folder: String,
    #[serde(flatten)]
    pub settings: FolderSettings,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct AllFolderSettings {
    pub general: FolderSettings,
    /// Only the folders that have settings of their own
    pub folders: Vec<FolderSettingsEntry>,
}

impl AllFolderSettings {
    pub fn of(&self, scope: &str, folder: &str) -> FolderSettings {
        let mut folders = self.folders.iter();
        folders
            .find(|entry| entry.scope == scope && entry.folder == folder)
            .map(|entry| entry.settings.clone())
            .unwrap_or_default()
    }
}

pub async fn get_folder_settings() -> Result<AllFolderSettings, String> {
    call("get_folder_settings", &NoArgs {}).await
}

/// Replaces all settings of a folder.
pub async fn set_folder_settings(
    scope: String,
    folder: String,
    settings: FolderSettings,
) -> Result<AllFolderSettings, String> {
    #[derive(Serialize)]
    struct Args {
        scope: String,
        folder: String,
        settings: FolderSettings,
    }
    let args = Args {
        scope,
        folder,
        settings,
    };
    call("set_folder_settings", &args).await
}

pub async fn get_transfers() -> Result<Transfers, String> {
    call("get_transfers", &NoArgs {}).await
}

pub async fn get_direction_questions() -> Result<Vec<DirectionQuestion>, String> {
    call("get_direction_questions", &NoArgs {}).await
}

pub async fn answer_direction_questions(answers: Vec<DirectionAnswer>) -> Result<(), String> {
    #[derive(Serialize)]
    struct Args {
        answers: Vec<DirectionAnswer>,
    }
    call("answer_direction_questions", &Args { answers }).await
}

pub async fn pick_local_folder() -> Result<Option<String>, String> {
    let empty_args = JsValue::from_str("{}");
    match tauri_invoke("pick_local_folder", empty_args).await {
        Ok(js_val) => serde_wasm_bindgen::from_value(js_val)
            .map_err(|e| format!("Failed to parse folder picker response: {e}")),
        Err(e) => Err(js_error_to_string(e)),
    }
}

#[derive(Serialize)]
struct SetSyncHiddenFilesArgs {
    enabled: bool,
}

pub async fn get_sync_hidden_files() -> Result<bool, String> {
    let empty_args = JsValue::from_str("{}");
    match tauri_invoke("get_sync_hidden_files", empty_args).await {
        Ok(js_val) => serde_wasm_bindgen::from_value(js_val)
            .map_err(|e| format!("Failed to parse sync hidden files setting: {e}")),
        Err(e) => Err(js_error_to_string(e)),
    }
}

pub async fn set_sync_hidden_files(enabled: bool) -> Result<String, String> {
    let args =
        serde_wasm_bindgen::to_value(&SetSyncHiddenFilesArgs { enabled }).unwrap_or(JsValue::NULL);
    match tauri_invoke("set_sync_hidden_files", args).await {
        Ok(js_val) => serde_wasm_bindgen::from_value(js_val)
            .map_err(|e| format!("Failed to parse response: {e}")),
        Err(e) => Err(js_error_to_string(e)),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct DriveApiCredentialsPayload {
    #[serde(alias = "client_id")]
    pub client_id: String,
    #[serde(alias = "client_secret")]
    pub client_secret: String,
}

pub async fn get_drive_api_credentials() -> Result<DriveApiCredentialsPayload, String> {
    let empty_args = JsValue::from_str("{}");
    match tauri_invoke("get_drive_api_credentials", empty_args).await {
        Ok(js_val) => serde_wasm_bindgen::from_value(js_val)
            .map_err(|e| format!("Failed to parse credentials: {e}")),
        Err(e) => Err(js_error_to_string(e)),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct InitVaultNamedArgs {
    vault_name: String,
    password: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct VerifyCloudVaultRecoveryKeyArgs {
    vault_name: String,
    recovery_key: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RecoverCloudVaultArgs {
    vault_name: String,
    recovery_key: String,
    new_password: String,
}

pub async fn list_remote_vaults() -> Result<Vec<String>, String> {
    let empty_args = JsValue::from_str("{}");
    match tauri_invoke("list_remote_vaults", empty_args).await {
        Ok(js_val) => serde_wasm_bindgen::from_value(js_val)
            .map_err(|e| format!("Failed to parse response: {e}")),
        Err(e) => Err(js_error_to_string(e)),
    }
}

pub async fn initialize_vault_named(
    vault_name: String,
    password: String,
) -> Result<String, String> {
    let args = serde_wasm_bindgen::to_value(&InitVaultNamedArgs {
        vault_name,
        password,
    })
    .unwrap_or(JsValue::NULL);
    match tauri_invoke("initialize_vault_named", args).await {
        Ok(js_val) => serde_wasm_bindgen::from_value(js_val)
            .map_err(|e| format!("Failed to parse response: {e}")),
        Err(e) => Err(js_error_to_string(e)),
    }
}

pub async fn verify_cloud_vault_recovery_key(
    vault_name: String,
    recovery_key: String,
) -> Result<String, String> {
    let args = serde_wasm_bindgen::to_value(&VerifyCloudVaultRecoveryKeyArgs {
        vault_name,
        recovery_key,
    })
    .unwrap_or(JsValue::NULL);
    match tauri_invoke("verify_cloud_vault_recovery_key", args).await {
        Ok(js_val) => serde_wasm_bindgen::from_value(js_val)
            .map_err(|e| format!("Failed to parse response: {e}")),
        Err(e) => Err(js_error_to_string(e)),
    }
}

pub async fn recover_cloud_vault(
    vault_name: String,
    recovery_key: String,
    new_password: String,
) -> Result<String, String> {
    let args = serde_wasm_bindgen::to_value(&RecoverCloudVaultArgs {
        vault_name,
        recovery_key,
        new_password,
    })
    .unwrap_or(JsValue::NULL);
    match tauri_invoke("recover_cloud_vault", args).await {
        Ok(js_val) => serde_wasm_bindgen::from_value(js_val)
            .map_err(|e| format!("Failed to parse response: {e}")),
        Err(e) => Err(js_error_to_string(e)),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StorageSafetySettingsPayload {
    pub trash_retention_days: u32,
    pub trash_max_size_mb: u64,
    pub max_delete_threshold: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct TrashStatsPayload {
    pub file_count: u64,
    pub total_bytes: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SetStorageSafetySettingsArgs {
    trash_retention_days: u32,
    trash_max_size_mb: u64,
    max_delete_threshold: u32,
}

pub async fn get_storage_safety_settings() -> Result<StorageSafetySettingsPayload, String> {
    let empty_args = JsValue::from_str("{}");
    match tauri_invoke("get_storage_safety_settings", empty_args).await {
        Ok(js_val) => serde_wasm_bindgen::from_value(js_val)
            .map_err(|e| format!("Failed to parse safety settings: {e}")),
        Err(e) => Err(js_error_to_string(e)),
    }
}

pub async fn set_storage_safety_settings(
    trash_retention_days: u32,
    trash_max_size_mb: u64,
    max_delete_threshold: u32,
) -> Result<String, String> {
    let args = serde_wasm_bindgen::to_value(&SetStorageSafetySettingsArgs {
        trash_retention_days,
        trash_max_size_mb,
        max_delete_threshold,
    })
    .unwrap_or(JsValue::NULL);
    match tauri_invoke("set_storage_safety_settings", args).await {
        Ok(js_val) => serde_wasm_bindgen::from_value(js_val)
            .map_err(|e| format!("Failed to parse response: {e}")),
        Err(e) => Err(js_error_to_string(e)),
    }
}

pub async fn get_trash_stats() -> Result<TrashStatsPayload, String> {
    let empty_args = JsValue::from_str("{}");
    match tauri_invoke("get_trash_stats", empty_args).await {
        Ok(js_val) => serde_wasm_bindgen::from_value(js_val)
            .map_err(|e| format!("Failed to parse trash stats: {e}")),
        Err(e) => Err(js_error_to_string(e)),
    }
}

pub async fn empty_trash() -> Result<TrashStatsPayload, String> {
    let empty_args = JsValue::from_str("{}");
    match tauri_invoke("empty_trash", empty_args).await {
        Ok(js_val) => serde_wasm_bindgen::from_value(js_val)
            .map_err(|e| format!("Failed to parse trash stats: {e}")),
        Err(e) => Err(js_error_to_string(e)),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct NetworkSettingsPayload {
    pub upload_limit_kbps: u64,
    pub download_limit_kbps: u64,
    pub pause_on_metered: bool,
    pub is_currently_metered: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SetNetworkSettingsArgs {
    upload_limit_kbps: u64,
    download_limit_kbps: u64,
    pause_on_metered: bool,
}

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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateCheckPayload {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release_url: String,
    pub published_at: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OpenExternalUrlArgs {
    url: String,
}

pub async fn get_network_settings() -> Result<NetworkSettingsPayload, String> {
    let empty_args = JsValue::from_str("{}");
    match tauri_invoke("get_network_settings", empty_args).await {
        Ok(js_val) => serde_wasm_bindgen::from_value(js_val)
            .map_err(|e| format!("Failed to parse network settings: {e}")),
        Err(e) => Err(js_error_to_string(e)),
    }
}

pub async fn set_network_settings(
    upload_limit_kbps: u64,
    download_limit_kbps: u64,
    pause_on_metered: bool,
) -> Result<String, String> {
    let args = serde_wasm_bindgen::to_value(&SetNetworkSettingsArgs {
        upload_limit_kbps,
        download_limit_kbps,
        pause_on_metered,
    })
    .unwrap_or(JsValue::NULL);
    match tauri_invoke("set_network_settings", args).await {
        Ok(js_val) => serde_wasm_bindgen::from_value(js_val)
            .map_err(|e| format!("Failed to parse response: {e}")),
        Err(e) => Err(js_error_to_string(e)),
    }
}

pub async fn get_about_info() -> Result<AboutInfoPayload, String> {
    let empty_args = JsValue::from_str("{}");
    match tauri_invoke("get_about_info", empty_args).await {
        Ok(js_val) => serde_wasm_bindgen::from_value(js_val)
            .map_err(|e| format!("Failed to parse about info: {e}")),
        Err(e) => Err(js_error_to_string(e)),
    }
}

pub async fn check_for_updates() -> Result<UpdateCheckPayload, String> {
    let empty_args = JsValue::from_str("{}");
    match tauri_invoke("check_for_updates", empty_args).await {
        Ok(js_val) => serde_wasm_bindgen::from_value(js_val)
            .map_err(|e| format!("Failed to parse update check response: {e}")),
        Err(e) => Err(js_error_to_string(e)),
    }
}

pub async fn open_external_url(url: String) -> Result<(), String> {
    let args = serde_wasm_bindgen::to_value(&OpenExternalUrlArgs { url })
        .map_err(|e| format!("Failed to serialize URL arguments: {e}"))?;
    match tauri_invoke("open_external_url", args).await {
        Ok(_) => Ok(()),
        Err(e) => Err(js_error_to_string(e)),
    }
}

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

impl TransferState {
    pub fn is_verification(self) -> bool {
        matches!(self, Self::VerificationPending | Self::Verifying)
    }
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

pub async fn get_sync_details() -> Result<SyncDetailsPayload, String> {
    let empty_args = JsValue::from_str("{}");
    match tauri_invoke("get_sync_details", empty_args).await {
        Ok(js_val) => serde_wasm_bindgen::from_value(js_val)
            .map_err(|e| format!("Failed to parse sync details: {e}")),
        Err(e) => Err(js_error_to_string(e)),
    }
}

pub async fn get_sync_activity() -> Result<Vec<SyncActivityEntry>, String> {
    let empty_args = JsValue::from_str("{}");
    match tauri_invoke("get_sync_activity", empty_args).await {
        Ok(js_val) => serde_wasm_bindgen::from_value(js_val)
            .map_err(|e| format!("Failed to parse sync activity: {e}")),
        Err(e) => Err(js_error_to_string(e)),
    }
}

pub async fn clear_sync_activity() -> Result<String, String> {
    let empty_args = JsValue::from_str("{}");
    match tauri_invoke("clear_sync_activity", empty_args).await {
        Ok(js_val) => serde_wasm_bindgen::from_value(js_val)
            .map_err(|e| format!("Failed to parse response: {e}")),
        Err(e) => Err(js_error_to_string(e)),
    }
}
