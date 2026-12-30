use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use thiserror::Error;
use tracing::info;

#[derive(Error, Debug)]
pub enum ConfigError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("TOML serialization error: {0}")]
    TomlSer(#[from] toml::ser::Error),

    #[error("TOML deserialization error: {0}")]
    TomlDe(#[from] toml::de::Error),
}

fn default_vault_name() -> String {
    "Vault".to_string()
}

fn default_rclone_remote() -> String {
    "mycloud_drive".to_string()
}

fn default_cloud_provider() -> String {
    "drive".to_string()
}

fn default_trash_retention_days() -> u32 {
    30
}

fn default_trash_max_size_mb() -> u64 {
    5120
}

fn default_keep_versions() -> bool {
    true
}

fn default_new_folders_upload_only() -> bool {
    true
}

fn default_max_delete_threshold() -> u32 {
    100
}

/// User-configured custom directory (inside or outside $HOME) synced to `vault/custom/<alias>`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CustomSyncFolder {
    pub alias: String,
    pub local_path: String,
    pub enabled: bool,
    /// Files are only uploaded: nothing is changed in the folder itself
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub upload_only: bool,
}

/// Persistent daemon configuration stored in ~/.config/mycloud/config.toml
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonConfig {
    /// Name of the active vault subfolder inside the remote `Aksync/` directory
    #[serde(default = "default_vault_name")]
    pub vault_name: String,

    /// Remote name configured in rclone (default: "mycloud_drive")
    #[serde(default = "default_rclone_remote")]
    pub rclone_remote: String,

    /// Cloud storage provider identifier (e.g. "drive", "onedrive", "dropbox", "pcloud", "box", "s3", "webdav")
    #[serde(default = "default_cloud_provider")]
    pub cloud_provider: String,

    /// Optional S3 bucket name or remote base subfolder prefix (normalized without leading/trailing '/')
    #[serde(default)]
    pub rclone_root_prefix: Option<String>,

    /// Whether rclone remote has been successfully authorized and configured
    #[serde(default)]
    pub rclone_configured: bool,

    /// Tells the storage that is configured now apart from the ones before, and keeps the caches of rclone apart:
    /// it finds leftover uploads by the name of the remote only and would send them to another account. `None`
    /// for the first storage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_id: Option<String>,

    /// Copy of the identity file of the vault root
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_identity: Option<crate::vault_identity::VaultIdentity>,

    /// Base64 encoded Argon2id salt for vault master key derivation
    #[serde(default)]
    pub vault_salt_base64: Option<String>,

    /// Whether the cryptographic vault has been initialized
    #[serde(default)]
    pub vault_initialized: bool,

    /// Verification token (hex-encoded canary ciphertext) to check master password correctness on unlock
    #[serde(default)]
    pub vault_verification_tag: Option<String>,

    /// List of user home folders selected for cloud sync (e.g. ["Belgeler", "Masaüstü"])
    #[serde(default)]
    pub selected_sync_folders: Vec<String>,

    /// The home folders of which the files are only uploaded. It is kept while a folder is not selected.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upload_only_folders: Vec<String>,

    /// Whether the files of newly added folders are only uploaded. Folders that are already set up keep their
    /// direction.
    #[serde(default = "default_new_folders_upload_only")]
    pub new_folders_upload_only: bool,

    /// Custom user-specified folders (inside or outside $HOME) synced to `vault/custom/<alias>`
    #[serde(default)]
    pub custom_sync_folders: Vec<CustomSyncFolder>,

    /// The settings that single folders have of their own. They are kept while a folder is not selected.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub folder_settings: Vec<crate::folder_settings::FolderSettingsEntry>,

    /// Whether to synchronize hidden files and directories (starting with dot) (default: false)
    #[serde(default)]
    pub sync_hidden_files: bool,

    /// Persistent password for local WebDAV Basic Auth (Dolphin / KIO)
    #[serde(default)]
    pub webdav_password: Option<String>,

    /// Custom Google Drive OAuth2 Client ID (overrides rclone's shared client)
    #[serde(default)]
    pub custom_client_id: Option<String>,

    /// Custom Google Drive OAuth2 Client Secret
    #[serde(default)]
    pub custom_client_secret: Option<String>,

    /// Hex-encoded wrapped Data Master Key (encrypted with KEK derived from user passphrase)
    #[serde(default)]
    pub wrapped_dmk: Option<String>,

    /// Hex-encoded wrapped Data Master Key (encrypted with KEK derived from recovery key)
    #[serde(default)]
    pub wrapped_dmk_recovery: Option<String>,

    /// Hex-encoded wrapped Data Master Key (encrypted with the random device key kept in the desktop key store)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrapped_dmk_device: Option<String>,

    /// Number of days to retain deleted files in Trash (0 disables age-based pruning)
    #[serde(default = "default_trash_retention_days")]
    pub trash_retention_days: u32,

    /// Maximum allowed Trash size in MiB before oldest files are pruned (0 disables size-based pruning)
    #[serde(default = "default_trash_max_size_mb")]
    pub trash_max_size_mb: u64,

    /// Whether the version that an upload replaces is kept in the vault Trash
    #[serde(default = "default_keep_versions")]
    pub keep_versions: bool,

    /// Number of days to keep old versions (0 disables the limit)
    #[serde(default = "default_trash_retention_days")]
    pub version_retention_days: u32,

    /// Size of all old versions in MiB before the oldest ones are removed (0 disables the limit)
    #[serde(default = "default_trash_max_size_mb")]
    pub version_max_size_mb: u64,

    /// Maximum deletions allowed in a single folder sync cycle before aborting (0 disables limit)
    #[serde(default = "default_max_delete_threshold")]
    pub max_delete_threshold: u32,

    /// Upload bandwidth limit in KiB/s applied to rclone (0 = unlimited)
    #[serde(default)]
    pub upload_limit_kbps: u64,

    /// Download bandwidth limit in KiB/s applied to rclone (0 = unlimited)
    #[serde(default)]
    pub download_limit_kbps: u64,

    /// Whether to expose the cloud drive and vault as local WebDAV places in the file manager
    #[serde(default)]
    pub file_manager_places: bool,

    /// Whether to skip scheduled background syncs on metered connections
    #[serde(default)]
    pub pause_on_metered: bool,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        let opt = OptimizationConfig::load_embedded();
        Self {
            vault_name: default_vault_name(),
            rclone_remote: "mycloud_drive".to_string(),
            cloud_provider: default_cloud_provider(),
            rclone_root_prefix: None,
            rclone_configured: false,
            storage_id: None,
            vault_identity: None,
            vault_salt_base64: None,
            vault_initialized: false,
            vault_verification_tag: None,
            selected_sync_folders: Vec::new(),
            upload_only_folders: Vec::new(),
            new_folders_upload_only: default_new_folders_upload_only(),
            custom_sync_folders: Vec::new(),
            folder_settings: Vec::new(),
            sync_hidden_files: opt.sync.default_sync_hidden_files,
            webdav_password: None,
            custom_client_id: None,
            custom_client_secret: None,
            wrapped_dmk: None,
            wrapped_dmk_recovery: None,
            wrapped_dmk_device: None,
            trash_retention_days: default_trash_retention_days(),
            trash_max_size_mb: default_trash_max_size_mb(),
            keep_versions: default_keep_versions(),
            version_retention_days: default_trash_retention_days(),
            version_max_size_mb: default_trash_max_size_mb(),
            max_delete_threshold: default_max_delete_threshold(),
            upload_limit_kbps: 0,
            download_limit_kbps: 0,
            file_manager_places: false,
            pause_on_metered: false,
        }
    }
}

impl DaemonConfig {
    /// Returns the standard path to config.toml: ~/.config/mycloud/config.toml
    pub fn default_config_path() -> PathBuf {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
        PathBuf::from(home).join(".config/mycloud/config.toml")
    }

    /// Loads the configuration from disk. Returns the default only if there certainly is no file: anything else
    /// would be written over the only passphrase-wrapped key.
    pub fn load_from(path: &Path) -> Result<Self, ConfigError> {
        let Some(content) = read_if_exists(path)? else {
            return Ok(Self::default());
        };
        match toml::from_str::<Self>(&content) {
            Ok(config) => Ok(config),
            Err(err) => {
                let bak_path = path.with_extension("toml.bak");
                let _ = std::fs::copy(path, &bak_path);
                tracing::error!(
                    "Failed to parse {:?}, backed up to {:?}: {}",
                    path,
                    bak_path,
                    err
                );
                Err(ConfigError::TomlDe(err))
            }
        }
    }

    /// Saves the current configuration to disk atomically with 0o600 permissions
    pub fn save_to(&self, path: &Path) -> Result<(), ConfigError> {
        let content = toml::to_string_pretty(self)?;
        write_file_atomic_0600(path, &content)?;

        #[cfg(unix)]
        if let Some(parent) = path.parent() {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }

        info!("Saved daemon configuration to {:?}", path);
        Ok(())
    }

    /// Checks if both cloud drive auth and vault initialization are complete
    pub fn is_setup_complete(&self) -> bool {
        self.rclone_configured && self.vault_initialized && self.vault_salt_base64.is_some()
    }
}

/// Normalizes an optional remote root prefix (bucket or subfolder) by trimming leading/trailing slashes.
pub fn normalize_root_prefix(prefix: Option<&str>) -> Option<String> {
    let raw = prefix?.trim().trim_matches('/');
    if raw.is_empty() {
        return None;
    }
    let segments: Vec<&str> = raw
        .split('/')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if segments.is_empty() {
        None
    } else {
        Some(segments.join("/"))
    }
}

/// Validates an rclone remote name strictly to `[A-Za-z0-9_-]{1,64}` (and never starting with `-`).
pub fn validate_remote_name(name: &str) -> Result<String, String> {
    let trimmed = name.trim().trim_end_matches(':');
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err("Remote name must be 1 to 64 characters long".to_string());
    }
    if trimmed.starts_with('-') {
        return Err("Remote name cannot start with '-'".to_string());
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err("Remote name may only contain ASCII letters, digits, '_' and '-'".to_string());
    }
    Ok(trimmed.to_string())
}

/// Validates an optional bucket/subpath prefix, rejecting traversal (`..`), NUL, and control characters.
pub fn validate_root_prefix(
    prefix: Option<&str>,
    required: bool,
) -> Result<Option<String>, String> {
    if let Some(raw) = prefix {
        if raw.contains('\0') || raw.contains('\n') || raw.contains('\r') || raw.contains('\\') {
            return Err(
                "Root prefix cannot contain NUL, newline, or backslash characters".to_string(),
            );
        }
        if raw.contains(':') {
            return Err("Root prefix cannot contain ':'".to_string());
        }
        if raw.contains("..") {
            return Err("Root prefix cannot contain '..'".to_string());
        }
        for seg in raw.trim().trim_matches('/').split('/') {
            let s = seg.trim();
            if s == "." || s == ".." {
                return Err("Root prefix cannot contain '.' or '..' segments".to_string());
            }
        }
    }
    let normalized = normalize_root_prefix(prefix);
    if required && normalized.is_none() {
        return Err("Bucket name is required for S3-compatible storage".to_string());
    }
    Ok(normalized)
}

/// Reads a file. Returns `None` only if nothing at all is at the path; a link to a missing file, for example on a
/// disk that is not mounted, is an error.
fn read_if_exists(path: &Path) -> std::io::Result<Option<String>> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => std::fs::read_to_string(path).map(Some),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Makes what was renamed, created or deleted in a directory survive a power failure. The change itself is done
/// already, so a failure is only logged.
pub(crate) fn sync_dir(dir: &Path) {
    #[cfg(test)]
    SYNCED_DIRS.with_borrow_mut(|dirs| dirs.push(dir.to_path_buf()));
    match std::fs::File::open(dir).and_then(|dir| dir.sync_all()) {
        Ok(()) => {}
        // The file system does not offer it
        Err(e) if matches!(e.raw_os_error(), Some(libc::EINVAL | libc::ENOSYS)) => {}
        Err(e) => tracing::warn!("Could not sync the directory {:?}: {}", dir, e),
    }
}

#[cfg(test)]
thread_local! {
    /// The directories that this thread has synced
    pub(crate) static SYNCED_DIRS: std::cell::RefCell<Vec<PathBuf>> = std::cell::RefCell::default();
}

/// Renames a finished temporary file to its final name and makes that survive a power failure.
pub(crate) fn rename_durably(tmp: &Path, target: &Path) -> std::io::Result<()> {
    std::fs::rename(tmp, target)?;
    if let Some(dir) = target.parent() {
        sync_dir(dir);
    }
    Ok(())
}

/// Atomically writes content to `path` with `0o600` permissions.
///
/// A missing parent directory is created with `0o700`; an existing one keeps its permissions, because it
/// may be shared (`~/.local/share`, `~/.config/gtk-3.0`). A symlink is written through, not replaced.
pub fn write_file_atomic_0600(path: &Path, content: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
    static TMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    if let Some(parent) = path.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
    }
    let target = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let tmp_path = target.with_extension(format!(
        "tmp.{}.{}",
        std::process::id(),
        TMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));

    let written = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp_path)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        rename_durably(&tmp_path, &target)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    written
}

/// Resolves the active `rclone.conf` path from environment variables without spawning a subprocess.
pub fn resolve_rclone_config_path_sync() -> PathBuf {
    if let Ok(explicit) = std::env::var("RCLONE_CONFIG") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Ok(xdg_cfg) = std::env::var("XDG_CONFIG_HOME") {
        let trimmed = xdg_cfg.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("rclone/rclone.conf");
        }
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join(".config/rclone/rclone.conf")
}

/// Discovers the `rclone.conf` path via `rclone config file` (with `RCLONE_CONFIG` and `~/.config/rclone/rclone.conf` fallback).
pub async fn resolve_rclone_config_path(rclone_bin: &str) -> PathBuf {
    if let Ok(explicit) = std::env::var("RCLONE_CONFIG") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if rclone_bin != "true" {
        let mut cmd = tokio::process::Command::new(rclone_bin);
        cmd.args(["config", "file"]).kill_on_drop(true);
        if let Ok(Ok(out)) =
            tokio::time::timeout(std::time::Duration::from_secs(3), cmd.output()).await
        {
            if out.status.success() {
                let stdout = String::from_utf8_lossy(&out.stdout);
                if let Some(last_line) = stdout.lines().map(str::trim).rfind(|l| !l.is_empty()) {
                    let candidate = PathBuf::from(last_line);
                    if candidate.is_absolute() {
                        return candidate;
                    }
                }
            }
        }
    }
    resolve_rclone_config_path_sync()
}

/// Lists section names (`[remote]`) present in an `rclone.conf` string.
pub fn parse_rclone_remote_names(content: &str) -> Vec<String> {
    let mut remotes = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') && trimmed.len() > 2 {
            let name = trimmed[1..trimmed.len() - 1].trim();
            if !name.is_empty() && !remotes.iter().any(|r| r == name) {
                remotes.push(name.to_string());
            }
        }
    }
    remotes
}

/// Refuses to edit an `rclone.conf` protected with a configuration password: it is one encrypted blob, and
/// adding plain text to it would make every remote in it unreadable.
fn ensure_plain_rclone_conf(content: &str) -> Result<(), String> {
    let encrypted = content
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with(['#', ';']))
        .is_some_and(|l| l.starts_with("RCLONE_ENCRYPT_"));
    if encrypted {
        return Err(
            "rclone.conf is encrypted with a configuration password, which AkSync does not support"
                .to_string(),
        );
    }
    Ok(())
}

fn validate_ini_section(section: &str) -> Result<(), String> {
    if section.is_empty()
        || section.contains('\n')
        || section.contains('\r')
        || section.contains('\0')
        || section.contains('[')
        || section.contains(']')
    {
        return Err("Invalid rclone remote section name".to_string());
    }
    Ok(())
}

fn validate_ini_kv(key: &str, value: &str) -> Result<(), String> {
    if key.is_empty()
        || key.contains('\n')
        || key.contains('\r')
        || key.contains('\0')
        || key.contains('=')
        || key.contains('[')
        || key.contains(']')
        || key.chars().any(char::is_whitespace)
    {
        return Err(format!("Invalid rclone configuration key '{key}'"));
    }
    if value.contains('\n') || value.contains('\r') || value.contains('\0') {
        return Err(format!(
            "Configuration value for '{key}' contains forbidden newline or NUL characters"
        ));
    }
    Ok(())
}

/// Replaces or inserts `[section_name]` inside `existing` INI content while preserving all other sections.
pub fn upsert_rclone_conf_section_in_content(
    existing: &str,
    section_name: &str,
    entries: &[(&str, &str)],
) -> Result<String, String> {
    ensure_plain_rclone_conf(existing)?;
    validate_ini_section(section_name)?;
    for (k, v) in entries {
        validate_ini_kv(k, v)?;
    }

    let mut out_lines: Vec<String> = Vec::new();
    let mut in_target = false;
    let mut found_target = false;

    for line in existing.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') && trimmed.len() >= 2 {
            let sec = trimmed[1..trimmed.len() - 1].trim();
            if in_target && out_lines.last().map(|l| !l.is_empty()).unwrap_or(false) {
                out_lines.push(String::new());
            }
            if sec == section_name {
                in_target = true;
                found_target = true;
                out_lines.push(format!("[{section_name}]"));
                for (k, v) in entries {
                    out_lines.push(format!("{k} = {v}"));
                }
            } else {
                in_target = false;
                out_lines.push(line.to_string());
            }
        } else if !in_target {
            out_lines.push(line.to_string());
        }
    }

    if !found_target {
        if !out_lines.is_empty() && out_lines.last().map(|l| !l.is_empty()).unwrap_or(false) {
            out_lines.push(String::new());
        }
        out_lines.push(format!("[{section_name}]"));
        for (k, v) in entries {
            out_lines.push(format!("{k} = {v}"));
        }
    }

    let mut result = out_lines.join("\n");
    if !result.is_empty() {
        result.push('\n');
    }
    Ok(result)
}

/// Atomically writes/updates `[section_name]` in `conf_path` with `0o600` permissions.
pub fn upsert_rclone_conf_section(
    conf_path: &Path,
    section_name: &str,
    entries: &[(&str, &str)],
) -> Result<(), String> {
    let existing = read_rclone_conf(conf_path)?;
    let updated = upsert_rclone_conf_section_in_content(&existing, section_name, entries)?;
    write_file_atomic_0600(conf_path, &updated)
        .map_err(|e| format!("Failed to write rclone config {:?}: {e}", conf_path))
}

/// Reads an `rclone.conf` that AkSync can edit. A missing one is empty.
pub fn read_rclone_conf(conf_path: &Path) -> Result<String, String> {
    let content = read_if_exists(conf_path)
        .map_err(|e| format!("Failed to read rclone config {conf_path:?}: {e}"))?
        .unwrap_or_default();
    ensure_plain_rclone_conf(&content)?;
    Ok(content)
}

/// Returns the raw lines of `[section_name]`, header included
fn rclone_conf_section_lines<'a>(content: &'a str, section_name: &str) -> Option<Vec<&'a str>> {
    let mut lines: Option<Vec<&str>> = None;
    for line in content.lines() {
        let t = line.trim();
        if t.starts_with('[') && t.ends_with(']') {
            if lines.is_some() {
                break;
            }
            if t[1..t.len() - 1].trim() == section_name {
                lines = Some(vec![line]);
            }
        } else if let Some(lines) = lines.as_mut() {
            lines.push(line);
        }
    }
    lines
}

/// Returns true if a remote is certainly the same storage in both configurations. That cannot be told for a remote
/// with a login token, which may belong to another account.
pub fn is_same_storage_section(old: &str, new: &str, section_name: &str) -> bool {
    const PASSWORDS: [&str; 2] = ["pass", "secret_access_key"];
    let settings = |content: &str| {
        let lines = rclone_conf_section_lines(content, section_name)?;
        let settings: std::collections::BTreeMap<String, String> = lines
            .iter()
            .filter_map(|line| line.split_once('='))
            .map(|(key, value)| (key.trim().to_string(), value.trim().to_string()))
            .filter(|(key, _)| !PASSWORDS.contains(&key.as_str()))
            .collect();
        (!settings.contains_key("token")).then_some(settings)
    };
    settings(old).is_some_and(|old| settings(new) == Some(old))
}

/// Makes `[section_name]` what it is in `source` and leaves the other sections as they are now: running rclone
/// processes store renewed login tokens there.
pub fn copy_rclone_conf_section(
    conf_path: &Path,
    source: &str,
    section_name: &str,
) -> Result<(), String> {
    let current = read_rclone_conf(conf_path)?;
    let before = rclone_conf_section_lines(source, section_name);
    let now = rclone_conf_section_lines(&current, section_name);
    if before == now {
        return Ok(());
    }

    let mut lines: Vec<&str> = Vec::new();
    let mut in_section = false;
    for line in current.lines() {
        let t = line.trim();
        if t.starts_with('[') && t.ends_with(']') {
            in_section = t[1..t.len() - 1].trim() == section_name;
            if in_section {
                lines.extend(before.iter().flatten());
            }
        }
        if !in_section {
            lines.push(line);
        }
    }
    if now.is_none() {
        lines.extend(before.iter().flatten());
    }
    let restored: String = lines.iter().map(|l| format!("{l}\n")).collect();
    write_file_atomic_0600(conf_path, &restored)
        .map_err(|e| format!("Failed to write rclone config {conf_path:?}: {e}"))
}

/// Updates or removes specific keys inside an existing `[section_name]` without disturbing other keys (like `token`) or sections.
pub fn update_rclone_conf_keys_in_content(
    existing: &str,
    section_name: &str,
    updates: &[(&str, Option<&str>)],
) -> Result<Option<String>, String> {
    ensure_plain_rclone_conf(existing)?;
    validate_ini_section(section_name)?;
    for (k, v_opt) in updates {
        validate_ini_kv(k, v_opt.unwrap_or(""))?;
    }

    let mut out_lines: Vec<String> = Vec::new();
    let mut in_target = false;
    let mut found_target = false;
    let mut handled = vec![false; updates.len()];

    let flush_missing_updates = |out: &mut Vec<String>, handled_flags: &[bool]| {
        // Insert new keys before any trailing blank line of the section
        let mut trailing_blanks = 0usize;
        while out.last().map(|l| l.is_empty()).unwrap_or(false) {
            out.pop();
            trailing_blanks += 1;
        }
        for (idx, (k, v_opt)) in updates.iter().enumerate() {
            if !handled_flags[idx] {
                if let Some(v) = v_opt {
                    out.push(format!("{k} = {v}"));
                }
            }
        }
        for _ in 0..trailing_blanks {
            out.push(String::new());
        }
    };

    for line in existing.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') && trimmed.len() >= 2 {
            if in_target {
                flush_missing_updates(&mut out_lines, &handled);
            }
            let sec = trimmed[1..trimmed.len() - 1].trim();
            in_target = sec == section_name;
            if in_target {
                found_target = true;
            }
            out_lines.push(line.to_string());
        } else if in_target {
            if let Some((k, _)) = trimmed.split_once('=') {
                let key_clean = k.trim();
                if let Some((idx, (_, v_opt))) = updates
                    .iter()
                    .enumerate()
                    .find(|(_, (uk, _))| *uk == key_clean)
                {
                    handled[idx] = true;
                    if let Some(v) = v_opt {
                        out_lines.push(format!("{key_clean} = {v}"));
                    }
                    continue;
                }
            }
            out_lines.push(line.to_string());
        } else {
            out_lines.push(line.to_string());
        }
    }

    if !found_target {
        return Ok(None);
    }
    if in_target {
        flush_missing_updates(&mut out_lines, &handled);
    }

    let mut result = out_lines.join("\n");
    if !result.is_empty() {
        result.push('\n');
    }
    Ok(Some(result))
}

/// Updates or removes specific keys in an existing `[section_name]` inside `conf_path`.
pub fn update_rclone_conf_keys(
    conf_path: &Path,
    section_name: &str,
    updates: &[(&str, Option<&str>)],
) -> Result<bool, String> {
    let existing = read_if_exists(conf_path)
        .map_err(|e| format!("Failed to read rclone config {:?}: {e}", conf_path))?;
    let Some(existing) = existing else {
        return Ok(false);
    };
    match update_rclone_conf_keys_in_content(&existing, section_name, updates)? {
        Some(updated) => {
            write_file_atomic_0600(conf_path, &updated)
                .map_err(|e| format!("Failed to write rclone config {:?}: {e}", conf_path))?;
            Ok(true)
        }
        None => Ok(false),
    }
}

/// Extracts `(type, provider, vendor)` for `[remote]` from `rclone.conf` content.
pub fn get_rclone_remote_info_from_content(
    content: &str,
    remote: &str,
) -> Option<(String, Option<String>, Option<String>)> {
    let target_name = remote.trim().trim_end_matches(':');
    let mut in_section = false;
    let mut r_type: Option<String> = None;
    let mut s3_provider: Option<String> = None;
    let mut webdav_vendor: Option<String> = None;

    for line in content.lines() {
        let t = line.trim();
        if t.starts_with('[') && t.ends_with(']') && t.len() >= 2 {
            if in_section {
                break;
            }
            in_section = t[1..t.len() - 1].trim() == target_name;
        } else if in_section {
            if let Some((k, v)) = t.split_once('=') {
                let key = k.trim();
                let val = v.trim();
                if key == "type" && !val.is_empty() {
                    r_type = Some(val.to_ascii_lowercase());
                } else if key == "provider" && !val.is_empty() {
                    s3_provider = Some(val.to_string());
                } else if key == "vendor" && !val.is_empty() {
                    webdav_vendor = Some(val.to_string());
                }
            }
        }
    }

    r_type.map(|t| (t, s3_provider, webdav_vendor))
}

/// Reads `(type, provider, vendor)` for `remote` from the active `rclone.conf`.
pub fn get_rclone_remote_info(remote: &str) -> Option<(String, Option<String>, Option<String>)> {
    let conf_path = resolve_rclone_config_path_sync();
    let content = std::fs::read_to_string(conf_path).ok()?;
    get_rclone_remote_info_from_content(&content, remote)
}

/// Returns the rclone backend `type` (e.g. `"drive"`, `"s3"`, `"webdav"`) for `remote` if present in `rclone.conf`.
pub fn get_rclone_remote_type(remote: &str) -> Option<String> {
    get_rclone_remote_info(remote).map(|(t, _, _)| t)
}

/// Maps an rclone backend type and optional S3/WebDAV metadata to a human-friendly display name.
pub fn provider_display_name(
    provider_type: &str,
    s3_provider: Option<&str>,
    webdav_vendor: Option<&str>,
) -> String {
    match provider_type.trim().to_ascii_lowercase().as_str() {
        "drive" => "Google Drive".to_string(),
        "onedrive" => "OneDrive".to_string(),
        "dropbox" => "Dropbox".to_string(),
        "pcloud" => "pCloud".to_string(),
        "box" => "Box".to_string(),
        "mega" => "MEGA".to_string(),
        "s3" => match s3_provider
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
        {
            Some("cloudflare") => "Cloudflare R2 (S3)".to_string(),
            Some("minio") => "MinIO (S3)".to_string(),
            Some("wasabi") => "Wasabi (S3)".to_string(),
            Some("backblaze") => "Backblaze B2 (S3)".to_string(),
            Some("other") => "S3 Compatible".to_string(),
            Some("aws") | None | Some("") => "Amazon S3".to_string(),
            Some(_) => format!("{} (S3)", s3_provider.unwrap_or("S3").trim()),
        },
        "webdav" => match webdav_vendor
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
        {
            Some("nextcloud") => "Nextcloud (WebDAV)".to_string(),
            Some("owncloud") => "ownCloud (WebDAV)".to_string(),
            _ => "WebDAV".to_string(),
        },
        other if !other.is_empty() => {
            let mut chars = other.chars();
            match chars.next() {
                None => "Cloud Storage".to_string(),
                Some(f) => f.to_uppercase().collect::<String>() + chars.as_str(),
            }
        }
        _ => "Google Drive".to_string(),
    }
}

/// Determines the human-friendly cloud provider name (e.g. "Google Drive", "OneDrive", "Dropbox", "Amazon S3")
pub fn get_provider_name(remote: &str) -> String {
    if let Some((t, s3_p, wd_v)) = get_rclone_remote_info(remote) {
        return provider_display_name(&t, s3_p.as_deref(), wd_v.as_deref());
    }

    "Google Drive".to_string()
}

/// Resolves the human-friendly provider display name for a `DaemonConfig`, falling back to `cloud_provider`.
pub fn get_provider_display_name_for_config(cfg: &DaemonConfig) -> String {
    if let Some((t, s3_p, wd_v)) = get_rclone_remote_info(&cfg.rclone_remote) {
        return provider_display_name(&t, s3_p.as_deref(), wd_v.as_deref());
    }
    provider_display_name(&cfg.cloud_provider, None, None)
}

// ----------------- Performance & VFS Optimization Config -----------------

pub const EMBEDDED_OPTIMIZATIONS_TOML: &str = include_str!("../../../optimizations.toml");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VfsSection {
    #[serde(default = "default_vfs_cache_mode")]
    pub cache_mode: String,
    #[serde(default = "default_vfs_cache_max_size")]
    pub cache_max_size: String,
    #[serde(default = "default_vfs_cache_max_age")]
    pub cache_max_age: String,
    #[serde(default = "default_vfs_read_chunk_size")]
    pub read_chunk_size: String,
    #[serde(default = "default_vfs_read_chunk_size_limit")]
    pub read_chunk_size_limit: String,
    #[serde(default = "default_vfs_read_ahead")]
    pub read_ahead: String,
    #[serde(default = "default_buffer_size")]
    pub buffer_size: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheSection {
    #[serde(default = "default_dir_cache_time")]
    pub dir_cache_time: String,
    #[serde(default = "default_attr_timeout")]
    pub attr_timeout: String,
    #[serde(default = "default_poll_interval")]
    pub poll_interval: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkSection {
    #[serde(default = "default_drive_pacer_min_sleep")]
    pub drive_pacer_min_sleep: String,
    #[serde(default = "default_drive_pacer_burst")]
    pub drive_pacer_burst: u32,
    #[serde(default = "default_true")]
    pub no_checksum: bool,
    #[serde(default = "default_http_timeout_secs")]
    pub http_timeout_secs: u64,
    #[serde(default = "default_about_timeout_secs")]
    pub about_timeout_secs: u64,
    #[serde(default = "default_about_refresh_interval_secs")]
    pub about_refresh_interval_secs: u64,
    #[serde(default = "default_rc_ready_timeout_secs")]
    pub rc_ready_timeout_secs: u64,
    #[serde(default = "default_rc_ready_retry_ms")]
    pub rc_ready_retry_ms: u64,
    #[serde(default = "default_rclone_timeout")]
    pub timeout: String,
    #[serde(default = "default_rclone_contimeout")]
    pub contimeout: String,
    #[serde(default = "default_rclone_low_level_retries")]
    pub low_level_retries: u32,
    #[serde(default = "default_rclone_retries")]
    pub retries: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncSection {
    #[serde(default = "default_home_sync_interval_secs")]
    pub home_sync_interval_secs: u64,
    #[serde(default = "default_stats_interval_ms")]
    pub stats_interval_ms: u64,
    #[serde(default = "default_sync_hidden_files")]
    pub default_sync_hidden_files: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessSection {
    #[serde(default = "default_sigterm_timeout_secs")]
    pub sigterm_timeout_secs: u64,
    #[serde(default = "default_webdav_bind_addr")]
    pub webdav_bind_addr: String,
    #[serde(default = "default_vault_webdav_bind_addr")]
    pub vault_webdav_bind_addr: String,
    #[serde(default = "default_webdav_rc_bind_addr")]
    pub webdav_rc_bind_addr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeaturesSection {
    #[serde(default = "default_true")]
    pub enable_vfs_prewarm: bool,
    #[serde(default = "default_true")]
    pub enable_freeze_prevention: bool,
}

fn default_vfs_cache_mode() -> String {
    "writes".to_string()
}
fn default_vfs_cache_max_size() -> String {
    "1G".to_string()
}
fn default_vfs_cache_max_age() -> String {
    "1h".to_string()
}
fn default_vfs_read_chunk_size() -> String {
    "128k".to_string()
}
fn default_vfs_read_chunk_size_limit() -> String {
    "64M".to_string()
}
fn default_vfs_read_ahead() -> String {
    "128k".to_string()
}
fn default_buffer_size() -> String {
    "128k".to_string()
}
fn default_dir_cache_time() -> String {
    "24h".to_string()
}
fn default_attr_timeout() -> String {
    "5s".to_string()
}
fn default_poll_interval() -> String {
    "1m".to_string()
}
fn default_drive_pacer_min_sleep() -> String {
    "200ms".to_string()
}
fn default_drive_pacer_burst() -> u32 {
    10
}
fn default_true() -> bool {
    true
}
fn default_http_timeout_secs() -> u64 {
    3
}
fn default_about_timeout_secs() -> u64 {
    30
}
fn default_about_refresh_interval_secs() -> u64 {
    300
}
fn default_rc_ready_timeout_secs() -> u64 {
    60
}
fn default_rc_ready_retry_ms() -> u64 {
    250
}
fn default_home_sync_interval_secs() -> u64 {
    30
}
fn default_stats_interval_ms() -> u64 {
    1000
}
fn default_sync_hidden_files() -> bool {
    false
}
fn default_sigterm_timeout_secs() -> u64 {
    3
}
fn default_webdav_bind_addr() -> String {
    "127.0.0.1:8765".to_string()
}
fn default_vault_webdav_bind_addr() -> String {
    "127.0.0.1:8766".to_string()
}
fn default_webdav_rc_bind_addr() -> String {
    "127.0.0.1:5573".to_string()
}
fn default_rclone_timeout() -> String {
    "30s".to_string()
}
fn default_rclone_contimeout() -> String {
    "10s".to_string()
}
fn default_rclone_low_level_retries() -> u32 {
    3
}
fn default_rclone_retries() -> u32 {
    3
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OptimizationConfig {
    #[serde(default)]
    pub vfs: VfsSection,
    #[serde(default)]
    pub cache: CacheSection,
    #[serde(default)]
    pub network: NetworkSection,
    #[serde(default)]
    pub sync: SyncSection,
    #[serde(default)]
    pub process: ProcessSection,
    #[serde(default)]
    pub features: FeaturesSection,
}

impl Default for VfsSection {
    fn default() -> Self {
        Self {
            cache_mode: default_vfs_cache_mode(),
            cache_max_size: default_vfs_cache_max_size(),
            cache_max_age: default_vfs_cache_max_age(),
            read_chunk_size: default_vfs_read_chunk_size(),
            read_chunk_size_limit: default_vfs_read_chunk_size_limit(),
            read_ahead: default_vfs_read_ahead(),
            buffer_size: default_buffer_size(),
        }
    }
}

impl Default for CacheSection {
    fn default() -> Self {
        Self {
            dir_cache_time: default_dir_cache_time(),
            attr_timeout: default_attr_timeout(),
            poll_interval: default_poll_interval(),
        }
    }
}

impl Default for NetworkSection {
    fn default() -> Self {
        Self {
            drive_pacer_min_sleep: default_drive_pacer_min_sleep(),
            drive_pacer_burst: default_drive_pacer_burst(),
            no_checksum: default_true(),
            http_timeout_secs: default_http_timeout_secs(),
            about_timeout_secs: default_about_timeout_secs(),
            about_refresh_interval_secs: default_about_refresh_interval_secs(),
            rc_ready_timeout_secs: default_rc_ready_timeout_secs(),
            rc_ready_retry_ms: default_rc_ready_retry_ms(),
            timeout: default_rclone_timeout(),
            contimeout: default_rclone_contimeout(),
            low_level_retries: default_rclone_low_level_retries(),
            retries: default_rclone_retries(),
        }
    }
}

impl Default for SyncSection {
    fn default() -> Self {
        Self {
            home_sync_interval_secs: default_home_sync_interval_secs(),
            stats_interval_ms: default_stats_interval_ms(),
            default_sync_hidden_files: default_sync_hidden_files(),
        }
    }
}

impl Default for ProcessSection {
    fn default() -> Self {
        Self {
            sigterm_timeout_secs: default_sigterm_timeout_secs(),
            webdav_bind_addr: default_webdav_bind_addr(),
            vault_webdav_bind_addr: default_vault_webdav_bind_addr(),
            webdav_rc_bind_addr: default_webdav_rc_bind_addr(),
        }
    }
}

impl Default for FeaturesSection {
    fn default() -> Self {
        Self {
            enable_vfs_prewarm: default_true(),
            enable_freeze_prevention: default_true(),
        }
    }
}

impl OptimizationConfig {
    /// Loads the configuration baked directly into the binary at compile-time via optimizations.toml
    pub fn load_embedded() -> Self {
        match toml::from_str::<Self>(EMBEDDED_OPTIMIZATIONS_TOML) {
            Ok(cfg) => {
                info!("Using compiled-in optimization configuration from optimizations.toml");
                cfg
            }
            Err(e) => {
                tracing::error!(
                    "Failed to parse embedded optimizations.toml: {}. Using fallback defaults.",
                    e
                );
                Self::default()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_serialization_roundtrip() {
        let temp_dir =
            std::env::temp_dir().join(format!("mycloud_cfg_test_{}", std::process::id()));
        let config_path = temp_dir.join("config.toml");

        let mut config = DaemonConfig::default();
        assert!(!config.is_setup_complete());

        config.rclone_configured = true;
        config.vault_salt_base64 = Some("c2FsdGVkX2V4YW1wbGVfc2FsdA==".to_string());
        config.vault_initialized = true;
        config.custom_client_id = Some("test-client-id.apps.googleusercontent.com".to_string());
        config.custom_client_secret = Some("test-secret".to_string());
        assert!(config.is_setup_complete());

        config.save_to(&config_path).expect("Failed to save config");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = std::fs::metadata(&config_path).expect("Failed to get config metadata");
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
            let dir_meta = std::fs::metadata(&temp_dir).expect("Failed to get temp_dir metadata");
            assert_eq!(dir_meta.permissions().mode() & 0o777, 0o700);
        }

        let loaded = DaemonConfig::load_from(&config_path).expect("Failed to load config");

        assert_eq!(loaded.rclone_remote, "mycloud_drive");
        assert!(loaded.rclone_configured);
        assert_eq!(
            loaded.vault_salt_base64.as_deref(),
            Some("c2FsdGVkX2V4YW1wbGVfc2FsdA==")
        );
        assert_eq!(
            loaded.custom_client_id.as_deref(),
            Some("test-client-id.apps.googleusercontent.com")
        );
        assert_eq!(loaded.custom_client_secret.as_deref(), Some("test-secret"));
        assert!(loaded.vault_initialized);
        assert!(loaded.is_setup_complete());
        assert_eq!(loaded.trash_retention_days, 30);
        assert_eq!(loaded.trash_max_size_mb, 5120);
        assert_eq!(loaded.max_delete_threshold, 100);
        assert_eq!(loaded.upload_limit_kbps, 0);
        assert_eq!(loaded.download_limit_kbps, 0);
        assert!(!loaded.pause_on_metered);

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_config_legacy_upgrade_defaults() {
        let legacy_toml = r#"
vault_name = "Vault"
rclone_remote = "mycloud_drive"
rclone_configured = true
vault_initialized = true
"#;
        let loaded: DaemonConfig =
            toml::from_str(legacy_toml).expect("Failed to parse legacy TOML");
        assert_eq!(loaded.cloud_provider, "drive");
        assert!(loaded.rclone_root_prefix.is_none());
        assert!(loaded.custom_sync_folders.is_empty());
        assert_eq!(loaded.trash_retention_days, 30);
        assert_eq!(loaded.trash_max_size_mb, 5120);
        assert_eq!(loaded.max_delete_threshold, 100);
        assert_eq!(loaded.upload_limit_kbps, 0);
        assert_eq!(loaded.download_limit_kbps, 0);
        assert!(!loaded.pause_on_metered);
    }

    #[test]
    fn test_rclone_conf_upsert_and_ini_injection_guard() {
        let initial = "\
[existing_drive]
type = drive
token = {\"access_token\":\"abc\"}

[aksync_s3]
type = s3
provider = AWS
";
        let updated = upsert_rclone_conf_section_in_content(
            initial,
            "aksync_s3",
            &[
                ("type", "s3"),
                ("provider", "Cloudflare"),
                ("endpoint", "https://r2.example.com"),
            ],
        )
        .expect("upsert existing section");
        assert!(
            updated.contains("[existing_drive]\ntype = drive\ntoken = {\"access_token\":\"abc\"}")
        );
        assert!(updated.contains(
            "[aksync_s3]\ntype = s3\nprovider = Cloudflare\nendpoint = https://r2.example.com"
        ));
        assert!(!updated.contains("provider = AWS"));

        let added = upsert_rclone_conf_section_in_content(
            initial,
            "aksync_webdav",
            &[("type", "webdav"), ("url", "https://nc.example.com/dav")],
        )
        .expect("append new section");
        assert!(added.contains("[existing_drive]"));
        assert!(added.contains("[aksync_s3]"));
        assert!(added.contains("[aksync_webdav]\ntype = webdav\nurl = https://nc.example.com/dav"));

        // Reject newline INI injection in keys and values
        assert!(upsert_rclone_conf_section_in_content(
            initial,
            "aksync_s3",
            &[("endpoint", "https://ok.com\n[evil]\ntype = local")]
        )
        .is_err());
        assert!(upsert_rclone_conf_section_in_content(
            initial,
            "aksync_s3",
            &[("bad\rkey", "val")]
        )
        .is_err());
        assert!(
            upsert_rclone_conf_section_in_content(initial, "bad]\n[evil", &[("type", "s3")])
                .is_err()
        );

        // An encrypted configuration must never be edited
        let encrypted = "# Encrypted rclone configuration File\n\nRCLONE_ENCRYPT_V0:\nQUJDREVG\n";
        assert!(
            upsert_rclone_conf_section_in_content(encrypted, "aksync_s3", &[("type", "s3")])
                .is_err()
        );
        assert!(update_rclone_conf_keys_in_content(
            encrypted,
            "aksync_s3",
            &[("client_id", Some("x"))]
        )
        .is_err());

        // Atomic 0o600 file write preserving unrelated sections
        let temp_dir =
            std::env::temp_dir().join(format!("mycloud_rclone_conf_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);
        let conf_path = temp_dir.join("rclone.conf");
        std::fs::create_dir_all(&temp_dir).unwrap();
        std::fs::write(&conf_path, initial).unwrap();

        upsert_rclone_conf_section(
            &conf_path,
            "aksync_webdav",
            &[("type", "webdav"), ("vendor", "nextcloud")],
        )
        .expect("write rclone.conf");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = std::fs::metadata(&conf_path).unwrap();
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        }

        let on_disk = std::fs::read_to_string(&conf_path).unwrap();
        assert!(on_disk.contains("[existing_drive]\ntype = drive"));
        assert!(on_disk.contains("[aksync_webdav]\ntype = webdav\nvendor = nextcloud"));
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_config_that_cannot_be_reached_is_an_error_and_no_default() {
        let dir = std::env::temp_dir().join(format!("mycloud_cfg_reach_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        assert!(!DaemonConfig::load_from(&path).unwrap().vault_initialized);
        // Without a parent directory there is no file either
        assert!(DaemonConfig::load_from(&dir.join("missing/config.toml")).is_ok());

        // On a disk that is not mounted
        std::os::unix::fs::symlink(dir.join("disk/config.toml"), &path).unwrap();
        assert!(matches!(
            DaemonConfig::load_from(&path),
            Err(ConfigError::Io(_))
        ));
        // `Path::exists` is false for every error
        let looped = dir.join("loop");
        std::os::unix::fs::symlink(&looped, &looped).unwrap();
        for path in [looped.join("config.toml"), looped] {
            assert!(!path.exists());
            assert!(matches!(
                DaemonConfig::load_from(&path),
                Err(ConfigError::Io(_))
            ));
            assert!(upsert_rclone_conf_section(&path, "a", &[("type", "s3")]).is_err());
            assert!(update_rclone_conf_keys(&path, "a", &[]).is_err());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_atomic_writes_sync_the_directory() {
        let dir = std::env::temp_dir().join(format!("mycloud_cfg_sync_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        SYNCED_DIRS.take();
        DaemonConfig::default()
            .save_to(&dir.join("config.toml"))
            .unwrap();
        assert_eq!(SYNCED_DIRS.take(), [std::fs::canonicalize(&dir).unwrap()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_same_storage_is_only_assumed_if_it_is_certain() {
        let dav = "[r]\ntype = webdav\nurl = https://a\nuser = u\npass = old\n";
        let same = |new: &str| is_same_storage_section(dav, new, "r");
        assert!(same(&dav.replace("old", "new")));
        assert!(!same(&dav.replace("https://a", "https://b")));
        assert!(!same(&dav.replace("user = u", "user = v")));
        assert!(!same("[other]\ntype = webdav\n"));
        assert!(!is_same_storage_section("", dav, "r"));
        // Perhaps another account
        let drive = "[r]\ntype = drive\ntoken = {}\n";
        assert!(!is_same_storage_section(drive, drive, "r"));
    }

    #[test]
    fn test_copying_a_remote_keeps_other_sections() {
        let dir =
            std::env::temp_dir().join(format!("mycloud_conf_restore_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("rclone.conf");
        let original =
            "[mine]\ntype = onedrive\ntoken = old\n\n[aksync_s3]\ntype = s3\nregion = a\n";

        // Another process has renewed a token meanwhile
        let failed = original
            .replace("token = old", "token = renewed")
            .replace("region = a", "region = wrong");
        std::fs::write(&path, &failed).unwrap();
        copy_rclone_conf_section(&path, original, "aksync_s3").unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            original.replace("token = old", "token = renewed")
        );

        // A remote that did not exist before is removed again
        std::fs::write(&path, format!("{original}\n[aksync_webdav]\nurl = x\n")).unwrap();
        copy_rclone_conf_section(&path, original, "aksync_webdav").unwrap();
        assert!(!std::fs::read_to_string(&path).unwrap().contains("webdav"));
        // A remote that was lost comes back
        std::fs::write(&path, "[mine]\ntype = onedrive\n").unwrap();
        copy_rclone_conf_section(&path, original, "aksync_s3").unwrap();
        assert!(std::fs::read_to_string(&path)
            .unwrap()
            .contains("[aksync_s3]\ntype = s3\nregion = a\n"));
        // The first remote of this computer
        std::fs::remove_file(&path).unwrap();
        copy_rclone_conf_section(&path, original, "aksync_s3").unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "[aksync_s3]\ntype = s3\nregion = a\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_atomic_write_keeps_shared_parent_mode_and_symlinks() {
        use std::os::unix::fs::PermissionsExt;
        let base =
            std::env::temp_dir().join(format!("mycloud_atomic_write_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (shared, dotfiles) = (base.join("shared"), base.join("dotfiles"));
        std::fs::create_dir_all(&shared).unwrap();
        std::fs::create_dir_all(&dotfiles).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(dotfiles.join("bookmarks"), "old").unwrap();
        let link = shared.join("bookmarks");
        std::os::unix::fs::symlink(dotfiles.join("bookmarks"), &link).unwrap();

        write_file_atomic_0600(&link, "new").unwrap();
        assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!(
            std::fs::read_to_string(dotfiles.join("bookmarks")).unwrap(),
            "new"
        );
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&shared), 0o755);

        write_file_atomic_0600(&base.join("private/file"), "x").unwrap();
        assert_eq!(mode(&base.join("private")), 0o700);
        assert_eq!(std::fs::read_dir(&dotfiles).unwrap().count(), 1);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_embedded_optimization_config_validity() {
        // Validates that the optimizations.toml embedded at compile-time is 100% valid and parses cleanly
        let cfg = OptimizationConfig::load_embedded();
        assert_eq!(cfg.vfs.cache_mode, "writes");
        assert_eq!(cfg.vfs.cache_max_size, "1G");
        assert_eq!(cfg.cache.dir_cache_time, "24h");
        assert_eq!(cfg.cache.attr_timeout, "5s");
        assert_eq!(cfg.network.drive_pacer_burst, 10);
        assert_eq!(cfg.sync.home_sync_interval_secs, 30);
        assert_eq!(cfg.process.sigterm_timeout_secs, 3);
        assert_eq!(cfg.network.timeout, "30s");
        assert_eq!(cfg.network.contimeout, "10s");
        assert_eq!(cfg.network.low_level_retries, 3);
        assert_eq!(cfg.network.retries, 3);
        assert!(cfg.features.enable_vfs_prewarm);
        assert!(cfg.features.enable_freeze_prevention);
    }

    #[test]
    fn test_corrupted_config_backup() {
        let temp_dir =
            std::env::temp_dir().join(format!("mycloud_test_corrupt_cfg_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).unwrap();
        let config_path = temp_dir.join("config.toml");
        let bak_path = temp_dir.join("config.toml.bak");

        std::fs::write(&config_path, "invalid_toml = [").unwrap();
        let res = DaemonConfig::load_from(&config_path);
        assert!(res.is_err());
        assert!(
            bak_path.exists(),
            "Corrupted config must be backed up to .bak"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
