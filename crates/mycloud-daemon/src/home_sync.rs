use crate::config::CustomSyncFolder;
use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};
use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use tokio::sync::watch;
use tracing::{error, info, warn};

pub const LARGE_CONFLICT_THRESHOLD_BYTES: u64 = 50 * 1024 * 1024; // 50 MiB
pub const MAX_ACTIVITY_LOG_ENTRIES: usize = 200;

static HOME_SYNC_RUNNING: AtomicBool = AtomicBool::new(false);
static HOME_SYNC_CANCELLED: AtomicBool = AtomicBool::new(false);
static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);
static LAST_TRASH_PRUNE_EPOCH_SECS: AtomicU64 = AtomicU64::new(0);
static ACTIVITY_LOG_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
const TRASH_PRUNE_INTERVAL_SECS: u64 = 3600;
static TRASH_INDEX_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
/// Minimum delay between full recursive refreshes of the raw cloud mount. Each one lists the whole
/// remote tree, so it must not run after every 30-second sync cycle.
const RAW_REFRESH_INTERVAL_SECS: u64 = 600;
static LAST_RAW_REFRESH_EPOCH_SECS: AtomicU64 = AtomicU64::new(0);
/// Set once the sync state is known to belong to the currently mounted vault.
static SYNC_STATE_VERIFIED: AtomicBool = AtomicBool::new(false);
/// Last reported deletion count per blocked folder, so a persisting block is reported once rather than every cycle.
static REPORTED_BLOCKS: std::sync::Mutex<BTreeMap<PathBuf, usize>> =
    std::sync::Mutex::new(BTreeMap::new());

/// Kind of synchronization event recorded in the bounded Sync Activity changelog.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SyncActivityKind {
    Uploaded,
    Downloaded,
    Trashed,
    DeletedLocal,
    Conflict,
    Blocked,
}

/// Single synchronization activity entry persisted under `<sync_state_dir>/activity_log.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncActivityEntry {
    pub timestamp_secs: u64,
    pub kind: SyncActivityKind,
    pub scope: String,
    pub folder: String,
    pub rel_path: String,
    pub size_bytes: u64,
    pub detail: Option<String>,
}

/// Resets the Trash pruning throttle so the next sync cycle enforces policy immediately.
pub fn reset_trash_prune_throttle() {
    LAST_TRASH_PRUNE_EPOCH_SECS.store(0, Ordering::SeqCst);
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncSafetyPolicy {
    pub trash_retention_days: u32,
    pub trash_max_size_mb: u64,
    pub max_delete_threshold: u32,
}

impl Default for SyncSafetyPolicy {
    fn default() -> Self {
        Self {
            trash_retention_days: 30,
            trash_max_size_mb: 5120,
            max_delete_threshold: 100,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct TrashStats {
    pub file_count: u64,
    pub total_bytes: u64,
    /// Files that could not be removed when emptying the Trash
    pub failed_count: u64,
}

/// Requests cancellation of any active home synchronization cycle.
pub fn cancel_active_home_sync() {
    HOME_SYNC_CANCELLED.store(true, Ordering::SeqCst);
}

struct SyncRunGuard;

impl Drop for SyncRunGuard {
    fn drop(&mut self) {
        HOME_SYNC_RUNNING.store(false, Ordering::SeqCst);
    }
}

pub fn is_valid_sync_folder_rel_path(rel: &str) -> bool {
    let trimmed = rel.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return false;
    }
    if trimmed
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == ".." || seg.len() > 255)
    {
        return false;
    }
    let mut has_normal = false;
    for comp in Path::new(trimmed).components() {
        match comp {
            std::path::Component::Normal(seg) => {
                if seg.is_empty() || seg.len() > 255 {
                    return false;
                }
                has_normal = true;
            }
            _ => return false,
        }
    }
    has_normal
}

/// Validates a custom sync folder alias (single directory name segment, <= 128 bytes).
pub fn is_valid_custom_alias(alias: &str) -> bool {
    let trimmed = alias.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 128
        && !trimmed.contains('/')
        && !trimmed.contains('\\')
        && !trimmed.contains('\0')
        && trimmed != "."
        && trimmed != ".."
        && !trimmed.starts_with(".aksync_")
        && !trimmed.chars().any(|c| c.is_control())
}

fn expand_tilde_path(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed == "~" {
        let home = std::env::var("HOME")
            .map_err(|_| "Cannot expand '~': HOME environment variable is not set".to_string())?;
        if home.trim().is_empty() {
            return Err("Cannot expand '~': HOME environment variable is empty".to_string());
        }
        return Ok(PathBuf::from(home));
    }
    if let Some(rest) = trimmed.strip_prefix("~/") {
        let home = std::env::var("HOME")
            .map_err(|_| "Cannot expand '~/': HOME environment variable is not set".to_string())?;
        if home.trim().is_empty() {
            return Err("Cannot expand '~/': HOME environment variable is empty".to_string());
        }
        return Ok(PathBuf::from(home).join(rest));
    }
    Ok(PathBuf::from(trimmed))
}

fn lexical_normalize_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    // Keep root unchanged if already at root
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    out
}

fn normalize_or_canonicalize(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    let mut cur = path;
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while let Some(parent) = cur.parent() {
        if let Some(name) = cur.file_name() {
            tail.push(name.to_os_string());
        }
        if let Ok(canon_parent) = std::fs::canonicalize(parent) {
            let mut result = canon_parent;
            for seg in tail.into_iter().rev() {
                result.push(seg);
            }
            return lexical_normalize_path(&result);
        }
        cur = parent;
    }
    lexical_normalize_path(path)
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

/// Checks a newly selected home folder against the other synced folders. Overlapping folders would be stored
/// in the vault twice.
pub fn check_home_folder_overlap(
    folder: &str,
    selected: &[String],
    custom: &[CustomSyncFolder],
) -> Result<(), String> {
    let home = PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".to_string()));
    let path = normalize_or_canonicalize(&home.join(folder));
    for other in selected.iter().filter(|other| *other != folder) {
        if paths_overlap(&path, &normalize_or_canonicalize(&home.join(other))) {
            return Err(format!(
                "Folder path overlaps with an enabled Home Folder '{other}'"
            ));
        }
    }
    for other in custom {
        if paths_overlap(
            &path,
            &normalize_or_canonicalize(Path::new(&other.local_path)),
        ) {
            return Err(format!(
                "Folder path overlaps with existing custom folder '{}' ({})",
                other.alias, other.local_path
            ));
        }
    }
    Ok(())
}

/// Validates and normalizes a user-specified custom directory for bidirectional sync under `vault/custom/<alias>`.
/// Rejects root, `$HOME`, system trees, symlinks, overlaps with AkSync protected/vault paths, XDG folders,
/// and overlapping or duplicate custom folders.
pub fn validate_custom_sync_folder(
    alias: &str,
    local_path_raw: &str,
    target_vault_path: &Path,
    existing_custom: &[CustomSyncFolder],
    xdg_folders: &[SyncFolderInfo],
) -> Result<CustomSyncFolder, String> {
    let raw_trimmed = local_path_raw.trim();
    if raw_trimmed.is_empty() {
        return Err("Local folder path cannot be empty".to_string());
    }

    let expanded = expand_tilde_path(raw_trimmed)?;
    if !expanded.is_absolute() {
        return Err("Custom folder path must be an absolute path (or start with ~/)".to_string());
    }

    let meta = std::fs::symlink_metadata(&expanded).map_err(|e| {
        format!(
            "Folder does not exist or is inaccessible ({}): {}",
            expanded.display(),
            e
        )
    })?;
    if meta.is_symlink() {
        return Err("Symlinks cannot be added as custom sync folders".to_string());
    }
    if !meta.is_dir() {
        return Err(format!(
            "Selected path is not a directory: {}",
            expanded.display()
        ));
    }

    let canon_local = std::fs::canonicalize(&expanded).map_err(|e| {
        format!(
            "Failed to resolve folder path ({}): {}",
            expanded.display(),
            e
        )
    })?;

    if canon_local == Path::new("/") {
        return Err("Cannot sync protected system or root directory: /".to_string());
    }
    if canon_local == Path::new("/tmp") {
        return Err("Cannot sync protected system or root directory: /tmp".to_string());
    }

    const PROTECTED_SYSTEM_TREES: [&str; 12] = [
        "/proc", "/sys", "/dev", "/run", "/etc", "/boot", "/usr", "/bin", "/sbin", "/lib",
        "/lib64", "/var",
    ];
    for sys_root in PROTECTED_SYSTEM_TREES {
        let sys_path = Path::new(sys_root);
        if canon_local.starts_with(sys_path) {
            return Err(format!(
                "Cannot sync protected system or root directory: {}",
                sys_root
            ));
        }
    }

    let home_opt = std::env::var("HOME")
        .ok()
        .filter(|h| !h.trim().is_empty())
        .map(|h| normalize_or_canonicalize(Path::new(&h)));

    if let Some(ref canon_home) = home_opt {
        if canon_local == *canon_home || canon_home.starts_with(&canon_local) {
            return Err(
                "Cannot sync $HOME root or its parent directory; please select a specific subfolder"
                    .to_string(),
            );
        }
    }

    let mut protected_aksync_paths: Vec<(&str, PathBuf)> = vec![
        ("vault", normalize_or_canonicalize(target_vault_path)),
        (
            "sync_state",
            normalize_or_canonicalize(&get_sync_state_dir(target_vault_path)),
        ),
    ];
    if let Some(ref canon_home) = home_opt {
        protected_aksync_paths.push((
            "cache",
            normalize_or_canonicalize(&canon_home.join(".cache/mycloud")),
        ));
        protected_aksync_paths.push((
            "config",
            normalize_or_canonicalize(&canon_home.join(".config/mycloud")),
        ));
    }
    if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR") {
        if !runtime_dir.trim().is_empty() {
            protected_aksync_paths.push((
                "runtime",
                normalize_or_canonicalize(&PathBuf::from(runtime_dir).join("mycloud")),
            ));
        }
    }

    for (label, protected_path) in protected_aksync_paths {
        if paths_overlap(&canon_local, &protected_path) {
            return Err(format!(
                "Folder path overlaps with a protected AkSync {} directory ({})",
                label,
                protected_path.display()
            ));
        }
    }

    for xdg in xdg_folders {
        let xdg_canon = normalize_or_canonicalize(Path::new(&xdg.abs_path));
        if canon_local == xdg_canon {
            return Err(format!(
                "Folder '{}' is already managed under Synced Home Folders",
                xdg.name
            ));
        }
        if xdg.selected && paths_overlap(&canon_local, &xdg_canon) {
            return Err(format!(
                "Folder path overlaps with an enabled Home Folder '{}' ({})",
                xdg.name, xdg.abs_path
            ));
        }
    }

    for existing in existing_custom {
        let existing_canon = normalize_or_canonicalize(Path::new(&existing.local_path));
        if paths_overlap(&canon_local, &existing_canon) {
            return Err(format!(
                "Folder path overlaps with existing custom folder '{}' ({})",
                existing.alias, existing.local_path
            ));
        }
    }

    let final_alias = if alias.trim().is_empty() {
        canon_local
            .file_name()
            .and_then(|n| n.to_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                "Could not derive a valid folder name from path; please enter an alias".to_string()
            })?
    } else {
        alias.trim().to_string()
    };

    if !is_valid_custom_alias(&final_alias) {
        return Err(
            "Invalid custom folder name (must be a single segment up to 128 bytes without '/', '\\', or '.aksync_' prefix)"
                .to_string(),
        );
    }

    if existing_custom
        .iter()
        .any(|c| c.alias.eq_ignore_ascii_case(&final_alias))
    {
        return Err(format!(
            "A custom folder named '{}' already exists; please choose a distinct alias",
            final_alias
        ));
    }

    Ok(CustomSyncFolder {
        alias: final_alias,
        local_path: canon_local.to_string_lossy().to_string(),
        enabled: true,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncFolderInfo {
    pub name: String,
    pub rel_path: String,
    pub abs_path: String,
    pub selected: bool,
    pub icon: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct FileEntryState {
    pub size: u64,
    pub mtime_secs: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FolderSyncManifest {
    pub version: u32,
    /// Local folder these entries describe. An alias can be removed and added again for another folder,
    /// whose files must not look deleted because of the old entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_root: Option<String>,
    pub files: BTreeMap<String, FileEntryState>,
}

impl Default for FolderSyncManifest {
    fn default() -> Self {
        Self {
            version: 1,
            local_root: None,
            files: BTreeMap::new(),
        }
    }
}

/// Forgets what was synced so far. Without manifests the next cycle merges both sides and deletes nothing.
pub fn reset_sync_state(target_vault_path: &Path) -> std::io::Result<()> {
    let entries = match std::fs::read_dir(get_sync_state_dir(target_vault_path)) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    for entry in entries {
        let path = entry?.path();
        let is_manifest = path.extension().is_some_and(|e| e == "json")
            && path != get_activity_log_path(target_vault_path);
        if is_manifest || path == get_vault_id_path(target_vault_path) {
            std::fs::remove_file(path)?;
        }
    }
    Ok(())
}

fn get_vault_id_path(target_vault_path: &Path) -> PathBuf {
    get_sync_state_dir(target_vault_path).join("vault_id")
}

/// Makes the next sync cycle check that the sync state belongs to the mounted vault.
pub fn require_vault_check() {
    SYNC_STATE_VERIFIED.store(false, Ordering::SeqCst);
}

/// Makes sure the manifests describe the vault that is mounted now.
///
/// After switching the storage account or recovering another vault, files recorded for the old vault are
/// missing in the new one, which looks exactly like a deletion in the vault and would remove the local
/// copies. The random identity of the vault's root directory tells the vaults apart.
fn bind_sync_state_to_vault(target_vault_path: &Path, raw_mount: &Path) -> std::io::Result<()> {
    let identity = std::fs::read(raw_mount.join(".aksync_diriv"))?;
    let vault_id = hex::encode(Sha1::digest(&identity));
    let id_path = get_vault_id_path(target_vault_path);
    match std::fs::read_to_string(&id_path) {
        Ok(saved) if saved.trim() == vault_id => return Ok(()),
        Ok(_) => {
            info!("A different vault is mounted; starting its sync state from scratch");
            reset_sync_state(target_vault_path)?;
        }
        // Sync state from a version that did not record the vault
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    crate::config::write_file_atomic_0600(&id_path, &vault_id)
}

/// Derives the state directory for storing sync manifests.
/// In production, target_vault_path is ~/.local/share/mycloud/vault,
/// so target_vault_path.parent().join("sync_state") resolves to ~/.local/share/mycloud/sync_state.
/// In unit tests with temporary vault directories, manifests remain completely isolated.
pub fn get_sync_state_dir(target_vault_path: &Path) -> PathBuf {
    target_vault_path
        .parent()
        .unwrap_or_else(|| Path::new("/tmp"))
        .join("sync_state")
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn build_bounded_tmp_filename(orig_name: &str, suffix: &str) -> String {
    // Format: ".{short_prefix}.{suffix}" bounded to 255 bytes on Linux filesystems
    let overhead = 2 + suffix.len();
    let max_prefix_bytes = 255usize.saturating_sub(overhead);
    let short_prefix = truncate_utf8_bytes(orig_name, max_prefix_bytes);
    if short_prefix.is_empty() {
        format!(".{}", suffix)
    } else {
        format!(".{}.{}", short_prefix, suffix)
    }
}

fn sanitize_manifest_stem(rel_folder: &str) -> String {
    rel_folder
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '.' || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn get_legacy_manifest_path(target_vault_path: &Path, rel_folder: &str) -> PathBuf {
    let state_dir = get_sync_state_dir(target_vault_path);
    let sanitized = sanitize_manifest_stem(rel_folder);
    state_dir.join(format!("{}.json", sanitized))
}

/// Computes the persistent manifest file path for a given sync folder.
/// Appends a deterministic 8-hex-char SHA-1 suffix when `rel_folder` contains path separators
/// to prevent collisions such as `"foo/bar"` vs `"foo_bar"`.
pub fn get_manifest_path(target_vault_path: &Path, rel_folder: &str) -> PathBuf {
    let state_dir = get_sync_state_dir(target_vault_path);
    let sanitized = sanitize_manifest_stem(rel_folder);
    if rel_folder.contains('/') || rel_folder.contains('\\') {
        let mut hasher = Sha1::new();
        hasher.update(rel_folder.as_bytes());
        let digest = hasher.finalize();
        let hash8 = hex::encode(&digest[..4]);
        let prefix = truncate_utf8_bytes(&sanitized, 240);
        state_dir.join(format!("{}_{}.json", prefix, hash8))
    } else {
        let prefix = truncate_utf8_bytes(&sanitized, 250);
        state_dir.join(format!("{}.json", prefix))
    }
}

/// Computes the persistent manifest file path for a custom sync folder (`sync_state/custom_<sanitized>_<hash8>.json`).
pub fn get_custom_manifest_path(target_vault_path: &Path, alias: &str) -> PathBuf {
    let state_dir = get_sync_state_dir(target_vault_path);
    let sanitized = sanitize_manifest_stem(alias);
    let mut hasher = Sha1::new();
    hasher.update(b"custom:");
    hasher.update(alias.as_bytes());
    let digest = hasher.finalize();
    let hash8 = hex::encode(&digest[..4]);
    let prefix = truncate_utf8_bytes(&sanitized, 230);
    state_dir.join(format!("custom_{}_{}.json", prefix, hash8))
}

/// Loads the persistent sync manifest from disk, defaulting to an empty manifest if missing or corrupted.
pub fn load_manifest(path: &Path) -> FolderSyncManifest {
    if let Ok(content) = std::fs::read_to_string(path) {
        if let Ok(manifest) = serde_json::from_str::<FolderSyncManifest>(&content) {
            return manifest;
        }
    }
    FolderSyncManifest::default()
}

/// Loads the persistent sync manifest for `rel_folder`, falling back to legacy `<sanitized>.json`
/// if the hashed manifest path does not exist yet.
pub fn load_manifest_for_folder(target_vault_path: &Path, rel_folder: &str) -> FolderSyncManifest {
    let manifest_path = get_manifest_path(target_vault_path, rel_folder);
    if manifest_path.exists() {
        return load_manifest(&manifest_path);
    }
    let legacy_path = get_legacy_manifest_path(target_vault_path, rel_folder);
    if legacy_path != manifest_path && legacy_path.exists() {
        return load_manifest(&legacy_path);
    }
    FolderSyncManifest::default()
}

/// Atomically saves the sync manifest by writing to a unique temporary sibling file, syncing, and renaming.
pub fn save_manifest(path: &Path, manifest: &FolderSyncManifest) -> std::io::Result<()> {
    save_json_atomic(path, manifest)
}

fn save_json_atomic<T: Serialize>(path: &Path, value: &T) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let data = serde_json::to_string_pretty(value).map_err(std::io::Error::other)?;
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let base_name = path
        .file_name()
        .map(|s| s.to_string_lossy())
        .unwrap_or_else(|| std::borrow::Cow::Borrowed("manifest.json"));
    let suffix = format!("aksync.{}.{}.{}.tmp", pid, nanos, seq);
    let tmp_path = path.with_file_name(build_bounded_tmp_filename(&base_name, &suffix));

    let write_res = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut file = File::create(&tmp_path)?;
        file.write_all(data.as_bytes())?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

/// Returns the bounded sync activity changelog path under `<sync_state_dir>/activity_log.json`.
pub fn get_activity_log_path(target_vault_path: &Path) -> PathBuf {
    get_sync_state_dir(target_vault_path).join("activity_log.json")
}

fn current_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn load_activity_log_unlocked(path: &Path) -> Vec<SyncActivityEntry> {
    if let Ok(content) = std::fs::read_to_string(path) {
        if let Ok(mut entries) = serde_json::from_str::<Vec<SyncActivityEntry>>(&content) {
            entries.truncate(MAX_ACTIVITY_LOG_ENTRIES);
            return entries;
        }
    }
    Vec::new()
}

fn save_activity_log_atomic(path: &Path, entries: &[SyncActivityEntry]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let data = serde_json::to_string_pretty(entries).map_err(std::io::Error::other)?;
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let base_name = path
        .file_name()
        .map(|s| s.to_string_lossy())
        .unwrap_or_else(|| std::borrow::Cow::Borrowed("activity_log.json"));
    let suffix = format!("aksync.{}.{}.{}.tmp", pid, nanos, seq);
    let tmp_path = path.with_file_name(build_bounded_tmp_filename(&base_name, &suffix));

    let write_res = (|| -> std::io::Result<()> {
        use std::io::Write;
        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp_path)?
        };
        #[cfg(not(unix))]
        let mut file = File::create(&tmp_path)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(data.as_bytes())?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

/// Loads the bounded sync activity log (newest entries first).
pub fn load_activity_log(target_vault_path: &Path) -> Vec<SyncActivityEntry> {
    let _guard = ACTIVITY_LOG_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let path = get_activity_log_path(target_vault_path);
    load_activity_log_unlocked(&path)
}

/// Prepends new sync activity entries (newest first), caps at `MAX_ACTIVITY_LOG_ENTRIES`,
/// and writes atomically with `0o600` permissions on Unix. No-ops cleanly if `new_entries` is empty.
pub fn append_activity_entries(
    target_vault_path: &Path,
    new_entries: &[SyncActivityEntry],
) -> std::io::Result<()> {
    if new_entries.is_empty() {
        return Ok(());
    }
    let _guard = ACTIVITY_LOG_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let path = get_activity_log_path(target_vault_path);
    let existing = load_activity_log_unlocked(&path);
    let mut combined = Vec::with_capacity(
        (new_entries.len().saturating_add(existing.len())).min(MAX_ACTIVITY_LOG_ENTRIES),
    );
    for entry in new_entries.iter().rev() {
        if combined.len() >= MAX_ACTIVITY_LOG_ENTRIES {
            break;
        }
        combined.push(entry.clone());
    }
    for entry in existing {
        if combined.len() >= MAX_ACTIVITY_LOG_ENTRIES {
            break;
        }
        combined.push(entry);
    }
    save_activity_log_atomic(&path, &combined)
}

/// Clears all entries from the persistent sync activity log.
pub fn clear_activity_log(target_vault_path: &Path) -> std::io::Result<()> {
    let _guard = ACTIVITY_LOG_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let path = get_activity_log_path(target_vault_path);
    save_activity_log_atomic(&path, &[])
}

/// Checks whether a file or directory name should be skipped during directory scanning.
pub fn should_skip_name(name: &str, sync_hidden: bool) -> bool {
    if !sync_hidden && name.starts_with('.') {
        return true;
    }
    if name == ".aksync_diriv"
        || name == ".aksync_vault.json"
        || name == ".nomedia"
        || name == ".directory"
        || name.starts_with(".aksync_")
        || name.ends_with(".tmp")
        || name.ends_with(".part")
        || name.ends_with(".crdownload")
        || name.contains(".tmp.")
    {
        return true;
    }
    false
}

fn metadata_mtime_secs(meta: &std::fs::Metadata) -> i64 {
    meta.modified().map(system_time_to_unix_secs).unwrap_or(0)
}

/// Result of scanning one side of a sync pair.
///
/// `incomplete` lists relative paths (files or directories, `""` for the root) whose contents could not
/// be read. Their absence from `files` says nothing about deletion, so they must never be reconciled.
#[derive(Debug, Default)]
pub struct TreeScan {
    pub files: BTreeMap<String, FileEntryState>,
    pub incomplete: HashSet<String>,
}

impl TreeScan {
    /// Returns true if the real state of `rel_path` is unknown because it or an ancestor was unreadable.
    pub fn is_unknown(&self, rel_path: &str) -> bool {
        if self.incomplete.is_empty() {
            return false;
        }
        if self.incomplete.contains("") || self.incomplete.contains(rel_path) {
            return true;
        }
        rel_path
            .match_indices('/')
            .any(|(idx, _)| self.incomplete.contains(&rel_path[..idx]))
    }
}

fn scan_dir_entries(
    entries: std::fs::ReadDir,
    rel_dir: &str,
    sync_hidden: bool,
    out: &mut TreeScan,
) {
    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                warn!("Directory listing of {:?} was cut short: {}", rel_dir, err);
                out.incomplete.insert(rel_dir.to_string());
                return;
            }
        };

        let file_name = entry.file_name();
        let name = match file_name.to_str() {
            Some(n) => n,
            None => {
                warn!("Skipping non-UTF-8 file name {:?}", entry.path());
                continue;
            }
        };
        if should_skip_name(name, sync_hidden) {
            continue;
        }

        let path = entry.path();
        let rel_path = if rel_dir.is_empty() {
            name.to_string()
        } else {
            format!("{rel_dir}/{name}")
        };
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(err) => {
                warn!("Could not inspect {:?}: {}", path, err);
                out.incomplete.insert(rel_path);
                continue;
            }
        };

        // Symlinks are neither followed nor synced
        if meta.is_dir() {
            match std::fs::read_dir(&path) {
                Ok(children) => scan_dir_entries(children, &rel_path, sync_hidden, out),
                Err(err) => {
                    warn!("Could not read directory {:?}: {}", path, err);
                    out.incomplete.insert(rel_path);
                }
            }
        } else if meta.is_file() {
            out.files.insert(
                rel_path,
                FileEntryState {
                    size: meta.len(),
                    mtime_secs: metadata_mtime_secs(&meta),
                },
            );
        }
    }
}

/// Recursively scans a directory tree. An unreadable root is an error; unreadable children are
/// reported in `TreeScan::incomplete` instead of silently looking deleted.
pub fn scan_tree(root: &Path, sync_hidden: bool) -> std::io::Result<TreeScan> {
    let mut out = TreeScan::default();
    scan_dir_entries(std::fs::read_dir(root)?, "", sync_hidden, &mut out);
    Ok(out)
}

/// Returns the current state of a regular file, or `None` if no regular file exists at `path`.
/// Any other error is returned, because it does not prove that the file is gone.
fn current_file_state(path: &Path) -> std::io::Result<Option<FileEntryState>> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_file() => Ok(Some(FileEntryState {
            size: m.len(),
            mtime_secs: metadata_mtime_secs(&m),
        })),
        Ok(_) => Ok(None),
        Err(e)
            if e.kind() == std::io::ErrorKind::NotFound
                || e.raw_os_error() == Some(libc::ENOTDIR) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// Fails if the file at `path` no longer matches the state seen by the scan.
fn ensure_unchanged(path: &Path, expected: Option<&FileEntryState>) -> std::io::Result<()> {
    if current_file_state(path)?.as_ref() == expected {
        Ok(())
    } else {
        Err(std::io::Error::other(
            "file changed during sync; retrying next cycle",
        ))
    }
}

/// Compares two FileEntryState objects with a 2-second timestamp tolerance for cloud/FUSE granularity.
pub fn same_version(a: &FileEntryState, b: &FileEntryState) -> bool {
    a.size == b.size && a.mtime_secs.abs_diff(b.mtime_secs) <= 2
}

/// Copies a file via a temporary sibling file, preserving modified timestamp from source.
pub fn copy_file_preserving_mtime(src: &Path, dst: &Path) -> std::io::Result<FileEntryState> {
    copy_file_checked(src, dst, &|| Ok(()))
}

/// Copies a file to the other side, refusing to replace a destination that changed after it was scanned
/// (`None`: that did not exist). It is then compared again in the next cycle.
fn transfer_file(
    src: &Path,
    dst: &Path,
    expected_dst: Option<&FileEntryState>,
) -> std::io::Result<FileEntryState> {
    copy_file_checked(src, dst, &|| ensure_unchanged(dst, expected_dst))
}

/// Compares the content of two files.
fn same_content(a: &Path, b: &Path) -> std::io::Result<bool> {
    use std::io::Read;
    let (mut a, mut b) = (File::open(a)?, File::open(b)?);
    let (mut buf_a, mut buf_b) = (vec![0u8; 128 * 1024], vec![0u8; 128 * 1024]);
    loop {
        let len = a.read(&mut buf_a)?;
        if len == 0 {
            return Ok(b.read(&mut buf_b[..1])? == 0);
        }
        match b.read_exact(&mut buf_b[..len]) {
            Ok(()) if buf_a[..len] == buf_b[..len] => {}
            Ok(()) => return Ok(false),
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(false),
            Err(e) => return Err(e),
        }
    }
}

/// Gives the local file the vault copy's timestamp if both have the same content. Such files differ only in
/// their dates (restored from a backup, or a provider without modification times) and are no conflict.
fn adopt_identical_file(
    local_file: &Path,
    vault_file: &Path,
    local: &FileEntryState,
    vault: &FileEntryState,
) -> std::io::Result<Option<FileEntryState>> {
    if local.size != vault.size || !same_content(local_file, vault_file)? {
        return Ok(None);
    }
    ensure_unchanged(local_file, Some(local))?;
    let mtime = std::fs::symlink_metadata(vault_file)?.modified()?;
    File::open(local_file)?.set_modified(mtime)?;
    current_file_state(local_file)
}

/// Copies via a temporary sibling, running `pre_commit` right before the final rename.
fn copy_file_checked(
    src: &Path,
    dst: &Path,
    pre_commit: &dyn Fn() -> std::io::Result<()>,
) -> std::io::Result<FileEntryState> {
    // Read the timestamp before copying: if the source is edited meanwhile, the copy keeps the older
    // timestamp and the next cycle sees the difference instead of recording a torn copy as current.
    let src_meta = std::fs::symlink_metadata(src)?;
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let filename = dst
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".to_string());
    let pid = std::process::id();
    let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let suffix = format!("aksync.{}.{}.tmp", pid, seq);
    let tmp_path = dst.with_file_name(build_bounded_tmp_filename(&filename, &suffix));

    // Copy via temporary sibling file, cleaning up on failure
    if let Err(e) = std::fs::copy(src, &tmp_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }

    // Preserve modification time from source file and flush file data before rename
    {
        let file = match std::fs::OpenOptions::new().write(true).open(&tmp_path) {
            Ok(f) => f,
            Err(e) => {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(e);
            }
        };
        if let Ok(mtime) = src_meta.modified() {
            let _ = file.set_modified(mtime);
        }
        if let Err(e) = file.sync_data() {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }
    }

    // Atomic rename to final destination
    if let Err(e) = pre_commit().and_then(|()| std::fs::rename(&tmp_path, dst)) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }

    let dst_meta = std::fs::symlink_metadata(dst)?;
    Ok(FileEntryState {
        size: dst_meta.len(),
        mtime_secs: metadata_mtime_secs(&dst_meta),
    })
}

/// Trash directory for files removed from the user's own folders (FreeDesktop Trash layout).
fn local_trash_root(target_vault_path: &Path) -> std::io::Result<PathBuf> {
    if cfg!(test) {
        return Ok(get_sync_state_dir(target_vault_path).join("test_local_trash"));
    }
    if let Some(data) = std::env::var_os("XDG_DATA_HOME").map(PathBuf::from) {
        if data.is_absolute() {
            return Ok(data.join("Trash"));
        }
    }
    std::env::var_os("HOME")
        .map(|h| PathBuf::from(h).join(".local/share/Trash"))
        .ok_or_else(|| std::io::Error::other("HOME is not set; cannot locate the Trash"))
}

fn local_deletion_date() -> String {
    // SAFETY: `time` accepts NULL and `localtime_r` writes only to the valid `tm` buffer.
    let tm = unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&now, &mut tm);
        tm
    };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    )
}

/// Moves a local file to the desktop Trash so that a deletion coming from the vault stays recoverable.
/// On failure the original file is left in place.
fn move_local_file_to_trash(path: &Path, trash_root: &Path) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::DirBuilderExt;

    let files_dir = trash_root.join("files");
    let info_dir = trash_root.join("info");
    for dir in [&files_dir, &info_dir] {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }

    let orig_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".to_string());
    // Leaves room for the counter and the ".trashinfo" suffix
    let base = truncate_utf8_bytes(&orig_name, 220);
    let mut encoded_path = String::new();
    for &b in path.as_os_str().as_bytes() {
        if b.is_ascii_alphanumeric() || b"/-_.~".contains(&b) {
            encoded_path.push(b as char);
        } else {
            encoded_path.push_str(&format!("%{b:02X}"));
        }
    }

    // Creating the info file exclusively reserves the name
    let mut reserved = None;
    for attempt in 1..10_000u32 {
        let name = if attempt == 1 {
            base.to_string()
        } else {
            format!("{base}.{attempt}")
        };
        let info_path = info_dir.join(format!("{name}.trashinfo"));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&info_path)
        {
            Ok(file) => {
                let dest = files_dir.join(&name);
                if std::fs::symlink_metadata(&dest).is_ok() {
                    let _ = std::fs::remove_file(&info_path);
                    continue;
                }
                reserved = Some((file, info_path, dest));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    let (mut info_file, info_path, dest) =
        reserved.ok_or_else(|| std::io::Error::other("no free name in the Trash"))?;

    let moved = (|| -> std::io::Result<()> {
        info_file.write_all(
            format!(
                "[Trash Info]\nPath={}\nDeletionDate={}\n",
                encoded_path,
                local_deletion_date()
            )
            .as_bytes(),
        )?;
        match std::fs::rename(path, &dest) {
            Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {
                let before = current_file_state(path)?;
                copy_file_preserving_mtime(path, &dest)?;
                let removed = ensure_unchanged(path, before.as_ref())
                    .and_then(|()| std::fs::remove_file(path));
                if removed.is_err() {
                    let _ = std::fs::remove_file(&dest);
                }
                removed
            }
            other => other,
        }
    })();
    if moved.is_err() {
        let _ = std::fs::remove_file(&info_path);
    }
    moved
}

/// Moves a deleted vault file into the vault Trash directory (`<target_vault_path>/Trash/<vault_scope>/<rel_folder>/<rel_file>`).
/// On failure the file stays where it is and the caller retries in the next cycle.
pub fn move_vault_file_to_trash_in_scope(
    target_vault_path: &Path,
    vault_scope: &str,
    rel_folder: &str,
    rel_file: &str,
) -> std::io::Result<()> {
    let vault_file_path = target_vault_path
        .join(vault_scope)
        .join(rel_folder)
        .join(rel_file);
    if current_file_state(&vault_file_path)?.is_none() {
        return Ok(());
    }

    let mut trash_dest_path = target_vault_path
        .join("Trash")
        .join(vault_scope)
        .join(rel_folder)
        .join(rel_file);

    if trash_dest_path.exists() {
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let orig_name = trash_dest_path
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "deleted_file".to_string());
        let new_name = format!("{}.deleted-{}", orig_name, now_secs);
        trash_dest_path = trash_dest_path.with_file_name(new_name);
    }

    if let Some(parent) = trash_dest_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::rename(&vault_file_path, &trash_dest_path)
}

#[cfg(test)]
/// Moves a deleted home vault file into `<target_vault_path>/Trash/home/<rel_folder>/<rel_file>`.
pub fn move_vault_file_to_trash(
    target_vault_path: &Path,
    rel_folder: &str,
    rel_file: &str,
) -> std::io::Result<()> {
    move_vault_file_to_trash_in_scope(target_vault_path, "home", rel_folder, rel_file)
}

/// Returns true if the relative file path represents a conflict file.
pub fn is_conflict_file(rel_path: &str) -> bool {
    let p = Path::new(rel_path);
    if let Some(file_name) = p.file_name() {
        file_name.to_string_lossy().contains(".sync-conflict-")
    } else {
        rel_path.contains(".sync-conflict-")
    }
}

/// Generates a conflict filename inserting `.sync-conflict-<unix_secs>` (and optional `-{counter}`) before the extension.
fn make_conflict_rel_path_with_counter(
    rel_path: &str,
    unix_secs: u64,
    counter: Option<u32>,
) -> String {
    let p = Path::new(rel_path);
    let parent = p.parent();
    let stem = p
        .file_stem()
        .map(|s| s.to_string_lossy())
        .unwrap_or_default();
    let ext = p.extension().map(|e| e.to_string_lossy());
    let conflict_tag = match counter {
        Some(n) => format!(".sync-conflict-{}-{}", unix_secs, n),
        None => format!(".sync-conflict-{}", unix_secs),
    };
    let new_filename = match ext {
        Some(extension) => format!("{}{}.{}", stem, conflict_tag, extension),
        None => format!("{}{}", stem, conflict_tag),
    };
    match parent {
        Some(par) if !par.as_os_str().is_empty() => {
            let par_str = par
                .iter()
                .filter_map(|s| s.to_str())
                .collect::<Vec<_>>()
                .join("/");
            format!("{}/{}", par_str, new_filename)
        }
        _ => new_filename,
    }
}

#[cfg(test)]
/// Generates a conflict filename inserting `.sync-conflict-<unix_secs>` before the extension.
pub fn make_conflict_rel_path(rel_path: &str, unix_secs: u64) -> String {
    make_conflict_rel_path_with_counter(rel_path, unix_secs, None)
}

fn find_unique_conflict_rel_path(
    rel_path: &str,
    unix_secs: u64,
    primary_dir: &Path,
    secondary_dir: Option<&Path>,
) -> String {
    for attempt in 0..10_000u32 {
        let counter = if attempt == 0 { None } else { Some(attempt) };
        let candidate = make_conflict_rel_path_with_counter(rel_path, unix_secs, counter);
        let in_primary = primary_dir.join(&candidate).exists();
        let in_secondary = secondary_dir
            .map(|dir| dir.join(&candidate).exists())
            .unwrap_or(false);
        if !in_primary && !in_secondary {
            return candidate;
        }
    }
    make_conflict_rel_path_with_counter(rel_path, unix_secs, Some(10_000))
}

pub(crate) fn send_desktop_notification(summary: &str, body: &str) {
    if cfg!(test) {
        return;
    }
    let child = std::process::Command::new("notify-send")
        .args([
            "--app-name=AkSync",
            "--icon=folder-cloud",
            "--urgency=critical",
            "--",
            summary,
            body,
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    if let Ok(mut child) = child {
        // Reaped in the background; otherwise it stays a zombie for as long as the daemon runs
        std::thread::spawn(move || child.wait());
    }
}

fn is_trash_protected_name(name: &str) -> bool {
    name == ".aksync_diriv"
        || name == ".aksync_vault.json"
        || name == ".name"
        || (name.starts_with('.') && name.ends_with(".name"))
        || name == ".directory"
        || name == ".nomedia"
}

fn system_time_to_unix_secs(t: std::time::SystemTime) -> i64 {
    match t.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64),
    }
}

/// Verifies that `target_vault_path` exists and, when `require_fuse_mount` is true,
/// is an active FUSE mount distinct from its parent directory's device ID.
pub fn verify_active_fuse_mount(
    target_vault_path: &Path,
    require_fuse_mount: bool,
) -> Result<Option<u64>, String> {
    if !target_vault_path.exists() {
        warn!(
            "Target vault mount path {:?} does not exist. Encrypted vault must be mounted.",
            target_vault_path
        );
        return Err("Encrypted vault is not mounted".to_string());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let vault_meta = std::fs::symlink_metadata(target_vault_path).map_err(|e| {
            format!(
                "Failed to inspect target vault path {:?}: {}",
                target_vault_path, e
            )
        })?;
        let vault_dev = vault_meta.dev();
        if require_fuse_mount {
            let is_mounted = std::fs::read_to_string("/proc/self/mountinfo")
                .map(|info| crate::process::is_mountpoint_ready(&info, target_vault_path, "fuse"))
                .unwrap_or(false);
            if !is_mounted {
                warn!(
                    "Target vault path {:?} is not an active FUSE mount in /proc/self/mountinfo.",
                    target_vault_path
                );
                return Err("Encrypted vault FUSE filesystem is not actively mounted".to_string());
            }
            if let Some(parent) = target_vault_path.parent() {
                if let Ok(parent_meta) = std::fs::symlink_metadata(parent) {
                    if vault_dev == parent_meta.dev() {
                        warn!(
                            "Target vault path {:?} shares device ID {} with parent {:?}; FUSE mount is not active.",
                            target_vault_path, vault_dev, parent
                        );
                        return Err("Encrypted vault FUSE mount device matches parent directory"
                            .to_string());
                    }
                }
            }
        }
        Ok(Some(vault_dev))
    }
    #[cfg(not(unix))]
    {
        let _ = require_fuse_mount;
        Ok(None)
    }
}

fn collect_trash_entries_recursive(
    current: &Path,
    files: &mut Vec<(PathBuf, u64, i64)>,
    dirs: &mut Vec<PathBuf>,
) {
    let entries = match std::fs::read_dir(current) {
        Ok(e) => e,
        Err(err) => {
            warn!("Could not read trash directory {:?}: {}", current, err);
            return;
        }
    };

    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if is_trash_protected_name(&name_str) {
            continue;
        }

        let path = entry.path();
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_trash_entries_recursive(&path, files, dirs);
            // Push after children so directories can be pruned bottom-up.
            dirs.push(path);
        } else if meta.is_file() {
            let mtime_secs = meta.modified().map(system_time_to_unix_secs).unwrap_or(0);
            files.push((path, meta.len(), mtime_secs));
        }
    }
}

fn collect_trash_entries(trash_root: &Path) -> (Vec<(PathBuf, u64, i64)>, Vec<PathBuf>) {
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    let meta = match std::fs::symlink_metadata(trash_root) {
        Ok(m) => m,
        Err(_) => return (files, dirs),
    };
    if meta.is_symlink() || !meta.is_dir() {
        return (files, dirs);
    }
    collect_trash_entries_recursive(trash_root, &mut files, &mut dirs);
    (files, dirs)
}

/// Computes file count and total size in bytes for the vault Trash directory.
pub fn compute_trash_stats(target_vault_path: &Path) -> Result<TrashStats, String> {
    let trash_root = target_vault_path.join("Trash");
    let (files, _) = collect_trash_entries(&trash_root);
    let file_count = files.len() as u64;
    let total_bytes = files
        .iter()
        .map(|(_, len, _)| *len)
        .fold(0u64, u64::saturating_add);
    Ok(TrashStats {
        file_count,
        total_bytes,
        failed_count: 0,
    })
}

/// Permanently removes all trashed files and empty subdirectories under `<target_vault_path>/Trash`.
pub fn empty_vault_trash(
    target_vault_path: &Path,
    require_fuse_mount: bool,
) -> Result<TrashStats, String> {
    if require_fuse_mount {
        let _ = verify_active_fuse_mount(target_vault_path, true)?;
    }
    let trash_root = target_vault_path.join("Trash");
    let (files, dirs) = collect_trash_entries(&trash_root);
    let _index_guard = TRASH_INDEX_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let _ = std::fs::remove_file(get_trash_index_path(target_vault_path));

    let mut removed_count: u64 = 0;
    let mut removed_bytes: u64 = 0;
    let mut failed_count: u64 = 0;
    for (path, len, _) in files {
        match std::fs::remove_file(&path) {
            Ok(()) => {
                removed_count += 1;
                removed_bytes = removed_bytes.saturating_add(len);
            }
            Err(e) => {
                warn!("Failed to permanently remove trash file {:?}: {}", path, e);
                failed_count += 1;
            }
        }
    }

    for dir in dirs {
        let _ = std::fs::remove_dir(&dir);
    }

    Ok(TrashStats {
        file_count: removed_count,
        total_bytes: removed_bytes,
        failed_count,
    })
}

/// When a trashed file was first seen in the Trash. Its own mtime is the last edit, not the deletion
/// time, so retention is measured from this record. Losing the record only restarts the clock.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct TrashIndexEntry {
    first_seen_secs: u64,
    size: u64,
    mtime_secs: i64,
}

type TrashIndex = BTreeMap<String, TrashIndexEntry>;

fn get_trash_index_path(target_vault_path: &Path) -> PathBuf {
    get_sync_state_dir(target_vault_path).join("trash_index.json")
}

fn load_trash_index(target_vault_path: &Path) -> TrashIndex {
    std::fs::read_to_string(get_trash_index_path(target_vault_path))
        .ok()
        .and_then(|content| serde_json::from_str(&content).ok())
        .unwrap_or_default()
}

fn save_trash_index(target_vault_path: &Path, index: &TrashIndex) {
    if let Err(e) = save_json_atomic(&get_trash_index_path(target_vault_path), index) {
        warn!("Failed to save trash index: {}", e);
    }
}

fn trash_index_key(trash_root: &Path, path: &Path) -> String {
    path.strip_prefix(trash_root)
        .unwrap_or(path)
        .to_string_lossy()
        .to_string()
}

/// Enforces Trash retention age (counted from deletion) and maximum size, purging the longest-trashed files first.
pub fn enforce_trash_policy(
    target_vault_path: &Path,
    retention_days: u32,
    max_size_mb: u64,
    expected_vault_dev: Option<u64>,
    abort_check: &dyn Fn() -> Result<(), String>,
) -> Result<u64, String> {
    if retention_days == 0 && max_size_mb == 0 {
        return Ok(0);
    }

    let trash_root = target_vault_path.join("Trash");
    match std::fs::symlink_metadata(&trash_root) {
        Ok(m) if !m.is_symlink() && m.is_dir() => {}
        _ => return Ok(0),
    }

    verify_vault_mount_guard(target_vault_path, expected_vault_dev, abort_check)?;
    let (files, dirs) = collect_trash_entries(&trash_root);
    if files.is_empty() && dirs.is_empty() {
        return Ok(0);
    }

    verify_vault_mount_guard(target_vault_path, expected_vault_dev, abort_check)?;

    let _index_guard = TRASH_INDEX_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let now_secs = current_unix_secs();
    let previous = load_trash_index(target_vault_path);
    let mut index = TrashIndex::new();
    let mut remaining: Vec<(PathBuf, u64, u64, i64)> = Vec::with_capacity(files.len());
    for (path, size, mtime_secs) in files {
        let key = trash_index_key(&trash_root, &path);
        let first_seen_secs = previous
            .get(&key)
            .filter(|e| e.size == size && e.mtime_secs == mtime_secs)
            .map_or(now_secs, |e| e.first_seen_secs.min(now_secs));
        index.insert(
            key,
            TrashIndexEntry {
                first_seen_secs,
                size,
                mtime_secs,
            },
        );
        remaining.push((path, size, first_seen_secs, mtime_secs));
    }
    save_trash_index(target_vault_path, &index);

    remaining.sort_by_key(|(_, _, first_seen, mtime)| (*first_seen, *mtime));
    let max_age_secs = u64::from(retention_days).saturating_mul(86_400);
    let max_bytes = max_size_mb.saturating_mul(1024 * 1024);
    let mut total_bytes = remaining
        .iter()
        .map(|(_, len, _, _)| *len)
        .fold(0u64, u64::saturating_add);
    let mut deleted_count: u64 = 0;

    for (path, len, first_seen_secs, _) in &remaining {
        let expired =
            retention_days > 0 && now_secs.saturating_sub(*first_seen_secs) > max_age_secs;
        let over_quota = max_size_mb > 0 && total_bytes > max_bytes;
        if !expired && !over_quota {
            // Sorted longest-trashed first: nothing after this one is expired either
            break;
        }
        verify_vault_mount_guard(target_vault_path, expected_vault_dev, abort_check)?;
        match std::fs::remove_file(path) {
            Ok(()) => {
                deleted_count += 1;
                total_bytes = total_bytes.saturating_sub(*len);
                index.remove(&trash_index_key(&trash_root, path));
            }
            Err(e) => {
                warn!("Failed to purge trash file {:?}: {}", path, e);
            }
        }
    }
    if deleted_count > 0 {
        save_trash_index(target_vault_path, &index);
    }

    for dir in dirs {
        let _ = std::fs::remove_dir(&dir);
    }

    Ok(deleted_count)
}

/// Refreshes the raw cloud mount in the background, at most once per `RAW_REFRESH_INTERVAL_SECS`.
/// Files written by this device are visible without it; it only picks up changes from other devices
/// on providers without change polling.
async fn schedule_raw_refresh(rc_addr: &str, rc_user: &str, rc_pass: &str) {
    let now = current_unix_secs();
    let last = LAST_RAW_REFRESH_EPOCH_SECS.load(Ordering::Relaxed);
    if last != 0 && now.saturating_sub(last) < RAW_REFRESH_INTERVAL_SECS {
        return;
    }
    LAST_RAW_REFRESH_EPOCH_SECS.store(now, Ordering::Relaxed);
    // The first cycle runs right after mounting, when the cache is fresh
    if last != 0 {
        crate::process::start_raw_refresh(rc_addr, rc_user, rc_pass).await;
    }
}

fn verify_vault_mount_guard(
    target_vault_path: &Path,
    expected_vault_dev: Option<u64>,
    abort_check: &dyn Fn() -> Result<(), String>,
) -> Result<(), String> {
    abort_check()?;
    if let Some(expected_dev) = expected_vault_dev {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = std::fs::symlink_metadata(target_vault_path).map_err(|e| {
                format!(
                    "Vault mount {:?} became inaccessible during sync: {}",
                    target_vault_path, e
                )
            })?;
            if meta.dev() != expected_dev {
                return Err(format!(
                    "Vault mount device changed mid-sync (expected dev {}, got {}); aborting to prevent plaintext leakage",
                    expected_dev,
                    meta.dev()
                ));
            }
        }
        #[cfg(not(unix))]
        {
            let _ = (target_vault_path, expected_dev);
        }
    }
    Ok(())
}

#[cfg(test)]
/// Reconciles differences between a local folder and the corresponding encrypted vault folder.
pub fn reconcile_folder(
    local_root: &Path,
    vault_root: &Path,
    target_vault_path: &Path,
    rel_folder: &str,
    sync_hidden: bool,
    manifest: &FolderSyncManifest,
) -> Result<FolderSyncManifest, String> {
    reconcile_folder_with_guard(
        local_root,
        vault_root,
        target_vault_path,
        rel_folder,
        sync_hidden,
        manifest,
        None,
        100,
        &|| Ok(()),
    )
}

#[cfg(test)]
/// Reconciles differences between a local folder and the vault folder while enforcing
/// cancellation, max-delete safety limits, and vault mount device (`st_dev`) checks before every vault mutation.
#[allow(clippy::too_many_arguments)]
pub fn reconcile_folder_with_guard(
    local_root: &Path,
    vault_root: &Path,
    target_vault_path: &Path,
    rel_folder: &str,
    sync_hidden: bool,
    manifest: &FolderSyncManifest,
    expected_vault_dev: Option<u64>,
    max_delete_threshold: u32,
    abort_check: &dyn Fn() -> Result<(), String>,
) -> Result<FolderSyncManifest, String> {
    reconcile_folder_with_guard_scoped(
        local_root,
        vault_root,
        target_vault_path,
        "home",
        rel_folder,
        sync_hidden,
        manifest,
        expected_vault_dev,
        max_delete_threshold,
        abort_check,
    )
}

/// Reconciles differences between a local folder and a scoped vault folder (`"home"` or `"custom"`),
/// routing deletions and large conflicts into `<target_vault_path>/Trash/<vault_scope>/<rel_folder>/...`.
#[allow(clippy::too_many_arguments)]
pub fn reconcile_folder_with_guard_scoped(
    local_root: &Path,
    vault_root: &Path,
    target_vault_path: &Path,
    vault_scope: &str,
    rel_folder: &str,
    sync_hidden: bool,
    manifest: &FolderSyncManifest,
    expected_vault_dev: Option<u64>,
    max_delete_threshold: u32,
    abort_check: &dyn Fn() -> Result<(), String>,
) -> Result<FolderSyncManifest, String> {
    if vault_scope == "custom" {
        match std::fs::symlink_metadata(local_root) {
            Ok(meta) if !meta.is_symlink() && meta.is_dir() => {}
            _ => {
                return Err(format!(
                    "Custom sync folder {:?} is currently unavailable",
                    local_root
                ));
            }
        }
    } else {
        std::fs::create_dir_all(local_root)
            .map_err(|e| format!("Failed to create local directory {:?}: {}", local_root, e))?;
    }
    verify_vault_mount_guard(target_vault_path, expected_vault_dev, abort_check)?;
    std::fs::create_dir_all(vault_root)
        .map_err(|e| format!("Failed to create vault directory {:?}: {}", vault_root, e))?;

    let local_scan = scan_tree(local_root, sync_hidden)
        .map_err(|e| format!("Failed to scan local folder {:?}: {}", local_root, e))?;
    verify_vault_mount_guard(target_vault_path, expected_vault_dev, abort_check)?;
    let vault_scan = scan_tree(vault_root, sync_hidden)
        .map_err(|e| format!("Failed to scan vault folder {:?}: {}", vault_root, e))?;
    if !local_scan.incomplete.is_empty() || !vault_scan.incomplete.is_empty() {
        warn!(
            "{} local and {} vault paths in '{}' could not be read; leaving them untouched this cycle",
            local_scan.incomplete.len(),
            vault_scan.incomplete.len(),
            rel_folder
        );
    }
    let is_unknown = |rel: &str| local_scan.is_unknown(rel) || vault_scan.is_unknown(rel);
    let local_files = &local_scan.files;
    let vault_files = &vault_scan.files;

    let mut all_paths = std::collections::BTreeSet::new();
    for k in local_files.keys() {
        all_paths.insert(k.clone());
    }
    for k in vault_files.keys() {
        all_paths.insert(k.clone());
    }
    for k in manifest.files.keys() {
        all_paths.insert(k.clone());
    }

    if max_delete_threshold > 0 {
        let planned_deletions = all_paths
            .iter()
            .filter(|rel_path| {
                let local_opt = local_files.get(*rel_path);
                let vault_opt = vault_files.get(*rel_path);
                let manifest_opt = manifest.files.get(*rel_path);
                match (local_opt, vault_opt, manifest_opt) {
                    _ if is_unknown(rel_path) => false,
                    // A copy edited since the last sync is transferred again instead of being deleted
                    (Some(left), None, Some(prev)) | (None, Some(left), Some(prev)) => {
                        same_version(left, prev)
                    }
                    _ => false,
                }
            })
            .count();

        if planned_deletions > max_delete_threshold as usize {
            let summary = "AkSync: Mass Deletion Blocked";
            let body = format!(
                "Blocked {} deletions in '{}' (safety limit: {}). Review your folder or adjust the threshold in Settings.",
                planned_deletions, rel_folder, max_delete_threshold
            );
            let already_reported = REPORTED_BLOCKS
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .insert(vault_root.to_path_buf(), planned_deletions)
                == Some(planned_deletions);
            if !already_reported {
                send_desktop_notification(summary, &body);
                let blocked_entry = SyncActivityEntry {
                    timestamp_secs: current_unix_secs(),
                    kind: SyncActivityKind::Blocked,
                    scope: vault_scope.to_string(),
                    folder: rel_folder.to_string(),
                    rel_path: "*".to_string(),
                    size_bytes: 0,
                    detail: Some(body),
                };
                if let Err(e) = append_activity_entries(target_vault_path, &[blocked_entry]) {
                    warn!("Failed to persist blocked sync activity entry: {}", e);
                }
            }
            return Err(format!(
                "Mass deletion blocked in '{}': {} deletions exceed safety limit of {}",
                rel_folder, planned_deletions, max_delete_threshold
            ));
        }
    }

    REPORTED_BLOCKS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .remove(vault_root);

    let mut new_manifest = FolderSyncManifest::default();
    let mut activity_entries: Vec<SyncActivityEntry> = Vec::new();

    for rel_path in all_paths {
        verify_vault_mount_guard(target_vault_path, expected_vault_dev, abort_check)?;

        let local_opt = local_files.get(&rel_path);
        let vault_opt = vault_files.get(&rel_path);
        let manifest_opt = manifest.files.get(&rel_path);

        // A missing entry only counts as deleted if a direct lookup confirms it. Read errors, timeouts
        // and files the listing left out keep their manifest entry and are retried next cycle.
        let absence_unconfirmed = |missing: bool, root: &Path| {
            missing && !matches!(current_file_state(&root.join(&rel_path)), Ok(None))
        };
        if is_unknown(&rel_path)
            || (manifest_opt.is_some()
                && (absence_unconfirmed(local_opt.is_none(), local_root)
                    || absence_unconfirmed(vault_opt.is_none(), vault_root)))
        {
            if let Some(prev) = manifest_opt {
                new_manifest.files.insert(rel_path.clone(), prev.clone());
            }
            continue;
        }

        match (local_opt, vault_opt) {
            // Case 1: Present in BOTH local and vault
            (Some(l_state), Some(v_state)) => {
                if same_version(l_state, v_state) {
                    new_manifest.files.insert(rel_path.clone(), l_state.clone());
                } else {
                    let is_conflict = match manifest_opt {
                        Some(m_state) => {
                            let local_matches = same_version(l_state, m_state);
                            let vault_matches = same_version(v_state, m_state);

                            if local_matches && !vault_matches {
                                // Vault was modified while local was untouched: copy vault -> local
                                let local_file_path = local_root.join(&rel_path);
                                let vault_file_path = vault_root.join(&rel_path);
                                match transfer_file(
                                    &vault_file_path,
                                    &local_file_path,
                                    Some(l_state),
                                ) {
                                    Ok(new_state) => {
                                        let size_bytes = new_state.size;
                                        new_manifest.files.insert(rel_path.clone(), new_state);
                                        activity_entries.push(SyncActivityEntry {
                                            timestamp_secs: current_unix_secs(),
                                            kind: SyncActivityKind::Downloaded,
                                            scope: vault_scope.to_string(),
                                            folder: rel_folder.to_string(),
                                            rel_path: rel_path.clone(),
                                            size_bytes,
                                            detail: None,
                                        });
                                    }
                                    Err(e) => {
                                        warn!(
                                            "Failed to copy vault file to local {:?}: {}",
                                            rel_path, e
                                        );
                                        new_manifest
                                            .files
                                            .insert(rel_path.clone(), m_state.clone());
                                    }
                                }
                                false
                            } else if !local_matches && vault_matches {
                                // Local was modified while vault was untouched: copy local -> vault
                                verify_vault_mount_guard(
                                    target_vault_path,
                                    expected_vault_dev,
                                    abort_check,
                                )?;
                                let local_file_path = local_root.join(&rel_path);
                                let vault_file_path = vault_root.join(&rel_path);
                                match transfer_file(
                                    &local_file_path,
                                    &vault_file_path,
                                    Some(v_state),
                                ) {
                                    Ok(new_state) => {
                                        let size_bytes = new_state.size;
                                        new_manifest.files.insert(rel_path.clone(), new_state);
                                        activity_entries.push(SyncActivityEntry {
                                            timestamp_secs: current_unix_secs(),
                                            kind: SyncActivityKind::Uploaded,
                                            scope: vault_scope.to_string(),
                                            folder: rel_folder.to_string(),
                                            rel_path: rel_path.clone(),
                                            size_bytes,
                                            detail: None,
                                        });
                                    }
                                    Err(e) => {
                                        warn!(
                                            "Failed to copy local file to vault {:?}: {}",
                                            rel_path, e
                                        );
                                        new_manifest
                                            .files
                                            .insert(rel_path.clone(), m_state.clone());
                                    }
                                }
                                false
                            } else {
                                // Both changed differently since last sync -> Conflict
                                true
                            }
                        }
                        None => {
                            // Manifest has no entry for rel_path (e.g. PC reset or pre-existing files on both sides)
                            true
                        }
                    };

                    if is_conflict {
                        let now_secs = current_unix_secs();

                        let local_file_path = local_root.join(&rel_path);
                        let vault_file_path = vault_root.join(&rel_path);

                        match adopt_identical_file(
                            &local_file_path,
                            &vault_file_path,
                            l_state,
                            v_state,
                        ) {
                            Ok(None) => {}
                            Ok(Some(state)) => {
                                new_manifest.files.insert(rel_path.clone(), state);
                                continue;
                            }
                            Err(e) => {
                                warn!("Could not compare both copies of {:?}: {}", rel_path, e);
                                if let Some(prev) = manifest_opt {
                                    new_manifest.files.insert(rel_path.clone(), prev.clone());
                                }
                                continue;
                            }
                        }

                        if v_state.size < LARGE_CONFLICT_THRESHOLD_BYTES {
                            let conflict_rel = find_unique_conflict_rel_path(
                                &rel_path,
                                now_secs,
                                vault_root,
                                Some(local_root),
                            );
                            // Small conflict (< 50 MiB):
                            // 1. Rename in vault_root to conflict_rel
                            verify_vault_mount_guard(
                                target_vault_path,
                                expected_vault_dev,
                                abort_check,
                            )?;
                            let vault_conflict_path = vault_root.join(&conflict_rel);
                            if let Some(parent) = vault_conflict_path.parent() {
                                let _ = std::fs::create_dir_all(parent);
                            }
                            if let Err(e) = std::fs::rename(&vault_file_path, &vault_conflict_path)
                            {
                                warn!(
                                    "Failed to set the vault version aside ({:?} -> {:?}): {}",
                                    vault_file_path, vault_conflict_path, e
                                );
                                if let Some(prev) = manifest_opt {
                                    new_manifest.files.insert(rel_path.clone(), prev.clone());
                                }
                                continue;
                            }

                            // 2. Upload the local file to vault_root.join(rel_path)
                            verify_vault_mount_guard(
                                target_vault_path,
                                expected_vault_dev,
                                abort_check,
                            )?;
                            let mut conflict_uploaded_size = None;
                            match transfer_file(&local_file_path, &vault_file_path, None) {
                                Ok(uploaded_state) => {
                                    conflict_uploaded_size = Some(uploaded_state.size);
                                    new_manifest.files.insert(rel_path.clone(), uploaded_state);
                                }
                                Err(e) => {
                                    warn!(
                                        "Failed to upload local file during conflict {:?}: {}",
                                        rel_path, e
                                    );
                                    if let Some(prev) = manifest_opt {
                                        new_manifest.files.insert(rel_path.clone(), prev.clone());
                                    }
                                }
                            }

                            // 3. Copy conflict_rel from vault to local_root
                            let local_conflict_path = local_root.join(&conflict_rel);
                            let conflict_detail = conflict_rel.clone();
                            match copy_file_preserving_mtime(
                                &vault_conflict_path,
                                &local_conflict_path,
                            ) {
                                Ok(conflict_state) => {
                                    let fallback_size = conflict_state.size;
                                    new_manifest.files.insert(conflict_rel, conflict_state);
                                    activity_entries.push(SyncActivityEntry {
                                        timestamp_secs: now_secs,
                                        kind: SyncActivityKind::Conflict,
                                        scope: vault_scope.to_string(),
                                        folder: rel_folder.to_string(),
                                        rel_path: rel_path.clone(),
                                        size_bytes: conflict_uploaded_size.unwrap_or(fallback_size),
                                        detail: Some(conflict_detail),
                                    });
                                }
                                Err(e) => {
                                    warn!(
                                        "Failed to copy conflict file to local {:?}: {}",
                                        conflict_detail, e
                                    );
                                    if let Some(size_bytes) = conflict_uploaded_size {
                                        activity_entries.push(SyncActivityEntry {
                                            timestamp_secs: now_secs,
                                            kind: SyncActivityKind::Conflict,
                                            scope: vault_scope.to_string(),
                                            folder: rel_folder.to_string(),
                                            rel_path: rel_path.clone(),
                                            size_bytes,
                                            detail: Some(conflict_detail),
                                        });
                                    }
                                }
                            }
                        } else {
                            // Large conflict (>= 50 MiB):
                            // Zero-copy rename the vault version directly into Trash/<vault_scope>/<rel_folder>/<conflict_rel>
                            let trash_folder_root = target_vault_path
                                .join("Trash")
                                .join(vault_scope)
                                .join(rel_folder);
                            let conflict_rel = find_unique_conflict_rel_path(
                                &rel_path,
                                now_secs,
                                &trash_folder_root,
                                None,
                            );
                            verify_vault_mount_guard(
                                target_vault_path,
                                expected_vault_dev,
                                abort_check,
                            )?;
                            let trash_conflict_path = trash_folder_root.join(&conflict_rel);
                            if let Some(parent) = trash_conflict_path.parent() {
                                let _ = std::fs::create_dir_all(parent);
                            }
                            if let Err(e) = std::fs::rename(&vault_file_path, &trash_conflict_path)
                            {
                                warn!(
                                    "Failed to move large vault file to trash ({:?} -> {:?}): {}",
                                    vault_file_path, trash_conflict_path, e
                                );
                                if let Some(prev) = manifest_opt {
                                    new_manifest.files.insert(rel_path.clone(), prev.clone());
                                }
                                continue;
                            }

                            // Upload the small local file to vault_root.join(rel_path)
                            verify_vault_mount_guard(
                                target_vault_path,
                                expected_vault_dev,
                                abort_check,
                            )?;
                            match transfer_file(&local_file_path, &vault_file_path, None) {
                                Ok(uploaded_state) => {
                                    let size_bytes = uploaded_state.size;
                                    new_manifest.files.insert(rel_path.clone(), uploaded_state);
                                    activity_entries.push(SyncActivityEntry {
                                        timestamp_secs: now_secs,
                                        kind: SyncActivityKind::Conflict,
                                        scope: vault_scope.to_string(),
                                        folder: rel_folder.to_string(),
                                        rel_path: rel_path.clone(),
                                        size_bytes,
                                        detail: Some(conflict_rel),
                                    });
                                }
                                Err(e) => {
                                    warn!(
                                        "Failed to upload local file during large conflict {:?}: {}",
                                        rel_path, e
                                    );
                                    if let Some(prev) = manifest_opt {
                                        new_manifest.files.insert(rel_path.clone(), prev.clone());
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Case 2: Present ONLY in local, absent in vault
            (Some(l_state), None) => {
                let local_file_path = local_root.join(&rel_path);
                if let Some(prev) = manifest_opt.filter(|prev| same_version(l_state, prev)) {
                    // Unedited since last sync and deleted from the vault: move local file to the desktop Trash
                    let trashed = ensure_unchanged(&local_file_path, Some(l_state))
                        .and_then(|()| local_trash_root(target_vault_path))
                        .and_then(|trash| move_local_file_to_trash(&local_file_path, &trash));
                    match trashed {
                        Ok(()) => {
                            activity_entries.push(SyncActivityEntry {
                                timestamp_secs: current_unix_secs(),
                                kind: SyncActivityKind::DeletedLocal,
                                scope: vault_scope.to_string(),
                                folder: rel_folder.to_string(),
                                rel_path: rel_path.clone(),
                                size_bytes: l_state.size,
                                detail: None,
                            });
                        }
                        Err(e) => {
                            warn!("Failed to remove local file {:?}: {}", local_file_path, e);
                            new_manifest.files.insert(rel_path.clone(), prev.clone());
                        }
                    }
                } else {
                    // New local file, or one edited after the vault copy was deleted (the edit wins):
                    // copy local -> vault and record in new_manifest
                    verify_vault_mount_guard(target_vault_path, expected_vault_dev, abort_check)?;
                    let vault_file_path = vault_root.join(&rel_path);
                    match transfer_file(&local_file_path, &vault_file_path, None) {
                        Ok(new_state) => {
                            let size_bytes = new_state.size;
                            new_manifest.files.insert(rel_path.clone(), new_state);
                            activity_entries.push(SyncActivityEntry {
                                timestamp_secs: current_unix_secs(),
                                kind: SyncActivityKind::Uploaded,
                                scope: vault_scope.to_string(),
                                folder: rel_folder.to_string(),
                                rel_path: rel_path.clone(),
                                size_bytes,
                                detail: None,
                            });
                        }
                        Err(e) => {
                            warn!(
                                "Failed to copy new local file to vault {:?}: {}",
                                rel_path, e
                            );
                            if let Some(prev) = manifest_opt {
                                new_manifest.files.insert(rel_path.clone(), prev.clone());
                            }
                        }
                    }
                }
            }

            // Case 3: Present ONLY in vault, absent in local
            (None, Some(v_state)) => {
                if let Some(prev) = manifest_opt.filter(|prev| same_version(v_state, prev)) {
                    // Unedited since last sync and deleted locally: move vault file to Trash
                    verify_vault_mount_guard(target_vault_path, expected_vault_dev, abort_check)?;
                    match move_vault_file_to_trash_in_scope(
                        target_vault_path,
                        vault_scope,
                        rel_folder,
                        &rel_path,
                    ) {
                        Ok(()) => {
                            activity_entries.push(SyncActivityEntry {
                                timestamp_secs: current_unix_secs(),
                                kind: SyncActivityKind::Trashed,
                                scope: vault_scope.to_string(),
                                folder: rel_folder.to_string(),
                                rel_path: rel_path.clone(),
                                size_bytes: v_state.size,
                                detail: None,
                            });
                        }
                        Err(e) => {
                            warn!("Failed to move vault file to trash {:?}: {}", rel_path, e);
                            new_manifest.files.insert(rel_path.clone(), prev.clone());
                        }
                    }
                } else {
                    // New in the vault, or edited there after the local copy was deleted (the edit wins)
                    if is_conflict_file(&rel_path) && v_state.size >= LARGE_CONFLICT_THRESHOLD_BYTES
                    {
                        info!(
                            "Skipping download of large conflict file from vault: {:?}",
                            rel_path
                        );
                    } else {
                        let vault_file_path = vault_root.join(&rel_path);
                        let local_file_path = local_root.join(&rel_path);
                        match transfer_file(&vault_file_path, &local_file_path, None) {
                            Ok(new_state) => {
                                let size_bytes = new_state.size;
                                new_manifest.files.insert(rel_path.clone(), new_state);
                                activity_entries.push(SyncActivityEntry {
                                    timestamp_secs: current_unix_secs(),
                                    kind: SyncActivityKind::Downloaded,
                                    scope: vault_scope.to_string(),
                                    folder: rel_folder.to_string(),
                                    rel_path: rel_path.clone(),
                                    size_bytes,
                                    detail: None,
                                });
                            }
                            Err(e) => {
                                warn!("Failed to copy vault file to local {:?}: {}", rel_path, e);
                                if let Some(prev) = manifest_opt {
                                    new_manifest.files.insert(rel_path.clone(), prev.clone());
                                }
                            }
                        }
                    }
                }
            }

            // Case 4: Absent in both local and vault (deleted on both sides since last sync)
            (None, None) => {}
        }
    }

    if !activity_entries.is_empty() {
        if let Err(e) = append_activity_entries(target_vault_path, &activity_entries) {
            warn!(
                "Failed to persist {} sync activity entries: {}",
                activity_entries.len(),
                e
            );
        }
    }

    Ok(new_manifest)
}

/// Reads ~/.config/user-dirs.dirs according to the FreeDesktop XDG User Dirs specification
/// to discover the user's localized home directories (e.g. Masaüstü, Belgeler, İndirilenler).
pub fn get_user_home_folders(selected: &[String]) -> Vec<SyncFolderInfo> {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    let home_path = Path::new(&home);
    let user_dirs_file = home_path.join(".config/user-dirs.dirs");

    let mut folders = Vec::new();
    let mut seen = HashSet::new();

    if let Ok(content) = std::fs::read_to_string(&user_dirs_file) {
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some((key, val)) = trimmed.split_once('=') {
                let clean_val = val.trim().trim_matches('"');
                let resolved = if let Some(sub) = clean_val.strip_prefix("$HOME/") {
                    home_path.join(sub)
                } else if let Some(sub) = clean_val.strip_prefix("~/") {
                    home_path.join(sub)
                } else {
                    PathBuf::from(clean_val)
                };

                if resolved.exists() && resolved.is_dir() {
                    if let Ok(rel) = resolved.strip_prefix(home_path) {
                        let rel_str = rel.to_string_lossy().to_string();
                        // Ignore root home itself or duplicate paths
                        if !rel_str.is_empty() && !seen.contains(&rel_str) {
                            seen.insert(rel_str.clone());
                            let icon = match key.trim() {
                                "XDG_DESKTOP_DIR" => "desktop",
                                "XDG_DOCUMENTS_DIR" => "documents",
                                "XDG_DOWNLOAD_DIR" => "downloads",
                                "XDG_MUSIC_DIR" => "music",
                                "XDG_PICTURES_DIR" => "pictures",
                                "XDG_VIDEOS_DIR" => "videos",
                                _ => "folder",
                            };
                            let name = resolved
                                .file_name()
                                .map(|n| n.to_string_lossy().to_string())
                                .unwrap_or_else(|| rel_str.clone());
                            let is_selected = selected.contains(&rel_str);
                            folders.push(SyncFolderInfo {
                                name,
                                rel_path: rel_str,
                                abs_path: resolved.to_string_lossy().to_string(),
                                selected: is_selected,
                                icon: icon.to_string(),
                            });
                        }
                    }
                }
            }
        }
    }

    // Resilient Fallback: If user-dirs.dirs did not exist or was empty, check standard directory names
    if folders.is_empty() {
        let candidates = [
            ("Masaüstü", "desktop"),
            ("Desktop", "desktop"),
            ("Belgeler", "documents"),
            ("Documents", "documents"),
            ("İndirilenler", "downloads"),
            ("Downloads", "downloads"),
            ("Müzik", "music"),
            ("Music", "music"),
            ("Resimler", "pictures"),
            ("Pictures", "pictures"),
            ("Videolar", "videos"),
            ("Videos", "videos"),
        ];

        for (name, icon) in candidates {
            let p = home_path.join(name);
            if p.is_dir() && !seen.contains(name) {
                seen.insert(name.to_string());
                folders.push(SyncFolderInfo {
                    name: name.to_string(),
                    rel_path: name.to_string(),
                    abs_path: p.to_string_lossy().to_string(),
                    selected: selected.contains(&name.to_string()),
                    icon: icon.to_string(),
                });
            }
        }
    }

    folders
}

/// Executes home and custom folder sync while managing `SyncState` transitions atomically for the winning runner.
#[allow(clippy::too_many_arguments)]
pub async fn execute_home_sync_with_state(
    sync_state: &watch::Sender<crate::ipc::SyncState>,
    rclone_bin: &str,
    target_vault_path: &Path,
    raw_mount_path: &Path,
    folders: &[String],
    custom_folders: &[CustomSyncFolder],
    sync_hidden: bool,
    rc_addr: &str,
    rc_user: &str,
    rc_pass: &str,
    safety_policy: SyncSafetyPolicy,
) -> Result<(), String> {
    execute_home_sync_inner(
        Some(sync_state),
        rclone_bin,
        target_vault_path,
        Some(raw_mount_path),
        folders,
        custom_folders,
        sync_hidden,
        rc_addr,
        rc_user,
        rc_pass,
        safety_policy,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
fn sync_single_scoped_folder(
    source_dir: &Path,
    target_dir: &Path,
    target_vault_owned: &Path,
    vault_scope: &str,
    folder_id: &str,
    manifest_file: &Path,
    mut manifest: FolderSyncManifest,
    sync_hidden: bool,
    expected_vault_dev: Option<u64>,
    max_delete_threshold: u32,
    abort_check: &dyn Fn() -> Result<(), String>,
    first_folder_error: &mut Option<String>,
) -> Result<(), String> {
    let local_root = source_dir.to_string_lossy().to_string();
    if manifest
        .local_root
        .as_ref()
        .is_some_and(|r| *r != local_root)
    {
        info!("'{folder_id}' now belongs to {source_dir:?}; ignoring its old sync state");
        manifest = FolderSyncManifest::default();
    }

    info!(
        "Reconciling {} folder {:?} <-> {:?} (sync_hidden={})",
        vault_scope, source_dir, target_dir, sync_hidden
    );

    match reconcile_folder_with_guard_scoped(
        source_dir,
        target_dir,
        target_vault_owned,
        vault_scope,
        folder_id,
        sync_hidden,
        &manifest,
        expected_vault_dev,
        max_delete_threshold,
        abort_check,
    ) {
        Ok(mut new_manifest) => {
            new_manifest.local_root = Some(local_root);
            if let Err(e) = save_manifest(manifest_file, &new_manifest) {
                error!("Failed to save sync manifest to {:?}: {}", manifest_file, e);
            }
            crate::process::apply_folder_freeze_prevention_rules(target_dir);
            info!(
                "Successfully reconciled {} folder {:?} <-> {:?}",
                vault_scope, source_dir, target_dir
            );
            Ok(())
        }
        Err(e) => {
            error!(
                "Reconciliation error for {} folder {:?} <-> {:?}: {}",
                vault_scope, source_dir, target_dir, e
            );
            if abort_check().is_err()
                || verify_vault_mount_guard(target_vault_owned, expected_vault_dev, abort_check)
                    .is_err()
            {
                return Err(e);
            }
            if first_folder_error.is_none() {
                *first_folder_error = Some(e);
            }
            Ok(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_home_sync_inner(
    sync_state: Option<&watch::Sender<crate::ipc::SyncState>>,
    rclone_bin: &str,
    target_vault_path: &Path,
    raw_mount_path: Option<&Path>,
    folders: &[String],
    custom_folders: &[CustomSyncFolder],
    sync_hidden: bool,
    rc_addr: &str,
    rc_user: &str,
    rc_pass: &str,
    safety_policy: SyncSafetyPolicy,
) -> Result<(), String> {
    use crate::ipc::SyncState;

    if HOME_SYNC_RUNNING
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        info!("Home sync is already in progress");
        return Ok(());
    }
    let _guard = SyncRunGuard;

    let enabled_custom: Vec<CustomSyncFolder> = custom_folders
        .iter()
        .filter(|c| c.enabled)
        .cloned()
        .collect();

    if folders.is_empty() && enabled_custom.is_empty() {
        info!("No home or custom folders selected for sync. Skipping sync execution.");
        return Ok(());
    }

    // Before looking at the state: a lock or pause that comes after this check also sets the flag
    HOME_SYNC_CANCELLED.store(false, Ordering::SeqCst);

    if let Some(tx) = sync_state {
        let mut aborted_due_to_state = false;
        tx.send_if_modified(|cur| {
            if matches!(
                cur,
                SyncState::Locked
                    | SyncState::SetupRequired
                    | SyncState::Offline
                    | SyncState::Paused
            ) {
                aborted_due_to_state = true;
                false
            } else if *cur != SyncState::Syncing {
                *cur = SyncState::Syncing;
                true
            } else {
                false
            }
        });
        if aborted_due_to_state {
            info!("Skipping home sync because daemon state is locked/paused/offline");
            return Ok(());
        }
    }

    let rclone_bin_owned = rclone_bin.to_string();
    let target_vault_owned = target_vault_path.to_path_buf();
    let raw_mount_owned = raw_mount_path.map(Path::to_path_buf);
    let folders_owned = folders.to_vec();

    let blocking_result = tokio::task::spawn_blocking(move || -> Result<(), String> {
        let abort_check = || {
            if HOME_SYNC_CANCELLED.load(Ordering::SeqCst) {
                Err("Home sync cancelled".to_string())
            } else {
                Ok(())
            }
        };

        abort_check()?;

        let expected_vault_dev =
            verify_active_fuse_mount(&target_vault_owned, rclone_bin_owned != "true")?;

        if let Some(raw_mount) = raw_mount_owned {
            if !SYNC_STATE_VERIFIED.load(Ordering::SeqCst) {
                // Creating a folder makes mycloud-fuse write the root identity of a brand-new vault
                std::fs::create_dir_all(target_vault_owned.join("home"))
                    .and_then(|()| bind_sync_state_to_vault(&target_vault_owned, &raw_mount))
                    .map_err(|e| format!("Could not identify the mounted vault: {e}"))?;
                SYNC_STATE_VERIFIED.store(true, Ordering::SeqCst);
            }
        }

        let home =std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
        let home_path = Path::new(&home);
        let mut first_folder_error: Option<String> = None;

        if !folders_owned.is_empty() {
            let vault_home_dir = target_vault_owned.join("home");

            verify_vault_mount_guard(&target_vault_owned, expected_vault_dev, &abort_check)?;
            if let Err(e) = std::fs::create_dir_all(&vault_home_dir) {
                warn!(
                    "Could not ensure 'home' directory inside vault {:?}: {}",
                    vault_home_dir, e
                );
            }
            crate::process::apply_folder_freeze_prevention_rules(&vault_home_dir);

            info!(
                "Starting bidirectional encrypted home folders sync (sync_hidden={}) with '{:?}/home/' for {} folders: {:?}",
                sync_hidden,
                target_vault_owned,
                folders_owned.len(),
                folders_owned
            );

            for rel_folder in &folders_owned {
                verify_vault_mount_guard(&target_vault_owned, expected_vault_dev, &abort_check)?;

                if !is_valid_sync_folder_rel_path(rel_folder) {
                    warn!(
                        "Invalid relative sync folder path {:?}. Skipping.",
                        rel_folder
                    );
                    continue;
                }

                let source_dir = home_path.join(rel_folder);
                if !source_dir.exists() {
                    if let Err(e) = std::fs::create_dir_all(&source_dir) {
                        warn!("Could not create local home folder {:?}: {}", source_dir, e);
                        continue;
                    }
                }

                verify_vault_mount_guard(&target_vault_owned, expected_vault_dev, &abort_check)?;
                let target_dir = vault_home_dir.join(rel_folder);
                if let Err(e) = std::fs::create_dir_all(&target_dir) {
                    warn!(
                        "Could not create vault target folder {:?}: {}",
                        target_dir, e
                    );
                    continue;
                }

                let manifest_file = get_manifest_path(&target_vault_owned, rel_folder);
                let manifest = load_manifest_for_folder(&target_vault_owned, rel_folder);

                sync_single_scoped_folder(
                    &source_dir,
                    &target_dir,
                    &target_vault_owned,
                    "home",
                    rel_folder,
                    &manifest_file,
                    manifest,
                    sync_hidden,
                    expected_vault_dev,
                    safety_policy.max_delete_threshold,
                    &abort_check,
                    &mut first_folder_error,
                )?;
            }
        }

        if !enabled_custom.is_empty() {
            let vault_custom_dir = target_vault_owned.join("custom");
            verify_vault_mount_guard(&target_vault_owned, expected_vault_dev, &abort_check)?;
            if let Err(e) = std::fs::create_dir_all(&vault_custom_dir) {
                warn!(
                    "Could not ensure 'custom' directory inside vault {:?}: {}",
                    vault_custom_dir, e
                );
            }
            crate::process::apply_folder_freeze_prevention_rules(&vault_custom_dir);

            info!(
                "Starting bidirectional encrypted custom folders sync (sync_hidden={}) with '{:?}/custom/' for {} folders",
                sync_hidden,
                target_vault_owned,
                enabled_custom.len()
            );

            for custom in &enabled_custom {
                verify_vault_mount_guard(&target_vault_owned, expected_vault_dev, &abort_check)?;

                if !is_valid_custom_alias(&custom.alias) {
                    warn!("Invalid custom sync folder alias {:?}. Skipping.", custom.alias);
                    continue;
                }

                let source_dir = match expand_tilde_path(&custom.local_path) {
                    Ok(p) => p,
                    Err(e) => {
                        warn!(
                            "Could not resolve custom sync folder path {:?}: {}. Skipping.",
                            custom.local_path, e
                        );
                        continue;
                    }
                };

                // Do NOT create missing custom mountpoints (e.g. unplugged external drives)
                // and do NOT treat their contents as deleted.
                match std::fs::symlink_metadata(&source_dir) {
                    Ok(meta) if !meta.is_symlink() && meta.is_dir() => {}
                    _ => {
                        warn!(
                            "Custom sync folder {:?} is currently unavailable; skipping",
                            source_dir
                        );
                        continue;
                    }
                }

                verify_vault_mount_guard(&target_vault_owned, expected_vault_dev, &abort_check)?;
                let target_dir = vault_custom_dir.join(&custom.alias);
                if let Err(e) = std::fs::create_dir_all(&target_dir) {
                    warn!(
                        "Could not create vault target custom folder {:?}: {}",
                        target_dir, e
                    );
                    continue;
                }

                let manifest_file = get_custom_manifest_path(&target_vault_owned, &custom.alias);
                let manifest = load_manifest(&manifest_file);

                sync_single_scoped_folder(
                    &source_dir,
                    &target_dir,
                    &target_vault_owned,
                    "custom",
                    &custom.alias,
                    &manifest_file,
                    manifest,
                    sync_hidden,
                    expected_vault_dev,
                    safety_policy.max_delete_threshold,
                    &abort_check,
                    &mut first_folder_error,
                )?;
            }
        }

        if safety_policy.trash_retention_days > 0 || safety_policy.trash_max_size_mb > 0 {
            let now_secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let last_prune = LAST_TRASH_PRUNE_EPOCH_SECS.load(Ordering::Relaxed);
            if last_prune == 0 || now_secs.saturating_sub(last_prune) >= TRASH_PRUNE_INTERVAL_SECS {
                match enforce_trash_policy(
                    &target_vault_owned,
                    safety_policy.trash_retention_days,
                    safety_policy.trash_max_size_mb,
                    expected_vault_dev,
                    &abort_check,
                ) {
                    Ok(purged) => {
                        LAST_TRASH_PRUNE_EPOCH_SECS.store(now_secs, Ordering::Relaxed);
                        if purged > 0 {
                            info!("Trash lifecycle policy purged {} file(s)", purged);
                        }
                    }
                    Err(e) => {
                        warn!("Trash lifecycle policy enforcement error: {}", e);
                    }
                }
            }
        }

        if let Some(err) = first_folder_error {
            return Err(err);
        }

        Ok(())
    })
    .await
    .map_err(|e| format!("Home sync worker task failed: {e}"));

    let final_result = match blocking_result {
        Ok(Ok(())) => {
            schedule_raw_refresh(rc_addr, rc_user, rc_pass).await;

            info!("Home folders encrypted synchronization cycle completed.");
            Ok(())
        }
        Ok(Err(e)) => Err(e),
        Err(e) => Err(e),
    };

    if let Some(tx) = sync_state {
        tx.send_if_modified(|cur| {
            if *cur == SyncState::Syncing {
                match &final_result {
                    Ok(()) => *cur = SyncState::Idle,
                    Err(err) => *cur = SyncState::Error(err.clone()),
                }
                true
            } else {
                false
            }
        });
    }

    final_result
}

#[cfg(test)]
mod tests {
    use super::*;

    static TEST_SYNC_MUTEX: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn setup_test_env(test_name: &str) -> (PathBuf, PathBuf, PathBuf) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!(
            "mycloud_test_{}_{}_{}",
            test_name,
            std::process::id(),
            now
        ));
        let local_root = base.join("local");
        let target_vault_path = base.join("vault");
        let vault_root = target_vault_path.join("home").join("Documents");
        std::fs::create_dir_all(&local_root).unwrap();
        std::fs::create_dir_all(&vault_root).unwrap();
        (local_root, vault_root, target_vault_path)
    }

    #[test]
    fn test_sync_folder_path_validation() {
        assert!(is_valid_sync_folder_rel_path("Belgeler"));
        assert!(is_valid_sync_folder_rel_path("Projects/Work"));
        assert!(is_valid_sync_folder_rel_path("Work/Docs"));
        assert!(!is_valid_sync_folder_rel_path(""));
        assert!(!is_valid_sync_folder_rel_path("   "));
        assert!(!is_valid_sync_folder_rel_path("."));
        assert!(!is_valid_sync_folder_rel_path("./Belgeler"));
        assert!(!is_valid_sync_folder_rel_path("a/./b"));
        assert!(!is_valid_sync_folder_rel_path(".."));
        assert!(!is_valid_sync_folder_rel_path("../etc"));
        assert!(!is_valid_sync_folder_rel_path("/etc/passwd"));
        assert!(!is_valid_sync_folder_rel_path("/etc"));
        assert!(!is_valid_sync_folder_rel_path("a/../b"));
        assert!(!is_valid_sync_folder_rel_path("a/../../b"));
        assert!(!is_valid_sync_folder_rel_path("foo\0bar"));
        assert!(!is_valid_sync_folder_rel_path(&"a".repeat(256)));
    }

    #[test]
    fn test_manifest_path_no_separator_collision() {
        let vault = Path::new("/tmp/test_vault");
        let p_slash = get_manifest_path(vault, "foo/bar");
        let p_underscore = get_manifest_path(vault, "foo_bar");
        assert_ne!(p_slash, p_underscore);
        assert_eq!(
            p_underscore.file_name().unwrap().to_str().unwrap(),
            "foo_bar.json"
        );
        assert!(p_slash
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("foo_bar_"));
    }

    #[test]
    fn test_copy_file_preserving_mtime_long_filename() {
        let (local_root, vault_root, _target_vault_path) = setup_test_env("long_filename");
        let long_name = format!("{}.txt", "x".repeat(245));
        let src = local_root.join(&long_name);
        let dst = vault_root.join(&long_name);
        std::fs::write(&src, "long filename payload").unwrap();

        let state = copy_file_preserving_mtime(&src, &dst).unwrap();
        assert_eq!(state.size, "long filename payload".len() as u64);
        assert_eq!(
            std::fs::read_to_string(&dst).unwrap(),
            "long filename payload"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_reconcile_preserves_manifest_entry_on_io_failure() {
        use std::os::unix::fs::PermissionsExt;

        let (local_root, vault_root, target_vault_path) = setup_test_env("preserve_manifest");
        std::fs::write(local_root.join("keep.txt"), "important data").unwrap();

        let initial_manifest = FolderSyncManifest::default();
        let manifest = reconcile_folder(
            &local_root,
            &vault_root,
            &target_vault_path,
            "Documents",
            false,
            &initial_manifest,
        )
        .unwrap();
        assert!(manifest.files.contains_key("keep.txt"));

        // Delete from vault, then make local_root read-only so remove_file fails
        std::fs::remove_file(vault_root.join("keep.txt")).unwrap();
        std::fs::set_permissions(&local_root, std::fs::Permissions::from_mode(0o555)).unwrap();

        let next_manifest = reconcile_folder(
            &local_root,
            &vault_root,
            &target_vault_path,
            "Documents",
            false,
            &manifest,
        )
        .unwrap();

        // Restore write permission for cleanup
        std::fs::set_permissions(&local_root, std::fs::Permissions::from_mode(0o755)).unwrap();

        // Manifest must preserve keep.txt so it does not resurrect as a new upload next cycle
        assert_eq!(
            next_manifest.files.get("keep.txt"),
            manifest.files.get("keep.txt")
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_reconcile_aborts_on_dev_mismatch_and_cancellation() {
        use std::os::unix::fs::MetadataExt;

        let (local_root, vault_root, target_vault_path) = setup_test_env("mount_guard");
        std::fs::write(local_root.join("secret.txt"), "do not leak plaintext").unwrap();

        let actual_dev = std::fs::symlink_metadata(&target_vault_path).unwrap().dev();
        let wrong_dev = actual_dev.wrapping_add(1);
        let initial_manifest = FolderSyncManifest::default();

        // 1. Device ID mismatch simulates FUSE unmount mid-sync
        let dev_err = reconcile_folder_with_guard(
            &local_root,
            &vault_root,
            &target_vault_path,
            "Documents",
            false,
            &initial_manifest,
            Some(wrong_dev),
            100,
            &|| Ok(()),
        )
        .unwrap_err();
        assert!(dev_err.contains("device changed"));
        assert!(!vault_root.join("secret.txt").exists());

        // 2. Explicit cancellation check aborts before writing to vault
        let cancel_err = reconcile_folder_with_guard(
            &local_root,
            &vault_root,
            &target_vault_path,
            "Documents",
            false,
            &initial_manifest,
            Some(actual_dev),
            100,
            &|| Err("Home sync cancelled".to_string()),
        )
        .unwrap_err();
        assert!(cancel_err.contains("cancelled"));
        assert!(!vault_root.join("secret.txt").exists());
    }

    #[tokio::test]
    async fn test_execute_home_sync_empty_folders() {
        let _lock = TEST_SYNC_MUTEX.lock().await;
        let temp_dir =
            std::env::temp_dir().join(format!("mycloud_test_homesync_{}", std::process::id()));
        let res = execute_home_sync_inner(
            None,
            "rclone",
            &temp_dir,
            None,
            &[],
            &[],
            false,
            "127.0.0.1:5572",
            "mycloud",
            "test_pass",
            SyncSafetyPolicy::default(),
        )
        .await;
        assert!(res.is_ok());
    }

    #[tokio::test]
    async fn test_execute_home_sync_unmounted_vault() {
        let _lock = TEST_SYNC_MUTEX.lock().await;
        let nonexistent = Path::new("/nonexistent/vault/path");
        let folders = vec!["Belgeler".to_string()];
        let res = execute_home_sync_inner(
            None,
            "rclone",
            nonexistent,
            None,
            &folders,
            &[],
            false,
            "127.0.0.1:5572",
            "mycloud",
            "test_pass",
            SyncSafetyPolicy::default(),
        )
        .await;
        assert!(res.is_err());
        assert_eq!(res.unwrap_err(), "Encrypted vault is not mounted");
    }

    #[test]
    fn test_conflict_rel_path_generation() {
        let conflict = make_conflict_rel_path("docs/notes.txt", 1731280000);
        assert_eq!(conflict, "docs/notes.sync-conflict-1731280000.txt");
        assert!(is_conflict_file(&conflict));
        assert!(!is_conflict_file("docs/notes.txt"));

        let no_ext = make_conflict_rel_path("notes", 1731280000);
        assert_eq!(no_ext, "notes.sync-conflict-1731280000");
        assert!(is_conflict_file(&no_ext));
    }

    #[test]
    fn test_same_version_tolerance() {
        let a = FileEntryState {
            size: 100,
            mtime_secs: 1000,
        };
        let b = FileEntryState {
            size: 100,
            mtime_secs: 1002,
        };
        let c = FileEntryState {
            size: 100,
            mtime_secs: 1003,
        };
        let d = FileEntryState {
            size: 101,
            mtime_secs: 1000,
        };

        assert!(same_version(&a, &b));
        assert!(!same_version(&a, &c));
        assert!(!same_version(&a, &d));
    }

    #[test]
    fn test_pc_reset_downloads_vault_files_without_deleting() {
        let (local_root, vault_root, target_vault_path) = setup_test_env("pc_reset");

        // Existing files in vault (e.g. from previous device/WebDAV)
        std::fs::write(vault_root.join("existing1.txt"), "vault data 1").unwrap();
        std::fs::write(vault_root.join("existing2.txt"), "vault data 2").unwrap();

        // 1 new local file created on this machine
        std::fs::write(local_root.join("new_local.txt"), "local data").unwrap();

        let initial_manifest = FolderSyncManifest::default();
        let new_manifest = reconcile_folder(
            &local_root,
            &vault_root,
            &target_vault_path,
            "Documents",
            false,
            &initial_manifest,
        )
        .unwrap();

        // Check that existing vault files were downloaded to local
        assert!(local_root.join("existing1.txt").exists());
        assert_eq!(
            std::fs::read_to_string(local_root.join("existing1.txt")).unwrap(),
            "vault data 1"
        );
        assert!(local_root.join("existing2.txt").exists());
        assert_eq!(
            std::fs::read_to_string(local_root.join("existing2.txt")).unwrap(),
            "vault data 2"
        );

        // Check that new local file was uploaded to vault
        assert!(vault_root.join("new_local.txt").exists());
        assert_eq!(
            std::fs::read_to_string(vault_root.join("new_local.txt")).unwrap(),
            "local data"
        );

        // Check that nothing was deleted
        assert!(vault_root.join("existing1.txt").exists());
        assert!(vault_root.join("existing2.txt").exists());
        assert!(local_root.join("new_local.txt").exists());

        assert_eq!(new_manifest.files.len(), 3);
    }

    #[test]
    fn test_local_deletion_moves_vault_file_to_trash() {
        let (local_root, vault_root, target_vault_path) = setup_test_env("local_del");

        // Initial state: 1 file created locally
        std::fs::write(local_root.join("file1.txt"), "hello world").unwrap();

        let initial_manifest = FolderSyncManifest::default();
        let manifest = reconcile_folder(
            &local_root,
            &vault_root,
            &target_vault_path,
            "Documents",
            false,
            &initial_manifest,
        )
        .unwrap();

        assert!(vault_root.join("file1.txt").exists());
        assert!(manifest.files.contains_key("file1.txt"));

        // User deletes file locally
        std::fs::remove_file(local_root.join("file1.txt")).unwrap();

        // Next sync cycle
        let manifest_after_del = reconcile_folder(
            &local_root,
            &vault_root,
            &target_vault_path,
            "Documents",
            false,
            &manifest,
        )
        .unwrap();

        // File must no longer exist in vault_root
        assert!(!vault_root.join("file1.txt").exists());
        assert!(!manifest_after_del.files.contains_key("file1.txt"));

        // File must be moved to Trash/home/Documents/file1.txt
        let trash_file = target_vault_path
            .join("Trash")
            .join("home")
            .join("Documents")
            .join("file1.txt");
        assert!(trash_file.exists());
        assert_eq!(std::fs::read_to_string(trash_file).unwrap(), "hello world");
    }

    #[test]
    fn test_vault_deletion_removes_local_file() {
        let (local_root, vault_root, target_vault_path) = setup_test_env("vault_del");

        std::fs::write(local_root.join("file1.txt"), "keep this sync").unwrap();

        let initial_manifest = FolderSyncManifest::default();
        let manifest = reconcile_folder(
            &local_root,
            &vault_root,
            &target_vault_path,
            "Documents",
            false,
            &initial_manifest,
        )
        .unwrap();

        assert!(vault_root.join("file1.txt").exists());

        // File is deleted from vault (e.g. via WebDAV or another device)
        std::fs::remove_file(vault_root.join("file1.txt")).unwrap();

        let manifest_after_del = reconcile_folder(
            &local_root,
            &vault_root,
            &target_vault_path,
            "Documents",
            false,
            &manifest,
        )
        .unwrap();

        // File must be removed locally
        assert!(!local_root.join("file1.txt").exists());
        assert!(!manifest_after_del.files.contains_key("file1.txt"));
    }

    #[test]
    fn test_small_conflict_creates_syncthing_conflict_copy_on_both_sides() {
        let (local_root, vault_root, target_vault_path) = setup_test_env("small_conflict");

        std::fs::write(local_root.join("notes.txt"), "original").unwrap();

        let initial_manifest = FolderSyncManifest::default();
        let manifest = reconcile_folder(
            &local_root,
            &vault_root,
            &target_vault_path,
            "Documents",
            false,
            &initial_manifest,
        )
        .unwrap();

        // Both sides modify notes.txt differently
        std::fs::write(
            local_root.join("notes.txt"),
            "local edited notes with unique size",
        )
        .unwrap();
        std::fs::write(
            vault_root.join("notes.txt"),
            "vault edited notes with another distinct length",
        )
        .unwrap();

        let manifest_after_conflict = reconcile_folder(
            &local_root,
            &vault_root,
            &target_vault_path,
            "Documents",
            false,
            &manifest,
        )
        .unwrap();

        // Original notes.txt has local content on both sides
        assert_eq!(
            std::fs::read_to_string(local_root.join("notes.txt")).unwrap(),
            "local edited notes with unique size"
        );
        assert_eq!(
            std::fs::read_to_string(vault_root.join("notes.txt")).unwrap(),
            "local edited notes with unique size"
        );

        // A conflict file exists in local_root
        let local_files = scan_tree(&local_root, false).unwrap().files;
        let conflict_rel = local_files
            .keys()
            .find(|k| is_conflict_file(k))
            .expect("Expected conflict file to be created in local_root");

        // Conflict file has vault content
        assert_eq!(
            std::fs::read_to_string(local_root.join(conflict_rel)).unwrap(),
            "vault edited notes with another distinct length"
        );

        // Conflict file also exists in vault_root
        assert!(vault_root.join(conflict_rel).exists());
        assert_eq!(
            std::fs::read_to_string(vault_root.join(conflict_rel)).unwrap(),
            "vault edited notes with another distinct length"
        );

        // Manifest records both notes.txt and conflict file
        assert!(manifest_after_conflict.files.contains_key("notes.txt"));
        assert!(manifest_after_conflict.files.contains_key(conflict_rel));
    }

    #[test]
    fn test_large_conflict_moves_vault_version_to_trash_without_local_download() {
        let (local_root, vault_root, target_vault_path) = setup_test_env("large_conflict");

        std::fs::write(local_root.join("data.bin"), "initial small data").unwrap();

        let initial_manifest = FolderSyncManifest::default();
        let manifest = reconcile_folder(
            &local_root,
            &vault_root,
            &target_vault_path,
            "Documents",
            false,
            &initial_manifest,
        )
        .unwrap();

        // Modify local file with small new content
        std::fs::write(local_root.join("data.bin"), "updated small local content").unwrap();

        // Modify vault file with a large sparse file (50 MiB + 16 bytes)
        let large_size = LARGE_CONFLICT_THRESHOLD_BYTES + 16;
        let vfile = std::fs::OpenOptions::new()
            .write(true)
            .open(vault_root.join("data.bin"))
            .unwrap();
        vfile.set_len(large_size).unwrap();

        let manifest_after_conflict = reconcile_folder(
            &local_root,
            &vault_root,
            &target_vault_path,
            "Documents",
            false,
            &manifest,
        )
        .unwrap();

        // Vault now contains the updated small local content
        assert_eq!(
            std::fs::read_to_string(vault_root.join("data.bin")).unwrap(),
            "updated small local content"
        );
        assert_eq!(
            std::fs::read_to_string(local_root.join("data.bin")).unwrap(),
            "updated small local content"
        );

        // Ensure NO conflict file was downloaded to local_root
        let local_files = scan_tree(&local_root, false).unwrap().files;
        let local_has_conflict = local_files.keys().any(|k| is_conflict_file(k));
        assert!(
            !local_has_conflict,
            "Large conflict file must NOT be downloaded to local_root"
        );

        // Ensure the large conflict file was moved into Trash
        let trash_dir = target_vault_path
            .join("Trash")
            .join("home")
            .join("Documents");
        assert!(trash_dir.exists());

        let trash_entries = std::fs::read_dir(&trash_dir).unwrap();
        let mut found_trash_conflict = false;
        for entry in trash_entries {
            let e = entry.unwrap();
            let name = e.file_name().to_string_lossy().to_string();
            if is_conflict_file(&name) {
                let meta = e.metadata().unwrap();
                assert_eq!(meta.len(), large_size);
                found_trash_conflict = true;
            }
        }
        assert!(
            found_trash_conflict,
            "Expected large conflict file in vault Trash directory"
        );

        // Manifest only tracks the active data.bin file
        assert!(manifest_after_conflict.files.contains_key("data.bin"));
    }

    #[test]
    fn test_max_delete_threshold_blocks_mass_deletion() {
        let (local_root, vault_root, target_vault_path) = setup_test_env("max_delete_guard");

        for i in 0..5 {
            std::fs::write(local_root.join(format!("file_{}.txt", i)), "payload").unwrap();
        }

        let initial_manifest = FolderSyncManifest::default();
        let manifest = reconcile_folder(
            &local_root,
            &vault_root,
            &target_vault_path,
            "Documents",
            false,
            &initial_manifest,
        )
        .unwrap();
        assert_eq!(manifest.files.len(), 5);

        // Delete 4 files locally (leaving file_4.txt)
        for i in 0..4 {
            std::fs::remove_file(local_root.join(format!("file_{}.txt", i))).unwrap();
        }

        // Guard with threshold = 3 must abort before touching any vault files
        let err = reconcile_folder_with_guard(
            &local_root,
            &vault_root,
            &target_vault_path,
            "Documents",
            false,
            &manifest,
            None,
            3,
            &|| Ok(()),
        )
        .unwrap_err();
        assert!(err.contains("Mass deletion blocked"));
        assert!(err.contains("4 deletions exceed safety limit of 3"));

        // Verify all 5 files remain untouched in the vault and none moved to Trash
        for i in 0..5 {
            assert!(vault_root.join(format!("file_{}.txt", i)).exists());
        }
        assert!(!target_vault_path.join("Trash").exists());

        let _ = std::fs::remove_dir_all(target_vault_path.parent().unwrap());
    }

    #[test]
    fn test_enforce_trash_policy_retention_and_max_size() {
        let (_local_root, _vault_root, target_vault_path) = setup_test_env("trash_policy");
        let trash_docs = target_vault_path
            .join("Trash")
            .join("home")
            .join("Documents");
        let empty_sub = trash_docs.join("old_empty_sub");
        std::fs::create_dir_all(&empty_sub).unwrap();

        let now = std::time::SystemTime::now();
        let write_with_age = |path: &Path, size_bytes: usize, age_days: u64| {
            std::fs::write(path, vec![b'a'; size_bytes]).unwrap();
            let f = std::fs::OpenOptions::new().write(true).open(path).unwrap();
            let mtime = now - std::time::Duration::from_secs(age_days * 86_400 + 60);
            f.set_modified(mtime).unwrap();
        };

        // 1. Expired file (40 days old > 30 day retention) -> purged in Step 1
        let expired = trash_docs.join("expired.bin");
        write_with_age(&expired, 512 * 1024, 40);

        // 2. Within-retention files totaling ~3 MiB; cap is 2 MiB:
        //    older_in_quota (10 days old, 1.5 MiB) -> purged in Step 2 (oldest-first)
        //    newer_survivor (2 days old, 1.5 MiB) -> survives within 2 MiB cap
        let older_in_quota = trash_docs.join("older_in_quota.bin");
        write_with_age(&older_in_quota, 1536 * 1024, 10);

        let newer_survivor = trash_docs.join("newer_survivor.bin");
        write_with_age(&newer_survivor, 1536 * 1024, 2);

        // Also place a file inside empty_sub that is expired so empty_sub becomes empty and gets pruned
        let expired_nested = empty_sub.join("nested_expired.txt");
        write_with_age(&expired_nested, 1024, 35);

        // Retention counts from when a file was trashed, so record the ages in the trash index
        let trash_root = target_vault_path.join("Trash");
        let mut index = TrashIndex::new();
        for path in [&expired, &older_in_quota, &newer_survivor, &expired_nested] {
            let state = current_file_state(path).unwrap().unwrap();
            index.insert(
                trash_index_key(&trash_root, path),
                TrashIndexEntry {
                    first_seen_secs: state.mtime_secs as u64,
                    size: state.size,
                    mtime_secs: state.mtime_secs,
                },
            );
        }
        save_trash_index(&target_vault_path, &index);

        let purged = enforce_trash_policy(&target_vault_path, 30, 2, None, &|| Ok(())).unwrap();
        assert_eq!(purged, 3);
        assert!(!expired.exists());
        assert!(!expired_nested.exists());
        assert!(!older_in_quota.exists());
        assert!(newer_survivor.exists());
        assert!(
            !empty_sub.exists(),
            "Empty subdirectory inside Trash should be pruned bottom-up"
        );

        let stats = compute_trash_stats(&target_vault_path).unwrap();
        assert_eq!(stats.file_count, 1);
        assert_eq!(stats.total_bytes, 1536 * 1024);

        let _ = std::fs::remove_dir_all(target_vault_path.parent().unwrap());
    }

    #[test]
    fn test_empty_vault_trash() {
        let (_local_root, vault_root, target_vault_path) = setup_test_env("empty_trash");
        let active_file = vault_root.join("active_doc.txt");
        std::fs::write(&active_file, "must survive").unwrap();

        let trash_docs = target_vault_path
            .join("Trash")
            .join("home")
            .join("Documents");
        let trash_sub = trash_docs.join("nested");
        std::fs::create_dir_all(&trash_sub).unwrap();

        std::fs::write(trash_docs.join("t1.txt"), "12345").unwrap();
        std::fs::write(trash_sub.join("t2.txt"), "1234567890").unwrap();
        // Protected metadata inside Trash must be skipped
        std::fs::write(target_vault_path.join("Trash").join(".nomedia"), "").unwrap();

        let stats_before = compute_trash_stats(&target_vault_path).unwrap();
        assert_eq!(stats_before.file_count, 2);
        assert_eq!(stats_before.total_bytes, 15);

        let removed = empty_vault_trash(&target_vault_path, false).unwrap();
        assert_eq!(removed.file_count, 2);
        assert_eq!(removed.total_bytes, 15);

        let stats_after = compute_trash_stats(&target_vault_path).unwrap();
        assert_eq!(stats_after.file_count, 0);
        assert_eq!(stats_after.total_bytes, 0);
        assert!(!trash_sub.exists());
        assert!(target_vault_path.join("Trash").join(".nomedia").exists());
        assert_eq!(
            std::fs::read_to_string(&active_file).unwrap(),
            "must survive"
        );

        let _ = std::fs::remove_dir_all(target_vault_path.parent().unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn test_validate_custom_sync_folder_rules() {
        use std::os::unix::fs::symlink;

        let (_local_root, _vault_root, target_vault_path) = setup_test_env("validate_custom");
        let base = target_vault_path.parent().unwrap().to_path_buf();

        let standalone = base.join("Projects");
        let nested_child = standalone.join("Sub");
        let sibling = base.join("Archive");
        let vault_subdir = target_vault_path.join("home");
        let symlink_path = base.join("ProjectsLink");
        std::fs::create_dir_all(&nested_child).unwrap();
        std::fs::create_dir_all(&sibling).unwrap();
        std::fs::create_dir_all(&vault_subdir).unwrap();
        symlink(&standalone, &symlink_path).unwrap();

        // 1. Valid standalone directory with empty alias auto-derives alias
        let added = validate_custom_sync_folder(
            "",
            standalone.to_str().unwrap(),
            &target_vault_path,
            &[],
            &[],
        )
        .expect("Standalone directory should be accepted");
        assert_eq!(added.alias, "Projects");
        assert!(added.enabled);

        // 2. Rejects /, $HOME, system trees, and symlinks
        assert!(validate_custom_sync_folder("root", "/", &target_vault_path, &[], &[]).is_err());
        if let Ok(home) = std::env::var("HOME") {
            if !home.trim().is_empty() {
                assert!(
                    validate_custom_sync_folder("home", &home, &target_vault_path, &[], &[])
                        .is_err()
                );
            }
        }
        assert!(validate_custom_sync_folder("etc", "/etc", &target_vault_path, &[], &[]).is_err());
        assert!(validate_custom_sync_folder(
            "sym",
            symlink_path.to_str().unwrap(),
            &target_vault_path,
            &[],
            &[]
        )
        .is_err());

        // 3. Rejects target_vault_path, its subdirs, and its parents
        assert!(validate_custom_sync_folder(
            "vault_self",
            target_vault_path.to_str().unwrap(),
            &target_vault_path,
            &[],
            &[]
        )
        .is_err());
        assert!(validate_custom_sync_folder(
            "vault_sub",
            vault_subdir.to_str().unwrap(),
            &target_vault_path,
            &[],
            &[]
        )
        .is_err());
        assert!(validate_custom_sync_folder(
            "vault_parent",
            base.to_str().unwrap(),
            &target_vault_path,
            &[],
            &[]
        )
        .is_err());

        // 4. Rejects overlapping child/parent custom folders
        let existing = vec![added.clone()];
        assert!(validate_custom_sync_folder(
            "Sub",
            nested_child.to_str().unwrap(),
            &target_vault_path,
            &existing,
            &[]
        )
        .is_err());

        // 5. Rejects duplicate alias (case-insensitive)
        let dup_err = validate_custom_sync_folder(
            "projects",
            sibling.to_str().unwrap(),
            &target_vault_path,
            &existing,
            &[],
        )
        .unwrap_err();
        assert!(dup_err.contains("already exists"));

        // 6. Accepts distinct alias for sibling folder
        let added_sibling = validate_custom_sync_folder(
            "MyArchive",
            sibling.to_str().unwrap(),
            &target_vault_path,
            &existing,
            &[],
        )
        .expect("Sibling with distinct alias should be accepted");
        assert_eq!(added_sibling.alias, "MyArchive");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn test_custom_folder_sync_reconcile_and_unavailable_skip() {
        let _lock = TEST_SYNC_MUTEX.lock().await;
        let (_local_root, _vault_root, target_vault_path) = setup_test_env("custom_sync_cycle");
        let base = target_vault_path.parent().unwrap().to_path_buf();
        let custom_dir = base.join("MediaShare");
        std::fs::create_dir_all(&custom_dir).unwrap();
        std::fs::write(custom_dir.join("photo.jpg"), "raw-image-bytes").unwrap();

        let custom_list = vec![CustomSyncFolder {
            alias: "MediaShare".to_string(),
            local_path: custom_dir.to_string_lossy().to_string(),
            enabled: true,
        }];

        // Cycle 1: local -> vault/custom/MediaShare/photo.jpg
        execute_home_sync_inner(
            None,
            "true",
            &target_vault_path,
            None,
            &[],
            &custom_list,
            false,
            "127.0.0.1:5572",
            "mycloud",
            "test_pass",
            SyncSafetyPolicy::default(),
        )
        .await
        .unwrap();

        let vault_custom_file = target_vault_path
            .join("custom")
            .join("MediaShare")
            .join("photo.jpg");
        assert!(vault_custom_file.exists());
        assert_eq!(
            std::fs::read_to_string(&vault_custom_file).unwrap(),
            "raw-image-bytes"
        );
        assert!(get_custom_manifest_path(&target_vault_path, "MediaShare").exists());

        // Cycle 2: local file deleted -> moved to vault/Trash/custom/MediaShare/photo.jpg
        std::fs::remove_file(custom_dir.join("photo.jpg")).unwrap();
        execute_home_sync_inner(
            None,
            "true",
            &target_vault_path,
            None,
            &[],
            &custom_list,
            false,
            "127.0.0.1:5572",
            "mycloud",
            "test_pass",
            SyncSafetyPolicy::default(),
        )
        .await
        .unwrap();

        assert!(!vault_custom_file.exists());
        let trash_custom_file = target_vault_path
            .join("Trash")
            .join("custom")
            .join("MediaShare")
            .join("photo.jpg");
        assert!(trash_custom_file.exists());

        // Cycle 3: add another file, sync, then unplug (remove) custom_dir -> vault copy MUST survive and missing dir must NOT be recreated!
        std::fs::write(custom_dir.join("keep.txt"), "external-drive-file").unwrap();
        execute_home_sync_inner(
            None,
            "true",
            &target_vault_path,
            None,
            &[],
            &custom_list,
            false,
            "127.0.0.1:5572",
            "mycloud",
            "test_pass",
            SyncSafetyPolicy::default(),
        )
        .await
        .unwrap();

        let vault_keep = target_vault_path
            .join("custom")
            .join("MediaShare")
            .join("keep.txt");
        assert!(vault_keep.exists());

        std::fs::remove_dir_all(&custom_dir).unwrap();
        execute_home_sync_inner(
            None,
            "true",
            &target_vault_path,
            None,
            &[],
            &custom_list,
            false,
            "127.0.0.1:5572",
            "mycloud",
            "test_pass",
            SyncSafetyPolicy::default(),
        )
        .await
        .unwrap();

        assert!(
            !custom_dir.exists(),
            "Unavailable custom folder mountpoint must not be recreated"
        );
        assert!(
            vault_keep.exists(),
            "Vault files must not be deleted when custom folder is temporarily unavailable"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_sync_activity_log_records_events_noop_bounds_and_clear() {
        let (local_root, vault_root, target_vault_path) = setup_test_env("activity_log");
        let base = target_vault_path.parent().unwrap().to_path_buf();

        // 1. Initial reconcile: upload local file + download vault file
        std::fs::write(local_root.join("upload_me.txt"), "local-payload").unwrap();
        std::fs::write(vault_root.join("download_me.txt"), "vault-payload-123").unwrap();

        let m1 = reconcile_folder_with_guard_scoped(
            &local_root,
            &vault_root,
            &target_vault_path,
            "home",
            "Documents",
            false,
            &FolderSyncManifest::default(),
            None,
            100,
            &|| Ok(()),
        )
        .unwrap();

        let log1 = load_activity_log(&target_vault_path);
        assert_eq!(log1.len(), 2);
        assert!(log1.iter().any(|e| {
            e.kind == SyncActivityKind::Uploaded
                && e.rel_path == "upload_me.txt"
                && e.scope == "home"
                && e.folder == "Documents"
                && e.size_bytes == "local-payload".len() as u64
        }));
        assert!(log1.iter().any(|e| {
            e.kind == SyncActivityKind::Downloaded
                && e.rel_path == "download_me.txt"
                && e.size_bytes == "vault-payload-123".len() as u64
        }));

        // 2. Idle no-change reconcile must NOT write to activity_log.json
        let log_path = get_activity_log_path(&target_vault_path);
        let modified_before = std::fs::metadata(&log_path).unwrap().modified().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        let m2 = reconcile_folder_with_guard_scoped(
            &local_root,
            &vault_root,
            &target_vault_path,
            "home",
            "Documents",
            false,
            &m1,
            None,
            100,
            &|| Ok(()),
        )
        .unwrap();
        let modified_after = std::fs::metadata(&log_path).unwrap().modified().unwrap();
        assert_eq!(modified_before, modified_after);
        assert_eq!(load_activity_log(&target_vault_path).len(), 2);

        // 3. Delete local file -> Trashed; modify both sides -> Conflict
        std::fs::remove_file(local_root.join("download_me.txt")).unwrap();
        std::fs::write(local_root.join("upload_me.txt"), "local-edited-12345").unwrap();
        std::fs::write(
            vault_root.join("upload_me.txt"),
            "vault-edited-different-content",
        )
        .unwrap();

        let m3 = reconcile_folder_with_guard_scoped(
            &local_root,
            &vault_root,
            &target_vault_path,
            "home",
            "Documents",
            false,
            &m2,
            None,
            100,
            &|| Ok(()),
        )
        .unwrap();

        let log3 = load_activity_log(&target_vault_path);
        assert!(log3
            .iter()
            .any(|e| { e.kind == SyncActivityKind::Trashed && e.rel_path == "download_me.txt" }));
        assert!(log3.iter().any(|e| {
            e.kind == SyncActivityKind::Conflict
                && e.rel_path == "upload_me.txt"
                && e.detail.as_deref().map(is_conflict_file).unwrap_or(false)
        }));

        // 4. Mass deletion guard triggers Blocked entry
        std::fs::write(local_root.join("extra1.txt"), "1").unwrap();
        std::fs::write(local_root.join("extra2.txt"), "2").unwrap();
        let m4 = reconcile_folder_with_guard_scoped(
            &local_root,
            &vault_root,
            &target_vault_path,
            "home",
            "Documents",
            false,
            &m3,
            None,
            100,
            &|| Ok(()),
        )
        .unwrap();
        std::fs::remove_file(local_root.join("extra1.txt")).unwrap();
        std::fs::remove_file(local_root.join("extra2.txt")).unwrap();
        let blocked_err = reconcile_folder_with_guard_scoped(
            &local_root,
            &vault_root,
            &target_vault_path,
            "home",
            "Documents",
            false,
            &m4,
            None,
            1,
            &|| Ok(()),
        )
        .unwrap_err();
        assert!(blocked_err.contains("Mass deletion blocked"));

        let log4 = load_activity_log(&target_vault_path);
        assert_eq!(log4[0].kind, SyncActivityKind::Blocked);
        assert_eq!(log4[0].rel_path, "*");
        assert!(log4[0]
            .detail
            .as_deref()
            .unwrap_or("")
            .contains("Blocked 2 deletions"));

        // 5. Bounded capacity (MAX_ACTIVITY_LOG_ENTRIES = 200), newest-first ordering
        let batch: Vec<SyncActivityEntry> = (0..250)
            .map(|i| SyncActivityEntry {
                timestamp_secs: 1_700_000_000 + i as u64,
                kind: SyncActivityKind::Uploaded,
                scope: "custom".to_string(),
                folder: "Projects".to_string(),
                rel_path: format!("file_{i}.txt"),
                size_bytes: i as u64,
                detail: None,
            })
            .collect();
        append_activity_entries(&target_vault_path, &batch).unwrap();

        let capped = load_activity_log(&target_vault_path);
        assert_eq!(capped.len(), MAX_ACTIVITY_LOG_ENTRIES);
        assert_eq!(capped[0].rel_path, "file_249.txt");
        assert_eq!(capped[MAX_ACTIVITY_LOG_ENTRIES - 1].rel_path, "file_50.txt");

        // 6. Clear activity log empties all entries
        clear_activity_log(&target_vault_path).unwrap();
        assert!(load_activity_log(&target_vault_path).is_empty());

        let _ = std::fs::remove_dir_all(&base);
    }

    fn sync_docs(
        env: &(PathBuf, PathBuf, PathBuf),
        manifest: &FolderSyncManifest,
    ) -> FolderSyncManifest {
        reconcile_folder(&env.0, &env.1, &env.2, "Documents", false, manifest).unwrap()
    }

    #[test]
    fn test_unreadable_vault_dir_never_deletes_local_files() {
        use std::os::unix::fs::PermissionsExt;
        let env = setup_test_env("unreadable_vault");
        let (local_root, vault_root, target) = &env;
        std::fs::create_dir_all(local_root.join("sub")).unwrap();
        for i in 0..20 {
            std::fs::write(local_root.join(format!("sub/f{i}.txt")), "important").unwrap();
        }
        let manifest = sync_docs(&env, &FolderSyncManifest::default());
        assert_eq!(manifest.files.len(), 20);

        let locked = vault_root.join("sub");
        for mode in [0o000, 0o600] {
            // 0o000: listing fails. 0o600: names are listed but every stat fails.
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(mode)).unwrap();
            if std::fs::symlink_metadata(locked.join("f0.txt")).is_ok() {
                // Running as root: permission bits are not enforced
                std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
                return;
            }
            let after = sync_docs(&env, &manifest);
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert_eq!(
                after, manifest,
                "manifest must be preserved (mode {mode:o})"
            );
            assert_eq!(scan_tree(local_root, false).unwrap().files.len(), 20);
        }
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[test]
    fn test_local_edit_wins_over_vault_deletion() {
        let env = setup_test_env("edit_vs_delete");
        let (local_root, vault_root, target) = &env;
        std::fs::write(local_root.join("a.txt"), "v1").unwrap();
        let manifest = sync_docs(&env, &FolderSyncManifest::default());

        std::fs::write(local_root.join("a.txt"), "v2 with new work").unwrap();
        std::fs::remove_file(vault_root.join("a.txt")).unwrap();
        let after = sync_docs(&env, &manifest);

        for root in [local_root, vault_root] {
            assert_eq!(
                std::fs::read_to_string(root.join("a.txt")).unwrap(),
                "v2 with new work"
            );
        }
        assert!(after.files.contains_key("a.txt"));
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[test]
    fn test_vault_edit_wins_over_local_deletion() {
        let env = setup_test_env("vault_edit_vs_delete");
        let (local_root, vault_root, target) = &env;
        std::fs::write(local_root.join("a.txt"), "v1").unwrap();
        let manifest = sync_docs(&env, &FolderSyncManifest::default());

        std::fs::remove_file(local_root.join("a.txt")).unwrap();
        std::fs::write(vault_root.join("a.txt"), "v2 from another device").unwrap();
        let after = sync_docs(&env, &manifest);

        for root in [local_root, vault_root] {
            assert_eq!(
                std::fs::read_to_string(root.join("a.txt")).unwrap(),
                "v2 from another device"
            );
        }
        assert!(after.files.contains_key("a.txt"));
        assert!(!target.join("Trash").exists());
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[test]
    fn test_identical_files_with_different_dates_are_no_conflict() {
        let env = setup_test_env("identical");
        let (local_root, vault_root, target) = &env;
        let set_age = |path: &Path, secs: u64| {
            let mtime = std::time::SystemTime::now() - std::time::Duration::from_secs(secs);
            File::open(path).unwrap().set_modified(mtime).unwrap();
        };
        for (name, vault_content) in [("same.txt", "content"), ("other.txt", "CONTENT")] {
            std::fs::write(local_root.join(name), "content").unwrap();
            std::fs::write(vault_root.join(name), vault_content).unwrap();
            set_age(&vault_root.join(name), 5000);
        }

        let manifest = sync_docs(&env, &FolderSyncManifest::default());
        let files = scan_tree(local_root, false).unwrap().files;
        assert_eq!(files.len(), 3, "one conflict copy: {files:?}");
        assert!(files.keys().any(|k| k.starts_with("other.sync-conflict-")));
        let vault_state = current_file_state(&vault_root.join("same.txt")).unwrap();
        assert!(same_version(
            &files["same.txt"],
            vault_state.as_ref().unwrap()
        ));
        // Nothing is left to do in the next cycle
        assert_eq!(sync_docs(&env, &manifest), manifest);
        assert_eq!(scan_tree(local_root, false).unwrap().files, files);
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[test]
    fn test_switching_vaults_never_deletes_local_files() {
        let env = setup_test_env("other_vault");
        let (local_root, vault_root, target) = &env;
        let raw = target.parent().unwrap().join("raw");
        std::fs::create_dir_all(&raw).unwrap();
        std::fs::write(raw.join(".aksync_diriv"), "vault one").unwrap();
        let manifest_path = get_manifest_path(target, "Documents");
        std::fs::write(local_root.join("a.txt"), "only local copy").unwrap();
        let first = sync_docs(&env, &FolderSyncManifest::default());

        // State without a recorded vault (from an older version) is adopted, and kept for the same vault
        save_manifest(&manifest_path, &first).unwrap();
        append_activity_entries(
            target,
            &[SyncActivityEntry {
                timestamp_secs: 1,
                kind: SyncActivityKind::Uploaded,
                scope: "home".to_string(),
                folder: "Documents".to_string(),
                rel_path: "a.txt".to_string(),
                size_bytes: 1,
                detail: None,
            }],
        )
        .unwrap();
        for _ in 0..2 {
            bind_sync_state_to_vault(target, &raw).unwrap();
            assert_eq!(load_manifest(&manifest_path), first);
        }

        // Another account with an empty vault of the same name
        std::fs::remove_file(vault_root.join("a.txt")).unwrap();
        std::fs::write(raw.join(".aksync_diriv"), "vault two").unwrap();
        bind_sync_state_to_vault(target, &raw).unwrap();
        sync_docs(&env, &load_manifest(&manifest_path));
        for root in [local_root, vault_root] {
            assert_eq!(
                std::fs::read_to_string(root.join("a.txt")).unwrap(),
                "only local copy"
            );
        }
        assert!(!load_activity_log(target).is_empty());

        // An unreadable identity must stop the sync instead of guessing
        std::fs::remove_file(raw.join(".aksync_diriv")).unwrap();
        assert!(bind_sync_state_to_vault(target, &raw).is_err());
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[tokio::test]
    async fn test_readding_an_alias_for_another_folder_keeps_the_vault_files() {
        let _lock = TEST_SYNC_MUTEX.lock().await;
        let (_, _, target) = setup_test_env("alias_reuse");
        let base = target.parent().unwrap().to_path_buf();
        for name in ["first", "second"] {
            let dir = base.join(name);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(format!("{name}.txt")), name).unwrap();
            let custom = vec![CustomSyncFolder {
                alias: "Work".to_string(),
                local_path: dir.to_string_lossy().to_string(),
                enabled: true,
            }];
            execute_home_sync_inner(
                None,
                "true",
                &target,
                None,
                &[],
                &custom,
                false,
                "127.0.0.1:5572",
                "mycloud",
                "test_pass",
                SyncSafetyPolicy::default(),
            )
            .await
            .unwrap();
        }
        assert!(target.join("custom/Work/first.txt").exists());
        assert!(base.join("second/first.txt").exists());
        assert!(!target.join("Trash").exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_vault_deletion_moves_local_file_to_desktop_trash() {
        let env = setup_test_env("local_trash");
        let (local_root, vault_root, target) = &env;
        let trash = local_trash_root(target).unwrap();
        let mut manifest = FolderSyncManifest::default();
        for (round, trashed_name) in [(1, "çok önemli.txt"), (2, "çok önemli.txt.2")] {
            let body = format!("content {round}");
            std::fs::write(local_root.join("çok önemli.txt"), &body).unwrap();
            manifest = sync_docs(&env, &manifest);
            std::fs::remove_file(vault_root.join("çok önemli.txt")).unwrap();
            manifest = sync_docs(&env, &manifest);

            assert!(!local_root.join("çok önemli.txt").exists());
            assert_eq!(
                std::fs::read_to_string(trash.join("files").join(trashed_name)).unwrap(),
                body
            );
            let info = std::fs::read_to_string(
                trash.join("info").join(format!("{trashed_name}.trashinfo")),
            )
            .unwrap();
            assert!(info.starts_with("[Trash Info]\nPath=/"));
            assert!(info.contains("%C3%A7ok%20%C3%B6nemli.txt\nDeletionDate="));
        }
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[test]
    fn test_trash_retention_counts_from_deletion_not_last_edit() {
        let env = setup_test_env("trash_age");
        let (local_root, _, target) = &env;
        let path = local_root.join("old.txt");
        std::fs::write(&path, "x").unwrap();
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.set_modified(
            std::time::SystemTime::now() - std::time::Duration::from_secs(400 * 86_400),
        )
        .unwrap();
        drop(file);
        let manifest = sync_docs(&env, &FolderSyncManifest::default());
        std::fs::remove_file(&path).unwrap();
        sync_docs(&env, &manifest);

        let trashed = target.join("Trash/home/Documents/old.txt");
        let prune = || enforce_trash_policy(target, 30, 5120, None, &|| Ok(())).unwrap();
        assert_eq!(prune(), 0);
        assert!(trashed.exists());

        // 31 days after deletion it is purged
        let mut index = load_trash_index(target);
        for entry in index.values_mut() {
            entry.first_seen_secs -= 31 * 86_400;
        }
        save_trash_index(target, &index);
        assert_eq!(prune(), 1);
        assert!(!trashed.exists());
        assert!(load_trash_index(target).is_empty());
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[test]
    fn test_download_does_not_overwrite_concurrent_local_edit() {
        let env = setup_test_env("download_race");
        let (local_root, vault_root, target) = &env;
        let (local, vault) = (local_root.join("a.txt"), vault_root.join("a.txt"));
        std::fs::write(&vault, "from vault").unwrap();
        std::fs::write(&local, "scanned").unwrap();
        let scanned = current_file_state(&local).unwrap();
        std::fs::write(&local, "edited after scan").unwrap();

        assert!(transfer_file(&vault, &local, scanned.as_ref()).is_err());
        assert!(transfer_file(&vault, &local, None).is_err());
        assert_eq!(
            std::fs::read_to_string(&local).unwrap(),
            "edited after scan"
        );
        assert_eq!(std::fs::read_dir(local_root).unwrap().count(), 1);
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }
}
