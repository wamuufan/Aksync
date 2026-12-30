use crate::config::CustomSyncFolder;
use crate::folder_settings::OwnSettings;
use crate::process::ContentId;
use crate::versions::{kept_version, VersionPolicy};
use mycloud_crypto::{
    is_longname_file, is_longname_sidecar, longname_sidecar_for, vault_query, CryptoEngine,
    CHUNK_OVERHEAD_V3, CHUNK_PLAIN_SIZE, HEADER_SIZE_V3, MAX_SHORT_FILENAME_LEN,
};
use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tracing::{error, info, warn};

mod folders;
mod keep_versions;
mod moves;
pub(crate) mod overdue_edits;

use keep_versions::OldVersion;

pub const LARGE_CONFLICT_THRESHOLD_BYTES: u64 = 50 * 1024 * 1024; // 50 MiB
/// Entries that are kept of uploads, of downloads, and of everything else. Each has its own limit, so that a first sync
/// with many uploads does not push the rest out.
pub const MAX_ACTIVITY_LOG_ENTRIES: usize = 1000;

/// How many beginnings of files are read from the cloud at the same time, and how long one may take
const CONTENT_READS_AT_ONCE: usize = 8;
const CONTENT_READ_LIMIT: Duration = Duration::from_secs(20);

static HOME_SYNC_RUNNING: AtomicBool = AtomicBool::new(false);
static HOME_SYNC_CANCELLED: AtomicBool = AtomicBool::new(false);
static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);
/// When the Trash was pruned; `None` if the next cycle has to do it. `Instant`, because the clock can be set back.
static LAST_TRASH_PRUNE: std::sync::Mutex<Option<Instant>> = std::sync::Mutex::new(None);
static ACTIVITY_LOG_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
const TRASH_PRUNE_INTERVAL: Duration = Duration::from_secs(3600);
static TRASH_INDEX_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
/// Minimum delay between full recursive refreshes of the raw cloud mount. Each one lists the whole
/// remote tree, so it must not run after every 30-second sync cycle.
const RAW_REFRESH_INTERVAL: Duration = Duration::from_secs(600);
static LAST_RAW_REFRESH: std::sync::Mutex<Option<Instant>> = std::sync::Mutex::new(None);
/// Counts the folders that were deselected or removed. Stops a cycle that still works with older settings.
static DESELECTIONS: AtomicU64 = AtomicU64::new(0);
/// Set once the sync state is known to belong to the currently mounted vault.
static SYNC_STATE_VERIFIED: AtomicBool = AtomicBool::new(false);
/// Last reported deletion count per blocked folder, so a persisting block is reported once rather than every cycle.
static REPORTED_BLOCKS: std::sync::Mutex<BTreeMap<PathBuf, usize>> =
    std::sync::Mutex::new(BTreeMap::new());
/// Local folders that are not synced completely at the moment, with the reason that was logged
static REPORTED_FOLDERS: std::sync::Mutex<BTreeMap<PathBuf, String>> =
    std::sync::Mutex::new(BTreeMap::new());
/// Paths that were not synced in the last cycle although nothing went wrong, by vault folder
static NOT_SYNCED: std::sync::Mutex<BTreeMap<PathBuf, NotSynced>> =
    std::sync::Mutex::new(BTreeMap::new());
/// How long a suspicious empty vault file must stay the same before it is replaced. Another device may be
/// uploading it right now, and changes made by other devices only show up every `RAW_REFRESH_INTERVAL`.
const EMPTY_FILE_HEAL_DELAY: Duration = Duration::from_secs(15 * 60);
/// Longest time between two looks that still counts as watching a suspicious file
const SUSPICIOUS_FILE_MAX_GAP: Duration = Duration::from_secs(5 * 60);
/// Suspicious empty files per vault folder, by their relative path
static SUSPICIOUS_FILES: std::sync::Mutex<BTreeMap<PathBuf, SuspiciousFiles>> =
    std::sync::Mutex::new(BTreeMap::new());
type SuspiciousFiles = BTreeMap<String, SuspiciousFile>;
/// How long an unfinished copy must stay the same before it counts as left over
const OWN_COPY_MIN_AGE: Duration = Duration::from_secs(60 * 60);
/// Unfinished copies of AkSync per synced folder (local or vault side), by their relative path, with the state
/// that they have had since then
static OWN_COPIES: std::sync::Mutex<BTreeMap<PathBuf, OwnCopies>> =
    std::sync::Mutex::new(BTreeMap::new());
type OwnCopies = BTreeMap<String, (FileEntryState, Instant)>;
/// After so many cycles in a row in which a file was written during its upload, any copy is better than none
const MAX_CHANGING_CYCLES: u32 = 3;
/// In how many cycles in a row a local file has changed during its upload
static CHANGING_FILES: std::sync::Mutex<BTreeMap<PathBuf, u32>> =
    std::sync::Mutex::new(BTreeMap::new());
/// Vault dates that differ by no more than this belong to the same version. Clouds and FUSE round them.
const DATE_TOLERANCE_SECS: u64 = 2;
/// An upload is not asked about before it has been in the queue for sure; files get there after one second
const CONFIRM_MIN_AGE_SECS: u64 = 5;
/// Up to this many files of a directory are asked about one by one, more of them with one listing
const CONFIRM_MAX_SINGLE_FILES: usize = 5;
/// Time between two answers that a file is missing in the cloud before it counts as lost. Listings there can
/// be late, and cycles that the user starts can follow each other at once.
const CONFIRM_SECOND_ANSWER_DELAY: Duration = Duration::from_secs(15);
/// Limits per sync cycle for asking the cloud about finished uploads
const CONFIRM_MAX_DIRECTORIES: usize = 200;
const CONFIRM_MAX_TIME: Duration = Duration::from_secs(10);
/// Pause for a directory whose question failed or gave an unexpected answer, so that others get their turn
const CONFIRM_RETRY_DELAY: Duration = Duration::from_secs(5 * 60);
/// Pause after a refresh of the directory, so many times in a row
const CONFIRM_DELAY_AFTER_REFRESH: Duration = Duration::from_secs(30);
const CONFIRM_MAX_QUICK_REFRESHES: u32 = 3;
/// A question that fails after more than this time means that the cloud cannot be reached
pub(crate) const CONFIRM_SLOW_FAILURE: Duration = if cfg!(test) {
    Duration::from_millis(500)
} else {
    Duration::from_secs(5)
};
const CONFIRM_PAUSE_WHEN_UNREACHABLE: Duration = Duration::from_secs(2 * 60);
/// How long an answer about a vault directory allows changes there. Another computer may upload meanwhile.
const LISTING_MAX_AGE: Duration = Duration::from_secs(30);
/// Limit per sync cycle for asking the cloud before something is changed
const CHANGE_MAX_TIME: Duration = Duration::from_secs(60);
/// Time before the second look for the identity file of the vault. A file gets into the queue of rclone a second
/// after it was written.
const VAULT_SECOND_LOOK_DELAY: Duration = if cfg!(test) {
    Duration::from_millis(20)
} else {
    Duration::from_secs(2)
};
/// Directories that are asked about at the same time before rclone is stopped
const LAST_QUESTIONS_AT_ONCE: usize = 8;

/// Kind of synchronization event recorded in the bounded Sync Activity changelog.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SyncActivityKind {
    /// The cloud has confirmed that it has the file
    Uploaded,
    Downloaded,
    Trashed,
    DeletedLocal,
    Conflict,
    Blocked,
    /// A newer version was uploaded over one in the vault
    ReplacedInVault,
    /// A newer version was downloaded over a local one, which is in the desktop Trash
    ReplacedLocal,
}

impl SyncActivityKind {
    /// Kinds with the same number share one limit of `MAX_ACTIVITY_LOG_ENTRIES`.
    fn history(self) -> usize {
        match self {
            Self::Uploaded => 0,
            Self::Downloaded => 1,
            Self::Trashed
            | Self::DeletedLocal
            | Self::Conflict
            | Self::Blocked
            | Self::ReplacedInVault
            | Self::ReplacedLocal => 2,
        }
    }
}

/// Keeps the first `MAX_ACTIVITY_LOG_ENTRIES` entries of each history. They are the newest ones.
fn limit_activity(entries: &mut Vec<SyncActivityEntry>) {
    let mut counts = [0usize; 3];
    entries.retain(|entry| {
        let count = &mut counts[entry.kind.history()];
        *count += 1;
        *count <= MAX_ACTIVITY_LOG_ENTRIES
    });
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
    /// For `Blocked`: the planned deletions and how many are allowed
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u64>,
}

fn set_last(last: &std::sync::Mutex<Option<Instant>>, at: Option<Instant>) {
    *last.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = at;
}

/// Time since `last` until `now`; `None` if there was no last time.
fn time_since(last: &std::sync::Mutex<Option<Instant>>, now: Instant) -> Option<Duration> {
    let last = *last.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    last.map(|last| now.saturating_duration_since(last))
}

/// Resets the Trash pruning throttle so the next sync cycle enforces policy immediately.
pub fn reset_trash_prune_throttle() {
    set_last(&LAST_TRASH_PRUNE, None);
}

/// The general settings, and those that single folders have instead
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncSafetyPolicy {
    pub trash_retention_days: u32,
    pub trash_max_size_mb: u64,
    pub max_delete_threshold: u32,
    pub versions: VersionPolicy,
    pub own: OwnSettings,
}

fn default_version_policy() -> VersionPolicy {
    VersionPolicy {
        is_enabled: true,
        retention_days: 30,
        max_size_mb: 5120,
    }
}

impl Default for SyncSafetyPolicy {
    fn default() -> Self {
        Self {
            trash_retention_days: 30,
            trash_max_size_mb: 5120,
            max_delete_threshold: 100,
            versions: default_version_policy(),
            own: OwnSettings::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct TrashStats {
    pub file_count: u64,
    pub total_bytes: u64,
    /// Files that could not be removed when emptying the Trash
    pub failed_count: u64,
    /// Old versions of files, which do not count above
    pub version_count: u64,
    pub version_bytes: u64,
}

/// What `empty_vault_trash` removes
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TrashPart {
    DeletedFiles,
    OldVersions,
}

/// Requests cancellation of any active home synchronization cycle.
pub fn cancel_active_home_sync() {
    HOME_SYNC_CANCELLED.store(true, Ordering::SeqCst);
}

/// Stops every cycle that was started with the settings of the time before a folder was deselected, also one that
/// is just about to begin. The user may delete the files of the folder now.
pub fn note_deselection() {
    DESELECTIONS.fetch_add(1, Ordering::SeqCst);
    cancel_active_home_sync();
}

/// Has to be read before the settings of a cycle.
pub fn deselections() -> u64 {
    DESELECTIONS.load(Ordering::SeqCst)
}

#[cfg(test)]
pub(crate) fn take_cancel_request() -> bool {
    HOME_SYNC_CANCELLED.swap(false, Ordering::SeqCst)
}

/// Returns true if whoever holds the `SyncRunGuard` should end soon.
pub(crate) fn is_cancel_requested() -> bool {
    HOME_SYNC_CANCELLED.load(Ordering::SeqCst)
}

/// Returns true while a cycle runs or the last uploads are looked at.
pub fn is_cycle_running() -> bool {
    HOME_SYNC_RUNNING.load(Ordering::SeqCst)
}

/// Completes when the running cycle is cancelled.
async fn home_sync_cancelled() {
    while !HOME_SYNC_CANCELLED.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Held while the manifests are in use: by a sync cycle or by the last look at the uploads
pub(crate) struct SyncRunGuard;

impl SyncRunGuard {
    pub(crate) fn acquire() -> Option<Self> {
        HOME_SYNC_RUNNING
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
            // Not `then_some`: an unused guard would be dropped and end the run of the other one
            .then(|| Self)
    }
}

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
        upload_only: false,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncFolderInfo {
    pub name: String,
    pub rel_path: String,
    pub abs_path: String,
    pub selected: bool,
    /// Files are only uploaded: nothing is changed in the folder itself
    #[serde(default)]
    pub upload_only: bool,
    pub icon: String,
}

/// State of a file as it was seen on one side
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FileEntryState {
    pub size: u64,
    pub mtime_secs: i64,
    /// Exact modification time. Left out for vault files, whose dates are only good for seconds.
    pub mtime_ns: Option<i64>,
}

impl FileEntryState {
    fn from_metadata(meta: &std::fs::Metadata) -> Self {
        Self {
            size: meta.len(),
            mtime_secs: metadata_mtime_secs(meta),
            mtime_ns: meta.modified().ok().map(system_time_to_unix_nanos),
        }
    }

    /// The same state without the exact time, as it counts for a vault file
    fn in_seconds(self) -> Self {
        Self {
            mtime_ns: None,
            ..self
        }
    }

    /// Returns true if this is still the state seen before.
    fn is_still(&self, seen: &Self) -> bool {
        self.size == seen.size
            && self.mtime_secs == seen.mtime_secs
            && (seen.mtime_ns.is_none() || self.mtime_ns == seen.mtime_ns)
    }
}

/// A version of a file in the vault: its size and the dates that the vault may show for it
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct VaultVersion {
    pub size: u64,
    pub mtime_secs: i64,
    /// Date that the cloud has given the file, if the backend does not keep the original one. The mount shows
    /// it from the next refresh on.
    ///
    /// Always comes from the clock of the server and is never changed, so another date, however close, means that
    /// somebody has written the file again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_mtime_secs: Option<i64>,
}

impl VaultVersion {
    fn dates(&self) -> impl Iterator<Item = i64> {
        std::iter::once(self.mtime_secs).chain(self.cloud_mtime_secs)
    }

    fn has_date(&self, mtime_secs: i64) -> bool {
        self.dates().any(|date| is_same_date(date, mtime_secs))
    }

    fn matches(&self, vault: &FileEntryState) -> bool {
        if self.cloud_mtime_secs.is_some() {
            return self.matches_exactly(vault);
        }
        self.size == vault.size && self.has_date(vault.mtime_secs)
    }

    fn matches_exactly(&self, vault: &FileEntryState) -> bool {
        self.size == vault.size && self.dates().any(|date| date == vault.mtime_secs)
    }

    /// The date that a cloud without dates of its own shows for this version, as far as the mount has told it
    fn date_in_cloud(&self) -> i64 {
        self.cloud_mtime_secs.unwrap_or(self.mtime_secs)
    }
}

/// What is known about a file since its last sync. `size` and `mtime_secs` describe the vault copy; older
/// versions know only these two and used the same date for both sides.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ManifestEntry {
    #[serde(flatten)]
    pub vault: VaultVersion,
    /// Exact modification time of the local file, read before it was copied. Its size is that of the vault copy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_mtime_ns: Option<i64>,
    /// Set until the cloud itself has shown this version
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<PendingUpload>,
}

/// The version of a manifest entry may exist only in rclone's cache, which can get lost.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct PendingUpload {
    /// The rclone run that has it in its queue. `None`: the vault copy is about to be replaced by the local
    /// file, and nothing has been uploaded yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run: Option<String>,
    pub since_secs: u64,
    /// The last version that was confirmed before; `None` if there was no vault copy
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced: Option<VaultVersion>,
    /// Versions of this computer between that one and this, the newest last. Each was given to rclone, and any of them
    /// may be what the cloud has if the later uploads get lost.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub superseded: Vec<VaultVersion>,
    /// Where the cloud keeps the file, relative to the vault folder there. After the vault is locked it cannot be
    /// found out any more.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_path: Option<String>,
    #[serde(default, skip_serializing_if = "VersionOrigin::is_this_computer")]
    pub origin: VersionOrigin,
    /// What this computer has uploaded, if the backend does not keep dates. Nobody knows then which date the cloud
    /// gives the upload, and another computer may upload a version of the same size before it is asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<ContentId>,
}

/// Where a pending version was seen first
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum VersionOrigin {
    /// Nobody else may have seen it yet
    #[default]
    ThisComputer,
    /// It came from the cloud, so it was never an upload of this computer. If the cloud does not have it any more,
    /// another computer has deleted it.
    Vault,
}

impl VersionOrigin {
    fn is_this_computer(&self) -> bool {
        *self == Self::ThisComputer
    }
}

impl ManifestEntry {
    /// Entry for a version that both sides have now. `run` is the current rclone run, `None` without rclone.
    fn synced(
        vault: VaultVersion,
        local_mtime_ns: Option<i64>,
        replaced: Option<VaultVersion>,
        run: Option<&str>,
        origin: VersionOrigin,
    ) -> Self {
        let pending = run.map(|run| PendingUpload {
            run: Some(run.to_string()),
            since_secs: current_unix_secs(),
            // Kept for every origin, because `Vault` can turn out to be wrong (see `ManifestEntry::replaced`)
            replaced: replaced.filter(|replaced| *replaced != vault),
            superseded: Vec::new(),
            raw_path: None,
            origin,
            content: None,
        });
        Self {
            vault,
            local_mtime_ns,
            pending,
        }
    }

    /// Returns true if nobody knows whether this version has reached the cloud, because the rclone run that
    /// had it in its queue is over. Never true for a version that came from the cloud.
    fn is_lost(&self, run: Option<&str>) -> bool {
        self.is_only_known_here() && self.is_from_another_run(run)
    }

    /// Returns true if this version was recorded as pending before the rclone run `run`, or is about to be replaced.
    fn is_from_another_run(&self, run: Option<&str>) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|pending| pending.run.is_none() || pending.run.as_deref() != run)
    }

    /// Returns true if this version was given to the rclone run `run` and is not confirmed yet.
    fn is_pending_in(&self, run: Option<&str>) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|pending| pending.run.is_some() && pending.run.as_deref() == run)
    }

    /// Returns true if this version comes from this computer and it is not known whether anybody else has it.
    fn is_only_known_here(&self) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|pending| pending.origin.is_this_computer())
    }

    fn is_about_to_be_replaced(&self) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|pending| pending.run.is_none())
    }

    fn is_local_unchanged(&self, local: &FileEntryState) -> bool {
        self.vault.size == local.size
            && match self.local_mtime_ns {
                Some(ns) => local.mtime_ns == Some(ns),
                // From an older version, which recorded only this date
                None => is_same_date(self.vault.mtime_secs, local.mtime_secs),
            }
    }

    fn is_vault_unchanged(&self, vault: &FileEntryState) -> bool {
        if self.uploaded_content().is_some() {
            // The date of the cloud, which is not known yet, can be close to the local one, also for the upload of
            // another computer
            return self.vault.matches_exactly(vault);
        }
        self.vault.matches(vault)
    }

    /// What this computer has uploaded, if that is not confirmed and dates cannot tell it
    fn uploaded_content(&self) -> Option<&ContentId> {
        self.pending
            .as_ref()
            .filter(|pending| pending.origin.is_this_computer())
            .and_then(|pending| pending.content.as_ref())
    }

    /// Returns true for a version that is not confirmed and that nothing tells apart from another one of the same
    /// size, if the backend keeps no dates.
    fn is_unidentified(&self) -> bool {
        self.pending.is_some()
            && self.uploaded_content().is_none()
            && self.vault.cloud_mtime_secs.is_none()
    }

    /// The version from before an upload of this computer that is not confirmed. A version from the cloud replaces
    /// nothing that could come back.
    fn replaced(&self) -> Option<&VaultVersion> {
        self.pending
            .as_ref()
            .filter(|pending| pending.origin.is_this_computer())
            .and_then(|pending| pending.replaced.as_ref())
    }

    /// The own versions between `replaced` and this one
    fn superseded(&self) -> &[VaultVersion] {
        self.pending
            .as_ref()
            .filter(|pending| pending.origin.is_this_computer())
            .map_or(&[], |pending| &pending.superseded)
    }

    /// Records which own versions this upload follows that the cloud has not confirmed.
    fn follow(&mut self, before: &Self) {
        let is_own = before.is_only_known_here() && !before.is_about_to_be_replaced();
        let Some(pending) = self.pending.as_mut().filter(|_| is_own) else {
            return;
        };
        let mut versions = before.superseded().to_vec();
        versions.push(before.vault.clone());
        versions.retain(|version| *version != self.vault);
        // A file that changes in every cycle must not make the manifest grow without end. The oldest versions stay: the
        // cloud has one of them if the upload has been waiting ever since.
        if let Some(surplus) = versions.len().checked_sub(MAX_SUPERSEDED) {
            let oldest = MAX_SUPERSEDED / 2;
            versions.drain(oldest..oldest + surplus);
        }
        pending.superseded = versions;
    }

    /// Returns true if the vault shows a version from before an upload that is not confirmed.
    fn is_vault_reverted(&self, vault: &FileEntryState) -> bool {
        self.replaced()
            .into_iter()
            .chain(self.superseded())
            .any(|replaced| replaced.matches(vault))
    }

    /// The version that is in the cloud for sure
    fn last_confirmed(&self) -> Option<VaultVersion> {
        match &self.pending {
            Some(pending) if pending.origin.is_this_computer() => pending.replaced.clone(),
            Some(_) | None => Some(self.vault.clone()),
        }
    }

    /// The versions that the cloud may have if nobody else has written the file
    fn known_versions(&self) -> Vec<KnownVersion> {
        std::iter::once(self.known_version())
            .chain(self.replaced().cloned().map(KnownVersion::from))
            .chain(self.superseded().iter().cloned().map(KnownVersion::from))
            .collect()
    }

    fn known_version(&self) -> KnownVersion {
        KnownVersion {
            version: self.vault.clone(),
            content: self.uploaded_content().cloned(),
        }
    }

    /// Returns true if the vault has an older version than the recorded one, which the cloud has had. Whoever has
    /// uploaded it did not know the recorded one, because its date would be later then (see `vault_date_for`): the
    /// upload has waited in the queue of a computer without a connection.
    fn is_overwritten_by_older(&self, vault: &FileEntryState, now_secs: i64) -> bool {
        // Without dates of its own the cloud shows when an upload has arrived
        self.vault.cloud_mtime_secs.is_none()
            && vault
                .mtime_secs
                .saturating_add_unsigned(DATE_TOLERANCE_SECS)
                < self.vault.mtime_secs
            && is_plausible_date(self.vault.mtime_secs, now_secs)
    }

    /// The date that the vault copy of `local` has to get, if not its own one.
    ///
    /// Other computers know only sizes and dates. A new version of the same size and nearly the same date
    /// needs a later one, or they would not notice it. After such a shift the vault is ahead of the real date,
    /// and a date in between may belong to an earlier version that another computer still has.
    fn vault_date_for(&self, local: &FileEntryState) -> Option<i64> {
        if self.is_local_unchanged(local) {
            // The same version once more keeps its date
            return (!self.vault.has_date(local.mtime_secs)).then_some(self.vault.mtime_secs);
        }
        let dates: Vec<i64> = std::iter::once(&self.vault)
            .chain(self.replaced())
            .chain(self.superseded())
            .filter(|version| version.size == local.size)
            .flat_map(VaultVersion::dates)
            .collect();
        // An older date would look like an upload that did not know the recorded version. Two computers that replace
        // the same version with files of the same size must not choose the same date, nor that of an edit made now, so
        // it is somewhere between the recorded date and now, depending on the date of the file.
        let recorded = self.vault.mtime_secs;
        let now_secs = current_unix_secs() as i64;
        if local.mtime_secs < recorded && is_plausible_date(recorded, now_secs) {
            const MIN_RANGE_SECS: i64 = 10 * 60;
            let last = dates
                .iter()
                .copied()
                .max()
                .unwrap_or(recorded)
                .max(recorded);
            let first = last.saturating_add_unsigned(DATE_TOLERANCE_SECS + 1);
            let range = now_secs.saturating_sub(first).max(MIN_RANGE_SECS);
            let date = local.mtime_ns.unwrap_or(local.mtime_secs);
            let hash = Sha1::digest(date.to_le_bytes());
            let offset = i64::from(u32::from_le_bytes([hash[0], hash[1], hash[2], hash[3]]));
            return Some(first.saturating_add(offset % range));
        }
        let last = *dates.iter().max()?;
        let recorded_secs = self.local_mtime_ns.map(|ns| ns.div_euclid(1_000_000_000));
        let is_within_shift = self.vault.size == local.size
            && recorded_secs.is_some_and(|recorded| {
                let first = recorded.saturating_sub_unsigned(DATE_TOLERANCE_SECS);
                (first..=last).contains(&local.mtime_secs)
            });
        let is_too_close = dates
            .iter()
            .any(|date| is_same_date(*date, local.mtime_secs));
        (is_too_close || is_within_shift)
            .then(|| last.saturating_add_unsigned(DATE_TOLERANCE_SECS + 1))
    }
}

/// Returns false for a date that a wrong clock has made. Nothing can be told from it, and no later one is given.
fn is_plausible_date(date_secs: i64, now_secs: i64) -> bool {
    const DAY_SECS: i64 = 24 * 60 * 60;
    date_secs <= now_secs.saturating_add(DAY_SECS)
}

fn is_same_date(a_secs: i64, b_secs: i64) -> bool {
    a_secs.abs_diff(b_secs) <= DATE_TOLERANCE_SECS
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FolderSyncManifest {
    pub version: u32,
    /// Local folder these entries describe. An alias can be removed and added again for another folder,
    /// whose files must not look deleted because of the old entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_root: Option<String>,
    /// The folder as it was in the last successful cycle
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<FolderIdentity>,
    pub files: BTreeMap<String, ManifestEntry>,
    /// Inodes of the local files, by which a renamed file is recognised
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub inodes: BTreeMap<String, u64>,
    /// `None` in a manifest of a version that did not sync folders themselves
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folders: Option<folders::KnownFolders>,
}

/// Tells the folder that was synced apart from another one at the same path, for example the empty directory
/// that is left when a disk is not mounted.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FolderIdentity {
    pub inode: u64,
    /// Creation time, if the file system knows it
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_ns: Option<i64>,
    /// The mount point that the folder lies on, or is
    pub mount_point: String,
    /// Mount points inside the folder, as paths relative to it
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nested_mounts: Vec<String>,
}

impl Default for FolderSyncManifest {
    fn default() -> Self {
        Self {
            version: 1,
            local_root: None,
            folder: None,
            files: BTreeMap::new(),
            inodes: BTreeMap::new(),
            folders: None,
        }
    }
}

/// Forgets what was synced so far. Without manifests the next cycle merges both sides and deletes nothing.
pub fn reset_sync_state(target_vault_path: &Path) -> std::io::Result<()> {
    forget_suspicious_files(target_vault_path);
    keep_versions::forget_attempts(target_vault_path);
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
    crate::direction::look_again(target_vault_path)?;
    // What is saved next may be a new storage, for which the old manifests must never come back
    crate::config::sync_dir(&get_sync_state_dir(target_vault_path));
    Ok(())
}

/// How long a cancelled cycle may take to save what it has done
const CANCELLED_CYCLE_LIMIT: Duration = Duration::from_secs(20);

/// Ends the running cycle and then forgets what was synced so far. Fails if the cycle does not end.
pub async fn forget_sync_state(target_vault_path: &Path) -> std::io::Result<()> {
    let deadline = tokio::time::Instant::now() + CANCELLED_CYCLE_LIMIT;
    let guard = loop {
        if let Some(guard) = SyncRunGuard::acquire() {
            break guard;
        }
        // Repeated, because a cycle that is just beginning clears it
        cancel_active_home_sync();
        if tokio::time::Instant::now() >= deadline {
            return Err(std::io::Error::other("a sync cycle is still running"));
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let target_vault_path = target_vault_path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        // Until the end: a cycle that began now would work with the old manifests
        let _guard = guard;
        reset_sync_state(&target_vault_path)
    })
    .await
    .map_err(std::io::Error::other)?
}

/// The raw vault paths of the uploads that are recorded as not confirmed and whose files are still in a synced
/// folder. If the vault loses them, the next cycle uploads them again.
pub fn uploads_from_synced_folders(
    target_vault_path: &Path,
    cfg: &crate::config::DaemonConfig,
) -> BTreeSet<String> {
    recorded_raw_paths(target_vault_path, cfg, |path, _| {
        std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file())
    })
}

/// Those of them whose files are exactly the ones that were copied into the vault. The copies in the cache of rclone are
/// only a second one of the same content then.
pub fn uploads_with_unchanged_files(
    target_vault_path: &Path,
    cfg: &crate::config::DaemonConfig,
) -> BTreeSet<String> {
    recorded_raw_paths(target_vault_path, cfg, |path, entry| {
        // Without the exact date only the seconds could be compared
        entry.local_mtime_ns.is_some()
            && current_file_state(path)
                .is_ok_and(|state| state.is_some_and(|state| entry.is_local_unchanged(&state)))
            && File::open(path).is_ok()
    })
}

/// The raw paths of all unconfirmed uploads of this computer in the synced folders that `is_wanted`. It gets the path of
/// the local file.
fn recorded_raw_paths(
    target_vault_path: &Path,
    cfg: &crate::config::DaemonConfig,
    is_wanted: impl Fn(&Path, &ManifestEntry) -> bool,
) -> BTreeSet<String> {
    let home = cfg.selected_sync_folders.iter().map(|folder| {
        (
            FolderKey::home(folder),
            get_manifest_path(target_vault_path, folder),
        )
    });
    let custom = cfg
        .custom_sync_folders
        .iter()
        .filter(|folder| folder.enabled)
        .map(|folder| {
            let path = get_custom_manifest_path(target_vault_path, &folder.alias);
            (FolderKey::custom(&folder.alias), path)
        });
    let mut uploads = BTreeSet::new();
    for (folder, path) in home.chain(custom) {
        let filter = cfg.name_filter(&folder);
        // An unreadable manifest proves nothing
        let Ok(Some(manifest)) = read_manifest(&path) else {
            continue;
        };
        let Some(local_root) = manifest.local_root.as_ref().map(Path::new) else {
            continue;
        };
        for (rel_path, entry) in &manifest.files {
            let raw_path = entry.pending.as_ref().and_then(|p| p.raw_path.as_ref());
            let is_synced = !rel_path
                .split('/')
                .any(|name| is_excluded_name(name, filter));
            let raw_path = raw_path.filter(|_| {
                is_synced
                    && entry.is_only_known_here()
                    && is_wanted(&local_root.join(rel_path), entry)
            });
            uploads.extend(raw_path.cloned());
        }
    }
    uploads
}

/// Returns true for the raw name of a file that AkSync creates in the vault by itself wherever it is missing.
pub fn is_vault_marker(raw_name: &str) -> bool {
    matches!(raw_name, ".nomedia" | ".directory")
        || raw_name.starts_with(crate::process::VAULT_IDENTITY_FILE)
        || raw_name == crate::process::VAULT_METADATA_FILE
        || is_longname_sidecar(raw_name)
        || mycloud_crypto::is_longname_sidecar_tmp(raw_name)
}

fn get_vault_id_path(target_vault_path: &Path) -> PathBuf {
    get_sync_state_dir(target_vault_path).join("vault_id")
}

/// Makes the next sync cycle check that the sync state belongs to the vault mounted at `target_vault_path`.
pub fn require_vault_check(target_vault_path: &Path) {
    SYNC_STATE_VERIFIED.store(false, Ordering::SeqCst);
    forget_suspicious_files(target_vault_path);
}

/// Suspicious files of one mount say nothing about the next one, which may even be another vault.
fn forget_suspicious_files(target_vault_path: &Path) {
    SUSPICIOUS_FILES
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .retain(|vault_root, _| !vault_root.starts_with(target_vault_path));
}

/// Makes sure the manifests describe the vault that is mounted now.
///
/// After switching the storage account or recovering another vault, files recorded for the old vault are
/// missing in the new one, which looks exactly like a deletion in the vault and would remove the local
/// copies. The random identity of the vault's root directory tells the vaults apart.
fn bind_sync_state_to_vault(target_vault_path: &Path, raw_mount: &Path) -> std::io::Result<()> {
    let identity = std::fs::read(raw_mount.join(crate::process::VAULT_IDENTITY_FILE))?;
    if identity.is_empty() {
        // It must not be taken for another vault. rclone keeps an empty file in its cache for good, even
        // after a refresh or a restart; measured with v1.76.
        return Err(std::io::Error::other(
            "rclone shows the vault identity file .aksync_diriv as empty, although the copy in the cloud is \
             probably intact. Quit AkSync, delete .aksync_diriv from the folder of this vault below \
             ~/.cache/rclone/vfs and ~/.cache/rclone/vfsMeta (nothing else, other files there may still have to \
             be uploaded), and start AkSync again",
        ));
    }
    let vault_id = hex::encode(Sha1::digest(&identity));
    let id_path = get_vault_id_path(target_vault_path);
    // As bytes: a damaged file is no text, and must not keep the vault from being synced for good
    match std::fs::read(&id_path) {
        Ok(saved) if saved.trim_ascii() == vault_id.as_bytes() => return Ok(()),
        Ok(_) => {
            info!("A different vault is mounted; starting its sync state from scratch");
            reset_sync_state(target_vault_path)?;
        }
        // Manifests of an unknown vault would make files that are missing in this one look deleted
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => reset_sync_state(target_vault_path)?,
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

/// Creates the state directory, or closes an existing one for other users: it holds the names of the synced files.
pub fn prepare_sync_state_dir(target_vault_path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let dir = get_sync_state_dir(target_vault_path);
    std::fs::create_dir_all(&dir)?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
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
    // Format: ".{short_prefix}.{suffix}". Short enough for a vault name without a sidecar file: if AkSync is killed
    // and only the sidecar gets lost, nobody could tell that the rest is an unfinished copy, and it would stay.
    let overhead = 2 + suffix.len();
    let max_prefix_bytes = MAX_SHORT_FILENAME_LEN.saturating_sub(overhead);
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

/// Reads a manifest. Returns `None` if there is none, and an error of the kind `InvalidData` if it is damaged.
fn read_manifest(path: &Path) -> std::io::Result<Option<FolderSyncManifest>> {
    match std::fs::read_to_string(path) {
        Ok(content) => serde_json::from_str(&content)
            .map(Some)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Path at which a damaged manifest is kept, so that it can be looked at
fn corrupt_manifest_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".corrupt");
    path.with_file_name(name)
}

/// Loads the persistent sync manifest from disk. A missing or damaged one is empty, which makes the next cycle merge
/// both sides; a damaged one is set aside.
pub fn load_manifest(path: &Path) -> FolderSyncManifest {
    match read_manifest(path) {
        Ok(manifest) => manifest.unwrap_or_default(),
        Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
            let kept = corrupt_manifest_path(path);
            match crate::config::rename_durably(path, &kept) {
                Ok(()) => error!(
                    "The sync manifest {path:?} is damaged ({e}). It is kept as {kept:?}, and both sides of the \
                     folder are merged"
                ),
                Err(rename_error) => error!(
                    "The sync manifest {path:?} is damaged ({e}) and could not be set aside: {rename_error}"
                ),
            }
            FolderSyncManifest::default()
        }
        Err(e) => {
            error!("Could not read the sync manifest {path:?}: {e}");
            FolderSyncManifest::default()
        }
    }
}

/// Loads the persistent sync manifest for `rel_folder`, falling back to legacy `<sanitized>.json`
/// if the hashed manifest path does not exist yet.
pub fn load_manifest_for_folder(target_vault_path: &Path, rel_folder: &str) -> FolderSyncManifest {
    let manifest_path = get_manifest_path(target_vault_path, rel_folder);
    // Next to a damaged one, a manifest of an older version is outdated
    if manifest_path.exists() || corrupt_manifest_path(&manifest_path).exists() {
        return load_manifest(&manifest_path);
    }
    let legacy_path = get_legacy_manifest_path(target_vault_path, rel_folder);
    if legacy_path != manifest_path && legacy_path.exists() {
        return load_manifest(&legacy_path);
    }
    FolderSyncManifest::default()
}

/// Returns true if a home folder was synced with this vault before, also if its manifest is damaged.
pub(crate) fn has_sync_state(target_vault_path: &Path, rel_folder: &str) -> bool {
    let manifest_path = get_manifest_path(target_vault_path, rel_folder);
    manifest_path.exists()
        || corrupt_manifest_path(&manifest_path).exists()
        || get_legacy_manifest_path(target_vault_path, rel_folder).exists()
}

/// Path of the mark that a folder was selected again, next to its manifest
fn selection_mark_path(manifest_path: &Path) -> PathBuf {
    manifest_path.with_extension("selected")
}

/// Records that a folder is selected again. Its files may have been deleted on this computer meanwhile to save
/// space, so the first complete cycle downloads what is missing. Must be called before the folder is synced.
pub fn mark_selected_again(manifest_path: &Path) -> std::io::Result<()> {
    // The content tells this selection apart from an earlier one that a running cycle has seen
    let selection = crate::ipc::generate_random_token();
    crate::config::write_file_atomic_0600(&selection_mark_path(manifest_path), &selection)
}

/// Returns the mark of a folder that was selected again and has not been synced completely since then.
fn read_selection_mark(manifest_path: &Path) -> std::io::Result<Option<String>> {
    match std::fs::read(selection_mark_path(manifest_path)) {
        // Only its existence and whether it is the same one count, so a damaged mark still holds
        Ok(selection) => Ok(Some(String::from_utf8_lossy(&selection).into_owned())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Removes the mark after a complete cycle, unless the folder was selected once more during that cycle.
fn remove_selection_mark(manifest_path: &Path, seen: &str) -> std::io::Result<()> {
    if read_selection_mark(manifest_path)?.as_deref() == Some(seen) {
        std::fs::remove_file(selection_mark_path(manifest_path))?;
    }
    Ok(())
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

    if let Err(e) = crate::config::rename_durably(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

/// Returns the bounded sync activity changelog path under `<sync_state_dir>/activity_log.json`.
pub fn get_activity_log_path(target_vault_path: &Path) -> PathBuf {
    get_sync_state_dir(target_vault_path).join("activity_log.json")
}

pub(crate) fn current_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn load_activity_log_unlocked(path: &Path) -> Vec<SyncActivityEntry> {
    if let Ok(content) = std::fs::read_to_string(path) {
        if let Ok(mut entries) = serde_json::from_str::<Vec<SyncActivityEntry>>(&content) {
            limit_activity(&mut entries);
            return entries;
        }
    }
    Vec::new()
}

fn save_activity_log_atomic(path: &Path, entries: &[SyncActivityEntry]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let data = serde_json::to_string(entries).map_err(std::io::Error::other)?;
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

    if let Err(e) = crate::config::rename_durably(&tmp_path, path) {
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

/// Prepends new sync activity entries (newest first), caps each history at `MAX_ACTIVITY_LOG_ENTRIES`,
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
    let mut combined: Vec<_> = new_entries.iter().rev().cloned().collect();
    combined.extend(load_activity_log_unlocked(&path));
    limit_activity(&mut combined);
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

/// Which names of a folder are synced
#[derive(Debug, Clone, Copy)]
pub struct NameFilter<'a> {
    pub sync_hidden: bool,
    /// Files and folders that the user has left out, wherever they are in the folder
    pub excluded: &'a [String],
}

impl From<bool> for NameFilter<'_> {
    fn from(sync_hidden: bool) -> Self {
        Self {
            sync_hidden,
            excluded: &[],
        }
    }
}

/// Returns true for files and folders that are left out without telling the user: marker files, unfinished copies
/// of AkSync, names that the user has left out, and hidden names if they are not wanted.
fn is_excluded_name<'a>(name: &str, filter: impl Into<NameFilter<'a>>) -> bool {
    let filter = filter.into();
    (!filter.sync_hidden && name.starts_with('.'))
        || filter.excluded.iter().any(|excluded| excluded == name)
        || matches!(name, ".nomedia" | ".directory")
        || name.starts_with(".aksync_")
        || own_copy_pid(name).is_some()
}

/// Returns true for the name of a file that another program has not finished yet. Folders can have any name.
fn is_temporary_name(name: &str) -> bool {
    name.ends_with(".tmp")
        || name.ends_with(".part")
        || name.ends_with(".crdownload")
        || name.contains(".tmp.")
}

/// Returns the process that has made an unfinished copy with this name: `.<name>.aksync.<pid>.<number>.tmp`
/// (see `temporary_sibling`).
fn own_copy_pid(name: &str) -> Option<u32> {
    fn number<T: std::str::FromStr>(digits: &str) -> Option<T> {
        let is_number = !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
        is_number.then(|| digits.parse().ok()).flatten()
    }
    let rest = name.strip_prefix('.')?.strip_suffix(".tmp")?;
    let (rest, counter) = rest.rsplit_once('.')?;
    let (rest, pid) = rest.rsplit_once('.')?;
    let original = rest.strip_suffix(".aksync")?;
    number::<u64>(counter)?;
    number(pid).filter(|_| !original.is_empty())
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
    /// Vault directories (`""` for the root) that hold names which cannot be decrypted. A file missing in
    /// such a directory or below it may be one of them.
    pub undecryptable: HashSet<String>,
    /// Paths of symlinks, sockets, pipes, devices and temporary files. They are not synced, but a file that was at
    /// such a path or below it is not deleted, and nothing may replace them.
    pub occupied: HashSet<String>,
    /// What is never synced, on purpose, and why
    pub skipped: BTreeMap<String, SkipReason>,
    /// Unfinished copies of AkSync, also from earlier runs
    own_copies: Vec<(String, FileEntryState)>,
    /// All directories below the root
    pub dirs: BTreeSet<String>,
}

/// Which side of a sync pair is scanned
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanSide {
    Local,
    Vault,
}

impl TreeScan {
    /// Returns true if `rel_path` missing in this scan does not prove that it is gone.
    fn is_absence_unproven(&self, rel_path: &str) -> bool {
        !self.undecryptable.is_empty()
            && (self.undecryptable.contains("")
                || rel_path
                    .match_indices('/')
                    .any(|(idx, _)| self.undecryptable.contains(&rel_path[..idx])))
    }

    /// Returns true if the real state of `rel_path` is unknown because it or an ancestor was unreadable, or is
    /// something else than a file or a directory.
    pub fn is_unknown(&self, rel_path: &str) -> bool {
        if self.incomplete.is_empty() && self.occupied.is_empty() {
            return false;
        }
        let is_unknown =
            |path: &str| self.incomplete.contains(path) || self.occupied.contains(path);
        is_unknown("") || is_unknown(rel_path) || ancestors_of(rel_path).any(is_unknown)
    }

    /// Returns true if the directory `rel_dir` holds no known file and nothing that could be one.
    fn is_empty_tree(&self, rel_dir: &str) -> bool {
        let is_inside = |path: &String| is_at_or_below(path, rel_dir);
        !self.files.keys().any(is_inside)
            && !self.incomplete.iter().any(is_inside)
            && !self.occupied.iter().any(is_inside)
            && !self.undecryptable.iter().any(is_inside)
    }
}

/// The directories above a relative path, from the top, without the root
fn ancestors_of(rel_path: &str) -> impl Iterator<Item = &str> {
    rel_path.match_indices('/').map(|(idx, _)| &rel_path[..idx])
}

fn is_at_or_below(rel_path: &str, rel_dir: &str) -> bool {
    rel_path
        .strip_prefix(rel_dir)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Returns true if the last listing of a vault directory held names that cannot be decrypted, or if this
/// cannot be found out. Directories outside of a mounted vault have no such names.
fn has_undecryptable_names(vault_dir: &Path) -> bool {
    #[cfg(test)]
    if tests::UNDECRYPTABLE_DIRS.with_borrow(|dirs| dirs.contains(vault_dir)) {
        return true;
    }
    match vault_query::raw_path(vault_dir, "") {
        Ok(answer) => answer.is_some_and(|answer| answer.undecryptable > 0),
        Err(_) => true,
    }
}

/// Vault directories above the synced folders, each of them listed at most once per sync cycle.
///
/// If one of them holds names that cannot be decrypted, a synced folder may exist twice: the readable one is
/// then not necessarily the one that holds the files of this computer.
#[derive(Debug, Default)]
pub struct VaultParents {
    has_undecryptable_names: BTreeMap<PathBuf, bool>,
}

impl VaultParents {
    /// Counts the directories with undecryptable names from the vault root down to the parent of
    /// `folder_root`. A directory that cannot be listed counts as well.
    fn count_undecryptable(&mut self, target_vault_path: &Path, folder_root: &Path) -> usize {
        let mut parents: Vec<&Path> = folder_root
            .ancestors()
            .skip(1)
            .take_while(|dir| dir.starts_with(target_vault_path))
            .collect();
        // From the top: listing a directory also lets mycloud-fuse notice that its identity has changed,
        // which the paths below depend on
        parents.reverse();
        parents
            .into_iter()
            .filter(|dir| {
                *self
                    .has_undecryptable_names
                    .entry(dir.to_path_buf())
                    .or_insert_with(|| {
                        let listed = std::fs::read_dir(dir)
                            .and_then(|mut entries| entries.try_for_each(|entry| entry.map(drop)));
                        listed.is_err() || has_undecryptable_names(dir)
                    })
            })
            .count()
    }
}

fn scan_dir_entries(
    dir: &Path,
    entries: std::fs::ReadDir,
    rel_dir: &str,
    filter: NameFilter<'_>,
    side: ScanSide,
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
        let path = entry.path();
        #[cfg(test)]
        if tests::is_unlisted(&path) {
            continue;
        }
        let in_dir = |name: &str| {
            if rel_dir.is_empty() {
                name.to_string()
            } else {
                format!("{rel_dir}/{name}")
            }
        };
        let Some(name) = file_name.to_str() else {
            let name = file_name.to_string_lossy();
            if !is_excluded_name(&name, filter) {
                out.skipped.insert(in_dir(&name), SkipReason::InvalidName);
            }
            continue;
        };
        let rel_path = in_dir(name);
        if is_excluded_name(name, filter) {
            if own_copy_pid(name).is_some() {
                // If this fails, it is looked at again in the next cycle
                if let Ok(Some(state)) = current_file_state(&path) {
                    out.own_copies.push((rel_path, state));
                }
            }
            continue;
        }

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
            out.dirs.insert(rel_path.clone());
            match std::fs::read_dir(&path) {
                Ok(children) => scan_dir_entries(&path, children, &rel_path, filter, side, out),
                Err(err) => {
                    warn!("Could not read directory {:?}: {}", path, err);
                    out.incomplete.insert(rel_path);
                }
            }
        } else if meta.is_file() && is_temporary_name(name) {
            out.skipped
                .insert(rel_path.clone(), SkipReason::TemporaryName);
            out.occupied.insert(rel_path);
        } else if meta.is_file() {
            let state = FileEntryState::from_metadata(&meta);
            let state = match side {
                ScanSide::Local => state,
                ScanSide::Vault => state.in_seconds(),
            };
            out.files.insert(rel_path, state);
        } else {
            let reason = if meta.is_symlink() {
                SkipReason::Symlink
            } else {
                SkipReason::SpecialFile
            };
            out.skipped.insert(rel_path.clone(), reason);
            out.occupied.insert(rel_path);
        }
    }

    // The answer describes the listing that was just read
    if side == ScanSide::Vault && has_undecryptable_names(dir) {
        out.undecryptable.insert(rel_dir.to_string());
    }
}

/// Recursively scans a local directory tree. An unreadable root is an error; unreadable children are
/// reported in `TreeScan::incomplete` instead of silently looking deleted.
pub fn scan_tree<'a>(root: &Path, filter: impl Into<NameFilter<'a>>) -> std::io::Result<TreeScan> {
    scan_side(root, filter.into(), ScanSide::Local)
}

/// Like `scan_tree`, but also reports the vault directories with undecryptable names.
fn scan_vault_tree<'a>(
    root: &Path,
    filter: impl Into<NameFilter<'a>>,
) -> std::io::Result<TreeScan> {
    scan_side(root, filter.into(), ScanSide::Vault)
}

fn scan_side(root: &Path, filter: NameFilter<'_>, side: ScanSide) -> std::io::Result<TreeScan> {
    let mut out = TreeScan::default();
    let entries = std::fs::read_dir(root)?;
    scan_dir_entries(root, entries, "", filter, side, &mut out);
    Ok(out)
}

/// Returns the current state of a regular file, or `None` if no regular file exists at `path`.
/// Any other error is returned, because it does not prove that the file is gone.
fn current_file_state(path: &Path) -> std::io::Result<Option<FileEntryState>> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_file() => Ok(Some(FileEntryState::from_metadata(&m))),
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

/// The local folder of a path as the scan has it
struct FoundFolder {
    path: String,
    /// The scan has at least one part of the path with a similar name
    is_other: bool,
    /// What was found at the part after `path`, if the scan does not have that
    last: ListedName,
}

/// How the directory of a path lists what is found there
#[derive(Debug, Clone, PartialEq, Eq)]
enum ListedName {
    /// Nothing is found
    Missing,
    Exact,
    /// The file system takes this other name for the same one
    Similar(String),
    /// Something could not be read
    Unknown,
}

impl ListedName {
    /// `a` can find `A` on a file system that ignores case, and there are two ways to write an umlaut.
    fn of(path: &Path) -> Self {
        use std::os::unix::fs::MetadataExt;
        let found = match std::fs::symlink_metadata(path) {
            Ok(found) => found,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                return Self::Missing;
            }
            Err(_) => return Self::Unknown,
        };
        let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
            return Self::Unknown;
        };
        let entries = std::fs::read_dir(dir).and_then(Iterator::collect::<std::io::Result<Vec<_>>>);
        let Ok(entries) = entries else {
            return Self::Unknown;
        };
        #[cfg(test)]
        let entries: Vec<_> = entries
            .into_iter()
            .filter(|entry| !tests::is_unlisted(&entry.path()))
            .collect();
        // With an exact entry it is a file of its own, also if it is a hard link of another one
        if entries.iter().any(|entry| entry.file_name() == name) {
            return Self::Exact;
        }
        let mut listed = Self::Unknown;
        for entry in entries {
            // `metadata` does not follow links
            let is_same = entry
                .metadata()
                .is_ok_and(|other| (other.dev(), other.ino()) == (found.dev(), found.ino()));
            #[cfg(test)]
            let is_same = is_same || tests::is_second_name(path, &entry.path());
            if is_same {
                if let Ok(other) = entry.file_name().into_string() {
                    listed = Self::Similar(other);
                }
            }
        }
        listed
    }
}

/// Returns true if nothing exists at `path`. Any error that does not prove this counts as existing.
fn is_missing(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_err_and(|e| {
        e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ENOTDIR)
    })
}

/// Like `is_file_missing` for a path below `root`, but does not look behind something that is no real directory: a
/// folder that was replaced by a symlink says nothing about the files that were in it.
fn is_missing_below(root: &Path, rel_path: &str) -> bool {
    let is_behind_link = ancestors_of(rel_path).any(|dir| {
        std::fs::symlink_metadata(root.join(dir))
            .is_ok_and(|meta| !meta.is_dir() && !meta.is_file())
    });
    !is_behind_link && is_file_missing(&root.join(rel_path))
}

/// Returns true if there is no file at `path`, but perhaps something else, for example a folder. Any error that does
/// not prove this counts as existing.
fn is_file_missing(path: &Path) -> bool {
    matches!(current_file_state(path), Ok(None))
}

/// The mount points of this computer
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct MountPoints(BTreeSet<PathBuf>);

impl MountPoints {
    fn read() -> std::io::Result<Self> {
        std::fs::read_to_string("/proc/self/mountinfo").map(|info| Self::parse(&info))
    }

    fn parse(mountinfo: &str) -> Self {
        let mount_point = |line: &str| {
            let (mount, file_system) = line.split_once(" - ")?;
            // An automount point stays there while its disk is missing
            if file_system.split(' ').next() == Some("autofs") {
                return None;
            }
            let path = mount.split(' ').nth(4)?;
            Some(PathBuf::from(crate::process::unescape_octal(path)))
        };
        Self(mountinfo.lines().filter_map(mount_point).collect())
    }

    /// The mount point that `path` lies on, or is
    fn of<'a>(&self, path: &'a Path) -> &'a Path {
        path.ancestors()
            .find(|dir| self.0.contains(*dir))
            .unwrap_or_else(|| Path::new("/"))
    }

    fn below<'a>(&'a self, dir: &'a Path) -> impl Iterator<Item = &'a Path> {
        self.0
            .iter()
            .filter_map(move |mount| mount.strip_prefix(dir).ok())
            .filter(|below| !below.as_os_str().is_empty())
    }
}

impl FolderIdentity {
    fn observe(folder: &Path, mounts: &MountPoints) -> std::io::Result<Self> {
        use std::os::unix::fs::MetadataExt;
        let path = std::fs::canonicalize(folder)?;
        let meta = std::fs::metadata(&path)?;
        Ok(Self {
            inode: meta.ino(),
            created_ns: meta.created().ok().map(system_time_to_unix_nanos),
            mount_point: mounts.of(&path).to_string_lossy().to_string(),
            nested_mounts: mounts
                .below(&path)
                .map(|mount| mount.to_string_lossy().to_string())
                .collect(),
        })
    }

    /// Returns true if `other` is the same directory on the same mount point. An unknown creation time
    /// proves nothing.
    fn is_same_folder(&self, other: &Self) -> bool {
        let is_created_differently = self
            .created_ns
            .zip(other.created_ns)
            .is_some_and(|(a, b)| a != b);
        self.inode == other.inode
            && self.mount_point == other.mount_point
            && !is_created_differently
    }
}

/// How the mount points are found out; tests inject their own
type ReadMounts<'a> = &'a dyn Fn() -> std::io::Result<MountPoints>;

/// The local folder at the start of a cycle
#[derive(Debug, Default)]
struct LocalFolder {
    /// `None` in tests that do not care about it
    identity: Option<FolderIdentity>,
    /// Paths of recorded mount points inside the folder whose disk is not mounted
    unmounted: Vec<String>,
    /// Paths inside the folder where a disk was mounted over files that were synced
    mounted_over: Vec<String>,
}

/// What `inspect_local_folder` has found out
#[derive(Debug)]
enum FolderCheck {
    /// The files are not there at the moment, so nothing may be done with this folder
    Unavailable {
        code: ProblemCode,
        reason: &'static str,
    },
    Ready {
        folder: LocalFolder,
        /// This is another folder than the one that the manifest describes, and it has none of its files
        is_replaced: bool,
        /// This is another folder, but it has some of the files, so the missing ones may never have been here
        is_other_folder: bool,
    },
}

/// Finds out whether a local folder is still the one that was synced. An empty folder can also mean that a disk
/// is not mounted or that the folder was renamed, and then its files are not deleted. Creates a home folder
/// that is missing.
fn inspect_local_folder(
    local_root: &Path,
    vault_scope: &str,
    manifest: &FolderSyncManifest,
    read_mounts: ReadMounts<'_>,
) -> std::io::Result<FolderCheck> {
    let unavailable = |code, reason| Ok(FolderCheck::Unavailable { code, reason });
    let is_home = vault_scope == "home";
    let is_link = std::fs::symlink_metadata(local_root).is_ok_and(|meta| meta.is_symlink());
    let is_absent =
        std::fs::metadata(local_root).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
    if is_home && is_link && is_absent {
        return unavailable(
            ProblemCode::FolderMissing,
            "it is a link to a folder that does not exist",
        );
    }
    if !is_home && (is_link || !local_root.is_dir()) {
        return unavailable(ProblemCode::FolderMissing, "it does not exist");
    }
    // Lets the system mount a disk that is only mounted on access. Errors show up below.
    let _ = std::fs::read_dir(local_root);
    let mounts = read_mounts()?;

    let known_count = manifest.files.len();
    let missing = manifest
        .files
        .keys()
        .filter(|rel_path| is_file_missing(&local_root.join(rel_path)));
    let missing_count = missing.count();
    let is_empty = known_count > 0 && missing_count == known_count;
    let recorded = manifest.folder.as_ref();
    // Programs may have written some files into the empty mount point. If most files are here, the folder was moved
    // to another disk instead.
    let are_most_missing = missing_count * 2 > known_count;
    if are_most_missing && recorded.is_some_and(|r| !mounts.0.contains(Path::new(&r.mount_point))) {
        return unavailable(ProblemCode::DiskMissing, "its disk is not mounted");
    }
    std::fs::create_dir_all(local_root)?;

    let identity = FolderIdentity::observe(local_root, &mounts)?;
    let is_replaced =
        is_empty && (is_absent || !recorded.is_some_and(|r| r.is_same_folder(&identity)));
    let is_other_folder =
        !is_empty && missing_count > 0 && recorded.is_some_and(|r| !r.is_same_folder(&identity));
    // Whether there are known files below `dir`, all of them missing
    let has_lost_all_files = |dir: &&String| {
        let mut known = manifest
            .files
            .keys()
            .filter(|rel_path| Path::new(rel_path).starts_with(dir))
            .peekable();
        known.peek().is_some() && known.all(|rel_path| is_file_missing(&local_root.join(rel_path)))
    };
    let recorded_mounts = match recorded {
        Some(recorded) if !is_replaced => &recorded.nested_mounts[..],
        _ => &[],
    };
    let unmounted = recorded_mounts
        .iter()
        .filter(|mount| !identity.nested_mounts.contains(mount))
        .filter(has_lost_all_files)
        .cloned()
        .collect();
    let mounted_over = identity
        .nested_mounts
        .iter()
        .filter(|mount| !recorded_mounts.contains(mount))
        .filter(has_lost_all_files)
        .cloned()
        .collect();
    Ok(FolderCheck::Ready {
        folder: LocalFolder {
            identity: Some(identity),
            unmounted,
            mounted_over,
        },
        is_replaced,
        is_other_folder,
    })
}

/// Logs a problem with a folder when it begins and when it is over, but not in every cycle.
fn report_folder(vault_root: &Path, local_root: &Path, problem: Option<&str>) {
    let mut reported = REPORTED_FOLDERS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    match problem {
        Some(problem) => {
            let known = reported.insert(vault_root.to_path_buf(), problem.to_string());
            if known.as_deref() != Some(problem) {
                warn!("Folder {:?} is not synced: {}", local_root, problem);
            }
        }
        None => {
            if reported.remove(vault_root).is_some() {
                info!("Folder {:?} is synced again", local_root);
            }
        }
    }
}

/// Paths of a folder that are not synced although nothing went wrong
#[derive(Debug, Default)]
struct NotSynced {
    /// Local or vault paths where something is that is never synced
    occupied: BTreeSet<String>,
    /// Files whose path is a folder on the other side, or lies below a file there
    blocked: BTreeSet<String>,
    /// The ones of `blocked` that were logged
    reported: BTreeSet<String>,
}

/// Records what a cycle has left alone, and logs what is new. A path can be blocked for one cycle while the
/// files of a folder are moved out of the way, so it is only logged if that does not end. Returns the paths that
/// stay blocked.
fn report_not_synced(
    vault_root: &Path,
    rel_folder: &str,
    occupied: BTreeSet<String>,
    blocked: BTreeSet<String>,
) -> BTreeSet<String> {
    let mut all = NOT_SYNCED
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let known = all.remove(vault_root).unwrap_or_default();
    let new_occupied = occupied.difference(&known.occupied).count();
    if new_occupied > 0 {
        info!(
            "{} new paths in '{}' are temporary, symlinks or other special files, which are not synced",
            new_occupied, rel_folder
        );
    }
    let mut reported = BTreeSet::new();
    for path in blocked.intersection(&known.blocked) {
        if !known.reported.contains(path) {
            warn!(
                "{:?} in '{}' cannot be synced: one side has a file and the other one a folder at this path",
                path, rel_folder
            );
        }
        reported.insert(path.clone());
    }
    if !occupied.is_empty() || !blocked.is_empty() {
        all.insert(
            vault_root.to_path_buf(),
            NotSynced {
                occupied,
                blocked,
                reported: reported.clone(),
            },
        );
    }
    reported
}

/// Unconfirmed versions of one file that are remembered (see `PendingUpload::superseded`). A forgotten one looks like the
/// edit of another computer, and an upload can wait for hours behind large files.
const MAX_SUPERSEDED: usize = 200;

/// Longest list of problems or skipped files that is kept and sent; the numbers in `SyncSummary` are complete
pub const MAX_ISSUES: usize = 100;
/// So many cycles start early one after the other without any change of what is pending
const MAX_EARLY_CYCLES: u32 = 6;

/// Why a file or a folder is not synced although it should be
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProblemCode {
    /// The local file cannot be read
    ReadError,
    /// A file or folder cannot be written, locally or in the vault
    WriteError,
    /// A folder is in the way of a file, or the other way round
    TypeConflict,
    /// Waits for free space on this computer
    NoSpace,
    /// Does not fit on this computer even if the disk were empty
    TooLarge,
    DiskMissing,
    FolderMissing,
    /// A vault folder holds names that cannot be decrypted
    UnreadableNames,
    /// The cloud has refused the upload at least three times
    UploadFailing,
    /// More deletions than allowed
    MassDeletion,
    OtherError,
}

/// Why something is never synced, on purpose
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    TemporaryName,
    Symlink,
    SpecialFile,
    InvalidName,
}

/// One entry of a list in `SyncDetails`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncIssue<C> {
    pub scope: String,
    pub folder: String,
    /// Relative to the folder; empty for the whole folder
    pub path: String,
    pub code: C,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u64>,
}

/// How far the synced folders are, in numbers
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct SyncSummary {
    /// Files whose newest version is not confirmed by the cloud yet
    pub pending_files: u64,
    pub pending_bytes: u64,
    /// Subset of `pending_files` already uploaded and only waiting for verification
    pub verifying_files: u64,
    pub verifying_bytes: u64,
    pub problems: u64,
    pub skipped: u64,
    /// The cloud did not answer in the last cycle
    pub cloud_unreachable: bool,
    /// When everything was confirmed and without problems for the last time
    pub last_complete_secs: Option<u64>,
    /// Only while the vault opens and uploads of earlier runs are left
    #[serde(skip_serializing_if = "Option::is_none")]
    pub opening: Option<crate::process::OpeningProgress>,
}

/// The summary with the first `MAX_ISSUES` entries of both lists
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncDetails {
    pub summary: SyncSummary,
    pub problems: Vec<SyncIssue<ProblemCode>>,
    pub skipped: Vec<SyncIssue<SkipReason>>,
}

/// A synced folder: its scope (`"home"` or `"custom"`) and its name in the vault
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct FolderKey {
    scope: String,
    folder: String,
}

impl FolderKey {
    pub fn home(folder: &str) -> Self {
        Self::new("home", folder)
    }

    pub fn custom(alias: &str) -> Self {
        Self::new("custom", alias)
    }

    pub(crate) fn scope(&self) -> &str {
        &self.scope
    }

    /// Relative path of a home folder or alias of a custom one
    pub(crate) fn name(&self) -> &str {
        &self.folder
    }

    fn new(scope: &str, folder: &str) -> Self {
        Self {
            scope: scope.to_string(),
            folder: folder.to_string(),
        }
    }

    fn issue<C>(&self, path: String, code: C) -> SyncIssue<C> {
        SyncIssue {
            scope: self.scope.clone(),
            folder: self.folder.clone(),
            path,
            code,
            count: None,
            limit: None,
        }
    }
}

/// The keys of the selected folders
pub fn folder_keys<'a>(
    home: &[String],
    custom: impl Iterator<Item = &'a CustomSyncFolder>,
) -> BTreeSet<FolderKey> {
    home.iter()
        .map(|folder| FolderKey::home(folder))
        .chain(custom.map(|custom| FolderKey::custom(&custom.alias)))
        .collect()
}

/// The outcome of folders for which no cycle could run: only what their manifests record is known.
fn unsynced_outcomes(
    target_vault_path: &Path,
    folders: &BTreeSet<FolderKey>,
) -> BTreeMap<FolderKey, FolderOutcome> {
    let outcome = |folder: &FolderKey| {
        let manifest = match folder.scope.as_str() {
            "home" => load_manifest_for_folder(target_vault_path, &folder.folder),
            _ => load_manifest(&get_custom_manifest_path(target_vault_path, &folder.folder)),
        };
        FolderOutcome::Left {
            problem: None,
            recorded: Pending::recorded(&manifest.files),
        }
    };
    folders
        .iter()
        .map(|folder| (folder.clone(), outcome(folder)))
        .collect()
}

/// Takes the uploads that are recorded as not confirmed into the status, if nothing is known yet about one of these
/// folders. For the time in which no cycle may run.
pub async fn report_recorded_uploads(
    status: &SyncStatusBoard,
    target_vault_path: &Path,
    folders: BTreeSet<FolderKey>,
) {
    let generation = status.generation();
    if !status.lacks_any(&folders) {
        return;
    }
    let target_vault_path = target_vault_path.to_path_buf();
    let loaded = tokio::task::spawn_blocking(move || CycleResults {
        outcomes: unsynced_outcomes(&target_vault_path, &folders),
        planned: folders,
        ..CycleResults::default()
    });
    match loaded.await {
        Ok(results) => status.publish(generation, results, current_unix_secs()),
        Err(e) => error!("Failed to read the recorded uploads: {e}"),
    }
}

/// A problem of a whole folder. `count` and `limit` are given for `MassDeletion`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FolderProblem {
    code: ProblemCode,
    count: Option<u64>,
    limit: Option<u64>,
}

impl From<ProblemCode> for FolderProblem {
    fn from(code: ProblemCode) -> Self {
        Self {
            code,
            count: None,
            limit: None,
        }
    }
}

/// Files that are not confirmed by the cloud yet
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Pending {
    files: u64,
    bytes: u64,
}

impl Pending {
    fn add(&mut self, size: u64) {
        self.files += 1;
        self.bytes = self.bytes.saturating_add(size);
    }

    /// The uploads that a manifest records as not confirmed
    fn recorded(files: &BTreeMap<String, ManifestEntry>) -> Self {
        let mut pending = Self::default();
        for entry in files.values().filter(|entry| entry.pending.is_some()) {
            pending.add(entry.vault.size);
        }
        pending
    }
}

/// The uploads that a manifest records as not confirmed, with their sizes
fn pending_sizes(files: &BTreeMap<String, ManifestEntry>) -> crate::transfers::FileSizes {
    let pending = files.iter().filter(|(_, entry)| entry.pending.is_some());
    pending
        .map(|(rel_path, entry)| (rel_path.clone(), entry.vault.size))
        .collect()
}

/// The complete number of entries and the first `MAX_ISSUES` of them
#[derive(Debug, Clone)]
struct IssueList<C> {
    total: u64,
    first: Vec<SyncIssue<C>>,
}

impl<C> Default for IssueList<C> {
    fn default() -> Self {
        Self {
            total: 0,
            first: Vec::new(),
        }
    }
}

impl<C> IssueList<C> {
    fn new(folder: &FolderKey, issues: BTreeMap<String, C>) -> Self {
        Self {
            total: issues.len() as u64,
            first: issues
                .into_iter()
                .take(MAX_ISSUES)
                .map(|(path, code)| folder.issue(path, code))
                .collect(),
        }
    }
}

/// What is known about one folder since its last complete cycle
#[derive(Debug, Clone, Default)]
struct FolderStatus {
    pending: Pending,
    verifying: Pending,
    problems: IssueList<ProblemCode>,
    skipped: IssueList<SkipReason>,
    /// Why the folder was not synced after that
    folder_problem: Option<FolderProblem>,
}

/// How a cycle has ended for one folder
#[derive(Debug)]
enum FolderOutcome {
    Finished(FolderStatus),
    /// The folder was left alone, so what was known about its files stays. `recorded` counts if nothing is known.
    Left {
        problem: Option<FolderProblem>,
        recorded: Pending,
    },
}

/// What a cycle has found out for `SyncStatusBoard`
#[derive(Debug, Default)]
struct CycleResults {
    /// All folders that the cycle had to sync. Those without an outcome were not reached.
    planned: BTreeSet<FolderKey>,
    outcomes: BTreeMap<FolderKey, FolderOutcome>,
    /// The recorded uploads of folders that were not finished, but whose manifest has changed
    saved: BTreeMap<FolderKey, Pending>,
    /// `None` if the cycle has not got so far as to ask
    is_cloud_unreachable: Option<bool>,
}

/// What the daemon tells about the synced folders. Kept from cycle to cycle and dropped when the vault is locked.
#[derive(Debug, Default)]
pub struct SyncStatusBoard {
    state: std::sync::Mutex<BoardState>,
    transfers: std::sync::Arc<crate::transfers::TransferBoard>,
}

#[derive(Debug, Default)]
struct BoardState {
    /// Changes when everything is dropped, so that a cycle of the time before cannot report any more
    generation: u64,
    /// The folders that are selected now; `None` before that is known
    selection: Option<BTreeSet<FolderKey>>,
    folders: BTreeMap<FolderKey, FolderStatus>,
    is_cloud_unreachable: bool,
    last_complete_secs: Option<u64>,
    /// The last cycle has not reached every folder
    is_unfinished: bool,
    early_cycles_left: u32,
}

impl BoardState {
    fn summary(&self) -> SyncSummary {
        let mut summary = SyncSummary {
            cloud_unreachable: self.is_cloud_unreachable,
            last_complete_secs: self.last_complete_secs,
            ..SyncSummary::default()
        };
        for status in self.folders.values() {
            summary.pending_files += status.pending.files;
            summary.pending_bytes = summary.pending_bytes.saturating_add(status.pending.bytes);
            summary.verifying_files += status.verifying.files;
            summary.verifying_bytes = summary
                .verifying_bytes
                .saturating_add(status.verifying.bytes);
            summary.problems += status.problems.total + u64::from(status.folder_problem.is_some());
            summary.skipped += status.skipped.total;
        }
        summary
    }
}

impl SyncStatusBoard {
    pub fn transfers(&self) -> &std::sync::Arc<crate::transfers::TransferBoard> {
        &self.transfers
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BoardState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Forgets everything, because the vault is locked or another one.
    pub fn clear(&self) {
        self.transfers.clear();
        let mut state = self.lock();
        *state = BoardState {
            generation: state.generation.wrapping_add(1),
            ..BoardState::default()
        };
    }

    /// Returns true if nothing is known about one of these folders.
    fn lacks_any(&self, folders: &BTreeSet<FolderKey>) -> bool {
        let state = self.lock();
        let mut folders = folders.iter();
        folders.any(|folder| !state.folders.contains_key(folder))
    }

    /// Forgets the folders that are not selected any more.
    pub fn select(&self, selection: BTreeSet<FolderKey>) {
        self.transfers.select(&selection);
        let mut state = self.lock();
        state.folders.retain(|folder, _| selection.contains(folder));
        state.selection = Some(selection);
    }

    pub fn summary(&self) -> SyncSummary {
        self.lock().summary()
    }

    pub fn details(&self) -> SyncDetails {
        let state = self.lock();
        let folder_problems = state.folders.iter().filter_map(|(folder, status)| {
            let problem = status.folder_problem?;
            Some(SyncIssue {
                count: problem.count,
                limit: problem.limit,
                ..folder.issue(String::new(), problem.code)
            })
        });
        let statuses = || state.folders.values();
        SyncDetails {
            summary: state.summary(),
            problems: folder_problems
                .chain(statuses().flat_map(|status| status.problems.first.iter().cloned()))
                .take(MAX_ISSUES)
                .collect(),
            skipped: statuses()
                .flat_map(|status| status.skipped.first.iter().cloned())
                .take(MAX_ISSUES)
                .collect(),
        }
    }

    /// Returns true if the next cycle has something to do and should not wait for the usual interval.
    pub fn wants_early_cycle(&self) -> bool {
        let state = self.lock();
        !state.is_cloud_unreachable
            && state.early_cycles_left > 0
            && (state.is_unfinished || state.summary().pending_files > 0)
    }

    /// Lets the next cycle wait for the usual interval. A cycle that has run allows early ones again if it has
    /// changed something.
    pub fn stop_early_cycles(&self) {
        self.lock().early_cycles_left = 0;
    }

    fn generation(&self) -> u64 {
        self.lock().generation
    }

    /// Reports a finished cycle with so many pending files.
    #[cfg(test)]
    pub(crate) fn set_pending(&self, files: u64) {
        let folder = FolderKey::home("Documents");
        let status = FolderStatus {
            pending: Pending { files, bytes: 0 },
            ..FolderStatus::default()
        };
        let results = CycleResults {
            planned: BTreeSet::from([folder.clone()]),
            outcomes: BTreeMap::from([(folder, FolderOutcome::Finished(status))]),
            ..CycleResults::default()
        };
        self.publish(self.generation(), results, 1);
    }

    /// Takes over the results of a cycle that has begun in `generation`.
    fn publish(&self, generation: u64, results: CycleResults, now_secs: u64) {
        let mut state = self.lock();
        if state.generation != generation {
            return;
        }
        let before = (state.summary(), state.is_unfinished);
        let is_everything_finished = results.planned.iter().all(|folder| {
            let outcome = results.outcomes.get(folder);
            matches!(outcome, Some(FolderOutcome::Finished(_)))
        });
        state.is_unfinished = results
            .planned
            .iter()
            .any(|folder| !results.outcomes.contains_key(folder));
        if let Some(is_unreachable) = results.is_cloud_unreachable {
            state.is_cloud_unreachable = is_unreachable;
        }
        let selection = state.selection.clone();
        let is_selected =
            |folder: &FolderKey| selection.as_ref().is_none_or(|s| s.contains(folder));
        for (folder, outcome) in results.outcomes {
            if !is_selected(&folder) {
                continue;
            }
            match outcome {
                FolderOutcome::Finished(status) => {
                    state.folders.insert(folder, status);
                }
                FolderOutcome::Left { problem, recorded } => {
                    let status = state.folders.entry(folder).or_insert_with(|| FolderStatus {
                        pending: recorded,
                        ..FolderStatus::default()
                    });
                    status.folder_problem = problem.or(status.folder_problem);
                }
            }
        }
        for (folder, saved) in results.saved {
            if is_selected(&folder) {
                let entry = state.folders.entry(folder).or_default();
                entry.pending = saved;
                // Whether they are sent is seen in the next cycle
                entry.verifying = Pending::default();
            }
        }
        let after = state.summary();
        let is_all_selected = state
            .selection
            .as_ref()
            .is_none_or(|selection| selection.iter().all(|f| state.folders.contains_key(f)));
        if is_everything_finished
            && is_all_selected
            && (after.pending_files, after.problems) == (0, 0)
            && !after.cloud_unreachable
        {
            state.last_complete_secs = Some(now_secs);
        }
        // Something that never gets done must not keep the computer busy
        state.early_cycles_left = if (after, state.is_unfinished) == before {
            state.early_cycles_left.saturating_sub(1)
        } else {
            MAX_EARLY_CYCLES
        };
    }
}

/// What a sync cycle could not do
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CycleReport {
    /// Files that wait for free space on this computer
    pub waiting_files: usize,
    pub waiting_bytes: u64,
    /// Files that would not even fit on the empty file system
    pub too_large_files: usize,
    /// Folders that are left alone because their disk or the folder itself is missing
    pub unavailable_folders: usize,
    /// Files that are left to the next cycle, because another computer has changed them in the cloud
    pub deferred_files: usize,
    /// Files whose change waits because the cloud was not asked successfully in this cycle
    pub files_waiting_for_cloud: usize,
    pub is_cloud_unreachable: bool,
}

/// A copy was not started because it would not fit.
#[derive(Debug, Clone, Copy, thiserror::Error)]
enum NotEnoughSpace {
    #[error("not enough free space")]
    Now,
    #[error("larger than the whole file system")]
    Ever,
}

/// A file was edited while it was synced. Not a problem: the next cycle tries again.
#[derive(Debug, thiserror::Error)]
#[error("file changed during sync; retrying next cycle")]
struct ChangedDuringSync;

/// The file that was to be copied cannot be read.
#[derive(Debug, thiserror::Error)]
#[error("cannot be read: {0}")]
struct CannotRead(std::io::Error);

/// A file gives another number of bytes than its size says.
#[derive(Debug, thiserror::Error)]
#[error("copied {copied} bytes instead of the expected {expected}; retrying next cycle")]
struct UnexpectedLength {
    copied: u64,
    expected: u64,
}

/// The reason inside an I/O error, if it is one of those above
fn cause<T: std::error::Error + 'static>(e: &std::io::Error) -> Option<&T> {
    e.get_ref().and_then(|inner| inner.downcast_ref())
}

fn cannot_read(e: std::io::Error) -> std::io::Error {
    std::io::Error::new(e.kind(), CannotRead(e))
}

/// Which problem a failed step is for the user; `None` if it only has to be repeated. `source` is the side whose
/// file was read.
fn problem_of(e: &std::io::Error, source: ScanSide) -> Option<ProblemCode> {
    use std::io::ErrorKind;
    if let Some(space) = cause::<NotEnoughSpace>(e) {
        return Some(match space {
            NotEnoughSpace::Now => ProblemCode::NoSpace,
            NotEnoughSpace::Ever => ProblemCode::TooLarge,
        });
    }
    if cause::<ChangedDuringSync>(e).is_some() {
        return None;
    }
    if cause::<CannotRead>(e).is_some() {
        return Some(match source {
            ScanSide::Local => ProblemCode::ReadError,
            ScanSide::Vault => ProblemCode::OtherError,
        });
    }
    if cause::<UnexpectedLength>(e).is_some() {
        return Some(ProblemCode::OtherError);
    }
    Some(match e.kind() {
        ErrorKind::StorageFull | ErrorKind::QuotaExceeded => ProblemCode::NoSpace,
        _ => ProblemCode::WriteError,
    })
}

type ReadSpace = dyn Fn(&Path) -> std::io::Result<crate::process::FileSystemSpace>;

/// Decides whether copies fit, and counts those that do not.
struct DiskSpace {
    /// Directory on the file system of rclone's cache; `None` without rclone
    cache_dir: Option<PathBuf>,
    read: Box<ReadSpace>,
    report: RefCell<CycleReport>,
}

impl DiskSpace {
    fn new(cache_dir: Option<PathBuf>) -> Self {
        Self {
            cache_dir,
            // Tests must not depend on how full the disk is
            #[cfg(test)]
            read: Box::new(|_| {
                Ok(crate::process::FileSystemSpace {
                    total: u64::MAX,
                    available: u64::MAX,
                })
            }),
            #[cfg(not(test))]
            read: Box::new(crate::process::FileSystemSpace::of),
            report: RefCell::default(),
        }
    }

    /// Fails if there is no room for a file of `size` bytes in `dir`, which need not exist yet.
    fn check(&self, dir: &Path, size: u64) -> std::io::Result<()> {
        let space = (self.read)(dir)?;
        let needed = size.saturating_add(space.reserve());
        if needed <= space.available {
            return Ok(());
        }
        let mut report = self.report.borrow_mut();
        let reason = if needed > space.total {
            report.too_large_files += 1;
            NotEnoughSpace::Ever
        } else {
            report.waiting_files += 1;
            report.waiting_bytes = report.waiting_bytes.saturating_add(size);
            NotEnoughSpace::Now
        };
        Err(std::io::Error::new(std::io::ErrorKind::StorageFull, reason))
    }

    /// Fails if a file of `plain_size` bytes does not fit into rclone's cache.
    fn check_upload(&self, plain_size: u64) -> std::io::Result<()> {
        match &self.cache_dir {
            Some(dir) => self.check(dir, raw_size_of(plain_size)),
            None => Ok(()),
        }
    }
}

/// Size of the encrypted file that holds `plain_size` bytes
fn raw_size_of(plain_size: u64) -> u64 {
    let chunks = plain_size.div_ceil(CHUNK_PLAIN_SIZE as u64);
    (HEADER_SIZE_V3 as u64)
        .saturating_add(plain_size)
        .saturating_add(chunks.saturating_mul(CHUNK_OVERHEAD_V3 as u64))
}

/// Fails if the file at `path` no longer matches the state seen by the scan.
fn ensure_unchanged(path: &Path, expected: Option<&FileEntryState>) -> std::io::Result<()> {
    let is_unchanged = match (current_file_state(path)?, expected) {
        (Some(current), Some(seen)) => current.is_still(seen),
        (None, None) => true,
        (Some(_), None) | (None, Some(_)) => false,
    };
    if is_unchanged {
        Ok(())
    } else {
        Err(std::io::Error::other(ChangedDuringSync))
    }
}

/// Compares two files that nothing is recorded about, with the tolerance for dates in the vault.
pub fn same_version(a: &FileEntryState, b: &FileEntryState) -> bool {
    a.size == b.size && is_same_date(a.mtime_secs, b.mtime_secs)
}

/// Returns true if the vault lists a file as empty although its content is known to be non-empty.
///
/// rclone lists files whose upload is still pending as empty after a restart, and a damaged upload looks the
/// same. Such a file is no edit: neither side may be changed because of it.
fn is_suspicious_empty_vault_file(
    local: Option<&FileEntryState>,
    vault: &FileEntryState,
    entry: Option<&ManifestEntry>,
) -> bool {
    let is_known_version =
        |entry: &ManifestEntry| entry.is_vault_unchanged(vault) || entry.is_vault_reverted(vault);
    let known_size = local
        .map(|local| local.size)
        .or(entry.map(|entry| entry.vault.size));
    vault.size == 0
        && !entry.is_some_and(is_known_version)
        && known_size.is_some_and(|size| size > 0)
}

/// What a sync cycle does with one path
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Decision {
    /// Leave both sides and the manifest entry as they are
    Keep,
    /// Like `Keep`, because an upload of the previous rclone run is not finished
    Hold,
    /// The vault shows an empty file that should have content
    SuspiciousEmpty,
    /// Both sides have the same version
    InSync,
    Upload,
    Download,
    /// Deleted in the vault
    TrashLocal,
    /// Deleted on this computer
    TrashVault,
    /// Both sides have a version of their own; the local one becomes the main file
    Conflict,
    /// Both sides have a version of their own; the one from the vault becomes the main file
    ConflictForVault,
    /// The vault has something that a folder which is only uploaded does not take over
    KeepLocal,
    /// Gone on both sides
    Forget,
}

impl Decision {
    /// What to do instead in a folder that is only uploaded: nothing there is created, changed or deleted.
    ///
    /// A change that somebody else has made in the vault stays until the file is edited here. Uploading the local
    /// version at once would never end if two computers did that.
    fn for_upload_only(self, has_local: bool) -> Self {
        match self {
            Self::Download => Self::KeepLocal,
            Self::ConflictForVault => Self::Conflict,
            // Deleted by somebody else
            Self::TrashLocal if has_local => Self::Upload,
            Self::TrashLocal => Self::KeepLocal,
            Self::Keep
            | Self::Hold
            | Self::SuspiciousEmpty
            | Self::InSync
            | Self::Upload
            | Self::TrashVault
            | Self::Conflict
            | Self::KeepLocal
            | Self::Forget => self,
        }
    }
}

/// Decides about a path from what both sides have now and what was recorded at the last sync.
fn decide(
    local: Option<&FileEntryState>,
    vault: Option<&FileEntryState>,
    entry: Option<&ManifestEntry>,
    run: Option<&str>,
) -> Decision {
    let Some(entry) = entry else {
        return match (local, vault) {
            (Some(local), Some(vault)) if same_version(local, vault) => Decision::InSync,
            (Some(_), Some(_)) => Decision::Conflict,
            (Some(_), None) => Decision::Upload,
            (None, Some(_)) => Decision::Download,
            (None, None) => Decision::Forget,
        };
    };
    let is_lost = entry.is_lost(run);
    match (local, vault) {
        (Some(local), Some(vault)) => {
            let is_reverted = entry.is_vault_reverted(vault);
            match (
                entry.is_local_unchanged(local),
                entry.is_vault_unchanged(vault),
            ) {
                (true, true) => Decision::InSync,
                (true, false) if is_lost && is_reverted => Decision::Upload,
                // rclone has reported an upload as successful although its cache was deleted, and shows the
                // old version after a refresh. The cloud is asked about it (see `confirm_uploads`).
                (true, false) if is_reverted => Decision::Keep,
                // Another computer has uploaded a version without having seen this one, or after it has seen it.
                // In both cases theirs is most likely the newer one.
                (true, false) if entry.is_only_known_here() => Decision::ConflictForVault,
                (true, false) => Decision::Download,
                (false, true) => Decision::Upload,
                // The old version is no edit of another computer, also if rclone still has to upload this one
                (false, false) if is_reverted => Decision::Upload,
                (false, false) => Decision::Conflict,
            }
        }
        // Nobody else has seen this version, so nobody can have deleted it. The cloud is asked about it (see
        // `confirm_uploads`).
        (Some(local), None)
            if entry.is_local_unchanged(local)
                && entry.is_only_known_here()
                && entry.is_pending_in(run) =>
        {
            Decision::Keep
        }
        (Some(local), None) if entry.is_local_unchanged(local) && !is_lost => Decision::TrashLocal,
        (Some(_), None) => Decision::Upload,
        (None, Some(vault)) if entry.is_vault_unchanged(vault) => Decision::TrashVault,
        (None, Some(vault)) if entry.is_vault_reverted(vault) => Decision::TrashVault,
        (None, Some(_)) => Decision::Download,
        (None, None) => Decision::Forget,
    }
}

/// Date of an empty vault file.
///
/// A file whose cloud copy rclone has lost track of gets the current time as its date at every look, so its
/// date never stays the same although the file does not change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EmptyFileDate {
    Fixed(i64),
    FollowsClock,
}

impl EmptyFileDate {
    /// Allows for the seconds during which the kernel caches the attributes of both FUSE mounts
    const CLOCK_TOLERANCE_SECS: u64 = 15;

    /// Looks at the file now. Returns `None` if it is not an empty file (any more).
    fn observe(path: &Path) -> std::io::Result<Option<Self>> {
        let now = system_time_to_unix_secs(std::time::SystemTime::now());
        Ok(current_file_state(path)?
            .filter(|state| state.size == 0)
            .map(|state| {
                if state.mtime_secs.abs_diff(now) <= Self::CLOCK_TOLERANCE_SECS {
                    Self::FollowsClock
                } else {
                    Self::Fixed(state.mtime_secs)
                }
            }))
    }
}

/// A suspicious empty vault file and since when it has looked like this
#[derive(Debug, Clone, Copy)]
struct SuspiciousFile {
    date: EmptyFileDate,
    since: Instant,
    last_seen: Instant,
}

/// Returns true for the only transfers allowed for a file whose upload by the previous rclone run is not
/// finished (see `process::RawMount`): uploads that do not depend on what the vault lists for such files.
fn is_upload_while_held(
    local: Option<&FileEntryState>,
    vault: Option<&FileEntryState>,
    entry: Option<&ManifestEntry>,
) -> bool {
    match (local, vault, entry) {
        (Some(_), None, None) => true,
        (Some(local), None, Some(entry)) => {
            !entry.is_local_unchanged(local) || entry.is_about_to_be_replaced()
        }
        (Some(local), Some(vault), Some(entry)) => {
            !entry.is_local_unchanged(local) && entry.is_vault_unchanged(vault)
        }
        (Some(_), Some(_), None) | (None, _, _) => false,
    }
}

/// What one sync cycle knows about the rclone mount below the vault. The default is a vault without rclone,
/// where nothing is ever pending.
#[derive(Debug, Clone, Default)]
pub struct MountView {
    /// Id of the current rclone run
    run: Option<String>,
    held: HeldFiles,
    /// The look at rclone's upload queue at the start of the cycle; `None` if it failed
    queue: Option<QueueLook>,
    /// Files that the cloud has refused several times, as paths relative to the vault root
    failing: HashSet<String>,
}

/// Files that are left alone, because what the vault shows for them cannot be trusted
#[derive(Debug, Clone)]
enum HeldFiles {
    /// It is not known which ones these are
    All,
    Leftovers {
        /// Paths relative to the vault root
        paths: HashSet<String>,
        /// Not every name could be translated, so any file without a confirmed state may be one of them
        incomplete: bool,
    },
}

impl Default for HeldFiles {
    fn default() -> Self {
        Self::Leftovers {
            paths: HashSet::new(),
            incomplete: false,
        }
    }
}

#[derive(Debug, Clone)]
struct QueueLook {
    taken_at_secs: u64,
    /// Files that rclone still has to upload, as paths relative to the vault root
    paths: HashSet<String>,
}

impl MountView {
    /// Translates what rclone has shown into paths of the vault at `target_vault_path`.
    fn new(
        mount: &crate::process::RawMount,
        look: &crate::process::MountLook,
        target_vault_path: &Path,
    ) -> Self {
        let mut names = mount
            .plain_names
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let raw_names: HashSet<&String> = look
            .queued
            .iter()
            .chain(&look.leftovers)
            .flatten()
            .chain(&look.failing)
            .collect();
        names.retain(|raw, _| raw_names.contains(raw));
        for raw in raw_names {
            if !names.contains_key(raw) {
                if let Some(plain) = plain_vault_path(target_vault_path, raw) {
                    names.insert(raw.clone(), plain);
                }
            }
        }
        let translate = |raw_names: &Vec<String>| -> (HashSet<String>, bool) {
            let paths: HashSet<String> = raw_names
                .iter()
                .filter_map(|raw| names.get(raw).cloned())
                .collect();
            // What is below a file is not shown at all, so it says nothing about the files that are
            let mut untranslated = raw_names.iter().filter(|raw| !names.contains_key(*raw));
            let is_complete = untranslated.all(|raw| mount.is_below_a_file(raw));
            (paths, is_complete)
        };

        Self {
            run: Some(mount.run_id().to_string()),
            failing: translate(&look.failing).0,
            held: look.leftovers.as_ref().map_or(HeldFiles::All, |names| {
                let (paths, is_complete) = translate(names);
                HeldFiles::Leftovers {
                    paths,
                    incomplete: !is_complete,
                }
            }),
            queue: look.queued.as_ref().and_then(|names| {
                let (paths, is_complete) = translate(names);
                is_complete.then_some(QueueLook {
                    taken_at_secs: look.taken_at_secs,
                    paths,
                })
            }),
        }
    }

    /// Returns false if any vault file may be wrong.
    fn is_leftover_known(&self) -> bool {
        matches!(self.held, HeldFiles::Leftovers { .. })
    }

    /// `path` is relative to the vault root.
    fn is_held(&self, path: &str, entry: Option<&ManifestEntry>) -> bool {
        match &self.held {
            HeldFiles::All => true,
            HeldFiles::Leftovers { paths, incomplete } => {
                paths.contains(path)
                    || (*incomplete && entry.is_none_or(|entry| entry.is_lost(self.run.as_deref())))
            }
        }
    }
}

/// Returns true for the names of files that AkSync itself keeps beside those of the user in the cloud.
fn is_internal_raw_name(raw_path: &str) -> bool {
    let name = split_raw_path(raw_path).1;
    name.starts_with(".aksync_") || name.ends_with(".name")
}

/// Paths in the vault of files that rclone knows by their encrypted ones. Names that cannot be found out are missing.
/// Only so many unknown names are looked up, because more would not be shown anyway.
fn plain_paths<'a>(
    mount: &crate::process::RawMount,
    target_vault_path: &Path,
    raw_paths: impl Iterator<Item = &'a String>,
) -> HashMap<String, String> {
    let known = mount
        .plain_names
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut lookups = 2 * crate::transfers::MAX_ITEMS;
    raw_paths
        .filter(|raw| !is_internal_raw_name(raw))
        .filter_map(|raw| {
            if let Some(plain) = known.get(raw) {
                return Some((raw.clone(), plain.clone()));
            }
            lookups = lookups.checked_sub(1)?;
            // Not worth a warning: the file may just have been renamed
            let plain = vault_query::plain_path(target_vault_path, raw).ok()??;
            Some((raw.clone(), plain))
        })
        .collect()
}

/// Everything that is on its way now or waits for it
pub async fn current_transfers(
    status: &SyncStatusBoard,
    target_vault_path: &Path,
    mount: Option<std::sync::Arc<crate::process::RawMount>>,
) -> crate::transfers::Transfers {
    let board = std::sync::Arc::clone(status.transfers());
    // Without an answer the plan of the cycle is still worth showing
    let raw = match &mount {
        Some(mount) => mount.transfers().await.unwrap_or_default(),
        None => crate::process::RawTransfers::default(),
    };
    let target_vault_path = target_vault_path.to_path_buf();
    let merged = tokio::task::spawn_blocking(move || {
        let all = raw.uploads.iter().chain(&raw.downloads);
        let names = mount.map_or_else(HashMap::new, |mount| {
            plain_paths(
                &mount,
                &target_vault_path,
                all.map(|transfer| &transfer.path),
            )
        });
        let translate = |transfers: Vec<crate::transfers::CloudTransfer>| {
            let named = transfers.into_iter().filter_map(|transfer| {
                let path = names.get(&transfer.path)?.clone();
                Some(crate::transfers::CloudTransfer { path, ..transfer })
            });
            named.collect::<Vec<_>>()
        };
        board.merge(translate(raw.uploads), translate(raw.downloads))
    });
    merged.await.unwrap_or_else(|e| {
        error!("Could not list the transfers: {e}");
        crate::transfers::Transfers::default()
    })
}

/// Plaintext path of a name in rclone's queue, relative to the vault root; `None` if it cannot be found out.
fn plain_vault_path(target_vault_path: &Path, raw_path: &str) -> Option<String> {
    match vault_query::plain_path(target_vault_path, raw_path) {
        Ok(Some(path)) => Some(path),
        // Tests use plain directories, where both paths are the same
        Ok(None) if cfg!(test) => Some(raw_path.to_string()),
        Ok(None) => None,
        Err(e) => {
            warn!("Could not translate the name of a pending upload: {e}");
            None
        }
    }
}

/// Directory and name of a vault file as the cloud knows them. The directory is relative to the vault folder
/// in the cloud.
fn raw_vault_path(
    target_vault_path: &Path,
    vault_file: &Path,
) -> std::io::Result<(String, String)> {
    let (Some(dir), Some(name)) = (
        vault_file.parent(),
        vault_file.file_name().and_then(|name| name.to_str()),
    ) else {
        return Err(std::io::ErrorKind::InvalidInput.into());
    };
    #[cfg(test)]
    if let Some(errno) = tests::identity_error(dir) {
        return Err(std::io::Error::from_raw_os_error(errno));
    }
    let path = match vault_query::raw_path(dir, name)? {
        Some(raw) => raw.path,
        None if cfg!(test) => {
            let relative = vault_file
                .strip_prefix(target_vault_path)
                .unwrap_or(vault_file);
            relative.to_string_lossy().to_string()
        }
        None => return Err(std::io::Error::other("the vault is not mounted")),
    };
    let (dir, name) = split_raw_path(&path);
    Ok((dir.to_string(), name.to_string()))
}

/// Path of a vault folder as the cloud knows it. Works also if the folder has no identity yet, which the names of its
/// entries depend on.
fn raw_vault_dir(target_vault_path: &Path, vault_dir: &Path) -> std::io::Result<String> {
    match vault_query::raw_path(vault_dir, "")? {
        Some(raw) => Ok(raw.path),
        None if cfg!(test) => {
            let relative = vault_dir
                .strip_prefix(target_vault_path)
                .unwrap_or(vault_dir);
            Ok(relative.to_string_lossy().to_string())
        }
        None => Err(std::io::Error::other("the vault is not mounted")),
    }
}

/// Directory (`""` for the root) and name of a path in the cloud
fn split_raw_path(raw_path: &str) -> (&str, &str) {
    raw_path.rsplit_once('/').unwrap_or(("", raw_path))
}

fn join_raw_path(raw_dir: &str, name: &str) -> String {
    if raw_dir.is_empty() {
        name.to_string()
    } else {
        format!("{raw_dir}/{name}")
    }
}

/// Copies a file via a temporary sibling file, preserving modified timestamp from source.
/// Fails if the source changes during the copy.
pub fn copy_file_preserving_mtime(src: &Path, dst: &Path) -> std::io::Result<FileEntryState> {
    let src_state = current_file_state(src)?.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "source is missing or not a regular file",
        )
    })?;
    copy_file_checked(src, &src_state, dst, None, CopyMode::Source, |tmp| {
        ensure_unchanged(src, Some(&src_state))?;
        std::fs::rename(tmp, dst)
    })
    .map(|copied| copied.written)
}

/// Direction of a transfer between the local folder and the vault.
#[derive(Clone, Copy)]
enum TransferDirection<'a> {
    Upload {
        /// What was recorded about the file before
        entry: Option<&'a ManifestEntry>,
        /// `Source` or `ChangingSource`
        mode: CopyMode,
    },
    Download {
        backup: Backup<'a>,
        space: &'a DiskSpace,
    },
}

/// Where a download keeps the local version that it replaces
#[derive(Debug, Clone, Copy)]
enum Backup<'a> {
    /// In the desktop Trash that belongs to this vault path
    Trash(&'a Path),
    /// At this free path beside the file
    ConflictCopy(&'a Path),
}

/// Copies a file to the other side, refusing a source whose size differs from the scan and a destination that
/// changed after it was scanned (`None`: that did not exist). It is then compared again in the next cycle.
fn transfer_file(
    src: &Path,
    scanned_src: &FileEntryState,
    dst: &Path,
    expected_dst: Option<&FileEntryState>,
    direction: TransferDirection<'_>,
) -> std::io::Result<CopiedFile> {
    let entry = match direction {
        TransferDirection::Upload { entry, .. } => entry,
        TransferDirection::Download { .. } => None,
    };
    let mode = match (direction, expected_dst) {
        (TransferDirection::Upload { mode, .. }, _) => mode,
        (TransferDirection::Download { .. }, Some(_)) => CopyMode::ReplacedFile,
        (TransferDirection::Download { .. }, None) => CopyMode::NewFile,
    };
    copy_file_checked(src, scanned_src, dst, entry, mode, |tmp| match direction {
        TransferDirection::Upload { .. } => {
            ensure_unchanged(dst, expected_dst)?;
            std::fs::rename(tmp, dst)
        }
        TransferDirection::Download { backup, space } => {
            ensure_unchanged(src, Some(scanned_src))?;
            replace_local_file(tmp, dst, expected_dst, backup, space)
        }
    })
}

/// Renames the finished temporary file over the local file after keeping the old version as `backup` says.
/// The local path exists at every moment, so a crash between the steps loses nothing. The manifest is saved later, so
/// the new file must be there for good: a missing one would look deleted.
fn replace_local_file(
    tmp: &Path,
    local_file: &Path,
    expected: Option<&FileEntryState>,
    backup: Backup<'_>,
    space: &DiskSpace,
) -> std::io::Result<()> {
    ensure_unchanged(local_file, expected)?;
    if expected.is_none() {
        return crate::config::rename_durably(tmp, local_file);
    }
    // The backup may be a slow copy, during which the file could be edited
    let replace = || {
        ensure_unchanged(local_file, expected)
            .and_then(|()| crate::config::rename_durably(tmp, local_file))
    };
    match backup {
        Backup::Trash(target_vault_path) => {
            let trash = local_trash_root(target_vault_path)?;
            let backup = backup_local_file_to_trash(local_file, &trash, space)?;
            replace().inspect_err(|_| backup.discard())
        }
        Backup::ConflictCopy(path) => {
            link_or_copy(local_file, path, space)?;
            replace().inspect_err(|_| {
                if let Err(e) = std::fs::remove_file(path) {
                    warn!("Could not remove unused conflict copy {:?}: {}", path, e);
                }
            })
        }
    }
}

/// Gives a file a second name at a free path, or copies it there if the file systems do not allow that.
fn link_or_copy(path: &Path, dest: &Path, space: &DiskSpace) -> std::io::Result<()> {
    let linked = match std::fs::hard_link(path, dest) {
        // Another file system, or one without (more) hard links
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::EXDEV | libc::EPERM | libc::EMLINK | libc::EOPNOTSUPP | libc::ENOSYS)
            ) =>
        {
            let dir = dest.parent().unwrap_or(dest);
            space.check(dir, std::fs::symlink_metadata(path)?.len())?;
            copy_file_preserving_mtime(path, dest).map(|_| ())
        }
        other => other,
    };
    // The original is replaced next
    if let (Ok(()), Some(dir)) = (&linked, dest.parent()) {
        crate::config::sync_dir(dir);
    }
    linked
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

/// Returns true if both copies have the same content and did not change while they were compared. Such files
/// differ only in their dates (restored from a backup, or a backend without modification times) and are no
/// conflict.
fn is_identical_file(
    local_file: &Path,
    vault_file: &Path,
    local: &FileEntryState,
    vault: &FileEntryState,
) -> std::io::Result<bool> {
    if local.size != vault.size || !same_content(local_file, vault_file)? {
        return Ok(false);
    }
    ensure_unchanged(local_file, Some(local))?;
    ensure_unchanged(vault_file, Some(vault))?;
    Ok(true)
}

/// States of both files of a finished copy
struct CopiedFile {
    /// The source before the copy started. A later write is therefore seen as a change in the next cycle,
    /// even if the copy already has a part of it.
    source: FileEntryState,
    /// The copy, before it got its final name
    written: FileEntryState,
}

/// Unique path beside `path` for a file that is not finished. Scans skip such names, and mycloud-fuse deletes
/// them without the vault Trash.
fn temporary_sibling(path: &Path) -> PathBuf {
    let filename = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".to_string());
    let pid = std::process::id();
    let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let suffix = format!("aksync.{}.{}.tmp", pid, seq);
    path.with_file_name(build_bounded_tmp_filename(&filename, &suffix))
}

/// Permissions of a copy, and what happens if the copied file changes meanwhile
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CopyMode {
    /// Those of the copied file. The copy fails if that was written in the meantime.
    Source,
    /// Those of the copied file, which never rests: whatever was read is taken.
    ChangingSource,
    /// Those of the file at the destination, which the copy replaces
    ReplacedFile,
    /// Those that a new file normally gets
    NewFile,
}

/// Copies to a temporary sibling of `dst`, which `commit` then renames to `dst`. Fails and removes the
/// temporary file if the number of copied bytes differs from the size in `src_state`. The copy gets the date
/// of the source, or the one that `entry` demands for a new vault copy.
fn copy_file_checked(
    src: &Path,
    src_state: &FileEntryState,
    dst: &Path,
    entry: Option<&ManifestEntry>,
    mode: CopyMode,
    commit: impl FnOnce(&Path) -> std::io::Result<()>,
) -> std::io::Result<CopiedFile> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let src_meta = std::fs::symlink_metadata(src).map_err(cannot_read)?;
    let source = FileEntryState::from_metadata(&src_meta);
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let tmp_path = temporary_sibling(dst);

    let committed = (|| -> std::io::Result<FileEntryState> {
        // Nobody else can read the copy until it has its final permissions
        let first_mode = match mode {
            CopyMode::NewFile => 0o666,
            CopyMode::Source | CopyMode::ChangingSource | CopyMode::ReplacedFile => 0o600,
        };
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(first_mode)
            .open(&tmp_path)?;
        let mut src_file = File::open(src).map_err(cannot_read)?;
        let copied = std::io::copy(&mut src_file, &mut file).map_err(|e| {
            // The error does not tell which side has failed, so the source is read again at this place
            let read = src_file.read_exact(&mut [0]);
            match read.map_err(|e| e.kind()) {
                Ok(()) | Err(std::io::ErrorKind::UnexpectedEof) => e,
                Err(_) => cannot_read(e),
            }
        })?;
        if copied != src_state.size && mode != CopyMode::ChangingSource {
            ensure_unchanged(src, Some(src_state))?;
            return Err(std::io::Error::other(UnexpectedLength {
                copied,
                expected: src_state.size,
            }));
        }
        let permissions = match mode {
            CopyMode::Source | CopyMode::ChangingSource => Some(src_meta.permissions()),
            CopyMode::ReplacedFile => Some(std::fs::symlink_metadata(dst)?.permissions()),
            CopyMode::NewFile => None,
        };
        if let Some(permissions) = permissions {
            file.set_permissions(permissions)?;
        }
        // Set the modification time and flush file data before rename
        let date = entry.and_then(|entry| entry.vault_date_for(&source));
        let mtime = match date.and_then(unix_secs_to_system_time) {
            Some(date) => Ok(date),
            None => src_meta.modified(),
        };
        if let Ok(mtime) = mtime {
            // Best effort: the date that the copy really has is recorded
            let _ = file.set_modified(mtime);
        }
        file.sync_data()?;
        drop(file);
        let written = FileEntryState::from_metadata(&std::fs::symlink_metadata(&tmp_path)?);
        if mode == CopyMode::Source {
            // Otherwise the copy may be a mixture of two versions
            ensure_unchanged(src, Some(&source))?;
        }
        commit(&tmp_path)?;
        Ok(written)
    })();
    match committed {
        Ok(written) => Ok(CopiedFile { source, written }),
        Err(e) => {
            // Best effort: scans skip leftover temporary files, and the first error matters more
            let _ = std::fs::remove_file(&tmp_path);
            Err(e)
        }
    }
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

/// A file in the desktop Trash together with its `.trashinfo`.
struct TrashEntry {
    info_path: PathBuf,
    data_path: PathBuf,
}

impl TrashEntry {
    /// Removes the entry again. Only for a backup whose original is still in place.
    fn discard(self) {
        for path in [&self.data_path, &self.info_path] {
            if let Err(e) = std::fs::remove_file(path) {
                warn!("Could not remove unused Trash entry {:?}: {}", path, e);
            }
        }
    }
}

/// Moves a local file to the desktop Trash so that a deletion coming from the vault stays recoverable.
/// On failure the original file is left in place.
fn move_local_file_to_trash(
    path: &Path,
    trash_root: &Path,
    space: &DiskSpace,
) -> std::io::Result<()> {
    add_trash_entry(path, trash_root, |dest| match std::fs::rename(path, dest) {
        Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {
            let before = current_file_state(path)?;
            space.check(trash_root, before.as_ref().map_or(0, |state| state.size))?;
            copy_file_preserving_mtime(path, dest)?;
            let removed =
                ensure_unchanged(path, before.as_ref()).and_then(|()| std::fs::remove_file(path));
            if removed.is_err() {
                let _ = std::fs::remove_file(dest);
            }
            removed
        }
        other => other,
    })
    .map(|_| ())
}

/// Puts the current version of a local file in the desktop Trash and leaves the file itself in place.
fn backup_local_file_to_trash(
    path: &Path,
    trash_root: &Path,
    space: &DiskSpace,
) -> std::io::Result<TrashEntry> {
    add_trash_entry(path, trash_root, |dest| link_or_copy(path, dest, space))
}

/// Creates a Trash entry for `path`. `place_data` puts the data at the given free path in the Trash and must
/// leave nothing there if it fails.
fn add_trash_entry(
    path: &Path,
    trash_root: &Path,
    place_data: impl FnOnce(&Path) -> std::io::Result<()>,
) -> std::io::Result<TrashEntry> {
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
    let (mut info_file, info_path, data_path) =
        reserved.ok_or_else(|| std::io::Error::other("no free name in the Trash"))?;

    let placed = info_file
        .write_all(
            format!(
                "[Trash Info]\nPath={}\nDeletionDate={}\n",
                encoded_path,
                local_deletion_date()
            )
            .as_bytes(),
        )
        .and_then(|()| place_data(&data_path));
    match placed {
        Ok(()) => Ok(TrashEntry {
            info_path,
            data_path,
        }),
        Err(e) => {
            // Best effort: an info file without data is harmless, and the first error matters more
            let _ = std::fs::remove_file(&info_path);
            Err(e)
        }
    }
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

    let rel_file = Path::new(rel_file);
    let trash_dir = vault_trash_dir(
        target_vault_path,
        vault_scope,
        rel_folder,
        rel_file.parent().unwrap_or(Path::new("")),
    )?;
    let name = rel_file
        .file_name()
        .map_or("deleted_file".into(), |name| name.to_string_lossy());
    let trash_path = free_trash_path(&trash_dir, &name)?;
    std::fs::create_dir_all(&trash_dir)?;
    std::fs::rename(&vault_file_path, &trash_path)
}

/// Returns true if nothing exists at `path`. Everything but a clear "not found" is an error.
fn is_free_path(path: &Path) -> std::io::Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(false),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(e),
    }
}

/// Appends `suffix` to a file name, which is cut if the result would be too long.
fn name_with_suffix(name: &str, suffix: &str) -> String {
    let max_bytes = 255usize.saturating_sub(suffix.len());
    format!("{}{suffix}", truncate_utf8_bytes(name, max_bytes))
}

/// Directory in the vault Trash for the files of `rel_dir`, a directory of a synced folder. It need not exist.
///
/// A deleted file can have the name of a folder that is deleted later. The folder then gets another name, by
/// the same rule as in `mycloud-fuse`, so that all its files gather in one place.
fn vault_trash_dir(
    target_vault_path: &Path,
    vault_scope: &str,
    rel_folder: &str,
    rel_dir: &Path,
) -> std::io::Result<PathBuf> {
    let below_trash = Path::new(vault_scope).join(rel_folder).join(rel_dir);
    let mut dir = target_vault_path.join("Trash");
    for name in &below_trash {
        dir = usable_trash_dir(&dir, &name.to_string_lossy())?;
    }
    Ok(dir)
}

/// The first of `name`, `name.deleted-folder`, `name.deleted-folder-2` ... that is a directory or free
fn usable_trash_dir(parent: &Path, name: &str) -> std::io::Result<PathBuf> {
    for attempt in 0..1000u32 {
        let candidate = match attempt {
            0 => name.to_string(),
            1 => name_with_suffix(name, ".deleted-folder"),
            _ => name_with_suffix(name, &format!(".deleted-folder-{attempt}")),
        };
        let path = parent.join(candidate);
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if !meta.is_dir() => {}
            Ok(_) => return Ok(path),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(path),
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::other(format!(
        "no free name for the folder {name:?} in the vault Trash"
    )))
}

/// Path for a deleted file in `trash_dir` that does not exist yet, so that no earlier file is replaced
fn free_trash_path(trash_dir: &Path, name: &str) -> std::io::Result<PathBuf> {
    let now_secs = current_unix_secs() as i64;
    for attempt in 0..10_000usize {
        let candidate = mycloud_crypto::trash_name::deleted_filename(name, now_secs, attempt);
        let path = trash_dir.join(candidate);
        if is_free_path(&path)? {
            return Ok(path);
        }
    }
    Err(std::io::Error::other(format!(
        "no free name for {name:?} in the vault Trash"
    )))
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

/// A short name for this computer, the same every time. Two computers may solve the same conflict in the same second,
/// and must not choose the same name for their copies. It comes from a random value and tells nothing about the
/// computer. It begins with a letter, unlike the counter of a conflict name.
fn computer_tag(target_vault_path: &Path) -> String {
    /// Only for the case that the random value cannot be saved
    static FALLBACK: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let path = get_sync_state_dir(target_vault_path).join("computer_id");
    let saved = std::fs::read_to_string(&path)
        .ok()
        .filter(|id| !id.trim().is_empty());
    let id = saved.unwrap_or_else(|| {
        let id = FALLBACK.get_or_init(crate::ipc::generate_random_token);
        if let Err(e) = crate::config::write_file_atomic_0600(&path, id) {
            warn!("Could not save the ID of this computer: {}", e);
        }
        id.clone()
    });
    let hash = Sha1::digest(id.trim().as_bytes());
    format!("c{}", hex::encode(&hash[..3]))
}

/// Generates a conflict filename inserting `.sync-conflict-<unix_secs>-<tag>` (and optional `-{counter}`) before the
/// extension. Older versions left out the tag of the computer.
fn make_conflict_rel_path(
    rel_path: &str,
    unix_secs: u64,
    tag: &str,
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
        Some(n) => format!(".sync-conflict-{unix_secs}-{tag}-{n}"),
        None => format!(".sync-conflict-{unix_secs}-{tag}"),
    };
    let new_filename = match ext {
        // A longer "extension" would leave no room for the name
        Some(extension) if extension.len() <= 64 => {
            name_with_suffix(&stem, &format!("{conflict_tag}.{extension}"))
        }
        _ => {
            let name = p.file_name().map(|s| s.to_string_lossy());
            name_with_suffix(&name.unwrap_or_default(), &conflict_tag)
        }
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

/// Finds a name for a conflict copy of `rel_path` for which `is_free` returns true.
fn find_unique_conflict_rel_path(
    rel_path: &str,
    unix_secs: u64,
    tag: &str,
    is_free: impl Fn(&str) -> std::io::Result<bool>,
) -> std::io::Result<String> {
    for attempt in 0..10_000u32 {
        let counter = if attempt == 0 { None } else { Some(attempt) };
        let candidate = make_conflict_rel_path(rel_path, unix_secs, tag, counter);
        if is_free(&candidate)? {
            return Ok(candidate);
        }
    }
    Err(std::io::Error::other("no free name for a conflict copy"))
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

/// Dates that do not fit (before 1677 or after 2262) become the first or last one that does. The file still counts
/// as unchanged then, whatever date the vault gives its copy.
fn system_time_to_unix_nanos(t: std::time::SystemTime) -> i64 {
    match t.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_nanos()).unwrap_or(i64::MAX),
        Err(e) => i64::try_from(e.duration().as_nanos()).map_or(i64::MIN, |ns| -ns),
    }
}

fn unix_secs_to_system_time(secs: i64) -> Option<std::time::SystemTime> {
    let distance = Duration::from_secs(secs.unsigned_abs());
    if secs < 0 {
        std::time::UNIX_EPOCH.checked_sub(distance)
    } else {
        std::time::UNIX_EPOCH.checked_add(distance)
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
    let mut stats = TrashStats::default();
    for (path, len, _) in files {
        let (count, bytes) = if kept_version(&trash_root, &path, len).is_some() {
            (&mut stats.version_count, &mut stats.version_bytes)
        } else {
            (&mut stats.file_count, &mut stats.total_bytes)
        };
        *count += 1;
        *bytes = bytes.saturating_add(len);
    }
    Ok(stats)
}

/// Permanently removes all deleted files or all old versions under `<target_vault_path>/Trash`, and empty
/// subdirectories.
pub fn empty_vault_trash(
    target_vault_path: &Path,
    part: TrashPart,
    require_fuse_mount: bool,
) -> Result<TrashStats, String> {
    if require_fuse_mount {
        let _ = verify_active_fuse_mount(target_vault_path, true)?;
    }
    let trash_root = target_vault_path.join("Trash");
    let (files, dirs) = collect_trash_entries(&trash_root);
    // Old versions are not in the index
    let _index_guard = (part == TrashPart::DeletedFiles).then(|| {
        TRASH_INDEX_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    });
    if part == TrashPart::OldVersions {
        keep_versions::forget_attempts(target_vault_path);
    } else {
        // Losing the index only restarts the clock of files that could not be removed
        let _ = std::fs::remove_file(get_trash_index_path(target_vault_path));
    }

    let mut removed_count: u64 = 0;
    let mut removed_bytes: u64 = 0;
    let mut failed_count: u64 = 0;
    for (path, len, _) in files {
        let is_version = kept_version(&trash_root, &path, len).is_some();
        if is_version != (part == TrashPart::OldVersions) {
            continue;
        }
        match std::fs::remove_file(&path) {
            Ok(()) => {
                removed_count += 1;
                removed_bytes = removed_bytes.saturating_add(len);
            }
            // The usual limits were faster
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                warn!("Failed to permanently remove trash file {:?}: {}", path, e);
                failed_count += 1;
            }
        }
    }

    // A sync cycle may just be making a copy in an empty directory for old versions
    let versions_dir = trash_root.join(crate::versions::VERSIONS_DIR);
    for dir in dirs.iter().filter(|dir| !dir.starts_with(&versions_dir)) {
        // Fails for those that are not empty
        let _ = std::fs::remove_dir(dir);
    }

    Ok(TrashStats {
        file_count: removed_count,
        total_bytes: removed_bytes,
        failed_count,
        ..TrashStats::default()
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
    policy: &SyncSafetyPolicy,
    expected_vault_dev: Option<u64>,
    abort_check: &dyn Fn() -> Result<(), String>,
) -> Result<u64, String> {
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

    let now_secs = current_unix_secs();
    let mut deleted_count: u64 = 0;
    let mut kept = Vec::new();
    let files: Vec<_> = files
        .into_iter()
        .filter(|(path, size, _)| {
            if crate::versions::is_abandoned_copy(&trash_root, path, now_secs) {
                match std::fs::remove_file(path) {
                    Ok(()) => deleted_count += 1,
                    Err(e) => warn!("Failed to remove an unproven old version {path:?}: {e}"),
                }
                return false;
            }
            let version = kept_version(&trash_root, path, *size);
            let is_deleted_file = version.is_none();
            kept.extend(version);
            is_deleted_file
        })
        .collect();
    let versions_dir = trash_root.join(crate::versions::VERSIONS_DIR);
    let version_limits = |version: &crate::versions::KeptVersion| {
        policy.version_limits(
            version
                .path
                .strip_prefix(&versions_dir)
                .unwrap_or(&version.path),
        )
    };
    for version in crate::versions::expired(kept, version_limits, now_secs) {
        verify_vault_mount_guard(target_vault_path, expected_vault_dev, abort_check)?;
        match std::fs::remove_file(&version.path) {
            Ok(()) => deleted_count += 1,
            Err(e) => warn!("Failed to purge old version {:?}: {}", version.path, e),
        }
    }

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
    let limits_of =
        |path: &Path| policy.trash_limits(path.strip_prefix(&trash_root).unwrap_or(path));
    let is_expired = |path: &Path, first_seen_secs: u64| {
        let max_age_secs = u64::from(limits_of(path).retention_days) * 86_400;
        max_age_secs > 0 && now_secs.saturating_sub(first_seen_secs) > max_age_secs
    };
    // Without the expired files, which go in any case and must not push out others
    let mut totals: BTreeMap<Option<&FolderKey>, u64> = BTreeMap::new();
    for (path, len, first_seen_secs, _) in &remaining {
        if !is_expired(path, *first_seen_secs) {
            let total = totals.entry(limits_of(path).counted_for).or_default();
            *total = total.saturating_add(*len);
        }
    }
    let mut deleted_from_trash: u64 = 0;

    for (path, len, first_seen_secs, _) in &remaining {
        let limits = limits_of(path);
        let expired = is_expired(path, *first_seen_secs);
        let max_bytes = limits.max_size_mb.saturating_mul(1024 * 1024);
        let total_bytes = totals.entry(limits.counted_for).or_default();
        let over_quota = max_bytes > 0 && *total_bytes > max_bytes;
        if !expired && !over_quota {
            continue;
        }
        verify_vault_mount_guard(target_vault_path, expected_vault_dev, abort_check)?;
        match std::fs::remove_file(path) {
            Ok(()) => {
                deleted_from_trash += 1;
                if !expired {
                    *total_bytes = total_bytes.saturating_sub(*len);
                }
                index.remove(&trash_index_key(&trash_root, path));
            }
            Err(e) => {
                warn!("Failed to purge trash file {:?}: {}", path, e);
            }
        }
    }
    if deleted_from_trash > 0 {
        save_trash_index(target_vault_path, &index);
    }

    // A sync cycle may just be making a copy in an empty directory for old versions
    let versions_dir = trash_root.join(crate::versions::VERSIONS_DIR);
    for dir in dirs.iter().filter(|dir| !dir.starts_with(&versions_dir)) {
        // Fails for those that are not empty
        let _ = std::fs::remove_dir(dir);
    }

    Ok(deleted_count + deleted_from_trash)
}

/// Refreshes the raw cloud mount in the background, at most once per `RAW_REFRESH_INTERVAL`.
/// Files written by this device are visible without it; it only picks up changes from other devices
/// on providers without change polling.
async fn schedule_raw_refresh(rc_addr: &str, rc_user: &str, rc_pass: &str) {
    let now = Instant::now();
    let elapsed = time_since(&LAST_RAW_REFRESH, now);
    if elapsed.is_some_and(|elapsed| elapsed < RAW_REFRESH_INTERVAL) {
        return;
    }
    set_last(&LAST_RAW_REFRESH, Some(now));
    // The first cycle runs right after mounting, when the cache is fresh
    if elapsed.is_some() {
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
/// Reconciles a vault folder without rclone while enforcing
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
        &MountView::default(),
        Instant::now(),
        &mut VaultParents::default(),
        abort_check,
    )
}

/// One synced folder in one sync cycle
struct FolderCycle<'a> {
    /// Nothing in the local folder is created, changed or deleted
    is_upload_only: bool,
    /// The user has not said yet whether the files of others in the vault are wanted here
    is_direction_undecided: bool,
    /// Whether the version that an upload replaces is kept in the vault Trash
    keeps_versions: bool,
    local_root: &'a Path,
    vault_root: &'a Path,
    target_vault_path: &'a Path,
    /// `"home"` or `"custom"`
    vault_scope: &'a str,
    rel_folder: &'a str,
    expected_vault_dev: Option<u64>,
    /// Id of the current rclone run, `None` without rclone
    run: Option<&'a str>,
    /// `None` without rclone
    cloud: Option<&'a mut CloudQuestions>,
    queue: Option<&'a QueueLook>,
    space: &'a DiskSpace,
    read_mounts: ReadMounts<'a>,
    abort_check: &'a dyn Fn() -> Result<(), String>,
    /// `None` in tests of a single folder
    transfers: Option<&'a crate::transfers::TransferReporter>,
    activity: Vec<SyncActivityEntry>,
    found: Findings,
    /// How local directories are listed that the scan has not shown with this name
    listed_dirs: BTreeMap<String, ListedName>,
}

/// What a cycle notes for the user while it works on one folder. All paths are relative to it.
#[derive(Debug, Default)]
struct Findings {
    problems: BTreeMap<String, ProblemCode>,
    skipped: BTreeMap<String, SkipReason>,
    /// Files that still have to be handled, with the size of the local version if there is one
    unfinished: BTreeMap<String, u64>,
    /// Why the whole folder cannot be synced
    folder_problem: Option<FolderProblem>,
}

impl Findings {
    fn into_status(
        mut self,
        folder: &FolderKey,
        files: &BTreeMap<String, ManifestEntry>,
        is_sent: impl Fn(&str, &PendingUpload) -> bool,
    ) -> FolderStatus {
        let mut verifying = Pending::default();
        for (rel_path, entry) in files {
            let Some(pending) = &entry.pending else {
                continue;
            };
            if !self.unfinished.contains_key(rel_path) && is_sent(rel_path, pending) {
                verifying.add(entry.vault.size);
            }
            self.unfinished
                .entry(rel_path.clone())
                .or_insert(entry.vault.size);
        }
        let mut pending = Pending::default();
        for size in self.unfinished.into_values() {
            pending.add(size);
        }
        FolderStatus {
            pending,
            verifying,
            problems: IssueList::new(folder, self.problems),
            skipped: IssueList::new(folder, self.skipped),
            folder_problem: None,
        }
    }
}

impl FolderCycle<'_> {
    /// Fails if the cycle was cancelled or the vault is no longer the one it began with. Called before every
    /// change.
    fn guard(&self) -> Result<(), String> {
        verify_vault_mount_guard(
            self.target_vault_path,
            self.expected_vault_dev,
            self.abort_check,
        )
    }

    fn record(
        &mut self,
        kind: SyncActivityKind,
        rel_path: &str,
        size_bytes: u64,
        detail: Option<String>,
    ) {
        self.activity.push(SyncActivityEntry {
            timestamp_secs: current_unix_secs(),
            kind,
            scope: self.vault_scope.to_string(),
            folder: self.rel_folder.to_string(),
            rel_path: rel_path.to_string(),
            size_bytes,
            detail,
            count: None,
            limit: None,
        });
    }

    fn save_activity(&mut self) {
        let entries = std::mem::take(&mut self.activity);
        if let Err(e) = append_activity_entries(self.target_vault_path, &entries) {
            warn!(
                "Failed to persist {} sync activity entries: {}",
                entries.len(),
                e
            );
        }
    }

    /// Notes and logs a file that could not be handled and stays as it is for the next cycle. `source` is the side
    /// whose file was read. Files that wait for free space are not logged one by one (see `CycleReport`).
    fn warn_failure(&mut self, action: &str, rel_path: &str, e: &std::io::Error, source: ScanSide) {
        match problem_of(e, source) {
            Some(code) => self.note_problem(rel_path, code),
            None => self.note_unfinished(rel_path, 0),
        }
        if cause::<NotEnoughSpace>(e).is_none() {
            warn!(
                "Failed to {} {:?} in '{}': {}",
                action, rel_path, self.rel_folder, e
            );
        }
    }

    fn note_problem(&mut self, rel_path: &str, code: ProblemCode) {
        self.found.problems.insert(rel_path.to_string(), code);
    }

    fn key(&self) -> FolderKey {
        FolderKey::new(self.vault_scope, self.rel_folder)
    }

    /// Records an upload that needs no confirmation, because there is no cloud behind the vault. All others are
    /// recorded when the cloud has the file (see `confirm_uploads`).
    ///
    /// `replaced` is set if a version in the vault was replaced, with what became of it.
    fn record_upload(
        &mut self,
        rel_path: &str,
        uploaded: &ManifestEntry,
        replaced: Option<Option<String>>,
    ) {
        let size = uploaded.vault.size;
        if uploaded.pending.is_none() {
            self.record(SyncActivityKind::Uploaded, rel_path, size, None);
        }
        if let Some(detail) = replaced {
            self.record(SyncActivityKind::ReplacedInVault, rel_path, size, detail);
        }
    }

    fn record_download(&mut self, rel_path: &str, size: u64, is_replacement: bool) {
        self.record(SyncActivityKind::Downloaded, rel_path, size, None);
        if is_replacement {
            self.record(SyncActivityKind::ReplacedLocal, rel_path, size, None);
        }
    }

    /// Tells the window what this cycle is going to do.
    fn report_plan(
        &self,
        decisions: &[(&String, Decision)],
        manifest: &FolderSyncManifest,
        local: &TreeScan,
        vault: &TreeScan,
    ) {
        let Some(transfers) = self.transfers else {
            return;
        };
        let mut uploads = crate::transfers::FileSizes::new();
        let mut downloads = crate::transfers::FileSizes::new();
        for (rel_path, decision) in decisions {
            let size = |scan: &TreeScan| scan.files.get(*rel_path).map_or(0, |file| file.size);
            match decision {
                Decision::Upload | Decision::Conflict => {
                    uploads.insert(rel_path.to_string(), size(local));
                }
                Decision::Download | Decision::ConflictForVault => {
                    downloads.insert(rel_path.to_string(), size(vault));
                }
                Decision::Keep
                | Decision::Hold
                | Decision::SuspiciousEmpty
                | Decision::InSync
                | Decision::TrashLocal
                | Decision::TrashVault
                | Decision::KeepLocal
                | Decision::Forget => {}
            }
        }
        transfers.plan(
            &self.key(),
            uploads,
            pending_sizes(&manifest.files),
            downloads,
        );
    }

    /// Notes a file that is not done yet, with the size that still has to be uploaded.
    fn note_unfinished(&mut self, rel_path: &str, size: u64) {
        let noted = self.found.unfinished.entry(rel_path.to_string());
        let known = noted.or_default();
        *known = (*known).max(size);
    }

    /// Notes why the whole folder cannot be synced, and returns the message.
    fn fail_folder(&mut self, problem: impl Into<FolderProblem>, message: String) -> String {
        self.found.folder_problem = Some(problem.into());
        message
    }

    /// Path of a file relative to the vault root
    fn path_in_vault(&self, rel_path: &str) -> String {
        let path = self.vault_root.join(rel_path);
        path.strip_prefix(self.target_vault_path)
            .unwrap_or(&path)
            .to_string_lossy()
            .to_string()
    }

    /// Copies the local file into the vault. `shown` is what the vault has there now, `replaced` the version
    /// that is confirmed to be in the cloud.
    fn upload(
        &self,
        rel_path: &str,
        local: &FileEntryState,
        shown: Option<&FileEntryState>,
        entry: Option<&ManifestEntry>,
        replaced: Option<VaultVersion>,
    ) -> std::io::Result<ManifestEntry> {
        self.space.check_upload(local.size)?;
        let local_file = self.local_root.join(rel_path);
        let vault_file = self.vault_root.join(rel_path);
        let changes = |forget: bool| {
            let mut changing = CHANGING_FILES
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if forget {
                changing.remove(&local_file)
            } else {
                changing.get(&local_file).copied()
            }
        };
        let failed_cycles = changes(false).unwrap_or(0);
        let mode = if failed_cycles < MAX_CHANGING_CYCLES {
            CopyMode::Source
        } else {
            info!("{local_file:?} changes all the time; it is copied as it is");
            CopyMode::ChangingSource
        };
        let direction = TransferDirection::Upload { entry, mode };
        let copied = transfer_file(&local_file, local, &vault_file, shown, direction);
        if copied.is_ok() {
            changes(true);
        } else if ensure_unchanged(&local_file, Some(local)).is_err() {
            CHANGING_FILES
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .insert(local_file, failed_cycles.saturating_add(1));
        }
        let copied = copied?;
        // The mount may round the date
        let date =
            current_file_state(&vault_file)?.map_or(copied.written.mtime_secs, |s| s.mtime_secs);
        let version = VaultVersion {
            size: copied.written.size,
            mtime_secs: date,
            cloud_mtime_secs: None,
        };
        let origin = VersionOrigin::ThisComputer;
        let mut uploaded = self.synced(rel_path, version, copied.source.mtime_ns, replaced, origin);
        // Without dates nothing would recognise these versions in the cloud
        if let Some(entry) = entry.filter(|_| !self.is_without_dates()) {
            uploaded.follow(entry);
        }
        Ok(uploaded)
    }

    /// Entry for a version that both sides have now
    fn synced(
        &self,
        rel_path: &str,
        version: VaultVersion,
        local_mtime_ns: Option<i64>,
        replaced: Option<VaultVersion>,
        origin: VersionOrigin,
    ) -> ManifestEntry {
        let mut entry = ManifestEntry::synced(version, local_mtime_ns, replaced, self.run, origin);
        if let Some(pending) = &mut entry.pending {
            // Without the path the upload is only asked about while the vault is unlocked
            let raw_path = raw_vault_path(self.target_vault_path, &self.vault_root.join(rel_path));
            pending.raw_path = raw_path.ok().map(|(dir, name)| join_raw_path(&dir, &name));
        }
        if origin.is_this_computer() {
            self.mark_as_own(&mut entry);
        }
        entry
    }

    fn mark_as_own(&self, entry: &mut ManifestEntry) {
        match self.cloud.as_deref() {
            Some(cloud) => mark_as_own(entry, &cloud.mount),
            None => {
                if let Some(pending) = &mut entry.pending {
                    pending.origin = VersionOrigin::ThisComputer;
                }
            }
        }
    }

    /// Returns true if the backend has told that it keeps no dates of files.
    fn is_without_dates(&self) -> bool {
        let dates = self.cloud.as_ref().and_then(|c| c.mount.known_dates());
        dates.is_some_and(|dates| !dates.kept)
    }

    fn is_queued(&self, rel_path: &str) -> bool {
        self.queue
            .is_some_and(|queue| queue.paths.contains(&self.path_in_vault(rel_path)))
    }

    /// Returns true if equal sizes and dates do not prove that both sides have the same version: the date of the
    /// vault file can come from the server, for a file that another computer has written.
    fn must_compare_content(&mut self, rel_path: &str, entry: Option<&ManifestEntry>) -> bool {
        if entry.is_some_and(|entry| !entry.is_unidentified()) || self.is_queued(rel_path) {
            return false;
        }
        let cloud = self.cloud.as_deref_mut();
        // Without an answer `may_read_vault` leaves the file to a later cycle
        cloud.is_some_and(|cloud| cloud.keeps_dates() != Some(true))
    }

    /// Returns false if the mount may show an old content of a file. Without dates and checksums rclone cannot
    /// notice that its cached copy is older than the cloud. The copy goes away soon (see `add_cache_age_args`), and
    /// the file is left to a later cycle and counted until then.
    fn may_read_vault(&mut self, rel_path: &str) -> Result<bool, String> {
        let Some(cloud) = self.cloud.as_deref_mut() else {
            return Ok(true);
        };
        let answer = match cloud.keeps_dates() {
            None => PathCheck::NoAnswer,
            Some(true) => PathCheck::AsExpected,
            // Written on this computer, so what the cache has is the newest version
            Some(false) if self.is_queued(rel_path) => PathCheck::AsExpected,
            Some(false) => {
                let vault_file = self.vault_root.join(rel_path);
                match raw_vault_path(self.target_vault_path, &vault_file) {
                    Ok((dir, name)) => {
                        let cached = self
                            .cloud
                            .as_deref()
                            .and_then(|cloud| cloud.mount.is_cached(&join_raw_path(&dir, &name)));
                        match cached {
                            Some(false) => PathCheck::AsExpected,
                            Some(true) | None => PathCheck::Changed,
                        }
                    }
                    Err(e) => {
                        warn!("Could not find out where the cloud keeps {vault_file:?}: {e}");
                        PathCheck::DirectoryFailed
                    }
                }
            }
        };
        self.note_check(rel_path, answer)
    }

    /// Copies a vault file to the local folder, keeping a replaced local version in the desktop Trash.
    fn download(
        &self,
        rel_path: &str,
        vault: &FileEntryState,
        local: Option<&FileEntryState>,
        entry: Option<&ManifestEntry>,
    ) -> std::io::Result<ManifestEntry> {
        let backup = Backup::Trash(self.target_vault_path);
        self.download_with_backup(rel_path, vault, local, entry, backup)
    }

    fn download_with_backup(
        &self,
        rel_path: &str,
        vault: &FileEntryState,
        local: Option<&FileEntryState>,
        entry: Option<&ManifestEntry>,
        backup: Backup<'_>,
    ) -> std::io::Result<ManifestEntry> {
        if self.is_upload_only {
            // `Decision::for_upload_only` prevents it; this makes sure
            return Err(std::io::Error::other("this folder is only uploaded"));
        }
        let local_file = self.local_root.join(rel_path);
        self.space
            .check(local_file.parent().unwrap_or(self.local_root), vault.size)?;
        if let Some(transfers) = self.transfers {
            transfers.begin_download(&self.key(), rel_path);
        }
        let copied = transfer_file(
            &self.vault_root.join(rel_path),
            vault,
            &local_file,
            local,
            TransferDirection::Download {
                backup,
                space: self.space,
            },
        );
        if let Some(transfers) = self.transfers {
            transfers.end_download(&self.key(), rel_path, copied.is_ok());
        }
        let copied = copied?;
        Ok(self.in_sync(rel_path, vault, &copied.written, entry))
    }

    /// Entry for a file that has the same content on both sides
    fn in_sync(
        &self,
        rel_path: &str,
        vault: &FileEntryState,
        local: &FileEntryState,
        entry: Option<&ManifestEntry>,
    ) -> ManifestEntry {
        let known = entry.filter(|entry| entry.is_vault_unchanged(vault));
        // Then both files were just compared, and the date that is shown belongs to this content
        let was_compared =
            |entry: &&ManifestEntry| entry.is_unidentified() && self.is_without_dates();
        if let Some(entry) = known.filter(|entry| self.is_queued(rel_path) || !was_compared(entry))
        {
            let is_complete = entry.local_mtime_ns == local.mtime_ns;
            if is_complete && !entry.is_from_another_run(self.run) {
                return entry.clone();
            }
            let pending = entry.pending.as_ref();
            let origin = pending.map_or(VersionOrigin::Vault, |pending| pending.origin);
            let version = entry.vault.clone();
            let replaced = pending.and_then(|pending| pending.replaced.clone());
            let mut synced = self.synced(rel_path, version, local.mtime_ns, replaced, origin);
            if let (Some(content), Some(pending)) = (entry.uploaded_content(), &mut synced.pending)
            {
                // The mount may show something else by now
                pending.content = Some(content.clone());
            }
            return synced;
        }
        // Compared only because nothing told it apart. An upload of this computer stays one until the cloud has confirmed
        // it, or its loss would look like a deletion.
        let is_own = known.is_some_and(ManifestEntry::is_only_known_here);
        let origin = if is_own {
            VersionOrigin::ThisComputer
        } else {
            self.origin_in_vault(rel_path)
        };
        let is_date_of_cloud = self.is_without_dates() && !origin.is_this_computer();
        let version = VaultVersion {
            size: vault.size,
            mtime_secs: vault.mtime_secs,
            // The mount shows no other date, except for a file that was just written into the vault here. The cloud
            // then has another one, which leads to a refresh and to one more comparison.
            cloud_mtime_secs: is_date_of_cloud.then_some(vault.mtime_secs),
        };
        let replaced = entry.and_then(ManifestEntry::last_confirmed);
        self.synced(rel_path, version, local.mtime_ns, replaced, origin)
    }

    /// Returns true if the vault shows what this computer has uploaded, with a date that nobody knew. Only for clouds
    /// without dates of their own.
    fn is_own_upload(&self, rel_path: &str, vault: &FileEntryState, entry: &ManifestEntry) -> bool {
        let (Some(uploaded), Some(cloud)) = (entry.uploaded_content(), self.cloud.as_deref())
        else {
            return false;
        };
        let vault_file = self.vault_root.join(rel_path);
        entry.vault.size == vault.size
            && raw_vault_path(self.target_vault_path, &vault_file).is_ok_and(|(dir, name)| {
                let shown = cloud.mount.shown_content(&join_raw_path(&dir, &name));
                shown.is_some_and(|shown| shown == *uploaded)
            })
    }

    /// Where a version comes from that was found in the vault. It may have been written directly into the vault
    /// folder of this computer; then it is still in the upload queue.
    fn origin_in_vault(&self, rel_path: &str) -> VersionOrigin {
        match self.queue {
            Some(queue) if !queue.paths.contains(&self.path_in_vault(rel_path)) => {
                VersionOrigin::Vault
            }
            Some(_) | None => VersionOrigin::ThisComputer,
        }
    }

    /// Asks the cloud whether the vault side of a path may be changed now. `shown` is what the mount has there.
    /// If not, the path is left to the next cycle and counted.
    fn may_change_vault(
        &mut self,
        rel_path: &str,
        shown: Option<&FileEntryState>,
        entry: Option<&ManifestEntry>,
    ) -> Result<bool, String> {
        let known = self.known_uploads(rel_path, entry);
        let shown_version = shown.map(|shown| match entry {
            // It also knows the date that the cloud has given the file
            Some(entry)
                if entry.is_vault_unchanged(shown)
                    && (entry.vault.cloud_mtime_secs.is_some()
                        || entry.uploaded_content().is_some()) =>
            {
                entry.known_version()
            }
            _ => KnownVersion::from(VaultVersion {
                size: shown.size,
                mtime_secs: shown.mtime_secs,
                cloud_mtime_secs: None,
            }),
        });
        self.ask_cloud(
            rel_path,
            &Expected::OneOf {
                nothing: shown.is_none() || known.is_some(),
                folder: shown.is_none() && self.vault_root.join(rel_path).is_dir(),
                empty_file: false,
                versions: shown_version
                    .into_iter()
                    .chain(known.into_iter().flatten())
                    .collect(),
            },
        )
    }

    /// Like `may_change_vault` for a file that the mount shows as empty although it should have content. rclone
    /// may never show the real one, so everything is allowed that nobody else can have written.
    fn may_replace_empty_file(
        &mut self,
        rel_path: &str,
        entry: Option<&ManifestEntry>,
    ) -> Result<bool, String> {
        let expected = Expected::OneOf {
            nothing: true,
            folder: false,
            empty_file: true,
            versions: entry.map_or_else(Vec::new, ManifestEntry::known_versions),
        };
        self.ask_cloud(rel_path, &expected)
    }

    /// Returns what the cloud may have instead of what the mount shows, if an upload to this path was not
    /// confirmed yet.
    fn known_uploads(
        &self,
        rel_path: &str,
        entry: Option<&ManifestEntry>,
    ) -> Option<Vec<KnownVersion>> {
        let is_pending =
            entry.is_some_and(|entry| entry.is_only_known_here() && entry.is_pending_in(self.run));
        (is_pending || self.is_queued(rel_path))
            .then(|| entry.map_or_else(Vec::new, ManifestEntry::known_versions))
    }

    /// Asks the cloud whether a file is really gone from the vault, before the local one is moved to the Trash.
    fn may_trash_local(&mut self, rel_path: &str) -> Result<bool, String> {
        if self.is_upload_only {
            return Ok(false);
        }
        self.ask_cloud(rel_path, &Expected::NoFile)
    }

    fn ask_cloud(&mut self, rel_path: &str, expected: &Expected) -> Result<bool, String> {
        let Some(cloud) = self.cloud.as_deref_mut() else {
            self.guard()?;
            return Ok(true);
        };
        let vault_file = self.vault_root.join(rel_path);
        let answer = cloud.check_path(self.target_vault_path, &vault_file, expected);
        self.note_check(rel_path, answer)
    }

    /// Returns true if the cloud allows a change. Otherwise the path is left to the next cycle and counted.
    fn note_check(&mut self, rel_path: &str, answer: PathCheck) -> Result<bool, String> {
        let presence = self.cloud.as_ref().and_then(|cloud| cloud.vault_presence);
        // Waiting for an answer takes time, and ends if the cycle is cancelled
        self.guard()?;
        if presence == Some(VaultPresence::Missing) {
            return Err(VAULT_MISSING.to_string());
        }
        match answer {
            PathCheck::AsExpected => return Ok(true),
            PathCheck::Changed => self.space.report.borrow_mut().deferred_files += 1,
            PathCheck::NoAnswer => self.space.report.borrow_mut().files_waiting_for_cloud += 1,
            PathCheck::DirectoryFailed => {
                self.space.report.borrow_mut().files_waiting_for_cloud += 1;
                // One problem for all files of the folder
                let (folder, _) = split_raw_path(rel_path);
                self.note_problem(folder, ProblemCode::OtherError);
            }
        }
        Ok(false)
    }

    /// Makes sure that the vault folder still exists in the cloud, if that is asked at all. A mount can show an
    /// empty vault without any error after the folder was deleted or moved there. Fails if it is gone.
    fn check_vault_exists(&mut self) -> Result<(), String> {
        let presence = self.cloud.as_deref_mut().map(CloudQuestions::find_vault);
        self.guard()?;
        match presence {
            Some(VaultPresence::Missing) => Err(VAULT_MISSING.to_string()),
            // Without an answer nothing is deleted, and nothing is written into folders that seem to be empty in
            // the cloud (see `CloudQuestions`)
            Some(VaultPresence::Unknown | VaultPresence::NotUploaded | VaultPresence::Present)
            | None => Ok(()),
        }
    }

    /// Keeps both versions of a file: the local one stays, the one from the vault becomes a conflict copy, or
    /// goes to the vault Trash if it is large. Returns false if the local version is not in the vault yet.
    fn resolve_conflict(
        &mut self,
        rel_path: &str,
        local: &FileEntryState,
        vault: &FileEntryState,
        entry: Option<&ManifestEntry>,
        files: &mut BTreeMap<String, ManifestEntry>,
    ) -> Result<bool, String> {
        let now_secs = current_unix_secs();
        let vault_file = self.vault_root.join(rel_path);
        // The Trash is also the place if the copy must not appear in the local folder
        let is_large = vault.size >= LARGE_CONFLICT_THRESHOLD_BYTES || self.is_upload_only;

        // Without a new entry, the next cycle uploads the local file as an edited or a new one
        if let Some(entry) = entry {
            files.insert(rel_path.to_string(), entry.clone());
        }
        // Both copies have to fit before anything is moved
        let has_room = self.space.check_upload(local.size).and_then(|()| {
            if is_large {
                Ok(())
            } else {
                self.space.check(self.local_root, vault.size)
            }
        });
        if let Err(e) = has_room {
            self.warn_failure("resolve the conflict of", rel_path, &e, ScanSide::Local);
            return Ok(false);
        }
        if !self.may_change_vault(rel_path, Some(vault), entry)? {
            return Ok(false);
        }
        let set_aside =
            self.conflict_path(rel_path, now_secs, is_large)
                .and_then(|(conflict_rel, path)| {
                    path.parent().map_or(Ok(()), std::fs::create_dir_all)?;
                    std::fs::rename(&vault_file, &path)?;
                    Ok((conflict_rel, path))
                });
        let (conflict_rel, set_aside) = match set_aside {
            Ok(set_aside) => set_aside,
            Err(e) => {
                self.warn_failure(
                    "set aside the vault version of",
                    rel_path,
                    &e,
                    ScanSide::Local,
                );
                return Ok(false);
            }
        };

        self.guard()?;
        let mut uploaded_size = None;
        // The local version follows the one that was just set aside, so it needs a later date. Otherwise its computer
        // would take this for a late upload and keep that version once more.
        let latest = [
            Some(vault.mtime_secs),
            entry.map(|entry| entry.vault.mtime_secs),
        ];
        let followed = ManifestEntry {
            vault: VaultVersion {
                size: vault.size,
                mtime_secs: latest.into_iter().flatten().max().unwrap_or_default(),
                cloud_mtime_secs: None,
            },
            // The local file is certainly another version
            local_mtime_ns: Some(i64::MIN),
            pending: None,
        };
        // Nothing is at this path in the vault any more, so nothing is replaced
        match self.upload(rel_path, local, None, Some(&followed), None) {
            Ok(new_entry) => {
                uploaded_size = Some(new_entry.vault.size);
                files.insert(rel_path.to_string(), new_entry);
            }
            Err(e) => self.warn_failure(
                "upload the local side of the conflict",
                rel_path,
                &e,
                ScanSide::Local,
            ),
        }

        let mut downloaded_size = None;
        if !is_large {
            let copied = current_file_state(&set_aside).and_then(|moved| {
                // The size seen by the scan; only the date may have changed with the move
                let scanned = FileEntryState {
                    size: vault.size,
                    ..moved.unwrap_or_default().in_seconds()
                };
                self.download(&conflict_rel, &scanned, None, None)
            });
            match copied {
                Ok(mut new_entry) => {
                    // This computer has given it the name, and nobody else may have seen that yet
                    self.mark_as_own(&mut new_entry);
                    downloaded_size = Some(new_entry.vault.size);
                    files.insert(conflict_rel.clone(), new_entry);
                }
                Err(e) => {
                    let source = ScanSide::Vault;
                    self.warn_failure("download the conflict copy", &conflict_rel, &e, source);
                }
            }
        }
        if let Some(size) = uploaded_size.or(downloaded_size) {
            self.record(
                SyncActivityKind::Conflict,
                rel_path,
                size,
                Some(conflict_rel),
            );
        }
        Ok(uploaded_size.is_some())
    }

    /// Keeps both versions of a file: the one from the vault becomes the main file, the local one a conflict copy
    /// on both sides. Returns
    /// false if nothing was changed.
    fn resolve_conflict_for_vault(
        &mut self,
        rel_path: &str,
        local: &FileEntryState,
        vault: &FileEntryState,
        entry: Option<&ManifestEntry>,
        files: &mut BTreeMap<String, ManifestEntry>,
    ) -> Result<bool, String> {
        if let Some(entry) = entry {
            files.insert(rel_path.to_string(), entry.clone());
        }
        let has_room = self
            .space
            .check_upload(local.size)
            .and_then(|()| self.space.check(self.local_root, vault.size));
        if let Err(e) = has_room {
            self.warn_failure("resolve the conflict of", rel_path, &e, ScanSide::Local);
            return Ok(false);
        }
        if !self.may_change_vault(rel_path, Some(vault), entry)? {
            return Ok(false);
        }
        let kept = self
            .free_conflict_name(rel_path, current_unix_secs())
            .and_then(|conflict_rel| {
                let backup = Backup::ConflictCopy(&self.local_root.join(&conflict_rel));
                let downloaded =
                    self.download_with_backup(rel_path, vault, Some(local), entry, backup)?;
                Ok((conflict_rel, downloaded))
            });
        let (conflict_rel, downloaded) = match kept {
            Ok(kept) => kept,
            Err(e) => {
                self.warn_failure(
                    "download the vault version of",
                    rel_path,
                    &e,
                    ScanSide::Vault,
                );
                return Ok(false);
            }
        };
        let size = downloaded.vault.size;
        files.insert(rel_path.to_string(), downloaded);

        self.guard()?;
        // If this fails, the next cycle uploads the copy like any new file
        let uploaded = current_file_state(&self.local_root.join(&conflict_rel))
            .and_then(|copy| copy.ok_or_else(|| std::io::ErrorKind::NotFound.into()))
            .and_then(|copy| self.upload(&conflict_rel, &copy, None, None, None));
        match uploaded {
            Ok(new_entry) => {
                files.insert(conflict_rel.clone(), new_entry);
            }
            Err(e) => {
                self.note_unfinished(&conflict_rel, local.size);
                self.warn_failure(
                    "upload the conflict copy",
                    &conflict_rel,
                    &e,
                    ScanSide::Local,
                );
            }
        }
        let kind = SyncActivityKind::Conflict;
        self.record(kind, rel_path, size, Some(conflict_rel));
        Ok(true)
    }

    /// Finds a name for a conflict copy beside the file that is free on both sides, and in the cloud as far as that
    /// was just asked.
    fn free_conflict_name(&self, rel_path: &str, now_secs: u64) -> std::io::Result<String> {
        let tag = computer_tag(self.target_vault_path);
        find_unique_conflict_rel_path(rel_path, now_secs, &tag, |candidate| {
            let vault_file = self.vault_root.join(candidate);
            let is_in_cloud = match &self.cloud {
                Some(cloud) => {
                    let (raw_dir, raw_name) = raw_vault_path(self.target_vault_path, &vault_file)?;
                    cloud.has_listed(&raw_dir, &raw_name)
                }
                None => false,
            };
            Ok(!is_in_cloud
                && is_free_path(&vault_file)?
                && is_free_path(&self.local_root.join(candidate))?)
        })
    }

    /// Finds a free path for the vault version of a file in conflict: beside the file, or in the vault Trash if
    /// it is large. Returns it with the name of the conflict copy relative to the folder.
    fn conflict_path(
        &self,
        rel_path: &str,
        now_secs: u64,
        is_large: bool,
    ) -> std::io::Result<(String, PathBuf)> {
        if !is_large {
            let conflict_rel = self.free_conflict_name(rel_path, now_secs)?;
            let path = self.vault_root.join(&conflict_rel);
            return Ok((conflict_rel, path));
        }
        let trash_dir = vault_trash_dir(
            self.target_vault_path,
            self.vault_scope,
            self.rel_folder,
            Path::new(rel_path).parent().unwrap_or(Path::new("")),
        )?;
        let path_in_trash = |candidate: &str| {
            let name = Path::new(candidate).file_name().unwrap_or_default();
            trash_dir.join(name)
        };
        let tag = computer_tag(self.target_vault_path);
        let conflict_rel = find_unique_conflict_rel_path(rel_path, now_secs, &tag, |candidate| {
            is_free_path(&path_in_trash(candidate))
        })?;
        let path = path_in_trash(&conflict_rel);
        Ok((conflict_rel, path))
    }

    /// Returns true if a vault path cannot be used for a file: a folder that holds anything is there, or a file is
    /// where the folder of this one should be.
    fn is_vault_path_in_use(&self, rel_path: &str, vault_scan: &TreeScan) -> bool {
        has_file_above(self.vault_root, rel_path, vault_scan)
            || (vault_scan.dirs.contains(rel_path) && !vault_scan.is_empty_tree(rel_path))
    }

    /// Asks the cloud whether the empty vault folder at this path, which has to make room for a file, is empty there
    /// as well.
    fn may_remove_vault_dirs(
        &mut self,
        rel_path: &str,
        vault_scan: &TreeScan,
    ) -> Result<bool, String> {
        let dirs = vault_scan.dirs.iter();
        for dir in dirs.filter(|dir| is_at_or_below(dir, rel_path)) {
            let Some(cloud) = self.cloud.as_deref_mut() else {
                return Ok(true);
            };
            let answer =
                cloud.check_empty_folder(self.target_vault_path, &self.vault_root.join(dir));
            if !self.note_check(rel_path, answer)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Makes room for a file in the vault where an empty folder is. Returns false if the path is still in use.
    fn clear_vault_path(&self, rel_path: &str, vault_scan: &TreeScan) -> Result<bool, String> {
        if !vault_scan.dirs.contains(rel_path) {
            return Ok(true);
        }
        self.guard()?;
        // From the bottom. mycloud-fuse refuses to remove a folder that holds any user data.
        let dirs = vault_scan
            .dirs
            .iter()
            .rev()
            .filter(|dir| is_at_or_below(dir, rel_path));
        for dir in dirs {
            if let Err(e) = std::fs::remove_dir(self.vault_root.join(dir)) {
                info!(
                    "Vault folder {:?} in '{}' is not removed: {}",
                    dir, self.rel_folder, e
                );
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Finds the folder of a local path in the scan, which may have it with a similar name.
    fn find_folder(&mut self, rel_path: &str, local_scan: &TreeScan) -> FoundFolder {
        let (folder, _) = split_raw_path(rel_path);
        let mut found = FoundFolder {
            path: String::new(),
            is_other: false,
            last: ListedName::Exact,
        };
        for name in folder.split('/').filter(|name| !name.is_empty()) {
            let path = join_raw_path(&found.path, name);
            if local_scan.dirs.contains(&path) {
                found.path = path;
                continue;
            }
            let known = self.listed_dirs.get(&path).cloned();
            let listed = known.unwrap_or_else(|| ListedName::of(&self.local_root.join(&path)));
            self.listed_dirs.insert(path, listed.clone());
            match listed {
                ListedName::Similar(other) => {
                    found.path = join_raw_path(&found.path, &other);
                    found.is_other = true;
                }
                ListedName::Missing | ListedName::Exact | ListedName::Unknown => {
                    found.last = listed;
                    break;
                }
            }
        }
        found
    }

    /// Returns true if a local path belongs to another file or folder with a similar name, or if that is not known.
    fn is_taken_by_similar_name(&mut self, rel_path: &str, local_scan: &TreeScan) -> bool {
        let folder = self.find_folder(rel_path, local_scan);
        folder.is_other
            || folder.last == ListedName::Unknown
            || matches!(
                ListedName::of(&self.local_root.join(rel_path)),
                ListedName::Similar(_) | ListedName::Unknown
            )
    }

    /// Returns true if a file that the scan does not have is really gone. An error never proves that.
    fn is_local_absence_proven(&mut self, rel_path: &str, local_scan: &TreeScan) -> bool {
        let folder = self.find_folder(rel_path, local_scan);
        let (_, name) = split_raw_path(rel_path);
        if folder.last == ListedName::Unknown
            || local_scan.is_unknown(&join_raw_path(&folder.path, name))
        {
            return false;
        }
        let local_file = self.local_root.join(rel_path);
        match current_file_state(&local_file) {
            Ok(None) => true,
            // On some file systems `a` finds `A`, which is another file of the scan
            Ok(Some(_)) => {
                folder.is_other || matches!(ListedName::of(&local_file), ListedName::Similar(_))
            }
            Err(_) => false,
        }
    }

    /// Like `clear_vault_path` for the local side, where a folder has to be completely empty: also files that
    /// are not synced stay.
    fn clear_local_path(&self, rel_path: &str, local_scan: &TreeScan) -> Result<bool, String> {
        if has_file_above(self.local_root, rel_path, local_scan) {
            return Ok(false);
        }
        if !local_scan.dirs.contains(rel_path) {
            return Ok(true);
        }
        self.guard()?;
        let mut dirs = Vec::new();
        let is_empty = collect_empty_dirs(&self.local_root.join(rel_path), &mut dirs);
        let removed = is_empty.and_then(|is_empty| {
            if is_empty {
                dirs.iter().try_for_each(std::fs::remove_dir)?;
            }
            Ok(is_empty)
        });
        Ok(removed.unwrap_or(false))
    }

    /// Watches a vault file that is empty although it should have content, and replaces it by the local one
    /// when it has stayed like this for long enough. Returns the manifest entry and the record to keep.
    fn handle_empty_vault_file(
        &mut self,
        rel_path: &str,
        local: Option<&FileEntryState>,
        entry: Option<&ManifestEntry>,
        seen_before: Option<&SuspiciousFile>,
        now: Instant,
    ) -> Result<(Option<ManifestEntry>, Option<SuspiciousFile>), String> {
        self.guard()?;
        let kept = entry.cloned();
        let vault_file = self.vault_root.join(rel_path);
        let observed = match EmptyFileDate::observe(&vault_file) {
            Ok(Some(date)) => {
                let since = seen_before
                    .filter(|file| {
                        file.date == date
                            && now.saturating_duration_since(file.last_seen)
                                <= SUSPICIOUS_FILE_MAX_GAP
                    })
                    .map_or(now, |file| file.since);
                SuspiciousFile {
                    date,
                    since,
                    last_seen: now,
                }
            }
            // It has changed since the scan
            Ok(None) => return Ok((kept, None)),
            Err(e) => {
                warn!("Could not inspect vault file {:?}: {}", rel_path, e);
                self.note_problem(rel_path, ProblemCode::OtherError);
                return Ok((kept, None));
            }
        };
        // The user has filled a file that was synced as empty. The vault copy may have content that is not
        // shown, but moving it to the Trash keeps that. Only a date that follows the clock needs the
        // delay: then rclone does not know the cloud copy and would not move it.
        let was_empty = entry.is_some_and(|entry| entry.vault.size == 0);
        let is_due = now.saturating_duration_since(observed.since) >= EMPTY_FILE_HEAL_DELAY
            || (was_empty && observed.date != EmptyFileDate::FollowsClock);
        if !is_due {
            warn!(
                "Vault copy of {:?} in '{}' is unexpectedly empty; leaving both sides untouched this cycle",
                rel_path, self.rel_folder
            );
            return Ok((kept, Some(observed)));
        }
        let unmarked = entry.filter(|entry| !was_empty && !entry.is_lost(self.run));
        if let (Some(_), Some(entry)) = (local, unmarked) {
            // If the replacement stops halfway, the missing vault copy must not be taken for a deletion. The
            // mark must be saved first, so the move waits for the next cycle.
            let marked = ManifestEntry {
                pending: Some(PendingUpload {
                    run: None,
                    since_secs: current_unix_secs(),
                    replaced: entry.last_confirmed(),
                    ..PendingUpload::default()
                }),
                ..entry.clone()
            };
            return Ok((Some(marked), Some(observed)));
        }

        let has_room = local.map_or(Ok(()), |local| self.space.check_upload(local.size));
        if let Err(e) = has_room {
            self.warn_failure(
                "replace the empty vault copy of",
                rel_path,
                &e,
                ScanSide::Local,
            );
            return Ok((kept, Some(observed)));
        }
        if !self.may_replace_empty_file(rel_path, entry)? {
            return Ok((kept, Some(observed)));
        }
        if let Err(e) = move_vault_file_to_trash_in_scope(
            self.target_vault_path,
            self.vault_scope,
            self.rel_folder,
            rel_path,
        ) {
            self.warn_failure(
                "trash the empty vault copy of",
                rel_path,
                &e,
                ScanSide::Vault,
            );
            return Ok((kept, Some(observed)));
        }
        info!(
            "Moved the empty vault copy of {:?} in '{}' to the Trash",
            rel_path, self.rel_folder
        );
        self.record(SyncActivityKind::Trashed, rel_path, 0, None);
        // A new empty copy at this path would have to wait again
        let Some(local) = local else {
            // Deleted locally, and now in the vault as well
            return Ok((None, None));
        };
        match self.upload(rel_path, local, None, entry, None) {
            Ok(new_entry) => {
                self.record_upload(rel_path, &new_entry, None);
                Ok((Some(new_entry), None))
            }
            Err(e) => {
                // No entry, a marked one or that of an empty file: the next cycle uploads it
                self.warn_failure(
                    "replace the empty vault copy of",
                    rel_path,
                    &e,
                    ScanSide::Local,
                );
                Ok((kept, None))
            }
        }
    }
}

#[cfg(test)]
/// Reconciles one folder with unlimited space, without a look at what kind of folder it is.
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
    mount: &MountView,
    now: Instant,
    vault_parents: &mut VaultParents,
    abort_check: &dyn Fn() -> Result<(), String>,
) -> Result<FolderSyncManifest, String> {
    let mut cycle = FolderCycle {
        is_upload_only: false,
        is_direction_undecided: false,
        keeps_versions: false,
        local_root,
        vault_root,
        target_vault_path,
        vault_scope,
        rel_folder,
        expected_vault_dev,
        run: mount.run.as_deref(),
        cloud: None,
        queue: None,
        space: &DiskSpace::new(None),
        read_mounts: &MountPoints::read,
        abort_check,
        transfers: None,
        activity: Vec::new(),
        found: Findings::default(),
        listed_dirs: BTreeMap::new(),
    };
    let reconciled = reconcile(
        &mut cycle,
        &LocalFolder::default(),
        sync_hidden.into(),
        manifest,
        max_delete_threshold,
        mount,
        now,
        vault_parents,
    )?;
    reconciled.ended.map(|()| reconciled.manifest)
}

/// Result of `reconcile`
struct Reconciled {
    manifest: FolderSyncManifest,
    /// The error that has ended the cycle early. The manifest then has the entries of the files that were reached,
    /// and the old ones of all others.
    ended: Result<(), String>,
}

/// Reconciles differences between a local folder and a scoped vault folder (`"home"` or `"custom"`),
/// routing deletions and large conflicts into `<target_vault_path>/Trash/<vault_scope>/<rel_folder>/...`.
///
/// `now` is the time used to measure how long a file has been suspicious or left over. Fails if nothing was done.
#[allow(clippy::too_many_arguments)]
fn reconcile(
    cycle: &mut FolderCycle<'_>,
    folder: &LocalFolder,
    filter: NameFilter<'_>,
    manifest: &FolderSyncManifest,
    max_delete_threshold: u32,
    mount: &MountView,
    now: Instant,
    vault_parents: &mut VaultParents,
) -> Result<Reconciled, String> {
    let FolderCycle {
        local_root,
        vault_root,
        target_vault_path,
        vault_scope,
        rel_folder,
        ..
    } = *cycle;
    if vault_scope == "custom" {
        match std::fs::symlink_metadata(local_root) {
            Ok(meta) if !meta.is_symlink() && meta.is_dir() => {}
            _ => {
                let message = format!(
                    "Custom sync folder {:?} is currently unavailable",
                    local_root
                );
                return Err(cycle.fail_folder(ProblemCode::FolderMissing, message));
            }
        }
    } else {
        std::fs::create_dir_all(local_root).map_err(|e| {
            let message = format!("Failed to create local directory {:?}: {}", local_root, e);
            cycle.fail_folder(ProblemCode::WriteError, message)
        })?;
    }
    cycle.guard()?;
    // Nothing is deleted while the leftover uploads are unknown, and listing more than needed is harmful then
    let undecryptable_parents = if mount.is_leftover_known() {
        vault_parents.count_undecryptable(target_vault_path, vault_root)
    } else {
        0
    };
    std::fs::create_dir_all(vault_root).map_err(|e| {
        let message = format!("Failed to create vault directory {:?}: {}", vault_root, e);
        cycle.fail_folder(ProblemCode::WriteError, message)
    })?;

    let mut local_scan = scan_tree(local_root, filter).map_err(|e| {
        let message = format!("Failed to scan local folder {:?}: {}", local_root, e);
        cycle.fail_folder(ProblemCode::ReadError, message)
    })?;
    let current_folder = match &folder.identity {
        Some(before) => Some(still_same_folder(cycle, before)?),
        None => None,
    };
    for path in &local_scan.incomplete {
        cycle.note_problem(path, ProblemCode::ReadError);
    }
    for mount_point in &folder.unmounted {
        cycle.note_problem(mount_point, ProblemCode::DiskMissing);
    }
    // Their files are not deleted, only out of reach
    local_scan
        .incomplete
        .extend(folder.unmounted.iter().cloned());
    cycle.guard()?;
    let mut vault_scan = scan_vault_tree(vault_root, filter)
        .map_err(|e| format!("Failed to scan vault folder {:?}: {}", vault_root, e))?;
    if !local_scan.incomplete.is_empty() || !vault_scan.incomplete.is_empty() {
        warn!(
            "{} local and {} vault paths in '{}' could not be read; leaving them untouched this cycle",
            local_scan.incomplete.len(),
            vault_scan.incomplete.len(),
            rel_folder
        );
    }
    let undecryptable_dirs = vault_scan.undecryptable.len() + undecryptable_parents;
    if undecryptable_dirs > 0 {
        warn!(
            "{} vault directories in or above '{}' hold names that cannot be decrypted; files missing there \
             are not treated as deleted",
            undecryptable_dirs, rel_folder
        );
    }
    if undecryptable_parents > 0 {
        // Then no absence in the whole folder proves anything
        vault_scan.undecryptable.insert(String::new());
    }
    for path in &vault_scan.incomplete {
        let problems = &mut cycle.found.problems;
        problems
            .entry(path.clone())
            .or_insert(ProblemCode::OtherError);
    }
    for dir in &vault_scan.undecryptable {
        cycle.note_problem(dir, ProblemCode::UnreadableNames);
    }
    let skipped = [&mut local_scan.skipped, &mut vault_scan.skipped];
    cycle.found.skipped = skipped.into_iter().flat_map(std::mem::take).collect();
    let own_copies = std::mem::take(&mut local_scan.own_copies);
    clean_own_copies(cycle, local_root, own_copies, now, true)?;
    let own_copies = std::mem::take(&mut vault_scan.own_copies);
    let is_vault_known = mount.is_leftover_known();
    clean_own_copies(cycle, vault_root, own_copies, now, is_vault_known)?;

    let moved = moves::repeat_moves(cycle, mount, manifest, &local_scan, &mut vault_scan)?;
    let manifest = moved.as_ref().unwrap_or(manifest);

    let now_secs = current_unix_secs() as i64;
    let all_paths: BTreeSet<&String> = local_scan
        .files
        .keys()
        .chain(vault_scan.files.keys())
        .chain(manifest.files.keys())
        .collect();
    let decisions: Vec<(&String, Decision)> = all_paths
        .into_iter()
        .map(|rel_path| {
            let local = local_scan.files.get(rel_path);
            let vault = vault_scan.files.get(rel_path);
            let entry = manifest.files.get(rel_path);
            // The vault copy may be one of the names that cannot be decrypted. Only a local edit is uploaded, or
            // an upload of our own that never arrived: mycloud-fuse repairs the names when it is written again.
            let is_absence_unproven = vault.is_none()
                && vault_scan.is_absence_unproven(rel_path)
                && entry.is_some_and(|entry| {
                    local.is_none_or(|local| {
                        entry.is_local_unchanged(local) && !entry.is_lost(cycle.run)
                    })
                });
            let is_unknown = local_scan.is_unknown(rel_path) || vault_scan.is_unknown(rel_path);
            let decision = if is_unknown || is_absence_unproven {
                Decision::Keep
            } else if mount.is_held(&cycle.path_in_vault(rel_path), entry)
                && !is_upload_while_held(local, vault, entry)
            {
                match (local, vault) {
                    // Without an entry nobody would tell the user that the upload is not finished
                    (Some(local), Some(vault))
                        if entry.is_some_and(|entry| entry.is_local_unchanged(local))
                            && same_version(local, vault) =>
                    {
                        Decision::Keep
                    }
                    _ => Decision::Hold,
                }
            } else if vault.is_some_and(|vault| is_suspicious_empty_vault_file(local, vault, entry))
            {
                Decision::SuspiciousEmpty
            } else {
                match (decide(local, vault, entry, cycle.run), vault, entry) {
                    // The cloud has given our own upload another date, and the file was deleted here meanwhile
                    (Decision::Download, Some(vault), Some(entry))
                        if local.is_none() && cycle.is_own_upload(rel_path, vault, entry) =>
                    {
                        Decision::TrashVault
                    }
                    (Decision::Download, Some(vault), Some(entry))
                        if local.is_some() && entry.is_overwritten_by_older(vault, now_secs) =>
                    {
                        Decision::ConflictForVault
                    }
                    (decision, _, _) => decision,
                }
            };
            let decision = if cycle.is_upload_only {
                match decision.for_upload_only(local.is_some()) {
                    // The local version would replace one that may still be wanted
                    Decision::Conflict if cycle.is_direction_undecided && entry.is_none() => {
                        Decision::KeepLocal
                    }
                    decision => decision,
                }
            } else {
                decision
            };
            (rel_path, decision)
        })
        .collect();

    if (vault_scan.files.is_empty() && !manifest.files.is_empty())
        || decisions.iter().any(|(rel_path, decision)| match decision {
            Decision::TrashLocal => true,
            // Deleted by somebody else, or the vault is gone
            Decision::Upload => {
                cycle.is_upload_only
                    && manifest.files.contains_key(*rel_path)
                    && !vault_scan.files.contains_key(*rel_path)
            }
            _ => false,
        })
    {
        cycle.check_vault_exists()?;
    }
    cycle.report_plan(&decisions, manifest, &local_scan, &vault_scan);
    if mount.is_leftover_known() {
        let planned_deletions =
            count_real_deletions(&decisions, manifest, &local_scan, &vault_scan);
        check_deletion_limit(cycle, planned_deletions, max_delete_threshold)?;
    }

    let replacing: Vec<_> = decisions
        .iter()
        .filter(|(_, decision)| *decision == Decision::Upload)
        .filter_map(|(rel_path, _)| {
            let shown = vault_scan.files.get(*rel_path)?;
            Some((*rel_path, shown, manifest.files.get(*rel_path)?))
        })
        .collect();
    let old_versions = keep_versions::keep_old_versions(cycle, &replacing)?;

    let previously_suspicious = SUSPICIOUS_FILES
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(vault_root)
        .cloned()
        .unwrap_or_default();
    // Files that are not suspicious in this cycle are left out, which restarts their time
    let mut suspicious = SuspiciousFiles::new();
    let mut held_count = 0usize;
    let mut blocked = BTreeSet::new();
    let mut new_manifest = FolderSyncManifest {
        version: manifest.version,
        local_root: manifest.local_root.clone(),
        folder: current_folder.map(|mut current| {
            // Still to be protected in the next cycle
            current.nested_mounts.extend(folder.unmounted.clone());
            current.nested_mounts.sort();
            current
        }),
        files: BTreeMap::new(),
        inodes: BTreeMap::new(),
        folders: manifest.folders.clone(),
    };
    let files = &mut new_manifest.files;

    let mut reached = 0;
    let mut execute = |rel_path: &String, decision: Decision| -> Result<(), String> {
        match decision {
            // Nothing is written, so it does not matter which vault is mounted
            Decision::Keep
            | Decision::KeepLocal
            | Decision::Hold
            | Decision::Forget
            | Decision::InSync => {
                (cycle.abort_check)()?;
            }
            Decision::SuspiciousEmpty
            | Decision::Upload
            | Decision::Download
            | Decision::TrashLocal
            | Decision::TrashVault
            | Decision::Conflict
            | Decision::ConflictForVault => cycle.guard()?,
        }
        let local_opt = local_scan.files.get(rel_path);
        let vault_opt = vault_scan.files.get(rel_path);
        let entry = manifest.files.get(rel_path);
        let local_file = local_root.join(rel_path);
        let vault_file = vault_root.join(rel_path);

        // A missing entry only counts as deleted if a direct lookup confirms it. Read errors, timeouts
        // and files the listing left out keep their manifest entry and are retried next cycle.
        let is_unconfirmed = entry.is_some()
            && ((local_opt.is_none() && !cycle.is_local_absence_proven(rel_path, &local_scan))
                || (vault_opt.is_none() && !matches!(current_file_state(&vault_file), Ok(None))));
        // Every failure below leaves the file as it is for the next cycle
        let mut new_entry = entry.cloned();
        let mut is_finished = match decision {
            Decision::Keep | Decision::KeepLocal => true,
            _ if is_unconfirmed => false,
            // A download that fails is a problem, but the cloud has the file
            Decision::Forget | Decision::InSync | Decision::Download => true,
            Decision::Hold
            | Decision::SuspiciousEmpty
            | Decision::Upload
            | Decision::TrashLocal
            | Decision::TrashVault
            | Decision::Conflict
            | Decision::ConflictForVault => false,
        };
        let decision = if is_unconfirmed {
            Decision::Keep
        } else {
            decision
        };

        match (decision, local_opt, vault_opt) {
            (Decision::Keep, _, _) => {}
            (Decision::KeepLocal, _, _) => {
                // The recorded version is not in the vault any more, so the cloud cannot confirm it
                if let Some(entry) = &mut new_entry {
                    entry.pending = None;
                }
            }
            (Decision::Hold, _, _) => held_count += 1,
            (Decision::Forget, _, _) => new_entry = None,
            (Decision::SuspiciousEmpty, local, _) => {
                let seen_before = previously_suspicious.get(rel_path);
                let (kept, observed) =
                    cycle.handle_empty_vault_file(rel_path, local, entry, seen_before, now)?;
                is_finished = observed.is_none() && kept.as_ref() != entry;
                new_entry = kept;
                if let Some(file) = observed {
                    suspicious.insert(rel_path.clone(), file);
                }
            }
            (Decision::InSync, Some(local), Some(vault))
                // A file that is new on both sides of a folder that was synced before is rare, and equal sizes and dates
                // can be chance. For the first merge of a folder the comparison would download everything.
                if (entry.is_some() || manifest.files.is_empty())
                    && !cycle.must_compare_content(rel_path, entry) =>
            {
                new_entry = Some(cycle.in_sync(rel_path, vault, local, entry));
            }
            (
                Decision::InSync
                | Decision::Download
                | Decision::Conflict
                | Decision::ConflictForVault,
                Some(_),
                Some(_),
            ) if !cycle.may_read_vault(rel_path)? => is_finished = false,
            (
                Decision::InSync
                | Decision::Download
                | Decision::Conflict
                | Decision::ConflictForVault,
                Some(local),
                Some(vault),
            ) => match is_identical_file(&local_file, &vault_file, local, vault) {
                Ok(true) => {
                    new_entry = Some(cycle.in_sync(rel_path, vault, local, entry));
                    is_finished = true;
                }
                Ok(false)
                    if matches!(
                        decision,
                        Decision::InSync | Decision::Conflict | Decision::ConflictForVault
                    ) =>
                {
                    // With `InSync` only size and date are the same, and nobody knows which version is newer
                    let is_resolved = if decision == Decision::ConflictForVault {
                        cycle.resolve_conflict_for_vault(rel_path, local, vault, entry, files)?
                    } else {
                        cycle.resolve_conflict(rel_path, local, vault, entry, files)?
                    };
                    if !is_resolved {
                        cycle.note_unfinished(rel_path, local.size);
                    }
                    // The entries are already there
                    return Ok(());
                }
                Ok(false) => match cycle.download(rel_path, vault, Some(local), entry) {
                    Ok(downloaded) => {
                        cycle.record_download(rel_path, downloaded.vault.size, true);
                        new_entry = Some(downloaded);
                    }
                    Err(e) => cycle.warn_failure("download", rel_path, &e, ScanSide::Vault),
                },
                Err(e) => {
                    let is_local = File::open(&local_file).is_err();
                    let source = if is_local {
                        ScanSide::Local
                    } else {
                        ScanSide::Vault
                    };
                    let e = if cause::<ChangedDuringSync>(&e).is_some() {
                        e
                    } else {
                        cannot_read(e)
                    };
                    cycle.warn_failure("compare both copies of", rel_path, &e, source);
                }
            },
            (Decision::Download, None, Some(vault)) => {
                if entry.is_none()
                    && is_conflict_file(rel_path)
                    && vault.size >= LARGE_CONFLICT_THRESHOLD_BYTES
                {
                    info!(
                        "Skipping download of large conflict file from vault: {:?}",
                        rel_path
                    );
                } else if cycle.is_taken_by_similar_name(rel_path, &local_scan)
                    || !cycle.clear_local_path(rel_path, &local_scan)?
                {
                    blocked.insert(rel_path.clone());
                    is_finished = false;
                } else if !cycle.may_read_vault(rel_path)? {
                    is_finished = false;
                } else {
                    match cycle.download(rel_path, vault, None, entry) {
                        Ok(downloaded) => {
                            cycle.record_download(rel_path, downloaded.vault.size, false);
                            new_entry = Some(downloaded);
                        }
                        Err(e) => cycle.warn_failure("download", rel_path, &e, ScanSide::Vault),
                    }
                }
            }
            (Decision::Upload, Some(_), None)
                if cycle.is_vault_path_in_use(rel_path, &vault_scan) =>
            {
                blocked.insert(rel_path.clone());
            }
            (Decision::Upload, Some(local), shown) => 'upload: {
                let old_version = old_versions.get(rel_path).copied();
                if old_version == Some(OldVersion::Postponed) {
                    cycle.space.report.borrow_mut().deferred_files += 1;
                    break 'upload;
                }
                if let Err(e) = cycle.space.check_upload(local.size) {
                    cycle.note_unfinished(rel_path, local.size);
                    cycle.warn_failure("upload", rel_path, &e, ScanSide::Local);
                    break 'upload;
                }
                if !cycle.may_change_vault(rel_path, shown, entry)? {
                    break 'upload;
                }
                if shown.is_none() && !cycle.may_remove_vault_dirs(rel_path, &vault_scan)? {
                    break 'upload;
                }
                if shown.is_none() && !cycle.clear_vault_path(rel_path, &vault_scan)? {
                    blocked.insert(rel_path.clone());
                    break 'upload;
                }
                let replaced = entry
                    .filter(|entry| shown.is_some() || entry.pending.is_some())
                    .and_then(ManifestEntry::last_confirmed);
                match cycle.upload(rel_path, local, shown, entry, replaced) {
                    Ok(uploaded) => {
                        let kept = (old_version == Some(OldVersion::Kept))
                            .then(|| keep_versions::DETAIL_KEPT.to_string());
                        cycle.record_upload(rel_path, &uploaded, shown.map(|_| kept));
                        new_entry = Some(uploaded);
                        is_finished = true;
                    }
                    Err(e) => {
                        cycle.note_unfinished(rel_path, local.size);
                        cycle.warn_failure("upload", rel_path, &e, ScanSide::Local);
                    }
                }
            }
            (Decision::TrashLocal, Some(local), _) if cycle.may_trash_local(rel_path)? => {
                let trashed = ensure_unchanged(&local_file, Some(local))
                    .and_then(|()| local_trash_root(target_vault_path))
                    .and_then(|trash| move_local_file_to_trash(&local_file, &trash, cycle.space));
                match trashed {
                    Ok(()) => {
                        cycle.record(SyncActivityKind::DeletedLocal, rel_path, local.size, None);
                        new_entry = None;
                        is_finished = true;
                    }
                    Err(e) => {
                        cycle.warn_failure("move to the Trash", rel_path, &e, ScanSide::Local);
                    }
                }
            }
            (Decision::TrashVault, _, Some(vault))
                if cycle.may_change_vault(rel_path, Some(vault), entry)? =>
            {
                match move_vault_file_to_trash_in_scope(
                    target_vault_path,
                    vault_scope,
                    rel_folder,
                    rel_path,
                ) {
                    Ok(()) => {
                        cycle.record(SyncActivityKind::Trashed, rel_path, vault.size, None);
                        new_entry = None;
                        is_finished = true;
                    }
                    Err(e) => {
                        let source = ScanSide::Vault;
                        cycle.warn_failure("move to the vault Trash", rel_path, &e, source);
                    }
                }
            }
            // The cloud does not allow the deletion now. Otherwise `decide` returns these only for files that
            // exist on the sides named above.
            (
                Decision::InSync
                | Decision::Upload
                | Decision::Download
                | Decision::Conflict
                | Decision::ConflictForVault
                | Decision::TrashLocal
                | Decision::TrashVault,
                _,
                _,
            ) => {}
        }
        if let Some(new_entry) = new_entry {
            files.insert(rel_path.clone(), new_entry);
        }
        if !is_finished {
            // A deletion that waits has no size
            let is_deletion = matches!(decision, Decision::TrashLocal | Decision::TrashVault);
            let local = local_opt.filter(|_| !is_deletion);
            cycle.note_unfinished(rel_path, local.map_or(0, |local| local.size));
        }
        Ok(())
    };
    let ended = decisions.iter().try_for_each(|(rel_path, decision)| {
        execute(rel_path, *decision)?;
        reached += 1;
        Ok(())
    });
    if ended.is_err() {
        // Nothing is known about the other files, so they must not look new or deleted. The entry of the file that
        // was being handled is only there if something was changed.
        for (rel_path, _) in &decisions[reached..] {
            if let Some(entry) = manifest.files.get(*rel_path) {
                new_manifest
                    .files
                    .entry(rel_path.to_string())
                    .or_insert_with(|| entry.clone());
            }
        }
        new_manifest.inodes = moves::record_inodes(local_root, manifest, &new_manifest.files);
        cycle.save_activity();
        return Ok(Reconciled {
            manifest: new_manifest,
            ended,
        });
    }

    {
        let mut all_suspicious = SUSPICIOUS_FILES
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if suspicious.is_empty() {
            all_suspicious.remove(vault_root);
        } else {
            all_suspicious.insert(vault_root.to_path_buf(), suspicious);
        }
    }
    // What was done with the files is recorded in any case
    let folders = folders::sync_folders(cycle, mount, manifest, &local_scan, &vault_scan, filter);
    let ended = folders.map(|known| new_manifest.folders = known);
    let occupied = local_scan.occupied.into_iter().chain(vault_scan.occupied);
    for path in report_not_synced(vault_root, rel_folder, occupied.collect(), blocked) {
        cycle.note_problem(&path, ProblemCode::TypeConflict);
    }
    if held_count > 0 {
        info!(
            "Holding back {} files in '{}' until the uploads of the previous run are finished",
            held_count, rel_folder
        );
    }
    new_manifest.inodes = moves::record_inodes(local_root, manifest, &new_manifest.files);
    cycle.save_activity();
    Ok(Reconciled {
        manifest: new_manifest,
        ended,
    })
}

/// Removes unfinished copies that an earlier run of AkSync has left behind, for example after a power cut, once
/// the scans have shown them unchanged for long enough. `found` are all copies in `root` now.
fn clean_own_copies(
    cycle: &FolderCycle<'_>,
    root: &Path,
    found: Vec<(String, FileEntryState)>,
    now: Instant,
    may_remove: bool,
) -> Result<(), String> {
    let mut seen = OWN_COPIES
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .remove(root)
        .unwrap_or_default();
    let mut still_there = BTreeMap::new();
    for (rel_path, state) in found {
        let since = match seen.remove(&rel_path) {
            Some((known, since)) if known == state => since,
            _ => now,
        };
        still_there.insert(rel_path, (state, since));
    }
    let own_pid = std::process::id();
    let is_left_over = |rel_path: &String, since: Instant| {
        let (_, name) = split_raw_path(rel_path);
        may_remove
            && now.saturating_duration_since(since) >= OWN_COPY_MIN_AGE
            && own_copy_pid(name).is_some_and(|pid| pid != own_pid)
    };
    let left_over: Vec<String> = still_there
        .iter()
        .filter(|(rel_path, (_, since))| is_left_over(rel_path, *since))
        .map(|(rel_path, _)| rel_path.clone())
        .collect();
    for rel_path in left_over {
        cycle.guard()?;
        let path = root.join(&rel_path);
        let is_unchanged = current_file_state(&path).is_ok_and(|current| {
            let seen = still_there.get(&rel_path);
            current.is_some_and(|current| seen.is_some_and(|(seen, _)| current.is_still(seen)))
        });
        if !is_unchanged {
            continue;
        }
        match std::fs::remove_file(&path) {
            Ok(()) => {
                info!("Removed the unfinished copy {:?} of an earlier run", path);
                still_there.remove(&rel_path);
            }
            Err(e) => warn!("Could not remove the unfinished copy {:?}: {}", path, e),
        }
    }
    if !still_there.is_empty() {
        OWN_COPIES
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(root.to_path_buf(), still_there);
    }
    Ok(())
}

/// Returns true if a file is where one of the folders above `rel_path` should be. It may have been moved away
/// since the scan.
fn has_file_above(root: &Path, rel_path: &str, scan: &TreeScan) -> bool {
    ancestors_of(rel_path).any(|dir| {
        scan.files.contains_key(dir)
            && std::fs::symlink_metadata(root.join(dir)).is_ok_and(|meta| meta.is_file())
    })
}

/// Returns true if a directory or one below it holds a file that may be synced. Stops at the first one.
fn holds_any_file(dir: &Path) -> std::io::Result<bool> {
    let mut dirs = vec![dir.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if is_excluded_name(&name, true) {
                continue;
            }
            if entry.file_type()?.is_dir() {
                dirs.push(entry.path());
            } else if !is_temporary_name(&name) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Collects `dir` and the directories below it, the deepest first. Returns false if there is anything else.
fn collect_empty_dirs(dir: &Path, dirs: &mut Vec<PathBuf>) -> std::io::Result<bool> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() || !collect_empty_dirs(&entry.path(), dirs)? {
            return Ok(false);
        }
    }
    dirs.push(dir.to_path_buf());
    Ok(true)
}

/// Counts the planned deletions of files that were not moved: no new file with the same size and date has
/// appeared on the side where the file is missing. Every new file stands for one moved file at most.
fn count_real_deletions(
    decisions: &[(&String, Decision)],
    manifest: &FolderSyncManifest,
    local_scan: &TreeScan,
    vault_scan: &TreeScan,
) -> usize {
    let is_deletion =
        |decision: &Decision| matches!(decision, Decision::TrashLocal | Decision::TrashVault);
    if !decisions.iter().any(|(_, decision)| is_deletion(decision)) {
        return 0;
    }
    // New files of one side by size, seconds and exact date, with their number
    type NewFiles = BTreeMap<(u64, i64, Option<i64>), usize>;
    let new_files = |here: &TreeScan, there: &TreeScan| {
        let mut new_files = NewFiles::new();
        for (rel_path, state) in &here.files {
            if !manifest.files.contains_key(rel_path) && !there.files.contains_key(rel_path) {
                let key = (state.size, state.mtime_secs, state.mtime_ns);
                *new_files.entry(key).or_default() += 1;
            }
        }
        new_files
    };
    let take = |new_files: &mut NewFiles, key: Option<(u64, i64, Option<i64>)>| {
        let Some(key) = key else {
            return false;
        };
        if let Some(count) = new_files.get_mut(&key) {
            *count -= 1;
            if *count == 0 {
                new_files.remove(&key);
            }
        }
        true
    };
    let find_near = |new_files: &NewFiles, size: u64, date: i64| {
        let tolerance = DATE_TOLERANCE_SECS;
        let first = (size, date.saturating_sub_unsigned(tolerance), None);
        let last = (
            size,
            date.saturating_add_unsigned(tolerance),
            Some(i64::MAX),
        );
        new_files.range(first..=last).next().map(|(key, _)| *key)
    };

    let mut new_local = new_files(local_scan, vault_scan);
    let mut new_vault = new_files(vault_scan, local_scan);
    decisions
        .iter()
        .filter(|(rel_path, decision)| {
            let Some(entry) = manifest.files.get(*rel_path) else {
                return false;
            };
            let size = entry.vault.size;
            let was_moved = match decision {
                Decision::TrashVault => {
                    let key = match entry.local_mtime_ns {
                        Some(ns) => Some((size, ns / 1_000_000_000, Some(ns)))
                            .filter(|key| new_local.contains_key(key)),
                        None => find_near(&new_local, size, entry.vault.mtime_secs),
                    };
                    take(&mut new_local, key)
                }
                Decision::TrashLocal => {
                    let key = entry
                        .vault
                        .dates()
                        .find_map(|date| find_near(&new_vault, size, date));
                    take(&mut new_vault, key)
                }
                _ => return false,
            };
            !was_moved
        })
        .count()
}

/// Looks at the local folder again after its files were listed. Fails if a disk was unmounted meanwhile, because
/// the list is then incomplete.
fn still_same_folder(
    cycle: &FolderCycle<'_>,
    before: &FolderIdentity,
) -> Result<FolderIdentity, String> {
    let now = (cycle.read_mounts)()
        .and_then(|mounts| FolderIdentity::observe(cycle.local_root, &mounts))
        .map_err(|e| format!("Failed to inspect {:?}: {}", cycle.local_root, e))?;
    let has_all_mounts = before
        .nested_mounts
        .iter()
        .all(|mount| now.nested_mounts.contains(mount));
    if before.is_same_folder(&now) && has_all_mounts {
        Ok(now)
    } else {
        Err(format!(
            "Local folder {:?} was unmounted or replaced while it was read",
            cycle.local_root
        ))
    }
}

/// Fails if a cycle would delete more files than the user allows, and reports this once.
fn check_deletion_limit(
    cycle: &mut FolderCycle<'_>,
    planned_deletions: usize,
    max_delete_threshold: u32,
) -> Result<(), String> {
    let mut reported = REPORTED_BLOCKS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if max_delete_threshold == 0 || planned_deletions <= max_delete_threshold as usize {
        reported.remove(cycle.vault_root);
        return Ok(());
    }
    let already_reported = reported.insert(cycle.vault_root.to_path_buf(), planned_deletions)
        == Some(planned_deletions);
    drop(reported);
    if !already_reported {
        let body = format!(
            "Blocked {} deletions in '{}' (safety limit: {}). Review your folder or adjust the threshold in Settings.",
            planned_deletions, cycle.rel_folder, max_delete_threshold
        );
        send_desktop_notification("AkSync: Mass Deletion Blocked", &body);
        let blocked_entry = SyncActivityEntry {
            timestamp_secs: current_unix_secs(),
            kind: SyncActivityKind::Blocked,
            scope: cycle.vault_scope.to_string(),
            folder: cycle.rel_folder.to_string(),
            rel_path: "*".to_string(),
            size_bytes: 0,
            detail: None,
            count: Some(planned_deletions as u64),
            limit: Some(u64::from(max_delete_threshold)),
        };
        if let Err(e) = append_activity_entries(cycle.target_vault_path, &[blocked_entry]) {
            warn!("Failed to persist blocked sync activity entry: {}", e);
        }
    }
    let message = format!(
        "Mass deletion blocked in '{}': {} deletions exceed safety limit of {}",
        cycle.rel_folder, planned_deletions, max_delete_threshold
    );
    let problem = FolderProblem {
        code: ProblemCode::MassDeletion,
        count: Some(planned_deletions as u64),
        limit: Some(u64::from(max_delete_threshold)),
    };
    Err(cycle.fail_folder(problem, message))
}

/// What is remembered during one rclone run about the questions to the cloud
#[derive(Debug, Default)]
pub struct ConfirmationMemory {
    /// Vault files that were missing in the cloud: when their upload was recorded and when this was first seen
    missing: BTreeMap<PathBuf, (u64, Instant)>,
    /// Vault directories whose uploads are not asked about again before the given time
    retry_after: BTreeMap<PathBuf, Instant>,
    /// How often in a row a directory was refreshed after a question about its uploads
    refreshes: BTreeMap<PathBuf, u32>,
    /// Directories in the cloud whose question before a change has failed, and until when they are left alone
    failed: BTreeMap<String, Instant>,
    paused_until: Option<Instant>,
}

impl ConfirmationMemory {
    /// Counts a refresh of a directory. Returns when its uploads are asked about again: soon, because only some of
    /// them may have needed it, but not for ever.
    fn delay_after_refresh(&mut self, dir: &Path) -> Duration {
        let count = self.refreshes.entry(dir.to_path_buf()).or_default();
        *count = count.saturating_add(1);
        if *count <= CONFIRM_MAX_QUICK_REFRESHES {
            CONFIRM_DELAY_AFTER_REFRESH
        } else {
            CONFIRM_RETRY_DELAY
        }
    }

    /// Records that the upload from `since_secs` is missing in the cloud. Returns true if it was missing before
    /// already, long enough ago.
    fn is_missing_again(&mut self, vault_file: &Path, since_secs: u64, now: Instant) -> bool {
        let seen = self.missing.get(vault_file);
        if let Some((_, first)) = seen.filter(|(since, _)| *since == since_secs) {
            return now.saturating_duration_since(*first) >= CONFIRM_SECOND_ANSWER_DELAY;
        }
        self.missing
            .insert(vault_file.to_path_buf(), (since_secs, now));
        false
    }
}

/// Reported if the identity file of the vault is not in the cloud
pub(crate) const VAULT_MISSING: &str = "The vault folder is missing in the cloud. It was probably deleted, moved or renamed there. Nothing was \
     changed on this computer; bring the folder back to go on";

/// Asks the cloud itself, not the mount, within the limits of one sync cycle: whether uploads have arrived, and
/// whether another computer was faster before something is changed.
struct CloudQuestions {
    mount: std::sync::Arc<crate::process::RawMount>,
    runtime: tokio::runtime::Handle,
    /// Limits for questions about uploads
    directories_left: usize,
    time_left: Duration,
    /// Limit for questions before a change
    change_time_left: Duration,
    /// Set after a question that failed slowly or without a connection. Nothing more is asked in this cycle then.
    is_unreachable: bool,
    /// rclone could not refresh its directories before this cycle, and nothing has got an answer since then
    has_refresh_failed: bool,
    listings: BTreeMap<String, CloudListing>,
    /// Vault folders that the cloud did not have, and when that was found out. Everything below them comes from
    /// this computer.
    new_folders: BTreeMap<PathBuf, Instant>,
    vault_presence: Option<VaultPresence>,
}

/// The cloud's own list of one vault directory
struct CloudListing {
    taken: Instant,
    dates: crate::process::CloudDates,
    items: BTreeMap<String, crate::process::CloudItem>,
    /// The mount was told to look at this directory again
    is_refreshed: bool,
}

/// Whether the vault folder exists in the cloud
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VaultPresence {
    Present,
    Missing,
    /// The vault is so new that rclone has not uploaded its identity yet
    NotUploaded,
    /// No answer
    Unknown,
}

/// A version that the cloud may have
#[derive(Debug)]
struct KnownVersion {
    version: VaultVersion,
    /// Set if only this tells it apart from others
    content: Option<ContentId>,
}

impl From<VaultVersion> for KnownVersion {
    fn from(version: VaultVersion) -> Self {
        Self {
            version,
            content: None,
        }
    }
}

/// What has to be asked for before a file in the cloud can be compared
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MissingFact {
    Date,
    Content,
}

/// What the cloud may have at a path if no other computer was faster
#[derive(Debug)]
enum Expected {
    /// No file: for a file that the vault does not have any more
    NoFile,
    OneOf {
        nothing: bool,
        folder: bool,
        empty_file: bool,
        versions: Vec<KnownVersion>,
    },
}

/// The answer of the cloud before a change
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathCheck {
    AsExpected,
    /// Another computer was faster
    Changed,
    /// Nobody knows, because the cloud was not asked successfully
    NoAnswer,
    /// The cloud works, but not for this directory
    DirectoryFailed,
}

impl Expected {
    fn allows_nothing(&self) -> bool {
        match self {
            Self::NoFile => true,
            Self::OneOf { nothing, .. } => *nothing,
        }
    }

    /// Compares this with an item in the cloud, whose content is only asked for if this fails without it.
    fn allows(
        &self,
        item: crate::process::CloudItem,
        dates: crate::process::CloudDates,
        content: Option<&ContentId>,
    ) -> Result<bool, MissingFact> {
        let (folder, empty_file, versions) = match self {
            Self::NoFile => return Ok(item.is_dir),
            Self::OneOf {
                folder,
                empty_file,
                versions,
                nothing: _,
            } => (*folder, *empty_file, versions),
        };
        if item.is_dir {
            return Ok(folder);
        }
        // A file without even a header comes from an upload that broke off
        let has_size = |size: u64| is_raw_size_of(item.size, size) || (item.size, size) == (0, 0);
        if empty_file && has_size(0) {
            return Ok(true);
        }
        let mut missing = None;
        for known in versions.iter().filter(|known| has_size(known.version.size)) {
            let date = item.mtime_secs.ok_or(MissingFact::Date);
            let is_same = match &known.content {
                _ if dates.kept => date.map(|date| known.version.has_date(date)),
                Some(uploaded) => content
                    .ok_or(MissingFact::Content)
                    .map(|content| content == uploaded),
                None => date.map(|date| known.version.date_in_cloud() == date),
            };
            match is_same {
                Ok(true) => return Ok(true),
                Ok(false) => {}
                Err(fact) => missing = Some(fact),
            }
        }
        missing.map_or(Ok(false), Err)
    }
}

impl CloudQuestions {
    fn new(
        mount: std::sync::Arc<crate::process::RawMount>,
        runtime: tokio::runtime::Handle,
    ) -> Self {
        Self {
            mount,
            runtime,
            directories_left: CONFIRM_MAX_DIRECTORIES,
            time_left: CONFIRM_MAX_TIME,
            change_time_left: CHANGE_MAX_TIME,
            is_unreachable: false,
            has_refresh_failed: false,
            listings: BTreeMap::new(),
            new_folders: BTreeMap::new(),
            vault_presence: None,
        }
    }

    fn memory(&self) -> std::sync::MutexGuard<'_, ConfirmationMemory> {
        self.mount
            .confirmations
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn is_paused(&self) -> bool {
        let paused_until = self.memory().paused_until;
        paused_until.is_some_and(|until| Instant::now() < until)
    }

    /// Returns true if no more uploads are asked about in this cycle.
    fn is_exhausted(&self) -> bool {
        self.is_unreachable
            || self.directories_left == 0
            || self.time_left.is_zero()
            || self.is_paused()
    }

    /// The cloud works.
    fn note_answer(&mut self) {
        self.memory().paused_until = None;
        self.has_refresh_failed = false;
    }

    /// Decides after a failed question whether it makes sense to ask more in this cycle. Other failures concern only
    /// one directory (see `note_failed_directory`).
    fn note_failure(&mut self, error: &str, elapsed: Duration) {
        if HOME_SYNC_CANCELLED.load(Ordering::SeqCst) {
            return;
        }
        self.is_unreachable |= elapsed >= CONFIRM_SLOW_FAILURE || is_connection_error(error);
    }

    /// Waits for an answer. Ends early if the sync cycle is cancelled.
    fn wait_for<T>(
        &self,
        question: impl std::future::Future<Output = Result<T, String>>,
    ) -> (Result<T, String>, Duration) {
        let started = Instant::now();
        let answer = self.runtime.block_on(async {
            tokio::select! {
                () = home_sync_cancelled() => Err("cancelled".to_string()),
                answer = question => answer,
            }
        });
        (answer, started.elapsed())
    }

    /// Asks about uploads.
    fn ask<T>(
        &mut self,
        question: impl AsyncFnOnce(
            &std::sync::Arc<crate::process::RawMount>,
            Duration,
        ) -> Result<T, String>,
    ) -> Result<T, String> {
        let (answer, elapsed) = self.wait_for(question(&self.mount, self.time_left));
        self.time_left = self.time_left.saturating_sub(elapsed);
        match &answer {
            Ok(_) => self.note_answer(),
            Err(e) => {
                self.note_failure(e, elapsed);
                let is_cancelled = HOME_SYNC_CANCELLED.load(Ordering::SeqCst);
                if elapsed >= CONFIRM_SLOW_FAILURE && !is_cancelled {
                    self.memory().paused_until =
                        Some(Instant::now() + CONFIRM_PAUSE_WHEN_UNREACHABLE);
                }
            }
        }
        answer
    }

    /// Asks before a change. Returns `None` without an answer. A timeout must not repeat for every directory, so
    /// nothing more is asked in this cycle after one.
    fn ask_before_change<T>(
        &mut self,
        question: impl AsyncFnOnce(&crate::process::RawMount, Duration) -> Result<T, String>,
    ) -> Option<T> {
        let limit = self.change_time_left;
        if self.is_unreachable || limit.is_zero() {
            return None;
        }
        let (answer, elapsed) = self.wait_for(question(&self.mount, limit));
        self.change_time_left = limit.saturating_sub(elapsed);
        // If other questions have used up most of the time, this one was not slow
        let is_out_of_time = self.change_time_left.is_zero() && limit < CHANGE_MAX_TIME / 2;
        match answer {
            Ok(answer) => {
                self.note_answer();
                Some(answer)
            }
            Err(e) => {
                if !is_out_of_time {
                    self.note_failure(&e, elapsed);
                    warn!(
                        "The cloud gives no answer, so the files concerned are not changed in this cycle: {e}"
                    );
                }
                None
            }
        }
    }

    /// Returns whether the backend keeps the dates of files; `None` without an answer.
    fn keeps_dates(&mut self) -> Option<bool> {
        let dates = self.mount.known_dates().or_else(|| {
            self.ask_before_change(async |mount, limit| mount.cloud_dates(limit).await)
        });
        dates.map(|dates| dates.kept)
    }

    /// Finds out whether the vault folder is still in the cloud, once per cycle.
    fn find_vault(&mut self) -> VaultPresence {
        if let Some(presence) = self.vault_presence {
            return presence;
        }
        let mut presence = self.look_for_vault();
        if presence == VaultPresence::Missing {
            // The identity of a new vault was perhaps written just now
            let _ = self.wait_for(async {
                tokio::time::sleep(VAULT_SECOND_LOOK_DELAY).await;
                Ok(())
            });
            presence = self.look_for_vault();
        }
        self.vault_presence = Some(presence);
        presence
    }

    fn look_for_vault(&mut self) -> VaultPresence {
        // First the queue: the file may arrive between both questions
        let (is_pending, _) = self.wait_for(self.mount.is_identity_pending());
        let identity = self.ask_before_change(async |mount, limit| {
            let file = crate::process::VAULT_IDENTITY_FILE;
            mount.cloud_stat(file, limit).await
        });
        match (identity, is_pending) {
            (Some(Some(_)), _) => VaultPresence::Present,
            (Some(None), Ok(false)) => VaultPresence::Missing,
            (Some(None), Ok(true)) => VaultPresence::NotUploaded,
            (Some(None), Err(_)) | (None, _) => VaultPresence::Unknown,
        }
    }

    /// Finds out whether the cloud answers at all, although nothing has to be asked before a change.
    fn probe(&mut self) {
        // Only whether there is an answer matters
        let _ = self.ask_before_change(async |mount, limit| {
            let file = crate::process::VAULT_IDENTITY_FILE;
            mount.cloud_stat(file, limit).await
        });
    }

    /// Returns what the cloud has in a directory, from an answer that is not older than `LISTING_MAX_AGE`.
    fn listing(&mut self, raw_dir: &str) -> Option<&mut CloudListing> {
        let is_known = self
            .listings
            .get(raw_dir)
            .is_some_and(|listing| listing.taken.elapsed() < LISTING_MAX_AGE);
        if !is_known {
            if self.has_failed(raw_dir) {
                return None;
            }
            let answer = self.ask_before_change(async |mount, limit| {
                let started = Instant::now();
                let dates = mount.cloud_dates(limit).await?;
                let limit = limit.saturating_sub(started.elapsed());
                let items = mount.cloud_list(raw_dir, !dates.slow, limit).await?;
                Ok((dates, items))
            });
            let Some((dates, items)) = answer else {
                self.note_failed_directory(raw_dir);
                return None;
            };
            // Every folder in the cloud holds at least its identity file, unless it was created just now. An empty
            // one may be the first sign that the whole vault is gone.
            if items.is_empty() {
                match self.find_vault() {
                    VaultPresence::Present | VaultPresence::NotUploaded => {}
                    VaultPresence::Missing | VaultPresence::Unknown => return None,
                }
            }
            let listing = CloudListing {
                taken: Instant::now(),
                dates,
                items,
                is_refreshed: false,
            };
            self.listings
                .retain(|_, listing| listing.taken.elapsed() < LISTING_MAX_AGE);
            self.listings.insert(raw_dir.to_string(), listing);
        }
        self.listings.get_mut(raw_dir)
    }

    /// Notes that a question about a directory has failed, unless that says nothing about the directory. It is not
    /// asked about again for some time, so that it does not hold up the others in every cycle.
    fn note_failed_directory(&mut self, raw_dir: &str) {
        let is_cancelled = HOME_SYNC_CANCELLED.load(Ordering::SeqCst);
        if !self.is_unreachable && !self.change_time_left.is_zero() && !is_cancelled {
            let until = Instant::now() + CONFIRM_RETRY_DELAY;
            self.memory().failed.insert(raw_dir.to_string(), until);
        }
    }

    fn has_failed(&self, raw_dir: &str) -> bool {
        let until = self.memory().failed.get(raw_dir).copied();
        until.is_some_and(|until| Instant::now() < until)
    }

    /// The result for a file of a directory that the cloud did not tell anything about
    fn without_answer(&self, raw_dir: &str) -> PathCheck {
        if self.has_failed(raw_dir) {
            PathCheck::DirectoryFailed
        } else {
            PathCheck::NoAnswer
        }
    }

    /// Asks the cloud whether it has what is expected for a vault file, right before that is changed or its
    /// local copy is deleted.
    fn check_path(
        &mut self,
        target_vault_path: &Path,
        vault_file: &Path,
        expected: &Expected,
    ) -> PathCheck {
        if matches!(expected, Expected::NoFile)
            && self.vault_presence != Some(VaultPresence::Present)
        {
            return PathCheck::NoAnswer;
        }
        let without_item = if expected.allows_nothing() {
            PathCheck::AsExpected
        } else {
            PathCheck::Changed
        };
        let is_new = |dir: &Path| {
            let found = self.new_folders.get(dir);
            found.is_some_and(|found| found.elapsed() < LISTING_MAX_AGE)
        };
        if vault_file.ancestors().skip(1).any(is_new) {
            return without_item;
        }
        let (known, place) = match nearest_known_path(target_vault_path, vault_file) {
            Ok(known) => known,
            Err(e) => {
                warn!("Could not find out where the cloud keeps {vault_file:?}: {e}");
                return PathCheck::DirectoryFailed;
            }
        };
        let is_folder_shown = known == vault_file;
        let (raw_dir, raw_name) = match place {
            RawPlace::Entry { raw_dir, raw_name } => (raw_dir, Some(raw_name)),
            RawPlace::WithoutIdentity { raw_dir } => (raw_dir, None),
        };
        // Also if its listing is there and only the date of a file could not be asked
        if self.has_failed(&raw_dir) {
            return PathCheck::DirectoryFailed;
        }
        let Some(listing) = self.listing(&raw_dir) else {
            return self.without_answer(&raw_dir);
        };
        let (dates, taken) = (listing.dates, listing.taken);
        let Some(raw_name) = raw_name else {
            if is_without_identity(&listing.items) {
                // Nothing can be at a path in there
                if !is_folder_shown {
                    self.new_folders.insert(known.to_path_buf(), taken);
                }
                return without_item;
            }
            // Another computer was faster, or the mount is old
            self.refresh_once(&raw_dir);
            return PathCheck::Changed;
        };
        let check = match listing.items.get(&raw_name).copied() {
            None => {
                if !is_folder_shown {
                    self.new_folders.insert(known.to_path_buf(), taken);
                }
                without_item
            }
            // A file has replaced the folder of the missing one
            Some(item)
                if !is_folder_shown && !item.is_dir && matches!(expected, Expected::NoFile) =>
            {
                PathCheck::AsExpected
            }
            Some(_) if !is_folder_shown => PathCheck::Changed,
            Some(mut item) => {
                let raw_file = join_raw_path(&raw_dir, &raw_name);
                let mut content = None;
                let allowed = loop {
                    match expected.allows(item, dates, content.as_ref()) {
                        Ok(allowed) => break Some(allowed),
                        // The listing was made without dates, because each of them costs a request
                        Err(MissingFact::Date) => {
                            let answer = self.ask_before_change(async |mount, limit| {
                                mount.cloud_stat(&raw_file, limit).await
                            });
                            match answer {
                                Some(Some(found)) if found.mtime_secs.is_some() => item = found,
                                Some(Some(_)) => break None,
                                Some(None) => break Some(expected.allows_nothing()),
                                None => {
                                    self.note_failed_directory(&raw_dir);
                                    break None;
                                }
                            }
                        }
                        Err(MissingFact::Content) => {
                            content = self.ask_before_change(async |mount, limit| {
                                mount.cloud_content(&raw_file, limit).await
                            });
                            if content.is_none() {
                                self.note_failed_directory(&raw_dir);
                                break None;
                            }
                        }
                    }
                };
                match allowed {
                    Some(true) => PathCheck::AsExpected,
                    Some(false) => PathCheck::Changed,
                    None => self.without_answer(&raw_dir),
                }
            }
        };
        if check == PathCheck::Changed {
            self.refresh_once(&raw_dir);
        }
        check
    }

    /// Asks the cloud whether a folder that is empty in the mount holds anything that the mount does not show.
    fn check_empty_folder(&mut self, target_vault_path: &Path, vault_dir: &Path) -> PathCheck {
        let raw_dir = match raw_vault_dir(target_vault_path, vault_dir) {
            Ok(raw_dir) => raw_dir,
            Err(e) => {
                warn!("Could not find out where the cloud keeps {vault_dir:?}: {e}");
                return PathCheck::DirectoryFailed;
            }
        };
        let Some(listing) = self.listing(&raw_dir) else {
            return self.without_answer(&raw_dir);
        };
        let is_unknown = |name: &String| {
            let is_metadata =
                name == crate::process::VAULT_IDENTITY_FILE || is_longname_sidecar(name);
            // What the mount shows as well is no surprise, and mycloud-fuse decides about that
            let is_shown = || {
                plain_vault_path(target_vault_path, &join_raw_path(&raw_dir, name))
                    .is_some_and(|plain| !is_missing(&target_vault_path.join(plain)))
            };
            !is_metadata && !is_shown()
        };
        if !is_without_identity(&listing.items) && listing.items.keys().any(is_unknown) {
            self.refresh_once(&raw_dir);
            return PathCheck::Changed;
        }
        PathCheck::AsExpected
    }

    /// Returns true if the last listing of a directory in the cloud has this name.
    fn has_listed(&self, raw_dir: &str, raw_name: &str) -> bool {
        self.listings
            .get(raw_dir)
            .is_some_and(|listing| listing.items.contains_key(raw_name))
    }

    /// Makes the mount show the current state of a directory. The kernel may go on showing the old one for some
    /// seconds, so nothing in this cycle depends on it; the next cycle asks again.
    fn refresh_once(&mut self, raw_dir: &str) {
        let Some(listing) = self.listings.get_mut(raw_dir) else {
            return;
        };
        let is_done = std::mem::replace(&mut listing.is_refreshed, true);
        if is_done || self.is_unreachable || self.change_time_left.is_zero() {
            return;
        }
        let (refreshed, elapsed) = self.wait_for(self.mount.refresh_directory(raw_dir));
        self.change_time_left = self.change_time_left.saturating_sub(elapsed);
        if let Err(e) = refreshed {
            self.note_failure(&e, elapsed);
            info!("Could not refresh a directory that another computer has changed: {e}");
        }
    }
}

/// Recognizes errors of rclone, or of the way to it, that come from a missing connection.
pub(crate) fn is_connection_error(error: &str) -> bool {
    const SIGNS: [&str; 14] = [
        "dial tcp",
        "connection refused",
        "connection reset",
        "connection closed",
        "no such host",
        "no route to host",
        "network is unreachable",
        "network is down",
        "name resolution",
        "server misbehaving",
        "timeout",
        "timed out",
        "deadline exceeded",
        "error sending request",
    ];
    let error = error.to_lowercase();
    SIGNS.iter().any(|sign| error.contains(sign))
}

/// Returns true if a directory in the cloud has neither an identity file nor a name that belongs to a lost one.
/// mycloud-fuse then gives it a new identity with the first file, so nothing that is there now can be at a path of
/// the vault. These are its rules (`encrypted_entries`): marker files, unfinished identity files and foreign names do
/// not count, and neither do orphans, which are long names whose sidecar file is missing.
fn is_without_identity(items: &BTreeMap<String, crate::process::CloudItem>) -> bool {
    let is_readable_with_identity = |name: &String| {
        if is_longname_file(name) {
            items.contains_key(&longname_sidecar_for(name))
        } else {
            mycloud_crypto::looks_encrypted(name)
        }
    };
    !items.contains_key(crate::process::VAULT_IDENTITY_FILE)
        && !items.keys().any(is_readable_with_identity)
}

/// Where the cloud keeps an entry of the vault
#[derive(Debug)]
enum RawPlace {
    Entry {
        raw_dir: String,
        raw_name: String,
    },
    /// The mount shows this directory without its identity file, so nobody can tell the names in it. rclone creates
    /// folders at once and uploads that file later, or never if its cache gets lost.
    WithoutIdentity {
        raw_dir: String,
    },
}

/// Finds the part of a vault path that the cloud can be asked about: the file itself, or the uppermost folder
/// above it that the mount does not show.
fn nearest_known_path<'p>(
    target_vault_path: &Path,
    vault_file: &'p Path,
) -> std::io::Result<(&'p Path, RawPlace)> {
    use std::io::ErrorKind;
    let mut path = vault_file;
    let dir = loop {
        let parent = path
            .parent()
            .filter(|parent| parent.starts_with(target_vault_path))
            .ok_or(ErrorKind::NotFound)?;
        match std::fs::symlink_metadata(parent) {
            Ok(meta) if meta.is_dir() => break parent,
            Ok(_) => {}
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {}
            Err(e) => return Err(e),
        }
        path = parent;
    };
    let place = match raw_vault_path(target_vault_path, path) {
        Ok((raw_dir, raw_name)) => RawPlace::Entry { raw_dir, raw_name },
        // The answer of mycloud-fuse for a missing identity. A damaged one, for example, is another error.
        Err(e) if e.raw_os_error() == Some(libc::ENODATA) => RawPlace::WithoutIdentity {
            raw_dir: raw_vault_dir(target_vault_path, dir)?,
        },
        Err(e) => return Err(e),
    };
    Ok((path, place))
}

/// Reads what the cloud has for uploads that only their content tells apart. Leaves out those for which no time was
/// left; the next questions go on with them.
async fn read_uploaded_contents(
    mount: &std::sync::Arc<crate::process::RawMount>,
    raw_dir: &str,
    names: Vec<String>,
    limit: Duration,
) -> Result<BTreeMap<String, ContentId>, String> {
    let deadline = tokio::time::Instant::now() + limit;
    let turns = std::sync::Arc::new(tokio::sync::Semaphore::new(CONTENT_READS_AT_ONCE));
    let mut reads = tokio::task::JoinSet::new();
    for name in names {
        let (mount, turns) = (std::sync::Arc::clone(mount), std::sync::Arc::clone(&turns));
        let raw_file = join_raw_path(raw_dir, &name);
        reads.spawn(async move {
            // The semaphore is never closed
            let _turn = turns.acquire().await.map_err(|e| e.to_string())?;
            let content = mount.cloud_content(&raw_file, CONTENT_READ_LIMIT).await?;
            Ok::<_, String>((name, content))
        });
    }
    let mut contents = BTreeMap::new();
    let mut failure = None;
    // The rest is given up together with `reads`
    while let Ok(Some(read)) = tokio::time::timeout_at(deadline, reads.join_next()).await {
        match read.map_err(|e| e.to_string()).flatten() {
            Ok((name, content)) => {
                contents.insert(name, content);
            }
            Err(e) => failure = Some(e),
        }
    }
    match failure {
        Some(e) if contents.is_empty() => Err(e),
        Some(_) | None => Ok(contents),
    }
}

/// Asks about some uploads into one directory. `files` are their raw names with the recorded versions. The answer is
/// `None` for a file that was not reached in time.
async fn ask_about_uploads(
    mount: &std::sync::Arc<crate::process::RawMount>,
    raw_dir: &str,
    files: &[(String, ManifestEntry)],
    limit: Duration,
) -> Result<Vec<Option<CloudAnswer>>, String> {
    let started = Instant::now();
    let time_left = || limit.saturating_sub(started.elapsed());
    let stat = async |name: &str| {
        let raw_file = join_raw_path(raw_dir, name);
        mount.cloud_stat(&raw_file, time_left()).await
    };
    let dates = mount.cloud_dates(time_left()).await?;
    let listing = if files.len() > CONFIRM_MAX_SINGLE_FILES {
        Some(mount.cloud_list(raw_dir, !dates.slow, time_left()).await?)
    } else {
        None
    };
    let mut items = Vec::with_capacity(files.len());
    for (name, entry) in files {
        let mut item = match &listing {
            Some(listing) => listing.get(name).copied(),
            None => stat(name).await?,
        };
        let is_date_missing = item.is_some_and(|item| item.mtime_secs.is_none());
        if listing.is_some() && dates.slow && is_date_missing {
            // Only for a size that fits does the date decide
            if item.is_some_and(|item| may_be_known_version(entry, item)) {
                item = stat(name).await?;
            }
        }
        items.push(item);
    }
    let needs_content = |entry: &ManifestEntry, item: Option<crate::process::CloudItem>| {
        !dates.kept
            && entry.uploaded_content().is_some()
            && item.is_some_and(|item| !item.is_dir && is_raw_size_of(item.size, entry.vault.size))
    };
    let unread = files
        .iter()
        .zip(&items)
        .filter(|((_, entry), item)| needs_content(entry, **item))
        .map(|((name, _), _)| name.clone())
        .collect();
    let contents = read_uploaded_contents(mount, raw_dir, unread, time_left()).await?;

    let mut answers = Vec::with_capacity(files.len());
    for ((name, entry), item) in files.iter().zip(items) {
        let content = contents.get(name);
        if content.is_none() && needs_content(entry, item) {
            answers.push(None);
            continue;
        }
        let mut answer = judge_cloud_item(entry, item, dates, content)?;
        if is_longname_file(name) && matches!(answer, CloudAnswer::Arrived { .. }) {
            // Without the file that holds the long name nobody can read this one
            let sidecar = longname_sidecar_for(name);
            let is_there = match &listing {
                Some(listing) => listing.contains_key(&sidecar),
                None => stat(&sidecar).await?.is_some(),
            };
            if !is_there {
                answer = CloudAnswer::Lost;
            }
        }
        answers.push(Some(answer));
    }
    Ok(answers)
}

/// Records that a pending version was uploaded by this computer, with what tells it apart in a cloud without dates.
/// rclone still has the file in its cache then, so reading it costs no request.
fn mark_as_own(entry: &mut ManifestEntry, mount: &crate::process::RawMount) {
    let Some(pending) = &mut entry.pending else {
        return;
    };
    pending.origin = VersionOrigin::ThisComputer;
    if mount.known_dates().is_some_and(|dates| !dates.kept) {
        entry.vault.cloud_mtime_secs = None;
        let raw_path = pending.raw_path.as_ref();
        pending.content = raw_path.and_then(|raw_path| mount.shown_content(raw_path));
    }
}

/// What the cloud says about a version that was uploaded
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CloudAnswer {
    /// It is there. With its date in the cloud, if that is another one.
    Arrived { cloud_mtime_secs: Option<i64> },
    /// It is missing, or the cloud still has the version before it
    Lost,
    /// The cloud has a version of another computer
    Replaced,
}

/// Returns true if a raw file of this size holds `plain_size` bytes.
fn is_raw_size_of(raw_size: i64, plain_size: u64) -> bool {
    u64::try_from(raw_size)
        .ok()
        .and_then(|raw| CryptoEngine::calculate_plain_size_v3_checked(raw).ok())
        .is_some_and(|plain| plain == plain_size)
}

/// Returns true if an item in the cloud has the size of the recorded version or of the one before it.
fn may_be_known_version(entry: &ManifestEntry, item: crate::process::CloudItem) -> bool {
    std::iter::once(&entry.vault)
        .chain(entry.replaced())
        .chain(entry.superseded())
        .any(|version| is_raw_size_of(item.size, version.size))
}

/// Compares what the cloud has with the version recorded in `entry`. `content` is needed for an entry with an
/// `uploaded_content` if the size in the cloud fits to it.
fn judge_cloud_item(
    entry: &ManifestEntry,
    item: Option<crate::process::CloudItem>,
    dates: crate::process::CloudDates,
    content: Option<&ContentId>,
) -> Result<CloudAnswer, String> {
    let Some(item) = item else {
        return Ok(CloudAnswer::Lost);
    };
    if item.is_dir && entry.is_only_known_here() {
        // Another computer has made a folder there, so the upload was refused or the folder has replaced it
        return Ok(CloudAnswer::Lost);
    }
    if item.is_dir || !may_be_known_version(entry, item) {
        return Ok(CloudAnswer::Replaced);
    }
    let has_size_of = |version: &VaultVersion| is_raw_size_of(item.size, version.size);
    let replaced = entry.replaced();

    if dates.kept {
        let date = item.mtime_secs.ok_or("the cloud did not tell the date")?;
        return Ok(if has_size_of(&entry.vault) && entry.vault.has_date(date) {
            CloudAnswer::Arrived {
                cloud_mtime_secs: None,
            }
        } else if replaced
            .into_iter()
            .chain(entry.superseded())
            .any(|version| has_size_of(version) && version.has_date(date))
        {
            CloudAnswer::Lost
        } else {
            CloudAnswer::Replaced
        });
    }
    // The date is that of the upload, which nobody knows until the cloud has told it. The size proves nothing: another
    // computer may have uploaded a version of the same size.
    let has_size = has_size_of(&entry.vault);
    let is_there = has_size
        && match entry.uploaded_content() {
            Some(uploaded) => content == Some(uploaded),
            None => item.mtime_secs == Some(entry.vault.date_in_cloud()),
        };
    if is_there {
        return Ok(CloudAnswer::Arrived {
            cloud_mtime_secs: item.mtime_secs,
        });
    }
    let is_replaced = replaced.is_some_and(|version| {
        let known_date = version.cloud_mtime_secs.zip(item.mtime_secs);
        has_size_of(version) && known_date.map_or(!has_size, |(known, date)| known == date)
    });
    // If nothing tells the version apart, the refresh that follows leads to a comparison of both files
    Ok(if is_replaced {
        CloudAnswer::Lost
    } else {
        CloudAnswer::Replaced
    })
}

/// Asks the cloud about the uploads of this rclone run that have left its queue.
///
/// Neither the queue nor the mount proves that a file is in the cloud: if rclone loses its cache while it
/// runs, it reports the pending uploads as successful and goes on showing them. Such files are uploaded again.
/// `loaded` is the manifest from before the decisions of this cycle, `manifest` the new one, and `save` stores it.
fn confirm_uploads(
    cycle: &mut FolderCycle<'_>,
    cloud: &mut CloudQuestions,
    queue: &QueueLook,
    loaded: &FolderSyncManifest,
    manifest: &mut FolderSyncManifest,
    save: &dyn Fn(&FolderSyncManifest) -> std::io::Result<()>,
) -> Result<(), String> {
    // Written directly into the vault folder of this computer, just before it was found there
    for (rel_path, entry) in &mut manifest.files {
        let is_from_vault = entry
            .pending
            .as_ref()
            .is_some_and(|pending| pending.origin == VersionOrigin::Vault);
        if is_from_vault && queue.paths.contains(&cycle.path_in_vault(rel_path)) {
            // `reconcile` has taken the reference to the cloud back
            mark_as_own(entry, &cloud.mount);
        }
    }
    let is_candidate = |rel_path: &String, entry: &ManifestEntry| {
        let Some(pending) = &entry.pending else {
            return false;
        };
        // Recorded later than now: the clock was set back
        let is_from_the_future = pending.since_secs > queue.taken_at_secs;
        let is_old_enough =
            pending.since_secs.saturating_add(CONFIRM_MIN_AGE_SECS) <= queue.taken_at_secs;
        pending.run.is_some()
            && pending.run.as_deref() == cycle.run
            && (is_old_enough || is_from_the_future)
            && loaded.files.get(rel_path) == Some(entry)
            && !queue.paths.contains(&cycle.path_in_vault(rel_path))
    };
    let mut directories: BTreeMap<PathBuf, Vec<(String, ManifestEntry)>> = BTreeMap::new();
    for (rel_path, entry) in &manifest.files {
        if is_candidate(rel_path, entry) {
            let dir = cycle
                .vault_root
                .join(rel_path)
                .parent()
                .map(Path::to_path_buf);
            directories
                .entry(dir.unwrap_or_default())
                .or_default()
                .push((rel_path.clone(), entry.clone()));
        }
    }

    for (dir, mut candidates) in directories {
        if cloud.is_exhausted() {
            break;
        }
        let now = Instant::now();
        if cloud
            .memory()
            .retry_after
            .get(&dir)
            .is_some_and(|until| now < *until)
        {
            continue;
        }
        cycle.guard()?;
        cloud.directories_left -= 1;

        let raw_paths = candidates
            .iter()
            .map(|(rel_path, _)| {
                raw_vault_path(cycle.target_vault_path, &cycle.vault_root.join(rel_path))
            })
            .collect::<std::io::Result<Vec<_>>>();
        let folder_key = cycle.key();
        let verifying_guard = cycle.transfers.cloned().map(|reporter| {
            struct VerifyingGuard {
                reporter: crate::transfers::TransferReporter,
                key: FolderKey,
            }
            impl Drop for VerifyingGuard {
                fn drop(&mut self) {
                    self.reporter.set_verifying(&self.key, BTreeSet::new());
                }
            }
            let files: BTreeSet<String> = candidates
                .iter()
                .map(|(rel_path, _)| rel_path.clone())
                .collect();
            reporter.set_verifying(&folder_key, files);
            VerifyingGuard {
                reporter,
                key: folder_key,
            }
        });
        let answers = match raw_paths {
            Ok(raw_paths) => {
                let raw_dir = raw_paths.first().map_or("", |(dir, _)| dir).to_string();
                let mut named = Vec::with_capacity(raw_paths.len());
                for ((dir, name), (rel_path, entry)) in raw_paths.into_iter().zip(&mut candidates) {
                    if let Some(pending) = &mut entry.pending {
                        // Also needed after the vault is locked, and it may have changed since the upload
                        pending.raw_path = Some(join_raw_path(&dir, &name));
                    }
                    manifest.files.insert(rel_path.clone(), entry.clone());
                    named.push((name, entry.clone()));
                }
                let answers = cloud.ask(async |mount, limit| {
                    ask_about_uploads(mount, &raw_dir, &named, limit).await
                });
                let raw_names: Vec<String> = named.into_iter().map(|(name, _)| name).collect();
                answers.map(|answers| (raw_dir, raw_names, answers))
            }
            Err(_) => {
                let vault_file = cycle.vault_root.join(&candidates[0].0);
                let count = candidates.len();
                ask_about_hidden_folder(cloud, cycle.target_vault_path, &vault_file).map(
                    |(raw_dir, answer)| {
                        (
                            raw_dir,
                            vec![String::new(); count],
                            vec![Some(answer); count],
                        )
                    },
                )
            }
        };
        drop(verifying_guard);
        let (raw_dir, raw_names, answers) = match answers {
            Ok(answers) => answers,
            Err(e) => {
                cycle.guard()?;
                warn!("Could not check the uploads in {:?}: {}", dir, e);
                if !cloud.is_unreachable {
                    cloud
                        .memory()
                        .retry_after
                        .insert(dir, now + CONFIRM_RETRY_DELAY);
                }
                continue;
            }
        };

        let mut needs_refresh = false;
        let mut has_failed = false;
        for (((rel_path, entry), raw_name), answer) in
            candidates.iter().zip(&raw_names).zip(answers)
        {
            let Some(answer) = answer else {
                has_failed = true;
                continue;
            };
            let vault_file = cycle.vault_root.join(rel_path);
            let since = entry
                .pending
                .as_ref()
                .map_or(0, |pending| pending.since_secs);
            match answer {
                CloudAnswer::Arrived { cloud_mtime_secs } => {
                    cloud.memory().missing.remove(&vault_file);
                    let mut confirmed = entry.clone();
                    confirmed.pending = None;
                    confirmed.vault.cloud_mtime_secs = cloud_mtime_secs;
                    // The mount may show the date of the cloud already
                    let is_shown = current_file_state(&vault_file)
                        .is_ok_and(|shown| shown.is_some_and(|s| confirmed.is_vault_unchanged(&s)));
                    if is_shown {
                        if entry.is_only_known_here() {
                            let size = confirmed.vault.size;
                            cycle.record(SyncActivityKind::Uploaded, rel_path, size, None);
                        }
                        manifest.files.insert(rel_path.clone(), confirmed);
                    } else {
                        // An older listing would now be taken for an edit
                        needs_refresh = true;
                    }
                }
                CloudAnswer::Replaced => {
                    needs_refresh = true;
                    // The date of the other version can be that of ours by chance. Without the content nothing tells
                    // ours apart, so the next cycle compares both files.
                    let raw_file = join_raw_path(&raw_dir, raw_name);
                    let shows_another_one = entry.uploaded_content().is_some_and(|uploaded| {
                        let shown = cloud.mount.shown_content(&raw_file);
                        shown.is_some_and(|shown| shown != *uploaded)
                    });
                    let recorded = manifest.files.get_mut(rel_path);
                    if let Some(pending) = recorded.and_then(|entry| entry.pending.as_mut()) {
                        if shows_another_one {
                            pending.content = None;
                        }
                    }
                }
                // Deleted by another computer. The mount has to show that, and then the usual rules apply.
                CloudAnswer::Lost if !entry.is_only_known_here() => {
                    if cloud.find_vault() == VaultPresence::Missing {
                        return Err(VAULT_MISSING.to_string());
                    }
                    needs_refresh = true;
                }
                CloudAnswer::Lost => {
                    if !cloud.memory().is_missing_again(&vault_file, since, now) {
                        continue;
                    }
                    // All files of a vault that was deleted or moved are missing. Uploading them again would make
                    // another vault without an identity, which nobody can read.
                    match cloud.find_vault() {
                        VaultPresence::Present => {}
                        VaultPresence::Missing => return Err(VAULT_MISSING.to_string()),
                        VaultPresence::NotUploaded | VaultPresence::Unknown => continue,
                    }
                    let lost = (rel_path.as_str(), raw_name.as_str(), entry);
                    match upload_lost_file(cycle, lost, manifest, save)? {
                        LostUpload::Repeated => {
                            if let Some(entry) = manifest.files.get_mut(rel_path) {
                                mark_as_own(entry, &cloud.mount);
                            }
                            cloud.memory().missing.remove(&vault_file);
                        }
                        LostUpload::NotNeeded => {}
                        LostUpload::Failed => has_failed = true,
                    }
                }
            }
        }
        let mut is_refreshed = false;
        if needs_refresh {
            // The next cycle sees the change
            match cloud.ask(async |mount, _| mount.refresh_directory(&raw_dir).await) {
                Ok(()) => is_refreshed = true,
                Err(e) => warn!("Could not refresh {:?}: {}", dir, e),
            }
        }
        // Other directories get their turn first
        let mut memory = cloud.memory();
        if is_refreshed && !has_failed {
            let delay = memory.delay_after_refresh(&dir);
            memory.retry_after.insert(dir, now + delay);
        } else {
            memory.refreshes.remove(&dir);
            if needs_refresh || has_failed {
                memory.retry_after.insert(dir, now + CONFIRM_RETRY_DELAY);
            }
        }
    }
    Ok(())
}

/// Asks about the uploads into a vault folder that the mount does not show, or shows without its identity. The raw
/// names of the files cannot be found out then. Returns the directory in the cloud that has told it, and the answer
/// for all these files.
fn ask_about_hidden_folder(
    cloud: &mut CloudQuestions,
    target_vault_path: &Path,
    vault_file: &Path,
) -> Result<(String, CloudAnswer), String> {
    let (known, place) = nearest_known_path(target_vault_path, vault_file)
        .map_err(|e| format!("unknown raw path: {e}"))?;
    if known == vault_file && matches!(place, RawPlace::Entry { .. }) {
        return Err("unknown raw path of another file in this folder".to_string());
    }
    let raw_dir = match &place {
        RawPlace::Entry { raw_dir, .. } | RawPlace::WithoutIdentity { raw_dir } => raw_dir.clone(),
    };
    let items = cloud.ask(async |mount, limit| mount.cloud_list(&raw_dir, false, limit).await)?;
    let is_missing = match &place {
        RawPlace::Entry { raw_name, .. } => !items.contains_key(raw_name),
        RawPlace::WithoutIdentity { .. } => is_without_identity(&items),
    };
    let answer = if is_missing {
        CloudAnswer::Lost
    } else {
        // The mount has to show it first
        CloudAnswer::Replaced
    };
    Ok((raw_dir, answer))
}

/// What became of a file that has not reached the cloud
enum LostUpload {
    Repeated,
    /// It was edited or deleted meanwhile, which the next cycle handles
    NotNeeded,
    Failed,
}

/// Uploads a file again that has not reached the cloud, whatever the mount shows. `lost` is its path, its name in
/// the cloud and its entry.
fn upload_lost_file(
    cycle: &mut FolderCycle<'_>,
    (rel_path, raw_name, entry): (&str, &str, &ManifestEntry),
    manifest: &mut FolderSyncManifest,
    save: &dyn Fn(&FolderSyncManifest) -> std::io::Result<()>,
) -> Result<LostUpload, String> {
    cycle.guard()?;
    let vault_file = cycle.vault_root.join(rel_path);
    let uploaded = (|| -> std::io::Result<Option<ManifestEntry>> {
        let local = current_file_state(&cycle.local_root.join(rel_path))?;
        let Some(local) = local.filter(|local| entry.is_local_unchanged(local)) else {
            return Ok(None);
        };
        let mut shown = current_file_state(&vault_file)?.map(FileEntryState::in_seconds);
        cycle.space.check_upload(local.size)?;
        if std::fs::symlink_metadata(&vault_file).is_ok_and(|meta| meta.is_dir()) {
            // Empty folders make room for a file. mycloud-fuse and the cloud refuse it if anything is in there.
            let mut dirs = Vec::new();
            if !collect_empty_dirs(&vault_file, &mut dirs)? {
                return Err(std::io::ErrorKind::DirectoryNotEmpty.into());
            }
            dirs.iter().try_for_each(std::fs::remove_dir)?;
        }
        if shown.is_some() && is_longname_file(raw_name) {
            // If this stops halfway, the missing vault copy must not be taken for a deletion
            let mut marked = entry.clone();
            marked.pending = Some(PendingUpload {
                run: None,
                ..entry.pending.clone().unwrap_or_default()
            });
            manifest.files.insert(rel_path.to_string(), marked);
            save(manifest)?;
            // The file that holds the long name is only written if the mount does not show one. mycloud-fuse
            // moves what is removed here to the vault Trash.
            std::fs::remove_file(&vault_file)?;
            shown = None;
        }
        let replaced = entry.last_confirmed();
        cycle
            .upload(rel_path, &local, shown.as_ref(), Some(entry), replaced)
            .map(Some)
    })();
    match uploaded {
        Ok(Some(new_entry)) => {
            warn!(
                "{:?} in '{}' has not reached the cloud; it is uploaded again",
                rel_path, cycle.rel_folder
            );
            // Recorded once the cloud has it
            cycle.record_upload(rel_path, &new_entry, None);
            manifest.files.insert(rel_path.to_string(), new_entry);
            Ok(LostUpload::Repeated)
        }
        Ok(None) => Ok(LostUpload::NotNeeded),
        Err(e) => {
            cycle.warn_failure("upload the lost file", rel_path, &e, ScanSide::Local);
            Ok(LostUpload::Failed)
        }
    }
}

/// Asks the cloud once more about the uploads that rclone has finished, before it is stopped on purpose, and
/// records which ones have arrived. The vault is already locked then. Without an answer until `limit` the files
/// stay pending.
///
/// At the next start this tells a file that another computer has deleted or replaced apart from an upload that
/// was lost. The look at the queue comes after the last upload was queued, so no minimum age is needed.
pub async fn confirm_uploads_before_stop(
    mount: &std::sync::Arc<crate::process::RawMount>,
    target_vault_path: &Path,
    limit: tokio::time::Instant,
) {
    let state_dir = get_sync_state_dir(target_vault_path);
    if !state_dir.is_dir() {
        return;
    }
    // A cancelled cycle may still save what it has done
    let _guard = loop {
        if let Some(guard) = SyncRunGuard::acquire() {
            break guard;
        }
        if tokio::time::Instant::now() >= limit {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let LastUploads { changed, confirmed } =
        match ask_about_last_uploads(mount, state_dir, limit).await {
            Ok(uploads) => uploads,
            Err(e) => {
                info!("The last uploads are not confirmed: {e}");
                return;
            }
        };
    if changed.is_empty() {
        return;
    }
    let target_vault_path = target_vault_path.to_path_buf();
    let saved = tokio::task::spawn_blocking(move || {
        for (path, manifest) in changed {
            if let Err(e) = save_manifest(&path, &manifest) {
                error!("Failed to save sync manifest to {:?}: {}", path, e);
            }
        }
        record_last_uploads(&target_vault_path, confirmed);
    });
    if let Err(e) = saved.await {
        error!("Failed to save the last uploads: {e}");
    }
}

/// Which folder a manifest belongs to. Its file name does not tell it.
static MANIFEST_FOLDERS: std::sync::Mutex<BTreeMap<PathBuf, FolderKey>> =
    std::sync::Mutex::new(BTreeMap::new());

/// Adds uploads to the history that were confirmed outside of a cycle. Every pending upload of this rclone run was
/// made by a cycle of this process, so its folder is known.
fn record_last_uploads(target_vault_path: &Path, uploads: Vec<(PathBuf, String, u64)>) {
    let folders = MANIFEST_FOLDERS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let timestamp_secs = current_unix_secs();
    let entries: Vec<_> = uploads
        .into_iter()
        .filter_map(|(manifest, rel_path, size_bytes)| {
            let key = folders.get(&manifest)?;
            Some(SyncActivityEntry {
                timestamp_secs,
                kind: SyncActivityKind::Uploaded,
                scope: key.scope.clone(),
                folder: key.folder.clone(),
                rel_path,
                size_bytes,
                detail: None,
                count: None,
                limit: None,
            })
        })
        .collect();
    drop(folders);
    if let Err(e) = append_activity_entries(target_vault_path, &entries) {
        warn!("Failed to add the last uploads to the history: {e}");
    }
}

/// The manifests that have changed, and the uploads that were confirmed: manifest, path in the folder and size
#[derive(Default)]
struct LastUploads {
    changed: Vec<(PathBuf, FolderSyncManifest)>,
    confirmed: Vec<(PathBuf, String, u64)>,
}

/// Returns the manifests with uploads of this rclone run that the cloud has now, as far as it has answered
/// until `limit`.
async fn ask_about_last_uploads(
    mount: &std::sync::Arc<crate::process::RawMount>,
    state_dir: PathBuf,
    limit: tokio::time::Instant,
) -> Result<LastUploads, String> {
    let run = mount.run_id().to_string();
    let has_pending = move |manifest: &FolderSyncManifest| {
        let mut entries = manifest.files.values();
        entries.any(|entry| entry.is_pending_in(Some(&run)))
    };
    let mut manifests = tokio::task::spawn_blocking(move || -> std::io::Result<Vec<_>> {
        let mut manifests = Vec::new();
        for entry in std::fs::read_dir(state_dir)? {
            let path = entry?.path();
            if path
                .extension()
                .is_some_and(|extension| extension == "json")
            {
                // Other files there are no manifests and look like damaged ones
                if let Ok(Some(manifest)) = read_manifest(&path) {
                    if has_pending(&manifest) {
                        manifests.push((path, manifest));
                    }
                }
            }
        }
        Ok(manifests)
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| format!("could not read the sync state: {e}"))?;
    if manifests.is_empty() {
        return Ok(LastUploads::default());
    }

    let queued = tokio::time::timeout_at(limit, mount.unfinished_files())
        .await
        .map_err(|_| "no time is left".to_string())??;
    /// The uploads into one directory
    #[derive(Default)]
    struct Uploads {
        /// Index of the manifest and path in it
        entries: Vec<(usize, String)>,
        files: Vec<(String, ManifestEntry)>,
    }
    let mut directories: BTreeMap<String, Uploads> = BTreeMap::new();
    for (index, (_, manifest)) in manifests.iter().enumerate() {
        for (rel_path, entry) in &manifest.files {
            let raw_path = entry.pending.as_ref().and_then(|p| p.raw_path.as_ref());
            let Some(raw_path) = raw_path.filter(|raw_path| {
                entry.is_pending_in(Some(mount.run_id())) && !queued.contains(raw_path.as_str())
            }) else {
                continue;
            };
            let (raw_dir, name) = split_raw_path(raw_path);
            let uploads = directories.entry(raw_dir.to_string()).or_default();
            uploads.entries.push((index, rel_path.clone()));
            uploads.files.push((name.to_string(), entry.clone()));
        }
    }

    let turns = std::sync::Arc::new(tokio::sync::Semaphore::new(LAST_QUESTIONS_AT_ONCE));
    let mut questions = tokio::task::JoinSet::new();
    for (raw_dir, uploads) in directories {
        let (mount, turns) = (std::sync::Arc::clone(mount), std::sync::Arc::clone(&turns));
        questions.spawn(async move {
            // The semaphore is never closed
            let _turn = turns.acquire().await.map_err(|e| e.to_string())?;
            let answers =
                ask_about_uploads(&mount, &raw_dir, &uploads.files, CONFIRM_MAX_TIME).await?;
            Ok::<_, String>((uploads.entries, answers))
        });
    }
    let mut confirmed = Vec::new();
    let mut changed = BTreeSet::new();
    // Answers that come later are given up together with `questions`
    while let Ok(Some(answers)) = tokio::time::timeout_at(limit, questions.join_next()).await {
        let (entries, answers) = match answers.map_err(|e| e.to_string()).flatten() {
            Ok(answers) => answers,
            Err(e) => {
                info!("Some of the last uploads are not confirmed: {e}");
                continue;
            }
        };
        for ((index, rel_path), answer) in entries.into_iter().zip(answers) {
            let Some(CloudAnswer::Arrived { cloud_mtime_secs }) = answer else {
                continue;
            };
            let (path, manifest) = &mut manifests[index];
            if let Some(entry) = manifest.files.get_mut(&rel_path) {
                if entry.is_only_known_here() {
                    confirmed.push((path.clone(), rel_path, entry.vault.size));
                }
                entry.pending = None;
                entry.vault.cloud_mtime_secs = cloud_mtime_secs;
                changed.insert(index);
            }
        }
    }
    info!("The cloud has {} of the last uploads", confirmed.len());
    let mut index = 0;
    manifests.retain(|_| {
        index += 1;
        changed.contains(&(index - 1))
    });
    Ok(LastUploads {
        changed: manifests,
        confirmed,
    })
}

/// Reads ~/.config/user-dirs.dirs according to the FreeDesktop XDG User Dirs specification
/// to discover the user's localized home directories (e.g. Masaüstü, Belgeler, İndirilenler).
pub fn get_user_home_folders(selected: &[String], upload_only: &[String]) -> Vec<SyncFolderInfo> {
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
                            let is_upload_only = upload_only.contains(&rel_str);
                            folders.push(SyncFolderInfo {
                                name,
                                rel_path: rel_str,
                                abs_path: resolved.to_string_lossy().to_string(),
                                selected: is_selected,
                                upload_only: is_upload_only,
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
                    upload_only: upload_only.contains(&name.to_string()),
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
    status: &SyncStatusBoard,
    rclone_bin: &str,
    target_vault_path: &Path,
    raw_mount_path: &Path,
    folders: &[String],
    custom_folders: &[CustomSyncFolder],
    upload_only: BTreeSet<FolderKey>,
    sync_hidden: bool,
    rc_addr: &str,
    rc_user: &str,
    rc_pass: &str,
    safety_policy: SyncSafetyPolicy,
    selection: u64,
) -> Result<CycleReport, String> {
    execute_home_sync_inner(
        Some(sync_state),
        status,
        rclone_bin,
        target_vault_path,
        Some(raw_mount_path),
        folders,
        custom_folders,
        upload_only,
        sync_hidden,
        rc_addr,
        rc_user,
        rc_pass,
        safety_policy,
        selection,
        &crate::process::RAW_MOUNT,
    )
    .await
}

/// One sync cycle over all folders
struct SyncCycle<'a> {
    /// The folders that are only uploaded
    upload_only: &'a BTreeSet<FolderKey>,
    target_vault_path: &'a Path,
    sync_hidden: bool,
    expected_vault_dev: Option<u64>,
    max_delete_threshold: u32,
    keeps_versions: bool,
    /// Settings of single folders, which replace the three above
    own: &'a OwnSettings,
    mount: &'a MountView,
    cloud: Option<CloudQuestions>,
    vault_parents: VaultParents,
    space: &'a DiskSpace,
    transfers: crate::transfers::TransferReporter,
    read_mounts: ReadMounts<'a>,
    abort_check: &'a dyn Fn() -> Result<(), String>,
    /// The first error that concerned only one folder
    first_folder_error: Option<String>,
    /// Outside of this struct, because a cycle can end at any time
    results: &'a RefCell<CycleResults>,
}

/// An error that concerns one folder, and what the user is told about it
struct FolderFailure {
    message: String,
    problem: FolderProblem,
    /// The uploads in the manifest that was saved, if the cycle had already changed something
    saved: Option<Pending>,
}

impl FolderFailure {
    fn new(code: ProblemCode, message: String) -> Self {
        Self {
            message,
            problem: code.into(),
            saved: None,
        }
    }
}

impl SyncCycle<'_> {
    /// Looks at a vault folder before anything is created in it. If it is suddenly empty or missing, the cloud
    /// must still have the vault; the whole cycle fails if not. Returns false if the cloud does not answer, and
    /// the folder is left alone then.
    fn is_vault_folder_usable(
        &mut self,
        folder: &FolderKey,
        vault_root: &Path,
        load_manifest: impl FnOnce() -> FolderSyncManifest,
    ) -> Result<bool, String> {
        let Some(cloud) = &mut self.cloud else {
            return Ok(true);
        };
        let is_empty = match holds_any_file(vault_root) {
            Ok(holds_file) => !holds_file,
            Err(e) => e.kind() == std::io::ErrorKind::NotFound,
        };
        if !is_empty {
            return Ok(true);
        }
        let files = load_manifest().files;
        if files.is_empty() {
            return Ok(true);
        }
        let presence = cloud.find_vault();
        (self.abort_check)()?;
        let is_unreachable = cloud.is_unreachable;
        let recorded = Pending::recorded(&files);
        match presence {
            VaultPresence::Present | VaultPresence::NotUploaded => Ok(true),
            VaultPresence::Missing => {
                self.leave_folder(folder, Some(ProblemCode::OtherError.into()), recorded);
                Err(VAULT_MISSING.to_string())
            }
            VaultPresence::Unknown => {
                self.space.report.borrow_mut().files_waiting_for_cloud += files.len();
                let problem = (!is_unreachable).then_some(ProblemCode::OtherError.into());
                self.leave_folder(folder, problem, recorded);
                Ok(false)
            }
        }
    }

    /// Records that a folder was not synced in this cycle.
    fn leave_folder(&self, folder: &FolderKey, problem: Option<FolderProblem>, recorded: Pending) {
        let outcome = FolderOutcome::Left { problem, recorded };
        let mut results = self.results.borrow_mut();
        results.outcomes.insert(folder.clone(), outcome);
    }

    /// Records whether the cloud answers. Called whenever something may have been asked.
    fn note_cloud_state(&self) {
        if let Some(cloud) = &self.cloud {
            self.results.borrow_mut().is_cloud_unreachable =
                Some(cloud.is_unreachable || cloud.is_paused() || cloud.has_refresh_failed);
        }
    }

    /// Syncs one folder. Fails only if the whole cycle has to end.
    fn sync_folder(
        &mut self,
        local_root: &Path,
        vault_root: &Path,
        vault_scope: &str,
        folder_id: &str,
        manifest_file: &Path,
        loaded: &FolderSyncManifest,
    ) -> Result<(), String> {
        info!(
            "Reconciling {} folder {:?} <-> {:?}",
            vault_scope, local_root, vault_root
        );
        let synced = self.try_sync_folder(
            local_root,
            vault_root,
            vault_scope,
            folder_id,
            manifest_file,
            loaded,
        );
        self.note_cloud_state();
        let folder = FolderKey::new(vault_scope, folder_id);
        match synced {
            Ok(outcome) => {
                if matches!(outcome, FolderOutcome::Finished(_)) {
                    crate::process::apply_folder_freeze_prevention_rules(vault_root);
                    info!(
                        "Successfully reconciled {} folder {:?} <-> {:?}",
                        vault_scope, local_root, vault_root
                    );
                }
                self.results.borrow_mut().outcomes.insert(folder, outcome);
                Ok(())
            }
            Err(FolderFailure {
                message,
                problem,
                saved,
            }) => {
                if let Some(saved) = saved {
                    let mut results = self.results.borrow_mut();
                    results.saved.insert(folder.clone(), saved);
                }
                error!(
                    "Reconciliation error for {} folder {:?} <-> {:?}: {}",
                    vault_scope, local_root, vault_root, message
                );
                verify_vault_mount_guard(
                    self.target_vault_path,
                    self.expected_vault_dev,
                    self.abort_check,
                )
                .map_err(|_| message.clone())?;
                self.leave_folder(&folder, Some(problem), Pending::recorded(&loaded.files));
                let presence = self.cloud.as_ref().and_then(|cloud| cloud.vault_presence);
                if presence == Some(VaultPresence::Missing) {
                    return Err(message);
                }
                self.first_folder_error.get_or_insert(message);
                Ok(())
            }
        }
    }

    fn try_sync_folder(
        &mut self,
        local_root: &Path,
        vault_root: &Path,
        vault_scope: &str,
        folder_id: &str,
        manifest_file: &Path,
        loaded: &FolderSyncManifest,
    ) -> Result<FolderOutcome, FolderFailure> {
        let local_root_name = local_root.to_string_lossy().to_string();
        let mut manifest = std::borrow::Cow::Borrowed(loaded);
        if manifest
            .local_root
            .as_ref()
            .is_some_and(|r| *r != local_root_name)
        {
            info!("'{folder_id}' now belongs to {local_root:?}; ignoring its old sync state");
            manifest = std::borrow::Cow::Owned(FolderSyncManifest::default());
        }
        // Read before the folder, so that a selection during this cycle is not taken for a seen one
        let selection = read_selection_mark(manifest_file).map_err(|e| {
            let message = format!("Could not read the selection mark of '{folder_id}': {e}");
            FolderFailure::new(ProblemCode::OtherError, message)
        })?;

        let check = inspect_local_folder(local_root, vault_scope, &manifest, self.read_mounts)
            .map_err(|e| {
                let message = format!("Failed to inspect local folder {local_root:?}: {e}");
                FolderFailure::new(ProblemCode::ReadError, message)
            })?;
        let (folder, is_replaced, is_other_folder) = match check {
            FolderCheck::Unavailable { code, reason } => {
                report_folder(vault_root, local_root, Some(reason));
                self.space.report.borrow_mut().unavailable_folders += 1;
                return Ok(FolderOutcome::Left {
                    problem: Some(code.into()),
                    recorded: Pending::recorded(&manifest.files),
                });
            }
            FolderCheck::Ready {
                folder,
                is_replaced,
                is_other_folder,
            } => (folder, is_replaced, is_other_folder),
        };
        let unmounted = folder.unmounted.join(", ");
        let problem = format!("no disk is mounted in {unmounted}, so files there are left alone");
        report_folder(
            vault_root,
            local_root,
            (!unmounted.is_empty()).then_some(&problem),
        );
        if is_replaced {
            warn!(
                "Folder {:?} is empty and not the one that was synced before; its files are downloaded again",
                local_root
            );
            manifest.to_mut().files.clear();
            manifest.to_mut().folders = Some(folders::KnownFolders::default());
        } else if !folder.mounted_over.is_empty() {
            warn!(
                "A disk was mounted over files in {:?} ({}); they are downloaded to it",
                local_root,
                folder.mounted_over.join(", ")
            );
            manifest.to_mut().files.retain(|rel_path, _| {
                let mut mounts = folder.mounted_over.iter();
                !mounts.any(|mount| is_at_or_below(rel_path, mount))
            });
            if let Some(folders) = &mut manifest.to_mut().folders {
                folders.retain(|dir| {
                    let mut mounts = folder.mounted_over.iter();
                    !mounts.any(|mount| is_at_or_below(dir, mount))
                });
            }
        }
        if is_other_folder {
            warn!(
                "Folder {:?} is not the one that was synced before; files that it does not have are downloaded",
                local_root
            );
        }
        if selection.is_some() || is_other_folder {
            // Deleted while the folder was not selected, which was no deletion in the vault, or never there
            manifest.to_mut().files.retain(|rel_path, _| {
                let is_out_of_reach = folder
                    .unmounted
                    .iter()
                    .any(|mount| Path::new(rel_path).starts_with(mount));
                is_out_of_reach || !is_missing_below(local_root, rel_path)
            });
            if let Some(folders) = &mut manifest.to_mut().folders {
                folders.retain(|dir| {
                    let mut mounts = folder.unmounted.iter();
                    mounts.any(|mount| is_at_or_below(dir, mount)) || local_root.join(dir).is_dir()
                });
            }
        }

        let key = FolderKey::new(vault_scope, folder_id);
        MANIFEST_FOLDERS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(manifest_file.to_path_buf(), key.clone());
        let own = self.own.of(&key);
        let mut cycle = FolderCycle {
            is_upload_only: self.upload_only.contains(&key),
            is_direction_undecided: crate::direction::is_undecided(self.target_vault_path, &key),
            keeps_versions: own.keep_versions.unwrap_or(self.keeps_versions),
            local_root,
            vault_root,
            target_vault_path: self.target_vault_path,
            vault_scope,
            rel_folder: folder_id,
            expected_vault_dev: self.expected_vault_dev,
            run: self.mount.run.as_deref(),
            cloud: self.cloud.as_mut(),
            queue: self.mount.queue.as_ref(),
            space: self.space,
            read_mounts: self.read_mounts,
            abort_check: self.abort_check,
            transfers: Some(&self.transfers),
            activity: Vec::new(),
            found: Findings::default(),
            listed_dirs: BTreeMap::new(),
        };
        let reconciled = reconcile(
            &mut cycle,
            &folder,
            NameFilter {
                sync_hidden: own.sync_hidden_files.unwrap_or(self.sync_hidden),
                excluded: &own.excluded_names,
            },
            &manifest,
            own.max_delete_threshold
                .unwrap_or(self.max_delete_threshold),
            self.mount,
            Instant::now(),
            &mut self.vault_parents,
        );
        let fail = |cycle: &mut FolderCycle<'_>, message: String| FolderFailure {
            saved: None,
            message,
            problem: cycle
                .found
                .folder_problem
                .unwrap_or(ProblemCode::OtherError.into()),
        };
        let Reconciled {
            manifest: mut new_manifest,
            ended,
        } = reconciled.map_err(|e| fail(&mut cycle, e))?;
        new_manifest.local_root = Some(local_root_name);
        let ended = match (cycle.cloud.take(), &self.mount.queue) {
            _ if ended.is_err() => ended,
            (Some(cloud), Some(queue)) => {
                let save = |manifest: &FolderSyncManifest| save_manifest(manifest_file, manifest);
                let new = &mut new_manifest;
                let result = confirm_uploads(&mut cycle, cloud, queue, &manifest, new, &save);
                cycle.save_activity();
                result
            }
            _ => Ok(()),
        };
        let mut is_saved = true;
        if new_manifest != *loaded {
            if let Err(e) = save_manifest(manifest_file, &new_manifest) {
                error!("Failed to save sync manifest to {:?}: {}", manifest_file, e);
                is_saved = false;
            }
        }
        // For example cancelled, but everything that was done before is recorded
        ended.map_err(|e| FolderFailure {
            saved: Some(Pending::recorded(&new_manifest.files)),
            ..fail(&mut cycle, e)
        })?;
        if let Some(selection) = selection.filter(|_| is_saved) {
            if let Err(e) = remove_selection_mark(manifest_file, &selection) {
                warn!("Could not remove the selection mark of '{folder_id}': {e}");
            }
        }
        let mut found = std::mem::take(&mut cycle.found);
        let unconfirmed = pending_sizes(&new_manifest.files);
        let mut uploads = found.unfinished.clone();
        uploads.retain(|rel_path, _| !unconfirmed.contains_key(rel_path));
        self.transfers.set_uploads(&key, uploads, unconfirmed);
        let is_reachable = self.cloud.as_ref().is_none_or(|c| !c.is_unreachable);
        // Without a connection the cloud has not refused anything
        for path in self.mount.failing.iter().filter(|_| is_reachable) {
            let folder_in_vault = vault_root.strip_prefix(self.target_vault_path);
            let below = folder_in_vault.map(|folder| Path::new(path).strip_prefix(folder));
            if let Ok(Ok(rel_path)) = below {
                let rel_path = rel_path.to_string_lossy().to_string();
                found.problems.insert(rel_path, ProblemCode::UploadFailing);
            }
        }
        let folder = FolderKey::new(vault_scope, folder_id);
        // What was copied into the vault in this cycle, or is in the queue of rclone, is still on its way
        let queue = self.mount.queue.as_ref();
        let is_sent = |rel_path: &str, pending: &PendingUpload| {
            let path = vault_root.join(rel_path);
            let in_vault = path.strip_prefix(self.target_vault_path).unwrap_or(&path);
            queue.is_some_and(|queue| {
                // In the same second it may have been copied after the look
                pending.since_secs < queue.taken_at_secs
                    && !queue.paths.contains(&*in_vault.to_string_lossy())
            })
        };
        let status = found.into_status(&folder, &new_manifest.files, is_sent);
        Ok(FolderOutcome::Finished(status))
    }
}

/// Gives the memory that a cycle has used back to the system; glibc keeps it otherwise, which are hundreds of
/// megabytes after a cycle over many thousand files
fn return_free_memory() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: malloc_trim only releases unused pages of the heap and may be called at any time by any thread
    unsafe {
        libc::malloc_trim(0);
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_home_sync_inner(
    sync_state: Option<&watch::Sender<crate::ipc::SyncState>>,
    status: &SyncStatusBoard,
    rclone_bin: &str,
    target_vault_path: &Path,
    raw_mount_path: Option<&Path>,
    folders: &[String],
    custom_folders: &[CustomSyncFolder],
    upload_only: BTreeSet<FolderKey>,
    sync_hidden: bool,
    rc_addr: &str,
    rc_user: &str,
    rc_pass: &str,
    safety_policy: SyncSafetyPolicy,
    selection: u64,
    raw_mounts: &'static crate::process::RawMountSlot,
) -> Result<CycleReport, String> {
    use crate::ipc::SyncState;

    let Some(_guard) = SyncRunGuard::acquire() else {
        info!("Home sync is already in progress");
        return Ok(CycleReport::default());
    };

    let enabled_custom: Vec<CustomSyncFolder> = custom_folders
        .iter()
        .filter(|c| c.enabled)
        .cloned()
        .collect();

    if folders.is_empty() && enabled_custom.is_empty() {
        info!("No home or custom folders selected for sync. Skipping sync execution.");
        return Ok(CycleReport::default());
    }

    // Before looking at the state: what this cycle finds out is dropped if the vault is locked from now on
    let generation = status.generation();
    let transfers = status.transfers().reporter();
    let planned = folder_keys(folders, enabled_custom.iter());

    // Before looking at the state: a lock or pause that comes after this check also sets the flag
    HOME_SYNC_CANCELLED.store(false, Ordering::SeqCst);
    // A folder was deselected after the settings were read, and that cancel request was cleared just now
    let is_cancelled =
        move || HOME_SYNC_CANCELLED.load(Ordering::SeqCst) || deselections() != selection;
    if is_cancelled() {
        info!("Skipping home sync because a folder was deselected");
        return Ok(CycleReport::default());
    }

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
            return Ok(CycleReport::default());
        }
    }

    // Taken before anything is read from the vault. The check below stops this cycle as soon as another
    // rclone has been started, because the answer is only valid for this mount.
    let raw_mount = raw_mounts.current();
    let (look, identity_readable, cache_dir) = match &raw_mount {
        Some(mount) => {
            let (look, cache_dir) = tokio::select! {
                // The cycle then ends at its first check
                () = home_sync_cancelled() => (crate::process::MountLook::default(), None),
                answers = async {
                    let mut look = mount.look().await;
                    let cache_dir = mount.cache_dir().await;
                    let mut state_rx = sync_state.map(watch::Sender::subscribe);
                    let wait_cancel = async {
                        loop {
                            if is_cancelled() || !raw_mounts.is_current(Some(mount)) {
                                return;
                            }
                            if let Some(rx) = &mut state_rx {
                                if matches!(
                                    *rx.borrow(),
                                    SyncState::Locked
                                        | SyncState::SetupRequired
                                        | SyncState::Offline
                                        | SyncState::Paused
                                ) {
                                    return;
                                }
                                tokio::select! {
                                    _ = rx.changed() => {}
                                    () = tokio::time::sleep(Duration::from_millis(100)) => {}
                                }
                            } else {
                                tokio::time::sleep(Duration::from_millis(100)).await;
                            }
                        }
                    };
                    let started = tokio::time::Instant::now();
                    mount.wait_for_initial_refresh(wait_cancel).await;
                    if started.elapsed() >= Duration::from_secs(1) {
                        // The first one is old now
                        look = mount.look().await;
                    }
                    (look, cache_dir)
                } => answers,
            };
            (look, mount.is_identity_readable(), cache_dir)
        }
        None => (crate::process::MountLook::default(), true, None),
    };
    // Without rclone there are no pending uploads
    let is_leftover_known = raw_mount.is_none() || look.leftovers.is_some();
    let runtime = tokio::runtime::Handle::current();

    let rclone_bin_owned = rclone_bin.to_string();
    let target_vault_owned = target_vault_path.to_path_buf();
    let raw_mount_owned = raw_mount_path.map(Path::to_path_buf);
    let folders_owned = folders.to_vec();

    let run_cycle = move |results: &RefCell<CycleResults>| -> Result<CycleReport, String> {
        let abort_check = || {
            if is_cancelled() {
                Err("Home sync cancelled".to_string())
            } else if !raw_mounts.is_current(raw_mount.as_ref()) {
                Err("The cloud mount was restarted during the sync".to_string())
            } else {
                Ok(())
            }
        };

        abort_check()?;

        let expected_vault_dev =
            verify_active_fuse_mount(&target_vault_owned, rclone_bin_owned != "true")?;

        if let Some(raw_mount) = raw_mount_owned {
            if !SYNC_STATE_VERIFIED.load(Ordering::SeqCst) {
                if !identity_readable {
                    info!(
                        "Skipping this sync cycle: the identity of the vault is not uploaded yet"
                    );
                    let mut results = results.borrow_mut();
                    // The look fails if directories cannot be refreshed, and they can only be asked for in the cloud
                    results.is_cloud_unreachable =
                        Some(look.queued.is_none() || look.has_refresh_failed);
                    results.outcomes = unsynced_outcomes(&target_vault_owned, &results.planned);
                    return Ok(CycleReport::default());
                }
                // Creating a folder makes mycloud-fuse write the root identity of a brand-new vault
                std::fs::create_dir_all(target_vault_owned.join("home"))
                    .and_then(|()| bind_sync_state_to_vault(&target_vault_owned, &raw_mount))
                    .map_err(|e| format!("Could not identify the mounted vault: {e}"))?;
                SYNC_STATE_VERIFIED.store(true, Ordering::SeqCst);
            }
        }

        let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
        let home_path = Path::new(&home);
        let mount = raw_mount
            .as_deref()
            .map_or_else(MountView::default, |mount| {
                MountView::new(mount, &look, &target_vault_owned)
            });
        let space = DiskSpace::new(cache_dir);
        let mut cycle = SyncCycle {
            upload_only: &upload_only,
            target_vault_path: &target_vault_owned,
            sync_hidden,
            expected_vault_dev,
            max_delete_threshold: safety_policy.max_delete_threshold,
            keeps_versions: safety_policy.versions.is_enabled,
            own: &safety_policy.own,
            mount: &mount,
            cloud: raw_mount
                .clone()
                .map(|mount| CloudQuestions::new(mount, runtime)),
            vault_parents: VaultParents::default(),
            space: &space,
            transfers,
            read_mounts: &MountPoints::read,
            abort_check: &abort_check,
            first_folder_error: None,
            results,
        };
        if let Some(cloud) = &mut cycle.cloud {
            cloud.has_refresh_failed = look.has_refresh_failed;
            if look.is_retrying {
                // Uploads fail: is it the cloud, or is there no connection?
                cloud.probe();
            }
        }
        cycle.note_cloud_state();
        let leave = |cycle: &SyncCycle<'_>, folder: FolderKey, code: ProblemCode| {
            cycle.leave_folder(&folder, Some(code.into()), Pending::default());
        };

        // Before anything is written: the vault may be gone. Invalid names are reported below.
        let mut usable_folders = Vec::new();
        for rel_folder in folders_owned {
            let vault_root = target_vault_owned.join("home").join(&rel_folder);
            let load = || load_manifest_for_folder(&target_vault_owned, &rel_folder);
            let is_usable = !is_valid_sync_folder_rel_path(&rel_folder)
                || cycle.is_vault_folder_usable(
                    &FolderKey::home(&rel_folder),
                    &vault_root,
                    load,
                )?;
            cycle.note_cloud_state();
            if is_usable {
                usable_folders.push(rel_folder);
            }
        }
        let folders_owned = usable_folders;
        let mut usable_custom = Vec::new();
        for custom in enabled_custom {
            let vault_root = target_vault_owned.join("custom").join(&custom.alias);
            let load = || {
                load_manifest(&get_custom_manifest_path(
                    &target_vault_owned,
                    &custom.alias,
                ))
            };
            let folder = FolderKey::custom(&custom.alias);
            let is_usable = !is_valid_custom_alias(&custom.alias)
                || cycle.is_vault_folder_usable(&folder, &vault_root, load)?;
            cycle.note_cloud_state();
            if is_usable {
                usable_custom.push(custom);
            }
        }
        let enabled_custom = usable_custom;

        // The vault may show less than the cloud has while uploads of the last run are left over
        if mount.is_leftover_known() {
            let folders = folder_keys(&folders_owned, enabled_custom.iter());
            let new_folders = folders.intersection(&upload_only);
            crate::direction::look_for_questions(&target_vault_owned, new_folders, holds_any_file)
                .map_err(|e| format!("Could not look for files of new folders: {e}"))?;
        }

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
                    leave(&cycle, FolderKey::home(rel_folder), ProblemCode::OtherError);
                    continue;
                }

                let source_dir = home_path.join(rel_folder);
                let target_dir = vault_home_dir.join(rel_folder);
                if let Err(e) = std::fs::create_dir_all(&target_dir) {
                    warn!(
                        "Could not create vault target folder {:?}: {}",
                        target_dir, e
                    );
                    leave(&cycle, FolderKey::home(rel_folder), ProblemCode::WriteError);
                    continue;
                }

                let manifest_file = get_manifest_path(&target_vault_owned, rel_folder);
                let manifest = load_manifest_for_folder(&target_vault_owned, rel_folder);

                cycle.sync_folder(
                    &source_dir,
                    &target_dir,
                    "home",
                    rel_folder,
                    &manifest_file,
                    &manifest,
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
                let folder = FolderKey::custom(&custom.alias);
                verify_vault_mount_guard(&target_vault_owned, expected_vault_dev, &abort_check)?;

                if !is_valid_custom_alias(&custom.alias) {
                    warn!(
                        "Invalid custom sync folder alias {:?}. Skipping.",
                        custom.alias
                    );
                    leave(&cycle, folder, ProblemCode::OtherError);
                    continue;
                }

                let source_dir = match expand_tilde_path(&custom.local_path) {
                    Ok(p) => p,
                    Err(e) => {
                        warn!(
                            "Could not resolve custom sync folder path {:?}: {}. Skipping.",
                            custom.local_path, e
                        );
                        leave(&cycle, folder, ProblemCode::OtherError);
                        continue;
                    }
                };

                verify_vault_mount_guard(&target_vault_owned, expected_vault_dev, &abort_check)?;
                let target_dir = vault_custom_dir.join(&custom.alias);
                if let Err(e) = std::fs::create_dir_all(&target_dir) {
                    warn!(
                        "Could not create vault target custom folder {:?}: {}",
                        target_dir, e
                    );
                    leave(&cycle, folder, ProblemCode::WriteError);
                    continue;
                }

                let manifest_file = get_custom_manifest_path(&target_vault_owned, &custom.alias);
                let manifest = load_manifest(&manifest_file);

                cycle.sync_folder(
                    &source_dir,
                    &target_dir,
                    "custom",
                    &custom.alias,
                    &manifest_file,
                    &manifest,
                )?;
            }
        }

        if is_leftover_known {
            let now = Instant::now();
            if time_since(&LAST_TRASH_PRUNE, now)
                .is_none_or(|elapsed| elapsed >= TRASH_PRUNE_INTERVAL)
            {
                match enforce_trash_policy(
                    &target_vault_owned,
                    &safety_policy,
                    expected_vault_dev,
                    &abort_check,
                ) {
                    Ok(purged) => {
                        set_last(&LAST_TRASH_PRUNE, Some(now));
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

        let mut report = *space.report.borrow();
        report.is_cloud_unreachable = results.borrow().is_cloud_unreachable == Some(true);
        if report.deferred_files > 0 {
            info!(
                "{} files were changed by another computer and are left to the next cycle",
                report.deferred_files
            );
        }
        if report.files_waiting_for_cloud > 0 {
            info!(
                "{} files are waiting until the cloud can be asked about them",
                report.files_waiting_for_cloud
            );
        }
        if report.waiting_files > 0 || report.too_large_files > 0 {
            warn!(
                "Not enough free space on this computer: {} files ({} bytes) are waiting, and {} files are too \
                 large to ever fit",
                report.waiting_files, report.waiting_bytes, report.too_large_files
            );
        }
        match cycle.first_folder_error {
            Some(err) => Err(err),
            None => Ok(report),
        }
    };
    let blocking_result = tokio::task::spawn_blocking(move || {
        let results = RefCell::new(CycleResults {
            planned,
            ..CycleResults::default()
        });
        let result = run_cycle(&results);
        (result, results.into_inner())
    })
    .await
    .map_err(|e| format!("Home sync worker task failed: {e}"));
    let blocking_result = blocking_result.map(|(result, results)| {
        status.publish(generation, results, current_unix_secs());
        result
    });
    return_free_memory();

    let final_result = match blocking_result {
        Ok(Ok(report)) => {
            // Directories that are listed while a leftover upload is pending need a refresh afterwards, which
            // only happens if the upload is known
            if is_leftover_known {
                schedule_raw_refresh(rc_addr, rc_user, rc_pass).await;
            }

            info!("Home folders encrypted synchronization cycle completed.");
            Ok(report)
        }
        Ok(Err(e)) => Err(e),
        Err(e) => Err(e),
    };

    if let Some(tx) = sync_state {
        tx.send_if_modified(|cur| {
            if *cur == SyncState::Syncing {
                match &final_result {
                    Ok(_) => *cur = SyncState::Idle,
                    // For example because a folder was deselected; the next cycle does the rest
                    Err(_) if is_cancelled() => *cur = SyncState::Idle,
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

/// Held by tests that run or cancel whole sync cycles, which share the static flags above
#[cfg(test)]
pub(crate) static TEST_SYNC_MUTEX: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(test)]
mod tests {
    use super::*;

    mod folder_tests;
    mod simulator;
    mod version_tests;

    /// Whether a file with this name is not synced
    fn should_skip_name(name: &str, sync_hidden: bool) -> bool {
        is_excluded_name(name, sync_hidden) || is_temporary_name(name)
    }

    fn is_not_enough_space(e: &std::io::Error) -> bool {
        cause::<NotEnoughSpace>(e).is_some()
    }

    static NO_RCLONE: crate::process::RawMountSlot = crate::process::RawMountSlot::empty();

    thread_local! {
        /// Vault directories that report undecryptable names, because there is no real vault in these tests
        pub(super) static UNDECRYPTABLE_DIRS: std::cell::RefCell<HashSet<PathBuf>> =
            std::cell::RefCell::new(HashSet::new());
    }

    thread_local! {
        /// Paths that exist but are not listed, as a second name on a file system that ignores case
        static UNLISTED: RefCell<BTreeMap<PathBuf, PathBuf>> = RefCell::default();
    }

    /// Vault folders whose identity file got lost. Not thread-local, because whole cycles run in another thread.
    static WITHOUT_IDENTITY: std::sync::Mutex<BTreeSet<PathBuf>> =
        std::sync::Mutex::new(BTreeSet::new());
    /// Vault folders whose identity file is damaged
    static DAMAGED_IDENTITY: std::sync::Mutex<BTreeSet<PathBuf>> =
        std::sync::Mutex::new(BTreeSet::new());

    /// Like mycloud-fuse, which writes the identity together with the first file
    pub(super) fn identity_error(vault_dir: &Path) -> Option<i32> {
        if DAMAGED_IDENTITY.lock().unwrap().contains(vault_dir) {
            return Some(libc::EIO);
        }
        let is_missing = WITHOUT_IDENTITY.lock().unwrap().contains(vault_dir)
            && std::fs::read_dir(vault_dir).is_ok_and(|mut entries| entries.next().is_none());
        is_missing.then_some(libc::ENODATA)
    }

    pub(super) fn is_unlisted(path: &Path) -> bool {
        UNLISTED.with_borrow(|unlisted| unlisted.contains_key(path))
    }

    pub(super) fn is_second_name(path: &Path, other: &Path) -> bool {
        UNLISTED.with_borrow(|unlisted| unlisted.get(path).is_some_and(|real| real == other))
    }

    fn set_undecryptable_dirs(dirs: &[PathBuf]) {
        UNDECRYPTABLE_DIRS.set(dirs.iter().cloned().collect());
    }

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
    fn test_state_directory_is_closed_for_other_users() {
        use std::os::unix::fs::PermissionsExt;
        let (_, _, vault) = setup_test_env("private_state");
        let dir = get_sync_state_dir(&vault);
        for mode in [None, Some(0o755)] {
            if let Some(mode) = mode {
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
            }
            prepare_sync_state_dir(&vault).unwrap();
            let found = std::fs::metadata(&dir).unwrap().permissions().mode();
            assert_eq!(found & 0o777, 0o700);
        }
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
            &SyncStatusBoard::default(),
            "rclone",
            &temp_dir,
            None,
            &[],
            &[],
            BTreeSet::new(),
            false,
            "127.0.0.1:5572",
            "mycloud",
            "test_pass",
            SyncSafetyPolicy::default(),
            deselections(),
            &NO_RCLONE,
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
            &SyncStatusBoard::default(),
            "rclone",
            nonexistent,
            None,
            &folders,
            &[],
            BTreeSet::new(),
            false,
            "127.0.0.1:5572",
            "mycloud",
            "test_pass",
            SyncSafetyPolicy::default(),
            deselections(),
            &NO_RCLONE,
        )
        .await;
        assert!(res.is_err());
        assert_eq!(res.unwrap_err(), "Encrypted vault is not mounted");
    }

    #[test]
    fn test_conflict_rel_path_generation() {
        let conflict = make_conflict_rel_path("docs/notes.txt", 1731280000, "cabc123", None);
        assert_eq!(conflict, "docs/notes.sync-conflict-1731280000-cabc123.txt");
        assert!(is_conflict_file(&conflict));
        assert!(!is_conflict_file("docs/notes.txt"));

        let no_ext = make_conflict_rel_path("notes", 1731280000, "cabc123", Some(2));
        assert_eq!(no_ext, "notes.sync-conflict-1731280000-cabc123-2");
        assert!(is_conflict_file(&no_ext));

        // Made by older versions
        for old in [
            "notes.sync-conflict-1731280000.txt",
            "d/notes.sync-conflict-1731280000-2",
        ] {
            assert!(is_conflict_file(old));
        }
    }

    #[test]
    fn test_two_computers_choose_different_conflict_names() {
        let (first, second) = (setup_test_env("tag_1").2, setup_test_env("tag_2").2);
        let (tag, other) = (computer_tag(&first), computer_tag(&second));
        // `FALLBACK` is one process, so give the second one a value of its own
        assert_eq!(tag, computer_tag(&first));
        std::fs::write(get_sync_state_dir(&second).join("computer_id"), "another").unwrap();
        assert_ne!(computer_tag(&second), other);
        assert_ne!(computer_tag(&second), tag);
        // It cannot be taken for a counter
        assert!(tag.starts_with('c') && tag.len() == 7);

        // The same after a switch of the vault
        reset_sync_state(&first).unwrap();
        assert_eq!(computer_tag(&first), tag);
        let find = |tag: &str| find_unique_conflict_rel_path("a.txt", 5, tag, |_| Ok(true));
        assert_ne!(
            find(&tag).unwrap(),
            find(&computer_tag(&second)).unwrap(),
            "the same second"
        );
        for target in [first, second] {
            let _ = std::fs::remove_dir_all(target.parent().unwrap());
        }
    }

    #[test]
    fn test_damaged_manifest_is_kept_and_both_sides_are_merged() {
        let env = setup_test_env("damaged_manifest");
        let target = &env.2;
        // This one has a path of its own and one of older versions, which must not be used instead
        let path = get_manifest_path(target, "a/b");
        let legacy = get_legacy_manifest_path(target, "a/b");
        let mut outdated = FolderSyncManifest::default();
        outdated
            .files
            .insert("gone.txt".to_string(), ManifestEntry::default());
        save_manifest(&legacy, &outdated).unwrap();
        for damaged in [&b"{\"version\":1,\"fil"[..], b"", b"\xff\xfe"] {
            std::fs::write(&path, damaged).unwrap();
            for _ in 0..2 {
                let loaded = load_manifest_for_folder(target, "a/b");
                assert_eq!(loaded, FolderSyncManifest::default());
            }
            assert!(!path.exists());
            let kept = path.with_file_name(format!(
                "{}.corrupt",
                path.file_name().unwrap().to_str().unwrap()
            ));
            assert_eq!(std::fs::read(kept).unwrap(), damaged);
        }
        save_manifest(&path, &outdated).unwrap();
        assert_eq!(load_manifest_for_folder(target, "a/b"), outdated);
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[test]
    fn test_saved_state_and_downloads_are_synced_with_their_directory() {
        use crate::config::SYNCED_DIRS;
        let env = setup_test_env("sync_dirs");
        let (local_root, vault_root, target) = &env;
        let state_dir = get_sync_state_dir(target);
        let path = get_manifest_path(target, "Documents");
        SYNCED_DIRS.take();
        save_manifest(&path, &FolderSyncManifest::default()).unwrap();
        assert_eq!(SYNCED_DIRS.take(), std::slice::from_ref(&state_dir));
        clear_activity_log(target).unwrap();
        assert_eq!(SYNCED_DIRS.take(), std::slice::from_ref(&state_dir));
        reset_sync_state(target).unwrap();
        assert_eq!(SYNCED_DIRS.take(), [state_dir]);

        // The manifest is saved later and would make a missing file look deleted
        std::fs::write(vault_root.join("a.txt"), "content").unwrap();
        sync_docs(&env, &FolderSyncManifest::default());
        assert!(local_root.join("a.txt").exists());
        assert!(SYNCED_DIRS.take().contains(local_root));
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[test]
    fn test_only_files_that_are_still_in_a_synced_folder_are_uploaded_again() {
        let (local_root, _, target) = setup_test_env("uploaded_again");
        let pending = |raw: &str, origin| ManifestEntry {
            pending: Some(PendingUpload {
                run: Some("run".to_string()),
                raw_path: Some(raw.to_string()),
                origin,
                ..PendingUpload::default()
            }),
            ..ManifestEntry::default()
        };
        let mut manifest = FolderSyncManifest {
            local_root: Some(local_root.to_string_lossy().to_string()),
            ..FolderSyncManifest::default()
        };
        let own = VersionOrigin::ThisComputer;
        for (name, raw, origin, exists) in [
            ("a.txt", "R/a", own, true),
            ("deleted.txt", "R/deleted", own, false),
            (".hidden", "R/hidden", own, true),
            ("theirs.txt", "R/theirs", VersionOrigin::Vault, true),
        ] {
            manifest
                .files
                .insert(name.to_string(), pending(raw, origin));
            if exists {
                std::fs::write(local_root.join(name), "x").unwrap();
            }
        }
        save_manifest(&get_custom_manifest_path(&target, "Work"), &manifest).unwrap();
        let mut cfg = crate::config::DaemonConfig {
            sync_hidden_files: false,
            custom_sync_folders: vec![CustomSyncFolder {
                alias: "Work".to_string(),
                local_path: local_root.to_string_lossy().to_string(),
                enabled: true,
                upload_only: false,
            }],
            ..crate::config::DaemonConfig::default()
        };
        let uploads = |cfg: &_| uploads_from_synced_folders(&target, cfg);
        assert_eq!(uploads(&cfg), BTreeSet::from(["R/a".to_string()]));
        cfg.sync_hidden_files = true;
        assert!(uploads(&cfg).contains("R/hidden"));
        // Nobody uploads the files of a folder that is not selected
        cfg.custom_sync_folders[0].enabled = false;
        assert!(uploads(&cfg).is_empty());
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[tokio::test]
    async fn test_state_is_forgotten_only_after_the_running_cycle() {
        let _lock = TEST_SYNC_MUTEX.lock().await;
        let (_, _, target) = setup_test_env("forget_state");
        let path = get_manifest_path(&target, "Documents");
        let guard = SyncRunGuard::acquire().unwrap();
        let cycle = {
            let path = path.clone();
            tokio::spawn(async move {
                home_sync_cancelled().await;
                tokio::time::sleep(Duration::from_millis(100)).await;
                // What a cancelled cycle does at its end
                save_manifest(&path, &FolderSyncManifest::default()).unwrap();
                drop(guard);
            })
        };
        forget_sync_state(&target).await.unwrap();
        assert!(cycle.is_finished());
        assert!(!path.exists());
        assert!(!is_cycle_running());
        take_cancel_request();
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[test]
    fn test_same_version_tolerance() {
        let a = FileEntryState {
            size: 100,
            mtime_secs: 1000,
            mtime_ns: None,
        };
        let b = FileEntryState {
            size: 100,
            mtime_secs: 1002,
            mtime_ns: None,
        };
        let c = FileEntryState {
            size: 100,
            mtime_secs: 1003,
            mtime_ns: None,
        };
        let d = FileEntryState {
            size: 101,
            mtime_secs: 1000,
            mtime_ns: None,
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

        // File must be moved to Trash/home/Documents/file1.deleted-<ts>-<host>.txt
        let trash_dir = target_vault_path
            .join("Trash")
            .join("home")
            .join("Documents");
        let trash_names = dir_names(&trash_dir);
        assert_eq!(trash_names.len(), 1, "{trash_names:?}");
        assert!(
            trash_names[0].starts_with("file1.deleted-") && trash_names[0].ends_with(".txt"),
            "{trash_names:?}"
        );
        assert_eq!(
            std::fs::read_to_string(trash_dir.join(&trash_names[0])).unwrap(),
            "hello world"
        );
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

        let purged = enforce_trash_policy(
            &target_vault_path,
            &SyncSafetyPolicy {
                trash_max_size_mb: 2,
                ..SyncSafetyPolicy::default()
            },
            None,
            &|| Ok(()),
        )
        .unwrap();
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

        let removed =
            empty_vault_trash(&target_vault_path, TrashPart::DeletedFiles, false).unwrap();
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
            upload_only: false,
        }];

        // Cycle 1: local -> vault/custom/MediaShare/photo.jpg
        execute_home_sync_inner(
            None,
            &SyncStatusBoard::default(),
            "true",
            &target_vault_path,
            None,
            &[],
            &custom_list,
            BTreeSet::new(),
            false,
            "127.0.0.1:5572",
            "mycloud",
            "test_pass",
            SyncSafetyPolicy::default(),
            deselections(),
            &NO_RCLONE,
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
            &SyncStatusBoard::default(),
            "true",
            &target_vault_path,
            None,
            &[],
            &custom_list,
            BTreeSet::new(),
            false,
            "127.0.0.1:5572",
            "mycloud",
            "test_pass",
            SyncSafetyPolicy::default(),
            deselections(),
            &NO_RCLONE,
        )
        .await
        .unwrap();

        assert!(!vault_custom_file.exists());
        let trash_custom_dir = target_vault_path
            .join("Trash")
            .join("custom")
            .join("MediaShare");
        let trash_custom_names = dir_names(&trash_custom_dir);
        assert_eq!(trash_custom_names.len(), 1, "{trash_custom_names:?}");
        assert!(
            trash_custom_names[0].starts_with("photo.deleted-")
                && trash_custom_names[0].ends_with(".jpg"),
            "{trash_custom_names:?}"
        );

        // Cycle 3: add another file, sync, then unplug (remove) custom_dir -> vault copy MUST survive and missing dir must NOT be recreated!
        std::fs::write(custom_dir.join("keep.txt"), "external-drive-file").unwrap();
        execute_home_sync_inner(
            None,
            &SyncStatusBoard::default(),
            "true",
            &target_vault_path,
            None,
            &[],
            &custom_list,
            BTreeSet::new(),
            false,
            "127.0.0.1:5572",
            "mycloud",
            "test_pass",
            SyncSafetyPolicy::default(),
            deselections(),
            &NO_RCLONE,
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
            &SyncStatusBoard::default(),
            "true",
            &target_vault_path,
            None,
            &[],
            &custom_list,
            BTreeSet::new(),
            false,
            "127.0.0.1:5572",
            "mycloud",
            "test_pass",
            SyncSafetyPolicy::default(),
            deselections(),
            &NO_RCLONE,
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
            &MountView::default(),
            Instant::now(),
            &mut VaultParents::default(),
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
            &MountView::default(),
            Instant::now(),
            &mut VaultParents::default(),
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
            &MountView::default(),
            Instant::now(),
            &mut VaultParents::default(),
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
            &MountView::default(),
            Instant::now(),
            &mut VaultParents::default(),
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
            &MountView::default(),
            Instant::now(),
            &mut VaultParents::default(),
            &|| Ok(()),
        )
        .unwrap_err();
        assert!(blocked_err.contains("Mass deletion blocked"));

        let log4 = load_activity_log(&target_vault_path);
        assert_eq!(log4[0].kind, SyncActivityKind::Blocked);
        assert_eq!(log4[0].rel_path, "*");
        assert_eq!(log4[0].detail, None);
        assert_eq!((log4[0].count, log4[0].limit), (Some(2), Some(1)));

        // 5. Every history has its own limit, newest entries first
        let total = MAX_ACTIVITY_LOG_ENTRIES + 50;
        let batch: Vec<SyncActivityEntry> = (0..total)
            .map(|i| SyncActivityEntry {
                timestamp_secs: 1_700_000_000 + i as u64,
                kind: SyncActivityKind::Uploaded,
                scope: "custom".to_string(),
                folder: "Projects".to_string(),
                rel_path: format!("file_{i}.txt"),
                size_bytes: i as u64,
                detail: None,
                count: None,
                limit: None,
            })
            .collect();
        append_activity_entries(&target_vault_path, &batch).unwrap();

        let capped = load_activity_log(&target_vault_path);
        let uploads: Vec<_> = capped
            .iter()
            .filter(|e| e.kind == SyncActivityKind::Uploaded)
            .collect();
        assert_eq!(uploads.len(), MAX_ACTIVITY_LOG_ENTRIES);
        assert_eq!(uploads[0].rel_path, format!("file_{}.txt", total - 1));
        assert_eq!(
            uploads[MAX_ACTIVITY_LOG_ENTRIES - 1].rel_path,
            "file_50.txt"
        );
        let other = |log: &[SyncActivityEntry]| {
            let others = log.iter().filter(|e| e.kind != SyncActivityKind::Uploaded);
            others.cloned().collect::<Vec<_>>()
        };
        assert!(!other(&log4).is_empty());
        assert_eq!(other(&capped), other(&log4), "nothing else is pushed out");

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

    /// Hides `sub/deep/f*.txt` in the vault, as if their names could not be decrypted, and syncs.
    fn sync_with_hidden_names(test_name: &str, undecryptable_dir: &str) {
        let env = setup_test_env(test_name);
        let (local_root, vault_root, target) = &env;
        std::fs::create_dir_all(local_root.join("sub/deep")).unwrap();
        std::fs::create_dir_all(local_root.join("other")).unwrap();
        for i in 0..5 {
            std::fs::write(local_root.join(format!("sub/deep/f{i}.txt")), "keep").unwrap();
        }
        for name in ["sub/deep/edited.txt", "sub/deep/removed.txt", "other/x.txt"] {
            std::fs::write(local_root.join(name), "v1").unwrap();
        }
        let manifest = sync_docs(&env, &FolderSyncManifest::default());

        for i in 0..5 {
            std::fs::remove_file(vault_root.join(format!("sub/deep/f{i}.txt"))).unwrap();
        }
        std::fs::remove_file(local_root.join("sub/deep/f4.txt")).unwrap();
        std::fs::remove_file(vault_root.join("sub/deep/edited.txt")).unwrap();
        std::fs::write(local_root.join("sub/deep/edited.txt"), "v2 is longer").unwrap();
        std::fs::remove_file(local_root.join("sub/deep/removed.txt")).unwrap();
        std::fs::write(local_root.join("sub/deep/new.txt"), "new").unwrap();
        std::fs::write(vault_root.join("sub/deep/from_vault.txt"), "remote").unwrap();
        std::fs::remove_file(vault_root.join("other/x.txt")).unwrap();

        set_undecryptable_dirs(&[vault_root.join(undecryptable_dir)]);
        // The limit would block the four local files if they counted as deletions
        let after = reconcile_folder_with_guard(
            local_root,
            vault_root,
            target,
            "Documents",
            false,
            &manifest,
            None,
            2,
            &|| Ok(()),
        );
        set_undecryptable_dirs(&[]);
        let after = after.unwrap();

        for i in 0..4 {
            assert!(local_root.join(format!("sub/deep/f{i}.txt")).exists());
        }
        for i in 0..5 {
            let name = format!("sub/deep/f{i}.txt");
            assert_eq!(after.files.get(&name), manifest.files.get(&name));
        }
        // Everything whose state is known is synced as usual
        let read = |path: PathBuf| std::fs::read_to_string(path).unwrap();
        assert_eq!(read(vault_root.join("sub/deep/new.txt")), "new");
        assert_eq!(read(vault_root.join("sub/deep/edited.txt")), "v2 is longer");
        assert_eq!(read(local_root.join("sub/deep/from_vault.txt")), "remote");
        assert!(!vault_root.join("sub/deep/removed.txt").exists());
        // With undecryptable names in the root itself, this one may be among them as well
        assert_eq!(
            local_root.join("other/x.txt").exists(),
            undecryptable_dir.is_empty()
        );

        // Once all names are readable again, a missing file is a deletion
        let after = sync_docs(&env, &after);
        assert!(!local_root.join("sub/deep/f0.txt").exists());
        assert!(!after.files.contains_key("sub/deep/f0.txt"));
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[test]
    fn test_files_missing_among_undecryptable_names_are_not_deleted() {
        sync_with_hidden_names("undecryptable_dir", "sub/deep");
    }

    #[test]
    fn test_files_missing_below_a_folder_with_undecryptable_names_are_not_deleted() {
        sync_with_hidden_names("undecryptable_parent", "sub");
        sync_with_hidden_names("undecryptable_root", "");
    }

    #[test]
    fn test_undecryptable_names_above_the_synced_folder_prevent_deletions() {
        // "home/Projects/Work" is a nested synced folder
        for parent in ["", "home", "home/Projects"] {
            let (local_root, _, target) = setup_test_env("undecryptable_above");
            let vault_root = target.join("home/Projects/Work");
            let sync = |manifest: &FolderSyncManifest| {
                let name = "Projects/Work";
                reconcile_folder(&local_root, &vault_root, &target, name, false, manifest).unwrap()
            };
            std::fs::create_dir_all(local_root.join("sub")).unwrap();
            std::fs::write(local_root.join("sub/a.txt"), "a").unwrap();
            let manifest = sync(&FolderSyncManifest::default());

            // The readable folder of this name is the one of another computer
            std::fs::remove_dir_all(&vault_root).unwrap();
            std::fs::create_dir(&vault_root).unwrap();
            std::fs::write(vault_root.join("theirs.txt"), "theirs").unwrap();
            std::fs::write(local_root.join("new.txt"), "new").unwrap();
            set_undecryptable_dirs(&[target.join(parent)]);
            let after = sync(&manifest);
            set_undecryptable_dirs(&[]);
            assert!(local_root.join("sub/a.txt").exists(), "{parent:?}");
            assert_eq!(
                after.files.get("sub/a.txt"),
                manifest.files.get("sub/a.txt")
            );
            assert!(local_root.join("theirs.txt").exists());
            assert!(vault_root.join("new.txt").exists());

            sync(&after);
            assert!(!local_root.join("sub/a.txt").exists(), "{parent:?}");
            let _ = std::fs::remove_dir_all(target.parent().unwrap());
        }
    }

    #[test]
    fn test_undecryptable_names_in_a_sibling_folder_do_not_matter() {
        let env = setup_test_env("undecryptable_sibling");
        std::fs::write(env.0.join("a.txt"), "a").unwrap();
        let manifest = sync_docs(&env, &FolderSyncManifest::default());
        std::fs::remove_file(env.1.join("a.txt")).unwrap();
        set_undecryptable_dirs(&[env.2.join("home/Pictures"), env.2.join("custom")]);
        sync_docs(&env, &manifest);
        set_undecryptable_dirs(&[]);
        assert!(!env.0.join("a.txt").exists());
        let _ = std::fs::remove_dir_all(env.2.parent().unwrap());
    }

    #[test]
    fn test_folders_above_are_looked_at_once_per_cycle() {
        let (_, documents, target) = setup_test_env("vault_parents");
        let pictures = target.join("home/Pictures");
        let missing = target.join("custom/missing");
        set_undecryptable_dirs(&[target.join("home")]);
        let mut cycle = VaultParents::default();
        assert_eq!(cycle.count_undecryptable(&target, &documents), 1);

        // The second folder of the same cycle gets the known answer, the next cycle asks again
        set_undecryptable_dirs(&[]);
        assert_eq!(cycle.count_undecryptable(&target, &pictures), 1);
        assert_eq!(cycle.has_undecryptable_names.len(), 2);
        let mut next_cycle = VaultParents::default();
        assert_eq!(next_cycle.count_undecryptable(&target, &pictures), 0);
        // A directory that cannot be listed proves nothing
        assert_eq!(next_cycle.count_undecryptable(&target, &missing), 1);
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[test]
    fn test_only_the_vault_side_is_asked_for_undecryptable_names() {
        let env = setup_test_env("undecryptable_side");
        std::fs::create_dir_all(env.1.join("sub/deep")).unwrap();
        set_undecryptable_dirs(&[env.1.clone(), env.1.join("sub/deep")]);
        let (local, vault) = (scan_tree(&env.1, true), scan_vault_tree(&env.1, true));
        set_undecryptable_dirs(&[]);
        assert!(local.unwrap().undecryptable.is_empty());
        let expected = ["", "sub/deep"].map(str::to_string);
        assert_eq!(vault.unwrap().undecryptable, HashSet::from(expected));
        let _ = std::fs::remove_dir_all(env.2.parent().unwrap());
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
        // Only the manifest records the other date; the local file keeps its own
        let vault_state = current_file_state(&vault_root.join("same.txt")).unwrap();
        assert!(!same_version(
            &files["same.txt"],
            vault_state.as_ref().unwrap()
        ));
        assert_eq!(
            manifest.files["same.txt"].vault.mtime_secs,
            vault_state.unwrap().mtime_secs
        );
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

        // State without a recorded vault is forgotten, so that both sides are merged
        save_manifest(&manifest_path, &first).unwrap();
        bind_sync_state_to_vault(target, &raw).unwrap();
        assert_eq!(load_manifest(&manifest_path), FolderSyncManifest::default());
        // From then on it is kept for the same vault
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
                count: None,
                limit: None,
            }],
        )
        .unwrap();
        for _ in 0..2 {
            bind_sync_state_to_vault(target, &raw).unwrap();
            assert_eq!(load_manifest(&manifest_path), first);
        }

        // A damaged record is an unknown vault, not a reason to stop syncing for good
        std::fs::write(get_vault_id_path(target), [0xff, 0xfe, 0]).unwrap();
        bind_sync_state_to_vault(target, &raw).unwrap();
        assert_eq!(load_manifest(&manifest_path), FolderSyncManifest::default());
        save_manifest(&manifest_path, &first).unwrap();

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

        // An empty or unreadable identity must stop the sync instead of guessing
        save_manifest(&manifest_path, &first).unwrap();
        std::fs::write(raw.join(".aksync_diriv"), "").unwrap();
        assert!(bind_sync_state_to_vault(target, &raw).is_err());
        assert_eq!(load_manifest(&manifest_path), first);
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
                upload_only: false,
            }];
            execute_home_sync_inner(
                None,
                &SyncStatusBoard::default(),
                "true",
                &target,
                None,
                &[],
                &custom,
                BTreeSet::new(),
                false,
                "127.0.0.1:5572",
                "mycloud",
                "test_pass",
                SyncSafetyPolicy::default(),
                deselections(),
                &NO_RCLONE,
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

        let trash_dir = target.join("Trash/home/Documents");
        let trashed_name = dir_names(&trash_dir)
            .into_iter()
            .find(|n| n.starts_with("old.deleted-") && n.ends_with(".txt"))
            .unwrap();
        let trashed = trash_dir.join(trashed_name);
        let prune = || {
            enforce_trash_policy(target, &SyncSafetyPolicy::default(), None, &|| Ok(())).unwrap()
        };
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

        let vault_state = current_file_state(&vault).unwrap().unwrap();
        let download = TransferDirection::Download {
            backup: Backup::Trash(target),
            space: &DiskSpace::new(None),
        };
        for expected in [scanned.as_ref(), None] {
            assert!(transfer_file(&vault, &vault_state, &local, expected, download).is_err());
        }
        assert_eq!(
            std::fs::read_to_string(&local).unwrap(),
            "edited after scan"
        );
        assert_eq!(std::fs::read_dir(local_root).unwrap().count(), 1);
        assert!(trash_names(target).is_empty());
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    /// Names of the data files in the test Trash, each checked to have a valid info file and the other way round.
    fn trash_names(target: &Path) -> Vec<String> {
        let trash = local_trash_root(target).unwrap();
        let list = |dir: &str| -> Vec<String> {
            let Ok(entries) = std::fs::read_dir(trash.join(dir)) else {
                return Vec::new();
            };
            let mut names: Vec<String> = entries
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        };
        let names = list("files");
        let mut expected_infos: Vec<String> =
            names.iter().map(|n| format!("{n}.trashinfo")).collect();
        expected_infos.sort();
        assert_eq!(list("info"), expected_infos);
        for info in expected_infos {
            let info = std::fs::read_to_string(trash.join("info").join(info)).unwrap();
            assert!(info.starts_with("[Trash Info]\nPath=/"), "{info}");
            assert!(info.contains("\nDeletionDate="), "{info}");
        }
        names
    }

    fn dir_names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    fn set_age(path: &Path, secs: u64) {
        let mtime = std::time::SystemTime::now() - std::time::Duration::from_secs(secs);
        File::open(path).unwrap().set_modified(mtime).unwrap();
    }

    /// One cycle with a given state of the mount, `minutes` after `start`
    fn sync_docs_at(
        env: &(PathBuf, PathBuf, PathBuf),
        manifest: &FolderSyncManifest,
        vault_settled: bool,
        start: Instant,
        minutes: u64,
        max_delete_threshold: u32,
    ) -> Result<FolderSyncManifest, String> {
        reconcile_folder_with_guard_scoped(
            &env.0,
            &env.1,
            &env.2,
            "home",
            "Documents",
            false,
            manifest,
            None,
            max_delete_threshold,
            &MountView {
                held: if vault_settled {
                    HeldFiles::default()
                } else {
                    HeldFiles::All
                },
                ..MountView::default()
            },
            start + Duration::from_secs(minutes * 60),
            &mut VaultParents::default(),
            &|| Ok(()),
        )
    }

    fn sync_unsettled(
        env: &(PathBuf, PathBuf, PathBuf),
        manifest: &FolderSyncManifest,
    ) -> FolderSyncManifest {
        sync_docs_at(env, manifest, false, Instant::now(), 0, 100).unwrap()
    }

    /// Manifest entry of a file that was synced without rclone and has the same date on both sides
    fn synced_entry(local_file: &Path) -> Option<ManifestEntry> {
        let state = current_file_state(local_file).unwrap()?;
        let vault = VaultVersion {
            size: state.size,
            mtime_secs: state.mtime_secs,
            cloud_mtime_secs: None,
        };
        let origin = VersionOrigin::ThisComputer;
        Some(ManifestEntry::synced(
            vault,
            state.mtime_ns,
            None,
            None,
            origin,
        ))
    }

    fn read(path: PathBuf) -> String {
        std::fs::read_to_string(path).unwrap()
    }

    /// For the comparison with a manifest that no cycle has written
    fn without_folders(manifest: FolderSyncManifest) -> FolderSyncManifest {
        FolderSyncManifest {
            folders: None,
            ..manifest
        }
    }

    /// Runs several cycles and expects that none of them changes a file on either side or the manifest.
    fn assert_held_back(env: &(PathBuf, PathBuf, PathBuf), manifest: &FolderSyncManifest) {
        let (local_root, vault_root, target) = env;
        let scan = |root: &Path| scan_tree(root, true).unwrap().files;
        let before = (scan(local_root), scan(vault_root));
        for _ in 0..3 {
            let after = without_folders(sync_docs(env, manifest));
            assert_eq!(after, without_folders(manifest.clone()));
            assert_eq!((scan(local_root), scan(vault_root)), before);
        }
        assert!(trash_names(target).is_empty());
        assert!(!target.join("Trash").exists());
    }

    #[test]
    fn test_emptied_vault_file_never_replaces_local_content() {
        let env = setup_test_env("emptied_vault");
        let (local_root, vault_root, target) = &env;
        let (local, vault) = (local_root.join("a.txt"), vault_root.join("a.txt"));
        std::fs::write(&local, "good original").unwrap();
        let manifest = sync_docs(&env, &FolderSyncManifest::default());
        std::fs::write(&vault, "").unwrap();

        // Local file as last synced
        assert_held_back(&env, &manifest);
        assert_eq!(std::fs::read_to_string(&local).unwrap(), "good original");

        // Without a manifest entry
        assert_held_back(&env, &FolderSyncManifest::default());
        assert_eq!(std::fs::read_to_string(&local).unwrap(), "good original");

        // Edited since the last sync
        std::fs::write(&local, "good original, edited").unwrap();
        assert_held_back(&env, &manifest);
        assert_eq!(
            std::fs::read_to_string(&local).unwrap(),
            "good original, edited"
        );

        // Deleted since the last sync
        std::fs::remove_file(&local).unwrap();
        assert_held_back(&env, &manifest);

        // The deletion is synced once the vault lists the real content again
        std::fs::write(&vault, "good original").unwrap();
        let after = sync_docs(&env, &manifest);
        assert!(after.files.is_empty());
        let trash_dir = target.join("Trash/home/Documents");
        let trashed_name = dir_names(&trash_dir)
            .into_iter()
            .find(|n| n.starts_with("a.deleted-") && n.ends_with(".txt"))
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(trash_dir.join(trashed_name)).unwrap(),
            "good original"
        );
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[test]
    fn test_legitimately_empty_files_still_sync() {
        let env = setup_test_env("empty_files");
        let (local_root, vault_root, target) = &env;
        std::fs::write(local_root.join("from_local.txt"), "").unwrap();
        std::fs::write(vault_root.join("from_vault.txt"), "").unwrap();
        let manifest = sync_docs(&env, &FolderSyncManifest::default());
        assert_eq!(manifest.files.len(), 2);
        for root in [local_root, vault_root] {
            for name in ["from_local.txt", "from_vault.txt"] {
                assert_eq!(std::fs::read(root.join(name)).unwrap(), b"");
            }
        }

        std::fs::write(local_root.join("from_local.txt"), "filled locally").unwrap();
        std::fs::write(vault_root.join("from_vault.txt"), "filled in the vault").unwrap();
        let manifest = sync_docs(&env, &manifest);
        for root in [local_root, vault_root] {
            for (name, content) in [
                ("from_local.txt", "filled locally"),
                ("from_vault.txt", "filled in the vault"),
            ] {
                assert_eq!(std::fs::read_to_string(root.join(name)).unwrap(), content);
            }
        }
        assert_eq!(sync_docs(&env, &manifest), manifest);
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[test]
    fn test_vault_edit_keeps_the_replaced_local_file_in_the_trash() {
        let env = setup_test_env("download_backup");
        let (local_root, vault_root, target) = &env;
        std::fs::write(local_root.join("a.txt"), "version 1").unwrap();
        let mut manifest = sync_docs(&env, &FolderSyncManifest::default());

        for content in ["version two", "version number 3"] {
            std::fs::write(vault_root.join("a.txt"), content).unwrap();
            manifest = sync_docs(&env, &manifest);
            assert_eq!(
                std::fs::read_to_string(local_root.join("a.txt")).unwrap(),
                content
            );
        }

        assert_eq!(trash_names(target), ["a.txt", "a.txt.2"]);
        let files = local_trash_root(target).unwrap().join("files");
        assert_eq!(
            std::fs::read_to_string(files.join("a.txt")).unwrap(),
            "version 1"
        );
        assert_eq!(
            std::fs::read_to_string(files.join("a.txt.2")).unwrap(),
            "version two"
        );
        assert_eq!(dir_names(local_root), ["a.txt"]);
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[test]
    fn test_date_only_vault_change_makes_no_trash_entry() {
        let env = setup_test_env("date_only");
        let (local_root, vault_root, target) = &env;
        std::fs::write(local_root.join("a.txt"), "content").unwrap();
        let manifest = sync_docs(&env, &FolderSyncManifest::default());
        let local_state = current_file_state(&local_root.join("a.txt")).unwrap();

        set_age(&vault_root.join("a.txt"), 5000);
        let after = sync_docs(&env, &manifest);
        assert_ne!(after, manifest);
        assert_eq!(
            current_file_state(&local_root.join("a.txt")).unwrap(),
            local_state
        );
        assert_eq!(
            std::fs::read_to_string(local_root.join("a.txt")).unwrap(),
            "content"
        );
        assert!(trash_names(target).is_empty());
        assert_eq!(sync_docs(&env, &after), after);
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[test]
    fn test_failed_backup_keeps_the_local_file() {
        let env = setup_test_env("backup_failure");
        let (local_root, vault_root, target) = &env;
        std::fs::write(local_root.join("a.txt"), "old local").unwrap();
        let manifest = sync_docs(&env, &FolderSyncManifest::default());
        std::fs::write(vault_root.join("a.txt"), "new vault version").unwrap();

        // A regular file in place of the Trash directory
        let trash = local_trash_root(target).unwrap();
        std::fs::create_dir_all(trash.parent().unwrap()).unwrap();
        std::fs::write(&trash, "").unwrap();
        assert_eq!(sync_docs(&env, &manifest), manifest);
        assert_eq!(
            std::fs::read_to_string(local_root.join("a.txt")).unwrap(),
            "old local"
        );
        assert_eq!(dir_names(local_root), ["a.txt"]);

        // It is retried once the Trash works again
        std::fs::remove_file(&trash).unwrap();
        sync_docs(&env, &manifest);
        assert_eq!(
            std::fs::read_to_string(local_root.join("a.txt")).unwrap(),
            "new vault version"
        );
        assert_eq!(trash_names(target), ["a.txt"]);
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[test]
    fn test_failed_replacement_removes_its_trash_entry() {
        let env = setup_test_env("rename_failure");
        let (local_root, _, target) = &env;
        let local = local_root.join("a.txt");
        std::fs::write(&local, "old local").unwrap();
        let state = current_file_state(&local).unwrap();

        // The final rename fails because the temporary file does not exist
        let missing = local_root.join("missing.tmp");
        assert!(replace_local_file(
            &missing,
            &local,
            state.as_ref(),
            Backup::Trash(target),
            &DiskSpace::new(None)
        )
        .is_err());
        assert_eq!(std::fs::read_to_string(&local).unwrap(), "old local");
        // The Trash itself was used
        assert!(local_trash_root(target).unwrap().join("files").is_dir());
        assert!(trash_names(target).is_empty());
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[test]
    fn test_backup_to_another_file_system_is_a_copy() {
        use std::os::unix::fs::MetadataExt;
        let env = setup_test_env("backup_exdev");
        let (local_root, _, target) = &env;
        let local = local_root.join("a.txt");
        std::fs::write(&local, "old local").unwrap();
        set_age(&local, 5000);
        let read_only = std::os::unix::fs::PermissionsExt::from_mode(0o444);
        std::fs::set_permissions(&local, read_only).unwrap();

        let shm = Path::new("/dev/shm");
        let other_device = std::fs::metadata(shm)
            .is_ok_and(|m| m.dev() != std::fs::metadata(&local).unwrap().dev());
        let trash = shm.join(format!("mycloud_test_trash_{}", std::process::id()));
        if !other_device || std::fs::create_dir(&trash).is_err() {
            // No second writable file system to test with
            let _ = std::fs::remove_dir_all(target.parent().unwrap());
            return;
        }
        let entry = backup_local_file_to_trash(&local, &trash, &DiskSpace::new(None)).unwrap();
        assert_eq!(std::fs::read_to_string(&local).unwrap(), "old local");
        assert_eq!(
            std::fs::read_to_string(&entry.data_path).unwrap(),
            "old local"
        );
        assert_eq!(
            current_file_state(&entry.data_path).unwrap(),
            current_file_state(&local).unwrap()
        );
        assert!(entry.info_path.exists());
        entry.discard();
        for dir in ["files", "info"] {
            assert!(dir_names(&trash.join(dir)).is_empty());
        }
        let _ = std::fs::remove_dir_all(&trash);
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[test]
    fn test_copy_with_unexpected_length_is_refused() {
        let env = setup_test_env("length_mismatch");
        let (local_root, vault_root, target) = &env;
        let (local, vault) = (local_root.join("a.txt"), vault_root.join("a.txt"));
        let download = TransferDirection::Download {
            backup: Backup::Trash(target),
            space: &DiskSpace::new(None),
        };
        for (src, dst, direction) in [
            (&vault, &local, download),
            (
                &local,
                &vault,
                TransferDirection::Upload {
                    entry: None,
                    mode: CopyMode::Source,
                },
            ),
        ] {
            std::fs::write(src, "source content").unwrap();
            std::fs::write(dst, "destination").unwrap();
            let real = current_file_state(src).unwrap().unwrap();
            let dst_state = current_file_state(dst).unwrap();
            for size in [0, real.size - 1, real.size + 1] {
                let scanned = FileEntryState {
                    size,
                    ..real.clone()
                };
                assert!(transfer_file(src, &scanned, dst, dst_state.as_ref(), direction).is_err());
                assert_eq!(std::fs::read_to_string(dst).unwrap(), "destination");
            }
            for root in [local_root, vault_root] {
                assert_eq!(dir_names(root), ["a.txt"]);
            }
        }

        // A download whose source got another date since the scan is refused too
        std::fs::write(&vault, "source content").unwrap();
        let scanned = current_file_state(&vault).unwrap().unwrap();
        let local_state = current_file_state(&local).unwrap();
        set_age(&vault, 5000);
        assert!(transfer_file(&vault, &scanned, &local, local_state.as_ref(), download).is_err());
        assert_eq!(dir_names(local_root), ["a.txt"]);
        assert!(trash_names(target).is_empty());
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[test]
    fn test_read_only_files_are_transferred_with_their_date() {
        use std::os::unix::fs::PermissionsExt;
        let env = setup_test_env("read_only");
        let (local_root, vault_root, target) = &env;
        let local = local_root.join("a.txt");
        std::fs::write(&local, "read-only").unwrap();
        set_age(&local, 5000);
        std::fs::set_permissions(&local, std::fs::Permissions::from_mode(0o444)).unwrap();
        let manifest = sync_docs(&env, &FolderSyncManifest::default());
        assert_eq!(read(vault_root.join("a.txt")), "read-only");
        assert_eq!(manifest.files.get("a.txt"), synced_entry(&local).as_ref());
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[test]
    fn test_unsettled_mount_only_allows_safe_uploads() {
        let env = setup_test_env("unsettled");
        let (local_root, vault_root, target) = &env;
        for name in [
            "edited.txt",
            "edited_and_missing.txt",
            "missing_in_vault.txt",
            "deleted_locally.txt",
            "edited_in_vault.txt",
            "conflict.txt",
            "same.txt",
        ] {
            std::fs::write(local_root.join(name), "synced").unwrap();
        }
        let manifest = sync_docs(&env, &FolderSyncManifest::default());

        std::fs::write(local_root.join("new.txt"), "new file").unwrap();
        std::fs::write(local_root.join("edited.txt"), "edited here").unwrap();
        std::fs::write(local_root.join("edited_and_missing.txt"), "edited, too").unwrap();
        std::fs::remove_file(vault_root.join("edited_and_missing.txt")).unwrap();
        std::fs::remove_file(vault_root.join("missing_in_vault.txt")).unwrap();
        std::fs::remove_file(local_root.join("deleted_locally.txt")).unwrap();
        std::fs::write(vault_root.join("edited_in_vault.txt"), "vault edit").unwrap();
        std::fs::write(local_root.join("conflict.txt"), "local side").unwrap();
        std::fs::write(vault_root.join("conflict.txt"), "the vault side").unwrap();
        std::fs::write(vault_root.join("new_in_vault.txt"), "from elsewhere").unwrap();
        std::fs::write(local_root.join("both_new.txt"), "local").unwrap();
        std::fs::write(vault_root.join("both_new.txt"), "in the vault").unwrap();

        let after = sync_unsettled(&env, &manifest);
        for (name, content) in [
            ("new.txt", "new file"),
            ("edited.txt", "edited here"),
            ("edited_and_missing.txt", "edited, too"),
        ] {
            assert_eq!(read(vault_root.join(name)), content);
            assert_eq!(
                after.files.get(name),
                synced_entry(&local_root.join(name)).as_ref()
            );
        }
        // Everything else keeps both sides and its manifest entry
        for name in [
            "missing_in_vault.txt",
            "deleted_locally.txt",
            "edited_in_vault.txt",
            "conflict.txt",
            "same.txt",
            "new_in_vault.txt",
            "both_new.txt",
        ] {
            assert_eq!(after.files.get(name), manifest.files.get(name), "{name}");
        }
        assert_eq!(read(local_root.join("missing_in_vault.txt")), "synced");
        assert!(!vault_root.join("missing_in_vault.txt").exists());
        assert!(!local_root.join("deleted_locally.txt").exists());
        assert_eq!(read(vault_root.join("deleted_locally.txt")), "synced");
        assert_eq!(read(local_root.join("edited_in_vault.txt")), "synced");
        assert_eq!(read(local_root.join("conflict.txt")), "local side");
        assert_eq!(read(vault_root.join("conflict.txt")), "the vault side");
        assert!(!local_root.join("new_in_vault.txt").exists());
        assert_eq!(read(local_root.join("both_new.txt")), "local");
        assert_eq!(read(vault_root.join("both_new.txt")), "in the vault");
        for root in [local_root, vault_root] {
            assert!(!dir_names(root).iter().any(|n| is_conflict_file(n)));
        }
        assert!(trash_names(target).is_empty());
        assert!(!target.join("Trash").exists());
        assert_eq!(sync_unsettled(&env, &after), after);

        // Once the mount has settled, everything that was held back is done
        let settled = sync_docs(&env, &after);
        assert!(!local_root.join("missing_in_vault.txt").exists());
        assert!(!vault_root.join("deleted_locally.txt").exists());
        assert_eq!(read(local_root.join("edited_in_vault.txt")), "vault edit");
        assert_eq!(read(local_root.join("new_in_vault.txt")), "from elsewhere");
        assert_eq!(read(vault_root.join("conflict.txt")), "local side");
        assert_eq!(read(vault_root.join("both_new.txt")), "local");
        let conflicts = dir_names(local_root)
            .into_iter()
            .filter(|n| is_conflict_file(n));
        assert_eq!(conflicts.count(), 2);
        assert_eq!(
            trash_names(target),
            ["edited_in_vault.txt", "missing_in_vault.txt"]
        );
        assert_eq!(sync_docs(&env, &settled), settled);
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[test]
    fn test_held_deletions_do_not_trigger_the_mass_deletion_guard() {
        let env = setup_test_env("unsettled_guard");
        let (local_root, vault_root, target) = &env;
        for i in 0..5 {
            std::fs::write(local_root.join(format!("f{i}.txt")), "synced").unwrap();
        }
        let manifest = sync_docs(&env, &FolderSyncManifest::default());
        for i in 0..5 {
            std::fs::remove_file(vault_root.join(format!("f{i}.txt"))).unwrap();
        }
        let now = Instant::now();
        assert_eq!(
            sync_docs_at(&env, &manifest, false, now, 0, 3),
            Ok(manifest.clone())
        );
        assert_eq!(dir_names(local_root).len(), 5);
        assert!(sync_docs_at(&env, &manifest, true, now, 0, 3).is_err());
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[test]
    fn test_empty_vault_file_is_replaced_after_the_delay() {
        let env = setup_test_env("heal");
        let (local_root, vault_root, target) = &env;
        std::fs::write(local_root.join("a.txt"), "good content").unwrap();
        std::fs::write(local_root.join("deleted.txt"), "not wanted").unwrap();
        let manifest = sync_docs(&env, &FolderSyncManifest::default());
        std::fs::remove_file(local_root.join("deleted.txt")).unwrap();
        for name in ["a.txt", "deleted.txt"] {
            std::fs::write(vault_root.join(name), "").unwrap();
        }
        // Unknown to the manifest
        std::fs::write(local_root.join("b.txt"), "no entry").unwrap();
        std::fs::write(vault_root.join("b.txt"), "").unwrap();

        let start = Instant::now();
        let sync = |manifest: &FolderSyncManifest, settled, minutes| {
            sync_docs_at(&env, manifest, settled, start, minutes, 100).unwrap()
        };
        for minutes in [0, 4, 8, 12, 14] {
            assert_eq!(sync(&manifest, true, minutes), manifest);
        }
        assert!(!target.join("Trash").exists());
        // Never while unsettled, and that time does not count
        assert_eq!(sync(&manifest, false, 16), manifest);
        for minutes in [17, 21, 25, 29, 31] {
            assert_eq!(sync(&manifest, true, minutes), manifest);
        }
        assert!(!target.join("Trash").exists());

        // The first cycle after the delay only marks the entry of the local file
        let marked = sync(&manifest, true, 32);
        assert_eq!(read(vault_root.join("a.txt")), "");
        let entry = &marked.files["a.txt"];
        assert!(entry.is_about_to_be_replaced());
        assert_eq!(entry.vault, manifest.files["a.txt"].vault);
        assert_eq!(
            entry.pending.as_ref().unwrap().replaced,
            Some(entry.vault.clone())
        );
        // These two need no preparation
        assert_eq!(read(vault_root.join("b.txt")), "no entry");
        assert!(!vault_root.join("deleted.txt").exists());
        assert!(!marked.files.contains_key("deleted.txt"));

        let healed = sync(&marked, true, 33);
        assert_eq!(dir_names(local_root), ["a.txt", "b.txt"]);
        for (name, content) in [("a.txt", "good content"), ("b.txt", "no entry")] {
            assert_eq!(read(local_root.join(name)), content);
            assert_eq!(read(vault_root.join(name)), content);
            assert_eq!(
                healed.files.get(name),
                synced_entry(&local_root.join(name)).as_ref()
            );
        }
        let trashed_names = dir_names(&target.join("Trash/home/Documents"));
        assert_eq!(trashed_names.len(), 3, "{trashed_names:?}");
        for stem in ["a", "b", "deleted"] {
            assert!(
                trashed_names
                    .iter()
                    .any(|n| n.starts_with(&format!("{stem}.deleted-")) && n.ends_with(".txt")),
                "{trashed_names:?}"
            );
        }
        assert!(trash_names(target).is_empty());
        let log = load_activity_log(target);
        let count = |kind| log.iter().filter(|e| e.kind == kind).count();
        assert_eq!(count(SyncActivityKind::Trashed), 3);
        // Two files at first and two replacements
        assert_eq!(count(SyncActivityKind::Uploaded), 4);
        assert_eq!(sync(&healed, true, 60), healed);
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[test]
    fn test_changed_empty_vault_file_restarts_the_delay() {
        let env = setup_test_env("heal_restart");
        let (local_root, vault_root, target) = &env;
        let vault = vault_root.join("a.txt");
        std::fs::write(local_root.join("a.txt"), "good content").unwrap();
        let manifest = sync_docs(&env, &FolderSyncManifest::default());
        let start = Instant::now();
        let is_held =
            |minutes| sync_docs_at(&env, &manifest, true, start, minutes, 100).unwrap() == manifest;

        // Written just now, which looks like a date that follows the clock
        std::fs::write(&vault, "").unwrap();
        assert!(is_held(0));
        // The date stayed behind, so it was a real write
        set_age(&vault, 60);
        assert!([4, 8, 12, 16].into_iter().all(is_held));
        // Written again
        set_age(&vault, 30);
        assert!([18, 22, 26, 30, 32].into_iter().all(is_held));
        // Normal in between
        std::fs::write(&vault, "good content").unwrap();
        sync_docs_at(&env, &manifest, true, start, 33, 100).unwrap();
        std::fs::write(&vault, "").unwrap();
        set_age(&vault, 30);
        assert!([34, 38, 42, 46, 48].into_iter().all(is_held));
        // Nobody looked for a while, for example because sync was paused
        assert!([60, 64, 68, 72, 74].into_iter().all(is_held));
        // Another mount
        require_vault_check(target);
        assert!([75, 79, 83, 87, 89].into_iter().all(is_held));
        reset_sync_state(target).unwrap();
        assert!([90, 94, 98, 102, 104].into_iter().all(is_held));
        // Resetting another vault changes nothing
        require_vault_check(&target.join("another"));
        assert!(!is_held(105));
        assert_eq!(read(local_root.join("a.txt")), "good content");
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[test]
    fn test_empty_file_date_that_follows_the_clock_is_stable() {
        let env = setup_test_env("clock_date");
        let path = env.0.join("a.txt");
        std::fs::write(&path, "").unwrap();
        for age in [0, 5] {
            set_age(&path, age);
            assert_eq!(
                EmptyFileDate::observe(&path).unwrap(),
                Some(EmptyFileDate::FollowsClock)
            );
        }
        set_age(&path, 100);
        assert!(matches!(
            EmptyFileDate::observe(&path).unwrap(),
            Some(EmptyFileDate::Fixed(_))
        ));
        std::fs::write(&path, "x").unwrap();
        assert_eq!(EmptyFileDate::observe(&path).unwrap(), None);
        let _ = std::fs::remove_dir_all(env.2.parent().unwrap());
    }

    #[test]
    fn test_interrupted_replacement_never_deletes_the_local_file() {
        use std::os::unix::fs::PermissionsExt;
        let env = setup_test_env("heal_upload_failure");
        let (local_root, vault_root, target) = &env;
        let local = local_root.join("a.txt");
        std::fs::write(&local, "good content").unwrap();
        let manifest = sync_docs(&env, &FolderSyncManifest::default());
        std::fs::write(vault_root.join("a.txt"), "").unwrap();
        let start = Instant::now();
        let sync = |manifest: &FolderSyncManifest, settled, minutes| {
            sync_docs_at(&env, manifest, settled, start, minutes, 100).unwrap()
        };
        for minutes in [0, 4, 8, 12] {
            assert_eq!(sync(&manifest, true, minutes), manifest);
        }
        let marked = sync(&manifest, true, 15);

        std::fs::set_permissions(&local, std::fs::Permissions::from_mode(0o000)).unwrap();
        if File::open(&local).is_ok() {
            // Running as root: permission bits are not enforced
            let _ = std::fs::remove_dir_all(target.parent().unwrap());
            return;
        }
        let failed = sync(&marked, true, 16);
        assert!(!vault_root.join("a.txt").exists());
        assert_eq!(failed, marked);
        std::fs::set_permissions(&local, std::fs::Permissions::from_mode(0o644)).unwrap();

        // `failed` equals the manifest saved before the replacement, so a crash in between ends here as well
        for settled in [true, false] {
            let _ = std::fs::remove_file(vault_root.join("a.txt"));
            let after = sync(&failed, settled, 17);
            assert_eq!(read(local.clone()), "good content");
            assert_eq!(read(vault_root.join("a.txt")), "good content");
            assert_eq!(after.files.get("a.txt"), synced_entry(&local).as_ref());
        }
        assert!(trash_names(target).is_empty());
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[test]
    fn test_failed_move_of_an_empty_vault_file_keeps_holding() {
        let env = setup_test_env("heal_move_failure");
        let (local_root, vault_root, target) = &env;
        std::fs::write(local_root.join("a.txt"), "good content").unwrap();
        std::fs::write(vault_root.join("a.txt"), "").unwrap();
        // A regular file in place of the vault Trash
        std::fs::write(target.join("Trash"), "").unwrap();
        let start = Instant::now();
        for minutes in [0, 4, 8, 12, 15, 16] {
            let empty = FolderSyncManifest::default();
            let after = sync_docs_at(&env, &empty, true, start, minutes, 100).unwrap();
            assert_eq!(without_folders(after), empty);
            assert_eq!(read(local_root.join("a.txt")), "good content");
            assert_eq!(read(vault_root.join("a.txt")), "");
        }
        std::fs::remove_file(target.join("Trash")).unwrap();
        sync_docs_at(&env, &FolderSyncManifest::default(), true, start, 17, 100).unwrap();
        assert_eq!(read(vault_root.join("a.txt")), "good content");
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    /// A file that was synced as empty and has been filled locally; its vault copy is still empty but has got
    /// another date, which is `vault_age` seconds ago.
    fn filled_empty_file(
        test_name: &str,
        vault_age: u64,
    ) -> ((PathBuf, PathBuf, PathBuf), FolderSyncManifest) {
        let env = setup_test_env(test_name);
        std::fs::write(env.0.join("a.txt"), "").unwrap();
        set_age(&env.0.join("a.txt"), 9000);
        let manifest = sync_docs(&env, &FolderSyncManifest::default());
        set_age(&env.1.join("a.txt"), vault_age);
        std::fs::write(env.0.join("a.txt"), "now with content").unwrap();
        (env, manifest)
    }

    #[test]
    fn test_filled_empty_file_replaces_a_vault_copy_with_another_date_only_via_the_trash() {
        let (env, manifest) = filled_empty_file("empty_filled", 5000);
        // The vault copy may have content that is not shown yet
        assert_held_back_unsettled(&env, &manifest);

        let after = sync_docs(&env, &manifest);
        assert_eq!(read(env.1.join("a.txt")), "now with content");
        let trashed_name = dir_names(&env.2.join("Trash/home/Documents"))
            .into_iter()
            .find(|n| n.starts_with("a.deleted-") && n.ends_with(".txt"))
            .unwrap();
        assert_eq!(
            read(env.2.join("Trash/home/Documents").join(trashed_name)),
            ""
        );
        assert_eq!(sync_docs(&env, &after), after);
        let _ = std::fs::remove_dir_all(env.2.parent().unwrap());
    }

    #[test]
    fn test_filled_empty_file_waits_while_rclone_does_not_know_the_cloud_copy() {
        // Moving a file whose date follows the clock would not move the copy in the cloud
        let (env, manifest) = filled_empty_file("empty_filled_unknown", 0);
        assert_held_back(&env, &manifest);
        set_age(&env.1.join("a.txt"), 100);
        sync_docs(&env, &manifest);
        assert_eq!(read(env.1.join("a.txt")), "now with content");
        assert!(dir_names(&env.2.join("Trash/home/Documents"))
            .iter()
            .any(|n| n.starts_with("a.deleted-") && n.ends_with(".txt")));
        let _ = std::fs::remove_dir_all(env.2.parent().unwrap());
    }

    #[test]
    fn test_deleting_an_empty_file_does_not_delete_a_vault_copy_with_another_date() {
        let (env, manifest) = filled_empty_file("empty_deleted", 5000);
        std::fs::remove_file(env.0.join("a.txt")).unwrap();
        let after = sync_docs(&env, &manifest);
        // It may be an edit, which wins over the deletion
        assert_eq!(read(env.0.join("a.txt")), "");
        assert!(env.1.join("a.txt").exists());
        assert!(!env.2.join("Trash").exists());
        // The hidden content arrives as soon as it is shown
        std::fs::write(env.1.join("a.txt"), "written elsewhere").unwrap();
        sync_docs(&env, &after);
        assert_eq!(read(env.0.join("a.txt")), "written elsewhere");
        let _ = std::fs::remove_dir_all(env.2.parent().unwrap());
    }

    fn assert_held_back_unsettled(
        env: &(PathBuf, PathBuf, PathBuf),
        manifest: &FolderSyncManifest,
    ) {
        let vault = scan_tree(&env.1, true).unwrap().files;
        assert_eq!(&sync_unsettled(env, manifest), manifest);
        assert_eq!(scan_tree(&env.1, true).unwrap().files, vault);
        assert!(!env.2.join("Trash").exists());
    }

    /// The entry of a file whose empty vault copy is about to be replaced
    fn mark(manifest: &mut FolderSyncManifest, name: &str) {
        let entry = manifest.files.get_mut(name).unwrap();
        entry.pending = Some(PendingUpload {
            replaced: entry.last_confirmed(),
            ..PendingUpload::default()
        });
    }

    #[test]
    fn test_local_version_is_kept_beside_a_recovered_vault_version_after_the_mark() {
        let env = setup_test_env("marked_recovered");
        let (local_root, vault_root, target) = &env;
        std::fs::write(local_root.join("a.txt"), "old version").unwrap();
        let mut marked = sync_docs(&env, &FolderSyncManifest::default());
        mark(&mut marked, "a.txt");

        // The upload of another device is complete at last. Theirs is most likely the newer version.
        std::fs::write(vault_root.join("a.txt"), "version from elsewhere").unwrap();
        let after = sync_docs(&env, &marked);
        for root in [local_root, vault_root] {
            let names = dir_names(root);
            assert_eq!(names.len(), 2);
            assert_eq!(read(root.join("a.txt")), "version from elsewhere");
            let copy = names.iter().find(|name| is_conflict_file(name)).unwrap();
            assert_eq!(read(root.join(copy)), "old version");
        }
        assert!(trash_names(target).is_empty());

        // Unchanged on both sides, the mark goes away
        let mut marked = after.clone();
        mark(&mut marked, "a.txt");
        assert_eq!(sync_docs(&env, &marked), after);
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[test]
    fn test_manifest_is_compatible_with_v7() {
        #[derive(Deserialize)]
        struct EntryOfV7 {
            size: u64,
            mtime_secs: i64,
        }
        #[derive(Deserialize)]
        struct ManifestOfV7 {
            version: u32,
            local_root: Option<String>,
            files: BTreeMap<String, EntryOfV7>,
        }
        let plain = r#"{"version":1,"local_root":"/l","files":{"a":{"size":3,"mtime_secs":5}}}"#;
        let mut manifest: FolderSyncManifest = serde_json::from_str(plain).unwrap();
        assert_eq!(serde_json::to_string(&manifest).unwrap(), plain);

        let entry = manifest.files.get_mut("a").unwrap();
        assert_eq!((entry.local_mtime_ns, &entry.pending), (None, &None));
        entry.local_mtime_ns = Some(4_123_456_789);
        entry.vault.cloud_mtime_secs = Some(77);
        entry.pending = Some(PendingUpload {
            run: Some("run".to_string()),
            since_secs: 9,
            replaced: Some(entry.vault.clone()),
            superseded: Vec::new(),
            raw_path: Some("raw/a".to_string()),
            origin: VersionOrigin::Vault,
            content: None,
        });
        let full = serde_json::to_string(&manifest).unwrap();
        assert_eq!(
            serde_json::from_str::<FolderSyncManifest>(&full).unwrap(),
            manifest
        );
        let old: ManifestOfV7 = serde_json::from_str(&full).unwrap();
        assert_eq!((old.version, old.local_root.as_deref()), (1, Some("/l")));
        assert_eq!((old.files["a"].size, old.files["a"].mtime_secs), (3, 5));
    }

    #[test]
    fn test_a_file_edited_often_while_its_upload_waits_keeps_its_oldest_versions() {
        let run = Some("run");
        let edit = |date: i64| {
            let version = VaultVersion {
                size: 3,
                mtime_secs: date,
                cloud_mtime_secs: None,
            };
            ManifestEntry::synced(version, None, None, run, VersionOrigin::ThisComputer)
        };
        let shown = |date: i64| FileEntryState {
            size: 3,
            mtime_secs: date,
            mtime_ns: None,
        };
        let many = i64::try_from(MAX_SUPERSEDED).unwrap() * 2;
        let mut entry = edit(0);
        // Far enough apart that no date stands for its neighbour
        for n in 1..=many {
            let mut next = edit(n * 100);
            next.follow(&entry);
            entry = next;
        }
        assert_eq!(entry.superseded().len(), MAX_SUPERSEDED);
        for n in (0..20).chain(many - 20..many) {
            assert!(entry.is_vault_reverted(&shown(n * 100)), "{n}");
        }
        assert!(!entry.is_vault_reverted(&shown(50)));
    }

    #[test]
    fn test_entry_of_v7_gets_the_exact_date_with_the_next_sync() {
        let env = setup_test_env("v7_entry");
        let local = env.0.join("a.txt");
        std::fs::write(&local, "content").unwrap();
        let synced = sync_docs(&env, &FolderSyncManifest::default());
        let mut old = synced.clone();
        let entry = old.files.get_mut("a.txt").unwrap();
        entry.local_mtime_ns = None;
        // Within the tolerance that v7 had
        entry.vault.mtime_secs += 2;
        let after = sync_docs(&env, &old);
        assert_eq!(
            after.files["a.txt"].local_mtime_ns,
            synced.files["a.txt"].local_mtime_ns
        );
        assert!(
            load_activity_log(&env.2).len() == 1,
            "only the first upload"
        );
        let _ = std::fs::remove_dir_all(env.2.parent().unwrap());
    }

    #[test]
    fn test_conflict_copy_with_unexpected_length_is_not_downloaded() {
        let env = setup_test_env("conflict_length");
        let (local_root, vault_root, target) = &env;
        std::fs::write(local_root.join("a.txt"), "local side").unwrap();
        std::fs::write(vault_root.join("a.txt"), "the vault side").unwrap();
        // Between the scan and the download the vault starts to show the renamed file as empty
        let empty_conflict_copy = || {
            for name in dir_names(vault_root) {
                if is_conflict_file(&name) {
                    std::fs::write(vault_root.join(name), "").unwrap();
                }
            }
            Ok(())
        };
        let manifest = reconcile_folder_with_guard(
            local_root,
            vault_root,
            target,
            "Documents",
            false,
            &FolderSyncManifest::default(),
            None,
            100,
            &empty_conflict_copy,
        )
        .unwrap();
        assert_eq!(dir_names(local_root), ["a.txt"]);
        assert_eq!(manifest.files.len(), 1);
        assert_eq!(read(vault_root.join("a.txt")), "local side");
        assert_eq!(dir_names(vault_root).len(), 2);
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    async fn sync_custom_folder(
        env: &(PathBuf, PathBuf, PathBuf),
        slot: &'static crate::process::RawMountSlot,
    ) -> Result<CycleReport, String> {
        sync_custom_folder_on(env, slot, None).await
    }

    async fn sync_custom_folder_on(
        env: &(PathBuf, PathBuf, PathBuf),
        slot: &'static crate::process::RawMountSlot,
        raw_mount: Option<&Path>,
    ) -> Result<CycleReport, String> {
        sync_custom_folder_with_status(env, slot, raw_mount, &SyncStatusBoard::default()).await
    }

    /// Makes the folder of a test one that is only uploaded, or one that is synced in both directions.
    fn set_upload_only(env: &(PathBuf, PathBuf, PathBuf), upload_only: bool) {
        let mark = env.2.parent().unwrap().join("upload-only");
        if upload_only {
            std::fs::write(mark, "").unwrap();
        } else {
            std::fs::remove_file(mark).unwrap();
        }
    }

    fn upload_only_folders(env: &(PathBuf, PathBuf, PathBuf)) -> BTreeSet<FolderKey> {
        let is_marked = env.2.parent().unwrap().join("upload-only").exists();
        is_marked
            .then(|| FolderKey::custom("Work"))
            .into_iter()
            .collect()
    }

    async fn sync_custom_folder_with_status(
        env: &(PathBuf, PathBuf, PathBuf),
        slot: &'static crate::process::RawMountSlot,
        raw_mount: Option<&Path>,
        status: &SyncStatusBoard,
    ) -> Result<CycleReport, String> {
        reset_trash_prune_throttle();
        let custom = [CustomSyncFolder {
            alias: "Work".to_string(),
            local_path: env.0.to_string_lossy().to_string(),
            enabled: true,
            upload_only: false,
        }];
        execute_home_sync_inner(
            None,
            status,
            "true",
            &env.2,
            raw_mount,
            &[],
            &custom,
            upload_only_folders(env),
            false,
            "127.0.0.1:5572",
            "mycloud",
            "test_pass",
            SyncSafetyPolicy {
                trash_max_size_mb: 1,
                ..SyncSafetyPolicy::default()
            },
            deselections(),
            slot,
        )
        .await
    }

    #[tokio::test]
    async fn test_sync_stops_when_rclone_is_restarted_meanwhile() {
        use crate::process::{fake_rc, RawMountSlot};
        let _lock = TEST_SYNC_MUTEX.lock().await;
        let env = setup_test_env("mount_replaced");
        let (local_root, _, target) = &env;
        let vault_dir = target.join("custom/Work");
        std::fs::create_dir_all(&vault_dir).unwrap();
        std::fs::write(local_root.join("local.txt"), "local").unwrap();
        std::fs::write(vault_dir.join("vault.txt"), "vault").unwrap();

        static SLOT: RawMountSlot = RawMountSlot::empty();
        static ADDR: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        let addr = fake_rc::serve(|command, _| {
            // The next rclone starts while the old mount is being declared settled
            if command == "vfs/stats" {
                fake_rc::install_mount(&SLOT, ADDR.get().unwrap());
            }
            fake_rc::reply(command, false)
        })
        .await;
        ADDR.set(addr.clone()).unwrap();
        fake_rc::install_mount(&SLOT, &addr);
        let old = SLOT.current().unwrap();

        let err = sync_custom_folder(&env, &SLOT).await.unwrap_err();
        assert!(err.contains("restarted"), "{err}");
        assert!(old.is_settled());
        assert!(!SLOT.current().unwrap().is_settled());
        assert_eq!(dir_names(local_root), ["local.txt"]);
        assert_eq!(dir_names(&vault_dir), ["vault.txt"]);
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[tokio::test]
    async fn test_vault_identity_is_not_read_while_its_upload_is_pending() {
        use crate::process::{fake_rc, RawMountSlot, VAULT_IDENTITY_FILE};
        let _lock = TEST_SYNC_MUTEX.lock().await;
        let env = setup_test_env("identity_pending");
        let (local_root, _, target) = &env;
        let raw = target.parent().unwrap().join("raw");
        std::fs::create_dir_all(&raw).unwrap();
        std::fs::write(raw.join(VAULT_IDENTITY_FILE), "identity").unwrap();
        std::fs::write(local_root.join("a.txt"), "local").unwrap();
        let uploaded = target.join("custom/Work/a.txt");
        let bound = get_vault_id_path(target);

        // Name of the only leftover upload; empty: none is left
        static PENDING: std::sync::Mutex<&str> = std::sync::Mutex::new("");
        static SLOT: RawMountSlot = RawMountSlot::empty();
        let addr = fake_rc::serve(|command, _| match *PENDING.lock().unwrap() {
            "" => fake_rc::reply(command, false),
            name if command == "vfs/queue" => {
                serde_json::json!({ "queue": [{ "name": name, "id": 1 }] })
            }
            _ => fake_rc::reply(command, true),
        })
        .await;

        *PENDING.lock().unwrap() = VAULT_IDENTITY_FILE;
        fake_rc::install_mount(&SLOT, &addr);
        require_vault_check(target);
        sync_custom_folder_on(&env, &SLOT, Some(&raw))
            .await
            .unwrap();
        assert!(!uploaded.exists() && !bound.exists());

        // Another leftover does not block the uploads, which matters if it can never be finished
        *PENDING.lock().unwrap() = "big.bin";
        fake_rc::install_mount(&SLOT, &addr);
        sync_custom_folder_on(&env, &SLOT, Some(&raw))
            .await
            .unwrap();
        assert!(!SLOT.current().unwrap().is_settled());
        assert!(uploaded.exists() && bound.exists());

        // An identity that stays empty is reported with a way out
        *PENDING.lock().unwrap() = "";
        fake_rc::install_mount(&SLOT, &addr);
        require_vault_check(target);
        std::fs::write(raw.join(VAULT_IDENTITY_FILE), "").unwrap();
        let err = sync_custom_folder_on(&env, &SLOT, Some(&raw))
            .await
            .unwrap_err();
        assert!(err.contains("vfsMeta"), "{err}");
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[tokio::test]
    async fn test_cycle_that_waits_for_rclone_can_be_cancelled() {
        use crate::process::{fake_rc, RawMountSlot};
        let _lock = TEST_SYNC_MUTEX.lock().await;
        let env = setup_test_env("cancel_settle");
        // Accepts connections but never answers
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        static SLOT: RawMountSlot = RawMountSlot::empty();
        fake_rc::install_mount(&SLOT, &listener.local_addr().unwrap().to_string());
        let start = Instant::now();
        let cancel = async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            cancel_active_home_sync();
        };
        let (result, ()) = tokio::join!(sync_custom_folder(&env, &SLOT), cancel);
        assert!(result.unwrap_err().contains("cancelled"));
        assert!(start.elapsed() < Duration::from_millis(1500));
        let _ = std::fs::remove_dir_all(env.2.parent().unwrap());
    }

    /// What a cycle knows during the rclone run `run`, with these files (relative to the vault) held back
    fn view(run: &str, held: &[&str]) -> MountView {
        MountView {
            failing: HashSet::new(),
            run: Some(run.to_string()),
            held: HeldFiles::Leftovers {
                paths: held.iter().map(|path| path.to_string()).collect(),
                incomplete: false,
            },
            queue: None,
        }
    }

    fn sync_in_run(
        env: &(PathBuf, PathBuf, PathBuf),
        manifest: &FolderSyncManifest,
        view: &MountView,
        max_delete_threshold: u32,
    ) -> Result<FolderSyncManifest, String> {
        reconcile_folder_with_guard_scoped(
            &env.0,
            &env.1,
            &env.2,
            "home",
            "Documents",
            false,
            manifest,
            None,
            max_delete_threshold,
            view,
            Instant::now(),
            &mut VaultParents::default(),
            &|| Ok(()),
        )
    }

    /// Everything that a cycle can do with a file: content of the local file, the vault file, the copy in the
    /// desktop Trash, the one in the vault Trash and the conflict copy
    type Outcome = [Option<String>; 5];

    fn outcome(env: &(PathBuf, PathBuf, PathBuf), name: &str) -> Outcome {
        let (local_root, vault_root, target) = env;
        let read = |path: PathBuf| std::fs::read_to_string(path).ok();
        let stem = name.trim_end_matches(".txt");
        let copy = dir_names(local_root)
            .into_iter()
            .find(|n| is_conflict_file(n) && n.starts_with(stem));
        let vault_trashed = std::fs::read_dir(target.join("Trash/home/Documents"))
            .ok()
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .filter_map(|e| e.file_name().into_string().ok())
            .find(|n| n.starts_with(&format!("{stem}.deleted-")) && n.ends_with(".txt"));
        [
            read(local_root.join(name)),
            read(vault_root.join(name)),
            read(local_trash_root(target).unwrap().join("files").join(name)),
            vault_trashed.and_then(|n| read(target.join("Trash/home/Documents").join(n))),
            copy.and_then(|copy| read(vault_root.join(copy))),
        ]
    }

    #[test]
    fn test_every_case_of_the_decision_table() {
        const OLD: &str = "v0";
        const SYNCED: &str = "version 1";
        const EDITED: &str = "edited here";
        const OTHER: &str = "from another computer";
        let now = current_unix_secs() as i64;
        let (old_date, synced_date) = (now - 5000, now - 1000);
        let write = |path: &Path, content: &str, date: i64| {
            std::fs::write(path, content).unwrap();
            let mtime = unix_secs_to_system_time(date).unwrap();
            File::open(path).unwrap().set_modified(mtime).unwrap();
        };

        // The rclone run that had the upload in its queue; `Some(None)`: about to be replaced
        let runs = [None, Some(Some("now")), Some(Some("before")), Some(None)];
        let origins = [VersionOrigin::ThisComputer, VersionOrigin::Vault];
        let states = runs
            .into_iter()
            .flat_map(|run| origins.map(|origin| (run, origin)));
        for (pending_run, origin) in states {
            let is_only_known_here = pending_run.is_some() && origin.is_this_computer();
            // A version from the cloud is never an upload that can get lost
            let is_lost = matches!(pending_run, Some(Some("before") | None)) && is_only_known_here;
            let is_current = pending_run == Some(Some("now")) && is_only_known_here;
            for local in [Some(SYNCED), Some(EDITED), None] {
                for vault in [Some(SYNCED), None, Some(OTHER), Some(OLD)] {
                    let case =
                        format!("{pending_run:?} {origin:?}: local {local:?}, vault {vault:?}");
                    let env = setup_test_env("decision");
                    let mut manifest = FolderSyncManifest::default();
                    for name in ["a.txt", "b.txt"] {
                        write(&env.0.join(name), SYNCED, synced_date);
                        let mut entry = synced_entry(&env.0.join(name)).unwrap();
                        entry.pending = pending_run.map(|run| PendingUpload {
                            run: run.map(str::to_string),
                            since_secs: 1,
                            replaced: Some(VaultVersion {
                                size: OLD.len() as u64,
                                mtime_secs: old_date,
                                cloud_mtime_secs: None,
                            }),
                            origin,
                            ..PendingUpload::default()
                        });
                        manifest.files.insert(name.to_string(), entry);
                        match local {
                            Some(SYNCED) => {}
                            Some(content) => write(&env.0.join(name), content, now),
                            None => std::fs::remove_file(env.0.join(name)).unwrap(),
                        }
                        let date = match vault {
                            Some(SYNCED) => synced_date,
                            Some(OLD) => old_date,
                            _ => now,
                        };
                        if let Some(content) = vault {
                            write(&env.1.join(name), content, date);
                        }
                    }

                    let text = |content: &str| Some(content.to_string());
                    let is_reverted = vault == Some(OLD) && is_only_known_here;
                    let expected: Outcome = match (local, vault) {
                        (Some(SYNCED), Some(SYNCED)) => {
                            [text(SYNCED), text(SYNCED), None, None, None]
                        }
                        (Some(SYNCED), None) if is_lost => {
                            [text(SYNCED), text(SYNCED), None, None, None]
                        }
                        // Nobody has seen it, so nobody has deleted it
                        (Some(SYNCED), None) if is_current => {
                            [text(SYNCED), None, None, None, None]
                        }
                        (Some(SYNCED), None) => [None, None, text(SYNCED), None, None],
                        // Waits for the answer of the cloud
                        (Some(SYNCED), Some(OLD)) if is_current => {
                            [text(SYNCED), text(OLD), None, None, None]
                        }
                        (Some(SYNCED), Some(_)) if is_reverted => {
                            [text(SYNCED), text(SYNCED), None, None, None]
                        }
                        // Nobody else may have seen the local version. If the new one is older, it has waited for a
                        // connection.
                        (Some(SYNCED), Some(new)) if is_only_known_here || new == OLD => {
                            [text(new), text(new), None, None, text(SYNCED)]
                        }
                        (Some(SYNCED), Some(new)) => {
                            [text(new), text(new), text(SYNCED), None, None]
                        }
                        (Some(edit), None | Some(SYNCED)) => {
                            [text(edit), text(edit), None, None, None]
                        }
                        (Some(edit), Some(_)) if is_reverted => {
                            [text(edit), text(edit), None, None, None]
                        }
                        (Some(edit), Some(new)) => [text(edit), text(edit), None, None, text(new)],
                        (None, Some(SYNCED)) => [None, None, None, text(SYNCED), None],
                        (None, None) => [None, None, None, None, None],
                        (None, Some(_)) if is_reverted => [None, None, None, text(OLD), None],
                        (None, Some(new)) => [text(new), text(new), None, None, None],
                    };
                    // The mass deletion guard counts exactly the files that go to a Trash as deleted
                    let is_deletion = expected[0].is_none() && (local, vault) != (None, None);
                    let run = view("now", &[]);
                    let limited = sync_in_run(&env, &manifest, &run, 1);
                    assert_eq!(limited.is_err(), is_deletion, "{case}");
                    let after =
                        limited.unwrap_or_else(|_| sync_in_run(&env, &manifest, &run, 2).unwrap());

                    for name in ["a.txt", "b.txt"] {
                        assert_eq!(outcome(&env, name), expected, "{case}");
                        let entry = after.files.get(name);
                        assert_eq!(entry.is_some(), expected[0].is_some(), "{case}");
                        if let Some(entry) = entry {
                            let is_untouched = manifest.files.get(name) == Some(entry);
                            let run = entry.pending.as_ref().and_then(|p| p.run.as_deref());
                            assert!(is_untouched || run == Some("now"), "{case}: {entry:?}");
                            assert!(!entry.is_lost(Some("now")), "{case}");
                        }
                    }
                    // Nothing is left to do, except for the case that waits for the cloud
                    let again = sync_in_run(&env, &after, &run, 100).unwrap();
                    assert_eq!(again, after, "{case}");
                    assert_eq!(outcome(&env, "a.txt"), expected, "{case}");
                    let _ = std::fs::remove_dir_all(env.2.parent().unwrap());
                }
            }
        }
    }

    #[test]
    fn test_lost_cache_leads_to_a_new_upload() {
        let env = setup_test_env("lost_cache");
        let (local_root, vault_root, target) = &env;
        // Confirmed in an earlier run
        std::fs::write(local_root.join("edited.txt"), "first").unwrap();
        let mut manifest =
            sync_in_run(&env, &FolderSyncManifest::default(), &view("1", &[]), 100).unwrap();
        manifest.files.get_mut("edited.txt").unwrap().pending = None;
        let confirmed = manifest.files["edited.txt"].vault.clone();
        let first_state = current_file_state(&vault_root.join("edited.txt")).unwrap();

        // Several versions and a new file, all of them only in the cache of run 1
        std::fs::write(local_root.join("new.txt"), "new").unwrap();
        for content in ["second version", "the third version"] {
            std::fs::write(local_root.join("edited.txt"), content).unwrap();
            manifest = sync_in_run(&env, &manifest, &view("1", &[]), 100).unwrap();
            assert_eq!(read(vault_root.join("edited.txt")), content);
            let pending = manifest.files["edited.txt"].pending.as_ref().unwrap();
            assert_eq!(pending.replaced.as_ref(), Some(&confirmed));
        }
        assert_eq!(
            manifest.files["new.txt"].pending.as_ref().unwrap().replaced,
            None
        );

        // The cache is gone: the cloud has only the confirmed version
        std::fs::remove_file(vault_root.join("new.txt")).unwrap();
        std::fs::write(vault_root.join("edited.txt"), "first").unwrap();
        let mtime = unix_secs_to_system_time(first_state.unwrap().mtime_secs).unwrap();
        let file = File::open(vault_root.join("edited.txt")).unwrap();
        file.set_modified(mtime).unwrap();
        let after = sync_in_run(&env, &manifest, &view("2", &[]), 100).unwrap();
        for root in [local_root, vault_root] {
            assert_eq!(dir_names(root), ["edited.txt", "new.txt"]);
            assert_eq!(read(root.join("edited.txt")), "the third version");
            assert_eq!(read(root.join("new.txt")), "new");
        }
        assert!(trash_names(target).is_empty());
        assert!(!target.join("Trash").exists());
        let pending = after.files["edited.txt"].pending.as_ref().unwrap();
        assert_eq!(pending.run.as_deref(), Some("2"));
        assert_eq!(pending.replaced.as_ref(), Some(&confirmed));
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[test]
    fn test_write_with_nearly_the_same_date_and_the_same_size_is_uploaded() {
        let env = setup_test_env("torn_copy");
        let (local, vault) = (env.0.join("a.db"), env.1.join("a.db"));
        std::fs::write(&local, "block1 block2").unwrap();
        let copied_state = current_file_state(&local).unwrap().unwrap();
        let manifest = sync_docs(&env, &FolderSyncManifest::default());

        // A write that began before the copy ended, one millisecond after the recorded date
        std::fs::write(&local, "BLOCK1 block2").unwrap();
        let date = copied_state.mtime_ns.unwrap() + 1_000_000;
        let mtime = std::time::UNIX_EPOCH + Duration::from_nanos(date.unsigned_abs());
        File::open(&local).unwrap().set_modified(mtime).unwrap();
        let manifest = sync_docs(&env, &manifest);
        assert_eq!(read(vault.clone()), "BLOCK1 block2");
        assert_eq!(manifest.files["a.db"].local_mtime_ns, Some(date));

        // Other computers see only seconds, so every version needs a date of its own
        let first = manifest.files["a.db"].vault.mtime_secs;
        assert_eq!(first, copied_state.mtime_secs + 3);
        std::fs::write(&local, "BLOCK1 BLOCK2").unwrap();
        let manifest = sync_docs(&env, &manifest);
        assert_eq!(read(vault), "BLOCK1 BLOCK2");
        assert!(manifest.files["a.db"].vault.mtime_secs >= first + 3);
        assert_eq!(sync_docs(&env, &manifest), manifest);
        let _ = std::fs::remove_dir_all(env.2.parent().unwrap());
    }

    #[test]
    fn test_two_computers_see_edits_of_the_same_size_within_two_seconds() {
        let first = setup_test_env("computer_a");
        // The second computer shares the vault, but has its own files and its own state
        let base = first.2.parent().unwrap();
        let second = (base.join("local_b"), first.1.clone(), first.2.clone());
        std::fs::create_dir_all(&second.0).unwrap();
        std::fs::write(first.0.join("a.txt"), "aaaa").unwrap();
        let mut state_a = sync_docs(&first, &FolderSyncManifest::default());
        let mut state_b = sync_docs(&second, &FolderSyncManifest::default());

        for content in ["bbbb", "cccc"] {
            std::fs::write(first.0.join("a.txt"), content).unwrap();
            state_a = sync_docs(&first, &state_a);
            state_b = sync_docs(&second, &state_b);
            assert_eq!(read(second.0.join("a.txt")), content);
        }
        std::fs::write(second.0.join("a.txt"), "dddd").unwrap();
        state_b = sync_docs(&second, &state_b);
        state_a = sync_docs(&first, &state_a);
        for local_root in [&first.0, &second.0] {
            assert_eq!(dir_names(local_root), ["a.txt"]);
            assert_eq!(read(local_root.join("a.txt")), "dddd");
        }
        assert_eq!(sync_docs(&first, &state_a), state_a);
        assert_eq!(sync_docs(&second, &state_b), state_b);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn test_untranslated_leftover_holds_only_files_without_a_confirmed_state() {
        let env = setup_test_env("untranslated");
        let (local_root, vault_root, target) = &env;
        for name in ["confirmed.txt", "lost.txt"] {
            std::fs::write(local_root.join(name), "synced").unwrap();
        }
        let mut manifest = sync_docs(&env, &FolderSyncManifest::default());
        manifest.files.get_mut("lost.txt").unwrap().pending = Some(PendingUpload {
            run: Some("before".to_string()),
            ..PendingUpload::default()
        });
        for name in ["confirmed.txt", "lost.txt", "unknown.txt"] {
            std::fs::write(vault_root.join(name), "from the vault").unwrap();
        }
        std::fs::write(local_root.join("new.txt"), "new").unwrap();
        let mut incomplete = view("now", &[]);
        incomplete.held = HeldFiles::Leftovers {
            paths: HashSet::new(),
            incomplete: true,
        };
        let after = sync_in_run(&env, &manifest, &incomplete, 100).unwrap();
        assert_eq!(read(local_root.join("confirmed.txt")), "from the vault");
        assert_eq!(read(vault_root.join("new.txt")), "new");
        assert_eq!(read(local_root.join("lost.txt")), "synced");
        assert_eq!(after.files["lost.txt"], manifest.files["lost.txt"]);
        assert!(!local_root.join("unknown.txt").exists());
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[test]
    fn test_only_a_waiting_file_below_a_file_has_no_place_any_more() {
        let env = setup_test_env("below_a_file");
        let mount = crate::process::fake_rc::mount_at("127.0.0.1:1", &env.1, &env.0);
        std::fs::write(env.1.join("now_a_file"), "x").unwrap();
        std::fs::create_dir(env.1.join("folder")).unwrap();
        for (raw, expected) in [
            ("now_a_file/.aksync_diriv", true),
            ("now_a_file/deeper/x", true),
            ("now_a_file", false),
            ("folder/x", false),
            ("gone/x", false),
        ] {
            assert_eq!(mount.is_below_a_file(raw), expected, "{raw}");
        }
        let _ = std::fs::remove_dir_all(env.2.parent().unwrap());
    }

    /// The cloud behind a fake rclone. Raw paths are the plaintext ones, and sizes are those of raw files.
    #[derive(Default)]
    struct FakeCloud {
        queue: Vec<&'static str>,
        /// Size and date by path
        files: BTreeMap<String, (i64, i64)>,
        /// Contents by path, as far as a test needs them
        contents: BTreeMap<String, String>,
        keeps_no_dates: bool,
        slow_dates: bool,
        is_queue_broken: bool,
        is_down: bool,
        is_refresh_broken: bool,
        is_stat_broken: bool,
        /// A refresh by somebody else while the cloud is asked: this vault file gets this date
        date_during_question: Option<(PathBuf, i64)>,
        /// What a question fails with; empty: there is no connection
        error: &'static str,
        /// Directories that always fail
        broken_dirs: Vec<String>,
        /// Failed attempts for each file in the queue
        tries: u64,
        /// The connection breaks after this many listings
        listings_left: Option<usize>,
        /// Time that every listing takes
        delay: Duration,
        /// Every question and refresh
        asked: Vec<String>,
        /// The cloud can copy files by itself
        copies: bool,
        /// What a copy fails with; empty: it works
        copy_error: &'static str,
        /// Another computer replaces this file just before the next copy
        file_during_copy: Option<(String, (i64, i64))>,
        content_during_copy: Option<(String, String)>,
    }

    impl FakeCloud {
        fn reply(&mut self, command: &str, params: &serde_json::Value) -> serde_json::Value {
            use serde_json::json;
            let remote = params["remote"].as_str().unwrap_or_default();
            let with_dates = params["opt"]["noModTime"] != true;
            let item = |name: &str, (size, date): (i64, i64)| {
                let date = if with_dates {
                    rfc3339(date)
                } else {
                    String::new()
                };
                json!({ "Name": name, "Size": size, "ModTime": date, "IsDir": false })
            };
            match command {
                "vfs/queue" if self.is_queue_broken => json!({}),
                "vfs/queue" => {
                    let queue: Vec<_> = self
                        .queue
                        .iter()
                        .map(|name| json!({ "name": name, "id": name.len(), "tries": self.tries }))
                        .collect();
                    json!({ "queue": queue })
                }
                "vfs/stats" => json!({
                    "diskCache": { "uploadsInProgress": 0, "uploadsQueued": self.queue.len() }
                }),
                "vfs/refresh" if self.is_refresh_broken => {
                    json!({ "status": 500, "error": "no route to host" })
                }
                "vfs/refresh" => {
                    let dirs = params.as_object().unwrap().iter();
                    let mut dirs: Vec<&str> = dirs
                        .filter(|(key, _)| key.starts_with("dir"))
                        .map(|(_, dir)| dir.as_str().unwrap())
                        .collect();
                    if dirs.is_empty() {
                        dirs.push("");
                    }
                    self.asked.push(format!("refresh {}", dirs.join(" ")));
                    let result: serde_json::Map<_, _> = dirs
                        .iter()
                        .map(|dir| (dir.to_string(), "OK".into()))
                        .collect();
                    json!({ "result": result })
                }
                _ if self.is_down => {
                    self.asked.push("failed".to_string());
                    let error = match self.error {
                        "" => "no route to host",
                        error => error,
                    };
                    json!({ "status": 500, "error": error })
                }
                "operations/stat" if self.is_stat_broken => {
                    self.asked.push("broken stat".to_string());
                    json!({ "status": 500, "error": "this question is broken" })
                }
                "operations/list" if self.broken_dirs.iter().any(|dir| dir == remote) => {
                    self.asked.push(format!("broken {remote}"));
                    json!({ "status": 500, "error": "this directory is broken" })
                }
                "operations/fsinfo" => {
                    let without = 3_153_600_000_000_000_000i64;
                    let precision = if self.keeps_no_dates {
                        without
                    } else {
                        1_000_000
                    };
                    let features = json!({ "SlowModTime": self.slow_dates, "Copy": self.copies, "DirMove": true });
                    json!({ "Precision": precision, "Features": features })
                }
                "operations/copyfile" if !self.copy_error.is_empty() => {
                    self.asked.push("broken copy".to_string());
                    json!({ "status": 500, "error": self.copy_error })
                }
                "operations/copyfile" => {
                    self.files.extend(self.file_during_copy.take());
                    self.contents.extend(self.content_during_copy.take());
                    let path = |key: &str| params[key].as_str().unwrap().to_string();
                    let (from, to) = (path("srcRemote"), path("dstRemote"));
                    self.asked.push(format!("copy {from}"));
                    let (size, date) = self.files[&from];
                    // Without dates a copy has the time at which it was made
                    let date = if self.keeps_no_dates {
                        date + 999
                    } else {
                        date
                    };
                    self.files.insert(to.clone(), (size, date));
                    if let Some(content) = self.contents.get(&from).cloned() {
                        self.contents.insert(to, content);
                    }
                    json!({})
                }
                "operations/movefile" => {
                    let path = |key: &str| params[key].as_str().unwrap().to_string();
                    let (from, to) = (path("srcRemote"), path("dstRemote"));
                    self.asked.push(format!("move {from}"));
                    let file = self.files.remove(&from).unwrap();
                    self.files.insert(to.clone(), file);
                    if let Some(content) = self.contents.remove(&from) {
                        self.contents.insert(to, content);
                    }
                    json!({})
                }
                "operations/deletefile" => {
                    self.asked.push(format!("delete {remote}"));
                    self.files.remove(remote);
                    self.contents.remove(remote);
                    json!({})
                }
                "operations/list" => {
                    self.asked.push(format!("list {remote} {with_dates}"));
                    std::thread::sleep(self.delay);
                    if let Some(left) = &mut self.listings_left {
                        *left -= 1;
                        self.is_down = *left == 0;
                    }
                    let prefix = if remote.is_empty() {
                        String::new()
                    } else {
                        format!("{remote}/")
                    };
                    let paths = self.files.iter();
                    let mut list = BTreeMap::new();
                    for (path, file) in paths {
                        match path.strip_prefix(&prefix).map(|path| path.split_once('/')) {
                            Some(None) => {
                                let name = &path[prefix.len()..];
                                list.insert(name, item(name, *file));
                            }
                            Some(Some((dir, _))) => {
                                let mut folder = item(dir, (-1, 0));
                                folder["IsDir"] = json!(true);
                                list.insert(dir, folder);
                            }
                            None => {}
                        }
                    }
                    json!({ "list": list.into_values().collect::<Vec<_>>() })
                }
                "operations/stat" => {
                    self.asked.push(format!("stat {remote}"));
                    if let Some((path, date)) = &self.date_during_question {
                        set_date(path, *date);
                    }
                    let file = self.files.get(remote).map(|file| item(remote, *file));
                    json!({ "item": file })
                }
                "content" => {
                    self.asked.push(format!("content {remote}"));
                    json!(self.contents.get(remote).cloned().unwrap_or_default())
                }
                other => panic!("unexpected command {other}"),
            }
        }
    }

    fn rfc3339(secs: i64) -> String {
        // SAFETY: `gmtime_r` reads a valid time and writes only to the valid `tm` buffer.
        let tm = unsafe {
            let mut tm: libc::tm = std::mem::zeroed();
            libc::gmtime_r(&secs, &mut tm);
            tm
        };
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.5Z",
            tm.tm_year + 1900,
            tm.tm_mon + 1,
            tm.tm_mday,
            tm.tm_hour,
            tm.tm_min,
            tm.tm_sec
        )
    }

    fn raw_size(plain: u64) -> i64 {
        (64 + plain + plain.div_ceil(65536) * 40) as i64
    }

    fn cache_dir_of(env: &(PathBuf, PathBuf, PathBuf)) -> PathBuf {
        env.2.parent().unwrap().join("rclone-cache")
    }

    /// Whole sync cycles of the custom folder "Work" with a fake rclone and a fake cloud
    struct CloudTest {
        env: (PathBuf, PathBuf, PathBuf),
        cloud: std::sync::Arc<std::sync::Mutex<FakeCloud>>,
        slot: &'static crate::process::RawMountSlot,
        addr: String,
        _lock: tokio::sync::MutexGuard<'static, ()>,
    }

    impl CloudTest {
        async fn new(name: &str) -> Self {
            use crate::process::{fake_rc, RawMountSlot};
            let lock = TEST_SYNC_MUTEX.lock().await;
            let mut cloud = FakeCloud::default();
            let identity = crate::process::VAULT_IDENTITY_FILE.to_string();
            // Like every folder in the cloud
            cloud
                .files
                .insert(format!("custom/Work/{identity}"), (raw_size(16), 0));
            cloud.files.insert(identity, (raw_size(16), 0));
            let cloud = std::sync::Arc::new(std::sync::Mutex::new(cloud));
            let handler = std::sync::Arc::clone(&cloud);
            let addr = fake_rc::serve(move |command, params| {
                handler.lock().unwrap().reply(command, params)
            })
            .await;
            let slot: &'static RawMountSlot = Box::leak(Box::new(RawMountSlot::empty()));
            let env = setup_test_env(name);
            fake_rc::install_mount_at(slot, &addr, &env.2, &cache_dir_of(&env));
            // Another test may have cancelled its cycle
            take_cancel_request();
            Self {
                env,
                cloud,
                slot,
                addr,
                _lock: lock,
            }
        }

        fn cloud(&self) -> std::sync::MutexGuard<'_, FakeCloud> {
            self.cloud.lock().unwrap()
        }

        fn restart_rclone(&self) {
            let cache_dir = cache_dir_of(&self.env);
            crate::process::fake_rc::install_mount_at(
                self.slot,
                &self.addr,
                &self.env.2,
                &cache_dir,
            );
        }

        fn local(&self, name: &str) -> PathBuf {
            self.env.0.join(name)
        }

        fn vault(&self, name: &str) -> PathBuf {
            self.env.2.join("custom/Work").join(name)
        }

        /// Another computer, or an upload of this one, changes a file in a cloud without dates.
        fn store_undated(&self, name: &str, content: &str, date: i64) {
            let path = format!("custom/Work/{name}");
            let mut cloud = self.cloud();
            cloud.keeps_no_dates = true;
            let file = (raw_size(content.len() as u64), date);
            cloud.files.insert(path.clone(), file);
            cloud.contents.insert(path, content.to_string());
        }

        /// The mount shows a file as it is in the cloud.
        fn show(&self, name: &str, content: &str, date: i64) {
            std::fs::create_dir_all(self.vault("")).unwrap();
            std::fs::write(self.vault(name), content).unwrap();
            set_date(&self.vault(name), date);
        }

        fn manifest_path(&self) -> PathBuf {
            get_custom_manifest_path(&self.env.2, "Work")
        }

        fn entry(&self, name: &str) -> ManifestEntry {
            load_manifest(&self.manifest_path()).files[name].clone()
        }

        /// Runs a cycle and returns what was asked, except for the refresh of the root at the start.
        async fn cycle(&self) -> Vec<String> {
            self.cloud().asked.clear();
            sync_custom_folder(&self.env, self.slot).await.unwrap();
            let mut asked = std::mem::take(&mut self.cloud().asked);
            asked.retain(|question| question != "refresh ");
            asked
        }

        /// Makes all pending uploads old enough to be asked about.
        fn wait(&self) {
            let mut manifest = load_manifest(&self.manifest_path());
            for pending in manifest
                .files
                .values_mut()
                .filter_map(|e| e.pending.as_mut())
            {
                pending.since_secs -= 10;
            }
            save_manifest(&self.manifest_path(), &manifest).unwrap();
        }

        /// Lets enough time pass since the cloud was asked about missing files.
        fn wait_for_second_answer(&self) {
            let mount = self.slot.current().unwrap();
            let mut memory = mount.confirmations.lock().unwrap();
            for (_, first) in memory.missing.values_mut() {
                *first -= CONFIRM_SECOND_ANSWER_DELAY;
            }
        }

        /// The version that the vault shows reaches the cloud.
        fn arrive(&self, name: &str) {
            let state = current_file_state(&self.vault(name)).unwrap().unwrap();
            let file = (raw_size(state.size), state.mtime_secs);
            self.cloud()
                .files
                .insert(format!("custom/Work/{name}"), file);
        }

        fn clean_up(self) {
            let _ = std::fs::remove_dir_all(self.env.2.parent().unwrap());
        }
    }

    #[tokio::test]
    async fn test_upload_is_confirmed_by_the_cloud_and_then_nothing_is_written() {
        let test = CloudTest::new("confirm").await;
        std::fs::write(test.local("a.txt"), "content").unwrap();
        // Uploaded just now
        assert_eq!(test.cycle().await, ["list custom/Work true"]);
        test.arrive("a.txt");
        assert!(test.cycle().await.is_empty(), "asked before five seconds");

        // Still in the queue
        test.wait();
        test.cloud().queue = vec!["custom/Work/a.txt"];
        assert!(test.cycle().await.is_empty());
        // The look at the queue failed
        test.cloud().queue.clear();
        test.cloud().is_queue_broken = true;
        assert!(test.cycle().await.is_empty());
        test.cloud().is_queue_broken = false;
        assert!(test.entry("a.txt").pending.is_some());

        assert_eq!(test.cycle().await, ["stat custom/Work/a.txt"]);
        let entry = test.entry("a.txt");
        assert_eq!((entry.pending, entry.vault.cloud_mtime_secs), (None, None));

        // An unchanged cycle asks and writes nothing
        let state_dir = get_sync_state_dir(&test.env.2);
        let dates = || {
            let mut dates: Vec<_> = std::fs::read_dir(&state_dir)
                .unwrap()
                .map(|e| e.unwrap())
                .map(|e| (e.file_name(), e.metadata().unwrap().modified().unwrap()))
                .collect();
            dates.sort();
            dates
        };
        let before = dates();
        std::thread::sleep(Duration::from_millis(20));
        assert!(test.cycle().await.is_empty());
        assert_eq!(dates(), before);
        test.clean_up();
    }

    #[tokio::test]
    async fn test_entry_of_another_run_is_only_asked_about_after_it_was_recorded_again() {
        let test = CloudTest::new("confirm_other_run").await;
        std::fs::write(test.local("a.txt"), "content").unwrap();
        test.cycle().await;
        test.arrive("a.txt");
        test.wait();
        test.restart_rclone();
        // Recorded as pending in the new run
        assert!(test.cycle().await.is_empty());
        let run = test.entry("a.txt").pending.unwrap().run;
        assert_eq!(run.as_deref(), Some(test.slot.current().unwrap().run_id()));
        test.wait();
        assert_eq!(test.cycle().await.len(), 1);
        assert_eq!(test.entry("a.txt").pending, None);
        test.clean_up();
    }

    #[tokio::test]
    async fn test_upload_that_is_missing_twice_is_uploaded_again() {
        let test = CloudTest::new("confirm_missing").await;
        std::fs::write(test.local("a.txt"), "content").unwrap();
        // The file that holds a long name can be the only thing that is missing
        std::fs::write(test.local("AKS_LN_LONG"), "long name").unwrap();
        test.cycle().await;
        test.arrive("AKS_LN_LONG");
        test.wait();
        let uploads = || {
            let log = load_activity_log(&test.env.2);
            let uploaded = |e: &&SyncActivityEntry| e.kind == SyncActivityKind::Uploaded;
            log.iter().filter(uploaded).count()
        };

        let first = test.entry("a.txt");
        let asked = test.cycle().await;
        assert_eq!(
            asked,
            [
                "stat custom/Work/AKS_LN_LONG",
                "stat custom/Work/a.txt",
                "stat custom/Work/AKS_LN_LONG.name"
            ]
        );
        assert_eq!((test.entry("a.txt"), uploads()), (first.clone(), 0));
        // The next cycle came too soon to be sure
        test.cycle().await;
        assert_eq!((test.entry("a.txt"), uploads()), (first.clone(), 0));
        // The mount goes on showing both files
        test.wait_for_second_answer();
        test.cycle().await;
        assert_eq!(uploads(), 0, "the cloud has none of them");
        let second = test.entry("a.txt");
        assert_eq!(second.vault, first.vault);
        assert!(second.pending.unwrap().since_secs > first.pending.unwrap().since_secs);
        assert_eq!(read(test.vault("a.txt")), "content");

        // The new upload needs two answers of its own
        test.wait();
        test.cycle().await;
        assert_eq!(uploads(), 0);
        test.arrive("a.txt");
        let sidecar = "custom/Work/AKS_LN_LONG.name".to_string();
        test.cloud().files.insert(sidecar, (300, 0));
        test.cycle().await;
        for name in ["a.txt", "AKS_LN_LONG"] {
            assert_eq!(test.entry(name).pending, None);
        }
        assert_eq!(uploads(), 2);
        test.clean_up();
    }

    #[tokio::test]
    async fn test_old_version_in_the_cloud_means_that_the_upload_was_lost() {
        let test = CloudTest::new("confirm_old").await;
        std::fs::write(test.local("a.txt"), "old").unwrap();
        test.cycle().await;
        test.arrive("a.txt");
        test.wait();
        test.cycle().await;
        let old_state = current_file_state(&test.vault("a.txt")).unwrap().unwrap();

        std::fs::write(test.local("a.txt"), "the new version").unwrap();
        test.cycle().await;
        test.wait();
        // After a refresh the mount shows the old version, too
        std::fs::write(test.vault("a.txt"), "old").unwrap();
        let mtime = unix_secs_to_system_time(old_state.mtime_secs).unwrap();
        let file = File::open(test.vault("a.txt")).unwrap();
        file.set_modified(mtime).unwrap();
        for asked in [
            &["stat custom/Work/a.txt"][..],
            &["stat custom/Work/a.txt", "stat .aksync_diriv"],
        ] {
            assert_eq!(read(test.local("a.txt")), "the new version");
            assert_eq!(test.cycle().await, asked);
            test.wait_for_second_answer();
        }
        assert_eq!(read(test.vault("a.txt")), "the new version");
        assert!(trash_names(&test.env.2).is_empty());
        test.arrive("a.txt");
        test.wait();
        test.cycle().await;
        assert_eq!(test.entry("a.txt").pending, None);
        test.clean_up();
    }

    #[tokio::test]
    async fn test_version_of_another_computer_is_left_to_the_next_cycle() {
        let test = CloudTest::new("confirm_third").await;
        std::fs::write(test.local("a.txt"), "content").unwrap();
        test.cycle().await;
        test.wait();
        let theirs = (raw_size(11), 1_000_000);
        test.cloud()
            .files
            .insert("custom/Work/a.txt".to_string(), theirs);
        let pending = test.entry("a.txt");
        assert_eq!(
            test.cycle().await,
            ["stat custom/Work/a.txt", "refresh custom/Work"]
        );
        assert_eq!(test.entry("a.txt"), pending);
        // The refresh has made it visible
        std::fs::write(test.vault("a.txt"), "their words").unwrap();
        set_date(&test.vault("a.txt"), theirs.1);
        test.cycle().await;
        // Ours had not reached them
        assert_eq!(read(test.local("a.txt")), "their words");
        assert!(trash_names(&test.env.2).is_empty());
        let names = dir_names(&test.env.0);
        assert_eq!(names.len(), 2);
        let copy = names.iter().find(|name| is_conflict_file(name)).unwrap();
        for file in [test.local(copy), test.vault(copy)] {
            assert_eq!(read(file), "content");
        }
        test.clean_up();
    }

    #[tokio::test]
    async fn test_failed_question_changes_nothing_and_is_not_repeated_at_once() {
        let test = CloudTest::new("confirm_failed").await;
        std::fs::write(test.local("a.txt"), "content").unwrap();
        test.cycle().await;
        test.wait();
        let pending = test.entry("a.txt");
        test.cloud().is_down = true;
        test.cloud().error = "the backend is broken";
        assert_eq!(test.cycle().await, ["failed"]);
        assert!(test.cycle().await.is_empty());
        assert_eq!(test.entry("a.txt"), pending);
        test.clean_up();
    }

    #[tokio::test]
    async fn test_backend_without_dates() {
        let test = CloudTest::new("confirm_undated").await;
        test.cloud().keeps_no_dates = true;
        std::fs::write(test.local("a.txt"), "content").unwrap();
        test.cycle().await;
        test.wait();
        // The cloud shows the time of the upload
        let upload_date = current_unix_secs() as i64 + 500;
        test.store_undated("a.txt", "content", upload_date);
        test.cycle().await;
        let entry = test.entry("a.txt");
        assert_eq!(entry.pending, None);
        assert_eq!(entry.vault.cloud_mtime_secs, Some(upload_date));

        // After the next refresh the mount shows it as well, which is no edit
        let local_state = current_file_state(&test.local("a.txt")).unwrap();
        let mtime = unix_secs_to_system_time(upload_date).unwrap();
        let file = File::open(test.vault("a.txt")).unwrap();
        file.set_modified(mtime).unwrap();
        test.restart_rclone();
        test.cycle().await;
        assert_eq!(test.entry("a.txt"), entry);
        assert_eq!(
            current_file_state(&test.local("a.txt")).unwrap(),
            local_state
        );

        // A new version of the same size is not there yet as long as the date is that of the old one
        std::fs::write(test.local("a.txt"), "CONTENT").unwrap();
        test.cycle().await;
        test.wait();
        test.cycle().await;
        assert!(test.entry("a.txt").pending.is_some());
        test.store_undated("a.txt", "CONTENT", upload_date + 60);
        test.cycle().await;
        assert_eq!(test.entry("a.txt").pending, None);
        test.clean_up();
    }

    #[tokio::test]
    async fn test_many_files_need_one_listing_and_slow_dates_are_asked_only_if_needed() {
        for slow in [false, true] {
            let test = CloudTest::new("confirm_list").await;
            test.cloud().slow_dates = slow;
            let names: Vec<String> = (0..7).map(|i| format!("f{i}.txt")).collect();
            for name in &names {
                std::fs::write(test.local(name), "content").unwrap();
            }
            test.cycle().await;
            for name in &names[1..] {
                test.arrive(name);
            }
            // This one is known to be another version without its date
            test.cloud()
                .files
                .insert("custom/Work/f6.txt".to_string(), (raw_size(99), 5));
            test.wait();
            let mut expected = vec![format!("list custom/Work {}", !slow)];
            if slow {
                expected.extend((1..6).map(|i| format!("stat custom/Work/f{i}.txt")));
            }
            expected.push("refresh custom/Work".to_string());
            assert_eq!(test.cycle().await, expected);
            for (i, name) in names.iter().enumerate() {
                assert_eq!(test.entry(name).pending.is_none(), (1..6).contains(&i));
            }
            test.clean_up();
        }
    }

    #[tokio::test]
    async fn test_questions_per_cycle_are_limited() {
        let test = CloudTest::new("confirm_limit").await;
        for i in 0..CONFIRM_MAX_DIRECTORIES + 4 {
            std::fs::create_dir_all(test.local(&format!("d{i:02}"))).unwrap();
            std::fs::write(test.local(&format!("d{i:02}/a.txt")), "content").unwrap();
        }
        test.cycle().await;
        for i in 0..CONFIRM_MAX_DIRECTORIES + 4 {
            test.arrive(&format!("d{i:02}/a.txt"));
        }
        test.wait();
        assert_eq!(test.cycle().await.len(), CONFIRM_MAX_DIRECTORIES);
        assert_eq!(test.cycle().await.len(), 4);
        assert!(test.cycle().await.is_empty());
        test.clean_up();
    }

    #[tokio::test]
    async fn test_leftover_that_never_finishes_holds_only_itself() {
        let test = CloudTest::new("refused_upload").await;
        for name in ["refused.bin", "deleted.txt"] {
            std::fs::write(test.local(name), "synced").unwrap();
        }
        test.cycle().await;
        for name in ["refused.bin", "deleted.txt"] {
            test.arrive(name);
        }
        test.wait();
        test.cycle().await;
        let trashed = test.env.2.join("Trash/old.bin");
        std::fs::create_dir_all(trashed.parent().unwrap()).unwrap();
        std::fs::write(&trashed, vec![0u8; 2 * 1024 * 1024]).unwrap();

        test.cloud().queue = vec!["custom/Work/refused.bin"];
        test.restart_rclone();
        std::fs::write(test.vault("refused.bin"), "").unwrap();
        std::fs::remove_file(test.vault("deleted.txt")).unwrap();
        test.cloud().files.remove("custom/Work/deleted.txt");
        std::fs::write(test.vault("other.txt"), "vault").unwrap();
        std::fs::write(test.local("new.txt"), "local").unwrap();
        test.cycle().await;
        assert_eq!(read(test.local("other.txt")), "vault");
        assert_eq!(read(test.vault("new.txt")), "local");
        assert!(!test.local("deleted.txt").exists());
        assert!(!trashed.exists());
        assert_eq!(read(test.local("refused.bin")), "synced");
        assert_eq!(read(test.vault("refused.bin")), "");

        // An edit replaces the refused version, as soon as the vault shows what was recorded
        std::fs::remove_file(test.vault("refused.bin")).unwrap();
        test.cycle().await;
        assert_eq!(read(test.local("refused.bin")), "synced");
        assert!(!test.vault("refused.bin").exists());
        std::fs::write(test.local("refused.bin"), "smaller").unwrap();
        test.cycle().await;
        assert_eq!(read(test.vault("refused.bin")), "smaller");
        test.clean_up();
    }

    #[tokio::test]
    async fn test_everything_is_held_while_the_leftovers_are_unknown() {
        let test = CloudTest::new("unknown_leftovers").await;
        test.cloud().is_queue_broken = true;
        std::fs::create_dir_all(test.vault("")).unwrap();
        std::fs::write(test.vault("other.txt"), "vault").unwrap();
        std::fs::write(test.local("new.txt"), "local").unwrap();
        let trashed = test.env.2.join("Trash/old.bin");
        std::fs::create_dir_all(trashed.parent().unwrap()).unwrap();
        std::fs::write(&trashed, vec![0u8; 2 * 1024 * 1024]).unwrap();
        test.cycle().await;
        assert_eq!(read(test.vault("new.txt")), "local");
        assert!(!test.local("other.txt").exists());
        assert!(trashed.exists());

        test.cloud().is_queue_broken = false;
        test.cycle().await;
        assert_eq!(read(test.local("other.txt")), "vault");
        assert!(!trashed.exists());
        test.clean_up();
    }

    fn set_date(path: &Path, secs: i64) {
        let mtime = unix_secs_to_system_time(secs).unwrap();
        File::open(path).unwrap().set_modified(mtime).unwrap();
    }

    fn only_conflict_copy(dir: &Path) -> PathBuf {
        let names = dir_names(dir);
        let mut copies = names.iter().filter(|name| is_conflict_file(name));
        let copy = copies.next().expect("no conflict copy");
        assert!(copies.next().is_none(), "{names:?}");
        dir.join(copy)
    }

    #[tokio::test]
    async fn test_every_expected_answer_before_a_change() {
        const SHOWN: (u64, i64) = (10, 5000);
        const OWN: (u64, i64) = (20, 6000);
        const REPLACED: (u64, i64) = (30, 4000);
        const OTHER: (u64, i64) = (40, 7000);
        /// As shown, recorded or replaced, but of another date
        const LATER: i64 = 100;
        #[derive(Debug, Clone, Copy, PartialEq)]
        enum Entry {
            None,
            Confirmed,
            /// Pending in this rclone run, or in the queue of rclone since the run before
            Pending,
            Queued,
            /// Pending in the run before, and not in the queue any more
            Lost,
        }
        let version = |(size, mtime_secs): (u64, i64), cloud_mtime_secs| VaultVersion {
            size,
            mtime_secs,
            cloud_mtime_secs,
        };
        for keeps_dates in [true, false] {
            let test = CloudTest::new("expected").await;
            test.cloud().keeps_no_dates = !keeps_dates;
            std::fs::create_dir_all(test.vault("")).unwrap();
            for entry_kind in [
                Entry::None,
                Entry::Confirmed,
                Entry::Pending,
                Entry::Queued,
                Entry::Lost,
            ] {
                // New or deleted in the mount, the recorded version, or another one
                for shown in [None, Some(OWN), Some(SHOWN)] {
                    for item in [
                        None,
                        shown,
                        Some(OWN),
                        Some(REPLACED),
                        Some(OTHER),
                        Some((OWN.0, OWN.1 + LATER)),
                        Some((SHOWN.0, SHOWN.1 + LATER)),
                    ] {
                        let is_known = matches!(entry_kind, Entry::Pending | Entry::Queued);
                        let is_same = |a: (u64, i64), b: (u64, i64)| a == b;
                        let expected = match item {
                            None => shown.is_none() || is_known,
                            Some(item) => {
                                shown.is_some_and(|shown| is_same(item, shown))
                                    || (is_known && (is_same(item, OWN) || is_same(item, REPLACED)))
                            }
                        };
                        let case = format!("{keeps_dates} {entry_kind:?} {shown:?} {item:?}");

                        let path = "custom/Work/a.txt";
                        test.cloud().files.remove(path);
                        if let Some((size, date)) = item {
                            let file = (raw_size(size), date);
                            test.cloud().files.insert(path.to_string(), file);
                        }
                        let mount = test.slot.current().unwrap();
                        let run = mount.run_id().to_string();
                        let pending_run = match entry_kind {
                            Entry::Pending => Some(run.clone()),
                            Entry::Queued | Entry::Lost => Some("before".to_string()),
                            Entry::None | Entry::Confirmed => None,
                        };
                        let cloud_date =
                            (!keeps_dates && entry_kind == Entry::Confirmed).then_some(OWN.1);
                        let entry = (entry_kind != Entry::None).then(|| ManifestEntry {
                            vault: version(OWN, cloud_date),
                            local_mtime_ns: None,
                            pending: pending_run.map(|run| PendingUpload {
                                run: Some(run),
                                replaced: Some(version(REPLACED, None)),
                                ..PendingUpload::default()
                            }),
                        });
                        let queue = QueueLook {
                            taken_at_secs: 0,
                            paths: (entry_kind == Entry::Queued)
                                .then(|| path.to_string())
                                .into_iter()
                                .collect(),
                        };
                        let (vault_root, target) = (test.vault(""), test.env.2.clone());
                        let runtime = tokio::runtime::Handle::current();
                        let (allowed, report) = tokio::task::spawn_blocking(move || {
                            let space = DiskSpace::new(None);
                            let mut cycle = FolderCycle {
                                keeps_versions: false,
                                transfers: None,
                                is_upload_only: false,
                                is_direction_undecided: false,
                                local_root: Path::new("/nonexistent"),
                                vault_root: &vault_root,
                                target_vault_path: &target,
                                vault_scope: "custom",
                                rel_folder: "Work",
                                expected_vault_dev: None,
                                run: Some(&run),
                                cloud: Some(&mut CloudQuestions::new(mount, runtime)),
                                queue: Some(&queue),
                                space: &space,
                                read_mounts: &MountPoints::read,
                                abort_check: &|| Ok(()),
                                activity: Vec::new(),
                                found: Findings::default(),
                                listed_dirs: BTreeMap::new(),
                            };
                            let shown = shown.map(|(size, mtime_secs)| FileEntryState {
                                size,
                                mtime_secs,
                                mtime_ns: None,
                            });
                            let allowed =
                                cycle.may_change_vault("a.txt", shown.as_ref(), entry.as_ref());
                            let report = *space.report.borrow();
                            (allowed.unwrap(), report)
                        })
                        .await
                        .unwrap();
                        assert_eq!(allowed, expected, "{case}");
                        let deferred = CycleReport {
                            deferred_files: usize::from(!expected),
                            ..CycleReport::default()
                        };
                        assert_eq!(report, deferred, "{case}");
                    }
                }
            }
            test.clean_up();
        }
    }

    /// Runs `use_cloud` with questions to the cloud of `test`, as in a sync cycle.
    async fn with_questions<T: Send + 'static>(
        test: &CloudTest,
        use_cloud: impl FnOnce(CloudQuestions) -> T + Send + 'static,
    ) -> T {
        let mount = test.slot.current().unwrap();
        let runtime = tokio::runtime::Handle::current();
        tokio::task::spawn_blocking(move || use_cloud(CloudQuestions::new(mount, runtime)))
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn test_answers_are_reused_until_they_are_too_old() {
        let test = CloudTest::new("reuse").await;
        test.cloud().asked.clear();
        std::fs::create_dir_all(test.vault("sub")).unwrap();
        let (target, vault_root) = (test.env.2.clone(), test.vault(""));
        let nothing = || Expected::OneOf {
            nothing: true,
            folder: false,
            empty_file: false,
            versions: Vec::new(),
        };
        with_questions(&test, move |mut cloud| {
            let mut check = |name: &str| {
                let check = cloud.check_path(&target, &vault_root.join(name), &nothing());
                assert_eq!(check, PathCheck::AsExpected, "{name}");
                // Lets all answers grow old before the last file
                if name == "new/2" {
                    for listing in cloud.listings.values_mut() {
                        listing.taken -= LISTING_MAX_AGE;
                    }
                    for found in cloud.new_folders.values_mut() {
                        *found -= LISTING_MAX_AGE;
                    }
                }
            };
            for name in [
                "1",
                "2",
                "sub/1",
                "3",
                "sub/2",
                "new/1",
                "new/a/b/c",
                "new/2",
            ] {
                check(name);
            }
            // The folder that this computer has created meanwhile is listed itself
            std::fs::create_dir_all(vault_root.join("new")).unwrap();
            for name in ["4", "new/3", "new/4", "new/a/1", "new/a/b/2"] {
                check(name);
            }
        })
        .await;
        let list = |dir: &str| format!("list custom/Work{dir} true");
        // The first answer was empty, which could mean that the whole vault is gone
        let vault = "stat .aksync_diriv".to_string();
        assert_eq!(
            test.cloud().asked,
            [list(""), list("/sub"), vault, list(""), list("/new")]
        );
        test.clean_up();
    }

    #[tokio::test]
    async fn test_file_in_place_of_a_folder_proves_that_its_files_are_gone() {
        let test = CloudTest::new("file_for_folder").await;
        std::fs::create_dir_all(test.vault("")).unwrap();
        std::fs::write(test.vault("shown"), "file").unwrap();
        for name in ["shown", "not shown", "folder/b.txt"] {
            let path = format!("custom/Work/{name}");
            test.cloud().files.insert(path, (raw_size(4), 0));
        }
        let (target, vault_root) = (test.env.2.clone(), test.vault(""));
        with_questions(&test, move |mut cloud| {
            let mut check = |name: &str| {
                let vault_file = vault_root.join(name);
                cloud.check_path(&target, &vault_file, &Expected::NoFile)
            };
            // The vault itself was not asked about
            assert_eq!(check("gone/a.txt"), PathCheck::NoAnswer);
            cloud.find_vault();
            let mut check = |name: &str| {
                let vault_file = vault_root.join(name);
                cloud.check_path(&target, &vault_file, &Expected::NoFile)
            };
            // A folder is no file either, but its files may be there
            for name in ["gone/a.txt", "shown/a.txt", "not shown/a.txt", "folder"] {
                assert_eq!(check(name), PathCheck::AsExpected, "{name}");
            }
            assert_eq!(check("folder/a.txt"), PathCheck::Changed);
            assert_eq!(check("shown"), PathCheck::Changed);
        })
        .await;
        test.clean_up();
    }

    #[tokio::test]
    async fn test_slow_dates_are_asked_for_before_a_change_only_if_needed() {
        let test = CloudTest::new("slow_dates").await;
        test.cloud().slow_dates = true;
        for name in ["same.txt", "theirs.txt", "size.txt"] {
            std::fs::write(test.local(name), "content").unwrap();
        }
        test.cycle().await;
        for name in ["same.txt", "theirs.txt", "size.txt"] {
            test.arrive(name);
        }
        test.wait();
        test.cycle().await;
        for (name, file) in [
            ("theirs.txt", (raw_size(7), 5)),
            ("size.txt", (raw_size(9), 5)),
        ] {
            test.cloud()
                .files
                .insert(format!("custom/Work/{name}"), file);
        }
        for name in ["same.txt", "theirs.txt", "size.txt"] {
            std::fs::write(test.local(name), "edited here").unwrap();
        }
        // The size alone shows that the second file is another version
        let expected = [
            "list custom/Work false",
            "stat custom/Work/same.txt",
            "refresh custom/Work",
            "stat custom/Work/theirs.txt",
        ];
        let mut asked = test.cycle().await;
        asked.sort();
        let mut sorted = expected.map(str::to_string);
        sorted.sort();
        assert_eq!(asked, sorted);
        assert_eq!(read(test.vault("same.txt")), "edited here");
        for name in ["theirs.txt", "size.txt"] {
            assert_eq!(read(test.vault(name)), "content");
        }
        test.clean_up();
    }

    #[tokio::test]
    async fn test_empty_vault_file_is_not_replaced_if_another_computer_has_written_it() {
        let test = CloudTest::new("heal_question").await;
        std::fs::write(test.local("a.txt"), "content").unwrap();
        test.cycle().await;
        test.arrive("a.txt");
        test.wait();
        test.cycle().await;
        let path = "custom/Work/a.txt".to_string();
        let own = test.cloud().files[&path];
        std::fs::write(test.vault("a.txt"), "").unwrap();
        set_date(&test.vault("a.txt"), 1_000_000);
        // The delay is over, and the entry is marked by the first of these cycles
        test.cycle().await;
        let long_ago = Instant::now() - EMPTY_FILE_HEAL_DELAY;
        for file in SUSPICIOUS_FILES
            .lock()
            .unwrap()
            .get_mut(&test.vault(""))
            .unwrap()
            .values_mut()
        {
            file.since = long_ago;
        }
        assert!(test.cycle().await.is_empty());
        assert!(test.entry("a.txt").is_about_to_be_replaced());

        test.cloud().files.insert(path.clone(), (raw_size(99), 5));
        for _ in 0..2 {
            let asked = test.cycle().await;
            assert_eq!(asked, ["list custom/Work true", "refresh custom/Work"]);
            assert_eq!(read(test.vault("a.txt")), "");
        }
        // rclone only fails to show the version of this computer
        test.cloud().files.insert(path, own);
        test.cycle().await;
        assert_eq!(read(test.vault("a.txt")), "content");
        test.clean_up();
    }

    #[tokio::test]
    async fn test_directory_that_always_fails_does_not_stop_the_others() {
        let test = CloudTest::new("broken_directory").await;
        let status = SyncStatusBoard::default();
        let folders: Vec<String> = (0..9).map(|i| format!("d{i}")).collect();
        for folder in &folders {
            for root in [test.local(""), test.vault("")] {
                std::fs::create_dir_all(root.join(folder)).unwrap();
            }
            for name in ["1", "2"] {
                std::fs::write(test.local(&format!("{folder}/{name}")), "new").unwrap();
            }
        }
        let cycle = async || {
            sync_custom_folder_with_status(&test.env, test.slot, None, &status)
                .await
                .unwrap()
        };
        let raw_dir = |folder: &String| format!("custom/Work/{folder}");
        test.cloud().broken_dirs = vec![raw_dir(&folders[0])];
        let report = cycle().await;
        assert_eq!(
            (report.files_waiting_for_cloud, report.is_cloud_unreachable),
            (2, false)
        );
        assert_eq!(read(test.vault("d1/1")), "new");
        assert!(!test.vault("d0/1").exists());
        let problems = status.details().problems;
        assert_eq!(problems.len(), 1);
        assert_eq!(
            (&*problems[0].path, problems[0].code),
            ("d0", ProblemCode::OtherError)
        );

        // Even many of them only skip themselves, and they are not asked about in every cycle
        for folder in &folders {
            std::fs::write(test.local(&format!("{folder}/1")), "edited").unwrap();
        }
        test.cloud().broken_dirs = folders[..8].iter().map(raw_dir).collect();
        let mut broken = Vec::new();
        for _ in 0..2 {
            test.cloud().asked.clear();
            let report = cycle().await;
            assert!(!report.is_cloud_unreachable && !status.summary().cloud_unreachable);
            assert_eq!(status.summary().problems, 8);
            let asked = std::mem::take(&mut test.cloud().asked);
            broken.push(asked.iter().filter(|q| q.starts_with("broken")).count());
        }
        // The first one was asked about before
        assert_eq!(broken, [7, 0]);
        assert_eq!(read(test.vault("d8/1")), "edited");
        test.clean_up();
    }

    #[tokio::test]
    async fn test_refused_uploads_are_a_problem_unless_there_is_no_connection() {
        let test = CloudTest::new("refused").await;
        let status = SyncStatusBoard::default();
        for name in ["a.txt", "b.txt"] {
            std::fs::write(test.local(name), "content").unwrap();
        }
        test.cycle().await;
        test.cloud().queue = vec!["custom/Work/a.txt"];
        let cycle = async || {
            test.cloud().asked.clear();
            sync_custom_folder_with_status(&test.env, test.slot, None, &status)
                .await
                .unwrap();
            let problems = status.details().problems.into_iter();
            let problems: Vec<_> = problems.map(|issue| (issue.path, issue.code)).collect();
            (problems, status.summary())
        };
        for tries in [0, 1, 2] {
            test.cloud().tries = tries;
            let (problems, summary) = cycle().await;
            assert_eq!((problems.len(), summary.pending_files), (0, 2));
            // Only if something fails, it matters whether the cloud answers at all
            assert_eq!(test.cloud().asked.is_empty(), tries == 0);
        }
        test.cloud().tries = 3;
        let (problems, summary) = cycle().await;
        assert_eq!(problems, [problem("a.txt", ProblemCode::UploadFailing)]);
        assert!(!summary.cloud_unreachable);

        test.cloud().is_down = true;
        let (problems, summary) = cycle().await;
        assert_eq!((problems.len(), summary.cloud_unreachable), (0, true));
        assert_eq!((summary.pending_files, summary.pending_bytes), (2, 14));
        test.clean_up();
    }

    #[tokio::test]
    async fn test_refused_cycle_does_not_end_the_running_one() {
        let _lock = TEST_SYNC_MUTEX.lock().await;
        let running = SyncRunGuard::acquire().unwrap();
        for _ in 0..3 {
            assert!(SyncRunGuard::acquire().is_none());
            assert!(is_cycle_running());
        }
        drop(running);
        assert!(!is_cycle_running());
        drop(SyncRunGuard::acquire().unwrap());
    }

    #[tokio::test]
    async fn test_upload_that_vanishes_from_the_mount_is_no_deletion() {
        let test = CloudTest::new("vanished_upload").await;
        for name in ["lost/a.txt", "arrived/a.txt"] {
            std::fs::create_dir_all(test.local(name).parent().unwrap()).unwrap();
            std::fs::write(test.local(name), "content").unwrap();
        }
        test.cycle().await;
        test.arrive("arrived/a.txt");
        test.wait();
        for name in ["lost/a.txt", "arrived/a.txt"] {
            std::fs::remove_file(test.vault(name)).unwrap();
        }
        for _ in 0..2 {
            test.cycle().await;
            for name in ["lost/a.txt", "arrived/a.txt"] {
                assert_eq!(read(test.local(name)), "content");
            }
            test.wait_for_second_answer();
        }
        // The cloud has nothing, so this one is uploaded again
        assert_eq!(read(test.vault("lost/a.txt")), "content");
        assert!(trash_names(&test.env.2).is_empty());
        test.clean_up();
    }

    #[tokio::test]
    async fn test_origin_depends_on_the_upload_queue() {
        let test = CloudTest::new("origin").await;
        let direct = ["queued.txt", "late.txt"];
        // Uploads that are in the queue from now on are none of an earlier run
        test.cycle().await;
        std::fs::create_dir_all(test.vault("")).unwrap();
        for name in ["cloud.txt", "queued.txt", "late.txt"] {
            std::fs::write(test.vault(name), "content").unwrap();
        }
        test.arrive("cloud.txt");
        test.cloud().queue = vec!["custom/Work/queued.txt"];
        test.cycle().await;
        let origin = |name: &str| test.entry(name).pending.unwrap().origin;
        assert_eq!(origin("cloud.txt"), VersionOrigin::Vault);
        assert_eq!(origin("queued.txt"), VersionOrigin::ThisComputer);
        // It gets into the queue only after a while
        test.cloud().queue = direct
            .map(|name| match name {
                "queued.txt" => "custom/Work/queued.txt",
                _ => "custom/Work/late.txt",
            })
            .to_vec();
        test.cycle().await;
        assert_eq!(direct.map(origin), [VersionOrigin::ThisComputer; 2]);
        assert_eq!(origin("cloud.txt"), VersionOrigin::Vault);

        // Nothing is certain without the queue
        test.cloud().is_queue_broken = true;
        std::fs::write(test.vault("unknown.txt"), "content").unwrap();
        test.arrive("unknown.txt");
        test.cycle().await;
        assert_eq!(origin("unknown.txt"), VersionOrigin::ThisComputer);
        test.clean_up();
    }

    #[tokio::test]
    async fn test_failed_repetition_of_a_long_name_is_no_deletion() {
        let test = CloudTest::new("long_name_mark").await;
        let name = "AKS_LN_LONG";
        std::fs::write(test.local(name), "content").unwrap();
        test.cycle().await;
        test.wait();
        test.cycle().await;
        test.wait_for_second_answer();
        {
            // The vault copy is removed, and then the local file cannot be read
            let _unreadable = Forbidden::new(test.local(name), 0o000);
            test.cycle().await;
        }
        assert!(!test.vault(name).exists());
        assert!(test.entry(name).is_about_to_be_replaced());
        test.cycle().await;
        assert_eq!(read(test.local(name)), "content");
        assert_eq!(read(test.vault(name)), "content");
        test.clean_up();
    }

    #[tokio::test]
    async fn test_directory_with_a_failing_repetition_waits_for_the_others() {
        let test = CloudTest::new("failing_repetition").await;
        std::fs::write(test.local("a.txt"), "content").unwrap();
        test.cycle().await;
        test.wait();
        test.cycle().await;
        test.wait_for_second_answer();
        let unreadable = Forbidden::new(test.local("a.txt"), 0o000);
        assert!(!test.cycle().await.is_empty());
        assert!(test.cycle().await.is_empty());
        drop(unreadable);
        test.clean_up();
    }

    #[tokio::test]
    async fn test_deselection_stops_a_cycle_that_is_just_beginning() {
        let test = CloudTest::new("deselected").await;
        std::fs::write(test.local("a.txt"), "content").unwrap();
        let custom = [CustomSyncFolder {
            alias: "Work".to_string(),
            local_path: test.env.0.to_string_lossy().to_string(),
            enabled: true,
            upload_only: false,
        }];
        let status = SyncStatusBoard::default();
        // The settings were read, then the folder was deselected, and then the cycle begins
        let selection = deselections();
        note_deselection();
        let (state, _receiver) = watch::channel(crate::ipc::SyncState::Idle);
        let cycle = async |selection: u64| {
            execute_home_sync_inner(
                Some(&state),
                &status,
                "true",
                &test.env.2,
                None,
                &[],
                &custom,
                BTreeSet::new(),
                false,
                "127.0.0.1:1",
                "mycloud",
                "test_pass",
                SyncSafetyPolicy::default(),
                selection,
                test.slot,
            )
            .await
            .unwrap()
        };
        cycle(selection).await;
        assert!(!test.vault("a.txt").exists());
        assert_eq!(*state.borrow(), crate::ipc::SyncState::Idle);
        cycle(deselections()).await;
        assert_eq!(read(test.vault("a.txt")), "content");
        test.clean_up();
    }

    #[tokio::test]
    async fn test_folder_with_unseen_content_does_not_make_room_for_a_file() {
        let test = CloudTest::new("unseen_content").await;
        std::fs::create_dir_all(test.vault("x/sub")).unwrap();
        std::fs::write(test.vault("x/.nomedia"), "").unwrap();
        std::fs::write(test.local("x"), "a file").unwrap();
        let path = |name: &str| format!("custom/Work/x/{name}");
        for name in [
            ".aksync_diriv",
            ".nomedia",
            "sub/.aksync_diriv",
            "sub/theirs.txt",
        ] {
            test.cloud().files.insert(path(name), (raw_size(5), 5));
        }
        let status = SyncStatusBoard::default();
        let report = sync_custom_folder_with_status(&test.env, test.slot, None, &status).await;
        assert_eq!(report.unwrap(), deferred(1));
        assert!(test.vault("x/sub").is_dir());
        test.cloud().files.remove(&path("sub/theirs.txt"));
        std::fs::remove_file(test.vault("x/.nomedia")).unwrap();
        test.cloud().files.remove(&path(".nomedia"));
        test.cycle().await;
        assert_eq!(read(test.vault("x")), "a file");
        test.clean_up();
    }

    #[tokio::test]
    async fn test_conflict_name_is_also_free_in_the_cloud() {
        let test = CloudTest::new("conflict_name").await;
        std::fs::create_dir_all(test.vault("")).unwrap();
        std::fs::write(test.local("a.txt"), "here").unwrap();
        std::fs::write(test.vault("a.txt"), "in the vault").unwrap();
        test.arrive("a.txt");
        let now = current_unix_secs();
        let tag = computer_tag(&test.env.2);
        for secs in now..now + 20 {
            let name = make_conflict_rel_path("a.txt", secs, &tag, None);
            let file = (raw_size(9), 5);
            test.cloud()
                .files
                .insert(format!("custom/Work/{name}"), file);
        }
        test.cycle().await;
        let copy = only_conflict_copy(&test.env.0);
        assert!(copy.to_str().unwrap().ends_with("-1.txt"), "{copy:?}");
        test.clean_up();
    }

    #[tokio::test]
    async fn test_failing_date_question_is_not_repeated_for_every_file() {
        let test = CloudTest::new("failing_dates").await;
        test.cloud().slow_dates = true;
        let names: Vec<String> = (0..6).map(|i| format!("{i}.txt")).collect();
        for name in &names {
            std::fs::write(test.local(name), "content").unwrap();
        }
        test.cycle().await;
        for name in &names {
            test.arrive(name);
        }
        test.wait();
        test.cycle().await;
        for name in &names {
            std::fs::write(test.local(name), "edited here").unwrap();
        }
        test.cloud().is_stat_broken = true;
        let asked = test.cycle().await;
        assert_eq!(asked, ["list custom/Work false", "broken stat"]);
        test.clean_up();
    }

    #[tokio::test]
    async fn test_dates_that_do_not_fit_and_clocks_that_were_set_back() {
        let test = CloudTest::new("odd_dates").await;
        // In the year 2300, which nanoseconds since 1970 cannot express in 64 bits
        std::fs::write(test.local("future.txt"), "content").unwrap();
        set_date(&test.local("future.txt"), 10_420_000_000);
        std::fs::write(test.local("clock.txt"), "content").unwrap();
        test.cycle().await;
        for name in ["future.txt", "clock.txt"] {
            test.arrive(name);
        }
        let mut manifest = load_manifest(&test.manifest_path());
        for entry in manifest.files.values_mut() {
            // Recorded before the clock was set back by a day
            entry.pending.as_mut().unwrap().since_secs += 86_400;
        }
        save_manifest(&test.manifest_path(), &manifest).unwrap();
        for _ in 0..2 {
            test.cycle().await;
            for name in ["future.txt", "clock.txt"] {
                assert_eq!(test.entry(name).pending, None, "{name}");
            }
        }
        // The interval of a whole refresh and of the pruning
        let last = std::sync::Mutex::new(None);
        let now = Instant::now();
        assert_eq!(time_since(&last, now), None);
        set_last(&last, Some(now));
        assert_eq!(
            time_since(&last, now + Duration::from_secs(7)),
            Some(Duration::from_secs(7))
        );
        test.clean_up();
    }

    #[tokio::test]
    async fn test_date_of_the_cloud_in_the_mount_does_not_prevent_the_confirmation() {
        let test = CloudTest::new("cloud_date").await;
        test.cloud().keeps_no_dates = true;
        std::fs::write(test.local("a.txt"), "content").unwrap();
        test.cycle().await;
        let upload_date = current_unix_secs() as i64 + 500;
        test.store_undated("a.txt", "content", upload_date);
        // It becomes visible after the scan
        test.cloud().date_during_question = Some((test.vault("a.txt"), upload_date));
        test.wait();
        let asked = test.cycle().await;
        assert_eq!(
            asked,
            ["stat custom/Work/a.txt", "content custom/Work/a.txt"]
        );
        assert_eq!(test.entry("a.txt").pending, None);
        test.clean_up();
    }

    #[tokio::test]
    async fn test_edit_of_the_same_size_is_seen_without_dates() {
        let test = CloudTest::new("undated_edit").await;
        let date = current_unix_secs() as i64 - 500;
        test.store_undated("a.txt", "version 1", date);
        test.show("a.txt", "version 1", date);
        test.cycle().await;
        assert_eq!(read(test.local("a.txt")), "version 1");
        // Before this download is confirmed, the other computer saves again
        test.store_undated("a.txt", "version 2", date + 1);
        test.wait();
        let asked = test.cycle().await;
        assert_eq!(asked, ["stat custom/Work/a.txt", "refresh custom/Work"]);
        test.show("a.txt", "version 2", date + 1);
        test.cycle().await;
        assert_eq!(read(test.local("a.txt")), "version 2");
        test.wait();
        // The folder was just refreshed, so its next turn comes later
        let mount = test.slot.current().unwrap();
        mount.confirmations.lock().unwrap().retry_after.clear();
        test.cycle().await;
        let entry = test.entry("a.txt");
        assert_eq!(entry.pending, None);
        assert_eq!(entry.vault.cloud_mtime_secs, Some(date + 1));
        assert_eq!(dir_names(&test.env.0), ["a.txt"]);
        // Nothing goes on for ever
        assert!(test.cycle().await.is_empty());
        test.clean_up();
    }

    #[tokio::test]
    async fn test_upload_that_another_computer_has_replaced_is_not_taken_for_ours() {
        let test = CloudTest::new("undated_replaced").await;
        test.cloud().keeps_no_dates = true;
        std::fs::write(test.local("a.txt"), "our words").unwrap();
        test.cycle().await;
        let date = current_file_state(&test.vault("a.txt")).unwrap().unwrap();
        // Of the same size, and even within the tolerance for dates
        let date = date.mtime_secs + 1;
        test.store_undated("a.txt", "THE OTHER", date);
        test.wait();
        assert_eq!(
            test.cycle().await,
            [
                "stat custom/Work/a.txt",
                "content custom/Work/a.txt",
                "refresh custom/Work"
            ]
        );
        assert!(test.entry("a.txt").pending.is_some());
        test.show("a.txt", "THE OTHER", date);
        test.cycle().await;
        assert_eq!(read(test.local("a.txt")), "THE OTHER");
        let copy = only_conflict_copy(&test.env.0);
        assert_eq!(read(copy), "our words");
        test.clean_up();
    }

    #[tokio::test]
    async fn test_repeated_upload_that_gets_lost_again_is_no_deletion_without_dates() {
        let test = CloudTest::new("undated_lost").await;
        test.cloud().keeps_no_dates = true;
        std::fs::write(test.local("a.txt"), "content").unwrap();
        test.cycle().await;
        for _ in 0..2 {
            test.wait();
            test.cycle().await;
            test.wait_for_second_answer();
        }
        let uploaded = |entry: &ManifestEntry| {
            assert!(entry.is_only_known_here());
            assert!(entry.uploaded_content().is_some());
        };
        uploaded(&test.entry("a.txt"));
        // Not even an entry of an older version, which does not know the content, loses its origin
        let mut manifest = load_manifest(&test.manifest_path());
        let pending = manifest.files.get_mut("a.txt").unwrap().pending.as_mut();
        pending.unwrap().content = None;
        save_manifest(&test.manifest_path(), &manifest).unwrap();
        test.cycle().await;
        uploaded(&test.entry("a.txt"));

        std::fs::remove_file(test.vault("a.txt")).unwrap();
        test.restart_rclone();
        test.cycle().await;
        assert_eq!(read(test.local("a.txt")), "content");
        assert_eq!(read(test.vault("a.txt")), "content");
        test.clean_up();
    }

    #[tokio::test]
    async fn test_other_version_with_the_same_size_and_date_is_found_without_dates() {
        let test = CloudTest::new("undated_twin").await;
        test.cloud().keeps_no_dates = true;
        std::fs::write(test.local("a.txt"), "our words").unwrap();
        test.cycle().await;
        let date = test.entry("a.txt").vault.mtime_secs;
        test.store_undated("a.txt", "THE OTHER", date);
        test.show("a.txt", "THE OTHER", date);
        test.wait();
        test.cycle().await;
        test.cycle().await;
        assert_eq!(read(test.local("a.txt")), "our words");
        assert_eq!(read(test.vault("a.txt")), "our words");
        assert_eq!(read(only_conflict_copy(&test.env.0)), "THE OTHER");
        test.clean_up();
    }

    #[tokio::test]
    async fn test_date_within_the_tolerance_never_blocks_a_file_without_dates() {
        // Another version whose date is one second later, then an entry of version 7 with such a date
        for is_of_v7 in [false, true] {
            let test = CloudTest::new("undated_near").await;
            test.cloud().keeps_no_dates = true;
            std::fs::write(test.local("a.txt"), "our words").unwrap();
            test.cycle().await;
            let entry = test.entry("a.txt");
            let date = entry.vault.mtime_secs + 1;
            let theirs = if is_of_v7 { "our words" } else { "THE OTHER" };
            test.store_undated("a.txt", theirs, date);
            test.show("a.txt", theirs, date);
            let mut manifest = load_manifest(&test.manifest_path());
            let entry = manifest.files.get_mut("a.txt").unwrap();
            if is_of_v7 {
                entry.pending = None;
            } else {
                // As after an answer that the cloud has another version (see `confirm_uploads`)
                entry.pending.as_mut().unwrap().content = None;
            }
            save_manifest(&test.manifest_path(), &manifest).unwrap();
            if is_of_v7 {
                std::fs::write(test.local("a.txt"), "edited").unwrap();
            }
            test.wait();
            test.cycle().await;
            test.cycle().await;
            if is_of_v7 {
                assert_eq!(read(test.vault("a.txt")), "edited");
            } else {
                assert_eq!(read(test.vault("a.txt")), "our words");
                assert_eq!(read(only_conflict_copy(&test.env.0)), "THE OTHER");
            }
            test.clean_up();
        }
    }

    #[tokio::test]
    async fn test_old_copy_in_the_cache_is_never_read_without_dates() {
        let test = CloudTest::new("undated_cache").await;
        let date = current_unix_secs() as i64 - 500;
        test.store_undated("a.txt", "version 1", date);
        test.show("a.txt", "version 1", date);
        test.cycle().await;
        test.wait();
        test.cycle().await;
        // The new date, but the content that rclone still has
        test.store_undated("a.txt", "version 2", date + 60);
        test.show("a.txt", "version 1", date + 60);
        let cached = cache_dir_of(&test.env).join("custom/Work/a.txt");
        std::fs::create_dir_all(cached.parent().unwrap()).unwrap();
        std::fs::write(&cached, "version 1").unwrap();
        let entry = test.entry("a.txt");
        let report = sync_custom_folder(&test.env, test.slot).await.unwrap();
        assert_eq!(report.deferred_files, 1);
        assert_eq!(test.entry("a.txt"), entry);

        std::fs::remove_file(&cached).unwrap();
        test.show("a.txt", "version 2", date + 60);
        test.cycle().await;
        assert_eq!(read(test.local("a.txt")), "version 2");
        test.clean_up();
    }

    #[tokio::test]
    async fn test_unknown_files_of_the_same_size_and_date_are_compared_without_dates() {
        let test = CloudTest::new("undated_first").await;
        let date = current_unix_secs() as i64 - 500;
        for (name, theirs) in [("same.txt", "content"), ("other.txt", "CONTENT")] {
            std::fs::write(test.local(name), "content").unwrap();
            set_date(&test.local(name), date);
            test.store_undated(name, theirs, date);
            test.show(name, theirs, date);
        }
        test.cycle().await;
        assert_eq!(read(test.local("same.txt")), "content");
        assert_eq!(read(test.local("other.txt")), "content");
        assert_eq!(read(only_conflict_copy(&test.env.0)), "CONTENT");
        assert_eq!(dir_names(&test.env.0).len(), 3);
        test.clean_up();
    }

    #[tokio::test]
    async fn test_status_shows_recorded_uploads_if_no_cycle_can_run() {
        let test = CloudTest::new("recorded_uploads").await;
        std::fs::write(test.local("a.txt"), "content").unwrap();
        test.cycle().await;
        let raw = test.env.2.parent().unwrap().join("raw");
        std::fs::create_dir_all(&raw).unwrap();
        std::fs::write(raw.join(crate::process::VAULT_IDENTITY_FILE), "identity").unwrap();

        // Without a connection the leftover uploads and with them the identity of the vault stay unknown
        let status = SyncStatusBoard::default();
        test.cloud().is_refresh_broken = true;
        test.restart_rclone();
        require_vault_check(&test.env.2);
        sync_custom_folder_with_status(&test.env, test.slot, Some(&raw), &status)
            .await
            .unwrap();
        let offline = SyncSummary {
            pending_files: 1,
            pending_bytes: 7,
            cloud_unreachable: true,
            ..SyncSummary::default()
        };
        assert_eq!(status.summary(), offline);

        // On a metered network
        let status = SyncStatusBoard::default();
        let folders = BTreeSet::from([FolderKey::custom("Work")]);
        report_recorded_uploads(&status, &test.env.2, folders.clone()).await;
        let summary = status.summary();
        assert_eq!(
            (summary.pending_files, summary.last_complete_secs),
            (1, None)
        );
        // What a cycle has found out is better
        std::fs::remove_file(test.manifest_path()).unwrap();
        report_recorded_uploads(&status, &test.env.2, folders).await;
        assert_eq!(status.summary(), summary);
        test.clean_up();
    }

    #[tokio::test]
    async fn test_status_after_a_cancelled_cycle_has_the_saved_uploads() {
        let test = CloudTest::new("saved_uploads").await;
        for name in ["a.txt", "b.txt"] {
            std::fs::write(test.local(name), "content").unwrap();
        }
        let (local, vault) = (test.local(""), test.vault(""));
        let (target, path) = (test.env.2.clone(), test.manifest_path());
        let results = with_questions(&test, move |cloud| {
            let mount = MountView {
                run: Some(cloud.mount.run_id().to_string()),
                ..MountView::default()
            };
            let results = RefCell::default();
            let is_cancelled = || {
                if vault.join("a.txt").exists() {
                    Err("cancelled".to_string())
                } else {
                    Ok(())
                }
            };
            let mut cycle = SyncCycle {
                keeps_versions: false,
                own: &OwnSettings::default(),
                transfers: SyncStatusBoard::default().transfers().reporter(),
                upload_only: &BTreeSet::new(),
                target_vault_path: &target,
                sync_hidden: false,
                expected_vault_dev: None,
                max_delete_threshold: 100,
                mount: &mount,
                cloud: Some(cloud),
                vault_parents: VaultParents::default(),
                space: &DiskSpace::new(None),
                read_mounts: &MountPoints::read,
                abort_check: &is_cancelled,
                first_folder_error: None,
                results: &results,
            };
            let loaded = load_manifest(&path);
            let ended = cycle.sync_folder(&local, &vault, "custom", "Work", &path, &loaded);
            assert!(ended.is_err());
            results.into_inner()
        })
        .await;
        let status = SyncStatusBoard::default();
        let work = FolderKey::custom("Work");
        let before = FolderStatus {
            pending: Pending { files: 9, bytes: 9 },
            ..FolderStatus::default()
        };
        status.lock().folders.insert(work.clone(), before);
        let results = CycleResults {
            planned: BTreeSet::from([work]),
            ..results
        };
        status.publish(status.generation(), results, 1);
        let summary = status.summary();
        assert_eq!((summary.pending_files, summary.pending_bytes), (1, 7));
        assert!(status.wants_early_cycle());
        test.clean_up();
    }

    #[tokio::test]
    async fn test_folder_without_identity_does_not_block_its_files() {
        let test = CloudTest::new("no_identity").await;
        let status = SyncStatusBoard::default();
        let cycle = async || {
            test.cloud().asked.clear();
            let report = sync_custom_folder_with_status(&test.env, test.slot, None, &status).await;
            let asked = std::mem::take(&mut test.cloud().asked);
            (report.unwrap(), asked)
        };
        // Both are empty in the mount, and only one of them in the cloud as well
        for name in ["empty", "faster"] {
            std::fs::create_dir_all(test.vault(name)).unwrap();
            WITHOUT_IDENTITY.lock().unwrap().insert(test.vault(name));
            for file in ["a.txt", "sub/b.txt"] {
                let path = test.local(&format!("{name}/{file}"));
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, "content").unwrap();
            }
        }
        let identity = "custom/Work/faster/.aksync_diriv".to_string();
        test.cloud().files.insert(identity, (raw_size(16), 0));
        for _ in 0..2 {
            let (report, asked) = cycle().await;
            assert_eq!(report, deferred(2));
            assert_eq!(read(test.vault("empty/a.txt")), "content");
            assert_eq!(read(test.vault("empty/sub/b.txt")), "content");
            assert!(!test.vault("faster/a.txt").exists());
            assert!(
                asked.contains(&"refresh custom/Work/faster".to_string()),
                "{asked:?}"
            );
            assert_eq!(status.summary().problems, 0);
        }
        // The refresh has made the identity visible
        std::fs::write(test.vault("faster/.aksync_diriv"), "identity").unwrap();
        assert_eq!(cycle().await.0, CycleReport::default());
        assert_eq!(read(test.vault("faster/a.txt")), "content");
        assert_eq!(read(test.vault("faster/sub/b.txt")), "content");

        // No answer: as always
        std::fs::create_dir_all(test.vault("silent")).unwrap();
        WITHOUT_IDENTITY
            .lock()
            .unwrap()
            .insert(test.vault("silent"));
        std::fs::create_dir_all(test.local("silent")).unwrap();
        std::fs::write(test.local("silent/a.txt"), "content").unwrap();
        test.cloud().is_down = true;
        let (report, _) = cycle().await;
        assert_eq!(
            (report.files_waiting_for_cloud, report.is_cloud_unreachable),
            (1, true)
        );
        assert!(!test.vault("silent/a.txt").exists());
        test.clean_up();
    }

    /// What can be left in a folder that has lost its identity, without telling anything about it
    const REMAINS: [&str; 5] = [
        "AKS_LN_ORPHAN",
        ".nomedia",
        ".directory",
        ".aksync_diriv.tmp.1.2",
        "AKS_LN_OTHER.name",
    ];

    #[tokio::test]
    async fn test_remains_in_a_folder_without_identity_do_not_block_its_files() {
        let test = CloudTest::new("remains").await;
        let status = SyncStatusBoard::default();
        let encrypted = "A".repeat(70);
        let folders: [(&str, &[&str]); 5] = [
            ("remains", &REMAINS),
            ("long", &["AKS_LN_NAMED", "AKS_LN_NAMED.name"]),
            ("short", &[&encrypted]),
            ("identity", &[".aksync_diriv", ".nomedia"]),
            ("damaged", &[]),
        ];
        for (folder, names) in folders {
            std::fs::create_dir_all(test.vault(folder)).unwrap();
            std::fs::create_dir_all(test.local(folder)).unwrap();
            std::fs::write(test.local(&format!("{folder}/a.txt")), "content").unwrap();
            let without_identity = match folder {
                "damaged" => &DAMAGED_IDENTITY,
                _ => &WITHOUT_IDENTITY,
            };
            without_identity.lock().unwrap().insert(test.vault(folder));
            for name in names {
                let path = format!("custom/Work/{folder}/{name}");
                test.cloud().files.insert(path, (raw_size(5), 5));
            }
        }
        // An empty folder in the mount that has to make room for a file
        std::fs::create_dir_all(test.vault("room")).unwrap();
        std::fs::write(test.local("room"), "a file").unwrap();
        for name in REMAINS {
            let path = format!("custom/Work/room/{name}");
            test.cloud().files.insert(path, (raw_size(5), 5));
        }

        let report = sync_custom_folder_with_status(&test.env, test.slot, None, &status).await;
        let expected = CycleReport {
            deferred_files: 3,
            files_waiting_for_cloud: 1,
            ..CycleReport::default()
        };
        assert_eq!(report.unwrap(), expected);
        assert_eq!(read(test.vault("remains/a.txt")), "content");
        assert_eq!(read(test.vault("room")), "a file");
        for folder in ["long", "short", "identity", "damaged"] {
            assert!(!test.vault(&format!("{folder}/a.txt")).exists(), "{folder}");
        }
        // Only the damaged identity is a problem that the user has to know about
        let problems = status.details().problems;
        assert_eq!(problems.len(), 1);
        assert_eq!(
            (&*problems[0].path, problems[0].code),
            ("damaged", ProblemCode::OtherError)
        );
        test.clean_up();
    }

    #[tokio::test]
    async fn test_old_version_counts_if_the_origin_turns_out_to_be_this_computer() {
        let test = CloudTest::new("kept_replaced").await;
        test.cloud().keeps_no_dates = true;
        std::fs::write(test.local("a.txt"), "content").unwrap();
        test.cycle().await;
        let old = (raw_size(7), current_unix_secs() as i64 - 500);
        test.store_undated("a.txt", "content", old.1);
        test.wait();
        test.cycle().await;
        assert_eq!(test.entry("a.txt").vault.cloud_mtime_secs, Some(old.1));

        // Written directly into the vault, with the same size, and in the queue only later
        std::fs::write(test.vault("a.txt"), "CONTENT").unwrap();
        set_date(&test.vault("a.txt"), current_unix_secs() as i64 + 100);
        test.cycle().await;
        assert_eq!(read(test.local("a.txt")), "CONTENT");
        assert_eq!(
            test.entry("a.txt").pending.unwrap().origin,
            VersionOrigin::Vault
        );
        test.cloud().queue = vec!["custom/Work/a.txt"];
        test.cycle().await;
        test.cloud().queue.clear();

        // The cloud still has the old version, so this one has not arrived
        test.wait();
        test.cycle().await;
        assert!(test.entry("a.txt").pending.is_some());
        test.store_undated("a.txt", "CONTENT", old.1 + 700);
        test.cycle().await;
        assert_eq!(test.entry("a.txt").pending, None);
        test.clean_up();
    }

    #[tokio::test]
    async fn test_failed_refresh_of_the_leftovers_is_a_missing_connection() {
        let test = CloudTest::new("offline_refresh").await;
        let status = SyncStatusBoard::default();
        std::fs::write(test.local("a.txt"), "content").unwrap();
        test.cycle().await;
        test.restart_rclone();
        test.cloud().is_refresh_broken = true;
        let cycle = async || {
            let ended = sync_custom_folder_with_status(&test.env, test.slot, None, &status).await;
            ended.unwrap();
            status.summary().cloud_unreachable
        };
        assert!(cycle().await);
        test.cloud().is_refresh_broken = false;
        assert!(!cycle().await);
        test.clean_up();
    }

    #[tokio::test]
    async fn test_cancelled_question_is_no_missing_connection() {
        let _lock = TEST_SYNC_MUTEX.lock().await;
        take_cancel_request();
        // Accepts connections but never answers
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let mount = std::sync::Arc::new(crate::process::fake_rc::mount(&addr));
        let runtime = tokio::runtime::Handle::current();
        let questions = tokio::task::spawn_blocking(move || {
            let mut cloud = CloudQuestions::new(mount, runtime);
            for is_refresh in [true, false] {
                let cancel = std::thread::spawn(|| {
                    std::thread::sleep(CONFIRM_SLOW_FAILURE + Duration::from_millis(100));
                    cancel_active_home_sync();
                });
                if is_refresh {
                    let listing = CloudListing {
                        taken: Instant::now(),
                        dates: crate::process::CloudDates {
                            kept: true,
                            slow: false,
                            copies: false,
                            moves_folders: false,
                        },
                        items: BTreeMap::new(),
                        is_refreshed: false,
                    };
                    cloud.listings.insert("dir".to_string(), listing);
                    cloud.refresh_once("dir");
                } else {
                    let answer = cloud.ask(async |mount, limit| mount.cloud_dates(limit).await);
                    assert!(answer.is_err());
                }
                cancel.join().unwrap();
                assert!(!cloud.is_unreachable && !cloud.is_paused(), "{is_refresh}");
                take_cancel_request();
            }
        });
        questions.await.unwrap();
    }

    #[tokio::test]
    async fn test_lost_uploads_are_repeated_if_their_folder_has_no_raw_names() {
        // The folder is there without its identity, or it is not there at all
        for is_folder_left in [true, false] {
            let test = CloudTest::new("lost_folder").await;
            std::fs::create_dir_all(test.local("new")).unwrap();
            for name in ["new/a.txt", "new/b.txt"] {
                std::fs::write(test.local(name), "content").unwrap();
            }
            test.cycle().await;
            test.wait();
            std::fs::remove_dir_all(test.vault("new")).unwrap();
            if is_folder_left {
                std::fs::create_dir(test.vault("new")).unwrap();
            }
            WITHOUT_IDENTITY.lock().unwrap().insert(test.vault("new"));
            for name in REMAINS.iter().filter(|_| is_folder_left) {
                let path = format!("custom/Work/new/{name}");
                test.cloud().files.insert(path, (raw_size(5), 5));
            }
            let listed = if is_folder_left {
                "custom/Work/new"
            } else {
                "custom/Work"
            };
            let asked = test.cycle().await;
            assert_eq!(*asked.last().unwrap(), format!("list {listed} false"));
            test.wait_for_second_answer();
            test.cycle().await;
            for name in ["new/a.txt", "new/b.txt"] {
                assert_eq!(read(test.vault(name)), "content", "{is_folder_left}");
            }
            assert!(trash_names(&test.env.2).is_empty());
            test.clean_up();
        }
    }

    #[tokio::test]
    async fn test_uploads_beside_a_changed_one_are_soon_asked_about_again() {
        let test = CloudTest::new("soon_again").await;
        for name in ["a.txt", "b.txt"] {
            std::fs::write(test.local(name), "content").unwrap();
        }
        test.cycle().await;
        test.wait();
        // One is replaced by another computer, and the mount never shows it
        let theirs = (raw_size(99), 5);
        test.cloud()
            .files
            .insert("custom/Work/a.txt".to_string(), theirs);
        let dir = test.vault("");
        let delay = || {
            let mount = test.slot.current().unwrap();
            let mut memory = mount.confirmations.lock().unwrap();
            let until = memory.retry_after.remove(&dir).unwrap();
            until.saturating_duration_since(Instant::now()).as_secs()
        };
        for round in 0..5 {
            let asked = test.cycle().await;
            assert_eq!(asked.last().unwrap(), "refresh custom/Work", "{round}");
            let expected = if round < 3 { 25..=30 } else { 295..=300 };
            assert!(expected.contains(&delay()), "{round}");
            if round == 0 {
                test.arrive("b.txt");
            }
        }
        assert_eq!(test.entry("b.txt").pending, None);
        // Once everything is as expected, the counting begins again
        test.arrive("a.txt");
        test.cycle().await;
        assert_eq!(test.entry("a.txt").pending, None);
        let mount = test.slot.current().unwrap();
        assert!(mount.confirmations.lock().unwrap().refreshes.is_empty());
        test.clean_up();
    }

    #[tokio::test]
    async fn test_number_of_questions_before_changes() {
        let test = CloudTest::new("request_count").await;
        // A tree of new folders needs one listing: that of the folder that the cloud has
        for i in 0..40 {
            std::fs::create_dir_all(test.local(&format!("new/{i}/deep"))).unwrap();
            for name in ["a.txt", "deep/b.txt"] {
                std::fs::write(test.local(&format!("new/{i}/{name}")), "new").unwrap();
            }
        }
        assert_eq!(test.cycle().await, ["list custom/Work true"]);
        assert!(test.vault("new/39/deep/b.txt").exists());

        // 200 changed files in one folder
        let names: Vec<String> = (0..200).map(|i| format!("many/{i}.txt")).collect();
        std::fs::create_dir_all(test.local("many")).unwrap();
        for content in ["first", "the second"] {
            for name in &names {
                std::fs::write(test.local(name), content).unwrap();
            }
            test.cycle().await;
            let is_uploaded = |name: &String| read(test.vault(name)) == content;
            assert!(names.iter().all(is_uploaded));
            for path in scan_tree(&test.vault(""), true).unwrap().files.keys() {
                if !should_skip_name(Path::new(path).file_name().unwrap().to_str().unwrap(), true) {
                    test.arrive(path);
                }
            }
        }
        for name in &names {
            std::fs::write(test.local(name), "and a third version").unwrap();
        }
        assert_eq!(test.cycle().await, ["list custom/Work/many true"]);

        // Nothing has changed
        assert!(test.cycle().await.is_empty());
        test.clean_up();
    }

    #[tokio::test]
    async fn test_answers_that_fail_in_the_middle_of_a_cycle() {
        let test = CloudTest::new("fail_midway").await;
        let folders: Vec<String> = (0..6).map(|i| format!("d{i}")).collect();
        for folder in &folders {
            std::fs::create_dir_all(test.local(folder)).unwrap();
            for name in ["changed", "deleted"] {
                std::fs::write(test.local(&format!("{folder}/{name}")), "old").unwrap();
            }
        }
        test.cycle().await;
        for folder in &folders {
            for name in ["changed", "deleted"] {
                test.arrive(&format!("{folder}/{name}"));
            }
        }
        test.wait();
        test.cycle().await;
        for folder in &folders {
            std::fs::write(test.local(&format!("{folder}/changed")), "the new one").unwrap();
            std::fs::remove_file(test.local(&format!("{folder}/deleted"))).unwrap();
        }
        // From another computer
        std::fs::write(test.vault("d5/theirs"), "theirs").unwrap();

        test.cloud().listings_left = Some(2);
        let entries = |manifest: &FolderSyncManifest| manifest.files.clone();
        let before = entries(&load_manifest(&test.manifest_path()));
        test.cloud().asked.clear();
        let report = sync_custom_folder(&test.env, test.slot).await.unwrap();
        let expected = CycleReport {
            files_waiting_for_cloud: 8,
            is_cloud_unreachable: true,
            ..CycleReport::default()
        };
        assert_eq!(report, expected);
        let asked = std::mem::take(&mut test.cloud().asked);
        assert_eq!(asked.iter().filter(|q| *q == "failed").count(), 1);
        let after = entries(&load_manifest(&test.manifest_path()));
        for (i, folder) in folders.iter().enumerate() {
            let (changed, deleted) = (format!("{folder}/changed"), format!("{folder}/deleted"));
            let is_asked = i < 2;
            let content = if is_asked { "the new one" } else { "old" };
            assert_eq!(read(test.vault(&changed)), content);
            assert_eq!(test.vault(&deleted).exists(), !is_asked);
            if !is_asked {
                assert_eq!(after[&changed], before[&changed]);
                assert_eq!(after[&deleted], before[&deleted]);
            }
        }
        // Downloads go on
        assert_eq!(read(test.local("d5/theirs")), "theirs");

        test.cloud().listings_left = None;
        test.cloud().is_down = false;
        let report = sync_custom_folder(&test.env, test.slot).await.unwrap();
        assert_eq!(report, CycleReport::default());
        for folder in &folders {
            assert_eq!(
                read(test.vault(&format!("{folder}/changed"))),
                "the new one"
            );
            assert!(!test.vault(&format!("{folder}/deleted")).exists());
        }
        test.clean_up();
    }

    #[tokio::test]
    async fn test_time_limit_still_lets_every_cycle_make_progress() {
        let test = CloudTest::new("time_limit").await;
        std::fs::create_dir_all(test.vault("")).unwrap();
        for i in 0..5 {
            for root in [test.local(""), test.vault("")] {
                std::fs::create_dir_all(root.join(format!("d{i}"))).unwrap();
            }
            std::fs::write(test.local(&format!("d{i}/a.txt")), "new").unwrap();
        }
        test.cloud().delay = Duration::from_millis(60);
        let count = || {
            (0..5)
                .filter(|i| test.vault(&format!("d{i}/a.txt")).exists())
                .count()
        };
        let mut counts = Vec::new();
        while count() < 5 {
            assert!(counts.len() < 5, "{counts:?}");
            let (local, vault) = (test.local(""), test.vault(""));
            let (target, path) = (test.env.2.clone(), test.manifest_path());
            let report = with_questions(&test, move |mut cloud| {
                cloud.change_time_left = Duration::from_millis(100);
                let mount = MountView {
                    run: Some(cloud.mount.run_id().to_string()),
                    ..MountView::default()
                };
                let space = DiskSpace::new(None);
                let mut cycle = SyncCycle {
                    keeps_versions: false,
                    own: &OwnSettings::default(),
                    transfers: SyncStatusBoard::default().transfers().reporter(),
                    upload_only: &BTreeSet::new(),
                    target_vault_path: &target,
                    sync_hidden: false,
                    expected_vault_dev: None,
                    max_delete_threshold: 100,
                    mount: &mount,
                    cloud: Some(cloud),
                    vault_parents: VaultParents::default(),
                    space: &space,
                    read_mounts: &MountPoints::read,
                    abort_check: &|| Ok(()),
                    first_folder_error: None,
                    results: &RefCell::default(),
                };
                let loaded = load_manifest(&path);
                cycle
                    .sync_folder(&local, &vault, "custom", "Work", &path, &loaded)
                    .unwrap();
                assert_eq!(cycle.first_folder_error, None);
                // Only slow, not unreachable
                assert!(!cycle.cloud.unwrap().is_unreachable);
                let report = *space.report.borrow();
                report
            })
            .await;
            assert_eq!(report.files_waiting_for_cloud, 5 - count());
            counts.push(count());
        }
        assert!(
            counts.len() > 1 && counts.is_sorted_by(|a, b| a < b),
            "{counts:?}"
        );
        test.clean_up();
    }

    /// The rclone of one computer: its mount is a directory, and the cloud is one that all computers share.
    /// Raw paths are the plaintext ones, and sizes are those of raw files.
    struct FakeRclone {
        mount: PathBuf,
        cloud: PathBuf,
        /// What the mount and the cloud had in common when this computer last looked
        seen: BTreeMap<String, (u64, i64)>,
        /// The same for folders
        seen_dirs: BTreeSet<String>,
        is_offline: bool,
        /// The kernel goes on showing the old state after a refresh
        hides_refresh: bool,
    }

    impl FakeRclone {
        /// Size and date of all files, also of those that are not synced
        fn files(root: &Path) -> BTreeMap<String, (u64, i64)> {
            fn collect(root: &Path, dir: &Path, files: &mut BTreeMap<String, (u64, i64)>) {
                for entry in std::fs::read_dir(dir).unwrap() {
                    let path = entry.unwrap().path();
                    if path.is_dir() {
                        collect(root, &path, files);
                    } else {
                        let state = current_file_state(&path).unwrap().unwrap();
                        let name = path.strip_prefix(root).unwrap().to_str().unwrap();
                        files.insert(name.to_string(), (state.size, state.mtime_secs));
                    }
                }
            }
            let mut files = BTreeMap::new();
            collect(root, root, &mut files);
            files
        }

        fn dirs(root: &Path) -> BTreeSet<String> {
            scan_tree(root, true).unwrap().dirs
        }

        /// Folders are made and removed in the cloud at once, unlike files.
        fn send_dirs(&mut self) {
            let shown = Self::dirs(&self.mount);
            for dir in shown.difference(&self.seen_dirs) {
                std::fs::create_dir_all(self.cloud.join(dir)).unwrap();
            }
            for dir in self
                .seen_dirs
                .iter()
                .rev()
                .filter(|dir| !shown.contains(*dir))
            {
                // Another computer may have put something into it, or removed it as well
                let _ = std::fs::remove_dir(self.cloud.join(dir));
            }
            self.seen_dirs = shown;
        }

        fn fetch_dirs(&mut self) {
            self.send_dirs();
            let there = Self::dirs(&self.cloud);
            for dir in &there {
                std::fs::create_dir_all(self.mount.join(dir)).unwrap();
            }
            for dir in self
                .seen_dirs
                .iter()
                .rev()
                .filter(|dir| !there.contains(*dir))
            {
                // A file that waits for its upload keeps it
                let _ = std::fs::remove_dir(self.mount.join(dir));
            }
            self.seen_dirs = Self::dirs(&self.mount);
        }

        fn copy(from: &Path, to: &Path, date: i64) {
            std::fs::create_dir_all(to.parent().unwrap()).unwrap();
            std::fs::copy(from, to).unwrap();
            set_date(to, date);
        }

        fn queue(&self) -> Vec<String> {
            let mut files = Self::files(&self.mount);
            files.retain(|path, state| self.seen.get(path) != Some(state));
            files.into_keys().collect()
        }

        /// Finishes everything that waits: uploads and deletions.
        fn upload(&mut self) {
            assert!(!self.is_offline);
            for path in self.queue() {
                let date = Self::files(&self.mount)[&path].1;
                Self::copy(&self.mount.join(&path), &self.cloud.join(&path), date);
            }
            let files = Self::files(&self.mount);
            for path in self.seen.keys().filter(|path| !files.contains_key(*path)) {
                // Another computer may have deleted it as well
                let _ = std::fs::remove_file(self.cloud.join(path));
            }
            self.seen = files;
            self.send_dirs();
        }

        /// Shows the current state of a directory in the cloud, or of all of them. Files that wait for their
        /// upload stay as they are.
        fn refresh(&mut self, dir: Option<&str>) {
            let is_refreshed = |path: &str| {
                let Some(dir) = dir else {
                    return true;
                };
                let (file_dir, _) = split_raw_path(path);
                // The content of a new directory is listed as well
                file_dir == dir
                    || (is_at_or_below(path, dir) || dir.is_empty())
                        && !self.mount.join(file_dir).exists()
            };
            let cloud = Self::files(&self.cloud);
            let queue = self.queue();
            let mut paths: BTreeSet<String> =
                cloud.keys().chain(self.seen.keys()).cloned().collect();
            paths.retain(|path| !queue.contains(path) && is_refreshed(path));
            for path in paths {
                let shown = self.mount.join(&path);
                match cloud.get(&path) {
                    Some(state) if self.seen.get(&path) != Some(state) => {
                        Self::copy(&self.cloud.join(&path), &shown, state.1);
                        self.seen.insert(path, *state);
                    }
                    Some(_) => {}
                    None => {
                        let _ = std::fs::remove_file(shown); // Already deleted here as well
                        self.seen.remove(&path);
                    }
                }
            }
            if dir.is_none_or(str::is_empty) {
                self.fetch_dirs();
            }
        }

        fn reply(&mut self, command: &str, params: &serde_json::Value) -> serde_json::Value {
            use serde_json::json;
            let remote = params["remote"].as_str().unwrap_or_default();
            let item = |path: &Path| {
                let name = path.file_name().unwrap().to_str().unwrap();
                match current_file_state(path).unwrap() {
                    Some(state) => json!({ "Name": name, "IsDir": false,
                        "Size": raw_size(state.size), "ModTime": rfc3339(state.mtime_secs) }),
                    None => json!({ "Name": name, "IsDir": true, "Size": -1, "ModTime": "" }),
                }
            };
            match command {
                "vfs/queue" => {
                    let queue = self.queue().into_iter().enumerate();
                    let queue: Vec<_> = queue
                        .map(|(id, name)| json!({ "name": name, "id": id }))
                        .collect();
                    json!({ "queue": queue })
                }
                "vfs/stats" => json!({ "diskCache": {
                    "uploadsInProgress": 0, "uploadsQueued": self.queue().len()
                } }),
                "vfs/refresh" => {
                    let dir = params["dir0"].as_str().unwrap_or_default();
                    if !self.hides_refresh && !self.is_offline {
                        self.refresh(Some(dir));
                    }
                    json!({ "result": { dir: "OK" } })
                }
                _ if self.is_offline => json!({ "status": 500, "error": "no route to host" }),
                "operations/fsinfo" => {
                    json!({ "Precision": 1, "Features": { "DirMove": true } })
                }
                "operations/list" => match std::fs::read_dir(self.cloud.join(remote)) {
                    Ok(entries) => {
                        let list: Vec<_> = entries.map(|e| item(&e.unwrap().path())).collect();
                        json!({ "list": list })
                    }
                    Err(_) => json!({ "status": 404,
                        "error": "error in ListJSON: directory not found" }),
                },
                "operations/stat" => {
                    let path = self.cloud.join(remote);
                    json!({ "item": path.exists().then(|| item(&path)) })
                }
                other => panic!("unexpected command {other}"),
            }
        }
    }

    /// A computer that syncs its custom folder "Work" with the shared cloud
    struct Computer {
        env: (PathBuf, PathBuf, PathBuf),
        rclone: std::sync::Arc<std::sync::Mutex<FakeRclone>>,
        slot: &'static crate::process::RawMountSlot,
        addr: String,
    }

    impl Computer {
        async fn new(name: &str, cloud: &Path) -> Self {
            use crate::process::{fake_rc, RawMountSlot};
            let env = setup_test_env(name);
            std::fs::remove_dir_all(env.2.join("home")).unwrap();
            let rclone = std::sync::Arc::new(std::sync::Mutex::new(FakeRclone {
                mount: env.2.clone(),
                cloud: cloud.to_path_buf(),
                seen: BTreeMap::new(),
                is_offline: false,
                hides_refresh: false,
                seen_dirs: BTreeSet::new(),
            }));
            let handler = std::sync::Arc::clone(&rclone);
            let addr = fake_rc::serve(move |command, params| {
                handler.lock().unwrap().reply(command, params)
            })
            .await;
            let slot: &'static RawMountSlot = Box::leak(Box::new(RawMountSlot::empty()));
            fake_rc::install_mount(slot, &addr);
            let computer = Self {
                env,
                rclone,
                slot,
                addr,
            };
            computer.poll();
            computer
        }

        fn rclone(&self) -> std::sync::MutexGuard<'_, FakeRclone> {
            self.rclone.lock().unwrap()
        }

        fn local(&self, name: &str) -> PathBuf {
            self.env.0.join(name)
        }

        fn write(&self, name: &str, content: &str) {
            let path = self.local(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, content).unwrap();
        }

        /// The mount sees all changes of the other computer.
        fn poll(&self) {
            self.rclone().refresh(None);
        }

        fn upload(&self) {
            self.rclone().upload();
        }

        /// A later start of the app with a new rclone
        fn restart(&self) {
            crate::process::fake_rc::install_mount(self.slot, &self.addr);
            self.poll();
        }

        async fn try_cycle(&self) -> Result<CycleReport, String> {
            sync_custom_folder(&self.env, self.slot).await
        }

        async fn cycle(&self) -> CycleReport {
            self.try_cycle().await.unwrap()
        }

        fn manifest_path(&self) -> PathBuf {
            get_custom_manifest_path(&self.env.2, "Work")
        }

        fn entry(&self, name: &str) -> Option<ManifestEntry> {
            load_manifest(&self.manifest_path())
                .files
                .get(name)
                .cloned()
        }

        /// Sees everything, uploads everything and has it confirmed.
        async fn settle(&self) {
            for _ in 0..2 {
                self.poll();
                self.cycle().await;
                self.upload();
                let mut manifest = load_manifest(&self.manifest_path());
                for entry in manifest.files.values_mut() {
                    if let Some(pending) = &mut entry.pending {
                        pending.since_secs -= 10;
                    }
                }
                save_manifest(&self.manifest_path(), &manifest).unwrap();
            }
            self.cycle().await;
            let manifest = load_manifest(&self.manifest_path());
            assert!(manifest.files.values().all(|entry| entry.pending.is_none()));
        }

        /// Asks about the last uploads as if the app was closed now.
        async fn close(&self) {
            let mount = self.slot.current().unwrap();
            let limit = tokio::time::Instant::now() + Duration::from_secs(4);
            confirm_uploads_before_stop(&mount, &self.env.2, limit).await;
        }

        /// Content of the main file and of its conflict copy, which have to be the same in the vault
        fn both_versions(&self, name: &str) -> (String, String) {
            let copy = only_conflict_copy(self.local(name).parent().unwrap());
            let vault_file = |path: &Path| {
                let vault_root = self.env.2.join("custom/Work");
                vault_root.join(path.strip_prefix(&self.env.0).unwrap())
            };
            let versions = [self.local(name), copy].map(|path| {
                let content = read(path.clone());
                assert_eq!(read(vault_file(&path)), content);
                content
            });
            versions.into()
        }

        fn clean_up(self) {
            let _ = std::fs::remove_dir_all(self.env.2.parent().unwrap());
        }
    }

    /// Two computers with the same vault, which both have synced `files` with their names as content
    struct TwoComputers {
        cloud: PathBuf,
        a: Computer,
        b: Computer,
        _lock: tokio::sync::MutexGuard<'static, ()>,
    }

    impl TwoComputers {
        async fn new(name: &str, files: &[&str]) -> Self {
            let lock = TEST_SYNC_MUTEX.lock().await;
            let cloud = setup_test_env(&format!("{name}_cloud")).2;
            std::fs::remove_dir_all(cloud.join("home")).unwrap();
            let identity = cloud.join(crate::process::VAULT_IDENTITY_FILE);
            std::fs::write(identity, "0123456789abcdef").unwrap();
            let a = Computer::new(&format!("{name}_a"), &cloud).await;
            for file in files {
                a.write(file, file);
                // Later edits get another date
                set_date(&a.local(file), current_unix_secs() as i64 - 1000);
            }
            a.settle().await;
            let b = Computer::new(&format!("{name}_b"), &cloud).await;
            b.settle().await;
            for file in files {
                assert_eq!(read(b.local(file)), *file);
            }
            Self {
                cloud,
                a,
                b,
                _lock: lock,
            }
        }

        fn in_cloud(&self, name: &str) -> PathBuf {
            self.cloud.join("custom/Work").join(name)
        }

        /// Lets both computers see everything, and checks that they agree then.
        async fn settle(&self) {
            for computer in [&self.a, &self.b, &self.a, &self.b] {
                computer.settle().await;
            }
            let [a, b] = [&self.a, &self.b].map(|computer| {
                let files = scan_tree(&computer.env.0, true).unwrap().files;
                let names = files.into_keys();
                names
                    .map(|name| (read(computer.local(&name)), name))
                    .collect::<Vec<_>>()
            });
            assert_eq!(a, b);
        }

        fn clean_up(self) {
            let _ = std::fs::remove_dir_all(self.cloud.parent().unwrap());
            self.a.clean_up();
            self.b.clean_up();
        }
    }

    fn deferred(deferred_files: usize) -> CycleReport {
        CycleReport {
            deferred_files,
            ..CycleReport::default()
        }
    }

    #[tokio::test]
    async fn test_both_computers_edit_a_file() {
        let test = TwoComputers::new("both_edit", &["a.txt"]).await;
        test.a.write("a.txt", "written by A");
        test.a.settle().await;

        // The mount of B does not know yet, and after the refresh the kernel still shows the old state
        test.b.write("a.txt", "from B");
        let entry = test.b.entry("a.txt");
        test.b.rclone().hides_refresh = true;
        for _ in 0..2 {
            assert_eq!(test.b.cycle().await, deferred(1));
            assert!(test.b.rclone().queue().is_empty());
            assert_eq!(test.b.entry("a.txt"), entry);
        }
        test.b.rclone().hides_refresh = false;
        assert_eq!(test.b.cycle().await, deferred(1));
        assert_eq!(test.b.cycle().await, CycleReport::default());
        test.b.upload();
        test.settle().await;
        for computer in [&test.a, &test.b] {
            let (main, copy) = computer.both_versions("a.txt");
            assert_eq!((&*main, &*copy), ("from B", "written by A"));
        }
        test.clean_up();
    }

    #[tokio::test]
    async fn test_one_computer_edits_and_the_other_one_deletes() {
        let files = ["edited first.txt", "deleted first.txt"];
        let test = TwoComputers::new("edit_delete", &files).await;
        test.a.write(files[0], "edited by A");
        std::fs::remove_file(test.a.local(files[1])).unwrap();
        test.a.settle().await;

        std::fs::remove_file(test.b.local(files[0])).unwrap();
        test.b.write(files[1], "edited by B");
        assert_eq!(test.b.cycle().await, deferred(2));
        assert!(test.b.rclone().queue().is_empty());
        assert_eq!(read(test.in_cloud(files[0])), "edited by A");
        test.settle().await;
        for computer in [&test.a, &test.b] {
            assert_eq!(dir_names(&computer.env.0).len(), 2);
            assert_eq!(read(computer.local(files[0])), "edited by A");
            assert_eq!(read(computer.local(files[1])), "edited by B");
        }
        test.clean_up();
    }

    #[tokio::test]
    async fn test_both_computers_create_the_same_name() {
        for name in ["new.txt", "folder/new.txt", "folder/deep/new.txt"] {
            let test = TwoComputers::new("both_create", &["old.txt"]).await;
            test.a.write(name, "written by A");
            test.a.settle().await;
            test.b.write(name, "from B");
            test.b.write("folder/other.txt", "only B");
            assert_eq!(test.b.cycle().await, deferred(1), "{name}");
            assert_eq!(read(test.in_cloud(name)), "written by A");
            test.b.cycle().await;
            test.b.upload();
            test.settle().await;
            for computer in [&test.a, &test.b] {
                let (main, copy) = computer.both_versions(name);
                assert_eq!((&*main, &*copy), ("from B", "written by A"), "{name}");
                assert_eq!(read(computer.local("folder/other.txt")), "only B");
            }
            test.clean_up();
        }
    }

    #[tokio::test]
    async fn test_edits_of_an_offline_computer_wait_and_become_conflicts() {
        let files = ["edited.txt", "deleted.txt", "untouched.txt"];
        let test = TwoComputers::new("offline", &files).await;
        for file in &files[..2] {
            test.a.write(file, "written by A");
        }
        test.a.settle().await;

        test.b.rclone().is_offline = true;
        test.b.write("edited.txt", "from B");
        test.b.write("new.txt", "new from B");
        std::fs::remove_file(test.b.local("deleted.txt")).unwrap();
        let waiting = CycleReport {
            files_waiting_for_cloud: 3,
            is_cloud_unreachable: true,
            ..CycleReport::default()
        };
        for _ in 0..2 {
            assert_eq!(test.b.cycle().await, waiting);
            // Nothing that rclone would upload later without asking
            assert!(test.b.rclone().queue().is_empty());
            assert!(!test.b.env.2.join("Trash").exists());
        }

        test.b.rclone().is_offline = false;
        assert_eq!(test.b.cycle().await, deferred(2));
        test.settle().await;
        for computer in [&test.a, &test.b] {
            let (main, copy) = computer.both_versions("edited.txt");
            assert_eq!((&*main, &*copy), ("from B", "written by A"));
            assert_eq!(read(computer.local("deleted.txt")), "written by A");
            assert_eq!(read(computer.local("new.txt")), "new from B");
        }
        test.clean_up();
    }

    /// Both computers sync until nothing is left to do. Unlike `TwoComputers::settle` it allows differences.
    async fn take_turns(test: &TwoComputers) {
        for _ in 0..2 {
            test.a.settle().await;
            test.b.settle().await;
        }
    }

    #[tokio::test]
    async fn test_nothing_changes_in_a_folder_that_is_only_uploaded() {
        let files = [
            "edited.txt",
            "deleted.txt",
            "both.txt",
            "mine.txt",
            "removed.txt",
        ];
        let test = TwoComputers::new("upload_only", &files).await;
        set_upload_only(&test.a.env, true);
        // The other computer does everything that it can
        test.b.write("edited.txt", "edited by B");
        std::fs::remove_file(test.b.local("deleted.txt")).unwrap();
        test.b.write("both.txt", "B, too");
        test.b.write("new.txt", "new from B");
        test.b.write("dir/new.txt", "new from B");
        test.b.settle().await;
        test.a.write("both.txt", "written by A");
        test.a.write("mine.txt", "mine");
        std::fs::remove_file(test.a.local("removed.txt")).unwrap();
        let here = || {
            let names = dir_names(&test.a.env.0);
            let files = names
                .iter()
                .map(|name| (name.clone(), read(test.a.local(name))));
            files.collect::<Vec<_>>()
        };
        let before = here();
        for _ in 0..3 {
            take_turns(&test).await;
            assert_eq!(here(), before);
        }
        assert_eq!(before.len(), 4);
        assert!(trash_names(&test.a.env.2).is_empty());

        // What was edited here is in the vault, and what was deleted there as well
        assert_eq!(read(test.b.local("both.txt")), "written by A");
        assert_eq!(read(test.b.local("mine.txt")), "mine");
        assert!(test.b.local("deleted.txt").exists());
        // Deleted here, so it goes to the Trash there
        assert!(!test.b.local("removed.txt").exists());
        // Not edited here, so the version of the other computer stays
        assert_eq!(read(test.b.local("edited.txt")), "edited by B");
        // The version that was replaced is in the Trash of the vault
        let trash = test.a.env.2.join("Trash/custom/Work");
        let replaced = dir_names(&trash)
            .into_iter()
            .find(|name| is_conflict_file(name));
        assert_eq!(read(trash.join(replaced.unwrap())), "B, too");
        let report = test.a.cycle().await;
        assert_eq!(report, CycleReport::default());

        // Synced in both directions again, it gets everything
        set_upload_only(&test.a.env, false);
        test.settle().await;
        assert_eq!(read(test.a.local("edited.txt")), "edited by B");
        assert_eq!(read(test.a.local("new.txt")), "new from B");
        assert_eq!(read(test.a.local("dir/new.txt")), "new from B");
        test.clean_up();
    }

    #[tokio::test]
    async fn test_renamed_folder_is_renamed_in_the_vault_on_all_computers() {
        let names = [
            "old/a.txt",
            "old/sub/b.txt",
            "old/sub/c.txt",
            "stay.txt",
            "single.txt",
        ];
        let test = TwoComputers::new("moved_folder", &names).await;
        let content = |name: &str| read(test.b.local(name));
        let before = ["old/a.txt", "old/sub/b.txt", "single.txt"].map(content);
        std::fs::rename(test.a.local("old"), test.a.local("new")).unwrap();
        std::fs::create_dir_all(test.a.local("elsewhere")).unwrap();
        std::fs::rename(
            test.a.local("single.txt"),
            test.a.local("elsewhere/other.txt"),
        )
        .unwrap();
        test.a.write("new/added.txt", "written after the rename");
        for _ in 0..3 {
            take_turns(&test).await;
        }
        for computer in [&test.a, &test.b] {
            assert!(!computer.local("old/a.txt").exists());
            assert!(!computer.local("single.txt").exists());
            let now = ["new/a.txt", "new/sub/b.txt", "elsewhere/other.txt"];
            assert_eq!(now.map(|name| read(computer.local(name))), before);
            assert_eq!(
                read(computer.local("new/added.txt")),
                "written after the rename"
            );
            assert!(computer.local("stay.txt").exists());
        }
        // The folder was renamed in one step, and nothing was deleted and uploaded again
        assert!(!test.a.env.2.join("custom/Work/old").exists());
        let log = load_activity_log(&test.a.env.2);
        let deleted = log.iter().filter(|e| e.kind == SyncActivityKind::Trashed);
        assert_eq!(deleted.count(), 0);
        assert!(!test.a.env.2.join("Trash").exists());
        test.clean_up();
    }

    #[tokio::test]
    async fn test_edit_of_the_other_computer_survives_a_renamed_folder() {
        let test = TwoComputers::new("moved_edited", &["old/a.txt", "old/b.txt"]).await;
        // Uploaded, but this computer still shows the old version when it renames the folder
        test.b.write("old/a.txt", "edited by B");
        test.b.write("old/new.txt", "new from B");
        test.b.settle().await;
        std::fs::rename(test.a.local("old"), test.a.local("new")).unwrap();
        for _ in 0..4 {
            take_turns(&test).await;
        }
        for computer in [&test.a, &test.b] {
            assert_eq!(read(computer.local("new/b.txt")), "old/b.txt");
            let contents: Vec<_> = scan_tree(&computer.env.0, true)
                .unwrap()
                .files
                .into_keys()
                .map(|name| read(computer.local(&name)))
                .collect();
            for wanted in ["edited by B", "new from B"] {
                assert!(contents.iter().any(|c| c == wanted), "{contents:?}");
            }
        }
        test.clean_up();
    }

    #[tokio::test]
    async fn test_new_upload_only_folder_replaces_nothing_until_the_user_has_answered() {
        let test = TwoComputers::new("direction_question", &["both.txt", "theirs.txt"]).await;
        let vault = &test.a.env.2;
        let folder = FolderKey::custom("Work");
        // The first computer adds the folder as if it had never known it
        std::fs::remove_file(get_custom_manifest_path(vault, "Work")).unwrap();
        std::fs::remove_file(test.a.local("theirs.txt")).unwrap();
        crate::direction::mark_new(vault, &folder).unwrap();
        set_upload_only(&test.a.env, true);
        test.b.write("both.txt", "written by B");
        test.b.settle().await;
        test.a.write("both.txt", "a version of A");
        test.a.write("mine.txt", "mine");
        for _ in 0..3 {
            take_turns(&test).await;
        }
        let asked = crate::direction::questions(vault, [&folder]);
        assert_eq!(asked.len(), 1);
        assert_eq!(read(test.b.local("both.txt")), "written by B");
        assert_eq!(read(test.a.local("both.txt")), "a version of A");
        assert_eq!(read(test.b.local("mine.txt")), "mine");
        assert!(!test.a.local("theirs.txt").exists());

        // The files are wanted here, and neither version is lost
        crate::direction::forget(vault, &folder).unwrap();
        set_upload_only(&test.a.env, false);
        for _ in 0..3 {
            take_turns(&test).await;
        }
        assert!(test.a.local("theirs.txt").exists());
        for computer in [&test.a, &test.b] {
            let mut versions: Vec<_> = dir_names(&computer.env.0)
                .into_iter()
                .filter(|name| name.starts_with("both"))
                .map(|name| read(computer.local(&name)))
                .collect();
            versions.sort();
            assert_eq!(versions, ["a version of A", "written by B"]);
        }
        test.clean_up();
    }

    #[tokio::test]
    async fn test_two_computers_that_only_upload_the_same_folder_come_to_rest() {
        let test = TwoComputers::new("upload_only_both", &["a.txt"]).await;
        for computer in [&test.a, &test.b] {
            set_upload_only(&computer.env, true);
        }
        test.a.write("a.txt", "from A");
        test.b.write("a.txt", "from computer B");
        test.a.write("first.txt", "A");
        test.b.write("first.txt", "computer B");
        for _ in 0..4 {
            take_turns(&test).await;
        }
        assert_eq!(read(test.a.local("a.txt")), "from A");
        assert_eq!(read(test.b.local("a.txt")), "from computer B");
        let trash = test.a.env.2.join("Trash/custom/Work");
        let count = dir_names(&trash).len();
        for _ in 0..3 {
            take_turns(&test).await;
        }
        assert_eq!(
            dir_names(&trash).len(),
            count,
            "the versions replace each other"
        );
        assert!(count <= 3, "{count}");
        test.clean_up();
    }

    #[tokio::test]
    async fn test_conflict_with_an_older_offline_edit_leaves_one_copy() {
        let test = TwoComputers::new("offline_older", &["a.txt"]).await;
        let now = current_unix_secs() as i64;
        test.b.rclone().is_offline = true;
        test.b.write("a.txt", "from B, older");
        set_date(&test.b.local("a.txt"), now + 10);
        test.a.write("a.txt", "written by A");
        set_date(&test.a.local("a.txt"), now + 100);
        test.a.settle().await;
        test.b.rclone().is_offline = false;
        test.settle().await;
        test.settle().await;
        for computer in [&test.a, &test.b] {
            assert_eq!(dir_names(&computer.env.0).len(), 2);
            let (main, copy) = computer.both_versions("a.txt");
            assert_eq!((&*main, &*copy), ("from B, older", "written by A"));
        }
        test.clean_up();
    }

    #[tokio::test]
    async fn test_local_files_are_only_deleted_if_the_cloud_does_not_have_them() {
        let test = TwoComputers::new("trash_local", &["a.txt", "sub/b.txt", "c.txt"]).await;
        // The mount has lost two files, one of them with its folder, and A has deleted the third one
        {
            let mut rclone = test.b.rclone();
            for name in ["a.txt", "sub/b.txt"] {
                std::fs::remove_file(rclone.mount.join("custom/Work").join(name)).unwrap();
                rclone.seen.remove(&format!("custom/Work/{name}"));
            }
            std::fs::remove_dir(rclone.mount.join("custom/Work/sub")).unwrap();
        }
        std::fs::remove_file(test.a.local("c.txt")).unwrap();
        test.a.cycle().await;
        test.a.upload();
        let c = test.b.env.2.join("custom/Work/c.txt");
        std::fs::remove_file(c).unwrap();
        test.b.rclone().seen.remove("custom/Work/c.txt");

        let trash = || trash_names(&test.b.env.2);
        test.b.rclone().is_offline = true;
        let report = test.b.cycle().await;
        assert_eq!(
            (report.files_waiting_for_cloud, report.is_cloud_unreachable),
            (3, true)
        );
        assert_eq!((dir_names(&test.b.env.0).len(), trash().len()), (3, 0));

        test.b.rclone().is_offline = false;
        test.b.rclone().hides_refresh = true;
        for _ in 0..2 {
            assert_eq!(test.b.cycle().await, deferred(2));
            assert_eq!(trash(), ["c.txt"]);
        }
        test.b.rclone().hides_refresh = false;
        test.settle().await;
        assert_eq!(dir_names(&test.b.env.0), ["a.txt", "sub"]);
        assert_eq!(trash(), ["c.txt"]);
        test.clean_up();
    }

    #[tokio::test]
    async fn test_vault_that_is_gone_from_the_cloud_deletes_and_writes_nothing() {
        let files = ["a.txt", "sub/b.txt"];
        for is_folder_left in [false, true] {
            let test = TwoComputers::new("vault_gone", &files).await;
            std::fs::remove_dir_all(&test.cloud).unwrap();
            if is_folder_left {
                // The mount has listed another folder than the one of the vault
                std::fs::create_dir_all(test.in_cloud("sub")).unwrap();
            } else {
                std::fs::create_dir_all(&test.cloud).unwrap();
            }
            test.b.poll();
            let mount = test.b.env.2.clone();
            if !is_folder_left {
                // Unless the poll has done it
                let _ = std::fs::remove_dir_all(mount.join("custom"));
            }
            test.b.write("edited meanwhile.txt", "new");
            let manifest = load_manifest(&test.b.manifest_path());
            let is_untouched = || {
                assert_eq!(FakeRclone::files(&mount), BTreeMap::new());
                assert_eq!(mount.join("custom").exists(), is_folder_left);
                assert_eq!(dir_names(&test.b.env.0).len(), 3);
                assert!(trash_names(&mount).is_empty());
                assert_eq!(load_manifest(&test.b.manifest_path()), manifest);
            };
            test.b.rclone().is_offline = true;
            let report = test.b.cycle().await;
            assert_eq!(
                (report.files_waiting_for_cloud, report.is_cloud_unreachable),
                (2, true)
            );
            is_untouched();
            test.b.rclone().is_offline = false;
            for _ in 0..2 {
                assert_eq!(test.b.try_cycle().await, Err(VAULT_MISSING.to_string()));
                is_untouched();
            }
            // The identity file is back, so these are real deletions
            let identity = test.cloud.join(crate::process::VAULT_IDENTITY_FILE);
            std::fs::write(identity, "0123456789abcdef").unwrap();
            assert_eq!(test.b.cycle().await, CycleReport::default());
            assert_eq!(trash_names(&mount).len(), 2);
            test.clean_up();
        }
    }

    #[tokio::test]
    async fn test_nothing_is_uploaded_into_a_vault_that_is_gone_behind_the_mount() {
        let test = TwoComputers::new("vault_gone_unseen", &["a.txt", "b.txt"]).await;
        // The mount goes on showing everything
        std::fs::remove_dir_all(&test.cloud).unwrap();
        test.b.write("new.txt", "new");
        test.b.write("a.txt", "edited");
        std::fs::remove_file(test.b.local("b.txt")).unwrap();
        for is_confirmed in [true, false] {
            // It is enough that the files were downloaded from there
            let mut manifest = load_manifest(&test.b.manifest_path());
            for entry in manifest.files.values_mut().filter(|_| !is_confirmed) {
                entry.pending = Some(PendingUpload {
                    run: Some(test.b.slot.current().unwrap().run_id().to_string()),
                    origin: VersionOrigin::Vault,
                    ..PendingUpload::default()
                });
            }
            save_manifest(&test.b.manifest_path(), &manifest).unwrap();
            assert_eq!(test.b.try_cycle().await, Err(VAULT_MISSING.to_string()));
            assert!(test.b.rclone().queue().is_empty());
            assert!(!test.b.env.2.join("Trash").exists());
            assert_eq!(dir_names(&test.b.env.0), ["a.txt", "new.txt"]);
        }
        test.clean_up();
    }

    #[tokio::test]
    async fn test_lost_uploads_are_not_repeated_into_a_vault_that_is_gone() {
        let test = TwoComputers::new("vault_gone_pending", &["old.txt"]).await;
        let files = ["1.txt", "2.txt", "sub/3.txt"];
        // All entries of this computer are pending
        let c = Computer::new("vault_gone_pending_c", &test.cloud).await;
        for file in files {
            c.write(file, "new");
        }
        c.cycle().await;
        c.upload();
        let mut manifest = load_manifest(&c.manifest_path());
        for pending in manifest
            .files
            .values_mut()
            .filter_map(|e| e.pending.as_mut())
        {
            pending.since_secs -= 10;
        }
        save_manifest(&c.manifest_path(), &manifest).unwrap();
        assert!(manifest.files.values().all(|entry| entry.pending.is_some()));

        std::fs::rename(&test.cloud, test.cloud.with_extension("moved")).unwrap();
        std::fs::create_dir_all(&test.cloud).unwrap();
        let mut is_edited = false;
        for round in 0..4 {
            let ended = c.try_cycle().await;
            // The first cycle finds them missing, the second one would upload them again
            if round > 0 {
                assert_eq!(ended, Err(VAULT_MISSING.to_string()), "{round}");
            }
            if let Some(mount) = c.slot.current() {
                for (_, first) in mount.confirmations.lock().unwrap().missing.values_mut() {
                    *first -= CONFIRM_SECOND_ANSWER_DELAY;
                }
            }
            if round == 1 {
                c.write("1.txt", "edited meanwhile");
                is_edited = true;
            }
            if round == 2 {
                // The mount notices it
                c.poll();
            }
            assert_eq!(c.rclone().queue(), Vec::<String>::new(), "{round}");
        }
        assert!(is_edited);
        assert_eq!(FakeRclone::files(&test.cloud), BTreeMap::new());
        assert_eq!(dir_names(&c.env.0), ["1.txt", "2.txt", "old.txt", "sub"]);
        assert!(trash_names(&c.env.2).is_empty());
        c.clean_up();
        test.clean_up();
    }

    #[tokio::test]
    async fn test_new_vault_whose_identity_is_not_uploaded_yet_is_not_missing() {
        let test = CloudTest::new("new_vault").await;
        let identity = crate::process::VAULT_IDENTITY_FILE;
        test.cloud().files.clear();
        test.cloud().queue = vec![identity];
        std::fs::write(test.local("a.txt"), "content").unwrap();
        test.cycle().await;
        assert_eq!(read(test.vault("a.txt")), "content");
        let uploaded = test.entry("a.txt");
        // Lost files wait until the vault is there
        test.wait();
        let waiting = test.entry("a.txt");
        for _ in 0..3 {
            test.cycle().await;
            test.wait_for_second_answer();
            assert_eq!(test.entry("a.txt"), waiting);
        }
        test.cloud().queue.clear();
        test.cloud()
            .files
            .insert(identity.to_string(), (raw_size(16), 0));
        test.cycle().await;
        assert!(
            test.entry("a.txt").pending.unwrap().since_secs >= uploaded.pending.unwrap().since_secs
        );
        test.arrive("a.txt");
        test.wait();
        test.cycle().await;
        assert_eq!(test.entry("a.txt").pending, None);
        test.clean_up();
    }

    #[tokio::test]
    async fn test_deletion_of_files_that_were_just_downloaded_is_final() {
        for is_restarted in [false, true] {
            let names: Vec<String> = (0..12).map(|i| format!("folder/{i}.txt")).collect();
            let test = TwoComputers::new("just_downloaded", &["old.txt"]).await;
            for name in &names {
                test.a.write(name, name);
            }
            test.a.settle().await;
            // B has downloaded them, and no cycle has confirmed that yet
            test.b.poll();
            test.b.cycle().await;
            let entry = test.b.entry(&names[0]).unwrap();
            assert_eq!(entry.pending.unwrap().origin, VersionOrigin::Vault);

            // A renames the folder, which takes a while in the cloud
            std::fs::rename(test.a.local("folder"), test.a.local("renamed")).unwrap();
            test.a.cycle().await;
            test.a.upload();
            assert!(!test.in_cloud(&names[0]).exists());
            if is_restarted {
                test.b.restart();
            }
            let mut manifest = load_manifest(&test.b.manifest_path());
            for pending in manifest
                .files
                .values_mut()
                .filter_map(|e| e.pending.as_mut())
            {
                pending.since_secs -= 10;
            }
            save_manifest(&test.b.manifest_path(), &manifest).unwrap();
            for _ in 0..4 {
                test.b.cycle().await;
                let mount = test.b.slot.current().unwrap();
                let mut memory = mount.confirmations.lock().unwrap();
                for (_, first) in memory.missing.values_mut() {
                    *first -= CONFIRM_SECOND_ANSWER_DELAY;
                }
                drop(memory);
                // Nothing goes back to the cloud
                let queue = test.b.rclone().queue();
                assert!(
                    !queue.iter().any(|path| path.contains("folder/")),
                    "{queue:?}"
                );
            }
            test.settle().await;
            for computer in [&test.a, &test.b] {
                assert!(!computer.local(&names[0]).exists());
                assert_eq!(read(computer.local("renamed/0.txt")), names[0]);
            }
            // Recoverable, like every deletion that comes from the vault
            assert_eq!(trash_names(&test.b.env.2).len(), names.len());
            test.clean_up();
        }
    }

    #[tokio::test]
    async fn test_loser_of_two_uploads_at_the_same_time_stays_recoverable() {
        for is_confirmed in [false, true] {
            let test = TwoComputers::new("same_time", &["a.txt"]).await;
            // B has asked before A has uploaded, and finishes its own upload afterwards
            test.b.write("a.txt", "from B");
            assert_eq!(test.b.cycle().await, CycleReport::default());
            test.a.write("a.txt", "the version from A");
            assert_eq!(test.a.cycle().await, CycleReport::default());
            test.a.upload();
            if is_confirmed {
                test.a.settle().await;
                assert_eq!(test.a.entry("a.txt").unwrap().pending, None);
            }
            test.b.upload();
            assert_eq!(read(test.in_cloud("a.txt")), "from B");

            test.settle().await;
            let trash = trash_names(&test.a.env.2);
            if is_confirmed {
                assert_eq!(trash, ["a.txt"]);
                let files = local_trash_root(&test.a.env.2).unwrap().join("files");
                assert_eq!(read(files.join("a.txt")), "the version from A");
                assert_eq!(read(test.a.local("a.txt")), "from B");
                assert_eq!(dir_names(&test.a.env.0), ["a.txt"]);
            } else {
                assert!(trash.is_empty());
                for computer in [&test.a, &test.b] {
                    let (main, copy) = computer.both_versions("a.txt");
                    assert_eq!((&*main, &*copy), ("from B", "the version from A"));
                }
            }
            test.clean_up();
        }
    }

    #[tokio::test]
    async fn test_versions_of_the_other_computer_are_no_conflict_before_they_are_confirmed() {
        let test = TwoComputers::new("quick_saves", &["a.txt"]).await;
        for content in ["first save", "the second save", "third"] {
            test.a.write("a.txt", content);
            test.a.cycle().await;
            test.a.upload();
            test.b.poll();
            test.b.cycle().await;
            assert_eq!(dir_names(&test.b.env.0), ["a.txt"]);
            assert_eq!(read(test.b.local("a.txt")), content);
            assert!(test.b.entry("a.txt").unwrap().pending.is_some());
        }
        test.clean_up();
    }

    /// A saves files and is closed, B goes on with them, and A is started again.
    async fn change_computers(name: &str, close: impl AsyncFnOnce(&TwoComputers)) -> TwoComputers {
        let test = TwoComputers::new(name, &["a.txt", "b.txt"]).await;
        for file in ["a.txt", "b.txt"] {
            test.a.write(file, "saved by A");
        }
        test.a.cycle().await;
        close(&test).await;
        test.b.settle().await;
        test.b.write("a.txt", "edited later by B");
        std::fs::remove_file(test.b.local("b.txt")).unwrap();
        test.b.settle().await;
        test.a.restart();
        test
    }

    #[tokio::test]
    async fn test_files_can_be_edited_on_the_other_computer_after_closing() {
        let test = change_computers("closed", async |test| {
            test.a.upload();
            test.a.close().await;
            for file in ["a.txt", "b.txt"] {
                assert_eq!(test.a.entry(file).unwrap().pending, None);
            }
        })
        .await;
        test.settle().await;
        for computer in [&test.a, &test.b] {
            assert_eq!(dir_names(&computer.env.0), ["a.txt"]);
            assert_eq!(read(computer.local("a.txt")), "edited later by B");
        }
        test.clean_up();
    }

    #[tokio::test]
    async fn test_lost_entry_yields_to_a_version_of_the_other_computer() {
        // The app was killed, so nobody has asked whether the uploads have arrived
        let test = change_computers("killed", async |test| test.a.upload()).await;
        test.settle().await;
        for computer in [&test.a, &test.b] {
            let (main, copy) = computer.both_versions("a.txt");
            assert_eq!((&*main, &*copy), ("edited later by B", "saved by A"));
            assert_eq!(read(computer.local("b.txt")), "saved by A");
        }
        assert!(trash_names(&test.a.env.2).is_empty());

        // An edit after the restart is the newest version
        let test = {
            test.clean_up();
            change_computers("killed_edited", async |test| test.a.upload()).await
        };
        test.a.write("a.txt", "edited once more by A");
        test.settle().await;
        for computer in [&test.a, &test.b] {
            let (main, copy) = computer.both_versions("a.txt");
            assert_eq!(
                (&*main, &*copy),
                ("edited once more by A", "edited later by B")
            );
        }
        test.clean_up();
    }

    #[tokio::test]
    async fn test_last_question_confirms_only_what_has_arrived() {
        let test = TwoComputers::new("last_question", &["a.txt", "b.txt", "c.txt"]).await;
        for file in ["a.txt", "b.txt", "c.txt"] {
            test.a.write(file, "saved by A");
        }
        test.a.cycle().await;
        let is_pending = |file: &str| test.a.entry(file).unwrap().pending.is_some();
        // The connection is gone
        test.a.rclone().is_offline = true;
        test.a.close().await;
        assert!(["a.txt", "b.txt", "c.txt"].into_iter().all(is_pending));
        test.a.rclone().is_offline = false;
        test.a.upload();

        // One is in the queue again, and one was replaced by the other computer
        let b_in_mount = test.a.env.2.join("custom/Work/b.txt");
        set_date(&b_in_mount, current_unix_secs() as i64 + 100);
        assert_eq!(test.a.rclone().queue(), ["custom/Work/b.txt"]);
        std::fs::write(test.in_cloud("c.txt"), "the version of another computer").unwrap();
        let pending = ["b.txt", "c.txt"].map(|file| test.a.entry(file));
        test.a.close().await;
        assert!(!is_pending("a.txt"));
        assert_eq!(["b.txt", "c.txt"].map(|file| test.a.entry(file)), pending);

        // Entries of an earlier run are not asked about
        test.a.restart();
        test.a.upload();
        test.a.close().await;
        assert_eq!(["b.txt", "c.txt"].map(|file| test.a.entry(file)), pending);
        test.clean_up();
    }

    /// Cycles of a single folder with injected mount points and free space
    struct FolderTest {
        env: (PathBuf, PathBuf, PathBuf),
        scope: &'static str,
        mounts: RefCell<MountPoints>,
        space: DiskSpace,
        max_deletions: u32,
        sync_hidden: bool,
        status: SyncStatusBoard,
    }

    impl FolderTest {
        /// `scope` is "home" or "custom". The folder has the synced files a.txt, b.txt and sub/c.txt.
        fn new(name: &str, scope: &'static str) -> Self {
            let mut env = setup_test_env(name);
            env.1 = env.2.join(scope).join("Documents");
            let test = Self {
                env,
                scope,
                mounts: RefCell::new(mount_points(&["/"])),
                space: DiskSpace::new(None),
                max_deletions: 100,
                sync_hidden: true,
                status: SyncStatusBoard::default(),
            };
            std::fs::create_dir_all(test.local("sub")).unwrap();
            for name in ["a.txt", "b.txt", "sub/c.txt"] {
                std::fs::write(test.local(name), name).unwrap();
            }
            test
        }

        /// Like `new`, after the first cycle
        fn synced(name: &str, scope: &'static str) -> Self {
            let test = Self::new(name, scope);
            test.cycle().unwrap();
            assert_eq!(test.vault_files().len(), 3);
            test
        }

        fn local(&self, name: &str) -> PathBuf {
            self.env.0.join(name)
        }

        fn vault(&self, name: &str) -> PathBuf {
            self.env.1.join(name)
        }

        fn vault_files(&self) -> Vec<String> {
            let scan = scan_tree(&self.env.1, true).unwrap();
            let is_synced = |name: &String| !should_skip_name(name, true);
            scan.files.into_keys().filter(is_synced).collect()
        }

        fn local_files(&self) -> Vec<String> {
            let scan = scan_tree(&self.env.0, true).unwrap();
            scan.files.into_keys().collect()
        }

        fn manifest_path(&self) -> PathBuf {
            match self.scope {
                "home" => get_manifest_path(&self.env.2, "Documents"),
                _ => get_custom_manifest_path(&self.env.2, "Documents"),
            }
        }

        fn manifest(&self) -> FolderSyncManifest {
            load_manifest(&self.manifest_path())
        }

        /// Paths of mount points besides the root
        fn mount(&self, paths: &[PathBuf]) {
            let mut mounts = mount_points(&["/"]);
            let resolve = |path: &PathBuf| std::fs::canonicalize(path).unwrap();
            mounts.0.extend(paths.iter().map(resolve));
            *self.mounts.borrow_mut() = mounts;
        }

        /// Empties the local folder, which stays the same directory.
        fn delete_local_files(&self) {
            for name in dir_names(&self.env.0) {
                let path = self.local(&name);
                if path.is_dir() {
                    std::fs::remove_dir_all(path).unwrap();
                } else {
                    std::fs::remove_file(path).unwrap();
                }
            }
        }

        fn cycle(&self) -> Result<CycleReport, String> {
            self.cycle_with(&|| Ok(self.mounts.borrow().clone()), &|| Ok(()))
        }

        fn cycle_with(
            &self,
            read_mounts: ReadMounts<'_>,
            abort_check: &dyn Fn() -> Result<(), String>,
        ) -> Result<CycleReport, String> {
            *self.space.report.borrow_mut() = CycleReport::default();
            let mount = MountView::default();
            let folder = FolderKey::new(self.scope, "Documents");
            let results = RefCell::new(CycleResults {
                planned: BTreeSet::from([folder]),
                ..CycleResults::default()
            });
            let mut cycle = SyncCycle {
                keeps_versions: false,
                own: &OwnSettings::default(),
                transfers: SyncStatusBoard::default().transfers().reporter(),
                upload_only: &BTreeSet::new(),
                target_vault_path: &self.env.2,
                sync_hidden: self.sync_hidden,
                expected_vault_dev: None,
                max_delete_threshold: self.max_deletions,
                mount: &mount,
                cloud: None,
                vault_parents: VaultParents::default(),
                space: &self.space,
                read_mounts,
                abort_check,
                first_folder_error: None,
                results: &results,
            };
            let path = self.manifest_path();
            let loaded = load_manifest(&path);
            let (local, vault) = (&self.env.0, &self.env.1);
            let ended = cycle.sync_folder(local, vault, self.scope, "Documents", &path, &loaded);
            let first_folder_error = cycle.first_folder_error;
            let generation = self.status.generation();
            self.status.publish(generation, results.into_inner(), 1);
            ended?;
            match first_folder_error {
                Some(e) => Err(e),
                None => Ok(*self.space.report.borrow()),
            }
        }

        /// Paths and codes of all problems
        fn problems(&self) -> Vec<(String, ProblemCode)> {
            let problems = self.status.details().problems.into_iter();
            problems.map(|issue| (issue.path, issue.code)).collect()
        }

        fn has_no_deletions(&self) -> bool {
            self.vault_files().len() >= 3 && !self.env.2.join("Trash").exists()
        }

        fn clean_up(self) {
            let _ = std::fs::remove_dir_all(self.env.2.parent().unwrap());
        }
    }

    fn problem(path: &str, code: ProblemCode) -> (String, ProblemCode) {
        (path.to_string(), code)
    }

    /// Makes a file or directory inaccessible until the guard is dropped.
    struct Forbidden(PathBuf, std::fs::Permissions);

    impl Forbidden {
        fn new(path: PathBuf, mode: u32) -> Self {
            use std::os::unix::fs::PermissionsExt;
            let before = std::fs::metadata(&path).unwrap().permissions();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            Self(path, before)
        }
    }

    impl Drop for Forbidden {
        fn drop(&mut self) {
            std::fs::set_permissions(&self.0, self.1.clone()).unwrap();
        }
    }

    #[test]
    fn test_files_that_cannot_be_read_or_written_are_problems() {
        let test = FolderTest::synced("status_access", "home");
        assert_eq!(test.status.summary().last_complete_secs, Some(1));
        std::fs::write(test.local("a.txt"), "edited here").unwrap();
        std::fs::write(test.vault("sub/c.txt"), "edited in the vault").unwrap();
        {
            let _file = Forbidden::new(test.local("a.txt"), 0o000);
            let _dir = Forbidden::new(test.local("sub"), 0o555);
            test.cycle().unwrap();
        }
        let expected = [
            problem("a.txt", ProblemCode::ReadError),
            problem("sub/c.txt", ProblemCode::WriteError),
        ];
        assert_eq!(test.problems(), expected);
        // The cloud has the newest version of the other one
        let summary = test.status.summary();
        assert_eq!((summary.pending_files, summary.pending_bytes), (1, 11));
        assert_eq!(summary.problems, 2);

        {
            let _dir = Forbidden::new(test.local("sub"), 0o000);
            let _vault = Forbidden::new(test.vault(""), 0o555);
            test.cycle().unwrap();
        }
        let expected = [
            problem("a.txt", ProblemCode::WriteError),
            problem("sub", ProblemCode::ReadError),
        ];
        assert_eq!(test.problems(), expected);

        // Everything is solved
        test.cycle().unwrap();
        let solved = SyncSummary {
            last_complete_secs: Some(1),
            ..SyncSummary::default()
        };
        assert_eq!(test.status.summary(), solved);
        test.clean_up();
    }

    #[test]
    fn test_file_that_changes_during_the_sync_is_pending_and_no_problem() {
        let test = FolderTest::synced("status_changing", "home");
        std::fs::write(test.local("a.txt"), "first edit").unwrap();
        let edit = |abort_calls: &std::cell::Cell<u32>| {
            abort_calls.set(abort_calls.get() + 1);
            // After the scans and before the copy
            std::fs::write(test.local("a.txt"), "x".repeat(abort_calls.get() as usize)).unwrap();
            Ok(())
        };
        let calls = std::cell::Cell::new(0);
        test.cycle_with(&|| Ok(test.mounts.borrow().clone()), &|| edit(&calls))
            .unwrap();
        assert!(test.problems().is_empty());
        assert_eq!(test.status.summary().pending_files, 1);
        test.cycle().unwrap();
        assert_eq!(test.status.summary().pending_files, 0);
        test.clean_up();
    }

    #[test]
    fn test_space_and_type_problems_are_reported() {
        let mut test = FolderTest::synced("status_space", "home");
        std::fs::write(test.local("big.bin"), vec![1; 5000]).unwrap();
        std::fs::write(test.local("small.bin"), vec![1; 500]).unwrap();
        test.space = disk_space(
            Some("/cache"),
            vec![(PathBuf::from("/cache"), space(2000, 300))],
        );
        test.cycle().unwrap();
        let expected = [
            problem("big.bin", ProblemCode::TooLarge),
            problem("small.bin", ProblemCode::NoSpace),
        ];
        assert_eq!(test.problems(), expected);
        let summary = test.status.summary();
        assert_eq!((summary.pending_files, summary.pending_bytes), (2, 5500));
        test.space = DiskSpace::new(None);
        test.cycle().unwrap();
        assert!(test.problems().is_empty());

        // A new file and a new folder of the same name; only what does not end by itself is a problem
        std::fs::write(test.local("x"), "file").unwrap();
        std::fs::create_dir_all(test.vault("x")).unwrap();
        std::fs::write(test.vault("x/y.txt"), "below").unwrap();
        test.cycle().unwrap();
        assert!(test.problems().is_empty());
        assert_eq!(test.status.summary().pending_files, 2);
        test.cycle().unwrap();
        let expected = ["x", "x/y.txt"].map(|path| problem(path, ProblemCode::TypeConflict));
        assert_eq!(test.problems(), expected);
        test.clean_up();
    }

    #[test]
    fn test_folder_problems_keep_what_was_known_about_the_files() {
        let mut test = FolderTest::synced("status_folder", "custom");
        std::os::unix::fs::symlink("a.txt", test.local("link")).unwrap();
        std::fs::write(test.local("b.txt"), "edited").unwrap();
        {
            let _file = Forbidden::new(test.local("b.txt"), 0o000);
            test.cycle().unwrap();
        }
        let known = test.status.summary();
        assert_eq!(
            (known.pending_files, known.problems, known.skipped),
            (1, 1, 1)
        );

        // The disk is gone, then the folder itself
        let moved = test.env.0.with_extension("moved");
        std::fs::rename(&test.env.0, &moved).unwrap();
        test.cycle().unwrap();
        let expected = [
            problem("", ProblemCode::FolderMissing),
            problem("b.txt", ProblemCode::ReadError),
        ];
        assert_eq!(test.problems(), expected);
        let with_folder_problem = SyncSummary {
            problems: 2,
            ..known
        };
        assert_eq!(test.status.summary(), with_folder_problem);
        std::fs::rename(&moved, &test.env.0).unwrap();
        test.cycle().unwrap();
        assert!(test.problems().is_empty());

        // More deletions than allowed
        test.max_deletions = 1;
        test.delete_local_files();
        assert!(test.cycle().is_err());
        let issue = test.status.details().problems.remove(0);
        let json = serde_json::to_value(&issue).unwrap();
        let expected = serde_json::json!({ "scope": "custom", "folder": "Documents", "path": "",
            "code": "mass_deletion", "count": 3, "limit": 1 });
        assert_eq!(json, expected);
        test.max_deletions = 3;
        test.cycle().unwrap();
        assert!(test.problems().is_empty());
        test.clean_up();
    }

    #[test]
    fn test_missing_disks_and_unreadable_names_are_problems() {
        let test = FolderTest::new("status_disk", "home");
        test.mount(&[test.env.0.join("sub")]);
        test.cycle().unwrap();
        // The disk inside the folder is not mounted
        std::fs::remove_file(test.local("sub/c.txt")).unwrap();
        test.mount(&[]);
        set_undecryptable_dirs(&[test.vault("sub")]);
        test.cycle().unwrap();
        set_undecryptable_dirs(&[]);
        assert_eq!(
            test.problems(),
            [problem("sub", ProblemCode::UnreadableNames)]
        );
        test.cycle().unwrap();
        assert_eq!(test.problems(), [problem("sub", ProblemCode::DiskMissing)]);
        test.clean_up();

        let test = FolderTest::new("status_whole_disk", "home");
        test.mount(std::slice::from_ref(&test.env.0));
        test.cycle().unwrap();
        test.delete_local_files();
        test.mount(&[]);
        test.cycle().unwrap();
        assert_eq!(test.problems(), [problem("", ProblemCode::DiskMissing)]);
        test.clean_up();
    }

    #[test]
    fn test_only_files_with_temporary_names_are_skipped_on_both_sides() {
        use std::os::unix::ffi::OsStrExt;
        let mut test = FolderTest::new("status_names", "home");
        test.sync_hidden = false;
        let names = ["x.part", "x.tmp", "x.crdownload", "x.tmp.1"];
        for (root, side) in [(test.local(""), "local"), (test.vault(""), "vault")] {
            for name in names {
                // Folders can have such a name
                let dir = root.join(format!("{side} {name}"));
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::write(dir.join("in.txt"), side).unwrap();
                std::fs::write(root.join(format!("{side} file {name}")), "part").unwrap();
            }
            for name in [".hidden", ".nomedia", ".directory", ".a.aksync.1.2.tmp"] {
                std::fs::write(root.join(name), "not told").unwrap();
            }
        }
        std::fs::write(test.vault(".only here"), "vault").unwrap();
        let bad_name = std::ffi::OsStr::from_bytes(b"bad \xff name");
        std::fs::write(test.local("").join(bad_name), "x").unwrap();
        std::os::unix::fs::symlink("a.txt", test.local("link.part")).unwrap();
        let pipe = std::ffi::CString::new(test.local("pipe").as_os_str().as_bytes()).unwrap();
        // SAFETY: `pipe` is a valid path that ends with NUL.
        assert_eq!(unsafe { libc::mkfifo(pipe.as_ptr(), 0o600) }, 0);
        test.cycle().unwrap();

        let mut expected = vec![
            ("bad \u{fffd} name".to_string(), SkipReason::InvalidName),
            ("link.part".to_string(), SkipReason::Symlink),
            ("pipe".to_string(), SkipReason::SpecialFile),
        ];
        for side in ["local", "vault"] {
            for name in names {
                let copied = format!("{side} {name}/in.txt");
                assert_eq!(read(test.local(&copied)), side);
                assert_eq!(read(test.vault(&copied)), side);
                let path = format!("{side} file {name}");
                assert_eq!(test.local(&path).exists(), side == "local");
                assert_eq!(test.vault(&path).exists(), side == "vault");
                expected.push((path, SkipReason::TemporaryName));
            }
        }
        expected.sort_by(|a, b| a.0.cmp(&b.0));
        let skipped = test.status.details().skipped.into_iter();
        let skipped: Vec<_> = skipped.map(|issue| (issue.path, issue.code)).collect();
        assert_eq!(skipped, expected);
        assert_eq!(test.status.summary().problems, 0);
        assert_eq!(read(test.vault(".only here")), "vault");
        assert!(!test.local(".only here").exists());
        test.clean_up();
    }

    #[test]
    fn test_lists_are_cut_but_the_totals_are_complete() {
        let test = FolderTest::new("status_totals", "home");
        for i in 0..MAX_ISSUES + 20 {
            std::fs::write(test.local(&format!("{i}.part")), "x").unwrap();
            std::fs::create_dir_all(test.vault(&format!("{i}.dir/file"))).unwrap();
            std::fs::write(test.vault(&format!("{i}.dir/file/x")), "x").unwrap();
            std::fs::write(test.local(&format!("{i}.dir")), "x").unwrap();
        }
        test.cycle().unwrap();
        test.cycle().unwrap();
        let details = test.status.details();
        assert_eq!(details.problems.len(), MAX_ISSUES);
        assert_eq!(details.skipped.len(), MAX_ISSUES);
        // Both sides of every conflict
        assert_eq!(details.summary.problems, 2 * (MAX_ISSUES as u64 + 20));
        assert_eq!(details.summary.skipped, MAX_ISSUES as u64 + 20);
        assert_eq!(details.summary, test.status.summary());
        test.clean_up();
    }

    #[test]
    fn test_activity_log_of_an_older_version_stays_readable() {
        let old = r#"[{"timestamp_secs":1,"kind":"blocked","scope":"home","folder":"Documents",
            "rel_path":"*","size_bytes":0,"detail":"Blocked 5 deletions"},
            {"timestamp_secs":2,"kind":"uploaded","scope":"home","folder":"Documents",
            "rel_path":"a.txt","size_bytes":7,"detail":null}]"#;
        let entries: Vec<SyncActivityEntry> = serde_json::from_str(old).unwrap();
        assert_eq!(entries[0].detail.as_deref(), Some("Blocked 5 deletions"));
        assert_eq!((entries[0].count, entries[0].limit), (None, None));
        // Other entries look like before
        let new = serde_json::to_value(&entries[1]).unwrap();
        let before: serde_json::Value = serde_json::from_str(old).unwrap();
        assert_eq!(new, before[1]);
    }

    fn finished(pending_files: u64) -> FolderOutcome {
        FolderOutcome::Finished(FolderStatus {
            pending: Pending {
                files: pending_files,
                bytes: 10 * pending_files,
            },
            ..FolderStatus::default()
        })
    }

    fn results<const N: usize>(outcomes: [(&str, Option<FolderOutcome>); N]) -> CycleResults {
        let mut results = CycleResults::default();
        for (folder, outcome) in outcomes {
            let folder = FolderKey::home(folder);
            results.planned.insert(folder.clone());
            if let Some(outcome) = outcome {
                results.outcomes.insert(folder, outcome);
            }
        }
        results
    }

    #[test]
    fn test_status_of_folders_that_were_not_reached_is_kept() {
        let board = SyncStatusBoard::default();
        let begin = board.generation();
        board.publish(
            begin,
            results([("a", Some(finished(1))), ("b", Some(finished(2)))]),
            50,
        );
        assert_eq!(board.summary().pending_files, 3);
        // Cancelled after the first folder: this is not "everything is done"
        board.publish(begin, results([("a", Some(finished(0))), ("b", None)]), 51);
        let summary = board.summary();
        assert_eq!((summary.pending_files, summary.pending_bytes), (2, 20));
        assert_eq!(summary.last_complete_secs, None);
        assert!(board.wants_early_cycle());
        let left = FolderOutcome::Left {
            problem: Some(ProblemCode::DiskMissing.into()),
            recorded: Pending { files: 7, bytes: 7 },
        };
        board.publish(
            begin,
            results([("a", Some(finished(0))), ("b", Some(left))]),
            52,
        );
        let summary = board.summary();
        assert_eq!((summary.pending_files, summary.problems), (2, 1));

        board.publish(
            begin,
            results([("a", Some(finished(0))), ("b", Some(finished(0)))]),
            53,
        );
        let complete = SyncSummary {
            last_complete_secs: Some(53),
            ..SyncSummary::default()
        };
        assert_eq!(board.summary(), complete);
        // A folder that is not selected any more is forgotten, also by a cycle that still knows it
        board.select(BTreeSet::from([FolderKey::home("a")]));
        board.publish(
            begin,
            results([("a", Some(finished(1))), ("b", Some(finished(9)))]),
            54,
        );
        assert_eq!(board.summary().pending_files, 1);
        // One that was selected during the cycle is not done yet
        board.select(BTreeSet::from(["a", "c"].map(FolderKey::home)));
        board.publish(begin, results([("a", Some(finished(0)))]), 55);
        assert_eq!(board.summary().last_complete_secs, Some(53));
    }

    #[test]
    fn test_nothing_is_left_of_the_status_after_a_lock() {
        let board = SyncStatusBoard::default();
        let begin = board.generation();
        let mut found = results([("a", Some(finished(3)))]);
        found.is_cloud_unreachable = Some(true);
        board.publish(begin, found, 1);
        assert!(board.summary().cloud_unreachable);
        assert!(!board.wants_early_cycle());
        board.clear();
        // The cycle that was cancelled by the lock ends later
        board.publish(begin, results([("a", Some(finished(3)))]), 2);
        assert_eq!(board.details(), SyncDetails::default());
        assert!(!board.wants_early_cycle());
    }

    #[test]
    fn test_early_cycles_end_if_nothing_changes() {
        let board = SyncStatusBoard::default();
        let begin = board.generation();
        let mut early = 0;
        for _ in 0..20 {
            board.publish(begin, results([("a", Some(finished(3)))]), 1);
            early += u32::from(board.wants_early_cycle());
        }
        assert_eq!(early, MAX_EARLY_CYCLES);
        board.publish(begin, results([("a", Some(finished(2)))]), 1);
        assert!(board.wants_early_cycle());
        board.publish(begin, results([("a", Some(finished(0)))]), 1);
        assert!(!board.wants_early_cycle());
    }

    #[test]
    fn test_mixed_copy_of_a_file_in_motion_is_only_taken_if_it_never_rests() {
        let test = FolderTest::synced("in_motion", "home");
        let path = test.local("a.txt");
        let write = |byte: u8| std::fs::write(&path, vec![byte; 8 * 1024 * 1024]).unwrap();
        write(0);
        /// Also ends the writing if an assertion fails
        struct Stop<'a>(&'a AtomicBool);
        impl Drop for Stop<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let is_done = AtomicBool::new(false);
        let (started, has_started) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let _stop = Stop(&is_done);
            scope.spawn(|| {
                use std::os::unix::fs::FileExt;
                let file = File::options().write(true).open(&path).unwrap();
                let mut count = 0u64;
                while !is_done.load(Ordering::SeqCst) {
                    count += 1;
                    file.write_at(&count.to_ne_bytes(), 4096).unwrap();
                    if count == 1 {
                        started.send(()).unwrap();
                    }
                    std::thread::sleep(Duration::from_micros(200));
                }
            });
            // Until then the file is at rest, and copying it is right
            has_started.recv().unwrap();
            for _ in 0..MAX_CHANGING_CYCLES {
                test.cycle().unwrap();
                assert_eq!(read(test.vault("a.txt")), "a.txt");
                assert_eq!(test.status.summary().pending_files, 1);
                assert!(test.problems().is_empty());
            }
            test.cycle().unwrap();
            assert_eq!(
                std::fs::metadata(test.vault("a.txt")).unwrap().len(),
                8 << 20
            );
        });
        test.cycle().unwrap();
        assert!(same_content(&path, &test.vault("a.txt")).unwrap());
        assert!(!CHANGING_FILES.lock().unwrap().contains_key(&path));
        test.clean_up();
    }

    /// Gives a local file or folder a second name that is found but not listed, as on a file system that ignores
    /// case. Files are linked one by one, because folders cannot be.
    fn add_unlisted_name(test: &FolderTest, name: &str, other: &str) {
        std::fs::hard_link(test.local(name), test.local(other)).unwrap();
        UNLISTED.with_borrow_mut(|unlisted| unlisted.insert(test.local(other), test.local(name)));
    }

    #[test]
    fn test_names_that_differ_only_in_case_on_a_file_system_that_ignores_it() {
        let test = FolderTest::synced("ignored_case", "home");
        // Renamed on this computer
        std::fs::rename(test.local("a.txt"), test.local("A.txt")).unwrap();
        add_unlisted_name(&test, "A.txt", "a.txt");
        test.cycle().unwrap();
        assert_eq!(test.vault_files(), ["A.txt", "b.txt", "sub/c.txt"]);
        assert_eq!(read(test.local("A.txt")), "a.txt");
        assert_eq!(test.status.summary().pending_files, 0);

        // Another computer has a second file, for which there is no room here
        std::fs::write(test.vault("B.txt"), "another one").unwrap();
        add_unlisted_name(&test, "b.txt", "B.txt");
        for _ in 0..3 {
            test.cycle().unwrap();
            assert_eq!(read(test.local("b.txt")), "b.txt");
            assert_eq!(read(test.vault("B.txt")), "another one");
        }
        assert_eq!(
            test.problems(),
            [problem("B.txt", ProblemCode::TypeConflict)]
        );

        // A hard link with an entry of its own is a file like any other
        std::fs::hard_link(test.local("b.txt"), test.local("link.txt")).unwrap();
        assert_eq!(ListedName::of(&test.local("link.txt")), ListedName::Exact);
        // Which one of the two links it finds depends on the order in which the file system lists them
        assert!(matches!(
            ListedName::of(&test.local("B.txt")),
            ListedName::Similar(_)
        ));
        UNLISTED.with_borrow_mut(BTreeMap::clear);
        test.clean_up();
    }

    #[test]
    fn test_unreadable_folder_with_a_similar_name_is_not_deleted() {
        // The folder as it is listed cannot be read, or a file in it cannot be looked up, or both
        let cases: [(&[&str], &[&str]); 4] = [
            (&[], &["SUB/c.txt", "a.txt", "b.txt"]),
            (&["SUB"], &["a.txt", "b.txt", "sub/c.txt"]),
            (&["sub"], &["SUB/c.txt", "a.txt", "b.txt", "sub/c.txt"]),
            (&["SUB", "sub"], &["a.txt", "b.txt", "sub/c.txt"]),
        ];
        for (unreadable, expected) in cases {
            let test = FolderTest::synced("similar_unreadable", "home");
            // `sub` was renamed to `SUB`, and the file system finds it with both names
            std::fs::rename(test.local("sub"), test.local("SUB")).unwrap();
            std::fs::create_dir(test.local("sub")).unwrap();
            std::fs::hard_link(test.local("SUB/c.txt"), test.local("sub/c.txt")).unwrap();
            UNLISTED.with_borrow_mut(|unlisted| {
                unlisted.insert(test.local("sub"), test.local("SUB"));
            });
            let forbidden: Vec<_> = unreadable
                .iter()
                .map(|name| Forbidden::new(test.local(name), 0o000))
                .collect();
            for _ in 0..2 {
                test.cycle().unwrap();
            }
            assert_eq!(test.vault_files(), expected, "{unreadable:?}");
            let is_trashed = test.env.2.join("Trash").exists();
            assert!(!is_trashed, "{unreadable:?}: renamed or left alone");
            drop(forbidden);
            UNLISTED.with_borrow_mut(BTreeMap::clear);
            test.clean_up();
        }
    }

    #[test]
    fn test_unfinished_copies_of_long_names_need_no_sidecar() {
        for name in ["a".repeat(255), "ü".repeat(127), "a.txt".to_string()] {
            let copy = temporary_sibling(&Path::new("/x").join(&name));
            let copy = copy.file_name().unwrap().to_str().unwrap();
            assert!(copy.len() <= MAX_SHORT_FILENAME_LEN, "{copy}");
            assert_eq!(own_copy_pid(copy), Some(std::process::id()), "{copy}");
        }
    }

    #[test]
    fn test_names_of_own_unfinished_copies() {
        for (name, pid) in [
            (".a.txt.aksync.12.3.tmp", Some(12)),
            (".aksync.aksync.4294967295.0.tmp", Some(u32::MAX)),
            // Made by `temporary_sibling`
            (
                temporary_sibling(Path::new("/x/film.mkv"))
                    .file_name()
                    .unwrap()
                    .to_str()
                    .unwrap(),
                Some(std::process::id()),
            ),
            (".aksync.12.3.tmp", None),
            ("..aksync.12.3.tmp", None),
            ("a.txt.aksync.12.3.tmp", None),
            (".a.txt.aksync.12.3.tmp.part", None),
            (".a.txt.aksync.12.3", None),
            (".a.txt.aksync.12.tmp", None),
            (".a.txt.aksync.12.3.4.tmp", None),
            (".a.txt.aksync.+12.3.tmp", None),
            (".a.txt.aksync.12.x.tmp", None),
            (".a.txt.aksync.4294967296.3.tmp", None),
            (".a.txt.AKSYNC.12.3.tmp", None),
        ] {
            assert_eq!(own_copy_pid(name), pid, "{name}");
        }
    }

    #[test]
    fn test_unfinished_copies_of_an_earlier_run_are_removed() {
        let env = setup_test_env("own_copies");
        let (local_root, vault_root, target) = &env;
        let left_over = format!(".film.mkv.aksync.{}.7.tmp", std::process::id() ^ 1);
        let own = format!(".film.mkv.aksync.{}.7.tmp", std::process::id());
        let similar = ".film.mkv.aksync.1.tmp";
        let folder = ".folder.aksync.1.2.tmp";
        for root in [local_root, vault_root] {
            for name in [&left_over, &own, similar] {
                std::fs::write(root.join(name), "half").unwrap();
            }
            std::fs::create_dir(root.join(folder)).unwrap();
        }
        let start = Instant::now();
        let sync = |mount: &MountView, minutes: u64| {
            reconcile_folder_with_guard_scoped(
                local_root,
                vault_root,
                target,
                "home",
                "Documents",
                false,
                &FolderSyncManifest::default(),
                None,
                100,
                mount,
                start + Duration::from_secs(60 * minutes),
                &mut VaultParents::default(),
                &|| Ok(()),
            )
            .unwrap();
            [local_root, vault_root].map(|root| root.join(&left_over).exists())
        };
        let known = MountView::default();
        assert_eq!(sync(&known, 0), [true, true]);
        assert_eq!(sync(&known, 59), [true, true]);
        // Somebody is still writing the one in the vault
        std::fs::write(vault_root.join(&left_over), "half and more").unwrap();
        assert_eq!(sync(&known, 61), [false, true]);
        let unknown = MountView {
            held: HeldFiles::All,
            ..MountView::default()
        };
        assert_eq!(sync(&unknown, 200), [false, true]);
        assert_eq!(sync(&known, 201), [false, false]);
        for root in [local_root, vault_root] {
            assert_eq!(dir_names(root), [similar, &own, folder].map(str::to_string));
        }
        assert!(!target.join("Trash").exists());
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[test]
    fn test_cancelled_cycle_keeps_what_it_has_done() {
        let test = FolderTest::synced("cancel_keeps", "home");
        std::fs::write(test.local("a.txt"), "the new a").unwrap();
        std::fs::remove_file(test.local("b.txt")).unwrap();
        std::fs::write(test.local("sub/c.txt"), "the new c").unwrap();
        let before = test.manifest();
        mark_selected_again(&test.manifest_path()).unwrap();
        // As soon as the first file is in the vault
        let is_cancelled = || {
            if read(test.vault("a.txt")) == "the new a" {
                Err("cancelled".to_string())
            } else {
                Ok(())
            }
        };
        let cancelled = test.cycle_with(&|| Ok(test.mounts.borrow().clone()), &is_cancelled);
        assert_eq!(cancelled, Err("cancelled".to_string()));
        let after = test.manifest();
        let local = current_file_state(&test.local("a.txt")).unwrap().unwrap();
        assert!(after.files["a.txt"].is_local_unchanged(&local));
        assert_eq!(after.files["sub/c.txt"], before.files["sub/c.txt"]);
        // Deleted while the folder was not selected, so it comes back
        assert!(!after.files.contains_key("b.txt"));
        assert!(read_selection_mark(&test.manifest_path())
            .unwrap()
            .is_some());
        assert!(test.status.wants_early_cycle());

        // Another computer goes on with the finished file
        std::fs::write(test.vault("a.txt"), "edited there").unwrap();
        test.cycle().unwrap();
        assert_eq!(read(test.local("a.txt")), "edited there");
        assert_eq!(read(test.local("b.txt")), "b.txt");
        assert_eq!(read(test.vault("sub/c.txt")), "the new c");
        assert_eq!((test.local_files().len(), test.vault_files().len()), (3, 3));
        test.clean_up();
    }

    #[test]
    fn test_cancelled_cycle_of_a_replaced_folder_deletes_nothing_later() {
        let test = FolderTest::synced("cancel_replaced", "home");
        std::fs::rename(&test.env.0, test.env.0.with_extension("old")).unwrap();
        let is_cancelled = || {
            if test.local("a.txt").exists() {
                Err("cancelled".to_string())
            } else {
                Ok(())
            }
        };
        assert!(test
            .cycle_with(&|| Ok(test.mounts.borrow().clone()), &is_cancelled)
            .is_err());
        assert_eq!(test.manifest().files.len(), 1);
        test.cycle().unwrap();
        assert_eq!(test.local_files(), ALL);
        assert!(test.has_no_deletions());
        test.clean_up();
    }

    fn mount_points(paths: &[&str]) -> MountPoints {
        MountPoints(paths.iter().map(PathBuf::from).collect())
    }

    const ALL: [&str; 3] = ["a.txt", "b.txt", "sub/c.txt"];

    #[test]
    fn test_mount_points_are_read_from_the_kernel_table() {
        let mounts = MountPoints::parse(
            "22 1 0:20 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n\
             40 22 8:17 / /mnt/my\\040disk rw - ext4 /dev/sdb1 rw\n\
             41 22 0:50 / /mnt/auto rw - autofs systemd-1 rw\n\
             damaged line\n",
        );
        assert_eq!(mounts, mount_points(&["/", "/mnt/my disk"]));
        assert_eq!(
            mounts.of(Path::new("/mnt/my disk/a")),
            Path::new("/mnt/my disk")
        );
        assert_eq!(
            mounts.of(Path::new("/mnt/my disk")).as_os_str(),
            "/mnt/my disk"
        );
        assert_eq!(mounts.of(Path::new("/mnt/auto")), Path::new("/"));
        let below: Vec<&Path> = mounts.below(Path::new("/mnt")).collect();
        assert_eq!(below, [Path::new("my disk")]);
        assert_eq!(mounts.below(Path::new("/mnt/my disk")).count(), 0);
        assert!(MountPoints::read().unwrap().0.contains(Path::new("/")));
    }

    #[test]
    fn test_unknown_creation_time_does_not_make_another_folder() {
        let known = FolderIdentity {
            inode: 5,
            created_ns: Some(1),
            mount_point: "/".to_string(),
            nested_mounts: Vec::new(),
        };
        let with = |inode, created_ns| FolderIdentity {
            inode,
            created_ns,
            ..known.clone()
        };
        assert!(known.is_same_folder(&with(5, None)));
        assert!(!known.is_same_folder(&with(5, Some(2))));
        assert!(!known.is_same_folder(&with(6, Some(1))));
    }

    #[test]
    fn test_folder_on_a_disk_that_is_not_mounted_is_left_alone() {
        for scope in ["home", "custom"] {
            let test = FolderTest::new("disk_missing", scope);
            test.mount(&[test.local("")]);
            test.cycle().unwrap();
            let manifest = test.manifest();

            // Only the empty mount point is left
            test.delete_local_files();
            test.mount(&[]);
            std::fs::write(test.vault("new.txt"), "from elsewhere").unwrap();
            for _ in 0..2 {
                assert_eq!(test.cycle().unwrap().unavailable_folders, 1);
                assert!(test.has_no_deletions());
                assert!(test.local_files().is_empty(), "nothing is written there");
                assert_eq!(test.manifest(), manifest);
            }

            // The disk is back with its files, one of them deleted meanwhile on another computer
            test.mount(&[test.local("")]);
            for name in &ALL[1..] {
                std::fs::create_dir_all(test.local("sub")).unwrap();
                std::fs::write(test.local(name), name).unwrap();
            }
            assert_eq!(test.cycle().unwrap(), CycleReport::default());
            assert!(test.local("new.txt").exists());
            assert_eq!(test.vault_files().len(), 3, "a.txt was really deleted");
            test.clean_up();
        }
    }

    #[test]
    fn test_folder_that_was_moved_to_another_disk_is_in_use() {
        let test = FolderTest::new("disk_replaced", "custom");
        test.mount(&[test.local("")]);
        test.cycle().unwrap();
        // The user has moved the files from the disk into the folder itself, except for one. Nobody knows whether that
        // was deleted.
        test.mount(&[]);
        std::fs::remove_file(test.local("a.txt")).unwrap();
        test.cycle().unwrap();
        assert_eq!(test.vault_files(), ALL);
        assert_eq!(test.local_files(), ALL);
        assert_eq!(test.manifest().folder.unwrap().mount_point, "/");
        // From now on this is the folder
        std::fs::remove_file(test.local("a.txt")).unwrap();
        test.cycle().unwrap();
        assert_eq!(test.vault_files(), &ALL[1..]);
        test.clean_up();
    }

    #[test]
    fn test_folder_at_the_path_of_a_file_is_no_file() {
        let test = FolderTest::new("folder_for_file", "custom");
        test.mount(&[test.local("")]);
        test.cycle().unwrap();
        // The disk is missing, and programs have made folders in the mount point
        test.delete_local_files();
        test.mount(&[]);
        for name in ["a.txt", "b.txt"] {
            std::fs::create_dir_all(test.local(name)).unwrap();
        }
        assert_eq!(test.cycle().unwrap().unavailable_folders, 1);
        assert_eq!(test.vault_files(), ALL);
        test.clean_up();
    }

    #[test]
    fn test_one_file_in_the_mount_point_of_a_missing_disk_deletes_nothing() {
        let test = FolderTest::new("disk_file", "custom");
        test.mount(&[test.local("")]);
        test.cycle().unwrap();
        // A program has written one of the files into the empty mount point
        test.delete_local_files();
        test.mount(&[]);
        std::fs::write(test.local("a.txt"), "a.txt").unwrap();
        for _ in 0..2 {
            assert_eq!(test.cycle().unwrap().unavailable_folders, 1);
            assert_eq!(test.vault_files(), ALL);
        }
        assert_eq!(test.local_files(), &ALL[..1]);
        test.clean_up();
    }

    #[tokio::test]
    async fn test_older_version_that_has_waited_for_a_connection_does_not_replace_a_newer_one() {
        let test = CloudTest::new("late_upload").await;
        let now = current_unix_secs() as i64;
        std::fs::write(test.local("a.txt"), "the newer edit").unwrap();
        set_date(&test.local("a.txt"), now - 100);
        test.cycle().await;
        test.arrive("a.txt");
        test.wait();
        test.cycle().await;
        assert_eq!(test.entry("a.txt").pending, None);
        // Another computer has edited the file before that, but was offline
        test.show("a.txt", "older", now - 500);
        test.cloud()
            .files
            .insert("custom/Work/a.txt".to_string(), (raw_size(5), now - 500));
        test.cycle().await;
        assert_eq!(read(test.local("a.txt")), "older");
        assert_eq!(read(only_conflict_copy(&test.env.0)), "the newer edit");
        test.clean_up();
    }

    #[test]
    fn test_file_that_is_restored_with_an_old_date_gets_a_later_one_in_the_vault() {
        let now = current_unix_secs() as i64;
        let recorded = |mtime_secs| {
            let version = VaultVersion {
                size: 5,
                mtime_secs,
                cloud_mtime_secs: None,
            };
            ManifestEntry::synced(version, None, None, None, VersionOrigin::Vault)
        };
        let seen = |mtime_secs| FileEntryState {
            size: 9,
            mtime_secs,
            mtime_ns: Some(mtime_secs * 1_000_000_000),
        };
        let entry = recorded(now - 100);
        assert!(entry.vault_date_for(&seen(now - 5000)) > Some(now - 100));
        assert_eq!(entry.vault_date_for(&seen(now)), None);
        assert!(entry.is_overwritten_by_older(&seen(now - 5000), now));
        assert!(!entry.is_overwritten_by_older(&seen(now), now));
        // A wrong clock must not spoil all later dates
        let entry = recorded(now + 1_000_000);
        assert_eq!(entry.vault_date_for(&seen(now)), None);
        assert!(!entry.is_overwritten_by_older(&seen(now), now));
    }

    #[test]
    fn test_folder_that_a_disk_was_mounted_over_is_filled_again() {
        let test = FolderTest::synced("mounted_over", "custom");
        test.delete_local_files();
        test.mount(&[test.local("")]);
        test.cycle().unwrap();
        assert!(test.has_no_deletions());
        assert_eq!(test.local_files(), ALL);
        test.clean_up();
    }

    #[test]
    fn test_folder_that_was_renamed_and_created_again_is_filled_again() {
        for scope in ["home", "custom"] {
            let test = FolderTest::synced("renamed", scope);
            std::fs::rename(test.local(""), test.env.2.with_extension("old")).unwrap();
            std::fs::create_dir(test.local("")).unwrap();
            std::fs::write(test.local("mine.txt"), "new here").unwrap();
            test.cycle().unwrap();
            assert!(test.has_no_deletions());
            assert_eq!(test.local_files().len(), 4);
            assert!(test.vault("mine.txt").exists());

            // From now on this is the synced folder
            std::fs::remove_file(test.local("a.txt")).unwrap();
            test.cycle().unwrap();
            assert!(!test.vault("a.txt").exists());
            test.clean_up();
        }
    }

    #[test]
    fn test_missing_folder_is_created_only_in_the_home_directory() {
        let test = FolderTest::synced("missing_home", "home");
        std::fs::remove_dir_all(test.local("")).unwrap();
        test.cycle().unwrap();
        assert!(test.has_no_deletions());
        assert_eq!(test.local_files(), ALL);
        test.clean_up();

        let test = FolderTest::synced("missing_custom", "custom");
        std::fs::remove_dir_all(test.local("")).unwrap();
        assert_eq!(test.cycle().unwrap().unavailable_folders, 1);
        assert!(test.has_no_deletions());
        assert!(!test.local("").exists());
        test.clean_up();
    }

    #[test]
    fn test_link_to_a_missing_folder_is_never_replaced() {
        let test = FolderTest::new("dangling_link", "home");
        let target = test.env.2.with_extension("disk");
        std::fs::rename(test.local(""), &target).unwrap();
        std::os::unix::fs::symlink(&target, &test.env.0).unwrap();
        test.cycle().unwrap();
        assert_eq!(test.vault_files(), ALL);

        let away = test.env.2.with_extension("away");
        std::fs::rename(&target, &away).unwrap();
        assert_eq!(test.cycle().unwrap().unavailable_folders, 1);
        assert!(test.has_no_deletions());
        assert_eq!(std::fs::read_link(&test.env.0).unwrap(), target);
        assert!(!target.exists());

        std::fs::rename(&away, &target).unwrap();
        assert_eq!(test.cycle().unwrap(), CycleReport::default());
        test.clean_up();
    }

    #[test]
    fn test_nested_disk_that_is_not_mounted_hides_only_its_own_files() {
        let test = FolderTest::new("nested_disk", "home");
        test.mount(&[test.local("sub")]);
        test.cycle().unwrap();
        std::fs::remove_file(test.local("sub/c.txt")).unwrap();
        std::fs::remove_file(test.local("a.txt")).unwrap();
        std::fs::write(test.vault("sub/new.txt"), "from elsewhere").unwrap();
        test.mount(&[]);
        for _ in 0..2 {
            // The folder itself is synced, so this is no missing folder
            assert_eq!(test.cycle().unwrap(), CycleReport::default());
            assert_eq!(test.vault_files(), ["b.txt", "sub/c.txt", "sub/new.txt"]);
            assert_eq!(test.local_files(), ["b.txt"]);
            let folder = test.manifest().folder.unwrap();
            assert_eq!(folder.nested_mounts, ["sub"]);
        }

        // Mounted again, a missing file is a deletion
        test.mount(&[test.local("sub")]);
        test.cycle().unwrap();
        assert_eq!(test.vault_files(), ["b.txt", "sub/new.txt"]);
        // Not mounted any more, but in use without the disk
        test.mount(&[]);
        std::fs::remove_file(test.local("b.txt")).unwrap();
        test.cycle().unwrap();
        assert_eq!(test.vault_files(), ["sub/new.txt"]);
        assert!(test.manifest().folder.unwrap().nested_mounts.is_empty());
        test.clean_up();
    }

    #[test]
    fn test_disk_that_is_unmounted_while_the_folder_is_read_deletes_nothing() {
        let test = FolderTest::new("unmounted_meanwhile", "custom");
        test.mount(&[test.local("")]);
        test.cycle().unwrap();
        std::fs::remove_file(test.local("a.txt")).unwrap();
        // The second look comes after the files were listed
        let looks = std::cell::Cell::new(0);
        let read_mounts = || {
            looks.set(looks.get() + 1);
            Ok(match looks.get() {
                1 => test.mounts.borrow().clone(),
                _ => mount_points(&["/"]),
            })
        };
        let error = test.cycle_with(&read_mounts, &|| Ok(())).unwrap_err();
        assert!(error.contains("while it was read"), "{error}");
        assert!(test.has_no_deletions());
        test.cycle().unwrap();
        assert!(!test.vault("a.txt").exists());
        test.clean_up();
    }

    #[test]
    fn test_all_files_deleted_in_the_same_folder_are_deleted_in_the_vault() {
        let mut test = FolderTest::synced("all_deleted", "home");
        test.delete_local_files();
        test.max_deletions = 2;
        assert!(test.cycle().unwrap_err().contains("Mass deletion blocked"));
        assert_eq!(test.vault_files(), ALL);
        test.max_deletions = 3;
        test.cycle().unwrap();
        assert!(test.vault_files().is_empty());
        assert!(dir_names(&test.env.2.join("Trash/home/Documents"))
            .iter()
            .any(|n| n.starts_with("a.deleted-") && n.ends_with(".txt")));
        test.clean_up();
    }

    #[test]
    fn test_empty_folder_is_filled_again_if_an_older_version_has_synced_it() {
        let test = FolderTest::synced("no_identity", "home");
        let mut manifest = test.manifest();
        assert!(manifest.folder.is_some());
        manifest.folder = None;
        manifest.folders = None;
        let json = serde_json::to_string(&manifest).unwrap();
        assert!(!json.contains("folder"), "readable by older versions");
        save_manifest(&test.manifest_path(), &manifest).unwrap();
        test.delete_local_files();
        test.cycle().unwrap();
        assert!(test.has_no_deletions());
        assert_eq!(test.local_files(), ALL);
        test.clean_up();
    }

    #[test]
    fn test_files_deleted_while_a_folder_was_not_selected_come_back() {
        for scope in ["home", "custom"] {
            let test = FolderTest::synced("selected_again", scope);
            // While the folder is not selected
            std::fs::remove_file(test.local("a.txt")).unwrap();
            std::fs::write(test.local("b.txt"), "edited here").unwrap();
            std::fs::write(test.vault("sub/c.txt"), "edited elsewhere").unwrap();
            std::fs::write(test.local("gone.txt"), "x").unwrap();
            mark_selected_again(&test.manifest_path()).unwrap();

            // A cycle that is cancelled or fails does not count
            let steps = std::cell::Cell::new(0);
            let cancelled = || {
                steps.set(steps.get() + 1);
                match steps.get() {
                    0..4 => Ok(()),
                    _ => Err("cancelled".to_string()),
                }
            };
            let mounts = || Ok(test.mounts.borrow().clone());
            assert!(test.cycle_with(&mounts, &cancelled).is_err());
            let failing = || Err(std::io::Error::other("no mount table"));
            assert!(test.cycle_with(&failing, &|| Ok(())).is_err());
            let mark = read_selection_mark(&test.manifest_path()).unwrap();
            assert!(mark.is_some());

            test.cycle().unwrap();
            assert!(test.has_no_deletions());
            assert_eq!(read(test.local("a.txt")), "a.txt");
            // An edit on one side only is no conflict
            for root in [&test.env.0, &test.env.1] {
                assert_eq!(read(root.join("b.txt")), "edited here");
                assert_eq!(read(root.join("sub/c.txt")), "edited elsewhere");
            }
            assert_eq!(test.local_files().len(), 4);
            assert_eq!(read_selection_mark(&test.manifest_path()).unwrap(), None);

            // Afterwards a deletion is one again
            std::fs::remove_file(test.local("a.txt")).unwrap();
            test.cycle().unwrap();
            assert!(!test.vault("a.txt").exists());
            test.clean_up();
        }
    }

    #[test]
    fn test_all_files_deleted_while_a_folder_was_not_selected_come_back() {
        let test = FolderTest::synced("all_selected_again", "home");
        test.delete_local_files();
        // One of them was deleted in the vault as well, and a kept one only there
        std::fs::remove_file(test.vault("a.txt")).unwrap();
        std::fs::write(test.local("b.txt"), "b.txt").unwrap();
        let mtime = std::fs::metadata(test.vault("b.txt")).unwrap();
        let file = File::open(test.local("b.txt")).unwrap();
        file.set_modified(mtime.modified().unwrap()).unwrap();
        std::fs::remove_file(test.vault("b.txt")).unwrap();
        let mut manifest = test.manifest();
        let entry = manifest.files.get_mut("b.txt").unwrap();
        entry.local_mtime_ns = current_file_state(&test.local("b.txt"))
            .unwrap()
            .unwrap()
            .mtime_ns;
        save_manifest(&test.manifest_path(), &manifest).unwrap();

        mark_selected_again(&test.manifest_path()).unwrap();
        test.cycle().unwrap();
        assert_eq!(test.local_files(), ["sub/c.txt"]);
        assert_eq!(trash_names(&test.env.2), ["b.txt"]);
        assert_eq!(test.vault_files(), ["sub/c.txt"]);
        test.clean_up();
    }

    #[test]
    fn test_hidden_files_deleted_while_they_were_not_synced_come_back() {
        let mut test = FolderTest::new("hidden_again", "home");
        std::fs::write(test.local(".hidden"), "x").unwrap();
        test.cycle().unwrap();
        test.sync_hidden = false;
        std::fs::remove_file(test.local(".hidden")).unwrap();
        test.cycle().unwrap();
        assert!(test.vault(".hidden").exists());

        // Switched on again, which marks the folder
        test.sync_hidden = true;
        mark_selected_again(&test.manifest_path()).unwrap();
        test.cycle().unwrap();
        assert!(test.has_no_deletions());
        assert_eq!(read(test.local(".hidden")), "x");
        test.clean_up();
    }

    #[test]
    fn test_names_that_are_left_out_stay_untouched_on_both_sides() {
        let dir = std::env::temp_dir().join(format!("aksync_left_out_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for path in ["src", "target/deep", "sub/target"] {
            std::fs::create_dir_all(dir.join(path)).unwrap();
        }
        for file in ["src/a", "target/deep/b", "sub/target/c", "targets", "sub/d"] {
            std::fs::write(dir.join(file), "x").unwrap();
        }
        let excluded = ["target".to_string()];
        let filter = NameFilter {
            sync_hidden: true,
            excluded: &excluded,
        };
        let scan = scan_tree(&dir, filter).unwrap();
        assert_eq!(
            scan.files.keys().collect::<Vec<_>>(),
            ["src/a", "sub/d", "targets"]
        );
        assert_eq!(scan.dirs.iter().collect::<Vec<_>>(), ["src", "sub"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_selection_during_a_cycle_is_not_forgotten() {
        let test = FolderTest::synced("selected_meanwhile", "home");
        let path = test.manifest_path();
        mark_selected_again(&path).unwrap();
        // The folder is deselected and selected once more while the cycle runs
        let is_done = std::cell::Cell::new(false);
        let select_meanwhile = || {
            if !is_done.replace(true) {
                mark_selected_again(&path).unwrap();
            }
            Ok(())
        };
        let mounts = || Ok(test.mounts.borrow().clone());
        test.cycle_with(&mounts, &select_meanwhile).unwrap();
        assert!(read_selection_mark(&path).unwrap().is_some());
        test.delete_local_files();
        test.cycle().unwrap();
        assert_eq!(test.local_files(), ALL);
        test.clean_up();
    }

    #[test]
    fn test_unmounted_disk_keeps_the_selection_and_the_entries() {
        let test = FolderTest::new("selected_without_disk", "custom");
        test.mount(&[test.local("")]);
        test.cycle().unwrap();
        let manifest = test.manifest();
        test.delete_local_files();
        test.mount(&[]);
        mark_selected_again(&test.manifest_path()).unwrap();
        assert_eq!(test.cycle().unwrap().unavailable_folders, 1);
        assert_eq!(test.manifest(), manifest);
        assert!(read_selection_mark(&test.manifest_path())
            .unwrap()
            .is_some());
        test.clean_up();
    }

    /// Free space by path prefix; every other path has plenty of it
    fn disk_space(
        cache_dir: Option<&str>,
        limits: Vec<(PathBuf, crate::process::FileSystemSpace)>,
    ) -> DiskSpace {
        DiskSpace {
            cache_dir: cache_dir.map(PathBuf::from),
            read: Box::new(move |path| {
                let limit = limits.iter().find(|(prefix, _)| path.starts_with(prefix));
                Ok(limit.map_or(
                    crate::process::FileSystemSpace {
                        total: u64::MAX,
                        available: u64::MAX,
                    },
                    |(_, space)| *space,
                ))
            }),
            report: RefCell::default(),
        }
    }

    fn space(total: u64, available: u64) -> crate::process::FileSystemSpace {
        crate::process::FileSystemSpace { total, available }
    }

    #[test]
    fn test_raw_size_matches_the_file_format() {
        for plain in [0, 1, 65_535, 65_536, 65_537, 1_000_000] {
            let raw = raw_size_of(plain);
            assert!(is_raw_size_of(raw as i64, plain), "{plain}");
        }
        assert_eq!(raw_size_of(0), 64);
    }

    #[test]
    fn test_room_must_be_left_for_the_file_and_the_reserve() {
        // A twentieth of 1000 is the reserve
        let dir = Path::new("/cache");
        let check = |available, size| {
            let limits = vec![(dir.to_path_buf(), space(1000, available))];
            let disk = disk_space(None, limits);
            let result = disk.check(dir, size);
            assert_eq!(
                result.is_err(),
                *disk.report.borrow() != CycleReport::default()
            );
            if let Err(e) = &result {
                assert!(is_not_enough_space(e));
            }
            let report = *disk.report.borrow();
            (
                report.waiting_files,
                report.waiting_bytes,
                report.too_large_files,
            )
        };
        assert_eq!(check(150, 100), (0, 0, 0));
        assert_eq!(check(149, 100), (1, 100, 0));
        assert_eq!(check(1000, 950), (0, 0, 0));
        assert_eq!(check(1000, 951), (0, 0, 1));
        assert_eq!(check(0, u64::MAX), (0, 0, 1));
        // An error of the disk itself is something else
        assert!(!is_not_enough_space(
            &std::io::ErrorKind::StorageFull.into()
        ));
    }

    #[test]
    fn test_uploads_that_do_not_fit_wait_while_others_go_on() {
        let mut test = FolderTest::synced("upload_space", "home");
        let loaded = test.manifest();
        std::fs::write(test.local("a.txt"), vec![b'a'; 500]).unwrap();
        std::fs::write(test.local("big.txt"), vec![b'b'; 600]).unwrap();
        std::fs::write(test.local("huge.txt"), vec![b'c'; 5000]).unwrap();
        std::fs::write(test.local("small.txt"), "fits").unwrap();
        let limits = |available| vec![(PathBuf::from("/cache"), space(4000, available))];
        // The reserve is 200, and an encrypted file has 104 bytes more than its content
        test.space = disk_space(Some("/cache"), limits(803));
        let report = test.cycle().unwrap();
        assert_eq!(
            (report.waiting_files, report.waiting_bytes),
            (2, 1100 + 208)
        );
        assert_eq!(report.too_large_files, 1);
        assert_eq!(read(test.vault("small.txt")), "fits");
        assert_eq!(read(test.vault("a.txt")), "a.txt");
        let manifest = test.manifest();
        assert_eq!(manifest.files["a.txt"], loaded.files["a.txt"]);
        assert_eq!(manifest.files.len(), 4);
        assert_eq!(dir_names(&test.env.1).len(), 4 + 2, "with two marker files");

        test.space = disk_space(Some("/cache"), limits(804));
        let report = test.cycle().unwrap();
        assert_eq!((report.waiting_files, report.too_large_files), (1, 1));
        assert_eq!(std::fs::metadata(test.vault("a.txt")).unwrap().len(), 500);
        test.clean_up();
    }

    #[test]
    fn test_downloads_that_do_not_fit_wait() {
        let mut test = FolderTest::synced("download_space", "home");
        let loaded = test.manifest();
        std::fs::write(test.vault("a.txt"), vec![b'a'; 500]).unwrap();
        std::fs::write(test.vault("new.txt"), vec![b'b'; 600]).unwrap();
        std::fs::write(test.vault("small.txt"), "fits").unwrap();
        let limits = |available| vec![(test.env.0.clone(), space(1000, available))];
        let (too_little, enough) = (limits(400), limits(650));
        test.space = disk_space(None, too_little);
        let report = test.cycle().unwrap();
        assert_eq!((report.waiting_files, report.waiting_bytes), (2, 1100));
        assert_eq!(read(test.local("a.txt")), "a.txt");
        assert_eq!(read(test.local("small.txt")), "fits");
        assert_eq!(test.manifest().files["a.txt"], loaded.files["a.txt"]);
        assert_eq!(test.local_files().len(), 4);
        assert!(trash_names(&test.env.2).is_empty());
        test.space = disk_space(None, enough);
        assert_eq!(test.cycle().unwrap(), CycleReport::default());
        assert_eq!(test.local_files().len(), 5);
        test.clean_up();
    }

    #[test]
    fn test_conflict_waits_until_both_copies_fit() {
        for limited in ["cache", "local"] {
            let mut test = FolderTest::synced("conflict_space", "home");
            std::fs::write(test.local("a.txt"), "edited here").unwrap();
            std::fs::write(test.vault("a.txt"), "edited in the vault").unwrap();
            let prefix = match limited {
                "cache" => PathBuf::from("/cache"),
                _ => test.env.0.clone(),
            };
            test.space = disk_space(Some("/cache"), vec![(prefix, space(1000, 55))]);
            assert_eq!(test.cycle().unwrap().waiting_files, 1, "{limited}");
            assert_eq!(test.vault_files(), ALL);
            assert_eq!(read(test.vault("a.txt")), "edited in the vault");
            test.space = DiskSpace::new(None);
            test.cycle().unwrap();
            assert_eq!(test.vault_files().len(), 4);
            assert_eq!(test.local_files().len(), 4);
            test.clean_up();
        }
    }

    #[test]
    fn test_copy_into_the_trash_of_another_file_system_needs_room_there() {
        use std::os::unix::fs::MetadataExt;
        let env = setup_test_env("trash_space");
        let local = env.0.join("a.txt");
        std::fs::write(&local, vec![b'a'; 500]).unwrap();
        let shm = Path::new("/dev/shm");
        let is_other_device = std::fs::metadata(shm)
            .is_ok_and(|m| m.dev() != std::fs::metadata(&local).unwrap().dev());
        let trash = shm.join(format!("mycloud_test_full_{}", std::process::id()));
        if !is_other_device || std::fs::create_dir(&trash).is_err() {
            // No second writable file system to test with
            return;
        }
        let full = disk_space(None, vec![(trash.clone(), space(1000, 549))]);
        let error = backup_local_file_to_trash(&local, &trash, &full).err();
        assert!(is_not_enough_space(&error.unwrap()));
        let error = move_local_file_to_trash(&local, &trash, &full).unwrap_err();
        assert!(is_not_enough_space(&error));
        assert_eq!(full.report.borrow().waiting_files, 2);
        assert!(local.exists());
        for dir in ["files", "info"] {
            assert!(dir_names(&trash.join(dir)).is_empty());
        }
        let enough = disk_space(None, vec![(trash.clone(), space(1000, 550))]);
        move_local_file_to_trash(&local, &trash, &enough).unwrap();
        assert!(!local.exists());
        let _ = std::fs::remove_dir_all(&trash);
        let _ = std::fs::remove_dir_all(env.2.parent().unwrap());
    }

    #[test]
    fn test_lost_upload_among_undecryptable_names_is_repeated() {
        let env = setup_test_env("lost_undecryptable");
        let (local_root, vault_root, target) = &env;
        for name in ["confirmed.txt", "lost.txt", "current.txt"] {
            std::fs::write(local_root.join(name), name).unwrap();
        }
        let mut manifest =
            sync_in_run(&env, &FolderSyncManifest::default(), &view("now", &[]), 100).unwrap();
        for (name, run) in [("confirmed.txt", None), ("lost.txt", Some("before"))] {
            let entry = manifest.files.get_mut(name).unwrap();
            entry.pending = run.map(|run| PendingUpload {
                run: Some(run.to_string()),
                ..PendingUpload::default()
            });
        }
        for name in dir_names(vault_root) {
            std::fs::remove_file(vault_root.join(name)).unwrap();
        }
        set_undecryptable_dirs(std::slice::from_ref(vault_root));
        let after = sync_in_run(&env, &manifest, &view("now", &[]), 100);
        set_undecryptable_dirs(&[]);
        let after = after.unwrap();
        assert_eq!(dir_names(vault_root), ["lost.txt"]);
        assert_eq!(dir_names(local_root).len(), 3);
        assert!(!after.files["lost.txt"].is_lost(Some("now")));
        for name in ["confirmed.txt", "current.txt"] {
            assert_eq!(after.files[name], manifest.files[name]);
        }
        assert!(trash_names(target).is_empty());
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    /// Writes files with dates that differ by a minute and the same size.
    fn write_numbered(dir: &Path, numbers: std::ops::Range<u64>) {
        std::fs::create_dir_all(dir).unwrap();
        for number in numbers {
            let path = dir.join(format!("f{number:03}"));
            std::fs::write(&path, format!("{number:03}")).unwrap();
            set_age(&path, 100_000 + number * 60);
        }
    }

    #[test]
    fn test_moved_files_do_not_count_as_deletions() {
        for is_local_move in [true, false] {
            for (deletions, is_blocked) in [(50, false), (101, true)] {
                let env = setup_test_env("moves");
                let (local_root, vault_root, target) = &env;
                write_numbered(&local_root.join("old"), 0..150);
                write_numbered(&local_root.join("other"), 200..350);
                let manifest = sync_docs(&env, &FolderSyncManifest::default());
                let side = if is_local_move {
                    local_root
                } else {
                    vault_root
                };
                std::fs::rename(side.join("old"), side.join("new")).unwrap();
                for number in 200..200 + deletions {
                    std::fs::remove_file(side.join(format!("other/f{number}"))).unwrap();
                }
                let result = reconcile_folder(
                    local_root,
                    vault_root,
                    target,
                    "Documents",
                    false,
                    &manifest,
                );
                match result {
                    Ok(after) => {
                        assert!(!is_blocked);
                        for root in [local_root, vault_root] {
                            assert_eq!(dir_names(&root.join("new")).len(), 150);
                            assert!(dir_names(&root.join("other")).len() == 150 - deletions);
                        }
                        assert_eq!(sync_docs(&env, &after), after);
                    }
                    Err(e) => {
                        assert!(is_blocked);
                        // Only the real deletions are reported
                        assert!(e.contains(&format!("{deletions} deletions")), "{e}");
                    }
                }
                let _ = std::fs::remove_dir_all(target.parent().unwrap());
            }
        }
    }

    #[test]
    fn test_real_deletions_are_still_blocked() {
        let env = setup_test_env("no_moves");
        let (local_root, vault_root, target) = &env;
        write_numbered(&local_root.join("old"), 0..150);
        let manifest = sync_docs(&env, &FolderSyncManifest::default());
        std::fs::remove_dir_all(local_root.join("old")).unwrap();
        // New files with other dates or sizes are no moved ones
        write_numbered(&local_root.join("new"), 400..550);
        let result = reconcile_folder(
            local_root,
            vault_root,
            target,
            "Documents",
            false,
            &manifest,
        );
        assert!(result.unwrap_err().contains("150 deletions"));
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[test]
    fn test_one_new_file_accounts_for_one_deletion() {
        let env = setup_test_env("one_move");
        let (local_root, vault_root, target) = &env;
        for name in ["a", "b"] {
            std::fs::write(local_root.join(name), "same").unwrap();
            set_age(&local_root.join(name), 5000);
        }
        // Exactly the same date
        let mtime = std::fs::metadata(local_root.join("a")).unwrap().modified();
        let file = File::open(local_root.join("b")).unwrap();
        file.set_modified(mtime.unwrap()).unwrap();
        let mut manifest = sync_docs(&env, &FolderSyncManifest::default());
        std::fs::rename(local_root.join("a"), local_root.join("c")).unwrap();
        std::fs::remove_file(local_root.join("b")).unwrap();

        let count = |manifest: &FolderSyncManifest| {
            let local = scan_tree(local_root, false).unwrap();
            let vault = scan_vault_tree(vault_root, false).unwrap();
            let (a, b) = ("a".to_string(), "b".to_string());
            let decisions = [(&a, Decision::TrashVault), (&b, Decision::TrashVault)];
            count_real_deletions(&decisions, manifest, &local, &vault)
        };
        assert_eq!(count(&manifest), 1);
        // An entry of an older version has only seconds
        for entry in manifest.files.values_mut() {
            entry.local_mtime_ns = None;
            entry.vault.mtime_secs += 2;
        }
        assert_eq!(count(&manifest), 1);
        for entry in manifest.files.values_mut() {
            entry.vault.mtime_secs += 1;
        }
        assert_eq!(count(&manifest), 2);
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[test]
    fn test_deleted_folder_with_the_name_of_a_deleted_file_gets_another_one() {
        let env = setup_test_env("trash_clash");
        let (local_root, _, target) = &env;
        let trash = target.join("Trash/home/Documents");
        let mut manifest = FolderSyncManifest::default();
        let mut write_and_delete = |files: &[&str]| {
            for name in files {
                let path = local_root.join(name);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, name).unwrap();
            }
            manifest = sync_docs(&env, &manifest);
            for name in files {
                std::fs::remove_file(local_root.join(name)).unwrap();
            }
            manifest = sync_docs(&env, &manifest);
            assert!(manifest.files.is_empty());
            for name in dir_names(local_root) {
                std::fs::remove_dir_all(local_root.join(name)).unwrap();
            }
            // Empty folders stay in the vault
            for name in dir_names(&env.1) {
                std::fs::remove_dir_all(env.1.join(name)).unwrap();
            }
        };
        // Simulate a legacy deleted file occupying the exact name `a` in Trash
        std::fs::create_dir_all(&trash).unwrap();
        std::fs::write(trash.join("a"), "a").unwrap();
        write_and_delete(&["a/b", "a/c", "a/deep/d"]);
        assert_eq!(dir_names(&trash), ["a", "a.deleted-folder"]);
        assert_eq!(read(trash.join("a")), "a");
        let folder = trash.join("a.deleted-folder");
        let folder_names = dir_names(&folder);
        assert_eq!(folder_names.len(), 3, "{folder_names:?}");
        assert!(folder_names.iter().any(|n| n.starts_with("b.deleted-")));
        assert!(folder_names.iter().any(|n| n.starts_with("c.deleted-")));
        assert!(folder_names.iter().any(|n| n == "deep"));

        // At a deeper level, and with the first replacement name taken
        write_and_delete(&["a/deep"]);
        assert_eq!(
            dir_names(&folder).len(),
            4,
            "beside the folder of this name"
        );
        std::fs::write(trash.join("a.deleted-folder-2"), "a.deleted-folder-2").unwrap();
        std::fs::rename(&folder, trash.join("moved")).unwrap();
        std::fs::write(&folder, "in the way").unwrap();
        write_and_delete(&["a/e", "a/f"]);
        let folder3_names = dir_names(&trash.join("a.deleted-folder-3"));
        assert_eq!(folder3_names.len(), 2, "{folder3_names:?}");
        assert!(folder3_names.iter().any(|n| n.starts_with("e.deleted-")));
        assert!(folder3_names.iter().any(|n| n.starts_with("f.deleted-")));
        // A link is no folder
        let link = trash.join("linked");
        std::os::unix::fs::symlink(trash.join("moved"), &link).unwrap();
        write_and_delete(&["linked/x"]);
        let linked_names = dir_names(&trash.join("linked.deleted-folder"));
        assert_eq!(linked_names.len(), 1, "{linked_names:?}");
        assert!(linked_names[0].starts_with("x.deleted-"));
        assert_eq!(dir_names(&trash.join("moved")).len(), 4);
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[test]
    fn test_names_in_the_vault_trash_are_cut_and_unique() {
        let env = setup_test_env("trash_names");
        let dir = &env.0;
        let long = "ğ".repeat(127);
        for name in ["x", &long] {
            std::fs::write(dir.join(name), "file").unwrap();
            for number in 1..=3 {
                let suffix = match number {
                    1 => ".deleted-folder".to_string(),
                    _ => format!(".deleted-folder-{number}"),
                };
                let path = usable_trash_dir(dir, name).unwrap();
                let new_name = path.file_name().unwrap().to_str().unwrap();
                assert!(new_name.ends_with(&suffix) && new_name.len() <= 255);
                std::fs::write(&path, "in the way").unwrap();
            }
        }
        // Several files of one name within a second
        let mut names = HashSet::new();
        for _ in 0..5 {
            for name in ["y", &long] {
                let path = free_trash_path(dir, name).unwrap();
                std::fs::write(&path, "deleted").unwrap();
                assert!(names.insert(path));
            }
        }
        // An error is not the same as a free name
        std::fs::write(dir.join("file"), "").unwrap();
        assert!(free_trash_path(&dir.join("file"), "x").is_err());
        assert!(usable_trash_dir(&dir.join("file"), "x").is_err());
        let _ = std::fs::remove_dir_all(env.2.parent().unwrap());
    }

    #[test]
    fn test_no_file_in_the_vault_trash_is_ever_replaced() {
        let env = setup_test_env("trash_unique");
        let (_, vault_root, target) = &env;
        for number in 0..4 {
            std::fs::write(vault_root.join("a.txt"), number.to_string()).unwrap();
            move_vault_file_to_trash(target, "Documents", "a.txt").unwrap();
        }
        let trash = target.join("Trash/home/Documents");
        let names = dir_names(&trash);
        let contents: BTreeSet<String> = names.iter().map(|n| read(trash.join(n))).collect();
        assert_eq!(contents.len(), 4, "{names:?}");
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[test]
    fn test_large_conflict_finds_a_free_folder_in_the_trash() {
        let env = setup_test_env("large_conflict_clash");
        let (local_root, vault_root, target) = &env;
        std::fs::create_dir_all(local_root.join("d")).unwrap();
        std::fs::write(local_root.join("d/big.bin"), "small").unwrap();
        let manifest = sync_docs(&env, &FolderSyncManifest::default());
        std::fs::write(local_root.join("d/big.bin"), "edited").unwrap();
        let file = File::create(vault_root.join("d/big.bin")).unwrap();
        file.set_len(LARGE_CONFLICT_THRESHOLD_BYTES).unwrap();
        let trash = target.join("Trash/home/Documents");
        std::fs::create_dir_all(&trash).unwrap();
        std::fs::write(trash.join("d"), "a deleted file").unwrap();
        let after = sync_docs(&env, &manifest);
        assert_eq!(read(vault_root.join("d/big.bin")), "edited");
        let names = dir_names(&trash.join("d.deleted-folder"));
        assert!(names.len() == 1 && is_conflict_file(&names[0]));
        assert_eq!(sync_docs(&env, &after), after);
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[test]
    fn test_conflict_names_fit_into_a_directory_entry() {
        for name in [
            format!("{}.txt", "x".repeat(251)),
            "ğ".repeat(127),
            format!("a.{}", "e".repeat(253)),
        ] {
            let path = format!("d/{name}");
            let conflict = make_conflict_rel_path(&path, 1_731_280_000, "cabc123", Some(9999));
            assert!(is_conflict_file(&conflict));
            assert!(conflict.strip_prefix("d/").unwrap().len() <= 255);
        }
    }

    /// Runs three cycles, after which nothing may be left to do.
    fn sync_until_stable(env: &(PathBuf, PathBuf, PathBuf), manifest: &FolderSyncManifest) {
        let mut manifest = manifest.clone();
        for _ in 0..3 {
            manifest = sync_docs(env, &manifest);
        }
        let scan = || {
            [&env.0, &env.1].map(|root| {
                let scan = scan_tree(root, true).unwrap();
                (scan.files, scan.occupied)
            })
        };
        let before = scan();
        assert_eq!(sync_docs(env, &manifest), manifest);
        assert_eq!(scan(), before);
    }

    #[test]
    fn test_folder_that_became_a_file_and_back() {
        for is_local in [true, false] {
            let env = setup_test_env("folder_file");
            let (local_root, vault_root, target) = &env;
            let side = if is_local { local_root } else { vault_root };
            std::fs::create_dir_all(local_root.join("d/deep/deeper")).unwrap();
            for name in ["d/x", "d/deep/deeper/y"] {
                std::fs::write(local_root.join(name), name).unwrap();
            }
            let manifest = sync_docs(&env, &FolderSyncManifest::default());

            std::fs::remove_dir_all(side.join("d")).unwrap();
            std::fs::write(side.join("d"), "now a file").unwrap();
            sync_until_stable(&env, &manifest);
            for root in [local_root, vault_root] {
                assert_eq!(read(root.join("d")), "now a file", "{is_local}");
            }
            let trashed = match is_local {
                true => dir_names(&target.join("Trash/home/Documents/d")),
                false => trash_names(target),
            };
            assert_eq!(trashed.len(), 2, "{trashed:?}");

            // And back
            let manifest = sync_docs(&env, &FolderSyncManifest::default());
            std::fs::remove_file(side.join("d")).unwrap();
            std::fs::create_dir_all(side.join("d/deep")).unwrap();
            std::fs::write(side.join("d/deep/z"), "in a folder").unwrap();
            sync_until_stable(&env, &manifest);
            for root in [local_root, vault_root] {
                assert_eq!(read(root.join("d/deep/z")), "in a folder", "{is_local}");
            }
            let _ = std::fs::remove_dir_all(target.parent().unwrap());
        }
    }

    #[test]
    fn test_vault_folder_with_unknown_content_is_not_removed() {
        use std::os::unix::fs::PermissionsExt;
        for case in ["undecryptable", "unreadable", "link", "skipped"] {
            let env = setup_test_env("keep_vault_dir");
            let (local_root, vault_root, target) = &env;
            std::fs::create_dir_all(vault_root.join("d/sub")).unwrap();
            std::fs::write(local_root.join("d"), "a file").unwrap();
            let sub = vault_root.join("d/sub");
            match case {
                "undecryptable" => set_undecryptable_dirs(std::slice::from_ref(&sub)),
                "unreadable" => {
                    let mode = std::fs::Permissions::from_mode(0o000);
                    std::fs::set_permissions(&sub, mode).unwrap();
                }
                "link" => std::os::unix::fs::symlink("nowhere", sub.join("link")).unwrap(),
                _ => std::fs::write(sub.join("x.tmp"), "skipped").unwrap(),
            }
            let is_readable = case == "unreadable" && std::fs::read_dir(&sub).is_ok();
            let mut manifest = FolderSyncManifest::default();
            for _ in 0..3 {
                manifest = sync_docs(&env, &manifest);
            }
            set_undecryptable_dirs(&[]);
            std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o755)).unwrap();
            if !is_readable {
                // As root, an unreadable folder does not exist
                assert!(sub.is_dir(), "{case}");
                assert!(manifest.files.is_empty());
                assert_eq!(read(local_root.join("d")), "a file");
                let not_synced = NOT_SYNCED.lock().unwrap();
                assert_eq!(not_synced[vault_root].reported.len(), 1);
            }
            let _ = std::fs::remove_dir_all(target.parent().unwrap());
        }
    }

    #[test]
    fn test_local_folder_with_a_file_that_is_not_synced_stays() {
        let env = setup_test_env("keep_local_dir");
        let (local_root, vault_root, target) = &env;
        std::fs::create_dir_all(local_root.join("d/empty")).unwrap();
        std::fs::create_dir_all(local_root.join("d/sub")).unwrap();
        std::fs::write(local_root.join("d/.hidden"), "mine").unwrap();
        std::fs::write(vault_root.join("d"), "a file").unwrap();
        let is_reported = || {
            let not_synced = NOT_SYNCED.lock().unwrap();
            let folder = not_synced.get(vault_root);
            folder.map(|f| (f.blocked.len(), f.reported.len()))
        };
        let mut manifest = FolderSyncManifest::default();
        // Not reported before it has turned out to last
        for expected in [(1, 0), (1, 1), (1, 1)] {
            manifest = sync_docs(&env, &manifest);
            assert_eq!(is_reported(), Some(expected));
        }
        assert!(local_root.join("d/empty").is_dir());
        assert_eq!(read(local_root.join("d/.hidden")), "mine");
        assert!(manifest.files.is_empty());

        std::fs::remove_file(local_root.join("d/.hidden")).unwrap();
        sync_docs(&env, &manifest);
        assert_eq!(read(local_root.join("d")), "a file");
        assert_eq!(is_reported(), None);
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[test]
    fn test_new_file_and_new_folder_of_the_same_name_stay_where_they_are() {
        let env = setup_test_env("file_folder_clash");
        let (local_root, vault_root, target) = &env;
        std::fs::write(local_root.join("d"), "a file").unwrap();
        std::fs::create_dir_all(vault_root.join("d")).unwrap();
        std::fs::write(vault_root.join("d/x"), "in a folder").unwrap();
        std::fs::write(local_root.join("other"), "synced").unwrap();
        sync_until_stable(&env, &FolderSyncManifest::default());
        assert_eq!(read(local_root.join("d")), "a file");
        assert_eq!(read(vault_root.join("d/x")), "in a folder");
        assert_eq!(read(vault_root.join("other")), "synced");
        let blocked = NOT_SYNCED.lock().unwrap()[vault_root].blocked.clone();
        assert_eq!(blocked.into_iter().collect::<Vec<_>>(), ["d", "d/x"]);
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[test]
    fn test_symlink_in_place_of_a_file_or_folder_is_no_deletion() {
        for is_local in [true, false] {
            let env = setup_test_env("symlinks");
            let (local_root, vault_root, target) = &env;
            let (side, other) = match is_local {
                true => (local_root, vault_root),
                false => (vault_root, local_root),
            };
            std::fs::create_dir_all(local_root.join("folder")).unwrap();
            for name in ["film.mkv", "folder/x", "folder/y"] {
                std::fs::write(local_root.join(name), name).unwrap();
            }
            let manifest = sync_docs(&env, &FolderSyncManifest::default());

            // Moved away, one with everything in it and one that is only a dangling link here
            let disk = target.with_extension("disk");
            std::fs::create_dir_all(&disk).unwrap();
            std::fs::rename(side.join("film.mkv"), disk.join("film.mkv")).unwrap();
            std::fs::remove_dir_all(side.join("folder")).unwrap();
            std::os::unix::fs::symlink(disk.join("film.mkv"), side.join("film.mkv")).unwrap();
            std::os::unix::fs::symlink("nowhere", side.join("folder")).unwrap();
            // A new file on the other side has the name of a link or would be behind it
            std::os::unix::fs::symlink("nowhere", side.join("link")).unwrap();
            std::fs::write(other.join("link"), "new").unwrap();
            std::fs::write(other.join("folder/z"), "new").unwrap();
            for _ in 0..2 {
                assert_eq!(sync_docs(&env, &manifest), manifest, "{is_local}");
            }
            for name in ["film.mkv", "folder", "link"] {
                assert!(std::fs::symlink_metadata(side.join(name))
                    .unwrap()
                    .is_symlink());
            }
            assert_eq!(scan_tree(other, true).unwrap().files.len(), 5);
            assert_eq!(read(disk.join("film.mkv")), "film.mkv");
            assert!(!target.join("Trash").exists());
            assert!(trash_names(target).is_empty());
            let occupied = NOT_SYNCED.lock().unwrap()[vault_root].occupied.clone();
            assert_eq!(occupied.len(), 3);

            // Without the links the normal rules apply again
            for name in ["film.mkv", "folder", "link"] {
                std::fs::remove_file(side.join(name)).unwrap();
            }
            sync_until_stable(&env, &manifest);
            for root in [local_root, vault_root] {
                let files = scan_tree(root, true).unwrap().files;
                assert_eq!(files.into_keys().collect::<Vec<_>>(), ["folder/z", "link"]);
            }
            let _ = std::fs::remove_dir_all(target.parent().unwrap());
        }
    }

    #[test]
    fn test_pipe_is_not_replaced_by_a_vault_file() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::FileTypeExt;
        let env = setup_test_env("pipe");
        let pipe = env.0.join("pipe");
        let path = std::ffi::CString::new(pipe.as_os_str().as_bytes()).unwrap();
        // SAFETY: `path` is a valid string that ends with NUL.
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        std::fs::write(env.1.join("pipe"), "from the vault").unwrap();
        sync_docs(&env, &FolderSyncManifest::default());
        let meta = std::fs::symlink_metadata(&pipe).unwrap();
        assert!(meta.file_type().is_fifo());
        let _ = std::fs::remove_dir_all(env.2.parent().unwrap());
    }

    #[test]
    fn test_selected_again_keeps_entries_behind_a_symlink() {
        let test = FolderTest::synced("selected_link", "home");
        std::fs::remove_dir_all(test.local("sub")).unwrap();
        std::os::unix::fs::symlink("nowhere", test.local("sub")).unwrap();
        mark_selected_again(&test.manifest_path()).unwrap();
        test.cycle().unwrap();
        assert!(test.manifest().files.contains_key("sub/c.txt"));
        assert!(test.has_no_deletions());
        test.clean_up();
    }

    #[test]
    fn test_downloads_keep_the_permissions_of_the_replaced_file() {
        use std::os::unix::fs::PermissionsExt;
        let env = setup_test_env("permissions");
        let (local_root, vault_root, target) = &env;
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        let set_mode = |path: &Path, mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let files = [("run.sh", 0o750), ("private.txt", 0o600), ("fixed", 0o444)];
        for (name, bits) in files {
            std::fs::write(local_root.join(name), "old").unwrap();
            set_mode(&local_root.join(name), bits);
        }
        let manifest = sync_docs(&env, &FolderSyncManifest::default());
        for (name, _) in files {
            std::fs::remove_file(vault_root.join(name)).unwrap();
            std::fs::write(vault_root.join(name), "from the vault").unwrap();
            set_mode(&vault_root.join(name), 0o644);
        }
        std::fs::write(vault_root.join("new.txt"), "new").unwrap();
        set_mode(&vault_root.join("new.txt"), 0o777);
        sync_docs(&env, &manifest);

        let trash = local_trash_root(target).unwrap().join("files");
        for (name, bits) in files {
            assert_eq!(read(local_root.join(name)), "from the vault");
            assert_eq!(mode(&local_root.join(name)), bits, "{name}");
            assert_eq!(mode(&trash.join(name)), bits, "{name}");
        }
        // The usual ones, whatever the umask is
        std::fs::write(local_root.join("usual"), "").unwrap();
        let usual = mode(&local_root.join("usual"));
        assert_eq!(mode(&local_root.join("new.txt")), usual);
        let _ = std::fs::remove_dir_all(target.parent().unwrap());
    }

    #[test]
    fn test_disk_mounted_over_a_subfolder_is_filled_with_its_files() {
        let test = FolderTest::synced("mounted_over_subfolder", "home");
        std::fs::remove_file(test.local("sub/c.txt")).unwrap();
        std::fs::remove_file(test.local("a.txt")).unwrap();
        test.mount(&[test.local("sub")]);
        test.cycle().unwrap();
        // The deletion outside of the disk is a real one
        assert_eq!(test.vault_files(), ["b.txt", "sub/c.txt"]);
        assert_eq!(test.local_files(), ["b.txt", "sub/c.txt"]);
        // Recorded now, so a missing file is a deletion
        std::fs::remove_file(test.local("sub/c.txt")).unwrap();
        test.cycle().unwrap();
        assert_eq!(test.vault_files(), ["b.txt"]);
        test.clean_up();
    }

    #[tokio::test]
    async fn test_cancelled_cycle_is_no_error() {
        use crate::ipc::SyncState;
        use crate::process::{fake_rc, RawMountSlot};
        let _lock = TEST_SYNC_MUTEX.lock().await;
        let env = setup_test_env("cancelled_state");
        // Accepts connections but never answers
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        static SLOT: RawMountSlot = RawMountSlot::empty();
        fake_rc::install_mount(&SLOT, &listener.local_addr().unwrap().to_string());
        let (state, _receiver) = watch::channel(SyncState::Idle);
        let folders = ["Documents".to_string()];
        let policy = SyncSafetyPolicy::default();
        let status = SyncStatusBoard::default();
        let cycle = execute_home_sync_inner(
            Some(&state),
            &status,
            "true",
            &env.2,
            None,
            &folders,
            &[],
            BTreeSet::new(),
            false,
            "127.0.0.1:1",
            "mycloud",
            "test_pass",
            policy,
            deselections(),
            &SLOT,
        );
        let deselect = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(*state.borrow(), SyncState::Syncing);
            cancel_active_home_sync();
        };
        let (result, ()) = tokio::join!(cycle, deselect);
        assert!(result.is_err());
        assert_eq!(*state.borrow(), SyncState::Idle);
        let _ = std::fs::remove_dir_all(env.2.parent().unwrap());
    }
}
