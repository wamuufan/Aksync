//! Files and folders that were renamed on this computer are renamed in the vault as well, instead of being moved to the vault
//! Trash and uploaded again. A whole folder is one single step then, whatever is in it.
//!
//! A file counts as moved only if it is certainly the same one: same inode, size and exact date as at the last sync, while
//! nothing is left at the old path. Whenever anything is unclear, nothing is done here and the usual way is taken.
//! That also makes a crash harmless: the next cycle finds the same files on both sides at the new place.

use super::*;
use std::os::unix::fs::MetadataExt;

/// Renames that have failed in this run of the daemon, by both paths. The usual way is taken for them.
static FAILED: std::sync::Mutex<BTreeSet<(PathBuf, PathBuf)>> =
    std::sync::Mutex::new(BTreeSet::new());

fn failed() -> std::sync::MutexGuard<'static, BTreeSet<(PathBuf, PathBuf)>> {
    FAILED
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn inode_of(path: &Path) -> Option<u64> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    meta.is_file().then(|| meta.ino())
}

/// Returns the inodes of all files whose entries describe the local file as it is now. Those of entries that have not
/// changed since `before` are taken from there.
pub(super) fn record_inodes(
    local_root: &Path,
    before: &FolderSyncManifest,
    files: &BTreeMap<String, ManifestEntry>,
) -> BTreeMap<String, u64> {
    let inode = |rel_path: &String, entry: &ManifestEntry| {
        let known = before.files.get(rel_path);
        if known.is_some_and(|known| known.local_mtime_ns == entry.local_mtime_ns) {
            if let Some(inode) = before.inodes.get(rel_path) {
                return Some(*inode);
            }
        }
        let path = local_root.join(rel_path);
        let state = current_file_state(&path).ok()??;
        let is_described = entry.local_mtime_ns.is_some() && entry.is_local_unchanged(&state);
        is_described.then(|| inode_of(&path)).flatten()
    };
    files
        .iter()
        .filter_map(|(rel_path, entry)| Some((rel_path.clone(), inode(rel_path, entry)?)))
        .collect()
}

/// A file or folder with its old and new path
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Move {
    old: String,
    new: String,
}

impl Move {
    /// The topmost folder that explains the move of a file, or the file itself.
    fn of_file(old: &str, new: &str) -> Self {
        let (mut old, mut new) = (old, new);
        while let (Some((old_dir, old_name)), Some((new_dir, new_name))) =
            (old.rsplit_once('/'), new.rsplit_once('/'))
        {
            // One of both would contain the other one
            let is_nested = is_at_or_below(old_dir, new_dir) || is_at_or_below(new_dir, old_dir);
            if old_name != new_name || is_nested {
                break;
            }
            (old, new) = (old_dir, new_dir);
        }
        Self {
            old: old.to_string(),
            new: new.to_string(),
        }
    }

    /// The new path of something at or below the old one
    fn apply(&self, path: &str) -> Option<String> {
        let rest = path.strip_prefix(&self.old)?;
        (rest.is_empty() || rest.starts_with('/')).then(|| format!("{}{rest}", self.new))
    }
}

/// Repeats in the vault what was renamed here, and returns the manifest with the new paths; `None` if there was nothing to
/// do. `vault_scan` gets the new paths as well.
///
/// Fails if a rename has failed. What the vault has then is unknown, so the cycle must not go on with the old listing.
pub(super) fn repeat_moves(
    cycle: &mut FolderCycle<'_>,
    mount: &MountView,
    manifest: &FolderSyncManifest,
    local_scan: &TreeScan,
    vault_scan: &mut TreeScan,
) -> Result<Option<FolderSyncManifest>, String> {
    let is_certain = |scan: &TreeScan| scan.incomplete.is_empty() && scan.undecryptable.is_empty();
    if manifest.inodes.is_empty()
        || !mount.is_leftover_known()
        || !is_certain(local_scan)
        || !is_certain(vault_scan)
    {
        return Ok(None);
    }
    let files = find_moved_files(cycle, mount, manifest, local_scan, vault_scan);
    if files.is_empty() {
        return Ok(None);
    }
    let mut moves: BTreeSet<Move> = BTreeSet::new();
    let mut folders: BTreeMap<Move, bool> = BTreeMap::new();
    for (old, new) in &files {
        let folder = Move::of_file(old, new);
        let is_whole = folder.old != *old
            && *folders.entry(folder.clone()).or_insert_with(|| {
                is_whole_folder(cycle, &folder, &files, manifest, local_scan, vault_scan)
            });
        if is_whole {
            moves.insert(folder);
        } else {
            moves.insert(Move {
                old: old.clone(),
                new: new.clone(),
            });
        }
    }

    let mut current: Option<FolderSyncManifest> = None;
    for step in moves {
        if !repeat_move(cycle, &step, vault_scan)? {
            continue;
        }
        let manifest = current.get_or_insert_with(|| manifest.clone());
        manifest.files = rename_keys(std::mem::take(&mut manifest.files), &step);
        manifest.inodes = rename_keys(std::mem::take(&mut manifest.inodes), &step);
        if let Some(folders) = &mut manifest.folders {
            folders.rename(|dir| step.apply(dir));
        }
        vault_scan.files = rename_keys(std::mem::take(&mut vault_scan.files), &step);
        let dirs = std::mem::take(&mut vault_scan.dirs);
        vault_scan.dirs = dirs
            .into_iter()
            .map(|dir| step.apply(&dir).unwrap_or(dir))
            .collect();
    }
    Ok(current)
}

fn rename_keys<T>(map: BTreeMap<String, T>, step: &Move) -> BTreeMap<String, T> {
    map.into_iter()
        .map(|(path, value)| (step.apply(&path).unwrap_or(path), value))
        .collect()
}

/// Old and new paths of all files that are certainly the same ones and can be renamed in the vault
fn find_moved_files(
    cycle: &mut FolderCycle<'_>,
    mount: &MountView,
    manifest: &FolderSyncManifest,
    local_scan: &TreeScan,
    vault_scan: &TreeScan,
) -> BTreeMap<String, String> {
    let mut is_movable = |rel_path: &String, entry: &ManifestEntry| {
        let vault_path = cycle.path_in_vault(rel_path);
        let is_queued = cycle.cloud.is_some()
            && cycle
                .queue
                .is_none_or(|queue| queue.paths.contains(&vault_path));
        let shown = vault_scan.files.get(rel_path);
        entry.pending.is_none()
            && !is_queued
            && !mount.is_held(&vault_path, Some(entry))
            && shown.is_some_and(|shown| entry.is_vault_unchanged(shown))
            && cycle.is_local_absence_proven(rel_path, local_scan)
    };
    let gone = manifest
        .files
        .iter()
        .filter(|(rel_path, _)| !local_scan.files.contains_key(*rel_path));
    // By inode; `None` for two entries with the same one, for example hard links
    let mut missing: BTreeMap<u64, Option<(&String, &ManifestEntry)>> = BTreeMap::new();
    for (rel_path, entry) in gone.filter(|(rel_path, entry)| is_movable(rel_path, entry)) {
        if let Some(inode) = manifest.inodes.get(rel_path) {
            let known = missing.entry(*inode);
            known
                .and_modify(|known| *known = None)
                .or_insert(Some((rel_path, entry)));
        }
    }
    if missing.is_empty() {
        return BTreeMap::new();
    }
    let mut moved: BTreeMap<String, Option<String>> = BTreeMap::new();
    for (new, state) in &local_scan.files {
        if manifest.files.contains_key(new) || vault_scan.files.contains_key(new) {
            continue;
        }
        let inode = inode_of(&cycle.local_root.join(new));
        let Some(Some((old, entry))) = inode.and_then(|inode| missing.get(&inode)) else {
            continue;
        };
        if entry.local_mtime_ns.is_some() && entry.is_local_unchanged(state) {
            // Two new names for one file: that is no simple move
            moved
                .entry((*old).clone())
                .and_modify(|known| *known = None)
                .or_insert_with(|| Some(new.clone()));
        }
    }
    moved
        .into_iter()
        .filter_map(|(old, new)| Some((old, new?)))
        .collect()
}

/// Returns true if everything that is known in the folder has moved together, and nothing is at the new place yet.
fn is_whole_folder(
    cycle: &FolderCycle<'_>,
    folder: &Move,
    files: &BTreeMap<String, String>,
    manifest: &FolderSyncManifest,
    local_scan: &TreeScan,
    vault_scan: &TreeScan,
) -> bool {
    let can_move_folders = cycle.cloud.as_deref().is_none_or(|cloud| {
        let dates = cloud.mount.known_dates();
        dates.is_some_and(|dates| dates.moves_folders)
    });
    let is_inside = |path: &&String| is_at_or_below(path, &folder.old);
    let mut known = manifest
        .files
        .keys()
        .chain(vault_scan.files.keys())
        .filter(is_inside);
    let is_target = |path: &String| is_at_or_below(path, &folder.new);
    can_move_folders
        && known.all(|path| files.get(path) == folder.apply(path).as_ref())
        && !local_scan.dirs.contains(&folder.old)
        && !vault_scan.files.keys().any(is_target)
        && !vault_scan.dirs.iter().any(is_target)
        && !vault_scan.occupied.iter().any(is_target)
        && !vault_scan.occupied.iter().any(|path| is_inside(&path))
        && !manifest.files.keys().any(is_target)
}

/// Renames one file or folder in the vault. Returns false if the usual way has to be taken.
fn repeat_move(
    cycle: &mut FolderCycle<'_>,
    step: &Move,
    vault_scan: &TreeScan,
) -> Result<bool, String> {
    let (old, new) = (
        cycle.vault_root.join(&step.old),
        cycle.vault_root.join(&step.new),
    );
    let paths = (old.clone(), new.clone());
    if failed().contains(&paths) {
        return Ok(false);
    }
    cycle.guard()?;
    // Another computer may have been faster at both places
    let file = vault_scan.files.get(&step.old);
    let is_there = match file {
        Some(shown) => Expected::OneOf {
            nothing: false,
            folder: false,
            empty_file: false,
            versions: vec![KnownVersion::from(VaultVersion {
                size: shown.size,
                mtime_secs: shown.mtime_secs,
                cloud_mtime_secs: None,
            })],
        },
        None => Expected::OneOf {
            nothing: false,
            folder: true,
            empty_file: false,
            versions: Vec::new(),
        },
    };
    let is_free = Expected::OneOf {
        nothing: true,
        folder: false,
        empty_file: false,
        versions: Vec::new(),
    };
    if !cycle.ask_cloud(&step.old, &is_there)? || !cycle.ask_cloud(&step.new, &is_free)? {
        return Ok(false);
    }
    if !matches!(is_free_path(&new), Ok(true)) {
        return Ok(false);
    }
    if file.is_none() {
        // rclone would take an outdated copy in its cache for the current version after the rename
        // (see `check_cached_copy` in mycloud-fuse, which does this only for single files)
        for rel_path in vault_scan.files.keys() {
            if is_at_or_below(rel_path, &step.old) {
                cycle.guard()?;
                cycle.refresh_cached_copy(rel_path);
            }
        }
    }
    cycle.guard()?;
    let renamed = new
        .parent()
        .map_or(Ok(()), std::fs::create_dir_all)
        .and_then(|()| std::fs::rename(&old, &new));
    if let Err(e) = renamed {
        failed().insert(paths);
        let message = format!("Could not repeat the renaming of {:?}: {e}", step.old);
        return Err(cycle.fail_folder(ProblemCode::OtherError, message));
    }
    if let Some(cloud) = cycle.cloud.as_deref_mut() {
        // They describe the time before
        cloud.listings.clear();
        cloud.new_folders.clear();
    }
    info!(
        "Renamed {:?} to {:?} in the vault, as in '{}'",
        step.old, step.new, cycle.rel_folder
    );
    Ok(true)
}

impl FolderCycle<'_> {
    /// Lets rclone compare its cached copy of a vault file with the cloud, if it has one.
    fn refresh_cached_copy(&self, rel_path: &str) {
        use std::io::Read;
        let vault_file = self.vault_root.join(rel_path);
        let is_cached = || {
            let (dir, name) = raw_vault_path(self.target_vault_path, &vault_file).ok()?;
            let cloud = self.cloud.as_deref()?;
            cloud.mount.is_cached(&join_raw_path(&dir, &name))
        };
        if self.cloud.is_none() || is_cached() == Some(false) {
            return;
        }
        let read = File::open(&vault_file).and_then(|mut file| file.read(&mut [0; 1]));
        if let Err(e) = read {
            // The old copy is gone all the same
            info!("Could not read {rel_path:?} before it is renamed: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_move_is_explained_by_the_topmost_folder() {
        for (old, new, expected) in [
            ("a/f", "b/f", ("a", "b")),
            ("a/s/t/f", "b/s/t/f", ("a", "b")),
            ("x/a/s/f", "x/b/s/f", ("x/a", "x/b")),
            ("a/f", "a/g", ("a/f", "a/g")),
            ("f", "a/f", ("f", "a/f")),
            // Moved into itself: only the file
            ("a/f", "a/b/f", ("a/f", "a/b/f")),
            ("a/b/f", "a/f", ("a/b/f", "a/f")),
        ] {
            let found = Move::of_file(old, new);
            assert_eq!((found.old.as_str(), found.new.as_str()), expected);
        }
        let step = Move::of_file("a/f", "b/f");
        assert_eq!(step.apply("a/s/g").as_deref(), Some("b/s/g"));
        assert_eq!(step.apply("a").as_deref(), Some("b"));
        assert_eq!(step.apply("ab/g"), None);
    }
}
