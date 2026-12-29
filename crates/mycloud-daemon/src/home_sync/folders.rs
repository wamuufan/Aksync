//! Syncs folders themselves: new empty ones, and the deletion of folders.
//!
//! A folder is only ever removed with `rmdir`, on either side. That fails if anything is in it, also a file that is never
//! synced, so such a folder stays. What was deleted is told from what is new by the folders that both sides had after the
//! last cycle.

use super::*;

/// The folders that were on both sides after the last cycle
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct KnownFolders {
    pub synced: BTreeSet<String>,
    /// Empty folders that only the vault had when folders were synced for the first time. Older versions of AkSync left
    /// them behind when a folder was deleted, so they are neither created here nor removed.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub left_behind: BTreeSet<String>,
}

impl KnownFolders {
    /// Forgets the folders for which `is_kept` is false. They are then new ones wherever they still are.
    pub(super) fn retain(&mut self, is_kept: impl Fn(&str) -> bool) {
        self.synced.retain(|dir| is_kept(dir));
    }

    pub(super) fn rename(&mut self, new_path: impl Fn(&str) -> Option<String>) {
        let synced = std::mem::take(&mut self.synced);
        self.synced = synced
            .into_iter()
            .map(|dir| new_path(&dir).unwrap_or(dir))
            .collect();
    }
}

/// What a direct look has found at the path of a folder
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Found {
    Folder,
    Nothing,
    /// A file, a link, or something that cannot be looked at
    Other,
}

fn look(root: &Path, rel_dir: &str) -> Found {
    // A path below a file or a link does not exist as a folder, but it says nothing about a deletion either
    let is_reachable =
        ancestors_of(rel_dir).all(|dir| match std::fs::symlink_metadata(root.join(dir)) {
            Ok(meta) => meta.is_dir(),
            Err(e) => e.kind() == std::io::ErrorKind::NotFound,
        });
    match std::fs::symlink_metadata(root.join(rel_dir)) {
        Ok(meta) if meta.is_dir() && is_reachable => Found::Folder,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && is_reachable => Found::Nothing,
        Ok(_) | Err(_) => Found::Other,
    }
}

/// What has to be done with a folder
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    CreateInVault,
    CreateLocally,
    /// Deleted on this computer
    RemoveFromVault,
    /// Deleted in the vault
    RemoveLocally,
    /// Both sides have it
    Remember,
    /// Neither side has it
    Forget,
    /// Something is unclear or in the way. What is known stays.
    Leave,
}

fn decide_folder(local: Found, vault: Found, is_known: bool, is_upload_only: bool) -> Step {
    match (local, vault, is_known) {
        (Found::Other, _, _) | (_, Found::Other, _) => Step::Leave,
        (Found::Folder, Found::Folder, _) => Step::Remember,
        (Found::Nothing, Found::Nothing, _) => Step::Forget,
        (Found::Folder, Found::Nothing, false) => Step::CreateInVault,
        // Nothing in the local folder is changed then, so the vault gets it back
        (Found::Folder, Found::Nothing, true) if is_upload_only => Step::CreateInVault,
        (Found::Folder, Found::Nothing, true) => Step::RemoveLocally,
        (Found::Nothing, Found::Folder, true) => Step::RemoveFromVault,
        (Found::Nothing, Found::Folder, false) if is_upload_only => Step::Leave,
        (Found::Nothing, Found::Folder, false) => Step::CreateLocally,
    }
}

/// Brings the folders of both sides together after all files were handled, and returns what is known then.
pub(super) fn sync_folders(
    cycle: &mut FolderCycle<'_>,
    mount: &MountView,
    manifest: &FolderSyncManifest,
    local_scan: &TreeScan,
    vault_scan: &TreeScan,
    sync_hidden: bool,
) -> Result<Option<KnownFolders>, String> {
    // While uploads are left over, the vault may not show everything
    if !mount.is_leftover_known() {
        return Ok(manifest.folders.clone());
    }
    let before = manifest.folders.clone().unwrap_or_default();
    let is_first_time = manifest.folders.is_none() && !manifest.files.is_empty();
    let dirs: BTreeSet<&String> = local_scan
        .dirs
        .iter()
        .chain(&vault_scan.dirs)
        .chain(&before.synced)
        .collect();
    let mut known = KnownFolders::default();
    let mut to_remove = Vec::new();
    let mut is_vault_checked = false;
    for dir in dirs {
        let is_known = before.synced.contains(dir);
        let keep = |known: &mut KnownFolders| {
            if is_known {
                known.synced.insert(dir.clone());
            }
        };
        // Nobody looks at hidden folders while they are not wanted
        let is_excluded = dir
            .split('/')
            .any(|name| is_excluded_name(name, sync_hidden));
        let is_unclear = is_excluded
            || local_scan.is_unknown(dir)
            || vault_scan.is_unknown(dir)
            || vault_scan.is_absence_unproven(dir);
        if is_unclear {
            keep(&mut known);
            continue;
        }
        let local = look(cycle.local_root, dir);
        let vault = look(cycle.vault_root, dir);
        if local == Found::Nothing && vault == Found::Folder && !is_known {
            let is_left_behind = before.left_behind.contains(dir)
                || (is_first_time && vault_scan.is_empty_tree(dir));
            if is_left_behind {
                known.left_behind.insert(dir.clone());
                continue;
            }
        }
        let mut step = decide_folder(local, vault, is_known, cycle.is_upload_only);
        // Empty folders in a folder that was deleted here belong to the deletion, also if they are new
        let is_above = |(above, step): &(&String, Step)| {
            *step == Step::RemoveFromVault && is_at_or_below(dir, above)
        };
        if step == Step::CreateLocally && to_remove.iter().any(is_above) {
            step = Step::RemoveFromVault;
        }
        let is_done = match step {
            Step::Remember => true,
            Step::Forget => continue,
            Step::Leave => false,
            // Files bring their folders with them, now or when they can be transferred
            Step::CreateInVault if !local_scan.is_empty_tree(dir) => false,
            Step::CreateLocally if !vault_scan.is_empty_tree(dir) => false,
            Step::CreateInVault => create_in_vault(cycle, dir)?,
            Step::CreateLocally => create_locally(cycle, dir)?,
            Step::RemoveFromVault | Step::RemoveLocally => {
                if !is_vault_checked {
                    cycle.check_vault_exists()?;
                    is_vault_checked = true;
                }
                to_remove.push((dir, step));
                continue;
            }
        };
        if is_done {
            known.synced.insert(dir.clone());
        } else {
            keep(&mut known);
        }
    }
    // The deepest first, because only empty folders can be removed
    for (dir, step) in to_remove.into_iter().rev() {
        let is_removed = if step == Step::RemoveFromVault {
            remove_from_vault(cycle, dir)?
        } else {
            remove_locally(cycle, dir)?
        };
        if !is_removed {
            // Tried again in the next cycle, for example when its files are in the Trash
            known.synced.insert(dir.clone());
        }
    }
    Ok(Some(known))
}

/// Only for a path at which the cloud has nothing. If another computer was faster, the next cycle sees its folder.
fn is_free_in_cloud(cycle: &mut FolderCycle<'_>, dir: &str) -> Result<bool, String> {
    let nothing = Expected::OneOf {
        nothing: true,
        folder: false,
        empty_file: false,
        versions: Vec::new(),
    };
    cycle.ask_cloud(dir, &nothing)
}

fn create_in_vault(cycle: &mut FolderCycle<'_>, dir: &str) -> Result<bool, String> {
    if !is_free_in_cloud(cycle, dir)? {
        return Ok(false);
    }
    cycle.guard()?;
    // Also the ones above, which may have been deleted elsewhere
    Ok(created(
        cycle,
        dir,
        std::fs::create_dir_all(cycle.vault_root.join(dir)),
    ))
}

fn create_locally(cycle: &mut FolderCycle<'_>, dir: &str) -> Result<bool, String> {
    cycle.guard()?;
    Ok(created(
        cycle,
        dir,
        std::fs::create_dir_all(cycle.local_root.join(dir)),
    ))
}

fn created(cycle: &mut FolderCycle<'_>, dir: &str, result: std::io::Result<()>) -> bool {
    match result {
        Ok(()) => true,
        Err(e) => {
            warn!(
                "Could not create the folder {dir:?} in '{}': {e}",
                cycle.rel_folder
            );
            cycle.note_problem(dir, ProblemCode::WriteError);
            false
        }
    }
}

fn remove_from_vault(cycle: &mut FolderCycle<'_>, dir: &str) -> Result<bool, String> {
    let vault_dir = cycle.vault_root.join(dir);
    // What is hidden or not synced shows up here as well. The question to the cloud is only worth it for an empty one.
    if !is_listed_empty(&vault_dir) {
        return Ok(false);
    }
    if let Some(cloud) = cycle.cloud.as_deref_mut() {
        let answer = cloud.check_empty_folder(cycle.target_vault_path, &vault_dir);
        if !cycle.note_check(dir, answer)? {
            return Ok(false);
        }
    }
    cycle.guard()?;
    // mycloud-fuse refuses it if there is anything of a user, also with a name that cannot be decrypted
    Ok(removed(cycle, dir, std::fs::remove_dir(&vault_dir)))
}

fn remove_locally(cycle: &mut FolderCycle<'_>, dir: &str) -> Result<bool, String> {
    let local_dir = cycle.local_root.join(dir);
    if !is_listed_empty(&local_dir) || !is_free_in_cloud(cycle, dir)? {
        return Ok(false);
    }
    cycle.guard()?;
    Ok(removed(cycle, dir, std::fs::remove_dir(&local_dir)))
}

fn is_listed_empty(dir: &Path) -> bool {
    std::fs::read_dir(dir).is_ok_and(|mut entries| entries.next().is_none())
}

fn removed(cycle: &FolderCycle<'_>, dir: &str, result: std::io::Result<()>) -> bool {
    match result {
        Ok(()) => {
            info!("Removed the empty folder {dir:?} in '{}'", cycle.rel_folder);
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(e) => {
            info!(
                "The folder {dir:?} in '{}' is not removed: {e}",
                cycle.rel_folder
            );
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_folder_is_only_removed_if_it_was_on_both_sides() {
        use Found::{Folder, Nothing, Other};
        for (local, vault, is_known, two_way, upload_only) in [
            (Folder, Folder, false, Step::Remember, Step::Remember),
            (
                Folder,
                Nothing,
                false,
                Step::CreateInVault,
                Step::CreateInVault,
            ),
            (
                Folder,
                Nothing,
                true,
                Step::RemoveLocally,
                Step::CreateInVault,
            ),
            (Nothing, Folder, false, Step::CreateLocally, Step::Leave),
            (
                Nothing,
                Folder,
                true,
                Step::RemoveFromVault,
                Step::RemoveFromVault,
            ),
            (Nothing, Nothing, true, Step::Forget, Step::Forget),
            (Other, Folder, true, Step::Leave, Step::Leave),
            (Nothing, Other, true, Step::Leave, Step::Leave),
        ] {
            assert_eq!(decide_folder(local, vault, is_known, false), two_way);
            assert_eq!(decide_folder(local, vault, is_known, true), upload_only);
        }
    }
}
