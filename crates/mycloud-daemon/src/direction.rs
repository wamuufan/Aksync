//! The direction of folders that are newly added.
//!
//! A new folder starts with the default direction of the settings. If that is "upload only" and the vault already has
//! files of it, for example from another computer, the user is asked whether they are wanted here, too. A mark beside
//! the sync manifest remembers such a folder until the answer: only before the first upload can the files of others
//! be told apart from those of this computer.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::home_sync::{
    get_custom_manifest_path, get_manifest_path, has_sync_state, is_valid_custom_alias,
    is_valid_sync_folder_rel_path, FolderKey,
};

/// What is known about a new folder that is only uploaded because of the default
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mark {
    /// Nobody has looked yet whether the vault has files of it
    New,
    /// It has, and the user has not answered yet
    Asked,
}

impl Mark {
    fn as_str(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Asked => "asked",
        }
    }

    /// Unknown content comes from a crash or a newer version. Looking again is always safe.
    fn parse(text: &str) -> Self {
        if text.trim() == Self::Asked.as_str() {
            Self::Asked
        } else {
            Self::New
        }
    }
}

/// A folder whose direction the user is asked about
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirectionQuestion {
    /// `home` or `custom`
    pub scope: String,
    /// Relative path of a home folder or alias of a custom one
    pub folder: String,
}

/// The answer for one folder
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirectionAnswer {
    pub scope: String,
    pub folder: String,
    /// The files in the vault are wanted here, so the folder is synced in both directions
    pub download: bool,
}

fn manifest_path(vault: &Path, folder: &FolderKey) -> PathBuf {
    match folder.scope() {
        "custom" => get_custom_manifest_path(vault, folder.name()),
        _ => get_manifest_path(vault, folder.name()),
    }
}

fn mark_path(vault: &Path, folder: &FolderKey) -> PathBuf {
    manifest_path(vault, folder).with_extension("direction")
}

fn read_mark(vault: &Path, folder: &FolderKey) -> std::io::Result<Option<Mark>> {
    match std::fs::read(mark_path(vault, folder)) {
        Ok(text) => Ok(Some(Mark::parse(&String::from_utf8_lossy(&text)))),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn write_mark(vault: &Path, folder: &FolderKey, mark: Mark) -> std::io::Result<()> {
    crate::config::write_file_atomic_0600(&mark_path(vault, folder), mark.as_str())
}

/// Returns true if the home folder was synced before and only deselected. It then keeps its direction.
pub fn was_set_up(vault: &Path, rel_folder: &str) -> bool {
    has_sync_state(vault, rel_folder)
}

/// Remembers that a folder has got the direction "upload only" by default.
pub fn mark_new(vault: &Path, folder: &FolderKey) -> std::io::Result<()> {
    write_mark(vault, folder, Mark::New)
}

/// Forgets the question about a folder, because the user has chosen a direction or removed the folder.
pub fn forget(vault: &Path, folder: &FolderKey) -> std::io::Result<()> {
    match std::fs::remove_file(mark_path(vault, folder)) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(e),
        Ok(()) | Err(_) => Ok(()),
    }
}

/// Turns all open questions back into new marks, because another vault may be mounted from now on.
pub fn look_again(vault: &Path) -> std::io::Result<()> {
    for entry in std::fs::read_dir(crate::home_sync::get_sync_state_dir(vault))? {
        let path = entry?.path();
        if path.extension().is_some_and(|e| e == "direction") {
            crate::config::write_file_atomic_0600(&path, Mark::New.as_str())?;
        }
    }
    Ok(())
}

/// Returns true while files that others have put into the vault must not be replaced, because the user may still
/// want them. A mark that cannot be read counts as one.
pub fn is_undecided(vault: &Path, folder: &FolderKey) -> bool {
    !matches!(read_mark(vault, folder), Ok(None))
}

/// Looks for new folders that the vault already has files of. Called before a cycle uploads anything.
///
/// All folders are looked at before the first question is recorded, so that the user is asked only once.
pub fn look_for_questions<'a>(
    vault: &Path,
    folders: impl IntoIterator<Item = &'a FolderKey>,
    has_files: impl Fn(&Path) -> std::io::Result<bool>,
) -> std::io::Result<()> {
    let mut found = Vec::new();
    for folder in folders {
        if read_mark(vault, folder)? != Some(Mark::New) {
            continue;
        }
        let dir = vault.join(folder.scope()).join(folder.name());
        let answer = match has_files(&dir) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
            answer => answer,
        };
        match answer {
            Ok(has_files) => found.push((folder, has_files)),
            // The mark stays, and the next cycle looks again
            Err(e) => tracing::warn!("Could not look for files of {folder:?} in the vault: {e}"),
        }
    }
    for (folder, has_files) in found {
        if has_files {
            write_mark(vault, folder, Mark::Asked)?;
        } else {
            forget(vault, folder)?;
        }
    }
    Ok(())
}

/// The folders among `folders` that the user has to be asked about
pub fn questions<'a>(
    vault: &Path,
    folders: impl IntoIterator<Item = &'a FolderKey>,
) -> Vec<DirectionQuestion> {
    folders
        .into_iter()
        .filter(|folder| matches!(read_mark(vault, folder), Ok(Some(Mark::Asked))))
        .map(|folder| DirectionQuestion {
            scope: folder.scope().to_string(),
            folder: folder.name().to_string(),
        })
        .collect()
}

/// Checks a scope and a folder name that come from a client.
pub fn parse_folder(scope: &str, folder: &str) -> Result<FolderKey, String> {
    match scope {
        "home" if is_valid_sync_folder_rel_path(folder) => Ok(FolderKey::home(folder)),
        "custom" if is_valid_custom_alias(folder) => Ok(FolderKey::custom(folder)),
        _ => Err(format!("Unknown sync folder '{scope}/{folder}'")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Vault(PathBuf);

    impl Vault {
        fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("aksync_dir_{name}_{}", std::process::id()));
            // Left over from an earlier run
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("state/vault/home/Full")).unwrap();
            Self(dir)
        }

        fn path(&self) -> PathBuf {
            self.0.join("state/vault")
        }
    }

    impl Drop for Vault {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn asked(vault: &Path, folders: &[FolderKey]) -> Vec<String> {
        let questions = questions(vault, folders);
        questions.into_iter().map(|q| q.folder).collect()
    }

    #[test]
    fn asks_once_about_all_new_folders_that_the_vault_has_files_of() {
        let dir = Vault::new("ask");
        let vault = dir.path();
        let folders = ["Full", "Empty", "Missing", "Known"].map(FolderKey::home);
        std::fs::create_dir_all(vault.join("custom/Photos")).unwrap();
        let photos = FolderKey::custom("Photos");
        for folder in folders[..3].iter().chain([&photos]) {
            mark_new(&vault, folder).unwrap();
        }
        let all: Vec<FolderKey> = folders.iter().cloned().chain([photos.clone()]).collect();
        assert!(asked(&vault, &all).is_empty(), "nobody has looked yet");
        assert!(is_undecided(&vault, &folders[0]));
        assert!(!is_undecided(&vault, &folders[3]));

        look_for_questions(&vault, &all, |dir| match dir.file_name() {
            Some(name) if name == "Missing" => Err(ErrorKind::NotFound.into()),
            Some(name) => Ok(name == "Full" || name == "Photos"),
            None => Ok(false),
        })
        .unwrap();
        assert_eq!(asked(&vault, &all), ["Full", "Photos"]);
        assert_eq!(asked(&vault, &all[..1]), ["Full"], "only selected ones");
        assert!(!is_undecided(&vault, &folders[1]));
        assert!(!is_undecided(&vault, &folders[2]));

        // The files that are uploaded meanwhile change nothing
        look_for_questions(&vault, &all, |_| Ok(false)).unwrap();
        assert_eq!(asked(&vault, &all), ["Full", "Photos"]);

        // Another vault need not have files of them
        look_again(&vault).unwrap();
        assert!(asked(&vault, &all).is_empty());
        look_for_questions(&vault, &all, |_| Ok(true)).unwrap();
        assert_eq!(asked(&vault, &all), ["Full", "Photos"]);

        forget(&vault, &photos).unwrap();
        forget(&vault, &photos).unwrap();
        assert_eq!(asked(&vault, &all), ["Full"]);
    }

    #[test]
    fn looks_again_if_the_vault_could_not_be_read() {
        let dir = Vault::new("error");
        let vault = dir.path();
        let folder = [FolderKey::home("Full")];
        mark_new(&vault, &folder[0]).unwrap();
        look_for_questions(&vault, &folder, |_| Err(ErrorKind::TimedOut.into())).unwrap();
        assert!(is_undecided(&vault, &folder[0]));
        assert!(asked(&vault, &folder).is_empty());
        look_for_questions(&vault, &folder, |_| Ok(true)).unwrap();
        assert_eq!(asked(&vault, &folder), ["Full"]);
    }

    #[test]
    fn refuses_folder_names_that_lead_elsewhere() {
        assert!(parse_folder("home", "Documents").is_ok());
        assert!(parse_folder("custom", "Work").is_ok());
        for (scope, folder) in [("home", "../x"), ("custom", "a/b"), ("other", "Work")] {
            assert!(parse_folder(scope, folder).is_err(), "{scope}/{folder}");
        }
    }
}
