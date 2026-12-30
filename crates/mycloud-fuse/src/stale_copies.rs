//! Finds copies in the cloud that were left behind when a file was deleted or moved during its upload.
//!
//! rclone (v1.76) cancels the upload then and reports success. If the cloud had stored the file already, it comes back with
//! the next listing. So every such path is noted, and the copy is removed once the daemon has seen it, but only if it
//! certainly is the noted one and nobody has used the path again.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use mycloud_crypto::cloud_notice::{
    now_secs, CloudNotice, StaleCopy, NOTED_PREFIX_LEN, NOTICE_EXTENSION,
};
use mycloud_crypto::vault_query::StaleCopyAnswer;
use mycloud_crypto::{is_longname_sidecar, is_longname_sidecar_tmp, DIRIV_FILENAME};
use parking_lot::{Condvar, Mutex, MutexGuard};
use tracing::{info, warn};

/// A copy that is newer than its note by more than this was written by somebody else. Clouds without dates show the time
/// of the upload, and their clock may differ.
const DATE_TOLERANCE_SECS: u64 = 30;

/// Where rclone keeps its copies of the raw files and its notes about them
#[derive(Debug, Clone, Copy)]
pub struct RawCache<'a> {
    pub files: &'a Path,
    pub notes: &'a Path,
}

impl RawCache<'_> {
    /// Returns true if rclone still has to upload this file.
    pub fn is_waiting(self, rel: &Path) -> io::Result<bool> {
        let note = match fs::read(self.notes.join(rel)) {
            Ok(note) => note,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        };
        let compact: Vec<u8> = note
            .into_iter()
            .filter(|byte| !byte.is_ascii_whitespace())
            .collect();
        let wanted = br#""Dirty":true"#;
        Ok(compact.windows(wanted.len()).any(|part| part == wanted))
    }

    /// The file at `rel`, or all files below it, that rclone still has to upload. They are about to be moved to `new`, or
    /// deleted for good.
    pub fn waiting_files(self, rel: &Path, new: Option<&Path>) -> Vec<StaleCopy> {
        let mut found = Vec::new();
        let mut paths = vec![rel.to_path_buf()];
        while let Some(path) = paths.pop() {
            let note = self.notes.join(&path);
            let Ok(meta) = fs::symlink_metadata(&note) else {
                continue;
            };
            if meta.is_dir() {
                let entries = fs::read_dir(&note).into_iter().flatten().flatten();
                paths.extend(entries.map(|entry| path.join(entry.file_name())));
            } else if path.file_name().is_some_and(|name| !is_internal(name))
                && self.is_waiting(&path).unwrap_or(false)
            {
                let moved_to = new.map(|new| match path.strip_prefix(rel) {
                    Ok(below) if below != Path::new("") => new.join(below),
                    Ok(_) | Err(_) => new.to_path_buf(),
                });
                found.extend(self.describe(&path, moved_to.as_deref()));
            }
        }
        found
    }

    /// Makes room for a file at `rel`, where another computer has removed a folder. rclone (v1.76) could neither read nor
    /// upload the file, because its cache still has the folder. Removes the copies of files that were uploaded, and
    /// identity files in any case, because they are worth nothing without their folder. Another file that is still waiting
    /// stays, and so do the folders above it.
    pub fn drop_removed_dir(self, rel: &Path) -> io::Result<()> {
        let mut dirs = vec![rel.to_path_buf()];
        let mut known = 0;
        // Parents come before what is in them
        while let Some(dir) = dirs.get(known).cloned() {
            known += 1;
            for entry in fs::read_dir(self.files.join(&dir))? {
                let entry = entry?;
                let path = dir.join(entry.file_name());
                if entry.file_type()?.is_dir() {
                    dirs.push(path);
                } else if self.notes.join(&path).is_file()
                    && (entry.file_name() == DIRIV_FILENAME || !self.is_waiting(&path)?)
                {
                    // The copy first: rclone ignores a note without one
                    fs::remove_file(self.files.join(&path))?;
                    fs::remove_file(self.notes.join(&path))?;
                }
            }
        }
        for dir in dirs.iter().rev() {
            for root in [self.files, self.notes] {
                match fs::remove_dir(root.join(dir)) {
                    Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                    Ok(()) | Err(_) => {}
                }
            }
        }
        Ok(())
    }

    fn describe(self, rel: &Path, moved_to: Option<&Path>) -> Option<StaleCopy> {
        let moved_to = match moved_to {
            Some(path) => Some(path.to_str()?.to_string()),
            None => None,
        };
        let file = fs::File::open(self.files.join(rel)).ok()?;
        let size = file.metadata().ok()?.len();
        Some(StaleCopy {
            path: rel.to_str()?.to_string(),
            size,
            // An empty file could be anybody's
            prefix: read_prefix(file).ok().filter(|prefix| !prefix.is_empty())?,
            noted_secs: now_secs(),
            moved_to,
        })
    }
}

/// Identity files and names of other entries are the same again when a folder is created again, so a copy of them cannot be
/// told from one that is in use.
fn is_internal(name: &OsStr) -> bool {
    let name = name.to_string_lossy();
    name.starts_with(".aksync_") || is_longname_sidecar(&name) || is_longname_sidecar_tmp(&name)
}

fn read_prefix(file: fs::File) -> io::Result<Vec<u8>> {
    let mut prefix = Vec::with_capacity(NOTED_PREFIX_LEN);
    file.take(NOTED_PREFIX_LEN as u64)
        .read_to_end(&mut prefix)?;
    Ok(prefix)
}

#[derive(Debug)]
struct Noted {
    copy: StaleCopy,
    file: PathBuf,
}

#[derive(Debug, Default)]
struct State {
    /// By raw path
    copies: BTreeMap<PathBuf, Noted>,
    /// The copy that is being removed now. Only its path is locked meanwhile, because the cloud may be slow.
    removing: Option<PathBuf>,
}

/// The notes in memory and in their directory
#[derive(Debug)]
pub struct Notices {
    dir: PathBuf,
    state: Mutex<State>,
    has_removed: Condvar,
}

impl Notices {
    pub fn open(dir: PathBuf) -> io::Result<Self> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)?;
        let mut copies = BTreeMap::new();
        for entry in fs::read_dir(&dir)? {
            let file = entry?.path();
            match CloudNotice::read(&file)? {
                Some(CloudNotice::StaleCopy(copy)) => {
                    let noted = Noted { copy, file };
                    let path = PathBuf::from(&noted.copy.path);
                    let is_newer = copies
                        .get(&path)
                        .is_none_or(|known: &Noted| known.copy.noted_secs <= noted.copy.noted_secs);
                    if is_newer {
                        copies.insert(path, noted).iter().for_each(remove_note);
                    } else {
                        remove_note(&noted);
                    }
                }
                Some(CloudNotice::Forget { .. }) => {}
                // Damaged, or left unfinished by a crash
                None => fs::remove_file(&file)?,
            }
        }
        Ok(Self {
            dir,
            state: Mutex::new(State {
                copies,
                removing: None,
            }),
            has_removed: Condvar::new(),
        })
    }

    fn write(&self, name: &str, notice: &CloudNotice) -> io::Result<PathBuf> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let file = self.dir.join(name).with_extension(NOTICE_EXTENSION);
        let tmp = self.dir.join(format!("{name}-{unique}"));
        fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?
            .write_all(notice.to_text().as_bytes())?;
        fs::rename(&tmp, &file)?;
        Ok(file)
    }

    /// The same name for the same text, so that nothing piles up if something fails again and again
    fn name_of(kind: &str, text: &str) -> String {
        let mut hasher = DefaultHasher::new();
        text.hash(&mut hasher);
        format!("{kind}-{:016x}", hasher.finish())
    }

    /// Notes files that were deleted or moved away. Best effort: without a note a copy may come back, as before.
    pub fn note_copies(&self, found: Vec<StaleCopy>) {
        for copy in found {
            let notice = CloudNotice::StaleCopy(copy.clone());
            match self.write(&Self::name_of("copy", &notice.to_text()), &notice) {
                Ok(file) => {
                    let noted = Noted { copy, file };
                    let path = PathBuf::from(&noted.copy.path);
                    let file = noted.file.clone();
                    let replaced = self.state.lock().copies.insert(path, noted);
                    replaced
                        .iter()
                        .filter(|old| old.file != file)
                        .for_each(remove_note);
                }
                Err(e) => warn!("Could not note a file that was removed during its upload: {e}"),
            }
        }
    }

    /// Asks the daemon to make rclone read these directories again.
    pub fn ask_to_forget(&self, dirs: Vec<String>) {
        let name = Self::name_of("forget", &dirs.join("\n"));
        if let Err(e) = self.write(&name, &CloudNotice::Forget { dirs }) {
            warn!("Could not note a rename that has failed: {e}");
        }
    }

    /// Waits until no copy is being removed at a path that `is_meant`.
    fn lock_paths(&self, is_meant: impl Fn(&Path) -> bool) -> MutexGuard<'_, State> {
        let mut state = self.state.lock();
        while state.removing.as_deref().is_some_and(&is_meant) {
            self.has_removed.wait(&mut state);
        }
        state
    }

    /// Must be called before anything is written to or created at `rel`: what is there then is no stale copy.
    pub fn path_is_used(&self, rel: &Path) {
        let noted = self.lock_paths(|path| path == rel).copies.remove(rel);
        noted.iter().for_each(remove_note);
    }

    /// The same for everything below `rel` as well
    pub fn tree_is_used(&self, rel: &Path) {
        let mut state = self.lock_paths(|path| path.starts_with(rel));
        state.copies.retain(|path, noted| {
            let is_used = path.starts_with(rel);
            if is_used {
                remove_note(noted);
            }
            !is_used
        });
    }

    /// Removes the copy at `rel` if it is the noted one. The daemon has made sure before that the cloud has the file at its
    /// new place.
    pub fn remove_copy(&self, raw_root: &Path, rel: &Path, cache: RawCache<'_>) -> StaleCopyAnswer {
        let copy = {
            let mut state = self.lock_paths(|_| true);
            let Some(noted) = state.copies.get(rel) else {
                return StaleCopyAnswer::Done;
            };
            let copy = noted.copy.clone();
            state.removing = Some(rel.to_path_buf());
            copy
        };
        let settled = settle(&raw_root.join(rel), rel, &copy, cache);
        let mut state = self.state.lock();
        state.removing = None;
        self.has_removed.notify_all();
        match settled {
            Ok(()) => {
                state.copies.remove(rel).iter().for_each(remove_note);
                StaleCopyAnswer::Done
            }
            // Not visible yet, or out of reach
            Err(e) => {
                tracing::debug!("A copy that a cancelled upload has left stays for now: {e}");
                StaleCopyAnswer::Later
            }
        }
    }
}

/// Deletes the copy. Does nothing if something else has taken its place.
fn settle(raw: &Path, rel: &Path, copy: &StaleCopy, cache: RawCache<'_>) -> io::Result<()> {
    if is_noted_copy(raw, copy)? && !cache.is_waiting(rel)? {
        fs::remove_file(raw)?;
        info!("Removed a copy that a cancelled upload had left in the cloud");
    }
    Ok(())
}

fn is_noted_copy(raw: &Path, copy: &StaleCopy) -> io::Result<bool> {
    let meta = fs::symlink_metadata(raw)?;
    if !meta.is_file() || meta.len() != copy.size {
        return Ok(false);
    }
    let mtime = meta
        .modified()?
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |time| time.as_secs());
    if mtime > copy.noted_secs + DATE_TOLERANCE_SECS {
        return Ok(false);
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(raw)?;
    Ok(read_prefix(file)? == copy.prefix)
}

fn remove_note(noted: &Noted) {
    if let Err(e) = fs::remove_file(&noted.file) {
        if e.kind() != io::ErrorKind::NotFound {
            warn!("Could not remove a note about the cloud: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Setup {
        base: PathBuf,
        notices: Notices,
    }

    impl Setup {
        /// A file `d/f` that rclone is uploading, was deleted here and noted; the cloud shows it all the same
        fn new(name: &str) -> Self {
            let base =
                std::env::temp_dir().join(format!("aksync_stale_{name}_{}", std::process::id()));
            let _ = fs::remove_dir_all(&base);
            for dir in ["raw/d", "files/d", "notes/d"] {
                fs::create_dir_all(base.join(dir)).unwrap();
            }
            fs::write(base.join("files/d/f"), "content").unwrap();
            fs::write(base.join("notes/d/f"), "{\n\t\"Dirty\": true\n}").unwrap();
            fs::write(base.join("raw/d/f"), "content").unwrap();
            let notices = Notices::open(base.join("notices")).unwrap();
            let setup = Self { base, notices };
            let found =
                setup.cache(|cache| cache.waiting_files(Path::new("d"), Some(Path::new("e"))));
            assert_eq!(found.len(), 1);
            assert_eq!(found[0].moved_to.as_deref(), Some("e/f"));
            setup.notices.note_copies(found);
            fs::remove_dir_all(setup.base.join("notes/d")).unwrap();
            setup
        }

        fn cache<R>(&self, ask: impl Fn(RawCache<'_>) -> R) -> R {
            let (files, notes) = (self.base.join("files"), self.base.join("notes"));
            ask(RawCache {
                files: &files,
                notes: &notes,
            })
        }

        fn remove(&self) -> StaleCopyAnswer {
            let raw = self.base.join("raw");
            self.cache(|cache| self.notices.remove_copy(&raw, Path::new("d/f"), cache))
        }

        fn note_files(&self) -> usize {
            fs::read_dir(self.base.join("notices")).unwrap().count()
        }

        fn has_copy(&self) -> bool {
            self.base.join("raw/d/f").exists()
        }
    }

    impl Drop for Setup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.base);
        }
    }

    #[test]
    fn test_noted_copy_is_removed_and_its_folder_stays() {
        let setup = Setup::new("removed");
        assert_eq!(setup.remove(), StaleCopyAnswer::Done);
        assert!(!setup.has_copy() && setup.base.join("raw/d").exists());
        assert_eq!(setup.note_files(), 0);
    }

    #[test]
    fn test_only_the_path_of_a_copy_waits_while_it_is_removed() {
        let setup = Setup::new("in_progress");
        setup.notices.state.lock().removing = Some(PathBuf::from("d/f"));
        // Would hang otherwise
        setup.notices.path_is_used(Path::new("d/other"));
        setup.notices.tree_is_used(Path::new("e"));
        std::thread::scope(|scope| {
            let user = scope.spawn(|| setup.notices.path_is_used(Path::new("d/f")));
            std::thread::sleep(std::time::Duration::from_millis(100));
            assert!(!user.is_finished());
            setup.notices.state.lock().removing = None;
            setup.notices.has_removed.notify_all();
        });
        assert_eq!(setup.note_files(), 0);
    }

    #[test]
    fn test_unfinished_and_double_notes_are_cleaned_up_at_the_start() {
        let mut setup = Setup::new("clean_up");
        let dir = setup.base.join("notices");
        fs::write(dir.join("unfinished"), "copy\n1").unwrap();
        fs::write(dir.join("old.notice"), "copy\n1\n7\nab\nd/f\n\n").unwrap();
        setup.notices = Notices::open(dir).unwrap();
        assert_eq!(setup.note_files(), 1);
        // The newer one is left, so its copy is recognized
        assert_eq!(setup.remove(), StaleCopyAnswer::Done);
        assert!(!setup.has_copy());
    }

    #[test]
    fn test_another_file_at_the_path_is_kept() {
        for (case, content) in [("size", "content!"), ("content", "CONTENT")] {
            let setup = Setup::new(case);
            fs::write(setup.base.join("raw/d/f"), content).unwrap();
            assert_eq!(setup.remove(), StaleCopyAnswer::Done, "{case}");
            assert!(setup.has_copy(), "{case}");
            assert_eq!(setup.note_files(), 0);
        }
        // The same beginning, but changed later
        let setup = Setup::new("date");
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(600);
        let file = fs::File::options()
            .write(true)
            .open(setup.base.join("raw/d/f"))
            .unwrap();
        file.set_modified(later).unwrap();
        assert_eq!(setup.remove(), StaleCopyAnswer::Done);
        assert!(setup.has_copy());
        // rclone has to upload what is there now
        let setup = Setup::new("waiting");
        fs::create_dir_all(setup.base.join("notes/d")).unwrap();
        fs::write(setup.base.join("notes/d/f"), "{\"Dirty\":true}").unwrap();
        assert_eq!(setup.remove(), StaleCopyAnswer::Done);
        assert!(setup.has_copy());
    }

    #[test]
    fn test_path_that_is_used_again_is_left_alone() {
        let setup = Setup::new("used");
        setup.notices.path_is_used(Path::new("d/other"));
        setup.notices.path_is_used(Path::new("d/f"));
        assert_eq!(
            (setup.remove(), setup.has_copy()),
            (StaleCopyAnswer::Done, true)
        );
        let setup = Setup::new("used_tree");
        setup.notices.tree_is_used(Path::new("d"));
        assert_eq!(
            (setup.remove(), setup.has_copy()),
            (StaleCopyAnswer::Done, true)
        );
        assert_eq!(setup.note_files(), 0);
    }

    #[test]
    fn test_note_outlives_a_restart_and_waits_for_the_copy() {
        let mut setup = Setup::new("restart");
        fs::remove_file(setup.base.join("raw/d/f")).unwrap();
        assert_eq!(setup.remove(), StaleCopyAnswer::Later);
        setup.notices = Notices::open(setup.base.join("notices")).unwrap();
        fs::write(setup.base.join("raw/d/f"), "content").unwrap();
        assert_eq!(setup.remove(), StaleCopyAnswer::Done);
        assert!(!setup.has_copy());
    }

    #[test]
    fn test_uploaded_and_identity_files_are_not_noted() {
        let setup = Setup::new("not_waiting");
        fs::create_dir_all(setup.base.join("notes/d")).unwrap();
        fs::write(setup.base.join("notes/d/f"), "{\"Dirty\":false}").unwrap();
        let sidecar =
            mycloud_crypto::longname_sidecar_for(&mycloud_crypto::hash_long_cipher_name("X"));
        for name in [
            mycloud_crypto::DIRIV_FILENAME,
            ".aksync_vault.json",
            &sidecar,
        ] {
            fs::write(setup.base.join("notes/d").join(name), "{\"Dirty\":true}").unwrap();
            fs::write(setup.base.join("files/d").join(name), "id").unwrap();
        }
        for path in ["d", "d/f", "none"] {
            assert!(setup
                .cache(|c| c.waiting_files(Path::new(path), None))
                .is_empty());
        }
    }
}
