//! Works through the notes of `mycloud-fuse` about the cloud (see `mycloud_crypto::cloud_notice`): lets rclone forget the
//! directories of a failed rename, and has copies removed that a cancelled upload has left behind.
//!
//! This side only finds out whether there is a copy and makes it visible. `mycloud-fuse` compares and removes it, because
//! only there nobody can use the path at the same moment.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use mycloud_crypto::cloud_notice::{now_secs, CloudNotice, StaleCopy};
use mycloud_crypto::vault_query::{self, StaleCopyAnswer};
use tracing::{info, warn};

use crate::process::RawMount;

/// Time between two looks at the notes
const POLL: Duration = Duration::from_secs(3);
const QUESTION_LIMIT: Duration = Duration::from_secs(20);
/// Directories that are asked for in one round
const MAX_DIRS: usize = 20;
/// Longest time that a sync cycle is kept waiting
const REMOVAL_LIMIT: Duration = Duration::from_secs(10);
/// The cloud may store a file some time after the upload was cancelled. Without a copy at this age there will be none.
const SETTLED_AGE: u64 = 180;
/// After this time another computer may have begun to use the copy
const MAX_AGE: u64 = 24 * 60 * 60;

pub fn notices_dir(target_vault_path: &Path) -> PathBuf {
    crate::home_sync::get_sync_state_dir(target_vault_path).join("cloud_notices")
}

/// How long to wait until the next question about a note of this age
fn next_question_after(age: u64) -> u64 {
    match age {
        0..=29 => 10,
        30..=299 => 45,
        _ => 600,
    }
}

fn parent_of(raw_path: &str) -> &str {
    raw_path.rsplit_once('/').map_or("", |(dir, _)| dir)
}

fn name_of(raw_path: &str) -> &str {
    raw_path.rsplit('/').next().unwrap_or(raw_path)
}

fn read_notices(dir: &Path) -> std::io::Result<Vec<(PathBuf, CloudNotice)>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut found = Vec::new();
    for entry in entries {
        let file = entry?.path();
        if let Some(notice) = CloudNotice::read(&file)? {
            found.push((file, notice));
        }
    }
    Ok(found)
}

/// Remembers when each note is due again
#[derive(Debug, Default)]
pub struct NoticeWorker {
    due_secs: HashMap<PathBuf, u64>,
}

impl NoticeWorker {
    /// One round. The caller has checked that the vault is open.
    pub async fn work(&mut self, target_vault_path: &Path, mount: &RawMount) {
        let dir = notices_dir(target_vault_path);
        let read = tokio::task::spawn_blocking(move || read_notices(&dir)).await;
        let notices = match read {
            Ok(Ok(notices)) => notices,
            Ok(Err(e)) => {
                warn!("Could not read the notes about the cloud: {e}");
                return;
            }
            Err(_) => return,
        };
        self.due_secs
            .retain(|file, _| notices.iter().any(|(known, _)| known == file));

        // Listing a directory while uploads of the last run are left makes rclone show wrong files
        if !mount.is_settled() {
            return;
        }
        let now = now_secs();
        let mut by_dir: BTreeMap<String, Vec<(PathBuf, StaleCopy)>> = BTreeMap::new();
        for (file, notice) in notices {
            match notice {
                CloudNotice::Forget { dirs } => {
                    if self.due_secs.get(&file).is_none_or(|due| *due <= now)
                        && !forget(mount, &file, &dirs).await
                    {
                        self.due_secs.insert(file, now + next_question_after(0));
                    }
                }
                CloudNotice::StaleCopy(copy) => {
                    if now.saturating_sub(copy.noted_secs) > MAX_AGE {
                        drop_note(target_vault_path, &file, &copy.path).await;
                    } else {
                        let dir = parent_of(&copy.path).to_string();
                        by_dir.entry(dir).or_default().push((file, copy));
                    }
                }
            }
        }
        by_dir.retain(|_, copies| {
            copies.iter().any(|(file, copy)| {
                let due = self.due_secs.get(file).copied();
                due.unwrap_or(copy.noted_secs + next_question_after(0)) <= now
            })
        });
        for (dir, copies) in by_dir.into_iter().take(MAX_DIRS) {
            if let Err(e) = self.look_at(target_vault_path, mount, &dir, copies).await {
                info!("Copies of cancelled uploads cannot be looked for now: {e}");
                return;
            }
        }
    }

    /// Settles all notes of one directory as far as possible. They belong together, because a refresh shows every copy
    /// in it to the next sync cycle. Fails if the cloud does not answer.
    async fn look_at(
        &mut self,
        target_vault_path: &Path,
        mount: &RawMount,
        dir: &str,
        copies: Vec<(PathBuf, StaleCopy)>,
    ) -> Result<(), String> {
        let now = now_secs();
        for (file, copy) in &copies {
            let age = now.saturating_sub(copy.noted_secs);
            let due = now + next_question_after(age);
            self.due_secs.insert(file.clone(), due);
        }
        let in_cloud = mount.cloud_list(dir, false, QUESTION_LIMIT).await?;
        let mut removable = Vec::new();
        let mut has_unclear = false;
        for (file, copy) in copies {
            let is_there = in_cloud
                .get(name_of(&copy.path))
                .is_some_and(|item| !item.is_dir);
            if !is_there {
                if now.saturating_sub(copy.noted_secs) >= SETTLED_AGE {
                    drop_note(target_vault_path, &file, &copy.path).await;
                }
                continue;
            }
            // Another computer may have moved the file back. Then it is missing at its new place.
            let is_same = match &copy.moved_to {
                Some(new) => {
                    mount
                        .is_same_in_cloud(&copy.path, new, QUESTION_LIMIT)
                        .await?
                }
                None => Some(true),
            };
            match is_same {
                Some(true) => removable.push((file, copy)),
                // Somebody has changed it, or that cannot be excluded
                Some(false) => drop_note(target_vault_path, &file, &copy.path).await,
                // Its upload to the new place is not finished yet
                None => has_unclear = true,
            }
        }
        if removable.is_empty() || has_unclear {
            return Ok(());
        }
        // A cycle that sees the copy for a moment would take it for a new file
        let Some(_guard) = crate::home_sync::SyncRunGuard::acquire() else {
            // Again in the next round
            for (file, _) in &removable {
                self.due_secs.remove(file);
            }
            return Ok(());
        };
        let started = tokio::time::Instant::now();
        // An old request stays until the next cycle begins, and does not concern this
        let was_cancelled = crate::home_sync::is_cancel_requested();
        mount.refresh_directory(dir).await?;
        for (_, copy) in &removable {
            let is_cancelled = !was_cancelled && crate::home_sync::is_cancel_requested();
            if is_cancelled || started.elapsed() > REMOVAL_LIMIT {
                break;
            }
            settle(target_vault_path, &copy.path, false).await;
        }
        Ok(())
    }
}

/// Returns false if it has to be tried again.
async fn forget(mount: &RawMount, file: &Path, dirs: &[String]) -> bool {
    // rclone (v1.76) keeps a directory as it is without saying so if a file in or below it is not uploaded yet
    let is_in = |file: &String| {
        let mut parts = dirs.iter();
        parts.any(|dir| dir.is_empty() || Path::new(file).starts_with(dir))
    };
    match mount.unfinished_files().await {
        Ok(files) if !files.iter().any(is_in) => {}
        Ok(_) | Err(_) => return false,
    }
    // Without a connection nothing could be listed any more afterwards
    for dir in dirs {
        if mount.refresh_directory(dir).await.is_err() {
            return false;
        }
    }
    // Without a name for the root everything is forgotten, which a cycle should not notice
    let is_all = dirs.iter().any(String::is_empty);
    let guard = is_all.then(crate::home_sync::SyncRunGuard::acquire);
    if matches!(guard, Some(None)) {
        return false;
    }
    match mount.forget_directories(dirs).await {
        Ok(()) => {
            remove_note(file);
            true
        }
        Err(e) => {
            warn!("rclone could not forget the directories of a failed rename: {e}");
            false
        }
    }
}

/// Gives up a note. Whatever is at its path stays.
async fn drop_note(target_vault_path: &Path, file: &Path, raw_path: &str) {
    if settle(target_vault_path, raw_path, true).await.is_some() {
        remove_note(file);
    }
}

fn remove_note(file: &Path) {
    match std::fs::remove_file(file) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            warn!("Could not remove a note about the cloud: {e}");
        }
        Ok(()) | Err(_) => {}
    }
}

async fn settle(
    target_vault_path: &Path,
    raw_path: &str,
    is_kept: bool,
) -> Option<StaleCopyAnswer> {
    let (vault, raw_path) = (target_vault_path.to_path_buf(), raw_path.to_string());
    let asked = tokio::task::spawn_blocking(move || {
        vault_query::settle_stale_copy(&vault, &raw_path, is_kept)
    });
    match asked.await {
        Ok(Ok(answer)) => answer,
        Ok(Err(e)) => {
            warn!("Could not settle a note about the cloud: {e}");
            None
        }
        Err(_) => None,
    }
}

/// Never ends.
pub async fn follow(state: Arc<crate::ipc::DaemonSharedState>) {
    let mut worker = NoticeWorker::default();
    loop {
        tokio::time::sleep(POLL).await;
        if !state.is_vault_open().await {
            continue;
        }
        if let Some(mount) = crate::process::RAW_MOUNT.current() {
            worker.work(&state.target_mount_path, &mount).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::fake_rc;
    use serde_json::json;
    use std::sync::Mutex;

    #[tokio::test]
    async fn test_directories_of_a_failed_rename_are_forgotten_when_that_has_an_effect() {
        let base = std::env::temp_dir().join(format!("aksync_notices_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let vault = base.join("vault");
        let dir = notices_dir(&vault);
        std::fs::create_dir_all(&dir).unwrap();
        // Still being written
        std::fs::write(dir.join("2"), "forget\nX").unwrap();

        #[derive(Default)]
        struct Cloud {
            queued: Option<&'static str>,
            is_offline: bool,
            forgotten: Vec<serde_json::Value>,
        }
        let cloud = Arc::new(Mutex::new(Cloud::default()));
        let shared = Arc::clone(&cloud);
        let addr = fake_rc::serve(move |command, params| {
            let mut cloud = shared.lock().unwrap();
            match command {
                "vfs/queue" => {
                    let queue: Vec<_> = cloud.queued.iter().collect();
                    let queue: Vec<_> = queue
                        .into_iter()
                        .map(|name| {
                            json!({ "name": name, "id": 1, "size": 1, "expiry": 0.0,
                                "tries": 0, "delay": 0.0, "uploading": false })
                        })
                        .collect();
                    json!({ "queue": queue })
                }
                "vfs/stats" => json!({ "diskCache": {
                    "uploadsInProgress": 0, "uploadsQueued": 0
                } }),
                "vfs/refresh" => {
                    let dir = params.get("dir0").and_then(|dir| dir.as_str());
                    let answer = if cloud.is_offline { "offline" } else { "OK" };
                    json!({ "result": { dir.unwrap_or_default(): answer } })
                }
                "vfs/forget" => {
                    cloud.forgotten.push(params.clone());
                    json!({ "forgotten": [] })
                }
                _ => json!({}),
            }
        })
        .await;
        let mount = fake_rc::mount(&addr);
        let _lock = crate::home_sync::TEST_SYNC_MUTEX.lock().await;
        mount.mark_settled();
        for (dirs, forgotten) in [
            (vec!["AB/CD".to_string()], json!({ "dir0": "AB/CD" })),
            // The root cannot be named, so everything is forgotten
            (vec![String::new(), "AB/CD".to_string()], json!({})),
        ] {
            let note = dir.join("1.notice");
            std::fs::write(&note, CloudNotice::Forget { dirs }.to_text()).unwrap();
            for (queued, is_offline) in [(Some("AB/CD/EF/x"), false), (None, true)] {
                cloud.lock().unwrap().queued = queued;
                cloud.lock().unwrap().is_offline = is_offline;
                NoticeWorker::default().work(&vault, &mount).await;
                assert!(cloud.lock().unwrap().forgotten.is_empty());
                assert!(note.exists());
            }
            cloud.lock().unwrap().is_offline = false;
            let mut worker = NoticeWorker::default();
            worker.work(&vault, &mount).await;
            worker.work(&vault, &mount).await;
            assert_eq!(
                std::mem::take(&mut cloud.lock().unwrap().forgotten),
                [forgotten]
            );
            assert!(!note.exists() && dir.join("2").exists());
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_questions_become_rare_and_paths_are_split() {
        assert!(next_question_after(0) < next_question_after(60));
        assert!(next_question_after(60) < next_question_after(3600));
        assert_eq!((parent_of("a/b/c"), name_of("a/b/c")), ("a/b", "c"));
        assert_eq!((parent_of("c"), name_of("c")), ("", "c"));
    }
}
