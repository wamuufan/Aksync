//! Which files are being uploaded or downloaded now, and which ones wait.
//!
//! The sync cycle knows what it still has to do, rclone knows what is on its way to the cloud. Both are merged only when
//! somebody asks, by the path of the file in the vault.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard};

use serde::{Deserialize, Serialize};

use crate::home_sync::FolderKey;

/// Longest list that is sent; `total` is always complete
pub const MAX_ITEMS: usize = 200;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum TransferState {
    Running,
    /// Being checked against the cloud right now
    Verifying,
    Waiting,
    /// The cloud has refused it at least once, and it is tried again
    Retrying,
    /// Sent, but the cloud has not been asked yet whether it has arrived
    VerificationPending,
}

impl TransferState {
    pub fn is_verification(self) -> bool {
        matches!(self, Self::VerificationPending | Self::Verifying)
    }
}

/// One file on its way
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransferItem {
    /// Path in the vault, for example `home/Documents/a.txt`
    pub path: String,
    pub state: TransferState,
    pub size_bytes: u64,
    /// How much of it is done, while it is running
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub percent: Option<u8>,
}

/// The first `MAX_ITEMS` files, running ones first, and the complete number
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransferList {
    pub total: u64,
    /// How many entries in `total` are in `VerificationPending` or `Verifying`
    #[serde(default)]
    pub verification_total: u64,
    pub items: Vec<TransferItem>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Transfers {
    pub uploads: TransferList,
    pub downloads: TransferList,
}

/// What rclone tells about one file, with its path in the vault
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CloudTransfer {
    pub path: String,
    pub is_running: bool,
    pub failures: u64,
    /// Encrypted, so a little more than the size of the file
    pub size_bytes: u64,
    pub percent: Option<u8>,
}

/// Paths relative to the synced folder, with their sizes
pub type FileSizes = BTreeMap<String, u64>;

#[derive(Debug, Default)]
struct FolderTransfers {
    uploads: FileSizes,
    /// Copied into the vault. If rclone does not have them in its queue any more, they are sent.
    unconfirmed: FileSizes,
    /// Uploaded files that `confirm_uploads` is asking the cloud about right now
    verifying: BTreeSet<String>,
    downloads: FileSizes,
    /// The download that the cycle is working on
    running: Option<String>,
}

#[derive(Debug, Default)]
struct BoardState {
    /// Changes when everything is dropped, so that a cycle of the time before cannot report any more
    generation: u64,
    folders: BTreeMap<FolderKey, FolderTransfers>,
}

/// What the sync cycles still have to do
#[derive(Debug, Default)]
pub struct TransferBoard(Mutex<BoardState>);

impl TransferBoard {
    fn lock(&self) -> MutexGuard<'_, BoardState> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Forgets everything, because the vault is locked or another one.
    pub fn clear(&self) {
        let mut state = self.lock();
        state.generation = state.generation.wrapping_add(1);
        state.folders.clear();
    }

    /// Forgets the folders that are not selected any more.
    pub fn select(&self, selection: &BTreeSet<FolderKey>) {
        self.lock().folders.retain(|key, _| selection.contains(key));
    }

    /// For a cycle that begins now
    pub fn reporter(self: &Arc<Self>) -> TransferReporter {
        TransferReporter {
            generation: self.lock().generation,
            board: Arc::clone(self),
        }
    }

    /// Merges the plans of the cycles with what rclone is doing. `uploads` are in the order of its queue.
    pub fn merge(&self, uploads: Vec<CloudTransfer>, downloads: Vec<CloudTransfer>) -> Transfers {
        let state = self.lock();
        let (mut planned_up, mut planned_down) = (Planned::new(), Planned::new());
        for (key, folder) in &state.folders {
            let in_vault = |rel_path: &String| format!("{}/{}/{rel_path}", key.scope(), key.name());
            let add = |list: &mut Planned, files: &FileSizes, state| {
                list.extend(files.iter().map(|(p, size)| (in_vault(p), (*size, state))));
            };
            add(
                &mut planned_up,
                &folder.unconfirmed,
                TransferState::VerificationPending,
            );
            for rel_path in &folder.verifying {
                if let Some((_, state)) = planned_up.get_mut(&in_vault(rel_path)) {
                    if *state == TransferState::VerificationPending {
                        *state = TransferState::Verifying;
                    }
                }
            }
            // Also those that were edited again after they were sent
            add(&mut planned_up, &folder.uploads, TransferState::Waiting);
            add(&mut planned_down, &folder.downloads, TransferState::Waiting);
            let running = folder.running.as_ref().map(in_vault);
            if let Some((_, state)) = running.and_then(|path| planned_down.get_mut(&path)) {
                *state = TransferState::Running;
            }
        }
        drop(state);
        Transfers {
            uploads: merge_list(planned_up, uploads),
            downloads: merge_list(planned_down, downloads),
        }
    }
}

/// Size and state of files by their path in the vault
type Planned = BTreeMap<String, (u64, TransferState)>;

fn merge_list(mut planned: Planned, cloud: Vec<CloudTransfer>) -> TransferList {
    let mut items = Vec::with_capacity(planned.len() + cloud.len());
    let mut seen = BTreeSet::new();
    for transfer in cloud {
        if !seen.insert(transfer.path.clone()) {
            continue;
        }
        // The size of the file itself, if a cycle knows it
        let known = planned.remove(&transfer.path);
        let size = known.map(|(size, _)| size).filter(|size| *size > 0);
        items.push(TransferItem {
            state: match transfer {
                CloudTransfer {
                    is_running: true, ..
                } => TransferState::Running,
                CloudTransfer { failures: 0, .. } => TransferState::Waiting,
                CloudTransfer { .. } => TransferState::Retrying,
            },
            size_bytes: size.unwrap_or(transfer.size_bytes),
            percent: transfer.percent.filter(|_| transfer.is_running),
            path: transfer.path,
        });
    }
    let rest = planned.into_iter();
    items.extend(rest.map(|(path, (size_bytes, state))| TransferItem {
        path,
        state,
        size_bytes,
        percent: None,
    }));
    // Stable, so the order of the queue stays
    items.sort_by_key(|item| match item.state {
        TransferState::Running => 0,
        TransferState::Waiting | TransferState::Retrying => 1,
        TransferState::Verifying => 2,
        TransferState::VerificationPending => 3,
    });
    let total = items.len() as u64;
    let verification_total = items
        .iter()
        .filter(|item| item.state.is_verification())
        .count() as u64;
    items.truncate(MAX_ITEMS);
    TransferList {
        total,
        verification_total,
        items,
    }
}

/// Reports to the board as long as the vault is the one that the cycle has begun with
#[derive(Debug, Clone)]
pub struct TransferReporter {
    board: Arc<TransferBoard>,
    generation: u64,
}

impl TransferReporter {
    fn update(&self, key: &FolderKey, change: impl FnOnce(&mut FolderTransfers)) {
        let mut state = self.board.lock();
        if state.generation == self.generation {
            change(state.folders.entry(key.clone()).or_default());
        }
    }

    /// Records what has to be done in a folder.
    pub fn plan(
        &self,
        key: &FolderKey,
        uploads: FileSizes,
        unconfirmed: FileSizes,
        downloads: FileSizes,
    ) {
        self.update(key, |folder| {
            *folder = FolderTransfers {
                uploads,
                unconfirmed,
                verifying: BTreeSet::new(),
                downloads,
                running: None,
            };
        });
    }

    /// Records what is left of the uploads at the end of a cycle.
    pub fn set_uploads(&self, key: &FolderKey, uploads: FileSizes, unconfirmed: FileSizes) {
        self.update(key, |folder| {
            folder.uploads = uploads;
            folder.unconfirmed = unconfirmed;
            folder.verifying.clear();
        });
    }

    /// Marks the given uploaded files as currently being verified against the cloud.
    pub fn set_verifying(&self, key: &FolderKey, files: BTreeSet<String>) {
        self.update(key, |folder| {
            folder.verifying = files;
        });
    }

    pub fn begin_download(&self, key: &FolderKey, rel_path: &str) {
        self.update(key, |folder| folder.running = Some(rel_path.to_string()));
    }

    /// A download that has failed goes on waiting.
    pub fn end_download(&self, key: &FolderKey, rel_path: &str, is_done: bool) {
        self.update(key, |folder| {
            folder.running = None;
            if is_done {
                folder.downloads.remove(rel_path);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sizes(files: &[(&str, u64)]) -> FileSizes {
        files.iter().map(|(p, s)| (p.to_string(), *s)).collect()
    }

    fn cloud(path: &str, is_running: bool, failures: u64) -> CloudTransfer {
        CloudTransfer {
            path: path.to_string(),
            is_running,
            failures,
            size_bytes: 999,
            percent: Some(40),
        }
    }

    fn list(list: &TransferList) -> Vec<(&str, TransferState, u64, Option<u8>)> {
        let items = list.items.iter();
        items
            .map(|i| (i.path.as_str(), i.state, i.size_bytes, i.percent))
            .collect()
    }

    #[test]
    fn uploads_of_the_cycle_and_of_the_queue_are_listed_once() {
        use TransferState::{Retrying, Running, VerificationPending, Verifying, Waiting};
        let board = Arc::new(TransferBoard::default());
        let key = FolderKey::home("Documents");
        let uploads = sizes(&[("edited", 4), ("later", 3)]);
        let unconfirmed = sizes(&[
            ("a", 1),
            ("b", 2),
            ("edited", 1),
            ("checking", 6),
            ("sent", 5),
        ]);
        let reporter = board.reporter();
        reporter.plan(&key, uploads, unconfirmed, FileSizes::new());
        reporter.set_verifying(&key, BTreeSet::from(["checking".to_string()]));
        let queue = vec![
            cloud("home/Documents/a", false, 0),
            cloud("put/directly", false, 2),
            cloud("home/Documents/b", true, 0),
            cloud("home/Documents/b", true, 0),
        ];
        let merged = board.merge(queue, Vec::new());
        assert_eq!(merged.uploads.total, 7);
        assert_eq!(merged.uploads.verification_total, 2);
        assert_eq!(
            list(&merged.uploads),
            [
                ("home/Documents/b", Running, 2, Some(40)),
                ("home/Documents/a", Waiting, 1, None),
                ("put/directly", Retrying, 999, None),
                ("home/Documents/edited", Waiting, 4, None),
                ("home/Documents/later", Waiting, 3, None),
                ("home/Documents/checking", Verifying, 6, None),
                ("home/Documents/sent", VerificationPending, 5, None),
            ]
        );
        reporter.set_verifying(&key, BTreeSet::new());
        let cleared = board.merge(Vec::new(), Vec::new());
        assert!(cleared
            .uploads
            .items
            .iter()
            .any(|i| i.path == "home/Documents/checking" && i.state == VerificationPending));
        assert_eq!(merged.downloads, TransferList::default());
    }

    #[test]
    fn a_download_leaves_the_list_when_it_is_done() {
        use TransferState::{Running, Waiting};
        let board = Arc::new(TransferBoard::default());
        let key = FolderKey::custom("Work");
        let reporter = board.reporter();
        let downloads = sizes(&[("x", 5), ("y", 6)]);
        reporter.plan(&key, FileSizes::new(), FileSizes::new(), downloads);
        reporter.begin_download(&key, "y");
        let now = board.merge(Vec::new(), Vec::new());
        let expected = [
            ("custom/Work/y", Running, 6, None),
            ("custom/Work/x", Waiting, 5, None),
        ];
        assert_eq!(list(&now.downloads), expected);
        reporter.end_download(&key, "y", true);
        reporter.begin_download(&key, "x");
        reporter.end_download(&key, "x", false);
        let now = board.merge(Vec::new(), Vec::new());
        assert_eq!(list(&now.downloads), [("custom/Work/x", Waiting, 5, None)]);
    }

    #[test]
    fn nothing_is_reported_after_the_vault_was_locked() {
        let board = Arc::new(TransferBoard::default());
        let key = FolderKey::home("Documents");
        let old = board.reporter();
        old.plan(
            &key,
            sizes(&[("secret", 1)]),
            FileSizes::new(),
            FileSizes::new(),
        );
        board.clear();
        old.set_uploads(&key, sizes(&[("secret", 1)]), FileSizes::new());
        assert_eq!(board.merge(Vec::new(), Vec::new()), Transfers::default());

        let new = board.reporter();
        new.plan(&key, sizes(&[("a", 1)]), FileSizes::new(), FileSizes::new());
        board.select(&BTreeSet::new());
        assert_eq!(board.merge(Vec::new(), Vec::new()), Transfers::default());
    }

    #[test]
    fn a_long_list_is_cut_but_counted_completely() {
        let board = Arc::new(TransferBoard::default());
        let uploads = (0..MAX_ITEMS as u64 + 50).map(|i| (format!("f{i}"), i));
        let key = FolderKey::home("Documents");
        board
            .reporter()
            .plan(&key, uploads.collect(), FileSizes::new(), FileSizes::new());
        let merged = board.merge(Vec::new(), Vec::new()).uploads;
        assert_eq!(merged.total, MAX_ITEMS as u64 + 50);
        assert_eq!(merged.items.len(), MAX_ITEMS);
    }
}
