mod stale_copies;

use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap};
use std::ffi::OsStr;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::ops::{Bound, ControlFlow};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use clap::Parser;
use fuser::{
    Config, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation, INodeNo,
    IoctlFlags, LockOwner, Mode, MountOption, OpenFlags, Owner, RenameFlags, ReplyAttr,
    ReplyCreate, ReplyData, ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyIoctl, ReplyOpen,
    ReplyStatfs, ReplyWrite, Request, SecurityContext, SessionACL, SetAttr, TimeOrNow, WriteFlags,
};
use parking_lot::RwLock;
use tracing::{error, info, warn};
use zeroize::{Zeroize, Zeroizing};

use mycloud_crypto::cloud_notice::StaleCopy;
use mycloud_crypto::vault_query::{self, PathMessage, StaleCopyAnswer, VaultQuery};
use mycloud_crypto::{
    decrypt_filename, encrypt_filename, hash_long_cipher_name, is_longname_file,
    is_longname_sidecar, is_longname_sidecar_tmp, longname_sidecar_for, longname_sidecar_tmp,
    looks_encrypted, CryptoEngine, CHUNK_DISK_SIZE_V3, CHUNK_OVERHEAD_V3, CHUNK_PLAIN_SIZE,
    DIRIV_FILENAME, FILE_ID_SIZE, HEADER_SIZE_V3, LONGNAME_SUFFIX, MAX_RAW_FILENAME_LEN,
};

use stale_copies::{Notices, RawCache};

const FUSE_ROOT_ID: u64 = INodeNo::ROOT.0;
/// How much longer than other operations deleting and renaming may take. They wait for the cloud, and rclone tries again
/// by itself when the connection is lost for a short time. Dolphin stops a whole deletion at the first error.
const CLOUD_CHANGE_FACTOR: u64 = 3;
const VAULT_META_FILENAME: &str = ".aksync_vault.json";
const DIRIV_TMP_PREFIX: &str = ".aksync_diriv.tmp.";
/// Minimum time between two looks at the identity file of a directory that holds undecryptable names.
/// Reading it can be a cloud request.
const DIR_ID_RELOAD_INTERVAL: Duration = Duration::from_secs(60);
const TRASH_DIR_NAME: &str = "Trash";
/// The identity file of a directory that is younger than this may be on its way to the cloud
const NEW_IDENTITY_AGE: Duration = Duration::from_secs(15);
/// One that is younger than this is not on its way yet: the daemon mounts rclone with `--vfs-write-back 1s`. Programs like
/// Git make and remove temporary directories all the time.
const UNSENT_IDENTITY_AGE: Duration = Duration::from_millis(500);
/// How long removing such a directory waits for it
const IDENTITY_UPLOAD_LIMIT: Duration = Duration::from_secs(5);
const TTL: Duration = Duration::from_secs(1);
const FUSE_SUPER_MAGIC: u64 = 0x65735546;
const MAX_SPARSE_EXPANSION_BYTES: u64 = 256 * 1024 * 1024; // 256 MiB sparse gap guard
/// Upper limit for a sidecar file. The longest encrypted name has less than 500 characters.
const MAX_SIDECAR_SIZE: u64 = 1024;
/// How often an operation starts again because a path has changed while it was waiting
const MAX_PATH_ATTEMPTS: usize = 16;

/// CLI arguments for mycloud-fuse
#[derive(Parser, Debug)]
#[command(
    name = "mycloud-fuse",
    version,
    about = "Files On-Demand E2EE FUSE Layer"
)]
pub struct Args {
    /// Hidden directory managed by rclone transport / VFS cache
    #[arg(long, default_value = "~/.cache/mycloud/raw_mount")]
    pub raw_path: String,

    /// User-facing decrypted FUSE mount point
    #[arg(long, default_value = "~/MyCloud")]
    pub mount_path: String,

    /// Read 32-byte cryptographic key directly from stdin (anonymous pipe)
    #[arg(long)]
    pub key_stdin: bool,

    /// Hex-encoded 32-byte cryptographic key
    #[arg(long)]
    pub key_hex: Option<String>,

    /// Passphrase for Argon2id key derivation (must be paired with --salt-base64)
    #[arg(long)]
    pub passphrase: Option<String>,

    /// Base64 encoded Argon2id salt for key derivation
    #[arg(long)]
    pub salt_base64: Option<String>,

    /// Check that raw storage has FUSE filesystem magic (disable for tmpfs/ext4 tests)
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    pub raw_fstype_check: bool,

    /// Where rclone keeps its cached copies of the files in the raw directory
    #[arg(long)]
    pub raw_cache_path: Option<PathBuf>,

    /// Where rclone keeps its notes about these copies
    #[arg(long)]
    pub raw_cache_notes_path: Option<PathBuf>,

    /// Private directory for notes to the daemon about the cloud
    #[arg(long)]
    pub notices_path: Option<PathBuf>,

    /// Timeout in seconds for any single FUSE filesystem operation before returning EIO; deleting and renaming may take
    /// three times as long
    #[arg(long, default_value_t = 60)]
    pub op_timeout_secs: u64,
}

/// Expand tilde (~) prefix to user HOME directory
fn expand_home_dir(input: &str) -> PathBuf {
    if let Some(stripped) = input.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(stripped);
        }
    } else if input == "~" {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home);
        }
    }
    PathBuf::from(input)
}

/// The paths of a sorted map or set that are `root` or below it. Paths are sorted by their components, so these
/// follow each other, and the many others need not be looked at.
fn paths_in<'a>(paths_from_root: impl Iterator<Item = &'a PathBuf>, root: &Path) -> Vec<PathBuf> {
    paths_from_root
        .take_while(|path| path.starts_with(root))
        .cloned()
        .collect()
}

/// The range of a sorted map or set that begins with `root`
fn from_path(root: &Path) -> (Bound<&Path>, Bound<&Path>) {
    (Bound::Included(root), Bound::Unbounded)
}

/// Inode tracking table maintaining two-way mapping between inodes and relative paths
pub struct InodeTable {
    pub ino_to_path: HashMap<u64, PathBuf>,
    pub path_to_ino: BTreeMap<PathBuf, u64>,
    pub next_ino: u64,
}

/// The current paths of the entry `name` in a directory that is known by its inode
struct ChildPaths {
    parent: PathBuf,
    child: PathBuf,
    /// Inode of the entry, if one was given out for its path
    child_ino: Option<u64>,
}

impl Default for InodeTable {
    fn default() -> Self {
        Self::new()
    }
}

impl InodeTable {
    pub fn new() -> Self {
        let mut ino_to_path = HashMap::new();
        let mut path_to_ino = BTreeMap::new();
        let root_path = PathBuf::new();
        ino_to_path.insert(FUSE_ROOT_ID, root_path.clone());
        path_to_ino.insert(root_path, FUSE_ROOT_ID);

        Self {
            ino_to_path,
            path_to_ino,
            next_ino: FUSE_ROOT_ID + 1,
        }
    }

    pub fn get_path(&self, ino: u64) -> Option<PathBuf> {
        self.ino_to_path.get(&ino).cloned()
    }

    fn child_paths(&self, parent: u64, name: &str) -> Option<ChildPaths> {
        let parent = self.get_path(parent)?;
        let child = parent.join(name);
        let child_ino = self.path_to_ino.get(&child).copied();
        Some(ChildPaths {
            parent,
            child,
            child_ino,
        })
    }

    pub fn get_or_insert_ino(&mut self, path: PathBuf) -> u64 {
        if let Some(&ino) = self.path_to_ino.get(&path) {
            ino
        } else {
            let ino = self.next_ino;
            self.next_ino += 1;
            self.ino_to_path.insert(ino, path.clone());
            self.path_to_ino.insert(path, ino);
            ino
        }
    }

    pub fn remove(&mut self, path: &Path) {
        for p in self.paths_in(path) {
            if let Some(ino) = self.path_to_ino.remove(&p) {
                self.ino_to_path.remove(&ino);
            }
        }
    }

    fn paths_in(&self, root: &Path) -> Vec<PathBuf> {
        let from_root = self.path_to_ino.range::<Path, _>(from_path(root));
        paths_in(from_root.map(|(path, _)| path), root)
    }

    pub fn rename(&mut self, old_path: &Path, new_path: PathBuf) {
        if old_path == new_path {
            return;
        }

        if let Some(old_target_ino) = self.path_to_ino.remove(&new_path) {
            self.ino_to_path.remove(&old_target_ino);
        }

        for old_p in self.paths_in(old_path) {
            let ino = self.path_to_ino.remove(&old_p);
            if let Some((ino, rel)) = ino.zip(old_p.strip_prefix(old_path).ok()) {
                let updated_p = if rel.as_os_str().is_empty() {
                    new_path.clone()
                } else {
                    new_path.join(rel)
                };
                if let Some(overwritten_ino) = self.path_to_ino.get(&updated_p).copied() {
                    if overwritten_ino != ino {
                        self.ino_to_path.remove(&overwritten_ino);
                    }
                }
                self.ino_to_path.insert(ino, updated_p.clone());
                self.path_to_ino.insert(updated_p, ino);
            }
        }
    }
}

/// Validates a single plaintext directory entry name against path traversal and reserved files.
fn validate_entry_name(name: &str) -> Result<(), i32> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(libc::EINVAL);
    }
    if name.len() > 255 {
        return Err(libc::ENAMETOOLONG);
    }
    if name == DIRIV_FILENAME {
        return Err(libc::EACCES);
    }
    Ok(())
}

/// Validates every component of a relative plaintext path, rejecting traversal or anchored segments.
fn validate_rel_path(rel_path: &Path) -> Result<(), i32> {
    for component in rel_path.components() {
        match component {
            std::path::Component::Normal(os_name) => {
                let plain_str = os_name.to_str().ok_or(libc::EINVAL)?;
                validate_entry_name(plain_str)?;
            }
            std::path::Component::CurDir
            | std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => return Err(libc::EINVAL),
        }
    }
    Ok(())
}

/// Opens an existing raw regular file read-only without following symlinks (`O_NOFOLLOW`).
fn open_raw_readonly(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(path)
}

/// Opens an existing raw directory read-only without following symlinks (`O_DIRECTORY | O_NOFOLLOW`).
fn open_raw_dir_readonly(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW);
    }
    opts.open(path)
}

/// Opens a raw regular file read-write (optionally creating it) without following symlinks (`O_NOFOLLOW`).
fn open_raw_readwrite(path: &Path, create: bool) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(create).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(path)
}

/// Creates or truncates a raw regular file without following symlinks (`O_NOFOLLOW`), applying optional mode.
fn open_raw_create(path: &Path, excl: bool, mode: Option<u32>) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    if excl {
        opts.create_new(true);
    } else {
        opts.create(true).truncate(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
        if let Some(m) = mode {
            opts.mode(m & 0o7777);
        }
    }
    opts.open(path)
}

/// Renames a file only if nothing exists at the new path; otherwise fails with `AlreadyExists`.
///
/// rclone does not support `RENAME_NOREPLACE` (`EINVAL`, measured with v1.76). The remaining gap between the
/// look and the rename cannot be closed there.
fn rename_to_free_path(from: &Path, to: &Path) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let c_from = std::ffi::CString::new(from.as_os_str().as_bytes())?;
        let c_to = std::ffi::CString::new(to.as_os_str().as_bytes())?;
        // SAFETY: Both pointers are valid NUL-terminated path strings that outlive the call.
        let ret = unsafe {
            libc::renameat2(
                libc::AT_FDCWD,
                c_from.as_ptr(),
                libc::AT_FDCWD,
                c_to.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if ret == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if !matches!(
            err.raw_os_error(),
            Some(libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP)
        ) {
            return Err(err);
        }
    }
    look_and_rename(from, to)
}

/// `rename_to_free_path` for file systems that cannot do it in one step.
fn look_and_rename(from: &Path, to: &Path) -> std::io::Result<()> {
    match fs::symlink_metadata(to) {
        Ok(_) => Err(std::io::ErrorKind::AlreadyExists.into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => fs::rename(from, to),
        Err(e) => Err(e),
    }
}

/// Reads the content of an identity file without following symlinks. Returns `None` if it does not exist or
/// cannot be an identity file, because it is no regular file or has another size.
fn read_dir_id_header(path: &Path) -> std::io::Result<Option<Vec<u8>>> {
    let file = match open_raw_readonly(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if !file.metadata()?.is_file() {
        return Ok(None);
    }
    let mut content = Vec::with_capacity(HEADER_SIZE_V3 + 1);
    file.take(HEADER_SIZE_V3 as u64 + 1)
        .read_to_end(&mut content)?;
    Ok((content.len() == HEADER_SIZE_V3).then_some(content))
}

/// Removes a directory if nothing but empty directories is in it. Success also means that there is no directory.
/// Never removes a file.
fn remove_empty_dirs(dir: &Path) -> std::io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => return Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            remove_empty_dirs(&entry.path())?;
        }
    }
    match fs::remove_dir(dir) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        Ok(()) | Err(_) => Ok(()),
    }
}

/// Returns true for the name under which the daemon writes a file into the vault before it renames it.
fn is_unfinished_own_copy(name: &str) -> bool {
    name.starts_with('.') && name.ends_with(".tmp") && name.contains(".aksync.")
}

/// Returns true if a raw directory holds at least one encrypted entry.
fn has_encrypted_entries(raw_dir: &Path) -> std::io::Result<bool> {
    for entry in fs::read_dir(raw_dir)? {
        if entry?.file_name().to_str().is_some_and(looks_encrypted) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The encrypted entries of a raw directory, as far as they matter for a missing identity
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EncryptedEntries {
    None,
    /// Only long names without a sidecar file. Nobody can read these, whatever the identity is.
    OnlyOrphans,
    /// At least one name that the right identity may decrypt
    Named,
}

/// Returns true if a raw entry has a long name whose sidecar file does not exist, so that its name is
/// unknown. An empty or unreadable sidecar does not count: its content may still be intact in the cloud.
fn is_orphan(raw_dir: &Path, raw_name: &str) -> bool {
    is_longname_file(raw_name)
        && fs::symlink_metadata(raw_dir.join(longname_sidecar_for(raw_name)))
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
}

fn encrypted_entries(raw_dir: &Path) -> std::io::Result<EncryptedEntries> {
    let mut long_names = Vec::new();
    for entry in fs::read_dir(raw_dir)? {
        let Ok(name) = entry?.file_name().into_string() else {
            continue;
        };
        if is_longname_file(&name) {
            long_names.push(name);
        } else if looks_encrypted(&name) {
            return Ok(EncryptedEntries::Named);
        }
    }
    Ok(if long_names.is_empty() {
        EncryptedEntries::None
    } else if long_names.iter().all(|name| is_orphan(raw_dir, name)) {
        EncryptedEntries::OnlyOrphans
    } else {
        EncryptedEntries::Named
    })
}

/// Translate I/O error to appropriate errno, preserving ENOENT and ELOOP cleanly.
fn io_err_to_errno(err: &std::io::Error) -> i32 {
    match err.kind() {
        std::io::ErrorKind::NotFound => libc::ENOENT,
        std::io::ErrorKind::PermissionDenied => libc::EACCES,
        std::io::ErrorKind::AlreadyExists => libc::EEXIST,
        _ => {
            if let Some(code) = err.raw_os_error() {
                if code == libc::ENOENT {
                    return libc::ENOENT;
                }
                if code == libc::ELOOP {
                    return libc::ELOOP;
                }
                if code == libc::ENOTCONN || code == libc::ECONNRESET || code == libc::EIO {
                    return libc::EIO;
                }
                return code;
            }
            if err.kind() == std::io::ErrorKind::InvalidInput {
                return libc::EINVAL;
            }
            libc::EIO
        }
    }
}

/// Common trait for fuser reply structures allowing unified error completion
pub trait ReplyError: Send + 'static {
    fn fail(self, err: i32);
}

macro_rules! impl_reply_error {
    ($($reply:ty),+ $(,)?) => {
        $(impl ReplyError for $reply {
            fn fail(self, err: i32) {
                self.error(Errno::from_i32(err));
            }
        })+
    };
}

impl_reply_error!(
    ReplyEntry,
    ReplyAttr,
    ReplyData,
    ReplyWrite,
    ReplyOpen,
    ReplyCreate,
    ReplyEmpty,
    ReplyDirectory,
    ReplyStatfs,
    ReplyIoctl,
);

/// Converts an optional TimeOrNow value into a libc::timespec for utimensat
fn time_or_now_to_timespec(t: Option<TimeOrNow>) -> libc::timespec {
    match t {
        Some(TimeOrNow::SpecificTime(st)) => match st.duration_since(UNIX_EPOCH) {
            Ok(d) => libc::timespec {
                tv_sec: d.as_secs() as libc::time_t,
                tv_nsec: d.subsec_nanos() as libc::c_long,
            },
            Err(e) => {
                let d = e.duration();
                libc::timespec {
                    tv_sec: -(d.as_secs() as libc::time_t)
                        - if d.subsec_nanos() > 0 { 1 } else { 0 },
                    tv_nsec: if d.subsec_nanos() > 0 {
                        1_000_000_000 - d.subsec_nanos() as libc::c_long
                    } else {
                        0
                    },
                }
            }
        },
        Some(TimeOrNow::Now) => libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_NOW,
        },
        None => libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        },
    }
}

/// Reply guard holding a single Reply instance across worker threads and deadline timers
pub struct ReplyGuard<R: ReplyError> {
    cell: Arc<parking_lot::Mutex<Option<R>>>,
    completed: Arc<AtomicBool>,
}

impl<R: ReplyError> ReplyGuard<R> {
    pub fn new(reply: R) -> (Self, Arc<parking_lot::Mutex<Option<R>>>) {
        let cell = Arc::new(parking_lot::Mutex::new(Some(reply)));
        let completed = Arc::new(AtomicBool::new(false));
        (
            Self {
                cell: cell.clone(),
                completed,
            },
            cell,
        )
    }

    pub fn completed_flag(&self) -> Arc<AtomicBool> {
        self.completed.clone()
    }

    pub fn take(&self) -> Option<R> {
        self.completed.store(true, Ordering::Release);
        self.cell.lock().take()
    }
}

impl<R: ReplyError> Drop for ReplyGuard<R> {
    fn drop(&mut self) {
        self.completed.store(true, Ordering::Release);
        if let Some(r) = self.cell.lock().take() {
            r.fail(libc::EIO);
        }
    }
}

type TimeoutCallback = Box<dyn FnOnce() + Send + 'static>;

struct ScheduledTimeout {
    deadline: Instant,
    completed: Arc<AtomicBool>,
    callback: TimeoutCallback,
}

impl PartialEq for ScheduledTimeout {
    fn eq(&self, other: &Self) -> bool {
        self.deadline == other.deadline
    }
}

impl Eq for ScheduledTimeout {}

impl PartialOrd for ScheduledTimeout {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ScheduledTimeout {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        other.deadline.cmp(&self.deadline)
    }
}

pub struct TimeoutScheduler {
    sender: crossbeam_channel::Sender<ScheduledTimeout>,
    stop: Arc<AtomicBool>,
}

impl Default for TimeoutScheduler {
    fn default() -> Self {
        Self::new()
    }
}

impl TimeoutScheduler {
    pub fn new() -> Self {
        let (tx, rx) = crossbeam_channel::unbounded::<ScheduledTimeout>();
        let stop = Arc::new(AtomicBool::new(false));
        let s_clone = stop.clone();

        std::thread::Builder::new()
            .name("fuse-timeout-scheduler".to_string())
            .spawn(move || {
                let mut heap: BinaryHeap<ScheduledTimeout> = BinaryHeap::new();

                while !s_clone.load(Ordering::Relaxed) {
                    let now = Instant::now();

                    while let Some(item) = heap.peek() {
                        if !item.completed.load(Ordering::Acquire) && item.deadline > now {
                            break;
                        }
                        if let Some(item) = heap.pop() {
                            if !item.completed.load(Ordering::Acquire) && item.deadline <= now {
                                (item.callback)();
                            }
                        }
                    }

                    if heap.len() > 1024 {
                        let remaining: Vec<ScheduledTimeout> = heap
                            .drain()
                            .filter(|item| !item.completed.load(Ordering::Acquire))
                            .collect();
                        heap.extend(remaining);
                    }

                    let timeout = if let Some(item) = heap.peek() {
                        item.deadline.saturating_duration_since(now)
                    } else {
                        Duration::from_millis(100)
                    };

                    match rx.recv_timeout(timeout) {
                        Ok(new_item) => {
                            if !new_item.completed.load(Ordering::Acquire) {
                                heap.push(new_item);
                            }
                        }
                        Err(crossbeam_channel::RecvTimeoutError::Timeout) => {}
                        Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
                    }
                }
            })
            .expect("failed to spawn timeout scheduler thread");

        Self { sender: tx, stop }
    }

    pub fn schedule<F>(&self, deadline: Instant, completed: Arc<AtomicBool>, callback: F)
    where
        F: FnOnce() + Send + 'static,
    {
        let _ = self.sender.send(ScheduledTimeout {
            deadline,
            completed,
            callback: Box::new(callback),
        });
    }
}

impl Drop for TimeoutScheduler {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// Circuit breaker continuously checking health of raw underlying storage
#[derive(Clone)]
pub struct RawMountHealth {
    healthy: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
}

impl RawMountHealth {
    pub fn new(raw_root: PathBuf, check_fstype: bool) -> Self {
        let in_flight = Arc::new(AtomicBool::new(false));
        let initial_healthy = Self::probe(&raw_root, check_fstype, &in_flight);
        let healthy = Arc::new(AtomicBool::new(initial_healthy));
        let stop = Arc::new(AtomicBool::new(false));

        let h_clone = healthy.clone();
        let s_clone = stop.clone();
        let path = raw_root;

        std::thread::Builder::new()
            .name("raw-health-monitor".to_string())
            .spawn(move || {
                while !s_clone.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_secs(2));
                    if s_clone.load(Ordering::Relaxed) {
                        break;
                    }
                    let is_healthy = Self::probe(&path, check_fstype, &in_flight);
                    h_clone.store(is_healthy, Ordering::SeqCst);
                }
            })
            .expect("failed to spawn raw mount health monitor");

        Self { healthy, stop }
    }

    pub fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::SeqCst)
    }

    fn probe(path: &Path, check_fstype: bool, in_flight: &Arc<AtomicBool>) -> bool {
        if in_flight
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            warn!(
                "Previous statfs probe still in flight on {:?}, skipping duplicate spawn",
                path
            );
            return false;
        }

        let c_path = match std::ffi::CString::new(path.as_os_str().as_bytes()) {
            Ok(c) => c,
            Err(_) => {
                in_flight.store(false, Ordering::SeqCst);
                return false;
            }
        };

        let (tx, rx) = crossbeam_channel::bounded(1);
        let in_flight_worker = in_flight.clone();

        if std::thread::Builder::new()
            .name("raw-health-probe".to_string())
            .spawn(move || {
                let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
                // SAFETY: `c_path` is a valid NUL-terminated path string and `stat` is a valid mutable `libc::statfs` buffer.
                let ret = unsafe { libc::statfs(c_path.as_ptr(), &mut stat) };
                let ok = if ret == 0 {
                    if check_fstype {
                        (stat.f_type as u64) == FUSE_SUPER_MAGIC
                    } else {
                        true
                    }
                } else {
                    false
                };
                in_flight_worker.store(false, Ordering::SeqCst);
                let _ = tx.send(ok);
            })
            .is_err()
        {
            in_flight.store(false, Ordering::SeqCst);
            return false;
        }

        match rx.recv_timeout(Duration::from_secs(3)) {
            Ok(healthy) => healthy,
            Err(_) => {
                warn!("statfs probe timed out after 3s on {:?}", path);
                false
            }
        }
    }
}

impl Drop for RawMountHealth {
    fn drop(&mut self) {
        if Arc::strong_count(&self.stop) <= 2 {
            self.stop.store(true, Ordering::Relaxed);
        }
    }
}

/// Open file handle table mapping fh -> open File
pub struct HandleTable {
    next_fh: AtomicU64,
    handles: RwLock<HashMap<u64, Arc<parking_lot::Mutex<File>>>>,
}

impl Default for HandleTable {
    fn default() -> Self {
        Self::new()
    }
}

impl HandleTable {
    pub fn new() -> Self {
        Self {
            next_fh: AtomicU64::new(1),
            handles: RwLock::new(HashMap::new()),
        }
    }

    pub fn insert(&self, file: File) -> u64 {
        let fh = self.next_fh.fetch_add(1, Ordering::SeqCst);
        self.handles
            .write()
            .insert(fh, Arc::new(parking_lot::Mutex::new(file)));
        fh
    }

    pub fn get(&self, fh: u64) -> Option<Arc<parking_lot::Mutex<File>>> {
        self.handles.read().get(&fh).cloned()
    }

    pub fn remove(&self, fh: u64) -> Option<Arc<parking_lot::Mutex<File>>> {
        self.handles.write().remove(&fh)
    }
}

/// Entries of one directory listing (`.` and `..` included), in the order they are reported.
type DirListing = Arc<Vec<(u64, FileType, String)>>;

/// Open directory handles, each with the listing captured by its first `readdir`.
///
/// The kernel fetches a large directory in several calls and resumes by offset. Listing the directory
/// again for every call would shift the offsets whenever an entry is created or removed in between, so
/// a program that deletes while listing (`rm -r` style) would skip entries.
#[derive(Default)]
pub struct DirHandleTable {
    last_fh: AtomicU64,
    listings: RwLock<HashMap<u64, Option<DirListing>>>,
}

impl DirHandleTable {
    pub fn open(&self) -> u64 {
        let fh = self.last_fh.fetch_add(1, Ordering::SeqCst) + 1;
        self.listings.write().insert(fh, None);
        fh
    }

    fn get(&self, fh: u64) -> Option<DirListing> {
        self.listings.read().get(&fh).cloned().flatten()
    }

    /// Remembers a listing, unless the handle was closed in the meantime.
    fn store(&self, fh: u64, listing: &DirListing) {
        if let Some(slot) = self.listings.write().get_mut(&fh) {
            *slot = Some(listing.clone());
        }
    }

    pub fn close(&self, fh: u64) {
        self.listings.write().remove(&fh);
    }
}

/// Inode-level mutex table serializing write/truncate/namespace mutations and preventing deadlocks
pub struct InodeLocks {
    locks: parking_lot::Mutex<HashMap<u64, Arc<parking_lot::Mutex<()>>>>,
}

impl Default for InodeLocks {
    fn default() -> Self {
        Self::new()
    }
}

impl InodeLocks {
    pub fn new() -> Self {
        Self {
            locks: parking_lot::Mutex::new(HashMap::new()),
        }
    }

    pub fn with_locks<R>(&self, inos: &[u64], f: impl FnOnce() -> R) -> R {
        let mut sorted = inos.to_vec();
        sorted.sort_unstable();
        sorted.dedup();

        let arcs: Vec<Arc<parking_lot::Mutex<()>>> = {
            let mut map = self.locks.lock();
            sorted
                .iter()
                .map(|&ino| {
                    map.entry(ino)
                        .or_insert_with(|| Arc::new(parking_lot::Mutex::new(())))
                        .clone()
                })
                .collect()
        };

        let result = {
            let _guards: Vec<_> = arcs.iter().map(|a| a.lock()).collect();
            f()
        };

        {
            let mut map = self.locks.lock();
            for (ino, arc) in sorted.into_iter().zip(arcs) {
                if Arc::strong_count(&arc) == 2
                    && map
                        .get(&ino)
                        .is_some_and(|existing| Arc::ptr_eq(existing, &arc))
                {
                    map.remove(&ino);
                }
            }
        }

        result
    }
}

type Job = Box<dyn FnOnce() + Send + 'static>;

/// Errors returned when dispatching a task to the worker pool
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchError {
    QueueFull,
    Disconnected,
}

/// Fixed-size worker pool executing FUSE operations
pub struct WorkerPool {
    sender: crossbeam_channel::Sender<Job>,
    _threads: Vec<std::thread::JoinHandle<()>>,
}

impl WorkerPool {
    pub fn new(num_threads: usize, queue_size: usize) -> Self {
        let (tx, rx) = crossbeam_channel::bounded::<Job>(queue_size);
        let mut threads = Vec::with_capacity(num_threads);

        for i in 0..num_threads {
            let rx = rx.clone();
            let handle = std::thread::Builder::new()
                .name(format!("fuse-worker-{}", i))
                .spawn(move || {
                    while let Ok(job) = rx.recv() {
                        job();
                    }
                })
                .expect("failed to spawn worker thread");
            threads.push(handle);
        }

        Self {
            sender: tx,
            _threads: threads,
        }
    }

    pub fn try_dispatch<F>(&self, job: F) -> Result<(), DispatchError>
    where
        F: FnOnce() + Send + 'static,
    {
        self.sender
            .send_timeout(Box::new(job), Duration::from_secs(5))
            .map_err(|e| match e {
                crossbeam_channel::SendTimeoutError::Timeout(_) => {
                    warn!("FUSE worker pool queue is full (timed out after 5s)! Rejecting operation with EIO");
                    DispatchError::QueueFull
                }
                crossbeam_channel::SendTimeoutError::Disconnected(_) => {
                    error!("FUSE worker pool is disconnected!");
                    DispatchError::Disconnected
                }
            })
    }
}

/// What the identity file of a directory holds
enum DirIdFile {
    Valid([u8; FILE_ID_SIZE]),
    Missing,
    /// Empty or shorter than a header. rclone also shows a file like this whose upload was lost.
    Truncated,
    /// As long as a header, but not one that was written with the key of this vault
    Damaged,
}

impl DirIdFile {
    /// What is wrong with a file that is there but tells no identity
    fn defect(&self) -> Option<&'static str> {
        match self {
            Self::Valid(_) | Self::Missing => None,
            Self::Truncated => Some("empty or too short"),
            Self::Damaged => Some("damaged"),
        }
    }
}

/// Whether a cached directory identity may be used as it is
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirIdCache {
    Trust,
    /// Another device may have replaced the directory: read the identity file again
    Verify,
}

/// Whether an operation has created the sidecar file of an entry
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SidecarWrite {
    Created,
    /// It existed already, or the name is short and needs none
    Unchanged,
}

/// A directory whose last listing held names that could not be decrypted
struct UndecryptableNames {
    count: u32,
    /// When its identity file was last read because of these names, if it was
    reloaded_at: Option<Instant>,
}

/// Decrypted entries of a raw directory
struct RawListing {
    entries: Vec<(FileType, String)>,
    /// Encrypted names that belong to this directory identity
    decrypted: usize,
    /// Encrypted names that do not, orphans included
    undecryptable: usize,
    /// Long names without a sidecar file (see `is_orphan`)
    orphans: usize,
}

impl RawListing {
    /// Returns true if there are undecryptable names that another identity might decrypt.
    fn has_foreign_names(&self) -> bool {
        self.undecryptable > self.orphans
    }
}

/// An existing vault directory
#[derive(Debug, PartialEq, Eq)]
struct VaultDir {
    rel: PathBuf,
    raw: PathBuf,
}

pub struct FsInner {
    pub engine: CryptoEngine,
    pub raw_root: PathBuf,
    /// Where rclone keeps its cached copies of the raw files; empty if that is not known
    raw_cache: std::sync::OnceLock<PathBuf>,
    /// Where rclone keeps its notes about these copies; empty if that is not known
    raw_cache_notes: std::sync::OnceLock<PathBuf>,
    notices: std::sync::OnceLock<Notices>,
    pub inodes: Arc<RwLock<InodeTable>>,
    pub health: RawMountHealth,
    pub handles: HandleTable,
    pub dir_handles: DirHandleTable,
    pub inode_locks: InodeLocks,
    pub diriv_create_lock: parking_lot::Mutex<()>,
    pub trash_lock: parking_lot::Mutex<()>,
    pub worker_pool: WorkerPool,
    pub timeout_scheduler: TimeoutScheduler,
    pub op_timeout_secs: u64,
    pub dir_ids: RwLock<BTreeMap<PathBuf, String>>,
    /// Directories in `dir_ids` whose identity was derived because their identity file has no content
    memory_only_dir_ids: RwLock<BTreeSet<PathBuf>>,
    /// Directories whose defective identity file is in the log already, with their raw path
    noted_id_files: parking_lot::Mutex<BTreeMap<PathBuf, PathBuf>>,
    /// Identities that are known to fit: a name in the directory decrypted with it in the last listing, or
    /// this process has created an entry with it since. While a directory is empty, nothing would show that
    /// another device has replaced it.
    proven_dir_ids: RwLock<BTreeMap<PathBuf, String>>,
    undecryptable: parking_lot::Mutex<BTreeMap<PathBuf, UndecryptableNames>>,
    /// Held for reading by every running operation, and for writing at the end of this process
    running: RwLock<()>,
}

impl FsInner {
    /// Lets rclone compare its cached copy of a raw file with the cloud, before the file gets another name.
    ///
    /// If another computer has changed the file, rclone throws the old copy away when the file is opened. But if the
    /// file is renamed before that, rclone takes the old copy for the new version (`Item.rename` in its source,
    /// v1.76), and the file has a wrong content or cannot be decrypted for as long as the copy is there.
    fn check_cached_copy(&self, raw_file: &Path) {
        let cached = self
            .raw_cache
            .get()
            .zip(raw_file.strip_prefix(&self.raw_root).ok());
        if let Some((cache, rel)) = cached {
            // Without a copy the read would only cost time
            if !fs::symlink_metadata(cache.join(rel)).is_ok_and(|meta| meta.is_file()) {
                return;
            }
        }
        let read = fs::File::open(raw_file).and_then(|mut file| file.read(&mut [0; 1]));
        if let Err(e) = read {
            // The old copy is gone all the same
            tracing::debug!("Could not read a raw file before it is renamed: {e}");
        }
    }

    /// Lets the running operations finish and starts no more. A write that is cut off in the middle would leave a
    /// chunk that cannot be decrypted. Returns `None` if they need longer than `limit`; the operations that wait
    /// for the returned guard never run.
    fn finish_operations(&self, limit: Duration) -> Option<impl Drop + '_> {
        self.running.try_write_for(limit)
    }

    pub fn dispatch<R, F>(self: &Arc<Self>, reply: R, op: F)
    where
        R: ReplyError,
        F: FnOnce(ReplyGuard<R>, Arc<FsInner>) + Send + 'static,
    {
        self.dispatch_within(self.op_timeout_secs, reply, op);
    }

    /// For operations that change something in the cloud before they return
    fn dispatch_cloud_change<R, F>(self: &Arc<Self>, reply: R, op: F)
    where
        R: ReplyError,
        F: FnOnce(ReplyGuard<R>, Arc<FsInner>) + Send + 'static,
    {
        let limit = self.op_timeout_secs.saturating_mul(CLOUD_CHANGE_FACTOR);
        self.dispatch_within(limit, reply, op);
    }

    fn dispatch_within<R, F>(self: &Arc<Self>, timeout_secs: u64, reply: R, op: F)
    where
        R: ReplyError,
        F: FnOnce(ReplyGuard<R>, Arc<FsInner>) + Send + 'static,
    {
        if !self.health.is_healthy() {
            reply.fail(libc::EIO);
            return;
        }

        let (guard, cell) = ReplyGuard::new(reply);
        let completed = guard.completed_flag();
        let deadline = Instant::now() + Duration::from_secs(timeout_secs);

        let cell_clone = cell.clone();
        let completed_clone = completed.clone();
        self.timeout_scheduler
            .schedule(deadline, completed.clone(), move || {
                completed_clone.store(true, Ordering::Release);
                if let Some(r) = cell_clone.lock().take() {
                    warn!(
                        "FUSE operation timed out after {}s, returning EIO",
                        timeout_secs
                    );
                    r.fail(libc::EIO);
                }
            });

        let inner_clone = self.clone();
        if self
            .worker_pool
            .try_dispatch(move || {
                let inner = Arc::clone(&inner_clone);
                let _running = inner.running.read();
                op(guard, inner_clone);
            })
            .is_err()
        {
            completed.store(true, Ordering::Release);
            if let Some(r) = cell.lock().take() {
                r.fail(libc::EIO);
            }
        }
    }

    /// Runs `op` with the paths that `resolve` returns, while the inodes that it returns are locked.
    ///
    /// Waiting for the locks can take long enough for a directory to be renamed and another one to be created
    /// under its old name. So the paths are read again once the locks are held; if they need other locks,
    /// everything starts again.
    fn with_locked_paths<P, R>(
        &self,
        resolve: impl Fn(&InodeTable) -> Option<(P, Vec<u64>)>,
        op: impl Fn(&P) -> Result<R, i32>,
    ) -> Result<R, i32> {
        let resolve_now = || resolve(&self.inodes.read()).ok_or(libc::ENOENT);
        let (_, mut locked) = resolve_now()?;
        for _ in 0..MAX_PATH_ATTEMPTS {
            let attempt = self.inode_locks.with_locks(&locked, || {
                let (paths, needed) = resolve_now()?;
                if needed.iter().all(|ino| locked.contains(ino)) {
                    op(&paths).map(ControlFlow::Break)
                } else {
                    Ok(ControlFlow::Continue(needed))
                }
            })?;
            match attempt {
                ControlFlow::Break(result) => return Ok(result),
                ControlFlow::Continue(needed) => locked = needed,
            }
        }
        warn!("Giving up: the paths of an operation kept changing while it waited for its locks");
        Err(libc::EBUSY)
    }

    /// `with_locked_paths` for an entry, with the lock of its parent directory.
    fn with_parent_locked<R>(
        &self,
        parent: u64,
        name: &str,
        op: impl Fn(&ChildPaths) -> Result<R, i32>,
    ) -> Result<R, i32> {
        self.with_locked_paths(
            |inodes| Some((inodes.child_paths(parent, name)?, vec![parent])),
            op,
        )
    }

    /// `with_locked_paths` for an entry, with the locks of its parent directory and of itself.
    fn with_child_locked<R>(
        &self,
        parent: u64,
        name: &str,
        op: impl Fn(&ChildPaths) -> Result<R, i32>,
    ) -> Result<R, i32> {
        let resolve = |inodes: &InodeTable| {
            let paths = inodes.child_paths(parent, name)?;
            let mut inos = vec![parent];
            inos.extend(paths.child_ino);
            Some((paths, inos))
        };
        self.with_locked_paths(resolve, op)
    }

    /// Runs `op` with the path of an inode, and again if the path was changed by a rename meanwhile. For
    /// operations that hold no lock which keeps the parent directory in place.
    fn with_current_path<R>(
        &self,
        ino: u64,
        op: impl Fn(&Path) -> Result<R, i32>,
    ) -> Result<R, i32> {
        for _ in 0..MAX_PATH_ATTEMPTS {
            let path = self.inodes.read().get_path(ino).ok_or(libc::ENOENT)?;
            let result = op(&path);
            // An entry that was deleted meanwhile is still the right one
            let is_moved = self
                .inodes
                .read()
                .get_path(ino)
                .is_some_and(|now| now != path);
            if !is_moved {
                return result;
            }
        }
        warn!("Giving up: the path of inode {ino} kept changing");
        Err(libc::EBUSY)
    }

    /// Forgets everything cached about `root` and the directories below it.
    fn forget_dirs_in(&self, root: &Path) {
        self.forget_dirs(root, |_| true);
    }

    /// Forgets everything cached about those directories in `root` (which is one of them) for which `is_gone` is true.
    fn forget_dirs(&self, root: &Path, is_gone: impl Fn(&Path) -> bool) {
        fn forget<V>(
            dirs: &mut BTreeMap<PathBuf, V>,
            root: &Path,
            is_gone: impl Fn(&Path) -> bool,
        ) {
            let from_root = dirs.range::<Path, _>(from_path(root));
            for dir in paths_in(from_root.map(|(dir, _)| dir), root) {
                if is_gone(&dir) {
                    dirs.remove(&dir);
                }
            }
        }
        forget(&mut self.dir_ids.write(), root, &is_gone);
        forget(&mut self.proven_dir_ids.write(), root, &is_gone);
        forget(&mut self.undecryptable.lock(), root, &is_gone);
        let mut memory_only = self.memory_only_dir_ids.write();
        for dir in paths_in(memory_only.range::<Path, _>(from_path(root)), root) {
            if is_gone(&dir) {
                memory_only.remove(&dir);
            }
        }
    }

    /// Keeps the cached identities of a renamed directory and the directories below it.
    fn move_dir_ids(&self, old: &Path, new: &Path) {
        let renamed = |dir: &Path| dir.strip_prefix(old).ok().map(|rest| new.join(rest));
        self.forget_dirs_in(new);
        {
            let mut dir_ids = self.dir_ids.write();
            let moved: Vec<(PathBuf, String)> = dir_ids
                .range::<Path, _>(from_path(old))
                .take_while(|(dir, _)| dir.starts_with(old))
                .filter_map(|(dir, id)| Some((renamed(dir)?, id.clone())))
                .collect();
            dir_ids.extend(moved);
        }
        {
            let mut memory_only = self.memory_only_dir_ids.write();
            let below = paths_in(memory_only.range::<Path, _>(from_path(old)), old);
            let moved: Vec<PathBuf> = below.iter().filter_map(|dir| renamed(dir)).collect();
            memory_only.extend(moved);
        }
        self.forget_dirs_in(old);
    }

    /// Caches the identity of a directory. If it replaces another one, the directories below are read again.
    fn remember_dir_id(&self, rel_dir: &Path, id: &str, is_on_disk: bool) {
        let previous = self
            .dir_ids
            .write()
            .insert(rel_dir.to_path_buf(), id.to_string());
        if previous.is_some_and(|previous| previous != id) {
            self.forget_dirs(rel_dir, |dir| dir != rel_dir);
        }
        let mut memory_only = self.memory_only_dir_ids.write();
        if is_on_disk {
            memory_only.remove(rel_dir);
        } else {
            memory_only.insert(rel_dir.to_path_buf());
        }
    }

    /// Returns the cached identity, unless the caller wants it on disk and it is only in memory.
    fn cached_dir_id(&self, rel_dir: &Path, needed_on_disk: bool) -> Option<String> {
        if needed_on_disk && self.memory_only_dir_ids.read().contains(rel_dir) {
            return None;
        }
        self.dir_ids.read().get(rel_dir).cloned()
    }

    /// Returns the identity under which a new entry of a directory is created. Until it is proven, the
    /// identity file is read again: names written with an outdated identity would be unreadable everywhere.
    fn confirm_dir_id(&self, rel_dir: &Path) -> Result<String, i32> {
        if let Some(id) = self.dir_ids.read().get(rel_dir) {
            let is_file_checked = !self.memory_only_dir_ids.read().contains(rel_dir);
            if is_file_checked && self.proven_dir_ids.read().get(rel_dir) == Some(id) {
                return Ok(id.clone());
            }
        }
        let raw_dir = self.to_raw_path_for_write(rel_dir)?;
        let id = self.load_dir_id(&raw_dir, rel_dir, true, DirIdCache::Verify)?;

        // With the identity file of another directory, a new name would be the only readable one here, and it would be
        // lost when the right file comes back
        let entries = encrypted_entries(&raw_dir).map_err(|e| io_err_to_errno(&e))?;
        if matches!(entries, EncryptedEntries::Named) && !self.any_name_decrypts(&raw_dir, &id)? {
            error!("No name in {raw_dir:?} belongs to its {DIRIV_FILENAME}; refusing to add another one");
            return Err(libc::EIO);
        }
        Ok(id)
    }

    /// Records that the entry `raw_entry` exists in a directory under this identity.
    fn prove_dir_id(&self, rel_dir: &Path, id: &str, raw_entry: &Path) {
        // A few names are never encrypted and prove nothing
        let is_encrypted = raw_entry
            .file_name()
            .and_then(OsStr::to_str)
            .is_some_and(looks_encrypted);
        if is_encrypted {
            self.proven_dir_ids
                .write()
                .insert(rel_dir.to_path_buf(), id.to_string());
        }
    }

    fn read_dir_id_file(&self, raw_dir: &Path) -> Result<DirIdFile, i32> {
        let mut file = match open_raw_readonly(&raw_dir.join(DIRIV_FILENAME)) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(DirIdFile::Missing),
            Err(e) => {
                error!("I/O error opening {DIRIV_FILENAME} in {raw_dir:?}: {e}");
                return Err(io_err_to_errno(&e));
            }
        };
        let mut hdr = [0u8; HEADER_SIZE_V3];
        match file.read_exact(&mut hdr) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Ok(DirIdFile::Truncated)
            }
            Err(e) => {
                error!("Failed to read {DIRIV_FILENAME} in {raw_dir:?}: {e}");
                return Err(libc::EIO);
            }
        }
        match self.engine.verify_v3_header(&hdr) {
            Ok(id) => Ok(DirIdFile::Valid(id)),
            Err(_) => Ok(DirIdFile::Damaged),
        }
    }

    /// Records in the log that a directory is used although its identity file is defective, once per directory. The
    /// file itself stays as it is.
    fn note_defective_id_file(&self, raw_dir: &Path, rel_dir: &Path, defect: &str) {
        if self
            .noted_id_files
            .lock()
            .insert(rel_dir.to_path_buf(), raw_dir.to_path_buf())
            .is_none_or(|noted| noted != raw_dir)
        {
            warn!(
                "The identity file of the vault folder {rel_dir:?} is {defect} ({:?}). The names in the folder prove its \
                 identity, so it is used without the file, which is left as it is",
                raw_dir.join(DIRIV_FILENAME)
            );
        }
    }

    /// Computes the identity a new directory gets here, or `None` for the vault root, whose identity is
    /// random. Must not be called while `diriv_create_lock` is held, because it may read the parent's identity.
    fn derived_dir_id(
        &self,
        raw_dir: &Path,
        rel_dir: &Path,
    ) -> Result<Option<[u8; FILE_ID_SIZE]>, i32> {
        let (Some(rel_parent), Some(name)) = (rel_dir.parent(), rel_dir.file_name()) else {
            return Ok(None);
        };
        let name = name.to_str().ok_or(libc::EINVAL)?;
        let raw_parent = raw_dir.parent().ok_or(libc::EINVAL)?;
        let parent_hex = self.get_or_create_dir_id(raw_parent, rel_parent, false)?;
        let mut parent_id = [0u8; FILE_ID_SIZE];
        hex::decode_to_slice(&parent_hex, &mut parent_id).map_err(|_| libc::EIO)?;
        Ok(Some(self.engine.derive_dir_id(&parent_id, name)))
    }

    /// Returns true if at least one encrypted name in a raw directory belongs to this identity. Names are
    /// authenticated, so this proves that the identity is right.
    fn any_name_decrypts(&self, raw_dir: &Path, dir_id: &str) -> Result<bool, i32> {
        let mut names = Vec::new();
        for entry in fs::read_dir(raw_dir).map_err(|e| io_err_to_errno(&e))? {
            let entry = entry.map_err(|e| io_err_to_errno(&e))?;
            names.extend(
                entry
                    .file_name()
                    .into_string()
                    .ok()
                    .filter(|n| looks_encrypted(n)),
            );
        }
        // Long names come last: each of them needs a look into its sidecar file
        names.sort_by_key(|name| is_longname_file(name));
        Ok(names
            .iter()
            .any(|name| self.decrypt_raw_name(raw_dir, name, dir_id).is_some()))
    }

    /// Returns the derived identity of a directory if every name in it was encrypted with it. Names are authenticated, so
    /// they prove it, and the identity file need not be read. That matters in the cloud, where each of these small files
    /// is a download of its own (0.7 s on Google Drive, 40 minutes for 3,500 directories after each start).
    ///
    /// `None` if anything is unusual: no identity file, no name that proves something, or one that does not fit.
    fn identity_proven_by_names(
        &self,
        raw_dir: &Path,
        derived: &[u8; FILE_ID_SIZE],
    ) -> Option<String> {
        let id = hex::encode(derived);
        let (mut has_id_file, mut is_proven) = (false, false);
        for entry in fs::read_dir(raw_dir).ok()? {
            let name = entry.ok()?.file_name().into_string().ok()?;
            has_id_file |= name == DIRIV_FILENAME;
            // A long name is in a file of its own, which would be a download as well
            if !looks_encrypted(&name) || is_longname_file(&name) {
                continue;
            }
            self.decrypt_raw_name(raw_dir, &name, &id)?;
            is_proven = true;
        }
        (has_id_file && is_proven).then_some(id)
    }

    /// Finds the identity of a directory that holds encrypted names but has no usable identity file. Only a
    /// derived identity that is proven by these names is accepted; anything else would hide them for good.
    fn recover_dir_id(
        &self,
        raw_dir: &Path,
        derived: Result<Option<[u8; FILE_ID_SIZE]>, i32>,
        file: &DirIdFile,
    ) -> Result<String, i32> {
        if let Ok(Some(id)) = derived {
            let id = hex::encode(id);
            let is_proven = if matches!(file, DirIdFile::Damaged) {
                // The right content may come back, so no name may speak against the derived identity
                let listing = self.read_raw_listing(raw_dir, &id)?;
                listing.decrypted > 0 && !listing.has_foreign_names()
            } else {
                self.any_name_decrypts(raw_dir, &id)?
            };
            if is_proven {
                warn!(
                    "{DIRIV_FILENAME} is missing, empty or damaged in {raw_dir:?}; using the derived identity, \
                     which decrypts the names in it"
                );
                return Ok(id);
            }
        }
        error!(
            "{DIRIV_FILENAME} is missing, empty or damaged in non-empty directory {raw_dir:?}; refusing to replace it"
        );
        Err(libc::EIO)
    }

    /// Writes the identity file of a directory that has none. Returns the identity that is on disk
    /// afterwards, which is another one if the file has appeared in the meantime.
    fn write_dir_id_file(
        &self,
        raw_dir: &Path,
        dir_id: &[u8; FILE_ID_SIZE],
    ) -> Result<[u8; FILE_ID_SIZE], i32> {
        let hdr = self.engine.create_v3_header_for(dir_id);
        let diriv_path = raw_dir.join(DIRIV_FILENAME);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp_path = raw_dir.join(format!("{DIRIV_TMP_PREFIX}{}.{nanos}", std::process::id()));
        let written = open_raw_create(&tmp_path, true, None)
            .and_then(|mut tmp| {
                tmp.write_all(&hdr)?;
                tmp.sync_all()
            })
            .and_then(|()| rename_to_free_path(&tmp_path, &diriv_path));
        if written.is_ok() {
            return Ok(*dir_id);
        }

        // Best effort: a leftover temporary file is ignored everywhere
        let _ = fs::remove_file(&tmp_path);
        match open_raw_create(&diriv_path, true, None) {
            Ok(mut f) => {
                if let Err(e) = f.write_all(&hdr).and_then(|()| f.sync_all()) {
                    // This process has just created it, so no other content is lost
                    let _ = fs::remove_file(&diriv_path);
                    return Err(io_err_to_errno(&e));
                }
                Ok(*dir_id)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                match self.read_dir_id_file(raw_dir)? {
                    DirIdFile::Valid(id) => Ok(id),
                    DirIdFile::Missing | DirIdFile::Truncated | DirIdFile::Damaged => {
                        Err(libc::EIO)
                    }
                }
            }
            Err(e) => {
                warn!("Fallback create_new write of {DIRIV_FILENAME} failed: {e}");
                Err(io_err_to_errno(&e))
            }
        }
    }

    /// Retrieves or generates the 24-byte DirIV identity (Format v3 64-byte authenticated header) of a
    /// directory. The memory cache avoids all disk I/O on repeated lookups.
    pub fn get_or_create_dir_id(
        &self,
        raw_dir_path: &Path,
        rel_dir_path: &Path,
        create_if_missing: bool,
    ) -> Result<String, i32> {
        self.load_dir_id(
            raw_dir_path,
            rel_dir_path,
            create_if_missing,
            DirIdCache::Trust,
        )
    }

    fn load_dir_id(
        &self,
        raw_dir_path: &Path,
        rel_dir_path: &Path,
        create_if_missing: bool,
        cache: DirIdCache,
    ) -> Result<String, i32> {
        let trusted_id = || match cache {
            DirIdCache::Trust => self.cached_dir_id(rel_dir_path, create_if_missing),
            DirIdCache::Verify => None,
        };
        if let Some(id) = trusted_id() {
            return Ok(id);
        }

        let is_root = rel_dir_path.as_os_str().is_empty();
        if is_root && !raw_dir_path.exists() {
            // A failure shows up below, when the identity file cannot be opened
            let _ = fs::create_dir_all(raw_dir_path);
        }

        // Before taking the lock, which is not reentrant
        let derived = self.derived_dir_id(raw_dir_path, rel_dir_path);

        // Double-checked locking to avoid concurrent creation race conditions
        let _guard = self.diriv_create_lock.lock();
        if let Some(id) = trusted_id() {
            return Ok(id);
        }

        if let (DirIdCache::Trust, false, Ok(Some(derived))) = (cache, create_if_missing, &derived)
        {
            if let Some(id) = self.identity_proven_by_names(raw_dir_path, derived) {
                // Nobody has looked at the file. Whoever writes or renames has to do that first.
                self.remember_dir_id(rel_dir_path, &id, false);
                return Ok(id);
            }
        }

        let file = self.read_dir_id_file(raw_dir_path)?;
        let defect = file.defect();
        if let DirIdFile::Valid(id) = &file {
            let id = hex::encode(id);
            self.remember_dir_id(rel_dir_path, &id, true);
            return Ok(id);
        }
        let is_missing = defect.is_none();
        if matches!(file, DirIdFile::Truncated)
            && self.memory_only_dir_ids.read().contains(rel_dir_path)
        {
            // Recovered earlier. The file stays as it is: its content may still be intact in the cloud.
            if let Some(id) = self.cached_dir_id(rel_dir_path, false) {
                return Ok(id);
            }
        }

        // Names are bound to the directory identity. If encrypted entries exist, the identity is lost or not
        // downloaded yet, and generating a new one would hide all of them for good.
        let must_be_proven =
            match encrypted_entries(raw_dir_path).map_err(|e| io_err_to_errno(&e))? {
                EncryptedEntries::None => false,
                // No identity can be proven by these, so waiting for a proof would block the directory for
                // good. The derived identity is the one they most likely belong to. The root has none: a
                // random identity would separate it from everything that is in it.
                EncryptedEntries::OnlyOrphans => is_root || !is_missing,
                EncryptedEntries::Named => true,
            };
        if must_be_proven {
            let mut id = self.recover_dir_id(raw_dir_path, derived, &file)?;
            if let Some(defect) = defect {
                self.note_defective_id_file(raw_dir_path, rel_dir_path, defect);
            }
            let save = create_if_missing && is_missing;
            if save {
                let mut bytes = [0u8; FILE_ID_SIZE];
                hex::decode_to_slice(&id, &mut bytes).map_err(|_| libc::EIO)?;
                id = hex::encode(self.write_dir_id_file(raw_dir_path, &bytes)?);
            }
            self.remember_dir_id(rel_dir_path, &id, save);
            return Ok(id);
        }
        if let Some(defect) = defect {
            error!("{DIRIV_FILENAME} in {raw_dir_path:?} is {defect}");
            return Err(libc::EIO);
        }
        if !(create_if_missing || is_root) || !raw_dir_path.exists() {
            return Err(libc::ENOENT);
        }

        let new_id = match (derived?, self.cached_dir_id(rel_dir_path, false)) {
            (Some(id), _) => id,
            // The root cannot be replaced, so a vault keeps the identity it had
            (None, Some(known)) => {
                let mut id = [0u8; FILE_ID_SIZE];
                hex::decode_to_slice(&known, &mut id).map_err(|_| libc::EIO)?;
                id
            }
            (None, None) => self.engine.create_v3_header().1,
        };
        let id = hex::encode(self.write_dir_id_file(raw_dir_path, &new_id)?);
        self.remember_dir_id(rel_dir_path, &id, true);
        Ok(id)
    }

    /// Reads the identity file of a directory again, because names in it do not decrypt with the cached
    /// `current` identity: another device may have replaced the directory. Returns the identity if it is a
    /// different one.
    fn reload_dir_id(
        &self,
        raw_dir: &Path,
        rel_dir: &Path,
        current: &str,
        any_decrypted: bool,
    ) -> Option<String> {
        let derived = self.derived_dir_id(raw_dir, rel_dir);
        let _guard = self.diriv_create_lock.lock();
        // Errors were logged. The caller then reports what the cached identity gives.
        let file = self.read_dir_id_file(raw_dir).ok()?;
        let (id, is_on_disk) = match &file {
            DirIdFile::Valid(id) => (hex::encode(id), true),
            // Without a file, an identity that fits some of the names is not given up for another one
            DirIdFile::Missing | DirIdFile::Truncated | DirIdFile::Damaged if any_decrypted => {
                return None
            }
            DirIdFile::Missing | DirIdFile::Truncated | DirIdFile::Damaged => {
                (self.recover_dir_id(raw_dir, derived, &file).ok()?, false)
            }
        };
        self.remember_dir_id(rel_dir, &id, is_on_disk);
        if id == current {
            return None;
        }
        warn!("The identity of {raw_dir:?} has changed; reading the directory again");
        Some(id)
    }

    /// Returns true if the identity file of a directory with undecryptable names may be read again now.
    fn may_reload_dir_id(&self, rel_dir: &Path) -> bool {
        let now = Instant::now();
        let mut undecryptable = self.undecryptable.lock();
        match undecryptable.get_mut(rel_dir) {
            Some(names)
                if names.reloaded_at.is_some_and(|reloaded_at| {
                    now.saturating_duration_since(reloaded_at) < DIR_ID_RELOAD_INTERVAL
                }) =>
            {
                false
            }
            Some(names) => {
                names.reloaded_at = Some(now);
                true
            }
            None => {
                undecryptable.insert(
                    rel_dir.to_path_buf(),
                    UndecryptableNames {
                        count: 0,
                        reloaded_at: Some(now),
                    },
                );
                true
            }
        }
    }

    /// Records how many names in the latest listing of a directory could not be decrypted.
    fn record_undecryptable(&self, rel_dir: &Path, count: usize) {
        let mut undecryptable = self.undecryptable.lock();
        if count == 0 {
            undecryptable.remove(rel_dir);
            return;
        }
        undecryptable
            .entry(rel_dir.to_path_buf())
            .or_insert_with(|| UndecryptableNames {
                count: 0,
                reloaded_at: None,
            })
            .count = u32::try_from(count).unwrap_or(u32::MAX);
    }

    /// Makes sure that the identity of a directory is on disk before its name changes: a lost identity file
    /// can only be replaced as long as the directory has the name its identity was derived from.
    fn save_dir_id_before_rename(&self, raw_dir: &Path, rel_dir: &Path) -> Result<(), i32> {
        if let Some(known) = self.cached_dir_id(rel_dir, false) {
            return self.save_known_dir_id(raw_dir, rel_dir, &known);
        }
        match self.get_or_create_dir_id(raw_dir, rel_dir, false) {
            Ok(_) => {}
            Err(libc::ENOENT) => {
                // Orphans get their names back only under the identity that is derived from the current name
                if has_encrypted_entries(raw_dir).map_err(|e| io_err_to_errno(&e))? {
                    self.get_or_create_dir_id(raw_dir, rel_dir, true)?;
                }
                return Ok(());
            }
            // Its identity cannot be derived anyway, so the new name makes no difference
            Err(_) => return Ok(()),
        }
        if !self.memory_only_dir_ids.read().contains(rel_dir) {
            return Ok(());
        }
        self.get_or_create_dir_id(raw_dir, rel_dir, true)?;
        if self.memory_only_dir_ids.read().contains(rel_dir) {
            error!("Refusing to rename {raw_dir:?}: its {DIRIV_FILENAME} is empty or damaged");
            return Err(libc::EIO);
        }
        Ok(())
    }

    /// Makes sure that the identity file of a directory is really on disk, whose identity is `known` from the
    /// cache. It can disappear while this process runs, if the cache of rclone is lost before the upload.
    fn save_known_dir_id(&self, raw_dir: &Path, rel_dir: &Path, known: &str) -> Result<(), i32> {
        // Before taking the lock, which is not reentrant
        let derived = self.derived_dir_id(raw_dir, rel_dir);
        let _guard = self.diriv_create_lock.lock();
        let file = self.read_dir_id_file(raw_dir)?;
        if let Some(defect) = file.defect() {
            error!("Refusing to rename {raw_dir:?}: its {DIRIV_FILENAME} is {defect}");
            return Err(libc::EIO);
        }
        if let DirIdFile::Valid(id) = &file {
            self.remember_dir_id(rel_dir, &hex::encode(id), true);
            return Ok(());
        }
        let id = match encrypted_entries(raw_dir).map_err(|e| io_err_to_errno(&e))? {
            EncryptedEntries::None => return Ok(()),
            EncryptedEntries::OnlyOrphans => known.to_string(),
            EncryptedEntries::Named if self.any_name_decrypts(raw_dir, known)? => known.to_string(),
            // Another device has replaced the directory since the identity was cached
            EncryptedEntries::Named => self.recover_dir_id(raw_dir, derived, &file)?,
        };
        let mut bytes = [0u8; FILE_ID_SIZE];
        hex::decode_to_slice(&id, &mut bytes).map_err(|_| libc::EIO)?;
        let on_disk = hex::encode(self.write_dir_id_file(raw_dir, &bytes)?);
        self.remember_dir_id(rel_dir, &on_disk, true);
        info!("Restored the missing {DIRIV_FILENAME} of {raw_dir:?} before renaming it");
        Ok(())
    }

    /// Writes a sidecar (.name) file if the encrypted filename exceeds MAX_RAW_FILENAME_LEN (255 bytes)
    pub fn write_longname_sidecar_if_needed(
        &self,
        parent_raw_dir: &Path,
        parent_rel_dir: &Path,
        plain_name: &str,
    ) -> Result<(), i32> {
        validate_entry_name(plain_name)?;
        let parent_dir_id = self.get_or_create_dir_id(parent_raw_dir, parent_rel_dir, true)?;
        let enc_name = encrypt_filename(&self.engine, plain_name, Some(&parent_dir_id))
            .map_err(|_| libc::EIO)?;
        self.write_sidecar(parent_raw_dir, &enc_name).map(|_| ())
    }

    /// Writes the sidecar file of an encrypted name, unless the name is short or its sidecar exists.
    fn write_sidecar(&self, parent_raw_dir: &Path, enc_name: &str) -> Result<SidecarWrite, i32> {
        if enc_name.len() <= MAX_RAW_FILENAME_LEN {
            return Ok(SidecarWrite::Unchanged);
        }
        let sidecar_name = longname_sidecar_for(&hash_long_cipher_name(enc_name));
        let sidecar_path = parent_raw_dir.join(&sidecar_name);
        match fs::symlink_metadata(&sidecar_path) {
            Ok(meta) if meta.file_type().is_symlink() => return Err(libc::ELOOP),
            Ok(_) => return Ok(SidecarWrite::Unchanged),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_err_to_errno(&e)),
        }

        // Unique, because a lookup may restore the same sidecar while a file is moved to the Trash
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let unique = format!("{}.{nanos}", std::process::id());
        let tmp_sidecar = parent_raw_dir.join(longname_sidecar_tmp(&sidecar_name, &unique));
        let tmp_res = open_raw_create(&tmp_sidecar, true, None)
            .and_then(|mut f| {
                f.write_all(enc_name.as_bytes())?;
                f.sync_all()
            })
            .and_then(|()| fs::rename(&tmp_sidecar, &sidecar_path));
        if tmp_res.is_err() {
            let _ = fs::remove_file(&tmp_sidecar);
            match open_raw_create(&sidecar_path, true, None) {
                Ok(mut f) => {
                    if let Err(e) = f.write_all(enc_name.as_bytes()).and_then(|()| f.sync_all()) {
                        // A partial sidecar would be taken for a valid one later and hide the file
                        let _ = fs::remove_file(&sidecar_path);
                        return Err(io_err_to_errno(&e));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let meta =
                        fs::symlink_metadata(&sidecar_path).map_err(|me| io_err_to_errno(&me))?;
                    if meta.file_type().is_symlink() {
                        return Err(libc::ELOOP);
                    }
                    return Ok(SidecarWrite::Unchanged);
                }
                Err(e) => return Err(io_err_to_errno(&e)),
            }
        }
        Ok(SidecarWrite::Created)
    }

    /// Writes the sidecar file for the entry `name` that is stored at `raw_entry`, or will be. Never creates
    /// an identity. The caller holds the lock of the parent directory.
    ///
    /// Whoever moves an entry calls this first: a sidecar without an entry does no harm, but an entry
    /// without a sidecar has lost its name.
    fn write_sidecar_for(
        &self,
        raw_entry: &Path,
        parent_rel_dir: &Path,
        name: &str,
    ) -> Result<SidecarWrite, i32> {
        let raw_name = raw_entry.file_name().and_then(OsStr::to_str);
        let (Some(raw_parent), Some(raw_name)) = (raw_entry.parent(), raw_name) else {
            return Err(libc::EINVAL);
        };
        if !is_longname_file(raw_name) {
            return Ok(SidecarWrite::Unchanged);
        }
        let dir_id = self.get_or_create_dir_id(raw_parent, parent_rel_dir, false)?;
        let enc_name =
            encrypt_filename(&self.engine, name, Some(&dir_id)).map_err(|_| libc::EIO)?;
        if hash_long_cipher_name(&enc_name) != raw_name {
            // The identity has changed since the path was resolved
            return Err(libc::EIO);
        }
        self.write_sidecar(raw_parent, &enc_name)
    }

    /// Takes `write_sidecar_for` back after a failure.
    fn undo_sidecar(&self, raw_entry: &Path, written: SidecarWrite) {
        match written {
            SidecarWrite::Created => self.remove_sidecar_of_free_path(raw_entry),
            SidecarWrite::Unchanged => {}
        }
    }

    /// Removes the sidecar file of a raw path, but only if nothing is at the path: an entry with a long name
    /// would be unreadable without it.
    fn remove_sidecar_of_free_path(&self, raw_entry: &Path) {
        if fs::symlink_metadata(raw_entry).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
        {
            self.remove_longname_sidecar_if_any(raw_entry);
        }
    }

    /// Writes the sidecar file of the entry `name` if the entry exists as an orphan. Never creates an
    /// identity. The caller holds the lock of the parent directory.
    fn restore_sidecar(
        &self,
        raw_entry: &Path,
        parent_rel_dir: &Path,
        name: &str,
    ) -> Result<(), i32> {
        let (Some(raw_parent), Some(raw_name)) = (
            raw_entry.parent(),
            raw_entry.file_name().and_then(OsStr::to_str),
        ) else {
            return Ok(());
        };
        if !is_orphan(raw_parent, raw_name) {
            return Ok(());
        }
        match fs::symlink_metadata(raw_entry) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(io_err_to_errno(&e)),
        }
        self.write_sidecar_for(raw_entry, parent_rel_dir, name)?;
        info!("Restored the missing name file of {raw_entry:?}");
        Ok(())
    }

    /// Like `restore_sidecar`, for operations whose result does not depend on it.
    fn try_restore_sidecar(&self, raw_entry: &Path, parent_rel_dir: &Path, name: &str) {
        if let Err(errno) = self.restore_sidecar(raw_entry, parent_rel_dir, name) {
            warn!("Failed to restore the missing name file of {raw_entry:?}: errno {errno}");
        }
    }

    /// Removes the companion .name sidecar file if the given raw path is a longname hashed file
    pub fn remove_longname_sidecar_if_any(&self, raw_target_path: &Path) {
        if let Some(file_name) = raw_target_path.file_name().and_then(|f| f.to_str()) {
            if is_longname_file(file_name) {
                if let Some(parent) = raw_target_path.parent() {
                    let sidecar_path = parent.join(longname_sidecar_for(file_name));
                    let _ = fs::remove_file(sidecar_path);
                }
            }
        }
    }

    /// Creates an encrypted symbolic link pointing to target under parent_rel_dir
    pub fn create_symlink(
        &self,
        parent_rel_dir: &Path,
        link_name: &str,
        target: &str,
    ) -> Result<PathBuf, i32> {
        validate_entry_name(link_name)?;
        let raw_parent = self.to_raw_path_for_write(parent_rel_dir)?;
        let parent_dir_id = self.get_or_create_dir_id(&raw_parent, parent_rel_dir, true)?;
        let enc_target =
            encrypt_filename(&self.engine, target, Some(&parent_dir_id)).map_err(|_| libc::EIO)?;
        let child_rel = parent_rel_dir.join(link_name);
        let raw_child = self.to_raw_path_for_write(&child_rel)?;

        let sidecar = self.write_sidecar_for(&raw_child, parent_rel_dir, link_name)?;
        #[cfg(unix)]
        let created = std::os::unix::fs::symlink(&enc_target, &raw_child);
        #[cfg(not(unix))]
        let created = Err(std::io::Error::from_raw_os_error(libc::ENOSYS));
        if let Err(e) = created {
            self.undo_sidecar(&raw_child, sidecar);
            // rclone answers with an I/O error, which looks like a broken disk or connection to the user
            return Err(match io_err_to_errno(&e) {
                libc::EIO | libc::ENOSYS => libc::EPERM,
                errno => errno,
            });
        }
        Ok(raw_child)
    }

    /// Reads an encrypted symbolic link and decrypts the target path
    pub fn read_symlink(&self, rel_path: &Path) -> Result<String, i32> {
        let raw_path = self.to_raw_path(rel_path)?;
        let parent_rel = rel_path.parent().unwrap_or_else(|| Path::new(""));
        let raw_parent = match raw_path.parent() {
            Some(p) => p,
            None => &self.raw_root,
        };
        let enc_target_path = fs::read_link(&raw_path).map_err(|e| io_err_to_errno(&e))?;
        let enc_target_str = enc_target_path.to_str().ok_or(libc::EIO)?;
        let parent_dir_id = self.get_or_create_dir_id(raw_parent, parent_rel, false)?;
        let plain_target = decrypt_filename(&self.engine, enc_target_str, Some(&parent_dir_id))
            .map_err(|_| libc::EIO)?;
        Ok(plain_target)
    }

    /// Converts a user-facing relative plaintext path to the underlying encrypted physical path.
    pub fn to_raw_path_opts(
        &self,
        rel_plain: &Path,
        create_diriv_if_missing: bool,
    ) -> Result<PathBuf, i32> {
        let mut current_raw = self.raw_root.clone();
        let mut current_rel = PathBuf::new();
        for component in rel_plain.components() {
            match component {
                std::path::Component::Normal(os_name) => {
                    let plain_str = os_name.to_str().ok_or(libc::EINVAL)?;
                    validate_entry_name(plain_str)?;
                    let parent_dir_id = self.get_or_create_dir_id(
                        &current_raw,
                        &current_rel,
                        create_diriv_if_missing,
                    )?;
                    let enc_name = encrypt_filename(&self.engine, plain_str, Some(&parent_dir_id))
                        .map_err(|_| libc::EIO)?;
                    if enc_name.len() <= MAX_RAW_FILENAME_LEN {
                        current_raw.push(enc_name);
                    } else {
                        let short_name = hash_long_cipher_name(&enc_name);
                        current_raw.push(short_name);
                    }
                    current_rel.push(os_name);
                }
                std::path::Component::CurDir
                | std::path::Component::ParentDir
                | std::path::Component::RootDir
                | std::path::Component::Prefix(_) => return Err(libc::EINVAL),
            }
        }
        Ok(current_raw)
    }

    /// Resolves a relative plaintext path for read-only/lookup/delete operations without creating `.aksync_diriv` in subdirs.
    pub fn to_raw_path(&self, rel_plain: &Path) -> Result<PathBuf, i32> {
        self.to_raw_path_opts(rel_plain, false)
    }

    /// Resolves a relative plaintext path for mutating creation/destination operations, initializing missing `.aksync_diriv`.
    /// What is at the path from now on is no copy of a cancelled upload.
    pub fn to_raw_path_for_write(&self, rel_plain: &Path) -> Result<PathBuf, i32> {
        let raw_path = self.to_raw_path_opts(rel_plain, true)?;
        self.path_is_used(&raw_path);
        Ok(raw_path)
    }

    fn path_is_used(&self, raw_path: &Path) {
        let rel = raw_path.strip_prefix(&self.raw_root).ok();
        if let Some((notices, rel)) = self.notices.get().zip(rel) {
            notices.path_is_used(rel);
        }
    }

    fn known_raw_cache(&self) -> Option<RawCache<'_>> {
        Some(RawCache {
            files: self.raw_cache.get()?,
            notes: self.raw_cache_notes.get()?,
        })
    }

    /// The files at or below a raw path that rclone may be uploading. To be asked before they are deleted or moved.
    fn uploads_at(&self, raw_path: &Path, name: &str, raw_new: Option<&Path>) -> Vec<StaleCopy> {
        // Every file that is synced has such a name first. The daemon looks for those that are left behind.
        if self.notices.get().is_none() || is_unfinished_own_copy(name) {
            return Vec::new();
        }
        let rel_of = |path: &Path| {
            path.strip_prefix(&self.raw_root)
                .ok()
                .map(Path::to_path_buf)
        };
        let new = raw_new.and_then(rel_of);
        let cache = self.known_raw_cache().zip(rel_of(raw_path));
        cache.map_or_else(Vec::new, |(cache, rel)| {
            cache.waiting_files(&rel, new.as_deref())
        })
    }

    fn note_cancelled_uploads(&self, uploads: Vec<StaleCopy>) {
        if let Some(notices) = self.notices.get() {
            notices.note_copies(uploads);
        }
    }

    /// Renames in the raw directory. If the cloud refuses it, rclone (v1.76) lists the new name in the old directory
    /// until it reads both again.
    fn rename_raw(&self, raw_old: &Path, raw_new: &Path) -> std::io::Result<()> {
        self.make_room_in_cache(raw_old);
        self.make_room_in_cache(raw_new);
        let renamed = fs::rename(raw_old, raw_new);
        if renamed
            .as_ref()
            .is_err_and(|e| e.raw_os_error() == Some(libc::EIO))
        {
            let dir_of = |path: &Path| {
                let dir = path.parent()?.strip_prefix(&self.raw_root).ok()?;
                dir.to_str().map(str::to_string)
            };
            let dirs = [raw_old, raw_new].into_iter().filter_map(dir_of).collect();
            if let Some(notices) = self.notices.get() {
                notices.ask_to_forget(dirs);
            }
        }
        renamed
    }

    fn settle_stale_copy(&self, raw_path: &str, is_kept: bool) -> Result<StaleCopyAnswer, i32> {
        vault_query::check_relative_path(raw_path)?;
        let rel = Path::new(raw_path);
        let notices = self.notices.get().ok_or(libc::ENODATA)?;
        if is_kept {
            notices.path_is_used(rel);
            return Ok(StaleCopyAnswer::Done);
        }
        let cache = self.known_raw_cache().ok_or(libc::ENODATA)?;
        Ok(notices.remove_copy(&self.raw_root, rel, cache))
    }

    /// Returns true if the first normal path component is the Trash root directory.
    fn is_in_trash(rel_path: &Path) -> bool {
        rel_path.components().find_map(|c| match c {
            std::path::Component::Normal(os_name) => Some(os_name),
            _ => None,
        }) == Some(OsStr::new(TRASH_DIR_NAME))
    }

    /// Locks the Trash if one of the paths is in it. Files are moved there without the lock of their new
    /// parent directory, so whoever changes something in it has to keep them out. Taken after the inode
    /// locks, and not reentrant: `move_to_trash` takes it by itself.
    fn lock_trash_for(&self, rel_paths: &[&Path]) -> Option<parking_lot::MutexGuard<'_, ()>> {
        rel_paths
            .iter()
            .any(|path| Self::is_in_trash(path))
            .then(|| self.trash_lock.lock())
    }

    /// Returns true for internal, metadata, or temporary filenames that bypass Trash on unlink.
    fn should_bypass_trash(name: &str) -> bool {
        name == DIRIV_FILENAME
            || name == VAULT_META_FILENAME
            || name == ".nomedia"
            || name == ".directory"
            || name.starts_with(".aksync_")
            || name.ends_with(".tmp")
            || name.contains(".tmp.")
            || name.ends_with(".part")
    }

    /// Walks each component of `rel_dir`, creating raw directories, initializing `.aksync_diriv`,
    /// and writing `.name` sidecars where required. Below `Trash/` the result may be another directory
    /// than `rel_dir` (see `resolve_trash_dir`).
    fn ensure_rel_dir_chain(&self, rel_dir: &Path) -> Result<VaultDir, i32> {
        validate_rel_path(rel_dir)?;

        let mut current_raw = self.raw_root.clone();
        let mut current_rel = PathBuf::new();

        fs::create_dir_all(&current_raw).map_err(|e| io_err_to_errno(&e))?;
        self.get_or_create_dir_id(&current_raw, &current_rel, true)?;

        for component in rel_dir.components() {
            match component {
                std::path::Component::Normal(os_name) => {
                    let plain_str = os_name.to_str().ok_or(libc::EINVAL)?;
                    validate_entry_name(plain_str)?;

                    let parent_dir_id = self.confirm_dir_id(&current_rel)?;
                    let (name, next_raw) = if Self::is_in_trash(&current_rel) {
                        self.resolve_trash_dir(&current_raw, &parent_dir_id, plain_str)?
                    } else {
                        let raw_name = self.raw_entry_name(plain_str, &parent_dir_id)?;
                        (plain_str.to_string(), current_raw.join(raw_name))
                    };
                    let next_rel = current_rel.join(&name);

                    if !next_raw.exists() {
                        // What is cached belongs to an earlier directory of this name
                        self.forget_dirs_in(&next_rel);
                    }
                    fs::create_dir_all(&next_raw).map_err(|e| io_err_to_errno(&e))?;
                    self.get_or_create_dir_id(&next_raw, &next_rel, true)?;
                    self.write_longname_sidecar_if_needed(&current_raw, &current_rel, &name)?;
                    self.prove_dir_id(&current_rel, &parent_dir_id, &next_raw);

                    current_raw = next_raw;
                    current_rel = next_rel;
                }
                std::path::Component::CurDir
                | std::path::Component::ParentDir
                | std::path::Component::RootDir
                | std::path::Component::Prefix(_) => return Err(libc::EINVAL),
            }
        }

        Ok(VaultDir {
            rel: current_rel,
            raw: current_raw,
        })
    }

    /// Returns the name under which an entry is stored in a raw directory with this identity.
    fn raw_entry_name(&self, name: &str, dir_id: &str) -> Result<String, i32> {
        let enc_name = encrypt_filename(&self.engine, name, Some(dir_id)).map_err(|_| libc::EIO)?;
        Ok(if enc_name.len() <= MAX_RAW_FILENAME_LEN {
            enc_name
        } else {
            hash_long_cipher_name(&enc_name)
        })
    }

    /// Returns the name of the `number`-th replacement (from 1) for a Trash folder whose own name is taken.
    fn make_replacement_trash_dirname(name: &str, number: usize) -> String {
        let tag = if number == 1 {
            ".deleted-folder".to_string()
        } else {
            format!(".deleted-folder-{number}")
        };
        let max_name_bytes = 255usize.saturating_sub(tag.len());
        format!(
            "{}{tag}",
            Self::truncate_utf8_to_max_bytes(name, max_name_bytes)
        )
    }

    /// Returns name and raw path of the directory that takes the content of a deleted folder `name` inside
    /// a Trash directory. If a file has the name, it is the first replacement name that is free or a
    /// directory. This depends only on what is in the Trash, so everything from one folder stays together.
    fn resolve_trash_dir(
        &self,
        raw_parent: &Path,
        parent_dir_id: &str,
        name: &str,
    ) -> Result<(String, PathBuf), i32> {
        for attempt in 0..1000 {
            let candidate = if attempt == 0 {
                name.to_string()
            } else {
                Self::make_replacement_trash_dirname(name, attempt)
            };
            let raw_candidate = raw_parent.join(self.raw_entry_name(&candidate, parent_dir_id)?);
            match fs::symlink_metadata(&raw_candidate) {
                Ok(meta) if !meta.is_dir() => {}
                Ok(_) => return Ok((candidate, raw_candidate)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Ok((candidate, raw_candidate));
                }
                Err(e) => return Err(io_err_to_errno(&e)),
            }
        }
        Err(libc::EEXIST)
    }

    fn truncate_utf8_to_max_bytes(s: &str, max_bytes: usize) -> &str {
        if s.len() <= max_bytes {
            return s;
        }
        let mut end = max_bytes;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        &s[..end]
    }

    fn make_deleted_trash_filename(name: &str, unix_secs: i64, attempt: usize) -> String {
        mycloud_crypto::trash_name::deleted_filename(name, unix_secs, attempt)
    }

    fn resolve_trash_destination(
        &self,
        trash_parent_rel: &Path,
        name: &str,
    ) -> Result<(String, PathBuf), i32> {
        let unix_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);

        for attempt in 0..10_000 {
            let candidate_name = Self::make_deleted_trash_filename(name, unix_secs, attempt);
            let candidate_rel = trash_parent_rel.join(&candidate_name);
            let candidate_raw = self.to_raw_path(&candidate_rel)?;
            match fs::symlink_metadata(&candidate_raw) {
                Ok(_) => continue,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    return Ok((candidate_name, candidate_raw));
                }
                Err(err) => return Err(io_err_to_errno(&err)),
            }
        }

        Err(libc::EEXIST)
    }

    /// Moves a regular file from its vault location into `Trash/<parent_path>/<name>` via zero-copy raw rename.
    /// If a file is in the way of a directory there, `ensure_rel_dir_chain` chooses a replacement.
    fn move_to_trash(
        &self,
        parent_path: &Path,
        child_path: &Path,
        name: &str,
        raw_child: &Path,
    ) -> Result<(), i32> {
        let _trash_guard = self.trash_lock.lock();
        let VaultDir {
            rel: trash_parent_rel,
            ..
        } = self.ensure_rel_dir_chain(&Path::new(TRASH_DIR_NAME).join(parent_path))?;
        let trash_dir_id = self.confirm_dir_id(&trash_parent_rel)?;
        let (final_trash_filename, raw_trash_dest) =
            self.resolve_trash_destination(&trash_parent_rel, name)?;
        self.path_is_used(&raw_trash_dest);

        let sidecar =
            self.write_sidecar_for(&raw_trash_dest, &trash_parent_rel, &final_trash_filename)?;
        // Format v3 content encryption is bound to the file header's internal file_id, not parent dir_id.
        if fs::symlink_metadata(raw_child).is_ok_and(|meta| meta.is_file()) {
            self.check_cached_copy(raw_child);
        }
        let uploads = self.uploads_at(raw_child, name, Some(&raw_trash_dest));
        if let Err(e) = self.rename_raw(raw_child, &raw_trash_dest) {
            self.undo_sidecar(&raw_trash_dest, sidecar);
            return Err(io_err_to_errno(&e));
        }
        self.note_cancelled_uploads(uploads);
        self.prove_dir_id(&trash_parent_rel, &trash_dir_id, &raw_trash_dest);

        self.remove_longname_sidecar_if_any(raw_child);
        self.inodes.write().remove(child_path);
        Ok(())
    }

    /// Builds a FileAttr structure for a given inode and physical file metadata
    pub fn build_file_attr(&self, ino: u64, meta: &fs::Metadata) -> FileAttr {
        let is_dir = meta.is_dir();
        let is_symlink = meta.file_type().is_symlink();
        let kind = if is_dir {
            FileType::Directory
        } else if is_symlink {
            FileType::Symlink
        } else {
            FileType::RegularFile
        };

        let raw_size = meta.len();
        let plain_size = if is_dir {
            4096
        } else if is_symlink {
            raw_size
        } else if raw_size == 0 {
            0
        } else {
            // Derived from the raw size alone: opening the file would cost one cloud request per `stat`.
            // An impossible size means a damaged or foreign file. It must not look empty, or sync would copy
            // zero bytes over the good local file; with a non-zero size, reading it fails with EIO instead.
            CryptoEngine::calculate_plain_size_v3_checked(raw_size).unwrap_or(raw_size)
        };

        let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
        let atime = meta.accessed().unwrap_or(mtime);

        #[cfg(unix)]
        let mode_perm = {
            use std::os::unix::fs::PermissionsExt;
            let p = meta.permissions().mode() as u16 & 0o7777;
            if p == 0 {
                if is_dir {
                    0o755
                } else {
                    0o644
                }
            } else {
                p
            }
        };
        #[cfg(not(unix))]
        let mode_perm = if is_dir { 0o755 } else { 0o644 };

        FileAttr {
            ino: INodeNo(ino),
            size: plain_size,
            blocks: plain_size.div_ceil(512),
            atime,
            mtime,
            ctime: mtime,
            crtime: mtime,
            kind,
            perm: mode_perm,
            nlink: if is_dir { 2 } else { 1 },
            // SAFETY: `getuid` and `getgid` are stateless POSIX syscalls that always succeed.
            uid: unsafe { libc::getuid() },
            // SAFETY: `getuid` and `getgid` are stateless POSIX syscalls that always succeed.
            gid: unsafe { libc::getgid() },
            rdev: 0,
            blksize: CHUNK_PLAIN_SIZE as u32,
            flags: 0,
        }
    }

    /// Decrypts a chunked file range from an open File handle (Format v3)
    fn read_payload_from_file(
        &self,
        file: &mut File,
        offset: u64,
        size: usize,
    ) -> Result<Vec<u8>, i32> {
        let raw_len = file.metadata().map_err(|e| io_err_to_errno(&e))?.len();
        if raw_len == 0 {
            return Ok(Vec::new());
        }

        if raw_len < HEADER_SIZE_V3 as u64 {
            return Err(libc::EIO);
        }

        let mut hdr = [0u8; HEADER_SIZE_V3];
        file.seek(SeekFrom::Start(0))
            .map_err(|e| io_err_to_errno(&e))?;
        file.read_exact(&mut hdr).map_err(|e| io_err_to_errno(&e))?;
        let file_id = self.engine.verify_v3_header(&hdr).map_err(|_| libc::EIO)?;

        let plain_total =
            CryptoEngine::calculate_plain_size_v3_checked(raw_len).map_err(|_| libc::EIO)?;
        let total_chunks = CryptoEngine::total_chunks_v3_checked(raw_len).map_err(|_| libc::EIO)?;

        if plain_total == 0 || offset >= plain_total {
            return Ok(Vec::new());
        }

        let bytes_to_read = std::cmp::min(size as u64, plain_total - offset) as usize;
        let plain_end = offset + bytes_to_read as u64;

        let start_chunk = CryptoEngine::plain_offset_to_chunk_index_v3(offset);
        let end_chunk = CryptoEngine::plain_offset_to_chunk_index_v3(plain_end - 1);

        let mut output = Zeroizing::new(Vec::with_capacity(bytes_to_read));

        for chunk_idx in start_chunk..=end_chunk {
            let expected_is_last = (chunk_idx + 1) == total_chunks;
            let cipher_offset = CryptoEngine::chunk_offset_to_cipher_offset_v3(chunk_idx);
            if cipher_offset >= raw_len {
                break;
            }

            let available_cipher = (raw_len - cipher_offset) as usize;
            let cipher_len = std::cmp::min(available_cipher, CHUNK_DISK_SIZE_V3);
            if cipher_len < CHUNK_OVERHEAD_V3 {
                return Err(libc::EIO);
            }

            let mut cipher_buf = vec![0u8; cipher_len];
            file.seek(SeekFrom::Start(cipher_offset))
                .map_err(|e| io_err_to_errno(&e))?;
            file.read_exact(&mut cipher_buf)
                .map_err(|e| io_err_to_errno(&e))?;

            let mut plain_chunk = Zeroizing::new(
                self.engine
                    .decrypt_chunk_v3(&file_id, chunk_idx, expected_is_last, &cipher_buf)
                    .map_err(|_| libc::EIO)?,
            );

            let chunk_plain_start = chunk_idx * (CHUNK_PLAIN_SIZE as u64);
            let slice_start = std::cmp::max(offset, chunk_plain_start) - chunk_plain_start;
            let slice_end = std::cmp::min(plain_end, chunk_plain_start + plain_chunk.len() as u64)
                - chunk_plain_start;

            if slice_start < slice_end && (slice_end as usize) <= plain_chunk.len() {
                output.extend_from_slice(&plain_chunk[slice_start as usize..slice_end as usize]);
            }
            plain_chunk.zeroize();
        }

        Ok(std::mem::take(&mut *output))
    }

    /// Decrypts a chunked file range from RAW_MOUNT_PATH
    pub fn read_payload(&self, raw_path: &Path, offset: u64, size: usize) -> Result<Vec<u8>, i32> {
        let mut file = open_raw_readonly(raw_path).map_err(|e| io_err_to_errno(&e))?;
        self.read_payload_from_file(&mut file, offset, size)
    }

    /// Writes a fresh header into a zero-length raw file; other files are left untouched.
    fn init_header_if_empty(&self, file: &mut File) -> Result<(), i32> {
        if file.metadata().map_err(|e| io_err_to_errno(&e))?.len() != 0 {
            return Ok(());
        }
        let (hdr, _) = self.engine.create_v3_header();
        file.seek(SeekFrom::Start(0))
            .and_then(|_| file.write_all(&hdr))
            .and_then(|()| file.sync_data())
            .map_err(|e| io_err_to_errno(&e))
    }

    /// Encrypts and writes chunked data to an open File handle in Format v3
    fn write_payload_to_file(
        &self,
        file: &mut File,
        offset: u64,
        data: &[u8],
    ) -> Result<usize, i32> {
        if data.is_empty() {
            return Ok(0);
        }

        // 1. Initialize the header of a new file
        self.init_header_if_empty(file)?;

        let mut raw_len = file.metadata().map_err(|e| io_err_to_errno(&e))?.len();
        if raw_len < HEADER_SIZE_V3 as u64 {
            return Err(libc::EIO);
        }

        // 2. Read and verify 64-byte v3 header
        let mut hdr = [0u8; HEADER_SIZE_V3];
        file.seek(SeekFrom::Start(0))
            .map_err(|e| io_err_to_errno(&e))?;
        file.read_exact(&mut hdr).map_err(|e| io_err_to_errno(&e))?;
        let file_id = self.engine.verify_v3_header(&hdr).map_err(|_| libc::EIO)?;

        // 3. Current state
        let old_plain_len =
            CryptoEngine::calculate_plain_size_v3_checked(raw_len).map_err(|_| libc::EIO)?;
        let old_total_chunks =
            CryptoEngine::total_chunks_v3_checked(raw_len).map_err(|_| libc::EIO)?;

        // 4. Write range
        let plain_start = offset;
        let plain_end = offset.checked_add(data.len() as u64).ok_or(libc::EFBIG)?;
        let new_plain_len = std::cmp::max(old_plain_len, plain_end);
        let new_total_chunks = if new_plain_len == 0 {
            0
        } else {
            (new_plain_len - 1) / (CHUNK_PLAIN_SIZE as u64) + 1
        };
        let write_start_chunk = plain_start / (CHUNK_PLAIN_SIZE as u64);
        let write_end_chunk = (plain_end - 1) / (CHUNK_PLAIN_SIZE as u64);

        // O6: Reject excessively large sparse gap to prevent disk/quota exhaustion
        if write_start_chunk > old_total_chunks {
            let gap_bytes = (write_start_chunk - old_total_chunks)
                .checked_mul(CHUNK_PLAIN_SIZE as u64)
                .ok_or(libc::EFBIG)?;
            if gap_bytes > MAX_SPARSE_EXPANSION_BYTES {
                return Err(libc::EFBIG);
            }
        }

        // 5. Precondition verification (Atomic error protection - C2):
        // Decrypt and verify existing chunks that will be read or updated before writing any byte.
        let mut pre_decrypted: HashMap<u64, Zeroizing<Vec<u8>>> = HashMap::new();

        let check_old_last = old_total_chunks > 0
            && new_total_chunks > old_total_chunks
            && (old_total_chunks - 1) < write_start_chunk;

        if check_old_last {
            let old_last = old_total_chunks - 1;
            let cipher_offset = CryptoEngine::chunk_offset_to_cipher_offset_v3(old_last);
            let avail = (raw_len - cipher_offset) as usize;
            let cipher_len = std::cmp::min(avail, CHUNK_DISK_SIZE_V3);
            if cipher_len < CHUNK_OVERHEAD_V3 {
                return Err(libc::EIO);
            }
            let mut cipher_buf = vec![0u8; cipher_len];
            file.seek(SeekFrom::Start(cipher_offset))
                .map_err(|e| io_err_to_errno(&e))?;
            file.read_exact(&mut cipher_buf)
                .map_err(|e| io_err_to_errno(&e))?;

            let plain = self
                .engine
                .decrypt_chunk_v3(&file_id, old_last, true, &cipher_buf)
                .map_err(|_| libc::EIO)?;
            pre_decrypted.insert(old_last, Zeroizing::new(plain));
        }

        for chunk_idx in write_start_chunk..=write_end_chunk {
            if chunk_idx < old_total_chunks && !pre_decrypted.contains_key(&chunk_idx) {
                let cipher_offset = CryptoEngine::chunk_offset_to_cipher_offset_v3(chunk_idx);
                let avail = (raw_len - cipher_offset) as usize;
                let cipher_len = std::cmp::min(avail, CHUNK_DISK_SIZE_V3);
                if cipher_len < CHUNK_OVERHEAD_V3 {
                    return Err(libc::EIO);
                }
                let mut cipher_buf = vec![0u8; cipher_len];
                file.seek(SeekFrom::Start(cipher_offset))
                    .map_err(|e| io_err_to_errno(&e))?;
                file.read_exact(&mut cipher_buf)
                    .map_err(|e| io_err_to_errno(&e))?;

                let expected_is_last = (chunk_idx + 1) == old_total_chunks;
                let plain = self
                    .engine
                    .decrypt_chunk_v3(&file_id, chunk_idx, expected_is_last, &cipher_buf)
                    .map_err(|_| libc::EIO)?;
                pre_decrypted.insert(chunk_idx, Zeroizing::new(plain));
            }
        }

        // 6. Step B: Fill sparse gap chunks with zeros (is_last = false, fresh nonce)
        if write_start_chunk > old_total_chunks {
            let mut zeros = Zeroizing::new(vec![0u8; CHUNK_PLAIN_SIZE]);
            for gap_idx in old_total_chunks..write_start_chunk {
                let cipher_chunk = self
                    .engine
                    .encrypt_chunk_v3(&file_id, gap_idx, false, &zeros)
                    .map_err(|_| libc::EIO)?;

                let cipher_offset = CryptoEngine::chunk_offset_to_cipher_offset_v3(gap_idx);
                file.seek(SeekFrom::Start(cipher_offset))
                    .map_err(|e| io_err_to_errno(&e))?;
                file.write_all(&cipher_chunk)
                    .map_err(|e| io_err_to_errno(&e))?;
            }
            zeros.zeroize();
        }

        // 7. Step C: Write target chunks
        for chunk_idx in write_start_chunk..=write_end_chunk {
            let chunk_plain_start = chunk_idx * (CHUNK_PLAIN_SIZE as u64);
            let chunk_plain_end = chunk_plain_start + (CHUNK_PLAIN_SIZE as u64);

            let in_chunk_start = std::cmp::max(plain_start, chunk_plain_start) - chunk_plain_start;
            let in_chunk_end = std::cmp::min(plain_end, chunk_plain_end) - chunk_plain_start;

            let data_src_start = (chunk_plain_start + in_chunk_start - plain_start) as usize;
            let data_src_end = (chunk_plain_start + in_chunk_end - plain_start) as usize;

            let mut plain_chunk = pre_decrypted
                .remove(&chunk_idx)
                .unwrap_or_else(|| Zeroizing::new(Vec::new()));

            let is_this_last = (chunk_idx + 1) == new_total_chunks;
            if !is_this_last {
                if plain_chunk.len() < CHUNK_PLAIN_SIZE {
                    plain_chunk.resize(CHUNK_PLAIN_SIZE, 0u8);
                }
            } else {
                let target_len = std::cmp::max(plain_chunk.len(), in_chunk_end as usize);
                if plain_chunk.len() < target_len {
                    plain_chunk.resize(target_len, 0u8);
                }
            }

            plain_chunk[in_chunk_start as usize..in_chunk_end as usize]
                .copy_from_slice(&data[data_src_start..data_src_end]);

            let cipher_chunk = self
                .engine
                .encrypt_chunk_v3(&file_id, chunk_idx, is_this_last, &plain_chunk)
                .map_err(|_| libc::EIO)?;
            plain_chunk.zeroize();

            let cipher_offset = CryptoEngine::chunk_offset_to_cipher_offset_v3(chunk_idx);
            file.seek(SeekFrom::Start(cipher_offset))
                .map_err(|e| io_err_to_errno(&e))?;
            file.write_all(&cipher_chunk)
                .map_err(|e| io_err_to_errno(&e))?;

            let new_end = cipher_offset + cipher_chunk.len() as u64;
            if new_end > raw_len {
                raw_len = new_end;
            }
        }

        // 8. Step A (Crash-resilient finalization - K9):
        // Update old last chunk only after all subsequent/gap chunks are safely on disk.
        if check_old_last {
            let old_last = old_total_chunks - 1;
            let mut plain = pre_decrypted.remove(&old_last).ok_or(libc::EIO)?;
            if plain.len() < CHUNK_PLAIN_SIZE {
                plain.resize(CHUNK_PLAIN_SIZE, 0u8);
            }
            let cipher_chunk = self
                .engine
                .encrypt_chunk_v3(&file_id, old_last, false, &plain)
                .map_err(|_| libc::EIO)?;
            plain.zeroize();

            let cipher_offset = CryptoEngine::chunk_offset_to_cipher_offset_v3(old_last);
            file.seek(SeekFrom::Start(cipher_offset))
                .map_err(|e| io_err_to_errno(&e))?;
            file.write_all(&cipher_chunk)
                .map_err(|e| io_err_to_errno(&e))?;
        }

        Ok(data.len())
    }

    /// Encrypts and writes chunked data to RAW_MOUNT_PATH in Format v3
    pub fn write_payload(&self, raw_path: &Path, offset: u64, data: &[u8]) -> Result<usize, i32> {
        let mut file = open_raw_readwrite(raw_path, true).map_err(|e| io_err_to_errno(&e))?;
        self.write_payload_to_file(&mut file, offset, data)
    }

    /// Truncates an open file to the desired plaintext length in Format v3
    fn truncate_file_inner(&self, file: &mut File, new_plain_size: u64) -> Result<(), i32> {
        self.init_header_if_empty(file)?;

        if new_plain_size == 0 {
            let (fresh_header, _) = self.engine.create_v3_header();
            file.seek(SeekFrom::Start(0))
                .map_err(|e| io_err_to_errno(&e))?;
            file.write_all(&fresh_header)
                .map_err(|e| io_err_to_errno(&e))?;
            file.set_len(HEADER_SIZE_V3 as u64)
                .map_err(|e| io_err_to_errno(&e))?;
            return Ok(());
        }

        let raw_len = file.metadata().map_err(|e| io_err_to_errno(&e))?.len();
        if raw_len < HEADER_SIZE_V3 as u64 {
            return Err(libc::EIO);
        }

        let mut hdr = [0u8; HEADER_SIZE_V3];
        file.seek(SeekFrom::Start(0))
            .map_err(|e| io_err_to_errno(&e))?;
        file.read_exact(&mut hdr).map_err(|e| io_err_to_errno(&e))?;
        let file_id = self.engine.verify_v3_header(&hdr).map_err(|_| libc::EIO)?;

        let old_plain_len =
            CryptoEngine::calculate_plain_size_v3_checked(raw_len).map_err(|_| libc::EIO)?;
        let old_total_chunks =
            CryptoEngine::total_chunks_v3_checked(raw_len).map_err(|_| libc::EIO)?;

        if new_plain_size == old_plain_len {
            return Ok(());
        }

        let new_total_chunks = (new_plain_size - 1) / (CHUNK_PLAIN_SIZE as u64) + 1;
        let new_last_idx = new_total_chunks - 1;
        let len_in_last = ((new_plain_size - 1) % (CHUNK_PLAIN_SIZE as u64)) as usize + 1;

        if new_plain_size < old_plain_len {
            // Truncate down (shrinking)
            let cipher_offset = CryptoEngine::chunk_offset_to_cipher_offset_v3(new_last_idx);
            let avail = (raw_len - cipher_offset) as usize;
            let cipher_len = std::cmp::min(avail, CHUNK_DISK_SIZE_V3);
            if cipher_len < CHUNK_OVERHEAD_V3 {
                return Err(libc::EIO);
            }
            let mut cipher_buf = vec![0u8; cipher_len];
            file.seek(SeekFrom::Start(cipher_offset))
                .map_err(|e| io_err_to_errno(&e))?;
            file.read_exact(&mut cipher_buf)
                .map_err(|e| io_err_to_errno(&e))?;

            let old_is_last = (new_last_idx + 1) == old_total_chunks;
            let mut plain_chunk = Zeroizing::new(
                self.engine
                    .decrypt_chunk_v3(&file_id, new_last_idx, old_is_last, &cipher_buf)
                    .map_err(|_| libc::EIO)?,
            );

            plain_chunk.truncate(len_in_last);

            let cipher_chunk = self
                .engine
                .encrypt_chunk_v3(&file_id, new_last_idx, true, &plain_chunk)
                .map_err(|_| libc::EIO)?;
            plain_chunk.zeroize();

            file.seek(SeekFrom::Start(cipher_offset))
                .map_err(|e| io_err_to_errno(&e))?;
            file.write_all(&cipher_chunk)
                .map_err(|e| io_err_to_errno(&e))?;
            file.set_len(cipher_offset + cipher_chunk.len() as u64)
                .map_err(|e| io_err_to_errno(&e))?;
        } else {
            // Truncate up (extending)
            if new_plain_size - old_plain_len > MAX_SPARSE_EXPANSION_BYTES {
                return Err(libc::EFBIG);
            }

            if old_total_chunks == 0 {
                // Expanding from empty file (0 plaintext bytes)
                let mut zeros = Zeroizing::new(vec![0u8; CHUNK_PLAIN_SIZE]);
                for gap_idx in 0..new_last_idx {
                    let cipher_chunk = self
                        .engine
                        .encrypt_chunk_v3(&file_id, gap_idx, false, &zeros)
                        .map_err(|_| libc::EIO)?;
                    let cipher_offset = CryptoEngine::chunk_offset_to_cipher_offset_v3(gap_idx);
                    file.seek(SeekFrom::Start(cipher_offset))
                        .map_err(|e| io_err_to_errno(&e))?;
                    file.write_all(&cipher_chunk)
                        .map_err(|e| io_err_to_errno(&e))?;
                }
                zeros.zeroize();

                let mut last_zeros = Zeroizing::new(vec![0u8; len_in_last]);
                let cipher_chunk = self
                    .engine
                    .encrypt_chunk_v3(&file_id, new_last_idx, true, &last_zeros)
                    .map_err(|_| libc::EIO)?;
                last_zeros.zeroize();
                let cipher_offset = CryptoEngine::chunk_offset_to_cipher_offset_v3(new_last_idx);
                file.seek(SeekFrom::Start(cipher_offset))
                    .map_err(|e| io_err_to_errno(&e))?;
                file.write_all(&cipher_chunk)
                    .map_err(|e| io_err_to_errno(&e))?;
                file.set_len(cipher_offset + cipher_chunk.len() as u64)
                    .map_err(|e| io_err_to_errno(&e))?;
            } else {
                let old_last_idx = old_total_chunks - 1;
                // Pre-verify old_last_idx chunk first before changing anything!
                let old_cipher_offset =
                    CryptoEngine::chunk_offset_to_cipher_offset_v3(old_last_idx);
                let avail = (raw_len - old_cipher_offset) as usize;
                let cipher_len = std::cmp::min(avail, CHUNK_DISK_SIZE_V3);
                if cipher_len < CHUNK_OVERHEAD_V3 {
                    return Err(libc::EIO);
                }
                let mut cipher_buf = vec![0u8; cipher_len];
                file.seek(SeekFrom::Start(old_cipher_offset))
                    .map_err(|e| io_err_to_errno(&e))?;
                file.read_exact(&mut cipher_buf)
                    .map_err(|e| io_err_to_errno(&e))?;

                let mut old_last_plain = Zeroizing::new(
                    self.engine
                        .decrypt_chunk_v3(&file_id, old_last_idx, true, &cipher_buf)
                        .map_err(|_| libc::EIO)?,
                );

                if new_last_idx == old_last_idx {
                    old_last_plain.resize(len_in_last, 0u8);
                    let cipher_chunk = self
                        .engine
                        .encrypt_chunk_v3(&file_id, old_last_idx, true, &old_last_plain)
                        .map_err(|_| libc::EIO)?;
                    old_last_plain.zeroize();

                    file.seek(SeekFrom::Start(old_cipher_offset))
                        .map_err(|e| io_err_to_errno(&e))?;
                    file.write_all(&cipher_chunk)
                        .map_err(|e| io_err_to_errno(&e))?;
                    file.set_len(old_cipher_offset + cipher_chunk.len() as u64)
                        .map_err(|e| io_err_to_errno(&e))?;
                } else {
                    // Update old last chunk to is_last = false and 65536 bytes
                    old_last_plain.resize(CHUNK_PLAIN_SIZE, 0u8);
                    let cipher_chunk = self
                        .engine
                        .encrypt_chunk_v3(&file_id, old_last_idx, false, &old_last_plain)
                        .map_err(|_| libc::EIO)?;
                    old_last_plain.zeroize();

                    file.seek(SeekFrom::Start(old_cipher_offset))
                        .map_err(|e| io_err_to_errno(&e))?;
                    file.write_all(&cipher_chunk)
                        .map_err(|e| io_err_to_errno(&e))?;

                    // Fill middle gap chunks
                    let mut zeros = Zeroizing::new(vec![0u8; CHUNK_PLAIN_SIZE]);
                    for gap_idx in (old_last_idx + 1)..new_last_idx {
                        let cipher_chunk = self
                            .engine
                            .encrypt_chunk_v3(&file_id, gap_idx, false, &zeros)
                            .map_err(|_| libc::EIO)?;
                        let cipher_offset = CryptoEngine::chunk_offset_to_cipher_offset_v3(gap_idx);
                        file.seek(SeekFrom::Start(cipher_offset))
                            .map_err(|e| io_err_to_errno(&e))?;
                        file.write_all(&cipher_chunk)
                            .map_err(|e| io_err_to_errno(&e))?;
                    }
                    zeros.zeroize();

                    // Write new last chunk
                    let mut last_zeros = Zeroizing::new(vec![0u8; len_in_last]);
                    let cipher_chunk = self
                        .engine
                        .encrypt_chunk_v3(&file_id, new_last_idx, true, &last_zeros)
                        .map_err(|_| libc::EIO)?;
                    last_zeros.zeroize();
                    let cipher_offset =
                        CryptoEngine::chunk_offset_to_cipher_offset_v3(new_last_idx);
                    file.seek(SeekFrom::Start(cipher_offset))
                        .map_err(|e| io_err_to_errno(&e))?;
                    file.write_all(&cipher_chunk)
                        .map_err(|e| io_err_to_errno(&e))?;
                    file.set_len(cipher_offset + cipher_chunk.len() as u64)
                        .map_err(|e| io_err_to_errno(&e))?;
                }
            }
        }

        Ok(())
    }

    /// Truncates a file to the desired plaintext length in Format v3
    pub fn truncate_file(&self, raw_path: &Path, new_plain_size: u64) -> Result<(), i32> {
        let mut file = open_raw_readwrite(raw_path, true).map_err(|e| io_err_to_errno(&e))?;
        self.truncate_file_inner(&mut file, new_plain_size)
    }

    fn lookup_inner(&self, parent: u64, name: &str) -> Result<FileAttr, i32> {
        validate_entry_name(name)?;
        self.with_current_path(parent, |parent_path| {
            let child_path = parent_path.join(name);
            let raw_child = self.to_raw_path(&child_path)?;
            let meta = fs::symlink_metadata(&raw_child).map_err(|e| io_err_to_errno(&e))?;

            let is_nameless = raw_child
                .parent()
                .zip(raw_child.file_name().and_then(OsStr::to_str))
                .is_some_and(|(raw_parent, raw_name)| is_orphan(raw_parent, raw_name));
            if is_nameless {
                self.restore_sidecar_locked(parent, name);
            }

            // Here and not after the last look at the path: a later rename then finds the inode
            let ino = self.inodes.write().get_or_insert_ino(child_path);
            Ok(self.build_file_attr(ino, &meta))
        })
    }

    /// Like `try_restore_sidecar`, for a caller without the lock of the parent directory. An entry that is
    /// just being created has no sidecar yet either; the lock waits for that.
    fn restore_sidecar_locked(&self, parent: u64, name: &str) {
        let restored = self.with_locked_paths(
            |inodes| Some((inodes.get_path(parent)?, vec![parent])),
            |parent_path| {
                let raw_child = self.to_raw_path(&parent_path.join(name))?;
                self.try_restore_sidecar(&raw_child, parent_path, name);
                Ok(())
            },
        );
        if let Err(errno) = restored {
            warn!("Could not look for the missing name file of an entry: errno {errno}");
        }
    }

    fn do_lookup(&self, parent: u64, name: &str, guard: ReplyGuard<ReplyEntry>) {
        let result = self.lookup_inner(parent, name);
        if let Some(r) = guard.take() {
            match result {
                Ok(attr) => r.entry(&TTL, &attr, Generation(0)),
                Err(errno) => r.fail(errno),
            }
        }
    }

    /// Returns the raw path an inode currently has, or `ENOENT` once it was deleted or replaced.
    fn raw_path_of_ino(&self, ino: u64) -> Result<PathBuf, i32> {
        let path = self.inodes.read().get_path(ino).ok_or(libc::ENOENT)?;
        self.to_raw_path(&path)
    }

    fn getattr_inner(&self, ino: u64, fh: Option<u64>) -> Result<FileAttr, i32> {
        let meta = match self.raw_path_of_ino(ino) {
            Ok(raw_path) => fs::symlink_metadata(&raw_path),
            // Deleted while still open: only the handle can answer
            Err(libc::ENOENT) => match fh.and_then(|v| self.handles.get(v)) {
                Some(handle) => handle.lock().metadata(),
                None => return Err(libc::ENOENT),
            },
            Err(e) => return Err(e),
        }
        .map_err(|e| io_err_to_errno(&e))?;
        Ok(self.build_file_attr(ino, &meta))
    }

    fn do_getattr(&self, ino: u64, fh: Option<u64>, guard: ReplyGuard<ReplyAttr>) {
        let result = self.getattr_inner(ino, fh);
        if let Some(r) = guard.take() {
            match result {
                Ok(attr) => r.attr(&TTL, &attr),
                Err(errno) => r.fail(errno),
            }
        }
    }

    pub fn setattr_inner(
        &self,
        ino: u64,
        fh: Option<u64>,
        mode: Option<u32>,
        size: Option<u64>,
        atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
    ) -> Result<FileAttr, i32> {
        self.inode_locks.with_locks(&[ino], || {
            let raw_path = match self.raw_path_of_ino(ino) {
                Ok(p) => p,
                // Deleted while still open: resizing (`ftruncate`) must keep working through the handle
                Err(libc::ENOENT) => {
                    let handle = fh.and_then(|v| self.handles.get(v)).ok_or(libc::ENOENT)?;
                    let mut file = handle.lock();
                    if let Some(target_size) = size {
                        self.truncate_file_inner(&mut file, target_size)?;
                    }
                    let meta = file.metadata().map_err(|e| io_err_to_errno(&e))?;
                    return Ok(self.build_file_attr(ino, &meta));
                }
                Err(e) => return Err(e),
            };

            if let Some(m) = mode {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let perm = fs::Permissions::from_mode(m & 0o7777);
                    let meta = fs::symlink_metadata(&raw_path).map_err(|e| io_err_to_errno(&e))?;
                    if meta.file_type().is_symlink() {
                        // Never follow symlinks on chmod.
                    } else if meta.is_dir() {
                        let dir_fd =
                            open_raw_dir_readonly(&raw_path).map_err(|e| io_err_to_errno(&e))?;
                        dir_fd
                            .set_permissions(perm)
                            .map_err(|e| io_err_to_errno(&e))?;
                    } else if let Some(handle) =
                        fh.filter(|&v| v != 0).and_then(|v| self.handles.get(v))
                    {
                        let file = handle.lock();
                        file.set_permissions(perm)
                            .map_err(|e| io_err_to_errno(&e))?;
                    } else {
                        let file = open_raw_readonly(&raw_path).map_err(|e| io_err_to_errno(&e))?;
                        file.set_permissions(perm)
                            .map_err(|e| io_err_to_errno(&e))?;
                    }
                }
            }

            if let Some(target_size) = size {
                if let Some(handle) = fh.and_then(|v| self.handles.get(v)) {
                    let mut file = handle.lock();
                    self.truncate_file_inner(&mut file, target_size)?;
                } else {
                    let mut file = self.open_raw_of_ino(ino, true)?;
                    self.truncate_file_inner(&mut file, target_size)?;
                }
            }

            // After the resize, which would overwrite the requested mtime
            if atime.is_some() || mtime.is_some() {
                let times = [
                    time_or_now_to_timespec(atime),
                    time_or_now_to_timespec(mtime),
                ];
                let c_raw_path = std::ffi::CString::new(raw_path.as_os_str().as_bytes())
                    .map_err(|_| libc::EINVAL)?;
                // SAFETY: `c_raw_path` is a valid NUL-terminated path and `times` is a 2-element `libc::timespec` array.
                let ret = unsafe {
                    libc::utimensat(
                        libc::AT_FDCWD,
                        c_raw_path.as_ptr(),
                        times.as_ptr(),
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                };
                if ret != 0 {
                    return Err(io_err_to_errno(&std::io::Error::last_os_error()));
                }
            }

            let meta = fs::symlink_metadata(&raw_path).map_err(|e| io_err_to_errno(&e))?;
            Ok(self.build_file_attr(ino, &meta))
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn do_setattr(
        &self,
        ino: u64,
        fh: Option<u64>,
        mode: Option<u32>,
        size: Option<u64>,
        atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        guard: ReplyGuard<ReplyAttr>,
    ) {
        match self.setattr_inner(ino, fh, mode, size, atime, mtime) {
            Ok(attr) => {
                if let Some(r) = guard.take() {
                    r.attr(&TTL, &attr);
                }
            }
            Err(errno) => {
                if let Some(r) = guard.take() {
                    r.fail(errno);
                }
            }
        }
    }

    /// Decrypts a raw directory entry name, resolving long names through their sidecar file.
    fn decrypt_raw_name(&self, raw_dir: &Path, raw_name: &str, dir_id: &str) -> Option<String> {
        if !is_longname_file(raw_name) {
            return decrypt_filename(&self.engine, raw_name, Some(dir_id)).ok();
        }
        let mut sidecar = String::new();
        open_raw_readonly(&raw_dir.join(longname_sidecar_for(raw_name)))
            .and_then(|f| f.take(MAX_SIDECAR_SIZE + 1).read_to_string(&mut sidecar))
            .ok()?;
        if sidecar.len() as u64 > MAX_SIDECAR_SIZE {
            return None;
        }
        let enc_name = sidecar.trim();
        if hash_long_cipher_name(enc_name) != raw_name {
            return None;
        }
        decrypt_filename(&self.engine, enc_name, Some(dir_id)).ok()
    }

    /// Reads a raw directory and decrypts the names in it with the given identity.
    fn read_raw_listing(&self, raw_dir: &Path, dir_id: &str) -> Result<RawListing, i32> {
        let mut listing = RawListing {
            entries: Vec::new(),
            decrypted: 0,
            undecryptable: 0,
            orphans: 0,
        };
        for entry_res in fs::read_dir(raw_dir).map_err(|e| io_err_to_errno(&e))? {
            let entry = entry_res.map_err(|e| io_err_to_errno(&e))?;

            let raw_file_name = match entry.file_name().into_string() {
                Ok(s) => s,
                Err(_) => continue,
            };

            if raw_file_name == DIRIV_FILENAME
                || raw_file_name == VAULT_META_FILENAME
                || is_longname_sidecar(&raw_file_name)
            {
                continue;
            }

            let is_encrypted = looks_encrypted(&raw_file_name);
            let Some(plain_file_name) = self.decrypt_raw_name(raw_dir, &raw_file_name, dir_id)
            else {
                listing.undecryptable += usize::from(is_encrypted);
                listing.orphans += usize::from(is_orphan(raw_dir, &raw_file_name));
                continue;
            };

            if plain_file_name == DIRIV_FILENAME {
                continue;
            }

            let ft = match entry.file_type() {
                Ok(t) if t.is_dir() => FileType::Directory,
                Ok(t) if t.is_symlink() => FileType::Symlink,
                _ => FileType::RegularFile,
            };

            listing.decrypted += usize::from(is_encrypted);
            listing.entries.push((ft, plain_file_name));
        }
        Ok(listing)
    }

    /// Reads and decrypts a whole directory.
    fn list_dir(&self, ino: u64) -> Result<Vec<(u64, FileType, String)>, i32> {
        let dir_path = self.inodes.read().get_path(ino).ok_or(libc::ENOENT)?;
        let raw_dir = self.to_raw_path(&dir_path)?;

        // Listing never creates an identity: another device may still be uploading it
        let mut dir_id = match self.get_or_create_dir_id(&raw_dir, &dir_path, false) {
            Ok(id) => id,
            // No identity, and no encrypted entries or only orphans: nothing in it has a readable name
            Err(libc::ENOENT) if raw_dir.is_dir() => String::new(),
            Err(errno) => return Err(errno),
        };

        let mut listing = self.read_raw_listing(&raw_dir, &dir_id)?;
        if listing.has_foreign_names() && self.may_reload_dir_id(&dir_path) {
            // Recorded first, in case the directory cannot be read again
            self.record_undecryptable(&dir_path, listing.undecryptable);
            if let Some(new_id) =
                self.reload_dir_id(&raw_dir, &dir_path, &dir_id, listing.decrypted > 0)
            {
                listing = self.read_raw_listing(&raw_dir, &new_id)?;
                dir_id = new_id;
            }
        }
        self.record_undecryptable(&dir_path, listing.undecryptable);
        if listing.decrypted > 0 {
            self.proven_dir_ids.write().insert(dir_path.clone(), dir_id);
        } else {
            self.proven_dir_ids.write().remove(&dir_path);
        }

        if listing.undecryptable > 0 {
            error!(
                "{} entries in {:?} cannot be decrypted with its {}; {} of them have lost their name file",
                listing.undecryptable, raw_dir, DIRIV_FILENAME, listing.orphans
            );
            // Nothing decrypts: the directory identity is wrong. Report an error instead of an empty listing,
            // which sync would take for a mass deletion. Orphans say nothing about the identity; sync learns
            // from the recorded number that names are missing.
            if listing.decrypted == 0 && listing.has_foreign_names() {
                return Err(libc::EIO);
            }
        }

        let mut inodes = self.inodes.write();
        let parent_ino = match dir_path.parent() {
            Some(p) => inodes.get_or_insert_ino(p.to_path_buf()),
            None => FUSE_ROOT_ID,
        };
        let mut collected: Vec<(u64, FileType, String)> = vec![
            (ino, FileType::Directory, ".".to_string()),
            (parent_ino, FileType::Directory, "..".to_string()),
        ];
        for (ft, name) in listing.entries {
            collected.push((inodes.get_or_insert_ino(dir_path.join(&name)), ft, name));
        }
        Ok(collected)
    }

    /// Returns the listing behind a directory handle. Reading from offset 0 (also `rewinddir`) takes a
    /// fresh one; later offsets continue in the listing they came from.
    fn dir_listing(&self, ino: u64, fh: u64, offset: u64) -> Result<DirListing, i32> {
        if offset > 0 {
            if let Some(listing) = self.dir_handles.get(fh) {
                return Ok(listing);
            }
        }
        let listing = Arc::new(self.list_dir(ino)?);
        self.dir_handles.store(fh, &listing);
        Ok(listing)
    }

    fn do_readdir(&self, ino: u64, fh: u64, offset: u64, guard: ReplyGuard<ReplyDirectory>) {
        let listing = self.dir_listing(ino, fh, offset);
        let Some(mut reply) = guard.take() else {
            return;
        };
        match listing {
            Ok(entries) => {
                // An entry's offset is the position to resume from, i.e. the one after it
                for (idx, (child_ino, ft, name)) in entries.iter().enumerate().skip(offset as usize)
                {
                    if reply.add(INodeNo(*child_ino), idx as u64 + 1, *ft, name) {
                        break;
                    }
                }
                reply.ok();
            }
            Err(errno) => reply.fail(errno),
        }
    }

    /// Lets rclone use a file at a path where its cache still has a folder that another computer has removed.
    fn make_room_in_cache(&self, raw_path: &Path) {
        let Some(cache) = self.known_raw_cache() else {
            return;
        };
        let Ok(rel) = raw_path.strip_prefix(&self.raw_root) else {
            return;
        };
        // The local question first, it is nearly always answered with no
        if !fs::symlink_metadata(cache.files.join(rel)).is_ok_and(|meta| meta.is_dir()) {
            return;
        }
        let is_folder_gone = match fs::symlink_metadata(raw_path) {
            Ok(meta) => !meta.is_dir(),
            Err(e) => e.kind() == std::io::ErrorKind::NotFound,
        };
        if !is_folder_gone {
            return;
        }
        match cache.drop_removed_dir(rel) {
            Ok(()) => info!("Removed the cached folder at {rel:?}, which is no folder any more"),
            Err(e) => warn!("Could not remove the cached folder at {rel:?}: {e}"),
        }
    }

    /// Opens the raw file of an inode. Never returns another file that has taken over the path.
    fn open_raw_of_ino(&self, ino: u64, want_write: bool) -> Result<File, i32> {
        self.with_current_path(ino, |path| {
            let raw_path = self.to_raw_path(path)?;
            self.make_room_in_cache(&raw_path);
            let opened = if want_write {
                self.path_is_used(&raw_path);
                open_raw_readwrite(&raw_path, false)
            } else {
                open_raw_readonly(&raw_path)
            };
            opened.map_err(|e| io_err_to_errno(&e))
        })
    }

    pub fn open_inner(&self, ino: u64, flags: i32) -> Result<u64, i32> {
        let acc_mode = flags & libc::O_ACCMODE;
        let want_write = acc_mode == libc::O_WRONLY || acc_mode == libc::O_RDWR;
        let mut file = self.open_raw_of_ino(ino, want_write)?;

        if want_write && (flags & libc::O_TRUNC) != 0 {
            self.inode_locks
                .with_locks(&[ino], || self.truncate_file_inner(&mut file, 0))?;
        }

        Ok(self.handles.insert(file))
    }

    fn do_open(&self, ino: u64, flags: i32, guard: ReplyGuard<ReplyOpen>) {
        match self.open_inner(ino, flags) {
            Ok(fh) => {
                if let Some(r) = guard.take() {
                    r.opened(FileHandle(fh), FopenFlags::empty());
                } else {
                    self.handles.remove(fh);
                }
            }
            Err(errno) => {
                if let Some(r) = guard.take() {
                    r.fail(errno);
                }
            }
        }
    }

    // Reads and writes go through the open handle without looking at the path, so they keep working after
    // the file was deleted or replaced, as POSIX requires.
    fn read_inner(&self, ino: u64, fh: u64, offset: u64, size: usize) -> Result<Vec<u8>, i32> {
        match self.handles.get(fh) {
            Some(handle) => self.read_payload_from_file(&mut handle.lock(), offset, size),
            None => self.read_payload(&self.raw_path_of_ino(ino)?, offset, size),
        }
    }

    fn write_inner(&self, ino: u64, fh: u64, offset: u64, data: &[u8]) -> Result<usize, i32> {
        match self.handles.get(fh) {
            Some(handle) => self.write_payload_to_file(&mut handle.lock(), offset, data),
            None => {
                let raw_path = self.raw_path_of_ino(ino)?;
                self.path_is_used(&raw_path);
                self.write_payload(&raw_path, offset, data)
            }
        }
    }

    fn do_read(&self, ino: u64, fh: u64, offset: u64, size: usize, guard: ReplyGuard<ReplyData>) {
        self.inode_locks
            .with_locks(&[ino], || match self.read_inner(ino, fh, offset, size) {
                Ok(mut data) => {
                    if let Some(r) = guard.take() {
                        r.data(&data);
                    }
                    data.zeroize();
                }
                Err(e) => {
                    if let Some(r) = guard.take() {
                        r.fail(e);
                    }
                }
            });
    }

    fn do_write(
        &self,
        ino: u64,
        fh: u64,
        offset: u64,
        mut data: Vec<u8>,
        guard: ReplyGuard<ReplyWrite>,
    ) {
        self.inode_locks.with_locks(&[ino], || {
            let result = self.write_inner(ino, fh, offset, &data);
            data.zeroize();

            match result {
                Ok(written) => {
                    if let Some(r) = guard.take() {
                        r.written(written as u32);
                    }
                }
                Err(e) => {
                    if let Some(r) = guard.take() {
                        r.fail(e);
                    }
                }
            }
        });
    }

    pub fn create_inner(
        &self,
        parent: u64,
        name: &str,
        mode: u32,
        umask: u32,
        flags: i32,
    ) -> Result<(FileAttr, u64), i32> {
        validate_entry_name(name)?;
        self.with_child_locked(parent, name, |paths| {
            let (parent_path, child_path) = (&paths.parent, &paths.child);
            let _trash_guard = self.lock_trash_for(&[child_path]);
            let parent_dir_id = self.confirm_dir_id(parent_path)?;
            let raw_child = self.to_raw_path_for_write(child_path)?;
            let effective_mode = (mode & !umask) & 0o7777;
            let is_excl = (flags & libc::O_EXCL) != 0;
            let acc_mode = flags & libc::O_ACCMODE;
            let want_write = acc_mode == libc::O_WRONLY || acc_mode == libc::O_RDWR;

            self.make_room_in_cache(&raw_child);
            let file = match open_raw_create(&raw_child, true, Some(effective_mode)) {
                Ok(mut f) => {
                    let (v3_header, _) = self.engine.create_v3_header();
                    if let Err(err) = f.write_all(&v3_header) {
                        let _ = fs::remove_file(&raw_child);
                        return Err(io_err_to_errno(&err));
                    }

                    let raw_parent = match raw_child.parent() {
                        Some(p) => p,
                        None => &self.raw_root,
                    };
                    if let Err(errno) =
                        self.write_longname_sidecar_if_needed(raw_parent, parent_path, name)
                    {
                        let _ = fs::remove_file(&raw_child);
                        return Err(errno);
                    }
                    f
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists && !is_excl => {
                    // First, so that nothing is written to a file that stays invisible
                    self.restore_sidecar(&raw_child, parent_path, name)?;
                    if (flags & libc::O_TRUNC) != 0 {
                        let mut f = open_raw_readwrite(&raw_child, false)
                            .map_err(|e| io_err_to_errno(&e))?;
                        self.truncate_file_inner(&mut f, 0)?;
                        f
                    } else if want_write {
                        let mut f = open_raw_readwrite(&raw_child, false)
                            .map_err(|e| io_err_to_errno(&e))?;
                        self.init_header_if_empty(&mut f)?;
                        f
                    } else {
                        open_raw_readonly(&raw_child).map_err(|e| io_err_to_errno(&e))?
                    }
                }
                Err(err) => {
                    if err.kind() == std::io::ErrorKind::AlreadyExists {
                        self.try_restore_sidecar(&raw_child, parent_path, name);
                    }
                    return Err(io_err_to_errno(&err));
                }
            };
            self.prove_dir_id(parent_path, &parent_dir_id, &raw_child);

            let meta = fs::symlink_metadata(&raw_child).map_err(|e| io_err_to_errno(&e))?;
            let ino = self.inodes.write().get_or_insert_ino(child_path.clone());
            let attr = self.build_file_attr(ino, &meta);
            let fh = self.handles.insert(file);
            Ok((attr, fh))
        })
    }

    fn do_create(
        &self,
        parent: u64,
        name: &str,
        mode: u32,
        umask: u32,
        flags: i32,
        guard: ReplyGuard<ReplyCreate>,
    ) {
        match self.create_inner(parent, name, mode, umask, flags) {
            Ok((attr, fh)) => {
                if let Some(r) = guard.take() {
                    r.created(
                        &TTL,
                        &attr,
                        Generation(0),
                        FileHandle(fh),
                        FopenFlags::empty(),
                    );
                } else {
                    self.handles.remove(fh);
                }
            }
            Err(errno) => {
                if let Some(r) = guard.take() {
                    r.fail(errno);
                }
            }
        }
    }

    /// Removes a directory that could not be created completely.
    ///
    /// rclone also reports success for a directory that another device has already created. If it may hold
    /// names of that device, everything stays in place: without the identity file they would be lost.
    fn undo_mkdir(&self, raw_dir: &Path, rel_dir: &Path) {
        if matches!(has_encrypted_entries(raw_dir), Ok(false)) {
            // Best effort: an empty directory that stays behind does no harm
            let _ = fs::remove_file(raw_dir.join(DIRIV_FILENAME));
            if fs::remove_dir(raw_dir).is_ok() {
                self.clear_stale_cache_dir(raw_dir);
            }
        }
        self.forget_dirs_in(rel_dir);
    }

    pub fn mkdir_inner(
        &self,
        parent: u64,
        name: &str,
        mode: u32,
        umask: u32,
    ) -> Result<FileAttr, i32> {
        validate_entry_name(name)?;
        self.with_parent_locked(parent, name, |paths| {
            let (parent_path, child_path) = (&paths.parent, &paths.child);
            let _trash_guard = self.lock_trash_for(&[child_path]);
            let parent_dir_id = self.confirm_dir_id(parent_path)?;
            let raw_child = self.to_raw_path_for_write(child_path)?;
            let effective_mode = (mode & !umask) & 0o7777;

            let mut builder = DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(effective_mode);
            }
            if let Err(err) = builder.create(&raw_child) {
                if err.kind() == std::io::ErrorKind::AlreadyExists {
                    self.try_restore_sidecar(&raw_child, parent_path, name);
                }
                return Err(io_err_to_errno(&err));
            }
            // What is cached belongs to an earlier directory of this name, which another device has moved
            // away. Without this the new directory would not get an identity file.
            self.forget_dirs_in(child_path);

            if let Err(errno) = self.get_or_create_dir_id(&raw_child, child_path, true) {
                // Best effort, as in `undo_mkdir`
                if fs::remove_dir(&raw_child).is_ok() {
                    self.clear_stale_cache_dir(&raw_child);
                }
                return Err(errno);
            }

            let raw_parent = match raw_child.parent() {
                Some(p) => p,
                None => &self.raw_root,
            };
            if let Err(errno) = self.write_longname_sidecar_if_needed(raw_parent, parent_path, name)
            {
                self.undo_mkdir(&raw_child, child_path);
                return Err(errno);
            }
            self.prove_dir_id(parent_path, &parent_dir_id, &raw_child);

            let meta = fs::symlink_metadata(&raw_child).map_err(|e| io_err_to_errno(&e))?;
            let ino = self.inodes.write().get_or_insert_ino(child_path.clone());
            Ok(self.build_file_attr(ino, &meta))
        })
    }

    fn do_mkdir(
        &self,
        parent: u64,
        name: &str,
        mode: u32,
        umask: u32,
        guard: ReplyGuard<ReplyEntry>,
    ) {
        match self.mkdir_inner(parent, name, mode, umask) {
            Ok(attr) => {
                if let Some(r) = guard.take() {
                    r.entry(&TTL, &attr, Generation(0));
                }
            }
            Err(errno) => {
                if let Some(r) = guard.take() {
                    r.fail(errno);
                }
            }
        }
    }

    pub fn unlink_inner(&self, parent: u64, name: &str) -> Result<(), i32> {
        validate_entry_name(name)?;
        self.with_parent_locked(parent, name, |paths| {
            let (parent_path, child_path) = (&paths.parent, &paths.child);
            // Never held on the way to `move_to_trash`, which is only for files outside the Trash
            let _trash_guard = self.lock_trash_for(&[child_path]);
            let raw_child = self.to_raw_path(child_path)?;
            let is_regular_file = match fs::symlink_metadata(&raw_child) {
                Ok(meta) => meta.is_file(),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
                Err(err) => return Err(io_err_to_errno(&err)),
            };

            if !Self::is_in_trash(child_path) && !Self::should_bypass_trash(name) && is_regular_file
            {
                return self.move_to_trash(parent_path, child_path, name, &raw_child);
            }

            let uploads = self.uploads_at(&raw_child, name, None);
            let mut remove_res = fs::remove_file(&raw_child);
            if let Err(ref err) = remove_res {
                if err.kind() != std::io::ErrorKind::NotFound {
                    for _ in 0..3 {
                        std::thread::sleep(Duration::from_millis(100));
                        remove_res = fs::remove_file(&raw_child);
                        if remove_res.is_ok()
                            || remove_res.as_ref().err().map(|e| e.kind())
                                == Some(std::io::ErrorKind::NotFound)
                        {
                            break;
                        }
                    }
                }
            }

            if let Err(err) = remove_res {
                if err.kind() != std::io::ErrorKind::NotFound {
                    return Err(io_err_to_errno(&err));
                }
            }

            self.note_cancelled_uploads(uploads);
            self.remove_longname_sidecar_if_any(&raw_child);
            self.inodes.write().remove(child_path);
            Ok(())
        })
    }

    fn do_unlink(&self, parent: u64, name: &str, guard: ReplyGuard<ReplyEmpty>) {
        match self.unlink_inner(parent, name) {
            Ok(()) => {
                if let Some(r) = guard.take() {
                    r.ok();
                }
            }
            Err(errno) => {
                if let Some(r) = guard.take() {
                    r.fail(errno);
                }
            }
        }
    }

    /// Makes rclone forget the raw directory that was just removed at `raw_path`.
    ///
    /// rclone keeps an empty directory in its cache, and then a file that is renamed to this path can neither
    /// be read nor uploaded (measured with v1.76). So the empty directories are removed from its cache. If the place of
    /// the cache is not known, creating a file at the path makes rclone do it. That costs requests to the cloud, and
    /// fails if rclone's notes still have a directory with content there.
    ///
    /// Best effort: the directory is gone either way. The caller holds the locks that keep other operations
    /// from replacing the file before it is removed again.
    fn clear_stale_cache_dir(&self, raw_path: &Path) {
        let caches = self.raw_cache.get().zip(self.raw_cache_notes.get());
        if let Some(((cache, notes), rel)) = caches.zip(raw_path.strip_prefix(&self.raw_root).ok())
        {
            let cleared = [cache, notes].map(|dir| remove_empty_dirs(&dir.join(rel)));
            if cleared.iter().all(Result::is_ok) {
                return;
            }
            tracing::debug!("Not all cached directories of {raw_path:?} are empty: {cleared:?}");
        }
        match open_raw_create(raw_path, true, Some(0o600)) {
            Ok(file) => drop(file),
            Err(e) => {
                warn!("Could not clear the cached directory of {raw_path:?}: {e}");
                return;
            }
        }
        if let Err(e) = fs::remove_file(raw_path) {
            error!("An empty file stays behind at {raw_path:?}, where a folder was removed: {e}");
        }
    }

    /// Cleans up at the path of a raw directory that was just removed. The sidecar file goes last, and only
    /// if nothing is left at the path.
    fn clean_up_removed_dir(&self, raw_dir: &Path) {
        self.clear_stale_cache_dir(raw_dir);
        self.remove_sidecar_of_free_path(raw_dir);
    }

    /// Returns the files that do not keep a raw directory from being empty: its identity file, sidecars
    /// without an entry, unfinished sidecars and marker files. Fails with `ENOTEMPTY` if it holds anything else.
    fn files_of_empty_dir(raw_dir: &Path) -> Result<Vec<PathBuf>, i32> {
        let mut meta_files = Vec::new();
        for entry_res in fs::read_dir(raw_dir).map_err(|e| io_err_to_errno(&e))? {
            let entry = entry_res.map_err(|e| io_err_to_errno(&e))?;
            // A symlink or a folder is content, whatever its name is: Aksync only creates regular files here,
            // and the names of marker files are not encrypted, so a user can create both
            if !entry
                .file_type()
                .map_err(|e| io_err_to_errno(&e))?
                .is_file()
            {
                return Err(libc::ENOTEMPTY);
            }
            let file_name = entry.file_name();
            let file_name_str = file_name.to_string_lossy();
            if file_name_str == DIRIV_FILENAME
                || file_name_str == VAULT_META_FILENAME
                || file_name_str == ".nomedia"
                || file_name_str == ".directory"
                || file_name_str.starts_with(DIRIV_TMP_PREFIX)
                || is_longname_sidecar_tmp(&file_name_str)
            {
                meta_files.push(entry.path());
            } else if is_longname_sidecar(&file_name_str) {
                let main_file_name = file_name_str.trim_end_matches(LONGNAME_SUFFIX);
                let main_file_path = raw_dir.join(main_file_name);
                if fs::symlink_metadata(&main_file_path).is_ok() {
                    return Err(libc::ENOTEMPTY);
                }
                meta_files.push(entry.path());
            } else {
                // Any other file or subdirectory is real user data (whether decryptable or not)
                return Err(libc::ENOTEMPTY);
            }
        }
        Ok(meta_files)
    }

    /// Lets the upload of the identity file of a new directory end, before the directory is removed. If rclone cancels it,
    /// the cloud often has the file already, and refuses to remove the directory that rclone takes for empty (`EIO`).
    fn await_identity_upload(&self, raw_dir: &Path) {
        let Some(cache) = self.known_raw_cache() else {
            return;
        };
        let Ok(rel) = raw_dir.strip_prefix(&self.raw_root) else {
            return;
        };
        let id_file = rel.join(DIRIV_FILENAME);
        let is_new = fs::metadata(cache.files.join(&id_file))
            .and_then(|meta| meta.modified())
            .and_then(|time| time.elapsed().map_err(std::io::Error::other))
            .is_ok_and(|age| (UNSENT_IDENTITY_AGE..NEW_IDENTITY_AGE).contains(&age));
        // An older one waits because the cloud does not answer, and that can last
        if !is_new {
            return;
        }
        let deadline = Instant::now() + IDENTITY_UPLOAD_LIMIT;
        while cache.is_waiting(&id_file).unwrap_or(false) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Removes a raw directory that has no content, together with its identity and everything cached about
    /// it. The caller holds the locks of the directory and its parent, and of the Trash if it is in there.
    fn remove_empty_raw_dir(&self, raw_dir: &Path, rel_dir: &Path) -> Result<(), i32> {
        let meta_files = Self::files_of_empty_dir(raw_dir)?;

        // Kept to put it back if the directory turns out not to be removable
        let diriv_path = raw_dir.join(DIRIV_FILENAME);
        let saved_diriv = read_dir_id_header(&diriv_path).map_err(|e| io_err_to_errno(&e))?;

        // Only remove known metadata files
        for meta in meta_files {
            let _ = fs::remove_file(&meta);
        }

        let mut remove_res = fs::remove_dir(raw_dir);
        if remove_res.is_err() {
            for _ in 0..3 {
                std::thread::sleep(Duration::from_millis(100));
                remove_res = fs::remove_dir(raw_dir);
                if remove_res.is_ok()
                    || remove_res.as_ref().err().map(|e| e.kind())
                        == Some(std::io::ErrorKind::NotFound)
                {
                    break;
                }
            }
        }

        if let Err(err) = remove_res {
            if err.kind() != std::io::ErrorKind::NotFound {
                // Without its identity file, names written to this directory later would be lost
                let restored = saved_diriv.is_some_and(|bytes| {
                    open_raw_create(&diriv_path, true, None)
                        .and_then(|mut f| f.write_all(&bytes).and_then(|()| f.sync_all()))
                        .is_ok()
                });
                if !restored {
                    self.forget_dirs(rel_dir, |dir| dir == rel_dir);
                }
                return Err(io_err_to_errno(&err));
            }
        }

        self.clean_up_removed_dir(raw_dir);
        self.forget_dirs_in(rel_dir);
        self.inodes.write().remove(rel_dir);
        Ok(())
    }

    pub fn rmdir_inner(&self, parent: u64, name: &str) -> Result<(), i32> {
        validate_entry_name(name)?;
        // Before the locks, which would keep others waiting
        let path = self
            .inodes
            .read()
            .child_paths(parent, name)
            .map(|p| p.child);
        if let Some(Ok(raw_dir)) = path.map(|path| self.to_raw_path(&path)) {
            if Self::files_of_empty_dir(&raw_dir).is_ok() {
                self.await_identity_upload(&raw_dir);
            }
        }
        // The directory itself is locked too, so nothing can be created in it while it is taken apart
        self.with_child_locked(parent, name, |paths| {
            let _trash_guard = self.lock_trash_for(&[&paths.child]);
            let raw_child = self.to_raw_path(&paths.child)?;
            self.remove_empty_raw_dir(&raw_child, &paths.child)
        })
    }

    fn do_rmdir(&self, parent: u64, name: &str, guard: ReplyGuard<ReplyEmpty>) {
        let result = self.rmdir_inner(parent, name);
        if let Some(r) = guard.take() {
            match result {
                Ok(()) => r.ok(),
                Err(errno) => r.fail(errno),
            }
        }
    }

    /// Checks whether an entry may be renamed to `raw_new`, and returns true if an empty directory has to be
    /// removed there first. Changes nothing.
    ///
    /// The raw side cannot be trusted with this: rclone merges a directory into an existing one, also if that
    /// has content, and then the names of one of the two are lost with its identity file.
    fn replaces_empty_dir(
        old_meta: &fs::Metadata,
        raw_new: &Path,
        flags: u32,
    ) -> Result<bool, i32> {
        let new_meta = match fs::symlink_metadata(raw_new) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(io_err_to_errno(&e)),
        };
        #[cfg(target_os = "linux")]
        if (flags & libc::RENAME_NOREPLACE) != 0 {
            return Err(libc::EEXIST);
        }
        match (old_meta.is_dir(), new_meta.is_dir()) {
            (false, false) => Ok(false),
            (true, false) => Err(libc::ENOTDIR),
            (false, true) => Err(libc::EISDIR),
            (true, true) => Self::files_of_empty_dir(raw_new).map(|_| true),
        }
    }

    pub fn rename_inner(
        &self,
        parent: u64,
        name: &str,
        newparent: u64,
        newname: &str,
        flags: u32,
    ) -> Result<(), i32> {
        validate_entry_name(name)?;
        validate_entry_name(newname)?;

        if parent == newparent && name == newname {
            return Ok(());
        }

        if flags != 0 {
            #[cfg(target_os = "linux")]
            {
                let noreplace = libc::RENAME_NOREPLACE;
                if (flags & !noreplace) != 0 {
                    return Err(libc::EINVAL);
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                return Err(libc::EINVAL);
            }
        }

        let resolve = |inodes: &InodeTable| {
            let old = inodes.child_paths(parent, name)?;
            let new = inodes.child_paths(newparent, newname)?;
            let mut inos = vec![parent, newparent];
            inos.extend(old.child_ino);
            inos.extend(new.child_ino);
            Some(((old.child, new), inos))
        };
        self.with_locked_paths(resolve, |(old_child, new)| {
            let (newparent_path, new_child) = (&new.parent, &new.child);
            let _trash_guard = self.lock_trash_for(&[old_child, new_child]);
            let new_parent_id = self.confirm_dir_id(newparent_path)?;
            let raw_old = self.to_raw_path(old_child)?;
            let raw_new = self.to_raw_path_for_write(new_child)?;

            let old_meta = fs::symlink_metadata(&raw_old).map_err(|e| io_err_to_errno(&e))?;

            let replaces_empty_dir = Self::replaces_empty_dir(&old_meta, &raw_new, flags)?;

            if old_meta.is_dir() {
                self.save_dir_id_before_rename(&raw_old, old_child)?;
            }
            if replaces_empty_dir {
                // As late as possible: if one of the next steps fails, only an empty directory is lost
                self.remove_empty_raw_dir(&raw_new, new_child)?;
                match fs::symlink_metadata(&raw_new) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(io_err_to_errno(&e)),
                    // Something new, which must not be replaced or merged
                    Ok(_) => return Err(libc::EEXIST),
                }
            }

            // This also restores the name of an orphan that is about to be replaced
            let sidecar = self.write_sidecar_for(&raw_new, newparent_path, newname)?;
            let is_symlink = old_meta.file_type().is_symlink();
            let moved = if is_symlink && parent != newparent {
                // O2: Symlinks are cryptographically bound to parent directory via AAD (dir_id).
                // Re-encrypt symlink under new parent directory's dir_id.
                self.read_symlink(old_child)
                    .and_then(|target| self.create_symlink(newparent_path, newname, &target))
                    .map(|_| {
                        // Best effort: if the old link stays behind, it keeps its name
                        let _ = fs::remove_file(&raw_old);
                    })
            } else {
                if old_meta.is_file() {
                    self.check_cached_copy(&raw_old);
                }
                let rel_new = raw_new.strip_prefix(&self.raw_root).ok();
                if let Some((notices, rel_new)) = self.notices.get().zip(rel_new) {
                    notices.tree_is_used(rel_new);
                }
                let uploads = self.uploads_at(&raw_old, name, Some(&raw_new));
                self.rename_raw(&raw_old, &raw_new)
                    .map(|()| self.note_cancelled_uploads(uploads))
                    .map_err(|e| io_err_to_errno(&e))
            };
            if let Err(errno) = moved {
                self.undo_sidecar(&raw_new, sidecar);
                return Err(errno);
            }
            self.remove_sidecar_of_free_path(&raw_old);

            self.inodes.write().rename(old_child, new_child.clone());
            self.move_dir_ids(old_child, new_child);
            self.prove_dir_id(newparent_path, &new_parent_id, &raw_new);

            Ok(())
        })
    }

    fn do_rename(
        &self,
        parent: u64,
        name: &str,
        newparent: u64,
        newname: &str,
        flags: u32,
        guard: ReplyGuard<ReplyEmpty>,
    ) {
        match self.rename_inner(parent, name, newparent, newname, flags) {
            Ok(()) => {
                if let Some(r) = guard.take() {
                    r.ok();
                }
            }
            Err(errno) => {
                if let Some(r) = guard.take() {
                    r.fail(errno);
                }
            }
        }
    }

    /// Fails if the identity of the vault root is unknown. Resolving a path would create it otherwise.
    fn require_root_id(&self) -> Result<(), i32> {
        if self.cached_dir_id(Path::new(""), false).is_some() {
            return Ok(());
        }
        match self.read_dir_id_file(&self.raw_root) {
            Ok(DirIdFile::Valid(_)) => Ok(()),
            Ok(DirIdFile::Missing | DirIdFile::Truncated | DirIdFile::Damaged) | Err(_) => {
                Err(libc::EIO)
            }
        }
    }

    /// Returns the path below the raw root at which the entry `name` of `rel_dir` is stored, or `rel_dir`
    /// itself if `name` is empty. Nothing has to exist there. Fails with `ENODATA` if a directory on the way has no
    /// identity yet, which the first file that is written there gives it.
    fn query_raw_path(&self, rel_dir: &Path, name: &str) -> Result<PathBuf, i32> {
        vault_query::check_entry_name(name)?;
        let is_id_file = name == DIRIV_FILENAME;
        let rel_path = if name.is_empty() || is_id_file {
            rel_dir.to_path_buf()
        } else {
            rel_dir.join(name)
        };
        if !rel_path.as_os_str().is_empty() {
            self.require_root_id()?;
        }
        let raw_path = self.to_raw_path(&rel_path).map_err(|errno| match errno {
            libc::ENOENT => libc::ENODATA,
            other => other,
        })?;
        let mut below_root = raw_path
            .strip_prefix(&self.raw_root)
            .map_err(|_| libc::EIO)?
            .to_path_buf();
        if is_id_file {
            below_root.push(DIRIV_FILENAME);
        }
        Ok(below_root)
    }

    /// Returns the plaintext path that belongs to a path below the raw root.
    fn query_plain_path(&self, raw_path: &str) -> Result<PathBuf, i32> {
        vault_query::check_relative_path(raw_path)?;
        let mut plain_path = PathBuf::new();
        if raw_path.is_empty() {
            return Ok(plain_path);
        }
        self.require_root_id()?;

        let mut raw_dir = self.raw_root.clone();
        let mut parts = raw_path.split('/').peekable();
        while let Some(raw_name) = parts.next() {
            let is_last = parts.peek().is_none();
            let is_id_file = raw_name == DIRIV_FILENAME || raw_name.starts_with(DIRIV_TMP_PREFIX);
            if is_id_file || raw_name == VAULT_META_FILENAME || is_longname_sidecar(raw_name) {
                // These are files, so nothing can be below them
                if !is_last {
                    return Err(libc::EINVAL);
                }
            }
            if is_id_file {
                plain_path.push(DIRIV_FILENAME);
            } else if raw_name == VAULT_META_FILENAME {
                plain_path.push(VAULT_META_FILENAME);
            } else {
                let dir_id = self
                    .get_or_create_dir_id(&raw_dir, &plain_path, false)
                    .map_err(|_| libc::EIO)?;
                // A sidecar file belongs to the entry whose name it holds
                let entry_name = if is_longname_sidecar(raw_name) {
                    raw_name.strip_suffix(LONGNAME_SUFFIX).unwrap_or(raw_name)
                } else {
                    raw_name
                };
                let plain_name = self
                    .decrypt_raw_name(&raw_dir, entry_name, &dir_id)
                    .ok_or(libc::EIO)?;
                plain_path.push(plain_name);
            }
            raw_dir.push(raw_name);
        }
        Ok(plain_path)
    }

    /// Answers a question of the daemon about a vault directory (see `vault_query`).
    fn answer_query(
        &self,
        ino: u64,
        query: VaultQuery,
        request: &[u8],
    ) -> Result<PathMessage, i32> {
        let request = PathMessage::from_bytes(request)?;
        let rel_dir = self.inodes.read().get_path(ino).ok_or(libc::ENOENT)?;
        let (path, undecryptable) = match query {
            VaultQuery::RawPath => {
                let path = self.query_raw_path(&rel_dir, request.path()?)?;
                let undecryptable = self
                    .undecryptable
                    .lock()
                    .get(&rel_dir)
                    .map_or(0, |n| n.count);
                (path, undecryptable)
            }
            VaultQuery::PlainPath => {
                if ino != FUSE_ROOT_ID {
                    return Err(libc::EPERM);
                }
                (self.query_plain_path(request.path()?)?, 0)
            }
            VaultQuery::RemoveStaleCopy | VaultQuery::DropStaleCopy => {
                if ino != FUSE_ROOT_ID {
                    return Err(libc::EPERM);
                }
                let is_kept = query == VaultQuery::DropStaleCopy;
                let answer = self.settle_stale_copy(request.path()?, is_kept)?;
                (PathBuf::new(), u32::from(answer == StaleCopyAnswer::Later))
            }
        };
        PathMessage::new(path.to_str().ok_or(libc::EIO)?, undecryptable)
    }

    fn do_query(&self, ino: u64, query: VaultQuery, request: &[u8], guard: ReplyGuard<ReplyIoctl>) {
        let answer = self.answer_query(ino, query, request);
        if let Some(r) = guard.take() {
            match answer {
                Ok(message) => r.ioctl(0, &message.to_bytes()),
                Err(errno) => r.fail(errno),
            }
        }
    }

    fn do_statfs(&self, guard: ReplyGuard<ReplyStatfs>) {
        let c_path = match std::ffi::CString::new(self.raw_root.as_os_str().as_bytes()) {
            Ok(c) => c,
            Err(_) => {
                if let Some(r) = guard.take() {
                    r.fail(libc::EIO);
                }
                return;
            }
        };
        let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: `c_path` is a valid NUL-terminated path string and `stat` is a valid mutable `libc::statfs` buffer.
        let ret = unsafe { libc::statfs(c_path.as_ptr(), &mut stat) };
        if ret == 0 {
            if let Some(r) = guard.take() {
                r.statfs(
                    stat.f_blocks,
                    stat.f_bfree,
                    stat.f_bavail,
                    stat.f_files,
                    stat.f_ffree,
                    stat.f_bsize as u32,
                    255,
                    stat.f_frsize as u32,
                );
            }
        } else if let Some(r) = guard.take() {
            r.fail(libc::EIO);
        }
    }

    fn symlink_inner(&self, parent: u64, link_name: &str, target: &Path) -> Result<FileAttr, i32> {
        validate_entry_name(link_name)?;
        let target = target.to_str().ok_or(libc::EINVAL)?;
        self.with_parent_locked(parent, link_name, |paths| {
            let _trash_guard = self.lock_trash_for(&[&paths.child]);
            let parent_dir_id = self.confirm_dir_id(&paths.parent)?;
            let raw_child = self.create_symlink(&paths.parent, link_name, target)?;
            self.prove_dir_id(&paths.parent, &parent_dir_id, &raw_child);

            let meta = fs::symlink_metadata(&raw_child).map_err(|e| io_err_to_errno(&e))?;
            let ino = self.inodes.write().get_or_insert_ino(paths.child.clone());
            Ok(self.build_file_attr(ino, &meta))
        })
    }

    fn do_symlink(
        &self,
        parent: u64,
        link_name: &str,
        target: &Path,
        guard: ReplyGuard<ReplyEntry>,
    ) {
        let result = self.symlink_inner(parent, link_name, target);
        if let Some(r) = guard.take() {
            match result {
                Ok(attr) => r.entry(&TTL, &attr, Generation(0)),
                Err(errno) => r.fail(errno),
            }
        }
    }

    fn do_readlink(&self, ino: u64, guard: ReplyGuard<ReplyData>) {
        let path = match self.inodes.read().get_path(ino) {
            Some(p) => p,
            None => {
                if let Some(r) = guard.take() {
                    r.fail(libc::ENOENT);
                }
                return;
            }
        };

        let parent_path = path.parent().unwrap_or_else(|| Path::new(""));

        let raw_path = match self.to_raw_path(&path) {
            Ok(p) => p,
            Err(e) => {
                if let Some(r) = guard.take() {
                    r.fail(e);
                }
                return;
            }
        };

        let raw_parent = match raw_path.parent() {
            Some(p) => p,
            None => &self.raw_root,
        };

        let enc_target_path = match fs::read_link(&raw_path) {
            Ok(t) => t,
            Err(err) => {
                let errno = io_err_to_errno(&err);
                if let Some(r) = guard.take() {
                    r.fail(errno);
                }
                return;
            }
        };

        let enc_target_str = match enc_target_path.to_str() {
            Some(s) => s,
            None => {
                if let Some(r) = guard.take() {
                    r.fail(libc::EIO);
                }
                return;
            }
        };

        let parent_dir_id = match self.get_or_create_dir_id(raw_parent, parent_path, false) {
            Ok(id) => id,
            Err(errno) => {
                if let Some(r) = guard.take() {
                    r.fail(errno);
                }
                return;
            }
        };

        let mut plain_target =
            match decrypt_filename(&self.engine, enc_target_str, Some(&parent_dir_id)) {
                Ok(s) => s,
                Err(_) => {
                    if let Some(r) = guard.take() {
                        r.fail(libc::EIO);
                    }
                    return;
                }
            };

        if let Some(r) = guard.take() {
            r.data(plain_target.as_bytes());
        }
        plain_target.zeroize();
    }
}

/// Filesystem implementation translating decrypted FUSE requests to RAW_MOUNT_PATH
pub struct EncryptedFs {
    pub inner: Arc<FsInner>,
}

impl EncryptedFs {
    pub fn new(
        engine: CryptoEngine,
        raw_root: PathBuf,
        raw_fstype_check: bool,
        op_timeout_secs: u64,
    ) -> Self {
        let health = RawMountHealth::new(raw_root.clone(), raw_fstype_check);
        let timeout_scheduler = TimeoutScheduler::new();
        let worker_pool = WorkerPool::new(8, 256);
        let inner = Arc::new(FsInner {
            engine,
            raw_root,
            inodes: Arc::new(RwLock::new(InodeTable::new())),
            health,
            handles: HandleTable::new(),
            dir_handles: DirHandleTable::default(),
            inode_locks: InodeLocks::new(),
            diriv_create_lock: parking_lot::Mutex::new(()),
            trash_lock: parking_lot::Mutex::new(()),
            worker_pool,
            timeout_scheduler,
            op_timeout_secs,
            dir_ids: RwLock::new(BTreeMap::new()),
            memory_only_dir_ids: RwLock::new(BTreeSet::new()),
            noted_id_files: parking_lot::Mutex::new(BTreeMap::new()),
            proven_dir_ids: RwLock::new(BTreeMap::new()),
            undecryptable: parking_lot::Mutex::new(BTreeMap::new()),
            running: RwLock::new(()),
            raw_cache: std::sync::OnceLock::new(),
            raw_cache_notes: std::sync::OnceLock::new(),
            notices: std::sync::OnceLock::new(),
        });

        Self { inner }
    }
}

/// Shortcuts to the inner implementation used by the tests
#[cfg(test)]
impl EncryptedFs {
    pub fn new_for_test(engine: CryptoEngine, raw_root: PathBuf) -> Self {
        Self::new(engine, raw_root, false, 15)
    }

    pub fn read_payload(&self, raw_path: &Path, offset: u64, size: usize) -> Result<Vec<u8>, i32> {
        self.inner.read_payload(raw_path, offset, size)
    }

    pub fn write_payload(&self, raw_path: &Path, offset: u64, data: &[u8]) -> Result<usize, i32> {
        self.inner.write_payload(raw_path, offset, data)
    }

    pub fn truncate_file(&self, raw_path: &Path, new_plain_size: u64) -> Result<(), i32> {
        self.inner.truncate_file(raw_path, new_plain_size)
    }

    pub fn write_longname_sidecar_if_needed(
        &self,
        parent_raw_dir: &Path,
        parent_rel_dir: &Path,
        plain_name: &str,
    ) -> Result<(), i32> {
        self.inner
            .write_longname_sidecar_if_needed(parent_raw_dir, parent_rel_dir, plain_name)
    }

    pub fn create_symlink(
        &self,
        parent_rel_dir: &Path,
        link_name: &str,
        target: &str,
    ) -> Result<PathBuf, i32> {
        self.inner.create_symlink(parent_rel_dir, link_name, target)
    }

    pub fn read_symlink(&self, rel_path: &Path) -> Result<String, i32> {
        self.inner.read_symlink(rel_path)
    }
}

// Runs on the session thread: every handler only converts its arguments and hands over to the worker pool
impl Filesystem for EncryptedFs {
    fn statfs(&self, _req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
        self.inner
            .dispatch(reply, move |guard, inner| inner.do_statfs(guard));
    }

    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let Some(name) = name.to_str().map(str::to_string) else {
            reply.fail(libc::EINVAL);
            return;
        };
        self.inner.dispatch(reply, move |guard, inner| {
            inner.do_lookup(parent.0, &name, guard);
        });
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, fh: Option<FileHandle>, reply: ReplyAttr) {
        self.inner.dispatch(reply, move |guard, inner| {
            inner.do_getattr(ino.0, fh.map(|h| h.0), guard);
        });
    }

    fn setattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        changes: SetAttr,
        fh: Option<FileHandle>,
        _kill_suid_gid: bool,
        reply: ReplyAttr,
    ) {
        self.inner.dispatch(reply, move |guard, inner| {
            inner.do_setattr(
                ino.0,
                fh.map(|h| h.0),
                changes.mode.map(|m| u32::from(m.bits())),
                changes.size,
                changes.atime,
                changes.mtime,
                guard,
            );
        });
    }

    fn opendir(&self, _req: &Request, _ino: INodeNo, _flags: OpenFlags, reply: ReplyOpen) {
        reply.opened(
            FileHandle(self.inner.dir_handles.open()),
            FopenFlags::empty(),
        );
    }

    fn readdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        reply: ReplyDirectory,
    ) {
        self.inner.dispatch(reply, move |guard, inner| {
            inner.do_readdir(ino.0, fh.0, offset, guard);
        });
    }

    fn ioctl(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        flags: IoctlFlags,
        cmd: u32,
        in_data: &[u8],
        _out_size: u32,
        reply: ReplyIoctl,
    ) {
        let Some(query) = VaultQuery::from_command(cmd) else {
            reply.fail(libc::ENOTTY);
            return;
        };
        if !flags.contains(IoctlFlags::FUSE_IOCTL_DIR) {
            reply.fail(libc::ENOTDIR);
            return;
        }
        let request = in_data.to_vec();
        self.inner.dispatch(reply, move |guard, inner| {
            inner.do_query(ino.0, query, &request, guard);
        });
    }

    fn releasedir(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _flags: OpenFlags,
        reply: ReplyEmpty,
    ) {
        self.inner.dir_handles.close(fh.0);
        reply.ok();
    }

    fn open(
        &self,
        _req: &Request,
        ino: INodeNo,
        flags: OpenFlags,
        _kill_suid_gid: bool,
        reply: ReplyOpen,
    ) {
        self.inner.dispatch(reply, move |guard, inner| {
            inner.do_open(ino.0, flags.0, guard);
        });
    }

    fn read(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyData,
    ) {
        self.inner.dispatch(reply, move |guard, inner| {
            inner.do_read(ino.0, fh.0, offset, size as usize, guard);
        });
    }

    fn write(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        data: &[u8],
        _write_flags: WriteFlags,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
        let data = data.to_vec();
        self.inner.dispatch(reply, move |guard, inner| {
            inner.do_write(ino.0, fh.0, offset, data, guard);
        });
    }

    fn create(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: Mode,
        umask: Mode,
        flags: OpenFlags,
        _kill_suid_gid: bool,
        _owner: Owner,
        _security_contexts: &[SecurityContext<'_>],
        reply: ReplyCreate,
    ) {
        let Some(name) = name.to_str().map(str::to_string) else {
            reply.fail(libc::EINVAL);
            return;
        };
        let (mode, umask) = (u32::from(mode.bits()), u32::from(umask.bits()));
        self.inner.dispatch(reply, move |guard, inner| {
            inner.do_create(parent.0, &name, mode, umask, flags.0, guard);
        });
    }

    fn mkdir(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: Mode,
        umask: Mode,
        _owner: Owner,
        _security_contexts: &[SecurityContext<'_>],
        reply: ReplyEntry,
    ) {
        let Some(name) = name.to_str().map(str::to_string) else {
            reply.fail(libc::EINVAL);
            return;
        };
        let (mode, umask) = (u32::from(mode.bits()), u32::from(umask.bits()));
        self.inner.dispatch(reply, move |guard, inner| {
            inner.do_mkdir(parent.0, &name, mode, umask, guard);
        });
    }

    fn unlink(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let Some(name) = name.to_str().map(str::to_string) else {
            reply.fail(libc::EINVAL);
            return;
        };
        self.inner
            .dispatch_cloud_change(reply, move |guard, inner| {
                inner.do_unlink(parent.0, &name, guard);
            });
    }

    fn rmdir(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let Some(name) = name.to_str().map(str::to_string) else {
            reply.fail(libc::EINVAL);
            return;
        };
        self.inner
            .dispatch_cloud_change(reply, move |guard, inner| {
                inner.do_rmdir(parent.0, &name, guard);
            });
    }

    fn rename(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        newparent: INodeNo,
        newname: &OsStr,
        flags: RenameFlags,
        _owner: Option<Owner>,
        reply: ReplyEmpty,
    ) {
        let Some(name) = name.to_str().map(str::to_string) else {
            reply.fail(libc::EINVAL);
            return;
        };
        let Some(newname) = newname.to_str().map(str::to_string) else {
            reply.fail(libc::EINVAL);
            return;
        };
        self.inner
            .dispatch_cloud_change(reply, move |guard, inner| {
                inner.do_rename(parent.0, &name, newparent.0, &newname, flags.bits(), guard);
            });
    }

    fn symlink(
        &self,
        _req: &Request,
        parent: INodeNo,
        link_name: &OsStr,
        target: &Path,
        _owner: Owner,
        _security_contexts: &[SecurityContext<'_>],
        reply: ReplyEntry,
    ) {
        let Some(link_name) = link_name.to_str().map(str::to_string) else {
            reply.fail(libc::EINVAL);
            return;
        };
        let target = target.to_path_buf();
        self.inner.dispatch(reply, move |guard, inner| {
            inner.do_symlink(parent.0, &link_name, &target, guard);
        });
    }

    fn readlink(&self, _req: &Request, ino: INodeNo, reply: ReplyData) {
        self.inner.dispatch(reply, move |guard, inner| {
            inner.do_readlink(ino.0, guard);
        });
    }

    fn flush(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _lock_owner: LockOwner,
        reply: ReplyEmpty,
    ) {
        reply.ok();
    }

    fn fsync(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        self.inner.dispatch(reply, move |guard, inner| {
            if let Some(file_arc) = inner.handles.get(fh.0) {
                let file = file_arc.lock();
                if file.sync_data().is_err() {
                    if let Some(r) = guard.take() {
                        r.fail(libc::EIO);
                    }
                    return;
                }
            }
            if let Some(r) = guard.take() {
                r.ok();
            }
        });
    }

    fn release(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        self.inner.handles.remove(fh.0);
        reply.ok();
    }
}

/// Mounts the filesystem for the current user only.
///
/// `AutoUnmount` removes the mount if this process dies. For a mount without `allow_other` it needs
/// fusermount3 3.15 or later, so older systems do without it: the daemon unmounts a dead vault anyway, both
/// when it stops and before it mounts again. `allow_other` would keep `AutoUnmount` working there, but the
/// user would first have to change /etc/fuse.conf as root.
fn mount_vault(
    vault: EncryptedFs,
    mount_path: &Path,
) -> std::io::Result<fuser::Session<EncryptedFs>> {
    let mut config = Config::default();
    config.mount_options = vec![
        MountOption::FSName("mycloud".to_string()),
        MountOption::AutoUnmount,
        MountOption::DefaultPermissions,
    ];
    config.acl = SessionACL::Owner;

    let retry = EncryptedFs {
        inner: vault.inner.clone(),
    };
    match fuser::Session::new(vault, mount_path, &config) {
        Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => {
            info!("Mounting without AutoUnmount, which this system does not support: {e}");
            config
                .mount_options
                .retain(|option| *option != MountOption::AutoUnmount);
            fuser::Session::new(retry, mount_path, &config)
        }
        other => other,
    }
}

/// How long the end of this process waits for running operations. The daemon kills it after 3 s.
const FINISH_LIMIT: Duration = Duration::from_secs(2);

/// The signals that ask this process to end
fn stop_signals() -> libc::sigset_t {
    // SAFETY: `sigemptyset` initializes the set, and `sigaddset` gets this valid set and valid signal numbers.
    unsafe {
        let mut signals = std::mem::zeroed();
        libc::sigemptyset(&mut signals);
        for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            libc::sigaddset(&mut signals, signal);
        }
        signals
    }
}

/// Keeps the stop signals from ending the process at once. Must be called before other threads are started, which
/// inherit this. Rust resets it for child processes.
fn hold_stop_signals() -> std::io::Result<()> {
    // SAFETY: The set is valid and initialized, and the old mask is not asked for.
    let error =
        unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &stop_signals(), std::ptr::null_mut()) };
    match error {
        0 => Ok(()),
        error => Err(std::io::Error::from_raw_os_error(error)),
    }
}

/// Ends the process when a stop signal arrives, after the running operations.
fn end_on_stop_signal(inner: Arc<FsInner>) -> std::io::Result<()> {
    let wait = move || {
        let mut signal = 0;
        // SAFETY: Both pointers are valid for the call, and the set is initialized.
        let error = unsafe { libc::sigwait(&stop_signals(), &mut signal) };
        if error != 0 {
            // Cannot happen with a valid set. The process would not react to signals any more.
            error!(
                "Could not wait for signals: {}",
                std::io::Error::from_raw_os_error(error)
            );
        }
        let finished = inner.finish_operations(FINISH_LIMIT);
        if finished.is_none() {
            warn!("Some operations did not finish within {FINISH_LIMIT:?}");
        }
        // While the guard is held, so that nothing new begins
        std::process::exit(0);
    };
    std::thread::Builder::new()
        .name("stop-signal".to_string())
        .spawn(wait)
        .map(|_| ())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(target_os = "linux")]
    // SAFETY: `prctl(PR_SET_DUMPABLE, 0, ...)` is a standard process hardening call with no pointers.
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }

    // Warnings and errors go to the log file of the launcher
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn,fuser=error"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout()))
        .init();

    let args = Args::parse();

    if !cfg!(debug_assertions) && (args.key_hex.is_some() || args.passphrase.is_some()) {
        return Err("In release builds, only --key-stdin is permitted for security".into());
    }

    let raw_path = expand_home_dir(&args.raw_path);
    let mount_path = expand_home_dir(&args.mount_path);

    info!("Initializing mycloud-fuse");
    info!("RAW_MOUNT_PATH: {:?}", raw_path);
    info!("TARGET_MOUNT_PATH: {:?}", mount_path);

    fs::create_dir_all(&raw_path)?;
    fs::create_dir_all(&mount_path)?;

    let engine = if args.key_stdin {
        info!("Reading 32-byte encryption key from stdin pipe");
        let mut key_buf = zeroize::Zeroizing::new([0u8; 32]);
        std::io::stdin()
            .read_exact(&mut *key_buf)
            .map_err(|e| format!("Failed to read 32-byte master key from stdin: {e}"))?;
        CryptoEngine::from_key(*key_buf)
    } else if let Some(mut hex_key) = args.key_hex {
        let mut key_bytes = Zeroizing::new(hex::decode(hex_key.trim())?);
        hex_key.zeroize();
        if key_bytes.len() != 32 {
            return Err("Key hex must be exactly 32 bytes (64 hex characters)".into());
        }
        let mut key = zeroize::Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&key_bytes);
        key_bytes.zeroize();
        CryptoEngine::from_key(*key)
    } else if let Some(mut passphrase) = args.passphrase {
        if let Some(salt_b64) = args.salt_base64 {
            let salt_bytes = base64::engine::general_purpose::STANDARD.decode(salt_b64.trim())?;
            let engine_res = CryptoEngine::from_passphrase(&passphrase, &salt_bytes);
            passphrase.zeroize();
            engine_res?
        } else {
            passphrase.zeroize();
            return Err("When providing passphrase, --salt-base64 is required. Static salts are prohibited.".into());
        }
    } else {
        return Err("No encryption key provided. mycloud-fuse requires a key via --key-stdin (or --key-hex in debug mode).".into());
    };

    hold_stop_signals()?;
    let fs = EncryptedFs::new(
        engine,
        raw_path,
        args.raw_fstype_check,
        args.op_timeout_secs,
    );
    if let Some(raw_cache) = args.raw_cache_path {
        // Set only here
        let _ = fs.inner.raw_cache.set(raw_cache);
    }
    if let Some(notes) = args.raw_cache_notes_path {
        // Set only here
        let _ = fs.inner.raw_cache_notes.set(notes);
    }
    if let Some(dir) = args.notices_path {
        match Notices::open(dir) {
            // Set only here
            Ok(notices) => drop(fs.inner.notices.set(notices)),
            Err(e) => warn!("Cancelled uploads are not followed: {e}"),
        }
    }

    #[cfg(unix)]
    // SAFETY: `&fs.inner.engine` points to a valid initialized `CryptoEngine` value of `size_of::<CryptoEngine>()` bytes.
    unsafe {
        let res = libc::mlock(
            &fs.inner.engine as *const CryptoEngine as *const libc::c_void,
            std::mem::size_of::<CryptoEngine>(),
        );
        if res != 0 {
            tracing::warn!(
                "mlock on CryptoEngine failed: {}",
                std::io::Error::last_os_error()
            );
        } else {
            tracing::debug!("mlock on CryptoEngine succeeded");
        }
    }

    info!("Mounting FUSE filesystem at {:?}", mount_path);
    end_on_stop_signal(Arc::clone(&fs.inner))?;
    // Serves the filesystem until it is unmounted
    mount_vault(fs, &mount_path)?.run()?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mycloud_crypto::CHUNK_NONCE_SIZE_V3;
    use mycloud_crypto::MAGIC_V3;
    use std::collections::BTreeSet;
    use std::sync::atomic::AtomicUsize;

    fn new_raw_root(test_name: &str) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("mycloud_test_{test_name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        root
    }

    /// A process that uses the vault below `raw_root` and has nothing in its caches
    fn computer(raw_root: &Path) -> EncryptedFs {
        EncryptedFs::new_for_test(CryptoEngine::from_key([0xD1; 32]), raw_root.to_path_buf())
    }

    fn ino_of(vault: &EncryptedFs, path: &str) -> u64 {
        vault
            .inner
            .inodes
            .write()
            .get_or_insert_ino(PathBuf::from(path))
    }

    fn split(path: &str) -> (&str, &str) {
        path.rsplit_once('/').unwrap_or(("", path))
    }

    fn make_dir(vault: &EncryptedFs, path: &str) {
        let (parent, name) = split(path);
        vault
            .inner
            .mkdir_inner(ino_of(vault, parent), name, 0o755, 0)
            .unwrap();
    }

    /// Creates a directory with a random identity, as v7 does.
    fn make_v7_dir(vault: &EncryptedFs, path: &str) {
        let raw = vault.inner.to_raw_path(Path::new(path)).unwrap();
        fs::create_dir(&raw).unwrap();
        let (header, _) = vault.inner.engine.create_v3_header();
        fs::write(raw.join(DIRIV_FILENAME), header).unwrap();
    }

    fn put(vault: &EncryptedFs, path: &str, content: &str) -> Result<(), i32> {
        let (parent, name) = split(path);
        let flags = libc::O_RDWR | libc::O_CREAT;
        let (attr, fh) = vault
            .inner
            .create_inner(ino_of(vault, parent), name, 0o600, 0, flags)?;
        let written = vault
            .inner
            .write_inner(attr.ino.0, fh, 0, content.as_bytes());
        vault.inner.handles.remove(fh);
        written.map(|_| ())
    }

    fn get(vault: &EncryptedFs, path: &str) -> Result<String, i32> {
        let raw = vault.inner.to_raw_path(Path::new(path))?;
        let bytes = vault.read_payload(&raw, 0, 4096)?;
        Ok(String::from_utf8(bytes).unwrap())
    }

    fn list(vault: &EncryptedFs, path: &str) -> Result<BTreeSet<String>, i32> {
        let entries = vault.inner.list_dir(ino_of(vault, path))?;
        Ok(entries.into_iter().skip(2).map(|(_, _, n)| n).collect())
    }

    fn names<const N: usize>(names: [&str; N]) -> Result<BTreeSet<String>, i32> {
        Ok(names.into_iter().map(str::to_string).collect())
    }

    fn rename(vault: &EncryptedFs, from: &str, to: &str) -> Result<(), i32> {
        let ((from_dir, from), (to_dir, to)) = (split(from), split(to));
        vault
            .inner
            .rename_inner(ino_of(vault, from_dir), from, ino_of(vault, to_dir), to, 0)
    }

    fn raw_of(vault: &EncryptedFs, path: &str) -> PathBuf {
        vault.inner.to_raw_path(Path::new(path)).unwrap()
    }

    fn id_file(vault: &EncryptedFs, dir: &str) -> PathBuf {
        raw_of(vault, dir).join(DIRIV_FILENAME)
    }

    /// Asks a question the way the kernel delivers it.
    fn ask(
        vault: &EncryptedFs,
        dir: &str,
        query: VaultQuery,
        path: &str,
    ) -> Result<(String, u32), i32> {
        let request = PathMessage::new(path, 0)?.to_bytes();
        let answer = vault
            .inner
            .answer_query(ino_of(vault, dir), query, &request)?;
        Ok((answer.path()?.to_string(), answer.undecryptable()))
    }

    fn undecryptable(vault: &EncryptedFs, dir: &str) -> u32 {
        ask(vault, dir, VaultQuery::RawPath, "").unwrap().1
    }

    /// Lets the next listing of a directory read its identity file again.
    fn expire_reload_interval(vault: &EncryptedFs, dir: &str) {
        let mut all = vault.inner.undecryptable.lock();
        let names = all.get_mut(Path::new(dir)).unwrap();
        names.reloaded_at = names
            .reloaded_at
            .map(|at| at.checked_sub(DIR_ID_RELOAD_INTERVAL).unwrap());
    }

    #[test]
    fn test_two_computers_creating_the_same_folder_share_its_identity() {
        let root = new_raw_root("same_folder");
        let (first, second) = (computer(&root), computer(&root));
        put(&first, "root.txt", "creates the identity of the root").unwrap();

        // Neither upload is visible to the other computer
        make_dir(&first, "docs");
        make_dir(&first, "docs/sub");
        put(&first, "docs/a.txt", "from the first").unwrap();
        put(&first, "docs/sub/c.txt", "also from the first").unwrap();
        let raw_docs = raw_of(&first, "docs");
        let raw_sub = raw_of(&first, "docs/sub");
        let aside = root.join("aside");
        fs::rename(&raw_docs, &aside).unwrap();
        make_dir(&second, "docs");
        make_dir(&second, "docs/sub");
        put(&second, "docs/b.txt", "from the second").unwrap();
        put(&second, "docs/sub/d.txt", "also from the second").unwrap();

        // The first upload arrives last
        let aside_sub = aside.join(raw_sub.file_name().unwrap());
        for (from, to) in [(&aside_sub, &raw_sub), (&aside, &raw_docs)] {
            let id = fs::read(from.join(DIRIV_FILENAME)).unwrap();
            assert_eq!(id, fs::read(to.join(DIRIV_FILENAME)).unwrap());
            for entry in fs::read_dir(from).unwrap() {
                let entry = entry.unwrap();
                if entry.file_type().unwrap().is_file() {
                    fs::rename(entry.path(), to.join(entry.file_name())).unwrap();
                }
            }
        }
        fs::remove_dir_all(&aside).unwrap();

        for vault in [&computer(&root), &first, &second] {
            assert_eq!(list(vault, "docs"), names(["a.txt", "b.txt", "sub"]));
            assert_eq!(list(vault, "docs/sub"), names(["c.txt", "d.txt"]));
            assert_eq!(get(vault, "docs/a.txt").unwrap(), "from the first");
            assert_eq!(get(vault, "docs/b.txt").unwrap(), "from the second");
            assert_eq!(
                get(vault, "docs/sub/d.txt").unwrap(),
                "also from the second"
            );
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_root_identity_stays_random() {
        let (one, two) = (new_raw_root("random_root_1"), new_raw_root("random_root_2"));
        for root in [&one, &two] {
            put(&computer(root), "a.txt", "a").unwrap();
        }
        assert_ne!(
            fs::read(one.join(DIRIV_FILENAME)).unwrap(),
            fs::read(two.join(DIRIV_FILENAME)).unwrap()
        );
        let _ = fs::remove_dir_all(&one);
        let _ = fs::remove_dir_all(&two);
    }

    #[test]
    fn test_folder_replaced_by_another_computer_is_read_with_its_new_identity() {
        let root = new_raw_root("replaced_folder");
        let (first, second) = (computer(&root), computer(&root));
        make_v7_dir(&first, "x");
        make_v7_dir(&first, "x/sub");
        put(&first, "x/old.txt", "old").unwrap();
        put(&first, "x/sub/old.txt", "old").unwrap();
        assert_eq!(list(&second, "x"), names(["old.txt", "sub"]));
        assert_eq!(list(&second, "x/sub"), names(["old.txt"]));

        rename(&first, "x", "y").unwrap();
        make_dir(&first, "x");
        make_dir(&first, "x/sub");
        put(&first, "x/new.txt", "new").unwrap();
        put(&first, "x/sub/new.txt", "new").unwrap();

        assert_eq!(list(&second, ""), names(["x", "y"]));
        assert_eq!(list(&second, "x"), names(["new.txt", "sub"]));
        assert_eq!(list(&second, "x/sub"), names(["new.txt"]));
        assert_eq!(get(&second, "x/sub/new.txt").unwrap(), "new");
        assert_eq!(undecryptable(&second, "x"), 0);
        assert_eq!(list(&second, "y"), names(["old.txt", "sub"]));
        assert_eq!(get(&second, "y/sub/old.txt").unwrap(), "old");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_folder_created_here_after_it_was_moved_away_elsewhere_gets_an_identity_file() {
        let root = new_raw_root("moved_away");
        let (first, second) = (computer(&root), computer(&root));
        make_v7_dir(&first, "x");
        put(&first, "x/old.txt", "old").unwrap();
        assert_eq!(list(&second, "x"), names(["old.txt"]));
        rename(&first, "x", "y").unwrap();

        // The second computer still has the identity of the old folder in its cache
        make_dir(&second, "x");
        put(&second, "x/new.txt", "new").unwrap();
        let fresh = computer(&root);
        assert_eq!(list(&fresh, "x"), names(["new.txt"]));
        assert_eq!(list(&fresh, "y"), names(["old.txt"]));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_partly_unreadable_folder_is_reloaded_at_most_once_per_interval() {
        let root = new_raw_root("reload_interval");
        let vault = computer(&root);
        make_v7_dir(&vault, "docs");
        put(&vault, "docs/a.txt", "a").unwrap();
        let raw_docs = raw_of(&vault, "docs");

        // A file written under another identity
        let foreign_id = hex::encode([0x77; FILE_ID_SIZE]);
        let foreign = encrypt_filename(&vault.inner.engine, "b.txt", Some(&foreign_id)).unwrap();
        fs::write(raw_docs.join(foreign), "").unwrap();
        assert_eq!(list(&vault, "docs"), names(["a.txt"]));
        assert_eq!(undecryptable(&vault, "docs"), 1);

        // The other identity file arrives. Nothing decrypts with both.
        let header = vault
            .inner
            .engine
            .create_v3_header_for(&[0x77; FILE_ID_SIZE]);
        fs::write(raw_docs.join(DIRIV_FILENAME), header).unwrap();
        assert_eq!(list(&vault, "docs"), names(["a.txt"]));
        expire_reload_interval(&vault, "docs");
        assert_eq!(list(&vault, "docs"), names(["b.txt"]));
        assert_eq!(undecryptable(&vault, "docs"), 1);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_nothing_is_added_to_a_folder_with_the_identity_file_of_another_one() {
        let root = new_raw_root("exchanged_identity");
        let vault = computer(&root);
        for dir in ["a", "b"] {
            make_dir(&vault, dir);
            put(&vault, &format!("{dir}/old.txt"), "old").unwrap();
        }
        put(&vault, "other", "other").unwrap();
        let (file_a, file_b) = (
            raw_of(&vault, "a").join(DIRIV_FILENAME),
            raw_of(&vault, "b").join(DIRIV_FILENAME),
        );
        let original = fs::read(&file_a).unwrap();
        fs::copy(&file_b, &file_a).unwrap();

        let fresh = computer(&root);
        assert_eq!(put(&fresh, "a/new.txt", "new"), Err(libc::EIO));
        assert_eq!(mkdir(&fresh, "a/dir"), Err(libc::EIO));
        assert_eq!(rename(&fresh, "other", "a/other"), Err(libc::EIO));

        fs::write(&file_a, original).unwrap();
        let fresh = computer(&root);
        put(&fresh, "a/new.txt", "new").unwrap();
        assert_eq!(list(&fresh, "a"), names(["new.txt", "old.txt"]));
        assert_eq!(undecryptable(&fresh, "a"), 0);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_v7_identity_is_used_and_never_changed() {
        let root = new_raw_root("v7_identity");
        let vault = computer(&root);
        make_v7_dir(&vault, "old");
        make_v7_dir(&vault, "old/sub");
        let saved = fs::read(id_file(&vault, "old")).unwrap();
        let saved_sub = fs::read(id_file(&vault, "old/sub")).unwrap();
        put(&vault, "old/a.txt", "a").unwrap();
        put(&vault, "old/sub/b.txt", "b").unwrap();
        rename(&vault, "old", "renamed").unwrap();
        put(&vault, "renamed/c.txt", "c").unwrap();

        for vault in [&vault, &computer(&root)] {
            assert_eq!(list(vault, "renamed"), names(["a.txt", "c.txt", "sub"]));
            assert_eq!(get(vault, "renamed/sub/b.txt").unwrap(), "b");
            assert_eq!(fs::read(id_file(vault, "renamed")).unwrap(), saved);
            assert_eq!(fs::read(id_file(vault, "renamed/sub")).unwrap(), saved_sub);
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_missing_derived_identity_is_recovered_and_written_only_on_creation() {
        let root = new_raw_root("missing_derived");
        let vault = computer(&root);
        let long_name = "l".repeat(200);
        make_dir(&vault, "docs");
        make_dir(&vault, "long");
        put(&vault, "docs/a.txt", "a").unwrap();
        // Proven by a long name alone, which is stored in a sidecar file
        put(&vault, &format!("long/{long_name}"), "l").unwrap();
        let (docs_id, long_id) = (id_file(&vault, "docs"), id_file(&vault, "long"));
        let saved = fs::read(&docs_id).unwrap();
        fs::remove_file(&docs_id).unwrap();
        fs::remove_file(&long_id).unwrap();

        let fresh = computer(&root);
        assert_eq!(list(&fresh, "docs"), names(["a.txt"]));
        assert_eq!(list(&fresh, "long"), names([long_name.as_str()]));
        assert_eq!(get(&fresh, "docs/a.txt").unwrap(), "a");
        assert!(!docs_id.exists() && !long_id.exists());

        put(&fresh, "docs/b.txt", "b").unwrap();
        assert_eq!(fs::read(&docs_id).unwrap(), saved);
        assert_eq!(list(&computer(&root), "docs"), names(["a.txt", "b.txt"]));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_empty_identity_file_is_never_overwritten() {
        let root = new_raw_root("empty_identity");
        let vault = computer(&root);
        make_dir(&vault, "docs");
        make_dir(&vault, "bare");
        make_v7_dir(&vault, "v7");
        put(&vault, "docs/a.txt", "a").unwrap();
        put(&vault, "v7/a.txt", "a").unwrap();
        let ids = ["docs", "bare", "v7"].map(|dir| id_file(&vault, dir));

        for content in [&b""[..], b"AKS3 but short"] {
            for id in &ids {
                fs::write(id, content).unwrap();
            }
            let fresh = computer(&root);
            put(&fresh, "docs/b.txt", "b").unwrap();
            assert_eq!(list(&fresh, "docs"), names(["a.txt", "b.txt"]));
            // Its new name would make the derived identity impossible to find
            assert_eq!(rename(&fresh, "docs", "moved"), Err(libc::EIO));

            // Nothing proves an identity for these
            for dir in ["bare", "v7"] {
                assert_eq!(list(&fresh, dir), Err(libc::EIO), "{dir}");
                assert_eq!(put(&fresh, &format!("{dir}/c.txt"), "c"), Err(libc::EIO));
            }
            for id in &ids {
                assert_eq!(fs::read(id).unwrap(), content);
            }
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_damaged_identity_file_is_never_replaced() {
        let root = new_raw_root("damaged_identity");
        let vault = computer(&root);
        make_dir(&vault, "docs");
        make_v7_dir(&vault, "v7");
        for dir in ["docs", "v7"] {
            put(&vault, &format!("{dir}/a.txt"), "a").unwrap();
            let id = id_file(&vault, dir);
            let mut damaged = fs::read(&id).unwrap();
            damaged[40] ^= 1;
            fs::write(&id, &damaged).unwrap();

            let fresh = computer(&root);
            if dir == "docs" {
                // The names prove the identity without the file. Under another name it could not be derived any more.
                assert_eq!(list(&fresh, dir), names(["a.txt"]));
                assert_eq!(rename(&fresh, dir, "renamed"), Err(libc::EIO));
                // Also if nobody has looked into it before
                assert_eq!(rename(&computer(&root), dir, "renamed"), Err(libc::EIO));
                for (vault, name) in [(&fresh, "b.txt"), (&computer(&root), "c.txt")] {
                    put(vault, &format!("docs/{name}"), "new").unwrap();
                    put(vault, &format!("docs/again-{name}"), "new").unwrap();
                    // Recorded for the user, once
                    assert_eq!(vault.inner.noted_id_files.lock().len(), 1);
                }
                let all = names(["a.txt", "again-b.txt", "again-c.txt", "b.txt", "c.txt"]);
                assert_eq!(list(&computer(&root), dir), all);
            } else {
                assert_eq!(list(&fresh, dir), Err(libc::EIO));
                assert_eq!(put(&fresh, &format!("{dir}/b.txt"), "b"), Err(libc::EIO));
            }
            assert_eq!(fs::read(&id).unwrap(), damaged);
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_recovered_identity_is_saved_before_a_rename() {
        let root = new_raw_root("rename_recovered");
        let vault = computer(&root);
        make_dir(&vault, "docs");
        make_dir(&vault, "docs/sub");
        put(&vault, "docs/a.txt", "a").unwrap();
        put(&vault, "docs/sub/b.txt", "b").unwrap();
        fs::remove_file(id_file(&vault, "docs")).unwrap();
        fs::remove_file(id_file(&vault, "docs/sub")).unwrap();

        let second = computer(&root);
        assert_eq!(list(&second, "docs/sub"), names(["b.txt"]));
        rename(&second, "docs", "moved").unwrap();
        // The identity of the subdirectory does not depend on the new name and is still written later
        put(&second, "moved/sub/c.txt", "c").unwrap();
        assert!(id_file(&second, "moved/sub").exists());

        let fresh = computer(&root);
        assert_eq!(list(&fresh, "moved"), names(["a.txt", "sub"]));
        assert_eq!(list(&fresh, "moved/sub"), names(["b.txt", "c.txt"]));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_undecryptable_names_are_counted_per_directory() {
        let root = new_raw_root("undecryptable_count");
        let vault = computer(&root);
        make_dir(&vault, "docs");
        make_dir(&vault, "docs/sub");
        put(&vault, "docs/a.txt", "a").unwrap();
        put(&vault, &format!("docs/{}", "l".repeat(200)), "l").unwrap();
        let raw_docs = raw_of(&vault, "docs");
        let foreign = raw_docs.join("A".repeat(80));
        fs::write(&foreign, "").unwrap();
        // A plain file in the cloud folder is no unreadable vault entry
        fs::write(raw_docs.join("desktop.ini"), "").unwrap();
        list(&vault, "docs").unwrap();
        list(&vault, "docs/sub").unwrap();
        assert_eq!(undecryptable(&vault, "docs"), 1);
        assert_eq!(undecryptable(&vault, "docs/sub"), 0);
        assert_eq!(undecryptable(&vault, ""), 0);

        // A long name whose sidecar is missing cannot be read either
        let sidecar = longname_sidecar_for(
            raw_of(&vault, &format!("docs/{}", "l".repeat(200)))
                .file_name()
                .unwrap()
                .to_str()
                .unwrap(),
        );
        fs::remove_file(raw_docs.join(sidecar)).unwrap();
        list(&vault, "docs").unwrap();
        assert_eq!(undecryptable(&vault, "docs"), 2);

        fs::remove_file(&foreign).unwrap();
        list(&vault, "docs").unwrap();
        assert_eq!(undecryptable(&vault, "docs"), 1);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_path_questions_are_inverse_to_each_other() {
        use VaultQuery::{PlainPath, RawPath};
        let root = new_raw_root("path_questions");
        let vault = computer(&root);
        let long = "ğ".repeat(100);
        make_dir(&vault, "docs");
        make_dir(&vault, &format!("docs/{long}"));
        put(&vault, "docs/a.txt", "a").unwrap();
        put(&vault, &format!("docs/{long}/{long}"), "l").unwrap();

        let fresh = computer(&root);
        for (dir, name) in [
            ("", ""),
            ("", "docs"),
            ("docs", ""),
            ("docs", "a.txt"),
            ("docs", "does not exist"),
            ("docs", ".nomedia"),
            ("docs", ".directory"),
            ("docs", DIRIV_FILENAME),
            ("", VAULT_META_FILENAME),
            ("docs", &long),
            (&format!("docs/{long}"), &long),
        ] {
            let (raw, _) = ask(&fresh, dir, RawPath, name).unwrap();
            let plain = Path::new(dir).join(name);
            let plain = plain.to_str().unwrap().trim_end_matches('/');
            assert!(!raw.starts_with('/'));
            assert_eq!(ask(&fresh, "", PlainPath, &raw).unwrap().0, plain);
        }

        // What rclone uploads next to an entry belongs to it
        let raw_long = ask(&fresh, &format!("docs/{long}"), RawPath, &long)
            .unwrap()
            .0;
        assert!(root.join(&raw_long).is_file());
        let raw_docs = ask(&fresh, "docs", RawPath, "").unwrap().0;
        for (raw, plain) in [
            (format!("{raw_long}.name"), format!("docs/{long}/{long}")),
            (
                format!("{raw_docs}/{DIRIV_TMP_PREFIX}1.2"),
                format!("docs/{DIRIV_FILENAME}"),
            ),
            (VAULT_META_FILENAME.into(), VAULT_META_FILENAME.into()),
        ] {
            assert_eq!(ask(&fresh, "", PlainPath, &raw).unwrap().0, plain);
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_path_questions_report_errors() {
        use VaultQuery::{PlainPath, RawPath};
        let root = new_raw_root("path_question_errors");
        let vault = computer(&root);
        // Asking never creates the identity of a new vault
        assert_eq!(ask(&vault, "", RawPath, "a"), Err(libc::EIO));
        assert_eq!(ask(&vault, "", PlainPath, "a"), Err(libc::EIO));
        assert!(!root.join(DIRIV_FILENAME).exists());

        make_dir(&vault, "docs");
        let raw_docs = ask(&vault, "docs", RawPath, "").unwrap().0;
        for name in ["a/b", ".", ".."] {
            assert_eq!(ask(&vault, "", RawPath, name), Err(libc::EINVAL));
        }
        let too_long = "x".repeat(256);
        assert_eq!(ask(&vault, "", RawPath, &too_long), Err(libc::ENAMETOOLONG));
        for path in ["/a", "a//b", "../a", ".aksync_diriv/a"] {
            assert_eq!(ask(&vault, "", PlainPath, path), Err(libc::EINVAL));
        }
        for path in ["foreign", &"A".repeat(80), &format!("{raw_docs}/foreign")] {
            assert_eq!(ask(&vault, "", PlainPath, path), Err(libc::EIO));
        }
        assert_eq!(ask(&vault, "docs", PlainPath, "a"), Err(libc::EPERM));

        // A directory whose identity is not there yet
        let raw_new = raw_of(&vault, "new");
        fs::create_dir(&raw_new).unwrap();
        assert_eq!(ask(&vault, "new", RawPath, "a"), Err(libc::ENODATA));
        // A damaged one is another problem: names of the lost identity may be there
        fs::write(raw_new.join(DIRIV_FILENAME), "cut").unwrap();
        assert_eq!(ask(&vault, "new", RawPath, "a"), Err(libc::EIO));
        fs::remove_file(raw_new.join(DIRIV_FILENAME)).unwrap();
        assert!(!raw_new.join(DIRIV_FILENAME).exists());

        // The encrypted form of a path can be too long although the plaintext path is not
        let name = "n".repeat(100);
        let mut dir = PathBuf::new();
        for _ in 0..30 {
            dir.push(&name);
            let id = hex::encode([7; FILE_ID_SIZE]);
            vault.inner.dir_ids.write().insert(dir.clone(), id);
        }
        assert_eq!(
            ask(&vault, dir.to_str().unwrap(), RawPath, ""),
            Err(libc::ENAMETOOLONG)
        );
        let _ = fs::remove_dir_all(&root);
    }

    /// Creates an empty `x` that `second` has listed, and lets `first` replace it by another empty one.
    fn replace_empty_x(first: &EncryptedFs, second: &EncryptedFs) {
        make_v7_dir(first, "x");
        assert_eq!(list(second, "x"), names([]));
        rename(first, "x", "y").unwrap();
        make_dir(first, "x");
    }

    #[test]
    fn test_entries_created_in_a_replaced_empty_folder_use_its_new_identity() {
        type Create = fn(&EncryptedFs);
        let cases: [(&str, Create); 4] = [
            ("file", |vault| put(vault, "x/new", "new").unwrap()),
            ("folder", |vault| make_dir(vault, "x/new")),
            ("rename", |vault| rename(vault, "other", "x/new").unwrap()),
            ("rename_link", |vault| {
                rename(vault, "link", "x/new").unwrap();
                assert_eq!(vault.read_symlink(Path::new("x/new")).unwrap(), "target");
            }),
        ];
        for (case, create) in cases {
            let root = new_raw_root(&format!("replaced_empty_{case}"));
            let (first, second) = (computer(&root), computer(&root));
            put(&second, "other", "other").unwrap();
            second
                .create_symlink(Path::new(""), "link", "target")
                .unwrap();
            replace_empty_x(&first, &second);
            let id = fs::read(id_file(&first, "x")).unwrap();

            create(&second);
            assert_eq!(list(&computer(&root), "x"), names(["new"]), "{case}");
            assert_eq!(list(&first, "x"), names(["new"]), "{case}");
            assert_eq!(fs::read(id_file(&first, "x")).unwrap(), id);
            let _ = fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn test_folder_renamed_over_a_cached_empty_folder_keeps_its_identity() {
        let root = new_raw_root("renamed_over_empty");
        let (first, second) = (computer(&root), computer(&root));
        make_dir(&first, "x");
        make_dir(&first, "y");
        make_dir(&first, "y/sub");
        assert_eq!(list(&second, "x"), names([]));
        first
            .inner
            .rmdir_inner(FUSE_ROOT_ID, "x")
            .and_then(|()| first.inner.rmdir_inner(ino_of(&first, "y"), "sub"))
            .unwrap();
        // The identity of this folder is derived from "y"
        rename(&first, "y", "x").unwrap();
        let id = fs::read(id_file(&first, "x")).unwrap();

        put(&second, "x/new.txt", "new").unwrap();
        for vault in [&computer(&root), &first, &second] {
            assert_eq!(list(vault, "x"), names(["new.txt"]));
            assert_eq!(get(vault, "x/new.txt").unwrap(), "new");
        }
        assert_eq!(fs::read(id_file(&first, "x")).unwrap(), id);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_file_moved_to_a_replaced_empty_trash_folder_stays_readable() {
        let root = new_raw_root("replaced_trash");
        let (first, second) = (computer(&root), computer(&root));
        make_dir(&first, "docs");
        put(&first, "docs/a.txt", "a").unwrap();
        make_v7_dir(&first, "Trash");
        make_v7_dir(&first, "Trash/docs");
        assert_eq!(list(&second, "Trash/docs"), names([]));
        rename(&first, "Trash/docs", "moved").unwrap();
        make_dir(&first, "Trash/docs");

        second
            .inner
            .unlink_inner(ino_of(&second, "docs"), "a.txt")
            .unwrap();
        let fresh = computer(&root);
        let trashed_entries = list(&fresh, "Trash/docs").unwrap();
        assert_eq!(trashed_entries.len(), 1, "{trashed_entries:?}");
        let trashed_name = trashed_entries.into_iter().next().unwrap();
        assert!(
            trashed_name.starts_with("a.deleted-") && trashed_name.ends_with(".txt"),
            "{trashed_name}"
        );
        assert_eq!(
            get(&fresh, &format!("Trash/docs/{trashed_name}")).unwrap(),
            "a"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_proven_identity_is_not_read_again() {
        let root = new_raw_root("proven_identity");
        let vault = computer(&root);
        make_dir(&vault, "docs");
        let id = id_file(&vault, "docs");
        let saved = fs::read(&id).unwrap();
        put(&vault, "docs/a.txt", "a").unwrap();

        // Creating more files does not look at the identity file, so it does not notice this
        fs::write(&id, "").unwrap();
        put(&vault, "docs/b.txt", "b").unwrap();
        // A listing with names that decrypt is a proof as well
        assert_eq!(list(&vault, "docs"), names(["a.txt", "b.txt"]));
        put(&vault, "docs/c.txt", "c").unwrap();

        // A listing without encrypted names withdraws it, and an unencrypted name is no proof
        for name in ["a.txt", "b.txt", "c.txt"] {
            fs::remove_file(raw_of(&vault, &format!("docs/{name}"))).unwrap();
        }
        assert_eq!(list(&vault, "docs"), names([]));
        assert_eq!(put(&vault, "docs/d.txt", "d"), Err(libc::EIO));
        assert_eq!(fs::read(&id).unwrap(), b"");
        fs::write(&id, &saved).unwrap();
        put(&vault, "docs/.nomedia", "").unwrap();
        fs::write(&id, "").unwrap();
        assert_eq!(put(&vault, "docs/d.txt", "d"), Err(libc::EIO));

        fs::write(&id, &saved).unwrap();
        put(&vault, "docs/d.txt", "d").unwrap();
        assert_eq!(list(&computer(&root), "docs"), names([".nomedia", "d.txt"]));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_failed_mkdir_never_removes_the_identity_of_foreign_names() {
        use std::os::unix::fs::PermissionsExt;
        let root = new_raw_root("undo_mkdir");
        let vault = computer(&root);
        make_dir(&vault, "docs");
        put(&vault, "docs/theirs.txt", "from another computer").unwrap();
        make_dir(&vault, "empty");
        make_dir(&vault, "locked");
        let undo = |dir: &str| vault.inner.undo_mkdir(&raw_of(&vault, dir), Path::new(dir));

        undo("docs");
        assert!(id_file(&vault, "docs").exists());
        assert_eq!(list(&computer(&root), "docs"), names(["theirs.txt"]));

        // It cannot be found out whether this one holds names, but its files could be removed
        let raw_locked = raw_of(&vault, "locked");
        fs::set_permissions(&raw_locked, fs::Permissions::from_mode(0o300)).unwrap();
        let enforced = fs::read_dir(&raw_locked).is_err();
        undo("locked");
        if enforced {
            fs::set_permissions(&raw_locked, fs::Permissions::from_mode(0o700)).unwrap();
            assert!(raw_locked.join(DIRIV_FILENAME).exists());
        }

        let raw_empty = raw_of(&vault, "empty");
        undo("empty");
        assert!(!raw_empty.exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_mkdir_without_its_sidecar_leaves_nothing_behind() {
        let root = new_raw_root("mkdir_sidecar");
        let vault = computer(&root);
        put(&vault, "a.txt", "a").unwrap();
        let name = "l".repeat(200);
        let raw = raw_of(&vault, &name);
        let sidecar = longname_sidecar_for(raw.file_name().unwrap().to_str().unwrap());
        // Sidecar files are never written through a symlink
        std::os::unix::fs::symlink("nowhere", root.join(sidecar)).unwrap();

        let created = vault.inner.mkdir_inner(FUSE_ROOT_ID, &name, 0o755, 0);
        assert_eq!(created, Err(libc::ELOOP));
        assert!(!raw.exists());
        assert!(!vault.inner.dir_ids.read().contains_key(Path::new(&name)));
        let _ = fs::remove_dir_all(&root);
    }

    fn is_fuse_available() -> bool {
        let is_available = File::open("/dev/fuse").is_ok()
            && std::process::Command::new("fusermount3")
                .arg("--version")
                .output()
                .is_ok_and(|output| output.status.success());
        if !is_available {
            eprintln!("Skipped: FUSE is not available here");
        }
        is_available
    }

    #[test]
    fn test_symlink_created_in_a_replaced_empty_folder_uses_its_new_identity() {
        if !is_fuse_available() {
            return;
        }
        let root = new_raw_root("replaced_empty_symlink");
        let mount = new_raw_root("replaced_empty_symlink_vault");
        let (first, second) = (computer(&root), computer(&root));
        replace_empty_x(&first, &second);
        let session = mount_vault(second, &mount).unwrap().spawn().unwrap();
        std::os::unix::fs::symlink("target", mount.join("x/link")).unwrap();
        session.umount_and_join().unwrap();

        let fresh = computer(&root);
        assert_eq!(list(&fresh, "x"), names(["link"]));
        assert_eq!(fresh.read_symlink(Path::new("x/link")).unwrap(), "target");
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&mount);
    }

    #[test]
    fn test_path_questions_through_a_real_mount() {
        if !is_fuse_available() {
            return;
        }
        let root = new_raw_root("real_mount_raw");
        let mount = new_raw_root("real_mount_vault");
        let session = mount_vault(computer(&root), &mount)
            .unwrap()
            .spawn()
            .unwrap();

        fs::create_dir(mount.join("docs")).unwrap();
        fs::write(mount.join("docs/a.txt"), "content").unwrap();
        let docs = mount.join("docs");
        let raw = vault_query::raw_path(&docs, "a.txt").unwrap().unwrap();
        assert!(root.join(&raw.path).is_file());
        assert_eq!(raw.undecryptable, 0);
        assert_eq!(
            vault_query::plain_path(&mount, &raw.path).unwrap(),
            Some("docs/a.txt".to_string())
        );

        let raw_docs = vault_query::raw_path(&docs, "").unwrap().unwrap().path;
        fs::write(root.join(&raw_docs).join("A".repeat(80)), "").unwrap();
        assert_eq!(fs::read_dir(&docs).unwrap().count(), 1);
        let count = vault_query::raw_path(&docs, "").unwrap().unwrap();
        assert_eq!(count.undecryptable, 1);

        let errno = |e: std::io::Error| e.raw_os_error();
        assert_eq!(
            vault_query::plain_path(&docs, "a").map_err(errno),
            Err(Some(libc::EPERM))
        );
        assert_eq!(
            vault_query::plain_path(&mount, "foreign").map_err(errno),
            Err(Some(libc::EIO))
        );
        assert_eq!(
            vault_query::raw_path(&docs.join("a.txt"), "").map_err(errno),
            Err(Some(libc::ENOTDIR))
        );
        // Programs ask every file whether it is a terminal
        let file = File::open(docs.join("a.txt")).unwrap();
        assert!(!std::io::IsTerminal::is_terminal(&file));
        assert_eq!(errno(std::io::Error::last_os_error()), Some(libc::ENOTTY));
        drop(file);

        session.umount_and_join().unwrap();
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&mount);
    }

    fn delete(vault: &EncryptedFs, path: &str) -> Result<(), i32> {
        let (parent, name) = split(path);
        vault.inner.unlink_inner(ino_of(vault, parent), name)
    }

    fn lookup(vault: &EncryptedFs, path: &str) -> Result<FileType, i32> {
        let (parent, name) = split(path);
        let attr = vault.inner.lookup_inner(ino_of(vault, parent), name)?;
        Ok(attr.kind)
    }

    fn mkdir(vault: &EncryptedFs, path: &str) -> Result<(), i32> {
        let (parent, name) = split(path);
        let made = vault
            .inner
            .mkdir_inner(ino_of(vault, parent), name, 0o755, 0);
        made.map(|_| ())
    }

    fn raw_names(raw_dir: &Path) -> BTreeSet<String> {
        fs::read_dir(raw_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect()
    }

    fn sidecar_of(raw_entry: &Path) -> PathBuf {
        let name = raw_entry.file_name().unwrap().to_str().unwrap();
        raw_entry.with_file_name(longname_sidecar_for(name))
    }

    /// Removes what is lost with the cache of rclone: the identity file and all sidecar files.
    fn lose_metadata(raw_dir: &Path) {
        for name in raw_names(raw_dir) {
            if name == DIRIV_FILENAME || is_longname_sidecar(&name) {
                fs::remove_file(raw_dir.join(name)).unwrap();
            }
        }
    }

    fn long(letter: &str) -> String {
        letter.repeat(200)
    }

    /// Creates the folder `x` with a long-named file `f…` and a long-named folder `d…`, which holds
    /// `inner.txt`, and loses the metadata of `x`. Returns the raw path and the lost identity file.
    fn make_orphaned_x(vault: &EncryptedFs) -> (PathBuf, Vec<u8>) {
        make_dir(vault, "x");
        put(vault, &format!("x/{}", long("f")), "old").unwrap();
        make_dir(vault, &format!("x/{}", long("d")));
        put(vault, &format!("x/{}/inner.txt", long("d")), "inner").unwrap();
        let id = fs::read(id_file(vault, "x")).unwrap();
        let raw = raw_of(vault, "x");
        lose_metadata(&raw);
        (raw, id)
    }

    #[test]
    fn test_folder_with_only_orphans_is_listed_without_creating_anything() {
        let root = new_raw_root("orphans_list");
        let vault = computer(&root);
        for (dir, files, dirs) in [("a", 1, 0), ("b", 0, 1), ("c", 2, 3)] {
            make_dir(&vault, dir);
            for n in 0..files {
                put(&vault, &format!("{dir}/{}{n}", long("f")), "f").unwrap();
            }
            for n in 0..dirs {
                make_dir(&vault, &format!("{dir}/{}{n}", long("d")));
            }
            let raw = raw_of(&vault, dir);
            lose_metadata(&raw);
            let before = raw_names(&raw);
            assert_eq!(before.len(), files + dirs);

            let fresh = computer(&root);
            for _ in 0..2 {
                assert_eq!(list(&fresh, dir), names([]), "{dir}");
                assert_eq!(undecryptable(&fresh, dir) as usize, files + dirs);
            }
            let name = format!("{dir}/{}0", long("f"));
            assert_eq!(lookup(&fresh, &name), Err(libc::ENOENT));
            assert_eq!(raw_names(&raw), before);
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_writing_into_a_folder_with_only_orphans_creates_its_derived_identity() {
        for name in ["new.txt".to_string(), long("n")] {
            let root = new_raw_root(&format!("orphans_write_{}", name.len()));
            let (raw, id) = make_orphaned_x(&computer(&root));
            let vault = computer(&root);
            put(&vault, &format!("x/{name}"), "new").unwrap();
            assert_eq!(fs::read(raw.join(DIRIV_FILENAME)).unwrap(), id);
            for vault in [&vault, &computer(&root)] {
                assert_eq!(list(vault, "x"), names([name.as_str()]));
                assert_eq!(undecryptable(vault, "x"), 2);
                assert_eq!(get(vault, &format!("x/{name}")).unwrap(), "new");
            }
            let _ = fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn test_orphans_get_their_names_back_when_they_are_created_again() {
        let root = new_raw_root("orphans_repair");
        let (raw, id) = make_orphaned_x(&computer(&root));
        let (file, dir) = (long("f"), long("d"));
        let (file_path, dir_path) = (format!("x/{file}"), format!("x/{dir}"));

        let vault = computer(&root);
        assert_eq!(mkdir(&vault, &dir_path), Err(libc::EEXIST));
        assert_eq!(fs::read(raw.join(DIRIV_FILENAME)).unwrap(), id);
        assert_eq!(list(&vault, "x"), names([dir.as_str()]));
        assert_eq!(undecryptable(&vault, "x"), 1);
        assert_eq!(list(&vault, &dir_path), names(["inner.txt"]));
        put(&vault, &format!("{dir_path}/new.txt"), "new").unwrap();

        assert_eq!(lookup(&vault, &file_path), Ok(FileType::RegularFile));
        assert_eq!(undecryptable(&vault, "x"), 1);
        for vault in [&vault, &computer(&root)] {
            assert_eq!(list(vault, "x"), names([dir.as_str(), file.as_str()]));
            assert_eq!(undecryptable(vault, "x"), 0);
            assert_eq!(list(vault, &dir_path), names(["inner.txt", "new.txt"]));
            assert_eq!(get(vault, &file_path).unwrap(), "old");
            let new = format!("{dir_path}/new.txt");
            assert_eq!(get(vault, &new).unwrap(), "new");
        }
        assert!(!raw_names(&raw).iter().any(|name| name.contains(".tmp.")));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_files_created_or_renamed_onto_an_orphan_are_readable() {
        type Replace = fn(&EncryptedFs, &str);
        let cases: [(&str, &str, Replace); 3] = [
            ("rename", "new", |vault, path| {
                rename(vault, "other", path).unwrap()
            }),
            ("create", "new", |vault, path| {
                put(vault, path, "new").unwrap()
            }),
            ("exclusive", "old", |vault, path| {
                let (dir, name) = split(path);
                let flags = libc::O_RDWR | libc::O_CREAT | libc::O_EXCL;
                let created = vault
                    .inner
                    .create_inner(ino_of(vault, dir), name, 0o600, 0, flags);
                assert_eq!(created.unwrap_err(), libc::EEXIST);
            }),
        ];
        for (case, content, replace) in cases {
            let root = new_raw_root(&format!("orphans_replace_{case}"));
            make_orphaned_x(&computer(&root));
            let vault = computer(&root);
            put(&vault, "other", "new").unwrap();
            let name = long("f");
            let path = format!("x/{name}");
            replace(&vault, &path);
            for vault in [&vault, &computer(&root)] {
                assert_eq!(list(vault, "x"), names([name.as_str()]), "{case}");
                assert_eq!(undecryptable(vault, "x"), 1);
                assert_eq!(get(vault, &path).unwrap(), content, "{case}");
            }
            let _ = fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn test_lookup_restores_a_sidecar_without_creating_an_identity() {
        let root = new_raw_root("orphans_lookup");
        let vault = computer(&root);
        make_dir(&vault, "x");
        put(&vault, "x/a.txt", "a").unwrap();
        let path = format!("x/{}", long("f"));
        put(&vault, &path, "f").unwrap();
        let raw = raw_of(&vault, "x");
        let sidecar = sidecar_of(&raw_of(&vault, &path));
        let content = fs::read(&sidecar).unwrap();
        lose_metadata(&raw);

        // One readable name proves the identity, as before
        let fresh = computer(&root);
        assert_eq!(list(&fresh, "x"), names(["a.txt"]));
        assert_eq!(undecryptable(&fresh, "x"), 1);
        assert_eq!(lookup(&fresh, &path), Ok(FileType::RegularFile));
        assert_eq!(fs::read(&sidecar).unwrap(), content);
        assert!(!raw.join(DIRIV_FILENAME).exists());

        // Nothing is written for a name that does not exist, and a failed repair does not hide an entry
        let missing = format!("x/{}", long("m"));
        assert_eq!(lookup(&fresh, &missing), Err(libc::ENOENT));
        assert!(!sidecar_of(&raw_of(&fresh, &missing)).exists());
        use std::os::unix::fs::PermissionsExt;
        fs::remove_file(&sidecar).unwrap();
        fs::set_permissions(&raw, fs::Permissions::from_mode(0o500)).unwrap();
        let found = lookup(&fresh, &path);
        fs::set_permissions(&raw, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(found, Ok(FileType::RegularFile));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_one_name_that_is_no_orphan_still_has_to_prove_the_identity() {
        let foreign_name = "A".repeat(80);
        for case in ["foreign", "empty_sidecar", "truncated_identity"] {
            let root = new_raw_root(&format!("orphans_and_{case}"));
            let vault = computer(&root);
            let (raw, _) = make_orphaned_x(&vault);
            let raw_file = raw_of(&vault, &format!("x/{}", long("f")));
            match case {
                "foreign" => fs::write(raw.join(&foreign_name), "").unwrap(),
                "empty_sidecar" => fs::write(sidecar_of(&raw_file), "").unwrap(),
                _ => fs::write(raw.join(DIRIV_FILENAME), "").unwrap(),
            }
            let before = raw_names(&raw);
            let fresh = computer(&root);
            assert_eq!(list(&fresh, "x"), Err(libc::EIO), "{case}");
            assert_eq!(put(&fresh, "x/new.txt", "new"), Err(libc::EIO), "{case}");
            assert_eq!(mkdir(&fresh, "x/new"), Err(libc::EIO), "{case}");
            assert_eq!(raw_names(&raw), before, "{case}");
            let _ = fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn test_root_identity_is_never_created_next_to_orphans() {
        let root = new_raw_root("orphans_root");
        put(&computer(&root), &long("f"), "f").unwrap();
        lose_metadata(&root);
        let before = raw_names(&root);
        let vault = computer(&root);
        assert_eq!(list(&vault, ""), Err(libc::EIO));
        assert_eq!(put(&vault, "new.txt", "new"), Err(libc::EIO));
        assert_eq!(raw_names(&root), before);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_rmdir_refuses_a_folder_with_orphans() {
        let root = new_raw_root("orphans_rmdir");
        let (raw, _) = make_orphaned_x(&computer(&root));
        let vault = computer(&root);
        let rmdir = || vault.inner.rmdir_inner(FUSE_ROOT_ID, "x");
        let before = raw_names(&raw);
        assert_eq!(rmdir(), Err(libc::ENOTEMPTY));
        assert_eq!(raw_names(&raw), before);
        put(&vault, "x/a.txt", "a").unwrap();
        delete(&vault, "x/a.txt").unwrap();
        assert_eq!(rmdir(), Err(libc::ENOTEMPTY));
        assert!(raw.join(DIRIV_FILENAME).exists());
        let _ = fs::remove_dir_all(&root);
    }

    fn rmdir(vault: &EncryptedFs, path: &str) -> Result<(), i32> {
        let (parent, name) = split(path);
        vault.inner.rmdir_inner(ino_of(vault, parent), name)
    }

    #[test]
    fn test_rmdir_leaves_nothing_behind_and_a_file_can_take_the_path() {
        let root = new_raw_root("rmdir_clean");
        let vault = computer(&root);
        put(&vault, "first", "").unwrap();
        delete(&vault, "first").unwrap();
        let before = raw_names(&root);
        for name in ["short".to_string(), long("l")] {
            make_dir(&vault, &name);
            put(&vault, &format!("{name}/a.tmp"), "a").unwrap();
            delete(&vault, &format!("{name}/a.tmp")).unwrap();
            rmdir(&vault, &name).unwrap();
            assert_eq!(raw_names(&root), before, "{name}");
            assert_eq!(lookup(&vault, &name).unwrap_err(), libc::ENOENT);

            put(&vault, &name, "created").unwrap();
            assert_eq!(get(&vault, &name).unwrap(), "created");
            fs::remove_file(raw_of(&vault, &name)).unwrap();
            vault
                .inner
                .remove_longname_sidecar_if_any(&raw_of(&vault, &name));

            make_dir(&vault, &name);
            rmdir(&vault, &name).unwrap();
            put(&vault, "other", "renamed").unwrap();
            rename(&vault, "other", &name).unwrap();
            let fresh = computer(&root);
            assert_eq!(get(&fresh, &name).unwrap(), "renamed");
            assert_eq!(list(&fresh, ""), names(["Trash", name.as_str()]));
            delete(&vault, &name).unwrap();
            assert_eq!(raw_names(&root), before, "{name}");
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_unfinished_sidecar_does_not_keep_a_folder() {
        let root = new_raw_root("rmdir_unfinished_sidecar");
        let vault = computer(&root);
        make_dir(&vault, "x");
        let raw = raw_of(&vault, "x");
        let sidecar = longname_sidecar_for(&hash_long_cipher_name(&"A".repeat(300)));
        fs::write(raw.join(longname_sidecar_tmp(&sidecar, "12.34")), "AAA").unwrap();
        // Similar, but not made by AkSync
        let foreign = raw.join(".notes.name.tmp.1");
        fs::write(&foreign, "").unwrap();
        assert_eq!(rmdir(&vault, "x"), Err(libc::ENOTEMPTY));
        fs::remove_file(&foreign).unwrap();
        rmdir(&vault, "x").unwrap();
        assert!(!raw.exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_running_operations_finish_before_the_end() {
        struct NoReply;
        impl ReplyError for NoReply {
            fn fail(self, _err: i32) {}
        }
        let root = new_raw_root("finish_operations");
        let vault = computer(&root);
        let (started, has_started) = std::sync::mpsc::channel();
        let finished = Arc::new(AtomicUsize::new(0));
        let slow = |millis: u64| {
            let (started, finished) = (started.clone(), Arc::clone(&finished));
            vault.inner.dispatch(NoReply, move |_guard, _inner| {
                started.send(()).unwrap();
                std::thread::sleep(Duration::from_millis(millis));
                finished.fetch_add(1, Ordering::SeqCst);
            });
        };
        for _ in 0..3 {
            slow(200);
        }
        for _ in 0..3 {
            has_started.recv().unwrap();
        }
        let guard = vault.inner.finish_operations(Duration::from_secs(5));
        assert!(guard.is_some());
        assert_eq!(finished.load(Ordering::SeqCst), 3);

        // Nothing begins any more
        slow(0);
        let waited = has_started.recv_timeout(Duration::from_millis(100));
        assert!(waited.is_err());
        drop(guard);
        has_started.recv().unwrap();

        // One that hangs does not hold up the end for long
        slow(1000);
        has_started.recv().unwrap();
        let start = Instant::now();
        assert!(vault
            .inner
            .finish_operations(Duration::from_millis(50))
            .is_none());
        assert!(start.elapsed() < Duration::from_millis(800));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_entry_that_appears_at_the_path_of_a_removed_folder_is_kept() {
        let root = new_raw_root("rmdir_appeared");
        let vault = computer(&root);
        for name in ["short".to_string(), long("l")] {
            put(&vault, &name, "mine").unwrap();
            let before = raw_names(&root);
            vault.inner.clean_up_removed_dir(&raw_of(&vault, &name));
            assert_eq!(raw_names(&root), before, "{name}");
            assert_eq!(get(&vault, &name).unwrap(), "mine");
        }
        // Not followed, although its target could be created
        let link = root.join("link");
        std::os::unix::fs::symlink(root.join("target"), &link).unwrap();
        vault.inner.clean_up_removed_dir(&link);
        assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
        assert!(!root.join("target").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_clean_up_of_a_removed_folder_empties_the_cache_without_touching_files() {
        let root = new_raw_root("rmdir_cache");
        let vault = computer(&root);
        let (cache, notes) = (root.with_extension("vfs"), root.with_extension("notes"));
        vault.inner.raw_cache.set(cache.clone()).unwrap();
        vault.inner.raw_cache_notes.set(notes.clone()).unwrap();
        for dir in [&cache, &notes] {
            let _ = fs::remove_dir_all(dir);
            fs::create_dir_all(dir.join("gone/sub/deep")).unwrap();
            fs::create_dir_all(dir.join("busy/empty")).unwrap();
            fs::write(dir.join("busy/waiting"), "content").unwrap();
        }
        for name in ["gone", "busy", "never"] {
            vault.inner.clear_stale_cache_dir(&root.join(name));
            assert!(!root.join(name).exists(), "{name}");
        }
        for dir in [&cache, &notes] {
            assert!(!dir.join("gone").exists());
            assert_eq!(
                fs::read_to_string(dir.join("busy/waiting")).unwrap(),
                "content"
            );
            let _ = fs::remove_dir_all(dir);
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_file_that_replaced_a_folder_can_be_opened_although_the_folder_is_cached() {
        let root = new_raw_root("replaced_dir");
        let vault = computer(&root);
        let (cache, notes) = (root.with_extension("vfs"), root.with_extension("notes"));
        vault.inner.raw_cache.set(cache.clone()).unwrap();
        vault.inner.raw_cache_notes.set(notes.clone()).unwrap();
        for (name, is_waiting) in [("uploaded", false), ("waiting", true)] {
            put(&vault, name, "content").unwrap();
            let raw = raw_of(&vault, name);
            let rel = Path::new(raw.file_name().unwrap());
            let note = format!("{{\"Dirty\":{is_waiting}}}");
            for (dir, content) in [(&cache, "copy"), (&notes, "{\"Dirty\":true}")] {
                fs::create_dir_all(dir.join(rel).join("sub/empty")).unwrap();
                fs::write(dir.join(rel).join(DIRIV_FILENAME), content).unwrap();
            }
            fs::write(cache.join(rel).join("sub/file"), "copy").unwrap();
            fs::write(notes.join(rel).join("sub/file"), note).unwrap();
            let fh = vault.inner.open_inner(ino_of(&vault, name), libc::O_RDONLY);
            assert!(vault.inner.handles.remove(fh.unwrap()).is_some());
            for dir in [&cache, &notes] {
                assert_eq!(dir.join(rel).join("sub/file").exists(), is_waiting);
                assert!(!dir.join(rel).join(DIRIV_FILENAME).exists());
                assert_eq!(dir.join(rel).exists(), is_waiting, "{name}");
            }
        }
        // A cached folder that is still one is left alone
        make_dir(&vault, "folder");
        let raw = raw_of(&vault, "folder");
        let cached = cache.join(raw.file_name().unwrap());
        fs::create_dir_all(&cached).unwrap();
        vault.inner.make_room_in_cache(&raw);
        assert!(cached.is_dir());
        for dir in [&cache, &notes, &root] {
            let _ = fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn test_removing_a_new_folder_waits_for_its_identity_upload_but_not_for_long() {
        let root = new_raw_root("rmdir_waits");
        let vault = computer(&root);
        let (cache, notes) = (root.with_extension("vfs"), root.with_extension("notes"));
        vault.inner.raw_cache.set(cache.clone()).unwrap();
        vault.inner.raw_cache_notes.set(notes.clone()).unwrap();
        make_dir(&vault, "d");
        let raw = raw_of(&vault, "d");
        let id_file = Path::new(raw.file_name().unwrap()).join(DIRIV_FILENAME);
        for (dir, content) in [(&cache, "id"), (&notes, "{\"Dirty\":true}")] {
            fs::create_dir_all(dir.join(id_file.parent().unwrap())).unwrap();
            fs::write(dir.join(&id_file), content).unwrap();
        }
        let set_age = |age: Duration| {
            let file = File::options()
                .write(true)
                .open(cache.join(&id_file))
                .unwrap();
            file.set_modified(SystemTime::now() - age).unwrap();
        };
        // Its upload has not begun yet
        let start = Instant::now();
        vault.inner.await_identity_upload(&raw);
        assert!(start.elapsed() < Duration::from_millis(400));
        set_age(UNSENT_IDENTITY_AGE);
        let start = Instant::now();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(Duration::from_millis(400));
                fs::write(notes.join(&id_file), "{\"Dirty\":false}").unwrap();
            });
            vault.inner.await_identity_upload(&raw);
        });
        assert!(start.elapsed() >= Duration::from_millis(400));
        // An old one waits for the connection, perhaps for hours
        fs::write(notes.join(&id_file), "{\"Dirty\":true}").unwrap();
        set_age(NEW_IDENTITY_AGE * 2);
        let start = Instant::now();
        vault.inner.await_identity_upload(&raw);
        assert!(start.elapsed() < Duration::from_secs(1));
        for dir in [&root, &cache, &notes] {
            let _ = fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn test_identity_file_is_not_read_if_all_names_prove_the_derived_identity() {
        let root = new_raw_root("proven_by_names");
        let vault = computer(&root);
        make_dir(&vault, "d");
        make_dir(&vault, "d/sub");
        put(&vault, "d/sub/a", "content").unwrap();
        put(&vault, &format!("d/sub/{}", long("l")), "long").unwrap();
        make_dir(&vault, "d/empty");
        // Whoever reads these files gets an error
        for dir in ["d", "d/sub", "d/empty"] {
            fs::write(id_file(&vault, dir), [7; HEADER_SIZE_V3]).unwrap();
        }
        let fresh = computer(&root);
        assert_eq!(list(&fresh, "d"), names(["sub", "empty"]));
        assert_eq!(list(&fresh, "d/sub").unwrap().len(), 2);
        assert_eq!(get(&fresh, "d/sub/a").unwrap(), "content");
        // Nothing proves it here
        assert_eq!(list(&fresh, "d/empty"), Err(libc::EIO));

        // A single name of another identity: the file decides
        let raw = raw_of(&vault, "d/sub");
        let foreign = encrypt_filename(
            &vault.inner.engine,
            "x",
            Some(&hex::encode([9; FILE_ID_SIZE])),
        );
        fs::write(raw.join(foreign.unwrap()), "").unwrap();
        assert_eq!(list(&computer(&root), "d/sub"), Err(libc::EIO));
        // Also for somebody who has used the folder before the name came
        for vault in [&fresh, &computer(&root)] {
            assert_eq!(put(vault, "d/sub/b", "new"), Err(libc::EIO));
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_clean_up_of_a_removed_folder_survives_a_failing_create() {
        use std::os::unix::fs::PermissionsExt;
        let root = new_raw_root("rmdir_create_fails");
        let vault = computer(&root);
        make_dir(&vault, "x");
        let raw = raw_of(&vault, "x");
        fs::remove_dir_all(&raw).unwrap();
        let before = raw_names(&root);
        fs::set_permissions(&root, fs::Permissions::from_mode(0o555)).unwrap();
        vault.inner.clean_up_removed_dir(&raw);
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(raw_names(&root), before);

        // The same for a parent directory that has disappeared
        vault.inner.clean_up_removed_dir(&raw.join("gone"));
        assert_eq!(raw_names(&root), before);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_rmdir_in_the_trash_waits_for_files_that_are_moved_there() {
        let root = new_raw_root("rmdir_trash_lock");
        let vault = computer(&root);
        make_dir(&vault, "Trash");
        make_dir(&vault, "Trash/x");
        let raw = raw_of(&vault, "Trash/x");
        std::thread::scope(|scope| {
            let guard = vault.inner.trash_lock.lock();
            let removal = scope.spawn(|| rmdir(&vault, "Trash/x"));
            std::thread::sleep(Duration::from_millis(100));
            let is_waiting = raw.join(DIRIV_FILENAME).exists();
            drop(guard);
            assert_eq!(removal.join().unwrap(), Ok(()));
            assert!(is_waiting);
        });
        assert!(!raw.exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_empty_raw_file_is_an_ordinary_empty_file() {
        // What stays behind if the process ends while `rmdir` clears the cache of rclone
        let root = new_raw_root("rmdir_leftover");
        let vault = computer(&root);
        for name in ["short".to_string(), long("l")] {
            make_dir(&vault, &name);
            let raw = raw_of(&vault, &name);
            fs::remove_dir_all(&raw).unwrap();
            File::create(&raw).unwrap();

            let fresh = computer(&root);
            assert!(list(&fresh, "").unwrap().contains(&name));
            assert_eq!(get(&fresh, &name).unwrap(), "");
            put(&fresh, &name, "new").unwrap();
            assert_eq!(get(&fresh, &name).unwrap(), "new");
        }
        let _ = fs::remove_dir_all(&root);
    }

    /// Every raw entry below a directory; files with their content
    fn raw_tree(raw_dir: &Path) -> BTreeSet<(PathBuf, Option<Vec<u8>>)> {
        let mut tree = BTreeSet::new();
        for name in raw_names(raw_dir) {
            let path = raw_dir.join(name);
            if path.is_dir() {
                tree.extend(raw_tree(&path));
                tree.insert((path, None));
            } else {
                let content = fs::read(&path).unwrap();
                tree.insert((path, Some(content)));
            }
        }
        tree
    }

    fn rename_errno(vault: &EncryptedFs, from: &str, to: &str, flags: u32) -> i32 {
        vault
            .inner
            .rename_inner(FUSE_ROOT_ID, from, FUSE_ROOT_ID, to, flags)
            .unwrap_err()
    }

    /// The raw file system of the tests refuses such a rename itself, unlike rclone. So the moved folder has
    /// no identity file: it would get one right before the raw rename, which shows if that was reached.
    #[test]
    fn test_folder_is_not_renamed_onto_a_folder_with_content() {
        type Fill = fn(&EncryptedFs);
        let cases: [(&str, Fill); 6] = [
            ("file", |vault| put(vault, "to/b", "b").unwrap()),
            ("folder", |vault| make_dir(vault, "to/b")),
            ("long", |vault| {
                put(vault, &format!("to/{}", long("b")), "b").unwrap();
            }),
            ("orphan", |vault| {
                put(vault, &format!("to/{}", long("b")), "b").unwrap();
                lose_metadata(&raw_of(vault, "to"));
            }),
            ("undecryptable", |vault| {
                fs::write(raw_of(vault, "to").join("A".repeat(80)), "").unwrap();
            }),
            ("foreign", |vault| {
                fs::write(raw_of(vault, "to").join("foreign.txt"), "").unwrap();
            }),
        ];
        for (case, fill) in cases {
            let root = new_raw_root(&format!("rename_onto_{case}"));
            let first = computer(&root);
            make_orphaned_x(&first);
            make_dir(&first, "to");
            fill(&first);
            let before = raw_tree(&root);

            let vault = computer(&root);
            assert_eq!(
                rename_errno(&vault, "x", "to", 0),
                libc::ENOTEMPTY,
                "{case}"
            );
            assert_eq!(raw_tree(&root), before, "{case}");
            let _ = fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn test_folder_is_not_renamed_onto_a_folder_that_cannot_be_listed() {
        use std::os::unix::fs::PermissionsExt;
        let root = new_raw_root("rename_onto_unlistable");
        make_orphaned_x(&computer(&root));
        let vault = computer(&root);
        make_dir(&vault, "to");
        let raw = raw_of(&vault, "to");
        let before = raw_tree(&root);
        fs::set_permissions(&raw, fs::Permissions::from_mode(0o000)).unwrap();
        let enforced = fs::read_dir(&raw).is_err();
        let result = rename(&vault, "x", "to");
        if enforced {
            fs::set_permissions(&raw, fs::Permissions::from_mode(0o755)).unwrap();
            assert_eq!(result, Err(libc::EACCES));
            assert_eq!(raw_tree(&root), before);
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_rename_checks_types_and_flags_before_anything_is_changed() {
        let root = new_raw_root("rename_types");
        let first = computer(&root);
        make_orphaned_x(&first);
        make_dir(&first, "empty");
        put(&first, "file", "file").unwrap();
        first
            .create_symlink(Path::new(""), "link", "target")
            .unwrap();
        // Its missing sidecar would be written right before the raw rename
        make_dir(&first, &long("o"));
        fs::remove_file(sidecar_of(&raw_of(&first, &long("o")))).unwrap();
        fs::remove_file(raw_of(&first, "link")).unwrap();
        std::os::unix::fs::symlink(root.join("nowhere"), raw_of(&first, "link")).unwrap();
        let snapshot = || {
            let link = raw_of(&first, "link");
            let target = fs::read_link(&link).unwrap();
            fs::remove_file(&link).unwrap();
            let tree = raw_tree(&root);
            std::os::unix::fs::symlink(&target, &link).unwrap();
            (target, tree)
        };
        let before = snapshot();

        let orphan = long("o");
        for (from, to, flags, errno) in [
            ("x", "file", 0, libc::ENOTDIR),
            ("x", "link", 0, libc::ENOTDIR),
            ("file", "empty", 0, libc::EISDIR),
            ("file", orphan.as_str(), 0, libc::EISDIR),
            ("link", orphan.as_str(), 0, libc::EISDIR),
            ("x", "empty", libc::RENAME_NOREPLACE, libc::EEXIST),
            ("x", "file", libc::RENAME_NOREPLACE, libc::EEXIST),
            ("file", "empty", libc::RENAME_NOREPLACE, libc::EEXIST),
            ("x", "empty", libc::RENAME_EXCHANGE, libc::EINVAL),
            ("file", "link", libc::RENAME_EXCHANGE, libc::EINVAL),
        ] {
            let vault = computer(&root);
            assert_eq!(rename_errno(&vault, from, to, flags), errno, "{from} {to}");
            assert_eq!(snapshot(), before, "{from} {to}");
        }
        let _ = fs::remove_dir_all(&root);
    }

    /// The raw rename would fail here if anything of the target were left, its identity file included.
    #[test]
    fn test_folder_renamed_onto_an_empty_folder_keeps_its_own_identity() {
        for (case, to) in [("short", "to".to_string()), ("long", long("t"))] {
            let root = new_raw_root(&format!("rename_onto_empty_{case}"));
            let vault = computer(&root);
            make_v7_dir(&vault, "from");
            put(&vault, "from/a", "a").unwrap();
            make_dir(&vault, "from/sub");
            put(&vault, "from/sub/b", "b").unwrap();
            make_dir(&vault, &to);
            let raw = raw_of(&vault, &to);
            fs::write(raw.join(".directory"), "").unwrap();
            put(&vault, &format!("{to}/{}", long("s")), "").unwrap();
            fs::remove_file(raw_of(&vault, &format!("{to}/{}", long("s")))).unwrap();
            let id = fs::read(id_file(&vault, "from")).unwrap();
            assert_ne!(fs::read(id_file(&vault, &to)).unwrap(), id);

            rename(&vault, "from", &to).unwrap();
            assert_eq!(fs::read(id_file(&vault, &to)).unwrap(), id);
            put(&vault, &format!("{to}/new"), "new").unwrap();
            for vault in [&vault, &computer(&root)] {
                assert_eq!(list(vault, ""), names([to.as_str()]));
                assert_eq!(list(vault, &to), names(["a", "new", "sub"]));
                assert_eq!(get(vault, &format!("{to}/a")).unwrap(), "a");
                assert_eq!(get(vault, &format!("{to}/sub/b")).unwrap(), "b");
            }
            let _ = fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn test_failed_rename_onto_an_empty_folder_loses_only_that() {
        use std::os::unix::fs::PermissionsExt;
        let root = new_raw_root("rename_onto_empty_fails");
        let vault = computer(&root);
        make_dir(&vault, "p");
        make_dir(&vault, "p/from");
        put(&vault, "p/from/a", "a").unwrap();
        make_dir(&vault, "to");
        let raw_parent = raw_of(&vault, "p");
        fs::set_permissions(&raw_parent, fs::Permissions::from_mode(0o555)).unwrap();
        let enforced = fs::write(raw_parent.join("probe"), "").is_err();
        let result = rename(&vault, "p/from", "to");
        fs::set_permissions(&raw_parent, fs::Permissions::from_mode(0o755)).unwrap();
        if enforced {
            assert_eq!(result, Err(libc::EACCES));
            for vault in [&vault, &computer(&root)] {
                assert_eq!(list(vault, ""), names(["p"]));
                assert_eq!(get(vault, "p/from/a").unwrap(), "a");
            }
            rename(&vault, "p/from", "to").unwrap();
            assert_eq!(get(&vault, "to/a").unwrap(), "a");
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_rename_in_the_trash_waits_for_files_that_are_moved_there() {
        let root = new_raw_root("rename_trash_lock");
        let vault = computer(&root);
        make_dir(&vault, "from");
        make_dir(&vault, "Trash");
        make_dir(&vault, "Trash/to");
        put(&vault, "a", "a").unwrap();
        let (raw_file, raw_dest) = (raw_of(&vault, "a"), raw_of(&vault, "Trash/to/a"));
        std::thread::scope(|scope| {
            let guard = vault.inner.trash_lock.lock();
            let renaming = scope.spawn(|| rename(&vault, "from", "Trash/to"));
            std::thread::sleep(Duration::from_millis(100));
            // Like `move_to_trash`, which does not wait for the lock of the folder
            fs::rename(&raw_file, &raw_dest).unwrap();
            drop(guard);
            assert_eq!(renaming.join().unwrap(), Err(libc::ENOTEMPTY));
        });
        assert_eq!(get(&vault, "Trash/to/a").unwrap(), "a");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_orphans_can_be_restored_after_their_folder_was_renamed() {
        let root = new_raw_root("orphans_rename_folder");
        make_orphaned_x(&computer(&root));
        rename(&computer(&root), "x", "y").unwrap();
        let vault = computer(&root);
        let (file, dir) = (long("f"), long("d"));
        lookup(&vault, &format!("y/{file}")).unwrap();
        assert_eq!(mkdir(&vault, &format!("y/{dir}")), Err(libc::EEXIST));
        assert_eq!(list(&vault, "y"), names([dir.as_str(), file.as_str()]));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_listing_orphans_does_not_delay_the_next_look_at_the_identity() {
        let root = new_raw_root("orphans_reload");
        let (first, second) = (computer(&root), computer(&root));
        make_v7_dir(&first, "x");
        put(&first, &format!("x/{}", long("f")), "f").unwrap();
        fs::remove_file(sidecar_of(&raw_of(&first, &format!("x/{}", long("f"))))).unwrap();
        assert_eq!(list(&second, "x"), names([]));
        assert_eq!(undecryptable(&second, "x"), 1);

        rename(&first, "x", "y").unwrap();
        make_dir(&first, "x");
        put(&first, "x/new.txt", "new").unwrap();
        assert_eq!(list(&second, "x"), names(["new.txt"]));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_folder_with_orphans_is_repaired_through_a_real_mount() {
        if !is_fuse_available() {
            return;
        }
        let root = new_raw_root("orphans_mount_raw");
        let mount = new_raw_root("orphans_mount_vault");
        make_orphaned_x(&computer(&root));
        let session = mount_vault(computer(&root), &mount)
            .unwrap()
            .spawn()
            .unwrap();
        let x = mount.join("x");
        let listed = fs::read_dir(&x).unwrap().count();
        let made = fs::create_dir_all(x.join(long("d")));
        let copied = fs::write(x.join(long("f")), "again");
        let inner = fs::read_to_string(x.join(long("d")).join("inner.txt"));
        let relisted = fs::read_dir(&x).unwrap().count();
        session.umount_and_join().unwrap();

        assert_eq!(listed, 0);
        made.and(copied).unwrap();
        assert_eq!(inner.unwrap(), "inner");
        assert_eq!(relisted, 2);
        let fresh = computer(&root);
        assert_eq!(get(&fresh, &format!("x/{}", long("f"))).unwrap(), "again");
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&mount);
    }

    #[test]
    fn test_file_in_the_way_of_a_trash_folder_is_kept_and_avoided() {
        // The clash is at the first level below `Trash`, or deeper
        for prefix in ["", "docs/", "docs/sub/"] {
            let root = new_raw_root(&format!("trash_clash_{}", prefix.len()));
            let vault = computer(&root);
            if !prefix.is_empty() {
                make_dir(&vault, "docs");
                make_dir(&vault, "docs/sub");
            }
            make_dir(&vault, "Trash");
            if !prefix.is_empty() {
                make_dir(&vault, "Trash/docs");
                if prefix == "docs/sub/" {
                    make_dir(&vault, "Trash/docs/sub");
                }
            }
            let a = format!("{prefix}a");
            // Simulate a legacy deleted file occupying the exact name `a` in Trash
            put(&vault, &format!("Trash/{a}"), "file a").unwrap();
            make_dir(&vault, &a);
            make_dir(&vault, &format!("{a}/deep"));
            for name in ["b", "c", "deep/d"] {
                put(&vault, &format!("{a}/{name}"), name).unwrap();
            }
            delete(&vault, &format!("{a}/b")).unwrap();
            // The rule does not depend on what a process remembers
            let second = computer(&root);
            delete(&second, &format!("{a}/c")).unwrap();
            delete(&second, &format!("{a}/deep/d")).unwrap();
            put(&second, &format!("{a}/b"), "second b").unwrap();
            delete(&second, &format!("{a}/b")).unwrap();

            let fresh = computer(&root);
            assert_eq!(list(&fresh, &a), names(["deep"]));
            assert_eq!(get(&fresh, &format!("Trash/{a}")).unwrap(), "file a");
            let moved = format!("Trash/{a}.deleted-folder");
            let moved_entries = list(&fresh, &moved).unwrap();
            let b_entries: Vec<_> = moved_entries
                .iter()
                .filter(|n| n.starts_with("b.deleted-"))
                .cloned()
                .collect();
            assert_eq!(b_entries.len(), 2, "{moved_entries:?}");
            let b_contents: std::collections::BTreeSet<_> = b_entries
                .iter()
                .map(|n| get(&fresh, &format!("{moved}/{n}")).unwrap())
                .collect();
            assert_eq!(
                b_contents,
                ["b", "second b"].into_iter().map(str::to_string).collect()
            );
            assert!(moved_entries.iter().any(|n| n.starts_with("c.deleted-")));
            let deep_entries = list(&fresh, &format!("{moved}/deep")).unwrap();
            assert!(deep_entries.iter().any(|n| n.starts_with("d.deleted-")));
            assert_eq!(moved_entries.len(), 4, "{moved_entries:?}");
            let _ = fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn test_repeated_trash_clashes_use_the_first_free_replacement() {
        let root = new_raw_root("trash_clash_repeated");
        let vault = computer(&root);
        make_dir(&vault, "Trash");
        for taken in ["a", "a.deleted-folder", "a.deleted-folder-2"] {
            put(&vault, &format!("Trash/{taken}"), taken).unwrap();
        }
        make_dir(&vault, "a");
        for name in ["b", "c"] {
            put(&vault, &format!("a/{name}"), name).unwrap();
            delete(&vault, &format!("a/{name}")).unwrap();
        }
        let fresh = computer(&root);
        assert_eq!(
            list(&fresh, "Trash"),
            names([
                "a",
                "a.deleted-folder",
                "a.deleted-folder-2",
                "a.deleted-folder-3"
            ])
        );
        let moved_entries = list(&fresh, "Trash/a.deleted-folder-3").unwrap();
        assert_eq!(moved_entries.len(), 2, "{moved_entries:?}");
        assert!(moved_entries.iter().any(|n| n.starts_with("b.deleted-")));
        assert!(moved_entries.iter().any(|n| n.starts_with("c.deleted-")));
        for taken in ["a", "a.deleted-folder", "a.deleted-folder-2"] {
            assert_eq!(get(&fresh, &format!("Trash/{taken}")).unwrap(), taken);
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_trash_replacements_of_long_names_fit_and_stay_readable() {
        let root = new_raw_root("trash_clash_long");
        let vault = computer(&root);
        make_dir(&vault, "Trash");
        // 255 bytes, cut in the middle of a character by both suffixes
        for name in [format!("x{}", "ğ".repeat(127)), "€".repeat(85)] {
            assert_eq!(name.len(), 255);
            for number in [1, 2, 10, 999] {
                let replacement = FsInner::make_replacement_trash_dirname(&name, number);
                assert!((252..=255).contains(&replacement.len()), "{replacement}");
            }
            put(&vault, &format!("Trash/{name}"), "file").unwrap();
            make_dir(&vault, &name);
            for file in ["b".to_string(), long("b")] {
                put(&vault, &format!("{name}/{file}"), "b").unwrap();
                delete(&vault, &format!("{name}/{file}")).unwrap();
            }
            let fresh = computer(&root);
            let moved = FsInner::make_replacement_trash_dirname(&name, 1);
            assert!(list(&fresh, "Trash").unwrap().contains(&moved));
            assert_eq!(undecryptable(&fresh, "Trash"), 0);
            let moved = format!("Trash/{moved}");
            let moved_entries = list(&fresh, &moved).unwrap();
            assert_eq!(moved_entries.len(), 2, "{moved_entries:?}");
            assert!(moved_entries.iter().any(|n| n.starts_with("b.deleted-")));
            assert!(moved_entries.iter().any(|n| n.contains(".deleted-")));
            assert_eq!(get(&fresh, &format!("Trash/{name}")).unwrap(), "file");
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_orphan_in_a_trash_folder_without_identity_is_avoided_too() {
        let root = new_raw_root("trash_clash_orphan");
        let vault = computer(&root);
        let name = long("a");
        let path = format!("docs/{name}");
        make_dir(&vault, "docs");
        make_dir(&vault, "Trash");
        make_dir(&vault, "Trash/docs");
        put(&vault, &format!("Trash/{path}"), "file").unwrap();
        lose_metadata(&raw_of(&vault, "Trash/docs"));
        make_dir(&vault, &path);
        put(&vault, &format!("{path}/b"), "b").unwrap();

        let fresh = computer(&root);
        delete(&fresh, &format!("{path}/b")).unwrap();
        let moved_dir = format!("Trash/{path}.deleted-folder");
        let moved_entries = list(&fresh, &moved_dir).unwrap();
        assert_eq!(moved_entries.len(), 1, "{moved_entries:?}");
        let moved_name = moved_entries.into_iter().next().unwrap();
        assert!(moved_name.starts_with("b.deleted-"), "{moved_name}");
        assert_eq!(
            get(&fresh, &format!("{moved_dir}/{moved_name}")).unwrap(),
            "b"
        );
        assert_eq!(get(&fresh, &format!("Trash/{path}")).unwrap(), "file");
        let _ = fs::remove_dir_all(&root);
    }

    /// The names that a file gets in the Trash during the next seconds
    fn trash_names_soon(name: &str) -> Vec<String> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        (0..20)
            .map(|i| FsInner::make_deleted_trash_filename(name, now.as_secs() as i64 + i, 0))
            .collect()
    }

    #[test]
    fn test_failed_move_to_a_replacement_trash_folder_is_rolled_back() {
        let root = new_raw_root("trash_clash_rollback");
        let vault = computer(&root);
        make_dir(&vault, "Trash");
        put(&vault, "Trash/a", "file a").unwrap();
        make_dir(&vault, "a");
        put(&vault, "a/b", "b").unwrap();
        delete(&vault, "a/b").unwrap();
        let name = long("c");
        let path = format!("a/{name}");
        put(&vault, &path, "c").unwrap();
        let sidecars: Vec<PathBuf> = trash_names_soon(&name)
            .iter()
            .map(|name| sidecar_of(&raw_of(&vault, &format!("Trash/a.deleted-folder/{name}"))))
            .collect();
        for sidecar in &sidecars {
            // Sidecar files are never written through a symlink
            std::os::unix::fs::symlink("nowhere", sidecar).unwrap();
        }

        assert_eq!(delete(&vault, &path), Err(libc::ELOOP));
        assert_eq!(list(&computer(&root), "a"), names([name.as_str()]));
        assert_eq!(get(&vault, &path).unwrap(), "c");

        for sidecar in &sidecars {
            fs::remove_file(sidecar).unwrap();
        }
        delete(&vault, &path).unwrap();
        let fresh = computer(&root);
        let trashed = list(&fresh, "Trash/a.deleted-folder").unwrap();
        let trashed: Vec<&String> = trashed
            .iter()
            .filter(|n| n.starts_with(&name[..9]))
            .collect();
        assert_eq!(trashed.len(), 1);
        let trashed = format!("Trash/a.deleted-folder/{}", trashed[0]);
        assert_eq!(get(&fresh, &trashed).unwrap(), "c");
        assert_eq!(get(&fresh, "Trash/a").unwrap(), "file a");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_trash_name_that_cannot_be_checked_is_an_error() {
        let root = new_raw_root("trash_unchecked");
        let vault = computer(&root);
        // A parent that is a file gives ENOTDIR, which does not mean that the name is free
        let raw_file = root.join("file");
        fs::write(&raw_file, "").unwrap();
        let id = hex::encode([7; FILE_ID_SIZE]);
        let resolved = vault.inner.resolve_trash_dir(&raw_file, &id, "a");
        assert_eq!(resolved, Err(libc::ENOTDIR));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_identity_file_that_appeared_meanwhile_is_adopted() {
        let root = new_raw_root("appeared_identity");
        let vault = computer(&root);
        make_dir(&vault, "docs");
        let raw = raw_of(&vault, "docs");
        let write = || vault.inner.write_dir_id_file(&raw, &[0x11; FILE_ID_SIZE]);
        let theirs = [0x77; FILE_ID_SIZE];
        let header = vault.inner.engine.create_v3_header_for(&theirs);

        fs::write(raw.join(DIRIV_FILENAME), header).unwrap();
        assert_eq!(write(), Ok(theirs));
        assert_eq!(fs::read(raw.join(DIRIV_FILENAME)).unwrap(), header);
        for content in [&b""[..], b"AKS3 but short"] {
            fs::write(raw.join(DIRIV_FILENAME), content).unwrap();
            assert_eq!(write(), Err(libc::EIO));
            assert_eq!(fs::read(raw.join(DIRIV_FILENAME)).unwrap(), content);
        }
        assert_eq!(raw_names(&raw), names([DIRIV_FILENAME]).unwrap());

        fs::remove_file(raw.join(DIRIV_FILENAME)).unwrap();
        assert_eq!(write(), Ok([0x11; FILE_ID_SIZE]));
        assert_eq!(raw_names(&raw), names([DIRIV_FILENAME]).unwrap());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_rename_to_a_free_path_replaces_nothing() {
        let root = new_raw_root("free_path");
        let [from, to, link] = ["from", "to", "link"].map(|name| root.join(name));
        std::os::unix::fs::symlink("nowhere", &link).unwrap();
        // The second one is for rclone, which cannot do it in one step
        for rename in [rename_to_free_path, look_and_rename] {
            fs::write(&from, "from").unwrap();
            fs::write(&to, "to").unwrap();
            for taken in [&to, &link] {
                let err = rename(&from, taken).unwrap_err();
                assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
            }
            assert_eq!(fs::read_to_string(&to).unwrap(), "to");
            fs::remove_file(&to).unwrap();
            rename(&from, &to).unwrap();
            assert_eq!(fs::read_to_string(&to).unwrap(), "from");
            assert!(!from.exists());
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_identity_file_lost_while_running_is_written_before_a_rename() {
        let root = new_raw_root("lost_identity_rename");
        let vault = computer(&root);
        // Random identities, which cannot be derived again
        for (dir, name) in [("docs", "a.txt".to_string()), ("orphans", long("f"))] {
            make_v7_dir(&vault, dir);
            put(&vault, &format!("{dir}/{name}"), "a").unwrap();
            let saved = fs::read(id_file(&vault, dir)).unwrap();
            lose_metadata(&raw_of(&vault, dir));

            let moved = format!("{dir}-moved");
            rename(&vault, dir, &moved).unwrap();
            assert_eq!(fs::read(id_file(&vault, &moved)).unwrap(), saved);
            let fresh = computer(&root);
            assert_eq!(lookup(&fresh, &format!("{moved}/{name}")).err(), None);
            assert_eq!(list(&fresh, &moved), names([name.as_str()]));
        }

        // Its content may still be intact in the cloud
        make_v7_dir(&vault, "cut");
        put(&vault, "cut/a.txt", "a").unwrap();
        let id = id_file(&vault, "cut");
        fs::write(&id, "").unwrap();
        assert_eq!(rename(&vault, "cut", "cut-moved"), Err(libc::EIO));
        assert_eq!(fs::read(&id).unwrap(), b"");

        // Nothing is at stake in an empty folder, which gets its identity again when it is used
        make_dir(&vault, "empty");
        fs::remove_file(id_file(&vault, "empty")).unwrap();
        rename(&vault, "empty", "empty-moved").unwrap();
        put(&vault, "empty-moved/a.txt", "a").unwrap();
        assert_eq!(list(&computer(&root), "empty-moved"), names(["a.txt"]));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_outdated_identity_is_never_written_before_a_rename() {
        let root = new_raw_root("outdated_identity_rename");
        let (first, second) = (computer(&root), computer(&root));
        type Replace = fn(&EncryptedFs, &str);
        let cases: [(&str, Replace, bool); 2] = [
            ("derived", |vault, dir| make_dir(vault, dir), true),
            ("random", |vault, dir| make_v7_dir(vault, dir), false),
        ];
        for (dir, replace, is_recoverable) in cases {
            make_v7_dir(&first, dir);
            put(&first, &format!("{dir}/old.txt"), "old").unwrap();
            assert_eq!(list(&second, dir), names(["old.txt"]));
            // The other computer replaces the folder, and the new identity file is lost
            rename(&first, dir, &format!("{dir}-old")).unwrap();
            replace(&first, dir);
            put(&first, &format!("{dir}/new.txt"), "new").unwrap();
            let id = id_file(&first, dir);
            let saved = fs::read(&id).unwrap();
            fs::remove_file(&id).unwrap();

            let moved = format!("{dir}-moved");
            let renamed = rename(&second, dir, &moved);
            if is_recoverable {
                assert_eq!(renamed, Ok(()));
                assert_eq!(fs::read(id_file(&second, &moved)).unwrap(), saved);
                assert_eq!(list(&computer(&root), &moved), names(["new.txt"]));
            } else {
                assert_eq!(renamed, Err(libc::EIO));
                assert!(!id.exists());
            }
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_sidecar_is_written_before_an_entry_is_moved() {
        use std::os::unix::fs::MetadataExt;
        let root = new_raw_root("sidecar_first");
        let vault = computer(&root);
        let name = long("f");
        make_dir(&vault, "Trash");
        make_dir(&vault, "docs");
        put(&vault, &name, "mine").unwrap();
        put(&vault, &format!("docs/{name}"), "theirs").unwrap();
        vault
            .create_symlink(Path::new(""), "link", "target")
            .unwrap();
        // Sidecar files are never written through a symlink, so none of these moves gets a name
        let link_dest = format!("docs/{}", long("l"));
        let mut dests = vec![format!("docs/{name}"), link_dest.clone()];
        dests.extend(
            trash_names_soon(&name)
                .iter()
                .map(|name| format!("Trash/{name}")),
        );
        for dest in &dests {
            let sidecar = sidecar_of(&raw_of(&vault, dest));
            let _ = fs::remove_file(&sidecar);
            std::os::unix::fs::symlink("nowhere", &sidecar).unwrap();
        }
        // Every rename changes the ctime, also if it is taken back
        let ctime = || {
            let meta = fs::symlink_metadata(raw_of(&vault, &name)).unwrap();
            (meta.ctime(), meta.ctime_nsec())
        };
        let before = ctime();
        std::thread::sleep(Duration::from_millis(50));

        assert_eq!(delete(&vault, &name), Err(libc::ELOOP));
        let dest = format!("docs/{name}");
        assert_eq!(rename(&vault, &name, &dest), Err(libc::ELOOP));
        assert_eq!(rename(&vault, "link", &link_dest), Err(libc::ELOOP));
        assert_eq!(ctime(), before);
        assert_eq!(get(&vault, &name).unwrap(), "mine");
        assert_eq!(get(&vault, &dest).unwrap(), "theirs");
        assert!(fs::symlink_metadata(raw_of(&vault, &link_dest)).is_err());
        assert_eq!(vault.read_symlink(Path::new("link")).unwrap(), "target");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_failed_move_removes_only_its_own_unused_sidecar() {
        use std::os::unix::fs::PermissionsExt;
        let root = new_raw_root("sidecar_undo");
        let vault = computer(&root);
        let (name, orphan) = (long("f"), long("o"));
        for dir in ["from", "to", "Trash", "Trash/from"] {
            make_dir(&vault, dir);
        }
        put(&vault, &format!("from/{name}"), "mine").unwrap();
        put(&vault, &format!("to/{orphan}"), "orphan").unwrap();
        let orphan_sidecar = sidecar_of(&raw_of(&vault, &format!("to/{orphan}")));
        fs::remove_file(&orphan_sidecar).unwrap();
        let (raw_to, raw_trash) = (raw_of(&vault, "to"), raw_of(&vault, "Trash/from"));
        let before = (raw_names(&raw_to), raw_names(&raw_trash));

        // Nothing can be moved out of a read-only directory
        let raw_from = raw_of(&vault, "from");
        fs::set_permissions(&raw_from, fs::Permissions::from_mode(0o555)).unwrap();
        let enforced = fs::write(raw_from.join("probe"), "").is_err();
        let path = format!("from/{name}");
        let results = [
            delete(&vault, &path),
            rename(&vault, &path, &format!("to/{name}")),
        ];
        let after = (raw_names(&raw_to), raw_names(&raw_trash));
        let onto_orphan = rename(&vault, &path, &format!("to/{orphan}"));
        fs::set_permissions(&raw_from, fs::Permissions::from_mode(0o755)).unwrap();
        if enforced {
            assert_eq!(results, [Err(libc::EACCES); 2]);
            assert_eq!(after, before);
            assert_eq!(onto_orphan, Err(libc::EACCES));
            assert!(orphan_sidecar.exists());
            let fresh = computer(&root);
            assert_eq!(list(&fresh, "to"), names([orphan.as_str()]));
            assert_eq!(get(&fresh, &path).unwrap(), "mine");
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_symlink_with_the_name_of_a_marker_file_is_content() {
        let root = new_raw_root("rmdir_symlink");
        let vault = computer(&root);
        make_dir(&vault, "x");
        let raw = raw_of(&vault, "x");
        let id = fs::read(raw.join(DIRIV_FILENAME)).unwrap();
        let target = root.join("target");
        fs::write(&target, &id).unwrap();
        let sidecar = longname_sidecar_for(&hash_long_cipher_name("gone"));
        for name in [".nomedia", sidecar.as_str(), DIRIV_FILENAME] {
            let link = raw.join(name);
            let _ = fs::remove_file(&link);
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let before = raw_names(&raw);
            assert_eq!(rmdir(&vault, "x"), Err(libc::ENOTEMPTY), "{name}");
            assert_eq!(raw_names(&raw), before, "{name}");
            assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
            fs::remove_file(&link).unwrap();
        }
        assert_eq!(fs::read(&target).unwrap(), id);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_only_a_real_identity_file_is_put_back_after_a_failed_rmdir() {
        use std::os::unix::fs::PermissionsExt;
        let root = new_raw_root("rmdir_restore");
        let vault = computer(&root);
        make_dir(&vault, "x");
        let id = id_file(&vault, "x");
        let valid = fs::read(&id).unwrap();
        assert_eq!(read_dir_id_header(&id).unwrap(), Some(valid.clone()));
        assert_eq!(read_dir_id_header(&root.join("missing")).unwrap(), None);
        assert_eq!(read_dir_id_header(&root).unwrap(), None);
        let link = root.join("link");
        std::os::unix::fs::symlink(&id, &link).unwrap();
        let err = read_dir_id_header(&link).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ELOOP));

        for (content, is_restored) in [
            (valid.clone(), true),
            (vec![0; 1 << 20], false),
            (valid[..HEADER_SIZE_V3 - 1].to_vec(), false),
        ] {
            fs::write(&id, &content).unwrap();
            fs::set_permissions(&root, fs::Permissions::from_mode(0o555)).unwrap();
            let enforced = fs::write(root.join("probe"), "").is_err();
            let removed = rmdir(&vault, "x");
            fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
            if !enforced {
                break;
            }
            assert_eq!(removed, Err(libc::EACCES));
            assert_eq!(id.exists(), is_restored, "{}", content.len());
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_oversized_sidecar_is_damaged() {
        let root = new_raw_root("oversized_sidecar");
        let vault = computer(&root);
        let name = long("f");
        put(&vault, &name, "f").unwrap();
        put(&vault, "a.txt", "a").unwrap();
        let sidecar = sidecar_of(&raw_of(&vault, &name));
        let enc_name = fs::read_to_string(&sidecar).unwrap();
        let limit = MAX_SIDECAR_SIZE as usize;
        for (size, is_readable) in [(limit, true), (limit + 1, false), (1 << 20, false)] {
            // White space at the end is ignored, so only the size can be wrong
            let padding = " ".repeat(size - enc_name.len());
            fs::write(&sidecar, format!("{enc_name}{padding}")).unwrap();
            let listed = list(&vault, "").unwrap();
            assert!(listed.contains("a.txt"));
            assert_eq!(listed.contains(&name), is_readable, "{size}");
            assert_eq!(undecryptable(&vault, "") == 0, is_readable, "{size}");
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_changes_in_the_trash_wait_for_files_that_are_moved_there() {
        type Change = fn(&EncryptedFs) -> Result<(), i32>;
        let cases: [(&str, Change); 3] = [
            ("unlink", |vault| delete(vault, "Trash/a")),
            ("create", |vault| put(vault, "Trash/b", "b")),
            ("symlink", |vault| {
                let trash = ino_of(vault, "Trash");
                let made = vault.inner.symlink_inner(trash, "b", Path::new("target"));
                made.map(|_| ())
            }),
        ];
        for (case, change) in cases {
            let root = new_raw_root(&format!("trash_lock_{case}"));
            let vault = computer(&root);
            make_dir(&vault, "Trash");
            put(&vault, "Trash/a", "a").unwrap();
            let raw = raw_of(&vault, "Trash");
            let before = raw_names(&raw);
            std::thread::scope(|scope| {
                let guard = vault.inner.trash_lock.lock();
                let changing = scope.spawn(|| change(&vault));
                std::thread::sleep(Duration::from_millis(100));
                let while_locked = raw_names(&raw);
                drop(guard);
                assert_eq!(changing.join().unwrap(), Ok(()), "{case}");
                assert_eq!(while_locked, before, "{case}");
            });
            assert_ne!(raw_names(&raw), before, "{case}");
            let _ = fs::remove_dir_all(&root);
        }
    }

    /// Runs `op` in a thread while this one holds the lock of an inode. Once `op` waits for it, `meanwhile`
    /// runs, and then the lock is released.
    fn while_locked<R: Send>(
        vault: &EncryptedFs,
        ino: u64,
        op: impl FnOnce() -> R + Send,
        meanwhile: impl FnOnce(),
    ) -> R {
        std::thread::scope(|scope| {
            let waiting = vault.inner.inode_locks.with_locks(&[ino], || {
                let waiting = scope.spawn(op);
                std::thread::sleep(Duration::from_millis(100));
                assert!(!waiting.is_finished());
                meanwhile();
                waiting
            });
            waiting.join().unwrap()
        })
    }

    /// Does what `rename_inner` does, for a caller that holds the locks.
    fn move_locked(vault: &EncryptedFs, from: &str, to: &str) {
        fs::rename(raw_of(vault, from), raw_of(vault, to)).unwrap();
        let (from, to) = (Path::new(from), Path::new(to));
        vault.inner.inodes.write().rename(from, to.to_path_buf());
        vault.inner.move_dir_ids(from, to);
    }

    fn make_x(vault: &EncryptedFs, content: &str) {
        make_dir(vault, "x");
        make_dir(vault, "x/sub");
        put(vault, "x/file", content).unwrap();
    }

    #[test]
    fn test_operation_follows_a_parent_that_was_renamed_while_it_waited() {
        type Op = fn(&FsInner, u64) -> Result<(), i32>;
        let cases: [(&str, Op, &[&str]); 6] = [
            (
                "create",
                |inner, x| {
                    let (_, fh) = inner.create_inner(x, "new", 0o600, 0, libc::O_RDWR)?;
                    inner.handles.remove(fh);
                    Ok(())
                },
                &["file", "new", "sub"],
            ),
            (
                "mkdir",
                |inner, x| inner.mkdir_inner(x, "new", 0o755, 0).map(|_| ()),
                &["file", "new", "sub"],
            ),
            (
                "symlink",
                |inner, x| inner.symlink_inner(x, "new", Path::new("t")).map(|_| ()),
                &["file", "new", "sub"],
            ),
            ("unlink", |inner, x| inner.unlink_inner(x, "file"), &["sub"]),
            ("rmdir", |inner, x| inner.rmdir_inner(x, "sub"), &["file"]),
            (
                "rename",
                |inner, x| inner.rename_inner(x, "file", x, "new", 0),
                &["new", "sub"],
            ),
        ];
        for (case, op, expected) in cases {
            let root = new_raw_root(&format!("renamed_parent_{case}"));
            let vault = computer(&root);
            make_x(&vault, "old");
            let x = ino_of(&vault, "x");
            let result = while_locked(
                &vault,
                x,
                || op(&vault.inner, x),
                || {
                    move_locked(&vault, "x", "y");
                    make_x(&vault, "another");
                },
            );
            assert_eq!(result, Ok(()), "{case}");
            let expected: BTreeSet<String> = expected.iter().map(ToString::to_string).collect();
            for vault in [&vault, &computer(&root)] {
                assert_eq!(list(vault, "y"), Ok(expected.clone()), "{case}");
                assert_eq!(list(vault, "x"), names(["file", "sub"]), "{case}");
                assert_eq!(get(vault, "x/file").unwrap(), "another", "{case}");
            }
            let _ = fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn test_lookup_restores_a_sidecar_in_a_parent_that_was_renamed_meanwhile() {
        let root = new_raw_root("renamed_parent_lookup");
        let vault = computer(&root);
        let name = long("f");
        make_dir(&vault, "x");
        put(&vault, &format!("x/{name}"), "f").unwrap();
        fs::remove_file(sidecar_of(&raw_of(&vault, &format!("x/{name}")))).unwrap();
        let x = ino_of(&vault, "x");
        let found = while_locked(
            &vault,
            x,
            || vault.inner.lookup_inner(x, &name),
            || {
                move_locked(&vault, "x", "y");
                make_dir(&vault, "x");
            },
        );
        let path = vault.inner.inodes.read().get_path(found.unwrap().ino.0);
        assert_eq!(path, Some(Path::new("y").join(&name)));
        assert_eq!(list(&vault, "y"), names([name.as_str()]));
        assert_eq!(list(&vault, "x"), names([]));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_truncation_follows_a_file_that_was_renamed_while_it_waited() {
        let root = new_raw_root("renamed_file_truncate");
        let vault = computer(&root);
        put(&vault, "a", "old").unwrap();
        let a = ino_of(&vault, "a");
        let truncated = while_locked(
            &vault,
            a,
            || {
                vault
                    .inner
                    .setattr_inner(a, None, None, Some(0), None, None)
            },
            || {
                move_locked(&vault, "a", "b");
                put(&vault, "a", "another").unwrap();
            },
        );
        assert_eq!(truncated.unwrap().size, 0);
        assert_eq!(get(&vault, "a").unwrap(), "another");
        assert_eq!(get(&vault, "b").unwrap(), "");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_operation_without_locks_starts_again_when_the_path_changes() {
        let root = new_raw_root("current_path");
        let vault = computer(&root);
        let file = ino_of(&vault, "x/file");
        let calls = AtomicUsize::new(0);
        // Renames the parent during the first `moves` calls and returns the path of the last one
        let run = |moves: usize| {
            calls.store(0, Ordering::SeqCst);
            vault.inner.with_current_path(file, |path| {
                let call = calls.fetch_add(1, Ordering::SeqCst);
                if call < moves {
                    let new_parent = PathBuf::from(format!("y{moves}-{call}"));
                    let mut inodes = vault.inner.inodes.write();
                    inodes.rename(path.parent().unwrap(), new_parent);
                }
                Ok(path.to_path_buf())
            })
        };
        assert_eq!(run(0), Ok(PathBuf::from("x/file")));
        assert_eq!(run(1), Ok(PathBuf::from("y1-0/file")));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(run(usize::MAX), Err(libc::EBUSY));
        assert_eq!(calls.load(Ordering::SeqCst), MAX_PATH_ATTEMPTS);
        let deleted = vault.inner.with_current_path(file, |path| {
            vault.inner.inodes.write().remove(path);
            Ok(())
        });
        assert_eq!(deleted, Ok(()));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_changed_set_of_locks_is_taken_again() {
        let root = new_raw_root("changed_locks");
        let vault = computer(&root);
        let looks = AtomicU64::new(0);
        // The inode to lock changes with every look, up to the given one
        let run = |last: u64| {
            looks.store(0, Ordering::SeqCst);
            vault.inner.with_locked_paths(
                |_| {
                    let look = looks.fetch_add(1, Ordering::SeqCst);
                    Some(((), vec![100 + look.min(last)]))
                },
                |()| {
                    let locks = vault.inner.inode_locks.locks.lock();
                    Ok(locks.keys().copied().collect::<Vec<_>>())
                },
            )
        };
        assert_eq!(run(0), Ok(vec![100]));
        assert_eq!(run(3), Ok(vec![103]));
        assert_eq!(run(u64::MAX - 100), Err(libc::EBUSY));
        assert!(vault.inner.inode_locks.locks.lock().is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_encrypted_fs_chunked_io() {
        let temp_dir = std::env::temp_dir().join(format!("mycloud_test_fs_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).expect("create temp dir failed");

        let engine = CryptoEngine::from_key([0x77; 32]);
        let fs = EncryptedFs::new_for_test(engine, temp_dir.clone());

        let raw_file = temp_dir.join("test_chunked.bin");

        // Create 70,000 bytes payload: spans chunk 0 (65536) and chunk 1 (4464)
        let mut original_data = vec![0u8; 70000];
        for (i, byte) in original_data.iter_mut().enumerate() {
            *byte = (i % 251) as u8;
        }

        // Write payload in Format v3
        let written = fs
            .write_payload(&raw_file, 0, &original_data)
            .expect("write failed");
        assert_eq!(written, 70000);

        // Verify physical ciphertext file size on disk:
        // HEADER_SIZE_V3 (64) + chunk 0 (65536 + 40 = 65576) + chunk 1 (4464 + 40 = 4504) = 70144 bytes
        let raw_meta = fs::metadata(&raw_file).expect("stat failed");
        let expected_raw_len =
            (HEADER_SIZE_V3 + CHUNK_DISK_SIZE_V3 + (4464 + CHUNK_OVERHEAD_V3)) as u64;
        assert_eq!(raw_meta.len(), expected_raw_len);

        // Read entire payload back
        let read_back = fs.read_payload(&raw_file, 0, 70000).expect("read failed");
        assert_eq!(read_back, original_data);

        // Read cross-chunk unaligned range: from byte 60,000 to byte 68,000 (crosses 65,536 boundary)
        let cross_chunk = fs
            .read_payload(&raw_file, 60000, 8000)
            .expect("read slice failed");
        assert_eq!(cross_chunk, original_data[60000..68000]);

        // Truncate to 30,000 bytes
        fs.truncate_file(&raw_file, 30000).expect("truncate failed");
        let truncated_raw_meta = fs::metadata(&raw_file).expect("stat failed");
        let expected_truncated_raw = (HEADER_SIZE_V3 + 30000 + CHUNK_OVERHEAD_V3) as u64;
        assert_eq!(truncated_raw_meta.len(), expected_truncated_raw);

        let truncated_data = fs
            .read_payload(&raw_file, 0, 30000)
            .expect("read truncated failed");
        assert_eq!(truncated_data, original_data[0..30000]);

        // Clean up
        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_mac_error_partial_write_preserves_file() {
        let temp_dir =
            std::env::temp_dir().join(format!("mycloud_test_mac_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).expect("create temp dir failed");

        let engine = CryptoEngine::from_key([0x42; 32]);
        let fs = EncryptedFs::new_for_test(engine, temp_dir.clone());
        let raw_file = temp_dir.join("corrupted.bin");

        // Write initial 2000 bytes
        let initial_data = vec![0xAB; 2000];
        let written = fs
            .write_payload(&raw_file, 0, &initial_data)
            .expect("initial write failed");
        assert_eq!(written, 2000);

        // Read physical ciphertext file from disk
        let raw_bytes_before = fs::read(&raw_file).expect("read raw failed");
        assert!(raw_bytes_before.len() >= HEADER_SIZE_V3 + CHUNK_OVERHEAD_V3);

        // Flip 1 byte inside chunk 0 ciphertext (after the 64-byte header and 24-byte nonce)
        let corrupt_idx = HEADER_SIZE_V3 + 30;
        let mut corrupted_raw = raw_bytes_before.clone();
        corrupted_raw[corrupt_idx] ^= 0xFF;
        fs::write(&raw_file, &corrupted_raw).expect("write corrupted raw failed");

        let raw_after_corruption = fs::read(&raw_file).expect("read raw after corruption failed");
        assert_eq!(raw_after_corruption, corrupted_raw);

        // Attempt partial write to corrupted chunk
        let partial_data = vec![0x12; 50];
        let write_res = fs.write_payload(&raw_file, 100, &partial_data);

        // Must return Err(libc::EIO)
        assert_eq!(write_res, Err(libc::EIO));

        // Disk bytes must be completely untouched and identical to raw_after_corruption
        let raw_after_failed_write =
            fs::read(&raw_file).expect("read raw after failed write failed");
        assert_eq!(raw_after_failed_write, raw_after_corruption);

        // Also test truncate: must return Err(libc::EIO) and leave disk untouched
        let trunc_res = fs.truncate_file(&raw_file, 1000);
        assert_eq!(trunc_res, Err(libc::EIO));

        let raw_after_failed_trunc =
            fs::read(&raw_file).expect("read raw after failed trunc failed");
        assert_eq!(raw_after_failed_trunc, raw_after_corruption);

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_reply_guard_no_double_reply() {
        struct MockReply {
            call_count: Arc<AtomicUsize>,
            last_err: Arc<parking_lot::Mutex<Option<i32>>>,
        }

        impl ReplyError for MockReply {
            fn fail(self, err: i32) {
                self.call_count.fetch_add(1, Ordering::SeqCst);
                *self.last_err.lock() = Some(err);
            }
        }

        // Case 1: Normal take, only 1 reply sent
        {
            let count = Arc::new(AtomicUsize::new(0));
            let err = Arc::new(parking_lot::Mutex::new(None));
            let mock = MockReply {
                call_count: count.clone(),
                last_err: err.clone(),
            };
            let (guard, cell) = ReplyGuard::new(mock);

            let first_take = guard.take();
            assert!(first_take.is_some());
            first_take.unwrap().fail(libc::EIO);

            // Second take is None
            let second_take = guard.take();
            assert!(second_take.is_none());

            // Timeout take via cell is also None
            let timeout_take = cell.lock().take();
            assert!(timeout_take.is_none());

            drop(guard);

            assert_eq!(count.load(Ordering::SeqCst), 1);
            assert_eq!(*err.lock(), Some(libc::EIO));
        }

        // Case 2: Timeout triggers first, worker finishes later
        {
            let count = Arc::new(AtomicUsize::new(0));
            let err = Arc::new(parking_lot::Mutex::new(None));
            let mock = MockReply {
                call_count: count.clone(),
                last_err: err.clone(),
            };
            let (guard, cell) = ReplyGuard::new(mock);

            // Timeout fires
            if let Some(r) = cell.lock().take() {
                r.fail(libc::ETIMEDOUT);
            }

            // Worker tries to take
            let worker_take = guard.take();
            assert!(worker_take.is_none());

            drop(guard);

            assert_eq!(count.load(Ordering::SeqCst), 1);
            assert_eq!(*err.lock(), Some(libc::ETIMEDOUT));
        }

        // Case 3: Guard dropped without explicit take (e.g. panic or early return)
        {
            let count = Arc::new(AtomicUsize::new(0));
            let err = Arc::new(parking_lot::Mutex::new(None));
            let mock = MockReply {
                call_count: count.clone(),
                last_err: err.clone(),
            };
            let (guard, _cell) = ReplyGuard::new(mock);

            drop(guard);

            assert_eq!(count.load(Ordering::SeqCst), 1);
            assert_eq!(*err.lock(), Some(libc::EIO));
        }
    }

    // ==========================================
    // Stage 2 Mandatory Tests (ADIM 3)
    // ==========================================

    #[test]
    fn test_v3_nonce_rotation_on_overwrite() {
        let temp_dir =
            std::env::temp_dir().join(format!("mycloud_test_v3_rot_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let engine = CryptoEngine::from_key([0x11; 32]);
        let fs_inst = EncryptedFs::new_for_test(engine, temp_dir.clone());
        let raw_file = temp_dir.join("rot.bin");

        let data1 = vec![0xAA; 65536];
        fs_inst.write_payload(&raw_file, 0, &data1).unwrap();

        let raw1 = fs::read(&raw_file).unwrap();
        assert!(raw1.len() >= HEADER_SIZE_V3 + CHUNK_NONCE_SIZE_V3);
        let nonce1 = raw1[HEADER_SIZE_V3..HEADER_SIZE_V3 + CHUNK_NONCE_SIZE_V3].to_vec();

        let data2 = vec![0xBB; 65536];
        fs_inst.write_payload(&raw_file, 0, &data2).unwrap();

        let raw2 = fs::read(&raw_file).unwrap();
        let nonce2 = raw2[HEADER_SIZE_V3..HEADER_SIZE_V3 + CHUNK_NONCE_SIZE_V3].to_vec();

        assert_ne!(nonce1, nonce2, "Nonce must rotate on overwrite of chunk 0");

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_v3_sparse_write_integrity() {
        let temp_dir =
            std::env::temp_dir().join(format!("mycloud_test_v3_sparse_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let engine = CryptoEngine::from_key([0x22; 32]);
        let fs_inst = EncryptedFs::new_for_test(engine, temp_dir.clone());
        let raw_file = temp_dir.join("sparse.bin");

        let initial_100 = vec![0x42; 100];
        fs_inst.write_payload(&raw_file, 0, &initial_100).unwrap();
        fs_inst.write_payload(&raw_file, 65536, b"hello").unwrap();

        let r1 = fs_inst.read_payload(&raw_file, 0, 100).unwrap();
        assert_eq!(r1, initial_100);

        let r2 = fs_inst.read_payload(&raw_file, 100, 65436).unwrap();
        assert_eq!(r2, vec![0u8; 65436]);

        let r3 = fs_inst.read_payload(&raw_file, 65536, 5).unwrap();
        assert_eq!(r3, b"hello");

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_v3_exact_chunk_boundary_append() {
        let temp_dir =
            std::env::temp_dir().join(format!("mycloud_test_v3_bnd_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let engine = CryptoEngine::from_key([0x33; 32]);
        let fs_inst = EncryptedFs::new_for_test(engine, temp_dir.clone());
        let raw_file = temp_dir.join("bnd.bin");

        let chunk0_data = vec![0x77; 65536];
        fs_inst.write_payload(&raw_file, 0, &chunk0_data).unwrap();

        let chunk1_data = vec![0x88; 500];
        fs_inst
            .write_payload(&raw_file, 65536, &chunk1_data)
            .unwrap();

        let read_all = fs_inst.read_payload(&raw_file, 0, 66036).unwrap();
        assert_eq!(read_all.len(), 66036);
        assert_eq!(&read_all[0..65536], &chunk0_data[..]);
        assert_eq!(&read_all[65536..66036], &chunk1_data[..]);

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_v3_extending_truncate() {
        let temp_dir =
            std::env::temp_dir().join(format!("mycloud_test_v3_trunc_ext_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let engine = CryptoEngine::from_key([0x44; 32]);
        let fs_inst = EncryptedFs::new_for_test(engine, temp_dir.clone());
        let raw_file = temp_dir.join("trunc_ext.bin");

        let initial_10 = vec![0x55; 10];
        fs_inst.write_payload(&raw_file, 0, &initial_10).unwrap();

        fs_inst.truncate_file(&raw_file, 200_000).unwrap();
        let r1 = fs_inst.read_payload(&raw_file, 0, 200_000).unwrap();
        assert_eq!(r1.len(), 200_000);
        assert_eq!(&r1[0..10], &initial_10[..]);
        assert_eq!(&r1[10..], &vec![0u8; 199_990][..]);

        fs_inst.truncate_file(&raw_file, 65536).unwrap();
        let r2 = fs_inst.read_payload(&raw_file, 0, 65536).unwrap();
        assert_eq!(r2.len(), 65536);
        assert_eq!(&r2[0..10], &initial_10[..]);
        assert_eq!(&r2[10..], &vec![0u8; 65526][..]);

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_v3_tail_truncation_detected() {
        let temp_dir =
            std::env::temp_dir().join(format!("mycloud_test_v3_tail_trunc_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let engine = CryptoEngine::from_key([0x55; 32]);
        let fs_inst = EncryptedFs::new_for_test(engine, temp_dir.clone());
        let raw_file = temp_dir.join("tail.bin");

        // 150_000 bytes spans chunks 0, 1, 2
        let payload = vec![0x33; 150_000];
        fs_inst.write_payload(&raw_file, 0, &payload).unwrap();

        // Truncate last chunk from raw file (leaving header + 2 full chunks)
        let f = OpenOptions::new().write(true).open(&raw_file).unwrap();
        let new_len = (HEADER_SIZE_V3 + 2 * CHUNK_DISK_SIZE_V3) as u64;
        f.set_len(new_len).unwrap();
        drop(f);

        // Attempting to read should return EIO because chunk 1 had is_last = 0
        let res = fs_inst.read_payload(&raw_file, 0, 131072);
        assert_eq!(res, Err(libc::EIO));

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_v3_chunk_reorder_detected() {
        let temp_dir =
            std::env::temp_dir().join(format!("mycloud_test_v3_reorder_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let engine = CryptoEngine::from_key([0x66; 32]);
        let fs_inst = EncryptedFs::new_for_test(engine, temp_dir.clone());
        let raw_file = temp_dir.join("reorder.bin");

        // Exactly 2 full chunks (131072 bytes)
        let payload = vec![0x44; 131072];
        fs_inst.write_payload(&raw_file, 0, &payload).unwrap();

        let raw = fs::read(&raw_file).unwrap();
        assert_eq!(raw.len(), HEADER_SIZE_V3 + 2 * CHUNK_DISK_SIZE_V3);

        // Swap Chunk 0 (64..64+65576) and Chunk 1 (64+65576..64+2*65576)
        let c0_start = HEADER_SIZE_V3;
        let c1_start = HEADER_SIZE_V3 + CHUNK_DISK_SIZE_V3;
        let c1_end = HEADER_SIZE_V3 + 2 * CHUNK_DISK_SIZE_V3;

        let mut swapped = raw[..c0_start].to_vec();
        swapped.extend_from_slice(&raw[c1_start..c1_end]);
        swapped.extend_from_slice(&raw[c0_start..c1_start]);

        fs::write(&raw_file, &swapped).unwrap();

        let res = fs_inst.read_payload(&raw_file, 0, 131072);
        assert_eq!(res, Err(libc::EIO));

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_v3_cross_file_chunk_swap_detected() {
        let temp_dir =
            std::env::temp_dir().join(format!("mycloud_test_v3_cross_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let engine = CryptoEngine::from_key([0x77; 32]);
        let fs_inst = EncryptedFs::new_for_test(engine, temp_dir.clone());
        let raw_file_a = temp_dir.join("file_a.bin");
        let raw_file_b = temp_dir.join("file_b.bin");

        fs_inst
            .write_payload(&raw_file_a, 0, &vec![0xAA; 65536])
            .unwrap();
        fs_inst
            .write_payload(&raw_file_b, 0, &vec![0xBB; 65536])
            .unwrap();

        let raw_a = fs::read(&raw_file_a).unwrap();
        let raw_b = fs::read(&raw_file_b).unwrap();

        // Copy Chunk 0 from B to A
        let mut tampered_a = raw_a;
        tampered_a[HEADER_SIZE_V3..HEADER_SIZE_V3 + CHUNK_DISK_SIZE_V3]
            .copy_from_slice(&raw_b[HEADER_SIZE_V3..HEADER_SIZE_V3 + CHUNK_DISK_SIZE_V3]);

        fs::write(&raw_file_a, &tampered_a).unwrap();

        let res = fs_inst.read_payload(&raw_file_a, 0, 65536);
        assert_eq!(res, Err(libc::EIO));

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_v3_header_tamper_detected() {
        let temp_dir =
            std::env::temp_dir().join(format!("mycloud_test_v3_hdr_tamper_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let engine = CryptoEngine::from_key([0x88; 32]);
        let fs_inst = EncryptedFs::new_for_test(engine, temp_dir.clone());
        let raw_file = temp_dir.join("hdr_tamper.bin");

        fs_inst
            .write_payload(&raw_file, 0, &vec![0xCC; 1000])
            .unwrap();

        let mut raw = fs::read(&raw_file).unwrap();
        raw[10] ^= 0x01; // Tamper with file_id in header
        fs::write(&raw_file, &raw).unwrap();

        let read_res = fs_inst.read_payload(&raw_file, 0, 1000);
        assert_eq!(read_res, Err(libc::EIO));

        let write_res = fs_inst.write_payload(&raw_file, 50, &[0x99; 10]);
        assert_eq!(write_res, Err(libc::EIO));

        let raw_after = fs::read(&raw_file).unwrap();
        assert_eq!(
            raw, raw_after,
            "Failed write must not modify the file on disk"
        );

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_v3_randomized_reference_model() {
        struct XorShift64(u64);
        impl XorShift64 {
            fn next(&mut self) -> u64 {
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                self.0
            }
            fn gen_range(&mut self, min: usize, max: usize) -> usize {
                if min >= max {
                    return min;
                }
                min + (self.next() as usize % (max - min))
            }
        }

        let temp_dir =
            std::env::temp_dir().join(format!("mycloud_test_v3_ref_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let engine = CryptoEngine::from_key([0xEE; 32]);
        let fs_inst = EncryptedFs::new_for_test(engine, temp_dir.clone());
        let raw_file = temp_dir.join("fuzz.bin");

        let mut rng = XorShift64(0x123456789ABCDEF0);
        let mut model: Vec<u8> = Vec::new();

        for step in 0..500 {
            let action = rng.gen_range(0, 10);
            if action < 6 {
                // Write
                let max_off = model.len() + 20_000;
                let offset = rng.gen_range(0, std::cmp::max(1, max_off)) as u64;
                let len = rng.gen_range(1, 20_000);
                let data: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();

                let end = (offset as usize) + len;
                if end > model.len() {
                    model.resize(end, 0u8);
                }
                model[(offset as usize)..end].copy_from_slice(&data);

                fs_inst
                    .write_payload(&raw_file, offset, &data)
                    .unwrap_or_else(|e| {
                        panic!("Step {step} write failed at offset {offset} len {len}: err {e}");
                    });
            } else if action < 8 {
                // Truncate
                let max_trunc = std::cmp::max(1, model.len() + 10_000);
                let new_size = rng.gen_range(0, max_trunc) as u64;
                model.resize(new_size as usize, 0u8);
                fs_inst
                    .truncate_file(&raw_file, new_size)
                    .unwrap_or_else(|e| {
                        panic!("Step {step} truncate failed at size {new_size}: err {e}");
                    });
            } else {
                // Read
                if !model.is_empty() {
                    let offset = rng.gen_range(0, model.len()) as u64;
                    let size = rng.gen_range(1, 20_000);
                    let actual = fs_inst
                        .read_payload(&raw_file, offset, size)
                        .unwrap_or_else(|e| {
                            panic!(
                                "Step {step} read failed at offset {offset} size {size}: err {e}"
                            );
                        });
                    let expected_end = std::cmp::min(model.len(), (offset as usize) + size);
                    let expected = &model[(offset as usize)..expected_end];
                    assert_eq!(
                        actual.as_slice(),
                        expected,
                        "Step {step}: read mismatch at offset {offset} size {size}"
                    );
                }
            }
        }

        // Final verification: entire file content
        let final_read = fs_inst.read_payload(&raw_file, 0, model.len()).unwrap();
        assert_eq!(
            final_read, model,
            "Final full read must match reference model"
        );

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_directory_rename_preserves_nested_files_and_inodes() {
        let temp_dir =
            std::env::temp_dir().join(format!("mycloud_test_rename_nested_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let engine = CryptoEngine::from_key([0x5A; 32]);
        let fs_inst = EncryptedFs::new_for_test(engine, temp_dir.clone());

        let dir_a = PathBuf::from("dir_a");
        let dir_a_sub = dir_a.join("sub");
        let file_path = dir_a_sub.join("hello.txt");

        let raw_dir_a = fs_inst.inner.to_raw_path(&dir_a).unwrap();
        fs::create_dir_all(&raw_dir_a).unwrap();
        fs_inst
            .inner
            .get_or_create_dir_id(&raw_dir_a, &dir_a, true)
            .unwrap();

        let raw_dir_a_sub = fs_inst.inner.to_raw_path(&dir_a_sub).unwrap();
        fs::create_dir_all(&raw_dir_a_sub).unwrap();
        fs_inst
            .inner
            .get_or_create_dir_id(&raw_dir_a_sub, &dir_a_sub, true)
            .unwrap();

        let raw_file = fs_inst.inner.to_raw_path(&file_path).unwrap();
        let orig_physical_file_name = raw_file.file_name().unwrap().to_os_string();
        fs_inst.write_payload(&raw_file, 0, b"world").unwrap();

        let dir_a_ino = fs_inst
            .inner
            .inodes
            .write()
            .get_or_insert_ino(dir_a.clone());
        let sub_ino = fs_inst
            .inner
            .inodes
            .write()
            .get_or_insert_ino(dir_a_sub.clone());
        let file_ino = fs_inst
            .inner
            .inodes
            .write()
            .get_or_insert_ino(file_path.clone());

        assert_eq!(
            fs_inst.inner.inodes.read().get_path(file_ino).unwrap(),
            file_path
        );

        // Rename dir_a to dir_b
        let dir_b = PathBuf::from("dir_b");
        let raw_dir_b = fs_inst.inner.to_raw_path(&dir_b).unwrap();

        // 1. Rename physical folder
        fs::rename(&raw_dir_a, &raw_dir_b).unwrap();

        // 2. Rename inode mappings & dir_ids cache (O(1) - no reencrypt_directory_children!)
        fs_inst.inner.inodes.write().rename(&dir_a, dir_b.clone());
        {
            let mut dir_ids = fs_inst.inner.dir_ids.write();
            let keys_to_update: Vec<(PathBuf, String)> = dir_ids
                .iter()
                .filter(|(k, _)| k.starts_with(&dir_a))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();

            for (old_k, val) in keys_to_update {
                dir_ids.remove(&old_k);
                if let Ok(suffix) = old_k.strip_prefix(&dir_a) {
                    let new_k = dir_b.join(suffix);
                    dir_ids.insert(new_k, val);
                }
            }
        }

        // Verify inode tracking table for parent, subfolder, and nested file
        let new_file_path = dir_b.join("sub").join("hello.txt");
        assert_eq!(
            fs_inst.inner.inodes.read().get_path(file_ino).unwrap(),
            new_file_path
        );
        assert_eq!(
            fs_inst.inner.inodes.read().get_path(dir_a_ino).unwrap(),
            dir_b
        );
        assert_eq!(
            fs_inst.inner.inodes.read().get_path(sub_ino).unwrap(),
            dir_b.join("sub")
        );

        // Critical Verification: to_raw_path on new path returns exact same physical file name!
        let new_raw_file = fs_inst.inner.to_raw_path(&new_file_path).unwrap();
        assert_eq!(
            new_raw_file.file_name().unwrap(),
            &orig_physical_file_name,
            "Nested physical file name must remain identical in O(1) DirIV architecture"
        );

        // Content read verification
        let data = fs_inst.read_payload(&new_raw_file, 0, 5).unwrap();
        assert_eq!(data, b"world");

        let _ = fs::remove_dir_all(&temp_dir);
    }

    // ==========================================
    // Stage 5 Mandatory Tests (ADIM 3)
    // ==========================================

    #[test]
    fn test_long_filename_200_chars_roundtrip() {
        let temp_dir =
            std::env::temp_dir().join(format!("mycloud_test_longname_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let engine = CryptoEngine::from_key([0x45; 32]);
        let fs_inst = EncryptedFs::new_for_test(engine, temp_dir.clone());

        // 1. File name of about 200 characters: over the 119-byte limit and with non-ASCII characters
        let long_name = format!("{}_ğüşiöç.pdf", "a".repeat(180));
        let rel_path = PathBuf::from(&long_name);

        // 2. The raw file name starts with "AKS_LN_" and is shorter than 255 bytes
        let raw_path = fs_inst.inner.to_raw_path(&rel_path).unwrap();
        let raw_file_name = raw_path.file_name().unwrap().to_str().unwrap();
        assert!(raw_file_name.starts_with("AKS_LN_"));
        assert!(raw_file_name.len() < 255);
        assert_eq!(raw_file_name.len(), 59);

        // 3. Create the file and its .name sidecar
        let payload = b"Hello, LongName storage test payload!";
        fs_inst.write_payload(&raw_path, 0, payload).unwrap();
        fs_inst
            .write_longname_sidecar_if_needed(&temp_dir, Path::new(""), &long_name)
            .unwrap();

        // 4. The .name file exists and its content passes the hash check
        let sidecar_name = format!("{}.name", raw_file_name);
        let sidecar_path = temp_dir.join(&sidecar_name);
        assert!(sidecar_path.exists(), "Sidecar .name file must exist");
        let sidecar_content = fs::read_to_string(&sidecar_path).unwrap();
        assert_eq!(
            hash_long_cipher_name(sidecar_content.trim()),
            raw_file_name,
            "Sidecar cipher hash must match the short physical filename"
        );

        // 5. The content is readable
        let read_back = fs_inst.read_payload(&raw_path, 0, payload.len()).unwrap();
        assert_eq!(read_back, payload);

        // 6. A rename removes the old .name file and creates a new one
        let new_long_name = format!("{}_renamed_ğüşiöç.pdf", "b".repeat(170));
        let new_rel_path = PathBuf::from(&new_long_name);
        let new_raw_path = fs_inst.inner.to_raw_path(&new_rel_path).unwrap();
        let new_raw_file_name = new_raw_path
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(new_raw_file_name.starts_with("AKS_LN_"));

        fs::rename(&raw_path, &new_raw_path).unwrap();
        fs_inst.inner.remove_longname_sidecar_if_any(&raw_path);
        fs_inst
            .write_longname_sidecar_if_needed(&temp_dir, Path::new(""), &new_long_name)
            .unwrap();

        assert!(
            !sidecar_path.exists(),
            "Old sidecar file must be removed after rename"
        );
        let new_sidecar_path = temp_dir.join(format!("{}.name", new_raw_file_name));
        assert!(
            new_sidecar_path.exists(),
            "New sidecar file must exist after rename"
        );
        let new_read = fs_inst
            .read_payload(&new_raw_path, 0, payload.len())
            .unwrap();
        assert_eq!(new_read, payload);

        // 7. Unlinking removes the .name file too
        fs::remove_file(&new_raw_path).unwrap();
        fs_inst.inner.remove_longname_sidecar_if_any(&new_raw_path);
        assert!(!new_raw_path.exists(), "Target file must be removed");
        assert!(
            !new_sidecar_path.exists(),
            "Sidecar file must be removed after unlink"
        );

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_symlink_and_readlink_encrypted_target() {
        let temp_dir =
            std::env::temp_dir().join(format!("mycloud_test_symlink_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let engine = CryptoEngine::from_key([0x67; 32]);
        let fs_inst = EncryptedFs::new_for_test(engine, temp_dir.clone());

        let target = "../secret_folder/target_file.txt";
        let link_name = "encrypted_link.lnk";

        // Create encrypted symlink
        let raw_link = fs_inst
            .create_symlink(Path::new(""), link_name, target)
            .unwrap();

        // The raw link target on disk does not contain the plaintext "secret_folder"
        let raw_target_path = fs::read_link(&raw_link).unwrap();
        let raw_target_str = raw_target_path.to_str().unwrap();
        assert!(
            !raw_target_str.contains("secret_folder"),
            "On-disk raw symlink target must be encrypted and not leak plaintext path"
        );
        assert!(
            !raw_target_str.contains("target_file"),
            "On-disk raw symlink target must not contain target filename"
        );

        // Decrypting it gives the original target
        let parent_dir_id = fs_inst
            .inner
            .get_or_create_dir_id(&temp_dir, Path::new(""), false)
            .unwrap();
        let decrypted_target =
            decrypt_filename(&fs_inst.inner.engine, raw_target_str, Some(&parent_dir_id)).unwrap();
        assert_eq!(decrypted_target, target);

        // The read_symlink helper returns it as well
        let read_target = fs_inst.read_symlink(Path::new(link_name)).unwrap();
        assert_eq!(read_target, target);

        // Symlink metadata check
        let meta = fs::symlink_metadata(&raw_link).unwrap();
        let attr = fs_inst.inner.build_file_attr(200, &meta);
        assert_eq!(attr.kind, FileType::Symlink);

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_chmod_and_utimens_metadata() {
        let temp_dir =
            std::env::temp_dir().join(format!("mycloud_test_chmod_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let engine = CryptoEngine::from_key([0x78; 32]);
        let fs_inst = EncryptedFs::new_for_test(engine, temp_dir.clone());

        let file_path = PathBuf::from("test_chmod.txt");
        let raw_file = fs_inst.inner.to_raw_path(&file_path).unwrap();

        // Create and write payload
        fs_inst
            .write_payload(&raw_file, 0, b"permissions and timestamp metadata test")
            .unwrap();

        // Set permissions to 0o750
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&raw_file, fs::Permissions::from_mode(0o750)).unwrap();
        }

        // Set timestamps via utimensat
        let target_time = 1_700_000_000; // Fixed timestamp
        let times = [
            libc::timespec {
                tv_sec: target_time,
                tv_nsec: 0,
            },
            libc::timespec {
                tv_sec: target_time,
                tv_nsec: 0,
            },
        ];
        let c_raw = std::ffi::CString::new(raw_file.as_os_str().as_bytes()).unwrap();
        unsafe {
            let res = libc::utimensat(
                libc::AT_FDCWD,
                c_raw.as_ptr(),
                times.as_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            );
            assert_eq!(res, 0);
        }

        // Verify build_file_attr reflects 0o750 and timestamp
        let meta = fs::symlink_metadata(&raw_file).unwrap();
        let attr = fs_inst.inner.build_file_attr(300, &meta);

        #[cfg(unix)]
        assert_eq!(attr.perm, 0o750, "File permissions must match 0o750");

        let mtime_sec = attr.mtime.duration_since(UNIX_EPOCH).unwrap().as_secs();
        assert_eq!(
            mtime_sec, target_time as u64,
            "mtime must match utimensat value"
        );

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_plain_filename_over_255_returns_enametoolong() {
        let temp_dir =
            std::env::temp_dir().join(format!("mycloud_test_toolong_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let engine = CryptoEngine::from_key([0x89; 32]);
        let fs_inst = EncryptedFs::new_for_test(engine, temp_dir.clone());

        let too_long_name = "a".repeat(256);
        let rel_path = PathBuf::from(&too_long_name);
        let err = fs_inst.inner.to_raw_path(&rel_path);
        assert_eq!(err, Err(libc::ENAMETOOLONG));

        let sidecar_err =
            fs_inst.write_longname_sidecar_if_needed(&temp_dir, Path::new(""), &too_long_name);
        assert_eq!(sidecar_err, Err(libc::ENAMETOOLONG));

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_corrupted_diriv_returns_eio_and_preserves_file() {
        let temp_dir =
            std::env::temp_dir().join(format!("mycloud_test_corrupt_diriv_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let engine = CryptoEngine::from_key([0x91; 32]);
        let fs_inst = EncryptedFs::new_for_test(engine, temp_dir.clone());

        // Create a corrupted .aksync_diriv file (tampered tag)
        let diriv_path = temp_dir.join(DIRIV_FILENAME);
        let mut corrupted_hdr = [0x55u8; HEADER_SIZE_V3];
        corrupted_hdr[0..4].copy_from_slice(MAGIC_V3);
        corrupted_hdr[4] = 3;
        fs::write(&diriv_path, corrupted_hdr).unwrap();

        let res = fs_inst
            .inner
            .get_or_create_dir_id(&temp_dir, Path::new(""), true);
        assert_eq!(
            res,
            Err(libc::EIO),
            "Corrupted .aksync_diriv must return EIO and never be deleted"
        );
        assert!(
            diriv_path.exists(),
            ".aksync_diriv must not be removed on verification failure"
        );

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_excessive_sparse_write_returns_efbig() {
        let temp_dir = std::env::temp_dir().join(format!(
            "mycloud_test_excessive_sparse_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let engine = CryptoEngine::from_key([0x92; 32]);
        let fs_inst = EncryptedFs::new_for_test(engine, temp_dir.clone());
        let raw_file = temp_dir.join("huge_sparse.bin");

        // Attempting to write at 300 MiB offset from empty file (> 256 MiB limit)
        let offset = 300 * 1024 * 1024;
        let res = fs_inst.write_payload(&raw_file, offset, b"data");
        assert_eq!(
            res,
            Err(libc::EFBIG),
            "Excessive sparse write must return EFBIG"
        );

        // Attempting to truncate to 300 MiB (> 256 MiB limit)
        let trunc_res = fs_inst.truncate_file(&raw_file, offset);
        assert_eq!(
            trunc_res,
            Err(libc::EFBIG),
            "Excessive truncate must return EFBIG"
        );

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_trash_helpers_and_bypass() {
        assert!(FsInner::is_in_trash(Path::new("Trash")));
        assert!(FsInner::is_in_trash(Path::new(
            "Trash/home/Belgeler/report.txt"
        )));
        assert!(FsInner::is_in_trash(Path::new("./Trash/report.txt")));
        assert!(!FsInner::is_in_trash(Path::new("")));
        assert!(!FsInner::is_in_trash(Path::new("home/Belgeler/report.txt")));
        assert!(!FsInner::is_in_trash(Path::new("home/Trash/report.txt")));

        assert!(FsInner::should_bypass_trash(DIRIV_FILENAME));
        assert!(FsInner::should_bypass_trash(VAULT_META_FILENAME));
        assert!(FsInner::should_bypass_trash(".nomedia"));
        assert!(FsInner::should_bypass_trash(".directory"));
        assert!(FsInner::should_bypass_trash(".aksync_sync_state"));
        assert!(FsInner::should_bypass_trash("upload.tmp"));
        assert!(FsInner::should_bypass_trash("file.tmp.12345"));
        assert!(FsInner::should_bypass_trash("video.part"));
        assert!(!FsInner::should_bypass_trash("report.txt"));
        assert!(!FsInner::should_bypass_trash("archive.tar.gz"));
    }

    #[test]
    fn test_unlink_moves_file_to_trash_preserving_content() {
        let temp_dir =
            std::env::temp_dir().join(format!("mycloud_test_trash_move_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let engine = CryptoEngine::from_key([0xA1; 32]);
        let fs_inst = EncryptedFs::new_for_test(engine, temp_dir.clone());

        let parent_rel = PathBuf::from("home/Belgeler");
        fs_inst.inner.ensure_rel_dir_chain(&parent_rel).unwrap();
        let parent_ino = fs_inst
            .inner
            .inodes
            .write()
            .get_or_insert_ino(parent_rel.clone());

        let file_rel = parent_rel.join("report.txt");
        let raw_file = fs_inst.inner.to_raw_path(&file_rel).unwrap();
        let payload = b"important quarterly report contents";
        fs_inst.write_payload(&raw_file, 0, payload).unwrap();
        let file_ino = fs_inst
            .inner
            .inodes
            .write()
            .get_or_insert_ino(file_rel.clone());

        fs_inst
            .inner
            .unlink_inner(parent_ino, "report.txt")
            .unwrap();

        assert!(!raw_file.exists(), "Original raw file must be moved out");
        assert!(
            fs_inst.inner.inodes.read().get_path(file_ino).is_none(),
            "Unlinked file inode must be removed"
        );

        let trash_parent_rel = PathBuf::from("Trash/home/Belgeler");
        let raw_trash_parent = fs_inst.inner.to_raw_path(&trash_parent_rel).unwrap();
        let trash_dir_id = fs_inst
            .inner
            .get_or_create_dir_id(&raw_trash_parent, &trash_parent_rel, false)
            .unwrap();
        let mut trashed_entries = Vec::new();
        for entry in fs::read_dir(&raw_trash_parent).unwrap() {
            let entry = entry.unwrap();
            let raw_name = entry.file_name().into_string().unwrap();
            if raw_name == DIRIV_FILENAME || is_longname_sidecar(&raw_name) {
                continue;
            }
            let plain_name =
                decrypt_filename(&fs_inst.inner.engine, &raw_name, Some(&trash_dir_id)).unwrap();
            trashed_entries.push((plain_name, entry.path()));
        }
        assert_eq!(trashed_entries.len(), 1, "{trashed_entries:?}");
        let (plain_name, raw_trashed) = &trashed_entries[0];
        assert!(
            plain_name.starts_with("report.deleted-") && plain_name.ends_with(".txt"),
            "{plain_name}"
        );

        let read_back = fs_inst.read_payload(raw_trashed, 0, payload.len()).unwrap();
        assert_eq!(read_back, payload);

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_unlink_inside_trash_permanently_deletes() {
        let temp_dir =
            std::env::temp_dir().join(format!("mycloud_test_trash_perm_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let engine = CryptoEngine::from_key([0xA2; 32]);
        let fs_inst = EncryptedFs::new_for_test(engine, temp_dir.clone());

        let parent_rel = PathBuf::from("home/Belgeler");
        fs_inst.inner.ensure_rel_dir_chain(&parent_rel).unwrap();
        let parent_ino = fs_inst
            .inner
            .inodes
            .write()
            .get_or_insert_ino(parent_rel.clone());

        let file_rel = parent_rel.join("report.txt");
        let raw_file = fs_inst.inner.to_raw_path(&file_rel).unwrap();
        fs_inst
            .write_payload(&raw_file, 0, b"delete me twice")
            .unwrap();

        // First unlink moves it into Trash/home/Belgeler with a timestamped name
        fs_inst
            .inner
            .unlink_inner(parent_ino, "report.txt")
            .unwrap();

        let trash_parent_rel = PathBuf::from("Trash/home/Belgeler");
        let raw_trash_parent = fs_inst.inner.to_raw_path(&trash_parent_rel).unwrap();
        let trash_dir_id = fs_inst
            .inner
            .get_or_create_dir_id(&raw_trash_parent, &trash_parent_rel, false)
            .unwrap();
        let (trashed_name, raw_trashed) = fs::read_dir(&raw_trash_parent)
            .unwrap()
            .filter_map(Result::ok)
            .filter_map(|e| {
                let raw_name = e.file_name().into_string().ok()?;
                if raw_name == DIRIV_FILENAME || is_longname_sidecar(&raw_name) {
                    return None;
                }
                let plain =
                    decrypt_filename(&fs_inst.inner.engine, &raw_name, Some(&trash_dir_id)).ok()?;
                Some((plain, e.path()))
            })
            .next()
            .unwrap();
        assert!(
            trashed_name.starts_with("report.deleted-") && trashed_name.ends_with(".txt"),
            "{trashed_name}"
        );
        assert!(raw_trashed.exists());

        // Second unlink inside Trash permanently deletes from raw storage
        let trash_parent_ino = fs_inst
            .inner
            .inodes
            .write()
            .get_or_insert_ino(trash_parent_rel);
        fs_inst
            .inner
            .unlink_inner(trash_parent_ino, &trashed_name)
            .unwrap();

        assert!(
            !raw_trashed.exists(),
            "Unlinking inside Trash must permanently delete raw file"
        );
        match fs_inst
            .inner
            .to_raw_path(Path::new("Trash/Trash/home/Belgeler/report.txt"))
        {
            Ok(p) => assert!(
                !p.exists(),
                "Unlinking inside Trash must not nest into Trash/Trash"
            ),
            Err(e) => assert_eq!(
                e,
                libc::ENOENT,
                "Expected ENOENT when Trash/Trash directory does not exist"
            ),
        }

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_unlink_duplicate_filename_appends_deleted_suffix() {
        let temp_dir =
            std::env::temp_dir().join(format!("mycloud_test_trash_dup_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let engine = CryptoEngine::from_key([0xA3; 32]);
        let fs_inst = EncryptedFs::new_for_test(engine, temp_dir.clone());

        let parent_rel = PathBuf::from("home/Belgeler");
        fs_inst.inner.ensure_rel_dir_chain(&parent_rel).unwrap();
        let parent_ino = fs_inst
            .inner
            .inodes
            .write()
            .get_or_insert_ino(parent_rel.clone());

        // First version
        let file_rel = parent_rel.join("report.txt");
        let raw_file_1 = fs_inst.inner.to_raw_path(&file_rel).unwrap();
        let v1_payload = b"first report version";
        fs_inst.write_payload(&raw_file_1, 0, v1_payload).unwrap();
        fs_inst
            .inner
            .unlink_inner(parent_ino, "report.txt")
            .unwrap();

        // Second version with same filename
        let raw_file_2 = fs_inst.inner.to_raw_path(&file_rel).unwrap();
        let v2_payload = b"second report version";
        fs_inst.write_payload(&raw_file_2, 0, v2_payload).unwrap();
        fs_inst
            .inner
            .unlink_inner(parent_ino, "report.txt")
            .unwrap();

        let trash_parent_rel = PathBuf::from("Trash/home/Belgeler");
        let raw_trash_parent = fs_inst.inner.to_raw_path(&trash_parent_rel).unwrap();
        let trash_dir_id = fs_inst
            .inner
            .get_or_create_dir_id(&raw_trash_parent, &trash_parent_rel, false)
            .unwrap();

        let mut decrypted_files: Vec<(String, Vec<u8>)> = Vec::new();
        for entry in fs::read_dir(&raw_trash_parent).unwrap() {
            let entry = entry.unwrap();
            let raw_name = entry.file_name().into_string().unwrap();
            if raw_name == DIRIV_FILENAME || is_longname_sidecar(&raw_name) {
                continue;
            }
            let plain_name =
                decrypt_filename(&fs_inst.inner.engine, &raw_name, Some(&trash_dir_id)).unwrap();
            let content = fs_inst.read_payload(&entry.path(), 0, 1024).unwrap();
            decrypted_files.push((plain_name, content));
        }

        assert_eq!(
            decrypted_files.len(),
            2,
            "Both trashed versions must be preserved"
        );
        assert!(
            decrypted_files.iter().any(|(name, data)| {
                name.starts_with("report.deleted-")
                    && name.ends_with(".txt")
                    && data.as_slice() == v1_payload
            }),
            "First trashed file must have a .deleted-<timestamp>-<host>.txt suffix and intact contents"
        );
        assert!(
            decrypted_files.iter().any(|(name, data)| {
                name.starts_with("report.deleted-")
                    && name.ends_with(".txt")
                    && data.as_slice() == v2_payload
            }),
            "Second trashed file must have a .deleted-<timestamp>-<host>.txt suffix and intact contents"
        );
        assert_ne!(
            decrypted_files[0].0, decrypted_files[1].0,
            "Both trashed files must have distinct names"
        );

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_unlink_bypass_temp_file_permanently_deletes() {
        let temp_dir =
            std::env::temp_dir().join(format!("mycloud_test_trash_bypass_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let engine = CryptoEngine::from_key([0xA4; 32]);
        let fs_inst = EncryptedFs::new_for_test(engine, temp_dir.clone());

        let parent_rel = PathBuf::from("home");
        fs_inst.inner.ensure_rel_dir_chain(&parent_rel).unwrap();
        let parent_ino = fs_inst
            .inner
            .inodes
            .write()
            .get_or_insert_ino(parent_rel.clone());

        let tmp_rel = parent_rel.join("upload.tmp");
        let raw_tmp = fs_inst.inner.to_raw_path(&tmp_rel).unwrap();
        fs_inst
            .write_payload(&raw_tmp, 0, b"temporary data")
            .unwrap();

        fs_inst
            .inner
            .unlink_inner(parent_ino, "upload.tmp")
            .unwrap();

        assert!(!raw_tmp.exists(), "Temp file must be permanently deleted");
        match fs_inst
            .inner
            .to_raw_path(Path::new("Trash/home/upload.tmp"))
        {
            Ok(p) => assert!(!p.exists(), "Temp file must not be moved to Trash"),
            Err(e) => assert_eq!(
                e,
                libc::ENOENT,
                "Expected ENOENT when Trash directory was never created"
            ),
        }

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_path_validation_rejects_traversal_and_reserved() {
        let temp_dir = std::env::temp_dir().join(format!(
            "mycloud_test_path_validation_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let engine = CryptoEngine::from_key([0xB1; 32]);
        let fs_inst = EncryptedFs::new_for_test(engine, temp_dir.clone());

        assert_eq!(validate_entry_name(""), Err(libc::EINVAL));
        assert_eq!(validate_entry_name("."), Err(libc::EINVAL));
        assert_eq!(validate_entry_name(".."), Err(libc::EINVAL));
        assert_eq!(validate_entry_name("a/b"), Err(libc::EINVAL));
        assert_eq!(validate_entry_name("a\0b"), Err(libc::EINVAL));
        assert_eq!(
            validate_entry_name(&"x".repeat(256)),
            Err(libc::ENAMETOOLONG)
        );
        assert_eq!(validate_entry_name(DIRIV_FILENAME), Err(libc::EACCES));
        assert_eq!(validate_entry_name("valid_file.txt"), Ok(()));

        for bad_path in [
            Path::new(".."),
            Path::new("a/../../b"),
            Path::new("."),
            Path::new("./file.txt"),
            Path::new("/abs/path"),
        ] {
            assert_eq!(
                fs_inst.inner.to_raw_path(bad_path),
                Err(libc::EINVAL),
                "to_raw_path must reject {:?}",
                bad_path
            );
            assert_eq!(
                fs_inst.inner.ensure_rel_dir_chain(bad_path),
                Err(libc::EINVAL),
                "ensure_rel_dir_chain must reject {:?}",
                bad_path
            );
        }

        assert_eq!(
            fs_inst.inner.to_raw_path(Path::new(DIRIV_FILENAME)),
            Err(libc::EACCES)
        );
        assert_eq!(
            fs_inst
                .inner
                .ensure_rel_dir_chain(Path::new(DIRIV_FILENAME)),
            Err(libc::EACCES)
        );

        // Verify no escape directory or .aksync_diriv was created outside temp_dir
        assert!(!temp_dir.join("a").exists());

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_readonly_to_raw_path_does_not_create_subdir_diriv() {
        let temp_dir = std::env::temp_dir().join(format!(
            "mycloud_test_readonly_diriv_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let engine = CryptoEngine::from_key([0xB2; 32]);
        let fs_inst = EncryptedFs::new_for_test(engine, temp_dir.clone());

        // Create a raw subdirectory directly without .aksync_diriv inside it
        let sub_raw = fs_inst.inner.to_raw_path(Path::new("uninit_sub")).unwrap();
        fs::create_dir_all(&sub_raw).unwrap();
        assert!(!sub_raw.join(DIRIV_FILENAME).exists());

        // Read-only resolution inside uninit_sub must fail with ENOENT and NOT create .aksync_diriv
        let res = fs_inst
            .inner
            .to_raw_path(Path::new("uninit_sub/secret.txt"));
        assert_eq!(res, Err(libc::ENOENT));
        assert!(
            !sub_raw.join(DIRIV_FILENAME).exists(),
            "Read-only to_raw_path must never create .aksync_diriv in subdirectories"
        );

        // Write resolution initializes .aksync_diriv as expected
        let write_res = fs_inst
            .inner
            .to_raw_path_for_write(Path::new("uninit_sub/secret.txt"));
        assert!(write_res.is_ok());
        assert!(sub_raw.join(DIRIV_FILENAME).exists());

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[cfg(unix)]
    #[test]
    fn test_nofollow_blocks_raw_symlink_escape() {
        let temp_dir = std::env::temp_dir().join(format!(
            "mycloud_test_nofollow_symlink_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let host_target = temp_dir.join("external_host_secret.txt");
        fs::write(&host_target, b"host secret data").unwrap();

        let vault_dir = temp_dir.join("vault");
        fs::create_dir_all(&vault_dir).unwrap();

        let engine = CryptoEngine::from_key([0xB3; 32]);
        let fs_inst = EncryptedFs::new_for_test(engine, vault_dir.clone());

        let raw_evil_path = fs_inst.inner.to_raw_path(Path::new("evil.txt")).unwrap();
        std::os::unix::fs::symlink(&host_target, &raw_evil_path).unwrap();

        let read_res = fs_inst.read_payload(&raw_evil_path, 0, 64);
        assert_eq!(
            read_res,
            Err(libc::ELOOP),
            "read_payload must reject raw symlinks with ELOOP"
        );

        let write_res = fs_inst.write_payload(&raw_evil_path, 0, b"overwrite");
        assert_eq!(
            write_res,
            Err(libc::ELOOP),
            "write_payload must reject raw symlinks with ELOOP"
        );
        assert_eq!(
            fs::read(&host_target).unwrap(),
            b"host secret data",
            "Host file outside vault must remain unmodified"
        );

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_paths_in_a_directory_are_found_between_similar_names() {
        // Many of these characters sort before the separator `/`
        let names = ["a", "a b", "a!", "a-b", "a.txt", "a/", "a0", "aa", "ä", "b"];
        let mut all = BTreeSet::from([PathBuf::new()]);
        for first in names {
            for second in names {
                all.insert(PathBuf::from(first));
                all.insert(Path::new(first).join(second));
                all.insert(Path::new(first).join(second).join("x"));
            }
        }
        for root in all.iter().chain([&PathBuf::from("a/missing")]) {
            let found = paths_in(all.range::<Path, _>(from_path(root)), root);
            let expected: Vec<_> = all.iter().filter(|p| p.starts_with(root)).collect();
            assert_eq!(found.iter().collect::<Vec<_>>(), expected, "{root:?}");
        }
    }

    #[test]
    fn test_renaming_or_removing_one_entry_leaves_its_neighbours_alone() {
        let mut table = InodeTable::new();
        let ino = |table: &mut InodeTable, path: &str| table.get_or_insert_ino(path.into());
        let inside = ino(&mut table, "a/x/y");
        let neighbours: Vec<_> = ["a b", "a-b/x", "a.txt", "ab"]
            .map(|path| (path, ino(&mut table, path)))
            .into();
        ino(&mut table, "a");

        table.rename(Path::new("a"), "c/d".into());
        assert_eq!(table.get_path(inside), Some("c/d/x/y".into()));
        assert!(!table.path_to_ino.contains_key(Path::new("a/x/y")));
        table.remove(Path::new("c"));
        assert_eq!(table.get_path(inside), None);
        for (path, ino) in neighbours {
            assert_eq!(table.get_path(ino), Some(path.into()));
        }
        assert_eq!(table.ino_to_path.len(), table.path_to_ino.len());
    }

    #[test]
    fn test_inode_table_rename_overwrite_and_inode_locks_cleanup() {
        let mut table = InodeTable::new();
        let src_ino = table.get_or_insert_ino(PathBuf::from("src.txt"));
        let dst_ino = table.get_or_insert_ino(PathBuf::from("dst.txt"));
        assert_ne!(src_ino, dst_ino);

        table.rename(Path::new("src.txt"), PathBuf::from("dst.txt"));
        assert!(
            table.get_path(dst_ino).is_none(),
            "Overwritten destination inode must be removed from ino_to_path"
        );
        assert_eq!(
            table.get_path(src_ino),
            Some(PathBuf::from("dst.txt")),
            "Renamed source inode must map to destination path"
        );
        assert_eq!(table.path_to_ino.get(Path::new("dst.txt")), Some(&src_ino));
        assert!(!table.path_to_ino.contains_key(Path::new("src.txt")));

        let locks = InodeLocks::new();
        locks.with_locks(&[10, 20, 10], || {
            assert_eq!(locks.locks.lock().len(), 2);
        });
        assert!(
            locks.locks.lock().is_empty(),
            "InodeLocks map must not retain idle entries after with_locks returns"
        );
    }

    #[test]
    fn test_posix_create_mode_open_trunc_and_health_init() {
        let temp_dir = std::env::temp_dir().join(format!(
            "mycloud_test_posix_open_create_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        // Missing path must initialize RawMountHealth as unhealthy immediately
        let missing_health = RawMountHealth::new(temp_dir.join("does_not_exist"), false);
        assert!(
            !missing_health.is_healthy(),
            "RawMountHealth must initialize from first probe rather than assuming healthy"
        );

        let engine = CryptoEngine::from_key([0xB4; 32]);
        let fs_inst = EncryptedFs::new_for_test(engine, temp_dir.clone());

        // 1. Create file with mode 0o640 and umask 0o027 -> effective mode 0o640 & !0o027 = 0o640
        let (attr, fh1) = fs_inst
            .inner
            .create_inner(
                FUSE_ROOT_ID,
                "posix.txt",
                0o640,
                0o027,
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
            )
            .unwrap();
        assert_eq!(attr.perm & 0o777, 0o640 & !0o027);
        let ino = attr.ino.0;
        fs_inst.inner.handles.remove(fh1);

        // Write content to posix.txt
        let raw_path = fs_inst.inner.to_raw_path(Path::new("posix.txt")).unwrap();
        fs_inst
            .write_payload(&raw_path, 0, b"initial secret")
            .unwrap();

        // 2. Non-exclusive create without O_TRUNC must preserve existing permissions and contents
        let (attr2, fh2) = fs_inst
            .inner
            .create_inner(
                FUSE_ROOT_ID,
                "posix.txt",
                0o600,
                0o000,
                libc::O_RDWR | libc::O_CREAT,
            )
            .unwrap();
        assert_eq!(attr2.perm & 0o777, 0o640);
        assert_eq!(
            fs_inst.read_payload(&raw_path, 0, 64).unwrap(),
            b"initial secret"
        );
        fs_inst.inner.handles.remove(fh2);

        // 3. open_inner with O_RDWR | O_TRUNC must truncate file to 0 plaintext bytes
        let fh_trunc = fs_inst
            .inner
            .open_inner(ino, libc::O_RDWR | libc::O_TRUNC)
            .unwrap();
        fs_inst.inner.handles.remove(fh_trunc);
        assert!(fs_inst.read_payload(&raw_path, 0, 64).unwrap().is_empty());

        // 4. Read-only file opened with O_WRONLY must fail without falling back to read-only
        fs_inst
            .inner
            .setattr_inner(ino, None, Some(0o444), None, None, None)
            .unwrap();
        let open_ro_for_write = fs_inst.inner.open_inner(ino, libc::O_WRONLY);
        assert!(
            open_ro_for_write.is_err(),
            "open_inner with O_WRONLY on 0o444 file must not silently fall back to read-only"
        );

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_mkdir_mode_symlink_chmod_and_rename_overwrite() {
        let temp_dir =
            std::env::temp_dir().join(format!("mycloud_test_mkdir_rename_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let engine = CryptoEngine::from_key([0xB5; 32]);
        let fs_inst = EncryptedFs::new_for_test(engine, temp_dir.clone());

        // 1. mkdir_inner applies (mode & !umask) and returns EEXIST on duplicate
        let dir_attr = fs_inst
            .inner
            .mkdir_inner(FUSE_ROOT_ID, "work", 0o755, 0o027)
            .unwrap();
        assert_eq!(dir_attr.perm & 0o777, 0o750);
        assert_eq!(
            fs_inst
                .inner
                .mkdir_inner(FUSE_ROOT_ID, "work", 0o755, 0o022),
            Err(libc::EEXIST)
        );

        // 2. rename_inner overwrite cleans up overwritten destination inode
        let (src_attr, fh_s) = fs_inst
            .inner
            .create_inner(
                dir_attr.ino.0,
                "src.txt",
                0o644,
                0o022,
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
            )
            .unwrap();
        fs_inst.inner.handles.remove(fh_s);
        let (dst_attr, fh_d) = fs_inst
            .inner
            .create_inner(
                dir_attr.ino.0,
                "dst.txt",
                0o644,
                0o022,
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
            )
            .unwrap();
        fs_inst.inner.handles.remove(fh_d);

        let raw_src = fs_inst
            .inner
            .to_raw_path(Path::new("work/src.txt"))
            .unwrap();
        fs_inst.write_payload(&raw_src, 0, b"new content").unwrap();

        // RENAME_NOREPLACE must reject overwriting existing destination
        #[cfg(target_os = "linux")]
        assert_eq!(
            fs_inst.inner.rename_inner(
                dir_attr.ino.0,
                "src.txt",
                dir_attr.ino.0,
                "dst.txt",
                libc::RENAME_NOREPLACE,
            ),
            Err(libc::EEXIST)
        );

        fs_inst
            .inner
            .rename_inner(dir_attr.ino.0, "src.txt", dir_attr.ino.0, "dst.txt", 0)
            .unwrap();
        assert!(fs_inst
            .inner
            .inodes
            .read()
            .get_path(dst_attr.ino.0)
            .is_none());
        assert_eq!(
            fs_inst.inner.inodes.read().get_path(src_attr.ino.0),
            Some(PathBuf::from("work/dst.txt"))
        );

        // 3. setattr_inner chmod on symlink must skip chmod without touching target file mode
        fs_inst
            .create_symlink(Path::new("work"), "link.lnk", "dst.txt")
            .unwrap();
        let link_ino = fs_inst
            .inner
            .inodes
            .write()
            .get_or_insert_ino(PathBuf::from("work/link.lnk"));
        fs_inst
            .inner
            .setattr_inner(link_ino, None, Some(0o777), None, None, None)
            .unwrap();
        let dst_attr_after = fs_inst
            .inner
            .setattr_inner(src_attr.ino.0, None, None, None, None, None)
            .unwrap();
        assert_eq!(dst_attr_after.perm & 0o777, 0o644);

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_missing_diriv_in_nonempty_dir_is_never_regenerated() {
        let temp_dir =
            std::env::temp_dir().join(format!("mycloud_test_lost_diriv_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();
        let key = [0xC7; 32];
        let first = EncryptedFs::new_for_test(CryptoEngine::from_key(key), temp_dir.clone());
        let raw_file = first
            .inner
            .to_raw_path_for_write(Path::new("docs/a.txt"))
            .err();
        assert_eq!(raw_file, Some(libc::ENOENT)); // parent must exist first
                                                  // A random identity, as v7 gives it to every directory: it cannot be derived again
        make_v7_dir(&first, "docs");
        let raw_file = first
            .inner
            .to_raw_path_for_write(Path::new("docs/a.txt"))
            .unwrap();
        first.write_payload(&raw_file, 0, b"secret").unwrap();

        let raw_docs = raw_file.parent().unwrap().to_path_buf();
        let diriv = raw_docs.join(DIRIV_FILENAME);
        let saved = fs::read(&diriv).unwrap();
        fs::remove_file(&diriv).unwrap();

        // A fresh process has no cached identity
        let second = EncryptedFs::new_for_test(CryptoEngine::from_key(key), temp_dir.clone());
        for create in [false, true] {
            assert_eq!(
                second
                    .inner
                    .get_or_create_dir_id(&raw_docs, Path::new("docs"), create),
                Err(libc::EIO)
            );
        }
        assert!(!diriv.exists());

        // Once the identity file arrives, everything is readable again
        fs::write(&diriv, saved).unwrap();
        let found = second.inner.to_raw_path(Path::new("docs/a.txt")).unwrap();
        assert_eq!(second.read_payload(&found, 0, 16).unwrap(), b"secret");
        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_listing_is_stable_while_entries_are_deleted() {
        let temp_dir =
            std::env::temp_dir().join(format!("mycloud_test_listing_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();
        let fs_inst =
            EncryptedFs::new_for_test(CryptoEngine::from_key([0x5D; 32]), temp_dir.clone());
        let inner = &fs_inst.inner;
        for i in 0..10 {
            let raw = inner
                .to_raw_path_for_write(Path::new(&format!("f{i}.tmp")))
                .unwrap();
            fs_inst.write_payload(&raw, 0, b"x").unwrap();
        }

        let fh = inner.dir_handles.open();
        let first = inner.dir_listing(FUSE_ROOT_ID, fh, 0).unwrap();
        assert_eq!(first.len(), 12);
        for (_, _, name) in &first[2..7] {
            inner.unlink_inner(FUSE_ROOT_ID, name).unwrap();
        }
        // Resuming continues in the same listing, so the remaining entries keep their offsets
        let resumed = inner.dir_listing(FUSE_ROOT_ID, fh, 7).unwrap();
        assert_eq!(first, resumed);
        // Rewinding lists the directory again
        assert_eq!(inner.dir_listing(FUSE_ROOT_ID, fh, 0).unwrap().len(), 7);
        inner.dir_handles.close(fh);
        assert!(inner.dir_handles.listings.read().is_empty());
        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_open_file_survives_unlink_and_replacement() {
        let temp_dir =
            std::env::temp_dir().join(format!("mycloud_test_open_unlink_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();
        let fs_inst =
            EncryptedFs::new_for_test(CryptoEngine::from_key([0x5E; 32]), temp_dir.clone());
        let inner = &fs_inst.inner;
        let flags = libc::O_RDWR | libc::O_CREAT | libc::O_EXCL;
        let (attr, fh) = inner
            .create_inner(FUSE_ROOT_ID, "scratch.tmp", 0o600, 0, flags)
            .unwrap();
        let ino = attr.ino.0;
        inner.write_inner(ino, fh, 0, b"before").unwrap();
        inner.unlink_inner(FUSE_ROOT_ID, "scratch.tmp").unwrap();

        inner.write_inner(ino, fh, 6, b" after").unwrap();
        assert_eq!(inner.read_inner(ino, fh, 0, 64).unwrap(), b"before after");
        assert_eq!(inner.getattr_inner(ino, Some(fh)).unwrap().size, 12);
        let resized = inner
            .setattr_inner(ino, Some(fh), None, Some(6), None, None)
            .unwrap();
        assert_eq!(resized.size, 6);
        inner.handles.remove(fh);
        assert_eq!(inner.getattr_inner(ino, Some(fh)), Err(libc::ENOENT));
        assert_eq!(inner.read_inner(ino, fh, 0, 64), Err(libc::ENOENT));
        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_setattr_keeps_requested_mtime_when_also_resizing() {
        let temp_dir =
            std::env::temp_dir().join(format!("mycloud_test_mtime_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();
        let fs_inst =
            EncryptedFs::new_for_test(CryptoEngine::from_key([0x5F; 32]), temp_dir.clone());
        let raw = fs_inst
            .inner
            .to_raw_path_for_write(Path::new("a.txt"))
            .unwrap();
        fs_inst.write_payload(&raw, 0, b"content").unwrap();
        let ino = fs_inst
            .inner
            .inodes
            .write()
            .get_or_insert_ino(PathBuf::from("a.txt"));
        let wanted = UNIX_EPOCH + Duration::from_secs(1_000_000_000);
        let attr = fs_inst
            .inner
            .setattr_inner(
                ino,
                None,
                None,
                Some(3),
                None,
                Some(TimeOrNow::SpecificTime(wanted)),
            )
            .unwrap();
        assert_eq!((attr.size, attr.mtime), (3, wanted));
        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_failed_rmdir_keeps_directory_identity() {
        use std::os::unix::fs::PermissionsExt;
        let temp_dir =
            std::env::temp_dir().join(format!("mycloud_test_rmdir_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();
        let fs_inst =
            EncryptedFs::new_for_test(CryptoEngine::from_key([0x60; 32]), temp_dir.clone());
        let inner = &fs_inst.inner;
        let attr = inner.mkdir_inner(FUSE_ROOT_ID, "docs", 0o755, 0).unwrap();
        let raw_docs = inner.to_raw_path(Path::new("docs")).unwrap();
        let diriv = fs::read(raw_docs.join(DIRIV_FILENAME)).unwrap();

        // A read-only parent lets the content go but not the directory itself
        fs::set_permissions(&temp_dir, fs::Permissions::from_mode(0o555)).unwrap();
        let probe = temp_dir.join("probe");
        let enforced = fs::write(&probe, b"").is_err();
        let _ = fs::remove_file(&probe);
        let res = inner.rmdir_inner(FUSE_ROOT_ID, "docs");
        fs::set_permissions(&temp_dir, fs::Permissions::from_mode(0o755)).unwrap();
        if enforced {
            assert_eq!(res, Err(libc::EACCES));
            assert_eq!(fs::read(raw_docs.join(DIRIV_FILENAME)).unwrap(), diriv);

            let flags = libc::O_RDWR | libc::O_CREAT | libc::O_EXCL;
            let (_, fh) = inner
                .create_inner(attr.ino.0, "a.txt", 0o600, 0, flags)
                .unwrap();
            inner.handles.remove(fh);
            assert_eq!(
                inner.rmdir_inner(FUSE_ROOT_ID, "docs"),
                Err(libc::ENOTEMPTY)
            );
            // The new file is readable for a process that has no cached identity
            let fresh =
                EncryptedFs::new_for_test(CryptoEngine::from_key([0x60; 32]), temp_dir.clone());
            let docs_ino = fresh
                .inner
                .inodes
                .write()
                .get_or_insert_ino(PathBuf::from("docs"));
            let names = fresh.inner.list_dir(docs_ino).unwrap();
            assert_eq!(names.last().unwrap().2, "a.txt");
        }
        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_damaged_or_foreign_file_never_looks_empty() {
        let temp_dir =
            std::env::temp_dir().join(format!("mycloud_test_damaged_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();
        let fs_inst =
            EncryptedFs::new_for_test(CryptoEngine::from_key([0x5C; 32]), temp_dir.clone());
        let raw = temp_dir.join("f");

        // Too short for a header, header with a torn chunk, and a plausible size without the AKS3 header
        for len in [1usize, 40, HEADER_SIZE_V3 + 10, HEADER_SIZE_V3 + 500] {
            fs::write(&raw, vec![0xEE; len]).unwrap();
            let meta = fs::symlink_metadata(&raw).unwrap();
            assert!(fs_inst.inner.build_file_attr(7, &meta).size > 0, "{len}");
            assert_eq!(fs_inst.read_payload(&raw, 0, 64), Err(libc::EIO), "{len}");
            assert_eq!(
                fs_inst.write_payload(&raw, 0, b"x"),
                Err(libc::EIO),
                "{len}"
            );
        }
        let _ = fs::remove_dir_all(&temp_dir);
    }
}
