//! Randomised simulation of two or three computers that sync one folder through the same cloud.
//!
//! The sync engine is the real one, from the look at the upload queue to the saved manifest. Simulated are the
//! users, the rclone of every computer with its mount (a plain directory), the cloud, and all clocks. Every run is
//! described by a seed; a failing run is reduced to the events that it needs.
//!
//! - `test_random_sequences_keep_all_promises` runs a few fixed seeds with the normal tests.
//! - `AKSYNC_SIM_SECONDS=60 cargo test -p mycloud-daemon simulate_for_long -- --ignored --nocapture` searches
//!   for new failures. `AKSYNC_SIM_FIRST_SEED`, `AKSYNC_SIM_RUNS` and `AKSYNC_SIM_REPORT` (a file) are optional.
//!   `AKSYNC_SIM_SHOW=RefusedUpload` also shows a known issue (see `Known`), `all` shows all of them.
//!   `AKSYNC_SIM_PATHS=2` uses only so many different paths, which brings more conflicts.
//! - `AKSYNC_SIM_SEED=7 cargo test -p mycloud-daemon replay_one_seed -- --ignored --nocapture` shows one seed.

use super::*;
use crate::process::{fake_rc, RawMount, VAULT_IDENTITY_FILE};
use std::cell::Cell;
use std::fmt::Write as _;
use std::sync::atomic::AtomicI64;
use std::sync::{Arc, Mutex, MutexGuard};

// ---------------------------------------------------------------------------------------------------------------
// Time
// ---------------------------------------------------------------------------------------------------------------

/// First second of every simulation. It is always the same, so that dates do not depend on when a seed is run.
const FIRST_SECOND: i64 = 1_800_000_000;

/// The clock that a simulation and its threads see instead of the real one. It goes on with real time, which is
/// only some milliseconds per run, and jumps when the simulation lets time pass.
#[derive(Default)]
struct Clock {
    /// Added to the monotonic clock
    skipped_ns: AtomicI64,
    /// Shifted monotonic time at which the wall clock shows `FIRST_SECOND`
    started_ns: AtomicI64,
    /// Error of the wall clock of the computer that is active now
    wall_error_ns: AtomicI64,
}

const SECOND: i64 = 1_000_000_000;

thread_local! {
    /// The clock of this thread; without one the real time counts, as for all other tests
    static CLOCK: Cell<Option<&'static Clock>> = const { Cell::new(None) };
}

fn real_time(clock: libc::clockid_t, time: *mut libc::timespec) -> libc::c_int {
    // SAFETY: the kernel checks the pointer itself and writes at most one `timespec`.
    unsafe { libc::syscall(libc::SYS_clock_gettime, clock, time) as libc::c_int }
}

fn real_monotonic_ns() -> i64 {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    real_time(libc::CLOCK_MONOTONIC, &mut time);
    time.tv_sec * SECOND + time.tv_nsec
}

/// Takes the place of the function of the C library in the test binary, so that `Instant` and `SystemTime` follow
/// the clock of the simulation. Threads without such a clock get the real time.
///
/// # Safety
/// `time` must be valid for writes, as for the original.
#[no_mangle]
unsafe extern "C" fn clock_gettime(
    clock: libc::clockid_t,
    time: *mut libc::timespec,
) -> libc::c_int {
    let simulated = CLOCK.try_with(Cell::get).ok().flatten();
    let Some(simulated) = simulated.filter(|_| !time.is_null()) else {
        return real_time(clock, time);
    };
    let ns = match clock {
        libc::CLOCK_MONOTONIC => simulated.monotonic_ns(),
        libc::CLOCK_REALTIME => simulated.wall_ns(),
        _ => return real_time(clock, time),
    };
    // SAFETY: not null, and valid for writes according to the caller.
    unsafe {
        *time = libc::timespec {
            tv_sec: ns.div_euclid(SECOND),
            tv_nsec: ns.rem_euclid(SECOND),
        };
    }
    0
}

impl Clock {
    fn monotonic_ns(&self) -> i64 {
        real_monotonic_ns() + self.skipped_ns.load(Ordering::SeqCst)
    }

    /// Time since the start of the simulation
    fn elapsed_ns(&self) -> i64 {
        self.monotonic_ns() - self.started_ns.load(Ordering::SeqCst)
    }

    fn wall_ns(&self) -> i64 {
        FIRST_SECOND * SECOND + self.elapsed_ns() + self.wall_error_ns.load(Ordering::SeqCst)
    }

    /// What a clock without an error shows, in seconds
    fn true_secs(&self) -> i64 {
        FIRST_SECOND + self.elapsed_ns().div_euclid(SECOND)
    }

    fn restart(&self) {
        let now = self.monotonic_ns();
        self.started_ns.store(now, Ordering::SeqCst);
        self.wall_error_ns.store(0, Ordering::SeqCst);
    }

    fn skip(&self, secs: i64) {
        self.skipped_ns.fetch_add(secs * SECOND, Ordering::SeqCst);
    }
}

/// SplitMix64
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit as u64) as usize
    }

    fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }

    fn pick<T: Copy>(&mut self, choices: &[T]) -> T {
        choices[self.below(choices.len())]
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The cloud and rclone
// ---------------------------------------------------------------------------------------------------------------

const IDENTITY: &str = "0123456789abcdef";
const SIDECAR: &str = "the whole name";

#[derive(Debug, Clone, PartialEq, Eq)]
struct CloudFile {
    content: String,
    date: i64,
    version: u64,
    arrived_ns: i64,
}

/// The backend. Raw paths are the plaintext ones; identity files and the files with long names are kept as well.
#[derive(Default)]
struct Cloud {
    files: BTreeMap<String, CloudFile>,
    dirs: BTreeSet<String>,
    keeps_dates: bool,
    has_slow_dates: bool,
    copies: bool,
    last_version: u64,
    last_date: i64,
    /// Versions that were replaced by an upload of a computer that has not seen them
    overwritten: BTreeSet<String>,
    /// Everything that has ever been uploaded
    known_contents: BTreeSet<String>,
}

fn is_metadata(path: &str) -> bool {
    let (_, name) = split_raw_path(path);
    name == VAULT_IDENTITY_FILE || is_longname_sidecar(name)
}

fn is_long(path: &str) -> bool {
    is_longname_file(split_raw_path(path).1)
}

fn parent_of(path: &str) -> &str {
    split_raw_path(path).0
}

fn identity_of(dir: &str) -> String {
    join_raw_path(dir, VAULT_IDENTITY_FILE)
}

impl Cloud {
    fn add_dirs_above(&mut self, path: &str) {
        self.dirs.extend(ancestors_of(path).map(str::to_string));
    }

    /// Returns false if the path is used by something else.
    fn can_take(&self, path: &str) -> bool {
        !self.dirs.contains(path) && !ancestors_of(path).any(|dir| self.files.contains_key(dir))
    }

    fn put(&mut self, path: &str, content: String, date: i64, now_ns: i64) -> u64 {
        let date = if self.keeps_dates || Known::SameSizeAndDate.is_shown() {
            date
        } else {
            // Uploads take their time, and the clock of the cloud is another one
            let date = date + 40_009;
            date.max(self.last_date + DATE_TOLERANCE_SECS as i64 + 1)
        };
        self.last_date = date;
        self.add_dirs_above(path);
        self.last_version += 1;
        self.known_contents.insert(content.clone());
        let file = CloudFile {
            content,
            date,
            version: self.last_version,
            arrived_ns: now_ns,
        };
        self.files.insert(path.to_string(), file);
        self.last_version
    }

    fn holds_user_files(&self, dir: &str) -> bool {
        let mut files = self.files.keys();
        files.any(|path| is_at_or_below(path, dir) && !is_metadata(path))
    }

    fn remove_dir(&mut self, dir: &str) {
        if !self.holds_user_files(dir) {
            self.files.retain(|path, _| !is_at_or_below(path, dir));
            self.dirs.retain(|path| !is_at_or_below(path, dir));
        }
    }
}

/// What rclone knows about an entry of its mount
#[derive(Debug, Clone, PartialEq, Eq)]
enum State {
    /// Shows this version of the cloud
    Clean { version: u64 },
    /// Waits for its upload
    Dirty {
        id: u64,
        since_ns: i64,
        tries: u64,
        /// The version in the cloud that this one replaces, as far as rclone knows
        base: Option<u64>,
    },
    /// Waits for its upload since an earlier run of rclone, which shows something wrong for it
    Leftover {
        id: u64,
        since_ns: i64,
        tries: u64,
        content: String,
        date: i64,
        base: Option<u64>,
    },
    /// rclone has lost its cache and believes that this was uploaded
    Phantom,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Node {
    /// Content and date that the mount shows; `None` if it does not list the file
    shown: Option<(String, i64)>,
    state: State,
}

/// A file as it was found in the directory that stands for the mount
#[derive(Debug, Clone, PartialEq, Eq)]
struct Found {
    inode: u64,
    content: String,
    date: i64,
}

/// What is wrong with the way to the cloud during one cycle. Only questions fail; the upload queue always answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    None,
    /// Every question fails with an error of the backend
    Broken,
    /// Every answer takes this many seconds
    Slow(u8),
    /// The connection breaks after this many answers
    BreaksAfter(u8),
    /// rclone does not tell its upload queue
    NoQueue,
}

/// The rclone of one computer and its mount
struct Rclone {
    mount: PathBuf,
    nodes: BTreeMap<String, Node>,
    dirs: BTreeSet<String>,
    found: BTreeMap<String, Found>,
    last_id: u64,
    is_offline: bool,
    fault: Fault,
    answers: u8,
    /// The kernel shows a refresh only after some seconds
    is_kernel_late: bool,
    /// Directories whose refresh is not visible yet
    late: Vec<String>,
    /// Nobody has looked into the folders since the start. Only the root is listed by rclone itself.
    is_unlisted: bool,
    /// Files that were uploaded from here and are still in the cache, with the time of the upload. Used only on
    /// clouds without dates, where rclone cannot notice that the cloud has another version of the same size.
    cache: BTreeMap<String, (String, i64)>,
    /// The engine looks here for what is in the cache
    cache_dir: PathBuf,
}

/// Longest time that an uploaded file stays in the cache: the age and one interval of `UNDATED_CACHE_AGE`
const CACHE_NS: i64 = 10 * SECOND;

struct World {
    clock: &'static Clock,
    cloud: Cloud,
    rclones: Vec<Rclone>,
}

impl Rclone {
    fn new(mount: PathBuf, cache_dir: PathBuf) -> Self {
        Self {
            mount,
            cache_dir,
            nodes: BTreeMap::new(),
            dirs: BTreeSet::new(),
            found: BTreeMap::new(),
            last_id: 0,
            is_offline: false,
            fault: Fault::None,
            answers: 0,
            is_kernel_late: false,
            late: Vec::new(),
            is_unlisted: false,
            cache: BTreeMap::new(),
        }
    }

    fn next_id(&mut self) -> u64 {
        self.last_id += 1;
        self.last_id
    }

    /// Reads the directory that stands for the mount.
    fn look_at_mount(&self) -> (BTreeMap<String, Found>, BTreeSet<String>) {
        fn collect(
            root: &Path,
            rel_dir: &str,
            files: &mut BTreeMap<String, Found>,
            dirs: &mut BTreeSet<String>,
        ) {
            use std::os::unix::fs::MetadataExt;
            for entry in std::fs::read_dir(root.join(rel_dir)).unwrap() {
                let name = entry.unwrap().file_name().into_string().unwrap();
                // Written by the daemon for file managers
                if matches!(&*name, ".nomedia" | ".directory") {
                    continue;
                }
                let path = join_raw_path(rel_dir, &name);
                let file = root.join(&path);
                let meta = std::fs::symlink_metadata(&file).unwrap();
                if meta.is_dir() {
                    collect(root, &path, files, dirs);
                    dirs.insert(path);
                } else {
                    let found = Found {
                        inode: meta.ino(),
                        content: std::fs::read_to_string(&file).unwrap(),
                        date: metadata_mtime_secs(&meta),
                    };
                    files.insert(path, found);
                }
            }
        }
        let (mut files, mut dirs) = (BTreeMap::new(), BTreeSet::new());
        collect(&self.mount, "", &mut files, &mut dirs);
        (files, dirs)
    }

    /// Finds out what the engine has changed in the mount, and does the same as mycloud-fuse and rclone: new
    /// content waits for its upload, everything else happens in the cloud at once.
    fn notice_changes(&mut self, cloud: &mut Cloud, now_ns: i64) {
        let (files, dirs) = self.look_at_mount();
        if files == self.found && dirs == self.dirs {
            return;
        }
        let before = std::mem::replace(&mut self.found, files.clone());
        let is_gone = |path: &String| files.get(path).map(|f| f.inode) != Some(before[path].inode);
        let gone: BTreeMap<u64, &String> = before
            .keys()
            .filter(|path| is_gone(path))
            .map(|path| (before[path].inode, path))
            .collect();
        let new: Vec<&String> = files
            .iter()
            .filter(|(path, found)| before.get(*path) != Some(found))
            .map(|(path, _)| path)
            .collect();
        let source = |path: &String| {
            let from = *gone.get(&files[path].inode)?;
            (before[from] == files[path]).then_some(from)
        };
        let moved: BTreeSet<&String> = new.iter().filter_map(|path| source(path)).collect();
        // All sources first, because one file can take the place of another one
        let mut on_the_way = Vec::new();
        for path in new.iter().filter(|path| source(path).is_some()) {
            let from = source(path).unwrap();
            let node = self.nodes.remove(from).unwrap();
            let object = Self::object_of(&node.state).map(|_| cloud.files.remove(from));
            self.remove_sidecar(from, cloud);
            if let Some((content, since_ns)) = self.drop_from_cache(from) {
                self.remember_in_cache(path, content, since_ns);
            }
            on_the_way.push((path.to_string(), node, object.flatten()));
        }
        for &path in gone.values().filter(|path| !moved.contains(**path)) {
            if !files.contains_key(path) {
                let node = self.nodes.remove(path).unwrap();
                if Self::object_of(&node.state).is_some() {
                    cloud.files.remove(path);
                }
                self.remove_sidecar(path, cloud);
            }
        }
        // A folder can have made room for a file, or the other way round
        for dir in self.dirs.difference(&dirs) {
            self.nodes.retain(|path, _| !is_at_or_below(path, dir));
            cloud.remove_dir(dir);
        }
        for dir in dirs.difference(&std::mem::replace(&mut self.dirs, dirs.clone())) {
            let new_dir = format!("{dir}/");
            if !ancestors_of(&new_dir).any(|dir| cloud.files.contains_key(dir)) {
                cloud.add_dirs_above(&new_dir);
            }
            self.write_identity(parent_of(dir), now_ns);
            self.write_identity(dir, now_ns);
        }
        for (path, node, object) in on_the_way {
            if let Some(object) = object {
                cloud.add_dirs_above(&path);
                cloud.files.insert(path.clone(), object);
            }
            self.write_metadata(&path, true, now_ns);
            self.nodes.insert(path, node);
        }
        for path in new.iter().filter(|path| source(path).is_none()) {
            let old = self.nodes.get(*path).cloned();
            let shown = (files[*path].content.clone(), files[*path].date);
            // The same content once more is a repeated upload, before which the engine removes long names
            let is_repeated = old
                .as_ref()
                .is_some_and(|old| old.shown.as_ref().map(|s| &s.0) == Some(&shown.0));
            self.write_metadata(path, is_repeated, now_ns);
            let id = match old.as_ref().map(|old| &old.state) {
                Some(State::Dirty { id, .. } | State::Leftover { id, .. }) => *id,
                Some(State::Clean { .. } | State::Phantom) | None => self.next_id(),
            };
            let state = State::Dirty {
                id,
                since_ns: now_ns,
                tries: 0,
                base: old.and_then(|old| Self::object_of(&old.state)),
            };
            let shown = Some(shown);
            self.nodes.insert(path.to_string(), Node { shown, state });
        }
    }

    /// The version in the cloud that rclone would change
    fn object_of(state: &State) -> Option<u64> {
        match state {
            State::Clean { version } => Some(*version),
            State::Dirty { base, .. } | State::Leftover { base, .. } => *base,
            State::Phantom => None,
        }
    }

    fn remember_in_cache(&mut self, path: &str, content: String, now_ns: i64) {
        let file = self.cache_dir.join(path);
        // A file can have made room for a folder, or the other way round
        if std::fs::create_dir_all(file.parent().unwrap()).is_ok() {
            let _ = std::fs::write(&file, &content);
        }
        self.cache.insert(path.to_string(), (content, now_ns));
    }

    fn clear_cache(&mut self) {
        self.cache.clear();
        let _ = std::fs::remove_dir_all(&self.cache_dir); // It may never have been used
    }

    fn drop_from_cache(&mut self, path: &str) -> Option<(String, i64)> {
        let _ = std::fs::remove_file(self.cache_dir.join(path)); // Not there on a cloud with dates
        self.cache.remove(path)
    }

    /// Files leave the cache some seconds after their upload. After that the mount serves what the cloud has.
    fn expire_cache(&mut self, cloud: &Cloud, now_ns: i64) {
        let is_old = |(path, (_, since_ns)): (&String, &(String, i64))| {
            (now_ns - since_ns >= CACHE_NS).then(|| path.clone())
        };
        let old: Vec<String> = self.cache.iter().filter_map(is_old).collect();
        for path in &old {
            self.drop_from_cache(path);
            if let (Some(node), Some(file)) = (self.nodes.get_mut(path), cloud.files.get(path)) {
                let is_same = node.state
                    == State::Clean {
                        version: file.version,
                    };
                if let Some(shown) = node.shown.as_mut().filter(|_| is_same) {
                    shown.0 = file.content.clone();
                }
            }
        }
        if !old.is_empty() {
            self.show();
        }
    }

    fn write_hidden(&mut self, path: String, content: &str, now_ns: i64) {
        let old = self.nodes.get(&path).map(|node| node.state.clone());
        let state = State::Dirty {
            id: self.next_id(),
            since_ns: now_ns,
            tries: 0,
            base: old.and_then(|state| Self::object_of(&state)),
        };
        let shown = Some((content.to_string(), FIRST_SECOND));
        self.nodes.insert(path, Node { shown, state });
    }

    fn write_identity(&mut self, dir: &str, now_ns: i64) {
        let path = identity_of(dir);
        if !self.nodes.contains_key(&path) {
            self.write_hidden(path, IDENTITY, now_ns);
        }
    }

    /// The identity of the folder and the file with the long name, as far as they are missing
    fn write_metadata(&mut self, path: &str, replaces_sidecar: bool, now_ns: i64) {
        self.write_identity(parent_of(path), now_ns);
        let sidecar = longname_sidecar_for(path);
        if is_long(path) && (replaces_sidecar || !self.nodes.contains_key(&sidecar)) {
            self.write_hidden(sidecar, SIDECAR, now_ns);
        }
    }

    fn remove_sidecar(&mut self, path: &str, cloud: &mut Cloud) {
        if is_long(path) {
            let sidecar = longname_sidecar_for(path);
            let node = self.nodes.remove(&sidecar);
            if node.is_some_and(|node| Self::object_of(&node.state).is_some()) {
                cloud.files.remove(&sidecar);
            }
        }
    }

    /// Returns true for a file whose name can be read.
    fn is_readable(&self, path: &str) -> bool {
        !is_long(path) || self.nodes.contains_key(&longname_sidecar_for(path))
    }

    /// Makes the directory that stands for the mount look like `nodes` and `dirs`.
    fn show(&mut self) {
        let wanted: BTreeMap<String, (String, i64)> = self
            .nodes
            .iter()
            .filter(|(path, _)| !is_metadata(path))
            .filter_map(|(path, node)| Some((path.clone(), node.shown.clone()?)))
            .collect();
        let gone: Vec<String> = self
            .found
            .keys()
            .filter(|path| !wanted.contains_key(*path))
            .cloned()
            .collect();
        for path in gone {
            std::fs::remove_file(self.mount.join(&path)).unwrap();
            self.found.remove(&path);
        }
        let (_, shown_dirs) = self.look_at_mount();
        for dir in shown_dirs.difference(&self.dirs) {
            let _ = std::fs::remove_dir_all(self.mount.join(dir)); // Perhaps gone with the folder above it
        }
        for dir in &self.dirs {
            std::fs::create_dir_all(self.mount.join(dir)).unwrap();
        }
        for (path, (content, date)) in wanted {
            let known = self.found.get(&path);
            if known.is_some_and(|f| f.content == content && f.date == date) {
                continue;
            }
            use std::os::unix::fs::MetadataExt;
            let file = self.mount.join(&path);
            if known.is_none_or(|known| known.content != content) {
                // Never the same inode, which would look like a renamed file
                let _ = std::fs::remove_file(&file); // Missing if it is new
                std::fs::write(&file, &content).unwrap();
            }
            set_date(&file, date);
            let found = Found {
                inode: std::fs::metadata(&file).unwrap().ino(),
                content,
                date,
            };
            self.found.insert(path, found);
        }
        self.tell_identities();
    }

    /// Tells the engine which empty folders have no identity.
    fn tell_identities(&self) {
        let mut without = WITHOUT_IDENTITY.lock().unwrap();
        without.retain(|dir| !dir.starts_with(&self.mount));
        without.extend(
            self.dirs
                .iter()
                .filter(|dir| !self.nodes.contains_key(&identity_of(dir)))
                .map(|dir| self.mount.join(dir)),
        );
    }

    /// Files whose names cannot be decrypted. They are not listed, but found by their name.
    fn unreadable(&self) -> Vec<String> {
        let paths = self.nodes.keys();
        paths
            .filter(|path| !self.is_readable(path))
            .cloned()
            .collect()
    }

    /// Takes over the state of a directory in the cloud. Uploads that are not finished stay as they are.
    fn refresh(&mut self, dir: &str, cloud: &Cloud) {
        let here: Vec<String> = self
            .nodes
            .keys()
            .filter(|path| parent_of(path) == dir)
            .cloned()
            .collect();
        for path in here {
            let is_clean = matches!(self.nodes[&path].state, State::Clean { .. });
            if is_clean && !cloud.files.contains_key(&path) {
                self.nodes.remove(&path);
            }
        }
        // What still waits for its upload stays in the way of what the cloud has at the same path
        let shown: Vec<String> = self.dirs.iter().cloned().collect();
        for child in shown.iter().filter(|child| parent_of(child) == dir) {
            if !cloud.dirs.contains(child) {
                self.refresh(child, cloud);
                let mut paths = self.nodes.keys();
                if !paths.any(|path| path != child && is_at_or_below(path, child)) {
                    self.dirs.retain(|dir| !is_at_or_below(dir, child));
                }
            }
        }
        for (path, file) in &cloud.files {
            let state = self.nodes.get(path).map(|node| &node.state);
            let is_waiting = matches!(state, Some(State::Dirty { .. } | State::Leftover { .. }));
            if parent_of(path) != dir || is_waiting || self.dirs.contains(path) {
                continue;
            }
            let cached = self.cache.get(path).map(|(content, _)| content);
            let cached = cached.filter(|cached| cached.len() == file.content.len());
            let content = cached.unwrap_or(&file.content).clone();
            let node = Node {
                shown: Some((content, file.date)),
                state: State::Clean {
                    version: file.version,
                },
            };
            self.nodes.insert(path.clone(), node);
        }
        for child in cloud.dirs.iter().filter(|child| parent_of(child) == dir) {
            // Listed for the first time
            if !self.nodes.contains_key(child) && self.dirs.insert(child.clone()) {
                self.refresh(child, cloud);
            }
        }
    }

    /// Notices what other computers have changed anywhere.
    fn poll(&mut self, cloud: &Cloud) {
        self.late.clear();
        self.refresh("", cloud);
        for dir in self.dirs.clone() {
            if self.dirs.contains(&dir) {
                self.refresh(&dir, cloud);
            }
        }
        self.show();
    }

    /// The first look into the folders after a start
    fn list_folders(&mut self, cloud: &Cloud) {
        if std::mem::take(&mut self.is_unlisted) && !self.is_offline {
            for dir in self.dirs.clone() {
                if self.dirs.contains(&dir) {
                    self.refresh(&dir, cloud);
                }
            }
            self.show();
        }
    }

    /// The kernel shows the refreshed directories now.
    fn show_late(&mut self, cloud: &Cloud) {
        for dir in std::mem::take(&mut self.late) {
            if dir.is_empty() || self.dirs.contains(&dir) {
                self.refresh(&dir, cloud);
            }
        }
        self.show();
    }

    /// Files that wait for their upload. rclone puts them into its queue after one second.
    fn queue(&self, now_ns: i64) -> Vec<(String, u64, u64)> {
        let waiting = |(path, node): (&String, &Node)| match &node.state {
            State::Dirty {
                id,
                since_ns,
                tries,
                ..
            } => (now_ns - since_ns >= SECOND).then(|| (path.clone(), *id, *tries)),
            State::Leftover { id, tries, .. } => Some((path.clone(), *id, *tries)),
            State::Clean { .. } | State::Phantom => None,
        };
        self.nodes.iter().filter_map(waiting).collect()
    }

    /// Finishes the uploads for which `is_picked` returns true for their place in the queue.
    fn upload(
        &mut self,
        cloud: &mut Cloud,
        now_ns: i64,
        cloud_date: i64,
        is_picked: impl Fn(usize) -> bool,
    ) {
        if self.is_offline {
            return;
        }
        for (index, (path, _, _)) in self.queue(now_ns).into_iter().enumerate() {
            if !is_picked(index) {
                continue;
            }
            let node = self.nodes.get_mut(&path).unwrap();
            if !cloud.can_take(&path) {
                Self::count_failure(&mut node.state);
                continue;
            }
            let (content, date, is_leftover) = match &node.state {
                State::Leftover { content, date, .. } => (content.clone(), *date, true),
                _ => {
                    let (content, date) = node.shown.clone().unwrap();
                    (content, date, false)
                }
            };
            let date = if cloud.keeps_dates { date } else { cloud_date };
            // The engine asks the cloud when it writes the file, so it cannot know what arrives after that
            let since_ns = match &node.state {
                State::Dirty { since_ns, .. } | State::Leftover { since_ns, .. } => *since_ns,
                State::Clean { .. } | State::Phantom => 0,
            };
            let unseen = cloud.files.get(&path);
            if let Some(unseen) = unseen.filter(|file| file.arrived_ns >= since_ns) {
                cloud.overwritten.insert(unseen.content.clone());
            }
            let version = cloud.put(&path, content.clone(), date, now_ns);
            node.state = State::Clean {
                // The mount shows something else until it is refreshed
                version: if is_leftover { 0 } else { version },
            };
            if !cloud.keeps_dates {
                self.remember_in_cache(&path, content, now_ns);
            }
        }
    }

    fn count_failure(state: &mut State) {
        if let State::Dirty { tries, .. } | State::Leftover { tries, .. } = state {
            *tries += 1;
        }
    }

    /// The cache is deleted while rclone runs.
    fn lose_cache(&mut self) {
        self.clear_cache();
        for node in self.nodes.values_mut() {
            if matches!(node.state, State::Dirty { .. } | State::Leftover { .. }) {
                node.state = State::Phantom;
            }
        }
    }

    /// Another rclone takes over, with the uploads that are left if the cache is still there. It lists them as
    /// empty, not at all, or with their old version.
    fn restart(&mut self, cloud: &Cloud, has_cache: bool, looks_empty: bool, now_secs: i64) {
        let before = std::mem::take(&mut self.nodes);
        if !has_cache {
            self.clear_cache();
        }
        self.dirs.clear();
        self.late.clear();
        self.is_unlisted = true;
        self.refresh("", cloud);
        for (path, node) in before.into_iter().filter(|_| has_cache) {
            let ((content, date), since_ns) = match node.state {
                State::Dirty { since_ns, .. } => (node.shown.unwrap(), since_ns),
                State::Leftover {
                    content,
                    date,
                    since_ns,
                    ..
                } => ((content, date), since_ns),
                State::Clean { .. } | State::Phantom => continue,
            };
            let listed = self.nodes.get(&path);
            let base = listed.and_then(|node| Self::object_of(&node.state));
            let object = listed.and_then(|node| node.shown.clone());
            let is_dir_listed = parent_of(&path).is_empty() || self.dirs.contains(parent_of(&path));
            let has_place = is_dir_listed && !self.dirs.contains(&path);
            let shown = if looks_empty && has_place {
                Some((String::new(), now_secs))
            } else {
                object
            };
            let state = State::Leftover {
                id: self.next_id(),
                since_ns,
                tries: 0,
                content,
                date,
                base,
            };
            self.nodes.insert(path, Node { shown, state });
        }
        self.show();
    }
}

impl World {
    fn notice_changes(&mut self, computer: usize) {
        let now_ns = self.clock.elapsed_ns();
        self.rclones[computer].notice_changes(&mut self.cloud, now_ns);
    }

    fn reply(
        &mut self,
        computer: usize,
        command: &str,
        params: &serde_json::Value,
    ) -> serde_json::Value {
        use serde_json::json;
        self.notice_changes(computer);
        let now_ns = self.clock.elapsed_ns();
        self.rclones[computer].expire_cache(&self.cloud, now_ns);
        let (cloud, rclone) = (&mut self.cloud, &mut self.rclones[computer]);
        let no_connection = || json!({ "status": 500, "error": "dial tcp: no route to host" });
        match command {
            "vfs/queue" if rclone.fault == Fault::NoQueue => return json!({}),
            "vfs/queue" => {
                let queue: Vec<_> = rclone
                    .queue(now_ns)
                    .into_iter()
                    .map(|(name, id, tries)| json!({ "name": name, "id": id, "tries": tries }))
                    .collect();
                return json!({ "queue": queue });
            }
            "vfs/stats" => {
                let count = rclone.queue(now_ns).len();
                return json!({ "diskCache": { "uploadsInProgress": 0, "uploadsQueued": count } });
            }
            _ => {}
        }
        let has_broken = match rclone.fault {
            Fault::BreaksAfter(count) => rclone.answers >= count,
            _ => false,
        };
        if rclone.is_offline || has_broken {
            return no_connection();
        }
        rclone.answers = rclone.answers.saturating_add(1);
        if let Fault::Slow(secs) = rclone.fault {
            self.clock.skip(i64::from(secs));
        }
        if command == "vfs/refresh" {
            let mut dirs: Vec<String> = params
                .as_object()
                .unwrap()
                .iter()
                .filter(|(key, _)| key.starts_with("dir"))
                .map(|(_, dir)| dir.as_str().unwrap().to_string())
                .collect();
            if dirs.is_empty() {
                dirs.push(String::new());
            }
            if params.get("recursive").is_some() {
                rclone.poll(cloud);
                return json!({ "result": { "": "OK" } });
            }
            let mut result = serde_json::Map::new();
            for dir in dirs {
                let is_known = dir.is_empty() || rclone.dirs.contains(&dir);
                let answer = if is_known {
                    "OK"
                } else {
                    "file does not exist"
                };
                result.insert(dir.clone(), answer.into());
                if is_known {
                    rclone.late.push(dir);
                }
            }
            if !rclone.is_kernel_late {
                rclone.show_late(cloud);
            }
            return json!({ "result": result });
        }

        if rclone.fault == Fault::Broken {
            return json!({ "status": 500, "error": "the backend has a problem" });
        }
        let remote = params["remote"].as_str().unwrap_or_default();
        let with_dates = params["opt"]["noModTime"] != true;
        let item = |path: &str| {
            let (_, name) = split_raw_path(path);
            match cloud.files.get(path) {
                Some(file) => {
                    let date = if with_dates {
                        rfc3339(file.date)
                    } else {
                        String::new()
                    };
                    let size = raw_size(file.content.len() as u64);
                    json!({ "Name": name, "IsDir": false, "Size": size, "ModTime": date })
                }
                None => json!({ "Name": name, "IsDir": true, "Size": -1, "ModTime": "" }),
            }
        };
        match command {
            "content" => {
                let file = cloud.files.get(remote);
                file.map_or_else(
                    || json!({ "status": 404, "error": "object not found" }),
                    |file| json!(file.content),
                )
            }
            "operations/fsinfo" => {
                let precision = if cloud.keeps_dates {
                    1_000_000
                } else {
                    3_153_600_000_000_000_000i64
                };
                let features = json!({ "SlowModTime": cloud.has_slow_dates, "Copy": cloud.copies, "DirMove": true });
                json!({ "Precision": precision, "Features": features })
            }
            "operations/copyfile" => {
                let (from, to) = (&params["srcRemote"], &params["dstRemote"]);
                let from = from.as_str().unwrap_or_default();
                match cloud.files.get(from).cloned() {
                    Some(file) => {
                        let to = to.as_str().unwrap_or_default();
                        cloud.put(to, file.content, file.date, file.arrived_ns);
                        json!({})
                    }
                    None => json!({ "status": 404, "error": "object not found" }),
                }
            }
            "operations/movefile" => {
                let path = |key: &str| params[key].as_str().unwrap_or_default().to_string();
                match cloud.files.remove(&path("srcRemote")) {
                    Some(file) => {
                        cloud.files.insert(path("dstRemote"), file);
                        json!({})
                    }
                    None => json!({ "status": 404, "error": "object not found" }),
                }
            }
            "operations/deletefile" => {
                cloud.files.remove(remote);
                json!({})
            }
            "operations/list" if !remote.is_empty() && !cloud.dirs.contains(remote) => {
                json!({ "status": 404, "error": "error in ListJSON: directory not found" })
            }
            "operations/list" => {
                let paths = cloud.files.keys().chain(&cloud.dirs);
                let list: Vec<_> = paths
                    .filter(|path| parent_of(path) == remote)
                    .map(|path| item(path))
                    .collect();
                json!({ "list": list })
            }
            "operations/stat" => {
                let exists = cloud.files.contains_key(remote) || cloud.dirs.contains(remote);
                json!({ "item": exists.then(|| item(remote)) })
            }
            other => panic!("unexpected command {other}"),
        }
    }
}

/// The remote control of all simulated rclones: `/<computer>/<command>`. Unlike `fake_rc::serve` it keeps
/// connections open, because a long search needs millions of requests.
struct Server {
    clock: &'static Clock,
    runtime: tokio::runtime::Runtime,
    addr: String,
    world: Arc<Mutex<Option<World>>>,
}

impl Server {
    fn start() -> Self {
        let clock: &'static Clock = Box::leak(Box::default());
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .on_thread_start(move || CLOCK.set(Some(clock)))
            .build()
            .unwrap();
        let world: Arc<Mutex<Option<World>>> = Arc::default();
        let listener = runtime
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let shared = Arc::clone(&world);
        runtime.spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let _ = stream.set_nodelay(true); // Only slower without it
                tokio::spawn(Self::serve(stream, Arc::clone(&shared)));
            }
        });
        Self {
            clock,
            runtime,
            addr,
            world,
        }
    }

    async fn serve(mut stream: tokio::net::TcpStream, world: Arc<Mutex<Option<World>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut buffer = Vec::new();
        loop {
            let end = buffer.windows(4).position(|bytes| bytes == b"\r\n\r\n");
            let request = end.and_then(|end| {
                let head = std::str::from_utf8(&buffer[..end]).unwrap();
                let length = head.lines().find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    let is_length = name.eq_ignore_ascii_case("content-length");
                    is_length.then(|| value.trim().parse::<usize>().unwrap())
                });
                let total = end + 4 + length.unwrap_or(0);
                let path = head.split(' ').nth(1).unwrap().to_string();
                (buffer.len() >= total).then_some((path, end + 4, total))
            });
            let Some((path, body, total)) = request else {
                match stream.read_buf(&mut buffer).await {
                    Ok(0) | Err(_) => return,
                    Ok(_) => continue,
                }
            };
            let (computer, command) = path[1..].split_once('/').unwrap();
            // The beginning of a file in the cloud is asked for with GET
            let file = command.strip_prefix("%5Bt%3Avault%5D/");
            let (command, params) = match file {
                Some(file) => ("content", serde_json::json!({ "remote": file })),
                None => (
                    command,
                    serde_json::from_slice(&buffer[body..total]).unwrap(),
                ),
            };
            buffer.drain(..total);
            let reply = {
                let mut world = world.lock().unwrap_or_else(|e| e.into_inner());
                match &mut *world {
                    Some(world) => world.reply(computer.parse().unwrap(), command, &params),
                    None => return,
                }
            };
            let status = reply.get("error").map_or(200, |_| {
                reply["status"].as_u64().expect("an error has a status")
            });
            let body = reply
                .as_str()
                .map_or_else(|| reply.to_string(), str::to_string);
            let reply = format!(
                "HTTP/1.1 {status} Status\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            if stream.write_all(reply.as_bytes()).await.is_err() {
                return;
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------------------------------------------

/// Paths that the users work with. `b` and `d` are used as files and as folders.
const PATHS: [&str; 11] = [
    "a",
    "b",
    "b/w",
    "d",
    "d/x",
    "d/y",
    "d/e/z",
    "n.txt",
    // Hashed names, whose real names are in a second file
    "AKS_LN_1",
    "d/AKS_LN_2",
    // Leaves no room for the suffix of a conflict copy
    "long-long-long-long-long-long-long-long-long-long-long-long-long-long-long-long-long-long-long-long-long-long-\
     long-long-long-long-long-long-long-long-long-long-long-long-long-long-long-long-long-long-long-long-long-name.txt",
];

/// The engine tells encrypted names from others by their form, and raw names are the plaintext ones here. So all
/// names without a dot get the form and the length of an encrypted one, except for the hashed ones.
fn like_encrypted(path: &str) -> String {
    let in_form = |name: &str| {
        if name.contains('.') || is_long(name) {
            name.to_string()
        } else {
            format!("{:2<66}", name.to_uppercase())
        }
    };
    path.split('/').map(in_form).collect::<Vec<_>>().join("/")
}

/// Makes the names in a text short again.
fn shorten(text: &str) -> String {
    let mut short = text.to_string();
    for filler in ["22222222", "2222", "22", "-long-long-long-long"] {
        short = short.replace(filler, "");
    }
    short.replace("000000", "")
}

/// How many of `PATHS` are used. With few of them the computers get in each other's way more often. A seed stands for
/// other events then.
static USED_PATHS: std::sync::LazyLock<usize> = std::sync::LazyLock::new(|| {
    let wanted = from_env("AKSYNC_SIM_PATHS").and_then(|count| usize::try_from(count).ok());
    wanted.map_or(PATHS.len(), |count| count.clamp(1, PATHS.len()))
});

/// A path of the user: one of `PATHS`, or with a greater number one of the files that are there
type Place = usize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Event {
    /// Creates or edits a file. `size` 0 empties it.
    Write {
        c: usize,
        at: Place,
        size: u8,
    },
    /// Deletes a file, or a folder with everything in it
    Delete {
        c: usize,
        at: Place,
    },
    Rename {
        c: usize,
        from: Place,
        to: Place,
    },
    /// Makes a file out of a folder, or a folder with one file out of a file
    ChangeType {
        c: usize,
        at: Place,
    },
    /// Moves a file away and leaves a symlink there
    Symlink {
        c: usize,
        at: Place,
    },
    Sync {
        c: usize,
        fault: Fault,
        kernel_late: bool,
    },
    /// The cycle is cancelled at its check number `step`.
    Cancel {
        c: usize,
        step: u8,
    },
    /// The computer stops at the check number `step` of the cycle, and starts again.
    Crash {
        c: usize,
        step: u8,
        has_cache: bool,
        looks_empty: bool,
    },
    /// Quits the app (`clean`) or kills it, and starts it again
    Restart {
        c: usize,
        clean: bool,
        has_cache: bool,
        looks_empty: bool,
    },
    LoseCache {
        c: usize,
    },
    Offline {
        c: usize,
    },
    Online {
        c: usize,
    },
    /// Finishes the uploads whose bit is set
    Upload {
        c: usize,
        picked: u16,
    },
    RefuseUploads {
        c: usize,
    },
    Poll {
        c: usize,
    },
    Unmount {
        c: usize,
    },
    Mount {
        c: usize,
    },
    Deselect {
        c: usize,
    },
    Select {
        c: usize,
    },
    SetClock {
        c: usize,
        error_secs: i32,
    },
    Wait {
        secs: u16,
    },
    /// Everybody is online and syncs until nothing changes any more.
    Settle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Setup {
    computers: usize,
    keeps_dates: bool,
    has_slow_dates: bool,
    /// The cloud can copy, so old versions are kept
    copies: bool,
    is_home: bool,
    /// The synced folder lies on a disk of its own
    is_on_disk: bool,
}

#[derive(Debug, Clone)]
struct Scenario {
    setup: Setup,
    events: Vec<Event>,
}

impl Scenario {
    fn from_seed(seed: u64) -> Self {
        let mut random = Random(seed);
        let setup = Setup {
            computers: if random.chance(70) { 2 } else { 3 },
            // Asked first, so that a seed stands for the same events
            keeps_dates: random.chance(75),
            has_slow_dates: random.chance(25),
            is_home: random.chance(30),
            is_on_disk: random.chance(40),
            copies: seed % 2 == 1,
        };
        let mut events = Vec::new();
        if random.chance(75) {
            for _ in 0..1 + random.below(6) {
                events.push(Event::Write {
                    c: 0,
                    at: random.below(*USED_PATHS),
                    size: 8,
                });
            }
            events.push(Event::Settle);
        }
        for _ in 0..6 + random.below(40) {
            events.push(Self::event(&mut random, setup));
        }
        Self { setup, events }
    }

    fn event(random: &mut Random, setup: Setup) -> Event {
        let c = random.below(setup.computers);
        let place = |random: &mut Random| {
            // Now and then a file that is there, for example a conflict copy
            let place = random.below(*USED_PATHS + 4);
            match place.checked_sub(*USED_PATHS) {
                Some(index) => PATHS.len() + index,
                None => place,
            }
        };
        let step = |random: &mut Random| random.pick(&[1u8, 2, 3, 4, 5, 6, 8, 10, 13, 17, 25, 40]);
        match random.below(100) {
            0..=15 => Event::Write {
                c,
                at: place(random),
                size: random.pick(&[8, 8, 8, 8, 13, 13, 0]),
            },
            16..=23 => Event::Delete {
                c,
                at: place(random),
            },
            24..=28 => Event::Rename {
                c,
                from: place(random),
                to: random.below(*USED_PATHS),
            },
            29..=30 => Event::ChangeType {
                c,
                at: place(random),
            },
            31 => Event::Symlink {
                c,
                at: place(random),
            },
            32..=52 => Event::Sync {
                c,
                fault: match random.below(20) {
                    0 => Fault::Broken,
                    1 => Fault::Slow(random.pick(&[2, 4, 6, 20])),
                    2 | 3 => Fault::BreaksAfter(random.below(5) as u8),
                    4 => Fault::NoQueue,
                    _ => Fault::None,
                },
                kernel_late: random.chance(40),
            },
            53..=55 => Event::Cancel {
                c,
                step: step(random),
            },
            56..=58 => Event::Crash {
                c,
                step: step(random),
                has_cache: random.chance(70),
                looks_empty: random.chance(50),
            },
            59..=62 => Event::Restart {
                c,
                clean: random.chance(60),
                has_cache: random.chance(75),
                looks_empty: random.chance(50),
            },
            63..=64 => Event::LoseCache { c },
            65..=66 => Event::Offline { c },
            67..=69 => Event::Online { c },
            70..=80 => Event::Upload {
                c,
                picked: random.pick(&[u16::MAX, u16::MAX, 1, 2, 5, 0xAAAA]),
            },
            81 => Event::RefuseUploads { c },
            82..=86 => Event::Poll { c },
            87 if setup.is_on_disk => Event::Unmount { c },
            88 if setup.is_on_disk => Event::Mount { c },
            89 => Event::Deselect { c },
            90 => Event::Select { c },
            91 => Event::SetClock {
                c,
                error_secs: random.pick(&[0, 1, -1, 3607, -3607, 100_003, -100_003]),
            },
            92 => Event::Settle,
            _ => Event::Wait {
                secs: random.pick(&[1, 3, 6, 20, 40, 130, 310, 1000]),
            },
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The promises
// ---------------------------------------------------------------------------------------------------------------

/// What the simulation has found and what is not fixed yet, or not to be fixed. The events that lead to it are left
/// out or tolerated, so that it does not hide anything else. `AKSYNC_SIM_SHOW` brings one of them back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Known {
    /// Two versions of the same size whose dates are the same to the second count as one (`same_version`, and the
    /// date of a downloaded file, which is a whole second).
    SameSizeAndDate,
    /// An upload that the cloud refuses for ever, because another computer has made a folder at its path, cannot be
    /// got rid of: not by moving the local file away, and not by a restart.
    RefusedUpload,
    /// An empty file whose upload is left over from a crash counts as uploaded.
    EmptyLeftover,
    /// Backend without dates: a file that is deleted before its upload is confirmed comes back, because the cloud
    /// shows another date than the one that was recorded.
    UndatedUpload,
    /// A file is edited again before its first upload is confirmed, and the second upload gets lost: the first
    /// version, which has arrived, is taken for the one of another computer. It becomes the main file and the newest
    /// version a conflict copy.
    OwnVersionAsConflict,
    /// The cache of rclone is deleted while it runs. It shows the lost files until the app is started again, and
    /// whatever is in their way meanwhile stays as it is.
    LostFileInMount,
    /// The cloud is asked when a file is given to rclone, not when that uploads it. A version of another computer that
    /// arrives in between, for example while this one is offline, is replaced unseen. It ends in the Trash of the
    /// other computer, or is lost if that has no copy of it.
    OverwrittenByQueue,
    /// A file is deleted while its upload is left over from an earlier run. If the kernel still shows the old
    /// listing in the cycle after the upload, the entry is forgotten too early and the file comes back.
    LateAfterLeftover,
    /// After a crash the manifest does not know the last upload, so the next version can get the same date as that
    /// one, for example if the clock was set back. Computers that have the last one never notice the next one if it
    /// has the same size.
    SameDateAfterCrash,
    /// Decision of 2026-12-27: a file that was emptied on purpose comes back with its old content.
    EmptiedFile,
}

impl Known {
    const ALL: [Self; 10] = [
        Self::SameDateAfterCrash,
        Self::LateAfterLeftover,
        Self::OverwrittenByQueue,
        Self::OwnVersionAsConflict,
        Self::LostFileInMount,
        Self::SameSizeAndDate,
        Self::RefusedUpload,
        Self::EmptyLeftover,
        Self::UndatedUpload,
        Self::EmptiedFile,
    ];

    fn is_shown(self) -> bool {
        // Repaired on 2026-12-29, so they count like any other failure
        if matches!(self, Self::EmptyLeftover | Self::UndatedUpload) {
            return true;
        }
        static SHOWN: std::sync::LazyLock<Vec<Known>> = std::sync::LazyLock::new(|| {
            let wanted = std::env::var("AKSYNC_SIM_SHOW").unwrap_or_default();
            let is_wanted = |known: &Known| wanted == "all" || wanted == format!("{known:?}");
            Known::ALL.into_iter().filter(is_wanted).collect()
        });
        SHOWN.contains(&self)
    }
}

/// A broken promise
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Broken {
    /// 1. A content that no user has overwritten or deleted cannot be found anywhere.
    Lost,
    /// 1. A file has a content that nobody has written, for example half of one.
    Damaged,
    /// 2. The computers and the cloud do not have the same files after the quiet phase.
    Different,
    /// 2. An upload stays pending although everything works.
    StaysPending,
    /// 2. Everything is the same, but a problem is reported.
    StaysNotUpToDate,
    /// 2. "Up to date" although a file has never reached the cloud
    FalseUpToDate,
    /// 3. A deleted file is there again.
    CameBack,
    /// 3. A file is at a path where no user has put it.
    Unexpected,
    /// 4. Files are in a Trash that no user has deleted or replaced.
    TooMuchInTrash,
    /// The engine has panicked.
    Panic,
}

#[derive(Debug, Clone)]
struct Failure {
    broken: Broken,
    details: String,
}

/// So many files may be only in a Trash without a reason while something is going on. After the quiet phase it must
/// be none.
const MAX_UNEXPLAINED_IN_TRASH: usize = 2;

/// What the users have done
#[derive(Default)]
struct Ledger {
    /// Renamed files and folders: old and new path
    moves: Vec<(String, String)>,
    last_content: u64,
    /// Contents that must exist somewhere, and where they were written
    alive: BTreeMap<String, String>,
    /// All contents that were ever written
    written: BTreeSet<String>,
    /// When a content was put at a path
    placed: BTreeMap<(String, String), usize>,
    /// The computer on which it was put there
    placed_on: BTreeMap<(String, String), usize>,
    /// The computer whose user is active now
    active: usize,
    /// When a content was deleted at a path
    deleted: BTreeMap<(String, String), usize>,
    /// Paths of empty files
    empty: BTreeSet<String>,
    /// Deletions that may come back, because nobody can tell them apart from a lost upload or a lost record
    doubtful: BTreeSet<(String, String)>,
    /// Files that were deleted while the folder was not selected. Another file at such a path replaces them.
    freed: BTreeSet<(String, String)>,
    /// Contents that a known issue may have lost or moved to a Trash
    excused: BTreeSet<String>,
    now: usize,
}

impl Ledger {
    fn may_have_moved(&self, path: &str, content: &str) -> bool {
        let content = content.to_string();
        let mut paths = BTreeSet::from([path.to_string()]);
        for (from, to) in self.moves.iter().rev() {
            let earlier: Vec<_> = paths
                .iter()
                .filter(|path| is_at_or_below(path, to))
                .map(|path| format!("{from}{}", &path[to.len()..]))
                .collect();
            paths.extend(earlier);
        }
        let mut keys = paths.into_iter().map(|path| (path, content.clone()));
        keys.any(|key| self.placed.contains_key(&key))
    }

    fn new_content(&mut self, path: &str, size: u8, has_own_size: bool) -> String {
        if size == 0 {
            self.place(path, "");
            return String::new();
        }
        self.last_content += 1;
        let extra = if has_own_size { self.last_content } else { 0 };
        let width = usize::from(size) + extra as usize;
        let content = format!("{:0width$}", self.last_content);
        self.alive.insert(content.clone(), path.to_string());
        self.written.insert(content.clone());
        self.place(path, &content);
        content
    }

    fn place(&mut self, path: &str, content: &str) {
        if content.is_empty() {
            self.empty.insert(path.to_string());
            if !Known::EmptiedFile.is_shown() {
                // Others may still have an older version
                self.doubt_path(path);
            }
        }
        self.take_place(path);
        let key = (path.to_string(), content.to_string());
        let first = *self.placed_on.entry(key.clone()).or_insert(self.active);
        if first != self.active {
            // Two users have moved the same file to the same place. If one of them deletes it there, the other one
            // still has put it there.
            self.doubtful.insert(key);
        }
        self.now += 1;
        self.placed
            .insert((path.to_string(), content.to_string()), self.now);
    }

    /// Something new at this path replaces what was deleted there to save space.
    fn take_place(&mut self, path: &str) {
        let is_replaced =
            |(at, _): &(String, String)| is_at_or_below(at, path) || is_at_or_below(path, at);
        for (_, freed) in self.freed.extract_if(.., |file| is_replaced(file)) {
            self.alive.remove(&freed);
        }
    }

    /// Any version that was ever at this path may come back.
    fn doubt_path(&mut self, path: &str) {
        let known = self.placed.keys().filter(|(at, _)| at == path);
        self.doubtful.extend(known.cloned());
    }

    fn delete(&mut self, path: &str, content: &str) {
        self.now += 1;
        self.deleted
            .insert((path.to_string(), content.to_string()), self.now);
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The simulation
// ---------------------------------------------------------------------------------------------------------------

struct Machine {
    /// Holds everything of this computer
    base: PathBuf,
    local: PathBuf,
    /// Where the vault is mounted
    target: PathBuf,
    vault_root: PathBuf,
    manifest: PathBuf,
    mount: Arc<RawMount>,
    status: SyncStatusBoard,
    clock_error_secs: i32,
    is_selected: bool,
    is_disk_mounted: bool,
    /// The app waits for a connection before it starts.
    is_stopped: bool,
    /// The last cycle has crashed, so the manifest can be older than the files.
    has_crashed: bool,
}

/// How a cycle ends early
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Interruption {
    None,
    Cancel(usize),
    Crash(usize),
}

struct CrashNow;

struct Simulation<'a> {
    server: &'a Server,
    setup: Setup,
    base: PathBuf,
    machines: Vec<Machine>,
    ledger: Ledger,
    /// Text of everything that happens, if somebody wants to read it
    trace: Option<String>,
}

/// Forgets what the engine keeps in memory about a computer, as after a restart of the daemon.
fn forget_process_memory(base: &Path) {
    macro_rules! forget {
        ($($map:ident),*) => {
            $($map
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .retain(|path, _| !path.starts_with(base));)*
        };
    }
    forget!(
        REPORTED_BLOCKS,
        REPORTED_FOLDERS,
        NOT_SYNCED,
        SUSPICIOUS_FILES,
        OWN_COPIES,
        CHANGING_FILES
    );
}

fn collect_contents(dir: &Path, contents: &mut BTreeSet<String>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let entry = entry.unwrap();
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            collect_contents(&entry.path(), contents);
        } else if kind.is_file() {
            contents.insert(std::fs::read_to_string(entry.path()).unwrap());
        }
    }
}

impl<'a> Simulation<'a> {
    fn new(server: &'a Server, setup: Setup, trace: bool) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        CLOCK.set(Some(server.clock));
        server.clock.restart();
        let number = COUNTER.fetch_add(1, Ordering::Relaxed);
        let temp_dir = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let base = temp_dir.join(format!("aksync_sim_{}_{number}", std::process::id()));
        let mut cloud = Cloud {
            keeps_dates: setup.keeps_dates,
            has_slow_dates: setup.has_slow_dates,
            copies: setup.copies,
            ..Cloud::default()
        };
        cloud.put(VAULT_IDENTITY_FILE, IDENTITY.to_string(), FIRST_SECOND, 0);
        let scope = if setup.is_home { "home" } else { "custom" };
        let folder = like_encrypted("work");
        let mut rclones = Vec::new();
        let mut machines = Vec::new();
        for c in 0..setup.computers {
            let base = base.join(c.to_string());
            let target = base.join("vault");
            for dir in ["local", "mountpoint", "vault"] {
                std::fs::create_dir_all(base.join(dir)).unwrap();
            }
            let mut rclone = Rclone::new(target.clone(), base.join("cache"));
            rclone.poll(&cloud);
            rclones.push(rclone);
            machines.push(Machine {
                local: base.join("local"),
                vault_root: target.join(scope).join(&folder),
                manifest: if setup.is_home {
                    get_manifest_path(&target, &folder)
                } else {
                    get_custom_manifest_path(&target, &folder)
                },
                mount: Arc::new(fake_rc::mount_at(
                    &format!("{}/{c}", server.addr),
                    &target,
                    &base.join("cache"),
                )),
                target,
                base,
                status: SyncStatusBoard::default(),
                clock_error_secs: 0,
                is_selected: true,
                is_disk_mounted: true,
                is_stopped: false,
                has_crashed: false,
            });
        }
        *server.world.lock().unwrap_or_else(|e| e.into_inner()) = Some(World {
            clock: server.clock,
            cloud,
            rclones,
        });
        Self {
            server,
            setup,
            base,
            machines,
            ledger: Ledger::default(),
            trace: trace.then(String::new),
        }
    }

    fn world(&self) -> WorldGuard<'_> {
        WorldGuard(self.server.world.lock().unwrap_or_else(|e| e.into_inner()))
    }

    fn scope(&self) -> &'static str {
        if self.setup.is_home {
            "home"
        } else {
            "custom"
        }
    }

    fn note(&mut self, text: impl FnOnce(&Self) -> String) {
        if self.trace.is_some() {
            let text = text(self);
            let secs = self.server.clock.elapsed_ns() / SECOND;
            if let Some(trace) = &mut self.trace {
                let _ = writeln!(trace, "[{secs:>6} s] {text}"); // Writing to a string cannot fail
            }
        }
    }

    /// Path in the cloud of a file in the synced folder
    fn raw_path(&self, path: &str) -> String {
        format!("{}/{}/{path}", self.scope(), like_encrypted("work"))
    }

    /// Files of the synced folder on a computer
    fn local_files(&self, c: usize) -> BTreeMap<String, String> {
        let root = &self.machines[c].local;
        let files = scan_tree(root, true).unwrap().files;
        files
            .into_keys()
            .map(|path| {
                let content = std::fs::read_to_string(root.join(&path)).unwrap();
                (path, content)
            })
            .collect()
    }

    fn cloud_files(&self) -> BTreeMap<String, String> {
        let prefix = self.raw_path("");
        let world = self.world();
        let files = world.cloud.files.iter();
        files
            .filter(|(path, _)| !is_metadata(path))
            .filter_map(|(path, file)| {
                let path = path.strip_prefix(&prefix)?;
                Some((path.to_string(), file.content.clone()))
            })
            .collect()
    }

    fn entries(&self, c: usize) -> BTreeMap<String, ManifestEntry> {
        load_manifest(&self.machines[c].manifest).files
    }

    fn place(&self, c: usize, at: Place) -> Option<String> {
        if let Some(path) = PATHS.get(at) {
            return Some(like_encrypted(path));
        }
        let files: Vec<String> = self.local_files(c).into_keys().collect();
        (!files.is_empty()).then(|| files[(at - PATHS.len()) % files.len()].clone())
    }

    // --- What users do --------------------------------------------------------------------------------------

    fn write(&mut self, c: usize, path: &str, size: u8) {
        let file = self.machines[c].local.join(path);
        let parent = file.parent().unwrap();
        // Something else is in the way
        if std::fs::create_dir_all(parent).is_err()
            || std::fs::symlink_metadata(&file).is_ok_and(|meta| !meta.is_file())
        {
            return;
        }
        if !Known::SameSizeAndDate.is_shown() {
            // Also if the clocks differ by one second
            self.wait(2 * DATE_TOLERANCE_SECS as i64 + 2);
        }
        if let Ok(old) = std::fs::read_to_string(&file) {
            self.ledger.alive.remove(&old);
            self.ledger.delete(path, &old);
        }
        let has_own_size = self.machines[c].has_crashed && !Known::SameDateAfterCrash.is_shown();
        let content = self.ledger.new_content(path, size, has_own_size);
        if self.ledger.last_content % 2 == 0 {
            // Many programs replace the file instead of writing into it
            let _ = std::fs::remove_file(&file); // Missing if it is new
        }
        std::fs::write(&file, &content).unwrap();
        // Every write has a date of its own
        let clock = self.server.clock;
        let secs = clock.true_secs() + i64::from(self.machines[c].clock_error_secs);
        let date = std::time::UNIX_EPOCH
            + Duration::from_secs(secs.unsigned_abs())
            + Duration::from_micros(self.ledger.now as u64);
        File::open(&file).unwrap().set_modified(date).unwrap();
    }

    /// Records that a user has deleted a file.
    fn note_deletion(&mut self, c: usize, path: &str, content: &str) {
        if !self.machines[c].is_selected {
            // To save space. What is in the cloud stays there.
            let world = self.world();
            let is_in_cloud = world.cloud.files.values().any(|f| f.content == content);
            drop(world);
            if is_in_cloud {
                let freed = (path.to_string(), content.to_string());
                self.ledger.freed.insert(freed);
                return;
            }
        }
        self.ledger.alive.remove(content);
        self.ledger.delete(path, content);
        self.note_doubt(c, path, content);
    }

    /// Everything that is missing when a folder is selected again, or is another one than before, is downloaded,
    /// also what was deleted shortly before.
    fn note_doubt_of_folder(&mut self) {
        let deleted: Vec<_> = self.ledger.deleted.keys().cloned().collect();
        self.ledger.doubtful.extend(deleted);
    }

    /// Finds deletions that the engine cannot recognize for sure:
    /// - this computer has crashed before it could record that it has the file, or
    /// - the computer that has uploaded the file does not know yet whether it has arrived.
    fn note_doubt(&mut self, c: usize, path: &str, content: &str) {
        let entries = self.entries(c);
        // Before the first cycle after a selection, a missing file is no deletion
        let selection = read_selection_mark(&self.machines[c].manifest).unwrap();
        let is_unrecorded =
            !entries.contains_key(path) || self.machines[c].has_crashed || selection.is_some();
        let is_undated = entries
            .get(path)
            .is_some_and(|entry| entry.pending.is_some())
            && !self.setup.keeps_dates
            && !Known::UndatedUpload.is_shown();
        let is_unconfirmed = (0..self.machines.len()).any(|other| {
            let entries = self.entries(other);
            let entry = entries.get(path);
            other != c
                && self.local_files(other).get(path).map(String::as_str) == Some(content)
                && (entry.is_none() || entry.is_some_and(ManifestEntry::is_only_known_here))
        });
        if is_unrecorded || is_undated || is_unconfirmed {
            self.ledger.doubt_path(path);
        }
    }

    /// Returns the files at or below a path.
    fn files_at(&self, c: usize, path: &str) -> Vec<(String, String)> {
        let files = self.local_files(c).into_iter();
        files
            .filter(|(file, _)| is_at_or_below(file, path))
            .collect()
    }

    fn remove(&self, c: usize, path: &str) {
        let path = self.machines[c].local.join(path);
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_dir() => std::fs::remove_dir_all(path).unwrap(),
            Ok(_) => std::fs::remove_file(path).unwrap(),
            Err(_) => {}
        }
    }

    fn delete(&mut self, c: usize, path: &str) {
        for (file, content) in self.files_at(c, path) {
            self.note_deletion(c, &file, &content);
        }
        self.remove(c, path);
    }

    fn rename(&mut self, c: usize, from: &str, to: &str) {
        let root = self.machines[c].local.clone();
        let (source, dest) = (root.join(from), root.join(to));
        let is_dir = source.is_dir();
        if std::fs::symlink_metadata(&source).is_err()
            || is_at_or_below(to, from)
            || is_at_or_below(from, to)
            || dest.is_dir()
            || is_dir && std::fs::symlink_metadata(&dest).is_ok()
            || std::fs::create_dir_all(dest.parent().unwrap()).is_err()
        {
            return;
        }
        for (file, content) in self.files_at(c, to) {
            self.ledger.alive.remove(&content);
            self.ledger.delete(&file, &content);
        }
        let moved = self.files_at(c, from);
        std::fs::rename(&source, &dest).unwrap();
        self.ledger.moves.push((from.to_string(), to.to_string()));
        // Also for an empty folder
        self.ledger.take_place(to);
        for (file, content) in moved {
            let is_alive = self.ledger.alive.contains_key(&content);
            self.note_deletion(c, &file, &content);
            let new_path = format!("{to}{}", &file[from.len()..]);
            self.ledger.place(&new_path, &content);
            if is_alive {
                self.ledger.alive.insert(content, new_path);
            }
        }
    }

    fn change_type(&mut self, c: usize, path: &str) {
        let local = self.machines[c].local.join(path);
        let Ok(meta) = std::fs::symlink_metadata(&local) else {
            return;
        };
        self.delete(c, path);
        if meta.is_dir() {
            self.write(c, path, 8);
        } else {
            self.write(c, &like_encrypted(&format!("{path}/inside")), 8);
        }
    }

    fn symlink(&mut self, c: usize, path: &str) {
        let file = self.machines[c].local.join(path);
        if let Ok(content) = std::fs::read_to_string(&file) {
            // The user has it somewhere else now
            self.ledger.alive.remove(&content);
            std::fs::remove_file(&file).unwrap();
            std::os::unix::fs::symlink("elsewhere", &file).unwrap();
        }
    }

    fn remove_symlinks(&mut self, c: usize) {
        let skipped = scan_tree(&self.machines[c].local, true).unwrap().skipped;
        for path in skipped.keys() {
            // Whether the file that was there before counts as deleted is up to the engine
            self.ledger.doubt_path(path);
            self.remove(c, path);
        }
    }

    // --- What happens to the computers ----------------------------------------------------------------------

    /// Runs one sync cycle, like `execute_home_sync_inner`. Returns false if it did not reach its end.
    fn cycle(&mut self, c: usize, interruption: Interruption) -> Result<bool, Failure> {
        let scope = self.scope();
        {
            let mut world = self.world();
            let World { cloud, rclones, .. } = &mut *world;
            rclones[c].expire_cache(cloud, self.server.clock.elapsed_ns());
            rclones[c].list_folders(cloud);
        }
        let machine = &self.machines[c];
        let recorded = self.entries(c).into_keys();
        let known: BTreeSet<String> = recorded
            .chain(self.local_files(c).into_keys())
            .map(|path| self.raw_path(&path))
            .collect();
        let error = i64::from(machine.clock_error_secs) * SECOND;
        self.server
            .clock
            .wall_error_ns
            .store(error, Ordering::SeqCst);

        let steps = Cell::new(0);
        // What a crash after the last check would leave behind
        let last_manifest = RefCell::new(None);
        let abort_check = || {
            steps.set(steps.get() + 1);
            match interruption {
                Interruption::Cancel(step) if steps.get() >= step => Err("cancelled".to_string()),
                Interruption::Crash(step) => {
                    *last_manifest.borrow_mut() = Some(std::fs::read(&machine.manifest).ok());
                    if steps.get() >= step {
                        // Without the message of `panic!`
                        std::panic::resume_unwind(Box::new(CrashNow));
                    }
                    Ok(())
                }
                Interruption::Cancel(_) | Interruption::None => Ok(()),
            }
        };
        let mut points = mount_points(&["/"]);
        if self.setup.is_on_disk && machine.is_disk_mounted {
            points.0.insert(machine.local.clone());
        }

        let runtime = self.server.runtime.handle();
        let run = || -> Result<bool, String> {
            let look = runtime.block_on(machine.mount.look());
            let unreadable = self.world().rclones[c].unreadable();
            let paths = unreadable.iter().map(|path| machine.target.join(path));
            let paths: Vec<PathBuf> = paths.collect();
            let dirs = paths.iter().filter_map(|path| path.parent());
            set_undecryptable_dirs(&dirs.map(Path::to_path_buf).collect::<Vec<_>>());
            UNLISTED.set(paths.into_iter().map(|path| (path.clone(), path)).collect());
            abort_check()?;
            let view = MountView::new(&machine.mount, &look, &machine.target);
            let space = DiskSpace::new(None);
            let folder_id = like_encrypted("work");
            let folder = FolderKey::new(scope, &folder_id);
            let results = RefCell::new(CycleResults {
                planned: BTreeSet::from([folder.clone()]),
                ..CycleResults::default()
            });
            let mut cycle = SyncCycle {
                own: &OwnSettings::default(),
                keeps_versions: true,
                transfers: SyncStatusBoard::default().transfers().reporter(),
                upload_only: &BTreeSet::new(),
                target_vault_path: &machine.target,
                sync_hidden: false,
                expected_vault_dev: None,
                max_delete_threshold: 100,
                mount: &view,
                cloud: Some(CloudQuestions::new(
                    Arc::clone(&machine.mount),
                    runtime.clone(),
                )),
                vault_parents: VaultParents::default(),
                space: &space,
                read_mounts: &|| Ok(points.clone()),
                abort_check: &abort_check,
                first_folder_error: None,
                results: &results,
            };
            if let Some(cloud) = cycle.cloud.as_mut() {
                cloud.has_refresh_failed = look.has_refresh_failed;
                if look.is_retrying {
                    cloud.probe();
                }
            }
            cycle.note_cloud_state();
            let ended = (|| {
                let load = || load_manifest(&machine.manifest);
                if !cycle.is_vault_folder_usable(&folder, &machine.vault_root, load)? {
                    return Ok(());
                }
                std::fs::create_dir_all(&machine.vault_root).unwrap();
                let loaded = load_manifest(&machine.manifest);
                cycle.sync_folder(
                    &machine.local,
                    &machine.vault_root,
                    scope,
                    &folder_id,
                    &machine.manifest,
                    &loaded,
                )
            })();
            let is_finished = cycle.first_folder_error.is_none()
                && matches!(
                    results.borrow().outcomes.get(&folder),
                    Some(FolderOutcome::Finished(_))
                );
            let error = cycle.first_folder_error.take();
            let generation = machine.status.generation();
            let now_secs = current_unix_secs();
            machine
                .status
                .publish(generation, results.into_inner(), now_secs);
            ended?;
            error.map_or(Ok(is_finished), Err)
        };
        let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(run));
        self.server.clock.wall_error_ns.store(0, Ordering::SeqCst);
        if let (Interruption::Crash(_), Some(saved)) = (interruption, last_manifest.take()) {
            match saved {
                Some(saved) => std::fs::write(&machine.manifest, saved).unwrap(),
                None => {
                    let _ = std::fs::remove_file(&machine.manifest); // There may be none
                }
            }
        }
        UNLISTED.set(Default::default());
        set_undecryptable_dirs(&[]);
        {
            let mut world = self.world();
            world.notice_changes(c);
            let now_ns = world.clock.elapsed_ns();
            // mycloud-fuse writes a missing file with a long name again if somebody looks for the name. The engine
            // looks for everything that it knows from here and does not find.
            let rclone = &mut world.rclones[c];
            for path in rclone.unreadable() {
                if matches!(ended, Ok(Ok(true))) && known.contains(&path) {
                    rclone.write_metadata(&path, false, now_ns);
                }
            }
        }
        let result = match ended {
            Ok(result) => result,
            Err(panic) if panic.is::<CrashNow>() => Err("crashed".to_string()),
            Err(panic) => {
                let text = panic
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| panic.downcast_ref::<&str>().map(|text| text.to_string()));
                return Err(Failure {
                    broken: Broken::Panic,
                    details: text.unwrap_or_default(),
                });
            }
        };
        if let Err(e) = &result {
            let text = format!("    cycle of {c} ended early: {e}");
            self.note(|_| text);
        }
        let is_finished = result == Ok(true);
        if matches!(interruption, Interruption::Crash(_)) {
            self.machines[c].has_crashed = true;
            // Files that were downloaded just before are new to it, or look like edited ones
            let entries = self.entries(c);
            for path in self.local_files(c).into_keys() {
                let state = current_file_state(&self.machines[c].local.join(&path)).unwrap();
                let is_recorded = entries
                    .get(&path)
                    .zip(state)
                    .is_some_and(|(entry, state)| entry.is_local_unchanged(&state));
                if !is_recorded {
                    self.ledger.doubt_path(&path);
                }
            }
        } else if is_finished && self.is_up_to_date(c) {
            self.machines[c].has_crashed = false;
        }
        if is_finished {
            self.check_status(c)?;
        }
        Ok(is_finished)
    }

    fn restart(&mut self, c: usize, clean: bool, has_cache: bool, looks_empty: bool) {
        let clock = self.server.clock;
        if clean && !self.machines[c].is_stopped {
            // rclone has some seconds to finish its uploads, and then the cloud is asked about them
            let is_offline = {
                let mut world = self.world();
                let World { cloud, rclones, .. } = &mut *world;
                let (now_ns, date) = (clock.elapsed_ns() + SECOND, clock.true_secs());
                rclones[c].upload(cloud, now_ns, date, |index| index < 8);
                rclones[c].is_offline
            };
            clock.skip(1);
            if !is_offline {
                let machine = &self.machines[c];
                let limit = tokio::time::Instant::now() + Duration::from_secs(4);
                let last_look = confirm_uploads_before_stop(&machine.mount, &machine.target, limit);
                self.server.runtime.block_on(last_look);
            }
        }
        if !self.setup.keeps_dates && !Known::UndatedUpload.is_shown() {
            for (path, entry) in self.entries(c) {
                if entry.pending.is_some() {
                    self.ledger.doubt_path(&path);
                }
            }
        }
        if !has_cache {
            self.note_lost_uploads(c, false);
        }
        let mut world = self.world();
        let World { cloud, rclones, .. } = &mut *world;
        let is_offline = rclones[c].is_offline;
        // Without a connection the vault is mounted later; the uploads that are left wait meanwhile
        if !is_offline || !has_cache {
            rclones[c].restart(cloud, has_cache, looks_empty, clock.true_secs());
        }
        drop(world);
        let machine = &mut self.machines[c];
        machine.is_stopped = is_offline;
        machine.mount = Arc::new(fake_rc::mount_at(
            &format!("{}/{c}", self.server.addr),
            &machine.target,
            &machine.base.join("cache"),
        ));
        machine.status = SyncStatusBoard::default();
        forget_process_memory(&machine.base);
    }

    /// Uploads are lost with the cache of rclone. They must never have been the only copy of a content.
    fn note_lost_uploads(&mut self, c: usize, is_running: bool) {
        // Repaired for a restart with a cloud that keeps dates. If the cache is deleted while rclone runs, a file that
        // is deleted then can come back.
        let is_repaired = self.setup.keeps_dates && !is_running;
        if !is_repaired && !Known::OwnVersionAsConflict.is_shown() {
            for (path, entry) in self.entries(c) {
                if entry.is_only_known_here() {
                    self.ledger.doubt_path(&path);
                }
            }
        }
        self.note(|simulation| {
            let world = simulation.world();
            let now_ns = simulation.server.clock.elapsed_ns();
            let queue = world.rclones[c].queue(now_ns);
            let names: Vec<String> = queue.into_iter().map(|(name, _, _)| name).collect();
            format!("    lost with the cache: {names:?}")
        });
    }

    fn set_disk(&mut self, c: usize, is_mounted: bool) {
        let machine = &mut self.machines[c];
        if !self.setup.is_on_disk || machine.is_disk_mounted == is_mounted {
            return;
        }
        let (hidden, shown) = if is_mounted {
            ("mountpoint", "disk")
        } else {
            ("disk", "mountpoint")
        };
        // What is written into the mount point is hidden when the disk is back, and the other way round
        collect_contents(&machine.local, &mut self.ledger.excused);
        std::fs::rename(&machine.local, machine.base.join(hidden)).unwrap();
        std::fs::rename(machine.base.join(shown), &machine.local).unwrap();
        machine.is_disk_mounted = is_mounted;
        self.note_doubt_of_folder();
    }

    fn select(&mut self, c: usize) {
        let machine = &mut self.machines[c];
        if !machine.is_selected {
            mark_selected_again(&machine.manifest).unwrap();
            machine.is_selected = true;
            self.note_doubt_of_folder();
        }
    }

    fn go_online(&mut self, c: usize) {
        self.world().rclones[c].is_offline = false;
        if self.machines[c].is_stopped {
            self.restart(c, false, true, false);
        }
    }

    fn sync(&mut self, c: usize, fault: Fault, is_kernel_late: bool) -> Result<(), Failure> {
        let machine = &self.machines[c];
        if !machine.is_selected || machine.is_stopped {
            return Ok(());
        }
        {
            let mut world = self.world();
            let rclone = &mut world.rclones[c];
            rclone.fault = fault;
            rclone.answers = 0;
            rclone.is_kernel_late = is_kernel_late;
        }
        if is_kernel_late && !Known::LateAfterLeftover.is_shown() {
            let prefix = self.raw_path("");
            let world = self.world();
            let nodes = world.rclones[c].nodes.iter();
            let finished: Vec<String> = nodes
                .filter(|(_, node)| node.state == State::Clean { version: 0 })
                .filter_map(|(path, _)| path.strip_prefix(&prefix).map(str::to_string))
                .collect();
            drop(world);
            for path in finished {
                self.ledger.doubt_path(&path);
            }
        }
        let ended = self.cycle(c, Interruption::None);
        let mut world = self.world();
        world.rclones[c].fault = Fault::None;
        world.rclones[c].is_kernel_late = false;
        drop(world);
        ended.map(|_| ())
    }

    fn upload(&mut self, c: usize, picked: u16) {
        let clock = self.server.clock;
        let mut world = self.world();
        let World { cloud, rclones, .. } = &mut *world;
        let (now_ns, date) = (clock.elapsed_ns(), clock.true_secs());
        rclones[c].upload(cloud, now_ns, date, |index| picked >> (index % 16) & 1 == 1);
    }

    fn poll(&mut self, c: usize) {
        let mut world = self.world();
        let World { cloud, rclones, .. } = &mut *world;
        if !rclones[c].is_offline {
            rclones[c].poll(cloud);
        }
    }

    fn wait(&mut self, secs: i64) {
        self.server.clock.skip(secs);
        if secs >= 5 {
            let mut world = self.world();
            let World { cloud, rclones, .. } = &mut *world;
            for rclone in rclones.iter_mut().filter(|r| !r.late.is_empty()) {
                rclone.show_late(cloud);
            }
        }
    }

    /// Lets everybody sync without any disturbance until nothing changes any more. Returns what is still wrong.
    fn settle(&mut self) -> Result<Option<Failure>, Failure> {
        for c in 0..self.machines.len() {
            self.go_online(c);
            self.set_disk(c, true);
            self.select(c);
            self.remove_symlinks(c);
        }
        let mut last = None;
        let mut calm_rounds = 0;
        let mut blocked_rounds = 0;
        // Two minutes per round: files that look empty are replaced after 15 minutes without a gap of more than
        // five, and a directory with a problem gets its next turn after five
        for round in 0..MAX_QUIET_ROUNDS {
            for c in 0..self.machines.len() {
                self.wait(30);
                self.poll(c);
                self.sync(c, Fault::None, false)?;
                self.wait(6);
                self.upload(c, u16::MAX);
            }
            self.wait(60);
            last = self.find_difference();
            if last.as_ref().is_some_and(|f| f.broken == Broken::Different) {
                blocked_rounds += 1;
                // Two rounds for the engine to find out and to report it
                if blocked_rounds % 3 == 0 {
                    self.resolve_type_conflicts()?;
                }
            }
            if last.is_some() && round == 12 && !Known::LostFileInMount.is_shown() {
                self.restart_those_with_lost_files();
            }
            calm_rounds = if last.is_none() { calm_rounds + 1 } else { 0 };
            if calm_rounds == 2 {
                break;
            }
        }
        Ok(last)
    }

    fn restart_those_with_lost_files(&mut self) {
        for c in 0..self.machines.len() {
            let world = self.world();
            let mut nodes = world.rclones[c].nodes.values();
            let has_lost_files = nodes.any(|node| node.state == State::Phantom);
            drop(world);
            if has_lost_files {
                self.note(|_| format!("    user of {c} starts the app again"));
                self.restart(c, true, true, false);
            }
        }
    }

    /// The engine leaves it to the user if one computer has a file where another one has a folder. The user moves
    /// the local one away, but must have been told about it.
    fn resolve_type_conflicts(&mut self) -> Result<(), Failure> {
        let in_cloud = self.cloud_files();
        for c in 0..self.machines.len() {
            let here = self.local_files(c);
            let is_blocked = |path: &&String| {
                let mut others = in_cloud.keys();
                let mut dirs = ancestors_of(path);
                others.any(|other| other != *path && is_at_or_below(other, path))
                    || dirs.any(|dir| in_cloud.contains_key(dir))
            };
            let Some(path) = here.keys().find(is_blocked).cloned() else {
                continue;
            };
            let is_tolerated = here[&path].is_empty() && !Known::EmptyLeftover.is_shown();
            if self.is_up_to_date(c) && !is_tolerated {
                return Err(Failure {
                    broken: Broken::FalseUpToDate,
                    details: format!(
                        "computer {c} is up to date, but {path:?} is a folder on one side"
                    ),
                });
            }
            let top = ancestors_of(&path).find(|dir| in_cloud.contains_key(*dir));
            let top = top.unwrap_or(&path).to_string();
            let free = like_encrypted(&format!("moved{}", self.ledger.now));
            self.note(|_| format!("    user of {c} moves {top:?} to {free:?}"));
            self.ledger.active = c;
            self.rename(c, &top, &free);
        }
        Ok(())
    }

    fn run(&mut self, event: Event) -> Result<(), Failure> {
        match event {
            Event::Write { c, .. } | Event::Rename { c, .. } | Event::ChangeType { c, .. } => {
                self.ledger.active = c;
            }
            _ => {}
        }
        self.note(|_| format!("{event:?}"));
        match event {
            Event::Write { c, at, size } => {
                if let Some(path) = self.place(c, at) {
                    self.write(c, &path, size);
                }
            }
            Event::Delete { c, at } => {
                if let Some(path) = self.place(c, at) {
                    self.delete(c, &path);
                }
            }
            Event::Rename { c, from, to } => {
                if let (Some(from), Some(to)) = (self.place(c, from), self.place(c, to)) {
                    self.rename(c, &from, &to);
                }
            }
            Event::ChangeType { c, at } => {
                if let Some(path) = self.place(c, at) {
                    self.change_type(c, &path);
                }
            }
            Event::Symlink { c, at } => {
                if let Some(path) = self.place(c, at) {
                    self.symlink(c, &path);
                }
            }
            Event::Sync {
                c,
                fault,
                kernel_late,
            } => self.sync(c, fault, kernel_late)?,
            Event::Cancel { c, step } => {
                if self.machines[c].is_selected && !self.machines[c].is_stopped {
                    self.cycle(c, Interruption::Cancel(step.into()))?;
                }
            }
            Event::Crash {
                c,
                step,
                has_cache,
                looks_empty,
            } => {
                if self.machines[c].is_selected && !self.machines[c].is_stopped {
                    self.cycle(c, Interruption::Crash(step.into()))?;
                }
                self.restart(c, false, has_cache, looks_empty);
            }
            Event::Restart {
                c,
                clean,
                has_cache,
                looks_empty,
            } => self.restart(c, clean, has_cache, looks_empty),
            Event::LoseCache { c } => {
                self.note_lost_uploads(c, true);
                self.world().rclones[c].lose_cache();
            }
            Event::Offline { c } => self.world().rclones[c].is_offline = true,
            Event::Online { c } => self.go_online(c),
            Event::Upload { c, picked } => self.upload(c, picked),
            Event::RefuseUploads { c } => {
                let mut world = self.world();
                for node in world.rclones[c].nodes.values_mut() {
                    Rclone::count_failure(&mut node.state);
                }
            }
            Event::Poll { c } => self.poll(c),
            Event::Unmount { c } => self.set_disk(c, false),
            Event::Mount { c } => self.set_disk(c, true),
            Event::Deselect { c } => self.machines[c].is_selected = false,
            Event::Select { c } => self.select(c),
            Event::SetClock { c, error_secs } => self.machines[c].clock_error_secs = error_secs,
            Event::Wait { secs } => self.wait(secs.into()),
            Event::Settle => {
                if let Some(failure) = self.settle()?.filter(|_| !self.is_known_difference()) {
                    return Err(failure);
                }
            }
        }
        let is_harmless = matches!(
            event,
            Event::Write { .. }
                | Event::Delete { .. }
                | Event::Rename { .. }
                | Event::Offline { .. }
                | Event::Wait { .. }
                | Event::SetClock { .. }
                | Event::Deselect { .. }
        );
        self.note(Self::describe);
        if is_harmless {
            Ok(())
        } else {
            self.check_contents()
        }
    }

    // --- Whether the promises are kept ----------------------------------------------------------------------

    /// Everything that a user can reach on one computer besides the vault
    fn reachable_on(&self, c: usize) -> BTreeSet<String> {
        let mut contents = BTreeSet::new();
        let base = &self.machines[c].base;
        for dir in [
            "local",
            "disk",
            "mountpoint",
            "sync_state/test_local_trash/files",
        ] {
            collect_contents(&base.join(dir), &mut contents);
        }
        contents
    }

    fn check_contents(&mut self) -> Result<(), Failure> {
        if !Known::OverwrittenByQueue.is_shown() {
            let overwritten = self.world().cloud.overwritten.clone();
            self.ledger.excused.extend(overwritten);
        }
        let mut found = BTreeSet::new();
        for c in 0..self.machines.len() {
            found.extend(self.reachable_on(c));
        }
        let world = self.world();
        found.extend(
            world
                .cloud
                .files
                .iter()
                .filter(|(path, _)| !is_metadata(path))
                .map(|(_, file)| file.content.clone()),
        );
        for (path, node) in world.rclones.iter().flat_map(|rclone| &rclone.nodes) {
            if is_metadata(path) {
                continue;
            }
            match &node.state {
                State::Dirty { .. } => found.extend(node.shown.iter().map(|s| s.0.clone())),
                State::Leftover { content, .. } => {
                    found.insert(content.clone());
                }
                State::Clean { .. } | State::Phantom => {}
            }
        }
        drop(world);
        let written = &self.ledger.written;
        if let Some(content) = found
            .iter()
            .find(|c| !c.is_empty() && !written.contains(*c))
        {
            return Err(Failure {
                broken: Broken::Damaged,
                details: format!("nobody has written {content:?}"),
            });
        }
        for (content, path) in &self.ledger.alive {
            if !found.contains(content) && !self.ledger.excused.contains(content) {
                return Err(Failure {
                    broken: Broken::Lost,
                    details: format!("{content:?} from {path:?} is nowhere"),
                });
            }
        }
        self.check_trash(MAX_UNEXPLAINED_IN_TRASH)
    }

    /// Counts what is only in a Trash although no user has deleted or replaced it.
    fn check_trash(&self, limit: usize) -> Result<(), Failure> {
        let mut in_trash = BTreeSet::new();
        for machine in &self.machines {
            let trash = machine.base.join("sync_state/test_local_trash/files");
            collect_contents(&trash, &mut in_trash);
        }
        let world = self.world();
        let files = world.cloud.files.iter();
        in_trash.extend(
            files
                .filter(|(path, _)| path.starts_with("Trash/") && !is_metadata(path))
                .map(|(_, file)| file.content.clone()),
        );
        drop(world);
        let alive = &self.ledger.alive;
        let excused = &self.ledger.excused;
        in_trash.retain(|content| alive.contains_key(content) && !excused.contains(content));
        // The old place of a file that was moved counts as deleted
        for (_, content) in self.ledger.deleted.keys() {
            in_trash.remove(content);
        }
        // Only a backup: the content is still in the folder, for example as a conflict copy
        for content in self.cloud_files().values() {
            in_trash.remove(content);
        }
        if in_trash.len() > limit {
            return Err(Failure {
                broken: Broken::TooMuchInTrash,
                details: format!("nobody has deleted {in_trash:?}"),
            });
        }
        Ok(())
    }

    fn is_up_to_date(&self, c: usize) -> bool {
        let summary = self.machines[c].status.summary();
        (summary.pending_files, summary.problems) == (0, 0) && !summary.cloud_unreachable
    }

    /// Right after a complete cycle: is "up to date" true?
    fn check_status(&self, c: usize) -> Result<(), Failure> {
        if !self.is_up_to_date(c) {
            return Ok(());
        }
        let files = self.local_files(c);
        let world = self.world();
        for (path, content) in files {
            if content.is_empty() && !Known::EmptyLeftover.is_shown() {
                continue;
            }
            if !world.cloud.known_contents.contains(&content) {
                return Err(Failure {
                    broken: Broken::FalseUpToDate,
                    details: format!(
                        "computer {c} is up to date, but {path:?} with {content:?} has never reached the cloud"
                    ),
                });
            }
        }
        Ok(())
    }

    /// What keeps the computers and the cloud from being the same
    fn find_difference(&self) -> Option<Failure> {
        let in_cloud = self.cloud_files();
        for c in 0..self.machines.len() {
            let here = self.local_files(c);
            if here != in_cloud {
                return Some(Failure {
                    broken: Broken::Different,
                    details: format!("computer {c} has {here:?}, the cloud has {in_cloud:?}"),
                });
            }
        }
        for c in 0..self.machines.len() {
            let entries = self.entries(c);
            let mut pending = entries.iter().filter(|(_, entry)| entry.pending.is_some());
            if let Some((path, entry)) = pending.next() {
                return Some(Failure {
                    broken: Broken::StaysPending,
                    details: format!("computer {c}: {path:?} {entry:?}"),
                });
            }
            if !self.is_up_to_date(c) {
                let details = self.machines[c].status.details();
                return Some(Failure {
                    broken: Broken::StaysNotUpToDate,
                    details: format!("computer {c}: {details:?}"),
                });
            }
        }
        None
    }

    /// Returns true if only a known issue is left after the quiet phase.
    fn is_known_difference(&self) -> bool {
        let world = self.world();
        let refused = |rclone: &Rclone| {
            let mut nodes = rclone.nodes.values();
            nodes.any(|node| {
                matches!(
                    node.state,
                    State::Leftover { tries: 1.., .. } | State::Dirty { tries: 1.., .. }
                )
            })
        };
        let has_refused = world.rclones.iter().any(refused);
        drop(world);
        if has_refused && !Known::RefusedUpload.is_shown() {
            return true;
        }
        let without_empty = |mut files: BTreeMap<String, String>| {
            files.retain(|_, content| !content.is_empty());
            files
        };
        let in_cloud = without_empty(self.cloud_files());
        let mut computers = 0..self.machines.len();
        let has_empty_difference = (0..self.machines.len())
            .any(|c| self.local_files(c) != self.cloud_files())
            && computers.all(|c| without_empty(self.local_files(c)) == in_cloud);
        has_empty_difference && !Known::EmptyLeftover.is_shown()
    }

    /// After the quiet phase: is there anything that should not be there?
    fn check_paths(&self) -> Result<(), Failure> {
        for (path, content) in self.cloud_files() {
            if is_conflict_file(&path) {
                continue;
            }
            let key = (path.clone(), content.clone());
            let placed = self.ledger.placed.get(&key);
            let is_known = match &*content {
                "" => self.ledger.empty.contains(&path),
                // An edit can meet the folder at the place to which another computer has renamed it
                _ => placed.is_some() || self.ledger.may_have_moved(&path, &content),
            };
            if !is_known {
                return Err(Failure {
                    broken: Broken::Unexpected,
                    details: format!("nobody has put {content:?} at {path:?}"),
                });
            }
            let deleted = self.ledger.deleted.get(&key);
            if !content.is_empty() && deleted > placed && !self.ledger.doubtful.contains(&key) {
                return Err(Failure {
                    broken: Broken::CameBack,
                    details: format!("{path:?} with {content:?} was deleted"),
                });
            }
        }
        Ok(())
    }

    /// The state of all computers for a person
    fn describe(&self) -> String {
        let mut text = String::new();
        for c in 0..self.machines.len() {
            let pending: Vec<String> = self
                .entries(c)
                .into_iter()
                .filter_map(|(path, entry)| Some((path, entry.pending?)))
                .map(|(path, pending)| format!("{path} ({:?})", pending.origin))
                .collect();
            let world = self.world();
            let nodes: Vec<String> = world.rclones[c]
                .nodes
                .iter()
                .filter(|(path, _)| !is_metadata(path))
                .map(|(path, node)| {
                    let shown = node.shown.as_ref().map(|shown| &shown.0);
                    let state = match node.state {
                        State::Clean { .. } => "",
                        State::Dirty { .. } => " dirty",
                        State::Leftover { .. } => " leftover",
                        State::Phantom => " phantom",
                    };
                    format!("{path}={shown:?}{state}")
                })
                .collect();
            drop(world);
            let _ = write!(
                text,
                "\n      {c}: local {:?}\n         mount {nodes:?}\n         pending {pending:?}",
                self.local_files(c)
            ); // Writing to a string cannot fail
        }
        let world = self.world();
        let cloud: Vec<String> = world
            .cloud
            .files
            .iter()
            .filter(|(path, _)| !is_metadata(path))
            .map(|(path, file)| format!("{path}={:?}", file.content))
            .collect();
        let _ = write!(text, "\n      cloud {cloud:?}"); // As above
        text
    }
}

/// The lock on the world of the running simulation
struct WorldGuard<'a>(MutexGuard<'a, Option<World>>);

impl std::ops::Deref for WorldGuard<'_> {
    type Target = World;

    fn deref(&self) -> &World {
        self.0.as_ref().expect("a simulation is running")
    }
}

impl std::ops::DerefMut for WorldGuard<'_> {
    fn deref_mut(&mut self) -> &mut World {
        self.0.as_mut().expect("a simulation is running")
    }
}

impl Drop for Simulation<'_> {
    fn drop(&mut self) {
        *self.server.world.lock().unwrap_or_else(|e| e.into_inner()) = None;
        forget_process_memory(&self.base);
        WITHOUT_IDENTITY
            .lock()
            .unwrap()
            .retain(|dir| !dir.starts_with(&self.base));
        set_undecryptable_dirs(&[]);
        let _ = std::fs::remove_dir_all(&self.base); // Only a temporary directory
        CLOCK.set(None);
    }
}

/// More than half an hour, so that everything that waits for a time gets its turn
const MAX_QUIET_ROUNDS: usize = 24;

/// Runs a scenario and the quiet phase after it. Returns the first broken promise, and what has happened if
/// `trace` is set.
fn simulate(server: &Server, scenario: &Scenario, trace: bool) -> (Option<Failure>, String) {
    let mut simulation = Simulation::new(server, scenario.setup, trace);
    let result = (|| {
        for event in &scenario.events {
            simulation.run(*event)?;
        }
        simulation.note(|_| "quiet phase".to_string());
        let difference = simulation.settle()?;
        simulation.note(Simulation::describe);
        simulation.check_contents()?;
        match difference {
            Some(_) if simulation.is_known_difference() => Ok(()),
            Some(difference) => Err(difference),
            None => simulation
                .check_trash(0)
                .and_then(|()| simulation.check_paths()),
        }
    })();
    let trace = simulation.trace.take().unwrap_or_default();
    (result.err(), trace)
}

/// Leaves out everything that the failure does not need.
fn shrink(server: &Server, scenario: &Scenario, broken: Broken) -> Scenario {
    let fails =
        |scenario: &Scenario| simulate(server, scenario, false).0.map(|f| f.broken) == Some(broken);
    let mut best = scenario.clone();
    loop {
        let before = best.events.len();
        let mut size = best.events.len().div_ceil(2);
        while size > 0 {
            let mut start = 0;
            while start < best.events.len() {
                let mut shorter = best.clone();
                let end = (start + size).min(best.events.len());
                shorter.events.drain(start..end);
                if fails(&shorter) {
                    best = shorter;
                } else {
                    start += size;
                }
            }
            size /= 2;
        }
        if best.events.len() == before {
            break;
        }
    }
    // The simplest computers and events that still fail
    let simpler_setups = [
        Setup {
            computers: 2,
            ..best.setup
        },
        Setup {
            keeps_dates: true,
            ..best.setup
        },
        Setup {
            has_slow_dates: false,
            ..best.setup
        },
        Setup {
            copies: false,
            ..best.setup
        },
        Setup {
            is_home: false,
            ..best.setup
        },
        Setup {
            is_on_disk: false,
            ..best.setup
        },
    ];
    for setup in simpler_setups {
        let simpler = Scenario {
            setup: Setup {
                computers: setup.computers.min(best.setup.computers),
                keeps_dates: setup.keeps_dates || best.setup.keeps_dates,
                has_slow_dates: setup.has_slow_dates && best.setup.has_slow_dates,
                copies: setup.copies && best.setup.copies,
                is_home: setup.is_home && best.setup.is_home,
                is_on_disk: setup.is_on_disk && best.setup.is_on_disk,
            },
            events: best.events.clone(),
        };
        let has_all = |event: &Event| {
            let text = format!("{event:?}");
            !(simpler.setup.computers == 2 && text.contains("c: 2"))
        };
        if simpler.events.iter().all(has_all) && fails(&simpler) {
            best = simpler;
        }
    }
    for index in 0..best.events.len() {
        for simpler_event in simpler_events(best.events[index]) {
            let mut simpler = best.clone();
            simpler.events[index] = simpler_event;
            if fails(&simpler) {
                best = simpler;
            }
        }
    }
    best
}

/// Events that do less than this one
fn simpler_events(event: Event) -> Vec<Event> {
    match event {
        Event::Write { c, at, size } if size != 8 => vec![Event::Write { c, at, size: 8 }],
        Event::Sync {
            c,
            fault,
            kernel_late,
        } if fault != Fault::None || kernel_late => vec![
            Event::Sync {
                c,
                fault: Fault::None,
                kernel_late,
            },
            Event::Sync {
                c,
                fault,
                kernel_late: false,
            },
            Event::Sync {
                c,
                fault: Fault::None,
                kernel_late: false,
            },
        ],
        Event::Cancel { c, .. } => vec![Event::Sync {
            c,
            fault: Fault::None,
            kernel_late: false,
        }],
        Event::Crash {
            c,
            has_cache,
            looks_empty,
            ..
        } => vec![
            Event::Sync {
                c,
                fault: Fault::None,
                kernel_late: false,
            },
            Event::Restart {
                c,
                clean: false,
                has_cache,
                looks_empty,
            },
        ],
        Event::Restart {
            c,
            has_cache,
            looks_empty,
            ..
        } => vec![
            Event::Restart {
                c,
                clean: true,
                has_cache,
                looks_empty,
            },
            Event::Restart {
                c,
                clean: true,
                has_cache: true,
                looks_empty,
            },
            Event::Restart {
                c,
                clean: true,
                has_cache: true,
                looks_empty: false,
            },
        ],
        Event::Upload { c, picked } if picked != u16::MAX => vec![Event::Upload {
            c,
            picked: u16::MAX,
        }],
        _ => Vec::new(),
    }
}

/// Text of a failure for a person
fn report(server: &Server, seed: u64, scenario: &Scenario, failure: &Failure) -> String {
    let events: Vec<String> = scenario
        .events
        .iter()
        .map(|event| format!("  {event:?}"))
        .collect();
    let (again, trace) = simulate(server, scenario, true);
    let again = again.map_or("it did not fail again".to_string(), |f| f.details);
    let text = format!(
        "seed {seed} ({} paths): {:?}\n  first seen: {}\n  shortest: {again}\n  {:?}\n{}\n--- trace ---\n{trace}",
        *USED_PATHS,
        failure.broken,
        failure.details,
        scenario.setup,
        events.join("\n")
    );
    shorten(&text)
}

fn from_env(name: &str) -> Option<u64> {
    std::env::var(name).ok()?.parse().ok()
}

/// Serializes with the tests that cancel sync cycles.
fn lock_engine() -> tokio::sync::MutexGuard<'static, ()> {
    let lock = TEST_SYNC_MUTEX.blocking_lock();
    take_cancel_request();
    lock
}

#[test]
fn test_random_sequences_keep_all_promises() {
    let _lock = lock_engine();
    let server = Server::start();
    for seed in 0..SEEDS_IN_NORMAL_TESTS {
        let scenario = Scenario::from_seed(seed);
        if let (Some(failure), _) = simulate(&server, &scenario, false) {
            let shortest = shrink(&server, &scenario, failure.broken);
            panic!("{}", report(&server, seed, &shortest, &failure));
        }
    }
}

/// These take a few seconds.
const SEEDS_IN_NORMAL_TESTS: u64 = 100;

#[test]
#[ignore = "runs until AKSYNC_SIM_SECONDS are over"]
fn simulate_for_long() {
    let _lock = lock_engine();
    let server = Server::start();
    let first = from_env("AKSYNC_SIM_FIRST_SEED").unwrap_or(1_000_000);
    let runs = from_env("AKSYNC_SIM_RUNS").unwrap_or(u64::MAX);
    let seconds = from_env("AKSYNC_SIM_SECONDS").unwrap_or(60);
    let max_shrunk = from_env("AKSYNC_SIM_SHRINK").unwrap_or(5);
    let started = real_monotonic_ns();
    let mut counts: BTreeMap<Broken, u64> = BTreeMap::new();
    let mut seeds: BTreeMap<Broken, Vec<u64>> = BTreeMap::new();
    let mut done = 0;
    let mut text = String::new();
    while done < runs && real_monotonic_ns() - started < seconds as i64 * SECOND {
        let seed = first + done;
        done += 1;
        let scenario = Scenario::from_seed(seed);
        if let (Some(failure), _) = simulate(&server, &scenario, false) {
            let count = counts.entry(failure.broken).or_default();
            *count += 1;
            seeds.entry(failure.broken).or_default().push(seed);
            if *count <= max_shrunk {
                let shortest = shrink(&server, &scenario, failure.broken);
                text += &report(&server, seed, &shortest, &failure);
                text += "\n==========\n";
            }
        }
    }
    let summary = format!("{done} runs from seed {first}: {counts:?}\nseeds {seeds:?}\n");
    println!("{text}{summary}");
    if let Some(path) = std::env::var_os("AKSYNC_SIM_REPORT") {
        std::fs::write(path, format!("{summary}{text}")).unwrap();
    }
    assert!(counts.is_empty(), "{summary}");
}

#[test]
#[ignore = "needs AKSYNC_SIM_SEED"]
fn replay_one_seed() {
    if std::env::var_os("RUST_LOG").is_some() {
        // What the engine says; fails only if another test has set it already
        let _ = tracing_subscriber::fmt()
            .without_time()
            .with_test_writer()
            .try_init();
    }
    let _lock = lock_engine();
    let server = Server::start();
    let seed = from_env("AKSYNC_SIM_SEED").expect("AKSYNC_SIM_SEED is missing");
    let scenario = Scenario::from_seed(seed);
    match simulate(&server, &scenario, false).0 {
        Some(failure) => {
            let shortest = shrink(&server, &scenario, failure.broken);
            println!("{}", report(&server, seed, &shortest, &failure));
        }
        None => println!("seed {seed} keeps all promises\n{scenario:?}"),
    }
}
