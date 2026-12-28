use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tracing::warn;

const LOCK_FILE_NAME: &str = "gui.lock";
const SOCKET_FILE_NAME: &str = "gui.sock";
const SHOW_COMMAND: &str = "show";
const OK_RESPONSE: &str = "ok\n";
const MAX_REQUEST_BYTES: u64 = 64;
const CLIENT_IO_TIMEOUT: Duration = Duration::from_millis(500);

pub const DEFAULT_REPLY_TIMEOUT: Duration = Duration::from_secs(3);
pub const DEFAULT_RETRY_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_RETRY_INTERVAL: Duration = Duration::from_millis(100);

/// Callback invoked when a later instance asks the running instance to show its window.
pub type ShowCallback = Box<dyn Fn() -> bool + Send + Sync + 'static>;

/// Timing and directory settings for single-instance coordination.
#[derive(Debug, Clone)]
pub struct Config {
    pub dir: PathBuf,
    pub reply_timeout: Duration,
    pub retry_timeout: Duration,
    pub retry_interval: Duration,
}

impl Config {
    pub fn default_for_dir(dir: PathBuf) -> Self {
        Self {
            dir,
            reply_timeout: DEFAULT_REPLY_TIMEOUT,
            retry_timeout: DEFAULT_RETRY_TIMEOUT,
            retry_interval: DEFAULT_RETRY_INTERVAL,
        }
    }
}

/// Returns `~/.cache/mycloud`, preserving spaces and non-UTF-8 bytes in `HOME`.
pub fn default_instance_dir() -> PathBuf {
    let home = std::env::var_os("HOME").unwrap_or_else(|| ".".into());
    PathBuf::from(home).join(".cache").join("mycloud")
}

/// Outcome of checking for an already-running GUI instance.
pub enum Acquisition {
    /// This process holds the single-instance lock and listens for activation requests.
    Primary(InstanceGuard),
    /// An existing primary instance confirmed it will show its window; exit with code 0.
    NotifiedExisting,
    /// Locking or listening was not possible, or the primary did not respond in time; start normally.
    StartWithoutLock,
}

struct ListenerShared {
    on_show: Mutex<Option<ShowCallback>>,
    pending_show: AtomicBool,
    shutdown: AtomicBool,
}

/// Holds the lock file, socket listener, and socket path for the lifetime of the primary process.
pub struct InstanceGuard {
    _lock_file: File,
    sock_path: PathBuf,
    shared: Arc<ListenerShared>,
    listener_thread: Mutex<Option<JoinHandle<()>>>,
    cleaned_up: AtomicBool,
}

impl InstanceGuard {
    /// Registers the callback that shows the main window.
    ///
    /// Returns `true` if a second process requested the window before registration, so the caller
    /// can show the window directly on its own thread (for example, the main thread in `setup`)
    /// without invoking the callback while holding the internal lock.
    pub fn set_on_show<F>(&self, callback: F) -> bool
    where
        F: Fn() -> bool + Send + Sync + 'static,
    {
        if let Ok(mut guard) = self.shared.on_show.lock() {
            *guard = Some(Box::new(callback));
        }
        self.shared.pending_show.swap(false, Ordering::SeqCst)
    }

    /// Stops the listener thread and removes the socket file. Safe to call more than once.
    pub fn cleanup(&self) {
        if self.cleaned_up.swap(true, Ordering::SeqCst) {
            return;
        }
        self.shared.shutdown.store(true, Ordering::SeqCst);
        // Wake the blocking `accept()` call without busy-waiting.
        let _ = UnixStream::connect(&self.sock_path);
        if let Ok(mut guard) = self.listener_thread.lock() {
            if let Some(handle) = guard.take() {
                let _ = handle.join();
            }
        }
        if let Err(err) = std::fs::remove_file(&self.sock_path) {
            if err.kind() != std::io::ErrorKind::NotFound {
                warn!(
                    "Failed to remove single-instance socket {:?}: {err}",
                    self.sock_path
                );
            }
        }
    }

    #[cfg(test)]
    pub fn socket_path(&self) -> &Path {
        &self.sock_path
    }
}

impl Drop for InstanceGuard {
    fn drop(&mut self) {
        self.cleanup();
    }
}

/// Ensures the instance directory exists with mode 0700, tightening it if it already exists.
fn ensure_instance_dir(dir: &Path) -> std::io::Result<()> {
    if !dir.exists() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    if let Ok(meta) = std::fs::symlink_metadata(dir) {
        if meta.is_dir() && (meta.permissions().mode() & 0o777) != 0o700 {
            // Best-effort to match the daemon; avoid failing startup when chmod is disallowed.
            if let Err(err) = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            {
                warn!(
                    "Failed to tighten single-instance directory {:?} to 0700: {err}",
                    dir
                );
            }
        }
    }
    Ok(())
}

/// Removes a stale socket file after the lock has been acquired.
fn remove_stale_socket(sock_path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(sock_path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn handle_client(mut stream: UnixStream, shared: &ListenerShared) {
    let _ = stream.set_read_timeout(Some(CLIENT_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(CLIENT_IO_TIMEOUT));

    let reader_stream = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut reader = BufReader::new(reader_stream.take(MAX_REQUEST_BYTES));
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() {
        return;
    }

    if line.trim_end_matches(['\r', '\n']) != SHOW_COMMAND {
        return;
    }

    let shown = {
        let guard = match shared.on_show.lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        if let Some(ref cb) = *guard {
            cb()
        } else {
            // Primary is still starting and creating its window; avoid spawning a duplicate.
            shared.pending_show.store(true, Ordering::SeqCst);
            true
        }
    };

    if shown {
        let _ = stream.write_all(OK_RESPONSE.as_bytes());
        let _ = stream.flush();
    }
}

fn bind_and_spawn(lock_file: File, sock_path: PathBuf) -> std::io::Result<InstanceGuard> {
    remove_stale_socket(&sock_path)?;

    let listener = UnixListener::bind(&sock_path)?;
    if let Err(err) = std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600)) {
        let _ = std::fs::remove_file(&sock_path);
        return Err(err);
    }

    let shared = Arc::new(ListenerShared {
        on_show: Mutex::new(None),
        pending_show: AtomicBool::new(false),
        shutdown: AtomicBool::new(false),
    });

    let thread_shared = Arc::clone(&shared);
    let handle = thread::Builder::new()
        .name("aksync-gui-ipc".to_string())
        .spawn(move || {
            for incoming in listener.incoming() {
                if thread_shared.shutdown.load(Ordering::SeqCst) {
                    break;
                }
                match incoming {
                    Ok(stream) => {
                        if thread_shared.shutdown.load(Ordering::SeqCst) {
                            break;
                        }
                        handle_client(stream, &thread_shared);
                    }
                    Err(err) => {
                        if thread_shared.shutdown.load(Ordering::SeqCst) {
                            break;
                        }
                        warn!("Single-instance listener accept error: {err}");
                        thread::sleep(Duration::from_millis(50));
                    }
                }
            }
        })?;

    Ok(InstanceGuard {
        _lock_file: lock_file,
        sock_path,
        shared,
        listener_thread: Mutex::new(Some(handle)),
        cleaned_up: AtomicBool::new(false),
    })
}

/// Connects to an existing primary instance, sends `show\n`, and waits up to `timeout` for `ok\n`.
fn notify_existing(sock_path: &Path, timeout: Duration) -> bool {
    if timeout.is_zero() {
        return false;
    }
    let mut stream = match UnixStream::connect(sock_path) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let _ = stream.set_write_timeout(Some(timeout));
    let _ = stream.set_read_timeout(Some(timeout));

    let request = format!("{SHOW_COMMAND}\n");
    if stream.write_all(request.as_bytes()).is_err() || stream.flush().is_err() {
        return false;
    }

    let mut reader = BufReader::new(stream.take(MAX_REQUEST_BYTES));
    let mut reply = String::new();
    match reader.read_line(&mut reply) {
        Ok(n) if n > 0 => reply.trim_end_matches(['\r', '\n']) == "ok",
        _ => false,
    }
}

/// Tries to become the single GUI instance, or notifies the running instance to show its window.
pub fn acquire_or_notify(config: Config) -> Acquisition {
    if let Err(err) = ensure_instance_dir(&config.dir) {
        warn!(
            "Cannot create single-instance directory {:?}: {err}; starting without lock",
            config.dir
        );
        return Acquisition::StartWithoutLock;
    }

    let lock_path = config.dir.join(LOCK_FILE_NAME);
    let sock_path = config.dir.join(SOCKET_FILE_NAME);
    let deadline = Instant::now() + config.retry_timeout;

    loop {
        let lock_file = match OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&lock_path)
        {
            Ok(file) => file,
            Err(err) => {
                warn!(
                    "Cannot open lock file {:?}: {err}; starting without lock",
                    lock_path
                );
                return Acquisition::StartWithoutLock;
            }
        };

        match lock_file.try_lock() {
            Ok(()) => match bind_and_spawn(lock_file, sock_path.clone()) {
                Ok(guard) => return Acquisition::Primary(guard),
                Err(err) => {
                    warn!(
                        "Cannot bind single-instance socket {:?}: {err}; starting without lock",
                        sock_path
                    );
                    return Acquisition::StartWithoutLock;
                }
            },
            Err(std::fs::TryLockError::WouldBlock) => {
                drop(lock_file);
                let now = Instant::now();
                let remaining = deadline.saturating_duration_since(now);
                let wait_timeout = config.reply_timeout.min(remaining);
                if notify_existing(&sock_path, wait_timeout) {
                    return Acquisition::NotifiedExisting;
                }
            }
            Err(std::fs::TryLockError::Error(err)) => {
                warn!("Cannot lock {:?}: {err}; starting without lock", lock_path);
                return Acquisition::StartWithoutLock;
            }
        }

        let now = Instant::now();
        if now >= deadline {
            warn!(
                "Existing GUI instance did not respond within {:?}; starting normally",
                config.retry_timeout
            );
            return Acquisition::StartWithoutLock;
        }
        let sleep_for = config
            .retry_interval
            .min(deadline.saturating_duration_since(now));
        thread::sleep(sleep_for);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    fn unique_temp_dir(label: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "aksync_single_instance_{label}_{}_{nanos}",
            std::process::id()
        ))
    }

    fn fast_config(dir: PathBuf) -> Config {
        Config {
            dir,
            reply_timeout: Duration::from_millis(300),
            retry_timeout: Duration::from_millis(600),
            retry_interval: Duration::from_millis(25),
        }
    }

    #[test]
    fn first_process_creates_dir_and_socket_with_private_modes() {
        let base = unique_temp_dir("modes");
        let dir = base.join("nested cache");
        let guard = match acquire_or_notify(fast_config(dir.clone())) {
            Acquisition::Primary(g) => g,
            _ => panic!("expected first process to acquire primary lock"),
        };

        let dir_mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        let sock_mode = std::fs::metadata(guard.socket_path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(sock_mode, 0o600);

        let sock_path = guard.socket_path().to_path_buf();
        drop(guard);
        assert!(!sock_path.exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn existing_dir_with_loose_mode_is_tightened_to_0700() {
        let dir = unique_temp_dir("tighten");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o755
        );

        let guard = match acquire_or_notify(fast_config(dir.clone())) {
            Acquisition::Primary(g) => g,
            _ => panic!("expected primary"),
        };
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );

        drop(guard);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn second_process_is_answered_and_triggers_callback() {
        let dir = unique_temp_dir("second");
        let guard = match acquire_or_notify(fast_config(dir.clone())) {
            Acquisition::Primary(g) => g,
            _ => panic!("expected primary"),
        };

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_cb = Arc::clone(&calls);
        assert!(!guard.set_on_show(move || {
            calls_cb.fetch_add(1, Ordering::SeqCst);
            true
        }));

        let second = acquire_or_notify(fast_config(dir.clone()));
        assert!(matches!(second, Acquisition::NotifiedExisting));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        drop(guard);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_socket_file_is_removed_after_taking_lock() {
        let dir = unique_temp_dir("stale");
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join(SOCKET_FILE_NAME);
        std::fs::write(&sock_path, b"stale").unwrap();

        let guard = match acquire_or_notify(fast_config(dir.clone())) {
            Acquisition::Primary(g) => g,
            _ => panic!("expected primary to replace stale socket"),
        };

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_cb = Arc::clone(&calls);
        assert!(!guard.set_on_show(move || {
            calls_cb.fetch_add(1, Ordering::SeqCst);
            true
        }));

        assert!(matches!(
            acquire_or_notify(fast_config(dir.clone())),
            Acquisition::NotifiedExisting
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        drop(guard);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn second_process_becomes_primary_when_first_exits_during_retry() {
        let dir = unique_temp_dir("takeover");
        std::fs::create_dir_all(&dir).unwrap();
        let lock_path = dir.join(LOCK_FILE_NAME);
        let lock_file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .unwrap();
        lock_file.try_lock().unwrap();

        let releaser = thread::spawn(move || {
            thread::sleep(Duration::from_millis(120));
            drop(lock_file);
        });

        let result = acquire_or_notify(fast_config(dir.clone()));
        releaser.join().unwrap();
        assert!(matches!(result, Acquisition::Primary(_)));

        drop(result);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn garbage_on_socket_is_ignored_without_triggering_callback() {
        let dir = unique_temp_dir("garbage");
        let guard = match acquire_or_notify(fast_config(dir.clone())) {
            Acquisition::Primary(g) => g,
            _ => panic!("expected primary"),
        };

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_cb = Arc::clone(&calls);
        assert!(!guard.set_on_show(move || {
            calls_cb.fetch_add(1, Ordering::SeqCst);
            true
        }));

        let payloads: [&[u8]; 3] = [
            b"unknown\n",
            b"\n",
            b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
        ];
        for payload in payloads {
            let mut stream = UnixStream::connect(guard.socket_path()).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_millis(200)))
                .unwrap();
            stream.write_all(payload).unwrap();
            stream.flush().unwrap();
            let mut buf = [0u8; 32];
            let n = stream.read(&mut buf).unwrap_or(0);
            assert_eq!(n, 0, "unexpected reply for invalid payload");
        }

        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // Listener must remain healthy afterwards.
        assert!(matches!(
            acquire_or_notify(fast_config(dir.clone())),
            Acquisition::NotifiedExisting
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        drop(guard);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn lock_without_listener_falls_back_after_retry_timeout() {
        let dir = unique_temp_dir("no_listener");
        std::fs::create_dir_all(&dir).unwrap();
        let lock_file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join(LOCK_FILE_NAME))
            .unwrap();
        lock_file.try_lock().unwrap();

        let started = Instant::now();
        let cfg = Config {
            dir: dir.clone(),
            reply_timeout: Duration::from_millis(150),
            retry_timeout: Duration::from_millis(250),
            retry_interval: Duration::from_millis(25),
        };
        let result = acquire_or_notify(cfg);
        let elapsed = started.elapsed();

        assert!(matches!(result, Acquisition::StartWithoutLock));
        assert!(elapsed >= Duration::from_millis(240));

        drop(lock_file);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unwritable_or_file_path_starts_without_lock() {
        let base = unique_temp_dir("bad_path");
        std::fs::write(&base, b"not a directory").unwrap();

        let result = acquire_or_notify(fast_config(base.clone()));
        assert!(matches!(result, Acquisition::StartWithoutLock));

        let _ = std::fs::remove_file(&base);
    }

    #[test]
    fn pending_show_before_callback_registration_is_returned_without_calling_callback() {
        let dir = unique_temp_dir("early_second");
        let guard = match acquire_or_notify(fast_config(dir.clone())) {
            Acquisition::Primary(g) => g,
            _ => panic!("expected primary"),
        };

        // Second process arrives before setup() registers the window callback.
        assert!(matches!(
            acquire_or_notify(fast_config(dir.clone())),
            Acquisition::NotifiedExisting
        ));

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_cb = Arc::clone(&calls);
        let pending = guard.set_on_show(move || {
            calls_cb.fetch_add(1, Ordering::SeqCst);
            true
        });
        assert!(pending);
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // Pending flag is cleared after being returned once.
        let calls_cb_second = Arc::clone(&calls);
        assert!(!guard.set_on_show(move || {
            calls_cb_second.fetch_add(1, Ordering::SeqCst);
            true
        }));

        // Subsequent requests invoke the registered callback.
        assert!(matches!(
            acquire_or_notify(fast_config(dir.clone())),
            Acquisition::NotifiedExisting
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        drop(guard);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
