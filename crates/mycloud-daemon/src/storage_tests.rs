//! Tests with a real rclone, a real mycloud-fuse and two storages ("accounts") on this computer.
//!
//! Each one runs in a process of its own with a temporary home directory and its own ports, so that the user's
//! configuration, caches and running AkSync are never touched.

use std::collections::BTreeSet;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, watch, RwLock};
use tokio::time::Instant;

use super::*;
use crate::process::{fake_rc, VAULT_IDENTITY_FILE, VAULT_METADATA_FILE};

const PASSWORD: &str = "correct horse battery";
const HOME_VAR: &str = "AKSYNC_TEST_HOME";

/// Returns the temporary home directory if this is the separate process of the test `name`. Otherwise runs the test
/// there and returns `None`.
fn isolated_home(name: &str) -> Option<PathBuf> {
    if let Some(home) = std::env::var_os(HOME_VAR) {
        // Only shown if the test fails
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .init();
        return Some(PathBuf::from(home));
    }
    let works = |program: &str| {
        let version = std::process::Command::new(program)
            .arg("--version")
            .output();
        version.is_ok_and(|output| output.status.success())
    };
    if !works("rclone") || !works("fusermount3") || std::fs::File::open("/dev/fuse").is_err() {
        eprintln!("Skipped: rclone or FUSE is not available here");
        return None;
    }
    let fuse = std::process::Command::new(env!("CARGO"))
        .args(["build", "--quiet", "--offline", "-p", "mycloud-fuse"])
        .status();
    assert!(fuse.unwrap().success(), "mycloud-fuse could not be built");

    let home = std::env::temp_dir().join(format!("aksync_{name}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(home.join("run")).unwrap();
    let mut test = std::process::Command::new(std::env::current_exe().unwrap());
    test.arg(format!("storage_tests::{name}"))
        .args(["--exact", "--nocapture", "--test-threads=1"]);
    for (variable, _) in std::env::vars_os() {
        let text = variable.to_string_lossy();
        if text.starts_with("XDG_") || text.starts_with("RCLONE_") || text.starts_with("DBUS_") {
            test.env_remove(variable);
        }
    }
    // No pipe: programs that outlive a failed test would keep it open
    let log = home.join("log");
    let log_file = std::fs::File::create(&log).unwrap();
    let mut running = test
        .env(HOME_VAR, &home)
        .env("HOME", &home)
        .env("XDG_RUNTIME_DIR", home.join("run"))
        .stdout(log_file.try_clone().unwrap())
        .stderr(log_file)
        .process_group(0)
        .spawn()
        .unwrap();
    let group = libc::pid_t::try_from(running.id()).unwrap();
    let status = running.wait().unwrap();
    // SAFETY: A signal to the process group of the test, which only has programs that it has started. There are none
    // left if it has passed.
    unsafe { libc::kill(-group, libc::SIGKILL) };
    for mount in [home.join("raw"), home.join("data/vault")] {
        crate::process::unmount_path_lazy(&mount);
    }
    let text = std::fs::read_to_string(&log).unwrap();
    let _ = std::fs::remove_dir_all(&home);
    assert!(status.success() && text.contains("1 passed"), "{text}");
    None
}

/// Finds a port that nobody uses, outside the range from which the system gives ports to connections.
fn free_port() -> u16 {
    static NEXT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);
    let first = u16::try_from(std::process::id() % 900).unwrap() * 10;
    loop {
        let offset = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let port = 20_000 + (first + offset) % 10_000;
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

async fn wait_until(what: &str, mut is_true: impl AsyncFnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !is_true().await {
        assert!(Instant::now() < deadline, "waited too long: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A WebDAV server in place of an account in the cloud
struct Account {
    dir: PathBuf,
    port: u16,
    server: Option<Child>,
}

impl Account {
    async fn new(dir: PathBuf) -> Self {
        std::fs::create_dir_all(&dir).unwrap();
        let mut account = Self {
            dir,
            port: free_port(),
            server: None,
        };
        account.start(&[]).await;
        account
    }

    async fn start(&mut self, options: &[&str]) {
        self.stop().await;
        let addr = format!("127.0.0.1:{}", self.port);
        let server = Command::new("rclone")
            .args(["serve", "webdav"])
            .arg(&self.dir)
            .args(["--addr", &addr, "--user", "u", "--pass", "p"])
            .args(["--dir-cache-time", "100ms"])
            .args(options)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn();
        self.server = Some(server.unwrap());
        wait_until("the server", async || {
            tokio::net::TcpStream::connect(&addr).await.is_ok()
        })
        .await;
    }

    async fn stop(&mut self) {
        if let Some(mut server) = self.server.take() {
            server.kill().await.unwrap();
        }
    }

    fn vault(&self) -> PathBuf {
        self.dir.join("Aksync/Test")
    }

    fn has(&self, raw_path: &str) -> bool {
        self.vault().join(raw_path).is_file()
    }

    /// All files of the vault, relative to its folder
    fn files(&self) -> BTreeSet<PathBuf> {
        fn collect(root: &Path, dir: &Path, files: &mut BTreeSet<PathBuf>) {
            for entry in std::fs::read_dir(dir).into_iter().flatten() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    collect(root, &path, files);
                } else {
                    files.insert(path.strip_prefix(root).unwrap().to_path_buf());
                }
            }
        }
        let mut files = BTreeSet::new();
        collect(&self.vault(), &self.vault(), &mut files);
        files
    }

    fn configure(&self) -> serde_json::Value {
        serde_json::json!({ "cmd": "ConfigureCloudProvider", "data": {
            "provider": "webdav",
            "webdav_url": format!("http://127.0.0.1:{}", self.port),
            "webdav_user": "u",
            "webdav_password": "p",
        }})
    }
}

/// The daemon without its command line
struct Daemon {
    home: PathBuf,
    state: Arc<DaemonSharedState>,
    stop: mpsc::Sender<()>,
    main_loop: tokio::task::JoinHandle<()>,
}

fn manager(home: &Path, optimizations: &config::OptimizationConfig) -> ProcessManager {
    let addr = || format!("127.0.0.1:{}", free_port());
    let program = |dir: &Path| dir.join("mycloud-fuse");
    let exe = std::env::current_exe().unwrap();
    let fuse_bin = exe.ancestors().map(program).find(|path| path.is_file());
    let mut manager = ProcessManager::new(ProcessConfig {
        vault_name: "Test".to_string(),
        rclone_bin: "rclone".to_string(),
        rclone_remote: "none".to_string(),
        cloud_provider: "webdav".to_string(),
        rclone_root_prefix: None,
        storage_id: None,
        vault_identity: None,
        rc_addr: addr(),
        webdav_rc_addr: addr(),
        rc_user: "mycloud".to_string(),
        rc_pass: "test".to_string(),
        raw_mount_path: home.join("raw"),
        target_mount_path: home.join("data/vault"),
        fuse_bin: fuse_bin.unwrap(),
        webdav_addr: addr(),
        vault_webdav_addr: addr(),
        webdav_user: "mycloud".to_string(),
        webdav_pass: ipc::generate_random_token(),
        file_manager_places: false,
        htpasswd_path: home.join("run/webdav.htpasswd"),
        bwlimit: "off".to_string(),
        optimizations: optimizations.clone(),
    });
    fake_rc::set_upload_wait(&mut manager, Duration::from_secs(1));
    manager
}

impl Daemon {
    async fn start(home: &Path) -> Self {
        let optimizations = config::OptimizationConfig::load_embedded();
        let manager = manager(home, &optimizations);
        let (shutdown_sender, _shutdown) = mpsc::channel(1);
        let state = Arc::new(DaemonSharedState {
            sync_state: watch::channel(SyncState::SetupRequired).0,
            rclone_pid: Arc::new(RwLock::new(None)),
            fuse_pid: Arc::new(RwLock::new(None)),
            raw_mount_path: Arc::new(RwLock::new(home.join("raw"))),
            target_mount_path: home.join("data/vault"),
            config_path: home.join(".config/mycloud/config.toml"),
            daemon_config: Arc::new(RwLock::new(DaemonConfig::default())),
            shutdown_sender,
            rclone_stats: Arc::new(RwLock::new(ipc::TransferStatsPayload::default())),
            rclone_bin: "rclone".to_string(),
            master_key: Arc::new(RwLock::new(None)),
            vault_init_lock: tokio::sync::Mutex::new(()),
            services_lock: tokio::sync::Mutex::new(()),
            has_services: std::sync::atomic::AtomicBool::new(false),
            shutting_down: AtomicBool::new(false),
            places_changed: Arc::new(tokio::sync::Notify::new()),
            device_key_store: Arc::new(crate::device_key_store::UnavailableDeviceKeyStore),
            store_timeouts: crate::device_key_store::StoreTimeouts::default(),
            auto_unlock: crate::device_key_store::AutoUnlockState::default(),
            auto_unlock_lock: tokio::sync::Mutex::new(()),
            socket: std::sync::Mutex::default(),
            sync_status: home_sync::SyncStatusBoard::default(),
            optimizations,
            rc_addr: "127.0.0.1:1".to_string(),
            rc_user: "mycloud".to_string(),
            rc_pass: "test".to_string(),
        });
        let server = IpcServer::new(home.join("run/s"), Arc::clone(&state));
        let (ipc_stop, ipc_stopped) = broadcast::channel(1);
        tokio::spawn(async move { server.run(ipc_stopped).await });

        let (stop, mut stopped) = mpsc::channel(1);
        let mut changes = state.sync_state.subscribe();
        let (shutdown_tx, shutdown) = watch::channel(None);
        let mut supervisor = Supervisor {
            manager,
            state: Arc::clone(&state),
            skip_rclone: false,
            shutdown,
            paused_before_error: false,
            early_sync: EarlySync::default(),
        };
        let main_loop = tokio::spawn(async move {
            // Without a sender, both would count as told to stop
            let _senders = (ipc_stop, shutdown_tx);
            let mut ticks = tokio::time::interval(Duration::from_millis(300));
            loop {
                tokio::select! {
                    biased;
                    _ = stopped.recv() => break,
                    Ok(()) = changes.changed() => supervisor.on_state_change().await,
                    _ = ticks.tick() => supervisor.on_tick().await,
                }
            }
            supervisor
                .stop(Instant::now(), std::future::ready(()))
                .await;
        });
        wait_until("the socket", async || home.join("run/s").exists()).await;
        Self {
            home: home.to_path_buf(),
            state,
            stop,
            main_loop,
        }
    }

    async fn ask(&self, command: serde_json::Value) -> Result<String, String> {
        let stream = tokio::net::UnixStream::connect(self.home.join("run/s")).await;
        let mut stream = BufReader::new(stream.unwrap());
        let line = format!("{command}\n");
        stream.write_all(line.as_bytes()).await.unwrap();
        let mut line = String::new();
        stream.read_line(&mut line).await.unwrap();
        let reply: serde_json::Value = serde_json::from_str(&line).unwrap();
        let data = match &reply["data"] {
            serde_json::Value::String(text) => text.clone(),
            other => other.to_string(),
        };
        if reply["status"] == "Err" {
            Err(data)
        } else {
            Ok(data)
        }
    }

    /// Creates the vault `Test` with the synced folder `work`, which has the file `a.txt`.
    async fn create_vault(&self, account: &Account) {
        self.ask(account.configure()).await.unwrap();
        self.ask(serde_json::json!({ "cmd": "InitializeVaultWithConfig",
            "data": { "vault_name": "Test", "password": PASSWORD }}))
            .await
            .unwrap();
        std::fs::create_dir_all(self.home.join("work")).unwrap();
        self.write_local("a.txt");
        let work = self.home.join("work").to_string_lossy().to_string();
        self.ask(serde_json::json!({ "cmd": "AddCustomSyncFolder",
            "data": { "alias": "Work", "local_path": work }}))
            .await
            .unwrap();
        self.unlock().await;
        self.wait_for_upload("custom/Work/a.txt", account).await;
        wait_until("the copy of the identity", async || {
            let cfg = self.config().await;
            vault_identity::VaultIdentity::known(&cfg).is_some()
        })
        .await;
        self.wait_for_uploads().await;
    }

    async fn wait_for_uploads(&self) {
        wait_until("all uploads", async || {
            // What was set aside is never uploaded
            let pending = self.pending();
            pending.iter().all(|path| path.contains(".replaced-"))
        })
        .await;
    }

    async fn unlock(&self) {
        self.ask(serde_json::json!({ "cmd": "UnlockVault", "data": PASSWORD }))
            .await
            .unwrap();
        wait_until("the vault", async || {
            self.current() == SyncState::Idle && self.state.fuse_pid.read().await.is_some()
        })
        .await;
    }

    async fn lock(&self) {
        self.ask(serde_json::json!({ "cmd": "LockVault" }))
            .await
            .unwrap();
        wait_until("the lock", async || {
            self.state.rclone_pid.read().await.is_none()
        })
        .await;
    }

    fn current(&self) -> SyncState {
        self.state.sync_state.borrow().clone()
    }

    async fn config(&self) -> DaemonConfig {
        self.state.daemon_config.read().await.clone()
    }

    fn write_local(&self, name: &str) {
        std::fs::write(self.home.join("work").join(name), name).unwrap();
    }

    fn vault(&self, path: &str) -> PathBuf {
        self.home.join("data/vault").join(path)
    }

    fn raw_path(&self, path: &str) -> Option<String> {
        let path = self.vault(path);
        let name = path.file_name().unwrap().to_str().unwrap();
        let answer = mycloud_crypto::vault_query::raw_path(path.parent().unwrap(), name);
        Some(answer.ok()??.path)
    }

    /// Runs sync cycles until the account has a file of the vault. Returns its raw path.
    async fn wait_for_upload(&self, path: &str, account: &Account) -> String {
        let mut raw_path = None;
        wait_until(path, async || {
            ipc::run_sync_from_state(&self.state).await;
            raw_path = self.raw_path(path).filter(|raw| account.has(raw));
            raw_path.is_some()
        })
        .await;
        raw_path.unwrap()
    }

    /// The files that rclone has not uploaded, according to its caches
    fn pending(&self) -> BTreeSet<String> {
        let mut pending = BTreeSet::new();
        let own = self.home.join(".cache/mycloud");
        let own = std::fs::read_dir(own).into_iter().flatten().flatten();
        let caches = own.map(|entry| entry.path());
        for cache in caches.chain([self.home.join(".cache/rclone")]) {
            pending.extend(process::cached_uploads(&cache.join("vfsMeta")).unwrap());
        }
        pending
    }

    async fn stop(self) {
        self.stop.send(()).await.unwrap();
        self.main_loop.await.unwrap();
    }
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let path = entry.unwrap().path();
        let target = to.join(path.file_name().unwrap());
        if path.is_dir() {
            copy_dir(&path, &target);
        } else {
            std::fs::copy(&path, &target).unwrap();
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn test_switching_to_an_older_copy_of_the_vault_deletes_nothing() {
    let name = "test_switching_to_an_older_copy_of_the_vault_deletes_nothing";
    let Some(home) = isolated_home(name) else {
        return;
    };
    let old = Account::new(home.join("old")).await;
    let copy = Account::new(home.join("copy")).await;
    let daemon = Daemon::start(&home).await;

    // Left by a vault with the same name that was deleted together with the configuration
    let foreign = "A".repeat(80);
    let leftover = |kind: &str| {
        let dir = format!(".cache/rclone/{kind}/aksync_webdav/Aksync/Test");
        home.join(dir).join(&foreign)
    };
    let notes = r#"{"ModTime":"2026-12-28T05:00:00Z","ATime":"2026-12-28T05:00:00Z","Size":3,
        "Rs":[{"Pos":0,"Size":3}],"Fingerprint":"","Dirty":true}"#;
    for (kind, content) in [("vfsMeta", notes), ("vfs", "old")] {
        std::fs::create_dir_all(leftover(kind).parent().unwrap()).unwrap();
        std::fs::write(leftover(kind), content).unwrap();
    }
    daemon.create_vault(&old).await;
    assert!(!old.has(&foreign) && !leftover("vfs").exists());
    copy_dir(&old.dir, &copy.dir);
    daemon.write_local("b.txt");
    let raw_b = daemon.wait_for_upload("custom/Work/b.txt", &old).await;
    daemon.wait_for_uploads().await;
    let manifest = home_sync::get_custom_manifest_path(&daemon.vault(""), "Work");
    assert!(manifest.exists());
    assert!(!copy.has(&raw_b));

    // The same remote with another address; the vault has the same identity there
    daemon.ask(copy.configure()).await.unwrap();
    assert_eq!(daemon.current(), SyncState::Locked);
    assert!(!manifest.exists());
    let cfg = daemon.config().await;
    assert!(cfg.storage_id.is_some());
    let saved = DaemonConfig::load_from(&home.join(".config/mycloud/config.toml")).unwrap();
    assert_eq!(saved.storage_id, cfg.storage_id);
    let conf = std::fs::read_to_string(home.join(".config/rclone/rclone.conf")).unwrap();
    assert!(conf.contains(&copy.port.to_string()) && !conf.contains(&old.port.to_string()));

    daemon.unlock().await;
    assert_eq!(
        daemon.wait_for_upload("custom/Work/b.txt", &copy).await,
        raw_b
    );
    for file in ["a.txt", "b.txt"] {
        let content = std::fs::read_to_string(home.join("work").join(file)).unwrap();
        assert_eq!(content, file);
    }
    assert!(!home.join("data/sync_state/test_local_trash").exists());

    // The same settings once more change nothing
    daemon.ask(copy.configure()).await.unwrap();
    assert_eq!(daemon.config().await.storage_id, cfg.storage_id);

    // The same key, but another root identity, which is never replaced
    let other = Account::new(home.join("other")).await;
    copy_dir(&old.dir, &other.dir);
    let identity = other.vault().join(VAULT_IDENTITY_FILE);
    let mut content = std::fs::read(&identity).unwrap();
    content[20] ^= 1;
    std::fs::write(&identity, &content).unwrap();
    let refused = daemon.ask(other.configure()).await.unwrap_err();
    assert!(refused.contains("different vault"), "{refused}");
    assert_eq!(std::fs::read(&identity).unwrap(), content);
    assert_eq!(daemon.config().await.storage_id, cfg.storage_id);
    let conf = std::fs::read_to_string(home.join(".config/rclone/rclone.conf")).unwrap();
    assert!(conf.contains(&copy.port.to_string()));
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn test_switching_to_an_empty_account_with_pending_uploads() {
    let name = "test_switching_to_an_empty_account_with_pending_uploads";
    let Some(home) = isolated_home(name) else {
        return;
    };
    let mut old = Account::new(home.join("old")).await;
    let empty = Account::new(home.join("empty")).await;
    let daemon = Daemon::start(&home).await;
    daemon.create_vault(&old).await;
    let identity = std::fs::read(old.vault().join(VAULT_IDENTITY_FILE)).unwrap();

    // It answers but takes nothing any more
    old.start(&["--read-only"]).await;
    std::fs::write(daemon.vault("direct.txt"), "direct").unwrap();
    let raw_direct = daemon.raw_path("direct.txt").unwrap();
    let is_pending = || {
        let pending = daemon.pending();
        pending.iter().any(|path| path.ends_with(&raw_direct))
    };
    wait_until("a pending upload", async || is_pending()).await;
    let refused = daemon.ask(empty.configure()).await.unwrap_err();
    assert!(
        refused.contains("not uploaded to the current storage"),
        "{refused}"
    );
    assert!(empty.files().is_empty());
    assert!(daemon.config().await.storage_id.is_none());
    assert!(daemon.vault("direct.txt").exists(), "still unlocked");

    // Without an answer the switch is possible, and the user is told about the file
    old.stop().await;
    let answer = daemon.ask(empty.configure()).await.unwrap();
    assert!(
        answer.contains("1 files were not uploaded") && answer.contains(".cache/rclone"),
        "{answer}"
    );
    assert!(is_pending(), "the cache is kept");
    let in_cloud = || std::fs::read(empty.vault().join(VAULT_IDENTITY_FILE));
    assert_eq!(in_cloud().unwrap(), identity);
    assert!(empty.has(VAULT_METADATA_FILE));

    daemon.unlock().await;
    daemon.wait_for_upload("custom/Work/a.txt", &empty).await;
    assert!(daemon.vault("custom/Work").is_dir());
    assert!(!daemon.vault("direct.txt").exists());

    // The identity gets lost while there are names that belong to it
    daemon.lock().await;
    let identity_path = empty.vault().join(VAULT_IDENTITY_FILE);
    std::fs::remove_file(&identity_path).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    daemon.unlock().await;
    wait_until("the identity", async || {
        in_cloud().is_ok_and(|c| c == identity)
    })
    .await;
    assert!(daemon.vault("custom/Work/a.txt").is_file());
    assert!(
        !empty.has(&raw_direct),
        "a file of the old account has arrived in the new one"
    );

    // The whole vault folder is gone: nothing is written there
    daemon.lock().await;
    std::fs::rename(empty.vault(), home.join("moved")).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    daemon
        .ask(serde_json::json!({ "cmd": "UnlockVault", "data": PASSWORD }))
        .await
        .unwrap();
    wait_until("the error", async || {
        daemon.current() == SyncState::Error(home_sync::VAULT_MISSING.to_string())
    })
    .await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(empty.files().is_empty(), "{:?}", empty.files());

    // It is brought back
    std::fs::remove_dir_all(empty.vault()).unwrap();
    std::fs::rename(home.join("moved"), empty.vault()).unwrap();
    wait_until("the vault", async || {
        daemon.vault("custom/Work/a.txt").is_file()
    })
    .await;
    assert_eq!(in_cloud().unwrap(), identity);
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn test_cloud_drive_has_a_bookmark_and_finishes_its_uploads() {
    let Some(home) = isolated_home("test_cloud_drive_has_a_bookmark_and_finishes_its_uploads")
    else {
        return;
    };
    let cloud = home.join("cloud");
    std::fs::create_dir_all(&cloud).unwrap();
    std::fs::create_dir_all(home.join(".config/rclone")).unwrap();
    let conf = format!("[none]\ntype = alias\nremote = {}\n", cloud.display());
    std::fs::write(home.join(".config/rclone/rclone.conf"), conf).unwrap();
    let mut manager = manager(&home, &config::OptimizationConfig::load_embedded());
    fake_rc::set_upload_wait(&mut manager, Duration::from_secs(10));
    fake_rc::set_file_manager_places(&mut manager, true);
    manager.spawn_webdav().await.unwrap();
    let [Some(bookmark), None] = fake_rc::places(&manager) else {
        panic!("{:?}", fake_rc::places(&manager));
    };
    assert!(bookmark.contains(manager.webdav_token()), "{bookmark}");
    let url = bookmark.replace("webdav://", "http://") + "file.txt";
    let reply = reqwest::Client::new().put(url).body("hello").send().await;
    assert!(reply.unwrap().status().is_success());
    // Only in the cache until now
    assert!(!cloud.join("file.txt").exists());
    let stopped = async |_| {};
    manager
        .terminate_all(Instant::now(), std::future::pending(), stopped)
        .await;
    let content = std::fs::read_to_string(cloud.join("file.txt")).unwrap();
    assert_eq!(content, "hello");
}
