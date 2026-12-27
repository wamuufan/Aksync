pub mod config;
pub mod home_sync;
pub mod ipc;
pub mod process;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use clap::Parser;
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::{broadcast, mpsc, watch, RwLock};
use tracing::{error, info, warn};
use zeroize::Zeroizing;

use config::DaemonConfig;
use ipc::{DaemonSharedState, IpcServer, SyncState};
use process::{ProcessConfig, ProcessManager};

/// Command-line configuration for the MyCloud daemon
#[derive(Parser, Debug)]
#[command(
    name = "mycloud-daemon",
    version,
    about = "Files On-Demand Orchestration Daemon"
)]
struct Cli {
    /// Binary path or command name for rclone
    #[arg(long, default_value = "rclone")]
    rclone_bin: String,

    /// Remote name configured in rclone (e.g. 'mycloud_drive')
    #[arg(long)]
    rclone_remote: Option<String>,

    /// Rclone remote control HTTP server address
    #[arg(long, default_value = "127.0.0.1:5572")]
    rc_addr: String,

    /// Raw ciphertext VFS mount directory (defaults to $XDG_RUNTIME_DIR/mycloud/raw_vault)
    #[arg(long)]
    raw_path: Option<String>,

    /// User-facing decrypted mount directory
    #[arg(long, default_value = "~/.local/share/mycloud/vault")]
    mount_path: String,

    /// WebDAV server address for the whole cloud drive (default: see optimizations.toml)
    #[arg(long)]
    webdav_addr: Option<String>,

    /// WebDAV server address for the decrypted vault (default: see optimizations.toml)
    #[arg(long)]
    vault_webdav_addr: Option<String>,

    /// Unix Domain Socket path for IPC
    #[arg(long, default_value = "~/.cache/mycloud/mycloud.sock")]
    socket_path: String,

    /// Path to config.toml
    #[arg(long)]
    config_path: Option<PathBuf>,

    /// Path to the mycloud-fuse binary (defaults to sibling binary)
    #[arg(long)]
    fuse_bin: Option<PathBuf>,

    /// Skip spawning rclone (useful when testing with local directory)
    #[arg(long, default_value_t = false)]
    skip_rclone: bool,
}

/// Expands tilde (~) prefix to user HOME directory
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

/// Locates the mycloud-fuse binary, checking next to current executable first
fn resolve_fuse_binary(override_bin: Option<PathBuf>) -> PathBuf {
    if let Some(path) = override_bin {
        return path;
    }

    if let Ok(mut current_exe) = std::env::current_exe() {
        current_exe.pop();
        let sibling = current_exe.join("mycloud-fuse");
        if sibling.exists() {
            return sibling;
        }
    }

    PathBuf::from("mycloud-fuse")
}

/// Takes the single-instance lock, which is held for as long as the returned file is open. A second daemon
/// would take over the socket of the first one and stop its rclone processes.
fn lock_single_instance(socket_path: &Path) -> Result<std::fs::File, String> {
    let lock_path = socket_path.with_extension("lock");
    if let Some(parent) = lock_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("Cannot create {parent:?}: {e}"))?;
    }
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|e| format!("Cannot open {lock_path:?}: {e}"))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => {
            Err("Another mycloud-daemon is already running".to_string())
        }
        Err(std::fs::TryLockError::Error(e)) => Err(format!("Cannot lock {lock_path:?}: {e}")),
    }
}

/// Reads the vault key from the environment for non-interactive runs (debug builds only)
fn debug_master_key(cfg: &DaemonConfig) -> Option<Zeroizing<[u8; 32]>> {
    let key_hex = std::env::var("MYCLOUD_KEY_HEX").map(Zeroizing::new);
    let passphrase = std::env::var("MYCLOUD_PASSPHRASE").map(Zeroizing::new);
    if !cfg!(debug_assertions) {
        if key_hex.is_ok() || passphrase.is_ok() {
            warn!("Ignoring MYCLOUD_KEY_HEX / MYCLOUD_PASSPHRASE in release build for security");
        }
        return None;
    }
    if let Ok(key_hex) = key_hex {
        let bytes = Zeroizing::new(hex::decode(key_hex.trim()).ok()?);
        return <[u8; 32]>::try_from(bytes.as_slice())
            .ok()
            .map(Zeroizing::new);
    }
    let passphrase = passphrase.ok()?;
    let salt = base64::engine::general_purpose::STANDARD
        .decode(cfg.vault_salt_base64.as_ref()?.trim())
        .ok()?;
    let kek = mycloud_crypto::KeyDerivation::derive_key(&passphrase, &salt).ok()?;
    match cfg.wrapped_dmk {
        Some(ref wrapped) => mycloud_crypto::KeyDerivation::unwrap_key(&kek, wrapped).ok(),
        None => Some(kek),
    }
}

/// Runs a sync cycle that the user did not ask for, unless it should wait for an unmetered network
async fn scheduled_sync(state: Arc<DaemonSharedState>) {
    let pause_on_metered = state.daemon_config.read().await.pause_on_metered;
    if pause_on_metered && process::is_metered_connection().await {
        info!("Metered network connection detected; skipping scheduled background sync");
        return;
    }
    ipc::spawn_sync_from_state(&state).await;
}

/// Keeps the vault's processes in line with the published `SyncState`
struct Supervisor {
    manager: ProcessManager,
    state: Arc<DaemonSharedState>,
    skip_rclone: bool,
    shutdown: watch::Receiver<bool>,
    /// The vault broke down while sync was paused, so it goes back to paused afterwards
    paused_before_error: bool,
}

impl Supervisor {
    fn current_state(&self) -> SyncState {
        self.state.sync_state.borrow().clone()
    }

    /// Publishes a new state, unless the vault was locked or sync was paused in the meantime
    fn publish(&mut self, next: SyncState) {
        let paused_before_error = &mut self.paused_before_error;
        self.state.sync_state.send_if_modified(|current| {
            if matches!(
                current,
                SyncState::Locked | SyncState::SetupRequired | SyncState::Offline
            ) {
                *paused_before_error = false;
                return false;
            }
            let next = match next {
                SyncState::Error(_) => {
                    *paused_before_error |= *current == SyncState::Paused;
                    next
                }
                SyncState::Idle
                    if std::mem::take(paused_before_error) || *current == SyncState::Paused =>
                {
                    SyncState::Paused
                }
                other => other,
            };
            let changed = *current != next;
            *current = next;
            changed
        });
    }

    async fn publish_pids(&self) {
        *self.state.rclone_pid.write().await = self.manager.rclone_pid();
        *self.state.fuse_pid.write().await = self.manager.fuse_pid();
    }

    /// Starts whatever is missing and publishes the outcome. Gives up at once when the vault is locked or
    /// the daemon is told to stop; the main loop then cleans up.
    async fn start(&mut self, key: &[u8; 32]) {
        let cfg = self.state.daemon_config.read().await.clone();
        self.manager.apply_connection(&cfg).await;
        let remount = self
            .manager
            .missing_core_service(self.skip_rclone)
            .is_some();
        if remount {
            home_sync::require_vault_check();
        }

        let mut sync_state = self.state.sync_state.subscribe();
        let mut shutdown = self.shutdown.clone();
        let result = tokio::select! {
            result = self.manager.start_services(key, self.skip_rclone) => Some(result),
            _ = sync_state.wait_for(|s| matches!(s, SyncState::Locked | SyncState::SetupRequired)) => None,
            _ = shutdown.wait_for(|stop| *stop) => None,
        };
        self.publish_pids().await;

        match result {
            Some(Ok(())) if remount => {
                info!("Vault mounted");
                self.publish(SyncState::Idle);
                tokio::spawn(scheduled_sync(Arc::clone(&self.state)));
            }
            Some(Ok(())) => {}
            Some(Err(e)) => {
                error!("Failed to mount the vault: {}", e);
                self.publish(SyncState::Error(e.to_string()));
            }
            None => info!("Mounting the vault was interrupted"),
        }
    }

    async fn stop(&mut self) {
        self.manager.terminate_all().await;
        self.publish_pids().await;
    }

    /// Reacts to a state set by an IPC command or a finished sync
    async fn on_state_change(&mut self) {
        match self.current_state() {
            SyncState::Locked => {
                home_sync::cancel_active_home_sync();
                if self.manager.has_children() {
                    info!("Vault locked. Terminating active FUSE and cloud mounts...");
                    self.stop().await;
                }
                *self.state.rclone_stats.write().await = ipc::TransferStatsPayload::default();
            }
            state @ (SyncState::Connecting | SyncState::Idle) => {
                // After an unlock nothing may be left from before, e.g. mounts of another vault
                if state == SyncState::Connecting && self.manager.has_children() {
                    self.stop().await;
                }
                if self
                    .manager
                    .missing_core_service(self.skip_rclone)
                    .is_none()
                {
                    return;
                }
                let key = self.state.master_key.read().await.clone();
                match key {
                    Some(key) => self.start(&key).await,
                    None => {
                        warn!("Vault key is missing. Reverting to Locked state.");
                        let _ = self.state.sync_state.send(SyncState::Locked);
                    }
                }
            }
            _ => {}
        }
    }

    /// Restarts crashed processes and refreshes the transfer statistics
    async fn on_tick(&mut self) {
        self.manager.reap_exited();
        self.publish_pids().await;

        // `Connecting` is handled by `on_state_change`
        if matches!(
            self.current_state(),
            SyncState::Locked
                | SyncState::SetupRequired
                | SyncState::Connecting
                | SyncState::Offline
        ) {
            return;
        }
        let Some(key) = self.state.master_key.read().await.clone() else {
            return;
        };

        if let Some(name) = self.manager.missing_core_service(self.skip_rclone) {
            if !matches!(self.current_state(), SyncState::Error(_)) {
                self.publish(SyncState::Error(format!(
                    "Process '{name}' exited unexpectedly"
                )));
            }
            if self.manager.core_backoff.can_attempt() {
                let backoff = self.manager.core_backoff.record_attempt();
                warn!("Restarting '{name}' (next attempt no sooner than {backoff:?} from now)");
                self.start(&key).await;
            }
            return;
        }
        self.manager.core_backoff.record_healthy();

        match self.manager.missing_webdav(self.skip_rclone) {
            Some(name) if self.manager.webdav_backoff.can_attempt() => {
                let backoff = self.manager.webdav_backoff.record_attempt();
                warn!("Restarting '{name}' (next attempt no sooner than {backoff:?} from now)");
                self.start(&key).await;
            }
            Some(_) => {}
            None => self.manager.webdav_backoff.record_healthy(),
        }

        let stats = self.manager.query_rclone_stats().await;
        *self.state.rclone_stats.write().await = ipc::TransferStatsPayload {
            upload_speed: stats.upload_speed,
            download_speed: stats.download_speed,
            storage_used: stats.storage_used,
            storage_total: stats.storage_total,
        };
    }

    /// Starts the periodic sync. A failed sync must not stop later ones: retry from `Error` as long as the
    /// mounts are up.
    fn on_sync_interval(&self) {
        let mounted = self
            .manager
            .missing_core_service(self.skip_rclone)
            .is_none();
        if mounted && matches!(self.current_state(), SyncState::Idle | SyncState::Error(_)) {
            tokio::spawn(scheduled_sync(Arc::clone(&self.state)));
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(target_os = "linux")]
    // SAFETY: `prctl(PR_SET_DUMPABLE, 0, ...)` is a standard process hardening call with no pointers.
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }

    tracing_subscriber::fmt::init();

    let cli = Cli::parse();
    let optimizations = config::OptimizationConfig::load_embedded();

    let mount_path = expand_home_dir(&cli.mount_path);
    let socket_path = expand_home_dir(&cli.socket_path);
    let config_path = cli
        .config_path
        .unwrap_or_else(DaemonConfig::default_config_path);
    let fuse_bin = resolve_fuse_binary(cli.fuse_bin);
    let webdav_addr = cli
        .webdav_addr
        .unwrap_or_else(|| optimizations.process.webdav_bind_addr.clone());
    let vault_webdav_addr = cli
        .vault_webdav_addr
        .unwrap_or_else(|| optimizations.process.vault_webdav_bind_addr.clone());

    let _instance_lock = lock_single_instance(&socket_path)?;

    // The file holds the only copy of the passphrase-wrapped vault key. Going on with defaults would write a
    // new file over it.
    let mut initial_config = DaemonConfig::load_from(&config_path).map_err(|e| {
        home_sync::send_desktop_notification(
            "AkSync: Configuration Unreadable",
            &format!(
                "AkSync did not start, because it cannot read {}. Repair the file, or move it away and use your Recovery Key.",
                config_path.display()
            ),
        );
        format!("Cannot read {config_path:?}: {e}")
    })?;
    if let Some(remote_override) = cli.rclone_remote {
        initial_config.rclone_remote = remote_override;
    }

    // Ensure rclone.conf has the exact custom_client_id and custom_client_secret from config.toml
    // without passing client_secret on CLI arguments.
    if initial_config.rclone_configured
        && !cli.skip_rclone
        && initial_config.cloud_provider.eq_ignore_ascii_case("drive")
    {
        let cid = initial_config
            .custom_client_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let cs = initial_config
            .custom_client_secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if cid.is_some() || cs.is_some() {
            let conf_path = config::resolve_rclone_config_path(&cli.rclone_bin).await;
            if let Err(e) = config::update_rclone_conf_keys(
                &conf_path,
                &initial_config.rclone_remote,
                &[("client_id", cid), ("client_secret", cs)],
            ) {
                warn!(
                    "Failed to sync custom OAuth credentials to rclone.conf: {}",
                    e
                );
            }
        }
    }

    let raw_path = match (&cli.raw_path, std::env::var("XDG_RUNTIME_DIR")) {
        (Some(path), _) => expand_home_dir(path),
        (None, Ok(runtime_dir)) => PathBuf::from(runtime_dir).join("mycloud/raw_vault"),
        (None, Err(_)) => expand_home_dir("~/.cache/mycloud/raw_vault"),
    };

    info!("Starting MyCloud Synchronization Daemon");
    info!("RAW_MOUNT_PATH: {:?}", raw_path);
    info!("TARGET_MOUNT_PATH: {:?}", mount_path);
    info!("IPC Socket: {:?}", socket_path);
    info!("Config Path: {:?}", config_path);

    // Ephemeral password for rclone Remote Control (RC) Basic Auth
    let rc_user = "mycloud".to_string();
    let rc_pass = ipc::generate_random_token();

    // The WebDAV password is part of the servers' URL path, unless Basic Auth is requested
    let webdav_user = "mycloud".to_string();
    let webdav_pass = if process::basic_auth_enabled() {
        std::env::var("MYCLOUD_WEBDAV_PASS").unwrap_or_default()
    } else {
        let saved = initial_config
            .webdav_password
            .clone()
            .filter(|p| p.len() >= 32 && p.chars().all(|c| c.is_ascii_alphanumeric()));
        saved.unwrap_or_else(|| {
            let token = ipc::generate_random_token();
            initial_config.webdav_password = Some(token.clone());
            if let Err(e) = initial_config.save_to(&config_path) {
                warn!("Failed to save the WebDAV token: {}", e);
            }
            token
        })
    };

    let initial_master_key = debug_master_key(&initial_config);
    let initial_state = if !initial_config.is_setup_complete() {
        SyncState::SetupRequired
    } else if initial_master_key.is_some() {
        SyncState::Connecting
    } else {
        SyncState::Locked
    };
    // Dead links from a daemon that did not shut down properly
    process::remove_kde_places(&webdav_user, &webdav_addr, &vault_webdav_addr);

    let (sync_state_tx, mut sync_state_rx) = watch::channel(initial_state.clone());
    let (ipc_shutdown_tx, _) = broadcast::channel::<()>(16);
    let (app_shutdown_tx, mut app_shutdown_rx) = mpsc::channel::<()>(1);

    let process_config = ProcessConfig {
        vault_name: initial_config.vault_name.clone(),
        rclone_bin: cli.rclone_bin.clone(),
        rclone_remote: initial_config.rclone_remote.clone(),
        cloud_provider: initial_config.cloud_provider.clone(),
        rclone_root_prefix: initial_config.rclone_root_prefix.clone(),
        rc_addr: cli.rc_addr.clone(),
        webdav_rc_addr: optimizations.process.webdav_rc_bind_addr.clone(),
        rc_user: rc_user.clone(),
        rc_pass: rc_pass.clone(),
        raw_mount_path: raw_path.clone(),
        target_mount_path: mount_path.clone(),
        fuse_bin,
        webdav_addr,
        vault_webdav_addr,
        webdav_user,
        webdav_pass,
        htpasswd_path: process::htpasswd_path(),
        bwlimit: process::format_rclone_bwlimit(
            initial_config.upload_limit_kbps,
            initial_config.download_limit_kbps,
        ),
        optimizations: optimizations.clone(),
    };

    let shared_state = Arc::new(DaemonSharedState {
        sync_state: sync_state_tx,
        rclone_pid: Arc::new(RwLock::new(None)),
        fuse_pid: Arc::new(RwLock::new(None)),
        raw_mount_path: Arc::new(RwLock::new(raw_path)),
        target_mount_path: mount_path,
        config_path,
        daemon_config: Arc::new(RwLock::new(initial_config)),
        shutdown_sender: app_shutdown_tx,
        rclone_stats: Arc::new(RwLock::new(ipc::TransferStatsPayload::default())),
        rclone_bin: cli.rclone_bin,
        master_key: Arc::new(RwLock::new(None)),
        vault_init_lock: tokio::sync::Mutex::new(()),
        optimizations: optimizations.clone(),
        rc_addr: cli.rc_addr,
        rc_user,
        rc_pass,
    });
    shared_state.set_master_key(initial_master_key).await;

    // Start IPC Server immediately so UI can connect even during SetupRequired or Locked
    let ipc_server = IpcServer::new(socket_path, Arc::clone(&shared_state));
    let ipc_shutdown_rx = ipc_shutdown_tx.subscribe();
    let mut ipc_handle = tokio::spawn(async move { ipc_server.run(ipc_shutdown_rx).await });

    // Shutdown requests are collected in a task of their own, so that they also interrupt a slow mount
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sigint = signal(SignalKind::interrupt())?;
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let supervisor_shutdown_rx = shutdown_rx.clone();
    tokio::spawn(async move {
        tokio::select! {
            _ = sigint.recv() => info!("Received SIGINT (Ctrl+C) signal"),
            _ = sigterm.recv() => info!("Received SIGTERM signal"),
            _ = app_shutdown_rx.recv() => info!("Received internal shutdown request from IPC"),
        }
        let _ = shutdown_tx.send(true);
    });

    let mut supervisor = Supervisor {
        manager: ProcessManager::new(process_config),
        state: Arc::clone(&shared_state),
        skip_rclone: cli.skip_rclone,
        shutdown: supervisor_shutdown_rx,
        paused_before_error: false,
    };

    match initial_state {
        SyncState::Connecting => supervisor.on_state_change().await,
        SyncState::Locked => {
            info!("Vault is locked. Awaiting UnlockVault command via IPC...");
        }
        _ => info!("Setup is incomplete. Waiting for First-Time Setup Wizard via IPC..."),
    }

    let mut stats_interval =
        tokio::time::interval(Duration::from_millis(optimizations.sync.stats_interval_ms));
    stats_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut home_sync_interval = tokio::time::interval(Duration::from_secs(
        optimizations.sync.home_sync_interval_secs,
    ));
    home_sync_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    home_sync_interval.tick().await;

    let mut ipc_failure = None;
    loop {
        tokio::select! {
            _ = shutdown_rx.wait_for(|stop| *stop) => break,
            // Without IPC nobody could unlock, lock or stop this daemon
            ended = &mut ipc_handle => {
                let reason = match ended {
                    Ok(Ok(())) => "stopped".to_string(),
                    Ok(Err(e)) => e.to_string(),
                    Err(e) => e.to_string(),
                };
                error!("IPC server failed: {}", reason);
                ipc_failure = Some(format!("IPC server failed: {reason}"));
                break;
            }
            Ok(()) = sync_state_rx.changed() => supervisor.on_state_change().await,
            _ = home_sync_interval.tick() => supervisor.on_sync_interval(),
            _ = stats_interval.tick() => supervisor.on_tick().await,
        }
    }

    info!("Initiating graceful daemon shutdown sequence...");
    let _ = shared_state.sync_state.send(SyncState::Offline);
    home_sync::cancel_active_home_sync();

    if ipc_failure.is_none() {
        let _ = ipc_shutdown_tx.send(());
        let _ = tokio::time::timeout(Duration::from_secs(2), ipc_handle).await;
    }

    supervisor.stop().await;
    shared_state.set_master_key(None).await;

    info!("MyCloud Daemon shutdown complete");
    match ipc_failure {
        Some(reason) => Err(reason.into()),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_only_one_daemon_can_hold_the_instance_lock() {
        let dir = std::env::temp_dir().join(format!("mycloud_test_lock_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let socket = dir.join("mycloud.sock");
        let first = lock_single_instance(&socket).unwrap();
        assert!(lock_single_instance(&socket)
            .unwrap_err()
            .contains("already running"));
        drop(first);
        assert!(lock_single_instance(&socket).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
