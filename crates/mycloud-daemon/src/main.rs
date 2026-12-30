pub mod cloud_notices;
pub mod config;
pub mod device_key_store;
pub mod direction;
pub mod folder_settings;
pub mod home_sync;
pub mod ipc;
pub mod log_file;
pub mod process;
#[cfg(test)]
mod storage_tests;
pub mod transfers;
pub mod vault_identity;
pub mod versions;

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use clap::Parser;
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::{broadcast, mpsc, watch, RwLock};
use tokio::time::Instant;
use tracing::{error, info, warn};
use zeroize::Zeroizing;

use config::DaemonConfig;
use ipc::{DaemonSharedState, IpcServer, SyncState};
use process::{ProcessConfig, ProcessManager};

/// Command-line configuration for the AkSync daemon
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

    /// File for the output of the daemon and of the programs that it starts (default: the terminal)
    #[arg(long)]
    log_file: Option<PathBuf>,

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

/// Runs a sync cycle that the user did not ask for, unless it should wait for an unmetered network. Returns when it
/// has ended.
async fn scheduled_sync(state: Arc<DaemonSharedState>) {
    let pause_on_metered = state.daemon_config.read().await.pause_on_metered;
    if pause_on_metered && process::is_metered_connection().await {
        info!("Metered network connection detected; skipping scheduled background sync");
        skip_sync(&state).await;
        return;
    }
    ipc::run_sync_from_state(&state).await;
}

/// Takes the place of a sync cycle that is not wanted now. The next try comes with the usual interval.
async fn skip_sync(state: &Arc<DaemonSharedState>) {
    ipc::report_recorded_uploads(state).await;
    state.sync_status.stop_early_cycles();
}

/// Runs the first sync cycle after the vault was mounted. Until it has ended nobody knows whether all files are
/// up to date, so the state is `Syncing` from the beginning.
async fn first_sync(state: Arc<DaemonSharedState>) {
    scheduled_sync(Arc::clone(&state)).await;
    // There was perhaps no cycle at all. One that somebody else has started changes the state itself.
    state.sync_state.send_if_modified(|current| {
        let is_over = *current == SyncState::Syncing && !home_sync::is_cycle_running();
        if is_over {
            *current = SyncState::Idle;
        }
        is_over
    });
}

/// How long the upload queue must be empty before a cycle starts to confirm the uploads. They are not asked about
/// earlier.
const EARLY_SYNC_DELAY: Duration = Duration::from_secs(5);

/// Decides when a cycle starts before the usual interval is over
#[derive(Debug, Default)]
struct EarlySync {
    /// Since when nothing was left to upload
    idle_since: Option<Instant>,
}

impl EarlySync {
    /// Returns true if a cycle has to start now. `is_idle`: there is something to do, no cycle runs, and the upload
    /// queue is empty.
    fn is_due(&mut self, is_idle: bool, now: Instant) -> bool {
        if !is_idle {
            self.idle_since = None;
            return false;
        }
        let since = *self.idle_since.get_or_insert(now);
        let is_due = now.saturating_duration_since(since) >= EARLY_SYNC_DELAY;
        if is_due {
            self.idle_since = None;
        }
        is_due
    }
}

/// When the daemon was told to stop, if it was
type ShutdownRequest = watch::Receiver<Option<Instant>>;

/// Completes once the daemon has been told to stop
async fn shutdown_requested(mut request: ShutdownRequest) {
    let _ = request.wait_for(Option::is_some).await; // An error means that nobody can ask any more
}

/// How long the IPC server gets to stop
const IPC_STOP_TIMEOUT: Duration = Duration::from_secs(2);
/// How long the end of the daemon waits for file operations of an aborted sync cycle
const BLOCKING_TASKS_TIMEOUT: Duration = Duration::from_millis(500);

/// Keeps the vault's processes in line with the published `SyncState`
struct Supervisor {
    manager: ProcessManager,
    state: Arc<DaemonSharedState>,
    skip_rclone: bool,
    shutdown: ShutdownRequest,
    /// The vault broke down while sync was paused, so it goes back to paused afterwards
    paused_before_error: bool,
    early_sync: EarlySync,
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
                SyncState::Idle | SyncState::Syncing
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
        let has_services = self.manager.has_children();
        self.state
            .has_services
            .store(has_services, std::sync::atomic::Ordering::SeqCst);
    }

    /// Completes once the vault is locked or the daemon is told to stop.
    fn interrupted(&self) -> impl std::future::Future<Output = ()> {
        let mut sync_state = self.state.sync_state.subscribe();
        let shutdown = shutdown_requested(self.shutdown.clone());
        async move {
            tokio::select! {
                _ = sync_state.wait_for(|s| matches!(s, SyncState::Locked | SyncState::SetupRequired)) => {}
                () = shutdown => {}
            }
        }
    }

    /// Starts whatever is missing and publishes the outcome. Gives up at once when the vault is locked or
    /// the daemon is told to stop; the main loop then cleans up.
    async fn start(&mut self) {
        // Before the settings are read: the storage may be changing right now
        let state = Arc::clone(&self.state);
        let _services = state.services_lock.lock().await;
        // This copy of the key is wiped when the function returns, so it never outlives an interruption
        let Some(key) = self.state.master_key.read().await.clone() else {
            return;
        };
        let cfg = self.state.daemon_config.read().await.clone();
        self.manager.apply_connection(&cfg).await;
        let remount = self
            .manager
            .missing_core_service(self.skip_rclone)
            .is_some();
        if remount {
            home_sync::require_vault_check(&self.state.target_mount_path);
        }
        if self.manager.rclone_pid().is_none() && !self.skip_rclone {
            let (vault, cfg) = (self.state.target_mount_path.clone(), cfg.clone());
            let unchanged = tokio::task::spawn_blocking(move || {
                home_sync::uploads_with_unchanged_files(&vault, &cfg)
            });
            self.manager
                .set_repeatable_uploads(unchanged.await.unwrap_or_default());
        }

        let interrupted = self.interrupted();
        let result = tokio::select! {
            biased;
            () = interrupted => None,
            result = self.manager.start_services(&key, self.skip_rclone) => Some(result),
        };
        self.publish_pids().await;
        self.save_webdav_token().await;

        match result {
            Some(Ok(())) if remount => {
                info!("Vault mounted");
                self.publish(SyncState::Syncing);
                tokio::spawn(first_sync(Arc::clone(&self.state)));
                tokio::spawn(vault_identity::remember(
                    Arc::clone(&self.state),
                    cfg.storage_id,
                ));
            }
            Some(Ok(())) => {}
            Some(Err(e)) => {
                error!("Failed to mount the vault: {}", e);
                self.publish(SyncState::Error(e.to_string()));
            }
            None => info!("Mounting the vault was interrupted"),
        }
    }

    /// Saves the secret path of the WebDAV servers if it was replaced.
    async fn save_webdav_token(&self) {
        let token = self.manager.webdav_token();
        let saved = self
            .state
            .daemon_config
            .read()
            .await
            .webdav_password
            .clone();
        if process::basic_auth_enabled() || token.is_empty() || saved.as_deref() == Some(token) {
            return;
        }
        let change = |cfg: &mut DaemonConfig| {
            cfg.webdav_password = Some(token.to_string());
            Ok(())
        };
        if let Err(e) = self.state.update_config(change).await {
            warn!("Failed to save the WebDAV token: {}", e);
        }
    }

    /// Stops all services. rclone may finish its uploads first, unless `cut_short` completes.
    async fn stop(
        &mut self,
        requested_at: Instant,
        cut_short: impl std::future::Future<Output = ()>,
    ) {
        let state = Arc::clone(&self.state);
        let _services = state.services_lock.lock().await;
        // The vault is gone long before the uploads are finished, and the status must say so
        let vault_stopped = async |rclone_pid| {
            *state.rclone_pid.write().await = rclone_pid;
            *state.fuse_pid.write().await = None;
        };
        self.manager
            .terminate_all(requested_at, cut_short, vault_stopped)
            .await;
        self.publish_pids().await;
    }

    /// Stops all services while the daemon goes on running. A shutdown request ends the wait for uploads, so
    /// that the shutdown does not have to wait for this first and has nothing left to stop.
    async fn stop_for_lock(&mut self) {
        let shutdown = shutdown_requested(self.shutdown.clone());
        self.stop(Instant::now(), shutdown).await;
    }

    /// Reacts to a state set by an IPC command or a finished sync
    async fn on_state_change(&mut self) {
        match self.current_state() {
            SyncState::Locked => {
                home_sync::cancel_active_home_sync();
                *self.state.rclone_stats.write().await = ipc::TransferStatsPayload::default();
                if self.manager.has_children() {
                    info!("Vault locked. Terminating active FUSE and cloud mounts...");
                    self.stop_for_lock().await;
                } else {
                    // They may have ended by themselves
                    self.publish_pids().await;
                }
            }
            state @ (SyncState::Connecting | SyncState::Idle) => {
                // After an unlock nothing may be left from before, e.g. mounts of another vault
                if state == SyncState::Connecting && self.manager.has_children() {
                    self.stop_for_lock().await;
                }
                if self
                    .manager
                    .missing_core_service(self.skip_rclone)
                    .is_none()
                {
                    return;
                }
                if self.state.master_key.read().await.is_some() {
                    self.start().await;
                } else {
                    warn!("Vault key is missing. Reverting to Locked state.");
                    self.state.set_sync_state(SyncState::Locked);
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
        if self.state.master_key.read().await.is_none() {
            return;
        }

        if let Some(name) = self.manager.missing_core_service(self.skip_rclone) {
            if !matches!(self.current_state(), SyncState::Error(_)) {
                self.publish(SyncState::Error(format!(
                    "Process '{name}' exited unexpectedly"
                )));
            }
            if self.manager.core_backoff.can_attempt() {
                let backoff = self.manager.core_backoff.record_attempt();
                warn!("Restarting '{name}' (next attempt no sooner than {backoff:?} from now)");
                self.start().await;
            }
            return;
        }
        self.manager.core_backoff.record_healthy();

        match self.manager.missing_webdav(self.skip_rclone) {
            Some(name) if self.manager.webdav_backoff.can_attempt() => {
                let backoff = self.manager.webdav_backoff.record_attempt();
                warn!("Restarting '{name}' (next attempt no sooner than {backoff:?} from now)");
                self.start().await;
            }
            Some(_) => {}
            None => self.manager.webdav_backoff.record_healthy(),
        }
        self.reconcile_file_manager_places().await;
        self.manager.check_places().await;
        self.save_webdav_token().await;

        let is_idle = tokio::select! {
            biased;
            () = self.interrupted() => return,
            is_idle = self.is_waiting_for_confirmation() => is_idle,
        };
        if self.early_sync.is_due(is_idle, Instant::now()) {
            tokio::spawn(scheduled_sync(Arc::clone(&self.state)));
        }

        let stats = tokio::select! {
            biased;
            () = self.interrupted() => return,
            stats = self.manager.query_rclone_stats() => stats,
        };
        *self.state.rclone_stats.write().await = ipc::TransferStatsPayload {
            upload_speed: stats.upload_speed,
            download_speed: stats.download_speed,
            storage_used: stats.storage_used,
            storage_total: stats.storage_total,
        };
    }

    /// Returns true if files are pending although rclone has nothing left to upload, and no cycle runs.
    async fn is_waiting_for_confirmation(&self) -> bool {
        self.current_state() == SyncState::Idle
            && self.state.sync_status.wants_early_cycle()
            && self.manager.has_empty_upload_queue().await
    }

    /// Applies changes to `file_manager_places` immediately while the vault stays mounted.
    async fn on_places_changed(&mut self) {
        let state = Arc::clone(&self.state);
        let _services = state.services_lock.lock().await;
        let enabled = self.state.daemon_config.read().await.file_manager_places;
        let can_serve = !matches!(
            self.current_state(),
            SyncState::Locked
                | SyncState::SetupRequired
                | SyncState::Connecting
                | SyncState::Offline
        ) && self.state.master_key.read().await.is_some();

        self.manager
            .sync_file_manager_places(enabled, self.skip_rclone)
            .await;

        if enabled && can_serve {
            if !self.skip_rclone && self.manager.webdav_pid().is_none() {
                if let Err(e) = self.manager.spawn_webdav().await {
                    warn!("Failed to spawn rclone WebDAV: {}", e);
                }
            }
            if self.manager.fuse_pid().is_some() && self.manager.vault_webdav_pid().is_none() {
                if let Err(e) = self.manager.spawn_vault_webdav().await {
                    warn!("Failed to spawn Vault WebDAV server: {}", e);
                }
            }
            self.save_webdav_token().await;
        }
        self.publish_pids().await;
    }

    /// Ensures running WebDAV servers match `file_manager_places`. If the places are off, uploads that wait for the cloud
    /// drive are found by `start_services`, and here the server is stopped once they are finished.
    async fn reconcile_file_manager_places(&mut self) {
        let enabled = self.state.daemon_config.read().await.file_manager_places;
        if enabled {
            if self.manager.file_manager_places_enabled() != enabled {
                self.on_places_changed().await;
            }
            return;
        }
        let had_any = self.manager.webdav_pid().is_some()
            || self.manager.vault_webdav_pid().is_some()
            || self.manager.file_manager_places_enabled();
        if had_any {
            self.manager
                .sync_file_manager_places(false, self.skip_rclone)
                .await;
            self.publish_pids().await;
        }
    }

    /// Starts the periodic sync. A failed sync must not stop later ones: retry from `Error` as long as the
    /// mounts are up.
    fn on_sync_interval(&self) {
        let mounted = self
            .manager
            .missing_core_service(self.skip_rclone)
            .is_none();
        let may_start = match self.current_state() {
            SyncState::Idle | SyncState::Error(_) => true,
            // Left behind by a cycle that could not begin
            SyncState::Syncing => !home_sync::is_cycle_running(),
            SyncState::SetupRequired
            | SyncState::Locked
            | SyncState::Connecting
            | SyncState::Paused
            | SyncState::Offline => false,
        };
        if mounted && may_start {
            tokio::spawn(scheduled_sync(Arc::clone(&self.state)));
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let runtime = tokio::runtime::Runtime::new()?;
    let result = runtime.block_on(run());
    // An aborted sync cycle may still be copying a large local file. It replaces files only when a copy is
    // complete, so it can be left behind.
    runtime.shutdown_timeout(BLOCKING_TASKS_TIMEOUT);
    result
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(target_os = "linux")]
    // SAFETY: `prctl(PR_SET_DUMPABLE, 0, ...)` is a standard process hardening call with no pointers.
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }

    let cli = Cli::parse();
    log_file::start(cli.log_file.as_deref());
    if let Some(path) = cli.log_file.clone() {
        tokio::spawn(log_file::keep_small(path));
    }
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

    info!(target: "aksync", "Starting the daemon, version {}", env!("CARGO_PKG_VERSION"));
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
    // In the background, because deleting a large cache takes a while
    let storage_id = initial_config.storage_id.clone();
    tokio::task::spawn_blocking(move || {
        match process::remove_unused_caches(storage_id.as_deref()) {
            Ok(removed) => {
                for dir in removed {
                    info!("Removed {dir:?}, the cache of an earlier storage");
                }
            }
            Err(e) => warn!("Could not look for the caches of earlier storages: {e}"),
        }
    });

    if let Err(e) = home_sync::prepare_sync_state_dir(&mount_path) {
        warn!("Could not prepare the directory for the state of the sync: {e}");
    }

    let (sync_state_tx, mut sync_state_rx) = watch::channel(initial_state.clone());
    let (ipc_shutdown_tx, _) = broadcast::channel::<()>(16);
    let (app_shutdown_tx, mut app_shutdown_rx) = mpsc::channel::<()>(1);

    let process_config = ProcessConfig {
        vault_name: initial_config.vault_name.clone(),
        rclone_bin: cli.rclone_bin.clone(),
        rclone_remote: initial_config.rclone_remote.clone(),
        cloud_provider: initial_config.cloud_provider.clone(),
        rclone_root_prefix: initial_config.rclone_root_prefix.clone(),
        storage_id: initial_config.storage_id.clone(),
        vault_identity: None,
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
        file_manager_places: initial_config.file_manager_places,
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
        services_lock: tokio::sync::Mutex::new(()),
        has_services: AtomicBool::new(false),
        shutting_down: AtomicBool::new(false),
        places_changed: Arc::new(tokio::sync::Notify::new()),
        device_key_store: Arc::new(device_key_store::SecretServiceKeyStore::new()),
        store_timeouts: device_key_store::StoreTimeouts::default(),
        auto_unlock: device_key_store::AutoUnlockState::default(),
        auto_unlock_lock: tokio::sync::Mutex::new(()),
        socket: std::sync::Mutex::default(),
        sync_status: home_sync::SyncStatusBoard::default(),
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
    let (shutdown_tx, shutdown_rx) = watch::channel(None);
    let supervisor_shutdown_rx = shutdown_rx.clone();
    tokio::spawn(cloud_notices::follow(Arc::clone(&shared_state)));
    tokio::spawn(home_sync::overdue_edits::follow(Arc::clone(&shared_state)));
    let shutdown_state = Arc::clone(&shared_state);
    tokio::spawn(async move {
        tokio::select! {
            _ = sigint.recv() => info!("Received SIGINT (Ctrl+C) signal"),
            _ = sigterm.recv() => info!("Received SIGTERM signal"),
            _ = app_shutdown_rx.recv() => info!("Received internal shutdown request from IPC"),
        }
        let requested_at = Instant::now();
        // Here and not in the main loop, which may be busy with a lock or a mount
        shutdown_state.begin_shutdown().await;
        let _ = shutdown_tx.send(Some(requested_at));
    });

    let mut supervisor = Supervisor {
        manager: ProcessManager::new(process_config),
        state: Arc::clone(&shared_state),
        skip_rclone: cli.skip_rclone,
        shutdown: supervisor_shutdown_rx,
        paused_before_error: false,
        early_sync: EarlySync::default(),
    };

    match initial_state {
        SyncState::Connecting => supervisor.on_state_change().await,
        SyncState::Locked => {
            info!("Vault is locked. Awaiting UnlockVault command via IPC...");
            ipc::spawn_startup_auto_unlock(Arc::clone(&shared_state)).await;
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
            // In this order: a shutdown must not start with other work
            biased;
            () = shutdown_requested(shutdown_rx.clone()) => break,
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
            () = shared_state.places_changed.notified() => supervisor.on_places_changed().await,
            _ = home_sync_interval.tick() => supervisor.on_sync_interval(),
            _ = stats_interval.tick() => supervisor.on_tick().await,
        }
    }

    info!("Initiating graceful daemon shutdown sequence...");
    // Everything below shares one time limit that began with the request
    let requested_at = (*shutdown_rx.borrow()).unwrap_or_else(Instant::now);
    // Not done yet if the IPC server failed
    shared_state.begin_shutdown().await;

    if ipc_failure.is_none() {
        let _ = ipc_shutdown_tx.send(());
        let limit = (Instant::now() + IPC_STOP_TIMEOUT).min(requested_at + process::STOP_LIMIT);
        let _ = tokio::time::timeout_at(limit, ipc_handle).await;
    }

    supervisor.stop(requested_at, std::future::pending()).await;

    info!(target: "aksync", "The daemon has stopped");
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
        // A program that another test starts at this moment holds a copy of the lock until its exec
        let deadline = Instant::now() + std::time::Duration::from_secs(10);
        while let Err(e) = lock_single_instance(&socket) {
            assert!(Instant::now() < deadline, "{e}");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A supervisor of an unlocked vault with a running mount whose upload never finishes
    async fn uploading_supervisor() -> (Supervisor, watch::Sender<Option<Instant>>) {
        use process::fake_rc;
        let addr = fake_rc::serve(|command, _| fake_rc::reply(command, true)).await;
        let mut manager = fake_rc::manager(
            &addr,
            fake_rc::child("exec sleep 30"),
            Duration::from_secs(10),
        );
        fake_rc::set_fuse(&mut manager, fake_rc::child("exec sleep 30"));
        let state = Arc::new(DaemonSharedState {
            sync_state: watch::channel(SyncState::Idle).0,
            rclone_pid: Arc::new(RwLock::new(manager.rclone_pid())),
            fuse_pid: Arc::new(RwLock::new(manager.fuse_pid())),
            raw_mount_path: Arc::new(RwLock::new(PathBuf::from("/nonexistent/raw"))),
            target_mount_path: PathBuf::from("/nonexistent/vault"),
            config_path: PathBuf::from("/nonexistent/config.toml"),
            daemon_config: Arc::new(RwLock::new(DaemonConfig::default())),
            shutdown_sender: mpsc::channel(1).0,
            rclone_stats: Arc::new(RwLock::new(ipc::TransferStatsPayload::default())),
            rclone_bin: "true".to_string(),
            master_key: Arc::new(RwLock::new(None)),
            vault_init_lock: tokio::sync::Mutex::new(()),
            services_lock: tokio::sync::Mutex::new(()),
            has_services: AtomicBool::new(false),
            shutting_down: AtomicBool::new(false),
            places_changed: Arc::new(tokio::sync::Notify::new()),
            device_key_store: Arc::new(device_key_store::UnavailableDeviceKeyStore),
            store_timeouts: device_key_store::StoreTimeouts::default(),
            auto_unlock: device_key_store::AutoUnlockState::default(),
            auto_unlock_lock: tokio::sync::Mutex::new(()),
            socket: std::sync::Mutex::default(),
            sync_status: home_sync::SyncStatusBoard::default(),
            optimizations: config::OptimizationConfig::default(),
            rc_addr: addr,
            rc_user: "mycloud".to_string(),
            rc_pass: "test".to_string(),
        });
        state.set_master_key(Some(Zeroizing::new([7; 32]))).await;
        let (shutdown_tx, shutdown) = watch::channel(None);
        let supervisor = Supervisor {
            manager,
            state,
            skip_rclone: true,
            shutdown,
            paused_before_error: false,
            early_sync: EarlySync::default(),
        };
        (supervisor, shutdown_tx)
    }

    async fn wait_until_vault_is_stopped(state: &DaemonSharedState) {
        while state.fuse_pid.read().await.is_some() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn test_shutdown_request_ends_the_wait_of_a_lock() {
        let _lock = home_sync::TEST_SYNC_MUTEX.lock().await;
        let (mut supervisor, shutdown_tx) = uploading_supervisor().await;
        let state = Arc::clone(&supervisor.state);
        // As the IPC command does
        state.set_master_key(None).await;
        state.sync_state.send_replace(SyncState::Locked);

        let start = Instant::now();
        let shut_down = async {
            wait_until_vault_is_stopped(&state).await;
            // Published during the wait: the vault is gone, rclone still works
            assert!(state.rclone_pid.read().await.is_some());
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert!(state.rclone_pid.read().await.is_some());
            shutdown_tx.send_replace(Some(Instant::now()));
        };
        tokio::join!(supervisor.on_state_change(), shut_down);
        assert!(start.elapsed() >= Duration::from_millis(200));
        assert!(!supervisor.manager.has_children());
        assert!(state.rclone_pid.read().await.is_none());

        // Nothing is left to stop for the shutdown itself
        state.begin_shutdown().await;
        supervisor
            .stop(Instant::now(), std::future::pending())
            .await;
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn test_unlock_during_the_wait_of_a_lock_is_not_lost() {
        let _lock = home_sync::TEST_SYNC_MUTEX.lock().await;
        let (mut supervisor, shutdown_tx) = uploading_supervisor().await;
        let state = Arc::clone(&supervisor.state);
        let mut changes = state.sync_state.subscribe();
        state.set_master_key(None).await;
        state.sync_state.send_replace(SyncState::Locked);
        changes.changed().await.unwrap();

        let unlock = async {
            wait_until_vault_is_stopped(&state).await;
            state.set_master_key(Some(Zeroizing::new([7; 32]))).await;
            state.sync_state.send_replace(SyncState::Connecting);
            // Stands in for the end of the uploads, which would take too long here
            shutdown_tx.send_replace(Some(Instant::now()));
            tokio::task::yield_now().await;
        };
        tokio::join!(supervisor.on_state_change(), unlock);
        assert!(!supervisor.manager.has_children());
        assert!(state.master_key.read().await.is_some());
        assert_eq!(*state.sync_state.borrow(), SyncState::Connecting);
        shutdown_tx.send_replace(None);

        // The main loop sees the change and starts the vault. The stand-in for mycloud-fuse exits at once,
        // so the error proves that the start was tried.
        assert!(changes.has_changed().unwrap());
        supervisor.on_state_change().await;
        assert!(matches!(*state.sync_state.borrow(), SyncState::Error(_)));
    }

    #[test]
    fn test_early_cycle_starts_after_five_seconds_without_uploads() {
        let start = Instant::now();
        let at = |secs: f32| start + Duration::from_secs_f32(secs);
        let mut early = EarlySync::default();
        // Idle at second 0, 2 and 4, and then something is in the queue again
        let looks = [
            (0.0, true),
            (2.0, true),
            (4.0, true),
            (4.5, false),
            (5.0, true),
            (9.9, true),
        ];
        for (secs, is_idle) in looks {
            assert!(!early.is_due(is_idle, at(secs)), "{secs}");
        }
        assert!(early.is_due(true, at(10.0)));
        // The next one needs its own time
        assert!(!early.is_due(true, at(10.1)));
        assert!(early.is_due(true, at(15.1)));
    }

    #[tokio::test]
    async fn test_early_cycle_waits_for_the_upload_queue() {
        use process::fake_rc;
        static UPLOADING: AtomicBool = AtomicBool::new(true);
        let addr = fake_rc::serve(|command, _| {
            fake_rc::reply(command, UPLOADING.load(std::sync::atomic::Ordering::SeqCst))
        })
        .await;
        let child = fake_rc::child("exec sleep 30");
        let (mut supervisor, _shutdown) = uploading_supervisor().await;
        supervisor.manager = fake_rc::manager(&addr, child, Duration::from_secs(1));
        // Nothing is pending
        assert!(!supervisor.is_waiting_for_confirmation().await);
        supervisor.state.sync_status.set_pending(3);
        assert!(!supervisor.is_waiting_for_confirmation().await);
        UPLOADING.store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(supervisor.is_waiting_for_confirmation().await);
        supervisor.state.sync_state.send_replace(SyncState::Paused);
        assert!(!supervisor.is_waiting_for_confirmation().await);
    }

    #[tokio::test]
    async fn test_skipped_cycle_is_not_tried_again_early() {
        let (supervisor, _shutdown) = uploading_supervisor().await;
        let mut config = supervisor.state.daemon_config.write().await;
        config.selected_sync_folders = vec!["Documents".to_string()];
        drop(config);
        let status = &supervisor.state.sync_status;
        status.set_pending(3);
        assert!(status.wants_early_cycle());
        skip_sync(&supervisor.state).await;
        assert!(!status.wants_early_cycle());
        // After a cycle that has found something new
        status.set_pending(2);
        assert!(status.wants_early_cycle());
    }

    #[tokio::test]
    async fn test_state_is_idle_only_after_the_first_cycle() {
        let _lock = home_sync::TEST_SYNC_MUTEX.lock().await;
        let (mut supervisor, _shutdown) = uploading_supervisor().await;
        let state = Arc::clone(&supervisor.state);
        for (before, after) in [
            (SyncState::Connecting, SyncState::Syncing),
            (SyncState::Paused, SyncState::Paused),
            (SyncState::Locked, SyncState::Locked),
        ] {
            state.sync_state.send_replace(before);
            supervisor.publish(SyncState::Syncing);
            assert_eq!(*state.sync_state.borrow(), after);
        }
        // No folder is selected, so there is nothing to wait for
        state.sync_state.send_replace(SyncState::Syncing);
        first_sync(Arc::clone(&state)).await;
        assert_eq!(*state.sync_state.borrow(), SyncState::Idle);
        // A lock during the cycle stays
        state.sync_state.send_replace(SyncState::Locked);
        first_sync(Arc::clone(&state)).await;
        assert_eq!(*state.sync_state.borrow(), SyncState::Locked);
    }

    #[tokio::test]
    async fn test_key_is_gone_during_the_wait_of_a_shutdown() {
        let _lock = home_sync::TEST_SYNC_MUTEX.lock().await;
        let (mut supervisor, _shutdown_tx) = uploading_supervisor().await;
        let state = Arc::clone(&supervisor.state);
        state.begin_shutdown().await;
        assert!(state.master_key.read().await.is_none());

        let (end_wait, wait_ended) = tokio::sync::oneshot::channel::<()>();
        let late_unlock = async {
            wait_until_vault_is_stopped(&state).await;
            // Also after something has overwritten the state
            state.sync_state.send_replace(SyncState::Locked);
            state.set_master_key(Some(Zeroizing::new([7; 32]))).await;
            assert!(state.master_key.read().await.is_none());
            end_wait.send(()).unwrap();
        };
        let cut_short = async {
            let _ = wait_ended.await;
        };
        tokio::join!(supervisor.stop(Instant::now(), cut_short), late_unlock);
        assert!(!supervisor.manager.has_children());
    }

    #[tokio::test]
    async fn test_missing_key_does_not_overwrite_the_shutdown() {
        let _lock = home_sync::TEST_SYNC_MUTEX.lock().await;
        let (mut supervisor, _shutdown_tx) = uploading_supervisor().await;
        let state = Arc::clone(&supervisor.state);
        // The main loop was about to handle an earlier state
        state.begin_shutdown().await;
        supervisor
            .stop(Instant::now(), std::future::ready(()))
            .await;
        state.sync_state.send_replace(SyncState::Idle);
        supervisor.on_state_change().await;
        assert_eq!(*state.sync_state.borrow(), SyncState::Idle);
    }
}
