use mycloud_crypto::{
    hash_long_cipher_name, is_longname_sidecar, looks_encrypted, CHUNK_NONCE_SIZE_V3,
    DIRIV_FILENAME, FILE_ID_SIZE, HEADER_SIZE_V3, HEADER_TAG_SIZE, LONGNAME_SUFFIX, MAGIC_V3,
};
use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::process::{Child, Command};
use tokio::time::sleep;
use tracing::{error, info, warn};

#[derive(Error, Debug)]
pub enum ProcessError {
    #[error("Failed to spawn subprocess '{name}': {source}")]
    SpawnFailed {
        name: &'static str,
        source: std::io::Error,
    },

    #[error("Subprocess '{0}' exited prematurely")]
    ProcessExited(&'static str),

    #[error("Rclone RC API readiness check timed out after {0:?}")]
    RcReadinessTimeout(Duration),

    #[error("{name} does not run on {addr}; another process may have the port")]
    PlaceNotServed { name: &'static str, addr: String },

    #[error("{0}")]
    VaultMissing(&'static str),

    #[error("{0}")]
    RcloneTooOld(String),

    #[error("Mount at {path:?} timed out after {timeout:?}")]
    MountTimeout { path: PathBuf, timeout: Duration },

    #[error("Reqwest HTTP error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
}

/// Lazily unmounts a path using fusermount3 / fusermount to cleanly release any stale FUSE mounts
pub fn unmount_path_lazy(path: &Path) {
    let _ = std::process::Command::new("fusermount3")
        .arg("-u")
        .arg("-z")
        .arg(path)
        .output();
    let _ = std::process::Command::new("fusermount")
        .arg("-u")
        .arg("-z")
        .arg(path)
        .output();
}

/// Returns true if `args` is an `rclone mount`/`rclone serve` started by AkSync that listens on `addr`.
/// The user's own rclone processes must never match, even on the same port.
fn is_aksync_rclone_on_addr(args: &[&str], addr: &str) -> bool {
    let is_rclone = args
        .first()
        .and_then(|bin| Path::new(bin).file_name())
        .is_some_and(|name| name == "rclone");
    let has_option = |name: &str, value: &str| args.windows(2).any(|w| w == [name, value]);
    is_rclone
        && matches!(args.get(1), Some(&"mount") | Some(&"serve"))
        && (has_option("--addr", addr) || has_option("--rc-addr", addr))
        && (has_option("--rc-user", "mycloud")
            || args
                .windows(2)
                .any(|w| w[0] == "--cache-dir" && w[1].contains("/mycloud/")))
}

/// Returns true for interactive `rclone config create` / `rclone authorize` runs, which hold OAuth port 53682.
fn is_rclone_oauth(args: &[&str]) -> bool {
    let is_rclone = args
        .first()
        .and_then(|bin| Path::new(bin).file_name())
        .is_some_and(|name| name == "rclone");
    is_rclone
        && (args.get(1) == Some(&"authorize")
            || (args.get(1..3) == Some(&["config", "create"][..])
                && args.contains(&"config_is_local")))
}

/// Sends SIGTERM to this user's processes whose argv matches, then waits up to 3s for them to exit
/// so that their ports and cache directories are free again.
fn terminate_matching_processes(matches: impl Fn(&[&str]) -> bool) {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: `getuid` always succeeds and takes no arguments.
    let uid = unsafe { libc::getuid() };
    let own_pid = std::process::id() as i32;
    let mut pids = Vec::new();
    for entry in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let pid = match entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<i32>().ok())
        {
            Some(pid) if pid != own_pid => pid,
            _ => continue,
        };
        if !entry.metadata().is_ok_and(|m| m.uid() == uid) {
            continue;
        }
        let cmdline = std::fs::read(entry.path().join("cmdline")).unwrap_or_default();
        let cmdline = String::from_utf8_lossy(&cmdline);
        let args: Vec<&str> = cmdline.trim_end_matches('\0').split('\0').collect();
        if matches(&args) {
            info!("Stopping stale rclone process (PID {})", pid);
            // SAFETY: plain signal to a PID owned by this user.
            unsafe { libc::kill(pid, libc::SIGTERM) };
            pids.push(pid);
        }
    }
    for _ in 0..30 {
        // An empty or missing cmdline means the process has exited (or is a zombie)
        pids.retain(|pid| {
            std::fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|c| !c.is_empty())
        });
        if pids.is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Stops leftover AkSync rclone processes listening on `addr` (`host:port`)
pub fn cleanup_stale_port_processes(addr: &str) {
    terminate_matching_processes(|args| is_aksync_rclone_on_addr(args, addr));
}

/// Like `cleanup_stale_port_processes`, but a lock or shutdown can interrupt the caller while it waits.
async fn stop_stale_processes(addr: &str) {
    let addr = addr.to_string();
    let cleanup = tokio::task::spawn_blocking(move || cleanup_stale_port_processes(&addr));
    if let Err(e) = cleanup.await {
        warn!("Could not look for stale rclone processes: {}", e);
    }
}

/// Stops stale rclone OAuth helpers holding port 53682
pub fn cleanup_stale_rclone_oauth() {
    terminate_matching_processes(is_rclone_oauth);
}

/// Prepares a mountpoint directory, ensuring it is unmounted and completely empty.
/// This prevents rclone and FUSE mounts from failing when --allow-non-empty is disabled.
pub fn prepare_empty_mountpoint(path: &Path) -> Result<(), std::io::Error> {
    // 1. Unmount any dangling mount
    unmount_path_lazy(path);
    std::thread::sleep(Duration::from_millis(50));

    // 2. Double-check if still in mountinfo
    if let Ok(mountinfo) = std::fs::read_to_string("/proc/self/mountinfo") {
        if is_mountpoint_ready(&mountinfo, path, "fuse") {
            warn!(
                "Mountpoint {:?} still reported mounted, issuing second unmount",
                path
            );
            unmount_path_lazy(path);
            std::thread::sleep(Duration::from_millis(150));
        }
    }

    if !path.exists() {
        std::fs::create_dir_all(path)?;
        return Ok(());
    }

    // 3. Confirm path is NOT mounted before touching any file inside it
    let is_mounted = std::fs::read_to_string("/proc/self/mountinfo")
        .map(|info| is_mountpoint_ready(&info, path, "fuse"))
        .unwrap_or(false);

    if is_mounted {
        warn!(
            "Cannot clean mountpoint {:?}: still actively mounted in kernel",
            path
        );
        return Ok(());
    }

    // 4. Safe to clean stale unmounted files or quarantine unexpected leftover files.
    // The quarantine is a sibling of the mountpoint: a rename only works within one filesystem, and
    // these may be the user's only copies, so they must not end up in a RAM-backed runtime directory.
    if let Ok(entries) = std::fs::read_dir(path) {
        let mut quarantine_dir_opt: Option<PathBuf> = None;
        for entry in entries.flatten() {
            let child = entry.path();
            let file_name = entry.file_name();
            let file_name_str = file_name.to_string_lossy();

            if file_name_str == ".nomedia"
                || file_name_str == ".directory"
                || file_name_str == ".aksync_diriv"
                || file_name_str == ".aksync_vault.json"
            {
                info!(
                    "Removing harmless marker file from unmounted mount point {:?}: {:?}",
                    path, child
                );
                let _ = std::fs::remove_file(&child);
            } else {
                let q_dir = match &quarantine_dir_opt {
                    Some(dir) => dir.clone(),
                    None => {
                        let sec = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        let sub = format!("recovery_{}_{}", std::process::id(), sec);
                        let q = path
                            .parent()
                            .unwrap_or(Path::new("/"))
                            .join("unmounted_recovery")
                            .join(sub);
                        std::fs::create_dir_all(&q)?;
                        quarantine_dir_opt = Some(q.clone());
                        crate::home_sync::send_desktop_notification(
                            "AkSync: Files Moved",
                            &format!(
                                "Files written to {} while the vault was not mounted were moved to {}",
                                path.display(),
                                q.display()
                            ),
                        );
                        q
                    }
                };
                let dest = q_dir.join(&file_name);
                warn!(
                    "Moving unexpected file/dir from unmounted mountpoint {:?} to quarantine {:?}",
                    child, dest
                );
                std::fs::rename(&child, &dest)?;
            }
        }
    }

    Ok(())
}

/// Formats a clean rclone remote target string combining remote name, optional root prefix (bucket/subfolder),
/// and optional vault subpath.
pub fn format_remote_spec(
    remote: &str,
    root_prefix: Option<&str>,
    subpath: Option<&str>,
) -> String {
    let remote_clean = remote.trim().trim_end_matches(':').trim();
    let prefix_clean = root_prefix
        .map(|p| p.trim().trim_matches('/'))
        .filter(|p| !p.is_empty());
    let sub_clean = subpath
        .map(|s| s.trim().trim_matches('/'))
        .filter(|s| !s.is_empty());

    match (prefix_clean, sub_clean) {
        (None, None) => format!("{remote_clean}:"),
        (Some(p), None) => format!("{remote_clean}:{p}"),
        (None, Some(s)) => format!("{remote_clean}:{s}"),
        (Some(p), Some(s)) => format!("{remote_clean}:{p}/{s}"),
    }
}

/// Returns true only when the active remote is Google Drive (`type = drive`),
/// guarding Google-Drive-only flags such as `--drive-pacer-*`.
pub fn is_google_drive_provider(cloud_provider: &str, remote: &str) -> bool {
    if let Some(detected) = crate::config::get_rclone_remote_type(remote) {
        return detected.eq_ignore_ascii_case("drive");
    }
    cloud_provider.trim().eq_ignore_ascii_case("drive")
}

/// Escapes XML special characters (`&`, `<`, `>`, `"`, `'`) for safe insertion into KDE XBEL files.
pub fn escape_xml(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            c => escaped.push(c),
        }
    }
    escaped
}

/// Formats a KDE Dolphin Places XML `<bookmark>` entry for the configured cloud provider WebDAV mount.
pub fn format_kde_cloud_bookmark(href: &str, title: &str) -> String {
    let escaped_href = escape_xml(href);
    let escaped_title = escape_xml(title);
    format!(
        " <bookmark href=\"{}\">\n  <title>{}</title>\n  <info>\n   <metadata owner=\"http://freedesktop.org\">\n    <bookmark:icon name=\"folder-cloud\"/>\n   </metadata>\n   <metadata owner=\"http://www.kde.org\">\n    <ID>mycloud-gdrive-webdav</ID>\n    <isSystemItem>false</isSystemItem>\n    <IsHidden>false</IsHidden>\n   </metadata>\n  </info>\n </bookmark>\n",
        escaped_href, escaped_title
    )
}

/// Returns the sanitized cloud folder path for a vault: `Aksync/<vault_name>`
pub fn get_remote_vault_path(vault_name: &str) -> String {
    let clean: String = vault_name
        .trim()
        .chars()
        .filter(|c| c.is_alphanumeric() || *c == '_' || *c == '-' || *c == ' ')
        .collect();
    let final_name = if clean.trim().is_empty() {
        "Vault"
    } else {
        clean.trim()
    };
    format!("Aksync/{}", final_name)
}

/// Ensures an address string binds strictly to localhost (127.0.0.1)
pub fn ensure_localhost_addr(addr: &str) -> String {
    if let Some((_host, port)) = addr.rsplit_once(':') {
        format!("127.0.0.1:{}", port)
    } else {
        format!("127.0.0.1:{}", addr)
    }
}

/// Unescapes octal sequences (e.g. \040 -> space) generated by Linux kernel in /proc/self/mountinfo
pub fn unescape_octal(s: &str) -> String {
    let mut result = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            let mut octal = String::new();
            for _ in 0..3 {
                if let Some(&next_c) = chars.peek() {
                    if next_c.is_digit(8) {
                        octal.push(chars.next().unwrap());
                    } else {
                        break;
                    }
                }
            }
            if octal.len() == 3 {
                if let Ok(byte) = u8::from_str_radix(&octal, 8) {
                    result.push(byte as char);
                    continue;
                }
            }
            result.push('\\');
            result.push_str(&octal);
        } else {
            result.push(c);
        }
    }
    result
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            c => out.push(c.as_os_str()),
        }
    }
    out
}

fn is_mountpoint_ready_with_canonical(
    mountinfo_content: &str,
    target_path: &Path,
    canonical_target: Option<&Path>,
    fstype_prefix: &str,
) -> bool {
    let lex_target = normalize_lexical(target_path);
    for line in mountinfo_content.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        // mountinfo format:
        // 0: mount ID, 1: parent ID, 2: major:minor, 3: root, 4: mount point, 5: mount options
        // ... optional fields ... separator "-" ... fstype
        if parts.len() < 7 {
            continue;
        }

        let mount_point = unescape_octal(parts[4]);
        let mp_path = Path::new(&mount_point);

        // Pure in-memory comparison: never call mp_path.canonicalize() inside the mountinfo loop
        // because an unrelated hung mount (e.g. stale NFS/FUSE) would block indefinitely.
        let matches_path = mp_path == target_path
            || normalize_lexical(mp_path) == lex_target
            || canonical_target.map(|ct| ct == mp_path).unwrap_or(false);

        if !matches_path {
            continue;
        }

        if let Some(dash_idx) = parts.iter().position(|&p| p == "-") {
            if dash_idx + 1 < parts.len() {
                let fstype = parts[dash_idx + 1];
                if fstype.starts_with(fstype_prefix) {
                    return true;
                }
            }
        }
    }
    false
}

/// Checks whether target_path is mounted with a filesystem type matching fstype_prefix in /proc/self/mountinfo
pub fn is_mountpoint_ready(
    mountinfo_content: &str,
    target_path: &Path,
    fstype_prefix: &str,
) -> bool {
    let canonical_target = target_path.canonicalize().ok();
    is_mountpoint_ready_with_canonical(
        mountinfo_content,
        target_path,
        canonical_target.as_deref(),
        fstype_prefix,
    )
}

/// Returns true if the process has exited. The caller clears its slot, so the supervisor sees it missing.
fn has_exited(child: &mut Option<Child>) -> bool {
    child
        .as_mut()
        .is_some_and(|c| matches!(c.try_wait(), Ok(Some(_))))
}

/// How far rclone is with the uploads of earlier runs while the vault opens. It uploads them while it still asks the
/// cloud about the others, and only the uploads can be seen from outside.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct OpeningProgress {
    /// Files that waited when rclone was started
    pub total: u64,
    pub left: u64,
    /// How long the rest takes at the speed so far; `None` as long as that says nothing
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_secs: Option<u64>,
}

impl OpeningProgress {
    /// Before this time the speed is mostly chance
    const MIN_MEASURED: Duration = Duration::from_secs(20);

    fn new(total: u64, left: u64, elapsed: Duration) -> Self {
        let left = left.min(total);
        let done = total - left;
        let is_measured = done > 0 && elapsed >= Self::MIN_MEASURED;
        Self {
            total,
            left,
            remaining_secs: is_measured.then(|| elapsed.as_secs().saturating_mul(left) / done),
        }
    }
}

/// How long to wait between two counts of the waiting files, if the last one took `count_time`. Reading the notes of
/// a large cache must not keep the disk busy.
fn recount_pause(count_time: Duration) -> Duration {
    count_time.saturating_mul(10).max(Duration::from_secs(2))
}

/// How long rclone may take to mount with `leftover_files` in its cache that are not uploaded
fn mount_time_limit(base: Duration, leftover_files: u64) -> Duration {
    let files = u32::try_from(leftover_files).unwrap_or(u32::MAX);
    base.saturating_add(LEFTOVER_UPLOAD_CHECK_LIMIT.saturating_mul(files))
}

/// Awaits until target_path appears in /proc/self/mountinfo with a filesystem starting with fstype_prefix.
/// Gives up at once when the mounting process `child` exits.
async fn wait_for_mount(
    name: &'static str,
    child: &mut Option<Child>,
    path: &Path,
    fstype_prefix: &str,
    timeout: Duration,
    retry_interval: Duration,
) -> Result<(), ProcessError> {
    let start = tokio::time::Instant::now();
    info!(
        "Awaiting mount readiness at {:?} with fstype prefix '{}' (timeout: {:?})",
        path, fstype_prefix, timeout
    );

    let path_for_canon = path.to_path_buf();
    let canonical_target = tokio::task::spawn_blocking(move || path_for_canon.canonicalize().ok())
        .await
        .ok()
        .flatten();

    while start.elapsed() < timeout {
        if let Ok(content) = tokio::fs::read_to_string("/proc/self/mountinfo").await {
            if is_mountpoint_ready_with_canonical(
                &content,
                path,
                canonical_target.as_deref(),
                fstype_prefix,
            ) {
                info!("Mount point at {:?} is confirmed ready", path);
                return Ok(());
            }
        }
        if has_exited(child) {
            *child = None;
            return Err(ProcessError::ProcessExited(name));
        }
        sleep(retry_interval).await;
    }

    Err(ProcessError::MountTimeout {
        path: path.to_path_buf(),
        timeout,
    })
}

pub fn expand_cache_dir(name: &str) -> PathBuf {
    let base = if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR") {
        PathBuf::from(runtime_dir).join("mycloud")
    } else if let Ok(home) = std::env::var("HOME") {
        PathBuf::from(home).join(".cache/mycloud")
    } else {
        std::env::temp_dir().join("mycloud")
    };
    let dir = base.join(name);
    let _ = std::fs::create_dir_all(&dir);
    dir
}

/// Cache directory on disk that survives a logout, unlike the RAM-backed one from `expand_cache_dir`.
/// Needed for caches that hold uploads rclone has not finished yet.
fn persistent_cache_dir(name: &str) -> PathBuf {
    match std::env::var_os("HOME").filter(|h| !h.is_empty()) {
        Some(home) => {
            let dir = PathBuf::from(home).join(".cache/mycloud").join(name);
            let _ = std::fs::create_dir_all(&dir);
            dir
        }
        None => expand_cache_dir(name),
    }
}

pub use crate::config::write_file_atomic_0600;

/// Reads an existing user file; a missing one is empty. Any other error must stop the caller from
/// writing the file back, because that would discard its content.
fn read_user_file(path: &Path) -> std::io::Result<String> {
    match std::fs::read_to_string(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        other => other,
    }
}

/// Text that identifies the bookmarks AkSync created in `user-places.xbel`. Titles are deliberately not
/// used: "Google Drive" or "MyCloud" may be the user's own bookmark.
fn own_place_patterns(
    home: &str,
    webdav_user: &str,
    webdav_addr: &str,
    vault_webdav_addr: &str,
) -> Vec<String> {
    let mut patterns: Vec<String> = [
        "mycloud-gdrive-webdav",
        "mycloud-cloud-webdav",
        "mycloud-vault-webdav",
        "mycloud-vault-storage",
    ]
    .iter()
    .map(|id| format!("<ID>{id}</ID>"))
    .collect();
    for addr in [webdav_addr, vault_webdav_addr] {
        let bind = ensure_localhost_addr(addr);
        patterns.push(format!("href=\"webdav://{bind}/\""));
        for user in ["mycloud", webdav_user] {
            if !user.is_empty() {
                patterns.push(format!("href=\"webdav://{user}@{bind}/\""));
            }
        }
    }
    for dir in ["gdrive", "vault"] {
        patterns.push(format!(
            "href=\"file://{}/.local/share/mycloud/{dir}\"",
            escape_xml(home)
        ));
    }
    patterns
}

fn remove_bookmarks_matching<S: AsRef<str>>(content: &mut String, patterns: &[S]) {
    let mut i = 0;
    while let Some(start_rel) = content[i..].find("<bookmark") {
        let block_start = i + start_rel;
        let after_tag = block_start + "<bookmark".len();
        if let Some(next_ch) = content[after_tag..].chars().next() {
            if next_ch != ' ' && next_ch != '>' && next_ch != '\t' && next_ch != '\n' {
                // E.g. "<bookmark:icon", skip this tag
                i = after_tag;
                continue;
            }
        }
        if let Some(end_rel) = content[block_start..].find("</bookmark>") {
            let block_end = block_start + end_rel + "</bookmark>".len();
            let final_end = if content[block_end..].starts_with('\n') {
                block_end + 1
            } else {
                block_end
            };
            let block = &content[block_start..final_end];
            let should_remove = patterns.iter().any(|p| block.contains(p.as_ref()));
            if should_remove {
                content.drain(block_start..final_end);
                continue;
            } else {
                i = final_end;
            }
        } else {
            // Unterminated bookmark: the file is damaged, so leave the rest alone
            break;
        }
    }
}

fn is_mycloud_gtk_bookmark(line: &str) -> bool {
    let uri = line.split_whitespace().next().unwrap_or("");
    uri.trim_end_matches('/')
        .ends_with("/.local/share/mycloud/vault")
        || uri.contains("127.0.0.1:8765")
        || uri.contains("127.0.0.1:8766")
}

/// Drops AkSync's own entry from the GTK bookmarks and adds it again if `add` is set.
fn rewrite_gtk_bookmarks(add: bool) {
    let Ok(home) = std::env::var("HOME") else {
        return;
    };
    let bookmarks_path = PathBuf::from(&home).join(".config/gtk-3.0/bookmarks");
    let existing = match read_user_file(&bookmarks_path) {
        Ok(content) => content,
        Err(e) => {
            warn!("Leaving {:?} unchanged: {}", bookmarks_path, e);
            return;
        }
    };
    let mut lines: Vec<String> = existing
        .lines()
        .filter(|line| !is_mycloud_gtk_bookmark(line))
        .map(str::to_string)
        .collect();
    if add {
        lines.push(format!("file://{home}/.local/share/mycloud/vault AkSync"));
    }
    let new_content: String = lines.iter().map(|l| format!("{l}\n")).collect();
    if new_content != existing {
        let _ = write_file_atomic_0600(&bookmarks_path, &new_content);
    }
}

/// Registers the cloud drive and the decrypted vault (both local WebDAV) in the Dolphin Places panel, as far as they
/// have an address
pub fn update_kde_places(
    webdav_user: &str,
    webdav_addr: &str,
    vault_webdav_addr: &str,
    cloud_url: Option<&str>,
    vault_url: Option<&str>,
    provider_title: &str,
) {
    if let Ok(home) = std::env::var("HOME") {
        let xbel_path = PathBuf::from(&home).join(".local/share/user-places.xbel");
        if !xbel_path.exists() {
            if let Some(parent) = xbel_path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let empty_template = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE xbel>\n<xbel xmlns:bookmark=\"http://www.freedesktop.org/standards/desktop-bookmarks\" xmlns:kdepriv=\"http://www.kde.org/kdepriv\" xmlns:mime=\"http://www.freedesktop.org/standards/shared-mime-info\">\n</xbel>\n";
            let _ = write_file_atomic_0600(&xbel_path, empty_template);
        }

        if let Ok(content) = std::fs::read_to_string(&xbel_path) {
            let original = content.clone();
            let mut cleaned = content;
            remove_bookmarks_matching(
                &mut cleaned,
                &own_place_patterns(&home, webdav_user, webdav_addr, vault_webdav_addr),
            );

            let mut additions = String::new();

            let uid = unsafe { libc::getuid() };
            let runtime_udi = if let Ok(rt) = std::env::var("XDG_RUNTIME_DIR") {
                format!("/org/kde/fstab/fuse.rclone{}/mycloud/raw_vault", rt)
            } else {
                format!(
                    "/org/kde/fstab/fuse.rclone/run/user/{}/mycloud/raw_vault",
                    uid
                )
            };

            let home_raw_vault_udi = format!(
                "/org/kde/fstab/fuse.rclone{}/.cache/mycloud/raw_vault",
                home
            );
            let run_uid_udi = format!(
                "/org/kde/fstab/fuse.rclone/run/user/{}/mycloud/raw_vault",
                uid
            );

            let gdrive_fuse_udi = format!(
                "/org/kde/fstab/fuse.rclone{}/.local/share/mycloud/gdrive",
                home
            );
            let vault_fuse_mycloud_udi = format!(
                "/org/kde/fstab/fuse.mycloud{}/.local/share/mycloud/vault",
                home
            );
            let vault_fuse_udi = format!("/org/kde/fstab/fuse{}/.local/share/mycloud/vault", home);

            let hide_targets = [
                home_raw_vault_udi.as_str(),
                run_uid_udi.as_str(),
                runtime_udi.as_str(),
                gdrive_fuse_udi.as_str(),
                vault_fuse_mycloud_udi.as_str(),
                vault_fuse_udi.as_str(),
            ];

            for target in &hide_targets {
                let entry = format!("<UDI>{target}</UDI>");
                if !cleaned.contains(&entry) && !additions.contains(&entry) {
                    additions.push_str(&format!(
                        " <separator>\n  <info>\n   <metadata owner=\"http://www.kde.org\">\n    <UDI>{}</UDI>\n    <isSystemItem>true</isSystemItem>\n    <IsHidden>true</IsHidden>\n   </metadata>\n  </info>\n </separator>\n",
                        target
                    ));
                }
            }

            if let Some(url) = cloud_url {
                additions.push_str(&format_kde_cloud_bookmark(url, provider_title));
            }

            if let Some(vault_url) = vault_url {
                additions.push_str(&format!(
                " <bookmark href=\"{}\">\n  <title>AkSync</title>\n  <info>\n   <metadata owner=\"http://freedesktop.org\">\n    <bookmark:icon name=\"security-high\"/>\n   </metadata>\n   <metadata owner=\"http://www.kde.org\">\n    <ID>mycloud-vault-webdav</ID>\n    <isSystemItem>false</isSystemItem>\n    <IsHidden>false</IsHidden>\n   </metadata>\n  </info>\n </bookmark>\n",
                    escape_xml(vault_url)
                ));
            }

            if let Some(pos) = cleaned.rfind("</xbel>") {
                cleaned.insert_str(pos, &additions);
                if cleaned != original {
                    let _ = write_file_atomic_0600(&xbel_path, &cleaned);
                }
            }
        }

        rewrite_gtk_bookmarks(true);
    }
}

/// Removes WebDAV bookmarks from KDE Dolphin Places when daemon shuts down so no dead links remain
pub fn remove_kde_places(webdav_user: &str, webdav_addr: &str, vault_webdav_addr: &str) {
    if cfg!(test) {
        // Tests must not touch the user's own bookmarks
        return;
    }
    if let Ok(home) = std::env::var("HOME") {
        let xbel_path = PathBuf::from(&home).join(".local/share/user-places.xbel");
        if let Ok(content) = std::fs::read_to_string(&xbel_path) {
            let mut cleaned = content.clone();
            remove_bookmarks_matching(
                &mut cleaned,
                &own_place_patterns(&home, webdav_user, webdav_addr, vault_webdav_addr),
            );
            if cleaned != content {
                let _ = write_file_atomic_0600(&xbel_path, &cleaned);
            }
        }

        rewrite_gtk_bookmarks(false);
    }
}

/// Puts `.nomedia` and `.directory` into a vault folder so that file managers like Dolphin do not
/// download its files in the background for thumbnails and folder sizes.
pub fn apply_folder_freeze_prevention_rules(folder: &Path) {
    if !folder.is_dir() {
        return;
    }
    let nomedia = folder.join(".nomedia");
    if !nomedia.exists() {
        let _ = std::fs::File::create(&nomedia);
    }
    let dot_directory = folder.join(".directory");
    if !dot_directory.exists() {
        let content = "[Dolphin]\nPreviewsShown=false\nShowFolderSizes=false\n\n[Settings]\nHiddenFilesShown=false\n";
        let _ = std::fs::write(&dot_directory, content);
    }
}

/// Removes a `.directory` file that older versions wrote unencrypted below the vault. It cannot be read
/// through the vault, so Dolphin ignored it.
fn remove_unreadable_folder_rules(mounted_vault: &Path) {
    let dot_directory = mounted_vault.join(".directory");
    if std::fs::read(&dot_directory).is_err_and(|e| e.raw_os_error() == Some(libc::EIO)) {
        let _ = std::fs::remove_file(&dot_directory);
    }
}

/// Disk and transfer stats returned by rclone RC API
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RcloneStats {
    pub upload_speed: u64,
    pub download_speed: u64,
    pub storage_used: u64,
    pub storage_total: u64,
}

#[derive(Debug, Deserialize)]
struct RcloneAboutResponse {
    pub total: Option<u64>,
    pub used: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
struct RcloneCoreStatsResponse {
    /// Missing while nothing is being transferred
    transferring: Option<Vec<RcloneTransfer>>,
}

#[derive(Debug, Deserialize)]
struct RcloneTransfer {
    /// Path relative to the remote root
    #[serde(default)]
    name: String,
    #[serde(default)]
    size: i64,
    #[serde(default)]
    bytes: i64,
    speed: Option<f64>,
    /// Only set for uploads: a download goes to the reading program, not to another remote
    #[serde(rename = "dstFs")]
    dst_fs: Option<String>,
}

impl RcloneTransfer {
    fn percent(&self) -> Option<u8> {
        let size = u64::try_from(self.size).ok().filter(|size| *size > 0)?;
        let done = u64::try_from(self.bytes).ok()?.min(size);
        // At most 100, so it always fits
        u8::try_from(u128::from(done) * 100 / u128::from(size)).ok()
    }
}

/// What rclone is transferring, with the paths that the cloud knows
#[derive(Debug, Default)]
pub struct RawTransfers {
    pub uploads: Vec<crate::transfers::CloudTransfer>,
    pub downloads: Vec<crate::transfers::CloudTransfer>,
}

impl RawTransfers {
    fn new(queue: Vec<QueuedUpload>, stats: &RcloneCoreStatsResponse) -> Self {
        let running = || stats.transferring.iter().flatten();
        let percents: HashMap<&str, Option<u8>> = running()
            .filter(|transfer| transfer.dst_fs.is_some())
            .map(|transfer| (transfer.name.as_str(), transfer.percent()))
            .collect();
        let uploads = queue
            .into_iter()
            .map(|upload| crate::transfers::CloudTransfer {
                is_running: upload.uploading,
                failures: upload.failures(),
                size_bytes: u64::try_from(upload.size).unwrap_or(0),
                percent: percents.get(upload.name.as_str()).copied().flatten(),
                path: upload.name,
            });
        let downloads = running()
            .filter(|transfer| transfer.dst_fs.is_none())
            .map(|transfer| crate::transfers::CloudTransfer {
                path: transfer.name.clone(),
                is_running: true,
                failures: 0,
                size_bytes: u64::try_from(transfer.size).unwrap_or(0),
                percent: transfer.percent(),
            });
        Self {
            uploads: uploads.collect(),
            downloads: downloads.collect(),
        }
    }
}

impl RcloneCoreStatsResponse {
    /// Current `(upload, download)` speed in bytes per second. The top-level `speed` field is no use here:
    /// it is an average since the start and does not tell the directions apart.
    fn speeds(&self) -> (u64, u64) {
        let (mut up, mut down) = (0.0, 0.0);
        for transfer in self.transferring.iter().flatten() {
            let speed = transfer.speed.unwrap_or(0.0).max(0.0);
            if transfer.dst_fs.is_some() {
                up += speed;
            } else {
                down += speed;
            }
        }
        (up as u64, down as u64)
    }
}

/// Generates an Apache htpasswd SHA1 record: `username:{SHA}base64(sha1(password))`
pub fn generate_htpasswd_line(username: &str, password: &str) -> String {
    use base64::engine::general_purpose::STANDARD as BASE64;
    use base64::Engine;

    let mut hasher = Sha1::new();
    hasher.update(password.as_bytes());
    let digest = hasher.finalize();
    let b64 = BASE64.encode(digest);
    format!("{}:{{SHA}}{}\n", username, b64)
}

/// Returns true if the local WebDAV servers use Basic Auth, i.e. `MYCLOUD_WEBDAV_PASS` is set. By default
/// a random URL path protects them, which needs neither a password file nor KWallet.
pub fn basic_auth_enabled() -> bool {
    std::env::var("MYCLOUD_WEBDAV_PASS").is_ok_and(|v| !v.is_empty())
}

/// Location of the password file for the optional Basic Auth mode
pub fn htpasswd_path() -> PathBuf {
    let dir = if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR") {
        PathBuf::from(runtime_dir).join("mycloud")
    } else if let Ok(home) = std::env::var("HOME") {
        PathBuf::from(home).join(".config/mycloud")
    } else {
        std::env::temp_dir().join("mycloud")
    };
    dir.join("webdav.htpasswd")
}

/// Creates or updates a secure htpasswd file with permissions 0600
pub fn write_htpasswd_file(path: &Path, username: &str, password: &str) -> std::io::Result<()> {
    write_file_atomic_0600(path, &generate_htpasswd_line(username, password))
}

/// Runs a short command and returns its output if it succeeds within `timeout`.
fn output_within(cmd: &mut std::process::Command, timeout: Duration) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut stdout = Vec::new();
                child.stdout.take()?.read_to_end(&mut stdout).ok()?;
                return status.success().then_some(stdout);
            }
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

/// Attempts to read an existing WebDAV password saved by KDE's kpasswdserver in KWallet (`kdewallet`).
/// This ensures that whatever password the user entered in Dolphin's KWallet prompt is honored by rclone's htpasswd.
fn read_kwallet_webdav_password(
    webdav_user: &str,
    webdav_addr: &str,
    vault_webdav_addr: &str,
) -> Option<String> {
    let candidate_keys = [
        format!("webdav-{}@{}-MyCloud Vault", webdav_user, vault_webdav_addr),
        format!("webdav-{}@{}-MyCloud", webdav_user, webdav_addr),
        format!("webdav-{}@{}", webdav_user, vault_webdav_addr),
        format!("webdav-{}@{}", webdav_user, webdav_addr),
    ];

    // A locked wallet asks for its password, so never wait for the answer indefinitely
    candidate_keys.iter().find_map(|key| {
        let stdout = output_within(
            std::process::Command::new("kwallet-query").args([
                "-f",
                "Passwords",
                "-r",
                key,
                "kdewallet",
            ]),
            Duration::from_secs(3),
        )?;
        let json: serde_json::Value = serde_json::from_slice(&stdout).ok()?;
        let pass = json.get("password")?.as_str()?;
        (!pass.is_empty()).then(|| pass.to_string())
    })
}

/// Formats upload and download limits in KiB/s into rclone's `--bwlimit` / `core/bwlimit` syntax.
/// Returns `"off"` when both are `0`, or `UPLOAD:DOWNLOAD` with `k` suffix and `off` for unlimited side.
pub fn format_rclone_bwlimit(upload_kbps: u64, download_kbps: u64) -> String {
    match (upload_kbps, download_kbps) {
        (0, 0) => "off".to_string(),
        (up, 0) => format!("{up}k:off"),
        (0, down) => format!("off:{down}k"),
        (up, down) => format!("{up}k:{down}k"),
    }
}

/// Applies a live bandwidth limit to the two rclone processes that talk to the cloud (the vault mount and
/// the cloud WebDAV server) via `POST /core/bwlimit`.
pub async fn apply_rclone_bwlimit(
    rc_addr: &str,
    webdav_rc_addr: &str,
    rc_user: &str,
    rc_pass: &str,
    rate: &str,
) {
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            warn!("Failed to build HTTP client for core/bwlimit: {}", e);
            return;
        }
    };

    let payload = serde_json::json!({ "rate": rate });
    for addr in [rc_addr, webdav_rc_addr] {
        let url = format!("http://{}/core/bwlimit", addr);
        match client
            .post(&url)
            .basic_auth(rc_user, Some(rc_pass))
            .json(&payload)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                info!("Applied rclone bandwidth limit '{}' on {}", rate, addr);
            }
            Ok(resp) => {
                warn!(
                    "rclone core/bwlimit on {} returned status {}",
                    addr,
                    resp.status()
                );
            }
            Err(_) => {
                // Mount or secondary RC endpoint may not be running yet
            }
        }
    }
}

/// How often `job/status` is polled while waiting for the first recursive VFS refresh of a mount
pub(crate) const INITIAL_REFRESH_POLL: Duration = Duration::from_secs(2);
/// Longest time the first sync cycle waits for the initial recursive VFS refresh
pub(crate) const INITIAL_REFRESH_WAIT_LIMIT: Duration = Duration::from_secs(180);

/// State of the initial recursive VFS refresh started for this rclone run
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum InitialRefresh {
    /// Not started yet
    #[default]
    NotStarted,
    /// `vfs/refresh` request is in flight
    Starting,
    /// rclone returned this async job id
    Running(u64),
    /// Finished, failed, timed out, cancelled, or skipped
    Done,
}

/// Starts a full recursive refresh of the raw mount. rclone runs it as a background job: on a large vault
/// it takes minutes, and it would be cancelled as soon as an HTTP client gave up waiting.
/// Returns the rclone `jobid` when available.
pub async fn start_raw_refresh(rc_addr: &str, rc_user: &str, rc_pass: &str) -> Option<u64> {
    let result = async {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()?
            .post(format!("http://{rc_addr}/vfs/refresh"))
            .basic_auth(rc_user, Some(rc_pass))
            .json(&serde_json::json!({ "recursive": "true", "_async": true }))
            .send()
            .await?
            .error_for_status()?
            .json::<serde_json::Value>()
            .await
    }
    .await;
    match result {
        Ok(reply) => {
            let job_id = reply.get("jobid").and_then(serde_json::Value::as_u64);
            info!(
                job_id = ?job_id,
                "Refreshing the rclone directory cache in the background"
            );
            job_id
        }
        Err(e) => {
            warn!("Could not start the rclone directory refresh: {}", e);
            None
        }
    }
}

/// Largest part of a file system that is always left free
const MAX_FREE_RESERVE: u64 = 2 * 1024 * 1024 * 1024;

/// Size of a file system and what this user can still write to it, in bytes
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileSystemSpace {
    pub total: u64,
    pub available: u64,
}

impl FileSystemSpace {
    /// Looks at the file system of `path`, or of its nearest parent that exists.
    pub fn of(path: &Path) -> std::io::Result<Self> {
        let mut result = Err(std::io::ErrorKind::NotFound.into());
        for dir in path.ancestors() {
            result = Self::of_existing(dir);
            if !matches!(&result, Err(e) if e.kind() == std::io::ErrorKind::NotFound) {
                break;
            }
        }
        result
    }

    fn of_existing(path: &Path) -> std::io::Result<Self> {
        use std::os::unix::ffi::OsStrExt;
        let path = std::ffi::CString::new(path.as_os_str().as_bytes())?;
        // SAFETY: `path` is a valid string that ends with NUL, `stat` is a valid buffer for the result, and all
        // zeroes are a valid `statvfs64`.
        let stat = unsafe {
            let mut stat: libc::statvfs64 = std::mem::zeroed();
            if libc::statvfs64(path.as_ptr(), &mut stat) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            stat
        };
        let bytes = |blocks: u64| blocks.saturating_mul(stat.f_frsize);
        Ok(Self {
            total: bytes(stat.f_blocks),
            available: bytes(stat.f_bavail),
        })
    }

    /// The part that copies must leave free
    pub fn reserve(&self) -> u64 {
        (self.total / 20).min(MAX_FREE_RESERVE)
    }
}

/// The cache directory that rclone uses if it is not told another one
fn default_rclone_cache_dir() -> Option<PathBuf> {
    let absolute = |name: &str| {
        let path = std::env::var_os(name).map(PathBuf::from);
        path.filter(|path| path.is_absolute())
    };
    absolute("RCLONE_CACHE_DIR")
        .or_else(|| absolute("XDG_CACHE_HOME").map(|dir| dir.join("rclone")))
        .or_else(|| absolute("HOME").map(|dir| dir.join(".cache/rclone")))
}

/// The first version of rclone that tells which files it still has to upload (`vfs/queue`). Without that nobody knows
/// whether a file is in the cloud.
const MIN_RCLONE_VERSION: (u32, u32) = (1, 68);

/// Fails if rclone is certainly too old. If its version cannot be found out, the start itself shows what is wrong.
pub async fn check_rclone_version(rclone_bin: &str) -> Result<(), String> {
    let version = Command::new(rclone_bin)
        .arg("version")
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output();
    let Ok(Ok(output)) = tokio::time::timeout(BACKEND_ANSWER_LIMIT, version).await else {
        return Ok(());
    };
    match parse_rclone_version(&String::from_utf8_lossy(&output.stdout)) {
        Some(found) if found < MIN_RCLONE_VERSION => Err(format!(
            "rclone {}.{} is too old, AkSync needs {}.{} or newer",
            found.0, found.1, MIN_RCLONE_VERSION.0, MIN_RCLONE_VERSION.1
        )),
        Some(_) | None => Ok(()),
    }
}

/// Reads the version from the first line, for example `rclone v1.60.1-DEV`.
fn parse_rclone_version(output: &str) -> Option<(u32, u32)> {
    let version = output.lines().next()?.strip_prefix("rclone v")?;
    let mut parts = version.split(['.', '-']);
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

/// Names of the caches of all storages after the first one, before the ID of the storage
const VAULT_CACHE_PREFIX: &str = "rclone_vault_";
const CLOUD_PLACE_CACHE_PREFIX: &str = "rclone_webdav_gdrive_";

/// The cache of the rclone that mounts the vault. rclone finds leftover uploads by the name of the remote and would
/// send them to another account that has taken over the name, so every storage after the first one gets its own.
pub fn vault_cache_dir(storage_id: Option<&str>) -> Option<PathBuf> {
    match storage_id {
        Some(id) => Some(persistent_cache_dir(&format!("{VAULT_CACHE_PREFIX}{id}"))),
        None => default_rclone_cache_dir(),
    }
}

/// The cache of the WebDAV server for the whole cloud drive. Dolphin reports a copy as finished once it is in there,
/// so it must outlive a logout.
pub fn cloud_place_cache_dir(storage_id: Option<&str>) -> PathBuf {
    match storage_id {
        Some(id) => persistent_cache_dir(&format!("{CLOUD_PLACE_CACHE_PREFIX}{id}")),
        None => persistent_cache_dir("rclone_webdav_gdrive"),
    }
}

/// Removes the caches of earlier storages. `storage_id` is the current one. A cache with files that are not uploaded, or
/// where that is not certain, stays, and so does the one of the first storage, because the user's own rclone uses it as
/// well. Returns what was removed.
pub fn remove_unused_caches(storage_id: Option<&str>) -> std::io::Result<Vec<PathBuf>> {
    match std::env::var_os("HOME").filter(|home| !home.is_empty()) {
        Some(home) => {
            remove_unused_caches_in(&PathBuf::from(home).join(".cache/mycloud"), storage_id)
        }
        None => Ok(Vec::new()),
    }
}

fn remove_unused_caches_in(base: &Path, storage_id: Option<&str>) -> std::io::Result<Vec<PathBuf>> {
    let entries = match std::fs::read_dir(base) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    // At once, so that the cache of a storage that is configured meanwhile is not among them
    let entries = entries.collect::<std::io::Result<Vec<_>>>()?;
    let mut removed = Vec::new();
    for entry in entries {
        let name = entry.file_name();
        let id = name.to_str().and_then(|name| {
            name.strip_prefix(VAULT_CACHE_PREFIX)
                .or_else(|| name.strip_prefix(CLOUD_PLACE_CACHE_PREFIX))
        });
        let is_unused = id.is_some_and(|id| {
            Some(id) != storage_id
                && id.len() == crate::ipc::STORAGE_ID_LEN
                && id.bytes().all(|b| b.is_ascii_alphanumeric())
        });
        if !is_unused || !entry.file_type()?.is_dir() {
            continue;
        }
        let dir = entry.path();
        match holds_only_uploaded_files(&dir) {
            Ok(true) => {}
            Ok(false) => {
                warn!(
                    "{dir:?} belongs to an earlier storage and still has files that were not uploaded there"
                );
                continue;
            }
            Err(e) => {
                warn!("Could not look into the cache of an earlier storage, {dir:?}: {e}");
                continue;
            }
        }
        match std::fs::remove_dir_all(&dir) {
            Ok(()) => removed.push(dir),
            Err(e) => warn!("Could not remove the cache of an earlier storage, {dir:?}: {e}"),
        }
    }
    Ok(removed)
}

/// Returns true if every file in a cache of rclone has a note that it was uploaded.
fn holds_only_uploaded_files(cache_dir: &Path) -> std::io::Result<bool> {
    let (files, notes) = (cache_dir.join("vfs"), cache_dir.join("vfsMeta"));
    if !cached_uploads(&notes)?.is_empty() {
        return Ok(false);
    }
    let mut dirs = vec![files.clone()];
    while let Some(dir) = dirs.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            if entry.file_type()?.is_dir() {
                dirs.push(path);
            } else if !notes
                .join(path.strip_prefix(&files).unwrap_or(&path))
                .is_file()
            {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

/// Removes the cached copies of all files that were uploaded, after rclone has ended. If a file was changed by another
/// computer and renamed here, rclone (v1.76) goes on using a wrong copy for as long as it has one. `mycloud-fuse`
/// prevents that, but a copy may be older. `files_dir` is the directory of the vault in the cache.
fn drop_uploaded_files(files_dir: &Path) -> std::io::Result<()> {
    let Some(notes_dir) = notes_dir_of(files_dir) else {
        return Ok(());
    };
    let waiting = cached_uploads(&notes_dir)?;
    let mut dirs = vec![notes_dir.clone()];
    while let Some(dir) = dirs.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        for entry in entries {
            let entry = entry?;
            let note = entry.path();
            if entry.file_type()?.is_dir() {
                dirs.push(note);
                continue;
            }
            let rel_path = note.strip_prefix(&notes_dir).unwrap_or(&note);
            if waiting.contains(&*rel_path.to_string_lossy()) {
                continue;
            }
            // The copy first: rclone ignores a note without one
            match std::fs::remove_file(files_dir.join(rel_path)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
                Ok(()) | Err(_) => std::fs::remove_file(&note)?,
            }
        }
    }
    Ok(())
}

/// The directory where rclone keeps its notes about the cached files in `files_dir`
fn notes_dir_of(files_dir: &Path) -> Option<PathBuf> {
    // `<cache>/vfs/<remote>/<path>` and `<cache>/vfsMeta/<remote>/<path>`
    let roots = files_dir
        .ancestors()
        .map(|dir| (dir, dir.with_file_name("vfsMeta")));
    let mut roots = roots.filter(|(dir, notes)| dir.ends_with("vfs") && notes.is_dir());
    let (files_root, notes_root) = roots.next()?;
    Some(notes_root.join(files_dir.strip_prefix(files_root).unwrap_or(files_dir)))
}

/// Returns true if nothing in this cached raw file can be used any more, because its beginning is gone. Every encrypted
/// file and every identity file starts with a header, and a file with a long name is called after its content.
fn has_lost_its_beginning(file: &Path, note: &Path) -> std::io::Result<bool> {
    #[derive(Deserialize)]
    struct Part {
        #[serde(rename = "Pos")]
        start: u64,
        #[serde(rename = "Size")]
        size: u64,
    }
    #[derive(Deserialize)]
    struct Note {
        #[serde(rename = "Rs")]
        parts: Option<Vec<Part>>,
    }
    let Some(name) = file.file_name().and_then(|name| name.to_str()) else {
        return Ok(false);
    };
    let is_sidecar = is_longname_sidecar(name);
    if !is_sidecar && name != DIRIV_FILENAME && !looks_encrypted(name) {
        return Ok(false);
    }
    const MAX_SIDECAR_SIZE: u64 = 4096;
    let wanted = if is_sidecar {
        MAX_SIDECAR_SIZE
    } else {
        HEADER_SIZE_V3 as u64
    };
    let mut beginning = Vec::new();
    let mut opened = match std::fs::File::open(file) {
        Ok(opened) => opened,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(true),
        Err(e) => return Err(e),
    };
    let size = opened.metadata()?.len();
    std::io::Read::read_to_end(
        &mut std::io::Read::take(&mut opened, wanted),
        &mut beginning,
    )?;
    if size > 0 {
        // A part that rclone has not downloaded yet is a hole, which it fills before the upload
        let Ok(note) = serde_json::from_slice::<Note>(&std::fs::read(note)?) else {
            return Ok(false);
        };
        let is_complete = |part: &Part| part.start == 0 && part.size >= wanted.min(size);
        if !note
            .parts
            .is_some_and(|parts| parts.iter().any(is_complete))
        {
            return Ok(false);
        }
    }
    Ok(if is_sidecar {
        let is_right = std::str::from_utf8(&beginning).is_ok_and(|content| {
            Some(hash_long_cipher_name(content.trim()).as_str())
                == name.strip_suffix(LONGNAME_SUFFIX)
        });
        !is_right
    } else {
        // Without a look at the version, which a newer AkSync may have written
        beginning.len() < HEADER_SIZE_V3 || !beginning.starts_with(&MAGIC_V3[..3])
    })
}

/// Removes the waiting uploads that a power failure has made useless. In the cloud they would replace a version that is
/// still good, and with a damaged identity file a folder could not be read on any computer. What was copied from a
/// synced folder is uploaded again, and `mycloud-fuse` writes lost identities and names again.
fn drop_useless_uploads(files_dir: &Path) -> std::io::Result<usize> {
    let Some(notes_dir) = notes_dir_of(files_dir) else {
        return Ok(0);
    };
    let mut dropped = 0;
    for rel_path in cached_uploads(&notes_dir)? {
        let (file, note) = (files_dir.join(&rel_path), notes_dir.join(&rel_path));
        match has_lost_its_beginning(&file, &note) {
            Ok(true) => {}
            Ok(false) => continue,
            Err(e) => {
                warn!("Could not check a waiting upload: {e}");
                continue;
            }
        }
        // The note first: a note without its file could upload an empty one
        std::fs::remove_file(note)?;
        match std::fs::remove_file(file) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            Ok(()) | Err(_) => dropped += 1,
        }
    }
    Ok(dropped)
}

/// Records where the running rclone caches the files of the vault, until `drop_uploaded_files` has emptied it.
fn open_cache_path(target_vault_path: &Path) -> PathBuf {
    crate::home_sync::get_sync_state_dir(target_vault_path).join("open_cache")
}

/// Empties the cache of an rclone that has not ended as it should. rclone never syncs its copies to the disk, so after a
/// power failure some of them can be empty or full of zeros, while its notes say that they are complete. It would
/// show them for as long as they are used, and with a damaged identity file a whole folder could not be read.
fn drop_uploaded_files_of_last_run(target_vault_path: &Path) -> std::io::Result<()> {
    let mark = open_cache_path(target_vault_path);
    let files_dir = match std::fs::read_to_string(&mark) {
        Ok(dir) => PathBuf::from(dir),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if files_dir.is_absolute() {
        drop_uploaded_files(&files_dir)?;
        let dropped = drop_useless_uploads(&files_dir)?;
        if dropped > 0 {
            warn!("{dropped} waiting uploads had lost their content, probably in a power failure");
        }
    }
    std::fs::remove_file(&mark)
}

/// Finds the files that rclone still has to upload, by the notes that it keeps about its cached files in `meta_dir`.
/// Returns their paths relative to that. Also works while rclone is not running.
pub fn cached_uploads(meta_dir: &Path) -> std::io::Result<BTreeSet<String>> {
    #[derive(Deserialize)]
    struct CachedFile {
        #[serde(rename = "Dirty")]
        dirty: bool,
    }
    let mut uploads = BTreeSet::new();
    let mut dirs = vec![meta_dir.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            if entry.file_type()?.is_dir() {
                dirs.push(path);
                continue;
            }
            let is_uploaded = match std::fs::read(&path) {
                // A file whose notes cannot be understood may still have to be uploaded
                Ok(notes) => serde_json::from_slice::<CachedFile>(&notes).is_ok_and(|n| !n.dirty),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
                Err(e) => return Err(e),
            };
            if !is_uploaded {
                let rel_path = path.strip_prefix(meta_dir).unwrap_or(&path);
                uploads.insert(rel_path.to_string_lossy().to_string());
            }
        }
    }
    Ok(uploads)
}

/// Removes the uploads of earlier runs from a cache of rclone that the sync repeats by itself. rclone would upload them
/// without a look at what another computer has uploaded meanwhile, while the sync asks the cloud first. Besides, rclone
/// asks the cloud about each of them before it mounts, which takes long. `repeatable` are paths in the vault folder of the cloud. rclone must not be
/// running. Returns how many there were.
fn drop_repeatable_uploads(
    cache_dir: &Path,
    repeatable: &BTreeSet<String>,
) -> std::io::Result<usize> {
    let (files, notes) = (cache_dir.join("vfs"), cache_dir.join("vfsMeta"));
    // `<remote>/<vault folder>/<path>`; the encrypted names of a vault are unique
    let is_repeatable = |cached: &String| {
        cached
            .match_indices('/')
            .any(|(i, _)| repeatable.contains(&cached[i + 1..]))
    };
    let mut found = cached_uploads(&notes)?;
    found.retain(is_repeatable);
    for path in &found {
        // The note first: without it rclone uploads nothing, but a note without its file could upload an empty one
        std::fs::remove_file(notes.join(path))?;
        match std::fs::remove_file(files.join(path)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            Ok(()) | Err(_) => {}
        }
    }
    Ok(found.len())
}

/// The number of files in `cached_uploads`; `None` if they cannot be counted
async fn count_cached_uploads(notes_dir: PathBuf) -> Option<u64> {
    let counted = tokio::task::spawn_blocking(move || cached_uploads(&notes_dir)).await;
    match counted {
        Ok(Ok(files)) => Some(files.len() as u64),
        Ok(Err(e)) => {
            warn!("Cannot count the files that wait for their upload: {e}");
            None
        }
        Err(e) => {
            error!("Counting the files that wait for their upload has failed: {e}");
            None
        }
    }
}

/// How long mounting waits for uploads left over from the previous run
const LEFTOVER_UPLOADS_WAIT: Duration = Duration::from_secs(5);

/// Before it mounts, rclone asks the cloud about every file that it still has to upload, one after the other. The wait
/// for the mount is longer by this for each of them, because stopping rclone earlier only makes it start over.
const LEFTOVER_UPLOAD_CHECK_LIMIT: Duration = Duration::from_secs(3);

/// How long files stay in the cache of rclone after their last use, and how often it looks for them, if the backend
/// keeps no dates. rclone then cannot notice that another computer has replaced a file by one of the same size, and
/// shows its own copy as long as it has it. Files that are not uploaded always stay.
const UNDATED_CACHE_AGE: &str = "5s";
/// Limit for the question about the backend before rclone is started
const BACKEND_ANSWER_LIMIT: Duration = Duration::from_secs(10);
const LEFTOVER_UPLOADS_POLL: Duration = Duration::from_millis(500);
/// Time between two looks after that. Short, because a file that is opened after its upload and before the
/// refresh of its directory stays empty.
const LEFTOVER_UPLOADS_BACKGROUND_POLL: Duration = Duration::from_secs(2);
/// How long a sync cycle waits for its look at the leftover uploads. Refreshing many directories takes longer.
const LOOK_LIMIT: Duration = if cfg!(test) {
    Duration::from_millis(300)
} else {
    Duration::from_secs(10)
};
/// `Precision` that rclone reports for a backend that keeps no modification times
const PRECISION_WITHOUT_DATES: i64 = 3_153_600_000_000_000_000;
/// Directories per `vfs/refresh` call
const REFRESH_BATCH_SIZE: usize = 20;
const REFRESH_TIMEOUT: Duration = Duration::from_secs(30);
/// For listing the whole vault, which takes minutes if it is large
const FULL_REFRESH_TIMEOUT: Duration = Duration::from_secs(600);
/// rclone's per-directory refresh result for a directory it does not know
const REFRESH_DIR_NOT_FOUND: &str = "file does not exist";
/// The same for a path that is a file now
const REFRESH_NOT_A_DIR: &str = "invalid argument";

/// A file waiting for its upload
#[derive(Debug, Deserialize)]
pub(crate) struct QueuedUpload {
    /// Stays the same when the file is renamed or written again
    pub id: u64,
    /// Path relative to the remote root
    pub name: String,
    /// Number of attempts, with the running one
    #[serde(default)]
    pub tries: u64,
    #[serde(default)]
    pub uploading: bool,
    /// Of the encrypted file
    #[serde(default)]
    size: i64,
    /// Seconds until rclone tries to upload this item (omitted by older test doubles)
    #[serde(default)]
    pub expiry: Option<f64>,
}

impl QueuedUpload {
    /// How often the cloud has not taken the file
    fn failures(&self) -> u64 {
        self.tries.saturating_sub(u64::from(self.uploading))
    }
}

/// An upload that has failed this often has not only met a short disturbance
const UPLOAD_FAILURES_REPORTED: u64 = 3;

/// Parses a `vfs/queue` reply. A reply without a queue is an error, not an empty queue.
fn parse_upload_queue(reply: &serde_json::Value) -> Result<Vec<QueuedUpload>, String> {
    match reply.get("queue") {
        Some(serde_json::Value::Null) => Ok(Vec::new()),
        Some(queue) => Vec::<QueuedUpload>::deserialize(queue)
            .map_err(|e| format!("unexpected vfs/queue reply: {e}")),
        None => Err("vfs/queue reply has no queue".to_string()),
    }
}

/// Parses a `vfs/stats` reply into the number of running and waiting uploads.
fn parse_unfinished_uploads(reply: &serde_json::Value) -> Result<u64, String> {
    let count = |name: &str| {
        reply
            .get("diskCache")
            .and_then(|cache| cache.get(name))
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| format!("vfs/stats reply has no {name}"))
    };
    Ok(count("uploadsInProgress")?.saturating_add(count("uploadsQueued")?))
}

/// Parses the directory of rclone's cache out of a `vfs/stats` reply.
fn parse_cache_dir(reply: &serde_json::Value) -> Option<PathBuf> {
    let path = reply.get("diskCache")?.get("path")?.as_str()?;
    (!path.is_empty()).then(|| PathBuf::from(path))
}

/// Directory part of a path relative to the remote root; `""` is the root itself.
fn remote_parent_dir(path: &str) -> &str {
    path.trim_matches('/')
        .rsplit_once('/')
        .map_or("", |(dir, _)| dir)
}

/// Result reported for `dir` in a `vfs/refresh` reply. rclone answers with HTTP 200 even if it failed.
fn refresh_result<'a>(reply: &'a serde_json::Value, dir: &str) -> Result<(), &'a str> {
    match reply
        .get("result")
        .and_then(|result| result.get(dir))
        .and_then(serde_json::Value::as_str)
    {
        Some("OK") => Ok(()),
        Some(error) => Err(error),
        None => Err("no result reported"),
    }
}

/// How long stopping waits for rclone to finish its uploads
const UPLOAD_WAIT_ON_STOP: Duration = Duration::from_secs(15);
/// Limit for stopping everything, counted from the request. The launcher kills the daemon after 25 s.
pub(crate) const STOP_LIMIT: Duration = Duration::from_secs(22);
/// Part of `STOP_LIMIT` kept for what follows the grace period of rclone: reaping it and unmounting
const STOP_CLEANUP_RESERVE: Duration = Duration::from_secs(1);
/// How long stopping asks the cloud whether the last uploads have arrived
const LAST_QUESTION_LIMIT: Duration = Duration::from_secs(4);
const RCLONE_GRACE: Duration = Duration::from_secs(10);
const RCLONE_MIN_GRACE: Duration = Duration::from_secs(3);
/// How long to wait for the end of a process after SIGKILL. One that hangs in the kernel must not block us.
const KILL_WAIT: Duration = Duration::from_millis(500);
/// Every process gets at least this long to react to SIGTERM, even if no time is left
const MIN_TERM_GRACE: Duration = Duration::from_millis(200);

/// Time limits for `ProcessManager::terminate_all`
#[derive(Debug, Clone, Copy)]
struct StopLimits {
    total: Duration,
    cleanup_reserve: Duration,
    /// For each service except the rclone mount to exit after SIGTERM
    service_grace: Duration,
    upload_wait: Duration,
    upload_poll: Duration,
    last_question: Duration,
    rclone_grace: Duration,
    /// Reserved for rclone, whatever the services before it need
    rclone_min_grace: Duration,
}

impl StopLimits {
    fn new(service_grace: Duration) -> Self {
        Self {
            total: STOP_LIMIT,
            cleanup_reserve: STOP_CLEANUP_RESERVE,
            service_grace,
            upload_wait: UPLOAD_WAIT_ON_STOP,
            upload_poll: Duration::from_millis(250),
            last_question: LAST_QUESTION_LIMIT,
            rclone_grace: RCLONE_GRACE,
            rclone_min_grace: RCLONE_MIN_GRACE,
        }
    }
}

/// The uploads the previous rclone left behind, as far as they are known
#[derive(Debug, Default)]
enum LeftoverUploads {
    #[default]
    NotChecked,
    /// The first look at the queue failed or was incomplete, so uploads may finish unseen
    Missed,
    Known {
        /// The ones that are not uploaded, or whose directories are not refreshed yet, by their queue id.
        /// Files written since then are none of them; rclone keeps track of what it has created itself.
        files: BTreeMap<u64, LeftoverUpload>,
        /// rclone lists its root while it starts, so a file there that was uploaded before the first look
        /// would stay empty without a refresh
        root_refreshed: bool,
    },
}

#[derive(Debug)]
struct LeftoverUpload {
    /// Current path relative to the remote root
    name: String,
    /// Every directory it has been in; a pending file can be renamed
    dirs: BTreeSet<String>,
}

/// What one look at rclone's upload queue has shown. All names are paths relative to the remote root.
#[derive(Debug, Default)]
pub struct MountLook {
    pub taken_at_secs: u64,
    /// The files that are not uploaded yet; `None` if the look failed
    pub queued: Option<Vec<String>>,
    /// The leftover uploads whose state in the mount cannot be trusted; `None` if they are not known
    pub leftovers: Option<Vec<String>>,
    /// The files in the queue whose upload has failed at least three times
    pub failing: Vec<String>,
    /// At least one upload has failed and is tried again
    pub is_retrying: bool,
    /// The cloud did not answer when the directories of the leftover uploads were refreshed
    pub has_refresh_failed: bool,
}

/// A file or directory as the cloud itself shows it, not the mount
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CloudItem {
    pub size: i64,
    /// `None` if the backend was not asked for it or does not know it
    pub mtime_secs: Option<i64>,
    pub is_dir: bool,
}

/// What the backend can do with modification times
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CloudDates {
    /// A file keeps the date it had on this computer
    pub kept: bool,
    /// Every date in a listing costs another request
    pub slow: bool,
    /// The cloud can copy a file by itself
    pub copies: bool,
    /// The cloud can rename a folder in one step
    pub moves_folders: bool,
}

/// Tells versions of a file apart where dates and sizes do not: the random parts at the beginning of the raw file,
/// which are the file ID in its header and the nonce of its first chunk. Every copy into the vault makes new ones. If
/// a program changes only later parts of a large file directly in the vault, they stay the same.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ContentId(String);

impl ContentId {
    /// Length of the part of a raw file that has it
    const PREFIX_LEN: usize = HEADER_SIZE_V3 + CHUNK_NONCE_SIZE_V3;

    /// `prefix` are the first `PREFIX_LEN` bytes of a raw file, or all of a shorter one.
    pub(crate) fn from_prefix(prefix: &[u8]) -> Option<Self> {
        // Tests use plain files
        if cfg!(test) && !prefix.starts_with(MAGIC_V3) {
            return Some(Self(hex::encode(prefix)));
        }
        if prefix.len() < HEADER_SIZE_V3 || !prefix.starts_with(MAGIC_V3) {
            return None;
        }
        let file_id = &prefix[HEADER_SIZE_V3 - HEADER_TAG_SIZE - FILE_ID_SIZE..][..FILE_ID_SIZE];
        let nonce = &prefix[HEADER_SIZE_V3..];
        Some(Self(hex::encode([file_id, nonce].concat())))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    fn of_file(raw_file: &Path) -> std::io::Result<Option<Self>> {
        use std::io::Read;
        let mut prefix = Vec::with_capacity(Self::PREFIX_LEN);
        std::fs::File::open(raw_file)?
            .take(Self::PREFIX_LEN as u64)
            .read_to_end(&mut prefix)?;
        Ok(Self::from_prefix(&prefix))
    }
}

/// Largest raw file with only one chunk
const SINGLE_CHUNK_FILE_SIZE: i64 = (HEADER_SIZE_V3 + mycloud_crypto::CHUNK_DISK_SIZE_V3) as i64;

/// Size and checksums of a file in the cloud. Which checksums there are depends on the provider.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CloudHashes {
    size: i64,
    by_kind: BTreeMap<String, String>,
}

impl CloudHashes {
    /// Parses an `operations/stat` reply. `None`: there is no such file.
    fn parse(reply: &serde_json::Value) -> Result<Option<Self>, String> {
        let Some(item) = parse_cloud_stat(reply)?.filter(|item| !item.is_dir) else {
            return Ok(None);
        };
        let hashes = reply
            .pointer("/item/Hashes")
            .and_then(serde_json::Value::as_object);
        let by_kind = hashes.into_iter().flatten().filter_map(|(kind, hash)| {
            let hash = hash.as_str().filter(|hash| !hash.is_empty())?;
            Some((kind.clone(), hash.to_string()))
        });
        Ok(Some(Self {
            size: item.size,
            by_kind: by_kind.collect(),
        }))
    }

    /// Returns `None` if there is no checksum that both have.
    fn compare(&self, other: &Self) -> Option<bool> {
        let mut common = self
            .by_kind
            .iter()
            .filter_map(|(kind, hash)| Some(hash == other.by_kind.get(kind)?))
            .peekable();
        common.peek()?;
        Some(common.all(|is_same| is_same) && self.size == other.size)
    }
}

/// Encodes a path for a URL. `/` stays as it is.
fn encode_url_path(path: &str) -> String {
    path.bytes()
        .map(|byte| match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'/' => {
                char::from(byte).to_string()
            }
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

fn parse_cloud_item(item: &serde_json::Value) -> Result<CloudItem, String> {
    let size = item.get("Size").and_then(serde_json::Value::as_i64);
    Ok(CloudItem {
        size: size.ok_or("item without a size")?,
        mtime_secs: item
            .get("ModTime")
            .and_then(serde_json::Value::as_str)
            .and_then(parse_rfc3339_secs),
        is_dir: item
            .get("IsDir")
            .and_then(serde_json::Value::as_bool)
            .ok_or("item that may be a file or a directory")?,
    })
}

/// Parses an `operations/list` reply into the items by name.
fn parse_cloud_list(reply: &serde_json::Value) -> Result<BTreeMap<String, CloudItem>, String> {
    let list = match reply.get("list") {
        Some(serde_json::Value::Null) => return Ok(BTreeMap::new()),
        Some(serde_json::Value::Array(list)) => list,
        _ => return Err("operations/list reply has no list".to_string()),
    };
    let mut items: BTreeMap<String, CloudItem> = BTreeMap::new();
    for entry in list {
        let name = entry.get("Name").and_then(serde_json::Value::as_str);
        let name = name.ok_or("operations/list item without a name")?;
        let item = parse_cloud_item(entry)?;
        // Some backends allow the same name twice; the newest one counts
        items
            .entry(name.to_string())
            .and_modify(|known| {
                if item.mtime_secs > known.mtime_secs {
                    *known = item;
                }
            })
            .or_insert(item);
    }
    Ok(items)
}

/// Parses an `operations/stat` reply; `None` if the file does not exist.
fn parse_cloud_stat(reply: &serde_json::Value) -> Result<Option<CloudItem>, String> {
    match reply.get("item") {
        Some(serde_json::Value::Null) => Ok(None),
        Some(item) => parse_cloud_item(item).map(Some),
        None => Err("operations/stat reply has no item".to_string()),
    }
}

fn parse_cloud_dates(reply: &serde_json::Value) -> Result<CloudDates, String> {
    let precision = reply.get("Precision").and_then(serde_json::Value::as_i64);
    let feature = |name: &str| {
        let value = reply.get("Features").and_then(|f| f.get(name));
        value.and_then(serde_json::Value::as_bool).unwrap_or(false)
    };
    Ok(CloudDates {
        kept: precision.ok_or("operations/fsinfo reply has no precision")?
            < PRECISION_WITHOUT_DATES,
        slow: feature("SlowModTime"),
        copies: feature("Copy"),
        moves_folders: feature("DirMove"),
    })
}

/// Parses a date like `2026-12-27T18:59:04.103649388+03:00` into seconds since the epoch.
fn parse_rfc3339_secs(date: &str) -> Option<i64> {
    let number = |range: std::ops::Range<usize>| -> Option<i64> {
        let digits = date.get(range)?;
        let all_digits = digits.bytes().all(|b| b.is_ascii_digit());
        all_digits.then(|| digits.parse().ok()).flatten()
    };
    let separators = [(4, b'-'), (7, b'-'), (10, b'T'), (13, b':'), (16, b':')];
    let bytes = date.as_bytes();
    if separators.iter().any(|(i, c)| bytes.get(*i) != Some(c)) {
        return None;
    }
    let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
    let (hour, minute, second) = (number(11..13)?, number(14..16)?, number(17..19)?);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }

    let zone = date
        .get(19..)?
        .trim_start_matches(|c: char| c == '.' || c.is_ascii_digit());
    let zone_secs = if zone == "Z" {
        0
    } else {
        let start = date.len() - zone.len();
        if zone.len() != 6 || zone.as_bytes()[3] != b':' {
            return None;
        }
        let offset = number(start + 1..start + 3)? * 3600 + number(start + 4..start + 6)? * 60;
        match zone.as_bytes()[0] {
            b'+' => offset,
            b'-' => -offset,
            _ => return None,
        }
    };

    // Days since the epoch in the Gregorian calendar, with years that begin in March
    let shifted_year = if month <= 2 { year - 1 } else { year };
    let era = shifted_year.div_euclid(400);
    let year_of_era = shifted_year.rem_euclid(400);
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    Some(days * 86_400 + hour * 3600 + minute * 60 + second - zone_secs)
}

/// Identity file of the vault root, relative to the raw mount
pub const VAULT_IDENTITY_FILE: &str = mycloud_crypto::DIRIV_FILENAME;
/// Holds the key of the vault, which only the recovery key opens
pub const VAULT_METADATA_FILE: &str = ".aksync_vault.json";

/// The remote control of one rclone process
#[derive(Debug)]
struct RcClient {
    client: reqwest::Client,
    addr: String,
    user: String,
    pass: String,
}

impl RcClient {
    fn new(config: &ProcessConfig, addr: &str, client: reqwest::Client) -> Self {
        Self {
            client,
            addr: addr.to_string(),
            user: config.rc_user.clone(),
            pass: config.rc_pass.clone(),
        }
    }

    /// Sends a command and returns the HTTP status and the reply.
    async fn send(
        &self,
        command: &str,
        params: &serde_json::Value,
        timeout: Option<Duration>,
    ) -> Result<(reqwest::StatusCode, serde_json::Value), String> {
        let mut request = self
            .client
            .post(format!("http://{}/{command}", self.addr))
            .basic_auth(&self.user, Some(&self.pass))
            .json(params);
        if let Some(timeout) = timeout {
            request = request.timeout(timeout);
        }
        let reply = async {
            let response = request.send().await?;
            Ok((response.status(), response.json().await?))
        };
        reply
            .await
            .map_err(|e: reqwest::Error| format!("rclone {command} failed: {e}"))
    }

    async fn call(
        &self,
        command: &str,
        params: &serde_json::Value,
        timeout: Option<Duration>,
    ) -> Result<serde_json::Value, String> {
        let (status, reply) = self.send(command, params, timeout).await?;
        if status.is_success() {
            return Ok(reply);
        }
        let error = reply.get("error").and_then(serde_json::Value::as_str);
        Err(format!(
            "rclone {command} failed: {}",
            error.unwrap_or(status.as_str())
        ))
    }

    /// Reads the first `len` bytes of a file in the cloud, past the cache of the mount. Needs `--rc-serve`.
    async fn read_start(
        &self,
        remote: &str,
        file: &str,
        len: usize,
        timeout: Duration,
    ) -> Result<Vec<u8>, String> {
        // rclone takes the first `]` for the end of the remote, and the name of a vault may have one
        let (remote, dir) = match remote.split_once(':') {
            Some((name, dir)) if remote.contains(']') => (format!("{name}:"), format!("{dir}/")),
            Some(_) | None => (remote.to_string(), String::new()),
        };
        let path = encode_url_path(&format!("[{remote}]/{dir}{file}"));
        let read = async {
            let mut response = self
                .client
                .get(format!("http://{}/{path}", self.addr))
                .basic_auth(&self.user, Some(&self.pass))
                .header(
                    reqwest::header::RANGE,
                    format!("bytes=0-{}", len.saturating_sub(1)),
                )
                .timeout(timeout)
                .send()
                .await?;
            let status = response.status();
            let mut start = Vec::new();
            // Without the range the whole file would come. An error message is longer than `len`.
            let limit = if status.is_success() { len } else { 4096 };
            while start.len() < limit {
                let Some(part) = response.chunk().await? else {
                    break;
                };
                start.extend_from_slice(&part);
            }
            start.truncate(limit);
            Ok((status, start))
        };
        let (status, start) = read
            .await
            .map_err(|e: reqwest::Error| format!("rclone could not read a file: {e}"))?;
        if status.is_success() {
            return Ok(start);
        }
        let reply = String::from_utf8_lossy(&start);
        Err(format!(
            "rclone could not read a file: {status} {}",
            reply.trim()
        ))
    }

    /// The files that rclone still has to upload
    async fn upload_queue(&self) -> Result<Vec<QueuedUpload>, String> {
        let reply = self.call("vfs/queue", &serde_json::json!({}), None).await?;
        parse_upload_queue(&reply)
    }

    /// Number of running and waiting uploads according to rclone's statistics
    async fn upload_count(&self) -> Result<u64, String> {
        let reply = self.call("vfs/stats", &serde_json::json!({}), None).await?;
        parse_unfinished_uploads(&reply)
    }

    /// Number of files that are not uploaded yet
    async fn unfinished_uploads(&self) -> Result<u64, String> {
        match self.upload_queue().await?.len() {
            0 => self.upload_count().await,
            count => Ok(count as u64),
        }
    }

    /// Waits until rclone has uploaded everything, until `limit` or until `cut_short` completes. Without
    /// pending uploads, or if rclone does not answer, it returns at once.
    async fn wait_for_uploads(
        &self,
        limit: tokio::time::Instant,
        poll: Duration,
        cut_short: impl std::future::Future<Output = ()>,
    ) {
        tokio::pin!(cut_short);
        let mut pending = None;
        loop {
            let count = tokio::select! {
                biased;
                () = &mut cut_short => break,
                count = tokio::time::timeout_at(limit, self.unfinished_uploads()) => count,
            };
            match count {
                Ok(Ok(0)) => {
                    if pending.is_some() {
                        info!("All uploads are finished");
                    }
                    return;
                }
                Ok(Ok(count)) => {
                    if pending.is_none() {
                        info!(
                            "Waiting up to {:?} for {count} uploads",
                            limit.saturating_duration_since(tokio::time::Instant::now())
                        );
                    }
                    pending = Some(count);
                }
                Ok(Err(e)) => {
                    warn!(
                        "Not waiting for uploads; unfinished ones continue at the next start: {e}"
                    );
                    return;
                }
                Err(_) => break,
            }
            tokio::select! {
                biased;
                () = &mut cut_short => break,
                () = tokio::time::sleep_until(limit.min(tokio::time::Instant::now() + poll)) => {}
            }
            if tokio::time::Instant::now() >= limit {
                break;
            }
        }
        if let Some(count) = pending {
            info!("{count} uploads are not finished and continue at the next start");
        }
    }
}

/// One run of `rclone mount`.
///
/// rclone resumes the uploads of its previous run, but what it lists for these files is wrong until they are
/// uploaded and their directories are refreshed. Until it is known which files these are, what is missing or
/// empty in the vault means nothing at all.
///
/// What the mount shows for the uploads of this run is no proof either that they have reached the cloud, so
/// the `cloud_*` functions ask the backend directly.
#[derive(Debug)]
pub struct RawMount {
    rc: RcClient,
    /// Remote and path of the vault folder in the cloud
    remote: String,
    /// Where rclone shows this folder
    mount_path: PathBuf,
    /// Tells this run apart from every other one, also after a restart of the daemon
    run_id: String,
    /// Load the whole directory tree once the leftover uploads are known
    prewarm: bool,
    /// State of the initial recursive VFS refresh job for this run
    initial_refresh: tokio::sync::watch::Sender<InitialRefresh>,
    /// True once a sync cycle has already waited for the initial refresh of this run
    initial_refresh_waited: AtomicBool,
    /// rclone has answered once; before that a failed call says nothing
    ready: AtomicBool,
    /// The uploads of earlier runs, if there were any when this one started
    opening: std::sync::Mutex<Option<OpeningProgress>>,
    /// No leftover upload needs attention any more
    settled: AtomicBool,
    /// The vault identity is no leftover upload, so reading it does no harm
    identity_readable: AtomicBool,
    leftovers: tokio::sync::Mutex<LeftoverUploads>,
    /// A look of a sync cycle has not ended yet
    is_looking: AtomicBool,
    /// The last refresh for the leftover uploads has failed because the cloud did not answer
    has_refresh_failed: AtomicBool,
    cloud_dates: std::sync::Mutex<Option<CloudDates>>,
    cache_dir: tokio::sync::OnceCell<PathBuf>,
    /// Where the cache probably is until rclone has told it
    expected_cache_dir: Option<PathBuf>,
    /// Plaintext paths of the raw names in the upload queue
    pub plain_names: std::sync::Mutex<HashMap<String, String>>,
    pub confirmations: std::sync::Mutex<crate::home_sync::ConfirmationMemory>,
}

impl RawMount {
    fn new(config: &ProcessConfig, client: reqwest::Client) -> Self {
        Self {
            rc: RcClient::new(config, &config.rc_addr, client),
            remote: config.vault_remote(),
            mount_path: config.raw_mount_path.clone(),
            run_id: crate::ipc::generate_random_token(),
            prewarm: config.optimizations.features.enable_vfs_prewarm,
            initial_refresh: tokio::sync::watch::channel(InitialRefresh::NotStarted).0,
            initial_refresh_waited: AtomicBool::new(false),
            ready: AtomicBool::new(false),
            opening: std::sync::Mutex::default(),
            settled: AtomicBool::new(false),
            identity_readable: AtomicBool::new(false),
            leftovers: tokio::sync::Mutex::default(),
            is_looking: AtomicBool::new(false),
            has_refresh_failed: AtomicBool::new(false),
            cloud_dates: std::sync::Mutex::default(),
            cache_dir: tokio::sync::OnceCell::new(),
            expected_cache_dir: config.vault_cache_dir(),
            plain_names: std::sync::Mutex::default(),
            confirmations: std::sync::Mutex::default(),
        }
    }

    /// Reads the current upload queue with the given timeout.
    pub(crate) async fn queued_uploads(
        &self,
        timeout: Duration,
    ) -> Result<Vec<QueuedUpload>, String> {
        let reply = self
            .rc
            .call("vfs/queue", &serde_json::json!({}), Some(timeout))
            .await?;
        parse_upload_queue(&reply)
    }

    /// Sets how many seconds from now rclone waits before uploading queued item `id` (`0.0` releases it now).
    pub(crate) async fn set_upload_expiry(
        &self,
        id: u64,
        expiry_secs: f64,
        timeout: Duration,
    ) -> Result<(), String> {
        let params = serde_json::json!({ "id": id, "expiry": expiry_secs });
        self.rc
            .call("vfs/queue-set-expiry", &params, Some(timeout))
            .await
            .map(|_| ())
    }

    /// The uploads of earlier runs that rclone goes through before it mounts, as they were counted last
    pub fn opening(&self) -> Option<OpeningProgress> {
        *self
            .opening
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn set_opening(&self, progress: OpeningProgress) {
        *self
            .opening
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(progress);
    }

    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    #[cfg(test)]
    pub(crate) fn mark_settled(&self) {
        self.settled.store(true, Ordering::SeqCst);
    }

    pub(crate) fn is_settled(&self) -> bool {
        self.settled.load(Ordering::SeqCst)
    }

    /// Returns true if `VAULT_IDENTITY_FILE` can be read without making rclone lose track of it.
    pub fn is_identity_readable(&self) -> bool {
        self.identity_readable.load(Ordering::SeqCst)
    }

    /// Returns true if another computer has replaced a folder above this file by a file. rclone goes on trying to upload
    /// what waits in that folder, but the cloud has no place for it any more.
    pub fn is_below_a_file(&self, raw_path: &str) -> bool {
        std::fs::symlink_metadata(self.mount_path.join(raw_path))
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotADirectory)
    }

    /// The directory where this rclone keeps files until they are uploaded. Asks once per run.
    pub async fn cache_dir(&self) -> Option<PathBuf> {
        let ask = async {
            let params = serde_json::json!({});
            let reply = self.rc.call("vfs/stats", &params, None).await?;
            parse_cache_dir(&reply).ok_or_else(|| "vfs/stats reply has no cache path".to_string())
        };
        match self.cache_dir.get_or_try_init(|| ask).await {
            Ok(dir) => Some(dir.clone()),
            Err(_) => self.expected_cache_dir.clone(),
        }
    }

    /// The directory with the cached files of the vault, if rclone tells it
    async fn cached_files(&self) -> Option<PathBuf> {
        self.cache_dir().await;
        self.cache_dir.get().cloned()
    }

    /// Returns true if rclone has a copy of this file in its cache, and `None` if that is not known. A copy is what
    /// the mount shows then, also if the cloud has got another version of the same size and rclone cannot notice it,
    /// because the backend has neither dates nor checksums.
    pub fn is_cached(&self, raw_file: &str) -> Option<bool> {
        match std::fs::symlink_metadata(self.cache_dir.get()?.join(raw_file)) {
            // A folder can be left over from before the path became a file
            Ok(meta) => Some(!meta.is_dir()),
            Err(e) => matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            )
            .then_some(false),
        }
    }

    /// The content that the mount shows for a file; `None` if it cannot be read
    pub fn shown_content(&self, raw_file: &str) -> Option<ContentId> {
        ContentId::of_file(&self.mount_path.join(raw_file))
            .inspect_err(|e| warn!("Could not read the beginning of a vault file: {e}"))
            .ok()
            .flatten()
    }

    /// The content that the cloud has for a file, past the mount and its cache
    pub async fn cloud_content(
        &self,
        raw_file: &str,
        timeout: Duration,
    ) -> Result<ContentId, String> {
        let start = self
            .rc
            .read_start(&self.remote, raw_file, ContentId::PREFIX_LEN, timeout)
            .await?;
        // A damaged or foreign file is no version that this computer has uploaded
        Ok(ContentId::from_prefix(&start).unwrap_or_else(|| ContentId(hex::encode(&start))))
    }

    /// The answer of `cloud_dates`, if there was one already
    pub fn known_dates(&self) -> Option<CloudDates> {
        *self
            .cloud_dates
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Asks the backend what it can do with modification times, once per run.
    pub async fn cloud_dates(&self, timeout: Duration) -> Result<CloudDates, String> {
        if let Some(known) = self.known_dates() {
            return Ok(known);
        }
        let params = serde_json::json!({ "fs": self.remote });
        let reply = self
            .rc
            .call("operations/fsinfo", &params, Some(timeout))
            .await?;
        let dates = parse_cloud_dates(&reply)?;
        *self
            .cloud_dates
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(dates);
        Ok(dates)
    }

    /// Lists a directory in the cloud, past the mount. A missing directory is empty.
    pub async fn cloud_list(
        &self,
        raw_dir: &str,
        with_dates: bool,
        timeout: Duration,
    ) -> Result<BTreeMap<String, CloudItem>, String> {
        let command = "operations/list";
        let params = serde_json::json!({
            "fs": self.remote,
            "remote": raw_dir,
            "opt": { "noMimeType": true, "noModTime": !with_dates },
        });
        let (status, reply) = self.rc.send(command, &params, Some(timeout)).await?;
        if status.is_success() {
            return parse_cloud_list(&reply);
        }
        let error = reply
            .get("error")
            .and_then(serde_json::Value::as_str)
            .unwrap_or(status.as_str());
        if status == reqwest::StatusCode::NOT_FOUND && error.contains("directory not found") {
            return Ok(BTreeMap::new());
        }
        Err(format!("rclone {command} failed: {error}"))
    }

    /// Looks at one file in the cloud, past the mount. Returns `None` if it does not exist there.
    pub async fn cloud_stat(
        &self,
        raw_file: &str,
        timeout: Duration,
    ) -> Result<Option<CloudItem>, String> {
        parse_cloud_stat(&self.stat_reply(raw_file, timeout).await?)
    }

    async fn cloud_hashes(
        &self,
        raw_file: &str,
        timeout: Duration,
    ) -> Result<Option<CloudHashes>, String> {
        let params = serde_json::json!({
            "fs": self.remote,
            "remote": raw_file,
            "opt": { "noMimeType": true, "showHash": true },
        });
        let reply = self
            .rc
            .call("operations/stat", &params, Some(timeout))
            .await?;
        CloudHashes::parse(&reply)
    }

    /// Whether the cloud certainly has the same content at both paths. `None`: one of them is not there.
    pub async fn is_same_in_cloud(
        &self,
        raw_file: &str,
        raw_other: &str,
        timeout: Duration,
    ) -> Result<Option<bool>, String> {
        let (Some(one), Some(other)) = (
            self.cloud_hashes(raw_file, timeout).await?,
            self.cloud_hashes(raw_other, timeout).await?,
        ) else {
            return Ok(None);
        };
        if let Some(is_same) = one.compare(&other) {
            return Ok(Some(is_same));
        }
        // Without checksums. The beginning tells versions of a file with a single chunk apart, because each write of a
        // chunk makes a new nonce; in larger files only a later part may have changed.
        if one.size != other.size || one.size > SINGLE_CHUNK_FILE_SIZE {
            return Ok(Some(false));
        }
        let one = self.cloud_content(raw_file, timeout).await?;
        Ok(Some(one == self.cloud_content(raw_other, timeout).await?))
    }

    /// Verifies a copy we just made with `copy_in_cloud`. Uses checksums when the cloud provides them; without
    /// checksums, accepts equal size (matching `expected_size`) and equal beginning even above one chunk.
    pub async fn verify_own_copy_in_cloud(
        &self,
        raw_file: &str,
        raw_copy: &str,
        expected_size: i64,
        timeout: Duration,
    ) -> Result<bool, String> {
        let (Some(one), Some(other)) = (
            self.cloud_hashes(raw_file, timeout).await?,
            self.cloud_hashes(raw_copy, timeout).await?,
        ) else {
            return Ok(false);
        };
        if let Some(is_same) = one.compare(&other) {
            return Ok(is_same);
        }
        if one.size != other.size || other.size != expected_size {
            return Ok(false);
        }
        let one = self.cloud_content(raw_file, timeout).await?;
        Ok(one == self.cloud_content(raw_copy, timeout).await?)
    }

    /// Copies a file inside the cloud, past the mount. The copy must not exist yet.
    pub async fn copy_in_cloud(
        &self,
        raw_file: &str,
        raw_copy: &str,
        timeout: Duration,
    ) -> Result<(), String> {
        let params = serde_json::json!({
            "srcFs": self.remote,
            "srcRemote": raw_file,
            "dstFs": self.remote,
            "dstRemote": raw_copy,
        });
        let copied = self.rc.call("operations/copyfile", &params, Some(timeout));
        copied.await.map(|_| ())
    }

    /// Renames a file inside the cloud, past the mount. The new name must not exist yet.
    pub async fn rename_in_cloud(
        &self,
        raw_file: &str,
        raw_name: &str,
        timeout: Duration,
    ) -> Result<(), String> {
        let params = serde_json::json!({
            "srcFs": self.remote,
            "srcRemote": raw_file,
            "dstFs": self.remote,
            "dstRemote": raw_name,
        });
        let moved = self.rc.call("operations/movefile", &params, Some(timeout));
        moved.await.map(|_| ())
    }

    /// Deletes one file in the cloud for good, past the mount. Only for files that this computer has just made.
    pub async fn delete_in_cloud(&self, raw_file: &str, timeout: Duration) -> Result<(), String> {
        let params = serde_json::json!({ "fs": self.remote, "remote": raw_file });
        let deleted = self
            .rc
            .call("operations/deletefile", &params, Some(timeout));
        deleted.await.map(|_| ())
    }

    async fn stat_reply(
        &self,
        raw_file: &str,
        timeout: Duration,
    ) -> Result<serde_json::Value, String> {
        let params = serde_json::json!({
            "fs": self.remote,
            "remote": raw_file,
            "opt": { "noMimeType": true },
        });
        self.rc
            .call("operations/stat", &params, Some(timeout))
            .await
    }

    /// Looks for the identity file of the vault in the cloud. Returns `None` if it certainly does not exist there.
    pub async fn stored_identity(
        &self,
        timeout: Duration,
    ) -> Result<Option<crate::vault_identity::StoredIdentity>, String> {
        let reply = self.stat_reply(VAULT_IDENTITY_FILE, timeout).await?;
        match reply.get("item") {
            Some(serde_json::Value::Null) => Ok(None),
            Some(item) => crate::vault_identity::StoredIdentity::parse(item).map(Some),
            None => Err("operations/stat reply has no item".to_string()),
        }
    }

    /// Makes the mount show the current state of a directory in the cloud.
    pub async fn refresh_directory(&self, raw_dir: &str) -> Result<(), String> {
        self.refresh_dirs(&mut BTreeSet::from([raw_dir.to_string()]))
            .await
    }

    /// Makes rclone read these directories again when somebody looks at them. Files that wait for their upload stay.
    pub async fn forget_directories(&self, dirs: &[String]) -> Result<(), String> {
        // The root can only be forgotten together with everything else
        let is_all = dirs.iter().any(String::is_empty);
        let named = dirs.iter().enumerate().filter(|_| !is_all);
        let params: serde_json::Map<String, serde_json::Value> = named
            .map(|(i, dir)| (format!("dir{i}"), dir.as_str().into()))
            .collect();
        self.rc
            .call("vfs/forget", &params.into(), Some(REFRESH_TIMEOUT))
            .await
            .map(|_| ())
    }

    /// The uploads in the queue and everything that is being transferred now
    pub async fn transfers(&self) -> Result<RawTransfers, String> {
        let nothing = serde_json::json!({});
        let limit = Some(Duration::from_secs(3));
        let (queue, stats) = tokio::try_join!(
            self.rc.call("vfs/queue", &nothing, limit),
            self.rc.call("core/stats", &nothing, limit)
        )?;
        let stats = RcloneCoreStatsResponse::deserialize(&stats)
            .map_err(|e| format!("unexpected core/stats reply: {e}"))?;
        Ok(RawTransfers::new(parse_upload_queue(&queue)?, &stats))
    }

    /// Raw paths of all files that are not uploaded yet. Fails if rclone still counts uploads whose names it does
    /// not tell.
    pub async fn unfinished_files(&self) -> Result<BTreeSet<String>, String> {
        let queue = self.rc.upload_queue().await?;
        if queue.is_empty() && self.rc.upload_count().await? > 0 {
            return Err("rclone is uploading files that it does not name".to_string());
        }
        Ok(queue.into_iter().map(|upload| upload.name).collect())
    }

    /// Returns true if the identity file of the vault still has to be uploaded. If it is missing in the cloud
    /// then, the vault is new and not gone.
    pub async fn is_identity_pending(&self) -> Result<bool, String> {
        let queue = self.rc.upload_queue().await?;
        Ok(!self.is_identity_readable()
            || queue
                .iter()
                .any(|upload| upload.name == VAULT_IDENTITY_FILE))
    }

    /// Takes one look at the upload queue and brings the leftover uploads up to date: the directories of those
    /// that have been uploaded are refreshed. Returns the queue.
    async fn check_leftovers(&self) -> Result<Vec<QueuedUpload>, String> {
        if !self.ready.load(Ordering::SeqCst) {
            return Err("rclone is not ready yet".to_string());
        }
        let mut leftovers = self.leftovers.lock().await;
        let first_look = matches!(*leftovers, LeftoverUploads::NotChecked);
        if first_look {
            // Until this look has succeeded; it may fail or be cancelled
            *leftovers = LeftoverUploads::Missed;
        }
        let queue = self.rc.upload_queue().await?;
        // With an empty queue, uploads that are still counted are ones whose directory is unknown
        if first_look && (!queue.is_empty() || self.rc.upload_count().await? == 0) {
            let new_leftover = |upload: &QueuedUpload| LeftoverUpload {
                name: upload.name.clone(),
                dirs: BTreeSet::new(),
            };
            *leftovers = LeftoverUploads::Known {
                files: queue.iter().map(|u| (u.id, new_leftover(u))).collect(),
                root_refreshed: false,
            };
        }

        let prewarm = match &mut *leftovers {
            LeftoverUploads::Known {
                files,
                root_refreshed,
            } => {
                for upload in &queue {
                    if let Some(file) = files.get_mut(&upload.id) {
                        file.name.clone_from(&upload.name);
                        file.dirs
                            .insert(remote_parent_dir(&upload.name).to_string());
                    }
                }
                let queued: BTreeSet<u64> = queue.iter().map(|upload| upload.id).collect();
                let mut dirs: BTreeSet<String> = files
                    .iter()
                    .filter(|(id, _)| !queued.contains(id))
                    .flat_map(|(_, file)| file.dirs.iter().cloned())
                    .collect();
                if !*root_refreshed {
                    dirs.insert(String::new());
                }
                let started = tokio::time::Instant::now();
                let refreshed = self.refresh_dirs(&mut dirs).await;
                self.note_refresh(&refreshed, started);
                refreshed?;
                files.retain(|id, _| queued.contains(id));
                !std::mem::replace(root_refreshed, true)
            }
            LeftoverUploads::NotChecked | LeftoverUploads::Missed => {
                if queue.is_empty() && self.rc.upload_count().await? == 0 {
                    info!("Uploads may have finished unseen; refreshing the whole directory cache");
                    let params = serde_json::json!({ "recursive": "true" });
                    let started = tokio::time::Instant::now();
                    let refreshed = self
                        .rc
                        .call("vfs/refresh", &params, Some(FULL_REFRESH_TIMEOUT))
                        .await
                        .and_then(|reply| {
                            refresh_result(&reply, "").map_err(|e| {
                                format!("rclone could not refresh the directory cache: {e}")
                            })
                        });
                    self.note_refresh(&refreshed, started);
                    refreshed?;
                    *leftovers = LeftoverUploads::Known {
                        files: BTreeMap::new(),
                        root_refreshed: true,
                    };
                }
                false
            }
        };
        // Before `settled` is set, so that the first cycle finds the refresh that it waits for
        if prewarm {
            self.warm_vfs_cache();
        }
        if let LeftoverUploads::Known { files, .. } = &*leftovers {
            let identity_pending = files.values().any(|file| file.name == VAULT_IDENTITY_FILE);
            self.identity_readable
                .store(!identity_pending, Ordering::SeqCst);
            if files.is_empty() && !self.settled.swap(true, Ordering::SeqCst) {
                info!("No uploads are left from the previous run");
            }
        }
        Ok(queue)
    }

    /// Remembers whether a refresh has failed for want of a connection. It can take longer than a sync cycle waits
    /// for it, and the next one begins at once.
    fn note_refresh(&self, refreshed: &Result<(), String>, started: tokio::time::Instant) {
        let has_failed = refreshed.as_ref().is_err_and(|e| {
            started.elapsed() >= crate::home_sync::CONFIRM_SLOW_FAILURE
                || crate::home_sync::is_connection_error(e)
        });
        self.has_refresh_failed.store(has_failed, Ordering::SeqCst);
    }

    /// Refreshes the given directories, removing each one that is done.
    async fn refresh_dirs(&self, dirs: &mut BTreeSet<String>) -> Result<(), String> {
        while let Some(first) = dirs.first() {
            // The root can only be refreshed by a call without any directory
            let batch: Vec<String> = if first.is_empty() {
                vec![String::new()]
            } else {
                dirs.iter().take(REFRESH_BATCH_SIZE).cloned().collect()
            };
            let params: serde_json::Map<String, serde_json::Value> = batch
                .iter()
                .enumerate()
                .filter(|(_, dir)| !dir.is_empty())
                .map(|(i, dir)| (format!("dir{i}"), dir.as_str().into()))
                .collect();
            let reply = self
                .rc
                .call("vfs/refresh", &params.into(), Some(REFRESH_TIMEOUT))
                .await?;
            for dir in batch {
                match refresh_result(&reply, &dir) {
                    Ok(()) => {}
                    // Deleted, or missing in the cached listing of its parent. Either way nothing is cached
                    // for its files, and refreshing the parent brings the listing up to date.
                    Err(REFRESH_DIR_NOT_FOUND | REFRESH_NOT_A_DIR) if !dir.is_empty() => {
                        dirs.insert(remote_parent_dir(&dir).to_string());
                    }
                    Err(e) => return Err(format!("rclone could not refresh {dir:?}: {e}")),
                }
                dirs.remove(&dir);
            }
        }
        Ok(())
    }

    /// Gives leftover uploads and the refresh after them up to `wait`. The files that are not finished then are
    /// held back by the sync cycles; the vault has to work without the cloud, too.
    async fn settle_on_start(&self, wait: Duration) {
        let settle = async {
            let mut announced = false;
            loop {
                match self.check_leftovers().await {
                    Ok(_) if self.is_settled() => return,
                    Ok(queue) if !announced => {
                        info!(
                            "Waiting for {} uploads left from the previous run",
                            queue.len()
                        );
                        announced = true;
                    }
                    Ok(_) => {}
                    Err(e) => {
                        warn!("Could not check for uploads left from the previous run: {e}");
                        return;
                    }
                }
                sleep(LEFTOVER_UPLOADS_POLL).await;
            }
        };
        if tokio::time::timeout(wait, settle).await.is_err() {
            info!(
                "Uploads are still left from the previous run; their files are held back until they are finished"
            );
        }
    }

    /// Goes on looking after the leftover uploads when `settle_on_start` has given up.
    async fn settle_in_background(&self, interval: Duration) {
        while !self.is_settled() {
            sleep(interval).await;
            // The sync cycles report failures; here they would be logged every two seconds
            let _ = self.check_leftovers().await;
        }
    }

    /// Takes the look at the uploads that a sync cycle works with. If the directories of leftover uploads are being
    /// refreshed, which can take minutes, it does not wait for that; the leftovers are unknown then.
    pub async fn look(self: &Arc<Self>) -> MountLook {
        let taken_at_secs = crate::home_sync::current_unix_secs();
        let looked = if self.is_looking.swap(true, Ordering::SeqCst) {
            None
        } else {
            let mount = Arc::clone(self);
            // A task of its own: a refresh that was given up would begin from the start every time
            let look = tokio::spawn(async move {
                let queue = mount.check_leftovers().await;
                let leftovers = mount.known_leftovers().await;
                mount.is_looking.store(false, Ordering::SeqCst);
                (queue, leftovers)
            });
            tokio::time::timeout(LOOK_LIMIT, look).await.ok()
        };
        let (queue, leftovers) = match looked {
            Some(Ok((queue, leftovers))) => (queue, leftovers),
            Some(Err(e)) => {
                self.is_looking.store(false, Ordering::SeqCst);
                (Err(format!("the look has failed: {e}")), None)
            }
            None => {
                info!("The directories of earlier uploads are still being refreshed");
                (self.rc.upload_queue().await, None)
            }
        };
        let queue = queue
            .inspect_err(|e| warn!("Could not look at the uploads of rclone: {e}"))
            .ok();
        let uploads = queue.as_deref().unwrap_or_default();
        MountLook {
            taken_at_secs,
            leftovers,
            failing: uploads
                .iter()
                .filter(|upload| upload.failures() >= UPLOAD_FAILURES_REPORTED)
                .map(|upload| upload.name.clone())
                .collect(),
            is_retrying: uploads.iter().any(|upload| upload.failures() > 0),
            has_refresh_failed: self.has_refresh_failed.load(Ordering::SeqCst),
            queued: queue.map(|queue| queue.into_iter().map(|upload| upload.name).collect()),
        }
    }

    /// Names of the leftover uploads whose state in the mount cannot be trusted; `None` if they are not known
    async fn known_leftovers(&self) -> Option<Vec<String>> {
        match &*self.leftovers.lock().await {
            LeftoverUploads::Known {
                files,
                root_refreshed: true,
            } => Some(files.values().map(|file| file.name.clone()).collect()),
            LeftoverUploads::Known { .. }
            | LeftoverUploads::NotChecked
            | LeftoverUploads::Missed => None,
        }
    }

    /// Loads the directory tree of the raw mount into rclone's cache in the background, so that opening
    /// folders is fast from the start.
    fn warm_vfs_cache(&self) {
        if !self.prewarm {
            info!("VFS directory cache pre-warming disabled by optimizations config.");
            self.initial_refresh.send_replace(InitialRefresh::Done);
            return;
        }
        let mut started = false;
        self.initial_refresh.send_if_modified(|state| {
            if *state == InitialRefresh::NotStarted {
                *state = InitialRefresh::Starting;
                started = true;
                true
            } else {
                false
            }
        });
        if !started {
            return;
        }
        let (addr, user, pass) = (
            self.rc.addr.clone(),
            self.rc.user.clone(),
            self.rc.pass.clone(),
        );
        let initial_refresh = self.initial_refresh.clone();
        tokio::spawn(async move {
            let next = match start_raw_refresh(&addr, &user, &pass).await {
                Some(job_id) => InitialRefresh::Running(job_id),
                None => InitialRefresh::Done,
            };
            initial_refresh.send_if_modified(|state| {
                if *state == InitialRefresh::Starting {
                    *state = next;
                    true
                } else {
                    false
                }
            });
        });
    }

    /// Waits once per rclone run for the initial recursive VFS refresh job to finish.
    pub(crate) async fn wait_for_initial_refresh(
        &self,
        cancel: impl std::future::Future<Output = ()>,
    ) {
        self.wait_for_initial_refresh_with(
            INITIAL_REFRESH_POLL,
            INITIAL_REFRESH_WAIT_LIMIT,
            cancel,
        )
        .await;
    }

    pub(crate) async fn wait_for_initial_refresh_with(
        &self,
        poll: Duration,
        limit: Duration,
        cancel: impl std::future::Future<Output = ()>,
    ) {
        if !self.is_settled() {
            return;
        }
        if self.initial_refresh_waited.swap(true, Ordering::SeqCst) {
            return;
        }
        tokio::pin!(cancel);
        let deadline = tokio::time::Instant::now() + limit;
        let mut rx = self.initial_refresh.subscribe();
        let job_id = loop {
            match *rx.borrow_and_update() {
                InitialRefresh::NotStarted | InitialRefresh::Done => return,
                InitialRefresh::Running(id) => break id,
                InitialRefresh::Starting => {}
            }
            tokio::select! {
                biased;
                () = &mut cancel => {
                    info!("Stopped waiting for initial directory refresh start: cancelled");
                    self.initial_refresh_waited.store(false, Ordering::SeqCst);
                    return;
                }
                () = tokio::time::sleep_until(deadline) => {
                    info!("Timed out waiting for initial directory refresh to start; continuing");
                    self.initial_refresh.send_replace(InitialRefresh::Done);
                    return;
                }
                changed = rx.changed() => {
                    if changed.is_err() {
                        return;
                    }
                }
            }
        };

        info!("Waiting for initial recursive directory refresh (job {job_id})");
        let poll_timeout = Duration::from_secs(5);
        let job_params = serde_json::json!({ "jobid": job_id });
        loop {
            let status = tokio::select! {
                biased;
                () = &mut cancel => {
                    info!("Stopped waiting for initial directory refresh (job {job_id}): cancelled");
                    // The next cycle is the first one then
                    self.initial_refresh_waited.store(false, Ordering::SeqCst);
                    return;
                }
                () = tokio::time::sleep_until(deadline) => {
                    info!("Timed out waiting for initial directory refresh (job {job_id}); continuing");
                    break;
                }
                reply = self.rc.call(
                    "job/status",
                    &job_params,
                    Some(poll_timeout),
                ) => reply,
            };
            match status {
                Ok(reply) => {
                    let finished = reply
                        .get("finished")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false);
                    let error = reply
                        .get("error")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("");
                    let success = reply
                        .get("success")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false);
                    if !error.is_empty() {
                        warn!("Initial directory refresh (job {job_id}) failed: {error}");
                        break;
                    }
                    if finished {
                        if success {
                            info!("Initial directory refresh (job {job_id}) finished");
                        } else {
                            warn!(
                                "Initial directory refresh (job {job_id}) finished without success"
                            );
                        }
                        break;
                    }
                }
                Err(e) => {
                    warn!("Could not check initial directory refresh (job {job_id}): {e}");
                    break;
                }
            }
            tokio::select! {
                biased;
                () = &mut cancel => {
                    info!("Stopped waiting for initial directory refresh (job {job_id}): cancelled");
                    // The next cycle is the first one then
                    self.initial_refresh_waited.store(false, Ordering::SeqCst);
                    return;
                }
                () = tokio::time::sleep_until(deadline.min(tokio::time::Instant::now() + poll)) => {}
            }
            if tokio::time::Instant::now() >= deadline {
                info!("Timed out waiting for initial directory refresh (job {job_id}); continuing");
                break;
            }
        }
        self.initial_refresh.send_replace(InitialRefresh::Done);
    }
}

/// Holds the current `RawMount`, or none if this daemon has not started an rclone mount.
#[derive(Debug)]
pub struct RawMountSlot(std::sync::Mutex<Option<Arc<RawMount>>>);

/// The rclone mount of this daemon. Replaced before a new rclone is started.
pub static RAW_MOUNT: RawMountSlot = RawMountSlot::empty();

impl RawMountSlot {
    pub const fn empty() -> Self {
        Self(std::sync::Mutex::new(None))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Arc<RawMount>>> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn current(&self) -> Option<Arc<RawMount>> {
        self.lock().clone()
    }

    fn replace(&self, mount: RawMount) {
        *self.lock() = Some(Arc::new(mount));
    }

    /// Returns true if no rclone was started since `mount` was returned by `current`.
    pub fn is_current(&self, mount: Option<&Arc<RawMount>>) -> bool {
        match (self.lock().as_ref(), mount) {
            (Some(current), Some(mount)) => Arc::ptr_eq(current, mount),
            (None, None) => true,
            (Some(_), None) | (None, Some(_)) => false,
        }
    }
}

fn parse_busctl_metered(stdout: &str) -> Option<bool> {
    let trimmed = stdout.trim();
    if trimmed.starts_with("u 1") || trimmed.starts_with("u 3") {
        Some(true)
    } else if trimmed.starts_with("u 2") || trimmed.starts_with("u 4") || trimmed.starts_with("u 0")
    {
        Some(false)
    } else {
        None
    }
}

fn parse_nmcli_metered(stdout: &str) -> bool {
    stdout.lines().any(|line| {
        let val = line
            .split_once(':')
            .map(|(_, v)| v.trim())
            .unwrap_or(line.trim());
        val.to_ascii_lowercase().contains("yes")
    })
}

/// Checks non-blockingly whether the active Linux network connection is metered via NetworkManager.
/// Returns `false` if NetworkManager is unavailable or times out.
pub async fn is_metered_connection() -> bool {
    let mut busctl_cmd = Command::new("busctl");
    busctl_cmd
        .args([
            "--system",
            "get-property",
            "org.freedesktop.NetworkManager",
            "/org/freedesktop/NetworkManager",
            "org.freedesktop.NetworkManager",
            "Metered",
        ])
        .kill_on_drop(true);

    if let Ok(Ok(output)) = tokio::time::timeout(Duration::from_secs(2), busctl_cmd.output()).await
    {
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            if let Some(metered) = parse_busctl_metered(&stdout) {
                return metered;
            }
        }
    }

    let mut nmcli_cmd = Command::new("nmcli");
    nmcli_cmd
        .args(["-t", "-f", "GENERAL.METERED", "dev", "show"])
        .kill_on_drop(true);

    if let Ok(Ok(output)) = tokio::time::timeout(Duration::from_secs(2), nmcli_cmd.output()).await {
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            return parse_nmcli_metered(&stdout);
        }
    }

    false
}

/// Configuration options for spawning rclone and FUSE processes
#[derive(Debug, Clone)]
pub struct ProcessConfig {
    pub vault_name: String,
    pub rclone_bin: String,
    pub rclone_remote: String,
    pub cloud_provider: String,
    pub rclone_root_prefix: Option<String>,
    pub storage_id: Option<String>,
    /// Known identity of this vault, to put it back if the cloud has lost it
    pub vault_identity: Option<crate::vault_identity::VaultIdentity>,
    pub rc_addr: String,
    /// Remote control address of the cloud WebDAV server
    pub webdav_rc_addr: String,
    pub rc_user: String,
    pub rc_pass: String,
    pub raw_mount_path: PathBuf,
    pub target_mount_path: PathBuf,
    pub fuse_bin: PathBuf,
    pub webdav_addr: String,
    pub vault_webdav_addr: String,
    pub webdav_user: String,
    pub webdav_pass: String,
    /// Whether the two local WebDAV places are exposed in the file manager
    pub file_manager_places: bool,
    pub htpasswd_path: PathBuf,
    pub bwlimit: String,
    pub optimizations: crate::config::OptimizationConfig,
}

impl ProcessConfig {
    /// Remote and path of the vault folder in the cloud
    fn vault_remote(&self) -> String {
        format_remote_spec(
            &self.rclone_remote,
            self.rclone_root_prefix.as_deref(),
            Some(&get_remote_vault_path(&self.vault_name)),
        )
    }

    fn vault_cache_dir(&self) -> Option<PathBuf> {
        vault_cache_dir(self.storage_id.as_deref())
    }
}

/// The two local WebDAV servers, which are places in the file manager
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PlaceId {
    /// The whole cloud drive
    Cloud,
    /// The decrypted vault
    Vault,
}

/// State of the bookmark of one local WebDAV server
#[derive(Debug, Default)]
struct Place {
    /// The bookmark. Only set while our own server answers there.
    url: Option<String>,
    /// Secret path that the running server was started with
    path: String,
    /// There was a bookmark with the current token, so a program may have sent that to whoever holds the port
    is_token_known: bool,
}

/// Who listens on the port of a place
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PlaceServer {
    /// Our own process, and it answers under its secret path
    Own,
    /// Nobody yet, or our own process does not answer yet
    Starting,
    /// Another process has the port, or ours has ended
    Foreign,
}

/// Returns the sockets that listen on `port` of 127.0.0.1 or of all addresses, from the content of `/proc/net/tcp`.
///
/// Reads no further than necessary: the kernel lists the listening sockets first, and there can be many thousands of
/// others, for which it needs half a second.
fn listening_sockets(tcp_table: impl std::io::BufRead, port: u16) -> Vec<String> {
    let mut sockets = Vec::new();
    for line in tcp_table.lines().skip(1).map_while(Result::ok) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (Some(local), Some(&"0A"), Some(inode)) = (fields.get(1), fields.get(3), fields.get(9))
        else {
            break;
        };
        let is_here = local.split_once(':').is_some_and(|(host, local_port)| {
            matches!(host, "0100007F" | "00000000")
                && u16::from_str_radix(local_port, 16) == Ok(port)
        });
        if is_here {
            sockets.push(inode.to_string());
        }
    }
    sockets
}

/// Finds out whether `child` serves `path` on `addr`. The secret path is sent to nobody else.
async fn find_place_server(
    child: &mut Option<Child>,
    addr: &str,
    path: &str,
    auth: Option<(&str, &str)>,
    client: &reqwest::Client,
) -> PlaceServer {
    if has_exited(child) {
        return PlaceServer::Foreign;
    }
    let port = addr
        .rsplit_once(':')
        .and_then(|(_, port)| port.parse().ok());
    let (Some(pid), Some(port)) = (child.as_ref().and_then(Child::id), port) else {
        return PlaceServer::Foreign;
    };
    let table = std::fs::File::open("/proc/net/tcp").map(std::io::BufReader::new);
    let sockets = table.map_or_else(|_| Vec::new(), |table| listening_sockets(table, port));
    if sockets.is_empty() {
        return PlaceServer::Starting;
    }
    let own_files = std::fs::read_dir(format!("/proc/{pid}/fd"));
    let is_own = own_files.into_iter().flatten().flatten().any(|file| {
        std::fs::read_link(file.path()).is_ok_and(|target| {
            let mut sockets = sockets.iter();
            sockets.any(|inode| target.as_os_str() == format!("socket:[{inode}]").as_str())
        })
    });
    if !is_own {
        return PlaceServer::Foreign;
    }
    // Unlike other requests this one needs no answer of the cloud
    let mut request = client.request(reqwest::Method::OPTIONS, format!("http://{addr}/{path}/"));
    if let Some((user, pass)) = auth {
        request = request.basic_auth(user, Some(pass));
    }
    match request.send().await {
        Ok(reply) if reply.status().is_success() => PlaceServer::Own,
        Ok(_) | Err(_) => PlaceServer::Starting,
    }
}

/// How long the start of a WebDAV server is waited for before other things go on
const PLACE_START_LIMIT: Duration = Duration::from_secs(5);

/// Orchestrates the lifecycles of rclone, WebDAV, and mycloud-fuse subprocesses
pub struct ProcessManager {
    config: ProcessConfig,
    rclone_child: Option<Child>,
    fuse_child: Option<Child>,
    webdav_child: Option<Child>,
    vault_webdav_child: Option<Child>,
    cloud_place: Place,
    vault_place: Place,
    http_client: reqwest::Client,
    /// Separate client with a long timeout for Drive's slow `operations/about` call
    about_client: reqwest::Client,
    last_about_attempt: Arc<tokio::sync::RwLock<Option<tokio::time::Instant>>>,
    /// Set to true if the active backend reports that `operations/about` is unsupported (e.g. S3/WebDAV)
    about_unsupported: Arc<AtomicBool>,
    /// Last successfully fetched (used, total) storage quota in bytes
    cached_quota: Arc<tokio::sync::RwLock<(u64, u64)>>,
    /// Whether the active backend keeps the dates of files; `None` until rclone has told it
    dates_kept: Option<bool>,
    /// Where the state of the rclone mount is published
    raw_mounts: &'static RawMountSlot,
    /// Uploads that the sync repeats if they are missing, as paths in the vault folder of the cloud
    repeatable_uploads: BTreeSet<String>,
    /// Waits for the leftover uploads of the current rclone mount
    settle_task: Option<tokio::task::JoinHandle<()>>,
    stop_limits: StopLimits,
    /// Backoff for the vault itself (rclone mount and mycloud-fuse)
    pub core_backoff: RestartBackoff,
    /// Backoff for the WebDAV servers, which the vault works without
    pub webdav_backoff: RestartBackoff,
    #[cfg(test)]
    cloud_place_cache_override: Option<PathBuf>,
}

/// Exponential delay between restarts of a crashing service: 2s, 4s, 8s ... up to 60s
#[derive(Debug, Default)]
pub struct RestartBackoff {
    attempts: u32,
    next_allowed: Option<tokio::time::Instant>,
    healthy_since: Option<tokio::time::Instant>,
}

impl RestartBackoff {
    pub fn can_attempt(&self) -> bool {
        self.next_allowed
            .is_none_or(|t| tokio::time::Instant::now() >= t)
    }

    /// Records a restart and returns the delay before the next one is allowed
    pub fn record_attempt(&mut self) -> Duration {
        let shift = self.attempts.min(5);
        let delay = Duration::from_secs(2u64 << shift).min(Duration::from_secs(60));
        self.attempts = self.attempts.saturating_add(1);
        self.next_allowed = Some(tokio::time::Instant::now() + delay);
        self.healthy_since = None;
        delay
    }

    /// Starts over once the services have stayed healthy for 60 seconds
    pub fn record_healthy(&mut self) {
        let now = tokio::time::Instant::now();
        let since = *self.healthy_since.get_or_insert(now);
        if now.duration_since(since) >= Duration::from_secs(60) {
            self.attempts = 0;
            self.next_allowed = None;
        }
    }
}

/// Sends SIGTERM and falls back to SIGKILL if the process is still running after `grace`, which is at least
/// `MIN_TERM_GRACE`. Takes at most `KILL_WAIT` longer than that.
///
/// The slot is cleared only at the end, so a caller that is dropped meanwhile can stop the process again.
async fn terminate_child(name: &str, slot: &mut Option<Child>, grace: Duration) {
    let Some(child) = slot.as_mut() else {
        return;
    };
    if let Some(pid) = child.id() {
        info!("Sending SIGTERM to {} (PID {})", name, pid);
        // SAFETY: plain signal to our own child, which has not been reaped yet.
        unsafe {
            libc::kill(pid as i32, libc::SIGTERM);
        }
    }
    if tokio::time::timeout(grace.max(MIN_TERM_GRACE), child.wait())
        .await
        .is_ok()
    {
        info!("{} exited cleanly", name);
    } else {
        warn!("{} did not exit within timeout, sending SIGKILL", name);
        match tokio::time::timeout(KILL_WAIT, child.kill()).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => warn!("Could not kill {}: {}", name, e),
            // The kernel ends it as soon as it can. Kept in the slot, it would pass for a running service.
            Err(_) => warn!("{} is still not gone after SIGKILL", name),
        }
    }
    *slot = None;
}

impl ProcessManager {
    /// Takes over the user's current connection settings; they apply to services started from now on.
    pub async fn apply_connection(&mut self, cfg: &crate::config::DaemonConfig) {
        let changed = self.config.rclone_remote != cfg.rclone_remote
            || self.config.cloud_provider != cfg.cloud_provider
            || self.config.rclone_root_prefix != cfg.rclone_root_prefix
            || self.config.storage_id != cfg.storage_id;
        if changed {
            self.about_unsupported.store(false, Ordering::Relaxed);
            *self.last_about_attempt.write().await = None;
            *self.cached_quota.write().await = (0, 0);
            self.dates_kept = None;
        }
        self.config.rclone_remote = cfg.rclone_remote.clone();
        self.config.cloud_provider = cfg.cloud_provider.clone();
        self.config.rclone_root_prefix = cfg.rclone_root_prefix.clone();
        self.config.storage_id = cfg.storage_id.clone();
        self.config.vault_identity = crate::vault_identity::VaultIdentity::known(cfg).cloned();
        self.config.vault_name = cfg.vault_name.clone();
        self.config.file_manager_places = cfg.file_manager_places;
        self.config.bwlimit = format_rclone_bwlimit(cfg.upload_limit_kbps, cfg.download_limit_kbps);
    }

    pub fn new(config: ProcessConfig) -> Self {
        let http_timeout = Duration::from_secs(config.optimizations.network.http_timeout_secs);
        let about_timeout = Duration::from_secs(config.optimizations.network.about_timeout_secs);

        let http_client = reqwest::Client::builder()
            .timeout(http_timeout)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        let about_client = reqwest::Client::builder()
            .timeout(about_timeout)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        let service_grace = Duration::from_secs(config.optimizations.process.sigterm_timeout_secs);
        // The token of an earlier run was in a bookmark
        let place = || Place {
            is_token_known: !config.webdav_pass.is_empty(),
            ..Place::default()
        };

        Self {
            cloud_place: place(),
            vault_place: place(),
            config,
            raw_mounts: &RAW_MOUNT,
            repeatable_uploads: BTreeSet::new(),
            settle_task: None,
            stop_limits: StopLimits::new(service_grace),
            rclone_child: None,
            fuse_child: None,
            webdav_child: None,
            vault_webdav_child: None,
            http_client,
            about_client,
            last_about_attempt: Arc::new(tokio::sync::RwLock::new(None)),
            about_unsupported: Arc::new(AtomicBool::new(false)),
            cached_quota: Arc::new(tokio::sync::RwLock::new((0, 0))),
            dates_kept: None,
            core_backoff: RestartBackoff::default(),
            webdav_backoff: RestartBackoff::default(),
            #[cfg(test)]
            cloud_place_cache_override: None,
        }
    }

    async fn refresh_htpasswd_from_kwallet(&mut self) -> std::io::Result<()> {
        let (user, addr, vault_addr) = (
            self.config.webdav_user.clone(),
            self.config.webdav_addr.clone(),
            self.config.vault_webdav_addr.clone(),
        );
        // Can take several seconds if the wallet does not answer
        let saved = tokio::task::spawn_blocking(move || {
            read_kwallet_webdav_password(&user, &addr, &vault_addr)
        });
        if let Some(kw_pass) = saved.await.map_err(std::io::Error::other)? {
            self.config.webdav_pass = kw_pass;
        }
        write_htpasswd_file(
            &self.config.htpasswd_path,
            &self.config.webdav_user,
            &self.config.webdav_pass,
        )
    }

    /// Adds the authenticated remote control server on `addr`.
    fn add_rc_args(&self, cmd: &mut Command, addr: &str) {
        cmd.arg("--rc")
            .arg("--rc-addr")
            .arg(addr)
            .arg("--rc-user")
            .arg(&self.config.rc_user)
            .env("RCLONE_RC_PASS", &self.config.rc_pass);
    }

    /// Provider name shown in the Places panel
    fn provider_title(&self) -> String {
        if crate::config::get_rclone_remote_info(&self.config.rclone_remote).is_some() {
            crate::config::get_provider_name(&self.config.rclone_remote)
        } else {
            crate::config::provider_display_name(&self.config.cloud_provider, None, None)
        }
    }

    fn update_places(&self) {
        if cfg!(test) {
            // Tests must not touch the user's own bookmarks
            return;
        }
        let user = if basic_auth_enabled() {
            self.config.webdav_user.as_str()
        } else {
            ""
        };
        if !self.config.file_manager_places {
            remove_kde_places(
                user,
                &self.config.webdav_addr,
                &self.config.vault_webdav_addr,
            );
            return;
        }
        update_kde_places(
            user,
            &self.config.webdav_addr,
            &self.config.vault_webdav_addr,
            self.cloud_place.url.as_deref(),
            self.vault_place.url.as_deref(),
            &self.provider_title(),
        );
    }

    /// The secret in the paths of the local WebDAV servers, or their password
    pub fn webdav_token(&self) -> &str {
        &self.config.webdav_pass
    }

    /// Waits up to `limit` until our own server answers at a place, and sets its bookmark only then. If another
    /// process has the port, ours is stopped, and a token that this process may have seen is replaced.
    async fn open_place(&mut self, id: PlaceId, limit: Duration) -> Result<(), ProcessError> {
        let (child, place, addr, name) = match id {
            PlaceId::Cloud => (
                &mut self.webdav_child,
                &mut self.cloud_place,
                &self.config.webdav_addr,
                "rclone-webdav",
            ),
            PlaceId::Vault => (
                &mut self.vault_webdav_child,
                &mut self.vault_place,
                &self.config.vault_webdav_addr,
                "vault-webdav",
            ),
        };
        let addr = ensure_localhost_addr(addr);
        let (user, pass) = (&self.config.webdav_user, &self.config.webdav_pass);
        let has_pass = basic_auth_enabled();
        let auth = has_pass.then_some((user.as_str(), pass.as_str()));
        let deadline = tokio::time::Instant::now() + limit;
        let server = loop {
            let server =
                find_place_server(child, &addr, &place.path, auth, &self.http_client).await;
            if server != PlaceServer::Starting || tokio::time::Instant::now() >= deadline {
                break server;
            }
            sleep(Duration::from_millis(100)).await;
        };
        match server {
            PlaceServer::Own => {
                if self.config.file_manager_places {
                    place.url = Some(if has_pass && !user.is_empty() {
                        format!("webdav://{user}@{addr}/")
                    } else {
                        format!("webdav://{addr}/{}/", place.path)
                    });
                    place.is_token_known = true;
                } else {
                    place.url = None;
                }
                self.update_places();
                Ok(())
            }
            PlaceServer::Starting => {
                // `check_places` looks again
                if !limit.is_zero() {
                    warn!("{name} does not answer on {addr} yet");
                }
                Ok(())
            }
            PlaceServer::Foreign => {
                place.url = None;
                let is_token_known = place.is_token_known;
                terminate_child(name, child, MIN_TERM_GRACE).await;
                if is_token_known && !has_pass {
                    self.renew_webdav_token().await;
                }
                self.update_places();
                Err(ProcessError::PlaceNotServed { name, addr })
            }
        }
    }

    /// Replaces the secret path of the local WebDAV servers. They are stopped, and the supervisor starts them again
    /// with the new one.
    async fn renew_webdav_token(&mut self) {
        warn!(
            "Another process may know the secret path of the local WebDAV servers; making a new one"
        );
        self.config.webdav_pass = crate::ipc::generate_random_token();
        let grace = self.stop_limits.service_grace;
        terminate_child("rclone-webdav", &mut self.webdav_child, grace).await;
        terminate_child("vault-webdav", &mut self.vault_webdav_child, grace).await;
        self.cloud_place = Place::default();
        self.vault_place = Place::default();
    }

    /// Removes AkSync's own file manager bookmarks and clears their tracked URLs.
    pub fn clear_places(&mut self) {
        self.cloud_place.url = None;
        self.vault_place.url = None;
        if cfg!(test) {
            return;
        }
        let user = if basic_auth_enabled() {
            self.config.webdav_user.as_str()
        } else {
            ""
        };
        remove_kde_places(
            user,
            &self.config.webdav_addr,
            &self.config.vault_webdav_addr,
        );
    }

    /// Returns true if the cloud drive WebDAV upload cache still has files waiting to be uploaded.
    pub async fn cloud_place_has_waiting_uploads(&self) -> bool {
        #[cfg(test)]
        let cache_dir = self
            .cloud_place_cache_override
            .clone()
            .unwrap_or_else(|| cloud_place_cache_dir(self.config.storage_id.as_deref()));
        #[cfg(not(test))]
        let cache_dir = cloud_place_cache_dir(self.config.storage_id.as_deref());
        let meta_dir = cache_dir.join("vfsMeta");
        let on_disk = tokio::task::spawn_blocking(move || cached_uploads(&meta_dir)).await;
        let disk_waiting = match on_disk {
            Ok(Ok(files)) => !files.is_empty(),
            // Stopping the server too early would leave files behind, so it runs on if this is not known
            Ok(Err(e)) => {
                warn!("Could not inspect cloud drive upload cache: {e}");
                true
            }
            Err(e) => {
                error!("Inspecting cloud drive upload cache failed: {e}");
                true
            }
        };
        if disk_waiting {
            return true;
        }
        if self.webdav_pid().is_some() {
            let rc = RcClient::new(
                &self.config,
                &self.config.webdav_rc_addr,
                self.http_client.clone(),
            );
            if let Ok(count) = rc.unfinished_uploads().await {
                return count > 0;
            }
        }
        false
    }

    /// Aligns the two local WebDAV servers and their bookmarks with `enabled`.
    /// When disabled, any cloud drive server whose upload cache still holds pending uploads
    /// keeps running (without a bookmark) until those uploads finish.
    pub async fn sync_file_manager_places(&mut self, enabled: bool, skip_rclone: bool) {
        self.config.file_manager_places = enabled;
        if enabled {
            if !skip_rclone && self.webdav_pid().is_some() && self.cloud_place.url.is_none() {
                if let Err(e) = self.open_place(PlaceId::Cloud, Duration::ZERO).await {
                    warn!("{}", e);
                }
            }
            return;
        }

        self.clear_places();
        let grace = self.stop_limits.service_grace;
        if self.vault_webdav_child.is_some() {
            terminate_child("vault-webdav", &mut self.vault_webdav_child, grace).await;
        }
        if self.webdav_child.is_some() {
            let has_waiting = !skip_rclone && self.cloud_place_has_waiting_uploads().await;
            if has_waiting {
                info!(
                    "Keeping cloud drive WebDAV server running without a bookmark until cached uploads finish"
                );
            } else {
                terminate_child("rclone-webdav", &mut self.webdav_child, grace).await;
            }
        }
    }

    /// Looks once more at servers that did not answer when they were started.
    pub async fn check_places(&mut self) {
        if !self.config.file_manager_places {
            return;
        }
        for id in [PlaceId::Cloud, PlaceId::Vault] {
            let (child, place) = match id {
                PlaceId::Cloud => (&self.webdav_child, &self.cloud_place),
                PlaceId::Vault => (&self.vault_webdav_child, &self.vault_place),
            };
            if child.is_some() && place.url.is_none() {
                if let Err(e) = self.open_place(id, Duration::ZERO).await {
                    warn!("{}", e);
                }
            }
        }
    }

    /// Asks rclone whether the backend keeps the dates of files. Google Drive always does. Without an answer it is
    /// asked again before the next start.
    async fn find_out_dates(&mut self) {
        if self.dates_kept.is_some() {
            return;
        }
        if is_google_drive_provider(&self.config.cloud_provider, &self.config.rclone_remote) {
            self.dates_kept = Some(true);
            return;
        }
        // Without the vault folder most backends can tell it without a connection
        let remote = format_remote_spec(
            &self.config.rclone_remote,
            self.config.rclone_root_prefix.as_deref(),
            None,
        );
        let answer = Command::new(&self.config.rclone_bin)
            .args(["rc", "--loopback", "operations/fsinfo"])
            .arg(format!("fs={remote}"))
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output();
        let dates = match tokio::time::timeout(BACKEND_ANSWER_LIMIT, answer).await {
            Ok(Ok(output)) if output.status.success() => serde_json::from_slice(&output.stdout)
                .map_err(|e| e.to_string())
                .and_then(|reply| parse_cloud_dates(&reply)),
            Ok(Ok(output)) => Err(String::from_utf8_lossy(&output.stderr).trim().to_string()),
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err("no answer in time".to_string()),
        };
        match dates {
            Ok(dates) => self.dates_kept = Some(dates.kept),
            Err(e) => warn!("Could not find out whether the cloud keeps the dates of files: {e}"),
        }
    }

    /// Tells rclone how long files stay in its cache after their last use. If the backend keeps no dates, or if that
    /// is not known, only for a moment (see `UNDATED_CACHE_AGE`).
    fn add_cache_age_args(&self, cmd: &mut Command) {
        let is_short = self.dates_kept != Some(true);
        let age = if is_short {
            UNDATED_CACHE_AGE
        } else {
            &self.config.optimizations.vfs.cache_max_age
        };
        cmd.arg("--vfs-cache-max-age").arg(age);
        if is_short {
            cmd.arg("--vfs-cache-poll-interval").arg(UNDATED_CACHE_AGE);
        }
    }

    /// Spawns rclone WebDAV server providing flat network access to Google Drive for Dolphin
    pub async fn spawn_webdav(&mut self) -> Result<u32, ProcessError> {
        stop_stale_processes(&self.config.webdav_addr).await;
        stop_stale_processes(&self.config.webdav_rc_addr).await;
        self.find_out_dates().await;

        let has_pass = basic_auth_enabled();
        if has_pass {
            self.refresh_htpasswd_from_kwallet().await?;
        }

        let remote_spec = format_remote_spec(
            &self.config.rclone_remote,
            self.config.rclone_root_prefix.as_deref(),
            None,
        );

        // Start WebDAV server on 127.0.0.1:8765
        let bind_addr = ensure_localhost_addr(&self.config.webdav_addr);
        info!(
            "Spawning rclone serve webdav for remote '{}' on {}",
            remote_spec, bind_addr
        );

        let webdav_cache = cloud_place_cache_dir(self.config.storage_id.as_deref());
        if self.config.webdav_pass.trim().is_empty() {
            use rand::Rng;
            self.config.webdav_pass = rand::thread_rng()
                .sample_iter(&rand::distributions::Alphanumeric)
                .take(32)
                .map(char::from)
                .collect();
        }
        let secret_subpath = format!("aksync_{}", self.config.webdav_pass.trim());
        let mut cmd = Command::new(&self.config.rclone_bin);
        cmd.env("RCLONE_BASEURL", &secret_subpath)
            .arg("serve")
            .arg("webdav")
            .arg(&remote_spec)
            .arg("--addr")
            .arg(&bind_addr)
            .arg("--cache-dir")
            .arg(&webdav_cache);

        if has_pass {
            cmd.arg("--htpasswd")
                .arg(&self.config.htpasswd_path)
                .arg("--realm")
                .arg("MyCloud");
        }

        cmd.arg("--vfs-cache-mode")
            .arg(&self.config.optimizations.vfs.cache_mode)
            .arg("--vfs-write-back")
            .arg("1s")
            .arg("--vfs-cache-max-size")
            .arg(&self.config.optimizations.vfs.cache_max_size)
            .arg("--vfs-read-chunk-size")
            .arg(&self.config.optimizations.vfs.read_chunk_size)
            .arg("--vfs-read-chunk-size-limit")
            .arg(&self.config.optimizations.vfs.read_chunk_size_limit)
            .arg("--dir-cache-time")
            .arg(&self.config.optimizations.cache.dir_cache_time)
            .arg("--poll-interval")
            .arg(&self.config.optimizations.cache.poll_interval);
        self.add_cache_age_args(&mut cmd);

        if is_google_drive_provider(&self.config.cloud_provider, &self.config.rclone_remote) {
            cmd.arg("--drive-pacer-min-sleep")
                .arg(&self.config.optimizations.network.drive_pacer_min_sleep)
                .arg("--drive-pacer-burst")
                .arg(
                    self.config
                        .optimizations
                        .network
                        .drive_pacer_burst
                        .to_string(),
                );
        }

        cmd.arg("--timeout")
            .arg(&self.config.optimizations.network.timeout)
            .arg("--contimeout")
            .arg(&self.config.optimizations.network.contimeout)
            .arg("--low-level-retries")
            .arg(
                self.config
                    .optimizations
                    .network
                    .low_level_retries
                    .to_string(),
            )
            .arg("--retries")
            .arg(self.config.optimizations.network.retries.to_string())
            .arg("--retries-sleep")
            .arg("2s");

        if self.config.optimizations.network.no_checksum {
            cmd.arg("--no-checksum");
        }

        if !self.config.bwlimit.is_empty() && self.config.bwlimit != "off" {
            cmd.arg("--bwlimit").arg(&self.config.bwlimit);
        }

        self.add_rc_args(&mut cmd, &self.config.webdav_rc_addr);
        cmd.stdout(Stdio::inherit()).stderr(Stdio::inherit());

        let mut child = cmd.spawn().map_err(|e| ProcessError::SpawnFailed {
            name: "rclone-webdav",
            source: e,
        })?;

        let pid = child.id().unwrap_or(0);
        info!("rclone serve webdav spawned with PID {}", pid);

        if let Ok(Some(status)) = child.try_wait() {
            warn!(
                "rclone serve webdav exited prematurely with status: {}",
                status
            );
        }

        self.webdav_child = Some(child);
        self.cloud_place.url = None;
        self.cloud_place.path = secret_subpath;
        self.open_place(PlaceId::Cloud, PLACE_START_LIMIT).await?;

        Ok(pid)
    }

    /// To be told before `start_services`, see `drop_repeatable_uploads`
    pub fn set_repeatable_uploads(&mut self, uploads: BTreeSet<String>) {
        self.repeatable_uploads = uploads;
    }

    /// rclone must not be running.
    async fn empty_cache_of_last_run(&self) {
        let vault = self.config.target_mount_path.clone();
        let dropped =
            tokio::task::spawn_blocking(move || drop_uploaded_files_of_last_run(&vault)).await;
        if let Err(e) = dropped.map_err(std::io::Error::other).flatten() {
            warn!("Could not empty the cache of the vault: {e}");
        }
    }

    /// Lets the next start know which cache has to be emptied if this rclone does not end as it should.
    async fn record_open_cache(&self, mount: &RawMount) {
        let Some(dir) = mount.cached_files().await else {
            return;
        };
        let mark = open_cache_path(&self.config.target_mount_path);
        if let Err(e) = write_file_atomic_0600(&mark, &dir.to_string_lossy()) {
            warn!("Could not record the cache of the vault: {e}");
        }
    }

    async fn shorten_upload_check(&mut self) {
        // Only once: what is known about the files gets old
        let uploads = std::mem::take(&mut self.repeatable_uploads);
        // Simple WebDAV servers keep the first part of an upload that was cut off, and rclone does not hide it there. Only
        // the upload in its cache repairs that; the sync would take the part for a version of another computer. These
        // servers keep no dates.
        if self.dates_kept != Some(true) {
            return;
        }
        let Some(cache_dir) = self
            .config
            .vault_cache_dir()
            .filter(|_| !uploads.is_empty())
        else {
            return;
        };
        let dropped =
            tokio::task::spawn_blocking(move || drop_repeatable_uploads(&cache_dir, &uploads));
        match dropped.await {
            Ok(Ok(0)) => {}
            Ok(Ok(count)) => info!(
                "{count} waiting uploads are taken from their synced folders again, so that the vault opens sooner"
            ),
            Ok(Err(e)) => warn!("Could not shorten the check of the waiting uploads: {e}"),
            Err(e) => error!("Shortening the check of the waiting uploads has failed: {e}"),
        }
    }

    /// Spawns rclone subprocess mounting the device-specific vault folder
    pub async fn spawn_rclone(&mut self) -> Result<u32, ProcessError> {
        // Before anything else, so that nobody can take the state of the old mount for that of the new one
        self.raw_mounts
            .replace(RawMount::new(&self.config, self.http_client.clone()));
        self.stop_settling();
        check_rclone_version(&self.config.rclone_bin)
            .await
            .map_err(ProcessError::RcloneTooOld)?;
        stop_stale_processes(&self.config.rc_addr).await;
        self.empty_cache_of_last_run().await;
        self.find_out_dates().await;

        let vault_remote = self.config.vault_remote();

        info!(
            "Ensuring remote vault folder '{}' exists via rclone mkdir...",
            vault_remote
        );
        // Bounded, because the vault can also be mounted (from the cache) while the cloud is unreachable
        let mkdir = Command::new(&self.config.rclone_bin)
            .args(["mkdir", "--retries", "1"])
            .arg(&vault_remote)
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output();
        if tokio::time::timeout(Duration::from_secs(20), mkdir)
            .await
            .is_err()
        {
            warn!("rclone mkdir for '{}' timed out", vault_remote);
        }

        info!(
            "Spawning rclone mount subprocess for device vault '{}' to {:?}",
            vault_remote, self.config.raw_mount_path
        );

        self.shorten_upload_check().await;

        // Lazily unmount any previous dangling mount before starting
        unmount_path_lazy(&self.config.raw_mount_path);
        if let Some(parent) = self.config.raw_mount_path.parent() {
            unmount_path_lazy(&parent.join("raw_mount"));
            unmount_path_lazy(&parent.join("raw_vault"));
        }
        if let Ok(home) = std::env::var("HOME") {
            let old_cache = PathBuf::from(home).join(".cache/mycloud");
            unmount_path_lazy(&old_cache.join("raw_mount"));
            unmount_path_lazy(&old_cache.join("raw_vault"));
        }

        prepare_empty_mountpoint(&self.config.raw_mount_path)?;

        let mut cmd = Command::new(&self.config.rclone_bin);
        cmd.arg("mount")
            .arg(&vault_remote)
            .arg(&self.config.raw_mount_path)
            .arg("--vfs-cache-mode")
            .arg(&self.config.optimizations.vfs.cache_mode)
            .arg("--vfs-write-back")
            .arg("1s")
            .arg("--vfs-cache-max-size")
            .arg(&self.config.optimizations.vfs.cache_max_size)
            .arg("--vfs-read-chunk-size")
            .arg(&self.config.optimizations.vfs.read_chunk_size)
            .arg("--vfs-read-chunk-size-limit")
            .arg(&self.config.optimizations.vfs.read_chunk_size_limit)
            .arg("--dir-cache-time")
            .arg(&self.config.optimizations.cache.dir_cache_time)
            .arg("--attr-timeout")
            .arg(&self.config.optimizations.cache.attr_timeout)
            .arg("--poll-interval")
            .arg(&self.config.optimizations.cache.poll_interval);
        self.add_cache_age_args(&mut cmd);

        // Otherwise files stay in the cache for an hour after their upload, even if the disk gets full. Twice the
        // reserve, so that rclone makes room before the daemon stops copying.
        let cache_dir = self.config.vault_cache_dir();
        if let Some(dir) = cache_dir
            .as_ref()
            .filter(|_| self.config.storage_id.is_some())
        {
            cmd.arg("--cache-dir").arg(dir);
        }
        let space = cache_dir.map(|dir| FileSystemSpace::of(&dir));
        if let Some(Ok(space)) = space {
            cmd.arg("--vfs-cache-min-free-space")
                .arg(format!("{}B", space.reserve().saturating_mul(2)));
        }

        if is_google_drive_provider(&self.config.cloud_provider, &self.config.rclone_remote) {
            cmd.arg("--drive-pacer-min-sleep")
                .arg(&self.config.optimizations.network.drive_pacer_min_sleep)
                .arg("--drive-pacer-burst")
                .arg(
                    self.config
                        .optimizations
                        .network
                        .drive_pacer_burst
                        .to_string(),
                );
        }

        cmd.arg("--timeout")
            .arg(&self.config.optimizations.network.timeout)
            .arg("--contimeout")
            .arg(&self.config.optimizations.network.contimeout)
            .arg("--low-level-retries")
            .arg(
                self.config
                    .optimizations
                    .network
                    .low_level_retries
                    .to_string(),
            )
            .arg("--retries")
            .arg(self.config.optimizations.network.retries.to_string())
            .arg("--retries-sleep")
            .arg("2s")
            .arg("--vfs-read-ahead")
            .arg(&self.config.optimizations.vfs.read_ahead)
            .arg("--buffer-size")
            .arg(&self.config.optimizations.vfs.buffer_size);

        if self.config.optimizations.network.no_checksum {
            cmd.arg("--no-checksum");
        }

        if !self.config.bwlimit.is_empty() && self.config.bwlimit != "off" {
            cmd.arg("--bwlimit").arg(&self.config.bwlimit);
        }

        self.add_rc_args(&mut cmd, &self.config.rc_addr);
        // For `RawMount::cloud_content`. Asks for the same password as every other command.
        cmd.arg("--rc-serve");
        cmd.arg("--log-level")
            .arg("NOTICE")
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());

        let child = cmd.spawn().map_err(|e| ProcessError::SpawnFailed {
            name: "rclone",
            source: e,
        })?;

        let pid = child.id().unwrap_or(0);
        info!("rclone vault mount spawned successfully with PID {}", pid);
        self.rclone_child = Some(child);

        Ok(pid)
    }

    fn ready_timing(&self) -> (Duration, Duration) {
        let network = &self.config.optimizations.network;
        (
            Duration::from_secs(network.rc_ready_timeout_secs),
            Duration::from_millis(network.rc_ready_retry_ms),
        )
    }

    /// Starts every service that is not running: cloud WebDAV, the rclone mount, mycloud-fuse on top of
    /// it, and the vault WebDAV. Only a failing mount is an error; the vault works without WebDAV.
    ///
    /// Dropping the future is safe: started processes are already tracked for `terminate_all`.
    pub async fn start_services(
        &mut self,
        key: &[u8; 32],
        skip_rclone: bool,
    ) -> Result<(), ProcessError> {
        if !skip_rclone {
            let want_cloud =
                self.config.file_manager_places || self.cloud_place_has_waiting_uploads().await;
            if want_cloud && self.webdav_pid().is_none() {
                if let Err(e) = self.spawn_webdav().await {
                    warn!("Failed to spawn rclone WebDAV: {}", e);
                }
            }
            if self.rclone_pid().is_none() {
                // A vault left over from the previous rclone would keep using its dead mount
                self.stop_vault(tokio::time::Instant::now() + self.stop_limits.total)
                    .await;
                self.spawn_rclone().await?;
                if let Err(e) = self.wait_rclone_ready().await {
                    self.stop_rclone(self.stop_limits.rclone_grace).await;
                    return Err(e);
                }
                // Before mycloud-fuse: files read while their upload is pending would stay empty afterwards
                if let Some(mount) = self.raw_mounts.current() {
                    mount.ready.store(true, Ordering::SeqCst);
                    self.record_open_cache(&mount).await;
                    mount.settle_on_start(LEFTOVER_UPLOADS_WAIT).await;
                    if !mount.is_settled() {
                        self.settle_task = Some(tokio::spawn(async move {
                            mount
                                .settle_in_background(LEFTOVER_UPLOADS_BACKGROUND_POLL)
                                .await;
                        }));
                    }
                }
            }
        }
        if self.fuse_pid().is_none() {
            if let (Some(mount), Some(identity), false) = (
                self.raw_mounts.current(),
                &self.config.vault_identity,
                skip_rclone,
            ) {
                // Without it mycloud-fuse makes a new identity in an empty folder, or fails for good in another one
                identity
                    .restore_if_missing(&mount, &self.config.raw_mount_path, key)
                    .await?;
            }
            self.spawn_fuse(key).await?;
        } else if self.config.file_manager_places && self.vault_webdav_pid().is_none() {
            if let Err(e) = self.spawn_vault_webdav().await {
                warn!("Failed to spawn Vault WebDAV server: {}", e);
            }
        }
        Ok(())
    }

    /// Counts the files again and again that rclone still has to upload, for the status. Never ends.
    async fn follow_leftover_files(
        mount: Option<Arc<RawMount>>,
        notes_dir: Option<PathBuf>,
        total: u64,
    ) {
        let (Some(mount), Some(notes_dir), true) = (mount, notes_dir, total > 0) else {
            return std::future::pending().await;
        };
        let start = tokio::time::Instant::now();
        mount.set_opening(OpeningProgress::new(total, total, Duration::ZERO));
        let mut pause = recount_pause(Duration::ZERO);
        loop {
            sleep(pause).await;
            let count_start = tokio::time::Instant::now();
            if let Some(left) = count_cached_uploads(notes_dir.clone()).await {
                mount.set_opening(OpeningProgress::new(total, left, start.elapsed()));
            }
            pause = recount_pause(count_start.elapsed());
        }
    }

    /// Waits until the raw mount is in the kernel mount table and rclone answers on its RC API.
    async fn wait_rclone_ready(&mut self) -> Result<(), ProcessError> {
        let (timeout, retry_interval) = self.ready_timing();
        let notes_dir = self.config.vault_cache_dir().map(|dir| dir.join("vfsMeta"));
        let leftover_files = match &notes_dir {
            Some(dir) => count_cached_uploads(dir.clone()).await.unwrap_or(0),
            None => 0,
        };
        if leftover_files > 0 {
            info!(
                "rclone checks {leftover_files} files that wait for their upload before it mounts"
            );
        }
        let timeout = mount_time_limit(timeout, leftover_files);
        let counting =
            Self::follow_leftover_files(self.raw_mounts.current(), notes_dir, leftover_files);
        let mounting = wait_for_mount(
            "rclone",
            &mut self.rclone_child,
            &self.config.raw_mount_path,
            "fuse",
            timeout,
            retry_interval,
        );
        tokio::select! {
            mounted = mounting => mounted?,
            () = counting => {}
        }
        // rclone starts the RC server before it mounts, so this does not take long
        self.wait_rclone_rc_ready(Duration::from_secs(10)).await
    }

    /// Performs HTTP readiness checks against the rclone Remote Control (RC) API
    async fn wait_rclone_rc_ready(&self, timeout: Duration) -> Result<(), ProcessError> {
        let url = format!("http://{}/core/version", self.config.rc_addr);
        info!(
            "Awaiting rclone RC API readiness at {} (timeout: {:?})",
            url, timeout
        );

        let start = tokio::time::Instant::now();
        let retry_interval =
            Duration::from_millis(self.config.optimizations.network.rc_ready_retry_ms);

        while start.elapsed() < timeout {
            match self
                .http_client
                .post(&url)
                .basic_auth(&self.config.rc_user, Some(&self.config.rc_pass))
                .json(&serde_json::json!({}))
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    info!("rclone RC API responded successfully with HTTP 200 OK");
                    return Ok(());
                }
                Ok(resp) => {
                    warn!(
                        "rclone RC API returned non-success status: {}",
                        resp.status()
                    );
                }
                Err(_) => {
                    // Process may still be initializing socket
                }
            }
            sleep(retry_interval).await;
        }

        Err(ProcessError::RcReadinessTimeout(timeout))
    }

    /// Queries cloud storage quota and live transfer stats via rclone RC API
    pub async fn query_rclone_stats(&self) -> RcloneStats {
        let mut stats = RcloneStats::default();

        let remote_spec = format_remote_spec(
            &self.config.rclone_remote,
            self.config.rclone_root_prefix.as_deref(),
            None,
        );

        // 1. Quota from operations/about: cached, refreshed at most every about_refresh_interval_secs.
        // Google Drive about calls are network-bound and take several seconds.
        // We fetch quota in a non-blocking background task so 1-second transfer ticks never freeze.
        let about_refresh_interval = Duration::from_secs(
            self.config
                .optimizations
                .network
                .about_refresh_interval_secs,
        );
        let should_refresh = if self.about_unsupported.load(Ordering::Relaxed) {
            false
        } else {
            let mut last_attempt = self.last_about_attempt.write().await;
            let due = match *last_attempt {
                Some(inst) => inst.elapsed() >= about_refresh_interval,
                None => true,
            };
            if due {
                *last_attempt = Some(tokio::time::Instant::now());
            }
            due
        };

        if should_refresh {
            let rc_addr = self.config.rc_addr.clone();
            let rc_user = self.config.rc_user.clone();
            let rc_pass = self.config.rc_pass.clone();
            let rclone_bin = self.config.rclone_bin.clone();
            let remote_spec_clone = remote_spec.clone();
            let cloud_provider_clone = self.config.cloud_provider.clone();
            let about_client = self.about_client.clone();
            let cached_quota = Arc::clone(&self.cached_quota);
            let last_about_attempt = Arc::clone(&self.last_about_attempt);
            let about_unsupported = Arc::clone(&self.about_unsupported);

            tokio::spawn(async move {
                let is_unsupported_msg = |msg: &str| -> bool {
                    let lower = msg.to_ascii_lowercase();
                    lower.contains("doesn't support about")
                        || lower.contains("not supported")
                        || lower.contains("unsupported")
                        || lower.contains("not implemented")
                };

                info!(
                    "Querying cloud storage quota for '{}' via RC API...",
                    remote_spec_clone
                );
                let about_url = format!("http://{}/operations/about", rc_addr);
                let mut fetched = None;
                let mut unsupported = false;

                // Primary attempt: RC operations/about
                match about_client
                    .post(&about_url)
                    .basic_auth(&rc_user, Some(&rc_pass))
                    .json(&serde_json::json!({ "fs": remote_spec_clone }))
                    .send()
                    .await
                {
                    Ok(resp) if resp.status().is_success() => {
                        match resp.json::<RcloneAboutResponse>().await {
                            Ok(about_data) => {
                                let total = about_data.total.unwrap_or(0);
                                let used = about_data.used.unwrap_or(0);
                                if total > 0 {
                                    fetched = Some((used, total));
                                } else if cloud_provider_clone.eq_ignore_ascii_case("s3") {
                                    unsupported = true;
                                }
                            }
                            Err(e) => warn!("Failed to parse rclone about JSON response: {}", e),
                        }
                    }
                    Ok(resp) => {
                        let status = resp.status();
                        let body = resp.text().await.unwrap_or_default();
                        if is_unsupported_msg(&body) {
                            unsupported = true;
                        } else {
                            warn!(
                                "rclone operations/about returned HTTP non-success status: {}",
                                status
                            );
                        }
                    }
                    Err(e) => {
                        warn!("rclone operations/about HTTP request failed: {}", e);
                    }
                }

                // Resilient fallback: CLI `rclone about <remote> --json`
                if fetched.is_none() && !unsupported && rclone_bin != "true" {
                    info!(
                        "Falling back to CLI 'rclone about' for '{}'...",
                        remote_spec_clone
                    );
                    let mut cli_cmd = Command::new(&rclone_bin);
                    cli_cmd
                        .arg("about")
                        .arg(&remote_spec_clone)
                        .arg("--json")
                        .kill_on_drop(true);
                    match tokio::time::timeout(Duration::from_secs(15), cli_cmd.output()).await {
                        Ok(Ok(output)) if output.status.success() => {
                            match serde_json::from_slice::<RcloneAboutResponse>(&output.stdout) {
                                Ok(about_data) => {
                                    let total = about_data.total.unwrap_or(0);
                                    let used = about_data.used.unwrap_or(0);
                                    if total > 0 {
                                        fetched = Some((used, total));
                                    } else {
                                        unsupported = true;
                                    }
                                }
                                Err(e) => warn!("Failed to parse CLI rclone about JSON: {}", e),
                            }
                        }
                        Ok(Ok(output)) => {
                            let stderr = String::from_utf8_lossy(&output.stderr);
                            if is_unsupported_msg(&stderr) {
                                unsupported = true;
                            } else {
                                warn!(
                                    "CLI rclone about exited with non-zero code: {:?}",
                                    output.status.code()
                                );
                            }
                        }
                        Ok(Err(e)) => {
                            warn!("Failed to execute CLI rclone about fallback: {}", e);
                        }
                        Err(_) => {
                            warn!("CLI rclone about timed out for '{}'", remote_spec_clone);
                        }
                    }
                }

                if let Some((used, total)) = fetched {
                    info!(
                        "Cloud storage quota fetched successfully: used={} bytes, total={} bytes",
                        used, total
                    );
                    *cached_quota.write().await = (used, total);
                } else if unsupported {
                    info!(
                        "Cloud provider for '{}' does not report storage quota via rclone about; skipping repeated quota retries",
                        remote_spec_clone
                    );
                    about_unsupported.store(true, Ordering::Relaxed);
                } else {
                    warn!("Failed to fetch cloud storage quota; scheduling retry in 30s");
                    let mut attempt = last_about_attempt.write().await;
                    let backoff_step =
                        about_refresh_interval.saturating_sub(Duration::from_secs(30));
                    *attempt = Some(
                        tokio::time::Instant::now()
                            .checked_sub(backoff_step)
                            .unwrap_or_else(tokio::time::Instant::now),
                    );
                }
            });
        }

        let (cached_used, cached_total) = *self.cached_quota.read().await;
        stats.storage_used = cached_used;
        stats.storage_total = cached_total;

        // 2. Fetch live speed from core/stats
        let stats_url = format!("http://{}/core/stats", self.config.rc_addr);
        if let Ok(resp) = self
            .http_client
            .post(&stats_url)
            .basic_auth(&self.config.rc_user, Some(&self.config.rc_pass))
            .json(&serde_json::json!({}))
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(core_data) = resp.json::<RcloneCoreStatsResponse>().await {
                    (stats.upload_speed, stats.download_speed) = core_data.speeds();
                }
            }
        }

        stats
    }

    /// Spawns the mycloud-fuse encryption layer, passing 32-byte key via stdin pipe
    pub async fn spawn_fuse(&mut self, key: &[u8; 32]) -> Result<u32, ProcessError> {
        info!(
            "Spawning mycloud-fuse binary {:?} for target {:?} using stdin key pipe",
            self.config.fuse_bin, self.config.target_mount_path
        );

        // Lazily unmount any previous dangling mount before starting
        unmount_path_lazy(&self.config.target_mount_path);

        prepare_empty_mountpoint(&self.config.target_mount_path)?;

        let mut cmd = Command::new(&self.config.fuse_bin);
        cmd.arg("--raw-path")
            .arg(&self.config.raw_mount_path)
            .arg("--mount-path")
            .arg(&self.config.target_mount_path)
            .arg("--key-stdin")
            .arg("--notices-path")
            .arg(crate::cloud_notices::notices_dir(
                &self.config.target_mount_path,
            ));
        if let Some(mount) = self.raw_mounts.current() {
            if let Some(cache) = mount.cached_files().await {
                if let Some(notes) = self.config.vault_cache_dir().and_then(|dir| {
                    let below = cache.strip_prefix(dir.join("vfs")).ok()?;
                    Some(dir.join("vfsMeta").join(below))
                }) {
                    cmd.arg("--raw-cache-notes-path").arg(notes);
                }
                cmd.arg("--raw-cache-path").arg(cache);
            }
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());

        let child = cmd.spawn().map_err(|e| ProcessError::SpawnFailed {
            name: "mycloud-fuse",
            source: e,
        })?;
        let pid = child.id().unwrap_or(0);
        // Tracked before the first await, where a lock or shutdown can interrupt this function
        let stdin = self.fuse_child.insert(child).stdin.take();

        // Write 32-byte key to child stdin and close pipe
        if let Some(mut stdin) = stdin {
            use tokio::io::AsyncWriteExt;
            let written = async {
                stdin.write_all(key).await?;
                stdin.flush().await
            };
            if let Err(e) = written.await {
                drop(stdin);
                self.discard_fuse().await;
                return Err(ProcessError::Io(e));
            }
        }
        info!("mycloud-fuse spawned successfully with PID {}", pid);

        // Wait for target mount to be ready before Vault WebDAV and freeze prevention (1.4)
        let (mount_timeout, retry_interval) = self.ready_timing();
        if let Err(e) = wait_for_mount(
            "mycloud-fuse",
            &mut self.fuse_child,
            &self.config.target_mount_path,
            "fuse",
            mount_timeout,
            retry_interval,
        )
        .await
        {
            self.discard_fuse().await;
            return Err(e);
        }

        if self.config.optimizations.features.enable_freeze_prevention {
            // Talks to the cloud, so it must not hold up the daemon
            let vault = self.config.target_mount_path.clone();
            tokio::task::spawn_blocking(move || {
                remove_unreadable_folder_rules(&vault);
                apply_folder_freeze_prevention_rules(&vault);
                apply_folder_freeze_prevention_rules(&vault.join("home"));
            });
        }

        if self.config.file_manager_places {
            if let Err(e) = self.spawn_vault_webdav().await {
                warn!("Failed to spawn Vault WebDAV server: {}", e);
            }
        }

        Ok(pid)
    }

    /// Ends a mycloud-fuse that could not mount, so that the supervisor sees a missing service and retries
    async fn discard_fuse(&mut self) {
        terminate_child("mycloud-fuse", &mut self.fuse_child, MIN_TERM_GRACE).await;
    }

    /// Spawns the rclone WebDAV server that shows the decrypted vault under Remote in Dolphin
    pub async fn spawn_vault_webdav(&mut self) -> Result<u32, ProcessError> {
        stop_stale_processes(&self.config.vault_webdav_addr).await;

        let has_pass = basic_auth_enabled();
        if has_pass {
            self.refresh_htpasswd_from_kwallet().await?;
        }
        let vault_bind_addr = ensure_localhost_addr(&self.config.vault_webdav_addr);
        let vault_cache = expand_cache_dir("rclone_webdav_vault");
        if self.config.webdav_pass.trim().is_empty() {
            use rand::Rng;
            self.config.webdav_pass = rand::thread_rng()
                .sample_iter(&rand::distributions::Alphanumeric)
                .take(32)
                .map(char::from)
                .collect();
        }
        let secret_subpath = format!("aksync_{}", self.config.webdav_pass.trim());

        let mut wcmd = Command::new(&self.config.rclone_bin);
        wcmd.env("RCLONE_BASEURL", &secret_subpath)
            .arg("serve")
            .arg("webdav")
            .arg(&self.config.target_mount_path)
            .arg("--addr")
            .arg(&vault_bind_addr)
            .arg("--cache-dir")
            .arg(&vault_cache);

        if has_pass {
            wcmd.arg("--htpasswd")
                .arg(&self.config.htpasswd_path)
                .arg("--realm")
                .arg("MyCloud Vault");
        }

        wcmd.arg("--vfs-cache-mode")
            .arg("off")
            .arg("--dir-cache-time")
            .arg("5s");

        if self.config.optimizations.network.no_checksum {
            wcmd.arg("--no-checksum");
        }

        wcmd.stdout(Stdio::inherit()).stderr(Stdio::inherit());

        let mut child = wcmd.spawn().map_err(|e| ProcessError::SpawnFailed {
            name: "vault-webdav",
            source: e,
        })?;
        let pid = child.id().unwrap_or(0);
        info!(
            "Vault WebDAV server spawned with PID {} on {}",
            pid, vault_bind_addr
        );

        if let Ok(Some(status)) = child.try_wait() {
            warn!("vault-webdav exited prematurely with status: {}", status);
        }

        self.vault_webdav_child = Some(child);
        self.vault_place.url = None;
        self.vault_place.path = secret_subpath;
        self.open_place(PlaceId::Vault, PLACE_START_LIMIT).await?;
        Ok(pid)
    }

    /// Clears the slots of child processes that have exited
    pub fn reap_exited(&mut self) {
        for (name, child) in [
            ("rclone", &mut self.rclone_child),
            ("mycloud-fuse", &mut self.fuse_child),
            ("rclone-webdav", &mut self.webdav_child),
            ("vault-webdav", &mut self.vault_webdav_child),
        ] {
            if has_exited(child) {
                warn!("{} exited unexpectedly", name);
                *child = None;
            }
        }
        let mut is_place_gone = false;
        for (child, place) in [
            (&self.webdav_child, &mut self.cloud_place),
            (&self.vault_webdav_child, &mut self.vault_place),
        ] {
            is_place_gone |= child.is_none() && place.url.take().is_some();
        }
        if is_place_gone {
            self.update_places();
        }
    }

    /// Returns the part of the vault itself that is not running, if any
    pub fn missing_core_service(&self, skip_rclone: bool) -> Option<&'static str> {
        if !skip_rclone && self.rclone_pid().is_none() {
            Some("rclone")
        } else if self.fuse_pid().is_none() {
            Some("mycloud-fuse")
        } else {
            None
        }
    }

    /// Returns whether the file manager WebDAV places are enabled.
    pub fn file_manager_places_enabled(&self) -> bool {
        self.config.file_manager_places
    }

    /// Returns the WebDAV server that is not running, if any
    pub fn missing_webdav(&self, skip_rclone: bool) -> Option<&'static str> {
        if !self.config.file_manager_places {
            return None;
        }
        if !skip_rclone && self.webdav_pid().is_none() {
            Some("rclone-webdav")
        } else if self.vault_webdav_pid().is_none() {
            Some("vault-webdav")
        } else {
            None
        }
    }

    /// Returns true if any child process is still tracked
    pub fn has_children(&self) -> bool {
        self.rclone_child.is_some()
            || self.fuse_child.is_some()
            || self.webdav_child.is_some()
            || self.vault_webdav_child.is_some()
    }

    /// Returns the active rclone PID if running
    pub fn rclone_pid(&self) -> Option<u32> {
        self.rclone_child.as_ref().and_then(|c| c.id())
    }

    /// Returns the active mycloud-fuse PID if running
    pub fn fuse_pid(&self) -> Option<u32> {
        self.fuse_child.as_ref().and_then(|c| c.id())
    }

    /// Returns the active WebDAV PID if running
    pub fn webdav_pid(&self) -> Option<u32> {
        self.webdav_child.as_ref().and_then(|c| c.id())
    }

    /// Returns the active Vault WebDAV PID if running
    pub fn vault_webdav_pid(&self) -> Option<u32> {
        self.vault_webdav_child.as_ref().and_then(|c| c.id())
    }

    /// Stops the decrypted vault: its WebDAV server, then mycloud-fuse
    async fn stop_vault(&mut self, deadline: tokio::time::Instant) {
        let grace = self.service_grace(deadline);
        terminate_child("vault-webdav", &mut self.vault_webdav_child, grace).await;
        let grace = self.service_grace(deadline);
        terminate_child("mycloud-fuse", &mut self.fuse_child, grace).await;
        unmount_path_lazy(&self.config.target_mount_path);
    }

    /// Time a service gets to exit after SIGTERM, shortened to what is left until `deadline`
    fn service_grace(&self, deadline: tokio::time::Instant) -> Duration {
        self.stop_limits
            .service_grace
            .min(deadline.saturating_duration_since(tokio::time::Instant::now()))
    }

    /// Ends the wait for the leftover uploads of an rclone mount that is going away
    fn stop_settling(&mut self) {
        if let Some(task) = self.settle_task.take() {
            task.abort();
        }
    }

    /// Stops the raw cloud mount
    async fn stop_rclone(&mut self, grace: Duration) {
        self.stop_settling();
        terminate_child("rclone", &mut self.rclone_child, grace).await;
        unmount_path_lazy(&self.config.raw_mount_path);
    }

    /// Lets the rclone mount and the WebDAV server of the cloud drive finish their uploads until `limit`, or until
    /// `cut_short` completes. Does not wait for one of them that exits.
    async fn finish_uploads(
        &mut self,
        limit: tokio::time::Instant,
        cut_short: impl std::future::Future<Output = ()>,
    ) {
        let poll = self.stop_limits.upload_poll;
        let wait = async |rc: &RcClient, child: &mut Child| {
            let ended = async {
                // Either way there is nothing to wait for
                let _ = child.wait().await;
                warn!("rclone exited while its uploads were awaited");
            };
            rc.wait_for_uploads(limit, poll, ended).await;
        };
        let mount = self.raw_mounts.current();
        let cloud_place = RcClient::new(
            &self.config,
            &self.config.webdav_rc_addr,
            self.http_client.clone(),
        );
        let (rclone_child, webdav_child) = (&mut self.rclone_child, &mut self.webdav_child);
        let vault_uploads = async {
            if let (Some(child), Some(mount)) = (rclone_child.as_mut(), &mount) {
                wait(&mount.rc, child).await;
            }
        };
        let cloud_place_uploads = async {
            if let Some(child) = webdav_child.as_mut() {
                wait(&cloud_place, child).await;
            }
        };
        tokio::select! {
            biased;
            () = cut_short => info!("Unfinished uploads continue at the next start"),
            _ = async { tokio::join!(vault_uploads, cloud_place_uploads) } => {}
        }
    }

    /// Returns true if rclone runs and has nothing left to upload.
    pub async fn has_empty_upload_queue(&self) -> bool {
        match self.raw_mounts.current() {
            Some(mount) => mount
                .unfinished_files()
                .await
                .is_ok_and(|files| files.is_empty()),
            None => false,
        }
    }

    /// Records which uploads have reached the cloud, as long as rclone can still be asked. The next start then
    /// knows that a missing or another version comes from another computer.
    async fn confirm_last_uploads(&self, limit: tokio::time::Instant) {
        if self.rclone_child.is_none() {
            return;
        }
        if let Some(mount) = self.raw_mounts.current() {
            let vault = &self.config.target_mount_path;
            crate::home_sync::confirm_uploads_before_stop(&mount, vault, limit).await;
        }
    }

    /// Stops all services and cleans up the mount points. The decrypted vault goes first; then the rclone
    /// mount, which only holds ciphertext, and the WebDAV server of the cloud drive may finish their uploads.
    ///
    /// Everything is over within `STOP_LIMIT` after `requested_at`: whatever takes long shortens the waits
    /// that follow it. `cut_short` ends the wait for uploads. `vault_stopped` is called before that wait with
    /// the PID of the rclone mount.
    pub async fn terminate_all(
        &mut self,
        requested_at: tokio::time::Instant,
        cut_short: impl std::future::Future<Output = ()>,
        vault_stopped: impl AsyncFnOnce(Option<u32>),
    ) {
        info!("Initiating graceful termination of child processes");
        let limits = self.stop_limits;
        let rclone_deadline = requested_at + (limits.total - limits.cleanup_reserve);
        let services_deadline = rclone_deadline - limits.rclone_min_grace;

        self.stop_vault(services_deadline).await;

        // Leave no dead links in the Places panel and no password file behind
        self.cloud_place.url = None;
        self.vault_place.url = None;
        remove_kde_places(
            &self.config.webdav_user,
            &self.config.webdav_addr,
            &self.config.vault_webdav_addr,
        );
        let _ = std::fs::remove_file(&self.config.htpasswd_path);
        vault_stopped(self.rclone_pid()).await;

        let mut upload_limit = services_deadline;
        if self.webdav_child.is_some() {
            // It is stopped after the wait, and rclone must keep its own time
            upload_limit -= MIN_TERM_GRACE + KILL_WAIT;
        }
        let upload_limit = upload_limit.min(tokio::time::Instant::now() + limits.upload_wait);
        self.finish_uploads(upload_limit, cut_short).await;
        let grace = self.service_grace(services_deadline - KILL_WAIT);
        terminate_child("rclone-webdav", &mut self.webdav_child, grace).await;
        let question_limit =
            services_deadline.min(tokio::time::Instant::now() + limits.last_question);
        self.confirm_last_uploads(question_limit).await;
        let grace = limits
            .rclone_grace
            .min(rclone_deadline.saturating_duration_since(tokio::time::Instant::now()));
        self.stop_rclone(grace).await;
        self.empty_cache_of_last_run().await;

        info!("All child processes and mounts successfully terminated");
    }
}

/// Stand-in for rclone's remote control server
#[cfg(test)]
pub(crate) mod fake_rc {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Answers every request with the JSON returned by `handler(command, parameters)`; returns the address.
    /// Like rclone, it answers with the HTTP status in the field `status` if there is an `error`.
    /// The beginning of a file in the cloud is asked for with the command `content`; the answer is a string.
    pub(crate) async fn serve(
        handler: impl Fn(&str, &serde_json::Value) -> serde_json::Value + Send + 'static,
    ) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut request = Vec::new();
                let (command, params) = loop {
                    assert!(stream.read_buf(&mut request).await.unwrap() > 0);
                    let text = String::from_utf8_lossy(&request);
                    let Some((head, body)) = text.split_once("\r\n\r\n") else {
                        continue;
                    };
                    let path = head.split(' ').nth(1).unwrap().trim_start_matches('/');
                    if head.starts_with("GET ") {
                        let file = path.strip_prefix("%5Bt%3Avault%5D/").unwrap();
                        let file = file.replace("%20", " ");
                        break ("content".to_string(), serde_json::json!({ "remote": file }));
                    }
                    if let Ok(params) = serde_json::from_str(body) {
                        break (path.to_string(), params);
                    }
                };
                let reply = handler(&command, &params);
                let status = match reply.get("error") {
                    Some(_) => reply["status"].as_u64().unwrap(),
                    None => 200,
                };
                let body = reply
                    .as_str()
                    .map_or_else(|| reply.to_string(), str::to_string);
                let reply = format!(
                    "HTTP/1.1 {status} Status\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(reply.as_bytes()).await.unwrap();
            }
        });
        addr
    }

    /// Replies of an rclone that has one pending upload in the root, or none
    pub(crate) fn reply(command: &str, uploading: bool) -> serde_json::Value {
        match command {
            "vfs/queue" if uploading => {
                serde_json::json!({ "queue": [{ "name": "f", "id": 1 }] })
            }
            "vfs/queue" => serde_json::json!({ "queue": [] }),
            "vfs/stats" => serde_json::json!({
                "diskCache": { "uploadsInProgress": u64::from(uploading), "uploadsQueued": 0 }
            }),
            "vfs/refresh" => serde_json::json!({ "result": { "": "OK" } }),
            "operations/fsinfo" => serde_json::json!({ "Precision": 1 }),
            "operations/list" => serde_json::json!({ "list": [] }),
            // The identity file of the vault
            "operations/stat" => serde_json::json!({
                "item": { "Name": VAULT_IDENTITY_FILE, "Size": 80, "IsDir": false, "ModTime": "" }
            }),
            other => panic!("unexpected command {other}"),
        }
    }

    pub(crate) fn mount(addr: &str) -> RawMount {
        RawMount {
            rc: RcClient {
                client: reqwest::Client::builder()
                    .timeout(Duration::from_secs(5))
                    .build()
                    .unwrap(),
                addr: addr.to_string(),
                user: "mycloud".to_string(),
                pass: "test".to_string(),
            },
            expected_cache_dir: default_rclone_cache_dir(),
            prewarm: false,
            initial_refresh: tokio::sync::watch::channel(InitialRefresh::NotStarted).0,
            initial_refresh_waited: AtomicBool::new(false),
            ready: AtomicBool::new(true),
            opening: std::sync::Mutex::default(),
            settled: AtomicBool::new(false),
            identity_readable: AtomicBool::new(false),
            leftovers: tokio::sync::Mutex::default(),
            is_looking: AtomicBool::new(false),
            has_refresh_failed: AtomicBool::new(false),
            remote: "t:vault".to_string(),
            mount_path: PathBuf::new(),
            run_id: crate::ipc::generate_random_token(),
            cloud_dates: std::sync::Mutex::default(),
            cache_dir: tokio::sync::OnceCell::new(),
            plain_names: std::sync::Mutex::default(),
            confirmations: std::sync::Mutex::default(),
        }
    }

    pub(crate) fn install_mount(slot: &RawMountSlot, addr: &str) {
        slot.replace(mount(addr));
    }

    /// Like `install_mount` for an rclone that shows the vault folder of the cloud at `mount_path` and has its cache
    /// in `cache_dir`
    pub(crate) fn install_mount_at(
        slot: &RawMountSlot,
        addr: &str,
        mount_path: &Path,
        cache_dir: &Path,
    ) {
        slot.replace(mount_at(addr, mount_path, cache_dir));
    }

    pub(crate) fn mount_at(addr: &str, mount_path: &Path, cache_dir: &Path) -> RawMount {
        RawMount {
            mount_path: mount_path.to_path_buf(),
            cache_dir: tokio::sync::OnceCell::from(cache_dir.to_path_buf()),
            ..mount(addr)
        }
    }

    /// A manager whose rclone mount is `rclone` and answers on `addr`.
    pub(crate) fn manager(addr: &str, rclone: Child, upload_wait: Duration) -> ProcessManager {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mycloud_test_stop_{}_{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let slot: &'static RawMountSlot = Box::leak(Box::new(RawMountSlot::empty()));
        install_mount(slot, addr);
        let mut manager = ProcessManager::new(ProcessConfig {
            vault_name: "Test".to_string(),
            rclone_bin: "true".to_string(),
            rclone_remote: "__nonexistent_test_remote__".to_string(),
            cloud_provider: "webdav".to_string(),
            rclone_root_prefix: None,
            storage_id: None,
            vault_identity: None,
            rc_addr: addr.to_string(),
            webdav_rc_addr: "127.0.0.1:1".to_string(),
            rc_user: "mycloud".to_string(),
            rc_pass: "test".to_string(),
            raw_mount_path: dir.join("raw"),
            target_mount_path: dir.join("vault"),
            fuse_bin: PathBuf::from("false"),
            webdav_addr: "127.0.0.1:1".to_string(),
            vault_webdav_addr: "127.0.0.1:1".to_string(),
            webdav_user: "mycloud".to_string(),
            webdav_pass: String::new(),
            file_manager_places: false,
            htpasswd_path: dir.join("webdav.htpasswd"),
            bwlimit: "off".to_string(),
            optimizations: crate::config::OptimizationConfig::default(),
        });
        manager.raw_mounts = slot;
        manager.rclone_child = Some(rclone);
        manager.stop_limits.upload_wait = upload_wait;
        manager.stop_limits.upload_poll = Duration::from_millis(20);
        #[cfg(test)]
        {
            manager.cloud_place_cache_override = Some(dir.join("cloud_cache"));
        }
        manager
    }

    pub(crate) fn child(script: &str) -> Child {
        Command::new("sh")
            .args(["-c", script])
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap()
    }

    pub(crate) fn set_fuse(manager: &mut ProcessManager, fuse: Child) {
        manager.fuse_child = Some(fuse);
    }

    /// Runs `server` as the WebDAV server of the cloud drive, whose remote control answers on `addr`.
    pub(crate) fn set_cloud_place(manager: &mut ProcessManager, addr: &str, server: Child) {
        manager.config.webdav_rc_addr = addr.to_string();
        manager.webdav_child = Some(server);
    }

    pub(crate) fn set_upload_wait(manager: &mut ProcessManager, wait: Duration) {
        manager.stop_limits.upload_wait = wait;
    }

    pub(crate) fn set_file_manager_places(manager: &mut ProcessManager, enabled: bool) {
        manager.config.file_manager_places = enabled;
    }

    /// The bookmarks of the cloud drive and of the vault
    pub(crate) fn places(manager: &ProcessManager) -> [Option<&str>; 2] {
        [
            manager.cloud_place.url.as_deref(),
            manager.vault_place.url.as_deref(),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::Mutex;

    #[test]
    fn test_upload_queue_and_stats_parsing() {
        // As returned by rclone v1.76
        let queue = json!({ "queue": [
            { "name": "a/b/big1", "id": 1, "size": 400000, "expiry": -1.5, "tries": 1, "delay": 1, "uploading": true },
            { "name": "rootbig", "id": 2, "size": 300000, "expiry": 0.9, "tries": 0, "delay": 1, "uploading": false }
        ]});
        let parsed: Vec<(u64, String)> = parse_upload_queue(&queue)
            .unwrap()
            .into_iter()
            .map(|u| (u.id, u.name))
            .collect();
        assert_eq!(
            parsed,
            [(1, "a/b/big1".to_string()), (2, "rootbig".to_string())]
        );
        for empty in [json!({ "queue": [] }), json!({ "queue": null })] {
            assert!(parse_upload_queue(&empty).unwrap().is_empty());
        }
        // Must never be taken for an empty queue
        for bad in [
            json!({}),
            json!(null),
            json!({ "queue": "x" }),
            json!({ "queue": [{ "id": 1 }] }),
            json!({ "queue": [{ "name": "a" }] }),
        ] {
            assert!(parse_upload_queue(&bad).is_err(), "{bad}");
        }

        let stats = json!({ "diskCache": { "files": 9, "uploadsInProgress": 2, "uploadsQueued": 3 }, "inUse": 1 });
        assert_eq!(parse_unfinished_uploads(&stats), Ok(5));
        for bad in [
            json!({}),
            json!({ "diskCache": { "uploadsInProgress": 0 } }),
        ] {
            assert!(parse_unfinished_uploads(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn test_remote_parent_dir() {
        for (path, dir) in [
            ("a/b/file", "a/b"),
            ("a/file", "a"),
            ("file", ""),
            ("a", ""),
            ("", ""),
        ] {
            assert_eq!(remote_parent_dir(path), dir, "{path}");
        }
    }

    #[test]
    fn test_refresh_result_reports_errors_per_directory() {
        let reply = json!({ "result": { "a/b": "OK", "c": "file does not exist", "": "OK" } });
        assert_eq!(refresh_result(&reply, "a/b"), Ok(()));
        assert_eq!(refresh_result(&reply, ""), Ok(()));
        assert_eq!(refresh_result(&reply, "c"), Err(REFRESH_DIR_NOT_FOUND));
        assert!(refresh_result(&reply, "not mentioned").is_err());
        assert!(refresh_result(&json!({}), "a/b").is_err());
    }

    /// Behaves like rclone for the given queue lengths, one per `vfs/queue` call (the last one repeats), and
    /// records the refresh calls. `refresh` returns the result for a directory.
    async fn fake_rclone(
        queues: Vec<serde_json::Value>,
        refresh: impl Fn(&str) -> &'static str + Send + 'static,
    ) -> (Arc<RawMount>, Arc<Mutex<Vec<Vec<String>>>>) {
        let refreshed = Arc::new(Mutex::new(Vec::new()));
        let calls = Arc::clone(&refreshed);
        let queues = Mutex::new(queues);
        let addr = fake_rc::serve(move |command, params| match command {
            "vfs/queue" => {
                let mut queues = queues.lock().unwrap();
                if queues.len() > 1 {
                    queues.remove(0)
                } else {
                    queues[0].clone()
                }
            }
            "vfs/refresh" => {
                let params = params.as_object().unwrap();
                let mut dirs: Vec<String> = params
                    .iter()
                    .filter(|(key, _)| key.starts_with("dir"))
                    .map(|(_, dir)| dir.as_str().unwrap().to_string())
                    .collect();
                dirs.sort();
                if dirs.is_empty() {
                    dirs.push(String::new());
                }
                let result: serde_json::Map<_, _> = dirs
                    .iter()
                    .map(|dir| (dir.clone(), refresh(dir).into()))
                    .collect();
                if params.contains_key("recursive") {
                    dirs = vec!["everything".to_string()];
                }
                calls.lock().unwrap().push(dirs);
                json!({ "result": result })
            }
            other => fake_rc::reply(other, false),
        })
        .await;
        (Arc::new(fake_rc::mount(&addr)), refreshed)
    }

    /// Takes a look at the leftover uploads. Returns true if none is left.
    async fn settle(mount: &RawMount) -> bool {
        // A failed look shows in the result
        let _ = mount.check_leftovers().await;
        mount.is_settled()
    }

    fn queue(names: &[&str]) -> serde_json::Value {
        // The same id for the same name in every reply
        let id = |name: &str| {
            name.bytes()
                .fold(7u32, |id, b| id.wrapping_mul(31) + u32::from(b))
        };
        let names: Vec<_> = names
            .iter()
            .map(|name| json!({ "name": name, "id": id(name) }))
            .collect();
        json!({ "queue": names })
    }

    #[tokio::test]
    async fn test_mount_without_leftover_uploads_settles_at_once() {
        let (mount, refreshed) = fake_rclone(vec![queue(&[])], |_| "OK").await;
        let start = std::time::Instant::now();
        mount.settle_on_start(Duration::from_secs(20)).await;
        assert!(mount.is_settled());
        assert!(start.elapsed() < LEFTOVER_UPLOADS_POLL);
        assert_eq!(*refreshed.lock().unwrap(), [[""]]);
    }

    #[tokio::test]
    async fn test_only_directories_of_leftovers_are_refreshed_after_their_uploads() {
        // `c/y` was written after the start. It neither delays settling nor needs a refresh.
        let queues = vec![
            queue(&["a/b/x", "d/z", "root"]),
            queue(&["d/z", "c/y"]),
            queue(&["c/y"]),
        ];
        let (mount, refreshed) = fake_rclone(queues, |_| "OK").await;
        mount.settle_on_start(Duration::from_secs(20)).await;
        assert!(mount.is_settled());
        assert_eq!(*refreshed.lock().unwrap(), [[""], [""], ["a/b"], ["d"]]);
        // Final: nothing is asked again
        assert!(settle(&mount).await);
        assert_eq!(refreshed.lock().unwrap().len(), 4);
    }

    #[tokio::test]
    async fn test_many_directories_are_refreshed_in_several_calls() {
        let names: Vec<String> = (0..45).map(|i| format!("dir{i}/f")).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let (mount, refreshed) = fake_rclone(vec![queue(&names), queue(&[])], |_| "OK").await;
        assert!(!settle(&mount).await);
        assert!(settle(&mount).await);
        let sizes: Vec<usize> = refreshed.lock().unwrap().iter().map(Vec::len).collect();
        assert_eq!(sizes, [1, 20, 20, 5]);
    }

    #[tokio::test]
    async fn test_mount_stays_unsettled_when_time_runs_out() {
        let (mount, refreshed) = fake_rclone(vec![queue(&["a/x"])], |_| "OK").await;
        mount.settle_on_start(Duration::from_millis(700)).await;
        assert!(!mount.is_settled());
        assert_eq!(*refreshed.lock().unwrap(), [[""]]);
        // Only this file is held back
        let look = mount.look().await;
        assert_eq!(look.leftovers.unwrap(), ["a/x"]);
    }

    #[tokio::test]
    async fn test_failed_refresh_keeps_the_mount_unsettled() {
        static BROKEN: AtomicBool = AtomicBool::new(true);
        let queues = vec![queue(&["bad/x", "good/y"]), queue(&[])];
        let (mount, refreshed) = fake_rclone(queues, |dir| {
            if dir == "bad" && BROKEN.load(Ordering::SeqCst) {
                "directory listing failed"
            } else {
                "OK"
            }
        })
        .await;
        for _ in 0..3 {
            assert!(!settle(&mount).await);
        }
        BROKEN.store(false, Ordering::SeqCst);
        assert!(settle(&mount).await);
        assert!(refreshed
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .contains(&"bad".to_string()));
    }

    #[tokio::test]
    async fn test_vanished_directory_refreshes_its_nearest_known_parent() {
        let queues = vec![queue(&["a/gone/deep/x"]), queue(&[])];
        let (mount, refreshed) = fake_rclone(queues, |dir| match dir {
            "a/gone/deep" => REFRESH_DIR_NOT_FOUND,
            "a/gone" => REFRESH_NOT_A_DIR,
            _ => "OK",
        })
        .await;
        assert!(!settle(&mount).await);
        assert!(settle(&mount).await);
        assert_eq!(
            *refreshed.lock().unwrap(),
            [[""], ["a/gone/deep"], ["a/gone"], ["a"]]
        );
    }

    #[tokio::test]
    async fn test_unseen_leftovers_need_a_full_refresh() {
        let (mount, refreshed) = fake_rclone(vec![json!({}), queue(&[])], |_| "OK").await;
        mount.settle_on_start(Duration::from_secs(20)).await;
        assert!(!mount.is_settled());
        assert!(settle(&mount).await);
        assert_eq!(*refreshed.lock().unwrap(), [["everything"]]);
    }

    #[tokio::test]
    async fn test_unreachable_rclone_leaves_the_mount_unsettled() {
        // Port 1 is never used
        let mount = Arc::new(fake_rc::mount("127.0.0.1:1"));
        mount.settle_on_start(Duration::from_secs(20)).await;
        assert!(!mount.is_settled());
    }

    #[tokio::test]
    async fn test_look_remembers_that_a_refresh_has_failed_for_want_of_a_connection() {
        static ANSWER: Mutex<&str> = Mutex::new("dial tcp: i/o timeout");
        let (mount, _) = fake_rclone(vec![queue(&[])], |_| *ANSWER.lock().unwrap()).await;
        assert!(!mount.has_refresh_failed.load(Ordering::SeqCst));
        assert!(mount.look().await.has_refresh_failed);
        {
            // The next refresh has begun and takes longer than the look
            let _refreshing = mount.leftovers.lock().await;
            let look = mount.look().await;
            assert!(look.has_refresh_failed && look.queued.is_some());
        }
        sleep(Duration::from_millis(50)).await;
        *ANSWER.lock().unwrap() = "this directory is broken";
        assert!(!mount.look().await.has_refresh_failed);
        *ANSWER.lock().unwrap() = "OK";
        let look = mount.look().await;
        assert!(!look.has_refresh_failed && look.leftovers.is_some());
    }

    #[tokio::test]
    async fn test_look_does_not_wait_for_a_long_refresh() {
        let (mount, _) = fake_rclone(vec![queue(&["a/x"])], |_| "OK").await;
        mount.settle_on_start(Duration::from_millis(100)).await;
        // The background task is refreshing now
        let refreshing = mount.leftovers.lock().await;
        for _ in 0..2 {
            let limit = LOOK_LIMIT + Duration::from_millis(500);
            let look = tokio::time::timeout(limit, mount.look()).await;
            let look = look.expect("the look waits for the refresh");
            assert_eq!(look.leftovers, None);
            assert_eq!(look.queued.unwrap(), ["a/x"]);
        }
        drop(refreshing);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(mount.look().await.leftovers.unwrap(), ["a/x"]);
    }

    #[tokio::test]
    async fn test_new_mount_never_inherits_settled() {
        let (first, _) = fake_rclone(vec![queue(&[])], |_| "OK").await;
        let slot = RawMountSlot::empty();
        assert!(slot.current().is_none());
        assert!(slot.is_current(None));

        *slot.lock() = Some(first);
        assert!(!slot.is_current(None));
        let first = slot.current().unwrap();
        assert!(settle(&first).await);
        assert!(slot.is_current(Some(&first)));

        slot.replace(fake_rc::mount("127.0.0.1:1"));
        assert!(!slot.is_current(Some(&first)));
        assert!(!slot.current().unwrap().is_settled());
    }

    #[test]
    fn test_stale_rclone_matching_ignores_user_processes() {
        let addr = "127.0.0.1:5572";
        let ours = [
            "/usr/bin/rclone",
            "mount",
            "g:Aksync/v",
            "/run/user/1000/mycloud/raw_vault",
            "--rc",
            "--rc-addr",
            addr,
            "--rc-user",
            "mycloud",
        ];
        assert!(is_aksync_rclone_on_addr(&ours, addr));
        assert!(!is_aksync_rclone_on_addr(&ours, "127.0.0.1:5573"));
        let webdav = [
            "rclone",
            "serve",
            "webdav",
            "g:",
            "--addr",
            "127.0.0.1:8765",
            "--cache-dir",
            "/home/u/.cache/mycloud/rclone_webdav_gdrive",
        ];
        assert!(is_aksync_rclone_on_addr(&webdav, "127.0.0.1:8765"));

        for user_cmd in [
            &["rclone", "mount", "g:", "/mnt/g", "--rc", "--rc-addr", addr][..],
            &["rclone", "sync", "/data/5572", "g:5572"][..],
            &["vim", "rclone", "--rc-addr", addr, "--rc-user", "mycloud"][..],
            &[""][..],
        ] {
            assert!(!is_aksync_rclone_on_addr(user_cmd, addr), "{user_cmd:?}");
        }
        assert!(is_rclone_oauth(&[
            "rclone",
            "config",
            "create",
            "r",
            "drive",
            "config_is_local",
            "true"
        ]));
        assert!(!is_rclone_oauth(&[
            "rclone", "config", "create", "mine", "sftp"
        ]));
        assert!(!is_rclone_oauth(&["rclone", "config", "show"]));
    }

    #[test]
    fn test_unescape_octal() {
        assert_eq!(unescape_octal(r"hello\040world"), "hello world");
        assert_eq!(
            unescape_octal(r"/home/testuser/My\040Cloud/Vault"),
            "/home/testuser/My Cloud/Vault"
        );
        assert_eq!(
            unescape_octal(r"normal_path/no_escapes"),
            "normal_path/no_escapes"
        );
        assert_eq!(unescape_octal(r"\011tab\012newline"), "\ttab\nnewline");
    }

    #[test]
    fn test_is_mountpoint_ready() {
        let sample_mountinfo = r#"
36 35 98:0 / /mnt/test rw,noatime master:1 - ext4 /dev/root rw,errors=continue
120 45 0:50 / /home/testuser/.cache/mycloud/raw_vault rw,nosuid,nodev - fuse.rclone mycloud: rw,user_id=1000,group_id=1000
125 45 0:52 / /home/testuser/My\040Cloud rw,nosuid,nodev - fuse.mycloud mycloud rw,user_id=1000,group_id=1000
130 45 0:55 / /home/testuser/Desktop rw,nosuid,nodev - fuse mycloud rw,user_id=1000,group_id=1000
"#;

        // Matching fuse.rclone
        let target_raw = Path::new("/home/testuser/.cache/mycloud/raw_vault");
        assert!(is_mountpoint_ready(
            sample_mountinfo,
            target_raw,
            "fuse.rclone"
        ));
        assert!(is_mountpoint_ready(sample_mountinfo, target_raw, "fuse"));

        // Matching path with octal escape (\040 space)
        let target_space = Path::new("/home/testuser/My Cloud");
        assert!(is_mountpoint_ready(
            sample_mountinfo,
            target_space,
            "fuse.mycloud"
        ));
        assert!(is_mountpoint_ready(sample_mountinfo, target_space, "fuse"));

        // Matching fuse
        let target_desktop = Path::new("/home/testuser/Desktop");
        assert!(is_mountpoint_ready(
            sample_mountinfo,
            target_desktop,
            "fuse"
        ));

        // Non-matching path
        let target_nonexistent = Path::new("/home/testuser/nonexistent");
        assert!(!is_mountpoint_ready(
            sample_mountinfo,
            target_nonexistent,
            "fuse"
        ));

        // Wrong fstype prefix
        assert!(!is_mountpoint_ready(sample_mountinfo, target_raw, "ext4"));
    }

    #[test]
    fn test_ensure_localhost_addr() {
        assert_eq!(ensure_localhost_addr("127.0.0.1:8765"), "127.0.0.1:8765");
        assert_eq!(ensure_localhost_addr("0.0.0.0:8765"), "127.0.0.1:8765");
        assert_eq!(
            ensure_localhost_addr("192.168.1.100:9999"),
            "127.0.0.1:9999"
        );
        assert_eq!(ensure_localhost_addr("8765"), "127.0.0.1:8765");
    }

    #[test]
    fn test_prepare_empty_mountpoint() {
        let base =
            std::env::temp_dir().join(format!("mycloud_test_mountpoint_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let temp_dir = base.join("vault");
        std::fs::create_dir_all(&temp_dir).expect("create temp dir failed");

        // Create stale files inside the directory (simulating unmounted leftovers)
        let stale_file = temp_dir.join(".nomedia");
        std::fs::write(&stale_file, b"").expect("write stale file failed");
        let stale_dir = temp_dir.join("old_subfolder");
        std::fs::create_dir_all(&stale_dir).expect("write stale dir failed");
        std::fs::write(stale_dir.join("letter.odt"), "only copy").unwrap();
        std::fs::write(temp_dir.join("note.txt"), "also only copy").unwrap();

        assert!(stale_file.exists());
        assert!(stale_dir.exists());

        // Call prepare_empty_mountpoint
        prepare_empty_mountpoint(&temp_dir).expect("prepare_empty_mountpoint failed");

        // Directory must still exist, but must be completely empty
        assert!(temp_dir.exists());
        let entries: Vec<_> = std::fs::read_dir(&temp_dir)
            .expect("read_dir failed")
            .flatten()
            .collect();
        assert_eq!(entries.len(), 0);

        // User data moved next to the mountpoint with its content intact
        let run = std::fs::read_dir(base.join("unmounted_recovery"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let read = |rel: &str| std::fs::read_to_string(run.join(rel)).unwrap();
        assert_eq!(read("old_subfolder/letter.odt"), "only copy");
        assert_eq!(read("note.txt"), "also only copy");
        assert!(!run.join(".nomedia").exists());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_running_transfers_are_split_by_direction() {
        let queue = serde_json::json!({ "queue": [
            { "id": 1, "name": "d/up", "size": 200, "tries": 1, "uploading": true },
            { "id": 2, "name": "d/again", "size": 9, "tries": 2, "uploading": false },
        ]});
        let stats: RcloneCoreStatsResponse = serde_json::from_value(serde_json::json!({
            "transferring": [
                { "name": "d/up", "size": 200, "bytes": 50, "dstFs": "remote:", "speed": 1.0 },
                { "name": "d/down", "size": -1, "bytes": 5 },
            ]
        }))
        .unwrap();
        let raw = RawTransfers::new(parse_upload_queue(&queue).unwrap(), &stats);
        let show = |list: &[crate::transfers::CloudTransfer]| -> Vec<_> {
            list.iter()
                .map(|t| {
                    (
                        t.path.clone(),
                        t.is_running,
                        t.failures,
                        t.size_bytes,
                        t.percent,
                    )
                })
                .collect()
        };
        assert_eq!(
            show(&raw.uploads),
            [
                ("d/up".to_string(), true, 0, 200, Some(25)),
                ("d/again".to_string(), false, 2, 9, None),
            ]
        );
        assert_eq!(
            show(&raw.downloads),
            [("d/down".to_string(), true, 0, 0, None)]
        );
    }

    #[test]
    fn test_transfer_speeds_are_split_by_direction() {
        // Fields as returned by rclone v1.76: only an upload has a destination remote
        let stats: RcloneCoreStatsResponse = serde_json::from_str(
            r#"{"speed": 9e9, "transferring": [
                {"name": "a", "speed": 1000.5, "srcFs": ":local:/c", "dstFs": "g:Aksync/V"},
                {"name": "b", "speed": 200.0, "srcFs": "g:Aksync/V"},
                {"name": "c", "speed": 50.0, "srcFs": "g:Aksync/V"},
                {"name": "d", "srcFs": "g:Aksync/V"}
            ]}"#,
        )
        .unwrap();
        assert_eq!(stats.speeds(), (1000, 250));

        let idle: RcloneCoreStatsResponse =
            serde_json::from_str(r#"{"speed": 3667881.3}"#).unwrap();
        assert_eq!(idle.speeds(), (0, 0));
    }

    #[test]
    fn test_places_cleanup_keeps_the_users_own_bookmarks() {
        let mut xbel = r#"<xbel>
 <bookmark href="gdrive:/me@example.com/">
  <title>Google Drive</title>
 </bookmark>
 <bookmark href="file:///home/u/MyCloud">
  <title>MyCloud</title>
 </bookmark>
 <bookmark href="file:///home/u/.local/share/mycloud/vault/home/Documents">
  <title>My documents in the vault</title>
 </bookmark>
 <bookmark href="file:///home/u/.local/share/mycloud/vault">
  <title>Old vault entry</title>
 </bookmark>
</xbel>
"#
        .to_string();
        xbel.insert_str(
            xbel.find("</xbel>").unwrap(),
            &format_kde_cloud_bookmark("webdav://127.0.0.1:8765/aksync_token/", "Google Drive"),
        );
        let patterns = own_place_patterns("/home/u", "", "127.0.0.1:8765", "127.0.0.1:8766");
        remove_bookmarks_matching(&mut xbel, &patterns);
        assert_eq!(xbel.matches("</bookmark>").count(), 3);
        for kept in ["gdrive:/me", "/home/u/MyCloud\"", "vault/home/Documents"] {
            assert!(xbel.contains(kept), "{kept}");
        }

        assert!(is_mycloud_gtk_bookmark(
            "file:///home/u/.local/share/mycloud/vault MyCloud"
        ));
        assert!(!is_mycloud_gtk_bookmark(
            "file:///home/u/.local/share/mycloud/vault/home/Documents Docs"
        ));
    }

    #[test]
    fn test_generate_htpasswd_line() {
        let line = generate_htpasswd_line("mycloud", "password");
        assert_eq!(line, "mycloud:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n");
    }

    #[test]
    fn test_write_htpasswd_file() {
        let path = std::env::temp_dir()
            .join(format!("mycloud_test_htpasswd_{}", std::process::id()))
            .join("webdav.htpasswd");
        write_htpasswd_file(&path, "testuser", "testpass").expect("write htpasswd failed");
        let content = std::fs::read_to_string(&path).expect("read htpasswd failed");
        assert!(content.starts_with("testuser:{SHA}"));
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn test_output_within_enforces_the_timeout() {
        let run = |script: &str| {
            output_within(
                std::process::Command::new("sh").args(["-c", script]),
                Duration::from_millis(500),
            )
        };
        assert_eq!(run("printf ok").as_deref(), Some(&b"ok"[..]));
        assert_eq!(run("exit 3"), None);
        let start = std::time::Instant::now();
        assert_eq!(run("exec sleep 30"), None);
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn test_only_repeatable_uploads_are_dropped_from_the_cache() {
        let cache = std::env::temp_dir().join(format!("aksync_repeatable_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&cache);
        let vault = "remote{x}/Aksync/V";
        let put = |path: &str, is_waiting: bool| {
            for (dir, content) in [
                ("vfs", "data".to_string()),
                ("vfsMeta", format!("{{\"Dirty\":{is_waiting}}}")),
            ] {
                let file = cache.join(dir).join(vault).join(path);
                std::fs::create_dir_all(file.parent().unwrap()).unwrap();
                std::fs::write(file, content).unwrap();
            }
        };
        let has = |dir: &str, path: &str| cache.join(dir).join(vault).join(path).exists();
        put("D/F1", true);
        put("D/F2", true);
        put("D/ONLY_IN_THE_VAULT", true);
        put("D/UPLOADED", false);
        let repeatable = ["D/F1", "D/F2", "D/UPLOADED"].map(str::to_string);
        let dropped = drop_repeatable_uploads(&cache, &repeatable.into()).unwrap();
        assert_eq!(dropped, 2);
        for dir in ["vfs", "vfsMeta"] {
            assert!(!has(dir, "D/F1") && !has(dir, "D/F2"));
            assert!(has(dir, "D/ONLY_IN_THE_VAULT") && has(dir, "D/UPLOADED"));
        }
        let _ = std::fs::remove_dir_all(&cache);
    }

    #[test]
    fn test_copies_are_the_same_only_with_equal_checksums() {
        let parse = |size: u32, hashes: serde_json::Value| {
            let item = serde_json::json!({ "Size": size, "IsDir": false, "Hashes": hashes });
            CloudHashes::parse(&serde_json::json!({ "item": item }))
                .unwrap()
                .unwrap()
        };
        let one = parse(5, serde_json::json!({ "md5": "a", "sha1": "b" }));
        for (size, hashes, wanted) in [
            (5, serde_json::json!({ "md5": "a" }), Some(true)),
            (6, serde_json::json!({ "md5": "a" }), Some(false)),
            (
                5,
                serde_json::json!({ "md5": "a", "sha1": "c" }),
                Some(false),
            ),
            (5, serde_json::json!({ "md5": "" }), None),
            (5, serde_json::json!({ "crc32": "a" }), None),
            (5, serde_json::Value::Null, None),
        ] {
            assert_eq!(
                one.compare(&parse(size, hashes.clone())),
                wanted,
                "{hashes}"
            );
        }
        let nothing = CloudHashes::parse(&serde_json::json!({ "item": null }));
        assert_eq!(nothing, Ok(None));
    }

    #[test]
    fn test_opening_progress_estimates_only_from_a_measured_speed() {
        let at = |left, secs| OpeningProgress::new(3000, left, Duration::from_secs(secs));
        assert_eq!(at(2000, 600).remaining_secs, Some(1200));
        assert_eq!((at(2000, 600).total, at(2000, 600).left), (3000, 2000));
        assert_eq!(at(0, 600).remaining_secs, Some(0));
        // Too early, and nothing uploaded yet
        assert_eq!(at(2999, 5).remaining_secs, None);
        assert_eq!(at(3000, 600).remaining_secs, None);
        // More than at the beginning cannot be left over
        assert_eq!(at(4000, 600), at(3000, 600));
    }

    #[tokio::test]
    async fn test_waiting_files_are_counted_again_while_rclone_mounts() {
        let dir = std::env::temp_dir().join(format!("mycloud_opening_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for name in ["a", "b", "c"] {
            std::fs::write(dir.join(name), r#"{"Dirty": true}"#).unwrap();
        }
        let mount = Arc::new(fake_rc::mount("127.0.0.1:9"));
        assert_eq!(mount.opening(), None);
        let counting =
            ProcessManager::follow_leftover_files(Some(Arc::clone(&mount)), Some(dir.clone()), 3);
        let uploading = async {
            sleep(Duration::from_millis(100)).await;
            assert_eq!(mount.opening().map(|o| (o.total, o.left)), Some((3, 3)));
            std::fs::write(dir.join("a"), r#"{"Dirty": false}"#).unwrap();
            while mount.opening().map(|o| o.left) != Some(2) {
                sleep(Duration::from_millis(50)).await;
            }
        };
        let limit = Duration::from_secs(20);
        tokio::select! {
            () = counting => panic!("must not end"),
            seen = tokio::time::timeout(limit, uploading) => seen.unwrap(),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_rclone_gets_more_time_to_mount_for_every_waiting_file() {
        let base = Duration::from_secs(60);
        assert_eq!(recount_pause(Duration::ZERO), Duration::from_secs(2));
        assert_eq!(recount_pause(base), base * 10);
        assert_eq!(mount_time_limit(base, 0), base);
        assert!(mount_time_limit(base, 1400) > Duration::from_secs(1200));
        assert!(mount_time_limit(base, u64::MAX) > base);
    }

    #[tokio::test]
    async fn test_wait_for_mount_stops_when_the_process_exits() {
        let mut child = Some(Command::new("false").spawn().unwrap());
        let start = std::time::Instant::now();
        let res = wait_for_mount(
            "rclone",
            &mut child,
            Path::new("/nonexistent/mountpoint"),
            "fuse",
            Duration::from_secs(60),
            Duration::from_millis(20),
        )
        .await;
        assert!(matches!(res, Err(ProcessError::ProcessExited("rclone"))));
        assert!(child.is_none());
        assert!(start.elapsed() < Duration::from_secs(10));
    }

    #[tokio::test]
    async fn test_restart_backoff_calculation() {
        let mut backoff = RestartBackoff::default();
        assert!(backoff.can_attempt());

        let expected_delays = [
            Duration::from_secs(2),
            Duration::from_secs(4),
            Duration::from_secs(8),
            Duration::from_secs(16),
            Duration::from_secs(32),
            Duration::from_secs(60),
            Duration::from_secs(60),
        ];

        for expected in expected_delays {
            let delay = backoff.record_attempt();
            assert_eq!(delay, expected);
            assert!(!backoff.can_attempt());
        }
    }

    #[test]
    fn test_remove_bookmarks_matching() {
        let mut xbel = r#"<?xml version="1.0" encoding="UTF-8"?>
<xbel>
 <bookmark href="file:///home/user">
  <title>Home</title>
 </bookmark>
 <bookmark href="webdav://127.0.0.1:8765/">
  <title>Google Drive</title>
  <info>
   <metadata owner="http://www.kde.org">
    <ID>mycloud-gdrive-webdav</ID>
   </metadata>
  </info>
 </bookmark>
 <separator>
  <info>
   <metadata owner="http://www.kde.org">
    <UDI>dummy_separator</UDI>
   </metadata>
  </info>
 </separator>
 <bookmark href="webdav://127.0.0.1:8766/">
  <title>MyCloud</title>
  <info>
   <metadata owner="http://www.kde.org">
    <ID>mycloud-vault-webdav</ID>
   </metadata>
  </info>
 </bookmark>
</xbel>
"#
        .to_string();

        let stale_patterns = ["mycloud-gdrive-webdav", "mycloud-vault-webdav"];
        remove_bookmarks_matching(&mut xbel, &stale_patterns);
        assert!(xbel.contains("<title>Home</title>"));
        assert!(xbel.contains("dummy_separator"));
        assert!(!xbel.contains("Google Drive"));
        assert!(!xbel.contains("MyCloud"));
    }

    #[test]
    fn test_remove_bookmarks_matching_ignores_subtags() {
        let mut xbel = r#"<?xml version="1.0" encoding="UTF-8"?>
<xbel>
 <bookmark href="file:///home/user">
  <title>Home</title>
  <info>
   <metadata owner="http://freedesktop.org">
    <bookmark:icon name="folder-cloud"/>
   </metadata>
  </info>
 </bookmark>
</xbel>
"#
        .to_string();

        let stale_patterns = ["folder-cloud"];
        remove_bookmarks_matching(&mut xbel, &stale_patterns);
        // The bookmark should be removed cleanly because it matches pattern, but <bookmark:icon wasn't mistaken for <bookmark
        assert!(!xbel.contains("file:///home/user"));
    }

    #[test]
    fn test_write_file_atomic_0600() {
        let temp_dir =
            std::env::temp_dir().join(format!("mycloud_test_atomic_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);
        let target_file = temp_dir.join("test_file.txt");

        write_file_atomic_0600(&target_file, "atomic content 123").expect("write atomic failed");
        assert!(target_file.exists());
        let read_back = std::fs::read_to_string(&target_file).expect("read back failed");
        assert_eq!(read_back, "atomic content 123");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = std::fs::metadata(&target_file).expect("metadata failed");
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        }

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_format_rclone_bwlimit() {
        assert_eq!(format_rclone_bwlimit(0, 0), "off");
        assert_eq!(format_rclone_bwlimit(1024, 0), "1024k:off");
        assert_eq!(format_rclone_bwlimit(0, 2048), "off:2048k");
        assert_eq!(format_rclone_bwlimit(512, 4096), "512k:4096k");
    }

    #[test]
    fn test_metered_output_parsers() {
        assert_eq!(parse_busctl_metered("u 1\n"), Some(true));
        assert_eq!(parse_busctl_metered("u 3\n"), Some(true));
        assert_eq!(parse_busctl_metered("u 2\n"), Some(false));
        assert_eq!(parse_busctl_metered("u 4\n"), Some(false));
        assert_eq!(parse_busctl_metered("u 0\n"), Some(false));
        assert_eq!(parse_busctl_metered("unexpected"), None);

        assert!(parse_nmcli_metered("GENERAL.METERED:yes\n"));
        assert!(parse_nmcli_metered(
            "GENERAL.METERED:unknown\nGENERAL.METERED:yes (guessed)\n"
        ));
        assert!(!parse_nmcli_metered(
            "GENERAL.METERED:no\nGENERAL.METERED:unknown\n"
        ));
    }

    #[test]
    fn test_format_remote_spec() {
        assert_eq!(
            format_remote_spec("mycloud_drive", None, None),
            "mycloud_drive:"
        );
        assert_eq!(
            format_remote_spec("mycloud_drive:", Some("  "), None),
            "mycloud_drive:"
        );
        assert_eq!(
            format_remote_spec("mycloud_drive", None, Some("Aksync/Vault")),
            "mycloud_drive:Aksync/Vault"
        );
        assert_eq!(
            format_remote_spec("mycloud_s3", Some("my-bucket"), None),
            "mycloud_s3:my-bucket"
        );
        assert_eq!(
            format_remote_spec("mycloud_s3:", Some("/my-bucket/"), Some("/Aksync/Vault/")),
            "mycloud_s3:my-bucket/Aksync/Vault"
        );
        assert_eq!(
            format_remote_spec("  mycloud_webdav: ", Some("/cloud/root/"), Some("Aksync")),
            "mycloud_webdav:cloud/root/Aksync"
        );
    }

    #[test]
    fn test_is_google_drive_provider() {
        assert!(is_google_drive_provider(
            "drive",
            "__nonexistent_test_remote__"
        ));
        assert!(is_google_drive_provider(
            "DRIVE",
            "__nonexistent_test_remote__"
        ));
        assert!(!is_google_drive_provider(
            "s3",
            "__nonexistent_test_remote__"
        ));
        assert!(!is_google_drive_provider(
            "webdav",
            "__nonexistent_test_remote__"
        ));
        assert!(!is_google_drive_provider(
            "onedrive",
            "__nonexistent_test_remote__"
        ));
    }

    #[test]
    fn test_escape_xml_and_kde_bookmark() {
        let raw = r#"Cloud & "My" <Vault> 'Test'"#;
        assert_eq!(
            escape_xml(raw),
            "Cloud &amp; &quot;My&quot; &lt;Vault&gt; &apos;Test&apos;"
        );

        let bookmark = format_kde_cloud_bookmark("webdav://127.0.0.1:8765/", "S3 & <R2>");
        assert!(bookmark.contains("<title>S3 &amp; &lt;R2&gt;</title>"));
        assert!(bookmark.contains("<ID>mycloud-gdrive-webdav</ID>"));
    }

    /// Stops everything, never cut short, and returns how long it took.
    async fn stop(manager: &mut ProcessManager) -> Duration {
        let start = tokio::time::Instant::now();
        manager
            .terminate_all(start, std::future::pending(), async |_| {})
            .await;
        assert!(!manager.has_children());
        start.elapsed()
    }

    const LONG: Duration = Duration::from_secs(10);
    const AT_ONCE: Duration = Duration::from_millis(900);

    #[tokio::test]
    async fn test_stop_without_pending_uploads_does_not_wait() {
        let addr = fake_rc::serve(|command, _| fake_rc::reply(command, false)).await;
        let mut manager = fake_rc::manager(&addr, fake_rc::child("exec sleep 30"), LONG);
        assert!(stop(&mut manager).await < AT_ONCE);
    }

    #[tokio::test]
    async fn test_stop_does_not_wait_if_rclone_does_not_answer() {
        let mut manager = fake_rc::manager("127.0.0.1:1", fake_rc::child("exec sleep 30"), LONG);
        assert!(stop(&mut manager).await < AT_ONCE);
        // Without rclone nothing is asked at all
        assert!(stop(&mut manager).await < AT_ONCE);
    }

    #[tokio::test]
    async fn test_stop_waits_until_the_uploads_are_finished() {
        let polls = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let seen = Arc::clone(&polls);
        let addr = fake_rc::serve(move |command, _| {
            if command == "vfs/queue" {
                seen.fetch_add(1, Ordering::SeqCst);
            }
            fake_rc::reply(command, seen.load(Ordering::SeqCst) <= 5)
        })
        .await;
        let mut manager = fake_rc::manager(&addr, fake_rc::child("exec sleep 30"), LONG);
        let elapsed = stop(&mut manager).await;
        assert_eq!(polls.load(Ordering::SeqCst), 6);
        assert!(elapsed >= Duration::from_millis(100) && elapsed < Duration::from_millis(1500));
    }

    #[tokio::test]
    async fn test_stop_waits_for_uploads_no_longer_than_the_limit() {
        let addr = fake_rc::serve(|command, _| fake_rc::reply(command, true)).await;
        let wait = Duration::from_millis(400);
        let mut manager = fake_rc::manager(&addr, fake_rc::child("exec sleep 30"), wait);
        let elapsed = stop(&mut manager).await;
        assert!(elapsed >= wait && elapsed < wait + AT_ONCE);
    }

    #[tokio::test]
    async fn test_stop_waits_for_the_uploads_of_the_cloud_drive_too() {
        static UPLOADING: AtomicBool = AtomicBool::new(true);
        let vault = fake_rc::serve(|command, _| fake_rc::reply(command, false)).await;
        let drive =
            fake_rc::serve(|c, _| fake_rc::reply(c, UPLOADING.load(Ordering::SeqCst))).await;
        let mut manager = fake_rc::manager(&vault, fake_rc::child("exec sleep 30"), LONG);
        fake_rc::set_cloud_place(&mut manager, &drive, fake_rc::child("exec sleep 30"));
        tokio::spawn(async {
            sleep(Duration::from_millis(700)).await;
            UPLOADING.store(false, Ordering::SeqCst);
        });
        let elapsed = stop(&mut manager).await;
        assert!(elapsed >= Duration::from_millis(700), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(3), "{elapsed:?}");
        assert!(!manager.has_children());
    }

    #[tokio::test]
    async fn test_endless_uploads_of_the_cloud_drive_do_not_exceed_the_limit() {
        let addr = fake_rc::serve(|command, _| fake_rc::reply(command, true)).await;
        let mut manager = fake_rc::manager(&addr, fake_rc::child("exec sleep 30"), LONG);
        fake_rc::set_cloud_place(&mut manager, &addr, stubborn_child().await);
        manager.stop_limits.total = Duration::from_secs(4);
        manager.stop_limits.cleanup_reserve = Duration::from_millis(500);
        manager.stop_limits.rclone_min_grace = Duration::from_secs(1);
        let elapsed = stop(&mut manager).await;
        assert!(elapsed < Duration::from_secs(4), "{elapsed:?}");
        assert!(!manager.has_children());
    }

    #[tokio::test]
    async fn test_no_bookmark_and_a_new_token_if_another_process_has_the_port() {
        let foreign = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = foreign.local_addr().unwrap().to_string();
        let mut manager = fake_rc::manager("127.0.0.1:1", fake_rc::child("exec sleep 30"), LONG);
        manager.config.file_manager_places = true;
        manager.config.vault_webdav_addr = addr.clone();
        for id in [PlaceId::Vault, PlaceId::Cloud] {
            manager.config.webdav_addr = addr.clone();
            manager.config.webdav_pass = "old".to_string();
            for place in [&mut manager.cloud_place, &mut manager.vault_place] {
                place.is_token_known = true;
                place.path = "aksync_old".to_string();
                place.url = Some("webdav://old/".to_string());
            }
            manager.webdav_child = Some(fake_rc::child("exec sleep 30"));
            manager.vault_webdav_child = Some(fake_rc::child("exec sleep 30"));
            let opened = manager.open_place(id, Duration::from_secs(5)).await;
            assert!(matches!(opened, Err(ProcessError::PlaceNotServed { .. })));
            assert_eq!(fake_rc::places(&manager), [None, None]);
            let token = manager.webdav_token().to_string();
            assert!(token.len() == 32, "{token}");
            // Both are started again with the new one
            assert!(manager.webdav_pid().is_none() && manager.vault_webdav_pid().is_none());

            // Nobody has seen the new token, so it stays as long as the port is taken
            manager.webdav_child = Some(fake_rc::child("exec sleep 30"));
            manager.vault_webdav_child = Some(fake_rc::child("exec sleep 30"));
            assert!(manager.open_place(id, Duration::ZERO).await.is_err());
            assert_eq!(manager.webdav_token(), token);
            assert_eq!(
                (
                    manager.webdav_pid().is_some(),
                    manager.vault_webdav_pid().is_some()
                ),
                (id == PlaceId::Vault, id == PlaceId::Cloud)
            );
        }
        // The other process was asked nothing at all
        let asked = tokio::time::timeout(Duration::from_millis(100), foreign.accept()).await;
        assert!(asked.is_err());
    }

    #[test]
    fn test_listening_sockets_of_a_port() {
        let table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
            0: 0100007F:223D 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 111 1 0\n\
            1: 00000000:223D 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 333 1 0\n\
            2: 0101A8C0:223D 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 444 1 0\n\
            3: 0100007F:223E 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 555 1 0\n\
            4: 0100007F:223D 0100007F:C000 01 00000000:00000000 00:00000000 00000000  1000        0 222 1 0\n";
        assert_eq!(listening_sockets(table.as_bytes(), 0x223D), ["111", "333"]);
        assert!(listening_sockets(&b""[..], 1).is_empty());
    }

    #[tokio::test]
    async fn test_rclone_that_is_too_old_is_refused_by_name() {
        assert_eq!(
            parse_rclone_version("rclone v1.60.1-DEV\n- os"),
            Some((1, 60))
        );
        assert_eq!(parse_rclone_version("rclone v1.76.1"), Some((1, 76)));
        assert_eq!(parse_rclone_version("rclone v2.0-beta"), Some((2, 0)));
        assert_eq!(parse_rclone_version("something else"), None);

        let dir = std::env::temp_dir().join(format!("mycloud_old_rclone_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (version, is_refused) in [("1.67.0", true), ("1.68.0", false)] {
            let rclone = dir.join(format!("rclone-{version}"));
            crate::config::write_file_atomic_0600(
                &rclone,
                &format!("#!/bin/sh\necho 'rclone v{version}'\n"),
            )
            .unwrap();
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&rclone, std::fs::Permissions::from_mode(0o700)).unwrap();
            // While another test starts a program, a script that was just written can be busy for a moment
            let mut checked = check_rclone_version(&rclone.to_string_lossy()).await;
            for _ in 0..20 {
                if checked.is_err() == is_refused {
                    break;
                }
                sleep(Duration::from_millis(50)).await;
                checked = check_rclone_version(&rclone.to_string_lossy()).await;
            }
            assert_eq!(checked.is_err(), is_refused, "{version}: {checked:?}");
        }
        assert!(check_rclone_version("/nonexistent/rclone").await.is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_only_unused_caches_without_uploads_are_removed() {
        let base = std::env::temp_dir().join(format!("mycloud_old_caches_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let cache = |name: &str, note: Option<&str>| {
            for (dir, content) in [("vfs", Some("data")), ("vfsMeta", note)] {
                let dir = base.join(name).join(dir).join("remote/dir");
                std::fs::create_dir_all(&dir).unwrap();
                if let Some(content) = content {
                    std::fs::write(dir.join("file"), content).unwrap();
                }
            }
        };
        let (uploaded, waiting) = (Some(r#"{"Dirty":false}"#), Some(r#"{"Dirty":true}"#));
        cache("rclone_vault_aaaaaaaaaaaa", uploaded);
        cache("rclone_webdav_gdrive_aaaaaaaaaaaa", uploaded);
        let kept = [
            ("rclone_vault_cccccccccccc", uploaded), // The current one
            ("rclone_vault_dddddddddddd", waiting),
            ("rclone_vault_eeeeeeeeeeee", None),
            ("rclone_webdav_gdrive", uploaded),
            ("rclone_vault_of_the_user", uploaded),
        ];
        for (name, note) in kept {
            cache(name, note);
        }
        let mut removed = remove_unused_caches_in(&base, Some("cccccccccccc")).unwrap();
        removed.sort();
        assert_eq!(
            removed,
            [
                base.join("rclone_vault_aaaaaaaaaaaa"),
                base.join("rclone_webdav_gdrive_aaaaaaaaaaaa")
            ]
        );
        for (name, _) in kept {
            assert!(
                base.join(name).join("vfs/remote/dir/file").exists(),
                "{name}"
            );
        }
        assert!(remove_unused_caches_in(&base.join("missing"), None)
            .unwrap()
            .is_empty());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_only_uploaded_files_leave_the_cache_at_the_end() {
        // A folder with the name of the one that rclone uses must not confuse it
        let base = std::env::temp_dir().join(format!("mycloud_drop_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (files, notes) = (base.join("vfs/r{x}/A/vfs"), base.join("vfsMeta/r{x}/A/vfs"));
        let cached = [
            ("uploaded", Some(r#"{"Dirty":false}"#)),
            ("d/uploaded", Some(r#"{"Dirty":false}"#)),
            ("d/waiting", Some(r#"{"Dirty":true}"#)),
            ("damaged", Some("{")),
            ("unknown", None),
        ];
        for (name, note) in cached {
            for (dir, content) in [(&files, Some("data")), (&notes, note)] {
                let path = dir.join(name);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                if let Some(content) = content {
                    std::fs::write(path, content).unwrap();
                }
            }
        }
        drop_uploaded_files(&files).unwrap();
        for (name, note) in cached {
            let is_kept = note != cached[0].1;
            assert_eq!(files.join(name).exists(), is_kept, "{name}");
            assert_eq!(
                notes.join(name).exists(),
                is_kept && note.is_some(),
                "{name}"
            );
        }
        drop_uploaded_files(&base.join("elsewhere")).unwrap();
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_only_waiting_uploads_without_a_beginning_are_useless() {
        let base = std::env::temp_dir().join(format!("mycloud_useless_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (files, notes) = (base.join("vfs/r/V"), base.join("vfsMeta/r/V"));
        let mut raw = vec![1; HEADER_SIZE_V3 + 100];
        raw[..MAGIC_V3.len()].copy_from_slice(MAGIC_V3);
        let mut newer = raw.clone();
        newer[MAGIC_V3.len() - 1] = b'4';
        let zeros = vec![0; raw.len()];
        let name = "A".repeat(80);
        let long_name = "B".repeat(300);
        let long = hash_long_cipher_name(&long_name);
        let sidecar = format!("{long}{LONGNAME_SUFFIX}");
        let id = DIRIV_FILENAME;
        // Name, content, size of the part that is there, whether it is useless
        let cases: [(&str, &[u8], usize, bool); 13] = [
            (&name, &raw, raw.len(), false),
            (&name, &newer, raw.len(), false),
            (&name, &zeros, raw.len(), true),
            (&name, &raw[..HEADER_SIZE_V3 - 1], raw.len(), true),
            (&name, b"", raw.len(), true),
            (&name, b"", 0, true),
            // Not downloaded yet
            (&name, &zeros, 10, false),
            (&long, &zeros, raw.len(), true),
            (id, &raw[..HEADER_SIZE_V3], HEADER_SIZE_V3, false),
            (id, &zeros[..HEADER_SIZE_V3], HEADER_SIZE_V3, true),
            (&sidecar, long_name.as_bytes(), long_name.len(), false),
            (
                &sidecar,
                &long_name.as_bytes()[..100],
                long_name.len(),
                true,
            ),
            (".directory", b"", 0, false),
        ];
        for (i, (name, content, part, is_useless)) in cases.into_iter().enumerate() {
            let _ = std::fs::remove_dir_all(&base);
            for dir in [&files, &notes] {
                std::fs::create_dir_all(dir.join("d")).unwrap();
            }
            let (file, note) = (files.join("d").join(name), notes.join("d").join(name));
            std::fs::write(&file, content).unwrap();
            let parts = json!([{ "Pos": 0, "Size": part }]);
            std::fs::write(&note, json!({ "Dirty": true, "Rs": parts }).to_string()).unwrap();
            assert_eq!(
                drop_useless_uploads(&files).unwrap(),
                usize::from(is_useless),
                "case {i}"
            );
            assert_eq!((file.exists(), note.exists()), (!is_useless, !is_useless));
            if !is_useless && name != ".directory" {
                std::fs::remove_file(&file).unwrap();
                assert_eq!(drop_useless_uploads(&files).unwrap(), 1, "case {i}");
                assert!(!note.exists());
            }
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_cache_of_a_run_that_was_cut_off_is_emptied_once() {
        let base = std::env::temp_dir().join(format!("mycloud_open_cache_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let vault = base.join("app/vault");
        let (files, notes) = (base.join("c/vfs/r/V"), base.join("c/vfsMeta/r/V"));
        let fill = || {
            for (name, note) in [
                ("damaged", r#"{"Dirty":false}"#),
                ("new", r#"{"Dirty":true}"#),
            ] {
                for (dir, content) in [(&files, "\0\0"), (&notes, note)] {
                    std::fs::create_dir_all(dir).unwrap();
                    std::fs::write(dir.join(name), content).unwrap();
                }
            }
        };
        let is_cached = |name: &str| files.join(name).exists();
        fill();
        drop_uploaded_files_of_last_run(&vault).unwrap();
        assert!(is_cached("damaged"), "nothing was recorded");

        let mark = open_cache_path(&vault);
        write_file_atomic_0600(&mark, &files.to_string_lossy()).unwrap();
        drop_uploaded_files_of_last_run(&vault).unwrap();
        assert!(!is_cached("damaged") && is_cached("new"));
        assert!(!mark.exists());

        // An empty record says nothing
        fill();
        write_file_atomic_0600(&mark, "").unwrap();
        drop_uploaded_files_of_last_run(&vault).unwrap();
        assert!(is_cached("damaged"));
        assert!(!mark.exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_every_copy_into_the_vault_has_a_content_id_of_its_own() {
        let raw_file = |file_id: u8, nonce: u8, data: u8| {
            let mut raw = vec![data; ContentId::PREFIX_LEN + 50];
            raw[..MAGIC_V3.len()].copy_from_slice(MAGIC_V3);
            raw[HEADER_SIZE_V3 - HEADER_TAG_SIZE - FILE_ID_SIZE..][..FILE_ID_SIZE].fill(file_id);
            raw[HEADER_SIZE_V3..][..CHUNK_NONCE_SIZE_V3].fill(nonce);
            raw.truncate(ContentId::PREFIX_LEN);
            ContentId::from_prefix(&raw).unwrap()
        };
        assert_eq!(raw_file(1, 2, 3), raw_file(1, 2, 3));
        assert_ne!(raw_file(1, 2, 3), raw_file(9, 2, 3));
        assert_ne!(raw_file(1, 2, 3), raw_file(1, 9, 3));
        assert_eq!(
            encode_url_path("[a:b c]/ü#?"),
            "%5Ba%3Ab%20c%5D/%C3%BC%23%3F"
        );
    }

    #[test]
    fn test_uploads_are_found_in_the_notes_of_rclone() {
        let dir = std::env::temp_dir().join(format!("mycloud_test_notes_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(cached_uploads(&dir).unwrap().is_empty());
        std::fs::create_dir_all(dir.join("a/b")).unwrap();
        for (path, notes) in [
            ("a/done", "{\"Size\": 1,\n\t\"Dirty\": false}"),
            ("a/b/waiting", "{\"Size\": 1,\n\t\"Dirty\": true}"),
            ("damaged", "{\"Si"),
        ] {
            std::fs::write(dir.join(path), notes).unwrap();
        }
        let expected = ["a/b/waiting", "damaged"].map(str::to_string);
        assert_eq!(cached_uploads(&dir).unwrap(), BTreeSet::from(expected));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_stop_ends_the_wait_when_rclone_exits() {
        let addr = fake_rc::serve(|command, _| fake_rc::reply(command, true)).await;
        let mut manager = fake_rc::manager(&addr, fake_rc::child("exec sleep 0.2"), LONG);
        assert!(stop(&mut manager).await < Duration::from_millis(200) + AT_ONCE);
    }

    /// Records an upload of the current rclone run in the sync state that belongs to `manager`.
    fn record_upload(manager: &ProcessManager, raw_path: &str) -> PathBuf {
        use crate::home_sync::{
            get_custom_manifest_path, save_manifest, FolderSyncManifest, ManifestEntry,
            PendingUpload, VaultVersion,
        };
        let path = get_custom_manifest_path(&manager.config.target_mount_path, "Work");
        let mount = manager.raw_mounts.current().unwrap();
        let mut manifest = FolderSyncManifest::default();
        let entry = ManifestEntry {
            // Raw files have a header of 64 bytes
            vault: VaultVersion::default(),
            local_mtime_ns: None,
            pending: Some(PendingUpload {
                run: Some(mount.run_id().to_string()),
                raw_path: Some(raw_path.to_string()),
                ..PendingUpload::default()
            }),
        };
        manifest.files.insert("a.txt".to_string(), entry);
        save_manifest(&path, &manifest).unwrap();
        path
    }

    fn is_confirmed(manifest: &Path) -> bool {
        let manifest = crate::home_sync::load_manifest(manifest);
        manifest.files["a.txt"].pending.is_none()
    }

    #[tokio::test]
    async fn test_last_uploads_are_confirmed_after_the_wait() {
        let _lock = crate::home_sync::TEST_SYNC_MUTEX.lock().await;
        let commands = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = Arc::clone(&commands);
        let addr = fake_rc::serve(move |command, params| {
            let mut commands = seen.lock().unwrap();
            commands.push(command.to_string());
            if command != "operations/stat" {
                return fake_rc::reply(command, commands.len() <= 2);
            }
            assert_eq!(params["remote"], "raw/a");
            json!({ "item": { "Name": "a", "Size": 64, "IsDir": false,
                "ModTime": "1970-01-01T00:00:00Z" } })
        })
        .await;
        let mut manager = fake_rc::manager(&addr, fake_rc::child("exec sleep 30"), LONG);
        let manifest = record_upload(&manager, "raw/a");
        assert!(stop(&mut manager).await < AT_ONCE);
        assert!(is_confirmed(&manifest));
        let commands = std::mem::take(&mut *commands.lock().unwrap());
        assert_eq!(commands.last().unwrap(), "operations/stat");
        let _ = std::fs::remove_dir_all(manifest.parent().unwrap().parent().unwrap());
    }

    #[tokio::test]
    async fn test_last_question_does_not_delay_the_stop_for_long() {
        let _lock = crate::home_sync::TEST_SYNC_MUTEX.lock().await;
        // The question never gets an answer, or the upload is never finished
        for uploading in [false, true] {
            let addr = fake_rc::serve(move |command, _| {
                if command.starts_with("operations/") {
                    assert!(!uploading);
                    // Longer than the limit, as if the cloud did not answer
                    std::thread::sleep(Duration::from_millis(700));
                }
                match command {
                    "operations/stat" => json!({ "item": null }),
                    _ => fake_rc::reply(command, uploading),
                }
            })
            .await;
            let wait = Duration::from_millis(100);
            let mut manager = fake_rc::manager(&addr, fake_rc::child("exec sleep 30"), wait);
            manager.stop_limits.last_question = Duration::from_millis(300);
            // The one that is still in the queue has this path
            let manifest = record_upload(&manager, "f");
            let elapsed = stop(&mut manager).await;
            assert!(
                elapsed < Duration::from_millis(700) + AT_ONCE,
                "{elapsed:?}"
            );
            assert!(!is_confirmed(&manifest));
            let _ = std::fs::remove_dir_all(manifest.parent().unwrap().parent().unwrap());
        }
    }

    #[tokio::test]
    async fn test_vault_is_stopped_before_the_wait_which_can_be_cut_short() {
        let addr = fake_rc::serve(|command, _| fake_rc::reply(command, true)).await;
        let mut manager = fake_rc::manager(&addr, fake_rc::child("exec sleep 30"), LONG);
        fake_rc::set_fuse(&mut manager, fake_rc::child("exec sleep 30"));
        let (rclone, fuse) = (manager.rclone_pid(), manager.fuse_pid().unwrap());
        let is_running = |pid: u32| Path::new(&format!("/proc/{pid}")).exists();

        let (stopped_tx, stopped_rx) = tokio::sync::oneshot::channel();
        let cut_short = async {
            // Only once the vault is gone
            stopped_rx.await.unwrap();
            sleep(Duration::from_millis(100)).await;
        };
        let start = tokio::time::Instant::now();
        manager
            .terminate_all(start, cut_short, async |pid| {
                assert_eq!(pid, rclone);
                assert!(is_running(rclone.unwrap()));
                assert!(!is_running(fuse));
                stopped_tx.send(()).unwrap();
            })
            .await;
        assert!(start.elapsed() < Duration::from_millis(100) + AT_ONCE);
        assert!(!manager.has_children());
    }

    /// A process that ignores SIGTERM, once it really does
    async fn stubborn_child() -> Child {
        let mut child =
            fake_rc::child("trap '' TERM; echo ready; while :; do sleep 0.05 >/dev/null; done");
        read_ready(&mut child).await;
        child
    }

    async fn read_ready(child: &mut Child) {
        use tokio::io::AsyncReadExt;
        let mut ready = [0u8; 5];
        let stdout = child.stdout.as_mut().unwrap();
        stdout.read_exact(&mut ready).await.unwrap();
    }

    #[tokio::test]
    async fn test_total_limit_holds_with_processes_that_ignore_sigterm() {
        let addr = fake_rc::serve(|command, _| fake_rc::reply(command, true)).await;
        let mut manager = fake_rc::manager(&addr, stubborn_child().await, LONG);
        manager.fuse_child = Some(stubborn_child().await);
        manager.webdav_child = Some(stubborn_child().await);
        manager.vault_webdav_child = Some(stubborn_child().await);
        let ms = Duration::from_millis;
        manager.stop_limits.total = ms(1700);
        manager.stop_limits.cleanup_reserve = ms(500);
        manager.stop_limits.rclone_min_grace = ms(300);
        // Three of these alone would use up more than there is
        manager.stop_limits.service_grace = ms(700);
        let elapsed = stop(&mut manager).await;
        assert!(elapsed >= ms(1200) && elapsed < ms(1700), "{elapsed:?}");

        // Time that passed since the request counts as well
        manager.rclone_child = Some(stubborn_child().await);
        manager.fuse_child = Some(stubborn_child().await);
        let start = tokio::time::Instant::now();
        manager
            .terminate_all(start - ms(800), std::future::pending(), async |_| {})
            .await;
        assert!(start.elapsed() < ms(900), "{:?}", start.elapsed());
    }

    #[test]
    fn test_stop_limits_fit_together() {
        let limits = StopLimits::new(Duration::from_secs(3));
        // Even if every other service has to be killed, rclone keeps its grace period
        let services = (limits.service_grace + KILL_WAIT) * 3;
        assert!(services + limits.rclone_min_grace + limits.cleanup_reserve < limits.total);
        assert!(KILL_WAIT < limits.cleanup_reserve);
        // At least two seconds are left for the last question after the longest wait for uploads
        let needed = limits.upload_wait + limits.rclone_min_grace + limits.cleanup_reserve;
        assert!(needed + Duration::from_secs(2) < limits.total);
        // A normal stop leaves the full time for uploads
        assert!(
            limits.upload_wait + limits.rclone_min_grace + limits.cleanup_reserve < limits.total
        );
    }

    #[tokio::test]
    async fn test_leftover_that_is_renamed_meanwhile_stays_a_leftover() {
        let renamed = |name: &str| json!({ "queue": [{ "name": name, "id": 1 }] });
        let queues = vec![renamed("a/x"), renamed("b/y"), queue(&[])];
        let (mount, refreshed) = fake_rclone(queues, |_| "OK").await;
        mount.settle_on_start(LONG).await;
        assert!(mount.is_settled());
        assert_eq!(*refreshed.lock().unwrap(), [vec![""], vec!["a", "b"]]);
    }

    #[tokio::test]
    async fn test_uploads_missing_in_the_first_queue_need_a_full_refresh() {
        // The statistics still count an upload, or cannot be read
        for first_stats in [
            json!({ "diskCache": { "uploadsInProgress": 1, "uploadsQueued": 0 } }),
            json!({}),
        ] {
            let full_refreshes = Arc::new(Mutex::new(0));
            let (seen, stats) = (Arc::clone(&full_refreshes), Mutex::new(Some(first_stats)));
            let addr = fake_rc::serve(move |command, params| {
                if command == "vfs/stats" {
                    if let Some(first) = stats.lock().unwrap().take() {
                        return first;
                    }
                }
                *seen.lock().unwrap() += usize::from(params.get("recursive").is_some());
                fake_rc::reply(command, false)
            })
            .await;
            let mount = Arc::new(fake_rc::mount(&addr));
            for _ in 0..3 {
                settle(&mount).await;
            }
            assert!(mount.is_settled());
            assert_eq!(*full_refreshes.lock().unwrap(), 1);
        }
    }

    #[tokio::test]
    async fn test_failures_before_rclone_is_ready_do_not_count() {
        let (mount, refreshed) = fake_rclone(vec![json!({}), queue(&[])], |_| "OK").await;
        mount.ready.store(false, Ordering::SeqCst);
        assert!(!settle(&mount).await);
        assert!(matches!(
            *mount.leftovers.lock().await,
            LeftoverUploads::NotChecked
        ));
        // The broken first reply was not even asked for
        mount.ready.store(true, Ordering::SeqCst);
        assert!(!settle(&mount).await);
        assert!(settle(&mount).await);
        assert_eq!(*refreshed.lock().unwrap(), [["everything"]]);
    }

    #[tokio::test]
    async fn test_start_waits_no_longer_than_the_limit_for_a_hanging_call() {
        // Accepts connections but never answers
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mount = fake_rc::mount(&listener.local_addr().unwrap().to_string());
        let start = tokio::time::Instant::now();
        mount.settle_on_start(Duration::from_millis(200)).await;
        assert!(start.elapsed() < Duration::from_millis(200) + AT_ONCE);
        assert!(!mount.is_settled());
        // What happened to the uploads meanwhile is unknown
        assert!(matches!(
            *mount.leftovers.lock().await,
            LeftoverUploads::Missed
        ));
    }

    #[tokio::test]
    async fn test_mount_settles_in_the_background() {
        let queues = vec![queue(&["a/x"]), queue(&["a/x"]), queue(&[])];
        let (mount, refreshed) = fake_rclone(queues, |_| "OK").await;
        mount.settle_on_start(Duration::from_millis(50)).await;
        assert!(!mount.is_settled());
        let settling = mount.settle_in_background(Duration::from_millis(20));
        tokio::time::timeout(AT_ONCE, settling).await.unwrap();
        assert!(mount.is_settled());
        assert_eq!(*refreshed.lock().unwrap(), [[""], ["a"]]);
        assert!(LEFTOVER_UPLOADS_BACKGROUND_POLL <= Duration::from_secs(2));
    }

    #[tokio::test]
    async fn test_identity_is_not_readable_while_it_is_a_leftover() {
        for (names, readable) in [
            (&["a/x", "a/.aksync_diriv"][..], true),
            (&[VAULT_IDENTITY_FILE][..], false),
        ] {
            let (mount, _) = fake_rclone(vec![queue(names), queue(&[])], |_| "OK").await;
            assert!(!mount.is_identity_readable());
            assert!(!settle(&mount).await);
            assert_eq!(mount.is_identity_readable(), readable, "{names:?}");
            assert!(settle(&mount).await);
            assert!(mount.is_identity_readable());
        }
    }

    #[tokio::test]
    async fn test_interrupted_stop_keeps_the_process_tracked() {
        let mut slot = Some(stubborn_child().await);
        let stopping = terminate_child("test", &mut slot, LONG);
        assert!(tokio::time::timeout(Duration::from_millis(50), stopping)
            .await
            .is_err());
        assert!(slot.is_some());
        terminate_child("test", &mut slot, Duration::ZERO).await;
        assert!(slot.is_none());
    }

    #[tokio::test]
    async fn test_interrupted_start_keeps_the_vault_process_tracked() {
        let mut manager = fake_rc::manager("127.0.0.1:1", fake_rc::child("exec sleep 30"), LONG);
        manager.config.fuse_bin = PathBuf::from("sleep");
        // Runs up to the first await, which is the one that writes the key
        let start = manager.spawn_fuse(&[7; 32]);
        assert!(tokio::time::timeout(Duration::ZERO, start).await.is_err());
        assert!(manager.fuse_pid().is_some());
        stop(&mut manager).await;
    }

    #[tokio::test]
    async fn test_late_stop_does_not_exceed_the_limit_but_lets_processes_react() {
        let long_ago = || tokio::time::Instant::now() - Duration::from_secs(60);
        let mut manager = fake_rc::manager("127.0.0.1:1", stubborn_child().await, LONG);
        let start = tokio::time::Instant::now();
        manager
            .terminate_all(long_ago(), std::future::pending(), async |_| {})
            .await;
        // Not the three seconds that are normally reserved for rclone
        assert!(start.elapsed() < MIN_TERM_GRACE + KILL_WAIT + AT_ONCE);

        let marker = std::env::temp_dir().join(format!("mycloud_test_term_{}", std::process::id()));
        let mut child = fake_rc::child(&format!(
            "trap 'touch {}; exit 0' TERM; echo ready; while :; do sleep 0.02 >/dev/null; done",
            marker.display()
        ));
        read_ready(&mut child).await;
        manager.rclone_child = Some(child);
        manager
            .terminate_all(long_ago(), std::future::pending(), async |_| {})
            .await;
        assert!(marker.exists(), "killed before it could react");
        let _ = std::fs::remove_file(marker);
    }

    #[tokio::test]
    async fn test_looking_for_stale_processes_can_be_interrupted() {
        // Looks like an rclone of AkSync that ignores SIGTERM, so the cleanup waits for three seconds
        let dir = std::env::temp_dir().join(format!("mycloud_test_stale_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("mount"),
            "trap '' TERM; echo ready; while :; do sleep 0.05 >/dev/null; done",
        )
        .unwrap();
        let addr = "127.0.0.1:2";
        let mut stale = Command::new("sh")
            .arg0("rclone")
            .args(["mount", "--rc-addr", addr, "--rc-user", "mycloud"])
            .current_dir(&dir)
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        read_ready(&mut stale).await;

        let start = tokio::time::Instant::now();
        let cleanup = stop_stale_processes(addr);
        assert!(tokio::time::timeout(Duration::from_millis(200), cleanup)
            .await
            .is_err());
        assert!(start.elapsed() < Duration::from_millis(200) + AT_ONCE);
        stale.kill().await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_failed_refresh_of_the_root_leaves_all_files_unknown() {
        static BROKEN: AtomicBool = AtomicBool::new(true);
        let (mount, _) = fake_rclone(vec![queue(&["a/x"])], |_| {
            if BROKEN.load(Ordering::SeqCst) {
                "directory listing failed"
            } else {
                "OK"
            }
        })
        .await;
        let look = mount.look().await;
        assert!(look.queued.is_none() && look.leftovers.is_none());
        BROKEN.store(false, Ordering::SeqCst);
        let look = mount.look().await;
        assert_eq!(look.queued.unwrap(), ["a/x"]);
        assert_eq!(look.leftovers.unwrap(), ["a/x"]);
    }

    #[tokio::test]
    async fn test_finished_leftover_stays_one_until_its_directory_is_refreshed() {
        static BROKEN: AtomicBool = AtomicBool::new(true);
        let queues = vec![queue(&["a/x", "b/y"]), queue(&["b/y"])];
        let (mount, _) = fake_rclone(queues, |dir| {
            if dir == "a" && BROKEN.load(Ordering::SeqCst) {
                "directory listing failed"
            } else {
                "OK"
            }
        })
        .await;
        assert_eq!(mount.look().await.leftovers.unwrap().len(), 2);
        assert_eq!(mount.look().await.leftovers.unwrap().len(), 2);
        BROKEN.store(false, Ordering::SeqCst);
        assert_eq!(mount.look().await.leftovers.unwrap(), ["b/y"]);
    }

    #[test]
    fn test_rfc3339_dates() {
        for (date, secs) in [
            ("1970-01-01T00:00:00Z", 0),
            ("2026-12-27T18:59:04.103649388+03:00", 1_798_387_144),
            ("2026-12-27T15:59:04Z", 1_798_387_144),
            ("2024-02-29T23:59:59-01:30", 1_709_256_599),
            ("1969-12-31T23:59:59Z", -1),
            ("2000-03-01T00:00:00.5Z", 951_868_800),
        ] {
            assert_eq!(parse_rfc3339_secs(date), Some(secs), "{date}");
        }
        for bad in [
            "",
            "2026-12-27",
            "2026-12-27T18:59:04",
            "2026-13-27T18:59:04Z",
            "2026-12-27 18:59:04Z",
            "2026-12-27T18:59:04+0300",
            "+026-12-27T18:59:04Z",
        ] {
            assert_eq!(parse_rfc3339_secs(bad), None, "{bad:?}");
        }
    }

    #[tokio::test]
    async fn test_questions_to_the_cloud() {
        // As returned by rclone v1.76
        let addr = fake_rc::serve(|command, params| {
            if command == "operations/fsinfo" {
                return json!({ "Precision": 3153600000000000000i64, "Features": { "SlowModTime": true } });
            }
            assert_eq!(params["fs"], "t:vault");
            assert_eq!(params["opt"]["noMimeType"], true);
            let item = |name: &str| {
                json!({ "Path": format!("d/{name}"), "Name": name, "Size": 6,
                    "ModTime": "2026-12-27T18:59:04.103649388+03:00", "IsDir": false })
            };
            match (command, params["remote"].as_str().unwrap()) {
                ("operations/list", "d") => {
                    let mut folder = item("sub");
                    folder["Size"] = json!(-1);
                    folder["IsDir"] = json!(true);
                    json!({ "list": [item("a"), item("b"), folder] })
                }
                ("operations/list", "gone") => json!({ "status": 404,
                    "error": "error in ListJSON: directory not found" }),
                ("operations/list", "other") => json!({ "status": 404, "error": "no such remote" }),
                ("operations/stat", "d/a") => json!({ "item": item("a") }),
                ("operations/stat", "x/y") => json!({ "item": null }),
                _ => json!({ "status": 500, "error": "backend is down" }),
            }
        })
        .await;
        let mount = Arc::new(fake_rc::mount(&addr));
        let item = CloudItem {
            size: 6,
            mtime_secs: Some(1_798_387_144),
            is_dir: false,
        };
        let folder = CloudItem {
            size: -1,
            is_dir: true,
            ..item
        };
        let list = mount.cloud_list("d", true, LONG).await.unwrap();
        assert_eq!(
            list,
            BTreeMap::from(
                [("a", item), ("b", item), ("sub", folder)].map(|(n, i)| (n.to_string(), i))
            )
        );
        assert!(mount
            .cloud_list("gone", true, LONG)
            .await
            .unwrap()
            .is_empty());
        for failing in ["other", "broken"] {
            assert!(mount.cloud_list(failing, true, LONG).await.is_err());
        }
        assert_eq!(mount.cloud_stat("d/a", LONG).await.unwrap(), Some(item));
        assert_eq!(mount.cloud_stat("x/y", LONG).await.unwrap(), None);
        let error = mount.cloud_stat("z", LONG).await.unwrap_err();
        assert!(error.contains("backend is down"), "{error}");
        let dates = mount.cloud_dates(LONG).await.unwrap();
        assert_eq!(
            dates,
            CloudDates {
                kept: false,
                slow: true,
                copies: false,
                moves_folders: false
            }
        );
    }

    #[test]
    fn test_unexpected_answers_of_the_cloud_are_errors() {
        for bad in [
            json!({}),
            json!({ "list": "x" }),
            json!({ "list": [{ "Name": "a" }] }),
            json!({ "list": [{ "Name": "a", "Size": 1 }] }),
        ] {
            assert!(parse_cloud_list(&bad).is_err(), "{bad}");
        }
        assert!(parse_cloud_list(&json!({ "list": null }))
            .unwrap()
            .is_empty());
        assert!(parse_cloud_stat(&json!({})).is_err());
        assert!(parse_cloud_dates(&json!({})).is_err());
        let undated = json!({ "item": { "Name": "a", "Size": 1, "ModTime": "", "IsDir": false } });
        assert_eq!(
            parse_cloud_stat(&undated).unwrap().unwrap().mtime_secs,
            None
        );
    }

    #[test]
    fn test_reserve_is_a_twentieth_but_at_most_two_gibibytes() {
        let gib = 1024 * 1024 * 1024;
        let reserve = |total| {
            let space = FileSystemSpace {
                total,
                available: 0,
            };
            space.reserve()
        };
        assert_eq!(reserve(20 * gib), gib);
        assert_eq!(reserve(40 * gib), 2 * gib);
        assert_eq!(reserve(900 * gib), 2 * gib);
    }

    #[test]
    fn test_space_of_a_missing_directory_is_that_of_its_parent() {
        let dir = std::env::temp_dir();
        let space = FileSystemSpace::of(&dir.join("does/not/exist/aksync")).unwrap();
        assert_eq!(space.total, FileSystemSpace::of(&dir).unwrap().total);
        assert!(space.available <= space.total);
    }

    #[tokio::test]
    async fn test_cache_directory_is_asked_once_per_run() {
        let asked = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let counter = Arc::clone(&asked);
        let addr = fake_rc::serve(move |_, _| {
            // The first answer is of no use
            match counter.fetch_add(1, Ordering::SeqCst) {
                0 => json!({ "diskCache": {} }),
                _ => json!({ "diskCache": { "path": "/c/vfs/remote" } }),
            }
        })
        .await;
        let mount = Arc::new(fake_rc::mount(&addr));
        assert_eq!(mount.cache_dir().await, default_rclone_cache_dir());
        for _ in 0..3 {
            let dir = mount.cache_dir().await.unwrap();
            assert_eq!(dir, Path::new("/c/vfs/remote"));
        }
        assert_eq!(asked.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn test_file_manager_places_off_does_not_report_missing_or_spawn_webdav() {
        let mut manager = fake_rc::manager("127.0.0.1:1", fake_rc::child("exec sleep 30"), LONG);
        assert!(!manager.file_manager_places_enabled());
        assert_eq!(manager.missing_webdav(false), None);
        assert_eq!(manager.missing_webdav(true), None);
        assert_eq!(fake_rc::places(&manager), [None, None]);

        let result = manager.start_services(&[0u8; 32], true).await;
        assert!(result.is_err(), "fuse_bin is 'false' in fake_rc::manager");
        assert!(manager.webdav_pid().is_none());
        assert!(manager.vault_webdav_pid().is_none());
        assert_eq!(fake_rc::places(&manager), [None, None]);
    }

    #[tokio::test]
    async fn test_file_manager_places_off_clears_bookmarks_and_drains_cloud_uploads() {
        let uploading = Arc::new(AtomicBool::new(true));
        let flag = Arc::clone(&uploading);
        let addr =
            fake_rc::serve(move |command, _| fake_rc::reply(command, flag.load(Ordering::SeqCst)))
                .await;
        let mut manager = fake_rc::manager(&addr, fake_rc::child("exec sleep 30"), LONG);
        let cache = manager.cloud_place_cache_override.clone().unwrap();
        let meta = cache.join("vfsMeta/remote");
        std::fs::create_dir_all(&meta).unwrap();
        let note = meta.join("pending.txt");
        std::fs::write(&note, r#"{"Dirty":true}"#).unwrap();

        manager.config.file_manager_places = true;
        fake_rc::set_cloud_place(&mut manager, &addr, fake_rc::child("exec sleep 30"));
        manager.vault_webdav_child = Some(fake_rc::child("exec sleep 30"));
        manager.cloud_place.url = Some("webdav://127.0.0.1:8765/aksync_test/".to_string());
        manager.vault_place.url = Some("webdav://127.0.0.1:8766/aksync_test/".to_string());

        // Switching off clears bookmarks and stops vault WebDAV immediately, but keeps cloud WebDAV
        // running while uploads are still pending in its cache.
        manager.sync_file_manager_places(false, false).await;
        assert_eq!(fake_rc::places(&manager), [None, None]);
        assert!(manager.vault_webdav_pid().is_none());
        assert!(manager.webdav_pid().is_some());
        assert!(note.exists(), "cloud upload cache must never be deleted");

        // Once the upload cache is clean and RC reports no pending uploads, cloud WebDAV stops.
        std::fs::write(&note, r#"{"Dirty":false}"#).unwrap();
        uploading.store(false, Ordering::SeqCst);
        manager.sync_file_manager_places(false, false).await;
        assert!(manager.webdav_pid().is_none());
        assert!(note.exists(), "cloud upload cache must never be deleted");

        let _ = std::fs::remove_dir_all(cache.parent().unwrap());
    }

    #[test]
    fn test_own_bookmark_removal_keeps_user_bookmarks_when_places_off() {
        let patterns = own_place_patterns("/home/u", "", "127.0.0.1:8765", "127.0.0.1:8766");
        let mut xbel = format!(
            "<xbel>\n\
             <bookmark href=\"file:///home/u/Documents\"><title>Docs</title></bookmark>\n\
             {}\
             <bookmark href=\"webdav://127.0.0.1:8766/aksync_tok/\"><title>AkSync</title><info><metadata owner=\"http://www.kde.org\"><ID>mycloud-vault-webdav</ID></metadata></info></bookmark>\n\
             </xbel>\n",
            format_kde_cloud_bookmark("webdav://127.0.0.1:8765/aksync_tok/", "Google Drive")
        );
        remove_bookmarks_matching(&mut xbel, &patterns);
        assert_eq!(xbel.matches("</bookmark>").count(), 1);
        assert!(xbel.contains("file:///home/u/Documents"));
        assert!(!xbel.contains("mycloud-gdrive-webdav"));
        assert!(!xbel.contains("mycloud-vault-webdav"));
    }

    #[tokio::test]
    async fn test_initial_refresh_waits_for_job_and_not_second_cycle() {
        let polls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let polls_srv = Arc::clone(&polls);
        let addr = fake_rc::serve(move |command, params| match command {
            "vfs/refresh" if params.get("_async").is_some() => json!({ "jobid": 42 }),
            "job/status" => {
                assert_eq!(
                    params.get("jobid").and_then(serde_json::Value::as_u64),
                    Some(42)
                );
                let n = polls_srv.fetch_add(1, Ordering::SeqCst);
                if n < 2 {
                    json!({ "finished": false, "success": false })
                } else {
                    json!({ "finished": true, "success": true })
                }
            }
            other => fake_rc::reply(other, false),
        })
        .await;
        let mut mount = fake_rc::mount(&addr);
        mount.prewarm = true;
        mount.settle_on_start(Duration::from_secs(5)).await;
        assert!(mount.is_settled());

        mount
            .wait_for_initial_refresh_with(
                Duration::from_millis(10),
                Duration::from_secs(5),
                std::future::pending(),
            )
            .await;
        assert_eq!(polls.load(Ordering::SeqCst), 3);

        // Second cycle must not wait or poll again.
        mount
            .wait_for_initial_refresh_with(
                Duration::from_millis(10),
                Duration::from_secs(5),
                std::future::pending(),
            )
            .await;
        assert_eq!(polls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn test_initial_refresh_ends_on_failure() {
        let polls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let polls_srv = Arc::clone(&polls);
        let addr = fake_rc::serve(move |command, params| match command {
            "vfs/refresh" if params.get("_async").is_some() => json!({ "jobid": 7 }),
            "job/status" => {
                polls_srv.fetch_add(1, Ordering::SeqCst);
                json!({ "status": 200, "finished": true, "success": false, "error": "boom" })
            }
            other => fake_rc::reply(other, false),
        })
        .await;
        let mut mount = fake_rc::mount(&addr);
        mount.prewarm = true;
        mount.settle_on_start(Duration::from_secs(5)).await;

        mount
            .wait_for_initial_refresh_with(
                Duration::from_millis(50),
                Duration::from_secs(5),
                std::future::pending(),
            )
            .await;
        assert_eq!(polls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn test_initial_refresh_ends_on_time_limit() {
        let polls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let polls_srv = Arc::clone(&polls);
        let addr = fake_rc::serve(move |command, params| match command {
            "vfs/refresh" if params.get("_async").is_some() => json!({ "jobid": 9 }),
            "job/status" => {
                polls_srv.fetch_add(1, Ordering::SeqCst);
                json!({ "finished": false, "success": false })
            }
            other => fake_rc::reply(other, false),
        })
        .await;
        let mut mount = fake_rc::mount(&addr);
        mount.prewarm = true;
        mount.settle_on_start(Duration::from_secs(5)).await;

        let started = tokio::time::Instant::now();
        mount
            .wait_for_initial_refresh_with(
                Duration::from_millis(20),
                Duration::from_millis(80),
                std::future::pending(),
            )
            .await;
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(polls.load(Ordering::SeqCst) >= 1);
    }

    #[tokio::test]
    async fn test_initial_refresh_ends_on_cancel() {
        let polls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let polls_srv = Arc::clone(&polls);
        let addr = fake_rc::serve(move |command, params| match command {
            "vfs/refresh" if params.get("_async").is_some() => json!({ "jobid": 11 }),
            "job/status" => {
                polls_srv.fetch_add(1, Ordering::SeqCst);
                json!({ "finished": false, "success": false })
            }
            other => fake_rc::reply(other, false),
        })
        .await;
        let mut mount = fake_rc::mount(&addr);
        mount.prewarm = true;
        mount.settle_on_start(Duration::from_secs(5)).await;

        let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
        let cancel = async {
            let _ = cancel_rx.await;
        };
        let wait_task = tokio::spawn(async move {
            mount
                .wait_for_initial_refresh_with(
                    Duration::from_secs(5),
                    Duration::from_secs(30),
                    cancel,
                )
                .await;
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        let _ = cancel_tx.send(());
        tokio::time::timeout(Duration::from_secs(2), wait_task)
            .await
            .expect("wait did not exit on cancel")
            .unwrap();
        assert_eq!(polls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn test_initial_refresh_skips_while_unsettled() {
        let polls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let polls_srv = Arc::clone(&polls);
        let addr = fake_rc::serve(move |command, params| match command {
            "vfs/refresh" if params.get("_async").is_some() => json!({ "jobid": 13 }),
            "job/status" => {
                polls_srv.fetch_add(1, Ordering::SeqCst);
                json!({ "finished": false, "success": false })
            }
            other => fake_rc::reply(other, false),
        })
        .await;
        let mut mount = fake_rc::mount(&addr);
        mount.prewarm = true;
        // Not settled: must not wait.
        assert!(!mount.is_settled());
        mount
            .wait_for_initial_refresh_with(
                Duration::from_millis(10),
                Duration::from_secs(5),
                std::future::pending(),
            )
            .await;
        assert_eq!(polls.load(Ordering::SeqCst), 0);
    }
}
