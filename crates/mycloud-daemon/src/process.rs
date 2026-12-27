use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::process::{Child, Command};
use tokio::time::sleep;
use tracing::{info, warn};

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

/// Awaits until TCP address is accepting connections
pub async fn wait_tcp_port_ready(addr: &str, timeout: Duration) -> bool {
    let start = tokio::time::Instant::now();
    while start.elapsed() < timeout {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            return true;
        }
        sleep(Duration::from_millis(100)).await;
    }
    warn!("TCP port ready check timed out for address: {}", addr);
    false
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
        lines.push(format!("file://{home}/.local/share/mycloud/vault MyCloud"));
    }
    let new_content: String = lines.iter().map(|l| format!("{l}\n")).collect();
    if new_content != existing {
        let _ = write_file_atomic_0600(&bookmarks_path, &new_content);
    }
}

/// Registers the cloud drive and the decrypted vault (both local WebDAV) in the Dolphin Places panel
pub fn update_kde_places(
    webdav_user: &str,
    webdav_addr: &str,
    vault_webdav_addr: &str,
    webdav_token: &str,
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

            let gdrive_bind = ensure_localhost_addr(webdav_addr);
            let vault_bind = ensure_localhost_addr(vault_webdav_addr);

            let has_pass = std::env::var("MYCLOUD_WEBDAV_PASS")
                .map(|v| !v.is_empty())
                .unwrap_or(false);

            let token = webdav_token.trim();
            let gdrive_url = if has_pass && !webdav_user.is_empty() {
                format!("webdav://{}@{}/", webdav_user, gdrive_bind)
            } else if !token.is_empty() {
                format!("webdav://{}/aksync_{}/", gdrive_bind, token)
            } else if !webdav_user.is_empty() {
                format!("webdav://{}@{}/", webdav_user, gdrive_bind)
            } else {
                format!("webdav://{}/", gdrive_bind)
            };

            let vault_url = if has_pass && !webdav_user.is_empty() {
                format!("webdav://{}@{}/", webdav_user, vault_bind)
            } else if !token.is_empty() {
                format!("webdav://{}/aksync_{}/", vault_bind, token)
            } else if !webdav_user.is_empty() {
                format!("webdav://{}@{}/", webdav_user, vault_bind)
            } else {
                format!("webdav://{}/", vault_bind)
            };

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

            additions.push_str(&format_kde_cloud_bookmark(&gdrive_url, provider_title));

            additions.push_str(&format!(
                " <bookmark href=\"{}\">\n  <title>MyCloud</title>\n  <info>\n   <metadata owner=\"http://freedesktop.org\">\n    <bookmark:icon name=\"security-high\"/>\n   </metadata>\n   <metadata owner=\"http://www.kde.org\">\n    <ID>mycloud-vault-webdav</ID>\n    <isSystemItem>false</isSystemItem>\n    <IsHidden>false</IsHidden>\n   </metadata>\n  </info>\n </bookmark>\n",
                escape_xml(&vault_url)
            ));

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
    speed: Option<f64>,
    /// Only set for uploads: a download goes to the reading program, not to another remote
    #[serde(rename = "dstFs")]
    dst_fs: Option<String>,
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

/// Starts a full recursive refresh of the raw mount. rclone runs it as a background job: on a large vault
/// it takes minutes, and it would be cancelled as soon as an HTTP client gave up waiting.
pub async fn start_raw_refresh(rc_addr: &str, rc_user: &str, rc_pass: &str) {
    let result = async {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()?
            .post(format!("http://{rc_addr}/vfs/refresh"))
            .basic_auth(rc_user, Some(rc_pass))
            .json(&serde_json::json!({ "recursive": "true", "_async": true }))
            .send()
            .await?
            .error_for_status()
    }
    .await;
    match result {
        Ok(_) => info!("Refreshing the rclone directory cache in the background"),
        Err(e) => warn!("Could not start the rclone directory refresh: {}", e),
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
    pub htpasswd_path: PathBuf,
    pub bwlimit: String,
    pub optimizations: crate::config::OptimizationConfig,
}

/// Orchestrates the lifecycles of rclone, WebDAV, and mycloud-fuse subprocesses
pub struct ProcessManager {
    config: ProcessConfig,
    rclone_child: Option<Child>,
    fuse_child: Option<Child>,
    webdav_child: Option<Child>,
    vault_webdav_child: Option<Child>,
    http_client: reqwest::Client,
    /// Separate client with a long timeout for Drive's slow `operations/about` call
    about_client: reqwest::Client,
    last_about_attempt: Arc<tokio::sync::RwLock<Option<tokio::time::Instant>>>,
    /// Set to true if the active backend reports that `operations/about` is unsupported (e.g. S3/WebDAV)
    about_unsupported: Arc<AtomicBool>,
    /// Last successfully fetched (used, total) storage quota in bytes
    cached_quota: Arc<tokio::sync::RwLock<(u64, u64)>>,
    /// Backoff for the vault itself (rclone mount and mycloud-fuse)
    pub core_backoff: RestartBackoff,
    /// Backoff for the WebDAV servers, which the vault works without
    pub webdav_backoff: RestartBackoff,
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

/// Sends SIGTERM and falls back to SIGKILL if the process is still running after `timeout`.
async fn terminate_child(name: &str, child: &mut Option<Child>, timeout: Duration) {
    let Some(mut child) = child.take() else {
        return;
    };
    if let Some(pid) = child.id() {
        info!("Sending SIGTERM to {} (PID {})", name, pid);
        // SAFETY: plain signal to our own child, which has not been reaped yet.
        unsafe {
            libc::kill(pid as i32, libc::SIGTERM);
        }
    }
    if tokio::time::timeout(timeout, child.wait()).await.is_ok() {
        info!("{} exited cleanly", name);
    } else {
        warn!("{} did not exit within timeout, sending SIGKILL", name);
        let _ = child.kill().await;
    }
}

impl ProcessManager {
    /// Takes over the user's current connection settings; they apply to services started from now on.
    pub async fn apply_connection(&mut self, cfg: &crate::config::DaemonConfig) {
        let changed = self.config.rclone_remote != cfg.rclone_remote
            || self.config.cloud_provider != cfg.cloud_provider
            || self.config.rclone_root_prefix != cfg.rclone_root_prefix;
        if changed {
            self.about_unsupported.store(false, Ordering::Relaxed);
            *self.last_about_attempt.write().await = None;
            *self.cached_quota.write().await = (0, 0);
        }
        self.config.rclone_remote = cfg.rclone_remote.clone();
        self.config.cloud_provider = cfg.cloud_provider.clone();
        self.config.rclone_root_prefix = cfg.rclone_root_prefix.clone();
        self.config.vault_name = cfg.vault_name.clone();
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

        Self {
            config,
            rclone_child: None,
            fuse_child: None,
            webdav_child: None,
            vault_webdav_child: None,
            http_client,
            about_client,
            last_about_attempt: Arc::new(tokio::sync::RwLock::new(None)),
            about_unsupported: Arc::new(AtomicBool::new(false)),
            cached_quota: Arc::new(tokio::sync::RwLock::new((0, 0))),
            core_backoff: RestartBackoff::default(),
            webdav_backoff: RestartBackoff::default(),
        }
    }

    fn refresh_htpasswd_from_kwallet(&mut self) -> std::io::Result<()> {
        if let Some(kw_pass) = read_kwallet_webdav_password(
            &self.config.webdav_user,
            &self.config.webdav_addr,
            &self.config.vault_webdav_addr,
        ) {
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
        let user = if basic_auth_enabled() {
            self.config.webdav_user.as_str()
        } else {
            ""
        };
        update_kde_places(
            user,
            &self.config.webdav_addr,
            &self.config.vault_webdav_addr,
            &self.config.webdav_pass,
            &self.provider_title(),
        );
    }

    /// Spawns rclone WebDAV server providing flat network access to Google Drive for Dolphin
    pub async fn spawn_webdav(&mut self) -> Result<u32, ProcessError> {
        cleanup_stale_port_processes(&self.config.webdav_addr);
        cleanup_stale_port_processes(&self.config.webdav_rc_addr);

        let has_pass = basic_auth_enabled();
        if has_pass {
            self.refresh_htpasswd_from_kwallet()?;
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

        // Dolphin reports a copy as finished once it is in this cache, so it must outlive a logout
        let webdav_cache = persistent_cache_dir("rclone_webdav_gdrive");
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
            .arg("--vfs-cache-max-age")
            .arg(&self.config.optimizations.vfs.cache_max_age)
            .arg("--vfs-read-chunk-size")
            .arg(&self.config.optimizations.vfs.read_chunk_size)
            .arg("--vfs-read-chunk-size-limit")
            .arg(&self.config.optimizations.vfs.read_chunk_size_limit)
            .arg("--dir-cache-time")
            .arg(&self.config.optimizations.cache.dir_cache_time)
            .arg("--poll-interval")
            .arg(&self.config.optimizations.cache.poll_interval);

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

        let ready = wait_tcp_port_ready(&bind_addr, Duration::from_secs(5)).await;
        if !ready {
            warn!("WebDAV port {} not ready within 5s", bind_addr);
        }
        self.update_places();

        Ok(pid)
    }

    /// Spawns rclone subprocess mounting the device-specific vault folder
    pub async fn spawn_rclone(&mut self) -> Result<u32, ProcessError> {
        cleanup_stale_port_processes(&self.config.rc_addr);

        let vault_subpath = get_remote_vault_path(&self.config.vault_name);
        let vault_remote = format_remote_spec(
            &self.config.rclone_remote,
            self.config.rclone_root_prefix.as_deref(),
            Some(&vault_subpath),
        );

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
            .arg("--vfs-cache-max-age")
            .arg(&self.config.optimizations.vfs.cache_max_age)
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
            if self.webdav_pid().is_none() {
                if let Err(e) = self.spawn_webdav().await {
                    warn!("Failed to spawn rclone WebDAV: {}", e);
                }
            }
            if self.rclone_pid().is_none() {
                // A vault left over from the previous rclone would keep using its dead mount
                self.stop_vault().await;
                self.spawn_rclone().await?;
                if let Err(e) = self.wait_rclone_ready().await {
                    self.stop_rclone().await;
                    return Err(e);
                }
                self.warm_vfs_cache();
            }
        }
        if self.fuse_pid().is_none() {
            self.spawn_fuse(key).await?;
        } else if self.vault_webdav_pid().is_none() {
            if let Err(e) = self.spawn_vault_webdav().await {
                warn!("Failed to spawn Vault WebDAV server: {}", e);
            }
        }
        Ok(())
    }

    /// Waits until the raw mount is in the kernel mount table and rclone answers on its RC API.
    async fn wait_rclone_ready(&mut self) -> Result<(), ProcessError> {
        let (timeout, retry_interval) = self.ready_timing();
        wait_for_mount(
            "rclone",
            &mut self.rclone_child,
            &self.config.raw_mount_path,
            "fuse",
            timeout,
            retry_interval,
        )
        .await?;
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

    /// Loads the directory tree of the raw mount into rclone's cache in the background, so that opening
    /// folders is fast from the start.
    fn warm_vfs_cache(&self) {
        if !self.config.optimizations.features.enable_vfs_prewarm {
            info!("VFS directory cache pre-warming disabled by optimizations config.");
            return;
        }

        let (addr, user, pass) = (
            self.config.rc_addr.clone(),
            self.config.rc_user.clone(),
            self.config.rc_pass.clone(),
        );
        tokio::spawn(async move {
            start_raw_refresh(&addr, &user, &pass).await;
        });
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
            .stdin(Stdio::piped())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());

        let mut child = cmd.spawn().map_err(|e| ProcessError::SpawnFailed {
            name: "mycloud-fuse",
            source: e,
        })?;

        // Write 32-byte key to child stdin and close pipe
        if let Some(mut stdin) = child.stdin.take() {
            use tokio::io::AsyncWriteExt;
            stdin.write_all(key).await.map_err(ProcessError::Io)?;
            stdin.flush().await.map_err(ProcessError::Io)?;
            drop(stdin);
        }

        let pid = child.id().unwrap_or(0);
        info!("mycloud-fuse spawned successfully with PID {}", pid);
        self.fuse_child = Some(child);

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
            // Drop the child so the supervisor sees a missing service and retries
            if let Some(mut fuse) = self.fuse_child.take() {
                let _ = fuse.kill().await;
            }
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

        if let Err(e) = self.spawn_vault_webdav().await {
            warn!("Failed to spawn Vault WebDAV server: {}", e);
        }

        Ok(pid)
    }

    /// Spawns the rclone WebDAV server that shows the decrypted vault under Remote in Dolphin
    pub async fn spawn_vault_webdav(&mut self) -> Result<u32, ProcessError> {
        cleanup_stale_port_processes(&self.config.vault_webdav_addr);

        let has_pass = basic_auth_enabled();
        if has_pass {
            self.refresh_htpasswd_from_kwallet()?;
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

        let ready = wait_tcp_port_ready(&vault_bind_addr, Duration::from_secs(5)).await;
        if !ready {
            warn!("Vault WebDAV port {} not ready within 5s", vault_bind_addr);
        }
        self.update_places();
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

    /// Returns the WebDAV server that is not running, if any
    pub fn missing_webdav(&self, skip_rclone: bool) -> Option<&'static str> {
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

    fn sigterm_timeout(&self) -> Duration {
        Duration::from_secs(self.config.optimizations.process.sigterm_timeout_secs)
    }

    /// Stops the decrypted vault: its WebDAV server, then mycloud-fuse
    async fn stop_vault(&mut self) {
        let timeout = self.sigterm_timeout();
        terminate_child("vault-webdav", &mut self.vault_webdav_child, timeout).await;
        terminate_child("mycloud-fuse", &mut self.fuse_child, timeout).await;
        unmount_path_lazy(&self.config.target_mount_path);
    }

    /// Stops the raw cloud mount, giving rclone time to finish writing
    async fn stop_rclone(&mut self) {
        let timeout = self.sigterm_timeout().max(Duration::from_secs(10));
        terminate_child("rclone", &mut self.rclone_child, timeout).await;
        unmount_path_lazy(&self.config.raw_mount_path);
    }

    /// Sends SIGTERM to all child processes and cleans up mount points
    pub async fn terminate_all(&mut self) {
        info!("Initiating graceful termination of child processes");
        let timeout = self.sigterm_timeout();
        terminate_child("rclone-webdav", &mut self.webdav_child, timeout).await;
        // The vault first: it writes to the raw mount
        self.stop_vault().await;
        self.stop_rclone().await;

        // Leave no dead links in the Places panel and no password file behind
        remove_kde_places(
            &self.config.webdav_user,
            &self.config.webdav_addr,
            &self.config.vault_webdav_addr,
        );
        let _ = std::fs::remove_file(&self.config.htpasswd_path);

        info!("All child processes and mounts successfully terminated");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
