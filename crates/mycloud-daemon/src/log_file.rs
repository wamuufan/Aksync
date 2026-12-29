//! The log file of all AkSync programs.
//!
//! The daemon sends its own output there, and rclone and `mycloud-fuse` inherit it. The launcher does the same for the window.
//! Everybody appends, so the file can be cut to nothing while they are writing. By default only warnings and errors
//! are written. They name files, but never show what is in them, and only the user can read the log.

use std::fs::{File, OpenOptions};
use std::io::IsTerminal;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use tracing::warn;

/// What is logged if `RUST_LOG` is not set: warnings and errors, and when the daemon starts and stops. `fuser` warns
/// about every kind of question that `mycloud-fuse` does not need to answer.
const DEFAULT_FILTER: &str = "warn,aksync=info,fuser=error";
/// The file is set aside when it is larger, so both together need about twice as much
const MAX_BYTES: u64 = 2 * 1024 * 1024;
const CHECK_INTERVAL: Duration = Duration::from_secs(15);

/// Path of the older half of the log
fn old_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".1");
    path.with_file_name(name)
}

fn open(path: &Path) -> std::io::Result<File> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)?;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    Ok(file)
}

/// Sends the output of this process and of all that it starts to the file.
fn redirect_output(path: &Path) -> std::io::Result<()> {
    let file = open(path)?;
    for target in [libc::STDOUT_FILENO, libc::STDERR_FILENO] {
        // SAFETY: both descriptors are open, and `dup2` replaces the standard one in a single step.
        if unsafe { libc::dup2(file.as_raw_fd(), target) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Moves the content aside if the file has become too large. The file itself stays, because other programs have it open.
fn rotate(path: &Path, max_bytes: u64) -> std::io::Result<bool> {
    let file = match OpenOptions::new().write(true).open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    if file.metadata()?.len() <= max_bytes {
        return Ok(false);
    }
    let old = old_path(path);
    // Also copies the permissions
    std::fs::copy(path, &old)?;
    file.set_len(0)?;
    Ok(true)
}

/// Starts logging, to `path` if there is one. Must be called once, before anything is logged.
pub fn start(path: Option<&Path>) {
    let redirected = path.map(|path| {
        // Before the first line, for the case that the last run wrote a lot
        rotate(path, MAX_BYTES).and_then(|_| redirect_output(path))
    });
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(DEFAULT_FILTER));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(std::io::stdout().is_terminal())
        .init();
    if let Some(Err(e)) = redirected {
        warn!("Could not write the log file {path:?}: {e}");
    }
}

/// Keeps the file small for as long as the daemon runs.
pub async fn keep_small(path: PathBuf) {
    let mut checks = tokio::time::interval(CHECK_INTERVAL);
    loop {
        checks.tick().await;
        let path = path.clone();
        let rotated = tokio::task::spawn_blocking(move || rotate(&path, MAX_BYTES)).await;
        if let Ok(Err(e)) = rotated {
            warn!("Could not cut the log file: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn a_large_log_is_set_aside_while_others_write_to_it() {
        let dir = std::env::temp_dir().join(format!("aksync_log_{}", std::process::id()));
        // Left over from an earlier run
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("state/aksync.log");
        assert!(!rotate(&path, 10).unwrap(), "there is none yet");

        let mut writer = open(&path).unwrap();
        writer.write_all(b"short").unwrap();
        assert!(!rotate(&path, 10).unwrap());
        writer.write_all(b", and now longer").unwrap();
        assert!(rotate(&path, 10).unwrap());
        writer.write_all(b"after").unwrap();
        let read = |path: &Path| std::fs::read_to_string(path).unwrap();
        assert_eq!(read(&path), "after", "no gap at the beginning");
        assert_eq!(read(&old_path(&path)), "short, and now longer");

        writer.write_all(b" and more text").unwrap();
        assert!(rotate(&path, 10).unwrap());
        assert_eq!(read(&old_path(&path)), "after and more text");
        for file in [&path, &old_path(&path)] {
            let mode = std::fs::metadata(file).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_default_filter_is_valid() {
        assert!(tracing_subscriber::EnvFilter::try_new(DEFAULT_FILTER).is_ok());
    }
}
