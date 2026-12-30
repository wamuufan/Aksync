//! Builds filenames for files moved into the vault Trash.
//!
//! Every deleted file carries the local timestamp and a sanitized computer name before its
//! extension so that two computers deleting the same path in the same second never overwrite
//! each other on WebDAV servers.

use std::path::Path;
use std::sync::OnceLock;

const MAX_FILENAME_BYTES: usize = 255;
const MAX_HOST_TAG_LEN: usize = 20;
const FALLBACK_HOST_TAG: &str = "computer";

/// Cuts `s` to at most `max_bytes` bytes without splitting a UTF-8 character.
pub fn truncate_utf8_to_max_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Normalizes a hostname to lowercase ASCII `a-z0-9-`, at most 20 characters, falling back to
/// `"computer"` if nothing remains.
pub fn sanitize_host_name(raw: &str) -> String {
    let filtered: String = raw
        .chars()
        .map(|c| c.to_ascii_lowercase())
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-')
        .take(MAX_HOST_TAG_LEN)
        .collect();
    let trimmed = filtered.trim_matches('-');
    if trimmed.is_empty() {
        FALLBACK_HOST_TAG.to_string()
    } else {
        trimmed.to_string()
    }
}

/// Returns the sanitized local hostname, queried once per process.
pub fn local_host_tag() -> &'static str {
    static HOST_TAG: OnceLock<String> = OnceLock::new();
    HOST_TAG.get_or_init(|| {
        read_system_hostname().map_or_else(
            || FALLBACK_HOST_TAG.to_string(),
            |name| sanitize_host_name(&name),
        )
    })
}

#[cfg(unix)]
fn read_system_hostname() -> Option<String> {
    let mut buf = [0u8; 256];
    // SAFETY: `buf` is a valid, writable buffer of `buf.len()` bytes; `gethostname` writes at most
    // that many bytes and returns 0 on success.
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
    if rc != 0 {
        return None;
    }
    buf[buf.len() - 1] = 0;
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    Some(String::from_utf8_lossy(&buf[..end]).into_owned())
}

#[cfg(not(unix))]
fn read_system_hostname() -> Option<String> {
    None
}

/// Formats `unix_secs` in the computer's local timezone as `YYYY-MM-DD_HH-MM-SS`.
#[cfg(unix)]
pub fn format_local_timestamp(unix_secs: i64) -> String {
    let t = unix_secs as libc::time_t;
    let mut tm = std::mem::MaybeUninit::<libc::tm>::zeroed();
    // SAFETY: `t` and `tm` are valid pointers; `localtime_r` is thread-safe and initializes `tm`
    // when it returns a non-null pointer.
    let res = unsafe { libc::localtime_r(&t, tm.as_mut_ptr()) };
    if res.is_null() {
        return unix_secs.max(0).to_string();
    }
    // SAFETY: `localtime_r` returned non-null, so `tm` is fully initialized.
    let tm = unsafe { tm.assume_init() };
    format!(
        "{:04}-{:02}-{:02}_{:02}-{:02}-{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    )
}

#[cfg(not(unix))]
pub fn format_local_timestamp(unix_secs: i64) -> String {
    unix_secs.max(0).to_string()
}

/// Formats a Trash filename for a deleted file using an explicit timestamp and host name.
///
/// `attempt` is 0-indexed: attempt 0 has no counter, attempt 1 adds `-2`, attempt 2 adds `-3`, etc.
/// Names exceeding 255 bytes are truncated in the stem on a UTF-8 character boundary.
/// Existing `.deleted-...` marks in `name` are left intact (never parsed or stripped).
pub fn format_deleted_filename(name: &str, timestamp: &str, host: &str, attempt: usize) -> String {
    let host_tag = sanitize_host_name(host);
    let tag = if attempt == 0 {
        format!(".deleted-{timestamp}-{host_tag}")
    } else {
        format!(".deleted-{timestamp}-{host_tag}-{}", attempt + 1)
    };

    let path = Path::new(name);
    if let (Some(stem), Some(ext)) = (
        path.file_stem().and_then(|s| s.to_str()),
        path.extension()
            .and_then(|e| e.to_str())
            .filter(|e| !e.is_empty()),
    ) {
        let suffix = format!("{tag}.{ext}");
        let max_stem_bytes = MAX_FILENAME_BYTES.saturating_sub(suffix.len());
        let truncated_stem = truncate_utf8_to_max_bytes(stem, max_stem_bytes);
        let candidate = format!("{truncated_stem}{suffix}");
        if candidate.len() <= MAX_FILENAME_BYTES {
            return candidate;
        }
    }

    let max_name_bytes = MAX_FILENAME_BYTES.saturating_sub(tag.len());
    let truncated_name = truncate_utf8_to_max_bytes(name, max_name_bytes);
    format!("{truncated_name}{tag}")
}

/// Builds a Trash filename for `name` deleted at `unix_secs` on this computer.
pub fn deleted_filename(name: &str, unix_secs: i64, attempt: usize) -> String {
    let timestamp = format_local_timestamp(unix_secs);
    format_deleted_filename(name, &timestamp, local_host_tag(), attempt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_deleted_filename_with_and_without_extension() {
        assert_eq!(
            format_deleted_filename("report.txt", "2026-12-30_14-05-07", "laptop", 0),
            "report.deleted-2026-12-30_14-05-07-laptop.txt"
        );
        assert_eq!(
            format_deleted_filename("report.txt", "2026-12-30_14-05-07", "laptop", 1),
            "report.deleted-2026-12-30_14-05-07-laptop-2.txt"
        );
        assert_eq!(
            format_deleted_filename("report.txt", "2026-12-30_14-05-07", "laptop", 2),
            "report.deleted-2026-12-30_14-05-07-laptop-3.txt"
        );
        assert_eq!(
            format_deleted_filename("README", "2026-12-30_14-05-07", "laptop", 0),
            "README.deleted-2026-12-30_14-05-07-laptop"
        );
        assert_eq!(
            format_deleted_filename("README", "2026-12-30_14-05-07", "laptop", 1),
            "README.deleted-2026-12-30_14-05-07-laptop-2"
        );
    }

    #[test]
    fn test_deleted_filename_hidden_files_and_existing_mark() {
        assert_eq!(
            format_deleted_filename(".bashrc", "2026-12-30_14-05-07", "host1", 0),
            ".bashrc.deleted-2026-12-30_14-05-07-host1"
        );
        assert_eq!(
            format_deleted_filename(".config.json", "2026-12-30_14-05-07", "host1", 0),
            ".config.deleted-2026-12-30_14-05-07-host1.json"
        );
        assert_eq!(
            format_deleted_filename(
                "report.deleted-2026-01-01_00-00-00-old.txt",
                "2026-12-30_14-05-07",
                "newpc",
                0
            ),
            "report.deleted-2026-01-01_00-00-00-old.deleted-2026-12-30_14-05-07-newpc.txt"
        );
    }

    #[test]
    fn test_deleted_filename_long_multibyte_and_long_extension() {
        let long_stem = format!("{}.txt", "ğ".repeat(125));
        let out = format_deleted_filename(&long_stem, "2026-12-30_14-05-07", "laptop", 0);
        assert!(out.len() <= MAX_FILENAME_BYTES, "len={}", out.len());
        assert!(out.ends_with(".deleted-2026-12-30_14-05-07-laptop.txt"));
        assert!(out.starts_with('ğ'));

        let long_ext = format!("a.{}", "e".repeat(253));
        let out_ext = format_deleted_filename(&long_ext, "2026-12-30_14-05-07", "laptop", 1);
        assert!(out_ext.len() <= MAX_FILENAME_BYTES, "len={}", out_ext.len());
        assert!(out_ext.ends_with(".deleted-2026-12-30_14-05-07-laptop-2"));
    }

    #[test]
    fn test_sanitize_host_name_cases() {
        assert_eq!(sanitize_host_name("My-Laptop"), "my-laptop");
        assert_eq!(sanitize_host_name("Work_PC! 2026"), "workpc2026");
        assert_eq!(sanitize_host_name(""), "computer");
        assert_eq!(sanitize_host_name("!!!___üöß"), "computer");
        assert_eq!(sanitize_host_name("---"), "computer");
        assert_eq!(
            sanitize_host_name("a-very-long-hostname-exceeding-limit"),
            "a-very-long-hostname"
        );
        assert_eq!(
            sanitize_host_name("abcdefghij-12345678-xyz"),
            "abcdefghij-12345678"
        );
    }

    #[test]
    fn test_two_computers_never_choose_the_same_name() {
        let a = format_deleted_filename("report.txt", "2026-12-30_14-05-07", "laptop", 0);
        let b = format_deleted_filename("report.txt", "2026-12-30_14-05-07", "desktop", 0);
        assert_ne!(a, b);
    }

    #[test]
    fn test_format_local_timestamp_shape() {
        let ts = format_local_timestamp(1_735_567_507);
        assert_eq!(ts.len(), 19, "{ts}");
        let b = ts.as_bytes();
        assert_eq!(b[4], b'-');
        assert_eq!(b[7], b'-');
        assert_eq!(b[10], b'_');
        assert_eq!(b[13], b'-');
        assert_eq!(b[16], b'-');
    }
}
