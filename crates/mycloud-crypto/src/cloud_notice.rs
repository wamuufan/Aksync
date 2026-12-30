//! Notes that `mycloud-fuse` leaves for the daemon about things in the cloud that need a second look.
//!
//! Only the daemon can talk to rclone, and only `mycloud-fuse` knows what happens to a path. The notes are small files in
//! a private directory, so that they outlive a restart. All paths are encrypted ones, relative to the raw root.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use std::{fs, io};

/// How much of the beginning of a raw file is noted: the header with its random file ID and the nonce of the first chunk
pub const NOTED_PREFIX_LEN: usize = crate::HEADER_SIZE_V3 + crate::CHUNK_NONCE_SIZE_V3;
/// Extension of finished notes; others are being written
pub const NOTICE_EXTENSION: &str = "notice";

/// A file that was deleted or moved away while rclone may have been uploading it. If the cloud had stored it already, a
/// copy stays there although rclone has cancelled the upload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleCopy {
    pub path: String,
    pub size: u64,
    /// The first `NOTED_PREFIX_LEN` bytes, or all of a shorter file
    pub prefix: Vec<u8>,
    pub noted_secs: u64,
    /// Where the file is now; `None` if it was deleted for good
    pub moved_to: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CloudNotice {
    StaleCopy(StaleCopy),
    /// A rename has failed. rclone then lists wrong names in these directories until it forgets them.
    Forget {
        dirs: Vec<String>,
    },
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_secs())
}

impl CloudNotice {
    /// One value per line. Raw names are Base32 or fixed ones and never have a line break.
    pub fn to_text(&self) -> String {
        match self {
            Self::StaleCopy(copy) => format!(
                "copy\n{}\n{}\n{}\n{}\n{}\n",
                copy.noted_secs,
                copy.size,
                hex::encode(&copy.prefix),
                copy.path,
                copy.moved_to.as_deref().unwrap_or_default()
            ),
            Self::Forget { dirs } => format!("forget\n{}\n", dirs.join("\n")),
        }
    }

    /// Returns `None` if the text is no complete note.
    pub fn parse(text: &str) -> Option<Self> {
        let (kind, rest) = text.strip_suffix('\n')?.split_once('\n')?;
        let is_path = |path: &str| crate::vault_query::check_relative_path(path).is_ok();
        match kind {
            "copy" => {
                let mut lines = rest.splitn(5, '\n');
                let copy = StaleCopy {
                    noted_secs: lines.next()?.parse().ok()?,
                    size: lines.next()?.parse().ok()?,
                    prefix: hex::decode(lines.next()?).ok()?,
                    path: lines.next()?.to_string(),
                    moved_to: Some(lines.next()?.to_string()).filter(|path| !path.is_empty()),
                };
                let moved_to = copy.moved_to.as_deref().unwrap_or_default();
                let is_valid = is_path(&copy.path)
                    && !copy.path.is_empty()
                    && is_path(moved_to)
                    && !moved_to.contains('\n');
                is_valid.then_some(Self::StaleCopy(copy))
            }
            "forget" => {
                let dirs: Vec<String> = rest.split('\n').map(str::to_string).collect();
                dirs.iter()
                    .all(|dir| is_path(dir))
                    .then_some(Self::Forget { dirs })
            }
            _ => None,
        }
    }

    /// Reads a file of the directory. `None`: it is no finished note, or it is gone.
    pub fn read(file: &Path) -> io::Result<Option<Self>> {
        if file.extension().is_none_or(|e| e != NOTICE_EXTENSION) {
            return Ok(None);
        }
        match fs::read_to_string(file) {
            Ok(text) => Ok(Self::parse(&text)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_notices_survive_the_way_through_a_file() {
        let copy = |prefix: &[u8], moved_to: Option<&str>| {
            CloudNotice::StaleCopy(StaleCopy {
                path: "AB/CD".to_string(),
                size: 7,
                prefix: prefix.to_vec(),
                noted_secs: 1_798_000_000,
                moved_to: moved_to.map(str::to_string),
            })
        };
        let forget = |dirs: &[&str]| CloudNotice::Forget {
            dirs: dirs.iter().map(|dir| dir.to_string()).collect(),
        };
        // The empty path is the root
        for notice in [
            copy(b"abc", None),
            copy(b"", Some("EF/GH")),
            forget(&["", "AB"]),
            forget(&["A", ""]),
        ] {
            assert_eq!(CloudNotice::parse(&notice.to_text()), Some(notice));
        }
    }

    #[test]
    fn test_damaged_notices_are_refused() {
        for text in [
            "",
            "copy\n1\n2\n",
            "copy\n1\n2\nab\n",
            "copy\n1\n2\nab\nA\n",
            "copy\n1\n2\nab\nA/../B\n\n",
            "copy\n1\n2\nab\n/A\n\n",
            "copy\n1\n2\nab\nA\n../B\n",
            "copy\n1\n2\nab\nA\nB\nC\n",
            "copy\nx\n2\nab\nA\n\n",
            "copy\n1\n2\nab\nA\nB",
            "forget\n../A\n",
            "other\nA\n",
        ] {
            assert_eq!(CloudNotice::parse(text), None, "{text:?}");
        }
    }
}
