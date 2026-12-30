//! Questions about paths that the daemon asks `mycloud-fuse` with an `ioctl` on an open vault directory.
//!
//! The daemon knows plaintext paths, while rclone's remote control knows only the encrypted ones. Both sides
//! of the protocol are defined here.

use std::ffi::c_int;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path};

/// Longest path that fits into a message
pub const MAX_PATH_LEN: usize = libc::PATH_MAX as usize;
const MESSAGE_SIZE: usize = 2 * size_of::<u32>() + MAX_PATH_LEN;
const NAME_MAX: usize = 255;

const IOCTL_TYPE: u32 = 0xAC;
const RAW_PATH: libc::Ioctl = libc::_IOWR::<PathMessage>(IOCTL_TYPE, 1);
const PLAIN_PATH: libc::Ioctl = libc::_IOWR::<PathMessage>(IOCTL_TYPE, 2);
const REMOVE_STALE_COPY: libc::Ioctl = libc::_IOWR::<PathMessage>(IOCTL_TYPE, 3);
const DROP_STALE_COPY: libc::Ioctl = libc::_IOWR::<PathMessage>(IOCTL_TYPE, 4);

/// The questions `mycloud-fuse` answers
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultQuery {
    /// On any vault directory. In: the name of an entry, or empty for the directory itself. Out: its path
    /// relative to the raw root and the number of undecryptable names in this directory.
    RawPath,
    /// On the vault root. In: a path relative to the raw root. Out: the plaintext path.
    PlainPath,
    /// On the vault root. In: the raw path of a noted copy (see `cloud_notice`). Removes it if it still is the noted
    /// one. Out: a `StaleCopyAnswer` in the number.
    RemoveStaleCopy,
    /// The same, but only the note is removed
    DropStaleCopy,
}

/// What has become of a noted copy
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StaleCopyAnswer {
    /// Nothing is left to do, and the note is gone
    Done,
    /// The copy cannot be seen or removed now
    Later,
}

impl VaultQuery {
    const ALL: [Self; 4] = [
        Self::RawPath,
        Self::PlainPath,
        Self::RemoveStaleCopy,
        Self::DropStaleCopy,
    ];

    /// Recognizes the command number of an `ioctl` request.
    pub fn from_command(command: u32) -> Option<Self> {
        // The kernel hands the number to the filesystem as 32 bits, whatever type libc uses
        Self::ALL
            .into_iter()
            .find(|query| query.command() as u32 == command)
    }

    fn command(self) -> libc::Ioctl {
        match self {
            Self::RawPath => RAW_PATH,
            Self::PlainPath => PLAIN_PATH,
            Self::RemoveStaleCopy => REMOVE_STALE_COPY,
            Self::DropStaleCopy => DROP_STALE_COPY,
        }
    }
}

/// Question and answer, copied by the kernel between the two processes
#[repr(C)]
#[derive(Clone)]
pub struct PathMessage {
    path_len: u32,
    undecryptable: u32,
    path: [u8; MAX_PATH_LEN],
}

// No padding: every byte of the message is initialized
const _: () = assert!(size_of::<PathMessage>() == MESSAGE_SIZE);

impl PathMessage {
    /// Fails with `ENAMETOOLONG` if the path does not fit.
    pub fn new(path: &str, undecryptable: u32) -> Result<Self, i32> {
        let mut message = Self {
            path_len: u32::try_from(path.len()).map_err(|_| libc::ENAMETOOLONG)?,
            undecryptable,
            path: [0; MAX_PATH_LEN],
        };
        message
            .path
            .get_mut(..path.len())
            .ok_or(libc::ENAMETOOLONG)?
            .copy_from_slice(path.as_bytes());
        Ok(message)
    }

    /// Reads a message as it arrives in the filesystem. Fails with `EINVAL` if it has another size.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, i32> {
        let bytes: &[u8; MESSAGE_SIZE] = bytes.try_into().map_err(|_| libc::EINVAL)?;
        let (path_len, rest) = bytes.split_first_chunk().ok_or(libc::EINVAL)?;
        let (undecryptable, path) = rest.split_first_chunk().ok_or(libc::EINVAL)?;
        Ok(Self {
            path_len: u32::from_ne_bytes(*path_len),
            undecryptable: u32::from_ne_bytes(*undecryptable),
            path: path.try_into().map_err(|_| libc::EINVAL)?,
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(MESSAGE_SIZE);
        bytes.extend_from_slice(&self.path_len.to_ne_bytes());
        bytes.extend_from_slice(&self.undecryptable.to_ne_bytes());
        bytes.extend_from_slice(&self.path);
        bytes
    }

    /// The path in this message. Fails with `EINVAL` if its length or its encoding is wrong.
    pub fn path(&self) -> Result<&str, i32> {
        self.path
            .get(..self.path_len as usize)
            .and_then(|path| std::str::from_utf8(path).ok())
            .ok_or(libc::EINVAL)
    }

    pub fn undecryptable(&self) -> u32 {
        self.undecryptable
    }
}

/// Answer to [`raw_path`]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawPath {
    /// Path relative to the raw root; nothing has to exist there
    pub path: String,
    /// Entries of the directory whose names could not be decrypted when it was last listed
    pub undecryptable: u32,
}

/// Checks a relative path: components that are neither empty nor `.` or `..`. The empty path is valid.
pub fn check_relative_path(path: &str) -> Result<(), i32> {
    if path.len() > MAX_PATH_LEN {
        return Err(libc::ENAMETOOLONG);
    }
    if path.is_empty() {
        return Ok(());
    }
    if path.contains('\0') || path.split('/').any(|part| matches!(part, "" | "." | "..")) {
        return Err(libc::EINVAL);
    }
    if path.split('/').any(|part| part.len() > NAME_MAX) {
        return Err(libc::ENAMETOOLONG);
    }
    Ok(())
}

/// Checks the name of a directory entry. The empty name stands for the directory itself.
pub fn check_entry_name(name: &str) -> Result<(), i32> {
    if name.contains('/') {
        return Err(libc::EINVAL);
    }
    check_relative_path(name)
}

/// Asks where the vault keeps the entry `name` of `dir`, or `dir` itself if `name` is empty.
/// Returns `None` if `dir` is not in a mounted vault.
pub fn raw_path(dir: &Path, name: &str) -> io::Result<Option<RawPath>> {
    check_entry_name(name).map_err(io::Error::from_raw_os_error)?;
    let answer = ask(dir, VaultQuery::RawPath, name)?;
    answer
        .map(|answer| {
            Ok(RawPath {
                path: answer_path(&answer)?,
                undecryptable: answer.undecryptable(),
            })
        })
        .transpose()
}

/// Asks for the plaintext path of `raw_path`, which is relative to the raw root.
/// Returns `None` if `vault_root` is not a mounted vault.
pub fn plain_path(vault_root: &Path, raw_path: &str) -> io::Result<Option<String>> {
    check_relative_path(raw_path).map_err(io::Error::from_raw_os_error)?;
    let answer = ask(vault_root, VaultQuery::PlainPath, raw_path)?;
    answer.map(|answer| answer_path(&answer)).transpose()
}

/// Asks to remove a noted copy, or only its note. Returns `None` if `vault_root` is not a mounted vault.
pub fn settle_stale_copy(
    vault_root: &Path,
    raw_path: &str,
    is_kept: bool,
) -> io::Result<Option<StaleCopyAnswer>> {
    check_relative_path(raw_path).map_err(io::Error::from_raw_os_error)?;
    let query = if is_kept {
        VaultQuery::DropStaleCopy
    } else {
        VaultQuery::RemoveStaleCopy
    };
    let answer = ask(vault_root, query, raw_path)?;
    Ok(answer.map(|answer| match answer.undecryptable() {
        0 => StaleCopyAnswer::Done,
        _ => StaleCopyAnswer::Later,
    }))
}

fn answer_path(answer: &PathMessage) -> io::Result<String> {
    let path = answer.path().map_err(io::Error::from_raw_os_error)?;
    if Path::new(path)
        .components()
        .all(|part| matches!(part, Component::Normal(_)))
    {
        Ok(path.to_string())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the vault answered with a path that is not relative",
        ))
    }
}

fn ask(dir: &Path, query: VaultQuery, path: &str) -> io::Result<Option<PathMessage>> {
    let mut message = PathMessage::new(path, 0).map_err(io::Error::from_raw_os_error)?;
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY)
        .open(dir)?;
    match send(&dir, query, &mut message) {
        Ok(()) => Ok(Some(message)),
        // The input was checked before, so EINVAL comes from a filesystem that does not know the command
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::ENOTTY | libc::ENOSYS | libc::EOPNOTSUPP | libc::EINVAL)
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

fn send(dir: &File, query: VaultQuery, message: &mut PathMessage) -> io::Result<()> {
    // SAFETY: the descriptor is open during the call, and `message` is a valid `PathMessage`, the type whose
    // size is part of the command number. Any bytes the kernel writes into it are a valid `PathMessage`.
    let ret: c_int = unsafe {
        libc::ioctl(
            dir.as_raw_fd(),
            query.command(),
            std::ptr::from_mut(message),
        )
    };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_message_roundtrip() {
        let longest = "x".repeat(MAX_PATH_LEN);
        for path in ["", "a/ğüş", &longest] {
            let bytes = PathMessage::new(path, 7).unwrap().to_bytes();
            assert_eq!(bytes.len(), size_of::<PathMessage>());
            let read = PathMessage::from_bytes(&bytes).unwrap();
            assert_eq!((read.path(), read.undecryptable()), (Ok(path), 7));
        }
        assert_eq!(
            PathMessage::new(&"x".repeat(MAX_PATH_LEN + 1), 0).err(),
            Some(libc::ENAMETOOLONG)
        );
    }

    #[test]
    fn test_malformed_messages_are_rejected() {
        let mut bytes = PathMessage::new("ab", 0).unwrap().to_bytes();
        assert!(PathMessage::from_bytes(&bytes[1..]).is_err());
        bytes[8] = 0xFF;
        let not_utf8 = PathMessage::from_bytes(&bytes).unwrap();
        assert_eq!(not_utf8.path(), Err(libc::EINVAL));
        bytes[..4].copy_from_slice(&u32::MAX.to_ne_bytes());
        let too_long = PathMessage::from_bytes(&bytes).unwrap();
        assert_eq!(too_long.path(), Err(libc::EINVAL));
    }

    #[test]
    fn test_only_known_commands_are_recognized() {
        for query in VaultQuery::ALL {
            assert_eq!(
                VaultQuery::from_command(query.command() as u32),
                Some(query)
            );
        }
        assert_eq!(VaultQuery::from_command(libc::TCGETS as u32), None);
    }

    #[test]
    fn test_bad_input_is_an_error_and_a_plain_directory_is_none() {
        let dir = std::env::temp_dir();
        let errno = |result: io::Result<_>| result.unwrap_err().raw_os_error();
        for name in ["a/b", ".", "..", "a\0b"] {
            assert_eq!(errno(raw_path(&dir, name)), Some(libc::EINVAL), "{name:?}");
        }
        assert_eq!(
            errno(raw_path(&dir, &"x".repeat(256))),
            Some(libc::ENAMETOOLONG)
        );
        let errno = |result: io::Result<_>| result.unwrap_err().raw_os_error();
        for path in ["/a", "a/", "a//b", "a/../b"] {
            assert_eq!(
                errno(plain_path(&dir, path)),
                Some(libc::EINVAL),
                "{path:?}"
            );
        }
        assert_eq!(
            errno(plain_path(&dir, &"x/".repeat(MAX_PATH_LEN))),
            Some(libc::ENAMETOOLONG)
        );

        assert_eq!(raw_path(&dir, "").unwrap(), None);
        assert_eq!(raw_path(&dir, "a").unwrap(), None);
        assert_eq!(plain_path(&dir, "a/b").unwrap(), None);
        assert!(raw_path(&dir.join("does-not-exist-aksync"), "").is_err());
    }
}
