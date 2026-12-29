//! Old versions of files in the vault, kept in its Trash before a newer one is uploaded over them.
//!
//! They are copied inside the cloud and never moved: a path that is missing even for a moment could look like a deletion to
//! another computer. This module knows their names and limits; `home_sync` decides which files are copied.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use sha1::{Digest, Sha1};

use crate::folder_settings::TrashLimits;

/// Directory of the vault Trash that holds them, in the same structure as the vault
pub const VERSIONS_DIR: &str = "_versions";
/// Larger files are not kept
pub const MAX_FILE_BYTES: u64 = 500 * 1024 * 1024;
/// At most one version of a file is kept in this time, so that a file that changes all the time does not fill the cloud
pub const MIN_INTERVAL_SECS: u64 = 3600;
/// Versions of one file
pub const MAX_PER_FILE: usize = 10;
const MARK: &str = ".version-";
/// In the name of a copy that is not proved yet. As long as `MARK`, so that either both names fit or none.
const UNPROVEN_MARK: &str = ".pending-";
/// A copy that is still unproven after this time was left behind by a crash or a broken connection
const UNPROVEN_SECS: u64 = 6 * 3600;
const DAY_SECS: u64 = 86_400;

/// Which old versions are kept, and for how long
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VersionPolicy {
    pub is_enabled: bool,
    /// 0: no limit
    pub retention_days: u32,
    /// Of all versions together; 0: no limit
    pub max_size_mb: u64,
}

/// `YYYYMMDDTHHMMSSZ`
fn format_utc(secs: u64) -> String {
    let (days, rest) = (secs / DAY_SECS, secs % DAY_SECS);
    // Days since 0000-03-01, so that a leap day is the last day of a year (algorithm of Howard Hinnant)
    let days = days + 719_468;
    let era = days / 146_097;
    let day_of_era = days % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    let (hour, minute, second) = (rest / 3600, rest / 60 % 60, rest % 60);
    format!("{year:04}{month:02}{day:02}T{hour:02}{minute:02}{second:02}Z")
}

fn parse_utc(text: &str) -> Option<u64> {
    let bytes = text.as_bytes();
    let has_form = bytes.len() == 16 && bytes[8] == b'T' && bytes[15] == b'Z';
    if !has_form {
        return None;
    }
    let number = |from: usize, to: usize| {
        let digits = text.get(from..to)?;
        let is_number = digits.bytes().all(|b| b.is_ascii_digit());
        is_number.then(|| digits.parse::<u64>().ok()).flatten()
    };
    let (year, month, day) = (number(0, 4)?, number(4, 6)?, number(6, 8)?);
    let (hour, minute, second) = (number(9, 11)?, number(11, 13)?, number(13, 15)?);
    if year < 1970 || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let (year, month) = if month <= 2 {
        (year - 1, month + 9)
    } else {
        (year, month - 3)
    };
    let days = 365 * year + year / 4 - year / 100 + year / 400 + (153 * month + 2) / 5 + day - 1;
    let days = days.checked_sub(719_468)?;
    let secs = days * DAY_SECS + hour * 3600 + minute * 60 + second;
    // Refuses dates that do not exist
    (format_utc(secs) == text).then_some(secs)
}

/// Name of a kept version: `report.version-20261229T065000Z-c1a2b3.odt`. `tag` stands for this computer, because two may
/// keep the same file in the same second. The name of the file is cut to `max_stem` bytes; then a
/// hash of the whole name tells it apart from others with the same beginning.
pub fn version_name(name: &str, secs: u64, tag: &str, max_stem: usize) -> String {
    let (stem, extension) = match name.rsplit_once('.') {
        // A long "extension" is part of the name
        Some((stem, ext)) if !stem.is_empty() && ext.len() <= 16 => (stem, format!(".{ext}")),
        Some(_) | None => (name, String::new()),
    };
    let mut end = stem.len().min(max_stem);
    while !stem.is_char_boundary(end) {
        end -= 1;
    }
    let hash = if end < stem.len() {
        format!("~{}", hex::encode(&Sha1::digest(name.as_bytes())[..4]))
    } else {
        String::new()
    };
    let date = format_utc(secs);
    format!("{}{hash}{MARK}{date}-{tag}{extension}", &stem[..end])
}

/// The name that a version has until it is proved
pub fn unproven_name(version_name: &str) -> String {
    match version_name.rsplit_once(MARK) {
        Some((stem, rest)) => format!("{stem}{UNPROVEN_MARK}{rest}"),
        None => version_name.to_string(),
    }
}

/// The name without the mark, and when the version was replaced; `None` for any other file
pub fn parse_version_name(name: &str) -> Option<(String, u64)> {
    parse_name(name, MARK)
}

fn parse_name(name: &str, mark: &str) -> Option<(String, u64)> {
    let (stem, rest) = name.rsplit_once(mark)?;
    let (date, rest) = rest.split_once('-')?;
    let secs = parse_utc(date)?;
    let (tag, extension) = rest.split_at(rest.find('.').unwrap_or(rest.len()));
    let digits = tag.strip_prefix('c')?;
    let is_tag = !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_hexdigit());
    is_tag.then(|| (format!("{stem}{extension}"), secs))
}

/// Returns true for the directories in the vault Trash that hold versions. A deleted folder of the user with the name
/// `_versions` lands beside them.
fn is_in_versions_dir(trash_root: &Path, path: &Path) -> bool {
    let root = trash_root.join(VERSIONS_DIR);
    let mut scopes = ["home", "custom"].iter();
    scopes.any(|scope| path.starts_with(root.join(scope)))
}

/// Returns true for a copy that was never proved and is not being made any more.
pub fn is_abandoned_copy(trash_root: &Path, path: &Path, now_secs: u64) -> bool {
    let name = path.file_name().and_then(|name| name.to_str());
    let unproven = name.and_then(|name| parse_name(name, UNPROVEN_MARK));
    is_in_versions_dir(trash_root, path)
        && unproven.is_some_and(|(_, secs)| now_secs.saturating_sub(secs) > UNPROVEN_SECS)
}

/// One kept version
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptVersion {
    pub path: PathBuf,
    pub size: u64,
    pub replaced_secs: u64,
}

/// The kept version at a path of the vault Trash; `None` for a deleted file
pub fn kept_version(trash_root: &Path, path: &Path, size: u64) -> Option<KeptVersion> {
    if !is_in_versions_dir(trash_root, path) {
        return None;
    }
    let (_, replaced_secs) = parse_version_name(path.file_name()?.to_str()?)?;
    Some(KeptVersion {
        path: path.to_path_buf(),
        size,
        replaced_secs,
    })
}

/// Which versions are over one of the limits. The newest ones stay.
pub fn expired<'a>(
    mut versions: Vec<KeptVersion>,
    limits_of: impl Fn(&KeptVersion) -> TrashLimits<'a>,
    now_secs: u64,
) -> Vec<KeptVersion> {
    versions.sort_by(|a, b| {
        b.replaced_secs
            .cmp(&a.replaced_secs)
            .then(a.path.cmp(&b.path))
    });
    let mut counts: BTreeMap<PathBuf, usize> = BTreeMap::new();
    let mut totals: BTreeMap<_, u64> = BTreeMap::new();
    versions.retain(|version| {
        let limits = limits_of(version);
        let max_age = u64::from(limits.retention_days) * DAY_SECS;
        let max_bytes = limits.max_size_mb.saturating_mul(1024 * 1024);
        let name = version.path.file_name().and_then(|name| name.to_str());
        let original = name.and_then(parse_version_name).map(|(name, _)| name);
        let file = version.path.with_file_name(original.unwrap_or_default());
        let count = counts.entry(file).or_default();
        *count += 1;
        let is_old = max_age > 0 && now_secs.saturating_sub(version.replaced_secs) > max_age;
        let is_surplus = *count > MAX_PER_FILE;
        if is_old || is_surplus {
            return true;
        }
        let total = totals.entry(limits.counted_for).or_default();
        let with_this_one = total.saturating_add(version.size);
        if max_bytes > 0 && with_this_one > max_bytes {
            // Smaller older ones may still fit
            return true;
        }
        *total = with_this_one;
        false
    });
    versions
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::home_sync::FolderKey;

    const NOW: u64 = 1_798_527_000;

    #[test]
    fn dates_are_written_and_read_again() {
        for (secs, text) in [
            (0, "19700101T000000Z"),
            (951_782_399, "20000228T235959Z"),
            (951_782_400, "20000229T000000Z"),
            (951_868_800, "20000301T000000Z"),
            (NOW, "20261229T065000Z"),
        ] {
            assert_eq!(format_utc(secs), text);
            assert_eq!(parse_utc(text), Some(secs));
        }
        for day in 0..60_000 {
            let secs = day * DAY_SECS + 12_345;
            assert_eq!(parse_utc(&format_utc(secs)), Some(secs));
        }
        for wrong in [
            "20260229T000000Z",
            "20261332T000000Z",
            "20261229T250000Z",
            "2026",
            "",
        ] {
            assert_eq!(parse_utc(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn names_keep_the_extension_and_can_be_read_again() {
        for (name, expected) in [
            ("report.odt", "report.version-20261229T065000Z-c1.odt"),
            ("a.tar.gz", "a.tar.version-20261229T065000Z-c1.gz"),
            ("README", "README.version-20261229T065000Z-c1"),
            (".profile", ".profile.version-20261229T065000Z-c1"),
        ] {
            let kept = version_name(name, NOW, "c1", 200);
            assert_eq!(kept, expected);
            assert_eq!(parse_version_name(&kept), Some((name.to_string(), NOW)));
        }
        let cut = version_name("ğğğğ.txt", NOW, "c1", 3);
        assert!(cut.starts_with("ğ~"), "{cut}");
        // The same beginning, but another file
        let other = version_name("ğğğx.txt", NOW, "c1", 3);
        assert_ne!(parse_version_name(&cut), parse_version_name(&other));
        let unproven = unproven_name(&cut);
        assert_eq!(unproven.len(), cut.len());
        assert_eq!(parse_version_name(&unproven), None);
        for other in [
            "report.odt",
            "x.version-3.txt",
            "x.version-20261229T065000Z",
            "x.version-20261229T065000Z-me.txt",
        ] {
            assert_eq!(parse_version_name(other), None, "{other}");
        }
    }

    fn version(name: &str, age_secs: u64, size: u64) -> KeptVersion {
        let secs = NOW - age_secs;
        KeptVersion {
            path: Path::new("/v/Trash/_versions").join(version_name(name, secs, "c1", 200)),
            size,
            replaced_secs: secs,
        }
    }

    #[test]
    fn every_limit_removes_the_oldest_versions() {
        let policy = |retention_days, max_size_mb| {
            move |_: &KeptVersion| TrashLimits {
                counted_for: None,
                retention_days,
                max_size_mb,
            }
        };
        let ages = |versions: Vec<KeptVersion>| -> Vec<u64> {
            versions.iter().map(|v| NOW - v.replaced_secs).collect()
        };
        let many: Vec<_> = (0..12).map(|i| version("a.txt", i * 10, 1)).collect();
        assert_eq!(ages(expired(many.clone(), policy(0, 0), NOW)), [100, 110]);
        let other = version("b.txt", 5000, 1);
        let mixed = many.into_iter().chain([other]).collect();
        assert_eq!(ages(expired(mixed, policy(0, 0), NOW)), [100, 110]);

        let mb = 1024 * 1024;
        let files = vec![
            version("a", 31 * DAY_SECS, 1),
            version("b", 29 * DAY_SECS, 2 * mb),
            version("c", 5, 2 * mb),
        ];
        assert_eq!(
            ages(expired(files.clone(), policy(30, 0), NOW)),
            [31 * DAY_SECS]
        );
        let both = expired(files, policy(30, 3), NOW);
        assert_eq!(ages(both), [29 * DAY_SECS, 31 * DAY_SECS]);

        // One that does not fit takes no room away from the older ones
        let large = vec![
            version("a", 1, 150 * mb),
            version("b", 2, mb),
            version("c", 3, mb),
        ];
        assert_eq!(ages(expired(large, policy(0, 100), NOW)), [1]);

        // The versions of a folder with a limit of its own take no room away from the others
        let folder = FolderKey::custom("Work");
        let limits = |version: &KeptVersion| TrashLimits {
            retention_days: 0,
            max_size_mb: 3,
            counted_for: version.path.ends_with("own").then_some(&folder),
        };
        let own = |age, size| KeptVersion {
            path: PathBuf::from(format!("/{age}/own")),
            ..version("own", age, size)
        };
        let mixed = vec![own(1, 2 * mb), own(2, 2 * mb), version("c", 3, 2 * mb)];
        assert_eq!(ages(expired(mixed, limits, NOW)), [2]);
    }

    #[test]
    fn only_files_with_such_a_name_in_their_directory_are_versions() {
        let trash = Path::new("/v/Trash");
        let name = version_name("a.txt", NOW, "c1", 200);
        let inside = trash.join(VERSIONS_DIR).join("home/D").join(&name);
        assert!(kept_version(trash, &inside, 1).is_some());
        assert!(kept_version(trash, &trash.join("home").join(&name), 1).is_none());
        assert!(kept_version(trash, &inside.with_file_name("a.txt"), 1).is_none());
        // A folder of the user that was deleted
        let deleted = trash.join(VERSIONS_DIR).join("mine").join(&name);
        assert!(kept_version(trash, &deleted, 1).is_none());

        let unproven = inside.with_file_name(unproven_name(&name));
        assert!(kept_version(trash, &unproven, 1).is_none());
        assert!(!is_abandoned_copy(trash, &unproven, NOW + 60));
        assert!(is_abandoned_copy(trash, &unproven, NOW + UNPROVEN_SECS + 1));
        assert!(!is_abandoned_copy(trash, &inside, NOW + UNPROVEN_SECS + 1));
    }
}
