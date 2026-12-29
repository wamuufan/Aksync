//! Keeps the version of a file that an upload is about to replace, as a copy in the vault Trash.
//!
//! The copy is made inside the cloud. It gets its final name only after the cloud has proved that it is the version this
//! computer knows, so nothing that breaks off can leave a wrong one. What rclone still has to upload cannot be copied:
//! such a version was never confirmed, and the one before it was kept when it was replaced. The new upload does not wait
//! for it.

use super::*;
use crate::process::{CloudDates, RawMount};
use crate::versions::{
    self, unproven_name, version_name, MAX_FILE_BYTES, MIN_INTERVAL_SECS, VERSIONS_DIR,
};

/// Marks a replaced file in the history whose old version is in the vault Trash
pub(super) const DETAIL_KEPT: &str = "version_kept";
/// Copies that are made at the same time
const COPIES_AT_ONCE: usize = 8;
/// For all copies of one folder in one cycle. The files that are not reached are uploaded in the next one.
const TOTAL_LIMIT: Duration = Duration::from_secs(300);
const COPY_LIMIT: Duration = Duration::from_secs(60);
const STAT_LIMIT: Duration = Duration::from_secs(15);
const REFRESH_LIMIT: Duration = Duration::from_secs(30);
/// After so many failures the new version is uploaded without a copy of the old one: a backup that never goes on would
/// be worse than a missing old version.
const MAX_FAILURES: u32 = 3;
/// Longest names that are tried until the encrypted one needs no file of its own for it
const STEM_LENGTHS: [usize; 4] = [255, 70, 50, 30];

/// What became of the version that an upload replaces
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OldVersion {
    Kept,
    /// It is not kept, on purpose or because it does not work. The upload goes on.
    NotKept,
    /// The upload has to wait for the next cycle.
    Postponed,
}

/// The last version of a file that was kept, and failures since then
#[derive(Debug, Clone, Default)]
struct Attempts {
    kept: Option<(u64, VaultVersion)>,
    failures: u32,
}

/// By path in the vault. Listings of the mount can be older.
static ATTEMPTS: std::sync::Mutex<BTreeMap<PathBuf, Attempts>> =
    std::sync::Mutex::new(BTreeMap::new());

fn attempts() -> std::sync::MutexGuard<'static, BTreeMap<PathBuf, Attempts>> {
    ATTEMPTS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Forgets what was kept, because another vault may be mounted from now on or the versions were deleted.
pub(super) fn forget_attempts(target_vault_path: &Path) {
    attempts().retain(|path, _| !path.starts_with(target_vault_path));
}

/// A file whose version in the cloud is to be copied
#[derive(Debug)]
struct Candidate {
    rel_path: String,
    vault_file: PathBuf,
    source_dir: String,
    raw_source: String,
    raw_dir: String,
    /// The copy until it is proved
    raw_unproven: String,
    raw_copy: String,
    version: KnownVersion,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Copied {
    /// The copy is the version that this computer knows
    Verified,
    /// The cloud had another one. The copy is gone again.
    OtherVersion,
}

/// Copies the versions that the given uploads replace. `uploads` are paths with what the vault shows and what is
/// recorded. Fails only if the cycle has to end.
pub(super) fn keep_old_versions(
    cycle: &mut FolderCycle<'_>,
    uploads: &[(&String, &FileEntryState, &ManifestEntry)],
) -> Result<BTreeMap<String, OldVersion>, String> {
    let mut outcomes = BTreeMap::new();
    if !cycle.keeps_versions || uploads.is_empty() {
        return Ok(outcomes);
    }
    let Some(cloud) = cycle.cloud.as_deref_mut() else {
        return Ok(outcomes);
    };
    if cloud.is_unreachable {
        return Ok(outcomes);
    }
    let dates = cloud
        .mount
        .known_dates()
        .or_else(|| cloud.ask_before_change(async |mount, limit| mount.cloud_dates(limit).await));
    // Without an answer nothing is uploaded in this cycle, either
    let Some(dates) = dates.filter(|dates| dates.copies) else {
        return Ok(outcomes);
    };
    cycle.guard()?;

    let now_secs = current_unix_secs();
    attempts().retain(|_, known| {
        let kept = known.kept.as_ref();
        known.failures > 0
            || kept.is_some_and(|(secs, _)| now_secs.saturating_sub(*secs) < MIN_INTERVAL_SECS)
    });
    let mut candidates = Vec::new();
    let mut known_dirs = BTreeMap::new();
    for (rel_path, shown, entry) in uploads {
        cycle.guard()?;
        let is_wanted = (1..=MAX_FILE_BYTES).contains(&shown.size)
            && entry.is_vault_unchanged(shown)
            && is_in_cloud(cycle, rel_path, entry);
        if !is_wanted {
            continue;
        }
        match find_place(cycle, rel_path, entry, now_secs, &mut known_dirs) {
            Ok(Ok(candidate)) => candidates.push(candidate),
            Ok(Err(outcome)) => {
                outcomes.insert(rel_path.to_string(), outcome);
            }
            Err(e) => {
                cycle.guard()?;
                warn!("No place for the old version of {rel_path:?}: {e}");
                let outcome = note_failure(&cycle.vault_root.join(rel_path));
                outcomes.insert(rel_path.to_string(), outcome);
            }
        }
    }
    if candidates.is_empty() {
        return Ok(outcomes);
    }

    let Some(cloud) = cycle.cloud.as_deref_mut() else {
        return Ok(outcomes);
    };
    let mut raw_dirs = BTreeSet::new();
    // Those that are not reached wait for the next cycle
    for candidate in &candidates {
        outcomes.insert(candidate.rel_path.clone(), OldVersion::Postponed);
    }
    let mount = std::sync::Arc::clone(&cloud.mount);
    let mut results = Vec::with_capacity(candidates.len());
    // The error only says that the cycle was cancelled, which is checked below
    let _ = cloud.wait_for(copy_all(&mount, candidates, dates, &mut results));
    if results.iter().any(|(_, result)| is_broken_off(result)) {
        // Is it the connection, or does only the copy take too long?
        cloud.probe();
    }
    for (candidate, result) in results {
        let outcome = match result {
            Ok(Copied::Verified) => {
                let kept = Some((now_secs, candidate.version.version));
                attempts().insert(candidate.vault_file, Attempts { kept, failures: 0 });
                raw_dirs.insert(candidate.raw_dir);
                OldVersion::Kept
            }
            // Either it has not arrived yet, or another computer was faster. The usual question before the upload
            // decides, but not with an answer from the time before the copy.
            Ok(Copied::OtherVersion) => {
                cloud.listings.remove(&candidate.source_dir);
                OldVersion::NotKept
            }
            // Nothing can be uploaded, either
            Err(_) if cloud.is_unreachable => OldVersion::Postponed,
            Err(e) => {
                warn!(
                    "Could not keep the old version of {:?}: {e}",
                    candidate.rel_path
                );
                note_failure(&candidate.vault_file)
            }
        };
        outcomes.insert(candidate.rel_path, outcome);
    }
    cycle.guard()?;
    if let Some(cloud) = cycle.cloud.as_deref() {
        // Only so that the copies are shown at once
        let (refreshed, _) = cloud.wait_for(async {
            let refresh = async {
                for raw_dir in &raw_dirs {
                    cloud.mount.refresh_directory(raw_dir).await?;
                }
                Ok(())
            };
            let result = tokio::time::timeout(REFRESH_LIMIT, refresh).await;
            result.unwrap_or_else(|_| Err("no answer in time".to_string()))
        });
        if let Err(e) = refreshed {
            info!("The kept versions are shown later: {e}");
        }
    }
    cycle.guard()?;
    Ok(outcomes)
}

/// Returns false if the version can only be in rclone's cache.
fn is_in_cloud(cycle: &FolderCycle<'_>, rel_path: &str, entry: &ManifestEntry) -> bool {
    let is_queued = cycle
        .queue
        .is_none_or(|queue| queue.paths.contains(&cycle.path_in_vault(rel_path)));
    if is_queued {
        return false;
    }
    match &entry.pending {
        None => true,
        // Not in the queue any more, so it was sent. The comparison of the copy tells whether it has arrived.
        Some(pending) => pending.run.is_some() && pending.run.as_deref() == cycle.run,
    }
}

/// Returns true if there was no answer. The copy may have been made nevertheless.
fn is_broken_off(result: &Result<Copied, String>) -> bool {
    result.as_ref().is_err_and(|e| is_connection_error(e))
}

fn note_failure(vault_file: &Path) -> OldVersion {
    let mut attempts = attempts();
    let known = attempts.entry(vault_file.to_path_buf()).or_default();
    known.failures += 1;
    if known.failures < MAX_FAILURES {
        return OldVersion::Postponed;
    }
    known.failures = 0;
    OldVersion::NotKept
}

/// When versions were kept, by the name of the file, for one directory
type KnownVersions = BTreeMap<String, u64>;

/// Finds out where the copy goes, or why none is made.
fn find_place(
    cycle: &FolderCycle<'_>,
    rel_path: &str,
    entry: &ManifestEntry,
    now_secs: u64,
    known_dirs: &mut BTreeMap<PathBuf, KnownVersions>,
) -> std::io::Result<Result<Candidate, OldVersion>> {
    let vault_file = cycle.vault_root.join(rel_path);
    let is_recent = |secs: u64| now_secs.saturating_sub(secs) < MIN_INTERVAL_SECS;
    if let Some((secs, version)) = attempts().get(&vault_file).and_then(|a| a.kept.clone()) {
        if version == entry.vault {
            // The upload did not follow in the cycle that has kept it
            return Ok(Err(OldVersion::Kept));
        }
        if is_recent(secs) {
            return Ok(Err(OldVersion::NotKept));
        }
    }
    let rel_file = Path::new(rel_path);
    let name = rel_file
        .file_name()
        .map_or("file".into(), |name| name.to_string_lossy());
    let dir = cycle
        .target_vault_path
        .join("Trash")
        .join(VERSIONS_DIR)
        .join(cycle.vault_scope)
        .join(cycle.rel_folder)
        .join(rel_file.parent().unwrap_or(Path::new("")));
    let known = match known_dirs.entry(dir.clone()) {
        std::collections::btree_map::Entry::Occupied(known) => known.into_mut(),
        std::collections::btree_map::Entry::Vacant(new) => {
            std::fs::create_dir_all(&dir)?;
            new.insert(list_versions(&dir)?)
        }
    };
    let tag = computer_tag(cycle.target_vault_path);
    let (plain, (raw_dir, raw_name)) = STEM_LENGTHS
        .iter()
        .map(|max_stem| version_name(&name, now_secs, &tag, *max_stem))
        // Longer ones are no names at all
        .filter(|plain| plain.len() <= 255)
        .map(|plain| {
            let raw = raw_vault_path(cycle.target_vault_path, &dir.join(&plain))?;
            Ok::<_, std::io::Error>((plain, raw))
        })
        .find(|place| {
            let raw_name = place.as_ref().map(|(_, (_, raw_name))| raw_name);
            raw_name.map_or(true, |raw_name| !is_longname_file(raw_name))
        })
        .unwrap_or_else(|| Err(std::io::ErrorKind::InvalidFilename.into()))?;
    // Another computer may have kept one, too
    let last = versions::parse_version_name(&plain).and_then(|(original, _)| known.get(&original));
    if last.is_some_and(|secs| is_recent(*secs)) {
        return Ok(Err(OldVersion::NotKept));
    }
    let unproven = dir.join(unproven_name(&plain));
    let (_, raw_unproven) = raw_vault_path(cycle.target_vault_path, &unproven)?;
    let (source_dir, source_name) = raw_vault_path(cycle.target_vault_path, &vault_file)?;
    Ok(Ok(Candidate {
        rel_path: rel_path.to_string(),
        raw_source: join_raw_path(&source_dir, &source_name),
        source_dir,
        raw_unproven: join_raw_path(&raw_dir, &raw_unproven),
        raw_copy: join_raw_path(&raw_dir, &raw_name),
        raw_dir,
        version: entry.known_version(),
        vault_file,
    }))
}

fn list_versions(dir: &Path) -> std::io::Result<KnownVersions> {
    let mut known = KnownVersions::new();
    for entry in std::fs::read_dir(dir)? {
        let name = entry?.file_name();
        if let Some((original, secs)) = name.to_str().and_then(versions::parse_version_name) {
            let last = known.entry(original).or_default();
            *last = secs.max(*last);
        }
    }
    Ok(known)
}

/// Makes all copies, some at the same time, until `TOTAL_LIMIT`. Begins no more of them after one was broken off.
async fn copy_all(
    mount: &std::sync::Arc<RawMount>,
    candidates: Vec<Candidate>,
    dates: CloudDates,
    results: &mut Vec<(Candidate, Result<Copied, String>)>,
) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + TOTAL_LIMIT;
    let mut waiting = candidates.into_iter();
    let mut running = tokio::task::JoinSet::new();
    let mut is_stopped = false;
    loop {
        while !is_stopped
            && running.len() < COPIES_AT_ONCE
            && tokio::time::Instant::now() < deadline
        {
            let Some(candidate) = waiting.next() else {
                break;
            };
            let mount = std::sync::Arc::clone(mount);
            running.spawn(async move {
                let result = copy_and_prove(&mount, &candidate, dates).await;
                (candidate, result)
            });
        }
        let Some(finished) = running.join_next().await else {
            return Ok(());
        };
        let (candidate, result) = finished.map_err(|e| e.to_string())?;
        is_stopped |= is_broken_off(&result);
        results.push((candidate, result));
    }
}

async fn copy_and_prove(
    mount: &RawMount,
    candidate: &Candidate,
    dates: CloudDates,
) -> Result<Copied, String> {
    let unproven = candidate.raw_unproven.as_str();
    let proved = async {
        mount
            .copy_in_cloud(&candidate.raw_source, unproven, COPY_LIMIT)
            .await?;
        if !is_known_version(mount, candidate, dates).await? {
            return Ok(Copied::OtherVersion);
        }
        mount
            .rename_in_cloud(unproven, &candidate.raw_copy, COPY_LIMIT)
            .await?;
        Ok(Copied::Verified)
    };
    let result = proved.await;
    if result != Ok(Copied::Verified) {
        // Also after a timeout, because the cloud may have finished the copy. If this fails, the name still shows that
        // the version is not proved, and the limits of the Trash remove it.
        if let Err(e) = mount.delete_in_cloud(unproven, STAT_LIMIT).await {
            info!("An unproven old version is removed later: {e}");
        }
    }
    result
}

/// Asks the cloud whether the copy is the version that this computer knows. Never looks at the mount: that may fetch a
/// newer version of another computer meanwhile.
async fn is_known_version(
    mount: &RawMount,
    candidate: &Candidate,
    dates: CloudDates,
) -> Result<bool, String> {
    let known = &candidate.version;
    let copy = mount
        .cloud_stat(&candidate.raw_unproven, STAT_LIMIT)
        .await?
        .ok_or("the copy is missing")?;
    if copy.is_dir || !is_raw_size_of(copy.size, known.version.size) {
        return Ok(false);
    }
    // Most clouds that keep dates give the copy that of the original
    let has_date = |date| dates.kept && known.version.has_date(date);
    if copy.mtime_secs.is_some_and(has_date) {
        return Ok(true);
    }
    // If the original is still the known version after the copy was made, it was so during the copy as well: no version
    // comes back with its old date.
    let source = candidate.raw_source.as_str();
    let Some(original) = mount.cloud_stat(source, STAT_LIMIT).await? else {
        return Ok(false);
    };
    let expected = Expected::OneOf {
        nothing: false,
        folder: false,
        empty_file: false,
        versions: vec![KnownVersion {
            version: known.version.clone(),
            content: known.content.clone(),
        }],
    };
    match expected.allows(original, dates, None) {
        Ok(is_known) => Ok(is_known),
        Err(MissingFact::Content) => {
            let copied = mount
                .cloud_content(&candidate.raw_unproven, STAT_LIMIT)
                .await?;
            Ok(expected.allows(original, dates, Some(&copied)) == Ok(true))
        }
        // Nothing proves it
        Err(MissingFact::Date) => Ok(false),
    }
}
