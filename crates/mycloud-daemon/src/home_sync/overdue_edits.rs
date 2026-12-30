//! Protects overdue queued edits from silently overwriting newer cloud versions after an outage.
//!
//! rclone runs four uploads at a time; during an outage those hang with `uploading: true` while waiting edits sit at
//! `tries: 0` with negative expiry. This loop holds overdue edits, checks each folder with one `operations/list`, keeps
//! any unknown cloud version under a deterministic version-based conflict name, and then releases the upload.

use super::*;
use crate::process::{CloudDates, CloudItem, QueuedUpload, RawMount};
use std::future::Future;
use std::sync::Arc;

const ACTIVE_POLL: Duration = Duration::from_secs(3);
const IDLE_POLL: Duration = Duration::from_secs(10);
/// Longer than a slow copy in the cloud, but it ends by itself if this program does not run any more
const HOLD_EXPIRY_SECS: f64 = 600.0;
const RENEW_INTERVAL: Duration = Duration::from_secs(60);
/// An answer of the cloud is old after this time, if the upload still waits for a free place
const ANSWER_MAX_AGE: Duration = Duration::from_secs(60);
const OVERDUE_SECS: f64 = 10.0;
const MANIFEST_MAX_AGE: Duration = Duration::from_secs(10);
const MAX_DIRS_PER_ROUND: usize = 20;
const MAX_FAILURES: u32 = 5;
const RC_TIMEOUT: Duration = Duration::from_secs(3);
const QUESTION_LIMIT: Duration = Duration::from_secs(20);
const COPY_LIMIT: Duration = Duration::from_secs(240);
const PROBE_LIMIT: Duration = Duration::from_secs(10);
const BLOCKING_LIMIT: Duration = Duration::from_secs(10);
const CONFLICT_STEM_LENGTHS: [usize; 6] = [255, 70, 40, 20, 10, 0];

#[derive(Debug, Clone)]
pub(crate) struct PendingFile {
    pub folder: FolderKey,
    pub rel_path: String,
    pub entry: ManifestEntry,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Asked {
    name: String,
    tries: u64,
    /// When the cloud has answered; `None` for a new file, which needs no question
    answered_at: Option<Instant>,
}

/// The cloud works, but wants fewer requests. rclone has tried again by itself before.
fn is_rate_limited(e: &str) -> bool {
    let e = e.to_ascii_lowercase();
    ["429", "503", "ratelimit", "rate limit", "too many requests"]
        .iter()
        .any(|sign| e.contains(sign))
}

/// Tells a cloud that is out of reach from one that only takes too long for a single question
async fn is_cloud_reachable(mount: &RawMount) -> bool {
    let identity = crate::process::VAULT_IDENTITY_FILE;
    mount.cloud_stat(identity, PROBE_LIMIT).await.is_ok()
}

struct HeldItem {
    id: u64,
    name: String,
    tries: u64,
    pending: PendingFile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeldDecision {
    Release,
    PreserveConflict { plain_size: u64 },
    KeepHolding,
}

enum FileOutcome {
    Settled,
    Failed(String),
    ConnectionLost,
    Stopped,
}

/// Loop-local state; owned solely by the background task so no lock is ever held across requests.
#[derive(Debug, Default)]
pub(crate) struct OverdueEdits {
    asked: HashMap<u64, Asked>,
    /// Put off and not settled yet. The hold hides that they are overdue, so they have to be remembered.
    held: HashSet<u64>,
    failures: HashMap<u64, u32>,
    /// How often the conflict copy of an upload was not the same as the original, for example because it was cut off
    bad_copies: HashMap<u64, u32>,
    /// Raw paths of the conflict copies that are in the activity log. An upload that waits for long is checked again
    /// every minute and finds the same copy.
    logged_copies: HashSet<String>,
    pending_cache: Option<(Instant, HashMap<String, PendingFile>)>,
    mount_run_id: Option<String>,
    /// Only for tests; `None`: `RENEW_INTERVAL`
    renew_interval: Option<Duration>,
}

fn plain_size_of(raw_size: i64) -> u64 {
    u64::try_from(raw_size)
        .ok()
        .and_then(|raw| CryptoEngine::calculate_plain_size_v3_checked(raw).ok())
        .unwrap_or_default()
}

fn judge_held_file(
    entry: &ManifestEntry,
    item: Option<CloudItem>,
    dates: CloudDates,
    content: Option<&ContentId>,
) -> HeldDecision {
    let Some(item) = item.filter(|item| !item.is_dir) else {
        return HeldDecision::Release;
    };
    let has_size = |v: &VaultVersion| is_raw_size_of(item.size, v.size);
    let priors = || entry.replaced().into_iter().chain(entry.superseded());
    if dates.kept {
        let Some(date) = item.mtime_secs else {
            return HeldDecision::KeepHolding;
        };
        let known = (has_size(&entry.vault) && entry.vault.has_date(date))
            || priors().any(|v| has_size(v) && v.has_date(date));
        return if known {
            HeldDecision::Release
        } else {
            HeldDecision::PreserveConflict {
                plain_size: plain_size_of(item.size),
            }
        };
    }
    if has_size(&entry.vault) {
        if let Some(uploaded) = entry.uploaded_content() {
            let Some(content) = content else {
                return HeldDecision::KeepHolding;
            };
            if content == uploaded {
                return HeldDecision::Release;
            }
        } else if entry.vault.cloud_mtime_secs.is_some()
            && item.mtime_secs == entry.vault.cloud_mtime_secs
        {
            return HeldDecision::Release;
        }
    }
    let is_prior = priors().any(|v| {
        has_size(v) && v.cloud_mtime_secs.is_some() && item.mtime_secs == v.cloud_mtime_secs
    });
    if is_prior {
        HeldDecision::Release
    } else {
        HeldDecision::PreserveConflict {
            plain_size: plain_size_of(item.size),
        }
    }
}

fn version_key(item: CloudItem, dates: CloudDates, content: Option<&ContentId>) -> Option<String> {
    if dates.kept {
        let mtime = item.mtime_secs?;
        Some(format!("{mtime}-{}", item.size))
    } else {
        let id = content?;
        let hash = Sha1::digest(format!("{}:{}", id.as_str(), item.size).as_bytes());
        Some(hex::encode(&hash[..6]))
    }
}

fn with_parent(rel_path: &str, name: String) -> String {
    match Path::new(rel_path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
    {
        Some(p) => format!("{}/{name}", p.to_string_lossy()),
        None => name,
    }
}

fn conflict_candidate(
    rel_path: &str,
    raw_dir: &str,
    version_key: &str,
    tag: &str,
    to_raw: &mut impl FnMut(&str) -> std::io::Result<(String, String)>,
) -> Result<Option<(String, String)>, String> {
    let path = Path::new(rel_path);
    let ctag = format!(".sync-conflict-{version_key}-{tag}");
    let (base, suffix) = match path.extension().map(|e| e.to_string_lossy()) {
        Some(ext) if ext.len() <= 64 => (
            path.file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default(),
            format!("{ctag}.{ext}"),
        ),
        _ => (
            path.file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default(),
            ctag.clone(),
        ),
    };
    let (mut last_err, mut tried) = (None, HashSet::new());
    let capped = CONFLICT_STEM_LENGTHS.iter().map(|max_stem| {
        let trimmed = truncate_utf8_bytes(
            &base,
            (*max_stem).min(255usize.saturating_sub(suffix.len())),
        );
        with_parent(
            rel_path,
            format!("{}{suffix}", if trimmed.is_empty() { "f" } else { trimmed }),
        )
    });
    for cand in capped.chain(std::iter::once(with_parent(rel_path, format!("f{ctag}")))) {
        if !tried.insert(cand.clone()) {
            continue;
        }
        match to_raw(&cand) {
            Ok((d, n)) if !is_longname_file(&n) && d == raw_dir => {
                return Ok(Some((cand, join_raw_path(&d, &n))));
            }
            Ok(_) => {}
            Err(e) => last_err = Some(e),
        }
    }
    last_err.map_or(Ok(None), |e| {
        Err(format!("could not map conflict name to raw path: {e}"))
    })
}

fn choose_conflict_path(
    vault: &Path,
    pending: &PendingFile,
    raw_dir: &str,
    version_key: &str,
) -> Result<(String, String), String> {
    let tag = computer_tag(vault);
    let vault_root = vault
        .join(pending.folder.scope())
        .join(pending.folder.name());
    conflict_candidate(&pending.rel_path, raw_dir, version_key, &tag, &mut |cand| {
        raw_vault_path(vault, &vault_root.join(cand))
    })?
    .ok_or_else(|| "no non-longname conflict path in the cloud".to_string())
}

pub(crate) fn pending_files_for_config(
    vault: &Path,
    cfg: &crate::config::DaemonConfig,
) -> HashMap<String, PendingFile> {
    pending_files_for_folders(vault, &cfg.selected_sync_folders, &cfg.custom_sync_folders)
}

pub(crate) fn pending_files_for_folders(
    vault: &Path,
    home: &[String],
    custom: &[CustomSyncFolder],
) -> HashMap<String, PendingFile> {
    let mut out = HashMap::new();
    let mut insert = |folder: FolderKey, m: FolderSyncManifest| {
        for (rel_path, entry) in m.files {
            if let Some(raw) = entry
                .pending
                .as_ref()
                .filter(|_| entry.is_only_known_here())
                .and_then(|p| p.raw_path.clone())
            {
                out.insert(
                    raw,
                    PendingFile {
                        folder: folder.clone(),
                        rel_path,
                        entry,
                    },
                );
            }
        }
    };
    for f in home {
        let path = get_manifest_path(vault, f);
        let m = read_manifest(&path).ok().flatten().or_else(|| {
            let legacy = get_legacy_manifest_path(vault, f);
            (legacy != path)
                .then(|| read_manifest(&legacy).ok().flatten())
                .flatten()
        });
        if let Some(m) = m {
            insert(FolderKey::home(f), m);
        }
    }
    for c in custom.iter().filter(|c| c.enabled) {
        if let Ok(Some(m)) = read_manifest(&get_custom_manifest_path(vault, &c.alias)) {
            insert(FolderKey::custom(&c.alias), m);
        }
    }
    out
}

fn record_conflict(vault: &Path, pending: &PendingFile, plain_size: u64, conflict_rel: String) {
    let entry = SyncActivityEntry {
        timestamp_secs: current_unix_secs(),
        kind: SyncActivityKind::Conflict,
        scope: pending.folder.scope().to_string(),
        folder: pending.folder.name().to_string(),
        rel_path: pending.rel_path.clone(),
        size_bytes: plain_size,
        detail: Some(conflict_rel),
        count: None,
        limit: None,
    };
    if let Err(e) = append_activity_entries(vault, &[entry]) {
        warn!("Failed to record overdue-edit conflict in activity log: {e}");
    }
}

async fn run_blocking<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, String> {
    tokio::time::timeout(BLOCKING_LIMIT, tokio::task::spawn_blocking(work))
        .await
        .map_err(|_| "blocking operation timed out".to_string())?
        .map_err(|e| format!("blocking task failed: {e}"))
}

struct RoundCtx<'a, F> {
    mount: &'a RawMount,
    vault: &'a Path,
    dates: CloudDates,
    is_active: &'a F,
}

fn classify_err(err: String) -> FileOutcome {
    if is_connection_error(&err) {
        FileOutcome::ConnectionLost
    } else {
        FileOutcome::Failed(err)
    }
}

impl OverdueEdits {
    fn reset(&mut self, mount_run_id: Option<&str>) {
        self.asked.clear();
        self.held.clear();
        self.failures.clear();
        self.bad_copies.clear();
        self.logged_copies.clear();
        self.pending_cache = None;
        self.mount_run_id = mount_run_id.map(str::to_string);
    }

    fn is_candidate(&self, upload: &QueuedUpload) -> bool {
        if upload.uploading {
            return false;
        }
        if self.held.contains(&upload.id) {
            return true;
        }
        let is_overdue = upload.expiry.is_some_and(|exp| exp < -OVERDUE_SECS);
        if upload.tries == 0 && !is_overdue {
            return false;
        }
        self.asked.get(&upload.id).is_none_or(|prev| {
            let is_old = prev
                .answered_at
                .is_some_and(|at| at.elapsed() >= ANSWER_MAX_AGE);
            prev.name != upload.name || upload.tries > prev.tries || (is_overdue && is_old)
        })
    }

    fn mark_asked(&mut self, id: u64, name: String, tries: u64) {
        self.mark(id, name, tries, Some(Instant::now()));
    }

    fn mark(&mut self, id: u64, name: String, tries: u64, answered_at: Option<Instant>) {
        self.failures.remove(&id);
        self.bad_copies.remove(&id);
        self.held.remove(&id);
        let asked = Asked {
            name,
            tries,
            answered_at,
        };
        self.asked.insert(id, asked);
    }

    async fn renew_holds(&self, mount: &RawMount, unsettled: &mut BTreeSet<u64>) -> bool {
        let ids: Vec<u64> = unsettled.iter().copied().collect();
        for id in ids {
            if let Err(e) = mount
                .set_upload_expiry(id, HOLD_EXPIRY_SECS, RC_TIMEOUT)
                .await
            {
                if is_connection_error(&e) {
                    info!("Cloud unreachable while renewing hold for upload {id}: {e}");
                    return false;
                }
                warn!("Could not renew hold for upload {id}: {e}");
                unsettled.remove(&id);
            }
        }
        true
    }

    async fn release_upload<F, Fut>(&self, mount: &RawMount, id: u64, is_active: &F) -> FileOutcome
    where
        F: Fn() -> Fut,
        Fut: Future<Output = bool>,
    {
        if !is_active().await {
            return FileOutcome::Stopped;
        }
        match mount.set_upload_expiry(id, 0.0, RC_TIMEOUT).await {
            Ok(()) => {
                info!("Released overdue upload {id}");
                FileOutcome::Settled
            }
            Err(e) => {
                let outcome = classify_err(e);
                match &outcome {
                    FileOutcome::ConnectionLost => {
                        info!("Could not release overdue upload {id}: cloud unreachable")
                    }
                    FileOutcome::Failed(msg) => {
                        warn!("Could not release overdue upload {id}: {msg}")
                    }
                    FileOutcome::Settled | FileOutcome::Stopped => {}
                }
                outcome
            }
        }
    }

    async fn record_failure<F, Fut>(
        &mut self,
        mount: &RawMount,
        item: &HeldItem,
        reason: &str,
        unsettled: &mut BTreeSet<u64>,
        is_active: &F,
    ) -> bool
    where
        F: Fn() -> Fut,
        Fut: Future<Output = bool>,
    {
        let count = self.failures.entry(item.id).or_default();
        *count += 1;
        if *count < MAX_FAILURES {
            return true;
        }
        if !is_active().await {
            return false;
        }
        match mount.set_upload_expiry(item.id, 0.0, RC_TIMEOUT).await {
            Ok(()) => {
                warn!(
                    "Giving up on overdue upload {} ({}) after {MAX_FAILURES} failed rounds: \
                     {reason}; releasing it",
                    item.id, item.name
                );
                unsettled.remove(&item.id);
                self.mark_asked(item.id, item.name.clone(), item.tries);
                true
            }
            Err(e) if is_connection_error(&e) => {
                info!(
                    "Could not release upload {} after repeated failures: {e}",
                    item.id
                );
                false
            }
            Err(e) => {
                warn!(
                    "Could not release upload {} after repeated failures: {e}",
                    item.id
                );
                true
            }
        }
    }

    async fn settle_file<F, Fut>(
        &mut self,
        ctx: &RoundCtx<'_, F>,
        raw_dir: &str,
        item: &HeldItem,
        cloud_item: Option<CloudItem>,
    ) -> FileOutcome
    where
        F: Fn() -> Fut,
        Fut: Future<Output = bool>,
    {
        let need_content = !ctx.dates.kept
            && cloud_item.is_some_and(|it| {
                !it.is_dir
                    && is_raw_size_of(it.size, item.pending.entry.vault.size)
                    && item.pending.entry.uploaded_content().is_some()
            });
        let mut content = if need_content {
            match ctx.mount.cloud_content(&item.name, QUESTION_LIMIT).await {
                Ok(c) => Some(c),
                Err(e) => return classify_err(e),
            }
        } else {
            None
        };
        let plain_size =
            match judge_held_file(&item.pending.entry, cloud_item, ctx.dates, content.as_ref()) {
                HeldDecision::Release => {
                    return self.release_upload(ctx.mount, item.id, ctx.is_active).await;
                }
                HeldDecision::KeepHolding => {
                    return FileOutcome::Failed(
                        "cloud version could not be identified".to_string(),
                    );
                }
                HeldDecision::PreserveConflict { plain_size } => plain_size,
            };
        if !(ctx.is_active)().await {
            return FileOutcome::Stopped;
        }
        let Some(cloud) = cloud_item else {
            return FileOutcome::Failed("missing cloud item for conflict copy".to_string());
        };
        if !ctx.dates.kept && content.is_none() {
            content = match ctx.mount.cloud_content(&item.name, QUESTION_LIMIT).await {
                Ok(c) => Some(c),
                Err(e) => return classify_err(e),
            };
        }
        let Some(mut key) = version_key(cloud, ctx.dates, content.as_ref()) else {
            return FileOutcome::Failed("cloud version has no key for conflict name".to_string());
        };
        // Once can be a checksum that the cloud does not know yet
        match self.bad_copies.get(&item.id) {
            Some(count) if *count >= 2 => key = format!("{key}-{count}"),
            Some(_) | None => {}
        }
        let (vault_buf, pending_clone, dir_buf) = (
            ctx.vault.to_path_buf(),
            item.pending.clone(),
            raw_dir.to_string(),
        );
        let (conflict_rel, conflict_raw) = match run_blocking(move || {
            choose_conflict_path(&vault_buf, &pending_clone, &dir_buf, &key)
        })
        .await
        {
            Ok(Ok(paths)) => paths,
            Ok(Err(e)) | Err(e) => return FileOutcome::Failed(e),
        };
        let existing = match ctx.mount.cloud_stat(&conflict_raw, QUESTION_LIMIT).await {
            Ok(found) => found,
            Err(e) => return classify_err(e),
        };
        if let Some(found) = existing {
            if found.is_dir {
                return FileOutcome::Failed("conflict target is a directory".to_string());
            }
        } else if let Err(e) = ctx
            .mount
            .copy_in_cloud(&item.name, &conflict_raw, COPY_LIMIT)
            .await
        {
            return classify_err(e);
        }
        match ctx
            .mount
            .verify_own_copy_in_cloud(&item.name, &conflict_raw, cloud.size, QUESTION_LIMIT)
            .await
        {
            Ok(true) => {}
            Ok(false) => {
                *self.bad_copies.entry(item.id).or_default() += 1;
                return FileOutcome::Failed("conflict copy verification failed".to_string());
            }
            Err(e) => return classify_err(e),
        }
        if self.logged_copies.insert(conflict_raw) {
            let (vault_buf, pending_clone, rel_clone) =
                (ctx.vault.to_path_buf(), item.pending.clone(), conflict_rel);
            let _ = run_blocking(move || {
                record_conflict(&vault_buf, &pending_clone, plain_size, rel_clone);
            })
            .await
            .inspect_err(|e| warn!("Could not log overdue-edit conflict: {e}"));
        }
        // Listing a directory while uploads of the last run are left makes rclone show wrong files
        let may_refresh = ctx.mount.is_settled() && (ctx.is_active)().await;
        if !may_refresh {
            // The next full refresh shows the copy
        } else if let Err(e) = ctx.mount.refresh_directory(raw_dir).await {
            info!("Could not refresh directory after preserving conflict copy: {e}");
        }
        self.release_upload(ctx.mount, item.id, ctx.is_active).await
    }

    pub(crate) async fn round<L, LFut, A, AFut>(
        &mut self,
        mount: &RawMount,
        vault: &Path,
        load_pending: L,
        is_active: A,
    ) -> Duration
    where
        L: FnOnce() -> LFut,
        LFut: Future<Output = Option<HashMap<String, PendingFile>>>,
        A: Fn() -> AFut,
        AFut: Future<Output = bool>,
    {
        if self.mount_run_id.as_deref() != Some(mount.run_id()) {
            self.reset(Some(mount.run_id()));
        }
        let queue = match mount.queued_uploads(RC_TIMEOUT).await {
            Ok(q) => q,
            Err(e) => {
                info!("Could not read upload queue for overdue-edit check: {e}");
                return IDLE_POLL;
            }
        };
        let in_queue: HashSet<u64> = queue.iter().map(|u| u.id).collect();
        self.asked.retain(|id, _| in_queue.contains(id));
        self.held.retain(|id| in_queue.contains(id));
        self.failures.retain(|id, _| in_queue.contains(id));
        self.bad_copies.retain(|id, _| in_queue.contains(id));
        if queue.is_empty() {
            return IDLE_POLL;
        }
        let candidates: Vec<QueuedUpload> =
            queue.into_iter().filter(|u| self.is_candidate(u)).collect();
        if candidates.is_empty() {
            return ACTIVE_POLL;
        }
        self.pending_cache = self
            .pending_cache
            .take()
            // A decision about a held upload needs the present state
            .filter(|(read_at, _)| self.held.is_empty() && read_at.elapsed() < MANIFEST_MAX_AGE);
        if self.pending_cache.is_none() {
            let Some(loaded) = load_pending().await else {
                return ACTIVE_POLL;
            };
            self.pending_cache = Some((Instant::now(), loaded));
        }
        if !is_active().await {
            return IDLE_POLL;
        }
        let Some((_, pending_by_raw)) = &self.pending_cache else {
            return ACTIVE_POLL;
        };
        let mut new_files = Vec::new();
        let mut to_check = Vec::new();
        for u in candidates {
            let Some(pending) = pending_by_raw.get(&u.name) else {
                continue;
            };
            if u.tries == 0
                && pending.entry.replaced().is_none()
                && pending.entry.superseded().is_empty()
            {
                new_files.push((u.id, u.name, u.tries));
                continue;
            }
            to_check.push(HeldItem {
                id: u.id,
                name: u.name,
                tries: u.tries,
                pending: pending.clone(),
            });
        }
        for (id, name, tries) in new_files {
            self.mark(id, name, tries, None);
        }
        if to_check.is_empty() {
            return ACTIVE_POLL;
        }
        let mut held = Vec::with_capacity(to_check.len());
        let mut unsettled = BTreeSet::new();
        for item in to_check {
            if !is_active().await {
                return IDLE_POLL;
            }
            match mount
                .set_upload_expiry(item.id, HOLD_EXPIRY_SECS, RC_TIMEOUT)
                .await
            {
                Ok(()) => {
                    unsettled.insert(item.id);
                    self.held.insert(item.id);
                    held.push(item);
                }
                Err(e) if is_connection_error(&e) => {
                    info!("Cloud unreachable while holding upload {}: {e}", item.id);
                    return IDLE_POLL;
                }
                Err(e) => warn!("Could not hold overdue upload {}: {e}", item.id),
            }
        }
        if held.is_empty() || !is_active().await {
            return if held.is_empty() {
                ACTIVE_POLL
            } else {
                IDLE_POLL
            };
        }
        let dates = match mount.cloud_dates(QUESTION_LIMIT).await {
            Ok(d) => d,
            Err(e) if is_connection_error(&e) => {
                info!("Cloud unreachable while checking overdue edits: {e}");
                return IDLE_POLL;
            }
            Err(e) => {
                warn!("Could not read cloud capabilities for overdue edits: {e}");
                for item in &held {
                    if !self
                        .record_failure(mount, item, &e, &mut unsettled, &is_active)
                        .await
                    {
                        return IDLE_POLL;
                    }
                }
                return ACTIVE_POLL;
            }
        };
        if !dates.copies {
            for item in &held {
                warn!(
                    "Backend cannot copy files in the cloud; releasing overdue upload {} ({})",
                    item.id, item.name
                );
                match self.release_upload(mount, item.id, &is_active).await {
                    FileOutcome::Settled => self.mark_asked(item.id, item.name.clone(), item.tries),
                    FileOutcome::Stopped | FileOutcome::ConnectionLost => return IDLE_POLL,
                    FileOutcome::Failed(_) => {}
                }
            }
            return ACTIVE_POLL;
        }
        let ctx = RoundCtx {
            mount,
            vault,
            dates,
            is_active: &is_active,
        };
        let mut by_dir: BTreeMap<String, Vec<HeldItem>> = BTreeMap::new();
        for item in held {
            let dir = split_raw_path(&item.name).0.to_string();
            by_dir.entry(dir).or_default().push(item);
        }
        let renew_interval = self.renew_interval.unwrap_or(RENEW_INTERVAL);
        let mut renewed_at = Instant::now();
        for (dir, items) in by_dir.into_iter().take(MAX_DIRS_PER_ROUND) {
            if renewed_at.elapsed() >= renew_interval {
                if !self.renew_holds(mount, &mut unsettled).await {
                    return IDLE_POLL;
                }
                renewed_at = Instant::now();
            }
            if !is_active().await {
                return IDLE_POLL;
            }
            // Also a cloud that does not keep the dates of files has one for each version
            let listed = match mount.cloud_list(&dir, !dates.slow, QUESTION_LIMIT).await {
                Ok(list) => list,
                Err(e)
                    if is_rate_limited(&e)
                        || (is_connection_error(&e) && !is_cloud_reachable(mount).await) =>
                {
                    info!("Cloud unreachable while listing {dir:?} for overdue edits: {e}");
                    return IDLE_POLL;
                }
                Err(e) => {
                    warn!("Could not list {dir:?} for overdue edits: {e}");
                    for item in &items {
                        if !self
                            .record_failure(mount, item, &e, &mut unsettled, &is_active)
                            .await
                        {
                            return IDLE_POLL;
                        }
                    }
                    continue;
                }
            };
            for item in &items {
                if !is_active().await {
                    return IDLE_POLL;
                }
                if renewed_at.elapsed() >= renew_interval {
                    if !self.renew_holds(mount, &mut unsettled).await {
                        return IDLE_POLL;
                    }
                    renewed_at = Instant::now();
                }
                let mut cloud_item = listed.get(split_raw_path(&item.name).1).copied();
                if dates.slow && cloud_item.is_some_and(|it| !it.is_dir) {
                    match mount.cloud_stat(&item.name, QUESTION_LIMIT).await {
                        Ok(found) => cloud_item = found,
                        Err(e) => {
                            info!("Could not ask for the date of an overdue edit: {e}");
                            return IDLE_POLL;
                        }
                    }
                }
                let mut outcome = self.settle_file(&ctx, &dir, item, cloud_item).await;
                match &outcome {
                    FileOutcome::ConnectionLost if is_cloud_reachable(mount).await => {
                        outcome = FileOutcome::Failed("the cloud took too long".to_string());
                    }
                    FileOutcome::Failed(e) if is_rate_limited(e) => return IDLE_POLL,
                    _ => {}
                }
                match outcome {
                    FileOutcome::Settled => {
                        unsettled.remove(&item.id);
                        self.mark_asked(item.id, item.name.clone(), item.tries);
                    }
                    FileOutcome::Failed(reason) => {
                        if !self
                            .record_failure(mount, item, &reason, &mut unsettled, &is_active)
                            .await
                        {
                            return IDLE_POLL;
                        }
                    }
                    FileOutcome::ConnectionLost | FileOutcome::Stopped => return IDLE_POLL,
                }
            }
        }
        ACTIVE_POLL
    }
}

/// Background loop mirroring `cloud_notices::follow`. Never ends.
pub async fn follow(state: Arc<crate::ipc::DaemonSharedState>) {
    let mut worker = OverdueEdits::default();
    let mut delay = IDLE_POLL;
    loop {
        tokio::time::sleep(delay).await;
        if !state.is_vault_open().await {
            worker.reset(None);
            delay = IDLE_POLL;
            continue;
        }
        let Some(mount) = crate::process::RAW_MOUNT.current() else {
            worker.reset(None);
            delay = IDLE_POLL;
            continue;
        };
        let state_ref = &state;
        let mount_ref = &mount;
        let load_pending = || async {
            let cfg = state_ref.daemon_config.read().await.clone();
            let target = state_ref.target_mount_path.clone();
            run_blocking(move || pending_files_for_config(&target, &cfg))
                .await
                .inspect_err(|e| warn!("Could not read manifests for overdue edits: {e}"))
                .ok()
        };
        let is_active = || async {
            state_ref.is_vault_open().await && crate::process::RAW_MOUNT.is_current(Some(mount_ref))
        };
        delay = worker
            .round(&mount, &state.target_mount_path, load_pending, is_active)
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::fake_rc;
    use serde_json::json;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Mutex;

    fn raw_size(plain: u64) -> i64 {
        (HEADER_SIZE_V3 as u64
            + plain
            + if plain == 0 {
                0
            } else {
                CHUNK_OVERHEAD_V3 as u64
            }) as i64
    }

    fn ver(size: u64, mtime_secs: i64, cloud_mtime_secs: Option<i64>) -> VaultVersion {
        VaultVersion {
            size,
            mtime_secs,
            cloud_mtime_secs,
        }
    }

    fn pending_file(
        raw_path: &str,
        rel_path: &str,
        replaced: Option<VaultVersion>,
        superseded: Vec<VaultVersion>,
        content: Option<ContentId>,
    ) -> PendingFile {
        PendingFile {
            folder: FolderKey::custom("Work"),
            rel_path: rel_path.to_string(),
            entry: ManifestEntry {
                vault: ver(10, 100, None),
                local_mtime_ns: Some(100),
                pending: Some(PendingUpload {
                    run: Some("r1".into()),
                    since_secs: 10,
                    replaced,
                    superseded,
                    raw_path: Some(raw_path.to_string()),
                    origin: VersionOrigin::ThisComputer,
                    content,
                }),
            },
        }
    }

    fn test_vault(name: &str) -> (PathBuf, PathBuf) {
        let base = std::env::temp_dir().join(format!("aksync_od_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let vault = base.join("vault");
        std::fs::create_dir_all(&vault).unwrap();
        (base, vault)
    }

    fn fsinfo(kept: bool, copies: bool) -> serde_json::Value {
        let precision = if kept { 1 } else { 1_000_000_000_000i64 };
        json!({ "Precision": precision, "Features": { "Copy": copies } })
    }

    fn list_item(name: &str, plain: u64, mtime: &str) -> serde_json::Value {
        json!({ "Name": name, "Size": raw_size(plain), "IsDir": false, "ModTime": mtime })
    }

    fn stat_item(name: &str, plain: u64, hash: &str) -> serde_json::Value {
        json!({
            "item": {
                "Name": name,
                "Size": raw_size(plain),
                "IsDir": false,
                "ModTime": "2026-12-27T18:59:04Z",
                "Hashes": { "sha1": hash }
            }
        })
    }

    fn q_item(id: u64, name: &str, tries: u64, uploading: bool, expiry: f64) -> serde_json::Value {
        json!({ "id": id, "name": name, "tries": tries, "uploading": uploading, "expiry": expiry })
    }

    async fn run_round(
        worker: &mut OverdueEdits,
        mount: &RawMount,
        vault: &Path,
        pending: HashMap<String, PendingFile>,
    ) -> Duration {
        worker
            .round(mount, vault, || async { Some(pending) }, || async { true })
            .await
    }

    #[tokio::test]
    async fn test_healthy_queue_and_new_files_ask_nothing() {
        let (base, vault) = test_vault("healthy");
        let calls = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen = Arc::clone(&calls);
        let queue = Arc::new(Mutex::new(json!({
            "queue": [
                q_item(1, "d/a", 1, true, -10.0),
                q_item(2, "d/b", 1, true, -10.0),
                q_item(3, "d/c", 1, true, -10.0),
                q_item(4, "d/d", 1, true, -10.0),
            ]
        })));
        let q = Arc::clone(&queue);
        let addr = fake_rc::serve(move |cmd, _| {
            seen.lock().unwrap().push(cmd.to_string());
            match cmd {
                "vfs/queue" => q.lock().unwrap().clone(),
                other => panic!("unexpected {other}"),
            }
        })
        .await;
        let mount = fake_rc::mount(&addr);
        let mut worker = OverdueEdits::default();
        let manifest_reads = Arc::new(AtomicUsize::new(0));
        let mr = Arc::clone(&manifest_reads);
        let delay = worker
            .round(
                &mount,
                &vault,
                || async move {
                    mr.fetch_add(1, Ordering::SeqCst);
                    Some(HashMap::new())
                },
                || async { true },
            )
            .await;
        assert_eq!(delay, ACTIVE_POLL);
        assert_eq!(manifest_reads.load(Ordering::SeqCst), 0);
        assert_eq!(*calls.lock().unwrap(), vec!["vfs/queue"]);

        // New file with tries == 0 is marked asked without touching fsinfo/list/set-expiry
        *queue.lock().unwrap() = json!({ "queue": [q_item(5, "d/new", 0, false, -60.0)] });
        let mut map = HashMap::new();
        map.insert(
            "d/new".into(),
            pending_file("d/new", "new.txt", None, vec![], None),
        );
        let delay = run_round(&mut worker, &mount, &vault, map).await;
        assert_eq!(delay, ACTIVE_POLL);
        assert_eq!(*calls.lock().unwrap(), vec!["vfs/queue", "vfs/queue"]);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn test_four_hanging_uploads_and_overdue_edit_with_known_version_released() {
        let (base, vault) = test_vault("hanging_known");
        let events = Arc::new(Mutex::new(Vec::<(String, serde_json::Value)>::new()));
        let seen = Arc::clone(&events);
        let addr = fake_rc::serve(move |cmd, params| {
            seen.lock().unwrap().push((cmd.to_string(), params.clone()));
            match cmd {
                "vfs/queue" => json!({
                    "queue": [
                        q_item(1, "d/u1", 1, true, -90.0),
                        q_item(2, "d/u2", 1, true, -90.0),
                        q_item(3, "d/u3", 1, true, -90.0),
                        q_item(4, "d/u4", 1, true, -90.0),
                        q_item(5, "d/edit", 0, false, -45.0),
                    ]
                }),
                "vfs/queue-set-expiry" => json!({}),
                "operations/fsinfo" => fsinfo(true, true),
                "operations/list" => {
                    json!({ "list": [list_item("edit", 10, "1970-01-01T00:01:40Z")] })
                }
                other => panic!("unexpected {other}"),
            }
        })
        .await;
        let mount = fake_rc::mount(&addr);
        let mut worker = OverdueEdits::default();
        let mut map = HashMap::new();
        map.insert(
            "d/edit".into(),
            pending_file("d/edit", "edit.txt", Some(ver(10, 100, None)), vec![], None),
        );
        assert_eq!(
            run_round(&mut worker, &mount, &vault, map).await,
            ACTIVE_POLL
        );
        let log = events.lock().unwrap();
        let holds: Vec<_> = log
            .iter()
            .filter(|(c, _)| c == "vfs/queue-set-expiry")
            .map(|(_, p)| (p["id"].as_u64(), p["expiry"].as_f64()))
            .collect();
        assert_eq!(
            holds,
            vec![(Some(5), Some(HOLD_EXPIRY_SECS)), (Some(5), Some(0.0))]
        );
        assert!(log
            .iter()
            .any(|(c, p)| c == "operations/list" && p["opt"]["noModTime"] == json!(false)));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_an_old_answer_does_not_count_while_the_upload_still_waits() {
        let queued = |expiry: f64| -> QueuedUpload {
            serde_json::from_value(q_item(5, "d/edit", 0, false, expiry)).unwrap()
        };
        let mut worker = OverdueEdits::default();
        assert!(worker.is_candidate(&queued(-45.0)));
        worker.mark_asked(5, "d/edit".to_string(), 0);
        assert!(!worker.is_candidate(&queued(-45.0)));
        let long_ago = Instant::now().checked_sub(ANSWER_MAX_AGE).unwrap();
        worker.mark(5, "d/edit".to_string(), 0, Some(long_ago));
        assert!(worker.is_candidate(&queued(-45.0)));
        assert!(!worker.is_candidate(&queued(-1.0)));
        // New files are never asked about because of the time
        worker.mark(5, "d/edit".to_string(), 0, None);
        assert!(!worker.is_candidate(&queued(-900.0)));
        assert!(is_rate_limited(
            "googleapi: Error 403: User Rate Limit Exceeded"
        ));
        assert!(!is_rate_limited("directory not found"));
    }

    #[tokio::test]
    async fn test_held_edit_is_asked_about_again_when_the_connection_is_back() {
        let (base, vault) = test_vault("held_again");
        // Like rclone: a hold changes what the queue shows
        let expiry = Arc::new(Mutex::new(-45.0));
        let is_online = Arc::new(AtomicUsize::new(0));
        let (shown, online) = (Arc::clone(&expiry), Arc::clone(&is_online));
        let addr = fake_rc::serve(move |cmd, params| match cmd {
            "vfs/queue" => {
                json!({ "queue": [q_item(5, "d/edit", 0, false, *shown.lock().unwrap())] })
            }
            "vfs/queue-set-expiry" => {
                *shown.lock().unwrap() = params["expiry"].as_f64().unwrap();
                json!({})
            }
            "operations/fsinfo" => fsinfo(true, true),
            "operations/list" if online.load(Ordering::SeqCst) == 0 => {
                json!({ "error": "dial tcp 1.2.3.4:443: connect: connection refused", "status": 500 })
            }
            "operations/stat" if online.load(Ordering::SeqCst) == 0 => {
                json!({ "error": "dial tcp 1.2.3.4:443: connect: connection refused", "status": 500 })
            }
            "operations/list" => {
                json!({ "list": [list_item("edit", 10, "1970-01-01T00:01:40Z")] })
            }
            other => panic!("unexpected {other}"),
        })
        .await;
        let mount = fake_rc::mount(&addr);
        let mut worker = OverdueEdits::default();
        let pending = || {
            let file = pending_file("d/edit", "edit.txt", Some(ver(10, 100, None)), vec![], None);
            HashMap::from([("d/edit".to_string(), file)])
        };
        for _ in 0..3 {
            run_round(&mut worker, &mount, &vault, pending()).await;
            assert_eq!(*expiry.lock().unwrap(), HOLD_EXPIRY_SECS);
        }
        is_online.store(1, Ordering::SeqCst);
        run_round(&mut worker, &mount, &vault, pending()).await;
        assert_eq!(*expiry.lock().unwrap(), 0.0);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn test_many_files_in_one_folder_cost_one_cloud_list() {
        let (base, vault) = test_vault("one_list");
        let lists = Arc::new(AtomicUsize::new(0));
        let lc = Arc::clone(&lists);
        let addr = fake_rc::serve(move |cmd, _| match cmd {
            "vfs/queue" => json!({
                "queue": [
                    q_item(1, "d/a", 0, false, -30.0),
                    q_item(2, "d/b", 0, false, -30.0),
                    q_item(3, "d/c", 0, false, -30.0),
                ]
            }),
            "vfs/queue-set-expiry" => json!({}),
            "operations/fsinfo" => fsinfo(true, true),
            "operations/list" => {
                lc.fetch_add(1, Ordering::SeqCst);
                json!({
                    "list": [
                        list_item("a", 10, "1970-01-01T00:01:40Z"),
                        list_item("b", 10, "1970-01-01T00:01:40Z"),
                        list_item("c", 10, "1970-01-01T00:01:40Z"),
                    ]
                })
            }
            other => panic!("unexpected {other}"),
        })
        .await;
        let mount = fake_rc::mount(&addr);
        let mut worker = OverdueEdits::default();
        let mut map = HashMap::new();
        for name in ["a", "b", "c"] {
            let raw = format!("d/{name}");
            map.insert(
                raw.clone(),
                pending_file(&raw, name, Some(ver(10, 100, None)), vec![], None),
            );
        }
        run_round(&mut worker, &mount, &vault, map).await;
        assert_eq!(lists.load(Ordering::SeqCst), 1);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn test_unknown_version_copied_once_across_failed_verify_and_copy_timeout() {
        let (base, vault) = test_vault("copy_once");
        std::fs::create_dir_all(vault.join("custom/Work")).unwrap();
        let copies = Arc::new(AtomicUsize::new(0));
        let cp = Arc::clone(&copies);
        let stored = Arc::new(Mutex::new(false));
        let st = Arc::clone(&stored);
        let verify_calls = Arc::new(AtomicUsize::new(0));
        let vc = Arc::clone(&verify_calls);
        let released = Arc::new(Mutex::new(Vec::<u64>::new()));
        let rel = Arc::clone(&released);
        let addr = fake_rc::serve(move |cmd, params| match cmd {
            "vfs/queue" => json!({ "queue": [q_item(7, "custom/Work/doc", 0, false, -50.0)] }),
            "vfs/queue-set-expiry" => {
                if params["expiry"].as_f64() == Some(0.0) {
                    rel.lock().unwrap().push(params["id"].as_u64().unwrap());
                }
                json!({})
            }
            "operations/fsinfo" => fsinfo(true, true),
            "operations/list" => {
                json!({ "list": [list_item("doc", 20, "1970-01-01T00:05:00Z")] })
            }
            "operations/copyfile" => {
                cp.fetch_add(1, Ordering::SeqCst);
                *st.lock().unwrap() = true;
                // First copy stores in the cloud but times out to the caller
                json!({ "status": 500, "error": "request timeout" })
            }
            "operations/stat" => {
                let remote = params["remote"].as_str().unwrap();
                if remote == crate::process::VAULT_IDENTITY_FILE {
                    // Only asked to see whether the cloud answers
                    json!({ "item": null })
                } else if remote == "custom/Work/doc" {
                    stat_item("doc", 20, "abc")
                } else if *st.lock().unwrap() {
                    let n = vc.fetch_add(1, Ordering::SeqCst);
                    // First verification after the copy fails with a wrong hash, next succeeds
                    let hash = if n == 1 { "wrong" } else { "abc" };
                    stat_item(remote, 20, hash)
                } else {
                    json!({ "item": null })
                }
            }
            "vfs/refresh" => json!({ "result": { "custom/Work": "OK" } }),
            other => panic!("unexpected {other}"),
        })
        .await;
        let mount = fake_rc::mount(&addr);
        let mut worker = OverdueEdits::default();
        let mut map = HashMap::new();
        map.insert(
            "custom/Work/doc".into(),
            pending_file(
                "custom/Work/doc",
                "doc.txt",
                Some(ver(10, 100, None)),
                vec![],
                None,
            ),
        );
        // Round 1: copy stores in cloud then times out, although the cloud answers -> not released yet
        assert_eq!(
            run_round(&mut worker, &mount, &vault, map.clone()).await,
            ACTIVE_POLL
        );
        assert_eq!(copies.load(Ordering::SeqCst), 1);
        assert!(released.lock().unwrap().is_empty());

        // Round 2: finds existing target, first verify fails -> still no second copy, not released
        assert_eq!(
            run_round(&mut worker, &mount, &vault, map.clone()).await,
            ACTIVE_POLL
        );
        assert_eq!(copies.load(Ordering::SeqCst), 1);
        assert!(released.lock().unwrap().is_empty());

        // Round 3: finds existing target, verify succeeds -> released with exactly one copy and one activity entry
        assert_eq!(
            run_round(&mut worker, &mount, &vault, map.clone()).await,
            ACTIVE_POLL
        );
        assert_eq!(copies.load(Ordering::SeqCst), 1);
        assert_eq!(*released.lock().unwrap(), vec![7]);
        assert_eq!(load_activity_log(&vault).len(), 1);

        // The upload waits behind others and is checked again -> the same copy is no news
        let long_ago = Instant::now().checked_sub(ANSWER_MAX_AGE).unwrap();
        worker.mark(7, "custom/Work/doc".to_string(), 0, Some(long_ago));
        run_round(&mut worker, &mount, &vault, map).await;
        assert_eq!(*released.lock().unwrap(), vec![7, 7]);
        assert_eq!(copies.load(Ordering::SeqCst), 1);
        assert_eq!(load_activity_log(&vault).len(), 1);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn test_one_bad_file_does_not_stop_another_and_gives_up_after_five_failures() {
        let (base, vault) = test_vault("five_failures");
        let released = Arc::new(Mutex::new(Vec::<u64>::new()));
        let rel = Arc::clone(&released);
        let addr = fake_rc::serve(move |cmd, params| match cmd {
            "vfs/queue" => json!({
                "queue": [
                    q_item(1, "bad/f", 0, false, -30.0),
                    q_item(2, "good/g", 0, false, -30.0),
                ]
            }),
            "vfs/queue-set-expiry" => {
                if params["expiry"].as_f64() == Some(0.0) {
                    rel.lock().unwrap().push(params["id"].as_u64().unwrap());
                }
                json!({})
            }
            "operations/fsinfo" => fsinfo(true, true),
            "operations/list" if params["remote"] == "bad" => {
                json!({ "status": 500, "error": "backend error" })
            }
            "operations/list" => {
                json!({ "list": [list_item("g", 10, "1970-01-01T00:01:40Z")] })
            }
            other => panic!("unexpected {other}"),
        })
        .await;
        let mount = fake_rc::mount(&addr);
        let mut worker = OverdueEdits::default();
        let mut map = HashMap::new();
        map.insert(
            "bad/f".into(),
            pending_file("bad/f", "f.txt", Some(ver(10, 100, None)), vec![], None),
        );
        map.insert(
            "good/g".into(),
            pending_file("good/g", "g.txt", Some(ver(10, 100, None)), vec![], None),
        );
        for round_num in 1..=MAX_FAILURES {
            run_round(&mut worker, &mount, &vault, map.clone()).await;
            if round_num < MAX_FAILURES {
                assert_eq!(*released.lock().unwrap(), vec![2], "round {round_num}");
            }
        }
        assert_eq!(*released.lock().unwrap(), vec![2, 1]);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn test_holds_are_renewed_between_directories_and_renamed_upload_is_rechecked() {
        let (base, vault) = test_vault("renew_and_rename");
        let events = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen = Arc::clone(&events);
        let queue = Arc::new(Mutex::new(json!({
            "queue": [
                q_item(1, "d1/a", 0, false, -30.0),
                q_item(2, "d2/b", 0, false, -30.0),
            ]
        })));
        let q = Arc::clone(&queue);
        let addr = fake_rc::serve(move |cmd, params| match cmd {
            "vfs/queue" => q.lock().unwrap().clone(),
            "vfs/queue-set-expiry" => {
                let id = params["id"].as_u64().unwrap();
                let exp = params["expiry"].as_f64().unwrap();
                seen.lock().unwrap().push(format!("expiry:{id}:{exp}"));
                json!({})
            }
            "operations/fsinfo" => fsinfo(true, true),
            "operations/list" => {
                let dir = params["remote"].as_str().unwrap();
                if dir == "d1" {
                    std::thread::sleep(Duration::from_millis(50));
                }
                seen.lock().unwrap().push(format!("list:{dir}"));
                let name = if dir == "d1" { "a" } else { "b" };
                json!({ "list": [list_item(name, 10, "1970-01-01T00:01:40Z")] })
            }
            other => panic!("unexpected {other}"),
        })
        .await;
        let mount = fake_rc::mount(&addr);
        let mut worker = OverdueEdits {
            renew_interval: Some(Duration::from_millis(20)),
            ..OverdueEdits::default()
        };
        let mut map = HashMap::new();
        map.insert(
            "d1/a".into(),
            pending_file("d1/a", "a.txt", Some(ver(10, 100, None)), vec![], None),
        );
        map.insert(
            "d2/b".into(),
            pending_file("d2/b", "b.txt", Some(ver(10, 100, None)), vec![], None),
        );
        run_round(&mut worker, &mount, &vault, map.clone()).await;
        {
            let log = events.lock().unwrap();
            let list_d1 = log.iter().position(|e| e == "list:d1").unwrap();
            let list_d2 = log.iter().position(|e| e == "list:d2").unwrap();
            let renewed = log[list_d1 + 1..list_d2]
                .iter()
                .any(|e| *e == format!("expiry:2:{HOLD_EXPIRY_SECS}"));
            assert!(renewed, "expected hold renewal for id 2 before d2: {log:?}");
        }

        // Rename id 1 to d2/a_new: it must be asked about again at its new path once manifests refresh
        events.lock().unwrap().clear();
        worker.pending_cache = None;
        *queue.lock().unwrap() = json!({ "queue": [q_item(1, "d2/a_new", 0, false, -30.0)] });
        map.insert(
            "d2/a_new".into(),
            pending_file(
                "d2/a_new",
                "a_new.txt",
                Some(ver(10, 100, None)),
                vec![],
                None,
            ),
        );
        run_round(&mut worker, &mount, &vault, map).await;
        let log = events.lock().unwrap();
        assert!(
            log.iter().any(|e| e == "list:d2"),
            "expected list:d2 in {log:?}"
        );
        assert!(
            log.iter().any(|e| e == "expiry:1:0"),
            "expected renamed id 1 released in {log:?}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}
