//! The identity file of the vault root (`.aksync_diriv`).
//!
//! Every name in the root is bound to it. If it gets lost while names are left, nobody can read the vault any more,
//! so the configuration keeps a copy. That is no secret: the file lies in the cloud in plain sight and holds only a
//! random number and a tag made with the vault key.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use mycloud_crypto::{
    decrypt_filename, hash_long_cipher_name, is_longname_file, longname_sidecar_for,
    looks_encrypted, CryptoEngine, HEADER_SIZE_V3, MAGIC_V3,
};
use serde::{Deserialize, Serialize};
use tracing::{error, info, warn};

use crate::config::DaemonConfig;
use crate::ipc::DaemonSharedState;
use crate::process::{ProcessError, RawMount, VAULT_IDENTITY_FILE, VAULT_METADATA_FILE};

/// Limit for one question to the cloud. Without an answer the vault starts as if there was no copy.
const QUESTION_LIMIT: Duration = Duration::from_secs(10);
/// Time between two looks at the identity file of a mounted vault, which grows up to the maximum
const FIRST_LOOK_DELAY: Duration = if cfg!(test) {
    Duration::from_millis(200)
} else {
    Duration::from_secs(5)
};
const MAX_LOOK_DELAY: Duration = Duration::from_secs(60);
/// Upper limit for a file that holds a long name
const MAX_SIDECAR_SIZE: u64 = 1024;

/// Copy of the identity file of one vault
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultIdentity {
    /// Verification tag of the vault that the file belongs to
    vault_tag: String,
    content_hex: String,
    /// The ID that the cloud has given the file, if it does that. Another account never has a file with this ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cloud_id: Option<String>,
}

/// The identity file as the cloud shows it
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredIdentity {
    pub cloud_id: Option<String>,
}

impl StoredIdentity {
    /// Parses an item of `rclone lsjson` or `operations/stat`.
    pub fn parse(item: &serde_json::Value) -> Result<Self, String> {
        if item.get("IsDir").and_then(serde_json::Value::as_bool) != Some(false) {
            return Err("the identity of the vault is not a file".to_string());
        }
        let id = item.get("ID").and_then(serde_json::Value::as_str);
        Ok(Self {
            cloud_id: id.filter(|id| !id.is_empty()).map(str::to_string),
        })
    }
}

/// How the names in the root of a vault fit to an identity
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fit {
    /// At least one name belongs to it. Names are authenticated, so this is a proof.
    Proven,
    /// There are no encrypted names
    NoNames,
    Foreign,
}

/// Compares an identity file with the names in the root of the raw mount.
fn judge(engine: &CryptoEngine, content: &[u8], raw_root: &Path) -> std::io::Result<Fit> {
    let Ok(id) = engine.verify_v3_header(content) else {
        return Ok(Fit::Foreign);
    };
    let id = hex::encode(id);
    let mut names = Vec::new();
    for entry in std::fs::read_dir(raw_root)? {
        let name = entry?.file_name().into_string();
        names.extend(name.ok().filter(|name| looks_encrypted(name)));
    }
    if names.is_empty() {
        return Ok(Fit::NoNames);
    }
    // Long names come last: each of them needs a look into another file
    names.sort_by_key(|name| is_longname_file(name));
    let belongs = |name: &String| {
        let full_name = if is_longname_file(name) {
            read_long_name(raw_root, name)
        } else {
            Some(name.clone())
        };
        full_name.is_some_and(|name| decrypt_filename(engine, &name, Some(&id)).is_ok())
    };
    Ok(if names.iter().any(belongs) {
        Fit::Proven
    } else {
        Fit::Foreign
    })
}

/// Reads the encrypted name of an entry whose name is too long for the cloud.
fn read_long_name(raw_root: &Path, raw_name: &str) -> Option<String> {
    use std::io::Read;
    let file = std::fs::File::open(raw_root.join(longname_sidecar_for(raw_name))).ok()?;
    let mut name = String::new();
    file.take(MAX_SIDECAR_SIZE).read_to_string(&mut name).ok()?;
    (hash_long_cipher_name(&name) == raw_name).then_some(name)
}

/// Returns true if this may be the content of an identity file. Only the vault key can prove it.
fn has_valid_form(content: &[u8]) -> bool {
    content.len() == HEADER_SIZE_V3 && content.starts_with(MAGIC_V3)
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> std::io::Result<T> + Send + 'static,
) -> std::io::Result<T> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(std::io::Error::other)?
}

impl VaultIdentity {
    /// Makes a copy of the identity file of the vault with this verification tag, unless that cannot be one.
    pub fn new(vault_tag: &str, content: &[u8], cloud_id: Option<String>) -> Option<Self> {
        has_valid_form(content).then(|| Self {
            vault_tag: vault_tag.to_string(),
            content_hex: hex::encode(content),
            cloud_id,
        })
    }

    /// The copy for the configured vault, if there is one
    pub fn known(cfg: &DaemonConfig) -> Option<&Self> {
        let tag = cfg.vault_verification_tag.as_ref()?;
        let identity = cfg.vault_identity.as_ref()?;
        (identity.vault_tag == *tag && has_valid_form(&identity.content())).then_some(identity)
    }

    pub fn content(&self) -> Vec<u8> {
        hex::decode(&self.content_hex).unwrap_or_default()
    }

    /// Returns true if the storage that holds `stored` is certainly the one from which this copy comes.
    pub fn is_same_file(&self, stored: &StoredIdentity) -> bool {
        self.cloud_id.is_some() && self.cloud_id == stored.cloud_id
    }

    /// The same identity in a storage where the file has another ID
    pub fn for_new_storage(self) -> Self {
        Self {
            cloud_id: None,
            ..self
        }
    }

    /// Puts the identity file back if the cloud has lost it, before mycloud-fuse looks for it. Nothing is written
    /// unless the file is certainly missing, the vault itself is there and the names in it fit.
    ///
    /// Fails if the vault folder is gone as a whole: a new one in its place would hide that.
    pub async fn restore_if_missing(
        &self,
        mount: &RawMount,
        raw_root: &Path,
        key: &[u8; 32],
    ) -> Result<(), ProcessError> {
        let path = raw_root.join(VAULT_IDENTITY_FILE);
        let shown = blocking(move || std::fs::symlink_metadata(path)).await;
        if !shown.is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
            return Ok(());
        }
        // An error means that nobody knows
        if !matches!(mount.is_identity_pending().await, Ok(false)) {
            return Ok(());
        }
        match mount.stored_identity(QUESTION_LIMIT).await {
            Ok(None) => {}
            Ok(Some(_)) => {
                // Otherwise mycloud-fuse would make another one
                if let Err(e) = mount.refresh_directory("").await {
                    warn!("Could not refresh the vault folder: {e}");
                }
                return Ok(());
            }
            Err(e) => {
                info!("Could not look for the identity file of the vault: {e}");
                return Ok(());
            }
        }
        match mount.cloud_stat(VAULT_METADATA_FILE, QUESTION_LIMIT).await {
            Ok(Some(_)) => {}
            Ok(None) => return Err(ProcessError::VaultMissing(crate::home_sync::VAULT_MISSING)),
            Err(e) => {
                info!("Could not look for the vault in the cloud: {e}");
                return Ok(());
            }
        }
        let (content, raw_root, engine) = (
            self.content(),
            raw_root.to_path_buf(),
            CryptoEngine::from_key(*key),
        );
        let restored = blocking(move || {
            use std::io::Write;
            if judge(&engine, &content, &raw_root)? == Fit::Foreign {
                return Ok(false);
            }
            // Never replaces a file
            let mut file = std::fs::File::create_new(raw_root.join(VAULT_IDENTITY_FILE))?;
            file.write_all(&content)?;
            file.sync_all()?;
            Ok(true)
        });
        match restored.await {
            Ok(true) => warn!("The cloud has lost the identity file of the vault; it was put back"),
            Ok(false) => error!(
                "The identity file of the vault is missing, and the known one does not fit to the names in it"
            ),
            Err(e) => error!("Could not put back the identity file of the vault: {e}"),
        }
        Ok(())
    }
}

/// What one look at the identity file of a mounted vault has led to
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Look {
    /// The configuration has a copy, and the cloud has the file
    Done,
    Again,
}

/// Looks at the identity file of the mounted vault until the configuration has a copy of it and the cloud has the
/// file, too. Ends when the vault is locked, mounted again or moved to another storage.
pub async fn remember(state: Arc<DaemonSharedState>, storage_id: Option<String>) {
    let mount = crate::process::RAW_MOUNT.current();
    let mut delay = FIRST_LOOK_DELAY;
    loop {
        tokio::time::sleep(delay).await;
        delay = (delay * 2).min(MAX_LOOK_DELAY);
        let is_over = state.is_shutting_down()
            || !crate::process::RAW_MOUNT.is_current(mount.as_ref())
            || state.daemon_config.read().await.storage_id != storage_id;
        let Some(key) = state.master_key.read().await.clone().filter(|_| !is_over) else {
            return;
        };
        match look(&state, mount.as_deref(), &key, &storage_id).await {
            Ok(Look::Done) => return,
            Ok(Look::Again) => {}
            Err(e) => info!("The identity file of the vault is not copied yet: {e}"),
        }
    }
}

async fn look(
    state: &Arc<DaemonSharedState>,
    mount: Option<&RawMount>,
    key: &[u8; 32],
    storage_id: &Option<String>,
) -> Result<Look, String> {
    // Reading it earlier would make rclone lose track of an upload that is left over
    if mount.is_some_and(|mount| !mount.is_identity_readable()) {
        return Ok(Look::Again);
    }
    let raw_root = state.raw_mount_path.read().await.clone();
    let engine = CryptoEngine::from_key(*key);
    let (content, fit) = blocking(move || {
        let content = std::fs::read(raw_root.join(VAULT_IDENTITY_FILE))?;
        let fit = judge(&engine, &content, &raw_root)?;
        Ok((content, fit))
    })
    .await
    .map_err(|e| e.to_string())?;

    let stored = match mount {
        Some(mount) => mount.stored_identity(QUESTION_LIMIT).await.ok().flatten(),
        None => None,
    };
    let (tag, known) = {
        let cfg = state.daemon_config.read().await;
        (
            cfg.vault_verification_tag.clone(),
            VaultIdentity::known(&cfg).cloned(),
        )
    };
    let may_be_copied = match (fit, &known) {
        (Fit::Proven, _) | (Fit::NoNames, None) => true,
        // Without a name nothing shows which one of two is right
        (Fit::NoNames, Some(known)) => known.content() == content,
        (Fit::Foreign, _) => false,
    };
    let Some(tag) = tag.filter(|_| may_be_copied) else {
        return Ok(Look::Again);
    };
    let is_stored = mount.is_none() || stored.is_some();
    let cloud_id = match (stored, &known) {
        (Some(stored), _) => stored.cloud_id,
        // No answer this time
        (None, Some(known)) if known.content() == content => known.cloud_id.clone(),
        (None, _) => None,
    };
    let Some(copy) = VaultIdentity::new(&tag, &content, cloud_id) else {
        return Err("it has an unexpected form".to_string());
    };
    if known.as_ref() != Some(&copy) {
        state
            .update_config(|cfg| {
                let is_same_vault = cfg.vault_verification_tag.as_ref() == Some(&tag);
                if !is_same_vault || cfg.storage_id != *storage_id {
                    return Err("the vault was changed meanwhile".to_string());
                }
                cfg.vault_identity = Some(copy);
                Ok(())
            })
            .await?;
    }
    Ok(if is_stored { Look::Done } else { Look::Again })
}
