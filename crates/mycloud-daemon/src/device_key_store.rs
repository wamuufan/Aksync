//! Desktop key store abstraction for optional automatic vault unlock at daemon startup.
//!
//! Uses the freedesktop Secret Service API over D-Bus with a Diffie-Hellman encrypted session
//! (KWallet/ksecretd, GNOME Keyring, etc.). The stored item holds only a random 32-byte device
//! key that unwraps `wrapped_dmk_device` in `config.toml`; neither part alone can open the vault.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::time::Duration;

use rand::RngCore;
use secret_service::{EncryptionType, Item, SecretService};
use thiserror::Error;
use tokio::sync::watch;
use zeroize::Zeroizing;

pub const ITEM_LABEL: &str = "AkSync";
pub const ATTR_APPLICATION: &str = "application";
pub const ATTR_APPLICATION_VALUE: &str = "aksync";
pub const ATTR_VAULT: &str = "vault";

pub const AVAILABILITY_TIMEOUT: Duration = Duration::from_secs(2);
/// The desktop may ask for its own wallet password, or to create a wallet, while the user switches the option on
pub const SAVE_TIMEOUT: Duration = Duration::from_secs(90);
pub const DELETE_TIMEOUT: Duration = Duration::from_secs(10);
pub const LOAD_TIMEOUT: Duration = Duration::from_secs(90);

const DEVICE_KEY_LEN: usize = 32;
/// Pause between two attempts while the key store has not started yet
const START_RETRY_INTERVAL: Duration = Duration::from_secs(1);
const ITEM_CONTENT_TYPE: &str = "text/plain";

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A random 32-byte device key kept zeroized in memory and redacted in `Debug`.
#[derive(Clone)]
pub struct DeviceKey(Zeroizing<[u8; DEVICE_KEY_LEN]>);

impl DeviceKey {
    /// Generates a new cryptographically secure 32-byte device key.
    pub fn generate() -> Self {
        let mut bytes = Zeroizing::new([0u8; DEVICE_KEY_LEN]);
        rand::rngs::OsRng.fill_bytes(&mut *bytes);
        Self(bytes)
    }

    #[cfg(test)]
    pub(crate) fn from_bytes(bytes: [u8; DEVICE_KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; DEVICE_KEY_LEN] {
        &self.0
    }

    /// Encodes the device key as lowercase ASCII hex to avoid NUL/UTF-8 issues in Secret Service backends.
    pub fn to_encoded(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(self.0.as_slice()))
    }

    /// Decodes a hex-encoded 32-byte device key, zeroizing intermediate buffers.
    pub fn from_encoded(encoded: &[u8]) -> Result<Self, DeviceKeyStoreError> {
        let text = std::str::from_utf8(encoded).map_err(|_| DeviceKeyStoreError::InvalidData)?;
        let decoded =
            Zeroizing::new(hex::decode(text.trim()).map_err(|_| DeviceKeyStoreError::InvalidData)?);
        if decoded.len() != DEVICE_KEY_LEN {
            return Err(DeviceKeyStoreError::InvalidData);
        }
        let mut bytes = Zeroizing::new([0u8; DEVICE_KEY_LEN]);
        bytes.copy_from_slice(&decoded);
        Ok(Self(bytes))
    }

    /// Compares two device keys in constant time.
    pub fn ct_eq(&self, other: &Self) -> bool {
        let mut diff = 0u8;
        for (a, b) in self.0.iter().zip(other.0.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }
}

impl std::fmt::Debug for DeviceKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DeviceKey([REDACTED])")
    }
}

impl PartialEq for DeviceKey {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other)
    }
}

impl Eq for DeviceKey {}

/// Time limits applied to desktop key store operations.
#[derive(Debug, Clone, Copy)]
pub struct StoreTimeouts {
    pub availability: Duration,
    pub save: Duration,
    pub delete: Duration,
    pub load: Duration,
}

impl Default for StoreTimeouts {
    fn default() -> Self {
        Self {
            availability: AVAILABILITY_TIMEOUT,
            save: SAVE_TIMEOUT,
            delete: DELETE_TIMEOUT,
            load: LOAD_TIMEOUT,
        }
    }
}

/// Stable error codes returned by the device key store without leaking D-Bus details or secrets.
#[derive(Error, Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceKeyStoreError {
    #[error("key_store_unavailable")]
    Unavailable,
    #[error("key_store_locked")]
    Locked,
    #[error("key_store_prompt_dismissed")]
    PromptDismissed,
    #[error("key_store_timeout")]
    Timeout,
    #[error("key_store_invalid_data")]
    InvalidData,
    #[error("key_store_failed")]
    Failed,
}

impl DeviceKeyStoreError {
    pub fn code(self) -> &'static str {
        match self {
            Self::Unavailable => "key_store_unavailable",
            Self::Locked => "key_store_locked",
            Self::PromptDismissed => "key_store_prompt_dismissed",
            Self::Timeout => "key_store_timeout",
            Self::InvalidData => "key_store_invalid_data",
            Self::Failed => "key_store_failed",
        }
    }
}

/// Storage backend for the per-vault device key.
pub trait DeviceKeyStore: Send + Sync + std::fmt::Debug {
    /// Returns true if a Secret Service with an encrypted session is reachable without prompting.
    fn is_available(&self) -> BoxFuture<'_, bool>;

    /// Loads the device key stored for `vault_id`, or `Ok(None)` when absent.
    fn load(&self, vault_id: &str)
        -> BoxFuture<'_, Result<Option<DeviceKey>, DeviceKeyStoreError>>;

    /// Saves or replaces the device key stored for `vault_id`.
    fn save(
        &self,
        vault_id: &str,
        key: &DeviceKey,
    ) -> BoxFuture<'_, Result<(), DeviceKeyStoreError>>;

    /// Deletes the device key stored for `vault_id`. Missing items succeed with `Ok(())`.
    fn delete(&self, vault_id: &str) -> BoxFuture<'_, Result<(), DeviceKeyStoreError>>;
}

/// Tracks the single background auto-unlock attempt allowed per daemon process.
#[derive(Debug)]
pub struct AutoUnlockState {
    inner: Mutex<AutoUnlockInner>,
    generation_tx: watch::Sender<u64>,
}

#[derive(Debug, Default)]
struct AutoUnlockInner {
    started: bool,
    pending: bool,
    generation: u64,
}

impl Default for AutoUnlockState {
    fn default() -> Self {
        let (generation_tx, _) = watch::channel(0);
        Self {
            inner: Mutex::new(AutoUnlockInner::default()),
            generation_tx,
        }
    }
}

impl AutoUnlockState {
    /// True while the daemon's startup load from the desktop key store is running.
    pub fn is_pending(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pending
    }

    /// Starts the one-time startup attempt. Returns `None` if an attempt already ran in this daemon.
    pub fn begin_once(&self) -> Option<(u64, watch::Receiver<u64>)> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.started {
            return None;
        }
        guard.started = true;
        guard.pending = true;
        guard.generation += 1;
        let gen = guard.generation;
        let rx = self.generation_tx.subscribe();
        self.generation_tx.send_replace(gen);
        Some((gen, rx))
    }

    /// Cancels any in-flight startup attempt and prevents one from starting later, e.g. after an early `LockVault`.
    pub fn cancel(&self) {
        let gen = {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.started = true;
            guard.pending = false;
            guard.generation += 1;
            guard.generation
        };
        self.generation_tx.send_replace(gen);
    }

    /// Marks the startup attempt as done if `gen` is still current and returns whether it may unlock.
    pub fn complete_if_current(&self, gen: u64) -> bool {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.pending && guard.generation == gen {
            guard.pending = false;
            true
        } else {
            false
        }
    }

    /// Clears the pending flag after a failed startup attempt if `gen` is still current.
    pub fn finish_if_current(&self, gen: u64) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.generation == gen {
            guard.pending = false;
        }
    }
}

/// Real Secret Service implementation using a Diffie-Hellman encrypted D-Bus session.
#[derive(Debug, Default)]
pub struct SecretServiceKeyStore;

impl SecretServiceKeyStore {
    pub fn new() -> Self {
        Self
    }

    async fn connect() -> Result<SecretService<'static>, DeviceKeyStoreError> {
        SecretService::connect(EncryptionType::Dh)
            .await
            .map_err(map_ss_error)
    }

    fn item_attributes(vault_id: &str) -> HashMap<&'static str, &str> {
        HashMap::from([
            (ATTR_APPLICATION, ATTR_APPLICATION_VALUE),
            (ATTR_VAULT, vault_id),
        ])
    }

    async fn matches_attributes(
        item: &Item<'_>,
        vault_id: &str,
    ) -> Result<bool, DeviceKeyStoreError> {
        let attrs = item.get_attributes().await.map_err(map_ss_error)?;
        Ok(
            attrs.get(ATTR_APPLICATION).map(String::as_str) == Some(ATTR_APPLICATION_VALUE)
                && attrs.get(ATTR_VAULT).map(String::as_str) == Some(vault_id),
        )
    }

    async fn read_matching_item(
        item: &Item<'_>,
        vault_id: &str,
        needs_unlock: bool,
    ) -> Result<Option<DeviceKey>, DeviceKeyStoreError> {
        if needs_unlock {
            match Self::matches_attributes(item, vault_id).await {
                Ok(true) => {}
                Ok(false) => return Ok(None),
                // Some backends refuse attribute inspection until unlocked; check again afterwards.
                Err(DeviceKeyStoreError::Locked) => {}
                Err(err) => return Err(err),
            }
            item.unlock().await.map_err(map_ss_error)?;
        }
        if !Self::matches_attributes(item, vault_id).await? {
            return Ok(None);
        }
        let raw = Zeroizing::new(item.get_secret().await.map_err(map_ss_error)?);
        DeviceKey::from_encoded(&raw).map(Some)
    }
}

impl DeviceKeyStore for SecretServiceKeyStore {
    fn is_available(&self) -> BoxFuture<'_, bool> {
        Box::pin(async move {
            // `OpenSession` with Diffie-Hellman does not unlock any collection or show a prompt.
            Self::connect().await.is_ok()
        })
    }

    fn load(
        &self,
        vault_id: &str,
    ) -> BoxFuture<'_, Result<Option<DeviceKey>, DeviceKeyStoreError>> {
        let vault_id = vault_id.to_string();
        Box::pin(async move {
            if vault_id.is_empty() {
                return Ok(None);
            }
            let ss = Self::connect().await?;
            let found = match ss.search_items(Self::item_attributes(&vault_id)).await {
                Ok(items) => items,
                Err(secret_service::Error::NoResult) => return Ok(None),
                Err(err) => return Err(map_ss_error(err)),
            };
            for item in &found.unlocked {
                if let Some(key) = Self::read_matching_item(item, &vault_id, false).await? {
                    return Ok(Some(key));
                }
            }
            for item in &found.locked {
                if let Some(key) = Self::read_matching_item(item, &vault_id, true).await? {
                    return Ok(Some(key));
                }
            }
            Ok(None)
        })
    }

    fn save(
        &self,
        vault_id: &str,
        key: &DeviceKey,
    ) -> BoxFuture<'_, Result<(), DeviceKeyStoreError>> {
        let vault_id = vault_id.to_string();
        let encoded = key.to_encoded();
        Box::pin(async move {
            if vault_id.is_empty() {
                return Err(DeviceKeyStoreError::InvalidData);
            }
            let ss = Self::connect().await?;
            // A desktop on which no program ever saved a password has no wallet yet: let it create one, it asks the user.
            let collection = match ss.get_default_collection().await {
                Err(secret_service::Error::NoResult) => {
                    ss.create_collection(new_collection_label(), "default")
                        .await
                }
                found => found,
            }
            .map_err(map_ss_error)?;
            if collection.is_locked().await.map_err(map_ss_error)? {
                collection.unlock().await.map_err(map_ss_error)?;
            }
            collection
                .create_item(
                    ITEM_LABEL,
                    Self::item_attributes(&vault_id),
                    encoded.as_bytes(),
                    true,
                    ITEM_CONTENT_TYPE,
                )
                .await
                .map_err(map_ss_error)?;
            Ok(())
        })
    }

    fn delete(&self, vault_id: &str) -> BoxFuture<'_, Result<(), DeviceKeyStoreError>> {
        let vault_id = vault_id.to_string();
        Box::pin(async move {
            if vault_id.is_empty() {
                return Ok(());
            }
            let ss = Self::connect().await?;
            let found = match ss.search_items(Self::item_attributes(&vault_id)).await {
                Ok(items) => items,
                Err(secret_service::Error::NoResult) => return Ok(()),
                Err(err) => return Err(map_ss_error(err)),
            };
            for item in &found.unlocked {
                if Self::matches_attributes(item, &vault_id).await? {
                    item.delete().await.map_err(map_ss_error)?;
                }
            }
            for item in &found.locked {
                match Self::matches_attributes(item, &vault_id).await {
                    Ok(true) => {}
                    Ok(false) => continue,
                    Err(DeviceKeyStoreError::Locked) => {}
                    Err(err) => return Err(err),
                }
                item.unlock().await.map_err(map_ss_error)?;
                if Self::matches_attributes(item, &vault_id).await? {
                    item.delete().await.map_err(map_ss_error)?;
                }
            }
            Ok(())
        })
    }
}

/// Plasma opens only the wallet with this name together with the login, other desktops have no such rule.
fn new_collection_label() -> &'static str {
    let on_plasma = std::env::var("XDG_CURRENT_DESKTOP").is_ok_and(|names| {
        names
            .split(':')
            .any(|name| name.eq_ignore_ascii_case("KDE"))
    });
    if on_plasma {
        "kdewallet"
    } else {
        "Default keyring"
    }
}

fn map_ss_error(err: secret_service::Error) -> DeviceKeyStoreError {
    match err {
        secret_service::Error::Unavailable => DeviceKeyStoreError::Unavailable,
        secret_service::Error::Locked => DeviceKeyStoreError::Locked,
        secret_service::Error::Prompt | secret_service::Error::PromptDisconnected => {
            DeviceKeyStoreError::PromptDismissed
        }
        secret_service::Error::Crypto(_) => DeviceKeyStoreError::InvalidData,
        secret_service::Error::NoResult => DeviceKeyStoreError::Unavailable,
        secret_service::Error::Zbus(_) | secret_service::Error::ZbusFdo(_) => {
            let text = err.to_string();
            if text.contains("ServiceUnknown")
                || text.contains("NameHasNoOwner")
                || text.contains("Spawn")
            {
                DeviceKeyStoreError::Unavailable
            } else {
                DeviceKeyStoreError::Failed
            }
        }
        _ => DeviceKeyStoreError::Failed,
    }
}

/// Checks whether the key store is available within `timeout`.
pub async fn check_available(store: &dyn DeviceKeyStore, timeout: Duration) -> bool {
    tokio::time::timeout(timeout, store.is_available())
        .await
        .unwrap_or(false)
}

/// Loads a device key within `timeout`.
pub async fn load_with_timeout(
    store: &dyn DeviceKeyStore,
    vault_id: &str,
    timeout: Duration,
) -> Result<Option<DeviceKey>, DeviceKeyStoreError> {
    tokio::time::timeout(timeout, store.load(vault_id))
        .await
        .map_err(|_| DeviceKeyStoreError::Timeout)?
}

/// Loads a device key within `timeout` and waits for a key store that has not started yet: at login this program
/// can be faster than the key store of the desktop.
pub async fn load_when_started(
    store: &dyn DeviceKeyStore,
    vault_id: &str,
    timeout: Duration,
) -> Result<Option<DeviceKey>, DeviceKeyStoreError> {
    let mut last_error = DeviceKeyStoreError::Timeout;
    tokio::time::timeout(timeout, async {
        loop {
            last_error = DeviceKeyStoreError::Timeout;
            match store.load(vault_id).await {
                Err(DeviceKeyStoreError::Unavailable) => {
                    last_error = DeviceKeyStoreError::Unavailable;
                }
                other => return other,
            }
            tokio::time::sleep(START_RETRY_INTERVAL).await;
        }
    })
    .await
    .unwrap_or(Err(last_error))
}

/// Saves a device key within `timeout`.
pub async fn save_with_timeout(
    store: &dyn DeviceKeyStore,
    vault_id: &str,
    key: &DeviceKey,
    timeout: Duration,
) -> Result<(), DeviceKeyStoreError> {
    tokio::time::timeout(timeout, store.save(vault_id, key))
        .await
        .map_err(|_| DeviceKeyStoreError::Timeout)?
}

/// Deletes a device key within `timeout`.
pub async fn delete_with_timeout(
    store: &dyn DeviceKeyStore,
    vault_id: &str,
    timeout: Duration,
) -> Result<(), DeviceKeyStoreError> {
    tokio::time::timeout(timeout, store.delete(vault_id))
        .await
        .map_err(|_| DeviceKeyStoreError::Timeout)?
}

/// A store that always reports unavailable without touching D-Bus (used by unrelated unit tests).
#[cfg(test)]
#[derive(Debug, Default)]
pub struct UnavailableDeviceKeyStore;

#[cfg(test)]
impl DeviceKeyStore for UnavailableDeviceKeyStore {
    fn is_available(&self) -> BoxFuture<'_, bool> {
        Box::pin(async { false })
    }

    fn load(
        &self,
        _vault_id: &str,
    ) -> BoxFuture<'_, Result<Option<DeviceKey>, DeviceKeyStoreError>> {
        Box::pin(async { Err(DeviceKeyStoreError::Unavailable) })
    }

    fn save(
        &self,
        _vault_id: &str,
        _key: &DeviceKey,
    ) -> BoxFuture<'_, Result<(), DeviceKeyStoreError>> {
        Box::pin(async { Err(DeviceKeyStoreError::Unavailable) })
    }

    fn delete(&self, _vault_id: &str) -> BoxFuture<'_, Result<(), DeviceKeyStoreError>> {
        Box::pin(async { Ok(()) })
    }
}

/// In-memory fake key store for unit and IPC tests; never touches the session bus.
#[cfg(test)]
pub mod fake {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::sync::Notify;

    #[derive(Clone)]
    pub struct FakeItem {
        pub label: String,
        pub application: String,
        pub vault: String,
        pub key: DeviceKey,
    }

    #[derive(Default)]
    pub struct FakeState {
        pub available: bool,
        pub items: HashMap<String, FakeItem>,
        pub load_error: Option<DeviceKeyStoreError>,
        pub save_error: Option<DeviceKeyStoreError>,
        pub delete_error: Option<DeviceKeyStoreError>,
        pub load_hang: bool,
        pub save_hang: bool,
        pub delete_hang: bool,
        pub load_calls: usize,
        pub save_calls: usize,
        pub delete_calls: usize,
        pub load_gate: Option<Arc<Notify>>,
        pub load_started: Option<Arc<Notify>>,
        pub corrupt_on_readback: Option<DeviceKey>,
    }

    #[derive(Clone)]
    pub struct FakeDeviceKeyStore {
        state: Arc<Mutex<FakeState>>,
    }

    impl Default for FakeDeviceKeyStore {
        fn default() -> Self {
            Self {
                state: Arc::new(Mutex::new(FakeState {
                    available: true,
                    ..FakeState::default()
                })),
            }
        }
    }

    impl std::fmt::Debug for FakeDeviceKeyStore {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("FakeDeviceKeyStore")
        }
    }

    impl FakeDeviceKeyStore {
        pub fn new() -> Self {
            Self::default()
        }

        pub fn with_state(&self, f: impl FnOnce(&mut FakeState)) {
            let mut guard = self.state.lock().unwrap();
            f(&mut guard);
        }

        pub fn inspect<R>(&self, f: impl FnOnce(&FakeState) -> R) -> R {
            let guard = self.state.lock().unwrap();
            f(&guard)
        }

        pub fn has_item(&self, vault_id: &str) -> bool {
            self.inspect(|s| s.items.contains_key(vault_id))
        }

        pub fn insert_item(&self, vault_id: &str, key: DeviceKey) {
            self.with_state(|s| {
                s.items.insert(
                    vault_id.to_string(),
                    FakeItem {
                        label: ITEM_LABEL.to_string(),
                        application: ATTR_APPLICATION_VALUE.to_string(),
                        vault: vault_id.to_string(),
                        key,
                    },
                );
            });
        }
    }

    impl DeviceKeyStore for FakeDeviceKeyStore {
        fn is_available(&self) -> BoxFuture<'_, bool> {
            let available = self.inspect(|s| s.available);
            Box::pin(async move { available })
        }

        fn load(
            &self,
            vault_id: &str,
        ) -> BoxFuture<'_, Result<Option<DeviceKey>, DeviceKeyStoreError>> {
            let vault_id = vault_id.to_string();
            let (err, hang, gate, started) = {
                let mut s = self.state.lock().unwrap();
                s.load_calls += 1;
                (
                    s.load_error,
                    s.load_hang,
                    s.load_gate.clone(),
                    s.load_started.clone(),
                )
            };
            let state = Arc::clone(&self.state);
            Box::pin(async move {
                if let Some(started) = started {
                    started.notify_waiters();
                }
                if let Some(gate) = gate {
                    gate.notified().await;
                }
                if hang {
                    std::future::pending::<()>().await;
                }
                if let Some(err) = err {
                    return Err(err);
                }
                let s = state.lock().unwrap();
                if let Some(corrupt) = s.corrupt_on_readback.clone() {
                    return Ok(Some(corrupt));
                }
                Ok(s.items
                    .get(&vault_id)
                    .filter(|item| {
                        item.application == ATTR_APPLICATION_VALUE && item.vault == vault_id
                    })
                    .map(|item| item.key.clone()))
            })
        }

        fn save(
            &self,
            vault_id: &str,
            key: &DeviceKey,
        ) -> BoxFuture<'_, Result<(), DeviceKeyStoreError>> {
            let vault_id = vault_id.to_string();
            let key = key.clone();
            let state = Arc::clone(&self.state);
            Box::pin(async move {
                let (err, hang) = {
                    let mut s = state.lock().unwrap();
                    s.save_calls += 1;
                    (s.save_error, s.save_hang)
                };
                if hang {
                    std::future::pending::<()>().await;
                }
                if let Some(err) = err {
                    return Err(err);
                }
                let mut s = state.lock().unwrap();
                s.items.insert(
                    vault_id.clone(),
                    FakeItem {
                        label: ITEM_LABEL.to_string(),
                        application: ATTR_APPLICATION_VALUE.to_string(),
                        vault: vault_id,
                        key,
                    },
                );
                Ok(())
            })
        }

        fn delete(&self, vault_id: &str) -> BoxFuture<'_, Result<(), DeviceKeyStoreError>> {
            let vault_id = vault_id.to_string();
            let state = Arc::clone(&self.state);
            Box::pin(async move {
                let (err, hang) = {
                    let mut s = state.lock().unwrap();
                    s.delete_calls += 1;
                    (s.delete_error, s.delete_hang)
                };
                if hang {
                    std::future::pending::<()>().await;
                }
                if let Some(err) = err {
                    return Err(err);
                }
                let mut s = state.lock().unwrap();
                s.items.remove(&vault_id);
                Ok(())
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_device_key_debug_redacts_secret_and_roundtrips() {
        let key = DeviceKey::from_bytes([0xab; DEVICE_KEY_LEN]);
        let dbg = format!("{key:?}");
        assert!(!dbg.contains("ab"));
        assert!(dbg.contains("[REDACTED]"));

        let encoded = key.to_encoded();
        assert_eq!(encoded.len(), 64);
        let decoded = DeviceKey::from_encoded(encoded.as_bytes()).unwrap();
        assert_eq!(key, decoded);
        assert!(DeviceKey::from_encoded(b"not-hex").is_err());
        assert!(DeviceKey::from_encoded(b"abcd").is_err());
    }

    #[test]
    fn test_auto_unlock_state_runs_once_and_respects_cancel() {
        let state = AutoUnlockState::default();
        assert!(!state.is_pending());
        let (gen, mut rx) = state.begin_once().expect("first attempt starts");
        assert!(state.is_pending());
        assert!(state.begin_once().is_none(), "never starts twice");
        assert_eq!(*rx.borrow_and_update(), gen);

        state.cancel();
        assert!(!state.is_pending());
        assert!(!state.complete_if_current(gen));
        assert!(rx.has_changed().unwrap());
    }

    #[tokio::test]
    async fn test_timeouts_return_timeout_error() {
        let store = fake::FakeDeviceKeyStore::new();
        store.with_state(|s| {
            s.load_hang = true;
            s.save_hang = true;
            s.delete_hang = true;
        });
        let limit = Duration::from_millis(25);
        assert_eq!(
            load_with_timeout(&store, "v1", limit).await.unwrap_err(),
            DeviceKeyStoreError::Timeout
        );
        assert_eq!(
            save_with_timeout(&store, "v1", &DeviceKey::generate(), limit)
                .await
                .unwrap_err(),
            DeviceKeyStoreError::Timeout
        );
        assert_eq!(
            delete_with_timeout(&store, "v1", limit).await.unwrap_err(),
            DeviceKeyStoreError::Timeout
        );
    }
}
