//! Settings that a synced folder has of its own. Whatever it does not have follows the general settings.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::config::DaemonConfig;
use crate::home_sync::{FolderKey, NameFilter, SyncSafetyPolicy};

const MAX_RETENTION_DAYS: u32 = 3650;
const MAX_TRASH_SIZE_MB: u64 = 1_048_576;
const MAX_DELETE_THRESHOLD: u32 = 1_000_000;
const MAX_EXCLUDED_NAMES: usize = 100;

/// Checks the limits of the vault Trash, for deleted files as well as for old versions.
pub fn check_trash_limits(retention_days: u32, max_size_mb: u64) -> Result<(), String> {
    if retention_days > MAX_RETENTION_DAYS {
        return Err("Trash retention days must be between 0 and 3650".to_string());
    }
    if max_size_mb > MAX_TRASH_SIZE_MB {
        return Err("Max trash size must be between 0 and 1048576 MiB".to_string());
    }
    Ok(())
}

pub fn check_delete_threshold(max_delete_threshold: u32) -> Result<(), String> {
    if max_delete_threshold > MAX_DELETE_THRESHOLD {
        return Err("Max delete threshold must be between 0 and 1000000".to_string());
    }
    Ok(())
}

fn check_excluded_names(names: &[String]) -> Result<(), String> {
    if names.len() > MAX_EXCLUDED_NAMES {
        return Err(format!(
            "Too many excluded names (limit {MAX_EXCLUDED_NAMES})"
        ));
    }
    let is_name = |name: &String| {
        !matches!(name.as_str(), "" | "." | "..")
            && name.len() <= 255
            && name.trim() == name
            && !name.contains(['/', '\0'])
    };
    match names.iter().find(|name| !is_name(name)) {
        Some(name) => Err(format!("Invalid excluded name '{name}'")),
        None => Ok(()),
    }
}

/// The settings of one folder. `None` means that the general setting applies, also when that changes later.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FolderSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_hidden_files: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_delete_threshold: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trash_retention_days: Option<u32>,
    /// The deleted files of this folder then do not count towards the general limit
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trash_max_size_mb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_versions: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_retention_days: Option<u32>,
    /// The old versions of this folder then do not count towards the general limit
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_max_size_mb: Option<u64>,
    /// Names of files and folders that are not synced, wherever they are in the folder. There is no general list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded_names: Vec<String>,
}

impl FolderSettings {
    pub fn check(&self) -> Result<(), String> {
        check_trash_limits(
            self.trash_retention_days.unwrap_or(0),
            self.trash_max_size_mb.unwrap_or(0),
        )?;
        check_trash_limits(
            self.version_retention_days.unwrap_or(0),
            self.version_max_size_mb.unwrap_or(0),
        )?;
        check_delete_threshold(self.max_delete_threshold.unwrap_or(0))?;
        check_excluded_names(&self.excluded_names)
    }

    /// The general settings in the same form, so that a client can show what applies
    pub fn general(cfg: &DaemonConfig) -> Self {
        Self {
            sync_hidden_files: Some(cfg.sync_hidden_files),
            max_delete_threshold: Some(cfg.max_delete_threshold),
            trash_retention_days: Some(cfg.trash_retention_days),
            trash_max_size_mb: Some(cfg.trash_max_size_mb),
            keep_versions: Some(cfg.keep_versions),
            version_retention_days: Some(cfg.version_retention_days),
            version_max_size_mb: Some(cfg.version_max_size_mb),
            excluded_names: Vec::new(),
        }
    }
}

/// The settings of a folder in the configuration file and for clients
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FolderSettingsEntry {
    /// `home` or `custom`
    pub scope: String,
    /// Relative path of a home folder or alias of a custom one
    pub folder: String,
    #[serde(flatten)]
    pub settings: FolderSettings,
}

impl FolderSettingsEntry {
    fn is_of(&self, folder: &FolderKey) -> bool {
        self.scope == folder.scope() && self.folder == folder.name()
    }
}

impl DaemonConfig {
    pub fn set_folder_settings(&mut self, folder: &FolderKey, settings: FolderSettings) {
        self.folder_settings.retain(|entry| !entry.is_of(folder));
        if settings != FolderSettings::default() {
            self.folder_settings.push(FolderSettingsEntry {
                scope: folder.scope().to_string(),
                folder: folder.name().to_string(),
                settings,
            });
        }
    }

    pub fn name_filter(&self, folder: &FolderKey) -> NameFilter<'_> {
        let mut entries = self.folder_settings.iter();
        let own = entries.find(|entry| entry.is_of(folder));
        NameFilter {
            sync_hidden: self.syncs_hidden_files(folder),
            excluded: own.map_or(&[], |entry| &entry.settings.excluded_names),
        }
    }

    pub fn syncs_hidden_files(&self, folder: &FolderKey) -> bool {
        let mut entries = self.folder_settings.iter();
        entries
            .find(|entry| entry.is_of(folder))
            .and_then(|entry| entry.settings.sync_hidden_files)
            .unwrap_or(self.sync_hidden_files)
    }
}

/// How long and how many files of one kind stay in the vault Trash
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrashLimits<'a> {
    /// 0: no limit
    pub retention_days: u32,
    /// Of all files with the same `counted_for` together; 0: no limit
    pub max_size_mb: u64,
    /// The folder if it has a size limit of its own, otherwise `None`
    pub counted_for: Option<&'a FolderKey>,
}

/// All folders with settings of their own
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OwnSettings(BTreeMap<FolderKey, FolderSettings>);

impl OwnSettings {
    /// Entries with an impossible name, for example edited by hand, are left out.
    pub fn new(entries: &[FolderSettingsEntry]) -> Self {
        let parse = |entry: &FolderSettingsEntry| {
            let folder = crate::direction::parse_folder(&entry.scope, &entry.folder);
            folder.ok().map(|folder| (folder, entry.settings.clone()))
        };
        Self(entries.iter().filter_map(parse).collect())
    }

    pub fn of(&self, folder: &FolderKey) -> FolderSettings {
        self.0.get(folder).cloned().unwrap_or_default()
    }

    /// The folder that a file belongs to. `path` begins with the scope, as in the vault.
    fn folder_of(&self, path: &Path) -> Option<(&FolderKey, &FolderSettings)> {
        self.0
            .iter()
            .filter(|(folder, _)| path.starts_with(Path::new(folder.scope()).join(folder.name())))
            .max_by_key(|(folder, _)| Path::new(folder.name()).components().count())
    }
}

impl SyncSafetyPolicy {
    /// The limits for a deleted file. `path` is its path below the vault Trash.
    pub fn trash_limits(&self, path: &Path) -> TrashLimits<'_> {
        let own = self.own.folder_of(path);
        TrashLimits {
            retention_days: own
                .and_then(|(_, own)| own.trash_retention_days)
                .unwrap_or(self.trash_retention_days),
            max_size_mb: own
                .and_then(|(_, own)| own.trash_max_size_mb)
                .unwrap_or(self.trash_max_size_mb),
            counted_for: own
                .filter(|(_, own)| own.trash_max_size_mb.is_some())
                .map(|(folder, _)| folder),
        }
    }

    /// The limits for an old version. `path` is its path below the directory of the old versions.
    pub fn version_limits(&self, path: &Path) -> TrashLimits<'_> {
        let own = self.own.folder_of(path);
        TrashLimits {
            retention_days: own
                .and_then(|(_, own)| own.version_retention_days)
                .unwrap_or(self.versions.retention_days),
            max_size_mb: own
                .and_then(|(_, own)| own.version_max_size_mb)
                .unwrap_or(self.versions.max_size_mb),
            counted_for: own
                .filter(|(_, own)| own.version_max_size_mb.is_some())
                .map(|(folder, _)| folder),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_of_folders_survive_the_configuration_file() {
        let mut cfg = DaemonConfig {
            trash_max_size_mb: 777,
            version_retention_days: 0,
            pause_on_metered: true,
            ..DaemonConfig::default()
        };
        let own = FolderSettings {
            sync_hidden_files: Some(true),
            trash_max_size_mb: Some(0),
            excluded_names: vec!["target".to_string(), "Çöp, eski".to_string()],
            ..FolderSettings::default()
        };
        let (work, documents) = (FolderKey::custom("Work"), FolderKey::home("Documents"));
        cfg.set_folder_settings(&work, own.clone());
        cfg.set_folder_settings(&documents, own.clone());
        cfg.set_folder_settings(&documents, FolderSettings::default());

        let text = toml::to_string_pretty(&cfg).unwrap();
        let loaded: DaemonConfig = toml::from_str(&text).unwrap();
        assert_eq!(loaded.trash_max_size_mb, 777);
        assert_eq!(loaded.version_retention_days, 0);
        assert!(loaded.pause_on_metered);
        assert_eq!(loaded.folder_settings, cfg.folder_settings);
        assert_eq!(OwnSettings::new(&loaded.folder_settings).of(&work), own);
        assert!(loaded.syncs_hidden_files(&work));
        assert_eq!(loaded.name_filter(&work).excluded, own.excluded_names);
        assert!(loaded.name_filter(&documents).excluded.is_empty());
        // Back to the general settings: nothing is left of it
        assert_eq!(loaded.folder_settings.len(), 1);
        assert!(!loaded.syncs_hidden_files(&documents));
    }

    #[test]
    fn a_folder_follows_the_general_settings_where_it_has_none() {
        let entry = |scope: &str, folder: &str, settings| FolderSettingsEntry {
            scope: scope.to_string(),
            folder: folder.to_string(),
            settings,
        };
        let policy = SyncSafetyPolicy {
            own: OwnSettings::new(&[
                entry(
                    "custom",
                    "Work",
                    FolderSettings {
                        trash_max_size_mb: Some(7),
                        version_retention_days: Some(3),
                        ..FolderSettings::default()
                    },
                ),
                entry("home", "../x", FolderSettings::default()),
            ]),
            ..SyncSafetyPolicy::default()
        };
        assert_eq!(policy.own.0.len(), 1);

        let work = FolderKey::custom("Work");
        let trash = policy.trash_limits(Path::new("custom/Work/a/b.txt"));
        assert_eq!((trash.retention_days, trash.max_size_mb), (30, 7));
        assert_eq!(trash.counted_for, Some(&work));
        let versions = policy.version_limits(Path::new("custom/Work/b.txt"));
        assert_eq!((versions.retention_days, versions.max_size_mb), (3, 5120));
        assert_eq!(versions.counted_for, None);
        for other in ["custom/Workshop/a.txt", "home/Work/a.txt", "Work/a.txt"] {
            let limits = policy.trash_limits(Path::new(other));
            assert_eq!((limits.max_size_mb, limits.counted_for), (5120, None));
        }
    }

    #[test]
    fn impossible_limits_are_refused() {
        let check = |settings: FolderSettings| settings.check().is_ok();
        assert!(check(FolderSettings::default()));
        for (name, is_valid) in [
            ("target", true),
            ("a/b", false),
            ("", false),
            ("..", false),
            (" x", false),
        ] {
            let settings = FolderSettings {
                excluded_names: vec![name.to_string()],
                ..FolderSettings::default()
            };
            assert_eq!(check(settings), is_valid, "{name:?}");
        }
        assert!(!check(FolderSettings {
            version_retention_days: Some(3651),
            ..FolderSettings::default()
        }));
        assert!(!check(FolderSettings {
            trash_max_size_mb: Some(1_048_577),
            ..FolderSettings::default()
        }));
        assert!(!check(FolderSettings {
            max_delete_threshold: Some(1_000_001),
            ..FolderSettings::default()
        }));
    }
}
