//! The settings that one synced folder has instead of the general ones.

use leptos::*;

use crate::i18n::{tr, Language};
use crate::icons::Icon;
use crate::settings_draft::{
    parse_number, MAX_DELETE_THRESHOLD, MAX_RETENTION_DAYS, MAX_TRASH_SIZE_MB,
};
use crate::tauri_bridge::{self, AllFolderSettings, FolderSettings};
use crate::widgets::{ButtonLabel, Dialog, Group, NumberRow, OutcomeNotice, SelectRow, TextRow};

/// A folder whose settings the dialog shows
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditedFolder {
    /// `home` or `custom`
    pub scope: &'static str,
    /// Relative path of a home folder or alias of a custom one
    pub folder: String,
    /// What the user calls it
    pub name: String,
}

/// A number that is empty while the general setting applies
#[derive(Clone, Copy)]
struct OwnNumber {
    text: RwSignal<String>,
    max: u64,
}

impl OwnNumber {
    fn new(max: u64) -> Self {
        Self {
            text: create_rw_signal(String::new()),
            max,
        }
    }

    fn show(self, value: Option<u64>) {
        self.text
            .set(value.map_or_else(String::new, |value| value.to_string()));
    }

    /// Fails if the text is no valid number.
    fn value(self) -> Result<Option<u64>, ()> {
        self.text.with_untracked(|text| {
            if text.trim().is_empty() {
                return Ok(None);
            }
            parse_number(text, self.max).map(Some).ok_or(())
        })
    }

    fn value_u32(self) -> Result<Option<u32>, ()> {
        let value = self.value()?;
        value.map(u32::try_from).transpose().map_err(|_| ())
    }
}

/// The names in a list with commas, each of them once
fn parse_names(text: &str) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for name in text
        .split(',')
        .map(|name| name.trim().trim_end_matches('/'))
    {
        if !name.is_empty() && !names.iter().any(|known| known == name) {
            names.push(name.to_string());
        }
    }
    names
}

#[derive(Clone, Copy)]
struct Fields {
    hidden_files: RwSignal<Option<bool>>,
    max_deletions: OwnNumber,
    trash_days: OwnNumber,
    trash_size: OwnNumber,
    keep_versions: RwSignal<Option<bool>>,
    version_days: OwnNumber,
    version_size: OwnNumber,
    /// Separated by commas
    excluded_names: RwSignal<String>,
}

impl Fields {
    fn new() -> Self {
        Self {
            hidden_files: create_rw_signal(None),
            max_deletions: OwnNumber::new(MAX_DELETE_THRESHOLD),
            trash_days: OwnNumber::new(MAX_RETENTION_DAYS),
            trash_size: OwnNumber::new(MAX_TRASH_SIZE_MB),
            keep_versions: create_rw_signal(None),
            version_days: OwnNumber::new(MAX_RETENTION_DAYS),
            version_size: OwnNumber::new(MAX_TRASH_SIZE_MB),
            excluded_names: create_rw_signal(String::new()),
        }
    }

    fn show(self, settings: &FolderSettings) {
        self.hidden_files.set(settings.sync_hidden_files);
        self.max_deletions
            .show(settings.max_delete_threshold.map(u64::from));
        self.trash_days
            .show(settings.trash_retention_days.map(u64::from));
        self.trash_size.show(settings.trash_max_size_mb);
        self.keep_versions.set(settings.keep_versions);
        self.version_days
            .show(settings.version_retention_days.map(u64::from));
        self.version_size.show(settings.version_max_size_mb);
        self.excluded_names.set(settings.excluded_names.join(", "));
    }

    fn read(self) -> Result<FolderSettings, ()> {
        Ok(FolderSettings {
            sync_hidden_files: self.hidden_files.get_untracked(),
            max_delete_threshold: self.max_deletions.value_u32()?,
            trash_retention_days: self.trash_days.value_u32()?,
            trash_max_size_mb: self.trash_size.value()?,
            keep_versions: self.keep_versions.get_untracked(),
            version_retention_days: self.version_days.value_u32()?,
            version_max_size_mb: self.version_size.value()?,
            excluded_names: self.excluded_names.with_untracked(|text| parse_names(text)),
        })
    }
}

/// Edits the settings of the folder in `edited` while there is one. `all` gets what the daemon has.
#[component]
pub fn FolderSettingsDialog(
    lang: ReadSignal<Language>,
    edited: RwSignal<Option<EditedFolder>>,
    all: RwSignal<Option<AllFolderSettings>>,
) -> impl IntoView {
    let fields = Fields::new();
    let is_loaded = create_rw_signal(false);
    let is_saving = create_rw_signal(false);
    let error = create_rw_signal(None::<String>);
    let general = create_memo(move |_| {
        all.with(|all| all.as_ref().map(|all| all.general.clone()))
            .unwrap_or_default()
    });

    // The general settings may have changed since the page was loaded
    create_effect(move |_| {
        let Some(folder) = edited.get() else { return };
        is_loaded.set(false);
        error.set(None);
        fields.show(&FolderSettings::default());
        spawn_local(async move {
            match tauri_bridge::get_folder_settings().await {
                Ok(loaded) => {
                    if edited.with_untracked(|now| now.as_ref() == Some(&folder)) {
                        fields.show(&loaded.of(folder.scope, &folder.folder));
                        is_loaded.set(true);
                    }
                    all.set(Some(loaded));
                }
                Err(e) => error.set(Some(lang.get_untracked().translate_error(&e))),
            }
        });
    });

    let close = move || edited.set(None);
    let save = move |_| {
        let Some(folder) = edited.get_untracked() else {
            return;
        };
        let Ok(settings) = fields.read() else {
            let message = lang.get_untracked().settings_invalid_number_msg();
            error.set(Some(message.to_string()));
            return;
        };
        is_saving.set(true);
        error.set(None);
        spawn_local(async move {
            let (scope, name) = (folder.scope.to_string(), folder.folder);
            match tauri_bridge::set_folder_settings(scope, name, settings).await {
                Ok(saved) => {
                    all.set(Some(saved));
                    close();
                }
                Err(e) => error.set(Some(lang.get_untracked().translate_error(&e))),
            }
            is_saving.set(false);
        });
    };

    let title = move || {
        let lang = lang.get();
        edited.with(|folder| {
            let name = folder.as_ref().map_or("", |folder| folder.name.as_str());
            lang.folder_settings_title(name)
        })
    };
    let choices = move |of: fn(&FolderSettings) -> Option<bool>| {
        let follow = move || {
            let is_on = of(&general.get()).unwrap_or_default();
            lang.get().folder_settings_general_switch(is_on)
        };
        vec![
            (None, follow.into()),
            (Some(true), tr(lang, Language::switch_on).into()),
            (Some(false), tr(lang, Language::switch_off).into()),
        ]
    };
    let number = move |label: fn(&Language) -> &'static str,
                       hint: fn(&Language) -> &'static str,
                       field: OwnNumber,
                       of: fn(&FolderSettings) -> Option<u64>| {
        let placeholder = move || {
            let value = of(&general.get()).map_or_else(String::new, |value| value.to_string());
            lang.get().folder_settings_general_number(&value)
        };
        view! {
            <NumberRow
                label=tr(lang, label)
                hint=tr(lang, hint)
                max=field.max
                value=field.text
                placeholder=placeholder
                on_input=move |text| field.text.set(text)
            />
        }
    };
    let outcome = Signal::derive(move || error.get().map(|message| (true, message)));

    view! {
        <Dialog open=Signal::derive(move || edited.with(Option::is_some)) title=title on_escape=move |()| close()>
            <p>{tr(lang, Language::folder_settings_hint)}</p>
            <div class="dialog-body">
                <div class="rows">
                    <SelectRow
                        label=tr(lang, Language::sync_hidden_label)
                        options=choices(|s| s.sync_hidden_files)
                        selected=fields.hidden_files
                        on_change=move |value| fields.hidden_files.set(value)
                    />
                    {number(
                        Language::folder_settings_deletions_label,
                        Language::folder_settings_deletions_hint,
                        fields.max_deletions,
                        |s| s.max_delete_threshold.map(u64::from),
                    )}
                    <TextRow
                        label=tr(lang, Language::excluded_names_label)
                        hint=tr(lang, Language::excluded_names_hint)
                        value=fields.excluded_names
                        placeholder="target, node_modules"
                        on_input=move |text| fields.excluded_names.set(text)
                    />
                </div>
                <Group title=tr(lang, Language::folder_settings_trash_group)>
                    {number(
                        Language::versions_days_label,
                        Language::versions_zero_hint,
                        fields.trash_days,
                        |s| s.trash_retention_days.map(u64::from),
                    )}
                    {number(
                        Language::versions_size_label,
                        Language::versions_zero_hint,
                        fields.trash_size,
                        |s| s.trash_max_size_mb,
                    )}
                </Group>
                <Group title=tr(lang, Language::folder_settings_versions_group)>
                    <SelectRow
                        label=tr(lang, Language::folder_settings_keep_label)
                        options=choices(|s| s.keep_versions)
                        selected=fields.keep_versions
                        on_change=move |value| fields.keep_versions.set(value)
                    />
                    {number(
                        Language::versions_days_label,
                        Language::versions_zero_hint,
                        fields.version_days,
                        |s| s.version_retention_days.map(u64::from),
                    )}
                    {number(
                        Language::versions_size_label,
                        Language::versions_zero_hint,
                        fields.version_size,
                        |s| s.version_max_size_mb,
                    )}
                </Group>
            </div>
            <OutcomeNotice outcome/>
            <footer>
                <button on:click=move |_| close()>{tr(lang, Language::cancel_btn)}</button>
                <button
                    class="primary"
                    disabled=move || is_saving.get() || !is_loaded.get()
                    on:click=save
                >
                    <ButtonLabel icon=Icon::Save text=tr(lang, Language::save_btn) busy=is_saving/>
                </button>
            </footer>
        </Dialog>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_split_at_commas() {
        let names = parse_names(" target, node_modules/ ,,target, my folder ");
        assert_eq!(names, ["target", "node_modules", "my folder"]);
        assert!(parse_names(" , ").is_empty());
    }
}
