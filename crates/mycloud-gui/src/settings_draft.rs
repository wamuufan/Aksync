//! Settings that are saved together: what the user has changed stays visible in a bar until it is saved or
//! discarded, whatever page is open.

use leptos::*;

use crate::i18n::{tr, Language};
use crate::icons::Icon;
use crate::tauri_bridge::{
    self, NetworkSettingsPayload, StorageSafetySettingsPayload, VersionSettings,
};
use crate::widgets::{ButtonLabel, Notice, NoticeKind, OutcomeNotice};

/// How long the success message stays
const SAVED_MESSAGE_MS: u32 = 4000;

pub const MAX_RETENTION_DAYS: u64 = 3650;
pub const MAX_TRASH_SIZE_MB: u64 = 1_048_576;
pub const MAX_DELETE_THRESHOLD: u64 = 1_000_000;
pub const MAX_BANDWIDTH_KBPS: u64 = 10_485_760;

/// A whole number that the user can edit
#[derive(Clone, Copy)]
pub struct NumberDraft {
    pub text: RwSignal<String>,
    /// `None` until the daemon has told it. Nothing can be edited or saved before.
    saved: RwSignal<Option<u64>>,
    pub max: u64,
}

impl NumberDraft {
    fn new(max: u64) -> Self {
        Self {
            text: create_rw_signal(String::new()),
            saved: create_rw_signal(None),
            max,
        }
    }

    fn is_loaded(self) -> bool {
        self.saved.with(Option::is_some)
    }

    /// For the control, which cannot be used then
    pub fn is_unknown(self) -> Signal<bool> {
        Signal::derive(move || !self.is_loaded())
    }

    fn value(self) -> Option<u64> {
        parse_number(&self.text.get(), self.max)
    }

    fn is_changed(self) -> bool {
        self.is_loaded() && self.value() != self.saved.get()
    }

    /// Takes the value of the daemon, but keeps what the user is typing.
    fn load(self, value: u64) {
        if !untrack(|| self.is_changed()) {
            self.text.set(value.to_string());
        }
        self.saved.set(Some(value));
    }

    fn discard(self) {
        if let Some(saved) = self.saved.get_untracked() {
            self.text.set(saved.to_string());
        }
    }
}

/// Reads a number that the user has typed; `None` if it is not one from 0 to `max`.
pub fn parse_number(text: &str, max: u64) -> Option<u64> {
    text.trim().parse().ok().filter(|value| *value <= max)
}

/// A switch that takes effect together with the numbers beside it
#[derive(Clone, Copy)]
pub struct SwitchDraft {
    pub is_on: RwSignal<bool>,
    saved: RwSignal<Option<bool>>,
}

impl SwitchDraft {
    fn new() -> Self {
        Self {
            is_on: create_rw_signal(false),
            saved: create_rw_signal(None),
        }
    }

    fn is_loaded(self) -> bool {
        self.saved.with(Option::is_some)
    }

    /// For the control, which cannot be used then
    pub fn is_unknown(self) -> Signal<bool> {
        Signal::derive(move || !self.is_loaded())
    }

    fn is_changed(self) -> bool {
        self.is_loaded() && Some(self.is_on.get()) != self.saved.get()
    }

    fn load(self, value: bool) {
        if !untrack(|| self.is_changed()) {
            self.is_on.set(value);
        }
        self.saved.set(Some(value));
    }

    fn discard(self) {
        if let Some(saved) = self.saved.get_untracked() {
            self.is_on.set(saved);
        }
    }
}

#[derive(Clone, Copy)]
pub struct SettingsDraft {
    pub trash_days: NumberDraft,
    pub trash_size: NumberDraft,
    pub max_deletions: NumberDraft,
    pub keep_versions: SwitchDraft,
    pub version_days: NumberDraft,
    pub version_size: NumberDraft,
    pub upload_limit: NumberDraft,
    pub download_limit: NumberDraft,
    pub pause_on_metered: SwitchDraft,
}

impl SettingsDraft {
    pub fn new() -> Self {
        Self {
            trash_days: NumberDraft::new(MAX_RETENTION_DAYS),
            trash_size: NumberDraft::new(MAX_TRASH_SIZE_MB),
            max_deletions: NumberDraft::new(MAX_DELETE_THRESHOLD),
            keep_versions: SwitchDraft::new(),
            version_days: NumberDraft::new(MAX_RETENTION_DAYS),
            version_size: NumberDraft::new(MAX_TRASH_SIZE_MB),
            upload_limit: NumberDraft::new(MAX_BANDWIDTH_KBPS),
            download_limit: NumberDraft::new(MAX_BANDWIDTH_KBPS),
            pause_on_metered: SwitchDraft::new(),
        }
    }

    fn numbers(self) -> [NumberDraft; 7] {
        [
            self.trash_days,
            self.trash_size,
            self.max_deletions,
            self.version_days,
            self.version_size,
            self.upload_limit,
            self.download_limit,
        ]
    }

    fn switches(self) -> [SwitchDraft; 2] {
        [self.keep_versions, self.pause_on_metered]
    }

    pub fn load_safety(self, settings: &StorageSafetySettingsPayload) {
        self.trash_days.load(settings.trash_retention_days.into());
        self.trash_size.load(settings.trash_max_size_mb);
        self.max_deletions
            .load(settings.max_delete_threshold.into());
    }

    pub fn load_versions(self, settings: &VersionSettings) {
        self.keep_versions.load(settings.is_enabled);
        self.version_days.load(settings.retention_days.into());
        self.version_size.load(settings.max_size_mb);
    }

    pub fn load_network(self, settings: &NetworkSettingsPayload) {
        self.upload_limit.load(settings.upload_limit_kbps);
        self.download_limit.load(settings.download_limit_kbps);
        self.pause_on_metered.load(settings.pause_on_metered);
    }

    fn is_changed(self) -> bool {
        self.numbers().into_iter().any(NumberDraft::is_changed)
            || self.switches().into_iter().any(SwitchDraft::is_changed)
    }

    fn has_invalid_number(self) -> bool {
        let mut numbers = self.numbers().into_iter();
        numbers.any(|number| number.is_loaded() && number.value().is_none())
    }

    fn discard(self) {
        self.numbers().into_iter().for_each(NumberDraft::discard);
        self.switches().into_iter().for_each(SwitchDraft::discard);
    }

    /// Saves every group in which something has changed.
    async fn save(self) -> Result<(), String> {
        // `None` while a value is not loaded or invalid; the caller has excluded the latter
        let days =
            |draft: NumberDraft| untrack(|| draft.value()).and_then(|v| u32::try_from(v).ok());
        let number = |draft: NumberDraft| untrack(|| draft.value());

        let is_changed = untrack(|| {
            let numbers = [self.trash_days, self.trash_size, self.max_deletions];
            numbers.into_iter().any(NumberDraft::is_changed)
        });
        if let (
            true,
            Some(trash_retention_days),
            Some(trash_max_size_mb),
            Some(max_delete_threshold),
        ) = (
            is_changed,
            days(self.trash_days),
            number(self.trash_size),
            days(self.max_deletions),
        ) {
            tauri_bridge::set_storage_safety_settings(
                trash_retention_days,
                trash_max_size_mb,
                max_delete_threshold,
            )
            .await?;
            self.load_safety(&StorageSafetySettingsPayload {
                trash_retention_days,
                trash_max_size_mb,
                max_delete_threshold,
            });
        }

        let is_changed = untrack(|| {
            self.keep_versions.is_changed()
                || self.version_days.is_changed()
                || self.version_size.is_changed()
        });
        if let (true, Some(retention_days), Some(max_size_mb)) = (
            is_changed,
            days(self.version_days),
            number(self.version_size),
        ) {
            let is_enabled = self.keep_versions.is_on.get_untracked();
            let saved =
                tauri_bridge::set_version_settings(is_enabled, retention_days, max_size_mb).await?;
            self.load_versions(&saved);
        }

        let is_changed = untrack(|| {
            self.upload_limit.is_changed()
                || self.download_limit.is_changed()
                || self.pause_on_metered.is_changed()
        });
        if let (true, Some(upload_limit_kbps), Some(download_limit_kbps)) = (
            is_changed,
            number(self.upload_limit),
            number(self.download_limit),
        ) {
            let pause_on_metered = self.pause_on_metered.is_on.get_untracked();
            tauri_bridge::set_network_settings(
                upload_limit_kbps,
                download_limit_kbps,
                pause_on_metered,
            )
            .await?;
            self.load_network(&NetworkSettingsPayload {
                upload_limit_kbps,
                download_limit_kbps,
                pause_on_metered,
                is_currently_metered: false,
            });
        }
        Ok(())
    }
}

/// Appears at the lower edge of the window while something is not saved.
#[component]
pub fn SaveBar(
    lang: ReadSignal<Language>,
    draft: SettingsDraft,
    #[prop(into)] on_saved: Callback<()>,
) -> impl IntoView {
    let is_saving = create_rw_signal(false);
    let outcome = create_rw_signal(None::<(bool, String)>);
    let is_changed = create_memo(move |_| draft.is_changed());
    let is_invalid = create_memo(move |_| draft.has_invalid_number());
    let is_shown = move || is_changed.get() || is_saving.get() || outcome.with(Option::is_some);

    let save = move |_| {
        is_saving.set(true);
        outcome.set(None);
        spawn_local(async move {
            match draft.save().await {
                Ok(()) => {
                    let message = lang.get_untracked().settings_saved_msg().to_string();
                    outcome.set(Some((false, message)));
                    on_saved.call(());
                    is_saving.set(false);
                    gloo_timers::future::TimeoutFuture::new(SAVED_MESSAGE_MS).await;
                    // Not an error that has come meanwhile
                    if outcome.with_untracked(|o| matches!(o, Some((false, _)))) {
                        outcome.set(None);
                    }
                }
                Err(e) => {
                    outcome.set(Some((true, lang.get_untracked().translate_error(&e))));
                    is_saving.set(false);
                }
            }
        });
    };
    let discard = move |_| {
        draft.discard();
        outcome.set(None);
    };
    let text = move || {
        let lang = lang.get();
        if is_invalid.get() {
            lang.settings_invalid_number_msg()
        } else {
            lang.settings_unsaved_msg()
        }
    };

    view! {
        <div class="save-bar" hidden=move || !is_shown()>
            <OutcomeNotice outcome/>
            <Show when=move || is_changed.get() || is_saving.get() fallback=|| ()>
                <Notice kind=NoticeKind::Warning text=text>
                    <button disabled=move || is_saving.get() on:click=discard>
                        {tr(lang, Language::settings_discard_btn)}
                    </button>
                    <button
                        class="primary"
                        disabled=move || is_saving.get() || is_invalid.get()
                        on:click=save
                    >
                        <ButtonLabel icon=Icon::Save text=tr(lang, Language::save_btn) busy=is_saving/>
                    </button>
                </Notice>
            </Show>
        </div>
    }
}
