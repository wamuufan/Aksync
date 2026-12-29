//! Settings of the old versions that are kept in the vault Trash.

use leptos::*;

use crate::app::format_bytes;
use crate::i18n::{tr, Language};
use crate::icons::Icon;
use crate::settings_draft::SettingsDraft;
use crate::tauri_bridge::{self, VersionSettings};
use crate::widgets::{
    ButtonLabel, ConfirmDialog, Group, Notice, NoticeKind, NumberRow, OutcomeNotice, Row, SwitchRow,
};

/// `is_active`: whether the page with this section is shown. Counting the versions costs time.
#[component]
pub fn VersionsSection(
    lang: ReadSignal<Language>,
    draft: SettingsDraft,
    #[prop(into)] is_active: Signal<bool>,
) -> impl IntoView {
    let settings = create_rw_signal(None::<VersionSettings>);
    let (is_busy, set_is_busy) = create_signal(false);
    let is_asking = create_rw_signal(false);
    let (feedback, set_feedback) = create_signal(None::<(bool, String)>);

    let show = move |loaded: VersionSettings| {
        draft.load_versions(&loaded);
        settings.set(Some(loaded));
    };
    let fail = move |e: String| {
        set_feedback.set(Some((true, lang.get_untracked().translate_error(&e))));
    };
    create_effect(move |_| {
        if !is_active.get() {
            return;
        }
        set_feedback.set(None);
        spawn_local(async move {
            match tauri_bridge::get_version_settings().await {
                Ok(loaded) => show(loaded),
                Err(e) => fail(e),
            }
        });
    });

    let is_unsupported = create_memo(move |_| {
        settings.with(|s| s.as_ref().is_some_and(|s| s.is_supported == Some(false)))
    });
    let count = create_memo(move |_| settings.with(|s| s.as_ref().map_or(0, |s| s.file_count)));

    let on_delete = move |()| {
        set_is_busy.set(true);
        set_feedback.set(None);
        spawn_local(async move {
            match tauri_bridge::delete_old_versions().await {
                Ok(left) => {
                    show(left);
                    let message = lang.get_untracked().versions_deleted_msg();
                    set_feedback.set(Some((false, message.to_string())));
                }
                Err(e) => fail(e),
            }
            set_is_busy.set(false);
        });
    };

    let usage = move || {
        let lang = lang.get();
        settings.with(|settings| {
            settings.as_ref().map_or_else(String::new, |settings| {
                let size = format_bytes(settings.total_bytes);
                lang.settings_trash_usage_summary(settings.file_count, &size)
            })
        })
    };

    view! {
        <Group title=tr(lang, Language::versions_section) description=tr(lang, Language::versions_desc)>
            <SwitchRow
                label=tr(lang, Language::versions_enabled_label)
                checked=draft.keep_versions.is_on
                disabled=draft.keep_versions.is_unknown()
                on_change=move |is_on| draft.keep_versions.is_on.set(is_on)
            />
            <NumberRow
                label=tr(lang, Language::versions_days_label)
                hint=tr(lang, Language::versions_zero_hint)
                max=draft.version_days.max
                value=draft.version_days.text
                disabled=draft.version_days.is_unknown()
                on_input=move |text| draft.version_days.text.set(text)
            />
            <NumberRow
                label=tr(lang, Language::versions_size_label)
                hint=tr(lang, Language::versions_zero_hint)
                max=draft.version_size.max
                value=draft.version_size.text
                disabled=draft.version_size.is_unknown()
                on_input=move |text| draft.version_size.text.set(text)
            />
            <Row label=tr(lang, Language::versions_usage_label) hint=usage>
                <button
                    disabled=move || is_busy.get() || count.get() == 0
                    on:click=move |_| is_asking.set(true)
                >
                    <ButtonLabel icon=Icon::Trash text=tr(lang, Language::versions_delete_btn)/>
                </button>
            </Row>
        </Group>
        <Show when=move || is_unsupported.get() fallback=|| ()>
            <Notice kind=NoticeKind::Warning text=tr(lang, Language::versions_unsupported)/>
        </Show>
        <OutcomeNotice outcome=feedback/>
        <ConfirmDialog
            open=is_asking
            title=tr(lang, Language::versions_delete_question)
            text=tr(lang, Language::cannot_be_undone)
            confirm=tr(lang, Language::versions_delete_btn)
            cancel=tr(lang, Language::cancel_btn)
            on_confirm=on_delete
        />
    }
}
