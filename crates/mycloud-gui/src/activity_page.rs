//! The Activity page: what is being transferred now, and what has happened before.

use leptos::*;

use crate::app::{format_bytes, is_document_hidden};
use crate::i18n::{tr, Language};
use crate::icons::Icon;
use crate::tauri_bridge::{
    self, SyncActivityEntry, SyncActivityKind, TransferItem, TransferList, TransferState, Transfers,
};
use crate::widgets::{EmptyState, OutcomeNotice};

/// How often the page asks for running transfers while it is visible
const POLL_MS: u32 = 1000;
/// The history is read again after so many polls
const POLLS_PER_HISTORY: u32 = 5;
/// Rows that are shown at first, and that "Show more" adds
const ROWS_STEP: usize = 100;
/// Rows of running and waiting transfers in each direction before the list is opened completely
const TRANSFER_ROWS: usize = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Filter {
    All,
    Uploads,
    Downloads,
    Conflicts,
    DeletedAndChanged,
}

impl Filter {
    const ALL: [Self; 5] = [
        Self::All,
        Self::Uploads,
        Self::Downloads,
        Self::DeletedAndChanged,
        Self::Conflicts,
    ];

    fn label(self, lang: Language) -> &'static str {
        match self {
            Self::All => lang.activity_filter_all(),
            Self::Uploads => lang.activity_filter_uploads(),
            Self::Downloads => lang.activity_filter_downloads(),
            Self::Conflicts => lang.activity_filter_conflicts(),
            Self::DeletedAndChanged => lang.activity_filter_deleted_changed(),
        }
    }

    fn shows(self, kind: SyncActivityKind) -> bool {
        self == Self::All || self == Self::of(kind)
    }

    /// The filter besides `All` that shows this kind
    fn of(kind: SyncActivityKind) -> Self {
        match kind {
            SyncActivityKind::Uploaded => Self::Uploads,
            SyncActivityKind::Downloaded => Self::Downloads,
            SyncActivityKind::Conflict | SyncActivityKind::Blocked => Self::Conflicts,
            SyncActivityKind::Trashed
            | SyncActivityKind::DeletedLocal
            | SyncActivityKind::ReplacedInVault
            | SyncActivityKind::ReplacedLocal => Self::DeletedAndChanged,
        }
    }
}

/// The look of a kind of entry: its icon, and the state that gives the color
fn look_of(kind: SyncActivityKind) -> (Icon, &'static str) {
    match kind {
        SyncActivityKind::Uploaded => (Icon::Upload, "accent"),
        SyncActivityKind::Downloaded => (Icon::Download, "positive"),
        SyncActivityKind::Conflict | SyncActivityKind::Blocked => (Icon::Warning, "warning"),
        SyncActivityKind::Trashed | SyncActivityKind::DeletedLocal => (Icon::Trash, "negative"),
        SyncActivityKind::ReplacedInVault | SyncActivityKind::ReplacedLocal => (Icon::History, ""),
    }
}

fn badge_of(kind: SyncActivityKind, lang: Language) -> &'static str {
    match kind {
        SyncActivityKind::Uploaded => lang.activity_badge_uploaded(),
        SyncActivityKind::Downloaded => lang.activity_badge_downloaded(),
        SyncActivityKind::Trashed => lang.activity_badge_trashed(),
        SyncActivityKind::DeletedLocal => lang.activity_badge_deleted_local(),
        SyncActivityKind::Conflict => lang.activity_badge_conflict(),
        SyncActivityKind::Blocked => lang.activity_badge_blocked(),
        SyncActivityKind::ReplacedInVault => lang.activity_badge_replaced_in_vault(),
        SyncActivityKind::ReplacedLocal => lang.activity_badge_replaced_local(),
    }
}

fn format_timestamp(ts_secs: u64) -> String {
    if ts_secs == 0 {
        return "—".to_string();
    }
    let date = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64((ts_secs as f64) * 1000.0));
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        date.get_full_year(),
        date.get_month() + 1,
        date.get_date(),
        date.get_hours(),
        date.get_minutes(),
        date.get_seconds()
    )
}

/// Path without the directory of the vault that holds all synced folders of one kind
fn shown_path(path: &str) -> String {
    let below = path
        .strip_prefix("home/")
        .or_else(|| path.strip_prefix("custom/"));
    below.unwrap_or(path).to_string()
}

fn state_label(item: &TransferItem, group: TransferGroup, lang: Language) -> String {
    match (item.state, item.percent) {
        (TransferState::Running, Some(percent)) => lang.percent(percent),
        (TransferState::Running, None) => match group {
            TransferGroup::Uploads => lang.transfer_uploading().to_string(),
            TransferGroup::Downloads => lang.transfer_downloading().to_string(),
            TransferGroup::Verification => lang.transfer_running().to_string(),
        },
        (TransferState::Verifying, _) => lang.transfer_verifying().to_string(),
        (TransferState::Waiting, _) => lang.transfer_waiting().to_string(),
        (TransferState::VerificationPending, _) => lang.transfer_verification_pending().to_string(),
        (TransferState::Retrying, _) => lang.transfer_retrying().to_string(),
        (TransferState::Unknown, _) => lang.transfer_unknown().to_string(),
    }
}

fn state_tooltip(item: &TransferItem, group: TransferGroup, lang: Language) -> &'static str {
    match item.state {
        TransferState::Running => match group {
            TransferGroup::Uploads => lang.transfer_uploading_tooltip(),
            TransferGroup::Downloads => lang.transfer_downloading_tooltip(),
            TransferGroup::Verification => lang.transfer_verifying_tooltip(),
        },
        TransferState::Waiting => match group {
            TransferGroup::Uploads => lang.transfer_waiting_upload_tooltip(),
            TransferGroup::Downloads => lang.transfer_waiting_download_tooltip(),
            TransferGroup::Verification => lang.transfer_waiting_verification_tooltip(),
        },
        TransferState::VerificationPending => lang.transfer_verification_pending_tooltip(),
        TransferState::Verifying => lang.transfer_verifying_tooltip(),
        TransferState::Retrying => lang.transfer_retrying_tooltip(),
        TransferState::Unknown => lang.transfer_unknown_tooltip(),
    }
}

/// Splits the daemon's upload list into unfinished uploads and already-uploaded files awaiting verification.
fn split_uploads(uploads: &TransferList) -> (TransferList, TransferList) {
    let mut active_items = Vec::new();
    let mut verification_items = Vec::new();
    for item in &uploads.items {
        if item.state.is_verification() {
            verification_items.push(item.clone());
        } else {
            active_items.push(item.clone());
        }
    }
    let verification_total = uploads
        .verification_total
        .max(verification_items.len() as u64);
    let active_total = uploads.total.saturating_sub(verification_total);
    (
        TransferList {
            total: active_total,
            verification_total: 0,
            items: active_items,
        },
        TransferList {
            total: verification_total,
            verification_total,
            items: verification_items,
        },
    )
}

#[derive(Clone, Copy)]
enum TransferGroup {
    Uploads,
    Verification,
    Downloads,
}

/// A group of active or pending transfers
#[component]
fn TransferSection(
    lang: ReadSignal<Language>,
    #[prop(into)] list: Signal<TransferList>,
    group: TransferGroup,
) -> impl IntoView {
    let (icon, state) = match group {
        TransferGroup::Uploads => look_of(SyncActivityKind::Uploaded),
        TransferGroup::Verification => (Icon::Check, ""),
        TransferGroup::Downloads => look_of(SyncActivityKind::Downloaded),
    };
    let (is_open, set_is_open) = create_signal(false);
    let title = move || {
        let count = list.with(|list| list.total);
        match group {
            TransferGroup::Uploads => lang.get().transfers_uploads(count),
            TransferGroup::Verification => lang.get().transfers_waiting_verification(count),
            TransferGroup::Downloads => lang.get().transfers_downloads(count),
        }
    };
    let hint = move || match group {
        TransferGroup::Uploads => lang.get().transfers_uploads_hint(),
        TransferGroup::Verification => lang.get().transfers_verification_hint(),
        TransferGroup::Downloads => lang.get().transfers_downloads_hint(),
    };
    let rows = move || {
        let limit = if is_open.get() {
            usize::MAX
        } else {
            TRANSFER_ROWS
        };
        let lang = lang.get();
        list.with(|list| {
            let items = list.items.iter().take(limit);
            items
                .map(|item| {
                    let percent = item.percent;
                    let size = (item.size_bytes > 0).then(|| format_bytes(item.size_bytes));
                    view! {
                        <div class="list-row">
                            <span class=format!("tone-{state}")>{icon}</span>
                            <div class="list-text">
                                <span class="selectable">{shown_path(&item.path)}</span>
                                {percent.map(|percent| view! {
                                    <progress max="100" value=percent.to_string()></progress>
                                })}
                            </div>
                            <small class="nowrap">{size}</small>
                            <small class="nowrap" title=state_tooltip(item, group, lang)>{state_label(item, group, lang)}</small>
                        </div>
                    }
                })
                .collect_view()
        })
    };
    let hidden = move || {
        list.with(|list| {
            let shown = if is_open.get() {
                list.items.len()
            } else {
                TRANSFER_ROWS
            };
            list.total.saturating_sub(shown as u64)
        })
    };
    view! {
        <Show when=move || list.with(|list| list.total > 0) fallback=|| ()>
            <div class="section">
                <div>
                    <span>{title}</span>
                    <p class="muted">{hint}</p>
                </div>
                <Show
                    when=move || list.with(|list| !list.items.is_empty())
                    fallback=move || view! {
                        <p class="muted">{tr(lang, Language::transfers_names_later)}</p>
                    }
                >
                    <div class="list">{rows}</div>
                </Show>
                <Show when=move || list.with(|list| list.items.len() > TRANSFER_ROWS) fallback=|| ()>
                    <button on:click=move |_| set_is_open.update(|open| *open = !*open)>
                        {move || if is_open.get() {
                            lang.get().transfers_show_less().to_string()
                        } else {
                            lang.get().transfers_show_all(hidden())
                        }}
                    </button>
                </Show>
                <Show when=move || is_open.get() && hidden() != 0 fallback=|| ()>
                    <p class="muted">{move || lang.get().transfers_more(hidden())}</p>
                </Show>
            </div>
        </Show>
    }
}

fn detail_of(entry: &SyncActivityEntry, lang: Language) -> Option<String> {
    match (entry.kind, entry.count, entry.limit, &entry.detail) {
        (SyncActivityKind::Blocked, Some(count), Some(limit), _) => {
            Some(lang.activity_blocked_detail(count, limit))
        }
        (SyncActivityKind::Conflict, _, _, Some(copy)) => Some(lang.activity_conflict_detail(copy)),
        (SyncActivityKind::ReplacedLocal, ..) => {
            Some(lang.activity_replaced_local_detail().to_string())
        }
        (SyncActivityKind::ReplacedInVault, _, _, detail) => Some(
            match detail.as_deref() {
                Some("version_kept") => lang.activity_version_kept_detail(),
                Some(_) | None => lang.activity_version_not_kept_detail(),
            }
            .to_string(),
        ),
        (_, _, _, detail) => detail.clone(),
    }
}

fn history_row(entry: &SyncActivityEntry, lang: Language) -> impl IntoView {
    let path = if entry.rel_path.is_empty() {
        entry.folder.clone()
    } else {
        format!("{}/{}", entry.folder, entry.rel_path)
    };
    let time = format_timestamp(entry.timestamp_secs);
    let details = match entry.size_bytes {
        0 => time,
        size => format!("{time} · {}", format_bytes(size)),
    };
    let (icon, state) = look_of(entry.kind);
    view! {
        <div class="list-row">
            <span class=format!("tone-{state}")>{icon}</span>
            <div class="list-text">
                <span class="list-title">
                    <span class="selectable">{path}</span>
                    {(entry.scope == "custom").then(|| view! {
                        <span class="badge">{lang.activity_scope_custom()}</span>
                    })}
                </span>
                {detail_of(entry, lang).map(|text| view! { <small class="selectable">{text}</small> })}
                <small>{details}</small>
            </div>
            <span class=format!("badge {state}")>{badge_of(entry.kind, lang)}</span>
        </div>
    }
}

/// `is_active`: whether the page is the one that is shown. It asks for nothing otherwise.
#[component]
pub fn ActivityPage(
    lang: ReadSignal<Language>,
    #[prop(into)] is_active: Signal<bool>,
) -> impl IntoView {
    let entries = create_rw_signal(Vec::<SyncActivityEntry>::new());
    let transfers = create_rw_signal(Transfers::default());
    let (filter, set_filter) = create_signal(Filter::All);
    let (row_limit, set_row_limit) = create_signal(ROWS_STEP);
    let (is_loaded, set_is_loaded) = create_signal(false);
    let (is_clearing, set_is_clearing) = create_signal(false);
    let (feedback, set_feedback) = create_signal(None::<(bool, String)>);

    let load_history = move || async move {
        match tauri_bridge::get_sync_activity().await {
            Ok(loaded) => {
                if entries.with_untracked(|known| *known != loaded) {
                    entries.set(loaded);
                }
                set_is_loaded.set(true);
            }
            Err(e) => set_feedback.set(Some((true, lang.get_untracked().translate_error(&e)))),
        }
    };
    let load_transfers = move || async move {
        // An older daemon does not know the command; the page then only shows the history
        let loaded = tauri_bridge::get_transfers().await.unwrap_or_default();
        if transfers.with_untracked(|known| *known != loaded) {
            transfers.set(loaded);
        }
    };

    create_effect(move |_| {
        if is_active.get() {
            set_feedback.set(None);
            spawn_local(async move {
                load_transfers().await;
                load_history().await;
            });
        }
    });
    let is_mounted = store_value(true);
    on_cleanup(move || {
        let _ = is_mounted.try_set_value(false);
    });
    spawn_local(async move {
        let mut polls = 0u32;
        loop {
            gloo_timers::future::TimeoutFuture::new(POLL_MS).await;
            if is_mounted.try_get_value() != Some(true) {
                return;
            }
            if !is_active.get_untracked() || is_document_hidden() {
                continue;
            }
            load_transfers().await;
            polls = polls.wrapping_add(1);
            if polls.is_multiple_of(POLLS_PER_HISTORY) && !is_clearing.get_untracked() {
                load_history().await;
            }
        }
    });

    let on_clear = move |_| {
        set_is_clearing.set(true);
        set_feedback.set(None);
        spawn_local(async move {
            match tauri_bridge::clear_sync_activity().await {
                Ok(_) => {
                    entries.set(Vec::new());
                    let message = lang.get_untracked().activity_cleared_msg().to_string();
                    set_feedback.set(Some((false, message)));
                }
                Err(e) => set_feedback.set(Some((true, lang.get_untracked().translate_error(&e)))),
            }
            set_is_clearing.set(false);
        });
    };

    let has_transfers =
        create_memo(move |_| transfers.with(|t| t.uploads.total + t.downloads.total > 0));
    let matching = create_memo(move |_| {
        let filter = filter.get();
        entries.with(|entries| entries.iter().filter(|e| filter.shows(e.kind)).count())
    });
    let has_rows = create_memo(move |_| matching.get() != 0);
    let hidden_rows = create_memo(move |_| matching.get().saturating_sub(row_limit.get()) as u64);
    let rows = move || {
        let (filter, lang) = (filter.get(), lang.get());
        entries.with(|entries| {
            let shown = entries.iter().filter(|entry| filter.shows(entry.kind));
            shown
                .take(row_limit.get())
                .map(|entry| history_row(entry, lang))
                .collect_view()
        })
    };
    let empty_text = move || {
        let lang = lang.get();
        match (is_loaded.get(), entries.with(Vec::is_empty)) {
            (false, _) => "…",
            (true, true) => lang.activity_empty(),
            (true, false) => lang.activity_empty_filtered(),
        }
    };

    view! {
        <section class="section">
            <h2>{tr(lang, Language::transfers_title)}</h2>
            <Show
                when=move || has_transfers.get()
                fallback=move || view! {
                    <div class="list"><EmptyState title=tr(lang, Language::transfers_none)/></div>
                }
            >
                <TransferSection
                    lang=lang
                    list=Signal::derive(move || transfers.with(|t| split_uploads(&t.uploads).0))
                    group=TransferGroup::Uploads
                />
                <TransferSection
                    lang=lang
                    list=Signal::derive(move || transfers.with(|t| split_uploads(&t.uploads).1))
                    group=TransferGroup::Verification
                />
                <TransferSection
                    lang=lang
                    list=Signal::derive(move || transfers.with(|t| t.downloads.clone()))
                    group=TransferGroup::Downloads
                />
            </Show>
        </section>

        <section class="section">
            <div class="section-head">
                <div>
                    <h2>{tr(lang, Language::activity_title)}</h2>
                    <p class="muted">{tr(lang, Language::activity_subtitle)}</p>
                </div>
                <button
                    disabled=move || is_clearing.get() || entries.with(Vec::is_empty)
                    on:click=on_clear
                >
                    {move || if is_clearing.get() {
                        lang.get().activity_clearing_btn()
                    } else {
                        lang.get().activity_clear_btn()
                    }}
                </button>
            </div>

            <div class="filters">
                {Filter::ALL.into_iter().map(|choice| view! {
                    <button
                        class="flat"
                        aria-pressed=move || (filter.get() == choice).to_string()
                        on:click=move |_| {
                            set_filter.set(choice);
                            set_row_limit.set(ROWS_STEP);
                        }
                    >
                        {move || choice.label(lang.get())}
                    </button>
                }).collect_view()}
            </div>

            <OutcomeNotice outcome=feedback/>

            <div class="list">
                <Show
                    when=move || has_rows.get()
                    fallback=move || view! { <EmptyState title=empty_text/> }
                >
                    {rows}
                </Show>
            </div>
            <Show when=move || hidden_rows.get() != 0 fallback=|| ()>
                <button on:click=move |_| set_row_limit.update(|limit| *limit += ROWS_STEP)>
                    {move || lang.get().activity_show_more(hidden_rows.get())}
                </button>
            </Show>
        </section>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(state: TransferState, percent: Option<u8>) -> TransferItem {
        TransferItem {
            path: "home/Documents/a.txt".to_string(),
            state,
            size_bytes: 100,
            percent,
        }
    }

    #[test]
    fn transfer_state_labels_and_tooltips_are_plain_and_specific() {
        let tr = Language::Turkish;
        let en = Language::English;

        assert_eq!(
            state_label(
                &item(TransferState::Running, None),
                TransferGroup::Uploads,
                tr
            ),
            "Yükleniyor"
        );
        assert_eq!(
            state_label(
                &item(TransferState::Running, None),
                TransferGroup::Downloads,
                en
            ),
            "Downloading"
        );
        assert_eq!(
            state_label(
                &item(TransferState::Waiting, None),
                TransferGroup::Uploads,
                tr
            ),
            "Sırada"
        );
        assert_eq!(
            state_label(
                &item(TransferState::Waiting, None),
                TransferGroup::Uploads,
                en
            ),
            "Queued"
        );
        assert!(state_tooltip(
            &item(TransferState::Waiting, None),
            TransferGroup::Uploads,
            tr
        )
        .contains('4'));
        assert!(state_tooltip(
            &item(TransferState::Waiting, None),
            TransferGroup::Uploads,
            en
        )
        .contains('4'));
        assert_eq!(
            state_label(
                &item(TransferState::VerificationPending, None),
                TransferGroup::Verification,
                tr
            ),
            "Yüklendi, buluttan onay bekleniyor"
        );
        assert_eq!(
            state_label(
                &item(TransferState::Verifying, None),
                TransferGroup::Verification,
                tr
            ),
            "Bulutta kontrol ediliyor"
        );
        assert_eq!(
            state_label(
                &item(TransferState::VerificationPending, None),
                TransferGroup::Verification,
                en
            ),
            "Uploaded, awaiting cloud confirmation"
        );
        assert_eq!(
            state_label(
                &item(TransferState::Verifying, None),
                TransferGroup::Verification,
                en
            ),
            "Checking in cloud"
        );
        assert_eq!(
            state_label(
                &item(TransferState::Unknown, None),
                TransferGroup::Uploads,
                tr
            ),
            "Durum bilinmiyor"
        );
        assert_eq!(
            state_label(
                &item(TransferState::Unknown, None),
                TransferGroup::Uploads,
                en
            ),
            "Status unknown"
        );
        assert_eq!(
            state_label(
                &item(TransferState::Running, Some(42)),
                TransferGroup::Uploads,
                tr
            ),
            "%42"
        );
        assert_eq!(
            state_label(
                &item(TransferState::Running, Some(42)),
                TransferGroup::Uploads,
                en
            ),
            "42%"
        );
    }
}
