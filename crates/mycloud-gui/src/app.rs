use crate::i18n::Language;
use crate::setup_wizard::{
    non_empty_opt, provider_button_label, provider_loading_label, ProviderConfigFields,
    ProviderFormState, SetupWizard,
};
use crate::tauri_bridge::{
    self, AboutInfoPayload, CustomSyncFolder, DaemonStatusPayload, SyncActivityEntry,
    SyncActivityKind, SyncDetailsPayload, SyncFolderInfo, SyncIssueEntry, SyncState,
    SystemThemeInfo, TransferStats, TrashStatsPayload, UpdateCheckPayload,
};
use leptos::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    SyncFolders,
    Activity,
    VaultSecurity,
    AppSettings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActivityFilter {
    All,
    Transfers,
    Conflicts,
    TrashDeleted,
}

fn render_folder_icon(icon: &str) -> impl IntoView {
    match icon {
        "desktop" => view! {
            <svg width="22" height="22" style="width: 1.45rem; height: 1.45rem;" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <rect width="20" height="14" x="2" y="3" rx="2"/><line x1="8" x2="16" y1="21" y2="21"/><line x1="12" x2="12" y1="17" y2="21"/>
            </svg>
        }.into_view(),
        "documents" => view! {
            <svg width="22" height="22" style="width: 1.45rem; height: 1.45rem;" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M14.5 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7.5L14.5 2z"/><polyline points="14 2 14 8 20 8"/><line x1="16" x2="8" y1="13" y2="13"/><line x1="16" x2="8" y1="17" y2="17"/><line x1="10" x2="8" y1="9" y2="9"/>
            </svg>
        }.into_view(),
        "downloads" => view! {
            <svg width="22" height="22" style="width: 1.45rem; height: 1.45rem;" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" x2="12" y1="15" y2="3"/>
            </svg>
        }.into_view(),
        "music" => view! {
            <svg width="22" height="22" style="width: 1.45rem; height: 1.45rem;" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M9 18V5l12-2v13"/><circle cx="6" cy="18" r="3"/><circle cx="18" cy="16" r="3"/>
            </svg>
        }.into_view(),
        "pictures" => view! {
            <svg width="22" height="22" style="width: 1.45rem; height: 1.45rem;" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <rect width="18" height="18" x="3" y="3" rx="2" ry="2"/><circle cx="9" cy="9" r="2"/><path d="m21 15-3.086-3.086a2 2 0 0 0-2.828 0L6 21"/>
            </svg>
        }.into_view(),
        "videos" => view! {
            <svg width="22" height="22" style="width: 1.45rem; height: 1.45rem;" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <rect width="18" height="14" x="3" y="5" rx="2"/><polyline points="10 9 15 12 10 15 10 9"/>
            </svg>
        }.into_view(),
        _ => view! {
            <svg width="22" height="22" style="width: 1.45rem; height: 1.45rem;" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/>
            </svg>
        }.into_view(),
    }
}

fn format_bytes(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = KB * 1024;
    const GB: u64 = MB * 1024;

    if bytes >= GB {
        format!("{:.2} GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.1} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.0} KB", bytes as f64 / KB as f64)
    } else {
        format!("{} B", bytes)
    }
}

fn format_speed(bytes_per_sec: u64) -> String {
    format!("{}/s", format_bytes(bytes_per_sec))
}

fn format_activity_timestamp(ts_secs: u64) -> String {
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

fn render_activity_icon(kind: SyncActivityKind) -> impl IntoView {
    match kind {
        SyncActivityKind::Uploaded => view! {
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="var(--accent-color)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" x2="12" y1="3" y2="15"/>
            </svg>
        }.into_view(),
        SyncActivityKind::Downloaded => view! {
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="var(--color-success)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" x2="12" y1="15" y2="3"/>
            </svg>
        }.into_view(),
        SyncActivityKind::Conflict | SyncActivityKind::Blocked => view! {
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="var(--color-warning)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><line x1="12" x2="12" y1="9" y2="13"/><line x1="12" x2="12.01" y1="17" y2="17"/>
            </svg>
        }.into_view(),
        SyncActivityKind::Trashed | SyncActivityKind::DeletedLocal => view! {
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="var(--color-error)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M3 6h18"/><path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/><path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/>
            </svg>
        }.into_view(),
    }
}

fn to_valid_hex_7(s: &str, fallback: &str) -> String {
    let s = s.trim();
    if s.starts_with('#') && s.len() == 7 && s[1..].chars().all(|c| c.is_ascii_hexdigit()) {
        s.to_string()
    } else if s.starts_with('#') && s.len() == 4 && s[1..].chars().all(|c| c.is_ascii_hexdigit()) {
        let chars: Vec<char> = s[1..].chars().collect();
        format!("#{0}{0}{1}{1}{2}{2}", chars[0], chars[1], chars[2])
    } else {
        fallback.to_string()
    }
}

fn is_color_dark(hex: &str) -> bool {
    let clean = hex.trim().trim_start_matches('#');
    if clean.len() == 6 {
        let r = u8::from_str_radix(&clean[0..2], 16).unwrap_or(0) as f64;
        let g = u8::from_str_radix(&clean[2..4], 16).unwrap_or(0) as f64;
        let b = u8::from_str_radix(&clean[4..6], 16).unwrap_or(0) as f64;
        (0.299 * r + 0.587 * g + 0.114 * b) < 140.0
    } else {
        true
    }
}

fn get_storage_item(key: &str) -> Option<String> {
    let win = leptos::web_sys::window()?;
    let storage =
        js_sys::Reflect::get(&win, &wasm_bindgen::JsValue::from_str("localStorage")).ok()?;
    let val = js_sys::Reflect::get(&storage, &wasm_bindgen::JsValue::from_str(key)).ok()?;
    val.as_string()
}

fn set_storage_item(key: &str, val: &str) {
    if let Some(win) = leptos::web_sys::window() {
        if let Ok(storage) =
            js_sys::Reflect::get(&win, &wasm_bindgen::JsValue::from_str("localStorage"))
        {
            let _ = js_sys::Reflect::set(
                &storage,
                &wasm_bindgen::JsValue::from_str(key),
                &wasm_bindgen::JsValue::from_str(val),
            );
        }
    }
}

fn is_document_hidden() -> bool {
    leptos::web_sys::window()
        .and_then(|w| w.document())
        .map(|d| d.hidden())
        .unwrap_or(false)
}

async fn fetch_and_apply_theme(
    sys_theme_info: ReadSignal<SystemThemeInfo>,
    set_sys_theme_info: WriteSignal<SystemThemeInfo>,
) {
    let fresh = tauri_bridge::get_system_theme_info().await;
    if sys_theme_info.get_untracked() != fresh {
        set_sys_theme_info.set(fresh);
    }
}

/// Returns the saved interface language, or the desktop's language on the first start.
fn initial_language() -> Language {
    let code = get_storage_item("aksync_language").or_else(|| {
        let win = leptos::web_sys::window()?;
        let navigator =
            js_sys::Reflect::get(&win, &wasm_bindgen::JsValue::from_str("navigator")).ok()?;
        js_sys::Reflect::get(&navigator, &wasm_bindgen::JsValue::from_str("language"))
            .ok()?
            .as_string()
    });
    match code {
        Some(code) if !code.to_ascii_lowercase().starts_with("tr") => Language::English,
        _ => Language::Turkish,
    }
}

fn is_input_focused(node_ref: &NodeRef<html::Input>) -> bool {
    let Some(el) = node_ref.get_untracked() else {
        return false;
    };
    let Some(active) = leptos::web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| d.active_element())
    else {
        return false;
    };
    let input_el: &web_sys::Element = el.as_ref();
    input_el.is_same_node(Some(&active))
}

fn is_container_focused(node_ref: &NodeRef<html::Div>) -> bool {
    let Some(el) = node_ref.get_untracked() else {
        return false;
    };
    let Some(active) = leptos::web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| d.active_element())
    else {
        return false;
    };
    let div_el: &web_sys::Element = el.as_ref();
    div_el.contains(Some(&active))
}

fn format_issue_path(entry: &SyncIssueEntry) -> String {
    if entry.path.is_empty() {
        entry.folder.clone()
    } else {
        format!("{}/{}", entry.folder, entry.path)
    }
}

fn status_dot_and_label(st: &DaemonStatusPayload, lang: Language) -> (&'static str, String) {
    match &st.state {
        SyncState::SetupRequired => (
            "status-dot dot-paused",
            lang.state_setup_required().to_string(),
        ),
        SyncState::Locked => ("status-dot dot-paused", lang.state_locked().to_string()),
        SyncState::Connecting => (
            "status-dot dot-connecting",
            lang.state_connecting().to_string(),
        ),
        SyncState::Paused => ("status-dot dot-paused", lang.state_paused().to_string()),
        SyncState::Offline => ("status-dot dot-offline", lang.state_offline().to_string()),
        SyncState::Error(err) => ("status-dot dot-error", lang.translate_error(err)),
        SyncState::Idle | SyncState::Syncing => {
            if let Some(ref summary) = st.sync {
                if summary.cloud_unreachable {
                    return (
                        "status-dot dot-warning",
                        lang.status_cloud_unreachable(summary.pending_files),
                    );
                }
                if summary.problems > 0 {
                    return (
                        "status-dot dot-warning",
                        lang.status_problems_count(summary.problems),
                    );
                }
                if summary.pending_files > 0 {
                    let size = format_bytes(summary.pending_bytes);
                    return (
                        "status-dot dot-syncing",
                        lang.status_uploading_left(summary.pending_files, &size),
                    );
                }
            }
            if matches!(st.state, SyncState::Syncing) {
                ("status-dot dot-syncing", lang.state_syncing().to_string())
            } else {
                ("status-dot dot-idle", lang.state_idle().to_string())
            }
        }
    }
}

/// How often `GetSyncDetails` is refreshed while the section is visible and counts are unchanged.
const DETAILS_REFRESH_INTERVAL_MS: f64 = 30_000.0;

/// Fetches `GetSyncDetails` when counts change, after reconnect, when the skipped section is
/// opened, or periodically (at most every 30 s) while the section is visible.
#[derive(Clone, Copy)]
struct SyncDetailsLoader {
    details: RwSignal<SyncDetailsPayload>,
    loaded_key: RwSignal<Option<(u64, u64)>>,
    requested_key: RwSignal<Option<(u64, u64)>>,
    last_fetch_ms: RwSignal<f64>,
    loading: RwSignal<bool>,
    skipped_expanded: RwSignal<bool>,
    active_tab: ReadSignal<ActiveTab>,
}

impl SyncDetailsLoader {
    fn reset_requested(&self) {
        self.requested_key.set(None);
        self.last_fetch_ms.set(0.0);
    }

    fn sync_with_status(&self, st: &DaemonStatusPayload) {
        let Some(ref summary) = st.sync else {
            return;
        };
        let key = (summary.problems, summary.skipped);
        if summary.problems == 0 && summary.skipped == 0 {
            if !self.details.get_untracked().problems.is_empty()
                || !self.details.get_untracked().skipped.is_empty()
            {
                self.details.set(SyncDetailsPayload::default());
            }
            self.loaded_key.set(Some(key));
            self.requested_key.set(Some(key));
            self.last_fetch_ms.set(0.0);
            self.skipped_expanded.set(false);
            return;
        }
        if summary.problems == 0 && !self.details.get_untracked().problems.is_empty() {
            self.details.update(|d| {
                d.problems.clear();
                d.summary.problems = 0;
            });
        }
        let section_needed = summary.problems > 0 || self.skipped_expanded.get_untracked();
        if !section_needed {
            if self
                .requested_key
                .get_untracked()
                .is_some_and(|(p, _)| p > 0)
            {
                self.reset_requested();
            }
            if self.loaded_key.get_untracked().is_some_and(|(p, _)| p > 0) {
                self.loaded_key.set(None);
            }
            return;
        }
        let key_changed = self.requested_key.get_untracked() != Some(key);
        let section_visible =
            self.active_tab.get_untracked() == ActiveTab::SyncFolders && !is_document_hidden();
        let refresh_due = section_visible
            && !self.loading.get_untracked()
            && (js_sys::Date::now() - self.last_fetch_ms.get_untracked())
                >= DETAILS_REFRESH_INTERVAL_MS;
        if key_changed || refresh_due {
            self.spawn_fetch(key);
        }
    }

    fn spawn_fetch(self, key: (u64, u64)) {
        self.requested_key.set(Some(key));
        self.last_fetch_ms.set(js_sys::Date::now());
        self.loading.set(true);
        leptos::spawn_local(async move {
            match tauri_bridge::get_sync_details().await {
                Ok(payload) => {
                    let loaded = (payload.summary.problems, payload.summary.skipped);
                    if self.details.get_untracked() != payload {
                        self.details.set(payload);
                    }
                    self.loaded_key.set(Some(loaded));
                }
                Err(err) => {
                    leptos::logging::warn!("Failed to load sync details: {err}");
                }
            }
            self.loading.set(false);
        });
    }
}

/// Loads all daemon-backed lists and settings without replacing known values on error or while the
/// user is editing a field.
#[derive(Clone, Copy)]
struct DaemonDataLoader {
    set_sync_folders: WriteSignal<Vec<SyncFolderInfo>>,
    set_custom_folders: WriteSignal<Vec<CustomSyncFolder>>,
    set_sync_hidden_files: WriteSignal<bool>,
    set_active_provider_id: WriteSignal<String>,
    set_active_provider_display: WriteSignal<String>,
    set_active_remote_name: WriteSignal<String>,
    set_active_root_prefix: WriteSignal<Option<String>>,
    provider_form: ProviderFormState,
    provider_saving: RwSignal<bool>,
    provider_form_dirty: RwSignal<bool>,
    provider_form_ref: NodeRef<html::Div>,
    set_trash_retention_days_input: WriteSignal<String>,
    set_trash_max_size_mb_input: WriteSignal<String>,
    set_max_delete_threshold_input: WriteSignal<String>,
    trash_retention_ref: NodeRef<html::Input>,
    trash_max_size_ref: NodeRef<html::Input>,
    max_delete_ref: NodeRef<html::Input>,
    safety_dirty: RwSignal<(bool, bool, bool)>,
    set_upload_limit_input: WriteSignal<String>,
    set_download_limit_input: WriteSignal<String>,
    set_pause_on_metered: WriteSignal<bool>,
    set_is_currently_metered: WriteSignal<bool>,
    upload_limit_ref: NodeRef<html::Input>,
    download_limit_ref: NodeRef<html::Input>,
    network_dirty: RwSignal<(bool, bool, bool)>,
    set_about_info: WriteSignal<Option<AboutInfoPayload>>,
    details_loader: SyncDetailsLoader,
}

impl DaemonDataLoader {
    async fn load_all(&self) {
        match tauri_bridge::get_sync_folders().await {
            Ok(flds) => self.set_sync_folders.set(flds),
            Err(err) => leptos::logging::warn!("Failed to load sync folders: {err}"),
        }
        match tauri_bridge::get_custom_sync_folders().await {
            Ok(custom_flds) => self.set_custom_folders.set(custom_flds),
            Err(err) => leptos::logging::warn!("Failed to load custom sync folders: {err}"),
        }
        match tauri_bridge::get_sync_hidden_files().await {
            Ok(hidden) => self.set_sync_hidden_files.set(hidden),
            Err(err) => leptos::logging::warn!("Failed to load hidden-file preference: {err}"),
        }

        if let Ok(prov_st) = tauri_bridge::get_cloud_provider_status().await {
            self.set_active_provider_id.set(prov_st.provider.clone());
            self.set_active_provider_display
                .set(prov_st.provider_display_name.clone());
            self.set_active_remote_name.set(prov_st.remote_name.clone());
            self.set_active_root_prefix.set(prov_st.root_prefix.clone());
            if !self.provider_saving.get_untracked()
                && !self.provider_form_dirty.get_untracked()
                && !is_container_focused(&self.provider_form_ref)
            {
                self.provider_form.apply_status(&prov_st);
            }
        }

        if let Ok(creds) = tauri_bridge::get_drive_api_credentials().await {
            if !self.provider_saving.get_untracked()
                && !self.provider_form_dirty.get_untracked()
                && !is_container_focused(&self.provider_form_ref)
            {
                self.provider_form.client_id.set(creds.client_id);
                self.provider_form.client_secret.set(creds.client_secret);
            }
        }

        if let Ok(safety) = tauri_bridge::get_storage_safety_settings().await {
            let (retention_dirty, max_size_dirty, max_delete_dirty) =
                self.safety_dirty.get_untracked();
            if !retention_dirty && !is_input_focused(&self.trash_retention_ref) {
                self.set_trash_retention_days_input
                    .set(safety.trash_retention_days.to_string());
            }
            if !max_size_dirty && !is_input_focused(&self.trash_max_size_ref) {
                self.set_trash_max_size_mb_input
                    .set(safety.trash_max_size_mb.to_string());
            }
            if !max_delete_dirty && !is_input_focused(&self.max_delete_ref) {
                self.set_max_delete_threshold_input
                    .set(safety.max_delete_threshold.to_string());
            }
        }

        if let Ok(net) = tauri_bridge::get_network_settings().await {
            let (upload_dirty, download_dirty, metered_dirty) = self.network_dirty.get_untracked();
            if !upload_dirty && !is_input_focused(&self.upload_limit_ref) {
                self.set_upload_limit_input
                    .set(net.upload_limit_kbps.to_string());
            }
            if !download_dirty && !is_input_focused(&self.download_limit_ref) {
                self.set_download_limit_input
                    .set(net.download_limit_kbps.to_string());
            }
            if !metered_dirty {
                self.set_pause_on_metered.set(net.pause_on_metered);
            }
            self.set_is_currently_metered.set(net.is_currently_metered);
        }

        if let Ok(about) = tauri_bridge::get_about_info().await {
            self.set_about_info.set(Some(about));
        }
    }

    fn spawn_load(self) {
        leptos::spawn_local(async move {
            self.load_all().await;
        });
    }
}

async fn fetch_and_apply_status(
    is_paused: ReadSignal<bool>,
    set_is_paused: WriteSignal<bool>,
    set_is_setup_done: SetupDoneSetter,
    status: ReadSignal<DaemonStatusPayload>,
    set_status: WriteSignal<DaemonStatusPayload>,
    data_loader: DaemonDataLoader,
    initial_fetch: bool,
) {
    match tauri_bridge::get_sync_state().await {
        Ok(st) => {
            let paused = matches!(st.state, SyncState::Paused);
            if is_paused.get_untracked() != paused {
                set_is_paused.set(paused);
            }
            if matches!(st.state, SyncState::SetupRequired) {
                set_is_setup_done.set(false);
            } else if initial_fetch || !matches!(st.state, SyncState::Offline) {
                set_is_setup_done.set(true);
            }
            let was_offline = matches!(status.get_untracked().state, SyncState::Offline);
            let next_is_offline = matches!(st.state, SyncState::Offline);
            let reconnected = !initial_fetch && was_offline && !next_is_offline;
            if reconnected {
                data_loader.details_loader.reset_requested();
            }
            data_loader.details_loader.sync_with_status(&st);
            set_status.set(st);
            if reconnected {
                data_loader.spawn_load();
            }
        }
        Err(err) => {
            leptos::logging::warn!("Failed to fetch sync state: {err}");
            if initial_fetch {
                set_is_setup_done.set(true);
            }
            set_status.update(|s| s.state = SyncState::Offline);
        }
    }
}

/// Switches between the setup wizard and the normal views.
///
/// The daemon reports a new vault as finished as soon as it exists, but the wizard must stay open until the
/// user has saved the recovery key, which is shown only once.
#[derive(Clone, Copy)]
struct SetupDoneSetter {
    done: WriteSignal<bool>,
    recovery_key_pending: RwSignal<bool>,
}

impl SetupDoneSetter {
    fn set(&self, done: bool) {
        if !(done && self.recovery_key_pending.get_untracked()) {
            self.done.set(done);
        }
    }
}

#[component]
pub fn App() -> impl IntoView {
    let (lang, set_lang) = create_signal(initial_language());
    let select_lang = move |language: Language| {
        set_lang.set(language);
        set_storage_item(
            "aksync_language",
            match language {
                Language::Turkish => "tr",
                Language::English => "en",
            },
        );
    };
    create_effect(move |_| {
        let current_lang = lang.get();
        let labels = tauri_bridge::TrayLabels {
            open_window: current_lang.tray_open_window().to_string(),
            hide_window: current_lang.tray_hide_window().to_string(),
            open_folder: current_lang.tray_open_folder().to_string(),
            sync_now: current_lang.tray_sync_now().to_string(),
            pause: current_lang.tray_pause().to_string(),
            resume: current_lang.tray_resume().to_string(),
            quit: current_lang.tray_quit().to_string(),
        };
        leptos::spawn_local(async move {
            if let Err(err) = tauri_bridge::set_tray_labels(labels).await {
                leptos::logging::warn!("Failed to update tray labels: {err}");
            }
        });
    });
    let (active_tab, set_active_tab) = create_signal(ActiveTab::SyncFolders);
    let (is_initialized, set_is_initialized) = create_signal(false);
    let (is_setup_done, set_setup_done_signal) = create_signal(false);
    let recovery_key_pending = create_rw_signal(false);
    let set_is_setup_done = SetupDoneSetter {
        done: set_setup_done_signal,
        recovery_key_pending,
    };

    // Appearance & Settings signals
    let (theme_mode, set_theme_mode) = create_signal(
        get_storage_item("aksync_theme_mode").unwrap_or_else(|| "system".to_string()),
    );
    let initial_scale = get_storage_item("aksync_ui_scale").unwrap_or_else(|| "100".to_string());
    let (ui_scale, set_ui_scale) = create_signal(initial_scale.clone());
    let (sys_theme_info, set_sys_theme_info) = create_signal(SystemThemeInfo {
        desktop_env: "Detecting...".to_string(),
        theme_name: "Detecting...".to_string(),
        is_dark: true,
        accent_color: "#3daee9".to_string(),
        window_bg: "#232629".to_string(),
        view_bg: "#1b1e20".to_string(),
        card_bg: "#31363b".to_string(),
        text_primary: "#eff0f1".to_string(),
        text_secondary: "#bdc3c7".to_string(),
        border_color: "rgba(255, 255, 255, 0.12)".to_string(),
        is_fallback: false,
    });
    let (custom_theme_enabled, set_custom_theme_enabled) =
        create_signal(get_storage_item("aksync_custom_theme_enabled").as_deref() == Some("true"));
    let (custom_window_bg, set_custom_window_bg) = create_signal(
        get_storage_item("aksync_custom_window_bg").unwrap_or_else(|| "#232629".to_string()),
    );
    let (custom_card_bg, set_custom_card_bg) = create_signal(
        get_storage_item("aksync_custom_card_bg").unwrap_or_else(|| "#31363b".to_string()),
    );
    let (custom_accent_color, set_custom_accent_color) = create_signal(
        get_storage_item("aksync_custom_accent_color").unwrap_or_else(|| "#3daee9".to_string()),
    );
    let (custom_text_color, set_custom_text_color) = create_signal(
        get_storage_item("aksync_custom_text_color").unwrap_or_else(|| "#eff0f1".to_string()),
    );

    let apply_ui_scale_to_dom = |scale_str: &str| {
        let (factor, font_size_px) = match scale_str {
            "90" => ("0.9", "13.5px"),
            "100" => ("1.0", "15px"),
            "110" => ("1.1", "16.5px"),
            "125" => ("1.25", "18.75px"),
            "150" => ("1.5", "22.5px"),
            _ => ("1.0", "15px"),
        };
        if let Some(win) = leptos::web_sys::window() {
            if let Some(doc) = win.document() {
                if let Some(root_el) = doc.document_element() {
                    let _ = root_el.set_attribute(
                        "style",
                        &format!("--ui-scale: {}; font-size: {};", factor, font_size_px),
                    );
                    if let Some(html_el) =
                        wasm_bindgen::JsCast::dyn_ref::<leptos::web_sys::HtmlElement>(&root_el)
                    {
                        let style = html_el.style();
                        let _ = style.set_property("--ui-scale", factor);
                        let _ = style.set_property("font-size", font_size_px);
                    }
                }
                if let Some(body_el) = doc.body() {
                    let style = body_el.style();
                    let _ = style.set_property("--ui-scale", factor);
                }
            }
        }
    };

    apply_ui_scale_to_dom(&initial_scale);

    create_effect(move |_| {
        let current = ui_scale.get();
        apply_ui_scale_to_dom(&current);
    });

    let select_ui_scale = move |scale: &'static str| {
        set_ui_scale.set(scale.to_string());
        set_storage_item("aksync_ui_scale", scale);
        apply_ui_scale_to_dom(scale);
    };

    // Keyboard shortcuts listener (Ctrl + / Ctrl - / Ctrl 0) with cleanup on unmount
    if let Some(win) = leptos::web_sys::window() {
        let cb = wasm_bindgen::closure::Closure::<dyn Fn(web_sys::KeyboardEvent)>::new(
            move |ev: web_sys::KeyboardEvent| {
                if ev.ctrl_key() || ev.meta_key() {
                    let key = ev.key();
                    let steps = ["90", "100", "110", "125", "150"];
                    let cur = ui_scale.get_untracked();
                    let idx = steps.iter().position(|&s| s == cur).unwrap_or(1);
                    if key == "+" || key == "=" {
                        ev.prevent_default();
                        let next_idx = (idx + 1).min(steps.len() - 1);
                        let next = steps[next_idx];
                        set_ui_scale.set(next.to_string());
                        set_storage_item("aksync_ui_scale", next);
                        apply_ui_scale_to_dom(next);
                    } else if key == "-" || key == "_" {
                        ev.prevent_default();
                        let next_idx = idx.saturating_sub(1);
                        let next = steps[next_idx];
                        set_ui_scale.set(next.to_string());
                        set_storage_item("aksync_ui_scale", next);
                        apply_ui_scale_to_dom(next);
                    } else if key == "0" {
                        ev.prevent_default();
                        set_ui_scale.set("100".to_string());
                        set_storage_item("aksync_ui_scale", "100");
                        apply_ui_scale_to_dom("100");
                    }
                }
            },
        );
        let _ = win.add_event_listener_with_callback(
            "keydown",
            wasm_bindgen::JsCast::unchecked_ref(cb.as_ref()),
        );
        on_cleanup(move || {
            let _ = win.remove_event_listener_with_callback(
                "keydown",
                wasm_bindgen::JsCast::unchecked_ref(cb.as_ref()),
            );
            drop(cb);
        });
    }

    // Setup wizard signals lifted here so re-renders never wipe inputs or focus
    let (password, set_password) = create_signal(String::new());
    let (confirm_password, set_confirm_password) = create_signal(String::new());

    let (status, set_status) = create_signal(DaemonStatusPayload {
        state: SyncState::Locked,
        rclone_pid: None,
        fuse_pid: None,
        raw_mount_path: String::new(),
        target_mount_path: String::new(),
        sync: None,
    });
    let (stats, set_stats) = create_signal(TransferStats {
        upload_speed: 0,
        download_speed: 0,
        storage_used: 0,
        storage_total: 0,
    });
    let (is_paused, set_is_paused) = create_signal(false);
    let (is_syncing_anim, set_is_syncing_anim) = create_signal(false);
    let (sync_folders, set_sync_folders) = create_signal(Vec::<SyncFolderInfo>::new());
    let (home_folders_error, set_home_folders_error) = create_signal(Option::<String>::None);
    let (custom_folders, set_custom_folders) = create_signal(Vec::<CustomSyncFolder>::new());
    let (custom_path_input, set_custom_path_input) = create_signal(String::new());
    let (custom_alias_input, set_custom_alias_input) = create_signal(String::new());
    let (custom_adding, set_custom_adding) = create_signal(false);
    let (custom_picking, set_custom_picking) = create_signal(false);
    let (custom_feedback_msg, set_custom_feedback_msg) =
        create_signal(Option::<(bool, String)>::None);
    let (sync_hidden_files, set_sync_hidden_files) = create_signal(false);
    let password_input_ref = create_node_ref::<html::Input>();

    // Cloud Storage Provider state & reconfiguration form
    let provider_form = ProviderFormState::new();
    let (active_provider_id, set_active_provider_id) = create_signal("drive".to_string());
    let (active_provider_display, set_active_provider_display) =
        create_signal("Google Drive".to_string());
    let (active_remote_name, set_active_remote_name) = create_signal("mycloud_drive".to_string());
    let (active_root_prefix, set_active_root_prefix) = create_signal(Option::<String>::None);
    let provider_saving = create_rw_signal(false);
    let provider_form_dirty = create_rw_signal(false);
    let provider_form_ref = create_node_ref::<html::Div>();
    let (provider_feedback_msg, set_provider_feedback_msg) =
        create_signal(Option::<(bool, String)>::None);

    // Trash lifecycle and mass-deletion protection settings
    let (trash_retention_days_input, set_trash_retention_days_input) =
        create_signal("30".to_string());
    let (trash_max_size_mb_input, set_trash_max_size_mb_input) = create_signal("5120".to_string());
    let (max_delete_threshold_input, set_max_delete_threshold_input) =
        create_signal("100".to_string());
    let trash_retention_ref = create_node_ref::<html::Input>();
    let trash_max_size_ref = create_node_ref::<html::Input>();
    let max_delete_ref = create_node_ref::<html::Input>();
    let safety_dirty = create_rw_signal((false, false, false));
    let (trash_stats, set_trash_stats) = create_signal(TrashStatsPayload::default());
    let (trash_loading, set_trash_loading) = create_signal(false);
    let (trash_emptying, set_trash_emptying) = create_signal(false);
    let (safety_saving, set_safety_saving) = create_signal(false);
    let (safety_feedback_msg, set_safety_feedback_msg) =
        create_signal(Option::<(bool, String)>::None);

    // Network bandwidth limits and metered-connection protection
    let (upload_limit_input, set_upload_limit_input) = create_signal("0".to_string());
    let (download_limit_input, set_download_limit_input) = create_signal("0".to_string());
    let (pause_on_metered, set_pause_on_metered) = create_signal(false);
    let (is_currently_metered, set_is_currently_metered) = create_signal(false);
    let upload_limit_ref = create_node_ref::<html::Input>();
    let download_limit_ref = create_node_ref::<html::Input>();
    let network_dirty = create_rw_signal((false, false, false));
    let (network_saving, set_network_saving) = create_signal(false);
    let (network_feedback_msg, set_network_feedback_msg) =
        create_signal(Option::<(bool, String)>::None);

    // About AkSync & manual GitHub update check signals
    let (about_info, set_about_info) = create_signal(Option::<AboutInfoPayload>::None);
    let (update_checking, set_update_checking) = create_signal(false);
    let (update_result, set_update_result) =
        create_signal(Option::<Result<UpdateCheckPayload, String>>::None);

    // Sync Activity changelog signals (on-demand only, zero background polling)
    let (activity_entries, set_activity_entries) = create_signal(Vec::<SyncActivityEntry>::new());
    let (activity_filter, set_activity_filter) = create_signal(ActivityFilter::All);
    let (activity_loading, set_activity_loading) = create_signal(false);
    let (activity_clearing, set_activity_clearing) = create_signal(false);
    let (activity_feedback_msg, set_activity_feedback_msg) =
        create_signal(Option::<(bool, String)>::None);

    // Sync details (problem and skipped item lists loaded on change or expand)
    let sync_details = create_rw_signal(SyncDetailsPayload::default());
    let sync_details_loaded_key = create_rw_signal(Option::<(u64, u64)>::None);
    let sync_details_requested_key = create_rw_signal(Option::<(u64, u64)>::None);
    let sync_details_last_fetch_ms = create_rw_signal(0.0_f64);
    let sync_details_loading = create_rw_signal(false);
    let skipped_expanded = create_rw_signal(false);
    let details_loader = SyncDetailsLoader {
        details: sync_details,
        loaded_key: sync_details_loaded_key,
        requested_key: sync_details_requested_key,
        last_fetch_ms: sync_details_last_fetch_ms,
        loading: sync_details_loading,
        skipped_expanded,
        active_tab,
    };
    let status_dot_class = create_memo(move |_| status_dot_and_label(&status.get(), lang.get()).0);
    let status_label_text = create_memo(move |_| status_dot_and_label(&status.get(), lang.get()).1);
    let issue_counts = create_memo(move |_| {
        status
            .get()
            .sync
            .map(|s| (s.problems, s.skipped))
            .unwrap_or((0, 0))
    });
    let problem_items = create_memo(move |_| sync_details.get().problems);
    let skipped_items = create_memo(move |_| sync_details.get().skipped);

    let data_loader = DaemonDataLoader {
        set_sync_folders,
        set_custom_folders,
        set_sync_hidden_files,
        set_active_provider_id,
        set_active_provider_display,
        set_active_remote_name,
        set_active_root_prefix,
        provider_form,
        provider_saving,
        provider_form_dirty,
        provider_form_ref,
        set_trash_retention_days_input,
        set_trash_max_size_mb_input,
        set_max_delete_threshold_input,
        trash_retention_ref,
        trash_max_size_ref,
        max_delete_ref,
        safety_dirty,
        set_upload_limit_input,
        set_download_limit_input,
        set_pause_on_metered,
        set_is_currently_metered,
        upload_limit_ref,
        download_limit_ref,
        network_dirty,
        set_about_info,
        details_loader,
    };

    // Single unified initialization and adaptive polling sequence
    create_effect(move |_| {
        leptos::spawn_local(async move {
            // Step 0: Query system theme & accent color from Linux desktop
            fetch_and_apply_theme(sys_theme_info, set_sys_theme_info).await;

            // Step 1: Initial atomic fetch
            fetch_and_apply_status(
                is_paused,
                set_is_paused,
                set_is_setup_done,
                status,
                set_status,
                data_loader,
                true,
            )
            .await;

            let tr = tauri_bridge::get_transfer_stats().await;
            set_stats.set(tr);

            data_loader.load_all().await;

            // Mark ready: exact single transition directly to the designated screen
            set_is_initialized.set(true);

            // Step 2: Adaptive background polling (skips IPC when hidden in tray)
            loop {
                let hidden = is_document_hidden();
                gloo_timers::future::TimeoutFuture::new(if hidden { 2500 } else { 1000 }).await;
                if is_document_hidden() {
                    continue;
                }

                fetch_and_apply_status(
                    is_paused,
                    set_is_paused,
                    set_is_setup_done,
                    status,
                    set_status,
                    data_loader,
                    false,
                )
                .await;

                let tr = tauri_bridge::get_transfer_stats().await;
                set_stats.set(tr);
            }
        });
    });

    // Window focus and visibility listeners to refresh theme and daemon status immediately
    if let Some(win) = leptos::web_sys::window() {
        let focus_cb = wasm_bindgen::closure::Closure::<dyn Fn()>::new(move || {
            leptos::spawn_local(async move {
                fetch_and_apply_theme(sys_theme_info, set_sys_theme_info).await;
                fetch_and_apply_status(
                    is_paused,
                    set_is_paused,
                    set_is_setup_done,
                    status,
                    set_status,
                    data_loader,
                    false,
                )
                .await;
                let tr = tauri_bridge::get_transfer_stats().await;
                set_stats.set(tr);
            });
        });
        let _ = win.add_event_listener_with_callback(
            "focus",
            wasm_bindgen::JsCast::unchecked_ref(focus_cb.as_ref()),
        );
        on_cleanup(move || {
            let _ = win.remove_event_listener_with_callback(
                "focus",
                wasm_bindgen::JsCast::unchecked_ref(focus_cb.as_ref()),
            );
            drop(focus_cb);
        });
    }

    if let Some(doc) = leptos::web_sys::window().and_then(|w| w.document()) {
        let vis_cb = wasm_bindgen::closure::Closure::<dyn Fn()>::new(move || {
            if !is_document_hidden() {
                leptos::spawn_local(async move {
                    fetch_and_apply_theme(sys_theme_info, set_sys_theme_info).await;
                    fetch_and_apply_status(
                        is_paused,
                        set_is_paused,
                        set_is_setup_done,
                        status,
                        set_status,
                        data_loader,
                        false,
                    )
                    .await;
                    let tr = tauri_bridge::get_transfer_stats().await;
                    set_stats.set(tr);
                });
            }
        });
        let _ = doc.add_event_listener_with_callback(
            "visibilitychange",
            wasm_bindgen::JsCast::unchecked_ref(vis_cb.as_ref()),
        );
        on_cleanup(move || {
            let _ = doc.remove_event_listener_with_callback(
                "visibilitychange",
                wasm_bindgen::JsCast::unchecked_ref(vis_cb.as_ref()),
            );
            drop(vis_cb);
        });
    }

    // A memo, because the status is set every second and would move the focus back each time
    let is_locked_view =
        create_memo(move |_| is_initialized.get() && status.get().state == SyncState::Locked);
    create_effect(move |_| {
        if is_locked_view.get() {
            if let Some(el) = password_input_ref.get() {
                let _ = el.focus();
            }
        }
    });

    let on_toggle_pause = move |_| {
        let next = !is_paused.get_untracked();
        set_is_paused.set(next);
        set_status.update(|s| {
            s.state = if next {
                SyncState::Paused
            } else {
                SyncState::Idle
            };
        });
        leptos::spawn_local(async move {
            if let Err(err) = tauri_bridge::toggle_pause(next).await {
                leptos::logging::warn!("Failed to toggle pause: {err}");
            }
            fetch_and_apply_status(
                is_paused,
                set_is_paused,
                set_is_setup_done,
                status,
                set_status,
                data_loader,
                false,
            )
            .await;
        });
    };

    let refresh_activity_on_demand = move || {
        set_activity_loading.set(true);
        set_activity_feedback_msg.set(None);
        leptos::spawn_local(async move {
            match tauri_bridge::get_sync_activity().await {
                Ok(entries) => set_activity_entries.set(entries),
                Err(err) => {
                    let translated = lang.get_untracked().translate_error(&err);
                    set_activity_feedback_msg.set(Some((true, translated)));
                }
            }
            set_activity_loading.set(false);
        });
    };

    let on_clear_activity = move |_| {
        set_activity_clearing.set(true);
        set_activity_feedback_msg.set(None);
        leptos::spawn_local(async move {
            match tauri_bridge::clear_sync_activity().await {
                Ok(_) => {
                    set_activity_entries.set(Vec::new());
                    set_activity_feedback_msg.set(Some((
                        false,
                        lang.get_untracked().activity_cleared_msg().to_string(),
                    )));
                }
                Err(err) => {
                    let translated = lang.get_untracked().translate_error(&err);
                    set_activity_feedback_msg.set(Some((true, translated)));
                }
            }
            set_activity_clearing.set(false);
        });
    };

    let on_sync_now = move |_| {
        set_status.update(|s| {
            s.state = SyncState::Syncing;
        });
        set_is_syncing_anim.set(true);
        leptos::spawn_local(async move {
            if let Err(err) = tauri_bridge::trigger_sync().await {
                leptos::logging::warn!("Failed to trigger sync: {err}");
            }
            fetch_and_apply_status(
                is_paused,
                set_is_paused,
                set_is_setup_done,
                status,
                set_status,
                data_loader,
                false,
            )
            .await;
            let fresh_stats = tauri_bridge::get_transfer_stats().await;
            set_stats.set(fresh_stats);
            if active_tab.get_untracked() == ActiveTab::Activity {
                refresh_activity_on_demand();
            }
            gloo_timers::future::TimeoutFuture::new(1000).await;
            set_is_syncing_anim.set(false);
        });
    };

    let on_open_folder = move |_| {
        leptos::spawn_local(async move {
            if let Err(err) = tauri_bridge::open_cloud_folder().await {
                leptos::logging::warn!("Failed to open cloud folder: {err}");
            }
        });
    };

    let on_toggle_folder = move |rel_path: String| {
        set_sync_folders.update(|folders| {
            for f in folders.iter_mut() {
                if f.rel_path == rel_path {
                    f.selected = !f.selected;
                }
            }
        });

        let selected: Vec<String> = sync_folders
            .get_untracked()
            .into_iter()
            .filter(|f| f.selected)
            .map(|f| f.rel_path)
            .collect();

        leptos::spawn_local(async move {
            match tauri_bridge::set_sync_folders(selected).await {
                Ok(_) => set_home_folders_error.set(None),
                Err(err) => {
                    // Show what is really configured instead of the rejected choice
                    set_home_folders_error.set(Some(lang.get_untracked().translate_error(&err)));
                    if let Ok(flds) = tauri_bridge::get_sync_folders().await {
                        set_sync_folders.set(flds);
                    }
                }
            }
        });
    };

    let on_browse_custom_folder = move |_| {
        set_custom_picking.set(true);
        set_custom_feedback_msg.set(None);
        leptos::spawn_local(async move {
            match tauri_bridge::pick_local_folder().await {
                Ok(Some(path)) => {
                    set_custom_path_input.set(path);
                }
                Ok(None) => {}
                Err(e) => {
                    let translated = lang.get_untracked().translate_error(&e);
                    set_custom_feedback_msg.set(Some((true, translated)));
                }
            }
            set_custom_picking.set(false);
        });
    };

    let on_add_custom_folder = move || {
        let local_path = custom_path_input.get_untracked();
        if local_path.trim().is_empty() {
            return;
        }
        let alias = custom_alias_input.get_untracked();
        set_custom_adding.set(true);
        set_custom_feedback_msg.set(None);
        leptos::spawn_local(async move {
            match tauri_bridge::add_custom_sync_folder(alias, local_path).await {
                Ok(updated) => {
                    set_custom_folders.set(updated);
                    set_custom_path_input.set(String::new());
                    set_custom_alias_input.set(String::new());
                    set_custom_feedback_msg.set(Some((
                        false,
                        lang.get_untracked().custom_folders_added_msg().to_string(),
                    )));
                }
                Err(e) => {
                    let translated = lang.get_untracked().translate_error(&e);
                    set_custom_feedback_msg.set(Some((true, translated)));
                }
            }
            set_custom_adding.set(false);
        });
    };

    let on_toggle_custom_folder = move |alias: String, next_enabled: bool| {
        set_custom_folders.update(|list| {
            for item in list.iter_mut() {
                if item.alias == alias {
                    item.enabled = next_enabled;
                }
            }
        });
        set_custom_feedback_msg.set(None);
        leptos::spawn_local(async move {
            match tauri_bridge::toggle_custom_sync_folder(alias, next_enabled).await {
                Ok(updated) => {
                    set_custom_folders.set(updated);
                }
                Err(e) => {
                    let translated = lang.get_untracked().translate_error(&e);
                    set_custom_feedback_msg.set(Some((true, translated)));
                    if let Ok(fresh) = tauri_bridge::get_custom_sync_folders().await {
                        set_custom_folders.set(fresh);
                    }
                }
            }
        });
    };

    let on_remove_custom_folder = move |alias: String| {
        set_custom_feedback_msg.set(None);
        leptos::spawn_local(async move {
            match tauri_bridge::remove_custom_sync_folder(alias).await {
                Ok(updated) => {
                    set_custom_folders.set(updated);
                    set_custom_feedback_msg.set(Some((
                        false,
                        lang.get_untracked()
                            .custom_folders_removed_msg()
                            .to_string(),
                    )));
                }
                Err(e) => {
                    let translated = lang.get_untracked().translate_error(&e);
                    set_custom_feedback_msg.set(Some((true, translated)));
                }
            }
        });
    };

    let on_set_upload_only = move |scope: &'static str, folder: String, upload_only: bool| {
        let mut previous = !upload_only;
        if scope == "home" {
            set_sync_folders.update(|folders| {
                for f in folders.iter_mut() {
                    if f.rel_path == folder {
                        previous = f.upload_only;
                        f.upload_only = upload_only;
                    }
                }
            });
            set_home_folders_error.set(None);
        } else {
            set_custom_folders.update(|list| {
                for item in list.iter_mut() {
                    if item.alias == folder {
                        previous = item.upload_only;
                        item.upload_only = upload_only;
                    }
                }
            });
            set_custom_feedback_msg.set(None);
        }

        leptos::spawn_local(async move {
            let folder_for_reload = folder.clone();
            match tauri_bridge::set_upload_only(scope.to_string(), folder, upload_only).await {
                Ok(_) => {
                    if scope == "home" {
                        if let Ok(flds) = tauri_bridge::get_sync_folders().await {
                            set_sync_folders.set(flds);
                        }
                    } else if let Ok(fresh) = tauri_bridge::get_custom_sync_folders().await {
                        set_custom_folders.set(fresh);
                    }
                }
                Err(err) => {
                    let translated = lang.get_untracked().translate_error(&err);
                    if scope == "home" {
                        set_home_folders_error.set(Some(translated));
                        match tauri_bridge::get_sync_folders().await {
                            Ok(flds) => set_sync_folders.set(flds),
                            Err(_) => set_sync_folders.update(|folders| {
                                for f in folders.iter_mut() {
                                    if f.rel_path == folder_for_reload {
                                        f.upload_only = previous;
                                    }
                                }
                            }),
                        }
                    } else {
                        set_custom_feedback_msg.set(Some((true, translated)));
                        match tauri_bridge::get_custom_sync_folders().await {
                            Ok(fresh) => set_custom_folders.set(fresh),
                            Err(_) => set_custom_folders.update(|list| {
                                for item in list.iter_mut() {
                                    if item.alias == folder_for_reload {
                                        item.upload_only = previous;
                                    }
                                }
                            }),
                        }
                    }
                }
            }
        });
    };

    let on_toggle_sync_hidden_files = move || {
        let next = !sync_hidden_files.get_untracked();
        set_sync_hidden_files.set(next);
        leptos::spawn_local(async move {
            if let Err(err) = tauri_bridge::set_sync_hidden_files(next).await {
                set_sync_hidden_files.set(!next);
                set_home_folders_error.set(Some(lang.get_untracked().translate_error(&err)));
            }
        });
    };

    let on_save_cloud_provider = move |_| {
        let sel_prov = provider_form.selected_provider.get_untracked();
        let cur_prov = active_provider_id.get_untracked();
        let cur_remote = active_remote_name.get_untracked();
        let cur_prefix = active_root_prefix.get_untracked();

        let remote_override = if sel_prov == cur_prov {
            Some(cur_remote.clone())
        } else {
            None
        };
        let req = provider_form.build_request(remote_override);
        let is_switching_remote = sel_prov != cur_prov
            || (sel_prov == "existing" && req.remote_name.as_deref() != Some(cur_remote.as_str()))
            || non_empty_opt(&provider_form.root_prefix.get_untracked()) != cur_prefix;

        provider_saving.set(true);
        set_provider_feedback_msg.set(None);
        leptos::spawn_local(async move {
            match tauri_bridge::configure_cloud_provider(req).await {
                Ok(_) => {
                    provider_form.scrub_secrets();
                    provider_form_dirty.set(false);
                    if let Ok(prov_st) = tauri_bridge::get_cloud_provider_status().await {
                        set_active_provider_id.set(prov_st.provider.clone());
                        set_active_provider_display.set(prov_st.provider_display_name.clone());
                        set_active_remote_name.set(prov_st.remote_name.clone());
                        set_active_root_prefix.set(prov_st.root_prefix.clone());
                        provider_form.apply_status(&prov_st);
                    }
                    provider_saving.set(false);
                    let ok_msg = if is_switching_remote {
                        lang.get_untracked()
                            .settings_provider_switched_locked_msg()
                            .to_string()
                    } else {
                        lang.get_untracked()
                            .settings_provider_saved_msg()
                            .to_string()
                    };
                    set_provider_feedback_msg.set(Some((false, ok_msg)));
                    fetch_and_apply_status(
                        is_paused,
                        set_is_paused,
                        set_is_setup_done,
                        status,
                        set_status,
                        data_loader,
                        false,
                    )
                    .await;
                }
                Err(e) => {
                    provider_saving.set(false);
                    let translated = lang.get_untracked().translate_error(&e);
                    set_provider_feedback_msg.set(Some((true, translated)));
                }
            }
        });
    };

    let refresh_trash_stats_on_demand = move || {
        set_trash_loading.set(true);
        leptos::spawn_local(async move {
            match tauri_bridge::get_trash_stats().await {
                Ok(stats_val) => set_trash_stats.set(stats_val),
                Err(err) => {
                    leptos::logging::warn!("Failed to fetch trash stats: {err}");
                }
            }
            set_trash_loading.set(false);
        });
    };

    // Emptying the Trash cannot be undone, so the button asks for a second click
    let (trash_confirming, set_trash_confirming) = create_signal(false);
    let on_empty_trash = move |_| {
        if !trash_confirming.get_untracked() {
            set_trash_confirming.set(true);
            leptos::spawn_local(async move {
                gloo_timers::future::TimeoutFuture::new(5000).await;
                set_trash_confirming.set(false);
            });
            return;
        }
        set_trash_confirming.set(false);
        set_trash_emptying.set(true);
        set_safety_feedback_msg.set(None);
        leptos::spawn_local(async move {
            match tauri_bridge::empty_trash().await {
                Ok(stats_val) => {
                    set_trash_stats.set(stats_val);
                    set_safety_feedback_msg.set(Some((
                        false,
                        lang.get_untracked()
                            .settings_trash_emptied_msg()
                            .to_string(),
                    )));
                }
                Err(e) => {
                    let translated = lang.get_untracked().translate_error(&e);
                    set_safety_feedback_msg.set(Some((true, translated)));
                }
            }
            set_trash_emptying.set(false);
        });
    };

    let on_save_safety_settings = move |_| {
        let retention_parsed = trash_retention_days_input
            .get_untracked()
            .trim()
            .parse::<u32>();
        let max_size_parsed = trash_max_size_mb_input
            .get_untracked()
            .trim()
            .parse::<u64>();
        let max_delete_parsed = max_delete_threshold_input
            .get_untracked()
            .trim()
            .parse::<u32>();

        let (retention_days, max_size_mb, max_delete_threshold) =
            match (retention_parsed, max_size_parsed, max_delete_parsed) {
                (Ok(r), Ok(s), Ok(m)) if r <= 3650 && s <= 1_048_576 && m <= 1_000_000 => (r, s, m),
                _ => {
                    set_safety_feedback_msg.set(Some((
                        true,
                        lang.get_untracked()
                            .settings_invalid_number_msg()
                            .to_string(),
                    )));
                    return;
                }
            };

        set_safety_saving.set(true);
        set_safety_feedback_msg.set(None);
        leptos::spawn_local(async move {
            match tauri_bridge::set_storage_safety_settings(
                retention_days,
                max_size_mb,
                max_delete_threshold,
            )
            .await
            {
                Ok(_) => {
                    let cur_ret = trash_retention_days_input
                        .get_untracked()
                        .trim()
                        .parse::<u32>()
                        .ok();
                    let cur_max = trash_max_size_mb_input
                        .get_untracked()
                        .trim()
                        .parse::<u64>()
                        .ok();
                    let cur_del = max_delete_threshold_input
                        .get_untracked()
                        .trim()
                        .parse::<u32>()
                        .ok();
                    safety_dirty.update(|(r_dirty, s_dirty, d_dirty)| {
                        if cur_ret == Some(retention_days) {
                            *r_dirty = false;
                        }
                        if cur_max == Some(max_size_mb) {
                            *s_dirty = false;
                        }
                        if cur_del == Some(max_delete_threshold) {
                            *d_dirty = false;
                        }
                    });
                    set_safety_feedback_msg.set(Some((
                        false,
                        lang.get_untracked().settings_safety_saved_msg().to_string(),
                    )));
                    fetch_and_apply_status(
                        is_paused,
                        set_is_paused,
                        set_is_setup_done,
                        status,
                        set_status,
                        data_loader,
                        false,
                    )
                    .await;
                    if let Ok(stats_val) = tauri_bridge::get_trash_stats().await {
                        set_trash_stats.set(stats_val);
                    }
                }
                Err(e) => {
                    let translated = lang.get_untracked().translate_error(&e);
                    set_safety_feedback_msg.set(Some((true, translated)));
                }
            }
            set_safety_saving.set(false);
        });
    };

    let on_save_network_settings = move |_| {
        let up_parsed = upload_limit_input.get_untracked().trim().parse::<u64>();
        let down_parsed = download_limit_input.get_untracked().trim().parse::<u64>();
        let (upload_kbps, download_kbps) = match (up_parsed, down_parsed) {
            (Ok(u), Ok(d)) if u <= 10_485_760 && d <= 10_485_760 => (u, d),
            _ => {
                set_network_feedback_msg.set(Some((
                    true,
                    lang.get_untracked()
                        .settings_invalid_number_msg()
                        .to_string(),
                )));
                return;
            }
        };
        let metered_toggle = pause_on_metered.get_untracked();
        set_network_saving.set(true);
        set_network_feedback_msg.set(None);
        leptos::spawn_local(async move {
            match tauri_bridge::set_network_settings(upload_kbps, download_kbps, metered_toggle)
                .await
            {
                Ok(_) => {
                    let cur_up = upload_limit_input
                        .get_untracked()
                        .trim()
                        .parse::<u64>()
                        .ok();
                    let cur_down = download_limit_input
                        .get_untracked()
                        .trim()
                        .parse::<u64>()
                        .ok();
                    let cur_metered = pause_on_metered.get_untracked();
                    network_dirty.update(|(u_dirty, d_dirty, m_dirty)| {
                        if cur_up == Some(upload_kbps) {
                            *u_dirty = false;
                        }
                        if cur_down == Some(download_kbps) {
                            *d_dirty = false;
                        }
                        if cur_metered == metered_toggle {
                            *m_dirty = false;
                        }
                    });
                    set_network_feedback_msg.set(Some((
                        false,
                        lang.get_untracked()
                            .settings_network_saved_msg()
                            .to_string(),
                    )));
                }
                Err(e) => {
                    let translated = lang.get_untracked().translate_error(&e);
                    set_network_feedback_msg.set(Some((true, translated)));
                }
            }
            set_network_saving.set(false);
        });
    };

    let on_check_updates = move |_| {
        set_update_checking.set(true);
        set_update_result.set(None);
        leptos::spawn_local(async move {
            let res = tauri_bridge::check_for_updates().await;
            set_update_result.set(Some(res));
            set_update_checking.set(false);
        });
    };

    let on_open_external = move |url: String| {
        leptos::spawn_local(async move {
            if let Err(err) = tauri_bridge::open_external_url(url).await {
                leptos::logging::warn!("Failed to open external URL: {err}");
            }
        });
    };

    let on_setup_finished = move || {
        set_is_setup_done.set(true);
        leptos::spawn_local(async move {
            fetch_and_apply_status(
                is_paused,
                set_is_paused,
                set_is_setup_done,
                status,
                set_status,
                data_loader,
                false,
            )
            .await;
            data_loader.load_all().await;
        });
    };

    let (unlock_password, set_unlock_password) = create_signal(String::new());
    let (unlock_loading, set_unlock_loading) = create_signal(false);
    let (unlock_error, set_unlock_error) = create_signal(Option::<String>::None);

    let on_unlock_vault = move || {
        let pw = unlock_password.get_untracked();
        if pw.is_empty() {
            return;
        }
        set_unlock_loading.set(true);
        set_unlock_error.set(None);
        leptos::spawn_local(async move {
            match tauri_bridge::unlock_vault(pw).await {
                Ok(_) => {
                    set_unlock_loading.set(false);
                    set_unlock_password.set(String::new());
                    set_status.update(|s| s.state = SyncState::Connecting);
                    fetch_and_apply_status(
                        is_paused,
                        set_is_paused,
                        set_is_setup_done,
                        status,
                        set_status,
                        data_loader,
                        false,
                    )
                    .await;
                }
                Err(err) => {
                    set_unlock_loading.set(false);
                    set_unlock_error.set(Some(err));
                }
            }
        });
    };

    let (recovery_mode, set_recovery_mode) = create_signal(false);
    let (recovery_key_input, set_recovery_key_input) = create_signal(String::new());
    let (recovery_new_pw, set_recovery_new_pw) = create_signal(String::new());
    let (recovery_loading, set_recovery_loading) = create_signal(false);
    let (recovery_error, set_recovery_error) = create_signal(Option::<String>::None);

    let on_recover_vault = move || {
        let rk = recovery_key_input.get_untracked();
        let np = recovery_new_pw.get_untracked();
        if rk.is_empty() || np.is_empty() {
            return;
        }
        if np.len() < 8 {
            set_recovery_error.set(Some(lang.get_untracked().wizard_pw_short().to_string()));
            return;
        }
        set_recovery_loading.set(true);
        set_recovery_error.set(None);
        leptos::spawn_local(async move {
            match tauri_bridge::recover_vault(rk, np).await {
                Ok(_) => {
                    set_recovery_loading.set(false);
                    set_recovery_key_input.set(String::new());
                    set_recovery_new_pw.set(String::new());
                    set_recovery_mode.set(false);
                    set_status.update(|s| s.state = SyncState::Connecting);
                    fetch_and_apply_status(
                        is_paused,
                        set_is_paused,
                        set_is_setup_done,
                        status,
                        set_status,
                        data_loader,
                        false,
                    )
                    .await;
                }
                Err(err) => {
                    set_recovery_loading.set(false);
                    set_recovery_error.set(Some(err));
                }
            }
        });
    };

    let on_lock_vault = move |_| {
        set_status.update(|s| s.state = SyncState::Locked);
        leptos::spawn_local(async move {
            if let Err(err) = tauri_bridge::lock_vault().await {
                leptos::logging::warn!("Failed to lock vault: {err}");
            }
            fetch_and_apply_status(
                is_paused,
                set_is_paused,
                set_is_setup_done,
                status,
                set_status,
                data_loader,
                false,
            )
            .await;
        });
    };

    let (change_current_pw, set_change_current_pw) = create_signal(String::new());
    let (change_new_pw, set_change_new_pw) = create_signal(String::new());
    let (change_confirm_pw, set_change_confirm_pw) = create_signal(String::new());
    let (change_pw_saving, set_change_pw_saving) = create_signal(false);
    let (change_pw_feedback_msg, set_change_pw_feedback_msg) =
        create_signal(Option::<(bool, String)>::None);

    let on_change_passphrase = move || {
        let cur_pw = change_current_pw.get_untracked();
        let new_pw = change_new_pw.get_untracked();
        let confirm_pw = change_confirm_pw.get_untracked();
        if cur_pw.is_empty() || new_pw.is_empty() || confirm_pw.is_empty() {
            return;
        }
        if new_pw.len() < 8 {
            set_change_pw_feedback_msg.set(Some((
                true,
                lang.get_untracked().wizard_pw_short().to_string(),
            )));
            return;
        }
        if new_pw != confirm_pw {
            set_change_pw_feedback_msg.set(Some((
                true,
                lang.get_untracked().wizard_pw_mismatch().to_string(),
            )));
            return;
        }
        set_change_pw_saving.set(true);
        set_change_pw_feedback_msg.set(None);
        leptos::spawn_local(async move {
            match tauri_bridge::change_passphrase(cur_pw, new_pw).await {
                Ok(_) => {
                    set_change_pw_saving.set(false);
                    set_change_current_pw.set(String::new());
                    set_change_new_pw.set(String::new());
                    set_change_confirm_pw.set(String::new());
                    set_change_pw_feedback_msg.set(Some((
                        false,
                        lang.get_untracked().settings_pw_changed_msg().to_string(),
                    )));
                }
                Err(e) => {
                    set_change_pw_saving.set(false);
                    let translated = lang.get_untracked().translate_error(&e);
                    set_change_pw_feedback_msg.set(Some((true, translated)));
                }
            }
        });
    };

    let select_theme_mode = move |mode: &'static str| {
        set_theme_mode.set(mode.to_string());
        set_storage_item("aksync_theme_mode", mode);
    };

    let toggle_custom_theme = move |enabled: bool| {
        set_custom_theme_enabled.set(enabled);
        set_storage_item(
            "aksync_custom_theme_enabled",
            if enabled { "true" } else { "false" },
        );
        if enabled && get_storage_item("aksync_custom_window_bg").is_none() {
            let info = sys_theme_info.get_untracked();
            set_custom_window_bg.set(info.window_bg.clone());
            set_storage_item("aksync_custom_window_bg", &info.window_bg);
            set_custom_card_bg.set(info.card_bg.clone());
            set_storage_item("aksync_custom_card_bg", &info.card_bg);
            set_custom_accent_color.set(info.accent_color.clone());
            set_storage_item("aksync_custom_accent_color", &info.accent_color);
            set_custom_text_color.set(info.text_primary.clone());
            set_storage_item("aksync_custom_text_color", &info.text_primary);
        }
    };

    let reset_to_system_colors = move |_| {
        let info = sys_theme_info.get_untracked();
        set_custom_window_bg.set(info.window_bg.clone());
        set_storage_item("aksync_custom_window_bg", &info.window_bg);
        set_custom_card_bg.set(info.card_bg.clone());
        set_storage_item("aksync_custom_card_bg", &info.card_bg);
        set_custom_accent_color.set(info.accent_color.clone());
        set_storage_item("aksync_custom_accent_color", &info.accent_color);
        set_custom_text_color.set(info.text_primary.clone());
        set_storage_item("aksync_custom_text_color", &info.text_primary);
    };

    view! {
        <div
            class=move || {
                let de_class = if sys_theme_info.get().desktop_env.to_uppercase().contains("KDE") {
                    "de-kde"
                } else {
                    "de-gnome"
                };

                let theme_class = if custom_theme_enabled.get() {
                    if is_color_dark(&custom_window_bg.get()) { "theme-dark" } else { "theme-light" }
                } else {
                    match theme_mode.get().as_str() {
                        "dark" => "theme-dark",
                        "light" => "theme-light",
                        _ => if sys_theme_info.get().is_dark { "theme-dark" } else { "theme-light" }
                    }
                };

                format!("app-root {} {}", theme_class, de_class)
            }
            style=move || {
                let info = sys_theme_info.get();
                let is_custom = custom_theme_enabled.get();

                let (w_bg, v_bg, c_bg, acc, text_p, text_s, border) = if is_custom {
                    let w = custom_window_bg.get();
                    let c = custom_card_bg.get();
                    let acc = custom_accent_color.get();
                    let tp = custom_text_color.get();
                    let dark = is_color_dark(&w);
                    let ts = if dark { "rgba(255, 255, 255, 0.7)".to_string() } else { "rgba(0, 0, 0, 0.65)".to_string() };
                    let brd = if dark { "rgba(255, 255, 255, 0.12)".to_string() } else { "rgba(0, 0, 0, 0.12)".to_string() };
                    (w.clone(), w.clone(), c, acc, tp, ts, brd)
                } else {
                    let effective_dark = match theme_mode.get().as_str() {
                        "dark" => true,
                        "light" => false,
                        _ => info.is_dark,
                    };

                    let (w_bg, v_bg, c_bg, text_p, text_s, border) = if theme_mode.get() == "system" || effective_dark == info.is_dark {
                        (info.window_bg, info.view_bg, info.card_bg, info.text_primary, info.text_secondary, info.border_color)
                    } else if effective_dark {
                        ("#232629".to_string(), "#1b1e20".to_string(), "#31363b".to_string(), "#eff0f1".to_string(), "#bdc3c7".to_string(), "rgba(255, 255, 255, 0.12)".to_string())
                    } else {
                        ("#eff0f1".to_string(), "#fcfcfc".to_string(), "#ffffff".to_string(), "#232629".to_string(), "#6e747b".to_string(), "rgba(0, 0, 0, 0.12)".to_string())
                    };
                    (w_bg, v_bg, c_bg, info.accent_color, text_p, text_s, border)
                };

                let factor = match ui_scale.get().as_str() {
                    "90" => "0.9",
                    "100" => "1.0",
                    "110" => "1.1",
                    "125" => "1.25",
                    "150" => "1.5",
                    _ => "1.0",
                };

                format!(
                    "--ui-scale: {}; --window-bg: {}; --view-bg: {}; --card-bg: {}; --accent-color: {}; --text-primary: {}; --text-secondary: {}; --card-border: {}; background: {}; color: {};",
                    factor, w_bg, v_bg, c_bg, acc, text_p, text_s, border, w_bg, text_p
                )
            }
        >
            // State A: SetupRequired / First-Time Setup (centered full-window setup view)
            <div
                class="centered-view-wrapper"
                style=move || if is_initialized.get() && !is_setup_done.get() {
                    "display: flex;"
                } else {
                    "display: none;"
                }
            >
                <SetupWizard
                    lang=lang
                    recovery_key_pending=recovery_key_pending
                    password=password
                    set_password=set_password
                    confirm_password=confirm_password
                    set_confirm_password=set_confirm_password
                    on_setup_finished=on_setup_finished
                />
            </div>

            // State B: SyncState::Locked / Vault Locked (centered full-window unlock view)
            <div
                class="centered-view-wrapper"
                style=move || if is_initialized.get() && is_setup_done.get() && matches!(status.get().state, SyncState::Locked) {
                    "display: flex;"
                } else {
                    "display: none;"
                }
            >
                <div class="unlock-card">
                    <div class="unlock-icon">
                        <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                            <rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>
                        </svg>
                    </div>
                    <h2 style="font-size: 1.15rem; font-weight: 700; color: var(--text-primary); margin-bottom: 0.35rem;">
                        {move || lang.get().vault_locked_title()}
                    </h2>
                    <p style="color: var(--text-secondary); font-size: 0.8rem; margin-bottom: 1.25rem; line-height: 1.45;">
                        {move || lang.get().vault_locked_subtitle()}
                    </p>

                    {move || if recovery_mode.get() {
                        view! {
                            <>
                                <div style="display: flex; flex-direction: column; gap: 0.75rem; margin-bottom: 1rem;">
                                    <input
                                        type="text"
                                        class="wizard-input"
                                        style="font-family: monospace; font-size: 0.82rem;"
                                        placeholder=move || lang.get().recovery_key_placeholder()
                                        prop:value=recovery_key_input
                                        on:input=move |ev| set_recovery_key_input.set(event_target_value(&ev))
                                    />
                                    <input
                                        type="password"
                                        class="wizard-input"
                                        placeholder=move || lang.get().new_password_placeholder()
                                        prop:value=recovery_new_pw
                                        on:input=move |ev| set_recovery_new_pw.set(event_target_value(&ev))
                                        on:keydown=move |ev: web_sys::KeyboardEvent| {
                                            if ev.key() == "Enter" {
                                                on_recover_vault();
                                            }
                                        }
                                    />
                                </div>

                                {move || recovery_error.get().map(|err| view! {
                                    <div class="wizard-status-msg wizard-msg-error" style="margin-bottom: 1rem;">
                                        {lang.get().translate_error(&err)}
                                    </div>
                                })}

                                <button
                                    class="btn btn-primary btn-full"
                                    style="padding: 0.65rem;"
                                    disabled=move || recovery_loading.get() || recovery_key_input.get().trim().is_empty() || recovery_new_pw.get().is_empty()
                                    on:click=move |_| on_recover_vault()
                                >
                                    {move || if recovery_loading.get() {
                                        view! {
                                            <>
                                                <span class="spinner"></span>
                                                <span>{lang.get().recover_vault_btn()}</span>
                                            </>
                                        }.into_view()
                                    } else {
                                        view! {
                                            <>
                                                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                                                    <path d="m21 2-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0 3 3L22 7l-3-3m-3.5 3.5L19 4"/>
                                                </svg>
                                                <span>{lang.get().recover_vault_btn()}</span>
                                            </>
                                        }.into_view()
                                    }}
                                </button>

                                <div style="margin-top: 1rem; text-align: center;">
                                    <button
                                        class="btn"
                                        style="font-size: 0.78rem; text-decoration: underline; color: var(--text-secondary); background: none; border: none; cursor: pointer; padding: 0.3rem 0.5rem;"
                                        on:click=move |_| {
                                            set_unlock_error.set(None);
                                            set_recovery_mode.set(false);
                                        }
                                    >
                                        {move || lang.get().back_to_unlock_link()}
                                    </button>
                                </div>
                            </>
                        }.into_view()
                    } else {
                        view! {
                            <>
                                <div style="margin-bottom: 1rem;">
                                    <input
                                        type="password"
                                        class="wizard-input"
                                        placeholder=move || lang.get().unlock_placeholder()
                                        prop:value=unlock_password
                                        autofocus=true
                                        node_ref=password_input_ref
                                        on:input=move |ev| set_unlock_password.set(event_target_value(&ev))
                                        on:keydown=move |ev: web_sys::KeyboardEvent| {
                                            if ev.key() == "Enter" {
                                                on_unlock_vault();
                                            }
                                        }
                                    />
                                </div>

                                {move || unlock_error.get().map(|err| view! {
                                    <div class="wizard-status-msg wizard-msg-error" style="margin-bottom: 1rem;">
                                        {lang.get().translate_error(&err)}
                                    </div>
                                })}

                                <button
                                    class="btn btn-primary btn-full"
                                    style="padding: 0.65rem;"
                                    disabled=move || unlock_loading.get() || unlock_password.get().is_empty()
                                    on:click=move |_| on_unlock_vault()
                                >
                                    {move || if unlock_loading.get() {
                                        view! {
                                            <>
                                                <span class="spinner"></span>
                                                <span>{lang.get().unlocking_btn()}</span>
                                            </>
                                        }.into_view()
                                    } else {
                                        view! {
                                            <>
                                                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                                                    <rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 9.9-1"/>
                                                </svg>
                                                <span>{lang.get().unlock_btn()}</span>
                                            </>
                                        }.into_view()
                                    }}
                                </button>

                                <div style="margin-top: 1rem; text-align: center;">
                                    <button
                                        class="btn"
                                        style="font-size: 0.78rem; text-decoration: underline; color: var(--text-secondary); background: none; border: none; cursor: pointer; padding: 0.3rem 0.5rem;"
                                        on:click=move |_| {
                                            set_unlock_error.set(None);
                                            set_recovery_mode.set(true);
                                        }
                                    >
                                        {move || lang.get().forgot_password_link()}
                                    </button>
                                </div>
                            </>
                        }.into_view()
                    }}
                </div>
            </div>

            // State C: Vault Unlocked (Edge-to-Edge Split-View layout)
            <div
                class="desktop-split-layout"
                style=move || if is_initialized.get() && is_setup_done.get() && !matches!(status.get().state, SyncState::Locked | SyncState::SetupRequired) {
                    "display: flex;"
                } else {
                    "display: none;"
                }
            >
                // Left Sidebar (.sidebar)
                <aside class="sidebar">
                    <div class="sidebar-nav">
                        <button
                            class=move || if active_tab.get() == ActiveTab::SyncFolders { "nav-item active" } else { "nav-item" }
                            on:click=move |_| set_active_tab.set(ActiveTab::SyncFolders)
                        >
                            <span class="nav-icon">
                                <svg width="17" height="17" style="width: 1.15rem; height: 1.15rem;" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                                    <path d="M21 12a9 9 0 0 0-9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/><path d="M3 12a9 9 0 0 0 9 9 9.75 9.75 0 0 0 6.74-2.74L21 16"/><path d="M16 21h5v-5"/>
                                </svg>
                            </span>
                            <span>{move || lang.get().nav_sync_folders()}</span>
                        </button>
                        <button
                            class=move || if active_tab.get() == ActiveTab::Activity { "nav-item active" } else { "nav-item" }
                            on:click=move |_| {
                                set_active_tab.set(ActiveTab::Activity);
                                refresh_activity_on_demand();
                            }
                        >
                            <span class="nav-icon">
                                <svg width="17" height="17" style="width: 1.15rem; height: 1.15rem;" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                                    <polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/>
                                </svg>
                            </span>
                            <span>{move || lang.get().nav_activity()}</span>
                        </button>
                        <button
                            class=move || if active_tab.get() == ActiveTab::VaultSecurity { "nav-item active" } else { "nav-item" }
                            on:click=move |_| set_active_tab.set(ActiveTab::VaultSecurity)
                        >
                            <span class="nav-icon">
                                <svg width="17" height="17" style="width: 1.15rem; height: 1.15rem;" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                                    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
                                </svg>
                            </span>
                            <span>{move || lang.get().nav_vault_security()}</span>
                        </button>
                        <button
                            class=move || if active_tab.get() == ActiveTab::AppSettings { "nav-item active" } else { "nav-item" }
                            on:click=move |_| {
                                set_active_tab.set(ActiveTab::AppSettings);
                                refresh_trash_stats_on_demand();
                                safety_dirty.set((false, false, false));
                                network_dirty.set((false, false, false));
                                if !provider_saving.get_untracked() {
                                    provider_form_dirty.set(false);
                                }
                                data_loader.spawn_load();
                            }
                        >
                            <span class="nav-icon">
                                <svg width="17" height="17" style="width: 1.15rem; height: 1.15rem;" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                                    <path d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z"/>
                                    <circle cx="12" cy="12" r="3"/>
                                </svg>
                            </span>
                            <span>{move || lang.get().nav_app_settings()}</span>
                        </button>
                    </div>

                    // Bottom-left storage quota and lock box (.sidebar-footer)
                    <div class="sidebar-footer">
                        {move || {
                            let s = stats.get();
                            let is_connecting = matches!(status.get().state, SyncState::Connecting);
                            let quota_unavailable = !is_connecting && s.storage_total == 0 && active_provider_id.get() == "s3";
                            if quota_unavailable {
                                view! {
                                    <div class="storage-status-row">
                                        <span>{format!("{}: —", lang.get().storage_short_label())}</span>
                                        <span class="storage-pct-badge">{active_provider_display.get()}</span>
                                    </div>
                                }.into_view()
                            } else if is_connecting || s.storage_total == 0 {
                                view! {
                                    <div class="storage-status-row">
                                        <span>{format!("{}: ...", lang.get().storage_short_label())}</span>
                                        <span class="storage-pct-badge">"..."</span>
                                    </div>
                                }.into_view()
                            } else {
                                let used_str = format_bytes(s.storage_used);
                                let total_str = format_bytes(s.storage_total);
                                let pct = (s.storage_used as f64 / s.storage_total as f64) * 100.0;
                                view! {
                                    <div class="storage-status-row">
                                        <span>{format!("{}: {} / {}", lang.get().storage_short_label(), used_str, total_str)}</span>
                                        <span class="storage-pct-badge">{format!("{:.0}%", pct.min(100.0))}</span>
                                    </div>
                                }.into_view()
                            }
                        }}
                        <div class="progress-bar-container">
                            {move || {
                                let s = stats.get();
                                let is_connecting = matches!(status.get().state, SyncState::Connecting);
                                let quota_unavailable = !is_connecting && s.storage_total == 0 && active_provider_id.get() == "s3";
                                if quota_unavailable {
                                    view! { <div class="progress-bar" style="width: 0%;"></div> }.into_view()
                                } else if is_connecting || s.storage_total == 0 {
                                    view! { <div class="progress-bar skeleton" style="width: 100%;"></div> }.into_view()
                                } else {
                                    let pct = (s.storage_used as f64 / s.storage_total as f64) * 100.0;
                                    view! {
                                        <div
                                            class="progress-bar"
                                            style=format!("width: {:.1}%;", pct.min(100.0))
                                        ></div>
                                    }.into_view()
                                }
                            }}
                        </div>
                        <button
                            class="btn btn-full"
                            title=move || lang.get().lock_vault_btn()
                            on:click=on_lock_vault
                        >
                            <svg width="15" height="15" style="width: 1rem; height: 1rem;" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                                <rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>
                            </svg>
                            <span>{move || lang.get().lock_vault_btn()}</span>
                        </button>
                    </div>
                </aside>

                // Right Content Pane (.content-pane)
                <main class="content-pane">
                    // Tab 1: Sync & Folders
                    <div style=move || if active_tab.get() == ActiveTab::SyncFolders { "display: flex; flex-direction: column; gap: 1.1rem;" } else { "display: none;" }>
                        // Top Status & Action Toolbar (.status-toolbar)
                        <div class="status-toolbar">
                            <div class="status-left">
                                <span class=move || status_dot_class.get()></span>
                                <span class="status-label" title=move || status_label_text.get()>
                                    {move || status_label_text.get()}
                                </span>
                                {move || {
                                    let s = stats.get();
                                    if s.download_speed > 0 || s.upload_speed > 0 {
                                        view! {
                                            <span class="speed-badge">
                                                {format!("↓ {} ↑ {}", format_speed(s.download_speed), format_speed(s.upload_speed))}
                                            </span>
                                        }.into_view()
                                    } else {
                                        ().into_view()
                                    }
                                }}
                            </div>

                            <div class="status-actions">
                                <button class="btn" on:click=on_open_folder>
                                    <svg width="15" height="15" style="width: 1rem; height: 1rem;" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                                        <path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/>
                                    </svg>
                                    <span>{move || lang.get().open_folder_btn()}</span>
                                </button>
                                <button class="btn" disabled=move || is_paused.get() on:click=on_sync_now>
                                    <svg class=move || if is_syncing_anim.get() || matches!(status.get().state, SyncState::Syncing) { "spin-anim" } else { "" } width="15" height="15" style="width: 1rem; height: 1rem;" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                                        <path d="M21 12a9 9 0 0 0-9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/><path d="M3 12a9 9 0 0 0 9 9 9.75 9.75 0 0 0 6.74-2.74L21 16"/><path d="M16 21h5v-5"/>
                                    </svg>
                                    <span>{move || lang.get().sync_now_btn()}</span>
                                </button>
                                <button
                                    class="btn"
                                    on:click=on_toggle_pause
                                >
                                    {move || if is_paused.get() {
                                        view! {
                                            <>
                                                <svg width="15" height="15" style="width: 1rem; height: 1rem;" viewBox="0 0 24 24" fill="currentColor"><polygon points="6 3 20 12 6 21 6 3"/></svg>
                                                <span>{lang.get().resume_short_btn()}</span>
                                            </>
                                        }
                                    } else {
                                        view! {
                                            <>
                                                <svg width="15" height="15" style="width: 1rem; height: 1rem;" viewBox="0 0 24 24" fill="currentColor"><rect x="6" y="4" width="4" height="16"/><rect x="14" y="4" width="4" height="16"/></svg>
                                                <span>{lang.get().pause_short_btn()}</span>
                                            </>
                                        }
                                    }}
                                </button>
                            </div>
                        </div>

                        // Problems and skipped items section (rebuilt only when counts change)
                        {move || {
                            let (problem_count, skipped_count) = issue_counts.get();
                            if problem_count == 0 && skipped_count == 0 {
                                return ().into_view();
                            }
                            view! {
                                <div class="content-section" style="gap: 0.7rem;">
                                    {if problem_count > 0 {
                                        view! {
                                            <div class="section-header-block">
                                                <h3 class="section-title">{move || lang.get().sync_problems_title()}</h3>
                                                <p class="section-subtitle">{move || lang.get().status_problems_count(problem_count)}</p>
                                            </div>
                                            <div class="inset-list-box">
                                                {move || {
                                                    let items = problem_items.get();
                                                    if items.is_empty() && sync_details_loading.get() {
                                                        view! {
                                                            <div class="folder-row" style="cursor: default; justify-content: center; gap: 0.5rem;">
                                                                <span class="spinner"></span>
                                                                <span>"..."</span>
                                                            </div>
                                                        }.into_view()
                                                    } else {
                                                        let shown = items.len() as u64;
                                                        let remaining = problem_count.saturating_sub(shown);
                                                        view! {
                                                            <>
                                                                <For
                                                                    each=move || items.clone()
                                                                    key=|entry| (
                                                                        entry.scope.clone(),
                                                                        entry.folder.clone(),
                                                                        entry.path.clone(),
                                                                        entry.code.clone(),
                                                                        entry.count,
                                                                        entry.limit,
                                                                    )
                                                                    children=move |entry| {
                                                                        let display_path = format_issue_path(&entry);
                                                                        let title_path = display_path.clone();
                                                                        let is_custom = entry.scope == "custom";
                                                                        let code = entry.code.clone();
                                                                        let code_badge = code.clone();
                                                                        let code_advice = code.clone();
                                                                        let count = entry.count;
                                                                        let limit = entry.limit;
                                                                        view! {
                                                                            <div class="folder-row" style="cursor: default; gap: 0.75rem; align-items: flex-start;">
                                                                                <div class="folder-meta-left" style="flex: 1; align-items: flex-start;">
                                                                                    <span class="folder-icon-wrap" style="color: var(--color-warning); margin-top: 0.1rem;">
                                                                                        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                                                                                            <path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><line x1="12" x2="12" y1="9" y2="13"/><line x1="12" x2="12.01" y1="17" y2="17"/>
                                                                                        </svg>
                                                                                    </span>
                                                                                    <div class="folder-name-col" style="gap: 0.2rem; flex: 1;">
                                                                                        <div style="display: flex; align-items: center; gap: 0.45rem; min-width: 0;">
                                                                                            <span class="folder-name selectable-text" style="font-size: 0.88rem;" title=title_path>{display_path}</span>
                                                                                            {if is_custom {
                                                                                                view! {
                                                                                                    <span class="system-badge" style="font-size: 0.68rem; color: var(--text-secondary); flex-shrink: 0;">
                                                                                                        {move || lang.get().activity_scope_custom()}
                                                                                                    </span>
                                                                                                }.into_view()
                                                                                            } else {
                                                                                                ().into_view()
                                                                                            }}
                                                                                        </div>
                                                                                        <span style="font-size: 0.8rem; color: var(--text-primary); white-space: normal; overflow-wrap: anywhere;">
                                                                                            {move || lang.get().sync_problem_reason(&code, count, limit)}
                                                                                        </span>
                                                                                        {move || lang.get().sync_problem_advice(&code_advice).map(|advice| view! {
                                                                                            <span style="font-size: 0.76rem; color: var(--text-secondary); white-space: normal; overflow-wrap: anywhere;">
                                                                                                {advice}
                                                                                            </span>
                                                                                        })}
                                                                                    </div>
                                                                                </div>
                                                                                <span
                                                                                    class="system-badge"
                                                                                    style="flex-shrink: 0; border-color: var(--color-warning); color: var(--text-primary);"
                                                                                >
                                                                                    {move || lang.get().sync_problem_badge(&code_badge)}
                                                                                </span>
                                                                            </div>
                                                                        }
                                                                    }
                                                                />
                                                                {if remaining > 0 {
                                                                    view! {
                                                                        <div class="folder-row" style="cursor: default; justify-content: center; color: var(--text-secondary); font-size: 0.82rem;">
                                                                            {move || lang.get().sync_and_more(remaining)}
                                                                        </div>
                                                                    }.into_view()
                                                                } else {
                                                                    ().into_view()
                                                                }}
                                                            </>
                                                        }.into_view()
                                                    }
                                                }}
                                            </div>
                                        }.into_view()
                                    } else {
                                        ().into_view()
                                    }}

                                    {if skipped_count > 0 {
                                        view! {
                                            <div style="display: flex; flex-direction: column; gap: 0.45rem;">
                                                <div>
                                                    <button
                                                        type="button"
                                                        class="btn"
                                                        aria-expanded=move || if skipped_expanded.get() { "true" } else { "false" }
                                                        on:click=move |_| {
                                                            let next = !skipped_expanded.get_untracked();
                                                            skipped_expanded.set(next);
                                                            if next {
                                                                let key = (problem_count, skipped_count);
                                                                if sync_details_loaded_key.get_untracked() != Some(key) {
                                                                    details_loader.spawn_fetch(key);
                                                                }
                                                            }
                                                        }
                                                    >
                                                        <svg
                                                            width="14"
                                                            height="14"
                                                            viewBox="0 0 24 24"
                                                            fill="none"
                                                            stroke="currentColor"
                                                            stroke-width="2"
                                                            stroke-linecap="round"
                                                            stroke-linejoin="round"
                                                            style=move || if skipped_expanded.get() {
                                                                "transform: rotate(90deg); transition: transform 0.15s ease;"
                                                            } else {
                                                                "transition: transform 0.15s ease;"
                                                            }
                                                        >
                                                            <polyline points="9 18 15 12 9 6"/>
                                                        </svg>
                                                        <span>{move || lang.get().sync_skipped_toggle(skipped_count)}</span>
                                                    </button>
                                                </div>

                                                {move || if skipped_expanded.get() {
                                                    let items = skipped_items.get();
                                                    if items.is_empty() && sync_details_loading.get() {
                                                        view! {
                                                            <div class="inset-list-box">
                                                                <div class="folder-row" style="cursor: default; justify-content: center; gap: 0.5rem;">
                                                                    <span class="spinner"></span>
                                                                    <span>"..."</span>
                                                                </div>
                                                            </div>
                                                        }.into_view()
                                                    } else {
                                                        let shown = items.len() as u64;
                                                        let remaining = skipped_count.saturating_sub(shown);
                                                        view! {
                                                            <div class="inset-list-box">
                                                                <For
                                                                    each=move || items.clone()
                                                                    key=|entry| (
                                                                        entry.scope.clone(),
                                                                        entry.folder.clone(),
                                                                        entry.path.clone(),
                                                                        entry.code.clone(),
                                                                    )
                                                                    children=move |entry| {
                                                                        let display_path = format_issue_path(&entry);
                                                                        let title_path = display_path.clone();
                                                                        let is_custom = entry.scope == "custom";
                                                                        let code = entry.code.clone();
                                                                        let code_badge = code.clone();
                                                                        view! {
                                                                            <div class="folder-row" style="cursor: default; gap: 0.75rem;">
                                                                                <div class="folder-meta-left" style="flex: 1;">
                                                                                    <div class="folder-name-col" style="gap: 0.15rem; flex: 1;">
                                                                                        <div style="display: flex; align-items: center; gap: 0.45rem; min-width: 0;">
                                                                                            <span class="folder-name selectable-text" style="font-size: 0.86rem;" title=title_path>{display_path}</span>
                                                                                            {if is_custom {
                                                                                                view! {
                                                                                                    <span class="system-badge" style="font-size: 0.68rem; color: var(--text-secondary); flex-shrink: 0;">
                                                                                                        {move || lang.get().activity_scope_custom()}
                                                                                                    </span>
                                                                                                }.into_view()
                                                                                            } else {
                                                                                                ().into_view()
                                                                                            }}
                                                                                        </div>
                                                                                        <span style="font-size: 0.78rem; color: var(--text-secondary); white-space: normal; overflow-wrap: anywhere;">
                                                                                            {move || lang.get().sync_skipped_reason(&code)}
                                                                                        </span>
                                                                                    </div>
                                                                                </div>
                                                                                <span class="system-badge" style="flex-shrink: 0; color: var(--text-secondary);">
                                                                                    {move || lang.get().sync_skipped_badge(&code_badge)}
                                                                                </span>
                                                                            </div>
                                                                        }
                                                                    }
                                                                />
                                                                {if remaining > 0 {
                                                                    view! {
                                                                        <div class="folder-row" style="cursor: default; justify-content: center; color: var(--text-secondary); font-size: 0.82rem;">
                                                                            {move || lang.get().sync_and_more(remaining)}
                                                                        </div>
                                                                    }.into_view()
                                                                } else {
                                                                    ().into_view()
                                                                }}
                                                            </div>
                                                        }.into_view()
                                                    }
                                                } else {
                                                    ().into_view()
                                                }}
                                            </div>
                                        }.into_view()
                                    } else {
                                        ().into_view()
                                    }}
                                </div>
                            }.into_view()
                        }}

                        // Synced Home Folders section
                        <div class="content-section">
                            <div class="section-header-block">
                                <h3 class="section-title">{move || lang.get().synced_home_folders_title()}</h3>
                                <p class="section-subtitle">{move || lang.get().synced_home_folders_subtitle()}</p>
                            </div>

                            <div class="inset-list-box">
                                {move || {
                                    let list = sync_folders.get();
                                    if list.is_empty() {
                                        view! {
                                            <div style="padding: 1rem; text-align: center; color: var(--text-muted); font-size: 0.8rem;">
                                                {lang.get().sync_folders_empty()}
                                            </div>
                                        }.into_view()
                                    } else {
                                        view! {
                                            <For
                                                each=move || sync_folders.get()
                                                key=|folder| (folder.rel_path.clone(), folder.selected, folder.upload_only)
                                                children=move |folder| {
                                                    let rel_path = folder.rel_path.clone();
                                                    let rel_path_toggle = rel_path.clone();
                                                    let rel_path_dir = rel_path.clone();
                                                    let is_selected = folder.selected;
                                                    let is_upload_only = folder.upload_only;
                                                    let icon_name = folder.icon.clone();
                                                    let folder_name = folder.name.clone();
                                                    let abs_path = folder.abs_path.clone();

                                                    view! {
                                                        <div
                                                            class="folder-row"
                                                            style="gap: 0.75rem;"
                                                            on:click=move |_| on_toggle_folder(rel_path_toggle.clone())
                                                        >
                                                            <div class="folder-meta-left">
                                                                <span class="folder-icon-wrap">
                                                                    {render_folder_icon(&icon_name)}
                                                                </span>
                                                                <div class="folder-name-col">
                                                                    <span class="folder-name">{folder_name}</span>
                                                                    <span class="folder-path">{abs_path}</span>
                                                                </div>
                                                            </div>
                                                            <div style="display: flex; align-items: center; gap: 0.65rem; flex-shrink: 0;">
                                                                {if is_selected {
                                                                    view! {
                                                                        <select
                                                                            class="pref-input"
                                                                            style="width: auto; font-family: inherit; padding: 0.28rem 0.5rem; font-size: 0.82rem;"
                                                                            title=move || lang.get().sync_direction_upload_only_hint()
                                                                            prop:value=if is_upload_only { "upload_only" } else { "both" }
                                                                            on:click=move |ev: web_sys::MouseEvent| ev.stop_propagation()
                                                                            on:mousedown=move |ev: web_sys::MouseEvent| ev.stop_propagation()
                                                                            on:change=move |ev| {
                                                                                ev.stop_propagation();
                                                                                let next = event_target_value(&ev) == "upload_only";
                                                                                on_set_upload_only("home", rel_path_dir.clone(), next);
                                                                            }
                                                                        >
                                                                            <option value="both" selected=!is_upload_only>
                                                                                {move || lang.get().sync_direction_both()}
                                                                            </option>
                                                                            <option value="upload_only" selected=is_upload_only>
                                                                                {move || lang.get().sync_direction_upload_only()}
                                                                            </option>
                                                                        </select>
                                                                    }.into_view()
                                                                } else {
                                                                    ().into_view()
                                                                }}
                                                                <input
                                                                    type="checkbox"
                                                                    class="native-checkbox"
                                                                    prop:checked=is_selected
                                                                    on:click=move |ev: web_sys::MouseEvent| ev.stop_propagation()
                                                                    on:change=move |_| on_toggle_folder(rel_path.clone())
                                                                />
                                                            </div>
                                                        </div>
                                                    }
                                                }
                                            />
                                        }.into_view()
                                    }
                                }}
                            </div>

                            {move || home_folders_error.get().map(|msg| view! {
                                <div class="wizard-status-msg wizard-msg-error" style="margin-top: 0;">
                                    {msg}
                                </div>
                            })}

                            <p class="section-subtitle">
                                {move || lang.get().sync_direction_upload_only_hint()}
                            </p>

                            <label class="checkbox-line">
                                <input
                                    type="checkbox"
                                    class="native-checkbox"
                                    prop:checked=move || sync_hidden_files.get()
                                    on:change=move |_| on_toggle_sync_hidden_files()
                                />
                                <span>{move || lang.get().sync_hidden_checkbox_label()}</span>
                            </label>
                        </div>

                        // Custom Synced Folders section
                        <div class="content-section">
                            <div class="section-header-block">
                                <h3 class="section-title">{move || lang.get().custom_folders_title()}</h3>
                                <p class="section-subtitle">{move || lang.get().custom_folders_subtitle()}</p>
                            </div>

                            <div class="inset-list-box">
                                {move || {
                                    let list = custom_folders.get();
                                    if list.is_empty() {
                                        view! {
                                            <div style="padding: 1rem; text-align: center; color: var(--text-muted); font-size: 0.8rem;">
                                                {lang.get().custom_folders_empty()}
                                            </div>
                                        }.into_view()
                                    } else {
                                        view! {
                                            <For
                                                each=move || custom_folders.get()
                                                key=|folder| (folder.alias.clone(), folder.enabled, folder.upload_only)
                                                children=move |folder| {
                                                    let alias_toggle = folder.alias.clone();
                                                    let alias_check = folder.alias.clone();
                                                    let alias_dir = folder.alias.clone();
                                                    let alias_remove = folder.alias.clone();
                                                    let alias_display = folder.alias.clone();
                                                    let alias_badge = folder.alias.clone();
                                                    let local_path = folder.local_path.clone();
                                                    let is_enabled = folder.enabled;
                                                    let is_upload_only = folder.upload_only;

                                                    view! {
                                                        <div
                                                            class="folder-row"
                                                            style="gap: 0.75rem;"
                                                            on:click=move |_| on_toggle_custom_folder(alias_toggle.clone(), !is_enabled)
                                                        >
                                                            <div class="folder-meta-left">
                                                                <span class="folder-icon-wrap">
                                                                    {render_folder_icon("folder")}
                                                                </span>
                                                                <div class="folder-name-col">
                                                                    <div style="display: flex; align-items: center; gap: 0.45rem; min-width: 0;">
                                                                        <span class="folder-name">{alias_display}</span>
                                                                        <span class="system-badge" style="font-family: ui-monospace, monospace; font-size: 0.72rem; color: var(--text-secondary);">
                                                                            {format!("custom/{}", alias_badge)}
                                                                        </span>
                                                                    </div>
                                                                    <span class="folder-path">{local_path}</span>
                                                                </div>
                                                            </div>
                                                            <div style="display: flex; align-items: center; gap: 0.65rem; flex-shrink: 0;">
                                                                {if is_enabled {
                                                                    view! {
                                                                        <select
                                                                            class="pref-input"
                                                                            style="width: auto; font-family: inherit; padding: 0.28rem 0.5rem; font-size: 0.82rem;"
                                                                            title=move || lang.get().sync_direction_upload_only_hint()
                                                                            prop:value=if is_upload_only { "upload_only" } else { "both" }
                                                                            on:click=move |ev: web_sys::MouseEvent| ev.stop_propagation()
                                                                            on:mousedown=move |ev: web_sys::MouseEvent| ev.stop_propagation()
                                                                            on:change=move |ev| {
                                                                                ev.stop_propagation();
                                                                                let next = event_target_value(&ev) == "upload_only";
                                                                                on_set_upload_only("custom", alias_dir.clone(), next);
                                                                            }
                                                                        >
                                                                            <option value="both" selected=!is_upload_only>
                                                                                {move || lang.get().sync_direction_both()}
                                                                            </option>
                                                                            <option value="upload_only" selected=is_upload_only>
                                                                                {move || lang.get().sync_direction_upload_only()}
                                                                            </option>
                                                                        </select>
                                                                    }.into_view()
                                                                } else {
                                                                    ().into_view()
                                                                }}
                                                                <input
                                                                    type="checkbox"
                                                                    class="native-checkbox"
                                                                    prop:checked=is_enabled
                                                                    on:click=move |ev: web_sys::MouseEvent| ev.stop_propagation()
                                                                    on:change=move |_| on_toggle_custom_folder(alias_check.clone(), !is_enabled)
                                                                />
                                                                <button
                                                                    type="button"
                                                                    class="btn"
                                                                    style="padding: 0.28rem 0.45rem;"
                                                                    title=move || lang.get().custom_folders_remove_tooltip()
                                                                    on:click=move |ev: web_sys::MouseEvent| {
                                                                        ev.stop_propagation();
                                                                        on_remove_custom_folder(alias_remove.clone());
                                                                    }
                                                                >
                                                                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                                                                        <path d="M3 6h18"/><path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/><path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/>
                                                                    </svg>
                                                                </button>
                                                            </div>
                                                        </div>
                                                    }
                                                }
                                            />
                                        }.into_view()
                                    }
                                }}
                            </div>

                            <div class="pref-box" style="padding: 0.75rem 0.85rem; gap: 0.55rem;">
                                <div style="display: flex; gap: 0.5rem; align-items: center; flex-wrap: wrap;">
                                    <button
                                        type="button"
                                        class="btn"
                                        disabled=move || custom_picking.get() || custom_adding.get()
                                        on:click=on_browse_custom_folder
                                    >
                                        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                                            <path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/>
                                        </svg>
                                        <span>{move || lang.get().custom_folders_browse_btn()}</span>
                                    </button>
                                    <input
                                        type="text"
                                        class="pref-input"
                                        style="flex: 2; min-width: 12rem;"
                                        placeholder=move || lang.get().custom_folders_path_placeholder()
                                        prop:value=custom_path_input
                                        on:input=move |ev| set_custom_path_input.set(event_target_value(&ev))
                                        on:keydown=move |ev: web_sys::KeyboardEvent| {
                                            if ev.key() == "Enter" {
                                                on_add_custom_folder();
                                            }
                                        }
                                    />
                                    <input
                                        type="text"
                                        class="pref-input"
                                        style="flex: 1; min-width: 9rem;"
                                        placeholder=move || lang.get().custom_folders_alias_placeholder()
                                        prop:value=custom_alias_input
                                        on:input=move |ev| set_custom_alias_input.set(event_target_value(&ev))
                                        on:keydown=move |ev: web_sys::KeyboardEvent| {
                                            if ev.key() == "Enter" {
                                                on_add_custom_folder();
                                            }
                                        }
                                    />
                                    <button
                                        type="button"
                                        class="btn btn-primary"
                                        disabled=move || custom_adding.get() || custom_path_input.get().trim().is_empty()
                                        on:click=move |_| on_add_custom_folder()
                                    >
                                        {move || if custom_adding.get() {
                                            view! { <span class="spinner"></span> <span>{lang.get().custom_folders_adding_btn()}</span> }.into_view()
                                        } else {
                                            view! {
                                                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                                                    <path d="M12 10v6"/><path d="M9 13h6"/><path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/>
                                                </svg>
                                                <span>{lang.get().custom_folders_add_btn()}</span>
                                            }.into_view()
                                        }}
                                    </button>
                                </div>

                                {move || custom_feedback_msg.get().map(|(is_err, msg)| {
                                    let msg_class = if is_err { "wizard-status-msg wizard-msg-error" } else { "wizard-status-msg wizard-msg-success" };
                                    view! {
                                        <div class=msg_class style="margin-top: 0.25rem;">
                                            {msg}
                                        </div>
                                    }
                                })}
                            </div>
                        </div>
                    </div>

                    // Tab 2: Sync Activity
                    <div style=move || if active_tab.get() == ActiveTab::Activity { "display: flex; flex-direction: column; gap: 1.1rem;" } else { "display: none;" }>
                        <div class="content-section">
                            <div style="display: flex; align-items: flex-start; justify-content: space-between; gap: 0.75rem; flex-wrap: wrap;">
                                <div class="section-header-block">
                                    <h3 class="section-title">{move || lang.get().activity_title()}</h3>
                                    <p class="section-subtitle">{move || lang.get().activity_subtitle()}</p>
                                </div>
                                <div style="display: flex; align-items: center; gap: 0.45rem; flex-shrink: 0;">
                                    <button
                                        type="button"
                                        class="btn"
                                        disabled=move || activity_loading.get() || activity_clearing.get()
                                        on:click=move |_| refresh_activity_on_demand()
                                    >
                                        <svg class=move || if activity_loading.get() { "spin-anim" } else { "" } width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                                            <path d="M21 12a9 9 0 0 0-9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/><path d="M3 12a9 9 0 0 0 9 9 9.75 9.75 0 0 0 6.74-2.74L21 16"/><path d="M16 21h5v-5"/>
                                        </svg>
                                        <span>{move || lang.get().activity_refresh_btn()}</span>
                                    </button>
                                    <button
                                        type="button"
                                        class="btn"
                                        disabled=move || activity_loading.get() || activity_clearing.get() || activity_entries.get().is_empty()
                                        on:click=on_clear_activity
                                    >
                                        {move || if activity_clearing.get() {
                                            view! { <span class="spinner"></span> <span>{lang.get().activity_clearing_btn()}</span> }.into_view()
                                        } else {
                                            view! {
                                                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                                                    <path d="M3 6h18"/><path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/><path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/>
                                                </svg>
                                                <span>{lang.get().activity_clear_btn()}</span>
                                            }.into_view()
                                        }}
                                    </button>
                                </div>
                            </div>

                            <div style="display: flex; align-items: center; justify-content: space-between; gap: 0.75rem; flex-wrap: wrap;">
                                <div class="segmented-control">
                                    <button
                                        type="button"
                                        class=move || if activity_filter.get() == ActivityFilter::All { "segmented-btn active" } else { "segmented-btn" }
                                        on:click=move |_| set_activity_filter.set(ActivityFilter::All)
                                    >
                                        {move || lang.get().activity_filter_all()}
                                    </button>
                                    <button
                                        type="button"
                                        class=move || if activity_filter.get() == ActivityFilter::Transfers { "segmented-btn active" } else { "segmented-btn" }
                                        on:click=move |_| set_activity_filter.set(ActivityFilter::Transfers)
                                    >
                                        {move || lang.get().activity_filter_transfers()}
                                    </button>
                                    <button
                                        type="button"
                                        class=move || if activity_filter.get() == ActivityFilter::Conflicts { "segmented-btn active" } else { "segmented-btn" }
                                        on:click=move |_| set_activity_filter.set(ActivityFilter::Conflicts)
                                    >
                                        {move || lang.get().activity_filter_conflicts()}
                                    </button>
                                    <button
                                        type="button"
                                        class=move || if activity_filter.get() == ActivityFilter::TrashDeleted { "segmented-btn active" } else { "segmented-btn" }
                                        on:click=move |_| set_activity_filter.set(ActivityFilter::TrashDeleted)
                                    >
                                        {move || lang.get().activity_filter_trash()}
                                    </button>
                                </div>
                            </div>

                            {move || activity_feedback_msg.get().map(|(is_err, msg)| {
                                let msg_class = if is_err { "wizard-status-msg wizard-msg-error" } else { "wizard-status-msg wizard-msg-success" };
                                view! {
                                    <div class=msg_class style="margin-top: 0;">
                                        {msg}
                                    </div>
                                }
                            })}

                            <div class="inset-list-box">
                                {move || {
                                    let all_entries = activity_entries.get();
                                    let filter = activity_filter.get();
                                    let filtered: Vec<SyncActivityEntry> = all_entries
                                        .iter()
                                        .filter(|entry| match filter {
                                            ActivityFilter::All => true,
                                            ActivityFilter::Transfers => matches!(
                                                entry.kind,
                                                SyncActivityKind::Uploaded | SyncActivityKind::Downloaded
                                            ),
                                            ActivityFilter::Conflicts => matches!(
                                                entry.kind,
                                                SyncActivityKind::Conflict | SyncActivityKind::Blocked
                                            ),
                                            ActivityFilter::TrashDeleted => matches!(
                                                entry.kind,
                                                SyncActivityKind::Trashed | SyncActivityKind::DeletedLocal
                                            ),
                                        })
                                        .cloned()
                                        .collect();

                                    if activity_loading.get() && all_entries.is_empty() {
                                        view! {
                                            <div style="padding: 1.25rem; text-align: center; color: var(--text-muted); font-size: 0.84rem; display: flex; align-items: center; justify-content: center; gap: 0.5rem;">
                                                <span class="spinner"></span>
                                                <span>"..."</span>
                                            </div>
                                        }.into_view()
                                    } else if all_entries.is_empty() {
                                        view! {
                                            <div style="padding: 1.5rem 1rem; text-align: center; color: var(--text-muted); font-size: 0.84rem;">
                                                {lang.get().activity_empty()}
                                            </div>
                                        }.into_view()
                                    } else if filtered.is_empty() {
                                        view! {
                                            <div style="padding: 1.5rem 1rem; text-align: center; color: var(--text-muted); font-size: 0.84rem;">
                                                {lang.get().activity_empty_filtered()}
                                            </div>
                                        }.into_view()
                                    } else {
                                        view! {
                                            <For
                                                each=move || filtered.clone()
                                                key=|entry| (
                                                    entry.timestamp_secs,
                                                    entry.folder.clone(),
                                                    entry.rel_path.clone(),
                                                    format!("{:?}", entry.kind),
                                                    entry.size_bytes,
                                                    entry.detail.clone().unwrap_or_default(),
                                                    entry.count,
                                                    entry.limit,
                                                )
                                                children=move |entry| {
                                                    let kind = entry.kind;
                                                    let display_path = if entry.rel_path.is_empty() {
                                                        entry.folder.clone()
                                                    } else {
                                                        format!("{}/{}", entry.folder, entry.rel_path)
                                                    };
                                                    let is_custom = entry.scope == "custom";
                                                    let size_str = if entry.size_bytes > 0 {
                                                        format_bytes(entry.size_bytes)
                                                    } else {
                                                        "—".to_string()
                                                    };
                                                    let ts_str = format_activity_timestamp(entry.timestamp_secs);
                                                    let detail_opt = entry.detail.clone();
                                                    let entry_count = entry.count;
                                                    let entry_limit = entry.limit;
                                                    let badge_color = match kind {
                                                        SyncActivityKind::Uploaded => "var(--accent-color)",
                                                        SyncActivityKind::Downloaded => "var(--color-success)",
                                                        SyncActivityKind::Conflict | SyncActivityKind::Blocked => "var(--color-warning)",
                                                        SyncActivityKind::Trashed | SyncActivityKind::DeletedLocal => "var(--color-error)",
                                                    };

                                                    view! {
                                                        <div class="folder-row" style="cursor: default; gap: 0.75rem;">
                                                            <div class="folder-meta-left">
                                                                <span class="folder-icon-wrap">
                                                                    {render_activity_icon(kind)}
                                                                </span>
                                                                <div class="folder-name-col">
                                                                    <div style="display: flex; align-items: center; gap: 0.45rem; min-width: 0;">
                                                                        <span class="folder-name selectable-text" style="font-size: 0.88rem;">{display_path}</span>
                                                                        {if is_custom {
                                                                            view! {
                                                                                <span class="system-badge" style="font-size: 0.68rem; color: var(--text-secondary);">
                                                                                    {move || lang.get().activity_scope_custom()}
                                                                                </span>
                                                                            }.into_view()
                                                                        } else {
                                                                            ().into_view()
                                                                        }}
                                                                    </div>
                                                                    {if kind == SyncActivityKind::Blocked {
                                                                        match (entry_count, entry_limit) {
                                                                            (Some(count), Some(limit)) => view! {
                                                                                <span class="folder-path selectable-text" style="white-space: normal; overflow-wrap: anywhere;">
                                                                                    {move || lang.get().activity_blocked_detail(count, limit)}
                                                                                </span>
                                                                            }.into_view(),
                                                                            _ => detail_opt.map(|d| view! {
                                                                                <span class="folder-path selectable-text">{d}</span>
                                                                            }).into_view(),
                                                                        }
                                                                    } else {
                                                                        detail_opt.map(|d| {
                                                                            let text = if kind == SyncActivityKind::Conflict {
                                                                                lang.get().activity_conflict_detail(&d)
                                                                            } else {
                                                                                d
                                                                            };
                                                                            view! {
                                                                                <span class="folder-path selectable-text">{text}</span>
                                                                            }
                                                                        }).into_view()
                                                                    }}
                                                                </div>
                                                            </div>
                                                            <div style="display: flex; align-items: center; gap: 0.6rem; flex-shrink: 0;">
                                                                <span
                                                                    class="system-badge"
                                                                    style=format!("color: {badge_color}; border-color: {badge_color};")
                                                                >
                                                                    {move || match kind {
                                                                        SyncActivityKind::Uploaded => lang.get().activity_badge_uploaded(),
                                                                        SyncActivityKind::Downloaded => lang.get().activity_badge_downloaded(),
                                                                        SyncActivityKind::Trashed => lang.get().activity_badge_trashed(),
                                                                        SyncActivityKind::DeletedLocal => lang.get().activity_badge_deleted_local(),
                                                                        SyncActivityKind::Conflict => lang.get().activity_badge_conflict(),
                                                                        SyncActivityKind::Blocked => lang.get().activity_badge_blocked(),
                                                                    }}
                                                                </span>
                                                                <span style="font-family: ui-monospace, monospace; font-size: 0.76rem; color: var(--text-secondary); min-width: 4.2rem; text-align: right;">
                                                                    {size_str}
                                                                </span>
                                                                <span style="font-family: ui-monospace, monospace; font-size: 0.74rem; color: var(--text-muted); white-space: nowrap;">
                                                                    {ts_str}
                                                                </span>
                                                            </div>
                                                        </div>
                                                    }
                                                }
                                            />
                                        }.into_view()
                                    }
                                }}
                            </div>
                        </div>
                    </div>

                    // Tab 3: Vault Security
                    <div style=move || if active_tab.get() == ActiveTab::VaultSecurity { "display: flex; flex-direction: column; gap: 1.1rem;" } else { "display: none;" }>
                        <div class="content-section">
                            <div class="section-header-block">
                                <h3 class="section-title">{move || lang.get().settings_change_pw_title()}</h3>
                                <p class="section-subtitle">{move || lang.get().settings_change_pw_desc()}</p>
                            </div>

                            <div class="pref-box">
                                <div class="pref-form">
                                    <div class="pref-input-row">
                                        <label class="pref-input-label">{move || lang.get().settings_current_pw_placeholder()}</label>
                                        <input
                                            type="password"
                                            class="pref-input"
                                            placeholder=move || lang.get().settings_current_pw_placeholder()
                                            prop:value=change_current_pw
                                            on:input=move |ev| set_change_current_pw.set(event_target_value(&ev))
                                        />
                                    </div>

                                    <div class="pref-input-row">
                                        <label class="pref-input-label">{move || lang.get().settings_new_pw_placeholder()}</label>
                                        <input
                                            type="password"
                                            class="pref-input"
                                            placeholder=move || lang.get().settings_new_pw_placeholder()
                                            prop:value=change_new_pw
                                            on:input=move |ev| set_change_new_pw.set(event_target_value(&ev))
                                        />
                                    </div>

                                    <div class="pref-input-row">
                                        <label class="pref-input-label">{move || lang.get().confirm_new_password_placeholder()}</label>
                                        <input
                                            type="password"
                                            class="pref-input"
                                            placeholder=move || lang.get().confirm_new_password_placeholder()
                                            prop:value=change_confirm_pw
                                            on:input=move |ev| set_change_confirm_pw.set(event_target_value(&ev))
                                            on:keydown=move |ev: web_sys::KeyboardEvent| {
                                                if ev.key() == "Enter" {
                                                    on_change_passphrase();
                                                }
                                            }
                                        />
                                    </div>

                                    <div style="display: flex; align-items: center; justify-content: flex-end; margin-top: 0.35rem;">
                                        <button
                                            class="btn btn-primary"
                                            disabled=move || change_pw_saving.get() || change_current_pw.get().is_empty() || change_new_pw.get().is_empty() || change_confirm_pw.get().is_empty()
                                            on:click=move |_| on_change_passphrase()
                                        >
                                            {move || if change_pw_saving.get() {
                                                view! { <span class="spinner"></span> <span>{lang.get().settings_change_pw_btn()}</span> }.into_view()
                                            } else {
                                                view! {
                                                    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                                                        <rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>
                                                    </svg>
                                                    <span>{lang.get().settings_change_pw_btn()}</span>
                                                }.into_view()
                                            }}
                                        </button>
                                    </div>

                                    {move || change_pw_feedback_msg.get().map(|(is_err, msg)| {
                                        let msg_class = if is_err { "wizard-status-msg wizard-msg-error" } else { "wizard-status-msg wizard-msg-success" };
                                        view! {
                                            <div class=msg_class style="margin-top: 0.4rem;">
                                                {msg}
                                            </div>
                                        }
                                    })}
                                </div>
                            </div>
                        </div>
                    </div>

                    // Tab 4: Application Settings
                    <div style=move || if active_tab.get() == ActiveTab::AppSettings { "display: flex; flex-direction: column; gap: 1.1rem;" } else { "display: none;" }>
                        // Appearance & Language
                        <div class="content-section">
                            <div class="section-header-block">
                                <h3 class="section-title">{move || lang.get().settings_appearance_section()}</h3>
                                <p class="section-subtitle">{move || lang.get().settings_appearance_desc()}</p>
                            </div>

                            <div class="pref-box">
                                // Language Selection
                                <div class="pref-row">
                                    <div class="pref-row-meta">
                                        <span class="pref-row-label">{move || lang.get().settings_language()}</span>
                                        <span class="pref-row-desc">{move || lang.get().settings_language_desc()}</span>
                                    </div>
                                    <div class="segmented-control">
                                        <button
                                            type="button"
                                            class=move || if lang.get() == Language::Turkish { "segmented-btn active" } else { "segmented-btn" }
                                            on:click=move |_| select_lang(Language::Turkish)
                                        >
                                            "TR"
                                        </button>
                                        <button
                                            type="button"
                                            class=move || if lang.get() == Language::English { "segmented-btn active" } else { "segmented-btn" }
                                            on:click=move |_| select_lang(Language::English)
                                        >
                                            "EN"
                                        </button>
                                    </div>
                                </div>

                                // Theme Mode
                                <div class="pref-row">
                                    <div class="pref-row-meta">
                                        <span class="pref-row-label">{move || lang.get().settings_theme_mode()}</span>
                                        <span class="pref-row-desc">{move || lang.get().settings_theme_mode_desc()}</span>
                                    </div>
                                    <div class="segmented-control">
                                        <button
                                            type="button"
                                            class=move || if theme_mode.get() == "system" { "segmented-btn active" } else { "segmented-btn" }
                                            on:click=move |_| select_theme_mode("system")
                                        >
                                            {move || lang.get().theme_system()}
                                        </button>
                                        <button
                                            type="button"
                                            class=move || if theme_mode.get() == "light" { "segmented-btn active" } else { "segmented-btn" }
                                            on:click=move |_| select_theme_mode("light")
                                        >
                                            {move || lang.get().theme_light()}
                                        </button>
                                        <button
                                            type="button"
                                            class=move || if theme_mode.get() == "dark" { "segmented-btn active" } else { "segmented-btn" }
                                            on:click=move |_| select_theme_mode("dark")
                                        >
                                            {move || lang.get().theme_dark()}
                                        </button>
                                    </div>
                                </div>

                                // UI Scale
                                <div class="pref-row">
                                    <div class="pref-row-meta">
                                        <span class="pref-row-label">{move || lang.get().settings_ui_scale()}</span>
                                        <span class="pref-row-desc">{move || lang.get().settings_ui_scale_desc()}</span>
                                    </div>
                                    <div class="segmented-control">
                                        <button
                                            type="button"
                                            class=move || if ui_scale.get() == "90" { "segmented-btn active" } else { "segmented-btn" }
                                            on:click=move |_| select_ui_scale("90")
                                        >
                                            "90%"
                                        </button>
                                        <button
                                            type="button"
                                            class=move || if ui_scale.get() == "100" { "segmented-btn active" } else { "segmented-btn" }
                                            on:click=move |_| select_ui_scale("100")
                                        >
                                            "100%"
                                        </button>
                                        <button
                                            type="button"
                                            class=move || if ui_scale.get() == "110" { "segmented-btn active" } else { "segmented-btn" }
                                            on:click=move |_| select_ui_scale("110")
                                        >
                                            "110%"
                                        </button>
                                        <button
                                            type="button"
                                            class=move || if ui_scale.get() == "125" { "segmented-btn active" } else { "segmented-btn" }
                                            on:click=move |_| select_ui_scale("125")
                                        >
                                            "125%"
                                        </button>
                                        <button
                                            type="button"
                                            class=move || if ui_scale.get() == "150" { "segmented-btn active" } else { "segmented-btn" }
                                            on:click=move |_| select_ui_scale("150")
                                        >
                                            "150%"
                                        </button>
                                    </div>
                                </div>

                                // Custom Colors Checkbox
                                <div class="pref-row">
                                    <div class="pref-row-meta">
                                        <span class="pref-row-label">{move || lang.get().settings_custom_enable()}</span>
                                        <span class="pref-row-desc">{move || lang.get().settings_custom_theme_desc()}</span>
                                    </div>
                                    <input
                                        type="checkbox"
                                        class="native-checkbox"
                                        prop:checked=move || custom_theme_enabled.get()
                                        on:change=move |ev| {
                                            let checked = event_target_checked(&ev);
                                            toggle_custom_theme(checked);
                                        }
                                    />
                                </div>

                                {move || if custom_theme_enabled.get() {
                                    view! {
                                        <>
                                            <div class="pref-row">
                                                <div class="pref-row-meta">
                                                    <span class="pref-row-label">{lang.get().settings_custom_window_bg()}</span>
                                                </div>
                                                <div class="color-picker-control">
                                                    <input
                                                        type="color"
                                                        class="color-swatch-input"
                                                        prop:value=move || to_valid_hex_7(&custom_window_bg.get(), "#232629")
                                                        on:input=move |ev| {
                                                            let val = event_target_value(&ev);
                                                            set_custom_window_bg.set(val.clone());
                                                            set_storage_item("aksync_custom_window_bg", &val);
                                                        }
                                                    />
                                                    <input
                                                        type="text"
                                                        class="color-hex-input"
                                                        prop:value=move || custom_window_bg.get()
                                                        on:input=move |ev| {
                                                            let val = event_target_value(&ev);
                                                            set_custom_window_bg.set(val.clone());
                                                            set_storage_item("aksync_custom_window_bg", &val);
                                                        }
                                                    />
                                                </div>
                                            </div>

                                            <div class="pref-row">
                                                <div class="pref-row-meta">
                                                    <span class="pref-row-label">{lang.get().settings_custom_card_bg()}</span>
                                                </div>
                                                <div class="color-picker-control">
                                                    <input
                                                        type="color"
                                                        class="color-swatch-input"
                                                        prop:value=move || to_valid_hex_7(&custom_card_bg.get(), "#31363b")
                                                        on:input=move |ev| {
                                                            let val = event_target_value(&ev);
                                                            set_custom_card_bg.set(val.clone());
                                                            set_storage_item("aksync_custom_card_bg", &val);
                                                        }
                                                    />
                                                    <input
                                                        type="text"
                                                        class="color-hex-input"
                                                        prop:value=move || custom_card_bg.get()
                                                        on:input=move |ev| {
                                                            let val = event_target_value(&ev);
                                                            set_custom_card_bg.set(val.clone());
                                                            set_storage_item("aksync_custom_card_bg", &val);
                                                        }
                                                    />
                                                </div>
                                            </div>

                                            <div class="pref-row">
                                                <div class="pref-row-meta">
                                                    <span class="pref-row-label">{lang.get().settings_custom_accent()}</span>
                                                </div>
                                                <div class="color-picker-control">
                                                    <input
                                                        type="color"
                                                        class="color-swatch-input"
                                                        prop:value=move || to_valid_hex_7(&custom_accent_color.get(), "#3daee9")
                                                        on:input=move |ev| {
                                                            let val = event_target_value(&ev);
                                                            set_custom_accent_color.set(val.clone());
                                                            set_storage_item("aksync_custom_accent_color", &val);
                                                        }
                                                    />
                                                    <input
                                                        type="text"
                                                        class="color-hex-input"
                                                        prop:value=move || custom_accent_color.get()
                                                        on:input=move |ev| {
                                                            let val = event_target_value(&ev);
                                                            set_custom_accent_color.set(val.clone());
                                                            set_storage_item("aksync_custom_accent_color", &val);
                                                        }
                                                    />
                                                </div>
                                            </div>

                                            <div class="pref-row">
                                                <div class="pref-row-meta">
                                                    <span class="pref-row-label">{lang.get().settings_custom_text()}</span>
                                                </div>
                                                <div class="color-picker-control">
                                                    <input
                                                        type="color"
                                                        class="color-swatch-input"
                                                        prop:value=move || to_valid_hex_7(&custom_text_color.get(), "#eff0f1")
                                                        on:input=move |ev| {
                                                            let val = event_target_value(&ev);
                                                            set_custom_text_color.set(val.clone());
                                                            set_storage_item("aksync_custom_text_color", &val);
                                                        }
                                                    />
                                                    <input
                                                        type="text"
                                                        class="color-hex-input"
                                                        prop:value=move || custom_text_color.get()
                                                        on:input=move |ev| {
                                                            let val = event_target_value(&ev);
                                                            set_custom_text_color.set(val.clone());
                                                            set_storage_item("aksync_custom_text_color", &val);
                                                        }
                                                    />
                                                </div>
                                            </div>

                                            <div class="pref-row" style="justify-content: flex-end;">
                                                <button
                                                    class="btn"
                                                    on:click=reset_to_system_colors
                                                >
                                                    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                                                        <path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/>
                                                    </svg>
                                                    <span>{lang.get().settings_custom_reset()}</span>
                                                </button>
                                            </div>
                                        </>
                                    }.into_view()
                                } else {
                                    ().into_view()
                                }}
                            </div>
                        </div>

                        // Trash & Deletion Protection
                        <div class="content-section">
                            <div class="section-header-block">
                                <h3 class="section-title">{move || lang.get().settings_trash_protection_section()}</h3>
                                <p class="section-subtitle">{move || lang.get().settings_trash_protection_desc()}</p>
                            </div>

                            <div class="pref-box">
                                <div class="pref-row">
                                    <div class="pref-row-meta">
                                        <span class="pref-row-label">{move || lang.get().settings_trash_retention_label()}</span>
                                        <span class="pref-row-desc">{move || lang.get().settings_trash_retention_desc()}</span>
                                    </div>
                                    <input
                                        type="number"
                                        min="0"
                                        max="3650"
                                        class="pref-input"
                                        style="max-width: 110px; text-align: right;"
                                        node_ref=trash_retention_ref
                                        prop:value=trash_retention_days_input
                                        on:input=move |ev| {
                                            safety_dirty.update(|d| d.0 = true);
                                            set_trash_retention_days_input.set(event_target_value(&ev));
                                        }
                                    />
                                </div>

                                <div class="pref-row">
                                    <div class="pref-row-meta">
                                        <span class="pref-row-label">{move || lang.get().settings_trash_max_size_label()}</span>
                                        <span class="pref-row-desc">{move || lang.get().settings_trash_max_size_desc()}</span>
                                    </div>
                                    <input
                                        type="number"
                                        min="0"
                                        max="1048576"
                                        class="pref-input"
                                        style="max-width: 110px; text-align: right;"
                                        node_ref=trash_max_size_ref
                                        prop:value=trash_max_size_mb_input
                                        on:input=move |ev| {
                                            safety_dirty.update(|d| d.1 = true);
                                            set_trash_max_size_mb_input.set(event_target_value(&ev));
                                        }
                                    />
                                </div>

                                <div class="pref-row">
                                    <div class="pref-row-meta">
                                        <span class="pref-row-label">{move || lang.get().settings_max_delete_label()}</span>
                                        <span class="pref-row-desc">{move || lang.get().settings_max_delete_desc()}</span>
                                    </div>
                                    <input
                                        type="number"
                                        min="0"
                                        max="1000000"
                                        class="pref-input"
                                        style="max-width: 110px; text-align: right;"
                                        node_ref=max_delete_ref
                                        prop:value=max_delete_threshold_input
                                        on:input=move |ev| {
                                            safety_dirty.update(|d| d.2 = true);
                                            set_max_delete_threshold_input.set(event_target_value(&ev));
                                        }
                                    />
                                </div>

                                <div class="pref-row">
                                    <div class="pref-row-meta">
                                        <span class="pref-row-label">{move || lang.get().settings_trash_usage_label()}</span>
                                        <span class="pref-row-desc">
                                            {move || {
                                                if trash_loading.get() {
                                                    "...".to_string()
                                                } else {
                                                    let st = trash_stats.get();
                                                    let size_str = format_bytes(st.total_bytes);
                                                    lang.get().settings_trash_usage_summary(st.file_count, &size_str)
                                                }
                                            }}
                                        </span>
                                    </div>
                                    <div style="display: flex; align-items: center; gap: 0.45rem;">
                                        <button
                                            type="button"
                                            class="btn"
                                            disabled=move || trash_loading.get() || trash_emptying.get()
                                            on:click=move |_| refresh_trash_stats_on_demand()
                                        >
                                            <svg class=move || if trash_loading.get() { "spin-anim" } else { "" } width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                                                <path d="M21 12a9 9 0 0 0-9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/><path d="M3 12a9 9 0 0 0 9 9 9.75 9.75 0 0 0 6.74-2.74L21 16"/><path d="M16 21h5v-5"/>
                                            </svg>
                                            <span>{move || lang.get().settings_trash_refresh_btn()}</span>
                                        </button>
                                        <button
                                            type="button"
                                            class="btn"
                                            disabled=move || {
                                                trash_loading.get()
                                                    || trash_emptying.get()
                                                    || trash_stats.get().file_count == 0
                                                    || matches!(
                                                        status.get().state,
                                                        SyncState::Locked | SyncState::SetupRequired | SyncState::Offline
                                                    )
                                            }
                                            on:click=on_empty_trash
                                        >
                                            {move || if trash_emptying.get() {
                                                view! { <span class="spinner"></span> <span>{lang.get().settings_emptying_trash_btn()}</span> }.into_view()
                                            } else {
                                                view! {
                                                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                                                        <path d="M3 6h18"/><path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/><path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/>
                                                    </svg>
                                                    <span style=move || if trash_confirming.get() { "color: var(--color-error); font-weight: 600;" } else { "" }>
                                                        {move || if trash_confirming.get() {
                                                            lang.get().settings_empty_trash_confirm_btn()
                                                        } else {
                                                            lang.get().settings_empty_trash_btn()
                                                        }}
                                                    </span>
                                                }.into_view()
                                            }}
                                        </button>
                                    </div>
                                </div>

                                <div class="pref-row" style="justify-content: flex-end;">
                                    <button
                                        type="button"
                                        class="btn btn-primary"
                                        disabled=move || safety_saving.get()
                                        on:click=on_save_safety_settings
                                    >
                                        {move || if safety_saving.get() {
                                            view! { <span class="spinner"></span> <span>{lang.get().settings_save_rules_btn()}</span> }.into_view()
                                        } else {
                                            view! {
                                                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                                                    <path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2z"/><polyline points="17 21 17 13 7 13 7 21"/><polyline points="7 3 7 8 15 8"/>
                                                </svg>
                                                <span>{lang.get().settings_save_rules_btn()}</span>
                                            }.into_view()
                                        }}
                                    </button>
                                </div>

                                {move || safety_feedback_msg.get().map(|(is_err, msg)| {
                                    let msg_class = if is_err { "wizard-status-msg wizard-msg-error" } else { "wizard-status-msg wizard-msg-success" };
                                    view! {
                                        <div class=msg_class style="margin: 0.4rem 0.75rem 0.65rem 0.75rem;">
                                            {msg}
                                        </div>
                                    }
                                })}
                            </div>
                        </div>

                        // Network & Bandwidth
                        <div class="content-section">
                            <div class="section-header-block">
                                <h3 class="section-title">{move || lang.get().settings_network_section()}</h3>
                                <p class="section-subtitle">{move || lang.get().settings_network_desc()}</p>
                            </div>

                            <div class="pref-box">
                                <div class="pref-row">
                                    <div class="pref-row-meta">
                                        <span class="pref-row-label">{move || lang.get().settings_upload_limit_label()}</span>
                                        <span class="pref-row-desc">{move || lang.get().settings_upload_limit_desc()}</span>
                                    </div>
                                    <input
                                        type="number"
                                        min="0"
                                        max="10485760"
                                        class="pref-input"
                                        style="max-width: 120px; text-align: right;"
                                        node_ref=upload_limit_ref
                                        prop:value=upload_limit_input
                                        on:input=move |ev| {
                                            network_dirty.update(|d| d.0 = true);
                                            set_upload_limit_input.set(event_target_value(&ev));
                                        }
                                    />
                                </div>

                                <div class="pref-row">
                                    <div class="pref-row-meta">
                                        <span class="pref-row-label">{move || lang.get().settings_download_limit_label()}</span>
                                        <span class="pref-row-desc">{move || lang.get().settings_download_limit_desc()}</span>
                                    </div>
                                    <input
                                        type="number"
                                        min="0"
                                        max="10485760"
                                        class="pref-input"
                                        style="max-width: 120px; text-align: right;"
                                        node_ref=download_limit_ref
                                        prop:value=download_limit_input
                                        on:input=move |ev| {
                                            network_dirty.update(|d| d.1 = true);
                                            set_download_limit_input.set(event_target_value(&ev));
                                        }
                                    />
                                </div>

                                <div class="pref-row">
                                    <div class="pref-row-meta">
                                        <div style="display: flex; align-items: center; gap: 0.5rem; flex-wrap: wrap;">
                                            <span class="pref-row-label">{move || lang.get().settings_pause_on_metered_label()}</span>
                                            {move || if is_currently_metered.get() {
                                                view! {
                                                    <span class="system-badge" style="font-size: 0.72rem; color: var(--accent-color); border-color: var(--accent-color);">
                                                        {lang.get().settings_metered_badge()}
                                                    </span>
                                                }.into_view()
                                            } else {
                                                ().into_view()
                                            }}
                                        </div>
                                        <span class="pref-row-desc">{move || lang.get().settings_pause_on_metered_desc()}</span>
                                    </div>
                                    <input
                                        type="checkbox"
                                        class="native-checkbox"
                                        prop:checked=move || pause_on_metered.get()
                                        on:change=move |ev| {
                                            network_dirty.update(|d| d.2 = true);
                                            set_pause_on_metered.set(event_target_checked(&ev));
                                        }
                                    />
                                </div>

                                <div class="pref-row" style="justify-content: flex-end;">
                                    <button
                                        type="button"
                                        class="btn btn-primary"
                                        disabled=move || network_saving.get()
                                        on:click=on_save_network_settings
                                    >
                                        {move || if network_saving.get() {
                                            view! { <span class="spinner"></span> <span>{lang.get().settings_save_network_btn()}</span> }.into_view()
                                        } else {
                                            view! {
                                                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                                                    <path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2z"/><polyline points="17 21 17 13 7 13 7 21"/><polyline points="7 3 7 8 15 8"/>
                                                </svg>
                                                <span>{lang.get().settings_save_network_btn()}</span>
                                            }.into_view()
                                        }}
                                    </button>
                                </div>

                                {move || network_feedback_msg.get().map(|(is_err, msg)| {
                                    let msg_class = if is_err { "wizard-status-msg wizard-msg-error" } else { "wizard-status-msg wizard-msg-success" };
                                    view! {
                                        <div class=msg_class style="margin: 0.4rem 0.75rem 0.65rem 0.75rem;">
                                            {msg}
                                        </div>
                                    }
                                })}
                            </div>
                        </div>

                        // Cloud Storage Provider
                        <div class="content-section">
                            <div class="section-header-block">
                                <h3 class="section-title">{move || lang.get().settings_cloud_provider_title()}</h3>
                                <p class="section-subtitle">{move || lang.get().settings_cloud_provider_desc()}</p>
                            </div>

                            <div class="pref-box">
                                <div class="pref-row">
                                    <span class="pref-row-label">{move || lang.get().settings_active_provider_label()}</span>
                                    <span class="system-badge" style="color: var(--color-success); border-color: var(--color-success);">
                                        {move || active_provider_display.get()}
                                    </span>
                                </div>
                                <div class="pref-row">
                                    <span class="pref-row-label">{move || lang.get().settings_active_remote_label()}</span>
                                    <span class="system-badge" style="font-family: ui-monospace, monospace;">
                                        {move || {
                                            let r = active_remote_name.get();
                                            match active_root_prefix.get() {
                                                Some(p) if !p.is_empty() => format!("{r}:{p}"),
                                                _ => format!("{r}:"),
                                            }
                                        }}
                                    </span>
                                </div>

                                <div class="pref-form" style="border-top: 1px solid var(--separator);">
                                    <div
                                        node_ref=provider_form_ref
                                        style="display: contents;"
                                        on:input=move |_| provider_form_dirty.set(true)
                                        on:change=move |_| provider_form_dirty.set(true)
                                    >
                                        <ProviderConfigFields
                                            lang=lang
                                            form=provider_form
                                            is_busy=provider_saving
                                            is_settings=true
                                        />
                                    </div>

                                    <div class="wizard-status-msg" style="background: rgba(229, 165, 10, 0.14); color: var(--color-warning); border: 1px solid rgba(229, 165, 10, 0.35); margin-top: 0;">
                                        {move || lang.get().settings_switch_provider_warning()}
                                    </div>

                                    <div style="display: flex; align-items: center; justify-content: flex-end; margin-top: 0.25rem;">
                                        <button
                                            class="btn btn-primary"
                                            style="display: flex; align-items: center; gap: 0.45rem;"
                                            disabled=move || provider_saving.get()
                                            on:click=on_save_cloud_provider
                                        >
                                            {move || {
                                                let prov = provider_form.selected_provider.get();
                                                if provider_saving.get() {
                                                    view! { <span class="spinner"></span> <span>{provider_loading_label(lang.get(), &prov)}</span> }.into_view()
                                                } else {
                                                    let label = if prov == active_provider_id.get() && matches!(prov.as_str(), "drive" | "onedrive" | "dropbox" | "pcloud" | "box") {
                                                        provider_button_label(lang.get(), &prov)
                                                    } else {
                                                        lang.get().settings_provider_save_btn()
                                                    };
                                                    view! {
                                                        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                                                            <path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2z"/><polyline points="17 21 17 13 7 13 7 21"/><polyline points="7 3 7 8 15 8"/>
                                                        </svg>
                                                        <span>{label}</span>
                                                    }.into_view()
                                                }
                                            }}
                                        </button>
                                    </div>

                                    {move || provider_feedback_msg.get().map(|(is_err, msg)| {
                                        let msg_class = if is_err { "wizard-status-msg wizard-msg-error" } else { "wizard-status-msg wizard-msg-success" };
                                        view! {
                                            <div class=msg_class style="margin-top: 0.25rem;">
                                                {msg}
                                            </div>
                                        }
                                    })}
                                </div>
                            </div>
                        </div>

                        // About AkSync
                        <div class="content-section">
                            <div class="section-header-block">
                                <h3 class="section-title">{move || lang.get().settings_about_section()}</h3>
                                <p class="section-subtitle">{move || lang.get().settings_about_desc()}</p>
                            </div>

                            <div class="pref-box">
                                {move || {
                                    let info_opt = about_info.get();
                                    let version_str = info_opt.as_ref().map(|i| format!("v{}", i.version)).unwrap_or_else(|| "...".to_string());
                                    let authors_str = info_opt.as_ref().map(|i| i.authors.clone()).unwrap_or_else(|| "Akcali & AkSync Contributors".to_string());
                                    let rustc_str = info_opt.as_ref().map(|i| i.rustc_version.clone()).unwrap_or_else(|| "...".to_string());
                                    let build_ts_str = info_opt.as_ref().map(|i| i.build_timestamp.clone()).unwrap_or_else(|| "...".to_string());
                                    let target_profile_str = info_opt.as_ref().map(|i| format!("{} ({})", i.target_triple, i.build_profile)).unwrap_or_else(|| "...".to_string());
                                    let stack_str = info_opt.as_ref().map(|i| i.tech_stack.clone()).unwrap_or_else(|| "...".to_string());
                                    let license_str = info_opt.as_ref().map(|i| i.license.clone()).unwrap_or_else(|| "BSD-2-Clause".to_string());
                                    let repo_url = info_opt.as_ref().map(|i| i.repository_url.clone()).unwrap_or_else(|| "https://github.com/wamuufan/Aksync".to_string());

                                    view! {
                                        <>
                                            <div class="pref-row">
                                                <span class="pref-row-label">{lang.get().settings_about_version_label()}</span>
                                                <span class="system-badge" style="font-family: ui-monospace, monospace;">{version_str}</span>
                                            </div>
                                            <div class="pref-row">
                                                <span class="pref-row-label">{lang.get().settings_about_author_label()}</span>
                                                <span class="pref-row-desc" style="font-size: 0.82rem; color: var(--text-primary);">{authors_str}</span>
                                            </div>
                                            <div class="pref-row">
                                                <span class="pref-row-label">{lang.get().settings_about_compiler_label()}</span>
                                                <span class="pref-row-desc" style="font-family: ui-monospace, monospace; font-size: 0.78rem;">{rustc_str}</span>
                                            </div>
                                            <div class="pref-row">
                                                <span class="pref-row-label">{lang.get().settings_about_build_time_label()}</span>
                                                <span class="pref-row-desc" style="font-family: ui-monospace, monospace; font-size: 0.78rem;">{build_ts_str}</span>
                                            </div>
                                            <div class="pref-row">
                                                <span class="pref-row-label">{lang.get().settings_about_target_label()}</span>
                                                <span class="pref-row-desc" style="font-family: ui-monospace, monospace; font-size: 0.78rem;">{target_profile_str}</span>
                                            </div>
                                            <div class="pref-row">
                                                <span class="pref-row-label">{lang.get().settings_about_stack_label()}</span>
                                                <span class="pref-row-desc" style="font-size: 0.78rem; text-align: right; max-width: 65%;">{stack_str}</span>
                                            </div>
                                            <div class="pref-row">
                                                <span class="pref-row-label">{lang.get().settings_about_license_label()}</span>
                                                <span class="system-badge" style="font-family: ui-monospace, monospace;">{license_str}</span>
                                            </div>
                                            <div class="pref-row" style="justify-content: space-between; flex-wrap: wrap; gap: 0.5rem;">
                                                <button
                                                    type="button"
                                                    class="btn"
                                                    on:click=move |_| on_open_external(repo_url.clone())
                                                >
                                                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                                                        <path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" x2="21" y1="14" y2="3"/>
                                                    </svg>
                                                    <span>{lang.get().settings_about_repo_btn()}</span>
                                                </button>
                                                <button
                                                    type="button"
                                                    class="btn btn-primary"
                                                    disabled=move || update_checking.get()
                                                    on:click=on_check_updates
                                                >
                                                    {move || if update_checking.get() {
                                                        view! { <span class="spinner"></span> <span>{lang.get().settings_about_checking_updates_btn()}</span> }.into_view()
                                                    } else {
                                                        view! {
                                                            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                                                                <path d="M21 12a9 9 0 0 0-9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/><path d="M3 12a9 9 0 0 0 9 9 9.75 9.75 0 0 0 6.74-2.74L21 16"/><path d="M16 21h5v-5"/>
                                                            </svg>
                                                            <span>{lang.get().settings_about_check_updates_btn()}</span>
                                                        }.into_view()
                                                    }}
                                                </button>
                                            </div>
                                        </>
                                    }
                                }}

                                {move || update_result.get().map(|res| match res {
                                    Ok(info) if info.update_available => {
                                        let release_url = info.release_url.clone();
                                        view! {
                                            <div class="wizard-status-msg wizard-msg-success" style="margin: 0.4rem 0.75rem 0.65rem 0.75rem; display: flex; align-items: center; justify-content: space-between; gap: 0.6rem; flex-wrap: wrap;">
                                                <span>{lang.get().settings_about_update_available(&info.latest_version)}</span>
                                                <button
                                                    type="button"
                                                    class="btn"
                                                    on:click=move |_| on_open_external(release_url.clone())
                                                >
                                                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                                                        <path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" x2="21" y1="14" y2="3"/>
                                                    </svg>
                                                    <span>{lang.get().settings_about_view_release_btn()}</span>
                                                </button>
                                            </div>
                                        }.into_view()
                                    }
                                    Ok(info) => {
                                        view! {
                                            <div class="wizard-status-msg wizard-msg-success" style="margin: 0.4rem 0.75rem 0.65rem 0.75rem;">
                                                {lang.get().settings_about_up_to_date(&info.current_version)}
                                            </div>
                                        }.into_view()
                                    }
                                    Err(err) => {
                                        let translated = lang.get().translate_error(&err);
                                        view! {
                                            <div class="wizard-status-msg wizard-msg-error" style="margin: 0.4rem 0.75rem 0.65rem 0.75rem;">
                                                {translated}
                                            </div>
                                        }.into_view()
                                    }
                                })}
                            </div>
                        </div>
                    </div>
                </main>
            </div>
        </div>
    }
}
