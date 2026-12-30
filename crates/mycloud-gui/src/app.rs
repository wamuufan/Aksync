use crate::appearance_section::AppearanceSection;
use crate::folder_settings::{EditedFolder, FolderSettingsDialog};
use crate::i18n::{tr, Language};
use crate::icons::Icon;
use crate::settings_draft::{SaveBar, SettingsDraft};
use crate::setup_wizard::{
    non_empty_opt, provider_button_label, provider_loading_label, remote_address,
    ProviderConfigFields, ProviderFormState, SetupWizard,
};
use crate::tauri_bridge::{
    self, AboutInfoPayload, AllFolderSettings, CustomSyncFolder, DaemonStatusPayload,
    FolderSettings, SyncDetailsPayload, SyncFolderInfo, SyncIssueEntry, SyncState, TransferStats,
    TrashStatsPayload, UpdateCheckPayload,
};
use crate::theme::provide_theme;
use crate::widgets::{
    ActionRow, ButtonLabel, ConfirmDialog, Disclosure, EmptyState, Field, Group, NavItem, Notice,
    NoticeKind, NumberRow, OutcomeNotice, Row, Select, SelectRow, Sidebar, Spinner, SwitchRow,
};
use leptos::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    SyncFolders,
    Activity,
    VaultSecurity,
    AppSettings,
}

impl ActiveTab {
    /// The page named behind the `#` of the address, for example by the theme check
    fn from_address() -> Self {
        let hash = leptos::web_sys::window().and_then(|window| window.location().hash().ok());
        match hash.as_deref() {
            Some("#activity") => Self::Activity,
            Some("#security") => Self::VaultSecurity,
            Some("#settings") => Self::AppSettings,
            _ => Self::SyncFolders,
        }
    }
}

pub(crate) fn format_bytes(bytes: u64) -> String {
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

pub(crate) fn get_storage_item(key: &str) -> Option<String> {
    let win = leptos::web_sys::window()?;
    let storage =
        js_sys::Reflect::get(&win, &wasm_bindgen::JsValue::from_str("localStorage")).ok()?;
    let val = js_sys::Reflect::get(&storage, &wasm_bindgen::JsValue::from_str(key)).ok()?;
    val.as_string()
}

pub(crate) fn set_storage_item(key: &str, val: &str) {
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

pub(crate) fn is_document_hidden() -> bool {
    leptos::web_sys::window()
        .and_then(|w| w.document())
        .map(|d| d.hidden())
        .unwrap_or(false)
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct StatusView {
    dot_class: &'static str,
    label: String,
    hint: Option<&'static str>,
}

fn status_view(st: &DaemonStatusPayload, lang: Language) -> StatusView {
    match &st.state {
        SyncState::SetupRequired => StatusView {
            dot_class: "dot warning",
            label: lang.state_setup_required().to_string(),
            hint: None,
        },
        SyncState::Locked => StatusView {
            dot_class: "dot",
            label: lang.state_locked().to_string(),
            hint: Some(lang.state_locked_hint()),
        },
        SyncState::Connecting => match st.sync.as_ref().and_then(|sync| sync.opening) {
            Some(opening) => StatusView {
                dot_class: "dot busy-dot",
                label: lang.status_opening(&opening),
                hint: Some(lang.status_opening_hint()),
            },
            None => StatusView {
                dot_class: "dot busy-dot",
                label: lang.state_connecting().to_string(),
                hint: None,
            },
        },
        SyncState::Paused => StatusView {
            dot_class: "dot",
            label: lang.state_paused().to_string(),
            hint: Some(lang.state_paused_hint()),
        },
        SyncState::Offline => StatusView {
            dot_class: "dot",
            label: lang.state_offline().to_string(),
            hint: Some(lang.state_offline_hint()),
        },
        SyncState::Error(err) => StatusView {
            dot_class: "dot error",
            label: lang.translate_error(err),
            hint: None,
        },
        SyncState::Idle | SyncState::Syncing => {
            if let Some(ref summary) = st.sync {
                if summary.cloud_unreachable {
                    return StatusView {
                        dot_class: "dot warning",
                        label: lang.status_cloud_unreachable(summary.pending_files),
                        hint: Some(lang.status_cloud_unreachable_hint()),
                    };
                }
                if summary.problems > 0 {
                    return StatusView {
                        dot_class: "dot warning",
                        label: lang.status_problems_count(summary.problems),
                        hint: None,
                    };
                }
                if summary.pending_files > 0 || summary.verifying_files > 0 {
                    let uploading_files = summary
                        .pending_files
                        .saturating_sub(summary.verifying_files);
                    if uploading_files == 0 {
                        let count = summary.pending_files.max(summary.verifying_files);
                        return StatusView {
                            dot_class: "dot busy-dot",
                            label: lang.status_verifying_uploaded(count),
                            hint: Some(lang.status_verifying_uploaded_hint()),
                        };
                    }
                    let uploading_bytes = summary
                        .pending_bytes
                        .saturating_sub(summary.verifying_bytes);
                    let size = format_bytes(uploading_bytes);
                    let label = if summary.verifying_files > 0 {
                        lang.status_uploading_and_verifying(
                            uploading_files,
                            &size,
                            summary.verifying_files,
                        )
                    } else {
                        lang.status_uploading_left(uploading_files, &size)
                    };
                    return StatusView {
                        dot_class: "dot busy-dot",
                        label,
                        hint: Some(lang.status_uploading_hint()),
                    };
                }
            }
            if matches!(st.state, SyncState::Syncing) {
                StatusView {
                    dot_class: "dot busy-dot",
                    label: lang.state_syncing().to_string(),
                    hint: None,
                }
            } else if st
                .sync
                .as_ref()
                .is_some_and(|summary| summary.last_complete_secs.is_some())
            {
                StatusView {
                    dot_class: "dot idle",
                    label: lang.state_idle().to_string(),
                    hint: None,
                }
            } else {
                StatusView {
                    dot_class: "dot",
                    label: lang.status_not_checked_yet().to_string(),
                    hint: Some(lang.status_not_checked_yet_hint()),
                }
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
    settings_draft: SettingsDraft,
    folder_settings: RwSignal<Option<AllFolderSettings>>,
    set_is_currently_metered: WriteSignal<bool>,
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
            self.settings_draft.load_safety(&safety);
        }

        if let Ok(net) = tauri_bridge::get_network_settings().await {
            self.settings_draft.load_network(&net);
            self.set_is_currently_metered.set(net.is_currently_metered);
        }

        match tauri_bridge::get_folder_settings().await {
            Ok(settings) => self.folder_settings.set(Some(settings)),
            Err(err) => leptos::logging::warn!("Failed to load the settings of folders: {err}"),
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
    let appearance = provide_theme();
    #[cfg(debug_assertions)]
    if crate::gallery::is_requested() {
        return view! { <crate::gallery::Gallery/> }.into_view();
    }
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
    let (active_tab, set_active_tab) = create_signal(ActiveTab::from_address());
    let (is_initialized, set_is_initialized) = create_signal(false);
    let (is_setup_done, set_setup_done_signal) = create_signal(false);
    let recovery_key_pending = create_rw_signal(false);
    let set_is_setup_done = SetupDoneSetter {
        done: set_setup_done_signal,
        recovery_key_pending,
    };

    // Keyboard shortcuts listener (Ctrl + / Ctrl - / Ctrl 0) with cleanup on unmount
    if let Some(win) = leptos::web_sys::window() {
        let cb = wasm_bindgen::closure::Closure::<dyn Fn(web_sys::KeyboardEvent)>::new(
            move |ev: web_sys::KeyboardEvent| {
                if ev.ctrl_key() || ev.meta_key() {
                    match ev.key().as_str() {
                        "+" | "=" => appearance.enlarge(1),
                        "-" | "_" => appearance.enlarge(-1),
                        "0" => appearance.reset_scale(),
                        _ => return,
                    }
                    ev.prevent_default();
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
        auto_unlock_waiting: false,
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

    // Everything in the settings that is saved together
    let settings_draft = SettingsDraft::new();
    let folder_settings = create_rw_signal(None::<AllFolderSettings>);
    let edited_folder = create_rw_signal(None::<EditedFolder>);
    let (trash_stats, set_trash_stats) = create_signal(TrashStatsPayload::default());
    let (trash_loading, set_trash_loading) = create_signal(false);
    let (trash_emptying, set_trash_emptying) = create_signal(false);
    let (safety_feedback_msg, set_safety_feedback_msg) =
        create_signal(Option::<(bool, String)>::None);

    let (is_currently_metered, set_is_currently_metered) = create_signal(false);

    // About AkSync & manual GitHub update check signals
    let (about_info, set_about_info) = create_signal(Option::<AboutInfoPayload>::None);
    let (update_checking, set_update_checking) = create_signal(false);
    let (update_result, set_update_result) =
        create_signal(Option::<Result<UpdateCheckPayload, String>>::None);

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
    let status_memo = create_memo(move |_| status_view(&status.get(), lang.get()));
    let status_dot_class = create_memo(move |_| status_memo.get().dot_class);
    let status_label_text = create_memo(move |_| status_memo.get().label);
    let status_hint_text = create_memo(move |_| status_memo.get().hint);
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
            status_tooltip: Some(status_label_text.get()),
        };
        leptos::spawn_local(async move {
            if let Err(err) = tauri_bridge::set_tray_labels(labels).await {
                leptos::logging::warn!("Failed to update tray labels: {err}");
            }
        });
    });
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
        settings_draft,
        folder_settings,
        set_is_currently_metered,
        set_about_info,
        details_loader,
    };

    let direction_questions = create_rw_signal(Vec::<tauri_bridge::DirectionQuestion>::new());
    let refresh_direction_questions = move || async move {
        if let Ok(questions) = tauri_bridge::get_direction_questions().await {
            if direction_questions.with_untracked(|known| *known != questions) {
                direction_questions.set(questions);
            }
        }
    };
    let (new_folders_upload_only, set_new_folders_upload_only) = create_signal(true);
    let load_new_folders_direction = move || async move {
        if let Ok(upload_only) = tauri_bridge::get_new_folders_upload_only().await {
            set_new_folders_upload_only.set(upload_only);
        }
    };
    let (file_manager_places, set_file_manager_places) = create_signal(false);
    let load_file_manager_places = move || async move {
        if let Ok(enabled) = tauri_bridge::get_file_manager_places().await {
            set_file_manager_places.set(enabled);
        }
    };
    let (auto_unlock_enabled, set_auto_unlock_enabled) = create_signal(false);
    let (auto_unlock_available, set_auto_unlock_available) = create_signal(false);
    let (auto_unlock_loaded, set_auto_unlock_loaded) = create_signal(false);
    let (auto_unlock_saving, set_auto_unlock_saving) = create_signal(false);
    let (auto_unlock_error, set_auto_unlock_error) = create_signal(Option::<String>::None);
    let load_auto_unlock = move || async move {
        match tauri_bridge::get_auto_unlock().await {
            Ok(info) => {
                set_auto_unlock_enabled.set(info.enabled);
                set_auto_unlock_available.set(info.available);
                set_auto_unlock_loaded.set(true);
            }
            Err(err) => {
                leptos::logging::warn!("Failed to load automatic unlock state: {err}");
            }
        }
    };
    let on_toggle_auto_unlock = move |enabled: bool| {
        if auto_unlock_saving.get_untracked() {
            return;
        }
        set_auto_unlock_saving.set(true);
        set_auto_unlock_error.set(None);
        leptos::spawn_local(async move {
            match tauri_bridge::set_auto_unlock(enabled).await {
                Ok(info) => {
                    set_auto_unlock_enabled.set(info.enabled);
                    set_auto_unlock_available.set(info.available);
                    set_auto_unlock_loaded.set(true);
                }
                Err(err) => {
                    // Also without a change: the click already moved the switch, this puts it back
                    set_auto_unlock_enabled.set(
                        err != "auto_unlock_off_delete_failed"
                            && auto_unlock_enabled.get_untracked(),
                    );
                    set_auto_unlock_error.set(Some(err));
                    load_auto_unlock().await;
                }
            }
            set_auto_unlock_saving.set(false);
        });
    };
    let on_directions_answered = Callback::new(move |()| data_loader.spawn_load());

    // Single unified initialization and adaptive polling sequence
    create_effect(move |_| {
        leptos::spawn_local(async move {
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
            load_new_folders_direction().await;
            load_file_manager_places().await;
            load_auto_unlock().await;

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
                refresh_direction_questions().await;

                let tr = tauri_bridge::get_transfer_stats().await;
                set_stats.set(tr);
            }
        });
    });

    // Window focus and visibility listeners to refresh the daemon status immediately
    if let Some(win) = leptos::web_sys::window() {
        let focus_cb = wasm_bindgen::closure::Closure::<dyn Fn()>::new(move || {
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
                Ok(_) => {
                    set_home_folders_error.set(None);
                    // A new folder has got the default direction
                    if let Ok(folders) = tauri_bridge::get_sync_folders().await {
                        set_sync_folders.set(folders);
                    }
                }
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
                    if let Ok(settings) = tauri_bridge::get_folder_settings().await {
                        folder_settings.set(Some(settings));
                    }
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

    let is_asking_to_empty_trash = create_rw_signal(false);
    let on_empty_trash = move |()| {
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

    let on_settings_saved = move |()| {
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

    let t = move |text: fn(&Language) -> &'static str| tr(lang, text);
    let own_settings_badge = move |scope: &'static str, folder: String| {
        let has_own = create_memo(move |_| {
            folder_settings.with(|all| {
                let own = all.as_ref().map(|all| all.of(scope, &folder));
                own.is_some_and(|own| own != FolderSettings::default())
            })
        });
        move || {
            has_own.get().then(|| {
                view! { <span class="badge accent">{t(Language::folder_settings_badge)}</span> }
            })
        }
    };
    let settings_button = move |folder: EditedFolder| {
        view! {
            <button
                class="flat"
                title=t(Language::folder_settings_btn)
                aria-label=t(Language::folder_settings_btn)
                on:click=move |_| edited_folder.set(Some(folder.clone()))
            >
                {Icon::Gear}
            </button>
        }
    };
    let is_state = move |test: fn(&SyncState) -> bool| status.with(|status| test(&status.state));
    let is_unlocked_view = create_memo(move |_| {
        is_initialized.get()
            && is_setup_done.get()
            && !is_state(|state| matches!(state, SyncState::Locked | SyncState::SetupRequired))
    });
    let is_tab = move |tab: ActiveTab| Signal::derive(move || active_tab.get() == tab);
    let open_settings = move |()| {
        set_active_tab.set(ActiveTab::AppSettings);
        refresh_trash_stats_on_demand();
        if !provider_saving.get_untracked() {
            provider_form_dirty.set(false);
        }
        data_loader.spawn_load();
    };
    // `None` while the size of the storage is not known
    let used_storage = create_memo(move |_| {
        let is_connecting = is_state(|state| matches!(state, SyncState::Connecting));
        stats.with(|stats| {
            (!is_connecting && stats.storage_total > 0)
                .then_some((stats.storage_used, stats.storage_total))
        })
    });
    let storage_text = move || {
        let label = lang.get().storage_short_label();
        match used_storage.get() {
            Some((used, total)) => {
                format!("{label}: {} / {}", format_bytes(used), format_bytes(total))
            }
            // S3 never tells a size
            None if active_provider_id.get() == "s3" => format!("{label}: —"),
            None => format!("{label}: …"),
        }
    };
    let used_percent = move || {
        let (used, total) = used_storage.get()?;
        Some((used as f64 / total as f64 * 100.0).min(100.0))
    };
    let speed_text = move || {
        stats.with(|stats| {
            (stats.download_speed > 0 || stats.upload_speed > 0).then(|| {
                let (down, up) = (stats.download_speed, stats.upload_speed);
                format!("↓ {} ↑ {}", format_speed(down), format_speed(up))
            })
        })
    };
    let waiting_row = move || view! { <div class="busy"><Spinner/></div> };
    let more_row = move |remaining: u64| {
        (remaining > 0).then(|| {
            view! {
                <div class="list-row">
                    <small>{move || lang.get().sync_and_more(remaining)}</small>
                </div>
            }
        })
    };
    let toggle_skipped = move |()| {
        let next = !skipped_expanded.get_untracked();
        skipped_expanded.set(next);
        let key = issue_counts.get_untracked();
        if next && sync_details_loaded_key.get_untracked() != Some(key) {
            details_loader.spawn_fetch(key);
        }
    };
    let outcome_of = |error: ReadSignal<Option<String>>| {
        Signal::derive(move || error.get().map(|message| (true, message)))
    };
    let translated = move |error: ReadSignal<Option<String>>| {
        Signal::derive(move || {
            let lang = lang.get();
            error.get().map(|e| (true, lang.translate_error(&e)))
        })
    };

    view! {
        // First start
        <div class="centered" hidden=move || !is_initialized.get() || is_setup_done.get()>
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

        // Locked vault
        <div
            class="centered"
            hidden=move || {
                !is_initialized.get()
                    || !is_setup_done.get()
                    || !is_state(|state| matches!(state, SyncState::Locked))
            }
        >
            <div>
                <header>
                    {Icon::Lock}
                    <h1>{t(Language::vault_locked_title)}</h1>
                    <p class="muted">{t(Language::vault_locked_subtitle)}</p>
                </header>
                {move || {
                    status.get().auto_unlock_waiting.then(|| {
                        view! {
                            <Notice
                                kind=NoticeKind::Info
                                text=t(Language::vault_auto_unlock_waiting)
                            />
                        }
                    })
                }}
                {move || if recovery_mode.get() {
                    view! {
                        <input
                            type="text"
                            placeholder=t(Language::recovery_key_placeholder)
                            prop:value=recovery_key_input
                            on:input=move |ev| set_recovery_key_input.set(event_target_value(&ev))
                        />
                        <input
                            type="password"
                            placeholder=t(Language::new_password_placeholder)
                            prop:value=recovery_new_pw
                            on:input=move |ev| set_recovery_new_pw.set(event_target_value(&ev))
                            on:keydown=move |ev| on_enter(&ev, on_recover_vault)
                        />
                        <OutcomeNotice outcome=translated(recovery_error)/>
                        <button
                            class="primary"
                            disabled=move || {
                                recovery_loading.get()
                                    || recovery_key_input.get().trim().is_empty()
                                    || recovery_new_pw.get().is_empty()
                            }
                            on:click=move |_| on_recover_vault()
                        >
                            <ButtonLabel icon=Icon::Key text=t(Language::recover_vault_btn) busy=recovery_loading/>
                        </button>
                        <button
                            class="flat"
                            on:click=move |_| {
                                set_unlock_error.set(None);
                                set_recovery_mode.set(false);
                            }
                        >
                            {t(Language::back_to_unlock_link)}
                        </button>
                    }
                } else {
                    view! {
                        <input
                            type="password"
                            placeholder=t(Language::unlock_placeholder)
                            prop:value=unlock_password
                            autofocus=true
                            node_ref=password_input_ref
                            on:input=move |ev| set_unlock_password.set(event_target_value(&ev))
                            on:keydown=move |ev| on_enter(&ev, on_unlock_vault)
                        />
                        <OutcomeNotice outcome=translated(unlock_error)/>
                        <button
                            class="primary"
                            disabled=move || unlock_loading.get() || unlock_password.get().is_empty()
                            on:click=move |_| on_unlock_vault()
                        >
                            <ButtonLabel
                                icon=Icon::Unlock
                                text=move || if unlock_loading.get() {
                                    lang.get().unlocking_btn()
                                } else {
                                    lang.get().unlock_btn()
                                }
                                busy=unlock_loading
                            />
                        </button>
                        <button
                            class="flat"
                            on:click=move |_| {
                                set_unlock_error.set(None);
                                set_recovery_mode.set(true);
                            }
                        >
                            {t(Language::forgot_password_link)}
                        </button>
                    }
                }}
            </div>
        </div>

        // Unlocked vault
        <div class="workspace" hidden=move || !is_unlocked_view.get()>
            <aside>
                <Sidebar label=t(Language::nav_pages)>
                    <NavItem
                        label=t(Language::nav_sync_folders)
                        icon=Icon::Sync
                        active=is_tab(ActiveTab::SyncFolders)
                        on_select=move |()| set_active_tab.set(ActiveTab::SyncFolders)
                    />
                    <NavItem
                        label=t(Language::nav_activity)
                        icon=Icon::Activity
                        active=is_tab(ActiveTab::Activity)
                        on_select=move |()| set_active_tab.set(ActiveTab::Activity)
                    />
                    <NavItem
                        label=t(Language::nav_vault_security)
                        icon=Icon::Shield
                        active=is_tab(ActiveTab::VaultSecurity)
                        on_select=move |()| {
                            set_active_tab.set(ActiveTab::VaultSecurity);
                            set_auto_unlock_error.set(None);
                            leptos::spawn_local(async move {
                                load_auto_unlock().await;
                            });
                        }
                    />
                    <NavItem
                        label=t(Language::nav_app_settings)
                        icon=Icon::Gear
                        active=is_tab(ActiveTab::AppSettings)
                        on_select=open_settings
                    />
                </Sidebar>
                <div class="storage">
                    <div>
                        <span>{storage_text}</span>
                        <span>{move || used_percent().map(|percent| lang.get().percent(percent.round() as u8))}</span>
                    </div>
                    <progress max="100" prop:value=move || used_percent().unwrap_or(0.0)></progress>
                    <button on:click=on_lock_vault>
                        <ButtonLabel icon=Icon::Lock text=t(Language::lock_vault_btn)/>
                    </button>
                </div>
            </aside>

            <main>
                <div class="page" hidden=move || active_tab.get() != ActiveTab::SyncFolders>
                    <div class="toolbar">
                        <div class="status">
                            <span class=status_dot_class></span>
                            <div>
                                <strong>{status_label_text}</strong>
                                {move || status_hint_text.get().map(|text| view! { <div class="muted">{text}</div> })}
                                {move || speed_text().map(|text| view! { <div class="muted">{text}</div> })}
                            </div>
                        </div>
                        <div class="toolbar-actions">
                            <button on:click=on_open_folder>
                                <ButtonLabel icon=Icon::Folder text=t(Language::open_folder_btn)/>
                            </button>
                            <button disabled=move || is_paused.get() on:click=on_sync_now>
                                <ButtonLabel
                                    icon=Icon::Sync
                                    text=t(Language::sync_now_btn)
                                    busy=is_syncing_anim
                                />
                            </button>
                            <button on:click=on_toggle_pause>
                                {move || if is_paused.get() {
                                    view! { <ButtonLabel icon=Icon::Play text=t(Language::resume_short_btn)/> }
                                } else {
                                    view! { <ButtonLabel icon=Icon::Pause text=t(Language::pause_short_btn)/> }
                                }}
                            </button>
                        </div>
                    </div>

                    // Rebuilt only when the counts change
                    {move || {
                        let (problem_count, _) = issue_counts.get();
                        (problem_count > 0).then(|| view! {
                            <section class="section">
                                <h2>{t(Language::sync_problems_title)}</h2>
                                <p class="muted">{move || lang.get().status_problems_count(problem_count)}</p>
                                <div class="list">
                                    {move || {
                                        let items = problem_items.get();
                                        if items.is_empty() && sync_details_loading.get() {
                                            return waiting_row().into_view();
                                        }
                                        let remaining = problem_count.saturating_sub(items.len() as u64);
                                        view! {
                                            {items.into_iter().map(|entry| problem_row(entry, lang)).collect_view()}
                                            {more_row(remaining)}
                                        }
                                        .into_view()
                                    }}
                                </div>
                            </section>
                        })
                    }}
                    {move || {
                        let (_, skipped_count) = issue_counts.get();
                        (skipped_count > 0).then(|| view! {
                            <Disclosure
                                title=move || lang.get().sync_skipped_toggle(skipped_count)
                                open=skipped_expanded
                                on_toggle=toggle_skipped
                            >
                                <div class="list">
                                    {move || {
                                        let items = skipped_items.get();
                                        if items.is_empty() && sync_details_loading.get() {
                                            return waiting_row().into_view();
                                        }
                                        let remaining = skipped_count.saturating_sub(items.len() as u64);
                                        view! {
                                            {items.into_iter().map(|entry| skipped_row(entry, lang)).collect_view()}
                                            {more_row(remaining)}
                                        }
                                        .into_view()
                                    }}
                                </div>
                            </Disclosure>
                        })
                    }}

                    <section class="section">
                        <h2>{t(Language::synced_home_folders_title)}</h2>
                        <p class="muted">{t(Language::synced_home_folders_subtitle)}</p>
                        <div class="list">
                            <For
                                each=move || sync_folders.get()
                                key=|folder| (folder.rel_path.clone(), folder.selected, folder.upload_only)
                                children=move |folder| {
                                    let rel_path = folder.rel_path.clone();
                                    let rel_path_direction = folder.rel_path.clone();
                                    let rel_path_badge = folder.rel_path.clone();
                                    let edited = EditedFolder {
                                        scope: "home",
                                        folder: folder.rel_path.clone(),
                                        name: folder.name.clone(),
                                    };
                                    view! {
                                        <div class="list-row">
                                            <label class="folder">
                                                <input
                                                    type="checkbox"
                                                    prop:checked=folder.selected
                                                    on:change=move |_| on_toggle_folder(rel_path.clone())
                                                />
                                                {Icon::of_folder(&folder.icon)}
                                                <span class="list-text">
                                                    <span class="list-title">
                                                        <strong>{folder.name}</strong>
                                                        {own_settings_badge("home", rel_path_badge)}
                                                    </span>
                                                    <small>{folder.abs_path}</small>
                                                </span>
                                            </label>
                                            {folder.selected.then(|| view! {
                                                <Select
                                                    label=t(Language::new_folders_direction_label)
                                                    options=direction_options(lang)
                                                    selected=Signal::derive(move || folder.upload_only)
                                                    on_change=move |upload_only| {
                                                        on_set_upload_only("home", rel_path_direction.clone(), upload_only);
                                                    }
                                                />
                                                {settings_button(edited)}
                                            })}
                                        </div>
                                    }
                                }
                            />
                            <Show when=move || sync_folders.with(Vec::is_empty) fallback=|| ()>
                                <EmptyState title=t(Language::sync_folders_empty)/>
                            </Show>
                        </div>
                        <OutcomeNotice outcome=outcome_of(home_folders_error)/>
                        <p class="muted">{t(Language::sync_direction_upload_only_hint)}</p>
                        <label class="check-line">
                            <input
                                type="checkbox"
                                prop:checked=sync_hidden_files
                                on:change=move |_| on_toggle_sync_hidden_files()
                            />
                            <span>{t(Language::sync_hidden_checkbox_label)}</span>
                        </label>
                    </section>

                    <section class="section">
                        <h2>{t(Language::custom_folders_title)}</h2>
                        <p class="muted">{t(Language::custom_folders_subtitle)}</p>
                        <div class="list">
                            <For
                                each=move || custom_folders.get()
                                key=|folder| (folder.alias.clone(), folder.enabled, folder.upload_only)
                                children=move |folder| {
                                    let alias = folder.alias.clone();
                                    let alias_direction = folder.alias.clone();
                                    let alias_badge = folder.alias.clone();
                                    let edited = EditedFolder {
                                        scope: "custom",
                                        folder: folder.alias.clone(),
                                        name: folder.alias.clone(),
                                    };
                                    let alias_remove = folder.alias.clone();
                                    let is_enabled = folder.enabled;
                                    view! {
                                        <div class="list-row">
                                            <label class="folder">
                                                <input
                                                    type="checkbox"
                                                    prop:checked=is_enabled
                                                    on:change=move |_| on_toggle_custom_folder(alias.clone(), !is_enabled)
                                                />
                                                {Icon::Folder}
                                                <span class="list-text">
                                                    <span class="list-title">
                                                        <strong>{folder.alias.clone()}</strong>
                                                        <code class="badge">{format!("custom/{}", folder.alias)}</code>
                                                        {own_settings_badge("custom", alias_badge)}
                                                    </span>
                                                    <small>{folder.local_path}</small>
                                                </span>
                                            </label>
                                            {is_enabled.then(|| view! {
                                                <Select
                                                    label=t(Language::new_folders_direction_label)
                                                    options=direction_options(lang)
                                                    selected=Signal::derive(move || folder.upload_only)
                                                    on_change=move |upload_only| {
                                                        on_set_upload_only("custom", alias_direction.clone(), upload_only);
                                                    }
                                                />
                                                {settings_button(edited)}
                                            })}
                                            <button
                                                class="flat"
                                                title=t(Language::custom_folders_remove_tooltip)
                                                aria-label=t(Language::custom_folders_remove_tooltip)
                                                on:click=move |_| on_remove_custom_folder(alias_remove.clone())
                                            >
                                                {Icon::Trash}
                                            </button>
                                        </div>
                                    }
                                }
                            />
                            <Show when=move || custom_folders.with(Vec::is_empty) fallback=|| ()>
                                <EmptyState title=t(Language::custom_folders_empty)/>
                            </Show>
                        </div>
                        <div class="folder-form">
                            <button
                                disabled=move || custom_picking.get() || custom_adding.get()
                                on:click=on_browse_custom_folder
                            >
                                <ButtonLabel icon=Icon::Folder text=t(Language::custom_folders_browse_btn)/>
                            </button>
                            <input
                                type="text"
                                placeholder=t(Language::custom_folders_path_placeholder)
                                prop:value=custom_path_input
                                on:input=move |ev| set_custom_path_input.set(event_target_value(&ev))
                                on:keydown=move |ev| on_enter(&ev, on_add_custom_folder)
                            />
                            <input
                                type="text"
                                placeholder=t(Language::custom_folders_alias_placeholder)
                                prop:value=custom_alias_input
                                on:input=move |ev| set_custom_alias_input.set(event_target_value(&ev))
                                on:keydown=move |ev| on_enter(&ev, on_add_custom_folder)
                            />
                            <button
                                class="primary"
                                disabled=move || custom_adding.get() || custom_path_input.get().trim().is_empty()
                                on:click=move |_| on_add_custom_folder()
                            >
                                <ButtonLabel
                                    icon=Icon::FolderAdd
                                    text=move || if custom_adding.get() {
                                        lang.get().custom_folders_adding_btn()
                                    } else {
                                        lang.get().custom_folders_add_btn()
                                    }
                                    busy=custom_adding
                                />
                            </button>
                        </div>
                        <OutcomeNotice outcome=custom_feedback_msg/>
                    </section>
                </div>

                <div class="page" hidden=move || active_tab.get() != ActiveTab::Activity>
                    <crate::activity_page::ActivityPage lang=lang is_active=is_tab(ActiveTab::Activity)/>
                </div>

                <div class="page" hidden=move || active_tab.get() != ActiveTab::VaultSecurity>
                    <section class="section">
                        <h2>{t(Language::settings_change_pw_title)}</h2>
                        <p class="muted">{t(Language::settings_change_pw_desc)}</p>
                        <Field label=t(Language::settings_current_pw_placeholder)>
                            <input
                                type="password"
                                prop:value=change_current_pw
                                on:input=move |ev| set_change_current_pw.set(event_target_value(&ev))
                            />
                        </Field>
                        <Field label=t(Language::settings_new_pw_placeholder)>
                            <input
                                type="password"
                                prop:value=change_new_pw
                                on:input=move |ev| set_change_new_pw.set(event_target_value(&ev))
                            />
                        </Field>
                        <Field label=t(Language::confirm_new_password_placeholder)>
                            <input
                                type="password"
                                prop:value=change_confirm_pw
                                on:input=move |ev| set_change_confirm_pw.set(event_target_value(&ev))
                                on:keydown=move |ev| on_enter(&ev, on_change_passphrase)
                            />
                        </Field>
                        <ActionRow>
                            <button
                                class="primary"
                                disabled=move || {
                                    change_pw_saving.get()
                                        || change_current_pw.get().is_empty()
                                        || change_new_pw.get().is_empty()
                                        || change_confirm_pw.get().is_empty()
                                }
                                on:click=move |_| on_change_passphrase()
                            >
                                <ButtonLabel icon=Icon::Lock text=t(Language::settings_change_pw_btn) busy=change_pw_saving/>
                            </button>
                        </ActionRow>
                        <OutcomeNotice outcome=change_pw_feedback_msg/>
                    </section>

                    <Group title=t(Language::settings_auto_unlock_section)>
                        <SwitchRow
                            label=t(Language::settings_auto_unlock_label)
                            hint=move || {
                                if auto_unlock_loaded.get() && !auto_unlock_available.get() {
                                    lang.get().settings_auto_unlock_unavailable_hint()
                                } else {
                                    lang.get().settings_auto_unlock_hint()
                                }
                            }
                            checked=auto_unlock_enabled
                            disabled=Signal::derive(move || {
                                auto_unlock_saving.get()
                                    || !auto_unlock_loaded.get()
                                    || (!auto_unlock_available.get() && !auto_unlock_enabled.get())
                            })
                            on_change=on_toggle_auto_unlock
                        />
                        <OutcomeNotice outcome=translated(auto_unlock_error)/>
                    </Group>
                </div>

                <div class="page" hidden=move || active_tab.get() != ActiveTab::AppSettings>
                    <AppearanceSection lang=lang on_language=select_lang appearance=appearance/>

                    <Group title=t(Language::settings_desktop_section)>
                        <SwitchRow
                            label=t(Language::settings_file_manager_places_label)
                            hint=t(Language::settings_file_manager_places_desc)
                            checked=file_manager_places
                            on_change=move |enabled| {
                                set_file_manager_places.set(enabled);
                                leptos::spawn_local(async move {
                                    if let Err(err) = tauri_bridge::set_file_manager_places(enabled).await {
                                        leptos::logging::warn!("Failed to save file manager places setting: {err}");
                                        set_file_manager_places.set(!enabled);
                                    }
                                });
                            }
                        />
                    </Group>

                    <Group title=t(Language::sync_settings_section)>
                        <SelectRow
                            label=t(Language::new_folders_direction_label)
                            hint=t(Language::new_folders_direction_desc)
                            options=direction_options(lang)
                            selected=new_folders_upload_only
                            on_change=move |upload_only| {
                                set_new_folders_upload_only.set(upload_only);
                                leptos::spawn_local(async move {
                                    if let Err(err) = tauri_bridge::set_new_folders_upload_only(upload_only).await {
                                        leptos::logging::warn!("Failed to save the default direction: {err}");
                                        // Show what is really configured
                                        set_new_folders_upload_only.set(!upload_only);
                                    }
                                });
                            }
                        />
                    </Group>

                    <crate::versions_section::VersionsSection lang=lang draft=settings_draft is_active=is_tab(ActiveTab::AppSettings)/>

                    <Group
                        title=t(Language::settings_trash_protection_section)
                        description=t(Language::settings_trash_protection_desc)
                    >
                        <NumberRow
                            label=t(Language::settings_trash_retention_label)
                            hint=t(Language::settings_trash_retention_desc)
                            max=settings_draft.trash_days.max
                            value=settings_draft.trash_days.text
                            disabled=settings_draft.trash_days.is_unknown()
                            on_input=move |text| settings_draft.trash_days.text.set(text)
                        />
                        <NumberRow
                            label=t(Language::settings_trash_max_size_label)
                            hint=t(Language::settings_trash_max_size_desc)
                            max=settings_draft.trash_size.max
                            value=settings_draft.trash_size.text
                            disabled=settings_draft.trash_size.is_unknown()
                            on_input=move |text| settings_draft.trash_size.text.set(text)
                        />
                        <NumberRow
                            label=t(Language::settings_max_delete_label)
                            hint=t(Language::settings_max_delete_desc)
                            max=settings_draft.max_deletions.max
                            value=settings_draft.max_deletions.text
                            disabled=settings_draft.max_deletions.is_unknown()
                            on_input=move |text| settings_draft.max_deletions.text.set(text)
                        />
                        <Row
                            label=t(Language::settings_trash_usage_label)
                            hint=move || if trash_loading.get() {
                                "…".to_string()
                            } else {
                                let stats = trash_stats.get();
                                lang.get().settings_trash_usage_summary(stats.file_count, &format_bytes(stats.total_bytes))
                            }
                        >
                            <button
                                disabled=move || trash_loading.get() || trash_emptying.get()
                                on:click=move |_| refresh_trash_stats_on_demand()
                            >
                                <ButtonLabel icon=Icon::Sync text=t(Language::settings_trash_refresh_btn) busy=trash_loading/>
                            </button>
                            <button
                                disabled=move || {
                                    trash_loading.get()
                                        || trash_emptying.get()
                                        || trash_stats.get().file_count == 0
                                        || is_state(|state| {
                                            matches!(state, SyncState::Locked | SyncState::SetupRequired | SyncState::Offline)
                                        })
                                }
                                on:click=move |_| is_asking_to_empty_trash.set(true)
                            >
                                <ButtonLabel
                                    icon=Icon::Trash
                                    text=move || if trash_emptying.get() {
                                        lang.get().settings_emptying_trash_btn()
                                    } else {
                                        lang.get().settings_empty_trash_btn()
                                    }
                                    busy=trash_emptying
                                />
                            </button>
                        </Row>
                    </Group>
                    <OutcomeNotice outcome=safety_feedback_msg/>

                    <Group title=t(Language::settings_network_section) description=t(Language::settings_network_desc)>
                        <NumberRow
                            label=t(Language::settings_upload_limit_label)
                            hint=t(Language::settings_upload_limit_desc)
                            max=settings_draft.upload_limit.max
                            value=settings_draft.upload_limit.text
                            disabled=settings_draft.upload_limit.is_unknown()
                            on_input=move |text| settings_draft.upload_limit.text.set(text)
                        />
                        <NumberRow
                            label=t(Language::settings_download_limit_label)
                            hint=t(Language::settings_download_limit_desc)
                            max=settings_draft.download_limit.max
                            value=settings_draft.download_limit.text
                            disabled=settings_draft.download_limit.is_unknown()
                            on_input=move |text| settings_draft.download_limit.text.set(text)
                        />
                        <SwitchRow
                            label=t(Language::settings_pause_on_metered_label)
                            hint=t(Language::settings_pause_on_metered_desc)
                            checked=settings_draft.pause_on_metered.is_on
                            disabled=settings_draft.pause_on_metered.is_unknown()
                            on_change=move |is_on| settings_draft.pause_on_metered.is_on.set(is_on)
                        />
                    </Group>
                    <Show when=move || is_currently_metered.get() fallback=|| ()>
                        <Notice kind=NoticeKind::Info text=t(Language::settings_metered_badge)/>
                    </Show>

                    <Group
                        title=t(Language::settings_cloud_provider_title)
                        description=t(Language::settings_cloud_provider_desc)
                    >
                        <Row label=t(Language::settings_active_provider_label)>
                            <span class="badge positive">{active_provider_display}</span>
                        </Row>
                        <Row label=t(Language::settings_active_remote_label)>
                            <code>{move || remote_address(&active_remote_name.get(), active_root_prefix.get().as_deref())}</code>
                        </Row>
                    </Group>
                    <section class="section">
                        <div
                            class="form"
                            node_ref=provider_form_ref
                            on:input=move |_| provider_form_dirty.set(true)
                            on:change=move |_| provider_form_dirty.set(true)
                        >
                            <ProviderConfigFields lang=lang form=provider_form is_busy=provider_saving is_settings=true/>
                        </div>
                        <Notice kind=NoticeKind::Warning text=t(Language::settings_switch_provider_warning)/>
                        <ActionRow>
                            <button class="primary" disabled=move || provider_saving.get() on:click=on_save_cloud_provider>
                                <ButtonLabel
                                    icon=Icon::Save
                                    text=move || {
                                        let provider = provider_form.selected_provider.get();
                                        let is_oauth =
                                            matches!(provider.as_str(), "drive" | "onedrive" | "dropbox" | "pcloud" | "box");
                                        if provider_saving.get() {
                                            provider_loading_label(lang.get(), &provider)
                                        } else if is_oauth && provider == active_provider_id.get() {
                                            provider_button_label(lang.get(), &provider)
                                        } else {
                                            lang.get().settings_provider_save_btn()
                                        }
                                    }
                                    busy=provider_saving
                                />
                            </button>
                        </ActionRow>
                        <OutcomeNotice outcome=provider_feedback_msg/>
                    </section>

                    <Group title=t(Language::settings_about_section) description=t(Language::settings_about_desc)>
                        {[
                            (Language::settings_about_version_label as fn(&Language) -> &'static str, AboutFact::Version),
                            (Language::settings_about_compiler_label, AboutFact::Compiler),
                            (Language::settings_about_build_time_label, AboutFact::BuildTime),
                            (Language::settings_about_target_label, AboutFact::Target),
                            (Language::settings_about_stack_label, AboutFact::Stack),
                            (Language::settings_about_license_label, AboutFact::License),
                        ]
                        .into_iter()
                        .map(|(label, fact)| view! {
                            <Row label=t(label)>
                                <span class="fact selectable">
                                    {move || about_info.with(|info| info.as_ref().map_or_else(|| "…".to_string(), |info| fact.of(info)))}
                                </span>
                            </Row>
                        })
                        .collect_view()}
                        <ActionRow>
                            <button on:click=move |_| on_open_external(
                                about_info.with_untracked(|info| {
                                    info.as_ref().map_or_else(|| REPOSITORY_URL.to_string(), |info| info.repository_url.clone())
                                })
                            )>
                                <ButtonLabel icon=Icon::External text=t(Language::settings_about_repo_btn)/>
                            </button>
                            <button class="primary" disabled=move || update_checking.get() on:click=on_check_updates>
                                <ButtonLabel
                                    icon=Icon::Sync
                                    text=move || if update_checking.get() {
                                        lang.get().settings_about_checking_updates_btn()
                                    } else {
                                        lang.get().settings_about_check_updates_btn()
                                    }
                                    busy=update_checking
                                />
                            </button>
                        </ActionRow>
                    </Group>
                    {move || update_result.get().map(|result| {
                        let lang = lang.get();
                        match result {
                            Ok(info) if info.update_available => view! {
                                <Notice
                                    kind=NoticeKind::Positive
                                    text=lang.settings_about_update_available(&info.latest_version)
                                >
                                    <button on:click=move |_| on_open_external(info.release_url.clone())>
                                        <ButtonLabel icon=Icon::External text=lang.settings_about_view_release_btn()/>
                                    </button>
                                </Notice>
                            },
                            Ok(info) => view! {
                                <Notice
                                    kind=NoticeKind::Positive
                                    text=lang.settings_about_up_to_date(&info.current_version)
                                />
                            },
                            Err(e) => view! { <Notice kind=NoticeKind::Negative text=lang.translate_error(&e)/> },
                        }
                    })}
                </div>
                <SaveBar lang=lang draft=settings_draft on_saved=on_settings_saved/>
            </main>
        </div>
        <ConfirmDialog
            open=is_asking_to_empty_trash
            title=t(Language::settings_empty_trash_question)
            text=t(Language::cannot_be_undone)
            confirm=t(Language::settings_empty_trash_btn)
            cancel=t(Language::cancel_btn)
            on_confirm=on_empty_trash
        />
        <FolderSettingsDialog lang=lang edited=edited_folder all=folder_settings/>
        // Inside a hidden element the dialog would be hidden as well
        <crate::direction_dialog::DirectionDialog
            lang=lang
            questions=direction_questions
            is_allowed=is_unlocked_view
            on_answered=on_directions_answered
        />
    }
    .into_view()
}

/// What the About section shows about this build
#[derive(Debug, Clone, Copy)]
enum AboutFact {
    Version,
    Compiler,
    BuildTime,
    Target,
    Stack,
    License,
}

impl AboutFact {
    fn of(self, info: &AboutInfoPayload) -> String {
        match self {
            Self::Version => format!("v{}", info.version),
            Self::Compiler => info.rustc_version.clone(),
            Self::BuildTime => info.build_timestamp.clone(),
            Self::Target => info.target_triple.clone(),
            Self::Stack => info.tech_stack.clone(),
            Self::License => info.license.clone(),
        }
    }
}

const REPOSITORY_URL: &str = "https://github.com/wamuufan/Aksync";

fn on_enter(event: &web_sys::KeyboardEvent, action: impl FnOnce()) {
    if event.key() == "Enter" {
        action();
    }
}

fn direction_options(lang: ReadSignal<Language>) -> Vec<(bool, TextProp)> {
    vec![
        (true, tr(lang, Language::sync_direction_upload_only).into()),
        (false, tr(lang, Language::sync_direction_both).into()),
    ]
}

fn issue_title(entry: &SyncIssueEntry, lang: ReadSignal<Language>) -> impl IntoView {
    view! {
        <span class="list-title">
            <strong class="selectable">{format_issue_path(entry)}</strong>
            {(entry.scope == "custom").then(|| view! {
                <span class="badge">{tr(lang, Language::activity_scope_custom)}</span>
            })}
        </span>
    }
}

fn problem_row(entry: SyncIssueEntry, lang: ReadSignal<Language>) -> impl IntoView {
    let title = issue_title(&entry, lang);
    let (code, count, limit) = (store_value(entry.code), entry.count, entry.limit);
    let advice = move || code.with_value(|code| lang.get().sync_problem_advice(code));
    view! {
        <div class="list-row">
            <span class="tone-warning">{Icon::Warning}</span>
            <div class="list-text">
                {title}
                <span>{move || code.with_value(|code| lang.get().sync_problem_reason(code, count, limit))}</span>
                {move || advice().map(|advice| view! { <small>{advice}</small> })}
            </div>
            <span class="badge warning">
                {move || code.with_value(|code| lang.get().sync_problem_badge(code))}
            </span>
        </div>
    }
}

fn skipped_row(entry: SyncIssueEntry, lang: ReadSignal<Language>) -> impl IntoView {
    let title = issue_title(&entry, lang);
    let code = store_value(entry.code);
    view! {
        <div class="list-row">
            <div class="list-text">
                {title}
                <small>{move || code.with_value(|code| lang.get().sync_skipped_reason(code))}</small>
            </div>
            <span class="badge">
                {move || code.with_value(|code| lang.get().sync_skipped_badge(code))}
            </span>
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tauri_bridge::{OpeningProgress, SyncSummary};

    fn status(state: SyncState, sync: Option<SyncSummary>) -> DaemonStatusPayload {
        DaemonStatusPayload {
            state,
            rclone_pid: None,
            fuse_pid: None,
            raw_mount_path: String::new(),
            target_mount_path: String::new(),
            sync,
            auto_unlock_waiting: false,
        }
    }

    #[test]
    fn status_view_never_reports_up_to_date_without_completed_clean_sync() {
        let incomplete = status(
            SyncState::Idle,
            Some(SyncSummary {
                last_complete_secs: None,
                ..SyncSummary::default()
            }),
        );
        for lang in Language::ALL {
            let view = status_view(&incomplete, lang);
            assert_eq!(view.dot_class, "dot");
            assert_ne!(view.label, lang.state_idle());
            assert!(view.hint.is_some());

            let no_summary = status_view(&status(SyncState::Idle, None), lang);
            assert_eq!(no_summary.dot_class, "dot");
            assert_ne!(no_summary.label, lang.state_idle());
            assert!(no_summary.hint.is_some());
        }

        let verifying_only = status(
            SyncState::Idle,
            Some(SyncSummary {
                verifying_files: 2,
                last_complete_secs: Some(10),
                ..SyncSummary::default()
            }),
        );
        let view_tr = status_view(&verifying_only, Language::Turkish);
        assert_eq!(view_tr.dot_class, "dot busy-dot");
        assert!(view_tr.label.contains("2"));
        assert!(view_tr.label.contains("onay"));

        let clean = status(
            SyncState::Idle,
            Some(SyncSummary {
                last_complete_secs: Some(10),
                ..SyncSummary::default()
            }),
        );
        assert_eq!(status_view(&clean, Language::Turkish).dot_class, "dot idle");
        assert_eq!(
            status_view(&clean, Language::Turkish).label,
            "Tüm dosyalar güncel"
        );
        assert_eq!(
            status_view(&clean, Language::English).label,
            "All files up to date"
        );
    }

    #[test]
    fn status_view_explains_uploads_verification_and_intentional_states() {
        let mixed = status(
            SyncState::Syncing,
            Some(SyncSummary {
                pending_files: 5,
                pending_bytes: 5 * 1024 * 1024,
                verifying_files: 2,
                verifying_bytes: 2 * 1024 * 1024,
                last_complete_secs: Some(10),
                ..SyncSummary::default()
            }),
        );
        let tr_mixed = status_view(&mixed, Language::Turkish);
        assert!(tr_mixed.label.contains("3 dosya kaldı"));
        assert!(tr_mixed.label.contains("2 dosya onay bekliyor"));
        assert!(tr_mixed.hint.is_some_and(|h| h.contains('4')));

        let en_mixed = status_view(&mixed, Language::English);
        assert!(en_mixed.label.contains("3 files left"));
        assert!(en_mixed.label.contains("2 awaiting confirmation"));
        assert!(en_mixed.hint.is_some_and(|h| h.contains('4')));

        let checking = status(
            SyncState::Syncing,
            Some(SyncSummary {
                last_complete_secs: Some(10),
                ..SyncSummary::default()
            }),
        );
        assert_eq!(
            status_view(&checking, Language::Turkish).label,
            "Değişiklikler aranıyor ve eşitleniyor..."
        );
        assert_eq!(
            status_view(&checking, Language::English).label,
            "Finding and syncing changes..."
        );

        let opening = status(
            SyncState::Connecting,
            Some(SyncSummary {
                opening: Some(OpeningProgress {
                    total: 10,
                    left: 4,
                    remaining_secs: Some(120),
                }),
                ..SyncSummary::default()
            }),
        );
        let tr_opening = status_view(&opening, Language::Turkish);
        assert!(tr_opening.label.contains("4/10"));
        assert!(tr_opening.hint.is_some());

        let paused = status_view(&status(SyncState::Paused, None), Language::Turkish);
        assert_eq!(paused.dot_class, "dot");
        assert!(paused.hint.is_some_and(|h| h.contains("Sürdür")));

        let locked = status_view(&status(SyncState::Locked, None), Language::English);
        assert_eq!(locked.dot_class, "dot");
        assert!(locked.hint.is_some());

        for lang in Language::ALL {
            let offline = status_view(&status(SyncState::Offline, None), lang);
            assert!(!offline.label.to_ascii_lowercase().contains("daemon"));
            assert!(offline.hint.is_some());
        }
    }

    #[test]
    fn status_view_reports_unreachable_and_problems_before_progress() {
        let unreachable = status(
            SyncState::Syncing,
            Some(SyncSummary {
                pending_files: 3,
                problems: 1,
                cloud_unreachable: true,
                ..SyncSummary::default()
            }),
        );
        let tr_unreachable = status_view(&unreachable, Language::Turkish);
        assert_eq!(tr_unreachable.dot_class, "dot warning");
        assert!(tr_unreachable.label.contains("Buluta ulaşılamıyor"));
        assert!(tr_unreachable.label.contains('3'));
        assert!(tr_unreachable.hint.is_some());

        let problem = status(
            SyncState::Idle,
            Some(SyncSummary {
                pending_files: 2,
                problems: 1,
                ..SyncSummary::default()
            }),
        );
        let en_problem = status_view(&problem, Language::English);
        assert_eq!(en_problem.dot_class, "dot warning");
        assert_eq!(en_problem.label, "1 item could not be synced");
    }
}
