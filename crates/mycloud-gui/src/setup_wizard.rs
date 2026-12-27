use crate::i18n::Language;
use crate::tauri_bridge::{self, CloudProviderConfigRequest, CloudProviderStatusPayload};
use leptos::*;
use std::collections::BTreeMap;

pub fn non_empty_opt(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

pub fn is_known_managed_provider(p: &str) -> bool {
    matches!(
        p,
        "drive" | "onedrive" | "dropbox" | "pcloud" | "box" | "s3" | "webdav"
    )
}

pub fn provider_button_label(lang: Language, provider: &str) -> &'static str {
    match provider {
        "s3" => lang.wizard_s3_connect_btn(),
        "webdav" => lang.wizard_webdav_connect_btn(),
        "existing" => lang.wizard_existing_connect_btn(),
        _ => lang.wizard_authorize_browser_btn(),
    }
}

pub fn provider_loading_label(lang: Language, provider: &str) -> &'static str {
    match provider {
        "s3" | "webdav" | "existing" => lang.wizard_verifying_btn(),
        _ => lang.wizard_authorizing_btn(),
    }
}

#[derive(Clone, Copy)]
pub struct ProviderFormState {
    pub selected_provider: RwSignal<String>,
    pub existing_remote: RwSignal<String>,
    pub root_prefix: RwSignal<String>,
    pub client_id: RwSignal<String>,
    pub client_secret: RwSignal<String>,
    /// OAuth credentials typed in for the providers that are not selected right now
    other_oauth_credentials: RwSignal<BTreeMap<String, (String, String)>>,
    pub s3_provider: RwSignal<String>,
    pub s3_endpoint: RwSignal<String>,
    pub s3_region: RwSignal<String>,
    pub s3_access_key_id: RwSignal<String>,
    pub s3_secret_access_key: RwSignal<String>,
    pub webdav_url: RwSignal<String>,
    pub webdav_vendor: RwSignal<String>,
    pub webdav_user: RwSignal<String>,
    pub webdav_password: RwSignal<String>,
    pub available_remotes: RwSignal<Vec<String>>,
    pub refreshing_remotes: RwSignal<bool>,
}

impl Default for ProviderFormState {
    fn default() -> Self {
        Self::new()
    }
}

impl ProviderFormState {
    pub fn new() -> Self {
        Self {
            selected_provider: create_rw_signal("drive".to_string()),
            existing_remote: create_rw_signal(String::new()),
            root_prefix: create_rw_signal(String::new()),
            client_id: create_rw_signal(String::new()),
            client_secret: create_rw_signal(String::new()),
            other_oauth_credentials: create_rw_signal(BTreeMap::new()),
            s3_provider: create_rw_signal("AWS".to_string()),
            s3_endpoint: create_rw_signal(String::new()),
            s3_region: create_rw_signal(String::new()),
            s3_access_key_id: create_rw_signal(String::new()),
            s3_secret_access_key: create_rw_signal(String::new()),
            webdav_url: create_rw_signal(String::new()),
            webdav_vendor: create_rw_signal("nextcloud".to_string()),
            webdav_user: create_rw_signal(String::new()),
            webdav_password: create_rw_signal(String::new()),
            available_remotes: create_rw_signal(Vec::new()),
            refreshing_remotes: create_rw_signal(false),
        }
    }

    /// Selects a provider and swaps in its own OAuth credentials. A Google client ID must not be sent to
    /// OneDrive or Dropbox, nor be lost when the user only looks at another provider.
    pub fn select_provider(&self, provider: String) {
        let previous = self.selected_provider.get_untracked();
        if previous == provider {
            return;
        }
        let (id, secret) = self
            .other_oauth_credentials
            .try_update(|others| {
                others.insert(
                    previous,
                    (
                        self.client_id.get_untracked(),
                        self.client_secret.get_untracked(),
                    ),
                );
                others.remove(&provider)
            })
            .flatten()
            .unwrap_or_default();
        self.client_id.set(id);
        self.client_secret.set(secret);
        self.selected_provider.set(provider);
    }

    pub fn apply_status(&self, status: &CloudProviderStatusPayload) {
        self.available_remotes
            .set(status.available_rclone_remotes.clone());
        if self.existing_remote.get_untracked().trim().is_empty() {
            if let Some(first) = status.available_rclone_remotes.first() {
                self.existing_remote.set(first.clone());
            }
        }
        if status.configured {
            if is_known_managed_provider(&status.provider) {
                self.select_provider(status.provider.clone());
            } else {
                self.select_provider("existing".to_string());
                self.existing_remote.set(status.remote_name.clone());
            }
            self.root_prefix
                .set(status.root_prefix.clone().unwrap_or_default());
        }
    }

    pub fn build_request(
        &self,
        active_remote_override: Option<String>,
    ) -> CloudProviderConfigRequest {
        let prov = self.selected_provider.get_untracked();
        let remote_name = if prov == "existing" {
            non_empty_opt(&self.existing_remote.get_untracked())
        } else {
            active_remote_override
        };
        let root_prefix = non_empty_opt(&self.root_prefix.get_untracked());
        let (client_id, client_secret) =
            if matches!(prov.as_str(), "drive" | "onedrive" | "dropbox") {
                (
                    Some(self.client_id.get_untracked().trim().to_string()),
                    Some(self.client_secret.get_untracked().trim().to_string()),
                )
            } else {
                (None, None)
            };
        let (s3_provider, s3_endpoint, s3_region, s3_access_key_id, s3_secret_access_key) =
            if prov == "s3" {
                (
                    non_empty_opt(&self.s3_provider.get_untracked()),
                    non_empty_opt(&self.s3_endpoint.get_untracked()),
                    non_empty_opt(&self.s3_region.get_untracked()),
                    non_empty_opt(&self.s3_access_key_id.get_untracked()),
                    non_empty_opt(&self.s3_secret_access_key.get_untracked()),
                )
            } else {
                (None, None, None, None, None)
            };
        let (webdav_url, webdav_vendor, webdav_user, webdav_password) = if prov == "webdav" {
            (
                non_empty_opt(&self.webdav_url.get_untracked()),
                non_empty_opt(&self.webdav_vendor.get_untracked()),
                non_empty_opt(&self.webdav_user.get_untracked()),
                non_empty_opt(&self.webdav_password.get_untracked()),
            )
        } else {
            (None, None, None, None)
        };

        CloudProviderConfigRequest {
            provider: prov,
            remote_name,
            root_prefix,
            client_id,
            client_secret,
            s3_provider,
            s3_endpoint,
            s3_region,
            s3_access_key_id,
            s3_secret_access_key,
            webdav_url,
            webdav_vendor,
            webdav_user,
            webdav_password,
        }
    }

    pub fn scrub_secrets(&self) {
        self.s3_secret_access_key.set(String::new());
        self.webdav_password.set(String::new());
    }
}

#[component]
pub fn ProviderConfigFields(
    lang: ReadSignal<Language>,
    form: ProviderFormState,
    is_busy: RwSignal<bool>,
    is_settings: bool,
) -> impl IntoView {
    let show_oauth_advanced = create_rw_signal(false);
    let input_cls = if is_settings {
        "pref-input"
    } else {
        "wizard-input"
    };
    let label_cls = if is_settings { "pref-input-label" } else { "" };
    let label_style = if is_settings {
        ""
    } else {
        "font-size: 0.8rem; font-weight: 600; color: var(--text-secondary);"
    };
    let row_cls = if is_settings {
        "pref-input-row"
    } else {
        "wizard-input-group"
    };
    let row_style = if is_settings {
        ""
    } else {
        "margin-bottom: 0; gap: 0.3rem;"
    };

    let on_refresh_remotes = move |_| {
        form.refreshing_remotes.set(true);
        leptos::spawn_local(async move {
            if let Ok(st) = tauri_bridge::get_cloud_provider_status().await {
                let first = st.available_rclone_remotes.first().cloned();
                form.available_remotes.set(st.available_rclone_remotes);
                if form.existing_remote.get_untracked().trim().is_empty() {
                    if let Some(name) = first {
                        form.existing_remote.set(name);
                    }
                }
            }
            form.refreshing_remotes.set(false);
        });
    };

    view! {
        <div style="display: flex; flex-direction: column; gap: 0.65rem;">
            <div class=row_cls style=row_style>
                <label class=label_cls style=label_style>
                    {move || lang.get().wizard_provider_label()}
                </label>
                <select
                    class=input_cls
                    prop:value=move || form.selected_provider.get()
                    disabled=move || is_busy.get()
                    on:change=move |ev| {
                        form.select_provider(event_target_value(&ev));
                    }
                >
                    <option value="drive" selected=move || form.selected_provider.get() == "drive">"Google Drive"</option>
                    <option value="onedrive" selected=move || form.selected_provider.get() == "onedrive">"Microsoft OneDrive"</option>
                    <option value="dropbox" selected=move || form.selected_provider.get() == "dropbox">"Dropbox"</option>
                    <option value="s3" selected=move || form.selected_provider.get() == "s3">{move || lang.get().wizard_provider_s3()}</option>
                    <option value="webdav" selected=move || form.selected_provider.get() == "webdav">{move || lang.get().wizard_provider_webdav()}</option>
                    <option value="pcloud" selected=move || form.selected_provider.get() == "pcloud">"pCloud"</option>
                    <option value="box" selected=move || form.selected_provider.get() == "box">"Box"</option>
                    <option value="existing" selected=move || form.selected_provider.get() == "existing">{move || lang.get().wizard_provider_existing()}</option>
                </select>
            </div>

            {move || {
                let prov = form.selected_provider.get();
                match prov.as_str() {
                    "s3" => view! {
                        <>
                            <div class=row_cls style=row_style>
                                <label class=label_cls style=label_style>
                                    {move || lang.get().wizard_s3_provider_label()}
                                </label>
                                <select
                                    class=input_cls
                                    prop:value=move || form.s3_provider.get()
                                    disabled=move || is_busy.get()
                                    on:change=move |ev| form.s3_provider.set(event_target_value(&ev))
                                >
                                    <option value="AWS" selected=move || form.s3_provider.get() == "AWS">"Amazon Web Services (AWS S3)"</option>
                                    <option value="Cloudflare" selected=move || form.s3_provider.get() == "Cloudflare">"Cloudflare R2"</option>
                                    <option value="Backblaze" selected=move || form.s3_provider.get() == "Backblaze">"Backblaze B2 (S3)"</option>
                                    <option value="Wasabi" selected=move || form.s3_provider.get() == "Wasabi">"Wasabi"</option>
                                    <option value="Minio" selected=move || form.s3_provider.get() == "Minio">"MinIO / Self-Hosted"</option>
                                    <option value="Other" selected=move || form.s3_provider.get() == "Other">"Other S3 Compatible"</option>
                                </select>
                            </div>

                            <div class=row_cls style=row_style>
                                <label class=label_cls style=label_style>
                                    {move || lang.get().wizard_s3_bucket_label()}
                                </label>
                                <input
                                    type="text"
                                    class=format!("{input_cls} selectable-text")
                                    placeholder=move || lang.get().wizard_s3_bucket_placeholder()
                                    prop:value=form.root_prefix
                                    on:input=move |ev| form.root_prefix.set(event_target_value(&ev))
                                    disabled=move || is_busy.get()
                                />
                            </div>

                            <div class=row_cls style=row_style>
                                <label class=label_cls style=label_style>
                                    {move || lang.get().wizard_s3_endpoint_label()}
                                </label>
                                <input
                                    type="text"
                                    class=format!("{input_cls} selectable-text")
                                    placeholder=move || lang.get().wizard_s3_endpoint_placeholder()
                                    prop:value=form.s3_endpoint
                                    on:input=move |ev| form.s3_endpoint.set(event_target_value(&ev))
                                    disabled=move || is_busy.get()
                                />
                            </div>

                            <div class=row_cls style=row_style>
                                <label class=label_cls style=label_style>
                                    {move || lang.get().wizard_s3_region_label()}
                                </label>
                                <input
                                    type="text"
                                    class=format!("{input_cls} selectable-text")
                                    placeholder=move || lang.get().wizard_s3_region_placeholder()
                                    prop:value=form.s3_region
                                    on:input=move |ev| form.s3_region.set(event_target_value(&ev))
                                    disabled=move || is_busy.get()
                                />
                            </div>

                            <div class=row_cls style=row_style>
                                <label class=label_cls style=label_style>
                                    {move || lang.get().wizard_s3_access_key_label()}
                                </label>
                                <input
                                    type="text"
                                    class=format!("{input_cls} selectable-text")
                                    placeholder="AKIA..."
                                    prop:value=form.s3_access_key_id
                                    on:input=move |ev| form.s3_access_key_id.set(event_target_value(&ev))
                                    disabled=move || is_busy.get()
                                />
                            </div>

                            <div class=row_cls style=row_style>
                                <label class=label_cls style=label_style>
                                    {move || lang.get().wizard_s3_secret_key_label()}
                                </label>
                                <input
                                    type="password"
                                    class=input_cls
                                    placeholder="••••••••••••••••"
                                    prop:value=form.s3_secret_access_key
                                    on:input=move |ev| form.s3_secret_access_key.set(event_target_value(&ev))
                                    disabled=move || is_busy.get()
                                />
                            </div>
                        </>
                    }.into_view(),
                    "webdav" => view! {
                        <>
                            <div class=row_cls style=row_style>
                                <label class=label_cls style=label_style>
                                    {move || lang.get().wizard_webdav_url_label()}
                                </label>
                                <input
                                    type="text"
                                    class=format!("{input_cls} selectable-text")
                                    placeholder=move || lang.get().wizard_webdav_url_placeholder()
                                    prop:value=form.webdav_url
                                    on:input=move |ev| form.webdav_url.set(event_target_value(&ev))
                                    disabled=move || is_busy.get()
                                />
                            </div>

                            <div class=row_cls style=row_style>
                                <label class=label_cls style=label_style>
                                    {move || lang.get().wizard_webdav_vendor_label()}
                                </label>
                                <select
                                    class=input_cls
                                    prop:value=move || form.webdav_vendor.get()
                                    disabled=move || is_busy.get()
                                    on:change=move |ev| form.webdav_vendor.set(event_target_value(&ev))
                                >
                                    <option value="nextcloud" selected=move || form.webdav_vendor.get() == "nextcloud">"Nextcloud"</option>
                                    <option value="owncloud" selected=move || form.webdav_vendor.get() == "owncloud">"ownCloud"</option>
                                    <option value="other" selected=move || form.webdav_vendor.get() == "other">"Standard WebDAV (Other)"</option>
                                </select>
                            </div>

                            <div class=row_cls style=row_style>
                                <label class=label_cls style=label_style>
                                    {move || lang.get().wizard_webdav_user_label()}
                                </label>
                                <input
                                    type="text"
                                    class=format!("{input_cls} selectable-text")
                                    placeholder=move || lang.get().wizard_webdav_user_label()
                                    prop:value=form.webdav_user
                                    on:input=move |ev| form.webdav_user.set(event_target_value(&ev))
                                    disabled=move || is_busy.get()
                                />
                            </div>

                            <div class=row_cls style=row_style>
                                <label class=label_cls style=label_style>
                                    {move || lang.get().wizard_webdav_password_label()}
                                </label>
                                <input
                                    type="password"
                                    class=input_cls
                                    placeholder="••••••••••••••••"
                                    prop:value=form.webdav_password
                                    on:input=move |ev| form.webdav_password.set(event_target_value(&ev))
                                    disabled=move || is_busy.get()
                                />
                            </div>

                            <div class=row_cls style=row_style>
                                <label class=label_cls style=label_style>
                                    {move || lang.get().wizard_root_prefix_label()}
                                </label>
                                <input
                                    type="text"
                                    class=format!("{input_cls} selectable-text")
                                    placeholder=move || lang.get().wizard_root_prefix_placeholder()
                                    prop:value=form.root_prefix
                                    on:input=move |ev| form.root_prefix.set(event_target_value(&ev))
                                    disabled=move || is_busy.get()
                                />
                            </div>
                        </>
                    }.into_view(),
                    "existing" => view! {
                        <>
                            <div class=row_cls style=row_style>
                                <label class=label_cls style=label_style>
                                    {move || lang.get().wizard_existing_remote_label()}
                                </label>
                                <div style="display: flex; gap: 0.5rem; align-items: center;">
                                    <select
                                        class=input_cls
                                        style="flex: 1;"
                                        prop:value=move || form.existing_remote.get()
                                        disabled=move || is_busy.get() || form.available_remotes.get().is_empty()
                                        on:change=move |ev| form.existing_remote.set(event_target_value(&ev))
                                    >
                                        {move || {
                                            let remotes = form.available_remotes.get();
                                            if remotes.is_empty() {
                                                view! { <option value="">{lang.get().wizard_existing_empty()}</option> }.into_view()
                                            } else {
                                                remotes.into_iter().map(|r| {
                                                    let r_val = r.clone();
                                                    let r_check = r.clone();
                                                    view! {
                                                        <option value=r_val selected=move || form.existing_remote.get() == r_check>{r}</option>
                                                    }
                                                }).collect_view()
                                            }
                                        }}
                                    </select>
                                    <button
                                        type="button"
                                        class="btn"
                                        disabled=move || is_busy.get() || form.refreshing_remotes.get()
                                        on:click=on_refresh_remotes
                                    >
                                        <svg class=move || if form.refreshing_remotes.get() { "spin-anim" } else { "" } width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                                            <path d="M21 12a9 9 0 0 0-9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/><path d="M3 12a9 9 0 0 0 9 9 9.75 9.75 0 0 0 6.74-2.74L21 16"/><path d="M16 21h5v-5"/>
                                        </svg>
                                        <span>{move || lang.get().wizard_existing_refresh_btn()}</span>
                                    </button>
                                </div>
                            </div>

                            <div class=row_cls style=row_style>
                                <label class=label_cls style=label_style>
                                    {move || lang.get().wizard_root_prefix_label()}
                                </label>
                                <input
                                    type="text"
                                    class=format!("{input_cls} selectable-text")
                                    placeholder=move || lang.get().wizard_root_prefix_placeholder()
                                    prop:value=form.root_prefix
                                    on:input=move |ev| form.root_prefix.set(event_target_value(&ev))
                                    disabled=move || is_busy.get()
                                />
                            </div>
                        </>
                    }.into_view(),
                    _ => {
                        let supports_custom_oauth =
                            matches!(prov.as_str(), "drive" | "onedrive" | "dropbox");
                        let is_drive = prov == "drive";
                        view! {
                            <>
                                <div class=row_cls style=row_style>
                                    <label class=label_cls style=label_style>
                                        {move || lang.get().wizard_root_prefix_label()}
                                    </label>
                                    <input
                                        type="text"
                                        class=format!("{input_cls} selectable-text")
                                        placeholder=move || lang.get().wizard_root_prefix_placeholder()
                                        prop:value=form.root_prefix
                                        on:input=move |ev| form.root_prefix.set(event_target_value(&ev))
                                        disabled=move || is_busy.get()
                                    />
                                </div>

                                {if supports_custom_oauth {
                                    if is_settings {
                                        view! {
                                            <>
                                                <div class=row_cls style=row_style>
                                                    <label class=label_cls style=label_style>
                                                        {move || lang.get().settings_client_id_label()}
                                                    </label>
                                                    <input
                                                        type="text"
                                                        class=format!("{input_cls} selectable-text")
                                                        placeholder="xxxx.apps.googleusercontent.com"
                                                        prop:value=form.client_id
                                                        on:input=move |ev| form.client_id.set(event_target_value(&ev))
                                                        disabled=move || is_busy.get()
                                                    />
                                                </div>
                                                <div class=row_cls style=row_style>
                                                    <label class=label_cls style=label_style>
                                                        {move || lang.get().settings_client_secret_label()}
                                                    </label>
                                                    <input
                                                        type="password"
                                                        class=input_cls
                                                        placeholder="GOCSPX-xxxxxxxxxxxxxxxx"
                                                        prop:value=form.client_secret
                                                        on:input=move |ev| form.client_secret.set(event_target_value(&ev))
                                                        disabled=move || is_busy.get()
                                                    />
                                                </div>
                                                {if is_drive {
                                                    view! {
                                                        <p style="font-size: 0.78rem; color: var(--text-secondary); line-height: 1.4; margin: 0;">
                                                            {move || lang.get().settings_api_reauth_hint()}
                                                        </p>
                                                    }.into_view()
                                                } else {
                                                    ().into_view()
                                                }}
                                            </>
                                        }.into_view()
                                    } else {
                                        view! {
                                            <div style="margin-top: 0.2rem;">
                                                <button
                                                    type="button"
                                                    class="accordion-header-btn"
                                                    on:click=move |_| show_oauth_advanced.update(|v| *v = !*v)
                                                >
                                                    <span style="font-weight: 600; font-size: 0.85rem; display: flex; align-items: center;">
                                                        <span class=move || if show_oauth_advanced.get() { "accordion-chevron open" } else { "accordion-chevron" } style="display: inline-flex; align-items: center;">
                                                            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                                                                <polyline points="9 18 15 12 9 6"/>
                                                            </svg>
                                                        </span>
                                                        {move || lang.get().wizard_advanced_api_expander()}
                                                    </span>
                                                </button>

                                                <div class=move || if show_oauth_advanced.get() { "soft-collapse-wrapper expanded" } else { "soft-collapse-wrapper" }>
                                                    <div class="soft-collapse-inner">
                                                        <div style="padding: 0.85rem; background: rgba(0, 0, 0, 0.15); border: 1px solid var(--card-border); border-radius: var(--radius-box, 6px); display: flex; flex-direction: column; gap: 0.65rem;">
                                                            {if is_drive {
                                                                view! {
                                                                    <p style="font-size: 0.8rem; color: var(--text-secondary); line-height: 1.4; margin: 0;">
                                                                        {move || lang.get().settings_custom_api_desc()}
                                                                    </p>
                                                                }.into_view()
                                                            } else {
                                                                ().into_view()
                                                            }}
                                                            <div class="wizard-input-group" style="margin-bottom: 0; gap: 0.3rem;">
                                                                <label style="font-size: 0.8rem; font-weight: 600; color: var(--text-secondary);">
                                                                    {move || lang.get().settings_client_id_label()}
                                                                </label>
                                                                <input
                                                                    type="text"
                                                                    class="wizard-input selectable-text"
                                                                    placeholder=move || lang.get().optional_placeholder()
                                                                    prop:value=form.client_id
                                                                    on:input=move |ev| form.client_id.set(event_target_value(&ev))
                                                                    disabled=move || is_busy.get()
                                                                />
                                                            </div>
                                                            <div class="wizard-input-group" style="margin-bottom: 0; gap: 0.3rem;">
                                                                <label style="font-size: 0.8rem; font-weight: 600; color: var(--text-secondary);">
                                                                    {move || lang.get().settings_client_secret_label()}
                                                                </label>
                                                                <input
                                                                    type="password"
                                                                    class="wizard-input"
                                                                    placeholder=move || lang.get().optional_placeholder()
                                                                    prop:value=form.client_secret
                                                                    on:input=move |ev| form.client_secret.set(event_target_value(&ev))
                                                                    disabled=move || is_busy.get()
                                                                />
                                                            </div>
                                                        </div>
                                                    </div>
                                                </div>
                                            </div>
                                        }.into_view()
                                    }
                                } else {
                                    ().into_view()
                                }}
                            </>
                        }.into_view()
                    }
                }
            }}
        </div>
    }
}

fn copy_text_to_clipboard(text: &str) {
    let Some(win) = leptos::web_sys::window() else {
        return;
    };

    // Attempt the modern async Clipboard API first without eval.
    if let Ok(navigator) = js_sys::Reflect::get(&win, &wasm_bindgen::JsValue::from_str("navigator"))
    {
        if let Ok(clipboard) =
            js_sys::Reflect::get(&navigator, &wasm_bindgen::JsValue::from_str("clipboard"))
        {
            if let Ok(write_fn_val) =
                js_sys::Reflect::get(&clipboard, &wasm_bindgen::JsValue::from_str("writeText"))
            {
                if let Some(write_fn) =
                    wasm_bindgen::JsCast::dyn_ref::<js_sys::Function>(&write_fn_val)
                {
                    let _ = write_fn.call1(&clipboard, &wasm_bindgen::JsValue::from_str(text));
                }
            }
        }
    }

    // Fallback via hidden textarea selection + execCommand("copy") for WebKitGTK.
    let Some(doc) = win.document() else {
        return;
    };
    let Some(body) = doc.body() else {
        return;
    };
    let Ok(el) = doc.create_element("textarea") else {
        return;
    };
    let _ = el.set_attribute("readonly", "");
    let _ = js_sys::Reflect::set(
        &el,
        &wasm_bindgen::JsValue::from_str("value"),
        &wasm_bindgen::JsValue::from_str(text),
    );
    if let Some(html_el) = wasm_bindgen::JsCast::dyn_ref::<leptos::web_sys::HtmlElement>(&el) {
        let style = html_el.style();
        let _ = style.set_property("position", "fixed");
        let _ = style.set_property("left", "-9999px");
    }
    if body.append_child(&el).is_ok() {
        if let Ok(select_val) =
            js_sys::Reflect::get(&el, &wasm_bindgen::JsValue::from_str("select"))
        {
            if let Some(select_fn) = wasm_bindgen::JsCast::dyn_ref::<js_sys::Function>(&select_val)
            {
                let _ = select_fn.call0(&el);
            }
        }
        if let Ok(exec_val) =
            js_sys::Reflect::get(&doc, &wasm_bindgen::JsValue::from_str("execCommand"))
        {
            if let Some(exec_fn) = wasm_bindgen::JsCast::dyn_ref::<js_sys::Function>(&exec_val) {
                let _ = exec_fn.call1(&doc, &wasm_bindgen::JsValue::from_str("copy"));
            }
        }
        let _ = body.remove_child(&el);
    }
}

#[component]
pub fn SetupWizard<F>(
    lang: ReadSignal<Language>,
    /// Set while the wizard must stay open because the user has not saved the recovery key yet
    recovery_key_pending: RwSignal<bool>,
    password: ReadSignal<String>,
    set_password: WriteSignal<String>,
    confirm_password: ReadSignal<String>,
    set_confirm_password: WriteSignal<String>,
    on_setup_finished: F,
) -> impl IntoView
where
    F: Fn() + Copy + 'static,
{
    // Active wizard step: 1 = Cloud Storage, 2 = Vault Setup, 3 = Recovery Key Backup
    let (current_step, set_current_step) = create_signal(1u8);

    // Step 1 states
    let provider_form = ProviderFormState::new();
    let (provider_connected, set_provider_connected) = create_signal(false);
    let (connected_provider_label, set_connected_provider_label) =
        create_signal("Google Drive".to_string());
    let (connected_remote_name, set_connected_remote_name) =
        create_signal("mycloud_drive".to_string());
    let (connected_root_prefix, set_connected_root_prefix) = create_signal(Option::<String>::None);
    let step1_loading = create_rw_signal(false);
    let (step1_error, set_step1_error) = create_signal(Option::<String>::None);

    // Check if rclone provider is already configured and load existing credentials/remotes
    create_effect(move |_| {
        leptos::spawn_local(async move {
            if let Ok(prov_status) = tauri_bridge::get_cloud_provider_status().await {
                provider_form.apply_status(&prov_status);
                if prov_status.configured {
                    set_provider_connected.set(true);
                    set_connected_provider_label.set(prov_status.provider_display_name);
                    set_connected_remote_name.set(prov_status.remote_name);
                    set_connected_root_prefix.set(prov_status.root_prefix);
                }
            } else if let Ok(setup_info) = tauri_bridge::check_setup_status().await {
                if setup_info.rclone_configured {
                    set_provider_connected.set(true);
                    if !setup_info.provider_display_name.is_empty() {
                        set_connected_provider_label.set(setup_info.provider_display_name);
                    }
                    set_connected_remote_name.set(setup_info.remote_name);
                    set_connected_root_prefix.set(setup_info.root_prefix);
                }
            }
            if let Ok(creds) = tauri_bridge::get_drive_api_credentials().await {
                if !creds.client_id.is_empty() {
                    provider_form.client_id.set(creds.client_id);
                }
                if !creds.client_secret.is_empty() {
                    provider_form.client_secret.set(creds.client_secret);
                }
            }
        });
    });

    // Step 2 states
    let (scanning_vaults, set_scanning_vaults) = create_signal(false);
    let (remote_vaults, set_remote_vaults) = create_signal(Vec::<String>::new());
    let (selected_vault, set_selected_vault) = create_signal(String::new());

    // Step 2: Existing vault recovery states
    let (recovery_key_input, set_recovery_key_input) = create_signal(String::new());
    let (recovery_verifying, set_recovery_verifying) = create_signal(false);
    let (recovery_verified, set_recovery_verified) = create_signal(false);
    let (existing_new_pw, set_existing_new_pw) = create_signal(String::new());
    let (existing_confirm_pw, set_existing_confirm_pw) = create_signal(String::new());
    let (linking_loading, set_linking_loading) = create_signal(false);
    let (existing_vault_error, set_existing_vault_error) = create_signal(Option::<String>::None);

    // Step 2: Create new vault states
    let (show_create_new, set_show_create_new) = create_signal(false);
    let (new_vault_name, set_new_vault_name) = create_signal(String::new());
    let (step2_create_loading, set_step2_create_loading) = create_signal(false);
    let (step2_create_error, set_step2_create_error) = create_signal(Option::<String>::None);

    // Step 3 states
    let (generated_recovery_key, set_generated_recovery_key) = create_signal(String::new());
    let (recovery_countdown, set_recovery_countdown) = create_signal(0u8);
    let (step3_unlocking, set_step3_unlocking) = create_signal(false);
    let (step3_error, set_step3_error) = create_signal(Option::<String>::None);
    let (key_copied, set_key_copied) = create_signal(false);

    // Step 1: Provision and verify selected cloud provider
    let on_connect_provider = move |_| {
        let req = provider_form.build_request(None);
        step1_loading.set(true);
        set_step1_error.set(None);
        leptos::spawn_local(async move {
            match tauri_bridge::configure_cloud_provider(req).await {
                Ok(_) => {
                    provider_form.scrub_secrets();
                    if let Ok(prov_status) = tauri_bridge::get_cloud_provider_status().await {
                        provider_form.apply_status(&prov_status);
                        set_connected_provider_label.set(prov_status.provider_display_name);
                        set_connected_remote_name.set(prov_status.remote_name);
                        set_connected_root_prefix.set(prov_status.root_prefix);
                    }
                    step1_loading.set(false);
                    set_provider_connected.set(true);
                }
                Err(err) => {
                    step1_loading.set(false);
                    set_step1_error.set(Some(err));
                }
            }
        });
    };

    // Transition from Step 1 to Step 2: look for existing vaults in the cloud
    let on_go_to_step2 = move |_| {
        set_scanning_vaults.set(true);
        set_step2_create_error.set(None);
        set_current_step.set(2);
        leptos::spawn_local(async move {
            match tauri_bridge::list_remote_vaults().await {
                Ok(vaults) => {
                    if let Some(first) = vaults.first() {
                        set_selected_vault.set(first.clone());
                    }
                    set_remote_vaults.set(vaults);
                }
                Err(e) => {
                    // "No vaults" would be wrong here and suggest creating a second one
                    set_remote_vaults.set(Vec::new());
                    set_step1_error.set(Some(e));
                    set_current_step.set(1);
                }
            }
            set_scanning_vaults.set(false);
        });
    };

    // Step 2 (Existing Vault): Verify 52-char recovery key
    let on_verify_recovery_key = move |_| {
        let v_name = selected_vault.get_untracked();
        let key = recovery_key_input.get_untracked().trim().to_string();
        if key.is_empty() {
            set_existing_vault_error.set(Some(
                lang.get_untracked().wizard_recovery_key_empty().to_string(),
            ));
            return;
        }
        set_recovery_verifying.set(true);
        set_existing_vault_error.set(None);
        leptos::spawn_local(async move {
            match tauri_bridge::verify_cloud_vault_recovery_key(v_name, key).await {
                Ok(_) => {
                    set_recovery_verifying.set(false);
                    set_recovery_verified.set(true);
                }
                Err(e) => {
                    set_recovery_verifying.set(false);
                    set_existing_vault_error.set(Some(e));
                }
            }
        });
    };

    // Step 2 (Existing Vault): Link and unlock vault with new local password
    let on_link_and_unlock_vault = move |_| {
        let v_name = selected_vault.get_untracked();
        let key = recovery_key_input.get_untracked().trim().to_string();
        let pw = existing_new_pw.get_untracked();
        let confirm = existing_confirm_pw.get_untracked();

        if pw.len() < 8 {
            set_existing_vault_error.set(Some(lang.get_untracked().wizard_pw_short().to_string()));
            return;
        }
        if pw != confirm {
            set_existing_vault_error
                .set(Some(lang.get_untracked().wizard_pw_mismatch().to_string()));
            return;
        }

        set_linking_loading.set(true);
        set_existing_vault_error.set(None);
        leptos::spawn_local(async move {
            match tauri_bridge::recover_cloud_vault(v_name, key, pw).await {
                Ok(_) => {
                    set_linking_loading.set(false);
                    set_recovery_key_input.set(String::new());
                    set_existing_new_pw.set(String::new());
                    set_existing_confirm_pw.set(String::new());
                    on_setup_finished();
                }
                Err(e) => {
                    set_linking_loading.set(false);
                    set_existing_vault_error.set(Some(e));
                }
            }
        });
    };

    // Step 2 (New Vault): Initialize new vault with custom name & password
    let on_create_new_vault = move |_| {
        let v_name = new_vault_name.get_untracked().trim().to_string();
        let pw = password.get_untracked();
        let confirm = confirm_password.get_untracked();

        if v_name.is_empty() {
            set_step2_create_error.set(Some(
                lang.get_untracked().wizard_vault_name_empty().to_string(),
            ));
            return;
        }

        let vault_exists_remotely = remote_vaults
            .get_untracked()
            .iter()
            .any(|r| r.eq_ignore_ascii_case(&v_name));
        if vault_exists_remotely {
            let err_msg = lang.get_untracked().translate_error("A vault with this name already exists in cloud storage. Please choose a different name or recover the existing vault.");
            set_step2_create_error.set(Some(err_msg));
            return;
        }

        if pw.len() < 8 {
            set_step2_create_error.set(Some(lang.get_untracked().wizard_pw_short().to_string()));
            return;
        }
        if pw != confirm {
            set_step2_create_error.set(Some(lang.get_untracked().wizard_pw_mismatch().to_string()));
            return;
        }

        set_step2_create_loading.set(true);
        set_step2_create_error.set(None);
        // Before the request: the status poll may see the finished vault first and close the wizard
        recovery_key_pending.set(true);
        leptos::spawn_local(async move {
            match tauri_bridge::initialize_vault_named(v_name, pw).await {
                Ok(msg) => {
                    set_step2_create_loading.set(false);
                    let key = if let Some(pos) = msg.find("Recovery Key:") {
                        msg[pos + "Recovery Key:".len()..].trim().to_string()
                    } else {
                        msg.clone()
                    };
                    set_generated_recovery_key.set(key);
                    set_recovery_countdown.set(5);
                    set_current_step.set(3);
                    leptos::spawn_local(async move {
                        for remaining in (1..=5u8).rev() {
                            set_recovery_countdown.set(remaining);
                            gloo_timers::future::TimeoutFuture::new(1000).await;
                        }
                        set_recovery_countdown.set(0);
                    });
                }
                Err(e) => {
                    recovery_key_pending.set(false);
                    set_step2_create_loading.set(false);
                    set_step2_create_error.set(Some(lang.get_untracked().translate_error(&e)));
                }
            }
        });
    };

    // Step 3: Finish backup and unlock vault
    let on_finish_step3 = move |_| {
        if recovery_countdown.get_untracked() == 0 && !step3_unlocking.get_untracked() {
            set_step3_unlocking.set(true);
            set_step3_error.set(None);
            let pw = password.get_untracked();
            leptos::spawn_local(async move {
                match tauri_bridge::unlock_vault(pw).await {
                    Ok(_) => {
                        set_step3_unlocking.set(false);
                        // Do not keep the secrets in the page any longer
                        set_generated_recovery_key.set(String::new());
                        set_password.set(String::new());
                        set_confirm_password.set(String::new());
                        recovery_key_pending.set(false);
                        on_setup_finished();
                    }
                    Err(e) => {
                        set_step3_unlocking.set(false);
                        set_step3_error.set(Some(lang.get_untracked().translate_error(&e)));
                    }
                }
            });
        }
    };

    view! {
        <div class="wizard-container">
            <div class="wizard-header">
                <h2 class="wizard-title">
                    {move || lang.get().wizard_title()}
                </h2>
                <p class="wizard-subtitle">
                    {move || lang.get().wizard_subtitle()}
                </p>
            </div>

            // ==================== STEP 1: Cloud Storage ====================
            <div
                class=move || {
                    if current_step.get() == 1 {
                        "wizard-card wizard-card-active"
                    } else if current_step.get() > 1 {
                        "wizard-card wizard-card-done"
                    } else {
                        "wizard-card"
                    }
                }
                style=move || if current_step.get() == 1 { "display: block;" } else { "display: none;" }
            >
                <div class="wizard-step-header">
                    <span class="wizard-step-title">
                        {move || lang.get().wizard_step1_badge()}
                    </span>
                    {move || if provider_connected.get() {
                        view! { <span class="system-badge" style="color: var(--color-success);">{lang.get().wizard_badge_connected()}</span> }
                    } else {
                        view! { <span class="system-badge" style="color: var(--accent-color);">{lang.get().state_setup_required()}</span> }
                    }}
                </div>
                <div class="wizard-step-desc">
                    {move || lang.get().wizard_step1_desc()}
                </div>

                // If not yet connected
                {move || if !provider_connected.get() {
                    view! {
                        <div style="margin-top: 0.75rem; display: flex; flex-direction: column; gap: 0.85rem;">
                            <ProviderConfigFields
                                lang=lang
                                form=provider_form
                                is_busy=step1_loading
                                is_settings=false
                            />

                            <button
                                class="btn btn-primary"
                                style="width: 100%; display: flex; align-items: center; justify-content: center; gap: 0.5rem;"
                                on:click=on_connect_provider
                                disabled=move || step1_loading.get()
                            >
                                {move || {
                                    let prov = provider_form.selected_provider.get();
                                    if step1_loading.get() {
                                        view! {
                                            <>
                                                <span class="spinner"></span>
                                                <span>{provider_loading_label(lang.get(), &prov)}</span>
                                            </>
                                        }
                                    } else {
                                        view! {
                                            <>
                                                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                                                    <path d="M17.5 19H9a7 7 0 1 1 6.71-9h1.79a4.5 4.5 0 1 1 0 9Z"/>
                                                </svg>
                                                <span>{provider_button_label(lang.get(), &prov)}</span>
                                            </>
                                        }
                                    }
                                }}
                            </button>

                            {move || step1_error.get().map(|err| {
                                view! {
                                    <div class="wizard-status-msg wizard-msg-error" style="margin-top: 0.25rem;">
                                        {lang.get().translate_error(&err)}
                                    </div>
                                }
                            })}
                        </div>
                    }.into_view()
                } else {
                    view! {
                        <div style="margin-top: 1rem; display: flex; flex-direction: column; gap: 0.75rem;">
                            <div class="wizard-status-msg wizard-msg-success" style="margin: 0; display: flex; flex-direction: column; gap: 0.35rem;">
                                <span>{move || lang.get().wizard_provider_connected_msg(&connected_provider_label.get())}</span>
                                <span style="font-family: ui-monospace, monospace; font-size: 0.78rem; opacity: 0.9;">
                                    {move || {
                                        let r = connected_remote_name.get();
                                        match connected_root_prefix.get() {
                                            Some(p) if !p.is_empty() => format!("{r}:{p}"),
                                            _ => format!("{r}:"),
                                        }
                                    }}
                                </span>
                            </div>
                            <button
                                class="btn btn-primary"
                                style="width: 100%;"
                                on:click=on_go_to_step2
                            >
                                <span>{move || lang.get().wizard_next_step_btn()}</span>
                                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                                    <path d="M5 12h14"/><path d="m12 5 7 7-7 7"/>
                                </svg>
                            </button>
                            {move || step1_error.get().map(|err| view! {
                                <div class="wizard-status-msg wizard-msg-error" style="margin-top: 0;">
                                    {lang.get().translate_error(&err)}
                                </div>
                            })}
                            <button
                                type="button"
                                class="btn"
                                style="width: 100%;"
                                on:click=move |_| {
                                    set_provider_connected.set(false);
                                    set_step1_error.set(None);
                                }
                            >
                                <span>{move || lang.get().wizard_change_provider_btn()}</span>
                            </button>
                        </div>
                    }.into_view()
                }}
            </div>

            // ==================== STEP 2: Cryptographic Vault Configuration ====================
            <div
                class=move || {
                    if current_step.get() == 2 {
                        "wizard-card wizard-card-active"
                    } else if current_step.get() > 2 {
                        "wizard-card wizard-card-done"
                    } else {
                        "wizard-card"
                    }
                }
                style=move || if current_step.get() == 2 { "display: block;" } else { "display: none;" }
            >
                <div class="wizard-step-header">
                    <span class="wizard-step-title">
                        {move || lang.get().wizard_step2_badge()}
                    </span>
                </div>
                <div class="wizard-step-desc">
                    {move || lang.get().wizard_step2_desc()}
                </div>

                // Scanning spinner
                {move || if scanning_vaults.get() {
                    view! {
                        <div style="display: flex; align-items: center; justify-content: center; gap: 0.75rem; padding: 2rem 0; color: var(--text-secondary);">
                            <span class="spinner"></span>
                            <span>{lang.get().wizard_scanning_vaults()}</span>
                        </div>
                    }.into_view()
                } else if !remote_vaults.get().is_empty() {
                    // CASE 1: At least one vault found in the cloud
                    view! {
                        <div style="margin-top: 1rem;">
                            // Header: Existing Vault Detected
                            <button
                                type="button"
                                class="accordion-header-btn"
                                on:click=move |_| set_show_create_new.set(false)
                            >
                                <span style="font-weight: 600; font-size: 0.88rem; display: flex; align-items: center;">
                                    <span class=move || if !show_create_new.get() { "accordion-chevron open" } else { "accordion-chevron" } style="display: inline-flex; align-items: center;">
                                        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                                            <polyline points="9 18 15 12 9 6"/>
                                        </svg>
                                    </span>
                                    {lang.get().wizard_existing_vault_title()}
                                </span>
                                <span class="system-badge" style="color: var(--color-success);">{lang.get().wizard_badge_found_in_cloud()}</span>
                            </button>

                            // Body: Existing Vault (Mutually Exclusive Soft Accordion)
                            <div class=move || if !show_create_new.get() { "soft-collapse-wrapper expanded" } else { "soft-collapse-wrapper" }>
                                <div class="soft-collapse-inner">
                                    <div style="padding: 1rem; background: rgba(0, 0, 0, 0.18); border: 1px solid var(--border-color); border-radius: var(--radius-box, 6px); display: flex; flex-direction: column; gap: 0.75rem;">
                                        <p style="font-size: 0.8rem; color: var(--text-secondary); margin: 0; line-height: 1.4;">
                                            {lang.get().wizard_existing_vault_desc()}
                                        </p>

                                        // Vault selector (badge if single, select if multiple)
                                        {move || {
                                            let vaults = remote_vaults.get();
                                            if vaults.len() > 1 {
                                                view! {
                                                    <div>
                                                        <select
                                                            class="wizard-input"
                                                            on:change=move |ev| {
                                                                let val = event_target_value(&ev);
                                                                set_selected_vault.set(val);
                                                                set_recovery_verified.set(false);
                                                                set_existing_vault_error.set(None);
                                                            }
                                                        >
                                                            {vaults.into_iter().map(|v| {
                                                                let v_clone = v.clone();
                                                                let is_sel = {
                                                                    let v_check = v_clone.clone();
                                                                    move || selected_vault.get() == v_check
                                                                };
                                                                view! { <option value=v_clone selected=is_sel>{v}</option> }
                                                            }).collect_view()}
                                                        </select>
                                                    </div>
                                                }.into_view()
                                            } else {
                                                view! {
                                                    <div style="padding: 0.5rem 0.75rem; background: rgba(255, 255, 255, 0.05); border-radius: 6px; font-weight: 600; font-size: 0.9rem; display: flex; align-items: center; gap: 0.5rem;">
                                                        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                                                            <path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/>
                                                        </svg>
                                                        <span>{move || selected_vault.get()}</span>
                                                    </div>
                                                }.into_view()
                                            }
                                        }}

                                        // If the recovery key has not been verified yet
                                        {move || if !recovery_verified.get() {
                                            view! {
                                                <div style="display: flex; flex-direction: column; gap: 0.5rem;">
                                                    <input
                                                        type="text"
                                                        class="wizard-input selectable-text"
                                                        placeholder=move || lang.get().recovery_key_placeholder()
                                                        prop:value=recovery_key_input
                                                        on:input=move |ev| set_recovery_key_input.set(event_target_value(&ev))
                                                        disabled=move || recovery_verifying.get()
                                                    />
                                                    <button
                                                        class="btn btn-primary"
                                                        style="width: 100%; display: flex; align-items: center; justify-content: center; gap: 0.5rem;"
                                                        on:click=on_verify_recovery_key
                                                        disabled=move || recovery_verifying.get()
                                                    >
                                                        {move || if recovery_verifying.get() {
                                                            view! {
                                                                <>
                                                                    <span class="spinner"></span>
                                                                    <span>"..."</span>
                                                                </>
                                                            }
                                                        } else {
                                                            view! {
                                                                <>
                                                                    <span>{lang.get().wizard_verify_key_btn()}</span>
                                                                </>
                                                            }
                                                        }}
                                                    </button>
                                                </div>
                                            }.into_view()
                                        } else {
                                            // Recovery key verified; show new password fields
                                            view! {
                                                <div style="display: flex; flex-direction: column; gap: 0.6rem;">
                                                    <div class="wizard-status-msg wizard-msg-success" style="font-size: 0.8rem; margin: 0 0 0.4rem 0;">
                                                        {lang.get().wizard_key_verified_msg()}
                                                    </div>
                                                    <input
                                                        type="password"
                                                        class="wizard-input"
                                                        placeholder=move || lang.get().new_password_placeholder()
                                                        prop:value=existing_new_pw
                                                        on:input=move |ev| set_existing_new_pw.set(event_target_value(&ev))
                                                        disabled=move || linking_loading.get()
                                                    />
                                                    <input
                                                        type="password"
                                                        class="wizard-input"
                                                        placeholder=move || lang.get().wizard_confirm_placeholder()
                                                        prop:value=existing_confirm_pw
                                                        on:input=move |ev| set_existing_confirm_pw.set(event_target_value(&ev))
                                                        disabled=move || linking_loading.get()
                                                    />
                                                    <button
                                                        class="btn btn-primary"
                                                        style="width: 100%; display: flex; align-items: center; justify-content: center; gap: 0.5rem;"
                                                        on:click=on_link_and_unlock_vault
                                                        disabled=move || linking_loading.get()
                                                    >
                                                        {move || if linking_loading.get() {
                                                            view! {
                                                                <>
                                                                    <span class="spinner"></span>
                                                                    <span>"..."</span>
                                                                </>
                                                            }
                                                        } else {
                                                            view! {
                                                                <>
                                                                    <span>{lang.get().wizard_link_vault_btn()}</span>
                                                                </>
                                                            }
                                                        }}
                                                    </button>
                                                </div>
                                            }.into_view()
                                        }}

                                        {move || existing_vault_error.get().map(|err| {
                                            view! {
                                                <div class="wizard-status-msg wizard-msg-error" style="margin-top: 0.5rem;">
                                                    {lang.get().translate_error(&err)}
                                                </div>
                                            }
                                        })}
                                    </div>
                                </div>
                            </div>

                            // Bottom section: Expandable "Create New Vault" panel
                            <div style="margin-top: 0.75rem;">
                                <button
                                    type="button"
                                    class="accordion-header-btn"
                                    on:click=move |_| set_show_create_new.set(true)
                                >
                                    <span style="font-weight: 600; font-size: 0.88rem; display: flex; align-items: center;">
                                        <span class=move || if show_create_new.get() { "accordion-chevron open" } else { "accordion-chevron" } style="display: inline-flex; align-items: center;">
                                            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                                                <polyline points="9 18 15 12 9 6"/>
                                            </svg>
                                        </span>
                                        {move || lang.get().wizard_create_new_expander()}
                                    </span>
                                </button>

                                <div class=move || if show_create_new.get() { "soft-collapse-wrapper expanded" } else { "soft-collapse-wrapper" }>
                                    <div class="soft-collapse-inner">
                                        <div style="padding: 1rem; background: rgba(0, 0, 0, 0.18); border: 1px solid var(--border-color); border-radius: var(--radius-box, 6px);">
                                            <div class="wizard-input-group">
                                                <input
                                                    type="text"
                                                    class="wizard-input"
                                                    placeholder=move || lang.get().wizard_vault_name_placeholder()
                                                    prop:value=new_vault_name
                                                    on:input=move |ev| set_new_vault_name.set(event_target_value(&ev))
                                                    disabled=move || step2_create_loading.get()
                                                />
                                                <input
                                                    type="password"
                                                    class="wizard-input"
                                                    placeholder=move || lang.get().wizard_password_placeholder()
                                                    prop:value=password
                                                    on:input=move |ev| set_password.set(event_target_value(&ev))
                                                    disabled=move || step2_create_loading.get()
                                                />
                                                <input
                                                    type="password"
                                                    class="wizard-input"
                                                    placeholder=move || lang.get().wizard_confirm_placeholder()
                                                    prop:value=confirm_password
                                                    on:input=move |ev| set_confirm_password.set(event_target_value(&ev))
                                                    disabled=move || step2_create_loading.get()
                                                />
                                            </div>

                                            <button
                                                class="btn btn-primary"
                                                style="width: 100%;"
                                                on:click=on_create_new_vault
                                                disabled=move || step2_create_loading.get()
                                            >
                                                {move || if step2_create_loading.get() {
                                                    view! {
                                                        <>
                                                            <span class="spinner"></span>
                                                            <span>{lang.get().wizard_initializing()}</span>
                                                        </>
                                                    }
                                                } else {
                                                    view! {
                                                        <>
                                                            <span>{lang.get().wizard_init_vault()}</span>
                                                        </>
                                                    }
                                                }}
                                            </button>

                                            {move || step2_create_error.get().map(|err| {
                                                view! {
                                                    <div class="wizard-status-msg wizard-msg-error" style="margin-top: 0.5rem;">
                                                        {lang.get().translate_error(&err)}
                                                    </div>
                                                }
                                            })}
                                        </div>
                                    </div>
                                </div>
                            </div>
                        </div>
                    }.into_view()
                } else {
                    // CASE 2: No vaults in the cloud -> Direct New Vault Creation Form
                    view! {
                        <div style="margin-top: 1rem;">
                            <div class="wizard-input-group">
                                <input
                                    type="text"
                                    class="wizard-input"
                                    placeholder=move || lang.get().wizard_vault_name_placeholder()
                                    prop:value=new_vault_name
                                    on:input=move |ev| set_new_vault_name.set(event_target_value(&ev))
                                    disabled=move || step2_create_loading.get()
                                />
                                <input
                                    type="password"
                                    class="wizard-input"
                                    placeholder=move || lang.get().wizard_password_placeholder()
                                    prop:value=password
                                    on:input=move |ev| set_password.set(event_target_value(&ev))
                                    disabled=move || step2_create_loading.get()
                                />
                                <input
                                    type="password"
                                    class="wizard-input"
                                    placeholder=move || lang.get().wizard_confirm_placeholder()
                                    prop:value=confirm_password
                                    on:input=move |ev| set_confirm_password.set(event_target_value(&ev))
                                    disabled=move || step2_create_loading.get()
                                />
                            </div>

                            <button
                                class="btn btn-primary"
                                style="width: 100%;"
                                on:click=on_create_new_vault
                                disabled=move || step2_create_loading.get()
                            >
                                {move || if step2_create_loading.get() {
                                    view! {
                                        <>
                                            <span class="spinner"></span>
                                            <span>{lang.get().wizard_initializing()}</span>
                                        </>
                                    }
                                } else {
                                    view! {
                                        <>
                                            <span>{lang.get().wizard_init_vault()}</span>
                                        </>
                                    }
                                }}
                            </button>

                            {move || step2_create_error.get().map(|err| {
                                view! {
                                    <div class="wizard-status-msg wizard-msg-error" style="margin-top: 0.5rem;">
                                        {lang.get().translate_error(&err)}
                                    </div>
                                }
                            })}
                        </div>
                    }.into_view()
                }}
            </div>

            // ==================== STEP 3: Back Up Recovery Key ====================
            <div
                class=move || {
                    if current_step.get() == 3 {
                        "wizard-card wizard-card-active"
                    } else {
                        "wizard-card"
                    }
                }
                style=move || if current_step.get() == 3 { "display: block;" } else { "display: none;" }
            >
                <div class="wizard-step-header">
                    <span class="wizard-step-title">
                        {move || lang.get().wizard_step3_badge()}
                    </span>
                </div>

                <div class="recovery-key-box" style="margin-top: 10px; padding: 14px; background: rgba(0, 0, 0, 0.2); border: 1px solid var(--accent-color); border-radius: 8px;">
                    <h4 style="margin: 0 0 6px 0; color: var(--accent-color); font-size: 0.95rem;">
                        {move || lang.get().wizard_recovery_title()}
                    </h4>
                    <p style="font-size: 0.82rem; margin: 0 0 10px 0; color: var(--text-secondary); line-height: 1.4;">
                        {move || lang.get().wizard_recovery_desc()}
                    </p>
                    <div style="padding: 10px; background: rgba(0, 0, 0, 0.35); border-radius: 6px; font-family: monospace; font-size: 0.95rem; word-break: break-all; user-select: all; text-align: center; margin-bottom: 12px; border: 1px dashed var(--accent-color); font-weight: 700; letter-spacing: 1px;">
                        <code class="selectable-text">{move || generated_recovery_key.get()}</code>
                    </div>

                    // Copy Button
                    <button
                        type="button"
                        class="btn"
                        style="width: 100%; margin-bottom: 0.65rem; display: flex; align-items: center; justify-content: center; gap: 0.45rem;"
                        on:click=move |_| {
                            let k = generated_recovery_key.get_untracked();
                            copy_text_to_clipboard(&k);
                            set_key_copied.set(true);
                            leptos::spawn_local(async move {
                                gloo_timers::future::TimeoutFuture::new(2000).await;
                                set_key_copied.set(false);
                            });
                        }
                    >
                        {move || if key_copied.get() {
                            view! {
                                <>
                                    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="var(--color-success)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                                        <polyline points="20 6 9 17 4 12"/>
                                    </svg>
                                    <span style="color: var(--color-success); font-weight: 600;">{lang.get().wizard_key_copied_btn()}</span>
                                </>
                            }.into_view()
                        } else {
                            view! {
                                <>
                                    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                                        <rect width="8" height="4" x="8" y="2" rx="1" ry="1"/>
                                        <path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2"/>
                                    </svg>
                                    <span>{lang.get().wizard_copy_key_btn()}</span>
                                </>
                            }.into_view()
                        }}
                    </button>

                    <button
                        class="btn btn-primary"
                        style=move || {
                            if recovery_countdown.get() > 0 || step3_unlocking.get() {
                                "width: 100%; opacity: 0.65; cursor: not-allowed;"
                            } else {
                                "width: 100%;"
                            }
                        }
                        disabled=move || { recovery_countdown.get() > 0 || step3_unlocking.get() }
                        on:click=on_finish_step3
                    >
                        {move || {
                            let rem = recovery_countdown.get();
                            if rem > 0 {
                                lang.get().wizard_recovery_countdown_btn(rem)
                            } else if step3_unlocking.get() {
                                lang.get().wizard_initializing().to_string()
                            } else {
                                lang.get().wizard_recovery_confirm_btn().to_string()
                            }
                        }}
                    </button>

                    {move || step3_error.get().map(|err| {
                        view! {
                            <div class="wizard-status-msg wizard-msg-error" style="margin-top: 0.6rem;">
                                {err}
                            </div>
                        }
                    })}
                </div>
            </div>
        </div>
    }
}
