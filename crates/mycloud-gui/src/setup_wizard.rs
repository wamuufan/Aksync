use crate::i18n::{tr, Language};
use crate::icons::Icon;
use crate::tauri_bridge::{self, CloudProviderConfigRequest, CloudProviderStatusPayload};
use crate::widgets::{ButtonLabel, Disclosure, Field, Notice, NoticeKind, OutcomeNotice, Spinner};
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

/// The place in the cloud as rclone writes it
pub fn remote_address(remote: &str, root_prefix: Option<&str>) -> String {
    format!("{remote}:{}", root_prefix.unwrap_or_default())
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
    let t = move |text: fn(&Language) -> &'static str| tr(lang, text);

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

    let text_field = move |label: fn(&Language) -> &'static str,
                           placeholder: TextProp,
                           value: RwSignal<String>| {
        view! {
            <Field label=t(label)>
                <input
                    type="text"
                    placeholder=move || placeholder.get()
                    prop:value=value
                    on:input=move |ev| value.set(event_target_value(&ev))
                    disabled=is_busy
                />
            </Field>
        }
    };
    let secret_field = move |label: fn(&Language) -> &'static str,
                             placeholder: TextProp,
                             value: RwSignal<String>| {
        view! {
            <Field label=t(label)>
                <input
                    type="password"
                    placeholder=move || placeholder.get()
                    prop:value=value
                    on:input=move |ev| value.set(event_target_value(&ev))
                    disabled=is_busy
                />
            </Field>
        }
    };
    // `options`: the value for the daemon and the visible name
    let choice_field = move |label: fn(&Language) -> &'static str,
                             options: Vec<(&'static str, TextProp)>,
                             value: Signal<String>,
                             on_change: Callback<String>| {
        view! {
            <Field label=t(label)>
                <select
                    disabled=is_busy
                    on:change=move |ev| on_change.call(event_target_value(&ev))
                >
                    {options
                        .into_iter()
                        .map(|(code, name)| view! {
                            <option value=code prop:selected=move || value.with(|value| value == code)>
                                {move || name.get()}
                            </option>
                        })
                        .collect_view()}
                </select>
            </Field>
        }
    };
    let root_prefix_field = move || {
        text_field(
            Language::wizard_root_prefix_label,
            t(Language::wizard_root_prefix_placeholder).into(),
            form.root_prefix,
        )
    };
    const HIDDEN_SECRET: &str = "••••••••••••••••";

    let s3_fields = move || {
        view! {
            {choice_field(
                Language::wizard_s3_provider_label,
                vec![
                    ("AWS", "Amazon Web Services (AWS S3)".into()),
                    ("Cloudflare", "Cloudflare R2".into()),
                    ("Backblaze", "Backblaze B2 (S3)".into()),
                    ("Wasabi", "Wasabi".into()),
                    ("Minio", "MinIO / Self-Hosted".into()),
                    ("Other", "Other S3 Compatible".into()),
                ],
                form.s3_provider.into(),
                Callback::new(move |provider| form.s3_provider.set(provider)),
            )}
            {text_field(
                Language::wizard_s3_bucket_label,
                t(Language::wizard_s3_bucket_placeholder).into(),
                form.root_prefix,
            )}
            {text_field(
                Language::wizard_s3_endpoint_label,
                t(Language::wizard_s3_endpoint_placeholder).into(),
                form.s3_endpoint,
            )}
            {text_field(
                Language::wizard_s3_region_label,
                t(Language::wizard_s3_region_placeholder).into(),
                form.s3_region,
            )}
            {text_field(Language::wizard_s3_access_key_label, "AKIA...".into(), form.s3_access_key_id)}
            {secret_field(
                Language::wizard_s3_secret_key_label,
                HIDDEN_SECRET.into(),
                form.s3_secret_access_key,
            )}
        }
    };
    let webdav_fields = move || {
        view! {
            {text_field(
                Language::wizard_webdav_url_label,
                t(Language::wizard_webdav_url_placeholder).into(),
                form.webdav_url,
            )}
            {choice_field(
                Language::wizard_webdav_vendor_label,
                vec![
                    ("nextcloud", "Nextcloud".into()),
                    ("owncloud", "ownCloud".into()),
                    ("other", "Standard WebDAV (Other)".into()),
                ],
                form.webdav_vendor.into(),
                Callback::new(move |vendor| form.webdav_vendor.set(vendor)),
            )}
            {text_field(
                Language::wizard_webdav_user_label,
                t(Language::wizard_webdav_user_label).into(),
                form.webdav_user,
            )}
            {secret_field(
                Language::wizard_webdav_password_label,
                HIDDEN_SECRET.into(),
                form.webdav_password,
            )}
            {root_prefix_field()}
        }
    };
    let existing_fields = move || {
        view! {
            <Field label=t(Language::wizard_existing_remote_label)>
                <div class="with-button">
                    <select
                        aria-label=t(Language::wizard_existing_remote_label)
                        disabled=move || is_busy.get() || form.available_remotes.with(Vec::is_empty)
                        on:change=move |ev| form.existing_remote.set(event_target_value(&ev))
                    >
                        {move || {
                            let remotes = form.available_remotes.get();
                            if remotes.is_empty() {
                                return view! { <option value="">{lang.get().wizard_existing_empty()}</option> }
                                    .into_view();
                            }
                            remotes
                                .into_iter()
                                .map(|remote| {
                                    let name = remote.clone();
                                    let is_selected =
                                        move || form.existing_remote.with(|selected| *selected == name);
                                    view! {
                                        <option value=remote.clone() prop:selected=is_selected>{remote}</option>
                                    }
                                })
                                .collect_view()
                        }}
                    </select>
                    <button
                        type="button"
                        disabled=move || is_busy.get() || form.refreshing_remotes.get()
                        on:click=on_refresh_remotes
                    >
                        <ButtonLabel
                            icon=Icon::Sync
                            text=t(Language::wizard_existing_refresh_btn)
                            busy=form.refreshing_remotes
                        />
                    </button>
                </div>
            </Field>
            {root_prefix_field()}
        }
    };
    let oauth_keys = move |id_placeholder: TextProp, secret_placeholder: TextProp| {
        view! {
            {text_field(Language::settings_client_id_label, id_placeholder, form.client_id)}
            {secret_field(Language::settings_client_secret_label, secret_placeholder, form.client_secret)}
        }
    };
    let oauth_fields = move |provider: &str| {
        let has_own_keys = matches!(provider, "drive" | "onedrive" | "dropbox");
        let is_drive = provider == "drive";
        let keys = has_own_keys.then(|| {
            if is_settings {
                view! {
                    {oauth_keys("xxxx.apps.googleusercontent.com".into(), "GOCSPX-xxxxxxxxxxxxxxxx".into())}
                    {is_drive.then(|| view! { <p class="muted">{t(Language::settings_api_reauth_hint)}</p> })}
                }
                .into_view()
            } else {
                let optional = move || t(Language::optional_placeholder).into();
                view! {
                    <Disclosure
                        title=t(Language::wizard_advanced_api_expander)
                        open=show_oauth_advanced
                        on_toggle=move |()| show_oauth_advanced.update(|open| *open = !*open)
                    >
                        {is_drive.then(|| view! { <p class="muted">{t(Language::settings_custom_api_desc)}</p> })}
                        {oauth_keys(optional(), optional())}
                    </Disclosure>
                }
                .into_view()
            }
        });
        view! {
            {root_prefix_field()}
            {keys}
        }
    };

    view! {
        <div class="form">
            {choice_field(
                Language::wizard_provider_label,
                vec![
                    ("drive", "Google Drive".into()),
                    ("onedrive", "Microsoft OneDrive".into()),
                    ("dropbox", "Dropbox".into()),
                    ("s3", t(Language::wizard_provider_s3).into()),
                    ("webdav", t(Language::wizard_provider_webdav).into()),
                    ("pcloud", "pCloud".into()),
                    ("box", "Box".into()),
                    ("existing", t(Language::wizard_provider_existing).into()),
                ],
                form.selected_provider.into(),
                Callback::new(move |provider| form.select_provider(provider)),
            )}
            {move || match form.selected_provider.get().as_str() {
                "s3" => s3_fields().into_view(),
                "webdav" => webdav_fields().into_view(),
                "existing" => existing_fields().into_view(),
                provider => oauth_fields(provider).into_view(),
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
    let on_verify_recovery_key = move |_: ev::MouseEvent| {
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
    let on_link_and_unlock_vault = move |_: ev::MouseEvent| {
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
    let on_create_new_vault = move |_: ev::MouseEvent| {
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
    let on_finish_step3 = move |_: ev::MouseEvent| {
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

    let t = move |text: fn(&Language) -> &'static str| tr(lang, text);
    let translated = move |error: ReadSignal<Option<String>>| {
        Signal::derive(move || {
            let lang = lang.get();
            error.get().map(|e| (true, lang.translate_error(&e)))
        })
    };
    let new_vault_form = move || {
        view! {
            <Field label=t(Language::wizard_vault_name_placeholder)>
                <input
                    type="text"
                    prop:value=new_vault_name
                    on:input=move |ev| set_new_vault_name.set(event_target_value(&ev))
                    disabled=step2_create_loading
                />
            </Field>
            <Field label=t(Language::wizard_password_placeholder)>
                <input
                    type="password"
                    prop:value=password
                    on:input=move |ev| set_password.set(event_target_value(&ev))
                    disabled=step2_create_loading
                />
            </Field>
            <Field label=t(Language::wizard_confirm_placeholder)>
                <input
                    type="password"
                    prop:value=confirm_password
                    on:input=move |ev| set_confirm_password.set(event_target_value(&ev))
                    disabled=step2_create_loading
                />
            </Field>
            <button class="primary" on:click=on_create_new_vault disabled=step2_create_loading>
                <ButtonLabel
                    icon=Icon::Lock
                    text=move || if step2_create_loading.get() {
                        lang.get().wizard_initializing()
                    } else {
                        lang.get().wizard_init_vault()
                    }
                    busy=step2_create_loading
                />
            </button>
            <OutcomeNotice outcome=translated(step2_create_error)/>
        }
    };
    let vault_choice = move || {
        let vaults = remote_vaults.get();
        if vaults.len() < 2 {
            return view! {
                <div class="list">
                    <div class="list-row">{Icon::Folder}<strong>{selected_vault}</strong></div>
                </div>
            }
            .into_view();
        }
        view! {
            <select on:change=move |ev| {
                set_selected_vault.set(event_target_value(&ev));
                set_recovery_verified.set(false);
                set_existing_vault_error.set(None);
            }>
                {vaults
                    .into_iter()
                    .map(|vault| {
                        let name = vault.clone();
                        let is_selected = move || selected_vault.with(|selected| *selected == name);
                        view! { <option value=vault.clone() prop:selected=is_selected>{vault}</option> }
                    })
                    .collect_view()}
            </select>
        }
        .into_view()
    };
    let recovery_form = move || {
        if recovery_verified.get() {
            return view! {
                <Notice kind=NoticeKind::Positive text=t(Language::wizard_key_verified_msg)/>
                <Field label=t(Language::new_password_placeholder)>
                    <input
                        type="password"
                        prop:value=existing_new_pw
                        on:input=move |ev| set_existing_new_pw.set(event_target_value(&ev))
                        disabled=linking_loading
                    />
                </Field>
                <Field label=t(Language::wizard_confirm_placeholder)>
                    <input
                        type="password"
                        prop:value=existing_confirm_pw
                        on:input=move |ev| set_existing_confirm_pw.set(event_target_value(&ev))
                        disabled=linking_loading
                    />
                </Field>
                <button class="primary" on:click=on_link_and_unlock_vault disabled=linking_loading>
                    <ButtonLabel icon=Icon::Unlock text=t(Language::wizard_link_vault_btn) busy=linking_loading/>
                </button>
            };
        }
        view! {
            <input
                type="text"
                placeholder=t(Language::recovery_key_placeholder)
                prop:value=recovery_key_input
                on:input=move |ev| set_recovery_key_input.set(event_target_value(&ev))
                disabled=recovery_verifying
            />
            <button class="primary" on:click=on_verify_recovery_key disabled=recovery_verifying>
                <ButtonLabel icon=Icon::Key text=t(Language::wizard_verify_key_btn) busy=recovery_verifying/>
            </button>
        }
    };
    let vault_step = move || {
        if scanning_vaults.get() {
            return view! {
                <div class="busy"><Spinner/><span>{t(Language::wizard_scanning_vaults)}</span></div>
            }
            .into_view();
        }
        if remote_vaults.with(Vec::is_empty) {
            return new_vault_form().into_view();
        }
        // One of the two is always open
        view! {
            <Disclosure
                title=t(Language::wizard_existing_vault_title)
                open=Signal::derive(move || !show_create_new.get())
                on_toggle=move |()| set_show_create_new.set(false)
            >
                <p class="muted">{t(Language::wizard_existing_vault_desc)}</p>
                <div>
                    <span class="badge positive">{t(Language::wizard_badge_found_in_cloud)}</span>
                </div>
                {vault_choice}
                {recovery_form}
                <OutcomeNotice outcome=translated(existing_vault_error)/>
            </Disclosure>
            <Disclosure
                title=t(Language::wizard_create_new_expander)
                open=show_create_new
                on_toggle=move |()| set_show_create_new.set(true)
            >
                {new_vault_form()}
            </Disclosure>
        }
        .into_view()
    };
    let provider_step = move || {
        if !provider_connected.get() {
            return view! {
                <ProviderConfigFields lang=lang form=provider_form is_busy=step1_loading is_settings=false/>
                <button class="primary" on:click=on_connect_provider disabled=step1_loading>
                    <ButtonLabel
                        icon=Icon::Cloud
                        text=move || {
                            let provider = provider_form.selected_provider.get();
                            if step1_loading.get() {
                                provider_loading_label(lang.get(), &provider)
                            } else {
                                provider_button_label(lang.get(), &provider)
                            }
                        }
                        busy=step1_loading
                    />
                </button>
            };
        }
        view! {
            <Notice
                kind=NoticeKind::Positive
                text=move || connected_provider_label.with(|name| lang.get().wizard_provider_connected_msg(name))
            >
                <code>{move || remote_address(&connected_remote_name.get(), connected_root_prefix.get().as_deref())}</code>
            </Notice>
            <button class="primary" on:click=on_go_to_step2>
                <ButtonLabel icon=Icon::ArrowRight text=t(Language::wizard_next_step_btn)/>
            </button>
            <button on:click=move |_| {
                set_provider_connected.set(false);
                set_step1_error.set(None);
            }>
                {t(Language::wizard_change_provider_btn)}
            </button>
        }
    };
    let copy_key = move |_| {
        copy_text_to_clipboard(&generated_recovery_key.get_untracked());
        set_key_copied.set(true);
        leptos::spawn_local(async move {
            gloo_timers::future::TimeoutFuture::new(2000).await;
            set_key_copied.set(false);
        });
    };

    view! {
        <div>
            <header>
                {Icon::Cloud}
                <h1>{t(Language::wizard_title)}</h1>
                <p class="muted">{t(Language::wizard_subtitle)}</p>
            </header>

            <section class="step" hidden=move || current_step.get() != 1>
                <div class="step-title">
                    <h2>{t(Language::wizard_step1_badge)}</h2>
                    {move || if provider_connected.get() {
                        view! { <span class="badge positive">{lang.get().wizard_badge_connected()}</span> }
                    } else {
                        view! { <span class="badge accent">{lang.get().state_setup_required()}</span> }
                    }}
                </div>
                <p class="muted">{t(Language::wizard_step1_desc)}</p>
                {provider_step}
                <OutcomeNotice outcome=translated(step1_error)/>
            </section>

            <section class="step" hidden=move || current_step.get() != 2>
                <h2>{t(Language::wizard_step2_badge)}</h2>
                <p class="muted">{t(Language::wizard_step2_desc)}</p>
                {vault_step}
            </section>

            <section class="step" hidden=move || current_step.get() != 3>
                <h2>{t(Language::wizard_step3_badge)}</h2>
                <Notice kind=NoticeKind::Warning text=t(Language::wizard_recovery_title)/>
                <p class="muted">{t(Language::wizard_recovery_desc)}</p>
                <code class="recovery-key">{generated_recovery_key}</code>
                <button on:click=copy_key>
                    {move || if key_copied.get() {
                        view! { <ButtonLabel icon=Icon::Check text=t(Language::wizard_key_copied_btn)/> }
                    } else {
                        view! { <ButtonLabel icon=Icon::Clipboard text=t(Language::wizard_copy_key_btn)/> }
                    }}
                </button>
                <button
                    class="primary"
                    // The braces are needed: `>` would end the tag
                    disabled=move || { recovery_countdown.get() > 0 || step3_unlocking.get() }
                    on:click=on_finish_step3
                >
                    {move || match recovery_countdown.get() {
                        0 if step3_unlocking.get() => lang.get().wizard_initializing().to_string(),
                        0 => lang.get().wizard_recovery_confirm_btn().to_string(),
                        remaining => lang.get().wizard_recovery_countdown_btn(remaining),
                    }}
                </button>
                <OutcomeNotice outcome=translated(step3_error)/>
            </section>
        </div>
    }
}
