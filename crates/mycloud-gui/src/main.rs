mod activity_page;
mod app;
mod appearance_section;
mod direction_dialog;
mod folder_settings;
#[cfg(debug_assertions)]
mod gallery;
mod i18n;
mod icons;
mod settings_draft;
mod setup_wizard;
mod tauri_bridge;
mod theme;
mod versions_section;
mod widgets;

use app::App;
use leptos::*;

fn main() {
    console_error_panic_hook::set_once();
    mount_to_body(|| view! { <App/> });
}
