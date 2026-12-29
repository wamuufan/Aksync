//! Applies the desktop's colors and fonts to the page and follows their changes. The user can force light or dark,
//! choose own colors and scale the interface.

use leptos::*;
use mycloud_theme::{CustomColors, Desktop, Rgb, SystemTheme};
use serde::Deserialize;
use wasm_bindgen::prelude::*;

use crate::app::{get_storage_item, set_storage_item};

const MODE_KEY: &str = "aksync_theme_mode";
const SCALE_KEY: &str = "aksync_ui_scale";
const CUSTOM_KEY: &str = "aksync_custom_theme_enabled";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ThemeMode {
    #[default]
    System,
    Light,
    Dark,
}

impl ThemeMode {
    pub const ALL: [Self; 3] = [Self::System, Self::Light, Self::Dark];

    const fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }
}

/// Size of the interface in percent of what the desktop's font size gives
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scale(u8);

impl Scale {
    pub const ALL: [Self; 5] = [Self(90), Self(100), Self(110), Self(125), Self(150)];
    /// Exactly the size of the desktop
    pub const SYSTEM: Self = Self(100);

    pub const fn percent(self) -> u8 {
        self.0
    }

    /// The size that is `steps` further in the list, or the last one in that direction
    fn step(self, steps: isize) -> Self {
        let index = Self::ALL.iter().position(|scale| *scale == self);
        let next = index.unwrap_or(1).saturating_add_signed(steps);
        Self::ALL[next.min(Self::ALL.len() - 1)]
    }
}

/// One of the colors that the user can choose
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CustomColor {
    Window,
    Button,
    Accent,
    Text,
}

impl CustomColor {
    pub const ALL: [Self; 4] = [Self::Window, Self::Button, Self::Accent, Self::Text];

    const fn storage_key(self) -> &'static str {
        match self {
            Self::Window => "aksync_custom_window_bg",
            Self::Button => "aksync_custom_card_bg",
            Self::Accent => "aksync_custom_accent_color",
            Self::Text => "aksync_custom_text_color",
        }
    }

    pub const fn of(self, colors: &CustomColors) -> Rgb {
        match self {
            Self::Window => colors.window,
            Self::Button => colors.button,
            Self::Accent => colors.accent,
            Self::Text => colors.text,
        }
    }

    fn slot(self, colors: &mut CustomColors) -> &mut Rgb {
        match self {
            Self::Window => &mut colors.window,
            Self::Button => &mut colors.button,
            Self::Accent => &mut colors.accent,
            Self::Text => &mut colors.text,
        }
    }
}

/// The user's choices. Each change is applied and remembered at once.
#[derive(Clone, Copy)]
pub struct Appearance {
    system: RwSignal<SystemTheme>,
    pub mode: RwSignal<ThemeMode>,
    pub scale: RwSignal<Scale>,
    pub has_custom_colors: RwSignal<bool>,
    pub colors: RwSignal<CustomColors>,
}

impl Appearance {
    pub fn set_color(&self, color: CustomColor, value: Rgb) {
        self.colors.update(|colors| *color.slot(colors) = value);
        set_storage_item(color.storage_key(), &value.to_string());
    }

    pub fn use_system_colors(&self) {
        let colors = self
            .system
            .with_untracked(|system| CustomColors::from(&system.palette));
        for color in CustomColor::ALL {
            self.set_color(color, color.of(&colors));
        }
    }

    pub fn enlarge(&self, steps: isize) {
        self.scale.update(|scale| *scale = scale.step(steps));
    }

    pub fn reset_scale(&self) {
        self.scale.set(Scale::SYSTEM);
    }

    fn theme(&self) -> SystemTheme {
        let system = self.system.get();
        if self.has_custom_colors.get() {
            return system.with_custom_colors(self.colors.get());
        }
        match self.mode.get() {
            ThemeMode::System => system,
            ThemeMode::Light => system.with_polarity(false),
            ThemeMode::Dark => system.with_polarity(true),
        }
    }
}

#[wasm_bindgen]
extern "C" {
    /// Set by the shell before the page loads, so that the first frame already has the colors
    #[wasm_bindgen(thread_local_v2, js_namespace = window, js_name = __SYSTEM_THEME__)]
    static INITIAL_THEME: JsValue;

    #[wasm_bindgen(js_namespace = ["window", "__TAURI__", "event"], catch)]
    async fn listen(event: &str, handler: &Closure<dyn Fn(JsValue)>) -> Result<JsValue, JsValue>;
}

#[derive(Deserialize)]
struct ThemeEvent {
    payload: SystemTheme,
}

fn initial_theme() -> SystemTheme {
    INITIAL_THEME
        .with(|value| serde_wasm_bindgen::from_value(value.clone()).ok())
        .unwrap_or_else(|| {
            let prefers_dark = window()
                .match_media("(prefers-color-scheme: dark)")
                .ok()
                .flatten()
                .is_some_and(|query| query.matches());
            SystemTheme::stock(Desktop::Gnome, prefers_dark)
        })
}

fn saved_colors(system: &SystemTheme) -> CustomColors {
    let mut colors = CustomColors::from(&system.palette);
    for color in CustomColor::ALL {
        let saved = get_storage_item(color.storage_key()).and_then(|saved| saved.parse().ok());
        if let Some(saved) = saved {
            *color.slot(&mut colors) = saved;
        }
    }
    colors
}

/// Starts theme handling. Call it once.
pub fn provide_theme() -> Appearance {
    let system = initial_theme();
    let mode = get_storage_item(MODE_KEY).and_then(|saved| {
        let mut modes = ThemeMode::ALL.into_iter();
        modes.find(|mode| mode.as_str() == saved)
    });
    let scale = get_storage_item(SCALE_KEY).and_then(|saved| {
        let percent: u8 = saved.parse().ok()?;
        Scale::ALL.into_iter().find(|scale| scale.0 == percent)
    });
    let appearance = Appearance {
        colors: create_rw_signal(saved_colors(&system)),
        system: create_rw_signal(system),
        mode: create_rw_signal(mode.unwrap_or_default()),
        scale: create_rw_signal(scale.unwrap_or(Scale::SYSTEM)),
        has_custom_colors: create_rw_signal(
            get_storage_item(CUSTOM_KEY).as_deref() == Some("true"),
        ),
    };

    // Lives as long as the page
    let handler =
        Closure::<dyn Fn(JsValue)>::new(move |event| {
            match serde_wasm_bindgen::from_value::<ThemeEvent>(event) {
                Ok(event) => appearance.system.set(event.payload),
                Err(error) => logging::warn!("Ignored an unreadable theme event: {error}"),
            }
        });
    spawn_local(async move {
        if listen("system-theme-changed", &handler).await.is_err() {
            logging::warn!("Theme changes are not available outside the desktop shell");
        }
        handler.forget();
    });

    // Now, because effects run only after the first frame
    apply(
        &untrack(|| appearance.theme()),
        appearance.scale.get_untracked(),
    );
    create_effect(move |_| {
        apply(&appearance.theme(), appearance.scale.get());
        set_storage_item(MODE_KEY, appearance.mode.get().as_str());
        set_storage_item(SCALE_KEY, &appearance.scale.get().percent().to_string());
        let has_custom_colors = appearance.has_custom_colors.get();
        set_storage_item(CUSTOM_KEY, if has_custom_colors { "true" } else { "false" });
    });
    appearance
}

/// Sets everything on the root element, so that dialogs, popovers and scrollbars get it as well.
fn apply(theme: &SystemTheme, scale: Scale) {
    let Some(root) = document()
        .document_element()
        .and_then(|element| element.dyn_into::<web_sys::HtmlElement>().ok())
    else {
        return;
    };
    let polarity = if theme.is_dark { "dark" } else { "light" };
    let style = root.style();
    // These setters fail only for invalid names, and all names here are constants
    let _ = root.set_attribute("data-desktop", theme.desktop.as_str());
    let _ = root.set_attribute("data-theme", polarity);
    let _ = style.set_property("color-scheme", polarity);
    let _ = style.set_property("--ui-scale", &format!("{}%", scale.percent()));
    for (name, value) in theme.css_variables() {
        let _ = style.set_property(name, &value);
    }
}
