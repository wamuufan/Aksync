//! Language, theme, size and colors of the interface.

use leptos::*;

use crate::i18n::{tr, Language};
use crate::icons::Icon;
use crate::theme::{Appearance, CustomColor, Scale, ThemeMode};
use crate::widgets::{ActionRow, ButtonLabel, Group, Row, SelectRow, SwitchRow};

fn theme_name(mode: ThemeMode) -> fn(&Language) -> &'static str {
    match mode {
        ThemeMode::System => Language::theme_system,
        ThemeMode::Light => Language::theme_light,
        ThemeMode::Dark => Language::theme_dark,
    }
}

fn color_name(color: CustomColor) -> fn(&Language) -> &'static str {
    match color {
        CustomColor::Window => Language::settings_custom_window_bg,
        CustomColor::Button => Language::settings_custom_card_bg,
        CustomColor::Accent => Language::settings_custom_accent,
        CustomColor::Text => Language::settings_custom_text,
    }
}

#[component]
pub fn AppearanceSection(
    lang: ReadSignal<Language>,
    #[prop(into)] on_language: Callback<Language>,
    appearance: Appearance,
) -> impl IntoView {
    let languages = Language::ALL.map(|language| (language, language.native_name().into()));
    let modes = ThemeMode::ALL.map(|mode| (mode, tr(lang, theme_name(mode)).into()));
    let scales = Scale::ALL.map(|scale| {
        let name = move || {
            let lang = lang.get();
            if scale == Scale::SYSTEM {
                lang.scale_system().to_string()
            } else {
                lang.percent(scale.percent())
            }
        };
        (scale, name.into())
    });
    // What most users want comes first
    let mut scales: Vec<(Scale, TextProp)> = scales.to_vec();
    scales.sort_by_key(|(scale, _)| *scale != Scale::SYSTEM);
    view! {
        <Group
            title=tr(lang, Language::settings_appearance_section)
            description=tr(lang, Language::settings_appearance_desc)
        >
            <SelectRow
                label=tr(lang, Language::settings_language)
                hint=tr(lang, Language::settings_language_desc)
                options=languages.to_vec()
                selected=lang
                on_change=on_language
            />
            <SelectRow
                label=tr(lang, Language::settings_theme_mode)
                hint=tr(lang, Language::settings_theme_mode_desc)
                options=modes.to_vec()
                selected=appearance.mode
                on_change=move |mode| appearance.mode.set(mode)
            />
            <SelectRow
                label=tr(lang, Language::settings_ui_scale)
                options=scales
                selected=appearance.scale
                on_change=move |scale| appearance.scale.set(scale)
            />
            <SwitchRow
                label=tr(lang, Language::settings_custom_enable)
                hint=tr(lang, Language::settings_custom_theme_desc)
                checked=appearance.has_custom_colors
                on_change=move |is_on| appearance.has_custom_colors.set(is_on)
            />
            <Show when=move || appearance.has_custom_colors.get() fallback=|| ()>
                {CustomColor::ALL.map(|color| view! { <ColorRow lang=lang appearance=appearance color=color/> }).collect_view()}
                <ActionRow>
                    <button on:click=move |_| appearance.use_system_colors()>
                        <ButtonLabel icon=Icon::Reset text=tr(lang, Language::settings_custom_reset)/>
                    </button>
                </ActionRow>
            </Show>
        </Group>
    }
}

#[component]
fn ColorRow(
    lang: ReadSignal<Language>,
    appearance: Appearance,
    color: CustomColor,
) -> impl IntoView {
    let value = move || {
        appearance
            .colors
            .with(|colors| color.of(colors))
            .to_string()
    };
    // While the user is typing the text is no color yet
    let take = move |text: String| {
        if let Ok(value) = text.parse() {
            appearance.set_color(color, value);
        }
    };
    view! {
        <Row label=tr(lang, color_name(color))>
            <div class="color-choice">
                <input
                    type="color"
                    aria-label=tr(lang, color_name(color))
                    prop:value=value
                    on:input=move |event| take(event_target_value(&event))
                />
                <input
                    type="text"
                    aria-label=tr(lang, color_name(color))
                    prop:value=value
                    on:change=move |event| take(event_target_value(&event))
                />
            </div>
        </Row>
    }
}
