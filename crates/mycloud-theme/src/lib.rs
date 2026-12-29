//! The desktop's colors and fonts, shared by the native shell and the WASM interface.

#[cfg(feature = "detect")]
pub mod detect;

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// Desktop family whose look the interface follows. Everything that is not Plasma is drawn the
/// GNOME way, because the other GTK desktops are closest to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Desktop {
    Kde,
    Gnome,
}

impl Desktop {
    /// Value of the `data-desktop` attribute the stylesheet selects on.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Kde => "kde",
            Self::Gnome => "gnome",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rgb(pub u8, pub u8, pub u8);

impl Rgb {
    pub const WHITE: Self = Self(255, 255, 255);
    pub const BLACK: Self = Self(0, 0, 0);

    const fn hex(value: u32) -> Self {
        let [_, red, green, blue] = value.to_be_bytes();
        Self(red, green, blue)
    }

    /// Relative luminance as defined by WCAG: 0 for black, 1 for white.
    #[must_use]
    pub fn luminance(self) -> f32 {
        let linear = |channel: u8| {
            let value = f32::from(channel) / 255.0;
            if value <= 0.040_45 {
                value / 12.92
            } else {
                ((value + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * linear(self.0) + 0.7152 * linear(self.1) + 0.0722 * linear(self.2)
    }

    /// WCAG contrast ratio, from 1 (same color) to 21 (black on white).
    #[must_use]
    pub fn contrast(self, other: Self) -> f32 {
        let (a, b) = (self.luminance(), other.luminance());
        (a.max(b) + 0.05) / (a.min(b) + 0.05)
    }

    /// Whether light text belongs on this background.
    #[must_use]
    pub fn is_dark(self) -> bool {
        self.contrast(Self::WHITE) > self.contrast(Self::BLACK)
    }

    /// This color laid over `base` with an opacity from 0 to 1.
    #[must_use]
    pub fn over(self, base: Self, opacity: f32) -> Self {
        // The result lies between two `u8` values.
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let mix = |top: u8, bottom: u8| {
            let opacity = opacity.clamp(0.0, 1.0);
            (f32::from(top) * opacity + f32::from(bottom) * (1.0 - opacity)).round() as u8
        };
        Self(
            mix(self.0, base.0),
            mix(self.1, base.1),
            mix(self.2, base.2),
        )
    }

    /// Text color on this background: white, as both desktops do it, while it is readable.
    #[must_use]
    pub fn text_on(self) -> Self {
        if self.contrast(Self::WHITE) >= 3.0 {
            Self::WHITE
        } else {
            Self::BLACK
        }
    }
}

impl fmt::Display for Rgb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "#{:02x}{:02x}{:02x}", self.0, self.1, self.2)
    }
}

/// Not a color of the form `#rrggbb` or `#rgb`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidColor;

impl FromStr for Rgb {
    type Err = InvalidColor;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let digits = text.trim().strip_prefix('#').ok_or(InvalidColor)?;
        // `from_str_radix` would also take a sign
        if !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(InvalidColor);
        }
        let value = u32::from_str_radix(digits, 16).map_err(|_| InvalidColor)?;
        match digits.len() {
            6 => Ok(Self::hex(value)),
            3 => {
                let digit = |shift: u32| ((value >> shift) & 0xf) * 0x11;
                Ok(Self::hex(digit(8) << 16 | digit(4) << 8 | digit(0)))
            }
            _ => Err(InvalidColor),
        }
    }
}

/// The colors that a user can choose instead of those of the desktop
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CustomColors {
    pub window: Rgb,
    pub button: Rgb,
    pub accent: Rgb,
    pub text: Rgb,
}

impl From<&Palette> for CustomColors {
    fn from(palette: &Palette) -> Self {
        Self {
            window: palette.window,
            button: palette.button,
            accent: palette.accent,
            text: palette.text,
        }
    }
}

/// Names ending in `_text` or starting with `on_` are the text color for the matching background.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Palette {
    pub window: Rgb,
    pub text: Rgb,
    /// Background of lists and text fields.
    pub view: Rgb,
    pub view_text: Rgb,
    pub button: Rgb,
    pub button_text: Rgb,
    pub muted: Rgb,
    pub accent: Rgb,
    pub on_accent: Rgb,
    pub selection: Rgb,
    pub on_selection: Rgb,
    /// Background of buttons that destroy something.
    pub danger: Rgb,
    pub on_danger: Rgb,
    /// Text colors for states.
    pub negative: Rgb,
    pub warning: Rgb,
    pub positive: Rgb,
    pub link: Rgb,
}

impl Palette {
    /// The colors a desktop has before anybody changes them: Breeze or libadwaita.
    #[must_use]
    pub fn stock(desktop: Desktop, is_dark: bool) -> Self {
        let colors: [u32; 11] = match (desktop, is_dark) {
            (Desktop::Kde, true) => [
                0x20_2326, 0xfc_fcfc, 0x14_1618, 0x29_2c30, 0xa1_a9b1, 0x3d_aee9, 0xda_4453,
                0xda_4453, 0xf6_7400, 0x27_ae60, 0x1d_99f3,
            ],
            (Desktop::Kde, false) => [
                0xef_f0f1, 0x23_2629, 0xff_ffff, 0xfc_fcfc, 0x5f_6568, 0x3d_aee9, 0xda_4453,
                0xda_4453, 0xf6_7400, 0x27_ae60, 0x29_80b9,
            ],
            (Desktop::Gnome, true) => [
                0x22_2226, 0xff_ffff, 0x1d_1d20, 0x38_383c, 0xc0_bfbc, 0x35_84e4, 0xc0_1c28,
                0xff_938c, 0xff_c252, 0x78_e9ab, 0x81_d0ff,
            ],
            (Desktop::Gnome, false) => [
                0xfa_fafb, 0x32_3237, 0xff_ffff, 0xe6_e6e7, 0x5e_5c64, 0x35_84e4, 0xe0_1b24,
                0xc3_0000, 0x90_5400, 0x00_7c3d, 0x04_61be,
            ],
        };
        let [
            window,
            text,
            view,
            button,
            muted,
            accent,
            danger,
            negative,
            warning,
            positive,
            link,
        ] = colors.map(Rgb::hex);
        Self {
            window,
            text,
            view,
            view_text: text,
            button,
            button_text: text,
            muted,
            accent,
            on_accent: accent.text_on(),
            selection: accent,
            on_selection: accent.text_on(),
            danger,
            on_danger: danger.text_on(),
            negative,
            warning,
            positive,
            link,
        }
    }

    /// The same palette with another accent color, which is also the selection color.
    #[must_use]
    pub fn with_accent(self, accent: Rgb) -> Self {
        Self {
            accent,
            on_accent: accent.text_on(),
            selection: accent,
            on_selection: accent.text_on(),
            ..self
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Font {
    pub family: String,
    /// Size in points, as the desktop's settings show it. The desktop's text scaling is not part of
    /// it: the web view applies that itself.
    pub points: f32,
}

impl Font {
    #[must_use]
    pub fn new(family: &str, points: f32) -> Self {
        Self {
            family: family.to_owned(),
            points,
        }
    }

    /// CSS pixels, kept in a range in which the interface stays usable.
    #[must_use]
    pub fn css_size(&self) -> String {
        format!("{:.2}px", self.points.clamp(6.0, 32.0) * 96.0 / 72.0)
    }

    /// A CSS font list with this family first.
    #[must_use]
    pub fn css_family(&self, fallback: &str) -> String {
        // The name comes from a settings file and must not be able to end the string.
        let family = self.family.replace(
            |c: char| c.is_control() || matches!(c, '"' | '\\' | ';' | '<'),
            "",
        );
        format!("\"{family}\", {fallback}")
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Fonts {
    pub interface: Font,
    pub monospace: Font,
}

impl Fonts {
    #[must_use]
    pub fn stock(desktop: Desktop) -> Self {
        let (interface, monospace) = match desktop {
            Desktop::Kde => (Font::new("Noto Sans", 10.0), Font::new("Hack", 10.0)),
            Desktop::Gnome => (
                Font::new("Adwaita Sans", 11.0),
                Font::new("Adwaita Mono", 11.0),
            ),
        };
        Self {
            interface,
            monospace,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SystemTheme {
    pub desktop: Desktop,
    pub is_dark: bool,
    pub palette: Palette,
    pub fonts: Fonts,
}

impl SystemTheme {
    #[must_use]
    pub fn stock(desktop: Desktop, is_dark: bool) -> Self {
        Self {
            desktop,
            is_dark,
            palette: Palette::stock(desktop, is_dark),
            fonts: Fonts::stock(desktop),
        }
    }

    /// The theme for a polarity the user forced in the settings. Accent color and fonts stay.
    #[must_use]
    pub fn with_polarity(self, is_dark: bool) -> Self {
        if is_dark == self.is_dark {
            return self;
        }
        Self {
            is_dark,
            palette: Palette::stock(self.desktop, is_dark).with_accent(self.palette.accent),
            ..self
        }
    }

    /// The theme with the user's own colors. The rest is derived from them; whether it is dark follows from the window.
    #[must_use]
    pub fn with_custom_colors(self, colors: CustomColors) -> Self {
        const MUTED_OPACITY: f32 = 0.72;
        let CustomColors {
            window,
            button,
            accent,
            text,
        } = colors;
        let is_dark = window.is_dark();
        Self {
            is_dark,
            palette: Palette {
                window,
                text,
                view: window,
                view_text: text,
                button,
                button_text: text,
                muted: text.over(window, MUTED_OPACITY),
                ..Palette::stock(self.desktop, is_dark).with_accent(accent)
            },
            ..self
        }
    }

    /// The custom properties `theme.css` is built on.
    #[must_use]
    pub fn css_variables(&self) -> [(&'static str, String); 21] {
        let palette = &self.palette;
        let Fonts {
            interface,
            monospace,
        } = &self.fonts;
        [
            ("--window-bg", palette.window.to_string()),
            ("--text", palette.text.to_string()),
            ("--view-bg", palette.view.to_string()),
            ("--view-text", palette.view_text.to_string()),
            ("--button-bg", palette.button.to_string()),
            ("--button-text", palette.button_text.to_string()),
            ("--text-muted", palette.muted.to_string()),
            ("--accent", palette.accent.to_string()),
            ("--on-accent", palette.on_accent.to_string()),
            ("--selection", palette.selection.to_string()),
            ("--on-selection", palette.on_selection.to_string()),
            ("--danger", palette.danger.to_string()),
            ("--on-danger", palette.on_danger.to_string()),
            ("--negative", palette.negative.to_string()),
            ("--warning", palette.warning.to_string()),
            ("--positive", palette.positive.to_string()),
            ("--link", palette.link.to_string()),
            ("--font", interface.css_family("system-ui, sans-serif")),
            ("--font-size", interface.css_size()),
            ("--font-mono", monospace.css_family("monospace")),
            ("--font-mono-size", monospace.css_size()),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stock_palettes_are_readable_and_match_their_polarity() {
        for desktop in [Desktop::Kde, Desktop::Gnome] {
            for is_dark in [true, false] {
                let colors = Palette::stock(desktop, is_dark);
                assert_eq!(colors.window.is_dark(), is_dark);
                assert_eq!(colors.button.is_dark(), is_dark);
                assert!(colors.text.contrast(colors.window) >= 7.0);
                assert!(colors.button_text.contrast(colors.button) >= 7.0);
                assert!(colors.muted.contrast(colors.window) >= 4.5);
                assert!(colors.on_accent.contrast(colors.accent) >= 3.0);
                assert!(colors.on_danger.contrast(colors.danger) >= 3.0);
            }
        }
    }

    #[test]
    fn a_forced_polarity_keeps_accent_and_fonts() {
        let accent = Rgb(200, 30, 90);
        let mut dark = SystemTheme::stock(Desktop::Kde, true);
        dark.palette = dark.palette.with_accent(accent);
        dark.fonts.interface = Font::new("Inter", 12.0);
        let light = dark.clone().with_polarity(false);
        assert!(!light.is_dark);
        assert!(!light.palette.window.is_dark());
        assert_eq!(light.palette.accent, accent);
        assert_eq!(light.fonts, dark.fonts);
        assert_eq!(dark.clone().with_polarity(true), dark);
    }

    #[test]
    fn colors_are_read_as_they_are_printed() {
        let color = Rgb(5, 171, 255);
        assert_eq!(color.to_string().parse(), Ok(color));
        assert_eq!(" #0af ".parse(), Ok(Rgb(0, 170, 255)));
        for invalid in [
            "",
            "#",
            "05abff",
            "#05abf",
            "#+5abff",
            "#05abfg",
            "#05abff00",
            "#\u{fc}",
        ] {
            assert_eq!(invalid.parse::<Rgb>(), Err(InvalidColor), "{invalid}");
        }
    }

    #[test]
    fn custom_colors_decide_the_polarity_and_keep_the_fonts() {
        let system = SystemTheme::stock(Desktop::Gnome, true);
        let colors = CustomColors {
            window: Rgb(250, 245, 230),
            button: Rgb(230, 220, 200),
            accent: Rgb(120, 40, 160),
            text: Rgb(40, 30, 20),
        };
        let custom = system.clone().with_custom_colors(colors);
        assert!(!custom.is_dark);
        assert_eq!(CustomColors::from(&custom.palette), colors);
        assert_eq!(custom.palette.on_accent, Rgb::WHITE);
        assert!(custom.palette.muted.contrast(colors.window) >= 4.5);
        assert_eq!(custom.fonts, system.fonts);
    }

    #[test]
    fn values_print_as_css() {
        assert_eq!(Rgb(5, 171, 255).to_string(), "#05abff");
        assert_eq!(Font::new("Inter", 12.0).css_size(), "16.00px");
        assert_eq!(Font::new("Inter", 900.0).css_size(), "42.67px");
        let hostile = Font::new("A\"; } body { x", 10.0);
        assert_eq!(hostile.css_family("serif"), "\"A } body { x\", serif");
    }

    #[test]
    fn opacity_mixes_with_the_background() {
        assert_eq!(Rgb::WHITE.over(Rgb::BLACK, 0.5), Rgb(128, 128, 128));
        assert_eq!(Rgb::WHITE.over(Rgb::BLACK, 0.0), Rgb::BLACK);
    }
}
