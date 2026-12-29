//! Reads the desktop's colors and fonts and reports changes to them.
//!
//! - Plasma: `kdeglobals` and the color scheme it names, or the same data through the settings
//!   portal, which also works inside a Flatpak.
//! - GNOME and the other GTK desktops, in the order in which they win there: the user's own colors
//!   in `~/.config/gtk-4.0/gtk.css`, a custom GTK theme, the accent color and dark style from the
//!   settings, libadwaita's stock colors.
//!
//! All functions need the thread that runs GTK, which in Tauri is the thread of the `setup` hook.

use gtk::gio::{Cancellable, DBusCallFlags, FileMonitorFlags};
use gtk::pango::FontDescription;
use gtk::prelude::*;
use gtk::{gdk, gio, glib};
use std::cell::RefCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

use crate::{Desktop, Font, Fonts, Palette, Rgb, SystemTheme};

const PORTAL_NAME: &str = "org.freedesktop.portal.Desktop";
const PORTAL_PATH: &str = "/org/freedesktop/portal/desktop";
const PORTAL_INTERFACE: &str = "org.freedesktop.portal.Settings";
const PORTAL_TIMEOUT_MS: i32 = 1500;
const APPEARANCE: &str = "org.freedesktop.appearance";
const KDE_GROUP_PREFIX: &str = "org.kde.kdeglobals.";
/// Desktops write several files and settings one after the other when the theme changes.
const SETTLE_TIME: Duration = Duration::from_millis(200);
/// Imports deeper than this are a loop.
const MAX_CSS_IMPORT_DEPTH: u8 = 5;

/// The look of the running desktop. Never fails: the stock look is the last resort.
#[must_use]
pub fn detect() -> SystemTheme {
    match current_desktop() {
        Desktop::Kde => {
            let mut sources = kde_config_files()
                .iter()
                .filter_map(|path| std::fs::read_to_string(path).ok())
                .collect::<Vec<_>>();
            sources.extend(kde_config_from_portal());
            kde_theme(&sources, read_color_scheme)
        }
        Desktop::Gnome => detect_gnome(),
    }
}

/// Keeps the watchers alive. Dropping it ends them.
pub struct ThemeWatch {
    _monitors: Vec<gio::FileMonitor>,
    _settings: Option<gio::Settings>,
    _portal: Option<gio::DBusProxy>,
}

/// Calls `on_change` with the new look whenever it really changed.
pub fn watch(on_change: impl Fn(SystemTheme) + 'static) -> ThemeWatch {
    let last = Rc::new(RefCell::new(detect()));
    let pending = Rc::new(RefCell::new(None::<glib::SourceId>));
    let on_change = Rc::new(on_change);
    let refresh = move || {
        let (last, on_change, done) = (last.clone(), on_change.clone(), pending.clone());
        let source = glib::timeout_add_local_once(SETTLE_TIME, move || {
            done.borrow_mut().take();
            let theme = detect();
            if *last.borrow() != theme {
                last.replace(theme.clone());
                on_change(theme);
            }
        });
        if let Some(earlier) = pending.borrow_mut().replace(source) {
            earlier.remove();
        }
    };

    let (paths, settings) = match current_desktop() {
        Desktop::Kde => (kde_config_files(), None),
        // The folder, because the stylesheet may import others next to it.
        Desktop::Gnome => (vec![gtk4_config_dir()], interface_settings()),
    };
    let monitors = paths
        .into_iter()
        .filter_map(|path| {
            let monitor = gio::File::for_path(path)
                .monitor(FileMonitorFlags::WATCH_MOVES, Cancellable::NONE)
                .ok()?;
            let refresh = refresh.clone();
            monitor.connect_changed(move |_, _, _, _| refresh());
            Some(monitor)
        })
        .collect();
    if let Some(settings) = &settings {
        let refresh = refresh.clone();
        settings.connect_changed(None, move |_, _| refresh());
    }
    if let Some(settings) = gtk::Settings::default() {
        // Inside a Flatpak this is the only place where the host's font arrives.
        let (theme, font) = (refresh.clone(), refresh.clone());
        settings.connect_gtk_theme_name_notify(move |_| theme());
        settings.connect_gtk_font_name_notify(move |_| font());
    }
    let portal = portal_proxy().inspect(|proxy| {
        proxy.connect_local("g-signal", false, move |_| {
            refresh();
            None
        });
    });

    ThemeWatch {
        _monitors: monitors,
        _settings: settings,
        _portal: portal,
    }
}

fn current_desktop() -> Desktop {
    let names = std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default();
    if names
        .split(':')
        .any(|name| name.eq_ignore_ascii_case("KDE"))
    {
        Desktop::Kde
    } else {
        Desktop::Gnome
    }
}

// ---- Settings portal ----

type SettingGroups = HashMap<String, HashMap<String, glib::Variant>>;

fn ask_portal(namespace: &str) -> Option<SettingGroups> {
    let connection = gio::bus_get_sync(gio::BusType::Session, Cancellable::NONE).ok()?;
    let reply = connection
        .call_sync(
            Some(PORTAL_NAME),
            PORTAL_PATH,
            PORTAL_INTERFACE,
            "ReadAll",
            Some(&(vec![namespace],).to_variant()),
            None,
            DBusCallFlags::NONE,
            PORTAL_TIMEOUT_MS,
            Cancellable::NONE,
        )
        .ok()?;
    let (groups,) = reply.get::<(SettingGroups,)>()?;
    Some(groups)
}

fn portal_proxy() -> Option<gio::DBusProxy> {
    gio::DBusProxy::for_bus_sync(
        gio::BusType::Session,
        gio::DBusProxyFlags::DO_NOT_LOAD_PROPERTIES,
        None,
        PORTAL_NAME,
        PORTAL_PATH,
        PORTAL_INTERFACE,
        Cancellable::NONE,
    )
    .ok()
}

// ---- GNOME ----

/// Dark style and accent color. `None` means "not set".
#[derive(Debug, Default, Clone, Copy, PartialEq)]
struct Appearance {
    is_dark: Option<bool>,
    accent: Option<Rgb>,
}

impl Appearance {
    fn or(self, other: Self) -> Self {
        Self {
            is_dark: self.is_dark.or(other.is_dark),
            accent: self.accent.or(other.accent),
        }
    }

    fn from_portal() -> Option<Self> {
        let values = ask_portal(APPEARANCE)?.remove(APPEARANCE)?;
        Some(Self {
            // 0 is "no preference", which GNOME sends for its light style.
            is_dark: values
                .get("color-scheme")
                .and_then(glib::Variant::get::<u32>)
                .map(|scheme| scheme == 1),
            accent: values
                .get("accent-color")
                .and_then(glib::Variant::get::<(f64, f64, f64)>)
                .and_then(|(red, green, blue)| rgb_from_unit(red, green, blue)),
        })
    }

    fn from_gsettings() -> Self {
        Self {
            is_dark: interface_setting("color-scheme").map(|scheme| scheme == "prefer-dark"),
            accent: interface_setting("accent-color").and_then(|name| gnome_accent(&name)),
        }
    }
}

fn detect_gnome() -> SystemTheme {
    // Some portal backends report the style but not the accent color.
    let appearance = Appearance::from_portal()
        .unwrap_or_default()
        .or(Appearance::from_gsettings());
    let prefers_dark = appearance.is_dark.unwrap_or(false);

    let css = read_css(&gtk4_config_dir().join("gtk.css"), 0);
    let user_colors = evaluate_colors(&extract_colors(&css, prefers_dark));
    let palette = gnome_palette(
        appearance,
        |name| user_colors.get(name).copied(),
        theme_color,
    );

    let settings = gtk::Settings::default();
    let gtk_font = settings.and_then(|settings| settings.gtk_font_name());
    // Inside a Flatpak gsettings answers with its defaults, but GTK knows the host's font.
    let is_sandboxed = Path::new("/.flatpak-info").exists();
    let desktop_font = interface_setting("font-name").filter(|_| !is_sandboxed);
    let stock = Fonts::stock(Desktop::Gnome);
    SystemTheme {
        desktop: Desktop::Gnome,
        is_dark: palette.window.is_dark(),
        palette,
        fonts: Fonts {
            interface: desktop_font
                .or(gtk_font)
                .and_then(|name| pango_font(&name))
                .unwrap_or(stock.interface),
            monospace: interface_setting("monospace-font-name")
                .and_then(|name| pango_font(&name))
                .unwrap_or(stock.monospace),
        },
    }
}

/// `user` looks up libadwaita's color names in the user's stylesheet, `theme` the older names in a
/// custom GTK theme.
fn gnome_palette(
    appearance: Appearance,
    user: impl Fn(&str) -> Option<Rgb>,
    theme: impl Fn(&str) -> Option<Rgb>,
) -> Palette {
    let mut stock = Palette::stock(Desktop::Gnome, appearance.is_dark.unwrap_or(false));
    let window = user("window_bg_color").or_else(|| theme("theme_bg_color"));
    if let Some(window) = window
        && window.is_dark() != stock.window.is_dark()
    {
        // A dark theme on a desktop that is set to light, or the other way around.
        stock = Palette::stock(Desktop::Gnome, window.is_dark());
    }
    if let Some(accent) = appearance.accent {
        stock = stock.with_accent(accent);
    }
    let window = window.unwrap_or(stock.window);
    let text = user("window_fg_color")
        .or_else(|| theme("theme_fg_color"))
        .unwrap_or(stock.text);
    let is_custom = window != stock.window || text != stock.text;
    let accent = user("accent_bg_color")
        .or_else(|| theme("theme_selected_bg_color"))
        .unwrap_or(stock.accent);
    let on_accent = user("accent_fg_color")
        .or_else(|| theme("theme_selected_fg_color"))
        .unwrap_or_else(|| accent.text_on());
    let danger = user("destructive_bg_color")
        .or_else(|| theme("error_color"))
        .unwrap_or(stock.danger);
    let state = |name: &str, stock: Rgb| user(name).or_else(|| theme(name)).unwrap_or(stock);
    Palette {
        window,
        text,
        view: user("view_bg_color")
            .or_else(|| theme("theme_base_color"))
            .unwrap_or(if is_custom { window } else { stock.view }),
        view_text: user("view_fg_color")
            .or_else(|| theme("theme_text_color"))
            .unwrap_or(text),
        // libadwaita has no button color: it lays a tenth of the text color over the window.
        button: if is_custom {
            text.over(window, 0.1)
        } else {
            stock.button
        },
        button_text: text,
        muted: if is_custom {
            text.over(window, 0.7)
        } else {
            stock.muted
        },
        accent,
        on_accent,
        selection: accent,
        on_selection: on_accent,
        danger,
        on_danger: user("destructive_fg_color").unwrap_or_else(|| danger.text_on()),
        negative: state("error_color", stock.negative),
        warning: state("warning_color", stock.warning),
        positive: state("success_color", stock.positive),
        link: user("accent_color").unwrap_or_else(|| accent.over(text, 0.55)),
    }
}

/// The accent colors of libadwaita by their `gsettings` name.
fn gnome_accent(name: &str) -> Option<Rgb> {
    Some(match name {
        "blue" => Rgb(0x35, 0x84, 0xe4),
        "teal" => Rgb(0x21, 0x90, 0xa4),
        "green" => Rgb(0x3a, 0x94, 0x4a),
        "yellow" => Rgb(0xc8, 0x88, 0x00),
        "orange" => Rgb(0xed, 0x5b, 0x00),
        "red" => Rgb(0xe6, 0x2d, 0x42),
        "pink" => Rgb(0xd5, 0x61, 0x99),
        "purple" => Rgb(0x91, 0x41, 0xac),
        "slate" => Rgb(0x6f, 0x83, 0x96),
        _ => return None,
    })
}

/// `gio::Settings::new` ends the program when the schema is missing, so look it up first.
fn interface_settings() -> Option<gio::Settings> {
    const SCHEMA: &str = "org.gnome.desktop.interface";
    gio::SettingsSchemaSource::default()?.lookup(SCHEMA, true)?;
    Some(gio::Settings::new(SCHEMA))
}

fn interface_setting(key: &str) -> Option<glib::GString> {
    let settings = interface_settings()?;
    let is_known = settings.settings_schema()?.has_key(key);
    is_known
        .then(|| settings.string(key))
        .filter(|value| !value.is_empty())
}

fn pango_font(description: &str) -> Option<Font> {
    let description = FontDescription::from_string(description);
    let units = f64::from(description.size()) / f64::from(gtk::pango::SCALE);
    let points = if description.is_size_absolute() {
        units * 72.0 / 96.0
    } else {
        units
    };
    // Font sizes are far inside the range of `f32`.
    #[allow(clippy::cast_possible_truncation)]
    let points = points as f32;
    (points > 0.0).then_some(())?;
    Some(Font::new(&description.family()?, points))
}

fn gtk4_config_dir() -> PathBuf {
    glib::user_config_dir().join("gtk-4.0")
}

/// A color of the running GTK theme, if the user chose one that is not a desktop's default. The
/// defaults do not have libadwaita's colors, and Breeze is what a Plasma session leaves behind.
fn theme_color(name: &str) -> Option<Rgb> {
    let theme = gtk::Settings::default()?.gtk_theme_name()?;
    let is_default = ["Adwaita", "adw-gtk3", "HighContrast", "Default", "Breeze"]
        .iter()
        .any(|default| theme.starts_with(default));
    if theme.is_empty() || is_default {
        return None;
    }
    let context = gtk::StyleContext::new();
    context.set_screen(&gdk::Screen::default()?);
    context.lookup_color(name).and_then(|color| opaque(&color))
}

/// Lets GTK compute the definitions, which may refer to each other or use `mix()` and `shade()`.
fn evaluate_colors(definitions: &[(String, String)]) -> HashMap<String, Rgb> {
    let sheet = definitions
        .iter()
        .fold(String::new(), |sheet, (name, value)| {
            sheet + "@define-color " + name + " " + value + ";\n"
        });
    let provider = gtk::CssProvider::new();
    if provider.load_from_data(sheet.as_bytes()).is_err() && definitions.len() > 1 {
        // GTK drops the whole sheet for one bad line. Keep the lines it accepts.
        let is_valid = |(name, value): &&(String, String)| {
            let line = format!("@define-color {name} {value};");
            let probe = gtk::CssProvider::new();
            probe.load_from_data(line.as_bytes()).is_ok()
        };
        let valid = definitions.iter().filter(is_valid).cloned();
        let valid = valid.collect::<Vec<_>>();
        if valid.len() < definitions.len() {
            return evaluate_colors(&valid);
        }
    }
    let context = gtk::StyleContext::new();
    context.add_provider(&provider, gtk::STYLE_PROVIDER_PRIORITY_USER + 1);
    definitions
        .iter()
        .filter_map(|(name, _)| {
            let color = context.lookup_color(name)?;
            Some((name.clone(), opaque(&color)?))
        })
        .collect()
}

/// Reads a stylesheet with the files it imports in front of it. A missing file is empty.
fn read_css(path: &Path, depth: u8) -> String {
    let Ok(css) = std::fs::read_to_string(path) else {
        return String::new();
    };
    let css = without_comments(&css);
    if depth == MAX_CSS_IMPORT_DEPTH {
        return css;
    }
    let folder = path.parent().unwrap_or(Path::new("/"));
    let mut result = css
        .split(';')
        .filter_map(|statement| imported_file(statement.trim()))
        .map(|file| read_css(&folder.join(file), depth + 1))
        .collect::<String>();
    result.push_str(&css);
    result
}

/// The path in `@import 'x.css'` or `@import url("x.css")`.
fn imported_file(statement: &str) -> Option<&str> {
    let target = statement.strip_prefix("@import")?.trim();
    let target = target
        .strip_prefix("url(")
        .and_then(|rest| rest.strip_suffix(')'))
        .unwrap_or(target)
        .trim_matches(|c: char| c.is_whitespace() || matches!(c, '"' | '\''));
    let path = target.strip_prefix("file://").unwrap_or(target);
    (!path.is_empty() && !path.contains("://")).then_some(path)
}

fn without_comments(css: &str) -> String {
    let mut result = String::with_capacity(css.len());
    let mut rest = css;
    while let Some((before, comment)) = rest.split_once("/*") {
        result.push_str(before);
        rest = comment.split_once("*/").map_or("", |(_, after)| after);
    }
    result.push_str(rest);
    result
}

/// All color definitions that are in force: `@define-color name value;` and, written the newer way,
/// `:root { --name: value; }`. Both are returned with the older spelling of the name.
fn extract_colors(css: &str, is_dark: bool) -> Vec<(String, String)> {
    let mut colors = Vec::new();
    // For each open block: whether its definitions count.
    let mut blocks = Vec::new();
    let mut statement = String::new();
    for c in css.chars() {
        match c {
            '{' => {
                blocks.push(block_applies(statement.trim(), is_dark));
                statement.clear();
            }
            ';' | '}' => {
                if blocks.iter().all(|applies| *applies) {
                    colors.extend(color_definition(statement.trim()));
                }
                statement.clear();
                if c == '}' {
                    blocks.pop();
                }
            }
            _ => statement.push(c),
        }
    }
    colors
}

fn block_applies(header: &str, is_dark: bool) -> bool {
    if let Some(condition) = header.strip_prefix("@media") {
        let condition = condition.replace(char::is_whitespace, "");
        return match condition.as_str() {
            "(prefers-color-scheme:dark)" => is_dark,
            "(prefers-color-scheme:light)" => !is_dark,
            _ => false,
        };
    }
    header == ":root"
}

fn color_definition(statement: &str) -> Option<(String, String)> {
    let (name, value) = if let Some(definition) = statement.strip_prefix("@define-color") {
        definition.trim().split_once(char::is_whitespace)?
    } else {
        statement.strip_prefix("--")?.split_once(':')?
    };
    let (name, value) = (name.trim().replace('-', "_"), value.trim());
    let is_name = !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    (is_name && !value.is_empty()).then(|| (name, value.to_owned()))
}

/// Colors with transparency are left out: what shows through them is not known here.
fn opaque(color: &gdk::RGBA) -> Option<Rgb> {
    (color.alpha() > 0.99)
        .then(|| rgb_from_unit(color.red(), color.green(), color.blue()))
        .flatten()
}

/// Channels outside 0..=1 are the portal's way of saying "no accent color".
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn rgb_from_unit(red: f64, green: f64, blue: f64) -> Option<Rgb> {
    let channel = |value: f64| {
        (0.0..=1.0)
            .contains(&value)
            .then(|| (value * 255.0).round() as u8)
    };
    Some(Rgb(channel(red)?, channel(green)?, channel(blue)?))
}

// ---- Plasma ----

/// Most important first. `kdedefaults` holds what the global theme chose, the file above it what
/// the user changed.
fn kde_config_files() -> Vec<PathBuf> {
    let config = glib::user_config_dir();
    vec![
        config.join("kdeglobals"),
        config.join("kdedefaults/kdeglobals"),
        PathBuf::from("/etc/xdg/kdeglobals"),
    ]
}

/// The same settings as Plasma's portal reports them, in the format of the files.
fn kde_config_from_portal() -> Option<String> {
    let groups = ask_portal(&format!("{KDE_GROUP_PREFIX}*"))?;
    let mut content = String::new();
    for (name, values) in &groups {
        content.extend(["[", name.strip_prefix(KDE_GROUP_PREFIX)?, "]\n"]);
        for (key, value) in values {
            if let Some(value) = value.str() {
                content.extend([key, "=", value, "\n"]);
            }
        }
    }
    Some(content)
}

fn read_color_scheme(name: &str) -> Option<String> {
    // The name becomes part of a path.
    if name.contains('/') {
        return None;
    }
    std::iter::once(glib::user_data_dir())
        .chain(glib::system_data_dirs())
        .map(|root| root.join("color-schemes").join(format!("{name}.colors")))
        .find_map(|path| std::fs::read_to_string(path).ok())
}

/// The value of `key` in `[group]` of a KDE configuration file.
fn ini_value<'a>(content: &'a str, group: &str, key: &str) -> Option<&'a str> {
    let mut in_group = false;
    for line in content.lines().map(str::trim) {
        if let Some(name) = line
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            in_group = name == group;
        } else if in_group
            && let Some((found, value)) = line.split_once('=')
            && found.trim() == key
        {
            return Some(value.trim()).filter(|value| !value.is_empty());
        }
    }
    None
}

/// KDE writes `r,g,b` or `r,g,b,a`.
fn kde_color(value: &str) -> Option<Rgb> {
    let mut channels = value.split(',').map(|part| part.trim().parse::<u8>());
    Some(Rgb(
        channels.next()?.ok()?,
        channels.next()?.ok()?,
        channels.next()?.ok()?,
    ))
}

/// Qt writes `family,points,pixels,...`; one of the two sizes is -1.
fn kde_font(value: &str) -> Option<Font> {
    let mut fields = value.split(',').map(str::trim);
    let family = fields.next().filter(|family| !family.is_empty())?;
    let mut size = || fields.next()?.parse::<f32>().ok();
    let (points, pixels) = (size()?, size());
    let points = if points > 0.0 {
        points
    } else {
        pixels.filter(|pixels| *pixels > 0.0)? * 72.0 / 96.0
    };
    Some(Font::new(family, points))
}

fn kde_theme(files: &[String], read_scheme: impl Fn(&str) -> Option<String>) -> SystemTheme {
    let setting = |group: &str, key: &str| {
        files
            .iter()
            .find_map(|content| ini_value(content, group, key))
    };
    // `kdeglobals` holds the colors only once the user changed something about them.
    let scheme = setting("General", "ColorScheme").and_then(&read_scheme);
    let color = |group: &str, key: &str| {
        setting(group, key)
            .or_else(|| ini_value(scheme.as_deref()?, group, key))
            .and_then(kde_color)
    };

    let window = color("Colors:Window", "BackgroundNormal");
    let is_dark = window.is_some_and(Rgb::is_dark);
    let stock = Palette::stock(Desktop::Kde, is_dark);
    let window_color = |key: &str, stock: Rgb| color("Colors:Window", key).unwrap_or(stock);
    let text = window_color("ForegroundNormal", stock.text);
    let accent = color("General", "AccentColor")
        .or_else(|| color("Colors:Button", "DecorationFocus"))
        .or_else(|| color("Colors:Selection", "BackgroundNormal"))
        .unwrap_or(stock.accent);
    let selection = color("Colors:Selection", "BackgroundNormal").unwrap_or(accent);
    let negative = window_color("ForegroundNegative", stock.negative);
    let fonts = Fonts::stock(Desktop::Kde);
    SystemTheme {
        desktop: Desktop::Kde,
        is_dark,
        palette: Palette {
            window: window.unwrap_or(stock.window),
            text,
            view: color("Colors:View", "BackgroundNormal").unwrap_or(stock.view),
            view_text: color("Colors:View", "ForegroundNormal").unwrap_or(text),
            button: color("Colors:Button", "BackgroundNormal").unwrap_or(stock.button),
            button_text: color("Colors:Button", "ForegroundNormal").unwrap_or(text),
            muted: window_color("ForegroundInactive", stock.muted),
            accent,
            on_accent: accent.text_on(),
            selection,
            on_selection: color("Colors:Selection", "ForegroundNormal")
                .unwrap_or_else(|| selection.text_on()),
            danger: negative,
            on_danger: negative.text_on(),
            negative,
            warning: window_color("ForegroundNeutral", stock.warning),
            positive: window_color("ForegroundPositive", stock.positive),
            link: window_color("ForegroundLink", stock.link),
        },
        fonts: Fonts {
            interface: setting("General", "font")
                .and_then(kde_font)
                .unwrap_or(fonts.interface),
            monospace: setting("General", "fixed")
                .and_then(kde_font)
                .unwrap_or(fonts.monospace),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DARK_SCHEME: &str = "[Colors:Window]\nBackgroundNormal=32,35,38\n\
        ForegroundNormal=252,252,252\nForegroundNegative=200,1,2\n\
        [Colors:Button]\nBackgroundNormal=41,44,48\nDecorationFocus=61,174,233\n";

    fn nothing<T>(_: &str) -> Option<T> {
        None
    }

    #[test]
    fn colors_in_kdeglobals_win_over_the_scheme_file() {
        let user = "[Colors:Button]\nBackgroundNormal=1,2,3\n[General]\nAccentColor=9,8,7\n";
        let defaults = "[General]\nColorScheme=BreezeDark\n";
        let theme = kde_theme(&[user.to_owned(), defaults.to_owned()], |name| {
            (name == "BreezeDark").then(|| DARK_SCHEME.to_owned())
        });
        assert!(theme.is_dark);
        assert_eq!(theme.palette.button, Rgb(1, 2, 3));
        assert_eq!(theme.palette.window, Rgb(32, 35, 38));
        assert_eq!(theme.palette.accent, Rgb(9, 8, 7));
        assert_eq!(theme.palette.danger, Rgb(200, 1, 2));
    }

    #[test]
    fn plasma_without_any_settings_is_light_breeze() {
        let theme = kde_theme(&[], nothing);
        assert_eq!(theme, SystemTheme::stock(Desktop::Kde, false));
    }

    #[test]
    fn a_dark_button_in_a_light_window_keeps_its_own_text_color() {
        let mixed = "[Colors:Window]\nBackgroundNormal=239,240,241\n\
            [Colors:Button]\nBackgroundNormal=30,30,30\nForegroundNormal=250,250,250\n";
        let theme = kde_theme(&[mixed.to_owned()], nothing);
        assert!(!theme.is_dark);
        assert_eq!(theme.palette.button_text, Rgb(250, 250, 250));
    }

    #[test]
    fn qt_fonts_have_points_or_pixels() {
        assert_eq!(
            kde_font("Hack,9,-1,5,50,0,0,0,0,0"),
            Some(Font::new("Hack", 9.0))
        );
        assert_eq!(
            kde_font("Inter,-1,16,5,400"),
            Some(Font::new("Inter", 12.0))
        );
        assert_eq!(kde_font("Inter,-1,-1"), None);
        assert_eq!(kde_font(""), None);
    }

    #[test]
    fn plain_gnome_takes_style_and_accent() {
        let appearance = Appearance {
            is_dark: Some(true),
            accent: gnome_accent("purple"),
        };
        let palette = gnome_palette(appearance, nothing, nothing);
        let stock = Palette::stock(Desktop::Gnome, true);
        assert_eq!(palette.window, stock.window);
        assert_eq!(palette.button, stock.button);
        assert_eq!(palette.accent, Rgb(0x91, 0x41, 0xac));
    }

    #[test]
    fn the_users_gnome_colors_win_over_theme_and_settings() {
        let appearance = Appearance {
            is_dark: Some(false),
            accent: gnome_accent("purple"),
        };
        let user = |name: &str| match name {
            "window_bg_color" => Some(Rgb(30, 30, 46)),
            "accent_bg_color" => Some(Rgb(137, 180, 250)),
            _ => None,
        };
        let theme = |name: &str| (name == "theme_fg_color").then_some(Rgb(205, 214, 244));
        let palette = gnome_palette(appearance, user, theme);
        assert_eq!(palette.window, Rgb(30, 30, 46));
        assert_eq!(palette.text, Rgb(205, 214, 244));
        assert_eq!(palette.accent, Rgb(137, 180, 250));
        assert_eq!(palette.on_accent, Rgb::BLACK);
        assert!(palette.button.is_dark());
        // The dark stock color, although the setting says light
        assert_eq!(
            palette.positive,
            Palette::stock(Desktop::Gnome, true).positive
        );
    }

    #[test]
    fn a_portal_without_accent_is_completed_from_gsettings() {
        let portal = Appearance {
            is_dark: Some(false),
            accent: None,
        };
        let settings = Appearance {
            is_dark: Some(true),
            accent: gnome_accent("teal"),
        };
        let merged = portal.or(settings);
        assert_eq!(merged.is_dark, Some(false));
        assert_eq!(merged.accent, gnome_accent("teal"));
    }

    #[test]
    fn color_definitions_are_found_in_both_spellings() {
        let css = without_comments(
            "/* a; { */ @define-color window_bg_color @base;\n\
             :root { --accent-bg-color: #f00; font: x; }\n\
             button { --view-bg-color: #0f0; }\n\
             @media (prefers-color-scheme: dark) { :root { --card-bg-color: #123; } }",
        );
        let names = |is_dark| {
            extract_colors(&css, is_dark)
                .into_iter()
                .map(|(name, value)| format!("{name}={value}"))
                .collect::<Vec<_>>()
        };
        let common = ["window_bg_color=@base", "accent_bg_color=#f00"];
        assert_eq!(names(false), common);
        assert_eq!(names(true), [common[0], common[1], "card_bg_color=#123"]);
    }

    #[test]
    fn imports_are_recognized() {
        assert_eq!(imported_file("@import 'colors.css'"), Some("colors.css"));
        assert_eq!(imported_file("@import url(\"a/b.css\")"), Some("a/b.css"));
        assert_eq!(imported_file("@import url(https://x.org/a.css)"), None);
        assert_eq!(imported_file("@define-color a b"), None);
    }

    #[test]
    fn broken_values_are_ignored() {
        assert_eq!(kde_color("256,0,0"), None);
        assert_eq!(kde_color("1,2"), None);
        assert_eq!(kde_color("1, 2, 3, 128"), Some(Rgb(1, 2, 3)));
        assert_eq!(rgb_from_unit(-1.0, 0.0, 0.0), None);
        assert_eq!(rgb_from_unit(1.0, 0.0, 0.5), Some(Rgb(255, 0, 128)));
        assert_eq!(ini_value("[A]\nx=\n", "A", "x"), None);
    }
}
