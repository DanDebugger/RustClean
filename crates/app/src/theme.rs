//! RustClean visual theme: design tokens from the UI proposal, applied to
//! egui for both light and dark mode (egui follows the system setting).

use egui::{Color32, CornerRadius, Margin, Shadow, Stroke, Theme, Visuals};

/// Colours for one theme. Every text/background pair used by the UI is
/// checked against WCAG AA by a test below.
pub struct Palette {
    pub bg: Color32,
    pub surface: Color32,
    /// Recessed areas: table stripes, hovered rows.
    pub surface2: Color32,
    /// Decorative outline of cards and panels.
    pub border: Color32,
    /// Outline of interactive controls (at least 3:1 on `surface`).
    pub control_border: Color32,
    pub text: Color32,
    pub text2: Color32,
    /// Alias of `text2`, used for hints and captions.
    pub muted: Color32,
    /// Accent for text, outlines and the focus ring.
    pub accent: Color32,
    pub accent_soft: Color32,
    /// Fill of the primary button; `on_accent` is its text.
    pub primary: Color32,
    pub primary_hover: Color32,
    pub on_accent: Color32,
    /// Fill of buttons that destroy data for good.
    pub danger: Color32,
    pub on_danger: Color32,
    /// (text, soft background) per safety class.
    pub safe: (Color32, Color32),
    pub review: (Color32, Color32),
    pub protected: (Color32, Color32),
    pub unknown: (Color32, Color32),
    pub info: (Color32, Color32),
    /// Chart fills only, never text.
    pub categories: [Color32; 10],
}

const fn hex(rgb: u32) -> Color32 {
    Color32::from_rgb((rgb >> 16) as u8, (rgb >> 8) as u8, rgb as u8)
}

/// Brand hues for icons and chart fills, the same in both themes. Not for
/// small text: several do not reach 4.5:1.
pub mod brand {
    use super::{Color32, hex};
    pub const ACCENT: Color32 = hex(0xC66B45);
    pub const SAFE: Color32 = hex(0x269B72);
    pub const REVIEW: Color32 = hex(0xD99A39);
    pub const UNKNOWN: Color32 = hex(0x84909F);
    pub const PROTECTED: Color32 = hex(0xD05B5B);
    pub const INFO: Color32 = hex(0x548BD8);
    pub const TEAL: Color32 = hex(0x2F9BAA);
    pub const PURPLE: Color32 = hex(0x8B6FD0);
}

const CATEGORIES: [Color32; 10] = [
    brand::INFO,
    brand::REVIEW,
    brand::PURPLE,
    brand::SAFE,
    brand::ACCENT,
    brand::TEAL,
    brand::PROTECTED,
    hex(0x4A6FB5),
    brand::UNKNOWN,
    hex(0xB4BCC8),
];

pub const LIGHT: Palette = Palette {
    bg: hex(0xF5F6F8),
    surface: hex(0xFFFFFF),
    surface2: hex(0xF0F2F5),
    border: hex(0xE4E7EC),
    control_border: hex(0x858E9B),
    text: hex(0x20242B),
    text2: hex(0x5F6874),
    muted: hex(0x5F6874),
    accent: hex(0x9E4A2A),
    accent_soft: hex(0xF7EAE4),
    primary: hex(0xB75B37),
    primary_hover: hex(0x9E4A2A),
    on_accent: hex(0xFFFFFF),
    danger: hex(0xAD3B3B),
    on_danger: hex(0xFFFFFF),
    safe: (hex(0x18704F), hex(0xE7F4EE)),
    review: (hex(0x8A5A0F), hex(0xFBF2E1)),
    protected: (hex(0xAD3B3B), hex(0xFBECEC)),
    unknown: (hex(0x566170), hex(0xEEF0F3)),
    info: (hex(0x2A62AD), hex(0xEAF1FB)),
    categories: CATEGORIES,
};

pub const DARK: Palette = Palette {
    bg: hex(0x171A20),
    surface: hex(0x20242B),
    surface2: hex(0x292E37),
    border: hex(0x353B46),
    control_border: hex(0x6B7484),
    text: hex(0xF3F4F6),
    text2: hex(0xA0A8B4),
    muted: hex(0xA0A8B4),
    accent: hex(0xE08A66),
    accent_soft: hex(0x3A2A24),
    primary: hex(0xE08A66),
    primary_hover: hex(0xEBA284),
    on_accent: hex(0x171A20),
    danger: hex(0xF08A8A),
    on_danger: hex(0x171A20),
    safe: (hex(0x4CC397), hex(0x1D322C)),
    review: (hex(0xD99A39), hex(0x362D1E)),
    protected: (hex(0xF08A8A), hex(0x3A2629)),
    unknown: (hex(0xA0A8B4), hex(0x2B3039)),
    info: (hex(0x7FAEEB), hex(0x222F43)),
    categories: CATEGORIES,
};

pub fn palette(ui: &egui::Ui) -> &'static Palette {
    if ui.visuals().dark_mode {
        &DARK
    } else {
        &LIGHT
    }
}

/// Dark ink used for the floating action bar (same in both themes).
pub const INK: Color32 = hex(0x2B3039);
pub const ON_INK: Color32 = hex(0xFFFFFF);
pub const ON_INK_MUTED: Color32 = hex(0xC3C8D0);

/// Type scale, in points. Paths use the monospace text style.
pub mod size {
    pub const TITLE: f32 = 28.0;
    pub const SECTION: f32 = 19.0;
    pub const HEADING: f32 = 15.0;
    pub const BODY: f32 = 13.5;
    pub const LABEL: f32 = 11.5;
}

/// Spacing steps.
pub mod space {
    pub const XS: f32 = 4.0;
    pub const S: f32 = 8.0;
    pub const M: f32 = 12.0;
    pub const L: f32 = 16.0;
    pub const XL: f32 = 24.0;
    pub const XXL: f32 = 32.0;
}

/// Corner radii.
pub mod radius {
    pub const CONTROL: u8 = 6;
    pub const BUTTON: u8 = 8;
    pub const CARD: u8 = 12;
    pub const CONTAINER: u8 = 14;
}

/// Shadow for things that float above the page. Cards use borders instead.
pub fn float_shadow() -> Shadow {
    Shadow {
        offset: [0, 8],
        blur: 24,
        spread: 0,
        color: Color32::from_black_alpha(48),
    }
}

fn visuals(p: &Palette, dark: bool) -> Visuals {
    let mut v = if dark {
        Visuals::dark()
    } else {
        Visuals::light()
    };
    v.panel_fill = p.bg;
    v.window_fill = p.surface;
    v.extreme_bg_color = p.surface;
    v.faint_bg_color = p.surface2;
    v.window_stroke = Stroke::new(1.0, p.border);
    v.window_corner_radius = CornerRadius::same(radius::CONTAINER);
    v.menu_corner_radius = CornerRadius::same(radius::BUTTON);
    v.window_shadow = float_shadow();
    v.hyperlink_color = p.accent;
    v.selection.bg_fill = p.accent_soft;
    v.selection.stroke = Stroke::new(1.0, p.accent);
    v.warn_fg_color = p.review.0;
    v.error_fg_color = p.protected.0;
    v.override_text_color = None;
    v.weak_text_color = Some(p.text2);

    // egui uses one radius for buttons, inputs and checkboxes; the larger
    // button radius would turn checkboxes into circles.
    let corner = CornerRadius::same(radius::CONTROL);
    let w = &mut v.widgets;
    w.noninteractive.bg_fill = p.surface;
    w.noninteractive.weak_bg_fill = p.surface;
    w.noninteractive.bg_stroke = Stroke::new(1.0, p.border);
    w.noninteractive.fg_stroke = Stroke::new(1.0, p.text);
    w.noninteractive.corner_radius = corner;
    // egui draws a keyboard-focused widget with the `active` visuals, so its
    // thicker outline is the focus ring.
    for (state, fill, stroke) in [
        (
            &mut w.inactive,
            p.surface,
            Stroke::new(1.0, p.control_border),
        ),
        (&mut w.hovered, p.accent_soft, Stroke::new(1.0, p.accent)),
        (&mut w.active, p.accent_soft, Stroke::new(2.0, p.accent)),
        (&mut w.open, p.surface, Stroke::new(1.0, p.control_border)),
    ] {
        state.bg_fill = fill;
        state.weak_bg_fill = fill;
        state.bg_stroke = stroke;
        state.fg_stroke = Stroke::new(1.0, p.text);
        state.corner_radius = corner;
        state.expansion = 0.0;
    }
    v
}

/// The platform's UI font, if it has a known location: SF on macOS,
/// Segoe UI on Windows. Read from the OS at runtime, never bundled.
fn system_font_path() -> Option<std::path::PathBuf> {
    if cfg!(target_os = "macos") {
        Some("/System/Library/Fonts/SFNS.ttf".into())
    } else if cfg!(windows) {
        let root = std::env::var_os("SystemRoot")
            .map(std::path::PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| r"C:\Windows".into());
        Some(root.join("Fonts").join("segoeui.ttf"))
    } else {
        None
    }
}

/// Fonts: the system UI font when available, egui's default otherwise (also
/// the fallback for glyphs the system font lacks), plus Phosphor icons.
fn install_fonts(ctx: &egui::Context) {
    use egui::{FontData, FontDefinitions, FontFamily};
    let mut fonts = FontDefinitions::default();
    egui_phosphor::add_to_fonts(&mut fonts, egui_phosphor::Variant::Regular);
    if let Some(path) = system_font_path()
        && let Ok(bytes) = std::fs::read(path)
    {
        fonts.font_data.insert(
            "system".into(),
            std::sync::Arc::new(FontData::from_owned(bytes)),
        );
        if let Some(f) = fonts.families.get_mut(&FontFamily::Proportional) {
            f.insert(0, "system".into());
        }
    }
    ctx.set_fonts(fonts);
}

/// Applies the theme for both light and dark mode.
pub fn apply(ctx: &egui::Context) {
    install_fonts(ctx);
    ctx.set_visuals_of(Theme::Light, visuals(&LIGHT, false));
    ctx.set_visuals_of(Theme::Dark, visuals(&DARK, true));
    ctx.all_styles_mut(|s| {
        s.spacing.item_spacing = egui::vec2(space::S, space::S);
        s.spacing.button_padding = egui::vec2(space::M, 6.0);
        s.spacing.interact_size.y = 28.0;
        s.spacing.icon_width = 18.0;
        s.spacing.icon_width_inner = 10.0;
        s.spacing.window_margin = Margin::same(20);
        use egui::{FontId, TextStyle};
        for (style, font) in [
            (TextStyle::Heading, FontId::proportional(size::SECTION)),
            (TextStyle::Body, FontId::proportional(size::BODY)),
            (TextStyle::Button, FontId::proportional(size::BODY)),
            (TextStyle::Small, FontId::proportional(size::LABEL)),
            (TextStyle::Monospace, FontId::monospace(12.5)),
        ] {
            s.text_styles.insert(style, font);
        }
    });
}

/// A surface card with a subtle border.
pub fn card(ui: &egui::Ui) -> egui::Frame {
    let p = palette(ui);
    egui::Frame::new()
        .fill(p.surface)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(radius::CARD))
        .inner_margin(Margin::same(space::L as i8))
}

/// The primary (accent) button.
pub fn primary_button(ui: &egui::Ui, text: &str) -> crate::components::FilledButton {
    crate::components::FilledButton::primary(ui, text)
}

/// Where the light/dark choice is remembered (RustClean's own private data
/// folder, which is itself protected from cleanup).
fn preference_file(home: &std::path::Path) -> std::path::PathBuf {
    rustclean_safety::app_data_dir(home).join("appearance")
}

fn parse_preference(s: &str) -> egui::ThemePreference {
    match s.trim() {
        "light" => egui::ThemePreference::Light,
        "dark" => egui::ThemePreference::Dark,
        _ => egui::ThemePreference::System,
    }
}

fn preference_name(p: egui::ThemePreference) -> &'static str {
    match p {
        egui::ThemePreference::Light => "light",
        egui::ThemePreference::Dark => "dark",
        egui::ThemePreference::System => "system",
    }
}

/// Saved appearance; "follow the system" when missing or unreadable.
pub fn load_preference(home: &std::path::Path) -> egui::ThemePreference {
    std::fs::read_to_string(preference_file(home))
        .map(|s| parse_preference(&s))
        .unwrap_or(egui::ThemePreference::System)
}

/// Best effort: a failure only means the choice is not remembered.
pub fn save_preference(home: &std::path::Path, p: egui::ThemePreference) {
    let file = preference_file(home);
    let result = file
        .parent()
        .map_or(Ok(()), rustclean_safety::platform::create_private_dir)
        .and_then(|()| std::fs::write(&file, preference_name(p)));
    if let Err(e) = result {
        tracing::warn!(error = %e, "could not save appearance preference");
    }
}

/// Compact System / Light / Dark switch. Applies the choice immediately.
pub fn appearance_switch(ui: &mut egui::Ui) {
    use egui::ThemePreference as T;
    use egui_phosphor::regular as i;
    let current = ui.ctx().options(|o| o.theme_preference);
    let p = palette(ui);
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 2.0;
        for (pref, icon, tip) in [
            (T::System, i::DESKTOP, "Match the system appearance"),
            (T::Light, i::SUN, "Light mode"),
            (T::Dark, i::MOON, "Dark mode"),
        ] {
            let active = current == pref;
            let text = egui::RichText::new(icon)
                .size(size::HEADING)
                .color(if active { p.accent } else { p.text2 });
            // `selected` gives the active choice the accent fill; the frame
            // appears on the others only when hovered or focused.
            let btn = egui::Button::new(text)
                .selected(active)
                .frame_when_inactive(active)
                .corner_radius(CornerRadius::same(radius::CONTROL))
                .min_size(egui::vec2(30.0, 26.0));
            let resp = ui.add(btn).on_hover_text(tip);
            resp.widget_info(|| {
                egui::WidgetInfo::selected(egui::WidgetType::Button, true, active, tip)
            });
            if resp.clicked() && !active {
                ui.ctx().set_theme(pref);
            }
        }
    });
}

/// One-button variant for the top bar and the collapsed sidebar: cycles
/// System → Light → Dark.
pub fn appearance_cycle_button(ui: &mut egui::Ui) {
    use egui::ThemePreference as T;
    use egui_phosphor::regular as i;
    let current = ui.ctx().options(|o| o.theme_preference);
    let (icon, next, tip) = match current {
        T::System => (i::DESKTOP, T::Light, "Appearance: system (click for light)"),
        T::Light => (i::SUN, T::Dark, "Appearance: light (click for dark)"),
        T::Dark => (i::MOON, T::System, "Appearance: dark (click for system)"),
    };
    let p = palette(ui);
    let btn = egui::Button::new(egui::RichText::new(icon).size(size::HEADING).color(p.text2))
        .min_size(egui::vec2(30.0, 26.0));
    let resp = ui.add(btn).on_hover_text(tip);
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, tip));
    if resp.clicked() {
        ui.ctx().set_theme(next);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preference_round_trip() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        assert_eq!(load_preference(home), egui::ThemePreference::System);
        for p in [
            egui::ThemePreference::Dark,
            egui::ThemePreference::Light,
            egui::ThemePreference::System,
        ] {
            save_preference(home, p);
            assert_eq!(load_preference(home), p);
        }
        assert_eq!(parse_preference("garbage"), egui::ThemePreference::System);
    }

    /// WCAG 2.x contrast ratio between two opaque colours.
    fn contrast(a: Color32, b: Color32) -> f32 {
        let luminance = |c: Color32| {
            let channel = |v: u8| {
                let v = f32::from(v) / 255.0;
                if v <= 0.04045 {
                    v / 12.92
                } else {
                    ((v + 0.055) / 1.055).powf(2.4)
                }
            };
            0.2126 * channel(c.r()) + 0.7152 * channel(c.g()) + 0.0722 * channel(c.b())
        };
        let (a, b) = (luminance(a), luminance(b));
        (a.max(b) + 0.05) / (a.min(b) + 0.05)
    }

    #[test]
    fn every_text_pair_meets_wcag_aa() {
        let mut failures = Vec::new();
        let mut check = |what: String, fg, bg, min: f32| {
            let ratio = contrast(fg, bg);
            if ratio < min {
                failures.push(format!("{what}: {ratio:.2} < {min}"));
            }
        };
        for (theme, p) in [("light", &LIGHT), ("dark", &DARK)] {
            let backgrounds = [
                ("bg", p.bg),
                ("surface", p.surface),
                ("surface2", p.surface2),
                ("accent_soft", p.accent_soft),
            ];
            let tones = [
                ("safe", p.safe),
                ("review", p.review),
                ("protected", p.protected),
                ("unknown", p.unknown),
                ("info", p.info),
            ];
            let texts = [
                ("text", p.text),
                ("text2", p.text2),
                ("muted", p.muted),
                ("accent", p.accent),
            ];
            for (bg_name, bg) in backgrounds {
                for (name, fg) in texts
                    .into_iter()
                    .chain(tones.iter().map(|(n, t)| (*n, t.0)))
                {
                    check(format!("{theme} {name} on {bg_name}"), fg, bg, 4.5);
                }
            }
            for (name, (fg, soft)) in tones {
                check(format!("{theme} {name} on its tint"), fg, soft, 4.5);
                // Banners also put body text on the tint.
                check(format!("{theme} text on {name} tint"), p.text, soft, 4.5);
            }
            for (name, fg, bg) in [
                ("primary", p.on_accent, p.primary),
                ("primary hover", p.on_accent, p.primary_hover),
                ("danger", p.on_danger, p.danger),
                ("action bar", ON_INK, INK),
                ("action bar link", ON_INK_MUTED, INK),
            ] {
                check(format!("{theme} {name}"), fg, bg, 4.5);
            }
            check(
                format!("{theme} control border"),
                p.control_border,
                p.surface,
                3.0,
            );
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }
}
