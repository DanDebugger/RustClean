//! The banner family: full-width notices, warnings, errors and callouts.

use egui::{CornerRadius, Margin, RichText, Ui};
use egui_phosphor::regular as icons;

use super::{Tone, tone_colors};
use crate::theme::{radius, size, space};

fn frame(ui: &mut Ui, tone: Tone, icon: Option<&str>, text: &str) {
    padded_frame(ui, tone, icon, text, space::S);
}

fn padded_frame(ui: &mut Ui, tone: Tone, icon: Option<&str>, text: &str, pad_y: f32) {
    let (fg, bg) = tone_colors(ui, tone);
    egui::Frame::new()
        .fill(bg)
        .stroke(egui::Stroke::new(1.0, fg.gamma_multiply(0.35)))
        .corner_radius(CornerRadius::same(radius::CARD))
        .inner_margin(Margin::symmetric(space::M as i8, pad_y as i8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            match icon {
                Some(icon) => {
                    ui.horizontal_top(|ui| {
                        ui.label(RichText::new(icon).color(fg).size(size::HEADING));
                        ui.add(egui::Label::new(RichText::new(text).color(fg)).wrap());
                    });
                }
                None => {
                    ui.add(egui::Label::new(RichText::new(text).color(fg)).wrap());
                }
            }
        });
}

fn notice_icon(tone: Tone) -> &'static str {
    match tone {
        Tone::Safe => icons::CHECK_CIRCLE,
        Tone::Review | Tone::Protected => icons::WARNING,
        Tone::Unknown => icons::QUESTION,
        Tone::Info => icons::INFO,
    }
}

/// Page-level notice with an icon.
pub fn banner(ui: &mut Ui, text: &str, tone: Tone) {
    frame(ui, tone, Some(notice_icon(tone)), text);
    ui.add_space(space::XS);
}

/// [`banner`] without the extra height, for windows where every line taken is
/// a row a list cannot show.
pub fn compact_banner(ui: &mut Ui, text: &str, tone: Tone) {
    padded_frame(ui, tone, Some(notice_icon(tone)), text, space::XS);
}

/// Something the user should read before continuing.
pub fn warning(ui: &mut Ui, text: &str) {
    frame(ui, Tone::Review, Some(icons::WARNING), text);
}

/// The error state: what failed.
pub fn error(ui: &mut Ui, text: &str) {
    frame(ui, Tone::Protected, Some(icons::X_CIRCLE), text);
}

/// Coloured explanation box (e.g. "Why Safe: …").
pub fn callout(ui: &mut Ui, text: &str, tone: Tone) {
    frame(ui, tone, None, text);
}
