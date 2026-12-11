//! Status badges: always an icon and text, never colour alone.

use egui::{Color32, CornerRadius, Response, Ui, WidgetInfo, WidgetType};
use egui_phosphor::regular as icon;

use crate::theme::{palette, size};

#[derive(Clone, Copy, Debug)]
pub enum Tone {
    Safe,
    Review,
    Protected,
    Unknown,
    Info,
}

/// (text, soft background).
pub fn tone_colors(ui: &Ui, tone: Tone) -> (Color32, Color32) {
    let p = palette(ui);
    match tone {
        Tone::Safe => p.safe,
        Tone::Review => p.review,
        Tone::Protected => p.protected,
        Tone::Unknown => p.unknown,
        Tone::Info => p.info,
    }
}

pub fn tone_icon(tone: Tone) -> &'static str {
    match tone {
        Tone::Safe => icon::CHECK_CIRCLE,
        Tone::Review => icon::EYE,
        Tone::Protected => icon::LOCK,
        Tone::Unknown => icon::QUESTION,
        Tone::Info => icon::INFO,
    }
}

/// A rounded status label. Drawn at its natural size so it never stretches
/// to a table row's height. Screen readers hear `text`, without the icon.
pub fn badge(ui: &mut Ui, icon: &str, text: impl Into<String>, tone: Tone) -> Response {
    let text = text.into();
    let (fg, bg) = tone_colors(ui, tone);
    let font = egui::FontId::proportional(size::LABEL);
    let galley = ui
        .painter()
        .layout_no_wrap(format!("{icon}  {text}"), font, fg);
    let pad = egui::vec2(8.0, 3.0);
    let (rect, resp) = ui.allocate_exact_size(galley.size() + pad * 2.0, egui::Sense::hover());
    if ui.is_rect_visible(rect) {
        ui.painter().rect_filled(rect, CornerRadius::same(255), bg);
        ui.painter().galley(rect.min + pad, galley, fg);
    }
    resp.widget_info(|| WidgetInfo::labeled(WidgetType::Label, true, &text));
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;

    #[test]
    fn badges_are_labelled_with_their_text() {
        let mut harness = Harness::new_ui(|ui| {
            badge(ui, icon::EYE, "3 Review", Tone::Review);
            crate::widgets::pill(ui, "Read-only", Tone::Info);
            crate::widgets::class_pill(ui, rustclean_core::SafetyClass::Protected);
        });
        harness.run();
        harness.get_by_label("3 Review");
        harness.get_by_label("Read-only");
        harness.get_by_label(rustclean_core::SafetyClass::Protected.label());
    }
}
