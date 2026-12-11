//! Shared UI pieces built on the theme tokens. Pages mostly reach them
//! through the helpers in `widgets`.

mod badge;
mod banner;
mod button;
mod chart;
pub mod dialog;
mod header;
mod legend;
mod states;

pub use badge::{Tone, badge, tone_colors, tone_icon};
pub use banner::{banner, callout, compact_banner, error, warning};
pub use button::FilledButton;
pub use chart::{area_chart, hatched_legend, stacked_bar};
pub use header::{header_with_action, page_header, section_header};
pub use legend::legend;
pub use states::{empty_state, loading_state};

/// The accent outline drawn around a keyboard-focused custom widget (egui's
/// own widgets get it from the theme's `active` visuals).
pub fn focus_ring(ui: &egui::Ui, response: &egui::Response) {
    if response.has_focus() {
        let p = crate::theme::palette(ui);
        ui.painter().rect_stroke(
            response.rect,
            egui::CornerRadius::same(crate::theme::radius::CONTROL),
            egui::Stroke::new(2.0, p.accent),
            egui::StrokeKind::Inside,
        );
    }
}
