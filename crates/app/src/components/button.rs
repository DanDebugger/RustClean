//! Filled buttons (primary and danger) with hover and keyboard-focus states.
//! They only draw; each page keeps its own conditions for enabling them.

use egui::{Button, Color32, CornerRadius, Response, RichText, Stroke, Ui, Widget};

use crate::theme::{palette, radius};

pub struct FilledButton {
    text: String,
    fill: Color32,
    hover: Color32,
    on: Color32,
}

impl FilledButton {
    pub fn primary(ui: &Ui, text: &str) -> Self {
        let p = palette(ui);
        Self {
            text: text.to_string(),
            fill: p.primary,
            hover: p.primary_hover,
            on: p.on_accent,
        }
    }

    /// For actions that destroy data for good.
    pub fn danger(ui: &Ui, text: &str) -> Self {
        let p = palette(ui);
        Self {
            text: text.to_string(),
            fill: p.danger,
            hover: p.danger,
            on: p.on_danger,
        }
    }
}

impl Widget for FilledButton {
    fn ui(self, ui: &mut Ui) -> Response {
        let ring = palette(ui).text;
        let saved = ui.visuals().widgets.clone();
        let w = &mut ui.visuals_mut().widgets;
        for (state, fill, stroke) in [
            (&mut w.noninteractive, self.fill, Stroke::NONE),
            (&mut w.inactive, self.fill, Stroke::NONE),
            (&mut w.hovered, self.hover, Stroke::NONE),
            // Keyboard focus (and the moment of a click).
            (&mut w.active, self.hover, Stroke::new(2.0, ring)),
        ] {
            state.weak_bg_fill = fill;
            state.bg_fill = fill;
            state.bg_stroke = stroke;
        }
        let response = ui.add(
            Button::new(RichText::new(self.text).color(self.on).strong())
                .corner_radius(CornerRadius::same(radius::BUTTON))
                .min_size(egui::vec2(0.0, 32.0)),
        );
        ui.visuals_mut().widgets = saved;
        response
    }
}
