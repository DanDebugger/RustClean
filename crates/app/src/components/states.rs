//! Placeholders for "nothing yet" and "working". The error state is
//! [`super::error`].

use egui::{RichText, Ui};

use crate::theme::{self, palette, size, space};

pub fn empty_state(ui: &mut Ui, icon: &str, title: &str, detail: &str) {
    let p = palette(ui);
    theme::card(ui).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.vertical_centered(|ui| {
            ui.add_space(space::S);
            ui.label(
                RichText::new(icon)
                    .size(size::TITLE)
                    .color(theme::brand::ACCENT),
            );
            ui.label(RichText::new(title).size(size::HEADING).strong());
            ui.add(egui::Label::new(RichText::new(detail).color(p.muted)).wrap());
            ui.add_space(space::S);
        });
    });
}

/// A spinner with what is happening.
pub fn loading_state(ui: &mut Ui, text: &str) {
    ui.horizontal_wrapped(|ui| {
        ui.spinner();
        ui.label(text);
    });
}
