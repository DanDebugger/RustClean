//! Page and section headers.

use egui::{RichText, Ui};

use crate::theme::{palette, size, space};

/// Page header: optional group name, title and subtitle.
pub fn page_header(ui: &mut Ui, crumb: Option<&str>, title: &str, subtitle: Option<&str>) {
    let p = palette(ui);
    if let Some(c) = crumb {
        ui.label(RichText::new(c).color(p.muted).small());
    }
    ui.label(
        RichText::new(title)
            .size(size::TITLE)
            .strong()
            .color(p.text),
    );
    if let Some(s) = subtitle {
        ui.label(RichText::new(s).color(p.muted));
    }
    ui.add_space(space::XS);
}

/// Page header with a slot on the right for actions or status; the slot
/// moves below the title on narrow widths.
pub fn header_with_action(
    ui: &mut Ui,
    crumb: Option<&str>,
    title: &str,
    subtitle: Option<&str>,
    slot: impl FnOnce(&mut Ui),
) {
    if ui.available_width() < 560.0 {
        page_header(ui, crumb, title, subtitle);
        ui.horizontal_wrapped(slot);
        ui.add_space(space::XS);
        return;
    }
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.set_max_width((ui.available_width() - 260.0).max(200.0));
            page_header(ui, crumb, title, subtitle);
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), slot);
    });
}

/// Heading of a section within a page.
pub fn section_header(ui: &mut Ui, title: &str, description: Option<&str>) {
    let p = palette(ui);
    ui.label(
        RichText::new(title)
            .size(size::SECTION)
            .strong()
            .color(p.text),
    );
    if let Some(d) = description {
        ui.add(egui::Label::new(RichText::new(d).color(p.muted)).wrap());
    }
    ui.add_space(space::XS);
}
