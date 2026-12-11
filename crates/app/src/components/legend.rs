//! Chart legend entry: the colour is on the square only, so the text keeps
//! full contrast.

use egui::{Color32, FontId, TextFormat, Ui};

use crate::theme::{palette, size};

pub fn legend(ui: &mut Ui, color: Color32, text: &str) {
    let p = palette(ui);
    let font = FontId::proportional(size::BODY);
    // One label per item so a wrapping layout moves it as a unit.
    let mut job = egui::text::LayoutJob::default();
    job.append("■\u{a0}", 0.0, TextFormat::simple(font.clone(), color));
    job.append(
        &text.replace(' ', "\u{a0}"),
        0.0,
        TextFormat::simple(font, p.text2),
    );
    job.append("   ", 0.0, TextFormat::default());
    ui.label(job);
}
