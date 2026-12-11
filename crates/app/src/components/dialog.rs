//! The frame shared by confirmation dialogs: a modal with a width that fits
//! the window, and a title. What must be ticked before a button is enabled,
//! and what closing means, stays with each page.

use egui::{Context, Id, Modal, ModalResponse, RichText, Ui};

use crate::theme::{size, space};

pub fn show<T>(
    ctx: &Context,
    id: Id,
    max_width: f32,
    content: impl FnOnce(&mut Ui) -> T,
) -> ModalResponse<T> {
    let width = (ctx.content_rect().width() - 48.0).clamp(280.0, max_width);
    let frame = egui::Frame::popup(&ctx.global_style()).inner_margin(space::L as i8);
    Modal::new(id).frame(frame).show(ctx, |ui| {
        ui.set_width(width);
        content(ui)
    })
}

pub fn title(ui: &mut Ui, text: &str) {
    ui.add(egui::Label::new(RichText::new(text).size(size::SECTION).strong()).wrap());
}
