//! Small visual transitions. Motion never delays the underlying result.

use std::time::Duration;

use crate::prefs::MotionPref;

pub fn system_reduce_motion() -> bool {
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("defaults")
            .args(["read", "com.apple.universalaccess", "reduceMotion"])
            .output()
            .ok()
            .is_some_and(|out| {
                out.status.success() && String::from_utf8_lossy(&out.stdout).trim() == "1"
            })
    }
    #[cfg(not(target_os = "macos"))]
    {
        windows_reduce_motion()
    }
}

#[cfg(windows)]
fn windows_reduce_motion() -> bool {
    #[link(name = "user32")]
    unsafe extern "system" {
        fn SystemParametersInfoW(action: u32, parameter: u32, data: *mut i32, update: u32) -> i32;
    }
    let mut animation_enabled = 1i32;
    // SAFETY: pvParam points to a writable BOOL as required by SPI_GETCLIENTAREAANIMATION.
    let ok = unsafe { SystemParametersInfoW(0x1042, 0, &mut animation_enabled, 0) } != 0;
    ok && animation_enabled == 0
}

#[cfg(not(any(windows, target_os = "macos")))]
fn windows_reduce_motion() -> bool {
    false
}

pub fn enabled(pref: MotionPref, system_reduced: bool) -> bool {
    match pref {
        MotionPref::System => !system_reduced,
        MotionPref::On => true,
        MotionPref::Off => false,
    }
}

pub fn set(ui: &egui::Ui, enabled: bool) {
    ui.ctx()
        .data_mut(|d| d.insert_temp(egui::Id::new("rustclean_motion_enabled"), enabled));
}

pub fn is_enabled(ui: &egui::Ui) -> bool {
    ui.ctx()
        .data(|d| d.get_temp(egui::Id::new("rustclean_motion_enabled")))
        .unwrap_or(true)
}

pub fn fraction(ui: &egui::Ui, id: &'static str, target: f32, seconds: f32) -> f32 {
    if !is_enabled(ui) {
        return target;
    }
    ui.ctx()
        .animate_value_with_time(egui::Id::new(id), target, seconds)
}

pub fn bytes(ui: &egui::Ui, id: &'static str, target: u64) -> String {
    if !is_enabled(ui) {
        return crate::widgets::format_bytes(target);
    }
    let mb = target as f32 / 1_000_000.0;
    let shown = fraction(ui, id, mb, 0.4).max(0.0);
    crate::widgets::format_bytes((shown * 1_000_000.0) as u64)
}

pub fn skeleton(ui: &mut egui::Ui, rows: usize) {
    let p = crate::theme::palette(ui);
    let animated = is_enabled(ui);
    let time = ui.input(|i| i.time);
    for i in 0..rows {
        let w = ui.available_width() * if i % 3 == 2 { 0.65 } else { 0.9 };
        let (rect, _) = ui.allocate_exact_size(egui::vec2(w, 16.0), egui::Sense::hover());
        ui.painter().rect_filled(rect, 4.0, p.border);
        if animated {
            let travel = (time as f32 / 1.2).fract();
            let x = rect.left() + travel * rect.width();
            let shine = egui::Rect::from_min_size(
                egui::pos2(x, rect.top()),
                egui::vec2(12.0, rect.height()),
            )
            .intersect(rect);
            ui.painter()
                .rect_filled(shine, 4.0, p.muted.gamma_multiply(0.28));
        }
        ui.add_space(7.0);
    }
    if animated {
        ui.ctx().request_repaint_after(Duration::from_millis(16));
    }
}

pub fn checklist(ui: &mut egui::Ui, steps: &[(&'static str, rustclean_core::StepState)]) {
    for (name, state) in steps {
        let mark = match state {
            rustclean_core::StepState::Pending => "○",
            rustclean_core::StepState::Running => "◌",
            rustclean_core::StepState::Done => "✓",
            rustclean_core::StepState::Warn => "⚠",
        };
        let target = if matches!(state, rustclean_core::StepState::Pending) {
            0.55
        } else {
            1.0
        };
        let alpha = if is_enabled(ui) {
            ui.ctx()
                .animate_value_with_time(ui.id().with(name), target, 0.15)
        } else {
            target
        };
        let color = crate::theme::palette(ui).text.gamma_multiply(alpha);
        ui.horizontal(|ui| {
            if matches!(state, rustclean_core::StepState::Running) && is_enabled(ui) {
                ui.spinner();
            } else {
                ui.colored_label(color, mark);
            }
            ui.colored_label(color, *name);
        });
    }
}

/// A subtle one-time entrance for a card. It stops repainting once complete.
pub fn appear(ui: &mut egui::Ui, key: &'static str, index: usize) {
    if !is_enabled(ui) {
        return;
    }
    let id = egui::Id::new(key).with(index);
    let now = ui.input(|i| i.time);
    let start = ui.ctx().data_mut(|d| {
        if let Some(start) = d.get_temp::<f64>(id) {
            start
        } else {
            d.insert_temp(id, now);
            now
        }
    });
    let elapsed = (now - start - index.min(8) as f64 * 0.03).max(0.0);
    let fraction = (elapsed / 0.15).clamp(0.0, 1.0) as f32;
    ui.set_opacity(0.45 + 0.55 * fraction);
    ui.add_space((1.0 - fraction) * 8.0);
    if fraction < 1.0 {
        ui.ctx().request_repaint_after(Duration::from_millis(16));
    }
}

pub fn busy_bar(ui: &mut egui::Ui) {
    ui.add(
        egui::ProgressBar::new(0.0)
            .fill(crate::theme::brand::ACCENT)
            .animate(is_enabled(ui))
            .desired_width(ui.available_width()),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reduce_motion_is_immediate() {
        assert!(!enabled(MotionPref::System, true));
        assert!(!enabled(MotionPref::Off, false));
        assert!(enabled(MotionPref::On, true));
    }
}
