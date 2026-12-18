//! Settings: preferences, what is protected, and about.

use egui::{RichText, Ui};
use rustclean_safety::{app_data_dir, app_log_dir};

use crate::app::{Loaded, choices, save_prefs};
use crate::components::section_header;
use crate::theme::{self, palette, space};
use crate::{prefs, widgets};

pub fn ui(ui: &mut Ui, state: &mut Loaded) {
    widgets::page_header(ui, Some("Application"), "Settings", None);
    egui::ScrollArea::vertical()
        .id_salt("settings_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            section_header(
                ui,
                "Tools shown",
                Some(
                    "Choose which tools appear on the Dashboard and in Smart Scan. Hiding a tool never changes what is protected.",
                ),
            );
            choices(ui, state);
            ui.add_space(space::XXL);
            section_header(ui, "Display", None);
            card(ui, |ui| display(ui, state));
            ui.add_space(space::XXL);
            section_header(
                ui,
                "Keyboard shortcuts",
                Some("Shortcuts only move around, search and start read-only scans. Nothing is cleaned, restored or removed from the keyboard without its own confirmation."),
            );
            card(ui, shortcuts);
            ui.add_space(space::XXL);
            section_header(
                ui,
                "Protection",
                Some(
                    "RustClean never removes anything in these locations, nor any folder that contains them:",
                ),
            );
            card(ui, |ui| protection(ui, state));
            ui.add_space(space::XXL);
            section_header(ui, "About", None);
            card(ui, |ui| about(ui, state));
        });
}

fn card(ui: &mut Ui, content: impl FnOnce(&mut Ui)) {
    theme::card(ui).show(ui, |ui| {
        ui.set_width(ui.available_width());
        content(ui);
    });
}

fn wrapped(ui: &mut Ui, text: impl Into<egui::WidgetText>) {
    ui.add(egui::Label::new(text).wrap());
}

/// A labelled row of mutually exclusive choices. Returns the one clicked.
fn pick<T: Copy + PartialEq>(
    ui: &mut Ui,
    title: &str,
    current: T,
    options: &[(&str, T)],
) -> Option<T> {
    let mut clicked = None;
    ui.label(RichText::new(title).strong());
    ui.horizontal_wrapped(|ui| {
        for &(label, value) in options {
            if ui.selectable_label(current == value, label).clicked() {
                clicked = Some(value);
            }
        }
    });
    ui.add_space(space::XS);
    clicked
}

fn display(ui: &mut Ui, state: &mut Loaded) {
    ui.label(RichText::new("Appearance").strong());
    theme::appearance_switch(ui);
    ui.add_space(space::XS);
    use prefs::MotionPref as Motion;
    if let Some(motion) = pick(
        ui,
        "Motion",
        state.prefs.motion,
        &[
            ("System", Motion::System),
            ("On", Motion::On),
            ("Off", Motion::Off),
        ],
    ) {
        state.prefs.motion = motion;
        save_prefs(state);
    }
    use prefs::UnitPref as Unit;
    if let Some(units) = pick(
        ui,
        "Size units",
        state.prefs.units,
        &[
            ("Decimal (GB)", Unit::Decimal),
            ("Binary (GiB)", Unit::Binary),
        ],
    ) {
        state.prefs.units = units;
        widgets::set_units(units);
        save_prefs(state);
    }
    if ui.button("Revisit Guided Start →").clicked() {
        state.prefs.onboarded = false;
        state.onboarding_step = 1;
    }
}

fn shortcuts(ui: &mut Ui) {
    let p = palette(ui);
    for (what, keys) in crate::shortcuts::list(ui.ctx()) {
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(keys).strong().monospace().color(p.text));
            ui.add(egui::Label::new(what).wrap());
        });
    }
}

fn protection(ui: &mut Ui, state: &Loaded) {
    for path in state.rules.protected_locations() {
        wrapped(ui, RichText::new(widgets::display_path(path)).monospace());
    }
    ui.add_space(space::S);
    ui.label(RichText::new("In addition:").strong());
    let p = palette(ui);
    for rule in [
        "Symbolic links are never followed and never removed.",
        "Only regular files are removed; folders are left in place.",
        "Every file is re-validated immediately before removal and skipped if it changed since the scan.",
        &format!(
            "Files are moved to the {} or RustClean quarantine, never deleted outright.",
            widgets::trash_name()
        ),
        "Unknown and Protected files cannot be selected.",
        "Operating-system caches are not scanned.",
        "Browser bookmarks, passwords, history, cookies, extensions and profiles are always protected.",
        "Developer caches are included only where removing any subset of files is harmless.",
        "Docker is cleaned only through the Docker API, never by touching its disk image; running containers, images in use and volumes in use are never offered.",
    ] {
        wrapped(ui, RichText::new(format!("• {rule}")).color(p.text2));
    }
}

fn about(ui: &mut Ui, state: &Loaded) {
    ui.label(RichText::new(format!("RustClean version {}", env!("CARGO_PKG_VERSION"))).strong());
    wrapped(
        ui,
        format!(
            "A fast, privacy-focused disk cleaner for {} written entirely in Rust. RustClean makes no network connections; Docker is reached only through its local connection.",
            rustclean_safety::platform::CURRENT.name()
        ),
    );
    ui.add_space(space::XS);
    for (label, path) in [
        ("Quarantine", app_data_dir(&state.home).join("Quarantine")),
        (
            "Operation log",
            app_log_dir(&state.home).join("operations.jsonl"),
        ),
    ] {
        ui.label(RichText::new(label).small().strong());
        wrapped(
            ui,
            RichText::new(widgets::display_path(&path))
                .monospace()
                .small(),
        );
    }
}

#[cfg(test)]
mod tests {
    use crate::app::RustCleanApp;
    use crate::navigation::Page;
    use crate::prefs::{self, MotionPref, Preferences, UnitPref};
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;

    #[test]
    fn every_setting_survives_a_save_and_load() {
        let tmp = tempfile::tempdir().unwrap();
        for motion in [MotionPref::System, MotionPref::On, MotionPref::Off] {
            for units in [UnitPref::Decimal, UnitPref::Binary] {
                for collapsed in [false, true] {
                    let mut p = Preferences::everything();
                    p.motion = motion;
                    p.units = units;
                    p.sidebar_collapsed = collapsed;
                    p.toggle("docker");
                    prefs::save(tmp.path(), &p).unwrap();
                    let q = prefs::load(tmp.path());
                    assert_eq!(q.motion, motion);
                    assert_eq!(q.units, units);
                    assert_eq!(q.sidebar_collapsed, collapsed);
                    assert_eq!(q.picked, p.picked);
                    assert!(q.onboarded);
                }
            }
        }
    }

    #[test]
    fn choosing_on_the_page_is_saved() {
        let tmp = tempfile::tempdir().unwrap();
        let home = rustclean_safety::platform::canonicalize(tmp.path()).unwrap();
        let mut start = Preferences::everything();
        start.motion = MotionPref::On;
        prefs::save(&home, &start).unwrap();
        let app_home = home.clone();
        let mut h = Harness::builder()
            .with_size([1280.0, 2400.0])
            .build_eframe(move |cc| RustCleanApp::with_home(cc, Some(app_home.clone())));
        h.state_mut().page = Page::Settings;
        let settle = |h: &mut Harness<'_, RustCleanApp>| {
            for _ in 0..6 {
                h.step();
            }
        };
        settle(&mut h);
        h.get_by_label("Off").click();
        settle(&mut h);
        assert_eq!(prefs::load(&home).motion, MotionPref::Off);
        h.get_by_role_and_label(egui::accesskit::Role::CheckBox, "Docker")
            .click();
        settle(&mut h);
        assert!(!prefs::load(&home).picked.contains("docker"));
        // The protected list and About are on the same page.
        h.get_by_label("In addition:");
        h.get_by_label_contains("RustClean version");
    }
}
