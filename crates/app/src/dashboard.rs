//! Dashboard: the Smart Scan hero, four figures and recent activity. It only
//! reports and links; nothing can be removed from here. A figure that is not
//! known says so instead of showing zero, and there is no overall score.

use egui::{RichText, Ui};
use egui_phosphor::regular as icon;
use sysinfo::Disks;

use crate::activity;
use crate::app::Loaded;
use crate::navigation::Page;
use crate::smart_scan::{self, ModuleState};
use crate::theme::{self, brand, palette, size, space};
use crate::widgets::{self, format_bytes};

const NOT_SCANNED: &str = "Not scanned this session";
const UNAVAILABLE: &str = "Unavailable";
const ACTIVITY_LINES: usize = 6;

#[derive(Debug, Clone, Copy)]
pub struct DiskInfo {
    pub total: u64,
    pub available: u64,
}

impl DiskInfo {
    /// Capacity of the startup volume. On APFS the system and data volumes
    /// share one container, so "/" reports the container's figures.
    pub fn read() -> Option<Self> {
        let disks = Disks::new_with_refreshed_list();
        let root = if cfg!(windows) {
            // The Windows drive is not always C:.
            let drive = std::env::var("SystemDrive")
                .ok()
                .filter(|d| d.len() == 2 && d.ends_with(':'))
                .unwrap_or_else(|| "C:".into());
            std::path::PathBuf::from(format!("{drive}\\"))
        } else {
            std::path::PathBuf::from("/")
        };
        disks
            .list()
            .iter()
            .find(|d| d.mount_point() == root.as_path())
            .map(|d| DiskInfo {
                total: d.total_space(),
                available: d.available_space(),
            })
    }
}

/// Columns for a card grid at this width.
pub fn grid_columns(width: f32) -> usize {
    if width >= 980.0 {
        4
    } else if width >= 520.0 {
        2
    } else {
        1
    }
}

/// Where the Smart Scan stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hero {
    Idle,
    /// Cleanup tools finished, out of those that can run.
    Running {
        done: usize,
        of: usize,
    },
    Completed {
        done: usize,
        of: usize,
    },
}

fn hero_state(state: &Loaded) -> Hero {
    let modules = smart_scan::modules(state);
    let usable = modules
        .iter()
        .filter(|m| m.state != ModuleState::Unavailable);
    let of = usable.clone().count();
    let done = usable.filter(|m| m.state == ModuleState::Done).count();
    if smart_scan::is_scanning(state) {
        Hero::Running { done, of }
    } else if smart_scan::has_results(state, &modules) {
        Hero::Completed { done, of }
    } else {
        Hero::Idle
    }
}

/// One of the figures under the hero.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Metric {
    title: &'static str,
    value: String,
    detail: String,
    page: Page,
}

/// The figures for the tools the user has not hidden.
fn metrics(state: &Loaded) -> Vec<Metric> {
    let mut out = Vec::new();
    if state.prefs.visible(Page::StorageAnalyzer) {
        let (value, detail) = match state.disk {
            Some(d) => (
                format_bytes(d.total.saturating_sub(d.available)),
                format!(
                    "of {} · {} free",
                    format_bytes(d.total),
                    format_bytes(d.available)
                ),
            ),
            None => (UNAVAILABLE.into(), "The disk could not be read".into()),
        };
        out.push(Metric {
            title: "Storage used",
            value,
            detail,
            page: Page::StorageAnalyzer,
        });
    }

    let modules = smart_scan::modules(state);
    let e = smart_scan::estimate(&modules);
    // Kept apart from the estimate: this is what really moved.
    let moved: u64 = state.file_pages().iter().map(|p| p.moved_bytes).sum();
    let moved = if moved > 0 {
        format!("Actually moved this session: {}", format_bytes(moved))
    } else {
        "No files moved this session".into()
    };
    let (value, detail) = if e.counted == 0 {
        (UNAVAILABLE.into(), "No cleanup tool to count".into())
    } else if e.scanned == 0 {
        (NOT_SCANNED.into(), moved)
    } else {
        let mut about = format!("Estimate · {} marked Safe", format_bytes(e.safe));
        if e.scanned < e.counted {
            about.push_str(&format!(" · {} of {} tools scanned", e.scanned, e.counted));
        }
        (format_bytes(e.bytes), format!("{about}\n{moved}"))
    };
    out.push(Metric {
        title: "Potential cleanup",
        value,
        detail,
        page: Page::SmartScan,
    });

    if state.prefs.visible(Page::Memory) {
        use rustclean_monitor::Pressure;
        let sample = state.monitor.as_ref().and_then(|m| m.latest());
        let (value, detail) = match sample {
            Some(s) => (
                match s.pressure {
                    Pressure::Normal => "Normal",
                    Pressure::Warning => "Getting full",
                    Pressure::Critical => "Under pressure",
                    Pressure::Unknown => UNAVAILABLE,
                }
                .into(),
                format!(
                    "{} of {} used by apps",
                    format_bytes(s.used_by_apps),
                    format_bytes(s.total)
                ),
            ),
            None => (UNAVAILABLE.into(), "No memory reading yet".into()),
        };
        out.push(Metric {
            title: "Memory pressure",
            value,
            detail,
            page: Page::Memory,
        });
    }

    if state.prefs.visible(Page::Security) {
        let (value, detail) = match state.security.counts() {
            Some(c) => (
                format!("{} to review", c.review),
                format!(
                    "{} notice{}",
                    c.notices,
                    if c.notices == 1 { "" } else { "s" }
                ),
            ),
            None => (NOT_SCANNED.into(), "Startup items and processes".into()),
        };
        out.push(Metric {
            title: "Security signals",
            value,
            detail,
            page: Page::Security,
        });
    }
    out
}

/// Returns a page to navigate to, if a link was clicked.
pub fn ui(ui: &mut Ui, state: &mut Loaded) -> Option<Page> {
    state.recent.refresh_if_stale(ui.ctx());
    let last = state
        .file_pages()
        .iter()
        .filter_map(|pg| pg.last_scan)
        .chain(state.docker.last_scan)
        .max();
    let subtitle = match last {
        Some(t) => format!(
            "Last scan {} · nothing is removed without your confirmation",
            widgets::time_ago(t)
        ),
        None => "Nothing is removed without your confirmation.".into(),
    };
    widgets::page_header(ui, Some("Overview"), "Dashboard", Some(&subtitle));

    let mut go = None;
    egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            go = hero(ui, state);
            ui.add_space(space::M);

            let metrics = metrics(state);
            let columns = grid_columns(ui.available_width()).min(metrics.len());
            widgets::card_grid_aligned(
                ui,
                "metric_cards",
                metrics.len(),
                columns,
                space::M,
                |ui, i, pad| {
                    let (clicked, response) = metric_card(ui, &metrics[i], pad);
                    if clicked {
                        go = Some(metrics[i].page);
                    }
                    response
                },
            );
            go = go.or(recent(ui, state));
        });
    go
}

fn hero(ui: &mut Ui, state: &mut Loaded) -> Option<Page> {
    let p = palette(ui);
    let stage = hero_state(state);
    let busy = state.any_busy();
    let mut go = None;
    let mut start = false;
    theme::card(ui)
        .stroke(egui::Stroke::new(1.5, p.accent))
        .inner_margin(egui::Margin::same(space::XL as i8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(icon::SPARKLE)
                        .size(size::TITLE)
                        .color(brand::ACCENT),
                );
                ui.label(
                    RichText::new(match stage {
                        Hero::Idle => "Smart Scan",
                        Hero::Running { .. } => "Smart Scan is running",
                        Hero::Completed { .. } => "Smart Scan results",
                    })
                    .size(size::TITLE)
                    .strong(),
                );
            });
            let text = match stage {
                Hero::Idle => {
                    "One read-only pass over your selected tools. It never removes anything."
                        .to_string()
                }
                Hero::Running { done, of } => {
                    format!("{done} of {of} cleanup tools have finished. Nothing is changed.")
                }
                Hero::Completed { done, of } => {
                    format!("{done} of {of} cleanup tools have results from this session.")
                }
            };
            ui.add(egui::Label::new(RichText::new(text).color(p.text2)).wrap());
            ui.add_space(space::S);
            ui.horizontal_wrapped(|ui| match stage {
                Hero::Idle => {
                    start = ui
                        .add_enabled(!busy, theme::primary_button(ui, "Run Smart Scan"))
                        .clicked();
                }
                Hero::Running { .. } => {
                    ui.spinner();
                    if ui.add(theme::primary_button(ui, "View progress")).clicked() {
                        go = Some(Page::SmartScan);
                    }
                }
                Hero::Completed { .. } => {
                    if ui.add(theme::primary_button(ui, "View results")).clicked() {
                        go = Some(Page::SmartScan);
                    }
                    start = ui
                        .add_enabled(!busy, egui::Button::new("Scan again"))
                        .clicked();
                }
            });
        });
    if start {
        state.quick_scan(ui.ctx());
    }
    go
}

/// Returns (link clicked, card response).
fn metric_card(ui: &mut Ui, m: &Metric, pad: f32) -> (bool, egui::Response) {
    let p = palette(ui);
    let mut clicked = false;
    let known = m.value != NOT_SCANNED && m.value != UNAVAILABLE;
    let response = theme::card(ui)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new(m.page.icon()).size(18.0).color(p.accent));
                ui.add(egui::Label::new(RichText::new(m.title).strong()).truncate());
            });
            ui.add(
                egui::Label::new(
                    RichText::new(&m.value)
                        .size(if known { 24.0 } else { size::HEADING })
                        .strong()
                        .color(if known { p.text } else { p.muted }),
                )
                .wrap(),
            );
            ui.add(egui::Label::new(RichText::new(&m.detail).small().color(p.muted)).wrap());
            // Extra height goes above the link, so links line up in a row.
            ui.add_space(pad);
            clicked = ui.link(format!("Open {} →", m.page.title())).clicked();
        })
        .response;
    (clicked, response)
}

fn recent(ui: &mut Ui, state: &Loaded) -> Option<Page> {
    let p = palette(ui);
    let events = if state.prefs.visible(Page::Security) {
        state.security.events()
    } else {
        &[]
    };
    let records = state.recent.records();
    let entries = activity::merge(records, events, &state.activity, ACTIVITY_LINES);
    let mut go = None;
    theme::card(ui).show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::section_header(ui, "Recent activity", None);
        if let Some(e) = records.and_then(|r| r.error.as_deref()) {
            widgets::error(ui, widgets::display_text(e));
        }
        if records.is_none() {
            widgets::loading_state(ui, "Reading the history…");
        } else if entries.is_empty() {
            ui.add(
                egui::Label::new(
                    RichText::new("No activity yet. Scans and cleanups appear here.")
                        .color(p.muted),
                )
                .wrap(),
            );
        }
        for entry in &entries {
            ui.add(egui::Label::new(&entry.text).wrap());
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(widgets::time_ago(entry.at))
                        .small()
                        .color(p.muted),
                );
                let link = RichText::new(format!("{} →", entry.page.title())).small();
                if ui.link(link).clicked() {
                    go = Some(entry.page);
                }
            });
        }
    });
    go
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::smart_scan::tests::{app, assert_no_cleanup_button, loaded, report, settle};
    use egui_kittest::kittest::Queryable;

    fn metric(list: &[Metric], title: &str) -> Metric {
        list.iter()
            .find(|m| m.title == title)
            .unwrap_or_else(|| panic!("no {title}"))
            .clone()
    }

    #[test]
    fn nothing_scanned_is_not_shown_as_zero() {
        let (_tmp, mut h) = app(&[], (1280.0, 860.0));
        let s = loaded(&mut h);
        assert_eq!(hero_state(s), Hero::Idle);
        let m = metrics(s);
        assert_eq!(m.len(), 4);
        assert_eq!(metric(&m, "Potential cleanup").value, NOT_SCANNED);
        assert_eq!(metric(&m, "Security signals").value, NOT_SCANNED);
        s.disk = None;
        s.monitor = None;
        let m = metrics(s);
        assert_eq!(metric(&m, "Storage used").value, UNAVAILABLE);
        assert_eq!(metric(&m, "Memory pressure").value, UNAVAILABLE);
        h.get_by_label("Run Smart Scan");
        h.get_by_label("Recent activity");
        assert_no_cleanup_button(&h);
    }

    #[test]
    fn partial_results_say_how_many_tools_were_scanned() {
        let (_tmp, mut h) = app(&["docker"], (1280.0, 860.0));
        let s = loaded(&mut h);
        s.developer.set_report_for_test(report(100));
        let m = metric(&metrics(s), "Potential cleanup");
        assert_eq!(m.value, format_bytes(110));
        assert!(m.detail.starts_with("Estimate"), "{}", m.detail);
        assert!(m.detail.contains("tools scanned"), "{}", m.detail);
        assert!(m.detail.contains("No files moved this session"));
        s.developer.moved_bytes = 5_000;
        let m = metric(&metrics(s), "Potential cleanup");
        assert_eq!(m.value, format_bytes(110), "moved bytes are not added");
        assert!(m.detail.contains("Actually moved this session: 5.0 KB"));
        assert!(matches!(hero_state(s), Hero::Completed { done: 1, .. }));
        settle(&mut h);
        h.get_by_label("View results");
        assert_no_cleanup_button(&h);
    }

    #[test]
    fn all_tools_done() {
        let (_tmp, mut h) = app(&["docker"], (1280.0, 860.0));
        let s = loaded(&mut h);
        for tool in [
            &mut s.junk,
            &mut s.app_caches,
            &mut s.browser,
            &mut s.developer,
            &mut s.large_files,
            &mut s.duplicates,
            &mut s.leftovers,
        ] {
            tool.set_report_for_test(report(100));
        }
        assert_eq!(hero_state(s), Hero::Completed { done: 7, of: 7 });
        let m = metric(&metrics(s), "Potential cleanup");
        // Junk, browser and developer only.
        assert_eq!(m.value, format_bytes(330));
        assert!(!m.detail.contains("tools scanned"));
    }

    #[test]
    fn a_running_scan_is_shown_as_running() {
        let (_tmp, mut h) = app(&["docker"], (1280.0, 860.0));
        let release = loaded(&mut h).junk.hold_scan_for_test();
        assert!(matches!(
            hero_state(loaded(&mut h)),
            Hero::Running { done: 0, .. }
        ));
        settle(&mut h);
        h.get_by_label("View progress");
        drop(release);
    }

    #[test]
    fn hidden_tools_have_no_card() {
        let (_tmp, mut h) = app(&["memory", "storage", "security"], (1280.0, 860.0));
        let titles: Vec<_> = metrics(loaded(&mut h)).iter().map(|m| m.title).collect();
        assert_eq!(titles, ["Potential cleanup"]);
        let (_tmp, mut h) = app(&["junk", "browser", "developer", "docker"], (1280.0, 860.0));
        let m = metric(&metrics(loaded(&mut h)), "Potential cleanup");
        assert_eq!(m.value, UNAVAILABLE);
    }

    #[test]
    fn links_open_their_pages() {
        let (_tmp, mut h) = app(&[], (1280.0, 860.0));
        h.get_by_label("Open Security Center →").click();
        settle(&mut h);
        assert!(h.state().page == Page::Security);
    }
}
