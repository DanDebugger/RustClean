//! Smart Scan: one read-only pass over every selected tool plus the security
//! check. Before it runs, the page says what will be inspected; while it
//! runs, which tools have finished; afterwards, what each one found.
//! Nothing is removed from here: each result opens the tool where the user
//! reviews and confirms.

use egui::{RichText, Ui};

use crate::app::Loaded;
use crate::navigation::Page;
use crate::scan_page::{ClassTallies, ScanPage, Tally};
use crate::theme::{self, palette, size, space};
use crate::widgets::{self, Tone, format_bytes};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModuleState {
    Running,
    Done,
    Unavailable,
    Failed,
    Cancelled,
    NotScanned,
}

impl ModuleState {
    fn label(self) -> &'static str {
        match self {
            Self::Running => "Running",
            Self::Done => "Done",
            Self::Unavailable => "Unavailable",
            Self::Failed => "Failed",
            Self::Cancelled => "Cancelled",
            Self::NotScanned => "Not scanned",
        }
    }

    fn tone(self) -> Tone {
        match self {
            Self::Running => Tone::Info,
            Self::Done => Tone::Safe,
            Self::Failed => Tone::Protected,
            Self::Cancelled => Tone::Review,
            Self::Unavailable | Self::NotScanned => Tone::Unknown,
        }
    }
}

/// One cleanup tool as Smart Scan and the Dashboard see it.
#[derive(Debug, Clone)]
pub struct Module {
    pub title: &'static str,
    pub page: Page,
    looks_at: &'static str,
    pub state: ModuleState,
    /// (files, bytes) looked at so far, while running.
    pub progress: Option<(u64, u64)>,
    /// From the last finished scan.
    pub found: Option<ClassTallies>,
    /// What is counted: "file" or "item".
    unit: &'static str,
}

impl Module {
    /// Counted in the headline estimate. The others look at the same files
    /// as these (or as each other), so adding them would count twice.
    pub fn counts_toward_estimate(&self) -> bool {
        matches!(
            self.page,
            Page::JunkCleaner | Page::BrowserCleaner | Page::DeveloperCleaner | Page::Docker
        )
    }

    fn amount(&self, n: usize) -> String {
        format!("{n} {}{}", self.unit, if n == 1 { "" } else { "s" })
    }
}

fn file_module(title: &'static str, page: Page, looks_at: &'static str, tool: &ScanPage) -> Module {
    let progress = tool.scan_progress();
    let found = tool.summary();
    let state = if progress.is_some() {
        ModuleState::Running
    } else if found.is_some() {
        ModuleState::Done
    } else if !tool.is_available() {
        ModuleState::Unavailable
    } else if tool.has_error() {
        ModuleState::Failed
    } else if tool.was_cancelled() {
        ModuleState::Cancelled
    } else {
        ModuleState::NotScanned
    };
    Module {
        title,
        page,
        looks_at,
        state,
        progress,
        found,
        unit: "file",
    }
}

/// One row for every detected browser, so a second browser is not a second
/// row and the figures add up.
fn browser_module(state: &Loaded) -> Module {
    let mut m = file_module(
        "Browser (Chrome)",
        Page::BrowserCleaner,
        "Chrome caches; bookmarks, passwords and history are protected",
        &state.browser,
    );
    if state.more_browsers.is_empty() {
        return m;
    }
    m.title = "Browsers";
    m.looks_at = "Browser caches; bookmarks, passwords and history are protected";
    for p in &state.more_browsers {
        let other = file_module("", Page::BrowserCleaner, "", p);
        m.progress = match (m.progress, other.progress) {
            (Some(a), Some(b)) => Some((a.0 + b.0, a.1 + b.1)),
            (a, b) => a.or(b),
        };
        m.found = match (m.found, other.found) {
            (Some(a), Some(b)) => Some(sum_tallies(a, b)),
            (a, b) => a.or(b),
        };
        // A scan still running or a failure beats a finished one.
        m.state = merge_state(m.state, other.state);
    }
    m
}

fn sum_tallies(a: ClassTallies, b: ClassTallies) -> ClassTallies {
    let add = |x: Tally, y: Tally| Tally {
        files: x.files + y.files,
        bytes: x.bytes + y.bytes,
    };
    ClassTallies {
        safe: add(a.safe, b.safe),
        review: add(a.review, b.review),
        unknown: add(a.unknown, b.unknown),
        protected: add(a.protected, b.protected),
    }
}

fn merge_state(a: ModuleState, b: ModuleState) -> ModuleState {
    use ModuleState::*;
    for s in [Running, Failed, Cancelled, NotScanned, Done] {
        if a == s || b == s {
            return s;
        }
    }
    a
}

fn docker_module(state: &Loaded) -> Module {
    let docker = &state.docker;
    let found = docker.summary();
    let status = if docker.is_scanning() {
        ModuleState::Running
    } else if found.is_some() {
        ModuleState::Done
    } else if !docker.has_engine() {
        ModuleState::Unavailable
    } else if docker.has_error() {
        ModuleState::Failed
    } else {
        ModuleState::NotScanned
    };
    Module {
        title: "Docker",
        page: Page::Docker,
        looks_at: "Images, stopped containers and build cache, through the local engine",
        state: status,
        progress: None,
        found,
        unit: "item",
    }
}

/// The cleanup tools the user has not hidden.
pub fn modules(state: &Loaded) -> Vec<Module> {
    let all = [
        file_module(
            "Junk",
            Page::JunkCleaner,
            "App and updater caches, logs, crash reports, installers",
            &state.junk,
        ),
        file_module(
            "App caches",
            Page::AppCaches,
            "Cache folders inside app data",
            &state.app_caches,
        ),
        browser_module(state),
        file_module(
            "Developer caches",
            Page::DeveloperCleaner,
            "npm, Cargo, Go, Gradle, Maven, Homebrew and more",
            &state.developer,
        ),
        docker_module(state),
        file_module(
            "Large files",
            Page::LargeFiles,
            "Big files in your personal folders",
            &state.large_files,
        ),
        file_module(
            "Duplicates",
            Page::DuplicateFinder,
            "Identical copies of the same file",
            &state.duplicates,
        ),
        file_module(
            "App leftovers",
            Page::AppCleaner,
            "Support files of apps that are no longer installed",
            &state.leftovers,
        ),
    ];
    all.into_iter()
        .filter(|m| state.prefs.visible(m.page))
        .collect()
}

/// What the headline figure adds up. An estimate: nothing has been removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Estimate {
    pub bytes: u64,
    pub safe: u64,
    /// Tools counted that have results.
    pub scanned: usize,
    /// Tools that would be counted if they all had results.
    pub counted: usize,
}

pub fn estimate(modules: &[Module]) -> Estimate {
    let counted = modules.iter().filter(|m| m.counts_toward_estimate());
    counted.fold(
        Estimate {
            bytes: 0,
            safe: 0,
            scanned: 0,
            counted: 0,
        },
        |mut e, m| {
            if let Some(found) = m.found {
                e.bytes += found.selectable().bytes;
                e.safe += found.safe.bytes;
                e.scanned += 1;
            }
            // An unavailable tool can never have results.
            e.counted += usize::from(m.state != ModuleState::Unavailable);
            e
        },
    )
}

/// Whether any part of a Smart Scan is still running.
pub fn is_scanning(state: &Loaded) -> bool {
    modules(state)
        .iter()
        .any(|m| m.state == ModuleState::Running)
        || state.security.is_checking()
        || state.storage.is_scanning_overview()
}

/// Whether this session has anything to show.
pub fn has_results(state: &Loaded, modules: &[Module]) -> bool {
    modules.iter().any(|m| m.found.is_some())
        || (state.prefs.visible(Page::Security) && state.security.counts().is_some())
}

/// Returns a page to open, if the user clicked one.
pub fn ui(ui: &mut Ui, state: &mut Loaded) -> Option<Page> {
    let modules = modules(state);
    let scanning = is_scanning(state);
    let results = has_results(state, &modules);

    let mut start = false;
    let busy = state.any_busy();
    widgets::header_with_action(
        ui,
        Some("Overview"),
        "Smart Scan",
        Some("One read-only pass over your selected tools. Nothing is removed."),
        |ui| {
            if scanning {
                widgets::loading_state(ui, "Scanning…");
            } else {
                let label = if results {
                    "Run Smart Scan again"
                } else {
                    "Run Smart Scan"
                };
                if ui
                    .add_enabled(!busy, theme::primary_button(ui, label))
                    .clicked()
                {
                    start = true;
                }
            }
        },
    );
    if start {
        state.quick_scan(ui.ctx());
    }

    let mut go = None;
    egui::ScrollArea::vertical()
        .id_salt("smart_scan_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            if scanning {
                progress(ui, state, &modules);
            } else if results {
                go = results_ui(ui, state, &modules);
            } else {
                before(ui, state, &modules);
            }
        });
    go
}

fn muted(ui: &mut Ui, text: impl Into<String>) {
    let p = palette(ui);
    ui.add(egui::Label::new(RichText::new(text.into()).color(p.muted)).wrap());
}

/// A title with its status, and a line under it.
fn line(ui: &mut Ui, title: &str, status: ModuleState, detail: &str) {
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new(title).strong());
        widgets::pill(ui, status.label(), status.tone());
    });
    muted(ui, detail);
    ui.add_space(space::XS);
}

fn before(ui: &mut Ui, state: &Loaded, modules: &[Module]) {
    widgets::banner(
        ui,
        "Smart Scan only reads. It never removes, moves or changes your files; you review and confirm any cleanup in the tool that found it.",
        Tone::Info,
    );
    theme::card(ui).show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::section_header(ui, "What will be inspected", None);
        for m in modules {
            if m.state == ModuleState::Unavailable {
                line(ui, m.title, m.state, "Not found on this computer.");
            } else {
                ui.label(RichText::new(m.title).strong());
                muted(ui, m.looks_at);
                ui.add_space(space::XS);
            }
        }
        if state.prefs.visible(Page::Security) {
            ui.label(RichText::new("Security check").strong());
            muted(ui, "Startup items and running processes");
            ui.add_space(space::XS);
        }
        if state.prefs.visible(Page::StorageAnalyzer) {
            ui.label(RichText::new("Storage overview").strong());
            muted(ui, "How much space each kind of file uses");
            ui.add_space(space::XS);
        }
        muted(ui, "Tools you hid in Settings are not scanned.");
    });
}

fn counted_so_far((files, bytes): (u64, u64)) -> String {
    format!("{files} files looked at · {}", format_bytes(bytes))
}

/// Which tools are running, done or unavailable. Counts only: how much is
/// left to look at is not known, so there are no percentages.
fn progress(ui: &mut Ui, state: &Loaded, modules: &[Module]) {
    let security = state.prefs.visible(Page::Security);
    let storage = state.prefs.visible(Page::StorageAnalyzer);
    // Above the list, so it is on screen without scrolling.
    let files_running =
        state.storage.is_scanning_overview() || modules.iter().any(|m| m.progress.is_some());
    if ui
        .add_enabled(files_running, egui::Button::new("Cancel file scans"))
        .clicked()
    {
        for tool in state.file_pages() {
            tool.cancel_scan();
        }
        state.storage.cancel_overview();
    }
    let mut keep_running = Vec::new();
    if modules
        .iter()
        .any(|m| m.page == Page::Docker && m.state == ModuleState::Running)
    {
        keep_running.push("the Docker scan");
    }
    if security && state.security.is_checking() {
        keep_running.push("the security check");
    }
    let mut note = "Cancelling stops the file scans; earlier results are kept.".to_string();
    if !keep_running.is_empty() {
        note.push_str(&format!(
            " It does not stop {}, which will finish on {}.",
            keep_running.join(" or "),
            if keep_running.len() == 1 {
                "its own"
            } else {
                "their own"
            }
        ));
    }
    muted(ui, note);
    ui.add_space(space::S);

    theme::card(ui).show(ui, |ui| {
        ui.set_width(ui.available_width());
        for m in modules {
            let detail = match (m.state, m.progress, m.found) {
                (ModuleState::Running, Some(p), _) => counted_so_far(p),
                (ModuleState::Running, None, _) => "Asking the Docker engine".into(),
                (ModuleState::Done, _, Some(f)) => format!(
                    "{} · {}",
                    m.amount(f.total().files),
                    format_bytes(f.total().bytes)
                ),
                (ModuleState::Unavailable, ..) => "Not found on this computer.".into(),
                _ => "No results".into(),
            };
            line(ui, m.title, m.state, &detail);
        }
        if security {
            let (status, detail) = if state.security.is_checking() {
                (
                    ModuleState::Running,
                    "Reading startup items and processes".to_string(),
                )
            } else {
                match state.security.audit_sizes() {
                    Some((items, processes, _)) => (
                        ModuleState::Done,
                        format!("{items} startup items · {processes} processes"),
                    ),
                    None => (ModuleState::NotScanned, "No results".into()),
                }
            };
            line(ui, "Security check", status, &detail);
        }
        if storage {
            let (status, detail) = match state.storage.overview_progress() {
                Some(p) => (ModuleState::Running, counted_so_far(p)),
                None if state.storage.has_overview() => (ModuleState::Done, "Ready".into()),
                None => (ModuleState::NotScanned, "No results".into()),
            };
            line(ui, "Storage overview", status, &detail);
        }
    });
}

fn results_ui(ui: &mut Ui, state: &Loaded, modules: &[Module]) -> Option<Page> {
    let p = palette(ui);
    let mut go = None;
    let security = state.prefs.visible(Page::Security);
    let columns = if security && ui.available_width() >= 640.0 {
        2
    } else {
        1
    };
    let total = estimate(modules);
    widgets::card_grid(ui, 1 + usize::from(security), columns, space::M, |ui, i| {
        theme::card(ui).show(ui, |ui| {
            ui.set_width(ui.available_width());
            if i == 0 {
                muted(ui, "Potential cleanup (estimate)");
                ui.label(
                    RichText::new(if total.scanned > 0 {
                        format_bytes(total.bytes)
                    } else {
                        "Not scanned this session".into()
                    })
                    .size(size::TITLE)
                    .strong(),
                );
                if total.scanned > 0 {
                    ui.label(
                        RichText::new(format!("{} marked Safe", format_bytes(total.safe)))
                            .color(p.safe.0),
                    );
                }
                muted(
                    ui,
                    "Junk, browser, developer and Docker only; the other tools can list the same files, so they are not added.",
                );
            } else {
                go = go.or(security_overview(ui, state));
            }
        });
    });

    let missing: Vec<&str> = modules
        .iter()
        .filter(|m| m.found.is_none())
        .map(|m| m.title)
        .collect();
    if !missing.is_empty() {
        widgets::banner(
            ui,
            &format!("No results from: {}.", missing.join(", ")),
            Tone::Info,
        );
    }

    widgets::section_header(ui, "Cleanup by tool", None);
    for m in modules {
        theme::card(ui).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(m.title).strong().size(size::HEADING));
                widgets::pill(ui, m.state.label(), m.state.tone());
            });
            match m.found {
                Some(found) => {
                    let figures = [
                        ("Safe", found.safe),
                        ("Review", found.review),
                        ("Protected", found.protected),
                        ("Unknown", found.unknown),
                    ];
                    let columns = if ui.available_width() >= 520.0 { 4 } else { 2 };
                    widgets::card_grid(ui, figures.len(), columns, space::S, |ui, i| {
                        let (label, t) = figures[i];
                        ui.vertical(|ui| {
                            ui.label(RichText::new(label).small().color(p.muted));
                            ui.label(RichText::new(m.amount(t.files)).strong());
                            ui.label(RichText::new(format_bytes(t.bytes)).small().color(p.muted));
                        });
                    });
                }
                None => muted(
                    ui,
                    match m.state {
                        ModuleState::Unavailable => "Not found on this computer.",
                        ModuleState::Failed => "The scan failed. Open the tool for details.",
                        ModuleState::Cancelled => "The scan was cancelled.",
                        _ => "Not scanned this session.",
                    },
                ),
            }
            if ui
                .add_enabled(
                    m.state != ModuleState::Unavailable,
                    egui::Button::new(format!("Open {} →", m.title)),
                )
                .clicked()
            {
                go = Some(m.page);
            }
        });
        ui.add_space(space::XS);
    }
    go
}

fn security_overview(ui: &mut Ui, state: &Loaded) -> Option<Page> {
    muted(ui, "Security overview");
    match state.security.counts() {
        Some(c) => {
            ui.label(
                RichText::new(format!("{} to review", c.review))
                    .size(size::TITLE)
                    .strong(),
            );
            ui.horizontal_wrapped(|ui| {
                widgets::pill(
                    ui,
                    format!(
                        "{} notice{}",
                        c.notices,
                        if c.notices == 1 { "" } else { "s" }
                    ),
                    Tone::Info,
                );
                match state.security.changes() {
                    Some((new, changed)) => {
                        widgets::pill(ui, format!("{new} new startup items"), Tone::Unknown);
                        widgets::pill(ui, format!("{changed} changed"), Tone::Unknown);
                    }
                    None => {
                        widgets::pill(ui, "Changes unavailable", Tone::Unknown);
                    }
                }
            });
        }
        None => {
            ui.label(
                RichText::new("Not scanned this session")
                    .size(size::SECTION)
                    .strong(),
            );
        }
    }
    ui.button("Open Security Center →")
        .clicked()
        .then_some(Page::Security)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn browser_rows_add_up_into_one_row() {
        let mut a = ClassTallies::default();
        a.safe.add(10);
        a.review.add(5);
        let mut b = ClassTallies::default();
        b.review.add(7);
        let sum = sum_tallies(a, b);
        assert_eq!((sum.safe.files, sum.safe.bytes), (1, 10));
        assert_eq!((sum.review.files, sum.review.bytes), (2, 12));
        // A browser still scanning keeps the row "Running".
        assert_eq!(
            merge_state(ModuleState::Done, ModuleState::Running),
            ModuleState::Running
        );
        assert_eq!(
            merge_state(ModuleState::Done, ModuleState::Done),
            ModuleState::Done
        );
    }
    use crate::app::RustCleanApp;
    use crate::prefs::{self, MotionPref, Preferences};
    use egui_kittest::Harness;
    use egui_kittest::kittest::{NodeT, Queryable};
    use rustclean_core::{Candidate, SafetyClass, ScanReport};
    use rustclean_safety::FileFingerprint;
    use std::path::PathBuf;

    /// The app over an empty temporary home. No scan is ever started: results
    /// are handed to the pages.
    pub(crate) fn app(
        hidden: &[&'static str],
        (width, height): (f32, f32),
    ) -> (tempfile::TempDir, Harness<'static, RustCleanApp>) {
        let tmp = tempfile::tempdir().unwrap();
        let home = rustclean_safety::platform::canonicalize(tmp.path()).unwrap();
        let mut preferences = Preferences::everything();
        preferences.motion = MotionPref::Off;
        for id in hidden {
            preferences.toggle(id);
        }
        prefs::save(&home, &preferences).unwrap();
        let mut h = Harness::builder()
            .with_size([width, height])
            .build_eframe(move |cc| RustCleanApp::with_home(cc, Some(home.clone())));
        settle(&mut h);
        (tmp, h)
    }

    pub(crate) fn settle(h: &mut Harness<'_, RustCleanApp>) {
        for _ in 0..6 {
            h.step();
        }
    }

    pub(crate) fn loaded<'a>(h: &'a mut Harness<'_, RustCleanApp>) -> &'a mut Loaded {
        h.state_mut().state.as_mut().unwrap()
    }

    /// One Safe file of `safe` bytes, one Review and one Protected.
    pub(crate) fn report(safe: u64) -> ScanReport {
        let file = |name: &str, class, bytes| Candidate {
            path: PathBuf::from(format!("/h/c/{name}")),
            size: bytes,
            disk_usage: bytes,
            category: "Caches".into(),
            context: None,
            class,
            reason: None,
            fingerprint: FileFingerprint {
                size: bytes,
                modified: None,
                inode: 0,
                device: 0,
            },
            target_root: PathBuf::from("/h/c"),
        };
        ScanReport {
            candidates: vec![
                file("a", SafetyClass::Safe, safe),
                file("b", SafetyClass::Review, 10),
                file("c", SafetyClass::Protected, 7),
            ],
            ..Default::default()
        }
    }

    /// No button anywhere on screen starts or confirms a removal.
    pub(crate) fn assert_no_cleanup_button(h: &Harness<'_, RustCleanApp>) {
        for node in h.query_all_by_role(egui::accesskit::Role::Button) {
            let label = node.accesskit_node().label().unwrap_or_default();
            let text = label.trim_start_matches(|c: char| !c.is_ascii_alphanumeric());
            assert!(
                !(text.starts_with("Clean ")
                    || text.starts_with("Move ")
                    || text.starts_with("Quarantine ") && !text.starts_with("Quarantine page")
                    || text.starts_with("Delete")),
                "{label}"
            );
        }
    }

    fn state_of(h: &mut Harness<'_, RustCleanApp>, page: Page) -> Option<ModuleState> {
        modules(loaded(h))
            .into_iter()
            .find(|m| m.page == page)
            .map(|m| m.state)
    }

    fn open(h: &mut Harness<'_, RustCleanApp>) {
        h.state_mut().page = Page::SmartScan;
        settle(h);
    }

    #[test]
    fn before_a_scan_it_says_what_will_be_inspected() {
        let (_tmp, mut h) = app(&[], (1280.0, 860.0));
        open(&mut h);
        h.get_by_label("What will be inspected");
        h.get_by_label_contains("Smart Scan only reads");
        h.get_by_label("Run Smart Scan");
        assert_eq!(estimate(&modules(loaded(&mut h))).scanned, 0);
        assert_no_cleanup_button(&h);
    }

    #[test]
    fn a_tool_with_nowhere_to_look_is_unavailable() {
        let (_tmp, mut h) = app(&["docker"], (1280.0, 860.0));
        // The temporary home has no personal folders to search.
        assert!(!loaded(&mut h).large_files.is_available());
        assert_eq!(
            state_of(&mut h, Page::LargeFiles),
            Some(ModuleState::Unavailable)
        );
        open(&mut h);
        assert!(
            h.query_all_by_label("Not found on this computer.")
                .next()
                .is_some()
        );
        // After other results it is listed, with its link disabled.
        loaded(&mut h).junk.set_report_for_test(report(1));
        settle(&mut h);
        assert!(
            h.get_by_label("Open Large files →")
                .accesskit_node()
                .is_disabled()
        );
    }

    #[test]
    fn partial_results_name_the_tools_without_any() {
        let (_tmp, mut h) = app(&["docker"], (1280.0, 860.0));
        loaded(&mut h).junk.set_report_for_test(report(100));
        open(&mut h);
        let e = estimate(&modules(loaded(&mut h)));
        assert_eq!((e.bytes, e.safe, e.scanned), (110, 100, 1));
        h.get_by_label_contains("No results from:");
        h.get_by_label("Open Junk →");
        assert_no_cleanup_button(&h);
    }

    #[test]
    fn the_estimate_leaves_out_tools_that_could_count_files_twice() {
        let (_tmp, mut h) = app(&[], (1280.0, 860.0));
        let s = loaded(&mut h);
        s.junk.set_report_for_test(report(100));
        s.browser.set_report_for_test(report(200));
        s.developer.set_report_for_test(report(300));
        for tool in [
            &mut s.app_caches,
            &mut s.large_files,
            &mut s.duplicates,
            &mut s.leftovers,
        ] {
            tool.set_report_for_test(report(1_000_000));
        }
        s.docker
            .set_report_for_test(rustclean_containers::DockerReport {
                endpoint: rustclean_containers::Endpoint {
                    name: "fixture".into(),
                    socket: PathBuf::from("/nowhere.sock"),
                },
                server_version: None,
                items: Vec::new(),
                totals: Default::default(),
            });
        let all = modules(s);
        assert!(all.iter().all(|m| m.state == ModuleState::Done));
        let e = estimate(&all);
        assert_eq!((e.bytes, e.safe, e.scanned), (630, 600, 4));
        open(&mut h);
        h.get_by_label("Cleanup by tool");
        h.get_by_label("Open App leftovers →");
        assert!(h.query_by_label_contains("No results from:").is_none());
        assert_no_cleanup_button(&h);
    }

    #[test]
    fn hidden_tools_are_left_out() {
        let (_tmp, mut h) = app(&["junk", "security"], (1280.0, 860.0));
        let s = loaded(&mut h);
        // Results from earlier must not be counted once the tool is hidden.
        s.junk.set_report_for_test(report(100));
        s.developer.set_report_for_test(report(300));
        let all = modules(s);
        assert!(
            all.iter()
                .all(|m| m.page != Page::JunkCleaner && m.page != Page::AppCaches)
        );
        assert_eq!(estimate(&all).bytes, 310);
        open(&mut h);
        assert!(h.query_by_label("Security overview").is_none());
        assert!(h.query_by_label("Open Junk →").is_none());
    }

    #[test]
    fn a_running_scan_shows_status_and_can_cancel_the_file_scans() {
        let (_tmp, mut h) = app(&[], (1280.0, 860.0));
        let release = loaded(&mut h).junk.hold_scan_for_test();
        open(&mut h);
        assert_eq!(
            state_of(&mut h, Page::JunkCleaner),
            Some(ModuleState::Running)
        );
        h.get_by_label_contains("0 files looked at");
        assert!(h.query_by_label_contains("%").is_none());
        h.get_by_label("Cancel file scans").click();
        settle(&mut h);
        drop(release);
        while loaded(&mut h).junk.is_busy() {
            h.step();
        }
        assert_eq!(
            state_of(&mut h, Page::JunkCleaner),
            Some(ModuleState::Cancelled)
        );
    }
}
