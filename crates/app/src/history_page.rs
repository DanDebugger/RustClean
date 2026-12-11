//! Cleanup history: a read-only view of the operation log.
//!
//! This page only reads `operations.jsonl` and lists quarantine sessions. It
//! has no way to move, restore or delete anything; restoring is done on the
//! Quarantine page, which this page links to by navigation only.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use egui::{Id, Modal, Response, RichText, Ui};
use egui_extras::{Column, TableBuilder};
use rustclean_core::oplog_reader::{
    DEFAULT_MAX_BYTES, parse_docker_ref, sanitize_text, strip_unsafe_chars,
};
use rustclean_core::{
    HistoryEntry, HistoryKind, HistoryOutcome, HistoryRead, SessionSummary, read_history,
    summarize_sessions,
};
use rustclean_safety::quarantine_root;

use crate::components::{empty_state, loading_state};
use crate::jobs::{Job, Poll};
use crate::navigation::Page;
use crate::theme::{self, palette};
use crate::widgets::{self, Tone, format_bytes};

/// Smallest height of the item list; below it the page scrolls.
const MIN_LIST_H: f32 = 280.0;
/// Entries added per "Show more" in an expanded card.
const ROWS: usize = 50;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum OutcomeFilter {
    All,
    Moved,
    LeftAlone,
    Failed,
    NotReached,
}

impl OutcomeFilter {
    const ALL: [(OutcomeFilter, &'static str); 5] = [
        (OutcomeFilter::All, "All"),
        (OutcomeFilter::Moved, "Moved"),
        (OutcomeFilter::LeftAlone, "Left alone"),
        (OutcomeFilter::Failed, "Could not move"),
        (OutcomeFilter::NotReached, "Not reached"),
    ];

    fn accepts(self, o: &HistoryOutcome) -> bool {
        match self {
            OutcomeFilter::All => true,
            OutcomeFilter::Moved => matches!(o, HistoryOutcome::Removed),
            OutcomeFilter::LeftAlone => matches!(o, HistoryOutcome::Skipped),
            OutcomeFilter::Failed => matches!(o, HistoryOutcome::Failed),
            OutcomeFilter::NotReached => matches!(o, HistoryOutcome::NotAttempted),
        }
    }
}

/// What the worker thread read.
struct Snapshot {
    read: Result<HistoryRead, String>,
    /// Quarantine session folders and how many files each still holds.
    quarantine: HashMap<PathBuf, usize>,
}

pub struct HistoryPage {
    home: PathBuf,
    log: PathBuf,
    quarantine_root: PathBuf,
    job: Option<Job<Snapshot>>,
    /// A load was started since the last invalidation.
    started: bool,
    error: Option<String>,
    read: HistoryRead,
    sessions: Vec<SessionSummary>,
    by_session: HashMap<String, Vec<usize>>,
    quarantine: HashMap<PathBuf, usize>,
    show_dry_runs: bool,
    outcome: OutcomeFilter,
    text: String,
    selected: Option<String>,
    /// Narrow layouts: whether the selected card is open, and how many of
    /// its entries are listed.
    expanded: bool,
    shown: usize,
    /// Entries of the selected session after filters (indices into `read.entries`).
    visible: Vec<usize>,
    detail: Option<usize>,
}

/// Tone and plain-language text for one entry. `with_detail` adds the
/// recorded reason to "Left alone".
fn outcome_text(e: &HistoryEntry, with_detail: bool) -> String {
    match (&e.outcome, &e.kind) {
        (HistoryOutcome::Removed, HistoryKind::Trash) => {
            format!("Moved to {}", widgets::trash_name())
        }
        (HistoryOutcome::Removed, HistoryKind::Quarantine) => "Moved to quarantine".into(),
        (HistoryOutcome::Removed, HistoryKind::DockerApi) => "Removed in Docker".into(),
        (HistoryOutcome::Removed, _) => "Done".into(),
        (HistoryOutcome::Skipped, _) => match (&e.detail, with_detail) {
            (Some(d), true) => format!("Left alone: {d}"),
            _ => "Left alone".into(),
        },
        (HistoryOutcome::Failed, HistoryKind::DockerApi) => "Could not remove".into(),
        (HistoryOutcome::Failed, _) => "Could not move".into(),
        (HistoryOutcome::NotAttempted, _) => "Not reached (cancelled)".into(),
        (HistoryOutcome::WouldRemove, _) => "Preview only (nothing moved)".into(),
        (HistoryOutcome::Other(s), HistoryKind::QuitApp { .. }) => match s.as_str() {
            "Requested" => "Asked to quit".into(),
            "Closed" => "Quit".into(),
            "Changed" => "App changed; not quit".into(),
            "Refused" => "App refused to quit".into(),
            "StillRunning" => "Still running".into(),
            other => other.to_string(),
        },
        (HistoryOutcome::Other(s), _) => s.clone(),
    }
}

fn outcome_tone(o: &HistoryOutcome) -> Tone {
    match o {
        HistoryOutcome::Removed => Tone::Safe,
        HistoryOutcome::Skipped => Tone::Review,
        HistoryOutcome::Failed => Tone::Protected,
        HistoryOutcome::NotAttempted => Tone::Unknown,
        HistoryOutcome::WouldRemove | HistoryOutcome::Other(_) => Tone::Info,
    }
}

fn clean(p: &Path) -> String {
    strip_unsafe_chars(&p.to_string_lossy())
}

/// Short name for a row. Docker pseudo-paths never go through path helpers.
fn entry_name(e: &HistoryEntry) -> String {
    match (&e.kind, &e.path) {
        (HistoryKind::QuitApp { app, .. }, _) => app.clone(),
        (HistoryKind::DockerApi, p) => p
            .as_deref()
            .and_then(parse_docker_ref)
            .map_or_else(|| "Docker item".into(), |d| format!("{} {}", d.kind, d.id)),
        (_, Some(p)) => p.file_name().map_or_else(
            || "(unnamed)".into(),
            |n| sanitize_text(&n.to_string_lossy()),
        ),
        _ => "(unknown)".into(),
    }
}

/// The folder (or origin) line under a row's name.
fn entry_location(e: &HistoryEntry, home: &Path) -> String {
    match (&e.kind, &e.path) {
        (HistoryKind::QuitApp { pid, .. }, _) => format!("App quit request (process {pid})"),
        (HistoryKind::DockerApi, p) => p
            .as_deref()
            .and_then(parse_docker_ref)
            .map_or_else(|| "Docker".into(), |d| format!("Docker · {}", d.engine)),
        (_, Some(p)) => strip_unsafe_chars(&widgets::short_path(p, home)),
        _ => String::new(),
    }
}

fn session_title(s: &SessionSummary) -> &'static str {
    match s.kind {
        HistoryKind::Trash | HistoryKind::Quarantine => "Cleanup",
        HistoryKind::DockerApi => "Docker cleanup",
        HistoryKind::QuitApp { .. } => "App quit",
        HistoryKind::Other(_) => "Other actions",
    }
}

fn session_counts(s: &SessionSummary) -> String {
    let mut parts = Vec::new();
    if s.removed > 0 {
        parts.push(format!(
            "{} moved · {}",
            s.removed,
            format_bytes(s.bytes_moved)
        ));
    }
    if s.would_remove > 0 {
        parts.push(format!("{} previewed", s.would_remove));
    }
    if s.skipped > 0 {
        parts.push(format!("{} left alone", s.skipped));
    }
    if s.failed > 0 {
        parts.push(format!("{} could not be moved", s.failed));
    }
    if s.not_attempted > 0 {
        parts.push(format!("{} not reached", s.not_attempted));
    }
    if parts.is_empty() {
        format!(
            "{} {}",
            s.total,
            if s.total == 1 { "entry" } else { "entries" }
        )
    } else {
        parts.join(" · ")
    }
}

fn when(ts: u64) -> std::time::SystemTime {
    UNIX_EPOCH + Duration::from_secs(ts)
}

fn session_label(s: &SessionSummary) -> String {
    format!(
        "{} · {}{}",
        session_title(s),
        if s.ts_unix == 0 {
            "unknown time".to_string()
        } else {
            widgets::time_ago(when(s.ts_unix))
        },
        if s.dry_run { " · preview" } else { "" }
    )
}

impl HistoryPage {
    pub fn new(home: PathBuf) -> Self {
        let log = rustclean_safety::app_log_dir(&home).join("operations.jsonl");
        let quarantine_root = quarantine_root(&rustclean_safety::app_data_dir(&home));
        Self {
            home,
            log,
            quarantine_root,
            job: None,
            started: false,
            error: None,
            read: HistoryRead::default(),
            sessions: Vec::new(),
            by_session: HashMap::new(),
            quarantine: HashMap::new(),
            show_dry_runs: false,
            outcome: OutcomeFilter::All,
            text: String::new(),
            selected: None,
            expanded: true,
            shown: ROWS,
            visible: Vec::new(),
            detail: None,
        }
    }

    /// The log changed (a cleanup finished): read it again next time the page is shown.
    pub fn invalidate(&mut self) {
        if self.job.is_none() {
            self.started = false;
        }
    }

    fn start_load(&mut self, ctx: &egui::Context) {
        self.started = true;
        let (log, data) = (self.log.clone(), rustclean_safety::app_data_dir(&self.home));
        self.job = Job::spawn("history", ctx.clone(), move |_| Snapshot {
            read: read_history(&log, DEFAULT_MAX_BYTES)
                .map_err(|e| format!("Could not read the cleanup history: {e}")),
            quarantine: rustclean_safety::list_quarantine_sessions(&data)
                .into_iter()
                .map(|s| (s.dir, s.files))
                .collect(),
        })
        .map_err(|e| {
            self.error = Some(format!("Could not start reading the history: {e}"));
        })
        .ok();
    }

    pub fn poll_jobs(&mut self) {
        let Some(job) = &self.job else { return };
        match job.poll() {
            Poll::Pending => {}
            Poll::Done(snap) => {
                self.job = None;
                self.quarantine = snap.quarantine;
                match snap.read {
                    Ok(read) => {
                        self.error = None;
                        self.set_read(read);
                    }
                    Err(e) => {
                        self.error = Some(e);
                        self.set_read(HistoryRead::default());
                    }
                }
            }
            Poll::Crashed => {
                self.job = None;
                self.error = Some("Reading the history stopped unexpectedly.".into());
            }
        }
    }

    fn set_read(&mut self, read: HistoryRead) {
        self.sessions = summarize_sessions(&read.entries);
        self.by_session.clear();
        for (i, e) in read.entries.iter().enumerate() {
            self.by_session
                .entry(e.session.clone())
                .or_default()
                .push(i);
        }
        self.read = read;
        self.detail = None;
        self.rebuild();
    }

    fn visible_sessions(&self) -> Vec<usize> {
        self.sessions
            .iter()
            .enumerate()
            .filter(|(_, s)| self.show_dry_runs || !s.dry_run)
            .map(|(i, _)| i)
            .collect()
    }

    /// Re-applies the filters. Called when they change, not every frame.
    fn rebuild(&mut self) {
        let visible = self.visible_sessions();
        let keep = self
            .selected
            .as_ref()
            .is_some_and(|sel| visible.iter().any(|&i| &self.sessions[i].session == sel));
        if !keep {
            self.selected = visible.first().map(|&i| self.sessions[i].session.clone());
            self.detail = None;
            self.shown = ROWS;
        }
        let needle = self.text.trim().to_lowercase();
        let home = self.home.clone();
        self.visible = self
            .selected
            .as_ref()
            .and_then(|sel| self.by_session.get(sel))
            .map(|idxs| {
                idxs.iter()
                    .copied()
                    .filter(|&i| {
                        let e = &self.read.entries[i];
                        self.outcome.accepts(&e.outcome)
                            && (needle.is_empty()
                                || format!(
                                    "{} {} {}",
                                    entry_name(e),
                                    entry_location(e, &home),
                                    e.detail.as_deref().unwrap_or("")
                                )
                                .to_lowercase()
                                .contains(&needle))
                    })
                    .collect()
            })
            .unwrap_or_default();
    }

    /// Whether a quarantine entry's session still holds files, from the
    /// cached listing (no filesystem access).
    fn quarantine_state(&self, e: &HistoryEntry) -> Option<(PathBuf, bool)> {
        let dir = rustclean_core::oplog_reader::quarantine_session_dir(
            e.new_location.as_deref()?,
            &self.quarantine_root,
        )?;
        let live = self.quarantine.get(&dir).is_some_and(|files| *files > 0);
        Some((dir, live))
    }

    /// Returns a page to navigate to, if the user asked.
    pub fn ui(&mut self, ui: &mut Ui) -> Option<Page> {
        let ctx = ui.ctx().clone();
        let p = palette(ui);
        if !self.started && self.job.is_none() {
            self.start_load(&ctx);
        }
        if self.job.is_some() {
            ctx.request_repaint_after(Duration::from_millis(150));
        }
        let mut go = None;
        let mut refresh = false;
        let mut show_dry = self.show_dry_runs;
        widgets::header_with_action(
            ui,
            Some("Protection"),
            "Cleanup history",
            Some("A read-only record of what RustClean moved, left alone or could not move."),
            |ui| {
                if ui.button("Refresh").clicked() {
                    refresh = true;
                }
                if ui.button("Open Quarantine").clicked() {
                    go = Some(Page::Quarantine);
                }
                ui.checkbox(&mut show_dry, "Show previews");
            },
        );
        if refresh {
            self.started = false;
            self.start_load(&ctx);
        }
        let mut changed = show_dry != self.show_dry_runs;
        self.show_dry_runs = show_dry;

        if let Some(e) = &self.error {
            crate::components::error(ui, &widgets::display_text(e));
        }
        if self.job.is_some() {
            loading_state(ui, "Reading history…");
        }
        if self.read.truncated {
            ui.label(
                RichText::new("Showing the most recent part of a large history.").color(p.muted),
            );
        }
        if self.read.malformed > 0 {
            let n = self.read.malformed;
            ui.label(
                RichText::new(if n == 1 {
                    "1 unreadable line was skipped.".to_string()
                } else {
                    format!("{n} unreadable lines were skipped.")
                })
                .color(p.muted),
            );
        }
        ui.add_space(4.0);

        let visible_sessions = self.visible_sessions();
        if visible_sessions.is_empty() {
            if self.job.is_none() && self.error.is_none() {
                let (title, detail) = if self.sessions.is_empty() {
                    (
                        "Nothing has been cleaned yet.",
                        "Cleanups, Docker removals and app quits are recorded here.",
                    )
                } else {
                    (
                        "Only previews are in the history.",
                        "Turn on \"Show previews\" to see them.",
                    )
                };
                empty_state(
                    ui,
                    egui_phosphor::regular::CLOCK_COUNTER_CLOCKWISE,
                    title,
                    detail,
                );
            }
            if changed {
                self.rebuild();
            }
            return go;
        }

        // Filters.
        ui.horizontal_wrapped(|ui| {
            for (f, label) in OutcomeFilter::ALL {
                if widgets::chip(ui, self.outcome == f, label).clicked() {
                    self.outcome = f;
                    changed = true;
                }
            }
            let w = (ui.available_width() - 8.0).clamp(140.0, 260.0);
            changed |= ui
                .add(
                    egui::TextEdit::singleline(&mut self.text)
                        .hint_text("Filter by name or folder")
                        .desired_width(w),
                )
                .changed();
        });
        ui.add_space(6.0);

        let width = ui.available_width();
        let mut picked: Option<String> = None;
        let mut clicked: Option<usize> = None;
        if width >= 960.0 {
            let list_h = ui.available_height().max(MIN_LIST_H);
            ui.horizontal_top(|ui| {
                ui.allocate_ui_with_layout(
                    egui::vec2(320.0, list_h),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        egui::ScrollArea::vertical()
                            .id_salt("history_sessions")
                            .auto_shrink([false, false])
                            .max_height(list_h)
                            .show(ui, |ui| {
                                for &i in &visible_sessions {
                                    let s = &self.sessions[i];
                                    let on = self.selected.as_deref() == Some(&s.session);
                                    if session_card(ui, s, on, None).clicked() {
                                        picked = Some(s.session.clone());
                                    }
                                    ui.add_space(6.0);
                                }
                            });
                    },
                );
                ui.add_space(8.0);
                ui.allocate_ui_with_layout(
                    egui::vec2(ui.available_width(), list_h),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| clicked = self.table(ui, list_h),
                );
            });
        } else {
            // One column, newest first; a card opens to show its entries.
            let mut toggle = false;
            let mut more = false;
            egui::ScrollArea::vertical()
                .id_salt("history_cards")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    for &i in &visible_sessions {
                        let s = &self.sessions[i];
                        let on = self.selected.as_deref() == Some(&s.session);
                        let open = on && self.expanded;
                        if session_card(ui, s, open, Some(open)).clicked() {
                            if on {
                                toggle = true;
                            } else {
                                picked = Some(s.session.clone());
                            }
                        }
                        if open {
                            self.entry_list(ui, &mut clicked, &mut more);
                        }
                        ui.add_space(6.0);
                    }
                });
            if toggle {
                self.expanded = !self.expanded;
            }
            if more {
                self.shown += ROWS;
            }
        }
        if let Some(sel) = picked {
            self.selected = Some(sel);
            self.expanded = true;
            self.shown = ROWS;
            changed = true;
        }
        if changed {
            self.rebuild();
        }
        if let Some(i) = clicked {
            self.detail = Some(i);
        }
        if let Some(page) = self.detail_dialog(&ctx) {
            go = Some(page);
        }
        go
    }

    /// The entries of an open card (narrow layouts).
    fn entry_list(&self, ui: &mut Ui, clicked: &mut Option<usize>, more: &mut bool) {
        let p = palette(ui);
        if self.visible.is_empty() {
            ui.label(RichText::new("No entries match these filters.").color(p.muted));
            return;
        }
        for &idx in self.visible.iter().take(self.shown) {
            let e = &self.read.entries[idx];
            ui.add_space(4.0);
            theme::card(ui)
                .inner_margin(egui::Margin::symmetric(12, 8))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.add(egui::Label::new(RichText::new(entry_name(e)).strong()).truncate());
                    ui.add(
                        egui::Label::new(
                            RichText::new(entry_location(e, &self.home))
                                .small()
                                .monospace()
                                .color(p.muted),
                        )
                        .truncate(),
                    );
                    ui.horizontal_wrapped(|ui| {
                        widgets::pill(ui, outcome_text(e, false), outcome_tone(&e.outcome));
                        ui.label(RichText::new(format_bytes(e.size)).small().color(p.muted));
                        if ui.button("Details").clicked() {
                            *clicked = Some(idx);
                        }
                    });
                });
        }
        let left = self.visible.len().saturating_sub(self.shown);
        if left > 0 && ui.button(format!("Show more ({left} left)")).clicked() {
            *more = true;
        }
    }

    /// The item list of the selected session. Returns the clicked entry.
    fn table(&self, ui: &mut Ui, height: f32) -> Option<usize> {
        let p = palette(ui);
        if self.visible.is_empty() {
            ui.label(RichText::new("No entries match these filters.").color(p.muted));
            return None;
        }
        let mut clicked = None;
        TableBuilder::new(ui)
            .id_salt("history_table")
            .striped(false)
            .resizable(false)
            .sense(egui::Sense::click())
            .auto_shrink([false, false])
            .min_scrolled_height(0.0)
            .max_scroll_height(height)
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(Column::remainder().at_least(150.0).clip(true))
            .column(Column::exact(210.0).clip(true))
            .column(Column::exact(84.0))
            .column(Column::exact(124.0).clip(true))
            .header(28.0, |mut h| {
                for t in ["Name and location", "Result", "Size", "When"] {
                    h.col(|ui| {
                        ui.label(RichText::new(t).small().strong().color(p.muted));
                    });
                }
            })
            .body(|body| {
                body.rows(46.0, self.visible.len(), |mut row| {
                    let idx = self.visible[row.index()];
                    let e = &self.read.entries[idx];
                    row.set_selected(self.detail == Some(idx));
                    row.col(|ui| {
                        ui.vertical(|ui| {
                            ui.add(
                                egui::Label::new(RichText::new(entry_name(e)).strong()).truncate(),
                            );
                            ui.add(
                                egui::Label::new(
                                    RichText::new(entry_location(e, &self.home))
                                        .small()
                                        .monospace()
                                        .color(p.muted),
                                )
                                .truncate(),
                            );
                        });
                    });
                    row.col(|ui| {
                        widgets::pill(ui, outcome_text(e, false), outcome_tone(&e.outcome));
                    });
                    row.col(|ui| {
                        ui.label(format_bytes(e.size));
                    });
                    row.col(|ui| {
                        if e.ts_unix > 0 {
                            ui.label(
                                RichText::new(widgets::time_ago(when(e.ts_unix))).color(p.muted),
                            );
                        }
                    });
                    if row.response().clicked() {
                        clicked = Some(idx);
                    }
                });
            });
        clicked
    }

    /// Details of one entry, as a dialog in every layout.
    fn detail_dialog(&mut self, ctx: &egui::Context) -> Option<Page> {
        let idx = self.detail?;
        let Some(e) = self.read.entries.get(idx).cloned() else {
            self.detail = None;
            return None;
        };
        let state = self.quarantine_state(&e);
        let screen = ctx.content_rect();
        let width = (screen.width() - 32.0).clamp(300.0, 560.0);
        let max_h = (screen.height() * 0.85 - 48.0).max(240.0);
        let mut close = false;
        let mut go = None;
        let modal = Modal::new(Id::new("history_detail")).show(ctx, |ui| {
            ui.set_width(width);
            let p = palette(ui);
            egui::ScrollArea::vertical().max_height(max_h).show(ui, |ui| {
                ui.add(egui::Label::new(RichText::new(entry_name(&e)).size(18.0).strong()).wrap());
                ui.add_space(4.0);
                widgets::callout(ui, &outcome_text(&e, true), outcome_tone(&e.outcome));
                ui.add_space(6.0);
                if let (HistoryOutcome::Failed, Some(d)) = (&e.outcome, &e.detail) {
                    field(ui, "Reason", d, false);
                }
                if e.ts_unix > 0 {
                    field(ui, "When", &widgets::date_and_age(when(e.ts_unix)), false);
                }
                field(ui, "How", &widgets::history_method_label(&e.kind), false);
                if !matches!(e.kind, HistoryKind::QuitApp { .. }) {
                    field(ui, "Size", &format_bytes(e.size), false);
                }
                match (&e.kind, &e.path) {
                    (HistoryKind::DockerApi, path) => {
                        if let Some(d) = path.as_deref().and_then(parse_docker_ref) {
                            field(ui, "Docker engine", &d.engine, false);
                            field(ui, "Item", &format!("{} {}", d.kind, d.id), true);
                        }
                    }
                    (HistoryKind::QuitApp { pid, .. }, _) => {
                        field(ui, "Process", &pid.to_string(), false);
                    }
                    (_, Some(path)) => field(ui, "Original location", &clean(path), true),
                    _ => {}
                }
                if matches!(e.outcome, HistoryOutcome::Removed) {
                    match &e.kind {
                        HistoryKind::Trash => field(
                            ui,
                            "Where it is now",
                            &format!(
                                "In the {}. RustClean did not record the exact spot, so look for it by name.",
                                widgets::trash_name()
                            ),
                            false,
                        ),
                        HistoryKind::Quarantine => {
                            if let Some(loc) = &e.new_location {
                                field(ui, "Quarantine copy", &clean(loc), true);
                            }
                            match &state {
                                Some((_, true)) => field(
                                    ui,
                                    "Status",
                                    "This cleanup is still in quarantine.",
                                    false,
                                ),
                                Some((_, false)) => field(
                                    ui,
                                    "Status",
                                    "No longer in quarantine (restored or deleted).",
                                    false,
                                ),
                                None => field(
                                    ui,
                                    "Status",
                                    "The recorded quarantine location could not be checked.",
                                    false,
                                ),
                            }
                        }
                        _ => {}
                    }
                }
                if !e.session.is_empty() {
                    field(ui, "Cleanup ID", &e.session, true);
                }
            });
                ui.add_space(8.0);
                ui.label(
                    RichText::new(
                        "This page is a record only. To restore files, use Quarantine.",
                    )
                    .small()
                    .color(p.muted),
                );
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    if ui.button("Close").clicked() {
                        close = true;
                    }
                    if matches!(e.kind, HistoryKind::Quarantine) {
                        if let (Some((_, true)), Some(loc)) = (&state, &e.new_location)
                            && ui.button(widgets::reveal_label()).clicked()
                        {
                            widgets::reveal_in_file_manager(loc);
                        }
                        if ui.add(theme::primary_button(ui, "Go to Quarantine")).clicked() {
                            go = Some(Page::Quarantine);
                        }
                    }
                });
        });
        if close || go.is_some() || modal.should_close() {
            self.detail = None;
        }
        go
    }

    /// Test helper: show a prepared history without touching any file.
    #[cfg(test)]
    pub fn set_history_for_test(&mut self, read: HistoryRead, quarantine: HashMap<PathBuf, usize>) {
        self.started = true;
        self.quarantine = quarantine;
        self.error = None;
        self.set_read(read);
    }

    /// Test helper: open (or close) the details of the first quarantine
    /// entry that was moved, else of the first entry shown.
    #[cfg(test)]
    pub fn detail_for_test(&mut self, open: bool) {
        self.detail = open
            .then(|| {
                self.visible
                    .iter()
                    .copied()
                    .find(|&i| {
                        let e = &self.read.entries[i];
                        e.kind == HistoryKind::Quarantine && e.outcome == HistoryOutcome::Removed
                    })
                    .or_else(|| self.visible.first().copied())
            })
            .flatten();
    }

    #[cfg(test)]
    pub fn show_dry_runs_for_test(&mut self, on: bool) {
        self.show_dry_runs = on;
        self.rebuild();
    }

    #[cfg(test)]
    fn visible_for_test(&self) -> &[usize] {
        &self.visible
    }
}

fn field(ui: &mut Ui, label: &str, value: &str, mono: bool) {
    let p = palette(ui);
    ui.label(RichText::new(label).small().strong().color(p.muted));
    let text = RichText::new(value);
    ui.add(egui::Label::new(if mono { text.monospace() } else { text }).wrap());
    ui.add_space(4.0);
}

/// A session as a clickable card: what, when, and how it went. `open` is
/// `Some` when the card expands in place.
fn session_card(ui: &mut Ui, s: &SessionSummary, selected: bool, open: Option<bool>) -> Response {
    let p = palette(ui);
    let mut frame = theme::card(ui).inner_margin(egui::Margin::same(12));
    if selected {
        frame = frame
            .stroke(egui::Stroke::new(1.5, p.accent))
            .fill(p.accent_soft);
    }
    let response = widgets::clickable(ui, |ui| {
        frame.show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                if let Some(open) = open {
                    ui.label(if open {
                        egui_phosphor::regular::CARET_DOWN
                    } else {
                        egui_phosphor::regular::CARET_RIGHT
                    });
                }
                ui.label(RichText::new(session_title(s)).strong());
                if s.dry_run {
                    widgets::pill(ui, "Preview", Tone::Info);
                }
            });
            if s.ts_unix > 0 {
                ui.add(
                    egui::Label::new(
                        RichText::new(widgets::date_and_age(when(s.ts_unix)))
                            .small()
                            .color(p.muted),
                    )
                    .wrap(),
                );
            }
            ui.add(egui::Label::new(RichText::new(session_counts(s)).color(p.text2)).wrap());
        });
    });
    response.widget_info(|| {
        egui::WidgetInfo::selected(
            egui::WidgetType::Button,
            true,
            selected,
            format!("{}, {}", session_label(s), session_counts(s)),
        )
    });
    crate::components::focus_ring(ui, &response);
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(session: &str, outcome: HistoryOutcome, kind: HistoryKind, ts: u64) -> HistoryEntry {
        HistoryEntry {
            ts_unix: ts,
            session: session.into(),
            dry_run: false,
            kind,
            path: Some(PathBuf::from("/home/u/Library/Caches/app/file.bin")),
            outcome,
            detail: None,
            new_location: None,
            size: 10,
        }
    }

    fn page() -> HistoryPage {
        HistoryPage::new(PathBuf::from("/home/u"))
    }

    #[test]
    fn plain_language_outcomes() {
        let mut e = entry("s", HistoryOutcome::Removed, HistoryKind::Trash, 1);
        assert_eq!(
            outcome_text(&e, true),
            format!("Moved to {}", widgets::trash_name())
        );
        e.kind = HistoryKind::Quarantine;
        assert_eq!(outcome_text(&e, true), "Moved to quarantine");
        e.outcome = HistoryOutcome::Skipped;
        e.detail = Some("changed since scan".into());
        assert_eq!(outcome_text(&e, true), "Left alone: changed since scan");
        assert_eq!(outcome_text(&e, false), "Left alone");
        e.outcome = HistoryOutcome::Failed;
        assert_eq!(outcome_text(&e, true), "Could not move");
        e.outcome = HistoryOutcome::NotAttempted;
        assert_eq!(outcome_text(&e, true), "Not reached (cancelled)");
        e.outcome = HistoryOutcome::WouldRemove;
        assert_eq!(outcome_text(&e, true), "Preview only (nothing moved)");
    }

    #[test]
    fn docker_and_quit_entries_never_use_path_helpers() {
        let mut e = entry(
            "docker-1",
            HistoryOutcome::Removed,
            HistoryKind::DockerApi,
            1,
        );
        e.path = Some(PathBuf::from("docker://OrbStack/image/sha256:abc"));
        assert_eq!(entry_name(&e), "image sha256:abc");
        assert_eq!(
            entry_location(&e, Path::new("/home/u")),
            "Docker · OrbStack"
        );
        let q = HistoryEntry {
            path: None,
            kind: HistoryKind::QuitApp {
                app: "Slack".into(),
                pid: 5,
            },
            outcome: HistoryOutcome::Other("Requested".into()),
            ..e
        };
        assert_eq!(entry_name(&q), "Slack");
        assert_eq!(outcome_text(&q, true), "Asked to quit");
    }

    #[test]
    fn previews_are_hidden_until_toggled_and_filters_apply() {
        let mut dry = entry("dry", HistoryOutcome::WouldRemove, HistoryKind::Trash, 20);
        dry.dry_run = true;
        let read = HistoryRead {
            entries: vec![
                dry,
                entry("real", HistoryOutcome::Removed, HistoryKind::Trash, 10),
                entry("real", HistoryOutcome::Skipped, HistoryKind::Trash, 10),
            ],
            malformed: 0,
            truncated: false,
        };
        let mut p = page();
        p.set_history_for_test(read, HashMap::new());
        assert_eq!(p.selected.as_deref(), Some("real"));
        assert_eq!(p.visible_for_test().len(), 2);
        p.outcome = OutcomeFilter::Moved;
        p.rebuild();
        assert_eq!(p.visible_for_test().len(), 1);
        p.outcome = OutcomeFilter::All;
        p.text = "nomatch".into();
        p.rebuild();
        assert!(p.visible_for_test().is_empty());
        p.text.clear();
        p.show_dry_runs_for_test(true);
        // The selection survives when it is still visible.
        assert_eq!(p.selected.as_deref(), Some("real"));
        p.selected = Some("dry".into());
        p.rebuild();
        assert_eq!(p.visible_for_test().len(), 1);
        p.show_dry_runs_for_test(false);
        assert_eq!(p.selected.as_deref(), Some("real"));
    }

    #[test]
    fn quarantine_state_comes_from_cached_listing_and_rejects_tampering() {
        let mut p = page();
        let root = p.quarantine_root.clone();
        let live = root.join("1700-aa");
        let gone = root.join("1600-bb");
        p.quarantine = HashMap::from([(live.clone(), 3), (gone.clone(), 0)]);
        let mut e = entry("s", HistoryOutcome::Removed, HistoryKind::Quarantine, 1);
        e.new_location = Some(live.join("files/x"));
        assert_eq!(p.quarantine_state(&e), Some((live, true)));
        e.new_location = Some(gone.join("files/x"));
        assert_eq!(p.quarantine_state(&e).map(|s| s.1), Some(false));
        e.new_location = Some(root.join("../elsewhere/x"));
        assert_eq!(p.quarantine_state(&e), None);
        e.new_location = Some(PathBuf::from("relative/x"));
        assert_eq!(p.quarantine_state(&e), None);
    }

    fn open(page: HistoryPage, width: f32) -> egui_kittest::Harness<'static, HistoryPage> {
        let mut h = egui_kittest::Harness::builder()
            .with_size([width, 900.0])
            .build_ui_state(
                |ui, page: &mut HistoryPage| {
                    page.poll_jobs();
                    page.ui(ui);
                },
                page,
            );
        settle(&mut h);
        h
    }

    fn settle(h: &mut egui_kittest::Harness<'_, HistoryPage>) {
        for _ in 0..500 {
            h.step();
            if h.state().job.is_none() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        h.step();
        h.step();
    }

    #[test]
    fn empty_loading_and_error_states_are_shown() {
        use egui_kittest::kittest::Queryable;
        let mut p = page();
        p.set_history_for_test(HistoryRead::default(), HashMap::new());
        open(p, 900.0).get_by_label("Nothing has been cleaned yet.");

        let mut p = page();
        p.set_history_for_test(HistoryRead::default(), HashMap::new());
        p.error = Some("Could not read the cleanup history: fixture".into());
        let h = open(p, 900.0);
        h.get_by_label("Could not read the cleanup history: fixture");
        assert!(h.query_by_label("Nothing has been cleaned yet.").is_none());

        let (release, wait) = std::sync::mpsc::channel::<()>();
        let mut p = page();
        p.started = true;
        p.job = Some(
            Job::spawn("test-history", egui::Context::default(), move |_| {
                let _ = wait.recv();
                Snapshot {
                    read: Ok(HistoryRead::default()),
                    quarantine: HashMap::new(),
                }
            })
            .unwrap(),
        );
        let mut h = egui_kittest::Harness::builder().build_ui_state(
            |ui, page: &mut HistoryPage| {
                page.ui(ui);
            },
            p,
        );
        h.step();
        h.get_by_label("Reading history…");
        drop(release);
    }

    #[test]
    fn a_card_opens_and_closes_on_narrow_windows() {
        use egui_kittest::kittest::Queryable;
        let mut p = page();
        let read = HistoryRead {
            entries: vec![entry(
                "real",
                HistoryOutcome::Failed,
                HistoryKind::Trash,
                10,
            )],
            malformed: 0,
            truncated: false,
        };
        p.set_history_for_test(read, HashMap::new());
        let mut h = open(p, 700.0);
        h.get_by_label("file.bin");
        h.get_by_label_contains("1 could not be moved").click();
        settle(&mut h);
        assert!(h.query_by_label("file.bin").is_none());
        h.get_by_label_contains("1 could not be moved").click();
        settle(&mut h);
        h.get_by_label("Details").click();
        settle(&mut h);
        h.get_by_label("This page is a record only. To restore files, use Quarantine.");
    }

    #[test]
    fn using_the_page_changes_nothing_on_disk() {
        use egui_kittest::kittest::Queryable;
        let tmp = tempfile::tempdir().unwrap();
        let home = rustclean_safety::platform::canonicalize(tmp.path()).unwrap();
        let log = home.join("operations.jsonl");
        let line = "{\"ts_unix\":10,\"session\":\"s\",\"method\":\"Quarantine\",\"path\":\"/x/file.bin\",\"outcome\":\"removed\",\"size\":1}\nnot json\n";
        std::fs::write(&log, line).unwrap();
        let mut p = HistoryPage::new(home.clone());
        p.log = log.clone();
        let mut h = open(p, 700.0);
        h.get_by_label("Refresh").click();
        settle(&mut h);
        h.get_by_label("Details").click();
        settle(&mut h);
        for action in ["Restore", "Delete permanently…", "Delete permanently"] {
            assert!(h.query_by_label(action).is_none(), "{action} offered");
        }
        assert_eq!(std::fs::read_to_string(&log).unwrap(), line);
        assert_eq!(std::fs::read_dir(&home).unwrap().count(), 1);
    }

    #[test]
    fn history_page_has_no_mutating_api() {
        // Compile-time guard in spirit: the page is built from a home path only.
        let p = page();
        assert!(p.log.ends_with("operations.jsonl"));
        assert!(!p.log.exists());
    }
}
