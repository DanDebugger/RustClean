//! Generic page for any file-based [`CleanupModule`] (Chrome, Junk,
//! Developer).
//!
//! Flow: detect → scan (read-only) → select → confirm (plan approval) →
//! clean (re-validated, reversible) → report.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use egui::{Button, Checkbox, Id, Modal, RichText, ScrollArea, Ui};
use egui_extras::{Column, TableBuilder};
use rustclean_core::{
    Cleaner, CleanupModule, CleanupPlan, CleanupReport, ItemOutcome, OperationLog, Progress,
    RemovalMethod, Remover, SafetyClass, ScanReport, ScanSpec, Scanner,
};
use rustclean_safety::{
    ProtectionRules, QuarantineRemover, RemovalError, TrashRemover, app_data_dir, app_log_dir,
};

use crate::components::dialog;
use crate::jobs::{Job, Poll};
use crate::navigation::Page;
use crate::theme::{self, palette};
use crate::widgets::format_bytes;
use crate::widgets::{self, Tone};

mod app_scope;
mod category;
#[cfg(test)]
mod clear_cache_tests;
mod confirm;
mod detail;
mod filters;
#[cfg(test)]
mod flow_tests;
mod list;
mod result;
mod stats;
mod views;

pub use app_scope::AppCacheScope;
use confirm::ConfirmState;
use detail::LiveInfo;
use filters::ClassFilter;
pub use filters::StorageScope;
pub use list::CacheEntry;
pub use result::open_operation_log;
use result::{CleanOutcome, Completion};
use stats::{CategoryStats, ReportStats, SelectionCache, Sort};
pub use stats::{ClassTallies, Tally};

/// Width of the category list in the wide layout.
const CATEGORIES_W: f32 = 240.0;
/// The file list never gets shorter than this; below it the page scrolls.
const MIN_LIST_H: f32 = 280.0;
/// Windows shorter than this show the summary as one line.
const SHORT_WINDOW: f32 = 700.0;

/// Layout by available content width.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Breakpoint {
    Wide,
    Medium,
    Narrow,
}

impl Breakpoint {
    pub fn of(width: f32) -> Self {
        if width >= 960.0 {
            Breakpoint::Wide
        } else if width >= 640.0 {
            Breakpoint::Medium
        } else {
            Breakpoint::Narrow
        }
    }
}

const WARNING_CHECK_INTERVAL: Duration = Duration::from_secs(3);

/// Walks the targets and runs the module's post-processing. A cancel at
/// either stage marks the report cancelled, so the page discards it.
fn run_scan(rules: ProtectionRules, spec: ScanSpec, progress: &Progress) -> ScanReport {
    let report = Scanner::new(rules).scan(spec.targets, spec.classifier.as_deref(), progress);
    let mut report = match spec.post_process {
        Some(post) if !report.cancelled => post(report, progress),
        _ => report,
    };
    report.cancelled |= progress.is_cancelled();
    report
}

/// The page banner for files whose app was running during the scan.
fn running_text(n: usize, short: bool) -> String {
    let one = n == 1;
    if short {
        let (files, apps) = if one {
            ("file is in use by a running app", "that app")
        } else {
            ("files are in use by running apps", "those apps")
        };
        format!("{n} {files} (marked Review). Quit {apps} and rescan.")
    } else {
        let (files, are, apps) = if one {
            ("file belongs to an app that is", "it is", "that app")
        } else {
            ("files belong to apps that are", "they are", "those apps")
        };
        let them = if one { "it" } else { "them" };
        format!(
            "{n} {files} running, so {are} marked Review. Quit {apps} and rescan to clean {them} safely."
        )
    }
}

pub struct ScanPage {
    id: &'static str,
    module: Box<dyn CleanupModule>,
    home: PathBuf,
    rules: ProtectionRules,
    active_warning: Option<String>,
    last_warning_check: Option<Instant>,

    scan_job: Option<Job<ScanReport>>,
    report: Option<ScanReport>,
    pub last_scan: Option<SystemTime>,
    selected: Vec<bool>,
    /// Parallel to `report.candidates`; computed once per scan.
    recommended: Vec<bool>,
    category_filter: Option<String>,
    class_filter: ClassFilter,
    search: String,
    storage_scope: Option<StorageScope>,
    /// Limits the list to one app's caches (App Caches only).
    app_scope: Option<AppCacheScope>,
    /// The scope the running scan will apply when it finishes.
    pending_scope: Option<AppCacheScope>,
    /// What the "Clear cache…" button of an App Leftovers row may do.
    cache_entry: Option<CacheEntry>,
    /// The bundle id of the Leftovers row whose button was clicked.
    cache_request: Option<String>,
    sort: Sort,
    /// Indices of the files the filters show, in list order.
    visible: Vec<usize>,
    /// Counts and grouping of `report`; see `stats`.
    stats: ReportStats,
    /// How this module's files are grouped and labelled.
    module_view: &'static views::ModuleView,
    /// Groups of `report`; empty for a flat list.
    grouping: views::Grouping,
    /// The rows drawn for `grouping` under the current filters.
    arranged: views::Arranged,
    /// Groups the user opened or closed.
    flipped: HashSet<String>,
    selection_cache: SelectionCache,
    /// Changes whenever `visible` is rebuilt.
    view: u64,
    detail: Option<usize>,
    /// Category whose pop-up is open.
    category_detail: Option<String>,
    /// Selection mode: checkboxes and the action bar are shown only after
    /// the user clicks "Select" (or selects something from a pop-up).
    select_mode: bool,
    live: Option<LiveInfo>,
    event: Option<String>,

    method: RemovalMethod,
    confirm: Option<ConfirmState>,
    /// The running cleanup and how many files it was given.
    clean_job: Option<(Job<Result<CleanOutcome, String>>, usize)>,
    /// The running (or last) cleanup is a dry run.
    simulating: bool,
    /// The completion screen, until the user leaves it.
    result: Option<Completion>,
    error: Option<String>,
    /// Why the last scan produced no new results.
    notice: Option<&'static str>,
    /// Set after a real cleanup so the dashboard refreshes disk figures.
    pub disk_changed: bool,
    /// Bytes this page has really moved to the Trash or quarantine.
    pub moved_bytes: u64,
}

impl ScanPage {
    /// `id` must be unique per page (used for egui widget IDs).
    pub fn new(
        id: &'static str,
        module: Box<dyn CleanupModule>,
        home: PathBuf,
        rules: ProtectionRules,
    ) -> Self {
        Self {
            id,
            module,
            home,
            rules,
            active_warning: None,
            last_warning_check: None,
            scan_job: None,
            report: None,
            last_scan: None,
            selected: Vec::new(),
            recommended: Vec::new(),
            category_filter: None,
            class_filter: ClassFilter::All,
            search: String::new(),
            storage_scope: None,
            app_scope: None,
            pending_scope: None,
            cache_entry: None,
            cache_request: None,
            sort: Sort::default(),
            visible: Vec::new(),
            stats: ReportStats::default(),
            module_view: views::for_page(id),
            grouping: views::Grouping::default(),
            arranged: views::Arranged::default(),
            flipped: HashSet::new(),
            selection_cache: SelectionCache::default(),
            view: 0,
            detail: None,
            category_detail: None,
            select_mode: false,
            live: None,
            event: None,
            method: RemovalMethod::Trash,
            confirm: None,
            clean_job: None,
            simulating: false,
            result: None,
            error: None,
            notice: None,
            disk_changed: false,
            moved_bytes: 0,
        }
    }

    /// Files of the last scan by safety class.
    pub fn summary(&self) -> Option<ClassTallies> {
        self.report.as_ref().map(|_| self.stats.classes)
    }

    pub fn is_available(&self) -> bool {
        self.module.is_available()
    }

    /// Estimated reclaimable bytes from the last scan.
    pub fn reclaimable(&self) -> Option<u64> {
        self.summary().map(|c| c.selectable().bytes)
    }

    /// (files, bytes) looked at so far, while a scan runs.
    pub fn scan_progress(&self) -> Option<(u64, u64)> {
        self.scan_job
            .as_ref()
            .map(|j| (j.progress.items(), j.progress.bytes()))
    }

    /// Asks a running scan to stop. Earlier results are kept.
    pub fn cancel_scan(&self) {
        if let Some(job) = &self.scan_job {
            job.progress.cancel();
        }
    }

    /// The last scan was cancelled before it finished.
    pub fn was_cancelled(&self) -> bool {
        self.notice.is_some()
    }

    pub fn has_error(&self) -> bool {
        self.error.is_some()
    }

    /// Whether the list shows checkboxes and the action bar.
    pub fn is_selecting(&self) -> bool {
        self.select_mode
    }

    /// Back to browsing, like the "Done" button. The selection is kept.
    pub fn leave_select_mode(&mut self) {
        self.select_mode = false;
    }

    pub fn is_busy(&self) -> bool {
        self.scan_job.is_some() || self.clean_job.is_some()
    }

    pub fn start_scan(&mut self, ctx: &egui::Context) {
        if self.is_busy() {
            return;
        }
        self.module.refresh();
        if !self.module.is_available() {
            self.error = Some("Nothing to scan: see details above.".into());
            self.pending_scope = None;
            return;
        }
        self.error = None;
        self.notice = None;
        self.result = None;
        // A scan nobody scoped (Rescan, Smart Scan) shows every app again,
        // without the pre-ticks of the earlier scope.
        if self.pending_scope.is_none() && self.app_scope.is_some() {
            self.show_all_apps();
        }
        let spec = self.module.prepare_scan();
        let rules = self.rules.clone();
        let job = Job::spawn(&format!("{}-scan", self.id), ctx.clone(), move |progress| {
            run_scan(rules, spec, progress)
        });
        match job {
            Ok(job) => self.scan_job = Some(job),
            Err(e) => {
                self.pending_scope = None;
                self.error = Some(format!("could not start scan: {e}"));
            }
        }
    }

    /// Starts a fresh scan whose results are limited to one app. Returns
    /// false, changing nothing, while a scan or cleanup is running: that
    /// scan's running-app snapshot would not be fresh.
    pub fn start_scoped_scan(&mut self, scope: AppCacheScope, ctx: &egui::Context) -> bool {
        if self.is_busy() {
            return false;
        }
        self.pending_scope = Some(scope);
        self.start_scan(ctx);
        self.scan_job.is_some()
    }

    /// Call every frame regardless of which page is visible, so background
    /// scans started from the dashboard complete.
    pub fn poll_jobs(&mut self) {
        if let Some(job) = &self.scan_job {
            match job.poll() {
                Poll::Pending => {}
                // A cancelled scan is partial and may not be post-processed
                // (e.g. duplicates without a kept copy): never show it. The
                // previous results and selection stay as they were.
                Poll::Done(report) if report.cancelled || job.progress.is_cancelled() => {
                    self.scan_job = None;
                    self.pending_scope = None;
                    self.notice = Some(if self.report.is_some() {
                        "Scan cancelled. Previous results kept."
                    } else {
                        "Scan cancelled. No results."
                    });
                }
                Poll::Done(mut report) => {
                    report
                        .candidates
                        .sort_by(|a, b| b.disk_usage.cmp(&a.disk_usage));
                    self.selected = vec![false; report.candidates.len()];
                    let now = SystemTime::now();
                    self.recommended = report
                        .candidates
                        .iter()
                        .map(|c| rustclean_core::is_recommended(c, now))
                        .collect();
                    // After the reset above, so it ticks nothing stale.
                    self.apply_pending_scope(&report);
                    self.report = Some(report);
                    self.last_scan = Some(SystemTime::now());
                    self.scan_job = None;
                    self.category_filter = None;
                    self.detail = None;
                    self.report_changed();
                    if let Some(r) = &self.report {
                        self.event = Some(format!(
                            "{}{} · {} in {:.1} s",
                            crate::activity::SCAN_PREFIX,
                            self.module.title(),
                            stats::files(r.candidates.len()),
                            r.elapsed.as_secs_f32()
                        ));
                    }
                }
                Poll::Crashed => {
                    self.scan_job = None;
                    self.pending_scope = None;
                    self.error =
                        Some("The scan stopped unexpectedly. See logs for details.".into());
                }
            }
        }
        if let Some((job, _)) = &self.clean_job {
            match job.poll() {
                Poll::Pending => {}
                Poll::Done(Ok(outcome)) => {
                    self.clean_job = None;
                    let r = &outcome.report;
                    let verb = match (r.dry_run, r.method) {
                        (true, _) => "Simulated".to_string(),
                        (false, RemovalMethod::Trash) => {
                            format!("Moved to {}", widgets::trash_name())
                        }
                        (false, RemovalMethod::Quarantine) => "Quarantined".to_string(),
                    };
                    let n = if r.dry_run {
                        r.would_remove()
                    } else {
                        r.removed()
                    };
                    self.event = Some(format!(
                        "{verb} · {} · {}, {}",
                        self.module.title(),
                        stats::files(n),
                        format_bytes(r.bytes_affected())
                    ));
                    if !r.dry_run {
                        self.moved_bytes += r.bytes_affected();
                        self.forget_removed(&outcome.report);
                        self.select_mode = self.selected.iter().any(|s| *s);
                        self.disk_changed = true;
                    }
                    self.result = Some(Completion::new(outcome));
                }
                Poll::Done(Err(e)) => {
                    self.clean_job = None;
                    self.error = Some(e);
                }
                Poll::Crashed => {
                    self.clean_job = None;
                    self.error = Some(
                        "Cleanup stopped unexpectedly. Rescan to see the current state; \
                         see the operation log for what was processed."
                            .into(),
                    );
                }
            }
        }
    }

    /// Drops removed files from the result list after a real cleanup.
    fn forget_removed(&mut self, report: &CleanupReport) {
        // Result paths are the planned (scan-time) paths, so they match.
        let removed: HashSet<&Path> = report
            .results
            .iter()
            .filter(|r| matches!(r.outcome, ItemOutcome::Removed { .. }))
            .map(|r| r.path.as_path())
            .collect();
        let Some(scan) = &mut self.report else { return };
        // Indices shift when rows are dropped: remember the open file by
        // path so the detail panel keeps showing the same file (or closes
        // if that file was removed).
        let detail_path = self
            .detail
            .and_then(|i| scan.candidates.get(i))
            .map(|c| c.path.clone());
        let mut keep = Vec::with_capacity(scan.candidates.len());
        let mut keep_sel = Vec::with_capacity(scan.candidates.len());
        let mut keep_rec = Vec::with_capacity(scan.candidates.len());
        // Keep the parallel vectors aligned whatever happened before.
        self.selected.resize(scan.candidates.len(), false);
        self.recommended.resize(scan.candidates.len(), false);
        for ((c, sel), rec) in scan
            .candidates
            .drain(..)
            .zip(self.selected.drain(..))
            .zip(self.recommended.drain(..))
        {
            if !removed.contains(c.path.as_path()) {
                keep.push(c);
                keep_sel.push(sel);
                keep_rec.push(rec);
            }
        }
        scan.candidates = keep;
        self.selected = keep_sel;
        self.recommended = keep_rec;
        self.detail = detail_path.and_then(|p| scan.candidates.iter().position(|c| c.path == p));
        self.live = None;
        self.report_changed();
    }

    fn refresh_warning(&mut self, ctx: &egui::Context) {
        if self
            .last_warning_check
            .is_none_or(|t| t.elapsed() >= WARNING_CHECK_INTERVAL)
        {
            // While the confirmation is open the check is for its files, so
            // the warning names the apps that own them. A changed warning
            // is a different thing to acknowledge.
            let next = match &self.confirm {
                Some(c) => self.module.active_warning_for(c.plan.items()),
                None => self.module.active_warning(),
            };
            if next != self.active_warning
                && let Some(c) = &mut self.confirm
            {
                c.warning_ack = false;
            }
            self.active_warning = next;
            self.last_warning_check = Some(Instant::now());
        }
        ctx.request_repaint_after(WARNING_CHECK_INTERVAL);
    }

    /// Test helper: select the first `n` Safe files.
    #[cfg(test)]
    pub fn select_for_test(&mut self, n: usize) {
        self.select_mode = true;
        if let Some(r) = &self.report {
            let mut left = n;
            for (i, c) in r.candidates.iter().enumerate() {
                if left > 0 && c.class == SafetyClass::Safe {
                    self.selected[i] = true;
                    left -= 1;
                }
            }
        }
    }

    /// Test helper: browse (`None`) or select mode with the first `n` Safe
    /// files selected, with every group open or closed.
    #[cfg(test)]
    pub fn view_for_test(&mut self, select: Option<usize>, expanded: bool) {
        self.selected.iter_mut().for_each(|s| *s = false);
        self.select_mode = false;
        if let Some(n) = select {
            self.select_for_test(n);
        }
        self.set_all_groups(expanded);
    }

    /// Test helper: open the pop-up of the largest category (or close it).
    #[cfg(test)]
    pub fn category_for_test(&mut self, open: bool) {
        self.category_detail = if open {
            self.report
                .as_ref()
                .and_then(|r| r.by_category().first().map(|c| c.category.clone()))
        } else {
            None
        };
    }

    /// Test helper: open (`true`) or close the details of the first
    /// selected file.
    #[cfg(test)]
    pub fn detail_for_test(&mut self, open: bool) {
        self.detail = if open {
            self.selected.iter().position(|s| *s)
        } else {
            None
        };
        self.live = None;
    }

    /// Test helper: show a given report without scanning.
    #[cfg(test)]
    pub fn set_report_for_test(&mut self, report: ScanReport) {
        self.selected = vec![false; report.candidates.len()];
        self.recommended = vec![false; report.candidates.len()];
        self.report = Some(report);
        self.last_scan = Some(SystemTime::now());
        self.notice = None;
        self.report_changed();
    }

    /// Test helper: the report on show (empty when there is none).
    #[cfg(test)]
    pub fn report_for_test(&self) -> ScanReport {
        self.report.clone().unwrap_or_default()
    }

    /// Test helper: a scan that runs until the returned sender is dropped.
    #[cfg(test)]
    pub fn hold_scan_for_test(&mut self) -> std::sync::mpsc::Sender<()> {
        let (release, wait) = std::sync::mpsc::channel();
        let job = Job::spawn("held-scan", egui::Context::default(), move |_| {
            let _ = wait.recv();
            ScanReport {
                cancelled: true,
                ..Default::default()
            }
        });
        self.scan_job = job.ok();
        release
    }

    /// Test helper: show (or close) the completion screen of a made-up
    /// cleanup that left some files behind.
    #[cfg(test)]
    pub fn completion_for_test(&mut self, open: bool) {
        use rustclean_core::ItemResult;
        let Some(r) = self.report.as_ref().filter(|_| open) else {
            self.result = None;
            return;
        };
        let results = r
            .candidates
            .iter()
            .take(5)
            .enumerate()
            .map(|(i, c)| ItemResult {
                path: c.path.clone(),
                size: c.size,
                disk_usage: c.disk_usage,
                outcome: match i {
                    0..3 => ItemOutcome::Removed { new_location: None },
                    3 => ItemOutcome::Skipped(rustclean_safety::ValidationError::ChangedSinceScan),
                    _ => ItemOutcome::Failed("permission denied".into()),
                },
            })
            .collect();
        self.result = Some(Completion::new(CleanOutcome {
            report: CleanupReport {
                session: "fixture".into(),
                dry_run: false,
                method: RemovalMethod::Quarantine,
                results,
                cancelled: false,
            },
            quarantine_dir: Some(self.home.join("Quarantine/fixture")),
            log_path: Some(self.home.join("Logs/operations.jsonl")),
        }));
    }

    #[cfg(test)]
    pub fn close_confirm_for_test(&mut self) {
        self.confirm = None;
    }

    /// Test helper: open the confirmation for every selectable file (Safe
    /// and Review), optionally with a live warning such as "Chrome is
    /// running", and tick every acknowledgement so the clean button is
    /// enabled. Returns whether the dialog opened.
    #[cfg(test)]
    pub fn acked_confirm_for_test(&mut self, warning: Option<&str>) -> bool {
        self.select_mode = true;
        if let Some(r) = &self.report {
            for (s, c) in self.selected.iter_mut().zip(&r.candidates) {
                *s = c.class.is_selectable();
            }
        }
        self.open_confirm();
        if let Some(w) = warning {
            self.active_warning = Some(w.to_string());
            // Not due for an hour, so a slow test machine cannot let the
            // poll replace the injected warning mid-test.
            self.last_warning_check = Some(Instant::now() + Duration::from_secs(3600));
        }
        let Some(state) = &mut self.confirm else {
            return false;
        };
        state.review_ack = true;
        state.warning_ack = true;
        true
    }

    /// The label of the open confirmation's clean button ("Move 3 files to
    /// Trash", "Quarantine 3 files"), or `None` when no confirmation is open.
    #[cfg(test)]
    pub fn confirm_label_for_test(&self) -> Option<String> {
        let plan = &self.confirm.as_ref()?.plan;
        let files = stats::files(plan.items().len());
        Some(match plan.method {
            RemovalMethod::Trash => format!("Move {files} to {}", widgets::trash_name()),
            RemovalMethod::Quarantine => format!("Quarantine {files}"),
        })
    }

    /// Shows (or hides, with `None`) the "Clear cache…" button on this page's
    /// grouped rows. Only App Leftovers uses it.
    pub fn set_cache_entry(&mut self, entry: Option<CacheEntry>) {
        self.cache_entry = entry;
    }

    /// Shows a plain message on the page (cleared by the next scan).
    pub fn report_problem(&mut self, text: &str) {
        self.error = Some(text.to_string());
    }

    /// The bundle ID of the row whose "Clear cache…" was clicked, taken once.
    pub fn take_cache_request(&mut self) -> Option<String> {
        self.cache_request.take()
    }

    /// A line for the activity feed, taken once.
    pub fn take_event(&mut self) -> Option<String> {
        self.event.take()
    }

    /// Returns a page to open, if the completion screen asked for one.
    pub fn ui(&mut self, ui: &mut Ui) -> Option<Page> {
        let ctx = ui.ctx().clone();
        self.refresh_warning(&ctx);
        if self.is_busy() {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
        let layout = Breakpoint::of(ui.available_width());
        // A running cleanup and its result replace the list.
        let listing = self.clean_job.is_none() && self.result.is_none();

        // The action bar appears only in selection mode, so the file list
        // gets the space the rest of the time.
        if listing && self.report.is_some() && self.select_mode {
            egui::Panel::bottom(Id::new((self.id, "footer")))
                .frame(egui::Frame::new().inner_margin(egui::Margin {
                    left: 0,
                    right: 0,
                    top: 8,
                    bottom: 4,
                }))
                .show(ui, |ui| self.action_bar(ui));
        }

        self.header_ui(ui, &ctx, layout);
        let viewport_h = ui.available_height();
        let mut go = None;
        if listing && layout == Breakpoint::Wide && viewport_h >= MIN_LIST_H + 120.0 {
            self.body_ui(ui, layout, viewport_h);
        } else {
            ScrollArea::vertical()
                .id_salt((self.id, "page", listing))
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    if self.clean_job.is_some() {
                        self.progress_ui(ui);
                    } else if self.result.is_some() {
                        if let Some(e) = &self.error {
                            widgets::error(ui, e);
                        }
                        go = self.completion_ui(ui);
                    } else {
                        self.body_ui(ui, layout, viewport_h);
                    }
                });
        }

        self.category_dialog(&ctx);
        self.detail_dialog(&ctx);
        self.confirm_dialog(&ctx);
        go
    }

    /// Warnings, recommendation and results (everything below the header).
    /// `viewport_h` is the visible height below the header: the stacked
    /// layouts size the file list to fill what is left of it.
    fn body_ui(&mut self, ui: &mut Ui, layout: Breakpoint, viewport_h: f32) {
        let top = ui.cursor().top();
        // Stacked layouts and short windows: banners take one line each.
        let compact = layout != Breakpoint::Wide || ui.ctx().content_rect().height() < SHORT_WINDOW;
        let warn = |ui: &mut Ui, text: &str| {
            if compact {
                widgets::compact_banner(ui, text, Tone::Review);
            } else {
                widgets::banner(ui, text, Tone::Review);
            }
        };
        if let Some(e) = &self.error {
            widgets::error(ui, e);
        }
        if let Some(n) = self.notice {
            widgets::banner(ui, n, Tone::Info);
        }
        if let Some(w) = &self.active_warning {
            warn(ui, w);
        }
        self.scope_row(ui);
        let Some(report) = &self.report else {
            self.no_results_ui(ui);
            return;
        };
        if report.candidates.is_empty() {
            widgets::empty_state(
                ui,
                egui_phosphor::regular::CHECK_CIRCLE,
                "Nothing found",
                "The last scan found no files to clean here.",
            );
            return;
        }
        let running = self.stats.in_use;
        if running > 0 {
            warn(ui, &running_text(running, compact));
        }

        // Its "recommended" files are the whole page's, not this app's.
        if self.app_scope.is_none() {
            self.recommendation_banner(ui, compact);
        }

        if !compact {
            ui.add_space(4.0);
        }
        match layout {
            Breakpoint::Wide => {
                // Categories and the file list; file details open in a
                // dialog, so the list gets the rest of the width.
                let h = ui.available_height();
                // A grouped page with a single category needs no category
                // list: the groups are the overview.
                let categories = self.app_scope.is_none()
                    && (self.module_view.group_by.is_none() || self.stats.categories.len() > 1);
                ui.horizontal_top(|ui| {
                    if categories {
                        ui.allocate_ui_with_layout(
                            egui::vec2(CATEGORIES_W, h),
                            egui::Layout::top_down(egui::Align::Min),
                            |ui| self.categories_list(ui),
                        );
                    }
                    let center = ui.available_width().max(320.0);
                    ui.allocate_ui_with_layout(
                        egui::vec2(center, h),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            self.filter_row(ui, true);
                            self.table(ui, false);
                        },
                    );
                });
            }
            Breakpoint::Medium | Breakpoint::Narrow => {
                // Stacked: one wrapping row of filters, then the file list
                // fills what is left of the window (never less than
                // MIN_LIST_H; below that the page scrolls, see `ui`).
                self.filter_row(ui, false);
                let used = ui.cursor().top() - top;
                let h = (viewport_h - used - 4.0).max(MIN_LIST_H);
                let w = ui.available_width();
                ui.allocate_ui_with_layout(
                    egui::vec2(w, h),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        ui.set_min_height(h);
                        ui.set_max_height(h);
                        self.table(ui, layout == Breakpoint::Narrow);
                    },
                );
            }
        }
    }

    /// What the page shows before there are results.
    fn no_results_ui(&mut self, ui: &mut Ui) {
        use egui_phosphor::regular as icon;
        if self.scan_job.is_some() {
            theme::card(ui).show(ui, |ui| {
                ui.set_width(ui.available_width());
                widgets::loading_state(ui, "Looking for files. Nothing is changed.");
                crate::motion::skeleton(ui, 4);
            });
        } else if !self.module.is_available() {
            widgets::empty_state(
                ui,
                icon::PROHIBIT,
                "Not available on this computer",
                "There is nothing here to scan. “What this scans” lists the locations.",
            );
        } else {
            widgets::empty_state(
                ui,
                icon::MAGNIFYING_GLASS,
                "Not scanned this session",
                "Choose “Scan now” to see what can be cleaned. Scanning never removes anything.",
            );
        }
    }

    /// Total, selectable, Safe and Review sizes. All are estimates: a file
    /// may change or disappear before a cleanup.
    fn summary_figures(&self) -> [(&'static str, Tally); 4] {
        let c = &self.stats.classes;
        [
            ("Found", c.total()),
            ("Can be selected", c.selectable()),
            ("Safe", c.safe),
            ("Review", c.review),
        ]
    }

    fn summary_cards(&self, ui: &mut Ui) {
        let p = palette(ui);
        let figures = self.summary_figures();
        let columns = if ui.available_width() >= 640.0 { 4 } else { 2 };
        widgets::card_grid(ui, figures.len(), columns, theme::space::S, |ui, i| {
            let (title, t) = figures[i];
            theme::card(ui)
                .inner_margin(egui::Margin::symmetric(12, 8))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!("{title} (estimate)"))
                                .small()
                                .color(p.muted),
                        )
                        .truncate(),
                    );
                    ui.label(
                        RichText::new(format_bytes(t.bytes))
                            .size(theme::size::SECTION)
                            .strong(),
                    );
                    ui.label(RichText::new(stats::files(t.files)).small().color(p.muted));
                });
        });
    }

    fn header_ui(&mut self, ui: &mut Ui, ctx: &egui::Context, layout: Breakpoint) {
        let p = palette(ui);
        // Short windows, and selecting in a stacked layout, have no room for
        // the cards: the figures take the subtitle's place.
        let short = ctx.content_rect().height() < SHORT_WINDOW
            || (self.select_mode && layout != Breakpoint::Wide);
        // The figures are for the whole page, not for the one app on show.
        let figures_apply = self.app_scope.is_none();
        let subtitle = match self.last_scan {
            _ if short && self.report.is_some() && figures_apply => {
                let figures: Vec<String> = self
                    .summary_figures()
                    .iter()
                    .map(|(title, t)| format!("{title} {}", format_bytes(t.bytes)))
                    .collect();
                format!("Estimates: {}", figures.join(" · "))
            }
            Some(t) if self.report.is_some() => format!(
                "Scanned {} · nothing is removed until you confirm.",
                widgets::time_ago(t)
            ),
            _ => "Scanning only looks; nothing is removed until you confirm.".into(),
        };
        let title = self.module.title().to_string();
        widgets::header_with_action(ui, Some("Cleanup"), &title, Some(&subtitle), |ui| {
            if let Some(job) = &self.scan_job {
                if ui.button("Cancel").clicked() {
                    job.progress.cancel();
                }
                ui.spinner();
            } else if self.clean_job.is_none() {
                let label = if self.report.is_some() {
                    format!("{}  Rescan", egui_phosphor::regular::ARROW_CLOCKWISE)
                } else {
                    format!("{}  Scan now", egui_phosphor::regular::MAGNIFYING_GLASS)
                };
                if ui
                    .add_enabled(
                        self.module.is_available(),
                        theme::primary_button(ui, &label),
                    )
                    .clicked()
                {
                    self.start_scan(ctx);
                }
                if self.report.is_some() && self.result.is_none() {
                    let (text, tip) = if self.select_mode {
                        (
                            format!("{}  Done", egui_phosphor::regular::CHECK),
                            "Leave selection mode (Esc). Your selection is kept.",
                        )
                    } else {
                        (
                            format!("{}  Select", egui_phosphor::regular::CHECK_SQUARE),
                            "Choose files to clean",
                        )
                    };
                    let button = egui::Button::new(text).min_size(egui::vec2(0.0, 32.0));
                    if ui.add(button).on_hover_text(tip).clicked() {
                        self.select_mode = !self.select_mode;
                    }
                }
            }
        });
        if self.clean_job.is_some() || self.result.is_some() {
            return;
        }
        if self.report.is_some() && !short && figures_apply {
            self.summary_cards(ui);
        }
        if let Some(job) = &self.scan_job {
            ui.label(
                RichText::new(format!(
                    "Scanning… {}, {}",
                    widgets::count(job.progress.items(), "file"),
                    format_bytes(job.progress.bytes())
                ))
                .color(p.muted),
            );
            crate::motion::busy_bar(ui);
        }
        let open = self.report.is_none() && layout != Breakpoint::Narrow;
        let view = self.module_view;
        let about = if layout == Breakpoint::Narrow {
            view.about_short
        } else {
            view.about
        };
        egui::CollapsingHeader::new(RichText::new(about).color(p.text2))
            .id_salt((self.id, "about"))
            .default_open(open)
            .show(ui, |ui| {
                for fact in view.facts {
                    ui.add(egui::Label::new(*fact).wrap());
                }
                egui::Grid::new((self.id, "details"))
                    .num_columns(2)
                    .spacing([16.0, 4.0])
                    .show(ui, |ui| {
                        for (k, v) in self.module.details() {
                            ui.label(RichText::new(k).color(p.muted));
                            // Values include folder names read from disk.
                            ui.add(egui::Label::new(widgets::display_text(&v)).wrap());
                            ui.end_row();
                        }
                    });
                for note in self.module.notes() {
                    ui.add(egui::Label::new(RichText::new(note).small().color(p.muted)).wrap());
                }
                if let Some(r) = &self.report
                    && !r.issues.is_empty()
                {
                    ui.label(
                        RichText::new(match r.issues.len() {
                            1 => "1 location could not be read".to_string(),
                            n => format!("{n} locations could not be read"),
                        })
                        .small()
                        .color(p.muted),
                    );
                }
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_scope_matches_overview_categories() {
        let home = Path::new("/h");
        assert!(StorageScope::Downloads.matches(Path::new("/h/Downloads/song.mp3"), home));
        assert!(!StorageScope::Music.matches(Path::new("/h/Downloads/song.mp3"), home));
        assert!(StorageScope::Music.matches(Path::new("/h/Music/song.mp3"), home));
        assert!(StorageScope::PhotosVideos.matches(Path::new("/h/Pictures/clip.mov"), home));
        assert!(!StorageScope::PhotosVideos.matches(Path::new("/h/Library/Caches/clip.mov"), home));
    }
    use rustclean_core::{Candidate, ScanTarget};
    use rustclean_safety::FileFingerprint;

    struct Stub;
    impl CleanupModule for Stub {
        fn title(&self) -> &str {
            "Stub"
        }
        fn refresh(&mut self) {}
        fn is_available(&self) -> bool {
            true
        }
        fn details(&self) -> Vec<(String, String)> {
            Vec::new()
        }
        fn notes(&self) -> Vec<String> {
            Vec::new()
        }
        fn prepare_scan(&self) -> ScanSpec {
            ScanSpec::new(Vec::new(), None)
        }
        fn active_warning(&self) -> Option<String> {
            None
        }
    }

    fn cand(name: &str, category: &str, class: SafetyClass) -> Candidate {
        Candidate {
            path: PathBuf::from(format!("/h/c/{name}")),
            size: 1,
            disk_usage: 1,
            category: category.into(),
            context: None,
            class,
            reason: None,
            fingerprint: FileFingerprint {
                size: 1,
                modified: None,
                inode: 0,
                device: 0,
            },
            target_root: PathBuf::from("/h/c"),
        }
    }

    /// a(Safe,A) b(Review,A) c(Protected,A) d(Safe,B)
    fn page() -> ScanPage {
        let mut p = ScanPage::new(
            "test",
            Box::new(Stub),
            PathBuf::from("/h"),
            ProtectionRules::for_home("/h"),
        );
        p.report = Some(ScanReport {
            candidates: vec![
                cand("a", "A", SafetyClass::Safe),
                cand("b", "A", SafetyClass::Review),
                cand("c", "A", SafetyClass::Protected),
                cand("d", "B", SafetyClass::Safe),
            ],
            ..Default::default()
        });
        p.selected = vec![false; 4];
        p.recommended = vec![false; 4];
        p.recompute_visible();
        p
    }

    fn removed_report(paths: &[&str]) -> CleanupReport {
        CleanupReport {
            session: "t".into(),
            dry_run: false,
            method: RemovalMethod::Trash,
            results: paths
                .iter()
                .map(|n| rustclean_core::ItemResult {
                    path: PathBuf::from(format!("/h/c/{n}")),
                    size: 1,
                    disk_usage: 1,
                    outcome: ItemOutcome::Removed { new_location: None },
                })
                .collect(),
            cancelled: false,
        }
    }

    fn finish_scan(p: &mut ScanPage, report: ScanReport, cancel: bool) {
        let job = Job::spawn("test-scan", egui::Context::default(), move |_| report).unwrap();
        if cancel {
            job.progress.cancel();
        }
        p.scan_job = Some(job);
        while p.scan_job.is_some() {
            p.poll_jobs();
            std::thread::yield_now();
        }
    }

    fn partial_report(cancelled: bool) -> ScanReport {
        ScanReport {
            candidates: vec![cand("new", "A", SafetyClass::Review)],
            cancelled,
            ..Default::default()
        }
    }

    #[test]
    fn a_cancelled_scan_keeps_the_previous_results_and_selection() {
        // Cancelled by the worker, and cancelled just after it finished.
        for (flag, click) in [(true, false), (false, true)] {
            let mut p = page();
            p.selected = vec![true, false, false, true];
            finish_scan(&mut p, partial_report(flag), click);
            assert_eq!(p.report.as_ref().unwrap().candidates.len(), 4);
            assert_eq!(p.selected, vec![true, false, false, true]);
            assert!(p.last_scan.is_none());
            assert!(p.take_event().is_none());
            assert_eq!(p.notice, Some("Scan cancelled. Previous results kept."));
        }
    }

    #[test]
    fn a_cancelled_first_scan_shows_no_results() {
        let mut p = page();
        p.report = None;
        finish_scan(&mut p, partial_report(true), false);
        assert!(p.report.is_none());
        assert!(p.summary().is_none());
        assert_eq!(p.notice, Some("Scan cancelled. No results."));
    }

    #[test]
    fn cancelling_at_either_stage_marks_the_report_cancelled() {
        let tmp = tempfile::tempdir().unwrap();
        let home = rustclean_safety::platform::canonicalize(tmp.path()).unwrap();
        let root = home.join("files");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("f"), b"x").unwrap();
        let spec = || {
            ScanSpec::new(
                vec![ScanTarget::new("A", root.clone(), SafetyClass::Review)],
                None,
            )
        };
        let rules = ProtectionRules::for_home(&home);

        // During the walk: post-processing never runs.
        let progress = Progress::new();
        progress.cancel();
        let mut walk = spec();
        walk.post_process = Some(Box::new(|_, _| panic!("must not run")));
        assert!(run_scan(rules.clone(), walk, &progress).cancelled);

        // During post-processing, even if the step does not say so itself.
        let mut post = spec();
        post.post_process = Some(Box::new(|r, p| {
            p.cancel();
            r
        }));
        assert!(run_scan(rules.clone(), post, &Progress::new()).cancelled);

        assert!(!run_scan(rules, spec(), &Progress::new()).cancelled);
    }

    #[test]
    fn select_shown_respects_filters_and_never_selects_locked_files() {
        let mut p = page();
        p.set_category_filter(Some("A".into()));
        p.set_visible_selected(true);
        assert_eq!(p.selected, vec![true, true, false, false]);
        // The selection survives a filter change and is reported as hidden.
        p.set_category_filter(Some("B".into()));
        assert_eq!(p.hidden_selected(), 2);
        p.set_visible_selected(false);
        assert_eq!(p.selected, vec![true, true, false, false]);
    }

    #[test]
    fn recommended_files_are_old_safe_files_only() {
        let mut p = page();
        let old = Some(SystemTime::now() - 3 * rustclean_core::DAY);
        let r = p.report.as_mut().unwrap();
        for c in &mut r.candidates {
            c.fingerprint.modified = old;
        }
        // "d" was just written: may be in use.
        r.candidates[3].fingerprint.modified = Some(SystemTime::now());
        let now = SystemTime::now();
        p.recommended = r
            .candidates
            .iter()
            .map(|c| rustclean_core::is_recommended(c, now))
            .collect();
        assert_eq!(p.recommended, vec![true, false, false, false]);
        assert_eq!(p.recommended_totals(), (1, 1));
        p.select_recommended();
        assert_eq!(p.selected, vec![true, false, false, false]);
        p.class_filter = ClassFilter::Recommended;
        p.recompute_visible();
        assert_eq!(p.visible, vec![0]);
        // Alignment survives a cleanup.
        p.forget_removed(&removed_report(&["b"]));
        assert_eq!(p.recommended, vec![true, false, false]);
    }

    #[test]
    fn selecting_from_anywhere_enters_select_mode() {
        let mut p = page();
        assert!(!p.select_mode, "lists start without checkboxes");
        // Filtering and "select shown" are plain list operations…
        p.set_category_filter(Some("A".into()));
        assert!(!p.select_mode);
        // …but choosing files from a pop-up or banner enters select mode.
        p.select_recommended();
        assert!(p.select_mode);
        p.select_mode = false;
        p.toggle_category("B", true);
        assert_eq!(p.selected, vec![false, false, false, true]);
    }

    #[test]
    fn detail_dialog_steps_through_the_filtered_list_only() {
        let mut p = page();
        p.set_category_filter(Some("A".into())); // a, b, c
        p.detail = Some(0);
        assert_eq!(p.neighbour(-1), None);
        assert_eq!(p.neighbour(1), Some(1));
        p.detail = Some(2);
        // "d" is in another category: never reached from here.
        assert_eq!(p.neighbour(1), None);
        // A file hidden by a filter change closes the dialog.
        p.set_category_filter(Some("B".into()));
        assert_eq!(p.detail, None);
        assert_eq!(p.neighbour(1), None);
    }

    #[test]
    fn detail_follows_the_same_file_after_cleanup() {
        let mut p = page();
        p.detail = Some(3); // "d"
        p.forget_removed(&removed_report(&["a"]));
        let r = p.report.as_ref().unwrap();
        assert_eq!(r.candidates.len(), 3);
        assert_eq!(r.candidates[p.detail.unwrap()].file_name(), "d");
        // The open file itself removed: the panel closes.
        p.forget_removed(&removed_report(&["d"]));
        assert_eq!(p.detail, None);
    }

    #[test]
    fn excluding_files_in_the_confirmation_shrinks_the_plan() {
        let mut p = page();
        p.selected = vec![true, true, false, true];
        p.open_confirm();
        assert_eq!(p.confirm.as_ref().unwrap().plan.items().len(), 3);
        p.confirm.as_mut().unwrap().review_ack = true;
        p.exclude_from_confirm(&[PathBuf::from("/h/c/b")]);
        let state = p.confirm.as_ref().unwrap();
        assert_eq!(state.plan.items().len(), 2);
        assert_eq!(state.plan.review_count(), 0);
        assert_eq!(p.selected, vec![true, false, false, true]);
        // Excluding everything closes the dialog.
        p.exclude_from_confirm(&[PathBuf::from("/h/c/a"), PathBuf::from("/h/c/d")]);
        assert!(p.confirm.is_none());
        assert!(p.selected.iter().all(|s| !s));
    }
}
