//! The Security page: startup items, running processes, the on-demand file
//! check and system protection status in one place.
//!
//! Everything here reports signals to review, never verdicts. The only action
//! that touches the user's files is moving a file-check finding to Quarantine,
//! which belongs to [`LocalScanPage`] and its confirmation. "Ignore", "Mark as
//! reviewed" and the History tab change only RustClean's own records.

mod detail;
mod history;
mod inventory;
mod overview;
mod state;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use egui::Ui;
use rustclean_core::StepState;
use rustclean_security::{
    Aliases, Change, Detection, Incident, PersistenceReport, ProcessReport, Severity, StartupState,
    Subject, correlate, resolve_programs, scan_processes_detailed, scan_startup,
};

use crate::antivirus_page::ProtectionView;
use crate::jobs::{Job, Poll};
use crate::local_scan_page::LocalScanPage;
use crate::theme;
use crate::widgets::{self, Tone};

#[cfg(test)]
pub use history::Confirm;
#[cfg(test)]
pub use inventory::View as InventoryView;
pub use overview::Counts;

/// One run of the startup and running-process checks.
pub struct Audit {
    pub persistence: PersistenceReport,
    pub processes: ProcessReport,
    pub detections: Vec<Detection>,
    /// Fingerprints of the startup items.
    pub startup: Vec<StartupState>,
    /// How each compares with the baseline; empty without a usable one.
    pub changes: BTreeMap<PathBuf, Change>,
    /// Startup programs reached through a link, for grouping.
    pub aliases: Aliases,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Overview,
    Inventory,
    Files,
    Protection,
    History,
}

/// What the details dialog is showing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selection {
    pub subject: Subject,
    /// `Some`: one rule, with previous/next over everything it matched.
    /// `None`: one item, with every signal on it.
    pub rule: Option<&'static str>,
}

pub fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Info => "Notice",
        Severity::Review => "Review",
        Severity::LookFirst => "Look first",
    }
}

fn severity_tone(severity: Severity) -> Tone {
    match severity {
        Severity::Info => Tone::Info,
        Severity::Review => Tone::Review,
        Severity::LookFirst => Tone::Protected,
    }
}

fn severity_pill(ui: &mut Ui, severity: Severity) {
    widgets::pill(ui, severity_label(severity), severity_tone(severity));
}

/// Shown on every tab. Worded so it cannot read as a result: see
/// `an_empty_result_is_not_called_safe`.
const SCOPE: &str = "RustClean has no database of known threats and no real-time protection.";

/// Where the baseline, ignore list and timeline live.
fn data_dir(home: &Path) -> PathBuf {
    // On Linux and Windows the real folder comes from environment variables,
    // not from `home`, so tests must never ask for it.
    if cfg!(test) {
        home.join("rustclean-test-data")
    } else {
        rustclean_safety::app_data_dir(home)
    }
}

pub struct SecurityPage {
    home: PathBuf,
    job: Option<Job<Audit>>,
    audit: Option<Audit>,
    last_scan: Option<SystemTime>,
    error: Option<String>,
    files: LocalScanPage,
    protection: ProtectionView,
    inventory: inventory::Inventory,
    tab: Tab,
    selected: Option<Selection>,
    /// The open incident, named by one of its signals. A signal's details
    /// open on top of it.
    incident: Option<Selection>,
    state: state::State,
    timeline_page: usize,
    confirm: Option<history::Confirm>,
}

impl SecurityPage {
    pub fn new(home: PathBuf) -> Self {
        Self {
            files: LocalScanPage::new(home.clone()),
            protection: ProtectionView::new(home.clone()),
            state: state::State::new(&data_dir(&home)),
            timeline_page: 0,
            confirm: None,
            home,
            job: None,
            audit: None,
            last_scan: None,
            error: None,
            inventory: inventory::Inventory::default(),
            tab: Tab::Overview,
            selected: None,
            incident: None,
        }
    }

    pub fn is_busy(&self) -> bool {
        self.job.is_some() || self.files.is_busy() || self.protection.is_busy()
    }

    /// Every detection from the checks that have run.
    fn detections(&self) -> impl Iterator<Item = &Detection> {
        let audit = self.audit.iter().flat_map(|a| &a.detections);
        let files = self
            .files
            .report()
            .into_iter()
            .flat_map(|r| r.findings.iter().map(|f| &f.detection));
        audit.chain(files)
    }

    /// Detections the user has not ignored: what is counted.
    fn active(&self) -> impl Iterator<Item = &Detection> {
        self.detections().filter(|d| !self.state.is_ignored(d))
    }

    /// Signals about the same program, highest priority first. Ignored
    /// detections are in none.
    fn incidents(&self) -> Vec<Incident<'_>> {
        let no_aliases = Aliases::new();
        let (startup, aliases) = self
            .audit
            .as_ref()
            .map_or((&[][..], &no_aliases), |a| (&a.startup[..], &a.aliases));
        correlate(
            self.detections(),
            startup,
            aliases,
            self.state.allowlist.ready(),
        )
    }

    /// `None` until startup items, processes or files have been checked.
    /// Ignored detections are not counted, and an incident counts once.
    pub fn counts(&self) -> Option<Counts> {
        (self.audit.is_some() || self.files.report().is_some())
            .then(|| overview::tally(self.active(), &self.incidents()))
    }

    /// Whether startup items and processes are being checked right now.
    pub fn is_checking(&self) -> bool {
        self.job.is_some()
    }

    /// (new, changed) startup items compared with the saved baseline.
    /// `None` until they are checked, or when there is no usable baseline.
    pub fn changes(&self) -> Option<(usize, usize)> {
        let audit = self.audit.as_ref()?;
        self.state.baseline.ready()?;
        Some(
            audit
                .changes
                .values()
                .fold((0, 0), |(new, changed), c| match c {
                    Change::New => (new + 1, changed),
                    Change::Changed { .. } => (new, changed + 1),
                    _ => (new, changed),
                }),
        )
    }

    /// The saved security timeline, oldest first.
    pub fn events(&self) -> &[rustclean_security::Event] {
        self.state.timeline.ready().map_or(&[], |t| &t.events)
    }

    /// (startup items, running processes, process paths unavailable).
    pub fn audit_sizes(&self) -> Option<(usize, usize, usize)> {
        self.audit.as_ref().map(|a| {
            (
                a.persistence.items.len(),
                a.processes.processes.len(),
                a.processes.unavailable_paths,
            )
        })
    }

    /// Sidebar text: how many detections are Review or higher, if the user
    /// wants it. Hidden when zero or nothing has been checked.
    pub fn badge(&self) -> Option<String> {
        if !self.protection.sidebar_badge() {
            return None;
        }
        let review = self.counts()?.review;
        (review > 0).then(|| review.to_string())
    }

    /// What an incident is about: its startup item if it has one.
    fn incident_name(&self, incident: &Incident) -> String {
        incident
            .detections
            .iter()
            .find(|d| matches!(d.subject, Subject::StartupItem(_)))
            .or(incident.detections.first())
            .map_or_else(String::new, |d| self.subject_name(&d.subject))
    }

    /// Short name of what a detection is about, safe to show.
    fn subject_name(&self, subject: &Subject) -> String {
        let file_name = |path: &std::path::Path| {
            widgets::display_text(
                &path
                    .file_name()
                    .unwrap_or(path.as_os_str())
                    .to_string_lossy(),
            )
        };
        match subject {
            Subject::StartupItem(definition) => self
                .audit
                .as_ref()
                .and_then(|a| {
                    a.persistence
                        .items
                        .iter()
                        .find(|i| &i.definition == definition)
                })
                .map_or_else(
                    || file_name(definition),
                    |i| widgets::display_text(&i.label),
                ),
            Subject::Process { pid, start, .. } => self
                .audit
                .as_ref()
                .and_then(|a| {
                    a.processes
                        .processes
                        .iter()
                        .find(|p| p.pid == *pid && p.start_time == *start)
                })
                .map_or_else(
                    || format!("PID {pid}"),
                    |p| format!("{} (PID {pid})", widgets::display_text(&p.name)),
                ),
            Subject::File(path) => file_name(path),
        }
    }

    /// Starts the startup and running-process checks on a worker thread.
    pub fn start_scan(&mut self, ctx: &egui::Context) {
        if self.job.is_some() {
            return;
        }
        let home = self.home.clone();
        match Job::spawn("security-scan", ctx.clone(), move |progress| {
            progress.step("Background items", StepState::Running);
            let startup = scan_startup(&home);
            let aliases = resolve_programs(&startup.items);
            let mut detections = startup.detections;
            progress.step("Background items", StepState::Done);
            progress.step("Running processes", StepState::Running);
            let (processes, found) = scan_processes_detailed(&home);
            detections.extend(found);
            progress.step("Running processes", StepState::Done);
            Audit {
                persistence: startup.report,
                processes,
                detections,
                startup: startup.items,
                changes: BTreeMap::new(),
                aliases,
            }
        }) {
            Ok(j) => {
                self.job = Some(j);
                self.error = None;
            }
            Err(e) => self.error = Some(format!("could not start scan: {e}")),
        }
    }

    /// Called every frame: runs the start-up protection check once if the
    /// user enabled it.
    pub fn tick(&mut self, ctx: &egui::Context) {
        self.protection.tick(ctx);
    }

    /// Compares a finished check with the baseline and shows it.
    fn receive(&mut self, mut audit: Audit) {
        self.state.audit_finished(&mut audit);
        self.audit = Some(audit);
        self.last_scan = Some(SystemTime::now());
        self.selected = None;
        self.incident = None;
    }

    pub fn poll_jobs(&mut self) {
        self.files.poll_jobs();
        if self.files.take_new_report()
            && let Some(report) = self.files.report()
        {
            self.state
                .files_checked(report.findings.iter().map(|f| &f.detection));
        }
        if let Some(moved) = self.files.take_quarantined() {
            self.state.quarantined(&moved);
        }
        self.protection.poll_jobs();
        if let Some(job) = &self.job {
            match job.poll() {
                Poll::Pending => {}
                Poll::Done(audit) => {
                    self.job = None;
                    self.receive(audit);
                }
                Poll::Crashed => {
                    self.job = None;
                    self.error = Some("The security scan stopped unexpectedly.".into());
                }
            }
        }
    }

    pub fn ui(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        if self.is_busy() {
            ctx.request_repaint_after(Duration::from_millis(150));
        }
        let audit_tab = matches!(self.tab, Tab::Overview | Tab::Inventory);
        let busy = self.job.is_some();
        let mut start = false;
        let title = "Security Center";
        let subtitle = Some("Checks you run. Nothing changes unless you confirm.");
        if audit_tab {
            widgets::header_with_action(ui, Some("Protection"), title, subtitle, |ui| {
                if busy {
                    ui.spinner();
                } else if ui
                    .add(theme::primary_button(ui, "Run security scan"))
                    .clicked()
                {
                    start = true;
                }
            });
        } else {
            // The other tabs have their own buttons; an empty action row
            // would leave a gap on narrow windows.
            widgets::page_header(ui, Some("Protection"), title, subtitle);
        }
        if start {
            self.start_scan(&ctx);
        }
        let muted = theme::palette(ui).muted;
        ui.add(egui::Label::new(egui::RichText::new(SCOPE).small().color(muted)).wrap());
        ui.horizontal_wrapped(|ui| {
            for (tab, label) in [
                (Tab::Overview, "Overview"),
                (Tab::Inventory, "Startup & processes"),
                (Tab::Files, "File scan"),
                (Tab::Protection, "System protection"),
                (Tab::History, "History"),
            ] {
                ui.selectable_value(&mut self.tab, tab, label);
            }
        });
        ui.add_space(8.0);
        if let Some(e) = &self.state.error {
            widgets::error(ui, widgets::display_text(e));
            ui.add_space(6.0);
        }
        // The History tab explains each damaged file itself.
        if self.tab != Tab::History && !self.state.damaged().is_empty() {
            widgets::callout(
                ui,
                "Some saved security records could not be read, so they are not being used.",
                Tone::Review,
            );
            if ui.button("See History").clicked() {
                self.tab = Tab::History;
            }
            ui.add_space(6.0);
        }
        if audit_tab {
            if let Some(job) = &self.job {
                let steps = job.progress.steps();
                if steps.is_empty() {
                    crate::motion::skeleton(ui, 3);
                } else {
                    crate::motion::checklist(ui, &steps);
                }
            }
            if let Some(e) = &self.error {
                widgets::error(ui, widgets::display_text(e));
            }
        }
        match self.tab {
            Tab::Overview => match overview::ui(ui, self) {
                Some(overview::Action::Open(selection)) => self.selected = Some(selection),
                Some(overview::Action::OpenIncident(anchor)) => self.incident = Some(anchor),
                Some(overview::Action::Go(tab)) => self.tab = tab,
                None => {}
            },
            Tab::Inventory => {
                if let Some(selection) = self.inventory.ui(
                    ui,
                    &self.home,
                    self.audit.as_ref(),
                    &self.state,
                    &mut self.error,
                ) {
                    self.selected = Some(selection);
                }
            }
            Tab::Files => {
                if let Some(selection) = self.files.ui(ui, self.state.allowlist.ready()) {
                    self.selected = Some(selection);
                }
            }
            Tab::Protection => self.protection.ui(ui),
            Tab::History => {
                let mut timeline_page = self.timeline_page;
                let action = history::ui(ui, self, &mut timeline_page);
                self.timeline_page = timeline_page;
                match action {
                    Some(history::Action::Open(selection)) => self.selected = Some(selection),
                    Some(history::Action::StopIgnoring(key)) => self.state.stop_ignoring(&key),
                    Some(history::Action::Ask(confirm)) => self.confirm = Some(confirm),
                    None => {}
                }
            }
        }
        let dialog = if self.selected.is_some() {
            detail::show(&ctx, self)
        } else {
            detail::show_incident(&ctx, self)
        };
        match dialog {
            Some(detail::Action::Close) => self.selected = None,
            Some(detail::Action::CloseIncident) => self.incident = None,
            Some(detail::Action::Select(selection)) => self.selected = Some(selection),
            Some(detail::Action::Quarantine(finding)) => {
                self.selected = None;
                self.incident = None;
                // The result of the move is reported on the File scan tab.
                self.tab = Tab::Files;
                self.files.request_quarantine(finding);
            }
            Some(detail::Action::Ignore(detection)) => self.state.ignore(&detection),
            Some(detail::Action::StopIgnoring(key)) => self.state.stop_ignoring(&key),
            Some(detail::Action::Review(definition)) => {
                if let Some(audit) = &mut self.audit {
                    self.state.review(audit, &definition);
                }
            }
            None => {}
        }
        self.files.confirm_ui(&ctx);
        if let Some(confirm) = self.confirm
            && let Some(go) = history::confirm_ui(&ctx, self, confirm)
        {
            self.confirm = None;
            if go {
                self.apply_confirmed(confirm);
            }
        }
    }

    fn apply_confirmed(&mut self, confirm: history::Confirm) {
        match confirm {
            history::Confirm::ResetBaseline => {
                if let Some(audit) = &mut self.audit {
                    self.state.reset_baseline(audit);
                }
            }
            history::Confirm::ClearTimeline => self.state.clear_timeline(),
            history::Confirm::Rebuild(file) => self.state.rebuild(file, self.audit.as_mut()),
        }
    }
}

#[cfg(test)]
impl SecurityPage {
    /// Shows prepared results without scanning anything.
    pub fn set_results_for_test(
        &mut self,
        audit: Option<Audit>,
        files: Option<rustclean_security::LocalScanReport>,
        protection: Option<rustclean_security::ProtectionReport>,
    ) {
        self.last_scan = audit.as_ref().map(|_| SystemTime::now());
        self.audit = audit;
        self.files.set_report_for_test(files);
        self.protection.set_report_for_test(protection);
        self.selected = None;
        self.incident = None;
        self.error = None;
    }

    /// Shows prepared saved records without reading or writing anything.
    pub fn set_records_for_test(
        &mut self,
        baseline: rustclean_security::Loaded<rustclean_security::Baseline>,
        allowlist: rustclean_security::Loaded<rustclean_security::Allowlist>,
        timeline: rustclean_security::Loaded<rustclean_security::Timeline>,
    ) {
        self.state.baseline = baseline;
        self.state.allowlist = allowlist;
        self.state.timeline = timeline;
        self.state.error = None;
        self.confirm = None;
    }

    pub fn changed_only_for_test(&mut self, on: bool) {
        self.inventory.changed_only = on;
    }

    pub fn ask_for_test(&mut self, confirm: Option<Confirm>) {
        self.confirm = confirm;
    }

    pub fn show_for_test(&mut self, tab: Tab) {
        self.tab = tab;
    }

    pub fn inventory_for_test(&mut self, view: InventoryView) {
        self.tab = Tab::Inventory;
        self.inventory.view = view;
    }

    /// Opens the details of the first detection of `rule`, or closes them.
    pub fn detail_for_test(&mut self, rule: Option<&str>) {
        self.selected = rule.and_then(|id| {
            self.detections()
                .find(|d| d.rule.id == id)
                .map(|d| Selection {
                    subject: d.subject.clone(),
                    rule: Some(d.rule.id),
                })
        });
    }

    /// Opens the details of the first incident, or closes them.
    pub fn incident_for_test(&mut self, open: bool) {
        self.selected = None;
        self.incident = self
            .incidents()
            .first()
            .filter(|_| open)
            .map(|i| overview::anchor(i));
    }

    pub fn confirm_for_test(&mut self, open: bool) {
        let finding = self.files.report().and_then(|r| r.findings.first());
        match finding.cloned().filter(|_| open) {
            Some(finding) => self.files.request_quarantine(finding),
            None => self.files.cancel_quarantine_for_test(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_kittest::Harness;
    use egui_kittest::kittest::{NodeT, Queryable};
    use rustclean_core::Progress;
    use rustclean_security::rules::{persistence, process};
    use rustclean_security::{
        EventKind, EvidenceKind, Finding, PersistenceItem, ProcessFinding, RuleMeta,
        RunningProcess, Source, scan_selected,
    };

    fn detection(rule: &'static RuleMeta, subject: Subject) -> Detection {
        Detection {
            rule,
            subject,
            evidence: Vec::new(),
            content_hash: None,
        }
    }

    fn startup(rule: &'static RuleMeta, name: &str) -> Detection {
        detection(
            rule,
            Subject::StartupItem(PathBuf::from("/fixture").join(name)),
        )
    }

    fn running(rule: &'static RuleMeta, pid: u32) -> Detection {
        detection(
            rule,
            Subject::Process {
                pid,
                start: 1,
                exe: Some(PathBuf::from("/fixture/tool")),
            },
        )
    }

    fn audit(detections: Vec<Detection>) -> Audit {
        Audit {
            persistence: PersistenceReport::default(),
            processes: ProcessReport::default(),
            detections,
            startup: Vec::new(),
            changes: BTreeMap::new(),
            aliases: Aliases::new(),
        }
    }

    fn page(home: &std::path::Path) -> SecurityPage {
        let mut page = SecurityPage::new(home.to_path_buf());
        // Never depend on settings saved in the real profile.
        page.protection.reset_settings_for_test();
        page
    }

    #[test]
    fn badge_counts_review_and_higher_only() {
        let tmp = tempfile::tempdir().unwrap();
        let mut page = page(tmp.path());
        assert_eq!(page.badge(), None, "not checked yet");
        assert!(page.counts().is_none());

        page.set_results_for_test(Some(audit(Vec::new())), None, None);
        assert_eq!(page.badge(), None, "nothing found");

        page.set_results_for_test(
            Some(audit(vec![running(&process::PATH_UNAVAILABLE, 1)])),
            None,
            None,
        );
        assert_eq!(page.badge(), None, "notices are not counted");

        page.set_results_for_test(
            Some(audit(vec![
                running(&process::PATH_UNAVAILABLE, 1),
                running(&process::HIDDEN_EXECUTABLE, 2),
                running(&process::HIDDEN_EXECUTABLE, 3),
                startup(&persistence::INLINE_SCRIPT, "a.plist"),
            ])),
            None,
            None,
        );
        assert_eq!(page.badge().as_deref(), Some("3"));

        page.protection.hide_sidebar_badge_for_test();
        assert_eq!(page.badge(), None, "the user turned the badge off");
    }

    #[test]
    fn file_findings_count_even_without_a_startup_check() {
        let tmp = tempfile::tempdir().unwrap();
        let home = rustclean_safety::platform::canonicalize(tmp.path()).unwrap();
        std::fs::write(home.join(".sample.sh"), b"echo sample\n").unwrap();
        let report = scan_selected(&home, &home.join(".sample.sh"), &Progress::new()).unwrap();
        let mut page = page(&home);
        page.set_results_for_test(None, Some(report), None);
        assert_eq!(page.badge().as_deref(), Some("1"));
    }

    fn open(page: SecurityPage) -> Harness<'static, SecurityPage> {
        let mut harness = Harness::builder()
            .with_size([900.0, 900.0])
            .build_ui_state(|ui, page: &mut SecurityPage| page.ui(ui), page);
        harness.run();
        harness
    }

    #[test]
    fn startup_and_process_details_never_offer_quarantine() {
        let tmp = tempfile::tempdir().unwrap();
        let home = rustclean_safety::platform::canonicalize(tmp.path()).unwrap();
        // The subjects are real, quarantinable-looking files: the subject
        // type alone must rule the action out.
        let script = home.join("Downloads/.sample.sh");
        std::fs::create_dir_all(script.parent().unwrap()).unwrap();
        std::fs::write(&script, b"echo sample\n").unwrap();
        let from_startup = detection(
            &persistence::HIDDEN_NAME,
            Subject::StartupItem(script.clone()),
        );
        let from_process = detection(
            &process::HIDDEN_EXECUTABLE,
            Subject::Process {
                pid: 7,
                start: 1,
                exe: Some(script.clone()),
            },
        );
        let report = scan_selected(&home, &script, &Progress::new()).unwrap();
        let file_rule = report.findings[0].detection.rule.id;
        let mut page = page(&home);
        page.set_results_for_test(
            Some(audit(vec![from_startup.clone(), from_process.clone()])),
            Some(report),
            None,
        );
        for subject in [&from_startup.subject, &from_process.subject] {
            assert!(matches!(
                detail::quarantine_offer(&page.files, subject),
                detail::QuarantineOffer::NotOffered
            ));
        }

        let mut harness = open(page);
        for rule in ["PER-003", "PROC-001"] {
            harness.state_mut().detail_for_test(Some(rule));
            harness.run();
            assert!(harness.query_by_label(rule).is_some(), "{rule} not open");
            assert!(harness.query_by_label("Copy path").is_some());
            assert!(
                harness.query_by_label("Review quarantine…").is_none(),
                "{rule} offered quarantine"
            );
        }

        // The same file reached through the file check does offer it.
        harness.state_mut().detail_for_test(Some(file_rule));
        harness.run();
        harness.get_by_label("Review quarantine…").click();
        harness.run();
        assert_eq!(harness.state().tab, Tab::Files);
        assert!(harness.state().selected.is_none());
        // It only opens the existing confirmation; nothing moved.
        assert!(harness.query_by_label("Review quarantine action").is_some());
        assert!(script.exists());
    }

    #[test]
    fn refused_file_finding_explains_why_in_the_details() {
        let tmp = tempfile::tempdir().unwrap();
        let home = rustclean_safety::platform::canonicalize(tmp.path()).unwrap();
        let script = home.join("Documents/.sample.sh");
        std::fs::create_dir_all(script.parent().unwrap()).unwrap();
        std::fs::write(&script, b"echo sample\n").unwrap();
        let report = scan_selected(&home, &script, &Progress::new()).unwrap();
        let rule = report.findings[0].detection.rule.id;
        let mut page = page(&home);
        page.set_results_for_test(None, Some(report), None);
        assert!(matches!(
            detail::quarantine_offer(&page.files, &Subject::File(script)),
            detail::QuarantineOffer::Refused(_)
        ));
        page.detail_for_test(Some(rule));
        let harness = open(page);
        assert!(
            harness
                .query_by_label_contains("Quarantine unavailable")
                .is_some()
        );
    }

    #[test]
    fn details_of_a_vanished_detection_close() {
        let tmp = tempfile::tempdir().unwrap();
        let mut page = page(tmp.path());
        page.set_results_for_test(Some(audit(Vec::new())), None, None);
        page.selected = Some(Selection {
            subject: Subject::File(PathBuf::from("/fixture/gone")),
            rule: Some("FILE-003"),
        });
        let harness = open(page);
        assert!(harness.state().selected.is_none());
    }

    #[test]
    fn untrusted_startup_item_text_is_sanitized_for_display_only() {
        let definition = PathBuf::from("/fixture/def\u{202E}file.plist");
        let mut unread = detection(
            &persistence::UNREADABLE,
            Subject::StartupItem(definition.clone()),
        );
        unread.evidence = vec![(EvidenceKind::ReadError, "evi\u{202E}dence".into())];
        let tmp = tempfile::tempdir().unwrap();
        let mut page = page(tmp.path());
        page.set_results_for_test(
            Some(Audit {
                persistence: PersistenceReport {
                    items: vec![PersistenceItem {
                        source: Source::UserLaunchAgent,
                        label: "la\u{202E}bel".into(),
                        definition: definition.clone(),
                        program: Some(PathBuf::from("/fixture/pro\u{2066}gram")),
                        arguments: vec!["argu\u{7}ment".into()],
                        runs_at_load: false,
                        disabled: false,
                        findings: vec![Finding::Unreadable("rea\u{202E}son".into())],
                    }],
                    unreadable_locations: vec![PathBuf::from("/fixture/loca\u{202E}tion")],
                },
                processes: ProcessReport::default(),
                detections: vec![unread],
                startup: Vec::new(),
                changes: BTreeMap::new(),
                aliases: Aliases::new(),
            }),
            None,
            None,
        );
        page.inventory_for_test(InventoryView::Startup);
        page.selected = Some(Selection {
            subject: Subject::StartupItem(definition.clone()),
            rule: None,
        });
        let harness = open(page);
        for shown in [
            "label", "deffile", "program", "argument", "reason", "location", "evidence",
        ] {
            assert!(
                harness.query_all_by_label_contains(shown).next().is_some(),
                "{shown} not shown"
            );
        }
        for hidden in ['\u{202E}', '\u{2066}', '\u{7}'] {
            assert!(
                harness
                    .query_all_by_label_contains(&hidden.to_string())
                    .next()
                    .is_none(),
                "{hidden:?} was shown"
            );
        }
        let audit = harness.state().audit.as_ref().unwrap();
        assert_eq!(audit.persistence.items[0].definition, definition);
    }

    #[test]
    fn process_rows_and_overview_sanitize_names() {
        let tmp = tempfile::tempdir().unwrap();
        let mut page = page(tmp.path());
        page.set_results_for_test(
            Some(Audit {
                persistence: PersistenceReport::default(),
                processes: ProcessReport {
                    processes: vec![RunningProcess {
                        pid: 7,
                        parent_pid: Some(1),
                        start_time: 1,
                        name: "pro\u{202E}cname".into(),
                        executable: Some(PathBuf::from("/fixture/tool")),
                        findings: vec![ProcessFinding::HiddenExecutable],
                    }],
                    unavailable_paths: 0,
                },
                detections: vec![running(&process::HIDDEN_EXECUTABLE, 7)],
                startup: Vec::new(),
                changes: BTreeMap::new(),
                aliases: Aliases::new(),
            }),
            None,
            None,
        );
        let mut harness = open(page);
        for tab in [Tab::Overview, Tab::Inventory] {
            harness.state_mut().show_for_test(tab);
            harness.state_mut().inventory.view = InventoryView::Processes;
            harness.run();
            assert!(harness.query_all_by_label_contains("proc").next().is_some());
            assert!(
                harness
                    .query_all_by_label_contains("\u{202E}")
                    .next()
                    .is_none()
            );
        }
    }

    #[test]
    fn every_tab_says_what_the_checks_are_not() {
        let tmp = tempfile::tempdir().unwrap();
        let mut page = page(tmp.path());
        // Prepared, so opening the tab does not run the real system check.
        page.set_results_for_test(
            None,
            None,
            Some(rustclean_security::ProtectionReport {
                checks: Vec::new(),
                notes: Vec::new(),
            }),
        );
        let mut harness = open(page);
        for tab in [
            Tab::Overview,
            Tab::Inventory,
            Tab::Files,
            Tab::Protection,
            Tab::History,
        ] {
            harness.state_mut().show_for_test(tab);
            harness.run();
            assert!(harness.query_by_label(SCOPE).is_some(), "{tab:?}");
            for claim in ["virus-free", "You are safe", "No threats"] {
                assert!(
                    harness.query_all_by_label_contains(claim).next().is_none(),
                    "{claim} shown on {tab:?}"
                );
            }
        }
    }

    #[test]
    fn unchecked_tabs_say_so() {
        let tmp = tempfile::tempdir().unwrap();
        let mut page = page(tmp.path());
        page.inventory_for_test(InventoryView::Startup);
        let mut harness = open(page);
        harness.get_by_label("Run security scan to list everything that starts automatically.");
        harness
            .state_mut()
            .inventory_for_test(InventoryView::Processes);
        harness.run();
        harness.get_by_label("Run security scan to inspect running processes.");
        harness.state_mut().show_for_test(Tab::History);
        harness.run();
        harness.get_by_label("Nothing recorded yet.");
        harness.get_by_label("Nothing is ignored.");
    }

    /// Wording rule: results are signals, never a verdict.
    #[test]
    fn an_empty_result_is_not_called_safe() {
        let tmp = tempfile::tempdir().unwrap();
        let mut page = page(tmp.path());
        page.set_results_for_test(Some(audit(Vec::new())), None, None);
        let harness = open(page);
        assert!(
            harness
                .query_by_label("No matching signals in what was checked")
                .is_some()
        );
        for word in ["safe", "Safe", "protected", "malware"] {
            assert!(
                harness.query_all_by_label_contains(word).next().is_none(),
                "{word} shown"
            );
        }
    }

    /// A startup check of made-up items: (name, definition, program), where
    /// the numbers stand for file contents. Each item also has one ordinary
    /// signal, so there is something the baseline must not hide.
    fn compared(items: &[(&str, u8, Option<u8>)]) -> Audit {
        let mut audit = audit(Vec::new());
        for (name, definition, program) in items {
            let path = PathBuf::from("/fixture").join(name);
            let state = StartupState {
                definition: path.clone(),
                program: Some(PathBuf::from("/fixture/tool")),
                definition_hash: Some([*definition; 32]),
                program_hash: program.map(|p| [p; 32]),
            };
            let mut found = detection(
                &persistence::INLINE_SCRIPT,
                Subject::StartupItem(path.clone()),
            );
            found.content_hash = state.combined();
            audit.detections.push(found);
            audit.persistence.items.push(PersistenceItem {
                source: Source::UserLaunchAgent,
                label: (*name).into(),
                definition: path,
                program: state.program.clone(),
                arguments: Vec::new(),
                runs_at_load: true,
                disabled: false,
                findings: vec![Finding::InlineScript("sh".into())],
            });
            audit.startup.push(state);
        }
        audit
    }

    fn rules_found(page: &SecurityPage) -> Vec<(&'static str, String)> {
        let mut found: Vec<_> = page
            .detections()
            .map(|d| (d.rule.id, page.subject_name(&d.subject)))
            .collect();
        found.sort();
        found
    }

    fn events(page: &SecurityPage, kind: EventKind) -> usize {
        page.state
            .timeline
            .ready()
            .map_or(0, |t| t.events.iter().filter(|e| e.kind == kind).count())
    }

    fn found(list: &[(&'static str, &str)]) -> Vec<(&'static str, String)> {
        list.iter().map(|(r, n)| (*r, n.to_string())).collect()
    }

    #[test]
    fn the_baseline_changes_only_when_the_user_says_so() {
        let tmp = tempfile::tempdir().unwrap();
        let mut page = page(tmp.path());
        page.receive(compared(&[("a", 1, Some(1))]));
        // First run: recorded, nothing "new", and the ordinary signal stays.
        assert_eq!(rules_found(&page), found(&[("PER-004", "a")]));
        assert!(page.state.baseline.ready().is_some());

        let later = || compared(&[("a", 1, Some(2)), ("b", 1, Some(1))]);
        let expected = found(&[
            ("PER-004", "a"),
            ("PER-004", "b"),
            ("PER-010", "b"),
            ("PER-011", "a"),
        ]);
        // Checking again does not absorb the change.
        for _ in 0..2 {
            page.receive(later());
            assert_eq!(rules_found(&page), expected);
        }
        // All four are about one program, so they count as one incident.
        assert_eq!(page.active().count(), 4);
        assert_eq!(page.badge().as_deref(), Some("1"));
        assert_eq!(page.incidents()[0].priority, Severity::LookFirst);
        // ... and each new signal is in the timeline once, however often it
        // is seen. "a" now has different contents, so its old signal is a
        // new one too: the first, then the four above.
        assert_eq!(events(&page, EventKind::NewDetection), 5);

        page.selected = Some(Selection {
            subject: Subject::StartupItem("/fixture/a".into()),
            rule: Some("PER-011"),
        });
        let mut harness = open(page);
        harness.get_by_label("Mark as reviewed").click();
        harness.run();
        let page = harness.state_mut();
        assert!(page.selected.is_none(), "its signal is gone");
        assert_eq!(
            rules_found(page),
            found(&[("PER-004", "a"), ("PER-004", "b"), ("PER-010", "b")])
        );
        assert_eq!(events(page, EventKind::Reviewed), 1);

        // Reset needs the dialog; cancelling changes nothing.
        page.show_for_test(Tab::History);
        harness.run();
        harness.get_by_label("Reset baseline…").click();
        harness.run();
        harness.get_by_label("Cancel").click();
        harness.run();
        assert_eq!(rules_found(harness.state()).len(), 3);
        harness.get_by_label("Reset baseline…").click();
        harness.run();
        harness.get_by_label("Reset baseline").click();
        harness.run();
        let page = harness.state_mut();
        assert_eq!(
            rules_found(page),
            found(&[("PER-004", "a"), ("PER-004", "b")])
        );
        assert_eq!(events(page, EventKind::BaselineReset), 1);
        page.receive(later());
        assert_eq!(rules_found(page).len(), 2, "the reset was saved");
    }

    #[test]
    fn an_unreadable_location_is_not_reported_as_a_change() {
        let tmp = tempfile::tempdir().unwrap();
        let mut page = page(tmp.path());
        page.receive(compared(&[("a", 1, Some(1))]));
        let recorded = page.state.baseline.clone();
        let mut blind = compared(&[]);
        blind.persistence.unreadable_locations = vec![PathBuf::from("/fixture")];
        page.receive(blind);
        assert!(rules_found(&page).is_empty());
        assert_eq!(page.state.baseline, recorded);
        page.receive(compared(&[("a", 1, Some(1))]));
        assert_eq!(rules_found(&page), found(&[("PER-004", "a")]));
    }

    #[test]
    fn ignored_signals_leave_the_count_but_stay_listed() {
        let tmp = tempfile::tempdir().unwrap();
        let mut page = page(tmp.path());
        page.receive(compared(&[("a", 1, Some(1)), ("b", 1, Some(1))]));
        assert_eq!(page.badge().as_deref(), Some("2"));
        page.selected = Some(Selection {
            subject: Subject::StartupItem("/fixture/a".into()),
            rule: Some("PER-004"),
        });
        let mut harness = open(page);
        harness.get_by_label("Ignore").click();
        harness.run();
        assert_eq!(harness.state().badge().as_deref(), Some("1"));
        assert_eq!(harness.state().counts().unwrap().review, 1);
        // Marked, not removed.
        assert_eq!(rules_found(harness.state()).len(), 2);
        assert!(harness.query_by_label("Stop ignoring").is_some());

        harness.state_mut().selected = None;
        harness.state_mut().show_for_test(Tab::History);
        harness.run();
        assert!(harness.query_by_label("Ignored (1)").is_some());
        assert_eq!(events(harness.state(), EventKind::Ignored), 1);

        // A new app run reads it back; a change to the program revives it.
        let mut again = self::page(tmp.path());
        again.receive(compared(&[("a", 1, Some(1)), ("b", 1, Some(1))]));
        assert_eq!(again.badge().as_deref(), Some("1"));
        again.receive(compared(&[("a", 1, Some(7)), ("b", 1, Some(1))]));
        // PER-004 on both again, plus "changed": one program, so one incident.
        assert_eq!(again.active().count(), 3);
        assert_eq!(again.incidents().len(), 1);
        assert_eq!(again.badge().as_deref(), Some("1"));

        harness.get_by_label("Stop ignoring").click();
        harness.run();
        assert_eq!(harness.state().badge().as_deref(), Some("2"));
        assert!(harness.query_by_label("Ignored (0)").is_some());
        assert_eq!(events(harness.state(), EventKind::Unignored), 1);
    }

    #[test]
    fn everything_ignored_is_not_called_empty() {
        let tmp = tempfile::tempdir().unwrap();
        let mut page = page(tmp.path());
        page.receive(compared(&[("a", 1, Some(1))]));
        let found = page.detections().next().unwrap().clone();
        page.state.ignore(&found);
        assert_eq!(page.badge(), None);
        let mut harness = open(page);
        assert!(
            harness
                .query_by_label("Nothing to look at apart from ignored signals")
                .is_some()
        );
        harness.get_by_label("See ignored").click();
        harness.run();
        assert!(harness.query_by_label("Ignored (1)").is_some());
    }

    #[test]
    fn ignore_is_disabled_with_a_reason_without_a_fingerprint() {
        let tmp = tempfile::tempdir().unwrap();
        let mut page = page(tmp.path());
        page.receive(compared(&[("a", 1, None)]));
        page.detail_for_test(Some("PER-004"));
        let mut harness = open(page);
        assert!(
            harness
                .get_by_label("Ignore")
                .accesskit_node()
                .is_disabled()
        );
        assert!(
            harness
                .query_by_label_contains("program it starts could not be fingerprinted")
                .is_some()
        );
        harness.get_by_label("Ignore").click();
        harness.run();
        assert_eq!(harness.state().badge().as_deref(), Some("1"));
    }

    #[test]
    fn ignoring_a_file_finding_does_not_change_quarantine() {
        let tmp = tempfile::tempdir().unwrap();
        let home = rustclean_safety::platform::canonicalize(tmp.path()).unwrap();
        for (relative, offered) in [
            ("Downloads/.sample.sh", true),
            ("Documents/.sample.sh", false),
        ] {
            let script = home.join(relative);
            std::fs::create_dir_all(script.parent().unwrap()).unwrap();
            std::fs::write(&script, b"echo sample\n").unwrap();
            let report = scan_selected(&home, &script, &Progress::new()).unwrap();
            let found = report.findings[0].detection.clone();
            let mut page = page(&home);
            page.set_results_for_test(None, Some(report), None);
            page.state.ignore(&found);
            assert!(page.state.is_ignored(&found));
            assert_eq!(page.badge(), None);
            let offer = detail::quarantine_offer(&page.files, &found.subject);
            assert_eq!(
                matches!(offer, detail::QuarantineOffer::Offered(_)),
                offered,
                "{relative}"
            );
            assert!(script.exists());

            // New contents, so the finding counts again.
            std::fs::write(&script, b"echo something else\n").unwrap();
            let report = scan_selected(&home, &script, &Progress::new()).unwrap();
            page.set_results_for_test(None, Some(report), None);
            assert_eq!(page.badge().as_deref(), Some("1"));
        }
    }

    #[test]
    fn damaged_records_are_left_alone_until_the_user_confirms() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = data_dir(tmp.path()).join("security");
        std::fs::create_dir_all(&dir).unwrap();
        for name in ["baseline.json", "allowlist.json"] {
            std::fs::write(dir.join(name), b"{ damaged").unwrap();
        }
        let mut page = page(tmp.path());
        page.receive(compared(&[("a", 1, Some(1))]));
        let found = page.detections().next().unwrap().clone();
        page.state.ignore(&found);
        assert!(page.state.error.is_some());
        assert_eq!(page.badge().as_deref(), Some("1"), "nothing is ignored");
        assert_eq!(rules_found(&page).len(), 1, "no comparison");
        for name in ["baseline.json", "allowlist.json"] {
            assert_eq!(std::fs::read(dir.join(name)).unwrap(), b"{ damaged");
        }

        let mut harness = open(page);
        assert!(
            harness
                .query_by_label_contains("could not be read")
                .is_some()
        );
        harness.get_by_label("See History").click();
        harness.run();
        harness.get_by_label("Start a new baseline…").click();
        harness.run();
        assert_eq!(
            std::fs::read(dir.join("baseline.json")).unwrap(),
            b"{ damaged"
        );
        harness.get_by_label("Keep a copy and start new").click();
        harness.run();
        assert!(harness.state().state.baseline.ready().is_some());
        let kept: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| n.starts_with("baseline.json.corrupt-"))
            .collect();
        assert_eq!(kept.len(), 1);
        assert_eq!(std::fs::read(dir.join(&kept[0])).unwrap(), b"{ damaged");
        // The other damaged file still waits for its own confirmation.
        assert_eq!(
            std::fs::read(dir.join("allowlist.json")).unwrap(),
            b"{ damaged"
        );
    }

    #[test]
    fn clearing_the_timeline_needs_confirmation() {
        let tmp = tempfile::tempdir().unwrap();
        let mut page = page(tmp.path());
        page.receive(compared(&[("a", 1, Some(1))]));
        page.show_for_test(Tab::History);
        let mut harness = open(page);
        harness.get_by_label("Clear timeline…").click();
        harness.run();
        assert_eq!(events(harness.state(), EventKind::NewDetection), 1);
        harness.get_by_label("Clear timeline").click();
        harness.run();
        assert_eq!(events(harness.state(), EventKind::NewDetection), 0);
    }

    /// A new startup item in an unusual place whose program is running: three
    /// signals about one program, and an unrelated one.
    fn related(program: &std::path::Path) -> Audit {
        let definition = PathBuf::from("/fixture/agent.plist");
        let mut audit = audit(vec![
            detection(
                &persistence::UNUSUAL_LOCATION,
                Subject::StartupItem(definition.clone()),
            ),
            detection(
                &persistence::NEW_SINCE_BASELINE,
                Subject::StartupItem(definition.clone()),
            ),
            detection(
                &process::UNUSUAL_LOCATION,
                Subject::Process {
                    pid: 7,
                    start: 1,
                    exe: Some(program.to_path_buf()),
                },
            ),
            startup(&persistence::INLINE_SCRIPT, "other.plist"),
        ]);
        for d in &mut audit.detections {
            if matches!(d.subject, Subject::StartupItem(_)) {
                d.content_hash = Some([5; 32]);
            }
        }
        audit.startup.push(StartupState {
            definition,
            program: Some(program.to_path_buf()),
            definition_hash: Some([1; 32]),
            program_hash: Some([2; 32]),
        });
        audit
    }

    #[test]
    fn an_incident_is_counted_once_and_lists_each_signal() {
        let tmp = tempfile::tempdir().unwrap();
        let mut page = page(tmp.path());
        page.set_results_for_test(Some(related("/fixture/tool".as_ref())), None, None);
        assert_eq!(page.badge().as_deref(), Some("2"));
        assert_eq!(
            page.counts(),
            Some(Counts {
                review: 2,
                notices: 0
            })
        );

        let mut harness = open(page);
        assert!(harness.query_by_label("2 things to look at").is_some());
        assert_eq!(harness.state().incidents()[0].priority, Severity::LookFirst);
        assert!(
            harness
                .query_by_label_contains("independent clues agree")
                .is_some()
        );
        // Only the unrelated signal still has a card of its own.
        assert!(harness.query_all_by_label("Details").count() == 1);

        harness.get_by_label("See signals").click();
        harness.run();
        for id in ["PER-002", "PER-010", "PROC-003"] {
            assert!(
                harness.query_by_label(&format!("Open {id}")).is_some(),
                "{id}"
            );
        }
        assert!(harness.query_by_label("Open PER-004").is_none());
        assert!(
            harness
                .query_by_label("Code signatures are not checked.")
                .is_some()
        );
        assert!(harness.query_by_label("Review quarantine…").is_none());

        // A signal opens over the incident, and closing it goes back.
        harness.get_by_label("Open PER-010").click();
        harness.run();
        assert!(harness.query_by_label("PER-010").is_some());
        harness.get_by_label("Close").click();
        harness.run();
        assert!(harness.query_by_label("Open PER-010").is_some());

        // Ignoring one of the two kinds of clue lowers what is left.
        harness.get_by_label("Open PER-010").click();
        harness.run();
        harness.get_by_label("Ignore").click();
        harness.run();
        let page = harness.state();
        assert_eq!(page.incidents()[0].priority, Severity::Review);
        assert_eq!(page.badge().as_deref(), Some("2"));
    }

    #[test]
    fn an_incident_that_dissolves_closes_its_dialog() {
        let tmp = tempfile::tempdir().unwrap();
        let mut page = page(tmp.path());
        page.set_results_for_test(Some(related("/fixture/tool".as_ref())), None, None);
        page.incident_for_test(true);
        assert!(page.incident.is_some());
        let ignore: Vec<Detection> = page
            .detections()
            .filter(|d| d.rule.id.starts_with("PER-0"))
            .cloned()
            .collect();
        for d in &ignore {
            page.state.ignore(d);
        }
        assert!(page.incidents().is_empty());
        let harness = open(page);
        assert!(harness.state().incident.is_none());
    }

    #[test]
    fn an_incident_does_not_change_what_can_be_quarantined() {
        let tmp = tempfile::tempdir().unwrap();
        let home = rustclean_safety::platform::canonicalize(tmp.path()).unwrap();
        let script = home.join("Downloads/.sample.sh");
        std::fs::create_dir_all(script.parent().unwrap()).unwrap();
        std::fs::write(&script, b"echo sample\n").unwrap();
        let report = scan_selected(&home, &script, &Progress::new()).unwrap();
        let file = report.findings[0].detection.clone();
        let mut page = page(&home);
        page.set_results_for_test(Some(related(&script)), Some(report), None);
        // The file joins the startup item that launches it.
        assert_eq!(page.incidents().len(), 1);
        assert_eq!(page.incidents()[0].detections.len(), 4);
        assert!(matches!(
            detail::quarantine_offer(&page.files, &file.subject),
            detail::QuarantineOffer::Offered(_)
        ));
        for d in page.detections().filter(|d| d.subject != file.subject) {
            assert!(matches!(
                detail::quarantine_offer(&page.files, &d.subject),
                detail::QuarantineOffer::NotOffered
            ));
        }
    }

    #[test]
    fn saved_records_are_sanitized_for_display() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = data_dir(tmp.path()).join("security");
        std::fs::create_dir_all(&dir).unwrap();
        let hash = "0".repeat(64);
        std::fs::write(
            dir.join("allowlist.json"),
            format!(
                r#"{{"version":1,"entries":[{{"rule":"X\u202e","path":"/fix/ig\u202enored","hash":"{hash}","added":1}}]}}"#
            ),
        )
        .unwrap();
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        std::fs::write(
            dir.join("timeline.jsonl"),
            format!(
                "{{\"v\":1,\"time\":{now},\"event\":\"ignored\",\"rule\":\"Y\\u202e\",\"path\":\"/fix/time\\u202eline\"}}\nnot json\n"
            ),
        )
        .unwrap();
        let mut page = page(tmp.path());
        page.show_for_test(Tab::History);
        let harness = open(page);
        for shown in ["ignored", "timeline", "Damaged lines skipped: 1."] {
            assert!(
                harness.query_all_by_label_contains(shown).next().is_some(),
                "{shown} not shown"
            );
        }
        assert!(
            harness
                .query_all_by_label_contains("\u{202E}")
                .next()
                .is_none()
        );
        for word in ["safe", "Safe", "malware", "tamper"] {
            assert!(
                harness.query_all_by_label_contains(word).next().is_none(),
                "{word} shown"
            );
        }
    }
}
