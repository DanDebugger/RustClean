//! RustClean's own bounded, read-only, on-demand file scan UI.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use egui::{RichText, Ui};
use rustclean_apps::leftovers::SensitiveClassifier;
use rustclean_core::{
    Classification, Classifier, Cleaner, CleanupPlan, CleanupReport, ItemOutcome, OperationLog,
    Progress, RemovalMethod, SafetyClass, ScanTarget, Scanner,
};
use rustclean_safety::{ProtectionRules, QuarantineRemover, app_data_dir};
use rustclean_security::{
    Allowlist, Detection, LocalFinding, LocalScanReport, Signal, scan_selected,
};
use rustclean_storage::DataFileClassifier;

use crate::components::{dialog, loading_state};
use crate::jobs::{Job, Poll};
use crate::security::Selection;
use crate::theme::{self, palette};
use crate::widgets::{self, Tone, format_bytes};

pub struct LocalScanPage {
    home: PathBuf,
    rules: ProtectionRules,
    target_input: String,
    job: Option<Job<Result<LocalScanReport, String>>>,
    report: Option<LocalScanReport>,
    last_scan: Option<SystemTime>,
    error: Option<String>,
    quarantine_pending: Option<LocalFinding>,
    quarantine_ack: bool,
    quarantine_job: Option<Job<Result<CleanupReport, String>>>,
    quarantine_message: Option<String>,
    /// Path of the finding being quarantined, removed from the list on success.
    quarantine_target: Option<PathBuf>,
    /// A scan finished and the Security page has not noted its findings yet.
    new_report: bool,
    /// The finding that was just moved, for the Security page's timeline.
    quarantined: Option<Detection>,
    /// Shortcut folders and whether each existed when the page was built, so
    /// drawing never touches the disk.
    shortcuts: [(&'static str, PathBuf, bool); 3],
}

impl LocalScanPage {
    pub fn new(home: PathBuf) -> Self {
        let suggested = home.join("Downloads");
        let shortcuts = ["Downloads", "Desktop", "Documents"].map(|name| {
            let path = home.join(name);
            let exists = path.exists();
            (name, path, exists)
        });
        Self {
            shortcuts,
            target_input: if suggested.is_dir() {
                suggested
            } else {
                home.clone()
            }
            .display()
            .to_string(),
            rules: ProtectionRules::for_home(&home),
            home,
            job: None,
            report: None,
            last_scan: None,
            error: None,
            quarantine_pending: None,
            quarantine_ack: false,
            quarantine_job: None,
            quarantine_message: None,
            quarantine_target: None,
            new_report: false,
            quarantined: None,
        }
    }

    /// True once after each finished scan.
    pub fn take_new_report(&mut self) -> bool {
        std::mem::take(&mut self.new_report)
    }

    /// The finding moved to Quarantine since the last call.
    pub fn take_quarantined(&mut self) -> Option<Detection> {
        self.quarantined.take()
    }

    pub fn is_busy(&self) -> bool {
        self.job.is_some() || self.quarantine_job.is_some()
    }

    pub fn report(&self) -> Option<&LocalScanReport> {
        self.report.as_ref()
    }

    pub fn last_scan(&self) -> Option<SystemTime> {
        self.last_scan
    }

    /// Why quarantine would refuse this file. Reads nothing from disk.
    pub fn refusal(&self, path: &Path) -> Option<String> {
        quarantine_refusal(&self.rules, path)
    }

    pub fn can_quarantine(&self) -> bool {
        self.quarantine_job.is_none()
    }

    /// Opens the confirmation for a finding. Nothing moves until the user
    /// ticks the box and confirms.
    pub fn request_quarantine(&mut self, finding: LocalFinding) {
        self.quarantine_pending = Some(finding);
        self.quarantine_ack = false;
    }

    #[cfg(test)]
    pub fn set_report_for_test(&mut self, report: Option<LocalScanReport>) {
        self.last_scan = report.as_ref().map(|_| SystemTime::now());
        self.report = report;
    }

    #[cfg(test)]
    pub fn cancel_quarantine_for_test(&mut self) {
        self.quarantine_pending = None;
    }

    fn start_scan(&mut self, ctx: &egui::Context) {
        if self.is_busy() {
            return;
        }
        let target = PathBuf::from(self.target_input.trim());
        let home = self.home.clone();
        match Job::spawn("local-threat-scan", ctx.clone(), move |progress| {
            scan_selected(&home, &target, progress)
        }) {
            Ok(job) => {
                self.job = Some(job);
                self.report = None;
                self.error = None;
                self.quarantine_message = None;
            }
            Err(error) => self.error = Some(format!("Could not start the file scan: {error}")),
        }
    }

    pub fn poll_jobs(&mut self) {
        if let Some(job) = &self.job {
            match job.poll() {
                Poll::Pending => {}
                Poll::Done(Ok(report)) => {
                    self.report = Some(report);
                    self.new_report = true;
                    self.last_scan = Some(SystemTime::now());
                    self.job = None;
                }
                Poll::Done(Err(error)) => {
                    self.error = Some(error);
                    self.job = None;
                }
                Poll::Crashed => {
                    self.error = Some("The file scan stopped unexpectedly.".into());
                    self.job = None;
                }
            }
        }
        if let Some(job) = &self.quarantine_job {
            match job.poll() {
                Poll::Pending => {}
                Poll::Done(Ok(result)) => {
                    let moved = result
                        .results
                        .iter()
                        .filter(|r| matches!(r.outcome, ItemOutcome::Removed { .. }))
                        .count();
                    self.quarantine_message = Some(if moved > 0 {
                        "File moved to RustClean Quarantine. Use Quarantine to restore it if needed.".into()
                    } else {
                        format!(
                            "File was not moved: {}.",
                            result.results.first().map_or_else(
                                || "no eligible file".into(),
                                |r| not_moved_reason(&r.outcome)
                            )
                        )
                    });
                    if moved > 0
                        && let (Some(report), Some(target)) =
                            (self.report.as_mut(), self.quarantine_target.as_ref())
                    {
                        self.quarantined = report
                            .findings
                            .iter()
                            .find(|f| &f.path == target)
                            .map(|f| f.detection.clone());
                        report.findings.retain(|f| &f.path != target);
                    }
                    self.quarantine_target = None;
                    self.quarantine_job = None;
                }
                Poll::Done(Err(error)) => {
                    self.error = Some(error);
                    self.quarantine_target = None;
                    self.quarantine_job = None;
                }
                Poll::Crashed => {
                    self.error = Some("Quarantine stopped unexpectedly.".into());
                    self.quarantine_target = None;
                    self.quarantine_job = None;
                }
            }
        }
    }

    fn start_quarantine(&mut self, ctx: &egui::Context, finding: LocalFinding) {
        if self.is_busy() {
            return;
        }
        let home = self.home.clone();
        let target = finding.path.clone();
        match Job::spawn("security-quarantine", ctx.clone(), move |progress| {
            quarantine_finding(&home, &finding, progress)
        }) {
            Ok(job) => {
                self.quarantine_job = Some(job);
                self.quarantine_target = Some(target);
                self.error = None;
            }
            Err(error) => self.error = Some(format!("Could not start quarantine: {error}")),
        }
    }

    /// Returns the finding whose details the user asked for. The caller must
    /// also call [`Self::confirm_ui`].
    /// `allowlist` only marks ignored findings; it changes nothing about
    /// what can be quarantined.
    pub fn ui(&mut self, ui: &mut Ui, allowlist: Option<&Allowlist>) -> Option<Selection> {
        let mut details = None;
        let p = palette(ui);
        if self.is_busy() {
            ui.ctx().request_repaint_after(Duration::from_millis(150));
        }
        egui::ScrollArea::vertical()
            .id_salt("local_threat_scan_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                theme::card(ui).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(egui_phosphor::regular::SHIELD_CHECK).size(25.0).color(p.accent));
                        ui.label(RichText::new("RustClean file scan").size(19.0).strong());
                        widgets::pill(ui, "Built into RustClean", Tone::Info);
                    });
                    ui.label("Inspect files for RustClean's built-in test signature, risky script commands, and hidden executables. The scan runs locally and changes no files.");
                    ui.label(RichText::new("Limited rules: a result with no findings does not prove files are safe. This is not real-time protection or a current malware database.").small().color(p.muted));
                });
                ui.add_space(10.0);
                theme::card(ui).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new("Choose what to scan").strong().size(16.0));
                    ui.horizontal_wrapped(|ui| {
                        for (label, path, exists) in &self.shortcuts {
                            if ui.add_enabled(*exists, egui::Button::new(*label)).clicked() {
                                self.target_input = path.display().to_string();
                            }
                        }
                    });
                    ui.add(egui::TextEdit::singleline(&mut self.target_input)
                        .hint_text("Absolute path inside your home folder")
                        .desired_width(ui.available_width()));
                    ui.label(RichText::new("You can paste the path of one file or folder. Symbolic links and other file systems are skipped.").small().color(p.muted));
                    ui.horizontal_wrapped(|ui| {
                        if self.job.is_none() {
                            if ui.add_enabled(self.quarantine_job.is_none(), theme::primary_button(ui, "Scan selected path")).clicked() {
                                self.start_scan(ui.ctx());
                            }
                        } else if let Some(job) = &self.job {
                            ui.spinner();
                            ui.label(format!("{} · {} read", widgets::count(job.progress.items(), "file"), format_bytes(job.progress.bytes())));
                            if ui.button("Cancel").clicked() {
                                job.progress.cancel();
                            }
                        }
                    });
                    if self.job.is_some() {
                        crate::motion::busy_bar(ui);
                    }
                });
                if let Some(error) = &self.error {
                    ui.add_space(8.0);
                    widgets::error(ui, widgets::display_text(error));
                }
                if let Some(message) = &self.quarantine_message {
                    widgets::banner(ui, &widgets::display_text(message), Tone::Info);
                }
                if self.quarantine_job.is_some() {
                    loading_state(ui, "Rechecking and moving selected file to quarantine…");
                }
                if let Some(report) = &self.report {
                    ui.add_space(10.0);
                    match report_ui(ui, report, self.last_scan, &self.rules, self.quarantine_job.is_none(), allowlist) {
                        Some(FindingAction::Quarantine(finding)) => {
                            self.request_quarantine(finding);
                        }
                        Some(FindingAction::Details(selection)) => details = Some(selection),
                        None => {}
                    }
                }
            });
        details
    }

    /// The quarantine confirmation, drawn on whichever tab asked for it.
    pub fn confirm_ui(&mut self, ctx: &egui::Context) {
        if let Some(finding) = self.quarantine_pending.clone() {
            let mut move_file = false;
            let id = egui::Id::new("security_quarantine_confirm");
            dialog::show(ctx, id, 520.0, |ui| {
                dialog::title(ui, "Review quarantine action");
                ui.add(
                    egui::Label::new(
                        RichText::new(widgets::display_path(&finding.path)).monospace(),
                    )
                    .wrap(),
                );
                ui.label(finding.signal.explanation());
                ui.label("RustClean will recheck this exact file, then move it to its restorable Quarantine. A running or protected file may be refused.");
                ui.checkbox(
                    &mut self.quarantine_ack,
                    "I understand this is a review signal, not a malware verdict.",
                );
                ui.horizontal_wrapped(|ui| {
                    if ui.button("Cancel").clicked() {
                        self.quarantine_pending = None;
                    }
                    if ui
                        .add_enabled(
                            self.quarantine_ack,
                            theme::primary_button(ui, "Move to Quarantine"),
                        )
                        .clicked()
                    {
                        move_file = true;
                    }
                });
            });
            if move_file {
                self.quarantine_pending = None;
                self.start_quarantine(ctx, finding);
            }
        }
    }
}

/// Safety rule 6: data files and key material are Protected wherever they
/// appear, including files flagged by a security scan.
struct QuarantineClassifier;

impl Classifier for QuarantineClassifier {
    fn classify(&self, path: &Path, is_symlink: bool, target: &ScanTarget) -> Classification {
        DataFileClassifier
            .classify(path, is_symlink, target)
            .most_restrictive(SensitiveClassifier.classify(path, is_symlink, target))
    }
}

/// Why quarantine would refuse this file, judged from its path alone. It
/// reads nothing from disk, so the button can call it every frame, and
/// `quarantine_finding` calls it too so the two cannot disagree.
fn quarantine_refusal(rules: &ProtectionRules, path: &Path) -> Option<String> {
    if !rules.home().is_absolute() || !path.starts_with(rules.home()) {
        return Some("Selected file is outside your home folder.".into());
    }
    let reason = rules.protection_reason(path).or_else(|| {
        let target = ScanTarget::new("Security review", path.to_path_buf(), SafetyClass::Review);
        let verdict = QuarantineClassifier.classify(path, false, &target);
        (!verdict.class.is_selectable()).then(|| {
            verdict
                .reason
                .unwrap_or_else(|| "it cannot be removed".into())
        })
    })?;
    Some(format!("File is protected: {reason}."))
}

/// Plain-language reason a confirmed file stayed where it was.
fn not_moved_reason(outcome: &ItemOutcome) -> String {
    match outcome {
        ItemOutcome::Skipped(error) => error.to_string(),
        ItemOutcome::Failed(error) => format!("the move failed ({error})"),
        ItemOutcome::NotAttempted => "it was cancelled before the file was moved".into(),
        ItemOutcome::WouldRemove => "this was only a preview".into(),
        ItemOutcome::Removed { .. } => "it was already moved".into(),
    }
}

fn quarantine_finding(
    home: &Path,
    finding: &LocalFinding,
    progress: &Progress,
) -> Result<CleanupReport, String> {
    quarantine_finding_into(home, &app_data_dir(home), finding, progress, || {
        crate::scan_page::open_operation_log(home)
    })
}

/// [`quarantine_finding`] with the data folder and log supplied, so tests
/// never touch the real user profile (on Windows and Linux those folders
/// come from environment variables, not from `home`).
fn quarantine_finding_into(
    home: &Path,
    data_dir: &Path,
    finding: &LocalFinding,
    progress: &Progress,
    open_log: impl FnOnce() -> Option<OperationLog>,
) -> Result<CleanupReport, String> {
    let rules = ProtectionRules::for_home(home);
    if let Some(refusal) = quarantine_refusal(&rules, &finding.path) {
        return Err(format!("{refusal} Nothing moved."));
    }
    let scan = Scanner::new(rules.clone()).scan(
        vec![ScanTarget::new(
            "Security review",
            finding.path.clone(),
            SafetyClass::Review,
        )],
        Some(&QuarantineClassifier),
        progress,
    );
    if scan.cancelled || progress.is_cancelled() {
        return Err("Quarantine was cancelled. Nothing moved.".into());
    }
    let candidate = scan
        .candidates
        .iter()
        .find(|c| c.path == finding.path)
        .ok_or_else(|| {
            "File is missing, protected, or cannot be scanned. Nothing moved.".to_string()
        })?;
    if candidate.fingerprint != finding.fingerprint {
        return Err("File changed since the security scan. Nothing moved; scan it again.".into());
    }
    if !candidate.class.is_selectable() {
        return Err(format!(
            "File is protected: {}. Nothing moved.",
            candidate
                .reason
                .as_deref()
                .unwrap_or("it cannot be removed")
        ));
    }
    let plan =
        CleanupPlan::from_selection(std::iter::once(candidate), RemovalMethod::Quarantine, false);
    let approved = plan.approve(true).map_err(|e| e.to_string())?;
    let remover = QuarantineRemover::new_session(data_dir)
        .map_err(|e| format!("Could not create quarantine: {e}"))?;
    Ok(Cleaner::new(rules, Box::new(remover), open_log()).execute(&approved, progress))
}

enum FindingAction {
    Quarantine(LocalFinding),
    Details(Selection),
}

fn report_ui(
    ui: &mut Ui,
    report: &LocalScanReport,
    last_scan: Option<SystemTime>,
    rules: &ProtectionRules,
    can_quarantine: bool,
    allowlist: Option<&Allowlist>,
) -> Option<FindingAction> {
    let p = palette(ui);
    let mut selected = None;
    let is_ignored = |f: &LocalFinding| allowlist.is_some_and(|a| a.contains(&f.detection));
    let ignored = report.findings.iter().filter(|f| is_ignored(f)).count();
    let total_findings = (report.findings.len() - ignored) as u64 + report.extra_findings;
    let incomplete =
        report.cancelled || report.limit_reached || report.skipped > 0 || report.issues > 0;
    let (title, tone) = if total_findings > 0 {
        (format!("{total_findings} items to review"), Tone::Review)
    } else if ignored > 0 {
        (
            "Nothing to look at apart from ignored signals".into(),
            if incomplete {
                Tone::Unknown
            } else {
                Tone::Info
            },
        )
    } else if incomplete {
        (
            "Scan incomplete; no matching signals in what was checked".into(),
            Tone::Unknown,
        )
    } else {
        ("No matching signals in what was checked".into(), Tone::Info)
    };
    theme::card(ui).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(title).size(19.0).strong());
            widgets::pill(ui, if incomplete { "Partial" } else { "Finished" }, tone);
        });
        ui.label(format!("{} · {} read · {} skipped · {} unreadable · {:.1}s",
            widgets::count(report.scanned, "file"), format_bytes(report.bytes_read), report.skipped, report.issues, report.elapsed.as_secs_f32()));
        if ignored > 0 {
            ui.label(format!("{ignored} ignored (still listed below)."));
        }
        if let Some(at) = last_scan {
            ui.label(RichText::new(format!("Scanned {}", widgets::time_ago(at))).small().color(p.muted));
        }
        if report.limit_reached {
            ui.label("Scan stopped at its file or byte limit. Choose a smaller folder to continue.");
        }
        if report.cancelled {
            ui.label("Scan canceled before every file was checked.");
        }
        if report.skipped > 0 {
            ui.label("Files over 16 MiB are skipped; they are not reported as safe.");
        }
        ui.label(RichText::new("Only EICAR test bytes, a few risky script patterns, and hidden executable files are recognized. Other threats can be missed.").small().color(p.muted));
    });
    for finding in &report.findings {
        ui.add_space(7.0);
        theme::card(ui).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(if finding.signal == Signal::EicarTest {
                        egui_phosphor::regular::TEST_TUBE
                    } else {
                        egui_phosphor::regular::WARNING
                    })
                    .size(18.0)
                    .color(p.review.0),
                );
                ui.label(RichText::new(finding.signal.label()).strong());
                if is_ignored(finding) {
                    widgets::pill(ui, "Ignored", Tone::Unknown);
                } else {
                    widgets::pill(ui, "Review", Tone::Review);
                }
            });
            ui.label(
                RichText::new(widgets::display_text(&widgets::short_path(
                    &finding.path,
                    rules.home(),
                )))
                .monospace()
                .small(),
            );
            ui.label(finding.signal.explanation());
            let refusal = quarantine_refusal(rules, &finding.path);
            let enabled = can_quarantine && refusal.is_none();
            ui.horizontal_wrapped(|ui| {
                if ui.button("Details").clicked() {
                    selected = Some(FindingAction::Details(Selection {
                        subject: finding.detection.subject.clone(),
                        rule: Some(finding.detection.rule.id),
                    }));
                }
                if ui
                    .add_enabled(enabled, egui::Button::new("Review quarantine…"))
                    .clicked()
                {
                    selected = Some(FindingAction::Quarantine(finding.clone()));
                }
            });
            if let Some(refusal) = refusal {
                ui.add(
                    egui::Label::new(
                        RichText::new(widgets::display_text(&format!(
                            "Quarantine unavailable. {refusal}"
                        )))
                        .small()
                        .color(p.muted),
                    )
                    .wrap(),
                );
            }
        });
    }
    if report.extra_findings > 0 {
        ui.label(format!(
            "{} additional findings omitted from this view.",
            report.extra_findings
        ));
    }
    selected
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_kittest::Harness;
    use egui_kittest::kittest::{NodeT, Queryable};

    fn fixture() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let home = rustclean_safety::platform::canonicalize(dir.path()).unwrap();
        (dir, home)
    }

    fn finding_in(home: &Path) -> LocalFinding {
        finding_at(home, "Downloads/.sample.sh")
    }

    /// A dot-prefixed script is a "hidden executable" finding on every OS.
    fn finding_at(home: &Path, relative: &str) -> LocalFinding {
        let path = home.join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"echo sample\n").unwrap();
        scan_selected(home, &path, &Progress::new())
            .unwrap()
            .findings
            .remove(0)
    }

    fn quarantine_in_fixture(home: &Path, finding: &LocalFinding) -> Result<CleanupReport, String> {
        quarantine_finding_into(
            home,
            &home.join("rustclean-data"),
            finding,
            &Progress::new(),
            || None,
        )
    }

    /// Database, VM-disk, Git and key-like files, plus a protected location.
    const REFUSED: &[(&str, &str)] = &[
        ("Downloads/.id_rsa.sh", "keys or credentials"),
        ("Downloads/repo/.git/.hook.sh", "version-control"),
        ("Downloads/data/db/.start.sh", "database"),
        ("Documents/.sample.sh", "protected location"),
        ("Desktop/.sample.sh", "protected location"),
    ];

    #[test]
    fn protected_kinds_are_never_quarantined() {
        for (relative, why) in REFUSED {
            let (_dir, home) = fixture();
            let finding = finding_at(&home, relative);
            let error = quarantine_in_fixture(&home, &finding).unwrap_err();
            assert!(error.contains("protected"), "{relative}: {error}");
            assert!(error.contains(why), "{relative}: {error}");
            assert!(finding.path.exists(), "{relative} was moved");
            assert!(!home.join("rustclean-data").exists());
        }
    }

    /// Database and VM-disk names are not script names, so the scanner only
    /// reports them for the test signature; check the shared rule directly.
    #[test]
    fn database_and_vm_disk_names_are_refused() {
        let (_dir, home) = fixture();
        let rules = ProtectionRules::for_home(&home);
        for name in ["app.sqlite", "disk.vmdk", "disk.qcow2", "server.pem"] {
            let refusal = quarantine_refusal(&rules, &home.join("Downloads").join(name));
            assert!(refusal.is_some_and(|r| r.contains("protected")), "{name}");
        }
        assert_eq!(
            quarantine_refusal(&rules, &home.join("Downloads/.sample.sh")),
            None
        );
        assert!(quarantine_refusal(&rules, Path::new("relative/.sample.sh")).is_some());
    }

    #[test]
    fn button_is_disabled_with_a_reason_for_refused_findings() {
        for (relative, allowed) in [
            ("Downloads/.sample.sh", true),
            ("Downloads/.id_rsa.sh", false),
            ("Documents/.sample.sh", false),
        ] {
            let (_dir, home) = fixture();
            finding_at(&home, relative);
            let report = scan_selected(&home, &home.join(relative), &Progress::new()).unwrap();
            let rules = ProtectionRules::for_home(&home);
            let harness = Harness::new_ui(move |ui| {
                report_ui(ui, &report, None, &rules, true, None);
            });
            let button = harness.get_by_label("Review quarantine…");
            assert_eq!(
                !button.accesskit_node().is_disabled(),
                allowed,
                "{relative}"
            );
            assert_eq!(
                harness
                    .query_by_label_contains("Quarantine unavailable")
                    .is_none(),
                allowed,
                "{relative}"
            );
        }
    }

    #[test]
    fn finding_paths_are_sanitized_for_display_only() {
        let (_dir, home) = fixture();
        // A right-to-left override is a legal file name character everywhere.
        let finding = finding_at(&home, "Downloads/evil\u{202E}dir/.sample.sh");
        let report = scan_selected(&home, &finding.path, &Progress::new()).unwrap();
        assert_eq!(report.findings[0].path, finding.path);
        let rules = ProtectionRules::for_home(&home);
        let harness = Harness::new_ui(move |ui| {
            report_ui(ui, &report, None, &rules, true, None);
        });
        assert!(harness.query_by_label_contains("evildir").is_some());
        assert!(harness.query_by_label_contains("\u{202E}").is_none());
    }

    #[test]
    fn outcomes_are_described_in_plain_language() {
        use rustclean_safety::ValidationError;
        assert_eq!(
            not_moved_reason(&ItemOutcome::Skipped(ValidationError::ChangedSinceScan)),
            "file changed since it was scanned"
        );
        assert_eq!(
            not_moved_reason(&ItemOutcome::Failed("disk full".into())),
            "the move failed (disk full)"
        );
        assert!(!not_moved_reason(&ItemOutcome::NotAttempted).contains("NotAttempted"));
    }

    #[test]
    fn changed_file_is_not_quarantined() {
        let (_dir, home) = fixture();
        let finding = finding_in(&home);
        std::fs::write(&finding.path, b"a changed file with different length\n").unwrap();
        let result = quarantine_in_fixture(&home, &finding);
        assert!(result.unwrap_err().contains("changed"));
        assert!(finding.path.exists());
    }

    /// The Security page records a move in its timeline, so the page must be
    /// told once, and only when the file really moved.
    #[test]
    fn a_completed_move_is_handed_to_the_timeline_once() {
        for change_first in [false, true] {
            let (_dir, home) = fixture();
            let finding = finding_in(&home);
            let mut page = LocalScanPage::new(home.clone());
            page.report = Some(scan_selected(&home, &finding.path, &Progress::new()).unwrap());
            if change_first {
                std::fs::write(&finding.path, b"a changed file with different length\n").unwrap();
            }
            page.quarantine_target = Some(finding.path.clone());
            let (home2, finding2) = (home.clone(), finding.clone());
            page.quarantine_job = Some(
                Job::spawn("test-quarantine", egui::Context::default(), move |_| {
                    quarantine_in_fixture(&home2, &finding2)
                })
                .unwrap(),
            );
            let started = std::time::Instant::now();
            while page.quarantine_job.is_some() {
                assert!(started.elapsed() < Duration::from_secs(10));
                page.poll_jobs();
                std::thread::sleep(Duration::from_millis(5));
            }
            let moved = page.take_quarantined();
            assert_eq!(moved.is_some(), !change_first);
            if let Some(moved) = moved {
                assert_eq!(moved.content_hash, finding.detection.content_hash);
            }
            assert!(page.take_quarantined().is_none());
        }
    }

    #[test]
    fn unchanged_review_file_moves_to_restorable_quarantine() {
        let (_dir, home) = fixture();
        let finding = finding_in(&home);
        let report = quarantine_in_fixture(&home, &finding).unwrap();
        assert_eq!(report.removed(), 1, "{:?}", report.results);
        assert!(!finding.path.exists());
        let quarantined = match &report.results[0].outcome {
            ItemOutcome::Removed {
                new_location: Some(path),
            } => path,
            outcome => panic!("unexpected outcome: {outcome:?}"),
        };
        assert!(quarantined.is_file());
        assert!(quarantined.starts_with(&home));
    }
}
