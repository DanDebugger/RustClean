//! Quarantine: restore or permanently delete earlier cleanups, one session at
//! a time. Restoring and deleting are done by `safety`; this page only asks.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use egui::{RichText, Ui};
use rustclean_core::oplog_reader::{DEFAULT_MAX_BYTES, quarantine_session_dir};
use rustclean_core::{HistoryKind, HistoryOutcome, read_history};
use rustclean_safety::quarantine::RestoreReport;
use rustclean_safety::{
    ProtectionRules, QuarantineSession, app_data_dir, app_log_dir, list_quarantine_sessions,
    purge_quarantine_session, quarantine_root, restore_quarantine,
};

use crate::components::{FilledButton, dialog, empty_state, error, loading_state};
use crate::jobs::{Job, Poll};
use crate::theme::{self, palette, size, space};
use crate::widgets::{self, Tone, format_bytes};

/// Longest list of file names or paths shown for one session.
const MAX_LISTED: usize = 50;

/// File names per session folder, as far as the operation log knows them.
type Names = Result<HashMap<PathBuf, Vec<String>>, String>;

enum QuarantineJob {
    Restore(PathBuf, Job<Result<RestoreReport, String>>),
    Purge(Job<Result<(), String>>),
}

pub struct QuarantinePage {
    data: PathBuf,
    log: PathBuf,
    rules: ProtectionRules,
    sessions: Vec<QuarantineSession>,
    confirm_purge: Option<PathBuf>,
    job: Option<QuarantineJob>,
    message: Option<(String, Tone)>,
    /// What the last restore could not put back, with its session folder.
    left_behind: Option<(PathBuf, RestoreReport)>,
    names: Names,
    names_job: Option<Job<Names>>,
    /// The names must be read again.
    names_stale: bool,
}

/// Matches files still in quarantine to the log entries that put them there.
/// Read-only. The log is untrusted: a location counts only if it is lexically
/// inside the quarantine folder and the file is there.
fn read_names(log: &Path, root: &Path) -> Names {
    let history = read_history(log, DEFAULT_MAX_BYTES)
        .map_err(|e| format!("File names could not be read from the operation log: {e}"))?;
    let mut names: HashMap<PathBuf, Vec<String>> = HashMap::new();
    let mut seen = HashSet::new();
    for e in history.entries {
        if e.kind != HistoryKind::Quarantine || e.outcome != HistoryOutcome::Removed {
            continue;
        }
        let (Some(original), Some(location)) = (e.path, e.new_location) else {
            continue;
        };
        let Some(session) = quarantine_session_dir(&location, root) else {
            continue;
        };
        if std::fs::symlink_metadata(&location).is_err() || !seen.insert(location) {
            continue;
        }
        if let Some(name) = original.file_name() {
            names
                .entry(session)
                .or_default()
                .push(widgets::display_text(&name.to_string_lossy()));
        }
    }
    Ok(names)
}

fn files(n: usize) -> String {
    format!("{n} {}", if n == 1 { "file" } else { "files" })
}

fn restore_message(r: &RestoreReport) -> (String, Tone) {
    let mut text = format!(
        "Restored {} · {} kept because the original location is in use · {} failed",
        files(r.restored.len()),
        r.conflicts.len(),
        r.failed.len()
    );
    if !r.missing.is_empty() {
        text.push_str(&format!(" · {} no longer in quarantine", r.missing.len()));
    }
    let tone = if r.conflicts.is_empty() && r.failed.is_empty() {
        Tone::Safe
    } else {
        Tone::Review
    };
    (text, tone)
}

fn when(s: &QuarantineSession) -> String {
    if s.created_unix == 0 {
        "unknown date".into()
    } else {
        widgets::date_and_age(UNIX_EPOCH + Duration::from_secs(s.created_unix))
    }
}

impl QuarantinePage {
    pub fn new(home: PathBuf, rules: ProtectionRules) -> Self {
        let log = app_log_dir(&home).join("operations.jsonl");
        Self::at(app_data_dir(&home), log, rules)
    }

    fn at(data: PathBuf, log: PathBuf, rules: ProtectionRules) -> Self {
        let sessions = list_quarantine_sessions(&data);
        Self {
            data,
            log,
            rules,
            sessions,
            confirm_purge: None,
            job: None,
            message: None,
            left_behind: None,
            names: Ok(HashMap::new()),
            names_job: None,
            names_stale: true,
        }
    }

    pub fn refresh(&mut self) {
        self.sessions = list_quarantine_sessions(&self.data);
        self.names_stale = true;
    }

    pub fn total(&self) -> (usize, u64) {
        self.sessions
            .iter()
            .fold((0, 0), |(f, b), s| (f + s.files, b + s.bytes))
    }

    pub fn poll_jobs(&mut self) {
        if let Some(job) = &self.names_job {
            match job.poll() {
                Poll::Pending => {}
                Poll::Done(names) => {
                    self.names = names;
                    self.names_job = None;
                }
                Poll::Crashed => {
                    self.names = Err("Reading file names stopped unexpectedly.".into());
                    self.names_job = None;
                }
            }
        }
        let crashed = || {
            (
                "The operation stopped unexpectedly.".to_string(),
                Tone::Protected,
            )
        };
        let message = match &self.job {
            None => None,
            Some(QuarantineJob::Restore(dir, job)) => match job.poll() {
                Poll::Pending => None,
                Poll::Done(Ok(report)) => {
                    let message = restore_message(&report);
                    self.left_behind = Some((dir.clone(), report));
                    Some(message)
                }
                Poll::Done(Err(e)) => Some((e, Tone::Protected)),
                Poll::Crashed => Some(crashed()),
            },
            Some(QuarantineJob::Purge(job)) => match job.poll() {
                Poll::Pending => None,
                Poll::Done(Ok(())) => Some(("Deleted permanently.".into(), Tone::Safe)),
                Poll::Done(Err(e)) => Some((e, Tone::Protected)),
                Poll::Crashed => Some(crashed()),
            },
        };
        if let Some(message) = message {
            self.message = Some(message);
            self.job = None;
            self.refresh();
        }
    }

    fn start_restore(&mut self, ctx: &egui::Context, dir: PathBuf) {
        let (rules, target) = (self.rules.clone(), dir.clone());
        self.left_behind = None;
        self.message = None;
        match Job::spawn("restore", ctx.clone(), move |_| {
            restore_quarantine(&target, &rules).map_err(|e| format!("Restore failed: {e}"))
        }) {
            Ok(job) => self.job = Some(QuarantineJob::Restore(dir, job)),
            Err(e) => {
                self.message = Some((format!("Could not start restoring: {e}"), Tone::Protected));
            }
        }
    }

    fn start_purge(&mut self, ctx: &egui::Context, dir: PathBuf) {
        let data = self.data.clone();
        self.left_behind = None;
        self.message = None;
        match Job::spawn("purge", ctx.clone(), move |_| {
            purge_quarantine_session(&data, &dir).map_err(|e| format!("Could not delete: {e}"))
        }) {
            Ok(job) => self.job = Some(QuarantineJob::Purge(job)),
            Err(e) => {
                self.message = Some((format!("Could not start deleting: {e}"), Tone::Protected));
            }
        }
    }

    pub fn ui(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        let p = palette(ui);
        if self.names_stale && self.names_job.is_none() {
            self.names_stale = false;
            let (log, root) = (self.log.clone(), quarantine_root(&self.data));
            match Job::spawn("quarantine-names", ctx.clone(), move |_| {
                read_names(&log, &root)
            }) {
                Ok(job) => self.names_job = Some(job),
                Err(e) => self.names = Err(format!("File names could not be read: {e}")),
            }
        }
        if self.job.is_some() || self.names_job.is_some() {
            ctx.request_repaint_after(Duration::from_millis(150));
        }
        let mut refresh = false;
        widgets::header_with_action(
            ui,
            Some("Protection"),
            "Quarantine",
            Some(
                "Files you cleaned with \"Quarantine\". Restore them, or delete them for good to free the space.",
            ),
            |ui| refresh = ui.button("Refresh").clicked(),
        );
        if refresh {
            self.refresh();
        }
        let (count, bytes) = self.total();
        ui.label(
            RichText::new(format!(
                "{} · {} in quarantine",
                files(count),
                format_bytes(bytes)
            ))
            .strong(),
        );
        match &self.job {
            Some(QuarantineJob::Restore(..)) => loading_state(ui, "Restoring…"),
            Some(QuarantineJob::Purge(_)) => loading_state(ui, "Deleting permanently…"),
            None => {}
        }
        if let Some((m, tone)) = &self.message {
            widgets::banner(ui, &widgets::display_text(m), *tone);
        }
        ui.add_space(space::XS);
        let mut restore = None;
        egui::ScrollArea::vertical()
            .id_salt("quarantine_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if let Err(e) = &self.names {
                    error(ui, &widgets::display_text(e));
                    ui.add_space(space::XS);
                }
                if self.sessions.is_empty() {
                    empty_state(
                        ui,
                        egui_phosphor::regular::ARCHIVE,
                        "Nothing in quarantine",
                        "Files you clean with \"Quarantine\" wait here until you restore or delete them.",
                    );
                    return;
                }
                let idle = self.job.is_none();
                for s in &self.sessions {
                    theme::card(ui).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!("Cleanup · {}", when(s)))
                                    .size(size::HEADING)
                                    .strong(),
                            )
                            .wrap(),
                        );
                        let left = self.left_behind.as_ref().filter(|(dir, _)| *dir == s.dir);
                        let partly = left.is_some_and(|(_, r)| {
                            !r.conflicts.is_empty() || !r.failed.is_empty()
                        });
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(format!(
                                    "{} · {}",
                                    files(s.files),
                                    format_bytes(s.bytes)
                                ))
                                .color(p.text2),
                            );
                            if partly {
                                widgets::pill(ui, "Not fully restored", Tone::Review);
                            } else if s.files > 0 {
                                widgets::pill(ui, "Can be restored", Tone::Info);
                            } else {
                                widgets::pill(ui, "Nothing left to restore", Tone::Unknown);
                            }
                        });
                        if let Some((_, report)) = left {
                            left_behind_ui(ui, report);
                        }
                        if s.files > 0 {
                            let names = self.names.as_ref().ok().and_then(|n| n.get(&s.dir));
                            file_names(
                                ui,
                                &s.dir,
                                s.files,
                                names.map_or(&[], Vec::as_slice),
                                self.names_job.is_some(),
                            );
                        }
                        ui.add_space(space::XS);
                        ui.horizontal_wrapped(|ui| {
                            if ui
                                .add_enabled(
                                    idle && s.files > 0,
                                    theme::primary_button(ui, "Restore"),
                                )
                                .on_hover_text(
                                    "Puts every file of this cleanup back where it was. Never overwrites a file.",
                                )
                                .clicked()
                            {
                                restore = Some(s.dir.clone());
                            }
                            if ui
                                .add_enabled(idle, egui::Button::new("Delete permanently…"))
                                .clicked()
                            {
                                self.confirm_purge = Some(s.dir.clone());
                            }
                        });
                    });
                    ui.add_space(space::S);
                }
            });
        if let Some(dir) = restore {
            self.start_restore(&ctx, dir);
        }
        self.purge_dialog(&ctx);
    }

    fn purge_dialog(&mut self, ctx: &egui::Context) {
        let Some(dir) = self.confirm_purge.clone() else {
            return;
        };
        let Some(session) = self.sessions.iter().find(|s| s.dir == dir) else {
            self.confirm_purge = None;
            return;
        };
        let what = format!(
            "{} · {} from the cleanup of {}",
            files(session.files),
            format_bytes(session.bytes),
            when(session)
        );
        let modal = dialog::show(ctx, egui::Id::new("purge_confirm"), 520.0, |ui| {
            dialog::title(ui, "Delete these files permanently?");
            ui.add(egui::Label::new(RichText::new(what).strong()).wrap());
            ui.add(
                egui::Label::new(
                    "They will be gone for good and the space is freed immediately. This cannot be undone.",
                )
                .wrap(),
            );
            ui.add_space(space::S);
            let mut a = None;
            ui.horizontal_wrapped(|ui| {
                if ui.button("Cancel").clicked() {
                    a = Some(false);
                }
                let danger = FilledButton::danger(ui, "Delete permanently");
                if ui.add(danger).clicked() {
                    a = Some(true);
                }
            });
            a
        });
        match modal.inner {
            Some(true) => {
                self.confirm_purge = None;
                self.start_purge(ctx, dir);
            }
            Some(false) => self.confirm_purge = None,
            None if modal.should_close() => self.confirm_purge = None,
            None => {}
        }
    }

    /// Shows prepared sessions without reading anything.
    #[cfg(test)]
    pub fn set_sessions_for_test(
        &mut self,
        sessions: Vec<QuarantineSession>,
        names: HashMap<PathBuf, Vec<String>>,
    ) {
        self.sessions = sessions;
        self.names = Ok(names);
        self.names_stale = false;
        self.message = None;
        self.left_behind = None;
        self.confirm_purge = None;
    }

    /// Shows the outcome of a restore that met conflicts.
    #[cfg(test)]
    pub fn conflict_for_test(&mut self, conflicts: Vec<PathBuf>) {
        let report = RestoreReport {
            conflicts,
            ..Default::default()
        };
        self.message = Some(restore_message(&report));
        self.left_behind = self.sessions.first().map(|s| (s.dir.clone(), report));
    }

    /// Whether a purge or restore job is running.
    #[cfg(test)]
    pub fn purging_for_test(&self) -> bool {
        self.job.is_some()
    }

    #[cfg(test)]
    pub fn confirm_for_test(&mut self, open: bool) {
        self.confirm_purge = self
            .sessions
            .first()
            .filter(|_| open)
            .map(|s| s.dir.clone());
    }
}

fn path_list<'a>(ui: &mut Ui, paths: impl ExactSizeIterator<Item = &'a Path>) {
    let total = paths.len();
    for path in paths.take(MAX_LISTED) {
        ui.add(
            egui::Label::new(
                RichText::new(widgets::display_path(path))
                    .small()
                    .monospace(),
            )
            .wrap(),
        );
    }
    if total > MAX_LISTED {
        ui.label(format!("and {} more", total - MAX_LISTED));
    }
}

/// What a restore did not put back, and why.
fn left_behind_ui(ui: &mut Ui, report: &RestoreReport) {
    if !report.conflicts.is_empty() {
        widgets::callout(
            ui,
            "Something is already at these original locations. RustClean never overwrites, so the quarantined copies were kept.",
            Tone::Review,
        );
        path_list(ui, report.conflicts.iter().map(PathBuf::as_path));
    }
    if !report.failed.is_empty() {
        widgets::callout(ui, "These could not be restored:", Tone::Protected);
        for (path, why) in report.failed.iter().take(MAX_LISTED) {
            let line = format!(
                "{}: {}",
                widgets::display_path(path),
                widgets::display_text(why)
            );
            ui.add(egui::Label::new(RichText::new(line).small()).wrap());
        }
        if report.failed.len() > MAX_LISTED {
            ui.label(format!("and {} more", report.failed.len() - MAX_LISTED));
        }
    }
}

/// Names where the log has them, counts where it does not.
fn file_names(ui: &mut Ui, dir: &Path, count: usize, names: &[String], loading: bool) {
    let p = palette(ui);
    if names.is_empty() {
        let text = if loading {
            "Reading file names…"
        } else {
            "File names are not available in the operation log."
        };
        ui.label(RichText::new(text).small().color(p.muted));
        return;
    }
    egui::CollapsingHeader::new("File names")
        .id_salt(("quarantine_files", dir))
        .show(ui, |ui| {
            let shown = names.len().min(count).min(MAX_LISTED);
            for name in &names[..shown] {
                ui.add(egui::Label::new(RichText::new(name).small().monospace()).wrap());
            }
            if count > shown {
                ui.label(
                    RichText::new(format!("and {} more", files(count - shown)))
                        .small()
                        .color(p.muted),
                );
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;
    use rustclean_core::OperationLog;
    use rustclean_safety::{QuarantineRemover, Remover};

    /// One quarantined file in a temporary folder. Nothing real is touched.
    fn fixture() -> (tempfile::TempDir, PathBuf, PathBuf, QuarantinePage) {
        let tmp = tempfile::tempdir().unwrap();
        let base = rustclean_safety::platform::canonicalize(tmp.path()).unwrap();
        let original = base.join("cache/blob.bin");
        std::fs::create_dir_all(original.parent().unwrap()).unwrap();
        std::fs::write(&original, b"old").unwrap();
        let data = base.join("data");
        let remover = QuarantineRemover::new_session(&data).unwrap();
        let moved = remover.remove(&original).unwrap().unwrap();
        let log = base.join("logs/operations.jsonl");
        OperationLog::open(log.clone()).unwrap().record(
            "s1",
            false,
            "Quarantine",
            &original,
            "removed",
            None,
            Some(&moved),
            3,
        );
        let rules = ProtectionRules::for_home(base.join("home"));
        let page = QuarantinePage::at(data, log, rules);
        (tmp, original, moved, page)
    }

    fn open(page: QuarantinePage) -> Harness<'static, QuarantinePage> {
        let mut h = Harness::builder().with_size([900.0, 900.0]).build_ui_state(
            |ui, page: &mut QuarantinePage| {
                page.poll_jobs();
                page.ui(ui);
            },
            page,
        );
        idle(&mut h);
        h
    }

    fn idle(h: &mut Harness<'_, QuarantinePage>) {
        for _ in 0..500 {
            h.step();
            if h.state().job.is_none() && h.state().names_job.is_none() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        h.step();
        h.step();
    }

    #[test]
    fn file_names_come_from_the_log_only_for_files_still_there() {
        let (_tmp, original, moved, page) = fixture();
        let root = quarantine_root(&page.data);
        let names = read_names(&page.log, &root).unwrap();
        assert_eq!(names.values().next().unwrap(), &["blob.bin"]);
        // A log line pointing outside the quarantine folder names nothing.
        let log = OperationLog::open(page.log.clone()).unwrap();
        log.record(
            "s2",
            false,
            "Quarantine",
            &original,
            "removed",
            None,
            Some(&root.join("../elsewhere")),
            1,
        );
        assert_eq!(read_names(&page.log, &root).unwrap().len(), 1);
        std::fs::rename(&moved, moved.with_extension("gone")).unwrap();
        assert!(read_names(&page.log, &root).unwrap().is_empty());
    }

    #[test]
    fn without_a_log_the_count_is_shown_instead_of_names() {
        let (_tmp, _, _, mut page) = fixture();
        page.log = page.data.join("no-such-log");
        let h = open(page);
        h.get_by_label("1 file · 3 bytes");
        h.get_by_label("File names are not available in the operation log.");
    }

    #[test]
    fn an_unreadable_log_is_reported() {
        let (_tmp, _, _, mut page) = fixture();
        // A folder where the log should be: opening works, reading fails.
        page.log = page.data.clone();
        let h = open(page);
        h.get_by_label_contains("File names could not be read");
        h.get_by_label("Restore");
    }

    #[test]
    fn an_empty_quarantine_says_so() {
        let tmp = tempfile::tempdir().unwrap();
        let page = QuarantinePage::at(
            tmp.path().join("data"),
            tmp.path().join("log"),
            ProtectionRules::for_home(tmp.path()),
        );
        let h = open(page);
        h.get_by_label("Nothing in quarantine");
        assert!(h.query_by_label("Restore").is_none());
    }

    #[test]
    fn a_restore_conflict_is_explained_and_nothing_is_overwritten() {
        let (_tmp, original, moved, page) = fixture();
        std::fs::write(&original, b"new").unwrap();
        let mut h = open(page);
        h.get_by_label("Restore").click();
        h.step();
        idle(&mut h);
        h.get_by_label_contains("1 kept because the original location is in use");
        h.get_by_label_contains("RustClean never overwrites");
        h.get_by_label("Not fully restored");
        assert_eq!(std::fs::read(&original).unwrap(), b"new");
        assert_eq!(std::fs::read(&moved).unwrap(), b"old");
    }

    #[test]
    fn cancelling_a_permanent_delete_keeps_the_files() {
        let (_tmp, _, moved, page) = fixture();
        let mut h = open(page);
        for escape in [false, true] {
            h.get_by_label("Delete permanently…").click();
            idle(&mut h);
            h.get_by_label("Delete these files permanently?");
            if escape {
                h.key_press(egui::Key::Escape);
            } else {
                h.get_by_label("Cancel").click();
            }
            idle(&mut h);
            assert!(h.state().confirm_purge.is_none());
            assert!(h.state().job.is_none());
            assert!(moved.exists());
        }
        // Only the explicit button deletes.
        h.get_by_label("Delete permanently…").click();
        idle(&mut h);
        h.get_by_label("Delete permanently").click();
        h.step();
        idle(&mut h);
        h.get_by_label("Deleted permanently.");
        assert!(!moved.exists());
    }
}
