//! Progress of a running cleanup and the completion screen, which is shown
//! after every cleanup and simulation.

use super::*;

pub(super) struct CleanOutcome {
    pub(super) report: CleanupReport,
    pub(super) quarantine_dir: Option<PathBuf>,
    pub(super) log_path: Option<PathBuf>,
}

/// A finished cleanup, counted once for the completion screen.
pub(super) struct Completion {
    pub dry_run: bool,
    pub cancelled: bool,
    pub method: RemovalMethod,
    /// Files moved; in a simulation, files that would be moved.
    pub done: Tally,
    /// Left in place because the check right before removal failed.
    pub skipped: usize,
    pub failed: usize,
    /// Never reached because the cleanup was cancelled.
    pub not_attempted: usize,
    /// One line, with the reason, per skipped or failed file.
    pub problems: Vec<String>,
    pub quarantine_dir: Option<PathBuf>,
    pub log_path: Option<PathBuf>,
}

impl Completion {
    pub fn new(outcome: CleanOutcome) -> Self {
        let r = &outcome.report;
        let problems = r
            .results
            .iter()
            .filter_map(|i| {
                let (what, why) = match &i.outcome {
                    ItemOutcome::Skipped(e) => ("Skipped", e.to_string()),
                    ItemOutcome::Failed(e) => ("Failed", e.clone()),
                    _ => return None,
                };
                // The reason first: a long path is what gets cut off.
                Some(format!(
                    "{what} ({}): {}",
                    widgets::display_text(&why),
                    widgets::display_path(&i.path)
                ))
            })
            .collect();
        Self {
            dry_run: r.dry_run,
            cancelled: r.cancelled,
            method: r.method,
            done: Tally {
                files: if r.dry_run {
                    r.would_remove()
                } else {
                    r.removed()
                },
                bytes: r.bytes_affected(),
            },
            skipped: r.skipped(),
            failed: r.failed(),
            not_attempted: r.not_attempted(),
            problems,
            quarantine_dir: outcome.quarantine_dir,
            log_path: outcome.log_path,
        }
    }

    fn left_behind(&self) -> usize {
        self.skipped + self.failed + self.not_attempted
    }

    pub fn title(&self) -> &'static str {
        match (self.dry_run, self.cancelled) {
            (true, false) => "Simulation complete",
            (true, true) => "Simulation cancelled",
            (false, true) => "Cleanup cancelled",
            (false, false) if self.left_behind() > 0 => "Cleanup finished with files left in place",
            (false, false) => "Cleanup complete",
        }
    }

    pub fn headline(&self) -> String {
        let files = stats::files(self.done.files);
        let size = format_bytes(self.done.bytes);
        if self.dry_run {
            return format!(
                "Nothing was moved. {files} ({size}) passed the checks and can be cleaned."
            );
        }
        if self.done.files == 0 {
            return "No files were moved.".into();
        }
        match self.method {
            RemovalMethod::Trash => format!(
                "{files} ({size}) moved to {}; space is freed when you empty it.",
                widgets::trash_name()
            ),
            RemovalMethod::Quarantine => format!(
                "{files} ({size}) moved to RustClean quarantine; space is freed when you delete them there."
            ),
        }
    }

    pub fn counts(&self) -> [(&'static str, usize); 4] {
        [
            (
                if self.dry_run {
                    "Would be moved"
                } else {
                    "Moved"
                },
                self.done.files,
            ),
            ("Skipped", self.skipped),
            ("Failed", self.failed),
            ("Not attempted", self.not_attempted),
        ]
    }

    /// Whether this cleanup put files in quarantine.
    pub fn used_quarantine(&self) -> bool {
        !self.dry_run && self.method == RemovalMethod::Quarantine && self.done.files > 0
    }
}

/// What the user chose on the completion screen.
enum Next {
    Close,
    CleanNow,
    Open(Page),
}

impl ScanPage {
    /// Replaces the list while a cleanup runs. The cleaner reports only how
    /// many files it has processed, so that is all this shows.
    pub(super) fn progress_ui(&mut self, ui: &mut Ui) {
        let Some((job, total)) = &self.clean_job else {
            return;
        };
        let p = palette(ui);
        let processed = job.progress.items();
        theme::card(ui).show(ui, |ui| {
            ui.set_width(ui.available_width());
            widgets::loading_state(
                ui,
                if job.progress.is_cancelled() {
                    "Cancelling…"
                } else if self.simulating {
                    "Checking files. Nothing is moved."
                } else {
                    "Cleaning…"
                },
            );
            ui.label(
                RichText::new(format!("{processed} of {total} files processed"))
                    .size(theme::size::SECTION)
                    .strong(),
            );
            let done = processed as f32 / (*total).max(1) as f32;
            ui.add(egui::ProgressBar::new(done).fill(theme::brand::ACCENT));
            if !self.simulating {
                ui.add(
                    egui::Label::new(
                        RichText::new(
                            "Cancel stops before the next file. Files already moved stay moved and can be restored.",
                        )
                        .color(p.muted),
                    )
                    .wrap(),
                );
            }
            if ui
                .add_enabled(!job.progress.is_cancelled(), Button::new("Cancel"))
                .clicked()
            {
                job.progress.cancel();
            }
        });
    }

    pub(super) fn completion_ui(&mut self, ui: &mut Ui) -> Option<Page> {
        let done = self.result.as_ref()?;
        let p = palette(ui);
        let mut next = None;
        theme::card(ui).show(ui, |ui| {
            use egui_phosphor::regular as icon;
            ui.set_width(ui.available_width());
            let clean = !done.dry_run && done.left_behind() == 0;
            ui.horizontal_wrapped(|ui| {
                let (mark, color) = if done.dry_run {
                    (icon::INFO, p.info.0)
                } else if clean {
                    (icon::CHECK_CIRCLE, p.safe.0)
                } else {
                    (icon::WARNING, p.review.0)
                };
                ui.label(RichText::new(mark).size(theme::size::SECTION).color(color));
                ui.add(
                    egui::Label::new(
                        RichText::new(done.title())
                            .size(theme::size::SECTION)
                            .strong(),
                    )
                    .wrap(),
                );
            });
            ui.add(egui::Label::new(RichText::new(done.headline()).strong()).wrap());
            ui.add_space(theme::space::S);

            let counts = done.counts();
            let columns = if ui.available_width() >= 520.0 { 4 } else { 2 };
            widgets::card_grid(ui, counts.len(), columns, theme::space::S, |ui, i| {
                let (label, n) = counts[i];
                ui.vertical(|ui| {
                    ui.label(RichText::new(label).small().color(p.muted));
                    ui.label(
                        RichText::new(n.to_string())
                            .size(theme::size::SECTION)
                            .strong(),
                    );
                });
            });
            if done.not_attempted > 0 {
                ui.add(
                    egui::Label::new(
                        RichText::new(
                            "Files not attempted are still where they were: the cleanup was cancelled first.",
                        )
                        .color(p.muted),
                    )
                    .wrap(),
                );
            }
            if !done.dry_run {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Destination:").color(p.muted));
                    ui.label(widgets::method_label(done.method));
                });
                if let Some(dir) = &done.quarantine_dir {
                    ui.add(
                        egui::Label::new(
                            RichText::new(widgets::display_path(dir))
                                .small()
                                .monospace()
                                .color(p.text2),
                        )
                        .wrap(),
                    );
                }
            }
            if !done.problems.is_empty() {
                ui.add_space(theme::space::S);
                ui.label(RichText::new("Why files were left in place").strong());
                let row_h = ui.text_style_height(&egui::TextStyle::Small) + 4.0;
                ScrollArea::vertical()
                    .id_salt((self.id, "problems"))
                    .max_height(180.0)
                    .auto_shrink([false, true])
                    .show_rows(ui, row_h, done.problems.len(), |ui, range| {
                        for line in &done.problems[range] {
                            ui.add(egui::Label::new(RichText::new(line).small()).truncate())
                                .on_hover_text(line);
                        }
                    });
            }
            if let Some(log) = &done.log_path {
                ui.add(
                    egui::Label::new(
                        RichText::new(format!("Operation log: {}", widgets::display_path(log)))
                            .small()
                            .color(p.muted),
                    )
                    .wrap(),
                );
            }
            ui.add_space(theme::space::S);
            ui.horizontal_wrapped(|ui| {
                if done.dry_run
                    && done.done.files > 0
                    && ui
                        .add(theme::primary_button(ui, "Clean now…"))
                        .clicked()
                {
                    next = Some(Next::CleanNow);
                }
                if ui.button("Back to the list").clicked() {
                    next = Some(Next::Close);
                }
                if done.used_quarantine() && ui.button("Open Quarantine").clicked() {
                    next = Some(Next::Open(Page::Quarantine));
                }
                if ui.button("Cleanup History").clicked() {
                    next = Some(Next::Open(Page::History));
                }
            });
        });
        match next? {
            Next::Close => self.result = None,
            Next::CleanNow => self.open_confirm(),
            // The screen stays, so coming back shows what happened.
            Next::Open(page) => return Some(page),
        }
        None
    }
}

pub fn open_operation_log(home: &Path) -> Option<OperationLog> {
    match OperationLog::open(app_log_dir(home).join("operations.jsonl")) {
        Ok(l) => Some(l),
        Err(e) => {
            tracing::warn!(error = %e, "operation log unavailable");
            None
        }
    }
}
