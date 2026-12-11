//! "Startup & processes" tab: everything that was listed, flagged or not,
//! plus the opt-in activity watch. Read-only.

use std::path::Path;

use egui::{RichText, Ui};
use rustclean_security::{Change, ProcessChange, ProcessEvent, ProcessWatch, Subject};

use super::state::State;
use super::{Audit, Selection, severity_pill};
use crate::components::{empty_state, section_header};
use crate::theme::{self, palette};
use crate::widgets::{self, Tone};

const PAGE_SIZE: usize = 40;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum View {
    #[default]
    Startup,
    Processes,
    Activity,
}

#[derive(Default)]
pub(super) struct Inventory {
    pub view: View,
    show_review_only: bool,
    pub changed_only: bool,
    process_search: String,
    process_page: usize,
    watch: Option<ProcessWatch>,
    recent_events: Vec<ProcessEvent>,
}

impl Inventory {
    /// Returns the item whose details the user asked for.
    pub fn ui(
        &mut self,
        ui: &mut Ui,
        home: &Path,
        audit: Option<&Audit>,
        state: &State,
        error: &mut Option<String>,
    ) -> Option<Selection> {
        ui.horizontal_wrapped(|ui| {
            for (view, label) in [
                (View::Startup, "Startup items"),
                (View::Processes, "Running processes"),
                (View::Activity, "Activity watch"),
            ] {
                if widgets::chip(ui, self.view == view, label).clicked() {
                    self.view = view;
                }
            }
        });
        ui.add_space(8.0);
        let mut selected = None;
        egui::ScrollArea::vertical()
            .id_salt(("security_inventory_scroll", self.view as u8))
            .auto_shrink([false, false])
            .show(ui, |ui| match self.view {
                View::Startup => selected = startup_ui(ui, audit, state, &mut self.changed_only),
                View::Processes => selected = self.processes_ui(ui, audit),
                View::Activity => self.activity_ui(ui, home, error),
            });
        selected
    }

    fn processes_ui(&mut self, ui: &mut Ui, audit: Option<&Audit>) -> Option<Selection> {
        let p = palette(ui);
        let mut selected = None;
        intro(
            ui,
            "Running executables",
            "Processes visible to RustClean and the file each one runs. A hidden file or folder is a reason to look, not a verdict. Some system processes do not say which file they run.",
        );
        let Some(report) = audit.map(|a| &a.processes) else {
            not_checked(ui, "Run security scan to inspect running processes.");
            return None;
        };
        let review = report
            .processes
            .iter()
            .filter(|item| item.needs_review())
            .count();
        ui.horizontal_wrapped(|ui| {
            widgets::pill(
                ui,
                format!("{} running", report.processes.len()),
                Tone::Info,
            );
            widgets::pill(
                ui,
                format!("{review} to review"),
                if review > 0 {
                    Tone::Review
                } else {
                    Tone::Unknown
                },
            );
            widgets::pill(
                ui,
                match report.unavailable_paths {
                    1 => "1 path unavailable".to_string(),
                    n => format!("{n} paths unavailable"),
                },
                Tone::Unknown,
            );
        });
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(&mut self.show_review_only, "Show review signals only");
            let search = ui.add(
                egui::TextEdit::singleline(&mut self.process_search)
                    .hint_text("Search name or path"),
            );
            crate::shortcuts::search_field(ui.ctx(), search);
        });
        let query = self.process_search.trim().to_ascii_lowercase();
        let matching: Vec<_> = report
            .processes
            .iter()
            .filter(|item| !self.show_review_only || item.needs_review())
            .filter(|item| {
                query.is_empty()
                    || item.name.to_ascii_lowercase().contains(&query)
                    || item.executable.as_ref().is_some_and(|path| {
                        path.to_string_lossy().to_ascii_lowercase().contains(&query)
                    })
            })
            .collect();
        let pages = matching.len().div_ceil(PAGE_SIZE).max(1);
        self.process_page = self.process_page.min(pages - 1);
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(self.process_page > 0, egui::Button::new("← Previous"))
                .clicked()
            {
                self.process_page -= 1;
            }
            ui.label(format!(
                "Page {} of {} · {} matches",
                self.process_page + 1,
                pages,
                matching.len()
            ));
            if ui
                .add_enabled(self.process_page + 1 < pages, egui::Button::new("Next →"))
                .clicked()
            {
                self.process_page += 1;
            }
        });
        for item in matching
            .into_iter()
            .skip(self.process_page * PAGE_SIZE)
            .take(PAGE_SIZE)
        {
            theme::card(ui).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    if let Some(severity) = item.findings.iter().map(|f| f.rule().severity).max() {
                        severity_pill(ui, severity);
                    }
                    ui.label(RichText::new(widgets::display_text(&item.name)).strong());
                    ui.label(
                        RichText::new(format!("PID {}", item.pid))
                            .small()
                            .color(p.muted),
                    );
                    if let Some(parent) = item.parent_pid {
                        ui.label(
                            RichText::new(format!("Parent PID {parent}"))
                                .small()
                                .color(p.muted),
                        );
                    }
                });
                let path = item.executable.as_ref().map_or_else(
                    || "Path unavailable".to_string(),
                    |path| widgets::display_path(path),
                );
                ui.add(egui::Label::new(RichText::new(path).monospace().small()).wrap());
                for finding in &item.findings {
                    ui.label(
                        RichText::new(format!("• {}", finding.label()))
                            .small()
                            .color(p.text2),
                    );
                }
                ui.horizontal_wrapped(|ui| {
                    if ui.button("Details").clicked() {
                        selected = Some(Selection {
                            subject: Subject::Process {
                                pid: item.pid,
                                start: item.start_time,
                                exe: item.executable.clone(),
                            },
                            rule: None,
                        });
                    }
                    if let Some(path) = &item.executable {
                        if ui.button(widgets::reveal_label()).clicked() {
                            widgets::reveal_in_file_manager(path);
                        }
                        if ui.button("Copy path").clicked() {
                            ui.ctx().copy_text(path.display().to_string());
                        }
                    }
                });
            });
            ui.add_space(5.0);
        }
        selected
    }

    fn activity_ui(&mut self, ui: &mut Ui, home: &Path, error: &mut Option<String>) {
        let p = palette(ui);
        theme::card(ui).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("Local activity watch").size(18.0).strong());
            ui.add(egui::Label::new("While RustClean is open, compare process snapshots about every 15 seconds. This can miss short-lived programs and does not block them.").wrap());
            ui.label(
                RichText::new("History stays in memory and is cleared when RustClean exits.")
                    .small()
                    .color(p.muted),
            );
            if self.watch.is_none() {
                if ui
                    .add(theme::primary_button(ui, "Start activity watch"))
                    .clicked()
                {
                    let ctx = ui.ctx().clone();
                    match ProcessWatch::start(home.to_path_buf(), move || ctx.request_repaint()) {
                        Ok(watch) => {
                            self.watch = Some(watch);
                            self.recent_events.clear();
                            *error = None;
                        }
                        Err(e) => *error = Some(e),
                    }
                }
            } else if ui.button("Stop activity watch").clicked()
                && let Some(watch) = self.watch.take()
            {
                self.recent_events = watch.snapshot().0;
            }
        });
        let (events, last_sample) = self.watch.as_ref().map_or_else(
            || (self.recent_events.clone(), None),
            ProcessWatch::snapshot,
        );
        ui.add_space(8.0);
        if let Some(last) = last_sample {
            ui.label(format!("Last sample: {}", widgets::time_ago(last)));
        }
        if events.is_empty() {
            ui.label("No process starts or exits observed yet.");
        }
        for event in events.iter().rev() {
            theme::card(ui).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    let label = if event.change == ProcessChange::Started {
                        "Started"
                    } else {
                        "Exited"
                    };
                    let tone = if event.process.needs_review() {
                        Tone::Review
                    } else {
                        Tone::Info
                    };
                    widgets::pill(ui, label, tone);
                    ui.label(RichText::new(widgets::display_text(&event.process.name)).strong());
                    ui.label(format!(
                        "PID {} · {}",
                        event.process.pid,
                        widgets::time_ago(event.at)
                    ));
                });
                if let Some(path) = &event.process.executable {
                    ui.add(
                        egui::Label::new(
                            RichText::new(widgets::display_path(path))
                                .monospace()
                                .small(),
                        )
                        .wrap(),
                    );
                }
                for finding in &event.process.findings {
                    ui.label(RichText::new(finding.label()).small().color(p.text2));
                }
            });
            ui.add_space(5.0);
        }
    }
}

fn intro(ui: &mut Ui, title: &str, text: &str) {
    section_header(ui, title, Some(text));
}

fn not_checked(ui: &mut Ui, how: &str) {
    empty_state(
        ui,
        egui_phosphor::regular::MAGNIFYING_GLASS,
        "Not checked yet",
        how,
    );
}

fn is_new_or_changed(change: Option<&Change>) -> bool {
    matches!(change, Some(Change::New | Change::Changed { .. }))
}

fn startup_ui(
    ui: &mut Ui,
    audit: Option<&Audit>,
    state: &State,
    changed_only: &mut bool,
) -> Option<Selection> {
    let p = palette(ui);
    let mut selected = None;
    intro(
        ui,
        "Starts automatically",
        "Login items and background agents, with the signals found on each.",
    );
    let Some(audit) = audit else {
        not_checked(
            ui,
            "Run security scan to list everything that starts automatically.",
        );
        return None;
    };
    let report = &audit.persistence;
    if !report.unreadable_locations.is_empty() {
        let locations: Vec<String> = report
            .unreadable_locations
            .iter()
            .map(|p| widgets::display_path(p))
            .collect();
        widgets::warning(
            ui,
            format!(
                "{} location(s) could not be read: {}",
                locations.len(),
                locations.join(", ")
            ),
        );
        ui.add_space(6.0);
    }
    if report.items.is_empty() {
        ui.label("No startup items were found in the places that were checked.");
    }
    let changed = report
        .items
        .iter()
        .filter(|i| is_new_or_changed(audit.changes.get(&i.definition)))
        .count();
    if !audit.changes.is_empty() {
        ui.checkbox(
            changed_only,
            format!("Show new or changed only ({changed})"),
        );
        if *changed_only && changed == 0 {
            ui.label("Nothing new or changed among the items that could be compared.");
        }
        ui.add_space(4.0);
    }
    // Without a comparison there is nothing to filter on.
    let filtering = *changed_only && !audit.changes.is_empty();
    for item in &report.items {
        let change = audit.changes.get(&item.definition);
        if filtering && !is_new_or_changed(change) {
            continue;
        }
        let ignored: Vec<&str> = audit
            .detections
            .iter()
            .filter(|d| {
                matches!(&d.subject, Subject::StartupItem(p) if p == &item.definition)
                    && state.is_ignored(d)
            })
            .map(|d| d.rule.id)
            .collect();
        theme::card(ui).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                let strongest = item
                    .findings
                    .iter()
                    .filter(|f| !ignored.contains(&f.rule().id))
                    .map(|f| f.rule().severity)
                    .max();
                match strongest {
                    Some(severity) => severity_pill(ui, severity),
                    None if ignored.is_empty() => {
                        widgets::pill(ui, "No signals", Tone::Unknown);
                    }
                    None => {}
                }
                match change {
                    Some(Change::New) => {
                        widgets::pill(ui, "New", Tone::Info);
                    }
                    Some(Change::Changed { .. }) => {
                        widgets::pill(ui, "Changed", Tone::Info);
                    }
                    Some(Change::NotCompared) => {
                        widgets::pill(ui, "Not fully compared", Tone::Unknown);
                    }
                    Some(Change::Unchanged) | None => {}
                }
                if !ignored.is_empty() {
                    widgets::pill(ui, format!("{} ignored", ignored.len()), Tone::Unknown);
                }
                ui.label(
                    RichText::new(widgets::display_text(&item.label))
                        .strong()
                        .color(p.text),
                );
                ui.label(RichText::new(item.source.label()).small().color(p.muted));
            });
            let found: Vec<String> = item
                .findings
                .iter()
                .map(|f| widgets::display_text(&f.describe()))
                .collect();
            if !found.is_empty() {
                ui.add(
                    egui::Label::new(RichText::new(found.join("; ")).small().color(p.text2)).wrap(),
                );
            }
            if ui.button("Details").clicked() {
                selected = Some(Selection {
                    subject: Subject::StartupItem(item.definition.clone()),
                    rule: None,
                });
            }
        });
        ui.add_space(5.0);
    }
    selected
}
