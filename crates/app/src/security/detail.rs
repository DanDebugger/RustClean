//! The details dialog: what was seen, why it matters, harmless causes, and
//! what can be done about it.

use std::path::{Path, PathBuf};

use egui::{RichText, Ui};
use rustclean_security::{
    Category, Change, Detection, EvidenceKind, Finding, IgnoreKey, Incident, LocalFinding, Subject,
    correlate::category,
};

use super::state::ignore_blocker;
use super::{SecurityPage, Selection, overview, severity_pill};
use crate::local_scan_page::LocalScanPage;
use crate::theme::{self, palette};
use crate::widgets;

pub(super) enum Action {
    Close,
    CloseIncident,
    Select(Selection),
    Quarantine(LocalFinding),
    Ignore(Box<Detection>),
    StopIgnoring(IgnoreKey),
    /// Mark the startup item with this definition as reviewed.
    Review(PathBuf),
}

/// Whether the dialog may offer to quarantine its subject.
pub(super) enum QuarantineOffer<'a> {
    /// Not a file-check finding. Startup items and processes are never
    /// quarantined from here.
    NotOffered,
    /// A file finding that quarantine would refuse, and why.
    Refused(String),
    Offered(&'a LocalFinding),
}

pub(super) fn quarantine_offer<'a>(
    files: &'a LocalScanPage,
    subject: &Subject,
) -> QuarantineOffer<'a> {
    let Subject::File(path) = subject else {
        return QuarantineOffer::NotOffered;
    };
    let Some(finding) = files
        .report()
        .and_then(|r| r.findings.iter().find(|f| &f.path == path))
    else {
        return QuarantineOffer::NotOffered;
    };
    match files.refusal(path) {
        Some(why) => QuarantineOffer::Refused(why),
        None => QuarantineOffer::Offered(finding),
    }
}

fn evidence_label(kind: EvidenceKind) -> &'static str {
    match kind {
        EvidenceKind::Program => "Program",
        EvidenceKind::Location => "Kind of location",
        EvidenceKind::HiddenName => "Hidden name",
        EvidenceKind::Interpreter => "Interpreter",
        EvidenceKind::Pattern => "Matched pattern",
        EvidenceKind::ReadError => "Why it was not read",
        EvidenceKind::LinkTarget => "Link points to",
        EvidenceKind::Changed => "What changed",
    }
}

/// A labelled value. `value` must already be safe to show.
fn field(ui: &mut Ui, label: &str, value: &str, monospace: bool) {
    let p = palette(ui);
    ui.label(RichText::new(label).small().color(p.muted));
    let text = RichText::new(value);
    ui.add(egui::Label::new(if monospace { text.monospace() } else { text }).wrap());
    ui.add_space(4.0);
}

/// What the subject is, from the report it came from.
fn subject_facts(ui: &mut Ui, page: &SecurityPage, subject: &Subject) {
    let audit = page.audit.as_ref();
    match subject {
        Subject::StartupItem(definition) => {
            let item = audit.and_then(|a| {
                a.persistence
                    .items
                    .iter()
                    .find(|i| &i.definition == definition)
            });
            if let Some(item) = item {
                field(
                    ui,
                    "Startup item",
                    &widgets::display_text(&item.label),
                    false,
                );
                field(ui, "Type", item.source.label(), false);
            }
            field(ui, "Definition", &widgets::display_path(definition), true);
            if let Some(change) = audit.and_then(|a| a.changes.get(definition)) {
                let text = match change {
                    Change::New => "New since the baseline",
                    Change::Changed { .. } => "Changed since the baseline",
                    Change::Unchanged => "Same as the baseline",
                    Change::NotCompared => "Could not be fully compared",
                };
                field(ui, "Compared with baseline", text, false);
            }
            let Some(item) = item else { return };
            let program = item.program.as_deref().map(widgets::display_path);
            field(ui, "Program", program.as_deref().unwrap_or("—"), true);
            if !item.arguments.is_empty() {
                let arguments = widgets::display_text(&item.arguments.join(" "));
                field(ui, "Arguments", &arguments, true);
            }
            let unread = item
                .findings
                .iter()
                .any(|f| matches!(f, Finding::Unreadable(_)));
            let starts = match (item.disabled, item.runs_at_load) {
                _ if unread => "Unknown (definition not read)",
                (true, _) => "Disabled",
                (false, true) => "At login / always",
                (false, false) => "On demand",
            };
            field(ui, "Starts", starts, false);
        }
        Subject::Process { pid, start, exe } => {
            field(ui, "Running process", &page.subject_name(subject), false);
            let parent = audit.and_then(|a| {
                a.processes
                    .processes
                    .iter()
                    .find(|p| p.pid == *pid && p.start_time == *start)?
                    .parent_pid
            });
            if let Some(parent) = parent {
                field(ui, "Parent PID", &parent.to_string(), false);
            }
            let exe = exe.as_deref().map(widgets::display_path);
            field(
                ui,
                "File it runs",
                exe.as_deref().unwrap_or("Path unavailable"),
                true,
            );
        }
        Subject::File(path) => field(ui, "File", &widgets::display_path(path), true),
    }
}

fn detection_ui(ui: &mut Ui, d: &Detection) {
    let p = palette(ui);
    let heading = |ui: &mut Ui, text: &str| {
        ui.add_space(4.0);
        ui.label(RichText::new(text).strong().color(p.text));
    };
    heading(ui, "What we saw");
    if d.evidence.is_empty() {
        ui.add(egui::Label::new(d.rule.title).wrap());
    }
    for (kind, value) in &d.evidence {
        match kind {
            // Paths are shown whole, so the file name is never cut off.
            EvidenceKind::Program | EvidenceKind::LinkTarget => field(
                ui,
                evidence_label(*kind),
                &widgets::display_path(Path::new(value)),
                true,
            ),
            _ => field(
                ui,
                evidence_label(*kind),
                &widgets::display_text(value),
                false,
            ),
        }
    }
    heading(ui, "Why it matters");
    ui.add(egui::Label::new(d.rule.explanation).wrap());
    heading(ui, "Common harmless causes");
    ui.add(egui::Label::new(d.rule.benign_causes).wrap());
    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new("Rule").small().color(p.muted));
        ui.label(RichText::new(d.rule.id).small().monospace().color(p.muted));
    });
}

/// "Ignore" or "Stop ignoring" for one detection.
fn ignore_button(ui: &mut Ui, page: &SecurityPage, d: &Detection, action: &mut Option<Action>) {
    if page.state.is_ignored(d) {
        if ui.button("Stop ignoring").clicked()
            && let Some(key) = IgnoreKey::of(d)
        {
            *action = Some(Action::StopIgnoring(key));
        }
        return;
    }
    let allowed = ignore_blocker(&page.state, page.audit.as_ref(), d).is_none();
    if ui
        .add_enabled(allowed, egui::Button::new("Ignore"))
        .clicked()
    {
        *action = Some(Action::Ignore(Box::new(d.clone())));
    }
}

/// What ignoring does here, or why it is not available.
fn ignore_note(ui: &mut Ui, page: &SecurityPage, d: &Detection) {
    let p = palette(ui);
    let text = if page.state.is_ignored(d) {
        "Ignored: left out of the count until the contents change.".to_string()
    } else {
        match ignore_blocker(&page.state, page.audit.as_ref(), d) {
            Some(why) => format!("Ignore unavailable: {why}"),
            None => "Ignore leaves this out of the count until the contents change.".to_string(),
        }
    };
    ui.add(egui::Label::new(RichText::new(text).small().color(p.muted)).wrap());
}

/// The path to reveal or copy. Registry entries are not files.
fn subject_path(subject: &Subject) -> Option<&Path> {
    match subject {
        Subject::StartupItem(path) | Subject::File(path) => Some(path),
        Subject::Process { exe, .. } => exe.as_deref(),
    }
}

pub(super) fn show(ctx: &egui::Context, page: &SecurityPage) -> Option<Action> {
    let selected = page.selected.as_ref()?;
    // With a rule: everything it matched, for previous/next.
    // Ignored and counted matches are paged through separately, so the
    // numbers agree with the card that was opened.
    let ignored = page
        .detections()
        .find(|d| d.subject == selected.subject && Some(d.rule.id) == selected.rule)
        .is_some_and(|d| page.state.is_ignored(d));
    // Likewise for matches inside an incident, which have no card of their
    // own: they are paged through within it.
    let incidents = page.incidents();
    let incident_of = |d: &Detection| {
        incidents
            .iter()
            .position(|i| i.detections.iter().any(|m| std::ptr::eq(*m, d)))
    };
    let within = page
        .detections()
        .find(|d| d.subject == selected.subject && Some(d.rule.id) == selected.rule)
        .and_then(incident_of);
    let siblings: Vec<&Detection> = match selected.rule {
        Some(rule) => page
            .detections()
            .filter(|d| d.rule.id == rule && page.state.is_ignored(d) == ignored)
            .filter(|d| incident_of(d) == within)
            .collect(),
        None => Vec::new(),
    };
    let shown: Vec<&Detection> = page
        .detections()
        .filter(|d| d.subject == selected.subject)
        .filter(|d| selected.rule.is_none_or(|rule| d.rule.id == rule))
        .collect();
    // A rule's match can disappear (quarantined, or scanned again).
    if selected.rule.is_some() && shown.is_empty() {
        return Some(Action::Close);
    }
    let position = siblings.iter().position(|d| d.subject == selected.subject);

    let screen = ctx.content_rect();
    let width = (screen.width() - 48.0).clamp(280.0, 560.0);
    // With one rule open, its "Ignore" sits with the buttons so it is always
    // in view. With several signals each has its own, next to it.
    let single = selected.rule.and(shown.first().copied());
    // Room left for the title, previous/next, the buttons and the note.
    let max_h = (screen.height() - 290.0).max(160.0);
    let mut action = None;
    let modal = egui::Modal::new(egui::Id::new("security_detail")).show(ctx, |ui| {
        ui.set_width(width);
        let p = palette(ui);
        let title = match (selected.rule, shown.first()) {
            (Some(_), Some(d)) => d.rule.title.to_string(),
            _ => page.subject_name(&selected.subject),
        };
        ui.add(egui::Label::new(RichText::new(title).size(18.0).strong()).wrap());
        if let Some(at) = position.filter(|_| siblings.len() > 1) {
            ui.horizontal_wrapped(|ui| {
                let go = |to: usize| {
                    Action::Select(Selection {
                        subject: siblings[to].subject.clone(),
                        rule: selected.rule,
                    })
                };
                if ui
                    .add_enabled(at > 0, egui::Button::new("← Previous"))
                    .clicked()
                {
                    action = Some(go(at - 1));
                }
                ui.label(format!("{} of {}", at + 1, siblings.len()));
                if ui
                    .add_enabled(at + 1 < siblings.len(), egui::Button::new("Next →"))
                    .clicked()
                {
                    action = Some(go(at + 1));
                }
            });
        }
        ui.add_space(4.0);
        egui::ScrollArea::vertical()
            .id_salt("security_detail_scroll")
            .max_height(max_h)
            // A dialog starts out small; without this the text is clipped to
            // that size even when the window has room.
            .min_scrolled_height(max_h)
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                subject_facts(ui, page, &selected.subject);
                if shown.is_empty() {
                    ui.label(
                        RichText::new("No matching signals in what was checked.").color(p.muted),
                    );
                }
                for d in &shown {
                    ui.separator();
                    ui.horizontal_wrapped(|ui| {
                        severity_pill(ui, d.rule.severity);
                        if selected.rule.is_none() {
                            ui.label(RichText::new(d.rule.title).strong());
                        }
                    });
                    detection_ui(ui, d);
                    if single.is_none() {
                        ui.add_space(4.0);
                        ignore_button(ui, page, d, &mut action);
                        ignore_note(ui, page, d);
                    }
                }
            });
        ui.add_space(8.0);
        let offer = quarantine_offer(&page.files, &selected.subject);
        ui.horizontal_wrapped(|ui| {
            if ui.button("Close").clicked() {
                action = Some(Action::Close);
            }
            if let Subject::StartupItem(definition) = &selected.subject
                && let Some(audit) = &page.audit
                && matches!(
                    audit.changes.get(definition),
                    Some(Change::New | Change::Changed { .. } | Change::NotCompared)
                )
                && page.state.can_review(audit, definition)
                && ui.button("Mark as reviewed").clicked()
            {
                action = Some(Action::Review(definition.clone()));
            }
            if let Some(d) = single {
                ignore_button(ui, page, d, &mut action);
            }
            if let Some(path) = subject_path(&selected.subject).filter(|p| p.is_absolute())
                && ui.button(widgets::reveal_label()).clicked()
            {
                widgets::reveal_in_file_manager(path);
            }
            if let Some(path) = subject_path(&selected.subject)
                && ui.button("Copy path").clicked()
            {
                ui.ctx().copy_text(path.display().to_string());
            }
            match &offer {
                QuarantineOffer::NotOffered => {}
                QuarantineOffer::Refused(_) => {
                    ui.add_enabled(false, egui::Button::new("Review quarantine…"));
                }
                QuarantineOffer::Offered(finding) => {
                    if ui
                        .add_enabled(
                            page.files.can_quarantine(),
                            theme::primary_button(ui, "Review quarantine…"),
                        )
                        .clicked()
                    {
                        action = Some(Action::Quarantine((*finding).clone()));
                    }
                }
            }
        });
        if let Some(d) = single {
            ignore_note(ui, page, d);
        }
        if let QuarantineOffer::Refused(why) = &offer {
            ui.add(
                egui::Label::new(
                    RichText::new(widgets::display_text(&format!(
                        "Quarantine unavailable. {why}"
                    )))
                    .small()
                    .color(p.muted),
                )
                .wrap(),
            );
        }
    });
    if action.is_none() && modal.should_close() {
        action = Some(Action::Close);
    }
    action
}

fn category_label(category: Option<Category>) -> &'static str {
    match category {
        Some(Category::Novelty) => "Kind of clue: new or changed",
        Some(Category::Placement) => "Kind of clue: where it is",
        Some(Category::Content) => "Kind of clue: what it contains or runs",
        None => "Context only: does not raise the priority",
    }
}

/// One entry per rule in the incident, with everything that rule matched.
fn signals<'a>(incident: &Incident<'a>) -> Vec<overview::Group<'a>> {
    overview::group(incident.detections.iter().copied())
}

/// The open incident: why its signals belong together, and each of them.
/// Acting on one happens in that signal's own details.
pub(super) fn show_incident(ctx: &egui::Context, page: &SecurityPage) -> Option<Action> {
    let anchor = page.incident.as_ref()?;
    let incidents = page.incidents();
    // Ignoring a signal or scanning again can dissolve the group.
    let Some(incident) = incidents.iter().find(|i| {
        i.detections
            .iter()
            .any(|d| d.subject == anchor.subject && Some(d.rule.id) == anchor.rule)
    }) else {
        return Some(Action::CloseIncident);
    };

    let screen = ctx.content_rect();
    let width = (screen.width() - 48.0).clamp(280.0, 560.0);
    let max_h = (screen.height() - 200.0).max(160.0);
    let mut action = None;
    let modal = egui::Modal::new(egui::Id::new("security_incident")).show(ctx, |ui| {
        ui.set_width(width);
        let p = palette(ui);
        let name = page.incident_name(incident);
        ui.add(egui::Label::new(RichText::new(name).size(18.0).strong()).wrap());
        ui.add_space(4.0);
        egui::ScrollArea::vertical()
            .id_salt("security_incident_scroll")
            .max_height(max_h)
            .min_scrolled_height(max_h)
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                severity_pill(ui, incident.priority);
                ui.add(egui::Label::new(&incident.why).wrap());
                for signal in signals(incident) {
                    ui.separator();
                    ui.horizontal_wrapped(|ui| {
                        severity_pill(ui, signal.rule.severity);
                        ui.label(RichText::new(signal.rule.title).strong());
                    });
                    let clue = category_label(category(signal.rule));
                    ui.label(RichText::new(clue).small().color(p.muted));
                    let mut names: Vec<String> = Vec::new();
                    for d in &signal.detections {
                        let name = page.subject_name(&d.subject);
                        if !names.contains(&name) {
                            names.push(name);
                        }
                    }
                    let more = names.len().saturating_sub(3);
                    names.truncate(3);
                    let mut on = format!("On: {}", names.join(", "));
                    if more > 0 {
                        on.push_str(&format!(" and {more} more"));
                    }
                    ui.add(egui::Label::new(RichText::new(on).small().color(p.text2)).wrap());
                    ui.add(egui::Label::new(signal.rule.explanation).wrap());
                    ui.horizontal_wrapped(|ui| {
                        if ui.button(format!("Open {}", signal.rule.id)).clicked() {
                            action = Some(Action::Select(Selection {
                                subject: signal.detections[0].subject.clone(),
                                rule: Some(signal.rule.id),
                            }));
                        }
                    });
                }
                ui.separator();
                ui.add(
                    egui::Label::new(
                        RichText::new("Code signatures are not checked.")
                            .small()
                            .color(p.muted),
                    )
                    .wrap(),
                );
            });
        ui.add_space(8.0);
        if ui.button("Close").clicked() {
            action = Some(Action::CloseIncident);
        }
    });
    if action.is_none() && modal.should_close() {
        action = Some(Action::CloseIncident);
    }
    action
}
