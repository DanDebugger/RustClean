//! "History" tab: the baseline, the ignored signals and the timeline.
//!
//! Everything shown here comes from files other programs could have edited,
//! so all of it goes through `display_text` / `display_path`.

use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use egui::{RichText, Ui};
use rustclean_security::store::path_key;
use rustclean_security::{Change, Event, IgnoreKey, StateFile, Subject, rules};

use super::{SecurityPage, Selection};
use crate::components::{dialog, section_header};
use crate::theme::{self, palette};
use crate::widgets::{self, Tone};

const PAGE_SIZE: usize = 40;

/// A change that is confirmed in a dialog first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confirm {
    ResetBaseline,
    ClearTimeline,
    /// Rename a damaged file and start a new one.
    Rebuild(StateFile),
}

pub(super) enum Action {
    Open(Selection),
    StopIgnoring(IgnoreKey),
    Ask(Confirm),
}

fn when(secs: u64) -> String {
    let time: SystemTime = UNIX_EPOCH
        .checked_add(Duration::from_secs(secs))
        .unwrap_or(UNIX_EPOCH);
    widgets::format_local(time)
}

fn rule_title(id: &str) -> String {
    rules::all()
        .into_iter()
        .find(|r| r.id == id)
        .map_or_else(|| widgets::display_text(id), |r| r.title.to_string())
}

fn muted(ui: &mut Ui, text: impl Into<String>) {
    let p = palette(ui);
    ui.add(egui::Label::new(RichText::new(text).small().color(p.muted)).wrap());
}

fn path_line(ui: &mut Ui, stored: &str) {
    let shown = widgets::display_path(Path::new(stored));
    ui.add(egui::Label::new(RichText::new(shown).small().monospace()).wrap());
}

pub(super) fn ui(ui: &mut Ui, page: &SecurityPage, timeline_page: &mut usize) -> Option<Action> {
    let mut action = None;
    egui::ScrollArea::vertical()
        .id_salt("security_history_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            damaged(ui, page, &mut action);
            baseline_card(ui, page, &mut action);
            ui.add_space(10.0);
            ignored(ui, page, &mut action);
            ui.add_space(10.0);
            timeline(ui, page, timeline_page, &mut action);
        });
    action
}

fn damaged(ui: &mut Ui, page: &SecurityPage, action: &mut Option<Action>) {
    for (file, damage) in page.state.damaged() {
        widgets::callout(
            ui,
            &format!(
                "{} ({}) is not being used because {}. It has not been changed.",
                file.label(),
                file.file_name(),
                damage.describe()
            ),
            Tone::Review,
        );
        if ui
            .button(format!("Start a new {}…", file.label().to_lowercase()))
            .clicked()
        {
            *action = Some(Action::Ask(Confirm::Rebuild(file)));
        }
        ui.add_space(10.0);
    }
}

fn baseline_card(ui: &mut Ui, page: &SecurityPage, action: &mut Option<Action>) {
    theme::card(ui).show(ui, |ui| {
        ui.set_width(ui.available_width());
        section_header(
            ui,
            "Startup baseline",
            Some(
                "A record of your startup items to compare later checks with. It changes only when you mark an item as reviewed or reset it. It never hides other signals.",
            ),
        );
        match page.state.baseline.ready() {
            Some(b) => {
                ui.add(
                    egui::Label::new(format!(
                        "{} · recorded {} · last updated {}",
                        widgets::count(b.items.len() as u64, "item"),
                        when(b.created),
                        when(b.updated)
                    ))
                    .wrap(),
                );
                if let Some(audit) = &page.audit {
                    let count = |wanted: fn(&Change) -> bool| {
                        audit.changes.values().filter(|c| wanted(c)).count()
                    };
                    ui.horizontal_wrapped(|ui| {
                        let new = count(|c| *c == Change::New);
                        let changed = count(|c| matches!(c, Change::Changed { .. }));
                        let unknown = count(|c| *c == Change::NotCompared);
                        let tone = |n| if n > 0 { Tone::Review } else { Tone::Unknown };
                        widgets::pill(ui, format!("{new} new"), tone(new));
                        widgets::pill(ui, format!("{changed} changed"), tone(changed));
                        widgets::pill(ui, format!("{unknown} not fully compared"), Tone::Unknown);
                    });
                }
            }
            None if page.state.baseline.damage().is_some() => {
                ui.label("No comparison is being made.");
            }
            None => {
                ui.add(egui::Label::new("Not recorded yet. The first security scan records it.").wrap());
            }
        }
        let usable = page.state.baseline.damage().is_none();
        if ui
            .add_enabled(usable && page.audit.is_some(), egui::Button::new("Reset baseline…"))
            .clicked()
        {
            *action = Some(Action::Ask(Confirm::ResetBaseline));
        }
        if page.audit.is_none() {
            muted(ui, "Run a security scan first: a reset records what that scan finds.");
        }
    });
}

/// The current result an ignore entry matches, if there is one.
fn current(page: &SecurityPage, key: &IgnoreKey) -> Option<Selection> {
    page.detections()
        .find(|d| IgnoreKey::of(d).as_ref() == Some(key))
        .map(|d| Selection {
            subject: d.subject.clone(),
            rule: Some(d.rule.id),
        })
}

fn ignored(ui: &mut Ui, page: &SecurityPage, action: &mut Option<Action>) {
    let entries = page
        .state
        .allowlist
        .ready()
        .map(|a| a.entries())
        .unwrap_or_default();
    section_header(
        ui,
        &format!("Ignored ({})", entries.len()),
        Some(
            "Left out of the counts. If the file, or the program a startup item runs, changes, the signal comes back.",
        ),
    );
    if entries.is_empty() {
        ui.label(if page.state.allowlist.damage().is_some() {
            "Nothing is being ignored."
        } else {
            "Nothing is ignored."
        });
    }
    for entry in &entries {
        ui.add_space(5.0);
        theme::card(ui).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(rule_title(&entry.key.rule)).strong());
                widgets::pill(ui, widgets::display_text(&entry.key.rule), Tone::Unknown);
            });
            path_line(ui, &entry.key.path);
            let found = current(page, &entry.key);
            muted(
                ui,
                format!(
                    "Ignored {}{}",
                    when(entry.added),
                    if found.is_some() {
                        ""
                    } else {
                        " · not in the current results (changed, gone or not checked)"
                    }
                ),
            );
            ui.horizontal_wrapped(|ui| {
                if ui.button("Stop ignoring").clicked() {
                    *action = Some(Action::StopIgnoring(entry.key.clone()));
                }
                if let Some(selection) = found
                    && ui.button("Details").clicked()
                {
                    *action = Some(Action::Open(selection));
                }
            });
        });
    }
}

/// The path of a timeline entry, or what it was about.
fn event_subject(ui: &mut Ui, page: &SecurityPage, event: &Event) {
    let Some(path) = &event.path else { return };
    // A startup item still in the results is easier to recognise by name.
    let name = page.audit.as_ref().and_then(|a| {
        a.persistence
            .items
            .iter()
            .find(|i| path_key(&i.definition) == *path)
            .map(|i| page.subject_name(&Subject::StartupItem(i.definition.clone())))
    });
    if let Some(name) = name {
        ui.add(egui::Label::new(RichText::new(name).small()).truncate());
    }
    path_line(ui, path);
}

fn timeline(ui: &mut Ui, page: &SecurityPage, shown_page: &mut usize, action: &mut Option<Action>) {
    let read = page.state.timeline.ready();
    let events = read.map(|t| t.events.as_slice()).unwrap_or_default();
    section_header(
        ui,
        "Timeline",
        Some(
            "Up to 1000 entries from the last 30 days, kept on this computer. Other programs running as you can edit it.",
        ),
    );
    ui.horizontal_wrapped(|ui| {
        if ui
            .add_enabled(!events.is_empty(), egui::Button::new("Clear timeline…"))
            .clicked()
        {
            *action = Some(Action::Ask(Confirm::ClearTimeline));
        }
    });
    if let Some(skipped) = read.map(|t| t.malformed).filter(|n| *n > 0) {
        widgets::callout(
            ui,
            &format!("Damaged lines skipped: {skipped}."),
            Tone::Review,
        );
    }
    if events.is_empty() {
        ui.label("Nothing recorded yet.");
        return;
    }
    let pages = events.len().div_ceil(PAGE_SIZE);
    *shown_page = (*shown_page).min(pages - 1);
    if pages > 1 {
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(*shown_page > 0, egui::Button::new("← Newer"))
                .clicked()
            {
                *shown_page -= 1;
            }
            ui.label(format!("Page {} of {pages}", *shown_page + 1));
            if ui
                .add_enabled(*shown_page + 1 < pages, egui::Button::new("Older →"))
                .clicked()
            {
                *shown_page += 1;
            }
        });
    }
    for event in events
        .iter()
        .rev()
        .skip(*shown_page * PAGE_SIZE)
        .take(PAGE_SIZE)
    {
        ui.add_space(5.0);
        theme::card(ui).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                widgets::pill(ui, event.kind.label(), Tone::Info);
                if let Some(rule) = &event.rule {
                    ui.label(RichText::new(rule_title(rule)).strong());
                }
                muted(ui, when(event.time));
            });
            event_subject(ui, page, event);
        });
    }
}

/// The confirmation dialog. `Some(true)`: go ahead; `Some(false)`: cancelled.
pub(super) fn confirm_ui(
    ctx: &egui::Context,
    page: &SecurityPage,
    confirm: Confirm,
) -> Option<bool> {
    let (title, body, button) = match confirm {
        Confirm::ResetBaseline => (
            "Reset the baseline?".to_string(),
            format!(
                "All {} startup items from the last check will count as reviewed. Their \"new\" and \"changed\" signals go away until something changes again. Other signals stay.",
                page.audit.as_ref().map_or(0, |a| a.startup.len())
            ),
            "Reset baseline",
        ),
        Confirm::ClearTimeline => (
            "Clear the timeline?".to_string(),
            "Every entry is removed and cannot be brought back. Your baseline and ignored items stay."
                .to_string(),
            "Clear timeline",
        ),
        Confirm::Rebuild(file) => (
            format!("Start a new {}?", file.label().to_lowercase()),
            format!(
                "The current {} is renamed with \".corrupt-\" and the time, and kept in RustClean's data folder. {}",
                file.file_name(),
                match file {
                    StateFile::Baseline =>
                        "A new baseline is recorded from the latest check, or from the next one. Changes made before then will not be flagged.",
                    StateFile::Allowlist => "Nothing is ignored until you choose Ignore again.",
                    StateFile::Timeline => "The new timeline starts empty.",
                }
            ),
            "Keep a copy and start new",
        ),
    };
    let mut answer = None;
    let id = egui::Id::new("security_state_confirm");
    let modal = dialog::show(ctx, id, 480.0, |ui| {
        dialog::title(ui, &title);
        ui.add_space(4.0);
        ui.add(egui::Label::new(body).wrap());
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            if ui.button("Cancel").clicked() {
                answer = Some(false);
            }
            if ui.add(theme::primary_button(ui, button)).clicked() {
                answer = Some(true);
            }
        });
    });
    if answer.is_none() && modal.should_close() {
        answer = Some(false);
    }
    answer
}
