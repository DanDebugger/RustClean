//! Overview tab: what is worth a look, what was not checked and what these
//! checks cannot do.

use std::collections::HashSet;

use egui::{RichText, Ui};
use rustclean_security::{
    Change, Detection, Incident, ProtectionStatus, RuleMeta, Severity, rules,
};

use super::{SecurityPage, Selection, Tab, severity_pill};
use crate::theme::{self, palette};
use crate::widgets::{self, Tone};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    /// Review and higher.
    pub review: usize,
    /// Info only: context, not counted in the headline.
    pub notices: usize,
}

pub(super) fn count<'a>(detections: impl Iterator<Item = &'a Detection>) -> Counts {
    detections.fold(Counts::default(), |mut c, d| {
        if d.rule.severity >= Severity::Review {
            c.review += 1;
        } else {
            c.notices += 1;
        }
        c
    })
}

/// The detections that are in no incident.
pub(super) fn ungrouped<'a>(
    detections: impl Iterator<Item = &'a Detection>,
    incidents: &[Incident<'a>],
) -> impl Iterator<Item = &'a Detection> {
    let grouped: HashSet<*const Detection> = incidents
        .iter()
        .flat_map(|i| i.detections.iter().map(|d| std::ptr::from_ref(*d)))
        .collect();
    detections.filter(move |d| !grouped.contains(&std::ptr::from_ref(*d)))
}

/// What the headline and badge count: each incident once, and every detection
/// that is in none.
pub(super) fn tally<'a>(
    active: impl Iterator<Item = &'a Detection>,
    incidents: &[Incident<'a>],
) -> Counts {
    let mut counts = count(ungrouped(active, incidents));
    for incident in incidents {
        if incident.priority >= Severity::Review {
            counts.review += 1;
        } else {
            counts.notices += 1;
        }
    }
    counts
}

/// Names an incident by its first signal, so the dialog can find it again.
pub(super) fn anchor(incident: &Incident) -> Selection {
    let first = incident.detections[0];
    Selection {
        subject: first.subject.clone(),
        rule: Some(first.rule.id),
    }
}

/// How many different rules an incident holds.
pub(super) fn signal_count(incident: &Incident) -> usize {
    incident
        .detections
        .iter()
        .map(|d| d.rule.id)
        .collect::<HashSet<_>>()
        .len()
}

fn headline(counts: Option<Counts>) -> String {
    match counts {
        None => "Nothing has been checked yet".into(),
        Some(Counts { review: 1, .. }) => "1 thing to look at".into(),
        Some(Counts { review: 0, notices }) if notices > 0 => {
            "Nothing marked for review in what was checked".into()
        }
        Some(Counts { review: 0, .. }) => "No matching signals in what was checked".into(),
        Some(Counts { review, .. }) => format!("{review} things to look at"),
    }
}

/// Everything one rule matched, shown as one card.
pub(super) struct Group<'a> {
    pub rule: &'static RuleMeta,
    pub detections: Vec<&'a Detection>,
}

/// One group per rule, most severe first, then by rule ID.
pub(super) fn group<'a>(detections: impl Iterator<Item = &'a Detection>) -> Vec<Group<'a>> {
    let mut groups: Vec<Group<'a>> = Vec::new();
    for d in detections {
        match groups.iter_mut().find(|g| g.rule.id == d.rule.id) {
            Some(g) => g.detections.push(d),
            None => groups.push(Group {
                rule: d.rule,
                detections: vec![d],
            }),
        }
    }
    groups.sort_by(|a, b| {
        b.rule
            .severity
            .cmp(&a.rule.severity)
            .then(a.rule.id.cmp(b.rule.id))
    });
    groups
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// What was skipped, unreadable or never checked, in plain language.
fn gaps(page: &SecurityPage) -> Vec<String> {
    let mut gaps = Vec::new();
    match &page.audit {
        None => gaps.push("Startup items and running processes have not been checked.".into()),
        Some(audit) => {
            for location in &audit.persistence.unreadable_locations {
                gaps.push(format!(
                    "Startup location could not be read: {}",
                    widgets::display_path(location)
                ));
            }
            let unread = audit
                .detections
                .iter()
                .filter(|d| d.rule.id == rules::persistence::UNREADABLE.id)
                .count();
            if unread > 0 {
                gaps.push(format!(
                    "{} listed but not read.",
                    plural(unread, "startup definition was", "startup definitions were")
                ));
            }
            let uncompared = audit
                .changes
                .values()
                .filter(|c| **c == Change::NotCompared)
                .count();
            if uncompared > 0 {
                gaps.push(format!(
                    "{} not be fully compared with the baseline.",
                    plural(uncompared, "startup item could", "startup items could")
                ));
            }
            let hidden = audit.processes.unavailable_paths;
            if hidden > 0 {
                gaps.push(format!(
                    "{} not say which file it runs.",
                    plural(hidden, "running process did", "running processes did")
                ));
            }
        }
    }
    match page.files.report() {
        None => gaps.push("No files have been checked. Use File scan to choose some.".into()),
        Some(r) => {
            if r.cancelled {
                gaps.push("The file scan was canceled before every file was checked.".into());
            }
            if r.limit_reached {
                gaps.push("The file scan stopped at its file or size limit.".into());
            }
            if r.skipped > 0 {
                gaps.push(format!(
                    "{} skipped (links, or over 16 MiB).",
                    plural(r.skipped as usize, "file was", "files were")
                ));
            }
            if r.issues > 0 {
                gaps.push(format!(
                    "{} could not be read.",
                    plural(r.issues as usize, "file", "files")
                ));
            }
            if r.extra_findings > 0 {
                gaps.push(format!(
                    "{} more file findings are not listed or counted here.",
                    r.extra_findings
                ));
            }
        }
    }
    match page.protection.report() {
        None => gaps.push("System protection has not been checked.".into()),
        Some(r) => {
            let unknown = r.count(ProtectionStatus::Unknown);
            if unknown > 0 {
                gaps.push(format!(
                    "{} could not be determined.",
                    plural(unknown, "system protection setting", "protection settings")
                ));
            }
        }
    }
    gaps
}

const LIMITS: [&str; 3] = [
    "On demand only: results are from the last time a check ran, not live.",
    "It does not block, stop or remove anything on its own.",
    "It cannot see everything. A few built-in rules look for common warning signs, so other problems can be missed.",
];

pub(super) enum Action {
    Open(Selection),
    OpenIncident(Selection),
    Go(Tab),
}

pub(super) fn ui(ui: &mut Ui, page: &SecurityPage) -> Option<Action> {
    let mut action = None;
    egui::ScrollArea::vertical()
        .id_salt("security_overview_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            summary_card(ui, page, &mut action);
            ui.add_space(10.0);
            protection_notice(ui, page, &mut action);
            let incidents = page.incidents();
            incidents_ui(ui, page, &incidents, &mut action);
            groups_ui(ui, page, &incidents, &mut action);
            let width = ui.available_width();
            let gaps = gaps(page);
            let cols = if width >= 960.0 && !gaps.is_empty() {
                2
            } else {
                1
            };
            let cards = if gaps.is_empty() { 1 } else { 2 };
            widgets::card_grid(ui, cards, cols, 10.0, |ui, i| {
                if i == 0 && !gaps.is_empty() {
                    list_card(ui, "Not checked or not readable", &gaps);
                } else {
                    list_card(ui, "What these checks can and cannot do", &LIMITS);
                }
            });
        });
    action
}

fn summary_card(ui: &mut Ui, page: &SecurityPage, action: &mut Option<Action>) {
    let p = palette(ui);
    theme::card(ui).show(ui, |ui| {
        ui.set_width(ui.available_width());
        let counts = page.counts();
        let ignored = page
            .detections()
            .filter(|d| page.state.is_ignored(d))
            .count();
        // "No matching signals" would be wrong when some are only ignored.
        let title = match counts {
            Some(c) if c.review == 0 && ignored > 0 => {
                "Nothing to look at apart from ignored signals".into()
            }
            _ => headline(counts),
        };
        ui.add(egui::Label::new(RichText::new(title).size(22.0).strong()).wrap());
        if let Some(c) = counts {
            let first = page
                .incidents()
                .iter()
                .filter(|i| i.priority == Severity::LookFirst)
                .count();
            ui.horizontal_wrapped(|ui| {
                if first > 0 {
                    widgets::pill(ui, format!("{first} to look at first"), Tone::Protected);
                }
                widgets::pill(
                    ui,
                    format!("{} to review", c.review),
                    if c.review > 0 {
                        Tone::Review
                    } else {
                        Tone::Unknown
                    },
                );
                widgets::pill(ui, plural(c.notices, "notice", "notices"), Tone::Info);
                if ignored > 0 {
                    widgets::pill(ui, format!("{ignored} ignored"), Tone::Unknown);
                }
            });
            ui.add(
                egui::Label::new(
                    RichText::new(
                        "A signal is a reason to look, not a verdict. Signals about the same program count once. Notices are counted separately.",
                    )
                    .small()
                    .color(p.muted),
                )
                .wrap(),
            );
        }
        let when = |t: Option<std::time::SystemTime>| {
            t.map_or_else(|| "not checked yet".into(), widgets::time_ago)
        };
        for (what, at) in [
            ("Startup items and processes", page.last_scan),
            ("Files", page.files.last_scan()),
            ("System protection", page.protection.last_check()),
        ] {
            ui.label(
                RichText::new(format!("{what}: {}", when(at)))
                    .small()
                    .color(p.text2),
            );
        }
        ui.horizontal_wrapped(|ui| {
            if ui.button("Choose files to scan").clicked() {
                *action = Some(Action::Go(Tab::Files));
            }
            if ui.button("Check system protection").clicked() {
                *action = Some(Action::Go(Tab::Protection));
            }
            if ignored > 0 && ui.button("See ignored").clicked() {
                *action = Some(Action::Go(Tab::History));
            }
        });
    });
}

/// Protection settings are not detections, so they are reported on their own.
fn protection_notice(ui: &mut Ui, page: &SecurityPage, action: &mut Option<Action>) {
    let Some(problems) = page.protection.problems().filter(|n| *n > 0) else {
        return;
    };
    widgets::callout(
        ui,
        &format!(
            "Your system reports {} off.",
            plural(problems, "protection setting", "protection settings")
        ),
        Tone::Review,
    );
    if ui.button("See System protection").clicked() {
        *action = Some(Action::Go(Tab::Protection));
    }
    ui.add_space(10.0);
}

/// One card per incident, highest priority first.
fn incidents_ui(
    ui: &mut Ui,
    page: &SecurityPage,
    incidents: &[Incident],
    action: &mut Option<Action>,
) {
    if incidents.is_empty() {
        return;
    }
    let cols = if ui.available_width() >= 960.0 { 2 } else { 1 };
    widgets::card_grid_aligned(
        ui,
        "security_incidents",
        incidents.len(),
        cols,
        10.0,
        |ui, i, pad| {
            let p = palette(ui);
            let incident = &incidents[i];
            theme::card(ui)
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        severity_pill(ui, incident.priority);
                        widgets::pill(
                            ui,
                            format!("{} signals together", signal_count(incident)),
                            Tone::Unknown,
                        );
                    });
                    let name = page.incident_name(incident);
                    ui.add(egui::Label::new(RichText::new(name).strong()).truncate());
                    ui.add(
                        egui::Label::new(RichText::new(&incident.why).small().color(p.muted))
                            .wrap(),
                    );
                    ui.add_space(pad);
                    if ui.button("See signals").clicked() {
                        *action = Some(Action::OpenIncident(anchor(incident)));
                    }
                })
                .response
        },
    );
}

fn groups_ui(
    ui: &mut Ui,
    page: &SecurityPage,
    incidents: &[Incident],
    action: &mut Option<Action>,
) {
    let groups = group(ungrouped(page.active(), incidents));
    if groups.is_empty() {
        return;
    }
    let width = ui.available_width();
    let cols = if width >= 960.0 {
        3
    } else if width >= 640.0 {
        2
    } else {
        1
    };
    widgets::card_grid_aligned(
        ui,
        "security_groups",
        groups.len(),
        cols,
        10.0,
        |ui, i, pad| {
            let p = palette(ui);
            let g = &groups[i];
            let first = g.detections[0];
            theme::card(ui)
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        severity_pill(ui, g.rule.severity);
                        if g.detections.len() > 1 {
                            widgets::pill(
                                ui,
                                widgets::count(g.detections.len() as u64, "item"),
                                Tone::Unknown,
                            );
                        }
                    });
                    ui.add(egui::Label::new(RichText::new(g.rule.title).strong()).wrap());
                    let name = page.subject_name(&first.subject);
                    let who = match g.detections.len() - 1 {
                        0 => name,
                        more => format!("{name} and {more} more"),
                    };
                    ui.add(egui::Label::new(RichText::new(who).small().color(p.text2)).truncate());
                    ui.add(
                        egui::Label::new(RichText::new(g.rule.explanation).small().color(p.muted))
                            .wrap(),
                    );
                    ui.add_space(pad);
                    if ui.button("Details").clicked() {
                        *action = Some(Action::Open(Selection {
                            subject: first.subject.clone(),
                            rule: Some(g.rule.id),
                        }));
                    }
                })
                .response
        },
    );
}

fn list_card(ui: &mut Ui, title: &str, lines: &[impl AsRef<str>]) {
    let p = palette(ui);
    theme::card(ui).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.label(RichText::new(title).strong());
        for line in lines {
            ui.add(
                egui::Label::new(
                    RichText::new(format!("• {}", line.as_ref()))
                        .small()
                        .color(p.text2),
                )
                .wrap(),
            );
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustclean_security::Subject;
    use rustclean_security::rules::{persistence, process};

    fn detection(rule: &'static RuleMeta, pid: u32) -> Detection {
        Detection {
            rule,
            subject: Subject::Process {
                pid,
                start: 0,
                exe: None,
            },
            evidence: Vec::new(),
            content_hash: None,
        }
    }

    #[test]
    fn headline_counts_review_and_higher_only() {
        static URGENT: RuleMeta = RuleMeta {
            id: "TEST-001",
            title: "t",
            severity: Severity::LookFirst,
            explanation: "e",
            benign_causes: "b",
        };
        let all = [
            detection(&process::PATH_UNAVAILABLE, 1),
            detection(&persistence::PROGRAM_MISSING, 2),
            detection(&process::HIDDEN_EXECUTABLE, 3),
            detection(&URGENT, 4),
        ];
        let c = count(all.iter());
        assert_eq!(
            c,
            Counts {
                review: 2,
                notices: 2
            }
        );
        assert_eq!(headline(Some(c)), "2 things to look at");
        assert_eq!(
            headline(Some(count(all[2..3].iter()))),
            "1 thing to look at"
        );
        assert_eq!(
            headline(Some(count(all[..2].iter()))),
            "Nothing marked for review in what was checked"
        );
        assert_eq!(
            headline(Some(Counts::default())),
            "No matching signals in what was checked"
        );
        assert_eq!(headline(None), "Nothing has been checked yet");
    }

    #[test]
    fn repeats_group_into_one_card_sorted_by_severity() {
        static URGENT: RuleMeta = RuleMeta {
            id: "ZZZ-001",
            title: "t",
            severity: Severity::LookFirst,
            explanation: "e",
            benign_causes: "b",
        };
        let mut all: Vec<Detection> = vec![detection(&process::PATH_UNAVAILABLE, 0)];
        all.extend((1..=20).map(|pid| detection(&process::UNUSUAL_LOCATION, pid)));
        all.push(detection(&persistence::INLINE_SCRIPT, 30));
        all.push(detection(&URGENT, 31));
        let groups = group(all.iter());
        let shape: Vec<_> = groups
            .iter()
            .map(|g| (g.rule.id, g.detections.len()))
            .collect();
        assert_eq!(
            shape,
            [
                ("ZZZ-001", 1),
                ("PER-004", 1),
                ("PROC-003", 20),
                ("PROC-004", 1),
            ]
        );
    }
}
