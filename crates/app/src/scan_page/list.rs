//! The file list (table or stacked cards) and the selection action bar.

use super::*;
use views::rows::GroupRow;
use views::{Row, Tag};

const SIZE_W: f32 = 80.0;
const MODIFIED_W: f32 = 84.0;
const SAFETY_W: f32 = 108.0;
const STATUS_W: f32 = 112.0;
const SECTION_H: f32 = 26.0;
/// A narrower action bar shortens its summary.
const TIGHT_BAR_W: f32 = 760.0;
/// Wider, for "Kept: oldest copy".
const COPIES_STATUS_W: f32 = 148.0;

/// What an App Leftovers row's "Clear cache…" button does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheEntry {
    Ready,
    /// Shown disabled, with this tooltip.
    Unavailable(&'static str),
}

/// The tag of folders found only by the app's name.
const BY_NAME: Tag = Tag {
    text: "Matched by name only",
    kept: false,
};

/// The optional columns. As the table narrows, "modified" goes first, then
/// "status", so the name keeps at least about 220 points.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub(super) struct Columns {
    pub modified: bool,
    pub status: bool,
}

impl Columns {
    pub fn for_width(width: f32) -> Self {
        // Checkbox, name, size and safety, with the gaps between them.
        let base = 34.0 + 220.0 + SIZE_W + SAFETY_W + 32.0;
        let status = width >= base + STATUS_W;
        Self {
            status,
            modified: status && width >= base + STATUS_W + MODIFIED_W + 8.0,
        }
    }
}

impl ScanPage {
    /// File list: a table on wide/medium screens, stacked cards on narrow.
    pub(super) fn table(&mut self, ui: &mut Ui, compact: bool) {
        // Filled first, so group rows can borrow the counts.
        self.selection();
        let Some(report) = &self.report else { return };
        if self.visible.is_empty() && self.app_scope.is_some() {
            widgets::empty_state(
                ui,
                egui_phosphor::regular::CHECK_CIRCLE,
                "No cache found for this app",
                "The scan found nothing to clean in this app's cache folders.",
            );
            return;
        }
        if self.visible.is_empty() {
            widgets::empty_state(
                ui,
                egui_phosphor::regular::FUNNEL,
                "No files match these filters",
                "Change the filter or the search to see more.",
            );
            if ui.button("Show all files").clicked() {
                self.clear_filters();
            }
            return;
        }
        let p = palette(ui);
        let cache_entry = self.cache_entry;
        let view = self.module_view;
        let by = view.group_by.as_ref();
        let arranged = &self.arranged;
        let grouping = &self.grouping;
        let per_group = &self.selection_cache.stats().per_group;
        let group_row = |n: usize| {
            by.map(|by| {
                let shown = &arranged.groups[n];
                GroupRow {
                    by,
                    info: &grouping.groups[shown.group],
                    shown,
                    selected: per_group.get(n).copied().unwrap_or(0),
                    cache: cache_entry.as_ref(),
                }
            })
        };
        let scope = self.app_scope.as_ref();
        let tag_of = |c: &rustclean_core::Candidate| {
            if scope.is_some_and(|s| s.is_by_name(&c.target_root)) {
                Some(BY_NAME)
            } else {
                (view.tag)(c)
            }
        };
        let any_closed = arranged.groups.iter().any(|g| !g.open);
        let selected = &mut self.selected;
        let recommended = &self.recommended;
        let is_rec = |i: usize| recommended.get(i).copied().unwrap_or(false);
        let visible = &self.visible;
        let detail = self.detail;
        let select_mode = self.select_mode;
        let sort = self.sort;
        let home = self.home.as_path();
        let mut clicked = None;
        let mut new_sort = None;
        let mut flip = None;
        let mut toggle = None;
        let mut cache_click = None;
        let mut open_all = None;
        // A grouped list draws its flattened rows; a flat one, its files.
        let count = if by.is_some() {
            arranged.rows.len()
        } else {
            visible.len()
        };
        let row_at = |n: usize| match by {
            Some(_) => arranged.rows[n],
            None => Row::File(visible[n]),
        };
        let body_h = ui.text_style_height(&egui::TextStyle::Body);
        let small_h = ui.text_style_height(&egui::TextStyle::Small);
        theme::card(ui)
            .inner_margin(egui::Margin::same(0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                if compact {
                    let row_h = body_h + small_h + 30.0;
                    ScrollArea::vertical()
                        .id_salt((self.id, "list"))
                        .auto_shrink([false, false])
                        .show_rows(ui, row_h, count, |ui, range| {
                            for at in range {
                                match row_at(at) {
                                    Row::Section { section, .. } => {
                                        // Same height as a card, so the rows
                                        // stay virtual.
                                        ui.allocate_ui_with_layout(
                                            egui::vec2(ui.available_width(), row_h),
                                            egui::Layout::left_to_right(egui::Align::Center),
                                            |ui| {
                                                ui.set_min_height(row_h);
                                                ui.add_space(12.0);
                                                views::rows::section(
                                                    ui,
                                                    &grouping.sections[section],
                                                );
                                            },
                                        );
                                    }
                                    Row::Group(n) => {
                                        let Some(g) = group_row(n) else { continue };
                                        let (resp, changed, cache) =
                                            g.card(ui, select_mode, row_h);
                                        if cache {
                                            cache_click = Some(n);
                                        }
                                        if let Some(on) = changed {
                                            toggle = Some((n, on));
                                        }
                                        if resp.clicked() {
                                            flip = Some(n);
                                        }
                                    }
                                    Row::File(idx) => {
                                        let c = &report.candidates[idx];
                                        let tag = tag_of(c);
                                        let resp = widgets::file_card(
                                            ui,
                                            select_mode.then_some(&mut selected[idx]),
                                            c,
                                            detail == Some(idx),
                                            is_rec(idx),
                                            row_h,
                                            home,
                                            tag.as_ref().map(|t| t.text),
                                        );
                                        if resp.clicked() {
                                            clicked = Some(idx);
                                        }
                                    }
                                }
                            }
                        });
                    return;
                }
                let columns = Columns::for_width(ui.available_width());
                let row_h = body_h + small_h + 14.0;
                ui.push_id((self.id, "table", select_mode, columns), |ui| {
                    // Selectable text would take the click that opens a row.
                    ui.style_mut().interaction.selectable_labels = false;
                    let mut builder = TableBuilder::new(ui)
                        .striped(false)
                        .resizable(false)
                        // Clickable, but not a Tab stop per cell: each row has
                        // one, in its name column (`widgets::row_stop`).
                        .sense(egui::Sense::CLICK)
                        .auto_shrink([false, false])
                        .min_scrolled_height(0.0)
                        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                        // The checkbox column exists only in select mode.
                        .column(Column::exact(if select_mode { 34.0 } else { 8.0 }))
                        .column(Column::remainder().at_least(160.0).clip(true))
                        .column(Column::exact(SIZE_W));
                    if columns.modified {
                        builder = builder.column(Column::exact(MODIFIED_W));
                    }
                    builder = builder.column(Column::exact(SAFETY_W).clip(true));
                    if columns.status {
                        let w = if by.is_some_and(|b| b.copies) {
                            COPIES_STATUS_W
                        } else {
                            STATUS_W
                        };
                        builder = builder.column(Column::exact(w).clip(true));
                    }
                    builder
                        .header(30.0, |mut h| {
                            let title = |ui: &mut Ui, t: &str| {
                                ui.label(RichText::new(t).small().strong().color(p.muted));
                            };
                            // A header that sorts: a second click reverses.
                            let mut sortable = |ui: &mut Ui, t: &str, first: Sort, second: Sort| {
                                use egui_phosphor::regular as i;
                                let mark = match sort {
                                    s if s == first => format!(" {}", i::CARET_DOWN),
                                    s if s == second => format!(" {}", i::CARET_UP),
                                    _ => String::new(),
                                };
                                let text = RichText::new(format!("{t}{mark}"))
                                    .small()
                                    .strong()
                                    .color(p.muted);
                                if ui
                                    .add(Button::new(text).frame(false))
                                    .on_hover_text(format!("Sort by {}", t.to_lowercase()))
                                    .clicked()
                                {
                                    new_sort = Some(if sort == first { second } else { first });
                                }
                            };
                            h.col(|_| {});
                            h.col(|ui| {
                                sortable(ui, "Name and location", Sort::NameAz, Sort::NameZa);
                                if arranged.groups.len() > 1 {
                                    let text = if any_closed {
                                        "Expand all"
                                    } else {
                                        "Collapse all"
                                    };
                                    ui.add_space(theme::space::M);
                                    let text = RichText::new(text).small().color(p.accent);
                                    if ui.add(Button::new(text).frame(false)).clicked() {
                                        open_all = Some(any_closed);
                                    }
                                }
                            });
                            h.col(|ui| sortable(ui, "Size", Sort::Largest, Sort::Smallest));
                            if columns.modified {
                                h.col(|ui| sortable(ui, "Modified", Sort::Newest, Sort::Oldest));
                            }
                            h.col(|ui| title(ui, "Safety"));
                            if columns.status {
                                h.col(|ui| title(ui, "Status"));
                            }
                        })
                        .body(|body| {
                            let draw = |mut row: egui_extras::TableRow<'_, '_>| {
                                let idx = match row_at(row.index()) {
                                    Row::File(idx) => idx,
                                    Row::Section { section, bytes } => {
                                        row.col(|_| {});
                                        row.col(|ui| {
                                            views::rows::section(ui, &grouping.sections[section]);
                                        });
                                        row.col(|ui| {
                                            ui.label(
                                                RichText::new(format_bytes(bytes)).color(p.muted),
                                            );
                                        });
                                        if columns.modified {
                                            row.col(|_| {});
                                        }
                                        row.col(|_| {});
                                        if columns.status {
                                            row.col(|_| {});
                                        }
                                        return;
                                    }
                                    Row::Group(n) => {
                                        let Some(g) = group_row(n) else { return };
                                        row.col(|ui| {
                                            if select_mode {
                                                ui.add_space(8.0);
                                                if let Some(on) = g.checkbox(ui) {
                                                    toggle = Some((n, on));
                                                }
                                            }
                                        });
                                        let mut stop = None;
                                        row.col(|ui| {
                                            stop = Some(widgets::row_stop(
                                                ui,
                                                g.accessible_label(),
                                                false,
                                                None,
                                                None,
                                            ));
                                            if g.cache.is_some() {
                                                ui.with_layout(
                                                    egui::Layout::right_to_left(egui::Align::Center),
                                                    |ui| {
                                                        if g.clear_cache(ui) {
                                                            cache_click = Some(n);
                                                        }
                                                        ui.with_layout(
                                                            egui::Layout::left_to_right(
                                                                egui::Align::Center,
                                                            ),
                                                            |ui| g.name(ui, !columns.status),
                                                        );
                                                    },
                                                );
                                            } else {
                                                g.name(ui, !columns.status)
                                            }
                                        });
                                        row.col(|ui| {
                                            ui.label(RichText::new(format_bytes(g.bytes())).strong());
                                        });
                                        if columns.modified {
                                            row.col(|_| {});
                                        }
                                        row.col(|ui| g.safety(ui));
                                        if columns.status {
                                            row.col(|ui| g.in_use_badge(ui));
                                        }
                                        if row.response().clicked()
                                            || stop.is_some_and(|s| s.clicked())
                                        {
                                            flip = Some(n);
                                        }
                                        return;
                                    }
                                };
                                let c = &report.candidates[idx];
                                let tag = tag_of(c);
                                let kept = tag.as_ref().is_some_and(|t| t.kept);
                                row.set_selected(detail == Some(idx));
                                row.col(|ui| {
                                    if !select_mode {
                                        return;
                                    }
                                    ui.add_space(8.0);
                                    if c.class.is_selectable() {
                                        ui.checkbox(&mut selected[idx], "");
                                    } else {
                                        ui.add_enabled(false, Checkbox::new(&mut false, ""))
                                            .on_disabled_hover_text(if kept {
                                                "One copy of every set is always kept"
                                            } else {
                                                "RustClean never removes this file"
                                            });
                                    }
                                });
                                let mut stop = None;
                                row.col(|ui| {
                                    let label = format!(
                                        "{}, {}, {}{}",
                                        widgets::display_text(&c.file_name()),
                                        c.class.label(),
                                        format_bytes(c.disk_usage),
                                        if kept { ", the copy that is kept" } else { "" }
                                    );
                                    stop = Some(widgets::row_stop(
                                        ui,
                                        label,
                                        detail == Some(idx),
                                        select_mode.then_some(c.class.is_selectable()),
                                        Some(&mut selected[idx]),
                                    ));
                                    // Files sit under their group.
                                    if by.is_some() {
                                        ui.add_space(theme::space::XL);
                                    }
                                    ui.vertical(|ui| {
                                        // The sparkle stands in for the
                                        // status column when it is dropped.
                                        widgets::file_name_label(
                                            ui,
                                            &widgets::display_text(&c.file_name()),
                                            !columns.status && is_rec(idx),
                                        );
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(widgets::tagged_folder(
                                                    c,
                                                    home,
                                                    tag.as_ref()
                                                        .filter(|t| !(t.kept && columns.status))
                                                        .map(|t| t.text),
                                                ))
                                                .small()
                                                .monospace()
                                                .color(p.muted),
                                            )
                                            .truncate(),
                                        );
                                    });
                                });
                                row.col(|ui| {
                                    ui.label(format_bytes(c.disk_usage));
                                });
                                if columns.modified {
                                    row.col(|ui| {
                                        if let Some(m) = c.fingerprint.modified {
                                            let full = widgets::format_local(m);
                                            let day = full.split(' ').next().unwrap_or(&full);
                                            ui.label(RichText::new(day).color(p.text2));
                                        }
                                    });
                                }
                                row.col(|ui| {
                                    widgets::class_pill(ui, c.class);
                                });
                                if columns.status {
                                    row.col(|ui| match &tag {
                                        Some(t) if t.kept => {
                                            widgets::badge(
                                                ui,
                                                egui_phosphor::regular::LOCK,
                                                t.text,
                                                Tone::Protected,
                                            )
                                            .on_hover_text(
                                                "Oldest by modification date. It cannot be selected.",
                                            );
                                        }
                                        _ => widgets::file_status(ui, c, is_rec(idx)),
                                    });
                                }
                                if row.response().clicked() || stop.is_some_and(|s| s.clicked()) {
                                    clicked = Some(idx);
                                }
                            };
                            // Headings are shorter than files, so they cost
                            // less of a small window.
                            if grouping.sections.is_empty() {
                                body.rows(row_h, count, draw);
                            } else {
                                let heights = (0..count).map(|n| match row_at(n) {
                                    Row::Section { .. } => SECTION_H,
                                    _ => row_h,
                                });
                                body.heterogeneous_rows(heights, draw);
                            }
                        });
                });
            });
        if let Some(i) = clicked {
            self.detail = Some(i);
            self.live = None;
        }
        if let Some((n, on)) = toggle {
            self.toggle_group(n, on);
        }
        if let Some(n) = cache_click {
            self.cache_request = self
                .arranged
                .groups
                .get(n)
                .map(|g| self.grouping.groups[g.group].title.clone());
        }
        if let Some(n) = flip {
            self.flip_group(n);
        }
        if let Some(open) = open_all {
            self.set_all_groups(open);
        }
        if let Some(s) = new_sort {
            self.sort = s;
            self.recompute_visible();
        }
    }

    /// The dark floating action bar.
    pub(super) fn action_bar(&mut self, ui: &mut Ui) {
        let Tally { files: n, bytes } = self.selection().total;
        let hidden = self.hidden_selected();
        let busy = self.is_busy();
        let id = self.id;
        let mut open = false;
        let closed = self.selection().closed;
        let method = &mut self.method;
        // Between the phone layout (two lines) and a wide window, the bar has
        // room for little more than the counts.
        let tight = (520.0..TIGHT_BAR_W).contains(&ui.available_width());
        let summary = match hidden {
            0 => format!("{n} selected · {}", format_bytes(bytes)),
            _ if tight => format!("{n} selected, {hidden} hidden"),
            // Filtered out or in a closed group.
            _ if closed > 0 => {
                format!(
                    "{n} selected · {} ({hidden} not shown)",
                    format_bytes(bytes)
                )
            }
            _ => format!(
                "{n} selected · {} ({hidden} not shown by the current filter)",
                format_bytes(bytes)
            ),
        };
        let (select_safe, clear) = widgets::action_bar(ui, &summary, |ui| {
            let p = palette(ui);
            let label = format!("{}  Clean {n} selected…", egui_phosphor::regular::BROOM);
            open = ui
                .add_enabled(n > 0 && !busy, theme::primary_button(ui, &label))
                .clicked();
            egui::ComboBox::from_id_salt((id, "removal_method"))
                .selected_text(RichText::new(widgets::method_label(*method)).color(p.text))
                .show_ui(ui, |ui| {
                    for m in [RemovalMethod::Trash, RemovalMethod::Quarantine] {
                        ui.selectable_value(method, m, widgets::method_label(m));
                    }
                })
                .response
                .on_hover_text(format!(
                    "Both are reversible: restore from the {}, or from Quarantine in RustClean.",
                    widgets::trash_name()
                ));
        });
        if select_safe && let Some(r) = &self.report {
            let scope = self.app_scope.as_ref();
            for (c, s) in r.candidates.iter().zip(self.selected.iter_mut()) {
                if c.class == SafetyClass::Safe && scope.is_none_or(|sc| sc.shows(&c.target_root)) {
                    *s = true;
                }
            }
        }
        if clear {
            self.selected.iter_mut().for_each(|s| *s = false);
        }
        if open {
            self.open_confirm();
        }
    }
}
