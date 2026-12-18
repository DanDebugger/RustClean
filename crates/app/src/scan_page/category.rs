//! Categories: the side list and the pop-up for one category.

use super::*;

impl ScanPage {
    pub(super) fn toggle_category(&mut self, cat: &str, on: bool) {
        if let Some(report) = &self.report {
            let scope = self.app_scope.as_ref();
            for (c, s) in report.candidates.iter().zip(self.selected.iter_mut()) {
                if c.category == cat
                    && c.class.is_selectable()
                    && scope.is_none_or(|sc| sc.shows(&c.target_root))
                {
                    *s = on;
                }
            }
        }
    }

    pub(super) fn set_category_filter(&mut self, f: Option<String>) {
        self.category_filter = f;
        self.recompute_visible();
    }

    /// Wide layout: vertical category list with size, file count, safety
    /// mix and (in select mode) selection checkboxes.
    pub(super) fn categories_list(&mut self, ui: &mut Ui) {
        if self.report.is_none() {
            return;
        }
        // Filled first, so the list below can borrow both.
        self.selection();
        let p = palette(ui);
        let select_mode = self.select_mode;
        let stats = &self.stats;
        let selected_per_category = &self.selection_cache.stats().per_category;
        let total = stats.classes.total().bytes;
        let mut toggle = None;
        let mut filter = None;
        let mut open = None;
        theme::card(ui)
            .inner_margin(egui::Margin::same(10))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    RichText::new(self.module_view.categories_title)
                        .small()
                        .strong()
                        .color(p.muted),
                );
                let all_active = self.category_filter.is_none();
                if widgets::list_row(ui, all_active, None, "All", &format_bytes(total)).clicked() {
                    filter = Some(None);
                }
                ScrollArea::vertical()
                    .id_salt((self.id, "categories"))
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        for (s, &selected) in stats.categories.iter().zip(selected_per_category) {
                            let selectable = s.classes.selectable().files;
                            let state = if selectable == 0 {
                                None
                            } else if selected == selectable {
                                Some(Some(true))
                            } else if selected == 0 {
                                Some(Some(false))
                            } else {
                                Some(None)
                            };
                            let active = self.category_filter.as_deref() == Some(s.name.as_str());
                            // The caption sits right under its row, with the
                            // gap after the pair.
                            let resp = ui
                                .scope(|ui| {
                                    ui.spacing_mut().item_spacing.y = 0.0;
                                    let resp = widgets::list_row(
                                        ui,
                                        active,
                                        select_mode.then_some(state),
                                        &widgets::display_text(&s.name),
                                        &format_bytes(s.classes.total().bytes),
                                    )
                                    .on_hover_text("Click for details");
                                    // No button-height minimum for plain text.
                                    ui.spacing_mut().interact_size.y = 0.0;
                                    ui.horizontal(|ui| {
                                        ui.add_space(8.0);
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(s.mix()).small().color(p.muted),
                                            )
                                            .wrap(),
                                        );
                                    });
                                    resp
                                })
                                .inner;
                            ui.add_space(theme::space::XS);
                            if resp.clicked() {
                                // Select mode: the checkbox area toggles the
                                // whole category. Anywhere else opens its
                                // pop-up.
                                let pos =
                                    resp.interact_pointer_pos().map(|p| p.x - resp.rect.left());
                                if select_mode && pos.is_some_and(|x| x < 30.0) && selectable > 0 {
                                    toggle = Some((s.name.clone(), selected != selectable));
                                } else {
                                    open = Some(s.name.clone());
                                }
                            }
                        }
                    });
            });
        if let Some((cat, on)) = toggle {
            self.toggle_category(&cat, on);
        }
        if let Some(f) = filter {
            self.set_category_filter(f);
        }
        if open.is_some() {
            self.category_detail = open;
        }
    }

    /// Pop-up for one category (e.g. "Logs" or an app): what it is, its
    /// size and safety mix, its files, and quick actions.
    pub(super) fn category_dialog(&mut self, ctx: &egui::Context) {
        use egui_phosphor::regular as icon;
        let Some(cat) = self.category_detail.clone() else {
            return;
        };
        if self.confirm.is_some() || self.result.is_some() {
            return;
        }
        let Some(report) = &self.report else {
            self.category_detail = None;
            return;
        };
        let Some(stats) = self.stats.category(&cat) else {
            self.category_detail = None;
            return;
        };
        let idxs: &[usize] = &stats.members;
        let cands = &report.candidates;
        let size = stats.classes.total().bytes;
        let (safe, review) = (stats.classes.safe.files, stats.classes.review.files);
        let locked = idxs.len() - safe - review;
        let selectable: Vec<usize> = idxs
            .iter()
            .copied()
            .filter(|&i| cands[i].class.is_selectable())
            .collect();
        let all_selected = !selectable.is_empty() && selectable.iter().all(|&i| self.selected[i]);
        // Where it comes from, and why it has its class (from the targets).
        let targets: Vec<&rustclean_core::ScanTarget> = report
            .targets
            .iter()
            .filter(|t| t.category == cat)
            .collect();
        // A reason or label is shown only when every location shares it;
        // otherwise one folder's note would read as the whole category's.
        let shared = |f: fn(&rustclean_core::ScanTarget) -> Option<String>| {
            let first = targets.first().and_then(|t| f(t))?;
            targets
                .iter()
                .all(|t| f(t).as_ref() == Some(&first))
                .then_some(first)
        };
        let reason = shared(|t| t.reason.clone());
        let context = shared(|t| t.context.clone());
        let mut roots: Vec<String> = targets
            .iter()
            .map(|t| widgets::tilde_path(&t.root, &self.home))
            .collect();
        roots.dedup();
        let more_roots = roots.len().saturating_sub(3);
        roots.truncate(3);

        let screen = ctx.content_rect();
        let width = (screen.width() - 32.0).clamp(300.0, 600.0);
        let list_h = (screen.height() * 0.85 - 330.0).clamp(140.0, 360.0);
        let home = self.home.as_path();
        let selected = &self.selected;
        let mut flips: Vec<usize> = Vec::new();
        let mut select_all = None;
        let mut show_in_list = false;
        let mut open_file = None;
        let mut close = false;
        let modal = Modal::new(Id::new((self.id, "category_modal"))).show(ctx, |ui| {
            ui.set_width(width);
            let p = palette(ui);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(icon::FOLDER_SIMPLE)
                        .size(18.0)
                        .color(p.accent),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button(icon::X).on_hover_text("Close").clicked() {
                        close = true;
                    }
                    ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(widgets::display_text(&cat))
                                    .strong()
                                    .size(17.0),
                            )
                            .truncate(),
                        );
                    });
                });
            });
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(format!(
                        "{} · {} {}",
                        format_bytes(size),
                        idxs.len(),
                        if idxs.len() == 1 { "file" } else { "files" }
                    ))
                    .strong(),
                );
                if safe > 0 {
                    widgets::badge(
                        ui,
                        widgets::class_icon(SafetyClass::Safe),
                        format!("Safe {safe}"),
                        Tone::Safe,
                    );
                }
                if review > 0 {
                    widgets::badge(
                        ui,
                        widgets::class_icon(SafetyClass::Review),
                        format!("Review {review}"),
                        Tone::Review,
                    );
                }
                if locked > 0 {
                    widgets::badge(
                        ui,
                        icon::LOCK,
                        format!("Not removable {locked}"),
                        Tone::Protected,
                    );
                }
            });
            if let Some(r) = &reason {
                widgets::callout(
                    ui,
                    &widgets::display_text(r),
                    if review > 0 { Tone::Review } else { Tone::Info },
                );
            }
            if let Some(c) = &context {
                ui.add(
                    egui::Label::new(
                        RichText::new(widgets::display_text(c))
                            .small()
                            .color(p.muted),
                    )
                    .wrap(),
                );
            }
            if !roots.is_empty() {
                let mut text = format!("Found in {}", widgets::display_text(&roots.join(", ")));
                if more_roots > 0 {
                    text.push_str(&format!(" and {more_roots} more"));
                }
                ui.add(
                    egui::Label::new(RichText::new(text).small().monospace().color(p.text2)).wrap(),
                );
            }
            ui.separator();
            let row_h = ui.text_style_height(&egui::TextStyle::Body)
                + ui.text_style_height(&egui::TextStyle::Small)
                + 10.0;
            ScrollArea::vertical()
                .id_salt((self.id, "category_files"))
                .max_height(list_h)
                .auto_shrink([false, true])
                .show_rows(ui, row_h, idxs.len(), |ui, range| {
                    for &i in &idxs[range] {
                        let c = &cands[i];
                        ui.horizontal(|ui| {
                            ui.set_height(row_h - 4.0);
                            let mut on = selected[i];
                            if c.class.is_selectable() {
                                if ui.checkbox(&mut on, "").changed() {
                                    flips.push(i);
                                }
                            } else {
                                ui.add_enabled(false, Checkbox::new(&mut false, ""))
                                    .on_disabled_hover_text("RustClean never removes this file");
                            }
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    widgets::class_pill(ui, c.class);
                                    ui.label(RichText::new(format_bytes(c.disk_usage)).strong());
                                    ui.with_layout(
                                        egui::Layout::top_down(egui::Align::Min),
                                        |ui| {
                                            let name = ui
                                                .add(
                                                    egui::Label::new(
                                                        RichText::new(widgets::display_text(
                                                            &c.file_name(),
                                                        ))
                                                        .color(p.text),
                                                    )
                                                    .truncate()
                                                    .sense(egui::Sense::click()),
                                                )
                                                .on_hover_text("Open this file's details")
                                                .on_hover_cursor(egui::CursorIcon::PointingHand);
                                            if name.clicked() {
                                                open_file = Some(i);
                                            }
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(widgets::display_text(
                                                        &widgets::short_path(&c.path, home),
                                                    ))
                                                    .small()
                                                    .monospace()
                                                    .color(p.muted),
                                                )
                                                .truncate(),
                                            );
                                        },
                                    );
                                },
                            );
                        });
                    }
                });
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                if !selectable.is_empty() {
                    let label = if all_selected {
                        format!("{}  Unselect all", icon::SQUARE)
                    } else {
                        format!(
                            "{}  Select all removable ({})",
                            icon::CHECK_SQUARE,
                            selectable.len()
                        )
                    };
                    if ui
                        .button(label)
                        .on_hover_text(
                            "Review files still need your confirmation before anything moves",
                        )
                        .clicked()
                    {
                        select_all = Some(!all_selected);
                    }
                }
                if ui
                    .button(format!("{}  Show in list", icon::FUNNEL))
                    .on_hover_text("Filter the file list to this category")
                    .clicked()
                {
                    show_in_list = true;
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Done").clicked() {
                        close = true;
                    }
                });
            });
        });
        let mut any_on = false;
        for i in flips {
            if let Some(s) = self.selected.get_mut(i) {
                *s = !*s;
                any_on |= *s;
            }
        }
        if let Some(on) = select_all {
            self.toggle_category(&cat, on);
            any_on |= on;
        }
        if any_on {
            self.select_mode = true;
        }
        if show_in_list {
            self.set_category_filter(Some(cat));
            close = true;
        }
        if let Some(i) = open_file {
            // One dialog at a time: the file's details replace this one.
            self.detail = Some(i);
            self.live = None;
            close = true;
        }
        if close || modal.should_close() {
            self.category_detail = None;
        }
    }
}
