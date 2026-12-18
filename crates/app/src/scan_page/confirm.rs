//! Confirmation: the only path from a selection to a running cleanup
//! (`CleanupPlan::from_selection` → `approve` → `Cleaner`).

use super::*;

#[derive(Clone, Copy)]
pub(super) enum ConfirmAction {
    Cancel,
    Simulate,
    Clean,
}

pub(super) struct ConfirmState {
    pub(super) plan: CleanupPlan,
    pub(super) review_ack: bool,
    pub(super) warning_ack: bool,
    /// Totals of `plan`, so the dialog does not add them up every frame.
    summary: PlanSummary,
}

/// What the plan holds, by safety class and by category.
struct PlanSummary {
    classes: ClassTallies,
    categories: Vec<(String, Tally)>,
}

impl PlanSummary {
    fn of(plan: &CleanupPlan) -> Self {
        let mut classes = ClassTallies::default();
        let mut categories: BTreeMap<&str, Tally> = BTreeMap::new();
        for i in plan.items() {
            classes.add(i.class, i.disk_usage);
            categories
                .entry(i.category.as_str())
                .or_default()
                .add(i.disk_usage);
        }
        Self {
            classes,
            categories: categories
                .into_iter()
                .map(|(name, t)| (name.to_string(), t))
                .collect(),
        }
    }
}

/// Used for dry runs so that no Trash/quarantine resources are touched.
/// The cleaner never calls `remove` in a dry run; if it ever did, this
/// refuses.
pub(super) struct DryRunRemover(RemovalMethod);

impl Remover for DryRunRemover {
    fn method(&self) -> RemovalMethod {
        self.0
    }
    fn remove(&self, _: &Path) -> Result<Option<PathBuf>, RemovalError> {
        Err(RemovalError::Io(std::io::Error::other(
            "dry run: removal refused",
        )))
    }
}

impl ScanPage {
    /// Unselects the given paths (from the confirmation's file list) and
    /// rebuilds the pending plan from what is left. Closes the dialog when
    /// nothing remains.
    pub(super) fn exclude_from_confirm(&mut self, paths: &[PathBuf]) {
        let Some(r) = &self.report else { return };
        let drop: HashSet<&Path> = paths.iter().map(PathBuf::as_path).collect();
        for (c, s) in r.candidates.iter().zip(self.selected.iter_mut()) {
            if drop.contains(c.path.as_path()) {
                *s = false;
            }
        }
        let Some(state) = &mut self.confirm else {
            return;
        };
        let selected = app_scope::scoped_selection(r, &self.selected, self.app_scope.as_ref());
        let plan = CleanupPlan::from_selection(selected, state.plan.method, false);
        if plan.items().is_empty() {
            self.confirm = None;
        } else {
            // Acknowledgements stay valid: the plan only got smaller.
            state.summary = PlanSummary::of(&plan);
            state.plan = plan;
        }
    }

    /// Opens the confirmation dialog for the current selection.
    pub fn open_confirm(&mut self) {
        let Some(r) = &self.report else { return };
        let selected = app_scope::scoped_selection(r, &self.selected, self.app_scope.as_ref());
        let plan = CleanupPlan::from_selection(selected, self.method, false);
        if plan.items().is_empty() {
            return;
        }
        self.active_warning = self.module.active_warning_for(plan.items());
        self.last_warning_check = Some(Instant::now());
        self.result = None;
        self.confirm = Some(ConfirmState {
            summary: PlanSummary::of(&plan),
            plan,
            review_ack: false,
            warning_ack: false,
        });
    }

    pub(super) fn confirm_dialog(&mut self, ctx: &egui::Context) {
        let warning = self.active_warning.clone();
        let id = self.id;
        let home = self.home.as_path();
        let mut exclude: Vec<PathBuf> = Vec::new();
        let Some(state) = &mut self.confirm else {
            return;
        };
        let plan = &state.plan;
        let summary = &state.summary;
        let review = summary.classes.review.files;
        let needs_warning_ack = warning.is_some();
        let screen_h = ctx.content_rect().height();

        let modal = dialog::show(ctx, Id::new((id, "confirm")), 720.0, |ui| {
            let p = crate::theme::palette(ui);
            let trash = widgets::trash_name();
            let total = summary.classes.total();
            dialog::title(
                ui,
                &format!(
                    "Clean {} ({})?",
                    stats::files(total.files),
                    format_bytes(total.bytes)
                ),
            );
            // Everything above the acknowledgements scrolls when the window
            // is short, so they and the buttons stay on screen.
            ScrollArea::vertical()
                .id_salt((id, "confirm_body"))
                .max_height((screen_h - 260.0).max(120.0))
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!(
                                "RustClean checks each file again right before moving it. You can undo this: {}",
                                match plan.method {
                                    RemovalMethod::Trash => format!("put files back from the {trash}. Disk space is freed only when you empty the {trash}."),
                                    RemovalMethod::Quarantine => "restore from Quarantine in RustClean.".to_string(),
                                }
                            ))
                            .color(p.muted),
                        )
                        .wrap(),
                    );
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("Destination:").color(p.muted));
                        ui.label(RichText::new(widgets::method_label(plan.method)).strong());
                    });
                    ui.horizontal_wrapped(|ui| {
                        for (class, t) in [
                            (SafetyClass::Safe, summary.classes.safe),
                            (SafetyClass::Review, summary.classes.review),
                        ] {
                            widgets::badge(
                                ui,
                                widgets::class_icon(class),
                                format!(
                                    "{}: {} · {}",
                                    class.label(),
                                    stats::files(t.files),
                                    format_bytes(t.bytes)
                                ),
                                widgets::class_tone(class),
                            );
                        }
                    });
                    if !plan.rejected().is_empty() {
                        widgets::warning(
                            ui,
                            match plan.rejected().len() {
                                1 => "1 selected file is protected or unknown and will be skipped."
                                    .to_string(),
                                n => format!(
                                    "{n} selected files are protected or unknown and will be skipped."
                                ),
                            },
                        );
                    }
                    ui.add_space(6.0);

                    ScrollArea::vertical()
                        .id_salt((id, "confirm_categories"))
                        .max_height(66.0)
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                            for (cat, t) in &summary.categories {
                                ui.label(format!(
                                    "•  {}: {}, {}",
                                    widgets::display_text(cat),
                                    stats::files(t.files),
                                    format_bytes(t.bytes)
                                ));
                            }
                        });
                    ui.add_space(4.0);
                    egui::CollapsingHeader::new(format!(
                        "Review every file ({}) — untick any you want to keep",
                        plan.items().len()
                    ))
                    .id_salt((id, "paths"))
                    .default_open(plan.items().len() <= 50)
                    .show(ui, |ui| {
                        confirm_file_list(ui, id, plan, home, screen_h, &mut exclude);
                    });
                });
            ui.add_space(6.0);
            if review > 0 {
                ui.checkbox(
                    &mut state.review_ack,
                    match review {
                        1 => {
                            "I checked the 1 file marked Review and want it removed too".to_string()
                        }
                        n => format!(
                            "I checked the {n} files marked Review and want them removed too"
                        ),
                    },
                );
            }
            if needs_warning_ack && let Some(w) = &warning {
                widgets::warning(ui, widgets::display_text(w));
                ui.checkbox(&mut state.warning_ack, "Clean anyway");
            }
            ui.add_space(8.0);
            let can_clean =
                (review == 0 || state.review_ack) && (!needs_warning_ack || state.warning_ack);
            let mut action = None;
            ui.horizontal_wrapped(|ui| {
                if ui.button("Cancel").clicked() {
                    action = Some(ConfirmAction::Cancel);
                }
                if ui
                    .add_enabled(
                        review == 0 || state.review_ack,
                        Button::new("Simulate first"),
                    )
                    .on_hover_text("Checks every file without moving anything")
                    .clicked()
                {
                    action = Some(ConfirmAction::Simulate);
                }
                let label = match state.plan.method {
                    RemovalMethod::Trash => format!(
                        "Move {} to {}",
                        stats::files(state.plan.items().len()),
                        widgets::trash_name()
                    ),
                    RemovalMethod::Quarantine => {
                        format!("Quarantine {}", stats::files(state.plan.items().len()))
                    }
                };
                if ui
                    .add_enabled(can_clean, crate::theme::primary_button(ui, &label))
                    .clicked()
                {
                    action = Some(ConfirmAction::Clean);
                }
            });
            action
        });

        let dismissed = modal.should_close();
        self.resolve_confirm(ctx, &exclude, modal.inner, dismissed);
    }

    /// Acts on what happened in the dialog this frame.
    pub(super) fn resolve_confirm(
        &mut self,
        ctx: &egui::Context,
        exclude: &[PathBuf],
        action: Option<ConfirmAction>,
        dismissed: bool,
    ) {
        if !exclude.is_empty() {
            // The plan changed under the buttons: show the smaller plan
            // first rather than acting on a click from the same frame.
            self.exclude_from_confirm(exclude);
            return;
        }
        match action {
            Some(ConfirmAction::Clean) => self.execute_confirmed(ctx, false),
            Some(ConfirmAction::Simulate) => self.execute_confirmed(ctx, true),
            Some(ConfirmAction::Cancel) => self.confirm = None,
            None if dismissed => self.confirm = None,
            None => {}
        }
    }

    /// Duplicate Finder only: copies may go only while the copy their set
    /// keeps is still there, unchanged. The scan may be old (the kept copy
    /// can be cleaned from Large Files, say), so this looks again right
    /// before a cleanup and takes the whole set out of the plan and the
    /// selection otherwise. It only ever shrinks the plan. Returns how many
    /// files it took out.
    fn drop_sets_without_kept_copy(&mut self, plan: &mut CleanupPlan) -> usize {
        let copies = self.module_view.group_by.as_ref().is_some_and(|b| b.copies);
        let Some(r) = self.report.as_ref().filter(|_| copies) else {
            return 0;
        };
        let planned: HashSet<&Path> = plan.items().iter().map(|i| i.path.as_path()).collect();
        // The finder marks exactly the kept copy of a set Protected.
        let kept: HashMap<&str, &rustclean_core::Candidate> = r
            .candidates
            .iter()
            .filter(|c| c.class == SafetyClass::Protected)
            .filter_map(|c| Some((c.context.as_deref()?, c)))
            .collect();
        let mut intact: HashMap<&str, bool> = HashMap::new();
        let mut remaining = Vec::with_capacity(planned.len());
        for (c, selected) in r.candidates.iter().zip(self.selected.iter_mut()) {
            if !planned.contains(c.path.as_path()) {
                continue;
            }
            // A set that cannot be identified counts as having no kept copy.
            let safe = c.context.as_deref().is_some_and(|set| {
                *intact
                    .entry(set)
                    .or_insert_with(|| kept.get(set).is_some_and(|k| unchanged_on_disk(k)))
            });
            if safe {
                remaining.push(c);
            } else {
                *selected = false;
            }
        }
        let dropped = planned.len() - remaining.len();
        if dropped > 0 {
            *plan = CleanupPlan::from_selection(remaining, plan.method, plan.dry_run);
        }
        dropped
    }

    pub(super) fn execute_confirmed(&mut self, ctx: &egui::Context, simulate: bool) {
        let Some(mut state) = self.confirm.take() else {
            return;
        };
        state.plan.dry_run = simulate;
        self.error = None;
        // Re-check right before acting, for the files of this plan: the
        // owning app may have started since the dialog opened, or the poll
        // may not have run yet. A warning the user has not acknowledged in
        // exactly this form (new, or different text) keeps the dialog open
        // and needs a fresh "Clean anyway". This is a point-in-time check: an
        // app can still start before a file moves, which is why the cleaner
        // validates every file again.
        if !state.plan.dry_run {
            let now = self.module.active_warning_for(state.plan.items());
            self.last_warning_check = Some(Instant::now());
            if let Some(text) = now {
                let acked = state.warning_ack && self.active_warning.as_ref() == Some(&text);
                if !acked {
                    self.active_warning = Some(text);
                    state.warning_ack = false;
                    self.confirm = Some(state);
                    return;
                }
            } else {
                self.active_warning = None;
            }
        }
        let left = self.drop_sets_without_kept_copy(&mut state.plan);
        if left > 0 {
            let (files, they) = if left == 1 {
                ("1 file", "it may now be the only copy")
            } else {
                (&*format!("{left} files"), "they may now be the only copies")
            };
            self.error = Some(format!(
                "Left {files} in place: the copy to be kept is gone or has changed since the scan, so {they}. Rescan to compare again."
            ));
            if state.plan.items().is_empty() {
                return;
            }
        }
        let approved = match state.plan.approve(state.review_ack) {
            Ok(p) => p,
            Err(e) => {
                self.error = Some(e.to_string());
                return;
            }
        };
        let total = approved.items().len();
        let rules = self.rules.clone();
        let home = self.home.clone();
        let job = Job::spawn(
            &format!("{}-clean", self.id),
            ctx.clone(),
            move |progress| {
                let method = approved.method;
                let (remover, quarantine_dir): (Box<dyn Remover>, Option<PathBuf>) = if approved
                    .dry_run
                {
                    (Box::new(DryRunRemover(method)), None)
                } else {
                    match method {
                        RemovalMethod::Trash => (Box::new(TrashRemover::new()), None),
                        RemovalMethod::Quarantine => {
                            let q = QuarantineRemover::new_session(&app_data_dir(&home)).map_err(
                                |e| format!("could not create quarantine directory: {e}"),
                            )?;
                            let dir = q.session_dir().to_path_buf();
                            (Box::new(q), Some(dir))
                        }
                    }
                };
                let log = open_operation_log(&home);
                let log_path = log.as_ref().map(|l| l.path().to_path_buf());
                let report = Cleaner::new(rules, remover, log).execute(&approved, progress);
                Ok(CleanOutcome {
                    report,
                    quarantine_dir,
                    log_path,
                })
            },
        );
        match job {
            Ok(job) => {
                self.simulating = simulate;
                self.clean_job = Some((job, total));
            }
            Err(e) => self.error = Some(format!("could not start cleanup: {e}")),
        }
    }
}

/// Still the same regular file the scan saw (size, modification time and
/// identity). Does not follow a link.
fn unchanged_on_disk(c: &rustclean_core::Candidate) -> bool {
    std::fs::symlink_metadata(&c.path).is_ok_and(|m| {
        m.is_file() && rustclean_safety::FileFingerprint::from_metadata(&m) == c.fingerprint
    })
}

/// The plan's files, each with a tick the user can remove. Unticked paths
/// are added to `exclude`.
fn confirm_file_list(
    ui: &mut Ui,
    id: &'static str,
    plan: &CleanupPlan,
    home: &Path,
    screen_h: f32,
    exclude: &mut Vec<PathBuf>,
) {
    let p = palette(ui);
    let row_h = ui.text_style_height(&egui::TextStyle::Body)
        + ui.text_style_height(&egui::TextStyle::Small)
        + 8.0;
    ScrollArea::vertical()
        .id_salt((id, "confirm_files"))
        // Shorter windows give the list less.
        .max_height((screen_h - 480.0).clamp(80.0, 260.0))
        .auto_shrink([false, true])
        .show_rows(ui, row_h, plan.items().len(), |ui, range| {
            for item in &plan.items()[range] {
                ui.horizontal(|ui| {
                    ui.set_height(row_h - 4.0);
                    let name = item
                        .path
                        .file_name()
                        .map(|n| widgets::display_text(&n.to_string_lossy()))
                        .unwrap_or_default();
                    let mut keep_in_plan = true;
                    let tick = ui
                        .checkbox(&mut keep_in_plan, "")
                        .on_hover_text("Untick to keep this file");
                    tick.widget_info(|| {
                        egui::WidgetInfo::selected(
                            egui::WidgetType::Checkbox,
                            true,
                            keep_in_plan,
                            format!("Include {name}"),
                        )
                    });
                    if tick.changed() {
                        exclude.push(item.path.clone());
                    }
                    ui.vertical(|ui| {
                        // Line 1: name (truncates) · size · safety.
                        // Right-aligned parts are laid out first so they
                        // never overlap the name.
                        ui.horizontal(|ui| {
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    widgets::class_pill(ui, item.class);
                                    ui.label(RichText::new(format_bytes(item.disk_usage)).strong());
                                    ui.with_layout(
                                        egui::Layout::left_to_right(egui::Align::Center),
                                        |ui| {
                                            ui.add(egui::Label::new(&name).truncate());
                                        },
                                    );
                                },
                            );
                        });
                        // Line 2: app · folder.
                        ui.add(
                            egui::Label::new(
                                RichText::new(widgets::display_text(&format!(
                                    "{} · {}",
                                    item.category,
                                    widgets::short_path(&item.path, home)
                                )))
                                .small()
                                .color(p.muted),
                            )
                            .truncate(),
                        )
                        .on_hover_text(widgets::display_path(&item.path));
                    });
                });
            }
        });
}
