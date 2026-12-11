//! The file details dialog.

use super::*;

/// Current state of the file shown in the detail panel, read (lstat only)
/// when the panel opens. Purely informational: the cleaner re-validates
/// every file itself before acting.
pub(super) struct LiveInfo {
    pub(super) path: PathBuf,
    pub(super) created: Option<SystemTime>,
    pub(super) accessed: Option<SystemTime>,
    pub(super) state: LiveState,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum LiveState {
    Unchanged,
    /// Size, modification time or identity differ from the scan.
    Changed,
    Missing,
    Unreadable(String),
}

impl LiveInfo {
    pub(super) fn read(c: &rustclean_core::Candidate) -> Self {
        let (created, accessed, state) = match std::fs::symlink_metadata(&c.path) {
            Ok(m) => {
                let now = rustclean_safety::FileFingerprint::from_metadata(&m);
                let changed = now.size != c.fingerprint.size
                    || now.modified != c.fingerprint.modified
                    || now.inode != c.fingerprint.inode
                    || now.device != c.fingerprint.device;
                (
                    m.created().ok(),
                    m.accessed().ok(),
                    if changed {
                        LiveState::Changed
                    } else {
                        LiveState::Unchanged
                    },
                )
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (None, None, LiveState::Missing),
            Err(e) => (None, None, LiveState::Unreadable(e.to_string())),
        };
        Self {
            path: c.path.clone(),
            created,
            accessed,
            state,
        }
    }
}

impl ScanPage {
    /// File details as a dialog over the list (every layout), so the list
    /// keeps the full width. Closed with ×, Escape or a click outside.
    pub(super) fn detail_dialog(&mut self, ctx: &egui::Context) {
        // One dialog at a time: the confirmation and result take priority.
        if self.detail.is_none()
            || self.category_detail.is_some()
            || self.confirm.is_some()
            || self.result.is_some()
        {
            return;
        }
        let screen = ctx.content_rect();
        let width = (screen.width() - 32.0).clamp(300.0, 560.0);
        let max_h = (screen.height() * 0.85 - 48.0).max(240.0);
        let modal = Modal::new(Id::new((self.id, "detail_modal"))).show(ctx, |ui| {
            ui.set_width(width);
            self.detail_card(ui, max_h);
        });
        if modal.should_close() {
            self.detail = None;
            self.live = None;
        }
    }

    /// The file shown `step` places before/after the open one in the
    /// current (filtered) list.
    pub(super) fn neighbour(&self, step: isize) -> Option<usize> {
        let pos = self.visible.iter().position(|&i| Some(i) == self.detail)?;
        let next = pos.checked_add_signed(step)?;
        self.visible.get(next).copied()
    }

    /// Details of the clicked file, including *why* it has its class, shown
    /// inside the detail dialog.
    ///
    /// `max_h` bounds the content: the header (name, safety, selection and
    /// actions) and the footer are always visible and the rest scrolls.
    pub(super) fn detail_card(&mut self, ui: &mut Ui, max_h: f32) {
        use egui_phosphor::regular as icon;
        let p = palette(ui);
        let Some(idx) = self.detail else { return };
        let Some(report) = &self.report else { return };
        let Some(c) = report.candidates.get(idx) else {
            return;
        };
        if self.live.as_ref().is_none_or(|l| l.path != c.path) {
            self.live = Some(LiveInfo::read(c));
        }
        let live = self.live.as_ref().filter(|l| l.path == c.path);
        let method = self.method;
        let id = self.id;
        let is_selected = self.selected.get(idx).copied().unwrap_or(false);
        let (prev, next) = (self.neighbour(-1), self.neighbour(1));
        let position = self.visible.iter().position(|&i| i == idx);
        let shown = self.visible.len();
        let mut close = false;
        let mut refresh = false;
        let mut toggle = false;
        let mut go = None;
        egui::Frame::new().show(ui, |ui| {
                ui.set_width(ui.available_width());
                let top = ui.cursor().top();

                // Header: name + close, then safety and actions.
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(icon::FILE)
                            .size(16.0)
                            .color(p.text2),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .small_button(icon::X)
                            .on_hover_text("Close details")
                            .clicked()
                        {
                            close = true;
                        }
                        ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(widgets::display_text(&c.file_name()))
                                        .strong()
                                        .size(15.0),
                                )
                                .truncate(),
                            )
                            .on_hover_text(widgets::display_path(&c.path));
                        });
                    });
                });
                let rec = rustclean_core::recommend(c, SystemTime::now());
                ui.horizontal_wrapped(|ui| {
                    widgets::class_pill(ui, c.class);
                    if rec.is_recommended() {
                        widgets::badge(ui, icon::SPARKLE, "Recommended", Tone::Safe)
                        .on_hover_text(rec.reason());
                    }
                    ui.label(RichText::new(format_bytes(c.disk_usage)).strong());
                });
                ui.horizontal_wrapped(|ui| {
                    if c.class.is_selectable() {
                        let label = if is_selected {
                            format!("{}  Selected for cleanup", icon::CHECK_SQUARE)
                        } else {
                            format!("{}  Select for cleanup", icon::SQUARE)
                        };
                        let button = if is_selected {
                            Button::new(RichText::new(label).color(p.accent))
                                .fill(p.accent_soft)
                        } else {
                            Button::new(label)
                        };
                        if ui
                            .add(button)
                            .on_hover_text(if is_selected {
                                "Click to keep this file (unselect it)"
                            } else {
                                "Adds this file to the selection; you still confirm before anything moves"
                            })
                            .clicked()
                        {
                            toggle = true;
                        }
                    } else {
                        ui.add_enabled(
                            false,
                            Button::new(format!("{}  Cannot be removed", icon::LOCK_SIMPLE)),
                        );
                    }
                    if ui
                        .small_button(format!("{}  {}", icon::FOLDER_OPEN, widgets::reveal_label()))
                        .clicked()
                    {
                        widgets::reveal_in_file_manager(&c.path);
                    }
                    if ui
                        .small_button(format!("{}  Copy path", icon::COPY))
                        .clicked()
                    {
                        ui.ctx().copy_text(c.path.display().to_string());
                    }
                    if ui
                        .small_button(icon::ARROW_CLOCKWISE)
                        .on_hover_text("Check the file again")
                        .clicked()
                    {
                        refresh = true;
                    }
                });
                ui.separator();

                // Room for the footer (previous / next) below the scroll area.
                let footer_h = ui.spacing().interact_size.y + 20.0;
                let used = ui.cursor().top() - top;
                ScrollArea::vertical()
                    .id_salt((id, "detail_scroll"))
                    .max_height((max_h - used - footer_h).max(80.0))
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        let why = c.reason.as_deref().map_or_else(
                            || {
                                match c.class {
                                    SafetyClass::Safe => {
                                        "Rebuilt automatically when it is needed again."
                                    }
                                    SafetyClass::Review => {
                                        "Check that you no longer need this before removing it."
                                    }
                                    _ => "RustClean never removes this.",
                                }
                                .to_string()
                            },
                            widgets::display_text,
                        );
                        widgets::callout(
                            ui,
                            &format!("{}  Why {}: {why}", widgets::class_icon(c.class), c.class.label()),
                            widgets::class_tone(c.class),
                        );
                        match live.map(|l| &l.state) {
                            Some(LiveState::Unchanged) => widgets::callout(
                                ui,
                                "Checked just now: unchanged since the scan. It is checked again right before cleanup.",
                                Tone::Info,
                            ),
                            Some(LiveState::Changed) => widgets::warning(
                                ui,
                                "Changed since the scan. It will be skipped; rescan to include the new version.",
                            ),
                            Some(LiveState::Missing) => widgets::warning(
                                ui,
                                "No longer exists (the app may have removed it).",
                            ),
                            Some(LiveState::Unreadable(e)) => widgets::warning(
                                ui,
                                format!("Cannot be read right now: {}", widgets::display_text(e)),
                            ),
                            None => {}
                        }
                        ui.add_space(4.0);
                        // The value column takes what is left, so long paths
                        // wrap instead of widening the dialog.
                        let value_w = (ui.available_width() - 120.0).max(120.0);
                        egui::Grid::new((id, "detail"))
                            .num_columns(2)
                            .spacing([10.0, 5.0])
                            .show(ui, |ui| {
                                let row = |ui: &mut Ui, k: &str, v: String| {
                                    ui.label(RichText::new(k).color(p.muted));
                                    ui.vertical(|ui| {
                                        ui.set_width(value_w);
                                        ui.add(egui::Label::new(v).wrap());
                                    });
                                    ui.end_row();
                                };
                                row(ui, "App / category", widgets::display_text(&c.category));
                                if let Some(ctx) = &c.context {
                                    row(ui, "Source", widgets::display_text(ctx));
                                }
                                row(ui, "Full path", widgets::display_path(&c.path));
                                row(ui, "Type", widgets::file_kind(&c.path).into());
                                row(ui, "Size", format_bytes(c.size));
                                row(ui, "Size on disk", format_bytes(c.disk_usage));
                                if let Some(m) = c.fingerprint.modified {
                                    row(ui, "Modified", widgets::date_and_age(m));
                                }
                                if let Some(t) = live.and_then(|l| l.created) {
                                    row(ui, "Created", widgets::date_and_age(t));
                                }
                                if let Some(t) = live.and_then(|l| l.accessed) {
                                    row(ui, "Last opened", widgets::date_and_age(t));
                                }
                                row(
                                    ui,
                                    "Scan folder",
                                    widgets::display_path(&c.target_root),
                                );
                                row(
                                    ui,
                                    "Destination",
                                    if c.class.is_selectable() {
                                        format!("{} (restorable)", widgets::method_label(method))
                                    } else {
                                        "None: it stays where it is".into()
                                    },
                                );
                                row(
                                    ui,
                                    "Advice",
                                    if rec.is_recommended() {
                                        format!("Delete: {}", rec.reason())
                                    } else {
                                        format!("Keep for now: {}", rec.reason())
                                    },
                                );
                            });
                        ui.add_space(4.0);
                        let impact = match c.class {
                            SafetyClass::Safe => {
                                "If removed: the app recreates it when needed; the first launch or load may be a little slower."
                            }
                            SafetyClass::Review => {
                                "If removed: it may not come back, or the app may lose offline data or history it kept here."
                            }
                            _ => "Not removable: RustClean will skip it even if selected.",
                        };
                        ui.add(
                            egui::Label::new(RichText::new(impact).small().color(p.muted)).wrap(),
                        );
                    });
                ui.separator();
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(prev.is_some(), Button::new(format!("{}  Previous", icon::CARET_LEFT)))
                        .clicked()
                    {
                        go = prev;
                    }
                    if ui
                        .add_enabled(next.is_some(), Button::new(format!("Next  {}", icon::CARET_RIGHT)))
                        .clicked()
                    {
                        go = next;
                    }
                    if let Some(pos) = position {
                        ui.label(
                            RichText::new(format!("{} of {shown}", pos + 1))
                                .small()
                                .color(p.muted),
                        );
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("Done").clicked() {
                            close = true;
                        }
                    });
                });
            });
        if toggle && let Some(s) = self.selected.get_mut(idx) {
            *s = !*s;
            if *s {
                self.select_mode = true;
            }
        }
        if let Some(i) = go {
            self.detail = Some(i);
            self.live = None;
        }
        if close {
            self.detail = None;
        }
        if close || refresh {
            self.live = None;
        }
    }
}
