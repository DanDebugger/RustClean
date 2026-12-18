//! How group and section rows are drawn, in the table and as cards.

use egui::{Checkbox, CornerRadius, Margin, Response, RichText, Ui};
use egui_phosphor::regular as icon;

use super::grouping::{GroupInfo, ShownGroup};
use super::{GroupBy, Heading};
use crate::theme::palette;
use crate::widgets::{self, Tone, format_bytes};

/// One group row, ready to draw.
pub(in crate::scan_page) struct GroupRow<'a> {
    pub by: &'a GroupBy,
    pub info: &'a GroupInfo,
    pub shown: &'a ShownGroup,
    /// Selected files among the shown ones.
    pub selected: usize,
    /// The "Clear cache…" button of an App Leftovers row, when it has one.
    pub cache: Option<&'a crate::scan_page::CacheEntry>,
}

impl GroupRow<'_> {
    pub fn title(&self) -> String {
        let title = widgets::display_text(&self.info.title);
        if self.by.copies {
            let n = self.info.classes.total().files;
            format!("{title} · {n} {}", if n == 1 { "copy" } else { "copies" })
        } else {
            title
        }
    }

    /// Counts and where the files come from. `in_use` adds the words when
    /// there is no room for the badge.
    pub fn subtitle(&self, in_use: bool) -> String {
        let mut parts = Vec::new();
        if in_use && self.shown.in_use {
            parts.push("In use".to_string());
        }
        if self.selected > 0 {
            parts.push(format!("{} selected", self.selected));
        }
        if self.by.copies {
            parts.push(self.info.detail.clone());
            parts.push(format!(
                "reclaimable {}",
                format_bytes(self.info.classes.selectable().bytes)
            ));
        } else {
            parts.push(self.shown.classes.mix());
            parts.push(self.info.detail.clone());
        }
        parts.join(" · ")
    }

    /// Size of the shown files; for a set of copies, of the whole set.
    pub fn bytes(&self) -> u64 {
        if self.by.copies {
            self.info.classes.total().bytes
        } else {
            self.shown.classes.total().bytes
        }
    }

    /// What a screen reader says for the row: its name, whether it is open,
    /// and what is in it.
    pub fn accessible_label(&self) -> String {
        format!(
            "{}, {}, {}",
            self.title(),
            if self.shown.open {
                "expanded"
            } else {
                "collapsed"
            },
            self.subtitle(false)
        )
    }

    /// The group checkbox. Only removable files count, so a group with
    /// none is disabled. Returns the new state when clicked.
    pub fn checkbox(&self, ui: &mut Ui) -> Option<bool> {
        let selectable = self.shown.classes.selectable().files;
        if selectable == 0 {
            ui.add_enabled(false, Checkbox::new(&mut false, ""))
                .on_disabled_hover_text("Nothing here can be removed");
            return None;
        }
        let all = self.selected == selectable;
        let mut on = all;
        let response = ui
            .add(Checkbox::new(&mut on, "").indeterminate(!all && self.selected > 0))
            .on_hover_text(if self.by.copies {
                "Select every copy except the kept one"
            } else {
                "Select every removable file in this group"
            });
        let title = self.title();
        response.widget_info(|| {
            egui::WidgetInfo::selected(
                egui::WidgetType::Checkbox,
                true,
                all,
                format!("Select group {title}"),
            )
        });
        response.changed().then_some(!all)
    }

    /// One class, or "Mixed" with the counts on hover.
    pub fn safety(&self, ui: &mut Ui) {
        use rustclean_core::SafetyClass::*;
        let c = &self.shown.classes;
        let present: Vec<_> = [
            (Safe, c.safe),
            (Review, c.review),
            (Unknown, c.unknown),
            (Protected, c.protected),
        ]
        .into_iter()
        .filter(|(_, t)| t.files > 0)
        .collect();
        match present.as_slice() {
            [(class, _)] => {
                widgets::class_pill(ui, *class);
            }
            // The kept copy is expected in every set.
            _ if self.by.copies && c.review.files > 0 => {
                widgets::class_pill(ui, Review);
            }
            _ => {
                widgets::badge(ui, icon::LIST_BULLETS, "Mixed", Tone::Info).on_hover_text(c.mix());
            }
        }
    }

    /// "Clear cache…": opens App Caches for this bundle id. Returns whether
    /// it was clicked. Only rows whose key is a bundle id have one.
    pub fn clear_cache(&self, ui: &mut Ui) -> bool {
        let Some(entry) = self.cache else {
            return false;
        };
        if !super::leftovers::is_bundle_id(&self.info.title) {
            return false;
        }
        let text = format!("{}  Clear cache…", icon::BROOM);
        match entry {
            crate::scan_page::CacheEntry::Ready => ui
                .add(egui::Button::new(text))
                .on_hover_text(
                    "Look at this app's caches in App Caches. Nothing is moved until you confirm.",
                )
                .clicked(),
            crate::scan_page::CacheEntry::Unavailable(why) => {
                ui.add_enabled(false, egui::Button::new(text))
                    .on_disabled_hover_text(*why);
                false
            }
        }
    }

    pub fn in_use_badge(&self, ui: &mut Ui) {
        if self.shown.in_use {
            widgets::badge(ui, icon::PLAY, "In use", Tone::Review)
                .on_hover_text("Its app was running during the scan");
        }
    }

    /// Caret, icon, title and subtitle.
    pub fn name(&self, ui: &mut Ui, in_use: bool) {
        // Selectable text would take the click that opens the group.
        ui.style_mut().interaction.selectable_labels = false;
        let p = palette(ui);
        let caret = if self.shown.open {
            icon::CARET_DOWN
        } else {
            icon::CARET_RIGHT
        };
        ui.label(RichText::new(caret).color(p.muted));
        ui.label(RichText::new(self.info.icon).size(17.0).color(p.accent));
        ui.vertical(|ui| {
            ui.add(egui::Label::new(RichText::new(self.title()).strong().color(p.text)).truncate());
            let subtitle = self.subtitle(in_use);
            ui.add(egui::Label::new(RichText::new(&subtitle).small().color(p.muted)).truncate())
                .on_hover_text(subtitle);
        });
    }

    /// The narrow layout's card. Returns the card, a checkbox change and
    /// whether "Clear cache…" was clicked.
    pub fn card(
        &self,
        ui: &mut Ui,
        select_mode: bool,
        height: f32,
    ) -> (Response, Option<bool>, bool) {
        let p = palette(ui);
        let mut toggled = None;
        let mut cache = false;
        let response = widgets::clickable(ui, |ui| {
            egui::Frame::new()
                .fill(p.surface2)
                .corner_radius(CornerRadius::same(crate::theme::radius::CONTROL))
                .inner_margin(Margin::symmetric(12, 8))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.set_height(height - 17.0);
                    ui.horizontal(|ui| {
                        if select_mode {
                            toggled = self.checkbox(ui);
                        }
                        ui.vertical(|ui| {
                            ui.horizontal(|ui| self.name(ui, false));
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(format_bytes(self.bytes())).strong());
                                self.safety(ui);
                                self.in_use_badge(ui);
                                cache = self.clear_cache(ui);
                            });
                        });
                    });
                });
        });
        widgets::describe(&response, self.accessible_label(), false);
        (response, toggled, cache)
    }
}

pub(in crate::scan_page) fn section(ui: &mut Ui, heading: &Heading) {
    let p = palette(ui);
    ui.label(RichText::new(heading.icon).size(17.0).color(p.text2));
    ui.add(
        egui::Label::new(
            RichText::new(widgets::display_text(&heading.title))
                .strong()
                .size(crate::theme::size::HEADING)
                .color(p.text),
        )
        .truncate(),
    );
}
