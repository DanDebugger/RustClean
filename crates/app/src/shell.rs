//! Window chrome around the pages: a sidebar (full, or collapsed to an icon
//! rail) or, on narrow windows, a top bar with a page picker.

use egui::{
    Align2, CornerRadius, FontId, Margin, Rect, RichText, Sense, Ui, WidgetInfo, WidgetType,
};
use egui_phosphor::regular as icon;

use crate::app::{Loaded, save_prefs};
use crate::navigation::{self, Page};
use crate::prefs::Preferences;
use crate::theme::{self, brand, palette, radius, size, space};
use crate::widgets::format_bytes;

/// Below this window width the sidebar becomes a page picker.
pub const SIDEBAR_MIN_WINDOW: f32 = 860.0;
const RAIL_W: f32 = 64.0;
const ROW_H: f32 = 30.0;
/// Shorter windows drop the disk card so the page list keeps its space.
const DISK_CARD_MIN_WINDOW_H: f32 = 700.0;

/// Draws the navigation panel for the current window width. Returns true when
/// the user asked for the command palette with its button.
pub fn navigation(ui: &mut Ui, page: &mut Page, state: Option<&mut Loaded>) -> bool {
    let mut palette_requested = false;
    let p = palette(ui);
    let width = ui.ctx().content_rect().width();
    let frame = egui::Frame::new()
        .fill(p.surface)
        .stroke(egui::Stroke::new(1.0, p.border));
    if width < SIDEBAR_MIN_WINDOW {
        egui::Panel::top("topnav")
            .frame(frame.inner_margin(Margin::symmetric(14, 8)))
            .show(ui, |ui| {
                palette_requested = top_bar(ui, page, state.as_deref().map(|s| &s.prefs));
            });
        return palette_requested;
    }
    let collapsed = state.as_ref().is_some_and(|s| s.prefs.sidebar_collapsed);
    let (panel_w, side) = if collapsed {
        (RAIL_W, 8)
    } else if width < 1100.0 {
        (224.0, 10)
    } else {
        (232.0, 12)
    };
    let mut toggle = false;
    egui::Panel::left("sidebar")
        .resizable(false)
        .exact_size(panel_w)
        .frame(frame.inner_margin(Margin::symmetric(side, 8)))
        .show(ui, |ui| {
            brand_header(ui, collapsed);
            // The footer is laid out first, so the page list gets exactly
            // the height that is left and scrolls inside it.
            let (collapse, palette) = footer(ui, state.as_deref(), collapsed);
            toggle = collapse;
            palette_requested = palette;
            page_list(ui, page, state.as_deref(), collapsed);
        });
    if toggle && let Some(state) = state {
        state.prefs.sidebar_collapsed = !collapsed;
        save_prefs(state);
    }
    palette_requested
}

/// The button that opens the command palette; its tooltip shows the keys.
fn palette_button(ui: &mut Ui) -> bool {
    let label = crate::shortcuts::tip(ui.ctx(), "Command palette", crate::shortcuts::PALETTE);
    let text = RichText::new(icon::MAGNIFYING_GLASS)
        .size(size::HEADING)
        .color(palette(ui).text2);
    let resp = ui
        .add(egui::Button::new(text).min_size(egui::vec2(30.0, 26.0)))
        .on_hover_text(&label);
    resp.widget_info(|| WidgetInfo::labeled(WidgetType::Button, true, &label));
    resp.clicked()
}

fn brand_mark(ui: &mut Ui) {
    let p = palette(ui);
    egui::Frame::new()
        .fill(p.primary)
        .corner_radius(CornerRadius::same(radius::BUTTON))
        .inner_margin(Margin::symmetric(7, 5))
        .show(ui, |ui| {
            ui.label(RichText::new(icon::BROOM).size(18.0).color(p.on_accent));
        });
}

fn brand_header(ui: &mut Ui, collapsed: bool) {
    let p = palette(ui);
    ui.add_space(space::S);
    if collapsed {
        ui.vertical_centered(brand_mark);
    } else {
        ui.horizontal(|ui| {
            brand_mark(ui);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                ui.label(
                    RichText::new("RustClean")
                        .strong()
                        .size(size::HEADING)
                        .color(p.text),
                );
                ui.label(RichText::new("v0.1 · local only").small().color(p.muted));
            });
        });
    }
    ui.add_space(space::XS);
}

/// Disk card, appearance control and the collapse button. Returns whether
/// the collapse button and the palette button were clicked.
fn footer(ui: &mut Ui, state: Option<&Loaded>, collapsed: bool) -> (bool, bool) {
    let tall = ui.ctx().content_rect().height() >= DISK_CARD_MIN_WINDOW_H;
    let mut toggle = false;
    let mut palette_requested = false;
    egui::Panel::bottom("sidebar_footer")
        .frame(egui::Frame::new().inner_margin(Margin {
            top: 8,
            ..Margin::ZERO
        }))
        .show(ui, |ui| {
            if collapsed {
                ui.vertical_centered(|ui| {
                    palette_requested = palette_button(ui);
                    theme::appearance_cycle_button(ui);
                    toggle = collapse_button(ui, true);
                });
                return;
            }
            if tall && let Some(disk) = state.and_then(|s| s.disk) {
                disk_card(ui, disk.total, disk.available);
                ui.add_space(space::XS);
            }
            ui.horizontal(|ui| {
                theme::appearance_switch(ui);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    toggle = collapse_button(ui, false);
                    palette_requested = palette_button(ui);
                });
            });
        });
    (toggle, palette_requested)
}

fn collapse_button(ui: &mut Ui, collapsed: bool) -> bool {
    let (glyph, label) = if collapsed {
        (icon::CARET_DOUBLE_RIGHT, "Expand sidebar")
    } else {
        (icon::CARET_DOUBLE_LEFT, "Collapse sidebar")
    };
    let text = RichText::new(glyph)
        .size(size::HEADING)
        .color(palette(ui).text2);
    let resp = ui
        .add(egui::Button::new(text).min_size(egui::vec2(30.0, 26.0)))
        .on_hover_text(label);
    resp.widget_info(|| WidgetInfo::labeled(WidgetType::Button, true, label));
    resp.clicked()
}

fn disk_card(ui: &mut Ui, total: u64, available: u64) {
    let p = palette(ui);
    theme::card(ui)
        .inner_margin(Margin::same(space::M as i8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            let used = total.saturating_sub(available);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Disk").small().color(p.muted));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new(format!("{} free", format_bytes(available)))
                            .small()
                            .strong(),
                    );
                });
            });
            let frac = if total > 0 {
                used as f32 / total as f32
            } else {
                0.0
            };
            ui.add(
                egui::ProgressBar::new(frac)
                    .desired_height(6.0)
                    .fill(brand::UNKNOWN)
                    .corner_radius(3),
            );
            ui.label(
                RichText::new(format!(
                    "{} of {} used",
                    format_bytes(used),
                    format_bytes(total)
                ))
                .small()
                .color(p.muted),
            );
        });
}

/// What a navigation row shows beside its title.
enum Mark {
    /// A size or short status.
    Note(String),
    /// Security signals waiting for review.
    ToReview(String),
}

fn mark(state: Option<&Loaded>, page: Page) -> Option<Mark> {
    let text = state?.badge(page)?;
    Some(if page == Page::Security {
        Mark::ToReview(text)
    } else {
        Mark::Note(text)
    })
}

fn visible(state: Option<&Loaded>, page: Page) -> bool {
    state.is_none_or(|s| s.prefs.visible(page))
}

fn page_list(ui: &mut Ui, current: &mut Page, state: Option<&Loaded>, collapsed: bool) {
    let p = palette(ui);
    // A solid, always-visible bar: on short windows (e.g. 1366×768 at 125 %)
    // the last pages are below the fold and must look reachable.
    ui.spacing_mut().scroll = egui::style::ScrollStyle::solid();
    if collapsed {
        ui.spacing_mut().scroll.bar_width = 4.0;
        ui.spacing_mut().scroll.bar_inner_margin = 2.0;
    }
    // The default handle colour is the sidebar's own fill: make it visible.
    let saved = ui.visuals().widgets.clone();
    ui.visuals_mut().widgets.inactive.bg_fill = p.border;
    ui.visuals_mut().widgets.hovered.bg_fill = p.control_border;
    ui.visuals_mut().widgets.active.bg_fill = p.control_border;
    egui::ScrollArea::vertical()
        .id_salt("sidebar_pages")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.visuals_mut().widgets = saved;
            ui.spacing_mut().item_spacing.y = 2.0;
            for (group, pages) in navigation::GROUPS {
                if !pages.iter().any(|pg| visible(state, *pg)) {
                    continue;
                }
                if collapsed {
                    ui.separator();
                } else {
                    ui.add_space(space::S);
                    ui.label(RichText::new(*group).small().strong().color(p.muted));
                }
                for &page in pages.iter().filter(|pg| visible(state, **pg)) {
                    if nav_item(ui, page, *current == page, mark(state, page), collapsed) {
                        *current = page;
                    }
                }
            }
            let hidden: Vec<Page> = navigation::all_pages()
                .filter(|pg| !visible(state, *pg))
                .collect();
            if hidden.is_empty() {
                return;
            }
            ui.add_space(space::S);
            let mut items = |ui: &mut Ui, collapsed: bool| {
                for &page in &hidden {
                    if nav_item(ui, page, *current == page, mark(state, page), collapsed) {
                        *current = page;
                    }
                }
            };
            if collapsed {
                ui.vertical_centered(|ui| {
                    let resp = ui
                        .menu_button(icon::DOTS_THREE, |ui| {
                            ui.set_min_width(200.0);
                            items(ui, false);
                        })
                        .response
                        .on_hover_text("More tools");
                    resp.widget_info(|| {
                        WidgetInfo::labeled(WidgetType::Button, true, "More tools")
                    });
                });
            } else {
                egui::CollapsingHeader::new("MORE TOOLS")
                    .id_salt("more_tools")
                    .show(ui, |ui| items(ui, false));
            }
        });
}

/// One full-width navigation row. Returns true when clicked.
fn nav_item(ui: &mut Ui, page: Page, active: bool, mark: Option<Mark>, collapsed: bool) -> bool {
    let p = palette(ui);
    let (rect, resp) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), ROW_H), Sense::click());
    let mut label = format!("{} page", page.title());
    match &mark {
        Some(Mark::Note(t)) => label = format!("{label}, {t}"),
        Some(Mark::ToReview(n)) => label = format!("{label}, {n} to review"),
        None => {}
    }
    resp.widget_info(|| WidgetInfo::selected(WidgetType::Button, true, active, &label));
    if resp.gained_focus() {
        resp.scroll_to_me(None);
    }
    // Fills ease in and out (instant with reduced motion).
    let selected = crate::motion::toggle(ui, resp.id.with("selected"), active);
    let hover = crate::motion::toggle(ui, resp.id.with("hover"), resp.hovered() && !active);
    if ui.is_rect_visible(rect) {
        let painter = ui.painter();
        let corner = CornerRadius::same(radius::CONTROL);
        if active {
            painter.rect_filled(rect, corner, p.accent_soft.gamma_multiply(selected));
            let bar = Rect::from_min_max(
                egui::pos2(rect.left(), rect.top() + 6.0),
                egui::pos2(rect.left() + 3.0, rect.bottom() - 6.0),
            );
            painter.rect_filled(bar, CornerRadius::same(2), p.accent);
        } else if hover > 0.0 {
            painter.rect_filled(rect, corner, p.surface2.gamma_multiply(hover));
        }
        let fg = if active { p.accent } else { p.text2 };
        let icon_x = if collapsed {
            rect.center().x
        } else {
            rect.left() + 18.0
        };
        painter.text(
            egui::pos2(icon_x, rect.center().y),
            Align2::CENTER_CENTER,
            page.icon(),
            FontId::proportional(16.0),
            fg,
        );
        if collapsed {
            if matches!(mark, Some(Mark::ToReview(_))) {
                painter.circle_filled(
                    egui::pos2(rect.center().x + 10.0, rect.top() + 8.0),
                    4.0,
                    brand::REVIEW,
                );
            }
        } else {
            let mut right = rect.right() - space::S;
            let small = FontId::proportional(size::LABEL);
            match &mark {
                Some(Mark::Note(t)) => {
                    let galley = painter.layout_no_wrap(t.clone(), small, p.muted);
                    right -= galley.size().x;
                    let y = rect.center().y - galley.size().y / 2.0;
                    painter.galley(egui::pos2(right, y), galley, p.muted);
                }
                Some(Mark::ToReview(n)) => {
                    let (fg, bg) = p.review;
                    let galley = painter.layout_no_wrap(format!("{}  {n}", icon::EYE), small, fg);
                    let pill = galley.size() + egui::vec2(12.0, 4.0);
                    right -= pill.x;
                    let min = egui::pos2(right, rect.center().y - pill.y / 2.0);
                    painter.rect_filled(
                        Rect::from_min_size(min, pill),
                        CornerRadius::same(255),
                        bg,
                    );
                    painter.galley(min + egui::vec2(6.0, 2.0), galley, fg);
                }
                None => {}
            }
            let left = rect.left() + 32.0;
            // A long title shortens with "…" instead of running into the
            // text on the right.
            let mut job = egui::text::LayoutJob::single_section(
                page.title().to_string(),
                egui::TextFormat::simple(
                    FontId::proportional(size::BODY),
                    if active { p.accent } else { p.text },
                ),
            );
            job.wrap =
                egui::text::TextWrapping::truncate_at_width((right - left - space::XS).max(0.0));
            let galley = painter.layout_job(job);
            let y = rect.center().y - galley.size().y / 2.0;
            painter.galley(egui::pos2(left, y), galley, p.text);
        }
    }
    crate::components::focus_ring(ui, &resp);
    let clicked = resp.clicked();
    resp.on_hover_text(page.title());
    clicked
}

/// Compact navigation for narrow windows: brand plus a page picker.
/// Returns true when the palette button was clicked.
fn top_bar(ui: &mut Ui, current: &mut Page, prefs: Option<&Preferences>) -> bool {
    let mut palette_requested = false;
    let p = palette(ui);
    let shown = |page: Page| prefs.is_none_or(|p| p.visible(page));
    let entry = |page: Page| format!("{}  {}", page.icon(), page.title());
    ui.horizontal(|ui| {
        ui.label(RichText::new(icon::BROOM).size(18.0).color(brand::ACCENT));
        ui.label(
            RichText::new("RustClean")
                .strong()
                .size(size::HEADING)
                .color(p.text),
        );
        palette_requested = palette_button(ui);
        theme::appearance_cycle_button(ui);
        // The picker takes what is left.
        let w = (ui.available_width() - 8.0).clamp(120.0, 220.0);
        egui::ComboBox::from_id_salt("page_picker")
            .selected_text(entry(*current))
            .truncate()
            .width(w)
            .height(420.0)
            .show_ui(ui, |ui| {
                for (group, pages) in navigation::GROUPS {
                    if !pages.iter().any(|pg| shown(*pg)) {
                        continue;
                    }
                    ui.label(RichText::new(*group).small().strong().color(p.muted));
                    for &page in pages.iter().filter(|pg| shown(**pg)) {
                        ui.selectable_value(current, page, entry(page));
                    }
                }
                if navigation::all_pages().any(|pg| !shown(pg)) {
                    ui.separator();
                    ui.label(RichText::new("MORE TOOLS").small().strong().color(p.muted));
                    for page in navigation::all_pages().filter(|pg| !shown(*pg)) {
                        ui.selectable_value(current, page, entry(page));
                    }
                }
            });
    });
    palette_requested
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::RustCleanApp;
    use crate::prefs::{self, MotionPref};
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;
    use std::path::{Path, PathBuf};

    /// Desktop, tablet, phone and a 1366×768 laptop at 125 %.
    const SIZES: [(f32, f32); 4] = [
        (1280.0, 860.0),
        (900.0, 860.0),
        (390.0, 844.0),
        (1093.0, 614.0),
    ];

    fn home(preferences: &Preferences) -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let home = rustclean_safety::platform::canonicalize(tmp.path()).unwrap();
        prefs::save(&home, preferences).unwrap();
        (tmp, home)
    }

    fn everything() -> Preferences {
        let mut p = Preferences::everything();
        p.motion = MotionPref::Off;
        p
    }

    fn app(home: &Path, (w, h): (f32, f32)) -> Harness<'static, RustCleanApp> {
        let home = home.to_path_buf();
        let mut harness = Harness::builder()
            .with_size([w, h])
            .build_eframe(move |cc| RustCleanApp::with_home(cc, Some(home.clone())));
        settle(&mut harness);
        harness
    }

    /// A few frames. (`run` would not return: the app keeps repainting.)
    fn settle(h: &mut Harness<'_, RustCleanApp>) {
        for _ in 0..6 {
            h.step();
        }
    }

    /// Navigates the way a user does: the sidebar row, or the page picker.
    fn open(h: &mut Harness<'_, RustCleanApp>, page: Page, compact: bool) {
        let from = if page == Page::Settings {
            Page::Quarantine
        } else {
            Page::Settings
        };
        h.state_mut().page = from;
        settle(h);
        let label = if compact {
            h.get_by_role(egui::accesskit::Role::ComboBox).click();
            settle(h);
            format!("{}  {}", page.icon(), page.title())
        } else {
            format!("{} page", page.title())
        };
        h.get_by_label_contains(&label).scroll_to_me();
        settle(h);
        h.get_by_label_contains(&label).click();
        settle(h);
        assert!(h.state().page == page, "could not open {page:?}");
    }

    #[test]
    fn every_page_is_reachable_at_every_size() {
        let (_tmp, home) = home(&everything());
        for size in SIZES {
            let mut h = app(&home, size);
            for page in navigation::all_pages() {
                open(&mut h, page, size.0 < SIDEBAR_MIN_WINDOW);
            }
        }
    }

    #[test]
    fn the_icon_rail_reaches_every_page_and_is_remembered() {
        let (_tmp, home) = home(&everything());
        let mut h = app(&home, (1093.0, 614.0));
        h.get_by_label("Collapse sidebar").click();
        settle(&mut h);
        assert!(prefs::load(&home).sidebar_collapsed);
        for page in navigation::all_pages() {
            open(&mut h, page, false);
        }
        // A new window starts collapsed, and can be expanded again.
        let mut h = app(&home, (1280.0, 860.0));
        h.get_by_label("Expand sidebar").click();
        settle(&mut h);
        assert!(!prefs::load(&home).sidebar_collapsed);
    }

    #[test]
    fn hidden_tools_stay_reachable_under_more_tools() {
        let mut preferences = everything();
        preferences.toggle("docker");
        let (_tmp, home) = home(&preferences);
        let mut h = app(&home, (1280.0, 860.0));
        assert!(h.query_by_label_contains("Docker page").is_none());
        h.get_by_label("MORE TOOLS").scroll_to_me();
        settle(&mut h);
        h.get_by_label("MORE TOOLS").click();
        settle(&mut h);
        h.get_by_label_contains("Docker page").scroll_to_me();
        settle(&mut h);
        h.get_by_label_contains("Docker page").click();
        settle(&mut h);
        assert!(h.state().page == Page::Docker);
    }

    #[test]
    fn navigation_is_labelled_and_backup_is_not_offered() {
        let (_tmp, home) = home(&everything());
        let h = app(&home, (1280.0, 860.0));
        for page in navigation::all_pages() {
            h.get_by_label_contains(&format!("{} page", page.title()));
        }
        assert!(h.query_by_label_contains("Backup & Sync").is_none());
        h.get_by_label("Match the system appearance");
        h.get_by_label("Collapse sidebar");
    }
}
