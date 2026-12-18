//! Which files are listed: safety, scope, category and search filters, and
//! the recommendation banner.

use super::*;

/// Safety filter chips.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ClassFilter {
    All,
    /// Safe and not recently modified (see `rustclean_core::recommend`).
    Recommended,
    Safe,
    Review,
    /// Shown for transparency, never removable.
    Unknown,
    /// Shown for transparency, never removable.
    Protected,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageScope {
    Downloads,
    PhotosVideos,
    Music,
}

impl StorageScope {
    pub(super) fn matches(self, path: &Path, home: &Path) -> bool {
        match self {
            Self::Downloads => path.starts_with(home.join("Downloads")),
            Self::PhotosVideos => {
                rustclean_storage::overview::category(path, home)
                    == rustclean_storage::overview::Kind::PhotosVideos
            }
            Self::Music => {
                rustclean_storage::overview::category(path, home)
                    == rustclean_storage::overview::Kind::Music
            }
        }
    }
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Downloads => "Downloads",
            Self::PhotosVideos => "Photos & Videos",
            Self::Music => "Music",
        }
    }
}

fn recommended_text(n: usize, bytes: u64) -> String {
    let (files, are) = (stats::files(n), if n == 1 { "is" } else { "are" });
    format!(
        "Recommended: {files} ({}) {are} safe to delete",
        format_bytes(bytes)
    )
}

/// A dropdown does not wrap by itself: starts a new line if one about
/// `width` wide would not fit on this one.
fn wrap_dropdown(ui: &mut Ui, width: f32) {
    if ui.available_size_before_wrap().x < width {
        ui.end_row();
    }
}

impl ClassFilter {
    pub(super) const ALL: [ClassFilter; 6] = [
        ClassFilter::All,
        ClassFilter::Recommended,
        ClassFilter::Safe,
        ClassFilter::Review,
        ClassFilter::Unknown,
        ClassFilter::Protected,
    ];

    pub(super) fn matches(self, c: SafetyClass, recommended: bool) -> bool {
        match self {
            ClassFilter::All => true,
            ClassFilter::Recommended => recommended,
            ClassFilter::Safe => c == SafetyClass::Safe,
            ClassFilter::Review => c == SafetyClass::Review,
            ClassFilter::Unknown => c == SafetyClass::Unknown,
            ClassFilter::Protected => c == SafetyClass::Protected,
        }
    }
    pub(super) fn label(self) -> &'static str {
        match self {
            ClassFilter::All => "All",
            ClassFilter::Recommended => "Recommended",
            ClassFilter::Safe => "Safe",
            ClassFilter::Review => "Review",
            ClassFilter::Unknown => "Unknown",
            ClassFilter::Protected => "Protected",
        }
    }
    pub(super) fn icon(self) -> &'static str {
        use egui_phosphor::regular as i;
        match self {
            ClassFilter::All => i::LIST_BULLETS,
            ClassFilter::Recommended => i::SPARKLE,
            ClassFilter::Safe => i::SHIELD_CHECK,
            ClassFilter::Review => i::EYE,
            ClassFilter::Unknown => i::QUESTION,
            ClassFilter::Protected => i::LOCK,
        }
    }
}

impl ScanPage {
    /// Selects (or clears) every selectable file currently shown by the
    /// filters. Review files may be selected; the confirmation still
    /// requires their explicit acknowledgement.
    pub(super) fn set_visible_selected(&mut self, on: bool) {
        let Some(r) = &self.report else { return };
        for &i in &self.visible {
            if r.candidates[i].class.is_selectable() {
                self.selected[i] = on;
            }
        }
    }

    /// Selected files that the current filters hide.
    pub(super) fn hidden_selected(&mut self) -> usize {
        self.selection().hidden()
    }

    pub(super) fn recompute_visible(&mut self) {
        let needle = self.search.trim().to_lowercase();
        self.visible = match &self.report {
            None => Vec::new(),
            Some(r) => r
                .candidates
                .iter()
                .enumerate()
                .filter(|(i, c)| {
                    self.category_filter
                        .as_ref()
                        .is_none_or(|f| &c.category == f)
                        && self
                            .storage_scope
                            .is_none_or(|scope| scope.matches(&c.path, &self.home))
                        && self
                            .app_scope
                            .as_ref()
                            .is_none_or(|scope| scope.shows(&c.target_root))
                        && self
                            .class_filter
                            .matches(c.class, self.recommended.get(*i).copied().unwrap_or(false))
                        && (needle.is_empty()
                            || c.path.to_string_lossy().to_lowercase().contains(&needle))
                })
                .map(|(i, _)| i)
                .collect(),
        };
        if let Some(r) = &self.report {
            self.sort.apply(&mut self.visible, &r.candidates);
        }
        self.arranged = match (&self.report, &self.module_view.group_by) {
            (Some(r), Some(by)) => views::Arranged::new(
                by,
                &self.grouping,
                &r.candidates,
                &mut self.visible,
                self.sort,
                &self.flipped,
                !needle.is_empty(),
            ),
            _ => views::Arranged::default(),
        };
        self.view += 1;
        if self.detail.is_some_and(|d| !self.visible.contains(&d)) {
            self.detail = None;
        }
    }

    /// Opens or closes a group.
    pub(super) fn flip_group(&mut self, shown: usize) {
        let Some(g) = self.arranged.groups.get(shown) else {
            return;
        };
        let key = self.grouping.groups[g.group].key.clone();
        if !self.flipped.remove(&key) {
            self.flipped.insert(key);
        }
        self.recompute_visible();
    }

    /// Opens or closes every group.
    pub(super) fn set_all_groups(&mut self, open: bool) {
        let Some(by) = &self.module_view.group_by else {
            return;
        };
        self.flipped.clear();
        if open != by.open_by_default {
            self.flipped
                .extend(self.grouping.groups.iter().map(|g| g.key.clone()));
        }
        self.recompute_visible();
    }

    /// Selects (or clears) the removable files a group shows.
    pub(super) fn toggle_group(&mut self, shown: usize, on: bool) {
        let (Some(r), Some(g)) = (&self.report, self.arranged.groups.get(shown)) else {
            return;
        };
        for &i in &g.members {
            if r.candidates[i].class.is_selectable() {
                self.selected[i] = on;
            }
        }
    }

    /// Shows exactly one part of storage: earlier filters would hide some of
    /// it.
    pub fn set_storage_scope(&mut self, scope: StorageScope) {
        self.storage_scope = Some(scope);
        self.category_filter = None;
        self.class_filter = ClassFilter::All;
        self.search.clear();
        self.recompute_visible();
    }

    /// (files, bytes) recommended for deletion.
    pub(super) fn recommended_totals(&self) -> (usize, u64) {
        let Some(r) = &self.report else { return (0, 0) };
        r.candidates
            .iter()
            .zip(&self.recommended)
            .filter(|(_, rec)| **rec)
            .fold((0, 0), |(n, b), (c, _)| (n + 1, b + c.disk_usage))
    }

    /// Selects exactly the recommended files (adds to the selection).
    pub(super) fn select_recommended(&mut self) {
        self.select_mode = true;
        let Some(r) = &self.report else { return };
        let scope = self.app_scope.as_ref();
        for ((s, rec), c) in self
            .selected
            .iter_mut()
            .zip(&self.recommended)
            .zip(&r.candidates)
        {
            if *rec && scope.is_none_or(|sc| sc.shows(&c.target_root)) {
                *s = true;
            }
        }
    }

    /// "Smart recommendation" card above the results. `compact` makes it one
    /// line (stacked layouts and short windows); the explanation moves to the
    /// hover text.
    pub(super) fn recommendation_banner(&mut self, ui: &mut Ui, compact: bool) {
        let Tally { files: n, bytes } = self.stats.recommended;
        if n == 0 {
            return;
        }
        let all_selected = self.selection().recommended == n;
        let p = palette(ui);
        let (fg, bg) = p.safe;
        let mut select = false;
        let mut show = false;
        egui::Frame::new()
            .fill(bg)
            .stroke(egui::Stroke::new(1.0, fg.gamma_multiply(0.35)))
            .corner_radius(egui::CornerRadius::same(12))
            .inner_margin(if compact {
                egui::Margin::symmetric(12, 4)
            } else {
                egui::Margin::symmetric(14, 10)
            })
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                // Room for the whole sentence beside both buttons.
                let full = !compact || ui.available_width() >= 700.0;
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(egui_phosphor::regular::SPARKLE)
                            .color(fg)
                            .size(16.0),
                    );
                    let sentence = recommended_text(n, bytes);
                    let why = "Safe cache data, unchanged for at least a day.";
                    let text = if full {
                        sentence.clone()
                    } else {
                        format!("Recommended: {} ({})", stats::files(n), format_bytes(bytes))
                    };
                    let label = ui.label(RichText::new(text).strong().color(fg));
                    if compact {
                        label.on_hover_text(format!("{sentence}. {why}"));
                    } else {
                        ui.label(RichText::new(why).small().color(fg));
                    }
                    if ui
                        .add_enabled(!all_selected, Button::new(format!(
                            "{}  Select recommended",
                            egui_phosphor::regular::CHECK_SQUARE
                        )))
                        .on_hover_text("Adds these files to your selection; you still confirm before anything moves")
                        .clicked()
                    {
                        select = true;
                    }
                    if self.class_filter != ClassFilter::Recommended
                        && ui.button(format!("{}  Show only these", egui_phosphor::regular::FUNNEL)).clicked()
                    {
                        show = true;
                    }
                });
            });
        ui.add_space(if compact { 0.0 } else { 6.0 });
        if select {
            self.select_recommended();
        }
        if show {
            self.class_filter = ClassFilter::Recommended;
            self.recompute_visible();
        }
    }

    /// Medium/narrow layout: category and safety filters as two dropdowns
    /// instead of several rows of chips. Added to the caller's wrapping row.
    fn filter_pickers(&mut self, ui: &mut Ui) {
        let stats = &self.stats;
        let mut category = self.category_filter.clone();
        let mut class = self.class_filter;
        let mut open = None;
        // Narrow enough that search, sort and "select all" fit beside them
        // on a laptop.
        let (category_w, class_w) = (160.0, 90.0);
        let total = format!(
            "{} · {}",
            self.module_view.all_categories,
            format_bytes(stats.classes.total().bytes)
        );
        let describe = |c: &CategoryStats| {
            let t = c.classes.total();
            format!(
                "{} · {} · {}",
                widgets::display_text(&c.name),
                format_bytes(t.bytes),
                stats::files(t.files)
            )
        };
        let current = category
            .as_deref()
            .and_then(|c| stats.category(c))
            .map_or_else(|| total.clone(), describe);
        // One app on show: the list of every app and its total do not apply.
        if self.app_scope.is_none() {
            egui::ComboBox::from_id_salt((self.id, "category_pick"))
                .selected_text(current)
                .width(category_w)
                .truncate()
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut category, None, &total);
                    for c in &stats.categories {
                        ui.selectable_value(&mut category, Some(c.name.clone()), describe(c));
                    }
                })
                .response
                .on_hover_text("Show one category");
        }
        let label = |f: ClassFilter| format!("{}  {} {}", f.icon(), f.label(), stats.count(f));
        // The safety counts are the whole page's, not the one app's.
        if self.app_scope.is_none() {
            wrap_dropdown(ui, class_w + 20.0);
            egui::ComboBox::from_id_salt((self.id, "class_pick"))
                .selected_text(label(class))
                .width(class_w)
                .truncate()
                .show_ui(ui, |ui| {
                    for f in ClassFilter::ALL {
                        ui.selectable_value(&mut class, f, label(f));
                    }
                })
                .response
                .on_hover_text("Show files by safety");
        }
        if category.is_some()
            && ui
                .button(format!("{}  Details", egui_phosphor::regular::INFO))
                .on_hover_text("About this category, with its files")
                .clicked()
        {
            open = category.clone();
        }
        if open.is_some() {
            self.category_detail = open;
        }
        if category != self.category_filter {
            self.set_category_filter(category);
        }
        if class != self.class_filter {
            self.class_filter = class;
            self.recompute_visible();
        }
    }

    /// Search, sort and "select shown". With `chips`, the safety filter chips
    /// go above them (the wide layout); without, the category and safety
    /// dropdowns share their row.
    pub(super) fn filter_row(&mut self, ui: &mut Ui, chips: bool) {
        if self.report.is_none() {
            return;
        }
        let selection = self.selection();
        let (selectable_shown, selected_shown) = (selection.selectable_shown, selection.shown);
        let mut changed = false;
        let mut select_shown = None;
        // "Shown" would be wrong while some groups are closed.
        let (select_word, unselect_word) = if self.module_view.group_by.is_some() {
            ("Select all", "Unselect all")
        } else {
            ("Select shown", "Unselect shown")
        };
        if chips && self.app_scope.is_none() {
            ui.horizontal_wrapped(|ui| {
                for f in ClassFilter::ALL {
                    let text = format!("{}  {} {}", f.icon(), f.label(), self.stats.count(f));
                    if widgets::chip(ui, self.class_filter == f, &text).clicked() {
                        self.class_filter = f;
                        changed = true;
                    }
                }
            });
        }
        ui.horizontal_wrapped(|ui| {
            if !chips {
                self.filter_pickers(ui);
            }
            if let Some(scope) = self.storage_scope
                && ui.button(format!("{} ×", scope.label())).clicked()
            {
                self.storage_scope = None;
                changed = true;
            }
            let search_w: f32 = if chips { 200.0 } else { 104.0 };
            let search = egui::TextEdit::singleline(&mut self.search)
                .hint_text("Filter by name or path")
                .desired_width(search_w.min(ui.available_width().max(search_w)));
            let search = ui.add(search);
            let search = crate::shortcuts::search_field(ui.ctx(), search);
            if search.changed() {
                changed = true;
            }
            let mut sort = self.sort;
            wrap_dropdown(ui, 145.0);
            egui::ComboBox::from_id_salt((self.id, "sort_pick"))
                .selected_text(format!(
                    "{}  {}",
                    egui_phosphor::regular::SORT_ASCENDING,
                    sort.label()
                ))
                .show_ui(ui, |ui| {
                    for s in Sort::ALL {
                        ui.selectable_value(&mut sort, s, s.label());
                    }
                })
                .response
                .on_hover_text("Order of the list");
            if sort != self.sort {
                self.sort = sort;
                changed = true;
            }
            // Select mode, every layout: filter by category, safety or
            // name, then select exactly what is listed.
            if !self.select_mode {
                return;
            }
            if ui
                .add_enabled(
                    selected_shown < selectable_shown,
                    Button::new(format!(
                        "{}  {select_word} ({selectable_shown})",
                        egui_phosphor::regular::CHECK_SQUARE
                    ))
                    .small(),
                )
                .on_hover_text(
                    "Select every removable file that matches the filters, including in closed groups. Review files still need confirmation.",
                )
                .clicked()
            {
                select_shown = Some(true);
            }
            if selected_shown > 0
                && ui
                    .add(
                        Button::new(format!(
                            "{}  {unselect_word}",
                            egui_phosphor::regular::SQUARE
                        ))
                        .small(),
                    )
                    .clicked()
            {
                select_shown = Some(false);
            }
        });
        if changed {
            self.recompute_visible();
        }
        if let Some(on) = select_shown {
            self.set_visible_selected(on);
        }
        ui.add_space(4.0);
    }

    /// Back to every file of the page.
    pub(super) fn clear_filters(&mut self) {
        self.class_filter = ClassFilter::All;
        self.category_filter = None;
        self.storage_scope = None;
        self.search.clear();
        self.recompute_visible();
    }
}
