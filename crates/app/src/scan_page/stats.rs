//! Numbers and ordering derived from a report, so that drawing a frame never
//! walks every file. Report figures are computed when the report changes;
//! selection figures when the selection or the filtered list changes; the
//! order of the list when a filter, the search or the sort changes.

use super::*;

/// A number of files and their size on disk.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tally {
    pub files: usize,
    pub bytes: u64,
}

impl Tally {
    pub fn add(&mut self, bytes: u64) {
        self.files += 1;
        self.bytes += bytes;
    }

    pub(super) fn plus(self, other: Tally) -> Tally {
        Tally {
            files: self.files + other.files,
            bytes: self.bytes + other.bytes,
        }
    }
}

/// Files of a report split by safety class.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClassTallies {
    pub safe: Tally,
    pub review: Tally,
    pub unknown: Tally,
    pub protected: Tally,
}

impl ClassTallies {
    pub fn add(&mut self, class: SafetyClass, bytes: u64) {
        match class {
            SafetyClass::Safe => self.safe.add(bytes),
            SafetyClass::Review => self.review.add(bytes),
            SafetyClass::Unknown => self.unknown.add(bytes),
            SafetyClass::Protected => self.protected.add(bytes),
        }
    }

    /// "12 files · 8 safe · 3 review · 1 protected", leaving out the zeros.
    pub fn mix(&self) -> String {
        let mut text = files(self.total().files);
        for (n, label) in [
            (self.safe.files, "safe"),
            (self.review.files, "review"),
            (self.unknown.files, "unknown"),
            (self.protected.files, "protected"),
        ] {
            if n > 0 {
                text.push_str(&format!(" · {n} {label}"));
            }
        }
        text
    }

    /// What the user may select (Safe and Review).
    pub fn selectable(&self) -> Tally {
        self.safe.plus(self.review)
    }

    pub fn total(&self) -> Tally {
        self.selectable().plus(self.unknown).plus(self.protected)
    }
}

#[derive(Debug, Default)]
pub(super) struct CategoryStats {
    pub name: String,
    pub classes: ClassTallies,
    /// Candidate indices, in report order.
    pub members: Vec<usize>,
}

impl CategoryStats {
    pub fn mix(&self) -> String {
        self.classes.mix()
    }
}

pub(super) fn files(n: usize) -> String {
    if n == 1 {
        "1 file".into()
    } else {
        format!("{n} files")
    }
}

/// Figures that only change when the report does.
#[derive(Debug, Default)]
pub(super) struct ReportStats {
    pub classes: ClassTallies,
    pub recommended: Tally,
    /// Files whose reason says their app is running.
    pub in_use: usize,
    /// In the order the report lists its categories.
    pub categories: Vec<CategoryStats>,
    /// For each candidate, its index in `categories`.
    category_of: Vec<usize>,
}

impl ReportStats {
    pub fn of(report: &ScanReport) -> Self {
        let mut stats = Self {
            categories: report
                .by_category()
                .into_iter()
                .map(|s| CategoryStats {
                    name: s.category,
                    ..Default::default()
                })
                .collect(),
            category_of: Vec::with_capacity(report.candidates.len()),
            ..Default::default()
        };
        let index: HashMap<String, usize> = stats
            .categories
            .iter()
            .enumerate()
            .map(|(i, c)| (c.name.clone(), i))
            .collect();
        for (i, c) in report.candidates.iter().enumerate() {
            stats.classes.add(c.class, c.disk_usage);
            stats.in_use += usize::from(widgets::in_use(c));
            let at = index[&c.category];
            stats.category_of.push(at);
            let category = &mut stats.categories[at];
            category.classes.add(c.class, c.disk_usage);
            category.members.push(i);
        }
        stats
    }

    pub fn count(&self, filter: ClassFilter) -> usize {
        match filter {
            ClassFilter::All => self.classes.total().files,
            ClassFilter::Recommended => self.recommended.files,
            ClassFilter::Safe => self.classes.safe.files,
            ClassFilter::Review => self.classes.review.files,
            ClassFilter::Unknown => self.classes.unknown.files,
            ClassFilter::Protected => self.classes.protected.files,
        }
    }

    pub fn category(&self, name: &str) -> Option<&CategoryStats> {
        self.categories.iter().find(|c| c.name == name)
    }
}

#[derive(Debug, Default)]
pub(super) struct SelectionStats {
    pub total: Tally,
    /// Selected files that the filters show.
    pub shown: usize,
    /// Files the filters show that may be selected.
    pub selectable_shown: usize,
    pub recommended: usize,
    /// Selected files per entry of `ReportStats::categories`.
    pub per_category: Vec<usize>,
    /// Selected files per shown group.
    pub per_group: Vec<usize>,
    /// Selected files that match the filters but sit in a closed group.
    pub closed: usize,
}

impl SelectionStats {
    /// Selected files that are not listed: filtered out, or in a closed
    /// group.
    pub fn hidden(&self) -> usize {
        self.total.files - self.shown + self.closed
    }
}

/// [`SelectionStats`] and what they were computed from.
#[derive(Default)]
pub(super) struct SelectionCache {
    selected: Vec<bool>,
    view: u64,
    stats: SelectionStats,
}

impl SelectionCache {
    /// What [`ScanPage::selection`] last computed.
    pub fn stats(&self) -> &SelectionStats {
        &self.stats
    }
}

impl ScanPage {
    /// Call whenever the report is replaced or files are dropped from it.
    pub(super) fn report_changed(&mut self) {
        self.stats = self
            .report
            .as_ref()
            .map(ReportStats::of)
            .unwrap_or_default();
        self.stats.recommended = {
            let (files, bytes) = self.recommended_totals();
            Tally { files, bytes }
        };
        self.grouping = match (&self.report, &self.module_view.group_by) {
            (Some(r), Some(by)) => views::Grouping::of(by, &r.candidates, &self.home),
            _ => views::Grouping::default(),
        };
        self.recompute_visible();
    }

    /// Comparing the selection with the copy the figures came from costs
    /// next to nothing, and cannot miss a change the way a "dirty" flag can.
    pub(super) fn selection(&mut self) -> &SelectionStats {
        let cache = &mut self.selection_cache;
        if cache.view != self.view || cache.selected != self.selected {
            let mut s = SelectionStats {
                per_category: vec![0; self.stats.categories.len()],
                ..Default::default()
            };
            if let Some(r) = &self.report {
                for (i, c) in r.candidates.iter().enumerate() {
                    // A tick on a file the scope hides is not counted: it
                    // never reaches a plan.
                    let in_scope = self
                        .app_scope
                        .as_ref()
                        .is_none_or(|sc| sc.shows(&c.target_root));
                    if in_scope && self.selected.get(i).copied().unwrap_or(false) {
                        s.total.add(c.disk_usage);
                        s.recommended +=
                            usize::from(self.recommended.get(i).copied().unwrap_or(false));
                        if let Some(n) = self
                            .stats
                            .category_of
                            .get(i)
                            .and_then(|&at| s.per_category.get_mut(at))
                        {
                            *n += 1;
                        }
                    }
                }
                for &i in &self.visible {
                    s.selectable_shown += usize::from(r.candidates[i].class.is_selectable());
                    s.shown += usize::from(self.selected.get(i).copied().unwrap_or(false));
                }
                for g in &self.arranged.groups {
                    let n = g
                        .members
                        .iter()
                        .filter(|&&i| self.selected.get(i).copied().unwrap_or(false))
                        .count();
                    s.per_group.push(n);
                    if !g.open {
                        s.closed += n;
                    }
                }
            }
            cache.stats = s;
            cache.view = self.view;
            cache.selected.clone_from(&self.selected);
        }
        &self.selection_cache.stats
    }
}

/// Order of the file list. Only the list of shown indices is reordered; the
/// report and the selection, which are matched by position, never move.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Sort {
    #[default]
    Largest,
    Smallest,
    NameAz,
    NameZa,
    Newest,
    Oldest,
}

impl Sort {
    pub const ALL: [Sort; 6] = [
        Sort::Largest,
        Sort::Smallest,
        Sort::NameAz,
        Sort::NameZa,
        Sort::Newest,
        Sort::Oldest,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Sort::Largest => "Largest first",
            Sort::Smallest => "Smallest first",
            Sort::NameAz => "Name A–Z",
            Sort::NameZa => "Name Z–A",
            Sort::Newest => "Newest first",
            Sort::Oldest => "Oldest first",
        }
    }

    /// Stable, so equal files keep the report's order. Files without a
    /// modification time go last in both date orders.
    pub fn apply(self, indices: &mut [usize], c: &[rustclean_core::Candidate]) {
        let name = |i: &usize| c[*i].file_name().to_lowercase();
        let modified = |i: usize| c[i].fingerprint.modified;
        match self {
            Sort::Largest => indices.sort_by_key(|&i| Reverse(c[i].disk_usage)),
            Sort::Smallest => indices.sort_by_key(|&i| c[i].disk_usage),
            Sort::NameAz => indices.sort_by_cached_key(name),
            Sort::NameZa => indices.sort_by_cached_key(|i| Reverse(name(i))),
            Sort::Newest => indices.sort_by_key(|&i| Reverse(modified(i))),
            Sort::Oldest => indices.sort_by_key(|&i| (modified(i).is_none(), modified(i))),
        }
    }
}
