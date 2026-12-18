//! The per-app view of App Caches ("Clear cache" from App Leftovers).
//!
//! A scope only hides files and pre-ticks some. It adds no module, no
//! classifier and no way to remove anything: every cleanup still goes
//! through `confirm` and the cleaner, which re-validates each file.

use rustclean_core::Candidate;
use rustclean_junk::AppMatch;

use super::*;

/// The cache folders of one app: shown, and for the exact ones, pre-ticked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppCacheScope {
    /// Folders named for the app's bundle id.
    exact: Vec<PathBuf>,
    /// Folders listed under the app's name only: shown, never pre-ticked.
    by_name: Vec<PathBuf>,
    /// The app's name, as the user knows it.
    label: String,
}

impl AppCacheScope {
    pub fn new(label: impl Into<String>, found: AppMatch) -> Self {
        Self {
            exact: found.exact,
            by_name: found.by_name,
            label: label.into(),
        }
    }

    /// Whether a file found under `root` belongs to the scope at all.
    pub(super) fn shows(&self, root: &Path) -> bool {
        self.exact.iter().chain(&self.by_name).any(|r| r == root)
    }

    fn is_exact(&self, root: &Path) -> bool {
        self.exact.iter().any(|r| r == root)
    }

    /// Listed by the app's name only, so it may be another app's folder.
    pub(super) fn is_by_name(&self, root: &Path) -> bool {
        !self.is_exact(root) && self.by_name.iter().any(|r| r == root)
    }

    pub fn label(&self) -> &str {
        &self.label
    }
}

/// The selected files a cleanup may plan: with a scope, only those it
/// shows. A tick on a file the scope hides never reaches the plan.
pub(super) fn scoped_selection<'a>(
    report: &'a ScanReport,
    selected: &'a [bool],
    scope: Option<&'a AppCacheScope>,
) -> impl Iterator<Item = &'a Candidate> + 'a {
    report
        .candidates
        .iter()
        .zip(selected)
        .filter(move |(c, s)| **s && scope.is_none_or(|sc| sc.shows(&c.target_root)))
        .map(|(c, _)| c)
}

impl ScanPage {
    /// The app this page is limited to, if any.
    #[cfg(test)]
    pub fn app_scope(&self) -> Option<&AppCacheScope> {
        self.app_scope.as_ref()
    }

    /// Test helper: scope the shown report as a finished scan would.
    #[cfg(test)]
    pub fn scope_for_test(&mut self, scope: AppCacheScope) {
        self.pending_scope = Some(scope);
        if let Some(report) = self.report.take() {
            self.apply_pending_scope(&report);
            self.report = Some(report);
        }
        self.recompute_visible();
    }

    /// Makes a waiting scope the active one and ticks the Safe files in the
    /// app's exact folders. Review files and by-name folders stay unticked.
    /// Runs after the scan reset the selection.
    pub(super) fn apply_pending_scope(&mut self, report: &ScanReport) {
        if let Some(scope) = self.pending_scope.take() {
            self.app_scope = Some(scope);
        }
        let Some(scope) = &self.app_scope else { return };
        self.select_mode = true;
        for (s, c) in self.selected.iter_mut().zip(&report.candidates) {
            *s = c.class == SafetyClass::Safe && scope.is_exact(&c.target_root);
        }
    }

    /// Whether the list is limited to one app.
    pub fn is_scoped(&self) -> bool {
        self.app_scope.is_some()
    }

    /// "Show all apps": leaves the scope and clears the selection it made.
    pub fn show_all_apps(&mut self) {
        self.app_scope = None;
        self.pending_scope = None;
        self.selected.iter_mut().for_each(|s| *s = false);
        self.confirm = None;
        self.recompute_visible();
    }

    /// The chip above the list.
    pub(super) fn scope_row(&mut self, ui: &mut Ui) {
        let Some(scope) = &self.app_scope else { return };
        let p = palette(ui);
        let name = widgets::display_text(scope.label());
        let by_name = !scope.by_name.is_empty();
        let mut leave = false;
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!(
                    "{}  Caches of {name}",
                    egui_phosphor::regular::STACK
                ))
                .strong()
                .color(p.text),
            );
            leave = ui
                .button("Show all apps")
                .on_hover_text("Go back to the caches of every app")
                .clicked();
        });
        let note = if by_name {
            "Safe files in folders named for this app are ticked. Folders marked \u{201c}Matched by name only\u{201d} may belong to another app, so they are not ticked."
        } else {
            "Safe files in folders named for this app are ticked. Nothing is moved until you confirm."
        };
        ui.add(egui::Label::new(RichText::new(note).small().color(p.muted)).wrap());
        ui.add_space(4.0);
        if leave {
            self.show_all_apps();
        }
    }
}
