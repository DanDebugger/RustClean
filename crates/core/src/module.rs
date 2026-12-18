//! The interface every file-based cleanup module implements, so the UI can
//! drive Chrome, junk and developer cleanup through one flow.

use crate::classifier::Classifier;
use crate::cleanup_plan::PlannedItem;
use crate::scanner::ScanTarget;

use crate::Progress;
use crate::scanner::ScanReport;

/// Optional step run on the worker thread after the scan, e.g. duplicate
/// grouping. It may only drop candidates or make their classification
/// stricter; it never touches the filesystem except to read.
pub type PostProcess = Box<dyn FnOnce(ScanReport, &Progress) -> ScanReport + Send>;

/// Everything a scan needs; moved onto the worker thread.
pub struct ScanSpec {
    pub targets: Vec<ScanTarget>,
    pub classifier: Option<Box<dyn Classifier>>,
    pub post_process: Option<PostProcess>,
}

impl ScanSpec {
    pub fn new(targets: Vec<ScanTarget>, classifier: Option<Box<dyn Classifier>>) -> Self {
        Self {
            targets,
            classifier,
            post_process: None,
        }
    }
}

pub trait CleanupModule: Send {
    fn title(&self) -> &str;

    /// Re-detects the environment (installed apps, running processes).
    fn refresh(&mut self);

    /// Whether there is anything to scan at all.
    fn is_available(&self) -> bool;

    /// Key/value facts shown above the results, e.g. ("Profiles", "...").
    fn details(&self) -> Vec<(String, String)>;

    /// Short explanatory notes (what is protected, what is skipped).
    fn notes(&self) -> Vec<String>;

    /// Targets and classifier for a scan. Must not touch the filesystem
    /// beyond cheap directory listing.
    fn prepare_scan(&self) -> ScanSpec;

    /// A condition that makes cleaning risky right now (e.g. the browser is
    /// running). Checked periodically and again immediately before a real
    /// cleanup; when present the user must acknowledge it.
    fn active_warning(&self) -> Option<String>;

    /// Like [`active_warning`](Self::active_warning), but for the files of a
    /// concrete plan, e.g. "Slack is running" when the plan holds Slack's
    /// caches. Used while a cleanup confirmation is open and again right
    /// before a real cleanup. The default ignores the plan; modules whose
    /// risk depends on which files are selected override it. It must never
    /// block or fail the cleanup: when it cannot tell, it returns `None`.
    fn active_warning_for(&self, items: &[PlannedItem]) -> Option<String> {
        let _ = items;
        self.active_warning()
    }
}
