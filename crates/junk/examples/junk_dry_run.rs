//! Read-only: scans junk and developer caches and dry-runs Safe items.
//!
//!     cargo run --release -p rustclean-junk --example junk_dry_run

use rustclean_core::{
    Cleaner, CleanupModule, CleanupPlan, Progress, RemovalMethod, Remover, SafetyClass, Scanner,
    format_bytes,
};
use rustclean_junk::{DeveloperModule, JunkModule, RunningApps};
use rustclean_safety::{ProtectionRules, RemovalError, home_dir};
use std::path::{Path, PathBuf};
use std::time::Instant;

struct Refuse;
impl Remover for Refuse {
    fn method(&self) -> RemovalMethod {
        RemovalMethod::Trash
    }
    fn remove(&self, _: &Path) -> Result<Option<PathBuf>, RemovalError> {
        Err(RemovalError::Io(std::io::Error::other("dry run")))
    }
}

fn run(module: &dyn CleanupModule, rules: &ProtectionRules) {
    println!(
        "\n== {}  (warning: {:?})",
        module.title(),
        module.active_warning()
    );
    let spec = module.prepare_scan();
    let n_targets = spec.targets.len();
    let report = Scanner::new(rules.clone()).scan(
        spec.targets,
        spec.classifier.as_deref(),
        &Progress::new(),
    );
    println!(
        "{} targets, {} files in {:?}, {} unreadable",
        n_targets,
        report.candidates.len(),
        report.elapsed,
        report.issues.len()
    );
    for s in report.by_category() {
        println!(
            "  {:<24} {:>7} files {:>10} on disk {:>10} selectable",
            s.category,
            s.files,
            format_bytes(s.disk_usage),
            format_bytes(s.reclaimable)
        );
    }
    for c in [
        SafetyClass::Safe,
        SafetyClass::Review,
        SafetyClass::Unknown,
        SafetyClass::Protected,
    ] {
        print!(
            "  {}={} ",
            c.label(),
            report.candidates.iter().filter(|x| x.class == c).count()
        );
    }
    println!();
    let mut reasons = std::collections::BTreeMap::new();
    for c in report
        .candidates
        .iter()
        .filter(|c| c.class == SafetyClass::Review)
    {
        *reasons
            .entry(c.reason.clone().unwrap_or_default())
            .or_insert(0) += 1;
    }
    for (r, n) in reasons {
        println!("    review: {n:>6} × {r}");
    }
    // The warning a confirmation would show for everything selectable here
    // (read-only: only reads folder names and the process list).
    let selectable = CleanupPlan::from_selection(
        report.candidates.iter().filter(|c| c.class.is_selectable()),
        RemovalMethod::Trash,
        true,
    );
    let t = Instant::now();
    let warning = module.active_warning_for(selectable.items());
    println!(
        "  plan-aware warning for {} selectable files ({:?}): {:?}",
        selectable.items().len(),
        t.elapsed(),
        warning
    );
    let safe = report
        .candidates
        .iter()
        .filter(|c| c.class == SafetyClass::Safe);
    let plan = CleanupPlan::from_selection(safe, RemovalMethod::Trash, true);
    if plan.items().is_empty() {
        return;
    }
    let plan = plan.approve(false).unwrap();
    let r = Cleaner::new(rules.clone(), Box::new(Refuse), None).execute(&plan, &Progress::new());
    println!(
        "  dry run: would remove {} ({}), skipped {}, failed {}",
        r.would_remove(),
        format_bytes(r.bytes_affected()),
        r.skipped(),
        r.failed()
    );
    for i in r
        .results
        .iter()
        .filter(|i| matches!(i.outcome, rustclean_core::ItemOutcome::Skipped(_)))
        .take(5)
    {
        println!("    skipped {} : {:?}", i.path.display(), i.outcome);
    }
}

fn main() {
    let home = home_dir().expect("HOME");
    for round in 1..=3 {
        let t = Instant::now();
        let snap = RunningApps::snapshot();
        let full = t.elapsed();
        let t = Instant::now();
        let names = RunningApps::process_names();
        println!(
            "round {round}: RunningApps::snapshot() {full:?} (empty: {}), process_names() {:?} (empty: {})",
            snap.is_empty(),
            t.elapsed(),
            names.is_empty()
        );
    }
    let rules = ProtectionRules::for_home(&home);
    // The app refreshes a module before each scan; that reads installed apps
    // so the warning can use their display names.
    let mut junk = JunkModule::new(home.clone());
    junk.refresh();
    run(&junk, &rules);
    run(&DeveloperModule::new(home.clone()), &rules);
}
