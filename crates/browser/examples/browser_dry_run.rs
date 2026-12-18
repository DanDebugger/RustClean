//! Headless, read-only check of one Chromium-family browser on THIS machine.
//! Nothing is removed: the cleanup step uses a remover that refuses.
//!
//!     cargo run -p rustclean-browser --example browser_dry_run -- chrome
//!
//! The argument is a browser id: chrome, edge, brave, vivaldi, chromium or
//! arc. Run it on a machine that has the browser before marking that
//! browser's spec `verified`, and read the output.

use rustclean_browser::engine::is_protected_name;
use rustclean_browser::{BrowserInstallation, SPECS, is_running};
use rustclean_core::{
    Cleaner, CleanupPlan, Progress, RemovalMethod, Remover, SafetyClass, Scanner, format_bytes,
};
use rustclean_safety::{ProtectionRules, RemovalError, home_dir};
use std::path::{Path, PathBuf};

struct Refuse;
impl Remover for Refuse {
    fn method(&self) -> RemovalMethod {
        RemovalMethod::Trash
    }
    fn remove(&self, _: &Path) -> Result<Option<PathBuf>, RemovalError> {
        Err(RemovalError::Io(std::io::Error::other("dry run")))
    }
}

fn main() {
    let id = std::env::args().nth(1).unwrap_or_else(|| "chrome".into());
    let Some(spec) = SPECS.iter().copied().find(|s| s.id == id) else {
        let ids: Vec<_> = SPECS.iter().map(|s| s.id).collect();
        println!("unknown browser '{id}'; choose one of {ids:?}");
        return;
    };
    let home = home_dir().expect("HOME");
    println!("browser:    {} (id {})", spec.name, spec.id);
    println!("verified:   {}", spec.verified);
    let Some(b) = BrowserInstallation::detect(spec, &home) else {
        println!("not found (not installed, no data, or unsupported on this OS)");
        return;
    };
    println!("app bundle: {:?}", b.app_bundle);
    println!("user data:  {}", b.user_data_dir.display());
    println!("cache dir:  {}", b.cache_dir.display());
    println!(
        "profiles:   {:?}",
        b.profiles.iter().map(|p| p.label()).collect::<Vec<_>>()
    );
    println!("running:    {}", is_running(spec));

    let targets = b.scan_targets();
    println!("\n{} scan targets", targets.len());
    for t in &targets {
        println!(
            "  {:<24} {:<8} {}{}",
            t.category,
            t.default_class.label(),
            t.root.display(),
            if t.root.exists() { "" } else { "  (absent)" }
        );
    }

    let rules = ProtectionRules::for_home(&home);
    let report = Scanner::new(rules.clone()).scan(targets, Some(&b.classifier()), &Progress::new());
    println!(
        "\nscanned {} files in {:?}, {} issues",
        report.candidates.len(),
        report.elapsed,
        report.issues.len()
    );
    for s in report.by_category() {
        println!(
            "  {:<24} {:>7} files  {:>10} on disk  {:>10} reclaimable",
            s.category,
            s.files,
            format_bytes(s.disk_usage),
            format_bytes(s.reclaimable)
        );
    }
    for class in [
        SafetyClass::Safe,
        SafetyClass::Review,
        SafetyClass::Unknown,
        SafetyClass::Protected,
    ] {
        let n = report
            .candidates
            .iter()
            .filter(|c| c.class == class)
            .count();
        println!("  {:<10} {n}", class.label());
    }
    // A file with a protected name must never be offered as cleanable.
    let hits: Vec<_> = report
        .candidates
        .iter()
        .filter(|c| {
            c.path
                .components()
                .filter_map(|p| p.as_os_str().to_str())
                .any(is_protected_name)
        })
        .collect();
    let leaked = hits
        .iter()
        .filter(|c| c.class != SafetyClass::Protected)
        .count();
    println!(
        "protected-name hits: {} (offered as cleanable: {leaked})",
        hits.len()
    );
    println!(
        "estimated reclaimable: {}",
        format_bytes(report.reclaimable())
    );

    let cleanable = report
        .candidates
        .iter()
        .filter(|c| c.class == SafetyClass::Safe);
    let plan = CleanupPlan::from_selection(cleanable, RemovalMethod::Trash, true)
        .approve(false)
        .expect("approve");
    let result = Cleaner::new(rules, Box::new(Refuse), None).execute(&plan, &Progress::new());
    println!(
        "\ndry run: would remove {} ({}), skipped {}, failed {}",
        result.would_remove(),
        format_bytes(result.bytes_affected()),
        result.skipped(),
        result.failed()
    );
}
