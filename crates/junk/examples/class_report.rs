//! Read-only: reclaimable bytes by safety class for App Caches, Junk and
//! Developer caches, plus the files protected by the content guard (rule 6)
//! tallied by reason. Nothing is removed.
//!
//!     cargo run --release -p rustclean-junk --example class_report

use std::collections::BTreeMap;

use rustclean_core::{CleanupModule, Progress, SafetyClass, Scanner, format_bytes};
use rustclean_junk::{AppCachesModule, DeveloperModule, JunkModule};
use rustclean_safety::{ProtectionRules, home_dir};

fn report(module: &dyn CleanupModule, rules: &ProtectionRules, home: &std::path::Path) {
    println!("\n== {}", module.title());
    let spec = module.prepare_scan();
    let progress = Progress::new();
    let mut r =
        Scanner::new(rules.clone()).scan(spec.targets, spec.classifier.as_deref(), &progress);
    if let Some(post) = spec.post_process {
        r = post(r, &progress);
    }
    println!("{} files", r.candidates.len());
    for c in [
        SafetyClass::Safe,
        SafetyClass::Review,
        SafetyClass::Unknown,
        SafetyClass::Protected,
    ] {
        let (n, bytes) = r
            .candidates
            .iter()
            .filter(|x| x.class == c)
            .fold((0u64, 0u64), |(n, b), x| (n + 1, b + x.disk_usage));
        println!(
            "  {:<10} {:>8} files {:>12}",
            c.label(),
            n,
            format_bytes(bytes)
        );
    }
    for s in r.by_category().iter().take(15) {
        println!(
            "  {:<24} {:>7} files {:>10} on disk {:>10} selectable",
            s.category,
            s.files,
            format_bytes(s.disk_usage),
            format_bytes(s.reclaimable)
        );
    }
    // Content-guard hits only (database/VM/VCS or key/credential reasons).
    let guarded = |reason: &str| {
        reason.starts_with("database file")
            || reason.starts_with("virtual machine disk")
            || reason.starts_with("part of a database")
            || reason.starts_with("may contain keys")
    };
    let mut by_reason: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut hits = Vec::new();
    for c in r
        .candidates
        .iter()
        .filter(|c| c.class == SafetyClass::Protected)
    {
        let reason = c.reason.clone().unwrap_or_default();
        if guarded(&reason) {
            let e = by_reason.entry(reason).or_default();
            e.0 += 1;
            e.1 += c.disk_usage;
            hits.push(c);
        }
    }
    for (reason, (n, bytes)) in by_reason {
        println!(
            "  guard: {n:>6} files {:>10}  {reason}",
            format_bytes(bytes)
        );
    }
    hits.sort_by_key(|c| std::cmp::Reverse(c.disk_usage));
    for c in hits.iter().take(20) {
        println!(
            "    {:>10}  {}  {}",
            format_bytes(c.disk_usage),
            c.category,
            c.path.strip_prefix(home).unwrap_or(&c.path).display()
        );
    }
}

fn main() {
    let home = home_dir().expect("HOME");
    let rules = ProtectionRules::for_home(&home);
    report(&AppCachesModule::new(home.clone()), &rules, &home);
    report(&JunkModule::new(home.clone()), &rules, &home);
    report(&DeveloperModule::new(home.clone()), &rules, &home);
}
