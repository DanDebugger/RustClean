//! Read-only check against THIS machine: lists the drives RustClean would
//! suggest and plans a backup of one folder. Writes nothing: no backup set,
//! no log, no selection file. Prints counts and sizes, never file names.
//!
//!     cargo run -p rustclean-backup --example backup_dry_run -- <folder> [destination]
//!
//! Without a destination the system temp folder is used only as a place to
//! read (the plan creates nothing there).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use rustclean_backup::volumes;
use rustclean_backup::{BackupRequest, EntryKind, PlanAction, Selection, plan};

fn main() {
    let mut args = std::env::args().skip(1);
    let Some(folder) = args.next() else {
        eprintln!("usage: backup_dry_run <folder to plan a backup of> [destination folder]");
        eprintln!("Read-only: lists drives and prints counts. Writes nothing.");
        std::process::exit(2);
    };
    let Some(home) = rustclean_safety::home_dir() else {
        eprintln!("HOME is not set");
        std::process::exit(1);
    };
    let folder = PathBuf::from(folder);
    let destination = args.next().map_or_else(std::env::temp_dir, PathBuf::from);

    let detection = volumes::detect(&home, std::slice::from_ref(&folder), Duration::from_secs(5));
    println!("Drives suggested: {}", detection.volumes.len());
    if let Some(problem) = &detection.problem {
        println!("  problem: {problem}");
    }
    for v in &detection.volumes {
        println!(
            "  - {} free, {}{}{}{}",
            rustclean_core::format_bytes(v.available_space),
            v.file_system,
            if v.removable { ", removable" } else { "" },
            if v.not_external.is_some() {
                ", NOT an external drive"
            } else {
                ""
            },
            v.max_file_size.map_or(String::new(), |m| format!(
                ", max file {}",
                rustclean_core::format_bytes(m)
            )),
        );
    }

    let selection = Selection {
        roots: vec![folder],
        ..Selection::default()
    };
    let request = BackupRequest::new(&home, &destination, "Latest", selection);
    let plan = match plan(request) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("cannot plan: {e}");
            std::process::exit(1);
        }
    };
    let mut by_action: BTreeMap<&str, (usize, u64)> = BTreeMap::new();
    let (mut dirs, mut links) = (0usize, 0usize);
    for item in &plan.items {
        let key = match (&item.kind, &item.action) {
            (EntryKind::Dir, _) => {
                dirs += 1;
                continue;
            }
            (EntryKind::Symlink, _) => {
                links += 1;
                continue;
            }
            (_, PlanAction::New) => "new",
            (_, PlanAction::Changed) => "changed",
            (_, PlanAction::Unchanged) => "unchanged",
            (_, PlanAction::Conflict(_)) => "conflict",
            (_, PlanAction::TooLarge) => "too large",
        };
        let e = by_action.entry(key).or_default();
        e.0 += 1;
        e.1 += item.size;
    }
    println!(
        "Plan: {} files, {} to copy, {dirs} folders, {links} links",
        plan.files,
        rustclean_core::format_bytes(plan.bytes_to_copy)
    );
    for (k, (n, bytes)) in &by_action {
        println!("  {k}: {n} files, {}", rustclean_core::format_bytes(*bytes));
    }
    let mut reasons: BTreeMap<String, usize> = BTreeMap::new();
    for n in &plan.not_backed_up {
        // Drop the location in brackets so no path is printed.
        let r = n.reason.split(" (").next().unwrap_or("").to_string();
        *reasons.entry(r).or_default() += 1;
    }
    println!("Not backed up: {}", plan.not_backed_up.len());
    for (r, n) in &reasons {
        println!("  {n} x {r}");
    }
    println!(
        "Unreadable picked folders: {}",
        plan.unavailable_roots.len()
    );
    println!("Nothing was written.");
}
