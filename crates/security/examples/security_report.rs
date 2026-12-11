//! Read-only report of every detection on this machine. Nothing is changed:
//! the saved baseline is compared with if there is one, and never created or
//! updated here.
//!
//!     cargo run -p rustclean-security --example security_report
//!     cargo run -p rustclean-security --example security_report -- ~/Downloads
//!
//! The optional folder or file (inside your home folder) also gets the file
//! check. Your home folder is shown as `~`. Command arguments are never
//! printed because they can contain tokens. Incidents show file names only.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

use rustclean_core::Progress;
use rustclean_security::{
    Detection, Loaded, Severity, Store, Subject, baseline, correlate, resolve_programs, rules,
    scan_processes_detailed, scan_selected, scan_startup,
};

fn main() -> Result<(), String> {
    let home = rustclean_safety::home_dir().ok_or("Home directory is unavailable.")?;

    let started = Instant::now();
    let mut startup = scan_startup(&home);
    let aliases = resolve_programs(&startup.items);
    // Loading only reads; nothing here calls a `Store` method that writes.
    let store = Store::new(&rustclean_safety::app_data_dir(&home));
    let saved = store.load_baseline();
    let ignored = store.load_allowlist();
    let changes = baseline::apply(
        saved.ready(),
        &startup.items,
        &mut startup.report,
        &mut startup.detections,
    );
    let mut detections = startup.detections;
    let (processes, found) = scan_processes_detailed(&home);
    detections.extend(found);
    println!("Startup items: {}", startup.report.items.len());
    println!(
        "Startup items with both fingerprints: {}",
        startup
            .items
            .iter()
            .filter(|i| i.combined().is_some())
            .count()
    );
    println!(
        "Unreadable startup locations: {}",
        startup.report.unreadable_locations.len()
    );
    match &saved {
        Loaded::Missing => println!("Baseline: none recorded (this report does not create one)"),
        Loaded::Ready(b) => println!(
            "Baseline: {} items; {} of this run's items compared",
            b.items.len(),
            changes.len()
        ),
        Loaded::Damaged(d) => println!("Baseline: not used because {}", d.describe()),
    }
    println!("Running processes: {}", processes.processes.len());

    if let Some(target) = std::env::args_os().nth(1).map(PathBuf::from) {
        let report = scan_selected(&home, &target, &Progress::new())?;
        println!(
            "Files checked: {} ({} skipped, {} unreadable, {} findings not listed{})",
            report.scanned,
            report.skipped,
            report.issues,
            report.extra_findings,
            if report.limit_reached {
                ", stopped at the scan limit"
            } else {
                ""
            }
        );
        detections.extend(report.findings.into_iter().map(|f| f.detection));
    }

    let scanned_in = started.elapsed();
    detections.sort_by(|a, b| {
        b.rule
            .severity
            .cmp(&a.rule.severity)
            .then(a.rule.id.cmp(b.rule.id))
    });
    println!();
    for detection in &detections {
        println!("{}", line(detection, &home));
    }

    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for detection in &detections {
        *counts.entry(detection.rule.id).or_default() += 1;
    }
    println!("\nDetections per rule:");
    for rule in rules::all() {
        println!(
            "{:<9} {:<7} {:>4}  {}",
            rule.id,
            rule.severity.label(),
            counts.get(rule.id).copied().unwrap_or(0),
            rule.title
        );
    }

    let grouping = Instant::now();
    let incidents = correlate(&detections, &startup.items, &aliases, ignored.ready());
    let grouped_in = grouping.elapsed();
    let look_first = incidents
        .iter()
        .filter(|i| i.priority == Severity::LookFirst)
        .count();
    println!(
        "\nIncidents: {} ({look_first} to look at first)",
        incidents.len()
    );
    for incident in &incidents {
        println!(
            "{} · {} detections",
            incident.priority.label(),
            incident.detections.len()
        );
        println!("  why: {}", incident.why);
        let mut signals: BTreeMap<(&str, String), usize> = BTreeMap::new();
        for d in &incident.detections {
            *signals
                .entry((d.rule.id, file_name(&d.subject, &home)))
                .or_default() += 1;
        }
        for ((rule, name), count) in signals {
            println!("  {rule:<9} {name} x{count}");
        }
    }
    println!("\nCode signatures: not checked");
    println!("Checks took {scanned_in:.1?}; grouping took {grouped_in:.1?}");
    Ok(())
}

/// The subject without its folders.
fn file_name(subject: &Subject, home: &Path) -> String {
    let path = match subject {
        Subject::StartupItem(path) | Subject::File(path) => Some(path),
        Subject::Process { exe, .. } => exe.as_ref(),
    };
    path.and_then(|p| p.file_name()).map_or_else(
        || "(path unavailable)".into(),
        |n| printable(&n.to_string_lossy(), home, 80),
    )
}

fn line(detection: &Detection, home: &Path) -> String {
    let subject = match &detection.subject {
        Subject::StartupItem(path) => format!("startup {}", path.display()),
        Subject::Process { pid, exe, .. } => match exe {
            Some(exe) => format!("pid {pid} {}", exe.display()),
            None => format!("pid {pid}"),
        },
        Subject::File(path) => format!("file {}", path.display()),
    };
    let evidence: Vec<String> = detection
        .evidence
        .iter()
        // The subject already shows a process's executable.
        .filter(|(_, value)| !subject.ends_with(value.as_str()))
        .map(|(kind, value)| format!("{kind:?}: {}", printable(value, home, 100)))
        .collect();
    format!(
        "{:<9} {:<7} {}  {}",
        detection.rule.id,
        detection.rule.severity.label(),
        printable(&subject, home, 200),
        evidence.join("; ")
    )
}

/// Names come from the disk: elide the home folder, drop control and
/// direction-override characters and keep it short.
fn printable(text: &str, home: &Path, max: usize) -> String {
    let home = home.to_string_lossy();
    let text = if home.len() > 1 {
        text.replace(home.as_ref(), "~")
    } else {
        text.to_string()
    };
    text.chars()
        .filter(|c| {
            !c.is_control() && !matches!(c, '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
        })
        .take(max)
        .collect()
}
