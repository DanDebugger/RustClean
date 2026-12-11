//! Read-only dump of this machine's operation log. Writes nothing.
//!
//!     cargo run -p rustclean-core --example history_dump [-- N]
//!
//! Prints session summaries, the unreadable-line count and the newest N rows
//! (default 15), with the home folder shown as `~`.

use std::path::Path;

use rustclean_core::oplog_reader::{DEFAULT_MAX_BYTES, parse_docker_ref, sanitize_text};
use rustclean_core::{HistoryKind, read_history, summarize_sessions};

fn elide(path: &Path, home: &Path) -> String {
    let text = sanitize_text(&path.to_string_lossy());
    match path.strip_prefix(home) {
        Ok(rel) => format!("~/{}", sanitize_text(&rel.to_string_lossy())),
        Err(_) => text,
    }
}

fn main() {
    let rows: usize = std::env::args()
        .nth(1)
        .and_then(|a| a.parse().ok())
        .unwrap_or(15);
    let Some(home) = rustclean_safety::home_dir() else {
        eprintln!("HOME is not set; nothing to read");
        return;
    };
    let log = rustclean_safety::app_log_dir(&home).join("operations.jsonl");
    println!("log: {}", elide(&log, &home));
    let read = match read_history(&log, DEFAULT_MAX_BYTES) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("could not read the log: {e}");
            return;
        }
    };
    println!(
        "{} entries, {} unreadable lines skipped, truncated: {}",
        read.entries.len(),
        read.malformed,
        read.truncated
    );
    println!("\nsessions (newest first):");
    for s in summarize_sessions(&read.entries) {
        println!(
            "  {:<22} ts={} {:?}{} total={} removed={} skipped={} failed={} not_attempted={} would_remove={} moved_bytes={}",
            if s.session.is_empty() {
                "(no session)"
            } else {
                &s.session
            },
            s.ts_unix,
            s.kind,
            if s.dry_run { " [dry run]" } else { "" },
            s.total,
            s.removed,
            s.skipped,
            s.failed,
            s.not_attempted,
            s.would_remove,
            s.bytes_moved
        );
    }
    println!("\nnewest {rows} rows:");
    for e in read.entries.iter().take(rows) {
        let target = match (&e.kind, &e.path) {
            (HistoryKind::DockerApi, Some(p)) => parse_docker_ref(p).map_or_else(
                || "docker item".to_string(),
                |d| format!("docker {} {}", d.kind, d.id),
            ),
            (_, Some(p)) => elide(p, &home),
            _ => String::new(),
        };
        println!(
            "  {} {:?} {:?} {} {}",
            e.ts_unix,
            e.kind,
            e.outcome,
            target,
            e.detail.as_deref().unwrap_or("")
        );
    }
}
