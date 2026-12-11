//! Recent activity for the Dashboard, merged from the operation log, the
//! quarantine folder, the security timeline and this session's scans.
//! Reading from disk happens on a worker thread; nothing here changes a file.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustclean_core::oplog_reader::DEFAULT_MAX_BYTES;
use rustclean_core::{HistoryKind, SessionSummary, read_history, summarize_sessions};
use rustclean_safety::{QuarantineSession, app_data_dir, app_log_dir, list_quarantine_sessions};
use rustclean_security::{Event, EventKind};

use crate::jobs::{Job, Poll};
use crate::navigation::Page;
use crate::widgets::{self, format_bytes};

/// Session feed lines for scans start with this. Cleanups in the feed are
/// also in the operation log, so only one of the two is listed.
pub const SCAN_PREFIX: &str = "Scan · ";

/// Read again after this long, so removals made on other pages show up.
const STALE_AFTER: Duration = Duration::from_secs(15);

/// One line of the list, with the page that has the details.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub at: SystemTime,
    pub text: String,
    pub page: Page,
}

#[derive(Default)]
pub struct Records {
    pub sessions: Vec<SessionSummary>,
    pub quarantine: Vec<QuarantineSession>,
    /// Why the operation log could not be read.
    pub error: Option<String>,
}

fn load(home: &Path) -> Records {
    let log = app_log_dir(home).join("operations.jsonl");
    let (sessions, error) = match read_history(&log, DEFAULT_MAX_BYTES) {
        Ok(read) => (summarize_sessions(&read.entries), None),
        Err(e) => (
            Vec::new(),
            Some(format!("Could not read the cleanup history: {e}")),
        ),
    };
    Records {
        sessions,
        quarantine: list_quarantine_sessions(&app_data_dir(home)),
        error,
    }
}

pub struct RecentActivity {
    home: PathBuf,
    job: Option<Job<Records>>,
    records: Option<Records>,
    read_at: Option<Instant>,
}

impl RecentActivity {
    pub fn new(home: PathBuf) -> Self {
        Self {
            home,
            job: None,
            records: None,
            read_at: None,
        }
    }

    /// Something was removed or restored: read again when next shown.
    pub fn invalidate(&mut self) {
        self.read_at = None;
    }

    /// Starts a read if what is shown is missing or old.
    pub fn refresh_if_stale(&mut self, ctx: &egui::Context) {
        if self.job.is_some() || self.read_at.is_some_and(|t| t.elapsed() < STALE_AFTER) {
            return;
        }
        self.read_at = Some(Instant::now());
        let home = self.home.clone();
        match Job::spawn("activity", ctx.clone(), move |_| load(&home)) {
            Ok(job) => self.job = Some(job),
            Err(e) => {
                self.records = Some(Records {
                    error: Some(format!("Could not start reading the history: {e}")),
                    ..Default::default()
                });
            }
        }
    }

    pub fn poll_jobs(&mut self) {
        let Some(job) = &self.job else { return };
        match job.poll() {
            Poll::Pending => {}
            Poll::Done(records) => {
                self.job = None;
                self.records = Some(records);
            }
            Poll::Crashed => {
                self.job = None;
                self.records = Some(Records {
                    error: Some("Reading the history stopped unexpectedly.".into()),
                    ..Default::default()
                });
            }
        }
    }

    /// `None` until the first read has finished.
    pub fn records(&self) -> Option<&Records> {
        self.records.as_ref()
    }
}

fn at(unix: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(unix)
}

fn count(n: usize, one: &str) -> String {
    format!("{n} {one}{}", if n == 1 { "" } else { "s" })
}

/// One logged session in words. Previews moved nothing and are left out.
fn session_entry(s: &SessionSummary) -> Option<Entry> {
    if s.dry_run {
        return None;
    }
    let mut text = match &s.kind {
        HistoryKind::Trash => format!(
            "Moved {} to {} ({})",
            count(s.removed, "file"),
            widgets::trash_name(),
            format_bytes(s.bytes_moved)
        ),
        HistoryKind::Quarantine => format!(
            "Moved {} to quarantine ({})",
            count(s.removed, "file"),
            format_bytes(s.bytes_moved)
        ),
        HistoryKind::DockerApi => format!("Removed {} from Docker", count(s.removed, "item")),
        HistoryKind::QuitApp { app, .. } => format!("Asked {app} to quit"),
        HistoryKind::Other(_) => "Other recorded action".into(),
    };
    let left = s.skipped + s.failed + s.not_attempted;
    if left > 0 {
        text.push_str(&format!(" · {left} left in place"));
    }
    Some(Entry {
        at: at(s.ts_unix),
        text,
        page: Page::History,
    })
}

fn event_text(kind: EventKind, n: usize) -> String {
    if kind == EventKind::NewDetection {
        format!("Security: {}", count(n, "new signal"))
    } else if n == 1 {
        format!("Security: {}", kind.label().to_lowercase())
    } else {
        format!("Security: {} ({n})", kind.label().to_lowercase())
    }
}

/// The newest `limit` entries of all sources. `events` is oldest first, as
/// the timeline stores it; `feed` is this session's list.
pub fn merge(
    records: Option<&Records>,
    events: &[Event],
    feed: &[(SystemTime, String)],
    limit: usize,
) -> Vec<Entry> {
    let mut out = Vec::new();
    let log_read = records.is_some_and(|r| r.error.is_none());
    if let Some(r) = records {
        out.extend(r.sessions.iter().filter_map(session_entry).take(limit));
        let mut waiting: Vec<&QuarantineSession> =
            r.quarantine.iter().filter(|q| q.files > 0).collect();
        waiting.sort_by_key(|q| std::cmp::Reverse(q.created_unix));
        out.extend(waiting.iter().take(limit).map(|q| Entry {
            at: at(q.created_unix),
            text: format!(
                "{} waiting in Quarantine ({})",
                count(q.files, "file"),
                format_bytes(q.bytes)
            ),
            page: Page::Quarantine,
        }));
    }
    // Events of one check share a time: show them as one line.
    let mut groups: Vec<(u64, EventKind, usize)> = Vec::new();
    for e in events.iter().rev() {
        if let Some((time, kind, n)) = groups.last_mut()
            && *time == e.time
            && *kind == e.kind
        {
            *n += 1;
        } else if groups.len() < limit {
            groups.push((e.time, e.kind, 1));
        } else {
            break;
        }
    }
    out.extend(groups.into_iter().map(|(time, kind, n)| Entry {
        at: at(time),
        text: event_text(kind, n),
        page: Page::Security,
    }));
    out.extend(
        feed.iter()
            .rev()
            // Without the log, the feed is the only record of cleanups.
            .filter(|(_, text)| !log_read || text.starts_with(SCAN_PREFIX))
            .take(limit)
            .map(|(at, text)| Entry {
                at: *at,
                text: widgets::display_text(text),
                page: Page::SmartScan,
            }),
    );
    out.sort_by_key(|e| std::cmp::Reverse(e.at));
    out.truncate(limit);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(ts: u64, kind: HistoryKind, dry_run: bool, removed: usize) -> SessionSummary {
        SessionSummary {
            session: ts.to_string(),
            ts_unix: ts,
            kind,
            dry_run,
            total: removed + 1,
            removed,
            skipped: 1,
            failed: 0,
            not_attempted: 0,
            would_remove: 0,
            bytes_moved: 2_000,
        }
    }

    #[test]
    fn sources_are_merged_newest_first_without_previews() {
        let records = Records {
            sessions: vec![
                session(300, HistoryKind::Trash, false, 2),
                session(250, HistoryKind::Trash, true, 0),
            ],
            quarantine: vec![
                QuarantineSession {
                    dir: PathBuf::from("/q/1"),
                    files: 1,
                    bytes: 10,
                    created_unix: 100,
                },
                QuarantineSession {
                    dir: PathBuf::from("/q/empty"),
                    files: 0,
                    bytes: 0,
                    created_unix: 400,
                },
            ],
            error: None,
        };
        let events = [
            Event::new(EventKind::BaselineReset, 50),
            Event::new(EventKind::NewDetection, 200),
            Event::new(EventKind::NewDetection, 200),
        ];
        let feed = [
            (at(150), format!("{SCAN_PREFIX}Junk · 3 files in 0.1 s")),
            (at(300), "Moved to Trash · Junk · 2 files".to_string()),
        ];
        let merged = merge(Some(&records), &events, &feed, 10);
        let pages: Vec<_> = merged.iter().map(|e| e.page).collect();
        assert_eq!(
            pages,
            [
                Page::History,
                Page::Security,
                Page::SmartScan,
                Page::Quarantine,
                Page::Security
            ]
        );
        assert!(merged[0].text.contains("Moved 2 files"));
        assert!(merged[0].text.ends_with("1 left in place"));
        assert_eq!(merged[1].text, "Security: 2 new signals");
        assert_eq!(merge(Some(&records), &events, &feed, 2).len(), 2);
    }

    #[test]
    fn without_the_log_the_session_feed_keeps_its_cleanups() {
        let feed = [(at(1), "Moved to Trash · Junk · 2 files".to_string())];
        let unreadable = Records {
            error: Some("no".into()),
            ..Default::default()
        };
        assert_eq!(merge(Some(&unreadable), &[], &feed, 5).len(), 1);
        assert!(merge(Some(&Records::default()), &[], &feed, 5).is_empty());
    }

    // macOS only: elsewhere the log folder can come from the environment.
    #[cfg(target_os = "macos")]
    #[test]
    fn reading_a_home_without_records_is_empty_and_creates_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let home = rustclean_safety::platform::canonicalize(tmp.path()).unwrap();
        let records = load(&home);
        assert!(records.sessions.is_empty() && records.quarantine.is_empty());
        assert_eq!(std::fs::read_dir(&home).unwrap().count(), 0);
    }
}
