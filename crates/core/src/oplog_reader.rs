//! Read-only view of the operation log (`operations.jsonl`).
//!
//! The writer is [`crate::oplog::OperationLog`]; this module only reads. It
//! never creates, truncates or rewrites the file, and it treats every line as
//! untrusted data: a damaged or tampered log yields fewer entries and a
//! `malformed` count, never a panic and never an action.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;

/// How much of the end of the log is read by default.
pub const DEFAULT_MAX_BYTES: u64 = 8 * 1024 * 1024;

/// Longest free text kept from a log line (characters).
const MAX_TEXT: usize = 500;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HistoryKind {
    Trash,
    Quarantine,
    DockerApi,
    QuitApp { app: String, pid: u32 },
    Other(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HistoryOutcome {
    Removed,
    WouldRemove,
    Skipped,
    Failed,
    NotAttempted,
    /// Anything the writer might add later, or a damaged value (sanitised).
    Other(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryEntry {
    pub ts_unix: u64,
    /// Empty for entries that belong to no cleanup session (app quits).
    pub session: String,
    pub dry_run: bool,
    pub kind: HistoryKind,
    /// A filesystem path, or a `docker://` pseudo-path for `DockerApi`. It is
    /// recorded data: it may be relative or contain `..` if the log was edited.
    pub path: Option<PathBuf>,
    pub outcome: HistoryOutcome,
    pub detail: Option<String>,
    pub new_location: Option<PathBuf>,
    pub size: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HistoryRead {
    /// Newest first.
    pub entries: Vec<HistoryEntry>,
    /// Lines that could not be used (bad UTF-8, bad JSON, missing fields).
    pub malformed: usize,
    /// Only the end of a larger file was read.
    pub truncated: bool,
}

/// One cleanup session as shown in the history list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSummary {
    pub session: String,
    /// Time of the newest entry.
    pub ts_unix: u64,
    pub kind: HistoryKind,
    /// True only when every entry of the session was a preview.
    pub dry_run: bool,
    pub total: usize,
    pub removed: usize,
    pub skipped: usize,
    pub failed: usize,
    pub not_attempted: usize,
    pub would_remove: usize,
    /// Bytes of `Removed` entries only.
    pub bytes_moved: u64,
}

#[derive(Deserialize)]
struct Raw {
    ts_unix: Option<u64>,
    session: Option<String>,
    dry_run: Option<bool>,
    method: Option<String>,
    kind: Option<String>,
    app: Option<String>,
    pid: Option<u32>,
    path: Option<PathBuf>,
    outcome: Option<String>,
    detail: Option<String>,
    new_location: Option<PathBuf>,
    size: Option<u64>,
}

/// Removes control characters and bidirectional overrides, which can
/// disguise a path or message. Use for anything shown to the user.
pub fn strip_unsafe_chars(s: &str) -> String {
    s.chars()
        .filter(|c| {
            !c.is_control() && !matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
        })
        .collect()
}

/// [`strip_unsafe_chars`], then capped in length.
pub fn sanitize_text(s: &str) -> String {
    let mut out = strip_unsafe_chars(s);
    if out.chars().count() > MAX_TEXT {
        out = out.chars().take(MAX_TEXT).collect();
        out.push('…');
    }
    out
}

fn parse_line(line: &[u8]) -> Option<HistoryEntry> {
    let raw: Raw = serde_json::from_slice(line).ok()?;
    let ts_unix = raw.ts_unix?;
    let outcome = match raw.outcome?.as_str() {
        "removed" => HistoryOutcome::Removed,
        "would_remove" => HistoryOutcome::WouldRemove,
        "skipped" => HistoryOutcome::Skipped,
        "failed" => HistoryOutcome::Failed,
        "not_attempted" => HistoryOutcome::NotAttempted,
        other => HistoryOutcome::Other(sanitize_text(other)),
    };
    let detail = raw
        .detail
        .map(|d| sanitize_text(&d))
        .filter(|d| !d.is_empty());
    if let Some(kind) = raw.kind {
        // Records that are not file operations: no session, method or path.
        let kind = if kind == "quit_app" {
            HistoryKind::QuitApp {
                app: sanitize_text(&raw.app?),
                pid: raw.pid?,
            }
        } else {
            HistoryKind::Other(sanitize_text(&kind))
        };
        return Some(HistoryEntry {
            ts_unix,
            session: raw.session.map(|s| sanitize_text(&s)).unwrap_or_default(),
            dry_run: raw.dry_run.unwrap_or(false),
            kind,
            path: raw.path,
            outcome,
            detail,
            new_location: raw.new_location,
            size: raw.size.unwrap_or(0),
        });
    }
    let kind = match raw.method?.as_str() {
        "Trash" => HistoryKind::Trash,
        "Quarantine" => HistoryKind::Quarantine,
        "DockerApi" => HistoryKind::DockerApi,
        other => HistoryKind::Other(sanitize_text(other)),
    };
    Some(HistoryEntry {
        ts_unix,
        session: sanitize_text(&raw.session?),
        dry_run: raw.dry_run.unwrap_or(false),
        kind,
        path: Some(raw.path?),
        outcome,
        detail,
        new_location: raw.new_location,
        size: raw.size.unwrap_or(0),
    })
}

/// Reads up to the last `max_bytes` of the log, newest entry first.
///
/// A missing file is an empty history. The file is opened read-only and is
/// never created. A last line without a newline may be a write in progress:
/// it is used if it parses and ignored (not counted) if it does not.
pub fn read_history(log: &Path, max_bytes: u64) -> io::Result<HistoryRead> {
    let mut file = match File::open(log) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(HistoryRead::default()),
        Err(e) => return Err(e),
    };
    let len = file.metadata()?.len();
    let truncated = len > max_bytes;
    let mut buf = Vec::new();
    if truncated {
        // One byte before the window tells whether its first line is whole.
        file.seek(SeekFrom::Start(len - max_bytes - 1))?;
        file.take(max_bytes + 1).read_to_end(&mut buf)?;
        let starts_on_line = buf.first() == Some(&b'\n');
        let skip = if starts_on_line {
            1
        } else {
            buf.iter()
                .position(|b| *b == b'\n')
                .map_or(buf.len(), |i| i + 1)
        };
        buf.drain(..skip);
    } else {
        file.read_to_end(&mut buf)?;
    }
    let mut out = HistoryRead {
        truncated,
        ..HistoryRead::default()
    };
    let ends_with_newline = buf.last() == Some(&b'\n');
    let mut lines: Vec<&[u8]> = buf.split(|b| *b == b'\n').collect();
    // `split` yields an empty last piece after a final newline.
    let last = lines.pop().unwrap_or_default();
    for line in lines {
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        match parse_line(line) {
            Some(e) => out.entries.push(e),
            None => out.malformed += 1,
        }
    }
    if !ends_with_newline
        && !last.is_empty()
        && let Some(e) = parse_line(last)
    {
        out.entries.push(e);
    }
    out.entries.reverse();
    // Stable: equal timestamps keep newest-written first; ts 0 sorts last.
    out.entries.sort_by_key(|e| std::cmp::Reverse(e.ts_unix));
    Ok(out)
}

/// One summary per session, in the order of their newest entry.
pub fn summarize_sessions(entries: &[HistoryEntry]) -> Vec<SessionSummary> {
    let mut out: Vec<SessionSummary> = Vec::new();
    let mut index: HashMap<&str, usize> = HashMap::new();
    for e in entries {
        let i = *index.entry(e.session.as_str()).or_insert_with(|| {
            out.push(SessionSummary {
                session: e.session.clone(),
                ts_unix: e.ts_unix,
                kind: e.kind.clone(),
                dry_run: true,
                total: 0,
                removed: 0,
                skipped: 0,
                failed: 0,
                not_attempted: 0,
                would_remove: 0,
                bytes_moved: 0,
            });
            out.len() - 1
        });
        let s = &mut out[i];
        s.ts_unix = s.ts_unix.max(e.ts_unix);
        s.dry_run &= e.dry_run;
        s.total += 1;
        match e.outcome {
            HistoryOutcome::Removed => {
                s.removed += 1;
                s.bytes_moved = s.bytes_moved.saturating_add(e.size);
            }
            HistoryOutcome::Skipped => s.skipped += 1,
            HistoryOutcome::Failed => s.failed += 1,
            HistoryOutcome::NotAttempted => s.not_attempted += 1,
            HistoryOutcome::WouldRemove => s.would_remove += 1,
            HistoryOutcome::Other(_) => {}
        }
    }
    out
}

/// The `docker://<engine>/<kind>/<id>` pseudo-path the Docker cleanup logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DockerRef {
    pub engine: String,
    pub kind: String,
    pub id: String,
}

pub fn parse_docker_ref(path: &Path) -> Option<DockerRef> {
    let text = path.to_str()?.strip_prefix("docker://")?;
    let mut parts = text.splitn(3, '/');
    let (engine, kind, id) = (parts.next()?, parts.next()?, parts.next()?);
    Some(DockerRef {
        engine: sanitize_text(engine),
        kind: sanitize_text(kind),
        id: sanitize_text(id),
    })
}

/// The quarantine session folder that `new_location` lies in: the child of
/// `quarantine_root` that is a prefix of it. Purely lexical (no filesystem
/// access). Returns `None` for relative paths, any `.`/`..` component, or a
/// location outside the root, so a tampered log cannot point elsewhere.
pub fn quarantine_session_dir(new_location: &Path, quarantine_root: &Path) -> Option<PathBuf> {
    let clean = |p: &Path| {
        p.is_absolute()
            && !p
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    };
    if !clean(new_location) || !clean(quarantine_root) {
        return None;
    }
    let rel = new_location.strip_prefix(quarantine_root).ok()?;
    match rel.components().next()? {
        Component::Normal(session) => Some(quarantine_root.join(session)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oplog::OperationLog;
    use std::io::Write;

    fn tmp() -> (tempfile::TempDir, PathBuf) {
        let t = tempfile::tempdir().unwrap();
        let dir = rustclean_safety::platform::canonicalize(t.path()).unwrap();
        (t, dir)
    }

    #[test]
    fn round_trip_with_real_writer() {
        let (_t, dir) = tmp();
        let log_path = dir.join("logs/operations.jsonl");
        let log = OperationLog::open(log_path.clone()).unwrap();
        let f = dir.join("a.txt");
        let q = dir.join("Quarantine/s1/files/a.txt");
        log.record("s1", false, "Trash", &f, "removed", None, None, 10);
        log.record("s1", false, "Quarantine", &f, "removed", None, Some(&q), 5);
        log.record(
            "s1",
            false,
            "Trash",
            &f,
            "skipped",
            Some("changed"),
            None,
            7,
        );
        log.record("s1", false, "Trash", &f, "failed", Some("boom"), None, 1);
        log.record("s1", false, "Trash", &f, "not_attempted", None, None, 1);
        log.record("s2", true, "Trash", &f, "would_remove", None, None, 3);
        log.record(
            "docker-1",
            false,
            "DockerApi",
            Path::new("docker://OrbStack/image/sha256:ab"),
            "removed",
            None,
            None,
            9,
        );
        log.record_quit_app("Slack", 42, "Requested");
        let r = read_history(&log_path, DEFAULT_MAX_BYTES).unwrap();
        assert_eq!((r.malformed, r.truncated, r.entries.len()), (0, false, 8));
        assert!(r.entries.iter().any(|e| e.kind
            == HistoryKind::QuitApp {
                app: "Slack".into(),
                pid: 42
            }
            && e.outcome == HistoryOutcome::Other("Requested".into())
            && e.session.is_empty()
            && e.path.is_none()));
        let quar = r
            .entries
            .iter()
            .find(|e| e.kind == HistoryKind::Quarantine)
            .unwrap();
        assert_eq!(quar.new_location.as_deref(), Some(q.as_path()));
        assert_eq!(quar.size, 5);
        let s = summarize_sessions(&r.entries);
        let s1 = s.iter().find(|x| x.session == "s1").unwrap();
        assert_eq!(
            (
                s1.total,
                s1.removed,
                s1.skipped,
                s1.failed,
                s1.not_attempted
            ),
            (5, 2, 1, 1, 1)
        );
        assert_eq!(s1.bytes_moved, 15);
        assert!(!s1.dry_run);
        let s2 = s.iter().find(|x| x.session == "s2").unwrap();
        assert!(s2.dry_run && s2.would_remove == 1 && s2.bytes_moved == 0);
        let d = r
            .entries
            .iter()
            .find(|e| e.kind == HistoryKind::DockerApi)
            .unwrap();
        let dr = parse_docker_ref(d.path.as_ref().unwrap()).unwrap();
        assert_eq!(
            (dr.engine.as_str(), dr.kind.as_str(), dr.id.as_str()),
            ("OrbStack", "image", "sha256:ab")
        );
    }

    #[test]
    fn missing_file_is_empty_and_not_created() {
        let (_t, dir) = tmp();
        let p = dir.join("nope/operations.jsonl");
        let r = read_history(&p, DEFAULT_MAX_BYTES).unwrap();
        assert_eq!(r, HistoryRead::default());
        assert!(!p.exists() && !dir.join("nope").exists());
    }

    #[test]
    fn empty_file_is_empty() {
        let (_t, dir) = tmp();
        let p = dir.join("l.jsonl");
        std::fs::write(&p, b"").unwrap();
        assert_eq!(
            read_history(&p, DEFAULT_MAX_BYTES).unwrap(),
            HistoryRead::default()
        );
    }

    #[test]
    fn unreadable_log_is_an_error_not_empty() {
        let (_t, dir) = tmp();
        // A directory cannot be read as a log.
        let r = read_history(&dir, DEFAULT_MAX_BYTES);
        assert!(r.is_err());
    }

    fn good(session: &str, ts: u64) -> String {
        format!(
            "{{\"ts_unix\":{ts},\"session\":\"{session}\",\"dry_run\":false,\"method\":\"Trash\",\"path\":\"/x/f\",\"outcome\":\"removed\",\"detail\":null,\"new_location\":null,\"size\":1}}\n"
        )
    }

    #[test]
    fn garbage_invalid_utf8_and_half_written_last_line() {
        let (_t, dir) = tmp();
        let p = dir.join("l.jsonl");
        let mut data = Vec::new();
        data.extend(good("a", 5).as_bytes());
        data.extend(b"not json\n");
        data.extend(b"{\"ts_unix\":1}\n"); // missing fields
        data.extend(b"{\"ts_unix\":1,\"session\":\"\xff\xfe\",\"method\":\"Trash\",\"path\":\"/x\",\"outcome\":\"removed\"}\n");
        data.extend(b"\n   \n"); // blank lines are not damage
        data.extend(good("b", 9).as_bytes());
        data.extend(b"{\"ts_unix\":10,\"sess"); // in-progress write
        std::fs::write(&p, &data).unwrap();
        let r = read_history(&p, DEFAULT_MAX_BYTES).unwrap();
        assert_eq!(r.entries.len(), 2);
        assert_eq!(r.malformed, 3);
        assert_eq!(r.entries[0].session, "b");

        // The same partial line, but finished with a newline, is damage.
        data.push(b'\n');
        std::fs::write(&p, &data).unwrap();
        assert_eq!(read_history(&p, DEFAULT_MAX_BYTES).unwrap().malformed, 4);

        // A complete record without a trailing newline is still used.
        let mut data = good("a", 5).into_bytes();
        data.extend(good("c", 6).trim_end().as_bytes());
        std::fs::write(&p, &data).unwrap();
        let r = read_history(&p, DEFAULT_MAX_BYTES).unwrap();
        assert_eq!((r.entries.len(), r.malformed), (2, 0));
    }

    #[test]
    fn unknown_values_become_other() {
        let (_t, dir) = tmp();
        let p = dir.join("l.jsonl");
        let line = "{\"ts_unix\":1,\"session\":\"s\",\"dry_run\":false,\"method\":\"Teleport\",\"path\":\"/x\",\"outcome\":\"vanished\",\"size\":0}\n\
                    {\"ts_unix\":2,\"kind\":\"mystery\",\"outcome\":\"ok\"}\n";
        std::fs::write(&p, line).unwrap();
        let r = read_history(&p, DEFAULT_MAX_BYTES).unwrap();
        assert_eq!(r.malformed, 0);
        assert_eq!(r.entries[0].kind, HistoryKind::Other("mystery".into()));
        assert_eq!(r.entries[1].kind, HistoryKind::Other("Teleport".into()));
        assert_eq!(
            r.entries[1].outcome,
            HistoryOutcome::Other("vanished".into())
        );
    }

    #[test]
    fn large_file_reads_only_the_end_and_drops_partial_first_line() {
        let (_t, dir) = tmp();
        let p = dir.join("l.jsonl");
        let mut data = String::new();
        for i in 1..=100 {
            data.push_str(&good(&format!("s{i}"), i));
        }
        std::fs::write(&p, &data).unwrap();
        let line_len = good("s100", 100).len() as u64;
        // Window cuts the middle of a line: that partial line is dropped.
        let r = read_history(&p, line_len * 3 + 10).unwrap();
        assert!(r.truncated);
        assert_eq!(r.malformed, 0);
        assert_eq!(r.entries.len(), 3);
        assert_eq!(r.entries[0].session, "s100");
        // Window that begins exactly on a line start keeps that line.
        let r = read_history(&p, line_len * 3).unwrap();
        assert!(r.truncated);
        assert_eq!(r.entries.len(), 3);
        // Not truncated when the window covers the file.
        let r = read_history(&p, data.len() as u64).unwrap();
        assert!(!r.truncated && r.entries.len() == 100);
        // A window with no newline at all yields nothing and no panic.
        let r = read_history(&p, 5).unwrap();
        assert!(r.truncated && r.entries.is_empty());
    }

    #[test]
    fn tampered_lines_are_data_and_sanitised() {
        let (_t, dir) = tmp();
        let p = dir.join("l.jsonl");
        let line = "{\"ts_unix\":1,\"session\":\"s\\u0007\",\"dry_run\":false,\"method\":\"Trash\",\"path\":\"../../etc/passwd\",\"outcome\":\"skipped\",\"detail\":\"bad\\u001b[31m\\nred\\u202etxt\",\"new_location\":\"relative/x\",\"size\":1}\n\
                    {\"ts_unix\":2,\"kind\":\"quit_app\",\"app\":\"Ev\\nil\\u0000\",\"pid\":7,\"outcome\":\"Closed\"}\n";
        std::fs::write(&p, line).unwrap();
        let r = read_history(&p, DEFAULT_MAX_BYTES).unwrap();
        assert_eq!(r.malformed, 0);
        let t = &r.entries[1];
        assert_eq!(t.path.as_deref(), Some(Path::new("../../etc/passwd")));
        assert_eq!(t.detail.as_deref(), Some("bad[31mredtxt"));
        assert_eq!(t.session, "s");
        assert_eq!(t.new_location.as_deref(), Some(Path::new("relative/x")));
        assert_eq!(
            r.entries[0].kind,
            HistoryKind::QuitApp {
                app: "Evil".into(),
                pid: 7
            }
        );
        let long = sanitize_text(&"x".repeat(5000));
        assert_eq!(long.chars().count(), MAX_TEXT + 1);
    }

    #[test]
    fn ordering_newest_first_with_zero_last() {
        let (_t, dir) = tmp();
        let p = dir.join("l.jsonl");
        let data = format!(
            "{}{}{}{}",
            good("z", 0),
            good("a", 5),
            good("b", 9),
            good("c", 5)
        );
        std::fs::write(&p, data).unwrap();
        let r = read_history(&p, DEFAULT_MAX_BYTES).unwrap();
        let order: Vec<_> = r.entries.iter().map(|e| e.session.as_str()).collect();
        assert_eq!(order, ["b", "c", "a", "z"]);
        let s = summarize_sessions(&r.entries);
        assert_eq!(s.len(), 4);
    }

    #[test]
    fn reading_while_a_writer_appends_never_panics() {
        let (_t, dir) = tmp();
        let p = dir.join("l.jsonl");
        let log = std::sync::Arc::new(OperationLog::open(p.clone()).unwrap());
        let writer = {
            let log = log.clone();
            std::thread::spawn(move || {
                for i in 0..300 {
                    log.record(
                        "live",
                        false,
                        "Trash",
                        Path::new("/x/f"),
                        "removed",
                        Some("d"),
                        None,
                        i,
                    );
                }
            })
        };
        let mut last = 0;
        while !writer.is_finished() {
            let r = read_history(&p, DEFAULT_MAX_BYTES).unwrap();
            assert!(r.entries.len() >= last);
            last = r.entries.len();
        }
        writer.join().unwrap();
        assert_eq!(
            read_history(&p, DEFAULT_MAX_BYTES).unwrap().entries.len(),
            300
        );
    }

    #[test]
    fn reader_does_not_modify_the_file() {
        let (_t, dir) = tmp();
        let p = dir.join("l.jsonl");
        let mut f = File::create(&p).unwrap();
        f.write_all(b"garbage\n").unwrap();
        drop(f);
        read_history(&p, DEFAULT_MAX_BYTES).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"garbage\n");
    }

    #[cfg(unix)]
    #[test]
    fn quarantine_session_dir_accepts_and_rejects() {
        let root = Path::new("/data/Quarantine");
        let ok = Path::new("/data/Quarantine/1700-abc/files/Users/me/a.txt");
        assert_eq!(
            quarantine_session_dir(ok, root),
            Some(PathBuf::from("/data/Quarantine/1700-abc"))
        );
        assert_eq!(
            quarantine_session_dir(Path::new("/data/Quarantine/1700-abc"), root),
            Some(PathBuf::from("/data/Quarantine/1700-abc"))
        );
        for bad in [
            "/data/Quarantine",
            "/data/Quarantine/../secret/a",
            "/data/Quarantine/s/../../x",
            "/data/QuarantineX/s/a",
            "/elsewhere/s/a",
            "Quarantine/s/a",
            "relative",
            "",
        ] {
            assert_eq!(quarantine_session_dir(Path::new(bad), root), None, "{bad}");
        }
        assert_eq!(
            quarantine_session_dir(ok, Path::new("rel/Quarantine")),
            None
        );
        assert_eq!(
            quarantine_session_dir(ok, Path::new("/data/../data/Quarantine")),
            None
        );
    }
}
