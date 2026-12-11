//! Fingerprints of startup items and what the user last accepted.
//!
//! The baseline never hides anything: comparing with it only *adds* the
//! PER-010 and PER-011 detections. It changes only when the user marks an
//! item as reviewed or resets it (the first check records it); a later check
//! never absorbs a change on its own.
//!
//! A fingerprint that could not be taken is *unknown*. Unknown is never
//! treated as unchanged, and never reported as changed either.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::engine;
use crate::local_scan::{is_link_like, open_no_follow};
use crate::model::Detection;
use crate::persistence::{Finding, PersistenceReport, sort_items};
use crate::rules::persistence::{BaselineFacts, CHANGED_SINCE_BASELINE, NEW_SINCE_BASELINE};
use crate::store::path_key;

/// A BLAKE3 hash.
pub type Hash = [u8; 32];

/// Programs larger than this are not hashed.
pub const MAX_PROGRAM_BYTES: u64 = 256 * 1024 * 1024;

/// BLAKE3 of a regular file of at most `max` bytes. `None` (unknown) for a
/// link, a special file, anything larger and anything unreadable. Never
/// follows a final link and never blocks on a FIFO.
pub(crate) fn hash_file(path: &Path, max: u64) -> Option<Hash> {
    let usable = |meta: &fs::Metadata| !is_link_like(meta) && meta.is_file() && meta.len() <= max;
    if !usable(&fs::symlink_metadata(path).ok()?) {
        return None;
    }
    let file = open_no_follow(path).ok()?;
    // Check again on the handle: the path may have been replaced.
    if !usable(&file.metadata().ok()?) {
        return None;
    }
    let mut reader = file.take(max + 1);
    let mut hasher = blake3::Hasher::new();
    let mut buffer = vec![0; 64 * 1024];
    let mut total = 0_u64;
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => {
                total += n as u64;
                hasher.update(&buffer[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
    // The file can grow between the check and the read.
    (total <= max).then(|| *hasher.finalize().as_bytes())
}

/// The fingerprints of one startup item, as of one check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupState {
    pub definition: PathBuf,
    pub program: Option<PathBuf>,
    pub definition_hash: Option<Hash>,
    /// `None` also when the program is not a full path, so it cannot be told
    /// which file would run.
    pub program_hash: Option<Hash>,
}

impl StartupState {
    /// One hash over the definition and the program; unknown if either is.
    pub fn combined(&self) -> Option<Hash> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"rustclean-startup-v1");
        hasher.update(&self.definition_hash?);
        hasher.update(&self.program_hash?);
        Some(*hasher.finalize().as_bytes())
    }
}

/// Hashes the program of every listed item. Several items often share one, so
/// each is read once.
pub(crate) fn fingerprint(
    report: &PersistenceReport,
    definitions: &HashMap<PathBuf, Hash>,
) -> Vec<StartupState> {
    let mut programs: HashMap<&Path, Option<Hash>> = HashMap::new();
    report
        .items
        .iter()
        .map(|item| StartupState {
            definition: item.definition.clone(),
            program: item.program.clone(),
            definition_hash: definitions.get(&item.definition).copied(),
            program_hash: item
                .program
                .as_deref()
                .filter(|p| p.is_absolute())
                .and_then(|p| {
                    *programs
                        .entry(p)
                        .or_insert_with(|| hash_file(p, MAX_PROGRAM_BYTES))
                }),
        })
        .collect()
}

/// How a startup item compares with the baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// Not in the baseline.
    New,
    /// At least one part that could be compared differs.
    Changed {
        definition: bool,
        program: bool,
    },
    Unchanged,
    /// Nothing is known to differ, but not everything could be compared.
    NotCompared,
}

/// What the baseline remembers about one item.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Marks {
    pub definition: Option<Hash>,
    pub program: Option<Hash>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Baseline {
    pub created: u64,
    pub updated: u64,
    /// Keyed by [`path_key`] of the definition.
    pub items: BTreeMap<String, Marks>,
    /// Startup locations that could not be listed when this was recorded, so
    /// an item found there later cannot be called new.
    pub unread: BTreeSet<String>,
}

fn under(path: &str, locations: &BTreeSet<String>) -> bool {
    locations.iter().any(|l| Path::new(path).starts_with(l))
}

/// The marks to keep when the user accepts `state`. A part that is unknown
/// now keeps what was accepted before, so it is still compared once it can
/// be read again.
fn accepted(old: Option<&Marks>, state: &StartupState) -> Marks {
    let old = old.copied().unwrap_or_default();
    let definition = state.definition_hash.or(old.definition);
    Marks {
        definition,
        program: state
            .program_hash
            // An old program hash says nothing about a new definition.
            .or(old.program.filter(|_| definition == old.definition)),
    }
}

impl Baseline {
    /// A fresh baseline of everything in this check.
    pub fn record(states: &[StartupState], unreadable: &[PathBuf], now: u64) -> Self {
        Self::default().reset(states, unreadable, now)
    }

    /// Accepts everything in this check. Items that are gone are forgotten,
    /// except under locations that could not be listed this time.
    pub fn reset(&self, states: &[StartupState], unreadable: &[PathBuf], now: u64) -> Self {
        let unread: BTreeSet<String> = unreadable.iter().map(|p| path_key(p)).collect();
        let mut items: BTreeMap<String, Marks> = self
            .items
            .iter()
            .filter(|(path, _)| under(path, &unread))
            .map(|(path, marks)| (path.clone(), *marks))
            .collect();
        for state in states {
            let key = path_key(&state.definition);
            let marks = accepted(self.items.get(&key), state);
            items.insert(key, marks);
        }
        Self {
            created: now,
            updated: now,
            items,
            unread,
        }
    }

    pub fn compare(&self, state: &StartupState) -> Change {
        let key = path_key(&state.definition);
        let Some(old) = self.items.get(&key) else {
            return if under(&key, &self.unread) {
                Change::NotCompared
            } else {
                Change::New
            };
        };
        // `Some(true)`: both known and different.
        let differs = |a: Option<Hash>, b: Option<Hash>| Some(a? != b?);
        let definition = differs(old.definition, state.definition_hash);
        let program = differs(old.program, state.program_hash);
        if definition == Some(true) || program == Some(true) {
            Change::Changed {
                definition: definition == Some(true),
                program: program == Some(true),
            }
        } else if definition.is_some() && program.is_some() {
            Change::Unchanged
        } else {
            Change::NotCompared
        }
    }

    /// Whether marking this item as reviewed would record anything.
    pub fn can_review(&self, state: &StartupState) -> bool {
        let old = self.items.get(&path_key(&state.definition));
        old != Some(&accepted(old, state))
    }

    /// Accepts one item as it was in this check.
    pub fn review(&mut self, state: &StartupState, now: u64) {
        let key = path_key(&state.definition);
        let marks = accepted(self.items.get(&key), state);
        self.items.insert(key, marks);
        self.updated = now;
    }
}

/// Replaces any earlier PER-010/PER-011 results with the ones `baseline`
/// gives (none without a baseline) and returns how each item compares. Every
/// other detection is left exactly as it was.
pub fn apply(
    baseline: Option<&Baseline>,
    states: &[StartupState],
    report: &mut PersistenceReport,
    detections: &mut Vec<Detection>,
) -> BTreeMap<PathBuf, Change> {
    let ours = [NEW_SINCE_BASELINE.id, CHANGED_SINCE_BASELINE.id];
    detections.retain(|d| !ours.contains(&d.rule.id));
    for item in &mut report.items {
        item.findings.retain(|f| !ours.contains(&f.rule().id));
    }
    let mut changes = BTreeMap::new();
    if let Some(baseline) = baseline {
        for state in states {
            let change = baseline.compare(state);
            changes.insert(state.definition.clone(), change);
            let mut found = engine::baseline(&BaselineFacts {
                definition: &state.definition,
                program: state.program.as_deref(),
                change,
            });
            for d in &mut found {
                d.content_hash = state.combined();
            }
            if let Some(item) = report
                .items
                .iter_mut()
                .find(|i| i.definition == state.definition)
            {
                item.findings
                    .extend(found.iter().filter_map(Finding::from_detection));
            }
            detections.extend(found);
        }
    }
    sort_items(&mut report.items);
    changes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Subject;
    use crate::persistence::{PersistenceItem, Source};

    fn state(name: &str, definition: Option<u8>, program: Option<u8>) -> StartupState {
        StartupState {
            definition: PathBuf::from("/fixture/agents").join(name),
            program: Some(PathBuf::from("/fixture/bin/tool")),
            definition_hash: definition.map(|b| [b; 32]),
            program_hash: program.map(|b| [b; 32]),
        }
    }

    fn report(states: &[StartupState]) -> PersistenceReport {
        PersistenceReport {
            items: states
                .iter()
                .map(|s| PersistenceItem {
                    source: Source::UserLaunchAgent,
                    label: "x".into(),
                    definition: s.definition.clone(),
                    program: s.program.clone(),
                    arguments: Vec::new(),
                    runs_at_load: true,
                    disabled: false,
                    findings: Vec::new(),
                })
                .collect(),
            unreadable_locations: Vec::new(),
        }
    }

    fn run(baseline: &Baseline, states: &[StartupState]) -> Vec<(&'static str, PathBuf)> {
        let mut detections = Vec::new();
        apply(Some(baseline), states, &mut report(states), &mut detections);
        detections
            .iter()
            .map(|d| match &d.subject {
                Subject::StartupItem(p) => (d.rule.id, p.clone()),
                other => panic!("{other:?}"),
            })
            .collect()
    }

    #[test]
    fn the_first_recording_reports_nothing_as_new() {
        let states = [state("a", Some(1), Some(2)), state("b", None, None)];
        let baseline = Baseline::record(&states, &[], 10);
        assert!(run(&baseline, &states).is_empty());
    }

    #[test]
    fn new_and_changed_items_are_detected() {
        let before = [state("a", Some(1), Some(2)), state("b", Some(3), Some(4))];
        let baseline = Baseline::record(&before, &[], 10);
        let after = [
            state("a", Some(9), Some(2)),
            state("b", Some(3), Some(9)),
            state("c", Some(5), Some(6)),
        ];
        let found = run(&baseline, &after);
        assert_eq!(
            found,
            [
                ("PER-011", after[0].definition.clone()),
                ("PER-011", after[1].definition.clone()),
                ("PER-010", after[2].definition.clone()),
            ]
        );
        assert_eq!(
            baseline.compare(&after[0]),
            Change::Changed {
                definition: true,
                program: false
            }
        );
        assert_eq!(
            baseline.compare(&after[1]),
            Change::Changed {
                definition: false,
                program: true
            }
        );
    }

    #[test]
    fn unknown_is_neither_unchanged_nor_changed() {
        let baseline = Baseline::record(&[state("a", Some(1), Some(2))], &[], 10);
        for unread in [
            state("a", None, Some(2)),
            state("a", Some(1), None),
            state("a", None, None),
        ] {
            assert_eq!(baseline.compare(&unread), Change::NotCompared);
            assert!(run(&baseline, &[unread]).is_empty());
        }
        // A part that can be compared and differs still counts.
        assert!(matches!(
            baseline.compare(&state("a", Some(7), None)),
            Change::Changed { .. }
        ));
        // Unknown when recorded: still not "unchanged".
        let baseline = Baseline::record(&[state("a", Some(1), None)], &[], 10);
        assert_eq!(
            baseline.compare(&state("a", Some(1), None)),
            Change::NotCompared
        );
    }

    #[test]
    fn an_unreadable_location_is_not_removal_or_novelty() {
        let a = state("a", Some(1), Some(2));
        let location = PathBuf::from("/fixture/agents");
        // Unreadable now: no detection, and a reset keeps what was known.
        let baseline = Baseline::record(std::slice::from_ref(&a), &[], 10);
        assert!(run(&baseline, &[]).is_empty());
        let reset = baseline.reset(&[], std::slice::from_ref(&location), 20);
        assert_eq!(reset.compare(&a), Change::Unchanged);
        // Readable again after being unreadable at recording: not "new".
        let blind = Baseline::record(&[], std::slice::from_ref(&location), 10);
        assert_eq!(blind.compare(&a), Change::NotCompared);
        assert!(blind.can_review(&a));
        // A reset while everything is readable forgets what is gone.
        assert!(baseline.reset(&[], &[], 20).items.is_empty());
    }

    #[test]
    fn reviewing_one_item_leaves_the_others_flagged() {
        let before = [state("a", Some(1), Some(2))];
        let mut baseline = Baseline::record(&before, &[], 10);
        let after = [state("a", Some(8), Some(2)), state("c", Some(5), Some(6))];
        assert!(baseline.can_review(&after[0]));
        baseline.review(&after[0], 20);
        assert_eq!(baseline.updated, 20);
        assert_eq!(baseline.compare(&after[0]), Change::Unchanged);
        assert!(!baseline.can_review(&after[0]));
        assert_eq!(baseline.compare(&after[1]), Change::New);
        let reset = baseline.reset(&after, &[], 30);
        assert!(run(&reset, &after).is_empty());
    }

    #[test]
    fn reviewing_an_unreadable_item_keeps_the_accepted_hash() {
        let mut baseline = Baseline::record(&[state("a", Some(1), Some(2))], &[], 10);
        baseline.review(&state("a", Some(1), None), 20);
        assert!(matches!(
            baseline.compare(&state("a", Some(1), Some(3))),
            Change::Changed { program: true, .. }
        ));
        // With a different definition the old program hash is dropped.
        baseline.review(&state("a", Some(4), None), 30);
        assert_eq!(
            baseline.compare(&state("a", Some(4), Some(3))),
            Change::NotCompared
        );
    }

    #[test]
    fn applying_twice_does_not_duplicate_and_keeps_other_detections() {
        let states = [state("c", Some(5), Some(6))];
        let baseline = Baseline::record(&[], &[], 10);
        let mut listed = report(&states);
        let other = engine::startup(&crate::rules::persistence::StartupFacts {
            definition: &states[0].definition,
            entry_name: ".c",
            program: None,
            program_missing: false,
            arguments: &[],
            read_error: None,
            link_target: None,
            temp_dir: Path::new("/custom/scratch"),
        });
        let mut detections = other.clone();
        for _ in 0..2 {
            apply(Some(&baseline), &states, &mut listed, &mut detections);
        }
        assert_eq!(detections.len(), 2);
        assert_eq!(detections[0], other[0]);
        assert_eq!(detections[1].content_hash, states[0].combined());
        assert_eq!(listed.items[0].findings, [Finding::NewSinceBaseline]);
        // Without a baseline the comparison results go away; the rest stays.
        apply(None, &states, &mut listed, &mut detections);
        assert_eq!(detections, other);
        assert!(listed.items[0].findings.is_empty());
    }

    #[test]
    fn hashing_is_bounded_and_refuses_what_it_should_not_read() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = rustclean_safety::platform::canonicalize(tmp.path()).unwrap();
        let file = dir.join("tool");
        fs::write(&file, b"program").unwrap();
        assert_eq!(
            hash_file(&file, 7),
            Some(*blake3::hash(b"program").as_bytes())
        );
        assert_eq!(hash_file(&file, 6), None, "too large");
        assert_eq!(hash_file(&dir, 100), None, "a folder");
        assert_eq!(hash_file(&dir.join("gone"), 100), None, "missing");
    }

    #[cfg(unix)]
    #[test]
    fn links_and_fifos_are_unknown() {
        use std::os::unix::ffi::OsStrExt;
        let tmp = tempfile::tempdir().unwrap();
        let dir = rustclean_safety::platform::canonicalize(tmp.path()).unwrap();
        fs::write(dir.join("tool"), b"program").unwrap();
        std::os::unix::fs::symlink(dir.join("tool"), dir.join("link")).unwrap();
        assert_eq!(hash_file(&dir.join("link"), 100), None);
        let pipe = dir.join("pipe");
        let c_path = std::ffi::CString::new(pipe.as_os_str().as_bytes()).unwrap();
        // SAFETY: `c_path` is a valid NUL-terminated string.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || tx.send(hash_file(&pipe, 100)).unwrap());
        assert_eq!(
            rx.recv_timeout(std::time::Duration::from_secs(5))
                .expect("hashing a FIFO blocked"),
            None
        );
    }

    #[test]
    fn combined_hash_needs_both_parts_and_follows_both() {
        let base = state("a", Some(1), Some(2)).combined().unwrap();
        assert_ne!(state("a", Some(9), Some(2)).combined(), Some(base));
        assert_ne!(state("a", Some(1), Some(9)).combined(), Some(base));
        assert_ne!(state("a", Some(2), Some(1)).combined(), Some(base));
        assert_eq!(state("a", None, Some(2)).combined(), None);
        assert_eq!(state("a", Some(1), None).combined(), None);
    }
}
