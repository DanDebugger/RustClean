//! Groups detections that concern the same program and decides which group to
//! look at first. There is no score.
//!
//! # What is grouped
//!
//! Detections are joined when they share a startup item, a running process,
//! a program path (links resolved) or identical program contents. So a
//! startup item joins the running process of its program. Interpreters and
//! launchers (`sh`, `python`, `open`, ...) are never used to join: two items
//! that both run `/bin/sh` have nothing else in common.
//!
//! A group is an [`Incident`] only when it holds at least two *different*
//! rules of Review severity or higher. One rule, however many times it
//! matched, stays as it was, and a notice alone never makes a group (it is
//! listed in one that exists).
//!
//! # When an incident is raised to "Look first"
//!
//! Each rule gives at most one kind of clue:
//!
//! | Clue | Rules |
//! |---|---|
//! | New or changed | PER-010, PER-011 |
//! | Unusual or hidden place | PER-002, PER-003, PER-007, PROC-001, PROC-003, FILE-003 |
//! | Warning pattern in contents or command | PER-004, PER-005, FILE-001, FILE-002 |
//! | None (context only) | PER-001, PER-006, PROC-002, PROC-004 |
//!
//! PROC-002 (a hidden folder) is context because toolchains under `.cargo`,
//! `.nvm` and the like match it all the time. Running at the moment is
//! context too.
//!
//! | Kinds of clue in the incident | Priority |
//! |---|---|
//! | two or three different kinds | Look first |
//! | one kind, any number of rules or processes | Review |
//! | one kind plus context | Review |
//!
//! Ignored detections are left out before anything else, so they neither join
//! nor raise a group. No rule's own severity ever changes.
//!
//! Code signatures are not a clue: macOS cannot verify one without possibly
//! contacting Apple (see `docs/SYSTEM_DESIGN.md`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use crate::baseline::{Hash, StartupState};
use crate::model::{Detection, RuleMeta, Severity, Subject};
use crate::rules::{file, persistence as per, process as proc};
use crate::store::Allowlist;

/// One independent kind of clue. Two rules of the same kind say the same
/// thing, so they never raise a priority together.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Category {
    Novelty,
    Placement,
    Content,
}

impl Category {
    /// Completes "it ...".
    fn phrase(self) -> &'static str {
        match self {
            Category::Novelty => "is new or changed since the baseline",
            Category::Placement => "is in an unusual or hidden place",
            Category::Content => "has contents or a startup command that match a warning pattern",
        }
    }
}

/// The kind of clue a rule gives; `None` for context that never raises a
/// priority.
pub fn category(rule: &RuleMeta) -> Option<Category> {
    let is = |list: &[&RuleMeta]| list.iter().any(|r| r.id == rule.id);
    if is(&[&per::NEW_SINCE_BASELINE, &per::CHANGED_SINCE_BASELINE]) {
        Some(Category::Novelty)
    } else if is(&[
        &per::UNUSUAL_LOCATION,
        &per::HIDDEN_NAME,
        &per::LINK_TO_UNUSUAL_LOCATION,
        &proc::HIDDEN_EXECUTABLE,
        &proc::UNUSUAL_LOCATION,
        &file::HIDDEN_EXECUTABLE,
    ]) {
        Some(Category::Placement)
    } else if is(&[
        &per::INLINE_SCRIPT,
        &per::DOWNLOAD_AND_EXECUTE,
        &file::EICAR_TEST,
        &file::SCRIPT_REVIEW,
    ]) {
        Some(Category::Content)
    } else {
        None
    }
}

/// Two or more different signals about the same program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Incident<'a> {
    /// In the order they were given.
    pub detections: Vec<&'a Detection>,
    pub priority: Severity,
    /// Plain-language reason for the grouping and the priority.
    pub why: String,
}

/// Startup programs whose path goes through a link, mapped to the real file,
/// which is what a running process reports.
pub type Aliases = BTreeMap<PathBuf, PathBuf>;

/// Reads the file system, so call it on the worker thread. A program that
/// cannot be resolved is simply compared as written.
pub fn resolve_programs(startup: &[StartupState]) -> Aliases {
    startup
        .iter()
        .filter_map(|s| s.program.as_deref())
        .filter(|p| p.is_absolute())
        .filter_map(|p| {
            let real = rustclean_safety::platform::canonicalize(p).ok()?;
            (real != p).then(|| (p.to_path_buf(), real))
        })
        .collect()
}

/// Programs that run something else, so sharing one says nothing.
const LAUNCHERS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "csh",
    "tcsh",
    "fish",
    "python",
    "pythonw",
    "perl",
    "ruby",
    "node",
    "deno",
    "bun",
    "php",
    "java",
    "javaw",
    "osascript",
    "powershell",
    "pwsh",
    "cmd",
    "wscript",
    "cscript",
    "mshta",
    "rundll",
    "env",
    "open",
    "launchctl",
    "nohup",
    "nice",
    "sudo",
    "xargs",
    "caffeinate",
];

fn is_launcher(path: &Path) -> bool {
    let Some(name) = path.file_name() else {
        return false;
    };
    let name = name.to_string_lossy().to_ascii_lowercase();
    let name = name.strip_suffix(".exe").unwrap_or(&name);
    // "python3.12" and "rundll32" are still python and rundll.
    let name = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    LAUNCHERS.contains(&name)
}

/// Something two detections can have in common.
#[derive(Debug, PartialEq, Eq, Hash)]
enum Link<'a> {
    StartupItem(&'a Path),
    Process(u32, u64),
    File(&'a Path),
    Program(&'a Path),
    Contents(Hash),
}

fn links<'a>(
    d: &'a Detection,
    startup: &HashMap<&Path, &'a StartupState>,
    aliases: &'a Aliases,
) -> Vec<Link<'a>> {
    let real = |p: &'a Path| aliases.get(p).map_or(p, PathBuf::as_path);
    let (own, program, hash) = match &d.subject {
        Subject::StartupItem(definition) => {
            let state = startup.get(definition.as_path());
            (
                Link::StartupItem(definition),
                state.and_then(|s| s.program.as_deref()),
                state.and_then(|s| s.program_hash),
            )
        }
        Subject::Process { pid, start, exe } => (Link::Process(*pid, *start), exe.as_deref(), None),
        Subject::File(path) => (Link::File(path), Some(path.as_path()), d.content_hash),
    };
    let mut links = vec![own];
    // A bare name does not say which file would run.
    if let Some(program) = program.filter(|p| p.has_root()) {
        let program = real(program);
        if !is_launcher(program) {
            links.push(Link::Program(program));
            links.extend(hash.map(Link::Contents));
        }
    }
    links
}

fn root(parent: &mut [usize], mut i: usize) -> usize {
    while parent[i] != i {
        parent[i] = parent[parent[i]];
        i = parent[i];
    }
    i
}

/// The incidents among `detections`, highest priority first. Detections that
/// are in none of them stand on their own. Pure: no I/O.
pub fn correlate<'a>(
    detections: impl IntoIterator<Item = &'a Detection>,
    startup: &[StartupState],
    aliases: &Aliases,
    ignored: Option<&Allowlist>,
) -> Vec<Incident<'a>> {
    let detections: Vec<&'a Detection> = detections
        .into_iter()
        .filter(|d| !ignored.is_some_and(|list| list.contains(d)))
        .collect();
    let startup: HashMap<&Path, &StartupState> = startup
        .iter()
        .map(|s| (s.definition.as_path(), s))
        .collect();

    let mut parent: Vec<usize> = (0..detections.len()).collect();
    let mut seen = HashMap::new();
    for (i, d) in detections.iter().copied().enumerate() {
        for link in links(d, &startup, aliases) {
            let other = *seen.entry(link).or_insert(i);
            let (a, b) = (root(&mut parent, i), root(&mut parent, other));
            // The earlier one stays the root, which keeps the order stable.
            parent[a.max(b)] = a.min(b);
        }
    }
    let mut groups: BTreeMap<usize, Vec<&'a Detection>> = BTreeMap::new();
    for (i, d) in detections.iter().copied().enumerate() {
        groups.entry(root(&mut parent, i)).or_default().push(d);
    }

    let mut incidents: Vec<Incident<'a>> = groups.into_values().filter_map(incident).collect();
    // Stable, so equal priorities keep the order of their first signal.
    incidents.sort_by_key(|i| std::cmp::Reverse(i.priority));
    incidents
}

fn incident(detections: Vec<&Detection>) -> Option<Incident<'_>> {
    let rules: BTreeSet<&str> = detections.iter().map(|d| d.rule.id).collect();
    let worth_reviewing: BTreeSet<&str> = detections
        .iter()
        .filter(|d| d.rule.severity >= Severity::Review)
        .map(|d| d.rule.id)
        .collect();
    if worth_reviewing.len() < 2 {
        return None;
    }
    let clues: BTreeSet<Category> = detections.iter().filter_map(|d| category(d.rule)).collect();
    let highest = detections.iter().map(|d| d.rule.severity).max()?;
    let priority = if clues.len() >= 2 {
        Severity::LookFirst
    } else {
        highest
    };
    let phrases: Vec<&str> = clues.iter().map(|c| c.phrase()).collect();
    let reason = match phrases.as_slice() {
        [] => "None of them counts toward raising the priority.".to_string(),
        [only] => format!(
            "The priority is not raised, because they give only one kind of clue: it {only}."
        ),
        [first @ .., last] => format!(
            "Look at this first, because independent clues agree: it {} and {last}.",
            first.join(", it ")
        ),
    };
    let mut why = format!(
        "{} different signals are about the same program or startup item. {reason}",
        rules.len()
    );
    if detections
        .iter()
        .any(|d| matches!(d.subject, Subject::Process { .. }))
    {
        why.push_str(" It was running during the check, which alone is not a warning sign.");
    }
    Some(Incident {
        detections,
        priority,
        why,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules;
    use crate::store::IgnoreKey;

    const TOOL: &str = "/fixture/tool";

    fn detection(rule: &'static RuleMeta, subject: Subject) -> Detection {
        Detection {
            rule,
            subject,
            evidence: Vec::new(),
            content_hash: None,
        }
    }

    fn item(rule: &'static RuleMeta, name: &str) -> Detection {
        let mut d = detection(
            rule,
            Subject::StartupItem(Path::new("/fixture/agents").join(name)),
        );
        d.content_hash = Some([7; 32]);
        d
    }

    fn running(rule: &'static RuleMeta, pid: u32, exe: &str) -> Detection {
        detection(
            rule,
            Subject::Process {
                pid,
                start: 1,
                exe: Some(exe.into()),
            },
        )
    }

    fn state(name: &str, program: &str, hash: Option<u8>) -> StartupState {
        StartupState {
            definition: Path::new("/fixture/agents").join(name),
            program: Some(program.into()),
            definition_hash: Some([1; 32]),
            program_hash: hash.map(|h| [h; 32]),
        }
    }

    fn run<'a>(found: &'a [Detection], startup: &[StartupState]) -> Vec<Incident<'a>> {
        correlate(found, startup, &Aliases::new(), None)
    }

    fn ids(incident: &Incident) -> Vec<&'static str> {
        incident.detections.iter().map(|d| d.rule.id).collect()
    }

    #[test]
    fn every_rule_has_a_decided_category() {
        let context: Vec<&str> = rules::all()
            .into_iter()
            .filter(|r| category(r).is_none())
            .map(|r| r.id)
            .collect();
        // A new rule lands here until someone decides what kind of clue it is.
        assert_eq!(context, ["PER-001", "PER-006", "PROC-002", "PROC-004"]);
    }

    #[test]
    fn one_signal_is_not_an_incident() {
        for rule in rules::all() {
            let found = [item(rule, "a")];
            assert!(run(&found, &[state("a", TOOL, Some(1))]).is_empty());
        }
    }

    #[test]
    fn two_independent_clues_are_looked_at_first() {
        let startup = [state("a", TOOL, Some(1))];
        for (a, b) in [
            (&per::NEW_SINCE_BASELINE, &per::UNUSUAL_LOCATION),
            (&per::CHANGED_SINCE_BASELINE, &per::DOWNLOAD_AND_EXECUTE),
            (&per::HIDDEN_NAME, &per::INLINE_SCRIPT),
        ] {
            let found = [item(a, "a"), item(b, "a")];
            let incidents = run(&found, &startup);
            assert_eq!(incidents.len(), 1, "{} {}", a.id, b.id);
            assert_eq!(incidents[0].priority, Severity::LookFirst);
            assert!(incidents[0].why.contains("independent clues agree"));
        }
    }

    #[test]
    fn rules_of_the_same_kind_never_raise_the_priority() {
        // The same binary seen by the startup and the process location rules.
        let found = [
            item(&per::UNUSUAL_LOCATION, "a"),
            item(&per::HIDDEN_NAME, "a"),
            running(&proc::UNUSUAL_LOCATION, 1, TOOL),
            running(&proc::HIDDEN_EXECUTABLE, 1, TOOL),
        ];
        let incidents = run(&found, &[state("a", TOOL, Some(1))]);
        assert_eq!(incidents.len(), 1);
        assert_eq!(incidents[0].detections.len(), 4);
        assert_eq!(incidents[0].priority, Severity::Review);
        assert!(incidents[0].why.contains("only one kind of clue"));
        assert!(incidents[0].why.contains("running"));

        for (a, b) in [
            (&per::NEW_SINCE_BASELINE, &per::CHANGED_SINCE_BASELINE),
            (&per::INLINE_SCRIPT, &per::DOWNLOAD_AND_EXECUTE),
        ] {
            let found = [item(a, "a"), item(b, "a")];
            assert_eq!(run(&found, &[])[0].priority, Severity::Review);
        }
    }

    #[test]
    fn one_rule_on_many_processes_is_not_an_incident() {
        let found: Vec<Detection> = (0..20)
            .map(|pid| running(&proc::UNUSUAL_LOCATION, pid, TOOL))
            .collect();
        assert!(run(&found, &[]).is_empty());
    }

    #[test]
    fn context_does_not_raise_the_priority() {
        let startup = [state("a", TOOL, Some(1))];
        // A new startup item whose program is running from a toolchain folder.
        let found = [
            item(&per::NEW_SINCE_BASELINE, "a"),
            running(&proc::HIDDEN_PARENT, 1, TOOL),
        ];
        assert_eq!(run(&found, &startup)[0].priority, Severity::Review);
    }

    #[test]
    fn notices_alone_never_make_an_incident() {
        let startup = [state("a", TOOL, Some(1))];
        for found in [
            vec![
                item(&per::PROGRAM_MISSING, "a"),
                item(&per::UNREADABLE, "a"),
            ],
            vec![
                item(&per::PROGRAM_MISSING, "a"),
                item(&per::NEW_SINCE_BASELINE, "a"),
            ],
        ] {
            assert!(run(&found, &startup).is_empty());
        }
        // A notice about the same program is listed with an incident.
        let found = [
            item(&per::PROGRAM_MISSING, "a"),
            item(&per::NEW_SINCE_BASELINE, "a"),
            item(&per::UNUSUAL_LOCATION, "a"),
        ];
        assert_eq!(run(&found, &startup)[0].detections.len(), 3);
    }

    #[test]
    fn ignored_detections_neither_raise_nor_join() {
        let found = [
            item(&per::NEW_SINCE_BASELINE, "a"),
            item(&per::UNUSUAL_LOCATION, "a"),
            running(&proc::HIDDEN_PARENT, 1, TOOL),
        ];
        let startup = [state("a", TOOL, Some(1))];
        let mut ignored = Allowlist::default();
        ignored.add(IgnoreKey::of(&found[1]).unwrap(), 1);
        let incidents = correlate(&found, &startup, &Aliases::new(), Some(&ignored));
        assert_eq!(incidents[0].priority, Severity::Review);
        assert_eq!(ids(&incidents[0]), ["PER-010", "PROC-002"]);

        ignored.add(IgnoreKey::of(&found[0]).unwrap(), 1);
        assert!(correlate(&found, &startup, &Aliases::new(), Some(&ignored)).is_empty());
    }

    #[test]
    fn every_detection_is_in_at_most_one_incident() {
        let found = [
            item(&per::NEW_SINCE_BASELINE, "a"),
            item(&per::UNUSUAL_LOCATION, "b"),
            running(&proc::UNUSUAL_LOCATION, 1, TOOL),
            running(&proc::UNUSUAL_LOCATION, 2, "/fixture/other"),
            running(&proc::HIDDEN_PARENT, 2, "/fixture/other"),
        ];
        let startup = [state("a", TOOL, Some(1)), state("b", TOOL, Some(1))];
        let incidents = run(&found, &startup);
        // Two startup items and a process of one program; another program.
        assert_eq!(incidents.len(), 2);
        assert_eq!(ids(&incidents[0]), ["PER-010", "PER-002", "PROC-003"]);
        assert_eq!(incidents[0].priority, Severity::LookFirst);
        assert_eq!(ids(&incidents[1]), ["PROC-003", "PROC-002"]);
        let members: Vec<*const Detection> = incidents
            .iter()
            .flat_map(|i| i.detections.iter().map(|d| *d as *const _))
            .collect();
        assert_eq!(
            members
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len(),
            members.len()
        );
    }

    #[test]
    fn identical_contents_join_different_paths() {
        let mut copy = detection(
            &file::SCRIPT_REVIEW,
            Subject::File("/fixture/copy.command".into()),
        );
        copy.content_hash = Some([9; 32]);
        let found = [item(&per::NEW_SINCE_BASELINE, "a"), copy];
        let same = run(&found, &[state("a", TOOL, Some(9))]);
        assert_eq!(same[0].priority, Severity::LookFirst);
        assert!(run(&found, &[state("a", TOOL, Some(8))]).is_empty());
        assert!(run(&found, &[state("a", TOOL, None)]).is_empty());
    }

    #[test]
    fn a_shared_interpreter_does_not_join_unrelated_items() {
        for launcher in ["/bin/sh", "/usr/bin/python3.12", "/usr/bin/open"] {
            let found = [
                item(&per::NEW_SINCE_BASELINE, "a"),
                item(&per::INLINE_SCRIPT, "b"),
                running(&proc::UNUSUAL_LOCATION, 1, launcher),
            ];
            let startup = [state("a", launcher, Some(1)), state("b", launcher, Some(1))];
            assert!(run(&found, &startup).is_empty(), "{launcher}");
        }
        // One item's own signals still group.
        let found = [
            item(&per::NEW_SINCE_BASELINE, "a"),
            item(&per::INLINE_SCRIPT, "a"),
        ];
        let incidents = run(&found, &[state("a", "/bin/sh", Some(1))]);
        assert_eq!(incidents[0].priority, Severity::LookFirst);
        assert!(!is_launcher(Path::new("/fixture/shutdown-helper")));
    }

    #[test]
    fn bare_program_names_and_unknown_paths_do_not_join() {
        let found = [
            item(&per::NEW_SINCE_BASELINE, "a"),
            item(&per::HIDDEN_NAME, "b"),
        ];
        let startup = [state("a", "tool", None), state("b", "tool", None)];
        assert!(run(&found, &startup).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn a_linked_program_joins_the_process_of_the_real_file() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = rustclean_safety::platform::canonicalize(tmp.path()).unwrap();
        let real = dir.join("tool-1.0");
        std::fs::write(&real, b"x").unwrap();
        let link = dir.join("tool");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let startup = [
            state("a", link.to_str().unwrap(), None),
            state("b", real.to_str().unwrap(), None),
            state("c", "/fixture/missing", None),
        ];
        let aliases = resolve_programs(&startup);
        assert_eq!(aliases, Aliases::from([(link, real.clone())]));

        let found = [
            item(&per::NEW_SINCE_BASELINE, "a"),
            running(&proc::UNUSUAL_LOCATION, 1, real.to_str().unwrap()),
        ];
        let incidents = correlate(&found, &startup, &aliases, None);
        assert_eq!(incidents[0].priority, Severity::LookFirst);
    }

    #[test]
    fn highest_priority_comes_first() {
        let found = [
            running(&proc::UNUSUAL_LOCATION, 1, "/fixture/other"),
            running(&proc::HIDDEN_PARENT, 1, "/fixture/other"),
            item(&per::NEW_SINCE_BASELINE, "a"),
            item(&per::UNUSUAL_LOCATION, "a"),
        ];
        let priorities: Vec<Severity> = run(&found, &[]).iter().map(|i| i.priority).collect();
        assert_eq!(priorities, [Severity::LookFirst, Severity::Review]);
    }
}
