//! What a detection rule is and what it reports. A detection is a signal to
//! review, never a verdict.

use std::path::PathBuf;

/// Fixed description of a rule. IDs are stable: never reuse or renumber one.
#[derive(Debug, PartialEq, Eq)]
pub struct RuleMeta {
    pub id: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub explanation: &'static str,
    /// Legitimate reasons the rule can fire.
    pub benign_causes: &'static str,
}

/// How much attention a detection deserves, lowest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Context, such as a leftover or something that could not be read.
    Info,
    /// A pattern worth reviewing.
    Review,
    /// To be looked at before anything else. No single rule uses this; only
    /// a `correlate::Incident` with independent clues is raised to it.
    LookFirst,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "Info",
            Severity::Review => "Review",
            Severity::LookFirst => "Look first",
        }
    }
}

/// What a detection is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Subject {
    /// The definition of a startup item (a file, or a registry value).
    StartupItem(PathBuf),
    /// A running process, identified by PID plus start time.
    Process {
        pid: u32,
        start: u64,
        exe: Option<PathBuf>,
    },
    File(PathBuf),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceKind {
    /// The program or executable concerned.
    Program,
    /// The kind of folder, for example "a temporary folder".
    Location,
    /// A hidden file or entry name.
    HiddenName,
    Interpreter,
    /// Which built-in pattern matched. Never the matched text itself.
    Pattern,
    ReadError,
    /// Where a linked definition points. The target is never opened.
    LinkTarget,
    /// Which part differs from the baseline.
    Changed,
}

/// Untrusted text: sanitise before showing it. Command arguments are never
/// put in evidence because they can contain secrets.
pub type Evidence = Vec<(EvidenceKind, String)>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detection {
    pub rule: &'static RuleMeta,
    pub subject: Subject,
    pub evidence: Evidence,
    /// BLAKE3 of what the detection is about: a file's contents, or a startup
    /// definition combined with the program it launches. `None` when any part
    /// could not be read, and for processes.
    pub content_hash: Option<[u8; 32]>,
}

impl Detection {
    /// The first evidence of this kind.
    pub fn evidence_of(&self, kind: EvidenceKind) -> Option<&str> {
        self.evidence
            .iter()
            .find(|(k, _)| *k == kind)
            .map(|(_, v)| v.as_str())
    }
}
