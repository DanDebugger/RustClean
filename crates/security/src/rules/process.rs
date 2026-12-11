//! Rules for running processes (PROC-*).

use std::path::Path;

use super::unusual_location;
use crate::model::{Evidence, EvidenceKind, RuleMeta, Severity};

/// What the collector knows about one running process.
#[derive(Debug, Clone, Copy)]
pub struct ProcessFacts<'a> {
    pub pid: u32,
    pub start: u64,
    /// Absolute executable path, if the system exposes it.
    pub exe: Option<&'a Path>,
    /// The executable has a hidden name or file attribute.
    pub exe_hidden: bool,
    /// It is inside a hidden folder of the home folder that is not a normal
    /// application location.
    pub in_hidden_folder: bool,
    pub temp_dir: &'a Path,
}

pub static HIDDEN_EXECUTABLE: RuleMeta = RuleMeta {
    id: "PROC-001",
    title: "Executable is hidden",
    severity: Severity::Review,
    explanation: "The running file has a hidden name or file attribute.",
    benign_causes: "Developer tools and app helpers that use hidden names.",
};

pub static HIDDEN_PARENT: RuleMeta = RuleMeta {
    id: "PROC-002",
    title: "Executable is in a hidden folder",
    severity: Severity::Review,
    explanation: "The running file is inside a hidden folder in your home folder.",
    benign_causes: "Toolchains and package managers, such as those under .cargo or .nvm.",
};

pub static UNUSUAL_LOCATION: RuleMeta = RuleMeta {
    id: "PROC-003",
    title: "Runs from a temporary, download or shared folder",
    severity: Severity::Review,
    explanation: "Installed programs rarely run from these folders.",
    benign_causes: "Installers, updaters, build tools and apps the system runs from a temporary copy.",
};

pub static PATH_UNAVAILABLE: RuleMeta = RuleMeta {
    id: "PROC-004",
    title: "Executable path unavailable",
    severity: Severity::Info,
    explanation: "The system did not say which file this process runs.",
    benign_causes: "Protected system processes and processes of other users.",
};

type Check = fn(&ProcessFacts<'_>) -> Option<Evidence>;

pub(crate) static RULES: &[(&RuleMeta, Check)] = &[
    (&PATH_UNAVAILABLE, path_unavailable),
    (&HIDDEN_EXECUTABLE, hidden_executable),
    (&HIDDEN_PARENT, hidden_parent),
    (&UNUSUAL_LOCATION, unusual),
];

fn program(exe: &Path) -> (EvidenceKind, String) {
    (EvidenceKind::Program, exe.display().to_string())
}

fn path_unavailable(f: &ProcessFacts<'_>) -> Option<Evidence> {
    f.exe.is_none().then(Vec::new)
}

fn hidden_executable(f: &ProcessFacts<'_>) -> Option<Evidence> {
    let exe = f.exe.filter(|_| f.exe_hidden)?;
    Some(vec![program(exe)])
}

fn hidden_parent(f: &ProcessFacts<'_>) -> Option<Evidence> {
    let exe = f.exe.filter(|_| f.in_hidden_folder)?;
    Some(vec![program(exe)])
}

fn unusual(f: &ProcessFacts<'_>) -> Option<Evidence> {
    let exe = f.exe?;
    let what = unusual_location(exe, f.temp_dir)?;
    Some(vec![
        (EvidenceKind::Location, what.to_string()),
        program(exe),
    ])
}
