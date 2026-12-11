//! Rules for the on-demand file check (FILE-*).

use std::path::Path;

use crate::model::{Evidence, EvidenceKind, RuleMeta, Severity};

// The harmless 68-byte EICAR compatibility test, never a malware verdict.
pub(crate) const EICAR: &[u8] =
    br"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

/// What the collector knows about one file it has read.
#[derive(Debug, Clone, Copy)]
pub struct FileFacts<'a> {
    pub path: &'a Path,
    pub bytes: &'a [u8],
    /// Hidden name or file attribute.
    pub hidden: bool,
}

pub static EICAR_TEST: RuleMeta = RuleMeta {
    id: "FILE-001",
    title: "EICAR test file",
    severity: Severity::Review,
    explanation: "Harmless antivirus test file. This checks that RustClean's local reader recognized the standard test pattern.",
    benign_causes: "Someone testing an antivirus product.",
};

pub static SCRIPT_REVIEW: RuleMeta = RuleMeta {
    id: "FILE-002",
    title: "Script needs review",
    severity: Severity::Review,
    explanation: "Contains a command pattern that downloads and runs code or uses encoded PowerShell. Legitimate scripts can do this too.",
    benign_causes: "Official install scripts and administration scripts.",
};

pub static HIDDEN_EXECUTABLE: RuleMeta = RuleMeta {
    id: "FILE-003",
    title: "Hidden executable needs review",
    severity: Severity::Review,
    explanation: "This executable or script is marked hidden. Hidden files can be legitimate; inspect its origin and startup behavior.",
    benign_causes: "Tool configuration scripts and hooks that use hidden names.",
};

type Check = fn(&FileFacts<'_>) -> Option<Evidence>;

/// Strongest first: the file check reports only the first match.
pub(crate) static RULES: &[(&RuleMeta, Check)] = &[
    (&EICAR_TEST, eicar),
    (&SCRIPT_REVIEW, script),
    (&HIDDEN_EXECUTABLE, hidden_executable),
];

fn extension_in(path: &Path, list: &[&str]) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| list.contains(&e.to_ascii_lowercase().as_str()))
}

/// Whether the hidden rule applies to this kind of file at all.
pub(crate) fn is_executable_kind(path: &Path) -> bool {
    extension_in(
        path,
        &["exe", "com", "scr", "bat", "cmd", "ps1", "sh", "command"],
    )
}

fn eicar(f: &FileFacts<'_>) -> Option<Evidence> {
    (f.bytes == EICAR).then(|| vec![(EvidenceKind::Pattern, "EICAR test bytes".into())])
}

fn script(f: &FileFacts<'_>) -> Option<Evidence> {
    if !extension_in(f.path, &["sh", "command", "ps1", "bat", "cmd", "js", "vbs"]) {
        return None;
    }
    let text = String::from_utf8_lossy(f.bytes).to_ascii_lowercase();
    let downloaded_shell = (text.contains("curl ") || text.contains("wget "))
        && ["| sh", "| bash", "| zsh"]
            .iter()
            .any(|pattern| text.contains(pattern));
    let encoded_powershell = text.contains("powershell")
        && (text.contains("-encodedcommand") || text.contains(" -enc "));
    let pattern = if downloaded_shell {
        "download piped into a shell"
    } else if encoded_powershell {
        "encoded PowerShell"
    } else {
        return None;
    };
    Some(vec![(EvidenceKind::Pattern, pattern.into())])
}

fn hidden_executable(f: &FileFacts<'_>) -> Option<Evidence> {
    (f.hidden && is_executable_kind(f.path))
        .then(|| vec![(EvidenceKind::Pattern, "hidden executable or script".into())])
}
