//! Read-only security checks.
//!
//! The first check is a **persistence audit**: everything that starts
//! automatically (macOS LaunchAgents/LaunchDaemons, Linux XDG autostart and
//! systemd user units, the Windows Startup folder). Malware almost always
//! needs persistence, so this is where suspicious software shows up first.
//!
//! The audit reports *signals to review*, never verdicts: a signal such as
//! "runs an inline shell command" is common in malware but also in
//! legitimate tools. Nothing here modifies the system.
//!
//! The second check reports the system's existing protections. Separately,
//! `local_scan` performs RustClean's own bounded, read-only file inspection.
//! Its embedded rules are intentionally limited and do not provide real-time
//! protection or a current malware database.
//!
//! Signals are defined once, in `rules`: the checks gather facts, `engine`
//! runs the rules over them and each result is a `model::Detection`.
//! `correlate` groups the detections that concern the same program.
//!
//! The checks write nothing. The only files this crate writes are RustClean's
//! own state in `store`: the startup baseline, the ignore list and a short
//! timeline.

pub mod antivirus;
pub mod baseline;
pub mod correlate;
pub mod engine;
pub mod local_scan;
pub mod model;
pub mod persistence;
pub mod process_audit;
pub mod rules;
pub mod store;

pub use baseline::{Baseline, Change, StartupState};
pub use correlate::{Aliases, Category, Incident, correlate, resolve_programs};
pub use model::{Detection, Evidence, EvidenceKind, RuleMeta, Severity, Subject};
pub use store::{
    Allowlist, Damage, Event, EventKind, IgnoreKey, Ignored, Loaded, StateFile, Store, Timeline,
};

pub use local_scan::{LocalFinding, LocalScanReport, Signal, scan_selected};
pub use process_audit::{
    ProcessChange, ProcessEvent, ProcessFinding, ProcessReport, ProcessWatch, RunningProcess,
    scan_processes, scan_processes_detailed,
};

pub use antivirus::{
    ProtectionCheck, ProtectionReport, ProtectionStatus, scan_protection,
    scan_protection_with_progress,
};

pub use persistence::{
    Finding, PersistenceItem, PersistenceReport, Risk, Source, StartupScan, analyse_command,
    scan_persistence, scan_persistence_detailed, scan_startup,
};
