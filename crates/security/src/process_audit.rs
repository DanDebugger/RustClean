//! Read-only inventory of running executables and visibility signals.
//! A hidden name or file attribute is a review signal, never a malware verdict.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime};

use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

use crate::engine;
use crate::model::{Detection, RuleMeta, Severity};
use crate::rules::process::{self as rule, ProcessFacts};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessFinding {
    HiddenExecutable,
    HiddenParent,
    UnusualLocation,
    PathUnavailable,
}

impl ProcessFinding {
    pub fn rule(self) -> &'static RuleMeta {
        match self {
            Self::HiddenExecutable => &rule::HIDDEN_EXECUTABLE,
            Self::HiddenParent => &rule::HIDDEN_PARENT,
            Self::UnusualLocation => &rule::UNUSUAL_LOCATION,
            Self::PathUnavailable => &rule::PATH_UNAVAILABLE,
        }
    }

    pub fn label(self) -> &'static str {
        self.rule().title
    }

    fn from_detection(d: &Detection) -> Option<Self> {
        [
            Self::HiddenExecutable,
            Self::HiddenParent,
            Self::UnusualLocation,
            Self::PathUnavailable,
        ]
        .into_iter()
        .find(|f| f.rule().id == d.rule.id)
    }
}

#[derive(Debug, Clone)]
pub struct RunningProcess {
    pub pid: u32,
    pub parent_pid: Option<u32>,
    pub start_time: u64,
    pub name: String,
    pub executable: Option<PathBuf>,
    pub findings: Vec<ProcessFinding>,
}

impl RunningProcess {
    pub fn needs_review(&self) -> bool {
        self.findings
            .iter()
            .any(|f| f.rule().severity >= Severity::Review)
    }
}

#[derive(Debug, Clone, Default)]
pub struct ProcessReport {
    pub processes: Vec<RunningProcess>,
    pub unavailable_paths: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessChange {
    Started,
    Exited,
}

#[derive(Debug, Clone)]
pub struct ProcessEvent {
    pub at: SystemTime,
    pub change: ProcessChange,
    pub process: RunningProcess,
}

/// Optional in-app polling. Events are best-effort and are lost on exit.
pub struct ProcessWatch {
    events: Arc<Mutex<VecDeque<ProcessEvent>>>,
    last_sample: Arc<Mutex<Option<SystemTime>>>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl ProcessWatch {
    pub fn start(home: PathBuf, repaint: impl Fn() + Send + 'static) -> Result<Self, String> {
        let events = Arc::new(Mutex::new(VecDeque::with_capacity(200)));
        let last_sample = Arc::new(Mutex::new(None));
        let stop = Arc::new(AtomicBool::new(false));
        let shared_events = Arc::clone(&events);
        let shared_last = Arc::clone(&last_sample);
        let shared_stop = Arc::clone(&stop);
        let worker = thread::Builder::new()
            .name("security-activity-watch".into())
            .spawn(move || {
                let first = scan_processes(&home);
                let mut previous: HashMap<_, _> = first
                    .processes
                    .into_iter()
                    .map(|p| ((p.pid, p.start_time), p))
                    .collect();
                *shared_last.lock().unwrap_or_else(|e| e.into_inner()) = Some(SystemTime::now());
                while !shared_stop.load(Ordering::Relaxed) {
                    for _ in 0..60 {
                        if shared_stop.load(Ordering::Relaxed) {
                            return;
                        }
                        thread::sleep(Duration::from_millis(250));
                    }
                    let next = scan_processes(&home);
                    let current: HashMap<_, _> = next
                        .processes
                        .into_iter()
                        .map(|p| ((p.pid, p.start_time), p))
                        .collect();
                    let at = SystemTime::now();
                    {
                        let mut history = shared_events.lock().unwrap_or_else(|e| e.into_inner());
                        history.extend(changes(&previous, &current, at));
                        while history.len() > 200 {
                            history.pop_front();
                        }
                    }
                    *shared_last.lock().unwrap_or_else(|e| e.into_inner()) = Some(at);
                    previous = current;
                    repaint();
                }
            })
            .map_err(|e| format!("Could not start activity watch: {e}"))?;
        Ok(Self {
            events,
            last_sample,
            stop,
            worker: Some(worker),
        })
    }

    pub fn snapshot(&self) -> (Vec<ProcessEvent>, Option<SystemTime>) {
        (
            self.events
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .cloned()
                .collect(),
            *self.last_sample.lock().unwrap_or_else(|e| e.into_inner()),
        )
    }
}

fn changes(
    previous: &HashMap<(u32, u64), RunningProcess>,
    current: &HashMap<(u32, u64), RunningProcess>,
    at: SystemTime,
) -> Vec<ProcessEvent> {
    let mut events = Vec::new();
    for (key, process) in current {
        if !previous.contains_key(key) {
            events.push(ProcessEvent {
                at,
                change: ProcessChange::Started,
                process: process.clone(),
            });
        }
    }
    for (key, process) in previous {
        if !current.contains_key(key) {
            events.push(ProcessEvent {
                at,
                change: ProcessChange::Exited,
                process: process.clone(),
            });
        }
    }
    events.sort_by(|a, b| a.process.pid.cmp(&b.process.pid));
    events
}

impl Drop for ProcessWatch {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

pub fn scan_processes(home: &Path) -> ProcessReport {
    scan_processes_detailed(home).0
}

/// [`scan_processes`] plus the detections behind each process's findings.
pub fn scan_processes_detailed(home: &Path) -> (ProcessReport, Vec<Detection>) {
    let mut system = System::new();
    system.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing().with_exe(UpdateKind::Always),
    );
    let temp_dir = std::env::temp_dir();
    let mut report = ProcessReport::default();
    let mut detections = Vec::new();
    for (pid, process) in system.processes() {
        let executable = process
            .exe()
            .filter(|p| p.is_absolute())
            .map(Path::to_path_buf);
        let (pid, start_time) = (pid.as_u32(), process.start_time());
        let found = judge(pid, start_time, executable.as_deref(), home, &temp_dir);
        if executable.is_none() {
            report.unavailable_paths += 1;
        }
        report.processes.push(RunningProcess {
            pid,
            parent_pid: process.parent().map(|p| p.as_u32()),
            start_time,
            name: process.name().to_string_lossy().into_owned(),
            executable,
            findings: found
                .iter()
                .filter_map(ProcessFinding::from_detection)
                .collect(),
        });
        detections.extend(found);
    }
    report.processes.sort_by(|a, b| {
        b.needs_review()
            .cmp(&a.needs_review())
            .then(a.name.cmp(&b.name))
            .then(a.pid.cmp(&b.pid))
    });
    (report, detections)
}

/// Gathers the facts about one process and runs the rules.
fn judge(pid: u32, start: u64, exe: Option<&Path>, home: &Path, temp_dir: &Path) -> Vec<Detection> {
    engine::process(&ProcessFacts {
        pid,
        start,
        exe,
        exe_hidden: exe.is_some_and(hidden),
        in_hidden_folder: exe
            .and_then(Path::parent)
            .is_some_and(|parent| hidden_nonstandard_parent(parent, home)),
        temp_dir,
    })
}

#[cfg(test)]
fn assess_path(path: &Path, home: &Path) -> Vec<ProcessFinding> {
    judge(0, 0, Some(path), home, &std::env::temp_dir())
        .iter()
        .filter_map(ProcessFinding::from_detection)
        .collect()
}

fn hidden_nonstandard_parent(parent: &Path, home: &Path) -> bool {
    if !parent.starts_with(home) {
        return false;
    }
    parent.ancestors().take_while(|p| *p != home).any(|p| {
        // These roots are hidden by default and are normal app locations.
        if p == home.join("AppData") || p == home.join("Library") {
            return false;
        }
        hidden(p)
    })
}

pub(crate) fn hidden(path: &Path) -> bool {
    if path
        .file_name()
        .is_some_and(|n| n.to_string_lossy().starts_with('.'))
    {
        return true;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x2 != 0 // FILE_ATTRIBUTE_HIDDEN
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::macos::fs::MetadataExt;
        meta.st_flags() & 0x8000 != 0 // UF_HIDDEN
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = meta;
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hidden_and_download_executables_are_review_signals() {
        let home = Path::new("/home/test");
        let found = assess_path(&home.join("Downloads/.installer"), home);
        assert!(found.contains(&ProcessFinding::HiddenExecutable));
        assert!(found.contains(&ProcessFinding::UnusualLocation));
        assert!(
            !assess_path(&home.join("Library/Tools/ordinary"), home)
                .contains(&ProcessFinding::HiddenParent)
        );
        assert!(
            assess_path(&home.join("AppData/Local/.odd/runner.exe"), home)
                .contains(&ProcessFinding::HiddenParent)
        );
    }

    #[test]
    fn engine_findings_match_previous_behaviour() {
        use ProcessFinding::*;
        let home = Path::new("/rustclean-fixture/home");
        for (relative, expected) in [
            ("bin/tool", vec![]),
            ("bin/.tool", vec![HiddenExecutable]),
            (".odd/tool", vec![HiddenParent]),
            ("Downloads/tool", vec![UnusualLocation]),
            (
                "Downloads/.x/.tool",
                vec![HiddenExecutable, HiddenParent, UnusualLocation],
            ),
        ] {
            assert_eq!(
                assess_path(&home.join(relative), home),
                expected,
                "{relative}"
            );
        }
        let unavailable = judge(1, 2, None, home, Path::new("/custom/scratch"));
        assert_eq!(
            unavailable
                .iter()
                .filter_map(ProcessFinding::from_detection)
                .collect::<Vec<_>>(),
            [PathUnavailable]
        );
    }

    #[test]
    fn only_an_unavailable_path_does_not_need_review() {
        let mut process = RunningProcess {
            pid: 1,
            parent_pid: None,
            start_time: 0,
            name: "sample".into(),
            executable: None,
            findings: vec![ProcessFinding::PathUnavailable],
        };
        assert!(!process.needs_review());
        process.findings.push(ProcessFinding::HiddenParent);
        assert!(process.needs_review());
    }

    #[test]
    fn pid_reuse_counts_as_exit_and_new_start() {
        let p = |start_time| RunningProcess {
            pid: 42,
            parent_pid: None,
            start_time,
            name: "sample".into(),
            executable: None,
            findings: vec![],
        };
        let old = HashMap::from([((42, 10), p(10))]);
        let new = HashMap::from([((42, 11), p(11))]);
        let events = changes(&old, &new, SystemTime::now());
        assert_eq!(events.len(), 2);
        assert!(events.iter().any(|e| e.change == ProcessChange::Started));
        assert!(events.iter().any(|e| e.change == ProcessChange::Exited));
    }
}
