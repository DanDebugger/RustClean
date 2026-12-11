//! Read-only memory sampling. The OS owns file cache; this crate never purges it.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use sysinfo::{MemoryRefreshKind, System};

#[derive(Clone, Debug)]
pub struct AppMemory {
    pub name: String,
    pub pid: u32,
    pub start_time: u64,
    pub bytes: u64,
    pub quittable: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuitOutcome {
    Requested,
    StillRunning,
    Closed,
    Refused,
    Changed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pressure {
    Normal,
    Warning,
    Critical,
    Unknown,
}

#[derive(Clone, Debug)]
pub struct MemorySnapshot {
    pub at: Instant,
    pub total: u64,
    pub used_by_apps: u64,
    pub cached: u64,
    pub compressed: u64,
    pub swap_used: u64,
    pub pressure: Pressure,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cadence {
    Fast,
    Slow,
    Paused,
}

pub struct Monitor {
    history: Arc<Mutex<VecDeque<MemorySnapshot>>>,
    apps: Arc<Mutex<Vec<AppMemory>>>,
    cadence: Arc<AtomicU8>,
    worker: Option<JoinHandle<()>>,
}

impl Monitor {
    pub fn start(repaint: impl Fn() + Send + 'static) -> Self {
        let history = Arc::new(Mutex::new(VecDeque::with_capacity(300)));
        let cadence = Arc::new(AtomicU8::new(1));
        let apps = Arc::new(Mutex::new(Vec::new()));
        let samples = Arc::clone(&history);
        let top_apps = Arc::clone(&apps);
        let speed = Arc::clone(&cadence);
        let worker = thread::Builder::new()
            .name("memory-monitor".into())
            .spawn(move || {
                let mut system = System::new();
                let mut last = Instant::now() - Duration::from_secs(10);
                let mut last_apps = Instant::now() - Duration::from_secs(10);
                while speed.load(Ordering::Relaxed) != 3 {
                    let mode = speed.load(Ordering::Relaxed);
                    if mode != 2
                        && last.elapsed()
                            >= if mode == 0 {
                                Duration::from_secs(1)
                            } else {
                                Duration::from_secs(10)
                            }
                    {
                        system.refresh_memory_specifics(MemoryRefreshKind::everything());
                        let (used_by_apps, cached, compressed) = memory_parts(&system);
                        let sample = MemorySnapshot {
                            at: Instant::now(),
                            total: system.total_memory(),
                            used_by_apps,
                            cached,
                            compressed,
                            swap_used: system.used_swap(),
                            pressure: pressure(),
                        };
                        let mut h = samples.lock().unwrap_or_else(|e| e.into_inner());
                        h.push_back(sample);
                        trim_history(&mut h, Instant::now());
                        drop(h);
                        repaint();
                        last = Instant::now();
                    }
                    if mode != 2
                        && last_apps.elapsed()
                            >= if mode == 0 {
                                Duration::from_secs(3)
                            } else {
                                Duration::from_secs(10)
                            }
                    {
                        system.refresh_processes_specifics(
                            sysinfo::ProcessesToUpdate::All,
                            true,
                            sysinfo::ProcessRefreshKind::nothing()
                                .with_memory()
                                .with_user(sysinfo::UpdateKind::OnlyIfNotSet)
                                .with_exe(sysinfo::UpdateKind::OnlyIfNotSet),
                        );
                        *top_apps.lock().unwrap_or_else(|e| e.into_inner()) = collect_apps(&system);
                        last_apps = Instant::now();
                    }
                    thread::sleep(Duration::from_millis(200));
                }
            })
            .ok();
        Self {
            history,
            apps,
            cadence,
            worker,
        }
    }
    pub fn set_cadence(&self, c: Cadence) {
        self.cadence.store(
            match c {
                Cadence::Fast => 0,
                Cadence::Slow => 1,
                Cadence::Paused => 2,
            },
            Ordering::Relaxed,
        );
    }
    pub fn latest(&self) -> Option<MemorySnapshot> {
        self.history
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .back()
            .cloned()
    }
    pub fn history(&self) -> Vec<MemorySnapshot> {
        let now = Instant::now();
        self.history
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|sample| now.saturating_duration_since(sample.at) <= Duration::from_secs(300))
            .cloned()
            .collect()
    }
    pub fn top_apps(&self, n: usize) -> Vec<AppMemory> {
        self.apps
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .take(n)
            .cloned()
            .collect()
    }
    pub fn is_running(&self) -> bool {
        self.worker.as_ref().is_some_and(|w| !w.is_finished())
    }
}

fn trim_history(history: &mut VecDeque<MemorySnapshot>, now: Instant) {
    while history.len() > 300
        || history.front().is_some_and(|sample| {
            now.saturating_duration_since(sample.at) > Duration::from_secs(300)
        })
    {
        history.pop_front();
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.cadence.store(3, Ordering::Relaxed);
        if let Some(w) = self.worker.take() {
            let _ = w.join();
        }
    }
}

#[cfg(target_os = "macos")]
fn pressure() -> Pressure {
    let mut level: libc::c_int = 0;
    let mut size = std::mem::size_of_val(&level);
    // SAFETY: sysctlbyname writes at most the size advertised for `level`.
    let ok = unsafe {
        libc::sysctlbyname(
            c"kern.memorystatus_vm_pressure_level".as_ptr(),
            (&mut level as *mut libc::c_int).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        ) == 0
    };
    if !ok {
        return Pressure::Unknown;
    }
    match level {
        1 => Pressure::Normal,
        2 => Pressure::Warning,
        4 => Pressure::Critical,
        _ => Pressure::Unknown,
    }
}

#[cfg(not(target_os = "macos"))]
fn pressure() -> Pressure {
    Pressure::Unknown
}

#[cfg(target_os = "macos")]
#[allow(deprecated)] // libc exposes the Mach host port needed by host_statistics64.
fn memory_parts(system: &System) -> (u64, u64, u64) {
    let mut stats: libc::vm_statistics64 = unsafe { std::mem::zeroed() };
    let mut count = libc::HOST_VM_INFO64_COUNT;
    // SAFETY: `stats` is a correctly sized vm_statistics64 output buffer.
    let result = unsafe {
        libc::host_statistics64(
            libc::mach_host_self(),
            libc::HOST_VM_INFO64,
            (&mut stats as *mut libc::vm_statistics64).cast(),
            &mut count,
        )
    };
    if result != libc::KERN_SUCCESS {
        return (system.used_memory(), 0, 0);
    }
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(0) as u64;
    let apps = u64::from(stats.internal_page_count)
        .saturating_sub(u64::from(stats.purgeable_count))
        .saturating_mul(page);
    let cache = u64::from(stats.external_page_count)
        .saturating_add(u64::from(stats.purgeable_count))
        .saturating_mul(page);
    let compressed = u64::from(stats.compressor_page_count).saturating_mul(page);
    (apps, cache, compressed)
}

#[cfg(not(target_os = "macos"))]
fn memory_parts(system: &System) -> (u64, u64, u64) {
    let cached = system
        .available_memory()
        .saturating_sub(system.free_memory());
    (system.used_memory(), cached, 0)
}

fn collect_apps(system: &System) -> Vec<AppMemory> {
    let mut out = Vec::new();
    #[cfg(target_os = "macos")]
    let mut roots = Vec::new();
    for (pid, process) in system.processes() {
        let id = pid.as_u32();
        if id == std::process::id() || (cfg!(unix) && !owned_by_current_user(process)) {
            continue;
        }
        if cfg!(target_os = "macos") && !regular_app(id) {
            continue;
        }
        let name = process.name().to_string_lossy().into_owned();
        #[cfg(target_os = "macos")]
        let root = process.exe().and_then(app_root);
        out.push(AppMemory {
            name,
            pid: id,
            start_time: process.start_time(),
            bytes: process.memory(),
            quittable: cfg!(target_os = "macos"),
        });
        #[cfg(target_os = "macos")]
        roots.push(root);
    }
    #[cfg(target_os = "macos")]
    for process in system.processes().values() {
        if !owned_by_current_user(process) || regular_app(process.pid().as_u32()) {
            continue;
        }
        let Some(root) = process.exe().and_then(app_root) else {
            continue;
        };
        if let Some(index) = roots
            .iter()
            .position(|candidate| candidate.as_ref() == Some(&root))
        {
            out[index].bytes = out[index].bytes.saturating_add(process.memory());
        }
    }
    out.sort_by(|a, b| b.bytes.cmp(&a.bytes));
    out
}

#[cfg(any(target_os = "macos", test))]
fn app_root(path: &std::path::Path) -> Option<std::path::PathBuf> {
    let mut root = std::path::PathBuf::new();
    for component in path.components() {
        root.push(component);
        if component.as_os_str().to_string_lossy().ends_with(".app") {
            return Some(root);
        }
    }
    None
}

#[cfg(unix)]
fn owned_by_current_user(process: &sysinfo::Process) -> bool {
    let uid = unsafe { libc::geteuid() };
    process.user_id().is_some_and(|u| **u == uid)
}
#[cfg(not(unix))]
fn owned_by_current_user(_process: &sysinfo::Process) -> bool {
    false
}

#[cfg(target_os = "macos")]
fn regular_app(pid: u32) -> bool {
    use objc2_app_kit::{NSApplicationActivationPolicy, NSRunningApplication};
    NSRunningApplication::runningApplicationWithProcessIdentifier(pid as libc::pid_t).is_some_and(
        |app| {
            app.activationPolicy() == NSApplicationActivationPolicy::Regular
                && !app.isTerminated()
                && !app
                    .bundleIdentifier()
                    .is_some_and(|id| id.to_string().starts_with("com.apple."))
        },
    )
}
#[cfg(not(target_os = "macos"))]
fn regular_app(_pid: u32) -> bool {
    false
}

/// Rechecks identity and ownership immediately before a polite quit request.
pub fn quit_app(app: &AppMemory) -> QuitOutcome {
    if !app.quittable {
        return QuitOutcome::Refused;
    }
    let mut system = System::new();
    let pid = sysinfo::Pid::from_u32(app.pid);
    system.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::Some(&[pid]),
        true,
        sysinfo::ProcessRefreshKind::nothing().with_user(sysinfo::UpdateKind::Always),
    );
    let Some(process) = system.process(pid) else {
        return QuitOutcome::Closed;
    };
    if process.start_time() != app.start_time
        || !owned_by_current_user(process)
        || app.pid == std::process::id()
        || !regular_app(app.pid)
    {
        return QuitOutcome::Changed;
    }
    polite_quit(app.pid)
}

/// Checks the same PID and start time after a quit request; never sends a signal.
pub fn quit_status(app: &AppMemory) -> QuitOutcome {
    let mut system = System::new();
    let pid = sysinfo::Pid::from_u32(app.pid);
    system.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::Some(&[pid]),
        true,
        sysinfo::ProcessRefreshKind::nothing(),
    );
    match system.process(pid) {
        Some(process) if process.start_time() == app.start_time => QuitOutcome::StillRunning,
        _ => QuitOutcome::Closed,
    }
}

#[cfg(target_os = "macos")]
fn polite_quit(pid: u32) -> QuitOutcome {
    use objc2_app_kit::NSRunningApplication;
    let Some(app) =
        NSRunningApplication::runningApplicationWithProcessIdentifier(pid as libc::pid_t)
    else {
        return QuitOutcome::Closed;
    };
    if app.terminate() {
        QuitOutcome::Requested
    } else {
        QuitOutcome::Refused
    }
}
#[cfg(not(target_os = "macos"))]
fn polite_quit(_pid: u32) -> QuitOutcome {
    QuitOutcome::Refused
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounds_history() {
        let now = Instant::now();
        let mut h = VecDeque::new();
        for i in 0..310 {
            h.push_back(MemorySnapshot {
                at: now,
                total: i,
                used_by_apps: 0,
                cached: 0,
                compressed: 0,
                swap_used: 0,
                pressure: Pressure::Unknown,
            });
            trim_history(&mut h, now);
        }
        assert_eq!(h.len(), 300);
        assert_eq!(h.front().unwrap().total, 10);
        h.push_back(MemorySnapshot {
            at: now + Duration::from_secs(301),
            total: 311,
            used_by_apps: 0,
            cached: 0,
            compressed: 0,
            swap_used: 0,
            pressure: Pressure::Unknown,
        });
        trim_history(&mut h, now + Duration::from_secs(301));
        assert_eq!(h.len(), 1);
    }

    #[test]
    fn helper_executable_folds_into_outer_bundle() {
        let root = app_root(std::path::Path::new(
            "/Applications/Example.app/Contents/Frameworks/Helper.app/Contents/MacOS/Helper",
        ));
        assert_eq!(
            root.as_deref(),
            Some(std::path::Path::new("/Applications/Example.app"))
        );
    }

    #[test]
    fn missing_pid_never_receives_quit() {
        let app = AppMemory {
            name: "missing".into(),
            pid: u32::MAX,
            start_time: 0,
            bytes: 0,
            quittable: true,
        };
        assert_eq!(quit_app(&app), QuitOutcome::Closed);
    }
}
