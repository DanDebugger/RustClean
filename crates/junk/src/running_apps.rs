//! Snapshot of running applications, used to avoid cleaning caches that an
//! app is actively using.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// Lowercased bundle identifiers and names of running apps and processes.
#[derive(Debug, Default, Clone)]
pub struct RunningApps {
    bundle_ids: HashSet<String>,
    names: HashSet<String>,
}

impl RunningApps {
    /// Takes a snapshot of all processes visible to the current user. For
    /// processes inside an `.app` bundle, the bundle's `Info.plist` is read
    /// for its identifier and name.
    pub fn snapshot() -> Self {
        use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
        let mut sys = System::new();
        sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing().with_exe(UpdateKind::OnlyIfNotSet),
        );
        let mut apps = Self::default();
        let mut seen_bundles: HashSet<PathBuf> = HashSet::new();
        for p in sys.processes().values() {
            apps.add_name(&p.name().to_string_lossy());
            let Some(exe) = p.exe() else { continue };
            for bundle in app_bundles_of(exe) {
                if seen_bundles.insert(bundle.clone()) {
                    apps.add_bundle(&bundle);
                }
            }
        }
        apps
    }

    /// Cheap variant: process names only (no bundle metadata). Suitable for
    /// frequent polling.
    pub fn process_names() -> Self {
        use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};
        let mut sys = System::new();
        sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing(),
        );
        let mut apps = Self::default();
        for p in sys.processes().values() {
            apps.add_name(&p.name().to_string_lossy());
        }
        apps
    }

    /// For tests: build from explicit identifiers and names.
    pub fn from_parts(bundle_ids: &[&str], names: &[&str]) -> Self {
        let mut apps = Self {
            bundle_ids: bundle_ids.iter().map(|s| s.to_lowercase()).collect(),
            names: HashSet::new(),
        };
        for n in names {
            apps.add_name(n);
        }
        apps
    }

    /// Records a process name, lowercased. A Windows `.exe` name such as
    /// `Slack.exe` is also recorded without the suffix, so it matches the
    /// owner folder `Slack`; the full name stays for `running_processes`.
    fn add_name(&mut self, name: &str) {
        let lower = name.to_lowercase();
        if let Some(stem) = lower.strip_suffix(".exe").filter(|s| !s.is_empty()) {
            self.names.insert(stem.to_string());
        }
        self.names.insert(lower);
    }

    fn add_bundle(&mut self, bundle: &Path) {
        let Ok(value) = plist::Value::from_file(bundle.join("Contents/Info.plist")) else {
            return;
        };
        let Some(dict) = value.as_dictionary() else {
            return;
        };
        let get = |k: &str| {
            dict.get(k)
                .and_then(|v| v.as_string())
                .map(str::to_lowercase)
        };
        if let Some(id) = get("CFBundleIdentifier") {
            self.bundle_ids.insert(id);
        }
        for key in ["CFBundleName", "CFBundleExecutable"] {
            if let Some(n) = get(key) {
                self.names.insert(n);
            }
        }
    }

    /// If the app that owns a cache folder named `dir_name` appears to be
    /// running, returns what matched. Matching is heuristic and errs on the
    /// side of reporting "running" (which only makes classification
    /// stricter).
    pub fn owner_running(&self, dir_name: &str) -> Option<String> {
        let n = normalize(dir_name);
        if n.is_empty() {
            return None;
        }
        let prefix = format!("{n}.");
        for id in &self.bundle_ids {
            if *id == n || n.starts_with(&format!("{id}.")) || id.starts_with(&prefix) {
                return Some(id.clone());
            }
        }
        self.names.contains(&n).then_some(n)
    }

    /// True when nothing was detected at all, which means the process list
    /// could not be read (a real session always has processes). Callers must
    /// not read "empty" as "nothing is running".
    pub fn is_empty(&self) -> bool {
        self.bundle_ids.is_empty() && self.names.is_empty()
    }

    /// Display names of the owners that appear to be running. Each owner is
    /// `(display name, keys)`; it counts as running when any key matches
    /// [`owner_running`](Self::owner_running). Names are de-duplicated
    /// (ignoring case) and sorted.
    pub fn running_owners(&self, owners: &[(String, Vec<String>)]) -> Vec<String> {
        let mut names: Vec<String> = owners
            .iter()
            .filter(|(_, keys)| keys.iter().any(|k| self.owner_running(k).is_some()))
            .map(|(name, _)| name.clone())
            .collect();
        names.sort_by_key(|n| n.to_lowercase());
        names.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
        names
    }

    /// Which of the given process names are running (case-insensitive).
    pub fn running_processes(&self, names: &[&str]) -> Vec<String> {
        names
            .iter()
            .filter(|n| self.names.contains(&n.to_lowercase()))
            .map(|n| n.to_string())
            .collect()
    }
}

/// A cache folder's owner name without its updater suffix and with its case
/// kept, so `Foo.ShipIt` and `Foo` are named once as `Foo`.
pub(crate) fn display_owner(name: &str) -> &str {
    let mut s = name;
    for suffix in UPDATER_SUFFIXES {
        let cut = s.len().saturating_sub(suffix.len());
        if s.len() > suffix.len()
            && s.is_char_boundary(cut)
            && s[cut..].eq_ignore_ascii_case(suffix)
        {
            s = &s[..cut];
        }
    }
    s
}

/// Owners of a plan's roots, remembered for the plan that was asked about.
/// Finding them walks cache folders; the confirmation's 3 s poll and the
/// click-time check ask again for the same plan, and only the process list
/// changes between asks. A different set of roots (the user unticked files)
/// or a `clear` (module refresh) recomputes.
#[derive(Default)]
pub(crate) struct OwnerCache {
    entry: std::sync::Mutex<Option<(std::collections::BTreeSet<PathBuf>, Vec<Owner>)>>,
    #[cfg(test)]
    pub(crate) computed: std::sync::atomic::AtomicUsize,
}

/// (display name, owner keys)
pub(crate) type Owner = (String, Vec<String>);

impl OwnerCache {
    pub(crate) fn get_or_compute(
        &self,
        roots: std::collections::BTreeSet<PathBuf>,
        compute: impl FnOnce() -> Vec<Owner>,
    ) -> Vec<Owner> {
        // A poisoned lock only means another thread panicked mid-update;
        // the cache is rebuilt below, so its content is never trusted.
        let mut guard = self.entry.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((cached, owners)) = guard.as_ref()
            && *cached == roots
        {
            return owners.clone();
        }
        #[cfg(test)]
        self.computed
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let owners = compute();
        *guard = Some((roots, owners.clone()));
        owners
    }

    pub(crate) fn clear(&self) {
        *self.entry.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

/// How many running owners a warning names before "and N more".
const MAX_NAMED: usize = 3;

/// The warning shown before cleaning caches whose owners are running.
/// `None` when nobody is running, and also when the snapshot is empty:
/// detection failed, and a failed check must not block the cleanup (each
/// file is still re-validated before it moves).
pub(crate) fn running_warning(
    running: &RunningApps,
    owners: &[(String, Vec<String>)],
) -> Option<String> {
    if running.is_empty() {
        return None;
    }
    let names = running.running_owners(owners);
    let subject = match names.as_slice() {
        [] => return None,
        [one] => one.clone(),
        many if many.len() <= MAX_NAMED => {
            let (last, rest) = many.split_last()?;
            format!("{} and {last}", rest.join(", "))
        }
        many => format!(
            "{} and {} more",
            many[..MAX_NAMED].join(", "),
            many.len() - MAX_NAMED
        ),
    };
    let (verb, them, they) = if names.len() == 1 {
        ("is", "it", "Its")
    } else {
        ("are", "them", "Their")
    };
    Some(format!(
        "{subject} {verb} running. {they} cached files may be in use, so cleaning now can make {them} reload or lose cached data. Quit {them} first for best results."
    ))
}

const UPDATER_SUFFIXES: [&str; 4] = [".shipit", "-updater", "_updater", ".updater"];

/// Strips updater suffixes so `com.foo.App.ShipIt` and `foo-updater` match
/// their apps.
pub(crate) fn normalize(name: &str) -> String {
    let lower = name.to_lowercase();
    let mut s = lower.as_str();
    for suffix in UPDATER_SUFFIXES {
        if let Some(stripped) = s.strip_suffix(suffix) {
            s = stripped;
        }
    }
    s.to_string()
}

/// All `.app` bundles containing `exe` (outer app and nested helpers).
fn app_bundles_of(exe: &Path) -> Vec<PathBuf> {
    exe.ancestors()
        .filter(|a| a.extension().is_some_and(|e| e == "app"))
        .map(Path::to_path_buf)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_bundle_ids_updaters_and_names() {
        let r = RunningApps::from_parts(
            &["com.microsoft.VSCode", "com.google.antigravity-ide.helper"],
            &["ollama", "Code"],
        );
        assert!(r.owner_running("com.microsoft.VSCode").is_some());
        assert!(r.owner_running("com.microsoft.VSCode.ShipIt").is_some());
        assert!(r.owner_running("com.google.antigravity-ide").is_some());
        assert!(r.owner_running("ollama").is_some());
        assert!(r.owner_running("Code").is_some());
        assert!(r.owner_running("com.postmanlabs.mac").is_none());
        // A vendor-level folder matches any running app of that vendor;
        // that only ever makes classification stricter.
        assert!(r.owner_running("com.microsoft").is_some());
        assert!(r.owner_running("com.micro").is_none());
    }

    #[test]
    fn matches_windows_exe_process_names() {
        let r = RunningApps::from_parts(&[], &["Slack.exe", "Discord.EXE", "Code.exe"]);
        for owner in ["Slack", "slack", "discord", "Code"] {
            assert!(r.owner_running(owner).is_some(), "{owner}");
        }
        assert!(r.owner_running("Teams").is_none());
        assert!(r.owner_running("exe").is_none());
        // The full process name is still queryable.
        assert_eq!(r.running_processes(&["slack.exe"]), vec!["slack.exe"]);
        // A bare ".exe" name does not produce an empty owner.
        let r = RunningApps::from_parts(&[], &[".exe"]);
        assert!(r.owner_running("").is_none());
    }

    fn owner(name: &str, keys: &[&str]) -> (String, Vec<String>) {
        (name.into(), keys.iter().map(|k| k.to_string()).collect())
    }

    #[test]
    fn warning_names_running_owners_only() {
        let r = RunningApps::from_parts(&[], &["Slack.exe"]);
        let owners = [owner("Slack", &["Slack"]), owner("Teams", &["Teams"])];
        let w = running_warning(&r, &owners).unwrap();
        assert!(w.starts_with("Slack is running."), "{w}");
        assert!(!w.contains("Teams"));
        assert!(running_warning(&r, &[owner("Teams", &["Teams"])]).is_none());
        assert!(running_warning(&r, &[]).is_none());
    }

    #[test]
    fn warning_is_skipped_when_detection_failed() {
        let empty = RunningApps::from_parts(&[], &[]);
        assert!(empty.is_empty());
        assert!(running_warning(&empty, &[owner("Slack", &["Slack"])]).is_none());
    }

    #[test]
    fn warning_names_at_most_three_owners() {
        let r = RunningApps::from_parts(&[], &["a", "b", "c", "d", "e"]);
        let all = |n: usize| -> Vec<_> {
            ["a", "b", "c", "d", "e"][..n]
                .iter()
                .map(|k| owner(&k.to_uppercase(), &[k]))
                .collect()
        };
        let two = running_warning(&r, &all(2)).unwrap();
        assert!(two.starts_with("A and B are running."), "{two}");
        let three = running_warning(&r, &all(3)).unwrap();
        assert!(three.starts_with("A, B and C are running."), "{three}");
        let five = running_warning(&r, &all(5)).unwrap();
        assert!(
            five.starts_with("A, B, C and 2 more are running."),
            "{five}"
        );
        assert!(!five.contains("D,") && !five.contains("E "), "{five}");
        // The same owner reached through several folders is named once.
        let dup = [owner("Slack", &["Slack"]), owner("slack", &["slack"])];
        assert!(
            running_warning(&r_with("slack"), &dup)
                .unwrap()
                .starts_with("Slack is running.")
        );
    }

    fn r_with(name: &str) -> RunningApps {
        RunningApps::from_parts(&[], &[name])
    }

    #[test]
    fn helper_process_counts_through_its_bundles_metadata() {
        // "Code Helper (Renderer)" runs inside Code.app: the snapshot reads
        // the bundle's plist, so the owner "Code" and its id are found even
        // though no process is named "Code".
        let tmp = tempfile::tempdir().unwrap();
        let bundle = tmp.path().join("Code.app");
        std::fs::create_dir_all(bundle.join("Contents")).unwrap();
        let mut d = plist::Dictionary::new();
        d.insert("CFBundleIdentifier".into(), "com.Microsoft.VSCode".into());
        d.insert("CFBundleName".into(), "Code".into());
        plist::Value::Dictionary(d)
            .to_file_xml(bundle.join("Contents/Info.plist"))
            .unwrap();
        let mut r = RunningApps::from_parts(&[], &["Code Helper (Renderer)"]);
        r.add_bundle(&bundle);
        assert!(r.owner_running("Code").is_some());
        assert!(r.owner_running("CODE").is_some());
        assert!(r.owner_running("com.microsoft.vscode.ShipIt").is_some());
        // A bundle without a readable plist adds nothing.
        let mut none = RunningApps::default();
        none.add_bundle(&tmp.path().join("Missing.app"));
        assert!(none.is_empty());
    }

    #[test]
    fn owner_matching_ignores_case() {
        let r = RunningApps::from_parts(&["COM.Example.App"], &["NOTES"]);
        assert!(r.owner_running("notes").is_some());
        assert!(r.owner_running("Notes").is_some());
        assert!(r.owner_running("com.example.app.SHIPIT").is_some());
    }

    #[test]
    fn display_owner_survives_odd_names() {
        assert_eq!(display_owner("Foo.ShipIt"), "Foo");
        assert_eq!(display_owner("Foo-Updater"), "Foo");
        assert_eq!(display_owner(".shipit"), ".shipit");
        assert_eq!(display_owner(""), "");
        // Multi-byte characters around the cut never panic.
        for n in [
            "é.ShipIt",
            "日本語",
            "é",
            "日本-updater",
            "\u{202E}x.shipit",
            "ß_updater",
        ] {
            let _ = display_owner(n);
        }
        assert_eq!(display_owner("日本-updater"), "日本");
        let long = format!("{}.ShipIt", "a".repeat(100_000));
        assert_eq!(display_owner(&long).len(), 100_000);
        // Names with newlines are carried through unchanged; the UI sanitises.
        assert_eq!(display_owner("a\nb"), "a\nb");
    }

    #[test]
    fn warning_with_odd_owner_names_does_not_panic() {
        let r = RunningApps::from_parts(&[], &["x"]);
        let o = ("a\nb\u{202E}".to_string(), vec!["x".to_string()]);
        let w = running_warning(&r, &[o]).unwrap();
        assert!(w.contains("running."));
    }

    #[test]
    fn finds_nested_bundles() {
        let b = app_bundles_of(Path::new(
            "/Applications/X.app/Contents/Frameworks/X Helper.app/Contents/MacOS/X Helper",
        ));
        assert_eq!(b.len(), 2);
    }
}
