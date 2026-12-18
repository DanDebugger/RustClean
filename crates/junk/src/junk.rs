//! Junk Cleaner: application caches, updater caches, logs, crash reports,
//! temporary files and leftover installers.
//!
//! Rules:
//! * Apple-owned caches are not scanned (macOS manages them; some hold
//!   iCloud/CloudKit state).
//! * Caches owned by other modules (Chrome, developer tools) are excluded
//!   here so nothing is counted twice.
//! * Only third-party caches with a recognisable bundle-identifier name and
//!   updater caches are `Safe`; other names are `Review`.
//! * A cache whose app is running is raised to `Review`.
//! * Recent logs, crash reports and temporary files are `Review`.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use rustclean_core::{
    Classification, Classifier, CleanupModule, DAY, PlannedItem, SafetyClass, ScanSpec, ScanTarget,
};

use crate::app_caches::AppIndex;
use crate::developer::dev_owned_cache_names;
use crate::running_apps::{Owner, OwnerCache, RunningApps, display_owner, running_warning};
use rustclean_safety::{Os, platform};

pub const APP_CACHES: &str = "Application caches";
pub const UPDATER_CACHES: &str = "Updater caches";
pub const LOGS: &str = "Logs";
pub const CRASH_REPORTS: &str = "Crash reports";
pub const TEMP_FILES: &str = "Temporary files";
pub const INSTALLERS: &str = "Installers in Downloads";

/// Cache folders under `~/Library/Caches` that belong to macOS itself but
/// do not use a `com.apple.` prefix.
const APPLE_CACHE_NAMES: &[&str] = &[
    "CloudKit",
    "FamilyCircle",
    "familycircled",
    "GameKit",
    "GeoServices",
    "PassKit",
    "SiriTTS",
    "TrickPlay",
    "Animoji",
    "LSMImageCache",
    "SharedImageCache",
    "ARFileCache",
    "askpermissiond",
    "softwareupdate",
    "ssu",
    "tvapp_bag",
    "Metadata",
    "storeassetd",
    "Safari",
];

/// Cache-directory entries owned by other modules (whole names, or
/// `parent/child`).
pub(crate) fn other_module_caches() -> &'static [&'static str] {
    match platform::CURRENT {
        // Chrome is a parent/child pair; the other browsers' whole cache
        // folders belong to the Browser Cleaner (see `rustclean_browser`).
        Os::MacOs => &[
            "Google/Chrome",
            "Microsoft Edge",
            "BraveSoftware",
            "Vivaldi",
            "Arc",
            "Chromium",
        ],
        Os::Linux => &["google-chrome", "mozilla", "chromium"],
        _ => &[],
    }
}

/// Cache folders that are always safe to clear on Linux.
pub(crate) const LINUX_SAFE_CACHES: &[&str] = &["thumbnails", "fontconfig", "mesa_shader_cache"];

/// Reverse-DNS prefixes that identify a bundle-identifier folder name.
const REVERSE_DNS_TLDS: &[&str] = &[
    "com", "org", "net", "io", "dev", "app", "ai", "co", "us", "xyz", "me", "de", "uk", "fr", "jp",
];

pub(crate) fn is_apple_cache(name: &str) -> bool {
    name.starts_with("com.apple.")
        || name.starts_with("AAProfilePicture")
        || APPLE_CACHE_NAMES
            .iter()
            .any(|a| a.eq_ignore_ascii_case(name))
}

pub(crate) fn is_updater_cache(name: &str) -> bool {
    let l = name.to_lowercase();
    l.ends_with(".shipit")
        || l.ends_with("-updater")
        || l.ends_with("_updater")
        || l.ends_with(".updater")
        || l.contains(".autoupdate")
        || l.contains("googleupdater")
}

pub(crate) fn is_reverse_dns(name: &str) -> bool {
    let mut parts = name.split('.');
    let (Some(tld), Some(second)) = (parts.next(), parts.next()) else {
        return false;
    };
    REVERSE_DNS_TLDS.contains(&tld.to_lowercase().as_str()) && !second.is_empty()
}

/// The per-user temporary directory: `$TMPDIR` under `/var/folders` on
/// macOS, `%TEMP%` on Windows. On Linux only a per-user `$TMPDIR` is used;
/// the shared `/tmp` is never scanned.
pub fn user_temp_dir() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CStr;
        let mut buf = vec![0u8; 1024];
        // SAFETY: buf is valid for buf.len() bytes; confstr writes at most
        // that many bytes including the terminating NUL.
        let n = unsafe {
            libc::confstr(
                libc::_CS_DARWIN_USER_TEMP_DIR,
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        };
        if n == 0 || n > buf.len() {
            return None;
        }
        let s = CStr::from_bytes_until_nul(&buf).ok()?.to_str().ok()?;
        let p = PathBuf::from(s);
        p.is_absolute().then_some(p)
    }
    #[cfg(windows)]
    {
        let p = std::env::temp_dir();
        p.is_absolute().then_some(p)
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let p = PathBuf::from(std::env::var_os("TMPDIR")?);
        let shared = ["/tmp", "/var/tmp"].iter().any(|s| p == Path::new(s));
        (p.is_absolute() && !shared).then_some(p)
    }
}

fn installer_extensions() -> &'static [&'static str] {
    match platform::CURRENT {
        Os::MacOs => &["dmg", "pkg", "mpkg", "xip"],
        Os::Windows => &["exe", "msi", "msix", "msixbundle"],
        // AppImages are applications, not installers: not listed.
        _ => &["deb", "rpm"],
    }
}

pub struct JunkModule {
    home: PathBuf,
    temp_dir: Option<PathBuf>,
    /// Installed apps, read on `refresh`; only used to give running owners
    /// their plain display names in the cleanup warning.
    apps: AppIndex,
    owner_cache: OwnerCache,
}

impl JunkModule {
    pub fn new(home: PathBuf) -> Self {
        Self {
            home,
            temp_dir: user_temp_dir(),
            apps: AppIndex::default(),
            owner_cache: OwnerCache::default(),
        }
    }

    /// For tests: explicit temp directory.
    pub fn with_temp_dir(home: PathBuf, temp_dir: Option<PathBuf>) -> Self {
        Self {
            home,
            temp_dir,
            apps: AppIndex::default(),
            owner_cache: OwnerCache::default(),
        }
    }

    /// For tests: explicit app index.
    pub fn with_apps(mut self, apps: AppIndex) -> Self {
        self.apps = apps;
        self
    }

    /// Plain name of the app behind a cache owner key: the installed app's
    /// name when the key matches one, else the key without updater suffix.
    fn owner_name(&self, key: &str) -> String {
        match self.apps.resolve(key) {
            (name, Some(_)) => name,
            _ => display_owner(key).to_string(),
        }
    }

    fn caches_dir(&self) -> PathBuf {
        platform::user_cache_dir(&self.home)
    }

    /// The scan targets and, for each cache root, the owner key used to
    /// detect a running app. Shared by the scan and by the pre-cleanup
    /// running-app check so both use the same owner logic.
    fn targets_with_owners(&self) -> (Vec<ScanTarget>, HashMap<PathBuf, Vec<String>>) {
        let mut targets = Vec::new();
        match platform::CURRENT {
            Os::MacOs => {
                self.app_cache_targets(&mut targets);
                self.log_targets(&mut targets);
            }
            Os::Linux => self.app_cache_targets(&mut targets),
            // %LOCALAPPDATA% holds application *data*, not just caches, so
            // only well-known cache folders are scanned on Windows.
            Os::Windows => self.windows_targets(&mut targets),
            Os::Other => {}
        }
        if let Some(tmp) = &self.temp_dir {
            temp_targets(tmp, &mut targets);
        }
        targets.push(
            ScanTarget::new(INSTALLERS, self.home.join("Downloads"), SafetyClass::Review)
                .max_depth(1)
                .extensions(installer_extensions())
                .with_reason("installer in Downloads; remove once the app is installed"),
        );
        let owners = targets
            .iter()
            .filter_map(|t| Some((t.root.clone(), vec![cache_owner(t)?.to_string()])))
            .collect();
        (targets, owners)
    }

    /// Builds the scan spec using the given running-app snapshot.
    pub fn prepare_scan_with(&self, running: RunningApps) -> ScanSpec {
        let (targets, _) = self.targets_with_owners();
        ScanSpec::new(targets, Some(Box::new(JunkClassifier { running })))
    }

    /// The apps that own the planned caches, as (name, owner keys). Roots
    /// that are not cache folders (logs, temp files, installers) or that the
    /// current layout no longer lists contribute nothing.
    fn owners_of(&self, items: &[PlannedItem]) -> Vec<Owner> {
        let roots: BTreeSet<PathBuf> = items.iter().map(|i| i.approved_root.clone()).collect();
        if roots.is_empty() {
            return Vec::new();
        }
        self.owner_cache.get_or_compute(roots.clone(), || {
            let (_, owners) = self.targets_with_owners();
            owners
                .into_iter()
                .filter(|(root, _)| roots.contains(root))
                .map(|(_, keys)| (self.owner_name(&keys[0]), keys))
                .collect()
        })
    }

    fn app_cache_targets(&self, out: &mut Vec<ScanTarget>) {
        let caches = self.caches_dir();
        let Ok(entries) = fs::read_dir(&caches) else {
            return;
        };
        let mut names: Vec<String> = entries
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        names.sort();
        for name in names {
            if (platform::CURRENT == Os::MacOs && is_apple_cache(&name))
                || dev_owned_cache_names()
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(&name))
                || other_module_caches().contains(&name.as_str())
            {
                continue;
            }
            let path = caches.join(&name);
            // A folder that contains another module's cache: descend one
            // level and skip the owned child.
            let owned_children: Vec<&str> = other_module_caches()
                .iter()
                .filter_map(|o| o.strip_prefix(&format!("{name}/")))
                .collect();
            if !owned_children.is_empty() {
                if let Ok(children) = fs::read_dir(&path) {
                    for child in children.flatten() {
                        let cname = child.file_name().to_string_lossy().into_owned();
                        if owned_children.contains(&cname.as_str()) {
                            continue;
                        }
                        out.push(app_cache_target(
                            &format!("{name}/{cname}"),
                            child.path(),
                            &cname,
                        ));
                    }
                }
                continue;
            }
            out.push(app_cache_target(&name, path, &name));
        }
    }

    fn windows_targets(&self, out: &mut Vec<ScanTarget>) {
        let local = platform::local_app_data(&self.home);
        out.push(
            ScanTarget::new(CRASH_REPORTS, local.join("CrashDumps"), SafetyClass::Safe)
                .review_if_newer_than(7 * DAY),
        );
        out.push(
            ScanTarget::new(APP_CACHES, local.join("D3DSCache"), SafetyClass::Safe)
                .with_context("DirectX shader cache"),
        );
        out.push(
            ScanTarget::new(
                APP_CACHES,
                local.join(r"Microsoft\Windows\INetCache"),
                SafetyClass::Review,
            )
            .with_context("Windows internet cache")
            .with_reason("shared web cache used by Windows components"),
        );
    }

    fn log_targets(&self, out: &mut Vec<ScanTarget>) {
        let logs = self.home.join("Library/Logs");
        let crash_dirs = ["DiagnosticReports", "CrashReporter"];
        if let Ok(entries) = fs::read_dir(&logs) {
            for e in entries.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if crash_dirs.contains(&name.as_str()) || name == "RustClean" {
                    continue;
                }
                out.push(
                    ScanTarget::new(LOGS, e.path(), SafetyClass::Safe)
                        .with_context(&name)
                        .review_if_newer_than(7 * DAY),
                );
            }
        }
        for dir in [
            logs.join("DiagnosticReports"),
            logs.join("CrashReporter"),
            self.home.join("Library/Application Support/CrashReporter"),
        ] {
            out.push(
                ScanTarget::new(CRASH_REPORTS, dir, SafetyClass::Safe)
                    .review_if_newer_than(7 * DAY),
            );
        }
    }
}

fn app_cache_target(label: &str, path: PathBuf, owner_name: &str) -> ScanTarget {
    let is_file = fs::symlink_metadata(&path).is_ok_and(|m| m.is_file());
    let (category, class, reason) = if is_updater_cache(owner_name) {
        (UPDATER_CACHES, SafetyClass::Safe, None)
    } else if is_file {
        (
            APP_CACHES,
            SafetyClass::Review,
            Some("loose file in Caches; owner unknown"),
        )
    } else if is_reverse_dns(owner_name)
        || (platform::CURRENT == Os::Linux && LINUX_SAFE_CACHES.contains(&owner_name))
    {
        (APP_CACHES, SafetyClass::Safe, None)
    } else {
        (
            APP_CACHES,
            SafetyClass::Review,
            Some("cache folder name does not identify its app"),
        )
    };
    let t = ScanTarget::new(category, path, class).with_context(label);
    match reason {
        Some(r) => t.with_reason(r),
        None => t,
    }
}

fn temp_targets(tmp: &Path, out: &mut Vec<ScanTarget>) {
    let Ok(entries) = fs::read_dir(tmp) else {
        return;
    };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        // Apple services and Finder's in-flight copies.
        if name.starts_with("com.apple.") || name == "TemporaryItems" {
            continue;
        }
        out.push(
            ScanTarget::new(TEMP_FILES, e.path(), SafetyClass::Review)
                .with_context(&name)
                .review_if_newer_than(3 * DAY)
                .with_reason("temporary file; may belong to a running app"),
        );
    }
}

/// The app a cache target belongs to: the last segment of its context for
/// application and updater caches (`Google/GoogleUpdater` → `GoogleUpdater`).
fn cache_owner(target: &ScanTarget) -> Option<&str> {
    if !matches!(target.category.as_str(), APP_CACHES | UPDATER_CACHES) {
        return None;
    }
    target
        .context
        .as_deref()
        .and_then(|c| c.rsplit('/').next())
        .filter(|o| !o.is_empty())
}

/// Raises caches of running apps to `Review`.
pub struct JunkClassifier {
    running: RunningApps,
}

impl Classifier for JunkClassifier {
    fn classify(&self, _path: &Path, _is_symlink: bool, target: &ScanTarget) -> Classification {
        if let Some(owner) = cache_owner(target)
            && let Some(app) = self.running.owner_running(owner)
        {
            return Classification::new(
                SafetyClass::Review,
                format!("owning app appears to be running ({app})"),
            );
        }
        Classification::new(SafetyClass::Safe, None)
    }
}

impl CleanupModule for JunkModule {
    fn title(&self) -> &str {
        "Junk Cleaner"
    }

    fn refresh(&mut self) {
        self.temp_dir = user_temp_dir();
        self.apps = AppIndex::installed(&self.home);
        self.owner_cache.clear();
    }

    fn is_available(&self) -> bool {
        true
    }

    fn details(&self) -> Vec<(String, String)> {
        let locations = match platform::CURRENT {
            Os::MacOs => {
                "~/Library/Caches, ~/Library/Logs, crash reports, ~/Downloads (installers)"
            }
            Os::Linux => "~/.cache, ~/Downloads (installers)",
            Os::Windows => {
                "Crash dumps, DirectX shader cache, internet cache, %TEMP%, Downloads (installers)"
            }
            Os::Other => "None on this platform",
        };
        let mut d = vec![("Locations".into(), locations.into())];
        if let Some(t) = &self.temp_dir {
            d.push(("Temporary folder".into(), t.display().to_string()));
        }
        d
    }

    fn notes(&self) -> Vec<String> {
        vec![
            match platform::CURRENT {
                Os::MacOs => "Apple system caches are managed by macOS and are not scanned.",
                Os::Windows => "Only known cache folders are scanned; application data in AppData is never touched.",
                _ => "Only your own cache folder is scanned; the shared /tmp is never touched.",
            }
            .into(),
            "Chrome and developer-tool caches appear in their own cleaners.".into(),
            "Caches of running apps, recent logs and temporary files are marked Review.".into(),
        ]
    }

    fn prepare_scan(&self) -> ScanSpec {
        self.prepare_scan_with(RunningApps::snapshot())
    }

    fn active_warning(&self) -> Option<String> {
        None
    }

    /// Names the running apps that own the planned caches. Fails open: when
    /// the process list cannot be read, no warning is raised. This is a
    /// point-in-time check; an app can still start between it and the move,
    /// which is why every file is re-validated before it is removed.
    fn active_warning_for(&self, items: &[PlannedItem]) -> Option<String> {
        let owners = self.owners_of(items);
        if owners.is_empty() {
            return None;
        }
        running_warning(&RunningApps::snapshot(), &owners)
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use rustclean_core::{CleanupPlan, Progress, RemovalMethod, ScanReport, Scanner};
    use rustclean_safety::ProtectionRules;
    use std::collections::HashSet;
    use std::fs::File;
    use std::time::SystemTime;

    fn write(path: &Path) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, b"data").unwrap();
    }

    fn age(path: &Path, days: u32) {
        File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(SystemTime::now() - days * DAY)
            .unwrap();
    }

    struct Fixture {
        _tmp: tempfile::TempDir,
        home: PathBuf,
        temp: PathBuf,
    }

    fn fixture() -> Fixture {
        let tmp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();
        let home = base.join("home");
        let temp = base.join("T");
        let c = home.join("Library/Caches");
        write(&c.join("com.apple.Safari/x"));
        write(&c.join("CloudKit/x"));
        write(&c.join("Google/Chrome/Default/Cache/f"));
        write(&c.join("Google/GoogleUpdater/f"));
        write(&c.join("Homebrew/downloads/f.tar.gz"));
        write(&c.join("com.postmanlabs.mac/blob"));
        write(&c.join("com.microsoft.VSCode/blob"));
        write(&c.join("com.microsoft.VSCode.ShipIt/update.zip"));
        write(&c.join("JNA/lib"));
        write(&c.join("picture.png"));
        let l = home.join("Library/Logs");
        write(&l.join("App/old.log"));
        age(&l.join("App/old.log"), 30);
        write(&l.join("App/new.log"));
        write(&l.join("DiagnosticReports/a.ips"));
        age(&l.join("DiagnosticReports/a.ips"), 30);
        write(&l.join("RustClean/operations.jsonl"));
        write(&home.join("Downloads/Setup.dmg"));
        write(&home.join("Downloads/report.pdf"));
        write(&home.join("Downloads/nested/Other.pkg"));
        write(&temp.join("com.apple.foo/x"));
        write(&temp.join("work/x"));
        age(&temp.join("work/x"), 10);
        Fixture {
            _tmp: tmp,
            home,
            temp,
        }
    }

    fn scan(f: &Fixture, running: RunningApps) -> ScanReport {
        let m = JunkModule::with_temp_dir(f.home.clone(), Some(f.temp.clone()));
        let spec = m.prepare_scan_with(running);
        Scanner::new(ProtectionRules::for_home(&f.home)).scan(
            spec.targets,
            spec.classifier.as_deref(),
            &Progress::new(),
        )
    }

    fn class_of(r: &ScanReport, suffix: &str) -> Option<SafetyClass> {
        r.candidates
            .iter()
            .find(|c| c.path.ends_with(suffix))
            .map(|c| c.class)
    }

    #[test]
    fn classification_rules() {
        let f = fixture();
        let r = scan(&f, RunningApps::default());
        // Excluded entirely.
        for skipped in [
            "com.apple.Safari/x",
            "CloudKit/x",
            "Google/Chrome/Default/Cache/f",
            "Homebrew/downloads/f.tar.gz",
            "RustClean/operations.jsonl",
            "Downloads/report.pdf",
            "nested/Other.pkg",
            "com.apple.foo/x",
        ] {
            assert_eq!(
                class_of(&r, skipped),
                None,
                "{skipped} should not be offered"
            );
        }
        assert_eq!(
            class_of(&r, "com.postmanlabs.mac/blob"),
            Some(SafetyClass::Safe)
        );
        assert_eq!(
            class_of(&r, "com.microsoft.VSCode.ShipIt/update.zip"),
            Some(SafetyClass::Safe)
        );
        assert_eq!(
            class_of(&r, "Google/GoogleUpdater/f"),
            Some(SafetyClass::Safe)
        );
        assert_eq!(class_of(&r, "JNA/lib"), Some(SafetyClass::Review));
        assert_eq!(class_of(&r, "picture.png"), Some(SafetyClass::Review));
        assert_eq!(class_of(&r, "App/old.log"), Some(SafetyClass::Safe));
        assert_eq!(class_of(&r, "App/new.log"), Some(SafetyClass::Review));
        assert_eq!(
            class_of(&r, "DiagnosticReports/a.ips"),
            Some(SafetyClass::Safe)
        );
        assert_eq!(
            class_of(&r, "Downloads/Setup.dmg"),
            Some(SafetyClass::Review)
        );
        assert_eq!(class_of(&r, "work/x"), Some(SafetyClass::Review));
    }

    #[test]
    fn running_app_caches_need_review() {
        let f = fixture();
        let r = scan(&f, RunningApps::from_parts(&["com.microsoft.VSCode"], &[]));
        assert_eq!(
            class_of(&r, "com.microsoft.VSCode/blob"),
            Some(SafetyClass::Review)
        );
        assert_eq!(
            class_of(&r, "com.microsoft.VSCode.ShipIt/update.zip"),
            Some(SafetyClass::Review)
        );
        assert_eq!(
            class_of(&r, "com.postmanlabs.mac/blob"),
            Some(SafetyClass::Safe)
        );
    }

    /// The plan items for the scanned files whose path ends with a suffix.
    fn plan_of(r: &ScanReport, suffixes: &[&str]) -> Vec<PlannedItem> {
        let picked = r
            .candidates
            .iter()
            .filter(|c| suffixes.iter().any(|s| c.path.ends_with(s)));
        let plan = CleanupPlan::from_selection(picked, RemovalMethod::Trash, false);
        assert_eq!(plan.items().len(), suffixes.len(), "{suffixes:?}");
        plan.items().to_vec()
    }

    fn warning(f: &Fixture, items: &[PlannedItem], running: RunningApps) -> Option<String> {
        let m = JunkModule::with_temp_dir(f.home.clone(), Some(f.temp.clone()));
        let owners = m.owners_of(items);
        running_warning(&running, &owners)
    }

    #[test]
    fn every_planned_root_is_a_rebuilt_target_root() {
        let f = fixture();
        let r = scan(&f, RunningApps::default());
        let plan = CleanupPlan::from_selection(
            r.candidates.iter().filter(|c| c.class.is_selectable()),
            RemovalMethod::Trash,
            false,
        );
        assert!(!plan.items().is_empty());
        let m = JunkModule::with_temp_dir(f.home.clone(), Some(f.temp.clone()));
        let (targets, owners) = m.targets_with_owners();
        let roots: HashSet<&Path> = targets.iter().map(|t| t.root.as_path()).collect();
        for item in plan.items() {
            assert!(roots.contains(item.approved_root.as_path()), "{item:?}");
        }
        assert!(owners.contains_key(&f.home.join("Library/Caches/com.microsoft.VSCode")));
    }

    #[test]
    fn running_owner_of_a_planned_cache_is_named_once() {
        let f = fixture();
        let r = scan(&f, RunningApps::default());
        // The app and its updater cache are one owner.
        let items = plan_of(
            &r,
            &[
                "com.microsoft.VSCode/blob",
                "com.microsoft.VSCode.ShipIt/update.zip",
            ],
        );
        let running = RunningApps::from_parts(&["com.microsoft.VSCode"], &[]);
        let w = warning(&f, &items, running).expect("owner is running");
        assert!(w.starts_with("com.microsoft.VSCode is running."), "{w}");
        // Other apps running: no warning.
        let other = RunningApps::from_parts(&["com.example.other"], &["finder"]);
        assert_eq!(warning(&f, &items, other), None);
    }

    #[test]
    fn owners_are_named_by_installed_app_else_by_stripped_key() {
        let f = fixture();
        let r = scan(&f, RunningApps::default());
        let items = plan_of(
            &r,
            &[
                "com.microsoft.VSCode/blob",
                "com.microsoft.VSCode.ShipIt/update.zip",
                "com.postmanlabs.mac/blob",
            ],
        );
        let m = JunkModule::with_temp_dir(f.home.clone(), Some(f.temp.clone())).with_apps(
            AppIndex::from_pairs(&[("Visual Studio Code", "com.microsoft.VSCode")]),
        );
        let running =
            RunningApps::from_parts(&["com.microsoft.VSCode", "com.postmanlabs.mac"], &[]);
        let w = running_warning(&running, &m.owners_of(&items)).unwrap();
        assert!(
            w.starts_with("com.postmanlabs.mac and Visual Studio Code are running."),
            "{w}"
        );
        assert_eq!(
            m.owner_name("com.microsoft.VSCode.ShipIt"),
            "Visual Studio Code"
        );
        assert_eq!(m.owner_name("foo-updater"), "foo");
    }

    #[test]
    fn owners_are_found_once_per_plan() {
        use std::sync::atomic::Ordering;
        let f = fixture();
        let r = scan(&f, RunningApps::default());
        let m = JunkModule::with_temp_dir(f.home.clone(), Some(f.temp.clone()));
        let items = plan_of(&r, &["com.microsoft.VSCode/blob"]);
        let first = m.owners_of(&items);
        assert_eq!(m.owners_of(&items), first);
        assert_eq!(m.owner_cache.computed.load(Ordering::Relaxed), 1);
        let other = plan_of(&r, &["com.postmanlabs.mac/blob"]);
        m.owners_of(&other);
        assert_eq!(m.owner_cache.computed.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn unrelated_selection_and_empty_snapshot_raise_no_warning() {
        let f = fixture();
        let r = scan(&f, RunningApps::default());
        let running = RunningApps::from_parts(&["com.microsoft.VSCode"], &[]);
        // Postman is not running, and logs, installers and temp files have
        // no owner at all.
        let items = plan_of(
            &r,
            &[
                "com.postmanlabs.mac/blob",
                "App/old.log",
                "Downloads/Setup.dmg",
                "work/x",
            ],
        );
        assert_eq!(warning(&f, &items, running.clone()), None);
        let vscode = plan_of(&r, &["com.microsoft.VSCode/blob"]);
        assert_eq!(warning(&f, &vscode, RunningApps::default()), None);
        assert_eq!(warning(&f, &[], running), None);
    }

    #[test]
    fn name_helpers() {
        assert!(is_reverse_dns("com.postmanlabs.mac"));
        assert!(is_reverse_dns("dev.kdrag0n.MacVirt"));
        assert!(!is_reverse_dns("JNA"));
        assert!(!is_reverse_dns("node-gyp"));
        assert!(is_updater_cache("antigravity-updater"));
        assert!(is_updater_cache("com.mongodb.compass.ShipIt"));
        assert!(is_apple_cache("com.apple.bird"));
        assert!(is_apple_cache("geoservices"));
        assert!(!is_apple_cache("com.google.GoogleUpdater"));
    }

    #[test]
    fn user_temp_dir_is_under_var_folders() {
        let t = user_temp_dir().expect("confstr temp dir");
        assert!(
            t.to_string_lossy().contains("/var/folders/"),
            "{}",
            t.display()
        );
    }

    #[test]
    fn rule_6_guard_protects_data_and_credential_files_in_junk() {
        let f = fixture();
        let c = f.home.join("Library/Caches/com.postmanlabs.mac");
        let guarded = ["x.sqlite", "store.db", "disk.vmdk", "id_rsa", "logins.json"];
        for g in guarded {
            write(&c.join(g));
        }
        write(&f.home.join("Library/Logs/App/credentials.log"));
        age(&f.home.join("Library/Logs/App/credentials.log"), 30);
        write(&f.temp.join("work/proj/.git/objects/a"));
        age(&f.temp.join("work/proj/.git/objects/a"), 10);
        let r = scan(&f, RunningApps::default());
        for g in guarded
            .iter()
            .chain(["credentials.log", "proj/.git/objects/a"].iter())
        {
            let c = r
                .candidates
                .iter()
                .find(|c| c.path.ends_with(g))
                .unwrap_or_else(|| panic!("{g} missing"));
            assert_eq!(c.class, SafetyClass::Protected, "{g}");
            assert!(c.reason.is_some(), "{g}");
        }
        let plan = CleanupPlan::from_selection(r.candidates.iter(), RemovalMethod::Trash, true);
        for g in guarded {
            assert!(!plan.items().iter().any(|i| i.path.ends_with(g)), "{g}");
        }
        // The neighbouring cache file is still selectable.
        assert!(
            plan.items()
                .iter()
                .any(|i| i.path.ends_with("com.postmanlabs.mac/blob"))
        );
    }
}
