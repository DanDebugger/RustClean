//! App Caches: every cache an application keeps, grouped **per app**, so the
//! user can see what each app stores and clear one app's cache (or several)
//! in one step.
//!
//! Sources (macOS):
//! * `~/Library/Caches/<bundle-id or name>` — the same folders the Junk
//!   Cleaner lists under "Application caches", shown here per app.
//! * `~/Library/Containers/<bundle-id>/Data/Library/Caches` — caches of
//!   sandboxed (App Store) apps. Not covered by any other module.
//! * `~/Library/Application Support/<App>/{Cache, Code Cache, GPUCache, …}`
//!   — Chromium disk caches of Electron apps (Slack, VS Code, Discord, …).
//!   Only used when the folder carries Chromium's `Local State` /
//!   `Preferences` marker, so arbitrary folders named "Cache" are ignored.
//!
//! On Linux `~/.cache/<app>` and `~/.config/<App>/<chromium cache>` are used.
//!
//! On Windows only the Electron/Chromium rule applies, to
//! `%APPDATA%\<App>\{Cache, Code Cache, GPUCache, …}` (Electron's default
//! user-data folder). `%LOCALAPPDATA%` is never scanned here, because it
//! mixes caches with app data and nothing there identifies a cache safely.
//!
//! Rules are those of the Junk Cleaner: Apple caches, developer-tool caches
//! and Chrome are excluded; only reverse-DNS, updater and Chromium caches
//! are `Safe`; anything whose owning app is running is raised to `Review`.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use rustclean_core::{
    Classification, Classifier, CleanupModule, PlannedItem, Progress, SafetyClass, ScanReport,
    ScanSpec, ScanTarget,
};
use rustclean_safety::{Os, platform};

use crate::developer::dev_owned_cache_names;
use crate::junk::{
    LINUX_SAFE_CACHES, is_apple_cache, is_reverse_dns, is_updater_cache, other_module_caches,
};
use crate::running_apps::{Owner, OwnerCache, RunningApps, running_warning};

/// Chromium/Electron cache folders directly under an app's data folder.
/// All are disk caches Chromium rebuilds on demand.
pub const CHROMIUM_CACHE_DIRS: &[&str] = &[
    "Cache",
    "Code Cache",
    "GPUCache",
    "DawnCache",
    "DawnGraphiteCache",
    "DawnWebGPUCache",
    "GrShaderCache",
    "ShaderCache",
];

/// Files Chromium writes into its user-data folder; their presence is what
/// identifies an Electron/Chromium app.
const CHROMIUM_MARKERS: &[&str] = &["Local State", "Preferences"];

/// Application-data folders never inspected here: browsers have their own
/// module (or are not supported yet) and RustClean never touches itself.
const SKIPPED_APP_DATA: &[&str] = &[
    "Google",
    "Chromium",
    "BraveSoftware",
    "Microsoft Edge",
    "Vivaldi",
    "Arc",
    "Firefox",
    "RustClean",
    "rustclean",
];

/// Extra Windows folders under `%APPDATA%`: browsers and vendor folders whose
/// caches belong to another module or are not ours to judge. (Chrome keeps
/// its data in `%LOCALAPPDATA%\Google\Chrome`, which is not scanned here;
/// the entry is defensive.)
const WINDOWS_SKIPPED_APP_DATA: &[&str] = &[
    "Microsoft",
    "Mozilla",
    "Opera Software",
    "Opera",
    "Brave-Browser",
];

/// Which cache sources apply on an OS. A pure function so the Windows
/// decision is testable on every platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Sources {
    /// `platform::user_cache_dir` folders (`~/Library/Caches`, `~/.cache`).
    user_caches: bool,
    /// Sandboxed app containers (macOS only).
    containers: bool,
    /// Chromium disk caches inside the app-data folder.
    chromium: bool,
}

fn sources_for(os: Os) -> Sources {
    match os {
        Os::MacOs => Sources {
            user_caches: true,
            containers: true,
            chromium: true,
        },
        Os::Linux => Sources {
            user_caches: true,
            containers: false,
            chromium: true,
        },
        // `%LOCALAPPDATA%` (the Windows user cache dir) mixes caches with app
        // data, so only Electron/Chromium caches in `%APPDATA%` are offered.
        Os::Windows => Sources {
            user_caches: false,
            containers: false,
            chromium: true,
        },
        Os::Other => Sources {
            user_caches: false,
            containers: false,
            chromium: false,
        },
    }
}

fn is_skipped_app_data(os: Os, name: &str) -> bool {
    SKIPPED_APP_DATA
        .iter()
        .chain(if os == Os::Windows {
            WINDOWS_SKIPPED_APP_DATA
        } else {
            &[]
        })
        .any(|s| s.eq_ignore_ascii_case(name))
}

/// Where a cache folder was found; shown as the file's "Source".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    UserCaches,
    Container,
    Chromium,
}

/// Maps bundle identifiers and folder names to installed apps' names.
#[derive(Debug, Default, Clone)]
pub struct AppIndex {
    /// lowercase bundle id → (display name, bundle id)
    by_bundle: HashMap<String, (String, String)>,
    /// lowercase app name → (display name, bundle id)
    by_name: HashMap<String, (String, Option<String>)>,
    /// Lowercase names shared by apps with different bundle ids. Such a name
    /// resolves to no id, so a folder named for it is never credited to
    /// whichever app happened to be listed last.
    ambiguous: std::collections::HashSet<String>,
}

impl AppIndex {
    /// Reads installed `.app` bundles (macOS). Read-only.
    pub fn installed(home: &Path) -> Self {
        if platform::CURRENT == Os::MacOs {
            Self::from_installed(&rustclean_apps::installed_apps(home))
        } else {
            Self::default()
        }
    }

    /// The index of an app list the caller already read, so it is read once.
    pub fn from_installed(apps: &[rustclean_apps::InstalledApp]) -> Self {
        let mut idx = Self::default();
        for app in apps {
            idx.add(&app.name, app.bundle_id.as_deref());
        }
        idx
    }

    /// For tests: explicit (name, bundle id) pairs.
    pub fn from_pairs(pairs: &[(&str, &str)]) -> Self {
        let mut idx = Self::default();
        for (name, id) in pairs {
            idx.add(name, Some(id));
        }
        idx
    }

    fn add(&mut self, name: &str, bundle_id: Option<&str>) {
        if let Some(id) = bundle_id {
            self.by_bundle
                .insert(id.to_lowercase(), (name.to_string(), id.to_string()));
        }
        let key = name.to_lowercase();
        let id = bundle_id.map(str::to_string);
        // Only two different ids make a name ambiguous; an entry without an
        // id merges with one that has it.
        let mut id = id;
        if let Some((_, existing)) = self.by_name.get(&key) {
            match (existing, &id) {
                (Some(a), Some(b)) if a != b => {
                    self.ambiguous.insert(key.clone());
                }
                (Some(_), None) => id = existing.clone(),
                _ => {}
            }
        }
        if self.ambiguous.contains(&key) {
            id = None;
        }
        self.by_name.insert(key, (name.to_string(), id));
    }

    /// Display name and bundle id of the app owning a cache folder `key`
    /// (a bundle id such as `com.foo.App.ShipIt`, or an app name).
    /// Unknown owners keep their folder name.
    pub fn resolve(&self, key: &str) -> (String, Option<String>) {
        let lower = key.to_lowercase();
        let mut base = lower.as_str();
        for suffix in [".shipit", "-updater", "_updater", ".updater"] {
            if let Some(s) = base.strip_suffix(suffix) {
                base = s;
            }
        }
        if let Some((name, id)) = self.by_bundle.get(base) {
            return (name.clone(), Some(id.clone()));
        }
        // A helper or sub-cache of an app: `com.foo.App.helper`. The longest
        // matching bundle id wins.
        if let Some((name, id)) = self
            .by_bundle
            .iter()
            .filter(|(id, _)| base.starts_with(&format!("{id}.")))
            .max_by_key(|(id, _)| id.len())
            .map(|(_, v)| v)
        {
            return (name.clone(), Some(id.clone()));
        }
        if let Some((name, id)) = self.by_name.get(base) {
            return (name.clone(), id.clone());
        }
        (pretty_name(key, base.len()), None)
    }
}

/// Bundle-id parts that say nothing about which app it is.
const GENERIC_PARTS: &[&str] = &[
    "mac", "macos", "osx", "app", "desktop", "helper", "client", "agent", "shipit", "updater",
];

/// Readable name for an app that is not installed (or not found):
/// `us.zoom.updater` → "Zoom", `com.postmanlabs.mac` → "Postmanlabs".
/// Other names are kept as they are. `base_len` is the length of `key`
/// without its updater suffix.
fn pretty_name(key: &str, base_len: usize) -> String {
    let base = &key[..base_len.min(key.len())];
    if !is_reverse_dns(base) {
        return key.to_string();
    }
    let part = base
        .split('.')
        .skip(1)
        .filter(|p| !p.is_empty() && !GENERIC_PARTS.contains(&p.to_lowercase().as_str()))
        .last();
    match part {
        Some(p) => {
            let mut c = p.chars();
            match c.next() {
                Some(f) if p.chars().all(|ch| !ch.is_uppercase()) => {
                    f.to_uppercase().chain(c).collect()
                }
                _ => p.to_string(),
            }
        }
        None => key.to_string(),
    }
}

/// One cache location attributed to an app.
#[derive(Debug, Clone)]
struct Found {
    app: String,
    /// Strings used to detect whether the owning app is running.
    owner_keys: Vec<String>,
    target: ScanTarget,
}

pub struct AppCachesModule {
    home: PathBuf,
    apps: AppIndex,
    owner_cache: OwnerCache,
}

impl AppCachesModule {
    pub fn new(home: PathBuf) -> Self {
        // Installed apps are read on `refresh`, which runs before each scan,
        // so start-up stays fast.
        Self {
            home,
            apps: AppIndex::default(),
            owner_cache: OwnerCache::default(),
        }
    }

    /// For tests: explicit app index.
    pub fn with_apps(home: PathBuf, apps: AppIndex) -> Self {
        Self {
            home,
            apps,
            owner_cache: OwnerCache::default(),
        }
    }

    /// Where apps keep their user data: `~/Library/Application Support`,
    /// `$XDG_CONFIG_HOME` or `%APPDATA%` (Electron's default `userData`).
    fn app_data_root(&self) -> Option<PathBuf> {
        sources_for(platform::CURRENT)
            .chromium
            .then(|| platform::roaming_app_data(&self.home))
    }

    /// The scan targets (one per cache folder, sorted by app) and, for each
    /// root, the keys that identify its owning app. Shared by the scan and by
    /// the pre-cleanup running-app check so both use the same owner logic.
    pub(crate) fn targets_with_owners(&self) -> (Vec<ScanTarget>, HashMap<PathBuf, Vec<String>>) {
        let mut found = Vec::new();
        let sources = sources_for(platform::CURRENT);
        if sources.user_caches {
            self.user_cache_targets(&mut found);
        }
        if sources.containers {
            self.container_targets(&mut found);
        }
        if let Some(root) = self.app_data_root() {
            self.chromium_targets(&root, platform::CURRENT, &mut found);
        }
        found.sort_by(|a, b| {
            a.app
                .to_lowercase()
                .cmp(&b.app.to_lowercase())
                .then_with(|| a.target.root.cmp(&b.target.root))
        });
        let owners = found
            .iter()
            .map(|f| (f.target.root.clone(), f.owner_keys.clone()))
            .collect();
        let targets = found.into_iter().map(|f| f.target).collect();
        (targets, owners)
    }

    /// Builds the scan spec using the given running-app snapshot.
    pub fn prepare_scan_with(&self, running: RunningApps) -> ScanSpec {
        let (targets, owners) = self.targets_with_owners();
        let mut spec = ScanSpec::new(
            targets,
            Some(Box::new(AppCacheClassifier { running, owners })),
        );
        spec.post_process = Some(Box::new(order_apps_by_size));
        spec
    }

    /// The apps that own the planned files, as (app name, owner keys). A
    /// plan root the current layout no longer lists contributes nothing.
    fn owners_of(&self, items: &[PlannedItem]) -> Vec<Owner> {
        let roots: BTreeSet<PathBuf> = items.iter().map(|i| i.approved_root.clone()).collect();
        if roots.is_empty() {
            return Vec::new();
        }
        self.owner_cache.get_or_compute(roots.clone(), || {
            let (targets, mut owners) = self.targets_with_owners();
            targets
                .into_iter()
                .filter(|t| roots.contains(&t.root))
                .filter_map(|t| Some((t.category, owners.remove(&t.root)?)))
                .collect()
        })
    }

    /// The warning for `items` given a way to take the process snapshot. The
    /// owners come from the cache, so a repeat ask costs one snapshot.
    fn warning_with(
        &self,
        items: &[PlannedItem],
        snapshot: impl FnOnce() -> RunningApps,
    ) -> Option<String> {
        let owners = self.owners_of(items);
        if owners.is_empty() {
            return None;
        }
        running_warning(&snapshot(), &owners)
    }

    fn found(&self, key: &str, source: Source, root: PathBuf, label: &str) -> Found {
        let (app, bundle_id) = self.apps.resolve(key);
        let (class, reason) = match source {
            Source::Chromium => (SafetyClass::Safe, None),
            _ if is_updater_cache(key) || is_reverse_dns(key) => (SafetyClass::Safe, None),
            _ if platform::CURRENT == Os::Linux && LINUX_SAFE_CACHES.contains(&key) => {
                (SafetyClass::Safe, None)
            }
            _ => (
                SafetyClass::Review,
                Some("cache folder name does not identify its app"),
            ),
        };
        let context = match source {
            Source::UserCaches => format!("App cache folder · {label}"),
            Source::Container => format!("Sandboxed app container · {label}"),
            Source::Chromium => format!("Electron/Chromium cache · {label}"),
        };
        let mut target = ScanTarget::new(&app, root, class).with_context(context);
        if let Some(r) = reason {
            target = target.with_reason(r);
        }
        // Only facts are used to detect a running owner: the folder name and,
        // when the app was found installed, its name and bundle id. A guessed
        // display name ("Notes" from com.example.Notes) must not match an
        // unrelated running app (Apple Notes).
        let mut owner_keys = vec![key.to_string()];
        if let Some(id) = bundle_id {
            owner_keys.push(app.clone());
            owner_keys.push(id);
        }
        Found {
            app,
            owner_keys,
            target,
        }
    }

    fn user_cache_targets(&self, out: &mut Vec<Found>) {
        let caches = platform::user_cache_dir(&self.home);
        for name in dir_names(&caches) {
            if (platform::CURRENT == Os::MacOs && is_apple_cache(&name))
                || dev_owned_cache_names()
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(&name))
                || name.eq_ignore_ascii_case("RustClean")
            {
                continue;
            }
            let path = caches.join(&name);
            // Only folders: a loose file has no identifiable owner.
            if !fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
                continue;
            }
            // A vendor folder holding another module's cache (Google/Chrome):
            // offer the other children individually.
            let owned: Vec<&str> = other_module_caches()
                .iter()
                .filter_map(|o| o.strip_prefix(&format!("{name}/")))
                .collect();
            if other_module_caches().contains(&name.as_str()) {
                continue;
            }
            if !owned.is_empty() {
                for child in dir_names(&path) {
                    if owned.contains(&child.as_str()) {
                        continue;
                    }
                    let label = format!("{name}/{child}");
                    out.push(self.found(&child, Source::UserCaches, path.join(&child), &label));
                }
                continue;
            }
            out.push(self.found(&name, Source::UserCaches, path, &name));
        }
    }

    fn container_targets(&self, out: &mut Vec<Found>) {
        let containers = self.home.join("Library/Containers");
        for id in dir_names(&containers) {
            if is_apple_cache(&id) || !is_reverse_dns(&id) {
                continue;
            }
            let caches = containers.join(&id).join("Data/Library/Caches");
            if fs::symlink_metadata(&caches).is_ok_and(|m| m.is_dir()) {
                out.push(self.found(&id, Source::Container, caches, &id));
            }
        }
    }

    /// Chromium disk caches of Electron apps under `root`.
    ///
    /// Partial-deletion rule: Chromium treats these folders purely as a
    /// disk cache and rebuilds the index and entries on demand, so removing
    /// any subset of their files is harmless (the same assumption already
    /// holds on macOS and Linux). Only the cache folders in
    /// `CHROMIUM_CACHE_DIRS` are listed, never cookies, IndexedDB or storage.
    fn chromium_targets(&self, root: &Path, os: Os, out: &mut Vec<Found>) {
        for name in dir_names(root) {
            if is_skipped_app_data(os, &name) || is_apple_cache(&name) {
                continue;
            }
            let app_dir = root.join(&name);
            // Windows: `Local State` only. `%APPDATA%` holds many non-Electron
            // apps, and a bare `Preferences` file is too generic to identify
            // Chromium there; Electron always writes `Local State`.
            let markers: &[&str] = if os == Os::Windows {
                &["Local State"]
            } else {
                CHROMIUM_MARKERS
            };
            let is_chromium = markers
                .iter()
                .any(|m| fs::symlink_metadata(app_dir.join(m)).is_ok_and(|md| md.is_file()));
            if !is_chromium {
                continue;
            }
            for dir in CHROMIUM_CACHE_DIRS {
                let p = app_dir.join(dir);
                if fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir()) {
                    out.push(self.found(&name, Source::Chromium, p, &format!("{name}/{dir}")));
                }
            }
        }
    }
}

/// Sorted entry names of a directory; empty if it cannot be read.
fn dir_names(dir: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    names.sort();
    names
}

/// Lists apps (categories) largest first. Only reorders `targets`; files
/// and their classification are left untouched.
fn order_apps_by_size(mut report: ScanReport, _: &Progress) -> ScanReport {
    let mut size: HashMap<&str, u64> = HashMap::new();
    for c in &report.candidates {
        *size.entry(c.category.as_str()).or_default() += c.disk_usage;
    }
    let size: HashMap<String, u64> = size.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
    report.targets.sort_by(|a, b| {
        let sa = size.get(&a.category).copied().unwrap_or(0);
        let sb = size.get(&b.category).copied().unwrap_or(0);
        sb.cmp(&sa).then_with(|| a.category.cmp(&b.category))
    });
    report
}

/// Raises caches of running apps to `Review`.
struct AppCacheClassifier {
    running: RunningApps,
    owners: HashMap<PathBuf, Vec<String>>,
}

impl Classifier for AppCacheClassifier {
    fn classify(&self, _path: &Path, _is_symlink: bool, target: &ScanTarget) -> Classification {
        let running = self
            .owners
            .get(&target.root)
            .into_iter()
            .flatten()
            .find_map(|k| self.running.owner_running(k));
        match running {
            Some(app) => Classification::new(
                SafetyClass::Review,
                format!("owning app appears to be running ({app}); quit it first"),
            ),
            None => Classification::new(SafetyClass::Safe, None),
        }
    }
}

impl CleanupModule for AppCachesModule {
    fn title(&self) -> &str {
        "App Caches"
    }

    fn refresh(&mut self) {
        self.apps = AppIndex::installed(&self.home);
        self.owner_cache.clear();
    }

    fn is_available(&self) -> bool {
        let s = sources_for(platform::CURRENT);
        s.user_caches || s.chromium
    }

    fn details(&self) -> Vec<(String, String)> {
        let locations = match platform::CURRENT {
            Os::MacOs => {
                "~/Library/Caches, sandboxed app containers (~/Library/Containers/…/Caches), Electron app caches in ~/Library/Application Support"
            }
            Os::Linux => "~/.cache, Electron app caches in ~/.config",
            Os::Windows => "Electron app caches in %APPDATA%",
            _ => "Not supported on this platform",
        };
        vec![
            ("Locations".into(), locations.into()),
            ("Grouped by".into(), "Application (largest first)".into()),
        ]
    }

    fn notes(&self) -> Vec<String> {
        let mut notes = vec![
            "Tick an app in the list to clear its whole cache; apps rebuild caches when needed."
                .into(),
            "Caches of running apps are marked Review: quit the app first for a clean result."
                .into(),
            "Apple, browser and developer-tool caches are not listed here.".into(),
        ];
        if platform::CURRENT == Os::Windows {
            notes.push(
                "Only Electron/Chromium caches are listed. Other caches in %LOCALAPPDATA% are not, because that folder mixes caches with app data."
                    .into(),
            );
        } else {
            notes.push(
                "~/Library/Caches folders also appear in Junk Cleaner (grouped by type); cleaning in either place is the same."
                    .into(),
            );
        }
        if platform::CURRENT == Os::MacOs {
            notes.push(
                "macOS may ask once for permission to read other apps' containers; declining only hides those caches."
                    .into(),
            );
        }
        notes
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
        self.warning_with(items, RunningApps::snapshot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_bundle_ids_helpers_updaters_and_names() {
        let idx = AppIndex::from_pairs(&[
            ("Slack", "com.tinyspeck.slackmacgap"),
            ("Visual Studio Code", "com.microsoft.VSCode"),
        ]);
        assert_eq!(idx.resolve("com.tinyspeck.slackmacgap").0, "Slack");
        assert_eq!(idx.resolve("com.tinyspeck.slackmacgap.ShipIt").0, "Slack");
        assert_eq!(
            idx.resolve("com.microsoft.VSCode.helper").0,
            "Visual Studio Code"
        );
        assert_eq!(idx.resolve("slack").0, "Slack");
        assert_eq!(
            idx.resolve("Slack").1.as_deref(),
            Some("com.tinyspeck.slackmacgap")
        );
        // Unknown owners get a readable name; a partial id is not a match.
        assert_eq!(idx.resolve("com.micro"), ("Micro".to_string(), None));
        assert_eq!(idx.resolve("us.zoom.updater").0, "Zoom");
        assert_eq!(idx.resolve("com.postmanlabs.mac").0, "Postmanlabs");
        assert_eq!(idx.resolve("com.example.NotesApp").0, "NotesApp");
        assert_eq!(idx.resolve("JNA").0, "JNA");
        assert_eq!(idx.resolve("GoogleUpdater").0, "GoogleUpdater");
    }

    #[test]
    fn a_name_without_an_id_merges_with_the_same_name_that_has_one() {
        for pairs in [
            [("A", None), ("A", Some("com.x.A"))],
            [("A", Some("com.x.A")), ("A", None)],
        ] {
            let mut idx = AppIndex::default();
            for (n, id) in pairs {
                idx.add(n, id);
            }
            assert_eq!(
                idx.resolve("a"),
                ("A".to_string(), Some("com.x.A".to_string())),
                "{pairs:?}"
            );
        }
        // A third app with another id still makes it ambiguous.
        let mut idx = AppIndex::default();
        idx.add("A", None);
        idx.add("A", Some("com.x.A"));
        idx.add("A", Some("com.y.A"));
        assert_eq!(idx.resolve("a").1, None);
    }

    #[test]
    fn a_name_shared_by_two_apps_resolves_to_no_bundle_id() {
        let idx = AppIndex::from_pairs(&[
            ("Notes", "com.a.Notes"),
            ("Notes", "com.b.Notes"),
            ("Notes", "com.c.Notes"),
        ]);
        assert_eq!(idx.resolve("Notes"), ("Notes".to_string(), None));
        // Bundle-id lookups are unaffected.
        assert_eq!(
            idx.resolve("com.b.Notes"),
            ("Notes".to_string(), Some("com.b.Notes".to_string()))
        );
        // The same app listed twice is not ambiguous.
        let one = AppIndex::from_pairs(&[("Notes", "com.a.Notes"), ("Notes", "com.a.Notes")]);
        assert_eq!(one.resolve("notes").1.as_deref(), Some("com.a.Notes"));
    }

    fn touch(path: &Path) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, b"x").unwrap();
    }

    fn roots(found: &[Found]) -> Vec<PathBuf> {
        found.iter().map(|f| f.target.root.clone()).collect()
    }

    /// Fake `%APPDATA%`, canonicalised (macOS temp dirs are symlinked).
    fn roaming_fixture() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap().join("Roaming");
        touch(&root.join("Slack/Local State"));
        touch(&root.join("Slack/Cache/Cache_Data/f_0001"));
        touch(&root.join("Slack/Code Cache/js/a"));
        touch(&root.join("Slack/IndexedDB/x"));
        touch(&root.join("discord/Local State"));
        touch(&root.join("discord/GPUCache/data_0"));
        // Windows: a bare `Preferences` file does not identify Chromium.
        touch(&root.join("PrefsOnly/Preferences"));
        touch(&root.join("PrefsOnly/Cache/settings.dat"));
        touch(&root.join("Code/Local State"));
        touch(&root.join("Code/Cache/f"));
        // No marker: a folder called "Cache" is not enough.
        touch(&root.join("SomeTool/Cache/important.dat"));
        // Skipped vendor/browser folders, even with markers.
        for skipped in [
            "Microsoft",
            "Mozilla",
            "Opera Software",
            "Google",
            "RustClean",
        ] {
            touch(&root.join(skipped).join("Local State"));
            touch(&root.join(skipped).join("Cache/f"));
        }
        touch(&root.join("loose-file"));
        (tmp, root)
    }

    #[test]
    fn windows_finds_electron_caches_only() {
        let (_tmp, root) = roaming_fixture();
        let m = AppCachesModule::with_apps(root.clone(), AppIndex::default());
        let mut found = Vec::new();
        m.chromium_targets(&root, Os::Windows, &mut found);
        let mut got = roots(&found);
        got.sort();
        let mut want = vec![
            root.join("Slack/Cache"),
            root.join("Slack/Code Cache"),
            root.join("discord/GPUCache"),
            root.join("Code/Cache"),
        ];
        want.sort();
        assert_eq!(got, want);
        assert!(
            found
                .iter()
                .all(|f| f.target.default_class == SafetyClass::Safe)
        );
        let slack = found.iter().find(|f| f.app == "Slack").unwrap();
        assert_eq!(slack.owner_keys, vec!["Slack".to_string()]);
    }

    #[test]
    fn windows_skip_list_is_case_insensitive_and_windows_only() {
        assert!(is_skipped_app_data(Os::Windows, "microsoft"));
        assert!(is_skipped_app_data(Os::Windows, "Opera Software"));
        assert!(is_skipped_app_data(Os::Windows, "Google"));
        assert!(!is_skipped_app_data(Os::Windows, "Slack"));
        // macOS behaviour is unchanged: "Microsoft" is not skipped there.
        assert!(!is_skipped_app_data(Os::MacOs, "Microsoft"));
        assert!(is_skipped_app_data(Os::MacOs, "Google"));
    }

    #[test]
    fn windows_never_scans_the_user_cache_dir() {
        let w = sources_for(Os::Windows);
        assert!(!w.user_caches);
        assert!(!w.containers);
        assert!(w.chromium);
        assert!(sources_for(Os::MacOs).user_caches && sources_for(Os::MacOs).containers);
        assert!(sources_for(Os::Linux).user_caches && !sources_for(Os::Linux).containers);
        assert_eq!(
            sources_for(Os::Other),
            Sources {
                user_caches: false,
                containers: false,
                chromium: false
            }
        );
    }

    #[test]
    fn running_windows_app_raises_cache_to_review() {
        let (_tmp, root) = roaming_fixture();
        let m = AppCachesModule::with_apps(root.clone(), AppIndex::default());
        let mut found = Vec::new();
        m.chromium_targets(&root, Os::Windows, &mut found);
        let owners: HashMap<PathBuf, Vec<String>> = found
            .iter()
            .map(|f| (f.target.root.clone(), f.owner_keys.clone()))
            .collect();
        let c = AppCacheClassifier {
            running: RunningApps::from_parts(&[], &["Slack.exe", "Discord.exe"]),
            owners,
        };
        let class_of = |dir: &str| {
            let t = found
                .iter()
                .find(|f| f.target.root == root.join(dir))
                .unwrap();
            c.classify(&t.target.root, false, &t.target).class
        };
        assert_eq!(class_of("Slack/Cache"), SafetyClass::Review);
        assert_eq!(class_of("discord/GPUCache"), SafetyClass::Review);
        assert_eq!(class_of("Code/Cache"), SafetyClass::Safe);
    }

    #[test]
    fn windows_exe_process_names_make_the_owner_running() {
        let (_tmp, root) = roaming_fixture();
        let m = AppCachesModule::with_apps(root.clone(), AppIndex::default());
        let mut found = Vec::new();
        m.chromium_targets(&root, Os::Windows, &mut found);
        let owners: Vec<(String, Vec<String>)> = found
            .iter()
            .map(|f| (f.app.clone(), f.owner_keys.clone()))
            .collect();
        let running = RunningApps::from_parts(&[], &["Slack.exe", "Discord.exe"]);
        let w = running_warning(&running, &owners).unwrap();
        // Slack has two cache folders but is named once.
        assert!(w.starts_with("discord and Slack are running."), "{w}");
        assert!(!w.contains("Code"));
        let only_code = [("Code".to_string(), vec!["Code".to_string()])];
        assert_eq!(running_warning(&running, &only_code), None);
    }

    #[test]
    fn reorders_categories_by_size() {
        let t = |c: &str| ScanTarget::new(c, PathBuf::from(format!("/x/{c}")), SafetyClass::Safe);
        let report = ScanReport {
            targets: vec![t("A"), t("B")],
            candidates: vec![rustclean_core::Candidate {
                path: PathBuf::from("/x/B/f"),
                size: 10,
                disk_usage: 10,
                category: "B".into(),
                context: None,
                class: SafetyClass::Safe,
                reason: None,
                fingerprint: rustclean_safety::FileFingerprint {
                    size: 10,
                    modified: None,
                    inode: 1,
                    device: 1,
                },
                target_root: PathBuf::from("/x/B"),
            }],
            ..Default::default()
        };
        let r = order_apps_by_size(report, &Progress::new());
        let order: Vec<_> = r.by_category().into_iter().map(|c| c.category).collect();
        assert_eq!(order, vec!["B"]);
        assert_eq!(r.targets[0].category, "B");
    }
}

#[cfg(all(test, target_os = "macos"))]
mod macos_tests {
    use super::*;
    use rustclean_core::{CleanupPlan, RemovalMethod, Scanner};
    use rustclean_safety::ProtectionRules;

    fn write(path: &Path, bytes: usize) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, vec![1u8; bytes]).unwrap();
    }

    fn fixture() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(tmp.path()).unwrap().join("home");
        let c = home.join("Library/Caches");
        write(&c.join("com.tinyspeck.slackmacgap/blob"), 100);
        write(&c.join("com.tinyspeck.slackmacgap.ShipIt/update.zip"), 50);
        write(&c.join("com.apple.Safari/x"), 10);
        write(&c.join("Google/Chrome/Default/Cache/f"), 10);
        write(&c.join("Google/GoogleUpdater/f"), 10);
        write(&c.join("Homebrew/downloads/x.tar.gz"), 10);
        write(&c.join("JNA/lib"), 10);
        write(&c.join("loose.png"), 10);
        let k = home.join("Library/Containers");
        write(
            &k.join("com.example.Notes/Data/Library/Caches/thumb.bin"),
            30,
        );
        write(&k.join("com.example.Notes/Data/Documents/note.txt"), 30);
        write(&k.join("com.apple.mail/Data/Library/Caches/x"), 10);
        let s = home.join("Library/Application Support");
        write(&s.join("Slack/Local State"), 1);
        write(&s.join("Slack/Cache/Cache_Data/f_0001"), 400);
        write(&s.join("Slack/GPUCache/data_0"), 20);
        write(&s.join("Slack/IndexedDB/x"), 20);
        write(&s.join("Slack/Cookies"), 5);
        // Not Chromium: a folder called "Cache" is not enough.
        write(&s.join("SomeTool/Cache/important.dat"), 10);
        write(&s.join("Google/Chrome/Local State"), 1);
        write(&s.join("Google/Chrome/Default/Cache/f"), 10);
        (tmp, home)
    }

    fn scan(home: &Path, running: RunningApps) -> ScanReport {
        let m = AppCachesModule::with_apps(
            home.to_path_buf(),
            AppIndex::from_pairs(&[("Slack", "com.tinyspeck.slackmacgap")]),
        );
        let spec = m.prepare_scan_with(running);
        let r = Scanner::new(ProtectionRules::for_home(home)).scan(
            spec.targets,
            spec.classifier.as_deref(),
            &Progress::new(),
        );
        (spec.post_process.unwrap())(r, &Progress::new())
    }

    fn items_of(r: &ScanReport, suffixes: &[&str]) -> Vec<PlannedItem> {
        let picked = r
            .candidates
            .iter()
            .filter(|c| suffixes.iter().any(|s| c.path.ends_with(s)));
        let plan = CleanupPlan::from_selection(picked, RemovalMethod::Trash, false);
        assert_eq!(plan.items().len(), suffixes.len(), "{suffixes:?}");
        plan.items().to_vec()
    }

    fn module(home: &Path) -> AppCachesModule {
        AppCachesModule::with_apps(
            home.to_path_buf(),
            AppIndex::from_pairs(&[("Slack", "com.tinyspeck.slackmacgap")]),
        )
    }

    fn warning(home: &Path, items: &[PlannedItem], running: RunningApps) -> Option<String> {
        running_warning(&running, &module(home).owners_of(items))
    }

    #[test]
    fn every_planned_root_is_a_rebuilt_target_root() {
        let (_tmp, home) = fixture();
        let r = scan(&home, RunningApps::default());
        let plan = CleanupPlan::from_selection(
            r.candidates.iter().filter(|c| c.class.is_selectable()),
            RemovalMethod::Trash,
            false,
        );
        assert!(!plan.items().is_empty());
        let (targets, owners) = module(&home).targets_with_owners();
        for item in plan.items() {
            assert!(
                targets.iter().any(|t| t.root == item.approved_root),
                "{:?}",
                item.approved_root
            );
            assert!(owners.contains_key(&item.approved_root));
        }
    }

    #[test]
    fn running_owner_of_planned_files_is_named() {
        let (_tmp, home) = fixture();
        let r = scan(&home, RunningApps::default());
        // Slack's three cache folders are one owner, named once.
        let slack = items_of(
            &r,
            &[
                "com.tinyspeck.slackmacgap/blob",
                "com.tinyspeck.slackmacgap.ShipIt/update.zip",
                "Slack/Cache/Cache_Data/f_0001",
            ],
        );
        let w = warning(&home, &slack, RunningApps::from_parts(&[], &["slack"])).unwrap();
        assert!(w.starts_with("Slack is running."), "{w}");
        // Running by bundle id alone is enough.
        let by_id = RunningApps::from_parts(&["com.tinyspeck.slackmacgap"], &[]);
        assert!(warning(&home, &slack, by_id).is_some());
        // Something else running: no warning.
        let other = RunningApps::from_parts(&["com.example.other"], &["finder"]);
        assert_eq!(warning(&home, &slack, other), None);
    }

    #[test]
    fn unrelated_selection_and_empty_snapshot_raise_no_warning() {
        let (_tmp, home) = fixture();
        let r = scan(&home, RunningApps::default());
        let running = RunningApps::from_parts(&[], &["slack"]);
        let jna = items_of(&r, &["JNA/lib"]);
        assert_eq!(warning(&home, &jna, running.clone()), None);
        // A failed process listing must not block the cleanup.
        let slack = items_of(&r, &["Slack/Cache/Cache_Data/f_0001"]);
        assert_eq!(warning(&home, &slack, RunningApps::default()), None);
        assert_eq!(warning(&home, &[], running), None);
    }

    #[test]
    fn ambiguous_name_folder_still_warns_for_a_running_process_of_that_name() {
        let tmp = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(tmp.path()).unwrap().join("home");
        write(&home.join("Library/Caches/Notes/f"), 5);
        let m = AppCachesModule::with_apps(
            home.clone(),
            AppIndex::from_pairs(&[("Notes", "com.a.Notes"), ("Notes", "com.b.Notes")]),
        );
        let r = scan(&home, RunningApps::default());
        let items = items_of(&r, &["Notes/f"]);
        let (_, owners) = m.targets_with_owners();
        // Only the folder's own key; no id is credited.
        assert_eq!(owners.values().next().unwrap(), &vec!["Notes".to_string()]);
        let w = running_warning(
            &RunningApps::from_parts(&[], &["notes"]),
            &m.owners_of(&items),
        );
        assert!(w.unwrap().starts_with("Notes is running."));
        let none = RunningApps::from_parts(&["com.a.notes"], &["finder"]);
        assert_eq!(running_warning(&none, &m.owners_of(&items)), None);
    }

    #[test]
    fn owners_are_found_once_per_plan_while_the_warning_follows_the_snapshot() {
        use std::sync::atomic::Ordering;
        let (_tmp, home) = fixture();
        let r = scan(&home, RunningApps::default());
        let m = module(&home);
        let slack = items_of(&r, &["Slack/Cache/Cache_Data/f_0001"]);
        let up = || RunningApps::from_parts(&[], &["slack"]);
        let down = || RunningApps::from_parts(&[], &["finder"]);
        assert!(m.warning_with(&slack, up).is_some());
        assert_eq!(m.warning_with(&slack, down), None, "snapshot is fresh");
        assert!(m.warning_with(&slack, up).is_some());
        assert_eq!(m.owner_cache.computed.load(Ordering::Relaxed), 1);
        // A smaller or different plan is looked up again; refresh clears.
        let jna = items_of(&r, &["JNA/lib"]);
        assert_eq!(m.warning_with(&jna, up), None);
        assert_eq!(m.owner_cache.computed.load(Ordering::Relaxed), 2);
        m.owner_cache.clear();
        assert!(m.warning_with(&slack, up).is_some());
        assert_eq!(m.owner_cache.computed.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn guessed_app_name_does_not_match_apple_notes() {
        let (_tmp, home) = fixture();
        let r = scan(&home, RunningApps::default());
        let notes = items_of(&r, &["Caches/thumb.bin"]);
        let apple_notes = RunningApps::from_parts(&["com.apple.notes"], &["Notes"]);
        assert_eq!(warning(&home, &notes, apple_notes), None);
        let own = RunningApps::from_parts(&["com.example.Notes"], &[]);
        assert!(warning(&home, &notes, own).unwrap().starts_with("Notes is"));
    }

    #[test]
    fn more_than_three_running_owners_are_summarised() {
        let tmp = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(tmp.path()).unwrap().join("home");
        let ids = ["alpha", "bravo", "charlie", "delta", "echo"];
        for id in ids {
            write(&home.join(format!("Library/Caches/com.vendor.{id}/f")), 5);
        }
        let r = scan(&home, RunningApps::default());
        let all = CleanupPlan::from_selection(&r.candidates, RemovalMethod::Trash, false);
        assert_eq!(all.items().len(), 5);
        let bundle_ids: Vec<String> = ids.iter().map(|i| format!("com.vendor.{i}")).collect();
        let bundle_ids: Vec<&str> = bundle_ids.iter().map(String::as_str).collect();
        let running = RunningApps::from_parts(&bundle_ids, &[]);
        let w = warning(&home, all.items(), running).unwrap();
        assert!(
            w.starts_with("Alpha, Bravo, Charlie and 2 more are running."),
            "{w}"
        );
    }

    fn find<'a>(r: &'a ScanReport, suffix: &str) -> Option<&'a rustclean_core::Candidate> {
        r.candidates.iter().find(|c| c.path.ends_with(suffix))
    }

    #[test]
    fn groups_caches_per_app_and_skips_everything_else() {
        let (_tmp, home) = fixture();
        let r = scan(&home, RunningApps::default());
        for (suffix, app, class) in [
            ("com.tinyspeck.slackmacgap/blob", "Slack", SafetyClass::Safe),
            (
                "com.tinyspeck.slackmacgap.ShipIt/update.zip",
                "Slack",
                SafetyClass::Safe,
            ),
            ("Slack/Cache/Cache_Data/f_0001", "Slack", SafetyClass::Safe),
            ("Slack/GPUCache/data_0", "Slack", SafetyClass::Safe),
            ("Caches/thumb.bin", "Notes", SafetyClass::Safe),
            ("JNA/lib", "JNA", SafetyClass::Review),
        ] {
            let c = find(&r, suffix).unwrap_or_else(|| panic!("{suffix} missing"));
            assert_eq!(c.category, app, "{suffix}");
            assert_eq!(c.class, class, "{suffix}");
        }
        for skipped in [
            "com.apple.Safari/x",
            "Google/Chrome/Default/Cache/f",
            "Homebrew/downloads/x.tar.gz",
            "loose.png",
            "Documents/note.txt",
            "com.apple.mail/Data/Library/Caches/x",
            "Slack/IndexedDB/x",
            "Slack/Cookies",
            "Slack/Local State",
            "SomeTool/Cache/important.dat",
        ] {
            assert!(find(&r, skipped).is_none(), "{skipped} must not be offered");
        }
        // Google's other caches (its updater) are still offered.
        assert!(find(&r, "Google/GoogleUpdater/f").is_some());
        // Largest app first.
        assert_eq!(r.by_category()[0].category, "Slack");
    }

    #[test]
    fn running_app_caches_need_review() {
        let (_tmp, home) = fixture();
        let r = scan(&home, RunningApps::from_parts(&[], &["slack"]));
        for suffix in [
            "com.tinyspeck.slackmacgap/blob",
            "Slack/Cache/Cache_Data/f_0001",
        ] {
            let c = find(&r, suffix).unwrap();
            assert_eq!(c.class, SafetyClass::Review, "{suffix}");
            assert!(c.reason.as_deref().unwrap().contains("running"));
        }
        assert_eq!(
            find(&r, "Caches/thumb.bin").unwrap().class,
            SafetyClass::Safe
        ); // Regression: the guessed name "Notes" must not match a running
        // "Notes" process (Apple Notes).
        let r = scan(&home, RunningApps::from_parts(&[], &["notes"]));
        assert_eq!(
            find(&r, "Caches/thumb.bin").unwrap().class,
            SafetyClass::Safe
        );
    }

    #[test]
    fn rule_6_guard_protects_data_and_credential_files_in_app_caches() {
        let (_tmp, home) = fixture();
        let k = home.join("Library/Containers/com.example.Notes/Data/Library/Caches");
        let guarded = [
            "notes.sqlite",
            "store.db",
            "disk.vmdk",
            "credentials.json",
            "id_rsa",
        ];
        for g in guarded {
            write(&k.join(g), 5);
        }
        let s = home.join("Library/Application Support");
        write(&s.join("Slack/Cache/Cache_Data/logins.json"), 5);
        write(&s.join("Slack/Cache/Cache_Data/key4.db"), 5);
        let r = scan(&home, RunningApps::default());
        for g in guarded.iter().chain(["logins.json", "key4.db"].iter()) {
            let c = find(&r, g).unwrap_or_else(|| panic!("{g} missing"));
            assert_eq!(c.class, SafetyClass::Protected, "{g}");
            assert!(c.reason.is_some(), "{g}");
        }
        // Neighbouring cache files stay selectable and the guarded ones
        // never enter a plan.
        let picked = r.candidates.iter();
        let plan = CleanupPlan::from_selection(picked, RemovalMethod::Trash, false);
        for g in guarded {
            assert!(
                !plan.items().iter().any(|i| i.path.ends_with(g)),
                "{g} planned"
            );
        }
        assert!(
            plan.items()
                .iter()
                .any(|i| i.path.ends_with("Caches/thumb.bin"))
        );
        assert!(
            plan.items()
                .iter()
                .any(|i| i.path.ends_with("Slack/Cache/Cache_Data/f_0001"))
        );
    }

    #[test]
    fn a_scoped_plan_stays_in_the_apps_roots_and_warns_only_for_that_app() {
        use crate::app_scope::AppKey;
        let (_tmp, home) = fixture();
        let c = home.join("Library/Caches");
        write(&c.join("com.hnc.Discord/blob"), 10);
        // Files that must stay protected wherever they sit in a cache.
        let guarded = [
            "com.tinyspeck.slackmacgap/.env",
            "com.tinyspeck.slackmacgap/.netrc",
            "com.tinyspeck.slackmacgap/credentials.json",
            "com.tinyspeck.slackmacgap/state.sqlite-journal",
            "com.tinyspeck.slackmacgap/key4.db",
        ];
        for g in guarded {
            write(&c.join(g), 5);
        }
        let r = scan(&home, RunningApps::default());
        let found = module(&home).roots_for(&AppKey {
            name: "Slack".into(),
            bundle_id: Some("com.tinyspeck.slackmacgap".into()),
        });
        assert!(!found.exact.is_empty());
        let in_scope = |p: &Path| found.exact.iter().chain(&found.by_name).any(|r| p == r);
        let scoped = r
            .candidates
            .iter()
            .filter(|c| in_scope(&c.target_root) && c.class.is_selectable());
        let plan = CleanupPlan::from_selection(scoped, RemovalMethod::Trash, false);
        assert!(!plan.items().is_empty());
        for item in plan.items() {
            assert!(in_scope(&item.approved_root), "{:?}", item.path);
            assert!(!item.path.starts_with(c.join("com.hnc.Discord")));
            for g in guarded {
                assert!(!item.path.ends_with(g), "{g} planned");
            }
        }
        for g in guarded {
            let cand = find(&r, g).unwrap_or_else(|| panic!("{g} missing"));
            assert_eq!(cand.class, SafetyClass::Protected, "{g}");
        }
        // Slack and Discord both run: the warning names Slack only.
        let running = RunningApps::from_parts(&["com.hnc.Discord"], &["slack"]);
        let w = module(&home)
            .warning_with(plan.items(), || running)
            .expect("Slack is running");
        assert!(w.starts_with("Slack is running."), "{w}");
        assert!(!w.contains("Discord"), "{w}");
        // Discord alone running: nothing in this plan belongs to it.
        let only = RunningApps::from_parts(&["com.hnc.Discord"], &["discord"]);
        assert_eq!(module(&home).warning_with(plan.items(), || only), None);
    }
}
