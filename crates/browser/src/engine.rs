//! Detection, scan targets and protection shared by every browser in the
//! [`BrowserSpec`](crate::spec::BrowserSpec) table.
//!
//! Protection model, from outermost to innermost:
//!
//! 1. Only explicitly known cache locations become scan targets.
//! 2. Inside the browser's user-data directory, [`BrowserClassifier`]
//!    allowlists those same cache locations; anything else is `Unknown`.
//! 3. A denylist of user-data names (bookmarks, passwords, history,
//!    cookies, extensions, preferences, ...) is always `Protected`, even if
//!    it somehow appears inside a cache location. The list is shared, so it
//!    applies to every browser.
//! 4. Only regular files are ever removed, so profile directories and the
//!    user-data directory itself are never deleted.
//! 5. A browser whose layout is not verified on a real machine
//!    (`verified: false`) never offers anything as `Safe`: every candidate
//!    is raised to at least `Review`.

use std::fs;
use std::path::{Path, PathBuf};

use rustclean_core::{Classification, Classifier, SafetyClass, ScanTarget};

use crate::spec::BrowserSpec;

pub const HTTP_CACHE: &str = "HTTP cache";
pub const CODE_CACHE: &str = "Code cache";
pub const GPU_CACHE: &str = "GPU cache";
pub const SHADER_CACHE: &str = "Shader cache";
pub const SERVICE_WORKER_CACHE: &str = "Service worker cache";
pub const TEMPORARY: &str = "Temporary browser data";
pub const LOGS: &str = "Browser logs";

/// Cache locations relative to a profile directory inside the user-data dir.
const PROFILE_CACHES: &[(&str, &str, SafetyClass)] = &[
    ("Cache", HTTP_CACHE, SafetyClass::Safe),
    ("Code Cache", CODE_CACHE, SafetyClass::Safe),
    ("GPUCache", GPU_CACHE, SafetyClass::Safe),
    ("DawnCache", GPU_CACHE, SafetyClass::Safe),
    ("DawnGraphiteCache", GPU_CACHE, SafetyClass::Safe),
    ("DawnWebGPUCache", GPU_CACHE, SafetyClass::Safe),
    // Offline data for web apps; removing it can break offline use until
    // the site is revisited, so it needs review.
    (
        "Service Worker/CacheStorage",
        SERVICE_WORKER_CACHE,
        SafetyClass::Review,
    ),
    (
        "Service Worker/ScriptCache",
        SERVICE_WORKER_CACHE,
        SafetyClass::Review,
    ),
];

/// Cache locations relative to the user-data directory root.
const ROOT_CACHES: &[(&str, &str, SafetyClass)] = &[
    ("ShaderCache", SHADER_CACHE, SafetyClass::Safe),
    ("GrShaderCache", SHADER_CACHE, SafetyClass::Safe),
    ("GraphiteDawnCache", SHADER_CACHE, SafetyClass::Safe),
    ("chrome_debug.log", LOGS, SafetyClass::Safe),
    // Crash reports may be useful for diagnosing problems.
    ("Crashpad/completed", LOGS, SafetyClass::Review),
];

/// Names inside a browser's data that must never be removed, for every
/// browser in the table. Matched case-insensitively against every path
/// component (SQLite `-journal`, `-wal` and `-shm` siblings included).
/// Never shorten this list.
pub const PROTECTED_NAMES: &[&str] = &[
    "Bookmarks",
    "Bookmarks.bak",
    "Login Data",
    "Login Data For Account",
    "History",
    "Archived History",
    "Cookies",
    "Extension Cookies",
    "Network",
    "Extensions",
    "Extension State",
    "Extension Rules",
    "Extension Scripts",
    "Local Extension Settings",
    "Sync Extension Settings",
    "Managed Extension Settings",
    "Preferences",
    "Secure Preferences",
    "Local State",
    "Web Data",
    "Sessions",
    "Current Session",
    "Last Session",
    "Local Storage",
    "Session Storage",
    "IndexedDB",
    "Sync Data",
    "Favicons",
    "Top Sites",
    "Shortcuts",
    "Visited Links",
    "Accounts",
    "Account Web Data",
];

pub fn is_protected_name(name: &str) -> bool {
    let base = name
        .strip_suffix("-journal")
        .or_else(|| name.strip_suffix("-wal"))
        .or_else(|| name.strip_suffix("-shm"))
        .unwrap_or(name);
    PROTECTED_NAMES.iter().any(|p| p.eq_ignore_ascii_case(base))
}

pub fn is_profile_dir_name(name: &str) -> bool {
    name == "Default"
        || name == "Guest Profile"
        || name == "System Profile"
        || name
            .strip_prefix("Profile ")
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Raises `class` to at least `Review` for a browser that is not verified.
fn floor(spec: &BrowserSpec, class: SafetyClass) -> SafetyClass {
    if spec.verified {
        class
    } else {
        class.max(SafetyClass::Review)
    }
}

fn unverified_reason(spec: &BrowserSpec) -> String {
    format!(
        "{} support has not been checked on a real machine yet, so every file needs review",
        spec.short
    )
}

fn target(
    spec: &BrowserSpec,
    category: &str,
    root: PathBuf,
    class: SafetyClass,
    context: Option<&str>,
) -> ScanTarget {
    let mut t = ScanTarget::new(category, root, floor(spec, class));
    if let Some(c) = context {
        t = t.with_context(c);
    }
    if !spec.verified {
        t = t.with_reason(unverified_reason(spec));
    }
    t
}

/// A browser profile ("Default", "Profile 1", ...).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserProfile {
    /// Directory name, e.g. "Profile 1".
    pub dir_name: String,
    /// Name shown in the browser, read from `Local State` if available.
    pub display_name: Option<String>,
    /// `<user data>/<dir_name>`
    pub data_dir: PathBuf,
    /// `<cache dir>/<dir_name>`
    pub cache_dir: PathBuf,
}

impl BrowserProfile {
    pub fn label(&self) -> String {
        match &self.display_name {
            Some(name) if name != &self.dir_name => format!("{name} ({})", self.dir_name),
            _ => self.dir_name.clone(),
        }
    }
}

/// A detected browser installation.
#[derive(Debug, Clone)]
pub struct BrowserInstallation {
    pub spec: &'static BrowserSpec,
    /// Location of the `.app` bundle or executable, if found.
    pub app_bundle: Option<PathBuf>,
    pub user_data_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub profiles: Vec<BrowserProfile>,
}

impl std::fmt::Debug for BrowserSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrowserSpec").field("id", &self.id).finish()
    }
}

impl BrowserInstallation {
    /// Detects `spec` for the user with the given home directory. Returns
    /// `None` when the browser is unsupported on this platform, or when
    /// neither the application nor any of its data exists.
    pub fn detect(spec: &'static BrowserSpec, home: &Path) -> Option<Self> {
        let user_data_dir = spec.user_data_dir(home)?;
        let cache_dir = spec.cache_dir(home)?;
        let app_bundle = spec
            .install_candidates(home)
            .into_iter()
            .find(|p| p.exists());
        if app_bundle.is_none() && !user_data_dir.is_dir() && !cache_dir.is_dir() {
            return None;
        }
        let profiles = detect_profiles(&user_data_dir, &cache_dir);
        Some(Self {
            spec,
            app_bundle,
            user_data_dir,
            cache_dir,
            profiles,
        })
    }

    /// Scan targets covering every known cache location. Only returns
    /// locations; existence is checked by the scanner.
    pub fn scan_targets(&self) -> Vec<ScanTarget> {
        scan_targets(
            self.spec,
            &self.user_data_dir,
            &self.cache_dir,
            &self.profiles,
        )
    }

    pub fn classifier(&self) -> BrowserClassifier {
        BrowserClassifier::new(
            self.spec,
            self.user_data_dir.clone(),
            self.cache_dir.clone(),
        )
    }
}

/// Scan targets for `spec`, from already-detected directories.
pub fn scan_targets(
    spec: &BrowserSpec,
    user_data_dir: &Path,
    cache_dir: &Path,
    profiles: &[BrowserProfile],
) -> Vec<ScanTarget> {
    let mut targets = Vec::new();
    for p in profiles {
        let label = p.label();
        let ctx = Some(label.as_str());
        // HTTP and code caches live in the platform cache directory
        // (inside the profile on Windows).
        targets.push(target(
            spec,
            HTTP_CACHE,
            p.cache_dir.join("Cache"),
            SafetyClass::Safe,
            ctx,
        ));
        targets.push(target(
            spec,
            CODE_CACHE,
            p.cache_dir.join("Code Cache"),
            SafetyClass::Safe,
            ctx,
        ));
        for (rel, category, class) in PROFILE_CACHES {
            targets.push(target(spec, category, p.data_dir.join(rel), *class, ctx));
        }
        // Anything else under the profile's cache directory is temporary by
        // convention, but unrecognised: review it. Chrome only, and not on
        // Windows, where that directory is the profile itself.
        let separate_cache_dir = cache_dir != user_data_dir;
        if let Some(entries) = (spec.temporary_sweep && separate_cache_dir)
            .then(|| fs::read_dir(&p.cache_dir).ok())
            .flatten()
        {
            for entry in entries.flatten() {
                let name = entry.file_name();
                if name == "Cache" || name == "Code Cache" {
                    continue;
                }
                targets.push(target(
                    spec,
                    TEMPORARY,
                    entry.path(),
                    SafetyClass::Review,
                    ctx,
                ));
            }
        }
    }
    for (rel, category, class) in ROOT_CACHES {
        targets.push(target(
            spec,
            category,
            user_data_dir.join(rel),
            *class,
            None,
        ));
    }
    targets
}

fn detect_profiles(user_data_dir: &Path, cache_dir: &Path) -> Vec<BrowserProfile> {
    let display_names = read_profile_names(user_data_dir);
    let mut names: Vec<String> = [user_data_dir, cache_dir]
        .iter()
        .filter_map(|d| fs::read_dir(d).ok())
        .flat_map(|it| it.flatten())
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| is_profile_dir_name(n))
        .collect();
    names.sort();
    names.dedup();
    names
        .into_iter()
        .map(|dir_name| BrowserProfile {
            display_name: display_names.get(&dir_name).cloned(),
            data_dir: user_data_dir.join(&dir_name),
            cache_dir: cache_dir.join(&dir_name),
            dir_name,
        })
        .collect()
}

/// Reads profile display names from `Local State` (read-only, best effort).
fn read_profile_names(user_data_dir: &Path) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    let Ok(text) = fs::read_to_string(user_data_dir.join("Local State")) else {
        return out;
    };
    let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) else {
        tracing::debug!("could not parse browser Local State");
        return out;
    };
    if let Some(cache) = json
        .pointer("/profile/info_cache")
        .and_then(|v| v.as_object())
    {
        for (dir, info) in cache {
            if let Some(name) = info.get("name").and_then(|n| n.as_str()) {
                out.insert(dir.clone(), name.to_string());
            }
        }
    }
    out
}

/// Domain classifier enforcing a browser's protection rules.
pub struct BrowserClassifier {
    spec: &'static BrowserSpec,
    user_data_dir: PathBuf,
    cache_dir: PathBuf,
}

impl BrowserClassifier {
    pub fn new(spec: &'static BrowserSpec, user_data_dir: PathBuf, cache_dir: PathBuf) -> Self {
        Self {
            spec,
            user_data_dir,
            cache_dir,
        }
    }

    fn is_allowlisted_in_user_data(rel: &Path) -> bool {
        let mut comps = rel.components();
        let Some(first) = comps.next().and_then(|c| c.as_os_str().to_str()) else {
            return false;
        };
        if ROOT_CACHES.iter().any(|(p, _, _)| rel.starts_with(p)) {
            return true;
        }
        if is_profile_dir_name(first) {
            let inside = comps.as_path();
            return PROFILE_CACHES
                .iter()
                .any(|(p, _, _)| inside.starts_with(p) && inside != Path::new(p));
        }
        false
    }
}

impl Classifier for BrowserClassifier {
    fn classify(&self, path: &Path, _is_symlink: bool, target: &ScanTarget) -> Classification {
        let short = self.spec.short;
        let (base, in_user_data) = if let Ok(rel) = path.strip_prefix(&self.user_data_dir) {
            (rel, true)
        } else if let Ok(rel) = path.strip_prefix(&self.cache_dir) {
            (rel, false)
        } else {
            return Classification::new(
                SafetyClass::Unknown,
                format!("not inside a {short} data location"),
            );
        };

        if let Some(name) = base
            .components()
            .filter_map(|c| c.as_os_str().to_str())
            .find(|n| is_protected_name(n))
        {
            return Classification::new(
                SafetyClass::Protected,
                format!("{short} user data ({name}) is never removed"),
            );
        }
        if in_user_data && !Self::is_allowlisted_in_user_data(base) {
            return Classification::new(
                SafetyClass::Unknown,
                format!("not a recognised {short} cache location"),
            );
        }
        let class = floor(self.spec, target.default_class);
        if class != target.default_class {
            return Classification::new(class, unverified_reason(self.spec));
        }
        Classification::new(class, None)
    }
}

/// Whether a process with exactly this (main process) name is running, for
/// any user.
pub fn is_process_running(name: &str) -> bool {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};
    let mut sys = System::new();
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::nothing());
    sys.processes().values().any(|p| p.name() == name)
}

/// Whether the main process of `spec` is running.
pub fn is_running(spec: &BrowserSpec) -> bool {
    spec.process_name.is_some_and(is_process_running)
}
