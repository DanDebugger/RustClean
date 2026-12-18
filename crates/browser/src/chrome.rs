//! Google Chrome: the first entry of the browser table.
//!
//! The scan, classifier and protected-name list are shared with every other
//! browser (see `engine`); this module keeps Chrome's own paths and the
//! Chrome-named wrappers the rest of the workspace uses.

use std::path::{Path, PathBuf};

use rustclean_core::ScanTarget;
use rustclean_safety::{Os, platform};

use crate::engine::{self, BrowserInstallation};
pub use crate::engine::{
    CODE_CACHE, GPU_CACHE, HTTP_CACHE, LOGS, SERVICE_WORKER_CACHE, SHADER_CACHE, TEMPORARY,
    is_profile_dir_name,
};
use crate::spec::CHROME;

// Used by the tests below through `super::*` (they do not run on Windows).
#[cfg(all(test, not(windows)))]
use rustclean_core::{Classifier, SafetyClass};
#[cfg(all(test, not(windows)))]
use std::fs;

/// The main browser process name (helpers are "Google Chrome Helper ...").
pub const CHROME_PROCESS_NAME: &str = if cfg!(target_os = "macos") {
    "Google Chrome"
} else if cfg!(windows) {
    "chrome.exe"
} else {
    "chrome"
};

/// Chrome's user-data directory for this platform.
pub fn user_data_dir(home: &Path) -> PathBuf {
    match platform::CURRENT {
        Os::MacOs => home.join("Library/Application Support/Google/Chrome"),
        Os::Windows => platform::local_app_data(home).join(r"Google\Chrome\User Data"),
        _ => xdg_config(home).join("google-chrome"),
    }
}

/// Chrome's disk-cache directory. On Windows the caches live inside the
/// user-data directory, so this is the same path.
pub fn cache_dir(home: &Path) -> PathBuf {
    match platform::CURRENT {
        Os::MacOs => home.join("Library/Caches/Google/Chrome"),
        Os::Windows => user_data_dir(home),
        _ => platform::user_cache_dir(home).join("google-chrome"),
    }
}

fn xdg_config(home: &Path) -> PathBuf {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| home.join(".config"))
}

/// Where the browser itself may be installed.
pub(crate) fn install_candidates(home: &Path) -> Vec<PathBuf> {
    match platform::CURRENT {
        Os::MacOs => vec![
            PathBuf::from("/Applications/Google Chrome.app"),
            home.join("Applications/Google Chrome.app"),
        ],
        Os::Windows => {
            let mut v: Vec<PathBuf> = ["ProgramFiles", "ProgramFiles(x86)"]
                .iter()
                .filter_map(std::env::var_os)
                .map(|p| PathBuf::from(p).join(r"Google\Chrome\Application\chrome.exe"))
                .collect();
            v.push(platform::local_app_data(home).join(r"Google\Chrome\Application\chrome.exe"));
            v
        }
        _ => vec![
            PathBuf::from("/opt/google/chrome/chrome"),
            PathBuf::from("/usr/bin/google-chrome"),
            PathBuf::from("/usr/bin/google-chrome-stable"),
        ],
    }
}

/// A Chrome profile ("Default", "Profile 1", ...).
pub type ChromeProfile = engine::BrowserProfile;

/// Domain classifier enforcing Chrome's protection rules.
pub type ChromeClassifier = engine::BrowserClassifier;

#[derive(Debug, Clone)]
pub struct ChromeInstallation {
    /// Location of `Google Chrome.app`, if found.
    pub app_bundle: Option<PathBuf>,
    pub user_data_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub profiles: Vec<ChromeProfile>,
}

impl ChromeInstallation {
    /// Detects Chrome for the user with the given home directory. Returns
    /// `None` when neither the app bundle nor any Chrome data exists.
    pub fn detect(home: &Path) -> Option<Self> {
        BrowserInstallation::detect(&CHROME, home).map(|b| Self {
            app_bundle: b.app_bundle,
            user_data_dir: b.user_data_dir,
            cache_dir: b.cache_dir,
            profiles: b.profiles,
        })
    }

    /// Scan targets covering every known Chrome cache location. Only
    /// returns locations; existence is checked by the scanner.
    pub fn scan_targets(&self) -> Vec<ScanTarget> {
        engine::scan_targets(
            &CHROME,
            &self.user_data_dir,
            &self.cache_dir,
            &self.profiles,
        )
    }

    pub fn classifier(&self) -> ChromeClassifier {
        ChromeClassifier::new(&CHROME, self.user_data_dir.clone(), self.cache_dir.clone())
    }
}

/// Whether the main Google Chrome process is running for any user.
pub fn is_chrome_running() -> bool {
    engine::is_process_running(CHROME_PROCESS_NAME)
}

// Fixtures model the macOS/Linux layout (separate cache directory).
#[cfg(all(test, not(windows)))]
mod tests {
    use super::*;
    use rustclean_core::{Progress, Scanner};
    use rustclean_safety::ProtectionRules;

    struct FakeHome {
        _tmp: tempfile::TempDir,
        home: PathBuf,
    }

    fn write(path: &Path, bytes: usize) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, vec![7u8; bytes]).unwrap();
    }

    /// A realistic Chrome layout with both cache and precious data.
    fn fake_home() -> FakeHome {
        let tmp = tempfile::tempdir().unwrap();
        let home = platform::canonicalize(tmp.path()).unwrap();
        let ud = user_data_dir(&home);
        let cd = cache_dir(&home);
        write_local_state(&ud);
        for profile in ["Default", "Profile 1"] {
            let p = ud.join(profile);
            for precious in [
                "Bookmarks",
                "Login Data",
                "Login Data-journal",
                "History",
                "Cookies",
                "Network/Cookies",
                "Preferences",
                "Extensions/abc/1.0/manifest.json",
                "Local Storage/leveldb/000003.log",
            ] {
                write(&p.join(precious), 10);
            }
            write(&p.join("GPUCache/data_0"), 100);
            write(&p.join("Service Worker/CacheStorage/abc/def"), 50);
            write(&p.join("Service Worker/Database/000001.log"), 5);
            write(&cd.join(profile).join("Cache/Cache_Data/f_000001"), 1000);
            write(&cd.join(profile).join("Code Cache/js/abc"), 200);
            write(&cd.join(profile).join("Other/tmp"), 1);
        }
        write(&ud.join("ShaderCache/data_1"), 300);
        write(&ud.join("chrome_debug.log"), 20);
        FakeHome { _tmp: tmp, home }
    }

    /// Writes a minimal `Local State` with profile display names.
    fn write_local_state(ud: &Path) {
        fs::create_dir_all(ud).unwrap();
        fs::write(
            ud.join("Local State"),
            r#"{"profile":{"info_cache":{"Default":{"name":"Personal"},"Profile 1":{"name":"Work"}}}}"#,
        )
        .unwrap();
    }

    fn scan(home: &Path) -> (ChromeInstallation, rustclean_core::ScanReport) {
        let chrome = ChromeInstallation::detect(home).expect("chrome data present");
        let scanner = Scanner::new(ProtectionRules::for_home(home));
        let classifier = chrome.classifier();
        let report = scanner.scan(chrome.scan_targets(), Some(&classifier), &Progress::new());
        (chrome, report)
    }

    #[test]
    fn detects_profiles_with_display_names() {
        let h = fake_home();
        let chrome = ChromeInstallation::detect(&h.home).unwrap();
        let labels: Vec<_> = chrome.profiles.iter().map(|p| p.label()).collect();
        assert_eq!(labels, vec!["Personal (Default)", "Work (Profile 1)"]);
    }

    #[test]
    fn detect_returns_none_without_chrome() {
        let tmp = tempfile::tempdir().unwrap();
        // /Applications may contain Chrome on the test machine; only assert
        // when it does not.
        if !install_candidates(tmp.path()).iter().any(|p| p.exists()) {
            assert!(ChromeInstallation::detect(tmp.path()).is_none());
        }
    }

    #[test]
    fn scan_finds_caches_and_never_offers_user_data() {
        let h = fake_home();
        let (_, report) = scan(&h.home);

        for c in &report.candidates {
            let s = c.path.to_string_lossy();
            for precious in [
                "Bookmarks",
                "Login Data",
                "History",
                "Cookies",
                "Preferences",
                "Extensions",
                "Local Storage",
            ] {
                assert!(!s.contains(precious), "user data offered for cleanup: {s}");
            }
            assert!(
                !s.contains("Service Worker/Database"),
                "SW database offered: {s}"
            );
        }

        let size_of = |cat: &str| -> u64 {
            report
                .candidates
                .iter()
                .filter(|c| c.category == cat)
                .map(|c| c.size)
                .sum()
        };
        assert_eq!(size_of(HTTP_CACHE), 2000);
        assert_eq!(size_of(CODE_CACHE), 400);
        assert_eq!(size_of(GPU_CACHE), 200);
        assert_eq!(size_of(SHADER_CACHE), 300);
        assert_eq!(size_of(SERVICE_WORKER_CACHE), 100);
        assert_eq!(size_of(LOGS), 20);
        assert_eq!(size_of(TEMPORARY), 2);

        for c in &report.candidates {
            let expected = match c.category.as_str() {
                SERVICE_WORKER_CACHE | TEMPORARY => SafetyClass::Review,
                _ => SafetyClass::Safe,
            };
            assert_eq!(c.class, expected, "{}", c.path.display());
        }
    }

    #[test]
    fn classifier_protects_user_data_even_inside_cache_targets() {
        let h = fake_home();
        let chrome = ChromeInstallation::detect(&h.home).unwrap();
        let c = chrome.classifier();
        let t = ScanTarget::new(
            GPU_CACHE,
            chrome.user_data_dir.join("Default/GPUCache"),
            SafetyClass::Safe,
        );
        for rel in [
            "Default/GPUCache/Bookmarks",
            "Default/GPUCache/History-journal",
            "Default/GPUCache/Cookies-wal",
        ] {
            assert_eq!(
                c.classify(&chrome.user_data_dir.join(rel), false, &t).class,
                SafetyClass::Protected,
                "{rel}"
            );
        }
    }

    #[test]
    fn classifier_rejects_unlisted_user_data_locations() {
        let h = fake_home();
        let chrome = ChromeInstallation::detect(&h.home).unwrap();
        let c = chrome.classifier();
        let t = ScanTarget::new(TEMPORARY, chrome.user_data_dir.clone(), SafetyClass::Safe);
        for rel in [
            "Default/Some New Feature/data",
            "Default/GPUCache",
            "Profile X/Cache/f",
            "random.txt",
        ] {
            assert_eq!(
                c.classify(&chrome.user_data_dir.join(rel), false, &t).class,
                SafetyClass::Unknown,
                "{rel}"
            );
        }
        assert_eq!(
            c.classify(
                &chrome.user_data_dir.join("Default/GPUCache/data_0"),
                false,
                &t
            )
            .class,
            SafetyClass::Safe
        );
    }

    #[test]
    fn profile_dir_names() {
        for ok in [
            "Default",
            "Profile 1",
            "Profile 23",
            "Guest Profile",
            "System Profile",
        ] {
            assert!(is_profile_dir_name(ok), "{ok}");
        }
        for bad in [
            "Profile ",
            "Profile X",
            "Crashpad",
            "ShaderCache",
            "default",
        ] {
            assert!(!is_profile_dir_name(bad), "{bad}");
        }
    }

    #[test]
    fn rule_6_guard_protects_data_and_credential_files_inside_cache_targets() {
        let f = fake_home();
        let cd = cache_dir(&f.home);
        let guarded = [
            "Default/Cache/Cache_Data/index.sqlite",
            "Default/Code Cache/js/credentials.json",
            "Default/Cache/Cache_Data/logins.json",
            "Default/Cache/Cache_Data/disk.vmdk",
        ];
        for g in guarded {
            write(&cd.join(g), 10);
        }
        let (_chrome, report) = scan(&f.home);
        for g in guarded {
            let c = report
                .candidates
                .iter()
                .find(|c| c.path == cd.join(g))
                .unwrap_or_else(|| panic!("{g} missing"));
            assert_eq!(c.class, SafetyClass::Protected, "{g}");
            assert!(c.reason.is_some(), "{g}");
        }
        // The plain cache file next to them is still cleanable.
        let c = report
            .candidates
            .iter()
            .find(|c| c.path == cd.join("Default/Cache/Cache_Data/f_000001"))
            .unwrap();
        assert_eq!(c.class, SafetyClass::Safe);
    }
}
