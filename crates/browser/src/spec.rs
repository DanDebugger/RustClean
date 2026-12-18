//! The table of supported Chromium-family browsers.
//!
//! Every browser is one [`BrowserSpec`]: where its data and caches live, how
//! to find it and which process to warn about. The scan, the classifier and
//! the protected-name list in `engine` are shared by all of them, so a
//! protected name added for one browser protects every browser.
//!
//! Chrome is verified on a real machine. The others are not: their layouts
//! are assumed from public documentation, so every file they offer is
//! raised to at least `Review` (`verified: false`) until a read-only
//! `browser_dry_run` on a machine that has that browser confirms the layout.

use std::path::{Path, PathBuf};

use rustclean_safety::{Os, platform};

use crate::chrome;

/// One Chromium-family browser.
pub struct BrowserSpec {
    /// Stable id, used for page ids: "chrome", "edge", ...
    pub id: &'static str,
    /// Name shown to the user: "Google Chrome".
    pub name: &'static str,
    /// Short name used in explanations: "Chrome".
    pub short: &'static str,
    /// Whether the layout was checked on a real machine. When false, every
    /// candidate is at least `Review`.
    pub verified: bool,
    /// Whether unrecognised folders under a profile's cache directory are
    /// offered as Review-only "Temporary browser data". Chrome only: for a
    /// fork this is where unknown fork-specific data could end up.
    pub temporary_sweep: bool,
    /// The main process name for the running warning (helpers are not
    /// matched). `None` where the browser is not supported.
    pub process_name: Option<&'static str>,
    user_data_dir: fn(&Path) -> Option<PathBuf>,
    cache_dir: fn(&Path) -> Option<PathBuf>,
    install_candidates: fn(&Path) -> Vec<PathBuf>,
}

impl BrowserSpec {
    /// The user-data directory, or `None` on platforms where this browser
    /// is not supported.
    pub fn user_data_dir(&self, home: &Path) -> Option<PathBuf> {
        (self.user_data_dir)(home)
    }

    /// The disk-cache directory (the user-data directory on Windows
    /// Chrome), or `None` where the browser is not supported.
    pub fn cache_dir(&self, home: &Path) -> Option<PathBuf> {
        (self.cache_dir)(home)
    }

    /// Where the browser application itself may be installed.
    pub fn install_candidates(&self, home: &Path) -> Vec<PathBuf> {
        (self.install_candidates)(home)
    }
}

/// `home/rel`, on macOS only. Other platforms are unverified for the
/// non-Chrome browsers and so unsupported.
fn macos_dir(home: &Path, rel: &str) -> Option<PathBuf> {
    matches!(platform::CURRENT, Os::MacOs).then(|| home.join(rel))
}

fn macos_apps(home: &Path, app: &str) -> Vec<PathBuf> {
    if matches!(platform::CURRENT, Os::MacOs) {
        vec![
            PathBuf::from(format!("/Applications/{app}.app")),
            home.join(format!("Applications/{app}.app")),
        ]
    } else {
        Vec::new()
    }
}

const fn mac_process(name: &'static str) -> Option<&'static str> {
    if cfg!(target_os = "macos") {
        Some(name)
    } else {
        None
    }
}

pub static CHROME: BrowserSpec = BrowserSpec {
    id: "chrome",
    name: "Google Chrome",
    short: "Chrome",
    verified: true,
    temporary_sweep: true,
    process_name: Some(chrome::CHROME_PROCESS_NAME),
    user_data_dir: |home| Some(chrome::user_data_dir(home)),
    cache_dir: |home| Some(chrome::cache_dir(home)),
    install_candidates: chrome::install_candidates,
};

pub static EDGE: BrowserSpec = BrowserSpec {
    id: "edge",
    name: "Microsoft Edge",
    short: "Edge",
    verified: false,
    temporary_sweep: false,
    process_name: mac_process("Microsoft Edge"),
    user_data_dir: |h| macos_dir(h, "Library/Application Support/Microsoft Edge"),
    cache_dir: |h| macos_dir(h, "Library/Caches/Microsoft Edge"),
    install_candidates: |h| macos_apps(h, "Microsoft Edge"),
};

pub static BRAVE: BrowserSpec = BrowserSpec {
    id: "brave",
    name: "Brave",
    short: "Brave",
    verified: false,
    temporary_sweep: false,
    process_name: mac_process("Brave Browser"),
    user_data_dir: |h| macos_dir(h, "Library/Application Support/BraveSoftware/Brave-Browser"),
    cache_dir: |h| macos_dir(h, "Library/Caches/BraveSoftware/Brave-Browser"),
    install_candidates: |h| macos_apps(h, "Brave Browser"),
};

pub static VIVALDI: BrowserSpec = BrowserSpec {
    id: "vivaldi",
    name: "Vivaldi",
    short: "Vivaldi",
    verified: false,
    temporary_sweep: false,
    process_name: mac_process("Vivaldi"),
    user_data_dir: |h| macos_dir(h, "Library/Application Support/Vivaldi"),
    cache_dir: |h| macos_dir(h, "Library/Caches/Vivaldi"),
    install_candidates: |h| macos_apps(h, "Vivaldi"),
};

pub static CHROMIUM: BrowserSpec = BrowserSpec {
    id: "chromium",
    name: "Chromium",
    short: "Chromium",
    verified: false,
    temporary_sweep: false,
    process_name: mac_process("Chromium"),
    user_data_dir: |h| macos_dir(h, "Library/Application Support/Chromium"),
    cache_dir: |h| macos_dir(h, "Library/Caches/Chromium"),
    install_candidates: |h| macos_apps(h, "Chromium"),
};

pub static ARC: BrowserSpec = BrowserSpec {
    id: "arc",
    name: "Arc",
    short: "Arc",
    verified: false,
    temporary_sweep: false,
    process_name: mac_process("Arc"),
    user_data_dir: |h| macos_dir(h, "Library/Application Support/Arc/User Data"),
    cache_dir: |h| macos_dir(h, "Library/Caches/Arc"),
    install_candidates: |h| macos_apps(h, "Arc"),
};

/// Every supported browser. Chrome is entry 0.
pub static SPECS: [&BrowserSpec; 6] = [&CHROME, &EDGE, &BRAVE, &VIVALDI, &CHROMIUM, &ARC];
