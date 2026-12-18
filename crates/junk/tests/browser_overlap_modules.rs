//! No scan target of Junk, App Caches or Developer may contain, or lie
//! inside, a browser's cache folder: the Browser Cleaner owns them, and
//! Smart Scan / Storage would count the same files twice.
#![cfg(target_os = "macos")]

use std::fs;
use std::path::{Path, PathBuf};

use rustclean_core::{CleanupModule, ScanTarget};
use rustclean_junk::{AppCachesModule, DeveloperModule, JunkModule};
use rustclean_safety::platform;

const BROWSER_CACHES: &[&str] = &[
    "Google/Chrome",
    "Microsoft Edge",
    "BraveSoftware/Brave-Browser",
    "Vivaldi",
    "Arc",
    "Chromium",
];

fn overlaps(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

fn check(name: &str, targets: &[ScanTarget], caches: &Path) {
    for t in targets {
        for b in BROWSER_CACHES {
            let browser = caches.join(b);
            assert!(
                !overlaps(&t.root, &browser),
                "{name} target {} overlaps browser cache {}",
                t.root.display(),
                browser.display()
            );
        }
    }
}

#[test]
fn no_module_overlaps_any_browser_cache() {
    let tmp = tempfile::tempdir().unwrap();
    let home: PathBuf = platform::canonicalize(tmp.path()).unwrap();
    let caches = platform::user_cache_dir(&home);
    for d in BROWSER_CACHES {
        let p = caches.join(d).join("Default/Cache");
        fs::create_dir_all(&p).unwrap();
        fs::write(p.join("f_1"), b"x").unwrap();
    }
    // Sibling vendor folders that are NOT browser caches stay offered.
    fs::create_dir_all(caches.join("Google/Updater")).unwrap();
    fs::write(caches.join("Google/Updater/f"), b"x").unwrap();
    fs::create_dir_all(caches.join("BraveSoftware/Other")).unwrap();
    fs::create_dir_all(caches.join("com.example.app")).unwrap();
    fs::write(caches.join("com.example.app/f"), b"x").unwrap();

    let junk = JunkModule::new(home.clone()).prepare_scan().targets;
    let apps = AppCachesModule::new(home.clone()).prepare_scan().targets;
    let dev = DeveloperModule::new(home.clone()).prepare_scan().targets;
    check("Junk", &junk, &caches);
    check("AppCaches", &apps, &caches);
    check("Developer", &dev, &caches);
}
