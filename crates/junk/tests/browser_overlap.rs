//! Browser caches belong to the Browser Cleaner: Junk must not offer them
//! too, or Smart Scan and Storage would count the same files twice.
#![cfg(target_os = "macos")]

use std::fs;

use rustclean_core::CleanupModule;
use rustclean_junk::JunkModule;
use rustclean_safety::platform;

#[test]
fn junk_does_not_offer_other_browsers_caches() {
    let tmp = tempfile::tempdir().unwrap();
    let home = platform::canonicalize(tmp.path()).unwrap();
    let caches = platform::user_cache_dir(&home);
    let browser_dirs = [
        "Google/Chrome/Default/Cache",
        "Microsoft Edge/Default/Cache",
        "BraveSoftware/Brave-Browser/Default/Cache",
        "Vivaldi/Default/Cache",
        "Arc/Default/Cache",
        "Chromium/Default/Cache",
    ];
    for d in browser_dirs {
        fs::create_dir_all(caches.join(d)).unwrap();
        fs::write(caches.join(d).join("f_1"), b"x").unwrap();
    }
    // An ordinary app cache is still found.
    fs::create_dir_all(caches.join("com.example.app")).unwrap();
    fs::write(caches.join("com.example.app/f"), b"x").unwrap();

    let spec = JunkModule::new(home.clone()).prepare_scan();
    for t in &spec.targets {
        for d in browser_dirs {
            let top = d.split('/').next().unwrap();
            assert!(
                !t.root.starts_with(caches.join(top)),
                "Junk offers a browser cache: {}",
                t.root.display()
            );
        }
    }
    assert!(
        spec.targets
            .iter()
            .any(|t| t.root.starts_with(caches.join("com.example.app"))),
        "ordinary app caches stay"
    );
}
