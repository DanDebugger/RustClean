//! Golden comparison of Chrome's scan targets and scan output.
//!
//! The expected lists were captured from the Chrome-only implementation
//! before it was generalised into the `BrowserSpec` table. Chrome's
//! behaviour must stay byte-for-byte the same.
//!
//! Paths are written as `UD/...` (user-data directory) and `CD/...`
//! (cache directory), so the layout of the platform does not matter. The
//! fixture models a separate cache directory (macOS and Linux).
#![cfg(not(windows))]

use std::fs;
use std::path::Path;

use rustclean_browser::ChromeInstallation;
use rustclean_browser::chrome::{cache_dir, user_data_dir};
use rustclean_core::{Progress, Scanner};
use rustclean_safety::{ProtectionRules, platform};

fn write(path: &Path, bytes: usize) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, vec![7u8; bytes]).unwrap();
}

fn fixture() -> (tempfile::TempDir, std::path::PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let home = platform::canonicalize(tmp.path()).unwrap();
    let ud = user_data_dir(&home);
    let cd = cache_dir(&home);
    fs::create_dir_all(&ud).unwrap();
    fs::write(
        ud.join("Local State"),
        r#"{"profile":{"info_cache":{"Default":{"name":"Personal"},"Profile 1":{"name":"Work"}}}}"#,
    )
    .unwrap();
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
        write(&p.join("DawnCache/data_1"), 7);
        write(&p.join("Service Worker/CacheStorage/abc/def"), 50);
        write(&p.join("Service Worker/ScriptCache/s"), 9);
        write(&p.join("Service Worker/Database/000001.log"), 5);
        write(&p.join("Cache/not_here"), 3);
        write(&cd.join(profile).join("Cache/Cache_Data/f_000001"), 1000);
        write(&cd.join(profile).join("Cache/Cache_Data/Cookies"), 4);
        write(&cd.join(profile).join("Code Cache/js/abc"), 200);
        write(&cd.join(profile).join("Other/tmp"), 1);
    }
    write(&ud.join("ShaderCache/data_1"), 300);
    write(&ud.join("GrShaderCache/x"), 11);
    write(&ud.join("chrome_debug.log"), 20);
    write(&ud.join("Crashpad/completed/c1"), 13);
    write(&ud.join("Crashpad/settings.dat"), 2);
    write(&ud.join("Unlisted/stuff"), 2);
    (tmp, home)
}

/// Replaces the user-data and cache directory prefixes with `UD` / `CD`.
fn rel(home: &Path, p: &Path) -> String {
    let ud = user_data_dir(home);
    let cd = cache_dir(home);
    if let Ok(r) = p.strip_prefix(&ud) {
        format!("UD/{}", r.display())
    } else if let Ok(r) = p.strip_prefix(&cd) {
        format!("CD/{}", r.display())
    } else {
        panic!("outside Chrome data: {}", p.display());
    }
}

#[test]
fn chrome_scan_targets_are_unchanged() {
    let (_tmp, home) = fixture();
    let chrome = ChromeInstallation::detect(&home).unwrap();
    let got: Vec<String> = chrome
        .scan_targets()
        .iter()
        .map(|t| {
            format!(
                "{}|{}|{:?}|{:?}|{:?}",
                t.category,
                rel(&home, &t.root),
                t.default_class,
                t.context,
                t.reason
            )
        })
        .collect();
    let expected: &[&str] = &[
        "HTTP cache|CD/Default/Cache|Safe|Some(\"Personal (Default)\")|None",
        "Code cache|CD/Default/Code Cache|Safe|Some(\"Personal (Default)\")|None",
        "HTTP cache|UD/Default/Cache|Safe|Some(\"Personal (Default)\")|None",
        "Code cache|UD/Default/Code Cache|Safe|Some(\"Personal (Default)\")|None",
        "GPU cache|UD/Default/GPUCache|Safe|Some(\"Personal (Default)\")|None",
        "GPU cache|UD/Default/DawnCache|Safe|Some(\"Personal (Default)\")|None",
        "GPU cache|UD/Default/DawnGraphiteCache|Safe|Some(\"Personal (Default)\")|None",
        "GPU cache|UD/Default/DawnWebGPUCache|Safe|Some(\"Personal (Default)\")|None",
        "Service worker cache|UD/Default/Service Worker/CacheStorage|Review|Some(\"Personal (Default)\")|None",
        "Service worker cache|UD/Default/Service Worker/ScriptCache|Review|Some(\"Personal (Default)\")|None",
        "Temporary browser data|CD/Default/Other|Review|Some(\"Personal (Default)\")|None",
        "HTTP cache|CD/Profile 1/Cache|Safe|Some(\"Work (Profile 1)\")|None",
        "Code cache|CD/Profile 1/Code Cache|Safe|Some(\"Work (Profile 1)\")|None",
        "HTTP cache|UD/Profile 1/Cache|Safe|Some(\"Work (Profile 1)\")|None",
        "Code cache|UD/Profile 1/Code Cache|Safe|Some(\"Work (Profile 1)\")|None",
        "GPU cache|UD/Profile 1/GPUCache|Safe|Some(\"Work (Profile 1)\")|None",
        "GPU cache|UD/Profile 1/DawnCache|Safe|Some(\"Work (Profile 1)\")|None",
        "GPU cache|UD/Profile 1/DawnGraphiteCache|Safe|Some(\"Work (Profile 1)\")|None",
        "GPU cache|UD/Profile 1/DawnWebGPUCache|Safe|Some(\"Work (Profile 1)\")|None",
        "Service worker cache|UD/Profile 1/Service Worker/CacheStorage|Review|Some(\"Work (Profile 1)\")|None",
        "Service worker cache|UD/Profile 1/Service Worker/ScriptCache|Review|Some(\"Work (Profile 1)\")|None",
        "Temporary browser data|CD/Profile 1/Other|Review|Some(\"Work (Profile 1)\")|None",
        "Shader cache|UD/ShaderCache|Safe|None|None",
        "Shader cache|UD/GrShaderCache|Safe|None|None",
        "Shader cache|UD/GraphiteDawnCache|Safe|None|None",
        "Browser logs|UD/chrome_debug.log|Safe|None|None",
        "Browser logs|UD/Crashpad/completed|Review|None|None",
    ];
    assert_eq!(got, expected, "{got:#?}");
}

#[test]
fn chrome_scan_output_is_unchanged() {
    let (_tmp, home) = fixture();
    let chrome = ChromeInstallation::detect(&home).unwrap();
    let scanner = Scanner::new(ProtectionRules::for_home(&home));
    let classifier = chrome.classifier();
    let report = scanner.scan(chrome.scan_targets(), Some(&classifier), &Progress::new());
    let mut got: Vec<String> = report
        .candidates
        .iter()
        .map(|c| {
            format!(
                "{}|{}|{:?}|{}|{:?}|{:?}",
                c.category,
                rel(&home, &c.path),
                c.class,
                c.size,
                c.reason,
                c.context
            )
        })
        .collect();
    got.sort();
    let expected: &[&str] = &[
        "Browser logs|UD/Crashpad/completed/c1|Review|13|None|None",
        "Browser logs|UD/chrome_debug.log|Safe|20|None|None",
        "Code cache|CD/Default/Code Cache/js/abc|Safe|200|None|Some(\"Personal (Default)\")",
        "Code cache|CD/Profile 1/Code Cache/js/abc|Safe|200|None|Some(\"Work (Profile 1)\")",
        "GPU cache|UD/Default/DawnCache/data_1|Safe|7|None|Some(\"Personal (Default)\")",
        "GPU cache|UD/Default/GPUCache/data_0|Safe|100|None|Some(\"Personal (Default)\")",
        "GPU cache|UD/Profile 1/DawnCache/data_1|Safe|7|None|Some(\"Work (Profile 1)\")",
        "GPU cache|UD/Profile 1/GPUCache/data_0|Safe|100|None|Some(\"Work (Profile 1)\")",
        "HTTP cache|CD/Default/Cache/Cache_Data/Cookies|Protected|4|Some(\"Browser sign-in, cookie or form data is never removed\")|Some(\"Personal (Default)\")",
        "HTTP cache|CD/Default/Cache/Cache_Data/f_000001|Safe|1000|None|Some(\"Personal (Default)\")",
        "HTTP cache|CD/Profile 1/Cache/Cache_Data/Cookies|Protected|4|Some(\"Browser sign-in, cookie or form data is never removed\")|Some(\"Work (Profile 1)\")",
        "HTTP cache|CD/Profile 1/Cache/Cache_Data/f_000001|Safe|1000|None|Some(\"Work (Profile 1)\")",
        "HTTP cache|UD/Default/Cache/not_here|Safe|3|None|Some(\"Personal (Default)\")",
        "HTTP cache|UD/Profile 1/Cache/not_here|Safe|3|None|Some(\"Work (Profile 1)\")",
        "Service worker cache|UD/Default/Service Worker/CacheStorage/abc/def|Review|50|None|Some(\"Personal (Default)\")",
        "Service worker cache|UD/Default/Service Worker/ScriptCache/s|Review|9|None|Some(\"Personal (Default)\")",
        "Service worker cache|UD/Profile 1/Service Worker/CacheStorage/abc/def|Review|50|None|Some(\"Work (Profile 1)\")",
        "Service worker cache|UD/Profile 1/Service Worker/ScriptCache/s|Review|9|None|Some(\"Work (Profile 1)\")",
        "Shader cache|UD/GrShaderCache/x|Safe|11|None|None",
        "Shader cache|UD/ShaderCache/data_1|Safe|300|None|None",
        "Temporary browser data|CD/Default/Other/tmp|Review|1|None|Some(\"Personal (Default)\")",
        "Temporary browser data|CD/Profile 1/Other/tmp|Review|1|None|Some(\"Work (Profile 1)\")",
    ];
    assert_eq!(got, expected, "{got:#?}");
}
