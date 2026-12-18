//! The unverified Chromium-family browsers (Edge, Brave, Vivaldi, Chromium,
//! Arc): they only ever offer `Review` files, never anything protected, and
//! never sweep unrecognised folders.

use std::path::{Path, PathBuf};

use rustclean_browser::engine::{PROTECTED_NAMES, is_protected_name};
use rustclean_browser::{BrowserClassifier, BrowserSpec, SPECS};
use rustclean_core::{Classifier, SafetyClass, ScanTarget};

fn unverified() -> impl Iterator<Item = &'static BrowserSpec> {
    SPECS.iter().copied().filter(|s| !s.verified)
}

#[test]
fn table_has_chrome_first_and_the_other_browsers_unverified() {
    assert_eq!(SPECS[0].id, "chrome");
    assert!(SPECS[0].verified && SPECS[0].temporary_sweep);
    let ids: Vec<_> = SPECS.iter().map(|s| s.id).collect();
    assert_eq!(
        ids,
        ["chrome", "edge", "brave", "vivaldi", "chromium", "arc"]
    );
    for s in unverified() {
        assert!(!s.verified, "{}", s.id);
        assert!(!s.temporary_sweep, "{}: sweep must stay Chrome-only", s.id);
    }
}

#[test]
fn every_spec_protects_every_protected_name_and_its_siblings() {
    for spec in SPECS {
        let ud = PathBuf::from("/h/data");
        let cd = PathBuf::from("/h/cache");
        let c = BrowserClassifier::new(spec, ud.clone(), cd.clone());
        let t = ScanTarget::new("HTTP cache", cd.join("Default/Cache"), SafetyClass::Safe);
        for name in PROTECTED_NAMES {
            for suffix in ["", "-journal", "-wal", "-shm"] {
                for base in [ud.join("Default/GPUCache"), cd.join("Default/Cache")] {
                    let p = base.join(format!("{name}{suffix}"));
                    assert_eq!(
                        c.classify(&p, false, &t).class,
                        SafetyClass::Protected,
                        "{}: {}",
                        spec.id,
                        p.display()
                    );
                }
            }
        }
        assert!(is_protected_name("cookies-wal"), "case-insensitive");
    }
}

#[test]
fn unverified_browsers_never_classify_anything_as_safe() {
    for spec in unverified() {
        let ud = PathBuf::from("/h/data");
        let cd = PathBuf::from("/h/cache");
        let c = BrowserClassifier::new(spec, ud.clone(), cd.clone());
        let t = ScanTarget::new("HTTP cache", cd.join("Default/Cache"), SafetyClass::Safe);
        let r = c.classify(&cd.join("Default/Cache/Cache_Data/f_1"), false, &t);
        assert_eq!(r.class, SafetyClass::Review, "{}", spec.id);
        assert!(r.reason.is_some(), "{}: the user is told why", spec.id);
        // Outside the browser's data: never allowed.
        let r = c.classify(Path::new("/elsewhere/f"), false, &t);
        assert_eq!(r.class, SafetyClass::Unknown, "{}", spec.id);
    }
}

#[cfg(target_os = "macos")]
mod on_disk {
    use super::*;
    use rustclean_browser::BrowserInstallation;
    use rustclean_browser::BrowserModule;
    use rustclean_browser::engine::TEMPORARY;
    use rustclean_core::{CleanupModule, Progress, Scanner};
    use rustclean_safety::{ProtectionRules, platform};
    use std::fs;

    fn write(path: &Path, bytes: usize) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, vec![7u8; bytes]).unwrap();
    }

    fn home() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let home = platform::canonicalize(tmp.path()).unwrap();
        (tmp, home)
    }

    /// A browser layout with caches next to precious data.
    fn populate(spec: &BrowserSpec, home: &Path) -> (PathBuf, PathBuf) {
        let ud = spec.user_data_dir(home).unwrap();
        let cd = spec.cache_dir(home).unwrap();
        for profile in ["Default", "Profile 1"] {
            let p = ud.join(profile);
            for precious in [
                "Bookmarks",
                "Login Data",
                "Login Data-journal",
                "Login Data-wal",
                "Login Data-shm",
                "History",
                "Cookies",
                "Network/Cookies",
                "Extensions/abc/1.0/manifest.json",
                "Local Storage/leveldb/000003.log",
            ] {
                write(&p.join(precious), 10);
            }
            write(&p.join("GPUCache/data_0"), 100);
            write(&p.join("Service Worker/CacheStorage/abc/def"), 50);
            write(&p.join("Service Worker/Database/000001.log"), 5);
            write(&cd.join(profile).join("Cache/Cache_Data/f_000001"), 1000);
            write(
                &cd.join(profile).join("Cache/Cache_Data/Cookies-journal"),
                4,
            );
            write(&cd.join(profile).join("Code Cache/js/abc"), 200);
            write(&cd.join(profile).join("Other/tmp"), 1);
        }
        write(&ud.join("ShaderCache/data_1"), 300);
        write(&ud.join("Unlisted/stuff"), 2);
        (ud, cd)
    }

    fn scan(spec: &'static BrowserSpec, home: &Path) -> rustclean_core::ScanReport {
        let b = BrowserInstallation::detect(spec, home).expect("data present");
        let scanner = Scanner::new(ProtectionRules::for_home(home));
        scanner.scan(b.scan_targets(), Some(&b.classifier()), &Progress::new())
    }

    #[test]
    fn caches_are_found_but_only_for_review() {
        for spec in unverified() {
            let (_t, h) = home();
            populate(spec, &h);
            let report = scan(spec, &h);
            let usable: Vec<_> = report
                .candidates
                .iter()
                .filter(|c| c.class != SafetyClass::Protected)
                .collect();
            assert!(!usable.is_empty(), "{}", spec.id);
            for c in &report.candidates {
                assert!(c.class >= SafetyClass::Review, "{}: {:?}", spec.id, c.path);
            }
            let total: u64 = usable.iter().map(|c| c.size).sum();
            // HTTP 2000 + code 400 + GPU 200 + shader 300 + service worker 100.
            assert_eq!(total, 3000, "{}", spec.id);
        }
    }

    #[test]
    fn no_protected_name_is_ever_offered() {
        for spec in unverified() {
            let (_t, h) = home();
            populate(spec, &h);
            for c in scan(spec, &h).candidates {
                let protected_in_path = c
                    .path
                    .components()
                    .filter_map(|p| p.as_os_str().to_str())
                    .any(is_protected_name);
                if protected_in_path {
                    assert_eq!(c.class, SafetyClass::Protected, "{:?}", c.path);
                }
                assert!(
                    !c.path.to_string_lossy().contains("Service Worker/Database"),
                    "{:?}",
                    c.path
                );
            }
        }
    }

    #[test]
    fn unrecognised_folders_are_never_offered() {
        for spec in unverified() {
            let (_t, h) = home();
            let (ud, cd) = populate(spec, &h);
            let report = scan(spec, &h);
            assert!(
                report.candidates.iter().all(|c| c.category != TEMPORARY),
                "{}: no temporary sweep",
                spec.id
            );
            assert!(
                report
                    .candidates
                    .iter()
                    .all(|c| !c.path.starts_with(cd.join("Default/Other"))
                        && !c.path.starts_with(ud.join("Unlisted"))),
                "{}",
                spec.id
            );
            // And the classifier rejects unlisted user-data locations.
            let b = BrowserInstallation::detect(spec, &h).unwrap();
            let t = ScanTarget::new(TEMPORARY, ud.clone(), SafetyClass::Safe);
            for rel in [
                "Default/Some New Feature/data",
                "random.txt",
                "Unlisted/stuff",
            ] {
                assert_eq!(
                    b.classifier().classify(&ud.join(rel), false, &t).class,
                    SafetyClass::Unknown,
                    "{} {rel}",
                    spec.id
                );
            }
        }
    }

    #[test]
    fn unknown_profile_layout_yields_no_targets_for_profiles() {
        for spec in unverified() {
            let (_t, h) = home();
            let ud = spec.user_data_dir(&h).unwrap();
            write(&ud.join("Weird Profile Name/Cache/f"), 5);
            write(&ud.join("Weird Profile Name/Bookmarks"), 5);
            let report = scan(spec, &h);
            assert!(report.candidates.is_empty(), "{}", spec.id);
        }
    }

    #[test]
    fn symlinked_profile_and_cache_dirs_are_not_followed() {
        use std::os::unix::fs::symlink;
        for spec in unverified() {
            let (_t, h) = home();
            let ud = spec.user_data_dir(&h).unwrap();
            let cd = spec.cache_dir(&h).unwrap();
            let outside = h.join("outside");
            write(&outside.join("Cache/Cache_Data/secret"), 9);
            fs::create_dir_all(&ud).unwrap();
            fs::create_dir_all(&cd).unwrap();
            // A profile that is a symlink is not a profile.
            symlink(&outside, ud.join("Default")).unwrap();
            // A real profile whose cache directory is a symlink.
            fs::create_dir_all(ud.join("Profile 1")).unwrap();
            fs::create_dir_all(cd.join("Profile 1")).unwrap();
            symlink(outside.join("Cache"), cd.join("Profile 1/Cache")).unwrap();
            let b = BrowserInstallation::detect(spec, &h).unwrap();
            let names: Vec<_> = b.profiles.iter().map(|p| p.dir_name.as_str()).collect();
            assert_eq!(names, ["Profile 1"], "{}", spec.id);
            let report = scan(spec, &h);
            assert!(
                report
                    .candidates
                    .iter()
                    .all(|c| !c.path.starts_with(&outside)),
                "{}: followed a symlink",
                spec.id
            );
            assert!(
                report
                    .candidates
                    .iter()
                    .all(|c| c.path.file_name() != Some("secret".as_ref())),
                "{}",
                spec.id
            );
        }
    }

    #[test]
    fn uninstalled_browsers_are_unavailable() {
        for spec in unverified() {
            let (_t, h) = home();
            // The test machine may have the app; only assert when it does not.
            if spec.install_candidates(&h).iter().any(|p| p.exists()) {
                continue;
            }
            assert!(
                BrowserInstallation::detect(spec, &h).is_none(),
                "{}",
                spec.id
            );
            assert!(
                !BrowserModule::new(spec, h.clone()).is_available(),
                "{}",
                spec.id
            );
        }
    }

    #[test]
    fn module_titles_and_scan_use_the_browser() {
        for spec in unverified() {
            let (_t, h) = home();
            populate(spec, &h);
            let m = BrowserModule::new(spec, h.clone());
            assert!(m.is_available());
            assert_eq!(m.title(), format!("Browser Cleaner — {}", spec.name));
            assert!(!m.prepare_scan().targets.is_empty());
            assert!(m.notes().len() >= 2, "unverified note shown");
        }
    }
}
