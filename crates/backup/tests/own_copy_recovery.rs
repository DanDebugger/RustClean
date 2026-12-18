mod common;

use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};

use common::*;
use rustclean_backup::{Op, plan, run};
use rustclean_core::Progress;

fn back_up(f: &Fixture) -> rustclean_backup::BackupReport {
    run(&plan(f.request()).unwrap(), &Progress::new())
}

/// v1 backed up and saved; v2 replaces our copy but the manifest is rolled
/// back to its v1 state (a hard stop before the next checkpoint).
fn after_hard_stop(v2: &[u8]) -> (Fixture, Vec<u8>) {
    let f = fixture();
    f.write("a.txt", b"version one");
    assert!(back_up(&f).complete);
    let manifest = fs::read(f.set_dir().join("manifest.json")).unwrap();
    let path = f.write("a.txt", v2);
    // A later modification time, as in real life (whole-second times).
    let later = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
    fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(later)
        .unwrap();
    assert!(back_up(&f).complete);
    fs::write(f.set_dir().join("manifest.json"), &manifest).unwrap();
    (f, manifest)
}

#[test]
fn a_replaced_own_copy_with_a_stale_manifest_is_adopted() {
    // A different size, and the same size with different bytes.
    for v2 in [&b"version two, longer"[..], b"VERSION ONE"] {
        let (f, _) = after_hard_stop(v2);
        let planned = plan(f.request()).unwrap();
        assert!(
            !planned
                .items
                .iter()
                .any(|i| matches!(i.action, rustclean_backup::PlanAction::Conflict(_)))
        );
        let report = run(&planned, &Progress::new());
        assert!(report.conflicts.is_empty(), "{report:?}");
        assert!(report.complete, "{report:?}");
        assert_eq!(report.unchanged, 1);
        assert_eq!(fs::read(f.copy_of("a.txt")).unwrap(), v2);
        assert!(
            rustclean_backup::verify_set(&f.set_dir(), &Progress::new())
                .unwrap()
                .is_clean()
        );
    }
}

#[test]
fn a_target_that_matches_neither_the_manifest_nor_the_source_is_left_alone() {
    let (f, _) = after_hard_stop(b"version two, longer");
    // Same size as the new source, different bytes.
    fs::write(f.copy_of("a.txt"), b"somebody else's!!!").unwrap();
    let report = back_up(&f);
    assert_eq!(report.conflicts.len(), 1, "{report:?}");
    assert!(!report.complete);
    assert_eq!(fs::read(f.copy_of("a.txt")).unwrap(), b"somebody else's!!!");
    assert!(temp_files(&f.dest).is_empty());
}

#[test]
fn a_copy_that_changes_just_before_it_is_replaced_is_a_conflict() {
    let f = fixture();
    f.write("a.txt", b"version one");
    assert!(back_up(&f).complete);
    f.write("a.txt", b"version two, longer");
    let target = f.copy_of("a.txt");
    let done = AtomicBool::new(false);
    let mut request = f.request();
    let t = target.clone();
    request.faults = hook(move |op| {
        if let Op::Place(temp) = op
            && temp.to_string_lossy().contains("files")
            && !done.swap(true, Ordering::SeqCst)
        {
            fs::write(&t, b"changed by someone, quickly").unwrap();
        }
        Ok(())
    });
    let report = run(&plan(request).unwrap(), &Progress::new());
    assert_eq!(report.conflicts.len(), 1, "{report:?}");
    assert_eq!(fs::read(&target).unwrap(), b"changed by someone, quickly");
    assert!(temp_files(&f.dest).is_empty());
}

#[test]
fn an_unreadable_manifest_has_a_plain_stable_error() {
    let f = fixture();
    f.write("a.txt", b"x");
    fs::create_dir_all(f.set_dir()).unwrap();
    fs::write(f.set_dir().join("manifest.json"), b"garbage").unwrap();
    let err = plan(f.request()).err().unwrap();
    assert!(matches!(
        err,
        rustclean_backup::PlanError::ExistingManifest(_)
    ));
    let text = err.to_string();
    assert!(text.contains("cannot be read") && text.contains("nothing was changed"));
    assert!(text.contains("new backup name"));
}

#[cfg(unix)]
#[test]
fn protected_places_are_found_when_home_is_reached_through_a_link() {
    let f = fixture();
    let real_home = f.base.join("real_home");
    let link_home = f.base.join("link_home");
    // A protected, non-name-listed location on this OS.
    let rel = if cfg!(target_os = "macos") {
        "Library/Keychains"
    } else {
        ".password-store"
    };
    let root = real_home.join(rel);
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("entry.dat"), b"SECRET-BYTES").unwrap();
    std::os::unix::fs::symlink(&real_home, &link_home).unwrap();
    let mut request = f.request();
    request.home = link_home.clone();
    request.selection.roots = vec![root.clone()];
    let planned = plan(request).unwrap();
    assert!(
        planned
            .not_backed_up
            .iter()
            .any(|n| n.path.ends_with("entry.dat")),
        "{:?}",
        planned.not_backed_up
    );
    let report = run(&planned, &Progress::new());
    assert!(report.copied.is_empty(), "{report:?}");
}
