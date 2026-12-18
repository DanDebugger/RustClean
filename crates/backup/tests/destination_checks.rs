//! Destination checks the page relies on: the engine must refuse, or at least
//! say so, when the destination and the sources overlap or point at
//! RustClean's own data.

mod common;

use std::fs;

use common::*;
#[cfg(unix)]
use rustclean_backup::Selection;
use rustclean_backup::{BackupRequest, plan, run};
use rustclean_core::Progress;
use rustclean_safety::{platform, quarantine};

#[test]
fn a_source_inside_the_destination_is_refused_or_reported_not_silently_empty() {
    let f = fixture();
    f.write("a.txt", b"precious");
    // Destination is the folder that holds the picked folder.
    let req = BackupRequest::new(&f.home, &f.home, "Latest", f.selection());
    match plan(req) {
        Err(_) => {}
        Ok(p) => {
            let report = run(&p, &Progress::new());
            assert!(
                p.files > 0 || !report.complete,
                "a source inside the destination produced an empty backup that reports \
                 complete (files={}, left out={})",
                p.files,
                p.not_backed_up.len()
            );
        }
    }
}

#[test]
fn a_destination_inside_rustcleans_app_data_or_quarantine_is_refused() {
    let f = fixture();
    f.write("a.txt", b"x");
    let app_data = platform::app_data_dir(&f.home);
    let quarantine = quarantine::quarantine_root(&app_data);
    for dest in [app_data.join("backup-here"), quarantine.join("session")] {
        fs::create_dir_all(&dest).unwrap();
        let req = BackupRequest::new(&f.home, &dest, "Latest", f.selection());
        assert!(
            plan(req).is_err(),
            "{} was accepted as a backup destination",
            dest.display()
        );
        assert!(
            !dest.join("RustClean Backup").exists(),
            "nothing may be written there"
        );
    }
}

#[cfg(unix)]
#[test]
fn a_typed_path_through_a_link_into_the_source_or_quarantine_is_refused() {
    let f = fixture();
    f.write("a.txt", b"x");
    let app_data = platform::app_data_dir(&f.home);
    let quarantine = quarantine::quarantine_root(&app_data);
    fs::create_dir_all(&quarantine).unwrap();
    for (name, target) in [("to-src", f.src.clone()), ("to-quarantine", quarantine)] {
        let link = f.base.join(name);
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let req = BackupRequest::new(&f.home, &link, "Latest", f.selection());
        assert!(plan(req).is_err(), "{name} was accepted");
    }
    assert!(!f.src.join("RustClean Backup").exists());
}

#[cfg(unix)]
#[test]
fn a_read_only_destination_stops_cleanly_and_writes_nothing() {
    use std::os::unix::fs::PermissionsExt;
    let f = fixture();
    f.write("a.txt", b"x");
    fs::set_permissions(&f.dest, fs::Permissions::from_mode(0o555)).unwrap();
    let writable = fs::File::create(f.dest.join("probe")).is_ok();
    if writable {
        // Running as a user that ignores permissions: nothing to test.
        fs::set_permissions(&f.dest, fs::Permissions::from_mode(0o755)).unwrap();
        return;
    }
    let report = run(&plan(f.request()).unwrap(), &Progress::new());
    fs::set_permissions(&f.dest, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(report.stopped.is_some() && !report.complete, "{report:?}");
    assert_eq!(fs::read_dir(&f.dest).unwrap().count(), 0);
    let _ = Selection::default();
}
