//! An opt-in applies ONLY to the destination drive it was confirmed for.

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use common::*;
use rustclean_backup::{
    BackupRequest, DriveId, Selection, SourceError, StopReason, destination_identity, plan, run,
};
use rustclean_core::Progress;

fn drive(f: &Fixture, name: &str) -> PathBuf {
    let d = f.base.join(name);
    fs::create_dir_all(&d).unwrap();
    d
}

fn request(f: &Fixture, dest: &Path, selection: &Selection) -> BackupRequest {
    BackupRequest::new(&f.home, dest, "Latest", selection.clone())
}

fn with_env(f: &Fixture) -> Selection {
    f.write(".env", b"TOKEN=1");
    f.write("ok.txt", b"ok");
    f.selection()
}

fn left_out(p: &rustclean_backup::BackupPlan) -> Vec<String> {
    p.not_backed_up
        .iter()
        .map(|n| n.path.file_name().unwrap().to_string_lossy().into_owned())
        .collect()
}

fn id_file(dest: &Path) -> PathBuf {
    dest.join("RustClean Backup/drive-id")
}

#[test]
fn an_opt_in_is_honoured_for_its_drive_and_binds_on_the_first_run() {
    let f = fixture();
    let a = drive(&f, "driveA");
    let mut selection = with_env(&f);
    let pending = destination_identity(&a).unwrap();
    assert_eq!(pending.drive, DriveId::Pending);
    selection
        .set_opt_in(&pending, &f.src.join(".env"), true)
        .unwrap();

    // Before the first run: honoured through the pending (path) key.
    let planned = plan(request(&f, &a, &selection)).unwrap();
    assert!(!left_out(&planned).contains(&".env".to_string()));
    let report = run(&planned, &Progress::new());
    assert!(report.complete, "{report:?}");
    assert!(fs::read(f.set_dir_on(&a).join("files/Documents/.env")).is_ok());

    // The run created the id; binding moves the pending opt-in onto it.
    let after = report.drive.clone().expect("identity after the run");
    assert!(matches!(after.drive, DriveId::Known(_)));
    assert!(selection.opt_ins_for(&after).is_empty(), "not bound yet");
    selection.bind_pending(&after);
    assert!(selection.opt_ins_for(&after).contains(&f.src.join(".env")));
    assert!(selection.opt_ins_for(&pending).is_empty());

    // Honoured again for the same drive (path and id).
    let again = plan(request(&f, &a, &selection)).unwrap();
    assert!(!left_out(&again).contains(&".env".to_string()));
    let report = run(&again, &Progress::new());
    assert!(report.complete && report.copied.is_empty(), "{report:?}");
    assert_eq!(destination_identity(&a).unwrap(), after);
}

#[test]
fn another_drive_or_a_new_drive_at_the_same_path_asks_again() {
    let f = fixture();
    let a = drive(&f, "driveA");
    let b = drive(&f, "driveB");
    let mut selection = with_env(&f);
    selection
        .set_opt_in(
            &destination_identity(&a).unwrap(),
            &f.src.join(".env"),
            true,
        )
        .unwrap();
    let report = run(
        &plan(request(&f, &a, &selection)).unwrap(),
        &Progress::new(),
    );
    selection.bind_pending(report.drive.as_ref().unwrap());

    // A different drive at a different path.
    let for_b = plan(request(&f, &b, &selection)).unwrap();
    assert!(left_out(&for_b).contains(&".env".to_string()));
    let reason = &for_b
        .not_backed_up
        .iter()
        .find(|n| n.path.ends_with(".env"))
        .unwrap()
        .reason;
    assert!(reason.contains("different backup drive"), "{reason}");
    let report_b = run(&for_b, &Progress::new());
    assert!(
        !f.set_dir_on(&b).join("files/Documents/.env").exists(),
        "{report_b:?}"
    );

    // A different drive mounted at A's path: another id.
    fs::write(id_file(&a), b"0123456789abcdef0123456789abcdef\n").unwrap();
    let swapped = plan(request(&f, &a, &selection)).unwrap();
    assert!(left_out(&swapped).contains(&".env".to_string()));

    // A fresh, empty drive at A's path: no id at all.
    fs::rename(a.join("RustClean Backup"), f.base.join("old-A")).unwrap();
    let fresh = plan(request(&f, &a, &selection)).unwrap();
    assert!(left_out(&fresh).contains(&".env".to_string()));
}

#[test]
fn a_damaged_or_missing_drive_id_means_no_opt_ins() {
    let f = fixture();
    let a = drive(&f, "driveA");
    let mut selection = with_env(&f);
    selection
        .set_opt_in(
            &destination_identity(&a).unwrap(),
            &f.src.join(".env"),
            true,
        )
        .unwrap();
    let report = run(
        &plan(request(&f, &a, &selection)).unwrap(),
        &Progress::new(),
    );
    selection.bind_pending(report.drive.as_ref().unwrap());

    for bytes in [
        &b""[..],
        b"garbage",
        b"0123456789ABCDEF0123456789ABCDEF\n",
        &[0xff; 40],
    ] {
        fs::write(id_file(&a), bytes).unwrap();
        assert_eq!(destination_identity(&a).unwrap().drive, DriveId::Unusable);
        let planned = plan(request(&f, &a, &selection)).unwrap();
        assert!(left_out(&planned).contains(&".env".to_string()));
        assert_eq!(
            selection.clone().set_opt_in(
                &destination_identity(&a).unwrap(),
                &f.src.join(".env"),
                true
            ),
            Err(SourceError::DriveUnusable)
        );
        // The backup itself still works; the damaged file is not touched.
        let report = run(&planned, &Progress::new());
        assert!(report.stopped.is_none(), "{report:?}");
        assert_eq!(fs::read(id_file(&a)).unwrap(), bytes);
    }
}

#[cfg(unix)]
#[test]
fn a_linked_drive_id_or_folder_is_never_followed_or_written_through() {
    let f = fixture();
    let a = drive(&f, "driveA");
    let b = drive(&f, "driveB");
    let selection = with_env(&f);
    let target = f.base.join("elsewhere");
    fs::write(&target, b"0123456789abcdef0123456789abcdef\n").unwrap();
    fs::create_dir_all(a.join("RustClean Backup")).unwrap();
    std::os::unix::fs::symlink(&target, id_file(&a)).unwrap();
    assert_eq!(destination_identity(&a).unwrap().drive, DriveId::Unusable);
    let report = run(
        &plan(request(&f, &a, &selection)).unwrap(),
        &Progress::new(),
    );
    assert!(report.stopped.is_none(), "{report:?}");
    assert_eq!(
        fs::read(&target).unwrap(),
        b"0123456789abcdef0123456789abcdef\n"
    );
    assert!(
        fs::symlink_metadata(id_file(&a))
            .unwrap()
            .file_type()
            .is_symlink()
    );

    // A linked "RustClean Backup" folder.
    let outside = drive(&f, "outside");
    std::os::unix::fs::symlink(&outside, b.join("RustClean Backup")).unwrap();
    assert_eq!(destination_identity(&b).unwrap().drive, DriveId::Unusable);
    assert!(tree(&outside).is_empty());
}

#[test]
fn a_drive_that_changes_between_the_plan_and_the_run_stops_the_run() {
    let f = fixture();
    let a = drive(&f, "driveA");
    let selection = with_env(&f);
    let planned = plan(request(&f, &a, &selection)).unwrap();
    assert_eq!(planned.drive.drive, DriveId::Pending);
    // Another drive (with an id of its own) is swapped in.
    fs::create_dir_all(a.join("RustClean Backup")).unwrap();
    fs::write(id_file(&a), b"fedcba9876543210fedcba9876543210\n").unwrap();
    let report = run(&planned, &Progress::new());
    assert!(
        matches!(report.stopped, Some(StopReason::Destination(_))),
        "{report:?}"
    );
    assert!(report.copied.is_empty() && !report.complete);
    assert_eq!(
        fs::read(id_file(&a)).unwrap(),
        b"fedcba9876543210fedcba9876543210\n"
    );
}
