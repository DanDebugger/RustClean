//! Two computers (or two user accounts) backing up to ONE drive with the same
//! set name (the app always uses "Latest"). Each fake home is a tempdir; the
//! drive is a third.
//!
//! The only overwrite the plan allows is "RustClean replacing its own earlier
//! copy". The manifest has no owner, so "its own" means "whatever the shared
//! manifest records" - which includes the OTHER computer's copies.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use rustclean_backup::{
    BackupRequest, PlanError, Selection, default_set_name, load_manifest, owner_id, plan, run,
    verify_set,
};
use rustclean_core::Progress;
use rustclean_safety::platform::{self, canonicalize};

struct Shared {
    _tmp: tempfile::TempDir,
    home_a: PathBuf,
    home_b: PathBuf,
    drive: PathBuf,
}

fn shared() -> Shared {
    let tmp = tempfile::tempdir().unwrap();
    let base = canonicalize(tmp.path()).unwrap();
    let (home_a, home_b, drive) = (base.join("a"), base.join("b"), base.join("drive"));
    for dir in [&home_a, &home_b, &drive] {
        fs::create_dir_all(dir).unwrap();
    }
    Shared {
        _tmp: tmp,
        home_a,
        home_b,
        drive,
    }
}

fn put(home: &Path, folder: &str, rel: &str, bytes: &[u8], secs: u64) -> PathBuf {
    let path = home.join(folder).join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, bytes).unwrap();
    let f = fs::OpenOptions::new().write(true).open(&path).unwrap();
    f.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(secs))
        .unwrap();
    path
}

/// The set this computer uses by default.
fn set_name(home: &Path) -> String {
    default_set_name(&owner_id(&platform::app_data_dir(home)).unwrap())
}

fn request(home: &Path, folder: &str, drive: &Path, set: &str) -> BackupRequest {
    let selection = Selection {
        roots: vec![home.join(folder)],
        ..Selection::default()
    };
    BackupRequest::new(home, drive, set, selection)
}

/// Backs up into this computer's own default set.
fn back_up(home: &Path, folder: &str, drive: &Path) -> rustclean_backup::BackupReport {
    let name = set_name(home);
    run(
        &plan(request(home, folder, drive, &name)).unwrap(),
        &Progress::new(),
    )
}

fn copy(drive: &Path, home: &Path, label: &str, rel: &str) -> PathBuf {
    drive
        .join("RustClean Backup")
        .join(set_name(home))
        .join("files")
        .join(label)
        .join(rel)
}

/// P1: computer B must never replace computer A's backup copies.
#[test]
fn a_second_computer_never_replaces_the_first_computers_copies() {
    let s = shared();
    put(
        &s.home_a,
        "Documents",
        "notes.txt",
        b"A: my thesis, v1",
        1_700_000_000,
    );
    assert!(back_up(&s.home_a, "Documents", &s.drive).complete);
    assert_eq!(
        fs::read(copy(&s.drive, &s.home_a, "Documents", "notes.txt")).unwrap(),
        b"A: my thesis, v1"
    );

    // Computer B has its own, different "Documents/notes.txt".
    put(
        &s.home_b,
        "Documents",
        "notes.txt",
        b"B: shopping list that is longer",
        1_800_000_000,
    );
    let report = back_up(&s.home_b, "Documents", &s.drive);

    assert_eq!(
        fs::read(copy(&s.drive, &s.home_a, "Documents", "notes.txt")).unwrap(),
        b"A: my thesis, v1",
        "computer A's backup copy was overwritten by computer B: {report:?}"
    );
}

/// B's file has the same size and modification time as A's different file:
/// B must not be told it is "already in the backup".
#[test]
fn a_file_of_the_same_size_and_time_on_another_computer_is_not_reported_as_backed_up() {
    let s = shared();
    put(&s.home_a, "Documents", "n.txt", b"AAAAAA", 1_700_000_000);
    assert!(back_up(&s.home_a, "Documents", &s.drive).complete);

    put(&s.home_b, "Documents", "n.txt", b"BBBBBB", 1_700_000_000);
    let report = back_up(&s.home_b, "Documents", &s.drive);
    let on_drive = fs::read(copy(&s.drive, &s.home_b, "Documents", "n.txt")).unwrap();
    // Whatever the policy is, B must not end up "complete" and "unchanged"
    // while B's bytes are nowhere on the drive.
    assert!(
        !(report.complete && on_drive != b"BBBBBB"),
        "B's run says complete (unchanged={}) but the drive holds A's bytes",
        report.unchanged
    );
}

/// Different folder labels coexist: nothing of A is lost (characterisation).
#[test]
fn a_second_computer_with_other_folders_keeps_the_first_computers_files_intact() {
    let s = shared();
    put(&s.home_a, "Documents", "a.txt", b"A's file", 1_700_000_000);
    assert!(back_up(&s.home_a, "Documents", &s.drive).complete);
    put(
        &s.home_b,
        "Pictures",
        "b.jpg",
        b"B's picture",
        1_700_000_000,
    );
    assert!(back_up(&s.home_b, "Pictures", &s.drive).complete);
    assert_eq!(
        fs::read(copy(&s.drive, &s.home_a, "Documents", "a.txt")).unwrap(),
        b"A's file"
    );
    for home in [&s.home_a, &s.home_b] {
        let set = s.drive.join("RustClean Backup").join(set_name(home));
        assert!(verify_set(&set, &Progress::new()).unwrap().is_clean());
    }
}

#[test]
fn each_computer_gets_its_own_set_by_default() {
    let s = shared();
    let (a, b) = (set_name(&s.home_a), set_name(&s.home_b));
    assert_ne!(a, b);
    assert!(a.starts_with("Latest ("));
    put(&s.home_a, "Documents", "n.txt", b"AAAAAA", 1_700_000_000);
    put(&s.home_b, "Documents", "n.txt", b"BBBBBB", 1_700_000_000);
    assert!(back_up(&s.home_a, "Documents", &s.drive).complete);
    assert!(back_up(&s.home_b, "Documents", &s.drive).complete);
    assert_eq!(
        fs::read(copy(&s.drive, &s.home_a, "Documents", "n.txt")).unwrap(),
        b"AAAAAA"
    );
    assert_eq!(
        fs::read(copy(&s.drive, &s.home_b, "Documents", "n.txt")).unwrap(),
        b"BBBBBB"
    );
    for (home, name) in [(&s.home_a, &a), (&s.home_b, &b)] {
        let manifest = load_manifest(
            &s.drive
                .join("RustClean Backup")
                .join(name)
                .join("manifest.json"),
        )
        .unwrap();
        assert_eq!(
            manifest.owner,
            Some(owner_id(&platform::app_data_dir(home)).unwrap())
        );
    }
}

#[test]
fn forcing_the_other_computers_set_name_is_refused_and_writes_nothing() {
    let s = shared();
    put(
        &s.home_a,
        "Documents",
        "notes.txt",
        b"A: my thesis, v1",
        1_700_000_000,
    );
    assert!(back_up(&s.home_a, "Documents", &s.drive).complete);
    let a_set = set_name(&s.home_a);
    let a_dir = s.drive.join("RustClean Backup").join(&a_set);
    let before = fs::read(a_dir.join("manifest.json")).unwrap();

    put(
        &s.home_b,
        "Documents",
        "notes.txt",
        b"B: different and longer",
        1_800_000_000,
    );
    put(
        &s.home_b,
        "Documents",
        "other.txt",
        b"B only",
        1_800_000_000,
    );
    let err = plan(request(&s.home_b, "Documents", &s.drive, &a_set))
        .err()
        .unwrap();
    assert!(matches!(err, PlanError::OtherOwner), "{err:?}");
    assert!(
        err.to_string()
            .contains("belongs to another computer or user")
    );

    // A plan made earlier cannot write either: run() checks the owner again.
    let own = set_name(&s.home_b);
    let stale = plan(request(&s.home_b, "Documents", &s.drive, &own)).unwrap();
    let b_dir = s.drive.join("RustClean Backup").join(&own);
    fs::create_dir_all(b_dir.join("files")).unwrap();
    fs::write(b_dir.join("manifest.json"), &before).unwrap();
    let report = run(&stale, &Progress::new());
    assert!(report.stopped.is_some() && !report.complete, "{report:?}");
    assert!(report.copied.is_empty());
    assert_eq!(fs::read(b_dir.join("manifest.json")).unwrap(), before);

    assert_eq!(fs::read(a_dir.join("manifest.json")).unwrap(), before);
    assert_eq!(
        fs::read(copy(&s.drive, &s.home_a, "Documents", "notes.txt")).unwrap(),
        b"A: my thesis, v1"
    );
    assert!(!a_dir.join("files/Documents/other.txt").exists());
    assert!(verify_set(&a_dir, &Progress::new()).unwrap().is_clean());
    assert!(
        fs::read_dir(a_dir.join("files/Documents"))
            .unwrap()
            .all(|e| !e
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".rustclean-tmp-"))
    );
}

#[test]
fn a_set_with_no_owner_is_never_written_to() {
    let s = shared();
    put(&s.home_a, "Documents", "n.txt", b"A", 1_700_000_000);
    assert!(back_up(&s.home_a, "Documents", &s.drive).complete);
    let dir = s.drive.join("RustClean Backup").join(set_name(&s.home_a));
    let text = fs::read_to_string(dir.join("manifest.json")).unwrap();
    let mut manifest: serde_json::Value = serde_json::from_str(&text).unwrap();
    manifest.as_object_mut().unwrap().remove("owner");
    fs::write(
        dir.join("manifest.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    // Not even its former owner may write: when in doubt, refuse.
    let err = plan(request(
        &s.home_a,
        "Documents",
        &s.drive,
        &set_name(&s.home_a),
    ))
    .err()
    .unwrap();
    assert!(matches!(err, PlanError::OtherOwner));
}
