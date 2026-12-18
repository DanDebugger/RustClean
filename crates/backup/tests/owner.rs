use std::fs;

use rustclean_backup::{
    PlanError, Selection, default_set_name, machine_fingerprint, owner_id, owner_id_with, plan, run,
};
use rustclean_core::Progress;
use rustclean_safety::platform::canonicalize;

fn dir() -> (tempfile::TempDir, std::path::PathBuf) {
    let t = tempfile::tempdir().unwrap();
    let p = canonicalize(t.path()).unwrap().join("data");
    (t, p)
}

#[test]
fn the_id_is_created_once_and_is_stable_and_unique_per_data_folder() {
    let (_t, a) = dir();
    let (_u, b) = dir();
    let id = owner_id(&a).unwrap();
    assert_eq!(id.len(), 32);
    assert_eq!(owner_id(&a).unwrap(), id);
    assert_ne!(owner_id(&b).unwrap(), id);
    assert_eq!(default_set_name(&id), format!("Latest ({})", &id[..8]));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(a.join("backup/owner-id"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn a_damaged_id_file_is_set_aside_not_deleted_or_trusted() {
    let (_t, a) = dir();
    fs::create_dir_all(a.join("backup")).unwrap();
    for bytes in [
        &b""[..],
        b"not an id",
        b"ABCDEF0123456789ABCDEF0123456789",
        &[0xff; 40],
    ] {
        fs::write(a.join("backup/owner-id"), bytes).unwrap();
        let id = owner_id(&a).unwrap();
        assert_eq!(id.len(), 32);
        assert!(
            fs::read_to_string(a.join("backup/owner-id"))
                .unwrap()
                .starts_with(&id)
        );
    }
    let kept = fs::read_dir(a.join("backup"))
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("owner-id.damaged")
        })
        .count();
    assert_eq!(kept, 4);
}

#[cfg(unix)]
#[test]
fn a_linked_id_file_or_folder_is_never_followed() {
    let (t, a) = dir();
    let elsewhere = t.path().join("elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    fs::write(elsewhere.join("id"), b"0123456789abcdef0123456789abcdef").unwrap();
    fs::create_dir_all(a.join("backup")).unwrap();
    std::os::unix::fs::symlink(elsewhere.join("id"), a.join("backup/owner-id")).unwrap();
    let id = owner_id(&a).unwrap();
    assert_ne!(id, "0123456789abcdef0123456789abcdef");
    assert_eq!(
        fs::read(elsewhere.join("id")).unwrap(),
        b"0123456789abcdef0123456789abcdef"
    );

    let (u, b) = dir();
    let target = u.path().join("target");
    fs::create_dir_all(&target).unwrap();
    fs::create_dir_all(&b).unwrap();
    std::os::unix::fs::symlink(&target, b.join("backup")).unwrap();
    assert!(owner_id(&b).is_err());
    assert_eq!(fs::read_dir(&target).unwrap().count(), 0);
}

fn machine(name: &'static str) -> impl Fn() -> Option<String> {
    move || Some(name.to_string())
}

#[test]
fn the_id_is_tied_to_the_machine() {
    let (_t, a) = dir();
    let id = owner_id_with(&a, &machine("machine-1")).unwrap();
    // Same machine, same id, again and again.
    assert_eq!(owner_id_with(&a, &machine("machine-1")).unwrap(), id);
    // The folder copied to another machine (or a clone): not trusted.
    let new = owner_id_with(&a, &machine("machine-2")).unwrap();
    assert_ne!(new, id);
    let aside = fs::read_to_string(a.join("backup/owner-id.damaged")).unwrap();
    assert!(aside.starts_with(&id), "the old file is kept: {aside}");
    assert_eq!(owner_id_with(&a, &machine("machine-2")).unwrap(), new);
    // No fingerprint at all keeps working (no worse than before).
    let none = owner_id_with(&a, &|| None).unwrap();
    assert_eq!(owner_id_with(&a, &|| None).unwrap(), none);
}

#[test]
fn a_copied_app_data_folder_for_another_user_gets_a_new_id() {
    let (_t, a) = dir();
    let (_u, b) = dir();
    let id = owner_id_with(&a, &machine("same machine")).unwrap();
    fs::create_dir_all(b.join("backup")).unwrap();
    fs::copy(a.join("backup/owner-id"), b.join("backup/owner-id")).unwrap();
    assert_ne!(owner_id_with(&b, &machine("same machine")).unwrap(), id);
}

#[test]
fn an_id_without_a_binding_is_not_trusted() {
    let (_t, a) = dir();
    fs::create_dir_all(a.join("backup")).unwrap();
    let old = "0123456789abcdef0123456789abcdef";
    fs::write(a.join("backup/owner-id"), old).unwrap();
    assert_ne!(owner_id_with(&a, &machine("m")).unwrap(), old);
    assert_eq!(
        fs::read(a.join("backup/owner-id.damaged")).unwrap(),
        old.as_bytes()
    );
}

#[test]
fn a_set_made_under_a_cloned_id_is_refused_after_the_id_changes() {
    let (t, data) = dir();
    let base = canonicalize(t.path()).unwrap();
    let (home, drive, src) = (
        base.join("home"),
        base.join("drive"),
        base.join("home/Documents"),
    );
    for d in [&drive, &src] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(src.join("a.txt"), b"mine").unwrap();
    let request = |owner: &str| {
        let mut r = rustclean_backup::BackupRequest::new(
            &home,
            &drive,
            "Latest",
            Selection {
                roots: vec![src.clone()],
                ..Selection::default()
            },
        );
        r.owner = Some(owner.to_string());
        r
    };
    let old = owner_id_with(&data, &machine("original")).unwrap();
    assert!(run(&plan(request(&old)).unwrap(), &Progress::new()).complete);
    // The clone sees the same data folder but another machine.
    let new = owner_id_with(&data, &machine("clone")).unwrap();
    assert_ne!(new, old);
    assert!(matches!(plan(request(&new)), Err(PlanError::OtherOwner)));
    assert_eq!(
        fs::read(drive.join("RustClean Backup/Latest/files/Documents/a.txt")).unwrap(),
        b"mine"
    );
}

#[test]
fn a_fingerprint_is_available_here() {
    // On every supported OS at least the host name exists.
    assert!(machine_fingerprint().is_some());
}
