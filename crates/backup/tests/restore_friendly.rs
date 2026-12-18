//! Restoring into a NEW folder inside a personal-content folder is allowed;
//! every other protected destination stays refused.

mod common;

use std::fs;

use common::*;
use rustclean_backup::{
    BackupSet, ConflictPolicy, RestoreError, inspect, plan, plan_restore, restore, run, verify_set,
};
use rustclean_core::Progress;

fn backed_up() -> (Fixture, BackupSet) {
    let f = fixture();
    f.write("a.txt", b"alpha");
    f.write("sub/b.bin", &[9u8; 3000]);
    // The backup source is not under the folders used below.
    let report = run(&plan(f.request()).unwrap(), &Progress::new());
    assert!(report.complete, "{report:?}");
    let set = inspect(&f.dest).remove(0);
    (f, set)
}

fn plan_for(
    f: &Fixture,
    set: &BackupSet,
    dest: &std::path::Path,
) -> Result<rustclean_backup::RestorePlan, RestoreError> {
    plan_restore(set, dest, ConflictPolicy::Skip, &f.home)
}

#[test]
fn a_new_folder_under_documents_works_end_to_end() {
    let (f, set) = backed_up();
    let dest = f.home.join("Documents/Restored 2026-12-18");
    let planned = plan_for(&f, &set, &dest).unwrap();
    assert!(planned.rejected.is_empty(), "{:?}", planned.rejected);
    let report = restore(&planned, &Progress::new());
    assert!(report.is_complete(), "{report:?}");
    assert_eq!(fs::read(dest.join("Documents/a.txt")).unwrap(), b"alpha");
    assert_eq!(
        fs::read(dest.join("Documents/sub/b.bin")).unwrap(),
        vec![9u8; 3000]
    );
    assert!(temp_files(&dest).is_empty());
    assert!(
        verify_set(&f.set_dir(), &Progress::new())
            .unwrap()
            .is_clean()
    );
    // Now it exists, so a second restore into it is refused.
    assert!(matches!(
        plan_for(&f, &set, &dest),
        Err(RestoreError::Destination(_))
    ));
}

#[test]
fn desktop_and_a_nested_new_folder_work_too() {
    let (f, set) = backed_up();
    fs::create_dir_all(f.home.join("Desktop")).unwrap();
    let dest = f.home.join("Desktop/Old stuff/Restored");
    let report = restore(&plan_for(&f, &set, &dest).unwrap(), &Progress::new());
    assert!(report.is_complete(), "{report:?}");
    assert!(dest.join("Documents/a.txt").exists());
}

#[test]
fn the_personal_folder_itself_and_existing_folders_are_refused() {
    let (f, set) = backed_up();
    let docs = f.home.join("Documents");
    for dest in [docs.clone(), f.home.join("Desktop")] {
        fs::create_dir_all(&dest).unwrap();
        assert!(plan_for(&f, &set, &dest).is_err(), "{dest:?}");
    }
    // An existing folder, even an empty one.
    let old = docs.join("Old");
    fs::create_dir_all(&old).unwrap();
    let err = plan_for(&f, &set, &old).err().unwrap();
    let text = err.to_string();
    assert!(
        text.contains("protected") && text.contains("new folder"),
        "{text}"
    );
    assert!(tree(&old).is_empty());
}

#[test]
fn other_protected_places_stay_refused() {
    let (f, set) = backed_up();
    let mut refused = vec![f.home.join(".ssh/x"), f.home.join(".gnupg/new")];
    if cfg!(target_os = "macos") {
        refused.push(f.home.join("Library/Keychains/x"));
    }
    for dest in &refused {
        assert!(plan_for(&f, &set, dest).is_err(), "{dest:?}");
        assert!(!dest.exists());
    }
    // A guarded name below a personal folder is refused as well.
    for dest in [
        f.home.join("Documents/proj/.git/Restored"),
        f.home.join("Documents/secret keys"),
    ] {
        assert!(plan_for(&f, &set, &dest).is_err(), "{dest:?}");
    }
    assert!(!f.home.join("Documents/proj").exists());
}

#[cfg(unix)]
#[test]
fn a_link_under_documents_is_refused() {
    let (f, set) = backed_up();
    let outside = f.base.join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::create_dir_all(f.home.join("Documents")).unwrap();
    std::os::unix::fs::symlink(&outside, f.home.join("Documents/link")).unwrap();
    assert!(plan_for(&f, &set, &f.home.join("Documents/link/New")).is_err());
    assert!(tree(&outside).is_empty());
}

#[cfg(unix)]
#[test]
fn a_symlinked_home_works_for_the_allowed_case_only() {
    let (f, set) = backed_up();
    let link_home = f.base.join("link_home");
    std::os::unix::fs::symlink(&f.home, &link_home).unwrap();
    // Given through the link, and through the real path.
    for (n, base) in [&link_home, &f.home].into_iter().enumerate() {
        let dest = base.join(format!("Documents/Restored {n}"));
        let planned = plan_restore(&set, &dest, ConflictPolicy::Skip, &link_home).unwrap();
        let report = restore(&planned, &Progress::new());
        assert!(report.is_complete(), "{report:?}");
        assert!(
            f.home
                .join(format!("Documents/Restored {n}/Documents/a.txt"))
                .exists()
        );
    }
    assert!(
        plan_restore(
            &set,
            &link_home.join("Documents"),
            ConflictPolicy::Skip,
            &link_home
        )
        .is_err()
    );
    assert!(
        plan_restore(
            &set,
            &link_home.join(".ssh/x"),
            ConflictPolicy::Skip,
            &link_home
        )
        .is_err()
    );
    assert!(
        plan_restore(
            &set,
            &f.home.join(".ssh/x"),
            ConflictPolicy::Skip,
            &link_home
        )
        .is_err()
    );
    assert!(!f.home.join(".ssh").exists());
}

/// Replaces `home/<name>` (a real folder) with a link to `target`, keeping
/// the real folder under another name.
#[cfg(unix)]
fn swap_for_link(f: &Fixture, name: &str, target: &std::path::Path) {
    let real = f.home.join(name);
    if real.exists() {
        fs::rename(&real, f.home.join(format!("{name}-real"))).unwrap();
    }
    std::os::unix::fs::symlink(target, &real).unwrap();
}

#[cfg(unix)]
#[test]
fn documents_linked_to_a_protected_folder_gives_no_waiver_and_writes_nothing() {
    let (f, set) = backed_up();
    let ssh = f.home.join(".ssh");
    fs::create_dir_all(&ssh).unwrap();
    swap_for_link(&f, "Documents", &ssh);
    for dest in [f.home.join("Documents/New"), f.home.join("Documents/A/B")] {
        let err = plan_for(&f, &set, &dest).err().unwrap();
        assert!(err.to_string().contains("link"), "{err}");
    }
    assert!(tree(&ssh).is_empty(), "{:?}", tree(&ssh));
}

#[cfg(unix)]
#[test]
fn a_personal_folder_linked_to_a_harmless_place_is_refused_too() {
    let (f, set) = backed_up();
    let outside = f.base.join("outside");
    fs::create_dir_all(&outside).unwrap();
    swap_for_link(&f, "Desktop", &outside);
    assert!(plan_for(&f, &set, &f.home.join("Desktop/New")).is_err());
    assert!(tree(&outside).is_empty());
}

#[cfg(unix)]
#[test]
fn the_personal_folder_swapped_for_a_link_after_the_plan_is_refused_at_run_time() {
    let (f, set) = backed_up();
    let outside = f.base.join("outside");
    fs::create_dir_all(&outside).unwrap();
    let planned = plan_for(&f, &set, &f.home.join("Documents/Restored")).unwrap();
    swap_for_link(&f, "Documents", &outside);
    let report = restore(&planned, &Progress::new());
    assert!(report.stopped.is_some(), "{report:?}");
    assert!(report.restored.is_empty());
    assert!(tree(&outside).is_empty(), "{:?}", tree(&outside));
}

#[cfg(unix)]
#[test]
fn a_folder_swapped_for_a_link_while_the_restore_folder_is_made_writes_nothing() {
    use rustclean_backup::{Op, plan_restore_with};
    let (f, set) = backed_up();
    let outside = f.base.join("outside");
    fs::create_dir_all(&outside).unwrap();
    let docs = f.home.join("Documents");
    let (a, outside2) = (docs.join("A"), outside.clone());
    let faults = hook(move |op| {
        // Just before "B" is made, "A" becomes a link to somewhere else.
        if let Op::CreateDir(p) = op
            && p.ends_with("A/B")
        {
            fs::rename(&a, a.with_file_name("A-real")).unwrap();
            std::os::unix::fs::symlink(&outside2, &a).unwrap();
        }
        Ok(())
    });
    let planned = plan_restore_with(
        &set,
        &docs.join("A/B"),
        ConflictPolicy::Skip,
        &f.home,
        faults,
    )
    .unwrap();
    let report = restore(&planned, &Progress::new());
    assert!(report.stopped.is_some(), "{report:?}");
    assert!(report.restored.is_empty());
    assert!(tree(&outside).is_empty(), "{:?}", tree(&outside));
}

#[test]
fn mail_and_thunderbird_folders_accept_a_new_restore_folder() {
    let (f, set) = backed_up();
    for rel in ["Library/Mail", ".thunderbird"] {
        fs::create_dir_all(f.home.join(rel)).unwrap();
        let dest = f.home.join(rel).join("Restored");
        let report = restore(&plan_for(&f, &set, &dest).unwrap(), &Progress::new());
        assert!(report.is_complete(), "{rel}: {report:?}");
        assert!(dest.join("Documents/a.txt").exists());
        // The folder itself stays refused wherever the OS protects it.
        let protected = rustclean_safety::ProtectionRules::for_home(&f.home)
            .protection_reason(&f.home.join(rel))
            .is_some();
        assert_eq!(
            plan_for(&f, &set, &f.home.join(rel)).is_err(),
            protected,
            "{rel}"
        );
    }
}
