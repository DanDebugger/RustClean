mod common;

use std::fs;
use std::io;

use common::*;
use rustclean_backup::{
    BackupSet, ConflictPolicy, Entry, EntryKind, Manifest, Op, RestoreError, RestoreStop, SetState,
    inspect, plan, plan_restore, plan_restore_with, restore, run,
};
use rustclean_core::Progress;

fn backed_up() -> (Fixture, BackupSet) {
    let f = fixture();
    f.write("a.txt", b"alpha");
    f.write("sub/b.bin", &[9u8; 3000]);
    let report = run(&plan(f.request()).unwrap(), &Progress::new());
    assert!(report.complete, "{report:?}");
    let mut sets = inspect(&f.dest);
    assert_eq!(sets.len(), 1);
    let set = sets.remove(0);
    (f, set)
}

fn restored_dir(f: &Fixture) -> std::path::PathBuf {
    f.base.join("restored")
}

fn go(f: &Fixture, set: &BackupSet, policy: ConflictPolicy) -> rustclean_backup::RestoreReport {
    let plan = plan_restore(set, &restored_dir(f), policy, &f.home).unwrap();
    restore(&plan, &Progress::new())
}

#[test]
fn restores_into_a_new_folder_and_resumes() {
    let (f, set) = backed_up();
    #[cfg(unix)]
    std::os::unix::fs::symlink("a.txt", f.src.join("link")).unwrap();
    // Back up again so the link is in the manifest.
    run(&plan(f.request()).unwrap(), &Progress::new());
    let set2 = inspect(&f.dest).remove(0);
    drop(set);
    let report = go(&f, &set2, ConflictPolicy::Skip);
    assert!(report.is_complete(), "{report:?}");
    let out = restored_dir(&f).join("Documents");
    assert_eq!(fs::read(out.join("a.txt")).unwrap(), b"alpha");
    assert_eq!(fs::read(out.join("sub/b.bin")).unwrap(), vec![9u8; 3000]);
    assert!(temp_files(&restored_dir(&f)).is_empty());
    #[cfg(unix)]
    {
        assert_eq!(report.symlinks_not_restored.len(), 1);
        assert!(!out.join("link").exists() && fs::symlink_metadata(out.join("link")).is_err());
    }
    // The backup itself is untouched by a restore.
    assert!(
        rustclean_backup::verify_set(&f.set_dir(), &Progress::new())
            .unwrap()
            .is_clean()
    );
    // A repeat run recognises what is already there.
    let again = go(&f, &set2, ConflictPolicy::Skip);
    assert!(
        again.restored.is_empty() && again.already_present.len() == 2,
        "{again:?}"
    );
    assert!(again.is_complete());
    let lines = f.log_lines();
    assert!(lines.iter().any(|l| l.contains("\"event\":\"restore\"")));
}

#[test]
fn conflicts_skip_or_keep_both_and_never_replace() {
    let (f, set) = backed_up();
    let existing = restored_dir(&f).join("Documents");
    fs::create_dir_all(&existing).unwrap();
    fs::write(existing.join("a.txt"), b"mine, different").unwrap();

    let skipped = go(&f, &set, ConflictPolicy::Skip);
    assert_eq!(skipped.conflicts.len(), 1);
    assert_eq!(
        fs::read(existing.join("a.txt")).unwrap(),
        b"mine, different"
    );
    assert!(!existing.join("a (restored).txt").exists());
    assert_eq!(skipped.restored, ["Documents/sub/b.bin"]);

    let both = go(&f, &set, ConflictPolicy::KeepBoth);
    assert_eq!(
        both.kept_both,
        [(
            "Documents/a.txt".to_string(),
            "a (restored).txt".to_string()
        )]
    );
    assert_eq!(
        fs::read(existing.join("a.txt")).unwrap(),
        b"mine, different"
    );
    assert_eq!(
        fs::read(existing.join("a (restored).txt")).unwrap(),
        b"alpha"
    );

    let again = go(&f, &set, ConflictPolicy::KeepBoth);
    assert_eq!(again.kept_both[0].1, "a (restored 2).txt");
    assert!(temp_files(&restored_dir(&f)).is_empty());
}

#[test]
fn a_damaged_or_truncated_backup_copy_is_not_restored() {
    let (f, set) = backed_up();
    // Same size, one byte different.
    let mut bytes = fs::read(f.copy_of("a.txt")).unwrap();
    bytes[0] ^= 1;
    fs::write(f.copy_of("a.txt"), bytes).unwrap();
    // Cut short.
    fs::write(f.copy_of("sub/b.bin"), [9u8; 10]).unwrap();
    let report = go(&f, &set, ConflictPolicy::Skip);
    assert_eq!(report.failed.len(), 2, "{report:?}");
    assert!(report.failed.iter().any(|(_, why)| why.contains("hash")));
    assert!(report.restored.is_empty());
    let out = restored_dir(&f).join("Documents");
    assert!(!out.join("a.txt").exists() && !out.join("sub/b.bin").exists());
    assert!(temp_files(&restored_dir(&f)).is_empty());
    // A missing copy is also reported.
    fs::remove_file(f.copy_of("a.txt")).unwrap();
    let report = go(&f, &set, ConflictPolicy::Skip);
    assert!(
        report
            .failed
            .iter()
            .any(|(p, why)| p.ends_with("a.txt") && why.contains("missing"))
    );
}

fn forged(f: &Fixture, paths: &[&str]) -> BackupSet {
    let mut manifest = Manifest::new(1);
    manifest.entries = paths
        .iter()
        .map(|p| Entry {
            path: (*p).into(),
            size: 1,
            mtime: 0,
            blake3: Some(blake3::hash(b"x").to_hex().to_string()),
            kind: EntryKind::File,
            mode: Some(0o4755),
            symlink_target: None,
        })
        .collect();
    BackupSet {
        name: "forged".into(),
        dir: f.set_dir(),
        state: SetState::Ready(Box::new(manifest)),
    }
}

#[test]
fn a_hostile_manifest_cannot_write_outside_the_restore_folder() {
    let (f, _set) = backed_up();
    let set = forged(
        &f,
        &["../escape.txt", "/etc/evil", "a/../../x", "ok.txt", "CON"],
    );
    let plan = plan_restore(&set, &restored_dir(&f), ConflictPolicy::Skip, &f.home).unwrap();
    assert_eq!(plan.rejected.len(), 4);
    assert_eq!(plan.items.len(), 1);
    let report = restore(&plan, &Progress::new());
    assert!(!f.base.join("escape.txt").exists());
    assert!(!report.is_complete());
    // The one safe entry has no backup copy, so it fails; nothing is written.
    assert_eq!(report.failed.len(), 1);
    assert!(!restored_dir(&f).join("ok.txt").exists());
}

#[test]
fn an_unreadable_manifest_cannot_be_planned() {
    let (f, _set) = backed_up();
    fs::write(f.set_dir().join("manifest.json"), br#"{"schema":1,"created":1,"app_version":"x","complete":true,"roots":[],"entries":[{"path":"../x","size":0,"mtime":0,"kind":"dir"}]}"#).unwrap();
    let set = inspect(&f.dest).remove(0);
    assert!(matches!(set.state, SetState::Unreadable(_)));
    assert!(matches!(
        plan_restore(&set, &restored_dir(&f), ConflictPolicy::Skip, &f.home),
        Err(RestoreError::Unreadable(_))
    ));
}

#[test]
fn protected_and_backup_destinations_are_refused() {
    let (f, set) = backed_up();
    let rules = rustclean_safety::ProtectionRules::for_home(&f.home);
    let ssh = f.home.join(".ssh");
    assert!(rules.protection_reason(&ssh).is_some());
    for dest in [ssh, f.home.clone(), f.set_dir().join("files/inside")] {
        let result = plan_restore(&set, &dest, ConflictPolicy::Skip, &f.home);
        assert!(result.is_err(), "{dest:?}");
    }
    assert!(!f.home.join(".ssh").exists());
    assert!(matches!(
        plan_restore(
            &set,
            std::path::Path::new("relative"),
            ConflictPolicy::Skip,
            &f.home
        ),
        Err(RestoreError::NotAbsolute)
    ));
}

#[cfg(unix)]
#[test]
fn a_link_in_the_restore_folder_is_never_followed() {
    let (f, set) = backed_up();
    let outside = f.base.join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::create_dir_all(restored_dir(&f)).unwrap();
    std::os::unix::fs::symlink(&outside, restored_dir(&f).join("Documents")).unwrap();
    let report = go(&f, &set, ConflictPolicy::Skip);
    assert!(!report.failed.is_empty(), "{report:?}");
    assert!(report.restored.is_empty());
    assert!(tree(&outside).is_empty());
}

#[cfg(unix)]
#[test]
fn a_folder_swapped_for_a_link_mid_restore_is_caught() {
    let (f, set) = backed_up();
    let outside = f.base.join("outside");
    fs::create_dir_all(&outside).unwrap();
    let sub = restored_dir(&f).join("Documents/sub");
    let swapped = std::sync::atomic::AtomicBool::new(false);
    let (sub2, outside2) = (sub.clone(), outside.clone());
    let faults = hook(move |op| {
        if let Op::Place(temp) = op
            && temp.starts_with(&sub2)
            && !swapped.swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            // The attacker swaps the (empty) folder for a link.
            for entry in fs::read_dir(&sub2).unwrap().flatten() {
                if !entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".rustclean-tmp-")
                {
                    panic!("unexpected file");
                }
            }
            let parked = sub2.with_file_name("sub-parked");
            fs::rename(&sub2, &parked).unwrap();
            std::os::unix::fs::symlink(&outside2, &sub2).unwrap();
        }
        Ok(())
    });
    let plan = plan_restore_with(
        &set,
        &restored_dir(&f),
        ConflictPolicy::Skip,
        &f.home,
        faults,
    )
    .unwrap();
    let report = restore(&plan, &Progress::new());
    assert!(
        report.failed.iter().any(|(_, why)| why.contains("changed")),
        "{report:?}"
    );
    assert!(tree(&outside).is_empty(), "{:?}", tree(&outside));
}

#[test]
fn a_full_disk_or_cancel_stops_without_partial_files() {
    let (f, set) = backed_up();
    let faults = hook(|op| match op {
        Op::Write { total, .. } if total > 0 => Err(io::ErrorKind::StorageFull.into()),
        Op::Write { path, .. } if path.to_string_lossy().contains("sub") => {
            Err(io::ErrorKind::StorageFull.into())
        }
        _ => Ok(()),
    });
    let plan = plan_restore_with(
        &set,
        &restored_dir(&f),
        ConflictPolicy::Skip,
        &f.home,
        faults,
    )
    .unwrap();
    let report = restore(&plan, &Progress::new());
    assert!(
        matches!(report.stopped, Some(RestoreStop::Destination(_))),
        "{report:?}"
    );
    assert!(!restored_dir(&f).join("Documents/sub/b.bin").exists());
    assert!(temp_files(&restored_dir(&f)).is_empty());

    let progress = Progress::new();
    progress.cancel();
    let plan = plan_restore(&set, &f.base.join("never"), ConflictPolicy::Skip, &f.home).unwrap();
    let report = restore(&plan, &progress);
    assert_eq!(report.stopped, Some(RestoreStop::Cancelled));
    assert!(report.restored.is_empty());
}

#[test]
fn restore_never_applies_setuid_bits() {
    let (f, _set) = backed_up();
    // Honest backup, tampered mode in the manifest.
    let path = f.set_dir().join("manifest.json");
    let text = fs::read_to_string(&path).unwrap();
    let mut manifest: Manifest = serde_json::from_str(&text).unwrap();
    for e in manifest
        .entries
        .iter_mut()
        .filter(|e| e.kind == EntryKind::File)
    {
        e.mode = Some(0o4777);
    }
    fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    let set = inspect(&f.dest).remove(0);
    let report = go(&f, &set, ConflictPolicy::Skip);
    assert!(report.is_complete(), "{report:?}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(restored_dir(&f).join("Documents/a.txt"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o7000, 0);
    }
}

/// Rule 12: a backup never changes what a scan reports.
#[test]
fn a_backup_does_not_change_any_cleanup_scan() {
    use rustclean_core::{SafetyClass, ScanTarget, Scanner};
    let f = fixture();
    let caches = f.home.join("Library/Caches/Example");
    fs::create_dir_all(&caches).unwrap();
    fs::write(caches.join("one.cache"), b"1").unwrap();
    fs::write(caches.join("two.cache"), b"22").unwrap();
    let scan = || {
        let rules = rustclean_safety::ProtectionRules::for_home(&f.home);
        let targets = vec![
            ScanTarget::new("Caches", caches.clone(), SafetyClass::Safe),
            ScanTarget::new("Drive", f.dest.clone(), SafetyClass::Safe),
        ];
        let report = Scanner::new(rules).scan(targets, None, &Progress::new());
        let mut rows: Vec<String> = report
            .candidates
            .iter()
            .filter(|c| !c.path.starts_with(&f.dest))
            .map(|c| format!("{} {} {:?}", c.path.display(), c.size, c.class))
            .collect();
        rows.sort();
        rows
    };
    let before = scan();
    assert_eq!(before.len(), 2);
    // Back up the very folder that is being scanned.
    let mut request = f.request();
    request.selection.roots = vec![caches.clone()];
    let report = run(&plan(request).unwrap(), &Progress::new());
    assert!(report.complete, "{report:?}");
    assert_eq!(report.copied.len(), 2);
    assert_eq!(scan(), before);
}
