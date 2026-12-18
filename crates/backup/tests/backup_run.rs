mod common;

use std::fs;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::*;
use rustclean_backup::{
    BackupSet, EntryKind, ManifestError, Op, PlanAction, PlanError, SetState, StopReason,
    load_manifest, plan, run, verify_set,
};
use rustclean_core::Progress;

fn back_up(f: &Fixture) -> rustclean_backup::BackupReport {
    let plan = plan(f.request()).unwrap();
    run(&plan, &Progress::new())
}

#[test]
fn plan_is_read_only() {
    let f = fixture();
    f.write("a.txt", b"hello");
    let plan = plan(f.request()).unwrap();
    assert_eq!(plan.files, 1);
    assert_eq!(plan.bytes_to_copy, 5);
    assert!(tree(&f.dest).is_empty(), "plan wrote to the destination");
    assert!(f.log_lines().is_empty());
}

#[test]
fn round_trip_then_incremental() {
    let f = fixture();
    f.write("a.txt", b"hello");
    f.write("sub/deeper/b.bin", &[7u8; 5000]);
    f.write("keep.txt", b"keep");

    let first = back_up(&f);
    assert!(first.complete, "{first:?}");
    assert_eq!(first.copied.len(), 3);
    assert_eq!(
        fs::read(f.copy_of("sub/deeper/b.bin")).unwrap(),
        vec![7u8; 5000]
    );
    assert!(temp_files(&f.dest).is_empty());
    let manifest = load_manifest(&f.set_dir().join("manifest.json")).unwrap();
    assert!(manifest.complete && manifest.encryption.is_none());
    assert_eq!(manifest.roots[0].label, "Documents");
    let clean = verify_set(&f.set_dir(), &Progress::new()).unwrap();
    assert!(clean.is_clean() && clean.checked == 3, "{clean:?}");

    // Nothing changed: nothing is copied.
    let second = back_up(&f);
    assert!(second.copied.is_empty() && second.unchanged == 3 && second.complete);

    // One file changes; only it is copied, replacing our own earlier copy.
    f.write("a.txt", b"hello, changed");
    let third = back_up(&f);
    assert_eq!(third.copied, ["Documents/a.txt"]);
    assert!(third.complete);
    assert_eq!(fs::read(f.copy_of("a.txt")).unwrap(), b"hello, changed");

    // A file gone from the source is never removed from the backup.
    fs::remove_file(f.src.join("keep.txt")).unwrap();
    let fourth = back_up(&f);
    assert!(fourth.complete);
    assert_eq!(fs::read(f.copy_of("keep.txt")).unwrap(), b"keep");
    let manifest = load_manifest(&f.set_dir().join("manifest.json")).unwrap();
    assert!(
        manifest
            .entries
            .iter()
            .any(|e| e.path == "Documents/keep.txt")
    );
    assert!(
        verify_set(&f.set_dir(), &Progress::new())
            .unwrap()
            .is_clean()
    );
}

#[test]
fn same_bytes_with_a_new_time_is_not_recopied() {
    let f = fixture();
    let path = f.write("a.txt", b"same");
    assert!(back_up(&f).complete);
    let later = std::time::SystemTime::now() + std::time::Duration::from_secs(3600);
    fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(later)
        .unwrap();
    let again = back_up(&f);
    assert!(again.copied.is_empty() && again.unchanged == 1, "{again:?}");
}

#[test]
fn a_foreign_file_is_a_conflict_and_is_never_replaced() {
    let f = fixture();
    f.write("a.txt", b"mine");
    f.write("b.txt", b"fine");
    fs::create_dir_all(f.copy_of("")).unwrap();
    fs::write(f.copy_of("a.txt"), b"theirs").unwrap();
    let report = back_up(&f);
    assert_eq!(report.conflicts.len(), 1);
    assert_eq!(report.conflicts[0].0, "Documents/a.txt");
    assert_eq!(fs::read(f.copy_of("a.txt")).unwrap(), b"theirs");
    assert_eq!(report.copied, ["Documents/b.txt"]);
    assert!(!report.complete);
    assert!(temp_files(&f.dest).is_empty());
}

#[test]
fn our_own_copy_is_not_replaced_if_it_was_altered() {
    let f = fixture();
    f.write("a.txt", b"original");
    assert!(back_up(&f).complete);
    fs::write(f.copy_of("a.txt"), b"tampered!").unwrap();
    f.write("a.txt", b"original, then edited");
    let report = back_up(&f);
    assert_eq!(report.conflicts.len(), 1, "{report:?}");
    assert_eq!(fs::read(f.copy_of("a.txt")).unwrap(), b"tampered!");
}

#[test]
fn a_drive_unplugged_after_n_files_stops_cleanly() {
    let f = fixture();
    for n in 0..5 {
        f.write(&format!("f{n}.txt"), format!("file {n}").as_bytes());
    }
    let creates = AtomicUsize::new(0);
    let mut request = f.request();
    request.faults = hook(move |op| match op {
        Op::CreateTemp(p) if p.to_string_lossy().contains("files") => {
            if creates.fetch_add(1, Ordering::SeqCst) >= 2 {
                Err(io::Error::new(io::ErrorKind::NotConnected, "unplugged"))
            } else {
                Ok(())
            }
        }
        _ => Ok(()),
    });
    let report = run(&plan(request).unwrap(), &Progress::new());
    assert!(matches!(report.stopped, Some(StopReason::Destination(_))));
    assert!(!report.complete);
    assert_eq!(report.copied.len(), 2);
    assert!(temp_files(&f.dest).is_empty());
    let manifest = load_manifest(&f.set_dir().join("manifest.json")).unwrap();
    assert!(!manifest.complete);
    assert_eq!(
        manifest
            .entries
            .iter()
            .filter(|e| e.kind == EntryKind::File)
            .count(),
        2
    );
    // Only manifest-listed files exist under their final names.
    let files: Vec<_> = tree(&f.set_dir().join("files"))
        .into_iter()
        .filter(|p| p.ends_with(".txt"))
        .collect();
    assert_eq!(files.len(), 2);
}

#[test]
fn a_full_disk_leaves_no_partial_file() {
    let f = fixture();
    f.write("big.bin", &vec![1u8; 3 * 1024 * 1024]);
    let mut request = f.request();
    request.faults = hook(|op| match op {
        Op::Write { total, .. } if total > 0 => Err(io::ErrorKind::StorageFull.into()),
        _ => Ok(()),
    });
    let report = run(&plan(request).unwrap(), &Progress::new());
    match &report.stopped {
        Some(StopReason::Destination(why)) => assert!(why.contains("full"), "{why}"),
        other => panic!("{other:?}"),
    }
    assert!(!report.complete);
    assert!(!f.copy_of("big.bin").exists());
    assert!(temp_files(&f.dest).is_empty());
}

#[test]
fn a_read_only_destination_stops_before_writing_a_manifest() {
    let f = fixture();
    f.write("a.txt", b"x");
    let mut request = f.request();
    request.faults = hook(|_| Err(io::ErrorKind::PermissionDenied.into()));
    let report = run(&plan(request).unwrap(), &Progress::new());
    assert!(matches!(report.stopped, Some(StopReason::Destination(_))));
    assert!(!report.complete);
    assert!(!f.set_dir().join("manifest.json").exists());
    assert!(temp_files(&f.dest).is_empty());
}

#[test]
fn fat32_style_limits_skip_big_files_and_report_them() {
    let f = fixture();
    f.write("small.txt", b"ok");
    f.write("large.bin", &[0u8; 100]);
    let mut request = f.request();
    request.max_file_size = Some(10);
    let planned = plan(request).unwrap();
    assert!(
        planned
            .items
            .iter()
            .any(|i| i.action == PlanAction::TooLarge)
    );
    let report = run(&planned, &Progress::new());
    assert_eq!(report.too_large, ["Documents/large.bin"]);
    assert_eq!(report.copied, ["Documents/small.txt"]);
    assert!(!report.complete);

    // The same outcome when the file system itself refuses the write.
    let g = fixture();
    g.write("large.bin", &[0u8; 100]);
    let mut request = g.request();
    request.faults = hook(|op| match op {
        Op::Write { path, .. } if path.to_string_lossy().contains("files") => {
            Err(io::ErrorKind::FileTooLarge.into())
        }
        _ => Ok(()),
    });
    let report = run(&plan(request).unwrap(), &Progress::new());
    assert_eq!(report.too_large, ["Documents/large.bin"]);
    assert!(report.stopped.is_none());
    assert!(temp_files(&g.dest).is_empty());
}

#[cfg(unix)]
#[test]
fn symlinks_are_recorded_never_followed_or_created() {
    let f = fixture();
    let outside = f.base.join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("private.txt"), b"not selected").unwrap();
    f.write("a.txt", b"a");
    std::os::unix::fs::symlink(&outside, f.src.join("dirlink")).unwrap();
    std::os::unix::fs::symlink("a.txt", f.src.join("filelink")).unwrap();
    let report = back_up(&f);
    assert!(report.complete, "{report:?}");
    assert_eq!(report.symlinks_recorded, 2);
    let manifest = load_manifest(&f.set_dir().join("manifest.json")).unwrap();
    let link = manifest
        .entries
        .iter()
        .find(|e| e.path.ends_with("filelink"))
        .unwrap();
    assert_eq!(link.kind, EntryKind::Symlink);
    assert_eq!(link.symlink_target.as_deref(), Some("a.txt"));
    assert!(!manifest.entries.iter().any(|e| e.path.contains("private")));
    let made = tree(&f.set_dir().join("files"));
    assert!(
        !made
            .iter()
            .any(|p| p.contains("link") || p.contains("private")),
        "{made:?}"
    );
}

#[test]
fn a_file_changing_during_the_copy_is_not_kept() {
    let f = fixture();
    let path = f.write("a.txt", b"before");
    let mut request = f.request();
    request.faults = hook(move |op| {
        if let Op::Write { total: 0, .. } = op {
            let mut file = fs::OpenOptions::new().append(true).open(&path).unwrap();
            io::Write::write_all(&mut file, b" and after").unwrap();
        }
        Ok(())
    });
    let report = run(&plan(request).unwrap(), &Progress::new());
    assert_eq!(report.failed.len(), 1, "{report:?}");
    assert!(report.failed[0].1.contains("changed"));
    assert!(!f.copy_of("a.txt").exists());
    assert!(temp_files(&f.dest).is_empty());
    assert!(!report.complete);
}

#[test]
fn sensitive_files_are_left_out_unless_the_user_opts_in() {
    let f = fixture();
    f.write("notes.txt", b"notes");
    f.write("id_rsa", b"-----BEGIN-----");
    f.write("app.sqlite", b"db");
    f.write("proj/.git/HEAD", b"ref");
    f.write("proj/.git/config", b"cfg");
    f.write("proj/main.rs", b"fn main(){}");

    let plan1 = plan(f.request()).unwrap();
    let left: Vec<_> = plan1
        .not_backed_up
        .iter()
        .map(|n| n.path.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    for name in ["id_rsa", "app.sqlite", ".git"] {
        assert!(
            left.iter().any(|l| l == name),
            "{name} missing from {left:?}"
        );
    }
    assert!(plan1.not_backed_up.iter().all(|n| !n.reason.is_empty()));
    let report = run(&plan1, &Progress::new());
    assert!(report.complete);
    assert!(!f.copy_of("id_rsa").exists());
    assert!(!f.copy_of("app.sqlite").exists());
    assert!(!f.copy_of("proj/.git/HEAD").exists());
    assert!(f.copy_of("proj/main.rs").exists());

    // Opting in to single items includes exactly those.
    let g = fixture();
    g.write("id_rsa", b"-----BEGIN-----");
    g.write("app.sqlite", b"db");
    g.write("proj/.git/HEAD", b"ref");
    g.write("proj/.git/config", b"cfg");
    let mut selection = g.selection();
    let id = rustclean_backup::destination_identity(&g.dest).unwrap();
    selection
        .set_opt_in(&id, &g.src.join("id_rsa"), true)
        .unwrap();
    selection
        .set_opt_in(&id, &g.src.join("proj/.git/HEAD"), true)
        .unwrap();
    let request = rustclean_backup::BackupRequest::new(&g.home, &g.dest, "main", selection);
    let report = run(&plan(request).unwrap(), &Progress::new());
    assert!(report.complete, "{report:?}");
    assert!(g.copy_of("id_rsa").exists());
    assert!(g.copy_of("proj/.git/HEAD").exists());
    assert!(!g.copy_of("proj/.git/config").exists());
    assert!(!g.copy_of("app.sqlite").exists());
}

#[test]
fn cancelling_marks_the_set_incomplete_and_leaves_no_partial_file() {
    let f = fixture();
    f.write("a.txt", b"x");
    let progress = Progress::new();
    progress.cancel();
    let report = run(&plan(f.request()).unwrap(), &progress);
    assert_eq!(report.stopped, Some(StopReason::Cancelled));
    assert!(!report.complete);
    assert!(
        !load_manifest(&f.set_dir().join("manifest.json"))
            .unwrap()
            .complete
    );

    // Cancelled in the middle of a file.
    let g = fixture();
    g.write("big.bin", &vec![2u8; 4 * 1024 * 1024]);
    let progress = std::sync::Arc::new(Progress::new());
    let flag = progress.clone();
    let mut request = g.request();
    request.faults = hook(move |op| {
        if let Op::Write { total, .. } = op
            && total > 0
        {
            flag.cancel();
        }
        Ok(())
    });
    let report = run(&plan(request).unwrap(), &progress);
    assert_eq!(report.stopped, Some(StopReason::Cancelled));
    assert!(!g.copy_of("big.bin").exists());
    assert!(temp_files(&g.dest).is_empty());
}

#[test]
fn preflight_refuses_bad_requests() {
    let f = fixture();
    f.write("a.txt", b"x");
    let mut request = f.request();
    request.set_name = "../escape".into();
    assert!(matches!(plan(request), Err(PlanError::SetName)));

    let mut request = f.request();
    request.available_space = Some(1024);
    assert!(matches!(
        plan(request),
        Err(PlanError::NotEnoughSpace { .. })
    ));

    // A source that contains the destination.
    let mut request = f.request();
    request.destination = f.src.join("inside");
    fs::create_dir_all(&request.destination).unwrap();
    assert!(matches!(plan(request), Err(PlanError::Source { .. })));

    let mut request = f.request();
    request.destination = f.base.join("missing");
    assert!(matches!(plan(request), Err(PlanError::Destination(_))));

    let mut request = f.request();
    request.selection.roots.clear();
    assert!(matches!(plan(request), Err(PlanError::NothingSelected)));
}

#[test]
fn a_damaged_manifest_is_never_overwritten() {
    let f = fixture();
    f.write("a.txt", b"x");
    fs::create_dir_all(f.set_dir()).unwrap();
    fs::write(f.set_dir().join("manifest.json"), b"garbage").unwrap();
    let err = plan(f.request()).err().unwrap();
    assert!(matches!(
        err,
        PlanError::ExistingManifest(ManifestError::Parse)
    ));
    assert_eq!(
        fs::read(f.set_dir().join("manifest.json")).unwrap(),
        b"garbage"
    );
}

#[cfg(unix)]
#[test]
fn a_linked_backup_folder_is_refused() {
    let f = fixture();
    f.write("a.txt", b"x");
    let elsewhere = f.base.join("elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, f.dest.join("RustClean Backup")).unwrap();
    assert!(matches!(plan(f.request()), Err(PlanError::Layout(_))));
    assert!(tree(&elsewhere).is_empty());
}

#[cfg(unix)]
#[test]
fn a_link_planted_inside_the_backup_is_a_conflict_not_followed() {
    let f = fixture();
    f.write("sub/a.txt", b"x");
    let outside = f.base.join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::create_dir_all(f.copy_of("")).unwrap();
    std::os::unix::fs::symlink(&outside, f.copy_of("sub")).unwrap();
    let report = back_up(&f);
    assert!(!report.conflicts.is_empty(), "{report:?}");
    assert!(tree(&outside).is_empty());
}

#[test]
fn the_log_has_counts_and_no_file_names() {
    let f = fixture();
    f.write("private-name.txt", b"secret contents here");
    assert!(back_up(&f).complete);
    let lines = f.log_lines();
    assert_eq!(lines.len(), 1);
    assert!(lines[0].contains("\"event\":\"backup\""));
    assert!(!lines[0].contains("private-name") && !lines[0].contains("contents"));
    let set: Vec<BackupSet> = rustclean_backup::inspect(&f.dest);
    assert_eq!(set.len(), 1);
    assert!(matches!(set[0].state, SetState::Ready(_)));
}

#[test]
fn only_identical_unlisted_files_are_adopted() {
    let f = fixture();
    f.write("same.txt", b"abcd");
    f.write("diff.txt", b"abcd");
    fs::create_dir_all(f.copy_of("")).unwrap();
    fs::write(f.copy_of("same.txt"), b"abcd").unwrap();
    fs::write(f.copy_of("diff.txt"), b"abXd").unwrap();
    let report = back_up(&f);
    assert_eq!(report.unchanged, 1, "{report:?}");
    assert_eq!(report.conflicts.len(), 1);
    assert_eq!(fs::read(f.copy_of("diff.txt")).unwrap(), b"abXd");
    assert!(!report.complete);
}

#[test]
fn an_opt_in_includes_a_listed_credential_file() {
    let f = fixture();
    f.write("proj/.env", b"TOKEN=1");
    f.write("proj/ok.txt", b"ok");
    let mut selection = f.selection();
    selection
        .set_opt_in(
            &rustclean_backup::destination_identity(&f.dest).unwrap(),
            &f.src.join("proj/.env"),
            true,
        )
        .unwrap();
    let request = rustclean_backup::BackupRequest::new(&f.home, &f.dest, "main", selection);
    let report = run(&plan(request).unwrap(), &Progress::new());
    assert!(report.complete, "{report:?}");
    assert!(f.copy_of("proj/.env").exists());
}
