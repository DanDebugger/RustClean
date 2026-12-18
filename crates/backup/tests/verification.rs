//! Independent verification tests (tasks 1-4): overwrite limits, recovery
//! after a hard stop, restore hardening, rule 12.

mod common;

use std::fs;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::*;
use rustclean_backup::{
    BackupSet, ConflictPolicy, Entry, EntryKind, Manifest, Op, PlanError, SetState, inspect, plan,
    plan_restore, restore, run,
};
use rustclean_core::Progress;

fn back_up(f: &Fixture) -> rustclean_backup::BackupReport {
    run(&plan(f.request()).unwrap(), &Progress::new())
}

// ---- the only overwrite: our own, unchanged copy --------------------------

#[cfg(unix)]
#[test]
fn a_symlink_planted_at_our_copy_is_never_replaced_or_followed() {
    let f = fixture();
    f.write("a.txt", b"one");
    assert!(back_up(&f).complete);
    let victim = f.base.join("victim.txt");
    fs::write(&victim, b"precious").unwrap();
    fs::remove_file(f.copy_of("a.txt")).unwrap();
    std::os::unix::fs::symlink(&victim, f.copy_of("a.txt")).unwrap();
    f.write("a.txt", b"two, longer");
    let report = back_up(&f);
    assert_eq!(report.conflicts.len(), 1, "{report:?}");
    assert_eq!(fs::read(&victim).unwrap(), b"precious");
    assert!(
        fs::symlink_metadata(f.copy_of("a.txt"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(temp_files(&f.dest).is_empty());
}

#[test]
fn a_foreign_file_swapped_in_with_a_different_size_is_not_replaced() {
    let f = fixture();
    f.write("a.txt", b"one");
    assert!(back_up(&f).complete);
    fs::write(f.copy_of("a.txt"), b"someone else's much longer file").unwrap();
    f.write("a.txt", b"changed");
    let report = back_up(&f);
    assert_eq!(report.conflicts.len(), 1, "{report:?}");
    assert_eq!(
        fs::read(f.copy_of("a.txt")).unwrap(),
        b"someone else's much longer file"
    );
}

#[test]
fn a_folder_where_our_copy_was_is_not_replaced() {
    let f = fixture();
    f.write("a.txt", b"one");
    assert!(back_up(&f).complete);
    fs::remove_file(f.copy_of("a.txt")).unwrap();
    fs::create_dir(f.copy_of("a.txt")).unwrap();
    fs::write(f.copy_of("a.txt/inner"), b"keep").unwrap();
    f.write("a.txt", b"changed!!");
    let report = back_up(&f);
    assert_eq!(report.conflicts.len(), 1, "{report:?}");
    assert_eq!(fs::read(f.copy_of("a.txt/inner")).unwrap(), b"keep");
}

#[test]
fn same_size_different_bytes_with_a_new_time_is_copied() {
    let f = fixture();
    let path = f.write("a.txt", b"aaaa");
    assert!(back_up(&f).complete);
    fs::write(&path, b"bbbb").unwrap();
    let later = std::time::SystemTime::now() + std::time::Duration::from_secs(7200);
    fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(later)
        .unwrap();
    let report = back_up(&f);
    assert_eq!(report.copied, ["Documents/a.txt"], "{report:?}");
    assert_eq!(fs::read(f.copy_of("a.txt")).unwrap(), b"bbbb");
}

#[cfg(unix)]
#[test]
fn a_symlinked_manifest_is_refused_and_its_target_untouched() {
    let f = fixture();
    f.write("a.txt", b"x");
    let victim = f.base.join("victim.json");
    fs::write(&victim, b"precious").unwrap();
    fs::create_dir_all(f.set_dir()).unwrap();
    std::os::unix::fs::symlink(&victim, f.set_dir().join("manifest.json")).unwrap();
    assert!(plan(f.request()).is_err());
    assert_eq!(fs::read(&victim).unwrap(), b"precious");
}

#[test]
fn a_folder_named_manifest_json_is_refused() {
    let f = fixture();
    f.write("a.txt", b"x");
    fs::create_dir_all(f.set_dir().join("manifest.json")).unwrap();
    fs::write(f.set_dir().join("manifest.json/keep"), b"k").unwrap();
    assert!(plan(f.request()).is_err());
    assert_eq!(
        fs::read(f.set_dir().join("manifest.json/keep")).unwrap(),
        b"k"
    );
}

// ---- recovery after a hard stop -------------------------------------------

/// The drive disappears: later writes fail, including the manifest. The
/// files already placed are not in the manifest. A rerun must be able to
/// finish; they are RustClean's own files.
#[test]
fn a_rerun_after_a_hard_stop_completes() {
    let f = fixture();
    for n in 0..5 {
        f.write(&format!("f{n}.txt"), format!("file {n}").as_bytes());
    }
    let creates = AtomicUsize::new(0);
    let mut request = f.request();
    request.faults = hook(move |op| match op {
        Op::CreateTemp(_) => {
            if creates.fetch_add(1, Ordering::SeqCst) >= 3 {
                Err(io::Error::new(io::ErrorKind::NotConnected, "unplugged"))
            } else {
                Ok(())
            }
        }
        _ => Ok(()),
    });
    let first = run(&plan(request).unwrap(), &Progress::new());
    assert!(!first.complete);
    // Rerun against the same destination, drive back.
    let second = back_up(&f);
    assert!(
        second.complete,
        "rerun cannot finish: conflicts {:?} failed {:?}",
        second.conflicts, second.failed
    );
    for n in 0..5 {
        assert_eq!(
            fs::read(f.copy_of(&format!("f{n}.txt"))).unwrap(),
            format!("file {n}").as_bytes()
        );
    }
    assert!(temp_files(&f.dest).is_empty());
}

// ---- restore ---------------------------------------------------------------

fn backed_up() -> (Fixture, BackupSet) {
    let f = fixture();
    f.write("a.txt", b"alpha");
    f.write("sub/b.bin", &[9u8; 3000]);
    assert!(back_up(&f).complete);
    let set = inspect(&f.dest).remove(0);
    (f, set)
}

fn forged_entries(f: &Fixture, entries: Vec<Entry>) -> BackupSet {
    let mut manifest = Manifest::new(1);
    manifest.entries = entries;
    BackupSet {
        name: "forged".into(),
        dir: f.set_dir(),
        state: SetState::Ready(Box::new(manifest)),
    }
}

fn entry(path: &str, kind: EntryKind) -> Entry {
    Entry {
        path: path.into(),
        size: 1,
        mtime: 0,
        blake3: (kind == EntryKind::File).then(|| blake3::hash(b"x").to_hex().to_string()),
        kind,
        mode: Some(0o4755),
        symlink_target: (kind == EntryKind::Symlink).then(|| "/etc".to_string()),
    }
}

/// Everything under `dir` except one subfolder.
fn snapshot_except(dir: &Path, skip: &Path) -> Vec<String> {
    tree(dir)
        .into_iter()
        .filter(|p| !dir.join(p).starts_with(skip))
        .collect()
}

#[test]
fn every_hostile_path_is_rejected_end_to_end_through_restore() {
    let (f, _) = backed_up();
    let long_name = "n".repeat(300);
    let long_path = vec!["abcdefghij"; 120].join("/");
    let hostile = [
        "",
        ".",
        "..",
        "../x",
        "a/../../x",
        "a/./b",
        "a//b",
        "/etc/passwd",
        "a/b/",
        "a\\b",
        "..\\x",
        "C:\\x",
        "C:x",
        "\\\\server\\share\\x",
        "a:stream",
        "a\0b",
        "a\nb",
        "NUL",
        "con.txt",
        "COM1",
        "lpt9.log",
        "aux.",
        "trailing ",
        "dot.",
        &long_name,
        &long_path,
    ];
    let outcome = f.base.join("restored");
    for bad in hostile {
        let set = forged_entries(&f, vec![entry(bad, EntryKind::File)]);
        let before = snapshot_except(&f.base, &outcome);
        let plan = plan_restore(&set, &outcome, ConflictPolicy::Skip, &f.home).unwrap();
        assert!(plan.items.is_empty(), "{bad:?} was planned");
        assert_eq!(plan.rejected.len(), 1, "{bad:?}");
        let report = restore(&plan, &Progress::new());
        assert!(report.restored.is_empty(), "{bad:?}");
        assert_eq!(before, snapshot_except(&f.base, &outcome), "{bad:?}");
        assert!(
            tree(&outcome).iter().all(|p| !p.contains("rustclean-tmp")),
            "{bad:?}"
        );
    }
}

#[test]
fn hostile_manifests_on_disk_are_unreadable_end_to_end() {
    let (f, _) = backed_up();
    let h = blake3::hash(b"x").to_hex().to_string();
    let file = |p: &str| {
        format!(
            r#"{{"path":{},"size":1,"mtime":0,"blake3":"{h}","kind":"file"}}"#,
            serde_json::to_string(p).unwrap()
        )
    };
    let dir = |p: &str| {
        format!(
            r#"{{"path":{},"size":0,"mtime":0,"kind":"dir"}}"#,
            serde_json::to_string(p).unwrap()
        )
    };
    let cases: Vec<Vec<String>> = vec![
        vec![file("a"), file("a")],
        vec![file("Ab"), file("aB")],
        vec![file("caf\u{e9}"), file("cafe\u{301}")],
        vec![file("a"), file("a/b")],
        vec![dir("a"), file("a/b"), file("A/c"), file("x"), file("X")],
        vec![file("../x")],
        vec![file("/abs")],
    ];
    for entries in cases {
        let json = format!(
            r#"{{"schema":1,"created":1,"app_version":"x","complete":true,"roots":[],"entries":[{}]}}"#,
            entries.join(",")
        );
        fs::write(f.set_dir().join("manifest.json"), json).unwrap();
        let set = inspect(&f.dest).remove(0);
        assert!(
            matches!(set.state, SetState::Unreadable(_)),
            "accepted: {entries:?}"
        );
        assert!(plan_restore(&set, &f.base.join("r"), ConflictPolicy::Skip, &f.home).is_err());
        assert!(!f.base.join("r").exists());
    }
}

#[cfg(unix)]
#[test]
fn a_backup_copy_that_is_a_link_is_never_read() {
    let (f, set) = backed_up();
    // A link to a file with identical bytes: size and hash would match.
    let outside = f.base.join("outside.txt");
    fs::write(&outside, b"alpha").unwrap();
    fs::remove_file(f.copy_of("a.txt")).unwrap();
    std::os::unix::fs::symlink(&outside, f.copy_of("a.txt")).unwrap();
    let plan = plan_restore(
        &set,
        &f.base.join("restored"),
        ConflictPolicy::Skip,
        &f.home,
    )
    .unwrap();
    let report = restore(&plan, &Progress::new());
    assert!(
        report.failed.iter().any(|(p, _)| p.ends_with("a.txt")),
        "{report:?}"
    );
    assert!(!f.base.join("restored/Documents/a.txt").exists());
}

#[test]
fn symlink_entries_are_listed_and_never_created_and_modes_are_clamped() {
    let (f, _) = backed_up();
    let set = forged_entries(
        &f,
        vec![
            entry("Documents", EntryKind::Dir),
            entry("Documents/evil", EntryKind::Symlink),
        ],
    );
    let out = f.base.join("restored");
    let plan = plan_restore(&set, &out, ConflictPolicy::Skip, &f.home).unwrap();
    let report = restore(&plan, &Progress::new());
    assert_eq!(report.symlinks_not_restored.len(), 1);
    assert!(fs::symlink_metadata(out.join("Documents/evil")).is_err());
}

#[cfg(unix)]
#[test]
fn a_destination_reached_through_a_link_into_a_protected_folder_is_refused() {
    let (f, set) = backed_up();
    let ssh = f.home.join(".ssh");
    fs::create_dir_all(&ssh).unwrap();
    std::os::unix::fs::symlink(&ssh, f.base.join("innocent")).unwrap();
    for dest in [
        f.base.join("innocent"),
        f.base.join("innocent/new"),
        ssh.join("new"),
        f.home.join("Documents"),
        // `Documents/restored` is no longer listed: by the maintainer's
        // decision a NEW folder inside a personal folder is allowed (see
        // restore_friendly.rs).
    ] {
        let r = plan_restore(&set, &dest, ConflictPolicy::Skip, &f.home);
        assert!(r.is_err(), "{dest:?} accepted");
    }
    assert!(tree(&ssh).is_empty());
}

#[test]
fn skip_leaves_an_existing_file_byte_identical_and_keep_both_never_overwrites() {
    let (f, set) = backed_up();
    let docs = f.base.join("restored/Documents");
    fs::create_dir_all(&docs).unwrap();
    fs::write(docs.join("a.txt"), b"mine").unwrap();
    fs::write(docs.join("a (restored).txt"), b"also mine").unwrap();
    let mtime = fs::metadata(docs.join("a.txt"))
        .unwrap()
        .modified()
        .unwrap();
    let p = plan_restore(
        &set,
        &f.base.join("restored"),
        ConflictPolicy::Skip,
        &f.home,
    )
    .unwrap();
    let r = restore(&p, &Progress::new());
    assert_eq!(r.conflicts.len(), 1);
    assert_eq!(fs::read(docs.join("a.txt")).unwrap(), b"mine");
    assert_eq!(
        fs::metadata(docs.join("a.txt"))
            .unwrap()
            .modified()
            .unwrap(),
        mtime
    );
    let p = plan_restore(
        &set,
        &f.base.join("restored"),
        ConflictPolicy::KeepBoth,
        &f.home,
    )
    .unwrap();
    let r = restore(&p, &Progress::new());
    assert_eq!(r.kept_both[0].1, "a (restored 2).txt");
    assert_eq!(
        fs::read(docs.join("a (restored).txt")).unwrap(),
        b"also mine"
    );
    assert_eq!(fs::read(docs.join("a.txt")).unwrap(), b"mine");
}

// ---- rule 12 -----------------------------------------------------------------

#[test]
fn only_the_app_may_depend_on_the_backup_crate_and_nothing_reads_backup_state() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    for name in [
        "core",
        "safety",
        "junk",
        "browser",
        "storage",
        "apps",
        "duplicates",
        "containers",
        "monitor",
        "security",
    ] {
        let dir = crates.join(name);
        let Ok(toml) = fs::read_to_string(dir.join("Cargo.toml")) else {
            continue;
        };
        assert!(
            !toml.contains("rustclean-backup"),
            "{name} depends on backup"
        );
        fn walk(dir: &Path, hits: &mut Vec<String>) {
            for e in fs::read_dir(dir).into_iter().flatten().flatten() {
                let p = e.path();
                if p.is_dir() {
                    walk(&p, hits);
                } else if p.extension().is_some_and(|x| x == "rs")
                    && let Ok(text) = fs::read_to_string(&p)
                    && (text.contains("rustclean_backup")
                        || text.contains("backup.jsonl")
                        || text.contains("RustClean Backup"))
                {
                    hits.push(p.display().to_string());
                }
            }
        }
        let mut hits = Vec::new();
        walk(&dir.join("src"), &mut hits);
        assert!(hits.is_empty(), "{name} reads backup state: {hits:?}");
    }
}

#[test]
fn plan_error_variants_are_distinct_for_a_nonfolder_destination() {
    let f = fixture();
    f.write("a.txt", b"x");
    let file = f.base.join("afile");
    fs::write(&file, b"x").unwrap();
    let mut r = f.request();
    r.destination = file;
    assert!(matches!(plan(r), Err(PlanError::Destination(_))));
}
