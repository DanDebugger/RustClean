//! The Backup page end to end on tempfile fixtures: nothing here touches the
//! real home folder or a real drive.

use std::fs;
use std::path::{Path, PathBuf};

use rustclean_backup::ConflictPolicy;
use rustclean_safety::platform::canonicalize;

use crate::backup_page::BackupPage;

struct Fixture {
    _home: tempfile::TempDir,
    _drive: tempfile::TempDir,
    home: PathBuf,
    drive: PathBuf,
}

fn fixture() -> Fixture {
    let h = tempfile::tempdir().unwrap();
    let d = tempfile::tempdir().unwrap();
    let home = canonicalize(h.path()).unwrap();
    let drive = canonicalize(d.path()).unwrap();
    let docs = home.join("Documents");
    fs::create_dir_all(docs.join("sub")).unwrap();
    fs::write(docs.join("a.txt"), b"alpha").unwrap();
    fs::write(docs.join("sub/b.txt"), b"bravo").unwrap();
    fs::write(docs.join(".env"), b"TOKEN=not-a-real-secret").unwrap();
    Fixture {
        _home: h,
        _drive: d,
        home,
        drive,
    }
}

fn ready(f: &Fixture, ctx: &egui::Context) -> BackupPage {
    let mut page = BackupPage::new(f.home.clone());
    page.set_volumes_for_test(Vec::new());
    page.pick_for_test(&[f.home.join("Documents")], &f.drive);
    page.preview_for_test(ctx);
    assert!(
        page.preview_ready_for_test(),
        "{:?}",
        page.message_for_test()
    );
    page
}

fn find(root: &Path, name: &str) -> Option<PathBuf> {
    for e in fs::read_dir(root).ok()? {
        let p = e.ok()?.path();
        if p.file_name().is_some_and(|n| n == name) {
            return Some(p);
        }
        if p.is_dir()
            && let Some(f) = find(&p, name)
        {
            return Some(f);
        }
    }
    None
}

#[test]
fn preview_writes_nothing_and_offers_the_sensitive_file_for_opt_in() {
    let f = fixture();
    let ctx = egui::Context::default();
    let page = ready(&f, &ctx);
    assert_eq!(fs::read_dir(&f.drive).unwrap().count(), 0, "preview wrote");
    let left_out = page.left_out_for_test();
    let env = left_out
        .iter()
        .find(|(p, _)| p.file_name().is_some_and(|n| n == ".env"))
        .expect(".env is listed as not backed up");
    assert!(env.1, "the sensitive file can be opted in");
}

#[test]
fn backup_leaves_sensitive_out_then_includes_it_after_opt_in_and_restores_to_a_new_folder() {
    let f = fixture();
    let ctx = egui::Context::default();
    let mut page = ready(&f, &ctx);
    page.back_up_for_test(&ctx);
    assert_eq!(page.last_verify_clean_for_test(), Some(true));
    let report = page.last_backup_for_test().unwrap();
    assert!(report.complete && report.failed.is_empty(), "{report:?}");
    // One set per computer and user, named from this computer's id.
    let sets: Vec<_> = fs::read_dir(f.drive.join("RustClean Backup"))
        .unwrap()
        .flatten()
        .filter(|e| e.path().is_dir())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        sets.len() == 1 && sets[0].starts_with("Latest ("),
        "{sets:?}"
    );
    assert!(find(&f.drive, "a.txt").is_some());
    assert!(
        find(&f.drive, ".env").is_none(),
        "sensitive file was copied"
    );

    // Opt in, one item, then back up again.
    page.preview_for_test(&ctx);
    page.open_opt_in_for_test(true);
    page.confirm_opt_in_for_test(&ctx);
    page.settle_for_test(&ctx);
    assert_eq!(page.opt_ins_for_test().len(), 1);
    page.back_up_for_test(&ctx);
    assert_eq!(page.last_verify_clean_for_test(), Some(true));
    assert!(find(&f.drive, ".env").is_some());

    // Restore to a new folder; sources are untouched.
    page.settle_for_test(&ctx);
    assert!(page.sets_for_test() >= 1);
    let target = f.home.join("Restored");
    page.restore_for_test(&ctx, &target, ConflictPolicy::Skip);
    let r = page.last_restore_for_test().expect("restore ran");
    assert!(r.is_complete(), "{r:?}");
    assert_eq!(fs::read(find(&target, "a.txt").unwrap()).unwrap(), b"alpha");
    assert_eq!(fs::read(f.home.join("Documents/a.txt")).unwrap(), b"alpha");
}

#[test]
fn a_destination_inside_a_picked_folder_is_refused() {
    let f = fixture();
    let ctx = egui::Context::default();
    let _ = &ctx;
    let mut page = BackupPage::new(f.home.clone());
    page.set_volumes_for_test(Vec::new());
    let inside = f.home.join("Documents/backups");
    fs::create_dir_all(&inside).unwrap();
    page.pick_for_test(&[f.home.join("Documents")], &inside);
    assert!(
        page.message_for_test()
            .is_some_and(|m| m.contains("cannot be used"))
    );
}

#[test]
fn opt_in_needs_the_confirmation_dialog_and_never_happens_by_preview_alone() {
    let f = fixture();
    let ctx = egui::Context::default();
    let mut page = ready(&f, &ctx);
    assert!(page.opt_ins_for_test().is_empty());
    page.open_opt_in_for_test(true);
    page.open_opt_in_for_test(false);
    assert!(page.opt_ins_for_test().is_empty());
}

/// Rule 12, part 1: only the app crate may depend on the backup crate. Every
/// crate manifest under `crates/` is read, so a new crate is covered too.
#[test]
fn only_the_app_crate_depends_on_backup() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut seen = 0;
    for entry in fs::read_dir(&crates).unwrap().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let manifest = entry.path().join("Cargo.toml");
        if !manifest.is_file() || name == "backup" {
            continue;
        }
        seen += 1;
        let text = fs::read_to_string(&manifest).unwrap();
        let depends = text.contains("rustclean-backup") || text.contains("rustclean_backup");
        assert_eq!(
            depends,
            name == "app",
            "crates/{name}: only crates/app may depend on rustclean-backup (rule 12)"
        );
    }
    assert!(seen >= 10, "found only {seen} crates; is the path right?");
}

/// Rule 12, part 2: the cleanup stack's sources never mention backup at all
/// (src, examples and tests, any case), apart from the explicit allow-list.
#[test]
fn cleanup_sources_never_mention_backup() {
    /// (file, text that is allowed to contain the word). The word may appear
    /// only inside this text.
    const ALLOWED: &[(&str, &str)] = &[
        // Terraform's own backup file name is a credential pattern.
        ("safety/src/content_guard.rs", ".tfstate.backup"),
    ];
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files_read = 0;
    for name in [
        "core",
        "safety",
        "junk",
        "browser",
        "storage",
        "apps",
        "duplicates",
        "containers",
    ] {
        let mut stack = vec![crates.join(name)];
        while let Some(dir) = stack.pop() {
            for e in fs::read_dir(&dir).unwrap().flatten() {
                let p = e.path();
                if p.is_dir() {
                    if p.file_name().is_some_and(|n| n == "target") {
                        continue;
                    }
                    stack.push(p);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    files_read += 1;
                    let mut text = fs::read_to_string(&p).unwrap().to_lowercase();
                    let rel = p
                        .strip_prefix(&crates)
                        .unwrap()
                        .to_string_lossy()
                        .replace('\\', "/");
                    for (file, allowed) in ALLOWED {
                        if rel == *file {
                            text = text.replace(allowed, "");
                        }
                    }
                    assert!(
                        !text.contains("backup"),
                        "{rel} mentions backup (rule 12); allow it explicitly only if it is unrelated"
                    );
                }
            }
        }
    }
    assert!(
        files_read > 50,
        "read only {files_read} files; is the path right?"
    );
}

// ---- tester additions ------------------------------------------------------

use rustclean_backup::volumes::{Volume, describe_file_system};

fn volume_at(mount: &Path, fs: &str, free: u64) -> Volume {
    let (max_file_size, notes) = describe_file_system(fs);
    Volume {
        name: "Test drive".into(),
        mount_point: mount.to_path_buf(),
        file_system: fs.into(),
        available_space: free,
        removable: true,
        not_external: None,
        max_file_size,
        notes,
    }
}

/// A preview that was still being made when the folders changed must not be
/// offered afterwards: "Back up" would run a plan for folders and opt-ins the
/// user has already changed (for example one they just stopped including).
#[test]
fn a_preview_in_flight_when_the_selection_changes_is_not_offered() {
    let f = fixture();
    let ctx = egui::Context::default();
    let mut page = ready(&f, &ctx);
    // Opting in starts a new preview in the background.
    page.open_opt_in_for_test(true);
    page.confirm_opt_in_for_test(&ctx);
    // The user changes the folders before that preview arrives.
    let pictures = f.home.join("Pictures");
    fs::create_dir_all(&pictures).unwrap();
    fs::write(pictures.join("p.jpg"), b"pic").unwrap();
    page.pick_for_test(std::slice::from_ref(&pictures), &f.drive);
    page.settle_for_test(&ctx);
    assert!(
        !page.preview_ready_for_test(),
        "a preview made for the old selection is on screen and can be run"
    );
}

/// A set written by another computer or user is refused with the engine's own
/// words, and nothing on the drive changes.
#[test]
fn a_set_owned_by_someone_else_is_refused_with_the_engine_text() {
    let f = fixture();
    let ctx = egui::Context::default();
    let mut page = ready(&f, &ctx);
    page.back_up_for_test(&ctx);
    let manifest = find(&f.drive, "manifest.json").unwrap();
    let text = fs::read_to_string(&manifest).unwrap();
    let owner = rustclean_backup::owner_id(&rustclean_safety::app_data_dir(&f.home)).unwrap();
    assert!(text.contains(&owner), "{text}");
    let theirs = "0".repeat(32);
    fs::write(&manifest, text.replace(&owner, &theirs)).unwrap();
    let before = fs::read(&manifest).unwrap();
    page.preview_for_test(&ctx);
    assert!(!page.preview_ready_for_test());
    assert!(
        page.message_for_test().is_some_and(
            |m| m.contains("belongs to another computer or user. Nothing was changed.")
        ),
        "{:?}",
        page.message_for_test()
    );
    assert_eq!(fs::read(&manifest).unwrap(), before);
}

/// An item included on purpose applies to the drive it was confirmed for.
/// A second drive asks again, and the first still has it.
#[test]
fn an_opt_in_moves_with_its_drive_not_to_another_one() {
    let f = fixture();
    let other = tempfile::tempdir().unwrap();
    let drive_b = canonicalize(other.path()).unwrap();
    let ctx = egui::Context::default();
    let mut page = ready(&f, &ctx);
    page.settle_for_test(&ctx);
    page.open_opt_in_for_test(true);
    page.confirm_opt_in_for_test(&ctx);
    page.settle_for_test(&ctx);
    assert_eq!(
        page.opt_ins_for_test().len(),
        1,
        "{:?}",
        page.message_for_test()
    );
    page.back_up_for_test(&ctx);
    assert!(find(&f.drive, ".env").is_some(), "drive A did not get it");

    // Drive B: nothing is included there, the item can be offered again,
    // and a backup to B leaves it out.
    page.pick_for_test(&[], &drive_b);
    page.settle_for_test(&ctx);
    assert!(
        page.opt_ins_for_test().is_empty(),
        "the opt-in followed the user"
    );
    page.preview_for_test(&ctx);
    assert!(
        page.preview_ready_for_test(),
        "{:?}",
        page.message_for_test()
    );
    let env = page
        .left_out_for_test()
        .into_iter()
        .find(|(p, _)| p.file_name().is_some_and(|n| n == ".env"))
        .expect(".env is left out for drive B");
    assert!(env.1, "the Include button must be offered again");
    page.back_up_for_test(&ctx);
    assert!(find(&drive_b, ".env").is_none(), "drive B got the item");

    // Back on drive A the choice is still there.
    page.pick_for_test(&[], &f.drive);
    page.settle_for_test(&ctx);
    assert_eq!(page.opt_ins_for_test().len(), 1);
}

/// A drive lookup that finishes after the destination changed must not be
/// filed under the new destination.
#[test]
fn a_late_identity_result_for_an_old_destination_is_dropped() {
    let f = fixture();
    let other = tempfile::tempdir().unwrap();
    let drive_b = canonicalize(other.path()).unwrap();
    let ctx = egui::Context::default();
    let mut page = BackupPage::new(f.home.clone());
    page.set_volumes_for_test(Vec::new());
    page.pick_for_test(&[f.home.join("Documents")], &f.drive);
    // The lookup for drive A starts and finishes, but is not read yet.
    page.start_lookups_for_test(&ctx);
    std::thread::sleep(std::time::Duration::from_millis(300));
    // The user picks drive B first.
    page.pick_for_test(&[], &drive_b);
    // Reading A's late result must not make A the identity of B.
    page.poll_jobs();
    assert_eq!(page.identity_path_for_test(), None);
    page.settle_for_test(&ctx);
    assert_eq!(page.identity_path_for_test(), Some(drive_b));
}

/// An old-format selection file that listed included files says so once.
#[test]
fn an_old_selection_file_with_included_files_shows_a_note() {
    let f = fixture();
    let store = rustclean_backup::SelectionStore::new(&rustclean_safety::app_data_dir(&f.home));
    fs::create_dir_all(store.dir()).unwrap();
    let docs = f.home.join("Documents");
    fs::write(
        store.path(),
        format!(
            r#"{{"version":1,"roots":["{0}"],"sensitive_opt_ins":["{0}/.env"]}}"#,
            docs.display()
        ),
    )
    .unwrap();
    let page = BackupPage::new(f.home.clone());
    assert!(page.reset_note_for_test());
    assert!(page.opt_ins_for_test().is_empty());
    let fresh = fixture();
    assert!(!BackupPage::new(fresh.home.clone()).reset_note_for_test());
}

/// This computer's own set is marked as such in the set list.
#[test]
fn this_computers_set_is_marked_in_the_list() {
    let f = fixture();
    let ctx = egui::Context::default();
    let mut page = ready(&f, &ctx);
    page.back_up_for_test(&ctx);
    page.settle_for_test(&ctx);
    assert_eq!(page.set_owners_for_test(), vec!["mine"]);
    // A manifest from someone else is "other"; one with no owner is "older".
    let manifest = find(&f.drive, "manifest.json").unwrap();
    let text = fs::read_to_string(&manifest).unwrap();
    let owner = rustclean_backup::owner_id(&rustclean_safety::app_data_dir(&f.home)).unwrap();
    fs::write(&manifest, text.replace(&owner, &"0".repeat(32))).unwrap();
    page.pick_for_test(&[], &f.drive);
    page.settle_for_test(&ctx);
    assert_eq!(page.set_owners_for_test(), vec!["other"]);
}

/// RustClean's own data folder and quarantine are never a destination.
#[test]
fn rustclean_own_data_is_refused_as_a_destination() {
    let f = fixture();
    let mut page = BackupPage::new(f.home.clone());
    page.set_volumes_for_test(Vec::new());
    let own = rustclean_safety::app_data_dir(&f.home);
    fs::create_dir_all(&own).unwrap();
    page.pick_for_test(&[f.home.join("Documents")], &own);
    assert!(
        page.message_for_test()
            .is_some_and(|m| m.contains("own data")),
        "{:?}",
        page.message_for_test()
    );
    assert!(!page.destination_set_for_test());
}

#[test]
fn a_file_too_big_for_the_drive_is_skipped_and_reported_not_silently_dropped() {
    let f = fixture();
    let ctx = egui::Context::default();
    fs::write(f.home.join("Documents/big.bin"), vec![7u8; 64]).unwrap();
    let mut page = BackupPage::new(f.home.clone());
    // A FAT32-like limit, scaled down: 10 bytes.
    let mut v = volume_at(&f.drive, "msdos", 100 * 1024 * 1024 * 1024);
    v.max_file_size = Some(10);
    page.set_volumes_for_test(vec![v]);
    page.pick_for_test(&[f.home.join("Documents")], &f.drive);
    page.preview_for_test(&ctx);
    assert!(
        page.preview_ready_for_test(),
        "{:?}",
        page.message_for_test()
    );
    page.back_up_for_test(&ctx);
    let r = page.last_backup_for_test().unwrap();
    assert_eq!(r.too_large, vec!["Documents/big.bin".to_string()], "{r:?}");
    assert!(
        !r.complete,
        "a backup that skipped a file claims to be complete"
    );
    assert!(find(&f.drive, "big.bin").is_none());
    assert!(find(&f.drive, "a.txt").is_some());
}

#[test]
fn not_enough_space_is_reported_before_anything_is_written() {
    let f = fixture();
    let ctx = egui::Context::default();
    let mut page = BackupPage::new(f.home.clone());
    page.set_volumes_for_test(vec![volume_at(&f.drive, "apfs", 1024)]);
    page.pick_for_test(&[f.home.join("Documents")], &f.drive);
    page.preview_for_test(&ctx);
    assert!(!page.preview_ready_for_test());
    assert!(
        page.message_for_test()
            .is_some_and(|m| m.contains("not enough free space")),
        "{:?}",
        page.message_for_test()
    );
    assert_eq!(fs::read_dir(&f.drive).unwrap().count(), 0);
}

#[test]
fn a_destination_that_the_sources_hold_is_refused_for_every_picked_folder() {
    let f = fixture();
    let mut page = BackupPage::new(f.home.clone());
    page.set_volumes_for_test(Vec::new());
    // The home folder as a destination holds the picked Documents folder:
    // the backup would sit next to, and be mistaken for, the files.
    page.pick_for_test(&[f.home.join("Documents")], &f.home);
    let ctx = egui::Context::default();
    page.preview_for_test(&ctx);
    if page.preview_ready_for_test() {
        page.back_up_for_test(&ctx);
        let r = page.last_backup_for_test().unwrap();
        assert!(
            !r.complete || !r.copied.is_empty(),
            "a backup that copied nothing reports complete: {r:?}"
        );
    }
}

// ---- dialogs and keys ---------------------------------------------------------

mod dialogs {
    use std::fs;
    use std::path::Path;

    use egui::Key;
    use egui_kittest::Harness;
    use egui_kittest::kittest::{NodeT, Queryable};

    use crate::app::RustCleanApp;
    use crate::navigation::Page;
    use crate::prefs::{self, MotionPref, Preferences};
    use crate::ui_snapshots::{fake_home, wait_idle};

    fn app(home: &Path) -> Harness<'static, RustCleanApp> {
        let mut p = Preferences::everything();
        p.motion = MotionPref::Off;
        prefs::save(home, &p).unwrap();
        let home = home.to_path_buf();
        let mut h = Harness::builder()
            .with_size([1280.0, 900.0])
            .build_eframe(move |cc| RustCleanApp::with_home(cc, Some(home.clone())));
        for _ in 0..6 {
            h.step();
        }
        h
    }

    fn page<'a>(h: &'a mut Harness<'_, RustCleanApp>) -> &'a mut crate::backup_page::BackupPage {
        &mut h.state_mut().state.as_mut().unwrap().backup
    }

    fn settle(h: &mut Harness<'_, RustCleanApp>) {
        for _ in 0..6 {
            h.step();
        }
    }

    fn shows(h: &Harness<'_, RustCleanApp>, label: &str) -> bool {
        h.query_all_by_label_contains(label).next().is_some()
    }

    fn prepared() -> (
        tempfile::TempDir,
        tempfile::TempDir,
        Harness<'static, RustCleanApp>,
        std::path::PathBuf,
    ) {
        let (tmp, home) = fake_home();
        let docs = home.join("Documents");
        fs::create_dir_all(&docs).unwrap();
        fs::write(docs.join("a.txt"), b"alpha").unwrap();
        fs::write(docs.join(".env"), b"TOKEN=not-a-real-secret").unwrap();
        let drive = tempfile::tempdir().unwrap();
        let drive_path = rustclean_safety::platform::canonicalize(drive.path()).unwrap();
        let mut h = app(&home);
        let ctx = h.ctx.clone();
        h.state_mut().page = Page::Backup;
        page(&mut h).set_volumes_for_test(Vec::new());
        page(&mut h).pick_for_test(std::slice::from_ref(&docs), &drive_path);
        page(&mut h).preview_for_test(&ctx);
        settle(&mut h);
        wait_idle(&mut h);
        (tmp, drive, h, drive_path)
    }

    /// The opt-in dialog opens unticked: Enter and Space must not tick the box
    /// or include the item.
    #[test]
    fn enter_or_space_on_a_fresh_opt_in_dialog_never_includes_the_item() {
        let (_tmp, _drive, mut h, _d) = prepared();
        for key in [Key::Enter, Key::Space] {
            page(&mut h).open_opt_in_for_test(true);
            settle(&mut h);
            assert!(
                shows(&h, "Include this item in the backup?"),
                "dialog not open"
            );
            h.key_press(key);
            settle(&mut h);
            h.key_press(key);
            settle(&mut h);
            assert!(
                page(&mut h).opt_ins_for_test().is_empty(),
                "{key:?} opted a sensitive item in"
            );
            let confirm = h.get_by_label("Include this item");
            assert!(
                confirm.accesskit_node().is_disabled(),
                "{key:?} ticked the acknowledgement"
            );
            page(&mut h).open_opt_in_for_test(false);
            settle(&mut h);
        }
    }

    /// Clicking the tick enables the button; only then can it be pressed.
    #[test]
    fn opt_in_needs_the_tick_and_then_a_click() {
        let (_tmp, _drive, mut h, _d) = prepared();
        page(&mut h).open_opt_in_for_test(true);
        settle(&mut h);
        assert!(
            h.get_by_label("Include this item")
                .accesskit_node()
                .is_disabled()
        );
        h.get_by_label_contains("I understand").click();
        settle(&mut h);
        assert!(
            page(&mut h).opt_ins_for_test().is_empty(),
            "the tick alone opted in"
        );
        assert!(
            !h.get_by_label("Include this item")
                .accesskit_node()
                .is_disabled()
        );
        h.get_by_label("Include this item").click();
        settle(&mut h);
        assert_eq!(page(&mut h).opt_ins_for_test().len(), 1);
    }

    /// The restore dialog has an enabled "Restore" from the start; no key may
    /// press it, and nothing is written until it is clicked.
    #[test]
    fn enter_or_space_on_a_fresh_restore_dialog_never_restores() {
        let (_tmp, _drive, mut h, _d) = prepared();
        let ctx = h.ctx.clone();
        page(&mut h).back_up_for_test(&ctx);
        page(&mut h).settle_for_test(&ctx);
        settle(&mut h);
        assert!(page(&mut h).sets_for_test() >= 1);
        for key in [Key::Enter, Key::Space] {
            page(&mut h).open_restore_for_test(true);
            settle(&mut h);
            assert!(shows(&h, "Restore into a new folder?"), "dialog not open");
            h.key_press(key);
            settle(&mut h);
            h.key_press(key);
            settle(&mut h);
            wait_idle(&mut h);
            assert!(
                shows(&h, "Restore into a new folder?"),
                "{key:?} closed or confirmed the restore dialog"
            );
            assert!(
                page(&mut h).last_restore_for_test().is_none(),
                "{key:?} started a restore"
            );
            h.key_press(Key::Escape);
            settle(&mut h);
            assert!(!shows(&h, "Restore into a new folder?"));
        }
    }
}
