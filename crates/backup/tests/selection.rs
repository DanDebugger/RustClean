use std::fs;
use std::path::{Path, PathBuf};

use rustclean_backup::{
    Damage, DestinationIdentity, Exclusions, Loaded, Selection, SelectionStore, SourceError,
    destination_identity,
};
use rustclean_safety::platform::{self, canonicalize};

const NOW: u64 = 1_800_000_000;

struct Fixture {
    _tmp: tempfile::TempDir,
    base: PathBuf,
    home: PathBuf,
    store: SelectionStore,
}

fn fixture() -> Fixture {
    let tmp = tempfile::tempdir().unwrap();
    let base = canonicalize(tmp.path()).unwrap();
    let home = base.join("home");
    fs::create_dir_all(&home).unwrap();
    let store = SelectionStore::new(&platform::app_data_dir(&home));
    Fixture {
        _tmp: tmp,
        base,
        home,
        store,
    }
}

impl Fixture {
    fn exclusions(&self) -> Exclusions {
        Exclusions::new(&self.home, Some(&self.base.join("drive")))
    }

    fn identity(&self) -> DestinationIdentity {
        let drive = self.base.join("drive");
        fs::create_dir_all(&drive).unwrap();
        destination_identity(&drive).unwrap()
    }

    fn selection(&self) -> Selection {
        let root = self.home.join("Documents");
        fs::create_dir_all(&root).unwrap();
        let mut s = Selection::default();
        assert!(s.add_root(&root, &self.exclusions()).unwrap());
        s.set_opt_in(&self.identity(), &root.join(".ssh/id_rsa"), true)
            .unwrap();
        s
    }

    fn put(&self, bytes: &[u8]) {
        fs::create_dir_all(self.store.dir()).unwrap();
        fs::write(self.store.path(), bytes).unwrap();
    }
}

#[test]
fn round_trip_and_nothing_created_by_reading() {
    let f = fixture();
    assert_eq!(f.store.load(), Loaded::Missing);
    assert!(!f.store.dir().exists());
    let s = f.selection();
    f.store.save(&s, &f.exclusions()).unwrap();
    assert_eq!(f.store.load(), Loaded::Ready(s.clone()));
    // Saving again replaces it and leaves no temporary file.
    f.store.save(&s, &f.exclusions()).unwrap();
    assert_eq!(fs::read_dir(f.store.dir()).unwrap().count(), 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(f.store.dir()), 0o700);
        assert_eq!(mode(&f.store.path()), 0o600);
    }
}

#[test]
fn a_corrupt_file_is_set_aside_with_its_bytes_and_never_overwritten() {
    let f = fixture();
    let s = f.selection();
    for bytes in [
        &b"not json"[..],
        b"",
        b"{\"version\":0}",
        b"{\"version\":1}",
    ] {
        f.put(bytes);
        assert_eq!(f.store.load().damage(), Some(&Damage::Corrupt));
        assert!(f.store.save(&s, &f.exclusions()).is_err());
        assert_eq!(fs::read(f.store.path()).unwrap(), bytes);
    }
    f.put(b"precious damaged bytes");
    let first = f.store.set_aside(NOW).unwrap();
    assert_eq!(fs::read(&first).unwrap(), b"precious damaged bytes");
    assert_eq!(f.store.load(), Loaded::Missing);
    f.put(b"second");
    let second = f.store.set_aside(NOW).unwrap();
    assert_ne!(first, second);
    assert_eq!(fs::read(&first).unwrap(), b"precious damaged bytes");
    assert_eq!(fs::read(&second).unwrap(), b"second");
    f.store.save(&s, &f.exclusions()).unwrap();
}

#[test]
fn hostile_contents_are_corrupt() {
    let f = fixture();
    for text in [
        r#"{"version":1,"roots":["relative/dir"],"sensitive_opt_ins":[]}"#,
        r#"{"version":1,"roots":["/a/../b"],"sensitive_opt_ins":[]}"#,
        r#"{"version":1,"roots":["/a\u0000b"],"sensitive_opt_ins":[]}"#,
        r#"{"version":1,"roots":["/a"]}"#,
        // Format 2: an opt-in outside every picked folder, a bad drive id,
        // a relative destination, a missing field.
        r#"{"version":2,"roots":["/a"],"opt_ins":[{"destination":"/d","drive_id":null,"items":["/b/id_rsa"]}]}"#,
        r#"{"version":2,"roots":["/a"],"opt_ins":[{"destination":"/d","drive_id":"xyz","items":["/a/k"]}]}"#,
        r#"{"version":2,"roots":["/a"],"opt_ins":[{"destination":"d","drive_id":null,"items":["/a/k"]}]}"#,
        r#"{"version":2,"roots":["/a"]}"#,
    ] {
        f.put(text.as_bytes());
        assert_eq!(f.store.load().damage(), Some(&Damage::Corrupt), "{text}");
    }
}

#[test]
fn an_old_format_store_is_migrated_and_its_opt_ins_are_dropped() {
    let f = fixture();
    let root = f.home.join("Documents");
    fs::create_dir_all(&root).unwrap();
    let old = format!(
        r#"{{"version":1,"roots":[{root:?}],"sensitive_opt_ins":[{:?}]}}"#,
        root.join("k.pem")
    );
    f.put(old.as_bytes());
    let loaded = f.store.load();
    let selection = loaded.ready().expect("the rest of the store still loads");
    assert_eq!(selection.roots, std::slice::from_ref(&root));
    assert!(selection.opt_ins.is_empty(), "old opt-ins are dropped");
    assert!(
        !selection
            .opt_ins_for(&f.identity())
            .contains(&root.join("k.pem"))
    );
    // The next save writes the new format.
    f.store.save(selection, &f.exclusions()).unwrap();
    let text = fs::read_to_string(f.store.path()).unwrap();
    assert!(text.contains("\"version\":2") && !text.contains("sensitive_opt_ins"));
    assert_eq!(f.store.load().ready().unwrap().roots, [root]);
}

#[test]
fn newer_versions_are_left_alone() {
    let f = fixture();
    let bytes = b"{\"version\":3,\"roots\":[]}";
    f.put(bytes);
    assert_eq!(f.store.load().damage(), Some(&Damage::Newer(3)));
    assert!(f.store.save(&f.selection(), &f.exclusions()).is_err());
    assert_eq!(fs::read(f.store.path()).unwrap(), bytes);
}

#[test]
fn an_oversized_file_is_refused() {
    let f = fixture();
    fs::create_dir_all(f.store.dir()).unwrap();
    fs::File::create(f.store.path())
        .unwrap()
        .set_len(17 * 1024 * 1024)
        .unwrap();
    assert_eq!(f.store.load().damage(), Some(&Damage::TooLarge));
    assert!(f.store.save(&f.selection(), &f.exclusions()).is_err());
}

#[cfg(unix)]
#[test]
fn a_linked_store_file_or_folder_is_refused() {
    let f = fixture();
    fs::create_dir_all(f.store.dir()).unwrap();
    let other = f.base.join("other.json");
    fs::write(
        &other,
        r#"{"version":1,"roots":["/a"],"sensitive_opt_ins":[]}"#,
    )
    .unwrap();
    std::os::unix::fs::symlink(&other, f.store.path()).unwrap();
    assert_eq!(f.store.load().damage(), Some(&Damage::NotAFile));
    assert!(f.store.save(&f.selection(), &f.exclusions()).is_err());
    // Setting aside moves the link, not its target.
    let moved = f.store.set_aside(NOW).unwrap();
    assert!(
        fs::symlink_metadata(moved)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(other.exists());

    let g = fixture();
    let elsewhere = g.base.join("elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    fs::create_dir_all(g.store.dir().parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&elsewhere, g.store.dir()).unwrap();
    assert_eq!(g.store.load().damage(), Some(&Damage::NotAFile));
    assert!(g.store.save(&g.selection(), &g.exclusions()).is_err());
    assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 0);
}

#[test]
fn a_source_may_not_contain_the_destination_or_app_data() {
    let f = fixture();
    let ex = f.exclusions();
    let drive = f.base.join("drive");
    fs::create_dir_all(&drive).unwrap();
    let data = platform::app_data_dir(&f.home);
    fs::create_dir_all(&data).unwrap();
    let mut s = Selection::default();

    assert_eq!(
        s.add_root(&f.base, &ex),
        Err(SourceError::ContainsDestination)
    );
    assert_eq!(
        s.add_root(&drive, &ex),
        Err(SourceError::ContainsDestination)
    );
    // The home folder contains RustClean's data.
    assert_eq!(s.add_root(&f.home, &ex), Err(SourceError::ContainsAppData));
    assert_eq!(
        s.add_root(data.parent().unwrap(), &ex),
        Err(SourceError::ContainsAppData)
    );
    assert_eq!(s.add_root(&data, &ex), Err(SourceError::ContainsAppData));
    assert_eq!(
        s.add_root(&data.join("Quarantine"), &ex),
        Err(SourceError::ContainsQuarantine)
    );
    assert_eq!(
        s.add_root(&data.join("Quarantine/session-1"), &ex),
        Err(SourceError::InsideAppData)
    );
    assert_eq!(
        s.add_root(Path::new("relative"), &ex),
        Err(SourceError::Relative)
    );
    assert_eq!(
        s.add_root(&f.home.join("a/../b"), &ex),
        Err(SourceError::NotPlain)
    );
    assert!(s.roots.is_empty());

    // The same check refuses to save a hand-edited selection.
    let bad = Selection {
        roots: vec![f.base.clone()],
        ..Selection::default()
    };
    assert!(f.store.save(&bad, &ex).is_err());
    assert_eq!(f.store.load(), Loaded::Missing);
}

#[cfg(unix)]
#[test]
fn a_link_to_the_destination_does_not_get_past_the_check() {
    let f = fixture();
    let drive = f.base.join("drive");
    fs::create_dir_all(&drive).unwrap();
    let docs = f.home.join("docs");
    fs::create_dir_all(&docs).unwrap();
    let link = docs.join("to-drive");
    std::os::unix::fs::symlink(&drive, &link).unwrap();
    let mut s = Selection::default();
    assert_eq!(
        s.add_root(&link, &f.exclusions()),
        Err(SourceError::ContainsDestination)
    );
}

#[test]
fn opt_ins_follow_their_roots() {
    let f = fixture();
    let mut s = f.selection();
    let id = f.identity();
    let root = s.roots[0].clone();
    assert_eq!(
        s.set_opt_in(&id, &f.home.join("elsewhere/key"), true),
        Err(SourceError::NotUnderRoot)
    );
    assert_eq!(s.opt_ins_for(&id).len(), 1);
    s.set_opt_in(&id, &root.join(".ssh/id_rsa"), false).unwrap();
    assert!(s.opt_ins_for(&id).is_empty());
    s.set_opt_in(&id, &root.join("k.pem"), true).unwrap();
    s.remove_root(&root);
    assert!(s.roots.is_empty() && s.opt_ins.is_empty());
}
