use std::fs;

use rustclean_backup::{
    ConflictPolicy, Entry, EntryKind, PathError, check_collisions, keep_both_name,
    validate_manifest_path, validate_relative,
};
use rustclean_safety::platform::canonicalize;

fn dest() -> (tempfile::TempDir, std::path::PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let dir = canonicalize(tmp.path()).unwrap().join("dest");
    fs::create_dir(&dir).unwrap();
    (tmp, dir)
}

fn file(path: &str) -> Entry {
    Entry {
        path: path.into(),
        size: 0,
        mtime: 0,
        blake3: Some(blake3::hash(b"").to_hex().to_string()),
        kind: EntryKind::File,
        mode: None,
        symlink_target: None,
    }
}

fn dir_entry(path: &str) -> Entry {
    Entry {
        kind: EntryKind::Dir,
        blake3: None,
        ..file(path)
    }
}

#[test]
fn malicious_paths_are_rejected() {
    let (_tmp, dest) = dest();
    let long_name = "a".repeat(300);
    let long_path = vec!["abcdefgh"; 200].join("/");
    for bad in [
        "",
        "/etc/x",
        "../x",
        "a/../../x",
        "a/./b",
        "a//b",
        "a/",
        "C:\\x",
        "C:/x",
        "\\\\server\\share\\x",
        "a\\b",
        "a\0b",
        "a/\u{1}b",
        "CON",
        "con.txt",
        "a/NUL.tar.gz",
        "Com1",
        "lpt9.x",
        "a.",
        "a ",
        "dir./file",
        long_name.as_str(),
        long_path.as_str(),
    ] {
        assert!(validate_relative(bad).is_err(), "{bad:?} was accepted");
        assert!(
            validate_manifest_path(bad, &dest).is_err(),
            "{bad:?} was accepted against a destination"
        );
    }
    assert!(matches!(
        validate_relative("/etc/x"),
        Err(PathError::Absolute)
    ));
    assert!(matches!(
        validate_relative("../x"),
        Err(PathError::ParentDir)
    ));
    assert!(matches!(validate_relative("a/./b"), Err(PathError::CurDir)));
    assert!(matches!(
        validate_relative("CON"),
        Err(PathError::ReservedName(_))
    ));
    assert!(matches!(
        validate_relative("a."),
        Err(PathError::TrailingDotOrSpace)
    ));
    assert!(matches!(
        validate_relative("a\0"),
        Err(PathError::ControlChar)
    ));
    assert!(matches!(validate_relative("C:\\x"), Err(PathError::Prefix)));
}

#[test]
fn valid_nested_paths_are_accepted() {
    let (_tmp, dest) = dest();
    for good in [
        "Documents/report.txt",
        "a/b/c/d.tar.gz",
        "Photos/2024/IMG 0001.jpg",
        "caf\u{e9}/menu.txt",
        ".hidden/file",
        "console/x",
        "com10",
        "a.b",
    ] {
        assert!(validate_relative(good).is_ok(), "{good:?}");
        let full = validate_manifest_path(good, &dest).unwrap();
        assert!(full.starts_with(&dest));
        assert!(full.ends_with(good.replace('/', std::path::MAIN_SEPARATOR_STR)));
    }
}

#[test]
fn a_missing_destination_is_refused() {
    let (_tmp, dest) = dest();
    assert!(validate_manifest_path("a", &dest.join("nope")).is_err());
}

#[test]
fn duplicates_and_collisions_are_found() {
    let dup = [file("a/x.txt"), file("a/x.txt")];
    assert!(matches!(
        check_collisions(&dup),
        Err(PathError::Duplicate(_))
    ));
    let case = [file("A.txt"), file("a.txt")];
    assert!(matches!(
        check_collisions(&case),
        Err(PathError::Collision(..))
    ));
    let nfc = [file("caf\u{e9}"), file("cafe\u{301}")];
    assert!(matches!(
        check_collisions(&nfc),
        Err(PathError::Collision(..))
    ));
    let in_dirs = [file("D/\u{c5}"), file("d/A\u{30a}")];
    assert!(check_collisions(&in_dirs).is_err());
    // A file where a folder is needed.
    let parent = [file("a"), file("a/b")];
    assert!(matches!(
        check_collisions(&parent),
        Err(PathError::ParentNotFolder(..))
    ));
    let fine = [dir_entry("a"), file("a/b"), file("a/c"), file("ab")];
    assert!(check_collisions(&fine).is_ok());
}

#[cfg(unix)]
#[test]
fn a_link_inside_the_destination_is_never_followed() {
    let (tmp, dest) = dest();
    let outside = canonicalize(tmp.path()).unwrap().join("outside");
    fs::create_dir(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, dest.join("link")).unwrap();
    let err = validate_manifest_path("link/escaped.txt", &dest).unwrap_err();
    assert!(matches!(err, PathError::LinkComponent(_)), "{err:?}");
    // The link itself as the final part is also refused.
    assert!(validate_manifest_path("link", &dest).is_err());
    // A dangling link too.
    std::os::unix::fs::symlink(outside.join("missing"), dest.join("dangling")).unwrap();
    assert!(validate_manifest_path("dangling/x", &dest).is_err());
    assert!(fs::read_dir(&outside).unwrap().next().is_none());
    // Real folders are fine.
    fs::create_dir(dest.join("real")).unwrap();
    assert!(validate_manifest_path("real/x.txt", &dest).is_ok());
}

#[test]
fn keep_both_names() {
    assert_eq!(keep_both_name("report.txt", 1), "report (restored).txt");
    assert_eq!(keep_both_name("report.txt", 2), "report (restored 2).txt");
    assert_eq!(keep_both_name("Makefile", 1), "Makefile (restored)");
    assert_eq!(keep_both_name(".bashrc", 1), ".bashrc (restored)");
    assert_eq!(keep_both_name("a.tar.gz", 1), "a.tar (restored).gz");
    assert_eq!(ConflictPolicy::default(), ConflictPolicy::Skip);
}
