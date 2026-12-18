use std::fs;

use rustclean_backup::{
    Entry, EntryKind, Limits, Manifest, ManifestError, PathError, load_manifest,
    load_manifest_with, parse_manifest,
};
use rustclean_safety::platform::canonicalize;

fn entry(path: &str) -> Entry {
    Entry {
        path: path.into(),
        size: 3,
        mtime: 1_700_000_000,
        blake3: Some(blake3::hash(b"abc").to_hex().to_string()),
        kind: EntryKind::File,
        mode: Some(0o644),
        symlink_target: None,
    }
}

fn manifest(entries: Vec<Entry>) -> Manifest {
    let mut m = Manifest::new(1_700_000_000);
    m.entries = entries;
    m
}

fn write(dir: &std::path::Path, m: &Manifest) -> std::path::PathBuf {
    let path = dir.join("manifest.json");
    fs::write(&path, serde_json::to_vec(m).unwrap()).unwrap();
    path
}

fn tmp() -> (tempfile::TempDir, std::path::PathBuf) {
    let t = tempfile::tempdir().unwrap();
    let p = canonicalize(t.path()).unwrap();
    (t, p)
}

#[test]
fn a_good_manifest_round_trips() {
    let (_t, dir) = tmp();
    let mut m = manifest(vec![
        entry("Docs/a.txt"),
        Entry {
            kind: EntryKind::Dir,
            blake3: None,
            mode: None,
            ..entry("Docs")
        },
        Entry {
            kind: EntryKind::Symlink,
            blake3: None,
            symlink_target: Some("../elsewhere".into()),
            ..entry("Docs/l")
        },
    ]);
    m.complete = true;
    assert_eq!(load_manifest(&write(&dir, &m)).unwrap(), m);
    assert!(m.encryption.is_none());
}

#[test]
fn unsafe_paths_in_a_manifest_are_refused_on_load() {
    let (_t, dir) = tmp();
    for bad in [
        "/etc/x",
        "../x",
        "a/../../x",
        "C:\\x",
        "con.txt",
        "a.",
        "a ",
    ] {
        let path = write(&dir, &manifest(vec![entry(bad)]));
        assert!(
            matches!(load_manifest(&path), Err(ManifestError::Path { .. })),
            "{bad}"
        );
    }
    let nul = write(&dir, &manifest(vec![entry("a\0b")]));
    assert!(load_manifest(&nul).is_err());
}

#[test]
fn collisions_are_refused_on_load() {
    let (_t, dir) = tmp();
    for pair in [
        ["a.txt", "a.txt"],
        ["A.txt", "a.txt"],
        ["caf\u{e9}", "cafe\u{301}"],
    ] {
        let path = write(&dir, &manifest(vec![entry(pair[0]), entry(pair[1])]));
        assert!(
            matches!(
                load_manifest(&path),
                Err(ManifestError::Collision(
                    PathError::Duplicate(_) | PathError::Collision(..)
                ))
            ),
            "{pair:?}"
        );
    }
}

#[test]
fn oversized_and_overfull_manifests_are_refused() {
    let (_t, dir) = tmp();
    let path = write(&dir, &manifest(vec![entry("a"), entry("b"), entry("c")]));
    let small = Limits {
        max_bytes: 64,
        ..Limits::default()
    };
    assert!(matches!(
        load_manifest_with(&path, &small),
        Err(ManifestError::TooLarge)
    ));
    let few = Limits {
        max_entries: 2,
        ..Limits::default()
    };
    assert!(matches!(
        load_manifest_with(&path, &few),
        Err(ManifestError::TooManyEntries(2))
    ));
    let bytes = fs::read(&path).unwrap();
    assert!(matches!(
        parse_manifest(&bytes, &small),
        Err(ManifestError::TooLarge)
    ));
    // A sparse file larger than the cap is refused without being read.
    let big = dir.join("big.json");
    fs::File::create(&big).unwrap().set_len(1 << 20).unwrap();
    assert!(matches!(
        load_manifest_with(
            &big,
            &Limits {
                max_bytes: 1024,
                max_entries: 10
            }
        ),
        Err(ManifestError::TooLarge)
    ));
}

#[test]
fn bad_content_is_refused() {
    let (_t, dir) = tmp();
    let write_text = |text: &str| {
        let p = dir.join("m.json");
        fs::write(&p, text).unwrap();
        p
    };
    assert!(matches!(
        load_manifest(&dir.join("none.json")),
        Err(ManifestError::Missing)
    ));
    for text in ["", "not json", "{}", "{\"schema\":0}", "{\"schema\":1}"] {
        assert!(
            matches!(load_manifest(&write_text(text)), Err(ManifestError::Parse)),
            "{text}"
        );
    }
    assert!(matches!(
        load_manifest(&write_text("{\"schema\":2,\"x\":1}")),
        Err(ManifestError::Newer(2))
    ));
    let mut m = manifest(vec![entry("a")]);
    m.encryption = Some("aes".into());
    assert!(matches!(
        load_manifest(&write(&dir, &m)),
        Err(ManifestError::Unsupported(_))
    ));
    let mut no_hash = entry("a");
    no_hash.blake3 = Some("zz".into());
    assert!(matches!(
        load_manifest(&write(&dir, &manifest(vec![no_hash]))),
        Err(ManifestError::BadEntry { .. })
    ));
    let mut far = entry("a");
    far.mtime = u64::MAX;
    assert!(load_manifest(&write(&dir, &manifest(vec![far]))).is_err());
}

#[cfg(unix)]
#[test]
fn a_linked_manifest_is_never_followed() {
    let (_t, dir) = tmp();
    let real = write(&dir, &manifest(vec![entry("a")]));
    let link = dir.join("link.json");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert!(matches!(load_manifest(&link), Err(ManifestError::NotAFile)));
    assert!(matches!(load_manifest(&dir), Err(ManifestError::NotAFile)));
}
