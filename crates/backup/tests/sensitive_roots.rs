//! Do realistic sensitive files stay out of a backup for every kind of root
//! the user might pick? The guard sees `<label>/<path inside root>`, so a
//! root such as `~/.ssh` hides the `.ssh` part from it.

mod common;

use std::fs;
use std::path::Path;

use common::*;
use rustclean_backup::{BackupRequest, Selection, plan, run};
use rustclean_core::Progress;
use rustclean_safety::content_guard;

/// Home-relative sensitive files with their (fake) bytes.
const SENSITIVE: &[&str] = &[
    ".ssh/id_rsa",
    ".ssh/id_ed25519",
    ".ssh/id_ecdsa",
    ".ssh/id_dsa",
    ".ssh/config",
    ".aws/credentials",
    ".aws/config",
    ".gnupg/private-keys-v1.d/ABC.key",
    ".gnupg/pubring.kbx",
    ".netrc",
    ".npmrc",
    ".docker/config.json",
    ".kube/config",
    ".config/gh/hosts.yml",
    "Library/Keychains/login.keychain-db",
    "Library/Application Support/Google/Chrome/Default/Login Data",
    "Library/Application Support/Google/Chrome/Default/Cookies",
    "Library/Application Support/Firefox/Profiles/x.default/logins.json",
    "Library/Application Support/Firefox/Profiles/x.default/key4.db",
    "Library/Application Support/Firefox/Profiles/x.default/cookies.sqlite",
    "Documents/server.pem",
    "Documents/tls.key",
    "Documents/app.sqlite",
    "Documents/vm/disk.vmdk",
    "Documents/proj/.git/HEAD",
];

fn build_home(f: &Fixture) {
    for rel in SENSITIVE {
        let p = f.home.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, b"SECRET-BYTES").unwrap();
    }
    fs::write(f.home.join("Documents/ok.txt"), b"fine").unwrap();
}

/// Every file name under `dir` whose content is the secret marker.
fn leaked(dir: &Path) -> Vec<String> {
    tree(dir)
        .into_iter()
        .filter(|p| fs::read(dir.join(p)).is_ok_and(|b| b == b"SECRET-BYTES"))
        .collect()
}

fn try_root(f: &Fixture, root: &Path) -> Option<Vec<String>> {
    let selection = Selection {
        roots: vec![root.to_path_buf()],
        ..Selection::default()
    };
    let request = BackupRequest::new(&f.home, &f.dest, "main", selection);
    let plan = match plan(request) {
        Ok(p) => p,
        Err(_) => return None, // refused outright: safe
    };
    run(&plan, &Progress::new());
    Some(leaked(&f.dest))
}

#[test]
fn no_sensitive_file_reaches_the_drive_for_any_chosen_root() {
    let roots = [
        "",
        ".ssh",
        ".aws",
        ".gnupg",
        ".docker",
        ".kube",
        ".config",
        ".config/gh",
        "Library",
        "Library/Keychains",
        "Library/Application Support",
        "Library/Application Support/Google/Chrome",
        "Library/Application Support/Google/Chrome/Default",
        "Library/Application Support/Firefox/Profiles/x.default",
        "Documents",
        "Documents/proj",
    ];
    let mut failures = Vec::new();
    for r in roots {
        let f = fixture();
        build_home(&f);
        let root = if r.is_empty() {
            f.home.clone()
        } else {
            f.home.join(r)
        };
        if let Some(leaks) = try_root(&f, &root)
            && !leaks.is_empty()
        {
            failures.push(format!("root {r:?} leaked {leaks:?}"));
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

/// Diagnostic: which of the realistic files does the guard itself miss on
/// the absolute path (what HEAD's cleanup classifier would see) and on the
/// label-relative path.
#[test]
fn guard_coverage_report() {
    let mut missed_abs = Vec::new();
    for rel in SENSITIVE {
        let abs = Path::new("/Users/u").join(rel);
        if content_guard::content_protection_reason(&abs).is_none() {
            missed_abs.push(*rel);
        }
    }
    println!("missed by guard on absolute path: {missed_abs:#?}");
}

#[test]
fn private_keys_and_tokens_inside_a_project_folder_stay_out() {
    let f = fixture();
    let files = [
        "proj/.env",
        "proj/.npmrc",
        "proj/.netrc",
        "proj/.pypirc",
        "proj/deploy/id_ecdsa",
        "proj/deploy/id_dsa",
        "proj/terraform.tfstate",
    ];
    for rel in files {
        f.write(rel, b"SECRET-BYTES");
    }
    f.write("proj/main.rs", b"fn main(){}");
    let selection = Selection {
        roots: vec![f.src.join("proj")],
        ..Selection::default()
    };
    let p = plan(BackupRequest::new(&f.home, &f.dest, "main", selection)).unwrap();
    run(&p, &Progress::new());
    let leaks = leaked(&f.dest);
    assert!(leaks.is_empty(), "leaked: {leaks:?}");
}

#[test]
fn the_home_folder_itself_is_refused_as_a_root() {
    let f = fixture();
    build_home(&f);
    let selection = Selection {
        roots: vec![f.home.clone()],
        ..Selection::default()
    };
    assert!(plan(BackupRequest::new(&f.home, &f.dest, "main", selection)).is_err());
}
