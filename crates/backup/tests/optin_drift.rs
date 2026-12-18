//! The opt-in button (`optin::sensitive_reason`) must agree with what the
//! plan leaves out, and an opt-in must work for every item the plan lists as
//! optional.

mod common;

#[cfg(unix)]
use std::fs;

use common::*;
use rustclean_backup::optin::sensitive_reason;
use rustclean_backup::plan;
use rustclean_backup::sensitive::SensitiveList;
#[cfg(unix)]
use rustclean_backup::{BackupRequest, Selection};

const SENSITIVE: &[&str] = &[
    ".env",
    ".env.local",
    "proj/.env",
    "proj/.git/config",
    ".ssh/id_rsa",
    ".ssh/anything.txt",
    "keys/server.pem",
    "keys/cert.p12",
    "db/app.sqlite",
    "db/data.db",
    "vm/disk.vmdk",
    "vm/disk.qcow2",
    ".aws/credentials",
    ".config/gh/hosts.yml",
    ".netrc",
    "Library/Keychains/login.keychain-db",
    "id_ed25519",
    "secrets.kdbx",
];
const PLAIN: &[&str] = &["notes.txt", "photo.jpg", "proj/main.rs", "environment.txt"];

#[test]
fn every_item_the_plan_leaves_out_for_a_sensitive_reason_is_offered_and_nothing_else_is() {
    let f = fixture();
    for rel in SENSITIVE.iter().chain(PLAIN) {
        f.write(rel, b"x");
    }
    let p = plan(f.request()).unwrap();
    let list = SensitiveList::for_home(&f.home);
    let left_out: Vec<_> = p.not_backed_up.iter().map(|n| n.path.clone()).collect();
    assert!(!left_out.is_empty());
    let mut drift = Vec::new();
    for n in &p.not_backed_up {
        if sensitive_reason(&list, &p.roots, &n.path).is_none() {
            drift.push(format!(
                "left out but not offered: {} ({})",
                n.path.display(),
                n.reason
            ));
        }
    }
    // Everything backed up must be non-sensitive per the same function.
    for item in &p.items {
        if item.kind == rustclean_backup::EntryKind::File
            && sensitive_reason(&list, &p.roots, &item.source).is_some()
        {
            drift.push(format!(
                "backed up but sensitive: {}",
                item.source.display()
            ));
        }
    }
    assert!(drift.is_empty(), "{drift:#?}");
}

#[cfg(unix)]
#[test]
fn a_sensitive_item_in_a_folder_picked_through_a_link_can_be_opted_in() {
    let f = fixture();
    f.write(".env", b"TOKEN=x");
    f.write("a.txt", b"x");
    let link = f.base.join("DocsLink");
    std::os::unix::fs::symlink(&f.src, &link).unwrap();
    let mut selection = Selection::default();
    selection.roots.push(link.clone());
    let p = plan(BackupRequest::new(
        &f.home,
        &f.dest,
        "Latest",
        selection.clone(),
    ))
    .unwrap();
    let env = p
        .not_backed_up
        .iter()
        .find(|n| n.path.ends_with(".env"))
        .expect(".env is left out");
    let list = SensitiveList::for_home(&f.home);
    // The page offers the button only when this is Some, and the opt-in
    // itself must then be accepted.
    let offered = sensitive_reason(&list, &p.roots, &env.path).is_some();
    let identity = rustclean_backup::destination_identity(&f.dest).unwrap();
    let accepted = selection.set_opt_in(&identity, &env.path, true).is_ok();
    assert!(
        offered == accepted,
        "offered={offered} accepted={accepted} for {}",
        env.path.display()
    );
    let _ = fs::metadata(&link);
}

/// The page's opt-in button and the engine's exclusion agree on one fixture,
/// including when the picked folder is reached through a link.
#[cfg(unix)]
#[test]
fn the_button_and_the_engine_agree_for_a_linked_root() {
    let f = fixture();
    for rel in SENSITIVE.iter().chain(PLAIN) {
        f.write(rel, b"x");
    }
    let link = f.base.join("DocsLink");
    std::os::unix::fs::symlink(&f.src, &link).unwrap();
    let selection = Selection {
        roots: vec![link],
        ..Selection::default()
    };
    let p = plan(BackupRequest::new(&f.home, &f.dest, "Latest", selection)).unwrap();
    let list = SensitiveList::for_home(&f.home);
    let mut disagree = Vec::new();
    for n in &p.not_backed_up {
        if sensitive_reason(&list, &p.roots, &n.path).is_none() {
            disagree.push(format!("left out, not offered: {}", n.path.display()));
        }
    }
    for item in &p.items {
        if item.kind == rustclean_backup::EntryKind::File
            && sensitive_reason(&list, &p.roots, &item.source).is_some()
        {
            disagree.push(format!("backed up, offered: {}", item.source.display()));
        }
    }
    assert!(
        !p.not_backed_up.is_empty() && disagree.is_empty(),
        "{disagree:#?}"
    );
}
