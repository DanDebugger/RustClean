---
type: object
cluster: modules
universe: live
status: verified
verified: 2026-12-18 @ c63043a
entity: crates/backup/src
description: Local backup, verify and restore to a folder the user chooses (no network, not encrypted), with its Backup page. Separate from cleanup: never goes through Cleaner, and cleanup never reads it.
---

# backup

Copies folders the user picks into `<destination>/RustClean Backup/Latest (<owner id>)`, one set per computer and user, checks the copies and restores into a new folder. It is not a `CleanupModule`, it removes no user file, and it is the one place that writes to a drive the user chose (rule 11).

## Why this shape

Backup state must never make a file look safe to remove, so it sits beside the cleanup stack, not in it. `crates/backup` depends on `core` (for `Progress`) and `safety` (platform helpers and `content_guard`), and nothing in the cleanup stack depends on it (rule 12; the test is `cleanup_crates_do_not_depend_on_backup` in `crates/app/src/backup_flow_tests.rs`).

The manifest on the drive is untrusted, because the drive can be edited or swapped. Every path in it is validated before use, files go to a temporary name, are hashed, and are placed with `platform::rename_no_replace`. The only overwrite is RustClean's own earlier copy that the manifest records and that still matches it.

A set owned by another computer or user (or written before sets had an owner) is refused for writing with the engine's text; it stays readable, checkable and restorable, and the page marks it "restore only".

Sensitive, key, credential, database and VM-disk files are left out and listed with a reason. Only a per-item opt-in, behind a warning and an acknowledgement, includes one. There is no "include the whole folder" choice. An opt-in applies only to the destination drive it was confirmed for (canonical path plus a drive id stored in `RustClean Backup/drive-id`); a new or different drive asks again, and a damaged or linked id means no opt-ins.

## Shape

- Plan then run then verify: `plan` (`crates/backup/src/backup.rs:326`, read-only), `run` (`:780`), `verify_set` (`:975`)
- Restore: `inspect` (`crates/backup/src/restore.rs:49`), `plan_restore` (`:293`), `restore` (`:602`); policy is skip (default) or keep both
- Selection and sources: `crates/backup/src/selection.rs` (a source may not contain the destination, RustClean's data or the quarantine)
- Left-out items the user may choose: `optin::sensitive_reason` (`crates/backup/src/optin.rs:16`) mirrors the plan's own judgement
- Drive suggestions: `volumes::suggest` (pure, `crates/backup/src/volumes.rs:158`) and `detect` (`:232`, worker thread with a time limit); read-only volumes are not offered; the system volume and the one holding a source are marked
- Page: `crates/app/src/backup_page.rs`; routing in `crates/app/src/app.rs` (`Page::Backup`)
- Owner: `owner_id` / `default_set_name` (`crates/backup/src/owner.rs`); the id file lives in the app data folder
- Stale previews: the page bumps a generation counter on every selection, opt-in or destination change and drops older previews (`crates/app/src/backup_page.rs`)
- Log: `backup.jsonl` in the app log folder, written by the crate, not merged into `operations.jsonl`

## Connected to

- **owns:** the selection file (`selection.json` in the app data folder), the backup set and manifest on the destination, `backup.jsonl`
- **owned-by:** `crates/app` (`Loaded.backup`)
- **joins:** [PathValidator](../safety/path-validator.md) only by analogy: restore mirrors its checks but is a separate validator inside this crate
- **looks-like-but-is-not:** [Cleaner](../safety/cleaner.md) and [Remover](../safety/remover.md). Backup moves nothing to the Trash and deletes nothing; the quarantine restore in `safety` is a different feature

## If you change this

- **Hits:** the Backup page and its flow tests (`crates/app/src/backup_flow_tests.rs`); the palette test `no_action_can_change_files` (backup is navigation only); the screenshots (`shoot_backup` in `crates/app/src/ui_snapshots.rs`); README (Backup row, safety model); docs/CLAUDE.md rules 11 and 12; docs/SYSTEM_DESIGN.md section 8c; the `backup_dry_run` example.
- Changing the manifest format needs a `SCHEMA_VERSION` bump and a way to read the old one.
- Loosening a path check, replacing instead of `rename_no_replace`, or offering opt-in for more than one item at a time weakens rule 11; get maintainer sign-off.
- Letting `core`, a scanner, a classifier or a cleanup module read backup state, or showing it in a cleanup page as a reason to delete, breaks rule 12.
- **Does not hit:** the cleanup flow, `Cleaner`, `ApprovedPlan`, protected locations or any scan page.

## Surfaces

| Surface | Role |
|---|---|
| `crates/app/src/backup_page.rs` | the page: sources, drives, preview, opt-in dialog, run with progress, check, restore |
| `crates/app/src/palette.rs` | "Go to Backup" only; no backup or restore action |
| `crates/backup/examples/backup_dry_run.rs` | read-only: drives and a plan as counts |

## See

- Source: `crates/backup/src`
- [SYSTEM_DESIGN](../../../docs/SYSTEM_DESIGN.md), the Backup section
