---
type: object
cluster: safety
universe: live
status: verified
verified: 2026-12-18 (working tree)
entity: crates/safety/src/quarantine.rs
---

# Remover (TrashRemover, QuarantineRemover)

The trait that performs the reversible move of one already-validated file.

## Why this shape

Nothing is deleted outright (rule 1). Both implementations move: `TrashRemover` to the OS Trash/Recycle Bin, `QuarantineRemover` to a RustClean session folder with an append-only manifest so it can be restored. The trait documents that implementations do not validate; that is the cleaner's job.

## Shape

- `trait Remover { method(); remove(path) -> Result<Option<PathBuf>> }` at `quarantine.rs:52`.
- `TrashRemover` (`:60`) uses NSFileManager on macOS (no Finder automation permission).
- `QuarantineRemover` (`:111`): `Quarantine/<timestamp>-<pid>/manifest.jsonl`; cross-device moves are refused (`CrossDevice`).
- Moves into quarantine, the rollback after a failed manifest write, and restore all use `platform::rename_no_replace` (atomic, never replaces). A taken destination becomes `QuarantineCollision`; a taken original at restore is reported in `RestoreReport.conflicts` and the quarantined copy stays. A file system without no-replace rename fails closed (no fallback).
- `restore_quarantine` (`:243`, via private `restore_inner`) also refuses (`failed`, item stays) when a folder below home on the path is now a symlink, and re-checks protection on the resolved parent. Links above home are allowed.
- `purge_quarantine_session` (`:1056`, the one user-confirmed true deletion) sits in the same file.

Citations: `crates/safety/src/quarantine.rs:20`, `:52`, `:60`, `:111`, `:243`, `:1056`; `crates/safety/src/platform.rs` (`rename_no_replace`)

## Connected to

- **owned-by:** [Cleaner](cleaner.md)
- **joins:** `platform::create_private_dir`, `platform::open_private_append`, `platform::rename_no_replace`

## If you change this

- **Hits:** [Cleaner](cleaner.md); `platform::rename_no_replace` (every quarantine move, rollback and restore); restore conflict reporting (`RestoreReport`) and restore and purge UI (`crates/app/src/quarantine_page.rs`); manifest format (tampered-manifest tests).
- **Does not hit:** validation (`PathValidator` runs before the move, not here); classification.

## See

- Source: `crates/safety/src/quarantine.rs`
- Rules: [docs/CLAUDE.md](../../../docs/CLAUDE.md) safety rule 1
