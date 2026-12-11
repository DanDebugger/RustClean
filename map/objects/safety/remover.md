---
type: object
cluster: safety
universe: live
status: verified
verified: 2026-12-09 @ 9565a84 (working tree)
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
- `restore_quarantine` (`:218`) and `purge_quarantine_session` (`:466`, the one user-confirmed true deletion) sit in the same file.

Citations: `crates/safety/src/quarantine.rs:20`, `:52`, `:60`, `:111`, `:218`, `:466`

## Connected to

- **owned-by:** [Cleaner](cleaner.md)
- **joins:** `platform::create_private_dir`, `platform::open_private_append`

## If you change this

- **Hits:** [Cleaner](cleaner.md); restore and purge UI (`crates/app/src/quarantine_page.rs`); manifest format (tampered-manifest tests).
- **Does not hit:** validation; classification.

## See

- Source: `crates/safety/src/quarantine.rs`
- Rules: [docs/CLAUDE.md](../../../docs/CLAUDE.md) safety rule 1
