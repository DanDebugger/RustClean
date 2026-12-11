---
type: object
cluster: safety
universe: live
status: verified
verified: 2026-12-09 @ 9565a84 (working tree)
entity: crates/core/src/cleaner.rs
---

# Cleaner

The only component that removes files. It takes an `ApprovedPlan`, re-validates each file, then hands it to a `Remover`.

## Why this shape

Modules and scanners only describe. Concentrating removal in one place means rules 1 to 3 can be enforced and tested once.

## Shape

- `Cleaner::new(rules, remover, log)`; `execute(&ApprovedPlan, &Progress)` at `cleaner.rs:100`.
- Builds one `PathValidator` from `plan.approved_roots()`, then per item: cancelled → `NotAttempted`; `validate_for_removal` fails → `Skipped(e)` (never forced); dry run → `WouldRemove`; otherwise `remover.remove(real_path)` on the path the validator resolved, not the scan-time path.
- Outcomes are written to the operation log when one is given.

Citations: `crates/core/src/cleaner.rs:81`, `:100`, `:17` (`ItemOutcome`)

## Connected to

- **owns:** nothing; uses [PathValidator](path-validator.md), [Remover](remover.md), `OperationLog` (`crates/core/src/oplog.rs:24`)
- **owned-by:** app worker threads
- **looks-like-but-is-not:** `safety::purge_quarantine_session`, the one other deletion path (user-confirmed purge of RustClean's own quarantine)

## If you change this

- **Hits:** every cleanup flow; operation log format ([OperationLog](operation-log.md); the Cleanup history reader parses it); cancellation behaviour (partial cleanups, see rule 5).
- **Does not hit:** scanning, classification, Docker removals (those go through the Docker API in `crates/containers`).

## Surfaces

| Surface | Role |
|---|---|
| `crates/app` pages | call `execute` on a worker thread |
| `examples/trash_e2e.rs` | real end-to-end check |

## See

- Source: `crates/core/src/cleaner.rs`
