---
type: process
status: verified
verified: 2026-12-10 @ 9565a84 (working tree)
consumes: [../objects/scanning/candidate.md, ../objects/safety/approved-plan.md]
produces: [../objects/safety/cleaner.md]
---

# cleanup-lifecycle

Scan, select, confirm, re-validate, move to Trash or quarantine, log.

## Input → Movement → Output

A module's `ScanSpec` produces classified `Candidate`s; the user's selection becomes a `CleanupPlan`, which `approve` turns into an `ApprovedPlan`; `Cleaner::execute` validates and moves each file. Output is a `CleanupReport` plus operation-log lines (read back, read-only, by the Cleanup history page: [OperationLog](../objects/safety/operation-log.md)).

## Why this shape

Each hand-off narrows what is possible: scanning can't act, a plan can't contain Protected/Unknown, approval needs the Review acknowledgement, and removal re-checks the disk. Skipping any step would let stale or unconfirmed data reach a remover.

## Steps

1. `CleanupModule::prepare_scan` → `ScanSpec`; `Scanner` walks targets, classifying each file (`crates/core/src/scanner.rs:341`).
2. Optional `post_process` (stricter only) (`crates/app/src/scan_page/mod.rs:80`, `run_scan`). A cancelled scan is discarded; previous results stay.
3. `CleanupPlan::from_selection` drops non-selectable (`crates/core/src/cleanup_plan.rs:48`). On Duplicate Finder, confirming also drops every set whose kept copy is gone or changed (`crates/app/src/scan_page/confirm.rs`, `drop_sets_without_kept_copy`).
4. `approve(review_acknowledged)` (`:107`).
5. `Cleaner::execute`: per file `validate_for_removal` then `Remover::remove` (`crates/core/src/cleaner.rs:100`).

## If you change this

- **Hits:** all scan pages, [ApprovedPlan](../objects/safety/approved-plan.md), [Cleaner](../objects/safety/cleaner.md), operation log.
- **Does not hit:** Docker removals (API path) and quarantine purge (separate user-confirmed flow).

## Surfaces

| Surface | Role |
|---|---|
| `crates/app` | drives it on worker threads |
| Cleanup history page, Dashboard recent activity | read the log it produced; never act |

## See

- Objects: [Candidate](../objects/scanning/candidate.md), [ApprovedPlan](../objects/safety/approved-plan.md), [Cleaner](../objects/safety/cleaner.md)
- Design: [docs/SYSTEM_DESIGN.md](../../docs/SYSTEM_DESIGN.md)
