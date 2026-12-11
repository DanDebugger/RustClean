---
type: object
cluster: safety
universe: live
status: verified
verified: 2026-12-09 @ 9565a84 (working tree)
entity: crates/core/src/cleanup_plan.rs
---

# ApprovedPlan (and CleanupPlan)

`CleanupPlan` is the selection turned into a plan; `ApprovedPlan` is that plan after the user confirmed it, and the only thing `Cleaner::execute` accepts.

## Why this shape

Safety rule 2: removal must be impossible without an explicit confirmation. `ApprovedPlan` has a private field, so `CleanupPlan::approve` is the only constructor. A second constructor would bypass the Review acknowledgement.

## Shape

- `CleanupPlan::from_selection` keeps only `is_selectable()` candidates (Safe, Review) and lists the rest in `rejected()`. Protected and Unknown never enter a plan.
- `approve(review_acknowledged)` errors with `PlanError::Empty` or `ReviewNotAcknowledged(n)`.
- Each `PlannedItem` carries the scan-time fingerprint and its `approved_root` (the scan target root).

Citations: `crates/core/src/cleanup_plan.rs:29`, `:48`, `:107`, `:122`

## Connected to

- **owned-by:** [Cleaner](cleaner.md) consumes it
- **joins:** [SafetyClass](safety-class.md) (selectable filter), [PathValidator](path-validator.md) (roots come from `approved_roots()`)
- **looks-like-but-is-not:** `Candidate` ([scanning](../scanning/candidate.md)), which is a finding, not a decision

## If you change this

- **Hits:** [Cleaner](cleaner.md); the UI confirm dialog in `crates/app/src/scan_page/confirm.rs`; any test that builds a plan.
- **Does not hit:** scanners and classifiers (they never see plans); [PathValidator](path-validator.md) logic (it only receives roots).

## Surfaces

| Surface | Role |
|---|---|
| `crates/app` scan pages | build and approve |
| `core::Cleaner` | consumes |

## See

- Source: `crates/core/src/cleanup_plan.rs`
- Rules: [docs/CLAUDE.md](../../../docs/CLAUDE.md) safety rule 2
