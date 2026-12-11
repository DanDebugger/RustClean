---
type: object
cluster: scanning
universe: live
status: verified
verified: 2026-12-09 @ 9565a84 (working tree)
entity: crates/core/src/scanner.rs
---

# Candidate and Scanner

`Candidate` is one discovered file with its class and scan-time fingerprint; `Scanner` is the read-only walk that produces them.

## Why this shape

Scans never act (rule 7: no symlink following, no crossing file systems). The fingerprint and `target_root` recorded here are what later let [PathValidator](../safety/path-validator.md) detect change and enforce approved roots.

## Shape

- `Candidate` (`scanner.rs:110`): path, size, disk_usage, category, class, reason, `fingerprint`, `target_root`.
- `ScanTarget` (`:20`): root, default_class, optional `max_depth`, `extensions`, `review_if_newer_than`, `min_size`, `skip_dirs`.
- Per file (`:335-360`): `base.classify` → fill reason → raise to Review if recently modified (via `most_restrictive`).

Citations: `crates/core/src/scanner.rs:20`, `:110`, `:205`, `:341`

## Connected to

- **owns:** `ScanTarget`
- **joins:** [Classifier](classifier.md), [SafetyClass](../safety/safety-class.md)
- **looks-like-but-is-not:** `PlannedItem` in [ApprovedPlan](../safety/approved-plan.md)

## If you change this

- **Hits:** all modules (every one builds `ScanTarget`s); plan building; scan page tables.
- **Does not hit:** removal code.

## See

- Source: `crates/core/src/scanner.rs`
