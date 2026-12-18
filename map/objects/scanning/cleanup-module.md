---
type: object
cluster: scanning
universe: live
status: verified
verified: 2026-12-10 @ 9565a84 (working tree)
entity: crates/core/src/module.rs
---

# CleanupModule and ScanSpec

The interface each cleanup feature implements so the UI drives all of them through one flow.

## Why this shape

Modules describe; they never act (rule 2). `prepare_scan` returns a `ScanSpec` (targets, optional classifier, optional `post_process`) and must stay cheap. A module needs no data-file or credential classifier: `BaseClassifier` applies the [content guard](../safety/content-guard.md) to every scan. `PostProcess` (e.g. duplicate grouping) may only drop candidates or raise their class.

## Shape

`title`, `refresh`, `is_available`, `details`, `notes`, `prepare_scan`, `active_warning` (`module.rs:32`). `ScanSpec` at `:16`. The app applies `post_process` on the worker thread (`crates/app/src/scan_page/mod.rs:80`, `run_scan`) and discards the whole report if the scan was cancelled at either stage.

Citations: `crates/core/src/module.rs:16`, `:32`

## Connected to

- **owned-by:** [modules](../modules/_index.md), one per feature crate
- **joins:** [Candidate](candidate.md), [Classifier](classifier.md)

## If you change this

- **Hits:** every module crate and `ScanPage` in `crates/app`.
- **Hits (display only):** the grouped views in `crates/app/src/scan_page/views/` read what modules emit: `category` (junk, app, browser and developer groups; `developer.rs` maps it to an ecosystem), `context` (Chrome profile, bundle ID in App Leftovers, set label in Duplicate Finder, cache kind in App Caches) and the in-use wording of `reason` (whole phrases, matched in `crates/app/src/widgets.rs`, `in_use`). Rewording any of these changes the grouping or the badge, never what can be removed. The exception: Duplicate Finder's cleanup check uses the set label in `context` and the Protected kept copy to decide which sets may be cleaned; without them it drops the set.
- **Hits (selection):** `ScanPage` reads the plan's selection through `scoped_selection` (`crates/app/src/scan_page/app_scope.rs`) in `open_confirm` and `exclude_from_confirm`, so the App Caches per-app scope can hide files without them reaching a plan. A module need not know about it.
- **Does not hit:** `safety` crate; [Cleaner](../safety/cleaner.md).

## See

- Source: `crates/core/src/module.rs`
- How to add one: [docs/CLAUDE.md](../../../docs/CLAUDE.md)
