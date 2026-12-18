---
type: object
cluster: safety
universe: live
status: verified
verified: 2026-12-09 @ 9565a84 (working tree)
entity: crates/safety/src/protected_paths.rs
---

# ProtectionRules

The set of locations that are never removed: system folders, per-user protected folders, RustClean's own data and log directories.

## Why this shape

Rule 6: protected stays protected. A path is protected if it is the filesystem root, the home folder or an ancestor of it, inside a protected location, or an ancestor of one (removing an ancestor removes the protected child).

## Shape

- `for_home(home)` combines `platform::system_protected()`, `platform::user_protected()` joined to home, `app_data_dir` and `app_log_dir`.
- `with_extra` can only add. `protection_reason(path)` returns the reason string shown in the UI.
- OS-specific lists live only in `crates/safety/src/platform.rs`.

Citations: `crates/safety/src/protected_paths.rs:10`, `:48`, `:66`

## Connected to

- **owned-by:** [PathValidator](path-validator.md), [BaseClassifier](../scanning/classifier.md)
- **looks-like-but-is-not:** [content guard](content-guard.md) (and the `storage::DataFileClassifier` / `apps::SensitiveClassifier` wrappers), which mark Protected files by type and name, not by location

## If you change this

- **Hits:** both validators and classifiers; every module's scan results (more Protected); platform lists; which security findings can be quarantined (button state in `crates/app/src/local_scan_page.rs`).
- **Does not hit:** [ApprovedPlan](approved-plan.md) code. Shrinking the lists needs maintainer sign-off.

## See

- Source: `crates/safety/src/protected_paths.rs`, `crates/safety/src/platform.rs`
