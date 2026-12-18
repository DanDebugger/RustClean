---
type: object
cluster: scanning
universe: live
status: verified
verified: 2026-12-09 @ 9565a84 (working tree)
entity: crates/core/src/classifier.rs
---

# Classifier and BaseClassifier

`Classifier` is the trait for domain classifiers (Chrome profile data, databases, credentials); `BaseClassifier` applies the rules every scan gets.

## Why this shape

Every scan gets the base rules first so a domain classifier cannot make a protected location look safe: Protected by `ProtectionRules`, Protected by the [content guard](../safety/content-guard.md) (databases, VM disks, Git, keys and credentials; rule 6 for every module, no opt-out), symlink → Unknown, outside the target root → Unknown, else the target's default class. Domain classifiers may only raise the class.

## Shape

- `trait Classifier { classify(path, is_symlink, target) }` (`classifier.rs:68`); `BaseClassifier` (`:73`, impl `:84`).

Citations: `crates/core/src/classifier.rs:68`, `:73`, `:84`

## Connected to

- **joins:** [ProtectionRules](../safety/protection-rules.md), [content guard](../safety/content-guard.md), [SafetyClass](../safety/safety-class.md)
- **looks-like-but-is-not:** [PathValidator](../safety/path-validator.md), which re-checks at action time

## If you change this

- **Hits:** all scan results; `browser` and the `storage::DataFileClassifier` / `apps::SensitiveClassifier` wrappers (now redundant in module wiring, still used by the security file scan); the security file scan's quarantine (`crates/app/src/local_scan_page.rs` combines the last two in `QuarantineClassifier`, for both the move and the button state).
- **Does not hit:** the cleaner.

## See

- Source: `crates/core/src/classifier.rs`
