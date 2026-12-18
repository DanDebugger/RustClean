---
type: object
cluster: safety
universe: live
status: verified
verified: 2026-12-09 @ 9565a84 (working tree)
entity: crates/safety/src/validator.rs
---

# PathValidator

Per-file re-check run immediately before a removal (`validate_for_removal`).

## Why this shape

Between scan and cleanup the disk can change: a file is edited, replaced by a symlink, or locked. Re-checking at action time is rule 3, and a failure means skip, never force.

## Shape

`validate_for_removal` (`validator.rs:121`) runs in order: lexical check (absolute, no `.`/`..`, not protected, [content guard](content-guard.md) match) → not found → symlink → not a regular file → real (canonicalised) path not protected and no content-guard match (a symlinked parent into `.git` or a database folder is refused) → inside an approved root → fingerprint unchanged → not locked → parent writable. `new` drops approved roots that are themselves protected, so a caller cannot widen scope onto a protected location.

Citations: `crates/safety/src/validator.rs:67`, `:100`, `:121`

## Connected to

- **owned-by:** [Cleaner](cleaner.md)
- **joins:** [ProtectionRules](protection-rules.md), [content guard](content-guard.md), `FileFingerprint` (`validator.rs:21`), `platform::{canonicalize, is_locked, can_remove_from}`
- **looks-like-but-is-not:** [BaseClassifier](../scanning/classifier.md), which runs at scan time and can only advise

## If you change this

- **Hits:** [Cleaner](cleaner.md) outcomes (`Skipped`); `crates/safety/src/platform.rs` call sites; validator tests (symlink swap, changed-after-scan, outside root).
- **Does not hit:** scan-time classification; the UI except for skip-reason text.

## Surfaces

| Surface | Role |
|---|---|
| `core::Cleaner` | calls per file |

## See

- Source: `crates/safety/src/validator.rs`
- Rules: [docs/CLAUDE.md](../../../docs/CLAUDE.md) safety rule 3
