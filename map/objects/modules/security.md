---
type: object
cluster: modules
universe: live
status: verified
verified: 2026-12-10 @ 9565a84 (working tree)
entity: crates/security/src
description: Read-only persistence, process and file audits (rule engine), correlation into incidents, baseline and ignore list, protection status.
---

# security

Read-only checks: startup items, running processes, an on-demand file check and system protection status. It is not a `CleanupModule`: it reports signals and removes nothing. The only files it writes are its own records, see [security-state](../safety/security-state.md).

## Why this shape

Signals are defined once, as compiled-in rules with stable IDs, so every check rates the same thing the same way. Collectors do all the I/O and hand plain facts to pure rule functions, which keeps rules testable without a real machine. There is no rule file format.

Priority is raised by grouping, not by a score: only independent kinds of clue about one program add up. Code signatures are not checked, because `codesign --verify` makes macOS send revocation requests to Apple (see [SYSTEM_DESIGN](../../../docs/SYSTEM_DESIGN.md), "Code signatures").

## Shape

- Types: `RuleMeta`, `Severity` (Info < Review < LookFirst; no single rule uses LookFirst, only an incident does), `Subject`, `Detection`: `crates/security/src/model.rs:8`, `:19`, `:41`, `:76`. `content_hash` is set for file findings and for startup items whose definition and program could both be hashed (`persistence.rs:223`); never for processes.
- Engine: `startup`, `baseline`, `process`, `file`: `crates/security/src/engine.rs:8`, `:17`, `:25`, `:35`
- Rules: `PER-001..007` `rules/persistence.rs:146`; `PER-010` new and `PER-011` changed since the baseline, a separate table that only adds detections, `rules/persistence.rs:110`; `PROC-001..004` `rules/process.rs:57`; `FILE-001..003` `rules/file.rs:47`; all of them `rules/mod.rs:13`
- Shared unusual-location list: `rules/mod.rs:33`
- Collectors: startup `persistence.rs:208` (with hashes `:223`), processes `process_audit.rs:205`, files `local_scan.rs:90`
- Untrusted definitions are read only through `read_definition` (`persistence.rs:652`); files are opened with `open_no_follow` (`local_scan.rs:196`), programs are hashed by `hash_file` (`baseline.rs:32`)
- Protection status is separate and not rule-based: `antivirus.rs:70`
- The file check reports one signal per file, the first matching rule in table order.
- Incidents: `correlate.rs:226` joins detections by startup item, process, program path or contents (never through an interpreter, `:128`); the escalation table is the module doc; each rule's kind of clue is `category`, `:74`; linked startup programs are resolved on the worker thread, `:115`

Citations are relative to `crates/security/src/` unless they start with `crates/`.

## Connected to

- **owns:** the rules, the engine, the collectors and [the saved security records](../safety/security-state.md)
- **owned-by:** `crates/app` (Security page, Smart Scan, dashboard)
- **joins:** `core::Progress`; `safety::platform` and `FileFingerprint`
- **looks-like-but-is-not:** `apps::SensitiveClassifier` and `core` classifiers decide what may be removed; these rules only inform

## If you change this

- **Hits:** the UI adapters `Finding`, `ProcessFinding`, `Signal` (`persistence.rs:80`, `process_audit.rs:19`, `local_scan.rs:22`) and their text; the Security page's counting, grouping and badge (incidents counted once: `crates/app/src/security/overview.rs:48`, grouping by rule `:101`, `crates/app/src/security/mod.rs:165`, `:181`) and its details and incident dialogs (`crates/app/src/security/detail.rs:428`); the `security_report` example.
- A new rule needs: a new ID (never reuse one), a table entry, an adapter variant, a positive and a benign test, the ID list in `engine.rs` tests, and a decision on its kind of clue in `correlate::category` (a test lists the context-only rules).
- Renaming a rule ID would orphan ignore entries and timeline lines that carry it.
- A new `EvidenceKind` needs a label in `crates/app/src/security/detail.rs`.
- **Does not hit:** cleanup. A finding reaches Quarantine only when the user asks, through the app's own checks (`crates/app/src/local_scan_page.rs:398`) and `core::Cleaner`. The details dialog offers it for file findings only (`crates/app/src/security/detail.rs:39`). Ignoring a finding does not change this.

## Surfaces

| Surface | Role |
|---|---|
| `crates/app/src/security/mod.rs` | the Security page: runs the startup and process checks, holds results, badge |
| `crates/app/src/security/overview.rs` | counts, shows incidents, groups the other detections by rule |
| `crates/app/src/security/inventory.rs` | lists startup items and processes, runs the activity watch |
| `crates/app/src/security/detail.rs` | shows one detection: evidence, explanation, harmless causes, rule ID; Ignore and Mark as reviewed. Also the incident dialog, which lists its signals and links to each |
| `crates/app/src/security/state.rs` | every read and write of the saved records |
| `crates/app/src/security/history.rs` | History tab: baseline reset, ignored list, timeline |
| `crates/app/src/local_scan_page.rs` | File scan tab: reads file findings; may ask to quarantine one |
| `crates/app/src/antivirus_page.rs` | System protection tab: reads protection status |
| `examples/security_report.rs` | prints detections by rule ID and the incidents; reads the baseline and ignore list, writes nothing |

## See

- Source: `crates/security/src`
- [SYSTEM_DESIGN](../../../docs/SYSTEM_DESIGN.md), "Detection engine"
