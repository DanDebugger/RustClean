---
type: object
cluster: safety
universe: live
status: verified
verified: 2026-12-09 @ 9565a84 (working tree)
entity: crates/core/src/classifier.rs
---

# SafetyClass and Classification

The four-level label on every candidate: Safe < Review < Unknown < Protected.

## Why this shape

Rule 4: classifications only get stricter. Variants are declared in increasing order and derive `Ord`, so combining two verdicts is `max` (`Classification::most_restrictive`). Only Safe and Review are selectable.

## Shape

- `SafetyClass` (`classifier.rs:15`), `is_selectable` (`:37`), `Classification` (`:43`), `most_restrictive`.
- Reordering the variants silently changes which verdict wins.

Citations: `crates/core/src/classifier.rs:15`, `:37`, `:43`

## Connected to

- **owned-by:** [Candidate](../scanning/candidate.md), [BaseClassifier](../scanning/classifier.md)
- **joins:** [ApprovedPlan](approved-plan.md) (selectable filter, Review acknowledgement)

## If you change this

- **Hits:** every classifier, `post_process`, scan page filters and pills, plan building.
- **Does not hit:** [PathValidator](path-validator.md); it does not read classes.

## See

- Source: `crates/core/src/classifier.rs`
