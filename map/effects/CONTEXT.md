# Effects: if you change X, open these cards

A catalog. It copies no waterfalls; the card's **If you change this** section is the truth.

| You are changing | Open |
|---|---|
| what may be removed, or how it is moved | [Cleaner](../objects/safety/cleaner.md), [PathValidator](../objects/safety/path-validator.md), [Remover](../objects/safety/remover.md) |
| the confirmation step or Review acknowledgement | [ApprovedPlan](../objects/safety/approved-plan.md) |
| protected locations | [ProtectionRules](../objects/safety/protection-rules.md) |
| a class, a classifier, or the Review age rule | [SafetyClass](../objects/safety/safety-class.md), [Classifier](../objects/scanning/classifier.md), [Candidate](../objects/scanning/candidate.md) |
| the module interface | [CleanupModule](../objects/scanning/cleanup-module.md), then [modules](../objects/modules/_index.md) |
| the log format (`operations.jsonl`) | [OperationLog](../objects/safety/operation-log.md) |
| the whole scan → clean flow | [cleanup-lifecycle](../processes/cleanup-lifecycle.md) |
| a security detection rule, severity or rule ID | [security](../objects/modules/security.md) |
| the security baseline, ignore list or timeline (files, hashing, what "Ignore" covers) | [Security state](../objects/safety/security-state.md) |

## What points in from outside the tree

Unknown. Nothing in the repo shows external consumers (CI, scheduled jobs, other agent configs). To be confirmed by the owner, then recorded on the card each lands on.
