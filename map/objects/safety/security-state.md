---
type: object
cluster: safety
universe: live
status: verified
verified: 2026-12-10 @ 9565a84 (working tree)
entity: crates/security/src/store.rs
---

# Security state (baseline, ignore list, timeline)

RustClean's own records for the Security page: `baseline.json`, `allowlist.json` ("Ignore" in the UI) and `timeline.jsonl`, in `app_data_dir/security/`.

## Why this shape

Any program running as the user can edit these files, so they are untrusted input and can only ever make the page quieter in ways the user chose, or not be used at all. A file that cannot be understood is left in place until the user asks for a new one. The baseline moves only on a user action, so a change is not absorbed by the next scan. Unknown contents are never "unchanged" and can never be ignored.

## Shape

- `Store::new(data_dir)` takes the folder as a parameter so tests never use the real profile (`crates/security/src/store.rs:483`).
- Reads are size-capped and never follow a link (`store.rs:532`); writes rename a finished temporary file over the target (`:609`); saving refuses to replace a damaged file (`:639`); `set_aside` renames it to `<name>.corrupt-<unixtime>` (`:763`).
- Ignore key: rule ID, path, content hash (`store.rs:156`).
- Timeline: time, event, rule ID, path, hash. No arguments or file contents. A new signal is added once; 1000 entries, 30 days (`store.rs:259`, `:684`).
- Baseline: per definition path, the definition hash and program hash, each possibly unknown (`crates/security/src/baseline.rs:133`); comparison `:191`; applying it only adds `PER-010`/`PER-011` (`:234`).
- The first completed check records the baseline (`crates/app/src/security/state.rs:107`). All writes happen there, on the UI thread.

## Connected to

- **owns:** the three file formats (schema version 1)
- **owned-by:** [security](../modules/security.md)
- **joins:** `safety::platform::create_private_dir` and `create_private_new`; [ProtectionRules](protection-rules.md) protects the whole data folder from cleanup
- **looks-like-but-is-not:** [SafetyClass](safety-class.md) and `ProtectionRules`: ignoring a signal changes neither. The [OperationLog](operation-log.md) records removals; the timeline does not.

## If you change this

- **Hits:** the schema version and parsing of existing files; the headline count and badge (`crates/app/src/security/mod.rs:181`); the History tab; the details dialog; `examples/security_report.rs` (must stay read-only).
- Changing how a hash is computed revives every ignored signal and marks every startup item as changed.
- **Does not hit:** cleanup, quarantine eligibility, restore or purge.

## Surfaces

| Surface | Role |
|---|---|
| `crates/app/src/security/state.rs` | reads and writes |
| `crates/app/src/security/history.rs`, `detail.rs`, `inventory.rs`, `overview.rs` | show; ask `state.rs` to change |
| `examples/security_report.rs` | reads the baseline only |

## See

- Source: `crates/security/src/store.rs`, `crates/security/src/baseline.rs`
