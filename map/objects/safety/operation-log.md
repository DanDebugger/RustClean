---
type: object
cluster: safety
universe: live
status: verified
verified: 2026-12-09 @ 9565a84 (working tree)
entity: crates/core/src/oplog.rs
---

# OperationLog (and its reader)

The append-only JSON-lines record of every cleanup action, `operations.jsonl`, plus the read-only reader behind the Cleanup history page.

## Why this shape

The writer must never get in the way of a cleanup, so `record` swallows serialisation errors and logs write failures. The reader therefore cannot trust the file: lines can be missing, half-written, or edited. It only reads, and turns bad lines into a count.

## Shape

- Writer: `OperationLog::open` creates the file privately (`crates/core/src/oplog.rs:30`); `record` writes one line per file or Docker item: `ts_unix, session, dry_run, method, path, outcome, detail, new_location, size` (`:47`). `method` is `format!("{method:?}")` of `RemovalMethod`, or `"DockerApi"` with a `docker://<engine>/<kind>/<id>` pseudo-path (`crates/containers/src/lib.rs:278`).
- `record_quit_app` writes a different shape: `ts_unix, kind:"quit_app", app, pid, outcome`, with no session, method or path (`oplog.rs:83`). Its `outcome` is the Debug text of `QuitOutcome`, not the `removed/skipped/...` vocabulary.
- Outcomes written by the file cleaner: `removed`, `would_remove`, `skipped`, `failed`, `not_attempted` (`crates/core/src/cleaner.rs:153`).
- Reader: `read_history(log, max_bytes)` (`crates/core/src/oplog_reader.rs:183`) opens with `File::open` (never `OperationLog::open`, which creates the file), reads the last `max_bytes`, drops a partial first line, counts unusable lines, ignores an unfinished last line, returns newest first.
- `quarantine_session_dir` (`oplog_reader.rs:300`) maps a recorded `new_location` to its session folder, lexically, rejecting relative paths and `..`.
- Location: `safety::platform::app_log_dir(home)/operations.jsonl` (`crates/safety/src/platform.rs:106`); that folder is itself protected from cleanup (`protected_paths.rs:25`).

Citations: `crates/core/src/oplog.rs:11`, `:47`, `:83`; `crates/core/src/oplog_reader.rs:183`, `:238`, `:300`

## Connected to

- **owns:** the log file format
- **owned-by:** [Cleaner](cleaner.md) and Docker cleanup write; app quit writes
- **joins:** [Remover](remover.md) (`new_location` is where `QuarantineRemover` put the file)
- **looks-like-but-is-not:** the quarantine `manifest.jsonl`, which is what restore uses; the log is a record, never an input to a removal

## If you change this

- **Hits:** the reader's field handling (`parse_line`), the Cleanup history page (`crates/app/src/history_page.rs`), the file names on the Quarantine page (`crates/app/src/quarantine_page.rs:52`), the Dashboard's recent activity (`crates/app/src/activity.rs`), `examples/history_dump.rs`, and `README.md` / `docs/SYSTEM_DESIGN.md` if the format is described.
- **Does not hit:** what is removed or how; restore and purge (they use the manifest).

## Surfaces

| Surface | Role |
|---|---|
| `Cleaner::execute`, `containers` Docker cleanup, app quit | write |
| Cleanup history page, Quarantine page (file names), Dashboard recent activity, `history_dump` example | read |

## See

- Source: `crates/core/src/oplog.rs`, `crates/core/src/oplog_reader.rs`
