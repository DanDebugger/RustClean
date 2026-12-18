---
type: object
cluster: modules
universe: live
status: verified
verified: 2026-12-18 @ c63043a
entity: crates/duplicates/src
description: Duplicate Finder: groups identical files by size, partial then full BLAKE3, keeps one Protected copy per set.
---

# duplicates

The Duplicate Finder: a `CleanupModule` that finds files with identical contents in your personal folders and offers every copy but one. See [CleanupModule](../scanning/cleanup-module.md) for the shared contract.

## Why this shape

Reading every file in full is slow, so the comparison narrows in stages: same size, then the same first 64 KB, then a full hash. Only files that survive a stage are read further.

Removing a duplicate is only safe if one copy stays. So the finder marks the oldest copy of each set Protected (a "kept copy") and every other copy Review. Nothing is pre-selected (rules 3 and 4). The finder cannot see the disk at cleanup time, so the app checks the kept copy again before it acts (see "If you change this").

The same file must never count as its own duplicate. Files with the same device and inode are collapsed first, so a hard link, or a file reached twice, is not a set (rule 7).

## Shape

- Constants: `DEFAULT_MIN_SIZE` 1 MiB, `PARTIAL` 64 KiB, `SKIP_DIRS`: `crates/duplicates/src/finder.rs:23`, `:24`, `:25`
- Staging: `find_duplicates` `:60`; only `Review` and `Safe` candidates enter, so anything the classifier made Protected is never compared (`:65`); same device and inode is skipped (`:68`); partial hash `:98`, full hash `:102`
- A file that cannot be read during hashing is left out of its group without an error (`:89`)
- Kept copy: oldest modified time, then shortest path, then path order (`:106`); sets are sorted by wasted space (`:121`)
- `mark_duplicates` is the `post_process` step (`:134`): it replaces the candidates with copies only, sets `category` and the `Set N · copies · size` label in `context` (`:150`), kept copy Protected (`:161`), the rest Review (`:164`)
- A cancelled walk or comparison returns no candidates, because a partial result could list a set without its kept copy (`:140`)
- Module: `DuplicatesModule` `:176`; roots come from `storage::personal_roots` (`:184`), so protected and other-device folders are never searched; `prepare_scan` uses `storage::DataFileClassifier` (`:240`) and sets `post_process` (`:242`)

## Connected to

- **owns:** the staging, the kept-copy choice and the set label
- **owned-by:** `crates/app` (Duplicate Finder page, Smart Scan)
- **joins:** [storage](storage.md) (`personal_roots`, `DataFileClassifier`); `core::Scanner` and `Progress`; [Candidate](../scanning/candidate.md)
- **looks-like-but-is-not:** [Large Files](storage.md), which shares the same roots and classifier but lists single files over a size

## If you change this

- **Hits:** the set label in `context`, which two readers parse. The cleanup check `drop_sets_without_kept_copy` (`crates/app/src/scan_page/confirm.rs:316`) pairs each copy with its kept copy by label and drops the whole set if it cannot. The set view reads the count and size from it (`crates/app/src/scan_page/views/duplicates.rs:32`) and sorts set numbers numerically (`crates/app/src/scan_page/views/grouping.rs:159`). Changing the label or which copy is Protected breaks both.
- Moving the kept copy to another position changes the grouping order that puts it first (`grouping.rs:139`).
- A new stage or a changed threshold: the README module table says "≥ 1 MB (size → partial → full BLAKE3)" and the Duplicate rules in the README safety model; the `find_dupes` example; the tests at `finder.rs:259` (oldest kept, hard link collapsed) and the two cancel tests (`:330`, `:342`).
- Changing `personal_roots` or `DataFileClassifier` changes what is compared; they live in [storage](storage.md).
- **Does not hit:** `core::Cleaner` and the safety crate. The module only describes; removal goes through the normal plan and [Cleaner](../safety/cleaner.md).

## Surfaces

| Surface | Role |
|---|---|
| `crates/app/src/app.rs:119` | builds the page with `DuplicatesModule::new` |
| `crates/app/src/scan_page/mod.rs` | runs the scan and applies `post_process` on the worker thread |
| `crates/app/src/scan_page/confirm.rs` | re-checks the kept copy before a cleanup or simulation |
| `crates/app/src/scan_page/views/duplicates.rs`, `grouping.rs` | group copies by set; read-only |
| `crates/app/src/smart_scan.rs:165` | includes Duplicates in Smart Scan |
| `crates/app/src/scan_page/views/tests.rs:616` | uses `mark_duplicates` directly in a view test |
| `crates/duplicates/examples/find_dupes.rs` | read-only dry run on this machine |

## See

- Source: `crates/duplicates/src/finder.rs`
- [SYSTEM_DESIGN](../../../docs/SYSTEM_DESIGN.md); safety rules in [docs/CLAUDE.md](../../../docs/CLAUDE.md)
