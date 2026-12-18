---
type: object
cluster: modules
universe: live
status: verified
verified: 2026-12-18 @ c63043a
entity: crates/storage/src
description: Read-only storage overview and folder sizes, the Large Files module, personal-folder roots, and DataFileClassifier (database, VM and Git files are Protected).
---

# storage

Three parts in one crate: a read-only disk overview, a read-only folder explorer, and the Large Files `CleanupModule`. It also owns two helpers other crates depend on, `personal_roots` and `DataFileClassifier`. See [CleanupModule](../scanning/cleanup-module.md) for the shared contract.

## Why this shape

Large files are mostly the user's own files, so every Large Files result is Review. The one thing that must never be offered, wherever it sits, is the inside of a database, a VM disk or a Git store: removing a file from the middle of one corrupts it. The patterns now live in [content guard](../safety/content-guard.md) and apply to every module by construction (rule 6); `DataFileClassifier` is a thin wrapper kept for the module wiring and the security file scan.

The overview and explorer only measure. They are not `CleanupModule`s and never reach the cleaner (rule 7). They count each file once (device and inode), never follow symlinks, stay on the home file system, and skip `.photoslibrary` packages. A place they cannot read is shown as unknown, never as empty: an unreadable Trash is `unknown`, not zero.

## Shape

- `lib.rs` re-exports `folder_sizes`, `FolderSize`, `LargeFilesModule`, `DataFileClassifier`, `data_file_reason`, `file_kind`, `personal_roots`: `crates/storage/src/lib.rs:7`. `overview` is used by path.
- **Overview** (`overview.rs`): `Kind` (ten categories, `:13`), `Bucket` (`:90`), `StorageOverview` with a `cancelled` flag (`:99`), `category` (location rules come before extension rules, `:131`), `analyze_with_targets` (`:190`). Skips: symlink roots (`:298`), another device (`:305`), photos libraries (`:317`), a file already seen (`:327`). Each bucket keeps its 20 largest files (`:347`). `with_disk_used` sets "System & other" from real disk use (`:118`).
- **Explorer** (`analyzer.rs`): `folder_sizes` sizes the direct children of a folder, largest first, skips symlinks (`:33`) and does not cross file systems (`:57`).
- **Large Files** (`large_files.rs`): `DEFAULT_THRESHOLD` 500 MiB (`:17`), `LargeFilesModule` (`:157`), targets are Review with the reason "your file" (`:181`), `categorise_by_kind` regroups by file type (`:150`).
- `personal_roots` (`:25`): top-level home folders that are not hidden, not `Library`, `AppData`, `Applications` or `snap`, not protected by `ProtectionRules`, and on the home device.
- `DataFileClassifier` wraps `data_file_reason`, which is re-exported from `safety::content_guard` (database extensions, VM disk extensions, path parts such as `.git`, `journal`, `pg_wal`, `base`, `data/db`). A match is Protected with a reason; anything else is Safe, so the target's own class (Review) stands. Pattern tests live in `content_guard.rs`; a wrapper test stays in `large_files.rs`.

## Connected to

- **owns:** the overview, the explorer, Large Files, `personal_roots`, `DataFileClassifier`, `file_kind`
- **owned-by:** `crates/app` (Storage page, Large Files page, Smart Scan)
- **joins:** `core::Progress`, `Scanner`, `Classifier`; `safety::platform` and `ProtectionRules`; [Classifier](../scanning/classifier.md); [protection-rules](../safety/protection-rules.md)
- **looks-like-but-is-not:** `apps::SensitiveClassifier`, which protects key and credential paths. Both are combined only in the quarantine check of the security file scan (`crates/app/src/local_scan_page.rs:358`).

## If you change this

- **Hits:** whoever calls `DataFileClassifier` or `personal_roots`: Large Files, [duplicates](duplicates.md) (both, `crates/duplicates/src/finder.rs:184`, `:240`), and the file-scan quarantine check (`crates/app/src/local_scan_page.rs:362`). Widening the patterns is safe; narrowing them exposes files in every module, so treat that as a rule 6 change.
- `Kind` or `category`: the Storage page (`crates/app/src/storage_page.rs`: cards, the "Review large files" links at `:455`) and the Photos and Music scope filters (`crates/app/src/scan_page/filters.rs:32`).
- `file_kind` / `categorise_by_kind`: the Large Files view (`crates/app/src/scan_page/views/large_files.rs:20`), the snapshot fixtures, and the file-kind filter.
- Changing a root list or `personal_roots`: run the `storage_overview` example and `find_dupes` on a real machine (the OrbStack and symlink lessons in docs/CLAUDE.md).
- README: module table (Large Files, Storage) and the Platform rows.
- **Does not hit:** `core::Cleaner`. The overview and explorer never produce candidates.

## Not connected yet

The per-app "Clear cache…" entry on the folder explorer (macOS) emits a navigation intent only, like `selected_scope`: `StoragePage` sets `cache_request` (a bundle ID) and `app.rs` runs `open_app_caches`. Rows qualify through `cache_owner` in `crates/app/src/storage_page.rs` (direct real child of `user_cache_dir`, name equals exactly one installed app's bundle ID). It never scans or removes from Storage. Changing `installed_apps` or the cache layout changes which rows get a button.

## Surfaces

| Surface | Role |
|---|---|
| `crates/app/src/storage_page.rs:11`, `:92`, `:505` | runs the overview and folder sizes on worker threads; read-only |
| `crates/app/src/app.rs:118` | builds the Large Files page with `LargeFilesModule::new` |
| `crates/app/src/scan_page/filters.rs`, `views/large_files.rs` | read `overview::category` and `file_kind` for filters and grouping |
| `crates/app/src/smart_scan.rs:160` | includes Large Files in Smart Scan |
| `crates/app/src/local_scan_page.rs:16` | uses `DataFileClassifier` in its quarantine check |
| `crates/duplicates/src/finder.rs` | uses `personal_roots` and `DataFileClassifier` |
| `crates/storage/examples/storage_overview.rs` | read-only overview run on this machine (no example for Large Files) |

## See

- Source: `crates/storage/src`
- [SYSTEM_DESIGN](../../../docs/SYSTEM_DESIGN.md); safety rules in [docs/CLAUDE.md](../../../docs/CLAUDE.md)
