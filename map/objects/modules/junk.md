---
type: object
cluster: modules
universe: live
status: verified
verified: 2026-12-18 @ c63043a
entity: crates/junk/src
description: Three CleanupModules (Junk Cleaner, App Caches, Developer Cleaner) that find rebuildable caches, logs and temp files, plus the running-app snapshot that raises a cache to Review.
---

# junk

Three cleanup modules in one crate: Junk Cleaner (`JunkModule`, caches by type, logs, crash reports, temp files, installers), App Caches (`AppCachesModule`, the same caches grouped per app) and Developer Cleaner (`DeveloperModule`, package-manager and build caches). All three implement [CleanupModule](../scanning/cleanup-module.md). `RunningApps` tells them which apps are running.

## Why this shape

The three split one disk area, so they must not list the same files twice. Junk skips what Developer owns (`dev_owned_cache_names`) and what Browser owns (`other_module_caches`: Chrome's folder plus, on macOS, the whole `Microsoft Edge`, `BraveSoftware`, `Vivaldi`, `Arc` and `Chromium` cache folders), so each cache has one home. App Caches deliberately overlaps Junk's `~/Library/Caches` view (its note says cleaning in either place is the same), so Smart Scan leaves it out of the headline total (`crates/app/src/smart_scan.rs:69`).

Safe is reserved for names that identify an owner (reverse-DNS folders, updater caches) and for tool caches that the tool rebuilds. Whatever the class, database, VM-disk, Git and key/credential files are Protected by the base classifier ([content guard](../safety/content-guard.md), rule 6), so a `.db` or `.sqlite` file in a cache folder is never offered. Anything else is Review with the reason shown in the UI (`crates/junk/src/junk.rs:290`). Logs and crash reports get a 7-day Review window, temp files 3 days (`junk.rs:273`, `:331`). A cache whose app looks like it is running is raised to Review, never lowered (rule 4): the classifiers return Safe as a neutral value and the scanner keeps the stricter of that and the target's class (`junk.rs:357`, `crates/core/src/scanner.rs:363`). Matching errs toward "running" on purpose (`running_apps.rs:102`).

Developer Cleaner follows the partial-deletion rule (rule 5): a location is listed only if any subset of its files can be removed and the tool re-downloads or rebuilds the rest. That is why `~/.cargo/registry/src`, `~/.cargo/git`, `~/go/pkg/mod`, the pnpm store, nvm and rustup installs and Xcode Archives are absent (`developer.rs:9`). A test bans those paths on every OS (`developer.rs:394`). App Caches applies the same rule to Chromium folders (`app_caches.rs:410`), and only when the app data folder carries Chromium's marker file.

## Shape

- Exports: `JunkModule`, `AppCachesModule`, `DeveloperModule`, `RunningApps`: `crates/junk/src/lib.rs:8`. Junk's category names are public constants, `junk.rs:25`.
- **Junk** (`junk.rs`): `prepare_scan_with` `:169` builds targets per OS. macOS: `~/Library/Caches` entries (Apple-owned skipped, `:74`), logs and crash reports (`log_targets` `:261`, skips RustClean's own logs). Linux: `~/.cache`. Windows: crash dumps, the DirectX cache and INetCache only, because `%LOCALAPPDATA%` mixes caches with data (`windows_targets` `:240`). Temp folder entries are Review (`temp_targets` `:318`); on Linux the shared `/tmp` is never scanned (`user_temp_dir` `:103`). Installers in `~/Downloads`, top level only, Review (`:185`). Class rules per cache folder: `app_cache_target` `:290`. The running-app classifier is `JunkClassifier` `:338`.
- **Developer** (`developer.rs`): one table of locations with a path per OS (`None` where it does not apply) and a class, `LOCATIONS` `:122`; `review(...)` `:114` marks the ones that need a reason (Gradle, Maven, uv, Playwright, Prisma, Xcode device support). `targets_for` `:320`. No domain classifier (`:375`). `active_warning` names running build tools such as cargo, npm and xcodebuild: `:378`, list at `:62`.
- **App Caches** (`app_caches.rs`): sources per OS in `sources_for` `:97`; user caches `:356`, sandboxed containers (macOS only) `:395`, Electron/Chromium caches under app data `:415` (only `CHROMIUM_CACHE_DIRS` `:44`, never cookies, IndexedDB or storage). `AppIndex` names the owner from installed apps `:145`. `post_process` only reorders groups by size: `order_apps_by_size` `:460`. No `active_warning`: `:559`.
- **App scope** (`app_scope.rs`): `AppCachesModule::roots_for(&AppKey) -> AppMatch { exact, by_name }` for the per-app "Clear cache" entry. Built on `targets_with_owners` so it agrees with the scan and the warning. Exact means the folder's own name is the bundle id (updater suffixes and `<id>.helper` allowed); name-derived roots are by-name and never pre-ticked. Read-only; `examples/app_roots.rs` prints it for one app.
- **RunningApps** (`running_apps.rs`): `snapshot` reads process names and the `Info.plist` of any `.app` a process lives in `:18`; `process_names` is the cheap variant `:42`; `owner_running` matches bundle ID, updater-suffixed names and vendor prefixes `:106`.
- Reverse-DNS test in this crate: `junk.rs:92` (two parts, its own TLD list at `:70`).

Citations are relative to `crates/junk/src/` unless they start with `crates/`.

## Connected to

- **owns:** the three modules, the exclusion lists, `RunningApps`
- **owned-by:** `crates/app` (Junk, App Caches and Developer pages, Storage page, Smart Scan)
- **joins:** `core::CleanupModule`, `ScanSpec`, `Classifier`; `safety::platform`; [apps](apps.md) (`installed_apps`, `crates/junk/src/app_caches.rs:157`); [browser](browser.md) (excluded, `junk.rs:59`)
- **looks-like-but-is-not:** [apps](apps.md) has its own reverse-DNS test (`crates/apps/src/leftovers.rs:64`: three parts and a different TLD list). They are not shared and can drift.

## If you change this

- **Hits:**
  - Page views that read the categories you emit: Junk (`crates/app/src/scan_page/views/junk.rs:7`), App Caches (`views/app_caches.rs`), Developer (`views/developer.rs:65`, which maps every category to an ecosystem; a test fails when one is missing).
  - The wording of the running-app reason: the app matches whole phrases to show the in-use badge (`crates/app/src/widgets.rs:484`).
  - Page construction and the Storage page, which reads these modules' targets (`crates/app/src/app.rs:112`, `crates/app/src/storage_page.rs:486`).
  - Smart Scan counts Junk and Developer; App Caches is left out (`crates/app/src/smart_scan.rs:69`).
  - The `junk_dry_run` example (Junk and Developer only) and the `class_report` example (reclaimable bytes by class and content-guard hits for App Caches, Junk and Developer), the README module rows and "Junk rules" / "Developer rules" (README lines 20, 23, 248).
- A new Developer location needs a row in `LOCATIONS`, a class, an entry in `views/developer.rs`, and a check that any subset can go. Run `junk_dry_run` on a real machine first.
- Adding a name to `dev_owned_cache_names` hides it from Junk and App Caches, so it must also have a Developer row; otherwise no module scans it.
- The Storage explorer's "Clear cache…" reuses `roots_for` through `open_app_caches`; it does not call junk itself.
- Changing how App Caches names an owner or builds `targets_with_owners` changes `roots_for`, so the "Clear cache" scope changes too. Run `app_roots` for an installed app after such a change.
- Excluding a cache from Junk needs the same change in App Caches (`app_caches.rs:359`) or the two views disagree.
- **Does not hit:** the Cleaner and its re-validation; Chrome's own rules ([browser](browser.md)); [security](security.md).

## Surfaces

| Surface | Role |
|---|---|
| `crates/app/src/app.rs:112` | builds the `junk`, `appcache` and `developer` `ScanPage`s |
| `crates/app/src/scan_page/views/junk.rs`, `views/app_caches.rs`, `views/developer.rs` | group and describe what the modules emit |
| `crates/app/src/scan_page/app_scope.rs`, `app.rs` (`open_app_caches`) | scope App Caches to one app (hide and pre-tick only), reading `roots_for` |
| `crates/app/src/storage_page.rs:486` | reads their targets for the Storage cache total |
| `crates/app/src/smart_scan.rs` | runs Junk and Developer into the estimate; shows App Caches without counting it |
| `crates/junk/examples/junk_dry_run.rs` | read-only: scans Junk and Developer, dry-runs Safe items. No example covers App Caches |

## See

- Source: `crates/junk/src`
- [SYSTEM_DESIGN](../../../docs/SYSTEM_DESIGN.md)
