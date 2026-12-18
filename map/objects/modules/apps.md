---
type: object
cluster: modules
universe: live
status: verified
verified: 2026-12-18 @ c63043a
entity: crates/apps/src
description: Installed-app detection (macOS .app bundles) and App Leftovers, which lists orphaned reverse-DNS folders in ~/Library as Review; also holds SensitiveClassifier.
---

# apps (App Leftovers)

Finds which apps are installed, and lists support files in `~/Library` that belong to none of them (the App Leftovers page). It is a `CleanupModule` (see [CleanupModule](../scanning/cleanup-module.md)) and macOS only.

## Why this shape

An orphan is a guess: nothing says an app is gone for good, so every leftover is Review and nothing is pre-selected. The guess is kept conservative on purpose. Only reverse-DNS names count, `com.apple.*` never does, and any installed app, running app or command-line tool from the same vendor hides the item. The PATH-tool check exists because the first real run flagged `org.dfinity.dfx`, whose tool lives inside that folder (`leftovers.rs:196`; see "Check new rules against a real machine" in [docs/CLAUDE.md](../../../docs/CLAUDE.md)).

`SensitiveClassifier` makes key-like paths Protected even inside a real leftover (rules 4 and 6). It is also reused outside this module (see Connected to).

## Shape

- Exports: `InstalledApp`, `installed_apps`, `LeftoversModule`, `vendor_of`: `crates/apps/src/lib.rs:6`. `SensitiveClassifier` is not re-exported; callers use `rustclean_apps::leftovers::SensitiveClassifier`.
- Detection reads `.app` bundles in `/Applications`, `~/Applications` and `/System/Applications`, one sub-folder level deep, and takes the name and bundle ID from `Contents/Info.plist`: `detector.rs:15`, `:24`, `:33`, `:50`.
- Scanned folders: `Application Support`, `Preferences`, `Logs`, `Saved Application State`, `HTTPStorages`, `WebKit` under `~/Library`: `leftovers.rs:29`.
- An entry is skipped when it is `com.apple.*`, not reverse-DNS, owned by an installed vendor or PATH tool, or a folder that looks like an installation (`bin/` or an executable file): `leftovers.rs:219`. What is left becomes a Review target with the vendor in its reason: `:228`.
- "Installed" is: bundle IDs of installed apps, bundles of running processes (apps launched from anywhere), and executables on `PATH`: `leftovers.rs:245` (refresh), `:259`, `:110`. Matching is by exact ID, by `com.vendor` (`vendor_of`, `:39`), or by any label naming a PATH tool (`:191`).
- `refresh` and `is_available` do nothing off macOS: `leftovers.rs:246`, `:290`. `prepare_scan` passes `SensitiveClassifier` as the domain classifier: `:315`.
- `SensitiveClassifier` is a thin wrapper over `safety::content_guard::sensitive_reason` (fragments such as `wallet`, `keys`, `credential`, `seed`, `.pem`, `id_rsa`, Firefox `logins.json` and `key4.db`, anywhere in the lowercased path): Protected, otherwise Safe (a no-op once merged). The base classifier applies the same guard to every scan, so the module wiring is now redundant but harmless. See [content guard](../safety/content-guard.md).
- Fixture tests: orphan filter and Review class `:328`, parsing `:381`, key material `:398`; bundle reading `detector.rs:74`.

Citations are relative to `crates/apps/src/` unless they start with `crates/`.

## Connected to

- **owns:** installed-app detection, the leftover rules, `SensitiveClassifier`
- **owned-by:** `crates/app` (App Leftovers page); `crates/junk` reuses `installed_apps` (`crates/junk/src/app_caches.rs:157`), so `junk` depends on `apps`
- **joins:** `core::CleanupModule`, `ScanSpec`, `Classifier`; `safety::platform`; `sysinfo` and `plist`
- **looks-like-but-is-not:** [storage](storage.md) `DataFileClassifier`, which protects database, VM-disk and Git files by type. The security file scan combines both in one check (`crates/app/src/local_scan_page.rs:358`). Neither is a location list: that is [ProtectionRules](../safety/protection-rules.md).

## If you change this

- **Hits:**
  - The App Leftovers page and its grouping by bundle ID, which labels each file with its `~/Library` folder kind: `crates/app/src/scan_page/views/leftovers.rs:1`.
  - Anything that reads `installed_apps`: App Caches uses it to name apps (`crates/junk/src/app_caches.rs:157`).
  - `SensitiveClassifier` users: this module and the security file scan's quarantine check (`crates/app/src/local_scan_page.rs:364`). Narrowing the `SENSITIVE` list (now in `safety::content_guard`) exposes every module, so treat it as a rule 6 change.
  - The `leftovers` example, the README module row and "Guards for personal files" paragraph.
- Widening the folder list, the TLD list (`:60`) or the Review rule needs a read-only run of the `leftovers` example on a real machine first.
- The App Leftovers row's "Clear cache…" button reads the bundle ID from the group title (`crates/app/src/scan_page/views/leftovers.rs`, `is_bundle_id`) and the app name from `installed_apps` (`app_for` in `crates/app/src/app.rs`). Changing what `InstalledApp.name` holds (now `CFBundleName`) changes which by-name caches are found.
- **Does not hit:** Smart Scan's headline estimate (App Leftovers is listed there, `crates/app/src/smart_scan.rs:171`, but does not count toward it, `:69`); cleanup (files go through `core::Cleaner` like any other module, see [Cleaner](../safety/cleaner.md)).

## Surfaces

| Surface | Role |
|---|---|
| `crates/app/src/app.rs:120` | builds the `leftovers` `ScanPage` with `LeftoversModule::new` |
| `crates/app/src/scan_page/views/leftovers.rs` | groups leftovers by bundle ID, labels the folder kind |
| `crates/app/src/local_scan_page.rs:7` | reads `SensitiveClassifier` for the quarantine check (`:364`) |
| `crates/junk/src/app_caches.rs:157` | reads `installed_apps` |
| `crates/app/src/app.rs` (`app_for`, `open_app_caches`) | reads `installed_apps` to name the app for the per-app "Clear cache" hand-off |
| `crates/app/src/storage_page.rs` (`cache_owner`, `owners_in`) | reads `installed_apps` (in the folder-analysis job) to decide which cache folders get "Clear cache…" |
| `examples/leftovers.rs` | read-only: prints the leftover targets and their bundle IDs (`crates/apps/examples/leftovers.rs`) |

## See

- Source: `crates/apps/src`
- [SYSTEM_DESIGN](../../../docs/SYSTEM_DESIGN.md)
