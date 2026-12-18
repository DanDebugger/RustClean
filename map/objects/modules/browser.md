---
type: object
cluster: modules
universe: live
status: verified
verified: 2026-12-18 @ c63043a
entity: crates/browser/src
description: Browser Cleaner for the Chromium family (Chrome verified; Edge, Brave, Vivaldi, Chromium, Arc unverified, Review-only): one BrowserSpec table, shared engine and protected-name list, one module per browser, and the running warning.
---

# browser (Browser Cleaner)

Finds each browser's cache files, per profile, and refuses to touch anything else in the browser's data. It is a `CleanupModule` (see [CleanupModule](../scanning/cleanup-module.md)), one instance per browser. Browsers are rows of one table, `SPECS` (`crates/browser/src/spec.rs:159`), with Chrome as entry 0.

## Deliberate deviation: one table, not one module per browser

An earlier version of this card said "a new browser is a new module with its own classifier". The maintainer chose the opposite (2026-12-18): one `BrowserSpec` table plus a shared engine. A copied protected-name list could drift out of step between modules, and a missed `Login Data` in one copy is the bigger risk. So `PROTECTED_NAMES` is one list applied to every spec.

## Why this shape

Browsers keep bookmarks, passwords and sessions in the same folder tree as their caches, so one wrong path would be costly. The protection is in layers (rules 4 and 6): only known cache locations become targets; inside the user-data folder the classifier allowlists those same locations and rates the rest Unknown; a denylist of user-data names is Protected wherever it appears; the [content guard](../safety/content-guard.md) adds database, VM, Git and credential files for every path via the base classifier; and only files are removed, never profile folders (`crates/browser/src/engine.rs:1`).

Safe means the browser rebuilds it with no loss (HTTP, code, GPU, shader caches, the debug log). Review means removal has a cost: service-worker data can break offline web apps, crash reports help diagnose, and unrecognised folders under a Chrome cache directory are unknown. Each location is whole-folder cache, so removing any subset is harmless (rule 5).

**Unverified specs.** Only Chrome has been checked on a real machine. Edge, Brave, Vivaldi, Chromium and Arc have `verified: false`: `floor` raises every target and every classified file to at least Review (`engine.rs:125`), with a reason shown to the user. Setting `verified: true` needs a read-only `browser_dry_run -- <id>` on a machine that has that browser.

## Shape

- Table: `BrowserSpec` (`spec.rs`) has `id`, `name`, `short`, `verified`, `temporary_sweep`, `process_name`, and per-OS functions for user-data dir, cache dir and install locations. Chrome is `CHROME` (`spec.rs:86`); the others are macOS-only (Linux and Windows return `None`, so they are unavailable there).
- Exports: `BrowserModule`, `detected_modules`, `BrowserInstallation`, `BrowserClassifier`, `BrowserSpec`, `SPECS`, plus the Chrome names `ChromeClassifier`, `ChromeInstallation`, `ChromeProfile`, `is_chrome_running` (`crates/browser/src/lib.rs`). `chrome.rs` keeps Chrome's paths and thin wrappers.
- Cache tables in `engine.rs`: per profile `PROFILE_CACHES` `:35` (service worker `CacheStorage`/`ScriptCache` are Review), user-data root `ROOT_CACHES` `:57` (`Crashpad/completed` is Review).
- `PROTECTED_NAMES` `engine.rs:70`, matched case-insensitively on every path component, with `-journal`, `-wal` and `-shm` siblings (`is_protected_name` `:106`). Never shorten it, for any browser.
- `BrowserInstallation::detect` `:200` returns `None` when the browser is unsupported on this OS, or has no app, no user-data folder and no cache folder. Profiles are `Default`, `Guest Profile`, `System Profile` and `Profile N` (`is_profile_dir_name` `:115`); a symlinked profile folder is not a profile. Display names come from `Local State`, best effort.
- `scan_targets` `:241`: HTTP and code cache from the cache directory, the `PROFILE_CACHES` rows, then (only when `temporary_sweep`, which is Chrome only, `:274`) every other entry under a profile's cache directory as Review "Temporary browser data", then `ROOT_CACHES`.
- `BrowserClassifier::classify` `:386`: protected name gives Protected; a user-data path not on the allowlist gives Unknown; anything else keeps the target's class, raised by `floor` for unverified specs. Paths outside both folders are Unknown.
- Running check: `is_running(spec)` `:433` compares the exact main process name (`process_name`; helpers such as "... Helper" do not match). `BrowserModule::active_warning` `module.rs:106` turns it into the live warning with that browser's name. Chrome's text is unchanged.
- `detected_modules(home)` `module.rs:35` returns one module per available browser.
- Tests: Chrome's fake-home tests in `chrome.rs`; the golden comparison of Chrome's targets and scan output in `crates/browser/tests/chrome_golden.rs`; the other browsers (review floor, every protected name for every spec, no sweep, unknown layouts, symlinks, uninstalled) in `crates/browser/tests/browsers.rs`.

## Connected to

- **owns:** browser detection, the cache and protected-name tables, the shared classifier, the running check, the spec table
- **owned-by:** `crates/app` (Browser Cleaner page with a tab per browser, Storage page, Smart Scan)
- **joins:** `core::ScanTarget`, `Classifier`, `CleanupModule`; `safety::platform`; `sysinfo`
- **looks-like-but-is-not:** [junk](junk.md) skips `Google/Chrome`, `Microsoft Edge`, `BraveSoftware`, `Vivaldi`, `Arc` and `Chromium` under `~/Library/Caches` so nothing is counted twice (`other_module_caches`, `crates/junk/src/junk.rs:59`); App Caches skips the same names under app data (`crates/junk/src/app_caches.rs:61`). They do not apply browser rules.

## If you change this

- **Hits:**
  - The Browser page view: its "never removed" text is checked against the classifier of every browser in the table (`crates/app/src/scan_page/views/browser.rs`, tests in `crates/app/src/scan_page/views/tests.rs`). Grouping reads `context` (the profile label) and `category`. Page ids `chrome`, `edge`, `brave`, `vivaldi`, `chromium`, `arc` all map to this view (`views/mod.rs`).
  - Whoever reads the modules: Smart Scan (`browser_module` in `crates/app/src/smart_scan.rs` sums every browser into one row, counted in the estimate), the Storage page's cache roots (`crates/app/src/storage_page.rs`, one module per detected browser) and the Browser Cleaner tabs (`crates/app/src/app.rs`, `more_browsers`, `browser_tabs`).
  - The live warning and its re-check at confirmation (`crates/app/src/scan_page/confirm.rs`).
  - The `chrome_dry_run` and `browser_dry_run` examples, the README module row, "Browser rules" (README, Safety model) and its platform table.
- A new cache location needs a table row, a class, and a test that the classifier still allows it and still protects user data next to it. Add a location only if removing any subset is harmless (rule 5). Run `browser_dry_run` on a real machine first.
- A new Chromium-family browser is a new `BrowserSpec` row, `verified: false` until a real-machine dry run, plus a Junk exclusion in `other_module_caches`. Fork-specific data names (for example Vivaldi Notes, Edge Collections, Arc `StorableSidebar.json`) are added to `PROTECTED_NAMES` only if a dry run shows them inside an allowlisted cache folder.
- Never shorten `PROTECTED_NAMES` (rule 6). Never lower an unverified spec's Review floor, and never enable `temporary_sweep` for a fork without a real-machine check.
- **Does not hit:** the cleanup engine ([Cleaner](../safety/cleaner.md) re-validates every file itself); other modules' browser handling beyond the exclusions above.

## Surfaces

| Surface | Role |
|---|---|
| `crates/app/src/app.rs` | builds the `chrome` `ScanPage` plus one page per other detected browser (`more_browsers`), and the tabs |
| `crates/app/src/scan_page/views/browser.rs` | groups by profile, then cache type; shows what is never removed |
| `crates/app/src/scan_page/confirm.rs` | shows `active_warning` and asks for an acknowledgement |
| `crates/app/src/storage_page.rs` | reads `prepare_scan().targets` of every detected browser for the cache total |
| `crates/app/src/smart_scan.rs` | one summed browser row |
| `crates/browser/examples/browser_dry_run.rs` | read-only: for one browser id, detects it and its profiles, lists targets, per-class counts, protected-name hits, and dry-runs the Safe ones with a remover that refuses |
| `crates/browser/examples/chrome_dry_run.rs` | the original Chrome-only dry run |

## See

- Source: `crates/browser/src`
- [SYSTEM_DESIGN](../../../docs/SYSTEM_DESIGN.md)
