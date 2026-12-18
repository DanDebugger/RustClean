# RustClean — System Design

Scope: how a cleanup works end to end, and the design of the **App Caches**
module, **file details**, and **selective deletion** added in v0.1.x.
For the full safety rules, see the README's *Safety model*.

The v0.2 work in this checkout also adds `app::prefs` for selected-tool
visibility and first-run setup, `app::motion` for optional visual transitions,
`monitor` for read-only memory samples, and `storage::overview` for read-only
disk categories. These features are under development.

## 0. How this document relates to the map

This file is the narrative design: why the system is shaped this way. The
[`map/`](../map/AGENTS.md) folder is its companion: one card per durable type
or process, each citing `path:line`, with a "Hits / Does not hit" list for
change impact. Use the map to answer "what is X?" and "what else moves if I
change X?"; use this file to understand the reasons and the features.

When sources disagree, trust them in this order: the code, then the safety
rules in [`docs/CLAUDE.md`](CLAUDE.md), then the map cards, then this file.
Each fact has one home: the safety rules live in `docs/CLAUDE.md`, per-type
detail lives in the cards, and this file links instead of copying. If you
change a type or flow, update its card and this file in the same change
(see *Keeping docs current* in `docs/CLAUDE.md`).

| Topic in this file | Map card |
|---|---|
| §2 module interface | [CleanupModule](../map/objects/scanning/cleanup-module.md), [Candidate](../map/objects/scanning/candidate.md), [Classifier](../map/objects/scanning/classifier.md) |
| §3 lifecycle | [cleanup-lifecycle](../map/processes/cleanup-lifecycle.md) |
| §3 classification | [SafetyClass](../map/objects/safety/safety-class.md) |
| §3 approval | [ApprovedPlan](../map/objects/safety/approved-plan.md) |
| §3 re-validation | [PathValidator](../map/objects/safety/path-validator.md), [ProtectionRules](../map/objects/safety/protection-rules.md) |
| §3 removal | [Cleaner](../map/objects/safety/cleaner.md), [Remover](../map/objects/safety/remover.md) |
| §8a cleanup history | [OperationLog](../map/objects/safety/operation-log.md) |
| "If I change X, open…" | [effects index](../map/effects/CONTEXT.md) |

## 1. Goals and non-goals

| Goals | Non-goals |
|---|---|
| Show the user *exactly* what will be removed, and why it is safe | Automatic / scheduled cleaning |
| Let the user choose per app, per category, per file | Deleting anything outright (`unlink`) |
| Every removal reversible (Trash or quarantine) | Root-owned system caches (needs a privileged helper) |
| No network access; nothing leaves the machine | Windows app caches (`%LOCALAPPDATA%` mixes caches and data) |

## 2. Architecture

```
┌──────────────────────────── crates/app (egui UI, main thread) ───────────────────────────┐
│ Shell/Navigation → ScanPage (one per module) ─ Dashboard ─ Smart Scan ─ Docker ─ …       │
│   ScanPage: filters · selection · detail dialog · confirm dialog · completion screen     │
└──────────────┬───────────────────────────────────────────────────────┬───────────────────┘
               │ Job::spawn (worker thread, Progress + cancel)          │
┌──────────────▼──────────────┐                         ┌──────────────▼──────────────┐
│ core::Scanner  (read-only)  │                         │ core::Cleaner               │
│  ScanTarget[] → Candidate[] │                         │  ApprovedPlan only          │
│  BaseClassifier + domain    │                         │  re-validate → Remover      │
└──────────────▲──────────────┘                         └──────────────┬──────────────┘
               │ ScanSpec (targets, classifier, post_process)          │
┌──────────────┴──────────────────────────────┐         ┌──────────────▼──────────────┐
│ CleanupModule implementations               │         │ safety: PathValidator,      │
│  junk::{JunkModule, DeveloperModule,        │         │  TrashRemover,              │
│         AppCachesModule ← new}              │         │  QuarantineRemover,         │
│  browser::BrowserModule apps::Leftovers     │         │  ProtectionRules            │
│  storage::LargeFiles    duplicates::…       │         └─────────────────────────────┘
└─────────────────────────────────────────────┘
```

`shell.rs` draws the navigation: a grouped sidebar (collapsible to an icon
rail, saved as the optional preference line `sidebar=collapsed`) or, below an
860 px window, a page picker. `navigation.rs` holds the pages and groups.
Settings is one page with Preferences, Keyboard shortcuts, Protection and About sections. Hidden
tools are listed under *More tools*; visibility is display-only and never
reaches `ProtectionRules`.

`app::scan_page` is the shared cleanup page: `mod.rs` (state, scan, header),
`filters.rs`, `list.rs`, `category.rs`, `detail.rs`, `confirm.rs` (the only
way from the page to a cleanup), `result.rs` (progress and completion screen)
and `stats.rs`. Counts and grouping are computed once per report, selection
figures when the selection or filter changes, never from scratch per frame.
Sorting reorders only the list of visible indices; `candidates`, `selected`
and `recommended` stay parallel.

Module views (`scan_page/views/`, one small file per module, chosen by page
id) are presentation only. A view groups on existing `Candidate` fields
(category, context, reason, path, class) and has no way to change a class or
start a cleanup. Groups are computed once per report (`Grouping`); filtering,
sorting or opening a group rebuilds a flat row list (`Arranged`), so the list
stays virtualised and detail previous / next follows the screen. A group
checkbox selects only the selectable files the current filter shows in it,
and files in closed groups count as hidden in the action bar. The Developer
Cleaner's category-to-ecosystem map is app-side; an unmapped category falls
under *Other*, and a test reads `junk/src/developer.rs` so a new category
must be mapped on purpose. Duplicate sets are grouped by the set label in
`context`; the kept copy is already Protected by the finder, so no group or
bulk action can select every copy. `docker_page/sections.rs` splits the
Docker list into sections the same way, without changing `DockerPlan`.

The Docker engine picker and the volume opt-in are disabled while a scan or
removal runs. Turning volumes off deselects and locks every volume at once,
without waiting for the rescan, and a scan result whose engine or volume
setting no longer matches the current one is discarded.

In the stacked layouts and in short windows, the warning and recommendation
banners take one line each and (below the wide layout) the filters share one
wrapping row; while selecting in a stacked layout the summary cards become one
line, so the list keeps its height.

The Dashboard and Smart Scan only read other pages' state and have no way to
start a cleanup. `app::activity` builds the Dashboard's recent activity from
`read_history`, `list_quarantine_sessions`, the security timeline and the
session's scan feed; the disk reads run on a worker thread, again after a
change on disk or when older than 15 seconds.

Module boundaries are unchanged: modules only *describe* what to scan and
how to classify it. They cannot remove anything. Only `core::Cleaner`
removes, and it accepts only an `ApprovedPlan`.

The memory monitor is independent of file cleanup. It samples memory on a
thread into a bounded 300-item history and shares cloned readings with the UI.
On macOS, Quit is limited to the current user's regular non-Apple GUI apps;
the UI confirms it, the monitor rechecks PID and start time, and AppKit sends a
normal terminate request. It never calls force terminate. `core::OperationLog`
records the outcome as `kind: quit_app`. The page (`app::memory_page`) shows
"Not available" for a figure the platform does not report, and Escape or
Cancel closes the quit confirmation without sending anything.

The Security page (`app::security`) brings together four sources: the startup
audit, the running-process audit, the on-demand file scan
(`local_scan_page`) and system protection status (`antivirus_page`). Its
Overview shows incidents (see below) first and groups the other detections by
rule. The headline and sidebar badge count only Review and higher, with an
incident counted once. It also lists what was not checked or could not be
read. Protection settings are not detections and are reported separately. A
details dialog explains one detection; it offers Quarantine only when the
subject is a file-scan finding, and that opens the file scan's own
confirmation. Scan results live in memory only; what persists is the baseline,
the ignore list and the timeline described below.

The running-process audit is a read-only snapshot. It
collects executable paths and parent PIDs, then highlights hidden executables,
nonstandard hidden parent folders, and executables under a temporary, download
or shared folder. It reports inaccessible paths separately. The Windows persistence
audit also reads per-user and machine Run/RunOnce keys; it never modifies the
registry. These signals are not malware verdicts. The separate local file
scan checks only a small built-in rule set and neither blocks execution nor
provides continuous EDR monitoring. Security findings cannot enter a cleanup
plan automatically.

**Detection engine.** Every signal is a compiled-in rule in `security::rules`
with a stable ID (`PER-*` startup items, `PROC-*` processes, `FILE-*` files), a
severity (Info, Review, Look first; never "malware") and its likely benign
causes. The checks gather facts (all the I/O), `security::engine` runs pure
rule functions over them, and each hit is a `Detection` with a subject and
evidence. Evidence never contains command arguments. The types the UI uses
(`Finding`, `ProcessFinding`, `Signal`) are adapters over detections. A rule ID
is never renumbered or reused. Both startup and process rules share one list of
unusual locations.

Everything these checks read is untrusted. Startup definitions (plist,
`.desktop`, systemd unit) go through one bounded reader: regular files only,
at most 1 MiB, opened without following links and without blocking on a FIFO,
and checked again on the open handle. A refused entry stays listed with the
reason; this includes legitimate links (for example Homebrew services), whose
program is therefore not analysed. The link's own text is read (`read_link`)
and resolved lexically; a target in a temporary, download, shared or unusual
hidden folder raises the item to Review. The file scan opens files the same way and
fingerprints the opened handle. Moving a finding to Quarantine goes through
the usual scan, plan and `Cleaner` path, with the data-file and credential
classifiers applied. One lexical check (protected location or protected kind)
both disables the button, with the reason, and refuses the move. Names,
arguments and paths are stripped of control and direction-override characters
for display only; operations use the original paths.

**Correlation** (`security::correlate`). Detections about the same program are
joined: same startup item, same running process, same program path (links
resolved on the worker thread) or identical contents. Interpreters and
launchers such as `sh`, `python` or `open` never join two items. A group is an
*incident* only with two different rules of Review or higher. There is no
score. An incident becomes *Look first* only when it holds at least two
different kinds of clue:

| Kind of clue | Rules |
|---|---|
| New or changed | PER-010, PER-011 |
| Unusual or hidden place | PER-002, PER-003, PER-007, PROC-001, PROC-003, FILE-003 |
| Contents or command match a warning pattern | PER-004, PER-005, FILE-001, FILE-002 |
| Context only, never raises | PER-001, PER-006, PROC-002, PROC-004, "is running" |

Otherwise it stays *Review*. Two rules of one kind, or one rule on many
processes, never raise it. Ignored detections neither join nor raise a group,
and no rule's own severity changes.

**Code signatures are deliberately not checked.** `codesign --verify` is not
offline: on macOS 26.6 it had `trustd` send revocation (OCSP) requests to
`ocsp.apple.com`, which breaks the no-network rule. Sandboxing `codesign` does
not help, because `trustd` makes the connection, and with `trustd` blocked,
validly signed apps fail verification. No `codesign` option to turn this off
was found. Do not add a signature check without showing, from `trustd`'s own
log, that it stays offline.

**Baseline, ignore list and timeline** (`security::store`,
`security::baseline`). Three files under `app_data_dir/security/`, which
cleanup already treats as protected.

- *Fingerprints.* The startup worker thread takes BLAKE3 of each definition
  (the same bytes that were parsed; for a registry entry, the value's data)
  and of the program it launches (at most 256 MiB, no link followed, never
  blocking). Anything else is *unknown*. File findings carry the hash of the
  bytes the rules saw.
- *Baseline.* The first completed check records it. Comparing only adds
  `PER-010` (new) and `PER-011` (changed); no other rule is affected. It is
  updated only by "Mark as reviewed" (one item) or a confirmed "Reset
  baseline", so a change stays flagged until the user accepts it. An unknown
  part is neither unchanged nor changed. Items under a location that could
  not be listed are not called new or removed, and a reset keeps what was
  recorded for them. An item that is simply gone stays recorded until a reset.
- *Ignore list.* Key: rule ID, path and content hash (for a startup item, one
  hash over definition and program). No hash, no "Ignore". It only filters the
  headline count, badge and overview cards; the quarantine checks never read
  it. Processes cannot be ignored.
- *Timeline.* JSON lines of time, event, rule ID, path and hash. A new signal
  is added once per (rule, path, hash) while it remains in the timeline, so a
  lasting one reappears after it expires. Capped at 1000 entries and 30 days.
- *Untrusted files.* Any process running as the user can edit them, so they
  are not evidence of integrity: deleting the baseline, for example, makes the
  next check record a new one. Reads are size-capped and never follow a link;
  all text is sanitised before display. Writes go to a new private temporary
  file that is then renamed over the target, from the UI thread only. Two app
  instances can lose each other's latest change but not corrupt a file. A file
  that is corrupt, newer, oversized or not a regular file is not used (nothing
  is ignored, nothing compared) and not written; after confirmation it is
  renamed to `<name>.corrupt-<unixtime>`. Damaged timeline *lines* are counted
  and skipped, and the old file is copied before it is next rewritten.

The optional Activity watch compares process snapshots while the app is open,
keeps at most 200 start/exit events in memory, and keys identity by PID plus
start time. It is not a privileged system service and can miss events between
samples.

The storage overview walks selected personal and cleaner target roots without
following symlinks or crossing file systems. A seen-path set prevents a file
from entering two buckets. Photos libraries are opaque. Unreadable entries are
counted, and disk used minus visible buckets becomes “System & other.” The
overview only navigates to existing cleaners; it cannot approve or execute a
cleanup. Docker's daemon-reported size is shown separately because it may not
equal the VM file's allocated size. Cloud-only files consume no local disk
space, and opaque Photos libraries remain in “System & other.” The page
(`app::storage_page`) draws that remainder hatched and labels it as not fully
accounted for.

## 3. Cleanup lifecycle (all file modules)

```
 detect ─► scan (read-only, parallel) ─► review & select ─► confirm ─► re-validate ─► move ─► report
            │                              │                  │          │              │
            Candidate{path, size,          filters, per-app,  plan built  size/mtime/   Trash or
            disk_usage, class, reason,     select shown,      from        inode/device  quarantine;
            fingerprint, target_root}      detail dialog      selection;  unchanged,    op log
                                                              untick to   inside root,  (JSONL)
                                                              exclude;    not protected
                                                              Review ack
```

A cancelled scan, during the walk or during `post_process`, is discarded: the
page keeps the previous report and selection and says so. A partial report
must not be shown, because `post_process` may be what makes it safe (an
unprocessed duplicate scan is every large file, with no kept copy).
`mark_duplicates` also returns no candidates when cancelled. The Storage
overview and folder explorer keep their previous results the same way. (The
security file scan differs: it shows what it checked, labelled *Partial*.)

Duplicate Finder results can go stale: the copy a set keeps may be removed or
edited afterwards, for example from Large Files. When a cleanup or simulation
is confirmed, the page therefore looks at each affected set's kept file again
(same regular file, size and modification time). If it fails, the whole set
leaves the plan and the selection, and the page says why. This only shrinks
the `CleanupPlan` before `approve`; `Cleaner` is unchanged.

Invariants (the rules themselves are in the *Safety rules* section of
[`docs/CLAUDE.md`](CLAUDE.md); each line below says where it is enforced):

1. **Scanning never writes** (rule 7). See [Candidate](../map/objects/scanning/candidate.md).
2. **The most restrictive classification wins** (rule 4): Safe < Review <
   Unknown < Protected. See [SafetyClass](../map/objects/safety/safety-class.md);
   `CleanupPlan::from_selection` drops Unknown and Protected even if the UI
   were wrong.
3. **Explicit approval** (rule 2): `CleanupPlan::approve` is the only way to
   get an `ApprovedPlan`. See [ApprovedPlan](../map/objects/safety/approved-plan.md).
4. **Time-of-check re-validation** (rule 3): a changed or out-of-root file is
   *skipped*, never forced. See [PathValidator](../map/objects/safety/path-validator.md).
5. **Protected stays protected for every module** (rule 6): database, VM,
   Git and credential-like paths (SSH, cloud and GnuPG folders, `.env`, `.netrc`, `.npmrc`, Terraform state, Chromium `Login Data`/`Cookies`, SQLite journals) are matched by `safety::content_guard`. Key/credential words are matched
   below the home folder only (maintainer sign-off 2026-12-18); database, VM,
   Git and credential-file rules match the whole path.
   `core::BaseClassifier` applies it to every scan and `PathValidator`
   re-applies it (lexically and on the resolved path) before removal, so a
   new module cannot forget it. See
   [content guard](../map/objects/safety/content-guard.md).
6. **Partial failure is safe** (rule 5): a cancelled or failed run leaves a
   consistent state, and the completion screen plus the operation log say what
   happened. See [Cleaner](../map/objects/safety/cleaner.md).
7. **Quarantine moves and restores never replace anything.** Both use
   `platform::rename_no_replace` (one atomic OS call: `renamex_np` with
   `RENAME_EXCL` on macOS, `renameat2` with `RENAME_NOREPLACE` on Linux,
   `MoveFileExW` without replace on Windows). A file, directory or link that
   appears at the target at any moment is a *conflict*: the quarantined copy
   and its manifest entry stay. Restore also refuses (item `failed`, still in
   quarantine) if a folder below the home folder on its path is now a symlink,
   checked before any folder is created and again just before the move, and
   re-checks protection on the resolved path. Links above the home folder
   (such as macOS `/var`) are fine. There is no fallback: on a file system
   without no-replace rename the move fails closed and the file stays where it
   is. See [Remover](../map/objects/safety/remover.md).

## 4. Feature: App Caches (per-app cache clearing)

**Problem.** Junk Cleaner groups `~/Library/Caches` by *type*. Users think in
*apps* ("clear Slack's cache"). The largest app caches often live elsewhere:
in sandbox containers and in Electron apps' Chromium caches.

**Sources** (`crates/junk/src/app_caches.rs`):

| Source | Path | Default class |
|---|---|---|
| App cache folder | `~/Library/Caches/<bundle-id or name>/` | Safe if reverse-DNS or updater, else Review |
| Sandbox container | `~/Library/Containers/<bundle-id>/Data/Library/Caches/` | Safe (reverse-DNS, non-Apple only) |
| Electron/Chromium | `~/Library/Application Support/<App>/{Cache, Code Cache, GPUCache, Dawn*, GrShaderCache, ShaderCache}/` | Safe, only if `<App>` has a `Local State` or `Preferences` file |
| Linux | `~/.cache/<app>/`, `~/.config/<App>/<chromium cache>/` | as above |

**Exclusions** are the same as Junk: Apple caches (`com.apple.*` and known
names), developer-tool caches, Chrome (and other browsers' data folders),
and RustClean itself. Loose files in `Caches` have no identifiable owner,
so they are not offered here. Data next to a Chromium cache (`IndexedDB`,
`Local Storage`, `Cookies`, …) is never a scan target.

**Grouping.** `AppIndex` reads installed `.app` bundles (`CFBundleIdentifier`
→ `CFBundleName`) on every `refresh()`, i.e. before each scan. Owners are
resolved in this order: exact bundle id; then updater suffix stripped
(`.ShipIt`, `-updater`); then longest bundle-id prefix (helpers); then app
name. If nothing matches, the folder name is kept. The resolved name becomes
the `Candidate.category`, so the existing category list *is* the per-app list,
with a tri-state checkbox: tick an app to clear its whole cache. A
`post_process` step only reorders targets so apps are listed largest first.
It never adds files or relaxes a classification.

**Running apps.** `AppCacheClassifier` checks each target's owner keys
(folder name, app name, bundle id) against a `RunningApps` snapshot. A match
raises the file to **Review**, with the reason "quit it first".

**Overlap with Junk.** `~/Library/Caches/*` appears in both modules: Junk
groups it by type, App Caches by app. To avoid double counting, App Caches is
**not** part of Smart Scan or the dashboard's total. Cleaning in one module
leaves the other's results stale but safe: the validator skips missing files,
and the completion screen reports them.

**Permissions.** On macOS 14+, reading other apps' containers can trigger
the system's "access data from other apps" prompt. If the user declines,
those folders become scan issues and are hidden. Nothing else changes.

**Per-app "Clear cache" (App Leftovers entry).** Each App Leftovers row has a
"Clear cache…" button (macOS). It opens App Caches limited to that app. There is no new module,
classifier or removal path: the scope only hides files and pre-ticks some,
and everything still goes through the normal confirmation and `Cleaner`.

* `AppCachesModule::roots_for(&AppKey) -> AppMatch { exact, by_name }`
  (`crates/junk/src/app_scope.rs`) is built on `targets_with_owners()`, the
  source the scan and the running-app warning use. *Exact* roots are folders
  whose own name is the app's bundle id (case-insensitive, with the updater
  suffixes `.ShipIt`, `-updater`, `_updater`, `.updater`, or `<id>.helper`),
  and its container caches. *By name* roots are listed under the app's name
  only; roots that carry a different bundle id are left out. There is no
  prefix or vendor guessing. The name passed in is the one
  `rustclean_apps::installed_apps` reports (`CFBundleName`, e.g. "Code" for
  VS Code), not a display string; an app that is no longer installed has no
  name, so it only gets exact roots.
* `ScanPage` keeps an `AppCacheScope` (exact, by-name, label). The hand-off
  (`open_app_caches` in `app.rs`) always starts a fresh scan, so the
  running-app snapshot is current. It is refused while App Caches is busy,
  and the button is disabled with "Turn on Junk Cleaner in Settings" when
  that page is hidden. The scope waits as `pending_scope` and takes effect
  when the scan finishes, after the selection reset. A cancelled, crashed or
  unstartable scan drops it.
* The list shows only files under the scope's roots. Only **Safe** files under
  **exact** roots are pre-ticked. By-name roots are shown unticked, tagged
  "Matched by name only". Review files are never pre-ticked. Protected stays
  Protected (database, key, credential and `-journal` files in a cache are
  never offered).
* Both places that build the plan from the selection (`open_confirm` and
  `exclude_from_confirm`) read it through `scoped_selection`, so a tick on a
  file the scope hides can never reach the plan. The running-app warning for
  the plan names only the apps that own the planned files.
* "Show all apps" leaves the scope and clears the selection. A rescan keeps
  the scope. There is no command-palette action for it.

**Storage entry (macOS).** In the Storage folder explorer, a row gets "Clear
cache…" only when it is a direct, real (not linked) folder of the user cache
directory (`~/Library/Caches`) whose name equals, ignoring case, the bundle id
of exactly one installed app (`cache_owner` in `crates/app/src/storage_page.rs`).
Name-only folders, orphans, `.ShipIt` and `.helper` folders, two installed
copies of one id, `~/Library/Containers` rows and every other folder get no
button. The mapping is computed once per listing, in the analysis job (it reads
the installed apps), never per frame. The button only sets a request; `app.rs`
takes it and runs the same hand-off as App Leftovers (`open_app_caches`), always
as a fresh scoped scan. If it cannot start (hidden, busy, or the scan did not
start) the page shows a plain notice. Storage sizes are not refreshed after a
cleanup until "Analyze again". Storage stays read-only and has no palette action.
* If the app is uninstalled between the scan and the confirmation, the
  `Cleaner` skips the missing files and the completion screen reports them.

## 4b. Feature: Browser Cleaner (Chromium family)

One table, `browser::spec::SPECS`, lists the supported browsers; Chrome is
entry 0. Each `BrowserSpec` holds where the browser keeps its data and caches,
where it installs, its main process name and whether its layout is `verified`.
Detection, scan targets, the classifier and the protected-name list are
shared (`browser::engine`), so a name protected for one browser is protected
for all of them. The app builds one `BrowserModule` and one page per detected
browser, all under the single "browser" feature (saved preferences keep
working); the Browser Cleaner page shows a tab per browser. Smart Scan shows
one summed row; the Storage page adds every detected browser's cache roots.

* Chrome is verified on a real machine and behaves exactly as before; a
  golden test (`crates/browser/tests/chrome_golden.rs`) compares its targets
  and scan output.
* Edge, Brave, Vivaldi, Chromium and Arc (macOS only; Linux and Windows are
  not supported for them) are unverified: their paths come from public
  documentation. Every target and every candidate is raised to at least
  Review with an explanation, never Safe, until a read-only
  `browser_dry_run -- <id>` on a machine with that browser confirms the layout.
  Then set `verified: true`.
* The Review-only "Temporary browser data" sweep (unrecognised folders under
  a profile's cache directory) is Chrome only; an unknown fork-specific
  folder (for example Arc's sidebar data) is therefore never offered.
* Junk skips these browsers' cache folders (`other_module_caches`) and App
  Caches already skips their app-data folders, so no file is counted twice.
* The running warning matches the browser's exact main process name; helper
  processes do not count.

## 5. Feature: file details ("what exactly am I deleting?")

The details dialog shows, per file (with previous / next through the
current list):

* **Scan data:** category (app), source, kind (from the extension), size on
  disk vs. logical size, modified time, and the scan root it was found in.
* **Live data:** a single `lstat` when the dialog opens or ↻ is pressed. It
  shows created and last-opened times, plus state: *unchanged*,
  *changed since the scan* (will be skipped), *no longer exists*, or
  *unreadable*. This is informational only. The cleaner still re-validates
  every file itself.
* **Decision support:** why the file has its safety label, what removing it
  will do, and where it goes (Trash or quarantine), plus Reveal in Finder and
  Copy path.

## 6. Feature: selective deletion

| Level | How |
|---|---|
| App / category | Tick its group row (grouped views) or its entry in the categories list (wide layout) |
| Filter result | Safety chip + name/path search → **Select shown / Unselect shown**, called **Select all / Unselect all** on grouped views, where it includes closed groups (Safe + Review; never Unknown/Protected) |
| File | Row checkbox |
| At confirmation | **Review every file** list (open by default for ≤ 50 files): untick a file to keep it. The plan is rebuilt from the remaining selection, and the dialog closes if the plan becomes empty |

Guards:

* The action bar shows how many selected files are hidden by the current
  filter or a closed group, so nothing is removed unseen.
* After you untick a file in the confirm dialog, the same frame's button
  click is ignored. The user always sees the updated plan before confirming.
* Acknowledgements survive a smaller plan, because removing files only makes
  the plan safer.

## 7. Feature: smart recommendations

`core::recommend` (pure function, unit-tested) decides per file:

| Recommended | Not recommended |
|---|---|
| Class **Safe** *and* last modified ≥ 24 h ago | Review ("needs your review first"), Unknown/Protected ("cannot be removed"), modified in the last 24 h or in the future ("may be in use"), unknown mtime |

* Computed **once per scan** into `ScanPage.recommended`, a vector parallel
  to `candidates` and `selected`. The page redraws often and scans can have
  100k+ files, so it is not recomputed every frame. `forget_removed` keeps
  the three vectors aligned.
* UI: a green banner ("Recommended: N files (X) are safe to delete") with
  **Select recommended** and **Show only these**, a **Recommended** filter
  chip, and a *Recommendation* row in the details panel giving the reason.
* A recommendation only *adds to the selection*. It never removes anything
  itself, never relaxes a classification, and still goes through the same
  confirmation, re-validation and reversible move.

## 8. Feature: appearance (light / dark)

* Both palettes (`theme::LIGHT`, `theme::DARK`) are applied to egui's light
  and dark visuals. `ctx.set_theme(ThemePreference)` picks one, or
  **System** follows macOS.
* Switch: three buttons (System / Light / Dark) at the bottom of the sidebar.
  In the collapsed sidebar and in the narrow top bar, a single button cycles
  through them.
* The choice is saved best-effort to
  `~/Library/Application Support/RustClean/appearance`: a private folder
  (0700) that is protected from cleanup. It is loaded at start-up, and
  missing or invalid content falls back to System.

## 8b. Feature: keyboard, command palette and accessibility

Presentation only: nothing here reaches `core::Cleaner` or any other
module.

* `shortcuts.rs` owns the key bindings (Cmd/Ctrl+K palette, Cmd/Ctrl+F search,
  Esc). They are read once per frame in `app.rs` and are ignored while a
  modal layer or menu is open or a text field has focus (`shortcuts::blocked`).
  Escape for dialogs is egui's own modal handling (`Modal::should_close`, top
  dialog first); `shortcuts::take_escape` only claims it, when nothing else
  could use it, to leave selection mode (the selection is kept).
* Cmd/Ctrl+F sets a one-frame request; the page's search field takes it when
  it is drawn (`shortcuts::search_field`), and the app clears it at the end of
  the frame so a page without a search field does nothing and nothing carries
  over.
* `palette.rs`: `Action` is `Go(Page)`, `StartSmartScan`, `ScanPage(Page)` and
  `Appearance(ThemePreference)`, and no other. Each only navigates, starts the
  same read-only scan as the page's own button (a no-op while that page is
  busy) or sets the appearance, which the app saves as before. A test matches
  every variant without a wildcard, so a new one cannot be added by accident.
  Hidden tools are not listed.
* Focus. Custom clickable widgets (navigation rows, list rows, cards, group
  rows, session cards) are focusable, draw `components::focus_ring` and say
  what they are with `widget_info` (`widgets::describe`; state such as
  "expanded" is in the label). Tables have one Tab stop per row
  (`widgets::row_stop`), not one per cell. Dialogs open with nothing focused,
  so Enter or Space on a fresh dialog presses nothing: a destructive button
  is never focused first (tests: cleanup, Docker, purge and quit dialogs).
  In selection mode Space on a row toggles it if it is removable and does
  nothing on a locked one.
* Motion: `motion::set` also sets egui's `animation_time` (hover and dialog
  fades, 0.12 s) to 0 when motion is off, and `motion::toggle` eases custom
  hover and selection fills. Animations never delay or block a scan, cancel or
  cleanup.
* Idle: with nothing running no page requests an immediate repaint
  (`keyboard_tests::an_idle_app_does_not_repaint_continuously_on_any_page`
  checks every page, with motion on and off). The only periodic wake-ups are
  the 3 s disk and warning refresh, and the memory sampler, which wakes the UI
  only while the Memory page or Dashboard is shown (every second on Memory,
  every 10 s on the Dashboard).

## 8a. Feature: Cleanup history

A read-only page over `operations.jsonl` (Protection group, after Quarantine;
always visible). It cannot change anything: `core::oplog_reader` only opens the log
with `File::open`, and the page holds no `Remover`, `ApprovedPlan` or `Cleaner`.

* **Reading.** `read_history(log, max_bytes)` reads only the last 8 MiB (the
  partial first line is dropped and the page says so). It counts, and never
  aborts on, bad UTF-8, bad JSON or missing fields. A last line without a
  newline is a write in progress: used if it parses, else ignored. A missing
  file is an empty history; other I/O errors show a banner. The load runs on a
  worker thread (`Job`), on first open and on Refresh.
* **Untrusted data.** Log lines are treated as editable. Control and
  bidirectional characters are stripped, free text is capped, unknown
  methods/outcomes become `Other`, and paths are shown as data only.
  `docker://` pseudo-paths and app-quit records never go through path or
  reveal helpers. A quarantine reveal needs `quarantine_session_dir`
  (lexical: absolute, no `..`, inside the quarantine root) and a session that
  still holds files in a cached `list_quarantine_sessions` result.
* **Shape.** Entries are grouped by session id: a list with a detail pane at
  960 px and wider, expandable cards below that. Previews (dry runs) are hidden
  unless toggled. Rows show the folder only (`short_path`); the full path is in
  the detail dialog. Trash entries record no destination, so the page says
  only "In the Trash".
* **Limits.** No log rotation. Docker sessions are named `docker-<pid>`, so two
  Docker cleanups from one process id merge into one group.
* Read-only check: `cargo run -p rustclean-core --example history_dump`.
* **Quarantine file names.** The Quarantine page (`app::quarantine_page`) reads
  the same log on a worker thread to name the files in a session: only removed
  quarantine entries whose recorded location passes `quarantine_session_dir`
  and still exists. Otherwise it shows counts only. Names are for display;
  restore uses the quarantine manifest.
* Map card: [OperationLog](../map/objects/safety/operation-log.md).

## 8c. Feature: Backup (local)

Crate `rustclean-backup`, page `app::backup_page` (Protection group). It
copies folders the user picks to a folder the user picks (usually an external
drive), checks the copies and restores into a new folder. It is separate from
cleanup on purpose: it never goes through `core::Cleaner`, and cleanup never
reads it (rules 11 and 12).

* **Layout on the drive.** `<destination>/RustClean Backup/Latest (<id>)/files/<label>/<path>`
  plus `manifest.json` (schema 1: relative path, size, mtime, BLAKE3, kind,
  mode, link text; set: created, app version, owner id, root labels,
  `complete`, `encryption: null`). Latest copy only: one set per computer and
  user, updated in place.
* **Owner.** Each computer and user has a random id in RustClean's data folder
  (`backup/owner-id`), recorded in every manifest it writes and used in the set
  name, so two computers can share one drive. A set owned by someone else, or
  written before sets had an owner, is never written to: the engine refuses
  with "This backup on the drive belongs to another computer or user." Such
  sets can still be checked and restored from, and the page marks them
  "restore only". Resetting RustClean's data gives a new id, so the old set
  becomes restore-only.
* **Stale previews.** Every change to the folders, an opt-in or the
  destination bumps a generation counter; a preview made for an older one is
  dropped when it arrives and cannot be run.
* **Lifecycle.** `plan` (read-only) -> preview in the UI -> `run` -> `verify_set`.
  Each file is hashed while it is copied to a temporary name in the destination
  folder, synced, then placed with `rename_no_replace`. Incremental by size and
  time, then hash. The only overwrite is RustClean's own earlier copy that the
  manifest records and that still matches it; a foreign file is a conflict.
  Symlinks are recorded as text, never followed or recreated. FAT32 files over
  4 GiB are skipped and reported. A cancel or a drive failure leaves the
  manifest marked incomplete and no partial file under a final name.
* **Sensitive items.** Key, credential, database and VM-disk files (the
  `safety::content_guard` patterns plus a backup-only list) are left out and
  shown under "Not backed up" with the reason. Each can be included by a
  per-item opt-in behind a warning and an acknowledgement; there is no
  "include everything in this folder" choice.
* **Opt-ins are per drive.** An opt-in is stored with the destination it was confirmed for: its canonical path and a random drive id kept in `<destination>/RustClean Backup/drive-id` (created only by a real run, never through a link). A new or different drive, even one mounted at the same path, asks again, and the plan reports the item as left out for a different drive. Before the first run the opt-in is keyed by path and bound to the id afterwards. A damaged, missing or linked id means no opt-ins. Opt-ins saved by older versions are dropped.
* **Restore.** Manifests are untrusted (see rule 11). Restore goes into a new
  folder by default; the conflict policy is skip (default) or keep both
  (" (restored)" added to the name). Nothing is replaced and nothing is moved
  to the Trash. Links are not recreated.
* **Drives.** `volumes.rs` lists mounted disks with `sysinfo` as a suggestion
  only: read-only volumes are not offered; the system volume and the volume
  holding a picked folder are marked "not an external drive"; FAT32 and exFAT
  get notes. Detection runs on a worker thread with a time limit and writes
  nothing. Any folder can be typed instead.
* **UI.** One scrolling page of cards, responsive like the cleanup pages.
  Backup, check and restore run on worker threads with progress and Cancel and
  repaint only while they run. The command palette only offers "Go to
  Backup"; there is no backup, restore or opt-in action in it.
* **State.** The selection is `selection.json` under the app data folder (a
  damaged file is reported and only set aside on request). The run log is
  `backup.jsonl` in the log folder; it is not merged into Cleanup history.
  The page shows the last run in the session and the latest set found on the
  drive.
* **Limits.** No encryption, no versions, no restore to the original place, no
  cloud. Read-only check: `cargo run -p rustclean-backup --example backup_dry_run -- <folder>`.
* Map card: [backup](../map/objects/modules/backup.md).

## 9. Fixed defects

| Defect | Cause | Fix |
|---|---|---|
| After a cleanup with skipped files, the detail panel showed a **different file** | `forget_removed` shifted indices; `detail` kept the old index | Detail is re-resolved by path; it closes if that file was removed |
| Whole-category selection impossible below 960 px | Only the wide category list had checkboxes; chips only filter | **Select shown** works on any filter, at every width |
| Long app names overlapped sizes in the category list | Label laid out before the right-aligned value | Value laid out first; the label truncates, with the full name on hover |
| "1 files" in the confirmation summary | No pluralisation | Fixed |
| Wide layout: detail panel taller than the window **covered the Clean button** | Panel height unbounded | Header (name, safety, recommendation, actions) pinned; the rest scrolls within the column height |
| Medium/narrow: detail panel pushed the **file list off screen** | Stacked layout gave the list only the leftover height | Panel capped at 240 px; the whole page scrolls; the list has a fixed height (70 % of the window) |
| Confirmation rows overlapped on phones | Right-aligned size/safety laid out after the name and path | Two lines: name · size · safety (right side laid out first), then app · folder |
| Category ticks unreadable | Drawn as disabled checkboxes | Coloured icons: ☑ selected, ⊟ partly, ☐ none, 🔒 not removable |
| Unknown apps shown as raw ids (`us.zoom.updater`) | No display name without an installed app | Readable fallback ("Zoom"); raw folder still shown as Source |
| Unrelated cache marked "app running" (e.g. `com.example.Notes` while Apple Notes runs) | The guessed display name was used for running-app matching | Only the folder name and, for installed apps, the real name and bundle id are matched; regression test added |
| "1 files belong…" in the running-apps banner | No pluralisation | Fixed |

**Icons.** Safety tags and filter chips carry icons (🛡 Safe, 👁 Review, 🔒 Protected, ? Unknown, ✨ Recommended), recommended files show ✨ in the list, and the main actions have icons (Scan / Rescan, Clean, Select all safe, Clear, Select recommended, Show only these, Select/Unselect shown).

## 10. Failure modes

| Failure | Behaviour |
|---|---|
| Scan root unreadable / permission denied | Recorded as a scan issue ("N locations could not be read"); the scan continues |
| File changes between scan and cleanup | Skipped by the validator; listed with its reason on the completion screen |
| App starts while the confirm dialog is open | Its caches stay Review (snapshot from scan time). Chromium tolerates a partly removed cache; rescan for a fresh state |
| Cancel during a scan | The partial report is discarded; previous results and selection stay |
| Kept duplicate gone or changed since the scan | Its set is left in place, with the reason; other sets are cleaned |
| Cancel during cleanup | Remaining items reported as *not attempted*; what was moved stays restorable |
| File system lacks no-replace rename (some network/FUSE mounts) | Quarantine and restore of that item fail with the OS error; the file stays where it was (or in quarantine); nothing is overwritten or copied |
| Trash unavailable | The per-item failure is reported; nothing is deleted outright |
| Crash of a worker thread | The job reports a crash; the UI asks for a rescan; the operation log has what was processed |

## 11. Testing

* `crates/junk/src/app_caches.rs`: owner resolution (bundle id, updater,
  helper prefix, name); size ordering; a macOS fixture home covering every
  source and every exclusion (Apple, Chrome, Homebrew, loose files,
  container `Documents`, Chromium `IndexedDB`/`Cookies`, a non-Chromium
  `Cache`); running app → Review.
* `crates/app/src/scan_page/mod.rs`: Select shown respects filters and never
  selects locked files; hidden-selection count; detail survives cleanup;
  unticking in the confirmation shrinks the plan and closes it when empty.
* `crates/app/src/scan_page/flow_tests.rs`: each filter; sorting keeps the
  selection on the same path; empty, loading and error states; previous /
  next; the confirm button waits for every acknowledgement; same-frame click,
  Escape and live-warning re-check; completion summaries; no sideways
  overflow; a 30,000-file fixture. Tests that move files run on macOS only.
* `crates/app/src/scan_page/views/tests.rs`: group totals equal report totals;
  group, category and bulk actions never select locked files or every copy of
  a duplicate set; hidden count with closed groups; every developer category
  has an ecosystem; the "never removed" browser claims hold against
  every browser's classifier.
* `crates/app/src/docker_page/view_tests.rs`: sections add up; permanent
  banner; read-only until Select; both acknowledgements are still required;
  controls locked during a scan; volumes locked when turned off; stale scan
  results discarded.
* `crates/app/src/dashboard.rs`, `smart_scan.rs`, `activity.rs`: no results,
  partial, all done, unavailable and hidden tools; no clean button.
* `crates/app/src/widgets.rs`: date conversion, local time formatting, file
  kinds, `~` paths.
* `crates/core/src/recommend.rs`: only old Safe files are recommended
  (recent, future, unknown mtime, Review/Unknown/Protected are not).
* `theme.rs`: appearance preference round trip and invalid-value fallback;
  WCAG contrast of every text/background pair in both themes.
* `shell.rs`: every page is reachable at 1280, 900, 390 and 1093×614; the
  icon rail and *More tools*.
* `scan_page/mod.rs`, `finder.rs`, `storage_page.rs`: a cancelled scan never
  replaces results.
* `storage_page.rs`, `memory_page.rs`, `quarantine_page.rs`,
  `history_page.rs`: empty, loading and error states; Escape cancels the quit
  dialog; cancelling a purge keeps the files; restore conflicts are shown;
  using Cleanup History changes nothing on disk.
* `ui_snapshots.rs` (not ignored): every page, and the selection mode,
  detail and confirmation dialogs, the palette and Guided Start, fit a 360 px
  wide window.
* `keyboard_tests.rs`: the palette (open, filter, arrows, Enter, Escape,
  appearance, Smart Scan, hidden tools), shortcuts ignored under a dialog or in
  a text field, Cmd/Ctrl+F, Escape order, Enter and Space on fresh Docker,
  purge and quit dialogs, keyboard navigation, no idle repaint loop.
  `scan_page/flow_tests.rs`: row and card focus stops and labels, Space on
  locked rows, Enter and Space on a fresh cleanup confirmation.
* Visual: `cargo test -p rustclean -- --ignored ui_snapshots` renders the
  pages, dialogs and dark mode at 1280, 900, 390 and 1093×614.

## 12. Future work

* Firefox, Safari (with Full Disk Access), Chrome Beta/Dev/Canary, and
  verifying the Edge, Brave, Vivaldi, Chromium and Arc layouts on real
  machines (until then they only offer Review files).
* Tool-driven cleanup (`brew cleanup`, `xcrun simctl delete unavailable`).
