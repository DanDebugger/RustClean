# RustClean

A native macOS system cleaner written entirely in Rust (egui/eframe).
Safety first: scanning never deletes, every removal is confirmed, re-validated
and reversible (Trash or quarantine), and RustClean makes no network
connections.

## Status — v0.3.0

Version 0.3.0 adds **Backup** (copy folders you pick to a folder or drive you
choose, verify every copy, and restore into a new folder) and Browser Cleaner
support for Microsoft Edge, Brave, Vivaldi, Chromium and Arc on macOS (Review
only until verified on a real machine). It builds on 0.2.0's Memory page,
read-only Storage overview, Guided Start and confirmed polite quit for eligible
macOS apps. It is a test build, not yet signed or notarized.
The storage overview reports only locations it can read; its
"System & other" slice includes unscanned locations, and it does not open
Photos libraries. Cached memory is managed by the operating system and is
never purged by RustClean.

| Module | What it cleans | Removal |
|---|---|---|
| **Junk Cleaner** | Third-party app caches, updater caches (ShipIt, `*-updater`), logs, crash reports, per-user temp files, `.dmg`/`.pkg`/`.xip` installers in `~/Downloads` | Trash / quarantine |
| **App Caches** | Caches grouped **per app** (largest first): `~/Library/Caches`, sandboxed app containers (`~/Library/Containers/*/Data/Library/Caches`) and Electron app caches (Slack, VS Code, Discord… — `Cache`, `Code Cache`, `GPUCache`). On Windows: only Electron app caches in `%APPDATA%` (folders with Chromium's `Local State`); `%LOCALAPPDATA%` is not scanned because it mixes caches with app data. Tick an app to clear its whole cache; running apps → Review. "Clear cache…" on an App Leftovers row opens this page for that app (only its Safe files in folders named for its bundle ID are pre-ticked) | Trash / quarantine |
| **Browser Cleaner** | HTTP, code, GPU, shader and service-worker caches, logs (and, for Chrome only, temporary data) of Google Chrome and, on macOS, Microsoft Edge, Brave, Vivaldi, Chromium and Arc. One page per installed browser. Only Chrome is verified on a real machine: the others show every file as Review, never Safe, until a read-only `browser_dry_run` confirms their layout | Trash / quarantine |
| **Developer Cleaner** | npm, Yarn, pnpm metadata, Cargo registry cache, Go build cache, Xcode DerivedData / device support, simulator caches, Gradle, Maven, pip, uv, Homebrew downloads, CocoaPods, Swift PM, Playwright browsers, node-gyp, TypeScript, Composer, Prisma | Trash / quarantine |
| **Docker** | Stopped containers, unused images, unused build cache (only records neither in use nor shared, matching Docker's own estimate), and (opt-in) unused volumes — via the Docker Engine API (OrbStack, Docker Desktop, Colima, Rancher Desktop, `/var/run/docker.sock`, `DOCKER_HOST`) | Docker API, **irreversible** |

| **Large Files** | Files over 500 MB in your own non-protected folders (Downloads, project folders…), grouped by type | Trash / quarantine (all Review) |
| **Duplicate Finder** | Identical files ≥ 1 MB (size → partial → full BLAKE3); one copy per set is always kept | Trash / quarantine (all Review) |
| **App Leftovers** (macOS) | Support files of apps no longer installed (`~/Library/Application Support`, Preferences, Logs, Saved State, HTTPStorages, WebKit) | Trash / quarantine (all Review) |
| **Storage** | Read-only disk categories and a folder-size explorer. On macOS, a `~/Library/Caches` folder named for an installed app's bundle ID has "Clear cache…", which opens App Caches for that app (nothing is removed from Storage) | Read-only |
| **Memory** | Live pressure, cache, compression, swap and top regular apps; confirmed polite quit on macOS | No file removal |
| **Security** | One page with five tabs. *Overview*: signals worth a look (those about the same program shown together, the rest grouped by rule), what could not be read and the checks' limits. *Startup & processes*: everything that starts automatically and what is running, with an opt-in activity watch. *File scan*: RustClean's own on-demand scan of a file or folder you choose (a small built-in rule set: the harmless EICAR test file, risky script patterns, hidden executables). *System protection*: what your system reports about its own protections. *History*: the startup baseline, what you chose to ignore and a short timeline. No current malware database and no real-time protection; finding nothing does not mean there is nothing | The checks change nothing, and the only action on your files is moving a confirmed file-scan finding to restorable Quarantine (RustClean writes only its own security records). Files in protected folders (Documents, Desktop…) and database, VM-disk, Git or key-like files cannot be moved, and the button says why |
| **Backup** | Copies folders you pick to a folder or drive you choose, checks every copy, and restores into a **new** folder (conflicts: skip, or keep both). Latest copy only (one set per computer and user; another computer's or user's set is restore-only), **not encrypted**, no network. Key, credential, database and VM-disk files are left out unless you include that item. Backup never deletes anything | Writes only inside the chosen folder and RustClean's own data; never replaces a file it did not write; never goes through the cleaner |
| **Quarantine** | Earlier "Quarantine" cleanups: date, file count and size, with file names where the operation log still records them | Restore a whole session (never overwrites; conflicts are listed), or delete permanently (confirmed) |
| **Cleanup history** | A record of what earlier cleanups moved, left alone or could not move, read from the operation log (newest first; previews hidden unless turned on) | Read-only: no restore, purge or delete here; it links to Quarantine |

**Cleaning flow:** lists start read-only (no checkboxes). Click a file,
category or Docker item to open its details pop-up; click **Select** (or
select something from a pop-up) to enter selection mode, where checkboxes,
*Select shown* and the action bar appear → *Clean N selected…* → one confirmation
dialog with a summary and a per-file review list (untick any file to keep
it) → **Move N files to Trash**
(or Quarantine). *Simulate first* is optional; after a simulation, *Clean
now…* continues without reselecting. Review items, a live warning (e.g.
Chrome running) and Docker's irreversibility each need an explicit tick.
While files are moving you see how many have been processed and can cancel.
Every file cleanup or simulation then ends on a result screen: moved, skipped
and failed (with reasons), not attempted, where the files went, and links to
Quarantine and Cleanup History. Moved files still take up disk space until you
empty the Trash or delete them from Quarantine.

**Guards for personal files** (Large Files, Duplicates, App Leftovers):
mounted folders (e.g. `~/OrbStack`, network shares) are never scanned;
database, VM-disk and Git files are always Protected (in every module, not
only these three: the check is part of the base classifier and is repeated
right before removal); app leftovers are
listed only when no installed app *or command-line tool on PATH* from the
same developer exists, folders that look like installations are skipped,
and anything resembling keys, wallets or credentials is Protected.

### Interface

Modern light/dark theme (rust accent, Phosphor icons, the system UI font
when available: SF on macOS, Segoe UI on Windows) with text colours checked
against WCAG AA.

The sidebar groups the pages:

| Group | Pages |
|---|---|
| Overview | Dashboard, Smart Scan |
| Cleanup | Junk Cleaner, App Caches, Browser Cleaner, Developer Cleaner, Docker, Large Files, Duplicate Finder, App Leftovers |
| Monitoring | Storage, Memory |
| Protection | Security Center, Backup, Quarantine, Cleanup History |
| Application | Settings (preferences, what is protected, about) |

It can be collapsed to an icon rail (remembered). Tools you hide in Settings
move under *More tools*; hiding one never changes what is protected.

**Keyboard.** Everything can be reached without a mouse. Tab and Shift+Tab
move through the controls, Enter or Space presses the focused one, and the
focused control is outlined. These shortcuts (⌘ on macOS, Ctrl elsewhere; the
list is also in Settings) only move around, search and start read-only scans:

| Keys | Does |
|---|---|
| ⌘K / Ctrl+K | Opens the command palette |
| ⌘F / Ctrl+F | Focuses the search field of the current page (nothing happens on pages without one) |
| Esc | Closes the open dialog or the palette; with none open, leaves selection mode and keeps the selection |

The **command palette** lists the pages you have not hidden (Settings
included), *Start Smart Scan*, a read-only scan per tool, and the appearance
(System, Light, Dark). Type to filter, use the arrow keys and Enter, or click.
It has no command that cleans, restores, purges, quits an app, quarantines,
removes Docker items, ignores a finding or resets a baseline: those stay on
their own pages behind their own confirmations. Shortcuts are ignored while a
dialog is open or you are typing in a text field, and no dialog starts with a
confirm button focused, so pressing Enter or Space on a fresh dialog never
confirms it. In selection mode Space selects the focused row (rows that cannot
be removed ignore it) and Enter opens its details.

Motion is restrained (short fades on hover, selection and dialogs, plus
progress animations while something runs) and follows the system's reduce
motion setting or the choice in Settings. When nothing is running the app
does not repaint continuously.

Cancelling a scan never shows partial results: the previous results and
selection stay, or the page stays empty.

The **Dashboard** shows a Smart Scan card, four figures (storage used,
potential cleanup, memory pressure, security signals) and recent activity from
the operation log, quarantine, security timeline and this session. A figure
that has not been measured says *Not scanned this session* or *Unavailable*,
never zero, and the cleanup estimate is shown apart from what was actually
moved. There is no health score.

Each cleanup page starts with estimated sizes (found, selectable, Safe,
Review), filters for All / Recommended / Safe / Review / Unknown / Protected,
search, and sorting by size, name or modified date.

Most pages group the same files the way you would think about them. Grouping
only changes how results are shown:

| Page | View |
|---|---|
| Junk Cleaner | By category, with size, file count, safety mix and source folder |
| App Caches | By app, largest first; apps found running are marked *In use* |
| Browser Cleaner | One tab per installed browser; by profile, then cache type, with what is never removed (cookies, passwords, bookmarks, history, …) |
| Developer Cleaner | By ecosystem (Rust, JavaScript, Apple, Python, Go, Java, Other), then tool. These are caches, not installed toolchains |
| Large Files | A flat list with a file-kind filter |
| App Leftovers | By bundle ID, with the kind of folder and why the app is considered uninstalled |
| Duplicate Finder | By set of identical files, with the reclaimable size; the oldest copy is kept and cannot be selected |
| Docker | Stopped containers, unused images, build cache, volumes, and what is in use; removals are marked permanent |

A group's checkbox selects only the Safe and Review files shown in it, and
the action bar counts selected files hidden by a filter or a closed group.

The layout is responsive down to phone width (min window 360 px):

| Width | Layout |
|---|---|
| ≥ 960 px content | Sidebar; categories list beside a full-width file table |
| 640–960 px | Sidebar; category and safety dropdowns, file table fills the rest of the window |
| < 640 px | Top page picker; dropdowns, stacked file cards, wrapping action bar |
| < 860 px window | Sidebar replaced by the page picker |

Clicking a file opens its details ("why" it has its class, dates, select /
reveal / copy, previous / next) in a dialog in every layout; clicking a
category (e.g. *Logs*, or an app in App Caches) opens a pop-up with its
size, safety mix and files. Checkboxes and the action bar appear only in
selection mode (**Select** / **Done** in the page header). Short windows get
a one-line summary and one-line banners so the file list keeps its space.

Rendered screenshots of the real app (fake home folder, Docker fixture data;
nothing is removed) at 1280, 900 and 390 px, plus 1093×614 (a 1366×768
Windows laptop at 125 % scaling):

```sh
cargo test -p rustclean -- --ignored ui_snapshots   # → design/screenshots/*.png (git-ignored)
```

## Build and run

Requires Rust 1.92+ (see `rust-version`; tested with 1.94.1).

```sh
cargo run --release -p rustclean        # desktop app
cargo test --workspace                  # unit tests

# Headless, read-only checks against this machine (dry runs; nothing removed)
cargo run -p rustclean-browser --example chrome_dry_run
cargo run -p rustclean-browser --example browser_dry_run -- chrome   # or edge, brave, vivaldi, chromium, arc
cargo run --release -p rustclean-junk --example junk_dry_run
cargo run -p rustclean-containers --example docker_dry_run
cargo run -p rustclean-monitor --example memory_live  # read-only, five seconds
cargo run -p rustclean-storage --example storage_overview # read-only, may take time
```

## Architecture

```
crates/
  safety/      protected_paths.rs  validator.rs  quarantine.rs
  core/        scanner.rs  classifier.rs  recommend.rs  cleanup_plan.rs  cleaner.rs  module.rs  oplog.rs  oplog_reader.rs
  browser/     spec.rs  engine.rs  chrome.rs  module.rs
  junk/        junk.rs  developer.rs  app_caches.rs  running_apps.rs
  containers/  endpoint.rs  classify.rs  lib.rs (scan / plan / execute)
  app/         main.rs  app.rs  shell.rs  navigation.rs  theme.rs  components/  scan_page/  docker_page.rs  docker_page/  dashboard.rs  smart_scan.rs  activity.rs
  monitor/     lib.rs (memory sampler, regular apps, polite quit)
```

File-based modules implement `core::CleanupModule` (targets, classifier,
live warning) and share one UI flow (`scan_page/`). Scan targets support a
depth limit, an extension filter, and an age rule that raises recently
modified files to Review.

Docker is separate because its data lives inside a VM disk image: it has its
own read-only scan, `DockerPlan` → `ApprovedDockerPlan`, and executor. Tokio
(for `bollard`) is confined to `crates/containers`.

The **scanner** (`core::scanner`) is read-only: it walks scan targets in
parallel (Rayon), never follows symlinks or crosses filesystems, and
classifies each file. The **cleaner** (`core::cleaner`) accepts only an
`ApprovedPlan`, which can be created solely by `CleanupPlan::approve` (the
user's confirmation). It re-validates every path and removes through a
`Remover` (Trash or quarantine); it has no code path that unlinks files.

**File details panel:** category/app, source, kind, size on disk vs.
logical size, modified/created/last-opened dates, the scan root, where the
file goes when removed, why it has its safety label, and a live check
(changed since scan, no longer exists).

**Smart recommendations:** each scan highlights the files that are safe to
delete (Safe class and unchanged for at least a day) with *Select
recommended*, a *Recommended* filter and a reason per file. Recommendations
only pre-select; you still confirm, and removal stays reversible.

**Appearance:** System / Light / Dark switch at the bottom of the sidebar (a
single cycling button in the collapsed sidebar and on narrow windows); the
choice is remembered.

**Backup is separate from cleanup.** `crates/backup` never goes through the
cleaner, writes only inside the folder you chose for that run and in
RustClean's own data, and treats every manifest as untrusted (relative paths
only, no `..`, drive prefixes, reserved names or symlinks; each file is
written to a temporary name, hash-checked and placed without replacing
anything). Backup state never changes a cleanup classification and never makes
a file safe to remove, and the cleanup pages never mention it. Backups are not
encrypted.

Design notes: [docs/SYSTEM_DESIGN.md](docs/SYSTEM_DESIGN.md).

## Safety model

| Class     | Meaning                                    | Selectable              |
|-----------|--------------------------------------------|-------------------------|
| Safe      | Known cache data                           | Yes                     |
| Review    | Cache data with side effects (e.g. offline web-app data, crash reports) | Yes, with extra confirmation |
| Unknown   | Unrecognised, or a symlink                 | No                      |
| Protected | Protected location or browser user data    | No                      |

Classifications combine to the most restrictive. Defence in depth:

1. **Protected locations** (`safety::protected_paths`): `/System`, `/Library`,
   `/bin`, `/sbin`, `/usr`, `/private/var/db`, `~/Documents`, `~/Desktop`,
   `~/Pictures`, `~/Movies`, `~/Music`, `~/Library/Keychains`,
   `~/Library/Mail`, iCloud Drive, RustClean's own data, plus `/`, `~` and any
   ancestor of these. Matching is case-insensitive (APFS default).
2. **Browser rules** (`browser::engine`, one table of browsers in
   `browser::spec`): only allowlisted cache paths inside the browser's user
   data are cleanable; bookmarks, passwords, history, cookies,
   extensions, preferences, sessions, local storage etc. are always Protected.
   Only files are removed, never profile or user-data directories.
   Beyond this, every module gets the same content guard
   (`safety::content_guard`): database, VM-disk and Git files and
   key/credential-like paths (including Firefox `logins.json`/`key4.db`, SSH/cloud/GnuPG folders, `.env`, `.netrc`, `.npmrc`, Terraform state and Chromium `Login Data`/`Cookies`) are
   Protected wherever they appear, so a cache folder that happens to hold a
   `.sqlite` or `.db` file never offers it.
   Key/credential words are matched in the path below your home folder (a user name such as `keysmith` does not protect everything; maintainer sign-off 2026-12-18); database, VM, Git and credential-file rules match the whole path.
3. **Re-validation before removal** (`safety::validator`): absolute and
   normalised path; not a symlink; regular file; real path (symlinked parents
   resolved) inside an approved scan root and not protected (including the
   content guard above); unchanged since the
   scan (size, mtime, inode, device); not immutable/append-only; parent
   writable. Failures are skipped, never forced.
4. **Live warnings**: Chrome running, or build tools (cargo, npm, xcodebuild,
   …) running, are shown live; a real cleanup then needs an extra
   acknowledgement, re-checked at the moment of confirmation.
5. **Junk rules**: Apple caches (`com.apple.*` and known Apple names) are not
   scanned. Only reverse-DNS app caches and updater caches are Safe; other
   names are Review. Caches whose app is running (matched via `Info.plist`
   bundle IDs of running processes) are Review. Logs and crash reports newer
   than 7 days and temp files are Review.
6. **Developer rules**: a location is included only if removing *any subset*
   of its files is harmless, because a cleanup can stop part-way. Excluded for
   that reason: `~/.cargo/registry/src` and `~/.cargo/git` (a leftover
   `.cargo-ok` marker makes Cargo trust a partial tree), `~/go/pkg/mod`
   (read-only), the pnpm store (hard links), nvm/rustup installs, Xcode
   Archives.
7. **Docker rules**: nothing in Docker's disk image is touched. Every API
   removal uses `force=false`, so the daemon refuses running containers,
   images used by any container and volumes in use; RustClean also re-inspects
   each item first. Running containers and in-use images/volumes are
   Protected; unused volumes are Protected unless volume cleanup is enabled.
   Containers are removed before images; anonymous volumes are kept. Build
   cache is one aggregate "unused build cache" item (BuildKit prunes only
   records not in use). A real run requires an irreversibility
   acknowledgement.
8. **Duplicate rules**: when you confirm a cleanup or simulation, the copy
   being kept in each affected set is checked again; if it is gone or changed
   since the scan, that whole set is left in place.

Files: quarantine sessions live in
`~/Library/Application Support/RustClean/Quarantine/<session>/` with a
`manifest.jsonl` (`safety::restore_quarantine` restores without overwriting).
Every cleanup item, including dry runs, is logged to
`~/Library/Logs/RustClean/operations.jsonl`. The **Cleanup history** page only
reads that file (never creates or edits it): the last 8 MiB, with damaged or
edited lines counted and skipped, and control characters stripped before display.

## Smart Scan and Security

- **Smart Scan** runs the read-only scan of every tool you have not hidden,
  plus the security audit. Before it starts it lists what will be inspected;
  while it runs it shows each tool as running, done or unavailable with counts
  (no percentages), and *Cancel file scans* stops the file scans (Docker and
  the security check finish on their own). Results show each tool's Safe,
  Review, Unknown and Protected counts and a security overview, with links into
  each tool. It has no clean button. The total counts only Junk, Browser,
  Developer and Docker, because the other tools can list the same files.
- **Security** checks running executable paths and *login
  items and background agents* (macOS LaunchAgents/LaunchDaemons, Linux XDG
  autostart and systemd user units, Windows Startup folder and Run/RunOnce
  registry keys). It reports signals, not verdicts:
  missing programs (leftovers), programs in temporary/download/shared
  folders, hidden executables and startup entries, inline interpreter code (`sh -c`, `osascript -e`,
  `powershell -enc`, …) and download-and-execute patterns. Each signal is
  rated *Notice* or *Review*; the sidebar badge counts Review and higher.
  Opening one shows what was seen, why it matters, common harmless causes and
  the rule ID. Startup items and processes can only be revealed or have their
  path copied; only file-scan findings can be moved to Quarantine. Not checked:
  app signatures and notarization (macOS cannot verify a signature without
  possibly contacting Apple, and RustClean makes no network connections),
  browser extension permissions, privacy permissions.
  Different signals about the same program are shown together and counted
  once. They are marked *Look first* only when independent clues agree, for
  example a startup item that is both new and in a temporary folder. Several
  clues of the same kind, a program merely running, or a hidden toolchain
  folder never do that. It is still a reason to look, not a verdict.
  A startup definition that is a link (as Homebrew services can be), is not a
  regular file or is over 1 MiB is listed with that reason but not read. A link
  that points into a temporary, download, shared or hidden folder is marked for
  review, judged from the link's text alone.
  An optional in-app Activity watch compares process snapshots about every 15
  seconds. It can miss short-lived processes, stops when RustClean exits and
  never blocks execution.
- **Baseline.** The first security scan records your startup items (a hash of
  each definition and of the program it starts). Later scans mark items that
  are *new* or *changed*. The baseline changes only when you choose *Mark as
  reviewed* or *Reset baseline*; scanning again never accepts a change for
  you, and it never hides any other signal. If a definition or program cannot
  be read (a link, over the size limit, missing, or no full path), the item is
  shown as *not fully compared*, never as unchanged. Only the program named by
  the item is hashed: a script passed to an interpreter as an argument is not.
- **Ignore.** A startup or file-scan signal can be ignored. It leaves the
  counts and the badge, stays listed under *History*, and comes back if the
  file or program changes. It is not offered when the contents cannot be
  hashed, or for running processes. Ignoring never changes what can be
  quarantined.
- **Timeline.** New signals and your choices, at most 1000 entries from the
  last 30 days. It records rule IDs, paths and hashes, never command
  arguments or file contents.

These records live in a `security/` folder in RustClean's data folder
(`baseline.json`, `allowlist.json`, `timeline.jsonl`). They are not
tamper-proof: any program running as you can edit or delete them. A record
that is damaged, too large, a link or from a newer version is not used, and is
left as it is until you ask for a new one (the old file is renamed to
`*.corrupt-<time>`, not deleted).

```sh
cargo run -p rustclean-security --example persistence_audit   # read-only
cargo run -p rustclean-security --example security_report     # read-only, by rule ID; never writes the baseline
cargo run -p rustclean-security --example protection_status   # read-only
```

## Platform support

All OS-specific code lives in `crates/safety/src/platform.rs` (paths,
protected locations, file identity, lock flags, permissions, private file
creation, Windows path canonicalisation).

| | macOS | Linux | Windows |
|---|---|---|---|
| Builds (`cargo clippy`, 0 warnings) | ✅ tested + run | ✅ type-checked | ✅ type-checked (`x86_64-pc-windows-gnu`) |
| Trash | `NSFileManager` | freedesktop Trash | Recycle Bin |
| Junk | `~/Library/Caches`, Logs, crash reports, `$TMPDIR` | `~/.cache` (never shared `/tmp`) | crash dumps, DirectX shader cache, INetCache, `%TEMP%` |
| Chrome | ✅ | `~/.config/google-chrome`, `~/.cache/google-chrome` | `%LOCALAPPDATA%\Google\Chrome\User Data` |
| Edge, Brave, Vivaldi, Chromium, Arc | ✅ macOS only, unverified (Review only) | not supported | not supported |
| Developer caches | ✅ | ✅ (XDG paths) | ✅ (`%LOCALAPPDATA%` paths, NuGet) |
| Docker | OrbStack, Docker Desktop, Colima, Rancher | rootless, Podman, Docker Desktop, `/var/run/docker.sock` | named pipe `\\.\pipe\docker_engine` |
| Persistence audit | LaunchAgents/Daemons | XDG autostart, systemd user units | Startup folder, Run/RunOnce keys |
| App Caches | ✅ | ✅ | Electron caches in `%APPDATA%` only |
| System protection status | Gatekeeper, SIP, XProtect, firewall | ClamAV installed? | Security Center (`AntiVirusProduct`) via PowerShell |
| Wording | "Trash", "Reveal in Finder" | "Trash" | "Recycle Bin", "Show in Explorer"; local dates via Win32 |

Linux and Windows builds are type-checked only; they have not been run on
those systems yet. Path protection matching is case- and
Unicode-normalisation-insensitive everywhere; matching of *approved* cleanup
roots follows the platform (case-sensitive on Linux).

## Known limitations

- Space is only reclaimed after the Trash is emptied (or quarantine purged);
  the UI says so. Disk figures refresh every 3 s, so emptying the Trash
  outside RustClean shows up without a restart. Quarantine has restore and confirmed purge controls.
- Moving a very large number of files to the Trash is sequential and can take
  minutes; progress and cancel are shown.
- A small time-of-check/time-of-use window remains between validation and
  the move; mitigated by validating the resolved path immediately before it.
- Generic "file in use" detection is not implemented; Chrome-running detection
  covers the Chrome cleaner.
- Path matching is ASCII case-insensitive; Unicode normalisation differences
  are not folded.
- Dependencies are pinned to versions supporting Rust 1.92–1.94 (eframe 0.35,
  sysinfo 0.38); newer releases require Rust 1.95.
- Not yet implemented: tool-driven cleanup (`brew cleanup`, `pnpm store
  prune`, `go clean -modcache`, `rustup toolchain uninstall`, `xcrun simctl
  delete unavailable`), emptying the Trash and Docker Desktop leftover
  detection (both need Full Disk Access onboarding), root-owned system
  caches/logs (need a privileged helper), and `/var/folders/…/C` caches.
- "Running app" matching for caches is heuristic (bundle ID / name); it errs
  towards Review.
- Docker "selectable" totals include images freed only if their stopped
  containers are removed too; Docker's own reclaimable estimate is shown
  alongside.
