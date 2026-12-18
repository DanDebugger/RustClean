---
type: object
cluster: modules
universe: live
status: verified
verified: 2026-12-18 @ c63043a
entity: crates/monitor/src
description: Read-only memory sampler on a background thread, plus an identity-checked polite quit of regular macOS apps.
---

# monitor

Memory readings and a polite "ask this app to quit". It is not a `CleanupModule` and touches no files. It shipped in v0.2.0.

## Why this shape

The OS owns the file cache, so the crate only reads memory and never tries to free it (`crates/monitor/src/lib.rs:1`).

Quitting an app is the one thing here that acts on something the user owns, so it is narrow. The app list is fixed when sampled, but a quit happens later. Between those, the process could end and its PID could be reused. So `quit_app` looks the process up again and compares its start time, owner and kind before it asks the app to close. It never sends a signal; it asks AppKit to terminate, as the app's own Quit menu would. If the app is unsaved, the app itself decides what to do.

The OS-specific code (Mach memory counters, `sysctl` pressure, AppKit) stays inside this crate under `cfg`, not in `safety::platform`, as [docs/CLAUDE.md](../../../docs/CLAUDE.md) records. Other platforms get plain `sysinfo` numbers, `Pressure::Unknown` and no quit.

## Shape

- Types: `AppMemory` (has `pid` and `start_time`), `QuitOutcome`, `Pressure`, `MemorySnapshot`, `Cadence`: `crates/monitor/src/lib.rs:12`, `:21`, `:30`, `:38`, `:49`
- `Monitor::start` spawns one named thread (`:63`); `set_cadence` (`:134`) switches Fast, Slow or Paused; dropping the `Monitor` stops and joins the thread (`:185`)
- History keeps at most 300 samples and drops any older than 300 seconds (`:175`)
- App list: `collect_apps` (`:260`). Only the current user's processes (`:266`), never RustClean itself, and on macOS only regular GUI apps that are not `com.apple.*` (`regular_app`, `:327`). Helper processes add their memory to the outer `.app` (`app_root`, `:305`). `quittable` is true only on macOS (`:280`).
- Quit: `quit_app` (`:345`) refuses a non-quittable app; reports `Closed` if the PID is gone; reports `Changed` if the start time, owner, own PID or app kind no longer match (`:359`); only then calls `polite_quit` (`:385`), which uses `NSRunningApplication::terminate` and returns `Requested` or `Refused`. Other platforms always return `Refused` (`:399`).
- `quit_status` (`:370`) checks the same PID and start time later and never signals.
- macOS-only reads: pressure `:195`, memory parts `:226`; the AppKit dependency is macOS-only (`crates/monitor/Cargo.toml:13`)
- Tests: history bound `:406`, helper folds into outer bundle `:438`, a missing PID never receives a quit `:449`

## Connected to

- **owns:** the sampler thread, the app list and the quit check
- **owned-by:** `crates/app` (Memory page, Dashboard, `Loaded`)
- **joins:** the operation log: the app writes each quit through `OperationLog::record_quit_app` (`crates/app/src/memory_page.rs:398`), not this crate
- **looks-like-but-is-not:** [Cleaner](../safety/cleaner.md). Quitting an app is not removal, so it has no plan, and the palette may not offer it (docs/CLAUDE.md "Keyboard and focus")

## If you change this

- **Hits:** the Memory page (`crates/app/src/memory_page.rs`): the quit confirmation dialog (`:347`), the outcome messages (`:119`), the delayed re-check (`:103`) and its tests; the Dashboard pressure card (`crates/app/src/dashboard.rs:154`) and the nav badge (`crates/app/src/app.rs:180`); the cadence rule (`app.rs:384`: Paused when minimized, Fast only on Memory); the `memory_live` example; README (Memory row, module list).
- A new `QuitOutcome` variant needs a message in `memory_page.rs:119` and a thought for what the log records.
- Weakening any of the identity checks in `quit_app` (start time, owner, `regular_app`) removes the guard against PID reuse. Keep the "refuse unless proven the same app" direction.
- `pressure` and `memory_parts` read raw OS counters inside `unsafe`; change them only on a real Mac and check the example's output.
- **Does not hit:** the cleanup flow, `core`, `safety`, protected paths or any scan page.

## Surfaces

| Surface | Role |
|---|---|
| `crates/app/src/app.rs:56`, `:490` | holds the `Monitor` and starts it (only when the Memory page is visible) |
| `crates/app/src/memory_page.rs` | shows readings and top apps; confirms and calls `quit_app` and `quit_status`; logs the outcome |
| `crates/app/src/dashboard.rs:154` | reads the latest pressure sample |
| `crates/monitor/examples/memory_live.rs` | read-only, samples for five seconds |

## See

- Source: `crates/monitor/src/lib.rs`
- [SYSTEM_DESIGN](../../../docs/SYSTEM_DESIGN.md), the memory monitor section
