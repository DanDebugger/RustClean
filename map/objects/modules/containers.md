---
type: object
cluster: modules
universe: live
status: verified
verified: 2026-12-18 @ c63043a
entity: crates/containers/src
description: Docker cleanup through the local Docker Engine API (bollard): endpoint discovery, usage classification, its own DockerPlan and executor. Not a CleanupModule; removals are irreversible and force is always false.
---

# containers (Docker)

Scans a local Docker engine for stopped containers, unused images, build cache and (opt-in) unused volumes, and removes the ones the user selects. It is **not** a `CleanupModule` and does not use `core::Cleaner`: it has its own scan, plan and executor, because Docker's data lives inside a VM disk image that RustClean must never touch (rule 9).

## Why this shape

Everything goes through the engine API, so Docker keeps its own consistency. Every removal sets `force = false`, so the daemon itself refuses running containers, images in use and volumes in use (`crates/containers/src/lib.rs:346`, `:363`, `:379`). Docker has no Trash: removals cannot be undone, so a real run needs an explicit acknowledgement before a plan can be approved (rules 9 and 10).

Tokio stays inside this crate. The public functions are plain blocking calls that build a current-thread runtime and `block_on` (`lib.rs:47`, `:104`, `:259`), so the egui app and every other crate stay synchronous. Only this crate lists `tokio` and `bollard` (workspace `Cargo.toml:33`, `:34`).

Classification is conservative and done from the engine's own numbers (`classify.rs:3`): anything running, or any image or volume with a user, is Protected; stopped containers and tagged unused images are Review; only dangling images and unused build cache are Safe. Unused volumes are Protected until the user turns volume cleanup on, then Review, because they may hold databases. Missing data reads as "in use" (`classify.rs:224`, `:261`).

## Shape

- Endpoints: `discover_endpoints` `crates/containers/src/endpoint.rs:79` keeps only local Unix sockets (macOS, Linux) or the named pipe (Windows) and lists each real file once. `DOCKER_HOST` counts only if it is `unix://` or `npipe://`; a `tcp://` value is ignored (`:19`). This is how rule 8 is kept.
- `connect` `lib.rs:54` negotiates the version and pings with a 10 s timeout; the API timeout is `API_TIMEOUT_SECS` `:35`. Failures are `DockerError` `:37`.
- `scan(endpoint, allow_volumes)` `lib.rs:103` is read-only: one verbose disk-usage call, then `classify_usage` (pure, tested without Docker) `classify.rs:109`. `ItemKind` is ordered containers, images, volumes, build cache: `classify.rs:25`.
- Build cache is one aggregate item, `Safe`, only if some records are neither in use nor shared: `classify.rs:256`.
- `DockerPlan::from_selection` drops non-selectable items and sorts containers first: `lib.rs:182`. `approve` returns `ApprovedDockerPlan` (nothing selected, unacknowledged Review items, or a real run without the irreversibility tick are errors): `:220`. A dry run needs no irreversibility acknowledgement.
- `execute` `lib.rs:252` skips everything after a cancel (`:263`) and writes one operation-log line per item with method `DockerApi` and path `docker://<runtime>/<kind>/<id>`: `:277`, `:283`.
- `process` `lib.rs:311` re-checks each item on the live engine: containers must not be running, paused or restarting (`:332`); images and volumes are inspected for existence; 404 becomes "no longer exists" and 409 becomes "in use", both Skipped (`:312`). Build cache runs `prune_build` (`:390`), which BuildKit limits to records not in use.
- Tests: ordering and unselectable items `lib.rs:417`, irreversible acknowledgement `:434`, Review acknowledgement `:447`; classification fixture `classify.rs:303`; discovery `endpoint.rs:95` (macOS only).

Citations are relative to `crates/containers/src/` unless they start with `crates/`.

## Connected to

- **owns:** discovery, classification, `DockerPlan` and `ApprovedDockerPlan`, the executor
- **owned-by:** `crates/app` (Docker page, Smart Scan)
- **joins:** `core::OperationLog`, `Progress`, `SafetyClass` (this crate depends on `core` only, not on `safety`); [SafetyClass](../safety/safety-class.md); [OperationLog](../safety/operation-log.md)
- **looks-like-but-is-not:** [Cleaner](../safety/cleaner.md) and [ApprovedPlan](../safety/approved-plan.md). `ApprovedDockerPlan` is a separate type with its own `approve`; it cannot reach files, and `Cleaner` cannot reach Docker. The two are not interchangeable.

## If you change this

- **Hits:**
  - The Docker page: scan, selection, confirmation dialog, the `approve` and `execute` calls (`crates/app/src/docker_page.rs:277`, `:1247`, `:1263`) and its grouped sections (`crates/app/src/docker_page/sections.rs:5`). A new `ItemKind` or class needs a section and label there.
  - Smart Scan and the Dashboard read the page's summary (`crates/app/src/smart_scan.rs:105`, `crates/app/src/dashboard.rs:210`); Docker counts toward the headline estimate (`smart_scan.rs:69`).
  - Screenshot and view fixtures that build `DockerReport` by hand (`crates/app/src/ui_snapshots.rs:89`, `crates/app/src/docker_page/view_tests.rs:5`, `crates/app/src/smart_scan.rs:726`).
  - The operation-log line (`docker://` path, `DockerApi` method, `lib.rs:277`, `:286`) shares the log with file cleanups; see [OperationLog](../safety/operation-log.md) before changing it.
  - The `docker_dry_run` example, the README module row, platform table and "Docker rules", and SYSTEM_DESIGN.
- Never add `force = true`, a non-local endpoint, or a path that touches Docker's disk image. Never lower an item's class; changing a Protected rule needs maintainer sign-off.
- Keep `tokio` out of every other crate's dependencies.
- **Does not hit:** `core::Cleaner`, `PathValidator`, Trash and quarantine (none apply to API removals); [ProtectionRules](../safety/protection-rules.md).

## Surfaces

| Surface | Role |
|---|---|
| `crates/app/src/docker_page.rs` | discovers endpoints (`:82`), scans (`:277`), builds the plan (`:1111`), approves and executes on a worker job (`:1247`) |
| `crates/app/src/docker_page/sections.rs` | groups items by kind, presentation only |
| `crates/app/src/smart_scan.rs:105` | reads the Docker summary |
| `crates/containers/examples/docker_dry_run.rs` | read-only scan, then a dry run of Safe items |

## See

- Source: `crates/containers/src`
- [SYSTEM_DESIGN](../../../docs/SYSTEM_DESIGN.md)
