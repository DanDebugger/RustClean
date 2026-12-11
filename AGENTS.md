# RustClean: agent entry

Desktop disk cleaner in Rust (egui). Its main job is to never remove something the user needs. This file only routes; it holds no content.

## Where things live

| Path | What it holds |
|---|---|
| `crates/` | the code: `safety` → `core` → feature crates → `app` (one-way dependencies) |
| `docs/CLAUDE.md` | contributor guide: **safety rules**, commands, conventions, definition of done |
| `docs/SYSTEM_DESIGN.md` | architecture and cleanup lifecycle |
| `README.md` | features, safety model, platform support |
| `map/` | the system map: what each noun is and what else moves when you change it |
| `scripts/` | `release.sh`, `make_icons.py` |
| `design/`, `dist/`, `target/` | git-ignored; not source |

## Route by task

| If you are | Go to |
|---|---|
| changing anything that removes, validates or classifies files | [docs/CLAUDE.md](docs/CLAUDE.md) safety rules, then [map/effects/CONTEXT.md](map/effects/CONTEXT.md) |
| asking "what is X / what else moves if I change X" | [map/AGENTS.md](map/AGENTS.md) |
| adding a cleanup module | [docs/CLAUDE.md](docs/CLAUDE.md) "Adding a cleanup module" |
| running checks or examples | [docs/CLAUDE.md](docs/CLAUDE.md) "Commands" |
| looking for the design of a feature | [docs/SYSTEM_DESIGN.md](docs/SYSTEM_DESIGN.md) |

## Commands

`/icm-plan` → you approve → `/icm-implement` → `/icm-review` → `/icm-sync`. Each is defined in `.claude/commands/`.

## The one rule

Nothing is deleted outright, and only `core::Cleaner` removes files, from an `ApprovedPlan`. The full list is in [docs/CLAUDE.md](docs/CLAUDE.md); do not copy it elsewhere.
