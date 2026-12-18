# Map: how to walk

Read order for a change: the card for the type you touch, then its **If you change this** section, then [effects/CONTEXT.md](effects/CONTEXT.md). Open at most those; do not load the whole `objects/` tree.

## Universes

| Universe | Meaning here |
|---|---|
| live | in force on `main` at the commit a card cites |
| leftover | present but not the main path |
| ghost | named or filed, not wired |

The v0.2 work (`crates/monitor`, `app::prefs`, `app::motion`, `app::palette`, `app::shortcuts`, `storage::overview`, `security::local_scan`, `security::process_audit`) shipped in v0.2.0 (`c63043a`) and is `universe: live`. Its design is in [docs/SYSTEM_DESIGN.md](../docs/SYSTEM_DESIGN.md).

## Status

A card's `status:` is `stub`, `verified` (with `verified:` date and commit, and citations re-checked against source) or `stale`. Indexes (`_index.md`) are generated: `python -I map/_tools/index.py map/objects/safety` etc. Links: `python -I map/_tools/links.py`.

## Source of truth

The code wins over any card; the safety rules in [docs/CLAUDE.md](../docs/CLAUDE.md) win over any card's description of them.
