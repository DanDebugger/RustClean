# Schema: node types for this map

| `type:` | Lives at | Carries |
|---|---|---|
| object | `objects/<cluster>/<slug>.md` | a durable type, trait or crate: shape, why, Hits / Does not hit |
| process | `processes/<slug>.md` | a movement that runs: steps with citations, `consumes` / `produces` |

Labels: `type`, `cluster`, `universe` (live / leftover / ghost), `status` (stub / verified / stale), `verified` (date + commit, only when status is verified), `entity` (owning source file).

Naming: kebab-case slugs. Links are relative markdown links, not wikilinks (this is not an Obsidian vault). Generated `_index.md` files are never hand-edited.
