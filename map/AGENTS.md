# Map: entry

A system map of RustClean's code. The source stays the truth; cards cite it with `path:line` and never replace it. Start at [CONTEXT.md](CONTEXT.md) for how to walk.

| Folder | Holds |
|---|---|
| [objects/safety/](objects/safety/_index.md) | the types that decide what may be removed |
| [objects/scanning/](objects/scanning/_index.md) | the types that describe and find candidates |
| [objects/modules/](objects/modules/_index.md) | one card per feature crate (stubs until filled) |
| [processes/](processes/_index.md) | movements that really run |
| [effects/CONTEXT.md](effects/CONTEXT.md) | "if you change X, open these cards" |
| [_meta/schema.md](_meta/schema.md) | the closed set of node types |

## Names that collide

| Product word | Code |
|---|---|
| "Safe / Review / Unknown / Protected" label | `core::SafetyClass` (`crates/core/src/classifier.rs:15`) |
| "Trash" / "Recycle Bin" | `safety::RemovalMethod::Trash` via `TrashRemover`; UI text comes from `widgets::trash_name()` |
| "Quarantine" | `safety::QuarantineRemover`, a RustClean-owned folder with a manifest; not the OS Trash |
| "Plan" | `CleanupPlan` (unapproved) vs `ApprovedPlan` (user confirmed) |
| "Module" / "tool" | `core::CleanupModule` implementors in feature crates |
