//! Duplicate Finder: one group per set of identical files.
//!
//! The finder keeps the oldest copy of each set (by modification date; ties
//! go to the shortest path) and marks it Protected, so no action can select
//! every copy. There is no way to choose another keeper.

use std::path::Path;

use egui_phosphor::regular as icon;
use rustclean_core::{Candidate, SafetyClass};

use super::{GroupBy, ModuleView, PLAIN, Place, Tag};

pub(super) const KEPT: &str = "Kept: oldest copy";

pub(super) const VIEW: ModuleView = ModuleView {
    group_by: Some(GroupBy {
        open_by_default: true,
        place,
        detail,
        copies: true,
    }),
    about: "What this scans · one copy of every set is always kept",
    about_short: "One copy is always kept",
    facts: &[
        "Copies are matched by content. The oldest copy of each set (by modification date) is kept and cannot be selected.",
    ],
    tag,
    ..PLAIN
};

/// The set label is "Set 3 · 2 copies · 1.0 MB"; the count and size are
/// recomputed from the files, which change after a cleanup.
fn place(c: &Candidate) -> Place {
    let label = c.context.clone().unwrap_or_else(|| "Set".into());
    let title = label.split(" · ").next().unwrap_or(&label).to_string();
    Place {
        section: None,
        key: label,
        title,
        icon: icon::COPY_SIMPLE,
    }
}

fn detail(_: &[&Candidate], _: &Path) -> String {
    "Contents match (BLAKE3)".into()
}

fn tag(c: &Candidate) -> Option<Tag> {
    (c.class == SafetyClass::Protected).then_some(Tag {
        text: KEPT,
        kept: true,
    })
}
