//! App Caches: one group per app (the category), largest first.

use std::path::Path;

use egui_phosphor::regular as icon;
use rustclean_core::Candidate;

use super::{GroupBy, ModuleView, PLAIN, Place};
use crate::widgets;

pub(super) const VIEW: ModuleView = ModuleView {
    group_by: Some(GroupBy {
        open_by_default: false,
        place,
        detail,
        copies: false,
    }),
    facts: &["“In use” means the app was running during the scan. Quit it and rescan."],
    categories_title: "APPS",
    all_categories: "All apps",
    ..PLAIN
};

fn place(c: &Candidate) -> Place {
    Place {
        section: None,
        key: c.category.clone(),
        title: c.category.clone(),
        // No app icons are available, so every app gets the same one.
        icon: icon::APP_WINDOW,
    }
}

/// Location and the kind of cache (the first part of the file's source).
fn detail(files: &[&Candidate], home: &Path) -> String {
    let kinds = super::distinct(
        files
            .iter()
            .filter_map(|c| c.context.as_deref())
            .filter_map(|c| c.split(" · ").next()),
    );
    let location = super::location(files, home);
    if kinds.is_empty() {
        location
    } else {
        format!("{location} · {}", widgets::display_text(&kinds.join(", ")))
    }
}
