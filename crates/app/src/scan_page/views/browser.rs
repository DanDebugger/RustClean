//! Browser Cleaner (Chrome and the other browsers in the table): profile,
//! then cache category.

use std::path::Path;

use egui_phosphor::regular as icon;
use rustclean_core::Candidate;

use super::{GroupBy, Heading, ModuleView, PLAIN, Place};

/// What the browser classifier protects (for every browser), in plain words.
/// A test checks each against the real rules.
pub(super) const NEVER_REMOVED: &str = "Never removed: bookmarks, saved passwords, history, cookies, extensions, preferences, open sessions, site storage, sync data and autofill data.";

pub(super) const VIEW: ModuleView = ModuleView {
    group_by: Some(GroupBy {
        open_by_default: true,
        place,
        detail,
        copies: false,
    }),
    about: "What this scans · never your passwords, cookies, bookmarks or history",
    about_short: "Never passwords or cookies",
    facts: &[NEVER_REMOVED],
    ..PLAIN
};

fn place(c: &Candidate) -> Place {
    // Caches outside any profile (shaders, logs) have no context.
    let profile = match &c.context {
        Some(p) => format!("Profile: {p}"),
        None => "Shared by all profiles".into(),
    };
    Place {
        section: Some(Heading {
            title: profile,
            icon: if c.context.is_some() {
                icon::USER_CIRCLE
            } else {
                icon::GLOBE
            },
        }),
        key: c.category.clone(),
        title: c.category.clone(),
        icon: icon::FOLDER_SIMPLE,
    }
}

fn detail(files: &[&Candidate], home: &Path) -> String {
    super::location(files, home)
}
