//! App Leftovers: grouped by bundle ID, each file labelled with the kind of
//! `~/Library` folder it is in.

use std::path::{Component, Path};

use egui_phosphor::regular as icon;
use rustclean_core::{Candidate, SafetyClass};

use super::{GroupBy, ModuleView, PLAIN, Place, Tag};
use crate::widgets;

pub(super) const VIEW: ModuleView = ModuleView {
    group_by: Some(GroupBy {
        open_by_default: true,
        place,
        detail,
        copies: false,
    }),
    about: "What this scans · data of apps that no longer appear to be installed",
    about_short: "Data of removed apps",
    facts: &[
        "An ID is listed when no installed app from the same developer was found. That can be wrong, so check before removing.",
    ],
    tag,
    ..PLAIN
};

/// Whether a group key is a plain bundle ID, so that App Caches can look for
/// its folders (it checks the form again) ("Unknown ID" and other text are not).
pub(in crate::scan_page) fn is_bundle_id(key: &str) -> bool {
    key.contains('.') && !key.contains(char::is_whitespace)
}

/// From the path under `Library`; `None` for anywhere else.
pub(super) fn folder_kind(path: &Path) -> Option<&'static str> {
    let mut parts = path.components().filter_map(|c| match c {
        Component::Normal(n) => n.to_str(),
        _ => None,
    });
    parts.find(|p| *p == "Library")?;
    Some(match parts.next()? {
        "Application Support" => "Application Support",
        "Preferences" => "Preferences",
        "Logs" => "Logs",
        "Saved Application State" => "Saved State",
        "HTTPStorages" => "HTTPStorages",
        "WebKit" => "WebKit",
        _ => return None,
    })
}

fn place(c: &Candidate) -> Place {
    let id = c.context.clone().unwrap_or_else(|| "Unknown ID".into());
    Place {
        section: None,
        key: id.clone(),
        title: id,
        icon: icon::APP_WINDOW,
    }
}

/// The scan's own explanation of why the ID is listed (first, so it is not
/// the part cut off), and which folders.
fn detail(files: &[&Candidate], _: &Path) -> String {
    let kinds = super::distinct(files.iter().filter_map(|c| folder_kind(&c.target_root)));
    // A protected file's reason is about that file, not about the app.
    let why = files
        .iter()
        .filter(|c| c.class != SafetyClass::Protected)
        .find_map(|c| c.reason.as_deref());
    let mut parts = vec!["Bundle ID".to_string()];
    parts.extend(why.map(widgets::display_text));
    parts.push(kinds.join(", "));
    parts.join(" · ")
}

fn tag(c: &Candidate) -> Option<Tag> {
    folder_kind(&c.target_root).map(|text| Tag { text, kept: false })
}
