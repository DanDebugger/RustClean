//! Module-specific views: how a page groups and labels what its scan found.
//!
//! Presentation only. A view reads existing [`Candidate`] fields (category,
//! context, reason, path, class); it never changes a class and never adds a
//! file. Selection and cleanup stay in [`ScanPage`](super::ScanPage).

use std::path::{Path, PathBuf};

use rustclean_core::Candidate;

use crate::widgets;

mod app_caches;
mod browser;
mod developer;
mod duplicates;
mod grouping;
mod junk;
mod large_files;
mod leftovers;
pub(super) mod rows;
#[cfg(test)]
mod tests;

pub(super) use grouping::{Arranged, Grouping, Row};

/// What one page shows differently from a plain file list.
pub(super) struct ModuleView {
    /// `None` is a flat list.
    pub group_by: Option<GroupBy>,
    /// Title of the collapsible "What this scans" line, and a shorter one for
    /// narrow windows. It takes no height beyond what that line already had.
    pub about: &'static str,
    pub about_short: &'static str,
    /// Shown first when that line is opened.
    pub facts: &'static [&'static str],
    /// Heading of the category list, and the "no filter" dropdown entry.
    pub categories_title: &'static str,
    pub all_categories: &'static str,
    /// A word about one file, shown with its folder.
    pub tag: fn(&Candidate) -> Option<Tag>,
}

/// How files are put into groups.
pub(super) struct GroupBy {
    /// Card-like views start closed, so every group is seen at once.
    pub open_by_default: bool,
    pub place: fn(&Candidate) -> Place,
    /// Second line of a group, from all its files and the home folder.
    pub detail: fn(&[&Candidate], &Path) -> String,
    /// Groups are sets of copies: show total and reclaimable size.
    pub copies: bool,
}

/// Where one file belongs.
pub(super) struct Place {
    /// Heading above related groups.
    pub section: Option<Heading>,
    /// Identifies the group within its section.
    pub key: String,
    pub title: String,
    pub icon: &'static str,
}

#[derive(Clone, Debug)]
pub(super) struct Heading {
    pub title: String,
    pub icon: &'static str,
}

pub(super) struct Tag {
    pub text: &'static str,
    /// The one copy a duplicate set keeps: shown as a badge too.
    pub kept: bool,
}

fn no_tag(_: &Candidate) -> Option<Tag> {
    None
}

const PLAIN: ModuleView = ModuleView {
    group_by: None,
    about: "What this scans",
    about_short: "What this scans",
    facts: &[],
    categories_title: "CATEGORIES",
    all_categories: "All categories",
    tag: no_tag,
};

/// The view of a page, by its [`ScanPage`](super::ScanPage) id.
pub(super) fn for_page(id: &str) -> &'static ModuleView {
    match id {
        "junk" => &junk::VIEW,
        "appcache" => &app_caches::VIEW,
        "chrome" | "edge" | "brave" | "vivaldi" | "chromium" | "arc" => &browser::VIEW,
        "developer" => &developer::VIEW,
        "large" => &large_files::VIEW,
        "dupes" => &duplicates::VIEW,
        "leftovers" => &leftovers::VIEW,
        _ => &PLAIN,
    }
}

/// The folder the files were found under: the single scan folder, or the
/// closest folder that holds all of them. Untrusted, so sanitised.
fn location(members: &[&Candidate], home: &Path) -> String {
    let mut roots: Vec<&Path> = members.iter().map(|c| c.target_root.as_path()).collect();
    roots.sort_unstable();
    roots.dedup();
    let Some(first) = roots.first() else {
        return String::new();
    };
    let mut common = PathBuf::from(first);
    for r in &roots[1..] {
        while !r.starts_with(&common) {
            if !common.pop() {
                break;
            }
        }
    }
    // "Everything is somewhere in your home folder" says nothing.
    if roots.len() > 1 && (common == home || common.components().count() <= 1) {
        return format!("{} locations", roots.len());
    }
    widgets::display_text(&widgets::tilde_path(&common, home))
}

/// Distinct values in first-seen order.
fn distinct<'a>(values: impl Iterator<Item = &'a str>) -> Vec<&'a str> {
    let mut out: Vec<&str> = Vec::new();
    for v in values {
        if !out.contains(&v) {
            out.push(v);
        }
    }
    out
}
