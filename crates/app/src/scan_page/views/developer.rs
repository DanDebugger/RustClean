//! Developer Cleaner: one card per tool cache, under its ecosystem.

use std::path::Path;

use egui_phosphor::regular as icon;
use rustclean_core::Candidate;

use super::{GroupBy, Heading, ModuleView, PLAIN, Place};
use crate::widgets;

pub(super) const VIEW: ModuleView = ModuleView {
    group_by: Some(GroupBy {
        open_by_default: false,
        place,
        detail,
        copies: false,
    }),
    about: "What this scans · caches only, not your installed toolchains",
    about_short: "Caches only, not toolchains",
    facts: &[
        "These are download and build caches. Installed toolchains, SDKs and your projects are not listed.",
    ],
    categories_title: "TOOLS",
    all_categories: "All tools",
    ..PLAIN
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Ecosystem {
    Rust,
    JavaScript,
    Apple,
    Python,
    Go,
    Java,
    Other,
}

impl Ecosystem {
    pub fn label(self) -> &'static str {
        match self {
            Ecosystem::Rust => "Rust & Cargo",
            Ecosystem::JavaScript => "JavaScript & Node.js",
            Ecosystem::Apple => "Apple Development",
            Ecosystem::Python => "Python",
            Ecosystem::Go => "Go",
            Ecosystem::Java => "Java",
            Ecosystem::Other => "Other",
        }
    }

    fn icon(self) -> &'static str {
        match self {
            Ecosystem::Rust => icon::GEAR,
            Ecosystem::JavaScript => icon::FILE_JS,
            Ecosystem::Apple => icon::APPLE_LOGO,
            Ecosystem::Python => icon::FILE_PY,
            Ecosystem::Go => icon::CODE,
            Ecosystem::Java => icon::COFFEE,
            Ecosystem::Other => icon::PACKAGE,
        }
    }
}

/// Every category `rustclean_junk`'s developer module can emit, on any
/// platform. A test fails when that list gains one that is missing here.
pub(super) fn known(category: &str) -> Option<Ecosystem> {
    use Ecosystem::*;
    Some(match category {
        "Cargo registry cache" => Rust,
        "npm cache"
        | "Yarn cache"
        | "pnpm metadata cache"
        | "node-gyp headers"
        | "TypeScript cache"
        | "Prisma engines" => JavaScript,
        "Xcode DerivedData"
        | "Simulator caches"
        | "Xcode device support"
        | "CocoaPods cache"
        | "Swift PM cache" => Apple,
        "pip cache" | "uv cache" => Python,
        "Go build cache" => Go,
        "Gradle caches" | "Gradle wrappers" | "Maven repository" => Java,
        // Used from several languages, or none of the above.
        "Homebrew downloads" | "Playwright browsers" | "Composer cache" | "NuGet cache" => Other,
        _ => return None,
    })
}

pub(super) fn ecosystem(category: &str) -> Ecosystem {
    known(category).unwrap_or(Ecosystem::Other)
}

fn place(c: &Candidate) -> Place {
    let e = ecosystem(&c.category);
    Place {
        section: Some(Heading {
            title: e.label().into(),
            icon: e.icon(),
        }),
        key: c.category.clone(),
        title: c.category.clone(),
        icon: e.icon(),
    }
}

/// The folders this tool's files came from (each file's source).
fn detail(files: &[&Candidate], _: &Path) -> String {
    let mut sources = super::distinct(files.iter().filter_map(|c| c.context.as_deref()));
    sources.sort_unstable();
    let more = sources.len().saturating_sub(2);
    sources.truncate(2);
    let mut text = widgets::display_text(&sources.join(", "));
    if more > 0 {
        text.push_str(&format!(" and {more} more"));
    }
    text
}
