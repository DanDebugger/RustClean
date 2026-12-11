//! Junk Cleaner: one group per category.

use std::path::Path;

use egui_phosphor::regular as icon;
use rustclean_core::Candidate;
use rustclean_junk::junk::{
    APP_CACHES, CRASH_REPORTS, INSTALLERS, LOGS, TEMP_FILES, UPDATER_CACHES,
};

use super::{GroupBy, ModuleView, PLAIN, Place};

pub(super) const VIEW: ModuleView = ModuleView {
    group_by: Some(GroupBy {
        open_by_default: false,
        place,
        detail,
        copies: false,
    }),
    ..PLAIN
};

fn category_icon(category: &str) -> &'static str {
    match category {
        APP_CACHES => icon::STACK,
        UPDATER_CACHES => icon::ARROWS_CLOCKWISE,
        LOGS => icon::FILE_TEXT,
        CRASH_REPORTS => icon::BUG,
        TEMP_FILES => icon::CLOCK,
        INSTALLERS => icon::DOWNLOAD_SIMPLE,
        _ => icon::FOLDER_SIMPLE,
    }
}

fn place(c: &Candidate) -> Place {
    Place {
        section: None,
        key: c.category.clone(),
        title: c.category.clone(),
        icon: category_icon(&c.category),
    }
}

fn detail(files: &[&Candidate], home: &Path) -> String {
    format!("from {}", super::location(files, home))
}
