//! Large Files: a flat list, sortable, filtered by kind of file.
//!
//! The module's categories are already the kinds (`file_kind`), so the
//! category filter is the kind filter; this view names it that way and shows
//! each file's kind.

use rustclean_core::Candidate;

use super::{ModuleView, PLAIN, Tag};

pub(super) const VIEW: ModuleView = ModuleView {
    categories_title: "FILE KINDS",
    all_categories: "All file kinds",
    tag,
    ..PLAIN
};

fn tag(c: &Candidate) -> Option<Tag> {
    Some(Tag {
        text: rustclean_storage::file_kind(&c.path),
        kept: false,
    })
}
