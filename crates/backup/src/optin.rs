//! Which left-out items the user may opt in to. The plan lists everything it
//! left out with a reason; only sensitive, key, credential, database and
//! VM-disk items can be chosen again, never an unreadable or oddly named one.

use std::path::{Path, PathBuf};

use rustclean_safety::content_guard;

use crate::manifest::RootInfo;
use crate::sensitive::SensitiveList;

/// The plain reason `path` is sensitive, if it is. Uses the same two checks
/// as the plan (`<label>/<path inside the folder>` for the shared guard, the
/// absolute path for the backup-only list), so an item is offered for opt-in
/// exactly when the plan left it out for that reason.
pub fn sensitive_reason(list: &SensitiveList, roots: &[RootInfo], path: &Path) -> Option<String> {
    let rel = roots.iter().find_map(|root| {
        // The typed folder, or where it really leads (the plan lists paths
        // in their resolved form).
        let inside = path.strip_prefix(&root.original).ok().or_else(|| {
            let resolved =
                crate::paths::resolve_through_existing(Path::new(&root.original)).ok()?;
            path.strip_prefix(resolved).ok()
        })?;
        let mut rel = PathBuf::from(&root.label);
        rel.push(inside);
        Some(rel)
    });
    rel.and_then(|rel| content_guard::content_protection_reason(&rel))
        .or_else(|| list.reason(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_names_are_sensitive_and_documents_are_not() {
        let list = SensitiveList::for_home(Path::new("/home/a"));
        let roots = [RootInfo {
            label: "work".into(),
            original: "/home/a/work".into(),
        }];
        assert!(sensitive_reason(&list, &roots, Path::new("/home/a/work/.env")).is_some());
        assert!(sensitive_reason(&list, &roots, Path::new("/home/a/.ssh/id_rsa")).is_some());
        assert!(sensitive_reason(&list, &roots, Path::new("/home/a/work/notes.txt")).is_none());
        assert!(sensitive_reason(&list, &roots, Path::new("/home/a/work/app.sqlite")).is_some());
    }
}
