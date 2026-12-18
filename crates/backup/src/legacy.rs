//! Notes about older selection files.

use crate::fsutil::read_capped;
use crate::selection::SelectionStore;

/// True while the selection file is still the old format (version 1) and
/// listed files included on purpose. Loading it drops those items, because
/// they were not tied to a drive; the next save writes the new format, after
/// which this is false. Read-only.
pub fn dropped_v1_opt_ins(store: &SelectionStore) -> bool {
    let Ok(bytes) = read_capped(&store.path(), 16 * 1024 * 1024) else {
        return false;
    };
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return false;
    };
    value.get("version").and_then(|v| v.as_u64()) == Some(1)
        && value
            .get("sensitive_opt_ins")
            .and_then(|v| v.as_array())
            .is_some_and(|a| !a.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_old_file_with_included_items_counts() {
        let t = tempfile::tempdir().unwrap();
        let store = SelectionStore::new(t.path());
        assert!(!dropped_v1_opt_ins(&store));
        std::fs::create_dir_all(store.dir()).unwrap();
        let write = |text: &str| std::fs::write(store.path(), text).unwrap();
        write(r#"{"version":1,"roots":["/a"],"sensitive_opt_ins":["/a/.env"]}"#);
        assert!(dropped_v1_opt_ins(&store));
        write(r#"{"version":1,"roots":["/a"],"sensitive_opt_ins":[]}"#);
        assert!(!dropped_v1_opt_ins(&store));
        write(r#"{"version":2,"roots":["/a"],"opt_ins":[]}"#);
        assert!(!dropped_v1_opt_ins(&store));
        write("not json");
        assert!(!dropped_v1_opt_ins(&store));
    }
}
