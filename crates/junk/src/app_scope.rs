//! Which cache folders belong to one app, for the per-app "Clear cache" entry.
//!
//! Built on [`AppCachesModule::targets_with_owners`], the same source the scan
//! and the running-app warning use, so all three agree on who owns a folder.
//! This only reads what that call already reads; nothing is removed here.

use std::path::PathBuf;

use crate::app_caches::AppCachesModule;
use crate::junk::is_reverse_dns;
use crate::running_apps::normalize;

/// The app whose caches are wanted: its display name and, when known, its
/// bundle id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppKey {
    pub name: String,
    pub bundle_id: Option<String>,
}

/// Cache roots for one app, in the scan's order (by app name, then path).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppMatch {
    /// Roots whose owner is the bundle id: safe to pre-select.
    pub exact: Vec<PathBuf>,
    /// Roots listed under the app's name only: show, never pre-select.
    pub by_name: Vec<PathBuf>,
}

impl AppCachesModule {
    /// The cache roots of `app`. No prefix or vendor guessing: a root is
    /// exact only when the folder is named for the bundle id, and by-name only through an equal
    /// category name with no conflicting bundle id.
    pub fn roots_for(&self, app: &AppKey) -> AppMatch {
        let id = app
            .bundle_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_lowercase);
        // An id that is not a plain reverse-DNS id (or that itself ends in an
        // updater suffix, so it could name another app's updater) never makes
        // an exact root; such an app only gets by-name matches.
        let exact_id = id
            .as_deref()
            .filter(|id| is_reverse_dns(id) && normalize(id) == *id);
        // An app with no name (not installed) never matches by name.
        let name = app.name.trim();
        let (targets, owners) = self.targets_with_owners();
        let mut found = AppMatch::default();
        for target in targets {
            let keys: &[String] = owners.get(&target.root).map_or(&[], Vec::as_slice);
            // Only the folder's own name ties a root to an id. The other owner
            // keys come from name or prefix lookups in `AppIndex`, which can
            // point at the wrong app (two apps with one name, `<id>.canary`).
            let folder = keys.first().map_or("", String::as_str);
            let exact = exact_id.is_some_and(|id| is_own_folder(folder, id));
            if exact {
                found.exact.push(target.root);
            } else if !name.is_empty()
                && target.category.eq_ignore_ascii_case(name)
                && !carries_other_id(keys, id.as_deref())
            {
                found.by_name.push(target.root);
            }
        }
        found
    }
}

/// Whether cache folder `folder` is named for the bundle id `id` (already
/// lowercase; only the folder's updater suffix is stripped): the id
/// itself, the id plus an updater suffix, or `<id>.helper`. Any other
/// `<id>.x` is a different app (`com.google.Chrome.canary`).
fn is_own_folder(folder: &str, id: &str) -> bool {
    let base = normalize(folder);
    base == id || base.strip_prefix(id) == Some(".helper")
}

/// True when an owner key is a bundle id other than `id`. Lookup-derived keys
/// count here: they can only remove a by-name match, never add an exact one.
/// Without a known `id` nothing can conflict.
fn carries_other_id(keys: &[String], id: Option<&str>) -> bool {
    let Some(id) = id else { return false };
    keys.iter().any(|k| is_reverse_dns(k) && normalize(k) != id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app_caches::AppIndex;
    use std::fs;
    #[cfg(target_os = "macos")]
    use std::path::Path;

    #[cfg(target_os = "macos")]
    fn write(p: &Path) {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, b"x").unwrap();
    }

    fn home() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let home = rustclean_safety::platform::canonicalize(tmp.path())
            .unwrap()
            .join("home");
        fs::create_dir_all(&home).unwrap();
        (tmp, home)
    }

    fn key(name: &str, id: Option<&str>) -> AppKey {
        AppKey {
            name: name.into(),
            bundle_id: id.map(str::to_string),
        }
    }

    #[cfg(target_os = "macos")]
    fn module(home: &Path, pairs: &[(&str, &str)]) -> AppCachesModule {
        AppCachesModule::with_apps(home.to_path_buf(), AppIndex::from_pairs(pairs))
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn bundle_id_matches_cache_updater_and_container() {
        let (_t, home) = home();
        let c = home.join("Library/Caches");
        write(&c.join("com.tinyspeck.slackmacgap/a"));
        write(&c.join("com.tinyspeck.slackmacgap.ShipIt/a"));
        write(&c.join("com.tinyspeck.slackmacgap.helper/a"));
        write(&c.join("com.other.App/a"));
        let k = home.join("Library/Containers/com.tinyspeck.slackmacgap/Data/Library/Caches/a");
        write(&k);
        let m = module(&home, &[("Slack", "com.tinyspeck.slackmacgap")]);
        let r = m.roots_for(&key("Slack", Some("com.tinyspeck.slackmacgap")));
        assert_eq!(
            r.exact,
            vec![
                c.join("com.tinyspeck.slackmacgap"),
                c.join("com.tinyspeck.slackmacgap.ShipIt"),
                c.join("com.tinyspeck.slackmacgap.helper"),
                home.join("Library/Containers/com.tinyspeck.slackmacgap/Data/Library/Caches"),
            ]
        );
        assert!(r.by_name.is_empty());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn match_is_case_insensitive_and_deterministic() {
        let (_t, home) = home();
        let c = home.join("Library/Caches");
        write(&c.join("com.Foo.Bar/a"));
        write(&c.join("com.foo.bar.ShipIt/a"));
        let m = module(&home, &[]);
        let a = m.roots_for(&key("Bar", Some("COM.FOO.BAR")));
        assert_eq!(a.exact.len(), 2);
        assert_eq!(a, m.roots_for(&key("Bar", Some("COM.FOO.BAR"))));
        let mut sorted = a.exact.clone();
        sorted.sort();
        assert_eq!(a.exact, sorted);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn same_name_other_bundle_id_is_excluded() {
        let (_t, home) = home();
        let c = home.join("Library/Caches");
        write(&c.join("com.a.Notes/a"));
        write(&c.join("com.b.Notes/a"));
        let m = module(&home, &[("Notes", "com.a.Notes"), ("Notes", "com.b.Notes")]);
        let r = m.roots_for(&key("Notes", Some("com.a.Notes")));
        assert_eq!(r.exact, vec![c.join("com.a.Notes")]);
        assert!(r.by_name.is_empty(), "{:?}", r.by_name);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn name_only_root_is_by_name_not_exact() {
        let (_t, home) = home();
        let c = home.join("Library/Caches");
        write(&c.join("Foo/a"));
        write(&c.join("com.foo.app/a"));
        // Foo is not in the index, so the folder name is all that links it.
        let m = module(&home, &[]);
        let r = m.roots_for(&key("Foo", Some("com.foo.app")));
        assert_eq!(r.exact, vec![c.join("com.foo.app")]);
        assert_eq!(r.by_name, vec![c.join("Foo")]);
        // Without a bundle id nothing is exact.
        let r = m.roots_for(&key("foo", None));
        assert!(r.exact.is_empty());
        // `com.foo.app` is listed under the guessed name "Foo" too.
        assert_eq!(r.by_name, vec![c.join("Foo"), c.join("com.foo.app")]);
        // A folder the index ties to an installed app is that app's, exactly.
        // A folder named only by the app's name stays by-name even when the
        // index ties it to the id (the index can map one name to another app).
        let m = module(&home, &[("Foo", "com.foo.app")]);
        let r = m.roots_for(&key("Foo", Some("com.foo.app")));
        assert_eq!(r.exact, vec![c.join("com.foo.app")]);
        assert_eq!(r.by_name, vec![c.join("Foo")]);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn uninstalled_app_matches_by_folder_key() {
        let (_t, home) = home();
        let c = home.join("Library/Caches");
        write(&c.join("us.zoom.xos/a"));
        write(&c.join("us.zoom.xos.updater/a"));
        let m = module(&home, &[]);
        let r = m.roots_for(&key("zoom.us", Some("us.zoom.xos")));
        assert_eq!(
            r.exact,
            vec![c.join("us.zoom.xos"), c.join("us.zoom.xos.updater")]
        );
    }

    #[cfg(all(unix, target_os = "macos"))]
    #[test]
    fn symlinked_cache_folder_yields_nothing() {
        let (_t, home) = home();
        let c = home.join("Library/Caches");
        let real = home.join("elsewhere");
        write(&real.join("a"));
        fs::create_dir_all(&c).unwrap();
        std::os::unix::fs::symlink(&real, c.join("com.foo.Bar")).unwrap();
        let m = module(&home, &[("Bar", "com.foo.Bar")]);
        let r = m.roots_for(&key("Bar", Some("com.foo.Bar")));
        assert_eq!(r, AppMatch::default());
    }

    #[test]
    fn empty_home_matches_nothing() {
        let (_t, home) = home();
        let m = AppCachesModule::with_apps(home, AppIndex::default());
        assert_eq!(m.roots_for(&key("X", Some("com.x.y"))), AppMatch::default());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn an_empty_name_matches_only_by_bundle_id() {
        let (_t, home) = home();
        let c = home.join("Library/Caches");
        write(&c.join("com.gone.app/a"));
        write(&c.join("Gone/a"));
        let m = module(&home, &[]);
        let r = m.roots_for(&key("", Some("com.gone.app")));
        assert_eq!(r.exact, vec![c.join("com.gone.app")]);
        assert!(r.by_name.is_empty(), "{:?}", r.by_name);
    }

    #[cfg(target_os = "macos")]
    trait Sorted {
        fn sorted(self) -> Self;
    }
    #[cfg(target_os = "macos")]
    impl Sorted for Vec<String> {
        fn sorted(mut self) -> Self {
            self.sort();
            self
        }
    }

    #[cfg(target_os = "macos")]
    fn names(roots: &[PathBuf]) -> Vec<String> {
        roots
            .iter()
            .map(|r| r.file_name().unwrap().to_string_lossy().into_owned())
            .collect()
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn longer_or_shorter_ids_sharing_a_prefix_are_not_exact() {
        let (_t, home) = home();
        let c = home.join("Library/Caches");
        for n in [
            "com.foo.app",
            "com.foo.application",
            "com.foo.app2",
            "com.foo",
            "com.foo.app.helper.other",
            "com.fo.app",
            "org.foo.app",
        ] {
            write(&c.join(n).join("a"));
        }
        // Folder keys only (apps not installed): nothing is guessed.
        let r = module(&home, &[]).roots_for(&key("App", Some("com.foo.app")));
        assert_eq!(names(&r.exact), vec!["com.foo.app"]);
        // No folder here is listed under the app name "App".
        assert!(r.by_name.is_empty(), "{:?}", r.by_name);
        for bad in [
            "com.foo.application",
            "com.foo.app2",
            "com.foo",
            "org.foo.app",
        ] {
            assert!(!names(&r.exact).contains(&bad.to_string()), "{bad}");
            assert!(!names(&r.by_name).contains(&bad.to_string()), "{bad}");
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn installed_index_does_not_make_sibling_ids_exact() {
        let (_t, home) = home();
        let c = home.join("Library/Caches");
        for n in [
            "com.foo.app",
            "com.foo.application",
            "com.foo.app2",
            "com.foo",
        ] {
            write(&c.join(n).join("a"));
        }
        let m = module(&home, &[("App", "com.foo.app")]);
        let r = m.roots_for(&key("App", Some("com.foo.app")));
        assert_eq!(names(&r.exact), vec!["com.foo.app"]);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn index_ties_folder_only_to_the_app_it_maps_to() {
        let (_t, home) = home();
        let c = home.join("Library/Caches");
        write(&c.join("Slack/a"));
        write(&c.join("com.a.one/a"));
        let m = module(&home, &[("Slack", "com.tinyspeck.slackmacgap")]);
        // Folder "Slack" belongs to the app the index names, not to another.
        let other = m.roots_for(&key("Slack", Some("com.evil.slack")));
        assert!(other.exact.is_empty(), "{:?}", other.exact);
        assert!(other.by_name.is_empty(), "{:?}", other.by_name);
        let own = m.roots_for(&key("Slack", Some("com.tinyspeck.slackmacgap")));
        // Named by app name, not by id: shown, never pre-ticked.
        assert!(own.exact.is_empty(), "{:?}", own.exact);
        assert_eq!(names(&own.by_name), vec!["Slack"]);
        // Index maps a folder to B: A (different id, different name) gets nothing.
        let m = module(&home, &[("One", "com.a.one")]);
        let a = m.roots_for(&key("Two", Some("com.a.two")));
        assert_eq!(a, AppMatch::default());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn two_installed_apps_with_one_name_never_both_exact_for_a_name_folder() {
        let (_t, home) = home();
        let c = home.join("Library/Caches");
        write(&c.join("Notes/a"));
        let m = module(&home, &[("Notes", "com.a.Notes"), ("Notes", "com.b.Notes")]);
        let a = m.roots_for(&key("Notes", Some("com.a.Notes")));
        let b = m.roots_for(&key("Notes", Some("com.b.Notes")));
        assert!(
            a.exact.is_empty() && b.exact.is_empty(),
            "ambiguous name folder pre-ticked for a={:?} b={:?}",
            a.exact,
            b.exact
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn updater_suffixes_normalise_only_at_the_end() {
        let (_t, home) = home();
        let c = home.join("Library/Caches");
        for n in [
            "com.foo.bar",
            "com.foo.bar.ShipIt",
            "com.foo.bar-Updater",
            "com.foo.bar_UPDATER",
            "com.foo.bar.Updater",
            "com.foo.bar.updater.cache",
            "com.foo.updater.bar",
            "com.foo.barupdater",
            "com.foo.bar-updaters",
        ] {
            write(&c.join(n).join("a"));
        }
        let r = module(&home, &[]).roots_for(&key("Bar", Some("com.FOO.Bar")));
        let mut got = names(&r.exact);
        got.sort();
        let mut want = vec![
            "com.foo.bar",
            "com.foo.bar.ShipIt",
            "com.foo.bar-Updater",
            "com.foo.bar_UPDATER",
            "com.foo.bar.Updater",
        ];
        want.sort();
        assert_eq!(got, want);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn blank_name_and_blank_bundle_id_match_nothing() {
        let (_t, home) = home();
        let c = home.join("Library/Caches");
        write(&c.join("com.foo.bar/a"));
        write(&c.join("Foo/a"));
        let m = module(&home, &[]);
        for (n, id) in [
            ("", None),
            ("  ", Some("")),
            ("", Some("   ")),
            ("\t", Some("\n")),
        ] {
            assert_eq!(
                m.roots_for(&key(n, id)),
                AppMatch::default(),
                "{n:?} {id:?}"
            );
        }
        // Whitespace around real values is ignored.
        let r = m.roots_for(&key(" Foo ", Some(" com.foo.bar ")));
        assert_eq!(names(&r.exact), vec!["com.foo.bar"]);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn unicode_names_and_ids_never_over_match() {
        let (_t, home) = home();
        let c = home.join("Library/Caches");
        write(&c.join("Caf\u{e9}/a"));
        write(&c.join("com.foo.\u{c9}t\u{e9}/a"));
        let m = module(&home, &[]);
        let r = m.roots_for(&key("Cafe", Some("com.foo.ete")));
        assert_eq!(r, AppMatch::default());
        let r = m.roots_for(&key("Caf\u{e9}", Some("com.foo.\u{e9}t\u{e9}")));
        // Case folds (É = é); the accent never folds away.
        assert_eq!(names(&r.exact), vec!["com.foo.\u{c9}t\u{e9}"]);
        assert_eq!(names(&r.by_name), vec!["Caf\u{e9}"]);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_root_is_never_in_both_lists_and_files_are_not_roots() {
        let (_t, home) = home();
        let c = home.join("Library/Caches");
        write(&c.join("com.foo.bar/a"));
        write(&c.join("Bar/a"));
        // A loose file named like the bundle id is not a root.
        fs::write(c.join("com.foo.bar.ShipIt"), b"x").unwrap();
        for idx in [&[][..], &[("Bar", "com.foo.bar")][..]] {
            let m = module(&home, idx);
            let r = m.roots_for(&key("Bar", Some("com.foo.bar")));
            for e in &r.exact {
                assert!(!r.by_name.contains(e), "{e:?} in both");
            }
            let mut all: Vec<_> = r.exact.iter().chain(&r.by_name).collect();
            let n = all.len();
            all.sort();
            all.dedup();
            assert_eq!(all.len(), n, "duplicate roots");
            assert!(!names(&r.exact).contains(&"com.foo.bar.ShipIt".to_string()));
            assert!(r.exact.iter().chain(&r.by_name).all(|p| p.is_dir()));
            assert_eq!(r, m.roots_for(&key("Bar", Some("com.foo.bar"))));
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn roots_for_does_not_write() {
        let (_t, home) = home();
        write(&home.join("Library/Caches/com.foo.bar/a"));
        let list = |h: &Path| {
            let mut v: Vec<_> = walk(h);
            v.sort();
            v
        };
        fn walk(p: &Path) -> Vec<(PathBuf, u64)> {
            let mut out = vec![];
            if let Ok(rd) = fs::read_dir(p) {
                for e in rd.flatten() {
                    let m = fs::symlink_metadata(e.path()).unwrap();
                    out.push((e.path(), m.len()));
                    if m.is_dir() {
                        out.extend(walk(&e.path()));
                    }
                }
            }
            out
        }
        let before = list(&home);
        module(&home, &[]).roots_for(&key("Bar", Some("com.foo.bar")));
        assert_eq!(before, list(&home));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn dotted_sibling_of_an_installed_id_is_not_exact() {
        let (_t, home) = home();
        let c = home.join("Library/Caches");
        write(&c.join("com.google.Chrome.canary/a"));
        write(&c.join("com.google.Chrome.helper/a"));
        let m = module(&home, &[("Chrome", "com.google.Chrome")]);
        let r = m.roots_for(&key("Chrome", Some("com.google.Chrome")));
        // `.helper` is the plan's accepted helper form; `.canary` is another app.
        assert_eq!(names(&r.exact), vec!["com.google.Chrome.helper"]);
        assert!(
            !names(&r.by_name).contains(&"com.google.Chrome.canary".to_string()),
            "{:?}",
            names(&r.by_name)
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn helper_form_is_exactly_dot_helper() {
        let (_t, home) = home();
        let c = home.join("Library/Caches");
        for n in [
            "com.a.app.helper",
            "com.a.app.helperX",
            "com.a.app.helper.x",
            "com.a.app.helper.helper",
            "com.a.app.shipit.helper", // case-insensitive FS: Helper == helper
            "com.a.app.helper.ShipIt",
            "com.a.app-updater",
            "com.a.ap-updater",
            "com.a.ap",
            "com.a.application-updater",
        ] {
            write(&c.join(n).join("a"));
        }
        write(&home.join("Library/Containers/com.b.other/Data/Library/Caches/a"));
        write(&home.join("Library/Containers/com.a.app.helper.x/Data/Library/Caches/a"));
        for idx in [&[][..], &[("App", "com.a.app")][..]] {
            let m = module(&home, idx);
            let r = m.roots_for(&key("App", Some("com.a.app")));
            let mut got = names(&r.exact);
            got.sort();
            assert_eq!(
                got,
                vec![
                    "com.a.app-updater",
                    "com.a.app.helper",
                    "com.a.app.helper.ShipIt"
                ]
                .into_iter()
                .map(String::from)
                .collect::<Vec<_>>()
                .sorted(),
                "{got:?}"
            );
            // Another id's container is never this app's.
            assert!(
                r.exact
                    .iter()
                    .all(|p| !p.to_string_lossy().contains("com.b.other"))
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn ids_that_are_not_plain_reverse_dns_never_make_exact_roots() {
        let (_t, home) = home();
        let c = home.join("Library/Caches");
        write(&c.join("com.x/a"));
        write(&c.join(".shipit/a"));
        let m = module(&home, &[]);
        // The id ends in an updater suffix: it must not be stripped, so the
        // `com.x` folder is not its cache.
        let r = m.roots_for(&key("X", Some("com.x.updater")));
        assert!(r.exact.is_empty(), "{:?}", r.exact);
        // An id that is only a suffix, or blank, ties nothing.
        for id in [".shipit", "", "  "] {
            let r = m.roots_for(&key("nothing", Some(id)));
            assert_eq!(r, AppMatch::default(), "id {id:?}");
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn stacked_folder_suffixes_strip_to_the_id() {
        let (_t, home) = home();
        let c = home.join("Library/Caches");
        write(&c.join("com.a.app.updater.shipit/a"));
        let r = module(&home, &[]).roots_for(&key("App", Some("com.a.app")));
        // Documented: both suffixes are stripped from the folder, so it is
        // the app's updater cache and counts as exact.
        assert_eq!(names(&r.exact), vec!["com.a.app.updater.shipit"]);
    }
}
