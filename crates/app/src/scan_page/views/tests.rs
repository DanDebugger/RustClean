//! The module views. Everything is a fixture: made-up paths, or real files
//! in a temporary home. Nothing here runs a cleanup.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use egui_kittest::Harness;
use egui_kittest::kittest::{NodeT, Queryable};
use rustclean_core::{
    Candidate, Classifier, CleanupModule, Progress, SafetyClass, ScanReport, ScanSpec, ScanTarget,
};
use rustclean_safety::{FileFingerprint, ProtectionRules};

use super::developer::{Ecosystem, ecosystem, known};
use super::{Row, browser, duplicates, leftovers};
use crate::scan_page::filters::ClassFilter;
use crate::scan_page::stats::{Sort, Tally};
use crate::scan_page::{ScanPage, run_scan};

const PAGES: [&str; 7] = [
    "junk",
    "appcache",
    "chrome",
    "developer",
    "large",
    "dupes",
    "leftovers",
];

struct Stub;
impl CleanupModule for Stub {
    fn title(&self) -> &str {
        "Fixture"
    }
    fn refresh(&mut self) {}
    fn is_available(&self) -> bool {
        true
    }
    fn details(&self) -> Vec<(String, String)> {
        Vec::new()
    }
    fn notes(&self) -> Vec<String> {
        Vec::new()
    }
    fn prepare_scan(&self) -> ScanSpec {
        ScanSpec::new(Vec::new(), None)
    }
    fn active_warning(&self) -> Option<String> {
        None
    }
}

fn file(
    path: &str,
    category: &str,
    context: Option<&str>,
    class: SafetyClass,
    n: u64,
) -> Candidate {
    let path = PathBuf::from(path);
    Candidate {
        target_root: path.parent().unwrap().to_path_buf(),
        path,
        size: n,
        disk_usage: n,
        category: category.into(),
        context: context.map(str::to_string),
        class,
        reason: None,
        fingerprint: FileFingerprint {
            size: n,
            modified: Some(SystemTime::now() - Duration::from_secs(10 * 86_400)),
            inode: 0,
            device: 0,
        },
    }
}

fn page_with(id: &'static str, candidates: Vec<Candidate>) -> ScanPage {
    let mut p = ScanPage::new(
        id,
        Box::new(Stub),
        PathBuf::from("/h"),
        ProtectionRules::for_home("/h"),
    );
    p.set_report_for_test(ScanReport {
        candidates,
        ..Default::default()
    });
    p
}

/// Two categories, two contexts and all four classes: enough for every view
/// to make more than one group.
fn sample() -> Vec<Candidate> {
    use SafetyClass::*;
    let mut files = vec![
        file(
            "/h/Library/Caches/a/1",
            "npm cache",
            Some("Set 1 · x"),
            Safe,
            100,
        ),
        file(
            "/h/Library/Caches/a/2",
            "npm cache",
            Some("Set 1 · x"),
            Protected,
            100,
        ),
        file(
            "/h/Library/Logs/b/3",
            "pip cache",
            Some("Set 2 · y"),
            Review,
            700,
        ),
        file(
            "/h/Library/Logs/b/4",
            "pip cache",
            Some("Set 2 · y"),
            Unknown,
            300,
        ),
        file("/h/Library/Logs/b/5", "pip cache", None, Safe, 50),
    ];
    files[2].reason = Some("owning app appears to be running (x)".into());
    files
}

fn selected(p: &ScanPage) -> Vec<usize> {
    (0..p.selected.len()).filter(|&i| p.selected[i]).collect()
}

fn group_titles(p: &ScanPage) -> Vec<String> {
    p.arranged
        .groups
        .iter()
        .map(|g| p.grouping.groups[g.group].title.clone())
        .collect()
}

#[test]
fn every_view_lists_each_file_once_and_adds_up_to_the_report() {
    for id in PAGES {
        let mut p = page_with(id, sample());
        let total = p.stats.classes.total();
        assert_eq!(
            total,
            Tally {
                files: 5,
                bytes: 1250
            },
            "{id}"
        );
        let mut listed = p.visible.clone();
        listed.sort_unstable();
        assert_eq!(listed, [0, 1, 2, 3, 4], "{id}");
        if p.module_view.group_by.is_none() {
            assert!(p.arranged.rows.is_empty(), "{id}");
            continue;
        }
        let sum = |f: fn(&crate::scan_page::stats::ClassTallies) -> Tally| {
            p.arranged
                .groups
                .iter()
                .fold(Tally::default(), |t, g| t.plus(f(&g.classes)))
        };
        assert_eq!(sum(|c| c.total()), total, "{id}");
        assert_eq!(
            sum(|c| c.selectable()),
            p.stats.classes.selectable(),
            "{id}"
        );
        // Open, the rows hold every file once, in the order of `visible`.
        p.set_all_groups(true);
        let rows: Vec<usize> = p
            .arranged
            .rows
            .iter()
            .filter_map(|r| match r {
                Row::File(i) => Some(*i),
                _ => None,
            })
            .collect();
        assert_eq!(rows, p.visible, "{id}");
        let sections: u64 = p
            .arranged
            .rows
            .iter()
            .filter_map(|r| match r {
                Row::Section { bytes, .. } => Some(*bytes),
                _ => None,
            })
            .sum();
        assert!(sections == 0 || sections == total.bytes, "{id}");
        // Closed, only headings and groups are left.
        p.set_all_groups(false);
        assert!(
            !p.arranged.rows.iter().any(|r| matches!(r, Row::File(_))),
            "{id}"
        );
        assert_eq!(p.visible.len(), 5, "{id}: closing hides rows, not matches");
    }
}

#[test]
fn no_group_action_selects_a_locked_file_in_any_view() {
    for id in PAGES {
        let mut p = page_with(id, sample());
        assert!(selected(&p).is_empty(), "{id}: nothing is pre-selected");
        for n in 0..p.arranged.groups.len() {
            p.toggle_group(n, true);
        }
        p.set_visible_selected(true);
        p.toggle_category("npm cache", true);
        p.toggle_category("pip cache", true);
        p.select_recommended();
        // 1 is Protected, 3 is Unknown.
        assert_eq!(selected(&p), [0, 2, 4], "{id}");
        for n in 0..p.arranged.groups.len() {
            p.toggle_group(n, false);
        }
        assert!(selected(&p).is_empty() || p.module_view.group_by.is_none());
    }
}

#[test]
fn a_group_checkbox_only_touches_what_the_filters_show() {
    let mut p = page_with("junk", sample());
    p.class_filter = ClassFilter::Safe;
    p.recompute_visible();
    for n in 0..p.arranged.groups.len() {
        p.toggle_group(n, true);
    }
    assert_eq!(selected(&p), [0, 4], "the Review file is filtered out");
}

#[test]
fn selected_files_in_closed_groups_are_counted_as_not_shown() {
    let mut p = page_with("junk", sample());
    assert!(
        p.arranged.groups.iter().all(|g| !g.open),
        "junk starts closed"
    );
    p.toggle_group(0, true);
    let n = selected(&p).len();
    assert!(n > 0);
    assert_eq!(p.hidden_selected(), n);
    p.flip_group(0);
    assert_eq!(p.hidden_selected(), 0, "open: they are listed");
    // And a filter that hides them counts them once, open or not.
    p.search = "no such file".into();
    p.recompute_visible();
    assert_eq!(p.hidden_selected(), n);
}

#[test]
fn a_search_opens_the_matching_groups() {
    let mut p = page_with("junk", sample());
    p.search = "logs".into();
    p.recompute_visible();
    assert!(p.arranged.groups.iter().all(|g| g.open));
    assert_eq!(p.visible.len(), 3);
}

#[test]
fn junk_groups_are_the_categories_with_their_source() {
    let p = page_with("junk", sample());
    assert_eq!(
        group_titles(&p),
        ["pip cache", "npm cache"],
        "largest first"
    );
    assert_eq!(p.grouping.groups.len(), p.stats.categories.len());
    let details: Vec<&str> = p
        .grouping
        .groups
        .iter()
        .map(|g| g.detail.as_str())
        .collect();
    assert_eq!(
        details,
        ["from ~/Library/Caches/a", "from ~/Library/Logs/b"]
    );
}

#[test]
fn app_caches_list_the_largest_app_first_and_say_which_is_in_use() {
    let mut files = sample();
    for f in &mut files {
        f.context = Some("App cache folder · x".into());
    }
    let mut p = page_with("appcache", files);
    assert_eq!(group_titles(&p), ["pip cache", "npm cache"]);
    // In use comes from the reason; no group is ever said to be "not running".
    let in_use: Vec<bool> = p.arranged.groups.iter().map(|g| g.in_use).collect();
    assert_eq!(in_use, [true, false]);
    assert!(p.grouping.groups[0].detail.ends_with("App cache folder"));
    p.sort = Sort::Smallest;
    p.recompute_visible();
    assert_eq!(group_titles(&p), ["npm cache", "pip cache"]);
}

#[test]
fn browser_files_group_by_profile_then_category() {
    use SafetyClass::Safe;
    let p = page_with(
        "chrome",
        vec![
            file("/h/c/1", "HTTP cache", Some("Work (Profile 1)"), Safe, 5),
            file("/h/c/2", "Code cache", Some("Work (Profile 1)"), Safe, 6),
            file("/h/c/3", "HTTP cache", Some("Default"), Safe, 7),
            file("/h/c/4", "Shader cache", None, Safe, 90),
        ],
    );
    let sections: Vec<&str> = p
        .arranged
        .rows
        .iter()
        .filter_map(|r| match r {
            Row::Section { section, .. } => Some(p.grouping.sections[*section].title.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(
        sections,
        [
            "Shared by all profiles",
            "Profile: Work (Profile 1)",
            "Profile: Default"
        ]
    );
    // The same category in two profiles is two groups.
    assert_eq!(p.grouping.groups.len(), 4);
}

/// Every "never removed" claim of the page against Chrome's real classifier.
#[test]
fn what_the_browser_view_calls_never_removed_really_is_protected() {
    let user_data = PathBuf::from("/h/chrome-data");
    let classifier = rustclean_browser::ChromeInstallation {
        app_bundle: None,
        user_data_dir: user_data.clone(),
        cache_dir: PathBuf::from("/h/chrome-cache"),
        profiles: Vec::new(),
    }
    .classifier();
    let target = ScanTarget::new("HTTP cache", user_data.clone(), SafetyClass::Safe);
    for (claim, name) in [
        ("bookmarks", "Bookmarks"),
        ("saved passwords", "Login Data"),
        ("history", "History"),
        ("cookies", "Cookies"),
        ("extensions", "Extensions"),
        ("preferences", "Preferences"),
        ("open sessions", "Sessions"),
        ("site storage", "Local Storage"),
        ("site storage", "IndexedDB"),
        ("sync data", "Sync Data"),
        ("autofill data", "Web Data"),
    ] {
        assert!(browser::NEVER_REMOVED.contains(claim), "{claim}");
        // Even inside a cache folder.
        let path = user_data.join("Default/Cache").join(name);
        assert_eq!(
            classifier.classify(&path, false, &target).class,
            SafetyClass::Protected,
            "{name}"
        );
    }
}

/// The same "never removed" claims hold for every browser in the table, not
/// only Chrome, and every browser page uses the browser view.
#[test]
fn what_the_browser_view_calls_never_removed_is_protected_for_every_browser() {
    let user_data = PathBuf::from("/h/browser-data");
    let cache = PathBuf::from("/h/browser-cache");
    for spec in rustclean_browser::SPECS {
        assert_eq!(
            super::for_page(spec.id).about,
            browser::VIEW.about,
            "{}: uses the browser view",
            spec.id
        );
        let classifier =
            rustclean_browser::BrowserClassifier::new(spec, user_data.clone(), cache.clone());
        let target = ScanTarget::new("HTTP cache", user_data.clone(), SafetyClass::Safe);
        for name in [
            "Bookmarks",
            "Login Data",
            "History",
            "Cookies",
            "Extensions",
            "Preferences",
            "Sessions",
            "Local Storage",
            "IndexedDB",
            "Sync Data",
            "Web Data",
        ] {
            let path = user_data.join("Default/Cache").join(name);
            assert_eq!(
                classifier.classify(&path, false, &target).class,
                SafetyClass::Protected,
                "{}: {name}",
                spec.id
            );
        }
    }
}

/// (category, [macOS, Linux, Windows]) for every location the developer
/// module declares, read from its source: its per-platform list is private.
fn developer_locations() -> Vec<(String, [bool; 3])> {
    let source = include_str!("../../../../junk/src/developer.rs");
    let list = source
        .split("const LOCATIONS: &[Loc] = &[")
        .nth(1)
        .and_then(|s| s.split("\n];").next())
        .expect("the LOCATIONS table");
    list.split("loc(")
        .skip(1)
        .map(|entry| {
            let mut quoted = entry.split('"');
            let category = quoted.nth(1).expect("category").to_string();
            let after = &entry[entry.find(&category).unwrap() + category.len() + 1..];
            // The next three arguments are `Some("…")` or `None`.
            let mut present = [false; 3];
            let mut rest = after;
            for p in &mut present {
                let some = rest.find("Some(");
                let none = rest.find("None");
                match (some, none) {
                    (Some(s), n) if n.is_none_or(|n| s < n) => {
                        *p = true;
                        let end = s + rest[s..].find("\")").expect("closing") + 2;
                        rest = &rest[end..];
                    }
                    (_, Some(n)) => rest = &rest[n + 4..],
                    _ => panic!("fewer than three platforms for {category}"),
                }
            }
            (category, present)
        })
        .collect()
}

#[test]
fn every_developer_category_on_every_platform_has_an_ecosystem() {
    use Ecosystem::*;
    let expected = [
        ("CocoaPods cache", Apple),
        ("Cargo registry cache", Rust),
        ("Composer cache", Other),
        ("Go build cache", Go),
        ("Gradle caches", Java),
        ("Gradle wrappers", Java),
        ("Homebrew downloads", Other),
        ("Maven repository", Java),
        ("NuGet cache", Other),
        ("Playwright browsers", Other),
        ("Prisma engines", JavaScript),
        ("Simulator caches", Apple),
        ("Swift PM cache", Apple),
        ("TypeScript cache", JavaScript),
        ("Xcode DerivedData", Apple),
        ("Xcode device support", Apple),
        ("Yarn cache", JavaScript),
        ("node-gyp headers", JavaScript),
        ("npm cache", JavaScript),
        ("pip cache", Python),
        ("pnpm metadata cache", JavaScript),
        ("uv cache", Python),
    ];
    let locations = developer_locations();
    for (os, name) in ["macOS", "Linux", "Windows"].into_iter().enumerate() {
        let emitted: Vec<&str> = locations
            .iter()
            .filter(|(_, on)| on[os])
            .map(|(c, _)| c.as_str())
            .collect();
        assert!(emitted.len() >= 10, "{name}: {emitted:?}");
        for category in emitted {
            let want = expected.iter().find(|(c, _)| *c == category);
            assert_eq!(known(category), want.map(|(_, e)| *e), "{name}: {category}");
            assert!(known(category).is_some(), "{name}: {category} is unmapped");
        }
    }
    // Nothing is listed that the module cannot emit.
    for (category, _) in expected {
        assert!(locations.iter().any(|(c, _)| c == category), "{category}");
    }
    // What this build really emits.
    for t in rustclean_junk::DeveloperModule::new(PathBuf::from("/h")).targets() {
        assert!(known(&t.category).is_some(), "{}", t.category);
    }
    assert_eq!(ecosystem("Something new"), Other);
}

#[test]
fn developer_cards_sit_under_their_ecosystem_with_their_source() {
    use SafetyClass::Safe;
    let p = page_with(
        "developer",
        vec![
            file(
                "/h/.npm/_cacache/a",
                "npm cache",
                Some("~/.npm/_cacache"),
                Safe,
                5,
            ),
            file(
                "/h/.npm/_logs/b",
                "npm cache",
                Some("~/.npm/_logs"),
                Safe,
                5,
            ),
            file(
                "/h/.cargo/registry/cache/c",
                "Cargo registry cache",
                Some("~/.cargo/registry/cache"),
                Safe,
                50,
            ),
        ],
    );
    assert_eq!(group_titles(&p), ["Cargo registry cache", "npm cache"]);
    assert_eq!(p.grouping.groups.len(), 2);
    let npm = p.grouping.groups.iter().find(|g| g.title == "npm cache");
    assert_eq!(npm.unwrap().detail, "~/.npm/_cacache, ~/.npm/_logs");
    let sections: Vec<&str> = p
        .grouping
        .sections
        .iter()
        .map(|s| s.title.as_str())
        .collect();
    assert_eq!(sections, ["JavaScript & Node.js", "Rust & Cargo"]);
}

#[test]
fn large_files_filter_by_kind_and_sort() {
    use SafetyClass::Review;
    let files: Vec<Candidate> = [
        ("/h/Downloads/a.mp4", 5),
        ("/h/Downloads/b.zip", 9),
        ("/h/Downloads/c.mov", 7),
    ]
    .into_iter()
    .map(|(path, n)| {
        let kind = rustclean_storage::file_kind(Path::new(path));
        file(path, kind, None, Review, n)
    })
    .collect();
    let mut p = page_with("large", files);
    assert_eq!(p.module_view.all_categories, "All file kinds");
    let kinds: Vec<String> = p.stats.categories.iter().map(|c| c.name.clone()).collect();
    let mut shown = Tally::default();
    for kind in kinds {
        p.set_category_filter(Some(kind.clone()));
        for &i in &p.visible {
            let c = &p.report.as_ref().unwrap().candidates[i];
            assert_eq!((p.module_view.tag)(c).unwrap().text, kind);
            shown.add(c.disk_usage);
        }
    }
    assert_eq!(shown, p.stats.classes.total());
    p.set_category_filter(None);
    p.sort = Sort::Smallest;
    p.recompute_visible();
    assert_eq!(p.visible, [0, 2, 1]);
}

#[test]
fn leftovers_group_by_id_with_folder_kind_and_reason() {
    use SafetyClass::{Protected, Review};
    let why = "no installed app from this developer (com.gone) was found; check before removing";
    let mut files = vec![
        file(
            "/h/Library/Application Support/com.gone.Editor/data",
            "App leftovers",
            Some("com.gone.Editor"),
            Review,
            5,
        ),
        file(
            "/h/Library/Application Support/com.gone.Editor/id.key",
            "App leftovers",
            Some("com.gone.Editor"),
            Protected,
            5,
        ),
        file(
            "/h/Library/Preferences/com.gone.Editor.plist",
            "App leftovers",
            Some("com.gone.Editor"),
            Review,
            5,
        ),
    ];
    // As the scanner sets them: the scan folder is the ID's own entry.
    files[2].target_root = files[2].path.clone();
    files[0].reason = Some(why.into());
    files[1].reason = Some("may contain keys".into());
    let p = page_with("leftovers", files);
    assert_eq!(group_titles(&p), ["com.gone.Editor"]);
    assert_eq!(
        p.grouping.groups[0].detail,
        format!("Bundle ID · {why} · Application Support, Preferences")
    );
    for (folder, kind) in [
        ("Application Support", "Application Support"),
        ("Preferences", "Preferences"),
        ("Logs", "Logs"),
        ("Saved Application State", "Saved State"),
        ("HTTPStorages", "HTTPStorages"),
        ("WebKit", "WebKit"),
    ] {
        let path = format!("/h/Library/{folder}/com.gone.Editor");
        assert_eq!(leftovers::folder_kind(Path::new(&path)), Some(kind));
    }
    assert_eq!(leftovers::folder_kind(Path::new("/h/Documents/x")), None);
}

/// Two sets found by the real finder in a temporary home.
fn duplicate_page() -> (tempfile::TempDir, ScanPage) {
    let tmp = tempfile::tempdir().unwrap();
    let home = rustclean_safety::platform::canonicalize(tmp.path()).unwrap();
    let root = home.join("Downloads");
    std::fs::create_dir_all(&root).unwrap();
    for (name, byte, len, age) in [
        ("a1.bin", 1u8, 9000, 1),
        ("a2.bin", 1, 9000, 30),
        ("a3.bin", 1, 9000, 2),
        ("b1.bin", 2, 5000, 1),
        ("b2.bin", 2, 5000, 4),
    ] {
        let path = root.join(name);
        std::fs::write(&path, vec![byte; len]).unwrap();
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(SystemTime::now() - Duration::from_secs(age * 86_400))
            .unwrap();
    }
    let rules = ProtectionRules::for_home(&home);
    let mut spec = ScanSpec::new(
        vec![ScanTarget::new("Duplicates", root, SafetyClass::Review)],
        None,
    );
    spec.post_process = Some(Box::new(rustclean_duplicates::mark_duplicates));
    let report = run_scan(rules.clone(), spec, &Progress::new());
    let mut page = ScanPage::new("dupes", Box::new(Stub), home, rules);
    page.set_report_for_test(report);
    (tmp, page)
}

/// Every set still has exactly one unselected copy: the oldest.
fn assert_a_copy_is_kept(p: &ScanPage, how: &str) {
    let files = &p.report.as_ref().unwrap().candidates;
    for g in &p.arranged.groups {
        let kept: Vec<String> = g
            .members
            .iter()
            .filter(|&&i| !p.selected[i])
            .map(|&i| files[i].file_name())
            .collect();
        assert!(!kept.is_empty(), "{how}: every copy selected");
    }
    assert!(
        files
            .iter()
            .zip(&p.selected)
            .all(|(c, s)| !(*s && c.class == SafetyClass::Protected)),
        "{how}"
    );
}

#[test]
fn it_is_impossible_to_select_every_copy_of_a_set() {
    let (_tmp, mut p) = duplicate_page();
    assert_eq!(p.arranged.groups.len(), 2);
    type Action = (&'static str, fn(&mut ScanPage));
    let actions: [Action; 5] = [
        ("select all", |p| p.set_visible_selected(true)),
        ("group checkboxes", |p| {
            for n in 0..p.arranged.groups.len() {
                p.toggle_group(n, true);
            }
        }),
        ("category", |p| p.toggle_category("Duplicates", true)),
        ("recommended", |p| p.select_recommended()),
        ("protected filter", |p| {
            p.class_filter = ClassFilter::Protected;
            p.recompute_visible();
            p.set_visible_selected(true);
            p.clear_filters();
        }),
    ];
    for (how, act) in actions {
        act(&mut p);
        assert_a_copy_is_kept(&p, how);
    }
    // All together: 3 of 5, and the plan cannot hold the kept ones.
    assert_eq!(selected(&p).len(), 3);
    p.selected.iter_mut().for_each(|s| *s = true);
    p.open_confirm();
    assert_eq!(p.confirm.as_ref().unwrap().plan.items().len(), 3);
}

#[test]
fn duplicate_sets_show_the_kept_oldest_copy_first_and_what_can_be_freed() {
    let (_tmp, mut p) = duplicate_page();
    let files = &p.report.as_ref().unwrap().candidates;
    let first: Vec<String> = p
        .arranged
        .groups
        .iter()
        .map(|g| files[g.members[0]].file_name())
        .collect();
    assert_eq!(first, ["a2.bin", "b2.bin"], "oldest copy of each set leads");
    for g in &p.arranged.groups {
        let kept = &files[g.members[0]];
        assert_eq!((p.module_view.tag)(kept).unwrap().text, duplicates::KEPT);
        let info = &p.grouping.groups[g.group];
        let copies: u64 = g.members[1..].iter().map(|&i| files[i].disk_usage).sum();
        assert_eq!(info.classes.selectable().bytes, copies, "reclaimable");
        assert_eq!(
            info.classes.total().bytes,
            copies + kept.disk_usage,
            "total"
        );
        assert_eq!(info.detail, "Contents match (BLAKE3)");
    }
    // The order never moves the kept copy.
    for sort in Sort::ALL {
        p.sort = sort;
        p.recompute_visible();
        let files = &p.report.as_ref().unwrap().candidates;
        for g in &p.arranged.groups {
            assert_eq!(files[g.members[0]].class, SafetyClass::Protected);
        }
    }
}

/// A few frames of the page in a window.
fn open(page: ScanPage, width: f32, height: f32) -> Harness<'static, ScanPage> {
    let mut h = Harness::builder()
        .with_size([width, height])
        .build_ui_state(
            |ui, page: &mut ScanPage| {
                page.ui(ui);
            },
            page,
        );
    settle(&mut h);
    h
}

fn settle<T>(h: &mut Harness<'_, T>) {
    for _ in 0..4 {
        h.step();
    }
}

#[test]
fn every_view_has_the_empty_state() {
    for id in PAGES {
        for (w, h) in [(1280.0, 860.0), (390.0, 844.0)] {
            let h = open(page_with(id, Vec::new()), w, h);
            h.get_by_label("Nothing found");
        }
        let mut p = page_with(id, sample());
        p.search = "no such file".into();
        p.recompute_visible();
        let h = open(p, 900.0, 800.0);
        h.get_by_label("No files match these filters");
    }
}

#[test]
fn grouped_lists_are_read_only_until_select_and_groups_open_on_click() {
    // Table and card layouts.
    for width in [1000.0, 420.0] {
        let mut h = open(page_with("junk", sample()), width, 900.0);
        assert!(
            h.query_all_by_role(egui::accesskit::Role::CheckBox)
                .next()
                .is_none()
        );
        // The group's second line (its name is also in the category filter).
        h.query_all_by_label_contains("from ~/Library/Logs/b")
            .find(|n| n.accesskit_node().role() == egui::accesskit::Role::Button)
            .expect("the group is a button")
            .click();
        settle(&mut h);
        assert!(h.state().arranged.groups[0].open, "at {width}");
        assert!(selected(h.state()).is_empty());

        h.state_mut().select_mode = true;
        settle(&mut h);
        h.get_by_label("Select group pip cache").click();
        settle(&mut h);
        assert_eq!(selected(h.state()), [2, 4], "at {width}");
        assert!(h.state().confirm.is_none() && h.state().clean_job.is_none());
    }
}

#[test]
fn the_select_all_button_never_takes_the_kept_copy() {
    let (_tmp, mut p) = duplicate_page();
    p.select_mode = true;
    let mut h = open(p, 1000.0, 900.0);
    h.get_by_label_contains("Select all (3)").click();
    settle(&mut h);
    assert_eq!(selected(h.state()).len(), 3);
    assert_a_copy_is_kept(h.state(), "button");
    // The kept rows show why, and their checkboxes are off.
    assert_eq!(h.query_all_by_label(duplicates::KEPT).count(), 2);
    let disabled = h
        .query_all_by_role(egui::accesskit::Role::CheckBox)
        .filter(|n| n.accesskit_node().is_disabled())
        .count();
    assert_eq!(disabled, 2);
}

#[test]
fn nothing_overflows_sideways_in_any_view() {
    for id in PAGES {
        for (w, h) in [(360.0, 640.0), (640.0, 800.0), (1000.0, 860.0)] {
            let long = "x".repeat(200);
            let mut files = sample();
            files[0].category = long.clone();
            files[0].context = Some(long.clone());
            let mut p = page_with(id, files);
            p.set_all_groups(true);
            p.select_mode = true;
            let mut h = Harness::builder().with_size([w, h]).build_ui_state(
                |ui, (p, over): &mut (ScanPage, f32)| {
                    let right = ui.max_rect().right();
                    p.ui(ui);
                    *over = over.max(ui.min_rect().right() - right);
                },
                (p, 0.0),
            );
            settle(&mut h);
            assert!(h.state().1 <= 1.0, "{id} at {w}: {}", h.state().1);
        }
    }
}

#[test]
fn tapping_a_card_checkbox_selects_and_does_not_open_details() {
    let mut p = page_with(
        "test",
        vec![file("/h/c/a", "A", None, SafetyClass::Safe, 5)],
    );
    p.select_mode = true;
    let mut h = open(p, 420.0, 900.0);
    h.get_by_role(egui::accesskit::Role::CheckBox).click();
    settle(&mut h);
    assert_eq!(selected(h.state()), [0]);
    assert_eq!(h.state().detail, None);
    // Anywhere else on the card still opens the details.
    h.get_by_label("a").click();
    settle(&mut h);
    assert_eq!(h.state().detail, Some(0));
}

/// Edge and Brave next to Chrome, in a fake macOS home: one page each, with
/// their own selection and their own warning.
#[cfg(target_os = "macos")]
mod more_browsers {
    use std::fs;
    use std::process::{Child, Command, Stdio};

    use super::*;
    use crate::app::{Loaded, RustCleanApp};
    use crate::prefs::{self, MotionPref, Preferences};

    struct Fake(Child, #[allow(dead_code)] tempfile::TempDir);
    impl Drop for Fake {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// A process named `name` (a re-signed copy of `sleep`).
    fn spawn_named(name: &str) -> Option<Fake> {
        let dir = tempfile::tempdir().ok()?;
        let exe = dir.path().join(name);
        fs::copy("/bin/sleep", &exe).ok()?;
        let ok = Command::new("codesign")
            .args(["--force", "-s", "-"])
            .arg(&exe)
            .stderr(Stdio::null())
            .status()
            .ok()?
            .success();
        let child = ok
            .then(|| {
                Command::new(&exe)
                    .arg("60")
                    .stdout(Stdio::null())
                    .spawn()
                    .ok()
            })
            .flatten()?;
        std::thread::sleep(Duration::from_millis(300));
        Some(Fake(child, dir))
    }

    fn app_with_two_extra_browsers() -> (tempfile::TempDir, Harness<'static, RustCleanApp>) {
        let tmp = tempfile::tempdir().unwrap();
        let home = rustclean_safety::platform::canonicalize(tmp.path()).unwrap();
        let caches = home.join("Library/Caches");
        for (dir, files) in [
            ("Microsoft Edge/Default/Cache/Cache_Data", 3),
            ("BraveSoftware/Brave-Browser/Default/Cache/Cache_Data", 1),
        ] {
            for i in 0..files {
                let f = caches.join(dir).join(format!("f_{i}"));
                fs::create_dir_all(f.parent().unwrap()).unwrap();
                fs::write(f, b"cached bytes").unwrap();
            }
        }
        for d in ["Microsoft Edge", "BraveSoftware/Brave-Browser"] {
            fs::create_dir_all(
                home.join("Library/Application Support")
                    .join(d)
                    .join("Default"),
            )
            .unwrap();
        }
        let mut preferences = Preferences::everything();
        preferences.motion = MotionPref::Off;
        prefs::save(&home, &preferences).unwrap();
        let mut h = Harness::builder()
            .with_size([1280.0, 860.0])
            .build_eframe(move |cc| RustCleanApp::with_home(cc, Some(home.clone())));
        for _ in 0..6 {
            h.step();
        }
        (tmp, h)
    }

    fn loaded<'a>(h: &'a mut Harness<'_, RustCleanApp>) -> &'a mut Loaded {
        h.state_mut().state.as_mut().unwrap()
    }

    fn scan(p: &mut ScanPage) {
        let ctx = egui::Context::default();
        p.start_scan(&ctx);
        let start = std::time::Instant::now();
        while p.is_busy() {
            p.poll_jobs();
            assert!(start.elapsed() < Duration::from_secs(30), "scan hung");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn each_browser_page_keeps_its_own_selection_and_nothing_is_safe() {
        let (_tmp, mut h) = app_with_two_extra_browsers();
        let s = loaded(&mut h);
        let ids: Vec<_> = s.more_browsers.iter().map(|p| p.id).collect();
        assert_eq!(ids, ["edge", "brave"]);
        for p in &mut s.more_browsers {
            scan(p);
            let r = p.report.as_ref().expect("scanned");
            assert!(!r.candidates.is_empty(), "{}", p.id);
            for c in &r.candidates {
                assert!(c.class >= SafetyClass::Review, "{}: {:?}", p.id, c.path);
            }
        }
        // "Select shown Safe" style selection finds nothing to pick.
        s.more_browsers[0].select_for_test(10);
        assert!(s.more_browsers[0].selected.iter().all(|x| !x));

        // Chip switching changes which page is current, not any selection.
        s.browser_tab = 1;
        assert!(s.more_browsers[0].acked_confirm_for_test(None));
        s.browser_tab = 2;
        assert!(s.more_browsers[1].selected.iter().all(|x| !x));
        assert!(s.more_browsers[1].confirm_label_for_test().is_none());
        assert_eq!(
            s.more_browsers[0].confirm_label_for_test().unwrap(),
            format!("Move 3 files to {}", crate::widgets::trash_name())
        );
        assert!(s.more_browsers[1].acked_confirm_for_test(None));
        assert_eq!(
            s.more_browsers[1].confirm_label_for_test().unwrap(),
            format!("Move 1 file to {}", crate::widgets::trash_name())
        );
        assert_eq!(
            s.more_browsers[0].selected.iter().filter(|x| **x).count(),
            3,
            "Edge selection unchanged by Brave"
        );
        assert!(s.browser.selected.iter().all(|x| !x), "Chrome untouched");
        assert!(std::ptr::eq(s.current_browser(), &s.more_browsers[1]));
    }

    #[test]
    fn the_running_warning_names_only_that_pages_browser() {
        let (_tmp, mut h) = app_with_two_extra_browsers();
        let Some(_edge) = spawn_named("Microsoft Edge") else {
            panic!("cannot start a fake Edge process in this environment");
        };
        let s = loaded(&mut h);
        for p in &mut s.more_browsers {
            scan(p);
            p.select_for_test(0);
        }
        // Review files are selected by the acked helper.
        assert!(s.more_browsers[0].acked_confirm_for_test(None));
        assert!(s.more_browsers[1].acked_confirm_for_test(None));
        // The confirmation re-reads the warning from the page's own module.
        let edge = s.more_browsers[0].module.active_warning();
        let brave = s.more_browsers[1].module.active_warning();
        let edge = edge.expect("Edge is running");
        assert!(edge.starts_with("Microsoft Edge is running."), "{edge}");
        assert!(edge.contains("Quit Edge for best results."), "{edge}");
        assert!(brave.is_none(), "Brave is not running: {brave:?}");
        assert_eq!(
            s.more_browsers[0].active_warning.as_deref(),
            Some(edge.as_str())
        );
        assert_eq!(s.more_browsers[1].active_warning, None);
    }

    /// The command palette's "scan" for the Browser Cleaner must scan the
    /// browser the page is showing, or the page shows stale/empty results.
    #[test]
    fn palette_scan_covers_the_browser_the_page_shows() {
        let (_tmp, mut h) = app_with_two_extra_browsers();
        let ctx = egui::Context::default();
        let s = loaded(&mut h);
        s.browser_tab = 1;
        let mut page = crate::navigation::Page::Dashboard;
        crate::palette::apply(
            crate::palette::Action::ScanPage(crate::navigation::Page::BrowserCleaner),
            &mut page,
            s,
            &ctx,
        );
        assert!(
            s.more_browsers[0].is_busy() || s.more_browsers[0].report.is_some(),
            "palette scan did not start the Edge page that is on screen"
        );
    }
}
