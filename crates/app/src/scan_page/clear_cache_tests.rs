//! Adversarial tests for the per-app "Clear cache" scope, driven through the
//! real App Caches module on a fixture home. They add to `flow_tests`; every
//! cleanup here moves files into a temporary quarantine, never a real Trash.
#![cfg(target_os = "macos")]

use std::sync::{Arc, Mutex};

use rustclean_core::PlannedItem;
use rustclean_junk::app_caches::AppIndex;
use rustclean_junk::{AppCachesModule, AppKey};

use super::*;

/// The real App Caches module that also records what it was asked to warn
/// about, so a test can see exactly which files a warning check covered.
struct Recording {
    inner: AppCachesModule,
    asked: Arc<Mutex<Vec<Vec<PathBuf>>>>,
}

impl CleanupModule for Recording {
    fn title(&self) -> &str {
        self.inner.title()
    }
    fn refresh(&mut self) {
        self.inner.refresh()
    }
    fn is_available(&self) -> bool {
        self.inner.is_available()
    }
    fn details(&self) -> Vec<(String, String)> {
        self.inner.details()
    }
    fn notes(&self) -> Vec<String> {
        self.inner.notes()
    }
    fn prepare_scan(&self) -> ScanSpec {
        self.inner.prepare_scan()
    }
    fn active_warning(&self) -> Option<String> {
        self.inner.active_warning()
    }
    fn active_warning_for(&self, items: &[PlannedItem]) -> Option<String> {
        self.asked
            .lock()
            .unwrap()
            .push(items.iter().map(|i| i.path.clone()).collect());
        None
    }
}

struct World {
    _tmp: tempfile::TempDir,
    home: PathBuf,
    page: ScanPage,
    asked: Arc<Mutex<Vec<Vec<PathBuf>>>>,
}

const APP: &str = "com.foo.bar";

impl World {
    fn caches(&self) -> PathBuf {
        self.home.join("Library/Caches")
    }
    fn scope(&self) -> AppCacheScope {
        let mut m = module(&self.home);
        m.refresh();
        AppCacheScope::new(
            "Foo",
            m.roots_for(&AppKey {
                name: "Foo".into(),
                bundle_id: Some(APP.into()),
            }),
        )
    }
    fn wait(&mut self) {
        while self.page.scan_job.is_some() {
            self.page.poll_jobs();
            std::thread::yield_now();
        }
    }
    fn scan(&mut self) {
        assert!(self.page.scan_job.is_none());
        self.page.start_scan(&egui::Context::default());
        self.wait();
    }
    fn scoped_scan(&mut self) {
        let scope = self.scope();
        assert!(
            self.page
                .start_scoped_scan(scope, &egui::Context::default())
        );
        self.wait();
    }
    fn idx(&self, tail: &str) -> usize {
        self.page
            .report
            .as_ref()
            .unwrap()
            .candidates
            .iter()
            .position(|c| c.path.ends_with(tail))
            .unwrap_or_else(|| panic!("{tail} not scanned"))
    }
    fn class(&self, tail: &str) -> SafetyClass {
        self.page.report.as_ref().unwrap().candidates[self.idx(tail)].class
    }
    fn ticked(&self) -> Vec<String> {
        let r = self.page.report.as_ref().unwrap();
        let mut v: Vec<String> = r
            .candidates
            .iter()
            .zip(&self.page.selected)
            .filter(|(_, s)| **s)
            .map(|(c, _)| self.rel(&c.path))
            .collect();
        v.sort();
        v
    }
    fn rel(&self, p: &Path) -> String {
        p.strip_prefix(self.caches())
            .unwrap()
            .to_string_lossy()
            .into_owned()
    }
    fn planned(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .page
            .confirm
            .as_ref()
            .map(|c| c.plan.items().iter().map(|i| self.rel(&i.path)).collect())
            .unwrap_or_default();
        v.sort();
        v
    }
    /// Every planned file lies in the app's own cache or its by-name folder.
    fn assert_plan_in_scope(&self) {
        for p in self.planned() {
            assert!(
                p.starts_with("com.foo.bar/") || p.starts_with("Foo/"),
                "outside the scope: {p}"
            );
        }
    }
}

fn module(home: &Path) -> AppCachesModule {
    AppCachesModule::with_apps(
        home.to_path_buf(),
        AppIndex::from_pairs(&[("Foo", APP), ("Other", "com.other.app")]),
    )
}

fn world() -> World {
    let tmp = tempfile::tempdir().unwrap();
    let home = rustclean_safety::platform::canonicalize(tmp.path()).unwrap();
    let caches = home.join("Library/Caches");
    for (dir, files) in [
        (
            APP,
            &[
                "a.bin",
                "b.bin",
                "state.sqlite",
                "state.sqlite-journal",
                ".env",
                "id_ecdsa",
                "sub/deep.bin",
            ][..],
        ),
        // Listed under the app's name only: shown, never ticked.
        ("Foo", &["n.bin"][..]),
        ("com.other.app", &["o.bin", "o2.bin"][..]),
        // Shares a prefix with the id, but is another app's.
        ("com.foo.bar2", &["s.bin"][..]),
    ] {
        for f in files {
            let p = caches.join(dir).join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, b"data").unwrap();
        }
    }
    let asked = Arc::new(Mutex::new(Vec::new()));
    let mut page = ScanPage::new(
        "appcache",
        Box::new(Recording {
            inner: module(&home),
            asked: asked.clone(),
        }),
        home.clone(),
        ProtectionRules::for_home(&home),
    );
    page.method = RemovalMethod::Quarantine;
    World {
        _tmp: tmp,
        home,
        page,
        asked,
    }
}

#[test]
fn real_module_ticks_only_safe_unprotected_files_of_the_exact_folder() {
    let mut w = world();
    w.scoped_scan();
    for protected in ["state.sqlite", "state.sqlite-journal", ".env", "id_ecdsa"] {
        assert_eq!(w.class(protected), SafetyClass::Protected, "{protected}");
    }
    assert_eq!(
        w.ticked(),
        [
            "com.foo.bar/a.bin",
            "com.foo.bar/b.bin",
            "com.foo.bar/sub/deep.bin"
        ]
    );
    // By-name files are shown but never ticked; others are hidden.
    let shown: Vec<String> = w
        .page
        .visible
        .iter()
        .map(|&i| w.rel(&w.page.report.as_ref().unwrap().candidates[i].path))
        .collect();
    assert!(shown.contains(&"Foo/n.bin".to_string()), "{shown:?}");
    assert!(
        !shown
            .iter()
            .any(|p| p.starts_with("com.other.app") || p.starts_with("com.foo.bar2")),
        "{shown:?}"
    );
    w.page.open_confirm();
    w.assert_plan_in_scope();
    assert_eq!(w.planned().len(), 3);
}

/// Every route that ticks without looking at the scope ("Select all safe",
/// "recommended", a category toggle) may tick hidden files; none may plan them.
#[test]
fn bulk_tick_routes_never_plan_files_the_scope_hides() {
    let mut w = world();
    w.scoped_scan();
    // "Select all safe" (action bar): every Safe file on the page.
    let r = w.page.report.as_ref().unwrap();
    for (c, s) in r.candidates.iter().zip(w.page.selected.iter_mut()) {
        if c.class == SafetyClass::Safe {
            *s = true;
        }
    }
    assert!(
        w.ticked().iter().any(|p| p.starts_with("com.other.app")),
        "the route under test must tick hidden files"
    );
    w.page.open_confirm();
    w.assert_plan_in_scope();
    assert!(w.planned().iter().all(|p| !p.contains("o.bin")));
    // Drop one file inside the dialog: the rebuilt plan stays in scope.
    let drop = w.page.confirm.as_ref().unwrap().plan.items()[0]
        .path
        .clone();
    w.page.exclude_from_confirm(&[drop]);
    w.assert_plan_in_scope();
    // Smart recommendation and a category toggle for another app's category.
    w.page.confirm = None;
    w.page.select_recommended();
    w.page.toggle_category("Other", true);
    w.page.toggle_category("com.other.app", true);
    w.page.open_confirm();
    w.assert_plan_in_scope();
}

#[test]
fn ticks_made_before_a_scoped_scan_do_not_survive_it() {
    let mut w = world();
    w.scan();
    for s in w.page.selected.iter_mut() {
        *s = true;
    }
    w.scoped_scan();
    assert_eq!(
        w.ticked(),
        [
            "com.foo.bar/a.bin",
            "com.foo.bar/b.bin",
            "com.foo.bar/sub/deep.bin"
        ]
    );
}

#[test]
fn ticking_under_show_all_apps_then_scoping_then_confirming_stays_in_scope() {
    let mut w = world();
    w.scoped_scan();
    w.page.show_all_apps();
    assert!(w.ticked().is_empty());
    for s in w.page.selected.iter_mut() {
        *s = true;
    }
    // Scope again (a fresh scoped scan): the earlier ticks are gone.
    w.scoped_scan();
    assert!(w.ticked().iter().all(|p| p.starts_with("com.foo.bar/")));
    w.page.open_confirm();
    w.assert_plan_in_scope();
    // Leaving the scope with a dialog open closes it and clears the ticks.
    w.page.show_all_apps();
    assert!(w.page.confirm.is_none() && w.ticked().is_empty());
    w.page.open_confirm();
    assert!(w.page.confirm.is_none(), "nothing ticked, nothing planned");
}

#[test]
fn the_warning_checks_cover_only_the_scoped_files_at_open_and_at_confirm() {
    let mut w = world();
    w.scoped_scan();
    w.page.open_confirm();
    w.page.execute_confirmed(&egui::Context::default(), false);
    while w.page.clean_job.is_some() {
        w.page.poll_jobs();
        std::thread::yield_now();
    }
    let asked = w.asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 2, "once on open, once again before acting");
    for items in asked {
        assert!(!items.is_empty());
        for p in items {
            let p = w.rel(&p);
            assert!(p.starts_with("com.foo.bar/"), "asked about {p}");
        }
    }
}

/// The app is uninstalled and a link takes its cache folder's place, pointing
/// at another app's cache: nothing outside the scope may be touched.
#[test]
fn a_cache_folder_swapped_for_a_link_between_scan_and_confirm_is_skipped() {
    let mut w = world();
    w.scoped_scan();
    w.page.open_confirm();
    assert_eq!(w.planned().len(), 3);
    let own = w.caches().join(APP);
    let other = w.caches().join("com.other.app");
    std::fs::remove_dir_all(&own).unwrap();
    std::os::unix::fs::symlink(&other, &own).unwrap();
    w.page.execute_confirmed(&egui::Context::default(), false);
    while w.page.clean_job.is_some() {
        w.page.poll_jobs();
        std::thread::yield_now();
    }
    assert!(w.page.result.is_some(), "{:?}", w.page.error);
    assert_eq!(w.page.result.as_ref().unwrap().done.files, 0);
    assert!(other.join("o.bin").exists() && other.join("o2.bin").exists());
    assert!(w.caches().join("com.foo.bar2/s.bin").exists());
    assert!(w.caches().join("Foo/n.bin").exists());
}

#[test]
fn a_whole_cache_folder_gone_between_scan_and_confirm_is_reported_not_forced() {
    let mut w = world();
    w.scoped_scan();
    w.page.open_confirm();
    std::fs::remove_dir_all(w.caches().join(APP)).unwrap();
    w.page.execute_confirmed(&egui::Context::default(), false);
    while w.page.clean_job.is_some() {
        w.page.poll_jobs();
        std::thread::yield_now();
    }
    let done = w.page.result.as_ref().expect("a result is shown");
    assert_eq!(done.done.files, 0);
    assert_eq!(done.skipped + done.failed, 3);
    assert!(w.caches().join("com.other.app/o.bin").exists());
}

#[test]
fn a_cleanup_moves_only_the_ticked_scoped_files_and_never_protected_ones() {
    let mut w = world();
    w.scoped_scan();
    w.page.open_confirm();
    w.page.execute_confirmed(&egui::Context::default(), false);
    while w.page.clean_job.is_some() {
        w.page.poll_jobs();
        std::thread::yield_now();
    }
    let c = w.caches();
    for kept in [
        "com.foo.bar/state.sqlite",
        "com.foo.bar/state.sqlite-journal",
        "com.foo.bar/.env",
        "com.foo.bar/id_ecdsa",
        "Foo/n.bin",
        "com.other.app/o.bin",
        "com.foo.bar2/s.bin",
    ] {
        assert!(c.join(kept).exists(), "{kept} was moved");
    }
    for gone in ["a.bin", "b.bin", "sub/deep.bin"] {
        assert!(!c.join(APP).join(gone).exists(), "{gone} was left");
    }
}
