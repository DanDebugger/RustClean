//! The list, the confirmation and the completion screen, driven the way a
//! user does. Everything is a fixture; the only tests that run a cleaner are
//! in `on_disk`, inside a temporary home.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;

use egui_kittest::Harness;
use egui_kittest::kittest::{NodeT, Queryable};
use rustclean_core::{Candidate, ItemResult};
use rustclean_safety::{FileFingerprint, ValidationError};

use super::confirm::ConfirmAction;
use super::list::Columns;
use super::*;

/// A module whose live warning the test can switch on.
#[derive(Default)]
struct Fixture {
    warn: Arc<AtomicBool>,
}

impl CleanupModule for Fixture {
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
        self.warn
            .load(Ordering::Relaxed)
            .then(|| "The app is running.".into())
    }
}

/// A file `n` bytes large, modified `days` ago.
fn file(name: &str, class: SafetyClass, bytes: u64, days: u32) -> Candidate {
    Candidate {
        path: PathBuf::from(format!("/h/c/{name}")),
        size: bytes,
        disk_usage: bytes,
        category: "Caches".into(),
        context: None,
        class,
        reason: None,
        fingerprint: FileFingerprint {
            size: bytes,
            modified: Some(SystemTime::now() - days * rustclean_core::DAY),
            inode: 0,
            device: 0,
        },
        target_root: PathBuf::from("/h/c"),
    }
}

fn with_files(candidates: Vec<Candidate>, warn: Arc<AtomicBool>) -> ScanPage {
    let mut p = ScanPage::new(
        "flow",
        Box::new(Fixture { warn }),
        PathBuf::from("/h"),
        ProtectionRules::for_home("/h"),
    );
    p.selected = vec![false; candidates.len()];
    let now = SystemTime::now();
    p.recommended = candidates
        .iter()
        .map(|c| rustclean_core::is_recommended(c, now))
        .collect();
    p.report = Some(ScanReport {
        candidates,
        ..Default::default()
    });
    p.report_changed();
    p
}

/// old.log (Safe, recommended), new.log (Safe), doc.zip (Review),
/// what.bin (Unknown), id.key (Protected).
fn mixed() -> ScanPage {
    with_files(
        vec![
            file("old.log", SafetyClass::Safe, 500, 9),
            file("new.log", SafetyClass::Safe, 100, 0),
            file("doc.zip", SafetyClass::Review, 900, 30),
            file("what.bin", SafetyClass::Unknown, 300, 3),
            file("id.key", SafetyClass::Protected, 700, 400),
        ],
        Arc::default(),
    )
}

fn shown(p: &ScanPage) -> Vec<String> {
    let r = p.report.as_ref().unwrap();
    p.visible
        .iter()
        .map(|&i| r.candidates[i].file_name())
        .collect()
}

fn selected_names(p: &ScanPage) -> Vec<String> {
    let r = p.report.as_ref().unwrap();
    let mut names: Vec<String> = r
        .candidates
        .iter()
        .zip(&p.selected)
        .filter(|(_, s)| **s)
        .map(|(c, _)| c.file_name())
        .collect();
    names.sort();
    names
}

#[test]
fn each_filter_lists_only_its_files() {
    let mut p = mixed();
    for (filter, expected) in [
        (
            ClassFilter::All,
            &["doc.zip", "id.key", "old.log", "what.bin", "new.log"][..],
        ),
        (ClassFilter::Recommended, &["old.log"]),
        (ClassFilter::Safe, &["old.log", "new.log"]),
        (ClassFilter::Review, &["doc.zip"]),
        (ClassFilter::Unknown, &["what.bin"]),
        (ClassFilter::Protected, &["id.key"]),
    ] {
        p.class_filter = filter;
        p.recompute_visible();
        assert_eq!(shown(&p), expected, "{}", filter.label());
        assert_eq!(p.stats.count(filter), expected.len(), "{}", filter.label());
    }
}

#[test]
fn filters_never_select_anything_and_locked_files_cannot_be_selected() {
    let mut p = mixed();
    for filter in ClassFilter::ALL {
        p.class_filter = filter;
        p.recompute_visible();
        assert!(p.selected.iter().all(|s| !s), "nothing is auto-selected");
    }
    for filter in [ClassFilter::Unknown, ClassFilter::Protected] {
        p.class_filter = filter;
        p.recompute_visible();
        p.set_visible_selected(true);
        assert!(p.selected.iter().all(|s| !s), "{}", filter.label());
    }
    p.clear_filters();
    p.set_visible_selected(true);
    assert_eq!(selected_names(&p), ["doc.zip", "new.log", "old.log"]);
}

#[test]
fn sorting_keeps_the_selection_on_the_same_paths() {
    let mut p = mixed();
    p.selected[0] = true; // old.log
    p.selected[2] = true; // doc.zip
    let paths = |p: &ScanPage| -> Vec<PathBuf> {
        p.report
            .as_ref()
            .unwrap()
            .candidates
            .iter()
            .map(|c| c.path.clone())
            .collect()
    };
    let before = (paths(&p), p.selected.clone(), p.recommended.clone());
    for (sort, expected) in [
        (
            Sort::Largest,
            ["doc.zip", "id.key", "old.log", "what.bin", "new.log"],
        ),
        (
            Sort::Smallest,
            ["new.log", "what.bin", "old.log", "id.key", "doc.zip"],
        ),
        (
            Sort::NameAz,
            ["doc.zip", "id.key", "new.log", "old.log", "what.bin"],
        ),
        (
            Sort::NameZa,
            ["what.bin", "old.log", "new.log", "id.key", "doc.zip"],
        ),
        (
            Sort::Newest,
            ["new.log", "what.bin", "old.log", "doc.zip", "id.key"],
        ),
        (
            Sort::Oldest,
            ["id.key", "doc.zip", "old.log", "what.bin", "new.log"],
        ),
    ] {
        p.sort = sort;
        p.recompute_visible();
        assert_eq!(shown(&p), expected, "{}", sort.label());
        assert_eq!(
            (paths(&p), p.selected.clone(), p.recommended.clone()),
            before,
            "{}: only the shown order may change",
            sort.label()
        );
        assert_eq!(selected_names(&p), ["doc.zip", "old.log"]);
        // What is confirmed is what was selected, in any order.
        p.open_confirm();
        let mut planned: Vec<_> = p
            .confirm
            .take()
            .unwrap()
            .plan
            .items()
            .iter()
            .map(|i| i.path.clone())
            .collect();
        planned.sort();
        assert_eq!(
            planned,
            [PathBuf::from("/h/c/doc.zip"), PathBuf::from("/h/c/old.log")]
        );
    }
}

#[test]
fn details_step_through_the_list_in_its_sorted_order() {
    let mut p = mixed();
    p.sort = Sort::NameAz;
    p.recompute_visible();
    p.detail = Some(p.visible[0]);
    let mut seen = vec![shown(&p)[0].clone()];
    while let Some(next) = p.neighbour(1) {
        p.detail = Some(next);
        seen.push(p.report.as_ref().unwrap().candidates[next].file_name());
    }
    assert_eq!(seen, shown(&p));
    assert_eq!(p.neighbour(-1), Some(p.visible[p.visible.len() - 2]));
}

#[test]
fn selection_figures_follow_every_change() {
    let mut p = mixed();
    assert_eq!(p.selection().total, Tally::default());
    // Changed directly, as a table checkbox does.
    p.selected[0] = true;
    p.selected[2] = true;
    assert_eq!(
        p.selection().total,
        Tally {
            files: 2,
            bytes: 1400
        }
    );
    assert_eq!(p.hidden_selected(), 0);
    p.class_filter = ClassFilter::Review;
    p.recompute_visible();
    assert_eq!(p.hidden_selected(), 1);
    p.selected[0] = false;
    assert_eq!(p.hidden_selected(), 0);
    assert_eq!(p.selection().per_category, [1]);
}

#[test]
fn report_figures_split_by_class() {
    let p = mixed();
    let c = p.stats.classes;
    assert_eq!(c.total().bytes, 2500);
    assert_eq!(c.selectable().bytes, 1500);
    assert_eq!(c.safe.bytes, 600);
    assert_eq!(c.review.bytes, 900);
    assert_eq!(
        p.stats.categories[0].mix(),
        "5 files · 2 safe · 1 review · 1 unknown · 1 protected"
    );
}

#[test]
fn narrow_tables_drop_modified_then_status() {
    let all = Columns::for_width(760.0);
    assert!(all.modified && all.status);
    let no_date = Columns::for_width(620.0);
    assert!(!no_date.modified && no_date.status);
    let neither = Columns::for_width(520.0);
    assert!(!neither.modified && !neither.status);
}

#[test]
fn in_use_comes_from_the_reason_only() {
    let mut c = file("a", SafetyClass::Review, 1, 1);
    assert!(!widgets::in_use(&c));
    // The reasons the junk classifiers really write.
    for reason in [
        "owning app appears to be running (Slack)",
        "owning app appears to be running (Slack); quit it first",
        "temporary file; may belong to a running app",
    ] {
        c.reason = Some(reason.into());
        assert!(widgets::in_use(&c), "{reason}");
    }
    // A duplicate's reason quotes a path, which says nothing about any app.
    for reason in [
        "identical to /Users/a/running/photo.jpg",
        "identical to /Users/a/owning app appears to be running (x)/photo.jpg",
    ] {
        c.reason = Some(reason.into());
        assert!(!widgets::in_use(&c), "{reason}");
    }
}

#[test]
fn clicking_the_text_of_a_table_row_opens_its_details() {
    let mut h = open(mixed(), 1280.0, 860.0);
    h.get_by_label("old.log").click();
    settle(&mut h);
    assert_eq!(h.state().0.detail, Some(0));
}

#[test]
fn a_table_checkbox_selects_without_opening_details() {
    let mut p = with_files(vec![file("a", SafetyClass::Safe, 5, 3)], Arc::default());
    p.select_mode = true;
    let mut h = open(p, 1280.0, 860.0);
    h.get_by_role(egui::accesskit::Role::CheckBox).click();
    settle(&mut h);
    assert_eq!(h.state().0.selected, [true]);
    assert_eq!(h.state().0.detail, None);
}

#[test]
fn opening_a_storage_scope_resets_the_other_filters() {
    let mut p = with_files(vec![file("a", SafetyClass::Safe, 5, 3)], Arc::default());
    p.report.as_mut().unwrap().candidates[0].path = PathBuf::from("/h/Downloads/a");
    p.set_category_filter(Some("Something else".into()));
    p.class_filter = ClassFilter::Protected;
    p.search = "zzz".into();
    p.recompute_visible();
    assert!(p.visible.is_empty());
    p.set_storage_scope(StorageScope::Downloads);
    assert_eq!(p.category_filter, None);
    assert!(p.class_filter == ClassFilter::All);
    assert_eq!(shown(&p), ["a"]);
}

#[test]
fn counts_of_one_read_as_singular() {
    let p = with_files(vec![file("a", SafetyClass::Safe, 5, 3)], Arc::default());
    let h = open(p, 1280.0, 860.0);
    h.get_by_label_contains("Recommended: 1 file (5 bytes) is safe to delete");
    assert_eq!(
        running_text(1, true),
        "1 file is in use by a running app (marked Review). Quit that app and rescan."
    );
    assert_eq!(
        running_text(1, false),
        "1 file belongs to an app that is running, so it is marked Review. Quit that app and rescan to clean it safely."
    );
    assert_eq!(
        running_text(2, false),
        "2 files belong to apps that are running, so they are marked Review. Quit those apps and rescan to clean them safely."
    );
}

#[test]
fn a_laptop_window_keeps_warnings_actions_and_several_rows() {
    // The page area of a 1093×614 window, selecting, with both warnings.
    let mut files: Vec<Candidate> = (0..20)
        .map(|n| file(&format!("f{n:02}"), SafetyClass::Safe, 100 - n, 3))
        .collect();
    files[19].class = SafetyClass::Review;
    files[19].reason = Some("owning app appears to be running (x)".into());
    let mut p = with_files(files, Arc::new(AtomicBool::new(true)));
    p.select_mode = true;
    p.selected[0] = true;
    let h = open(p, 837.0, 614.0);
    h.get_by_label("The app is running.");
    h.get_by_label_contains("1 file is in use by a running app");
    h.get_by_label_contains("Recommended: 19 files");
    h.get_by_label_contains("Select recommended");
    h.get_by_label_contains("Show only these");
    // Every filter control shares one row.
    let search = h.get_by_role(egui::accesskit::Role::TextInput).rect();
    for label in ["Select shown", "Unselect shown"] {
        let button = h.get_by_label_contains(label).rect();
        assert!(
            (search.center().y - button.center().y).abs() < 10.0,
            "{label}"
        );
    }
    let bar = h.get_by_label_contains("Clean 1 selected").rect().top();
    let rows = (0..20)
        .filter(|n| {
            h.query_by_label(&format!("f{n:02}"))
                .is_some_and(|node| node.rect().bottom() < bar)
        })
        .count();
    assert!(rows >= 4, "only {rows} rows are visible");
}

/// The page in a window of the given size. Also records how far right it
/// drew past the space it was given.
fn open(page: ScanPage, width: f32, height: f32) -> Harness<'static, (ScanPage, f32)> {
    let mut h = Harness::builder()
        .with_size([width, height])
        .build_ui_state(
            |ui, (page, overflow): &mut (ScanPage, f32)| {
                let right = ui.max_rect().right();
                page.ui(ui);
                *overflow = overflow.max(ui.min_rect().right() - right);
            },
            (page, 0.0),
        );
    settle(&mut h);
    h
}

/// A few frames (`run` would not return: the page keeps repainting).
fn settle<T>(h: &mut Harness<'_, T>) {
    for _ in 0..4 {
        h.step();
    }
}

#[test]
fn the_page_says_when_nothing_was_scanned() {
    let mut p = mixed();
    p.report = None;
    p.report_changed();
    let h = open(p, 900.0, 800.0);
    h.get_by_label("Not scanned this session");
}

#[test]
fn the_page_shows_loading_and_errors() {
    let mut p = mixed();
    p.report = None;
    p.report_changed();
    let (release, wait) = mpsc::channel::<()>();
    p.scan_job = Some(
        Job::spawn("flow-scan", egui::Context::default(), move |_| {
            let _ = wait.recv();
            ScanReport::default()
        })
        .unwrap(),
    );
    p.error = Some("could not read the folder".into());
    let h = open(p, 900.0, 800.0);
    h.get_by_label("Looking for files. Nothing is changed.");
    h.get_by_label("could not read the folder");
    assert!(h.query_by_label("Not scanned this session").is_none());
    drop(release);
}

#[test]
fn empty_results_and_empty_filters_are_explained() {
    let h = open(with_files(Vec::new(), Arc::default()), 900.0, 800.0);
    h.get_by_label("Nothing found");

    let mut p = mixed();
    p.search = "no such file".into();
    p.recompute_visible();
    let mut h = open(p, 900.0, 800.0);
    h.get_by_label("No files match these filters");
    h.get_by_label("Show all files").click();
    settle(&mut h);
    assert_eq!(h.state().0.visible.len(), 5);
}

#[test]
fn lists_have_no_checkboxes_until_select() {
    let mut h = open(mixed(), 1000.0, 860.0);
    assert!(
        h.query_all_by_role(egui::accesskit::Role::CheckBox)
            .next()
            .is_none()
    );
    let select = format!("{}  Select", egui_phosphor::regular::CHECK_SQUARE);
    h.get_by_label(&select).click();
    settle(&mut h);
    assert!(h.state().0.select_mode);
    assert!(h.state().0.selected.iter().all(|s| !s));
}

#[test]
fn details_buttons_move_between_files() {
    let mut p = mixed();
    p.detail = Some(p.visible[0]);
    let mut h = open(p, 900.0, 860.0);
    h.get_by_label_contains("Next").click();
    settle(&mut h);
    assert_eq!(h.state().0.detail, Some(h.state().0.visible[1]));
    h.get_by_label_contains("Previous").click();
    settle(&mut h);
    assert_eq!(h.state().0.detail, Some(h.state().0.visible[0]));
}

fn disabled(h: &Harness<'_, (ScanPage, f32)>, label: &str) -> bool {
    h.get_by_label(label).accesskit_node().is_disabled()
}

#[test]
fn confirm_is_disabled_until_every_acknowledgement() {
    let warn = Arc::new(AtomicBool::new(true));
    let mut p = with_files(
        vec![
            file("a", SafetyClass::Safe, 5, 3),
            file("b", SafetyClass::Review, 5, 3),
        ],
        warn,
    );
    p.selected = vec![true, true];
    p.open_confirm();
    let mut h = open(p, 900.0, 860.0);
    let clean = format!("Move 2 files to {}", widgets::trash_name());
    assert!(disabled(&h, &clean));
    assert!(disabled(&h, "Simulate first"));

    h.get_by_label_contains("marked Review and want it removed")
        .click();
    settle(&mut h);
    // The live warning still needs its own tick.
    assert!(disabled(&h, &clean));
    assert!(!disabled(&h, "Simulate first"));

    h.get_by_label("Clean anyway").click();
    settle(&mut h);
    assert!(!disabled(&h, &clean));
    // And taking one back disables it again.
    h.get_by_label_contains("marked Review and want it removed")
        .click();
    settle(&mut h);
    assert!(disabled(&h, &clean));
    assert!(h.state().0.clean_job.is_none());
}

#[test]
fn unticking_a_file_shrinks_the_plan_without_starting_anything() {
    let mut p = with_files(
        vec![
            file("a", SafetyClass::Safe, 5, 3),
            file("b", SafetyClass::Safe, 5, 3),
        ],
        Arc::default(),
    );
    p.selected = vec![true, true];
    p.open_confirm();
    let mut h = open(p, 900.0, 860.0);
    h.get_by_label("Include b").click();
    settle(&mut h);
    let p = &h.state().0;
    assert_eq!(p.confirm.as_ref().unwrap().plan.items().len(), 1);
    assert_eq!(p.selected, [true, false]);
    assert!(p.clean_job.is_none());
}

#[test]
fn a_clean_click_in_the_same_frame_as_an_untick_does_nothing() {
    for action in [ConfirmAction::Clean, ConfirmAction::Simulate] {
        let mut p = mixed();
        p.selected[0] = true;
        p.selected[1] = true;
        p.open_confirm();
        p.resolve_confirm(
            &egui::Context::default(),
            &[PathBuf::from("/h/c/new.log")],
            Some(action),
            false,
        );
        assert!(p.clean_job.is_none());
        assert_eq!(p.confirm.as_ref().unwrap().plan.items().len(), 1);
    }
}

#[test]
fn escape_cancels_the_confirmation() {
    let mut p = mixed();
    p.selected[0] = true;
    p.open_confirm();
    let mut h = open(p, 900.0, 860.0);
    h.key_press(egui::Key::Escape);
    settle(&mut h);
    let p = &h.state().0;
    assert!(p.confirm.is_none());
    assert!(p.clean_job.is_none() && p.result.is_none());
    assert!(p.selected[0], "the selection is kept");
}

#[test]
fn a_warning_that_appears_after_the_dialog_opened_blocks_the_cleanup() {
    let warn = Arc::new(AtomicBool::new(false));
    let mut p = with_files(vec![file("a", SafetyClass::Safe, 5, 3)], warn.clone());
    p.selected = vec![true];
    p.open_confirm();
    warn.store(true, Ordering::Relaxed);
    p.execute_confirmed(&egui::Context::default(), false);
    assert!(p.clean_job.is_none(), "nothing may start");
    assert!(
        p.confirm.is_some(),
        "the dialog stays, now with the warning"
    );
    assert!(p.active_warning.is_some());
}

#[test]
fn review_files_are_refused_without_their_acknowledgement() {
    for simulate in [false, true] {
        let mut p = mixed();
        p.selected[2] = true; // Review
        p.open_confirm();
        p.execute_confirmed(&egui::Context::default(), simulate);
        assert!(p.clean_job.is_none());
        assert!(p.error.as_deref().is_some_and(|e| e.contains("review")));
    }
}

fn outcome(
    dry_run: bool,
    cancelled: bool,
    method: RemovalMethod,
    items: Vec<ItemOutcome>,
) -> CleanOutcome {
    CleanOutcome {
        report: CleanupReport {
            session: "t".into(),
            dry_run,
            method,
            results: items
                .into_iter()
                .enumerate()
                .map(|(i, outcome)| ItemResult {
                    path: PathBuf::from(format!("/h/c/{i}")),
                    size: 1000,
                    disk_usage: 1000,
                    outcome,
                })
                .collect(),
            cancelled,
        },
        quarantine_dir: (method == RemovalMethod::Quarantine && !dry_run)
            .then(|| PathBuf::from("/h/q/session")),
        log_path: None,
    }
}

fn removed() -> ItemOutcome {
    ItemOutcome::Removed { new_location: None }
}

#[test]
fn partial_completion_lists_what_stayed_and_why() {
    let done = Completion::new(outcome(
        false,
        false,
        RemovalMethod::Trash,
        vec![
            removed(),
            ItemOutcome::Skipped(ValidationError::NotFound),
            ItemOutcome::Failed("permission denied".into()),
        ],
    ));
    assert_eq!(done.title(), "Cleanup finished with files left in place");
    assert_eq!(
        done.headline(),
        format!(
            "1 file (1.0 KB) moved to {}; space is freed when you empty it.",
            widgets::trash_name()
        )
    );
    assert_eq!(
        done.counts().map(|(_, n)| n),
        [1, 1, 1, 0],
        "moved, skipped, failed, not attempted"
    );
    assert_eq!(done.problems.len(), 2);
    assert!(done.problems[1].contains("permission denied"));
    assert!(!done.used_quarantine());
}

#[test]
fn cancelled_completion_counts_what_was_not_attempted() {
    let done = Completion::new(outcome(
        false,
        true,
        RemovalMethod::Quarantine,
        vec![
            removed(),
            ItemOutcome::NotAttempted,
            ItemOutcome::NotAttempted,
        ],
    ));
    assert_eq!(done.title(), "Cleanup cancelled");
    assert_eq!(done.counts().map(|(_, n)| n), [1, 0, 0, 2]);
    assert!(done.headline().contains("quarantine"));
    assert!(done.used_quarantine());
}

#[test]
fn dry_run_completion_says_nothing_was_moved() {
    for method in [RemovalMethod::Trash, RemovalMethod::Quarantine] {
        let done = Completion::new(outcome(
            true,
            false,
            method,
            vec![ItemOutcome::WouldRemove, ItemOutcome::WouldRemove],
        ));
        assert_eq!(done.title(), "Simulation complete");
        assert!(done.headline().starts_with("Nothing was moved."));
        assert_eq!(done.counts()[0], ("Would be moved", 2));
        assert!(!done.used_quarantine());
    }
}

#[test]
fn the_completion_screen_links_to_history_and_quarantine() {
    let mut p = mixed();
    p.result = Some(Completion::new(outcome(
        false,
        false,
        RemovalMethod::Quarantine,
        vec![removed()],
    )));
    let mut went: Option<Page> = None;
    for (button, page) in [
        ("Open Quarantine", Page::Quarantine),
        ("Cleanup History", Page::History),
    ] {
        let mut h = Harness::builder().with_size([900.0, 800.0]).build_ui_state(
            |ui, (p, went): &mut (ScanPage, Option<Page>)| {
                if let Some(go) = p.ui(ui) {
                    *went = Some(go);
                }
            },
            (p, went),
        );
        settle(&mut h);
        h.get_by_label("Cleanup complete");
        h.get_by_label(button).click();
        settle(&mut h);
        assert_eq!(h.state().1, Some(page));
        p = std::mem::replace(&mut h.state_mut().0, mixed());
        went = None;
    }
    // A cleanup to the Trash offers no Quarantine button; "back" closes it.
    p.result = Some(Completion::new(outcome(
        false,
        false,
        RemovalMethod::Trash,
        vec![removed()],
    )));
    let mut h = open(p, 900.0, 800.0);
    assert!(h.query_by_label("Open Quarantine").is_none());
    h.get_by_label("Back to the list").click();
    settle(&mut h);
    assert!(h.state().0.result.is_none());
}

#[test]
fn nothing_overflows_sideways_at_any_width() {
    for (w, h) in [
        (360.0, 560.0),
        (390.0, 844.0),
        (640.0, 800.0),
        (821.0, 582.0),
        (1000.0, 860.0),
    ] {
        let long = "a-very-long-file-name-without-any-spaces-".repeat(4);
        let mut p = with_files(
            vec![
                file(&long, SafetyClass::Safe, 5_000_000_000, 3),
                file("b", SafetyClass::Review, 5, 3),
            ],
            Arc::default(),
        );
        p.select_mode = true;
        p.selected = vec![true, true];
        let mut harness = open(p, w, h);
        assert!(
            harness.state().1 <= 1.0,
            "list at {w}: {}",
            harness.state().1
        );

        // Dialogs stay inside the window.
        let inside = |harness: &Harness<'_, (ScanPage, f32)>, label: &str| {
            let r = harness.get_by_label(label).rect();
            assert!(r.left() >= 0.0 && r.right() <= w, "{label} at {w}: {r:?}");
        };
        harness.state_mut().0.detail = Some(0);
        settle(&mut harness);
        inside(&harness, "Done");
        inside(
            &harness,
            &format!("{}  Copy path", egui_phosphor::regular::COPY),
        );
        harness.state_mut().0.detail = None;
        harness.state_mut().0.open_confirm();
        settle(&mut harness);
        inside(
            &harness,
            &format!("Move 2 files to {}", widgets::trash_name()),
        );
        inside(&harness, "Simulate first");
        harness.state_mut().0.confirm = None;
        harness.state_mut().0.result = Some(Completion::new(outcome(
            false,
            false,
            RemovalMethod::Quarantine,
            vec![removed(), ItemOutcome::Failed(long.clone())],
        )));
        harness.state_mut().1 = 0.0;
        settle(&mut harness);
        assert!(
            harness.state().1 <= 1.0,
            "completion at {w}: {}",
            harness.state().1
        );
    }
}

/// 30,000 files: how long deriving the figures and drawing a frame take.
/// Run with `--nocapture` to see the numbers.
#[test]
fn thirty_thousand_files_stay_responsive() {
    let files: Vec<Candidate> = (0..30_000u64)
        .map(|i| {
            let class = match i % 10 {
                0 => SafetyClass::Review,
                1 => SafetyClass::Protected,
                _ => SafetyClass::Safe,
            };
            let mut c = file(&format!("dir{}/file-{i}", i % 97), class, i % 7919, 5);
            c.category = format!("App {}", i % 40);
            c
        })
        .collect();
    let mut p = with_files(files, Arc::default());

    let time = |what: &str, work: &mut dyn FnMut()| {
        let start = Instant::now();
        work();
        let took = start.elapsed();
        eprintln!("30k {what}: {took:?}");
        took
    };
    time("report figures + order", &mut || p.report_changed());
    for sort in [Sort::Largest, Sort::NameAz, Sort::Newest] {
        p.sort = sort;
        time(sort.label(), &mut || p.recompute_visible());
    }
    p.sort = Sort::Largest;
    p.search = "file-123".into();
    time("search", &mut || p.recompute_visible());
    p.clear_filters();
    p.select_mode = true;
    p.set_visible_selected(true);
    time("selection figures after a change", &mut || {
        p.selection();
    });
    let cached = time("selection figures, unchanged, x100", &mut || {
        for _ in 0..100 {
            p.selection();
        }
    });
    assert!(cached < Duration::from_secs(1));

    let mut h = open(p, 1280.0, 860.0);
    let frames = time("20 frames, wide, all selected", &mut || {
        for _ in 0..20 {
            h.step();
        }
    });
    // Generous: a debug build on a busy machine. Walking every file for
    // every figure on every frame would be far over it.
    assert!(frames < Duration::from_secs(4), "{frames:?}");
    time("open confirmation", &mut || h.state_mut().0.open_confirm());
    settle(&mut h);
    time("20 frames with the confirmation open", &mut || {
        for _ in 0..20 {
            h.step();
        }
    });
}

/// Real files in a temporary home. macOS only: elsewhere the app's data and
/// log folders can come from environment variables outside that home.
#[cfg(target_os = "macos")]
mod on_disk {
    use super::*;
    use rustclean_core::ScanTarget;

    fn fixture() -> (tempfile::TempDir, ScanPage, [PathBuf; 2]) {
        let tmp = tempfile::tempdir().unwrap();
        let home = rustclean_safety::platform::canonicalize(tmp.path()).unwrap();
        let root = home.join("files");
        std::fs::create_dir_all(&root).unwrap();
        let paths = [root.join("a"), root.join("b")];
        for p in &paths {
            std::fs::write(p, b"data").unwrap();
        }
        let rules = ProtectionRules::for_home(&home);
        let mut page = ScanPage::new("disk", Box::new(Fixture::default()), home, rules.clone());
        let spec = ScanSpec::new(vec![ScanTarget::new("A", root, SafetyClass::Safe)], None);
        let report = run_scan(rules, spec, &Progress::new());
        page.selected = vec![true; report.candidates.len()];
        page.recommended = vec![false; report.candidates.len()];
        page.report = Some(report);
        page.report_changed();
        page.method = RemovalMethod::Quarantine;
        (tmp, page, paths)
    }

    fn finish(p: &mut ScanPage) {
        assert!(p.clean_job.is_some(), "{:?}", p.error);
        while p.clean_job.is_some() {
            p.poll_jobs();
            std::thread::yield_now();
        }
    }

    #[test]
    fn a_dry_run_moves_nothing() {
        let (_tmp, mut p, paths) = fixture();
        p.open_confirm();
        p.execute_confirmed(&egui::Context::default(), true);
        finish(&mut p);
        let done = p.result.as_ref().unwrap();
        assert!(done.dry_run);
        assert_eq!(done.done.files, 2);
        assert!(done.quarantine_dir.is_none());
        assert!(paths.iter().all(|p| p.exists()));
        assert_eq!(p.report.as_ref().unwrap().candidates.len(), 2);
        assert_eq!(p.moved_bytes, 0);
        assert!(!p.disk_changed);
    }

    #[test]
    fn a_clean_run_always_ends_on_the_completion_screen() {
        let (_tmp, mut p, paths) = fixture();
        p.open_confirm();
        p.execute_confirmed(&egui::Context::default(), false);
        finish(&mut p);
        let done = p.result.as_ref().unwrap();
        assert_eq!(done.title(), "Cleanup complete");
        assert_eq!(done.done.files, 2);
        assert!(done.used_quarantine());
        assert!(paths.iter().all(|p| !p.exists()));
        assert!(p.report.as_ref().unwrap().candidates.is_empty());
        assert!(p.moved_bytes > 0 && p.disk_changed);
    }

    #[test]
    fn a_file_changed_after_the_scan_is_skipped_and_reported() {
        let (_tmp, mut p, paths) = fixture();
        std::fs::write(&paths[0], b"changed and longer").unwrap();
        p.open_confirm();
        p.execute_confirmed(&egui::Context::default(), false);
        finish(&mut p);
        let done = p.result.as_ref().unwrap();
        assert_eq!(done.counts().map(|(_, n)| n), [1, 1, 0, 0]);
        assert!(paths[0].exists() && !paths[1].exists());
    }
}

/// Duplicate Finder looks at each set's kept copy again before cleaning.
/// Dry runs only, inside a temporary home.
mod stale_duplicates {
    use super::*;

    /// Two sets of two files: `kept0`/`copy0` and `kept1`/`copy1`, with both
    /// copies selected and the confirmation open.
    fn fixture() -> (tempfile::TempDir, ScanPage) {
        let tmp = tempfile::tempdir().unwrap();
        let home = rustclean_safety::platform::canonicalize(tmp.path()).unwrap();
        let root = home.join("Downloads");
        std::fs::create_dir_all(&root).unwrap();
        let mut candidates = Vec::new();
        for set in 0..2 {
            for (name, class) in [
                ("kept", SafetyClass::Protected),
                ("copy", SafetyClass::Review),
            ] {
                let path = root.join(format!("{name}{set}"));
                std::fs::write(&path, b"same").unwrap();
                let meta = std::fs::symlink_metadata(&path).unwrap();
                let mut c = file(name, class, 4, 3);
                c.path = path;
                c.context = Some(format!("Set {set}"));
                c.fingerprint = FileFingerprint::from_metadata(&meta);
                c.target_root = root.clone();
                candidates.push(c);
            }
        }
        let rules = ProtectionRules::for_home(&home);
        let mut p = ScanPage::new("dupes", Box::<Fixture>::default(), home, rules);
        p.selected = vec![false, true, false, true];
        p.recommended = vec![false; 4];
        p.report = Some(ScanReport {
            candidates,
            ..Default::default()
        });
        p.report_changed();
        p.open_confirm();
        p.confirm.as_mut().unwrap().review_ack = true;
        (tmp, p)
    }

    /// How many files the started cleanup was given.
    fn simulate(p: &mut ScanPage) -> Option<usize> {
        p.execute_confirmed(&egui::Context::default(), true);
        p.clean_job.as_ref().map(|(_, total)| *total)
    }

    fn path(p: &ScanPage, i: usize) -> PathBuf {
        p.report.as_ref().unwrap().candidates[i].path.clone()
    }

    #[test]
    fn untouched_sets_are_cleaned_as_confirmed() {
        let (_tmp, mut p) = fixture();
        assert_eq!(simulate(&mut p), Some(2));
        assert!(p.error.is_none());
    }

    #[test]
    fn a_set_whose_kept_copy_is_gone_is_left_alone() {
        let (_tmp, mut p) = fixture();
        std::fs::remove_file(path(&p, 0)).unwrap();
        assert_eq!(simulate(&mut p), Some(1));
        assert_eq!(p.selected, [false, false, false, true]);
        let why = p.error.as_deref().unwrap();
        assert!(why.starts_with("Left 1 file in place"), "{why}");
    }

    #[test]
    fn a_changed_kept_copy_protects_its_set() {
        let (_tmp, mut p) = fixture();
        std::fs::write(path(&p, 0), b"edited since").unwrap();
        std::fs::File::options()
            .write(true)
            .open(path(&p, 2))
            .unwrap()
            .set_modified(SystemTime::now() - 30 * rustclean_core::DAY)
            .unwrap();
        // Nothing is left to clean: no job starts.
        assert_eq!(simulate(&mut p), None);
        assert!(p.confirm.is_none());
        assert!(p.selected.iter().all(|s| !s));
        let why = p.error.as_deref().unwrap();
        assert!(why.starts_with("Left 2 files in place"), "{why}");
        assert!(path(&p, 1).exists() && path(&p, 3).exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_kept_copy_replaced_by_a_link_to_the_other_does_not_count() {
        let (_tmp, mut p) = fixture();
        std::fs::remove_file(path(&p, 0)).unwrap();
        std::os::unix::fs::symlink(path(&p, 1), path(&p, 0)).unwrap();
        assert_eq!(simulate(&mut p), Some(1));
    }
}

/// A module whose details quote a folder name from disk.
struct OddFolder;

impl CleanupModule for OddFolder {
    fn title(&self) -> &str {
        "Odd"
    }
    fn refresh(&mut self) {}
    fn is_available(&self) -> bool {
        true
    }
    fn details(&self) -> Vec<(String, String)> {
        vec![("Looks in".into(), "evil\u{202E}gpj".into())]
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

#[test]
fn module_details_never_show_direction_overrides() {
    let p = ScanPage::new(
        "odd",
        Box::new(OddFolder),
        PathBuf::from("/h"),
        ProtectionRules::for_home("/h"),
    );
    // Before a scan the details are open.
    let h = open(p, 1000.0, 860.0);
    h.get_by_label("evilgpj");
    assert_eq!(h.query_all_by_label_contains("\u{202E}").count(), 0);
}

// ----- Keyboard: focus, activation and locked rows -----

/// The page's keyboard stop for a file: the row (wide) or card (narrow).
fn stop<'a>(h: &'a Harness<'_, (ScanPage, f32)>, name: &str) -> egui_kittest::Node<'a> {
    // Leaked so the node can outlive the query text; tests are short-lived.
    let label: &'static str = Box::leak(format!("{name}, ").into_boxed_str());
    h.get_by_label_contains(label)
}

#[test]
fn a_table_row_is_one_labelled_keyboard_stop_that_opens_with_enter() {
    let mut h = open(mixed(), 1280.0, 860.0);
    // One stop per file, not one per cell.
    assert_eq!(h.query_all_by_label_contains("old.log, ").count(), 1);
    let row = stop(&h, "old.log");
    assert_eq!(row.accesskit_node().role(), egui::accesskit::Role::Button);
    assert!(row.accesskit_node().label().unwrap().contains("Safe"));
    row.focus();
    settle(&mut h);
    h.key_press(egui::Key::Enter);
    settle(&mut h);
    assert_eq!(h.state().0.detail, Some(0));
}

#[test]
fn a_file_card_is_a_labelled_keyboard_stop_that_opens_with_enter() {
    let mut h = open(mixed(), 390.0, 844.0);
    let card = stop(&h, "new.log");
    assert_eq!(card.accesskit_node().role(), egui::accesskit::Role::Button);
    card.focus();
    settle(&mut h);
    h.key_press(egui::Key::Space);
    settle(&mut h);
    assert_eq!(h.state().0.detail, Some(1));
}

#[test]
fn space_selects_a_removable_row_and_does_nothing_on_a_locked_one() {
    let mut p = mixed();
    p.select_mode = true;
    let mut h = open(p, 1280.0, 860.0);
    // Locked: Unknown, Protected. Space does not select, open or anything.
    for locked in ["what.bin", "id.key"] {
        stop(&h, locked).focus();
        settle(&mut h);
        h.key_press(egui::Key::Space);
        settle(&mut h);
        let p = &h.state().0;
        assert!(p.selected.iter().all(|s| !s), "{locked} was selected");
        assert_eq!(p.detail, None, "{locked} opened");
        assert!(p.confirm.is_none() && p.clean_job.is_none());
    }
    // Removable: Space flips the selection, Enter opens the details.
    stop(&h, "new.log").focus();
    settle(&mut h);
    h.key_press(egui::Key::Space);
    settle(&mut h);
    assert_eq!(selected_names(&h.state().0), ["new.log"]);
    assert_eq!(h.state().0.detail, None);
    h.key_press(egui::Key::Space);
    settle(&mut h);
    assert!(selected_names(&h.state().0).is_empty());
    h.key_press(egui::Key::Enter);
    settle(&mut h);
    assert_eq!(h.state().0.detail, Some(1));
}

#[test]
fn leaving_selection_mode_keeps_the_selection() {
    let mut p = mixed();
    p.select_for_test(2);
    assert!(p.is_selecting());
    p.leave_select_mode();
    assert!(!p.is_selecting());
    assert_eq!(selected_names(&p), ["new.log", "old.log"]);
}

/// A confirmation never starts with a button the user could trigger by
/// accident: Enter and Space on a freshly opened dialog do nothing.
#[test]
fn enter_or_space_on_a_fresh_cleanup_confirmation_does_not_clean() {
    for key in [egui::Key::Enter, egui::Key::Space] {
        let mut p = mixed();
        p.selected[0] = true;
        p.selected[1] = true;
        p.open_confirm();
        let mut h = open(p, 900.0, 860.0);
        h.key_press(key);
        settle(&mut h);
        h.key_press(key);
        settle(&mut h);
        let p = &h.state().0;
        assert!(p.confirm.is_some(), "{key:?} closed the dialog");
        assert!(
            p.clean_job.is_none() && p.result.is_none(),
            "{key:?} cleaned"
        );
    }
}

/// The keyboard route to a cleanup: focus "Clean N selected…", press Enter
/// to open the dialog, then Enter again. The second press must not clean.
#[test]
fn opening_the_confirmation_with_the_keyboard_does_not_confirm_it() {
    let mut p = mixed();
    p.select_for_test(2);
    let mut h = open(p, 1280.0, 860.0);
    h.get_by_label_contains("Clean 2 selected").focus();
    settle(&mut h);
    h.key_press(egui::Key::Enter);
    settle(&mut h);
    assert!(
        h.state().0.confirm.is_some(),
        "Enter should open the dialog"
    );
    h.key_press(egui::Key::Enter);
    settle(&mut h);
    h.key_press(egui::Key::Space);
    settle(&mut h);
    let p = &h.state().0;
    assert!(p.confirm.is_some());
    assert!(p.clean_job.is_none() && p.result.is_none());
}
