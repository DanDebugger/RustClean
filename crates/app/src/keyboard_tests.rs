//! Keyboard behaviour of the whole app: the palette, shortcuts, Escape,
//! focus, and the promise that no key starts a cleanup. Everything runs on a
//! fixture home folder.

use std::path::{Path, PathBuf};

use egui::{Key, Modifiers};
use egui_kittest::Harness;
use egui_kittest::kittest::{NodeT, Queryable};

use crate::app::RustCleanApp;
use crate::navigation::{self, Page};
use crate::palette::{self, Action};
use crate::prefs::{self, MotionPref, Preferences};
use crate::ui_snapshots::{docker_fixture, fake_home, wait_idle};

fn prefs_for(home: &Path, change: impl FnOnce(&mut Preferences)) {
    let mut p = Preferences::everything();
    p.motion = MotionPref::Off;
    change(&mut p);
    prefs::save(home, &p).unwrap();
}

fn app(home: &Path, size: (f32, f32)) -> Harness<'static, RustCleanApp> {
    let home: PathBuf = home.to_path_buf();
    let mut h = Harness::builder()
        .with_size([size.0, size.1])
        .build_eframe(move |cc| RustCleanApp::with_home(cc, Some(home.clone())));
    settle(&mut h);
    h
}

fn settle(h: &mut Harness<'_, RustCleanApp>) {
    for _ in 0..6 {
        h.step();
    }
}

fn loaded<'a>(h: &'a mut Harness<'_, RustCleanApp>) -> &'a mut crate::app::Loaded {
    h.state_mut().state.as_mut().unwrap()
}

fn open_palette(h: &mut Harness<'_, RustCleanApp>) {
    h.key_press_modifiers(Modifiers::COMMAND, Key::K);
    settle(h);
}

/// Whether anything on screen has this text in its label.
fn shows(h: &Harness<'_, RustCleanApp>, label: &str) -> bool {
    h.query_all_by_label_contains(label).next().is_some()
}

/// Whether a button with exactly this label is enabled.
fn enabled(h: &Harness<'_, RustCleanApp>, label: &str) -> bool {
    !h.get_by_label(label).accesskit_node().is_disabled()
}

/// Scans the fixture home so the Junk Cleaner has files to select.
fn scan_junk(h: &mut Harness<'_, RustCleanApp>) {
    let ctx = h.ctx.clone();
    loaded(h).junk.start_scan(&ctx);
    wait_idle(h);
    h.state_mut().page = Page::JunkCleaner;
    settle(h);
}

#[test]
fn the_palette_opens_filters_and_goes_to_a_page() {
    let (_tmp, home) = fake_home();
    prefs_for(&home, |_| {});
    let mut h = app(&home, (1280.0, 860.0));
    open_palette(&mut h);
    assert!(h.state().palette.is_open());
    h.get_by_label("Command palette search")
        .type_text("go dock");
    settle(&mut h);
    h.key_press(Key::Enter);
    settle(&mut h);
    assert_eq!(h.state().page, Page::Docker);
    assert!(!h.state().palette.is_open());
}

#[test]
fn arrow_keys_move_the_highlight_and_escape_closes_without_acting() {
    let (_tmp, home) = fake_home();
    prefs_for(&home, |_| {});
    let mut h = app(&home, (1280.0, 860.0));
    open_palette(&mut h);
    h.key_press(Key::Escape);
    settle(&mut h);
    assert!(!h.state().palette.is_open());
    assert_eq!(h.state().page, Page::Dashboard);

    // Entries start with the navigation list in sidebar order: Dashboard,
    // then Smart Scan. One step down and Enter opens the second.
    open_palette(&mut h);
    h.key_press(Key::ArrowDown);
    settle(&mut h);
    h.key_press(Key::Enter);
    settle(&mut h);
    assert_eq!(h.state().page, Page::SmartScan);
}

#[test]
fn the_palette_can_open_settings_and_switch_appearance() {
    let (_tmp, home) = fake_home();
    prefs_for(&home, |_| {});
    let mut h = app(&home, (1280.0, 860.0));
    open_palette(&mut h);
    h.get_by_label("Command palette search")
        .type_text("open sett");
    settle(&mut h);
    h.key_press(Key::Enter);
    settle(&mut h);
    assert_eq!(h.state().page, Page::Settings);

    for (query, want) in [
        ("appearance light", egui::ThemePreference::Light),
        ("appearance dark", egui::ThemePreference::Dark),
    ] {
        open_palette(&mut h);
        h.get_by_label("Command palette search").type_text(query);
        settle(&mut h);
        h.key_press(Key::Enter);
        settle(&mut h);
        assert_eq!(h.ctx.options(|o| o.theme_preference), want);
        // The app saves the choice like it does for the sidebar switch.
        assert_eq!(crate::theme::load_preference(&home), want);
    }
}

#[test]
fn the_palette_starts_smart_scan_which_only_reads() {
    let (_tmp, home) = fake_home();
    prefs_for(&home, |_| {});
    let mut h = app(&home, (1280.0, 860.0));
    open_palette(&mut h);
    h.get_by_label("Command palette search")
        .type_text("start smart");
    settle(&mut h);
    h.key_press(Key::Enter);
    settle(&mut h);
    assert_eq!(h.state().page, Page::SmartScan);
    wait_idle(&mut h);
    assert!(loaded(&mut h).junk.reclaimable().is_some(), "the scan ran");
    // Nothing was cleaned: no confirmation, no result screen.
    assert!(!loaded(&mut h).junk.is_selecting());
}

#[test]
fn hidden_tools_are_not_offered_by_the_palette() {
    let (_tmp, home) = fake_home();
    prefs_for(&home, |p| p.toggle("docker"));
    let h = app(&home, (1280.0, 860.0));
    let list = palette::entries(h.state().state.as_ref());
    assert!(!list.iter().any(|e| e.action == Action::Go(Page::Docker)));
    assert!(
        !list
            .iter()
            .any(|e| e.action == Action::ScanPage(Page::Docker))
    );
    assert!(list.iter().any(|e| e.action == Action::Go(Page::Settings)));
    assert!(list.iter().any(|e| e.action == Action::Go(Page::Dashboard)));
    // Visible tools with a scan can start it from the palette.
    assert!(
        list.iter()
            .any(|e| e.action == Action::ScanPage(Page::JunkCleaner))
    );
}

#[test]
fn app_shortcuts_are_ignored_while_a_dialog_is_open() {
    let (_tmp, home) = fake_home();
    prefs_for(&home, |_| {});
    let mut h = app(&home, (1280.0, 860.0));
    h.state_mut().page = Page::Memory;
    loaded(&mut h)
        .memory
        .set_reading_for_test(crate::memory_page::fixture_reading());
    loaded(&mut h).memory.confirm_quit_for_test(true);
    settle(&mut h);
    assert!(shows(&h, "Quit app"), "Quit app dialog is not open");
    open_palette(&mut h);
    assert!(!h.state().palette.is_open(), "Cmd+K opened over a dialog");
    // Escape closes the dialog, not the app or anything behind it.
    h.key_press(Key::Escape);
    settle(&mut h);
    assert!(!shows(&h, "Quit app"));
}

#[test]
fn app_shortcuts_are_ignored_while_typing_in_a_text_field() {
    let (_tmp, home) = fake_home();
    prefs_for(&home, |_| {});
    let mut h = app(&home, (1280.0, 860.0));
    scan_junk(&mut h);
    h.get_by_role(egui::accesskit::Role::TextInput).click();
    settle(&mut h);
    open_palette(&mut h);
    assert!(
        !h.state().palette.is_open(),
        "Cmd+K fired inside a text field"
    );
}

#[test]
fn search_shortcut_focuses_the_search_field_and_is_a_no_op_elsewhere() {
    let (_tmp, home) = fake_home();
    prefs_for(&home, |_| {});
    let mut h = app(&home, (1280.0, 860.0));
    scan_junk(&mut h);
    let focused = |h: &Harness<'_, RustCleanApp>| {
        h.query_all_by_role(egui::accesskit::Role::TextInput)
            .any(|n| n.accesskit_node().is_focused())
    };
    assert!(!focused(&h));
    h.key_press_modifiers(Modifiers::COMMAND, Key::F);
    settle(&mut h);
    assert!(focused(&h), "Cmd+F did not focus the page's search field");

    // The Dashboard and Settings have no search field: nothing happens, and
    // the request does not wait around for a later page.
    h.state_mut().page = Page::Settings;
    settle(&mut h);
    h.key_press_modifiers(Modifiers::COMMAND, Key::F);
    settle(&mut h);
    assert!(!focused(&h));
    h.state_mut().page = Page::JunkCleaner;
    settle(&mut h);
    assert!(!focused(&h), "a stale request focused a later page");
}

#[test]
fn escape_leaves_selection_mode_but_a_dialog_gets_it_first() {
    let (_tmp, home) = fake_home();
    prefs_for(&home, |_| {});
    let mut h = app(&home, (1280.0, 860.0));
    scan_junk(&mut h);
    loaded(&mut h).junk.select_for_test(2);
    settle(&mut h);
    assert!(loaded(&mut h).junk.is_selecting());

    // With the confirmation open, Escape closes only the confirmation.
    loaded(&mut h).junk.open_confirm();
    settle(&mut h);
    h.key_press(Key::Escape);
    settle(&mut h);
    assert!(
        loaded(&mut h).junk.is_selecting(),
        "Escape skipped the dialog"
    );

    h.key_press(Key::Escape);
    settle(&mut h);
    assert!(!loaded(&mut h).junk.is_selecting());
}

#[test]
fn escape_does_nothing_when_there_is_no_selection_mode() {
    let (_tmp, home) = fake_home();
    prefs_for(&home, |_| {});
    let mut h = app(&home, (1280.0, 860.0));
    scan_junk(&mut h);
    h.key_press(Key::Escape);
    settle(&mut h);
    assert_eq!(h.state().page, Page::JunkCleaner);
}

/// Enter and Space on a dialog that has just opened must not run its
/// destructive button. The dialogs are the Docker removal, the quarantine
/// purge and quitting an app. Every acknowledgement is ticked first, so the
/// destructive button is enabled: a disabled button would pass this test
/// even if it had the focus.
#[test]
fn enter_or_space_on_a_fresh_dialog_never_confirms_it() {
    let (_tmp, home) = fake_home();
    prefs_for(&home, |_| {});
    let mut h = app(&home, (1280.0, 860.0));
    for key in [Key::Enter, Key::Space] {
        // Docker removal.
        loaded(&mut h).docker.set_report_for_test(docker_fixture());
        h.state_mut().page = Page::Docker;
        loaded(&mut h).docker.open_confirm_for_test();
        loaded(&mut h).docker.ack_confirm_for_test();
        settle(&mut h);
        assert!(
            enabled(&h, "Remove permanently"),
            "the acknowledgements did not enable Remove permanently"
        );
        assert!(
            shows(&h, "Remove permanently"),
            "Remove permanently dialog is not open"
        );
        h.key_press(key);
        settle(&mut h);
        h.key_press(key);
        settle(&mut h);
        assert!(
            shows(&h, "Remove permanently"),
            "Remove permanently dialog is not open"
        );
        assert!(
            !loaded(&mut h).docker.is_busy(),
            "{key:?} removed Docker items"
        );
        h.key_press(Key::Escape);
        settle(&mut h);
        assert!(!shows(&h, "Remove permanently"));

        // Quarantine purge.
        h.state_mut().page = Page::Quarantine;
        crate::ui_snapshots::quarantine_fixture(loaded(&mut h), &home);
        loaded(&mut h).quarantine.confirm_for_test(true);
        settle(&mut h);
        assert!(
            shows(&h, "Delete permanently"),
            "Delete permanently dialog is not open"
        );
        h.key_press(key);
        settle(&mut h);
        h.key_press(key);
        settle(&mut h);
        assert!(
            shows(&h, "Delete permanently"),
            "Delete permanently dialog is not open"
        );
        assert!(
            !loaded(&mut h).quarantine.purging_for_test(),
            "{key:?} purged"
        );
        loaded(&mut h).quarantine.confirm_for_test(false);
        settle(&mut h);

        // Quit an app.
        h.state_mut().page = Page::Memory;
        loaded(&mut h)
            .memory
            .set_reading_for_test(crate::memory_page::fixture_reading());
        loaded(&mut h).memory.confirm_quit_for_test(true);
        settle(&mut h);
        assert!(shows(&h, "Quit app"), "Quit app dialog is not open");
        h.key_press(key);
        settle(&mut h);
        h.key_press(key);
        settle(&mut h);
        assert!(shows(&h, "Quit app"), "Quit app dialog is not open");
        loaded(&mut h).memory.confirm_quit_for_test(false);
        settle(&mut h);
    }
}

/// The cleanup confirmation ("Move N files to Trash" / "Quarantine N
/// files"), with its Review acknowledgement and a live "is running" warning
/// both ticked: Enter and Space must neither clean nor simulate.
#[test]
fn enter_or_space_on_a_fresh_cleanup_confirmation_never_cleans() {
    let (_tmp, home) = fake_home();
    prefs_for(&home, |_| {});
    let mut h = app(&home, (1280.0, 860.0));
    scan_junk(&mut h);
    for warning in [None, Some("Fixture App is running. Quit it first.")] {
        for key in [Key::Enter, Key::Space] {
            assert!(
                loaded(&mut h).junk.acked_confirm_for_test(warning),
                "the fixture has nothing to clean"
            );
            settle(&mut h);
            if warning.is_some() {
                assert!(shows(&h, "Clean anyway"), "the warning is not shown");
            }
            let clean = loaded(&mut h).junk.confirm_label_for_test().unwrap();
            assert!(enabled(&h, &clean), "{clean} is not enabled");
            h.key_press(key);
            settle(&mut h);
            h.key_press(key);
            settle(&mut h);
            assert_eq!(
                loaded(&mut h).junk.confirm_label_for_test().as_deref(),
                Some(clean.as_str()),
                "{key:?} closed or changed the confirmation (warning: {warning:?})"
            );
            // The warning must still be up, or the keys were pressed on a
            // dialog that no longer needed "Clean anyway".
            if warning.is_some() {
                assert!(shows(&h, "Clean anyway"), "the warning went away");
            }
            assert!(
                !loaded(&mut h).junk.is_busy(),
                "{key:?} started a cleanup (warning: {warning:?})"
            );
            loaded(&mut h).junk.close_confirm_for_test();
            settle(&mut h);
        }
    }
}

#[test]
fn navigation_rows_are_labelled_buttons_that_work_from_the_keyboard() {
    let (_tmp, home) = fake_home();
    prefs_for(&home, |_| {});
    let mut h = app(&home, (1280.0, 860.0));
    for page in [Page::Settings, Page::History, Page::Quarantine] {
        let label: &'static str = Box::leak(format!("{} page", page.title()).into_boxed_str());
        let row = h.get_by_label_contains(label);
        assert_eq!(row.accesskit_node().role(), egui::accesskit::Role::Button);
        row.focus();
        settle(&mut h);
        h.key_press(Key::Enter);
        settle(&mut h);
        assert_eq!(h.state().page, page);
    }
    // Reached through the rail, too.
    h.get_by_label("Collapse sidebar").focus();
    settle(&mut h);
    h.key_press(Key::Enter);
    settle(&mut h);
    h.get_by_label_contains("Settings page").focus();
    settle(&mut h);
    h.key_press(Key::Space);
    settle(&mut h);
    assert_eq!(h.state().page, Page::Settings);
}

#[test]
fn settings_lists_every_shortcut() {
    let (_tmp, home) = fake_home();
    prefs_for(&home, |_| {});
    let mut h = Harness::builder()
        .with_size([1280.0, 2800.0])
        .build_eframe({
            let home = home.clone();
            move |cc| RustCleanApp::with_home(cc, Some(home.clone()))
        });
    h.state_mut().page = Page::Settings;
    settle(&mut h);
    h.get_by_label("Keyboard shortcuts");
    for (what, keys) in crate::shortcuts::list(&h.ctx) {
        assert!(shows(&h, what), "{what}");
        assert!(shows(&h, &keys), "{keys}");
    }
}

/// With nothing running, no page asks for continuous repainting.
#[test]
fn an_idle_app_does_not_repaint_continuously_on_any_page() {
    let (_tmp, home) = fake_home();
    // With motion on, hover and selection fades must also come to rest.
    for motion in [MotionPref::Off, MotionPref::On] {
        prefs_for(&home, |p| p.motion = motion);
        let mut h = app(&home, (1280.0, 860.0));
        loaded(&mut h)
            .memory
            .set_reading_for_test(crate::memory_page::fixture_reading());
        wait_idle(&mut h);
        for page in navigation::all_pages() {
            h.state_mut().page = page;
            settle(&mut h);
            if let Err(e) = h.try_run() {
                panic!("{page:?} keeps repainting while idle (motion {motion:?}): {e}");
            }
        }
    }
}
