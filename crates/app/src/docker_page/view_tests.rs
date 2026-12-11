//! Docker sections and the two acknowledgements. No engine is contacted.

use egui_kittest::Harness;
use egui_kittest::kittest::{NodeT, Queryable};
use rustclean_containers::{DockerItem, DockerReport, Endpoint};

use super::sections::{self, Section};
use super::*;

fn item(kind: ItemKind, id: &str, size: u64, class: SafetyClass) -> DockerItem {
    DockerItem {
        kind,
        id: id.into(),
        name: id.into(),
        detail: String::new(),
        size,
        class,
        reason: None,
    }
}

fn items() -> Vec<DockerItem> {
    use ItemKind::*;
    use SafetyClass::*;
    vec![
        item(Container, "stopped", 1, Review),
        item(Container, "running", 2, Protected),
        item(Image, "dangling", 4, Safe),
        item(Image, "used", 8, Protected),
        item(Volume, "data", 16, Protected),
        item(BuildCache, "cache", 32, Safe),
    ]
}

fn page(items: Vec<DockerItem>) -> DockerPage {
    let tmp = tempfile::tempdir().unwrap();
    let mut p = DockerPage::new(tmp.path().to_path_buf());
    let endpoint = Endpoint {
        name: "Fixture engine".into(),
        socket: PathBuf::from("/tmp/fixture.sock"),
    };
    p.endpoints = vec![endpoint.clone()];
    p.apply_report(DockerReport {
        endpoint,
        server_version: Some("1.2.3".into()),
        items,
        totals: Default::default(),
    });
    p
}

#[test]
fn sections_hold_every_item_once_and_add_up() {
    let items = items();
    let rows = sections::rows(&items, None);
    let mut seen = Vec::new();
    let mut listed = Vec::new();
    let (mut bytes_total, mut selectable_total) = (0, 0);
    for row in rows {
        match row {
            Row::Item(n) => seen.push(n),
            Row::Section {
                section,
                bytes,
                selectable,
                ..
            } => {
                listed.push(section);
                bytes_total += bytes;
                selectable_total += selectable;
            }
        }
    }
    seen.sort_unstable();
    assert_eq!(seen, (0..items.len()).collect::<Vec<_>>());
    assert_eq!(listed, Section::ALL);
    assert_eq!(bytes_total, items.iter().map(|i| i.size).sum::<u64>());
    assert_eq!(selectable_total, 1 + 4 + 32);
    // Nothing protected is presented as stopped or unused.
    for i in &items {
        if matches!(
            Section::of(i),
            Section::StoppedContainers | Section::UnusedImages
        ) {
            assert!(i.class.is_selectable(), "{}", i.id);
        }
    }
    let only = sections::rows(&items, Some(ItemKind::Volume));
    assert_eq!(only.len(), 2, "one heading, one volume");
}

fn open(p: DockerPage, width: f32, height: f32) -> Harness<'static, DockerPage> {
    let mut h = Harness::builder()
        .with_size([width, height])
        .build_ui_state(|ui, p: &mut DockerPage| p.ui(ui), p);
    settle(&mut h);
    h
}

fn settle<T>(h: &mut Harness<'_, T>) {
    for _ in 0..4 {
        h.step();
    }
}

#[test]
fn the_page_warns_that_removal_is_permanent_and_starts_read_only() {
    for (w, h) in [(1280.0, 860.0), (390.0, 844.0)] {
        let h = open(page(items()), w, h);
        h.get_by_label("Docker removals are permanent. They cannot be undone or restored.");
        h.get_by_label_contains("Fixture engine · Docker 1.2.3 · /tmp/fixture.sock");
        assert!(!h.state().select_mode);
        assert!(h.state().selected.iter().all(|s| !s));
    }
}

#[test]
fn an_engine_with_nothing_has_an_empty_state() {
    let h = open(page(Vec::new()), 900.0, 860.0);
    h.get_by_label("Nothing found");
    let mut p = page(vec![item(ItemKind::Image, "i", 1, SafetyClass::Safe)]);
    p.kind_filter = Some(ItemKind::Volume);
    let h = open(p, 900.0, 860.0);
    h.get_by_label("Nothing of this type");
}

#[test]
fn select_all_safe_leaves_protected_items_alone() {
    let mut p = page(items());
    p.select_mode = true;
    let mut h = open(p, 1000.0, 900.0);
    h.get_by_label_contains("Select all safe").click();
    settle(&mut h);
    assert_eq!(h.state().selected, [false, false, true, false, false, true]);
}

#[test]
fn removing_needs_both_acknowledgements() {
    let mut p = page(items());
    p.selected = vec![true, false, true, false, false, false];
    p.open_confirm_for_test();
    let mut h = open(p, 900.0, 900.0);
    let disabled = |h: &Harness<'_, DockerPage>, label: &str| {
        h.get_by_label(label).accesskit_node().is_disabled()
    };
    assert!(disabled(&h, "Remove permanently"));
    assert!(disabled(&h, "Simulate first"));

    h.get_by_label("I understand these Docker items cannot be recovered")
        .click();
    settle(&mut h);
    assert!(
        disabled(&h, "Remove permanently"),
        "Review is not ticked yet"
    );

    h.get_by_label("I checked the 1 items marked Review")
        .click();
    settle(&mut h);
    assert!(!disabled(&h, "Remove permanently"));

    h.get_by_label("I understand these Docker items cannot be recovered")
        .click();
    settle(&mut h);
    assert!(disabled(&h, "Remove permanently"));
    assert!(!disabled(&h, "Simulate first"));
    assert!(h.state().clean_job.is_none());
}

#[test]
fn tapping_a_card_checkbox_selects_without_opening_details() {
    let mut p = page(vec![item(ItemKind::Image, "only", 5, SafetyClass::Safe)]);
    p.select_mode = true;
    let mut h = open(p, 420.0, 900.0);
    // The first checkbox is "Allow selecting unused volumes".
    h.query_all_by_role(egui::accesskit::Role::CheckBox)
        .nth(1)
        .unwrap()
        .click();
    settle(&mut h);
    assert_eq!(h.state().selected, [true]);
    assert_eq!(h.state().detail, None);
}

#[test]
fn clicking_the_text_of_a_table_row_opens_its_details() {
    let mut h = open(page(items()), 1000.0, 900.0);
    h.get_by_label("dangling").click();
    settle(&mut h);
    assert_eq!(h.state().detail, Some(2));
}

#[test]
fn a_table_checkbox_selects_without_opening_details() {
    let mut p = page(vec![item(ItemKind::Image, "only", 5, SafetyClass::Safe)]);
    p.select_mode = true;
    let mut h = open(p, 1000.0, 900.0);
    // The first checkbox is "Allow selecting unused volumes".
    h.query_all_by_role(egui::accesskit::Role::CheckBox)
        .nth(1)
        .unwrap()
        .click();
    settle(&mut h);
    assert_eq!(h.state().selected, [true]);
    assert_eq!(h.state().detail, None);
}

const VOLUMES: &str = "Allow selecting unused volumes (volume data cannot be recovered)";

/// One selected unused volume and one selected image, volumes allowed.
fn with_volume() -> DockerPage {
    let mut p = page(vec![
        item(ItemKind::Volume, "data", 16, SafetyClass::Review),
        item(ItemKind::Image, "dangling", 4, SafetyClass::Safe),
    ]);
    p.endpoint_socket = Some(p.endpoints[0].socket.clone());
    p.allow_volumes = true;
    p.selected = vec![true, true];
    p
}

fn report_from(socket: &str, items: Vec<DockerItem>) -> DockerReport {
    DockerReport {
        endpoint: Endpoint {
            name: "Fixture engine".into(),
            socket: PathBuf::from(socket),
        },
        server_version: None,
        items,
        totals: Default::default(),
    }
}

/// Runs a made-up scan, asked for `socket` and `allow_volumes`, to its end.
fn finish_scan(
    p: &mut DockerPage,
    socket: &str,
    allow_volumes: bool,
    result: Result<DockerReport, String>,
) {
    let job = Job::spawn("test-docker", egui::Context::default(), move |_| result).unwrap();
    let request = ScanRequest {
        socket: PathBuf::from(socket),
        allow_volumes,
    };
    p.scan_job = Some((job, request));
    while p.scan_job.is_some() {
        p.poll_jobs(&egui::Context::default());
        std::thread::yield_now();
    }
}

#[test]
fn engine_and_volume_controls_are_locked_during_a_scan() {
    let disabled = |h: &Harness<'_, DockerPage>| {
        (
            h.get_by_label(VOLUMES).accesskit_node().is_disabled(),
            h.get_by_role(egui::accesskit::Role::ComboBox)
                .accesskit_node()
                .is_disabled(),
        )
    };
    let h = open(page(items()), 1000.0, 900.0);
    assert_eq!(disabled(&h), (false, false));

    let (release, wait) = std::sync::mpsc::channel::<()>();
    let mut p = page(items());
    let job = Job::spawn("held-docker", egui::Context::default(), move |_| {
        let _ = wait.recv();
        Err("released".to_string())
    })
    .unwrap();
    let request = ScanRequest {
        socket: p.endpoints[0].socket.clone(),
        allow_volumes: false,
    };
    p.scan_job = Some((job, request));
    let h = open(p, 1000.0, 900.0);
    assert_eq!(disabled(&h), (true, true));
    drop(release);
}

#[test]
fn turning_volumes_off_locks_them_without_waiting_for_a_rescan() {
    let mut p = with_volume();
    p.open_confirm_for_test();
    // No rescan runs at all.
    p.set_allow_volumes(false);
    let check = |p: &DockerPage| {
        assert_eq!(p.selected, [false, true]);
        assert!(!p.report.as_ref().unwrap().items[0].class.is_selectable());
    };
    check(&p);
    assert!(p.confirm.is_none(), "a plan with a volume must not survive");
    // The rescan fails: still locked.
    finish_scan(&mut p, "/tmp/fixture.sock", false, Err("no engine".into()));
    check(&p);
    // And "Select all safe" cannot bring it back.
    p.select_mode = true;
    let mut h = open(p, 1000.0, 900.0);
    h.get_by_label_contains("Select all safe").click();
    settle(&mut h);
    check(h.state());
}

#[test]
fn a_scan_result_for_other_settings_is_discarded() {
    let fresh = || vec![item(ItemKind::Volume, "other", 1, SafetyClass::Review)];
    // Asked with volumes allowed, which has since been turned off.
    let mut p = with_volume();
    p.set_allow_volumes(false);
    let old = report_from("/tmp/fixture.sock", fresh());
    finish_scan(&mut p, "/tmp/fixture.sock", true, Ok(old));
    assert_eq!(p.report.as_ref().unwrap().items[0].id, "data");
    assert!(!p.report.as_ref().unwrap().items[0].class.is_selectable());
    assert!(p.error.as_deref().unwrap().contains("discarded"));
    assert!(p.last_scan.is_none());

    // Asked from another engine.
    let mut p = with_volume();
    let other = report_from("/tmp/other.sock", fresh());
    finish_scan(&mut p, "/tmp/other.sock", true, Ok(other));
    assert_eq!(p.report.as_ref().unwrap().items[0].id, "data");
    assert!(p.error.as_deref().unwrap().contains("discarded"));

    // A matching result is shown.
    let mut p = with_volume();
    let same = report_from("/tmp/fixture.sock", fresh());
    finish_scan(&mut p, "/tmp/fixture.sock", true, Ok(same));
    assert_eq!(p.report.as_ref().unwrap().items[0].id, "other");
    assert!(p.error.is_none());
}

#[test]
fn dialogs_and_errors_never_show_direction_overrides() {
    let evil = |s: &str| format!("{s}\u{202E}gpj");
    let mut bad = item(ItemKind::Image, "i", 1, SafetyClass::Safe);
    bad.name = evil("name");
    bad.detail = evil("detail");
    let clean = |h: &Harness<'_, DockerPage>| {
        assert_eq!(h.query_all_by_label_contains("\u{202E}").count(), 0);
    };

    let mut p = page(vec![bad.clone()]);
    p.selected = vec![true];
    p.open_confirm_for_test();
    let h = open(p, 900.0, 900.0);
    h.get_by_label_contains("namegpj  detailgpj");
    clean(&h);

    let mut p = page(Vec::new());
    p.result = Some(rustclean_containers::DockerCleanupReport {
        dry_run: false,
        results: vec![rustclean_containers::DockerResult {
            item: bad,
            outcome: DockerOutcome::Failed(evil("engine said")),
        }],
    });
    let h = open(p, 900.0, 900.0);
    h.get_by_label_contains("namegpj: engine saidgpj");
    clean(&h);

    let mut p = page(Vec::new());
    p.error = Some(evil("scan failed"));
    let h = open(p, 900.0, 900.0);
    h.get_by_label("scan failedgpj");
    clean(&h);
}
