//! Renders real app screens to PNG at desktop, tablet and phone widths, so
//! the responsive design can be checked visually.
//!
//! Uses a temporary fake home folder: nothing real is scanned for files,
//! and nothing is removed. Docker, Security, Memory, Quarantine and the disk
//! capacity are shown with fixture data (no engine is contacted; no real
//! startup item, process or memory figure is read).
//!
//!     cargo test -p rustclean -- --ignored ui_snapshots
//!
//! Output: `design/screenshots/<screen>-<width>.png` (git-ignored).

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;

use crate::app::RustCleanApp;
use crate::navigation::Page;

/// Desktop, tablet and phone, plus a common Windows laptop: 1366×768 at 125 %
/// scaling leaves about 1093×614 points (saved as `-1093`).
const WIDTHS: [(f32, f32); 4] = [
    (1280.0, 860.0),
    (900.0, 860.0),
    (390.0, 844.0),
    (1093.0, 614.0),
];

fn write(path: &Path, bytes: usize) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, vec![7u8; bytes]).unwrap();
    // Ten days old, so smart recommendations have something to show.
    fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(std::time::SystemTime::now() - Duration::from_secs(10 * 86_400))
        .unwrap();
}

pub(crate) fn fake_home() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let home = rustclean_safety::platform::canonicalize(tmp.path()).unwrap();
    let mb = 1024 * 1024;
    let c = home.join("Library/Caches");
    write(&c.join("com.mongodb.compass.ShipIt/update.zip"), 9 * mb);
    write(&c.join("us.zoom.updater/installer.pkg"), 5 * mb);
    write(
        &c.join("com.postmanlabs.mac/Cache/Cache_Data/f_000001"),
        3 * mb,
    );
    write(
        &c.join("com.postmanlabs.mac/Cache/Cache_Data/f_000002"),
        2 * mb,
    );
    write(&c.join("JNA/temp/jna123.dylib"), mb);
    write(&home.join("Library/Logs/zoom.us/main.log"), 2 * mb);
    write(
        &home.join("Library/Logs/DiagnosticReports/Chrome-2026-11-02.ips"),
        48 * 1024,
    );
    write(&home.join("Downloads/Setup.dmg"), 8 * mb);
    write(&home.join(".npm/_cacache/content-v2/sha512/aa/bb"), 6 * mb);
    write(&home.join(".m2/repository/org/x/x.jar"), 4 * mb);
    let ud = home.join("Library/Application Support/Google/Chrome/Default");
    write(&ud.join("Bookmarks"), 1024);
    write(&ud.join("GPUCache/data_0"), 2 * mb);
    write(
        &c.join("Google/Chrome/Default/Cache/Cache_Data/f_00a1b2"),
        7 * mb,
    );
    write(&c.join("Google/Chrome/Default/Code Cache/js/abc"), 3 * mb);
    // App Caches: an Electron app and a sandboxed app.
    let support = home.join("Library/Application Support/Slack");
    write(&support.join("Local State"), 512);
    write(&support.join("Cache/Cache_Data/f_000123"), 12 * mb);
    write(&support.join("Code Cache/js/index"), 4 * mb);
    write(&support.join("GPUCache/data_1"), mb);
    write(
        &home.join("Library/Containers/com.example.Notes/Data/Library/Caches/thumbs.db"),
        3 * mb,
    );
    (tmp, home)
}

pub(crate) fn docker_fixture() -> rustclean_containers::DockerReport {
    let usage = serde_json::json!({
        "ContainerUsage": {"TotalCount": 3, "Reclaimable": 17000000, "TotalSize": 17000000, "Items": [
            {"Id": "c1", "Names": ["/web-old"], "Image": "nginx", "ImageID": "img-n", "State": "exited", "Status": "Exited (0) 3 weeks ago", "SizeRw": 9000000}
        ]},
        "ImageUsage": {"TotalCount": 18, "Reclaimable": 9500000000u64, "TotalSize": 14360000000u64, "Items": [
            {"Id": "sha256:070539d814a5", "RepoTags": [], "Size": 3130000000u64, "SharedSize": 0, "Containers": 0},
            {"Id": "sha256:21701d28ffc9", "RepoTags": ["<none>:<none>"], "Size": 3100000000u64, "SharedSize": 0, "Containers": 0},
            {"Id": "sha256:aa", "RepoTags": ["node:20"], "Size": 1100000000u64, "SharedSize": 0, "Containers": 0},
            {"Id": "img-n", "RepoTags": ["nginx:latest"], "Size": 190000000, "SharedSize": 0, "Containers": 1}
        ]},
        "VolumeUsage": {"TotalCount": 60, "Reclaimable": 489000000, "TotalSize": 4370000000u64, "Items": [
            {"Name": "pgdata", "Driver": "local", "UsageData": {"Size": 900000000, "RefCount": 1}}
        ]},
        "BuildCacheUsage": {"TotalCount": 36, "Reclaimable": 488700000, "TotalSize": 2630000000u64, "Items": [
            {"ID": "b1", "InUse": false, "Shared": false, "Size": 488700000}
        ]}
    });
    let (items, totals) = rustclean_containers::classify_usage(&usage, false);
    rustclean_containers::DockerReport {
        endpoint: rustclean_containers::Endpoint {
            name: "OrbStack".into(),
            socket: PathBuf::from("/tmp/fixture.sock"),
        },
        server_version: Some("29.8.2".into()),
        items,
        totals,
    }
}

/// Made-up results for the pages whose real scan needs huge files or
/// installed apps.
fn view_fixture(home: &Path, view: &str) -> rustclean_core::ScanReport {
    use SafetyClass::{Protected, Review};
    use rustclean_core::{Candidate, SafetyClass};
    let file = |rel: &str, category: &str, context: &str, class, bytes: u64, reason: &str| {
        let path = home.join(rel);
        Candidate {
            target_root: path.parent().unwrap().to_path_buf(),
            path,
            size: bytes,
            disk_usage: bytes,
            category: category.into(),
            context: Some(context.into()),
            class,
            reason: Some(reason.into()),
            fingerprint: rustclean_safety::FileFingerprint {
                size: bytes,
                modified: Some(std::time::SystemTime::now() - Duration::from_secs(40 * 86_400)),
                inode: 0,
                device: 0,
            },
        }
    };
    let gb = 1_000_000_000;
    let candidates = match view {
        "large" => [
            ("Downloads/conference-recording.mp4", 4 * gb),
            ("Downloads/linux-installer.iso", 3 * gb),
            ("Projects/footage/raw-take-02.mov", 2 * gb),
            ("Downloads/dataset-export.zip", gb),
        ]
        .into_iter()
        .map(|(rel, n)| {
            let kind = rustclean_storage::file_kind(Path::new(rel));
            let why = "your file: check that you no longer need it";
            file(rel, kind, "~/Downloads", Review, n, why)
        })
        .collect(),
        "dupes" => {
            let mut v = Vec::new();
            for (set, names, n) in [
                (
                    "Set 1 · 3 copies · 800.0 MB",
                    &[
                        "Downloads/holiday.mov",
                        "Downloads/copy of holiday.mov",
                        "Projects/media/holiday.mov",
                    ][..],
                    800_000_000,
                ),
                (
                    "Set 2 · 2 copies · 40.0 MB",
                    &["Downloads/manual.pdf", "Projects/docs/manual.pdf"][..],
                    40_000_000,
                ),
            ] {
                for (k, name) in names.iter().enumerate() {
                    let (class, why) = if k == 0 {
                        (Protected, "kept copy: one copy of every set is always kept")
                    } else {
                        (Review, "identical to the kept copy")
                    };
                    v.push(file(name, "Duplicates", set, class, n, why));
                }
            }
            v
        }
        _ => {
            let why = "no installed app from this developer (com.example) was found; check before removing";
            [
                ("Library/Application Support/com.example.Editor/documents.index", "com.example.Editor", Review, 120_000_000, why),
                ("Library/Application Support/com.example.Editor/license.key", "com.example.Editor", Protected, 4_000, "Its path contains \".key\", which can mean keys or credentials"),
                ("Library/Preferences/com.example.Editor.plist", "com.example.Editor", Review, 12_000, why),
                ("Library/Logs/org.oldvendor.Sync/sync.log", "org.oldvendor.Sync", Review, 30_000_000, "no installed app from this developer (org.oldvendor) was found; check before removing"),
            ]
            .into_iter()
            .map(|(rel, id, class, n, why)| file(rel, "App leftovers", id, class, n, why))
            .collect()
        }
    };
    rustclean_core::ScanReport {
        candidates,
        ..Default::default()
    }
}

/// Every module view: read-only, opened, and in select mode.
fn shoot_views(h: &mut Harness<'_, RustCleanApp>, out: &Path, home: &Path, w: f32) {
    {
        let s = h.state_mut().state.as_mut().unwrap();
        s.large_files
            .set_report_for_test(view_fixture(home, "large"));
        s.duplicates
            .set_report_for_test(view_fixture(home, "dupes"));
        s.leftovers
            .set_report_for_test(view_fixture(home, "leftovers"));
    }
    for (page, name, expanded) in [
        (Page::JunkCleaner, "junk", false),
        (Page::AppCaches, "appcaches", false),
        (Page::BrowserCleaner, "browser", true),
        (Page::DeveloperCleaner, "developer", false),
        (Page::LargeFiles, "large", true),
        (Page::DuplicateFinder, "dupes", true),
        (Page::AppCleaner, "leftovers", true),
    ] {
        h.state_mut().page = page;
        let set = |h: &mut Harness<'_, RustCleanApp>, select, open| {
            let s = h.state_mut().state.as_mut().unwrap();
            let p = match page {
                Page::JunkCleaner => &mut s.junk,
                Page::AppCaches => &mut s.app_caches,
                Page::BrowserCleaner => &mut s.browser,
                Page::DeveloperCleaner => &mut s.developer,
                Page::LargeFiles => &mut s.large_files,
                Page::DuplicateFinder => &mut s.duplicates,
                _ => &mut s.leftovers,
            };
            p.view_for_test(select, open);
        };
        set(h, None, expanded);
        shoot_both(h, out, &format!("view-{name}"), w);
        set(h, None, !expanded);
        shoot(h, out, &format!("view-{name}-toggled"), w);
        set(h, Some(2), expanded);
        shoot(h, out, &format!("view-{name}-select"), w);
        set(h, None, expanded);
    }
    h.state_mut().page = Page::Docker;
    h.state_mut()
        .state
        .as_mut()
        .unwrap()
        .docker
        .view_for_test(false);
    shoot_both(h, out, "view-docker", w);
    h.state_mut()
        .state
        .as_mut()
        .unwrap()
        .docker
        .view_for_test(true);
    shoot(h, out, "view-docker-select", w);
}

/// A fixture operation log with fake paths. Nothing is read from disk.
pub(crate) fn history_fixture(home: &Path) -> (rustclean_core::HistoryRead, Vec<PathBuf>) {
    use rustclean_core::{HistoryEntry, HistoryKind, HistoryOutcome};
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let root = rustclean_safety::quarantine_root(&rustclean_safety::app_data_dir(home));
    let live = root.join(format!("{}-fixture", now - 3_600));
    let entry =
        |session: &str, ts: u64, kind: HistoryKind, path: PathBuf, outcome, size| HistoryEntry {
            ts_unix: ts,
            session: session.into(),
            dry_run: false,
            kind,
            path: Some(path),
            outcome,
            detail: None,
            new_location: None,
            size,
        };
    let cache = home.join("Library/Caches");
    let mut entries = Vec::new();
    for (i, name) in ["update.zip", "installer.pkg", "f_000001"]
        .iter()
        .enumerate()
    {
        entries.push(entry(
            "trash-1",
            now - 600,
            HistoryKind::Trash,
            cache.join("com.example.app").join(name),
            HistoryOutcome::Removed,
            (i as u64 + 1) * 3_000_000,
        ));
    }
    let mut skipped = entry(
        "trash-1",
        now - 600,
        HistoryKind::Trash,
        cache.join("com.example.app/busy.db"),
        HistoryOutcome::Skipped,
        4096,
    );
    skipped.detail = Some("changed since the scan".into());
    entries.push(skipped);
    entries.push(entry(
        "trash-1",
        now - 600,
        HistoryKind::Trash,
        cache.join("com.example.app/locked.bin"),
        HistoryOutcome::Failed,
        2048,
    ));
    for name in ["Setup.dmg", "Old Installer.pkg"] {
        let mut e = entry(
            "quar-1",
            now - 3_600,
            HistoryKind::Quarantine,
            home.join("Downloads").join(name),
            HistoryOutcome::Removed,
            8_000_000,
        );
        e.new_location = Some(live.join("files/Downloads").join(name));
        entries.push(e);
    }
    let mut preview = entry(
        "dry-1",
        now - 90_000,
        HistoryKind::Trash,
        cache.join("JNA/temp/jna123.dylib"),
        HistoryOutcome::WouldRemove,
        1_000_000,
    );
    preview.dry_run = true;
    entries.push(preview);
    let mut docker = entry(
        "docker-1",
        now - 200_000,
        HistoryKind::DockerApi,
        PathBuf::from("docker://OrbStack/image/sha256:070539d814a5"),
        HistoryOutcome::Removed,
        3_130_000_000,
    );
    docker.session = "docker-1".into();
    entries.push(docker);
    entries.push(HistoryEntry {
        path: None,
        kind: HistoryKind::QuitApp {
            app: "Slack".into(),
            pid: 4242,
        },
        outcome: HistoryOutcome::Other("Closed".into()),
        session: String::new(),
        size: 0,
        ..entry(
            "",
            now - 300_000,
            HistoryKind::Trash,
            PathBuf::new(),
            HistoryOutcome::Removed,
            0,
        )
    });
    entries.sort_by_key(|e| std::cmp::Reverse(e.ts_unix));
    (
        rustclean_core::HistoryRead {
            entries,
            malformed: 2,
            truncated: true,
        },
        vec![live],
    )
}

/// Startup items and processes that do not exist, with the detections the
/// rules would report for them.
pub(crate) fn audit_fixture(with_signals: bool) -> crate::security::Audit {
    use rustclean_security::rules::{persistence as per, process as proc};
    use rustclean_security::{
        Change, Detection, EvidenceKind, Finding, PersistenceItem, PersistenceReport,
        ProcessFinding, ProcessReport, RuleMeta, RunningProcess, Source, StartupState, Subject,
    };
    let item = |label: &str, program: &str, findings: Vec<Finding>| PersistenceItem {
        source: Source::UserLaunchAgent,
        label: label.into(),
        definition: PathBuf::from(format!("/Users/example/Library/LaunchAgents/{label}.plist")),
        program: Some(PathBuf::from(program)),
        arguments: Vec::new(),
        runs_at_load: true,
        disabled: false,
        findings,
    };
    let process = |pid: u32, name: &str, exe: Option<String>, findings| RunningProcess {
        pid,
        parent_pid: Some(1),
        start_time: 1,
        name: name.into(),
        executable: exe.map(PathBuf::from),
        findings,
    };
    let detection = |rule: &'static RuleMeta, subject, evidence| Detection {
        rule,
        subject,
        evidence,
        content_hash: None,
    };
    let mut items = vec![item(
        "com.example.sync",
        "/Applications/Example Sync.app/Contents/MacOS/agent",
        Vec::new(),
    )];
    let mut processes = vec![process(
        300,
        "Example Editor",
        Some("/Applications/Example Editor.app/Contents/MacOS/Example Editor".into()),
        Vec::new(),
    )];
    let mut detections = Vec::new();
    if with_signals {
        let updater = item(
            "com.example.updater",
            "/tmp/example-update/helper",
            vec![Finding::UnusualLocation("a temporary folder".into())],
        );
        detections.push(detection(
            &per::UNUSUAL_LOCATION,
            Subject::StartupItem(updater.definition.clone()),
            vec![
                (EvidenceKind::Location, "a temporary folder".into()),
                (EvidenceKind::Program, "/tmp/example-update/helper".into()),
            ],
        ));
        let old = item(
            "com.example.removed-app",
            "/Applications/Removed.app/Contents/MacOS/Removed",
            vec![Finding::ProgramMissing],
        );
        detections.push(detection(
            &per::PROGRAM_MISSING,
            Subject::StartupItem(old.definition.clone()),
            vec![(
                EvidenceKind::Program,
                "/Applications/Removed.app/Contents/MacOS/Removed".into(),
            )],
        ));
        items.splice(0..0, [updater, old]);
        // Many hits of one rule must stay one card.
        for n in 0..20 {
            let pid = 4000 + n;
            let exe = format!(
                "/Users/example/Downloads/build-tools/with-a-rather-long-folder-name/worker-{n}"
            );
            processes.insert(
                n as usize,
                process(
                    pid,
                    &format!("worker-{n}"),
                    Some(exe.clone()),
                    vec![ProcessFinding::UnusualLocation],
                ),
            );
            detections.push(detection(
                &proc::UNUSUAL_LOCATION,
                Subject::Process {
                    pid,
                    start: 1,
                    exe: Some(PathBuf::from(&exe)),
                },
                vec![
                    (EvidenceKind::Location, "the Downloads folder".into()),
                    (EvidenceKind::Program, exe),
                ],
            ));
        }
        // The updater's program is running: with its new location and change
        // this makes one incident with several signals.
        let helper = "/tmp/example-update/helper";
        processes.push(process(
            512,
            "helper",
            Some(helper.into()),
            vec![ProcessFinding::UnusualLocation],
        ));
        detections.push(detection(
            &proc::UNUSUAL_LOCATION,
            Subject::Process {
                pid: 512,
                start: 1,
                exe: Some(PathBuf::from(helper)),
            },
            vec![
                (EvidenceKind::Location, "a temporary folder".into()),
                (EvidenceKind::Program, helper.into()),
            ],
        ));
        processes.push(process(
            88,
            "systemhelper",
            None,
            vec![ProcessFinding::PathUnavailable],
        ));
        detections.push(detection(
            &proc::PATH_UNAVAILABLE,
            Subject::Process {
                pid: 88,
                start: 1,
                exe: None,
            },
            Vec::new(),
        ));
    }
    // One new and one changed item compared with the baseline. The leftover's
    // program is gone, so it has no fingerprint and cannot be ignored.
    let mut changes = std::collections::BTreeMap::new();
    if with_signals {
        let fresh = item(
            "com.example.new-helper",
            "/Applications/New Helper.app/Contents/MacOS/helper",
            vec![Finding::NewSinceBaseline],
        );
        detections.push(detection(
            &per::NEW_SINCE_BASELINE,
            Subject::StartupItem(fresh.definition.clone()),
            vec![(
                EvidenceKind::Program,
                "/Applications/New Helper.app/Contents/MacOS/helper".into(),
            )],
        ));
        let updater = items[0].definition.clone();
        items[0].findings.push(Finding::ChangedSinceBaseline);
        detections.push(detection(
            &per::CHANGED_SINCE_BASELINE,
            Subject::StartupItem(updater.clone()),
            vec![
                (EvidenceKind::Changed, "the program".into()),
                (EvidenceKind::Program, "/tmp/example-update/helper".into()),
            ],
        ));
        changes.insert(
            updater,
            Change::Changed {
                definition: false,
                program: true,
            },
        );
        changes.insert(fresh.definition.clone(), Change::New);
        changes.insert(items[1].definition.clone(), Change::NotCompared);
        items.insert(1, fresh);
    }
    let startup: Vec<StartupState> = items
        .iter()
        .zip(10u8..)
        // Different programs have different contents, or they would be
        // grouped as copies of one another.
        .map(|(i, contents)| StartupState {
            definition: i.definition.clone(),
            program: i.program.clone(),
            definition_hash: Some([1; 32]),
            program_hash: (!i.findings.contains(&Finding::ProgramMissing))
                .then_some([contents; 32]),
        })
        .collect();
    for d in &mut detections {
        if let Subject::StartupItem(path) = &d.subject {
            d.content_hash = startup
                .iter()
                .find(|s| &s.definition == path)
                .and_then(StartupState::combined);
        }
    }
    crate::security::Audit {
        startup,
        changes,
        aliases: Default::default(),
        persistence: PersistenceReport {
            items,
            unreadable_locations: if with_signals {
                vec![PathBuf::from("/Library/LaunchDaemons")]
            } else {
                Vec::new()
            },
        },
        processes: ProcessReport {
            unavailable_paths: usize::from(with_signals),
            processes,
        },
        detections,
    }
}

/// A real file check of two harmless scripts written into the fake home: one
/// can be quarantined, one is in a protected folder.
pub(crate) fn file_scan_fixture(home: &Path) -> rustclean_security::LocalScanReport {
    let scripts = [
        "Downloads/tools/.setup.sh",
        "Downloads/tools/repo/.git/.hook.sh",
    ];
    for script in scripts {
        write(&home.join(script), 64);
    }
    rustclean_security::scan_selected(
        home,
        &home.join("Downloads/tools"),
        &rustclean_core::Progress::new(),
    )
    .unwrap()
}

pub(crate) fn protection_fixture() -> rustclean_security::ProtectionReport {
    use rustclean_security::{ProtectionCheck, ProtectionStatus};
    let check = |name: &str, status, detail: &str, informational| ProtectionCheck {
        name: name.into(),
        status,
        detail: detail.into(),
        informational,
    };
    rustclean_security::ProtectionReport {
        checks: vec![
            check(
                "Gatekeeper",
                ProtectionStatus::On,
                "Gatekeeper is on.",
                false,
            ),
            check(
                "System Integrity Protection",
                ProtectionStatus::On,
                "System Integrity Protection is on.",
                false,
            ),
            check(
                "XProtect",
                ProtectionStatus::Unknown,
                "Its definitions could not be read.",
                false,
            ),
            check(
                "Application Firewall",
                ProtectionStatus::Off,
                "The firewall is off.",
                true,
            ),
        ],
        notes: vec!["Fixture data.".into()],
    }
}

/// A baseline, two ignored signals and a short timeline, all made up.
fn security_records_fixture(
    audit: &crate::security::Audit,
) -> (
    rustclean_security::Loaded<rustclean_security::Baseline>,
    rustclean_security::Loaded<rustclean_security::Allowlist>,
    rustclean_security::Loaded<rustclean_security::Timeline>,
) {
    use rustclean_security::Change;
    use rustclean_security::{Allowlist, Baseline, Event, EventKind, IgnoreKey, Loaded, Timeline};
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    // What was there before: without the new item, and with the changed
    // item's earlier program.
    let mut earlier = audit.startup.clone();
    earlier.retain(|s| audit.changes.get(&s.definition) != Some(&Change::New));
    for s in &mut earlier {
        if matches!(
            audit.changes.get(&s.definition),
            Some(Change::Changed { .. })
        ) {
            s.program_hash = Some([3; 32]);
        }
    }
    let baseline = Baseline::record(&earlier, &[], now - 6 * 86_400);
    let mut allowlist = Allowlist::default();
    // One that matches a current result, one whose file is gone.
    let matching = audit
        .detections
        .iter()
        .find(|d| d.rule.id == "PER-002")
        .and_then(IgnoreKey::of)
        .unwrap();
    allowlist.add(matching, now - 3_600);
    allowlist.add(
        IgnoreKey {
            rule: "FILE-003".into(),
            path: "/Users/example/Downloads/an-old-project/with-a-long-folder-name/.setup.sh"
                .into(),
            hash: [9; 32],
        },
        now - 5 * 86_400,
    );
    let mut events: Vec<Event> = audit
        .detections
        .iter()
        .filter(|d| d.rule.id.starts_with("PER-"))
        .filter_map(|d| Event::about(EventKind::NewDetection, now - 7_200, d))
        .collect();
    events.push(Event::new(EventKind::BaselineReset, now - 5_000));
    let ignored = audit
        .detections
        .iter()
        .find(|d| d.rule.id == "PER-002")
        .and_then(|d| Event::about(EventKind::Ignored, now - 3_600, d));
    events.extend(ignored);
    (
        Loaded::Ready(baseline),
        Loaded::Ready(allowlist),
        Loaded::Ready(Timeline {
            events,
            malformed: 1,
        }),
    )
}

/// The History tab, ignored items and every confirmation dialog.
fn shoot_security_history(h: &mut Harness<'_, RustCleanApp>, out: &Path, w: f32) {
    use crate::security::{Confirm, InventoryView, Tab};
    use rustclean_security::{Damage, Loaded, StateFile};
    fn page<'a>(h: &'a mut Harness<'_, RustCleanApp>) -> &'a mut crate::security::SecurityPage {
        &mut h.state_mut().state.as_mut().unwrap().security
    }
    page(h).set_results_for_test(None, None, None);
    page(h).set_records_for_test(Loaded::Missing, Loaded::Missing, Loaded::Missing);
    page(h).show_for_test(Tab::History);
    shoot(h, out, "security-history-empty", w);

    let audit = audit_fixture(true);
    let (baseline, allowlist, timeline) = security_records_fixture(&audit);
    page(h).set_results_for_test(Some(audit), None, None);
    page(h).set_records_for_test(baseline.clone(), allowlist.clone(), timeline.clone());
    shoot(h, out, "security-history", w);
    h.ctx.set_theme(egui::ThemePreference::Dark);
    shoot(h, out, "security-history-dark", w);
    h.ctx.set_theme(egui::ThemePreference::Light);
    for (confirm, name) in [
        (Confirm::ResetBaseline, "security-confirm-reset"),
        (Confirm::ClearTimeline, "security-confirm-clear"),
        (
            Confirm::Rebuild(StateFile::Baseline),
            "security-confirm-rebuild",
        ),
    ] {
        page(h).ask_for_test(Some(confirm));
        shoot(h, out, name, w);
    }
    page(h).ask_for_test(None);

    page(h).show_for_test(Tab::Overview);
    shoot(h, out, "security-overview-ignored", w);
    page(h).inventory_for_test(InventoryView::Startup);
    shoot(h, out, "security-startup-compared", w);
    page(h).changed_only_for_test(true);
    shoot(h, out, "security-startup-changed", w);
    page(h).changed_only_for_test(false);
    page(h).show_for_test(Tab::Overview);
    for (rule, name) in [
        ("PER-011", "security-detail-changed"),
        ("PER-002", "security-detail-ignored"),
        ("PER-001", "security-detail-no-ignore"),
    ] {
        page(h).detail_for_test(Some(rule));
        shoot(h, out, name, w);
    }
    page(h).detail_for_test(None);

    page(h).set_records_for_test(
        Loaded::Damaged(Damage::Corrupt),
        Loaded::Damaged(Damage::Newer(2)),
        timeline,
    );
    shoot(h, out, "security-damaged-overview", w);
    page(h).show_for_test(Tab::History);
    shoot(h, out, "security-history-damaged", w);
    page(h).set_records_for_test(baseline, allowlist, Loaded::Missing);
    page(h).show_for_test(Tab::Overview);
}

/// The same screen in both themes.
fn shoot_both(h: &mut Harness<'_, RustCleanApp>, out: &Path, name: &str, width: f32) {
    shoot(h, out, name, width);
    h.ctx.set_theme(egui::ThemePreference::Dark);
    shoot(h, out, &format!("{name}-dark"), width);
    h.ctx.set_theme(egui::ThemePreference::Light);
}

/// Renders every state of the Security page.
fn shoot_security(h: &mut Harness<'_, RustCleanApp>, out: &Path, home: &Path, w: f32) {
    use crate::security::{InventoryView, Tab};
    fn page<'a>(h: &'a mut Harness<'_, RustCleanApp>) -> &'a mut crate::security::SecurityPage {
        &mut h.state_mut().state.as_mut().unwrap().security
    }
    h.state_mut().page = Page::Security;
    page(h).set_results_for_test(None, None, None);
    page(h).show_for_test(Tab::Overview);
    shoot(h, out, "security-unchecked", w);
    page(h).set_results_for_test(Some(audit_fixture(false)), None, None);
    shoot(h, out, "security-empty", w);
    page(h).set_results_for_test(
        Some(audit_fixture(true)),
        Some(file_scan_fixture(home)),
        Some(protection_fixture()),
    );
    shoot(h, out, "security-overview", w);
    h.ctx.set_theme(egui::ThemePreference::Dark);
    shoot(h, out, "security-overview-dark", w);
    h.ctx.set_theme(egui::ThemePreference::Light);
    page(h).incident_for_test(true);
    shoot(h, out, "security-incident", w);
    h.ctx.set_theme(egui::ThemePreference::Dark);
    shoot(h, out, "security-incident-dark", w);
    h.ctx.set_theme(egui::ThemePreference::Light);
    page(h).incident_for_test(false);
    for (view, name) in [
        (InventoryView::Startup, "security-startup"),
        (InventoryView::Processes, "security-running"),
        (InventoryView::Activity, "security-activity"),
    ] {
        page(h).inventory_for_test(view);
        shoot(h, out, name, w);
    }
    page(h).show_for_test(Tab::Files);
    shoot(h, out, "security-files", w);
    page(h).confirm_for_test(true);
    shoot(h, out, "security-confirm", w);
    page(h).confirm_for_test(false);
    page(h).show_for_test(Tab::Protection);
    shoot(h, out, "security-protection", w);
    page(h).show_for_test(Tab::Overview);
    for (rule, name) in [
        ("PROC-003", "security-detail"),
        ("FILE-003", "security-detail-file"),
    ] {
        page(h).detail_for_test(Some(rule));
        shoot(h, out, name, w);
    }
    page(h).detail_for_test(None);
}

/// Made-up quarantine sessions: one with names from the log, one without,
/// one already emptied.
pub(crate) fn quarantine_fixture(app: &mut crate::app::Loaded, home: &Path) {
    use rustclean_safety::QuarantineSession;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let root = rustclean_safety::quarantine_root(&rustclean_safety::app_data_dir(home));
    let session = |name: &str, age: u64, files, bytes| QuarantineSession {
        dir: root.join(name),
        files,
        bytes,
        created_unix: now - age,
    };
    let sessions = vec![
        session("a", 3_600, 4, 24_000_000),
        session("b", 3 * 86_400, 112, 1_300_000_000),
        session("c", 9 * 86_400, 0, 0),
    ];
    let names = [(
        sessions[0].dir.clone(),
        vec![
            "Setup.dmg".to_string(),
            "Old Installer.pkg".to_string(),
            "a-very-long-file-name-without-any-spaces-".repeat(3),
        ],
    )]
    .into();
    app.quarantine.set_sessions_for_test(sessions, names);
}

pub(crate) fn folder_fixture(home: &Path) -> Vec<rustclean_storage::FolderSize> {
    [
        ("Library", 42_000_000_000, true),
        ("Projects", 18_000_000_000, true),
        (
            "a-very-long-folder-name-without-any-spaces-at-all-to-truncate",
            9_000_000_000,
            true,
        ),
        ("Downloads", 4_000_000_000, true),
        ("notes.txt", 12_000, false),
    ]
    .into_iter()
    .map(|(name, size, is_dir)| rustclean_storage::FolderSize {
        path: home.join(name),
        size,
        files: 1,
        unreadable: u64::from(name == "Library") * 3,
        is_dir,
    })
    .collect()
}

/// Everything the monitoring and protection pages show, made up.
pub(crate) fn monitoring_fixtures(h: &mut Harness<'_, RustCleanApp>, home: &Path) {
    let s = h.state_mut().state.as_mut().unwrap();
    s.monitor = None;
    s.pin_disk_for_test(crate::dashboard::DiskInfo {
        total: 494_000_000_000,
        available: 181_000_000_000,
    });
    s.memory
        .set_reading_for_test(crate::memory_page::fixture_reading());
    quarantine_fixture(s, home);
    let (read, live) = history_fixture(home);
    s.history
        .set_history_for_test(read, live.into_iter().map(|d| (d, 2)).collect());
}

/// No widget of these pages reaches past the right edge of the narrowest
/// window, with long names and every state that adds text.
#[test]
fn monitoring_and_protection_pages_fit_the_narrowest_window() {
    use egui_kittest::kittest::NodeT;
    let (_tmp, home) = fake_home();
    let mut preferences = crate::prefs::Preferences::everything();
    preferences.motion = crate::prefs::MotionPref::Off;
    crate::prefs::save(&home, &preferences).unwrap();
    let app_home = home.clone();
    let mut h = Harness::builder()
        .with_size([360.0, 560.0])
        .build_eframe(move |cc| RustCleanApp::with_home(cc, Some(app_home.clone())));
    h.step();
    monitoring_fixtures(&mut h, &home);
    let ctx = h.ctx.clone();
    let s = h.state_mut().state.as_mut().unwrap();
    s.storage.start_overview(&ctx);
    s.security.set_results_for_test(
        Some(audit_fixture(true)),
        Some(file_scan_fixture(&home)),
        Some(protection_fixture()),
    );
    wait_idle(&mut h);

    let check = |h: &mut Harness<'_, RustCleanApp>, what: &str| {
        for _ in 0..4 {
            h.step();
        }
        for node in h.root().children_recursive() {
            let node = node.accesskit_node();
            // Text runs inside a one-line text field scroll with it and are
            // clipped; the field itself is checked.
            if node.role() == egui::accesskit::Role::TextRun {
                continue;
            }
            if let Some(r) = node.bounding_box() {
                assert!(
                    r.x1 <= 361.0,
                    "{what}: {:?} {:?} ends at {}",
                    node.role(),
                    node.label().or_else(|| node.value()),
                    r.x1
                );
            }
        }
    };
    h.state_mut().page = Page::StorageAnalyzer;
    check(&mut h, "storage");
    h.state_mut()
        .state
        .as_mut()
        .unwrap()
        .storage
        .explore_for_test(Some(folder_fixture(&home)));
    check(&mut h, "folder explorer");
    h.state_mut().page = Page::Memory;
    check(&mut h, "memory");
    h.state_mut()
        .state
        .as_mut()
        .unwrap()
        .memory
        .confirm_quit_for_test(true);
    check(&mut h, "quit dialog");
    h.state_mut()
        .state
        .as_mut()
        .unwrap()
        .memory
        .confirm_quit_for_test(false);
    h.state_mut().page = Page::Quarantine;
    check(&mut h, "quarantine");
    let q = &mut h.state_mut().state.as_mut().unwrap().quarantine;
    q.conflict_for_test(vec![home.join("a-very-long-file-name-".repeat(5))]);
    check(&mut h, "restore conflict");
    let q = &mut h.state_mut().state.as_mut().unwrap().quarantine;
    q.confirm_for_test(true);
    check(&mut h, "purge dialog");
    let q = &mut h.state_mut().state.as_mut().unwrap().quarantine;
    q.confirm_for_test(false);
    h.state_mut().page = Page::History;
    check(&mut h, "history");
    h.state_mut().page = Page::Settings;
    check(&mut h, "settings");
    h.state_mut().page = Page::Security;
    use crate::security::Tab;
    for tab in [
        Tab::Overview,
        Tab::Inventory,
        Tab::Files,
        Tab::Protection,
        Tab::History,
    ] {
        let s = h.state_mut().state.as_mut().unwrap();
        s.security.show_for_test(tab);
        check(&mut h, &format!("security {tab:?}"));
    }
}

/// Every page, and the dialogs and modes that add text, at the narrowest
/// supported window: nothing reaches past the right edge.
#[test]
fn every_page_fits_the_narrowest_window() {
    use egui_kittest::kittest::{NodeT, Queryable};
    let (_tmp, home) = fake_home();
    let mut preferences = crate::prefs::Preferences::everything();
    preferences.motion = crate::prefs::MotionPref::Off;
    crate::prefs::save(&home, &preferences).unwrap();
    let app_home = home.clone();
    let mut h = Harness::builder()
        .with_size([360.0, 560.0])
        .build_eframe(move |cc| RustCleanApp::with_home(cc, Some(app_home.clone())));
    h.step();
    monitoring_fixtures(&mut h, &home);
    let ctx = h.ctx.clone();
    {
        let s = h.state_mut().state.as_mut().unwrap();
        s.junk.start_scan(&ctx);
        s.app_caches.start_scan(&ctx);
        s.browser.start_scan(&ctx);
        s.developer.start_scan(&ctx);
        s.large_files.start_scan(&ctx);
        s.duplicates.start_scan(&ctx);
        s.leftovers.start_scan(&ctx);
        s.storage.start_overview(&ctx);
        s.security.set_results_for_test(
            Some(audit_fixture(true)),
            Some(file_scan_fixture(&home)),
            Some(protection_fixture()),
        );
        s.docker.set_report_for_test(docker_fixture());
    }
    wait_idle(&mut h);

    let check = |h: &mut Harness<'_, RustCleanApp>, what: &str| {
        for _ in 0..4 {
            h.step();
        }
        for node in h.root().children_recursive() {
            let node = node.accesskit_node();
            if node.role() == egui::accesskit::Role::TextRun {
                continue;
            }
            if let Some(r) = node.bounding_box() {
                assert!(
                    r.x1 <= 361.0,
                    "{what}: {:?} {:?} ends at {}",
                    node.role(),
                    node.label().or_else(|| node.value()),
                    r.x1
                );
            }
        }
    };
    for page in crate::navigation::all_pages() {
        h.state_mut().page = page;
        check(&mut h, &format!("{page:?}"));
    }
    // Selection mode, the details dialog and the confirmation of each
    // cleanup page.
    for page in [
        Page::JunkCleaner,
        Page::AppCaches,
        Page::BrowserCleaner,
        Page::DeveloperCleaner,
        Page::LargeFiles,
        Page::DuplicateFinder,
        Page::AppCleaner,
    ] {
        h.state_mut().page = page;
        fn pick<'a>(
            h: &'a mut Harness<'_, RustCleanApp>,
            page: Page,
        ) -> &'a mut crate::scan_page::ScanPage {
            let s = h.state_mut().state.as_mut().unwrap();
            match page {
                Page::JunkCleaner => &mut s.junk,
                Page::AppCaches => &mut s.app_caches,
                Page::BrowserCleaner => &mut s.browser,
                Page::DeveloperCleaner => &mut s.developer,
                Page::LargeFiles => &mut s.large_files,
                Page::DuplicateFinder => &mut s.duplicates,
                _ => &mut s.leftovers,
            }
        }
        pick(&mut h, page).select_for_test(3);
        check(&mut h, &format!("{page:?} selecting"));
        pick(&mut h, page).detail_for_test(true);
        check(&mut h, &format!("{page:?} details"));
        pick(&mut h, page).detail_for_test(false);
        pick(&mut h, page).open_confirm();
        check(&mut h, &format!("{page:?} confirm"));
        pick(&mut h, page).close_confirm_for_test();
        pick(&mut h, page).view_for_test(None, true);
    }
    h.state_mut().page = Page::Docker;
    fn docker<'a>(h: &'a mut Harness<'_, RustCleanApp>) -> &'a mut crate::docker_page::DockerPage {
        &mut h.state_mut().state.as_mut().unwrap().docker
    }
    docker(&mut h).view_for_test(true);
    check(&mut h, "docker selecting");
    docker(&mut h).detail_for_test(true);
    check(&mut h, "docker details");
    docker(&mut h).detail_for_test(false);
    docker(&mut h).open_confirm_for_test();
    check(&mut h, "docker confirm");
    // The command palette, empty and filtered.
    h.key_press(egui::Key::Escape);
    h.state_mut().page = Page::Dashboard;
    h.state_mut().palette.open();
    check(&mut h, "palette");
    h.get_by_label("Command palette search").type_text("scan");
    check(&mut h, "palette filtered");
    // Guided Start.
    h.key_press(egui::Key::Escape);
    for step in 1..=3 {
        let state = h.state_mut().state.as_mut().unwrap();
        state.prefs.onboarded = false;
        state.onboarding_step = step;
        check(&mut h, &format!("guided {step}"));
    }
}

pub(crate) fn wait_idle(h: &mut Harness<'_, RustCleanApp>) {
    let start = Instant::now();
    loop {
        h.step();
        let busy = h.state().state.as_ref().is_some_and(|s| s.any_busy());
        if !busy || start.elapsed() > Duration::from_secs(60) {
            break;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    for _ in 0..4 {
        h.step();
    }
}

/// The Backup page: empty, previewed, the opt-in dialog, a finished backup
/// and the restore. Drives are fixtures, and the "drive" is a temp folder.
fn shoot_backup(h: &mut Harness<'_, RustCleanApp>, out: &Path, home: &Path, w: f32) {
    use egui_kittest::kittest::Queryable;
    use rustclean_backup::volumes::{NOT_EXTERNAL, Volume, describe_file_system};
    let mb = 1024 * 1024;
    let docs = home.join("Documents");
    write(&docs.join("Taxes 2025.pdf"), 2 * mb);
    write(&docs.join("Trip/photo-001.jpg"), 3 * mb);
    write(&docs.join("Notes/ideas.txt"), 4 * 1024);
    write(&docs.join(".env"), 200);
    let drive_dir = tempfile::tempdir().unwrap();
    let drive = rustclean_safety::platform::canonicalize(drive_dir.path()).unwrap();
    let volume = |name: &str, mount: &Path, fs: &str, free: u64, flagged: bool| {
        let (max_file_size, notes) = describe_file_system(fs);
        Volume {
            name: name.into(),
            mount_point: mount.to_path_buf(),
            file_system: fs.into(),
            available_space: free,
            removable: !flagged,
            not_external: flagged.then_some(NOT_EXTERNAL),
            max_file_size,
            notes,
        }
    };
    let ctx = h.ctx.clone();
    fn page<'a>(h: &'a mut Harness<'_, RustCleanApp>) -> &'a mut crate::backup_page::BackupPage {
        &mut h.state_mut().state.as_mut().unwrap().backup
    }
    h.state_mut().page = Page::Backup;
    page(h).set_volumes_for_test(vec![
        volume("Backup SSD", &drive, "exFAT", 480_000_000_000, false),
        volume(
            "USB stick",
            Path::new("/Volumes/USB"),
            "msdos",
            14_000_000_000,
            false,
        ),
        volume(
            "Macintosh HD",
            Path::new("/"),
            "apfs",
            120_000_000_000,
            true,
        ),
    ]);
    shoot(h, out, "backup-empty", w);
    page(h).pick_for_test(std::slice::from_ref(&docs), &drive);
    page(h).preview_for_test(&ctx);
    for _ in 0..3 {
        h.step();
    }
    if let Some(n) = h.query_by_label_contains("Not backed up (") {
        n.scroll_to_me();
    }
    shoot(h, out, "backup-preview", w);
    page(h).open_opt_in_for_test(true);
    shoot(h, out, "backup-optin", w);
    page(h).open_opt_in_for_test(false);
    page(h).back_up_for_test(&ctx);
    page(h).settle_for_test(&ctx);
    for _ in 0..3 {
        h.step();
    }
    if let Some(n) = h.query_by_label_contains("Backup complete") {
        n.scroll_to_me();
    }
    shoot(h, out, "backup-done", w);
    page(h).open_restore_for_test(true);
    shoot(h, out, "backup-restore-confirm", w);
    page(h).open_restore_for_test(false);
    let target = docs.join("Restored for screenshot");
    page(h).restore_for_test(&ctx, &target, rustclean_backup::ConflictPolicy::Skip);
    for _ in 0..3 {
        h.step();
    }
    // The page brings a fresh result into view by itself.
    for _ in 0..3 {
        h.step();
    }
    if let Some(n) = h.query_by_label_contains("Restore complete") {
        n.scroll_to_me();
    }
    shoot(h, out, "backup-restored", w);
    // Keep the fixture folders out of later pages' scans.
    let _ = std::fs::remove_dir_all(&target);
    let _ = std::fs::remove_dir_all(docs.join("Notes"));
}

fn shoot(h: &mut Harness<'_, RustCleanApp>, out: &Path, name: &str, width: f32) {
    for _ in 0..3 {
        h.step();
    }
    let img = h.render().expect("render");
    let path = out.join(format!("{name}-{}.png", width as u32));
    img.save(&path).expect("save png");
    println!("wrote {}", path.display());
}

/// Only the Backup page, at every size (quicker than all of `ui_snapshots`).
#[test]
#[ignore = "renders PNGs; run explicitly"]
fn backup_snapshots() {
    let out = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../design/screenshots");
    fs::create_dir_all(&out).unwrap();
    let (_tmp, home) = fake_home();
    let mut preferences = crate::prefs::Preferences::everything();
    preferences.motion = crate::prefs::MotionPref::Off;
    crate::prefs::save(&home, &preferences).unwrap();
    for (w, h) in WIDTHS {
        let home2 = home.clone();
        let mut harness = Harness::builder()
            .with_size([w, h])
            .with_pixels_per_point(2.0)
            .with_theme(egui::Theme::Light)
            .wgpu()
            .build_eframe(move |cc| RustCleanApp::with_home(cc, Some(home2.clone())));
        harness.step();
        shoot_backup(&mut harness, &out, &home, w);
    }
}

#[test]
#[ignore = "renders PNGs; run explicitly"]
fn ui_snapshots() {
    let out = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../design/screenshots");
    fs::create_dir_all(&out).unwrap();
    let (_tmp, home) = fake_home();
    let mut preferences = crate::prefs::Preferences::everything();
    preferences.motion = crate::prefs::MotionPref::Off;
    crate::prefs::save(&home, &preferences).unwrap();

    for (w, h) in WIDTHS {
        let home2 = home.clone();
        let mut harness = Harness::builder()
            .with_size([w, h])
            .with_pixels_per_point(2.0)
            .with_theme(egui::Theme::Light)
            .wgpu()
            .build_eframe(move |cc| RustCleanApp::with_home(cc, Some(home2.clone())));

        // Before anything has been scanned.
        harness.step();
        monitoring_fixtures(&mut harness, &home);
        std::thread::sleep(Duration::from_millis(200));
        shoot_both(&mut harness, &out, "dashboard-idle", w);
        harness.state_mut().page = Page::SmartScan;
        shoot_both(&mut harness, &out, "smartscan-before", w);
        // A cleanup page before its first scan, and while it scans.
        harness.state_mut().page = Page::LargeFiles;
        shoot_both(&mut harness, &out, "largefiles-empty", w);
        harness.state_mut().page = Page::SmartScan;
        let release = harness
            .state_mut()
            .state
            .as_mut()
            .unwrap()
            .large_files
            .hold_scan_for_test();
        shoot_both(&mut harness, &out, "smartscan-running", w);
        harness.state_mut().page = Page::LargeFiles;
        shoot_both(&mut harness, &out, "largefiles-loading", w);
        harness.state_mut().page = Page::SmartScan;
        drop(release);
        wait_idle(&mut harness);

        // Scan the file modules (fake home) and show Docker fixture data.
        {
            let ctx = harness.ctx.clone();
            let app = harness.state_mut();
            let s = app.state.as_mut().unwrap();
            s.junk.start_scan(&ctx);
            s.app_caches.start_scan(&ctx);
            s.browser.start_scan(&ctx);
            s.developer.start_scan(&ctx);
            s.security
                .set_results_for_test(Some(audit_fixture(true)), None, None);
            s.docker.set_report_for_test(docker_fixture());
        }
        wait_idle(&mut harness);

        harness.state_mut().page = Page::Dashboard;
        shoot_both(&mut harness, &out, "dashboard", w);

        harness.state_mut().page = Page::Memory;
        shoot_both(&mut harness, &out, "memory", w);
        let memory = |h: &mut Harness<'_, RustCleanApp>, open| {
            let s = h.state_mut().state.as_mut().unwrap();
            s.memory.confirm_quit_for_test(open);
        };
        memory(&mut harness, true);
        shoot(&mut harness, &out, "memory-quit", w);
        memory(&mut harness, false);

        harness.state_mut().page = Page::StorageAnalyzer;
        let ctx = harness.ctx.clone();
        harness
            .state_mut()
            .state
            .as_mut()
            .unwrap()
            .storage
            .start_overview(&ctx);
        wait_idle(&mut harness);
        shoot(&mut harness, &out, "storage", w);
        harness.ctx.set_theme(egui::ThemePreference::Dark);
        shoot(&mut harness, &out, "storage-dark", w);
        harness.ctx.set_theme(egui::ThemePreference::Light);
        let explore = |h: &mut Harness<'_, RustCleanApp>, sizes| {
            let s = h.state_mut().state.as_mut().unwrap();
            s.storage.explore_for_test(sizes);
        };
        explore(&mut harness, Some(folder_fixture(&home)));
        shoot(&mut harness, &out, "storage-folders", w);
        explore(&mut harness, None);

        for step in 1..=3 {
            let state = harness.state_mut().state.as_mut().unwrap();
            state.prefs.onboarded = false;
            state.onboarding_step = step;
            shoot(&mut harness, &out, &format!("guided-{step}"), w);
            harness.ctx.set_theme(egui::ThemePreference::Dark);
            shoot(&mut harness, &out, &format!("guided-{step}-dark"), w);
            harness.ctx.set_theme(egui::ThemePreference::Light);
        }
        let state = harness.state_mut().state.as_mut().unwrap();
        state.prefs.onboarded = true;
        state.onboarding_step = 0;
        // Guided Start starts the real monitor again.
        state.monitor = None;

        fn junk<'a>(h: &'a mut Harness<'_, RustCleanApp>) -> &'a mut crate::scan_page::ScanPage {
            &mut h.state_mut().state.as_mut().unwrap().junk
        }
        harness.state_mut().page = Page::JunkCleaner;
        shoot_both(&mut harness, &out, "junk-browse", w);
        junk(&mut harness).category_for_test(true);
        shoot(&mut harness, &out, "junk-category", w);
        junk(&mut harness).category_for_test(false);
        junk(&mut harness).select_for_test(3);
        shoot_both(&mut harness, &out, "junk", w);
        junk(&mut harness).detail_for_test(true);
        shoot_both(&mut harness, &out, "junk-detail", w);
        junk(&mut harness).detail_for_test(false);
        junk(&mut harness).completion_for_test(true);
        shoot_both(&mut harness, &out, "junk-completion", w);
        junk(&mut harness).completion_for_test(false);

        harness.state_mut().page = Page::AppCaches;
        {
            let s = harness.state_mut().state.as_mut().unwrap();
            s.app_caches.select_for_test(4);
        }
        shoot(&mut harness, &out, "appcaches", w);
        harness
            .state_mut()
            .state
            .as_mut()
            .unwrap()
            .app_caches
            .open_confirm();
        shoot_both(&mut harness, &out, "appcaches-confirm", w);
        harness
            .state_mut()
            .state
            .as_mut()
            .unwrap()
            .app_caches
            .close_confirm_for_test();
        harness.ctx.set_theme(egui::ThemePreference::Dark);
        shoot(&mut harness, &out, "appcaches-dark", w);
        harness.ctx.set_theme(egui::ThemePreference::Light);

        // One app's caches ("Clear cache…" from App Leftovers): the first
        // folder is named for the app, the second is matched by name only.
        {
            let s = harness.state_mut().state.as_mut().unwrap();
            let report = s.app_caches.report_for_test();
            let mut roots: Vec<std::path::PathBuf> = Vec::new();
            for c in &report.candidates {
                if !roots.contains(&c.target_root) {
                    roots.push(c.target_root.clone());
                }
            }
            let found = rustclean_junk::AppMatch {
                exact: roots.iter().take(1).cloned().collect(),
                by_name: roots.iter().skip(1).take(1).cloned().collect(),
            };
            s.app_caches
                .scope_for_test(crate::scan_page::AppCacheScope::new("Example App", found));
        }
        shoot_both(&mut harness, &out, "appcaches-scoped", w);
        harness
            .state_mut()
            .state
            .as_mut()
            .unwrap()
            .app_caches
            .open_confirm();
        shoot_both(&mut harness, &out, "appcaches-scoped-confirm", w);
        {
            let s = harness.state_mut().state.as_mut().unwrap();
            s.app_caches.close_confirm_for_test();
            s.app_caches.show_all_apps();
        }

        harness.state_mut().page = Page::SmartScan;
        shoot_both(&mut harness, &out, "smartscan", w);

        shoot_security(&mut harness, &out, &home, w);
        shoot_security_history(&mut harness, &out, w);

        shoot_views(&mut harness, &out, &home, w);

        harness.state_mut().page = Page::Docker;
        shoot_both(&mut harness, &out, "docker", w);
        harness
            .state_mut()
            .state
            .as_mut()
            .unwrap()
            .docker
            .detail_for_test(true);
        shoot(&mut harness, &out, "docker-detail", w);
        harness
            .state_mut()
            .state
            .as_mut()
            .unwrap()
            .docker
            .detail_for_test(false);
        harness
            .state_mut()
            .state
            .as_mut()
            .unwrap()
            .docker
            .open_confirm_for_test();
        shoot(&mut harness, &out, "docker-confirm", w);

        harness.state_mut().page = Page::History;
        harness
            .state_mut()
            .state
            .as_mut()
            .unwrap()
            .history
            .set_history_for_test(Default::default(), Default::default());
        shoot(&mut harness, &out, "history-empty", w);
        {
            let (read, live) = history_fixture(&home);
            let live = live.into_iter().map(|d| (d, 2)).collect();
            let history = &mut harness.state_mut().state.as_mut().unwrap().history;
            history.set_history_for_test(read, live);
        }
        shoot_both(&mut harness, &out, "history", w);
        harness
            .state_mut()
            .state
            .as_mut()
            .unwrap()
            .history
            .detail_for_test(true);
        shoot(&mut harness, &out, "history-detail", w);
        harness
            .state_mut()
            .state
            .as_mut()
            .unwrap()
            .history
            .detail_for_test(false);

        harness.state_mut().page = Page::Quarantine;
        fn quarantine<'a>(
            h: &'a mut Harness<'_, RustCleanApp>,
        ) -> &'a mut crate::quarantine_page::QuarantinePage {
            &mut h.state_mut().state.as_mut().unwrap().quarantine
        }
        quarantine(&mut harness).set_sessions_for_test(Vec::new(), Default::default());
        shoot(&mut harness, &out, "quarantine-empty", w);
        quarantine_fixture(harness.state_mut().state.as_mut().unwrap(), &home);
        shoot_both(&mut harness, &out, "quarantine", w);
        quarantine(&mut harness).conflict_for_test(vec![home.join("Downloads/Setup.dmg")]);
        shoot(&mut harness, &out, "quarantine-conflict", w);
        quarantine(&mut harness).confirm_for_test(true);
        shoot(&mut harness, &out, "quarantine-confirm", w);
        quarantine(&mut harness).confirm_for_test(false);

        shoot_backup(&mut harness, &out, &home, w);

        harness.state_mut().page = Page::Settings;
        shoot(&mut harness, &out, "settings", w);
        harness.ctx.set_theme(egui::ThemePreference::Dark);
        shoot(&mut harness, &out, "settings-dark", w);
        harness.ctx.set_theme(egui::ThemePreference::Light);
        // The shortcuts list sits below the fold.
        harness.get_by_label("Keyboard shortcuts").scroll_to_me();
        shoot_both(&mut harness, &out, "settings-shortcuts", w);

        // The command palette: everything, then filtered.
        harness.state_mut().page = Page::Dashboard;
        harness.state_mut().palette.open();
        shoot_both(&mut harness, &out, "palette", w);
        harness
            .get_by_label("Command palette search")
            .type_text("scan");
        shoot_both(&mut harness, &out, "palette-filtered", w);
        harness.key_press(egui::Key::Escape);
        shoot(&mut harness, &out, "palette-closed", w);

        // Keyboard focus rings: a navigation row (wide windows) and a file.
        if w >= crate::shell::SIDEBAR_MIN_WINDOW {
            harness.get_by_label_contains("Junk Cleaner page").focus();
            shoot_both(&mut harness, &out, "focus-nav", w);
        }
        harness.state_mut().page = Page::JunkCleaner;
        junk(&mut harness).view_for_test(None, true);
        shoot(&mut harness, &out, "focus-before", w);
        let focused = harness
            .query_all_by_label_contains(", Safe, ")
            .next()
            .map(|row| row.focus())
            .is_some();
        if focused {
            shoot_both(&mut harness, &out, "focus-file", w);
        }

        // The sidebar collapsed to its icon rail (wide windows only).
        if w >= crate::shell::SIDEBAR_MIN_WINDOW {
            harness.state_mut().page = Page::Dashboard;
            harness
                .state_mut()
                .state
                .as_mut()
                .unwrap()
                .prefs
                .sidebar_collapsed = true;
            shoot(&mut harness, &out, "rail", w);
            harness.ctx.set_theme(egui::ThemePreference::Dark);
            shoot(&mut harness, &out, "rail-dark", w);
            harness.ctx.set_theme(egui::ThemePreference::Light);
        }
    }
}

/// The Storage folder explorer at the cache folder ("Clear cache…" buttons,
/// enabled and disabled), then the App Caches page it opens. Only these
/// pages, at every size (quicker than all of `ui_snapshots`).
#[cfg(target_os = "macos")]
#[test]
#[ignore = "renders PNGs; run explicitly"]
fn storage_cache_snapshots() {
    let out = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../design/screenshots");
    fs::create_dir_all(&out).unwrap();
    let (_tmp, home) = fake_home();
    let mut preferences = crate::prefs::Preferences::everything();
    preferences.motion = crate::prefs::MotionPref::Off;
    crate::prefs::save(&home, &preferences).unwrap();
    // Two apps installed on this machine, each with a folder of its own.
    let caches = rustclean_safety::platform::user_cache_dir(&home);
    let apps = rustclean_apps::installed_apps(Path::new("/nonexistent-home"));
    let ids: Vec<String> = apps
        .iter()
        .filter_map(|a| a.bundle_id.clone())
        .filter(|id| !id.starts_with("com.apple."))
        .filter(|id| {
            apps.iter()
                .filter(|a| a.bundle_id.as_ref() == Some(id))
                .count()
                == 1
        })
        .take(2)
        .collect();
    assert_eq!(ids.len(), 2, "needs two installed apps with bundle IDs");
    for id in &ids {
        write(&caches.join(id).join("Cache/data_0"), 4 * 1024 * 1024);
    }
    let mut rows: Vec<rustclean_storage::FolderSize> = ids
        .iter()
        .chain(
            ["com.postmanlabs.mac", "com.mongodb.compass.ShipIt", "JNA"]
                .map(String::from)
                .iter(),
        )
        .enumerate()
        .map(|(n, name)| rustclean_storage::FolderSize {
            path: caches.join(name),
            size: 90_000_000 / (n as u64 + 1),
            files: 3,
            unreadable: 0,
            is_dir: true,
        })
        .collect();
    rows.push(rustclean_storage::FolderSize {
        path: caches.join("a-very-long-folder-name-without-any-spaces-at-all-to-truncate"),
        size: 1_000_000,
        files: 1,
        unreadable: 0,
        is_dir: true,
    });
    let owners: Vec<(PathBuf, String)> =
        ids.iter().map(|id| (caches.join(id), id.clone())).collect();
    for (w, h) in WIDTHS {
        let home2 = home.clone();
        let mut harness = Harness::builder()
            .with_size([w, h])
            .with_pixels_per_point(2.0)
            .with_theme(egui::Theme::Light)
            .wgpu()
            .build_eframe(move |cc| RustCleanApp::with_home(cc, Some(home2.clone())));
        harness.step();
        harness.state_mut().page = Page::StorageAnalyzer;
        harness
            .state_mut()
            .state
            .as_mut()
            .unwrap()
            .storage
            .explore_at_for_test(caches.clone(), rows.clone(), owners.clone());
        shoot_both(&mut harness, &out, "storage-cache-buttons", w);
        // Junk Cleaner off: the buttons stay, disabled.
        let junk = |h: &mut Harness<'_, RustCleanApp>| {
            h.state_mut().state.as_mut().unwrap().prefs.toggle("junk");
        };
        junk(&mut harness);
        shoot(&mut harness, &out, "storage-cache-disabled", w);
        junk(&mut harness);
        for _ in 0..3 {
            harness.step();
        }
        harness
            .state_mut()
            .state
            .as_mut()
            .unwrap()
            .storage
            .request_cache_for_test(&ids[0]);
        harness.step();
        harness.step();
        wait_idle(&mut harness);
        assert_eq!(
            harness.state().page,
            Page::AppCaches,
            "the hand-off opens App Caches"
        );
        shoot_both(&mut harness, &out, "appcaches-from-storage", w);
    }
}
