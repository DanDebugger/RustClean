//! Storage: what fills the disk. Read-only: this page measures and links to
//! the cleaners; it cannot move or delete anything.

use std::path::PathBuf;
use std::time::Duration;

use egui::{RichText, Ui};
use rustclean_browser::ChromeModule;
use rustclean_core::CleanupModule;
use rustclean_junk::{AppCachesModule, DeveloperModule, JunkModule};
use rustclean_storage::overview::{self, CategoryRoot, Kind, StorageOverview};
use rustclean_storage::{FolderSize, folder_sizes};

use crate::components::{
    empty_state, error, hatched_legend, legend, loading_state, section_header, stacked_bar,
};
use crate::dashboard::DiskInfo;
use crate::jobs::{Job, Poll};
use crate::navigation::Page;
use crate::scan_page::StorageScope;
use crate::theme::{self, palette, size, space};
use crate::widgets::{self, Tone, format_bytes};

/// How many entries of a folder are listed.
const MAX_ROWS: usize = 200;

pub struct StoragePage {
    home: PathBuf,
    current: PathBuf,
    job: Option<Job<Vec<FolderSize>>>,
    sizes: Option<Vec<FolderSize>>,
    /// The listing shown before the running analysis, restored on cancel.
    previous: Option<(PathBuf, Vec<FolderSize>)>,
    /// Set when the last analysis was cancelled.
    notice: Option<&'static str>,
    /// Set when the last analysis could not run or stopped.
    error: Option<String>,
    overview_job: Option<Job<StorageOverview>>,
    overview: Option<StorageOverview>,
    explore: bool,
    pub selected_scope: Option<StorageScope>,
}

impl StoragePage {
    pub fn new(home: PathBuf) -> Self {
        Self {
            current: home.clone(),
            home,
            job: None,
            sizes: None,
            previous: None,
            notice: None,
            error: None,
            overview_job: None,
            overview: None,
            explore: false,
            selected_scope: None,
        }
    }

    pub fn is_busy(&self) -> bool {
        self.job.is_some() || self.overview_job.is_some()
    }

    pub fn is_scanning_overview(&self) -> bool {
        self.overview_job.is_some()
    }

    pub fn has_overview(&self) -> bool {
        self.overview.is_some()
    }

    /// (files, bytes) looked at so far, while the overview is being built.
    pub fn overview_progress(&self) -> Option<(u64, u64)> {
        self.overview_job
            .as_ref()
            .map(|j| (j.progress.items(), j.progress.bytes()))
    }

    /// Asks a running overview to stop. The previous one is kept.
    pub fn cancel_overview(&self) {
        if let Some(job) = &self.overview_job {
            job.progress.cancel();
        }
    }

    fn analyse(&mut self, ctx: &egui::Context, dir: PathBuf) {
        if self.job.is_some() {
            return;
        }
        let target = dir.clone();
        match Job::spawn("storage", ctx.clone(), move |p| folder_sizes(&target, p)) {
            Ok(job) => {
                let shown = std::mem::replace(&mut self.current, dir);
                self.previous = self.sizes.take().map(|sizes| (shown, sizes));
                self.notice = None;
                self.error = None;
                self.job = Some(job);
            }
            Err(e) => self.error = Some(format!("Could not start the analysis: {e}")),
        }
    }

    fn cancelled_notice(had_results: bool) -> &'static str {
        if had_results {
            "Scan cancelled. Previous results kept."
        } else {
            "Scan cancelled. No results."
        }
    }

    /// Puts back the listing shown before an analysis that did not finish.
    /// Returns whether there was one.
    fn restore_previous(&mut self) -> bool {
        let Some((dir, sizes)) = self.previous.take() else {
            return false;
        };
        self.current = dir;
        self.sizes = Some(sizes);
        true
    }

    pub fn poll_jobs(&mut self) {
        if let Some(j) = &self.overview_job {
            match j.poll() {
                Poll::Pending => {}
                Poll::Done(v) => {
                    // A cancelled walk is partial: keep the previous overview.
                    if v.cancelled || j.progress.is_cancelled() {
                        self.notice = Some(Self::cancelled_notice(self.overview.is_some()));
                    } else {
                        self.overview = Some(v);
                    }
                    self.overview_job = None;
                }
                Poll::Crashed => {
                    self.overview_job = None;
                    self.error = Some("The storage analysis stopped unexpectedly.".into());
                }
            }
        }
        if let Some(j) = &self.job {
            match j.poll() {
                Poll::Pending => {}
                Poll::Done(v) => {
                    // A cancelled analysis under-reports sizes: restore the
                    // previous listing instead.
                    if j.progress.is_cancelled() {
                        let had = self.restore_previous();
                        self.notice = Some(Self::cancelled_notice(had));
                    } else {
                        self.sizes = Some(v);
                    }
                    self.job = None;
                }
                Poll::Crashed => {
                    self.job = None;
                    self.restore_previous();
                    self.error = Some("The folder analysis stopped unexpectedly.".into());
                }
            }
        }
    }

    pub fn ui(
        &mut self,
        ui: &mut Ui,
        disk: Option<DiskInfo>,
        docker_bytes: Option<u64>,
    ) -> Option<Page> {
        if self.is_busy() {
            ui.ctx().request_repaint_after(Duration::from_millis(150));
        }
        widgets::page_header(
            ui,
            Some("Monitoring"),
            "Storage",
            Some(
                "See what fills your disk. This page only reads; open a cleaner to review anything.",
            ),
        );
        let mut go = None;
        egui::ScrollArea::vertical()
            .id_salt(("storage_scroll", self.explore))
            .auto_shrink([false, false])
            .show(ui, |ui| {
                capacity_card(ui, disk);
                ui.add_space(space::S);
                ui.horizontal_wrapped(|ui| {
                    if widgets::chip(ui, !self.explore, "Categories").clicked() {
                        self.explore = false;
                    }
                    if widgets::chip(ui, self.explore, "Folder explorer").clicked() {
                        self.explore = true;
                    }
                });
                ui.add_space(space::S);
                if let Some(e) = &self.error {
                    error(ui, &widgets::display_text(e));
                    ui.add_space(space::S);
                }
                if self.explore {
                    self.explorer_ui(ui);
                } else {
                    go = self.overview_ui(ui, disk, docker_bytes);
                }
            });
        go
    }

    fn explorer_ui(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        let p = palette(ui);
        ui.add(
            egui::Label::new(
                RichText::new(widgets::display_path(&self.current))
                    .monospace()
                    .color(p.text2),
            )
            .wrap(),
        );
        let mut open = None;
        ui.horizontal_wrapped(|ui| {
            if self.current != self.home
                && ui
                    .add_enabled(self.job.is_none(), egui::Button::new("↑ Up"))
                    .clicked()
            {
                open = self.current.parent().map(|p| p.to_path_buf());
            }
            if let Some(j) = &self.job {
                loading_state(
                    ui,
                    &format!(
                        "{} · {}",
                        widgets::count(j.progress.items(), "file"),
                        format_bytes(j.progress.bytes())
                    ),
                );
                if ui.button("Cancel").clicked() {
                    j.progress.cancel();
                }
            } else {
                let label = if self.sizes.is_some() {
                    "Analyze again"
                } else if self.current == self.home {
                    "Analyze home folder"
                } else {
                    "Analyze this folder"
                };
                if ui.add(theme::primary_button(ui, label)).clicked() {
                    open = Some(self.current.clone());
                }
            }
        });
        if self.job.is_some() {
            crate::motion::busy_bar(ui);
        }
        ui.add_space(space::XS);
        if let Some(n) = self.notice {
            widgets::banner(ui, n, Tone::Info);
        }
        match &self.sizes {
            None if self.job.is_some() => crate::motion::skeleton(ui, 5),
            None => empty_state(
                ui,
                egui_phosphor::regular::FOLDER_OPEN,
                "No folder analyzed yet",
                "Analysis reads file sizes and removes nothing.",
            ),
            Some(sizes) if sizes.is_empty() => empty_state(
                ui,
                egui_phosphor::regular::FOLDER_OPEN,
                "Nothing to list here",
                "The folder is empty, or its contents could not be read.",
            ),
            Some(sizes) => {
                if let Some(dir) = folder_list(ui, sizes) {
                    open = Some(dir);
                }
            }
        }
        if let Some(dir) = open {
            self.analyse(&ctx, dir);
        }
    }

    fn overview_ui(
        &mut self,
        ui: &mut Ui,
        disk: Option<DiskInfo>,
        docker_bytes: Option<u64>,
    ) -> Option<Page> {
        let p = palette(ui);
        if let Some(j) = &self.overview_job {
            ui.horizontal_wrapped(|ui| {
                loading_state(
                    ui,
                    &format!(
                        "Analyzing… {} · {}",
                        widgets::count(j.progress.items(), "file"),
                        format_bytes(j.progress.bytes())
                    ),
                );
                if ui.button("Cancel").clicked() {
                    j.progress.cancel();
                }
            });
            crate::motion::busy_bar(ui);
        } else {
            let label = if self.overview.is_some() {
                "Analyze again"
            } else {
                "Analyze my storage"
            };
            if ui.add(theme::primary_button(ui, label)).clicked() {
                self.start_overview(ui.ctx());
            }
        }
        ui.add_space(space::XS);
        if let Some(n) = self.notice {
            widgets::banner(ui, n, Tone::Info);
        }
        let Some(overview) = &self.overview else {
            if self.overview_job.is_some() {
                crate::motion::skeleton(ui, 5);
            } else {
                empty_state(
                    ui,
                    egui_phosphor::regular::CHART_PIE,
                    "Nothing analyzed yet",
                    "Analysis reads file sizes and removes nothing.",
                );
            }
            return None;
        };
        ui.label(
            RichText::new(format!(
                "Last analyzed {} · {} places could not be read",
                widgets::time_ago(overview.at),
                overview.unreadable
            ))
            .small()
            .color(p.muted),
        );
        let mut data = overview
            .clone()
            .with_disk_used(disk.map_or(0, |d| d.total.saturating_sub(d.available)));
        if let Some(bytes) = docker_bytes {
            data.buckets.entry(Kind::Docker).or_default().bytes = bytes;
        }
        if let Some(disk) = disk {
            ui.add_space(space::XS);
            breakdown_card(ui, &data, disk);
        }
        ui.add_space(space::M);
        let mut go = None;
        section_header(ui, "Categories", None);
        theme::card(ui).show(ui, |ui| {
            ui.set_width(ui.available_width());
            let listed = Kind::ALL.iter().enumerate();
            for (n, (i, &kind)) in listed.filter(|(_, k)| **k != Kind::Other).enumerate() {
                if n > 0 {
                    ui.separator();
                }
                let unknown = data.buckets.get(&kind).is_some_and(|b| b.unknown);
                let value = if unknown {
                    "Unknown".into()
                } else if kind == Kind::Docker && docker_bytes.is_none() {
                    "Not analyzed".into()
                } else {
                    crate::motion::bytes(ui, kind.title(), data.bytes(kind))
                };
                let color = (kind != Kind::Docker).then(|| p.categories[i]);
                ui.scope(|ui| {
                    crate::motion::appear(ui, "storage_category", n);
                    if let Some(target) = self.category_row(ui, &data, kind, color, &value) {
                        go = Some(target);
                    }
                });
            }
        });
        ui.add_space(space::S);
        theme::card(ui).show(ui, |ui| {
            ui.set_width(ui.available_width());
            let value = if disk.is_some() {
                format_bytes(data.bytes(Kind::Other))
            } else {
                "Not available".into()
            };
            value_row(ui, None, Kind::Other.title(), &value);
            widgets::pill(ui, "Not fully accounted for", Tone::Unknown);
            note(
                ui,
                "This is the used space left over after the categories above. It was not scanned file by file, so RustClean cannot say what all of it is.",
            );
            note(ui, Kind::Other.explanation());
        });
        ui.add_space(space::S);
        note(
            ui,
            "Photos libraries are not opened; their disk use remains in System & other.",
        );
        note(
            ui,
            "Cloud-only files use no local disk space and may appear as zero here.",
        );
        note(
            ui,
            "Category sizes are estimates; files that share disk blocks can make their totals differ from system disk usage.",
        );
        go
    }

    /// One category. Returns the cleaner the user asked to open.
    fn category_row(
        &mut self,
        ui: &mut Ui,
        data: &StorageOverview,
        kind: Kind,
        color: Option<egui::Color32>,
        value: &str,
    ) -> Option<Page> {
        value_row(ui, color, kind.title(), value);
        let (safety, tone) = match kind {
            Kind::Caches => ("Safe to review", Tone::Safe),
            Kind::Developer | Kind::Downloads | Kind::Docker => ("Review", Tone::Review),
            Kind::Trash => ("Safe to empty in the system", Tone::Info),
            Kind::Other => ("Never touched", Tone::Protected),
            _ => ("Keep yours", Tone::Info),
        };
        widgets::pill(ui, safety, tone);
        note(ui, kind.explanation());
        if let Some(bucket) = data.buckets.get(&kind)
            && !bucket.top.is_empty()
        {
            egui::CollapsingHeader::new("Largest files")
                .id_salt(("storage_top", kind))
                .show(ui, |ui| {
                    for (path, bytes) in &bucket.top {
                        let name = path
                            .file_name()
                            .map(|n| widgets::display_path(n.as_ref()))
                            .unwrap_or_default();
                        let folder = widgets::display_text(&widgets::short_path(path, &self.home));
                        ui.add(
                            egui::Label::new(format!("{name} · {}", format_bytes(*bytes))).wrap(),
                        );
                        note(ui, &folder);
                    }
                });
        }
        let (label, target) = match kind {
            Kind::Apps => ("Review leftovers →", Page::AppCleaner),
            Kind::PhotosVideos => ("See large photos and videos →", Page::LargeFiles),
            Kind::Music => ("See large audio files →", Page::LargeFiles),
            Kind::Downloads => ("Review large files →", Page::LargeFiles),
            Kind::Documents => ("Find duplicates →", Page::DuplicateFinder),
            Kind::Caches => ("Review caches →", Page::JunkCleaner),
            Kind::Developer => ("Review developer caches →", Page::DeveloperCleaner),
            Kind::Docker => ("Review Docker →", Page::Docker),
            Kind::Trash | Kind::Other => return None,
        };
        if !ui.button(label).clicked() {
            return None;
        }
        self.selected_scope = match kind {
            Kind::PhotosVideos => Some(StorageScope::PhotosVideos),
            Kind::Music => Some(StorageScope::Music),
            Kind::Downloads => Some(StorageScope::Downloads),
            _ => None,
        };
        Some(target)
    }

    pub fn start_overview(&mut self, ctx: &egui::Context) {
        if self.overview_job.is_some() {
            return;
        }
        self.notice = None;
        self.error = None;
        let home = self.home.clone();
        let mut roots = Vec::new();
        for (module, kind) in [
            (
                Box::new(JunkModule::new(home.clone())) as Box<dyn CleanupModule>,
                Kind::Caches,
            ),
            (Box::new(AppCachesModule::new(home.clone())), Kind::Caches),
            (Box::new(ChromeModule::new(home.clone())), Kind::Caches),
            (
                Box::new(DeveloperModule::new(home.clone())),
                Kind::Developer,
            ),
        ] {
            roots.extend(
                module
                    .prepare_scan()
                    .targets
                    .into_iter()
                    .map(|t| CategoryRoot { path: t.root, kind }),
            );
        }
        match Job::spawn("storage-overview", ctx.clone(), move |progress| {
            overview::analyze_with_targets(&home, &roots, progress)
        }) {
            Ok(job) => self.overview_job = Some(job),
            Err(e) => self.error = Some(format!("Could not start the analysis: {e}")),
        }
    }

    #[cfg(test)]
    pub fn explore_for_test(&mut self, sizes: Option<Vec<FolderSize>>) {
        self.explore = sizes.is_some();
        self.sizes = sizes;
        self.current = self.home.clone();
    }
}

fn note(ui: &mut Ui, text: &str) {
    let p = palette(ui);
    ui.add(egui::Label::new(RichText::new(text).small().color(p.muted)).wrap());
}

/// A name with its figure on the right.
fn value_row(ui: &mut Ui, color: Option<egui::Color32>, name: &str, value: &str) {
    let p = palette(ui);
    ui.horizontal(|ui| {
        if let Some(color) = color {
            ui.label(RichText::new("■").color(color));
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(RichText::new(value).strong().color(p.text));
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                ui.add(
                    egui::Label::new(RichText::new(name).size(size::HEADING).strong()).truncate(),
                );
            });
        });
    });
}

fn capacity_card(ui: &mut Ui, disk: Option<DiskInfo>) {
    let p = palette(ui);
    theme::card(ui).show(ui, |ui| {
        ui.set_width(ui.available_width());
        let Some(d) = disk else {
            ui.label("Disk capacity is not available.");
            return;
        };
        let used = d.total.saturating_sub(d.available);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = space::XL;
            for (label, bytes) in [("Used", used), ("Free", d.available), ("Capacity", d.total)] {
                ui.vertical(|ui| {
                    ui.label(RichText::new(label).small().color(p.muted));
                    ui.label(
                        RichText::new(format_bytes(bytes))
                            .size(size::SECTION)
                            .strong(),
                    );
                });
            }
        });
        let fraction = if d.total > 0 {
            used as f32 / d.total as f32
        } else {
            0.0
        };
        ui.add(
            egui::ProgressBar::new(fraction)
                .fill(theme::brand::ACCENT)
                .desired_height(8.0),
        );
    });
}

/// Where the used space is: measured categories, then the unaccounted rest.
/// Docker reports its own estimate, so it is listed but not drawn.
fn breakdown_card(ui: &mut Ui, data: &StorageOverview, disk: DiskInfo) {
    let p = palette(ui);
    let fraction = |bytes: u64| {
        if disk.total > 0 {
            bytes as f32 / disk.total as f32
        } else {
            0.0
        }
    };
    let drawn: Vec<(usize, Kind)> = Kind::ALL
        .iter()
        .copied()
        .enumerate()
        .filter(|(_, k)| !matches!(k, Kind::Docker | Kind::Other))
        .collect();
    let parts: Vec<_> = drawn
        .iter()
        .map(|&(i, k)| (p.categories[i], fraction(data.bytes(k))))
        .collect();
    theme::card(ui).show(ui, |ui| {
        ui.set_width(ui.available_width());
        stacked_bar(
            ui,
            "Used space by category",
            &parts,
            fraction(data.bytes(Kind::Other)),
        );
        ui.horizontal_wrapped(|ui| {
            for &(i, kind) in &drawn {
                if data.bytes(kind) > 0 {
                    legend(ui, p.categories[i], kind.title());
                }
            }
            hatched_legend(ui, "System & other (not fully accounted for)");
            legend(ui, p.border, "Free");
        });
    });
}

/// The entries of one folder, largest first. Returns the folder to open.
fn folder_list(ui: &mut Ui, sizes: &[FolderSize]) -> Option<PathBuf> {
    let p = palette(ui);
    let max = sizes.first().map_or(1, |s| s.size).max(1);
    let mut open = None;
    theme::card(ui).show(ui, |ui| {
        ui.set_width(ui.available_width());
        for s in sizes.iter().take(MAX_ROWS) {
            let name = s
                .path
                .file_name()
                .map(|n| widgets::display_path(n.as_ref()))
                .unwrap_or_default();
            let label = if s.is_dir { format!("{name}/") } else { name };
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(RichText::new(format_bytes(s.size)).strong());
                    ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        let button = egui::Button::new(RichText::new(label).color(p.text))
                            .frame(false)
                            .truncate();
                        let resp = ui.add(button);
                        if s.is_dir && resp.on_hover_text("Open this folder").clicked() {
                            open = Some(s.path.clone());
                        }
                    });
                });
            });
            ui.add(
                egui::ProgressBar::new(s.size as f32 / max as f32)
                    .fill(theme::brand::ACCENT)
                    .desired_height(5.0),
            );
        }
        if sizes.len() > MAX_ROWS {
            note(ui, &format!("Showing the {MAX_ROWS} largest entries."));
        }
        let unreadable: u64 = sizes.iter().map(|s| s.unreadable).sum();
        if unreadable > 0 {
            note(
                ui,
                &format!("{unreadable} items could not be read, so some sizes are too small."),
            );
        }
    });
    open
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;

    fn listing(path: &str) -> Vec<FolderSize> {
        vec![FolderSize {
            path: PathBuf::from(path),
            size: 1,
            files: 1,
            unreadable: 0,
            is_dir: false,
        }]
    }

    fn open(page: StoragePage, disk: Option<DiskInfo>) -> Harness<'static, StoragePage> {
        let mut h = Harness::builder().with_size([900.0, 900.0]).build_ui_state(
            move |ui, page: &mut StoragePage| {
                page.ui(ui, disk, None);
            },
            page,
        );
        h.step();
        h.step();
        h
    }

    fn finish(page: &mut StoragePage) {
        while page.is_busy() {
            page.poll_jobs();
            std::thread::yield_now();
        }
    }

    #[test]
    fn a_cancelled_folder_analysis_restores_the_previous_listing() {
        let mut page = StoragePage::new(PathBuf::from("/h"));
        page.previous = Some((PathBuf::from("/h"), listing("/h/old")));
        page.current = PathBuf::from("/h/sub");
        let partial = listing("/h/sub/partial");
        let job = Job::spawn("test-storage", egui::Context::default(), move |_| partial).unwrap();
        job.progress.cancel();
        page.job = Some(job);
        finish(&mut page);
        assert_eq!(page.current, PathBuf::from("/h"));
        assert_eq!(page.sizes.unwrap()[0].path, PathBuf::from("/h/old"));
        assert_eq!(page.notice, Some("Scan cancelled. Previous results kept."));
    }

    #[test]
    fn a_crashed_folder_analysis_says_so_and_keeps_the_previous_listing() {
        let mut page = StoragePage::new(PathBuf::from("/h"));
        page.explore = true;
        page.previous = Some((PathBuf::from("/h"), listing("/h/old")));
        page.job = Some(
            Job::spawn("test-crash", egui::Context::default(), |_| {
                panic!("fixture crash")
            })
            .unwrap(),
        );
        finish(&mut page);
        assert!(page.sizes.is_some());
        let h = open(page, None);
        h.get_by_label("The folder analysis stopped unexpectedly.");
        h.get_by_label("old");
    }

    #[test]
    fn empty_and_loading_states_are_shown() {
        let h = open(StoragePage::new(PathBuf::from("/h")), None);
        h.get_by_label("Nothing analyzed yet");
        h.get_by_label("Disk capacity is not available.");

        let mut page = StoragePage::new(PathBuf::from("/h"));
        page.explore = true;
        let h = open(page, None);
        h.get_by_label("No folder analyzed yet");

        let (release, wait) = std::sync::mpsc::channel::<()>();
        let mut page = StoragePage::new(PathBuf::from("/h"));
        page.overview_job = Some(
            Job::spawn("test-loading", egui::Context::default(), move |p| {
                let _ = wait.recv();
                overview::analyze(&PathBuf::from("/nonexistent-fixture"), p)
            })
            .unwrap(),
        );
        let h = open(page, None);
        h.get_by_label_contains("Analyzing…");
        h.get_by_label("Cancel");
        assert!(h.query_by_label("Nothing analyzed yet").is_none());
        drop(release);
    }

    #[test]
    fn the_unscanned_rest_is_labelled_as_not_accounted_for() {
        let mut page = StoragePage::new(PathBuf::from("/h"));
        page.overview = Some(StorageOverview {
            buckets: Default::default(),
            unreadable: 0,
            at: std::time::SystemTime::now(),
            cancelled: false,
        });
        let disk = DiskInfo {
            total: 1_000,
            available: 400,
        };
        let h = open(page, Some(disk));
        h.get_by_label("Not fully accounted for");
        h.get_by_label_contains("Photos libraries are not opened");
    }

    #[test]
    fn the_folder_explorer_never_shows_direction_overrides() {
        let mut page = StoragePage::new(PathBuf::from("/h"));
        page.explore = true;
        page.current = PathBuf::from("/h/dir\u{202E}gpj");
        page.sizes = Some(listing("/h/dir/file\u{202E}gpj"));
        let h = open(page, None);
        h.get_by_label("/h/dirgpj");
        h.get_by_label("filegpj");
        assert_eq!(h.query_all_by_label_contains("\u{202E}").count(), 0);
    }
}
