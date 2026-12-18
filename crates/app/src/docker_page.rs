//! Docker page: engine-API cleanup of containers, images, volumes and build
//! cache. Removals are irreversible, so a real run needs an explicit
//! acknowledgement on top of the usual confirmation.

use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use crate::widgets::format_bytes;
use egui::{Button, Checkbox, Color32, Id, Modal, RichText, ScrollArea, Ui};
use egui_extras::{Column, TableBuilder};
use rustclean_containers::{
    DockerCleanupReport, DockerOutcome, DockerPlan, DockerReport, Endpoint, ItemKind,
    discover_endpoints, execute, scan,
};
use rustclean_core::SafetyClass;

use crate::components::{FilledButton, dialog};
use crate::jobs::{Job, Poll};
use crate::scan_page::{ClassTallies, open_operation_log};
use crate::widgets;

mod sections;
#[cfg(test)]
mod view_tests;

use sections::Row;

const KINDS: [ItemKind; 4] = [
    ItemKind::Container,
    ItemKind::Image,
    ItemKind::Volume,
    ItemKind::BuildCache,
];

/// What a running scan was asked for. A result for anything else is stale.
struct ScanRequest {
    socket: PathBuf,
    allow_volumes: bool,
}

struct ConfirmState {
    plan: DockerPlan,
    review_ack: bool,
    irreversible_ack: bool,
}

/// The item list never gets shorter than this; below it the page scrolls.
const MIN_LIST_H: f32 = 240.0;
/// Narrower or shorter pages show the type filter as chips, not tiles, so
/// the list keeps its height.
const TILES_MIN_W: f32 = 960.0;
const TILES_MIN_WINDOW_H: f32 = 700.0;

pub struct DockerPage {
    home: PathBuf,
    endpoints: Vec<Endpoint>,
    /// The chosen engine, by socket: indices shift when engines start or
    /// stop between scans.
    endpoint_socket: Option<PathBuf>,
    allow_volumes: bool,

    scan_job: Option<(Job<Result<DockerReport, String>>, ScanRequest)>,
    report: Option<DockerReport>,
    pub last_scan: Option<SystemTime>,
    selected: Vec<bool>,
    kind_filter: Option<ItemKind>,
    /// Section and item rows for a filter; dropped when the report changes.
    rows: Option<(Option<ItemKind>, Vec<Row>)>,
    /// Checkboxes and the action bar appear only after "Select".
    select_mode: bool,
    /// Item whose details pop-up is open.
    detail: Option<usize>,

    confirm: Option<ConfirmState>,
    clean_job: Option<(Job<Result<DockerCleanupReport, String>>, usize)>,
    result: Option<DockerCleanupReport>,
    error: Option<String>,
}

impl DockerPage {
    pub fn new(home: PathBuf) -> Self {
        let endpoints = discover_endpoints(&home);
        Self {
            home,
            endpoints,
            endpoint_socket: None,
            allow_volumes: false,
            scan_job: None,
            report: None,
            last_scan: None,
            selected: Vec::new(),
            kind_filter: None,
            rows: None,
            select_mode: false,
            detail: None,
            confirm: None,
            clean_job: None,
            result: None,
            error: None,
        }
    }

    /// Test helper: show a given report without contacting Docker.
    #[cfg(test)]
    pub fn set_report_for_test(&mut self, report: DockerReport) {
        self.selected = report
            .items
            .iter()
            .map(|i| i.class == SafetyClass::Safe)
            .collect();
        self.report = Some(report);
        self.rows = None;
        self.select_mode = true;
    }

    /// Test helper: the list, read-only or in select mode.
    #[cfg(test)]
    pub fn view_for_test(&mut self, select: bool) {
        self.select_mode = select;
        self.confirm = None;
        self.detail = None;
    }

    /// Test helper: open the details of the first item (or close them).
    #[cfg(test)]
    pub fn detail_for_test(&mut self, open: bool) {
        self.detail = open.then_some(0);
    }

    /// Test helper: open the confirmation dialog for the current selection.
    #[cfg(test)]
    pub fn open_confirm_for_test(&mut self) {
        if let Some(report) = &self.report {
            let plan = DockerPlan::from_selection(
                report
                    .items
                    .iter()
                    .zip(&self.selected)
                    .filter(|(_, s)| **s)
                    .map(|(i, _)| i),
                false,
            );
            self.confirm = Some(ConfirmState {
                plan,
                review_ack: false,
                irreversible_ack: false,
            });
        }
    }

    /// Test helper: tick every acknowledgement in the open confirmation, so
    /// "Remove permanently" is enabled.
    #[cfg(test)]
    pub fn ack_confirm_for_test(&mut self) {
        if let Some(state) = &mut self.confirm {
            state.review_ack = true;
            state.irreversible_ack = true;
        }
    }

    /// Whether the list shows checkboxes and the action bar.
    pub fn is_selecting(&self) -> bool {
        self.select_mode
    }

    /// Back to browsing, like the "Done" button. The selection is kept.
    pub fn leave_select_mode(&mut self) {
        self.select_mode = false;
    }

    pub fn is_busy(&self) -> bool {
        self.scan_job.is_some() || self.clean_job.is_some()
    }

    /// Items of the last scan by safety class.
    pub fn summary(&self) -> Option<ClassTallies> {
        let r = self.report.as_ref()?;
        let mut tallies = ClassTallies::default();
        for i in &r.items {
            tallies.add(i.class, i.size);
        }
        Some(tallies)
    }

    pub fn is_scanning(&self) -> bool {
        self.scan_job.is_some()
    }

    pub fn has_error(&self) -> bool {
        self.error.is_some()
    }

    pub fn reclaimable(&self) -> Option<u64> {
        self.report.as_ref().map(DockerReport::reclaimable)
    }

    pub fn reported_total_bytes(&self) -> Option<u64> {
        self.report
            .as_ref()
            .map(|report| report.totals.values().map(|kind| kind.size).sum())
    }

    pub fn has_engine(&self) -> bool {
        !self.endpoints.is_empty()
    }

    /// Index of the chosen engine in `endpoints` (the first if the chosen
    /// one is gone).
    fn endpoint_index(&self) -> usize {
        self.endpoint_socket
            .as_ref()
            .and_then(|s| self.endpoints.iter().position(|e| &e.socket == s))
            .unwrap_or(0)
    }

    /// Shows a new scan result. Keeps what was selected if it still exists
    /// and is still selectable (classes may change between scans); removed
    /// items simply disappear.
    fn apply_report(&mut self, report: DockerReport) {
        let keep = self.selected_keys();
        self.selected = report
            .items
            .iter()
            .map(|i| i.class.is_selectable() && keep.contains(&(i.kind, i.id.clone())))
            .collect();
        self.report = Some(report);
        // Indices refer to the old list.
        self.detail = None;
        self.rows = None;
    }

    /// Turning volumes off takes effect at once: it does not wait for the
    /// rescan, which may fail or never run.
    fn set_allow_volumes(&mut self, allow: bool) {
        self.allow_volumes = allow;
        if allow {
            return;
        }
        let Some(report) = &mut self.report else {
            return;
        };
        for (item, selected) in report.items.iter_mut().zip(&mut self.selected) {
            if item.kind == ItemKind::Volume {
                *selected = false;
                if item.class.is_selectable() {
                    item.class = SafetyClass::Protected;
                    item.reason =
                        Some("volumes may hold databases; enable volume cleanup to select".into());
                }
            }
        }
        // A pending plan may still list a volume.
        self.confirm = None;
        self.rows = None;
    }

    /// Selection keyed by item, so it survives a rescan (kind + id).
    fn selected_keys(&self) -> std::collections::HashSet<(ItemKind, String)> {
        let Some(r) = &self.report else {
            return Default::default();
        };
        r.items
            .iter()
            .zip(&self.selected)
            .filter(|(_, s)| **s)
            .map(|(i, _)| (i.kind, i.id.clone()))
            .collect()
    }

    pub fn start_scan(&mut self, ctx: &egui::Context) {
        if self.is_busy() {
            return;
        }
        self.endpoints = discover_endpoints(&self.home);
        let Some(ep) = self.endpoints.get(self.endpoint_index()).cloned() else {
            self.error = Some("No Docker engine socket found.".into());
            return;
        };
        self.error = None;
        self.endpoint_socket = Some(ep.socket.clone());
        let allow_volumes = self.allow_volumes;
        let request = ScanRequest {
            socket: ep.socket.clone(),
            allow_volumes,
        };
        match Job::spawn("docker-scan", ctx.clone(), move |_| {
            scan(&ep, allow_volumes).map_err(|e| e.to_string())
        }) {
            Ok(j) => self.scan_job = Some((j, request)),
            Err(e) => self.error = Some(format!("could not start scan: {e}")),
        }
    }

    pub fn poll_jobs(&mut self, ctx: &egui::Context) {
        if let Some((job, request)) = &self.scan_job {
            let current = self.endpoint_socket.as_ref() == Some(&request.socket)
                && self.allow_volumes == request.allow_volumes;
            match job.poll() {
                Poll::Pending => {}
                Poll::Done(_) if !current => {
                    self.scan_job = None;
                    self.error = Some(
                        "The engine or volume setting changed during the scan, so its result was discarded. Rescan to continue."
                            .into(),
                    );
                }
                Poll::Done(Ok(report)) => {
                    self.apply_report(report);
                    self.last_scan = Some(SystemTime::now());
                    self.scan_job = None;
                }
                Poll::Done(Err(e)) => {
                    self.scan_job = None;
                    self.error = Some(e);
                }
                Poll::Crashed => {
                    self.scan_job = None;
                    self.error = Some("The Docker scan stopped unexpectedly.".into());
                }
            }
        }
        if let Some((job, _)) = &self.clean_job {
            match job.poll() {
                Poll::Pending => {}
                Poll::Done(Ok(report)) => {
                    self.clean_job = None;
                    let real = !report.dry_run;
                    self.result = Some(report);
                    if real {
                        // Done: leave select mode; the result dialog lists
                        // anything that was skipped or failed.
                        self.selected.iter_mut().for_each(|s| *s = false);
                        self.select_mode = false;
                        // Engine state changed; show the current truth.
                        self.start_scan(ctx);
                    }
                }
                Poll::Done(Err(e)) => {
                    self.clean_job = None;
                    self.error = Some(e);
                }
                Poll::Crashed => {
                    self.clean_job = None;
                    self.error = Some(
                        "Docker cleanup stopped unexpectedly. Rescan to see the current state."
                            .into(),
                    );
                }
            }
        }
    }

    pub fn ui(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        if self.is_busy() {
            ctx.request_repaint_after(Duration::from_millis(150));
        }
        if self.report.is_some() && (self.select_mode || self.clean_job.is_some()) {
            egui::Panel::bottom("docker_footer")
                .frame(egui::Frame::new().inner_margin(egui::Margin {
                    left: 0,
                    right: 0,
                    top: 8,
                    bottom: 4,
                }))
                .show(ui, |ui| self.footer_ui(ui));
        }

        self.header_ui(ui, &ctx);
        if let Some(e) = &self.error {
            widgets::error(ui, widgets::display_text(e));
        }
        if self.report.is_some() {
            // On short windows the page scrolls, so the list never runs
            // into the action bar below it.
            let viewport_h = ui.available_height();
            ScrollArea::vertical()
                .id_salt("docker_page")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    let top = ui.cursor().top();
                    ui.add_space(6.0);
                    self.summary_ui(ui);
                    ui.add_space(6.0);
                    let used = ui.cursor().top() - top;
                    let h = (viewport_h - used - 4.0).max(MIN_LIST_H);
                    let w = ui.available_width();
                    ui.allocate_ui_with_layout(
                        egui::vec2(w, h),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.set_min_height(h);
                            ui.set_max_height(h);
                            self.table_ui(ui);
                        },
                    );
                });
        }
        self.detail_dialog(&ctx);
        self.confirm_dialog(&ctx);
        self.result_dialog(&ctx);
    }

    fn header_ui(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        let p = crate::theme::palette(ui);
        // All from the engine that was scanned.
        let subtitle = match &self.report {
            Some(r) => format!(
                "{} · {} · {}",
                widgets::display_text(&r.endpoint.name),
                r.server_version.as_deref().map_or_else(
                    || "version not reported".to_string(),
                    |v| format!("Docker {}", widgets::display_text(v))
                ),
                widgets::display_text(&widgets::tilde_path(&r.endpoint.socket, &self.home)),
            ),
            None => "Scanning only asks Docker for disk usage; nothing is removed.".into(),
        };
        let mut scan = false;
        let mut toggle_select = false;
        let busy = self.is_busy();
        let has_engine = !self.endpoints.is_empty();
        let has_report = self.report.is_some();
        let select_mode = self.select_mode;
        let label = if self.report.is_some() {
            format!("{}  Rescan", egui_phosphor::regular::ARROW_CLOCKWISE)
        } else {
            format!("{}  Scan Docker", egui_phosphor::regular::MAGNIFYING_GLASS)
        };
        widgets::header_with_action(ui, Some("Cleanup"), "Docker", Some(&subtitle), |ui| {
            if busy {
                ui.spinner();
            } else {
                if ui
                    .add_enabled(has_engine, crate::theme::primary_button(ui, &label))
                    .clicked()
                {
                    scan = true;
                }
                if has_report {
                    let text = if select_mode {
                        format!("{}  Done", egui_phosphor::regular::CHECK)
                    } else {
                        format!("{}  Select", egui_phosphor::regular::CHECK_SQUARE)
                    };
                    if ui
                        .add(Button::new(text).min_size(egui::vec2(0.0, 32.0)))
                        .on_hover_text(if select_mode {
                            "Leave selection mode (Esc). Your selection is kept."
                        } else {
                            "Choose Docker items to remove"
                        })
                        .clicked()
                    {
                        toggle_select = true;
                    }
                }
            }
        });
        if toggle_select {
            self.select_mode = !self.select_mode;
        }

        widgets::banner(
            ui,
            "Docker removals are permanent. They cannot be undone or restored.",
            widgets::Tone::Protected,
        );

        if self.endpoints.is_empty() {
            widgets::callout(
                ui,
                "No Docker engine found (checked OrbStack, Docker Desktop, Colima, Rancher Desktop, /var/run/docker.sock and DOCKER_HOST). Start Docker, then scan again.",
                widgets::Tone::Unknown,
            );
        }
        ui.horizontal_wrapped(|ui| {
            if !self.endpoints.is_empty() {
                ui.label(RichText::new("Engine").color(p.muted));
                let current = self.endpoint_index();
                let mut chosen = current;
                // Name only (paths are long); the socket is on hover.
                let width = (ui.available_width() - 16.0).clamp(120.0, 260.0);
                // Locked while busy: the running job belongs to one engine.
                ui.add_enabled_ui(!busy, |ui| {
                    egui::ComboBox::from_id_salt("docker_endpoint")
                        .selected_text(widgets::display_text(&self.endpoints[current].name))
                        .width(width)
                        .show_ui(ui, |ui| {
                            for (i, ep) in self.endpoints.iter().enumerate() {
                                ui.selectable_value(
                                    &mut chosen,
                                    i,
                                    widgets::display_text(&ep.name),
                                )
                                .on_hover_text(widgets::display_path(&ep.socket));
                            }
                        })
                        .response
                        .on_hover_text(widgets::display_path(&self.endpoints[current].socket));
                });
                if chosen != current {
                    // Results belong to one engine: never show (or act on)
                    // another engine's list under the new name.
                    self.endpoint_socket = Some(self.endpoints[chosen].socket.clone());
                    self.report = None;
                    self.selected.clear();
                    self.kind_filter = None;
                    scan = true;
                }
            }
            if self.scan_job.is_some() {
                ui.label(RichText::new("Asking Docker for disk usage…").color(p.muted));
            } else if let Some((job, total)) = &self.clean_job {
                ui.label(format!("Removing… {} of {total}", job.progress.items()));
                if ui.button("Cancel").clicked() {
                    job.progress.cancel();
                }
            }
        });
        let mut allow_volumes = self.allow_volumes;
        ui.add_enabled(
            !busy,
            Checkbox::new(
                &mut allow_volumes,
                "Allow selecting unused volumes (volume data cannot be recovered)",
            ),
        );
        if allow_volumes != self.allow_volumes {
            self.set_allow_volumes(allow_volumes);
            scan |= self.report.is_some();
        }
        egui::CollapsingHeader::new(RichText::new("How Docker cleanup works").color(p.text2))
            .id_salt("docker_about")
            .show(ui, |ui| {
                ui.add(
                    egui::Label::new(
                        RichText::new(
                            "RustClean uses the Docker API only and never touches Docker's disk image. \
                             Running containers, images they use and volumes in use are never offered. \
                             Docker removals cannot be undone.",
                        )
                        .small()
                        .color(p.muted),
                    )
                    .wrap(),
                );
            });
        if scan && !busy {
            self.start_scan(ctx);
        }
    }

    fn summary_ui(&mut self, ui: &mut Ui) {
        let Some(report) = &self.report else { return };
        let p = crate::theme::palette(ui);
        ui.add(
            egui::Label::new(
                RichText::new(format!(
                    "Docker estimates {} reclaimable now",
                    format_bytes(report.totals.values().map(|t| t.reclaimable).sum()),
                ))
                .color(p.text2),
            )
            .wrap(),
        );
        ui.add_space(4.0);
        let mut new_filter = None;
        let kind_filter = self.kind_filter;
        let short = ui.ctx().content_rect().height() < TILES_MIN_WINDOW_H;
        if ui.available_width() < TILES_MIN_W || short {
            // Compact filter chips instead of tiles.
            ui.horizontal_wrapped(|ui| {
                if widgets::chip(ui, kind_filter.is_none(), "All").clicked() {
                    new_filter = Some(None);
                }
                for kind in KINDS {
                    let t = report.totals.get(&kind).cloned().unwrap_or_default();
                    let active = kind_filter == Some(kind);
                    let label = format!("{} · {}", kind.label(), format_bytes(t.reclaimable));
                    if widgets::chip(ui, active, &label).clicked() {
                        new_filter = Some(if active { None } else { Some(kind) });
                    }
                }
            });
            ui.add_space(6.0);
            if let Some(f) = new_filter {
                self.kind_filter = f;
            }
            return;
        }
        let cols = crate::dashboard::grid_columns(ui.available_width());
        widgets::card_grid(ui, KINDS.len(), cols, 10.0, |ui, i| {
            let kind = KINDS[i];
            let t = report.totals.get(&kind).cloned().unwrap_or_default();
            let selectable: u64 = report
                .items
                .iter()
                .filter(|it| it.kind == kind && it.class.is_selectable())
                .map(|it| it.size)
                .sum();
            let active = kind_filter == Some(kind);
            let frame = crate::theme::card(ui).fill(if active { p.accent_soft } else { p.surface });
            let resp = frame
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(kind.label()).strong().color(if active {
                        p.accent
                    } else {
                        p.text
                    }));
                    ui.label(
                        RichText::new(format_bytes(t.reclaimable))
                            .size(22.0)
                            .strong(),
                    );
                    ui.label(
                        RichText::new(format!(
                            "{} total · {} selectable",
                            t.count,
                            format_bytes(selectable)
                        ))
                        .small()
                        .color(p.muted),
                    );
                })
                .response
                .interact(egui::Sense::click())
                .on_hover_text("Show only this type");
            widgets::describe(
                &resp,
                format!(
                    "{}, {} to free, {} total",
                    kind.label(),
                    format_bytes(t.reclaimable),
                    t.count
                ),
                active,
            );
            crate::components::focus_ring(ui, &resp);
            if resp.clicked() {
                new_filter = Some(if active { None } else { Some(kind) });
            }
        });
        ui.add(
            egui::Label::new(
                RichText::new("\"Selectable\" includes images that are freed only if their stopped containers are removed too.")
                    .small()
                    .color(p.muted),
            )
            .wrap(),
        );
        if let Some(f) = new_filter {
            self.kind_filter = f;
        }
    }

    fn table_ui(&mut self, ui: &mut Ui) {
        let Some(report) = &self.report else { return };
        let p = crate::theme::palette(ui);
        let filter = self.kind_filter;
        if self.rows.as_ref().is_none_or(|(f, _)| *f != filter) {
            self.rows = Some((filter, sections::rows(&report.items, filter)));
        }
        let Some((_, rows)) = &self.rows else { return };
        if rows.is_empty() {
            let (title, text) = if report.items.is_empty() {
                (
                    "Nothing found",
                    "Docker reported no containers, images, volumes or build cache to list.",
                )
            } else {
                (
                    "Nothing of this type",
                    "Choose another type above to see more.",
                )
            };
            widgets::empty_state(ui, egui_phosphor::regular::FUNNEL, title, text);
            return;
        }
        // Docker's own estimate for a section that is one whole type.
        let estimate = |section: sections::Section| {
            let kind = match section {
                sections::Section::StoppedContainers => ItemKind::Container,
                sections::Section::UnusedImages => ItemKind::Image,
                sections::Section::BuildCache => ItemKind::BuildCache,
                sections::Section::Volumes => ItemKind::Volume,
                sections::Section::InUse => return None,
            };
            report.totals.get(&kind).map(|t| t.reclaimable)
        };
        let heading = |ui: &mut Ui, section: sections::Section, items: usize, selectable: u64| {
            ui.label(RichText::new(section.icon()).size(17.0).color(p.text2));
            ui.vertical(|ui| {
                ui.add(
                    egui::Label::new(
                        RichText::new(format!("{} · {items}", section.title()))
                            .strong()
                            .color(p.text),
                    )
                    .truncate(),
                );
                let mut line = String::new();
                if section != sections::Section::InUse {
                    line = format!("{} selectable", format_bytes(selectable));
                    if let Some(e) = estimate(section) {
                        line.push_str(&format!(
                            " · Docker estimates {} reclaimable",
                            format_bytes(e)
                        ));
                    }
                    line.push_str(" · ");
                }
                line.push_str(section.note());
                ui.add(egui::Label::new(RichText::new(&line).small().color(p.muted)).truncate())
                    .on_hover_text(line);
            });
        };
        let narrow = ui.available_width() < 640.0;
        let body_h = ui.text_style_height(&egui::TextStyle::Body);
        let small_h = ui.text_style_height(&egui::TextStyle::Small);
        let select_mode = self.select_mode;
        let open_detail = self.detail;
        let mut clicked = None;
        let selected = &mut self.selected;
        crate::theme::card(ui)
            .inner_margin(egui::Margin::same(0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                if narrow {
                    let row_h = body_h + small_h + 34.0;
                    egui::ScrollArea::vertical()
                        .id_salt("docker_list")
                        .auto_shrink([false, false])
                        .show_rows(ui, row_h, rows.len(), |ui, range| {
                            for row in &rows[range] {
                                let idx = match *row {
                                    Row::Item(idx) => idx,
                                    Row::Section {
                                        section,
                                        items,
                                        selectable,
                                        ..
                                    } => {
                                        egui::Frame::new()
                                            .fill(p.surface2)
                                            .inner_margin(egui::Margin::symmetric(12, 8))
                                            .show(ui, |ui| {
                                                ui.set_width(ui.available_width());
                                                ui.set_height(row_h - 17.0);
                                                ui.horizontal(|ui| {
                                                    heading(ui, section, items, selectable)
                                                });
                                            });
                                        continue;
                                    }
                                };
                                let item = &report.items[idx];
                                let fill = if open_detail == Some(idx) {
                                    p.accent_soft
                                } else {
                                    Color32::TRANSPARENT
                                };
                                let resp = widgets::clickable(ui, |ui| {
                                    egui::Frame::new()
                                        .fill(fill)
                                        .inner_margin(egui::Margin::symmetric(12, 8))
                                        .show(ui, |ui| {
                                            ui.set_width(ui.available_width());
                                            ui.set_height(row_h - 17.0);
                                            ui.horizontal(|ui| {
                                                if !select_mode {
                                                } else if item.class.is_selectable() {
                                                    ui.checkbox(&mut selected[idx], "");
                                                } else {
                                                    ui.add_enabled(
                                                        false,
                                                        Checkbox::new(&mut false, ""),
                                                    );
                                                }
                                                ui.vertical(|ui| {
                                                    ui.add(
                                                        egui::Label::new(
                                                            RichText::new(widgets::display_text(
                                                                &item.name,
                                                            ))
                                                            .strong()
                                                            .color(p.text),
                                                        )
                                                        .truncate(),
                                                    );
                                                    ui.add(
                                                        egui::Label::new(
                                                            RichText::new(widgets::display_text(
                                                                &item.detail,
                                                            ))
                                                            .small()
                                                            .color(p.muted),
                                                        )
                                                        .truncate(),
                                                    );
                                                    ui.horizontal(|ui| {
                                                        ui.label(
                                                            RichText::new(format_bytes(item.size))
                                                                .strong(),
                                                        );
                                                        let r = widgets::class_pill(ui, item.class);
                                                        if let Some(reason) = &item.reason {
                                                            r.on_hover_text(widgets::display_text(
                                                                reason,
                                                            ));
                                                        }
                                                    });
                                                });
                                            });
                                        });
                                });
                                widgets::describe(
                                    &resp,
                                    format!(
                                        "{}, {}, {}",
                                        widgets::display_text(&item.name),
                                        item.class.label(),
                                        format_bytes(item.size)
                                    ),
                                    open_detail == Some(idx),
                                );
                                if resp.clicked() {
                                    clicked = Some(idx);
                                }
                            }
                        });
                    return;
                }
                let row_h = body_h + small_h + 14.0;
                ui.push_id(("docker_table", select_mode), |ui| {
                    // Selectable text would take the click that opens a row.
                    ui.style_mut().interaction.selectable_labels = false;
                    TableBuilder::new(ui)
                        .striped(false)
                        .resizable(false)
                        // One Tab stop per row (`widgets::row_stop`), not per cell.
                        .sense(egui::Sense::CLICK)
                        .auto_shrink([false, false])
                        .min_scrolled_height(0.0)
                        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                        .column(Column::exact(if select_mode { 34.0 } else { 8.0 }))
                        .column(Column::remainder().at_least(160.0).clip(true))
                        .column(Column::exact(84.0))
                        .column(Column::exact(120.0))
                        .header(30.0, |mut h| {
                            for t in ["", "Item", "Size", "Safety"] {
                                h.col(|ui| {
                                    ui.label(RichText::new(t).small().strong().color(p.muted));
                                });
                            }
                        })
                        .body(|body| {
                            body.rows(row_h, rows.len(), |mut row| {
                                let idx = match rows[row.index()] {
                                    Row::Item(idx) => idx,
                                    Row::Section {
                                        section,
                                        items,
                                        bytes,
                                        selectable,
                                    } => {
                                        row.col(|_| {});
                                        row.col(|ui| heading(ui, section, items, selectable));
                                        row.col(|ui| {
                                            ui.label(RichText::new(format_bytes(bytes)).strong());
                                        });
                                        row.col(|_| {});
                                        return;
                                    }
                                };
                                let item = &report.items[idx];
                                row.set_selected(open_detail == Some(idx));
                                row.col(|ui| {
                                    if !select_mode {
                                        return;
                                    }
                                    ui.add_space(8.0);
                                    if item.class.is_selectable() {
                                        ui.checkbox(&mut selected[idx], "");
                                    } else {
                                        ui.add_enabled(false, Checkbox::new(&mut false, ""));
                                    }
                                });
                                let mut stop = None;
                                row.col(|ui| {
                                    stop = Some(widgets::row_stop(
                                        ui,
                                        format!(
                                            "{}, {}, {}",
                                            widgets::display_text(&item.name),
                                            item.class.label(),
                                            format_bytes(item.size)
                                        ),
                                        open_detail == Some(idx),
                                        select_mode.then_some(item.class.is_selectable()),
                                        Some(&mut selected[idx]),
                                    ));
                                    ui.add_space(crate::theme::space::XL);
                                    ui.vertical(|ui| {
                                        ui.label(
                                            RichText::new(widgets::display_text(&item.name))
                                                .color(p.text),
                                        )
                                        .on_hover_text(widgets::display_text(&item.id));
                                        ui.label(
                                            RichText::new(widgets::display_text(&item.detail))
                                                .small()
                                                .color(p.muted),
                                        );
                                    });
                                });
                                row.col(|ui| {
                                    ui.label(format_bytes(item.size));
                                });
                                row.col(|ui| {
                                    let r = widgets::class_pill(ui, item.class);
                                    if let Some(reason) = &item.reason {
                                        r.on_hover_text(widgets::display_text(reason));
                                    }
                                });
                                if row.response().clicked() || stop.is_some_and(|s| s.clicked()) {
                                    clicked = Some(idx);
                                }
                            });
                        });
                });
            });
        if clicked.is_some() {
            self.detail = clicked;
        }
    }

    /// Details pop-up for one Docker item: what it is, why it has its
    /// class, what removing it means, and a select toggle.
    fn detail_dialog(&mut self, ctx: &egui::Context) {
        use egui_phosphor::regular as icon;
        if self.confirm.is_some() || self.result.is_some() {
            return;
        }
        let Some(idx) = self.detail else { return };
        let Some(item) = self.report.as_ref().and_then(|r| r.items.get(idx)) else {
            self.detail = None;
            return;
        };
        let is_selected = self.selected.get(idx).copied().unwrap_or(false);
        let width = (ctx.content_rect().width() - 32.0).clamp(300.0, 560.0);
        let mut toggle = false;
        let mut close = false;
        let modal = Modal::new(Id::new("docker_detail")).show(ctx, |ui| {
            ui.set_width(width);
            let p = crate::theme::palette(ui);
            let kind_icon = match item.kind {
                ItemKind::Container => icon::PACKAGE,
                ItemKind::Image => icon::STACK,
                ItemKind::Volume => icon::DATABASE,
                ItemKind::BuildCache => icon::HAMMER,
            };
            ui.horizontal(|ui| {
                ui.label(RichText::new(kind_icon).size(18.0).color(p.accent));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button(icon::X).on_hover_text("Close").clicked() {
                        close = true;
                    }
                    ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(widgets::display_text(&item.name))
                                    .strong()
                                    .size(17.0),
                            )
                            .truncate(),
                        );
                    });
                });
            });
            ui.horizontal_wrapped(|ui| {
                widgets::class_pill(ui, item.class);
                ui.label(RichText::new(format_bytes(item.size)).strong());
                ui.label(RichText::new(item.kind.label()).color(p.muted));
            });
            ui.horizontal_wrapped(|ui| {
                if item.class.is_selectable() {
                    let button = if is_selected {
                        Button::new(
                            RichText::new(format!("{}  Selected for removal", icon::CHECK_SQUARE))
                                .color(p.accent),
                        )
                        .fill(p.accent_soft)
                    } else {
                        Button::new(format!("{}  Select for removal", icon::SQUARE))
                    };
                    if ui.add(button).clicked() {
                        toggle = true;
                    }
                } else {
                    ui.add_enabled(
                        false,
                        Button::new(format!("{}  Cannot be removed", icon::LOCK_SIMPLE)),
                    );
                }
                if ui.button(format!("{}  Copy ID", icon::COPY)).clicked() {
                    ui.ctx().copy_text(item.id.clone());
                }
            });
            ui.separator();
            if let Some(reason) = &item.reason {
                widgets::callout(
                    ui,
                    &format!(
                        "{}  Why {}: {}",
                        widgets::class_icon(item.class),
                        item.class.label(),
                        widgets::display_text(reason)
                    ),
                    widgets::class_tone(item.class),
                );
            }
            ui.add_space(4.0);
            egui::Grid::new("docker_detail_grid")
                .num_columns(2)
                .spacing([10.0, 5.0])
                .show(ui, |ui| {
                    let row = |ui: &mut Ui, k: &str, v: &str| {
                        ui.label(RichText::new(k).color(p.muted));
                        ui.add(egui::Label::new(v).wrap());
                        ui.end_row();
                    };
                    row(ui, "Type", item.kind.label());
                    if !item.detail.is_empty() {
                        row(ui, "Details", &widgets::display_text(&item.detail));
                    }
                    row(ui, "ID", &widgets::display_text(&item.id));
                    row(ui, "Removal", "Through the Docker API; cannot be undone");
                });
            let impact = match item.kind {
                ItemKind::Container => {
                    "If removed: the container's own files and logs are lost. Its image stays."
                }
                ItemKind::Image => {
                    "If removed: it must be pulled or built again the next time it is needed."
                }
                ItemKind::Volume => {
                    "If removed: the data in the volume (often a database) is gone for good."
                }
                ItemKind::BuildCache => {
                    "If removed: the next builds take longer while the cache is rebuilt."
                }
            };
            ui.add(egui::Label::new(RichText::new(impact).small().color(p.muted)).wrap());
            ui.separator();
            // A row, so the right-aligned layout cannot take the full height.
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Done").clicked() {
                        close = true;
                    }
                });
            });
        });
        if toggle && let Some(s) = self.selected.get_mut(idx) {
            *s = !*s;
            if *s {
                self.select_mode = true;
            }
        }
        if close || modal.should_close() {
            self.detail = None;
        }
    }

    fn footer_ui(&mut self, ui: &mut Ui) {
        let Some(report) = &self.report else { return };
        let (n, bytes) = report
            .items
            .iter()
            .zip(&self.selected)
            .filter(|(_, s)| **s)
            .fold((0usize, 0u64), |(n, b), (i, _)| (n + 1, b + i.size));
        let hidden = match self.kind_filter {
            Some(k) => report
                .items
                .iter()
                .zip(&self.selected)
                .filter(|(i, s)| **s && i.kind != k)
                .count(),
            None => 0,
        };
        let summary = if hidden > 0 {
            format!(
                "{n} selected · {} ({hidden} not shown by the current filter)",
                format_bytes(bytes)
            )
        } else {
            format!("{n} selected · {}", format_bytes(bytes))
        };
        let busy = self.is_busy();
        let mut open = false;
        let (select_safe, deselect) = widgets::action_bar(ui, &summary, |ui| {
            let label = format!("Remove {n} selected…");
            open = ui
                .add_enabled(n > 0 && !busy, crate::theme::primary_button(ui, &label))
                .clicked();
        });
        if select_safe {
            for (i, s) in report.items.iter().zip(self.selected.iter_mut()) {
                if i.class == SafetyClass::Safe {
                    *s = true;
                }
            }
        }
        if deselect {
            self.selected.iter_mut().for_each(|s| *s = false);
        }
        if open {
            let plan = DockerPlan::from_selection(
                report
                    .items
                    .iter()
                    .zip(&self.selected)
                    .filter(|(_, s)| **s)
                    .map(|(i, _)| i),
                false,
            );
            self.confirm = Some(ConfirmState {
                plan,
                review_ack: false,
                irreversible_ack: false,
            });
        }
    }

    fn confirm_dialog(&mut self, ctx: &egui::Context) {
        let Some(state) = &mut self.confirm else {
            return;
        };
        let plan = &state.plan;
        let review = plan.review_count();
        let modal = dialog::show(ctx, Id::new("docker_confirm"), 720.0, |ui| {
            dialog::title(
                ui,
                &format!(
                    "Remove {} Docker {}?",
                    plan.items().len(),
                    if plan.items().len() == 1 {
                        "item"
                    } else {
                        "items"
                    }
                ),
            );
            ui.label(
                RichText::new(format!(
                    "About {} will be freed. Docker items do not go to the {}: this cannot be undone. Docker itself refuses anything still in use.",
                    format_bytes(plan.total_size()),
                    widgets::trash_name()
                ))
                .color(crate::theme::palette(ui).protected.0),
            );
            if plan.rejected() > 0 {
                widgets::warning(
                    ui,
                    match plan.rejected() {
                        1 => "1 selected item is protected and will be skipped.".to_string(),
                        n => format!("{n} selected items are protected and will be skipped."),
                    },
                );
            }
            ui.add_space(6.0);
            let row_h = ui.text_style_height(&egui::TextStyle::Small) + 4.0;
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ScrollArea::both()
                    .max_height(240.0)
                    .auto_shrink([false, true])
                    .show_rows(ui, row_h, plan.items().len(), |ui, range| {
                        for i in &plan.items()[range] {
                            let marker = if i.class == SafetyClass::Review {
                                "[review] "
                            } else {
                                ""
                            };
                            ui.label(
                                RichText::new(format!(
                                    "{marker}{:<11} {}  {}  ({})",
                                    i.kind.slug(),
                                    widgets::display_text(&i.name),
                                    widgets::display_text(&i.detail),
                                    format_bytes(i.size)
                                ))
                                .small()
                                .monospace(),
                            );
                        }
                    });
            });
            ui.label(
                RichText::new("Order: containers, then images, then volumes, then build cache.")
                    .small()
                    .weak(),
            );
            ui.add_space(6.0);
            if review > 0 {
                ui.checkbox(
                    &mut state.review_ack,
                    match review {
                        1 => "I checked the 1 item marked Review".to_string(),
                        n => format!("I checked the {n} items marked Review"),
                    },
                );
            }
            ui.checkbox(
                &mut state.irreversible_ack,
                "I understand these Docker items cannot be recovered",
            );
            ui.add_space(8.0);
            let reviewed = review == 0 || state.review_ack;
            let mut action = None;
            ui.horizontal_wrapped(|ui| {
                if ui.button("Cancel").clicked() {
                    action = Some(0);
                }
                if ui
                    .add_enabled(reviewed, Button::new("Simulate first"))
                    .on_hover_text("Asks Docker about every item without removing anything")
                    .clicked()
                {
                    action = Some(1);
                }
                let danger = FilledButton::danger(ui, "Remove permanently");
                if ui
                    .add_enabled(reviewed && state.irreversible_ack, danger)
                    .clicked()
                {
                    action = Some(2);
                }
            });
            action
        });
        match modal.inner {
            Some(2) => self.execute_confirmed(ctx, false),
            Some(1) => self.execute_confirmed(ctx, true),
            Some(_) => self.confirm = None,
            None if modal.should_close() => self.confirm = None,
            None => {}
        }
    }

    fn execute_confirmed(&mut self, ctx: &egui::Context, simulate: bool) {
        let Some(mut state) = self.confirm.take() else {
            return;
        };
        state.plan.dry_run = simulate;
        let approved = match state.plan.approve(state.review_ack, state.irreversible_ack) {
            Ok(p) => p,
            Err(e) => {
                self.error = Some(e.to_string());
                return;
            }
        };
        let Some(ep) = self.report.as_ref().map(|r| r.endpoint.clone()) else {
            return;
        };
        let total = approved.items().len();
        let home = self.home.clone();
        self.error = None;
        match Job::spawn("docker-clean", ctx.clone(), move |progress| {
            let log = open_operation_log(&home);
            execute(&ep, &approved, progress, log.as_ref()).map_err(|e| e.to_string())
        }) {
            Ok(j) => self.clean_job = Some((j, total)),
            Err(e) => self.error = Some(format!("could not start removal: {e}")),
        }
    }

    fn result_dialog(&mut self, ctx: &egui::Context) {
        let Some(r) = &self.result else { return };
        let width = (ctx.content_rect().width() - 48.0).clamp(300.0, 680.0);
        let modal = Modal::new(Id::new("docker_result")).show(ctx, |ui| {
            ui.set_width(width);
            let removed = r.count(|o| matches!(o, DockerOutcome::Removed { .. }));
            let would = r.count(|o| matches!(o, DockerOutcome::WouldRemove));
            let skipped = r.count(|o| matches!(o, DockerOutcome::Skipped(_)));
            let failed = r.count(|o| matches!(o, DockerOutcome::Failed(_)));
            let not_attempted = r.count(|o| matches!(o, DockerOutcome::NotAttempted));
            if r.dry_run {
                ui.heading("Dry run complete");
                ui.label(format!(
                    "{} (~{}) would be removed. Nothing was changed.",
                    widgets::count(would as u64, "item"),
                    format_bytes(r.bytes_affected())
                ));
            } else {
                ui.heading("Docker cleanup complete");
                ui.label(
                    RichText::new(format!(
                        "{} removed (~{} reclaimed).",
                        widgets::count(removed as u64, "item"),
                        format_bytes(r.bytes_affected())
                    ))
                    .strong(),
                );
            }
            if skipped + failed + not_attempted > 0 {
                widgets::warning(
                    ui,
                    format!("{skipped} skipped, {failed} failed, {not_attempted} not attempted."),
                );
                ScrollArea::vertical().max_height(200.0).show(ui, |ui| {
                    for res in &r.results {
                        let (what, e) = match &res.outcome {
                            DockerOutcome::Skipped(e) => ("skipped", e),
                            DockerOutcome::Failed(e) => ("failed ", e),
                            _ => continue,
                        };
                        let msg = format!(
                            "{what} {} {}: {}",
                            res.item.kind.slug(),
                            widgets::display_text(&res.item.name),
                            widgets::display_text(e)
                        );
                        ui.label(RichText::new(msg).small().monospace());
                    }
                });
            }
            ui.add_space(8.0);
            ui.button("Done").clicked()
        });
        if modal.inner || modal.should_close() {
            self.result = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustclean_containers::DockerItem;

    fn item(kind: ItemKind, id: &str, class: SafetyClass) -> DockerItem {
        DockerItem {
            kind,
            id: id.into(),
            name: id.into(),
            detail: String::new(),
            size: 10,
            class,
            reason: None,
        }
    }

    fn ep(name: &str) -> Endpoint {
        Endpoint {
            name: name.into(),
            socket: PathBuf::from(format!("/tmp/{name}.sock")),
        }
    }

    fn report(items: Vec<DockerItem>) -> DockerReport {
        DockerReport {
            endpoint: ep("a"),
            server_version: None,
            items,
            totals: Default::default(),
        }
    }

    fn page() -> DockerPage {
        let tmp = tempfile::tempdir().unwrap();
        let mut p = DockerPage::new(tmp.path().to_path_buf());
        p.endpoints = vec![ep("a"), ep("b")];
        p
    }

    #[test]
    fn selection_survives_a_rescan_but_not_a_class_change() {
        let mut p = page();
        p.apply_report(report(vec![
            item(ItemKind::Image, "i1", SafetyClass::Safe),
            item(ItemKind::Image, "i2", SafetyClass::Safe),
            item(ItemKind::Container, "c1", SafetyClass::Review),
        ]));
        p.selected = vec![true, true, true];
        // After a removal: i1 gone, i2 now in use, c1 unchanged, new item.
        p.apply_report(report(vec![
            item(ItemKind::Image, "new", SafetyClass::Safe),
            item(ItemKind::Image, "i2", SafetyClass::Protected),
            item(ItemKind::Container, "c1", SafetyClass::Review),
        ]));
        assert_eq!(p.selected, vec![false, false, true]);
    }

    #[test]
    fn a_rescan_closes_item_details() {
        let mut p = page();
        p.apply_report(report(vec![item(ItemKind::Image, "i1", SafetyClass::Safe)]));
        p.detail = Some(0);
        p.apply_report(report(vec![item(ItemKind::Image, "i2", SafetyClass::Safe)]));
        assert_eq!(
            p.detail, None,
            "an index into the old list must not survive"
        );
        assert!(!p.select_mode);
    }

    #[test]
    fn engine_is_remembered_by_socket_not_position() {
        let mut p = page();
        p.endpoint_socket = Some(ep("b").socket);
        assert_eq!(p.endpoint_index(), 1);
        // Another engine appears in front: still "b".
        p.endpoints.insert(0, ep("c"));
        assert_eq!(p.endpoint_index(), 2);
        // "b" stops: fall back to the first, never out of range.
        p.endpoints.retain(|e| e.name != "b");
        assert_eq!(p.endpoint_index(), 0);
    }
}
