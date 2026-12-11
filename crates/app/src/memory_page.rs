//! Live memory overview. Cached memory is managed by the operating system;
//! RustClean never purges it. The only action is asking an app to quit, the
//! polite way and only after the user confirms.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use egui::{RichText, Ui};
use rustclean_monitor::{AppMemory, MemorySnapshot, Monitor, Pressure, QuitOutcome};

use crate::components::{
    area_chart, dialog, empty_state, error, legend, loading_state, section_header,
};
use crate::theme::{self, palette, size, space};
use crate::widgets::{self, format_bytes};

/// How long an app gets to close before we look whether it did.
const QUIT_CHECK_AFTER: Duration = Duration::from_secs(2);
/// The span of the history graph.
const HISTORY_SECS: f32 = 300.0;

const CACHE_NOTE: &str = "Cached memory holds recently used files so they open faster. Your operating system manages it and hands it back as soon as apps need it, so RustClean never purges it.";

/// What the monitor knows right now.
#[derive(Clone, Default)]
pub struct Reading {
    pub snapshot: Option<MemorySnapshot>,
    pub history: Vec<MemorySnapshot>,
    pub apps: Vec<AppMemory>,
}

enum Source {
    Off,
    Stopped,
    Running(Reading),
}

pub struct MemoryPage {
    home: PathBuf,
    /// The app the user is being asked about.
    pending: Option<AppMemory>,
    message: Option<String>,
    /// An app that was asked to quit, and when.
    check: Option<(AppMemory, Instant)>,
    /// Which figure's explanation is open.
    info: Option<usize>,
    /// Shown instead of the monitor, so tests use no real data.
    #[cfg(test)]
    fixture: Option<Reading>,
}

struct Figure {
    title: &'static str,
    /// `None`: this system does not report it.
    bytes: Option<u64>,
    explanation: &'static str,
}

fn figures(s: &MemorySnapshot, compression: bool) -> [Figure; 4] {
    [
        Figure {
            title: "Used",
            bytes: Some(s.used_by_apps),
            explanation: "Memory used by apps and the system. Closing an unused app can give some back.",
        },
        Figure {
            title: "Cached",
            bytes: Some(s.cached),
            explanation: "Recently used files kept for speed. The system reclaims this automatically.",
        },
        Figure {
            title: "Compressed",
            bytes: compression.then_some(s.compressed),
            explanation: "Memory packed tighter to make room. A little is normal.",
        },
        Figure {
            title: "Swap",
            bytes: Some(s.swap_used),
            explanation: "Disk space used as extra memory when memory is tight.",
        },
    ]
}

impl MemoryPage {
    pub fn new(home: PathBuf) -> Self {
        Self {
            home,
            pending: None,
            message: None,
            check: None,
            info: None,
            #[cfg(test)]
            fixture: None,
        }
    }

    /// Called every frame, on every page: reports whether an app that was
    /// asked to quit did.
    pub fn poll(&mut self) {
        if let Some((app, at)) = &self.check
            && at.elapsed() >= QUIT_CHECK_AFTER
        {
            let outcome = rustclean_monitor::quit_status(app);
            self.message = Some(format!(
                "{}: {}",
                widgets::display_text(&app.name),
                if outcome == QuitOutcome::Closed {
                    "Quit."
                } else {
                    "Still running. Check its window for a save prompt."
                }
            ));
            log_quit(&self.home, app, outcome);
            self.check = None;
        }
    }

    fn quit(&mut self, app: AppMemory) {
        let outcome = rustclean_monitor::quit_app(&app);
        self.message = Some(format!(
            "{}: {}",
            widgets::display_text(&app.name),
            match outcome {
                QuitOutcome::Requested => "Quit requested. If it asks to save, check its window.",
                QuitOutcome::Closed => "Already closed.",
                QuitOutcome::Changed => "App changed or is no longer safe to quit.",
                QuitOutcome::Refused => "The app refused the quit request.",
                QuitOutcome::StillRunning => "Still running. Check its window.",
            }
        ));
        if outcome == QuitOutcome::Requested {
            self.check = Some((app, Instant::now()));
        } else {
            log_quit(&self.home, &app, outcome);
        }
    }

    fn source(&self, monitor: Option<&Monitor>) -> Source {
        #[cfg(test)]
        if let Some(reading) = &self.fixture {
            return Source::Running(reading.clone());
        }
        match monitor {
            None => Source::Off,
            Some(m) if !m.is_running() => Source::Stopped,
            Some(m) => Source::Running(Reading {
                snapshot: m.latest(),
                history: m.history(),
                apps: m.top_apps(20),
            }),
        }
    }

    /// Returns true when the user asked to restart a stopped monitor.
    pub fn ui(&mut self, ui: &mut Ui, monitor: Option<&Monitor>) -> bool {
        widgets::page_header(
            ui,
            Some("Monitoring"),
            "Memory",
            Some("See memory pressure and what your computer can reclaim on its own."),
        );
        let mut restart = false;
        let source = self.source(monitor);
        match &source {
            Source::Off => empty_state(
                ui,
                egui_phosphor::regular::CHART_BAR,
                "Memory monitoring is off",
                "Turn on Memory under Settings to see it.",
            ),
            Source::Stopped => {
                error(ui, "The memory monitor stopped.");
                ui.add_space(space::XS);
                restart = ui.button("Restart monitor").clicked();
            }
            Source::Running(Reading { snapshot: None, .. }) => {
                loading_state(ui, "Reading memory…");
                crate::motion::skeleton(ui, 4);
            }
            Source::Running(reading) => {
                if let Some(snapshot) = &reading.snapshot {
                    egui::ScrollArea::vertical()
                        .id_salt("memory_scroll")
                        .auto_shrink([false, false])
                        .show(ui, |ui| self.body(ui, snapshot, reading));
                }
            }
        }
        if let Source::Running(Reading {
            snapshot: Some(s), ..
        }) = &source
        {
            self.explanation_dialog(ui.ctx(), s);
        }
        self.quit_dialog(ui.ctx());
        restart
    }

    fn body(&mut self, ui: &mut Ui, snapshot: &MemorySnapshot, reading: &Reading) {
        let p = palette(ui);
        if let Some(message) = &self.message {
            widgets::banner(ui, message, widgets::Tone::Info);
        }
        pressure_card(ui, snapshot);
        ui.add_space(space::S);
        let figures = figures(snapshot, cfg!(target_os = "macos"));
        let width = ui.available_width();
        let cols = if width >= 960.0 {
            4
        } else if width >= 340.0 {
            2
        } else {
            1
        };
        widgets::card_grid_aligned(
            ui,
            "memory_figures",
            figures.len(),
            cols,
            space::S,
            |ui, i, pad| {
                let figure = &figures[i];
                theme::card(ui)
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(figure.title).color(p.muted));
                            let about = format!("About {}", figure.title.to_lowercase());
                            let button = ui
                                .add(egui::Button::new(egui_phosphor::regular::INFO).frame(false))
                                .on_hover_text(&about);
                            button.widget_info(|| {
                                egui::WidgetInfo::labeled(egui::WidgetType::Button, true, &about)
                            });
                            crate::components::focus_ring(ui, &button);
                            if button.clicked() {
                                self.info = Some(i);
                            }
                        });
                        let value = figure
                            .bytes
                            .map_or_else(|| "Not available".into(), format_bytes);
                        ui.label(RichText::new(value).size(size::SECTION).strong());
                        ui.add(
                            egui::Label::new(
                                RichText::new(figure.explanation).small().color(p.text2),
                            )
                            .wrap(),
                        );
                        ui.add_space(pad);
                    })
                    .response
            },
        );
        widgets::callout(ui, CACHE_NOTE, widgets::Tone::Info);
        ui.add_space(space::M);
        section_header(ui, "Last 5 minutes", None);
        history_card(ui, &reading.history, snapshot.total);
        ui.add_space(space::M);
        self.apps(ui, snapshot.total, &reading.apps);
    }

    fn apps(&mut self, ui: &mut Ui, total: u64, apps: &[AppMemory]) {
        let p = palette(ui);
        let macos = cfg!(target_os = "macos");
        section_header(
            ui,
            if macos {
                "Apps using the most memory"
            } else {
                "Processes using the most memory"
            },
            Some(if macos {
                "Quit asks the app to close, as its own Quit menu would. Nothing is force-quit."
            } else {
                "Quitting apps from RustClean is only available on macOS."
            }),
        );
        if apps.is_empty() {
            ui.label("No process readings are available right now.");
            return;
        }
        theme::card(ui).show(ui, |ui| {
            ui.set_width(ui.available_width());
            for (i, app) in apps.iter().enumerate() {
                if i > 0 {
                    ui.separator();
                }
                let fraction = if total == 0 {
                    0.0
                } else {
                    (app.bytes as f32 / total as f32).clamp(0.0, 1.0)
                };
                let name = widgets::display_text(&app.name);
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(app_icon(&app.name))
                            .size(size::SECTION)
                            .color(p.accent),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if app.quittable && ui.button("Quit…").clicked() {
                            self.pending = Some(app.clone());
                        }
                        ui.label(RichText::new(format_bytes(app.bytes)).strong());
                        ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                            ui.add(egui::Label::new(RichText::new(name).strong()).truncate());
                        });
                    });
                });
                ui.add(
                    egui::ProgressBar::new(fraction)
                        .fill(theme::brand::ACCENT)
                        .desired_height(5.0),
                );
                ui.label(
                    RichText::new(format!("PID {} · {:.1}% of RAM", app.pid, fraction * 100.0))
                        .small()
                        .color(p.muted),
                );
            }
        });
    }

    fn explanation_dialog(&mut self, ctx: &egui::Context, snapshot: &MemorySnapshot) {
        let figures = figures(snapshot, true);
        let Some(figure) = self.info.and_then(|i| figures.get(i)) else {
            return;
        };
        let modal = dialog::show(ctx, egui::Id::new("memory_explanation"), 420.0, |ui| {
            dialog::title(ui, figure.title);
            ui.add(egui::Label::new(figure.explanation).wrap());
            ui.add_space(space::S);
            ui.button("Close").clicked()
        });
        if modal.inner || modal.should_close() {
            self.info = None;
        }
    }

    /// Escape, a click outside and Cancel all leave the app running.
    fn quit_dialog(&mut self, ctx: &egui::Context) {
        let Some(app) = self.pending.clone() else {
            return;
        };
        let name = widgets::display_text(&app.name);
        let modal = dialog::show(ctx, egui::Id::new("quit_confirm"), 460.0, |ui| {
            dialog::title(ui, &format!("Quit {name}?"));
            ui.add(
                egui::Label::new(format!(
                    "{name} is using {}. Unsaved work may be lost if the app does not ask to save.",
                    format_bytes(app.bytes)
                ))
                .wrap(),
            );
            ui.add_space(space::S);
            let mut answer = None;
            ui.horizontal_wrapped(|ui| {
                if ui.button("Cancel").clicked() {
                    answer = Some(false);
                }
                if ui.add(theme::primary_button(ui, "Quit app")).clicked() {
                    answer = Some(true);
                }
            });
            answer
        });
        match modal.inner {
            Some(true) => {
                self.pending = None;
                self.quit(app);
            }
            Some(false) => self.pending = None,
            None if modal.should_close() => self.pending = None,
            None => {}
        }
    }

    #[cfg(test)]
    pub fn set_reading_for_test(&mut self, reading: Reading) {
        self.fixture = Some(reading);
        self.pending = None;
        self.message = None;
        self.info = None;
    }

    #[cfg(test)]
    pub fn confirm_quit_for_test(&mut self, open: bool) {
        self.pending = self
            .fixture
            .as_ref()
            .and_then(|f| f.apps.iter().find(|a| a.quittable))
            .filter(|_| open)
            .cloned();
    }
}

fn log_quit(home: &std::path::Path, app: &AppMemory, outcome: QuitOutcome) {
    let path = rustclean_safety::app_log_dir(home).join("operations.jsonl");
    match rustclean_core::OperationLog::open(path) {
        Ok(log) => log.record_quit_app(&app.name, app.pid, &format!("{outcome:?}")),
        Err(e) => tracing::warn!(error = %e, "could not record the quit request"),
    }
}

fn pressure_card(ui: &mut Ui, snapshot: &MemorySnapshot) {
    let p = palette(ui);
    let (status, color, explanation) = match snapshot.pressure {
        Pressure::Normal => (
            "Fine",
            p.safe.0,
            "Your computer has enough memory for what you are doing.",
        ),
        Pressure::Warning => (
            "Getting full",
            p.review.0,
            "Memory is getting tight. Close apps you are not using.",
        ),
        Pressure::Critical => (
            "Under pressure",
            p.protected.0,
            "Memory is tight. Save your work and close unused apps.",
        ),
        Pressure::Unknown => (
            "Not available",
            p.muted,
            "This system did not report a memory pressure level.",
        ),
    };
    theme::card(ui).show(ui, |ui| {
        ui.set_width(ui.available_width());
        let in_use = snapshot.used_by_apps.saturating_add(snapshot.compressed);
        let fraction = if snapshot.total > 0 {
            (in_use as f32 / snapshot.total as f32).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let text = |ui: &mut Ui| {
            ui.add(
                egui::Label::new(
                    RichText::new(format!("Memory pressure: {status}"))
                        .size(size::SECTION)
                        .strong()
                        .color(color),
                )
                .wrap(),
            );
            ui.add(egui::Label::new(explanation).wrap());
            ui.add(
                egui::Label::new(
                    RichText::new(format!(
                        "{} of {} in use",
                        format_bytes(in_use),
                        format_bytes(snapshot.total)
                    ))
                    .color(p.text2),
                )
                .wrap(),
            );
        };
        if ui.available_width() < 300.0 {
            pressure_ring(ui, fraction, color);
            text(ui);
        } else {
            ui.horizontal(|ui| {
                pressure_ring(ui, fraction, color);
                ui.vertical(text);
            });
        }
    });
}

fn app_icon(name: &str) -> &'static str {
    let name = name.to_ascii_lowercase();
    if ["chrome", "safari", "firefox", "edge", "browser"]
        .iter()
        .any(|s| name.contains(s))
    {
        egui_phosphor::regular::GLOBE
    } else if ["terminal", "powershell", "cmd", "shell"]
        .iter()
        .any(|s| name.contains(s))
    {
        egui_phosphor::regular::TERMINAL
    } else if ["code", "studio", "xcode", "editor"]
        .iter()
        .any(|s| name.contains(s))
    {
        egui_phosphor::regular::CODE
    } else if ["slack", "teams", "discord", "messages"]
        .iter()
        .any(|s| name.contains(s))
    {
        egui_phosphor::regular::CHAT_CIRCLE
    } else {
        egui_phosphor::regular::APP_WINDOW
    }
}

fn pressure_ring(ui: &mut Ui, target: f32, color: egui::Color32) {
    let p = palette(ui);
    let side = 96.0;
    let (rect, _) = ui.allocate_exact_size(egui::vec2(side, side), egui::Sense::hover());
    let center = rect.center();
    let radius = side / 2.0 - 9.0;
    ui.painter()
        .circle_stroke(center, radius, egui::Stroke::new(10.0, p.border));
    let frac = crate::motion::fraction(ui, "memory_ring", target, 0.6);
    let points: Vec<_> = (0..=64)
        .map(|i| {
            let angle =
                -std::f32::consts::FRAC_PI_2 + std::f32::consts::TAU * frac * i as f32 / 64.0;
            center + egui::vec2(angle.cos(), angle.sin()) * radius
        })
        .collect();
    ui.painter()
        .add(egui::Shape::line(points, egui::Stroke::new(10.0, color)));
    ui.painter().text(
        center,
        egui::Align2::CENTER_CENTER,
        format!("{}%", (target * 100.0).round() as u32),
        egui::FontId::proportional(size::SECTION),
        p.text,
    );
}

fn history_card(ui: &mut Ui, values: &[MemorySnapshot], total: u64) {
    let p = palette(ui);
    theme::card(ui).show(ui, |ui| {
        ui.set_width(ui.available_width());
        if values.len() < 2 || total == 0 {
            ui.label("Collecting history…");
            return;
        }
        let now = Instant::now();
        let share = |bytes: u64| (bytes as f32 / total as f32).clamp(0.0, 1.0);
        let columns: Vec<(f32, [f32; 2])> = values
            .iter()
            .map(|s| {
                let age = now.saturating_duration_since(s.at).as_secs_f32();
                (
                    1.0 - age / HISTORY_SECS,
                    [
                        share(s.used_by_apps),
                        share(s.used_by_apps.saturating_add(s.cached)),
                    ],
                )
            })
            .collect();
        let colors = [theme::brand::ACCENT, p.categories[1]];
        area_chart(
            ui,
            "Memory in use and cached over the last 5 minutes",
            &columns,
            colors,
        );
        ui.horizontal_wrapped(|ui| {
            legend(ui, colors[0], "Used");
            legend(ui, colors[1], "Cached");
            legend(ui, p.border, "Free");
        });
    });
}

#[cfg(test)]
pub fn fixture_reading() -> Reading {
    const GB: u64 = 1_000_000_000;
    let now = Instant::now();
    let sample = |secs_ago: u64, used: u64| MemorySnapshot {
        at: now
            .checked_sub(Duration::from_secs(secs_ago))
            .unwrap_or(now),
        total: 16 * GB,
        used_by_apps: used,
        cached: 4 * GB,
        compressed: GB,
        swap_used: GB / 2,
        pressure: Pressure::Normal,
    };
    let app = |name: &str, pid, bytes, quittable| AppMemory {
        name: name.into(),
        pid,
        start_time: 1,
        bytes,
        quittable,
    };
    Reading {
        snapshot: Some(sample(0, 8 * GB)),
        history: (0..30)
            .rev()
            .map(|i| sample(i * 10, 6 * GB + (i % 7) * GB / 3))
            .collect(),
        apps: vec![
            app("Example Browser", 4_000_001, 3 * GB, true),
            app(
                "Example Editor with a rather long application name",
                4_000_002,
                GB,
                true,
            ),
            app("example-helper", 4_000_003, GB / 4, false),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;

    fn open(page: MemoryPage) -> Harness<'static, MemoryPage> {
        let mut h = Harness::builder()
            .with_size([900.0, 1200.0])
            .build_ui_state(
                |ui, page: &mut MemoryPage| {
                    page.ui(ui, None);
                },
                page,
            );
        settle(&mut h);
        h
    }

    fn settle(h: &mut Harness<'_, MemoryPage>) {
        for _ in 0..4 {
            h.step();
        }
    }

    fn page(reading: Reading) -> MemoryPage {
        let mut p = MemoryPage::new(PathBuf::from("/nonexistent-fixture-home"));
        p.set_reading_for_test(reading);
        p
    }

    #[test]
    fn monitoring_off_and_still_reading_are_said() {
        let off = MemoryPage::new(PathBuf::from("/nonexistent-fixture-home"));
        open(off).get_by_label("Memory monitoring is off");
        let waiting = open(page(Reading::default()));
        waiting.get_by_label("Reading memory…");
    }

    #[test]
    fn figures_the_system_does_not_report_are_not_zero() {
        let s = fixture_reading().snapshot.unwrap();
        assert_eq!(figures(&s, false)[2].bytes, None);
        assert_eq!(figures(&s, true)[2].bytes, Some(s.compressed));
    }

    #[test]
    fn cached_memory_is_explained_and_no_force_quit_is_offered() {
        let h = open(page(fixture_reading()));
        h.get_by_label(CACHE_NOTE);
        h.get_by_label("Example Browser");
        assert_eq!(h.query_all_by_label_contains("Force").count(), 0);
        assert_eq!(h.query_all_by_label_contains("Purge now").count(), 0);
    }

    #[test]
    fn escape_and_cancel_close_the_quit_dialog_without_quitting() {
        for escape in [true, false] {
            let mut h = open(page(fixture_reading()));
            h.state_mut().confirm_quit_for_test(true);
            settle(&mut h);
            h.get_by_label("Quit Example Browser?");
            if escape {
                h.key_press(egui::Key::Escape);
            } else {
                h.get_by_label("Cancel").click();
            }
            settle(&mut h);
            assert!(h.query_by_label("Quit Example Browser?").is_none());
            let page = h.state();
            assert!(page.pending.is_none());
            // Nothing was asked to quit.
            assert!(page.check.is_none() && page.message.is_none());
        }
    }
}
