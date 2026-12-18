//! Application state and page routing. Navigation chrome is in `shell`.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use egui::{RichText, Ui};
use rustclean_apps::LeftoversModule;
use rustclean_browser::spec::CHROME;
use rustclean_browser::{BrowserModule, detected_modules};
use rustclean_duplicates::DuplicatesModule;
use rustclean_junk::app_caches::AppIndex;
use rustclean_junk::{AppCachesModule, AppKey, DeveloperModule, JunkModule};
use rustclean_safety::{ProtectionRules, app_data_dir, app_log_dir, home_dir};
use rustclean_storage::LargeFilesModule;

use crate::activity::RecentActivity;
use crate::backup_page::BackupPage;
use crate::dashboard::{self, DiskInfo};
use crate::docker_page::DockerPage;
use crate::history_page::HistoryPage;
use crate::memory_page::MemoryPage;
use crate::navigation::Page;
use crate::palette::{self, Palette};
use crate::prefs::{self, Preferences};
use crate::quarantine_page::QuarantinePage;
use crate::scan_page::{AppCacheScope, CacheEntry, ScanPage};
use crate::security::SecurityPage;
use crate::storage_page::StoragePage;
use crate::widgets::format_bytes;
use crate::{settings_page, shell, shortcuts, smart_scan, theme, widgets};

pub struct RustCleanApp {
    pub(crate) page: Page,
    pub(crate) state: Option<Loaded>,
    pub(crate) palette: Palette,
}

/// How often disk figures are re-read, so freed space (emptying the Trash,
/// Docker removals, quarantine purges, other apps) shows up without a restart.
const DISK_REFRESH: std::time::Duration = std::time::Duration::from_secs(3);

pub struct Loaded {
    pub(crate) home: PathBuf,
    pub(crate) rules: ProtectionRules,
    pub disk: Option<DiskInfo>,
    disk_read_at: std::time::Instant,
    pub junk: ScanPage,
    pub app_caches: ScanPage,
    /// Google Chrome (always present, so the page keeps working when it is
    /// not installed).
    pub browser: ScanPage,
    /// Every other detected browser (Edge, Brave, ...), one page each, all
    /// shown on the Browser Cleaner page.
    pub more_browsers: Vec<ScanPage>,
    /// Which browser the Browser Cleaner page shows: 0 is Chrome, `n` is
    /// `more_browsers[n - 1]`.
    pub browser_tab: usize,
    /// Tab labels: Chrome, then each of `more_browsers`.
    browser_names: Vec<&'static str>,
    pub developer: ScanPage,
    pub docker: DockerPage,
    pub security: SecurityPage,
    pub large_files: ScanPage,
    pub duplicates: ScanPage,
    pub leftovers: ScanPage,
    pub storage: StoragePage,
    pub prefs: Preferences,
    pub monitor: Option<rustclean_monitor::Monitor>,
    /// Whether the shown page uses fresh memory readings. The sampler only
    /// wakes the UI then, so an idle app on any other page repaints rarely.
    monitor_repaint: Arc<AtomicBool>,
    pub memory: MemoryPage,
    pub onboarding_step: u8,
    pub show_new_banner: bool,
    pub system_reduce_motion: bool,
    pub quarantine: QuarantinePage,
    pub backup: BackupPage,
    pub history: HistoryPage,
    /// Session activity feed (time, text).
    pub activity: Vec<(std::time::SystemTime, String)>,
    /// Saved activity for the Dashboard.
    pub recent: RecentActivity,
}

/// An earlier RustClean user has an operations log or quarantine data. The
/// data folder alone does not count: preferences (theme) can create it.
fn has_cleanup_history(home: &std::path::Path) -> bool {
    app_log_dir(home).join("operations.jsonl").exists()
        || rustclean_safety::quarantine_root(&app_data_dir(home)).exists()
}

impl Loaded {
    /// Fixed disk figures, so screenshots do not show this machine's.
    #[cfg(test)]
    pub(crate) fn pin_disk_for_test(&mut self, disk: DiskInfo) {
        self.disk = Some(disk);
        self.disk_read_at = std::time::Instant::now() + std::time::Duration::from_secs(86_400);
    }

    fn new(home: PathBuf, ctx: &egui::Context) -> Self {
        let rules = ProtectionRules::for_home(&home);
        let mut prefs = prefs::load(&home);
        let data_dir = rustclean_safety::app_data_dir(&home);
        let existing_user = !data_dir.join("preferences").exists() && has_cleanup_history(&home);
        if existing_user {
            prefs = Preferences::everything();
        }
        let docker = DockerPage::new(home.clone());
        if !prefs.onboarded && !existing_user {
            if home.join(".cargo/registry/cache").exists() || home.join(".npm/_cacache").exists() {
                prefs.picked.insert("developer");
            }
            if docker.has_engine() {
                prefs.picked.insert("docker");
            }
        }
        let monitor_repaint = Arc::new(AtomicBool::new(true));
        let monitor = prefs
            .visible(Page::Memory)
            .then(|| start_monitor(ctx, &monitor_repaint));
        let page = |id, module: Box<dyn rustclean_core::CleanupModule>| {
            ScanPage::new(id, module, home.clone(), rules.clone())
        };
        let other_browsers: Vec<BrowserModule> = detected_modules(&home)
            .into_iter()
            .filter(|m| m.spec().id != CHROME.id)
            .collect();
        let browser_names: Vec<&'static str> = std::iter::once(CHROME.short)
            .chain(other_browsers.iter().map(|m| m.spec().short))
            .collect();
        Self {
            junk: page("junk", Box::new(JunkModule::new(home.clone()))),
            app_caches: page("appcache", Box::new(AppCachesModule::new(home.clone()))),
            browser: page(
                CHROME.id,
                Box::new(BrowserModule::new(&CHROME, home.clone())),
            ),
            more_browsers: other_browsers
                .into_iter()
                .map(|m| page(m.spec().id, Box::new(m)))
                .collect(),
            browser_tab: 0,
            browser_names,
            developer: page("developer", Box::new(DeveloperModule::new(home.clone()))),
            docker,
            security: SecurityPage::new(home.clone()),
            large_files: page("large", Box::new(LargeFilesModule::new(home.clone()))),
            duplicates: page("dupes", Box::new(DuplicatesModule::new(home.clone()))),
            leftovers: page("leftovers", Box::new(LeftoversModule::new(home.clone()))),
            storage: StoragePage::new(home.clone()),
            prefs,
            monitor,
            monitor_repaint,
            memory: MemoryPage::new(home.clone()),
            onboarding_step: if existing_user { 0 } else { 1 },
            show_new_banner: existing_user,
            system_reduce_motion: crate::motion::system_reduce_motion(),
            quarantine: QuarantinePage::new(home.clone(), rules.clone()),
            backup: BackupPage::new(home.clone()),
            history: HistoryPage::new(home.clone()),
            activity: Vec::new(),
            recent: RecentActivity::new(home.clone()),
            disk: DiskInfo::read(),
            disk_read_at: std::time::Instant::now(),
            home,
            rules,
        }
    }

    pub fn file_pages(&self) -> Vec<&ScanPage> {
        let mut pages = vec![
            &self.junk,
            &self.app_caches,
            &self.browser,
            &self.developer,
            &self.large_files,
            &self.duplicates,
            &self.leftovers,
        ];
        pages.extend(&self.more_browsers);
        pages
    }

    /// The browser page the Browser Cleaner shows.
    pub fn current_browser(&self) -> &ScanPage {
        match self.browser_tab {
            0 => &self.browser,
            n => self.more_browsers.get(n - 1).unwrap_or(&self.browser),
        }
    }

    pub fn current_browser_mut(&mut self) -> &mut ScanPage {
        match self.browser_tab {
            0 => &mut self.browser,
            n => self
                .more_browsers
                .get_mut(n - 1)
                .unwrap_or(&mut self.browser),
        }
    }

    /// Reclaimable bytes over every browser; `None` until one has scanned.
    pub fn browsers_reclaimable(&self) -> Option<u64> {
        [&self.browser]
            .into_iter()
            .chain(&self.more_browsers)
            .filter_map(|p| p.reclaimable())
            .reduce(|a, b| a + b)
    }

    pub fn any_busy(&self) -> bool {
        self.file_pages().iter().any(|p| p.is_busy())
            || self.docker.is_busy()
            || self.security.is_busy()
            || self.storage.is_busy()
    }

    /// Right-aligned sidebar text per page.
    pub fn badge(&self, page: Page) -> Option<String> {
        match page {
            Page::JunkCleaner => self.junk.reclaimable().map(format_bytes),
            Page::AppCaches => self.app_caches.reclaimable().map(format_bytes),
            Page::BrowserCleaner => self.browsers_reclaimable().map(format_bytes),
            Page::DeveloperCleaner => self.developer.reclaimable().map(format_bytes),
            Page::Docker => self.docker.reclaimable().map(format_bytes),
            Page::LargeFiles => self.large_files.reclaimable().map(format_bytes),
            Page::DuplicateFinder => self.duplicates.reclaimable().map(format_bytes),
            Page::AppCleaner => self.leftovers.reclaimable().map(format_bytes),
            Page::Quarantine => {
                let (files, bytes) = self.quarantine.total();
                (files > 0).then(|| format_bytes(bytes))
            }
            Page::Security => self.security.badge(),
            Page::Memory => self
                .monitor
                .as_ref()
                .and_then(|m| m.latest())
                .and_then(|s| match s.pressure {
                    rustclean_monitor::Pressure::Warning => Some("Getting full".into()),
                    rustclean_monitor::Pressure::Critical => Some("Under pressure".into()),
                    _ => None,
                }),
            _ => None,
        }
    }

    /// Smart Scan: every module's read-only scan plus the security audit.
    pub fn quick_scan(&mut self, ctx: &egui::Context) {
        if self.prefs.visible(Page::StorageAnalyzer) {
            self.storage.start_overview(ctx);
        }
        if self.prefs.visible(Page::Security) {
            self.security.start_scan(ctx);
        }
        if self.prefs.visible(Page::JunkCleaner) {
            self.junk.start_scan(ctx);
            self.app_caches.start_scan(ctx);
        }
        if self.prefs.visible(Page::BrowserCleaner) {
            self.browser.start_scan(ctx);
            for b in &mut self.more_browsers {
                b.start_scan(ctx);
            }
        }
        if self.prefs.visible(Page::DeveloperCleaner) {
            self.developer.start_scan(ctx);
        }
        if self.prefs.visible(Page::AppCleaner) {
            self.leftovers.start_scan(ctx);
        }
        if self.prefs.visible(Page::LargeFiles) {
            self.large_files.start_scan(ctx);
        }
        if self.prefs.visible(Page::DuplicateFinder) {
            self.duplicates.start_scan(ctx);
        }
        if self.prefs.visible(Page::Docker) && self.docker.has_engine() {
            self.docker.start_scan(ctx);
        }
    }

    /// True when `page` is a cleanup or Docker page showing its list in
    /// selection mode.
    pub fn is_selecting(&self, page: Page) -> bool {
        match page {
            Page::Docker => self.docker.is_selecting(),
            _ => self.scan_page(page).is_some_and(|p| p.is_selecting()),
        }
    }

    /// Leaves selection mode on `page`. The selection itself is kept.
    pub fn leave_selection(&mut self, page: Page) {
        match page {
            Page::Docker => self.docker.leave_select_mode(),
            _ => {
                if let Some(p) = self.scan_page_mut(page) {
                    p.leave_select_mode();
                }
            }
        }
    }

    fn scan_page(&self, page: Page) -> Option<&ScanPage> {
        Some(match page {
            Page::JunkCleaner => &self.junk,
            Page::AppCaches => &self.app_caches,
            Page::BrowserCleaner => self.current_browser(),
            Page::DeveloperCleaner => &self.developer,
            Page::LargeFiles => &self.large_files,
            Page::DuplicateFinder => &self.duplicates,
            Page::AppCleaner => &self.leftovers,
            _ => return None,
        })
    }

    fn scan_page_mut(&mut self, page: Page) -> Option<&mut ScanPage> {
        Some(match page {
            Page::JunkCleaner => &mut self.junk,
            Page::AppCaches => &mut self.app_caches,
            Page::BrowserCleaner => self.current_browser_mut(),
            Page::DeveloperCleaner => &mut self.developer,
            Page::LargeFiles => &mut self.large_files,
            Page::DuplicateFinder => &mut self.duplicates,
            Page::AppCleaner => &mut self.leftovers,
            _ => return None,
        })
    }

    fn poll(&mut self, ctx: &egui::Context) {
        self.memory.poll();
        let mut disk_changed = false;
        for p in [
            &mut self.junk,
            &mut self.app_caches,
            &mut self.browser,
            &mut self.developer,
            &mut self.large_files,
            &mut self.duplicates,
            &mut self.leftovers,
        ]
        .into_iter()
        .chain(self.more_browsers.iter_mut())
        {
            p.poll_jobs();
            disk_changed |= std::mem::take(&mut p.disk_changed);
            if let Some(e) = p.take_event() {
                self.activity.push((std::time::SystemTime::now(), e));
            }
        }
        self.storage.poll_jobs();
        self.recent.poll_jobs();
        self.quarantine.poll_jobs();
        self.backup.poll_jobs();
        self.history.poll_jobs();
        self.docker.poll_jobs(ctx);
        self.security.tick(ctx);
        self.security.poll_jobs();
        if disk_changed {
            self.quarantine.refresh();
            self.history.invalidate();
            self.recent.invalidate();
        }
        // Live disk figures: right after a cleanup, and every few seconds
        // otherwise (space is freed outside RustClean too, e.g. by emptying
        // the Trash). Reading capacity is cheap and read-only.
        if disk_changed || self.disk_read_at.elapsed() >= DISK_REFRESH {
            self.disk = DiskInfo::read();
            self.disk_read_at = std::time::Instant::now();
        }
        ctx.request_repaint_after(DISK_REFRESH);
        if self.any_busy() {
            ctx.request_repaint_after(std::time::Duration::from_millis(150));
        }
    }
}

impl RustCleanApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        Self::with_home(cc, home_dir())
    }

    /// Builds the app for a given home directory (tests use a temporary one).
    pub fn with_home(cc: &eframe::CreationContext<'_>, home: Option<PathBuf>) -> Self {
        theme::apply(&cc.egui_ctx);
        if let Some(h) = &home {
            cc.egui_ctx.set_theme(theme::load_preference(h));
        }
        let state = home.map(|h| Loaded::new(h, &cc.egui_ctx));
        if state.is_none() {
            tracing::error!("HOME is not set or not absolute; RustClean cannot run safely");
        }
        Self {
            page: Page::Dashboard,
            state,
            palette: Palette::default(),
        }
    }
}

impl eframe::App for RustCleanApp {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        let appearance_before = ui.ctx().options(|o| o.theme_preference);
        let p = theme::palette(ui);
        let state = &self.state;
        if let Some(state) = state {
            widgets::set_units(state.prefs.units);
        }
        let compact = ui.ctx().content_rect().width() < shell::SIDEBAR_MIN_WINDOW;
        let onboarding = state
            .as_ref()
            .is_some_and(|s| !s.prefs.onboarded && s.onboarding_step > 0);
        // Guided Start owns the window until the user finishes or skips it.
        let palette_clicked =
            !onboarding && shell::navigation(ui, &mut self.page, self.state.as_mut());
        if !onboarding && let Some(state) = self.state.as_mut() {
            let ctx = ui.ctx();
            let pressed = shortcuts::poll(ctx);
            if pressed.palette || palette_clicked {
                self.palette.open();
            }
            if pressed.search {
                shortcuts::request_search_focus(ctx);
            }
            if state.is_selecting(self.page) && shortcuts::take_escape(ctx) {
                state.leave_selection(self.page);
            }
        }

        let pad = if compact {
            theme::space::L
        } else {
            theme::space::XL
        };
        let central = egui::Frame::new()
            .fill(p.bg)
            .inner_margin(egui::Margin::symmetric(pad as i8, theme::space::L as i8));
        egui::CentralPanel::default().frame(central).show(ui, |ui| {
            let Some(state) = &mut self.state else {
                crate::widgets::error(
                    ui,
                    "Could not determine your home directory ($HOME). RustClean will not scan or clean anything.",
                );
                return;
            };
            state.poll(ui.ctx());
            // The per-app view belongs to the App Caches page: leaving it
            // ends the scope, so coming back shows every app.
            if self.page != Page::AppCaches && state.app_caches.is_scoped() {
                state.app_caches.show_all_apps();
            }
            if let Some(monitor) = &state.monitor {
                let minimized = ui.input(|i| i.viewport().minimized.unwrap_or(false));
                // Only the Memory page shows live readings; the Dashboard
                // shows a pressure label that a slow sample keeps current.
                let cadence = if minimized { rustclean_monitor::Cadence::Paused }
                    else if self.page == Page::Memory { rustclean_monitor::Cadence::Fast }
                    else { rustclean_monitor::Cadence::Slow };
                monitor.set_cadence(cadence);
            }
            state.monitor_repaint.store(
                matches!(self.page, Page::Memory | Page::Dashboard),
                Ordering::Relaxed,
            );
            crate::motion::set(ui, crate::motion::enabled(state.prefs.motion, state.system_reduce_motion));
            if !state.prefs.onboarded && state.onboarding_step > 0 {
                onboarding_ui(ui, state, &mut self.page);
                return;
            }
            if state.show_new_banner {
                ui.horizontal_wrapped(|ui| {
                    ui.label("New: choose what RustClean shows you.");
                    if ui.button("Choose tools").clicked() { state.show_new_banner = false; self.page = Page::Settings; }
                    if ui.button("Dismiss").clicked() { state.show_new_banner = false; save_prefs(state); }
                });
            }
            match self.page {
                Page::Dashboard => {
                    if let Some(go) = dashboard::ui(ui, state) {
                        self.page = go;
                    }
                }
                Page::SmartScan => {
                    if let Some(go) = smart_scan::ui(ui, state) {
                        self.page = go;
                    }
                }
                Page::Memory => {
                    if state.memory.ui(ui, state.monitor.as_ref()) {
                        state.monitor = None;
                        sync_monitor(state, ui.ctx());
                    }
                }
                Page::Security => state.security.ui(ui),
                Page::Backup => state.backup.ui(ui),
                Page::JunkCleaner
                | Page::AppCaches
                | Page::BrowserCleaner
                | Page::DeveloperCleaner
                | Page::LargeFiles
                | Page::DuplicateFinder
                | Page::AppCleaner => {
                    if self.page == Page::BrowserCleaner {
                        browser_tabs(ui, state);
                    }
                    if self.page == Page::AppCleaner {
                        let entry = clear_cache_entry(state);
                        state.leftovers.set_cache_entry(Some(entry));
                    }
                    let cleanup = match self.page {
                        Page::JunkCleaner => &mut state.junk,
                        Page::AppCaches => &mut state.app_caches,
                        Page::BrowserCleaner => state.current_browser_mut(),
                        Page::DeveloperCleaner => &mut state.developer,
                        Page::LargeFiles => &mut state.large_files,
                        Page::DuplicateFinder => &mut state.duplicates,
                        _ => &mut state.leftovers,
                    };
                    if let Some(go) = cleanup.ui(ui) {
                        self.page = go;
                    }
                    if self.page == Page::AppCleaner
                        && let Some(id) = state.leftovers.take_cache_request()
                    {
                        if open_app_caches(state, ui.ctx(), &id) {
                            self.page = Page::AppCaches;
                        } else {
                            state.leftovers.report_problem(CACHE_HAND_OFF_FAILED);
                        }
                    }
                }
                Page::StorageAnalyzer => {
                    let entry = clear_cache_entry(state);
                    state.storage.set_cache_entry(Some(entry));
                    if let Some(go) = state.storage.ui(ui, state.disk, state.docker.reported_total_bytes()) {
                        if go == Page::LargeFiles
                            && let Some(scope) = state.storage.selected_scope.take() {
                            state.large_files.set_storage_scope(scope);
                            if state.large_files.last_scan.is_none() && !state.large_files.is_busy() {
                                state.large_files.start_scan(ui.ctx());
                            }
                        }
                        self.page = go;
                    }
                    storage_hand_off(state, ui.ctx(), &mut self.page);
                },
                Page::Settings => settings_page::ui(ui, state),
                Page::Quarantine => state.quarantine.ui(ui),
                Page::History => {
                    if let Some(go) = state.history.ui(ui) {
                        self.page = go;
                    }
                }
                Page::Docker => state.docker.ui(ui),
            }
        });
        // The palette draws over everything, so it comes last.
        if !onboarding && let Some(state) = self.state.as_mut() {
            let ctx = ui.ctx().clone();
            let entries = if self.palette.is_open() {
                palette::entries(Some(state))
            } else {
                Vec::new()
            };
            if let Some(action) = self.palette.show(&ctx, &entries) {
                palette::apply(action, &mut self.page, state, &ctx);
            }
        }
        // A page without a search field leaves the request unclaimed.
        shortcuts::clear_search_request(ui.ctx());
        let appearance = ui.ctx().options(|o| o.theme_preference);
        if appearance != appearance_before
            && let Some(state) = &self.state
        {
            theme::save_preference(&state.home, appearance);
        }
    }
}

/// Starts the memory sampler. It wakes the UI only while `wanted` is set.
fn start_monitor(ctx: &egui::Context, wanted: &Arc<AtomicBool>) -> rustclean_monitor::Monitor {
    let (ctx, wanted) = (ctx.clone(), Arc::clone(wanted));
    rustclean_monitor::Monitor::start(move || {
        if wanted.load(Ordering::Relaxed) {
            ctx.request_repaint();
        }
    })
}

fn sync_monitor(state: &mut Loaded, ctx: &egui::Context) {
    if state.prefs.visible(Page::Memory) && state.monitor.is_none() {
        state.monitor = Some(start_monitor(ctx, &state.monitor_repaint));
    } else if !state.prefs.visible(Page::Memory) {
        state.monitor = None;
    }
}

/// Shown on App Leftovers when "Clear cache…" could not open App Caches.
const CACHE_HAND_OFF_FAILED: &str =
    "App Caches could not start. Open App Caches to see why, then try again.";

/// What an App Leftovers row's "Clear cache…" may do now. It needs the App
/// Caches page (shown with Junk Cleaner) and a page that is not mid-scan.
fn clear_cache_entry(state: &Loaded) -> CacheEntry {
    if !state.prefs.visible(Page::AppCaches) {
        CacheEntry::Unavailable("Turn on Junk Cleaner in Settings")
    } else if state.app_caches.is_busy() {
        CacheEntry::Unavailable("App Caches is busy. Try again when it finishes.")
    } else {
        CacheEntry::Ready
    }
}

/// Storage's "Clear cache…": opens App Caches for the chosen app, or says on
/// the Storage page why it could not, leaving the page where it is.
fn storage_hand_off(state: &mut Loaded, ctx: &egui::Context, page: &mut Page) {
    let Some(id) = state.storage.take_cache_request() else {
        return;
    };
    if open_app_caches(state, ctx, &id) {
        *page = Page::AppCaches;
    } else {
        let why = hand_off_notice(clear_cache_entry(state));
        state.storage.set_notice(why);
    }
}

/// Why a hand-off to App Caches did not open it: the entry's own reason, or
/// a plain line when the page was ready but its scan could not start.
fn hand_off_notice(entry: CacheEntry) -> &'static str {
    match entry {
        CacheEntry::Unavailable(why) => why,
        CacheEntry::Ready => "App Caches could not start a scan. Try again.",
    }
}

/// The app for a bundle ID: the name the app reports about itself
/// (`CFBundleName`, which is how the cache scan names its folders), or none
/// when it is no longer installed. The label is what the user sees.
fn app_for(bundle_id: &str, installed: &[rustclean_apps::InstalledApp]) -> (AppKey, String) {
    let found = installed.iter().find(|a| {
        a.bundle_id
            .as_deref()
            .is_some_and(|id| id.eq_ignore_ascii_case(bundle_id))
    });
    let name = found.map(|a| a.name.clone());
    let label = name.clone().unwrap_or_else(|| bundle_id.to_string());
    let key = AppKey {
        name: name.unwrap_or_default(),
        bundle_id: Some(bundle_id.to_string()),
    };
    (key, label)
}

/// Hand-off from App Leftovers: always a fresh App Caches scan (so the
/// running-app check is current), limited to this app. Returns whether it
/// started, i.e. whether to open the page.
fn open_app_caches(state: &mut Loaded, ctx: &egui::Context, bundle_id: &str) -> bool {
    if clear_cache_entry(state) != CacheEntry::Ready {
        return false;
    }
    // One read of the installed apps names the app and indexes the owners.
    let apps = rustclean_apps::installed_apps(&state.home);
    let (key, label) = app_for(bundle_id, &apps);
    let module = AppCachesModule::with_apps(state.home.clone(), AppIndex::from_installed(&apps));
    let scope = AppCacheScope::new(label, module.roots_for(&key));
    state.app_caches.start_scoped_scan(scope, ctx)
}

pub(crate) fn save_prefs(state: &Loaded) {
    if let Err(e) = prefs::save(&state.home, &state.prefs) {
        tracing::warn!(error = %e, "could not save preferences");
    }
}

pub(crate) fn choices(ui: &mut Ui, state: &mut Loaded) {
    let columns = if ui.available_width() < 520.0 { 1 } else { 2 };
    let mut changed = false;
    crate::widgets::card_grid(ui, prefs::FEATURES.len(), columns, 8.0, |ui, i| {
        let (id, page) = prefs::FEATURES[i];
        let mut selected = state.prefs.picked.contains(id);
        theme::card(ui).show(ui, |ui| {
            ui.set_width(ui.available_width());
            if ui.checkbox(&mut selected, page.title()).changed() {
                state.prefs.toggle(id);
                changed = true;
            }
            ui.label(
                RichText::new(match id {
                    "junk" => "Temporary files apps rebuild",
                    "large" => "Files over 500 MB",
                    "duplicates" => "Identical copies of the same file",
                    "memory" => "Memory pressure and open apps",
                    "storage" => "What fills your disk",
                    "security" => "Startup items, file checks and system protection",
                    "browser" => "Browser cache review",
                    "developer" => "Build and package caches",
                    "docker" => "Unused Docker data",
                    "leftovers" => "Files from removed apps",
                    _ => "",
                })
                .small()
                .color(theme::palette(ui).muted),
            );
        });
    });
    if changed {
        sync_monitor(state, ui.ctx());
        if state.prefs.onboarded {
            save_prefs(state);
        }
    }
}

fn onboarding_ui(ui: &mut Ui, state: &mut Loaded, page: &mut Page) {
    widgets::page_header(
        ui,
        None,
        "Welcome to RustClean",
        Some(&format!(
            "Step {} of 3 · Choose what RustClean looks after.",
            state.onboarding_step
        )),
    );
    egui::ScrollArea::vertical().show(ui, |ui| {
    match state.onboarding_step {
        1 => {
            ui.label("RustClean helps you free up space and keep your computer healthy.");
            ui.label(format!("It never removes anything without asking. File cleanups go to the {} or quarantine first.", widgets::trash_name()));
            if ui.button("Get started →").clicked() { state.onboarding_step = 2; }
        }
        2 => {
            ui.label("What should RustClean look after? You can change this later.");
            ui.horizontal_wrapped(|ui| {
                if ui.button("Recommended").clicked() { state.prefs.picked = Preferences::recommended().picked; }
                if ui.button("Everything").clicked() { state.prefs.picked = prefs::FEATURES.iter().map(|(id, _)| *id).collect(); }
                if ui.button("Just the basics").clicked() { state.prefs.picked = ["junk", "storage"].into(); }
            });
            choices(ui, state);
            sync_monitor(state, ui.ctx());
            if ui.button("Continue →").clicked() { state.onboarding_step = 3; }
        }
        _ => {
            ui.label("Ready. Nothing has been scanned yet.");
            let selected = prefs::FEATURES.iter().filter(|(id, _)| state.prefs.picked.contains(id)).map(|(_, page)| page.title()).collect::<Vec<_>>();
            ui.label(format!("We'll show: {}.", if selected.is_empty() { "only Dashboard and Settings".into() } else { selected.join(", ") }));
            if ui.button("Run my first Smart Scan").clicked() {
                state.prefs.onboarded = true; state.onboarding_step = 0;
                save_prefs(state); state.quick_scan(ui.ctx()); *page = Page::SmartScan;
            }
            if ui.button("Go to Dashboard").clicked() {
                state.prefs.onboarded = true; state.onboarding_step = 0;
                save_prefs(state); *page = Page::Dashboard;
            }
        }
    }
    ui.add_space(12.0);
    if ui.button("Skip, show everything").clicked() {
        state.prefs.picked = prefs::FEATURES.iter().map(|(id, _)| *id).collect();
        state.prefs.onboarded = true;
        state.onboarding_step = 0;
        sync_monitor(state, ui.ctx()); save_prefs(state); *page = Page::Dashboard;
    }
    });
}

/// Chips to pick the browser the Browser Cleaner shows. Nothing is drawn
/// when Chrome is the only browser.
fn browser_tabs(ui: &mut egui::Ui, state: &mut Loaded) {
    if state.more_browsers.is_empty() {
        return;
    }
    ui.horizontal_wrapped(|ui| {
        for (i, name) in state.browser_names.iter().enumerate() {
            if widgets::chip(ui, state.browser_tab == i, name).clicked() {
                state.browser_tab = i;
            }
        }
    });
    ui.add_space(theme::space::S);
}

#[cfg(test)]
mod history_tests {
    use super::*;

    #[test]
    fn empty_or_data_dir_only_home_is_not_an_existing_user() {
        let dir = tempfile::tempdir().unwrap();
        let home = rustclean_safety::platform::canonicalize(dir.path()).unwrap();
        assert!(!has_cleanup_history(&home));
        std::fs::create_dir_all(app_data_dir(&home)).unwrap();
        assert!(!has_cleanup_history(&home));
    }

    #[test]
    fn operations_log_or_quarantine_marks_existing_user() {
        let dir = tempfile::tempdir().unwrap();
        let home = rustclean_safety::platform::canonicalize(dir.path()).unwrap();
        std::fs::create_dir_all(rustclean_safety::quarantine_root(&app_data_dir(&home))).unwrap();
        assert!(has_cleanup_history(&home));
        let dir = tempfile::tempdir().unwrap();
        let home = rustclean_safety::platform::canonicalize(dir.path()).unwrap();
        std::fs::create_dir_all(app_log_dir(&home)).unwrap();
        std::fs::write(app_log_dir(&home).join("operations.jsonl"), b"").unwrap();
        assert!(has_cleanup_history(&home));
    }
}

#[cfg(test)]
mod clear_cache_tests {
    use super::*;

    fn loaded() -> (tempfile::TempDir, Loaded, egui::Context) {
        let dir = tempfile::tempdir().unwrap();
        let home = rustclean_safety::platform::canonicalize(dir.path()).unwrap();
        let ctx = egui::Context::default();
        let state = Loaded::new(home, &ctx);
        (dir, state, ctx)
    }

    fn installed(name: &str, id: Option<&str>) -> rustclean_apps::InstalledApp {
        rustclean_apps::InstalledApp {
            name: name.into(),
            bundle_id: id.map(str::to_string),
            path: PathBuf::from("/Applications/X.app"),
        }
    }

    #[test]
    fn the_app_name_is_the_bundle_name_not_a_display_string() {
        let apps = [
            installed("Code", Some("com.microsoft.VSCode")),
            installed("Other", None),
        ];
        let (key, label) = app_for("com.microsoft.vscode", &apps);
        assert_eq!(key.name, "Code");
        assert_eq!(key.bundle_id.as_deref(), Some("com.microsoft.vscode"));
        assert_eq!(label, "Code");
        // Not installed (the usual Leftovers case): no name to match by.
        let (key, label) = app_for("com.gone.App", &apps);
        assert_eq!(key.name, "");
        assert_eq!(label, "com.gone.App");
    }

    #[test]
    fn the_button_is_off_when_junk_cleaner_is_hidden_or_the_page_is_busy() {
        let (_d, mut state, ctx) = loaded();
        state.prefs.picked.insert("junk");
        assert_eq!(clear_cache_entry(&state), CacheEntry::Ready);
        state.prefs.picked.remove("junk");
        assert_eq!(
            clear_cache_entry(&state),
            CacheEntry::Unavailable("Turn on Junk Cleaner in Settings")
        );
        assert!(!open_app_caches(&mut state, &ctx, "com.foo.bar"));
        assert!(!state.app_caches.is_busy(), "no scan may start");
        assert!(state.app_caches.app_scope().is_none());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_storage_request_that_cannot_open_app_caches_says_why_and_stays() {
        let (_d, mut state, ctx) = loaded();
        state.prefs.picked.remove("junk");
        state.storage.request_cache_for_test("com.foo.bar");
        let mut page = Page::StorageAnalyzer;
        storage_hand_off(&mut state, &ctx, &mut page);
        assert_eq!(page, Page::StorageAnalyzer);
        assert_eq!(
            state.storage.notice_for_test(),
            Some("Turn on Junk Cleaner in Settings")
        );
        assert!(!state.app_caches.is_busy());
        // The request was taken: a second pass does nothing.
        state.storage.set_notice("");
        storage_hand_off(&mut state, &ctx, &mut page);
        assert_eq!(state.storage.notice_for_test(), Some(""));
        // With the page on, the same request opens App Caches.
        state.prefs.picked.insert("junk");
        state.storage.request_cache_for_test("com.foo.bar");
        storage_hand_off(&mut state, &ctx, &mut page);
        assert_eq!(page, Page::AppCaches);
        assert!(state.app_caches.is_busy());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_hand_off_starts_a_fresh_scan_limited_to_the_app() {
        let (_d, mut state, ctx) = loaded();
        state.prefs.picked.insert("junk");
        let cache = state.home.join("Library/Caches/com.foo.bar");
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::write(cache.join("a"), b"x").unwrap();
        assert!(open_app_caches(&mut state, &ctx, "com.foo.bar"));
        assert!(state.app_caches.is_busy());
        // A second hand-off while it runs is refused, not queued.
        assert_eq!(
            clear_cache_entry(&state),
            CacheEntry::Unavailable("App Caches is busy. Try again when it finishes.")
        );
        assert!(!open_app_caches(&mut state, &ctx, "com.foo.bar"));
        while state.app_caches.is_busy() {
            state.app_caches.poll_jobs();
            std::thread::yield_now();
        }
        let scope = state.app_caches.app_scope().expect("scoped");
        assert_eq!(scope.label(), "com.foo.bar");
    }

    #[test]
    fn a_failed_hand_off_always_says_why() {
        let busy = CacheEntry::Unavailable("App Caches is busy. Try again when it finishes.");
        assert_eq!(
            hand_off_notice(busy),
            "App Caches is busy. Try again when it finishes."
        );
        assert_eq!(
            hand_off_notice(CacheEntry::Ready),
            "App Caches could not start a scan. Try again."
        );
    }
}
