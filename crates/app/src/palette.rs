//! The command palette (Cmd/Ctrl+K): a searchable list of places to go, scans
//! to start and the appearance.
//!
//! [`Action`] is the whole vocabulary, and it is deliberately small: every
//! variant only navigates, starts a read-only scan or switches the
//! appearance. There is no variant that cleans, restores, purges, quits an
//! app, quarantines, removes Docker items, ignores a finding or resets a
//! baseline, so the palette cannot trigger one. Those stay behind their own
//! confirmations on their own pages. The test `no_action_can_change_files`
//! lists every variant; adding one forces a decision there.

use egui::{Context, Id, Key, Modifiers, RichText, ThemePreference, Ui};

use crate::app::Loaded;
use crate::components::dialog;
use crate::navigation::{self, Page};
use crate::theme::{palette, space};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Open a page.
    Go(Page),
    /// The same read-only pass as the "Run Smart Scan" button.
    StartSmartScan,
    /// Start one page's read-only scan and show that page.
    ScanPage(Page),
    /// System, Light or Dark.
    Appearance(ThemePreference),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub action: Action,
    pub label: String,
}

/// Pages that have a read-only scan the palette can start.
fn scannable(state: &Loaded, page: Page) -> bool {
    match page {
        Page::JunkCleaner
        | Page::AppCaches
        | Page::BrowserCleaner
        | Page::DeveloperCleaner
        | Page::LargeFiles
        | Page::DuplicateFinder
        | Page::AppCleaner
        | Page::StorageAnalyzer
        | Page::Security => true,
        Page::Docker => state.docker.has_engine(),
        _ => false,
    }
}

/// Everything the palette offers. Hidden tools are left out, like in the
/// sidebar's main list.
pub fn entries(state: Option<&Loaded>) -> Vec<Entry> {
    let shown = |page: Page| state.is_none_or(|s| s.prefs.visible(page));
    let mut list = Vec::new();
    for page in navigation::all_pages().filter(|p| shown(*p)) {
        let label = match page {
            Page::Settings => "Open Settings".to_string(),
            _ => format!("Go to {}", page.title()),
        };
        list.push(Entry {
            action: Action::Go(page),
            label,
        });
    }
    if shown(Page::SmartScan) {
        list.push(Entry {
            action: Action::StartSmartScan,
            label: "Start Smart Scan".into(),
        });
    }
    if let Some(state) = state {
        for page in navigation::all_pages().filter(|p| shown(*p) && scannable(state, *p)) {
            list.push(Entry {
                action: Action::ScanPage(page),
                label: format!("Scan {}", page.title()),
            });
        }
    }
    for (pref, label) in [
        (ThemePreference::System, "Appearance: match the system"),
        (ThemePreference::Light, "Appearance: light"),
        (ThemePreference::Dark, "Appearance: dark"),
    ] {
        list.push(Entry {
            action: Action::Appearance(pref),
            label: label.into(),
        });
    }
    list
}

/// How well `label` matches `query`: every word of the query must appear,
/// as text or as letters in order. `None` when one does not.
fn score(label: &str, query: &str) -> Option<i32> {
    let label = label.to_lowercase();
    let mut total = 0;
    for word in query.to_lowercase().split_whitespace() {
        total += if let Some(at) = label.find(word) {
            let starts_word = at == 0 || !label[..at].ends_with(|c: char| c.is_alphanumeric());
            200 + if starts_word { 50 } else { 0 } - at.min(50) as i32
        } else {
            let mut letters = word.chars();
            let mut want = letters.next();
            let (mut first, mut last) = (None, 0);
            for (at, c) in label.chars().enumerate() {
                if Some(c) == want {
                    first.get_or_insert(at);
                    last = at;
                    want = letters.next();
                    if want.is_none() {
                        break;
                    }
                }
            }
            if want.is_some() {
                return None;
            }
            50 - (last - first.unwrap_or(0)).min(49) as i32
        };
    }
    Some(total)
}

/// The entries that match `query`, best first. An empty query keeps the
/// original order.
pub fn filter<'a>(entries: &'a [Entry], query: &str) -> Vec<&'a Entry> {
    if query.trim().is_empty() {
        return entries.iter().collect();
    }
    let mut hits: Vec<(i32, &Entry)> = entries
        .iter()
        .filter_map(|e| score(&e.label, query).map(|s| (s, e)))
        .collect();
    hits.sort_by_key(|(s, _)| std::cmp::Reverse(*s));
    hits.into_iter().map(|(_, e)| e).collect()
}

/// Carries out a palette choice. Everything here is navigation, a read-only
/// scan (each start is a no-op while that page is busy) or the appearance.
pub fn apply(action: Action, page: &mut Page, state: &mut Loaded, ctx: &Context) {
    match action {
        Action::Go(to) => *page = to,
        Action::StartSmartScan => {
            state.quick_scan(ctx);
            *page = Page::SmartScan;
        }
        Action::ScanPage(to) => {
            match to {
                Page::JunkCleaner => state.junk.start_scan(ctx),
                Page::AppCaches => state.app_caches.start_scan(ctx),
                Page::BrowserCleaner => state.browser.start_scan(ctx),
                Page::DeveloperCleaner => state.developer.start_scan(ctx),
                Page::LargeFiles => state.large_files.start_scan(ctx),
                Page::DuplicateFinder => state.duplicates.start_scan(ctx),
                Page::AppCleaner => state.leftovers.start_scan(ctx),
                Page::StorageAnalyzer => state.storage.start_overview(ctx),
                Page::Security => state.security.start_scan(ctx),
                Page::Docker if state.docker.has_engine() => state.docker.start_scan(ctx),
                _ => return,
            }
            *page = to;
        }
        // The app saves the choice when it notices the change.
        Action::Appearance(pref) => ctx.set_theme(pref),
    }
}

/// The palette's own state: closed, or open with a query and a highlight.
#[derive(Debug, Default)]
pub struct Palette {
    open: bool,
    query: String,
    selected: usize,
    focus_input: bool,
}

impl Palette {
    pub fn is_open(&self) -> bool {
        self.open
    }

    pub fn open(&mut self) {
        self.open = true;
        self.query.clear();
        self.selected = 0;
        self.focus_input = true;
    }

    /// Draws the palette when open. Returns the chosen action; the palette
    /// is closed by then.
    pub fn show(&mut self, ctx: &Context, entries: &[Entry]) -> Option<Action> {
        if !self.open {
            return None;
        }
        let mut chosen = None;
        let mut step: isize = 0;
        let mut confirm = false;
        let modal = dialog::show(ctx, Id::new("command_palette"), 520.0, |ui| {
            dialog::title(ui, "Command palette");
            // Keys first, so the text field does not see them.
            ui.input_mut(|i| {
                if i.consume_key(Modifiers::NONE, Key::ArrowDown) {
                    step = 1;
                }
                if i.consume_key(Modifiers::NONE, Key::ArrowUp) {
                    step = -1;
                }
            });
            let input = ui.add(
                egui::TextEdit::singleline(&mut self.query)
                    .hint_text("Go to a page, start a scan, change appearance")
                    .desired_width(f32::INFINITY),
            );
            input.widget_info(|| {
                egui::WidgetInfo::labeled(
                    egui::WidgetType::TextEdit,
                    true,
                    "Command palette search",
                )
            });
            if self.focus_input {
                input.request_focus();
                self.focus_input = false;
            }
            if input.changed() {
                self.selected = 0;
            }
            if input.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                confirm = true;
            }
            ui.add_space(space::S);
            let hits = filter(entries, &self.query);
            if hits.is_empty() {
                ui.label(RichText::new("Nothing matches.").color(palette(ui).muted));
                return;
            }
            self.selected = self
                .selected
                .saturating_add_signed(step)
                .min(hits.len() - 1);
            let height = (ctx.content_rect().height() * 0.5).clamp(120.0, 320.0);
            egui::ScrollArea::vertical()
                .max_height(height)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    for (n, entry) in hits.iter().enumerate() {
                        if row(ui, &entry.label, n == self.selected, step != 0).clicked() {
                            chosen = Some(entry.action);
                        }
                    }
                });
            if confirm {
                chosen = hits.get(self.selected).map(|e| e.action);
            }
        });
        if chosen.is_some() || modal.should_close() {
            self.open = false;
        }
        chosen
    }
}

/// One result: a full-width selectable button. `follow` scrolls the
/// highlighted row into view while the arrow keys move it.
fn row(ui: &mut Ui, label: &str, selected: bool, follow: bool) -> egui::Response {
    let response = ui.add_sized(
        [ui.available_width(), 30.0],
        egui::Button::selectable(selected, label).truncate(),
    );
    if selected && follow {
        response.scroll_to_me(None);
    }
    crate::components::focus_ring(ui, &response);
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every variant, matched without a wildcard: a new `Action` stops this
    /// from compiling until someone decides it belongs here, which means it
    /// only navigates, scans read-only or changes the appearance.
    fn changes_nothing_but_the_view(action: Action) -> bool {
        match action {
            Action::Go(_)
            | Action::StartSmartScan
            | Action::ScanPage(_)
            | Action::Appearance(_) => true,
        }
    }

    #[test]
    fn no_action_can_change_files() {
        // Nothing in the offered list may name something destructive.
        let forbidden = [
            "clean up",
            "clean now",
            "clean selected",
            "restore",
            "purge",
            "delete",
            "remove",
            "quit",
            "quarantine now",
            "ignore",
            "baseline",
            "reset",
            "empty",
        ];
        let list = entries(None);
        assert!(!list.is_empty());
        for e in &list {
            assert!(changes_nothing_but_the_view(e.action), "{e:?}");
            let label = e.label.to_lowercase();
            for word in forbidden {
                assert!(!label.contains(word), "{:?} mentions {word}", e.label);
            }
        }
    }

    #[test]
    fn offers_navigation_smart_scan_appearance_and_settings() {
        let list = entries(None);
        let has = |a: Action| list.iter().any(|e| e.action == a);
        for page in navigation::all_pages() {
            assert!(has(Action::Go(page)), "{page:?}");
        }
        assert!(!has(Action::Go(Page::BackupSync)));
        assert!(has(Action::StartSmartScan));
        assert!(has(Action::Appearance(ThemePreference::Dark)));
        assert!(list.iter().any(|e| e.label == "Open Settings"));
    }

    #[test]
    fn matching_is_forgiving_and_ranks_the_closest_first() {
        let list = entries(None);
        let first = |q: &str| filter(&list, q).first().map(|e| e.action);
        assert_eq!(first("settings"), Some(Action::Go(Page::Settings)));
        // Letters in order, and words in any order.
        assert_eq!(first("dkr"), Some(Action::Go(Page::Docker)));
        assert_eq!(first("docker go"), Some(Action::Go(Page::Docker)));
        assert!(filter(&list, "zzzzqq").is_empty());
        assert_eq!(filter(&list, "  ").len(), list.len());
    }
}
