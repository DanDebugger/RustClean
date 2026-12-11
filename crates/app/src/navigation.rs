//! The pages and how navigation groups them. Drawing lives in `shell`.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Dashboard,
    SmartScan,
    Memory,
    JunkCleaner,
    AppCaches,
    AppCleaner,
    BrowserCleaner,
    DeveloperCleaner,
    Docker,
    Security,
    /// Planned. Not in the navigation; kept so saved choices still resolve.
    #[allow(dead_code)]
    BackupSync,
    StorageAnalyzer,
    DuplicateFinder,
    LargeFiles,
    Quarantine,
    History,
    Settings,
}

pub const GROUPS: &[(&str, &[Page])] = &[
    ("OVERVIEW", &[Page::Dashboard, Page::SmartScan]),
    (
        "CLEANUP",
        &[
            Page::JunkCleaner,
            Page::AppCaches,
            Page::BrowserCleaner,
            Page::DeveloperCleaner,
            Page::Docker,
            Page::LargeFiles,
            Page::DuplicateFinder,
            Page::AppCleaner,
        ],
    ),
    ("MONITORING", &[Page::StorageAnalyzer, Page::Memory]),
    (
        "PROTECTION",
        &[Page::Security, Page::Quarantine, Page::History],
    ),
    ("APPLICATION", &[Page::Settings]),
];

impl Page {
    pub fn title(self) -> &'static str {
        match self {
            Page::Dashboard => "Dashboard",
            Page::SmartScan => "Smart Scan",
            Page::Memory => "Memory",
            Page::JunkCleaner => "Junk Cleaner",
            Page::AppCaches => "App Caches",
            Page::AppCleaner => "App Leftovers",
            Page::BrowserCleaner => "Browser Cleaner",
            Page::DeveloperCleaner => "Developer Cleaner",
            Page::Docker => "Docker",
            Page::Security => "Security Center",
            Page::BackupSync => "Backup & Sync",
            Page::StorageAnalyzer => "Storage",
            Page::DuplicateFinder => "Duplicate Finder",
            Page::LargeFiles => "Large Files",
            Page::Quarantine => "Quarantine",
            Page::History => "Cleanup History",
            Page::Settings => "Settings",
        }
    }

    pub fn icon(self) -> &'static str {
        use egui_phosphor::regular as i;
        match self {
            Page::Dashboard => i::SQUARES_FOUR,
            Page::SmartScan => i::SPARKLE,
            Page::Memory => i::CHART_BAR,
            Page::JunkCleaner => i::TRASH,
            Page::AppCaches => i::STACK,
            Page::AppCleaner => i::APP_WINDOW,
            Page::BrowserCleaner => i::GLOBE,
            Page::DeveloperCleaner => i::CODE,
            Page::Docker => i::CUBE,
            Page::Security => i::SHIELD_CHECK,
            Page::BackupSync => i::ARROWS_CLOCKWISE,
            Page::StorageAnalyzer => i::CHART_PIE,
            Page::DuplicateFinder => i::COPY,
            Page::LargeFiles => i::FILE_ARROW_DOWN,
            Page::Quarantine => i::ARCHIVE,
            Page::History => i::CLOCK_COUNTER_CLOCKWISE,
            Page::Settings => i::GEAR,
        }
    }
}

/// Every page in the navigation, in order.
pub fn all_pages() -> impl Iterator<Item = Page> {
    GROUPS.iter().flat_map(|(_, pages)| pages.iter().copied())
}
