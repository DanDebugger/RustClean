//! A browser as a [`CleanupModule`]: one module per browser in the table.

use std::path::PathBuf;

use rustclean_core::{CleanupModule, ScanSpec};

use crate::engine::{BrowserInstallation, is_running};
use crate::spec::{BrowserSpec, SPECS};

pub struct BrowserModule {
    spec: &'static BrowserSpec,
    title: String,
    home: PathBuf,
    installation: Option<BrowserInstallation>,
}

impl BrowserModule {
    pub fn new(spec: &'static BrowserSpec, home: PathBuf) -> Self {
        let installation = BrowserInstallation::detect(spec, &home);
        Self {
            spec,
            title: format!("Browser Cleaner — {}", spec.name),
            home,
            installation,
        }
    }

    pub fn spec(&self) -> &'static BrowserSpec {
        self.spec
    }
}

/// One module per supported browser that is installed (or has data left
/// behind). Chrome comes first when present.
pub fn detected_modules(home: &std::path::Path) -> Vec<BrowserModule> {
    SPECS
        .iter()
        .map(|spec| BrowserModule::new(spec, home.to_path_buf()))
        .filter(|m| m.is_available())
        .collect()
}

impl CleanupModule for BrowserModule {
    fn title(&self) -> &str {
        &self.title
    }

    fn refresh(&mut self) {
        self.installation = BrowserInstallation::detect(self.spec, &self.home);
    }

    fn is_available(&self) -> bool {
        self.installation.is_some()
    }

    fn details(&self) -> Vec<(String, String)> {
        let Some(browser) = &self.installation else {
            return vec![(
                self.spec.short.into(),
                format!(
                    "{} was not found, and no {} data exists",
                    self.spec.name, self.spec.short
                ),
            )];
        };
        let app = browser.app_bundle.as_ref().map_or_else(
            || "Not found (data from a previous installation exists)".to_string(),
            |p| p.display().to_string(),
        );
        let profiles: Vec<String> = browser.profiles.iter().map(|p| p.label()).collect();
        vec![
            ("Application".into(), app),
            (
                "Profiles".into(),
                if profiles.is_empty() {
                    "None found".into()
                } else {
                    profiles.join(", ")
                },
            ),
        ]
    }

    fn notes(&self) -> Vec<String> {
        let mut notes = vec![
            "Bookmarks, passwords, history, cookies, extensions and profiles are never touched."
                .into(),
        ];
        if !self.spec.verified {
            notes.push(format!(
                "Support for {} is new and has not been checked on a real machine, so every file \
                 is shown for review instead of being marked safe.",
                self.spec.name
            ));
        }
        notes
    }

    fn prepare_scan(&self) -> ScanSpec {
        match &self.installation {
            Some(b) => ScanSpec::new(b.scan_targets(), Some(Box::new(b.classifier()))),
            None => ScanSpec::new(Vec::new(), None),
        }
    }

    fn active_warning(&self) -> Option<String> {
        let (name, short) = (self.spec.name, self.spec.short);
        is_running(self.spec).then(|| {
            format!(
                "{name} is running. Removing cache files while {short} is open may make it \
                 rebuild them or lose cached data it is using. Quit {short} for best results."
            )
        })
    }
}
