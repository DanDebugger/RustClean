//! User-selected visibility. These choices never affect protection rules.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crate::navigation::Page;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MotionPref {
    System,
    On,
    Off,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnitPref {
    Decimal,
    Binary,
}

#[derive(Clone, Debug)]
pub struct Preferences {
    pub picked: BTreeSet<&'static str>,
    pub motion: MotionPref,
    pub units: UnitPref,
    pub onboarded: bool,
    /// The sidebar is collapsed to an icon rail.
    pub sidebar_collapsed: bool,
}

pub const FEATURES: &[(&str, Page)] = &[
    ("junk", Page::JunkCleaner),
    ("large", Page::LargeFiles),
    ("duplicates", Page::DuplicateFinder),
    ("memory", Page::Memory),
    ("storage", Page::StorageAnalyzer),
    ("security", Page::Security),
    ("browser", Page::BrowserCleaner),
    ("developer", Page::DeveloperCleaner),
    ("docker", Page::Docker),
    ("leftovers", Page::AppCleaner),
];

impl Preferences {
    pub fn recommended() -> Self {
        Self {
            picked: ["junk", "large", "memory", "storage", "security"].into(),
            motion: MotionPref::System,
            units: UnitPref::Decimal,
            onboarded: false,
            sidebar_collapsed: false,
        }
    }
    pub fn everything() -> Self {
        Self {
            picked: FEATURES.iter().map(|(id, _)| *id).collect(),
            motion: MotionPref::System,
            units: UnitPref::Decimal,
            onboarded: true,
            sidebar_collapsed: false,
        }
    }
    pub fn visible(&self, page: Page) -> bool {
        if page == Page::AppCaches {
            return self.picked.contains("junk");
        }
        if page == Page::BackupSync {
            return self.picked.contains("security");
        }
        if matches!(
            page,
            Page::Dashboard | Page::SmartScan | Page::Quarantine | Page::History | Page::Settings
        ) {
            return true;
        }
        FEATURES
            .iter()
            .find(|(_, p)| *p == page)
            .is_none_or(|(id, _)| self.picked.contains(id))
    }
    pub fn toggle(&mut self, id: &'static str) {
        if !self.picked.remove(id) {
            self.picked.insert(id);
        }
    }
}

/// The ID in `FEATURES` for a saved ID, including names for the two pages
/// that are now one "Security" page. `None` if it is not recognised.
fn feature_id(saved: &str) -> Option<&'static str> {
    let saved = match saved {
        "security_center" | "antivirus" => "security",
        other => other,
    };
    FEATURES
        .iter()
        .find(|(known, _)| *known == saved)
        .map(|(known, _)| *known)
}

fn path(home: &Path) -> std::path::PathBuf {
    rustclean_safety::app_data_dir(home).join("preferences")
}

pub fn load(home: &Path) -> Preferences {
    let Ok(contents) = fs::read_to_string(path(home)) else {
        return Preferences::recommended();
    };
    let mut out = Preferences::recommended();
    let mut saw_onboarded = false;
    let mut saw_picked = false;
    for line in contents.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        match key {
            "onboarded" if matches!(value, "true" | "false") => {
                out.onboarded = value == "true";
                saw_onboarded = true;
            }
            // Optional: absent in files from earlier versions.
            "sidebar" => out.sidebar_collapsed = value == "collapsed",
            "motion" => {
                out.motion = match value {
                    "on" => MotionPref::On,
                    "off" => MotionPref::Off,
                    _ => MotionPref::System,
                }
            }
            "units" => {
                out.units = match value {
                    "binary" => UnitPref::Binary,
                    _ => UnitPref::Decimal,
                };
            }
            "picked" => {
                let ids: Vec<_> = if value.is_empty() {
                    Vec::new()
                } else {
                    value.split(',').collect()
                };
                // Unknown IDs (from another version) are dropped. A list
                // with nothing recognisable in it is treated as damaged.
                let known: BTreeSet<_> = ids.iter().filter_map(|id| feature_id(id)).collect();
                if ids.is_empty() || !known.is_empty() {
                    out.picked = known;
                    saw_picked = true;
                }
            }
            _ => {}
        }
    }
    if !saw_onboarded || !saw_picked {
        return Preferences::recommended();
    }
    out
}

pub fn save(home: &Path, prefs: &Preferences) -> std::io::Result<()> {
    let dir = rustclean_safety::app_data_dir(home);
    rustclean_safety::platform::create_private_dir(&dir)?;
    let mut contents = format!(
        "onboarded={}\nmotion={}\nunits={}\npicked={}\n",
        prefs.onboarded,
        match prefs.motion {
            MotionPref::System => "system",
            MotionPref::On => "on",
            MotionPref::Off => "off",
        },
        match prefs.units {
            UnitPref::Decimal => "decimal",
            UnitPref::Binary => "binary",
        },
        prefs.picked.iter().copied().collect::<Vec<_>>().join(",")
    );
    if prefs.sidebar_collapsed {
        contents.push_str("sidebar=collapsed\n");
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    use std::io::Write;
    options.open(path(home))?.write_all(contents.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn either_old_security_page_enables_security() {
        let t = tempfile::tempdir().unwrap();
        save(t.path(), &Preferences::everything()).unwrap();
        for saved in [
            "security",
            "security_center",
            "antivirus",
            "security_center,antivirus",
        ] {
            fs::write(
                path(t.path()),
                format!("onboarded=true\nunits=binary\npicked=junk,{saved}\n"),
            )
            .unwrap();
            let p = load(t.path());
            assert!(p.onboarded && p.visible(Page::Security), "{saved}");
            assert!(p.visible(Page::BackupSync), "{saved}");
            assert_eq!(p.picked, ["junk", "security"].into(), "{saved}");
            assert_eq!(p.units, UnitPref::Binary, "{saved}");
        }
    }

    #[test]
    fn unknown_values_do_not_reset_the_other_choices() {
        let t = tempfile::tempdir().unwrap();
        save(t.path(), &Preferences::everything()).unwrap();
        fs::write(
            path(t.path()),
            "onboarded=true\nmotion=off\nunits=binary\npicked=docker,retired-tool,,\n",
        )
        .unwrap();
        let p = load(t.path());
        assert!(p.onboarded);
        assert_eq!(p.motion, MotionPref::Off);
        assert_eq!(p.units, UnitPref::Binary);
        assert_eq!(p.picked, ["docker"].into());
        assert!(!p.visible(Page::Security));
    }

    #[test]
    fn sidebar_choice_round_trips_and_old_files_still_load() {
        let t = tempfile::tempdir().unwrap();
        let mut p = Preferences::everything();
        p.sidebar_collapsed = true;
        save(t.path(), &p).unwrap();
        assert!(load(t.path()).sidebar_collapsed);
        p.sidebar_collapsed = false;
        save(t.path(), &p).unwrap();
        let written = fs::read_to_string(path(t.path())).unwrap();
        assert!(!written.contains("sidebar"), "the key is optional");
        // A file exactly as an earlier version wrote it.
        fs::write(
            path(t.path()),
            "onboarded=true\nmotion=off\nunits=binary\npicked=docker,junk\n",
        )
        .unwrap();
        let old = load(t.path());
        assert!(old.onboarded && !old.sidebar_collapsed);
        assert_eq!(old.picked, ["docker", "junk"].into());
        assert_eq!(old.motion, MotionPref::Off);
        assert_eq!(old.units, UnitPref::Binary);
    }

    #[test]
    fn hiding_every_tool_keeps_the_safety_pages() {
        let mut p = Preferences::everything();
        p.picked.clear();
        for page in [
            Page::Dashboard,
            Page::SmartScan,
            Page::Quarantine,
            Page::History,
            Page::Settings,
        ] {
            assert!(p.visible(page), "{page:?}");
        }
    }

    #[test]
    fn round_trip_and_garbage() {
        let t = tempfile::tempdir().unwrap();
        assert!(!load(t.path()).onboarded);
        let mut p = Preferences::everything();
        p.toggle("docker");
        p.units = UnitPref::Binary;
        save(t.path(), &p).unwrap();
        let q = load(t.path());
        assert!(q.onboarded && !q.visible(Page::Docker) && q.visible(Page::Settings));
        assert!(q.visible(Page::DeveloperCleaner));
        assert_eq!(q.units, UnitPref::Binary);
        fs::write(path(t.path()), "garbage\nunknown=x\n").unwrap();
        assert!(!load(t.path()).onboarded);
        fs::write(path(t.path()), "onboarded=true\npicked=garbage\n").unwrap();
        let invalid = load(t.path());
        assert!(!invalid.onboarded && invalid.visible(Page::Memory));
        fs::write(path(t.path()), "onboarded=true\npicked=\n").unwrap();
        let intentionally_empty = load(t.path());
        assert!(intentionally_empty.onboarded && !intentionally_empty.visible(Page::Memory));
    }
}
