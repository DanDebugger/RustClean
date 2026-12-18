//! Backup-only list of files that look like keys, tokens or logins.
//!
//! It covers gaps until the shared guard (`safety::content_guard`) learns
//! these names; both apply and either one excludes a file. Excluding is the
//! safe direction: a file left out is listed with a reason and can still be
//! included by a per-item opt-in.
//!
//! Matching is per path component on the absolute path, case-insensitive,
//! so it does not matter which folder the user picked as a root.

use std::path::{Path, PathBuf};

use rustclean_safety::ProtectionRules;

use crate::paths::resolve_through_existing;
use crate::selection::{fold, forms};

/// Folders whose whole content is credentials or key material.
const SECRET_FOLDERS: &[&str] = &[".ssh", ".aws", ".azure", ".kube", ".gnupg"];
/// (parent, child) folder pairs, e.g. `.config/gh`.
const SECRET_FOLDER_PAIRS: &[(&str, &str)] = &[(".config", "gcloud"), (".config", "gh")];
/// File names that are credentials wherever they are.
const SECRET_NAMES: &[&str] = &[
    "id_ecdsa",
    "id_dsa",
    "id_ed25519_sk",
    "id_ecdsa_sk",
    ".netrc",
    "_netrc",
    ".npmrc",
    ".pypirc",
    ".env",
    // Browser profile files.
    "login data",
    "login data for account",
    "cookies",
    "web data",
    "local state",
];
/// Personal-content folders that the cleaner protects but a backup exists
/// to copy. Home-relative.
pub(crate) const BACKUP_FRIENDLY: &[&str] = &[
    "Documents",
    "Desktop",
    "Pictures",
    "Movies",
    "Videos",
    "Music",
    "OneDrive",
    "Library/Mail",
    "Library/Mobile Documents",
    ".thunderbird",
];

pub struct SensitiveList {
    /// Protected locations (folded) that still count for a backup.
    protected: Vec<PathBuf>,
}

impl SensitiveList {
    pub fn for_home(home: &Path) -> Self {
        // The walk uses canonical paths, so a home reached through a link
        // (such as /home -> /var/home) must be matched in both forms.
        let mut homes = vec![home.to_path_buf()];
        if let Ok(resolved) = resolve_through_existing(home)
            && resolved != home
        {
            homes.push(resolved);
        }
        let mut friendly: Vec<PathBuf> = Vec::new();
        let mut protected: Vec<PathBuf> = Vec::new();
        for h in &homes {
            for p in BACKUP_FRIENDLY {
                friendly.extend(forms(&h.join(p)));
            }
            for p in ProtectionRules::for_home(h).protected_locations() {
                protected.extend(forms(p));
            }
        }
        protected.retain(|p| !friendly.contains(p));
        protected.sort();
        protected.dedup();
        Self { protected }
    }

    /// Why this absolute path must be left out of a backup, if it must.
    pub fn reason(&self, path: &Path) -> Option<String> {
        let folded = fold(path);
        if let Some(location) = self.protected.iter().find(|p| folded.starts_with(p)) {
            return Some(format!(
                "inside a protected location ({}); keys and credentials live in such places",
                location.display()
            ));
        }
        let parts: Vec<String> = folded
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect();
        let name = parts.last()?.as_str();
        if let Some(folder) = parts.iter().find(|p| SECRET_FOLDERS.contains(&p.as_str())) {
            return Some(format!(
                "inside a {folder} folder, which holds keys or credentials"
            ));
        }
        if parts.windows(2).any(|w| {
            SECRET_FOLDER_PAIRS
                .iter()
                .any(|(a, b)| w[0] == *a && w[1] == *b)
        }) {
            return Some("inside a tool configuration folder that holds credentials".into());
        }
        let parent = parts.len().checked_sub(2).map(|i| parts[i].as_str());
        let secret_name = SECRET_NAMES.contains(&name)
            || name.starts_with(".env.")
            || name.ends_with(".tfstate")
            || name.ends_with(".tfstate.backup")
            || (name == "hosts.yml" && parent == Some("gh"))
            || (name == "config.json" && parent == Some(".docker"));
        if secret_name {
            return Some("may contain keys, tokens or logins".into());
        }
        // Everything under a Chromium profile's Network folder (cookies).
        let in_profile_network = parts.iter().enumerate().any(|(i, p)| {
            p == "network"
                && i + 1 < parts.len()
                && parts[..i]
                    .iter()
                    .any(|a| a == "default" || a.starts_with("profile "))
        });
        in_profile_network.then(|| "browser network data holds cookies and logins".into())
    }
}
