//! The manifest: one `manifest.json` per backup set, listing every entry
//! with its size, time and BLAKE3 hash. It is untrusted when read back.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::fsutil::{ReadError, read_capped};
use crate::paths::{PathError, check_collisions, validate_relative};

pub const SCHEMA_VERSION: u32 = 1;
const MAX_TIME: u64 = 100_000_000_000;
const MAX_TEXT: usize = 32 * 1024;
const MAX_ROOTS: usize = 1000;

/// Caps applied when a manifest is read.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_bytes: u64,
    pub max_entries: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_bytes: 512 * 1024 * 1024,
            max_entries: 2_000_000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EntryKind {
    File,
    Dir,
    Symlink,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// `<root label>/<relative path>`, `/`-separated.
    pub path: String,
    pub size: u64,
    /// Seconds since the Unix epoch.
    pub mtime: u64,
    /// BLAKE3 hex; files only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blake3: Option<String>,
    pub kind: EntryKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
    /// What a symlink pointed to. Text only: never recreated or followed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symlink_target: Option<String>,
}

/// A backed-up folder. `original` is informational only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootInfo {
    pub label: String,
    pub original: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub schema: u32,
    pub created: u64,
    pub app_version: String,
    /// Every selected item was backed up.
    pub complete: bool,
    /// Who wrote this set (see `owner::owner_id`). Present in every set this
    /// version writes. A set without one is never written to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// Always `None` in schema 1: reserved for a later version.
    #[serde(default)]
    pub encryption: Option<String>,
    pub roots: Vec<RootInfo>,
    pub entries: Vec<Entry>,
}

impl Manifest {
    pub fn new(created: u64) -> Self {
        Self {
            schema: SCHEMA_VERSION,
            created,
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            complete: false,
            owner: None,
            encryption: None,
            roots: Vec::new(),
            entries: Vec::new(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ManifestError {
    #[error("the manifest is missing")]
    Missing,
    #[error("the manifest is a link or not a regular file")]
    NotAFile,
    #[error("the manifest is larger than RustClean will read")]
    TooLarge,
    #[error("the manifest lists more than {0} entries")]
    TooManyEntries(usize),
    #[error("the manifest could not be read: {0}")]
    Io(String),
    #[error("the manifest is damaged or not in the expected format")]
    Parse,
    #[error("the manifest was written by a newer RustClean (format {0})")]
    Newer(u64),
    #[error("the manifest uses a feature this RustClean does not support: {0}")]
    Unsupported(String),
    #[error("entry {index} is not valid: {reason}")]
    BadEntry { index: usize, reason: String },
    #[error("entry \"{path}\" has an unsafe path: {source}")]
    Path { path: String, source: PathError },
    #[error("the manifest has conflicting paths: {0}")]
    Collision(PathError),
}

pub fn load_manifest(path: &Path) -> Result<Manifest, ManifestError> {
    load_manifest_with(path, &Limits::default())
}

/// Reads with a size cap, never through a link, then parses and checks.
pub fn load_manifest_with(path: &Path, limits: &Limits) -> Result<Manifest, ManifestError> {
    let bytes = read_capped(path, limits.max_bytes).map_err(|e| match e {
        ReadError::Missing => ManifestError::Missing,
        ReadError::NotAFile => ManifestError::NotAFile,
        ReadError::TooLarge => ManifestError::TooLarge,
        ReadError::Io(e) => ManifestError::Io(e.kind().to_string()),
    })?;
    parse_manifest(&bytes, limits)
}

pub fn parse_manifest(bytes: &[u8], limits: &Limits) -> Result<Manifest, ManifestError> {
    if bytes.len() as u64 > limits.max_bytes {
        return Err(ManifestError::TooLarge);
    }
    #[derive(Deserialize)]
    struct Versioned {
        schema: u64,
    }
    let version = serde_json::from_slice::<Versioned>(bytes)
        .map_err(|_| ManifestError::Parse)?
        .schema;
    if version > u64::from(SCHEMA_VERSION) {
        return Err(ManifestError::Newer(version));
    }
    if version != u64::from(SCHEMA_VERSION) {
        return Err(ManifestError::Parse);
    }
    let manifest: Manifest = serde_json::from_slice(bytes).map_err(|_| ManifestError::Parse)?;
    validate(&manifest, limits)?;
    Ok(manifest)
}

fn is_hash(text: &str) -> bool {
    blake3::Hash::from_hex(text).is_ok()
}

fn validate(manifest: &Manifest, limits: &Limits) -> Result<(), ManifestError> {
    if manifest.encryption.is_some() {
        return Err(ManifestError::Unsupported("encryption".into()));
    }
    if manifest.owner.as_ref().is_some_and(|o| {
        o.is_empty() || o.len() > 64 || !o.bytes().all(|b| b.is_ascii_alphanumeric())
    }) {
        return Err(ManifestError::Parse);
    }
    if manifest.created > MAX_TIME
        || manifest.app_version.len() > 64
        || manifest.roots.len() > MAX_ROOTS
        || manifest
            .roots
            .iter()
            .any(|r| r.label.len() > 255 || r.original.len() > MAX_TEXT)
    {
        return Err(ManifestError::Parse);
    }
    if manifest.entries.len() > limits.max_entries {
        return Err(ManifestError::TooManyEntries(limits.max_entries));
    }
    for (index, entry) in manifest.entries.iter().enumerate() {
        let bad = |reason: &str| ManifestError::BadEntry {
            index,
            reason: reason.into(),
        };
        validate_relative(&entry.path).map_err(|source| ManifestError::Path {
            path: entry.path.chars().take(200).collect(),
            source,
        })?;
        if entry.mtime > MAX_TIME {
            return Err(bad("time out of range"));
        }
        match entry.kind {
            EntryKind::File => {
                if !entry.blake3.as_deref().is_some_and(is_hash) {
                    return Err(bad("a file needs a BLAKE3 hash"));
                }
                if entry.symlink_target.is_some() {
                    return Err(bad("a file has a link target"));
                }
            }
            EntryKind::Dir => {
                if entry.blake3.is_some() || entry.symlink_target.is_some() {
                    return Err(bad("a folder has file fields"));
                }
            }
            EntryKind::Symlink => {
                let ok = entry
                    .symlink_target
                    .as_deref()
                    .is_some_and(|t| t.len() <= MAX_TEXT && !t.contains('\0'));
                if !ok || entry.blake3.is_some() {
                    return Err(bad("a link needs target text and no hash"));
                }
            }
        }
    }
    check_collisions(&manifest.entries).map_err(ManifestError::Collision)
}
