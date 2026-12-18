//! What the user chose to back up: picked folders and per-item opt-ins for
//! sensitive files. Stored in `<data dir>/backup/selection.json`.
//!
//! The file is untrusted: any program running as this user can edit it. It
//! is read with a size cap and never through a link. A file that cannot be
//! understood is left where it is until the caller sets it aside (renamed
//! under a new name, never deleted or overwritten).

use std::collections::BTreeSet;
use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Component, Path, PathBuf};

use rustclean_safety::platform;
use serde::{Deserialize, Serialize};

use crate::drive::{DestinationIdentity, DriveId, valid_id};
use crate::fsutil::{ReadError, discard_own_temp, is_link_like, read_capped, temp_path_for};
use crate::paths::resolve_through_existing;

pub const SCHEMA_VERSION: u32 = 2;
const MAX_BYTES: u64 = 16 * 1024 * 1024;
const MAX_PATH_TEXT: usize = 32 * 1024;
const MAX_ROOTS: usize = 1000;
const MAX_OPT_INS: usize = 50_000;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Selection {
    pub roots: Vec<PathBuf>,
    /// Sensitive, key, database or VM-disk items the user chose to include
    /// anyway, kept per backup destination (see `drive`): an opt-in applies
    /// only to the drive it was confirmed for.
    pub opt_ins: Vec<DriveOptIns>,
}

/// The opt-ins confirmed for one destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriveOptIns {
    /// Canonical destination path.
    pub destination: PathBuf,
    /// The drive id, or `None` while the destination has no id yet.
    pub drive_id: Option<String>,
    /// A file, or a folder with everything in it.
    pub items: BTreeSet<PathBuf>,
}

impl DriveOptIns {
    fn matches(&self, identity: &DestinationIdentity) -> bool {
        self.destination == identity.path
            && match &identity.drive {
                DriveId::Pending => self.drive_id.is_none(),
                DriveId::Known(id) => self.drive_id.as_deref() == Some(id.as_str()),
                DriveId::Unusable => false,
            }
    }
}

/// Places a source must not contain.
#[derive(Debug, Clone)]
pub struct Exclusions {
    destination: Option<PathBuf>,
    app_data: PathBuf,
    quarantine: PathBuf,
    log_dir: PathBuf,
}

impl Exclusions {
    /// `destination` is the folder the user is backing up to, once known.
    pub fn new(home: &Path, destination: Option<&Path>) -> Self {
        let app_data = platform::app_data_dir(home);
        Self {
            destination: destination.map(Path::to_path_buf),
            quarantine: rustclean_safety::quarantine::quarantine_root(&app_data),
            log_dir: platform::app_log_dir(home),
            app_data,
        }
    }

    pub fn destination(&self) -> Option<&Path> {
        self.destination.as_deref()
    }

    pub fn app_data(&self) -> &Path {
        &self.app_data
    }

    pub fn quarantine(&self) -> &Path {
        &self.quarantine
    }

    pub fn log_dir(&self) -> &Path {
        &self.log_dir
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SourceError {
    #[error("the folder path is not absolute")]
    Relative,
    #[error("the folder path is not a plain path")]
    NotPlain,
    #[error("the folder contains the backup destination")]
    ContainsDestination,
    #[error("the folder contains RustClean's own data")]
    ContainsAppData,
    #[error("the folder contains the quarantine")]
    ContainsQuarantine,
    #[error("the folder is inside RustClean's own data")]
    InsideAppData,
    #[error("the item is not inside a picked folder")]
    NotUnderRoot,
    #[error("this backup drive's identity cannot be used, so nothing can be included for it")]
    DriveUnusable,
}

/// A path folded for comparison. Over-matching only makes us refuse more.
pub(crate) fn fold(path: &Path) -> PathBuf {
    PathBuf::from(path.to_string_lossy().to_lowercase())
}

/// Both the path as written and where it really leads.
pub(crate) fn forms(path: &Path) -> Vec<PathBuf> {
    let mut forms = vec![fold(path)];
    if let Ok(resolved) = resolve_through_existing(path) {
        forms.push(fold(&resolved));
    }
    forms
}

fn is_plain_absolute(path: &Path) -> Result<(), SourceError> {
    if !path.is_absolute() {
        return Err(SourceError::Relative);
    }
    let text = path.to_str().ok_or(SourceError::NotPlain)?;
    if text.len() > MAX_PATH_TEXT
        || text.contains('\0')
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(SourceError::NotPlain);
    }
    Ok(())
}

/// Accepts a folder to back up. It must be absolute and plain, and must not
/// contain the destination, RustClean's data folder or the quarantine, nor
/// lie inside RustClean's data.
pub fn validate_source(source: &Path, excluded: &Exclusions) -> Result<(), SourceError> {
    is_plain_absolute(source)?;
    let source_forms = forms(source);
    let contains = |other: &Path| {
        let other_forms = forms(other);
        source_forms
            .iter()
            .any(|s| other_forms.iter().any(|o| o.starts_with(s)))
    };
    let inside = |other: &Path| {
        let other_forms = forms(other);
        source_forms
            .iter()
            .any(|s| other_forms.iter().any(|o| s.starts_with(o)))
    };
    if let Some(destination) = excluded.destination()
        && contains(destination)
    {
        return Err(SourceError::ContainsDestination);
    }
    if contains(excluded.app_data()) || contains(excluded.log_dir()) {
        return Err(SourceError::ContainsAppData);
    }
    if contains(excluded.quarantine()) {
        return Err(SourceError::ContainsQuarantine);
    }
    if inside(excluded.app_data()) || inside(excluded.log_dir()) {
        return Err(SourceError::InsideAppData);
    }
    Ok(())
}

/// `item` is inside `root`, as typed or as the root really resolves (the
/// plan lists paths in their resolved form).
fn under_root(item: &Path, root: &Path) -> bool {
    item.starts_with(root) || resolve_through_existing(root).is_ok_and(|r| item.starts_with(r))
}

impl Selection {
    /// Checks the whole selection against the exclusions.
    pub fn validate(&self, excluded: &Exclusions) -> Result<(), SourceError> {
        for root in &self.roots {
            validate_source(root, excluded)?;
        }
        self.check_shape()
    }

    /// The checks that need no exclusions; also what loading enforces.
    pub(crate) fn check_opt_ins(&self) -> Result<(), SourceError> {
        self.check_shape()
    }

    fn check_shape(&self) -> Result<(), SourceError> {
        for root in &self.roots {
            is_plain_absolute(root)?;
        }
        for entry in &self.opt_ins {
            is_plain_absolute(&entry.destination)?;
            if entry.drive_id.as_deref().is_some_and(|id| !valid_id(id)) {
                return Err(SourceError::NotPlain);
            }
            for item in &entry.items {
                is_plain_absolute(item)?;
                if !self.roots.iter().any(|r| under_root(item, r)) {
                    return Err(SourceError::NotUnderRoot);
                }
            }
        }
        Ok(())
    }

    /// Returns false if the folder was already picked.
    pub fn add_root(&mut self, root: &Path, excluded: &Exclusions) -> Result<bool, SourceError> {
        validate_source(root, excluded)?;
        if self.roots.iter().any(|r| r == root) {
            return Ok(false);
        }
        self.roots.push(root.to_path_buf());
        Ok(true)
    }

    /// Also forgets the opt-ins inside it, for every drive.
    pub fn remove_root(&mut self, root: &Path) {
        self.roots.retain(|r| r != root);
        let roots = self.roots.clone();
        for entry in &mut self.opt_ins {
            entry
                .items
                .retain(|item| roots.iter().any(|r| under_root(item, r)));
        }
        self.opt_ins.retain(|e| !e.items.is_empty());
    }

    /// The items included for this destination. Empty unless both the path
    /// and the drive id match (and always empty for an unusable id).
    pub fn opt_ins_for(&self, identity: &DestinationIdentity) -> BTreeSet<PathBuf> {
        self.opt_ins
            .iter()
            .filter(|e| e.matches(identity))
            .flat_map(|e| e.items.iter().cloned())
            .collect()
    }

    /// Items included for some OTHER destination only (the plan reports
    /// them as needing a new confirmation).
    pub fn opt_ins_for_other_drives(&self, identity: &DestinationIdentity) -> BTreeSet<PathBuf> {
        self.opt_ins
            .iter()
            .filter(|e| !e.matches(identity))
            .flat_map(|e| e.items.iter().cloned())
            .collect()
    }

    /// Includes or stops including one item for this destination.
    pub fn set_opt_in(
        &mut self,
        identity: &DestinationIdentity,
        item: &Path,
        include: bool,
    ) -> Result<(), SourceError> {
        if identity.drive == DriveId::Unusable {
            return if include {
                Err(SourceError::DriveUnusable)
            } else {
                Ok(())
            };
        }
        if !include {
            for entry in self.opt_ins.iter_mut().filter(|e| e.matches(identity)) {
                entry.items.remove(item);
            }
            self.opt_ins.retain(|e| !e.items.is_empty());
            return Ok(());
        }
        is_plain_absolute(item)?;
        if !self.roots.iter().any(|r| under_root(item, r)) {
            return Err(SourceError::NotUnderRoot);
        }
        let drive_id = match &identity.drive {
            DriveId::Known(id) => Some(id.clone()),
            _ => None,
        };
        match self.opt_ins.iter_mut().find(|e| e.matches(identity)) {
            Some(entry) => {
                entry.items.insert(item.to_path_buf());
            }
            None => self.opt_ins.push(DriveOptIns {
                destination: identity.path.clone(),
                drive_id,
                items: BTreeSet::from([item.to_path_buf()]),
            }),
        }
        Ok(())
    }

    /// After a first backup created the drive id: pending opt-ins for that
    /// path now belong to that drive. Call with `BackupReport::drive`.
    pub fn bind_pending(&mut self, identity: &DestinationIdentity) {
        let DriveId::Known(id) = &identity.drive else {
            return;
        };
        let mut moved = BTreeSet::new();
        self.opt_ins.retain_mut(|e| {
            if e.destination == identity.path && e.drive_id.is_none() {
                moved.append(&mut e.items);
                false
            } else {
                true
            }
        });
        if moved.is_empty() {
            return;
        }
        match self
            .opt_ins
            .iter_mut()
            .find(|e| e.destination == identity.path && e.drive_id.as_deref() == Some(id.as_str()))
        {
            Some(entry) => entry.items.append(&mut moved),
            None => self.opt_ins.push(DriveOptIns {
                destination: identity.path.clone(),
                drive_id: Some(id.clone()),
                items: moved,
            }),
        }
    }
}

/// Why the selection file is not being used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Damage {
    Corrupt,
    /// Written by a newer RustClean.
    Newer(u64),
    TooLarge,
    /// A link, a folder or a special file; it is not followed or read.
    NotAFile,
    Unreadable(String),
}

impl Damage {
    pub fn describe(&self) -> String {
        match self {
            Self::Corrupt => "it is damaged or not in the expected format".into(),
            Self::Newer(v) => format!("it was written by a newer RustClean (format {v})"),
            Self::TooLarge => "it is larger than RustClean will read".into(),
            Self::NotAFile => "it is a link or not a regular file".into(),
            Self::Unreadable(e) => format!("it could not be read ({e})"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Loaded<T> {
    Missing,
    Ready(T),
    Damaged(Damage),
}

impl<T> Loaded<T> {
    pub fn ready(&self) -> Option<&T> {
        match self {
            Self::Ready(v) => Some(v),
            _ => None,
        }
    }

    pub fn damage(&self) -> Option<&Damage> {
        match self {
            Self::Damaged(d) => Some(d),
            _ => None,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Document {
    version: u32,
    roots: Vec<String>,
    opt_ins: Vec<OptInRow>,
}

#[derive(Serialize, Deserialize)]
struct OptInRow {
    destination: String,
    drive_id: Option<String>,
    items: Vec<String>,
}

/// Format 1: opt-ins were not tied to a drive. They are dropped on load
/// (fail closed) and the next save writes format 2.
#[derive(Deserialize)]
struct DocumentV1 {
    roots: Vec<String>,
    #[allow(dead_code)]
    sensitive_opt_ins: Vec<String>,
}

fn parse(bytes: &[u8]) -> Result<Selection, Damage> {
    #[derive(Deserialize)]
    struct Versioned {
        version: u64,
    }
    let version = serde_json::from_slice::<Versioned>(bytes)
        .map_err(|_| Damage::Corrupt)?
        .version;
    if version > u64::from(SCHEMA_VERSION) {
        return Err(Damage::Newer(version));
    }
    let selection = match version {
        1 => {
            let doc: DocumentV1 = serde_json::from_slice(bytes).map_err(|_| Damage::Corrupt)?;
            if doc.roots.len() > MAX_ROOTS || doc.sensitive_opt_ins.len() > MAX_OPT_INS {
                return Err(Damage::Corrupt);
            }
            Selection {
                roots: doc.roots.into_iter().map(PathBuf::from).collect(),
                opt_ins: Vec::new(),
            }
        }
        2 => {
            let doc: Document = serde_json::from_slice(bytes).map_err(|_| Damage::Corrupt)?;
            let total: usize = doc.opt_ins.iter().map(|e| e.items.len()).sum();
            if doc.roots.len() > MAX_ROOTS || doc.opt_ins.len() > MAX_ROOTS || total > MAX_OPT_INS {
                return Err(Damage::Corrupt);
            }
            Selection {
                roots: doc.roots.into_iter().map(PathBuf::from).collect(),
                opt_ins: doc
                    .opt_ins
                    .into_iter()
                    .map(|row| DriveOptIns {
                        destination: PathBuf::from(row.destination),
                        drive_id: row.drive_id,
                        items: row.items.into_iter().map(PathBuf::from).collect(),
                    })
                    .collect(),
            }
        }
        _ => return Err(Damage::Corrupt),
    };
    selection.check_shape().map_err(|_| Damage::Corrupt)?;
    Ok(selection)
}

/// The selection file of one data directory.
#[derive(Debug, Clone)]
pub struct SelectionStore {
    dir: PathBuf,
}

fn io_damage(e: &std::io::Error) -> Damage {
    Damage::Unreadable(e.kind().to_string())
}

impl SelectionStore {
    /// `data_dir` is `safety::app_data_dir(home)` outside tests. Nothing is
    /// created until something is written.
    pub fn new(data_dir: &Path) -> Self {
        Self {
            dir: data_dir.join("backup"),
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn path(&self) -> PathBuf {
        self.dir.join("selection.json")
    }

    /// `Ok(false)` if the folder does not exist yet.
    fn check_dir(&self) -> Result<bool, Damage> {
        match fs::symlink_metadata(&self.dir) {
            Ok(m) if is_link_like(&m) || !m.is_dir() => Err(Damage::NotAFile),
            Ok(_) => Ok(true),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
            Err(e) => Err(io_damage(&e)),
        }
    }

    pub fn load(&self) -> Loaded<Selection> {
        match self.check_dir() {
            Ok(false) => return Loaded::Missing,
            Err(d) => return Loaded::Damaged(d),
            Ok(true) => {}
        }
        match read_capped(&self.path(), MAX_BYTES) {
            Err(ReadError::Missing) => Loaded::Missing,
            Err(ReadError::NotAFile) => Loaded::Damaged(Damage::NotAFile),
            Err(ReadError::TooLarge) => Loaded::Damaged(Damage::TooLarge),
            Err(ReadError::Io(e)) => Loaded::Damaged(io_damage(&e)),
            Ok(bytes) => match parse(&bytes) {
                Ok(s) => Loaded::Ready(s),
                Err(d) => Loaded::Damaged(d),
            },
        }
    }

    /// Validates, then replaces the file by renaming a finished temporary
    /// file over it. Refuses to replace a file that could not be understood.
    pub fn save(&self, selection: &Selection, excluded: &Exclusions) -> Result<(), String> {
        selection.validate(excluded).map_err(|e| e.to_string())?;
        if let Some(damage) = self.load().damage() {
            return Err(format!(
                "The backup selection was not changed because {}.",
                damage.describe()
            ));
        }
        let text = |p: &Path| p.to_str().map(str::to_string);
        let doc = Document {
            version: SCHEMA_VERSION,
            roots: selection
                .roots
                .iter()
                .map(|p| text(p))
                .collect::<Option<_>>()
                .ok_or("a folder path is not valid text")?,
            opt_ins: selection
                .opt_ins
                .iter()
                .map(|e| {
                    Some(OptInRow {
                        destination: text(&e.destination)?,
                        drive_id: e.drive_id.clone(),
                        items: e.items.iter().map(|p| text(p)).collect::<Option<_>>()?,
                    })
                })
                .collect::<Option<_>>()
                .ok_or("an item path is not valid text")?,
        };
        let bytes = serde_json::to_vec(&doc).map_err(|e| e.to_string())?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err("The backup selection would be too large.".into());
        }
        let failed =
            |e: &dyn std::fmt::Display| format!("Could not save the backup selection: {e}");
        platform::create_private_dir(&self.dir).map_err(|e| failed(&e))?;
        self.check_dir().map_err(|d| failed(&d.describe()))?;
        let temporary = temp_path_for(&self.path());
        let mut handle = platform::create_private_new(&temporary).map_err(|e| failed(&e))?;
        let written = handle.write_all(&bytes).and_then(|()| handle.sync_all());
        drop(handle);
        // `rename` replaces our own previous selection file on every platform.
        written
            .and_then(|()| fs::rename(&temporary, self.path()))
            .map_err(|e| {
                discard_own_temp(&temporary);
                failed(&e)
            })
    }

    /// Renames a damaged file to `selection.json.corrupt-<time>` (or a
    /// numbered variant) so a new one can be started. The old bytes are kept.
    /// Returns where they went. Only call after the user asked for it.
    pub fn set_aside(&self, now: u64) -> Result<PathBuf, String> {
        if self.check_dir().is_err() {
            return Err("The backup folder is a link or not a folder; nothing was changed.".into());
        }
        let base = format!("selection.json.corrupt-{now}");
        for n in 0..1000 {
            let name = if n == 0 {
                base.clone()
            } else {
                format!("{base}-{n}")
            };
            let to = self.dir.join(name);
            // Never replaces: a taken name is skipped. Moves a link itself,
            // never what it points to.
            match platform::rename_no_replace(&self.path(), &to) {
                Ok(()) => return Ok(to),
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
                Err(e) => return Err(format!("Could not set the damaged file aside: {e}")),
            }
        }
        Err("Too many saved copies already exist.".into())
    }
}
