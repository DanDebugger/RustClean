//! Backing up: describe first ([`plan`], read-only), then act ([`run`]).
//!
//! Layout: `<destination>/RustClean Backup/<set>/files/<label>/<path>` plus
//! `<set>/manifest.json`. Files are copied to a temporary name in the
//! destination folder, hashed while they are read, verified, then moved into
//! place without replacing anything. The one overwrite allowed is of a copy
//! RustClean itself wrote and recorded in its manifest, and only if that
//! copy is still exactly what the manifest says. A foreign file is a
//! conflict. Nothing is ever removed from a backup.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsStr;
use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustclean_core::Progress;
use rustclean_safety::{content_guard, platform};

use crate::drive::{DestinationIdentity, DriveId, destination_identity, ensure_drive_id};
use crate::fsutil::{discard_own_temp, is_link_like, open_no_follow, temp_path_for};
use crate::io::{
    ChainError, CopyError, Faults, Op, append_log, apply_mode, copy_hashed, ensure_dir_chain,
    hash_file, is_too_large, mode_of, mtime_nanos, mtime_secs, no_faults, now_secs,
};
use crate::manifest::{Entry, EntryKind, Manifest, ManifestError, RootInfo, load_manifest};
use crate::paths::{validate_manifest_path, validate_relative};
use crate::selection::{Exclusions, Selection, SourceError, fold, forms};
use crate::sensitive::SensitiveList;

/// Folder under the destination that holds every backup set.
pub const BACKUP_DIR: &str = "RustClean Backup";
/// The largest file FAT32 can hold, for callers that detect that file system.
pub const FAT32_MAX_FILE: u64 = 4 * 1024 * 1024 * 1024 - 1;
/// Free space that must remain after the backup.
pub const SPACE_MARGIN: u64 = 64 * 1024 * 1024;
const CHECKPOINT_EVERY: usize = 100;
const CHECKPOINT_BYTES: u64 = 64 * 1024 * 1024;
const CHECKPOINT_SECS: std::time::Duration = std::time::Duration::from_secs(30);

pub struct BackupRequest {
    /// The user's home folder (finds RustClean's data and log folders).
    pub home: PathBuf,
    /// The folder the user chose, usually an external drive.
    pub destination: PathBuf,
    /// One plain folder name; "latest copy only" means one set is reused.
    pub set_name: String,
    pub selection: Selection,
    /// Free bytes on the destination, if the caller knows (volume detection).
    pub available_space: Option<u64>,
    /// Largest file the destination can hold (4 GiB less 1 for FAT32).
    pub max_file_size: Option<u64>,
    /// Owner id of this computer and user. `None` (the default) means
    /// "read or create it from RustClean's data folder" (`owner_id`).
    pub owner: Option<String>,
    pub faults: Arc<dyn Faults>,
}

impl BackupRequest {
    pub fn new(home: &Path, destination: &Path, set_name: &str, selection: Selection) -> Self {
        Self {
            home: home.to_path_buf(),
            destination: destination.to_path_buf(),
            set_name: set_name.to_string(),
            selection,
            available_space: None,
            max_file_size: None,
            owner: None,
            faults: no_faults(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum PlanError {
    #[error("the set name is not a plain folder name")]
    SetName,
    #[error("the destination cannot be used: {0}")]
    Destination(String),
    #[error("{path}: {error}")]
    Source { path: PathBuf, error: SourceError },
    #[error("nothing is selected")]
    NothingSelected,
    #[error(
        "The existing backup's record (manifest) cannot be read, so nothing was changed. \
         Choose a new backup name. Details: {0}"
    )]
    ExistingManifest(ManifestError),
    #[error("the backup folder contains a link or something that is not a folder: {0}")]
    Layout(PathBuf),
    #[error(
        "This backup on the drive belongs to another computer or user. Nothing was changed. \
         Choose a different backup name."
    )]
    OtherOwner,
    #[error("RustClean could not read or create this computer's backup identity: {0}")]
    Owner(String),
    #[error("{} is inside the backup destination, so it cannot be backed up to it. Choose a different folder or destination.", .0.display())]
    SourceInsideDestination(PathBuf),
    #[error("not enough free space: {needed} bytes needed, {available} available")]
    NotEnoughSpace { needed: u64, available: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanAction {
    New,
    /// Differs from the copy in the backup (judged by size and time).
    Changed,
    Unchanged,
    /// Something else is at the target; it is left alone.
    Conflict(String),
    TooLarge,
}

#[derive(Debug, Clone)]
pub struct PlannedItem {
    pub source: PathBuf,
    /// `<label>/<path>`, the manifest path.
    pub rel: String,
    pub kind: EntryKind,
    pub size: u64,
    pub mtime: u64,
    pub mode: Option<u32>,
    pub symlink_target: Option<String>,
    pub action: PlanAction,
}

/// Something left out, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotBackedUp {
    pub path: PathBuf,
    pub reason: String,
}

pub struct BackupPlan {
    pub destination: PathBuf,
    /// Owner id recorded in the manifest.
    pub owner: String,
    /// The destination's identity when planned; opt-ins apply only to it.
    pub drive: DestinationIdentity,
    pub set_dir: PathBuf,
    pub roots: Vec<RootInfo>,
    pub items: Vec<PlannedItem>,
    pub not_backed_up: Vec<NotBackedUp>,
    /// Picked folders that could not be read, and why.
    pub unavailable_roots: Vec<NotBackedUp>,
    pub bytes_to_copy: u64,
    pub files: usize,
    pub(crate) request: BackupRequest,
}

impl BackupPlan {
    pub fn files_dir(&self) -> PathBuf {
        self.set_dir.join("files")
    }
}

fn label_for(root: &Path, used: &mut Vec<String>) -> String {
    let base = root
        .file_name()
        .and_then(OsStr::to_str)
        .filter(|n| validate_relative(n).is_ok())
        .unwrap_or("root")
        .to_string();
    let mut label = base.clone();
    let mut n = 2;
    while used.iter().any(|u| u.eq_ignore_ascii_case(&label)) {
        label = format!("{base}-{n}");
        n += 1;
    }
    used.push(label.clone());
    label
}

/// Whether `path` is `item` or inside a folder the user opted in.
fn opted_in(opt_ins: &BTreeSet<PathBuf>, path: &Path) -> bool {
    opt_ins.iter().any(|opt| path.starts_with(opt))
}

fn has_opt_in_below(opt_ins: &BTreeSet<PathBuf>, dir: &Path) -> bool {
    opt_ins.iter().any(|opt| opt.starts_with(dir) && opt != dir)
}

#[cfg(unix)]
fn same_file_system(root: &fs::Metadata, other: &fs::Metadata) -> bool {
    platform::file_identity(root).1 == platform::file_identity(other).1
}

/// Windows has no device number in `std`. Links and junctions are recorded
/// and never entered, which is what keeps a walk on one volume.
#[cfg(not(unix))]
fn same_file_system(_root: &fs::Metadata, _other: &fs::Metadata) -> bool {
    true
}

struct Walk {
    /// Items included for THIS destination (path and drive id match).
    opt_ins: BTreeSet<PathBuf>,
    /// Items included only for other drives: still left out here.
    other_opt_ins: BTreeSet<PathBuf>,
    sensitive: SensitiveList,
    excluded: Vec<PathBuf>,
    items: Vec<PlannedItem>,
    left_out: Vec<NotBackedUp>,
}

impl Walk {
    fn is_internal(&self, path: &Path) -> bool {
        let folded = fold(path);
        self.excluded.iter().any(|e| folded.starts_with(e))
    }

    fn leave_out(&mut self, path: &Path, reason: impl Into<String>) {
        self.left_out.push(NotBackedUp {
            path: path.to_path_buf(),
            reason: reason.into(),
        });
    }

    fn walk_root(&mut self, root: &Path, label: &str, root_meta: &fs::Metadata) {
        self.items.push(PlannedItem {
            source: root.to_path_buf(),
            rel: label.to_string(),
            kind: EntryKind::Dir,
            size: 0,
            mtime: mtime_secs(root_meta),
            mode: mode_of(root_meta),
            symlink_target: None,
            action: PlanAction::New,
        });
        let mut stack = vec![(root.to_path_buf(), label.to_string())];
        while let Some((dir, rel)) = stack.pop() {
            let mut children = match fs::read_dir(&dir) {
                Ok(read) => read
                    .filter_map(|e| match e {
                        Ok(e) => Some(e.file_name()),
                        Err(err) => {
                            self.leave_out(&dir, format!("could not read the folder: {err}"));
                            None
                        }
                    })
                    .collect::<Vec<_>>(),
                Err(e) => {
                    self.leave_out(&dir, format!("could not read the folder: {e}"));
                    continue;
                }
            };
            children.sort();
            let mut subdirs = Vec::new();
            for name in children {
                let path = dir.join(&name);
                if self.is_internal(&path) {
                    continue;
                }
                let Some(text) = name.to_str() else {
                    self.leave_out(&path, "the name is not valid text");
                    continue;
                };
                if let Err(e) = validate_relative(text) {
                    self.leave_out(&path, format!("the name cannot be stored safely: {e}"));
                    continue;
                }
                let child_rel = format!("{rel}/{text}");
                let meta = match fs::symlink_metadata(&path) {
                    Ok(m) => m,
                    Err(e) => {
                        self.leave_out(&path, format!("could not be read: {e}"));
                        continue;
                    }
                };
                if !same_file_system(root_meta, &meta) {
                    self.leave_out(&path, "it is on another file system");
                    continue;
                }
                // Rule 6: sensitive and data files stay out unless the user
                // opted in. Judged by `<label>/<path inside the folder>`.
                let sensitive = content_guard::content_protection_reason(Path::new(&child_rel))
                    .or_else(|| self.sensitive.reason(&path));
                if let Some(reason) = sensitive
                    && !opted_in(&self.opt_ins, &path)
                {
                    let descend = meta.is_dir()
                        && !is_link_like(&meta)
                        && has_opt_in_below(&self.opt_ins, &path);
                    if !descend {
                        let elsewhere = opted_in(&self.other_opt_ins, &path);
                        self.leave_out(
                            &path,
                            if elsewhere {
                                format!(
                                    "{reason}. You included it for a different backup drive; \
                                     include it again to back it up to this one"
                                )
                            } else {
                                reason
                            },
                        );
                        continue;
                    }
                    subdirs.push((path, child_rel));
                    continue;
                }
                let mut item = PlannedItem {
                    source: path.clone(),
                    rel: child_rel.clone(),
                    kind: EntryKind::File,
                    size: 0,
                    mtime: mtime_secs(&meta),
                    mode: mode_of(&meta),
                    symlink_target: None,
                    action: PlanAction::New,
                };
                if is_link_like(&meta) {
                    item.kind = EntryKind::Symlink;
                    item.mode = None;
                    item.symlink_target = Some(match fs::read_link(&path) {
                        Ok(t) => t.to_string_lossy().into_owned(),
                        Err(e) => {
                            self.leave_out(&path, format!("the link could not be read: {e}"));
                            continue;
                        }
                    });
                } else if meta.is_dir() {
                    item.kind = EntryKind::Dir;
                    subdirs.push((path, child_rel));
                } else if meta.is_file() {
                    item.size = meta.len();
                } else {
                    self.leave_out(&path, "it is not a regular file");
                    continue;
                }
                self.items.push(item);
            }
            // Depth first, in name order.
            stack.extend(subdirs.into_iter().rev());
        }
    }
}

fn check_layout_link(path: &Path) -> Result<bool, PlanError> {
    match fs::symlink_metadata(path) {
        Ok(m) if is_link_like(&m) || !m.is_dir() => Err(PlanError::Layout(path.to_path_buf())),
        Ok(_) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(PlanError::Destination(e.to_string())),
    }
}

/// Describes what a run would do. Writes nothing to the drive; on first use
/// it may create RustClean's own owner id in its app data folder.
pub fn plan(request: BackupRequest) -> Result<BackupPlan, PlanError> {
    if request.set_name.contains('/') || validate_relative(&request.set_name).is_err() {
        return Err(PlanError::SetName);
    }
    let destination = platform::canonicalize(&request.destination)
        .map_err(|e| PlanError::Destination(e.to_string()))?;
    if !destination.is_dir() {
        return Err(PlanError::Destination("it is not a folder".into()));
    }
    if request.selection.roots.is_empty() {
        return Err(PlanError::NothingSelected);
    }
    let exclusions = Exclusions::new(&request.home, Some(&destination));
    // The destination may not be, hold or lie in RustClean's own data, in
    // the form typed or as it really resolves.
    let mut dest_forms = forms(&destination);
    dest_forms.extend(forms(&request.destination));
    for own in [
        exclusions.app_data(),
        exclusions.quarantine(),
        exclusions.log_dir(),
    ] {
        let own_forms = forms(own);
        if dest_forms.iter().any(|d| {
            own_forms
                .iter()
                .any(|o| d.starts_with(o) || o.starts_with(d))
        }) {
            return Err(PlanError::Destination(
                "it is, contains or lies inside RustClean's own data folder. Choose a folder on the backup drive".into(),
            ));
        }
    }
    for root in &request.selection.roots {
        let root_forms = forms(root);
        if root_forms
            .iter()
            .any(|r| dest_forms.iter().any(|d| r.starts_with(d)))
        {
            return Err(PlanError::SourceInsideDestination(root.clone()));
        }
    }
    let owner = match &request.owner {
        Some(o) => o.clone(),
        None => crate::owner::owner_id(&platform::app_data_dir(&request.home))
            .map_err(|e| PlanError::Owner(e.to_string()))?,
    };
    for root in &request.selection.roots {
        crate::selection::validate_source(root, &exclusions).map_err(|error| {
            PlanError::Source {
                path: root.clone(),
                error,
            }
        })?;
    }
    request
        .selection
        .check_opt_ins()
        .map_err(|error| PlanError::Source {
            path: PathBuf::new(),
            error,
        })?;

    let backup_dir = destination.join(BACKUP_DIR);
    let set_dir = backup_dir.join(&request.set_name);
    let existing = if check_layout_link(&backup_dir)? && check_layout_link(&set_dir)? {
        match load_manifest(&set_dir.join("manifest.json")) {
            // A set with another owner, or none, is never written to.
            Ok(m) if m.owner.as_deref() != Some(owner.as_str()) => {
                return Err(PlanError::OtherOwner);
            }
            Ok(m) => Some(m),
            Err(ManifestError::Missing) => None,
            Err(e) => return Err(PlanError::ExistingManifest(e)),
        }
    } else {
        None
    };
    let files_dir = set_dir.join("files");
    check_layout_link(&files_dir)?;
    let recorded: HashMap<&str, &Entry> = existing
        .iter()
        .flat_map(|m| m.entries.iter())
        .map(|e| (e.path.as_str(), e))
        .collect();

    let mut excluded: Vec<PathBuf> = Vec::new();
    for path in [
        &destination,
        exclusions.app_data(),
        exclusions.quarantine(),
        exclusions.log_dir(),
    ] {
        excluded.extend(forms(path));
    }
    let drive =
        destination_identity(&destination).map_err(|e| PlanError::Destination(e.to_string()))?;
    let opt_ins = request.selection.opt_ins_for(&drive);
    let other_opt_ins = request.selection.opt_ins_for_other_drives(&drive);
    let mut walk = Walk {
        opt_ins,
        other_opt_ins,
        sensitive: SensitiveList::for_home(&request.home),
        excluded,
        items: Vec::new(),
        left_out: Vec::new(),
    };
    let mut roots = Vec::new();
    let mut unavailable = Vec::new();
    let mut labels = Vec::new();
    for root in &request.selection.roots {
        let canonical = match platform::canonicalize(root) {
            Ok(c) => c,
            Err(e) => {
                unavailable.push(NotBackedUp {
                    path: root.clone(),
                    reason: format!("the folder is not available: {e}"),
                });
                continue;
            }
        };
        let meta = match fs::symlink_metadata(&canonical) {
            Ok(m) if m.is_dir() => m,
            Ok(_) => {
                unavailable.push(NotBackedUp {
                    path: root.clone(),
                    reason: "it is not a folder".into(),
                });
                continue;
            }
            Err(e) => {
                unavailable.push(NotBackedUp {
                    path: root.clone(),
                    reason: format!("the folder is not available: {e}"),
                });
                continue;
            }
        };
        let label = label_for(&canonical, &mut labels);
        roots.push(RootInfo {
            label: label.clone(),
            original: root.to_string_lossy().into_owned(),
        });
        walk.walk_root(&canonical, &label, &meta);
    }

    let mut bytes_to_copy = 0u64;
    let mut files = 0usize;
    let mut items = walk.items;
    for item in &mut items {
        if item.kind != EntryKind::File {
            continue;
        }
        files += 1;
        item.action = if request.max_file_size.is_some_and(|max| item.size > max) {
            PlanAction::TooLarge
        } else {
            let target = files_dir.join(item.rel.replace('/', std::path::MAIN_SEPARATOR_STR));
            match (
                fs::symlink_metadata(&target),
                recorded.get(item.rel.as_str()),
            ) {
                (Err(_), _) => PlanAction::New,
                (Ok(m), Some(old))
                    if m.is_file()
                        && !is_link_like(&m)
                        && old.kind == EntryKind::File
                        && old.size == item.size
                        && old.mtime == item.mtime
                        && m.len() == old.size =>
                {
                    PlanAction::Unchanged
                }
                // Our own copy to replace, or (same size as the source) a file
                // that the run adopts if its bytes are identical.
                (Ok(m), Some(old))
                    if m.is_file()
                        && !is_link_like(&m)
                        && old.kind == EntryKind::File
                        && (m.len() == old.size || m.len() == item.size) =>
                {
                    PlanAction::Changed
                }
                (Ok(m), _) if m.is_file() && !is_link_like(&m) && m.len() == item.size => {
                    PlanAction::Changed
                }
                (Ok(_), _) => PlanAction::Conflict("something else is already there".into()),
            }
        };
        if matches!(item.action, PlanAction::New | PlanAction::Changed) {
            bytes_to_copy += item.size;
        }
    }
    if let Some(available) = request.available_space
        && bytes_to_copy.saturating_add(SPACE_MARGIN) > available
    {
        return Err(PlanError::NotEnoughSpace {
            needed: bytes_to_copy.saturating_add(SPACE_MARGIN),
            available,
        });
    }
    Ok(BackupPlan {
        destination,
        owner,
        drive,
        set_dir,
        roots,
        items,
        not_backed_up: walk.left_out,
        unavailable_roots: unavailable,
        bytes_to_copy,
        files,
        request,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopReason {
    Cancelled,
    /// The destination failed (full, unplugged, read-only, ...).
    Destination(String),
}

#[derive(Debug, Default)]
pub struct BackupReport {
    pub copied: Vec<String>,
    pub unchanged: usize,
    pub symlinks_recorded: usize,
    pub bytes_copied: u64,
    pub conflicts: Vec<(String, String)>,
    pub failed: Vec<(String, String)>,
    /// Files too big for the destination's file system.
    pub too_large: Vec<String>,
    pub not_backed_up: Vec<NotBackedUp>,
    pub stopped: Option<StopReason>,
    /// Every selected item is in the backup and the manifest says so.
    pub complete: bool,
    /// The manifest could not be written; the backup is not usable.
    pub manifest_error: Option<String>,
    pub log_error: Option<String>,
    /// The destination's identity after the run (the drive id exists now).
    /// Pass it to `Selection::bind_pending`, then save the selection.
    pub drive: Option<DestinationIdentity>,
}

fn write_manifest(set_dir: &Path, manifest: &Manifest, faults: &dyn Faults) -> Result<(), String> {
    let failed = |e: &dyn std::fmt::Display| format!("could not write the manifest: {e}");
    let target = set_dir.join("manifest.json");
    let bytes = serde_json::to_vec(manifest).map_err(|e| failed(&e))?;
    let temp = temp_path_for(&target);
    faults
        .check(Op::CreateTemp(&temp))
        .map_err(|e| failed(&e))?;
    let mut file = platform::create_private_new(&temp).map_err(|e| failed(&e))?;
    let written = faults
        .check(Op::Write {
            path: &temp,
            total: 0,
        })
        .and_then(|()| file.write_all(&bytes))
        .and_then(|()| file.sync_all());
    drop(file);
    // The manifest is RustClean's own file; replacing it is the allowed
    // overwrite. The manifest it replaces was loaded and checked first.
    written
        .and_then(|()| fs::rename(&temp, &target))
        .map_err(|e| {
            discard_own_temp(&temp);
            failed(&e)
        })
}

fn split_rel(rel: &str) -> Vec<&OsStr> {
    rel.split('/').map(OsStr::new).collect()
}

enum FileOutcome {
    Copied(Entry),
    Unchanged(Entry),
    Conflict(String),
    Failed(String),
    TooLarge,
    Stop(StopReason),
}

fn destination_reason(set_dir: &Path, e: &std::io::Error) -> StopReason {
    if !set_dir.exists() {
        return StopReason::Destination("the backup drive is no longer available".into());
    }
    StopReason::Destination(match e.kind() {
        ErrorKind::StorageFull => "the backup drive is full".into(),
        ErrorKind::ReadOnlyFilesystem | ErrorKind::PermissionDenied => {
            "the backup folder is not writable".into()
        }
        _ => format!("the backup drive failed: {e}"),
    })
}

/// A file is at the target that the manifest does not describe. If its
/// bytes equal the source it can only be our own copy (a stop before the
/// manifest was saved): adopt it. Anything else is a conflict and untouched.
fn adopt_or_conflict(
    item: &PlannedItem,
    target: &Path,
    target_len: u64,
    size: u64,
    progress: &Progress,
    entry: &dyn Fn(String) -> Entry,
) -> FileOutcome {
    let conflict =
        || FileOutcome::Conflict("a file RustClean did not write is already there".into());
    if target_len != size {
        return conflict();
    }
    match (
        hash_file(&item.source, progress),
        hash_file(target, progress),
    ) {
        (Ok((a, _)), Ok((b, _))) if a == b => FileOutcome::Unchanged(entry(a)),
        (Err(CopyError::Cancelled), _) | (_, Err(CopyError::Cancelled)) => {
            FileOutcome::Stop(StopReason::Cancelled)
        }
        _ => conflict(),
    }
}

/// Backs up one regular file. Never removes anything but its own temp file.
fn back_up_file(
    plan: &BackupPlan,
    item: &PlannedItem,
    old: Option<&Entry>,
    progress: &Progress,
) -> FileOutcome {
    let faults = plan.request.faults.as_ref();
    let files_dir = plan.files_dir();
    let names = split_rel(&item.rel);
    let (name, parents) = names.split_last().expect("a path has a name");
    let parent = match ensure_dir_chain(&files_dir, parents, faults) {
        Ok(p) => p,
        Err(ChainError::Conflict(p)) => {
            return FileOutcome::Conflict(format!("{} is in the way", p.display()));
        }
        Err(ChainError::Io(e)) => return FileOutcome::Stop(destination_reason(&plan.set_dir, &e)),
    };
    let target = parent.join(name);

    let mut source = match open_no_follow(&item.source) {
        Ok(f) => f,
        Err(e) => return FileOutcome::Failed(format!("could not be read: {e}")),
    };
    let before = match source.metadata() {
        Ok(m) if m.is_file() && !is_link_like(&m) => m,
        Ok(_) => return FileOutcome::Failed("it is no longer a regular file".into()),
        Err(e) => return FileOutcome::Failed(format!("could not be read: {e}")),
    };
    let (size, mtime) = (before.len(), mtime_secs(&before));
    let mtime_before = mtime_nanos(&before);
    if plan.request.max_file_size.is_some_and(|max| size > max) {
        return FileOutcome::TooLarge;
    }
    let entry = |hash: String| Entry {
        path: item.rel.clone(),
        size,
        mtime,
        blake3: Some(hash),
        kind: EntryKind::File,
        mode: mode_of(&before),
        symlink_target: None,
    };

    let existing = fs::symlink_metadata(&target);
    let old = old.filter(|o| o.kind == EntryKind::File);
    // Size and time of our own copy when it was checked, re-checked right
    // before it is replaced.
    let mut own_copy_state = None;
    let replace_own = match &existing {
        Err(e) if e.kind() == ErrorKind::NotFound => false,
        Err(e) => return FileOutcome::Failed(format!("the target could not be read: {e}")),
        Ok(m) if !m.is_file() || is_link_like(m) => {
            return FileOutcome::Conflict("a file RustClean did not write is already there".into());
        }
        Ok(m) => match old {
            Some(old) if m.len() == old.size => {
                let old_hash = old.blake3.clone().unwrap_or_default();
                // Same size and time: nothing to do.
                if old.size == size && old.mtime == mtime {
                    return FileOutcome::Unchanged(old.clone());
                }
                // Size then hash: same bytes with a new time is not a change.
                if old.size == size {
                    match hash_file(&item.source, progress) {
                        Ok((hash, _)) if hash == old_hash => {
                            return FileOutcome::Unchanged(entry(hash));
                        }
                        Ok(_) => {}
                        Err(CopyError::Cancelled) => {
                            return FileOutcome::Stop(StopReason::Cancelled);
                        }
                        Err(CopyError::Source(e) | CopyError::Dest(e)) => {
                            return FileOutcome::Failed(format!("could not be read: {e}"));
                        }
                    }
                }
                // Replace only a copy that is still exactly what we wrote.
                match hash_file(&target, progress) {
                    Ok((hash, n)) if hash == old_hash && n == old.size => {
                        own_copy_state = Some((m.len(), mtime_nanos(m)));
                        true
                    }
                    // Not what the manifest says. If it is the new version
                    // (a stop after our replace, before the manifest was
                    // saved) it is ours; otherwise leave it alone.
                    Ok(_) => {
                        return adopt_or_conflict(item, &target, m.len(), size, progress, &entry);
                    }
                    Err(CopyError::Cancelled) => return FileOutcome::Stop(StopReason::Cancelled),
                    Err(CopyError::Source(e) | CopyError::Dest(e)) => {
                        return FileOutcome::Failed(format!(
                            "the backup copy could not be read: {e}"
                        ));
                    }
                }
            }
            // Not in the manifest, or not as recorded (for example after a
            // stop before the manifest was saved). Identical bytes can only
            // be our own copy: adopt it. Anything else is never touched.
            _ => return adopt_or_conflict(item, &target, m.len(), size, progress, &entry),
        },
    };

    let temp = temp_path_for(&target);
    let (hash, copied) = match copy_hashed(&mut source, &temp, faults, progress) {
        Ok(r) => r,
        Err(CopyError::Cancelled) => return FileOutcome::Stop(StopReason::Cancelled),
        Err(CopyError::Source(e)) => return FileOutcome::Failed(format!("could not be read: {e}")),
        Err(CopyError::Dest(e)) if is_too_large(&e) => return FileOutcome::TooLarge,
        Err(CopyError::Dest(e)) => return FileOutcome::Stop(destination_reason(&plan.set_dir, &e)),
    };
    // Changed while being read? Then the copy may mix two versions.
    let after = source.metadata();
    let unchanged_source = copied == size
        && after
            .as_ref()
            .is_ok_and(|a| a.len() == size && mtime_nanos(a) == mtime_before);
    if !unchanged_source {
        discard_own_temp(&temp);
        return FileOutcome::Failed("it changed while it was being copied".into());
    }
    // Verify what reached the destination before it gets its final name.
    match hash_file(&temp, progress) {
        Ok((h, n)) if h == hash && n == copied => {}
        Ok(_) => {
            discard_own_temp(&temp);
            return FileOutcome::Failed("the copy did not match the original".into());
        }
        Err(e) => {
            discard_own_temp(&temp);
            return match e {
                CopyError::Cancelled => FileOutcome::Stop(StopReason::Cancelled),
                CopyError::Source(e) | CopyError::Dest(e) => {
                    FileOutcome::Failed(format!("the copy could not be verified: {e}"))
                }
            };
        }
    }
    apply_mode(&temp, mode_of(&before));
    if let Err(e) = faults.check(Op::Place(&temp)) {
        discard_own_temp(&temp);
        return FileOutcome::Stop(destination_reason(&plan.set_dir, &e));
    }
    let placed = if replace_own {
        // Still the copy we checked? Anything else is a conflict.
        let still = fs::symlink_metadata(&target)
            .ok()
            .filter(|m| m.is_file() && !is_link_like(m))
            .map(|m| (m.len(), mtime_nanos(&m)));
        if still != own_copy_state {
            discard_own_temp(&temp);
            return FileOutcome::Conflict(
                "the copy in the backup changed while it was being replaced".into(),
            );
        }
        fs::rename(&temp, &target)
    } else {
        platform::rename_no_replace(&temp, &target)
    };
    match placed {
        Ok(()) => FileOutcome::Copied(entry(hash)),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            discard_own_temp(&temp);
            FileOutcome::Conflict("a file appeared there during the backup".into())
        }
        Err(e) => {
            discard_own_temp(&temp);
            FileOutcome::Stop(destination_reason(&plan.set_dir, &e))
        }
    }
}

/// Runs a plan. Files are processed one at a time; the first destination
/// failure or a cancel stops the run, leaves the manifest marked incomplete
/// and leaves no partial file under a final name.
pub fn run(plan: &BackupPlan, progress: &Progress) -> BackupReport {
    let mut report = BackupReport {
        not_backed_up: plan.not_backed_up.clone(),
        ..BackupReport::default()
    };
    let faults = plan.request.faults.as_ref();
    let finish = |mut report: BackupReport| {
        report.log_error = log_run(plan, &report).err();
        report
    };

    let layout = [BACKUP_DIR, plan.request.set_name.as_str(), "files"];
    let names: Vec<&OsStr> = layout.iter().map(OsStr::new).collect();
    if let Err(e) = ensure_dir_chain(&plan.destination, &names, faults) {
        report.stopped = Some(match e {
            ChainError::Conflict(p) => {
                StopReason::Destination(format!("{} is a link or not a folder", p.display()))
            }
            ChainError::Io(e) => destination_reason(&plan.set_dir, &e),
        });
        return finish(report);
    }
    // The drive id: made by the first real run, and it must still be what
    // the plan saw, because the plan's opt-ins were honoured on that basis.
    match ensure_drive_id(&plan.destination) {
        Ok((now, created)) => {
            let same = match (&plan.drive.drive, &now) {
                (DriveId::Pending, DriveId::Known(_)) => created,
                (DriveId::Known(a), DriveId::Known(b)) => a == b,
                (DriveId::Unusable, _) => true,
                _ => false,
            };
            if !same {
                report.stopped = Some(StopReason::Destination(
                    "the backup drive's identity changed since the plan was made. Plan again"
                        .into(),
                ));
                return finish(report);
            }
            report.drive = Some(DestinationIdentity {
                path: plan.drive.path.clone(),
                drive: now,
            });
        }
        Err(e) => {
            report.stopped = Some(destination_reason(&plan.set_dir, &e));
            return finish(report);
        }
    }
    let mut manifest = match load_manifest(&plan.set_dir.join("manifest.json")) {
        Ok(m) if m.owner.as_deref() != Some(plan.owner.as_str()) => {
            report.stopped = Some(StopReason::Destination(PlanError::OtherOwner.to_string()));
            return finish(report);
        }
        Ok(m) => m,
        Err(ManifestError::Missing) => Manifest::new(now_secs()),
        Err(e) => {
            report.stopped = Some(StopReason::Destination(format!(
                "The existing backup's record (manifest) cannot be read, so nothing was changed. Choose a new backup name. Details: {e}"
            )));
            return finish(report);
        }
    };
    manifest.complete = false;
    manifest.owner = Some(plan.owner.clone());
    for root in &plan.roots {
        match manifest.roots.iter_mut().find(|r| r.label == root.label) {
            Some(existing) => *existing = root.clone(),
            None => manifest.roots.push(root.clone()),
        }
    }
    let mut entries: BTreeMap<String, Entry> = manifest
        .entries
        .drain(..)
        .map(|e| (e.path.clone(), e))
        .collect();
    let checkpoint = |manifest: &mut Manifest, entries: &BTreeMap<String, Entry>| {
        manifest.entries = entries.values().cloned().collect();
        write_manifest(&plan.set_dir, manifest, faults)
    };
    if let Err(e) = checkpoint(&mut manifest, &entries) {
        report.stopped = Some(StopReason::Destination(e));
        return finish(report);
    }

    let mut since_checkpoint = 0usize;
    let mut last_checkpoint = std::time::Instant::now();
    let mut bytes_at_checkpoint = 0u64;
    for item in &plan.items {
        if progress.is_cancelled() {
            report.stopped = Some(StopReason::Cancelled);
            break;
        }
        match item.kind {
            EntryKind::Dir => {
                let names = split_rel(&item.rel);
                match ensure_dir_chain(&plan.files_dir(), &names, faults) {
                    Ok(_) => {
                        entries.insert(
                            item.rel.clone(),
                            Entry {
                                path: item.rel.clone(),
                                size: 0,
                                mtime: item.mtime,
                                blake3: None,
                                kind: EntryKind::Dir,
                                mode: item.mode,
                                symlink_target: None,
                            },
                        );
                    }
                    Err(ChainError::Conflict(p)) => report
                        .conflicts
                        .push((item.rel.clone(), format!("{} is in the way", p.display()))),
                    Err(ChainError::Io(e)) => {
                        report.stopped = Some(destination_reason(&plan.set_dir, &e));
                        break;
                    }
                }
            }
            EntryKind::Symlink => {
                entries.insert(
                    item.rel.clone(),
                    Entry {
                        path: item.rel.clone(),
                        size: 0,
                        mtime: item.mtime,
                        blake3: None,
                        kind: EntryKind::Symlink,
                        mode: None,
                        symlink_target: item.symlink_target.clone(),
                    },
                );
                report.symlinks_recorded += 1;
            }
            EntryKind::File => {
                let old = entries.get(&item.rel).filter(|e| e.kind == EntryKind::File);
                match back_up_file(plan, item, old, progress) {
                    FileOutcome::Copied(entry) => {
                        report.bytes_copied += entry.size;
                        report.copied.push(item.rel.clone());
                        entries.insert(item.rel.clone(), entry);
                        progress.add(1, 0);
                    }
                    FileOutcome::Unchanged(entry) => {
                        report.unchanged += 1;
                        entries.insert(item.rel.clone(), entry);
                        progress.add(1, 0);
                    }
                    FileOutcome::Conflict(why) => report.conflicts.push((item.rel.clone(), why)),
                    FileOutcome::Failed(why) => report.failed.push((item.rel.clone(), why)),
                    FileOutcome::TooLarge => report.too_large.push(item.rel.clone()),
                    FileOutcome::Stop(reason) => {
                        report.stopped = Some(reason);
                        break;
                    }
                }
                since_checkpoint += 1;
                if since_checkpoint >= CHECKPOINT_EVERY
                    || report.bytes_copied - bytes_at_checkpoint >= CHECKPOINT_BYTES
                    || last_checkpoint.elapsed() >= CHECKPOINT_SECS
                {
                    since_checkpoint = 0;
                    bytes_at_checkpoint = report.bytes_copied;
                    last_checkpoint = std::time::Instant::now();
                    if let Err(e) = checkpoint(&mut manifest, &entries) {
                        report.stopped = Some(StopReason::Destination(e));
                        break;
                    }
                }
            }
        }
    }

    report.complete = report.stopped.is_none()
        && report.conflicts.is_empty()
        && report.failed.is_empty()
        && report.too_large.is_empty()
        && plan.unavailable_roots.is_empty();
    manifest.complete = report.complete;
    if let Err(e) = checkpoint(&mut manifest, &entries) {
        report.complete = false;
        report.manifest_error = Some(e);
    }
    finish(report)
}

fn log_run(plan: &BackupPlan, report: &BackupReport) -> Result<(), String> {
    let exclusions = Exclusions::new(&plan.request.home, None);
    append_log(
        exclusions.log_dir(),
        &serde_json::json!({
            "time": now_secs(),
            "event": "backup",
            "set": plan.request.set_name,
            "copied": report.copied.len(),
            "unchanged": report.unchanged,
            "conflicts": report.conflicts.len(),
            "failed": report.failed.len(),
            "too_large": report.too_large.len(),
            "not_backed_up": report.not_backed_up.len(),
            "bytes": report.bytes_copied,
            "complete": report.complete,
            "stopped": match &report.stopped {
                None => "no",
                Some(StopReason::Cancelled) => "cancelled",
                Some(StopReason::Destination(_)) => "destination",
            },
        }),
    )
}

#[derive(Debug, Default)]
pub struct VerifyReport {
    pub checked: usize,
    pub missing: Vec<String>,
    pub mismatched: Vec<String>,
    pub problems: Vec<(String, String)>,
}

impl VerifyReport {
    pub fn is_clean(&self) -> bool {
        self.missing.is_empty() && self.mismatched.is_empty() && self.problems.is_empty()
    }
}

/// Re-reads every file in a set and compares it to the manifest. Read-only.
pub fn verify_set(set_dir: &Path, progress: &Progress) -> Result<VerifyReport, ManifestError> {
    let manifest = load_manifest(&set_dir.join("manifest.json"))?;
    let files_dir = set_dir.join("files");
    let mut report = VerifyReport::default();
    for entry in manifest
        .entries
        .iter()
        .filter(|e| e.kind == EntryKind::File)
    {
        if progress.is_cancelled() {
            break;
        }
        let path = match validate_manifest_path(&entry.path, &files_dir) {
            Ok(p) => p,
            Err(e) => {
                report.problems.push((entry.path.clone(), e.to_string()));
                continue;
            }
        };
        report.checked += 1;
        match hash_file(&path, progress) {
            Ok((hash, size)) => {
                if Some(&hash) != entry.blake3.as_ref() || size != entry.size {
                    report.mismatched.push(entry.path.clone());
                }
            }
            Err(CopyError::Source(e)) if e.kind() == ErrorKind::NotFound => {
                report.missing.push(entry.path.clone());
            }
            Err(CopyError::Cancelled) => break,
            Err(CopyError::Source(e) | CopyError::Dest(e)) => {
                report.problems.push((entry.path.clone(), e.to_string()));
            }
        }
    }
    Ok(report)
}
