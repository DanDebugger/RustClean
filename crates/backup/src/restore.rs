//! Restoring a backup set into a folder the user chose (normally a new one).
//!
//! The manifest is untrusted. Every path goes through the path validator,
//! the resolved target is checked against `ProtectionRules`, and every file
//! is written to a temporary name, verified against its recorded BLAKE3 and
//! size, then placed with `rename_no_replace`. Nothing existing is ever
//! replaced. Symlink entries are listed, never created.

use std::ffi::OsStr;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustclean_core::Progress;
use rustclean_safety::{ProtectionRules, content_guard, platform};

use crate::backup::BACKUP_DIR;
use crate::fsutil::{discard_own_temp, is_link_like, open_no_follow, temp_path_for};
use crate::io::{
    ChainError, CopyError, Faults, Op, append_log, apply_mode, copy_hashed, ensure_dir_chain,
    hash_file, is_too_large, no_faults, now_secs,
};
use crate::manifest::{Entry, EntryKind, Manifest, load_manifest};
use crate::paths::{
    ConflictPolicy, keep_both_name, resolve_through_existing, validate_manifest_path,
    validate_relative,
};
use crate::selection::{Exclusions, fold, forms};

const MAX_SETS: usize = 200;
const MAX_KEEP_BOTH: u32 = 100;

#[derive(Debug)]
pub enum SetState {
    Ready(Box<Manifest>),
    /// The manifest could not be used; the reason is plain text.
    Unreadable(String),
}

#[derive(Debug)]
pub struct BackupSet {
    pub name: String,
    pub dir: PathBuf,
    pub state: SetState,
}

/// Lists the backup sets on a destination. Read-only; links are skipped.
pub fn inspect(destination: &Path) -> Vec<BackupSet> {
    let root = destination.join(BACKUP_DIR);
    match fs::symlink_metadata(&root) {
        Ok(m) if m.is_dir() && !is_link_like(&m) => {}
        _ => return Vec::new(),
    }
    let Ok(read) = fs::read_dir(&root) else {
        return Vec::new();
    };
    let mut names: Vec<String> = read
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| validate_relative(n).is_ok())
        .collect();
    names.sort();
    names.truncate(MAX_SETS);
    names
        .into_iter()
        .filter_map(|name| {
            let dir = root.join(&name);
            match fs::symlink_metadata(&dir) {
                Ok(m) if m.is_dir() && !is_link_like(&m) => {}
                _ => return None,
            }
            let state = match load_manifest(&dir.join("manifest.json")) {
                Ok(m) => SetState::Ready(Box::new(m)),
                Err(e) => SetState::Unreadable(e.to_string()),
            };
            Some(BackupSet { name, dir, state })
        })
        .collect()
}

#[derive(Debug, thiserror::Error)]
pub enum RestoreError {
    #[error("this backup cannot be used: {0}")]
    Unreadable(String),
    #[error("the restore folder must be an absolute path")]
    NotAbsolute,
    #[error("the restore folder cannot be used: {0}")]
    Destination(String),
    #[error("the restore folder is inside the backup itself")]
    InsideBackup,
}

#[derive(Debug, Clone)]
pub struct RestoreItem {
    pub entry: Entry,
}

pub struct RestorePlan {
    pub set_dir: PathBuf,
    pub destination: PathBuf,
    pub policy: ConflictPolicy,
    pub items: Vec<RestoreItem>,
    /// Entries refused before any work: unsafe path or protected target.
    pub rejected: Vec<(String, String)>,
    pub total_bytes: u64,
    home: PathBuf,
    faults: Arc<dyn Faults>,
    /// Set when the folder is new and inside a personal-content folder.
    new_under: Option<(PathBuf, &'static str)>,
}

/// Protection checks for a restore. The home folder is checked in both its
/// given and its resolved form (a home reached through a link). One
/// personal-content folder can be waived when the restore folder is new and
/// strictly inside it (see [`allowed_new_folder`]); it is waived by its own
/// lexical path (`<home>/<name>`), never by where a link might lead.
struct Guard {
    rules: Vec<ProtectionRules>,
    waived: Vec<PathBuf>,
}

fn home_forms(home: &Path) -> Vec<PathBuf> {
    let mut homes = vec![home.to_path_buf()];
    if let Ok(resolved) = resolve_through_existing(home)
        && resolved != home
    {
        homes.push(resolved);
    }
    homes
}

impl Guard {
    /// `waived` is the name of the personal folder (an entry of
    /// `BACKUP_FRIENDLY`) that contains the new restore folder.
    fn new(home: &Path, waived: Option<&str>) -> Self {
        let homes = home_forms(home);
        Self {
            rules: homes.iter().map(ProtectionRules::for_home).collect(),
            waived: waived
                .map(|rel| homes.iter().map(|h| fold(&h.join(rel))).collect())
                .unwrap_or_default(),
        }
    }

    fn reason(&self, target: &Path) -> Option<String> {
        let folded = fold(target);
        let inside_waived = self.waived.iter().any(|w| folded.starts_with(w));
        for rules in &self.rules {
            let why = if inside_waived {
                // Everything except the waived folder still applies.
                if target.parent().is_none() {
                    Some("filesystem root".to_string())
                } else {
                    rules.protected_locations().iter().find_map(|loc| {
                        if self.waived.contains(&fold(loc)) {
                            return None;
                        }
                        let loc_forms = forms(loc);
                        let inside = loc_forms.iter().any(|l| folded.starts_with(l));
                        let contains = loc_forms.iter().any(|l| l.starts_with(&folded));
                        (inside || contains)
                            .then(|| format!("inside protected location {}", loc.display()))
                    })
                }
            } else {
                rules.protection_reason(target)
            };
            if let Some(why) = why {
                return Some(format!("refused: protected ({why})"));
            }
        }
        None
    }
}

/// The personal folder a restore may use, resolved, and its name.
struct NewUnder {
    folder: PathBuf,
    name: &'static str,
}

/// A restore folder that does not exist yet and lies strictly inside one of
/// the personal-content folders (Documents, Desktop, ...). The personal
/// folder is taken lexically (`<home>/<name>`): if it is a link or not a
/// folder, the restore is refused outright, as is any link below it. It must
/// also resolve strictly inside the home folder and must not be, or lie in,
/// a protected location that is not itself a personal folder.
fn allowed_new_folder(destination: &Path, home: &Path) -> Result<Option<NewUnder>, String> {
    match fs::symlink_metadata(destination) {
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        _ => return Ok(None),
    }
    let Ok(resolved) = resolve_through_existing(destination) else {
        return Ok(None);
    };
    let homes = home_forms(home);
    let friendly_lexical: Vec<PathBuf> = homes
        .iter()
        .flat_map(|h| {
            crate::sensitive::BACKUP_FRIENDLY
                .iter()
                .map(|r| fold(&h.join(r)))
        })
        .collect();
    for h in &homes {
        let Ok(home_resolved) = resolve_through_existing(h) else {
            continue;
        };
        for &name in crate::sensitive::BACKUP_FRIENDLY {
            let lexical = h.join(name);
            let Ok(below) = destination.strip_prefix(&lexical) else {
                continue;
            };
            if below.as_os_str().is_empty() {
                continue; // the folder itself
            }
            // The personal folder itself, then every part below it: none
            // may be a link or a non-folder.
            let mut cur = lexical.clone();
            let parts = std::iter::once(None).chain(below.components().map(Some));
            for part in parts {
                if let Some(part) = part {
                    cur.push(part);
                }
                match fs::symlink_metadata(&cur) {
                    Ok(m) if is_link_like(&m) || !m.is_dir() => {
                        return Err(link_refusal(destination));
                    }
                    Ok(_) => {}
                    // A personal folder that is missing gives no waiver.
                    Err(e) if e.kind() == ErrorKind::NotFound && part.is_none() => {
                        return Ok(None);
                    }
                    Err(e) if e.kind() == ErrorKind::NotFound => break,
                    Err(_) => return Err(link_refusal(destination)),
                }
            }
            let Ok(folder) = resolve_through_existing(&lexical) else {
                continue;
            };
            if !folder.starts_with(&home_resolved) || folder == home_resolved {
                continue;
            }
            if resolved.strip_prefix(&folder).is_err() {
                continue;
            }
            let below_resolved = resolved.strip_prefix(&folder).unwrap_or(Path::new(""));
            let folded_folder = fold(&folder);
            let in_other_protected = ProtectionRules::for_home(h)
                .protected_locations()
                .iter()
                .any(|loc| {
                    !friendly_lexical.contains(&fold(loc))
                        && forms(loc).iter().any(|l| folded_folder.starts_with(l))
                });
            if in_other_protected {
                continue;
            }
            if content_guard::content_protection_reason(&Path::new(name).join(below_resolved))
                .is_some()
            {
                continue;
            }
            return Ok(Some(NewUnder { folder, name }));
        }
    }
    Ok(None)
}

fn link_refusal(destination: &Path) -> String {
    format!(
        "{} goes through a link or something that is not a folder, so RustClean will not \
         restore through it. Choose a new folder that does not exist yet",
        destination.display()
    )
}

fn refusal(why: &str, destination: &Path) -> String {
    let existing = fs::symlink_metadata(destination).is_ok();
    format!(
        "{why}. RustClean will not restore into {}. Choose a new folder that does not exist yet{}.",
        if existing {
            "an existing folder in a protected location"
        } else {
            "a protected location"
        },
        " (for example a new folder inside Documents or Desktop)"
    )
}

/// Read-only. `home` finds RustClean's protected locations.
pub fn plan_restore(
    set: &BackupSet,
    destination: &Path,
    policy: ConflictPolicy,
    home: &Path,
) -> Result<RestorePlan, RestoreError> {
    plan_restore_with(set, destination, policy, home, no_faults())
}

pub fn plan_restore_with(
    set: &BackupSet,
    destination: &Path,
    policy: ConflictPolicy,
    home: &Path,
    faults: Arc<dyn Faults>,
) -> Result<RestorePlan, RestoreError> {
    let SetState::Ready(manifest) = &set.state else {
        let SetState::Unreadable(why) = &set.state else {
            unreachable!()
        };
        return Err(RestoreError::Unreadable(why.clone()));
    };
    if !destination.is_absolute() {
        return Err(RestoreError::NotAbsolute);
    }
    let resolved = resolve_through_existing(destination)
        .map_err(|e| RestoreError::Destination(e.to_string()))?;
    let set_resolved =
        platform::canonicalize(&set.dir).map_err(|e| RestoreError::Unreadable(e.to_string()))?;
    if resolved.starts_with(&set_resolved) {
        return Err(RestoreError::InsideBackup);
    }
    match fs::metadata(&resolved) {
        Ok(m) if !m.is_dir() => {
            return Err(RestoreError::Destination("it is not a folder".into()));
        }
        Ok(_) | Err(_) => {}
    }
    let waived = allowed_new_folder(destination, home).map_err(RestoreError::Destination)?;
    let guard = Guard::new(home, waived.as_ref().map(|w| w.name));
    if let Some(why) = guard.reason(&resolved) {
        return Err(RestoreError::Destination(refusal(&why, destination)));
    }
    let mut items = Vec::new();
    let mut rejected = Vec::new();
    let mut total_bytes = 0;
    for entry in &manifest.entries {
        let relative = match validate_relative(&entry.path) {
            Ok(r) => r,
            Err(e) => {
                rejected.push((entry.path.clone(), e.to_string()));
                continue;
            }
        };
        if let Some(why) = guard.reason(&resolved.join(relative)) {
            rejected.push((entry.path.clone(), why));
            continue;
        }
        if entry.kind == EntryKind::File {
            total_bytes += entry.size;
        }
        items.push(RestoreItem {
            entry: entry.clone(),
        });
    }
    Ok(RestorePlan {
        set_dir: set.dir.clone(),
        destination: destination.to_path_buf(),
        policy,
        items,
        rejected,
        total_bytes,
        home: home.to_path_buf(),
        faults,
        new_under: waived.map(|w| (w.folder, w.name)),
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreStop {
    Cancelled,
    Destination(String),
}

#[derive(Debug, Default)]
pub struct RestoreReport {
    pub restored: Vec<String>,
    /// Already there with the same contents (a resumed or repeated restore).
    pub already_present: Vec<String>,
    pub conflicts: Vec<(String, String)>,
    /// Restored next to an existing file: (path, name used).
    pub kept_both: Vec<(String, String)>,
    pub failed: Vec<(String, String)>,
    pub rejected: Vec<(String, String)>,
    /// Links that were in the backup: (path, target text). Not created.
    pub symlinks_not_restored: Vec<(String, String)>,
    pub stopped: Option<RestoreStop>,
    pub log_error: Option<String>,
}

impl RestoreReport {
    pub fn is_complete(&self) -> bool {
        self.stopped.is_none()
            && self.conflicts.is_empty()
            && self.failed.is_empty()
            && self.rejected.is_empty()
    }
}

enum Outcome {
    Restored,
    Present,
    Conflict(String),
    KeptBoth(String),
    Failed(String),
    Stop(RestoreStop),
}

fn stop_for(e: &std::io::Error) -> RestoreStop {
    RestoreStop::Destination(match e.kind() {
        ErrorKind::StorageFull => "the restore drive is full".into(),
        ErrorKind::ReadOnlyFilesystem | ErrorKind::PermissionDenied => {
            "the restore folder is not writable".into()
        }
        ErrorKind::FileTooLarge => "a file is too large for the restore drive".into(),
        _ => format!("the restore drive failed: {e}"),
    })
}

#[allow(clippy::too_many_arguments)]
fn restore_file(
    plan: &RestorePlan,
    entry: &Entry,
    canonical_dest: &Path,
    files_dir: &Path,
    rules: &Guard,
    progress: &Progress,
) -> Outcome {
    let faults = plan.faults.as_ref();
    let expected = entry.blake3.clone().unwrap_or_default();
    let target = match validate_manifest_path(&entry.path, canonical_dest) {
        Ok(t) => t,
        Err(e) => return Outcome::Failed(format!("refused: {e}")),
    };
    // The copy in the backup: inside files/, no links, a regular file.
    let source_path = match validate_manifest_path(&entry.path, files_dir) {
        Ok(p) => p,
        Err(e) => return Outcome::Failed(format!("the backup copy cannot be used: {e}")),
    };
    let mut source = match open_no_follow(&source_path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Outcome::Failed("the backup copy is missing".into());
        }
        Err(e) => return Outcome::Failed(format!("the backup copy could not be read: {e}")),
    };
    match source.metadata() {
        Ok(m) if m.is_file() && !is_link_like(&m) && m.len() == entry.size => {}
        Ok(_) => return Outcome::Failed("the backup copy is not what the manifest says".into()),
        Err(e) => return Outcome::Failed(format!("the backup copy could not be read: {e}")),
    }

    let names: Vec<&OsStr> = entry.path.split('/').map(OsStr::new).collect();
    let (name, parents) = names.split_last().expect("a path has a name");
    let parent = match ensure_dir_chain(canonical_dest, parents, faults) {
        Ok(p) => p,
        Err(ChainError::Conflict(p)) => {
            return Outcome::Conflict(format!("{} is in the way", p.display()));
        }
        Err(ChainError::Io(e)) => return Outcome::Stop(stop_for(&e)),
    };
    // Where the parent really is, checked against protection and the root.
    let canonical_parent = match platform::canonicalize(&parent) {
        Ok(p) if p.starts_with(canonical_dest) => p,
        Ok(_) => return Outcome::Failed("refused: resolves outside the restore folder".into()),
        Err(e) => return Outcome::Failed(e.to_string()),
    };
    if let Some(why) = rules.reason(&canonical_parent.join(name)) {
        return Outcome::Failed(why);
    }
    let final_path = canonical_parent.join(name);
    if final_path != target {
        return Outcome::Failed("refused: the path does not resolve to itself".into());
    }

    // Resume: an identical file already there means this one is done.
    let exists = match fs::symlink_metadata(&final_path) {
        Ok(m) => Some(m),
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => return Outcome::Failed(format!("the target could not be read: {e}")),
    };
    if let Some(m) = &exists {
        if m.is_file() && !is_link_like(m) && m.len() == entry.size {
            match hash_file(&final_path, progress) {
                Ok((h, _)) if h == expected => return Outcome::Present,
                Ok(_) | Err(CopyError::Source(_)) => {}
                Err(CopyError::Cancelled) => return Outcome::Stop(RestoreStop::Cancelled),
                Err(CopyError::Dest(e)) => return Outcome::Failed(e.to_string()),
            }
        }
        if plan.policy == ConflictPolicy::Skip {
            return Outcome::Conflict("a different file is already there".into());
        }
    }

    let temp = temp_path_for(&final_path);
    let (hash, size) = match copy_hashed(&mut source, &temp, faults, progress) {
        Ok(r) => r,
        Err(CopyError::Cancelled) => return Outcome::Stop(RestoreStop::Cancelled),
        Err(CopyError::Source(e)) => {
            return Outcome::Failed(format!("the backup copy could not be read: {e}"));
        }
        Err(CopyError::Dest(e)) if is_too_large(&e) => {
            return Outcome::Failed("too large for the restore drive's file system".into());
        }
        Err(CopyError::Dest(e)) => return Outcome::Stop(stop_for(&e)),
    };
    if hash != expected || size != entry.size {
        discard_own_temp(&temp);
        return Outcome::Failed("the backup copy does not match its recorded hash".into());
    }
    apply_mode(&temp, entry.mode);
    set_time(&temp, entry.mtime);

    if let Err(e) = faults.check(Op::Place(&temp)) {
        discard_own_temp(&temp);
        return Outcome::Stop(stop_for(&e));
    }
    // A folder swapped for a link since the checks above must not redirect
    // the write.
    match platform::canonicalize(&canonical_parent) {
        Ok(p) if p == canonical_parent => {}
        _ => {
            discard_own_temp(&temp);
            return Outcome::Failed("the target folder changed during the restore".into());
        }
    }
    let place = |to: &Path| platform::rename_no_replace(&temp, to);
    match place(&final_path) {
        Ok(()) => return Outcome::Restored,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(e) => {
            discard_own_temp(&temp);
            return Outcome::Stop(stop_for(&e));
        }
    }
    if plan.policy == ConflictPolicy::Skip {
        discard_own_temp(&temp);
        return Outcome::Conflict("a file appeared there during the restore".into());
    }
    let file_name = name.to_string_lossy();
    for attempt in 1..=MAX_KEEP_BOTH {
        let alt = keep_both_name(&file_name, attempt);
        if validate_relative(&alt).is_err() {
            break;
        }
        match place(&canonical_parent.join(&alt)) {
            Ok(()) => return Outcome::KeptBoth(alt),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => {
                discard_own_temp(&temp);
                return Outcome::Stop(stop_for(&e));
            }
        }
    }
    discard_own_temp(&temp);
    Outcome::Conflict("no free \"(restored)\" name was found".into())
}

fn set_time(path: &Path, mtime: u64) {
    let time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(mtime);
    let result = fs::OpenOptions::new()
        .write(true)
        .open(path)
        .and_then(|f| f.set_modified(time));
    if let Err(e) = result {
        tracing::warn!("could not set the time of a restored file: {e}");
    }
}

/// Creates the new restore folder (and any new levels above it) inside
/// `friendly`. The folder must still not exist: it was checked at plan time.
fn create_new_folder(plan: &RestorePlan, friendly: &Path) -> Result<(), RestoreStop> {
    let gone = |why: &str| RestoreStop::Destination(why.to_string());
    // Everything that allowed this restore is checked again now: the folder
    // is still new, and the personal folder is still the same real folder.
    match allowed_new_folder(&plan.destination, &plan.home) {
        Ok(Some(again)) if again.folder == friendly => {}
        _ => {
            return Err(gone(
                "the restore folder or the folder it is in changed since it was checked; \
                 choose a new folder",
            ));
        }
    }
    let resolved = resolve_through_existing(&plan.destination).map_err(|e| gone(&e.to_string()))?;
    let below = resolved
        .strip_prefix(friendly)
        .map_err(|_| gone("the restore folder is no longer inside the folder it was checked in"))?;
    let names: Vec<&OsStr> = below.iter().collect();
    ensure_dir_chain(friendly, &names, plan.faults.as_ref()).map_err(|e| match e {
        ChainError::Conflict(p) => gone(&format!("{} is a link or not a folder", p.display())),
        ChainError::Io(e) => stop_for(&e),
    })?;
    Ok(())
}

/// Restores a plan. Stops at the first destination failure or on cancel;
/// what was already placed stays, and a repeat run resumes.
pub fn restore(plan: &RestorePlan, progress: &Progress) -> RestoreReport {
    let mut report = RestoreReport {
        rejected: plan.rejected.clone(),
        ..RestoreReport::default()
    };
    let finish = |mut report: RestoreReport| {
        report.log_error = log_restore(plan, &report).err();
        report
    };
    let faults = plan.faults.as_ref();
    let rules = Guard::new(&plan.home, plan.new_under.as_ref().map(|(_, n)| *n));

    if let Some((friendly, _)) = &plan.new_under {
        // New folder inside a personal folder: made one level at a time,
        // nothing that exists is reused, and no link is followed.
        if let Err(stop) = create_new_folder(plan, friendly) {
            report.stopped = Some(stop);
            return finish(report);
        }
    } else if let Err(e) = plan
        .faults
        .check(Op::CreateDir(&plan.destination))
        .and_then(|()| fs::create_dir_all(&plan.destination))
    {
        report.stopped = Some(stop_for(&e));
        return finish(report);
    }
    let canonical_dest = match platform::canonicalize(&plan.destination) {
        // A new folder in a personal folder must still be strictly inside it.
        Ok(d)
            if plan
                .new_under
                .as_ref()
                .is_some_and(|(f, _)| !d.starts_with(f) || d == *f) =>
        {
            report.stopped = Some(RestoreStop::Destination(
                "the restore folder is not inside the folder it was checked in; nothing was written"
                    .into(),
            ));
            return finish(report);
        }
        Ok(d) if d.is_dir() => d,
        Ok(_) => {
            report.stopped = Some(RestoreStop::Destination("it is not a folder".into()));
            return finish(report);
        }
        Err(e) => {
            report.stopped = Some(RestoreStop::Destination(e.to_string()));
            return finish(report);
        }
    };
    let files_dir = match platform::canonicalize(&plan.set_dir.join("files")) {
        Ok(d) => d,
        Err(e) => {
            report.stopped = Some(RestoreStop::Destination(format!(
                "the backup's files folder cannot be used: {e}"
            )));
            return finish(report);
        }
    };

    for item in &plan.items {
        if progress.is_cancelled() {
            report.stopped = Some(RestoreStop::Cancelled);
            break;
        }
        let entry = &item.entry;
        match entry.kind {
            EntryKind::Symlink => report.symlinks_not_restored.push((
                entry.path.clone(),
                entry.symlink_target.clone().unwrap_or_default(),
            )),
            EntryKind::Dir => {
                let target = match validate_manifest_path(&entry.path, &canonical_dest) {
                    Ok(t) => t,
                    Err(e) => {
                        report
                            .failed
                            .push((entry.path.clone(), format!("refused: {e}")));
                        continue;
                    }
                };
                if let Some(why) = rules.reason(&target) {
                    report.failed.push((entry.path.clone(), why));
                    continue;
                }
                let names: Vec<&OsStr> = entry.path.split('/').map(OsStr::new).collect();
                match ensure_dir_chain(&canonical_dest, &names, faults) {
                    Ok(_) => {}
                    Err(ChainError::Conflict(p)) => report
                        .conflicts
                        .push((entry.path.clone(), format!("{} is in the way", p.display()))),
                    Err(ChainError::Io(e)) => {
                        report.stopped = Some(stop_for(&e));
                        break;
                    }
                }
            }
            EntryKind::File => {
                match restore_file(plan, entry, &canonical_dest, &files_dir, &rules, progress) {
                    Outcome::Restored => report.restored.push(entry.path.clone()),
                    Outcome::Present => report.already_present.push(entry.path.clone()),
                    Outcome::KeptBoth(name) => {
                        report.kept_both.push((entry.path.clone(), name));
                    }
                    Outcome::Conflict(why) => report.conflicts.push((entry.path.clone(), why)),
                    Outcome::Failed(why) => report.failed.push((entry.path.clone(), why)),
                    Outcome::Stop(reason) => {
                        report.stopped = Some(reason);
                        break;
                    }
                }
                progress.add(1, 0);
            }
        }
    }
    finish(report)
}

fn log_restore(plan: &RestorePlan, report: &RestoreReport) -> Result<(), String> {
    let exclusions = Exclusions::new(&plan.home, None);
    append_log(
        exclusions.log_dir(),
        &serde_json::json!({
            "time": now_secs(),
            "event": "restore",
            "restored": report.restored.len(),
            "already_present": report.already_present.len(),
            "kept_both": report.kept_both.len(),
            "conflicts": report.conflicts.len(),
            "failed": report.failed.len(),
            "rejected": report.rejected.len(),
            "complete": report.is_complete(),
        }),
    )
}
