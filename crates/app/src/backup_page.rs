//! Backup: copy chosen folders to a drive, check the copy, and restore into a
//! new folder. This page only asks. Planning, copying and restoring live in
//! `rustclean-backup`, which writes only inside the folder chosen here and in
//! RustClean's own data (rule 11). Nothing here goes through the cleaner, and
//! nothing on this page feeds a cleanup page (rule 12).

use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use egui::{RichText, Ui};
use rustclean_backup::optin::sensitive_reason;
use rustclean_backup::sensitive::SensitiveList;
use rustclean_backup::volumes::{self, Detection, Volume};
use rustclean_backup::{
    BackupPlan, BackupReport, BackupRequest, ConflictPolicy, Damage, DestinationIdentity, DriveId,
    EntryKind, Exclusions, Loaded, PlanAction, PlanError, RestoreReport, RestoreStop, Selection,
    SelectionStore, SetState, StopReason, VerifyReport, default_set_name, destination_identity,
    inspect, owner_id, plan_restore, restore, verify_set,
};
use rustclean_core::StepState;
use rustclean_safety::app_data_dir;

use crate::components::{dialog, error, loading_state};
use crate::jobs::{Job, Poll};
use crate::theme::{self, Palette, palette, size, space};
use crate::widgets::{self, Tone, format_bytes};

/// Longest list of paths or reasons shown in one place.
const MAX_LISTED: usize = 50;
/// How long drive detection may take before the page gives up on it.
const DETECT_WAIT: Duration = Duration::from_secs(4);
const REPAINT: Duration = Duration::from_millis(150);

/// Something a backup leaves out, and whether the user may choose it anyway.
struct LeftOut {
    path: PathBuf,
    reason: String,
    opt_in: bool,
    covers: Covers,
}

/// How much one opt-in would take in.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Covers {
    File,
    /// A folder: everything below it, counted up to a limit.
    Folder {
        files: usize,
        capped: bool,
    },
    Unknown,
}

const COUNT_LIMIT: usize = 100_000;

/// Counts the files below `path` without following links. Runs on a worker
/// thread only.
fn covers(path: &Path) -> Covers {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return Covers::Unknown;
    };
    if !meta.is_dir() {
        return Covers::File;
    }
    let (mut files, mut stack) = (0usize, vec![path.to_path_buf()]);
    while let Some(dir) = stack.pop() {
        let Ok(read) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in read.flatten() {
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() {
                stack.push(entry.path());
            } else {
                files += 1;
                if files >= COUNT_LIMIT {
                    return Covers::Folder {
                        files,
                        capped: true,
                    };
                }
            }
        }
    }
    Covers::Folder {
        files,
        capped: false,
    }
}

fn covers_text(c: Covers) -> String {
    match c {
        Covers::File => "This is one file.".into(),
        Covers::Folder { files, capped } => format!(
            "This is a folder. It covers {}{} today, and every file added under it later is included in future backups too.",
            if capped { "more than " } else { "" },
            widgets::count(files as u64, "file"),
        ),
        Covers::Unknown => "RustClean could not tell how much this covers. If it is a folder, files added under it later are included too.".into(),
    }
}

/// What a preview found. Read-only: nothing was written to make it.
struct Preview {
    /// The selection this was made for; stale when `BackupPage::generation`
    /// has moved on.
    generation: u64,
    plan: BackupPlan,
    destination: PathBuf,
    new: usize,
    changed: usize,
    unchanged: usize,
    links: usize,
    left_out: Vec<LeftOut>,
    /// Items the backup will skip for another reason: (name, reason).
    skipped: Vec<(String, String)>,
    unavailable: Vec<(PathBuf, String)>,
}

fn summarise(generation: u64, plan: BackupPlan, home: &Path, destination: PathBuf) -> Preview {
    let (mut new, mut changed, mut unchanged, mut links) = (0, 0, 0, 0);
    let mut skipped = Vec::new();
    for item in &plan.items {
        match (&item.kind, &item.action) {
            (EntryKind::Dir, _) => {}
            (EntryKind::Symlink, _) => links += 1,
            (_, PlanAction::New) => new += 1,
            (_, PlanAction::Changed) => changed += 1,
            (_, PlanAction::Unchanged) => unchanged += 1,
            (_, PlanAction::Conflict(why)) => skipped.push((
                item.rel.clone(),
                format!("Something else is already at this place in the backup: {why}"),
            )),
            (_, PlanAction::TooLarge) => skipped.push((
                item.rel.clone(),
                "Larger than this drive's file system can hold".to_string(),
            )),
        }
    }
    let list = SensitiveList::for_home(home);
    let mut left_out: Vec<LeftOut> = plan
        .not_backed_up
        .iter()
        .map(|n| {
            let opt_in = sensitive_reason(&list, &plan.roots, &n.path).is_some();
            LeftOut {
                opt_in,
                covers: if opt_in {
                    covers(&n.path)
                } else {
                    Covers::Unknown
                },
                path: n.path.clone(),
                reason: n.reason.clone(),
            }
        })
        .collect();
    // Items the user can still choose come first, so a long list of
    // unreadable names never hides them.
    left_out.sort_by_key(|l| !l.opt_in);
    let unavailable = plan
        .unavailable_roots
        .iter()
        .map(|n| (n.path.clone(), n.reason.clone()))
        .collect();
    Preview {
        generation,
        destination,
        new,
        changed,
        unchanged,
        links,
        left_out,
        skipped,
        unavailable,
        plan,
    }
}

struct BackupOutcome {
    report: BackupReport,
    /// `None` when the run stopped before there was anything to check.
    verify: Option<Result<VerifyReport, String>>,
    cancelled: bool,
}

/// A backup on the drive, as the manifest describes it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Whose {
    /// Written by this computer and user.
    Mine,
    /// Another computer or user: restore only.
    Other,
    /// Written before sets had an owner: restore only.
    Older,
}

struct SetInfo {
    /// Written by this computer and user (its owner id is in the manifest).
    owner: Whose,
    created: u64,
    complete: bool,
    files: usize,
    bytes: u64,
    links: usize,
}

struct SetSummary {
    name: String,
    info: Result<SetInfo, String>,
}

fn read_sets(home: &Path, destination: &Path) -> Vec<SetSummary> {
    let owner = owner_id(&app_data_dir(home)).ok();
    inspect(destination)
        .into_iter()
        .map(|set| {
            let info = match &set.state {
                SetState::Ready(m) => {
                    let files = m.entries.iter().filter(|e| e.kind == EntryKind::File);
                    Ok(SetInfo {
                        owner: match (&m.owner, &owner) {
                            (None, _) => Whose::Older,
                            (Some(o), Some(me)) if o == me => Whose::Mine,
                            _ => Whose::Other,
                        },
                        created: m.created,
                        complete: m.complete,
                        files: files.clone().count(),
                        bytes: files.map(|e| e.size).sum(),
                        links: m
                            .entries
                            .iter()
                            .filter(|e| e.kind == EntryKind::Symlink)
                            .count(),
                    })
                }
                SetState::Unreadable(why) => Err(why.clone()),
            };
            SetSummary {
                name: set.name,
                info,
            }
        })
        .collect()
}

enum Active {
    Backup {
        job: Job<BackupOutcome>,
        files: usize,
        bytes: u64,
    },
    Check(Job<Result<VerifyReport, String>>),
    Restore {
        job: Job<Result<RestoreReport, String>>,
        bytes: u64,
    },
}

struct OptInDialog {
    path: PathBuf,
    reason: String,
    covers: Covers,
    understood: bool,
}

struct RestoreDialog {
    set: String,
    target: PathBuf,
    policy: ConflictPolicy,
    files: usize,
    bytes: u64,
}

pub struct BackupPage {
    home: PathBuf,
    store: SelectionStore,
    selection: Selection,
    /// Why the saved selection is not being used, if it is not.
    damage: Option<Damage>,
    /// Home folders worth offering with one click.
    suggested: Vec<PathBuf>,
    source_input: String,
    dest_input: String,
    destination: Option<PathBuf>,
    volumes: Option<Detection>,
    volumes_job: Option<Job<Detection>>,
    volumes_stale: bool,
    preview: Option<Preview>,
    /// The generation the running preview was started for, and its result.
    preview_job: Option<Job<(u64, Result<Preview, String>)>>,
    /// Bumped by every change to the selection, an opt-in or the
    /// destination. A preview from an older one is never shown or run.
    generation: u64,
    /// The destination as opt-ins see it: its path and the drive id. Items
    /// included on purpose apply to this drive only.
    identity: Option<DestinationIdentity>,
    /// The destination the lookup was started for, and what it found.
    identity_job: Option<Job<(PathBuf, Result<DestinationIdentity, String>)>>,
    identity_stale: bool,
    /// The saved choices were in the old format and files included on
    /// purpose were reset.
    reset_note: bool,
    /// A result was just produced: bring it into view once.
    scroll_backup: bool,
    scroll_restore: bool,
    sets: Vec<SetSummary>,
    sets_job: Option<Job<Vec<SetSummary>>>,
    sets_stale: bool,
    active: Option<Active>,
    last_backup: Option<BackupOutcome>,
    last_check: Option<VerifyReport>,
    last_restore: Option<RestoreReport>,
    restore_input: String,
    policy: ConflictPolicy,
    opt_in: Option<OptInDialog>,
    restore_dialog: Option<RestoreDialog>,
    message: Option<(String, Tone)>,
    /// Tests show prepared drives and keep them.
    #[cfg(test)]
    pinned_volumes: bool,
}

/// A path typed by the user. `~` means the home folder.
fn parse_path(input: &str, home: &Path) -> Result<PathBuf, String> {
    let text = input.trim();
    if text.is_empty() {
        return Err("Type the full path of a folder first.".into());
    }
    let path = if text == "~" {
        home.to_path_buf()
    } else if let Some(rest) = text.strip_prefix("~/").or_else(|| text.strip_prefix("~\\")) {
        home.join(rest)
    } else {
        PathBuf::from(text)
    };
    if !path.is_absolute() {
        let example = if cfg!(windows) {
            "D:\\Backups"
        } else {
            "/Volumes/MyDrive/Backups"
        };
        return Err(format!(
            "Use the full path of the folder, starting from the top, for example {example}."
        ));
    }
    Ok(path)
}

/// A folder that does not exist yet, for restoring into: a dated one inside
/// Documents when there is one, else inside the home folder. The engine
/// decides whether the place is allowed and says why when it is not.
fn new_restore_folder(home: &Path) -> PathBuf {
    let parent = {
        let docs = home.join("Documents");
        if docs.is_dir() {
            docs
        } else {
            home.to_path_buf()
        }
    };
    let day: String = widgets::format_local(std::time::SystemTime::now())
        .chars()
        .take(10)
        .collect();
    let base = format!("Restored from backup {day}");
    let mut path = parent.join(&base);
    for n in 2..100 {
        if std::fs::symlink_metadata(&path).is_err() {
            break;
        }
        path = parent.join(format!("{base} {n}"));
    }
    path
}

fn files(n: usize) -> String {
    format!("{n} {}", if n == 1 { "file" } else { "files" })
}

fn when(unix: u64) -> String {
    if unix == 0 {
        "unknown date".into()
    } else {
        widgets::date_and_age(UNIX_EPOCH + Duration::from_secs(unix))
    }
}

fn fraction(done: u64, total: u64) -> f32 {
    if total == 0 {
        0.0
    } else {
        (done as f32 / total as f32).clamp(0.0, 1.0)
    }
}

impl BackupPage {
    pub fn new(home: PathBuf) -> Self {
        let store = SelectionStore::new(&app_data_dir(&home));
        let reset_note = rustclean_backup::legacy::dropped_v1_opt_ins(&store);
        let (selection, damage) = match store.load() {
            Loaded::Ready(s) => (s, None),
            Loaded::Missing => (Selection::default(), None),
            Loaded::Damaged(d) => (Selection::default(), Some(d)),
        };
        let suggested = ["Documents", "Desktop", "Pictures"]
            .iter()
            .map(|n| home.join(n))
            .filter(|p| p.is_dir())
            .collect();
        Self {
            restore_input: new_restore_folder(&home).display().to_string(),
            home,
            store,
            selection,
            damage,
            suggested,
            source_input: String::new(),
            dest_input: String::new(),
            destination: None,
            volumes: None,
            volumes_job: None,
            volumes_stale: true,
            preview: None,
            preview_job: None,
            generation: 0,
            identity: None,
            identity_job: None,
            identity_stale: false,
            reset_note,
            scroll_backup: false,
            scroll_restore: false,
            sets: Vec::new(),
            sets_job: None,
            sets_stale: false,
            active: None,
            last_backup: None,
            last_check: None,
            last_restore: None,
            policy: ConflictPolicy::Skip,
            opt_in: None,
            restore_dialog: None,
            message: None,
            #[cfg(test)]
            pinned_volumes: false,
        }
    }

    fn busy(&self) -> bool {
        self.active.is_some()
            || self.preview_job.is_some()
            || self.volumes_job.is_some()
            || self.sets_job.is_some()
            || self.identity_job.is_some()
    }

    fn exclusions(&self) -> Exclusions {
        Exclusions::new(&self.home, self.destination.as_deref())
    }

    fn say(&mut self, text: impl Into<String>, tone: Tone) {
        self.message = Some((text.into(), tone));
    }

    // ---- background work -------------------------------------------------

    pub fn poll_jobs(&mut self) {
        let crashed = "The operation stopped unexpectedly.";
        if let Some(job) = &self.volumes_job {
            match job.poll() {
                Poll::Pending => {}
                Poll::Done(d) => {
                    self.volumes = Some(d);
                    self.volumes_job = None;
                }
                Poll::Crashed => {
                    self.volumes = Some(Detection::failed(
                        "Drives could not be listed. Choose a folder by hand.",
                    ));
                    self.volumes_job = None;
                }
            }
        }
        if let Some(job) = &self.identity_job {
            match job.poll() {
                Poll::Pending => {}
                Poll::Done((for_destination, _))
                    if self.destination.as_deref() != Some(for_destination.as_path()) =>
                {
                    // Started for a destination the user has since left.
                    self.identity_job = None;
                }
                Poll::Done((_, found)) => {
                    self.identity_job = None;
                    match found {
                        Ok(identity) => self.identity = Some(identity),
                        Err(e) => {
                            self.identity = None;
                            self.say(e, Tone::Review);
                        }
                    }
                }
                Poll::Crashed => {
                    self.identity_job = None;
                    self.identity = None;
                }
            }
        }
        if let Some(job) = &self.sets_job {
            match job.poll() {
                Poll::Pending => {}
                Poll::Done(sets) => {
                    self.sets = sets;
                    self.sets_job = None;
                }
                Poll::Crashed => {
                    self.sets_job = None;
                    self.say("Looking for backups stopped unexpectedly.", Tone::Protected);
                }
            }
        }
        if let Some(job) = &self.preview_job {
            match job.poll() {
                Poll::Pending => {}
                // A result for an older selection is dropped without a word.
                Poll::Done((generation, _)) if generation != self.generation => {
                    self.preview_job = None;
                }
                Poll::Done((_, Ok(preview))) => {
                    self.identity = Some(preview.plan.drive.clone());
                    self.preview = Some(preview);
                    self.preview_job = None;
                }
                Poll::Done((_, Err(e))) => {
                    self.preview_job = None;
                    self.say(e, Tone::Protected);
                }
                Poll::Crashed => {
                    self.preview_job = None;
                    self.say(crashed, Tone::Protected);
                }
            }
        }
        let Some(active) = &self.active else { return };
        match active {
            Active::Backup { job, .. } => match job.poll() {
                Poll::Pending => {}
                Poll::Done(outcome) => {
                    self.active = None;
                    // The first backup to a drive gives it an id: opt-ins
                    // made before that now belong to this drive.
                    if let Some(drive) = outcome.report.drive.clone() {
                        self.bind_opt_ins(&drive);
                        // Read the drive again rather than trust a result
                        // that may belong to a destination left since.
                        self.identity = None;
                        self.identity_stale = true;
                    }
                    self.last_backup = Some(outcome);
                    self.scroll_backup = true;
                    self.last_check = None;
                    self.sets_stale = true;
                }
                Poll::Crashed => {
                    self.active = None;
                    self.say(crashed, Tone::Protected);
                }
            },
            Active::Check(job) => match job.poll() {
                Poll::Pending => {}
                Poll::Done(Ok(report)) => {
                    self.active = None;
                    self.last_check = Some(report);
                }
                Poll::Done(Err(e)) => {
                    self.active = None;
                    self.say(e, Tone::Protected);
                }
                Poll::Crashed => {
                    self.active = None;
                    self.say(crashed, Tone::Protected);
                }
            },
            Active::Restore { job, .. } => match job.poll() {
                Poll::Pending => {}
                Poll::Done(Ok(report)) => {
                    self.active = None;
                    self.last_restore = Some(report);
                    self.scroll_restore = true;
                    self.restore_input = new_restore_folder(&self.home).display().to_string();
                }
                Poll::Done(Err(e)) => {
                    self.active = None;
                    self.say(e, Tone::Protected);
                }
                Poll::Crashed => {
                    self.active = None;
                    self.say(crashed, Tone::Protected);
                }
            },
        }
    }

    /// Drive detection and backup listing start only when the page is shown.
    fn start_lookups(&mut self, ctx: &egui::Context) {
        #[cfg(test)]
        if self.pinned_volumes {
            self.volumes_stale = false;
        }
        if self.volumes_stale && self.volumes_job.is_none() {
            self.volumes_stale = false;
            let (home, roots) = (self.home.clone(), self.selection.roots.clone());
            match Job::spawn("backup-volumes", ctx.clone(), move |_| {
                volumes::detect(&home, &roots, DETECT_WAIT)
            }) {
                Ok(job) => self.volumes_job = Some(job),
                Err(e) => {
                    self.volumes = Some(Detection::failed(format!(
                        "Drives could not be listed ({e})."
                    )));
                }
            }
        }
        if self.identity_stale && self.identity_job.is_none() {
            self.identity_stale = false;
            if let Some(destination) = self.destination.clone() {
                match Job::spawn("backup-identity", ctx.clone(), move |_| {
                    let found = destination_identity(&destination)
                        .map_err(|e| format!("Could not look at the destination: {e}"));
                    (destination, found)
                }) {
                    Ok(job) => self.identity_job = Some(job),
                    Err(e) => self.say(
                        format!("Could not look at the destination: {e}"),
                        Tone::Protected,
                    ),
                }
            }
        }
        if self.sets_stale && self.sets_job.is_none() && self.active.is_none() {
            self.sets_stale = false;
            let Some(destination) = self.destination.clone() else {
                self.sets.clear();
                return;
            };
            let home = self.home.clone();
            match Job::spawn("backup-sets", ctx.clone(), move |_| {
                read_sets(&home, &destination)
            }) {
                Ok(job) => self.sets_job = Some(job),
                Err(e) => self.say(format!("Could not look for backups: {e}"), Tone::Protected),
            }
        }
    }

    fn volume_for(&self, path: &Path) -> Option<&Volume> {
        self.volumes
            .as_ref()?
            .volumes
            .iter()
            .filter(|v| path.starts_with(&v.mount_point))
            .max_by_key(|v| v.mount_point.components().count())
    }

    fn start_preview(&mut self, ctx: &egui::Context) {
        self.message = None;
        self.preview = None;
        self.last_backup = None;
        let Some(destination) = self.destination.clone() else {
            self.say("Choose where to back up first.", Tone::Review);
            return;
        };
        let volume = self.volume_for(&destination);
        let (space_left, max_file) = (
            volume.map(|v| v.available_space),
            volume.and_then(|v| v.max_file_size),
        );
        let home = self.home.clone();
        let selection = self.selection.clone();
        let generation = self.generation;
        match Job::spawn("backup-preview", ctx.clone(), move |_| {
            // One set per computer and user, named from this computer's id.
            let preview = owner_id(&app_data_dir(&home))
                .map_err(|e| {
                    format!(
                        "RustClean could not read or create this computer's backup identity: {e}. Check that RustClean's own data folder can be written to, then preview again."
                    )
                })
                .and_then(|owner| {
                    let mut request = BackupRequest::new(
                        &home,
                        &destination,
                        &default_set_name(&owner),
                        selection,
                    );
                    request.available_space = space_left;
                    request.max_file_size = max_file;
                    request.owner = Some(owner);
                    rustclean_backup::plan(request).map_err(|e| match e {
                        // The engine's own wording, unchanged.
                        PlanError::OtherOwner => format!(
                            "{e} A backup is named after this computer's RustClean identity. If RustClean's data here was reset, it gets a new identity and can no longer update its old backup, but you can still check it and restore from it."
                        ),
                        PlanError::Owner(why) => format!(
                            "RustClean could not read or create this computer's backup identity: {why}. Check that RustClean's own data folder can be written to, then preview again."
                        ),
                        e => format!("Nothing can be backed up yet: {e}"),
                    })
                })
                .map(|plan| summarise(generation, plan, &home, destination));
            (generation, preview)
        }) {
            Ok(job) => self.preview_job = Some(job),
            Err(e) => self.say(format!("Could not start the preview: {e}"), Tone::Protected),
        }
    }

    fn start_backup(&mut self, ctx: &egui::Context) {
        let Some(preview) = self.preview.take() else {
            return;
        };
        // The folders, an opt-in or the destination changed since this
        // preview was made: what it shows is not what would be copied.
        if preview.generation != self.generation {
            self.say(
                "Your choices changed after the preview. Preview again before backing up.",
                Tone::Review,
            );
            return;
        }
        self.message = None;
        self.last_backup = None;
        let (files, bytes) = (preview.plan.files, preview.plan.bytes_to_copy);
        let plan = preview.plan;
        match Job::spawn("backup", ctx.clone(), move |progress| {
            let report = rustclean_backup::run(&plan, progress);
            let verify = (report.manifest_error.is_none() && report.stopped.is_none()).then(|| {
                progress.step("verify", StepState::Running);
                verify_set(&plan.set_dir, progress).map_err(|e| e.to_string())
            });
            BackupOutcome {
                cancelled: report.stopped == Some(StopReason::Cancelled) || progress.is_cancelled(),
                report,
                verify,
            }
        }) {
            Ok(job) => self.active = Some(Active::Backup { job, files, bytes }),
            Err(e) => self.say(format!("Could not start the backup: {e}"), Tone::Protected),
        }
    }

    fn start_check(&mut self, ctx: &egui::Context, set: &str) {
        let Some(destination) = self.destination.clone() else {
            return;
        };
        self.message = None;
        self.last_check = None;
        let name = set.to_string();
        match Job::spawn("backup-check", ctx.clone(), move |progress| {
            let set = inspect(&destination)
                .into_iter()
                .find(|s| s.name == name)
                .ok_or("That backup is no longer on the drive.")?;
            verify_set(&set.dir, progress).map_err(|e| format!("Could not check the backup: {e}"))
        }) {
            Ok(job) => self.active = Some(Active::Check(job)),
            Err(e) => self.say(format!("Could not start the check: {e}"), Tone::Protected),
        }
    }

    fn start_restore(&mut self, ctx: &egui::Context, d: RestoreDialog) {
        let Some(destination) = self.destination.clone() else {
            return;
        };
        self.message = None;
        self.last_restore = None;
        let home = self.home.clone();
        let bytes = d.bytes;
        match Job::spawn("backup-restore", ctx.clone(), move |progress| {
            let set = inspect(&destination)
                .into_iter()
                .find(|s| s.name == d.set)
                .ok_or("That backup is no longer on the drive.")?;
            let plan = plan_restore(&set, &d.target, d.policy, &home)
                .map_err(|e| format!("Nothing was restored: {e}"))?;
            Ok(restore(&plan, progress))
        }) {
            Ok(job) => self.active = Some(Active::Restore { job, bytes }),
            Err(e) => self.say(format!("Could not start the restore: {e}"), Tone::Protected),
        }
    }

    // ---- selection and destination ----------------------------------------

    /// Applies a change to a copy of the selection and keeps it only if it is
    /// valid and could be saved.
    fn change_selection(
        &mut self,
        change: impl FnOnce(&mut Selection, &Exclusions) -> Result<(), String>,
    ) -> bool {
        let excluded = self.exclusions();
        let mut next = self.selection.clone();
        let saved = change(&mut next, &excluded).and_then(|()| {
            if self.damage.is_some() {
                return Err("Start a new selection first (see the notice above).".into());
            }
            self.store.save(&next, &excluded)
        });
        match saved {
            Ok(()) => {
                self.selection = next;
                self.generation += 1;
                self.preview = None;
                self.recompute_drive_flags();
                true
            }
            Err(e) => {
                self.say(e, Tone::Protected);
                false
            }
        }
    }

    /// What is included on purpose for the current drive only.
    fn current_opt_ins(&self) -> Vec<PathBuf> {
        self.identity
            .as_ref()
            .map(|i| self.selection.opt_ins_for(i).into_iter().collect())
            .unwrap_or_default()
    }

    /// Includes or stops including one item for the current drive.
    fn change_opt_in(&mut self, item: &Path, include: bool) -> bool {
        let settled = self.identity_job.is_none() && !self.identity_stale;
        let Some(identity) = self.identity.clone().filter(|_| settled) else {
            self.say(
                "RustClean is still looking at the destination. Try again in a moment.",
                Tone::Review,
            );
            return false;
        };
        self.change_selection(|s, _| {
            s.set_opt_in(&identity, item, include)
                .map_err(|e| format!("Could not change this item: {e}."))
        })
    }

    fn bind_opt_ins(&mut self, drive: &DestinationIdentity) {
        let excluded = self.exclusions();
        let mut next = self.selection.clone();
        next.bind_pending(drive);
        if next != self.selection {
            match self.store.save(&next, &excluded) {
                Ok(()) => self.selection = next,
                Err(e) => self.say(e, Tone::Protected),
            }
        }
    }

    /// The "not an external drive" flags depend on the picked folders. They
    /// are judged again from the records already read; no disk is read.
    fn recompute_drive_flags(&mut self) {
        #[cfg(test)]
        if self.pinned_volumes {
            return;
        }
        if let Some(d) = &self.volumes
            && !d.records.is_empty()
        {
            self.volumes = Some(d.recomputed(&self.home, &self.selection.roots));
        }
    }

    /// Why `path` cannot be the destination, judged before anything is read
    /// from it. The engine checks again when it plans.
    fn destination_problem(&self, path: &Path) -> Option<String> {
        let ex = Exclusions::new(&self.home, Some(path));
        if let Err(e) = self.selection.validate(&ex) {
            return Some(format!(
                "That destination cannot be used with the folders you picked: {e}. Remove the folder or choose another destination."
            ));
        }
        let resolve = |p: &Path| {
            rustclean_safety::platform::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
        };
        let lower = |p: PathBuf| PathBuf::from(p.to_string_lossy().to_lowercase());
        let dest = lower(resolve(path));
        for root in &self.selection.roots {
            if lower(resolve(root)).starts_with(&dest) {
                return Some(format!(
                    "That destination holds a folder you picked ({}). A backup there would sit among the files it copies. Choose a folder outside your picked folders.",
                    widgets::display_path(root)
                ));
            }
        }
        for own in [ex.app_data(), ex.quarantine()] {
            let own = lower(resolve(own));
            if dest.starts_with(&own) || own.starts_with(&dest) {
                return Some(
                    "That destination is RustClean's own data folder or holds it. Choose another folder."
                        .into(),
                );
            }
        }
        None
    }

    fn add_source(&mut self, path: PathBuf) {
        let added = self.change_selection(|s, ex| {
            s.add_root(&path, ex)
                .map(|_| ())
                .map_err(|e| format!("This folder cannot be backed up: {e}."))
        });
        if added {
            self.message = None;
            self.source_input.clear();
        }
    }

    fn set_destination(&mut self, path: PathBuf) {
        self.dest_input = path.display().to_string();
        if let Some(problem) = self.destination_problem(&path) {
            self.say(problem, Tone::Protected);
            return;
        }
        self.message = None;
        self.destination = Some(path);
        self.identity = None;
        self.identity_stale = true;
        self.generation += 1;
        self.preview = None;
        self.last_backup = None;
        self.last_check = None;
        self.sets.clear();
        self.sets_stale = true;
    }

    // ---- drawing -----------------------------------------------------------

    pub fn ui(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        self.start_lookups(&ctx);
        if self.busy() {
            // Only while something runs; an idle page never repaints.
            ctx.request_repaint_after(REPAINT);
        }
        widgets::page_header(
            ui,
            Some("Protection"),
            "Backup",
            Some(
                "Copy your important folders to a drive you choose, check the copy, and restore from it.",
            ),
        );
        egui::ScrollArea::vertical()
            .id_salt("backup_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                self.notes_ui(ui);
                if self.reset_note {
                    widgets::banner(
                        ui,
                        "Files you had included on purpose were reset when RustClean updated how backups work. Include them again for each drive.",
                        Tone::Info,
                    );
                    if ui.button("Dismiss").clicked() {
                        self.reset_note = false;
                    }
                    ui.add_space(space::S);
                }
                if let Some(d) = &self.damage {
                    let why = d.describe();
                    self.damage_ui(ui, why);
                }
                if let Some((m, tone)) = &self.message {
                    widgets::banner(ui, &widgets::display_text(m), *tone);
                }
                let columns = if ui.available_width() >= 960.0 { 2 } else { 1 };
                widgets::card_grid(ui, 2, columns, space::M, |ui, i| {
                    theme::card(ui).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        if i == 0 {
                            self.sources_ui(ui);
                        } else {
                            self.destination_ui(ui);
                        }
                    });
                });
                theme::card(ui).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    self.preview_ui(ui, &ctx);
                });
                ui.add_space(space::M);
                if self.active.is_some() || self.last_backup.is_some() {
                    theme::card(ui).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        self.run_ui(ui);
                    });
                    ui.add_space(space::M);
                }
                theme::card(ui).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    self.restore_ui(ui, &ctx);
                });
                ui.add_space(space::L);
            });
        self.opt_in_dialog(&ctx);
        self.restore_dialog(&ctx);
    }

    fn notes_ui(&self, ui: &mut Ui) {
        widgets::callout(
            ui,
            &format!(
                "Backups are not encrypted: anyone who can open the drive can read what is on it, so keep it somewhere safe. Only the latest copy is kept: a new backup updates RustClean's own earlier copy and keeps no older versions. Backup never deletes anything, not on your computer and not on the drive, and it never moves files to the {}.",
                widgets::trash_name()
            ),
            Tone::Review,
        );
        ui.add_space(space::M);
    }

    fn damage_ui(&mut self, ui: &mut Ui, why: String) {
        widgets::banner(
            ui,
            &format!(
                "Your saved backup choices are not being used because {why}. Nothing was changed."
            ),
            Tone::Review,
        );
        if ui
            .button("Set the damaged file aside and start a new selection")
            .on_hover_text("Renames the file so it is kept. Nothing is deleted.")
            .clicked()
        {
            let now = std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            match self.store.set_aside(now) {
                Ok(_) => {
                    self.damage = None;
                    self.selection = Selection::default();
                    self.say(
                        "Started a new selection. The old file was kept.",
                        Tone::Safe,
                    );
                }
                Err(e) => self.say(e, Tone::Protected),
            }
        }
        ui.add_space(space::S);
    }

    fn sources_ui(&mut self, ui: &mut Ui) {
        let p = palette(ui);
        widgets::section_header(
            ui,
            "1. What to back up",
            Some(
                "Pick folders. Files that may hold passwords or keys are left out unless you include them one by one.",
            ),
        );
        ui.add_space(space::S);
        let mut remove = None;
        if self.selection.roots.is_empty() {
            ui.label(RichText::new("No folders picked yet.").color(p.muted));
        }
        for root in &self.selection.roots {
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::Label::new(
                        RichText::new(widgets::display_path(root))
                            .monospace()
                            .small(),
                    )
                    .wrap(),
                );
                if ui
                    .small_button("Remove")
                    .on_hover_text("Stops backing this folder up. Nothing is deleted.")
                    .clicked()
                {
                    remove = Some(root.clone());
                }
            });
        }
        ui.add_space(space::S);
        let mut add = None;
        let quick: Vec<PathBuf> = self
            .suggested
            .iter()
            .filter(|s| !self.selection.roots.contains(s))
            .cloned()
            .collect();
        if !quick.is_empty() {
            ui.horizontal_wrapped(|ui| {
                for path in quick {
                    let name = path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    if ui
                        .button(format!("Add {}", widgets::display_text(&name)))
                        .clicked()
                    {
                        add = Some(path);
                    }
                }
            });
        }
        ui.label(
            RichText::new("Or type the path of another folder")
                .small()
                .color(p.muted),
        );
        let edit = ui.add(
            egui::TextEdit::singleline(&mut self.source_input)
                .id_salt("backup_source")
                .hint_text("Folder to back up")
                .desired_width(f32::INFINITY),
        );
        let entered = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        let clicked = ui
            .add_enabled(
                !self.source_input.trim().is_empty(),
                egui::Button::new("Add folder"),
            )
            .clicked();
        if (entered || clicked) && add.is_none() {
            match parse_path(&self.source_input, &self.home) {
                Ok(path) => add = Some(path),
                Err(e) => self.say(e, Tone::Review),
            }
        }
        if let Some(path) = add {
            self.add_source(path);
        }
        if let Some(root) = remove {
            self.change_selection(|s, _| {
                s.remove_root(&root);
                Ok(())
            });
        }
    }

    fn destination_ui(&mut self, ui: &mut Ui) {
        let p = palette(ui);
        widgets::section_header(
            ui,
            "2. Where to back up",
            Some("Pick a drive below, or type any folder. Detection only suggests; you decide."),
        );
        ui.add_space(space::S);
        let mut choose = None;
        let mut refresh = false;
        match (&self.volumes, self.volumes_job.is_some()) {
            (None, true) => loading_state(ui, "Looking for drives…"),
            (Some(d), _) => {
                if let Some(problem) = &d.problem {
                    widgets::callout(ui, problem, Tone::Review);
                } else if d.volumes.is_empty() {
                    ui.label(RichText::new("No drives found.").color(p.muted));
                }
                for v in &d.volumes {
                    let selected = self.destination.as_deref() == Some(v.mount_point.as_path());
                    drive_card(ui, v, selected, || choose = Some(v.mount_point.clone()));
                    ui.add_space(space::XS);
                }
            }
            _ => {}
        }
        if ui
            .add_enabled(
                self.volumes_job.is_none(),
                egui::Button::new("Refresh drives"),
            )
            .clicked()
        {
            refresh = true;
        }
        ui.add_space(space::S);
        ui.label(
            RichText::new("Or type the path of a folder")
                .small()
                .color(p.muted),
        );
        let edit = ui.add(
            egui::TextEdit::singleline(&mut self.dest_input)
                .id_salt("backup_destination")
                .hint_text("Folder to back up to")
                .desired_width(f32::INFINITY),
        );
        let entered = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        let clicked = ui
            .add_enabled(
                !self.dest_input.trim().is_empty(),
                egui::Button::new("Use this folder"),
            )
            .clicked();
        if (entered || clicked) && choose.is_none() {
            match parse_path(&self.dest_input, &self.home) {
                Ok(path) => choose = Some(path),
                Err(e) => self.say(e, Tone::Review),
            }
        }
        if let Some(dest) = &self.destination {
            ui.add_space(space::S);
            ui.add(
                egui::Label::new(
                    RichText::new(format!("Backing up to: {}", widgets::display_path(dest)))
                        .strong(),
                )
                .wrap(),
            );
            if let Some(v) = self.volume_for(dest) {
                if let Some(warn) = v.not_external {
                    widgets::callout(ui, warn, Tone::Review);
                }
                for note in &v.notes {
                    widgets::callout(ui, note, Tone::Info);
                }
            }
        }
        if let Some(path) = choose {
            self.set_destination(path);
        }
        if refresh {
            self.volumes_stale = true;
            self.volumes = None;
        }
    }

    fn preview_ui(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        let p = palette(ui);
        widgets::section_header(
            ui,
            "3. What will be backed up",
            Some(
                "A look before anything is copied. Nothing is written to the drive until you press the backup button.",
            ),
        );
        ui.add_space(space::S);
        let ready = !self.selection.roots.is_empty() && self.destination.is_some();
        let idle = self.active.is_none() && self.preview_job.is_none();
        let mut preview_now = false;
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(ready && idle, egui::Button::new("Preview"))
                .on_hover_text("Reads the folders and the drive. Writes nothing to the drive.")
                .clicked()
            {
                preview_now = true;
            }
            if !ready {
                ui.label(
                    RichText::new("Pick at least one folder and a destination.").color(p.muted),
                );
            }
        });
        if preview_now {
            self.start_preview(ctx);
        }
        if self.preview_job.is_some() {
            loading_state(ui, "Reading folders…");
        }
        let mut stop = None;
        let identity_ready =
            self.identity.is_some() && self.identity_job.is_none() && !self.identity_stale;
        let unusable = self
            .identity
            .as_ref()
            .is_some_and(|i| i.drive == DriveId::Unusable);
        if unusable {
            widgets::callout(
                ui,
                "This drive's backup identity file is damaged or is a link, so RustClean cannot tie items included on purpose to it. The backup runs without any of them, and they cannot be included here until that is fixed.",
                Tone::Review,
            );
        }
        let included = self.current_opt_ins();
        if !included.is_empty() {
            ui.add_space(space::S);
            ui.label(
                RichText::new(format!(
                    "Included on purpose for this drive ({})",
                    included.len()
                ))
                .strong(),
            );
            ui.add(
                egui::Label::new(
                    RichText::new(
                        "These may hold passwords or keys and are copied without encryption. They apply to this drive only: another drive asks again. A folder here includes everything under it, now and later.",
                    )
                    .small()
                    .color(p.muted),
                )
                .wrap(),
            );
            for item in &included {
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::Label::new(
                            RichText::new(widgets::display_path(item))
                                .monospace()
                                .small(),
                        )
                        .wrap(),
                    );
                    if ui.small_button("Stop including").clicked() {
                        stop = Some(item.clone());
                    }
                });
            }
        }
        if let Some(item) = stop {
            self.change_opt_in(&item, false);
        }
        let mut include = None;
        let mut start = false;
        if let Some(pv) = &self.preview {
            ui.add_space(space::S);
            let stale = self.destination.as_deref() != Some(pv.destination.as_path());
            if stale {
                widgets::callout(ui, "The destination changed. Preview again.", Tone::Review);
            }
            ui.add(
                egui::Label::new(
                    RichText::new(format!(
                        "{} · {} to copy",
                        files(pv.plan.files),
                        format_bytes(pv.plan.bytes_to_copy)
                    ))
                    .size(size::HEADING)
                    .strong(),
                )
                .wrap(),
            );
            ui.horizontal_wrapped(|ui| {
                widgets::pill(ui, format!("{} new", pv.new), Tone::Info);
                widgets::pill(ui, format!("{} changed", pv.changed), Tone::Info);
                widgets::pill(
                    ui,
                    format!("{} already in the backup", pv.unchanged),
                    Tone::Safe,
                );
                if pv.links > 0 {
                    widgets::pill(ui, format!("{} links noted", pv.links), Tone::Unknown);
                }
            });
            if pv.links > 0 {
                ui.add(
                    egui::Label::new(
                        RichText::new(
                            "Links (shortcuts) are noted in the backup but never followed or recreated.",
                        )
                        .small()
                        .color(p.muted),
                    )
                    .wrap(),
                );
            }
            for (path, why) in pv.unavailable.iter().take(MAX_LISTED) {
                widgets::callout(
                    ui,
                    &format!(
                        "{} could not be read: {}",
                        widgets::display_path(path),
                        widgets::display_text(why)
                    ),
                    Tone::Review,
                );
            }
            if !pv.skipped.is_empty() {
                ui.add_space(space::S);
                ui.label(RichText::new(format!("Will be skipped ({})", pv.skipped.len())).strong());
                for (name, why) in pv.skipped.iter().take(MAX_LISTED) {
                    skipped_row(
                        ui,
                        &widgets::display_text(name),
                        &widgets::display_text(why),
                    );
                }
                more(ui, pv.skipped.len());
            }
            ui.add_space(space::S);
            let header = format!("Not backed up ({})", pv.left_out.len());
            egui::CollapsingHeader::new(RichText::new(header).strong())
                .id_salt("backup_not_backed_up")
                .default_open(true)
                .show(ui, |ui| {
                    if pv.left_out.is_empty() {
                        ui.label(RichText::new("Nothing was left out.").color(p.muted));
                    }
                    for item in pv.left_out.iter().take(MAX_LISTED) {
                        ui.add(
                            egui::Label::new(
                                RichText::new(widgets::display_path(&item.path))
                                    .monospace()
                                    .small(),
                            )
                            .wrap(),
                        );
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!(
                                    "Left out. Reason: {}",
                                    widgets::display_text(&item.reason)
                                ))
                                .small()
                                .color(p.muted),
                            )
                            .wrap(),
                        );
                        if item.opt_in
                            && !unusable
                            && identity_ready
                            && ui
                                .small_button("Include this item…")
                                .on_hover_text("Asks you to confirm first.")
                                .clicked()
                        {
                            include = Some((item.path.clone(), item.reason.clone(), item.covers));
                        }
                        ui.add_space(space::XS);
                    }
                    more(ui, pv.left_out.len());
                });
            ui.add_space(space::M);
            let count = files(pv.plan.files);
            let can = idle && !stale && !pv.plan.items.is_empty();
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(can, theme::primary_button(ui, &format!("Back up {count}")))
                    .on_hover_text(
                        "Copies files to the drive and then checks every copy. Nothing is deleted.",
                    )
                    .clicked()
                {
                    start = true;
                }
            });
        }
        if let Some((path, reason, covers)) = include {
            self.opt_in = Some(OptInDialog {
                path,
                reason,
                covers,
                understood: false,
            });
        }
        if start {
            self.start_backup(ctx);
        }
    }

    fn run_ui(&mut self, ui: &mut Ui) {
        let p = palette(ui);
        widgets::section_header(ui, "Backup", None);
        ui.add_space(space::S);
        if let Some(Active::Backup {
            job,
            files: total_files,
            bytes,
        }) = &self.active
        {
            let verifying = job
                .progress
                .steps()
                .iter()
                .any(|(id, s)| *id == "verify" && *s == StepState::Running);
            if verifying {
                ui.label("Checking every copy against the original…");
                ui.add(egui::ProgressBar::new(0.0).animate(true));
            } else {
                let done = job.progress.bytes();
                let shown = if *bytes > 0 {
                    fraction(done, *bytes)
                } else {
                    fraction(job.progress.items(), *total_files as u64)
                };
                ui.label(format!(
                    "Copying… {} of {} files · {} of {}",
                    job.progress.items().min(*total_files as u64),
                    total_files,
                    format_bytes(done.min(*bytes)),
                    format_bytes(*bytes)
                ));
                ui.add(egui::ProgressBar::new(shown).show_percentage());
            }
            if ui
                .button("Cancel")
                .on_hover_text("Stops after the current file. Files already copied stay.")
                .clicked()
            {
                job.progress.cancel();
            }
        }
        if let Some(out) = &self.last_backup {
            let shown = ui.scope(|ui| backup_result_ui(ui, out, p));
            if std::mem::take(&mut self.scroll_backup) {
                shown.response.scroll_to_me(Some(egui::Align::TOP));
            }
        }
    }

    fn restore_ui(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        let p = palette(ui);
        widgets::section_header(
            ui,
            "Restore",
            Some(
                "Copies files from a backup into a new folder. Nothing already on your computer is replaced.",
            ),
        );
        ui.add_space(space::S);
        if self.destination.is_none() {
            ui.label(
                RichText::new("Choose a destination above to see the backups on it.")
                    .color(p.muted),
            );
            return;
        }
        if self.sets_job.is_some() {
            loading_state(ui, "Looking for backups…");
        }
        if self.sets.is_empty() && self.sets_job.is_none() {
            ui.label(
                RichText::new("No RustClean backup found at this destination.").color(p.muted),
            );
        }
        let idle = self.active.is_none();
        let none_mine = !self.sets.is_empty()
            && !self
                .sets
                .iter()
                .any(|s| matches!(&s.info, Ok(i) if i.owner == Whose::Mine));
        if none_mine && self.sets_job.is_none() {
            widgets::callout(
                ui,
                "The backups here were made by another computer or user, or before this computer's current RustClean identity (for example after RustClean's data was reset). They stay on the drive and can still be checked and restored. A new backup goes to a new set and never changes them.",
                Tone::Info,
            );
        }
        let mut check = None;
        let mut ask = None;
        let mut bad_path = None;
        for set in &self.sets {
            match &set.info {
                Err(why) => {
                    widgets::callout(
                        ui,
                        &format!(
                            "The backup \"{}\" cannot be used: {}",
                            widgets::display_text(&set.name),
                            widgets::display_text(why)
                        ),
                        Tone::Protected,
                    );
                }
                Ok(info) => {
                    ui.label(
                        RichText::new(format!(
                            "Backup \"{}\" · {}",
                            widgets::display_text(&set.name),
                            when(info.created)
                        ))
                        .strong(),
                    );
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "{} · {}",
                                files(info.files),
                                format_bytes(info.bytes)
                            ))
                            .color(p.text2),
                        );
                        if info.complete {
                            widgets::pill(ui, "Complete", Tone::Safe);
                        } else {
                            widgets::pill(ui, "Not complete", Tone::Review);
                        }
                        match info.owner {
                            Whose::Mine => widgets::pill(ui, "This computer's backup", Tone::Info),
                            Whose::Other => widgets::pill(
                                ui,
                                "Another computer or user (restore only)",
                                Tone::Unknown,
                            ),
                            Whose::Older => {
                                widgets::pill(ui, "Older backup (restore only)", Tone::Unknown)
                            }
                        };
                    });
                    if info.links > 0 {
                        ui.label(
                            RichText::new(format!(
                                "{} noted in the backup are not recreated when restoring.",
                                widgets::count(info.links as u64, "link")
                            ))
                            .small()
                            .color(p.muted),
                        );
                    }
                    if info.owner != Whose::Mine {
                        ui.add(
                            egui::Label::new(
                                RichText::new(
                                    "RustClean never writes to this backup from here. You can check it and restore from it. If RustClean's data on this computer was reset, it has a new identity and can no longer update its old backup.",
                                )
                                .small()
                                .color(p.muted),
                            )
                            .wrap(),
                        );
                    }
                    ui.horizontal_wrapped(|ui| {
                        if ui
                            .add_enabled(idle, egui::Button::new("Check this backup"))
                            .on_hover_text(
                                "Reads every copy and compares it with its original fingerprint. Writes nothing.",
                            )
                            .clicked()
                        {
                            check = Some(set.name.clone());
                        }
                    });
                    ui.add_space(space::S);
                    ui.label(
                        RichText::new("Restore into this new folder")
                            .small()
                            .color(p.muted),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.restore_input)
                            .id_salt("backup_restore_folder")
                            .desired_width(f32::INFINITY),
                    );
                    ui.label(
                        RichText::new("If a file already exists there")
                            .small()
                            .color(p.muted),
                    );
                    ui.radio_value(
                        &mut self.policy,
                        ConflictPolicy::Skip,
                        "Skip it and leave the existing file alone (default)",
                    );
                    ui.radio_value(
                        &mut self.policy,
                        ConflictPolicy::KeepBoth,
                        "Keep both: restore with \" (restored)\" added to the name",
                    );
                    ui.horizontal_wrapped(|ui| {
                        if ui
                            .add_enabled(
                                idle && !self.restore_input.trim().is_empty(),
                                egui::Button::new("Restore…"),
                            )
                            .on_hover_text("Asks you to confirm first.")
                            .clicked()
                        {
                            match parse_path(&self.restore_input, &self.home) {
                                Ok(target) => {
                                    ask = Some(RestoreDialog {
                                        set: set.name.clone(),
                                        target,
                                        policy: self.policy,
                                        files: info.files,
                                        bytes: info.bytes,
                                    });
                                }
                                Err(e) => bad_path = Some(e),
                            }
                        }
                    });
                }
            }
            ui.add_space(space::S);
        }
        if let Some(e) = bad_path {
            self.say(e, Tone::Review);
        }
        if let Some(name) = check {
            self.start_check(ctx, &name);
        }
        if ask.is_some() {
            self.restore_dialog = ask;
        }
        match &self.active {
            Some(Active::Check(_)) => loading_state(ui, "Checking the backup…"),
            Some(Active::Restore { job, bytes }) => {
                ui.label(format!(
                    "Restoring… {} of {}",
                    format_bytes(job.progress.bytes().min(*bytes)),
                    format_bytes(*bytes)
                ));
                ui.add(
                    egui::ProgressBar::new(fraction(job.progress.bytes(), *bytes))
                        .show_percentage(),
                );
                if ui.button("Cancel").clicked() {
                    job.progress.cancel();
                }
            }
            _ => {}
        }
        if let Some(report) = &self.last_check {
            check_result_ui(ui, report);
        }
        if let Some(report) = &self.last_restore {
            let shown = ui.scope(|ui| restore_result_ui(ui, report));
            if std::mem::take(&mut self.scroll_restore) {
                shown.response.scroll_to_me(Some(egui::Align::TOP));
            }
        }
    }

    fn opt_in_dialog(&mut self, ctx: &egui::Context) {
        let Some(d) = &mut self.opt_in else { return };
        let modal = dialog::show(ctx, egui::Id::new("backup_opt_in"), 520.0, |ui| {
            dialog::title(ui, "Include this item in the backup?");
            ui.add(
                egui::Label::new(
                    RichText::new(widgets::display_path(&d.path))
                        .monospace()
                        .strong(),
                )
                .wrap(),
            );
            ui.add(
                egui::Label::new(format!(
                    "RustClean left it out. Reason: {}",
                    widgets::display_text(&d.reason)
                ))
                .wrap(),
            );
            ui.add_space(space::S);
            ui.add(egui::Label::new(RichText::new(covers_text(d.covers)).strong()).wrap());
            ui.add(
                egui::Label::new(
                    "It is included for this drive only. If you back up to another drive, RustClean asks again.",
                )
                .wrap(),
            );
            ui.add_space(space::S);
            widgets::callout(
                ui,
                "It may contain passwords, keys, logins or private databases. Backups are not encrypted, so anyone who gets the drive could read this item. Include it only if the drive stays somewhere safe.",
                Tone::Review,
            );
            ui.add_space(space::S);
            ui.checkbox(
                &mut d.understood,
                "I understand it will be copied without encryption",
            );
            ui.add_space(space::S);
            let mut answer = None;
            ui.horizontal_wrapped(|ui| {
                if ui.button("Cancel").clicked() {
                    answer = Some(false);
                }
                if ui
                    .add_enabled(d.understood, theme::primary_button(ui, "Include this item"))
                    .clicked()
                {
                    answer = Some(true);
                }
            });
            answer
        });
        match modal.inner {
            Some(true) => {
                if let Some(d) = self.opt_in.take()
                    && self.change_opt_in(&d.path, true)
                {
                    self.start_preview(ctx);
                }
            }
            Some(false) => self.opt_in = None,
            None if modal.should_close() => self.opt_in = None,
            None => {}
        }
    }

    fn restore_dialog(&mut self, ctx: &egui::Context) {
        let Some(d) = &self.restore_dialog else {
            return;
        };
        let modal = dialog::show(ctx, egui::Id::new("backup_restore"), 520.0, |ui| {
            dialog::title(ui, "Restore into a new folder?");
            ui.add(
                egui::Label::new(
                    RichText::new(format!(
                        "{} · {} will be copied into:",
                        files(d.files),
                        format_bytes(d.bytes)
                    ))
                    .strong(),
                )
                .wrap(),
            );
            ui.add(
                egui::Label::new(RichText::new(widgets::display_path(&d.target)).monospace())
                    .wrap(),
            );
            let policy = match d.policy {
                ConflictPolicy::Skip => "Files that already exist there are skipped.",
                ConflictPolicy::KeepBoth => {
                    "Files that already exist there are kept, and the restored copy gets \" (restored)\" added to its name."
                }
            };
            ui.add(egui::Label::new(policy).wrap());
            ui.add(
                egui::Label::new(
                    "Nothing is replaced and nothing is deleted. Each file is checked before it is placed.",
                )
                .wrap(),
            );
            ui.add_space(space::S);
            let mut answer = None;
            ui.horizontal_wrapped(|ui| {
                if ui.button("Cancel").clicked() {
                    answer = Some(false);
                }
                if ui.add(theme::primary_button(ui, "Restore")).clicked() {
                    answer = Some(true);
                }
            });
            answer
        });
        match modal.inner {
            Some(true) => {
                if let Some(d) = self.restore_dialog.take() {
                    self.start_restore(ctx, d);
                }
            }
            Some(false) => self.restore_dialog = None,
            None if modal.should_close() => self.restore_dialog = None,
            None => {}
        }
    }
}

fn more(ui: &mut Ui, total: usize) {
    if total > MAX_LISTED {
        ui.label(
            RichText::new(format!("and {} more not shown", total - MAX_LISTED))
                .small()
                .color(palette(ui).muted),
        );
    }
}

fn skipped_row(ui: &mut Ui, name: &str, why: &str) {
    ui.add(egui::Label::new(RichText::new(name).monospace().small()).wrap());
    if !why.is_empty() {
        ui.add(egui::Label::new(RichText::new(why).small().color(palette(ui).muted)).wrap());
    }
}

/// One suggested drive. `choose` runs when the user picks it.
fn drive_card(ui: &mut Ui, v: &Volume, selected: bool, choose: impl FnOnce()) {
    let p = palette(ui);
    egui::Frame::new()
        .stroke(egui::Stroke::new(
            1.0,
            if selected { p.accent } else { p.border },
        ))
        .corner_radius(egui::CornerRadius::same(theme::radius::CONTROL))
        .inner_margin(egui::Margin::same(space::M as i8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            let name = if v.name.is_empty() {
                v.mount_point.display().to_string()
            } else {
                v.name.clone()
            };
            ui.add(egui::Label::new(RichText::new(widgets::display_text(&name)).strong()).wrap());
            ui.add(
                egui::Label::new(
                    RichText::new(format!(
                        "{} · {} · {} free",
                        widgets::display_path(&v.mount_point),
                        widgets::display_text(&v.file_system),
                        format_bytes(v.available_space)
                    ))
                    .small()
                    .color(p.muted),
                )
                .wrap(),
            );
            ui.horizontal_wrapped(|ui| {
                if v.removable {
                    widgets::pill(ui, "Removable", Tone::Info);
                }
                if v.not_external.is_some() {
                    widgets::pill(ui, "Not an external drive", Tone::Review);
                }
                if selected {
                    widgets::pill(ui, "Selected", Tone::Safe);
                }
            });
            if let Some(why) = v.not_external {
                ui.add(egui::Label::new(RichText::new(why).small().color(p.text2)).wrap());
            }
            for note in &v.notes {
                ui.add(egui::Label::new(RichText::new(note).small().color(p.text2)).wrap());
            }
            if !selected && ui.button("Use this drive").clicked() {
                choose();
            }
        });
}

fn stop_text(stop: &StopReason) -> String {
    match stop {
        StopReason::Cancelled => "The backup was cancelled. Files already copied stay on the drive; run it again to finish.".into(),
        StopReason::Destination(why) => format!(
            "The backup stopped because of the drive: {}. Files already copied stay; run it again to finish.",
            widgets::display_text(why)
        ),
    }
}

fn pairs(ui: &mut Ui, title: &str, items: &[(String, String)]) {
    if items.is_empty() {
        return;
    }
    ui.add_space(space::XS);
    ui.label(RichText::new(format!("{title} ({})", items.len())).strong());
    for (name, why) in items.iter().take(MAX_LISTED) {
        skipped_row(
            ui,
            &widgets::display_text(name),
            &widgets::display_text(why),
        );
    }
    more(ui, items.len());
}

fn backup_result_ui(ui: &mut Ui, out: &BackupOutcome, p: &Palette) {
    let r = &out.report;
    let verified = matches!(&out.verify, Some(Ok(v)) if v.is_clean());
    let (headline, tone) = if r.stopped.is_some() || r.manifest_error.is_some() {
        ("The backup did not finish.", Tone::Protected)
    } else if !r.conflicts.is_empty() || !r.failed.is_empty() || !r.complete {
        (
            "The backup finished, but some items were not copied.",
            Tone::Review,
        )
    } else if verified {
        ("Backup complete and checked.", Tone::Safe)
    } else {
        (
            "The backup finished, but the check found a problem.",
            Tone::Protected,
        )
    };
    widgets::banner(ui, headline, tone);
    ui.label(format!(
        "{} copied ({}) · {} already up to date · {} links noted",
        files(r.copied.len()),
        format_bytes(r.bytes_copied),
        r.unchanged,
        r.symlinks_recorded
    ));
    if let Some(stop) = &r.stopped {
        widgets::callout(ui, &stop_text(stop), Tone::Review);
    }
    if let Some(e) = &r.manifest_error {
        error(
            ui,
            &format!(
                "The backup's index could not be written, so this backup cannot be used: {}",
                widgets::display_text(e)
            ),
        );
    }
    if let Some(e) = &r.log_error {
        ui.label(
            RichText::new(format!(
                "The backup log entry could not be written: {}",
                widgets::display_text(e)
            ))
            .small()
            .color(p.muted),
        );
    }
    match &out.verify {
        Some(Ok(v)) => {
            if out.cancelled {
                ui.label("The check was cancelled before it finished.");
            }
            check_result_ui(ui, v);
        }
        Some(Err(e)) => error(
            ui,
            &format!("The check could not run: {}", widgets::display_text(e)),
        ),
        None => {
            ui.label(
                RichText::new("The copies were not checked because the backup did not finish.")
                    .color(p.muted),
            );
        }
    }
    pairs(ui, "Not copied: something else is there", &r.conflicts);
    pairs(ui, "Not copied: failed", &r.failed);
    if !r.too_large.is_empty() {
        ui.add_space(space::XS);
        ui.label(
            RichText::new(format!(
                "Too large for this drive's file system ({})",
                r.too_large.len()
            ))
            .strong(),
        );
        for name in r.too_large.iter().take(MAX_LISTED) {
            skipped_row(ui, &widgets::display_text(name), "");
        }
        more(ui, r.too_large.len());
    }
    if !r.not_backed_up.is_empty() {
        ui.label(
            RichText::new(format!(
                "{} left out on purpose; see \"Not backed up\" in the preview.",
                files(r.not_backed_up.len())
            ))
            .small()
            .color(p.muted),
        );
    }
}

fn check_result_ui(ui: &mut Ui, v: &VerifyReport) {
    if v.is_clean() {
        widgets::callout(
            ui,
            &format!(
                "Checked {}: every copy matches its original fingerprint.",
                files(v.checked)
            ),
            Tone::Safe,
        );
        return;
    }
    widgets::callout(
        ui,
        &format!(
            "Checked {}: {} missing, {} changed, {} could not be read.",
            files(v.checked),
            v.missing.len(),
            v.mismatched.len(),
            v.problems.len()
        ),
        Tone::Protected,
    );
    let named = |names: &[String]| -> Vec<(String, String)> {
        names.iter().map(|n| (n.clone(), String::new())).collect()
    };
    pairs(ui, "Missing from the backup", &named(&v.missing));
    pairs(ui, "Does not match what was copied", &named(&v.mismatched));
    pairs(ui, "Could not be read", &v.problems);
}

fn restore_result_ui(ui: &mut Ui, r: &RestoreReport) {
    let (headline, tone) = match (&r.stopped, r.is_complete()) {
        (Some(_), _) => ("The restore did not finish.", Tone::Protected),
        (None, true) => ("Restore complete.", Tone::Safe),
        (None, false) => (
            "The restore finished, but some items were not restored.",
            Tone::Review,
        ),
    };
    widgets::banner(ui, headline, tone);
    ui.label(format!(
        "{} restored · {} already there with the same contents · {} kept next to an existing file",
        files(r.restored.len()),
        r.already_present.len(),
        r.kept_both.len()
    ));
    match &r.stopped {
        Some(RestoreStop::Cancelled) => {
            widgets::callout(
                ui,
                "The restore was cancelled. What was restored stays; run it again to finish.",
                Tone::Review,
            );
        }
        Some(RestoreStop::Destination(why)) => {
            widgets::callout(
                ui,
                &format!("The restore stopped: {}.", widgets::display_text(why)),
                Tone::Review,
            );
        }
        None => {}
    }
    pairs(ui, "Skipped: a file was already there", &r.conflicts);
    pairs(ui, "Failed", &r.failed);
    pairs(ui, "Refused for safety", &r.rejected);
    if !r.symlinks_not_restored.is_empty() {
        ui.label(
            RichText::new(format!(
                "{} in the backup were not recreated.",
                widgets::count(r.symlinks_not_restored.len() as u64, "link")
            ))
            .small()
            .color(palette(ui).muted),
        );
    }
}

#[cfg(test)]
impl BackupPage {
    /// Shows prepared drives without reading this machine's.
    pub fn set_volumes_for_test(&mut self, volumes: Vec<Volume>) {
        self.volumes = Some(Detection {
            volumes,
            records: Vec::new(),
            problem: None,
        });
        self.volumes_job = None;
        self.volumes_stale = false;
        self.pinned_volumes = true;
    }

    pub fn pick_for_test(&mut self, sources: &[PathBuf], destination: &Path) {
        for s in sources {
            self.add_source(s.clone());
        }
        self.set_destination(destination.to_path_buf());
    }

    /// Runs every started job to the end.
    pub fn settle_for_test(&mut self, ctx: &egui::Context) {
        let start = std::time::Instant::now();
        loop {
            self.poll_jobs();
            self.start_lookups(ctx);
            if !self.busy() || start.elapsed() > Duration::from_secs(60) {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    pub fn preview_for_test(&mut self, ctx: &egui::Context) {
        self.start_preview(ctx);
        self.settle_for_test(ctx);
    }

    pub fn back_up_for_test(&mut self, ctx: &egui::Context) {
        self.start_backup(ctx);
        self.settle_for_test(ctx);
    }

    pub fn restore_for_test(&mut self, ctx: &egui::Context, target: &Path, policy: ConflictPolicy) {
        self.start_restore(
            ctx,
            RestoreDialog {
                set: self
                    .sets
                    .first()
                    .map_or_else(|| "Latest".to_string(), |s| s.name.clone()),
                target: target.to_path_buf(),
                policy,
                files: 0,
                bytes: 0,
            },
        );
        self.settle_for_test(ctx);
    }

    pub fn open_opt_in_for_test(&mut self, open: bool) {
        self.opt_in = open
            .then(|| {
                self.preview
                    .as_ref()
                    .and_then(|p| p.left_out.iter().find(|l| l.opt_in))
                    .map(|l| OptInDialog {
                        path: l.path.clone(),
                        reason: l.reason.clone(),
                        covers: l.covers,
                        understood: false,
                    })
            })
            .flatten();
    }

    pub fn open_restore_for_test(&mut self, open: bool) {
        self.restore_dialog = open
            .then(|| {
                self.sets.first().and_then(|s| {
                    s.info.as_ref().ok().map(|i| RestoreDialog {
                        set: s.name.clone(),
                        target: new_restore_folder(&self.home),
                        policy: ConflictPolicy::Skip,
                        files: i.files,
                        bytes: i.bytes,
                    })
                })
            })
            .flatten();
    }

    /// Confirms the opt-in dialog as the user would after ticking the box.
    pub fn confirm_opt_in_for_test(&mut self, ctx: &egui::Context) {
        if let Some(d) = self.opt_in.take() {
            let path = d.path;
            if self.change_opt_in(&path, true) {
                self.start_preview(ctx);
            }
        }
    }

    pub fn left_out_for_test(&self) -> Vec<(PathBuf, bool)> {
        self.preview
            .as_ref()
            .map(|p| {
                p.left_out
                    .iter()
                    .map(|l| (l.path.clone(), l.opt_in))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn opt_ins_for_test(&self) -> Vec<PathBuf> {
        self.current_opt_ins()
    }

    pub fn last_backup_for_test(&self) -> Option<&BackupReport> {
        self.last_backup.as_ref().map(|o| &o.report)
    }

    pub fn last_verify_clean_for_test(&self) -> Option<bool> {
        match self.last_backup.as_ref()?.verify.as_ref()? {
            Ok(v) => Some(v.is_clean()),
            Err(_) => Some(false),
        }
    }

    pub fn last_restore_for_test(&self) -> Option<&RestoreReport> {
        self.last_restore.as_ref()
    }

    pub fn message_for_test(&self) -> Option<&str> {
        self.message.as_ref().map(|(m, _)| m.as_str())
    }

    pub fn sets_for_test(&self) -> usize {
        self.sets.len()
    }

    /// "mine", "other" or "older" for each set listed on the drive.
    pub fn set_owners_for_test(&self) -> Vec<&'static str> {
        self.sets
            .iter()
            .filter_map(|s| s.info.as_ref().ok())
            .map(|i| match i.owner {
                Whose::Mine => "mine",
                Whose::Other => "other",
                Whose::Older => "older",
            })
            .collect()
    }

    pub fn start_lookups_for_test(&mut self, ctx: &egui::Context) {
        self.start_lookups(ctx);
    }

    pub fn identity_path_for_test(&self) -> Option<PathBuf> {
        self.identity.as_ref().map(|i| i.path.clone())
    }

    pub fn reset_note_for_test(&self) -> bool {
        self.reset_note
    }

    pub fn destination_set_for_test(&self) -> bool {
        self.destination.is_some()
    }

    pub fn preview_ready_for_test(&self) -> bool {
        self.preview.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_paths_must_be_complete() {
        let home = Path::new("/home/a");
        assert!(parse_path("", home).is_err());
        assert!(parse_path("   ", home).is_err());
        assert!(parse_path("relative/dir", home).is_err());
        assert!(parse_path("../up", home).is_err());
        #[cfg(unix)]
        {
            assert_eq!(
                parse_path(" /mnt/usb ", home).unwrap(),
                Path::new("/mnt/usb")
            );
            assert_eq!(
                parse_path("~/Documents", home).unwrap(),
                home.join("Documents")
            );
            assert_eq!(parse_path("~", home).unwrap(), home);
        }
    }

    #[test]
    fn the_default_restore_folder_is_new() {
        let t = tempfile::tempdir().unwrap();
        let home = rustclean_safety::platform::canonicalize(t.path()).unwrap();
        let first = new_restore_folder(&home);
        assert!(!first.exists());
        std::fs::create_dir(&first).unwrap();
        let second = new_restore_folder(&home);
        assert_ne!(first, second);
        assert!(!second.exists());
        std::fs::create_dir(home.join("Documents")).unwrap();
        let in_documents = new_restore_folder(&home);
        assert_eq!(
            in_documents.parent(),
            Some(home.join("Documents").as_path())
        );
        assert!(!in_documents.exists());
    }

    #[test]
    fn an_opt_in_says_how_much_it_covers_and_that_later_files_count() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("keys");
        std::fs::create_dir_all(dir.join("deep")).unwrap();
        std::fs::write(dir.join("a"), b"1").unwrap();
        std::fs::write(dir.join("deep/b"), b"2").unwrap();
        assert_eq!(
            covers(&dir),
            Covers::Folder {
                files: 2,
                capped: false
            }
        );
        assert_eq!(covers(&dir.join("a")), Covers::File);
        assert_eq!(covers(&dir.join("missing")), Covers::Unknown);
        let text = covers_text(covers(&dir));
        assert!(text.contains("2 files") && text.contains("added under it later"));
        assert!(covers_text(Covers::File).contains("one file"));
    }

    #[test]
    fn progress_fractions_stay_in_range() {
        assert_eq!(fraction(5, 0), 0.0);
        assert_eq!(fraction(50, 10), 1.0);
        assert_eq!(fraction(5, 10), 0.5);
    }
}
