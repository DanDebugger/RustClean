//! Reversible removal.
//!
//! RustClean never unlinks files directly. A removal either moves the file
//! to the user's Trash (via `NSFileManager`, so Finder's "Put Back" logic and
//! Trash emptying apply) or into a RustClean quarantine session that can be
//! restored with [`restore_quarantine`].

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{ProtectionRules, platform, starts_with_ci};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum RemovalMethod {
    /// Move to the user's Trash (recoverable from Finder).
    #[default]
    Trash,
    /// Move into RustClean's quarantine directory (recoverable via RustClean).
    Quarantine,
}

impl RemovalMethod {
    pub fn label(self) -> &'static str {
        match self {
            RemovalMethod::Trash => "Move to Trash",
            RemovalMethod::Quarantine => "Move to RustClean quarantine",
        }
    }
}

#[derive(Debug, Error)]
pub enum RemovalError {
    #[error("could not move to Trash: {0}")]
    Trash(String),
    #[error("destination already exists in quarantine: {0}")]
    QuarantineCollision(PathBuf),
    #[error("file is on a different volume than the quarantine directory")]
    CrossDevice,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Performs the actual (reversible) removal of a single, already validated
/// file. Implementations must not perform validation themselves; that is
/// the cleaner's job.
pub trait Remover: Send + Sync {
    fn method(&self) -> RemovalMethod;

    /// Removes `path`. Returns the new location if it is known.
    fn remove(&self, path: &Path) -> Result<Option<PathBuf>, RemovalError>;
}

/// Moves files to the user's Trash using `NSFileManager`.
pub struct TrashRemover {
    ctx: trash::TrashContext,
}

impl TrashRemover {
    pub fn new() -> Self {
        #[allow(unused_mut)]
        let mut ctx = trash::TrashContext::default();
        #[cfg(target_os = "macos")]
        {
            use trash::macos::{DeleteMethod, TrashContextExtMacos};
            // NSFileManager does not need Finder automation permission.
            ctx.set_delete_method(DeleteMethod::NsFileManager);
        }
        // Linux: freedesktop.org Trash spec; Windows: Recycle Bin.
        Self { ctx }
    }
}

impl Default for TrashRemover {
    fn default() -> Self {
        Self::new()
    }
}

impl Remover for TrashRemover {
    fn method(&self) -> RemovalMethod {
        RemovalMethod::Trash
    }

    fn remove(&self, path: &Path) -> Result<Option<PathBuf>, RemovalError> {
        self.ctx
            .delete(path)
            .map(|()| None)
            .map_err(|e| RemovalError::Trash(e.to_string()))
    }
}

/// One quarantined file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManifestEntry {
    pub original: PathBuf,
    pub quarantined: PathBuf,
    pub size: u64,
    pub quarantined_at_unix: u64,
}

const MANIFEST: &str = "manifest.jsonl";

/// Moves files into a quarantine session directory, recording each move in
/// an append-only manifest.
pub struct QuarantineRemover {
    session_dir: PathBuf,
    manifest: Mutex<fs::File>,
}

impl QuarantineRemover {
    /// Creates a new session under `<base>/Quarantine/<timestamp>-<pid>`.
    pub fn new_session(base: &Path) -> std::io::Result<Self> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let session_dir =
            base.join("Quarantine")
                .join(format!("{}-{}", now.as_secs(), std::process::id()));
        Self::open(session_dir)
    }

    /// Opens (or creates) a specific session directory.
    pub fn open(session_dir: PathBuf) -> std::io::Result<Self> {
        platform::create_private_dir(&session_dir)?;
        let manifest = platform::open_private_append(&session_dir.join(MANIFEST))?;
        Ok(Self {
            session_dir,
            manifest: Mutex::new(manifest),
        })
    }

    pub fn session_dir(&self) -> &Path {
        &self.session_dir
    }

    fn destination_for(&self, original: &Path) -> PathBuf {
        // Mirror the original absolute path beneath `files/`.
        let relative: PathBuf = original
            .components()
            .filter(|c| matches!(c, Component::Normal(_)))
            .collect();
        self.session_dir.join("files").join(relative)
    }
}

impl Remover for QuarantineRemover {
    fn method(&self) -> RemovalMethod {
        RemovalMethod::Quarantine
    }

    fn remove(&self, path: &Path) -> Result<Option<PathBuf>, RemovalError> {
        self.remove_inner(path, &mut || {})
    }
}

impl QuarantineRemover {
    /// `before_rollback` runs just before a failed manifest write is undone;
    /// tests use it to occupy the original path deterministically.
    fn remove_inner(
        &self,
        path: &Path,
        before_rollback: &mut dyn FnMut(),
    ) -> Result<Option<PathBuf>, RemovalError> {
        let dest = self.destination_for(path);
        // Fast path; the no-replace move below is the real guard.
        if fs::symlink_metadata(&dest).is_ok() {
            return Err(RemovalError::QuarantineCollision(dest));
        }
        if let Some(parent) = dest.parent() {
            platform::create_private_dir(parent)?;
        }
        let size = fs::symlink_metadata(path).map(|m| m.len()).unwrap_or(0);

        // Hold the manifest lock across the move so the manifest never lags
        // behind what is actually in quarantine.
        let mut manifest = self.manifest.lock().unwrap_or_else(|p| p.into_inner());
        platform::rename_no_replace(path, &dest).map_err(|e| match e.kind() {
            std::io::ErrorKind::CrossesDevices => RemovalError::CrossDevice,
            std::io::ErrorKind::AlreadyExists => RemovalError::QuarantineCollision(dest.clone()),
            _ => RemovalError::Io(e),
        })?;
        let entry = ManifestEntry {
            original: path.to_path_buf(),
            quarantined: dest.clone(),
            size,
            quarantined_at_unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        };
        let mut line = serde_json::to_string(&entry).map_err(std::io::Error::other)?;
        line.push('\n');
        if let Err(e) = manifest
            .write_all(line.as_bytes())
            .and_then(|()| manifest.sync_data())
        {
            // Without a manifest entry the file could not be restored by
            // RustClean; undo the move rather than orphan it.
            // Never replace: if something took the original path meanwhile,
            // the file stays in quarantine (unrecorded) and is reported.
            before_rollback();
            if let Err(undo) = platform::rename_no_replace(&dest, path) {
                tracing::warn!(
                    "could not undo quarantine move {} -> {}: {undo}",
                    path.display(),
                    dest.display()
                );
                return Err(RemovalError::Io(std::io::Error::other(format!(
                    "manifest write failed ({e}) and the file could not be put back ({undo}); \
                     it remains at {}",
                    dest.display()
                ))));
            }
            return Err(RemovalError::Io(e));
        }
        Ok(Some(dest))
    }
}

#[derive(Debug, Default)]
pub struct RestoreReport {
    pub restored: Vec<PathBuf>,
    /// Original location is occupied again; the quarantined copy was kept.
    pub conflicts: Vec<PathBuf>,
    pub missing: Vec<PathBuf>,
    pub failed: Vec<(PathBuf, String)>,
}

/// Restores every file recorded in a quarantine session's manifest to its
/// original location. Never overwrites an existing file.
///
/// The manifest is treated as untrusted: an entry is restored only if its
/// quarantined copy is a regular file genuinely inside this session (no
/// `..`), and its original location is absolute, normalised and not
/// protected. A tampered manifest therefore cannot be used to drop files
/// into protected places.
pub fn restore_quarantine(
    session_dir: &Path,
    rules: &ProtectionRules,
) -> std::io::Result<RestoreReport> {
    restore_inner(session_dir, rules, &mut |_| {})
}

/// Resolves `parent` through its nearest existing ancestor (following
/// symlinks) and re-appends the not-yet-existing tail, without creating
/// anything.
fn resolve_through_existing(parent: &Path) -> std::io::Result<PathBuf> {
    let mut tail = Vec::new();
    let mut cur = parent;
    loop {
        match platform::canonicalize(cur) {
            Ok(mut resolved) => {
                resolved.extend(tail.iter().rev());
                return Ok(resolved);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let (Some(name), Some(up)) = (cur.file_name(), cur.parent()) else {
                    return Err(e);
                };
                tail.push(name.to_owned());
                cur = up;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Walks the directories strictly below `home` on the way to `parent`, from
/// the top and without following links, up to the deepest one that exists.
/// Returns the first one that is a symlink.
///
/// Links at or above `home` (such as macOS `/var` -> `/private/var`) are not
/// examined: they are part of how the user's home is reached, not something a
/// later change inside the home can introduce. A `parent` outside `home` is
/// not examined either.
fn link_below_home(home: &Path, parent: &Path) -> std::io::Result<Option<PathBuf>> {
    if !starts_with_ci(parent, home) {
        return Ok(None);
    }
    // Walk `parent`'s own components, not `home` plus the rest: the prefix
    // matched ignoring case, and on a case-sensitive file system `home`'s
    // spelling could name a different folder from the one the restore will
    // write into.
    let skip = home.components().count();
    let mut cur = PathBuf::new();
    for (i, component) in parent.components().enumerate() {
        cur.push(component);
        if i < skip {
            continue;
        }
        match fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => return Ok(Some(cur)),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        }
    }
    Ok(None)
}

const LINK_ON_PATH: &str = "a folder on its path is now a link";

/// `before_move` runs with the original path right before the no-replace
/// move; tests use it to create a file in that window.
fn restore_inner(
    session_dir: &Path,
    rules: &ProtectionRules,
    before_move: &mut dyn FnMut(&Path),
) -> std::io::Result<RestoreReport> {
    let file = fs::File::open(session_dir.join(MANIFEST))?;
    let mut report = RestoreReport::default();
    let no_dots = |p: &Path| {
        !p.components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    };
    for line in BufReader::new(file).lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let entry: ManifestEntry = match serde_json::from_str(&line) {
            Ok(e) => e,
            Err(e) => {
                report
                    .failed
                    .push((PathBuf::new(), format!("corrupt manifest line: {e}")));
                continue;
            }
        };
        if !(entry.quarantined.starts_with(session_dir) && no_dots(&entry.quarantined)) {
            report
                .failed
                .push((entry.original, "manifest entry outside session".into()));
            continue;
        }
        if !(entry.original.is_absolute() && no_dots(&entry.original)) {
            report.failed.push((
                entry.original,
                "original path is not absolute and normalised".into(),
            ));
            continue;
        }
        if let Some(reason) = rules.protection_reason(&entry.original) {
            report
                .failed
                .push((entry.original, format!("refused: protected ({reason})")));
            continue;
        }
        match fs::symlink_metadata(&entry.quarantined) {
            Err(_) => {
                report.missing.push(entry.original);
                continue;
            }
            Ok(m) if !m.file_type().is_file() => {
                report.failed.push((
                    entry.original,
                    "quarantined item is not a regular file".into(),
                ));
                continue;
            }
            Ok(_) => {}
        }
        if fs::symlink_metadata(&entry.original).is_ok() {
            report.conflicts.push(entry.original);
            continue;
        }
        let (Some(parent), Some(name)) = (entry.original.parent(), entry.original.file_name())
        else {
            report
                .failed
                .push((entry.original, "original path has no parent or name".into()));
            continue;
        };
        // Refuse before creating anything if a folder on the way (inside the
        // home) has become a link: restoring would write somewhere the user
        // never had this file. The item stays in quarantine.
        match link_below_home(rules.home(), parent) {
            Ok(None) => {}
            Ok(Some(_)) => {
                report.failed.push((entry.original, LINK_ON_PATH.into()));
                continue;
            }
            Err(e) => {
                report.failed.push((entry.original, e.to_string()));
                continue;
            }
        }
        // A symlinked ancestor can lead into a protected folder even though
        // the lexical path does not. Check where the path really resolves
        // before creating anything, and again once the parent exists.
        let protected = |dir: &Path| rules.protection_reason(&dir.join(name));
        match resolve_through_existing(parent) {
            Ok(resolved) => {
                if let Some(reason) = protected(&resolved) {
                    report
                        .failed
                        .push((entry.original, format!("refused: protected ({reason})")));
                    continue;
                }
            }
            Err(e) => {
                report.failed.push((entry.original, e.to_string()));
                continue;
            }
        }
        let canonical_parent =
            match fs::create_dir_all(parent).and_then(|()| platform::canonicalize(parent)) {
                Ok(p) => p,
                Err(e) => {
                    report.failed.push((entry.original, e.to_string()));
                    continue;
                }
            };
        if let Some(reason) = protected(&canonical_parent) {
            report
                .failed
                .push((entry.original, format!("refused: protected ({reason})")));
            continue;
        }
        let target = canonical_parent.join(name);
        before_move(&entry.original);
        // Narrow the window for a folder swapped for a link since the first
        // check.
        match link_below_home(rules.home(), parent) {
            Ok(None) => {}
            Ok(Some(_)) => {
                report.failed.push((entry.original, LINK_ON_PATH.into()));
                continue;
            }
            Err(e) => {
                report.failed.push((entry.original, e.to_string()));
                continue;
            }
        }
        match platform::rename_no_replace(&entry.quarantined, &target) {
            Ok(()) => report.restored.push(entry.original),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                report.conflicts.push(entry.original);
            }
            Err(e) => report.failed.push((entry.original, e.to_string())),
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(base: &Path) -> ProtectionRules {
        ProtectionRules::for_home(base.join("home"))
    }

    #[test]
    fn tampered_manifest_cannot_restore_into_protected_or_escape() {
        let tmp = tempfile::tempdir().unwrap();
        let base = platform::canonicalize(tmp.path()).unwrap();
        let home = base.join("home");
        let session = base.join("q");
        let q = QuarantineRemover::open(session.clone()).unwrap();
        let payload = session.join("files/payload");
        fs::create_dir_all(payload.parent().unwrap()).unwrap();
        fs::write(&payload, b"x").unwrap();
        let evil = [
            ManifestEntry {
                original: home.join(".ssh/authorized_keys"),
                quarantined: payload.clone(),
                size: 1,
                quarantined_at_unix: 0,
            },
            ManifestEntry {
                original: base.join("anywhere"),
                quarantined: session.join("../outside"),
                size: 1,
                quarantined_at_unix: 0,
            },
            ManifestEntry {
                original: PathBuf::from("relative/path"),
                quarantined: payload.clone(),
                size: 1,
                quarantined_at_unix: 0,
            },
        ];
        {
            let mut f = q.manifest.lock().unwrap();
            for e in &evil {
                writeln!(f, "{}", serde_json::to_string(e).unwrap()).unwrap();
            }
        }
        let report = restore_quarantine(&session, &ProtectionRules::for_home(&home)).unwrap();
        assert!(report.restored.is_empty(), "{report:?}");
        assert_eq!(report.failed.len(), 3, "{report:?}");
        assert!(!home.join(".ssh/authorized_keys").exists());
        assert!(payload.exists());
    }

    #[cfg(unix)]
    #[test]
    fn manifest_and_session_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let session = tmp.path().join("q");
        let _q = QuarantineRemover::open(session.clone()).unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&session), 0o700);
        assert_eq!(mode(&session.join(MANIFEST)), 0o600);
    }

    #[test]
    fn quarantine_moves_and_restores() {
        let tmp = tempfile::tempdir().unwrap();
        let base = platform::canonicalize(tmp.path()).unwrap();
        let src_dir = base.join("cache/sub");
        fs::create_dir_all(&src_dir).unwrap();
        let file = src_dir.join("blob");
        fs::write(&file, b"hello").unwrap();

        let q = QuarantineRemover::open(base.join("q/session")).unwrap();
        let dest = q.remove(&file).unwrap().unwrap();
        assert!(!file.exists());
        assert_eq!(fs::read(&dest).unwrap(), b"hello");

        let report = restore_quarantine(q.session_dir(), &rules(&base)).unwrap();
        assert_eq!(report.restored, vec![file.clone()]);
        assert_eq!(fs::read(&file).unwrap(), b"hello");
        assert!(!dest.exists());
    }

    #[test]
    fn restore_never_overwrites() {
        let tmp = tempfile::tempdir().unwrap();
        let base = platform::canonicalize(tmp.path()).unwrap();
        let file = base.join("blob");
        fs::write(&file, b"old").unwrap();
        let q = QuarantineRemover::open(base.join("q")).unwrap();
        let dest = q.remove(&file).unwrap().unwrap();
        fs::write(&file, b"new").unwrap();

        let report = restore_quarantine(q.session_dir(), &rules(&base)).unwrap();
        assert_eq!(report.conflicts, vec![file.clone()]);
        assert_eq!(fs::read(&file).unwrap(), b"new");
        assert_eq!(fs::read(&dest).unwrap(), b"old");
    }

    #[test]
    fn restore_race_does_not_overwrite_file_created_before_move() {
        let tmp = tempfile::tempdir().unwrap();
        let base = platform::canonicalize(tmp.path()).unwrap();
        let file = base.join("blob");
        fs::write(&file, b"old").unwrap();
        let q = QuarantineRemover::open(base.join("q")).unwrap();
        let dest = q.remove(&file).unwrap().unwrap();

        let report = restore_inner(q.session_dir(), &rules(&base), &mut |orig| {
            fs::write(orig, b"new").unwrap();
        })
        .unwrap();
        assert_eq!(report.conflicts, vec![file.clone()], "{report:?}");
        assert!(report.restored.is_empty() && report.failed.is_empty());
        assert_eq!(fs::read(&file).unwrap(), b"new");
        assert_eq!(fs::read(&dest).unwrap(), b"old");
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_ancestor_into_protected_folder_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let base = platform::canonicalize(tmp.path()).unwrap();
        let ssh = base.join("home/.ssh");
        fs::create_dir_all(&ssh).unwrap();
        std::os::unix::fs::symlink(&ssh, base.join("link")).unwrap();
        let original = base.join("link/sub/file");

        let session = base.join("q");
        let q = QuarantineRemover::open(session.clone()).unwrap();
        let payload = session.join("files/payload");
        fs::create_dir_all(payload.parent().unwrap()).unwrap();
        fs::write(&payload, b"x").unwrap();
        let entry = ManifestEntry {
            original: original.clone(),
            quarantined: payload.clone(),
            size: 1,
            quarantined_at_unix: 0,
        };
        writeln!(
            q.manifest.lock().unwrap(),
            "{}",
            serde_json::to_string(&entry).unwrap()
        )
        .unwrap();

        let report = restore_quarantine(&session, &rules(&base)).unwrap();
        assert!(report.restored.is_empty(), "{report:?}");
        assert_eq!(report.failed.len(), 1, "{report:?}");
        assert!(report.failed[0].1.contains("protected"), "{report:?}");
        assert_eq!(fs::read_dir(&ssh).unwrap().count(), 0, "wrote into .ssh");
        assert!(payload.exists());
    }

    #[test]
    fn rollback_never_replaces_file_created_at_original() {
        let tmp = tempfile::tempdir().unwrap();
        let base = platform::canonicalize(tmp.path()).unwrap();
        let file = base.join("blob");
        fs::write(&file, b"old").unwrap();
        let q = QuarantineRemover::open(base.join("q")).unwrap();
        // Make the manifest write fail so the move is rolled back.
        *q.manifest.lock().unwrap() = fs::File::open(q.session_dir().join(MANIFEST)).unwrap();

        let err = q
            .remove_inner(&file, &mut || fs::write(&file, b"new").unwrap())
            .unwrap_err();
        assert!(matches!(err, RemovalError::Io(_)), "{err:?}");
        assert_eq!(fs::read(&file).unwrap(), b"new");
        let dest = q.destination_for(&file);
        assert_eq!(fs::read(dest).unwrap(), b"old");
    }

    #[test]
    fn rollback_restores_when_original_is_free() {
        let tmp = tempfile::tempdir().unwrap();
        let base = platform::canonicalize(tmp.path()).unwrap();
        let file = base.join("blob");
        fs::write(&file, b"old").unwrap();
        let q = QuarantineRemover::open(base.join("q")).unwrap();
        *q.manifest.lock().unwrap() = fs::File::open(q.session_dir().join(MANIFEST)).unwrap();
        assert!(q.remove(&file).is_err());
        assert_eq!(fs::read(&file).unwrap(), b"old");
    }

    #[test]
    fn quarantine_refuses_collision() {
        let tmp = tempfile::tempdir().unwrap();
        let base = platform::canonicalize(tmp.path()).unwrap();
        let file = base.join("blob");
        let q = QuarantineRemover::open(base.join("q")).unwrap();
        fs::write(&file, b"1").unwrap();
        q.remove(&file).unwrap();
        fs::write(&file, b"2").unwrap();
        assert!(matches!(
            q.remove(&file),
            Err(RemovalError::QuarantineCollision(_))
        ));
        assert!(file.exists());
    }

    // ---- restore / quarantine edge cases ----

    /// Appends a manifest entry for `original` whose payload holds `content`.
    fn inject(q: &QuarantineRemover, original: &Path, tag: &str, content: &[u8]) -> PathBuf {
        let payload = q.session_dir().join("files").join(format!("payload-{tag}"));
        fs::create_dir_all(payload.parent().unwrap()).unwrap();
        fs::write(&payload, content).unwrap();
        let entry = ManifestEntry {
            original: original.to_path_buf(),
            quarantined: payload.clone(),
            size: content.len() as u64,
            quarantined_at_unix: 0,
        };
        writeln!(
            q.manifest.lock().unwrap(),
            "{}",
            serde_json::to_string(&entry).unwrap()
        )
        .unwrap();
        payload
    }

    fn setup() -> (tempfile::TempDir, PathBuf, QuarantineRemover) {
        let tmp = tempfile::tempdir().unwrap();
        let base = platform::canonicalize(tmp.path()).unwrap();
        let q = QuarantineRemover::open(base.join("q")).unwrap();
        (tmp, base, q)
    }

    #[test]
    fn restore_onto_directory_is_a_conflict_before_move() {
        let (_t, base, q) = setup();
        let original = base.join("thing");
        let payload = inject(&q, &original, "a", b"data");
        fs::create_dir(&original).unwrap();
        fs::write(original.join("inner"), b"keep").unwrap();
        let r = restore_quarantine(q.session_dir(), &rules(&base)).unwrap();
        assert_eq!(r.conflicts, vec![original.clone()], "{r:?}");
        assert!(r.restored.is_empty() && r.failed.is_empty());
        assert_eq!(fs::read(original.join("inner")).unwrap(), b"keep");
        assert_eq!(fs::read(&payload).unwrap(), b"data");
    }

    #[test]
    fn restore_directory_appearing_in_race_window_is_a_conflict() {
        let (_t, base, q) = setup();
        let original = base.join("thing");
        let payload = inject(&q, &original, "a", b"data");
        let r = restore_inner(q.session_dir(), &rules(&base), &mut |o| {
            fs::create_dir(o).unwrap();
            fs::write(o.join("inner"), b"keep").unwrap();
        })
        .unwrap();
        assert_eq!(r.conflicts, vec![original.clone()], "{r:?}");
        assert!(r.restored.is_empty() && r.failed.is_empty());
        assert_eq!(fs::read(original.join("inner")).unwrap(), b"keep");
        assert!(!original.join("payload-a").exists());
        assert_eq!(fs::read(&payload).unwrap(), b"data");
    }

    #[cfg(unix)]
    #[test]
    fn restore_onto_dangling_symlink_is_kept() {
        let (_t, base, q) = setup();
        let original = base.join("link");
        let payload = inject(&q, &original, "a", b"data");
        std::os::unix::fs::symlink(base.join("nowhere"), &original).unwrap();
        let r = restore_quarantine(q.session_dir(), &rules(&base)).unwrap();
        assert_eq!(r.conflicts, vec![original.clone()], "{r:?}");
        assert_eq!(fs::read_link(&original).unwrap(), base.join("nowhere"));
        assert!(!base.join("nowhere").exists(), "wrote through the symlink");
        assert_eq!(fs::read(&payload).unwrap(), b"data");
    }

    #[cfg(unix)]
    #[test]
    fn restore_dangling_symlink_in_race_window_is_kept() {
        let (_t, base, q) = setup();
        let original = base.join("link");
        let payload = inject(&q, &original, "a", b"data");
        let r = restore_inner(q.session_dir(), &rules(&base), &mut |o| {
            std::os::unix::fs::symlink(base.join("nowhere"), o).unwrap();
        })
        .unwrap();
        assert_eq!(r.conflicts, vec![original.clone()], "{r:?}");
        assert_eq!(fs::read_link(&original).unwrap(), base.join("nowhere"));
        assert!(!base.join("nowhere").exists(), "wrote through the symlink");
        assert_eq!(fs::read(&payload).unwrap(), b"data");
    }

    #[cfg(unix)]
    #[test]
    fn restore_symlink_to_existing_file_in_race_window_is_not_followed() {
        let (_t, base, q) = setup();
        let original = base.join("link");
        let victim = base.join("victim");
        fs::write(&victim, b"precious").unwrap();
        let payload = inject(&q, &original, "a", b"data");
        let r = restore_inner(q.session_dir(), &rules(&base), &mut |o| {
            std::os::unix::fs::symlink(&victim, o).unwrap();
        })
        .unwrap();
        assert_eq!(r.conflicts, vec![original.clone()], "{r:?}");
        assert_eq!(fs::read(&victim).unwrap(), b"precious");
        assert_eq!(fs::read_link(&original).unwrap(), victim);
        assert_eq!(fs::read(&payload).unwrap(), b"data");
    }

    /// A folder under home that became a link to another unprotected folder
    /// after the cleanup: restore refuses, creates nothing and keeps the item.
    #[cfg(unix)]
    #[test]
    fn restore_through_symlinked_ancestor_to_unprotected_folder_is_refused() {
        let (_t, base, q) = setup();
        let home = base.join("home");
        let outside = base.join("outside");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, home.join("link")).unwrap();
        let original = home.join("link/sub/file");
        let payload = inject(&q, &original, "a", b"data");
        let manifest_before = fs::read(q.session_dir().join(MANIFEST)).unwrap();
        let r = restore_quarantine(q.session_dir(), &rules(&base)).unwrap();
        assert!(r.restored.is_empty() && r.conflicts.is_empty(), "{r:?}");
        assert_eq!(r.failed.len(), 1, "{r:?}");
        assert_eq!(r.failed[0].1, LINK_ON_PATH);
        assert_eq!(
            fs::read_dir(&outside).unwrap().count(),
            0,
            "wrote through link"
        );
        assert_eq!(fs::read(&payload).unwrap(), b"data");
        assert_eq!(
            fs::read(q.session_dir().join(MANIFEST)).unwrap(),
            manifest_before
        );
    }

    /// The real flow: quarantine a file, then swap its folder for a link.
    #[cfg(unix)]
    #[test]
    fn folder_replaced_by_link_after_quarantine_is_refused() {
        let (_t, base, q) = setup();
        let home = base.join("home");
        let outside = base.join("outside");
        fs::create_dir_all(home.join("proj/sub")).unwrap();
        fs::create_dir(&outside).unwrap();
        let file = home.join("proj/sub/file");
        fs::write(&file, b"data").unwrap();
        let dest = q.remove(&file).unwrap().unwrap();
        fs::rename(home.join("proj"), home.join("proj_old")).unwrap();
        std::os::unix::fs::symlink(&outside, home.join("proj")).unwrap();
        let r = restore_quarantine(q.session_dir(), &rules(&base)).unwrap();
        assert!(r.restored.is_empty(), "{r:?}");
        assert_eq!(r.failed.len(), 1, "{r:?}");
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
        assert_eq!(fs::read(&dest).unwrap(), b"data");
    }

    /// Same, but the swap happens after the first check (race window).
    #[cfg(unix)]
    #[test]
    fn folder_replaced_by_link_in_race_window_is_refused() {
        let (_t, base, q) = setup();
        let home = base.join("home");
        let outside = base.join("outside");
        fs::create_dir_all(home.join("proj")).unwrap();
        fs::create_dir(&outside).unwrap();
        let file = home.join("proj/file");
        fs::write(&file, b"data").unwrap();
        let dest = q.remove(&file).unwrap().unwrap();
        let r = restore_inner(q.session_dir(), &rules(&base), &mut |_| {
            fs::rename(home.join("proj"), home.join("proj_old")).unwrap();
            std::os::unix::fs::symlink(&outside, home.join("proj")).unwrap();
        })
        .unwrap();
        assert!(r.restored.is_empty(), "{r:?}");
        assert_eq!(r.failed.len(), 1, "{r:?}");
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
        assert_eq!(fs::read(&dest).unwrap(), b"data");
    }

    /// A link above home (like macOS /var -> /private/var) is fine. The other
    /// fixtures already reach their paths through that macOS link only before
    /// canonicalising, so this builds one explicitly.
    #[cfg(unix)]
    #[test]
    fn symlink_above_home_still_restores() {
        let (_t, base, q) = setup();
        fs::create_dir_all(base.join("real/home/proj")).unwrap();
        std::os::unix::fs::symlink(base.join("real"), base.join("via")).unwrap();
        let home = base.join("via/home");
        let original = home.join("proj/file");
        let payload = inject(&q, &original, "a", b"data");
        let r = restore_quarantine(q.session_dir(), &ProtectionRules::for_home(&home)).unwrap();
        assert_eq!(r.restored, vec![original], "{r:?}");
        assert_eq!(fs::read(base.join("real/home/proj/file")).unwrap(), b"data");
        assert!(!payload.exists());
    }

    /// Home itself being a link (reached as `~` through it) is fine.
    #[cfg(unix)]
    #[test]
    fn home_itself_a_symlink_still_restores() {
        let (_t, base, q) = setup();
        fs::create_dir_all(base.join("real_home/proj")).unwrap();
        std::os::unix::fs::symlink(base.join("real_home"), base.join("home")).unwrap();
        let original = base.join("home/proj/file");
        inject(&q, &original, "a", b"data");
        let r = restore_quarantine(q.session_dir(), &rules(&base)).unwrap();
        assert_eq!(r.restored, vec![original], "{r:?}");
        assert_eq!(fs::read(base.join("real_home/proj/file")).unwrap(), b"data");
    }

    /// Restores one injected entry and asserts it was refused for a link,
    /// that nothing was created at `outside`, and that the item is kept.
    #[cfg(unix)]
    fn assert_link_refused(
        q: &QuarantineRemover,
        rules: &ProtectionRules,
        original: &Path,
        outside: &Path,
    ) {
        let payload = inject(q, original, "a", b"data");
        let manifest_before = fs::read(q.session_dir().join(MANIFEST)).unwrap();
        let r = restore_quarantine(q.session_dir(), rules).unwrap();
        assert!(r.restored.is_empty() && r.conflicts.is_empty(), "{r:?}");
        assert_eq!(r.failed.len(), 1, "{r:?}");
        assert!(
            r.failed[0].1 == LINK_ON_PATH || r.failed[0].1.contains("protected"),
            "{r:?}"
        );
        assert_eq!(fs::read_dir(outside).unwrap().count(), 0, "wrote through");
        assert_eq!(fs::read(&payload).unwrap(), b"data");
        assert_eq!(
            fs::read(q.session_dir().join(MANIFEST)).unwrap(),
            manifest_before
        );
    }

    #[cfg(unix)]
    #[test]
    fn link_at_depth_one_two_and_deepest_existing_is_refused() {
        for (link_rel, original_rel) in [
            ("l1", "l1/a/b/c/file"),
            ("a/l2", "a/l2/b/c/file"),
            ("a/b/c/deep", "a/b/c/deep/file"),
        ] {
            let (_t, base, q) = setup();
            let home = base.join("home");
            let outside = base.join("outside");
            fs::create_dir_all(home.join("a/b/c")).unwrap();
            fs::create_dir(&outside).unwrap();
            std::os::unix::fs::symlink(&outside, home.join(link_rel)).unwrap();
            let original = home.join(original_rel);
            assert_link_refused(&q, &rules(&base), &original, &outside);
        }
    }

    #[cfg(unix)]
    #[test]
    fn link_that_is_the_parent_itself_is_refused() {
        let (_t, base, q) = setup();
        let home = base.join("home");
        let outside = base.join("outside");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, home.join("parent")).unwrap();
        assert_link_refused(&q, &rules(&base), &home.join("parent/file"), &outside);
    }

    #[cfg(unix)]
    #[test]
    fn dangling_link_as_ancestor_is_refused_and_target_not_created() {
        let (_t, base, q) = setup();
        let home = base.join("home");
        fs::create_dir_all(&home).unwrap();
        std::os::unix::fs::symlink(base.join("nowhere"), home.join("dangle")).unwrap();
        let original = home.join("dangle/sub/file");
        let payload = inject(&q, &original, "a", b"data");
        let r = restore_quarantine(q.session_dir(), &rules(&base)).unwrap();
        assert_eq!(r.failed.len(), 1, "{r:?}");
        assert_eq!(r.failed[0].1, LINK_ON_PATH, "{r:?}");
        assert!(
            !base.join("nowhere").exists(),
            "created through dangling link"
        );
        assert_eq!(fs::read(&payload).unwrap(), b"data");
    }

    #[cfg(unix)]
    #[test]
    fn link_to_protected_folder_below_home_is_failed_and_creates_nothing() {
        let (_t, base, q) = setup();
        let home = base.join("home");
        let ssh = home.join(".ssh");
        fs::create_dir_all(&ssh).unwrap();
        std::os::unix::fs::symlink(&ssh, home.join("proj")).unwrap();
        assert_link_refused(&q, &rules(&base), &home.join("proj/new/file"), &ssh);
    }

    #[cfg(unix)]
    #[test]
    fn real_folders_below_home_with_link_sibling_still_restore() {
        let (_t, base, q) = setup();
        let home = base.join("home");
        fs::create_dir_all(home.join("a")).unwrap();
        std::os::unix::fs::symlink(base.join("elsewhere"), home.join("sib")).unwrap();
        let original = home.join("a/new/file");
        inject(&q, &original, "a", b"data");
        let r = restore_quarantine(q.session_dir(), &rules(&base)).unwrap();
        assert_eq!(r.restored, vec![original.clone()], "{r:?}");
        assert_eq!(fs::read(&original).unwrap(), b"data");
    }

    /// Original outside home: the link walk does not apply (documented), the
    /// protection check still does, and nothing panics.
    #[cfg(unix)]
    #[test]
    fn original_outside_home_skips_link_walk_but_keeps_protection() {
        let (_t, base, q) = setup();
        let outside = base.join("outside");
        fs::create_dir_all(base.join("home")).unwrap();
        fs::create_dir(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, base.join("link")).unwrap();
        assert_eq!(
            link_below_home(&base.join("home"), &base.join("link/sub")).unwrap(),
            None
        );
        // Relative-looking and root parents must not panic.
        assert_eq!(
            link_below_home(&base.join("home"), Path::new("/")).unwrap(),
            None
        );
        // Protected target still refused.
        let home = base.join("home");
        let original = home.join(".ssh/x");
        fs::create_dir_all(home.join(".ssh")).unwrap();
        let payload = inject(&q, &original, "p", b"d");
        let r = restore_quarantine(q.session_dir(), &rules(&base)).unwrap();
        assert!(
            r.failed.iter().any(|(_, m)| m.contains("protected")),
            "{r:?}"
        );
        assert!(payload.exists());
        // Outside home and not protected: restores (current documented behaviour).
        let o2 = base.join("plain/file");
        inject(&q, &o2, "q", b"d2");
        let r = restore_quarantine(q.session_dir(), &rules(&base)).unwrap();
        assert!(r.restored.contains(&o2), "{r:?}");
    }

    #[cfg(unix)]
    #[test]
    fn home_with_trailing_slash_still_detects_link() {
        let (_t, base, q) = setup();
        let home = base.join("home");
        let outside = base.join("outside");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, home.join("link")).unwrap();
        let slashed = PathBuf::from(format!("{}/", home.display()));
        assert_link_refused(
            &q,
            &ProtectionRules::for_home(&slashed),
            &home.join("link/file"),
            &outside,
        );
    }

    /// On a case-insensitive volume the configured home may differ in case
    /// from the manifest's path; the link check must not be skipped.
    #[cfg(unix)]
    #[test]
    fn home_case_mismatch_does_not_skip_link_check() {
        let (_t, base, q) = setup();
        fs::write(base.join("probe"), b"").unwrap();
        if !base.join("PROBE").exists() {
            eprintln!("skipped: volume is case-sensitive");
            return;
        }
        let home = base.join("home");
        let outside = base.join("outside");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, home.join("link")).unwrap();
        // Rules say HOME, manifest says home.
        let r = ProtectionRules::for_home(base.join("HOME"));
        assert_link_refused(&q, &r, &home.join("link/file"), &outside);
    }

    #[cfg(unix)]
    #[test]
    fn home_case_mismatch_other_direction_does_not_skip_link_check() {
        let (_t, base, q) = setup();
        fs::write(base.join("probe"), b"").unwrap();
        if !base.join("PROBE").exists() {
            eprintln!("skipped: volume is case-sensitive");
            return;
        }
        let home = base.join("home");
        let outside = base.join("outside");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, home.join("link")).unwrap();
        // Manifest says HOME/LINK/file, rules say home.
        let r = rules(&base);
        assert_link_refused(&q, &r, &base.join("HOME/LINK/file"), &outside);
    }

    #[cfg(unix)]
    #[test]
    fn restore_does_not_overwrite_through_symlinked_ancestor() {
        let (_t, base, q) = setup();
        let outside = base.join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("file"), b"existing").unwrap();
        std::os::unix::fs::symlink(&outside, base.join("link")).unwrap();
        let original = base.join("link/file");
        inject(&q, &original, "a", b"data");
        let r = restore_quarantine(q.session_dir(), &rules(&base)).unwrap();
        assert_eq!(r.conflicts, vec![original], "{r:?}");
        assert_eq!(fs::read(outside.join("file")).unwrap(), b"existing");
    }

    #[test]
    fn restore_with_missing_quarantined_copy_is_reported_missing() {
        let (_t, base, q) = setup();
        let original = base.join("gone");
        let payload = inject(&q, &original, "a", b"data");
        fs::remove_file(&payload).unwrap();
        let before = fs::read(q.session_dir().join(MANIFEST)).unwrap();
        let r = restore_quarantine(q.session_dir(), &rules(&base)).unwrap();
        assert_eq!(r.missing, vec![original.clone()], "{r:?}");
        assert!(r.restored.is_empty() && r.failed.is_empty() && r.conflicts.is_empty());
        assert!(!original.exists());
        assert_eq!(fs::read(q.session_dir().join(MANIFEST)).unwrap(), before);
    }

    #[test]
    fn two_entries_for_same_original_second_conflicts() {
        let (_t, base, q) = setup();
        let original = base.join("dup");
        let p1 = inject(&q, &original, "a", b"first");
        let p2 = inject(&q, &original, "b", b"second");
        let r = restore_quarantine(q.session_dir(), &rules(&base)).unwrap();
        assert_eq!(r.restored, vec![original.clone()], "{r:?}");
        assert_eq!(r.conflicts, vec![original.clone()], "{r:?}");
        assert_eq!(fs::read(&original).unwrap(), b"first");
        assert!(!p1.exists());
        assert_eq!(fs::read(&p2).unwrap(), b"second");
    }

    /// Only meaningful on a case-insensitive volume (default APFS); skipped
    /// (returns early) elsewhere.
    #[test]
    fn restore_case_insensitive_collision_is_a_conflict() {
        let (_t, base, q) = setup();
        fs::write(base.join("probe"), b"").unwrap();
        if !base.join("PROBE").exists() {
            eprintln!("skipped: volume is case-sensitive");
            return;
        }
        fs::write(base.join("a.txt"), b"existing").unwrap();
        let original = base.join("A.txt");
        let payload = inject(&q, &original, "a", b"data");
        let r = restore_quarantine(q.session_dir(), &rules(&base)).unwrap();
        assert_eq!(r.conflicts, vec![original.clone()], "{r:?}");
        assert_eq!(fs::read(base.join("a.txt")).unwrap(), b"existing");
        assert_eq!(fs::read(&payload).unwrap(), b"data");
    }

    #[test]
    fn restore_case_insensitive_race_is_a_conflict() {
        let (_t, base, q) = setup();
        fs::write(base.join("probe"), b"").unwrap();
        if !base.join("PROBE").exists() {
            eprintln!("skipped: volume is case-sensitive");
            return;
        }
        let original = base.join("A.txt");
        let payload = inject(&q, &original, "a", b"data");
        let r = restore_inner(q.session_dir(), &rules(&base), &mut |_| {
            fs::write(base.join("a.txt"), b"existing").unwrap();
        })
        .unwrap();
        assert_eq!(r.conflicts, vec![original], "{r:?}");
        assert_eq!(fs::read(base.join("a.txt")).unwrap(), b"existing");
        assert_eq!(fs::read(&payload).unwrap(), b"data");
    }

    /// NFC original vs NFD file on disk. Only meaningful where the volume
    /// treats the two as the same name (APFS/HFS+); skipped elsewhere.
    #[test]
    fn restore_unicode_normalisation_collision_is_a_conflict() {
        let (_t, base, q) = setup();
        let nfd = "Jose\u{301}.txt";
        let nfc = "Jos\u{e9}.txt";
        fs::write(base.join(nfd), b"existing").unwrap();
        if fs::symlink_metadata(base.join(nfc)).is_err() {
            eprintln!("skipped: volume doesn't fold Unicode normal forms");
            return;
        }
        let original = base.join(nfc);
        let payload = inject(&q, &original, "a", b"data");
        let r = restore_quarantine(q.session_dir(), &rules(&base)).unwrap();
        assert_eq!(r.conflicts, vec![original], "{r:?}");
        assert_eq!(fs::read(base.join(nfd)).unwrap(), b"existing");
        assert_eq!(fs::read(&payload).unwrap(), b"data");
    }

    #[test]
    fn quarantine_collision_with_directory_or_symlink_at_destination() {
        let (_t, base, q) = setup();
        let file = base.join("blob");
        fs::write(&file, b"live").unwrap();
        let dest = q.destination_for(&file);
        fs::create_dir_all(&dest).unwrap();
        fs::write(dest.join("inner"), b"old").unwrap();
        assert!(matches!(
            q.remove(&file),
            Err(RemovalError::QuarantineCollision(_))
        ));
        assert_eq!(fs::read(&file).unwrap(), b"live");
        assert_eq!(fs::read(dest.join("inner")).unwrap(), b"old");
    }

    #[test]
    fn platform_no_replace_maps_to_quarantine_collision_kind() {
        // The move helper itself must report AlreadyExists for a destination
        // that appears after the pre-check; remove() maps that kind to
        // QuarantineCollision. Exercised directly because the window cannot
        // be injected deterministically from a test.
        let (_t, base, q) = setup();
        let file = base.join("blob");
        fs::write(&file, b"live").unwrap();
        let dest = q.destination_for(&file);
        fs::create_dir_all(dest.parent().unwrap()).unwrap();
        fs::write(&dest, b"old").unwrap();
        let e = platform::rename_no_replace(&file, &dest).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&file).unwrap(), b"live");
        assert_eq!(fs::read(&dest).unwrap(), b"old");
    }

    #[test]
    fn rollback_never_replaces_directory_created_at_original() {
        let (_t, base, q) = setup();
        let file = base.join("blob");
        fs::write(&file, b"old").unwrap();
        *q.manifest.lock().unwrap() = fs::File::open(q.session_dir().join(MANIFEST)).unwrap();
        let err = q
            .remove_inner(&file, &mut || {
                fs::create_dir(&file).unwrap();
                fs::write(file.join("inner"), b"keep").unwrap();
            })
            .unwrap_err();
        assert!(matches!(err, RemovalError::Io(_)), "{err:?}");
        assert_eq!(fs::read(file.join("inner")).unwrap(), b"keep");
        assert_eq!(fs::read(q.destination_for(&file)).unwrap(), b"old");
    }
}

/// A quarantine session on disk.
#[derive(Debug, Clone)]
pub struct QuarantineSession {
    pub dir: PathBuf,
    /// Files still in quarantine (manifest entries whose copy exists).
    pub files: usize,
    pub bytes: u64,
    pub created_unix: u64,
}

/// The quarantine root for RustClean's data directory.
pub fn quarantine_root(app_data: &Path) -> PathBuf {
    app_data.join("Quarantine")
}

/// Lists quarantine sessions, newest first. Read-only.
pub fn list_quarantine_sessions(app_data: &Path) -> Vec<QuarantineSession> {
    let root = quarantine_root(app_data);
    let Ok(entries) = fs::read_dir(&root) else {
        return Vec::new();
    };
    let mut out: Vec<QuarantineSession> = entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| {
            let dir = e.path();
            let created_unix = dir
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.split('-').next())
                .and_then(|n| n.parse().ok())
                .unwrap_or(0);
            let (mut files, mut bytes) = (0, 0);
            if let Ok(f) = fs::File::open(dir.join(MANIFEST)) {
                for line in BufReader::new(f).lines().map_while(Result::ok) {
                    if let Ok(entry) = serde_json::from_str::<ManifestEntry>(&line)
                        && fs::symlink_metadata(&entry.quarantined).is_ok()
                    {
                        files += 1;
                        bytes += entry.size;
                    }
                }
            }
            QuarantineSession {
                dir,
                files,
                bytes,
                created_unix,
            }
        })
        .collect();
    out.sort_by(|a, b| b.created_unix.cmp(&a.created_unix));
    out
}

/// Permanently deletes a quarantine session. This is irreversible; callers
/// must confirm with the user. Refuses anything that is not a direct child
/// of the quarantine root.
pub fn purge_quarantine_session(app_data: &Path, session_dir: &Path) -> std::io::Result<()> {
    let root = platform::canonicalize(&quarantine_root(app_data))?;
    let meta = fs::symlink_metadata(session_dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(std::io::Error::other("not a quarantine session directory"));
    }
    let dir = platform::canonicalize(session_dir)?;
    if dir.parent() != Some(root.as_path()) {
        return Err(std::io::Error::other(
            "refusing to delete outside the quarantine folder",
        ));
    }
    fs::remove_dir_all(&dir)
}

#[cfg(test)]
mod session_tests {
    use super::*;

    #[test]
    fn lists_and_purges_only_sessions() {
        let tmp = tempfile::tempdir().unwrap();
        let data = platform::canonicalize(tmp.path()).unwrap();
        let src = data.join("cache");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a"), b"hello").unwrap();
        let q = QuarantineRemover::new_session(&data).unwrap();
        q.remove(&src.join("a")).unwrap();
        let sessions = list_quarantine_sessions(&data);
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].files, 1);
        assert_eq!(sessions[0].bytes, 5);
        // Refuses paths outside the quarantine root.
        assert!(purge_quarantine_session(&data, &src).is_err());
        assert!(purge_quarantine_session(&data, &quarantine_root(&data)).is_err());
        purge_quarantine_session(&data, &sessions[0].dir).unwrap();
        assert!(list_quarantine_sessions(&data).is_empty());
        assert!(src.exists());
    }
}
