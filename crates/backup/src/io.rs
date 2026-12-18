//! Shared file work for backup and restore: guarded copying, hashing, the
//! fault-injection seam, directory chains and the log.

use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustclean_core::Progress;
use rustclean_safety::platform;

use crate::fsutil::{discard_own_temp, is_link_like};

const CHUNK: usize = 1024 * 1024;

/// A write-side step that can be made to fail in tests.
#[derive(Debug, Clone, Copy)]
pub enum Op<'a> {
    CreateDir(&'a Path),
    CreateTemp(&'a Path),
    /// `total` bytes of this file have been written so far.
    Write {
        path: &'a Path,
        total: u64,
    },
    Sync(&'a Path),
    /// About to move a finished temporary file into place.
    Place(&'a Path),
}

/// A seam for deterministic failures ("drive unplugged after N files",
/// "disk full", "read-only"). Production code uses [`NoFaults`].
pub trait Faults: Send + Sync {
    fn check(&self, op: Op<'_>) -> std::io::Result<()>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct NoFaults;

impl Faults for NoFaults {
    fn check(&self, _op: Op<'_>) -> std::io::Result<()> {
        Ok(())
    }
}

pub fn no_faults() -> Arc<dyn Faults> {
    Arc::new(NoFaults)
}

#[derive(Debug)]
pub(crate) enum CopyError {
    /// Reading the source failed.
    Source(std::io::Error),
    /// Writing the destination failed.
    Dest(std::io::Error),
    Cancelled,
}

/// The file is too big for the destination's file system.
pub(crate) fn is_too_large(e: &std::io::Error) -> bool {
    e.kind() == ErrorKind::FileTooLarge
}

/// Copies `source` into a new private file at `temp` while hashing what was
/// read, then syncs it. On any failure `temp` is removed (it is ours).
/// Returns the BLAKE3 hex and the byte count.
pub(crate) fn copy_hashed(
    source: &mut File,
    temp: &Path,
    faults: &dyn Faults,
    progress: &Progress,
) -> Result<(String, u64), CopyError> {
    faults
        .check(Op::CreateTemp(temp))
        .map_err(CopyError::Dest)?;
    let mut out = platform::create_private_new(temp).map_err(CopyError::Dest)?;
    let result = (|| {
        let mut hasher = blake3::Hasher::new();
        let mut buf = vec![0u8; CHUNK];
        let mut total = 0u64;
        loop {
            if progress.is_cancelled() {
                return Err(CopyError::Cancelled);
            }
            let n = source.read(&mut buf).map_err(CopyError::Source)?;
            if n == 0 {
                break;
            }
            faults
                .check(Op::Write { path: temp, total })
                .map_err(CopyError::Dest)?;
            out.write_all(&buf[..n]).map_err(CopyError::Dest)?;
            hasher.update(&buf[..n]);
            total += n as u64;
            progress.add(0, n as u64);
        }
        faults.check(Op::Sync(temp)).map_err(CopyError::Dest)?;
        out.sync_all().map_err(CopyError::Dest)?;
        Ok((hasher.finalize().to_hex().to_string(), total))
    })();
    drop(out);
    if result.is_err() {
        discard_own_temp(temp);
    }
    result
}

/// BLAKE3 and size of a regular file, read without following a link.
pub(crate) fn hash_file(path: &Path, progress: &Progress) -> Result<(String, u64), CopyError> {
    let mut file = crate::fsutil::open_no_follow(path).map_err(CopyError::Source)?;
    let meta = file.metadata().map_err(CopyError::Source)?;
    if is_link_like(&meta) || !meta.is_file() {
        return Err(CopyError::Source(ErrorKind::InvalidInput.into()));
    }
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; CHUNK];
    let mut total = 0u64;
    loop {
        if progress.is_cancelled() {
            return Err(CopyError::Cancelled);
        }
        let n = file.read(&mut buf).map_err(CopyError::Source)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((hasher.finalize().to_hex().to_string(), total))
}

#[derive(Debug)]
pub(crate) enum ChainError {
    /// A link or a file is where a folder is needed.
    Conflict(PathBuf),
    Io(std::io::Error),
}

/// Makes `base/<names>` one folder at a time. Nothing that already exists is
/// changed, and a link or file in the way is a conflict, never followed.
pub(crate) fn ensure_dir_chain(
    base: &Path,
    names: &[&std::ffi::OsStr],
    faults: &dyn Faults,
) -> Result<PathBuf, ChainError> {
    let mut current = base.to_path_buf();
    for name in names {
        current.push(name);
        loop {
            match fs::symlink_metadata(&current) {
                Ok(m) if is_link_like(&m) || !m.is_dir() => {
                    return Err(ChainError::Conflict(current));
                }
                Ok(_) => break,
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    faults
                        .check(Op::CreateDir(&current))
                        .map_err(ChainError::Io)?;
                    // The folder above must still be a real folder, not a link
                    // put there since it was checked.
                    if let Some(above) = current.parent() {
                        match fs::symlink_metadata(above) {
                            Ok(m) if m.is_dir() && !is_link_like(&m) => {}
                            Ok(_) => return Err(ChainError::Conflict(above.to_path_buf())),
                            Err(e) => return Err(ChainError::Io(e)),
                        }
                    }
                    match fs::create_dir(&current) {
                        Ok(()) => break,
                        // Made by someone else meanwhile: look again.
                        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
                        Err(e) => return Err(ChainError::Io(e)),
                    }
                }
                Err(e) => return Err(ChainError::Io(e)),
            }
        }
    }
    Ok(current)
}

pub(crate) fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Modification time in nanoseconds where the file system has them. Used
/// only for in-run change detection; the manifest keeps whole seconds.
pub(crate) fn mtime_nanos(meta: &fs::Metadata) -> u128 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos())
}

pub(crate) fn mtime_secs(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs())
}

#[cfg(unix)]
pub(crate) fn mode_of(meta: &fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    Some(meta.permissions().mode() & 0o7777)
}

#[cfg(not(unix))]
pub(crate) fn mode_of(_meta: &fs::Metadata) -> Option<u32> {
    None
}

/// Applies a mode from a manifest: permission bits only (never setuid or
/// sticky bits) and always readable and writable by the owner.
pub(crate) fn apply_mode(path: &Path, mode: Option<u32>) {
    #[cfg(unix)]
    if let Some(mode) = mode {
        use std::os::unix::fs::PermissionsExt;
        let bits = (mode & 0o777) | 0o600;
        if let Err(e) = fs::set_permissions(path, fs::Permissions::from_mode(bits)) {
            tracing::warn!("could not set permissions on a backed-up file: {e}");
        }
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
}

/// Appends one JSON line to `<log dir>/backup.jsonl`. Counts and names of
/// sets only: never file names or contents. Never follows a link.
pub(crate) fn append_log(log_dir: &Path, record: &serde_json::Value) -> Result<(), String> {
    let failed = |e: &dyn std::fmt::Display| format!("Could not write the backup log: {e}");
    platform::create_private_dir(log_dir).map_err(|e| failed(&e))?;
    let path = log_dir.join("backup.jsonl");
    match fs::symlink_metadata(&path) {
        Ok(m) if is_link_like(&m) || !m.is_file() => {
            return Err(failed(&"the log is a link or not a file"));
        }
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(failed(&e)),
    }
    let mut options = fs::OpenOptions::new();
    options.append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut line = serde_json::to_vec(record).map_err(|e| failed(&e))?;
    line.push(b'\n');
    options
        .open(&path)
        .and_then(|mut f| f.write_all(&line))
        .map_err(|e| failed(&e))
}
