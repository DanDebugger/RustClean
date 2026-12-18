//! Size-capped reads that never follow a link.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read};
use std::path::Path;

#[derive(Debug)]
pub(crate) enum ReadError {
    Missing,
    /// A link, a folder or a special file.
    NotAFile,
    TooLarge,
    Io(std::io::Error),
}

pub(crate) fn is_link_like(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // FILE_ATTRIBUTE_REPARSE_POINT
        if meta.file_attributes() & 0x400 != 0 {
            return true;
        }
    }
    false
}

/// Opens without following a final link. On Unix it never blocks, so a FIFO
/// swapped in after the check cannot hang. Callers check the handle.
pub(crate) fn open_no_follow(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    options.open(path)
}

/// Reads a regular file of at most `max` bytes.
pub(crate) fn read_capped(path: &Path, max: u64) -> Result<Vec<u8>, ReadError> {
    let check = |m: &fs::Metadata| {
        if is_link_like(m) || !m.is_file() {
            Err(ReadError::NotAFile)
        } else if m.len() > max {
            Err(ReadError::TooLarge)
        } else {
            Ok(())
        }
    };
    match fs::symlink_metadata(path) {
        Ok(m) => check(&m)?,
        Err(e) if e.kind() == ErrorKind::NotFound => return Err(ReadError::Missing),
        Err(e) => return Err(ReadError::Io(e)),
    }
    let handle = open_no_follow(path).map_err(|e| match e.kind() {
        ErrorKind::NotFound => ReadError::Missing,
        _ => ReadError::Io(e),
    })?;
    check(&handle.metadata().map_err(ReadError::Io)?)?;
    let mut bytes = Vec::new();
    handle
        .take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(ReadError::Io)?;
    if bytes.len() as u64 > max {
        return Err(ReadError::TooLarge);
    }
    Ok(bytes)
}

/// The only place this crate removes a file: a temporary file that the
/// current operation created itself under RustClean's fixed temp prefix.
/// Never call it with any other path.
pub(crate) fn discard_own_temp(path: &Path) {
    debug_assert!(
        path.file_name()
            .is_some_and(|n| n.to_string_lossy().starts_with(TEMP_PREFIX)),
        "not one of our temporary files"
    );
    if !path
        .file_name()
        .is_some_and(|n| n.to_string_lossy().starts_with(TEMP_PREFIX))
    {
        return;
    }
    if let Err(e) = fs::remove_file(path)
        && e.kind() != ErrorKind::NotFound
    {
        tracing::warn!("could not remove a temporary backup file: {e}");
    }
}

/// Every temporary file made by this crate starts with this.
pub(crate) const TEMP_PREFIX: &str = ".rustclean-tmp-";

/// A temporary name next to `target` that no other writer is using.
pub(crate) fn temp_path_for(target: &Path) -> std::path::PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let name = format!(
        "{TEMP_PREFIX}{}-{}-{nanos}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    target.with_file_name(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discard_only_removes_our_prefixed_temp_files() {
        let dir = tempfile::tempdir().unwrap();
        let theirs = dir.path().join("important.txt");
        let lookalike = dir.path().join("rustclean-tmp-x");
        let ours = dir.path().join(format!("{TEMP_PREFIX}1-1-1"));
        for p in [&theirs, &lookalike, &ours] {
            std::fs::write(p, b"x").unwrap();
        }
        // Debug builds assert; release builds return. Either way: kept.
        for p in [&theirs, &lookalike] {
            let owned = p.clone();
            let _ = std::panic::catch_unwind(move || discard_own_temp(&owned));
            assert!(p.exists(), "{p:?} was removed");
        }
        discard_own_temp(&ours);
        assert!(!ours.exists());
        // A folder with the prefix is not removed (remove_file only).
        let folder = dir.path().join(format!("{TEMP_PREFIX}dir"));
        std::fs::create_dir(&folder).unwrap();
        discard_own_temp(&folder);
        assert!(folder.is_dir());
    }

    #[test]
    fn temp_names_are_unique_and_prefixed() {
        let t = Path::new("/x/y/file.txt");
        let (a, b) = (temp_path_for(t), temp_path_for(t));
        assert_ne!(a, b);
        assert!(
            a.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(TEMP_PREFIX)
        );
        assert_eq!(a.parent(), t.parent());
    }
}
