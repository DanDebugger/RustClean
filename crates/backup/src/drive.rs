//! Which backup drive an opt-in was confirmed for.
//!
//! A path alone is not an identity: a different drive can be mounted at
//! `/Volumes/Backup`. Each destination therefore gets a random id, stored in
//! `<destination>/RustClean Backup/drive-id`, created only by a real backup
//! run (create-new, never through a link). An opt-in is honoured only when
//! BOTH the canonical destination path and the id match. Before the first
//! run there is no id yet ("pending"); pending opt-ins are keyed by the path
//! and bound to the id after the run creates it. Every unclear case (a
//! damaged, oversized, linked or non-file id, a linked folder) means no
//! opt-ins.

use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use rustclean_safety::platform;

use crate::backup::BACKUP_DIR;
use crate::fsutil::{ReadError, is_link_like, read_capped};

const ID_LEN: usize = 32;
const FILE_NAME: &str = "drive-id";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriveId {
    /// No id yet: nothing has been backed up here.
    Pending,
    Known(String),
    /// Damaged, linked or otherwise untrustworthy: no opt-ins apply.
    Unusable,
}

/// The destination an opt-in belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestinationIdentity {
    /// Canonical path of the destination folder.
    pub path: PathBuf,
    pub drive: DriveId,
}

pub(crate) fn valid_id(text: &str) -> bool {
    text.len() == ID_LEN && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn id_path(destination: &Path) -> PathBuf {
    destination.join(BACKUP_DIR).join(FILE_NAME)
}

/// Reads the drive id of a (canonical) destination. Creates nothing.
fn read_drive_id(destination: &Path) -> DriveId {
    let folder = destination.join(BACKUP_DIR);
    match fs::symlink_metadata(&folder) {
        Ok(m) if is_link_like(&m) || !m.is_dir() => return DriveId::Unusable,
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => return DriveId::Pending,
        Err(_) => return DriveId::Unusable,
    }
    match read_capped(&id_path(destination), 256) {
        Err(ReadError::Missing) => DriveId::Pending,
        Err(_) => DriveId::Unusable,
        Ok(bytes) => match String::from_utf8(bytes) {
            Ok(text) if valid_id(text.trim()) && text.trim_end_matches('\n').len() == ID_LEN => {
                DriveId::Known(text.trim().to_string())
            }
            _ => DriveId::Unusable,
        },
    }
}

/// The identity of a backup destination: its canonical path and drive id.
/// Read-only.
pub fn destination_identity(destination: &Path) -> std::io::Result<DestinationIdentity> {
    let path = platform::canonicalize(destination)?;
    let drive = if path.to_str().is_none() {
        DriveId::Unusable
    } else {
        read_drive_id(&path)
    };
    Ok(DestinationIdentity { path, drive })
}

/// Creates the drive id if there is none, and returns what is there now.
/// Called by a real backup run, after `RustClean Backup` exists. Never
/// replaces anything: a file made meanwhile is read, not overwritten.
/// The flag says whether this call created it.
pub(crate) fn ensure_drive_id(destination: &Path) -> std::io::Result<(DriveId, bool)> {
    match read_drive_id(destination) {
        DriveId::Pending => {}
        other => return Ok((other, false)),
    }
    let id = crate::owner::new_id();
    match platform::create_private_new(&id_path(destination)) {
        Ok(mut file) => {
            file.write_all(format!("{id}\n").as_bytes())?;
            file.sync_all()?;
            Ok((DriveId::Known(id), true))
        }
        Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok((read_drive_id(destination), false)),
        Err(e) => Err(e),
    }
}
