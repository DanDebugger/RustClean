//! Manifest paths are untrusted. A path is accepted only if it is a plain,
//! relative, portable path that resolves under the destination.
//!
//! The rules are deliberately strict and the same on every OS, so a backup
//! made on one system restores safely on another. A real file whose name
//! breaks them (for example one containing `:`) is reported as not backed up
//! by the backup run rather than written under an unsafe name.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use unicode_normalization::UnicodeNormalization;

use crate::fsutil::is_link_like;
use crate::manifest::{Entry, EntryKind};

/// Longest relative path, in bytes.
pub const MAX_REL_BYTES: usize = 1024;
/// Longest single name, in bytes (the limit of most file systems).
pub const MAX_NAME_BYTES: usize = 255;

#[derive(Debug, thiserror::Error)]
pub enum PathError {
    #[error("the path is empty")]
    Empty,
    #[error("the path is absolute")]
    Absolute,
    #[error("the path contains \"..\"")]
    ParentDir,
    #[error("the path contains \".\"")]
    CurDir,
    #[error("the path has an empty part")]
    EmptyComponent,
    #[error("the path has a drive, network or backslash form")]
    Prefix,
    #[error("the path contains a NUL or control character")]
    ControlChar,
    #[error("the path contains the character {0:?}")]
    InvalidChar(char),
    #[error("\"{0}\" is a reserved Windows name")]
    ReservedName(String),
    #[error("a name ends with a dot or a space")]
    TrailingDotOrSpace,
    #[error("the path is too long")]
    TooLong,
    #[error("a name in the path is too long")]
    NameTooLong,
    #[error("the destination cannot be used: {0}")]
    Destination(String),
    #[error("{0} is a link; links are never followed")]
    LinkComponent(PathBuf),
    #[error("the path resolves outside the destination")]
    OutsideDestination,
    #[error("duplicate path \"{0}\"")]
    Duplicate(String),
    #[error("\"{0}\" and \"{1}\" would be the same file on some systems")]
    Collision(String, String),
    #[error("\"{0}\" is inside \"{1}\", which is not a folder")]
    ParentNotFolder(String, String),
}

fn is_reserved(name: &str) -> bool {
    // Reserved with any extension, and also with trailing spaces before it.
    let stem = name.split('.').next().unwrap_or(name).trim_end_matches(' ');
    let upper = stem.to_uppercase();
    match upper.as_str() {
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" => true,
        _ => {
            let digit = |rest: &str| {
                let mut chars = rest.chars();
                matches!(
                    (chars.next(), chars.next()),
                    (Some('1'..='9' | '¹' | '²' | '³'), None)
                )
            };
            upper
                .strip_prefix("COM")
                .or_else(|| upper.strip_prefix("LPT"))
                .is_some_and(digit)
        }
    }
}

fn check_name(name: &str) -> Result<(), PathError> {
    if name.is_empty() {
        return Err(PathError::EmptyComponent);
    }
    if name == ".." {
        return Err(PathError::ParentDir);
    }
    if name == "." {
        return Err(PathError::CurDir);
    }
    if name.len() > MAX_NAME_BYTES {
        return Err(PathError::NameTooLong);
    }
    for c in name.chars() {
        match c {
            '\\' | ':' => return Err(PathError::Prefix),
            c if c.is_control() => return Err(PathError::ControlChar),
            '<' | '>' | '"' | '|' | '?' | '*' if cfg!(windows) => {
                return Err(PathError::InvalidChar(c));
            }
            _ => {}
        }
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return Err(PathError::TrailingDotOrSpace);
    }
    if is_reserved(name) {
        return Err(PathError::ReservedName(name.to_string()));
    }
    Ok(())
}

/// Checks a manifest path on its own, without touching the disk. The
/// separator is `/`. Returns the path as a `PathBuf` of plain names.
pub fn validate_relative(rel: &str) -> Result<PathBuf, PathError> {
    if rel.is_empty() {
        return Err(PathError::Empty);
    }
    if rel.contains('\0') {
        return Err(PathError::ControlChar);
    }
    if rel.len() > MAX_REL_BYTES {
        return Err(PathError::TooLong);
    }
    if rel.starts_with('/') {
        return Err(PathError::Absolute);
    }
    let mut out = PathBuf::new();
    for name in rel.split('/') {
        check_name(name)?;
        out.push(name);
    }
    // Defence in depth: the platform parser must agree that every part is a
    // plain name.
    if out.components().any(|c| !matches!(c, Component::Normal(_))) {
        return Err(PathError::Prefix);
    }
    Ok(out)
}

/// The nearest existing ancestor resolved, then the missing tail appended.
/// Nothing is created.
pub(crate) fn resolve_through_existing(path: &Path) -> std::io::Result<PathBuf> {
    let mut tail = Vec::new();
    let mut cur = path;
    loop {
        match rustclean_safety::platform::canonicalize(cur) {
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

/// Validates `rel` against an existing destination folder and returns the
/// full path to write. No part of the path inside the destination may be a
/// link, and the result must resolve under the canonical destination.
pub fn validate_manifest_path(rel: &str, destination: &Path) -> Result<PathBuf, PathError> {
    let relative = validate_relative(rel)?;
    let canonical = rustclean_safety::platform::canonicalize(destination)
        .map_err(|e| PathError::Destination(e.to_string()))?;
    if !canonical.is_dir() {
        return Err(PathError::Destination("not a folder".into()));
    }
    let mut current = canonical.clone();
    for part in relative.components() {
        current.push(part);
        match fs::symlink_metadata(&current) {
            Ok(m) if is_link_like(&m) => return Err(PathError::LinkComponent(current)),
            Ok(_) => {}
            // Not there yet: nothing below can be a link either.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(PathError::Destination(e.to_string())),
        }
    }
    let target = canonical.join(&relative);
    let resolved =
        resolve_through_existing(&target).map_err(|e| PathError::Destination(e.to_string()))?;
    if !resolved.starts_with(&canonical) || resolved == canonical {
        return Err(PathError::OutsideDestination);
    }
    Ok(target)
}

/// The key two names share if some file system would treat them as one:
/// Unicode-normalised, then case-folded.
fn collision_key(rel: &str) -> String {
    let nfc: String = rel.nfc().collect();
    nfc.to_lowercase().nfc().collect()
}

/// Finds duplicates, case-only and Unicode-form collisions, and a file used
/// as a folder. Entries must already pass [`validate_relative`].
pub fn check_collisions(entries: &[Entry]) -> Result<(), PathError> {
    let mut seen: BTreeMap<String, (&str, EntryKind)> = BTreeMap::new();
    for entry in entries {
        let key = collision_key(&entry.path);
        if let Some((other, _)) = seen.get(&key) {
            return Err(if *other == entry.path {
                PathError::Duplicate(entry.path.clone())
            } else {
                PathError::Collision((*other).to_string(), entry.path.clone())
            });
        }
        seen.insert(key, (&entry.path, entry.kind));
    }
    for entry in entries {
        let mut end = 0;
        while let Some(slash) = entry.path[end..].find('/') {
            end += slash;
            let parent = &entry.path[..end];
            if let Some((name, kind)) = seen.get(&collision_key(parent))
                && *kind != EntryKind::Dir
            {
                return Err(PathError::ParentNotFolder(
                    entry.path.clone(),
                    (*name).to_string(),
                ));
            }
            end += 1;
        }
    }
    Ok(())
}

/// What to do when a restored file already exists at its target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConflictPolicy {
    /// Leave the existing file and report the conflict.
    #[default]
    Skip,
    /// Restore next to it under a " (restored)" name.
    KeepBoth,
}

/// `report.txt` becomes `report (restored).txt`, then `report (restored 2).txt`.
/// `attempt` starts at 1. Only the final name is changed.
pub fn keep_both_name(file_name: &str, attempt: u32) -> String {
    let suffix = if attempt <= 1 {
        " (restored)".to_string()
    } else {
        format!(" (restored {attempt})")
    };
    match file_name.rfind('.') {
        Some(dot) if dot > 0 => format!("{}{}{}", &file_name[..dot], suffix, &file_name[dot..]),
        _ => format!("{file_name}{suffix}"),
    }
}
