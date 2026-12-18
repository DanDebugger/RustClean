//! Who a backup set belongs to.
//!
//! Two computers or user accounts can share one drive. Each has a random
//! owner id, created once under RustClean's own app data folder, and records
//! it in every manifest it writes. A set whose manifest names another owner
//! (or none) is never written to: the only overwrite RustClean allows is of
//! its OWN earlier copy. The id is an identity, not a secret, and nothing is
//! sent anywhere.

use std::collections::hash_map::RandomState;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use rustclean_safety::platform;

use crate::fsutil::{ReadError, read_capped};

const ID_LEN: usize = 32;

fn valid(text: &str) -> bool {
    text.len() == ID_LEN && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn new_id() -> String {
    // The standard library seeds `RandomState` from the OS; mix in the time
    // and process so two ids never repeat even if that were weak.
    let mut hasher = blake3::Hasher::new();
    for _ in 0..4 {
        let mut h = RandomState::new().build_hasher();
        h.write_u8(1);
        hasher.update(&h.finish().to_le_bytes());
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    hasher.update(&nanos.to_le_bytes());
    hasher.update(&u64::from(std::process::id()).to_le_bytes());
    hasher.finalize().to_hex()[..ID_LEN].to_string()
}

/// A fingerprint of this machine, read locally (never from the network).
/// `None` only if nothing at all is available.
///
/// - macOS: `IOPlatformUUID` from `/usr/sbin/ioreg -rd1 -c
///   IOPlatformExpertDevice` (absolute path, no shell, 3 second limit).
/// - Linux: `/etc/machine-id`, else `/var/lib/dbus/machine-id`.
/// - Windows: `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`.
/// - Any OS, if the above gives nothing: the host name.
pub fn machine_fingerprint() -> Option<String> {
    platform_machine_id()
        .map(|id| format!("machine:{id}"))
        .or_else(|| {
            sysinfo::System::host_name()
                .filter(|h| !h.trim().is_empty())
                .map(|h| format!("host:{h}"))
        })
}

#[cfg(target_os = "macos")]
fn platform_machine_id() -> Option<String> {
    use std::io::Read;
    use std::process::{Command, Stdio};
    let mut child = Command::new("/usr/sbin/ioreg")
        .args(["-rd1", "-c", "IOPlatformExpertDevice"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => break,
            Ok(Some(_)) | Err(_) => return None,
            Ok(None) if std::time::Instant::now() >= deadline => {
                // Our own short-lived child process, not user data.
                if let Err(e) = child.kill() {
                    tracing::warn!("could not stop ioreg: {e}");
                }
                let _ = child.wait();
                return None;
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(20)),
        }
    }
    let mut text = String::new();
    child
        .stdout
        .take()?
        .take(64 * 1024)
        .read_to_string(&mut text)
        .ok()?;
    parse_ioreg_uuid(&text)
}

#[cfg(any(target_os = "macos", test))]
fn parse_ioreg_uuid(text: &str) -> Option<String> {
    let line = text.lines().find(|l| l.contains("\"IOPlatformUUID\""))?;
    let value = line.split('=').nth(1)?.trim().trim_matches('"').trim();
    (!value.is_empty()).then(|| value.to_string())
}

#[cfg(target_os = "linux")]
fn platform_machine_id() -> Option<String> {
    ["/etc/machine-id", "/var/lib/dbus/machine-id"]
        .iter()
        .filter_map(|p| read_capped(Path::new(p), 256).ok())
        .filter_map(|b| String::from_utf8(b).ok())
        .map(|t| t.trim().to_string())
        .find(|t| !t.is_empty())
}

#[cfg(windows)]
fn platform_machine_id() -> Option<String> {
    use windows_sys::Win32::System::Registry::{
        HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RRF_SUBKEY_WOW6464KEY, RegGetValueW,
    };
    let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };
    let key = wide(r"SOFTWARE\Microsoft\Cryptography");
    let value = wide("MachineGuid");
    let mut buf = [0u16; 128];
    let mut size = std::mem::size_of_val(&buf) as u32;
    // SAFETY: both names are NUL-terminated UTF-16 that outlive the call;
    // `buf` is valid for `size` bytes and `size` is updated by the call.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if status != 0 {
        return None;
    }
    let len = (size as usize / 2).min(buf.len());
    let text = String::from_utf16_lossy(&buf[..len]);
    let text = text.trim_end_matches('\0').trim().to_string();
    (!text.is_empty()).then_some(text)
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn platform_machine_id() -> Option<String> {
    None
}

/// What ties an id to this machine and this user: the machine fingerprint
/// and the app data folder (which holds the user's home path). If no
/// fingerprint exists at all, only the folder is used: no worse than an
/// unbound id.
fn binding(fingerprint: &dyn Fn() -> Option<String>, app_data_dir: &Path) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"rustclean-owner-binding-v1\0");
    hasher.update(fingerprint().unwrap_or_default().as_bytes());
    hasher.update(b"\0");
    hasher.update(app_data_dir.as_os_str().as_encoded_bytes());
    hasher.finalize().to_hex().to_string()
}

/// Reads the id, if there is a good one bound to this machine. Anything
/// else (missing is `Ok(None)` too) means a new id is needed.
fn read_id(path: &Path, expected_binding: &str) -> std::io::Result<Option<String>> {
    match read_capped(path, 256) {
        Ok(bytes) => {
            let Ok(text) = String::from_utf8(bytes) else {
                return Ok(None);
            };
            let mut lines = text.lines();
            let (id, bound) = (lines.next().unwrap_or(""), lines.next().unwrap_or(""));
            // A file with no binding (older versions) or another machine's
            // binding (a copied or cloned disk) is not trusted.
            Ok(
                (valid(id) && bound == expected_binding && lines.next().is_none())
                    .then(|| id.to_string()),
            )
        }
        Err(ReadError::Missing) => Ok(None),
        // A link, a folder or something too big is not an id: treat it as
        // damaged (it is set aside, never followed).
        Err(ReadError::NotAFile | ReadError::TooLarge) => Ok(None),
        Err(ReadError::Io(e)) => Err(e),
    }
}

/// This computer's and user's owner id, created on first use under
/// `<app data>/backup/owner-id` and tied to this machine (see
/// [`machine_fingerprint`]). A damaged, unbound or other-machine file is
/// renamed aside (never deleted) and a new id is made, which means sets
/// written under the old id are then treated as another owner's and are not
/// written to.
pub fn owner_id(app_data_dir: &Path) -> std::io::Result<String> {
    owner_id_with(app_data_dir, &machine_fingerprint)
}

/// [`owner_id`] with the machine fingerprint supplied (tests).
pub fn owner_id_with(
    app_data_dir: &Path,
    fingerprint: &dyn Fn() -> Option<String>,
) -> std::io::Result<String> {
    let dir = app_data_dir.join("backup");
    let path = dir.join("owner-id");
    let bound = binding(fingerprint, app_data_dir);
    // Refuse a linked folder rather than write through it.
    if let Ok(m) = fs::symlink_metadata(&dir)
        && (!m.is_dir() || m.file_type().is_symlink())
    {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            "the backup folder in RustClean's data is a link or not a folder",
        ));
    }
    for _ in 0..4 {
        if let Some(id) = read_id(&path, &bound)? {
            return Ok(id);
        }
        platform::create_private_dir(&dir)?;
        if fs::symlink_metadata(&path).is_ok() {
            set_aside(&path)?;
        }
        let id = new_id();
        match platform::create_private_new(&path) {
            Ok(mut file) => {
                file.write_all(format!("{id}\n{bound}\n").as_bytes())?;
                file.sync_all()?;
                return Ok(id);
            }
            // Another process made it first: read theirs.
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::other(
        "could not settle on a backup owner id",
    ))
}

fn set_aside(path: &Path) -> std::io::Result<PathBuf> {
    for n in 0..1000 {
        let to = path.with_file_name(if n == 0 {
            "owner-id.damaged".to_string()
        } else {
            format!("owner-id.damaged-{n}")
        });
        match platform::rename_no_replace(path, &to) {
            Ok(()) => return Ok(to),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::other("too many damaged owner files"))
}

/// The default set name for an owner, so two computers on one drive get
/// separate sets: `Latest (1a2b3c4d)`.
pub fn default_set_name(owner: &str) -> String {
    format!("Latest ({})", owner.get(..8).unwrap_or(owner))
}

#[cfg(test)]
mod tests {
    use super::parse_ioreg_uuid;

    #[test]
    fn the_ioreg_uuid_is_parsed() {
        let text = "+-o Root  <class IORegistryEntry>\n    {\n      \"IOPlatformSerialNumber\" = \"X\"\n      \"IOPlatformUUID\" = \"11111111-2222-3333-4444-555555555555\"\n    }\n";
        assert_eq!(
            parse_ioreg_uuid(text).as_deref(),
            Some("11111111-2222-3333-4444-555555555555")
        );
        assert_eq!(parse_ioreg_uuid("nothing here"), None);
        assert_eq!(parse_ioreg_uuid("\"IOPlatformUUID\" = \"\""), None);
    }
}
