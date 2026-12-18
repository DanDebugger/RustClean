//! Suggested backup destinations. A convenience only: the user can always
//! choose any folder, and nothing here decides what is allowed.
//!
//! Detection reads the list of mounted disks and writes nothing anywhere.
//! Reading the list can stall on an unplugged or very slow drive, so it runs
//! on a helper thread and the caller waits a limited time ([`detect`]). The
//! filtering and labelling ([`suggest`]) is pure and works on plain records.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use crate::backup::FAT32_MAX_FILE;

/// What the operating system reports about one mounted disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskRecord {
    pub name: String,
    pub mount_point: PathBuf,
    pub file_system: String,
    pub total_space: u64,
    pub available_space: u64,
    pub removable: bool,
    pub read_only: bool,
}

/// Why a volume is not a good place for the only copy of your files.
pub const NOT_EXTERNAL: &str =
    "Not an external drive: a backup here does not protect you if this disk fails.";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Volume {
    pub name: String,
    pub mount_point: PathBuf,
    pub file_system: String,
    pub available_space: u64,
    pub removable: bool,
    /// Set for the system volume and for a volume that holds a picked folder.
    pub not_external: Option<&'static str>,
    /// Largest single file the file system can hold, if limited.
    pub max_file_size: Option<u64>,
    /// Plain notes about the file system.
    pub notes: Vec<String>,
}

/// File systems that are not places for user files.
const PSEUDO: &[&str] = &[
    "devfs",
    "autofs",
    "tmpfs",
    "devtmpfs",
    "proc",
    "sysfs",
    "cgroup",
    "cgroup2",
    "overlay",
    "squashfs",
    "ramfs",
    "fusectl",
    "debugfs",
    "tracefs",
    "securityfs",
    "pstore",
    "bpf",
    "configfs",
    "efivarfs",
    "mqueue",
    "hugetlbfs",
    "binfmt_misc",
    "nsfs",
    "rpc_pipefs",
];

/// macOS volumes that exist for the system itself.
const SYSTEM_INTERNAL: &[&str] = &[
    "/System/Volumes/VM",
    "/System/Volumes/Preboot",
    "/System/Volumes/Update",
    "/System/Volumes/xarts",
    "/System/Volumes/iSCPreboot",
    "/System/Volumes/Hardware",
    "/private/var/vm",
    "/dev",
    "/proc",
    "/sys",
    "/run",
    "/boot",
];

const MAC_DATA_VOLUME: &str = "/System/Volumes/Data";

fn is_fat32_family(fs: &str) -> bool {
    matches!(fs, "fat32" | "vfat" | "msdos" | "fat" | "fat16" | "fat12")
}

fn is_pseudo(record: &DiskRecord) -> bool {
    let fs = record.file_system.to_lowercase();
    record.total_space == 0
        || PSEUDO.contains(&fs.as_str())
        || SYSTEM_INTERNAL
            .iter()
            .any(|p| record.mount_point.starts_with(p))
}

/// Notes about the file system, and the file size limit if it has one.
pub fn describe_file_system(file_system: &str) -> (Option<u64>, Vec<String>) {
    let fs = file_system.to_lowercase();
    if is_fat32_family(&fs) {
        (
            Some(FAT32_MAX_FILE),
            vec![
                "FAT32 cannot hold a file larger than 4 GiB. Larger files are skipped and listed as not backed up."
                    .into(),
                "FAT32 does not keep file permissions.".into(),
            ],
        )
    } else if fs == "exfat" {
        (
            None,
            vec![
                "exFAT does not keep file permissions or links. Files are copied; restored files get default permissions."
                    .into(),
            ],
        )
    } else {
        (None, Vec::new())
    }
}

/// The mount point that holds `path`: the longest one that is a prefix of it.
fn holder<'a>(records: &'a [DiskRecord], path: &Path) -> Option<&'a Path> {
    records
        .iter()
        .map(|r| r.mount_point.as_path())
        .filter(|m| path.starts_with(m))
        .max_by_key(|m| m.components().count())
}

#[cfg(windows)]
fn is_system_mount(mount: &Path, home: &Path) -> bool {
    // The drive that holds the user's home folder is the system drive.
    let drive = |p: &Path| {
        p.components()
            .next()
            .map(|c| c.as_os_str().to_string_lossy().to_lowercase())
    };
    drive(mount) == drive(home)
}

#[cfg(not(windows))]
fn is_system_mount(mount: &Path, _home: &Path) -> bool {
    mount == Path::new("/") || mount == Path::new(MAC_DATA_VOLUME)
}

/// Pure: turns disk records into the volumes to suggest. Read-only volumes
/// and system plumbing are not offered. The system volume, and any volume
/// that holds a picked folder, stay in the list but are marked.
pub fn suggest(records: &[DiskRecord], home: &Path, sources: &[PathBuf]) -> Vec<Volume> {
    let mut held: Vec<&Path> = sources
        .iter()
        .chain(std::iter::once(&home.to_path_buf()))
        .filter_map(|s| holder(records, s))
        .collect();
    // On macOS, the home folder is reached through "/" but lives on the
    // Data volume; the two are the same disk for this purpose.
    if held.contains(&Path::new("/"))
        && records
            .iter()
            .any(|r| r.mount_point == Path::new(MAC_DATA_VOLUME))
    {
        held.push(Path::new(MAC_DATA_VOLUME));
    }
    let mut seen: Vec<&Path> = Vec::new();
    let mut out = Vec::new();
    for record in records {
        if record.read_only || is_pseudo(record) || seen.contains(&record.mount_point.as_path()) {
            continue;
        }
        seen.push(&record.mount_point);
        let (max_file_size, notes) = describe_file_system(&record.file_system);
        let internal = is_system_mount(&record.mount_point, home)
            || held.contains(&record.mount_point.as_path());
        out.push(Volume {
            name: record.name.clone(),
            mount_point: record.mount_point.clone(),
            file_system: record.file_system.clone(),
            available_space: record.available_space,
            removable: record.removable,
            not_external: internal.then_some(NOT_EXTERNAL),
            max_file_size,
            notes,
        });
    }
    // Drives that can protect you first, then the largest free space.
    out.sort_by(|a, b| {
        a.not_external
            .is_some()
            .cmp(&b.not_external.is_some())
            .then(b.available_space.cmp(&a.available_space))
            .then(a.mount_point.cmp(&b.mount_point))
    });
    out
}

/// Reads the disk list from the operating system. Writes nothing.
pub fn read_disks() -> Vec<DiskRecord> {
    sysinfo::Disks::new_with_refreshed_list()
        .list()
        .iter()
        .map(|d| DiskRecord {
            name: d.name().to_string_lossy().into_owned(),
            mount_point: d.mount_point().to_path_buf(),
            file_system: d.file_system().to_string_lossy().into_owned(),
            total_space: d.total_space(),
            available_space: d.available_space(),
            removable: d.is_removable(),
            read_only: d.is_read_only(),
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detection {
    pub volumes: Vec<Volume>,
    /// What the system reported, kept so the flags can be recomputed when the
    /// picked folders change, without reading the disks again.
    pub records: Vec<DiskRecord>,
    /// The disk list did not arrive in time (a slow or unplugged drive).
    pub problem: Option<String>,
}

impl Detection {
    /// No drives, with the reason.
    pub fn failed(problem: impl Into<String>) -> Self {
        Self {
            volumes: Vec::new(),
            records: Vec::new(),
            problem: Some(problem.into()),
        }
    }

    /// The same records, judged for new sources.
    pub fn recomputed(&self, home: &Path, sources: &[PathBuf]) -> Self {
        Self {
            volumes: suggest(&self.records, home, sources),
            records: self.records.clone(),
            problem: self.problem.clone(),
        }
    }
}

/// Readers that may still be running. A stuck reader is never joined, so a
/// second one is not started while it lives.
const MAX_READERS: usize = 1;
static READERS: AtomicUsize = AtomicUsize::new(0);

struct ReaderSlot(&'static AtomicUsize);

impl Drop for ReaderSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

const TOO_LONG: &str = "Listing drives is taking too long (a drive may be slow or unplugged). Choose a folder by hand.";

/// Detection with a time limit. A reader that stalls is left behind on its
/// own thread; the caller gets an empty list and a reason, and can still
/// choose any folder by hand. While such a reader is alive no new thread is
/// started.
pub fn detect(home: &Path, sources: &[PathBuf], wait: Duration) -> Detection {
    detect_guarded(home, sources, wait, &READERS, read_disks)
}

pub fn detect_with(
    home: &Path,
    sources: &[PathBuf],
    wait: Duration,
    read: impl FnOnce() -> Vec<DiskRecord> + Send + 'static,
) -> Detection {
    detect_guarded(home, sources, wait, &READERS, read)
}

fn detect_guarded(
    home: &Path,
    sources: &[PathBuf],
    wait: Duration,
    readers: &'static AtomicUsize,
    read: impl FnOnce() -> Vec<DiskRecord> + Send + 'static,
) -> Detection {
    if readers.fetch_add(1, Ordering::SeqCst) >= MAX_READERS {
        readers.fetch_sub(1, Ordering::SeqCst);
        return Detection::failed(TOO_LONG);
    }
    let slot = ReaderSlot(readers);
    let (tx, rx) = mpsc::channel();
    let spawned = std::thread::Builder::new()
        .name("backup-volumes".into())
        .spawn(move || {
            let _slot = slot;
            // The receiver is gone after a timeout; that is not an error.
            let _ = tx.send(read());
        });
    if spawned.is_err() {
        // The closure (and its slot) was dropped with the failed spawn.
        return Detection::failed("Drives could not be listed. Choose a folder by hand.");
    }
    match rx.recv_timeout(wait) {
        Ok(records) => Detection {
            volumes: suggest(&records, home, sources),
            records,
            problem: None,
        },
        Err(mpsc::RecvTimeoutError::Timeout) => Detection::failed(TOO_LONG),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            Detection::failed("Drives could not be listed. Choose a folder by hand.")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Own guard per call, so parallel tests do not block each other.
    fn detect_fresh(
        home: &Path,
        sources: &[PathBuf],
        wait: Duration,
        read: impl FnOnce() -> Vec<DiskRecord> + Send + 'static,
    ) -> Detection {
        let guard: &'static AtomicUsize = Box::leak(Box::new(AtomicUsize::new(0)));
        detect_guarded(home, sources, wait, guard, read)
    }

    #[cfg(unix)]
    fn rec(mount: &str, fs: &str, read_only: bool) -> DiskRecord {
        DiskRecord {
            name: mount.rsplit('/').next().unwrap_or("").to_string(),
            mount_point: PathBuf::from(mount),
            file_system: fs.to_string(),
            total_space: 500_000_000_000,
            available_space: 100_000_000_000,
            removable: false,
            read_only,
        }
    }

    #[cfg(unix)]
    fn names(v: &[Volume]) -> Vec<String> {
        v.iter()
            .map(|v| v.mount_point.to_string_lossy().into_owned())
            .collect()
    }

    #[cfg(unix)]
    #[test]
    fn read_only_pseudo_and_empty_volumes_are_not_offered() {
        let mut empty = rec("/Volumes/Empty", "apfs", false);
        empty.total_space = 0;
        let records = [
            rec("/", "apfs", true),
            rec("/System/Volumes/Data", "apfs", false),
            rec("/System/Volumes/VM", "apfs", false),
            rec("/Volumes/Locked", "ntfs", true),
            rec("/dev", "devfs", false),
            rec("/run/user/1", "tmpfs", false),
            empty,
            rec("/Volumes/Backup", "exfat", false),
        ];
        let v = suggest(&records, Path::new("/Users/a"), &[]);
        assert_eq!(names(&v), ["/Volumes/Backup", "/System/Volumes/Data"]);
    }

    #[cfg(unix)]
    #[test]
    fn the_system_volume_and_the_source_volume_are_flagged_and_last() {
        let records = [
            rec("/", "apfs", false),
            rec("/System/Volumes/Data", "apfs", false),
            rec("/Volumes/Photos", "apfs", false),
            rec("/Volumes/Backup", "apfs", false),
        ];
        let sources = [PathBuf::from("/Volumes/Photos/2024")];
        let v = suggest(&records, Path::new("/Users/a"), &sources);
        let flagged: Vec<_> = v
            .iter()
            .filter(|v| v.not_external.is_some())
            .map(|v| v.mount_point.to_string_lossy().into_owned())
            .collect();
        assert_eq!(v[0].mount_point, Path::new("/Volumes/Backup"));
        assert!(v[0].not_external.is_none());
        assert_eq!(flagged.len(), 3, "{flagged:?}");
        assert!(flagged.contains(&"/Volumes/Photos".to_string()));
        assert!(flagged.contains(&"/".to_string()));
        assert!(flagged.contains(&"/System/Volumes/Data".to_string()));
        assert!(
            v.iter()
                .filter_map(|v| v.not_external)
                .all(|t| t.contains("does not protect you if this disk fails"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_nested_mount_is_matched_by_its_longest_prefix() {
        let records = [
            rec("/", "ext4", false),
            rec("/mnt/data", "ext4", false),
            rec("/mnt/data/usb", "vfat", false),
        ];
        let sources = [PathBuf::from("/mnt/data/usb/docs")];
        let v = suggest(&records, Path::new("/home/a"), &sources);
        let flagged = |mount: &str| {
            v.iter()
                .find(|v| v.mount_point == Path::new(mount))
                .unwrap()
                .not_external
                .is_some()
        };
        assert!(flagged("/mnt/data/usb"));
        assert!(!flagged("/mnt/data"));
        assert!(flagged("/"));
    }

    #[test]
    fn fat32_has_a_size_limit_and_a_note_and_exfat_a_note() {
        let (limit, notes) = describe_file_system("FAT32");
        assert_eq!(limit, Some(4 * 1024 * 1024 * 1024 - 1));
        assert!(notes.iter().any(|n| n.contains("4 GiB")));
        assert_eq!(describe_file_system("msdos").0, limit);
        assert_eq!(describe_file_system("vfat").0, limit);
        let (limit, notes) = describe_file_system("exFAT");
        assert_eq!(limit, None);
        assert!(!notes.is_empty());
        assert_eq!(describe_file_system("apfs"), (None, Vec::new()));
    }

    #[cfg(unix)]
    #[test]
    fn duplicates_are_listed_once() {
        let records = [
            rec("/Volumes/A", "apfs", false),
            rec("/Volumes/A", "apfs", false),
        ];
        assert_eq!(suggest(&records, Path::new("/Users/a"), &[]).len(), 1);
    }

    #[test]
    fn a_stalled_reader_does_not_block_and_a_panicking_one_does_not_crash() {
        let started = std::time::Instant::now();
        let d = detect_fresh(
            Path::new("/Users/a"),
            &[],
            Duration::from_millis(50),
            || {
                std::thread::sleep(Duration::from_secs(3));
                Vec::new()
            },
        );
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(d.volumes.is_empty());
        assert!(d.problem.as_deref().unwrap().contains("too long"));

        let d = detect_fresh(Path::new("/Users/a"), &[], Duration::from_secs(2), || {
            panic!("simulated failure")
        });
        assert!(d.volumes.is_empty());
        assert!(d.problem.is_some());
    }

    #[cfg(unix)]
    #[test]
    fn a_prompt_reader_gives_volumes_and_no_problem() {
        let d = detect_fresh(Path::new("/Users/a"), &[], Duration::from_secs(2), || {
            vec![rec("/Volumes/Backup", "apfs", false)]
        });
        assert_eq!(d.problem, None);
        assert_eq!(d.volumes.len(), 1);
    }

    #[test]
    fn a_stuck_reader_blocks_new_threads_instead_of_piling_up() {
        static GUARD: AtomicUsize = AtomicUsize::new(0);
        static STARTED: AtomicUsize = AtomicUsize::new(0);
        static RELEASE: AtomicUsize = AtomicUsize::new(0);
        let home = Path::new("/Users/a");
        let stuck = || {
            STARTED.fetch_add(1, Ordering::SeqCst);
            while RELEASE.load(Ordering::SeqCst) == 0 {
                std::thread::sleep(Duration::from_millis(5));
            }
            Vec::new()
        };
        let first = detect_guarded(home, &[], Duration::from_millis(30), &GUARD, stuck);
        assert!(first.problem.as_deref().unwrap().contains("too long"));
        for _ in 0..20 {
            let again = detect_guarded(home, &[], Duration::from_millis(30), &GUARD, stuck);
            assert!(again.problem.as_deref().unwrap().contains("too long"));
        }
        assert_eq!(
            STARTED.load(Ordering::SeqCst),
            1,
            "more than one reader ran"
        );
        assert_eq!(GUARD.load(Ordering::SeqCst), 1);
        // Once the stuck reader ends, detection works again.
        RELEASE.store(1, Ordering::SeqCst);
        let start = std::time::Instant::now();
        while GUARD.load(Ordering::SeqCst) != 0 {
            assert!(start.elapsed() < Duration::from_secs(5), "slot never freed");
            std::thread::sleep(Duration::from_millis(5));
        }
        let ok = detect_guarded(home, &[], Duration::from_secs(2), &GUARD, Vec::new);
        assert_eq!(ok.problem, None);
        assert_eq!(GUARD.load(Ordering::SeqCst), 0);
    }

    #[cfg(unix)]
    #[test]
    fn flags_are_recomputed_from_the_cached_records() {
        let records = vec![
            rec("/", "apfs", false),
            rec("/Volumes/Photos", "apfs", false),
            rec("/Volumes/Backup", "apfs", false),
        ];
        let d = Detection {
            volumes: suggest(&records, Path::new("/Users/a"), &[]),
            records,
            problem: None,
        };
        let flagged = |d: &Detection, m: &str| {
            d.volumes
                .iter()
                .find(|v| v.mount_point == Path::new(m))
                .unwrap()
                .not_external
                .is_some()
        };
        assert!(!flagged(&d, "/Volumes/Photos"));
        let d2 = d.recomputed(Path::new("/Users/a"), &[PathBuf::from("/Volumes/Photos/x")]);
        assert!(flagged(&d2, "/Volumes/Photos"));
        assert!(!flagged(&d2, "/Volumes/Backup"));
    }
}
