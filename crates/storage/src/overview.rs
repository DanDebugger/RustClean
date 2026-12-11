//! Read-only storage categories. Each visited file enters exactly one bucket.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use rustclean_core::Progress;
use rustclean_safety::platform;
use walkdir::WalkDir;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    Apps,
    PhotosVideos,
    Music,
    Documents,
    Downloads,
    Caches,
    Developer,
    Docker,
    Trash,
    Other,
}

impl Kind {
    pub const ALL: [Self; 10] = [
        Self::Apps,
        Self::PhotosVideos,
        Self::Music,
        Self::Documents,
        Self::Downloads,
        Self::Caches,
        Self::Developer,
        Self::Docker,
        Self::Trash,
        Self::Other,
    ];
    pub fn title(self) -> &'static str {
        match self {
            Self::Apps => "Apps",
            Self::PhotosVideos => "Photos & Videos",
            Self::Music => "Music & Audio",
            Self::Documents => "Documents",
            Self::Downloads => "Downloads",
            Self::Caches => "Caches & Logs",
            Self::Developer => "Developer",
            Self::Docker => "Docker",
            Self::Trash => {
                if cfg!(windows) {
                    "Recycle Bin"
                } else {
                    "Trash"
                }
            }
            Self::Other => "System & other",
        }
    }
    pub fn explanation(self) -> &'static str {
        match self {
            Self::Apps => {
                "Installed applications. Keep these unless you know you no longer need them."
            }
            Self::PhotosVideos => {
                "Your pictures and movies. RustClean never cleans these automatically."
            }
            Self::Music => "Your audio files. Review personal files before removing them.",
            Self::Documents => "Your documents and other personal files.",
            Self::Downloads => "Files you saved from the web. Review them first.",
            Self::Caches => "Temporary app files and logs. Open a cleaner to review them.",
            Self::Developer => "Build and package caches for development tools.",
            Self::Docker => {
                "Docker's own size estimate for images, containers, volumes and build cache. It may differ from the VM's disk footprint and is shown separately from the disk bar."
            }
            Self::Trash => {
                if cfg!(windows) {
                    "Items already in the Recycle Bin. Empty it using your operating system."
                } else {
                    "Items already in the Trash. Empty it using your operating system."
                }
            }
            Self::Other => {
                "Space used by the operating system and files RustClean cannot see. RustClean never touches it."
            }
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Bucket {
    pub bytes: u64,
    pub files: u64,
    pub unknown: bool,
    /// Largest individual files seen in this category, read-only metadata.
    pub top: Vec<(PathBuf, u64)>,
}

#[derive(Debug, Clone)]
pub struct StorageOverview {
    pub buckets: BTreeMap<Kind, Bucket>,
    pub unreadable: u64,
    pub at: SystemTime,
    /// True when the walk was cancelled: the totals are incomplete and must
    /// not be shown as a finished analysis.
    pub cancelled: bool,
}

#[derive(Debug, Clone)]
pub struct CategoryRoot {
    pub path: PathBuf,
    pub kind: Kind,
}

impl StorageOverview {
    pub fn bytes(&self, kind: Kind) -> u64 {
        self.buckets.get(&kind).map_or(0, |b| b.bytes)
    }
    pub fn with_disk_used(mut self, used: u64) -> Self {
        let counted: u64 = self
            .buckets
            .iter()
            .filter(|(kind, _)| **kind != Kind::Docker)
            .map(|(_, b)| b.bytes)
            .sum();
        self.buckets.entry(Kind::Other).or_default().bytes = used.saturating_sub(counted);
        self
    }
}

/// Location rules precede extension rules: a cached video stays a cache.
pub fn category(path: &Path, home: &Path) -> Kind {
    let cache = platform::user_cache_dir(home);
    // Windows paths use backslashes. Normalize only for component-like rules;
    // the actual Path is still used for filesystem access.
    let lower = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    if path.starts_with(home.join(".Trash")) || path.starts_with(home.join(".local/share/Trash")) {
        return Kind::Trash;
    }
    if path.starts_with(&cache)
        || lower.contains("/library/logs/")
        || lower.contains("/cache/")
        || lower.contains("/caches/")
    {
        return Kind::Caches;
    }
    if lower.contains("/.cargo/")
        || lower.contains("/node_modules/")
        || lower.contains("/deriveddata/")
        || lower.contains("/.gradle/")
    {
        return Kind::Developer;
    }
    if path.starts_with(home.join("Applications")) || path.starts_with("/Applications") {
        return Kind::Apps;
    }
    if path.starts_with(home.join("Downloads")) {
        return Kind::Downloads;
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if [
        "jpg", "jpeg", "png", "heic", "gif", "tiff", "mp4", "mov", "mkv", "avi", "webm",
    ]
    .contains(&ext.as_str())
        || path.starts_with(home.join("Pictures"))
        || path.starts_with(home.join("Movies"))
        || path.starts_with(home.join("Videos"))
    {
        return Kind::PhotosVideos;
    }
    if ["mp3", "m4a", "wav", "flac", "aac"].contains(&ext.as_str())
        || path.starts_with(home.join("Music"))
    {
        return Kind::Music;
    }
    Kind::Documents
}

/// Walks only listed roots. Photos libraries remain opaque and are never opened.
pub fn analyze(home: &Path, progress: &Progress) -> StorageOverview {
    analyze_with_targets(home, &[], progress)
}

pub fn analyze_with_targets(
    home: &Path,
    extra_roots: &[CategoryRoot],
    progress: &Progress,
) -> StorageOverview {
    let mut result = StorageOverview {
        buckets: BTreeMap::new(),
        unreadable: 0,
        at: SystemTime::now(),
        cancelled: false,
    };
    #[cfg(windows)]
    {
        // Recycle Bin contents are outside the personal roots and may require
        // system APIs or permissions. Never present them as an empty bin.
        result.buckets.entry(Kind::Trash).or_default().unknown = true;
    }
    let mut seen = HashSet::new();
    #[cfg(unix)]
    let home_dev = fs::metadata(home)
        .ok()
        .map(|m| platform::file_identity(&m).1);
    let mut roots: Vec<CategoryRoot> = [
        "Desktop",
        "Documents",
        "Downloads",
        "Pictures",
        "Music",
        "Applications",
        ".cargo",
        ".gradle",
    ]
    .iter()
    .map(|p| CategoryRoot {
        path: home.join(p),
        kind: Kind::Documents,
    })
    .collect();
    #[cfg(target_os = "macos")]
    for (path, kind) in [
        ("Movies", Kind::Documents),
        ("Library/Caches", Kind::Caches),
        ("Library/Logs", Kind::Caches),
        (".Trash", Kind::Trash),
    ] {
        roots.push(CategoryRoot {
            path: home.join(path),
            kind,
        });
    }
    #[cfg(windows)]
    {
        for (path, kind) in [
            ("Videos", Kind::PhotosVideos),
            ("AppData/Local/Temp", Kind::Caches),
        ] {
            roots.push(CategoryRoot {
                path: home.join(path),
                kind,
            });
        }
        // Environment paths are trusted only for the actual user's home.
        if rustclean_safety::home_dir().as_deref() == Some(home) {
            for key in ["ProgramFiles", "ProgramFiles(x86)"] {
                if let Some(path) = std::env::var_os(key).map(PathBuf::from)
                    && path.is_absolute()
                {
                    roots.push(CategoryRoot {
                        path,
                        kind: Kind::Apps,
                    });
                }
            }
        }
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    for (path, kind) in [
        ("Videos", Kind::PhotosVideos),
        (".cache", Kind::Caches),
        (".local/share/Trash", Kind::Trash),
    ] {
        roots.push(CategoryRoot {
            path: home.join(path),
            kind,
        });
    }
    if cfg!(target_os = "macos") && rustclean_safety::home_dir().as_deref() == Some(home) {
        roots.push(CategoryRoot {
            path: PathBuf::from("/Applications"),
            kind: Kind::Apps,
        });
    }
    roots.extend_from_slice(extra_roots);
    for root in roots {
        if progress.is_cancelled() {
            break;
        }
        let meta = match fs::symlink_metadata(&root.path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                result.unreadable += 1;
                if root.kind == Kind::Trash {
                    result.buckets.entry(Kind::Trash).or_default().unknown = true;
                }
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            if root.kind == Kind::Trash {
                result.buckets.entry(Kind::Trash).or_default().unknown = true;
            }
            continue;
        }
        #[cfg(unix)]
        if home_dev.is_some_and(|d| platform::file_identity(&meta).1 != d) {
            continue;
        }
        #[cfg(windows)]
        if !same_windows_volume(home, &root.path) {
            continue;
        }
        for entry in WalkDir::new(&root.path)
            .follow_links(false)
            .same_file_system(true)
            .into_iter()
            .filter_entry(|e| {
                !e.file_type().is_dir() || e.path().extension().is_none_or(|x| x != "photoslibrary")
            })
        {
            if progress.is_cancelled() {
                break;
            }
            match entry {
                Ok(e) if e.file_type().is_file() => {
                    if let Ok(meta) = e.metadata() {
                        #[cfg(unix)]
                        if !seen.insert(platform::file_identity(&meta)) {
                            continue;
                        }
                        #[cfg(not(unix))]
                        if !seen.insert(e.path().to_path_buf()) {
                            continue;
                        }
                        let bytes = platform::disk_usage(&meta);
                        let kind = if root.kind == Kind::Documents {
                            category(e.path(), home)
                        } else if e.path().starts_with(home.join("Downloads")) {
                            Kind::Downloads
                        } else {
                            root.kind
                        };
                        let b = result.buckets.entry(kind).or_default();
                        b.bytes = b.bytes.saturating_add(bytes);
                        b.files += 1;
                        b.top.push((e.path().to_path_buf(), bytes));
                        b.top.sort_unstable_by(|a, b| b.1.cmp(&a.1));
                        b.top.truncate(20);
                        progress.add(1, bytes);
                    } else {
                        result.unreadable += 1;
                        if root.kind == Kind::Trash {
                            result.buckets.entry(Kind::Trash).or_default().unknown = true;
                        }
                    }
                }
                Ok(_) => {}
                Err(_) => {
                    result.unreadable += 1;
                    if root.kind == Kind::Trash {
                        result.buckets.entry(Kind::Trash).or_default().unknown = true;
                    }
                }
            }
        }
    }
    result.cancelled = progress.is_cancelled();
    result
}

#[cfg(windows)]
fn same_windows_volume(home: &Path, root: &Path) -> bool {
    use std::path::Component;
    match (home.components().next(), root.components().next()) {
        (Some(Component::Prefix(a)), Some(Component::Prefix(b))) => a
            .as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case(&b.as_os_str().to_string_lossy()),
        _ => root.starts_with(home),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn location_wins_and_other_clamps() {
        let h = Path::new("/home/test");
        assert_eq!(
            category(&h.join("Library/Caches/movie.mp4"), h),
            Kind::Caches
        );
        let mut o = StorageOverview {
            buckets: BTreeMap::new(),
            unreadable: 0,
            at: SystemTime::now(),
            cancelled: false,
        };
        o.buckets.insert(
            Kind::Downloads,
            Bucket {
                bytes: 100,
                files: 1,
                unknown: false,
                top: Vec::new(),
            },
        );
        assert_eq!(o.with_disk_used(10).bytes(Kind::Other), 0);
        assert_eq!(
            category(Path::new(r"C:\Users\test\.cargo\registry\movie.mp4"), h),
            Kind::Developer
        );
        assert_eq!(category(&h.join("Videos/clip.mov"), h), Kind::PhotosVideos);
    }

    #[test]
    fn fixture_counts_each_file_once_and_skips_links_and_photos_library() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        fs::create_dir_all(home.join("Downloads")).unwrap();
        fs::create_dir_all(home.join("Library/Caches")).unwrap();
        fs::create_dir_all(home.join("Pictures/Library.photoslibrary")).unwrap();
        fs::write(home.join("Downloads/movie.mp4"), b"download").unwrap();
        fs::write(home.join("Library/Caches/movie.mp4"), b"cache").unwrap();
        #[cfg(unix)]
        fs::hard_link(
            home.join("Downloads/movie.mp4"),
            home.join("Downloads/movie-copy.mp4"),
        )
        .unwrap();
        fs::write(
            home.join("Pictures/Library.photoslibrary/private.jpg"),
            b"secret",
        )
        .unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(home.join("Downloads"), home.join("Pictures/link")).unwrap();
        let report = analyze_with_targets(
            home,
            &[CategoryRoot {
                path: home.join("Library/Caches"),
                kind: Kind::Caches,
            }],
            &Progress::new(),
        );
        assert_eq!(report.buckets.values().map(|b| b.files).sum::<u64>(), 2);
        assert_eq!(report.buckets.get(&Kind::Downloads).unwrap().files, 1);
        assert_eq!(report.buckets.get(&Kind::Caches).unwrap().files, 1);
        assert_eq!(report.buckets.get(&Kind::Downloads).unwrap().top.len(), 1);
    }

    #[test]
    fn largest_files_list_is_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let home = rustclean_safety::platform::canonicalize(dir.path()).unwrap();
        fs::create_dir_all(home.join("Downloads")).unwrap();
        for i in 0..25 {
            fs::write(home.join(format!("Downloads/item-{i}")), vec![0; i + 1]).unwrap();
        }
        let report = analyze(&home, &Progress::new());
        let bucket = report.buckets.get(&Kind::Downloads).unwrap();
        assert_eq!(bucket.files, 25);
        assert_eq!(bucket.top.len(), 20);
        assert!(bucket.top.windows(2).all(|pair| pair[0].1 >= pair[1].1));
    }

    #[test]
    fn cancelled_analysis_is_flagged_partial() {
        let dir = tempfile::tempdir().unwrap();
        let home = rustclean_safety::platform::canonicalize(dir.path()).unwrap();
        fs::create_dir_all(home.join("Downloads")).unwrap();
        fs::write(home.join("Downloads/a"), b"x").unwrap();
        let progress = Progress::new();
        progress.cancel();
        let report = analyze(&home, &progress);
        assert!(report.cancelled);
        assert_eq!(report.buckets.values().map(|b| b.files).sum::<u64>(), 0);
        assert!(!analyze(&home, &Progress::new()).cancelled);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn inaccessible_trash_is_unknown_not_empty() {
        let dir = tempfile::tempdir().unwrap();
        let home = rustclean_safety::platform::canonicalize(dir.path()).unwrap();
        std::os::unix::fs::symlink(home.join("missing"), home.join(".Trash")).unwrap();
        let report = analyze(&home, &Progress::new());
        assert!(report.buckets.get(&Kind::Trash).unwrap().unknown);
    }
}
