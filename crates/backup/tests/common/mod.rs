#![allow(dead_code)]

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustclean_backup::{BackupRequest, Faults, Op, Selection};
use rustclean_safety::platform::{self, canonicalize};

pub struct Fixture {
    pub _tmp: tempfile::TempDir,
    pub base: PathBuf,
    pub home: PathBuf,
    pub src: PathBuf,
    pub dest: PathBuf,
}

pub fn fixture() -> Fixture {
    let tmp = tempfile::tempdir().unwrap();
    let base = canonicalize(tmp.path()).unwrap();
    let home = base.join("home");
    let src = home.join("Documents");
    let dest = base.join("drive");
    for dir in [&src, &dest] {
        fs::create_dir_all(dir).unwrap();
    }
    Fixture {
        _tmp: tmp,
        base,
        home,
        src,
        dest,
    }
}

impl Fixture {
    pub fn write(&self, rel: &str, bytes: &[u8]) -> PathBuf {
        let path = self.src.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, bytes).unwrap();
        path
    }

    pub fn selection(&self) -> Selection {
        Selection {
            roots: vec![self.src.clone()],
            ..Selection::default()
        }
    }

    pub fn request(&self) -> BackupRequest {
        BackupRequest::new(&self.home, &self.dest, "main", self.selection())
    }

    pub fn set_dir(&self) -> PathBuf {
        self.dest.join("RustClean Backup/main")
    }

    pub fn set_dir_on(&self, dest: &Path) -> PathBuf {
        dest.join("RustClean Backup/Latest")
    }

    pub fn copy_of(&self, rel: &str) -> PathBuf {
        self.set_dir().join("files/Documents").join(rel)
    }

    pub fn log_lines(&self) -> Vec<String> {
        let path = platform::app_log_dir(&self.home).join("backup.jsonl");
        fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }
}

pub struct Hook<F>(pub F);

impl<F: Fn(Op<'_>) -> io::Result<()> + Send + Sync> Faults for Hook<F> {
    fn check(&self, op: Op<'_>) -> io::Result<()> {
        (self.0)(op)
    }
}

pub fn hook<F: Fn(Op<'_>) -> io::Result<()> + Send + Sync + 'static>(f: F) -> Arc<dyn Faults> {
    Arc::new(Hook(f))
}

/// Every file and folder under `dir`, relative, sorted.
pub fn tree(dir: &Path) -> Vec<String> {
    fn walk(dir: &Path, base: &Path, out: &mut Vec<String>) {
        let Ok(read) = fs::read_dir(dir) else { return };
        for entry in read.flatten() {
            let path = entry.path();
            out.push(
                path.strip_prefix(base)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned(),
            );
            if entry.file_type().unwrap().is_dir() {
                walk(&path, base, out);
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, dir, &mut out);
    out.sort();
    out
}

pub fn temp_files(dir: &Path) -> Vec<String> {
    tree(dir)
        .into_iter()
        .filter(|p| p.contains(".rustclean-tmp-"))
        .collect()
}
