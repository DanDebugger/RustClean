//! Compiled-in detection rules: static metadata plus pure functions over
//! facts that the collectors gather. Rules do no I/O.

pub mod file;
pub mod persistence;
pub mod process;

use std::path::Path;

use crate::model::RuleMeta;

/// Every rule: startup, then process, then file rules, each in ID order.
pub fn all() -> Vec<&'static RuleMeta> {
    fn by_id<C>(table: &[(&'static RuleMeta, C)]) -> Vec<&'static RuleMeta> {
        let mut rules: Vec<_> = table.iter().map(|(meta, _)| *meta).collect();
        rules.sort_by_key(|meta| meta.id);
        rules
    }
    [
        by_id(persistence::RULES),
        by_id(persistence::BASELINE_RULES),
        by_id(process::RULES),
        by_id(file::RULES),
    ]
    .concat()
}

const TEMPORARY: &str = "a temporary folder";

/// Folders a legitimately installed program rarely runs from. Shared by the
/// startup and running-process rules. `temp_dir` is this user's temporary
/// folder, which can be anywhere (`TMPDIR`).
pub(crate) fn unusual_location(path: &Path, temp_dir: &Path) -> Option<&'static str> {
    const CHECKS: &[(&str, &str)] = &[
        ("/tmp/", TEMPORARY),
        ("/private/tmp/", TEMPORARY),
        ("/var/tmp/", TEMPORARY),
        ("/private/var/folders/", TEMPORARY),
        ("/var/folders/", TEMPORARY),
        ("/users/shared/", "the shared Users folder"),
        ("/downloads/", "the Downloads folder"),
        ("/appdata/local/temp/", TEMPORARY),
        ("/dev/shm/", "shared memory"),
    ];
    let s = path.to_string_lossy().replace('\\', "/").to_lowercase();
    CHECKS
        .iter()
        .find(|(needle, _)| s.contains(needle))
        .map(|(_, what)| *what)
        .or_else(|| {
            // A relative or root TMPDIR would match nearly everything.
            (temp_dir.is_absolute() && temp_dir.parent().is_some() && path.starts_with(temp_dir))
                .then_some(TEMPORARY)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unusual_locations_cover_both_former_lists() {
        let temp = Path::new("/custom/scratch");
        for path in [
            "/tmp/a",
            "/private/tmp/a",
            "/var/tmp/a",
            "/private/var/folders/x/T/a",
            "/var/folders/x/T/a",
            "/Users/Shared/a",
            "/home/test/Downloads/a",
            r"C:\Users\test\AppData\Local\Temp\a.exe",
            "/dev/shm/a",
            "/custom/scratch/a",
        ] {
            assert!(unusual_location(Path::new(path), temp).is_some(), "{path}");
        }
        for path in [
            "/usr/bin/ls",
            "/Applications/Demo.app/Contents/MacOS/Demo",
            "/custom/scratchpad/a",
            "/opt/downloads-manager/bin/a",
        ] {
            assert_eq!(unusual_location(Path::new(path), temp), None, "{path}");
        }
    }

    #[test]
    fn a_degenerate_temp_dir_does_not_flag_everything() {
        for temp in ["", "/", "relative"] {
            assert_eq!(
                unusual_location(Path::new("/usr/bin/ls"), Path::new(temp)),
                None
            );
        }
    }
}
