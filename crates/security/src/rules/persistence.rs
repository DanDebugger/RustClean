//! Rules for startup items (PER-*).

use std::path::{Component, Path, PathBuf};

use super::unusual_location;
use crate::baseline::Change;
use crate::model::{Evidence, EvidenceKind, RuleMeta, Severity};

/// What the collector knows about one startup item.
#[derive(Debug, Clone, Copy)]
pub struct StartupFacts<'a> {
    pub definition: &'a Path,
    /// File name of the definition, or the registry value name.
    pub entry_name: &'a str,
    pub program: Option<&'a Path>,
    /// The program is an absolute path and nothing exists there.
    pub program_missing: bool,
    pub arguments: &'a [String],
    /// Why the definition could not be read or parsed.
    pub read_error: Option<&'a str>,
    /// Set when the definition is a link: the raw `read_link` result.
    pub link_target: Option<&'a Path>,
    pub temp_dir: &'a Path,
}

pub static PROGRAM_MISSING: RuleMeta = RuleMeta {
    id: "PER-001",
    title: "Startup program is missing",
    severity: Severity::Info,
    explanation: "The program this item starts no longer exists.",
    benign_causes: "An uninstalled or moved app that left its startup entry behind.",
};

pub static UNUSUAL_LOCATION: RuleMeta = RuleMeta {
    id: "PER-002",
    title: "Starts from an unusual location",
    severity: Severity::Review,
    explanation: "The program lives in a temporary, download or shared folder.",
    benign_causes: "Installers and updaters that stage a helper there, or tools run from Downloads.",
};

pub static HIDDEN_NAME: RuleMeta = RuleMeta {
    id: "PER-003",
    title: "Hidden startup file",
    severity: Severity::Review,
    explanation: "The program or the definition file has a hidden name.",
    benign_causes: "Developer tools and dotfile setups that use hidden names.",
};

pub static INLINE_SCRIPT: RuleMeta = RuleMeta {
    id: "PER-004",
    title: "Runs inline script code",
    severity: Severity::Review,
    explanation: "An interpreter is started with code on its command line.",
    benign_causes: "Small wrappers that set environment variables or wait before starting an app.",
};

pub static DOWNLOAD_AND_EXECUTE: RuleMeta = RuleMeta {
    id: "PER-005",
    title: "Downloads and runs code",
    severity: Severity::Review,
    explanation: "The command fetches content from the internet and runs it.",
    benign_causes: "Self-updating scripts written by an administrator or developer.",
};

pub static UNREADABLE: RuleMeta = RuleMeta {
    id: "PER-006",
    title: "Definition could not be read",
    severity: Severity::Info,
    explanation: "The definition is a link, too large, not a regular file or not valid.",
    benign_causes: "Links made by Homebrew, systemd or dotfile managers; damaged leftovers.",
};

pub static LINK_TO_UNUSUAL_LOCATION: RuleMeta = RuleMeta {
    id: "PER-007",
    title: "Linked definition in an unusual location",
    severity: Severity::Review,
    explanation: "The definition is a link into a temporary, download, shared or hidden folder.",
    benign_causes: "Dotfile managers that link startup files from a hidden folder.",
};

pub static NEW_SINCE_BASELINE: RuleMeta = RuleMeta {
    id: "PER-010",
    title: "New since last baseline",
    severity: Severity::Review,
    explanation: "This startup item was not there when the baseline was recorded.",
    benign_causes: "Installing or updating an app often adds a startup item.",
};

pub static CHANGED_SINCE_BASELINE: RuleMeta = RuleMeta {
    id: "PER-011",
    title: "Definition or program changed",
    severity: Severity::Review,
    explanation: "The startup definition, or the program it starts, is different from what the baseline recorded.",
    benign_causes: "App and system updates replace programs and rewrite their startup entries.",
};

/// What the baseline comparison knows about one startup item.
#[derive(Debug, Clone, Copy)]
pub struct BaselineFacts<'a> {
    pub definition: &'a Path,
    pub program: Option<&'a Path>,
    pub change: Change,
}

type BaselineCheck = fn(&BaselineFacts<'_>) -> Option<Evidence>;

/// Rules that compare with the baseline. They only ever add detections: the
/// baseline never hides what another rule found.
pub(crate) static BASELINE_RULES: &[(&RuleMeta, BaselineCheck)] = &[
    (&NEW_SINCE_BASELINE, new_since_baseline),
    (&CHANGED_SINCE_BASELINE, changed_since_baseline),
];

fn new_since_baseline(f: &BaselineFacts<'_>) -> Option<Evidence> {
    (f.change == Change::New).then(|| {
        f.program
            .map(|p| (EvidenceKind::Program, shown(p)))
            .into_iter()
            .collect()
    })
}

fn changed_since_baseline(f: &BaselineFacts<'_>) -> Option<Evidence> {
    let Change::Changed {
        definition,
        program,
    } = f.change
    else {
        return None;
    };
    let mut evidence: Evidence = [(definition, "the definition"), (program, "the program")]
        .into_iter()
        .filter(|(changed, _)| *changed)
        .map(|(_, what)| (EvidenceKind::Changed, what.to_string()))
        .collect();
    if let Some(p) = f.program {
        evidence.push((EvidenceKind::Program, shown(p)));
    }
    Some(evidence)
}

type Check = fn(&StartupFacts<'_>) -> Option<Evidence>;

/// In the order findings are shown on an item.
pub(crate) static RULES: &[(&RuleMeta, Check)] = &[
    (&UNREADABLE, unreadable),
    (&LINK_TO_UNUSUAL_LOCATION, link_to_unusual_location),
    (&PROGRAM_MISSING, program_missing),
    (&UNUSUAL_LOCATION, program_in_unusual_location),
    (&HIDDEN_NAME, hidden_name),
    (&INLINE_SCRIPT, inline_script),
    (&DOWNLOAD_AND_EXECUTE, download_and_execute),
];

fn shown(path: &Path) -> String {
    path.display().to_string()
}

fn unreadable(f: &StartupFacts<'_>) -> Option<Evidence> {
    Some(vec![(EvidenceKind::ReadError, f.read_error?.to_string())])
}

fn program_missing(f: &StartupFacts<'_>) -> Option<Evidence> {
    let program = f.program.filter(|_| f.program_missing)?;
    Some(vec![(EvidenceKind::Program, shown(program))])
}

fn program_in_unusual_location(f: &StartupFacts<'_>) -> Option<Evidence> {
    let program = f.program?;
    let what = unusual_location(program, f.temp_dir)?;
    Some(vec![
        (EvidenceKind::Location, what.to_string()),
        (EvidenceKind::Program, shown(program)),
    ])
}

/// One detection even when both the definition and the program are hidden.
fn hidden_name(f: &StartupFacts<'_>) -> Option<Evidence> {
    let mut evidence = Vec::new();
    if f.entry_name.starts_with('.') {
        evidence.push((EvidenceKind::HiddenName, f.entry_name.to_string()));
    }
    if let Some(name) = f.program.and_then(Path::file_name) {
        let name = name.to_string_lossy();
        if name.starts_with('.') {
            evidence.push((EvidenceKind::HiddenName, name.into_owned()));
        }
    }
    (!evidence.is_empty()).then_some(evidence)
}

const INTERPRETERS: &[(&str, &[&str])] = &[
    ("sh", &["-c"]),
    ("bash", &["-c"]),
    ("zsh", &["-c"]),
    ("dash", &["-c"]),
    ("python", &["-c"]),
    ("python3", &["-c"]),
    ("perl", &["-e"]),
    ("ruby", &["-e"]),
    ("osascript", &["-e"]),
    ("node", &["-e", "--eval"]),
    ("powershell", &["-command", "-c", "-encodedcommand", "-enc"]),
    (
        "powershell.exe",
        &["-command", "-c", "-encodedcommand", "-enc"],
    ),
    ("pwsh", &["-command", "-c", "-encodedcommand", "-enc"]),
    ("cmd.exe", &["/c"]),
];

fn inline_script(f: &StartupFacts<'_>) -> Option<Evidence> {
    let exe = f.program?.file_name()?.to_string_lossy().to_lowercase();
    let (name, flags) = INTERPRETERS.iter().find(|(n, _)| exe == *n)?;
    f.arguments
        .iter()
        .any(|a| flags.contains(&a.to_lowercase().as_str()))
        .then(|| vec![(EvidenceKind::Interpreter, (*name).to_string())])
}

fn download_and_execute(f: &StartupFacts<'_>) -> Option<Evidence> {
    f.program?;
    let joined = f.arguments.join(" ").to_lowercase();
    let fetch = [
        "curl ",
        "wget ",
        "invoke-webrequest",
        "iwr ",
        "downloadstring",
    ]
    .into_iter()
    .find(|p| joined.contains(p))?;
    let run = [
        "| sh",
        "|sh",
        "| bash",
        "|bash",
        "| python",
        "invoke-expression",
    ]
    .into_iter()
    .find(|p| joined.contains(p))
    .or_else(|| invokes_iex(&joined).then_some("iex"))?;
    Some(vec![
        (EvidenceKind::Pattern, fetch.trim().to_string()),
        (EvidenceKind::Pattern, run.to_string()),
    ])
}

/// `iex` (PowerShell's `Invoke-Expression` alias) as a word of its own, not
/// as part of a name such as `iexplore`, `iex.example` or `/opt/iex/`.
/// `text` must be lower case.
fn invokes_iex(text: &str) -> bool {
    let word = |c: char| c.is_alphanumeric() || c == '_' || c == '-';
    text.match_indices("iex").any(|(at, found)| {
        let before = text[..at].chars().next_back();
        let after = text[at + found.len()..].chars().next();
        // `\iex` may be module-qualified, so a backslash only ends it.
        !before.is_some_and(|c| word(c) || matches!(c, '.' | '/' | '$'))
            && !after.is_some_and(|c| word(c) || matches!(c, '.' | '/' | '\\'))
    })
}

fn link_to_unusual_location(f: &StartupFacts<'_>) -> Option<Evidence> {
    let target = resolve_lexically(f.definition, f.link_target?);
    let what = unusual_location(&target, f.temp_dir)
        .or_else(|| in_hidden_folder(&target).then_some("a hidden folder"))?;
    Some(vec![
        (EvidenceKind::Location, what.to_string()),
        (EvidenceKind::LinkTarget, shown(&target)),
    ])
}

/// Where `target` points, worked out from the text alone: nothing on disk is
/// opened or followed.
fn resolve_lexically(link: &Path, target: &Path) -> PathBuf {
    let joined = link.parent().unwrap_or(Path::new("")).join(target);
    let mut out = PathBuf::new();
    for component in joined.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

/// A hidden folder other than the ones package managers and systemd use.
fn in_hidden_folder(target: &Path) -> bool {
    let Some(parent) = target.parent() else {
        return false;
    };
    let mut folders = format!("{}/", parent.to_string_lossy().replace('\\', "/"));
    // The Nix store is read-only and keeps a home-like tree inside it.
    if folders.starts_with("/nix/store/") {
        return false;
    }
    for usual in [
        "/.linuxbrew/",
        "/.config/systemd/",
        "/.local/share/systemd/",
        "/.local/share/flatpak/",
        "/.nix-profile/",
    ] {
        folders = folders.replace(usual, "/");
    }
    folders.contains("/.")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iex_is_matched_only_as_a_command() {
        for yes in [
            "iex(new-object net.webclient).downloadstring('x')",
            "iex (iwr http://x.example)",
            "iwr http://x.example | iex",
            "iwr http://x.example|iex",
            "$x = iwr u; iex $x",
            "iex$x",
            "\"iex $x\"",
            "& {iex $_}",
            "x;iex;y",
            "(iex)",
            r"microsoft.powershell.utility\iex $x",
            "iex",
            "iexplore.exe; iex $x",
        ] {
            assert!(invokes_iex(yes), "{yes}");
        }
        for no in [
            "curl http://x.example/iexplore",
            "iexpress.exe /q",
            "--profile=piex",
            "bin/iex-server",
            "https://iex.example.com/",
            "/opt/iex/run",
            r"c:\iex\run.bat",
            "notiex $x",
            "$iex",
            "iex_cache",
        ] {
            assert!(!invokes_iex(no), "{no}");
        }
    }

    #[test]
    fn link_targets_resolve_without_touching_the_disk() {
        let link = Path::new("/home/test/.config/systemd/user/a.service");
        assert_eq!(
            resolve_lexically(link, Path::new("../../../Downloads/./a.service")),
            Path::new("/home/test/Downloads/a.service")
        );
        assert_eq!(
            resolve_lexically(link, Path::new("/usr/lib/systemd/user/a.service")),
            Path::new("/usr/lib/systemd/user/a.service")
        );
    }

    fn link_concern(definition: &str, target: &str) -> Option<String> {
        let facts = StartupFacts {
            definition: Path::new(definition),
            entry_name: "a",
            program: None,
            program_missing: false,
            arguments: &[],
            read_error: Some("link"),
            link_target: Some(Path::new(target)),
            temp_dir: Path::new("/custom/scratch"),
        };
        link_to_unusual_location(&facts).map(|e| e[0].1.clone())
    }

    #[test]
    fn links_into_temporary_download_or_hidden_folders_are_flagged() {
        let agent = "/Users/test/Library/LaunchAgents/a.plist";
        for target in [
            "/tmp/a.plist",
            "/custom/scratch/a.plist",
            "../../Downloads/a.plist",
            "/Users/test/.cache-x/a.plist",
            "../../.hidden/a.plist",
            "/Users/test/.config/other/a.plist",
            "/home/linuxbrew/.linuxbrew/.stash/a.service",
        ] {
            assert!(link_concern(agent, target).is_some(), "{target}");
        }
    }

    #[test]
    fn homebrew_and_systemd_links_are_not_flagged() {
        let agent = "/Users/test/Library/LaunchAgents/a.plist";
        let unit = "/home/test/.config/systemd/user/a.service";
        for (link, target) in [
            (agent, "/opt/homebrew/opt/redis/homebrew.mxcl.redis.plist"),
            (
                agent,
                "/usr/local/Cellar/redis/7.0/homebrew.mxcl.redis.plist",
            ),
            (
                unit,
                "/home/linuxbrew/.linuxbrew/opt/redis/homebrew.redis.service",
            ),
            (unit, "/usr/lib/systemd/user/a.service"),
            (unit, "b.service"),
            (unit, "/dev/null"),
            (unit, "/home/test/.local/share/systemd/user/a.service"),
            (
                unit,
                "/nix/store/abc-home-manager-files/.config/systemd/user/a.service",
            ),
            // Only folders count, not a hidden file name.
            (agent, "/opt/tool/.a.plist"),
        ] {
            assert_eq!(link_concern(link, target), None, "{target}");
        }
    }
}
