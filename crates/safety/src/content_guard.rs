//! Content guard: names and places that mark a file as something the user
//! needs (live databases, VM disks, version-control internals, keys and
//! credentials), whichever module found it.
//!
//! Pure path matching with no I/O. It lives in `safety` so that both the
//! scan-time base classifier (`core`) and the removal-time [`PathValidator`]
//! apply it, which means a new module cannot opt out by forgetting to wire a
//! classifier (safety rule 6).
//!
//! Matching is deliberately broad (substring and any-component): over
//! matching only hides a file, under matching can destroy data.
//!
//! [`PathValidator`]: crate::validator::PathValidator

use std::path::{Path, PathBuf};

/// File extensions of live databases.
const DB_EXTENSIONS: &[&str] = &[
    "sqlite",
    "sqlite3",
    "sqlite-wal",
    "sqlite-shm",
    "db",
    "db-wal",
    "db-shm",
    // Rollback journals and WAL siblings: removing a hot journal can corrupt
    // its database.
    "db-journal",
    "sqlite-journal",
    "sqlite3-journal",
    "sqlite3-wal",
    "sqlite3-shm",
    "wt",
    "ldb",
    "mdb",
    "ibd",
    "frm",
    "myd",
    "myi",
    "realm",
    "lmdb",
    "rdb",
    "aof",
];

/// Virtual-machine disks (often in use by a running VM).
const VM_EXTENSIONS: &[&str] = &["vmdk", "vdi", "qcow2", "vhd", "vhdx", "hdd", "utm", "raw"];

/// Path components that indicate database or VCS internals.
const DATA_DIRS: &[&str] = &[
    ".git", ".hg", ".svn", "journal", "pg_wal", "base", "data/db",
];

/// Path fragments that suggest keys or credentials. Anything matching is
/// protected, even inside a genuine leftover.
const SENSITIVE: &[&str] = &[
    "wallet",
    "identity",
    "identities",
    "keys",
    "keystore",
    "keychain",
    "credential",
    "secret",
    "seed",
    "mnemonic",
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    "id_rsa",
    "id_ed25519",
    // Browser credential stores (Firefox profile).
    "logins.json",
    "key4.db",
    "key3.db",
    "cert9.db",
    "cert8.db",
];

/// Credential file names, matched against the whole (lowercased) file name,
/// never as a substring: `.env` must not hit `.envs` or `.environment`.
/// A trailing `-journal` (SQLite rollback journal) is matched as well.
/// Browser entries overlap `browser::engine::PROTECTED_NAMES` on purpose:
/// that list guards the browser module's own profile roots, this one applies
/// to every module wherever such a file turns up.
const CREDENTIAL_NAMES: &[&str] = &[
    ".netrc",
    "_netrc",
    ".npmrc",
    ".pypirc",
    ".env",
    ".htpasswd",
    ".pgpass",
    ".my.cnf",
    ".boto",
    ".s3cfg",
    "terraform.tfvars",
    "kubeconfig",
];

/// File extensions of key stores, VPN profiles and key or signature material.
const CREDENTIAL_EXTENSIONS: &[&str] = &["kdbx", "ovpn", "gpg", "asc", "p8"];

/// Chromium sign-in, cookie and autofill stores. Same matching as
/// `CREDENTIAL_NAMES`, but with a reason that fits a browser file.
const BROWSER_STORE_NAMES: &[&str] = &[
    "login data",
    "login data for account",
    "cookies",
    "web data",
    // Safari.
    "cookies.binarycookies",
];

/// Key-file stems: `id_ecdsa`, `id_ecdsa.pub`, `id_ecdsa_sk`, ...
const CREDENTIAL_KEY_STEMS: &[&str] = &["id_ecdsa", "id_dsa"];

/// File-name prefixes: `.env.local`, `.env.production`, ...
const CREDENTIAL_NAME_PREFIXES: &[&str] = &[".env."];

/// File-name suffixes: Terraform state holds secrets in clear text.
const CREDENTIAL_NAME_SUFFIXES: &[&str] = &[".tfstate", ".tfstate.backup", ".auto.tfvars"];

/// (parent folder, file name) pairs, matched on the last two components.
const CREDENTIAL_PAIRS: &[(&str, &str)] = &[
    (".docker", "config.json"),
    (".kube", "config"),
    ("gh", "hosts.yml"),
];

/// Folders whose whole content is credentials, matched as a path component.
const CREDENTIAL_DIRS: &[&str] = &[".aws", ".ssh", ".gnupg", ".azure"];

/// (parent, child) folder components that must be adjacent: `.config/gcloud`.
const CREDENTIAL_DIR_PAIRS: &[(&str, &str)] = &[(".config", "gcloud")];

const CREDENTIAL_REASON: &str = "Looks like a key or credential file";
const BROWSER_STORE_REASON: &str = "Browser sign-in, cookie or form data is never removed";

/// The reason if the path is a known credential file by exact name, prefix,
/// suffix, folder pair or folder component (never a bare substring).
fn credential_reason(path: &Path) -> Option<&'static str> {
    let s = path.to_string_lossy().replace('\\', "/").to_lowercase();
    let comps: Vec<&str> = s.split('/').filter(|c| !c.is_empty()).collect();
    let &name = comps.last()?;
    if comps[..comps.len() - 1]
        .iter()
        .any(|c| CREDENTIAL_DIRS.contains(c))
    {
        return Some(CREDENTIAL_REASON);
    }
    if comps[..comps.len() - 1]
        .windows(2)
        .any(|w| CREDENTIAL_DIR_PAIRS.contains(&(w[0], w[1])))
    {
        return Some(CREDENTIAL_REASON);
    }
    if let Some((_, ext)) = name.rsplit_once('.')
        && CREDENTIAL_EXTENSIONS.contains(&ext)
    {
        return Some(CREDENTIAL_REASON);
    }
    let base = name.strip_suffix("-journal").unwrap_or(name);
    if BROWSER_STORE_NAMES.contains(&base) {
        return Some(BROWSER_STORE_REASON);
    }
    if CREDENTIAL_NAMES.contains(&base) {
        return Some(CREDENTIAL_REASON);
    }
    if CREDENTIAL_KEY_STEMS.iter().any(|stem| {
        name.strip_prefix(stem)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(['.', '_']))
    }) {
        return Some(CREDENTIAL_REASON);
    }
    if CREDENTIAL_NAME_PREFIXES.iter().any(|p| name.starts_with(p))
        || CREDENTIAL_NAME_SUFFIXES.iter().any(|x| name.ends_with(x))
    {
        return Some(CREDENTIAL_REASON);
    }
    (comps.len() >= 2
        && CREDENTIAL_PAIRS
            .iter()
            .any(|(dir, file)| comps[comps.len() - 2] == *dir && name == *file))
    .then_some(CREDENTIAL_REASON)
}

/// Why a file must never be offered for removal, if it looks like part of a
/// database, a VM disk or version-control internals.
pub fn data_file_reason(path: &Path) -> Option<&'static str> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    if name.starts_with("wiredtiger") || DB_EXTENSIONS.contains(&ext.as_str()) {
        return Some("database file: removing it can corrupt the database");
    }
    if VM_EXTENSIONS.contains(&ext.as_str()) {
        return Some("virtual machine disk: may be in use by a VM");
    }
    let s = path.to_string_lossy().replace('\\', "/").to_lowercase();
    if path.components().any(|c| {
        let c = c.as_os_str().to_string_lossy().to_lowercase();
        DATA_DIRS.contains(&c.as_str()) || c == "pg_version"
    }) || s.contains("/data/db/")
    {
        return Some("part of a database or version-control store");
    }
    None
}

/// Why a file must never be offered for removal, if its path suggests keys
/// or credentials.
///
/// The key/credential words are matched on the whole path. Use
/// [`sensitive_reason_below`] where the user's home folder is known.
pub fn sensitive_reason(path: &Path) -> Option<String> {
    sensitive_reason_below(path, &[])
}

/// Lowercased, `/`-separated form without a Windows verbatim prefix or a
/// trailing separator, for component-wise prefix tests.
fn fold_for_prefix(path: &Path) -> String {
    let s = path.to_string_lossy().replace('\\', "/").to_lowercase();
    let s = s.strip_prefix("//?/").unwrap_or(&s);
    s.trim_end_matches('/').to_string()
}

/// The part of `path` below the first matching home form (case-insensitive,
/// by whole components), or the whole lowercased path if it is outside every
/// home. When several home forms match (nested forms such as `/a/keys` and
/// `/a/keys/inner`), the longest remainder is chosen, which is the shortest
/// matching home form, so the exemption can never widen: the larger scope is
/// always the one inspected.
fn below_home(path: &Path, homes: &[PathBuf]) -> String {
    let full = fold_for_prefix(path);
    let stripped = homes
        .iter()
        .map(|h| fold_for_prefix(h))
        .filter(|h| !h.is_empty())
        .filter_map(|h| full.strip_prefix(&format!("{h}/")).map(str::to_string))
        .max_by_key(|rest| rest.len());
    match stripped {
        Some(rest) => rest,
        // The home folder itself: nothing below it to inspect.
        None if homes.iter().any(|h| fold_for_prefix(h) == full) => String::new(),
        None => path.to_string_lossy().to_lowercase(),
    }
}

/// Like [`sensitive_reason`], but the key/credential words are matched only
/// in the part of the path below the user's home folder (given in every form
/// it can take), so a user name such as `keysmith` or a home under
/// `/Users/secret-x` does not protect everything. A path outside home is
/// matched whole. Credential file names and folders (`.ssh`, `id_ecdsa`, ...)
/// are narrow and still match the whole path.
pub fn sensitive_reason_below(path: &Path, homes: &[PathBuf]) -> Option<String> {
    let scope = below_home(path, homes);
    SENSITIVE
        .iter()
        .find(|s| scope.contains(*s))
        .map(|s| format!("Its path contains \"{s}\", which can mean keys or credentials"))
        .or_else(|| credential_reason(path).map(str::to_string))
}

/// [`content_protection_reason`] with the key/credential words matched only
/// below the home folder (see [`sensitive_reason_below`]). Database, VM, Git
/// and credential-file rules still match the whole path.
pub fn content_protection_reason_below(path: &Path, homes: &[PathBuf]) -> Option<String> {
    data_file_reason(path)
        .map(str::to_string)
        .or_else(|| sensitive_reason_below(path, homes))
}

/// The reason from either guard: data files first, then sensitive paths.
pub fn content_protection_reason(path: &Path) -> Option<String> {
    data_file_reason(path)
        .map(str::to_string)
        .or_else(|| sensitive_reason(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_files_are_recognised() {
        for p in [
            "/h/OrbStack/docker/volumes/x/journal/WiredTigerPreplog.0000000001",
            "/h/app/data/db/collection-0.wt",
            "/h/app/dev.sqlite3",
            "/h/vm/disk.qcow2",
            "/h/proj/.git/objects/pack/pack-1.pack",
            "/h/pg/base/16384/1259",
        ] {
            assert!(data_file_reason(Path::new(p)).is_some(), "{p}");
        }
        for p in [
            "/h/Downloads/movie.mp4",
            "/h/proj/assets/logo.png",
            "/h/Downloads/setup.dmg",
        ] {
            assert!(data_file_reason(Path::new(p)).is_none(), "{p}");
        }
    }

    #[test]
    fn reasons_are_stable() {
        assert_eq!(
            data_file_reason(Path::new("/h/a.sqlite")),
            Some("database file: removing it can corrupt the database")
        );
        assert_eq!(
            data_file_reason(Path::new("/h/a.vmdk")),
            Some("virtual machine disk: may be in use by a VM")
        );
        assert_eq!(
            data_file_reason(Path::new("/h/p/.git/x")),
            Some("part of a database or version-control store")
        );
        assert_eq!(
            sensitive_reason(Path::new("/h/Keys/a")).as_deref(),
            Some("Its path contains \"keys\", which can mean keys or credentials")
        );
    }

    #[test]
    fn sensitive_paths_and_browser_credential_stores() {
        for p in [
            "/x/wallets/main.json",
            "/x/id_ed25519",
            "/x/credentials.json",
            "/x/Profiles/abc/logins.json",
            "/x/Profiles/abc/KEY4.db",
            "/x/Profiles/abc/key3.db",
            "/x/Profiles/abc/cert9.db",
            "/x/Profiles/abc/cert8.db",
        ] {
            assert!(sensitive_reason(Path::new(p)).is_some(), "{p}");
            assert!(content_protection_reason(Path::new(p)).is_some(), "{p}");
        }
        assert!(sensitive_reason(Path::new("/x/cache.db")).is_none());
        assert!(content_protection_reason(Path::new("/x/Cache/f_000001")).is_none());
    }

    #[test]
    fn data_reason_comes_first() {
        assert_eq!(
            content_protection_reason(Path::new("/x/key4.db")).as_deref(),
            Some("database file: removing it can corrupt the database")
        );
    }
}

#[cfg(test)]
mod verification_tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn matching_is_case_insensitive() {
        for p in [
            "/x/ID_RSA",
            "/x/Credentials.JSON",
            "/x/.GIT/config",
            "/x/p/.Git/HEAD",
            "/x/X.SQLITE",
            "/x/DISK.VMDK",
            "/x/WiredTiger.wt",
        ] {
            assert!(content_protection_reason(Path::new(p)).is_some(), "{p}");
        }
    }

    #[test]
    fn sqlite_journal_siblings_are_guarded() {
        for p in [
            "/x/a.db-journal",
            "/x/a.sqlite-journal",
            "/x/a.sqlite3-journal",
            "/x/a.sqlite3-wal",
            "/x/a.sqlite3-shm",
        ] {
            assert!(content_protection_reason(Path::new(p)).is_some(), "{p}");
            assert!(data_file_reason(Path::new(p)).is_some(), "{p}");
        }
    }

    #[test]
    fn credential_files_are_guarded() {
        for p in [
            "/h/.ssh/id_ecdsa",
            "/x/id_ecdsa.pub",
            "/x/id_ecdsa_sk",
            "/x/ID_DSA",
            "/x/id_dsa.pub",
            "/h/.netrc",
            "/h/_netrc",
            "/h/.npmrc",
            "/h/.pypirc",
            "/h/infra/terraform.tfstate",
            "/h/infra/terraform.tfstate.backup",
            "/h/app/.env",
            "/h/app/.env.local",
            "/h/app/.env.production",
            "/h/vault.kdbx",
            "/h/work.OVPN",
            "/h/key.gpg",
            "/h/sig.asc",
            "/h/AuthKey_ABC.p8",
            "/h/.htpasswd",
            "/h/.pgpass",
            "/h/.my.cnf",
            "/h/.boto",
            "/h/.s3cfg",
            "/h/infra/terraform.tfvars",
            "/h/infra/prod.auto.tfvars",
            "/h/.kube/kubeconfig",
            "/h/kubeconfig",
            "/h/.azure/accessTokens.json",
            "/h/.config/gcloud/properties",
            "/h/.docker/config.json",
            "/h/.kube/config",
            "/h/.config/gh/hosts.yml",
            "/h/.aws/anything/at/all",
            "/h/work/.gnupg/pubring.kbx",
            "/h/work/.SSH/known_hosts",
        ] {
            assert_eq!(
                content_protection_reason(Path::new(p)).as_deref(),
                Some(CREDENTIAL_REASON),
                "{p}"
            );
        }
    }

    #[test]
    fn browser_stores_have_their_own_reason() {
        for p in [
            "/p/Default/Login Data",
            "/p/Default/Login Data For Account",
            "/p/Default/Login Data-journal",
            "/p/Default/Cookies",
            "/p/Default/Web Data",
            "/h/Library/Cookies/Cookies.binarycookies",
        ] {
            assert_eq!(
                content_protection_reason(Path::new(p)).as_deref(),
                Some(BROWSER_STORE_REASON),
                "{p}"
            );
        }
    }

    #[test]
    fn credential_near_misses_are_not_guarded() {
        for p in [
            // `.env` is an exact name / `.env.` prefix, never a substring.
            "/h/proj/.envs/cache/f",
            "/h/proj/.environment/f",
            "/h/proj/venv/.env-cache",
            "/h/miniconda/envs/x/lib/f.so",
            // direnv's `.envrc` is a script, not a secrets file (accepted).
            "/h/proj/.envrc",
            // `config.json` / `config` / `hosts.yml` only count in their folder.
            "/h/Library/Caches/app/config.json",
            "/h/proj/.dockerignore",
            "/h/Library/Caches/app/config",
            "/h/Library/Caches/app/hosts.yml",
            // Exported cookie text and look-alike names are not Chromium stores.
            "/h/Library/Caches/app/cookies.txt",
            "/h/Library/Caches/app/CookiesCache/f_000001",
            "/h/Library/Caches/app/login data.png",
            "/h/Library/Caches/app/web data.json",
            // `.aws`/`.ssh`/`.gnupg` are components, not substrings.
            "/h/Library/Caches/app/aws/f",
            "/h/Library/Caches/app/.awsome/f",
            "/h/Library/Caches/app/.sshd_cache/f",
            "/h/Library/Caches/app/my.ssh.txt",
            // Look-alike key and state names.
            "/h/Library/Caches/app/id_ecdsa2",
            "/h/Library/Caches/app/id_dsalike",
            "/h/Library/Caches/app/x.tfstates",
            "/h/Library/Caches/app/tfstate",
            "/h/Library/Caches/app/readme.ascii",
            "/h/Library/Caches/app/ovpn",
            "/h/Library/Caches/app/x.kdbx.png",
            "/h/Library/Caches/app/gpg",
            "/h/Library/Caches/app/key.p8x",
            "/h/Library/Caches/app/htpasswd",
            "/h/Library/Caches/app/pgpass.txt",
            "/h/Library/Caches/app/my.cnf",
            "/h/Library/Caches/app/boto",
            "/h/Library/Caches/app/terraform.tfvars.json",
            "/h/Library/Caches/app/x.tfvars",
            "/h/Library/Caches/app/kubeconfig.bak",
            "/h/Library/Caches/app/azure/f",
            "/h/Library/Caches/app/gcloud/f",
            "/h/.config/other/gcloud",
            "/h/Library/Caches/app/Cookies.binarycookies.png",
        ] {
            assert!(content_protection_reason(Path::new(p)).is_none(), "{p}");
        }
    }

    #[test]
    fn credential_rules_never_lower_existing_protection() {
        // Existing substring rules still win and keep their reason text.
        assert_eq!(
            content_protection_reason(Path::new("/h/.ssh/id_rsa")).as_deref(),
            Some("Its path contains \"id_rsa\", which can mean keys or credentials")
        );
    }

    #[test]
    fn sqlite_siblings_are_guarded() {
        // All SQLite siblings are matched by extension (`-journal` is also
        // covered by `sqlite_journal_siblings_are_guarded`).
        for p in [
            "/x/a.sqlite-wal",
            "/x/a.sqlite-shm",
            "/x/a.db-wal",
            "/x/a.db-shm",
        ] {
            assert!(data_file_reason(Path::new(p)).is_some(), "{p}");
        }
    }

    #[test]
    fn sensitive_word_only_in_an_ancestor_above_the_scan_root_still_matches() {
        // The key/credential words are matched on the whole path when no home
        // is known, and below home when it is: a scan root under
        // ~/Secrets/... still hides everything beneath it.
        assert!(sensitive_reason(Path::new("/home/u/Secrets/proj/cache/f_000001")).is_some());
        assert!(sensitive_reason(Path::new("/home/u/proj/cache/f_000001")).is_none());
        let home = [PathBuf::from("/home/u")];
        assert!(
            sensitive_reason_below(Path::new("/home/u/Secrets/proj/cache/f_000001"), &home)
                .is_some()
        );
    }

    #[test]
    fn home_prefix_is_not_searched_for_sensitive_words() {
        let keysmith = [PathBuf::from("/x/keysmith")];
        // The user name holds "keys" and a harmless cache file is not hidden.
        let cache = Path::new("/x/keysmith/Library/Caches/app/f_000001");
        assert!(sensitive_reason_below(cache, &keysmith).is_none());
        assert!(content_protection_reason_below(cache, &keysmith).is_none());
        // The same path is hidden when no home is known (old behaviour).
        assert!(sensitive_reason(cache).is_some());
        // Other homes holding words, matched case-insensitively.
        let secret = [PathBuf::from("/Users/Secret-X")];
        assert!(
            sensitive_reason_below(Path::new("/users/secret-x/Library/Caches/a/f"), &secret)
                .is_none()
        );
        // The home folder itself has nothing below it.
        assert!(sensitive_reason_below(Path::new("/x/keysmith"), &keysmith).is_none());
        // Below home, everything is still checked.
        let u = [PathBuf::from("/x/u")];
        assert!(sensitive_reason_below(Path::new("/x/u/Secrets/a"), &u).is_some());
        assert!(
            sensitive_reason_below(
                Path::new("/x/u/Library/Caches/eslint-visitor-keys/README"),
                &u
            )
            .is_some()
        );
        // Outside home the whole path counts.
        assert!(sensitive_reason_below(Path::new("/opt/keys/cache/f"), &u).is_some());
        assert!(sensitive_reason_below(Path::new("/x/u2/keys/f"), &u).is_some());
        // A sibling whose name starts with the home name is not "inside" it.
        assert!(sensitive_reason_below(Path::new("/x/keysmith2/cache/f"), &keysmith).is_some());
    }

    #[test]
    fn home_scope_covers_only_the_substring_rule() {
        let home = [PathBuf::from("/x/keysmith")];
        // Data and credential rules keep matching the whole path.
        assert!(
            content_protection_reason_below(Path::new("/x/keysmith/a.sqlite"), &home).is_some()
        );
        assert!(
            content_protection_reason_below(Path::new("/x/keysmith/.git/HEAD"), &home).is_some()
        );
        assert!(
            content_protection_reason_below(Path::new("/x/keysmith/.ssh/known_hosts"), &home)
                .is_some()
        );
        // An ancestor above home that is a credential folder still matches.
        let nested = [PathBuf::from("/x/.ssh/u")];
        assert!(
            content_protection_reason_below(Path::new("/x/.ssh/u/Library/f"), &nested).is_some()
        );
    }

    #[test]
    fn nested_home_forms_inspect_the_larger_scope() {
        let homes = [PathBuf::from("/a/keys"), PathBuf::from("/a/keys/inner")];
        // Below the shorter form there is "seedling": it must be inspected,
        // even though the longer form would exempt it.
        assert!(sensitive_reason_below(Path::new("/a/keys/seedling/f"), &homes).is_some());
        // Nothing sensitive below either form.
        assert!(sensitive_reason_below(Path::new("/a/keys/inner/c/f"), &homes).is_none());
        // Order of the forms does not matter.
        let rev = [homes[1].clone(), homes[0].clone()];
        assert!(sensitive_reason_below(Path::new("/a/keys/seedling/f"), &rev).is_some());
    }

    #[test]
    fn degenerate_homes_exempt_nothing() {
        // A home of "/" or "" must not strip anything: the whole path counts.
        for home in ["/", ""] {
            let homes = [PathBuf::from(home)];
            assert!(
                sensitive_reason_below(Path::new("/keys/x"), &homes).is_some(),
                "{home:?}"
            );
            assert!(
                sensitive_reason_below(Path::new("/opt/Secrets/x"), &homes).is_some(),
                "{home:?}"
            );
        }
        // A bare drive root strips only the drive letter, so the folders
        // below it (including a user folder named like a key) still count.
        let drive = [PathBuf::from(r"C:\")];
        assert!(sensitive_reason_below(Path::new(r"C:\Users\keys\f"), &drive).is_some());
        assert!(sensitive_reason_below(Path::new(r"C:\Users\u\Secrets\f"), &drive).is_some());
    }

    #[test]
    fn dot_dot_segments_do_not_hide_a_sensitive_word() {
        let home = [PathBuf::from("/home/u")];
        assert!(sensitive_reason_below(Path::new("/home/u/../secret/x"), &home).is_some());
        assert!(sensitive_reason_below(Path::new("/home/keysmith/../u/c/f"), &home).is_some());
    }

    #[test]
    fn verbatim_unc_home_gives_no_strip_and_over_protects() {
        // The verbatim form does not line up with the plain UNC spelling, so
        // nothing is exempted: the whole path is searched (safe direction).
        let home = [PathBuf::from(r"\\?\UNC\server\share\keys")];
        assert!(
            sensitive_reason_below(Path::new(r"\\server\share\keys\Library\f"), &home).is_some()
        );
    }

    #[test]
    fn both_home_forms_and_windows_spellings_are_stripped() {
        let homes = [PathBuf::from("/home/keys"), PathBuf::from("/var/home/keys")];
        assert!(sensitive_reason_below(Path::new("/home/keys/c/f"), &homes).is_none());
        assert!(sensitive_reason_below(Path::new("/var/home/keys/c/f"), &homes).is_none());
        assert!(sensitive_reason_below(Path::new("/var/home/keys/Secrets/f"), &homes).is_some());
        // Trailing separator on home, and a Windows verbatim prefix and
        // backslashes (matched as plain text on every OS).
        let trailing = [PathBuf::from("/home/keys/")];
        assert!(sensitive_reason_below(Path::new("/home/keys/c/f"), &trailing).is_none());
        let win = [PathBuf::from(r"C:\Users\Keysmith")];
        assert!(
            sensitive_reason_below(Path::new(r"\\?\c:\users\keysmith\AppData\f"), &win).is_none()
        );
        assert!(sensitive_reason_below(Path::new(r"C:\Users\Keysmith\Secrets\f"), &win).is_some());
    }

    #[test]
    fn no_pattern_from_head_was_dropped() {
        const OLD_DB: &[&str] = &[
            "sqlite",
            "sqlite3",
            "sqlite-wal",
            "sqlite-shm",
            "db",
            "db-wal",
            "db-shm",
            "wt",
            "ldb",
            "mdb",
            "ibd",
            "frm",
            "myd",
            "myi",
            "realm",
            "lmdb",
            "rdb",
            "aof",
        ];
        const OLD_VM: &[&str] = &["vmdk", "vdi", "qcow2", "vhd", "vhdx", "hdd", "utm", "raw"];
        const OLD_DIRS: &[&str] = &[".git", ".hg", ".svn", "journal", "pg_wal", "base"];
        const OLD_SENS: &[&str] = &[
            "wallet",
            "identity",
            "identities",
            "keys",
            "keystore",
            "keychain",
            "credential",
            "secret",
            "seed",
            "mnemonic",
            ".pem",
            ".key",
            ".p12",
            ".pfx",
            "id_rsa",
            "id_ed25519",
        ];
        for e in OLD_DB {
            assert!(
                data_file_reason(Path::new(&format!("/x/f.{e}"))).is_some(),
                "{e}"
            );
        }
        for e in OLD_VM {
            assert!(
                data_file_reason(Path::new(&format!("/x/f.{e}"))).is_some(),
                "{e}"
            );
        }
        for d in OLD_DIRS {
            assert!(
                data_file_reason(Path::new(&format!("/x/{d}/f"))).is_some(),
                "{d}"
            );
        }
        assert!(data_file_reason(Path::new("/x/data/db/f")).is_some());
        assert!(data_file_reason(Path::new("/x/PG_VERSION")).is_some());
        for s in OLD_SENS {
            assert!(
                sensitive_reason(Path::new(&format!("/x/{s}"))).is_some(),
                "{s}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_separators_are_normalised() {
        assert!(data_file_reason(Path::new(r"C:\Users\u\proj\.git\HEAD")).is_some());
        assert!(sensitive_reason(Path::new(r"C:\Users\u\.docker\config.json")).is_some());
        assert!(sensitive_reason(Path::new(r"C:\Users\u\.aws\cache\f")).is_some());
    }
}
