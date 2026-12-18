---
type: object
cluster: safety
universe: live
status: verified
verified: 2026-12-18 @ c63043a (working tree)
entity: crates/safety/src/content_guard.rs
---

# Content guard

Pure path patterns for files that are never offered or removed: live databases, VM disks, Git/VCS internals, and key or credential-like paths.

## Why this shape

Rule 6 used to depend on each module remembering to attach `DataFileClassifier` or `SensitiveClassifier`. Junk, App Caches, Developer and Browser did not, so a `.sqlite` or `id_rsa` inside a cache folder could be offered. The patterns now live in `safety` (the lowest crate) so both `core::BaseClassifier` (scan time, every scan) and `PathValidator` (cleanup time) can apply them. A new module cannot opt out.

Matching is deliberately broad: substring for credential words on the lowercased path **below the home folder** (the home path itself and everything above it is ignored, in both its given and resolved forms; maintainer sign-off 2026-12-18, so a user name like `keysmith` protects nothing; outside home the whole path is matched), any component for `.git`, `journal`, `base` and similar. Over-matching hides a file; under-matching can destroy data.

## Shape

- `data_file_reason(path)`: database extensions (including SQLite `-journal`, `sqlite3-wal` and `sqlite3-shm` siblings), VM-disk extensions, `wiredtiger*` names, VCS/database path components. Reason strings are shown in the UI and must stay as they are.
- `sensitive_reason(path)`: fragments such as `wallet`, `keys`, `credential`, `secret`, `seed`, `.pem`, `id_rsa`, plus Firefox credential stores `logins.json`, `key4.db`, `key3.db`, `cert9.db`, `cert8.db`. It also matches credential files narrowly (never as a bare substring): exact names (`.netrc`, `_netrc`, `.npmrc`, `.pypirc`, `.env`, Chromium `Login Data`, `Login Data For Account`, `Cookies`, `Web Data`, each also with a `-journal` suffix), the `.env.` prefix, the `id_ecdsa*`/`id_dsa*` key stems, the `.tfstate`/`.tfstate.backup` suffixes, the folder pairs `.docker/config.json`, `.kube/config`, `gh/hosts.yml`, and the folders `.aws`, `.ssh`, `.gnupg`, `.azure` and `.config/gcloud` as path components, the extensions `.kdbx`, `.ovpn`, `.gpg`, `.asc`, `.p8`, and the names `.htpasswd`, `.pgpass`, `.my.cnf`, `.boto`, `.s3cfg`, `terraform.tfvars`, `*.auto.tfvars`, `kubeconfig`. Safari `Cookies.binarycookies` joins the browser-store names. Reason: "Looks like a key or credential file" (browser stores: "Browser sign-in, cookie or form data is never removed"). Substring hits read: Its path contains "keys", which can mean keys or credentials. Not matched on purpose: `.envrc`, `cookies.txt`, `config.json` outside `.docker`. Over-protected on purpose: `.env.example`.
- `content_protection_reason(path)`: data first, then sensitive. No I/O. `sensitive_reason_below` / `content_protection_reason_below(path, homes)` apply the home scope; `BaseClassifier`, `PathValidator` and `apps::SensitiveClassifier` use them (homes from `ProtectionRules::home_forms` or `platform::process_home_forms`). Data (DB, VM, Git) and credential-file rules always match the whole path. `crates/backup` still calls the whole-path functions on label-relative paths.

## Connected to

- **owned-by:** [BaseClassifier](../scanning/classifier.md) (scan time), [PathValidator](path-validator.md) (`check_lexical` and the resolved real path)
- **joins:** `storage::DataFileClassifier` and `apps::SensitiveClassifier`, now thin wrappers; `storage::data_file_reason` is a re-export
- **looks-like-but-is-not:** [ProtectionRules](protection-rules.md), which lists locations, not file types

## If you change this

- **Hits:** every module's scan results and the cleanup-time check. Widening is safe. Narrowing exposes files in all modules: a rule 6 change that needs maintainer sign-off.
- **Known cost:** a `.db`, `.sqlite`, `base` folder or word like `seed` anywhere in the path makes a cache file Protected, including harmless ones (for example a Windows `thumb.db`). That is accepted.
- **Does not hit:** location lists in `platform.rs`; Docker (no file paths).

## See

- Source: `crates/safety/src/content_guard.rs`
- Rules: [docs/CLAUDE.md](../../../docs/CLAUDE.md) safety rule 6
