//! File classification into SAFE / REVIEW / PROTECTED / UNKNOWN.

use std::path::Path;

use rustclean_safety::ProtectionRules;
use rustclean_safety::content_guard::content_protection_reason_below;
use serde::{Deserialize, Serialize};

use crate::scanner::ScanTarget;

/// Safety classification of a discovered file.
///
/// Variants are ordered from least to most restrictive, so combining two
/// classifications is `max`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SafetyClass {
    /// Eligible for cleanup.
    Safe,
    /// Eligible only with additional, explicit confirmation.
    Review,
    /// Must not be automatically deleted; cannot be selected.
    Unknown,
    /// Can never be deleted.
    Protected,
}

impl SafetyClass {
    pub fn label(self) -> &'static str {
        match self {
            SafetyClass::Safe => "Safe",
            SafetyClass::Review => "Review",
            SafetyClass::Unknown => "Unknown",
            SafetyClass::Protected => "Protected",
        }
    }

    /// Whether a user may select this file for cleanup at all.
    pub fn is_selectable(self) -> bool {
        matches!(self, SafetyClass::Safe | SafetyClass::Review)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Classification {
    pub class: SafetyClass,
    pub reason: Option<String>,
}

impl Classification {
    pub fn new(class: SafetyClass, reason: impl Into<Option<String>>) -> Self {
        Self {
            class,
            reason: reason.into(),
        }
    }

    /// Returns the more restrictive of two classifications.
    pub fn most_restrictive(self, other: Classification) -> Classification {
        if other.class > self.class {
            other
        } else {
            self
        }
    }
}

/// Domain-specific classification (e.g. Chrome's protected profile data).
pub trait Classifier: Send + Sync {
    fn classify(&self, path: &Path, is_symlink: bool, target: &ScanTarget) -> Classification;
}

/// Rules that apply to every scan regardless of domain: protected
/// locations, symlinks, and the target's default class.
pub struct BaseClassifier {
    rules: ProtectionRules,
}

impl BaseClassifier {
    pub fn new(rules: ProtectionRules) -> Self {
        Self { rules }
    }
}

impl Classifier for BaseClassifier {
    fn classify(&self, path: &Path, is_symlink: bool, target: &ScanTarget) -> Classification {
        if let Some(reason) = self.rules.protection_reason(path) {
            return Classification::new(SafetyClass::Protected, reason);
        }
        // Rule 6 by construction: databases, VM disks, VCS internals and
        // key/credential paths are protected for every module.
        if let Some(reason) = content_protection_reason_below(path, self.rules.home_forms()) {
            return Classification::new(SafetyClass::Protected, reason);
        }
        if is_symlink {
            return Classification::new(SafetyClass::Unknown, "symbolic link".to_string());
        }
        if !path.starts_with(&target.root) {
            return Classification::new(SafetyClass::Unknown, "outside scan target".to_string());
        }
        Classification::new(target.default_class, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn target(root: &str) -> ScanTarget {
        ScanTarget::new("Test", PathBuf::from(root), SafetyClass::Safe)
    }

    #[test]
    fn most_restrictive_wins() {
        let safe = Classification::new(SafetyClass::Safe, None);
        let prot = Classification::new(SafetyClass::Protected, "x".to_string());
        assert_eq!(
            safe.clone().most_restrictive(prot.clone()).class,
            SafetyClass::Protected
        );
        assert_eq!(prot.most_restrictive(safe).class, SafetyClass::Protected);
    }

    #[test]
    fn base_classifier_rules() {
        let c = BaseClassifier::new(ProtectionRules::for_home("/Users/a"));
        let t = target("/Users/a/Library/Caches/X");
        assert_eq!(
            c.classify(Path::new("/Users/a/Library/Caches/X/f"), false, &t)
                .class,
            SafetyClass::Safe
        );
        assert_eq!(
            c.classify(Path::new("/Users/a/Library/Caches/X/l"), true, &t)
                .class,
            SafetyClass::Unknown
        );
        assert_eq!(
            c.classify(Path::new("/Users/a/Documents/f"), false, &t)
                .class,
            SafetyClass::Protected
        );
        assert_eq!(
            c.classify(Path::new("/Users/a/Library/Caches/Y/f"), false, &t)
                .class,
            SafetyClass::Unknown
        );
    }

    #[test]
    fn base_classifier_protects_data_and_credential_files_for_every_module() {
        let c = BaseClassifier::new(ProtectionRules::for_home("/Users/a"));
        let t = target("/Users/a/Library/Caches/X");
        for p in [
            "x.sqlite",
            "proj/.git/objects/a",
            "id_rsa",
            "credentials.json",
            "disk.vmdk",
            "logins.json",
            "key4.db",
        ] {
            let path = Path::new("/Users/a/Library/Caches/X").join(p);
            let got = c.classify(&path, false, &t);
            assert_eq!(got.class, SafetyClass::Protected, "{p}");
            assert!(got.reason.is_some(), "{p}");
        }
        for p in ["f_000001", "Cache/data_1", "index.bin"] {
            let path = Path::new("/Users/a/Library/Caches/X").join(p);
            assert_eq!(c.classify(&path, false, &t).class, SafetyClass::Safe, "{p}");
        }
    }

    #[cfg(unix)]
    mod guard_end_to_end {
        use super::*;
        use crate::Progress;
        use crate::cleanup_plan::CleanupPlan;
        use crate::scanner::Scanner;
        use rustclean_safety::RemovalMethod;
        use std::fs;

        /// A domain classifier that calls everything Safe, like a careless
        /// new module would.
        struct AllSafe;
        impl Classifier for AllSafe {
            fn classify(&self, _: &Path, _: bool, _: &ScanTarget) -> Classification {
                Classification::new(SafetyClass::Safe, None)
            }
        }

        const GUARDED: [&str; 7] = [
            "x.sqlite",
            "proj/.git/objects/a",
            "id_rsa",
            "credentials.json",
            "disk.vmdk",
            "logins.json",
            "key4.db",
        ];

        fn scan(
            domain: Option<&dyn Classifier>,
        ) -> (tempfile::TempDir, PathBuf, crate::ScanReport) {
            let tmp = tempfile::tempdir().unwrap();
            let base = rustclean_safety::platform::canonicalize(tmp.path()).unwrap();
            let root = base.join("cache");
            for p in GUARDED.iter().chain(["f_000001", "sub/data_1"].iter()) {
                let f = root.join(p);
                fs::create_dir_all(f.parent().unwrap()).unwrap();
                fs::write(f, b"payload").unwrap();
            }
            let scanner = Scanner::new(ProtectionRules::for_home(base.join("home")));
            let report = scanner.scan(
                vec![ScanTarget::new("Cache", root.clone(), SafetyClass::Safe)],
                domain,
                &Progress::new(),
            );
            (tmp, root, report)
        }

        fn check(domain: Option<&dyn Classifier>) {
            let (_tmp, root, report) = scan(domain);
            for p in GUARDED {
                let c = report
                    .candidates
                    .iter()
                    .find(|c| c.path == root.join(p))
                    .unwrap_or_else(|| panic!("{p} not scanned"));
                assert_eq!(c.class, SafetyClass::Protected, "{p}");
                assert!(c.reason.is_some(), "{p}");
            }
            for p in ["f_000001", "sub/data_1"] {
                let c = report
                    .candidates
                    .iter()
                    .find(|c| c.path == root.join(p))
                    .unwrap();
                assert_eq!(c.class, SafetyClass::Safe, "{p}");
            }
            // Even if everything is selected, only the controls enter the plan.
            let plan =
                CleanupPlan::from_selection(report.candidates.iter(), RemovalMethod::Trash, true);
            let mut planned: Vec<_> = plan.items().iter().map(|i| i.path.clone()).collect();
            planned.sort();
            assert_eq!(
                planned,
                vec![root.join("f_000001"), root.join("sub/data_1")]
            );
            assert_eq!(plan.rejected().len(), GUARDED.len());
        }

        #[test]
        fn module_without_a_classifier_cannot_plan_guarded_files() {
            check(None);
        }

        #[test]
        fn domain_classifier_cannot_lower_a_guard_match() {
            check(Some(&AllSafe));
        }
    }

    /// The classifier and the validator must agree on the home-scoped rule.
    #[test]
    fn home_name_does_not_protect_but_words_below_home_do() {
        use rustclean_safety::PathValidator;
        let rules = ProtectionRules::for_home("/x/keysmith");
        let c = BaseClassifier::new(rules.clone());
        let v = PathValidator::new(rules, Vec::new());
        let t = target("/x/keysmith/Library/Caches/app");
        for (p, protected) in [
            ("/x/keysmith/Library/Caches/app/f_000001", false),
            ("/x/keysmith/Library/Caches/app/Secrets/a", true),
            (
                "/x/keysmith/Library/Caches/eslint-visitor-keys/README",
                true,
            ),
            ("/opt/keys/cache/f", true),
        ] {
            let class = c.classify(Path::new(p), false, &t).class;
            let valid = v.check_lexical(Path::new(p));
            assert_eq!(class == SafetyClass::Protected, protected, "{p}");
            assert_eq!(
                matches!(valid, Err(rustclean_safety::ValidationError::Protected(_))),
                protected,
                "{p}"
            );
        }
    }

    /// A home reached through a symlink: both the given and the resolved
    /// form are stripped.
    #[cfg(unix)]
    #[test]
    fn symlinked_home_is_stripped_in_both_forms() {
        use rustclean_safety::PathValidator;
        let dir = tempfile::tempdir().unwrap();
        let base = rustclean_safety::platform::canonicalize(dir.path()).unwrap();
        let real = base.join("keysreal");
        std::fs::create_dir_all(real.join("Library/Caches/app")).unwrap();
        let link = base.join("homelink");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let rules = ProtectionRules::for_home(&link);
        let c = BaseClassifier::new(rules.clone());
        let v = PathValidator::new(rules, Vec::new());
        for home in [&link, &real] {
            let p = home.join("Library/Caches/app/f_000001");
            let t = ScanTarget::new("T", home.join("Library/Caches/app"), SafetyClass::Safe);
            assert_eq!(c.classify(&p, false, &t).class, SafetyClass::Safe, "{p:?}");
            assert!(v.check_lexical(&p).is_ok(), "{p:?}");
            let s = home.join("Secrets/a");
            assert_eq!(c.classify(&s, false, &t).class, SafetyClass::Protected);
            assert!(v.check_lexical(&s).is_err());
        }
    }
}
