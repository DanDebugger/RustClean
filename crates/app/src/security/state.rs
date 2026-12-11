//! The page's copy of the saved security state, and every change made to it.
//!
//! All writes go through here on the UI thread, so two never race inside one
//! app, and each starts from what is on disk now. The files are small.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rustclean_security::baseline;
use rustclean_security::{
    Allowlist, Baseline, Damage, Detection, Event, EventKind, IgnoreKey, Loaded, StateFile, Store,
    Subject, Timeline,
};

use super::Audit;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub(super) struct State {
    store: Store,
    pub baseline: Loaded<Baseline>,
    pub allowlist: Loaded<Allowlist>,
    pub timeline: Loaded<Timeline>,
    /// Why the last change could not be saved.
    pub error: Option<String>,
}

impl State {
    /// Only reads.
    pub fn new(data_dir: &Path) -> Self {
        let store = Store::new(data_dir);
        Self {
            baseline: store.load_baseline(),
            allowlist: store.load_allowlist(),
            timeline: store.load_timeline(now()),
            store,
            error: None,
        }
    }

    fn reload(&mut self) {
        self.baseline = self.store.load_baseline();
        self.allowlist = self.store.load_allowlist();
        self.timeline = self.store.load_timeline(now());
    }

    /// State files that could not be used, with why.
    pub fn damaged(&self) -> Vec<(StateFile, &Damage)> {
        StateFile::ALL
            .into_iter()
            .filter_map(|file| {
                let damage = match file {
                    StateFile::Baseline => self.baseline.damage(),
                    StateFile::Allowlist => self.allowlist.damage(),
                    StateFile::Timeline => self.timeline.damage(),
                };
                Some((file, damage?))
            })
            .collect()
    }

    /// Nothing is ignored if the list could not be read.
    pub fn is_ignored(&self, detection: &Detection) -> bool {
        self.allowlist
            .ready()
            .is_some_and(|a| a.contains(detection))
    }

    /// Runs a change, keeps its error for the page and rereads the files.
    fn change(&mut self, work: impl FnOnce(&mut Self) -> Result<(), String>) {
        self.error = work(self).err();
        self.reload();
    }

    /// Adds to the timeline. A damaged timeline is left alone; the page
    /// already warns about it.
    fn log(&self, events: &[Event]) -> Result<(), String> {
        if self.store.load_timeline(now()).damage().is_some() {
            return Ok(());
        }
        self.store.record(events, now())
    }

    fn log_new<'a>(&self, found: impl Iterator<Item = &'a Detection>) -> Result<(), String> {
        let events: Vec<Event> = found
            .filter_map(|d| Event::about(EventKind::NewDetection, now(), d))
            .collect();
        self.log(&events)
    }

    /// Redoes the comparison with the baseline held now.
    fn compare(&self, audit: &mut Audit) {
        audit.changes = baseline::apply(
            self.baseline.ready(),
            &audit.startup,
            &mut audit.persistence,
            &mut audit.detections,
        );
    }

    /// A startup check finished. The first one records the baseline; later
    /// ones only compare with it.
    pub fn audit_finished(&mut self, audit: &mut Audit) {
        self.change(|state| {
            state.reload();
            let mut saved = Ok(());
            if state.baseline == Loaded::Missing {
                let first = Baseline::record(
                    &audit.startup,
                    &audit.persistence.unreadable_locations,
                    now(),
                );
                saved = state.store.save_baseline(&first);
                state.baseline = state.store.load_baseline();
            }
            state.compare(audit);
            saved.and(state.log_new(audit.detections.iter()))
        });
    }

    pub fn files_checked<'a>(&mut self, found: impl Iterator<Item = &'a Detection>) {
        self.change(|state| state.log_new(found));
    }

    pub fn quarantined(&mut self, detection: &Detection) {
        self.change(|state| {
            let event = Event::about(EventKind::Quarantined, now(), detection);
            state.log(event.as_slice())
        });
    }

    fn current_allowlist(&self) -> Result<Allowlist, String> {
        match self.store.load_allowlist() {
            Loaded::Missing => Ok(Allowlist::default()),
            Loaded::Ready(list) => Ok(list),
            Loaded::Damaged(d) => Err(format!(
                "The ignore list was not changed because {}.",
                d.describe()
            )),
        }
    }

    pub fn ignore(&mut self, detection: &Detection) {
        self.change(|state| {
            let key = IgnoreKey::of(detection).ok_or("This signal cannot be ignored.")?;
            let mut list = state.current_allowlist()?;
            list.add(key, now());
            state.store.save_allowlist(&list)?;
            let event = Event::about(EventKind::Ignored, now(), detection);
            state.log(event.as_slice())
        });
    }

    pub fn stop_ignoring(&mut self, key: &IgnoreKey) {
        self.change(|state| {
            let mut list = state.current_allowlist()?;
            list.remove(key);
            state.store.save_allowlist(&list)?;
            state.log(&[Event {
                time: now(),
                kind: EventKind::Unignored,
                rule: Some(key.rule.clone()),
                path: Some(key.path.clone()),
                hash: Some(key.hash),
            }])
        });
    }

    /// Whether "Mark as reviewed" would record anything for this item.
    pub fn can_review(&self, audit: &Audit, definition: &Path) -> bool {
        self.baseline.ready().is_some_and(|b| {
            audit
                .startup
                .iter()
                .any(|s| s.definition == definition && b.can_review(s))
        })
    }

    /// Accepts one startup item, as the last check saw it.
    pub fn review(&mut self, audit: &mut Audit, definition: &Path) {
        self.change(|state| {
            let mut accepted = match state.store.load_baseline() {
                Loaded::Ready(b) => b,
                _ => return Err("There is no usable baseline to update.".into()),
            };
            let item = audit
                .startup
                .iter()
                .find(|s| s.definition == definition)
                .ok_or("That startup item is not in the last check.")?;
            accepted.review(item, now());
            state.store.save_baseline(&accepted)?;
            state.baseline = state.store.load_baseline();
            state.compare(audit);
            let mut event = Event::new(EventKind::Reviewed, now());
            event.path = Some(rustclean_security::store::path_key(definition));
            event.hash = item_hash(audit, definition);
            state.log(&[event])
        });
    }

    /// Accepts everything the last check saw. The caller confirms first.
    pub fn reset_baseline(&mut self, audit: &mut Audit) {
        self.change(|state| state.replace_baseline(audit));
    }

    fn replace_baseline(&mut self, audit: &mut Audit) -> Result<(), String> {
        let old = match self.store.load_baseline() {
            Loaded::Ready(b) => b,
            Loaded::Missing => Baseline::default(),
            Loaded::Damaged(d) => {
                return Err(format!(
                    "The baseline was not changed because {}.",
                    d.describe()
                ));
            }
        };
        let next = old.reset(
            &audit.startup,
            &audit.persistence.unreadable_locations,
            now(),
        );
        self.store.save_baseline(&next)?;
        self.baseline = self.store.load_baseline();
        self.compare(audit);
        self.log(&[Event::new(EventKind::BaselineReset, now())])
    }

    /// Renames a damaged file out of the way and starts a new one. The caller
    /// confirms first.
    pub fn rebuild(&mut self, file: StateFile, audit: Option<&mut Audit>) {
        self.change(|state| {
            state.store.set_aside(file, now())?;
            state.reload();
            match audit {
                // Without a check yet, the next one records the baseline.
                Some(audit) if file == StateFile::Baseline => state.replace_baseline(audit),
                _ => Ok(()),
            }
        });
    }

    pub fn clear_timeline(&mut self) {
        self.change(|state| state.store.clear_timeline());
    }
}

fn item_hash(audit: &Audit, definition: &Path) -> Option<[u8; 32]> {
    audit
        .startup
        .iter()
        .find(|s| s.definition == definition)?
        .combined()
}

/// Why "Ignore" is not available for a detection.
pub(super) fn ignore_blocker(
    state: &State,
    audit: Option<&Audit>,
    detection: &Detection,
) -> Option<&'static str> {
    if state.allowlist.damage().is_some() {
        return Some("the saved ignore list could not be read. See the History tab.");
    }
    if matches!(detection.subject, Subject::Process { .. }) {
        return Some("running processes cannot be ignored.");
    }
    if detection.content_hash.is_some() {
        return None;
    }
    let Subject::StartupItem(definition) = &detection.subject else {
        return Some("the file's contents could not be fingerprinted.");
    };
    let item = audit.and_then(|a| a.startup.iter().find(|s| &s.definition == definition));
    Some(match item {
        Some(s) if s.definition_hash.is_some() => {
            "the program it starts could not be fingerprinted (not a full path, missing, a link, over 256 MiB or unreadable), so a change to it would go unnoticed."
        }
        _ => {
            "its definition could not be fingerprinted (a link, too large or unreadable), so a change to it would go unnoticed."
        }
    })
}
