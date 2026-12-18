//! Local backup, verify and restore.
//!
//! No network. Manifests and the selection file are untrusted input: every
//! path read from them is checked before use. This crate never deletes user
//! files; the only removal is of its own prefixed temporary files
//! (`fsutil::discard_own_temp`). It never goes through `core::Cleaner`.
//!
//! Rule 12: nothing here may influence what is safe to clean. `core`,
//! scanners and cleanup modules must not depend on this crate.

pub mod backup;
pub mod drive;
mod fsutil;
pub mod io;
pub mod legacy;
pub mod manifest;
pub mod optin;
pub mod owner;
pub mod paths;
pub mod restore;
pub mod selection;
pub mod sensitive;
pub mod volumes;

pub use backup::{
    BACKUP_DIR, BackupPlan, BackupReport, BackupRequest, FAT32_MAX_FILE, NotBackedUp, PlanAction,
    PlanError, PlannedItem, StopReason, VerifyReport, plan, run, verify_set,
};
pub use drive::{DestinationIdentity, DriveId, destination_identity};
pub use io::{Faults, NoFaults, Op};
pub use manifest::{
    Entry, EntryKind, Limits, Manifest, ManifestError, RootInfo, SCHEMA_VERSION, load_manifest,
    load_manifest_with, parse_manifest,
};
pub use owner::{default_set_name, machine_fingerprint, owner_id, owner_id_with};
pub use paths::{
    ConflictPolicy, PathError, check_collisions, keep_both_name, validate_manifest_path,
    validate_relative,
};
pub use restore::{
    BackupSet, RestoreError, RestoreItem, RestorePlan, RestoreReport, RestoreStop, SetState,
    inspect, plan_restore, plan_restore_with, restore,
};
pub use selection::{
    Damage, Exclusions, Loaded, Selection, SelectionStore, SourceError, validate_source,
};
