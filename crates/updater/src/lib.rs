pub mod boot_guard;
pub mod engine;
pub mod handoff;
pub mod model;
pub mod package;
pub mod verify;

#[cfg(test)]
mod e2e_tests;
#[cfg(test)]
mod test_http;
#[cfg(test)]
mod test_zip;

pub use boot_guard::{
    BootGuardState, RollbackNotice, StartupOutcome, mark_clean_exit, prev_path_for, startup_check,
    take_rollback_notice,
};
pub use engine::{CheckError, CheckErrorKind, CheckOutcome, UpdateEngine};
pub use handoff::{
    AppliedRollback, AppliedUpdate, ApplyLimits, ApplyPlatform, PendingRelease, RollbackCandidate,
    RollbackManifest, SkippedState, StagedPackage, SystemPlatform, WhatsNewRecord,
    acknowledge_whats_new, apply_staged_update_with_platform, cleanup_handoff_artifacts,
    clear_pending_release, clear_skipped_version, find_valid_rollback_snapshot,
    launch_apply_handoff, load_pending_release, load_skipped_version, load_staged_update,
    load_whats_new, perform_manual_rollback_with_platform, record_whats_new_pending,
    save_pending_release, set_skipped_version, stage_package, stage_package_with_notes,
    trigger_manual_rollback, whats_new_should_show,
};
pub use model::{
    ReleaseNoteSection, StageProgress, TrackRelease, UpdateAsset, UpdateChannels, UpdateManifest,
    UpdateMode, UpdatePackage, UpdateTrack, manifest_contract_compatible, version_differs,
    version_is_newer,
};
pub use package::{
    PackageFile, extract_package_zip, package_aggregate_sha256, safe_version_component,
};
pub use verify::{sha256_hex, verify_bytes, verify_manifest_bytes};
