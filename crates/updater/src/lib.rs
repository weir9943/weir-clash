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
    AppliedUpdate, ApplyLimits, ApplyPlatform, RollbackManifest, StagedPackage, SystemPlatform,
    apply_staged_update_with_platform, cleanup_handoff_artifacts, launch_apply_handoff,
    load_staged_update, stage_package,
};
pub use model::{
    TrackRelease, UpdateAsset, UpdateChannels, UpdateManifest, UpdateMode, UpdatePackage,
    UpdateTrack, manifest_contract_compatible, version_differs, version_is_newer,
};
pub use package::{
    PackageFile, extract_package_zip, package_aggregate_sha256, safe_version_component,
};
pub use verify::{sha256_hex, verify_bytes, verify_manifest_bytes};
