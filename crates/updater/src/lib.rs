pub mod boot_guard;
pub mod engine;
pub mod model;
pub mod verify;

#[cfg(test)]
mod test_http;

pub use boot_guard::{
    BootGuardState, RollbackNotice, StartupOutcome, mark_clean_exit, prev_path_for, startup_check,
    take_rollback_notice,
};
pub use engine::{CheckError, CheckErrorKind, CheckOutcome, UpdateEngine};
pub use model::{
    TrackRelease, UpdateAsset, UpdateChannels, UpdateManifest, UpdateMode, UpdateTrack,
    version_differs, version_is_newer,
};
pub use verify::{sha256_hex, verify_bytes, verify_manifest_bytes};
