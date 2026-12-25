use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::Local;
use serde::{Deserialize, Serialize};

pub const HEALTHY_AFTER: Duration = Duration::from_secs(15);
pub const MAX_STARTUP_CRASHES: u32 = 2;
/// Marker written by the NSIS installer after a binary overwrite so the next
/// launch arms the same pending-rollout protection as an in-app update.
/// Expected JSON: `{"schema":1,"from_version":...,"to_version":...,
/// "prev_sha256":...,"lang":"zh|en"}`.
pub const INSTALL_MARKER_NAME: &str = "boot_guard-install.json";
const MAX_PREV_EXE_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct RollbackNotice {
    pub from_version: String,
    pub to_version: String,
    pub at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct BootGuardState {
    #[serde(default)]
    pub current_version: String,
    #[serde(default)]
    pub last_good_version: String,
    #[serde(default)]
    pub pending_version: Option<String>,
    #[serde(default)]
    pub pending_from_version: String,
    #[serde(default)]
    pub pending_lang: String,
    #[serde(default)]
    pub pending_since: Option<u64>,
    #[serde(default)]
    pub startup_crashes: u32,
    #[serde(default)]
    pub pending_active: bool,
    #[serde(default)]
    pub pending_prev_sha256: String,
    /// Whole-package rollback snapshot directory plus the signed package
    /// digest and rollback manifest aggregate recorded by the handoff step.
    #[serde(default)]
    pub pending_rollback_dir: String,
    #[serde(default)]
    pub pending_package_sha256: String,
    #[serde(default)]
    pub pending_rollback_sha256: String,
    #[serde(default)]
    pub healthy: bool,
    #[serde(default)]
    pub rollback_failed: bool,
    #[serde(default)]
    pub blacklist: Vec<String>,
    #[serde(default)]
    pub rollback_notice: Option<RollbackNotice>,
}

#[derive(Clone, Debug, Deserialize)]
struct InstallMarker {
    #[serde(default)]
    schema: u32,
    #[serde(default)]
    from_version: String,
    #[serde(default)]
    to_version: String,
    #[serde(default)]
    prev_sha256: String,
    #[serde(default)]
    lang: String,
    #[serde(default)]
    rollback_dir: String,
    #[serde(default)]
    rollback_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StartupOutcome {
    Normal,
    PendingAttempt { attempt: u32 },
    RolledBack(RollbackNotice),
    RollbackFailed { reason: String },
}

pub fn guard_path(home: &Path) -> PathBuf {
    home.join("boot_guard.json")
}

pub fn install_marker_path(home: &Path) -> PathBuf {
    home.join(INSTALL_MARKER_NAME)
}

pub fn prev_path_for(exe: &Path) -> PathBuf {
    let name = exe
        .file_name()
        .map(|n| format!("{}.prev", n.to_string_lossy()))
        .unwrap_or_else(|| "Weir.exe.prev".to_string());
    exe.with_file_name(name)
}

pub fn load_state(home: &Path) -> BootGuardState {
    fs::read(guard_path(home))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<BootGuardState>(&bytes).ok())
        .unwrap_or_default()
}

pub fn save_state(home: &Path, state: &BootGuardState) -> Result<(), String> {
    let path = guard_path(home);
    let bytes = serde_json::to_vec_pretty(state).map_err(|e| e.to_string())?;
    weir_contract::write_bytes_atomic(&path, &bytes).map_err(|e| e.to_string())
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Called at the very start of every shell launch, before GPUI boots.
/// If the previous pending version crashed twice before reaching the 15s
/// healthy mark, this restores `.prev` in place and blacklists the bad version.
fn pending_matches(state: &BootGuardState, version: &str) -> bool {
    state.pending_version.as_deref() == Some(version)
        && (state.pending_lang.is_empty()
            || state
                .pending_lang
                .eq_ignore_ascii_case(weir_contract::build_info::LANG_CODE))
}

pub fn startup_check(home: &Path, exe: &Path, version: &str) -> StartupOutcome {
    startup_check_with_replacer(home, exe, version, |staged| {
        self_replace::self_replace(staged)
            .map(|_| ())
            .map_err(|err| err.to_string())
    })
}

/// Consumes the installer marker for the running version and prepares pending
/// bookkeeping. The marker file is removed by the caller only after the state
/// has been persisted successfully.
fn arm_from_installer_marker(home: &Path, version: &str, state: &mut BootGuardState) -> bool {
    let path = install_marker_path(home);
    let Ok(bytes) = fs::read(&path) else {
        return false;
    };
    let marker: InstallMarker = match serde_json::from_slice::<InstallMarker>(&bytes) {
        Ok(marker) if marker.schema == 1 => marker,
        _ => {
            tracing::warn!(
                target: "weir::boot_guard",
                "ignoring invalid installer boot guard marker"
            );
            let _ = fs::remove_file(&path);
            return false;
        }
    };
    let to_version = marker.to_version.trim();
    if to_version.is_empty() || to_version != version {
        // The marker belongs to another release; leave it for that launch.
        return false;
    }
    let marker_lang = marker.lang.trim();
    if !marker_lang.is_empty()
        && !marker_lang.eq_ignore_ascii_case(weir_contract::build_info::LANG_CODE)
    {
        tracing::warn!(
            target: "weir::boot_guard",
            "installer boot guard marker language mismatch; ignoring"
        );
        let _ = fs::remove_file(&path);
        return false;
    }
    let from_version = marker.from_version.trim();
    let prev_sha256 = marker.prev_sha256.trim().to_ascii_lowercase();
    let rollback_dir = marker.rollback_dir.trim().to_string();
    let rollback_sha256 = marker.rollback_sha256.trim().to_ascii_lowercase();
    let already_armed = state.pending_version.as_deref() == Some(to_version)
        && state
            .pending_prev_sha256
            .trim()
            .eq_ignore_ascii_case(&prev_sha256)
        && state.pending_rollback_dir == rollback_dir
        && state
            .pending_rollback_sha256
            .eq_ignore_ascii_case(&rollback_sha256)
        && !state.healthy;
    if !already_armed {
        let baseline = if !from_version.is_empty() {
            from_version.to_string()
        } else if !state.current_version.is_empty() {
            state.current_version.clone()
        } else {
            state.last_good_version.clone()
        };
        if !baseline.is_empty() {
            state.current_version = baseline.clone();
            state.last_good_version = baseline;
        }
        state.pending_from_version = from_version.to_string();
        state.pending_version = Some(to_version.to_string());
        state.pending_lang = weir_contract::build_info::LANG_CODE.to_string();
        state.pending_since = None;
        state.startup_crashes = 0;
        state.pending_active = false;
        state.pending_prev_sha256 = prev_sha256;
        state.pending_rollback_dir = rollback_dir;
        state.pending_package_sha256.clear();
        state.pending_rollback_sha256 = rollback_sha256;
        state.healthy = false;
        state.rollback_failed = false;
        state.rollback_notice = None;
        tracing::info!(
            target: "weir::boot_guard",
            "installer overwrite armed boot guard rollback protection"
        );
        crate::handoff::clear_staged_update(home);
    }
    true
}

pub(crate) fn startup_check_with_replacer<F>(
    home: &Path,
    exe: &Path,
    version: &str,
    replace: F,
) -> StartupOutcome
where
    F: FnOnce(&Path) -> Result<(), String>,
{
    let mut state = load_state(home);
    let marker_present = arm_from_installer_marker(home, version, &mut state);
    if pending_matches(&state, version) && !state.healthy {
        if state.pending_active {
            state.startup_crashes = state.startup_crashes.saturating_add(1);
        } else if state.pending_since.is_none() {
            state.pending_since = Some(now_unix());
        }
        if state.startup_crashes >= MAX_STARTUP_CRASHES {
            if marker_present {
                let _ = fs::remove_file(install_marker_path(home));
            }
            return rollback_pending(home, exe, &mut state, replace);
        }
        state.pending_active = true;
        let attempt = state.startup_crashes;
        if save_state(home, &state).is_ok() && marker_present {
            let _ = fs::remove_file(install_marker_path(home));
        }
        return StartupOutcome::PendingAttempt { attempt };
    }
    if marker_present {
        let _ = fs::remove_file(install_marker_path(home));
    }
    let pending_fields_present = state.pending_version.is_some()
        || !state.pending_lang.is_empty()
        || !state.pending_from_version.is_empty()
        || !state.pending_prev_sha256.is_empty()
        || !state.pending_rollback_dir.is_empty()
        || !state.pending_package_sha256.is_empty()
        || !state.pending_rollback_sha256.is_empty()
        || state.pending_active
        || state.pending_since.is_some()
        || state.startup_crashes > 0;
    let pending_stale =
        pending_fields_present && (state.healthy || !pending_matches(&state, version));
    if pending_stale {
        clear_pending_fields(&mut state);
        state.rollback_failed = false;
    }
    if state.current_version.is_empty()
        || (state.current_version != version && state.pending_version.as_deref() != Some(version))
    {
        state.current_version = version.to_string();
        state.last_good_version = version.to_string();
        clear_pending_fields(&mut state);
        state.rollback_failed = false;
        state.healthy = true;
        let _ = save_state(home, &state);
    } else if pending_stale {
        state.healthy = true;
        let _ = save_state(home, &state);
    }
    StartupOutcome::Normal
}

fn clear_pending_fields(state: &mut BootGuardState) {
    state.pending_version = None;
    state.pending_lang.clear();
    state.pending_from_version.clear();
    state.pending_since = None;
    state.startup_crashes = 0;
    state.pending_active = false;
    state.pending_prev_sha256.clear();
    state.pending_rollback_dir.clear();
    state.pending_package_sha256.clear();
    state.pending_rollback_sha256.clear();
}

/// Clears pending rollout bookkeeping when replacement did not complete.
pub fn clear_pending_update(home: &Path) {
    let mut state = load_state(home);
    if state.pending_version.is_none()
        && state.pending_lang.is_empty()
        && state.pending_from_version.is_empty()
        && !state.pending_active
        && state.pending_prev_sha256.is_empty()
        && state.pending_rollback_dir.is_empty()
        && state.pending_package_sha256.is_empty()
        && state.pending_rollback_sha256.is_empty()
        && state.pending_since.is_none()
        && state.startup_crashes == 0
    {
        return;
    }
    clear_pending_fields(&mut state);
    state.rollback_failed = false;
    state.healthy = true;
    let _ = save_state(home, &state);
}

/// Reads `.prev` once into memory with a size bound and verifies its digest.
/// The returned bytes are the exact bytes that were hashed, eliminating the
/// hash-then-copy race between validation and rollback.
fn read_verified_prev(prev: &Path, expected_sha256: &str) -> Result<Vec<u8>, String> {
    let expected = expected_sha256.trim();
    if expected.is_empty() {
        return Err("missing expected previous release hash".to_string());
    }
    let file = fs::File::open(prev).map_err(|err| format!("cannot open .prev: {err}"))?;
    let mut bytes = Vec::new();
    let mut limited = file.take(MAX_PREV_EXE_BYTES.saturating_add(1));
    limited
        .read_to_end(&mut bytes)
        .map_err(|err| format!("cannot read .prev: {err}"))?;
    if bytes.len() as u64 > MAX_PREV_EXE_BYTES {
        return Err(format!(".prev exceeds the {MAX_PREV_EXE_BYTES} byte limit"));
    }
    let actual = crate::verify::sha256_hex(&bytes);
    if !actual.eq_ignore_ascii_case(expected) {
        return Err("previous release hash mismatch".to_string());
    }
    Ok(bytes)
}

fn write_verified_staged(staged: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut file =
        fs::File::create(staged).map_err(|err| format!("cannot create restore file: {err}"))?;
    file.write_all(bytes)
        .map_err(|err| format!("cannot write restore file: {err}"))?;
    file.sync_all()
        .map_err(|err| format!("cannot flush restore file: {err}"))?;
    Ok(())
}

fn clear_update_etags(home: &Path) {
    let Ok(entries) = fs::read_dir(home.join("updater")) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with("etag-") && name.ends_with(".txt") {
            let _ = fs::remove_file(entry.path());
        }
    }
}

fn rollback_failed(
    home: &Path,
    state: &mut BootGuardState,
    reason: &str,
    blacklist_bad: bool,
) -> StartupOutcome {
    let bad = state.pending_version.clone().unwrap_or_default();
    if blacklist_bad && !bad.is_empty() && !state.blacklist.contains(&bad) {
        state.blacklist.push(bad);
    }
    state.healthy = false;
    state.rollback_failed = true;
    let _ = save_state(home, state);
    StartupOutcome::RollbackFailed {
        reason: reason.to_string(),
    }
}

fn resolve_rollback_dir(home: &Path, raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("missing rollback directory".to_string());
    }
    let candidate = PathBuf::from(trimmed);
    let candidate = if candidate.is_absolute() {
        candidate
    } else {
        home.join(candidate)
    };
    let rollback_root = crate::handoff::rollback_root(home);
    let root =
        fs::canonicalize(&rollback_root).map_err(|_| "rollback root is missing".to_string())?;
    let dir =
        fs::canonicalize(&candidate).map_err(|_| "rollback directory is missing".to_string())?;
    if !dir.starts_with(&root) {
        return Err("rollback directory escapes the updater rollback root".to_string());
    }
    Ok(dir)
}

fn rollback_package_pending<F>(
    home: &Path,
    exe: &Path,
    state: &mut BootGuardState,
    replace: F,
) -> StartupOutcome
where
    F: FnOnce(&Path) -> Result<(), String>,
{
    let Some(install_root) = exe.parent() else {
        return rollback_failed(home, state, "cannot resolve install root", true);
    };
    let rollback_dir = match resolve_rollback_dir(home, &state.pending_rollback_dir) {
        Ok(dir) => dir,
        Err(err) => {
            tracing::error!(target: "weir::boot_guard", %err, "rollback directory validation failed");
            return rollback_failed(home, state, "rollback directory failed validation", true);
        }
    };
    let (manifest, old_exe_bytes) = match crate::handoff::verify_rollback_snapshot(
        &rollback_dir,
        &state.pending_from_version,
        &state.pending_rollback_sha256,
    ) {
        Ok(snapshot) => snapshot,
        Err(err) => {
            tracing::error!(target: "weir::boot_guard", %err, "rollback snapshot validation failed");
            return rollback_failed(
                home,
                state,
                "previous package backup failed verification",
                true,
            );
        }
    };
    let _ = manifest;
    crate::handoff::stop_install_root_processes(home, install_root, Duration::from_millis(4000));
    let failed_root = home.join("updater").join("failed");
    let bad = state.pending_version.clone().unwrap_or_default();
    let failed_dir = failed_root.join(format!("{}-{}", std::process::id(), now_unix()));
    if let Err(err) = fs::create_dir_all(&failed_dir) {
        return rollback_failed(
            home,
            state,
            &format!("cannot create failed snapshot directory: {err}"),
            false,
        );
    }
    let active_bin = install_root.join("bin");
    let rollback_bin = rollback_dir.join("bin");
    let mut active_bin_moved = false;
    if active_bin.exists() {
        if let Err(err) = fs::rename(&active_bin, failed_dir.join("bin")) {
            let _ = fs::remove_dir_all(&failed_dir);
            return rollback_failed(
                home,
                state,
                &format!("cannot move current bin aside during rollback: {err}"),
                false,
            );
        }
        active_bin_moved = true;
    }
    if !rollback_bin.is_dir() {
        if active_bin_moved {
            let _ = fs::rename(failed_dir.join("bin"), &active_bin);
        }
        let _ = fs::remove_dir_all(&failed_dir);
        return rollback_failed(
            home,
            state,
            "rollback snapshot is missing bin directory",
            true,
        );
    }
    if let Err(err) = fs::rename(&rollback_bin, &active_bin) {
        if active_bin_moved {
            let _ = fs::rename(failed_dir.join("bin"), &active_bin);
        }
        let _ = fs::remove_dir_all(&failed_dir);
        return rollback_failed(
            home,
            state,
            &format!("cannot restore bin directory during rollback: {err}"),
            false,
        );
    }
    let staged = exe.with_file_name(format!("restore-{}-{}.exe", std::process::id(), now_unix()));
    if let Err(err) = write_verified_staged(&staged, &old_exe_bytes) {
        let _ = fs::remove_file(&staged);
        let _ = fs::remove_dir_all(&active_bin);
        if active_bin_moved {
            let _ = fs::rename(failed_dir.join("bin"), &active_bin);
        }
        let _ = fs::remove_dir_all(&failed_dir);
        tracing::error!(target: "weir::boot_guard", %err, "cannot stage previous executable for rollback");
        return rollback_failed(
            home,
            state,
            "cannot stage previous executable for rollback",
            false,
        );
    }
    if let Err(err) = replace(&staged) {
        let _ = fs::remove_file(&staged);
        let _ = fs::remove_dir_all(&active_bin);
        if active_bin_moved {
            let _ = fs::rename(failed_dir.join("bin"), &active_bin);
        }
        let _ = fs::remove_dir_all(&failed_dir);
        tracing::error!(target: "weir::boot_guard", %err, "self-replace package rollback failed");
        return rollback_failed(home, state, "self-replace rollback failed", false);
    }
    let _ = fs::remove_file(&staged);
    let _ = fs::remove_dir_all(&failed_dir);
    let _ = fs::remove_dir_all(&rollback_dir);
    crate::handoff::clear_staged_update(home);
    let pending_from = state.pending_from_version.clone();
    if !bad.is_empty() && !state.blacklist.contains(&bad) {
        state.blacklist.push(bad.clone());
    }
    let restored = if !pending_from.is_empty() && pending_from != bad {
        pending_from
    } else if !state.last_good_version.is_empty() && state.last_good_version != bad {
        state.last_good_version.clone()
    } else if !state.current_version.is_empty() && state.current_version != bad {
        state.current_version.clone()
    } else {
        String::new()
    };
    let notice = RollbackNotice {
        from_version: bad,
        to_version: restored.clone(),
        at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
    };
    state.current_version = restored.clone();
    state.last_good_version = restored;
    clear_pending_fields(state);
    state.rollback_failed = false;
    state.healthy = true;
    state.rollback_notice = Some(notice.clone());
    let _ = save_state(home, state);
    clear_update_etags(home);
    StartupOutcome::RolledBack(notice)
}

fn rollback_pending<F>(
    home: &Path,
    exe: &Path,
    state: &mut BootGuardState,
    replace: F,
) -> StartupOutcome
where
    F: FnOnce(&Path) -> Result<(), String>,
{
    if !state.pending_rollback_dir.trim().is_empty() {
        return rollback_package_pending(home, exe, state, replace);
    }
    let prev = prev_path_for(exe);
    let expected_hash = state.pending_prev_sha256.trim().to_string();
    if expected_hash.is_empty() {
        tracing::error!(
            target: "weir::boot_guard",
            "missing previous release hash; rollback failed"
        );
        return rollback_failed(home, state, "missing previous release hash", true);
    }
    if !prev.is_file() {
        tracing::error!(
            target: "weir::boot_guard",
            "previous release backup is missing; rollback failed"
        );
        return rollback_failed(home, state, "previous release backup is missing", true);
    }
    let verified = match read_verified_prev(&prev, &expected_hash) {
        Ok(bytes) => bytes,
        Err(err) => {
            tracing::error!(
                target: "weir::boot_guard",
                %err,
                "previous release validation failed; rollback failed"
            );
            return rollback_failed(
                home,
                state,
                "previous release backup failed verification",
                true,
            );
        }
    };
    let staged = exe.with_file_name(format!("restore-{}-{}.exe", std::process::id(), now_unix()));
    if let Err(err) = write_verified_staged(&staged, &verified) {
        let _ = fs::remove_file(&staged);
        tracing::error!(
            target: "weir::boot_guard",
            %err,
            "cannot stage verified previous release"
        );
        return rollback_failed(home, state, "cannot stage previous release", false);
    }
    if let Err(err) = replace(&staged) {
        let _ = fs::remove_file(&staged);
        tracing::error!(
            target: "weir::boot_guard",
            %err,
            "self-replace rollback failed"
        );
        return rollback_failed(home, state, "self-replace rollback failed", false);
    }
    let _ = fs::remove_file(&staged);
    let bad = state.pending_version.clone().unwrap_or_default();
    let pending_from = state.pending_from_version.clone();
    if !bad.is_empty() && !state.blacklist.contains(&bad) {
        state.blacklist.push(bad.clone());
    }
    let restored = if !pending_from.is_empty() && pending_from != bad {
        pending_from
    } else if !state.last_good_version.is_empty() && state.last_good_version != bad {
        state.last_good_version.clone()
    } else if !state.current_version.is_empty() && state.current_version != bad {
        state.current_version.clone()
    } else {
        String::new()
    };
    let notice = RollbackNotice {
        from_version: bad,
        to_version: restored.clone(),
        at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
    };
    state.current_version = restored.clone();
    state.last_good_version = restored;
    clear_pending_fields(state);
    state.rollback_failed = false;
    state.healthy = true;
    state.rollback_notice = Some(notice.clone());
    let _ = save_state(home, state);
    clear_update_etags(home);
    StartupOutcome::RolledBack(notice)
}

/// Spawns the 15 second healthy timer for the running shell.
pub fn mark_healthy_after(home: PathBuf, version: String) {
    std::thread::Builder::new()
        .name("weir-boot-guard".into())
        .spawn(move || {
            std::thread::sleep(HEALTHY_AFTER);
            let mut state = load_state(&home);
            if pending_matches(&state, &version) && !state.healthy && !state.rollback_failed {
                state.current_version = version.clone();
                state.last_good_version = version;
                clear_pending_fields(&mut state);
                state.rollback_failed = false;
                state.healthy = true;
                let _ = save_state(&home, &state);
                tracing::info!(target: "weir::boot_guard", "new version marked healthy after 15s");
            }
        })
        .ok();
}

/// Records a freshly replaced binary before the next launch happens.
pub fn record_pending_update(
    home: &Path,
    from_version: &str,
    to_version: &str,
    prev_sha256: Option<&str>,
) -> Result<(), String> {
    let mut state = load_state(home);
    if state.last_good_version.is_empty() {
        state.last_good_version = from_version.to_string();
    }
    if state.current_version.is_empty() {
        state.current_version = from_version.to_string();
    }
    state.pending_from_version = from_version.to_string();
    state.pending_version = Some(to_version.to_string());
    state.pending_lang = weir_contract::build_info::LANG_CODE.to_string();
    state.pending_since = None;
    state.startup_crashes = 0;
    state.pending_active = false;
    state.pending_prev_sha256 = prev_sha256.unwrap_or("").to_string();
    state.pending_rollback_dir.clear();
    state.pending_package_sha256.clear();
    state.pending_rollback_sha256.clear();
    state.healthy = false;
    state.rollback_failed = false;
    state.rollback_notice = None;
    save_state(home, &state)
}

/// Records a whole-package pending rollout so Boot Guard can verify and restore
/// the complete previous `Weir.exe` + `bin/` snapshot after two early exits.
pub fn record_pending_package_update(
    home: &Path,
    from_version: &str,
    to_version: &str,
    rollback_dir: &Path,
    rollback_aggregate_sha256: &str,
    package_sha256: &str,
    prev_exe_sha256: Option<&str>,
) -> Result<(), String> {
    let mut state = load_state(home);
    if state.last_good_version.is_empty() {
        state.last_good_version = from_version.to_string();
    }
    if state.current_version.is_empty() {
        state.current_version = from_version.to_string();
    }
    state.pending_from_version = from_version.to_string();
    state.pending_version = Some(to_version.to_string());
    state.pending_lang = weir_contract::build_info::LANG_CODE.to_string();
    state.pending_since = None;
    state.startup_crashes = 0;
    state.pending_active = false;
    state.pending_prev_sha256 = prev_exe_sha256.unwrap_or("").to_string();
    state.pending_rollback_dir = rollback_dir.to_string_lossy().to_string();
    state.pending_package_sha256 = package_sha256.to_ascii_lowercase();
    state.pending_rollback_sha256 = rollback_aggregate_sha256.to_ascii_lowercase();
    state.healthy = false;
    state.rollback_failed = false;
    state.rollback_notice = None;
    save_state(home, &state)
}

/// Marks a normal application exit so the next launch does not count it as a crash.
pub fn mark_clean_exit(home: &Path) {
    let mut state = load_state(home);
    if state.pending_active {
        state.pending_active = false;
        let _ = save_state(home, &state);
    }
}

/// Records a user-initiated rollback to a previously installed version. No
/// version is blacklisted: automatic checks respect `skipped.json` while the
/// user can still re-pull the same release manually.
pub fn record_manual_rollback_state(
    home: &Path,
    from_version: &str,
    to_version: &str,
) -> Result<(), String> {
    let mut state = load_state(home);
    let _ = from_version;
    state.current_version = to_version.to_string();
    state.last_good_version = to_version.to_string();
    clear_pending_fields(&mut state);
    state.rollback_failed = false;
    state.rollback_notice = None;
    state.healthy = true;
    save_state(home, &state)
}

pub fn take_rollback_notice(home: &Path) -> Option<RollbackNotice> {
    let mut state = load_state(home);
    let notice = state.rollback_notice.take();
    if notice.is_some() {
        let _ = save_state(home, &state);
    }
    notice
}

pub fn is_blacklisted(home: &Path, version: &str) -> bool {
    load_state(home)
        .blacklist
        .iter()
        .any(|entry| entry == version)
}

/// True when any version is blacklisted. Cached feed validators must not be
/// replayed in this state because a 304 response carries no version to check.
pub fn has_blacklist(home: &Path) -> bool {
    !load_state(home).blacklist.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_quick_exits_do_not_count_as_startup_crashes() {
        let home = std::env::temp_dir().join(format!(
            "weir-boot-guard-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let exe = home.join("Weir.exe");
        let version = "9.9.9-test";
        record_pending_update(&home, "0.2.0", version, None).unwrap();
        let first = startup_check(&home, &exe, version);
        assert_eq!(first, StartupOutcome::PendingAttempt { attempt: 0 });
        mark_clean_exit(&home);
        let second = startup_check(&home, &exe, version);
        assert_eq!(second, StartupOutcome::PendingAttempt { attempt: 0 });
        let state = load_state(&home);
        assert_eq!(state.startup_crashes, 0);
        assert!(state.pending_active);
        let _ = fs::remove_dir_all(&home);
    }

    fn temp_guard_home(tag: &str) -> PathBuf {
        let home = std::env::temp_dir().join(format!(
            "weir-boot-guard-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&home).expect("create temp home");
        home
    }

    fn seed_pending_rollback(
        home: &Path,
        exe: &Path,
        prev_bytes: &[u8],
        expected_hash: Option<&str>,
        exe_bytes: &[u8],
    ) {
        fs::write(exe, exe_bytes).expect("write current exe");
        fs::write(prev_path_for(exe), prev_bytes).expect("write .prev");
        record_pending_update(home, "0.2.0", "0.3.0", expected_hash).expect("record pending");
        let mut state = load_state(home);
        state.startup_crashes = MAX_STARTUP_CRASHES;
        state.pending_active = true;
        save_state(home, &state).expect("seed crash count");
    }

    fn assert_no_restore_artifacts(home: &Path) {
        let leftovers: Vec<String> = fs::read_dir(home)
            .expect("read temp home")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().to_string())
            .filter(|name| name.starts_with("restore-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "staged restore files must not remain: {leftovers:?}"
        );
    }

    #[test]
    fn rollback_rejects_empty_prev_hash() {
        let home = temp_guard_home("empty-hash");
        let exe = home.join("Weir.exe");
        let prev_bytes = b"previous-good-exe".to_vec();
        let exe_bytes = b"current-broken-exe".to_vec();
        seed_pending_rollback(&home, &exe, &prev_bytes, None, &exe_bytes);
        let replaced = std::cell::Cell::new(false);
        let outcome = startup_check_with_replacer(&home, &exe, "0.3.0", |_| {
            replaced.set(true);
            Err("replacement must not run".to_string())
        });
        assert!(matches!(outcome, StartupOutcome::RollbackFailed { .. }));
        assert!(!replaced.get(), "empty hash must never reach replacement");
        assert_eq!(fs::read(&exe).unwrap(), exe_bytes);
        assert_eq!(fs::read(prev_path_for(&exe)).unwrap(), prev_bytes);
        let state = load_state(&home);
        assert_eq!(state.pending_version.as_deref(), Some("0.3.0"));
        assert!(state.pending_prev_sha256.is_empty());
        assert!(state.blacklist.contains(&"0.3.0".to_string()));
        assert!(!state.healthy);
        assert!(state.rollback_failed);
        assert!(state.rollback_notice.is_none());
        assert_no_restore_artifacts(&home);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn rollback_rejects_tampered_prev_without_partial_replacement() {
        let home = temp_guard_home("tampered");
        let exe = home.join("Weir.exe");
        let expected = crate::verify::sha256_hex(b"previous-good-exe");
        let tampered_prev = b"tampered-prev-exe".to_vec();
        let exe_bytes = b"current-broken-exe".to_vec();
        seed_pending_rollback(&home, &exe, &tampered_prev, Some(&expected), &exe_bytes);
        let replaced = std::cell::Cell::new(false);
        let outcome = startup_check_with_replacer(&home, &exe, "0.3.0", |_| {
            replaced.set(true);
            Err("replacement must not run".to_string())
        });
        assert!(matches!(outcome, StartupOutcome::RollbackFailed { .. }));
        assert!(
            !replaced.get(),
            "tampered .prev must never reach replacement"
        );
        assert_eq!(fs::read(&exe).unwrap(), exe_bytes);
        assert_eq!(fs::read(prev_path_for(&exe)).unwrap(), tampered_prev);
        let state = load_state(&home);
        assert_eq!(state.pending_version.as_deref(), Some("0.3.0"));
        assert_eq!(state.pending_prev_sha256, expected);
        assert!(state.blacklist.contains(&"0.3.0".to_string()));
        assert!(!state.healthy);
        assert!(state.rollback_failed);
        assert!(state.rollback_notice.is_none());
        assert_no_restore_artifacts(&home);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn rollback_restores_verified_prev_bytes() {
        let home = temp_guard_home("restore");
        let exe = home.join("Weir.exe");
        let prev_bytes = b"previous-good-exe".to_vec();
        let expected = crate::verify::sha256_hex(&prev_bytes);
        let exe_bytes = b"current-broken-exe".to_vec();
        seed_pending_rollback(&home, &exe, &prev_bytes, Some(&expected), &exe_bytes);
        let target = exe.clone();
        let expected_stage = prev_bytes.clone();
        let outcome = startup_check_with_replacer(&home, &exe, "0.3.0", move |staged| {
            let staged_bytes = fs::read(staged).map_err(|err| err.to_string())?;
            assert_eq!(
                staged_bytes, expected_stage,
                "staged rollback must carry the verified .prev bytes"
            );
            fs::rename(staged, &target).map_err(|err| err.to_string())
        });
        let notice = match outcome {
            StartupOutcome::RolledBack(notice) => notice,
            other => panic!("expected rollback outcome, got {other:?}"),
        };
        assert_eq!(notice.from_version, "0.3.0");
        assert_eq!(notice.to_version, "0.2.0");
        assert_eq!(fs::read(&exe).unwrap(), prev_bytes);
        let state = load_state(&home);
        assert!(state.blacklist.contains(&"0.3.0".to_string()));
        assert!(state.pending_version.is_none());
        assert!(state.pending_prev_sha256.is_empty());
        assert_eq!(state.current_version, "0.2.0");
        assert_eq!(state.last_good_version, "0.2.0");
        assert!(state.healthy);
        assert!(!state.rollback_failed);
        assert_eq!(
            state
                .rollback_notice
                .as_ref()
                .map(|n| n.from_version.as_str()),
            Some("0.3.0")
        );
        assert_no_restore_artifacts(&home);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn rollback_missing_prev_returns_rollback_failed_and_blacklists() {
        let home = temp_guard_home("missing-prev");
        let exe = home.join("Weir.exe");
        let expected = crate::verify::sha256_hex(b"previous-good-exe");
        let exe_bytes = b"current-broken-exe".to_vec();
        fs::write(&exe, &exe_bytes).expect("write current exe");
        record_pending_update(&home, "0.2.0", "0.3.0", Some(&expected)).expect("record pending");
        let mut state = load_state(&home);
        state.startup_crashes = MAX_STARTUP_CRASHES;
        state.pending_active = true;
        save_state(&home, &state).expect("seed crash count");
        let replaced = std::cell::Cell::new(false);
        let outcome = startup_check_with_replacer(&home, &exe, "0.3.0", |_| {
            replaced.set(true);
            Err("replacement must not run".to_string())
        });
        assert!(matches!(outcome, StartupOutcome::RollbackFailed { .. }));
        assert!(!replaced.get());
        assert_eq!(fs::read(&exe).unwrap(), exe_bytes);
        let state = load_state(&home);
        assert_eq!(state.pending_version.as_deref(), Some("0.3.0"));
        assert!(state.blacklist.contains(&"0.3.0".to_string()));
        assert!(!state.healthy);
        assert!(state.rollback_failed);
        assert_no_restore_artifacts(&home);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn startups_with_non_pending_version_clear_stale_pending_fields() {
        let home = temp_guard_home("switch-clears-pending");
        let exe = home.join("Weir.exe");
        record_pending_update(&home, "0.2.0", "0.3.0", Some("deadbeef")).expect("record pending");
        let mut state = load_state(&home);
        state.pending_since = Some(1);
        state.startup_crashes = 1;
        state.pending_active = true;
        save_state(&home, &state).expect("seed pending state");
        let outcome = startup_check_with_replacer(&home, &exe, "0.2.0", |_| {
            Err("replacement must not run".to_string())
        });
        assert_eq!(outcome, StartupOutcome::Normal);
        let state = load_state(&home);
        assert!(state.pending_version.is_none());
        assert!(state.pending_lang.is_empty());
        assert!(state.pending_from_version.is_empty());
        assert!(state.pending_since.is_none());
        assert_eq!(state.startup_crashes, 0);
        assert!(!state.pending_active);
        assert!(state.pending_prev_sha256.is_empty());
        assert!(!state.rollback_failed);
        assert_eq!(state.current_version, "0.2.0");
        assert_eq!(state.last_good_version, "0.2.0");
        assert!(state.healthy);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn replace_failure_clears_pending_update() {
        let home = temp_guard_home("clear-pending");
        let exe = home.join("Weir.exe");
        fs::write(&exe, b"current-good-exe").expect("write exe");
        record_pending_update(&home, "0.2.0", "0.3.0", Some("deadbeef")).expect("record pending");
        clear_pending_update(&home);
        let state = load_state(&home);
        assert!(state.pending_version.is_none());
        assert!(state.pending_lang.is_empty());
        assert!(state.pending_from_version.is_empty());
        assert!(state.pending_since.is_none());
        assert_eq!(state.startup_crashes, 0);
        assert!(!state.pending_active);
        assert!(state.pending_prev_sha256.is_empty());
        assert!(state.healthy);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn installer_marker_arms_pending_rollback_and_cleans_marker() {
        let home = temp_guard_home("installer-marker");
        let exe = home.join("Weir.exe");
        let prev_bytes = b"previous-good-exe".to_vec();
        let bad_bytes = b"installer-new-exe".to_vec();
        fs::write(&exe, &bad_bytes).expect("write current exe");
        fs::write(prev_path_for(&exe), &prev_bytes).expect("write .prev");
        let marker = serde_json::json!({
            "schema": 1,
            "from_version": "0.2.0",
            "to_version": "0.3.0",
            "prev_sha256": crate::verify::sha256_hex(&prev_bytes),
            "lang": weir_contract::build_info::LANG_CODE,
        });
        fs::write(
            install_marker_path(&home),
            serde_json::to_vec(&marker).expect("serialize marker"),
        )
        .expect("write marker");
        let first = startup_check_with_replacer(&home, &exe, "0.3.0", |_| {
            Err("replacement must not run".to_string())
        });
        assert_eq!(first, StartupOutcome::PendingAttempt { attempt: 0 });
        assert!(
            !install_marker_path(&home).exists(),
            "marker must be removed after arming pending state"
        );
        let state = load_state(&home);
        assert_eq!(state.pending_version.as_deref(), Some("0.3.0"));
        assert_eq!(state.pending_from_version, "0.2.0");
        assert_eq!(
            state.pending_prev_sha256,
            crate::verify::sha256_hex(&prev_bytes)
        );
        assert_eq!(state.current_version, "0.2.0");
        assert_eq!(state.last_good_version, "0.2.0");
        assert!(!state.healthy);
        let second = startup_check_with_replacer(&home, &exe, "0.3.0", |_| {
            Err("replacement must not run".to_string())
        });
        assert_eq!(second, StartupOutcome::PendingAttempt { attempt: 1 });
        let target = exe.clone();
        let expected_prev = prev_bytes.clone();
        let outcome = startup_check_with_replacer(&home, &exe, "0.3.0", move |staged| {
            assert_eq!(
                fs::read(staged).map_err(|err| err.to_string())?,
                expected_prev
            );
            fs::rename(staged, &target).map_err(|err| err.to_string())
        });
        let notice = match outcome {
            StartupOutcome::RolledBack(notice) => notice,
            other => panic!("expected rollback outcome, got {other:?}"),
        };
        assert_eq!(notice.from_version, "0.3.0");
        assert_eq!(notice.to_version, "0.2.0");
        assert_eq!(fs::read(&exe).unwrap(), prev_bytes);
        let state = load_state(&home);
        assert!(state.blacklist.contains(&"0.3.0".to_string()));
        assert!(state.pending_version.is_none());
        assert!(state.healthy);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn installer_marker_for_other_version_is_preserved_until_target_launches() {
        let home = temp_guard_home("installer-other-version");
        let exe = home.join("Weir.exe");
        let marker = serde_json::json!({
            "schema": 1,
            "from_version": "0.2.0",
            "to_version": "0.3.0",
            "prev_sha256": "deadbeef",
            "lang": weir_contract::build_info::LANG_CODE,
        });
        fs::write(
            install_marker_path(&home),
            serde_json::to_vec(&marker).expect("serialize marker"),
        )
        .expect("write marker");
        let outcome = startup_check_with_replacer(&home, &exe, "0.2.0", |_| {
            Err("replacement must not run".to_string())
        });
        assert_eq!(outcome, StartupOutcome::Normal);
        assert!(
            install_marker_path(&home).exists(),
            "marker must stay until the target release launches"
        );
        let state = load_state(&home);
        assert!(state.pending_version.is_none());
        assert_eq!(state.current_version, "0.2.0");
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn rollback_removes_cached_etag_validators() {
        let home = temp_guard_home("etag-cleanup");
        let exe = home.join("Weir.exe");
        let prev_bytes = b"previous-good-exe".to_vec();
        let expected = crate::verify::sha256_hex(&prev_bytes);
        let exe_bytes = b"current-broken-exe".to_vec();
        seed_pending_rollback(&home, &exe, &prev_bytes, Some(&expected), &exe_bytes);
        let updater_dir = home.join("updater");
        fs::create_dir_all(&updater_dir).expect("create updater dir");
        fs::write(updater_dir.join("etag-stable.txt"), "\"stable\"").expect("write stable etag");
        fs::write(updater_dir.join("etag-nightly.txt"), "\"nightly\"").expect("write nightly etag");
        fs::write(updater_dir.join("status.json"), "{}").expect("write status");
        let target = exe.clone();
        let outcome = startup_check_with_replacer(&home, &exe, "0.3.0", move |staged| {
            fs::rename(staged, &target).map_err(|err| err.to_string())
        });
        assert!(matches!(outcome, StartupOutcome::RolledBack(_)));
        assert!(!updater_dir.join("etag-stable.txt").exists());
        assert!(!updater_dir.join("etag-nightly.txt").exists());
        assert!(
            updater_dir.join("status.json").exists(),
            "unrelated updater state must remain"
        );
        assert_no_restore_artifacts(&home);
        let _ = fs::remove_dir_all(&home);
    }
}
