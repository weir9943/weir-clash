use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::Local;
use serde::{Deserialize, Serialize};

pub const HEALTHY_AFTER: Duration = Duration::from_secs(15);
pub const MAX_STARTUP_CRASHES: u32 = 2;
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
    pub pending_lang: String,
    #[serde(default)]
    pub pending_since: Option<u64>,
    #[serde(default)]
    pub startup_crashes: u32,
    #[serde(default)]
    pub pending_active: bool,
    #[serde(default)]
    pub pending_prev_sha256: String,
    #[serde(default)]
    pub healthy: bool,
    #[serde(default)]
    pub blacklist: Vec<String>,
    #[serde(default)]
    pub rollback_notice: Option<RollbackNotice>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StartupOutcome {
    Normal,
    PendingAttempt { attempt: u32 },
    RolledBack(RollbackNotice),
}

pub fn guard_path(home: &Path) -> PathBuf {
    home.join("boot_guard.json")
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
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let tmp = path.with_extension("json.tmp");
    let bytes = serde_json::to_vec_pretty(state).map_err(|e| e.to_string())?;
    fs::write(&tmp, bytes).map_err(|e| e.to_string())?;
    fs::rename(&tmp, &path).map_err(|e| e.to_string())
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

fn startup_check_with_replacer<F>(
    home: &Path,
    exe: &Path,
    version: &str,
    replace: F,
) -> StartupOutcome
where
    F: FnOnce(&Path) -> Result<(), String>,
{
    let mut state = load_state(home);
    if pending_matches(&state, version) && !state.healthy {
        if state.pending_active {
            state.startup_crashes = state.startup_crashes.saturating_add(1);
        } else if state.pending_since.is_none() {
            state.pending_since = Some(now_unix());
        }
        if state.startup_crashes >= MAX_STARTUP_CRASHES {
            return rollback_pending(home, exe, version, &mut state, replace);
        }
        state.pending_active = true;
        let attempt = state.startup_crashes;
        let _ = save_state(home, &state);
        return StartupOutcome::PendingAttempt { attempt };
    }

    if state.current_version.is_empty()
        || (state.current_version != version && state.pending_version.as_deref() != Some(version))
    {
        state.current_version = version.to_string();
        state.last_good_version = version.to_string();
        state.healthy = true;
        state.pending_active = false;
        state.pending_prev_sha256.clear();
        let _ = save_state(home, &state);
    }
    StartupOutcome::Normal
}

fn clear_pending_fields(state: &mut BootGuardState) {
    state.pending_version = None;
    state.pending_since = None;
    state.startup_crashes = 0;
    state.pending_active = false;
    state.pending_prev_sha256.clear();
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

fn rollback_pending<F>(
    home: &Path,
    exe: &Path,
    version: &str,
    state: &mut BootGuardState,
    replace: F,
) -> StartupOutcome
where
    F: FnOnce(&Path) -> Result<(), String>,
{
    let prev = prev_path_for(exe);
    let expected_hash = state.pending_prev_sha256.trim().to_string();
    if expected_hash.is_empty() {
        tracing::error!(
            target: "weir::boot_guard",
            "missing previous release hash; refusing rollback"
        );
        clear_pending_fields(state);
        let _ = save_state(home, state);
        return StartupOutcome::Normal;
    }
    if !prev.is_file() {
        clear_pending_fields(state);
        let _ = save_state(home, state);
        return StartupOutcome::Normal;
    }
    let verified = match read_verified_prev(&prev, &expected_hash) {
        Ok(bytes) => bytes,
        Err(err) => {
            tracing::error!(
                target: "weir::boot_guard",
                %err,
                "previous release validation failed; refusing rollback"
            );
            clear_pending_fields(state);
            let _ = save_state(home, state);
            return StartupOutcome::Normal;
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
        state.pending_active = true;
        let attempt = state.startup_crashes;
        let _ = save_state(home, state);
        return StartupOutcome::PendingAttempt { attempt };
    }
    if let Err(err) = replace(&staged) {
        let _ = fs::remove_file(&staged);
        tracing::error!(
            target: "weir::boot_guard",
            %err,
            "self-replace rollback failed"
        );
        state.pending_active = true;
        let attempt = state.startup_crashes;
        let _ = save_state(home, state);
        return StartupOutcome::PendingAttempt { attempt };
    }
    let _ = fs::remove_file(&staged);
    let bad = state.pending_version.clone().unwrap_or_default();
    if !bad.is_empty() && !state.blacklist.contains(&bad) {
        state.blacklist.push(bad.clone());
    }
    let restored = if state.last_good_version.is_empty() {
        version.to_string()
    } else {
        state.last_good_version.clone()
    };
    let notice = RollbackNotice {
        from_version: bad,
        to_version: restored.clone(),
        at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
    };
    state.current_version = restored.clone();
    state.last_good_version = restored;
    state.pending_version = None;
    state.pending_since = None;
    state.startup_crashes = 0;
    state.pending_active = false;
    state.pending_prev_sha256.clear();
    state.healthy = true;
    state.rollback_notice = Some(notice.clone());
    let _ = save_state(home, state);
    StartupOutcome::RolledBack(notice)
}

/// Spawns the 15 second healthy timer for the running shell.
pub fn mark_healthy_after(home: PathBuf, version: String) {
    std::thread::Builder::new()
        .name("weir-boot-guard".into())
        .spawn(move || {
            std::thread::sleep(HEALTHY_AFTER);
            let mut state = load_state(&home);
            if pending_matches(&state, &version) && !state.healthy {
                state.current_version = version.clone();
                state.last_good_version = version;
                state.pending_version = None;
                state.pending_lang.clear();
                state.pending_since = None;
                state.startup_crashes = 0;
                state.pending_active = false;
                state.pending_prev_sha256.clear();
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
    state.pending_version = Some(to_version.to_string());
    state.pending_lang = weir_contract::build_info::LANG_CODE.to_string();
    state.pending_since = None;
    state.startup_crashes = 0;
    state.pending_active = false;
    state.pending_prev_sha256 = prev_sha256.unwrap_or("").to_string();
    state.healthy = false;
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
        assert_eq!(outcome, StartupOutcome::Normal);
        assert!(!replaced.get(), "empty hash must never reach replacement");
        assert_eq!(fs::read(&exe).unwrap(), exe_bytes);
        assert_eq!(fs::read(prev_path_for(&exe)).unwrap(), prev_bytes);
        let state = load_state(&home);
        assert!(state.pending_version.is_none());
        assert!(state.pending_prev_sha256.is_empty());
        assert!(state.blacklist.is_empty());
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
        assert_eq!(outcome, StartupOutcome::Normal);
        assert!(
            !replaced.get(),
            "tampered .prev must never reach replacement"
        );
        assert_eq!(fs::read(&exe).unwrap(), exe_bytes);
        assert_eq!(fs::read(prev_path_for(&exe)).unwrap(), tampered_prev);
        let state = load_state(&home);
        assert!(state.pending_version.is_none());
        assert!(state.pending_prev_sha256.is_empty());
        assert!(state.blacklist.is_empty());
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
}
