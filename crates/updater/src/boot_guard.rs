use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::Local;
use serde::{Deserialize, Serialize};

pub const HEALTHY_AFTER: Duration = Duration::from_secs(15);
pub const MAX_STARTUP_CRASHES: u32 = 2;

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
    let mut state = load_state(home);
    if pending_matches(&state, version) && !state.healthy {
        if state.pending_active {
            state.startup_crashes = state.startup_crashes.saturating_add(1);
        } else if state.pending_since.is_none() {
            state.pending_since = Some(now_unix());
        }
        if state.startup_crashes >= MAX_STARTUP_CRASHES {
            let prev = prev_path_for(exe);
            if prev.exists() {
                let hash_ok = if state.pending_prev_sha256.trim().is_empty() {
                    true
                } else {
                    fs::read(&prev)
                        .ok()
                        .map(|bytes| crate::verify::sha256_hex(&bytes))
                        .is_some_and(|hash| {
                            hash.eq_ignore_ascii_case(state.pending_prev_sha256.trim())
                        })
                };
                if !hash_ok {
                    tracing::error!(target: "weir::boot_guard", "previous release hash mismatch; refusing rollback");
                    state.pending_version = None;
                    state.pending_since = None;
                    state.startup_crashes = 0;
                    state.pending_active = false;
                    state.pending_prev_sha256.clear();
                    let _ = save_state(home, &state);
                    return StartupOutcome::Normal;
                }
                let temp = exe.with_file_name(format!(
                    "restore-{}-{}.exe",
                    std::process::id(),
                    now_unix()
                ));
                match fs::copy(&prev, &temp) {
                    Ok(_) => {
                        if let Err(err) = self_replace::self_replace(&temp) {
                            let _ = fs::remove_file(&temp);
                            tracing::error!(target: "weir::boot_guard", %err, "self-replace rollback failed");
                        } else {
                            let _ = fs::remove_file(&temp);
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
                            let _ = save_state(home, &state);
                            return StartupOutcome::RolledBack(notice);
                        }
                    }
                    Err(err) => {
                        tracing::error!(target: "weir::boot_guard", %err, "cannot copy .prev for rollback");
                    }
                }
            } else {
                state.pending_version = None;
                state.pending_since = None;
                state.startup_crashes = 0;
                state.pending_active = false;
                state.pending_prev_sha256.clear();
                let _ = save_state(home, &state);
                return StartupOutcome::Normal;
            }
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
}
