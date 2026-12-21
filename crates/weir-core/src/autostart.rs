//! CLI-facing autostart actions (`weir autostart status|set`).
//!
//! The real system work lives in `weir_contract::autostart`; this module
//! resolves the target `Weir.exe`, enforces the Agent control gate for writes
//! and keeps `runtime/settings.json` in sync without clobbering other keys.

use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use weir_contract::autostart::{
    self, AutostartBackend, AutostartMode, AutostartStatus, SystemBackend,
};

use crate::agent::{AgentError, require_full_gate, sanitize_text};

pub fn parse_mode(value: &str) -> Result<AutostartMode, AgentError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "off" => Ok(AutostartMode::Off),
        "user" => Ok(AutostartMode::User),
        "elevated" => Ok(AutostartMode::Elevated),
        other => Err(AgentError::new(
            "BAD_PARAM",
            format!("autostart mode must be off, user, or elevated (got `{other}`)"),
        )),
    }
}

/// Maps the running CLI binary to the GUI `Weir.exe` that should autostart.
///
/// Portable layout: `<root>/bin/weir.exe` -> `<root>/Weir.exe`. Flat layouts
/// (release drop or dev `target/<profile>`) resolve a sibling `Weir.exe` or
/// the legacy `weir-prototype.exe`.
pub fn ui_exe_for(current_exe: &Path) -> Option<PathBuf> {
    let dir = current_exe.parent()?;
    let is_bin_dir = dir
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case(weir_contract::BIN_DIR_NAME));
    // Inside layout `bin/` the GUI entry lives at `<root>/Weir.exe`; never look
    // for `Weir.exe` beside `weir.exe` because Windows file names are
    // case-insensitive and that would resolve the CLI itself.
    let search_dir = if is_bin_dir { dir.parent()? } else { dir };
    for name in [
        weir_contract::UI_EXE_NAME,
        weir_contract::LEGACY_UI_EXE_NAME,
    ] {
        let candidate = search_dir.join(name);
        if candidate.is_file()
            && !weir_contract::autostart::same_exe_path(
                &candidate.to_string_lossy(),
                &current_exe.to_string_lossy(),
            )
        {
            return Some(candidate);
        }
    }
    None
}

pub fn resolve_ui_exe() -> Option<PathBuf> {
    ui_exe_for(&std::env::current_exe().ok()?)
}

fn configured_mode(home: &Path) -> AutostartMode {
    let path = home.join("settings.json");
    std::fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .map(|value| {
            if let Some(mode) = value.get("autostart_mode").and_then(Value::as_str) {
                AutostartMode::parse(mode)
            } else if value
                .get("launch_at_login")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                AutostartMode::User
            } else {
                AutostartMode::Off
            }
        })
        .unwrap_or(AutostartMode::Off)
}

fn write_configured_mode(home: &Path, mode: AutostartMode) -> Result<(), String> {
    let path = home.join("settings.json");
    let mut value: Value = std::fs::read(&path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}));
    if let Some(map) = value.as_object_mut() {
        map.insert("autostart_mode".into(), json!(mode.as_str()));
        map.insert("launch_at_login".into(), json!(mode != AutostartMode::Off));
    }
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let tmp = path.with_extension("json.tmp");
    let bytes = serde_json::to_vec_pretty(&value).map_err(|err| err.to_string())?;
    std::fs::write(&tmp, bytes).map_err(|err| err.to_string())?;
    std::fs::rename(&tmp, &path).map_err(|err| err.to_string())
}

fn status_json(home: &Path, exe: Option<&Path>, backend: &dyn AutostartBackend) -> Value {
    let configured = configured_mode(home);
    let status = match exe {
        Some(exe) => autostart::probe(backend, exe),
        None => AutostartStatus {
            current_exe: String::new(),
            run_registered: false,
            run_command: String::new(),
            run_matches_current: false,
            task_registered: false,
            task_command: String::new(),
            task_matches_current: false,
            path_drift: false,
            double_registered: false,
        },
    };
    let healthy = exe.is_some() && status.healthy_for(configured);
    let location = exe
        .and_then(|path| autostart::install_location(path).ok())
        .map(|kind| kind.as_str())
        .unwrap_or("unknown");
    json!({
        "configured_mode": configured.as_str(),
        "detected_mode": status.detected_mode().as_str(),
        "current_exe": sanitize_text(&status.current_exe),
        "run_registered": status.run_registered,
        "run_matches_current": status.run_matches_current,
        "task_registered": status.task_registered,
        "task_matches_current": status.task_matches_current,
        "path_drift": status.path_drift,
        "double_registered": status.double_registered,
        "elevated_process": autostart::is_process_elevated(),
        "healthy": healthy,
        "install_location": location,
        "settings_file": "runtime/settings.json",
    })
}

/// Read-only status probe; allowed under Agent control Read-only/Off rules
/// handled by the shared agent dispatcher.
pub fn status(home: &Path) -> Result<Value, AgentError> {
    let exe = resolve_ui_exe();
    let backend = SystemBackend::new(false);
    let mut payload = status_json(home, exe.as_deref(), &backend);
    if exe.is_none()
        && let Some(map) = payload.as_object_mut()
    {
        map.insert(
            "warning".into(),
            json!("Weir.exe was not found next to the CLI; autostart cannot be applied"),
        );
    }
    Ok(payload)
}

/// Applies one autostart mode through the given backend and mirrors the
/// result into `settings.json`. Shared by the CLI and unit tests.
pub fn set_with_backend(
    home: &Path,
    backend: &dyn AutostartBackend,
    mode: AutostartMode,
    exe: &Path,
) -> Result<Value, AgentError> {
    if let Err(failure) = autostart::apply(backend, mode, exe) {
        return Err(AgentError::new(
            failure.code,
            sanitize_text(&failure.message),
        ));
    }
    write_configured_mode(home, mode).map_err(|err| {
        AgentError::new(
            "AUTOSTART_FAILED",
            format!("autostart applied but settings.json update failed: {err}"),
        )
    })?;
    let mut payload = status_json(home, Some(exe), backend);
    if let Some(map) = payload.as_object_mut() {
        map.insert("applied_mode".into(), json!(mode.as_str()));
    }
    Ok(payload)
}

/// CLI/MCP write path: requires Agent control = Full, never triggers UAC.
pub fn set(home: &Path, mode: &str) -> Result<Value, AgentError> {
    let mode = parse_mode(mode)?;
    require_full_gate(home)?;
    let exe = resolve_ui_exe().ok_or_else(|| {
        AgentError::new(
            "AUTOSTART_FAILED",
            "Weir.exe was not found next to the CLI; run `weir autostart set` from the installed layout",
        )
    })?;
    if mode != AutostartMode::Off && !exe.is_file() {
        return Err(AgentError::new(
            "AUTOSTART_FAILED",
            "Weir.exe target does not exist",
        ));
    }
    let backend = SystemBackend::new(false);
    set_with_backend(home, &backend, mode, &exe)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use weir_contract::autostart::MemoryBackend;

    static SEQ: AtomicU32 = AtomicU32::new(0);

    fn temp_home(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "weir-autostart-test-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp home");
        dir
    }

    fn fake_exe() -> PathBuf {
        PathBuf::from(r"C:\Apps\Weir\Weir.exe")
    }

    #[test]
    fn parse_mode_accepts_only_known_modes() {
        assert_eq!(parse_mode("off").unwrap(), AutostartMode::Off);
        assert_eq!(parse_mode(" user ").unwrap(), AutostartMode::User);
        assert_eq!(parse_mode("ELEVATED").unwrap(), AutostartMode::Elevated);
        assert_eq!(parse_mode("always").unwrap_err().code.as_str(), "BAD_PARAM");
    }

    #[test]
    fn ui_exe_resolution_supports_portable_layout() {
        let root = temp_home("layout");
        let bin = root.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let cli = bin.join("weir.exe");
        std::fs::write(&cli, b"stub").unwrap();
        assert_eq!(ui_exe_for(&cli), None);
        let ui = root.join("Weir.exe");
        std::fs::write(&ui, b"stub").unwrap();
        assert_eq!(ui_exe_for(&cli), Some(ui));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ui_exe_resolution_prefers_gui_entry_in_flat_layouts() {
        let dir = temp_home("flat");
        let cli = dir.join("weir.exe");
        std::fs::write(&cli, b"stub").unwrap();
        // Windows names are case-insensitive, so `Weir.exe` beside `weir.exe`
        // is the same file; the CLI must never resolve to itself.
        assert_eq!(ui_exe_for(&cli), None);
        let legacy = dir.join("weir-prototype.exe");
        std::fs::write(&legacy, b"stub").unwrap();
        assert_eq!(ui_exe_for(&cli), Some(legacy));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn set_user_updates_settings_without_clobbering_other_keys() {
        let home = temp_home("user");
        std::fs::write(
            home.join("settings.json"),
            br#"{"dark":true,"update_channel":"preview","agent_control":"full","extra_key":7}"#,
        )
        .unwrap();
        let backend = MemoryBackend::default();
        let payload = set_with_backend(&home, &backend, AutostartMode::User, &fake_exe())
            .expect("apply user");
        assert_eq!(payload["configured_mode"], "user");
        assert_eq!(payload["detected_mode"], "user");
        assert_eq!(payload["healthy"], true);
        let saved: Value =
            serde_json::from_slice(&std::fs::read(home.join("settings.json")).unwrap()).unwrap();
        assert_eq!(saved["autostart_mode"], "user");
        assert_eq!(saved["launch_at_login"], true);
        assert_eq!(saved["dark"], true);
        assert_eq!(saved["update_channel"], "preview");
        assert_eq!(saved["agent_control"], "full");
        assert_eq!(saved["extra_key"], 7);
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn set_elevated_surfaces_clear_failure_when_elevation_is_missing() {
        let home = temp_home("elevated");
        let backend = MemoryBackend::default();
        backend.task_register_needs_elevation.set(true);
        let err = set_with_backend(&home, &backend, AutostartMode::Elevated, &fake_exe())
            .expect_err("needs elevation");
        assert_eq!(err.code, "AUTOSTART_ELEVATION_REQUIRED");
        assert_eq!(err.exit_code(), 5);
        assert!(!home.join("settings.json").exists());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn status_migrates_legacy_launch_at_login() {
        let home = temp_home("legacy");
        std::fs::write(home.join("settings.json"), br#"{"launch_at_login":true}"#).unwrap();
        let backend = MemoryBackend::default();
        let payload = status_json(&home, Some(&fake_exe()), &backend);
        assert_eq!(payload["configured_mode"], "user");
        assert_eq!(payload["healthy"], false);
        let _ = std::fs::remove_dir_all(&home);
    }
}
