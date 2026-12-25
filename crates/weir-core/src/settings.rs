//! Registry-driven access to `runtime/settings.json`: list, get, validated
//! atomic set with legacy mirror upkeep. All new keys are optional and unknown
//! keys already present in the file are preserved on every write.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};
use weir_contract::config_schema::{
    self, LOG_LEVEL_DEFAULT, SettingEffect, SettingKind, SettingSpec, default_json, setting_spec,
    settings_schema_json,
};

#[derive(Clone, Debug)]
pub struct SettingsError {
    pub code: &'static str,
    pub message: String,
    pub field: Option<String>,
}

impl SettingsError {
    fn bad_param(message: impl Into<String>, field: Option<&str>) -> Self {
        Self {
            code: "BAD_PARAM",
            message: message.into(),
            field: field.map(str::to_string),
        }
    }

    fn rejected(message: impl Into<String>) -> Self {
        Self {
            code: "SETTINGS_REJECTED",
            message: message.into(),
            field: None,
        }
    }
}

pub fn settings_path(home: &Path) -> PathBuf {
    home.join("settings.json")
}

/// Reads `settings.json` as a JSON object. Missing files yield an empty map;
/// malformed files are reported so UI and CLI can surface a gentle warning.
pub fn read_map(home: &Path) -> Result<Map<String, Value>, SettingsError> {
    let path = settings_path(home);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Map::new()),
        Err(err) => {
            return Err(SettingsError::rejected(format!(
                "cannot read runtime/settings.json: {err}"
            )));
        }
    };
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Err(SettingsError::rejected(
            "runtime/settings.json is empty or truncated",
        ));
    }
    match serde_json::from_slice::<Value>(&bytes) {
        Ok(Value::Object(map)) => Ok(map),
        Ok(_) => Err(SettingsError::rejected(
            "runtime/settings.json must be a JSON object",
        )),
        Err(err) => Err(SettingsError::rejected(format!(
            "runtime/settings.json is not valid JSON: {err}"
        ))),
    }
}

/// Tolerant variant used by hot paths (core config, delay tests); falls back
/// to an empty map on any read/parse failure.
pub fn read_map_or_empty(home: &Path) -> Map<String, Value> {
    read_map(home).unwrap_or_default()
}

pub fn atomic_write_json(path: &Path, value: &Value) -> Result<(), String> {
    let mut text = serde_json::to_string_pretty(value).map_err(|err| err.to_string())?;
    text.push('\n');
    weir_contract::write_bytes_atomic(path, text.as_bytes())
        .map_err(|err| format!("atomic replace failed: {err}"))
}

fn build_default_update_channel() -> &'static str {
    if weir_contract::build_info::BUILD_CHANNEL
        .trim()
        .eq_ignore_ascii_case("preview")
    {
        "preview"
    } else {
        "stable"
    }
}

/// Effective value for a key, applying the v0.2.0 legacy migrations
/// (`launch_at_login` -> `autostart_mode`, `update_track` -> `update_channel`).
pub fn effective_value(map: &Map<String, Value>, spec: &SettingSpec) -> Value {
    match spec.key {
        "autostart_mode" => {
            if let Some(raw) = map.get("autostart_mode").and_then(Value::as_str)
                && let Some(normalized) =
                    config_schema::normalize_enum(raw, &["off", "user", "elevated"])
            {
                return Value::String(normalized);
            }
            if map.get("launch_at_login").and_then(Value::as_bool) == Some(true) {
                return Value::String("user".into());
            }
            default_json(spec)
        }
        "update_channel" => {
            let explicit = map
                .get("update_channel_explicit")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if let Some(raw) = map.get("update_channel").and_then(Value::as_str)
                && let Some(normalized) = config_schema::normalize_enum(raw, &["stable", "preview"])
            {
                if normalized == "preview" || explicit {
                    return Value::String(normalized);
                }
                return Value::String(build_default_update_channel().into());
            }
            if explicit {
                return Value::String(build_default_update_channel().into());
            }
            if map
                .get("update_track")
                .and_then(Value::as_str)
                .is_some_and(|track| {
                    matches!(
                        track.trim().to_ascii_lowercase().as_str(),
                        "nightly" | "preview"
                    )
                })
            {
                return Value::String("preview".into());
            }
            Value::String(build_default_update_channel().into())
        }
        _ => {
            if let Some(value) = map.get(spec.key)
                && let Ok(normalized) = config_schema::normalize_value(spec, value)
            {
                return normalized;
            }
            default_json(spec)
        }
    }
}

fn key_entry(spec: &SettingSpec, map: &Map<String, Value>) -> Value {
    let mut entry = json!({
        "key": spec.key,
        "value": effective_value(map, spec),
        "default": default_json(spec),
        "type": spec.kind.type_name(),
        "effect": spec.effect.as_str(),
        "group": spec.group,
        "description": spec.description,
        "file": "runtime/settings.json",
    });
    if let SettingKind::Enum(allowed) = spec.kind {
        entry["values"] = json!(allowed);
    }
    if let SettingKind::U32 { min, max } = spec.kind {
        entry["min"] = json!(min);
        entry["max"] = json!(max);
    }
    entry
}

pub fn list(home: &Path) -> Result<Value, SettingsError> {
    let map = read_map(home)?;
    let keys: Vec<Value> = config_schema::SETTINGS_SPECS
        .iter()
        .map(|spec| key_entry(spec, &map))
        .collect();
    Ok(json!({
        "file": "runtime/settings.json",
        "exists": settings_path(home).is_file(),
        "count": keys.len(),
        "keys": keys,
        "schema": settings_schema_json(),
    }))
}

pub fn get(home: &Path, key: &str) -> Result<Value, SettingsError> {
    let spec = setting_spec(key).ok_or_else(|| {
        SettingsError::bad_param(
            format!("unknown setting key `{key}`; run `weir settings list`"),
            Some(key),
        )
    })?;
    let map = read_map(home)?;
    Ok(key_entry(spec, &map))
}

/// Writes one key atomically. Callers must enforce the `agent_control=full`
/// gate before invoking this function.
pub fn set_value(home: &Path, key: &str, value: Value) -> Result<(Value, Value), SettingsError> {
    let spec = setting_spec(key).ok_or_else(|| {
        SettingsError::bad_param(
            format!("unknown setting key `{key}`; run `weir settings list`"),
            Some(key),
        )
    })?;
    let normalized = config_schema::normalize_value(spec, &value)
        .map_err(|message| SettingsError::bad_param(message, Some(key)))?;
    let mut map = read_map(home)?;
    let previous = effective_value(&map, spec);
    map.insert(key.to_string(), normalized.clone());
    // Keep the legacy v0.2.0 mirror fields in sync so downgrades keep working.
    match key {
        "autostart_mode" => {
            let enabled = normalized.as_str() != Some("off");
            map.insert("launch_at_login".into(), Value::Bool(enabled));
        }
        "update_channel" => {
            let track = if normalized.as_str() == Some("preview") {
                "nightly"
            } else {
                "stable"
            };
            map.insert("update_track".into(), Value::String(track.to_string()));
            map.insert("update_channel_explicit".into(), Value::Bool(true));
        }
        _ => {}
    }
    let mut persisted = map;
    let snapshot = Value::Object(std::mem::take(&mut persisted));
    atomic_write_json(&settings_path(home), &snapshot).map_err(SettingsError::rejected)?;
    Ok((previous, normalized))
}

pub fn set_cli(home: &Path, key: &str, raw: &str) -> Result<(Value, Value), SettingsError> {
    let spec = setting_spec(key).ok_or_else(|| {
        SettingsError::bad_param(
            format!("unknown setting key `{key}`; run `weir settings list`"),
            Some(key),
        )
    })?;
    let parsed = config_schema::parse_cli_value(spec, raw)
        .map_err(|message| SettingsError::bad_param(message, Some(key)))?;
    set_value(home, key, parsed)
}

/// Optional user-fixed mixed proxy port from `settings.json`. Invalid values
/// are treated as automatic mode so a corrupt file cannot break startup.
pub fn preferred_mixed_port(home: &Path) -> Option<u16> {
    let map = read_map_or_empty(home);
    map.get("preferred_mixed_port")
        .and_then(Value::as_u64)
        .and_then(|value| u16::try_from(value).ok())
        .filter(|port| {
            *port >= config_schema::PREFERRED_MIXED_PORT_MIN as u16
                && *port <= config_schema::PREFERRED_MIXED_PORT_MAX as u16
        })
}

/// Effective mihomo log level for the composed config.
pub fn effective_log_level(home: &Path) -> String {
    let map = read_map_or_empty(home);
    match setting_spec("log_level") {
        Some(spec) => match effective_value(&map, spec) {
            Value::String(level) => level,
            _ => LOG_LEVEL_DEFAULT.to_string(),
        },
        None => LOG_LEVEL_DEFAULT.to_string(),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpeedTestSettings {
    pub concurrency: usize,
    pub timeout_ms: u64,
    /// Explicit URL from settings.json; `None` means fall back to the existing
    /// supervisor default (environment or built-in).
    pub url: Option<String>,
}

/// Explicit speed-test tuning from settings.json with registry defaults.
pub fn speed_test_settings(home: &Path) -> SpeedTestSettings {
    let map = read_map_or_empty(home);
    let default_concurrency = config_schema::SPEED_TEST_CONCURRENCY_DEFAULT as usize;
    let default_timeout = config_schema::SPEED_TEST_TIMEOUT_MS_DEFAULT as u64;
    let concurrency = setting_spec("speed_test_concurrency")
        .map(|spec| match effective_value(&map, spec) {
            Value::Number(n) => n.as_u64().unwrap_or(default_concurrency as u64) as usize,
            _ => default_concurrency,
        })
        .unwrap_or(default_concurrency)
        .clamp(
            config_schema::SPEED_TEST_CONCURRENCY_MIN as usize,
            config_schema::SPEED_TEST_CONCURRENCY_MAX as usize,
        );
    let timeout_ms = setting_spec("speed_test_timeout_ms")
        .map(|spec| match effective_value(&map, spec) {
            Value::Number(n) => n.as_u64().unwrap_or(default_timeout),
            _ => default_timeout,
        })
        .unwrap_or(default_timeout);
    let url = map
        .get("speed_test_url")
        .and_then(Value::as_str)
        .and_then(|raw| {
            config_schema::normalize_value(setting_spec("speed_test_url")?, &json!(raw)).ok()
        })
        .and_then(|value| value.as_str().map(str::to_string));
    SpeedTestSettings {
        concurrency,
        timeout_ms,
        url,
    }
}

/// True when the key's effect demands a UI shell restart to take effect.
pub fn effect_requires_ui_restart(effect: SettingEffect) -> bool {
    effect == SettingEffect::UiRestart
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_home(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "weir-settings-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn list_reports_effective_defaults_and_effects() {
        let home = temp_home("list");
        let listed = list(&home).unwrap();
        let keys = listed["keys"].as_array().unwrap();
        assert_eq!(keys.len(), config_schema::SETTINGS_SPECS.len());
        let log = keys.iter().find(|k| k["key"] == "log_level").unwrap();
        assert_eq!(log["value"], "warning");
        assert_eq!(log["effect"], "core_restart");
        let minimized = keys.iter().find(|k| k["key"] == "start_minimized").unwrap();
        assert_eq!(minimized["value"], true);
        assert_eq!(minimized["effect"], "ui_restart");
        let url = keys.iter().find(|k| k["key"] == "speed_test_url").unwrap();
        assert_eq!(url["value"], config_schema::SPEED_TEST_URL_DEFAULT);
        assert_eq!(url["effect"], "live");
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn get_migrates_legacy_v020_keys() {
        let home = temp_home("legacy");
        fs::write(
            settings_path(&home),
            br#"{"launch_at_login":true,"update_track":"nightly"}"#,
        )
        .unwrap();
        assert_eq!(get(&home, "autostart_mode").unwrap()["value"], "user");
        assert_eq!(get(&home, "update_channel").unwrap()["value"], "preview");
        // Unknown keys are rejected with BAD_PARAM.
        assert_eq!(get(&home, "nope").unwrap_err().code, "BAD_PARAM");
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn set_writes_atomically_preserves_unknown_keys_and_mirrors() {
        let home = temp_home("set");
        fs::write(
            settings_path(&home),
            br#"{"dark":true,"future_key":{"keep":1}}"#,
        )
        .unwrap();
        let (previous, value) = set_cli(&home, "update_channel", "preview").unwrap();
        assert_eq!(previous, build_default_update_channel());
        assert_eq!(value, "preview");
        let (_, level) = set_cli(&home, "log_level", "info").unwrap();
        assert_eq!(level, "info");
        let (_, concurrency) = set_cli(&home, "speed_test_concurrency", "16").unwrap();
        assert_eq!(concurrency, 16);
        let map = read_map(&home).unwrap();
        assert_eq!(map["dark"], true);
        assert_eq!(map["future_key"], json!({"keep": 1}));
        assert_eq!(map["update_channel"], "preview");
        assert_eq!(map["update_track"], "nightly");
        assert_eq!(map["update_channel_explicit"], true);
        assert_eq!(map["log_level"], "info");
        assert_eq!(map["speed_test_concurrency"], 16);
        let (_, _) = set_cli(&home, "autostart_mode", "user").unwrap();
        let map = read_map(&home).unwrap();
        assert_eq!(map["autostart_mode"], "user");
        assert_eq!(map["launch_at_login"], true);
        // Invalid values are rejected before any write.
        let err = set_cli(&home, "speed_test_timeout_ms", "10").unwrap_err();
        assert_eq!(err.code, "BAD_PARAM");
        assert!(
            read_map(&home)
                .unwrap()
                .get("speed_test_timeout_ms")
                .is_none()
        );
        assert_eq!(effective_log_level(&home), "info");
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn invalid_settings_json_is_reported_and_tolerant_readers_fall_back() {
        let home = temp_home("broken");
        fs::write(settings_path(&home), b"{not json").unwrap();
        assert_eq!(
            get(&home, "log_level").unwrap_err().code,
            "SETTINGS_REJECTED"
        );
        assert_eq!(effective_log_level(&home), "warning");
        let speed = speed_test_settings(&home);
        assert_eq!(speed.concurrency, 6);
        assert_eq!(speed.timeout_ms, 4_500);
        assert_eq!(speed.url, None);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn empty_settings_is_treated_as_corrupt_and_left_untouched() {
        let home = temp_home("empty");
        fs::write(settings_path(&home), b"  \r\n").unwrap();
        assert_eq!(
            get(&home, "log_level").unwrap_err().code,
            "SETTINGS_REJECTED"
        );
        assert!(set_cli(&home, "log_level", "info").is_err());
        assert_eq!(fs::read(settings_path(&home)).unwrap(), b"  \r\n");
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn update_channel_cli_choice_sets_explicit_marker_and_survives_preview_migration() {
        let home = temp_home("channel-explicit");
        fs::write(
            settings_path(&home),
            br#"{"update_channel":"stable","update_track":"stable"}"#,
        )
        .unwrap();
        // Legacy auto-written stable without the marker follows the build default.
        assert_eq!(
            get(&home, "update_channel").unwrap()["value"],
            build_default_update_channel()
        );
        fs::write(
            settings_path(&home),
            br#"{"update_channel":"stable","update_track":"stable","update_channel_explicit":true}"#,
        )
        .unwrap();
        assert_eq!(get(&home, "update_channel").unwrap()["value"], "stable");

        let (_, selected) = set_cli(&home, "update_channel", "stable").unwrap();
        assert_eq!(selected, "stable");
        let map = read_map(&home).unwrap();
        assert_eq!(map["update_channel"], "stable");
        assert_eq!(map["update_track"], "stable");
        assert_eq!(map["update_channel_explicit"], true);
        assert_eq!(get(&home, "update_channel").unwrap()["value"], "stable");

        // Unrelated writes keep the explicit marker intact.
        set_cli(&home, "log_level", "debug").unwrap();
        let map = read_map(&home).unwrap();
        assert_eq!(map["update_channel_explicit"], true);
        assert_eq!(get(&home, "update_channel").unwrap()["value"], "stable");
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn speed_test_settings_read_explicit_values() {
        let home = temp_home("speed");
        fs::write(
            settings_path(&home),
            br#"{"speed_test_concurrency":4,"speed_test_timeout_ms":2500,"speed_test_url":"https://probe.example/204"}"#,
        )
        .unwrap();
        let speed = speed_test_settings(&home);
        assert_eq!(speed.concurrency, 4);
        assert_eq!(speed.timeout_ms, 2_500);
        assert_eq!(speed.url.as_deref(), Some("https://probe.example/204"));
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn preferred_mixed_port_accepts_valid_range_and_resets_to_auto() {
        let home = temp_home("preferred-port");
        assert_eq!(preferred_mixed_port(&home), None);
        let (_, value) = set_cli(&home, "preferred_mixed_port", "54134").unwrap();
        assert_eq!(value, json!(54134));
        assert_eq!(preferred_mixed_port(&home), Some(54134));
        let map = read_map(&home).unwrap();
        assert_eq!(map["preferred_mixed_port"], 54134);
        let err = set_cli(&home, "preferred_mixed_port", "1023").unwrap_err();
        assert_eq!(err.code, "BAD_PARAM");
        assert_eq!(preferred_mixed_port(&home), Some(54134));
        let (_, cleared) = set_cli(&home, "preferred_mixed_port", "auto").unwrap();
        assert!(cleared.is_null());
        assert_eq!(preferred_mixed_port(&home), None);
        let _ = fs::remove_dir_all(&home);
    }
}
