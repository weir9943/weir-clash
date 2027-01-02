//! Registry of client preferences persisted in `runtime/settings.json`.
//!
//! Every key has an explicit effect level so CLI writers can tell whether a
//! change applies live, triggers an automatic core config reload, or only
//! takes effect after the UI shell restarts. The registry is the single source
//! of truth for `weir settings`, `weir schema` and validation.

use serde::Serialize;
use serde_json::{Value, json};

/// When a persisted preference takes effect after being written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SettingEffect {
    /// Read on every use; applies immediately without restarting anything.
    Live,
    /// Feeds the composed core config; writers trigger an automatic reload.
    CoreRestart,
    /// Read only once when the UI shell starts; a restart is required.
    UiRestart,
}

impl SettingEffect {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::CoreRestart => "core_restart",
            Self::UiRestart => "ui_restart",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingKind {
    Bool,
    Enum(&'static [&'static str]),
    U32 { min: u32, max: u32 },
    OptionalU32 { min: u32, max: u32 },
    Url,
}

impl SettingKind {
    pub fn type_name(self) -> &'static str {
        match self {
            Self::Bool => "boolean",
            Self::Enum(_) => "enum",
            Self::U32 { .. } => "integer",
            Self::OptionalU32 { .. } => "integer",
            Self::Url => "string",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct SettingSpec {
    pub key: &'static str,
    pub kind: SettingKind,
    /// Default value encoded as a string; see [`default_json`].
    pub default: &'static str,
    pub effect: SettingEffect,
    pub group: &'static str,
    pub description: &'static str,
}

pub const SPEED_TEST_CONCURRENCY_DEFAULT: u32 = 6;
pub const SPEED_TEST_CONCURRENCY_MIN: u32 = 1;
pub const SPEED_TEST_CONCURRENCY_MAX: u32 = 32;
pub const SPEED_TEST_TIMEOUT_MS_DEFAULT: u32 = 4_500;
pub const SPEED_TEST_TIMEOUT_MS_MIN: u32 = 1_000;
pub const SPEED_TEST_TIMEOUT_MS_MAX: u32 = 30_000;
pub const SPEED_TEST_URL_DEFAULT: &str = "http://www.gstatic.com/generate_204";
pub const LOG_LEVEL_DEFAULT: &str = "warning";
pub const LOG_LEVEL_VALUES: &[&str] = &["error", "warning", "info", "debug"];
pub const DEFAULT_MIXED_PORT: u16 = 17890;
pub const MIXED_PORT_RANGE_START: u16 = 17890;
pub const MIXED_PORT_RANGE_END: u16 = 17990;
pub const PREFERRED_MIXED_PORT_MIN: u32 = 1024;
pub const PREFERRED_MIXED_PORT_MAX: u32 = 65535;

const AUTOSTART_VALUES: &[&str] = &["off", "user", "elevated"];
const UPDATE_CHANNEL_VALUES: &[&str] = &["stable", "dev"];
const UPDATE_MODE_VALUES: &[&str] = &["off", "auto", "notify"];
const AGENT_CONTROL_VALUES: &[&str] = &["off", "read-only", "full"];

pub const SETTINGS_SPECS: &[SettingSpec] = &[
    SettingSpec {
        key: "dark",
        kind: SettingKind::Bool,
        default: "false",
        effect: SettingEffect::UiRestart,
        group: "appearance",
        description: "UI color theme: false = Paper, true = Ink; the UI shell applies it on start.",
    },
    SettingSpec {
        key: "reduce_motion",
        kind: SettingKind::Bool,
        default: "false",
        effect: SettingEffect::UiRestart,
        group: "appearance",
        description: "Freezes concentric-dot motion and non-essential animation in the UI shell.",
    },
    SettingSpec {
        key: "start_minimized",
        kind: SettingKind::Bool,
        default: "true",
        effect: SettingEffect::UiRestart,
        group: "startup",
        description: "With --minimized, start hidden in the tray; read once by the UI shell.",
    },
    SettingSpec {
        key: "show_dev_bug_button",
        kind: SettingKind::Bool,
        default: "true",
        effect: SettingEffect::UiRestart,
        group: "advanced",
        description: "Dev builds only: show the corner feedback trigger.",
    },
    SettingSpec {
        key: "autostart_mode",
        kind: SettingKind::Enum(AUTOSTART_VALUES),
        default: "off",
        effect: SettingEffect::Live,
        group: "startup",
        description: "Autostart mode applied by `weir autostart set` or Weir Settings: off, user (HKCU Run, no UAC) or elevated (WeirAutoStart task).",
    },
    SettingSpec {
        key: "update_channel",
        kind: SettingKind::Enum(UPDATE_CHANNEL_VALUES),
        default: "stable",
        effect: SettingEffect::Live,
        group: "update",
        description: "Update channel: stable (vX.Y.Z) or dev (vX.Y.Z-dev-N). Legacy preview/nightly values migrate to dev. Explicit user selections set update_channel_explicit=true so choices survive upgrades.",
    },
    SettingSpec {
        key: "update_mode",
        kind: SettingKind::Enum(UPDATE_MODE_VALUES),
        default: "auto",
        effect: SettingEffect::Live,
        group: "update",
        description: "Auto update behavior: off, auto (stage silently) or notify.",
    },
    SettingSpec {
        key: "agent_control",
        kind: SettingKind::Enum(AGENT_CONTROL_VALUES),
        default: "read-only",
        effect: SettingEffect::Live,
        group: "network",
        description: "CLI/MCP permission boundary: off, read-only or full.",
    },
    SettingSpec {
        key: "speed_test_concurrency",
        kind: SettingKind::U32 {
            min: SPEED_TEST_CONCURRENCY_MIN,
            max: SPEED_TEST_CONCURRENCY_MAX,
        },
        default: "6",
        effect: SettingEffect::Live,
        group: "advanced",
        description: "Maximum in-flight latency probes per batch (default 6, tuned to avoid connection-pool contention).",
    },
    SettingSpec {
        key: "speed_test_timeout_ms",
        kind: SettingKind::U32 {
            min: SPEED_TEST_TIMEOUT_MS_MIN,
            max: SPEED_TEST_TIMEOUT_MS_MAX,
        },
        default: "4500",
        effect: SettingEffect::Live,
        group: "advanced",
        description: "Per-node latency probe timeout in milliseconds.",
    },
    SettingSpec {
        key: "speed_test_url",
        kind: SettingKind::Url,
        default: SPEED_TEST_URL_DEFAULT,
        effect: SettingEffect::Live,
        group: "advanced",
        description: "HTTP(S) URL probed for node latency tests.",
    },
    SettingSpec {
        key: "preferred_mixed_port",
        kind: SettingKind::OptionalU32 {
            min: PREFERRED_MIXED_PORT_MIN,
            max: PREFERRED_MIXED_PORT_MAX,
        },
        default: "",
        effect: SettingEffect::CoreRestart,
        group: "network",
        description: "Optional fixed local mixed proxy port (1024-65535); null/auto uses the stable default 17890 with deterministic fallback on conflict.",
    },
    SettingSpec {
        key: "ignore_external_tun_conflict",
        kind: SettingKind::Bool,
        default: "false",
        effect: SettingEffect::Live,
        group: "network",
        description: "Skip external virtual adapter conflict blocking and notices when the user manages route tables manually.",
    },
    SettingSpec {
        key: "log_level",
        kind: SettingKind::Enum(LOG_LEVEL_VALUES),
        default: LOG_LEVEL_DEFAULT,
        effect: SettingEffect::CoreRestart,
        group: "advanced",
        description: "mihomo core log level; changing it triggers an automatic core config reload.",
    },
];

pub fn setting_spec(key: &str) -> Option<&'static SettingSpec> {
    SETTINGS_SPECS.iter().find(|spec| spec.key == key)
}

pub fn default_json(spec: &SettingSpec) -> Value {
    match spec.kind {
        SettingKind::Bool => Value::Bool(spec.default == "true"),
        SettingKind::U32 { .. } => json!(spec.default.parse::<u32>().unwrap_or(0)),
        SettingKind::OptionalU32 { .. } => spec
            .default
            .parse::<u32>()
            .map(|value| json!(value))
            .unwrap_or(Value::Null),
        SettingKind::Enum(_) | SettingKind::Url => Value::String(spec.default.to_string()),
    }
}

pub fn normalize_enum(raw: &str, allowed: &[&str]) -> Option<String> {
    let lower = raw.trim().to_ascii_lowercase().replace('_', "-");
    allowed
        .iter()
        .find(|candidate| **candidate == lower)
        .map(|candidate| (*candidate).to_string())
}

fn validate_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 256 {
        return Err("url must be 1..=256 characters".to_string());
    }
    let lower = trimmed.to_ascii_lowercase();
    let rest = if let Some(rest) = lower.strip_prefix("https://") {
        rest
    } else if let Some(rest) = lower.strip_prefix("http://") {
        rest
    } else {
        return Err("url must start with http:// or https://".to_string());
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_only = host.split(':').next().unwrap_or("");
    if host_only.is_empty() {
        return Err("url must include a host".to_string());
    }
    if trimmed.chars().any(|ch| {
        ch.is_whitespace() || ch.is_control() || matches!(ch, '"' | '\'' | '<' | '>' | '`')
    }) {
        return Err("url must not contain whitespace, quotes or control characters".to_string());
    }
    Ok(trimmed.to_string())
}

/// Validates and normalizes a typed JSON value for a registry key.
pub fn normalize_value(spec: &SettingSpec, value: &Value) -> Result<Value, String> {
    match spec.kind {
        SettingKind::Bool => value
            .as_bool()
            .map(Value::Bool)
            .ok_or_else(|| format!("`{}` must be a boolean (true or false)", spec.key)),
        SettingKind::Enum(allowed) => {
            let raw = value
                .as_str()
                .ok_or_else(|| format!("`{}` must be a string", spec.key))?;
            let alias = if spec.key == "update_channel" {
                match raw.trim().to_ascii_lowercase().as_str() {
                    "preview" | "nightly" => Some("dev"),
                    _ => None,
                }
            } else {
                None
            };
            let candidate = alias.unwrap_or(raw);
            let normalized = normalize_enum(candidate, allowed)
                .ok_or_else(|| format!("`{}` must be one of: {}", spec.key, allowed.join(", ")))?;
            Ok(Value::String(normalized))
        }
        SettingKind::U32 { min, max } => {
            let number = value
                .as_u64()
                .ok_or_else(|| format!("`{}` must be a non-negative integer", spec.key))?;
            if number < u64::from(min) || number > u64::from(max) {
                return Err(format!(
                    "`{}` must be between {} and {}",
                    spec.key, min, max
                ));
            }
            Ok(json!(number))
        }
        SettingKind::OptionalU32 { min, max } => {
            if value.is_null() {
                return Ok(Value::Null);
            }
            let number = value
                .as_u64()
                .ok_or_else(|| format!("`{}` must be an integer or null", spec.key))?;
            if number < u64::from(min) || number > u64::from(max) {
                return Err(format!(
                    "`{}` must be between {} and {}",
                    spec.key, min, max
                ));
            }
            Ok(json!(number))
        }
        SettingKind::Url => {
            let raw = value
                .as_str()
                .ok_or_else(|| format!("`{}` must be a string", spec.key))?;
            Ok(Value::String(validate_url(raw)?))
        }
    }
}

/// Parses a CLI string value according to the key kind.
pub fn parse_cli_value(spec: &SettingSpec, raw: &str) -> Result<Value, String> {
    match spec.kind {
        SettingKind::Bool => match raw.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "on" | "yes" => Ok(Value::Bool(true)),
            "false" | "0" | "off" | "no" => Ok(Value::Bool(false)),
            _ => Err(format!("`{}` must be a boolean (true or false)", spec.key)),
        },
        SettingKind::U32 { .. } => {
            let parsed = raw
                .trim()
                .parse::<u64>()
                .map_err(|_| format!("`{}` must be a non-negative integer", spec.key))?;
            normalize_value(spec, &json!(parsed))
        }
        SettingKind::OptionalU32 { .. } => {
            let trimmed = raw.trim().to_ascii_lowercase();
            if matches!(
                trimmed.as_str(),
                "" | "auto" | "default" | "none" | "null" | "off"
            ) {
                return Ok(Value::Null);
            }
            let parsed = trimmed
                .parse::<u64>()
                .map_err(|_| format!("`{}` must be an integer or auto", spec.key))?;
            normalize_value(spec, &json!(parsed))
        }
        SettingKind::Enum(_) => normalize_value(spec, &Value::String(raw.to_string())),
        SettingKind::Url => normalize_value(spec, &Value::String(raw.to_string())),
    }
}

/// Machine-readable settings schema embedded in `weir schema`.
pub fn settings_schema_json() -> Value {
    let keys: Vec<Value> = SETTINGS_SPECS
        .iter()
        .map(|spec| {
            let mut entry = json!({
                "key": spec.key,
                "type": spec.kind.type_name(),
                "default": default_json(spec),
                "effect": spec.effect.as_str(),
                "group": spec.group,
                "description": spec.description,
            });
            if let SettingKind::Enum(allowed) = spec.kind {
                entry["values"] = json!(allowed);
            }
            if let SettingKind::U32 { min, max } = spec.kind {
                entry["min"] = json!(min);
                entry["max"] = json!(max);
            }
            if let SettingKind::OptionalU32 { min, max } = spec.kind {
                entry["min"] = json!(min);
                entry["max"] = json!(max);
                entry["nullable"] = json!(true);
            }
            if matches!(spec.kind, SettingKind::Url) {
                entry["format"] = json!("url");
            }
            entry
        })
        .collect();
    json!({
        "file": "runtime/settings.json",
        "schema_version": 1,
        "legacy_mirrors": {
            "launch_at_login": "kept in sync with autostart_mode != \"off\" for v0.2.0 readers",
            "update_track": "kept in sync with update_channel (\"stable\"/\"dev\") for v0.2.0 readers"
        },
        "legacy_migrations": {
            "launch_at_login=true without autostart_mode": "autostart_mode=user",
            "update_track=nightly or preview without update_channel": "update_channel=dev",
            "update_channel=preview or nightly": "update_channel=dev",
            "update_channel=stable without update_channel_explicit=true on Dev builds": "update_channel=dev"
        },
        "keys": keys
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_defines_every_key_with_explicit_effect_and_defaults() {
        for key in [
            "dark",
            "reduce_motion",
            "start_minimized",
            "autostart_mode",
            "update_channel",
            "update_mode",
            "agent_control",
            "speed_test_concurrency",
            "speed_test_timeout_ms",
            "speed_test_url",
            "preferred_mixed_port",
            "log_level",
            "ignore_external_tun_conflict",
        ] {
            let spec = setting_spec(key).unwrap_or_else(|| panic!("missing spec for {key}"));
            assert!(!spec.description.is_empty());
            assert!(matches!(
                spec.effect,
                SettingEffect::Live | SettingEffect::CoreRestart | SettingEffect::UiRestart
            ));
            assert!(
                normalize_value(spec, &default_json(spec)).is_ok(),
                "default for {key} must validate"
            );
        }
        let coexist = setting_spec("ignore_external_tun_conflict").unwrap();
        assert_eq!(default_json(coexist), Value::Bool(false));
        assert_eq!(coexist.effect, SettingEffect::Live);
        assert_eq!(
            setting_spec("log_level").unwrap().effect,
            SettingEffect::CoreRestart
        );
        assert_eq!(
            setting_spec("start_minimized").unwrap().effect,
            SettingEffect::UiRestart
        );
        assert_eq!(
            setting_spec("speed_test_concurrency").unwrap().effect,
            SettingEffect::Live
        );
    }

    #[test]
    fn ranges_and_enums_are_enforced() {
        let concurrency = setting_spec("speed_test_concurrency").unwrap();
        assert_eq!(parse_cli_value(concurrency, "8").unwrap(), json!(8));
        assert_eq!(
            default_json(concurrency),
            json!(SPEED_TEST_CONCURRENCY_DEFAULT)
        );
        assert_eq!(SPEED_TEST_CONCURRENCY_DEFAULT, 6);
        assert!(parse_cli_value(concurrency, "0").is_err());
        assert!(parse_cli_value(concurrency, "33").is_err());
        let timeout = setting_spec("speed_test_timeout_ms").unwrap();
        assert!(parse_cli_value(timeout, "4500").is_ok());
        assert!(parse_cli_value(timeout, "999").is_err());
        let level = setting_spec("log_level").unwrap();
        assert_eq!(
            parse_cli_value(level, "INFO").unwrap(),
            Value::String("info".into())
        );
        assert!(parse_cli_value(level, "trace").is_err());
        let url = setting_spec("speed_test_url").unwrap();
        assert!(parse_cli_value(url, "https://example.com/generate_204").is_ok());
        assert!(parse_cli_value(url, "ftp://example.com").is_err());
        assert!(parse_cli_value(url, "https://exa mple.com").is_err());
        let channel = setting_spec("update_channel").unwrap();
        assert_eq!(
            parse_cli_value(channel, "Stable").unwrap(),
            Value::String("stable".into())
        );
        assert_eq!(
            parse_cli_value(channel, "Dev").unwrap(),
            Value::String("dev".into())
        );
        assert_eq!(
            parse_cli_value(channel, "Preview").unwrap(),
            Value::String("dev".into()),
            "retired preview value must migrate to dev"
        );
        assert_eq!(
            parse_cli_value(channel, "nightly").unwrap(),
            Value::String("dev".into()),
            "retired nightly value must migrate to dev"
        );
        assert!(parse_cli_value(channel, "canary").is_err());
        let preferred = setting_spec("preferred_mixed_port").unwrap();
        assert_eq!(default_json(preferred), Value::Null);
        assert_eq!(parse_cli_value(preferred, "54134").unwrap(), json!(54134));
        assert_eq!(parse_cli_value(preferred, "auto").unwrap(), Value::Null);
        assert_eq!(parse_cli_value(preferred, "").unwrap(), Value::Null);
        assert!(parse_cli_value(preferred, "1023").is_err());
        assert!(parse_cli_value(preferred, "65536").is_err());
    }

    #[test]
    fn schema_json_lists_types_defaults_ranges_and_effects() {
        let schema = settings_schema_json();
        let keys = schema["keys"].as_array().unwrap();
        assert_eq!(keys.len(), SETTINGS_SPECS.len());
        let log = keys.iter().find(|k| k["key"] == "log_level").unwrap();
        assert_eq!(log["type"], "enum");
        assert_eq!(log["effect"], "core_restart");
        assert_eq!(log["default"], "warning");
        assert_eq!(log["values"][0], "error");
        let timeout = keys
            .iter()
            .find(|k| k["key"] == "speed_test_timeout_ms")
            .unwrap();
        let channel = keys.iter().find(|k| k["key"] == "update_channel").unwrap();
        assert_eq!(channel["values"], json!(["stable", "dev"]));
        assert_eq!(
            schema["legacy_mirrors"]["update_track"],
            "kept in sync with update_channel (\"stable\"/\"dev\") for v0.2.0 readers"
        );
        assert_eq!(timeout["min"], 1000);
        assert_eq!(timeout["max"], 30000);
        assert_eq!(timeout["default"], 4500);
    }
}
