use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use weir_contract::AgentControl;
use weir_contract::autostart::AutostartMode;
use weir_contract::config_schema;
use weir_updater::UpdateTrack;

use crate::config::runtime_home;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateChannel {
    Stable,
    Preview,
}

impl UpdateChannel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Preview => "preview",
        }
    }

    pub fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "preview" | "nightly" => Self::Preview,
            _ => Self::Stable,
        }
    }

    /// Stable channel users only ever consult the stable manifest feed; the
    /// preview channel maps onto the updater's non-stable `nightly` feed.
    pub fn as_track(self) -> UpdateTrack {
        match self {
            Self::Stable => UpdateTrack::Stable,
            Self::Preview => UpdateTrack::Nightly,
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_update_mode() -> String {
    "auto".to_string()
}

fn default_update_track() -> String {
    "stable".to_string()
}

fn default_autostart_mode() -> String {
    "off".to_string()
}

pub(crate) fn default_update_channel_for(build_channel: &str) -> &'static str {
    if build_channel.trim().eq_ignore_ascii_case("preview") {
        "preview"
    } else {
        "stable"
    }
}

fn default_update_channel() -> String {
    default_update_channel_for(weir_contract::build_info::BUILD_CHANNEL).to_string()
}

fn default_speed_concurrency() -> u32 {
    config_schema::SPEED_TEST_CONCURRENCY_DEFAULT
}

fn default_speed_timeout_ms() -> u32 {
    config_schema::SPEED_TEST_TIMEOUT_MS_DEFAULT
}

fn default_speed_test_url() -> String {
    config_schema::SPEED_TEST_URL_DEFAULT.to_string()
}

fn default_log_level() -> String {
    config_schema::LOG_LEVEL_DEFAULT.to_string()
}

/// Every field is optional (`#[serde(default)]`) and unknown keys are kept on
/// disk, so v0.2.0 and preview builds can move back and forth without losing
/// configuration.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredPrefs {
    /// Appearance choice persisted across restarts: `false` = Paper, `true` = Ink.
    #[serde(default)]
    pub dark: bool,
    #[serde(default)]
    pub reduce_motion: bool,
    /// Legacy mirror of `autostart_mode != "off"` kept for v0.2.0 readers.
    #[serde(default)]
    pub launch_at_login: bool,
    #[serde(default = "default_true")]
    pub start_minimized: bool,
    #[serde(default = "default_update_mode")]
    pub update_mode: String,
    /// Legacy mirror of `update_channel == "preview"` kept for v0.2.0 readers.
    #[serde(default = "default_update_track")]
    pub update_track: String,
    /// `off` | `user` (no-UAC Run key) | `elevated` (UAC-registered fast task).
    #[serde(default = "default_autostart_mode")]
    pub autostart_mode: String,
    /// `stable` (default) | `preview` (explicit opt-in to prerelease builds).
    #[serde(default = "default_update_channel")]
    pub update_channel: String,
    /// True only when the user explicitly selected an update channel. Legacy
    /// or auto-written defaults leave it false so preview builds can migrate
    /// the old auto-written `stable` default to `preview`.
    #[serde(default)]
    pub update_channel_explicit: bool,
    #[serde(default)]
    pub agent_control: AgentControl,
    /// Dev/non-stable builds only: controls the bottom-right `!` feedback entry.
    /// Stable builds always hide the entry regardless of this persisted value.
    #[serde(default = "default_true")]
    pub show_dev_bug_button: bool,
    /// Remembers that the first-launch import card was skipped so restarts
    /// land directly on the empty overview with the Ctrl+V hint.
    #[serde(default)]
    pub onboarding_skipped: bool,
    /// Latency probe worker bound (1..=32); read live per test batch.
    #[serde(default = "default_speed_concurrency")]
    pub speed_test_concurrency: u32,
    /// Per-node latency probe timeout in milliseconds (1000..=30000).
    #[serde(default = "default_speed_timeout_ms")]
    pub speed_test_timeout_ms: u32,
    /// HTTP(S) URL probed for latency tests.
    #[serde(default = "default_speed_test_url")]
    pub speed_test_url: String,
    /// mihomo log level (`error` | `warning` | `info` | `debug`).
    #[serde(default = "default_log_level")]
    pub log_level: String,
}

impl Default for StoredPrefs {
    fn default() -> Self {
        Self {
            dark: false,
            reduce_motion: false,
            launch_at_login: false,
            start_minimized: true,
            update_mode: default_update_mode(),
            update_track: default_update_track(),
            autostart_mode: default_autostart_mode(),
            update_channel: default_update_channel(),
            update_channel_explicit: false,
            agent_control: AgentControl::ReadOnly,
            show_dev_bug_button: true,
            onboarding_skipped: false,
            speed_test_concurrency: default_speed_concurrency(),
            speed_test_timeout_ms: default_speed_timeout_ms(),
            speed_test_url: default_speed_test_url(),
            log_level: default_log_level(),
        }
    }
}

fn prefs_path() -> PathBuf {
    runtime_home().join("settings.json")
}

impl StoredPrefs {
    pub fn load() -> Self {
        Self::load_diag().0
    }

    /// Returns the parsed preferences plus a gentle warning when the file
    /// exists but cannot be parsed. A broken hand-edited file is preserved
    /// before any later save replaces it.
    pub fn load_diag() -> (Self, Option<String>) {
        Self::load_diag_from(&prefs_path())
    }

    fn load_diag_from(path: &Path) -> (Self, Option<String>) {
        match std::fs::read(path) {
            Ok(bytes) => match Self::from_json_bytes(&bytes) {
                Some(prefs) => (prefs, None),
                None => (
                    Self::default(),
                    Some(
                        weir_contract::weir_text!(
                            "runtime\\settings.json 无法解析，当前显示默认值；保存前会保留损坏副本，修正后重启 Weir 即可生效",
                            "runtime\\settings.json could not be parsed; defaults are shown and a corrupt copy is kept before saving; fix it and restart Weir"
                        )
                        .to_string(),
                    ),
                ),
            },
            Err(_) => (Self::default(), None),
        }
    }

    /// Parses `settings.json` bytes, migrating v0.2.0 configs that lack the
    /// `autostart_mode` / `update_channel` keys and normalizing legacy mirrors.
    pub fn from_json_bytes(bytes: &[u8]) -> Option<Self> {
        Self::from_json_bytes_with_build(bytes, weir_contract::build_info::BUILD_CHANNEL)
    }

    pub(crate) fn from_json_bytes_with_build(bytes: &[u8], build_channel: &str) -> Option<Self> {
        let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
        if !value.is_object() {
            return None;
        }
        let mut prefs: StoredPrefs = serde_json::from_value(value.clone()).ok()?;
        if value
            .get("autostart_mode")
            .and_then(|v| v.as_str())
            .is_none()
        {
            prefs.autostart_mode = if prefs.launch_at_login {
                "user".to_string()
            } else {
                default_autostart_mode()
            };
        }
        let raw_channel = value.get("update_channel").and_then(|v| v.as_str());
        let explicit = value
            .get("update_channel_explicit")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        prefs.update_channel_explicit = explicit;
        let default_channel = default_update_channel_for(build_channel);
        let legacy_preview = matches!(
            prefs.update_track.trim().to_ascii_lowercase().as_str(),
            "nightly" | "preview"
        );
        prefs.update_channel = match raw_channel.map(str::trim).filter(|value| !value.is_empty()) {
            Some(raw) if explicit => UpdateChannel::parse(raw).as_str().to_string(),
            Some(raw) => match UpdateChannel::parse(raw) {
                UpdateChannel::Preview => "preview".to_string(),
                UpdateChannel::Stable => default_channel.to_string(),
            },
            None if explicit => default_channel.to_string(),
            None if legacy_preview => "preview".to_string(),
            None => default_channel.to_string(),
        };
        prefs.normalize();
        Some(prefs)
    }

    pub fn effective_autostart_mode(&self) -> AutostartMode {
        AutostartMode::parse(&self.autostart_mode)
    }

    pub fn effective_update_channel(&self) -> UpdateChannel {
        UpdateChannel::parse(&self.update_channel)
    }

    /// Writes canonical enum strings and keeps the legacy v0.2.0 mirror fields
    /// (`launch_at_login`, `update_track`) in sync.
    pub fn normalize(&mut self) {
        self.autostart_mode = self.effective_autostart_mode().as_str().to_string();
        self.update_channel = self.effective_update_channel().as_str().to_string();
        self.launch_at_login = self.effective_autostart_mode() != AutostartMode::Off;
        self.update_track = match self.effective_update_channel() {
            UpdateChannel::Stable => "stable".to_string(),
            UpdateChannel::Preview => "nightly".to_string(),
        };
        self.speed_test_concurrency = self.speed_test_concurrency.clamp(
            config_schema::SPEED_TEST_CONCURRENCY_MIN,
            config_schema::SPEED_TEST_CONCURRENCY_MAX,
        );
        self.speed_test_timeout_ms = self.speed_test_timeout_ms.clamp(
            config_schema::SPEED_TEST_TIMEOUT_MS_MIN,
            config_schema::SPEED_TEST_TIMEOUT_MS_MAX,
        );
        self.speed_test_url = config_schema::normalize_value(
            config_schema::setting_spec("speed_test_url").expect("speed_test_url spec"),
            &serde_json::Value::String(self.speed_test_url.clone()),
        )
        .ok()
        .and_then(|value| value.as_str().map(str::to_string))
        .unwrap_or_else(default_speed_test_url);
        self.log_level =
            config_schema::normalize_enum(&self.log_level, config_schema::LOG_LEVEL_VALUES)
                .unwrap_or_else(default_log_level);
    }

    pub fn save(&self) {
        self.save_to(&prefs_path());
    }

    /// Atomic save that merges known keys into the existing JSON object so
    /// unknown or future keys written by other builds are preserved. A corrupt
    /// existing file is copied aside before the new settings are staged.
    pub fn save_to(&self, path: &Path) {
        let mut snapshot = self.clone();
        snapshot.normalize();
        let existing = std::fs::read(path).ok();
        let mut map = match existing.as_deref() {
            Some(bytes) => match serde_json::from_slice::<serde_json::Value>(bytes) {
                Ok(serde_json::Value::Object(map)) => map,
                _ => {
                    let _ = weir_contract::backup_corrupt_bytes(path, bytes);
                    serde_json::Map::new()
                }
            },
            None => serde_json::Map::new(),
        };
        if let Ok(serde_json::Value::Object(fields)) = serde_json::to_value(&snapshot) {
            for (key, value) in fields {
                map.insert(key, value);
            }
        }
        let Ok(bytes) = serde_json::to_vec_pretty(&serde_json::Value::Object(map)) else {
            return;
        };
        if let Err(err) = weir_contract::write_bytes_atomic(path, &bytes) {
            tracing::warn!(target: "weir::prefs", error = %err, "failed to save settings.json");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{StoredPrefs, UpdateChannel};
    use weir_contract::autostart::AutostartMode;
    use weir_contract::config_schema;
    use weir_updater::UpdateTrack;

    #[test]
    fn onboarding_skip_round_trips_and_legacy_settings_default_to_false() {
        let legacy = br#"{"dark":false,"launch_at_login":false}"#;
        let prefs = StoredPrefs::from_json_bytes(legacy).expect("legacy prefs");
        assert!(!prefs.onboarding_skipped);
        let skipped = StoredPrefs {
            onboarding_skipped: true,
            ..StoredPrefs::default()
        };
        let bytes = serde_json::to_vec(&skipped).expect("serialize skipped");
        let restored = StoredPrefs::from_json_bytes(&bytes).expect("reload skipped");
        assert!(restored.onboarding_skipped);
    }

    #[test]
    fn stored_prefs_round_trips_theme_choice() {
        let prefs = StoredPrefs {
            dark: true,
            ..StoredPrefs::default()
        };
        let bytes = serde_json::to_vec(&prefs).expect("serialize prefs");
        let restored: StoredPrefs = serde_json::from_slice(&bytes).expect("deserialize prefs");
        assert!(restored.dark);
    }

    #[test]
    fn legacy_settings_without_theme_default_to_paper() {
        let legacy = br#"{"reduce_motion":true,"launch_at_login":false,"start_minimized":true,"update_mode":"auto","update_track":"stable"}"#;
        let prefs = StoredPrefs::from_json_bytes(legacy).expect("deserialize legacy prefs");
        assert!(!prefs.dark);
        assert!(prefs.reduce_motion);
        assert_eq!(prefs.effective_autostart_mode(), AutostartMode::Off);
        assert_eq!(prefs.effective_update_channel(), UpdateChannel::Stable);
        assert_eq!(
            prefs.speed_test_concurrency,
            config_schema::SPEED_TEST_CONCURRENCY_DEFAULT
        );
        assert_eq!(
            prefs.speed_test_timeout_ms,
            config_schema::SPEED_TEST_TIMEOUT_MS_DEFAULT
        );
        assert_eq!(prefs.speed_test_url, config_schema::SPEED_TEST_URL_DEFAULT);
        assert_eq!(prefs.log_level, config_schema::LOG_LEVEL_DEFAULT);
    }

    #[test]
    fn legacy_launch_at_login_migrates_to_standard_autostart() {
        let legacy = br#"{"launch_at_login":true}"#;
        let prefs = StoredPrefs::from_json_bytes(legacy).expect("migrate");
        assert_eq!(prefs.effective_autostart_mode(), AutostartMode::User);
        assert!(prefs.launch_at_login);
    }

    #[test]
    fn legacy_nightly_track_migrates_to_preview_channel() {
        let legacy = br#"{"update_track":"nightly"}"#;
        let prefs = StoredPrefs::from_json_bytes(legacy).expect("migrate");
        assert_eq!(prefs.effective_update_channel(), UpdateChannel::Preview);
        assert_eq!(prefs.update_track, "nightly");
    }

    #[test]
    fn preview_build_defaults_to_preview_but_keeps_explicit_channel() {
        assert_eq!(super::default_update_channel_for("preview"), "preview");
        assert_eq!(super::default_update_channel_for("stable"), "stable");
        assert_eq!(super::default_update_channel_for("dev"), "stable");

        let fresh = StoredPrefs::from_json_bytes_with_build(br#"{}"#, "preview")
            .expect("preview fresh settings");
        assert_eq!(fresh.effective_update_channel(), UpdateChannel::Preview);
        assert_eq!(fresh.update_track, "nightly");
        assert!(!fresh.update_channel_explicit);

        let legacy_default =
            StoredPrefs::from_json_bytes_with_build(br#"{"update_track":"stable"}"#, "preview")
                .expect("legacy settings on preview build");
        assert_eq!(
            legacy_default.effective_update_channel(),
            UpdateChannel::Preview,
            "missing update_channel on a preview build follows the preview default"
        );
        assert!(!legacy_default.update_channel_explicit);

        let explicit_stable = StoredPrefs::from_json_bytes_with_build(
            br#"{"update_channel":"stable","update_track":"stable","update_channel_explicit":true}"#,
            "preview",
        )
        .expect("explicit stable settings");
        assert_eq!(
            explicit_stable.effective_update_channel(),
            UpdateChannel::Stable
        );
        assert_eq!(explicit_stable.update_track, "stable");
        assert!(explicit_stable.update_channel_explicit);

        let explicit_preview =
            StoredPrefs::from_json_bytes_with_build(br#"{"update_channel":"preview"}"#, "stable")
                .expect("explicit preview settings");
        assert_eq!(
            explicit_preview.effective_update_channel(),
            UpdateChannel::Preview
        );
        assert_eq!(explicit_preview.update_track, "nightly");
    }

    #[test]
    fn preview_build_migrates_legacy_auto_written_stable_without_marker() {
        let legacy_cases: [&[u8]; 4] = [
            br#"{"update_channel":"stable"}"#,
            br#"{"update_channel":"stable","update_track":"stable"}"#,
            br#"{"update_channel":"stable","update_channel_explicit":false}"#,
            br#"{"update_track":"stable"}"#,
        ];
        for legacy in legacy_cases {
            let prefs = StoredPrefs::from_json_bytes_with_build(legacy, "preview")
                .expect("legacy preview settings");
            assert_eq!(
                prefs.effective_update_channel(),
                UpdateChannel::Preview,
                "legacy auto default without marker must migrate on preview builds: {}",
                String::from_utf8_lossy(legacy)
            );
            assert_eq!(prefs.update_track, "nightly");
            assert!(!prefs.update_channel_explicit);
        }
    }

    #[test]
    fn stable_build_default_and_explicit_channels_resolve_as_expected() {
        let default_stable =
            StoredPrefs::from_json_bytes_with_build(br#"{}"#, "stable").expect("stable fresh");
        assert_eq!(
            default_stable.effective_update_channel(),
            UpdateChannel::Stable
        );
        assert!(!default_stable.update_channel_explicit);

        let legacy_stable = StoredPrefs::from_json_bytes_with_build(
            br#"{"update_channel":"stable","update_track":"stable"}"#,
            "stable",
        )
        .expect("stable legacy");
        assert_eq!(
            legacy_stable.effective_update_channel(),
            UpdateChannel::Stable
        );

        let explicit_preview = StoredPrefs::from_json_bytes_with_build(
            br#"{"update_channel":"preview","update_channel_explicit":true}"#,
            "stable",
        )
        .expect("explicit preview on stable build");
        assert_eq!(
            explicit_preview.effective_update_channel(),
            UpdateChannel::Preview
        );
        assert!(explicit_preview.update_channel_explicit);
    }

    #[test]
    fn explicit_update_channel_marker_survives_save_and_reload() {
        let mut prefs = StoredPrefs {
            update_channel: "stable".into(),
            update_channel_explicit: true,
            ..StoredPrefs::default()
        };
        prefs.normalize();
        let bytes = serde_json::to_vec(&prefs).expect("serialize explicit stable");
        let restored = StoredPrefs::from_json_bytes_with_build(&bytes, "preview")
            .expect("reload explicit stable on preview build");
        assert!(restored.update_channel_explicit);
        assert_eq!(restored.effective_update_channel(), UpdateChannel::Stable);
        assert_eq!(restored.update_track, "stable");

        let dir = std::env::temp_dir().join(format!(
            "weir-prefs-marker-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("settings.json");
        prefs.save_to(&path);
        let saved: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(saved["update_channel"], "stable");
        assert_eq!(saved["update_channel_explicit"], true);
        let reloaded =
            StoredPrefs::from_json_bytes_with_build(&std::fs::read(&path).unwrap(), "preview")
                .expect("reload saved marker");
        assert!(reloaded.update_channel_explicit);
        assert_eq!(reloaded.effective_update_channel(), UpdateChannel::Stable);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn new_fields_round_trip_and_keep_legacy_mirrors_in_sync() {
        let mut prefs = StoredPrefs {
            autostart_mode: "Elevated".into(),
            update_channel: "preview".into(),
            speed_test_concurrency: 4,
            speed_test_timeout_ms: 2_500,
            speed_test_url: "https://probe.example/204".into(),
            log_level: "INFO".into(),
            ..StoredPrefs::default()
        };
        prefs.normalize();
        assert_eq!(prefs.autostart_mode, "elevated");
        assert_eq!(prefs.update_channel, "preview");
        assert_eq!(prefs.log_level, "info");
        let bytes = serde_json::to_vec(&prefs).expect("serialize");
        let restored = StoredPrefs::from_json_bytes(&bytes).expect("reload");
        assert_eq!(restored.effective_autostart_mode(), AutostartMode::Elevated);
        assert_eq!(restored.effective_update_channel(), UpdateChannel::Preview);
        assert!(restored.launch_at_login);
        assert_eq!(restored.update_track, "nightly");
        assert_eq!(restored.speed_test_concurrency, 4);
        assert_eq!(restored.speed_test_timeout_ms, 2_500);
        assert_eq!(restored.speed_test_url, "https://probe.example/204");
        assert_eq!(restored.log_level, "info");
    }

    #[test]
    fn out_of_range_advanced_prefs_are_clamped_or_reset() {
        let raw = br#"{"speed_test_concurrency":999,"speed_test_timeout_ms":5,"speed_test_url":"ftp://bad","log_level":"trace"}"#;
        let prefs = StoredPrefs::from_json_bytes(raw).expect("parse noisy prefs");
        assert_eq!(
            prefs.speed_test_concurrency,
            config_schema::SPEED_TEST_CONCURRENCY_MAX
        );
        assert_eq!(
            prefs.speed_test_timeout_ms,
            config_schema::SPEED_TEST_TIMEOUT_MS_MIN
        );
        assert_eq!(prefs.speed_test_url, config_schema::SPEED_TEST_URL_DEFAULT);
        assert_eq!(prefs.log_level, config_schema::LOG_LEVEL_DEFAULT);
    }

    #[test]
    fn save_preserves_unknown_keys_and_invalid_file_reports_warning() {
        let dir = std::env::temp_dir().join(format!(
            "weir-prefs-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("settings.json");
        std::fs::write(&path, br#"{"future_key":{"keep":1},"dark":true}"#).unwrap();
        let mut prefs = StoredPrefs {
            dark: false,
            ..StoredPrefs::default()
        };
        prefs.speed_test_concurrency = 16;
        prefs.save_to(&path);
        let saved: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(saved["future_key"], serde_json::json!({"keep": 1}));
        assert_eq!(saved["dark"], false);
        assert_eq!(saved["speed_test_concurrency"], 16);
        assert!(StoredPrefs::from_json_bytes(b"{not json").is_none());
        assert!(StoredPrefs::from_json_bytes(b"[1,2,3]").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_settings_is_reported_preserved_and_backed_up_before_save() {
        let dir = std::env::temp_dir().join(format!(
            "weir-prefs-corrupt-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("settings.json");
        std::fs::write(&path, b"{truncated").unwrap();
        let (fallback, warning) = super::StoredPrefs::load_diag_from(&path);
        assert!(warning.is_some(), "corrupt settings must surface a warning");
        assert!(!fallback.onboarding_skipped);
        assert_eq!(
            std::fs::read(&path).unwrap(),
            b"{truncated",
            "loading must not rewrite the corrupt file"
        );
        let prefs = StoredPrefs {
            dark: true,
            onboarding_skipped: true,
            ..StoredPrefs::default()
        };
        prefs.save_to(&path);
        assert_eq!(
            std::fs::read(dir.join("settings.json.corrupt")).unwrap(),
            b"{truncated"
        );
        let saved = StoredPrefs::from_json_bytes(&std::fs::read(&path).unwrap())
            .expect("settings are valid after save");
        assert!(saved.dark && saved.onboarding_skipped);
        let (_, warning) = super::StoredPrefs::load_diag_from(&path);
        assert!(warning.is_none());
        assert!(
            !std::fs::read_dir(&dir)
                .unwrap()
                .flatten()
                .any(|entry| { entry.file_name().to_string_lossy().contains(".tmp-") })
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn update_channel_maps_to_isolated_updater_tracks() {
        assert_eq!(UpdateChannel::Stable.as_track(), UpdateTrack::Stable);
        assert_eq!(UpdateChannel::Preview.as_track(), UpdateTrack::Nightly);
        assert_eq!(UpdateChannel::parse("nightly"), UpdateChannel::Preview);
        assert_eq!(UpdateChannel::parse("preview"), UpdateChannel::Preview);
        assert_eq!(UpdateChannel::parse("stable"), UpdateChannel::Stable);
        assert_eq!(UpdateChannel::parse(""), UpdateChannel::Stable);
    }
}
