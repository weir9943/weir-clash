use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use weir_contract::AgentControl;
use weir_contract::autostart::AutostartMode;
use weir_updater::UpdateTrack;

use crate::config::runtime_home;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateChannel {
    Dev,
}

impl UpdateChannel {
    pub fn as_str(self) -> &'static str {
        "dev"
    }

    #[cfg(test)]
    pub fn parse(_value: &str) -> Self {
        Self::Dev
    }

    /// The product ships one rolling Dev track backed by the updater's Dev feed.
    #[cfg(test)]
    pub fn as_track(self) -> UpdateTrack {
        UpdateTrack::Dev
    }
}

fn default_true() -> bool {
    true
}

fn default_update_mode() -> String {
    "notify".to_string()
}

fn default_update_track() -> String {
    "dev".to_string()
}

fn default_autostart_mode() -> String {
    "off".to_string()
}

pub(crate) fn default_update_channel_for(_build_channel: &str) -> &'static str {
    "dev"
}

fn default_update_channel() -> String {
    default_update_channel_for(weir_contract::build_info::BUILD_CHANNEL).to_string()
}

/// Every field is optional (`#[serde(default)]`) and unknown keys are kept on
/// disk, so v0.2.0 and preview builds can move back and forth without losing
/// configuration. UI-owned fields only: advanced keys written by CLI/console
/// (`preferred_mixed_port`, `speed_test_*`, `log_level`, ...) are intentionally
/// not mirrored here so an unrelated UI save never overwrites them.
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
        let _ = build_channel;
        prefs.update_channel_explicit = false;
        prefs.normalize();
        Some(prefs)
    }

    pub fn effective_autostart_mode(&self) -> AutostartMode {
        AutostartMode::parse(&self.autostart_mode)
    }

    #[cfg(test)]
    pub fn effective_update_channel(&self) -> UpdateChannel {
        UpdateChannel::parse(&self.update_channel)
    }

    /// Writes canonical enum strings and keeps the single rolling Dev track and
    /// legacy mirror fields in sync.
    pub fn normalize(&mut self) {
        self.autostart_mode = self.effective_autostart_mode().as_str().to_string();
        self.update_channel = UpdateChannel::Dev.as_str().to_string();
        self.update_channel_explicit = false;
        self.launch_at_login = self.effective_autostart_mode() != AutostartMode::Off;
        self.update_track = UpdateTrack::Dev.as_str().to_string();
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
    fn legacy_settings_without_theme_default_to_paper_and_single_dev_track() {
        let legacy = br#"{"reduce_motion":true,"launch_at_login":false,"start_minimized":true,"update_mode":"auto","update_track":"stable","update_channel":"preview","update_channel_explicit":true}"#;
        let prefs = StoredPrefs::from_json_bytes(legacy).expect("deserialize legacy prefs");
        assert!(!prefs.dark);
        assert!(prefs.reduce_motion);
        assert_eq!(prefs.effective_autostart_mode(), AutostartMode::Off);
        assert_eq!(prefs.effective_update_channel(), UpdateChannel::Dev);
        assert_eq!(prefs.update_channel, "dev");
        assert_eq!(prefs.update_track, "dev");
        assert!(!prefs.update_channel_explicit);
        assert_eq!(prefs.update_mode, "auto");
    }

    #[test]
    fn legacy_launch_at_login_migrates_to_standard_autostart() {
        let legacy = br#"{"launch_at_login":true}"#;
        let prefs = StoredPrefs::from_json_bytes(legacy).expect("migrate");
        assert_eq!(prefs.effective_autostart_mode(), AutostartMode::User);
        assert!(prefs.launch_at_login);
    }

    #[test]
    fn fresh_prefs_default_to_notify_mode_and_dev_channel() {
        assert_eq!(super::default_update_mode(), "notify");
        assert_eq!(super::default_update_channel_for("preview"), "dev");
        assert_eq!(super::default_update_channel_for("stable"), "dev");
        assert_eq!(super::default_update_channel_for("dev"), "dev");
        let fresh =
            StoredPrefs::from_json_bytes_with_build(br#"{}"#, "preview").expect("fresh settings");
        assert_eq!(fresh.update_mode, "notify");
        assert_eq!(fresh.effective_update_channel(), UpdateChannel::Dev);
        assert_eq!(fresh.update_channel, "dev");
        assert_eq!(fresh.update_track, "dev");
        assert!(!fresh.update_channel_explicit);
        let default_prefs = StoredPrefs::default();
        assert_eq!(default_prefs.update_mode, "notify");
        assert_eq!(default_prefs.effective_update_channel(), UpdateChannel::Dev);
    }

    #[test]
    fn retired_channel_values_normalize_to_the_single_dev_track() {
        for legacy in [
            br#"{"update_channel":"stable"}"#.as_slice(),
            br#"{"update_channel":"preview","update_channel_explicit":true}"#.as_slice(),
            br#"{"update_track":"nightly"}"#.as_slice(),
        ] {
            let prefs =
                StoredPrefs::from_json_bytes(legacy).expect("load retired channel settings");
            assert_eq!(prefs.effective_update_channel(), UpdateChannel::Dev);
            assert_eq!(prefs.update_channel, "dev");
            assert_eq!(prefs.update_track, "dev");
            assert!(!prefs.update_channel_explicit);
        }
    }

    #[test]
    fn dev_channel_survives_save_and_reload() {
        let mut prefs = StoredPrefs {
            update_channel: "dev".into(),
            update_channel_explicit: true,
            ..StoredPrefs::default()
        };
        prefs.normalize();
        assert!(!prefs.update_channel_explicit);
        let bytes = serde_json::to_vec(&prefs).expect("serialize dev prefs");
        let restored =
            StoredPrefs::from_json_bytes_with_build(&bytes, "preview").expect("reload dev prefs");
        assert_eq!(restored.effective_update_channel(), UpdateChannel::Dev);
        assert_eq!(restored.update_channel, "dev");
        assert_eq!(restored.update_track, "dev");
        assert!(!restored.update_channel_explicit);
    }

    #[test]
    fn new_fields_round_trip_and_keep_legacy_mirrors_in_sync() {
        let mut prefs = StoredPrefs {
            autostart_mode: "Elevated".into(),
            update_mode: "notify".into(),
            ..StoredPrefs::default()
        };
        prefs.normalize();
        assert_eq!(prefs.autostart_mode, "elevated");
        assert_eq!(prefs.update_mode, "notify");
        assert_eq!(prefs.update_channel, "dev");
        assert_eq!(prefs.update_track, "dev");
        let bytes = serde_json::to_vec(&prefs).expect("serialize");
        let restored = StoredPrefs::from_json_bytes(&bytes).expect("reload");
        assert_eq!(restored.effective_autostart_mode(), AutostartMode::Elevated);
        assert_eq!(restored.effective_update_channel(), UpdateChannel::Dev);
        assert!(restored.launch_at_login);
        assert_eq!(restored.update_mode, "notify");
    }

    #[test]
    fn ui_save_never_overwrites_cli_owned_advanced_settings() {
        let dir = std::env::temp_dir().join(format!(
            "weir-prefs-advanced-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("settings.json");
        std::fs::write(
            &path,
            br#"{"speed_test_concurrency":16,"speed_test_timeout_ms":2500,"speed_test_url":"https://probe.example/204","log_level":"info","preferred_mixed_port":54134,"dark":false}"#,
        )
        .unwrap();
        let mut prefs = StoredPrefs::from_json_bytes(&std::fs::read(&path).unwrap())
            .expect("load existing settings");
        prefs.dark = true;
        prefs.reduce_motion = true;
        prefs.save_to(&path);
        let saved: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(saved["dark"], true);
        assert_eq!(saved["reduce_motion"], true);
        assert_eq!(saved["speed_test_concurrency"], 16);
        assert_eq!(saved["speed_test_timeout_ms"], 2500);
        assert_eq!(saved["speed_test_url"], "https://probe.example/204");
        assert_eq!(saved["log_level"], "info");
        assert_eq!(saved["preferred_mixed_port"], 54134);
        let _ = std::fs::remove_dir_all(&dir);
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
        std::fs::write(
            &path,
            br#"{"future_key":{"keep":1},"speed_test_concurrency":16,"dark":true}"#,
        )
        .unwrap();
        let prefs = StoredPrefs {
            dark: false,
            ..StoredPrefs::default()
        };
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
    fn update_channel_maps_only_to_the_dev_updater_track() {
        assert_eq!(UpdateChannel::Dev.as_track(), UpdateTrack::Dev);
        assert_eq!(UpdateChannel::parse("nightly"), UpdateChannel::Dev);
        assert_eq!(UpdateChannel::parse("preview"), UpdateChannel::Dev);
        assert_eq!(UpdateChannel::parse("stable"), UpdateChannel::Dev);
        assert_eq!(UpdateChannel::parse(""), UpdateChannel::Dev);
        assert_eq!(UpdateChannel::Dev.as_str(), "dev");
    }
}
