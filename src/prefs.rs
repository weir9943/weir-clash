use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use weir_contract::AgentControl;
use weir_contract::autostart::AutostartMode;
use weir_updater::UpdateTrack;

use crate::config::runtime_home;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateChannel {
    Stable,
    Dev,
}

impl UpdateChannel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Dev => "dev",
        }
    }

    pub fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "stable" => Self::Stable,
            _ => Self::Dev,
        }
    }

    pub fn as_track(self) -> UpdateTrack {
        match self {
            Self::Stable => UpdateTrack::Stable,
            Self::Dev => UpdateTrack::Dev,
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_update_mode() -> String {
    "notify".to_string()
}

fn default_update_track() -> String {
    default_update_channel()
}

fn default_autostart_mode() -> String {
    "off".to_string()
}

pub(crate) fn default_update_channel_for(build_channel: &str) -> &'static str {
    if build_channel.trim().eq_ignore_ascii_case("stable") {
        "stable"
    } else {
        "dev"
    }
}

fn default_update_channel() -> String {
    default_update_channel_for(weir_contract::build_info::BUILD_CHANNEL).to_string()
}

/// Every field is optional (`#[serde(default)]`) and unknown keys are kept on
/// disk, so older builds can move back and forth without losing configuration.
/// UI-owned fields only: advanced keys written by CLI/console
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
    /// Legacy mirror of `update_channel` kept for v0.2.0 readers.
    #[serde(default = "default_update_track")]
    pub update_track: String,
    /// `off` | `user` (no-UAC Run key) | `elevated` (UAC-registered fast task).
    #[serde(default = "default_autostart_mode")]
    pub autostart_mode: String,
    /// `stable` | `dev`; retired `preview`/`nightly` values migrate to `dev`.
    #[serde(default = "default_update_channel")]
    pub update_channel: String,
    /// True only when the user explicitly selected an update channel. Legacy
    /// or auto-written defaults leave it false so builds follow their compiled
    /// channel default until the user makes an explicit choice.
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
    /// Skips external virtual adapter conflict blocking and UI notices so the
    /// user can manage route tables across coexisting TUN adapters manually.
    #[serde(default)]
    pub ignore_external_tun_conflict: bool,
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
            ignore_external_tun_conflict: false,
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
        let explicit = value
            .get("update_channel_explicit")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let raw_channel = value
            .get("update_channel")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|raw| !raw.is_empty())
            .map(str::to_ascii_lowercase);
        let raw_track = value
            .get("update_track")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|raw| !raw.is_empty())
            .map(str::to_ascii_lowercase);
        let build_default = UpdateChannel::parse(default_update_channel_for(build_channel));
        let channel = if let Some(raw) = raw_channel.as_deref() {
            if matches!(raw, "preview" | "nightly") {
                UpdateChannel::Dev
            } else if explicit {
                UpdateChannel::parse(raw)
            } else {
                build_default
            }
        } else if let Some(track) = raw_track.as_deref() {
            if matches!(track, "preview" | "nightly") {
                UpdateChannel::Dev
            } else if explicit {
                UpdateChannel::parse(track)
            } else {
                build_default
            }
        } else {
            build_default
        };
        prefs.update_channel = channel.as_str().to_string();
        prefs.update_track = channel.as_str().to_string();
        prefs.update_channel_explicit = explicit;
        prefs.normalize();
        Some(prefs)
    }

    pub fn effective_autostart_mode(&self) -> AutostartMode {
        AutostartMode::parse(&self.autostart_mode)
    }

    pub fn effective_update_channel(&self) -> UpdateChannel {
        UpdateChannel::parse(&self.update_channel)
    }

    /// Writes canonical enum strings and keeps the channel and legacy mirror
    /// fields in sync while preserving the explicit-selection marker.
    pub fn normalize(&mut self) {
        self.autostart_mode = self.effective_autostart_mode().as_str().to_string();
        let channel = UpdateChannel::parse(&self.update_channel);
        self.update_channel = channel.as_str().to_string();
        self.launch_at_login = self.effective_autostart_mode() != AutostartMode::Off;
        self.update_track = channel.as_str().to_string();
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
    fn ignore_external_tun_conflict_defaults_false_and_roundtrips() {
        let default_prefs = StoredPrefs::from_json_bytes(br#"{}"#).expect("default prefs");
        assert!(!default_prefs.ignore_external_tun_conflict);
        let opted = StoredPrefs {
            ignore_external_tun_conflict: true,
            ..StoredPrefs::default()
        };
        let bytes = serde_json::to_vec(&opted).expect("serialize prefs");
        let restored = StoredPrefs::from_json_bytes(&bytes).expect("reload prefs");
        assert!(restored.ignore_external_tun_conflict);
    }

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
    fn legacy_settings_without_theme_default_to_paper_and_migrate_preview_to_dev() {
        let legacy = br#"{"reduce_motion":true,"launch_at_login":false,"start_minimized":true,"update_mode":"auto","update_track":"stable","update_channel":"preview","update_channel_explicit":true}"#;
        let prefs = StoredPrefs::from_json_bytes(legacy).expect("deserialize legacy prefs");
        assert!(!prefs.dark);
        assert!(prefs.reduce_motion);
        assert_eq!(prefs.effective_autostart_mode(), AutostartMode::Off);
        assert_eq!(prefs.effective_update_channel(), UpdateChannel::Dev);
        assert_eq!(prefs.update_channel, "dev");
        assert_eq!(prefs.update_track, "dev");
        assert!(prefs.update_channel_explicit);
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
    fn fresh_prefs_follow_the_build_channel_default() {
        assert_eq!(super::default_update_mode(), "notify");
        assert_eq!(super::default_update_channel_for("stable"), "stable");
        assert_eq!(super::default_update_channel_for(" STABLE "), "stable");
        assert_eq!(super::default_update_channel_for("dev"), "dev");
        assert_eq!(super::default_update_channel_for("preview"), "dev");
        let stable =
            StoredPrefs::from_json_bytes_with_build(br#"{}"#, "stable").expect("fresh stable");
        assert_eq!(stable.update_mode, "notify");
        assert_eq!(stable.effective_update_channel(), UpdateChannel::Stable);
        assert_eq!(stable.update_channel, "stable");
        assert_eq!(stable.update_track, "stable");
        assert!(!stable.update_channel_explicit);
        let dev = StoredPrefs::from_json_bytes_with_build(br#"{}"#, "dev").expect("fresh dev");
        assert_eq!(dev.update_mode, "notify");
        assert_eq!(dev.effective_update_channel(), UpdateChannel::Dev);
        assert_eq!(dev.update_channel, "dev");
        assert_eq!(dev.update_track, "dev");
        assert!(!dev.update_channel_explicit);
        let default_prefs = StoredPrefs::default();
        assert_eq!(default_prefs.update_mode, "notify");
        assert_eq!(
            default_prefs.effective_update_channel(),
            UpdateChannel::parse(super::default_update_channel_for(
                weir_contract::build_info::BUILD_CHANNEL
            ))
        );
    }

    #[test]
    fn retired_channel_values_migrate_to_dev_and_keep_explicit_marker() {
        let explicit_preview = StoredPrefs::from_json_bytes_with_build(
            br#"{"update_channel":"preview","update_channel_explicit":true}"#,
            "stable",
        )
        .expect("load legacy preview channel");
        assert_eq!(
            explicit_preview.effective_update_channel(),
            UpdateChannel::Dev
        );
        assert_eq!(explicit_preview.update_channel, "dev");
        assert_eq!(explicit_preview.update_track, "dev");
        assert!(explicit_preview.update_channel_explicit);
        for legacy in [
            br#"{"update_channel":"nightly"}"#.as_slice(),
            br#"{"update_track":"nightly"}"#.as_slice(),
            br#"{"update_track":"preview"}"#.as_slice(),
        ] {
            let prefs = StoredPrefs::from_json_bytes_with_build(legacy, "stable")
                .expect("load retired channel");
            assert_eq!(prefs.effective_update_channel(), UpdateChannel::Dev);
            assert_eq!(prefs.update_channel, "dev");
            assert_eq!(prefs.update_track, "dev");
            assert!(!prefs.update_channel_explicit);
        }
        let implicit_stable =
            StoredPrefs::from_json_bytes_with_build(br#"{"update_channel":"stable"}"#, "dev")
                .expect("load implicit stable default");
        assert_eq!(
            implicit_stable.effective_update_channel(),
            UpdateChannel::Dev
        );
        assert_eq!(implicit_stable.update_channel, "dev");
        assert!(!implicit_stable.update_channel_explicit);
    }

    #[test]
    fn explicit_channel_survives_save_and_reload_on_the_other_build_channel() {
        let mut prefs = StoredPrefs {
            update_channel: "stable".into(),
            update_channel_explicit: true,
            ..StoredPrefs::default()
        };
        prefs.normalize();
        assert!(prefs.update_channel_explicit);
        assert_eq!(prefs.update_channel, "stable");
        assert_eq!(prefs.update_track, "stable");
        let bytes = serde_json::to_vec(&prefs).expect("serialize stable prefs");
        let restored =
            StoredPrefs::from_json_bytes_with_build(&bytes, "dev").expect("reload stable prefs");
        assert_eq!(restored.effective_update_channel(), UpdateChannel::Stable);
        assert_eq!(restored.update_channel, "stable");
        assert_eq!(restored.update_track, "stable");
        assert!(restored.update_channel_explicit);

        let mut dev_prefs = StoredPrefs {
            update_channel: "dev".into(),
            update_channel_explicit: true,
            ..StoredPrefs::default()
        };
        dev_prefs.normalize();
        let bytes = serde_json::to_vec(&dev_prefs).expect("serialize dev prefs");
        let restored =
            StoredPrefs::from_json_bytes_with_build(&bytes, "stable").expect("reload dev prefs");
        assert_eq!(restored.effective_update_channel(), UpdateChannel::Dev);
        assert_eq!(restored.update_channel, "dev");
        assert_eq!(restored.update_track, "dev");
        assert!(restored.update_channel_explicit);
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
        let expected_channel =
            super::default_update_channel_for(weir_contract::build_info::BUILD_CHANNEL);
        assert_eq!(prefs.update_channel, expected_channel);
        assert_eq!(prefs.update_track, expected_channel);
        let bytes = serde_json::to_vec(&prefs).expect("serialize");
        let restored = StoredPrefs::from_json_bytes(&bytes).expect("reload");
        assert_eq!(restored.effective_autostart_mode(), AutostartMode::Elevated);
        assert_eq!(
            restored.effective_update_channel(),
            UpdateChannel::parse(expected_channel)
        );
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
    fn update_channel_maps_to_the_matching_updater_track() {
        assert_eq!(UpdateChannel::Stable.as_track(), UpdateTrack::Stable);
        assert_eq!(UpdateChannel::Dev.as_track(), UpdateTrack::Dev);
        assert_eq!(UpdateChannel::parse("stable"), UpdateChannel::Stable);
        assert_eq!(UpdateChannel::parse("dev"), UpdateChannel::Dev);
        assert_eq!(UpdateChannel::parse("nightly"), UpdateChannel::Dev);
        assert_eq!(UpdateChannel::parse("preview"), UpdateChannel::Dev);
        assert_eq!(UpdateChannel::parse(""), UpdateChannel::Dev);
        assert_eq!(UpdateChannel::Stable.as_str(), "stable");
        assert_eq!(UpdateChannel::Dev.as_str(), "dev");
    }
}
