use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use weir_contract::AgentControl;

use crate::config::runtime_home;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredPrefs {
    #[serde(default)]
    pub reduce_motion: bool,
    #[serde(default)]
    pub launch_at_login: bool,
    #[serde(default = "default_true")]
    pub start_minimized: bool,
    #[serde(default = "default_update_mode")]
    pub update_mode: String,
    #[serde(default = "default_update_track")]
    pub update_track: String,
    #[serde(default)]
    pub agent_control: AgentControl,
    /// Dev builds only: controls the bottom-right `!` feedback entry. Stable
    /// builds always hide the entry regardless of this persisted value.
    #[serde(default = "default_true")]
    pub show_dev_bug_button: bool,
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

impl Default for StoredPrefs {
    fn default() -> Self {
        Self {
            reduce_motion: false,
            launch_at_login: false,
            start_minimized: true,
            update_mode: default_update_mode(),
            update_track: default_update_track(),
            agent_control: AgentControl::ReadOnly,
            show_dev_bug_button: true,
        }
    }
}

fn prefs_path() -> PathBuf {
    runtime_home().join("settings.json")
}

impl StoredPrefs {
    pub fn load() -> Self {
        let path = prefs_path();
        if let Ok(bytes) = std::fs::read(&path)
            && let Ok(mut prefs) = serde_json::from_slice::<StoredPrefs>(&bytes)
        {
            if let Some(actual) = auto_launch_state() {
                prefs.launch_at_login = actual;
            }
            return prefs;
        }
        let mut prefs = Self::default();
        if let Some(actual) = auto_launch_state() {
            prefs.launch_at_login = actual;
        }
        prefs
    }

    pub fn save(&self) {
        let path = prefs_path();
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let tmp = path.with_extension("json.tmp");
        if let Ok(bytes) = serde_json::to_vec_pretty(self)
            && std::fs::write(&tmp, bytes).is_ok()
        {
            let _ = std::fs::rename(&tmp, &path);
        }
    }
}

fn launch_manager() -> Result<auto_launch::AutoLaunch, String> {
    use auto_launch::{AutoLaunchBuilder, WindowsEnableMode};
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut builder = AutoLaunchBuilder::new();
    builder
        .set_app_name("Weir")
        .set_app_path(&exe.display().to_string())
        .set_args(&["--minimized"]);
    #[cfg(target_os = "windows")]
    builder.set_windows_enable_mode(WindowsEnableMode::CurrentUser);
    builder.build().map_err(|e| e.to_string())
}

pub fn auto_launch_state() -> Option<bool> {
    launch_manager().ok()?.is_enabled().ok()
}

pub fn apply_auto_launch(enabled: bool) -> Result<(), String> {
    let launch = launch_manager()?;
    if enabled {
        launch.enable().map_err(|e| e.to_string())
    } else {
        launch.disable().map_err(|e| e.to_string())
    }
}
