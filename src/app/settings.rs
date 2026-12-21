//! Settings state, preference persistence, theme helpers and autostart
//! orchestration for the shell.

use gpui_kit::component::{WindowExt as _, notification::Notification};
use gpui_kit::*;
use weir_contract::AgentControl;
use weir_contract::autostart::{self, AutostartMode, SystemBackend};
use weir_contract::weir_text;

use super::{Page, WeirApp};
use crate::prefs::UpdateChannel;
use crate::theme::apply_theme;

#[derive(Clone)]
pub struct LaunchOptions {
    pub page: Page,
    pub dark: bool,
    pub compact: bool,
    pub open_command: bool,
    pub open_sheet: bool,
    pub open_config: bool,
    pub open_advanced: bool,
    pub simulate_config_error: bool,
    pub node_id: Option<usize>,
    pub mock: bool,
    pub minimized: bool,
    /// Silent tray autostart launched by the Run key or the WeirAutoStart task.
    pub autostart: bool,
    pub open_console: bool,
    pub console_sandbox: Option<String>,
    pub open_about: bool,
    pub open_feedback: bool,
    pub open_subscriptions: bool,
    pub open_whitelist: bool,
    pub rollback_notice: Option<String>,
}

impl Default for LaunchOptions {
    fn default() -> Self {
        Self {
            page: Page::Overview,
            dark: false,
            compact: false,
            open_command: false,
            open_sheet: false,
            open_config: false,
            open_advanced: false,
            simulate_config_error: false,
            node_id: None,
            mock: false,
            minimized: false,
            autostart: false,
            open_console: false,
            console_sandbox: None,
            open_about: false,
            open_feedback: false,
            open_subscriptions: false,
            open_whitelist: false,
            rollback_notice: None,
        }
    }
}

#[derive(Clone)]
pub struct SettingsState {
    pub reduce_motion: bool,
    pub start_minimized: bool,
    pub update_mode: String,
    pub autostart_mode: AutostartMode,
    pub update_channel: UpdateChannel,
    pub agent_control: AgentControl,
    pub show_dev_bug_button: bool,
}

impl Default for SettingsState {
    fn default() -> Self {
        Self {
            reduce_motion: false,
            start_minimized: true,
            update_mode: "auto".to_string(),
            autostart_mode: AutostartMode::Off,
            update_channel: UpdateChannel::Stable,
            agent_control: AgentControl::ReadOnly,
            show_dev_bug_button: true,
        }
    }
}

impl WeirApp {
    pub(crate) fn persist_prefs(&mut self) {
        self.prefs.reduce_motion = self.settings.reduce_motion;
        self.prefs.start_minimized = self.settings.start_minimized;
        self.prefs.update_mode = self.settings.update_mode.clone();
        self.prefs.autostart_mode = self.settings.autostart_mode.as_str().to_string();
        self.prefs.update_channel = self.settings.update_channel.as_str().to_string();
        self.prefs.agent_control = self.settings.agent_control;
        self.prefs.show_dev_bug_button = self.settings.show_dev_bug_button;
        self.prefs.normalize();
        self.prefs.save();
    }

    pub(crate) fn set_agent_control(&mut self, control: AgentControl, cx: &mut Context<Self>) {
        if self.settings.agent_control != control {
            self.settings.agent_control = control;
            self.persist_prefs();
            tracing::info!(target: "weir::settings", mode = control.as_str(), "agent control updated");
            cx.notify();
        }
    }

    pub(crate) fn set_update_mode(&mut self, mode: &str, cx: &mut Context<Self>) {
        self.settings.update_mode = mode.to_string();
        self.persist_prefs();
        cx.notify();
    }

    pub(crate) fn set_update_channel(&mut self, channel: UpdateChannel, cx: &mut Context<Self>) {
        if self.settings.update_channel == channel {
            return;
        }
        self.settings.update_channel = channel;
        self.persist_prefs();
        tracing::info!(
            target: "weir::settings",
            channel = channel.as_str(),
            "update channel updated"
        );
        cx.notify();
    }

    pub(crate) fn set_dark(&mut self, dark: bool, _window: &mut Window, cx: &mut Context<Self>) {
        if self.dark == dark {
            return;
        }
        self.dark = dark;
        self.prefs.dark = dark;
        self.prefs.save();
        apply_theme(dark, cx);
        self.radial.update(cx, |_radial, cx| cx.notify());
        cx.notify();
    }

    pub(crate) fn toggle_theme(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.set_dark(!self.dark, window, cx);
    }

    pub(crate) fn toggle_setting(&mut self, key: &str, value: bool, cx: &mut Context<Self>) {
        match key {
            "reduce_motion" => {
                self.settings.reduce_motion = value;
                cx.set_reduce_motion(value);
                self.sync_radial(cx);
            }
            "start_minimized" => self.settings.start_minimized = value,
            "show_dev_bug_button" => {
                if weir_contract::build_info::IS_DEV_BUILD {
                    self.settings.show_dev_bug_button = value;
                }
            }
            _ => return,
        }
        self.persist_prefs();
        cx.notify();
    }

    /// Read-only startup probe plus standard-mode self-heal for the real
    /// registry / Task Scheduler state. Never triggers UAC and never touches
    /// the host in demo (`--mock`) mode.
    pub(crate) fn spawn_autostart_probe(&mut self) {
        if self.mock_mode {
            return;
        }
        let configured = self.settings.autostart_mode;
        std::thread::Builder::new()
            .name("weir-autostart-probe".into())
            .spawn(move || {
                let Ok(exe) = std::env::current_exe() else {
                    return;
                };
                // Read-only backend: probing never pops a UAC prompt.
                let backend = SystemBackend::new(false);
                let status = autostart::probe(&backend, &exe);
                if configured == AutostartMode::User
                    && !status.healthy_for(AutostartMode::User)
                    && exe.is_file()
                    && autostart::apply(&backend, AutostartMode::User, &exe).is_ok()
                {
                    tracing::info!(
                        target: "weir::settings",
                        "standard autostart registration repaired"
                    );
                }
            })
            .ok();
    }

    pub(crate) fn set_autostart_mode(
        &mut self,
        mode: AutostartMode,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.autostart_pending {
            return;
        }
        if self.mock_mode {
            // Demo preview never touches the host registry or Task Scheduler.
            self.settings.autostart_mode = mode;
            self.persist_prefs();
            window.push_notification(
                Notification::new()
                    .title(weir_text!("演示模式", "Demo mode"))
                    .message(weir_text!(
                        "演示预览不会写入真实系统自启动项",
                        "Demo preview does not change real autostart entries"
                    ))
                    .autohide(true),
                cx,
            );
            cx.notify();
            return;
        }
        let Ok(exe) = std::env::current_exe() else {
            tracing::warn!(target: "weir::settings", "autostart skipped: cannot resolve current executable");
            return;
        };
        self.autostart_pending = true;
        cx.notify();
        cx.spawn_in(window, async move |this, cx| {
            let result = smol::unblock(move || {
                // UI mode: task register/delete elevates only schtasks.exe via UAC.
                let backend = SystemBackend::new(true);
                autostart::apply(&backend, mode, &exe).map(|()| {
                    let probe_backend = SystemBackend::new(false);
                    autostart::probe(&probe_backend, &exe)
                })
            })
            .await;
            let _ = this.update_in(cx, |app, window, cx| {
                app.autostart_pending = false;
                match result {
                    Ok(_) => {
                        app.settings.autostart_mode = mode;
                        app.persist_prefs();
                        tracing::info!(
                            target: "weir::settings",
                            mode = mode.as_str(),
                            "autostart mode applied"
                        );
                    }
                    Err(failure) => {
                        tracing::warn!(
                            target: "weir::settings",
                            code = failure.code,
                            message = %failure.message,
                            "autostart update failed"
                        );
                        window.push_notification(
                            Notification::new()
                                .title(weir_text!("自启设置未更改", "Autostart was not changed"))
                                .message(failure.message)
                                .autohide(true),
                            cx,
                        );
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }
}
