//! Settings state, preference persistence, theme helpers and autostart
//! orchestration for the shell.

use std::time::{Duration, Instant};

use gpui_kit::component::{WindowExt as _, input::InputState, notification::Notification};
use gpui_kit::*;
use weir_contract::AgentControl;
use weir_contract::autostart::{
    self, AutostartFailure, AutostartMode, AutostartStatus, SystemBackend,
};
use weir_contract::weir_text;

use super::{Page, WeirApp};
use crate::prefs::{StoredPrefs, UpdateChannel};
use crate::theme::apply_theme;

pub(crate) const DEFAULT_PORT_APPLY_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const TUN_PORT_APPLY_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PortApplyOutcome {
    Applied { requested: Option<u16>, actual: u16 },
    Conflict { requested: u16, actual: u16 },
    Failed { message: String },
    TimedOut { requested: Option<u16> },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PendingPortApply {
    pub seq: u64,
    pub target: Option<u16>,
    pub started: Instant,
    pub timeout: Duration,
}

#[derive(Clone, Debug)]
pub(crate) struct PortApplyTracker {
    next_seq: u64,
    pending: Option<PendingPortApply>,
    expired: Option<PendingPortApply>,
    normal_timeout: Duration,
    tun_timeout: Duration,
}

impl Default for PortApplyTracker {
    fn default() -> Self {
        Self::new()
    }
}

fn port_target_aligned(snapshot: &weir_contract::SupervisorSnapshot, target: Option<u16>) -> bool {
    match target {
        Some(target) => {
            snapshot.preferred_mixed_port == Some(target) && snapshot.mixed_port == target
        }
        None => snapshot.preferred_mixed_port.is_none(),
    }
}

impl PortApplyTracker {
    pub(crate) fn new() -> Self {
        Self::with_timeouts(DEFAULT_PORT_APPLY_TIMEOUT, TUN_PORT_APPLY_TIMEOUT)
    }

    #[cfg(test)]
    pub(crate) fn with_timeout(timeout: Duration) -> Self {
        Self::with_timeouts(timeout, timeout)
    }

    pub(crate) fn with_timeouts(normal_timeout: Duration, tun_timeout: Duration) -> Self {
        Self {
            next_seq: 0,
            pending: None,
            expired: None,
            normal_timeout,
            tun_timeout,
        }
    }

    #[cfg(test)]
    pub(crate) fn begin(&mut self, target: Option<u16>, now: Instant) -> u64 {
        self.begin_for_mode(target, now, false)
    }

    pub(crate) fn begin_for_mode(
        &mut self,
        target: Option<u16>,
        now: Instant,
        tun_enabled: bool,
    ) -> u64 {
        self.next_seq = self.next_seq.wrapping_add(1);
        self.expired = None;
        let timeout = if tun_enabled {
            self.tun_timeout
        } else {
            self.normal_timeout
        };
        self.pending = Some(PendingPortApply {
            seq: self.next_seq,
            target,
            started: now,
            timeout,
        });
        self.next_seq
    }

    pub(crate) fn on_rpc_result(
        &mut self,
        seq: u64,
        ok: bool,
        message: String,
        conflict: Option<u16>,
        actual_port: Option<u16>,
    ) -> Option<PortApplyOutcome> {
        if let Some(pending) = self.pending.as_ref()
            && pending.seq == seq
        {
            let pending = self.pending.take()?;
            self.expired = None;
            if !ok {
                return Some(PortApplyOutcome::Failed { message });
            }
            if let Some(requested) = conflict
                && pending.target.is_none_or(|target| target == requested)
            {
                return Some(PortApplyOutcome::Conflict {
                    requested,
                    actual: actual_port.unwrap_or(weir_contract::config_schema::DEFAULT_MIXED_PORT),
                });
            }
            return Some(PortApplyOutcome::Applied {
                requested: pending.target,
                actual: actual_port.unwrap_or(
                    pending
                        .target
                        .unwrap_or(weir_contract::config_schema::DEFAULT_MIXED_PORT),
                ),
            });
        }
        let expired = self.expired.as_ref()?;
        if expired.seq != seq {
            return None;
        }
        if !ok {
            return None;
        }
        let expired = self.expired.take()?;
        if let Some(requested) = conflict
            && expired.target.is_none_or(|target| target == requested)
        {
            return Some(PortApplyOutcome::Conflict {
                requested,
                actual: actual_port.unwrap_or(weir_contract::config_schema::DEFAULT_MIXED_PORT),
            });
        }
        Some(PortApplyOutcome::Applied {
            requested: expired.target,
            actual: actual_port.unwrap_or(
                expired
                    .target
                    .unwrap_or(weir_contract::config_schema::DEFAULT_MIXED_PORT),
            ),
        })
    }

    pub(crate) fn on_snapshot(
        &mut self,
        snapshot: &weir_contract::SupervisorSnapshot,
    ) -> Option<PortApplyOutcome> {
        if let Some(pending) = self.pending.as_ref() {
            let target = pending.target;
            if let Some(target) = target
                && snapshot.mixed_port_conflict == Some(target)
            {
                self.pending.take();
                self.expired = None;
                return Some(PortApplyOutcome::Conflict {
                    requested: target,
                    actual: snapshot.mixed_port,
                });
            }
            if port_target_aligned(snapshot, target) {
                let pending = self.pending.take()?;
                self.expired = None;
                return Some(PortApplyOutcome::Applied {
                    requested: pending.target,
                    actual: snapshot.mixed_port,
                });
            }
            return None;
        }
        let expired = self.expired.as_ref()?;
        let target = expired.target;
        if let Some(target) = target
            && snapshot.mixed_port_conflict == Some(target)
        {
            self.expired.take();
            return Some(PortApplyOutcome::Conflict {
                requested: target,
                actual: snapshot.mixed_port,
            });
        }
        if port_target_aligned(snapshot, target) {
            let expired = self.expired.take()?;
            return Some(PortApplyOutcome::Applied {
                requested: expired.target,
                actual: snapshot.mixed_port,
            });
        }
        None
    }

    pub(crate) fn take_expired(&mut self, now: Instant) -> Option<PendingPortApply> {
        let pending = self.pending.as_ref()?;
        if now.saturating_duration_since(pending.started) >= pending.timeout {
            let expired = self.pending.take()?;
            self.expired = Some(expired.clone());
            return Some(expired);
        }
        None
    }
}

pub(crate) fn port_apply_notice(outcome: &PortApplyOutcome) -> Result<String, String> {
    match outcome {
        PortApplyOutcome::Applied { requested, actual } => {
            if requested.is_none() {
                Ok(format!(
                    weir_text!(
                        "已恢复默认本地代理端口：127.0.0.1:{}",
                        "Default local proxy port restored: 127.0.0.1:{}"
                    ),
                    actual
                ))
            } else {
                Ok(format!(
                    weir_text!(
                        "本地代理端口已更新：127.0.0.1:{}",
                        "Local proxy port updated: 127.0.0.1:{}"
                    ),
                    actual
                ))
            }
        }
        PortApplyOutcome::Conflict { requested, actual } => Ok(format!(
            weir_text!(
                "指定端口 {} 已被占用，当前本地代理已回退到 127.0.0.1:{}；请释放该端口或改设其他固定端口",
                "Requested port {} is occupied; local proxy fell back to 127.0.0.1:{}. Free the port or choose another fixed port"
            ),
            requested, actual
        )),
        PortApplyOutcome::Failed { message } => {
            let lower = message.to_ascii_lowercase();
            if lower.contains("contract") || lower.contains("version") {
                Err(weir_text!(
                    "本地代理端口应用失败：后台核心版本不兼容，请重启或覆盖安装一次",
                    "Port update failed: background core version is incompatible. Restart or reinstall over the existing build once."
                )
                .to_string())
            } else if message.trim().is_empty() {
                Err(weir_text!(
                    "本地代理端口应用失败，请稍后重试",
                    "Port update failed. Please try again later."
                )
                .to_string())
            } else {
                Err(format!(
                    weir_text!("本地代理端口应用失败：{}", "Port update failed: {}"),
                    message
                ))
            }
        }
        PortApplyOutcome::TimedOut { .. } => Err(weir_text!(
            "本地代理端口切换超时，请稍后查看当前监听端口",
            "Local proxy port change timed out. Check the current listening port shortly."
        )
        .to_string()),
    }
}

#[derive(Clone)]
pub struct LaunchOptions {
    pub page: Page,
    pub dark: bool,
    pub compact: bool,
    pub maximized: bool,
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
    pub simulate_update_available: bool,
}

impl Default for LaunchOptions {
    fn default() -> Self {
        Self {
            page: Page::Overview,
            dark: false,
            compact: false,
            maximized: false,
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
            simulate_update_available: false,
        }
    }
}

#[derive(Clone)]
pub struct SettingsState {
    pub reduce_motion: bool,
    pub start_minimized: bool,
    pub update_mode: String,
    pub update_channel: UpdateChannel,
    pub autostart_mode: AutostartMode,
    pub agent_control: AgentControl,
    pub show_dev_bug_button: bool,
    pub ignore_external_tun_conflict: bool,
}

impl Default for SettingsState {
    fn default() -> Self {
        Self {
            reduce_motion: false,
            start_minimized: true,
            update_mode: "notify".to_string(),
            update_channel: UpdateChannel::parse(crate::prefs::default_update_channel_for(
                weir_contract::build_info::BUILD_CHANNEL,
            )),
            autostart_mode: AutostartMode::Off,
            agent_control: AgentControl::ReadOnly,
            show_dev_bug_button: true,
            ignore_external_tun_conflict: false,
        }
    }
}

/// Parses the compact fixed-port field: empty/auto clears the lock, otherwise
/// requires a concrete 1024..=65535 listener port.
pub(crate) fn parse_preferred_port_input(raw: &str) -> Result<Option<u16>, String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if matches!(trimmed.as_str(), "" | "auto" | "default" | "none" | "null") {
        return Ok(None);
    }
    let port = trimmed.parse::<u16>().map_err(|_| {
        weir_text!(
            "端口需为 1024–65535 的整数，或留空使用自动默认端口",
            "Port must be an integer from 1024 to 65535, or blank for automatic mode"
        )
        .to_string()
    })?;
    if !(1024..=65535).contains(&port) {
        return Err(weir_text!(
            "端口需为 1024–65535 的整数，或留空使用自动默认端口",
            "Port must be an integer from 1024 to 65535, or blank for automatic mode"
        )
        .to_string());
    }
    Ok(Some(port))
}

/// Copies user-editable settings into persisted preferences while preserving
/// the explicit update-channel marker across unrelated saves.
pub(crate) fn sync_prefs_from_settings(prefs: &mut StoredPrefs, settings: &SettingsState) {
    prefs.reduce_motion = settings.reduce_motion;
    prefs.start_minimized = settings.start_minimized;
    prefs.update_mode = settings.update_mode.clone();
    prefs.autostart_mode = settings.autostart_mode.as_str().to_string();
    prefs.update_channel = settings.update_channel.as_str().to_string();
    prefs.agent_control = settings.agent_control;
    prefs.show_dev_bug_button = settings.show_dev_bug_button;
    prefs.ignore_external_tun_conflict = settings.ignore_external_tun_conflict;
    prefs.normalize();
}

pub(crate) fn apply_update_channel_selection(
    prefs: &mut StoredPrefs,
    settings: &mut SettingsState,
    channel: UpdateChannel,
) -> bool {
    if settings.update_channel == channel {
        return false;
    }
    settings.update_channel = channel;
    prefs.update_channel = channel.as_str().to_string();
    prefs.update_channel_explicit = true;
    prefs.normalize();
    true
}

impl WeirApp {
    pub(crate) fn persist_prefs(&mut self) {
        sync_prefs_from_settings(&mut self.prefs, &self.settings);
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
        if mode == "off" {
            self.update_ui.clear_offers();
        }
        crate::update::request_update_recheck();
        cx.notify();
    }

    pub(crate) fn set_update_channel(&mut self, channel: UpdateChannel, cx: &mut Context<Self>) {
        if !apply_update_channel_selection(&mut self.prefs, &mut self.settings, channel) {
            return;
        }
        self.persist_prefs();
        self.update_ui.clear_offers();
        self.update_available = None;
        self.update_ready = None;
        self.update_status = weir_text!(
            "已切换更新通道 · 正在重新检查",
            "Update channel switched · checking again"
        )
        .to_string();
        tracing::info!(
            target: "weir::settings",
            channel = channel.as_str(),
            "update channel updated"
        );
        crate::update::request_update_recheck();
        cx.notify();
    }

    pub(crate) fn apply_preferred_mixed_port_input(
        &mut self,
        input: Entity<InputState>,
        cx: &mut Context<Self>,
    ) {
        let raw = input.read(cx).value().to_string();
        match parse_preferred_port_input(&raw) {
            Ok(port) => self.send_preferred_mixed_port(port, cx),
            Err(message) => {
                self.tun_notice = None;
                self.tun_error_code = Some((message.clone(), "PORT_REJECTED".to_string()));
                self.tun_error = Some(message);
                cx.notify();
            }
        }
    }

    pub(crate) fn reset_preferred_mixed_port(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.mixed_port_input
            .update(cx, |input, cx| input.set_value("", window, cx));
        self.send_preferred_mixed_port(None, cx);
    }

    fn send_preferred_mixed_port(&mut self, port: Option<u16>, cx: &mut Context<Self>) {
        self.tun_error = None;
        if self.mock_mode {
            self.tun_notice = Some(
                weir_text!(
                    "演示预览不会修改真实本地端口",
                    "Demo preview does not change the real local port"
                )
                .to_string(),
            );
            cx.notify();
            return;
        }
        let tun_active = self.tun_enabled();
        let request_seq = self
            .port_apply
            .begin_for_mode(port, Instant::now(), tun_active);
        weir_contract::trajectory::record(
            "port_apply",
            &format!("apply requested target={port:?} tun_active={tun_active}"),
        );
        self.port_conflict_notice_fp = None;
        self.tun_notice =
            Some(weir_text!("正在应用本地代理端口…", "Applying local proxy port…").to_string());
        self.bridge
            .send(crate::bridge::BridgeCommand::SetPreferredMixedPort { port, request_seq });
        cx.notify();
    }

    pub(crate) fn apply_port_apply_outcome(
        &mut self,
        outcome: PortApplyOutcome,
        cx: &mut Context<Self>,
    ) {
        let trajectory_detail = match &outcome {
            PortApplyOutcome::Applied { requested, actual } => {
                format!("reconciled requested={requested:?} actual={actual}")
            }
            PortApplyOutcome::Conflict { requested, actual } => {
                format!("conflict requested={requested} actual={actual}")
            }
            PortApplyOutcome::Failed { message } => {
                format!("failed {}", weir_diagnostics::redact_text(message))
            }
            PortApplyOutcome::TimedOut { requested } => {
                format!("timed_out requested={requested:?}")
            }
        };
        weir_contract::trajectory::record("port_apply", &trajectory_detail);
        match port_apply_notice(&outcome) {
            Ok(notice) => {
                if let PortApplyOutcome::Conflict { requested, .. } = &outcome {
                    self.port_conflict_notice_fp = Some(*requested);
                }
                self.tun_error = None;
                self.tun_notice = Some(notice);
            }
            Err(error) => {
                self.tun_notice = None;
                self.tun_error_code = Some((error.clone(), "PORT_APPLY_FAILED".to_string()));
                self.tun_error = Some(error);
            }
        }
        cx.notify();
    }

    pub(crate) fn tick_port_apply(&mut self, cx: &mut Context<Self>) {
        if let Some(expired) = self.port_apply.take_expired(Instant::now()) {
            self.apply_port_apply_outcome(
                PortApplyOutcome::TimedOut {
                    requested: expired.target,
                },
                cx,
            );
        }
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
                cx.set_reduce_motion(crate::motion_polish::effective_reduce_motion(
                    value,
                    self.system_reduce_motion,
                ));
                self.sync_radial(cx);
            }
            "start_minimized" => self.settings.start_minimized = value,
            "show_dev_bug_button" => {
                if weir_contract::build_info::FEEDBACK_ENABLED {
                    self.settings.show_dev_bug_button = value;
                }
            }
            "ignore_external_tun_conflict" => {
                self.settings.ignore_external_tun_conflict = value;
                if value {
                    let _ = crate::app::update_external_conflict_notice(
                        &mut self.external_notice,
                        &mut self.external_notice_fp,
                        &mut self.dismissed_external_notice_fp,
                        None,
                        true,
                    );
                }
            }
            _ => return,
        }
        self.persist_prefs();
        cx.notify();
    }

    /// Short 4-6 character status appended to the autostart row description.
    /// Pure so the state matrix stays unit-tested without touching the host.
    pub(crate) fn autostart_status_suffix(
        mock_mode: bool,
        pending: bool,
        configured: AutostartMode,
        status: Option<&AutostartStatus>,
    ) -> &'static str {
        if mock_mode {
            return weir_text!("演示预览", "Demo");
        }
        if pending {
            return weir_text!("处理中…", "Working…");
        }
        let Some(status) = status else {
            return weir_text!("检测中…", "Checking…");
        };
        if status.healthy_for(configured) {
            return match configured {
                AutostartMode::Off => weir_text!("未开启", "Off"),
                AutostartMode::User | AutostartMode::Elevated => {
                    weir_text!("已生效", "Active")
                }
            };
        }
        match configured {
            AutostartMode::Elevated if !status.task_registered && !status.run_registered => {
                weir_text!("待授权", "Authorize")
            }
            _ => weir_text!("需修复", "Repair"),
        }
    }

    pub(crate) fn autostart_status_text(&self) -> &'static str {
        Self::autostart_status_suffix(
            self.mock_mode,
            self.autostart_pending,
            self.settings.autostart_mode,
            self.autostart_status.as_ref(),
        )
    }

    /// Cold-start policy: only the elevated (Task Scheduler) mode owns the
    /// background `schtasks` probe. Off/User launches stay child-process free
    /// until the user opens Settings or switches autostart.
    pub(crate) fn startup_autostart_probe_needed(
        mock_mode: bool,
        configured: AutostartMode,
    ) -> bool {
        !mock_mode && configured == AutostartMode::Elevated
    }

    pub(crate) fn ensure_autostart_probe(&mut self, cx: &mut Context<Self>) {
        if self.mock_mode
            || self.autostart_probe_requested
            || self.autostart_pending
            || self.autostart_status.is_some()
        {
            return;
        }
        self.spawn_autostart_probe(cx);
    }

    /// Read-only startup probe plus standard-mode self-heal for the real
    /// registry / Task Scheduler state. Never triggers UAC and never touches
    /// the host in demo (`--mock`) mode. The result is sent back to the UI.
    pub(crate) fn spawn_autostart_probe(&mut self, cx: &mut Context<Self>) {
        if self.mock_mode {
            return;
        }
        self.autostart_probe_requested = true;
        let configured = self.settings.autostart_mode;
        tracing::info!(
            target: "weir::settings",
            mode = configured.as_str(),
            "autostart probe requested"
        );
        cx.spawn(async move |this, cx| {
            let status = smol::unblock(move || -> Option<AutostartStatus> {
                let exe = std::env::current_exe().ok()?;
                // Read-only backend: probing never pops a UAC prompt.
                let backend = SystemBackend::new(false);
                let mut status = autostart::probe(&backend, &exe);
                if configured == AutostartMode::User
                    && !status.healthy_for(AutostartMode::User)
                    && exe.is_file()
                    && autostart::apply(&backend, AutostartMode::User, &exe).is_ok()
                {
                    tracing::info!(
                        target: "weir::settings",
                        "standard autostart registration repaired"
                    );
                    status = autostart::probe(&backend, &exe);
                }
                Some(status)
            })
            .await;
            if let Some(status) = status {
                let _ = this.update(cx, |app, cx| {
                    app.autostart_status = Some(status);
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn autostart_failure_message(failure: &AutostartFailure) -> String {
        match failure.code {
            "UAC_CANCELLED" => weir_text!(
                "已取消管理员授权（UAC），自启设置未更改",
                "Administrator authorization (UAC) was cancelled; autostart was not changed"
            )
            .to_string(),
            "AUTOSTART_ELEVATION_REQUIRED" => weir_text!(
                "极速自启需要管理员权限，请在弹窗中确认管理员授权",
                "Fast autostart requires administrator rights; confirm the administrator prompt"
            )
            .to_string(),
            _ => {
                let lower = failure.message.to_ascii_lowercase();
                let temp_dir_issue =
                    lower.contains("临时目录") || lower.contains("temporary directory");
                let system_dir_issue = lower.contains("windows 系统目录")
                    || lower.contains("windows system directory");
                let public_dir_issue =
                    lower.contains("公用目录") || lower.contains("shared public directory");
                let network_path_issue = lower.contains("网络路径")
                    || lower.contains("设备路径")
                    || lower.contains("network or device paths");
                let account_issue = lower.contains("well-known or non-interactive account sid")
                    || lower.contains("interactive domain user sids")
                    || lower.contains("malformed domain user sid")
                    || lower.contains("malformed entra id user sid")
                    || lower.contains("invalid user rid")
                    || lower.contains("does not match the elevated user account");
                let task_issue = lower.contains("elevated autostart helper")
                    || lower.contains("autostart helper")
                    || lower.contains("schtasks")
                    || lower.contains("scheduled task")
                    || lower.contains("staging");
                let target_issue = lower.contains("cannot resolve")
                    || lower.contains("executable")
                    || lower.contains("weir.exe")
                    || lower.contains("target");
                if temp_dir_issue {
                    weir_text!(
                        "临时目录不支持开启自启，请先将 Weir 移至固定文件夹后重试",
                        "Autostart is unavailable from a temporary folder; move Weir to a permanent folder and try again"
                    )
                    .to_string()
                } else if system_dir_issue {
                    weir_text!(
                        "Windows 系统目录不支持开启自启，请将 Weir 移至固定文件夹后重试",
                        "Autostart is unavailable from the Windows system folder; move Weir to a permanent folder and try again"
                    )
                    .to_string()
                } else if public_dir_issue {
                    weir_text!(
                        "公用目录不支持开启自启，请将 Weir 移至个人固定文件夹后重试",
                        "Autostart is unavailable from a shared public folder; move Weir to a personal permanent folder and try again"
                    )
                    .to_string()
                } else if network_path_issue {
                    weir_text!(
                        "网络路径或设备路径不支持开启自启，请将 Weir 移至本地固定文件夹后重试",
                        "Network or device paths cannot be used for autostart; move Weir to a local permanent folder and try again"
                    )
                    .to_string()
                } else if account_issue {
                    weir_text!(
                        "当前 Windows 账户不支持极速自启，请改用“当前用户”自启或切换为交互式用户账户",
                        "This Windows account does not support fast autostart; use current-user autostart or switch to an interactive user account"
                    )
                    .to_string()
                } else if task_issue {
                    weir_text!(
                        "系统计划任务注册失败，请确认以管理员权限操作并稍后重试",
                        "Registering the scheduled task failed; confirm administrator access and try again"
                    )
                    .to_string()
                } else if target_issue {
                    weir_text!(
                        "未找到有效的 Weir.exe 安装位置，请从便携目录或安装目录启动后重试",
                        "A valid Weir.exe installation was not found; start from the portable or installed directory and retry"
                    )
                    .to_string()
                } else {
                    weir_text!(
                        "自启设置未成功，请查看日志后重试",
                        "Autostart setup was not successful; check the logs and try again"
                    )
                    .to_string()
                }
            }
        }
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
                // UI mode: register/delete elevates the hidden Weir autostart helper via UAC.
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
                    Ok(status) => {
                        app.autostart_status = Some(status);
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
                        let title = weir_text!("自启设置未更改", "Autostart was not changed");
                        let message = Self::autostart_failure_message(&failure);
                        let copy = crate::error_copy::format_error_copy(
                            title,
                            &message,
                            Some(&failure.message),
                            failure.code,
                        );
                        window.push_notification(
                            Notification::error(message)
                                .title(title)
                                .copyable(
                                    copy,
                                    weir_text!("点击复制", "Click to copy"),
                                    weir_text!("已复制", "Copied"),
                                )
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

#[cfg(test)]
mod tests {
    use super::WeirApp;
    use weir_contract::autostart::{AutostartFailure, AutostartMode, AutostartStatus};

    fn status(run: bool, task: bool) -> AutostartStatus {
        AutostartStatus {
            current_exe: "C:\\Apps\\Weir.exe".to_string(),
            run_registered: run,
            run_command: String::new(),
            run_matches_current: run,
            task_registered: task,
            task_command: String::new(),
            task_matches_current: task,
            path_drift: false,
            double_registered: run && task,
        }
    }

    #[test]
    fn cold_start_schtasks_probe_only_runs_for_elevated_mode() {
        assert!(!WeirApp::startup_autostart_probe_needed(
            false,
            AutostartMode::Off
        ));
        assert!(!WeirApp::startup_autostart_probe_needed(
            false,
            AutostartMode::User
        ));
        assert!(WeirApp::startup_autostart_probe_needed(
            false,
            AutostartMode::Elevated
        ));
        assert!(!WeirApp::startup_autostart_probe_needed(
            true,
            AutostartMode::Elevated
        ));
        assert!(!WeirApp::startup_autostart_probe_needed(
            true,
            AutostartMode::Off
        ));
    }

    #[test]
    fn autostart_status_suffix_covers_pending_mock_and_registration_states() {
        assert_eq!(
            WeirApp::autostart_status_suffix(false, true, AutostartMode::User, None),
            weir_contract::weir_text!("处理中…", "Working…")
        );
        assert_eq!(
            WeirApp::autostart_status_suffix(true, false, AutostartMode::Off, None),
            weir_contract::weir_text!("演示预览", "Demo")
        );
        assert_eq!(
            WeirApp::autostart_status_suffix(false, false, AutostartMode::Off, None),
            weir_contract::weir_text!("检测中…", "Checking…")
        );
        let clean = status(false, false);
        assert_eq!(
            WeirApp::autostart_status_suffix(false, false, AutostartMode::Off, Some(&clean)),
            weir_contract::weir_text!("未开启", "Off")
        );
        let leftover = status(false, true);
        assert_eq!(
            WeirApp::autostart_status_suffix(false, false, AutostartMode::Off, Some(&leftover)),
            weir_contract::weir_text!("需修复", "Repair")
        );
        let user_ok = status(true, false);
        assert_eq!(
            WeirApp::autostart_status_suffix(false, false, AutostartMode::User, Some(&user_ok)),
            weir_contract::weir_text!("已生效", "Active")
        );
        let elevated_ok = status(false, true);
        assert_eq!(
            WeirApp::autostart_status_suffix(
                false,
                false,
                AutostartMode::Elevated,
                Some(&elevated_ok)
            ),
            weir_contract::weir_text!("已生效", "Active")
        );
        assert_eq!(
            WeirApp::autostart_status_suffix(false, false, AutostartMode::Elevated, Some(&clean)),
            weir_contract::weir_text!("待授权", "Authorize")
        );
        let double = status(true, true);
        assert_eq!(
            WeirApp::autostart_status_suffix(false, false, AutostartMode::Elevated, Some(&double)),
            weir_contract::weir_text!("需修复", "Repair"),
            "double registration is never healthy"
        );
    }

    #[test]
    fn autostart_failure_messages_are_localized_without_raw_internal_text() {
        let cases = [
            (
                "UAC_CANCELLED",
                "internal-uac-diagnostic: cancelled",
                weir_contract::weir_text!(
                    "已取消管理员授权（UAC），自启设置未更改",
                    "Administrator authorization (UAC) was cancelled; autostart was not changed"
                ),
            ),
            (
                "AUTOSTART_ELEVATION_REQUIRED",
                "internal-elevation-diagnostic: requires admin",
                weir_contract::weir_text!(
                    "极速自启需要管理员权限，请在弹窗中确认管理员授权",
                    "Fast autostart requires administrator rights; confirm the administrator prompt"
                ),
            ),
            (
                "AUTOSTART_FAILED",
                "autostart helper rejected a well-known or non-interactive account SID",
                weir_contract::weir_text!(
                    "当前 Windows 账户不支持极速自启，请改用“当前用户”自启或切换为交互式用户账户",
                    "This Windows account does not support fast autostart; use current-user autostart or switch to an interactive user account"
                ),
            ),
            (
                "AUTOSTART_FAILED",
                "elevated autostart helper failed with exit code 1",
                weir_contract::weir_text!(
                    "系统计划任务注册失败，请确认以管理员权限操作并稍后重试",
                    "Registering the scheduled task failed; confirm administrator access and try again"
                ),
            ),
            (
                "AUTOSTART_FAILED",
                "拒绝把临时目录中的可执行文件注册为自启目标",
                weir_contract::weir_text!(
                    "临时目录不支持开启自启，请先将 Weir 移至固定文件夹后重试",
                    "Autostart is unavailable from a temporary folder; move Weir to a permanent folder and try again"
                ),
            ),
            (
                "AUTOSTART_FAILED",
                "Refusing to autostart an executable from a temporary directory",
                weir_contract::weir_text!(
                    "临时目录不支持开启自启，请先将 Weir 移至固定文件夹后重试",
                    "Autostart is unavailable from a temporary folder; move Weir to a permanent folder and try again"
                ),
            ),
            (
                "AUTOSTART_FAILED",
                "拒绝把 Windows 系统目录中的可执行文件注册为自启目标",
                weir_contract::weir_text!(
                    "Windows 系统目录不支持开启自启，请将 Weir 移至固定文件夹后重试",
                    "Autostart is unavailable from the Windows system folder; move Weir to a permanent folder and try again"
                ),
            ),
            (
                "AUTOSTART_FAILED",
                "拒绝把公用目录中的可执行文件注册为自启目标",
                weir_contract::weir_text!(
                    "公用目录不支持开启自启，请将 Weir 移至个人固定文件夹后重试",
                    "Autostart is unavailable from a shared public folder; move Weir to a personal permanent folder and try again"
                ),
            ),
            (
                "AUTOSTART_FAILED",
                "不支持网络路径或设备路径作为自启目标",
                weir_contract::weir_text!(
                    "网络路径或设备路径不支持开启自启，请将 Weir 移至本地固定文件夹后重试",
                    "Network or device paths cannot be used for autostart; move Weir to a local permanent folder and try again"
                ),
            ),
            (
                "AUTOSTART_FAILED",
                "unexpected internal diagnostic detail",
                weir_contract::weir_text!(
                    "自启设置未成功，请查看日志后重试",
                    "Autostart setup was not successful; check the logs and try again"
                ),
            ),
        ];
        for (code, raw, expected) in cases {
            let message = WeirApp::autostart_failure_message(&AutostartFailure::new(code, raw));
            assert_eq!(message, expected, "{code}: {raw}");
            assert!(
                !message.contains(raw),
                "raw internal error leaked: {message}"
            );
        }
    }
}
