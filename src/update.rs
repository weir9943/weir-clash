use std::path::PathBuf;
use std::sync::mpsc::{Receiver, sync_channel};
use std::time::Duration;

use gpui_kit::component::{
    Icon, IconName, Sizable as _, WindowExt as _, button::Button, button::ButtonVariants as _,
    h_flex, notification::Notification,
};
use gpui_kit::*;
use serde_json::Value;
use weir_contract::weir_text;
use weir_updater::{CheckOutcome, UpdateEngine, UpdateMode, UpdateTrack};

use crate::app::WeirApp;
use crate::theme::{MONO_FAMILY, palette};

#[derive(Clone, Debug)]
pub enum UpdaterEvent {
    Ready(String),
    Available(String),
    Status { line: String, last_check: String },
}

fn env_secs(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(default)
}

pub fn spawn_update_loop(
    home: PathBuf,
    exe: PathBuf,
    current_version: &'static str,
) -> Receiver<UpdaterEvent> {
    let (tx, rx) = sync_channel::<UpdaterEvent>(8);
    std::thread::Builder::new()
        .name("weir-updater".into())
        .spawn(move || {
            let start_delay = env_secs("WEIR_UPDATE_START_DELAY_SECS", 8);
            let interval = env_secs("WEIR_UPDATE_INTERVAL_SECS", 4 * 60 * 60).max(1);
            std::thread::sleep(Duration::from_secs(start_delay));
            let Some(engine) = UpdateEngine::from_env(home.clone(), exe, current_version) else {
                let _ = tx.try_send(UpdaterEvent::Status {
                    line: "Update feed not configured".to_string(),
                    last_check: String::new(),
                });
                return;
            };
            loop {
                let prefs = read_prefs(&home);
                let mode = std::env::var("WEIR_UPDATE_MODE")
                    .map(|v| UpdateMode::parse(&v))
                    .unwrap_or_else(|_| UpdateMode::parse(&prefs.0));
                let track = std::env::var("WEIR_UPDATE_TRACK")
                    .map(|v| UpdateTrack::parse(&v))
                    .unwrap_or_else(|_| resolve_update_track(Some(&prefs.1), Some(&prefs.2)));
                let proxy_port = read_proxy_port(&home);
                // Auto mode uses the healthy local proxy when present; the engine
                // itself falls back to a direct request if the proxy fails.
                let mode = if mode == UpdateMode::Auto && proxy_port.is_none() {
                    UpdateMode::Auto
                } else {
                    mode
                };
                let outcome = engine.check(track, mode, proxy_port);
                let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
                match outcome {
                    CheckOutcome::Disabled => {
                        let _ = tx.try_send(UpdaterEvent::Status {
                            line: "Updates off".to_string(),
                            last_check: now,
                        });
                    }
                    CheckOutcome::NotModified => {
                        let _ = tx.try_send(UpdaterEvent::Status {
                            line: format!("Up to date · 304 Not Modified · {}", track.as_str()),
                            last_check: now,
                        });
                    }
                    CheckOutcome::UpToDate { latest } => {
                        let _ = tx.try_send(UpdaterEvent::Status {
                            line: format!("Up to date · v{latest}"),
                            last_check: now,
                        });
                    }
                    CheckOutcome::Available { version } => {
                        let _ = tx.try_send(UpdaterEvent::Available(version.clone()));
                        let _ = tx.try_send(UpdaterEvent::Status {
                            line: format!("v{version} available · notify"),
                            last_check: now,
                        });
                    }
                    CheckOutcome::Ready { version } => {
                        let _ = tx.try_send(UpdaterEvent::Ready(version.clone()));
                        let _ = tx.try_send(UpdaterEvent::Status {
                            line: format!("v{version} verified · restart ready"),
                            last_check: now,
                        });
                    }
                    CheckOutcome::Error(err) => {
                        tracing::warn!(target: "weir::updater", %err, "update check failed");
                        let _ = tx.try_send(UpdaterEvent::Status {
                            line: format!("Check failed · {err}"),
                            last_check: now,
                        });
                    }
                }
                std::thread::sleep(Duration::from_secs(interval));
            }
        })
        .ok();
    rx
}

fn read_prefs(home: &std::path::Path) -> (String, String, String) {
    let value: Option<Value> = std::fs::read(home.join("settings.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok());
    let mode = value
        .as_ref()
        .and_then(|v| v.get("update_mode"))
        .and_then(Value::as_str)
        .unwrap_or("auto")
        .to_string();
    let channel = value
        .as_ref()
        .and_then(|v| v.get("update_channel"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let track = value
        .as_ref()
        .and_then(|v| v.get("update_track"))
        .and_then(Value::as_str)
        .unwrap_or("stable")
        .to_string();
    (mode, channel, track)
}

/// Resolves the update track from `update_channel` (preferred) with a
/// backward-compatible fallback to the legacy v0.2.0 `update_track` field.
fn resolve_update_track(channel: Option<&str>, legacy_track: Option<&str>) -> UpdateTrack {
    match channel.map(str::trim).filter(|value| !value.is_empty()) {
        Some(value) => crate::prefs::UpdateChannel::parse(value).as_track(),
        None => UpdateTrack::parse(legacy_track.unwrap_or("stable")),
    }
}

fn read_proxy_port(home: &std::path::Path) -> Option<u16> {
    let bytes = std::fs::read(home.join("run").join("runtime.json")).ok()?;
    let value: Value = serde_json::from_slice(&bytes).ok()?;
    value
        .get("mixed_port")
        .and_then(Value::as_u64)
        .and_then(|port| u16::try_from(port).ok())
}

pub fn boot_guard_summary() -> String {
    let state = weir_updater::boot_guard::load_state(&crate::config::runtime_home());
    let version = if state.current_version.is_empty() {
        weir_contract::build_info::DISPLAY_VERSION.to_string()
    } else {
        state.current_version.clone()
    };
    if let Some(notice) = &state.rollback_notice {
        return format!(
            weir_text!("已回滚 {} → {}", "Rolled back {} → {}"),
            notice.from_version, notice.to_version
        );
    }
    if let Some(pending) = &state.pending_version {
        return format!(
            weir_text!(
                "待验证 v{} · 早退 {}/2",
                "Pending verification v{} · early exits {}/2"
            ),
            pending, state.startup_crashes
        );
    }
    let blocked = if state.blacklist.is_empty() {
        String::new()
    } else {
        format!(
            weir_text!(" · 已屏蔽 {}", " · blocked {}"),
            state.blacklist.join(weir_text!("、", ", "))
        )
    };
    format!(
        weir_text!(
            "运行正常 v{} · 15 秒门禁 · 早退 {} 次{}",
            "Running fine v{} · 15 s gate · {} early exits{}"
        ),
        version, state.startup_crashes, blocked
    )
}

impl WeirApp {
    pub(crate) fn export_diagnostics_now(&self, window: &Window) -> Result<PathBuf, String> {
        let home = crate::config::runtime_home();
        let out = home.join("diagnostics");
        let dpi = format!("{:.0}%", window.scale_factor() * 100.0);
        weir_diagnostics::export_bundle(
            &home,
            &out,
            weir_contract::build_info::DISPLAY_VERSION,
            &dpi,
        )
    }

    pub(crate) fn export_diagnostics_action(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match self.export_diagnostics_now(window) {
            Ok(path) => {
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "diagnostics.json".to_string());
                tracing::info!(target: "weir::diagnostics", "redacted diagnostics exported");
                window.push_notification(
                    Notification::new()
                        .title(weir_text!("诊断包已导出", "Diagnostics exported"))
                        .message(format!(
                            weir_text!(
                                "runtime\\diagnostics\\{} · 已脱敏",
                                "runtime\\diagnostics\\{} · redacted"
                            ),
                            name
                        ))
                        .autohide(true),
                    cx,
                );
            }
            Err(err) => {
                tracing::warn!(target: "weir::diagnostics", %err, "diagnostics export failed");
                window.push_notification(
                    Notification::new()
                        .title(weir_text!("诊断导出失败", "Diagnostics export failed"))
                        .message(err)
                        .autohide(true),
                    cx,
                );
            }
        }
    }

    pub(crate) fn render_update_capsule(
        &self,
        compact: bool,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        let p = palette(self.dark);
        let max_w = px(if compact { 700. } else { 860. });

        if let Some(notice) = &self.rollback_notice {
            let weak_close = cx.weak_entity();
            return Some(
                h_flex()
                    .max_w(max_w)
                    .w_full()
                    .h(px(36.))
                    .px(px(14.))
                    .gap(px(10.))
                    .items_center()
                    .rounded_full()
                    .border_1()
                    .border_color(p.border)
                    .bg(p.bg)
                    .child(
                        div()
                            .flex_shrink_0()
                            .text_size(px(15.))
                            .text_color(p.red)
                            .child(Icon::new(IconName::TriangleAlert)),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_size(px(11.5))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(p.fg)
                            .child(format!(
                                weir_text!(
                                    "安全回滚 · {} · 已恢复上一健康版本并屏蔽问题版本",
                                    "Safe rollback · {} · restored the last healthy version and blocked the bad one"
                                ),
                                notice
                            )),
                    )
                    .child(
                        div()
                            .id("rollback-capsule-close")
                            .role(Role::Button)
                            .aria_label(weir_text!("关闭回滚提示", "Dismiss rollback notice"))
                            .cursor_pointer()
                            .flex_shrink_0()
                            .size(px(24.))
                            .flex()
                            .items_center()
                            .justify_center()
                            .rounded(px(7.))
                            .text_color(p.muted)
                            .hover(move |style| style.bg(p.hover).text_color(p.fg))
                            .on_click(move |_, _window, cx| {
                                let _ = weak_close
                                    .update(cx, |app, cx| app.dismiss_rollback_notice(cx));
                            })
                            .child(div().text_size(px(14.)).child(Icon::new(IconName::Close))),
                    )
                    .into_any_element(),
            );
        }

        if let Some(version) = &self.update_ready {
            let restore = version.clone();
            return Some(
                h_flex()
                    .id("update-ready-capsule")
                    .max_w(max_w)
                    .w_full()
                    .h(px(36.))
                    .px(px(14.))
                    .gap(px(9.))
                    .items_center()
                    .rounded_full()
                    .border_1()
                    .border_color(p.border)
                    .bg(p.bg)
                    .child(
                        gpui_kit::component::badge::Badge::new()
                            .dot()
                            .color(p.green)
                            .child(div().size(px(5.5))),
                    )
                    .child(
                        div()
                            .font_family(MONO_FAMILY)
                            .text_size(px(11.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(p.fg)
                            .child(format!(
                                weir_text!("v{} 可重启", "v{} ready to restart"),
                                restore
                            )),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_size(px(11.))
                            .text_color(p.muted)
                            .child(weir_text!(
                                "已验签 · 界面更新已暂存，后台转发保持在线",
                                "Signature verified · UI update staged, background forwarding stays online"
                            )),
                    )
                    .child(
                        Button::new("update-restart-now")
                            .small()
                            .primary()
                            .h(px(26.))
                            .px(px(10.))
                            .rounded(px(7.))
                            .label(weir_text!("重启", "Restart"))
                            .on_click(move |_, _window, cx| {
                                crate::runtime::relaunch_shell();
                                cx.quit();
                            }),
                    )
                    .into_any_element(),
            );
        }

        if let Some(version) = &self.update_available {
            let weak_close = cx.weak_entity();
            return Some(
                h_flex()
                    .id("update-available-capsule")
                    .max_w(max_w)
                    .w_full()
                    .h(px(36.))
                    .px(px(14.))
                    .gap(px(9.))
                    .items_center()
                    .rounded_full()
                    .border_1()
                    .border_color(p.border)
                    .bg(p.bg)
                    .child(
                        gpui_kit::component::badge::Badge::new()
                            .dot()
                            .color(p.amber)
                            .child(div().size(px(5.5))),
                    )
                    .child(
                        div()
                            .font_family(MONO_FAMILY)
                            .text_size(px(11.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(p.fg)
                            .child(format!(weir_text!("v{} 可用", "v{} available"), version)),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_size(px(11.))
                            .text_color(p.muted)
                            .child(weir_text!(
                                "提醒轨道 · 切换到“自动”可静默预热更新",
                                "Notify track · switch to \"Auto\" for silent pre-download"
                            )),
                    )
                    .child(
                        div()
                            .id("update-available-close")
                            .role(Role::Button)
                            .aria_label(weir_text!("关闭更新提示", "Dismiss update notice"))
                            .cursor_pointer()
                            .flex_shrink_0()
                            .size(px(24.))
                            .flex()
                            .items_center()
                            .justify_center()
                            .rounded(px(7.))
                            .text_color(p.muted)
                            .hover(move |style| style.bg(p.hover).text_color(p.fg))
                            .on_click(move |_, _window, cx| {
                                let _ =
                                    weak_close.update(cx, |app, cx| app.dismiss_update_notice(cx));
                            })
                            .child(div().text_size(px(14.)).child(Icon::new(IconName::Close))),
                    )
                    .into_any_element(),
            );
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::resolve_update_track;
    use weir_updater::UpdateTrack;

    #[test]
    fn update_channel_isolates_stable_and_preview_tracks() {
        assert_eq!(
            resolve_update_track(Some("stable"), Some("nightly")),
            UpdateTrack::Stable
        );
        assert_eq!(
            resolve_update_track(Some("preview"), Some("stable")),
            UpdateTrack::Nightly
        );
        assert_eq!(resolve_update_track(Some(""), None), UpdateTrack::Stable);
        assert_eq!(
            resolve_update_track(None, Some("nightly")),
            UpdateTrack::Nightly
        );
        assert_eq!(
            resolve_update_track(None, Some("stable")),
            UpdateTrack::Stable
        );
        assert_eq!(resolve_update_track(None, None), UpdateTrack::Stable);
    }
}
