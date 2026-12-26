use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::Local;
use gpui_kit::component::{
    Icon, IconName, Placement, Sizable as _, WindowExt as _, button::Button,
    button::ButtonVariants as _, h_flex, notification::Notification, v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use weir_contract::weir_text;

use crate::app::WeirApp;
use crate::theme::{MONO_FAMILY, Palette, palette};

#[derive(Clone)]
pub struct ConfigIssue {
    pub file: String,
    pub line: u32,
    pub column: u32,
    pub summary: String,
    pub detail: String,
}

impl ConfigIssue {
    pub fn location(&self) -> String {
        format!("{}:{}:{}", self.file, self.line, self.column)
    }
}

#[derive(Clone)]
pub struct ConfigUiState {
    pub override_path: String,
    pub effective_path: String,
    pub core_label: String,
    pub local_proxy: String,
    pub checked_at: String,
    pub duration_ms: u32,
    pub issue: Option<ConfigIssue>,
    pub error_seq: u64,
    pub dismissed_seq: Option<u64>,
    pub validating: bool,
    pub system_proxy_on: bool,
    pub core_running: bool,
    pub slot: String,
    pub last_good_at: String,
}

pub fn timestamp_now() -> String {
    Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

pub fn runtime_home() -> PathBuf {
    weir_contract::resolve_home()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RuntimeAccess {
    Writable,
    ReadOnly,
}

/// Verifies the runtime folder accepts creates and deletes before the shell
/// offers core or takeover switches. The probe file is always removed.
pub(crate) fn runtime_access(home: &Path) -> RuntimeAccess {
    use std::io::Write as _;

    if std::fs::create_dir_all(home).is_err() {
        return RuntimeAccess::ReadOnly;
    }
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let probe = home.join(format!(".weir-write-probe-{}-{nonce}", std::process::id()));
    let Ok(mut file) = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    else {
        return RuntimeAccess::ReadOnly;
    };
    let wrote = file.write_all(b"weir").is_ok();
    drop(file);
    let _ = std::fs::remove_file(&probe);
    if wrote {
        RuntimeAccess::Writable
    } else {
        RuntimeAccess::ReadOnly
    }
}

pub(crate) fn runtime_access_blocks_takeover(access: RuntimeAccess) -> bool {
    matches!(access, RuntimeAccess::ReadOnly)
}

pub(crate) fn runtime_read_only_message() -> &'static str {
    weir_text!(
        "运行目录不可写，Weir 已进入只读离线模式；请将程序移至可写目录后重启",
        "Runtime folder is read-only; Weir is offline. Move it to a writable folder and relaunch."
    )
}

impl ConfigUiState {
    pub fn mock(simulate_error: bool) -> Self {
        let home = runtime_home();
        let override_path = home.join("override.json").display().to_string();
        let effective_path = home.join("run").join("config.json").display().to_string();
        let checked_at = timestamp_now();
        let issue = simulate_error.then(|| ConfigIssue {
            file: "override.json".to_string(),
            line: 14,
            column: 5,
            summary: "unknown field `snif` — did you mean `sniffer`?".to_string(),
            detail: "Contract v1 schema rejects unknown top-level keys before touching the core."
                .to_string(),
        });
        Self {
            override_path,
            effective_path,
            core_label: "Mock preview · slot-a".to_string(),
            local_proxy: "127.0.0.1:47890".to_string(),
            checked_at,
            duration_ms: 38,
            error_seq: u64::from(issue.is_some()),
            issue,
            dismissed_seq: None,
            validating: false,
            system_proxy_on: true,
            core_running: false,
            slot: "slot-a".to_string(),
            last_good_at: timestamp_now(),
        }
    }

    pub fn offline() -> Self {
        let home = runtime_home();
        Self {
            override_path: home.join("override.json").display().to_string(),
            effective_path: home.join("run").join("config.json").display().to_string(),
            core_label: "Core offline".to_string(),
            local_proxy: "—".to_string(),
            checked_at: String::new(),
            duration_ms: 0,
            error_seq: 0,
            issue: None,
            dismissed_seq: None,
            validating: false,
            system_proxy_on: false,
            core_running: false,
            slot: "—".to_string(),
            last_good_at: String::new(),
        }
    }

    pub fn verified(&self) -> bool {
        self.issue.is_none()
    }

    pub fn status_label(&self) -> &'static str {
        if self.verified() {
            weir_text!("已验证", "Verified")
        } else {
            weir_text!("已拒绝", "Rejected")
        }
    }

    pub fn capsule_visible(&self) -> bool {
        self.issue.is_some() && self.dismissed_seq != Some(self.error_seq)
    }
}

impl WeirApp {
    pub(crate) fn open_config_sheet(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let weak = cx.weak_entity();
        let motion_seq = self.next_drawer_motion_seq();
        let reduce_motion = self.settings.reduce_motion;
        window.open_sheet_at(Placement::Right, cx, move |sheet, _window, cx| {
            let Some(entity) = weak.upgrade() else {
                return sheet;
            };
            let snapshot = entity.read(cx).config.clone();
            let p = palette(entity.read(cx).dark);
            let verified = snapshot.verified();
            let state_color = if verified { p.green } else { p.red };
            let status_text = if verified {
                format!(
                    weir_text!(
                        "已验证 · 预检 {} ms · {}",
                        "Verified · preflight {} ms · {}"
                    ),
                    snapshot.duration_ms, snapshot.core_label
                )
            } else if let Some(issue) = &snapshot.issue {
                format!(
                    weir_text!("已拒绝 · {}", "Rejected · {}"),
                    issue.location()
                )
            } else {
                weir_text!("已拒绝", "Rejected").to_string()
            };

            let detail_row = |label: &'static str, value: String, mono: bool| {
                h_flex()
                    .w_full()
                    .items_start()
                    .justify_between()
                    .gap(px(16.))
                    .child(
                        div()
                            .flex_shrink_0()
                            .min_w(px(88.))
                            .max_w(px(150.))
                            .child(caps_label(label, p)),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_right()
                            .text_size(px(12.))
                            .text_color(p.fg)
                            .when(mono, |this| this.font_family(MONO_FAMILY))
                            .child(value),
                    )
            };

            let protected_row = |key: &'static str, note: &'static str| {
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap(px(12.))
                    .child(
                        div()
                            .font_family(MONO_FAMILY)
                            .text_size(px(11.))
                            .text_color(p.fg)
                            .child(key),
                    )
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(p.muted)
                            .child(note),
                    )
            };

            let weak_open = weak.clone();
            let weak_copy = weak.clone();
            let weak_reload = weak.clone();
            let validating = snapshot.validating;
            let copy_full = snapshot.override_path.clone();

            let footer = h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .gap(px(10.))
                .child(
                    h_flex()
                        .items_center()
                        .gap(px(6.))
                        .child(
                            Button::new("config-copy-path")
                                .small()
                                .outline()
                                .icon(IconName::Copy)
                                .label(weir_text!("复制路径", "Copy path"))
                                .on_click(move |_, window, cx| {
                                    let full = copy_full.clone();
                                    cx.write_to_clipboard(ClipboardItem::new_string(full));
                                    window.push_notification(
                                        Notification::new()
                                            .title(weir_text!(
                                                "完整路径已复制",
                                                "Full path copied"
                                            ))
                                            .message("runtime\\override.json")
                                            .autohide(true),
                                        cx,
                                    );
                                    let _ = weak_copy.update(cx, |_app, cx| cx.notify());
                                }),
                        )
                        .child(
                            Button::new("config-open-file")
                                .small()
                                .outline()
                                .icon(IconName::FolderOpen)
                                .label(weir_text!("打开文件", "Open file"))
                                .on_click(move |_, window, cx| {
                                    let _ = weak_open
                                        .update(cx, |app, cx| app.open_config_file(window, cx));
                                }),
                        ),
                )
                .child(
                    Button::new("config-revalidate")
                        .small()
                        .primary()
                        .icon(IconName::RefreshCw)
                        .label(if validating {
                            weir_text!("正在检查", "Checking")
                        } else {
                            weir_text!("重新检查并重载", "Recheck and reload")
                        })
                        .loading(validating)
                        .on_click(move |_, window, cx| {
                            let _ = weak_reload
                                .update(cx, |app, cx| app.revalidate_config_action(window, cx));
                        }),
                );

            sheet
                .size(px(416.))
                .title(sans_title(
                    weir_text!("自定义配置", "Custom config"),
                    24.,
                    p.fg,
                ))
                .child(crate::motion_polish::settle_div(
                    v_flex()
                        .size_full()
                        .gap(px(16.))
                        .pt(px(4.))
                        .child(
                            v_flex()
                                .gap(px(7.))
                                .child(
                                    h_flex()
                                        .items_center()
                                        .gap(px(8.))
                                        .child(status_dot_for(state_color, 5.5))
                                        .child(
                                            div()
                                                .text_size(px(11.))
                                                .text_color(if verified { p.fg } else { p.red })
                                                .child(status_text),
                                        ),
                                )
                                .child(
                                    div()
                                        .font_family(MONO_FAMILY)
                                        .text_size(px(13.))
                                        .text_color(p.fg)
                                        .child(compact_runtime_path(&snapshot.override_path)),
                                )
                                .child(
                                    div()
                                        .text_size(px(10.5))
                                        .text_color(p.muted)
                                        .child(weir_text!(
                                            "完整路径不在界面中显示，可在底部复制。",
                                            "The full path is hidden here; copy it from the footer."
                                        )),
                                )
                                .when_some(snapshot.issue.as_ref(), |this, issue| {
                                    this.child(
                                        h_flex()
                                            .mt(px(4.))
                                            .items_start()
                                            .gap(px(8.))
                                            .child(
                                                div()
                                                    .mt(px(1.))
                                                    .text_size(px(14.))
                                                    .text_color(p.red)
                                                    .child(Icon::new(IconName::TriangleAlert)),
                                            )
                                            .child(
                                                v_flex()
                                                    .flex_1()
                                                    .min_w_0()
                                                    .gap(px(2.))
                                                    .child(
                                                        div()
                                                            .text_size(px(12.))
                                                            .text_color(p.fg)
                                                            .child(issue.summary.clone()),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_size(px(11.))
                                                            .text_color(p.muted)
                                                            .child(issue.detail.clone()),
                                                    ),
                                            ),
                                    )
                                }),
                        )
                        .child(div().w_full().h(px(1.)).bg(p.border))
                        .child(
                            v_flex()
                                .w_full()
                                .gap(px(11.))
                                .child(detail_row(
                                    weir_text!("上次预检", "Last preflight"),
                                    format!("{} · {} ms", snapshot.checked_at, snapshot.duration_ms),
                                    true,
                                ))
                                .child(detail_row(
                                    weir_text!("状态", "Status"),
                                    if verified {
                                        weir_text!("检查通过 · 实时生效", "Passed · applied live")
                                            .to_string()
                                    } else {
                                        weir_text!(
                                            "检查拒绝 · 保留旧配置",
                                            "Rejected · previous config kept"
                                        )
                                        .to_string()
                                    },
                                    false,
                                ))
                                .child(detail_row(
                                    weir_text!("后台核心", "Background core"),
                                    snapshot.core_label.clone(),
                                    false,
                                ))
                                .child(detail_row(
                                    weir_text!("本地代理", "Local proxy"),
                                    snapshot.local_proxy.clone(),
                                    true,
                                ))
                                .child(detail_row(
                                    weir_text!("生效文件", "Effective file"),
                                    compact_runtime_path(&snapshot.effective_path),
                                    true,
                                )),
                        )
                        .child(div().w_full().h(px(1.)).bg(p.border))
                        .child(
                            v_flex()
                                .w_full()
                                .gap(px(8.))
                                .child(caps_label(weir_text!("由 Weir 锁定", "Locked by Weir"), p))
                                .child(
                                    div()
                                        .text_size(px(11.5))
                                        .text_color(p.muted)
                                        .child(weir_text!(
                                            "这些字段由 Weir 每次写入；自定义配置若修改它们，预检前即被拒绝。",
                                            "Weir rewrites these fields on every config apply; a custom config that changes them is rejected before preflight."
                                        )),
                                )
                                .child(protected_row(
                                    "mixed-port",
                                    weir_text!("回环 · 随机 · 锁定", "Loopback · random · locked"),
                                ))
                                .child(protected_row(
                                    "external-controller",
                                    weir_text!("回环 · 随机 · 锁定", "Loopback · random · locked"),
                                ))
                                .child(protected_row(
                                    "secret",
                                    weir_text!("32 字节随机 · 已脱敏", "32-byte random · redacted"),
                                ))
                                .child(protected_row(
                                    "allow-lan",
                                    weir_text!("false · 锁定", "false · locked"),
                                )),
                        )
                        .child(div().w_full().h(px(1.)).bg(p.border))
                        .child(
                            div()
                                .text_size(px(11.))
                                .text_color(p.muted)
                                .child(weir_text!(
                                    "DNS、Fake-IP、嗅探、规则与 TUN 细节请写在 override.json 或原生 YAML；本面板不改动。",
                                    "Put DNS, Fake-IP, sniffing, rules and TUN settings in override.json (or native YAML); this panel leaves them untouched."
                                )),
                        ),
                    ("weir-drawer-enter", motion_seq),
                    crate::motion_polish::DRAWER_MS,
                    reduce_motion,
                ))
                .footer(footer)
        });
    }

    pub(crate) fn open_config_dir(&mut self) {
        if self.mock_mode {
            tracing::info!(target: "weir::shell", "demo preview skips opening the config folder");
            return;
        }
        let dir = PathBuf::from(&self.config.override_path)
            .parent()
            .map(PathBuf::from)
            .unwrap_or_else(crate::config::runtime_home);
        let _ = std::process::Command::new("explorer.exe").arg(&dir).spawn();
    }

    pub(crate) fn open_config_file(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.mock_mode {
            window.push_notification(
                Notification::new()
                    .title(weir_text!("演示模式", "Demo mode"))
                    .message(weir_text!(
                        "演示预览不会打开或创建真实 override.json",
                        "Demo preview does not open or create the real override.json"
                    ))
                    .autohide(true),
                cx,
            );
            return;
        }
        let path = PathBuf::from(&self.config.override_path);
        std::thread::Builder::new()
            .name("weir-open-config".into())
            .spawn(move || {
                if !path.exists() {
                    let _ = weir_contract::write_bytes_atomic(&path, b"{\n}\n");
                }
                let _ = std::process::Command::new("notepad.exe").arg(&path).spawn();
            })
            .ok();
        cx.notify();
    }

    pub(crate) fn revalidate_config_action(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.supervisor.is_none() {
            self.revalidate_config_mock(window, cx);
            return;
        }
        if self.config.validating {
            return;
        }
        self.config.validating = true;
        self.validate_base_seq = self
            .supervisor
            .as_ref()
            .map(|snapshot| snapshot.config.seq)
            .unwrap_or(0);
        self.bridge
            .send(crate::bridge::BridgeCommand::RevalidateConfig);
        cx.notify();

        let base_seq = self.validate_base_seq;
        cx.spawn_in(window, async move |this, cx| {
            smol::Timer::after(Duration::from_millis(4_500)).await;
            let _ = this.update_in(cx, |app, _window, cx| {
                if app.config.validating && app.validate_base_seq == base_seq {
                    app.config.validating = false;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// Offline fallback used by the visual prototype when L1 is absent.
    pub(crate) fn revalidate_config_mock(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.config.validating {
            return;
        }
        self.config.validating = true;
        cx.notify();

        cx.spawn_in(window, async move |this, cx| {
            smol::Timer::after(Duration::from_millis(850)).await;
            let _ = this.update_in(cx, |app, window, cx| {
                app.config.validating = false;
                app.config.checked_at = timestamp_now();
                app.config.duration_ms = 41;
                app.config.issue = None;
                app.config.dismissed_seq = None;
                app.config.last_good_at = timestamp_now();
                window.push_notification(
                    Notification::new()
                        .title(weir_text!("配置已验证", "Config verified"))
                        .message(weir_text!(
                            "override.json · 已热重载",
                            "override.json · hot reloaded"
                        ))
                        .autohide(true),
                    cx,
                );
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn dismiss_config_error(&mut self, cx: &mut Context<Self>) {
        self.config.dismissed_seq = Some(self.config.error_seq);
        cx.notify();
    }

    pub(crate) fn config_badge(
        &self,
        p: Palette,
        compact: bool,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let verified = self.config.verified();
        let dot = if verified { p.green } else { p.red };
        let label = format!(
            weir_text!("配置检查 · {}", "Config check · {}"),
            self.config.status_label()
        );
        let weak = cx.weak_entity();
        h_flex()
            .id("config-badge")
            .role(Role::Button)
            .aria_label(weir_text!("打开自定义配置", "Open custom config"))
            .cursor_pointer()
            .h(px(if compact { 24. } else { 26. }))
            .px(px(if compact { 8. } else { 10. }))
            .gap(px(6.))
            .items_center()
            .rounded_full()
            .border_1()
            .border_color(p.border)
            .bg(p.bg)
            .text_color(if verified { p.muted } else { p.red })
            .hover(move |style| style.bg(p.hover).text_color(p.fg))
            .on_click(move |_, window, cx| {
                let _ = weak.update(cx, |app, cx| app.open_config_sheet(window, cx));
            })
            .child(status_dot_for(dot, 5.))
            .child(
                div()
                    .font_family(MONO_FAMILY)
                    .text_size(px(if compact { 9.5 } else { 10. }))
                    .child(label),
            )
    }

    pub(crate) fn render_config_capsule(
        &self,
        compact: bool,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        let issue = self.config.issue.as_ref()?;
        if !self.config.capsule_visible() {
            return None;
        }
        let p = palette(self.dark);
        let weak_fix = cx.weak_entity();
        let weak_close = cx.weak_entity();
        let summary = format!("{} · {}", issue.location(), issue.summary);
        Some(
            h_flex()
                .max_w(px(if compact { 700. } else { 860. }))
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
                        .flex_shrink_1()
                        .min_w_0()
                        .truncate()
                        .text_size(px(11.5))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(p.fg)
                        .child(summary),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .text_size(px(11.))
                        .text_color(p.muted)
                        .when(compact, |this| {
                            this.child(weir_text!("已保留可用配置", "Working config kept"))
                        })
                        .when(!compact, |this| {
                            this.child(weir_text!(
                                "上一份可用配置仍在运行",
                                "Last working config is still running"
                            ))
                        }),
                )
                .child(div().flex_1())
                .child(
                    div()
                        .id("config-capsule-fix")
                        .role(Role::Button)
                        .aria_label(weir_text!("打开文件修复", "Open file to fix"))
                        .cursor_pointer()
                        .flex_shrink_0()
                        .h(px(26.))
                        .px(px(9.))
                        .flex()
                        .items_center()
                        .gap(px(5.))
                        .rounded(px(7.))
                        .text_size(px(11.))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(p.fg)
                        .hover(move |style| style.bg(p.hover))
                        .on_click(move |_, window, cx| {
                            let _ = weak_fix.update(cx, |app, cx| app.open_config_file(window, cx));
                        })
                        .child(
                            div()
                                .text_size(px(13.))
                                .child(Icon::new(IconName::FileText)),
                        )
                        .child(weir_text!("打开修复", "Fix in file")),
                )
                .child(
                    div()
                        .id("config-capsule-close")
                        .role(Role::Button)
                        .aria_label(weir_text!("关闭配置错误提示", "Dismiss config error"))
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
                            let _ = weak_close.update(cx, |app, cx| app.dismiss_config_error(cx));
                        })
                        .child(div().text_size(px(14.)).child(Icon::new(IconName::Close))),
                )
                .into_any_element(),
        )
    }
}

pub fn compact_runtime_path(full: &str) -> String {
    let norm = full.replace('\\', "/");
    let home = runtime_home().display().to_string().replace('\\', "/");
    let home = home.trim_end_matches('/').to_string();
    let rel = std::path::Path::new(&norm)
        .strip_prefix(&home)
        .ok()
        .map(|p| p.to_string_lossy().to_string())
        .or_else(|| {
            norm.find("/runtime/")
                .map(|ix| norm[ix + "/runtime/".len()..].to_string())
        });
    match rel {
        Some(rel) if !rel.is_empty() => format!("runtime\\{}", rel.replace('/', "\\")),
        _ => std::path::Path::new(full)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "override.json".to_string()),
    }
}

fn status_dot_for(color: Hsla, size: f32) -> impl IntoElement {
    gpui_kit::component::badge::Badge::new()
        .dot()
        .color(color)
        .child(div().size(px(size)))
}

fn sans_title(text: impl Into<SharedString>, size: f32, color: Hsla) -> Div {
    crate::widgets::sans_title(text, size, color)
}

fn caps_label(text: impl Into<SharedString>, p: Palette) -> Div {
    crate::widgets::caps_label(text, p)
}
