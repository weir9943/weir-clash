use gpui_kit::component::{
    Disableable as _, IconName, Placement, Sizable as _, WindowExt as _,
    button::{Button, ButtonVariants as _},
    dialog::DialogEntrance,
    h_flex,
    scroll::ScrollableElement as _,
    switch::Switch,
    v_flex,
};
use gpui_kit::*;
use weir_contract::autostart::AutostartMode;
use weir_contract::{AgentControl, weir_text};

use crate::app::{WeirApp, is_compact};
use crate::prefs::UpdateChannel;
use crate::theme::{MONO_FAMILY, Palette, palette};
use crate::widgets::{caps_label, flat_card, sans_title, segmented_control, status_dot};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TunServiceAction {
    Install,
    Uninstall,
    Upgrade,
}

fn setting_row(
    label: &'static str,
    description: String,
    p: Palette,
    compact: bool,
    control: impl IntoElement,
) -> impl IntoElement {
    h_flex()
        .w_full()
        .items_center()
        .justify_between()
        .gap(px(14.))
        .min_h(px(if compact { 48. } else { 45. }))
        .py(px(if compact { 5. } else { 4. }))
        .px(px(if compact { 14. } else { 16. }))
        .child(
            v_flex()
                .flex_1()
                .min_w_0()
                .gap(px(2.))
                .child(
                    div()
                        .text_size(px(13.))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(p.fg)
                        .child(label),
                )
                .child(
                    div()
                        .text_size(px(11.))
                        .line_height(px(15.))
                        .text_color(p.muted)
                        .child(description),
                ),
        )
        .child(div().flex_shrink_0().child(control))
}

fn static_value(value: String, p: Palette) -> impl IntoElement {
    div()
        .font_family(MONO_FAMILY)
        .text_size(px(10.5))
        .line_height(px(14.))
        .text_right()
        .text_color(p.muted)
        .child(value)
}

fn dot_value(dot: Hsla, value: String, p: Palette) -> impl IntoElement {
    h_flex()
        .items_center()
        .gap(px(6.))
        .child(status_dot(dot, 5.))
        .child(
            div()
                .font_family(MONO_FAMILY)
                .text_size(px(11.))
                .text_color(p.fg)
                .child(value),
        )
}

fn row_divider(p: Palette) -> Div {
    div().w_full().h(px(1.)).bg(p.border)
}

fn toggle(id: &'static str, checked: bool, cx: &mut Context<WeirApp>, key: &'static str) -> Switch {
    let weak = cx.weak_entity();
    Switch::new(id)
        .checked(checked)
        .on_change(move |next, _window, cx| {
            let _ = weak.update(cx, |app, cx| {
                app.toggle_setting(key, *next, cx);
            });
        })
}

impl WeirApp {
    fn settings_card(&self, p: Palette) -> Div {
        flat_card(p).w_full()
    }

    fn section(label: &'static str, card: impl IntoElement, p: Palette) -> impl IntoElement {
        v_flex()
            .w_full()
            .gap(px(5.))
            .child(caps_label(label, p))
            .child(card)
    }

    /// One-line TUN service status used by both the settings row and the sheet.
    pub(crate) fn tun_service_summary(&self) -> String {
        if self.mock_mode {
            return weir_text!("演示预览", "Demo preview").to_string();
        }
        let Some(snapshot) = self.supervisor.as_ref() else {
            return weir_text!("后台核心离线", "Background core offline").to_string();
        };
        let tun = &snapshot.tun;
        if !tun.installed {
            weir_text!(
                "未安装 · 开启虚拟网卡前需安装 Weir 系统服务（需管理员授权）",
                "Not installed · install the Weir system service before enabling the virtual adapter (admin required)"
            )
            .to_string()
        } else if tun.service_upgrade_required {
            format!(
                weir_text!(
                    "需更新 · 已安装 {} 与随包 {} 不一致，点右侧更新",
                    "Update needed · installed {} differs from bundled {}; update on the right"
                ),
                if tun.service_version.is_empty() {
                    weir_text!("旧版服务", "Legacy service")
                } else {
                    tun.service_version.as_str()
                },
                if tun.bundled_service_version.is_empty() {
                    weir_text!("版本", "bundled")
                } else {
                    tun.bundled_service_version.as_str()
                }
            )
        } else if !tun.service_running {
            weir_text!(
                "已安装 · 服务未运行，请重新安装",
                "Installed · service stopped, reinstall"
            )
            .to_string()
        } else if tun.enabled {
            weir_text!("运行中 · 虚拟网卡已开启", "Running · virtual adapter on").to_string()
        } else {
            weir_text!("已安装 · 服务运行中", "Installed · service running").to_string()
        }
    }

    /// Explicit UAC pre-flight dialog. The user must confirm here, then clicks
    /// "Yes" on the Windows secure-desktop UAC prompt personally.
    pub(crate) fn open_tun_confirm_dialog(
        &mut self,
        action: TunServiceAction,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let p = palette(self.dark);
        let weak_continue = cx.weak_entity();
        let (title, intro, lines): (&'static str, &'static str, Vec<&'static str>) = match action {
            TunServiceAction::Install => (
                weir_text!(
                    "安装虚拟网卡 (TUN) 服务",
                    "Install virtual adapter (TUN) service"
                ),
                weir_text!(
                    "Weir 将注册独立命名的 Windows 系统服务 weir_tun_service，不会触碰已有的 Clash Verge 服务。",
                    "Weir registers a dedicated Windows service, weir_tun_service, without touching existing Clash Verge services."
                ),
                vec![
                    weir_text!(
                        "1. 点击下方“继续并授权”，Windows 会弹出管理员授权（UAC）窗口。",
                        "1. Click \"Continue and authorize\"; Windows then shows a UAC prompt."
                    ),
                    weir_text!(
                        "2. 请由您本人核对窗口中的 “Weir TUN Service” 并点击“是”；点击“否”不会做任何更改。",
                        "2. Verify \"Weir TUN Service\" in the prompt yourself and click Yes; No changes nothing."
                    ),
                    weir_text!(
                        "3. 服务仅在 TUN 开启期间以系统权限运行 weir-mihomo.exe，关闭即归还普通权限。",
                        "3. The service only runs weir-mihomo.exe elevated while TUN is on, and drops privileges when TUN turns off."
                    ),
                ],
            ),
            TunServiceAction::Uninstall => (
                weir_text!(
                    "卸载虚拟网卡 (TUN) 服务",
                    "Uninstall virtual adapter (TUN) service"
                ),
                weir_text!(
                    "先关闭虚拟网卡并恢复普通权限核心，再请求管理员授权卸载。",
                    "Turns off the virtual adapter and restores the normal core, then requests admin rights to uninstall."
                ),
                vec![
                    weir_text!(
                        "1. 点击下方“继续并授权”后，如果虚拟网卡正在开启会先被安全关闭。",
                        "1. Click \"Continue and authorize\"; if the virtual adapter is on, it is safely turned off first."
                    ),
                    weir_text!(
                        "2. Windows 随后弹出管理员授权（UAC）窗口，请由您本人点击“是”。",
                        "2. Windows then shows a UAC prompt; click Yes yourself."
                    ),
                    weir_text!(
                        "3. 卸载会移除 weir_tun_service 及其内核与防火墙规则，不影响已有 Clash Verge 服务。",
                        "3. Removal stops and deletes weir_tun_service with its kernel and firewall rules, without touching Clash Verge services."
                    ),
                ],
            ),
            TunServiceAction::Upgrade => (
                weir_text!(
                    "更新虚拟网卡 (TUN) 服务",
                    "Update virtual adapter (TUN) service"
                ),
                weir_text!(
                    "将旧版服务平滑替换为随包新版本，并保留当前配置。",
                    "Smoothly replaces the installed service with the bundled version and keeps current settings."
                ),
                vec![
                    weir_text!(
                        "1. 若虚拟网卡正在开启，会先被安全关闭，避免替换期间断流。",
                        "1. If the virtual adapter is on, it is safely turned off first to avoid drops during replacement."
                    ),
                    weir_text!(
                        "2. 点击“继续并授权”后，Windows 会弹出一次管理员授权（UAC）窗口，请由您本人点击“是”。",
                        "2. Click \"Continue and authorize\"; Windows shows one UAC prompt, where you click Yes yourself."
                    ),
                    weir_text!(
                        "3. 更新完成后服务会自动重新就绪，再开启 TUN 即可恢复接管。",
                        "3. The service is ready again once updated; turn TUN back on to resume takeover."
                    ),
                ],
            ),
        };
        window.open_dialog(cx, move |dialog, window, _| {
            let weak = weak_continue.clone();
            let lines = lines.clone();
            let p = p;
            let dialog_w = 488.0_f32
                .min(window.viewport_size().width.as_f32() - 48.0)
                .max(320.0);
            dialog
                .close_button(false)
                .w(px(dialog_w))
                .centered()
                .entrance(DialogEntrance::FadeSlide)
                .overlay_closable(true)
                .title(sans_title(title, 20., p.fg))
                .content(move |content, _window, _cx| {
                    let weak = weak.clone();
                    content.child(
                        v_flex()
                            .w_full()
                            .gap(px(10.))
                            .pb(px(6.))
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .line_height(px(19.))
                                    .text_color(p.fg)
                                    .child(intro),
                            )
                            .children(lines.iter().map(|line| {
                                div()
                                    .text_size(px(11.5))
                                    .line_height(px(18.))
                                    .text_color(p.muted)
                                    .child(*line)
                            }))
                            .child(
                                h_flex()
                                    .w_full()
                                    .justify_end()
                                    .gap(px(8.))
                                    .pt(px(8.))
                                    .child(
                                        Button::new("tun-confirm-cancel")
                                            .small()
                                            .ghost()
                                            .label(weir_text!("取消", "Cancel"))
                                            .on_click(|_, window, cx| window.close_dialog(cx)),
                                    )
                                    .child(
                                        Button::new("tun-confirm-continue")
                                            .small()
                                            .primary()
                                            .label(weir_text!(
                                                "继续并授权",
                                                "Continue and authorize"
                                            ))
                                            .on_click(move |_, window, cx| {
                                                window.close_dialog(cx);
                                                let _ = weak.update(cx, |app, cx| match action {
                                                    TunServiceAction::Install => {
                                                        app.begin_install_tun(cx)
                                                    }
                                                    TunServiceAction::Uninstall => {
                                                        app.begin_uninstall_tun(cx)
                                                    }
                                                    TunServiceAction::Upgrade => {
                                                        app.begin_update_tun(cx)
                                                    }
                                                });
                                            }),
                                    ),
                            ),
                    )
                })
        });
    }

    /// Right-hand sheet: everything that is not daily-use lives here.
    pub(crate) fn open_advanced_sheet(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let weak = cx.weak_entity();
        window.open_sheet_at(Placement::Right, cx, move |sheet, _, cx| {
            let Some(entity) = weak.upgrade() else {
                return sheet;
            };
            let app = entity.read(cx);
            let p = palette(app.dark);
            let compact = false;
            let weak_agent = weak.clone();
            let weak_track = weak.clone();

            let verified = app.config.verified();
            let preflight_dot = if verified { p.green } else { p.red };
            let short_time = app
                .config
                .checked_at
                .split(' ')
                .nth(1)
                .unwrap_or(&app.config.checked_at);
            let preflight_status = if verified {
                if short_time.is_empty() || !app.config.core_running {
                    weir_text!("已验证", "Verified").to_string()
                } else {
                    format!(weir_text!("已验证 · {}", "Verified · {}"), short_time)
                }
            } else if let Some(issue) = &app.config.issue {
                format!(
                    weir_text!("已拒绝 · {}:{}", "Rejected · {}:{}"),
                    issue.line, issue.column
                )
            } else {
                weir_text!("已拒绝", "Rejected").to_string()
            };

            let runtime_state = if app.mock_mode {
                dot_value(
                    p.faint,
                    weir_text!("演示预览", "Demo preview").to_string(),
                    p,
                )
                .into_any_element()
            } else if app.config.core_running {
                dot_value(
                    p.green,
                    format!(weir_text!("运行中 · {}", "Running · {}"), app.config.slot),
                    p,
                )
                .into_any_element()
            } else if app.supervisor.is_some() {
                dot_value(p.faint, weir_text!("已暂停", "Paused").to_string(), p).into_any_element()
            } else {
                dot_value(p.faint, weir_text!("离线", "Offline").to_string(), p).into_any_element()
            };

            let boot_summary = crate::update::boot_guard_summary();
            // Keep in sync with update::boot_guard_summary()'s healthy prefix.
            let boot_dot = if boot_summary.starts_with(weir_text!("运行正常", "Running fine")) {
                p.green
            } else {
                p.amber
            };
            let tun = app.supervisor.as_ref().map(|snapshot| snapshot.tun.clone());
            let tun_state_text = if app.mock_mode {
                weir_text!("演示预览", "Demo preview").to_string()
            } else {
                match tun.as_ref() {
                    None => weir_text!("后台核心离线", "Background core offline").to_string(),
                    Some(info) if !info.installed => {
                        weir_text!("未安装", "Not installed").to_string()
                    }
                    Some(info) if !info.service_running => {
                        weir_text!("已安装 · 服务未运行", "Installed · service stopped").to_string()
                    }
                    Some(info) if info.enabled => {
                        weir_text!("运行中 · 虚拟网卡已开启", "Running · virtual adapter on")
                            .to_string()
                    }
                    Some(_) => weir_text!("已安装 · 运行中", "Installed · running").to_string(),
                }
            };
            let wintun_detail = tun
                .as_ref()
                .map(|info| info.wintun_detail.clone())
                .filter(|detail| !detail.is_empty())
                .unwrap_or_else(|| weir_text!("尚未自检", "Not checked yet").to_string());

            let detail_row = |label: &'static str, control: AnyElement| {
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap(px(12.))
                    .min_h(px(34.))
                    .py(px(3.))
                    .child(
                        div()
                            .flex_shrink_0()
                            .text_size(px(12.))
                            .text_color(p.muted)
                            .child(label),
                    )
                    .child(control)
            };

            sheet
                .size(px(420.))
                .title(sans_title(weir_text!("高级与开发者", "Advanced & developer"), 24., p.fg))
                .child(
                    v_flex()
                        .size_full()
                        .gap(px(10.))
                        .pt(px(2.))
                        .child(
                            v_flex()
                                .w_full()
                                .gap(px(2.))
                                .child(
                                    h_flex()
                                        .w_full()
                                        .items_center()
                                        .justify_between()
                                        .child(caps_label(weir_text!("后台核心状态", "Core status"), p))
                                        .child(status_dot(
                                            if app.config.core_running {
                                                p.green
                                            } else {
                                                p.faint
                                            },
                                            5.,
                                        )),
                                )
                                .child(detail_row(weir_text!("运行状态", "Runtime"), runtime_state))
                                .child(detail_row(
                                    weir_text!("核心版本", "Core version"),
                                    static_value(
                                        if app.config.core_label.is_empty() {
                                            "—".to_string()
                                        } else {
                                            app.config.core_label.clone()
                                        },
                                        p,
                                    )
                                    .into_any_element(),
                                ))
                                .child(detail_row(
                                    weir_text!("本地代理", "Local proxy"),
                                    static_value(app.config.local_proxy.clone(), p).into_any_element(),
                                ))
                                .child(detail_row(
                                    weir_text!("配置检查", "Config check"),
                                    dot_value(preflight_dot, preflight_status, p).into_any_element(),
                                ))
                                .child(detail_row(
                                    weir_text!("虚拟网卡服务", "Virtual adapter service"),
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .text_right()
                                        .text_size(px(11.))
                                        .text_color(p.muted)
                                        .child(tun_state_text)
                                        .into_any_element(),
                                ))
                                .child(detail_row(
                                    weir_text!("驱动自检", "Driver check"),
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .text_right()
                                        .text_size(px(10.5))
                                        .text_color(p.muted)
                                        .truncate()
                                        .child(wintun_detail)
                                        .into_any_element(),
                                )),
                        )
                        .child(row_divider(p))
                        .child(
                            v_flex()
                                .w_full()
                                .gap(px(8.))
                                .child(
                                    h_flex()
                                        .w_full()
                                        .items_center()
                                        .justify_between()
                                        .gap(px(10.))
                                        .child(
                                            v_flex()
                                                .flex_1()
                                                .min_w_0()
                                                .gap(px(2.))
                                                .child(
                                                    div()
                                                        .text_size(px(15.))
                                                        .font_weight(FontWeight::MEDIUM)
                                                        .text_color(p.fg)
                                                        .child(weir_text!("Agent 接管权限", "Agent control"))
                                                )
                                                .child(
                                                    div()
                                                        .text_size(px(11.))
                                                        .text_color(p.muted)
                                                        .child(weir_text!(
                                                            "供命令行与 MCP 调用；写入操作需要“完全”权限。",
                                                            "Used by the CLI and MCP; write operations require Full access."
                                                        )),
                                                ),
                                        )
                                        .child(segmented_control(
                                            "advanced-agent-control",
                                            vec![
                                                (weir_text!("关闭", "Off"), AgentControl::Off),
                                                (weir_text!("只读", "Read-only"), AgentControl::ReadOnly),
                                                (weir_text!("完全", "Full"), AgentControl::Full),
                                            ],
                                            app.settings.agent_control,
                                            p,
                                            move |control, _window, cx| {
                                                let _ = weak_agent.update(cx, |app, cx| {
                                                    app.set_agent_control(control, cx)
                                                });
                                            },
                                        )),
                                ),
                        )
                        .child(row_divider(p))
                        .child(
                            v_flex()
                                .w_full()
                                .gap(px(8.))
                                .child(
                                    h_flex()
                                        .w_full()
                                        .items_center()
                                        .justify_between()
                                        .child(
                                            div()
                                                .text_size(px(13.))
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(p.fg)
                                                .child(weir_text!("启动防护", "Boot guard")),
                                        )
                                        .child(dot_value(boot_dot, boot_summary, p)),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.))
                                        .text_color(p.muted)
                                        .child(weir_text!(
                                            "新版稳定运行 15 秒后确认健康；早退三次自动回滚并屏蔽该版本。",
                                            "A release is confirmed healthy after 15s; three early exits roll back and block that version."
                                        )),
                                ),
                        )
                        .child(row_divider(p))
                        .child(
                            h_flex()
                                .w_full()
                                .items_center()
                                .justify_between()
                                .gap(px(10.))
                                .child(
                                    v_flex()
                                        .flex_1()
                                        .min_w_0()
                                        .gap(px(2.))
                                        .child(
                                            div()
                                                .text_size(px(13.))
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(p.fg)
                                                .child(weir_text!("更新通道", "Update channel")),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(11.))
                                                .text_color(p.muted)
                                                .child(weir_text!(
                                                    "正式版来自 vX.Y.Z 正式标签；预览版仅在你显式切换后拉取 vX.Y.Z-preview.N 预发布版，同样强制 Minisign 验签。",
                                                    "Stable comes from vX.Y.Z stable tags; Preview only fetches vX.Y.Z-preview.N prereleases after you opt in, with the same Minisign verification."
                                                )),
                                        ),
                                )
                                .child(segmented_control(
                                    "advanced-update-track",
                                    vec![
                                        (weir_text!("正式版", "Stable"), UpdateChannel::Stable),
                                        (weir_text!("预览版", "Preview"), UpdateChannel::Preview),
                                    ],
                                    app.settings.update_channel,
                                    p,
                                    move |channel, _window, cx| {
                                        let _ = weak_track.update(cx, |app, cx| {
                                            app.set_update_channel(channel, cx)
                                        });
                                    },
                                )),
                        )
                        .child(row_divider(p))
                        .child({
                            let weak_motion = weak.clone();
                            let checked = app.settings.reduce_motion;
                            setting_row(
                                weir_text!("减少动效", "Reduce motion"),
                                weir_text!(
                                    "冻结同心点阵推进与非必要动画；低配设备更安静。",
                                    "Freezes concentric-dot phase motion and non-essential animation; quieter on low-end devices."
                                )
                                .to_string(),
                                p,
                                compact,
                                Switch::new("advanced-reduce-motion")
                                    .checked(checked)
                                    .label(weir_text!("减少动效", "Reduce motion"))
                                    .on_change(move |next, _window, cx| {
                                        let _ = weak_motion.update(cx, |app, cx| {
                                            app.toggle_setting("reduce_motion", *next, cx);
                                        });
                                    }),
                            )
                        })
                        .child(div().w_full().h(px(1.)).bg(p.border))
                        .child(
                            div()
                                .text_size(px(11.))
                                .text_color(p.muted)
                                .child(weir_text!(
                                    "这些选项面向高级用户与自动化排查，日常使用无需调整。",
                                    "These options target power users and automated troubleshooting; daily use needs no changes."
                                )),
                        ),
                )
        });
    }

    pub(crate) fn render_settings(
        &self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let p = palette(self.dark);
        let compact = is_compact(window);
        let pad_x = if compact { 24. } else { 36. };
        let weak_theme = cx.weak_entity();
        let weak_autostart = cx.weak_entity();
        let weak_config = cx.weak_entity();
        let weak_update = cx.weak_entity();
        let weak_diag = cx.weak_entity();
        let weak_advanced = cx.weak_entity();
        let weak_tun_button = cx.weak_entity();
        let weak_console = cx.weak_entity();
        let weak_about = cx.weak_entity();
        let weak_subs = cx.weak_entity();
        let weak_whitelist = cx.weak_entity();

        let appearance = self
            .settings_card(p)
            .child(setting_row(
                weir_text!("外观主题", "Theme"),
                weir_text!(
                    "纸白是明亮的画廊白；墨黑是其沉静的深色反转。",
                    "Paper is a bright gallery white; Ink is its calm dark inverse."
                )
                .to_string(),
                p,
                compact,
                segmented_control(
                    "settings-theme",
                    vec![
                        (weir_text!("纸白", "Paper"), false),
                        (weir_text!("墨黑", "Ink"), true),
                    ],
                    self.dark,
                    p,
                    move |dark, window, cx| {
                        let _ = weak_theme.update(cx, |app, cx| app.set_dark(dark, window, cx));
                    },
                ),
            ))
            .child(row_divider(p))
            .child(setting_row(
                weir_text!("开机自启", "Launch at login"),
                weir_text!(
                    "随当前 Windows 用户登录自动启动 Weir。",
                    "Start Weir automatically when the current Windows user signs in."
                )
                .to_string(),
                p,
                compact,
                segmented_control(
                    "settings-autostart-mode",
                    vec![
                        (weir_text!("关闭", "Off"), AutostartMode::Off),
                        (weir_text!("标准免 UAC", "Standard"), AutostartMode::User),
                        (
                            weir_text!("极速授权 UAC", "Fast (UAC)"),
                            AutostartMode::Elevated,
                        ),
                    ],
                    self.settings.autostart_mode,
                    p,
                    move |mode, window, cx| {
                        let _ = weak_autostart
                            .update(cx, |app, cx| app.set_autostart_mode(mode, window, cx));
                    },
                ),
            ))
            .child(row_divider(p))
            .child(setting_row(
                weir_text!("启动时最小化", "Start minimized"),
                weir_text!(
                    "随系统启动时先最小化到托盘，不打断当前工作。",
                    "Minimize to the tray on login so startup never interrupts your work."
                )
                .to_string(),
                p,
                compact,
                toggle(
                    "settings-start-minimized",
                    self.settings.start_minimized,
                    cx,
                    "start_minimized",
                ),
            ))
            .child(row_divider(p))
            .child(setting_row(
                weir_text!("自动更新", "Auto update"),
                weir_text!(
                    "自动检查并静默预热已签名的正式版本，零遥测。",
                    "Checks and silently stages signed stable releases; zero telemetry."
                )
                .to_string(),
                p,
                compact,
                segmented_control(
                    "settings-update-mode",
                    vec![
                        (weir_text!("关闭", "Off"), "off"),
                        (weir_text!("自动", "Auto"), "auto"),
                        (weir_text!("提醒", "Notify"), "notify"),
                    ],
                    match self.settings.update_mode.as_str() {
                        "off" => "off",
                        "notify" => "notify",
                        _ => "auto",
                    },
                    p,
                    move |mode, _window, cx| {
                        let _ = weak_update.update(cx, |app, cx| app.set_update_mode(mode, cx));
                    },
                ),
            ));

        let tun_installed = self
            .supervisor
            .as_ref()
            .map(|snapshot| snapshot.tun.installed)
            .unwrap_or(false);
        let tun_control: AnyElement = if self.mock_mode || self.supervisor.is_none() {
            static_value("—".to_string(), p).into_any_element()
        } else if self.tun_pending {
            Button::new("settings-tun-pending")
                .small()
                .outline()
                .h(px(28.))
                .px(px(10.))
                .rounded(px(8.))
                .label(weir_text!("处理中…", "Working…"))
                .loading(true)
                .disabled(true)
                .into_any_element()
        } else if self
            .supervisor
            .as_ref()
            .is_some_and(|snapshot| snapshot.tun.service_upgrade_required)
        {
            let weak = weak_tun_button.clone();
            Button::new("settings-upgrade-tun")
                .small()
                .primary()
                .h(px(28.))
                .px(px(10.))
                .rounded(px(8.))
                .label(weir_text!("更新服务", "Update service"))
                .on_click(move |_, window, cx| {
                    let _ = weak.update(cx, |app, cx| {
                        app.open_tun_confirm_dialog(TunServiceAction::Upgrade, window, cx);
                    });
                })
                .into_any_element()
        } else if tun_installed {
            let weak = weak_tun_button.clone();
            Button::new("settings-uninstall-tun")
                .small()
                .outline()
                .h(px(28.))
                .px(px(10.))
                .rounded(px(8.))
                .label(weir_text!("卸载服务", "Uninstall service"))
                .on_click(move |_, window, cx| {
                    let _ = weak.update(cx, |app, cx| {
                        app.open_tun_confirm_dialog(TunServiceAction::Uninstall, window, cx);
                    });
                })
                .into_any_element()
        } else {
            let weak = weak_tun_button.clone();
            Button::new("settings-install-tun")
                .small()
                .outline()
                .h(px(28.))
                .px(px(10.))
                .rounded(px(8.))
                .label(weir_text!("安装服务", "Install service"))
                .on_click(move |_, window, cx| {
                    let _ = weak.update(cx, |app, cx| {
                        app.open_tun_confirm_dialog(TunServiceAction::Install, window, cx);
                    });
                })
                .into_any_element()
        };

        let mut connection = self
            .settings_card(p)
            .child(setting_row(
                weir_text!("虚拟网卡 (TUN) 服务", "Virtual adapter (TUN) service"),
                self.tun_service_summary(),
                p,
                compact,
                tun_control,
            ))
            .child(row_divider(p))
            .child(setting_row(
                weir_text!("订阅管理", "Subscriptions"),
                {
                    let subs = self.subscription_snapshot();
                    if subs.entries.is_empty() {
                        weir_text!(
                            "粘贴订阅链接或导入本地 YAML；支持多订阅与流量、到期日展示。",
                            "Paste a subscription URL or import local YAML; supports multiple entries with usage and expiry."
                        )
                        .to_string()
                    } else {
                        format!(
                            weir_text!("{} 个订阅 · {}", "{} subscriptions · {}"),
                            subs.entries.len(),
                            subs.entries
                                .iter()
                                .find(|entry| entry.active)
                                .map(|entry| entry.name.clone())
                                .unwrap_or_else(|| {
                                    weir_text!("未选择", "None selected").to_string()
                                })
                        )
                    }
                },
                p,
                compact,
                Button::new("settings-subscriptions")
                    .small()
                    .outline()
                    .h(px(28.))
                    .px(px(10.))
                    .rounded(px(8.))
                    .icon(IconName::FileText)
                    .label(weir_text!("管理订阅", "Manage subscriptions"))
                    .on_click(move |_, window, cx| {
                        let _ = weak_subs.update(cx, |app, cx| {
                            app.open_subscription_sheet(window, cx);
                        });
                    }),
            ))
            .child(row_divider(p))
            .child(setting_row(
                weir_text!("分应用代理（白名单）", "Per-app proxy (whitelist)"),
                {
                    let wl = self.current_whitelist();
                    if wl.enabled && !wl.apps.is_empty() {
                        format!(
                            weir_text!(
                                "已启用 · {} 个应用 · 仅虚拟网卡 (TUN) 模式下生效",
                                "Enabled · {} apps · TUN mode only"
                            ),
                            wl.apps.len()
                        )
                    } else {
                        weir_text!(
                            "仅所选应用走代理，其余直连；仅在虚拟网卡 (TUN) 模式下生效。",
                            "Only selected apps use the proxy, everything else goes direct; TUN mode only."
                        )
                        .to_string()
                    }
                },
                p,
                compact,
                Button::new("settings-app-whitelist")
                    .small()
                    .outline()
                    .h(px(28.))
                    .px(px(10.))
                    .rounded(px(8.))
                    .label(weir_text!("配置应用", "Configure apps"))
                    .on_click(move |_, window, cx| {
                        let _ = weak_whitelist.update(cx, |app, cx| {
                            app.open_whitelist_sheet(window, cx);
                        });
                    }),
            ))
            .child(row_divider(p))
            .child(setting_row(
                weir_text!("自定义配置", "Custom config"),
                weir_text!(
                    "DNS、Fake-IP、规则与虚拟网卡细节都写在 runtime\\override.json。",
                    "DNS, Fake-IP, rules, and virtual adapter details live in runtime\\override.json."
                )
                .to_string(),
                p,
                compact,
                Button::new("settings-inspect-config")
                    .small()
                    .outline()
                    .h(px(28.))
                    .px(px(10.))
                    .rounded(px(8.))
                    .icon(IconName::FileText)
                    .label(weir_text!("打开", "Open"))
                    .on_click(move |_, window, cx| {
                        let _ = weak_config.update(cx, |app, cx| app.open_config_sheet(window, cx));
                    }),
            ))
            .child(row_divider(p))
            .child(setting_row(
                weir_text!("导出脱敏诊断", "Export redacted diagnostics"),
                weir_text!(
                    "在本机生成脱敏诊断包，写入 runtime\\diagnostics，全程零网络。",
                    "Build a redacted diagnostics bundle locally in runtime\\diagnostics with zero network access."
                )
                .to_string(),
                p,
                compact,
                Button::new("settings-export-diagnostics")
                    .small()
                    .outline()
                    .h(px(28.))
                    .px(px(10.))
                    .rounded(px(8.))
                    .icon(IconName::FileText)
                    .label(weir_text!("导出诊断", "Export"))
                    .on_click(move |_, window, cx| {
                        let _ = weak_diag.update(cx, |app, cx| {
                            app.export_diagnostics_action(window, cx);
                        });
                    }),
            ))
            .child(row_divider(p))
            .child(setting_row(
                weir_text!("CLI 控制台", "CLI console"),
                weir_text!(
                    "按需打开纯黑终端可视化控制台：安全体检 (weir audit) 与 AI Agent 集成 (weir ai)；关闭即释放资源。",
                    "Open the all-black terminal console on demand: security audit (weir audit) and AI agent integration (weir ai); closing frees its resources."
                )
                .to_string(),
                p,
                compact,
                Button::new("settings-open-console")
                    .small()
                    .outline()
                    .h(px(28.))
                    .px(px(10.))
                    .rounded(px(8.))
                    .icon(IconName::SquareTerminal)
                    .label(weir_text!("打开控制台", "Open console"))
                    .on_click(move |_, window, cx| {
                        let _ = weak_console.update(cx, |app, cx| app.open_console(window, cx));
                    }),
            ));
        if weir_contract::build_info::IS_DEV_BUILD {
            connection = connection.child(row_divider(p)).child(setting_row(
                weir_text!(
                    "右下角反馈按钮（开发版）",
                    "Feedback button in corner (dev build)"
                ),
                weir_text!(
                    "在底部导航栏最右侧显示「!」反馈入口；可随时隐藏，稳定版不显示。",
                    "Shows a minimal \"!\" feedback trigger at the far right of the bottom bar; hide anytime, never shown in stable builds."
                )
                .to_string(),
                p,
                compact,
                toggle(
                    "settings-show-dev-bug",
                    self.settings.show_dev_bug_button,
                    cx,
                    "show_dev_bug_button",
                ),
            ));
        }

        let footer_state = if self.supervisor.is_some() {
            weir_text!("后台核心已连接", "Background core connected")
        } else if self.mock_mode {
            weir_text!("演示预览（--mock）", "Demo preview (--mock)")
        } else {
            weir_text!("后台核心离线", "Background core offline")
        };
        let footer_status = format!(
            "Weir {} · {footer_state}",
            weir_contract::build_info::DISPLAY_VERSION
        );

        div()
            .id("settings-scroll")
            .size_full()
            .overflow_y_scrollbar()
            .child(
                h_flex().w_full().justify_center().child(
                    v_flex()
                        .w_full()
                        .max_w(px(860.))
                        .px(px(pad_x))
                        .pt(px(if compact { 10. } else { 14. }))
                        .pb(px(if compact { 8. } else { 10. }))
                        .gap(px(if compact { 8. } else { 9. }))
                        .child(sans_title(
                            weir_text!("设置", "Settings"),
                            if compact { 28. } else { 36. },
                            p.fg,
                        ))
                        .child(Self::section(weir_text!("日常", "Daily"), appearance, p))
                        .child(Self::section(
                            weir_text!("连接与维护", "Connection & maintenance"),
                            connection,
                            p,
                        ))
                        .child(
                            h_flex()
                                .w_full()
                                .items_center()
                                .justify_between()
                                .pt(px(2.))
                                .child(
                                    Button::new("settings-advanced-entry")
                                        .ghost()
                                        .small()
                                        .h(px(30.))
                                        .px(px(10.))
                                        .rounded(px(8.))
                                        .icon(IconName::Settings2)
                                        .label(weir_text!("高级与开发者", "Advanced & developer"))
                                        .on_click(move |_, window, cx| {
                                            let _ = weak_advanced.update(cx, |app, cx| {
                                                app.open_advanced_sheet(window, cx);
                                            });
                                        }),
                                )
                                .child({
                                    let weak = weak_about.clone();
                                    h_flex()
                                        .id("settings-version-bar")
                                        .role(Role::Button)
                                        .aria_label(weir_text!("关于 Weir", "About Weir"))
                                        .cursor_pointer()
                                        .items_center()
                                        .gap(px(4.))
                                        .rounded(px(7.))
                                        .px(px(6.))
                                        .py(px(3.))
                                        .hover(move |style| style.bg(p.hover))
                                        .on_click(move |_, window, cx| {
                                            let _ = weak.update(cx, |app, cx| {
                                                app.open_about_dialog(window, cx);
                                            });
                                        })
                                        .child(
                                            div()
                                                .font_family(MONO_FAMILY)
                                                .text_size(px(10.5))
                                                .text_color(p.faint)
                                                .child(footer_status),
                                        )
                                        .child(
                                            div().text_size(px(12.)).text_color(p.faint).child("›"),
                                        )
                                }),
                        ),
                ),
            )
            .into_any_element()
    }
}
