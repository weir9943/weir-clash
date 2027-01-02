use gpui_kit::component::{
    Disableable as _, IconName, Placement, Sizable as _, WindowExt as _,
    button::{Button, ButtonVariants as _},
    dialog::DialogEntrance,
    h_flex,
    input::Input,
    scroll::ScrollableElement as _,
    switch::Switch,
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use weir_contract::autostart::AutostartMode;
use weir_contract::{AgentControl, weir_text};

use crate::app::{WeirApp, is_compact};
use crate::motion_polish::polished_segmented_control;
use crate::prefs::UpdateChannel;
use crate::theme::{MONO_FAMILY, Palette, palette};
use crate::widgets::{caps_label, flat_card, sans_title, status_dot};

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

    pub(crate) fn tun_service_brief(&self) -> String {
        tun_state_copy(
            self.mock_mode,
            self.supervisor.is_some(),
            self.supervisor.as_ref().map(|snapshot| &snapshot.tun),
        )
    }

    fn settings_theme_row(&self, p: Palette, compact: bool, cx: &mut Context<Self>) -> AnyElement {
        let weak = cx.weak_entity();
        setting_row(
            weir_text!("外观主题", "Theme"),
            weir_text!("纸白 · 墨黑", "Paper · Ink").to_string(),
            p,
            compact,
            polished_segmented_control(
                "settings-theme",
                vec![
                    (weir_text!("纸白", "Paper"), false),
                    (weir_text!("墨黑", "Ink"), true),
                ],
                self.dark,
                usize::from(self.dark),
                self.reduce_motion_enabled(),
                p,
                move |dark, window, cx| {
                    let _ = weak.update(cx, |app, cx| app.set_dark(dark, window, cx));
                },
            ),
        )
        .into_any_element()
    }

    fn settings_autostart_row(
        &self,
        p: Palette,
        compact: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let weak = cx.weak_entity();
        setting_row(
            weir_text!("开机自启", "Launch at login"),
            self.autostart_status_text().to_string(),
            p,
            compact,
            polished_segmented_control(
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
                match self.settings.autostart_mode {
                    AutostartMode::Off => 0,
                    AutostartMode::User => 1,
                    AutostartMode::Elevated => 2,
                },
                self.reduce_motion_enabled(),
                p,
                move |mode, window, cx| {
                    let _ = weak.update(cx, |app, cx| app.set_autostart_mode(mode, window, cx));
                },
            ),
        )
        .into_any_element()
    }

    fn settings_start_minimized_row(
        &self,
        p: Palette,
        compact: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        setting_row(
            weir_text!("启动时最小化", "Start minimized"),
            weir_text!("登录后驻留托盘", "Stay in tray at login").to_string(),
            p,
            compact,
            toggle(
                "settings-start-minimized",
                self.settings.start_minimized,
                cx,
                "start_minimized",
            ),
        )
        .into_any_element()
    }

    fn settings_update_row(&self, p: Palette, compact: bool, cx: &mut Context<Self>) -> AnyElement {
        let weak = cx.weak_entity();
        let selected_mode = match self.settings.update_mode.as_str() {
            "off" => "off",
            "auto" => "auto",
            _ => "notify",
        };
        setting_row(
            weir_text!("自动更新", "Auto update"),
            update_mode_caption(self.settings.update_channel).to_string(),
            p,
            compact,
            polished_segmented_control(
                "settings-update-mode",
                vec![
                    (weir_text!("关闭", "Off"), "off"),
                    (weir_text!("提醒后下载", "Notify & download"), "notify"),
                    (weir_text!("自动后台下载", "Auto download"), "auto"),
                ],
                selected_mode,
                match selected_mode {
                    "off" => 0,
                    "auto" => 2,
                    _ => 1,
                },
                self.reduce_motion_enabled(),
                p,
                move |mode, _window, cx| {
                    let _ = weak.update(cx, |app, cx| app.set_update_mode(mode, cx));
                },
            ),
        )
        .into_any_element()
    }

    fn settings_tun_row(&self, p: Palette, compact: bool, cx: &mut Context<Self>) -> AnyElement {
        let weak = cx.weak_entity();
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
        setting_row(
            weir_text!("虚拟网卡 (TUN) 服务", "Virtual adapter (TUN) service"),
            self.tun_service_brief(),
            p,
            compact,
            tun_control,
        )
        .into_any_element()
    }

    fn settings_ignore_external_tun_row(
        &self,
        p: Palette,
        compact: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        setting_row(
            weir_text!(
                "允许与其他虚拟网卡并存",
                "Allow coexisting with other virtual adapters"
            ),
            weir_text!(
                "跳过外部 TUN 冲突拦截与提示，由你自己管理路由表",
                "Skip external TUN conflict blocking and notices when managing routes manually"
            )
            .to_string(),
            p,
            compact,
            toggle(
                "settings-ignore-external-tun-conflict",
                self.settings.ignore_external_tun_conflict,
                cx,
                "ignore_external_tun_conflict",
            ),
        )
        .into_any_element()
    }

    fn settings_subscriptions_row(
        &self,
        p: Palette,
        compact: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let weak = cx.weak_entity();
        let subs = self.subscription_snapshot();
        let description = if subs.entries.is_empty() {
            weir_text!("粘贴链接或节点 URI", "Paste URL or node URI").to_string()
        } else {
            format!(
                weir_text!("{} 个订阅", "{} subscriptions"),
                subs.entries.len()
            )
        };
        setting_row(
            weir_text!("订阅与节点管理", "Subscriptions & nodes"),
            description,
            p,
            compact,
            Button::new("settings-subscriptions")
                .small()
                .outline()
                .h(px(28.))
                .px(px(10.))
                .rounded(px(8.))
                .icon(IconName::FileText)
                .label(weir_text!("管理", "Manage"))
                .on_click(move |_, window, cx| {
                    let _ = weak.update(cx, |app, cx| {
                        app.open_subscription_sheet(window, cx);
                    });
                }),
        )
        .into_any_element()
    }

    fn settings_whitelist_row(
        &self,
        p: Palette,
        compact: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let weak = cx.weak_entity();
        let wl = self.current_whitelist();
        let description = if wl.enabled && !wl.apps.is_empty() {
            format!(
                weir_text!("已启用 · {} 个应用", "Enabled · {} apps"),
                wl.apps.len()
            )
        } else {
            weir_text!("仅 TUN 生效", "TUN mode only").to_string()
        };
        setting_row(
            weir_text!("分应用代理（白名单）", "Per-app proxy (whitelist)"),
            description,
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
                    let _ = weak.update(cx, |app, cx| {
                        app.open_whitelist_sheet(window, cx);
                    });
                }),
        )
        .into_any_element()
    }

    fn render_settings_daily_card(
        &self,
        p: Palette,
        compact: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        self.settings_card(p)
            .child(self.settings_theme_row(p, compact, cx))
            .child(row_divider(p))
            .child(self.settings_autostart_row(p, compact, cx))
            .child(row_divider(p))
            .child(self.settings_start_minimized_row(p, compact, cx))
            .child(row_divider(p))
            .child(self.settings_update_row(p, compact, cx))
            .into_any_element()
    }

    fn render_settings_connection_card(
        &self,
        p: Palette,
        compact: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        self.settings_card(p)
            .child(self.settings_mixed_port_row(p, compact, cx))
            .child(row_divider(p))
            .child(self.settings_tun_row(p, compact, cx))
            .child(row_divider(p))
            .child(self.settings_ignore_external_tun_row(p, compact, cx))
            .child(row_divider(p))
            .child(self.settings_subscriptions_row(p, compact, cx))
            .child(row_divider(p))
            .child(self.settings_whitelist_row(p, compact, cx))
            .into_any_element()
    }

    fn settings_mixed_port_row(
        &self,
        p: Palette,
        compact: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let current = if self.config.local_proxy.is_empty() {
            format!(
                "127.0.0.1:{}",
                weir_contract::config_schema::DEFAULT_MIXED_PORT
            )
        } else {
            self.config.local_proxy.clone()
        };
        let mut description = format!(
            weir_text!(
                "当前监听 {} · 默认 17890",
                "Listening on {} · default 17890"
            ),
            current
        );
        if let Some(snapshot) = self.supervisor.as_ref() {
            if snapshot.security_degraded {
                description.push_str(" · ");
                description.push_str(weir_text!(
                    "当前磁盘不支持 NTFS 私有 ACL（TUN 需 NTFS 分区）",
                    "Current volume lacks NTFS private ACLs (TUN requires NTFS)"
                ));
            }
            if snapshot.mixed_port_fallback {
                description.push_str(" · ");
                if let Some(conflict) = snapshot.mixed_port_conflict {
                    description.push_str(&format!(
                        weir_text!(
                            "指定端口 {} 被占用，当前已回退到 {}",
                            "Requested port {} is occupied; currently using fallback {}"
                        ),
                        conflict, snapshot.mixed_port
                    ));
                } else {
                    description.push_str(&format!(
                        weir_text!(
                            "默认端口 17890 被占用，已顺延到 {}",
                            "Default port 17890 is occupied; using {}"
                        ),
                        snapshot.mixed_port
                    ));
                }
            } else if let Some(preferred) = snapshot.preferred_mixed_port {
                description.push_str(" · ");
                description.push_str(&format!(
                    weir_text!("已固定到 {}", "Fixed at {}"),
                    preferred
                ));
            }
        }
        let weak_apply = cx.weak_entity();
        let weak_reset = cx.weak_entity();
        let input = self.mixed_port_input.clone();
        let input_for_click = input.clone();
        let control = h_flex()
            .flex_shrink_0()
            .items_center()
            .gap(px(6.))
            .child(
                div().w(px(if compact { 92. } else { 108. })).child(
                    Input::new(&input)
                        .w_full()
                        .h(px(28.))
                        .aria_label(weir_text!("固定本地代理端口", "Fixed local proxy port")),
                ),
            )
            .child(
                Button::new("settings-mixed-port-apply")
                    .small()
                    .outline()
                    .h(px(28.))
                    .px(px(8.))
                    .rounded(px(8.))
                    .label(weir_text!("固定", "Fix"))
                    .on_click(move |_, _window, cx| {
                        let _ = weak_apply.update(cx, |app, cx| {
                            app.apply_preferred_mixed_port_input(input_for_click.clone(), cx);
                        });
                    }),
            )
            .child(
                Button::new("settings-mixed-port-reset")
                    .small()
                    .ghost()
                    .h(px(28.))
                    .px(px(8.))
                    .rounded(px(8.))
                    .label(weir_text!("默认", "Default"))
                    .on_click(move |_, window, cx| {
                        let _ = weak_reset.update(cx, |app, cx| {
                            app.reset_preferred_mixed_port(window, cx);
                        });
                    }),
            );
        setting_row(
            weir_text!("本地代理端口", "Local proxy port"),
            description,
            p,
            compact,
            control,
        )
        .into_any_element()
    }

    fn render_settings_footer(&self, p: Palette, cx: &mut Context<Self>) -> AnyElement {
        let weak_advanced = cx.weak_entity();
        let weak_about = cx.weak_entity();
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
        h_flex()
            .w_full()
            .flex_shrink_0()
            .items_center()
            .justify_between()
            .pt(px(1.))
            .min_h(px(32.))
            .child(
                div().flex_shrink_0().child(
                    Button::new("settings-advanced-entry")
                        .ghost()
                        .small()
                        .h(px(30.))
                        .px(px(10.))
                        .rounded(px(8.))
                        .icon(IconName::Settings2)
                        .label(weir_text!("高级与维护", "Advanced & maintenance"))
                        .on_click(move |_, window, cx| {
                            let _ = weak_advanced.update(cx, |app, cx| {
                                app.open_advanced_sheet(window, cx);
                            });
                        }),
                ),
            )
            .child(
                h_flex()
                    .id("settings-version-bar")
                    .role(Role::Button)
                    .aria_label(weir_text!("关于 Weir", "About Weir"))
                    .cursor_pointer()
                    .flex_shrink_0()
                    .items_center()
                    .gap(px(4.))
                    .rounded(px(7.))
                    .px(px(6.))
                    .py(px(3.))
                    .hover(move |style| style.bg(p.hover))
                    .on_click(move |_, window, cx| {
                        let _ = weak_about.update(cx, |app, cx| {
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
                    .child(div().text_size(px(12.)).text_color(p.faint).child("›")),
            )
            .into_any_element()
    }

    pub(crate) fn render_settings(
        &self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let p = palette(self.dark);
        let compact = is_compact(window);
        let pad_x = crate::page_layout::page_pad_x(compact);
        let daily = self.render_settings_daily_card(p, compact, cx);
        let connection = self.render_settings_connection_card(p, compact, cx);
        let footer = self.render_settings_footer(p, cx);
        let capsule_safe =
            crate::update_ui::bottom_capsule_safe_padding(self.bottom_capsule_visible());
        div()
            .id("settings-scroll")
            .size_full()
            .overflow_y_scrollbar()
            .child(
                v_flex().w_full().items_center().flex_none().child(
                    v_flex()
                        .w_full()
                        .max_w(px(crate::page_layout::PAGE_MAX_WIDTH))
                        .mx_auto()
                        .flex_shrink_0()
                        .px(px(pad_x))
                        .pt(px(if compact { 10. } else { 12. }))
                        .pb(px(16. + capsule_safe))
                        .gap(px(8.))
                        .child(sans_title(
                            weir_text!("设置", "Settings"),
                            if compact { 28. } else { 36. },
                            p.fg,
                        ))
                        .child(Self::section(weir_text!("日常", "Daily"), daily, p))
                        .child(Self::section(
                            weir_text!("连接", "Connection"),
                            connection,
                            p,
                        ))
                        .child(footer),
                ),
            )
            .into_any_element()
    }
}

pub(crate) fn update_mode_caption(channel: UpdateChannel) -> &'static str {
    match channel {
        UpdateChannel::Stable => weir_text!("正式版更新", "Stable updates"),
        UpdateChannel::Dev => weir_text!("开发版滚动更新", "Dev rolling updates"),
    }
}

/// Single source of truth for the TUN service status line shared by the main
/// settings row and the Advanced & maintenance drawer.
pub(crate) fn tun_state_copy(
    mock_mode: bool,
    online: bool,
    tun: Option<&weir_contract::TunSnapshot>,
) -> String {
    if mock_mode {
        return weir_text!("演示预览", "Demo preview").to_string();
    }
    if !online {
        return weir_text!("后台核心离线", "Core offline").to_string();
    }
    let Some(info) = tun else {
        return weir_text!("后台核心离线", "Core offline").to_string();
    };
    if !info.installed {
        return weir_text!("未安装服务", "Not installed").to_string();
    }
    if info.service_upgrade_required {
        return weir_text!("需更新服务", "Update needed").to_string();
    }
    if !info.service_running {
        return weir_text!("已安装 · 服务未运行", "Installed · stopped").to_string();
    }
    if info.enabled {
        return weir_text!("运行中 · 虚拟网卡已开启", "Running · virtual adapter on").to_string();
    }
    weir_text!("已安装 · 运行中", "Installed · Running").to_string()
}

/// Keeps the update-channel subtitle short once a result exists so it never
/// crowds the segmented control on the right.
pub(crate) fn update_channel_subtitle(status: &str, channel: UpdateChannel) -> String {
    let status = status.trim();
    if status.is_empty() {
        return match channel {
            UpdateChannel::Stable => {
                weir_text!("正式版更新 · 强制验签", "Stable updates · signed").to_string()
            }
            UpdateChannel::Dev => {
                weir_text!("开发版滚动更新 · 强制验签", "Dev rolling · signed").to_string()
            }
        };
    }
    let up_to_date_prefix = weir_text!("已是最新 · ", "Up to date · ");
    if status.starts_with(up_to_date_prefix) {
        let compact = status.replace(" · ", " ");
        return format!("{} · {}", weir_text!("强制验签", "Signed"), compact);
    }
    status.to_string()
}

fn detail_row(label: &'static str, control: AnyElement, p: Palette) -> AnyElement {
    h_flex()
        .w_full()
        .items_center()
        .justify_between()
        .gap(px(12.))
        .min_h(px(27.))
        .py(px(1.))
        .child(
            div()
                .flex_shrink_0()
                .text_size(px(11.5))
                .text_color(p.muted)
                .child(label),
        )
        .child(control)
        .into_any_element()
}

fn right_text(value: String, p: Palette) -> AnyElement {
    div()
        .flex_1()
        .min_w_0()
        .text_right()
        .text_size(px(10.5))
        .line_height(px(14.))
        .text_color(p.muted)
        .child(value)
        .into_any_element()
}

fn tool_row(label: &'static str, p: Palette, control: impl IntoElement) -> AnyElement {
    h_flex()
        .w_full()
        .items_center()
        .justify_between()
        .gap(px(10.))
        .min_h(px(34.))
        .py(px(2.))
        .child(
            div()
                .text_size(px(12.5))
                .font_weight(FontWeight::MEDIUM)
                .text_color(p.fg)
                .child(label),
        )
        .child(div().flex_shrink_0().child(control))
        .into_any_element()
}

fn switch_control(
    id: &'static str,
    checked: bool,
    key: &'static str,
    weak: WeakEntity<WeirApp>,
) -> Switch {
    Switch::new(id)
        .checked(checked)
        .on_change(move |next, _window, cx| {
            let next = *next;
            let _ = weak.update(cx, |app, cx| {
                app.toggle_setting(key, next, cx);
            });
        })
}

fn switch_row(
    label: &'static str,
    description: &'static str,
    p: Palette,
    switch: Switch,
) -> AnyElement {
    h_flex()
        .w_full()
        .items_center()
        .justify_between()
        .gap(px(10.))
        .min_h(px(34.))
        .py(px(2.))
        .child(
            v_flex()
                .flex_1()
                .min_w_0()
                .gap(px(1.))
                .child(
                    div()
                        .text_size(px(12.5))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(p.fg)
                        .child(label),
                )
                .when(!description.is_empty(), |this| {
                    this.child(
                        div()
                            .text_size(px(10.5))
                            .text_color(p.muted)
                            .child(description),
                    )
                }),
        )
        .child(switch)
        .into_any_element()
}

fn advanced_update_row(app: &WeirApp, p: Palette, weak_check: WeakEntity<WeirApp>) -> AnyElement {
    let update_subtitle = update_channel_subtitle(&app.update_status, app.settings.update_channel);
    let update_checking = app.update_checking;
    let update_check_label = if update_checking {
        weir_text!("检查中…", "Checking…")
    } else {
        weir_text!("检查更新", "Check now")
    };
    let weak_check_button = weak_check.clone();
    let weak_channel = weak_check.clone();
    let channel_control = polished_segmented_control(
        "advanced-update-channel",
        vec![
            (weir_text!("稳定版", "Stable"), UpdateChannel::Stable),
            (weir_text!("开发版", "Dev"), UpdateChannel::Dev),
        ],
        app.settings.update_channel,
        match app.settings.update_channel {
            UpdateChannel::Stable => 0,
            UpdateChannel::Dev => 1,
        },
        app.reduce_motion_enabled(),
        p,
        move |channel, _window, cx| {
            let _ = weak_channel.update(cx, |app, cx| app.set_update_channel(channel, cx));
        },
    );
    let row = h_flex()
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
                        .text_size(px(10.5))
                        .line_height(px(14.))
                        .text_color(p.muted)
                        .child(update_subtitle),
                ),
        )
        .child(
            h_flex()
                .flex_shrink_0()
                .items_center()
                .gap(px(6.))
                .child(channel_control)
                .child(
                    Button::new("advanced-check-updates")
                        .small()
                        .outline()
                        .h(px(26.))
                        .px(px(8.))
                        .rounded(px(8.))
                        .label(update_check_label)
                        .disabled(update_checking)
                        .on_click(move |_, window, cx| {
                            let _ = weak_check_button.update(cx, |app, cx| {
                                app.check_updates_now(window, cx);
                            });
                        }),
                ),
        )
        .into_any_element();

    let mut content = v_flex().w_full().gap(px(6.)).child(row);
    if let Some(entry) = app.update_ui.drawer_entry() {
        let weak_view = weak_check.clone();
        let weak_download = weak_check.clone();
        let weak_restart = weak_check.clone();
        let weak_retry = weak_check.clone();
        let weak_dismiss = weak_check.clone();
        let stage_copy = match entry.stage {
            crate::update_ui::UpdateDrawerStage::Available => format!(
                weir_text!(
                    "发现新版本 v{} · 可直接更新",
                    "New version v{} available · update now"
                ),
                entry.version
            ),
            crate::update_ui::UpdateDrawerStage::Downloading => {
                crate::update::update_downloading_status(&entry.version, None)
            }
            crate::update_ui::UpdateDrawerStage::Ready => {
                crate::update::update_ready_status(&entry.version, false)
            }
            crate::update_ui::UpdateDrawerStage::Failed => format!(
                weir_text!("下载失败 · v{}", "Download failed · v{}"),
                entry.version
            ),
        };
        let mut actions = h_flex().w_full().justify_end().flex_wrap().gap(px(6.));
        let mut has_actions = false;
        if entry.can_view() {
            has_actions = true;
            actions = actions.child(
                Button::new("advanced-update-view")
                    .small()
                    .outline()
                    .h(px(26.))
                    .px(px(8.))
                    .rounded(px(8.))
                    .label(weir_text!("查看更新", "View update"))
                    .on_click(move |_, window, cx| {
                        let _ = weak_view.update(cx, |app, cx| {
                            app.open_update_notes_from_drawer(window, cx);
                        });
                    }),
            );
        }
        if entry.can_download() {
            has_actions = true;
            actions = actions.child(
                Button::new("advanced-update-download")
                    .small()
                    .primary()
                    .h(px(26.))
                    .px(px(9.))
                    .rounded(px(8.))
                    .label(weir_text!("下载更新", "Download update"))
                    .on_click(move |_, window, cx| {
                        let _ = weak_download.update(cx, |app, cx| {
                            app.start_update_download(cx);
                        });
                        window.close_sheet(cx);
                    }),
            );
        }
        if entry.can_restart() {
            has_actions = true;
            actions = actions.child(
                Button::new("advanced-update-restart")
                    .small()
                    .primary()
                    .h(px(26.))
                    .px(px(9.))
                    .rounded(px(8.))
                    .label(weir_text!("重启更新", "Restart to update"))
                    .on_click(move |_, _window, cx| {
                        let _ = weak_restart.update(cx, |app, cx| {
                            app.apply_ready_update_and_restart(cx);
                        });
                    }),
            );
        }
        if entry.can_retry() {
            has_actions = true;
            actions = actions.child(
                Button::new("advanced-update-retry")
                    .small()
                    .primary()
                    .h(px(26.))
                    .px(px(9.))
                    .rounded(px(8.))
                    .label(weir_text!("重试下载", "Retry download"))
                    .on_click(move |_, window, cx| {
                        let _ = weak_retry.update(cx, |app, cx| {
                            app.start_update_download(cx);
                        });
                        window.close_sheet(cx);
                    }),
            );
            actions = actions.child(
                Button::new("advanced-update-dismiss")
                    .small()
                    .ghost()
                    .h(px(26.))
                    .px(px(8.))
                    .rounded(px(8.))
                    .label(weir_text!("关闭", "Close"))
                    .on_click(move |_, _window, cx| {
                        let _ = weak_dismiss.update(cx, |app, cx| {
                            app.dismiss_update_failure(cx);
                        });
                    }),
            );
        }
        let reason = entry.failure_reason.clone();
        content = content.child(
            v_flex()
                .w_full()
                .gap(px(5.))
                .rounded(px(10.))
                .border_1()
                .border_color(p.border)
                .bg(p.surface)
                .p(px(10.))
                .child(
                    div()
                        .w_full()
                        .min_w_0()
                        .text_size(px(11.5))
                        .line_height(px(16.))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(p.fg)
                        .child(stage_copy),
                )
                .when_some(reason, |this, reason| {
                    this.child(
                        div()
                            .w_full()
                            .min_w_0()
                            .text_size(px(10.5))
                            .line_height(px(14.))
                            .text_color(p.red)
                            .child(reason),
                    )
                })
                .when(has_actions, |this| this.child(actions)),
        );
    }
    content.into_any_element()
}

fn advanced_agent_row(app: &WeirApp, p: Palette, weak_agent: WeakEntity<WeirApp>) -> AnyElement {
    h_flex()
        .w_full()
        .items_center()
        .justify_between()
        .gap(px(10.))
        .child(
            v_flex()
                .flex_1()
                .min_w_0()
                .gap(px(1.))
                .child(
                    div()
                        .text_size(px(13.))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(p.fg)
                        .child(weir_text!("Agent 接管权限", "Agent control")),
                )
                .child(
                    div()
                        .text_size(px(10.5))
                        .text_color(p.muted)
                        .child(weir_text!(
                            "供 CLI 与 MCP 调用 · 写入需完全权限",
                            "Used by CLI and MCP · writes need Full"
                        )),
                ),
        )
        .child(polished_segmented_control(
            "advanced-agent-control",
            vec![
                (weir_text!("关闭", "Off"), AgentControl::Off),
                (weir_text!("只读", "Read-only"), AgentControl::ReadOnly),
                (weir_text!("完全", "Full"), AgentControl::Full),
            ],
            app.settings.agent_control,
            match app.settings.agent_control {
                AgentControl::Off => 0,
                AgentControl::ReadOnly => 1,
                AgentControl::Full => 2,
            },
            app.reduce_motion_enabled(),
            p,
            move |control, _window, cx| {
                let _ = weak_agent.update(cx, |app, cx| app.set_agent_control(control, cx));
            },
        ))
        .into_any_element()
}

fn advanced_tools(_app: &WeirApp, p: Palette, weak: &WeakEntity<WeirApp>) -> AnyElement {
    let weak_config = weak.clone();
    let weak_dir = weak.clone();
    let weak_diag = weak.clone();
    let weak_console = weak.clone();
    v_flex()
        .w_full()
        .gap(px(1.))
        .child(caps_label(weir_text!("维护工具", "Maintenance"), p))
        .child(tool_row(
            weir_text!("自定义配置", "Custom config"),
            p,
            h_flex()
                .items_center()
                .gap(px(6.))
                .child(
                    Button::new("advanced-config-open")
                        .small()
                        .outline()
                        .h(px(26.))
                        .px(px(8.))
                        .rounded(px(8.))
                        .label(weir_text!("打开配置", "Open config"))
                        .on_click(move |_, window, cx| {
                            let _ = weak_config.update(cx, |app, cx| {
                                app.open_config_sheet(window, cx);
                            });
                        }),
                )
                .child(
                    Button::new("advanced-config-dir")
                        .small()
                        .outline()
                        .h(px(26.))
                        .px(px(8.))
                        .rounded(px(8.))
                        .label(weir_text!("配置目录", "Config folder"))
                        .on_click(move |_, _window, cx| {
                            let _ = weak_dir.update(cx, |app, _cx| {
                                app.open_config_dir();
                            });
                        }),
                ),
        ))
        .child(tool_row(
            weir_text!("导出脱敏诊断", "Redacted diagnostics"),
            p,
            Button::new("advanced-export-diagnostics")
                .small()
                .outline()
                .h(px(26.))
                .px(px(8.))
                .rounded(px(8.))
                .label(weir_text!("导出", "Export"))
                .on_click(move |_, window, cx| {
                    let _ = weak_diag.update(cx, |app, cx| {
                        app.export_diagnostics_action(window, cx);
                    });
                }),
        ))
        .child(tool_row(
            weir_text!("CLI 控制台", "CLI console"),
            p,
            Button::new("advanced-open-console")
                .small()
                .outline()
                .h(px(26.))
                .px(px(8.))
                .rounded(px(8.))
                .label(weir_text!("打开", "Open"))
                .on_click(move |_, window, cx| {
                    let _ = weak_console.update(cx, |app, cx| {
                        app.open_console(window, cx);
                    });
                    window.close_sheet(cx);
                }),
        ))
        .into_any_element()
}

fn advanced_feedback_row(app: &WeirApp, p: Palette, weak: WeakEntity<WeirApp>) -> AnyElement {
    switch_row(
        weir_text!("右下角反馈按钮", "Corner feedback button"),
        weir_text!("底部导航「!」入口", "Bottom bar \"!\" trigger"),
        p,
        switch_control(
            "advanced-show-dev-bug",
            app.settings.show_dev_bug_button,
            "show_dev_bug_button",
            weak,
        ),
    )
}

fn advanced_motion_row(app: &WeirApp, p: Palette, weak: WeakEntity<WeirApp>) -> AnyElement {
    switch_row(
        weir_text!("减少动效", "Reduce motion"),
        weir_text!("冻结同心点阵动画", "Freezes radial motion"),
        p,
        switch_control(
            "advanced-reduce-motion",
            app.reduce_motion_enabled(),
            "reduce_motion",
            weak,
        ),
    )
}

fn advanced_core_rows(app: &WeirApp, p: Palette) -> AnyElement {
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
    let tun_state_text = tun_state_copy(
        app.mock_mode,
        app.supervisor.is_some(),
        app.supervisor.as_ref().map(|snapshot| &snapshot.tun),
    );
    let wintun_detail = tun
        .as_ref()
        .map(|info| info.wintun_detail.clone())
        .filter(|detail| !detail.is_empty())
        .unwrap_or_else(|| weir_text!("尚未自检", "Not checked yet").to_string());
    let core_label = if app.config.core_label.is_empty() {
        "—".to_string()
    } else {
        app.config.core_label.clone()
    };
    v_flex()
        .w_full()
        .gap(px(0.))
        .child(caps_label(
            weir_text!("内核与校验", "Core & verification"),
            p,
        ))
        .child(detail_row(
            weir_text!("运行状态", "Runtime"),
            runtime_state,
            p,
        ))
        .child(detail_row(
            weir_text!("内核版本", "Core version"),
            right_text(core_label, p),
            p,
        ))
        .child(detail_row(
            weir_text!("校验摘要", "Verification"),
            dot_value(preflight_dot, preflight_status, p).into_any_element(),
            p,
        ))
        .child(detail_row(
            weir_text!("本地代理", "Local proxy"),
            right_text(app.config.local_proxy.clone(), p),
            p,
        ))
        .child(detail_row(
            weir_text!("虚拟网卡服务", "Virtual adapter service"),
            right_text(tun_state_text, p),
            p,
        ))
        .child(detail_row(
            weir_text!("驱动自检", "Driver check"),
            right_text(wintun_detail, p),
            p,
        ))
        .child(detail_row(
            weir_text!("启动防护", "Boot guard"),
            dot_value(boot_dot, boot_summary, p).into_any_element(),
            p,
        ))
        .into_any_element()
}

impl WeirApp {
    pub(crate) fn on_advanced_sheet_closed(&mut self, cx: &mut Context<Self>) {
        if self.update_ui.on_advanced_sheet_closed() {
            self.update_available = self
                .update_ui
                .current_available_version()
                .map(str::to_string);
            cx.notify();
        }
    }

    /// Right-hand sheet: low-frequency maintenance lives here.
    pub(crate) fn open_advanced_sheet(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.ensure_autostart_probe(cx);
        let weak = cx.weak_entity();
        let motion_seq = self.next_drawer_motion_seq();
        let reduce_motion = self.reduce_motion_enabled();
        window.open_sheet_at(Placement::Right, cx, move |sheet, _, cx| {
            let Some(entity) = weak.upgrade() else {
                return sheet;
            };
            let app = entity.read(cx);
            let p = palette(app.dark);
            let weak_check = weak.clone();
            let weak_close = weak.clone();
            let weak_notes = weak.clone();
            let weak_rollback = weak.clone();
            let weak_agent = weak.clone();
            let weak_motion = weak.clone();
            let weak_feedback = weak.clone();
            let mut body = v_flex().size_full().gap(px(6.)).pt(px(2.));
            body = body.child(advanced_update_row(app, p, weak_check));
            body = body.child(row_divider(p));
            body = body.child(app.render_advanced_update_notes(p, weak_notes));
            if let Some(rollback) = app.render_advanced_rollback(p, weak_rollback) {
                body = body.child(row_divider(p));
                body = body.child(rollback);
            }
            body = body.child(row_divider(p));
            body = body.child(advanced_agent_row(app, p, weak_agent));
            body = body.child(row_divider(p));
            body = body.child(app.render_uwp_panel(weak.clone()));
            body = body.child(row_divider(p));
            body = body.child(advanced_tools(app, p, &weak));
            if weir_contract::build_info::FEEDBACK_ENABLED {
                body = body.child(row_divider(p));
                body = body.child(advanced_feedback_row(app, p, weak_feedback));
            }
            body = body.child(row_divider(p));
            body = body.child(advanced_motion_row(app, p, weak_motion));
            body = body.child(row_divider(p));
            body = body.child(advanced_core_rows(app, p));
            sheet
                .size(px(440.))
                .title(sans_title(
                    weir_text!("高级与维护", "Advanced & maintenance"),
                    24.,
                    p.fg,
                ))
                .overlay_closable(true)
                .on_close(move |_, _, cx| {
                    let _ = weak_close.update(cx, |app, cx| {
                        app.on_advanced_sheet_closed(cx);
                    });
                })
                .child(crate::motion_polish::settle_div(
                    body,
                    ("weir-drawer-enter", motion_seq),
                    crate::motion_polish::DRAWER_MS,
                    reduce_motion,
                ))
        });
    }
}

#[cfg(test)]
mod tests {
    use super::{tun_state_copy, update_channel_subtitle, update_mode_caption};
    use crate::prefs::UpdateChannel;
    use weir_contract::{TunSnapshot, weir_text};

    #[test]
    fn auto_update_caption_is_channel_aware() {
        assert_eq!(
            update_mode_caption(UpdateChannel::Stable),
            weir_text!("正式版更新", "Stable updates")
        );
        assert_eq!(
            update_mode_caption(UpdateChannel::Dev),
            weir_text!("开发版滚动更新", "Dev rolling updates")
        );
    }

    #[test]
    fn tun_status_copy_is_shared_and_uses_installed_running_wording() {
        let mut tun = TunSnapshot {
            installed: true,
            service_running: true,
            ..TunSnapshot::default()
        };
        assert_eq!(
            tun_state_copy(false, true, Some(&tun)),
            weir_text!("已安装 · 运行中", "Installed · Running")
        );
        tun.enabled = true;
        assert_eq!(
            tun_state_copy(false, true, Some(&tun)),
            weir_text!("运行中 · 虚拟网卡已开启", "Running · virtual adapter on")
        );
        tun.enabled = false;
        tun.service_running = false;
        assert_eq!(
            tun_state_copy(false, true, Some(&tun)),
            weir_text!("已安装 · 服务未运行", "Installed · stopped")
        );
        let mut upgrade = TunSnapshot {
            installed: true,
            service_running: true,
            service_upgrade_required: true,
            ..TunSnapshot::default()
        };
        assert_eq!(
            tun_state_copy(false, true, Some(&upgrade)),
            weir_text!("需更新服务", "Update needed")
        );
        upgrade.installed = false;
        assert_eq!(
            tun_state_copy(false, true, Some(&upgrade)),
            weir_text!("未安装服务", "Not installed")
        );
        assert_eq!(
            tun_state_copy(false, false, None),
            weir_text!("后台核心离线", "Core offline")
        );
        assert_eq!(
            tun_state_copy(true, false, None),
            weir_text!("演示预览", "Demo preview")
        );
    }

    #[test]
    fn update_channel_subtitle_stays_compact_once_a_result_exists() {
        assert_eq!(
            update_channel_subtitle("", UpdateChannel::Stable),
            weir_text!("正式版更新 · 强制验签", "Stable updates · signed")
        );
        assert_eq!(
            update_channel_subtitle("", UpdateChannel::Dev),
            weir_text!("开发版滚动更新 · 强制验签", "Dev rolling · signed")
        );
        let up_to_date = update_outcome_status(format!(
            weir_text!("已是最新 · v{}", "Up to date · v{}"),
            "0.3.0-preview.3"
        ));
        let compact = update_channel_subtitle(&up_to_date, UpdateChannel::Dev);
        assert_eq!(
            compact,
            format!(
                "{} · {}",
                weir_text!("强制验签", "Signed"),
                format!(
                    weir_text!("已是最新 v{}", "Up to date v{}"),
                    "0.3.0-preview.3"
                )
            )
        );
        assert!(!compact.contains(" / "));
        let failure =
            crate::update::update_failure_status(weir_updater::CheckErrorKind::ProxyUnavailable);
        assert_eq!(
            update_channel_subtitle(failure, UpdateChannel::Dev),
            failure
        );
        assert_eq!(
            update_channel_subtitle(weir_text!("检查中…", "Checking…"), UpdateChannel::Stable),
            weir_text!("检查中…", "Checking…")
        );
    }

    fn update_outcome_status(status: String) -> String {
        status
    }
}
