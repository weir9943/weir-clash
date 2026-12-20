use gpui_kit::component::{
    Disableable as _, IconName, Sizable as _, button::Button, button::ButtonVariants as _, h_flex,
    switch::Switch, v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use weir_contract::weir_text;

use crate::app::{Page, TakeoverMemory, WeirApp, is_compact, master_pill_text};
use crate::mock::{ProxyMode, format_rate};
use crate::settings::TunServiceAction;
use crate::theme::{MONO_FAMILY, Palette, SANS_FAMILY, palette, tnum};
use crate::widgets::{
    caps_label, flat_card, latency_text, region_badge, sans_title, segmented_control, status_dot,
    tip,
};

impl WeirApp {
    fn overview_header(&self, p: Palette, compact: bool) -> impl IntoElement {
        h_flex()
            .w_full()
            .items_start()
            .justify_between()
            .child(sans_title(
                weir_text!("概览", "Overview"),
                if compact { 32. } else { 40. },
                p.fg,
            ))
    }

    fn overview_stage(
        &self,
        p: Palette,
        compact: bool,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let node = self.nodes.get(self.active_node_id);
        let latency_ms = node.and_then(|node| {
            let (latency, tested) =
                node.latency_state(self.snapshot.jitter as i32, self.test_shift());
            if tested { latency } else { None }
        });
        let has_latency = latency_ms.is_some();
        let latency_number = latency_ms
            .map(|ms| ms.to_string())
            .unwrap_or_else(|| "--".to_string());
        let node_label = node
            .map(|node| short_node_name(&node.name))
            .unwrap_or_else(|| weir_text!("暂无节点", "No node yet").to_string());
        let capsule_reserve = self.bottom_capsule_visible();
        let ring_size = match (compact, capsule_reserve) {
            (true, false) => 196.,
            (true, true) => 180.,
            (false, false) => 244.,
            (false, true) => 216.,
        };
        let tun_enabled = self.tun_enabled();
        let system_proxy_on = self.config.system_proxy_on;
        let remembered = self.takeover_memory();
        let pill_text = master_pill_text(
            self.testing_active,
            self.proxy_on,
            tun_enabled,
            system_proxy_on,
            remembered,
        );

        let ring = div()
            .id("radial-toggle")
            .role(Role::Button)
            .aria_label(pill_text)
            .cursor_pointer()
            .size(px(ring_size))
            .rounded_full()
            .active(|style| style.opacity(0.86))
            .on_click(cx.listener(|this, _, window, cx| this.toggle_core(window, cx)))
            .child(self.radial.clone());

        let pill = h_flex()
            .id("proxy-toggle-pill")
            .role(Role::Button)
            .aria_label(pill_text)
            .cursor_pointer()
            .h(px(28.))
            .px(px(12.))
            .gap(px(7.))
            .items_center()
            .rounded_full()
            .border_1()
            .border_color(p.border)
            .bg(p.bg)
            .hover(move |style| style.bg(p.hover))
            .active(|style| style.opacity(0.84))
            .on_click(cx.listener(|this, _, window, cx| this.toggle_core(window, cx)))
            .child(status_dot(
                if self.proxy_on { p.green } else { p.faint },
                5.5,
            ))
            .child(
                div()
                    .text_size(px(11.))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(if self.proxy_on { p.fg } else { p.muted })
                    .child(pill_text),
            );

        let ring_stack = v_flex()
            .absolute()
            .top_0()
            .bottom_0()
            .left_0()
            .right_0()
            .items_center()
            .justify_center()
            .gap(px(if compact { 4. } else { 8. }))
            .child(ring)
            .child(pill);

        let metric = v_flex()
            .id("overview-latency-test")
            .role(Role::Button)
            .aria_label(weir_text!("点击测速", "Click to test"))
            .cursor_pointer()
            .tooltip(tip(weir_text!("点击测速", "Click to test")))
            .on_click(cx.listener(|this, _, window, cx| this.test_active_node(window, cx)))
            .absolute()
            .left_0()
            .bottom(px(if compact { 4. } else { 8. }))
            .child(caps_label(weir_text!("当前延迟", "Latency"), p))
            .child(
                h_flex()
                    .items_end()
                    .gap(px(5.))
                    .mt(px(2.))
                    .child(
                        div()
                            .font_family(SANS_FAMILY)
                            .font_features(tnum())
                            .font_weight(FontWeight::LIGHT)
                            .text_size(px(if compact { 58. } else { 84. }))
                            .text_color(if has_latency { p.fg } else { p.muted })
                            .child(latency_number),
                    )
                    .when(has_latency, |this| {
                        this.child(
                            div()
                                .pb(px(if compact { 10. } else { 16. }))
                                .font_family(SANS_FAMILY)
                                .font_features(tnum())
                                .text_size(px(if compact { 16. } else { 19. }))
                                .text_color(p.muted)
                                .child("ms"),
                        )
                    }),
            )
            .child(
                div()
                    .max_w(px(if compact { 230. } else { 300. }))
                    .truncate()
                    .text_size(px(if compact { 11.5 } else { 12.5 }))
                    .text_color(p.muted)
                    .child(node_label),
            );

        let rate_size = if compact { 17. } else { 20. };
        let rate_value_w = if compact { 92. } else { 112. };
        let rate_block = h_flex()
            .items_center()
            .gap(px(8.))
            .child(
                div()
                    .w(px(40.))
                    .flex_shrink_0()
                    .text_left()
                    .text_size(px(11.))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(p.muted)
                    .child(weir_text!("下行", "Down")),
            )
            .child(
                div()
                    .w(px(rate_value_w))
                    .text_right()
                    .whitespace_nowrap()
                    .font_family(MONO_FAMILY)
                    .font_features(tnum())
                    .text_size(px(rate_size))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(p.fg)
                    .child(format_rate(self.snapshot.traffic_down)),
            );
        let up_block = h_flex()
            .items_center()
            .gap(px(8.))
            .child(
                div()
                    .w(px(40.))
                    .flex_shrink_0()
                    .text_left()
                    .text_size(px(11.))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(p.muted)
                    .child(weir_text!("上行", "Up")),
            )
            .child(
                div()
                    .w(px(rate_value_w))
                    .text_right()
                    .whitespace_nowrap()
                    .font_family(MONO_FAMILY)
                    .font_features(tnum())
                    .text_size(px(rate_size))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(p.muted)
                    .child(format_rate(self.snapshot.traffic_up)),
            );
        let rate_link = v_flex()
            .id("overview-rate-link")
            .role(Role::Button)
            .aria_label(weir_text!("查看流量", "View traffic"))
            .cursor_pointer()
            .tooltip(tip(weir_text!("查看流量", "View traffic")))
            .items_end()
            .gap(px(1.))
            .mt(px(1.))
            .on_click(cx.listener(|this, _, window, cx| {
                this.go_to_page(Page::Traffic, window, cx);
            }))
            .child(rate_block)
            .child(up_block);
        let config_badge = self.config_badge(p, compact, cx);

        let secondary = v_flex()
            .absolute()
            .right_0()
            .bottom(px(if compact { 5. } else { 8. }))
            .items_end()
            .gap(px(if compact { 3. } else { 4. }))
            .child(caps_label(weir_text!("实时速率", "Live rate"), p))
            .child(rate_link)
            .child(
                div()
                    .mt(px(if compact { 4. } else { 6. }))
                    .child(config_badge),
            );

        div()
            .relative()
            .w_full()
            .flex_1()
            .min_h(px(if compact { 200. } else { 230. }))
            .child(ring_stack)
            .child(metric)
            .child(secondary)
    }

    fn overview_cards(
        &self,
        p: Palette,
        compact: bool,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let node = self.nodes.get(self.active_node_id);
        let (latency, tested) = node
            .map(|node| node.latency_state(self.snapshot.jitter as i32, self.test_shift()))
            .unwrap_or((None, false));
        let latency_str = latency_text(latency, tested);
        let card_h = if compact { 82. } else { 94. };
        let card_px = if compact { 13. } else { 16. };
        let card_py = if compact { 10. } else { 12. };

        let weak_mode = cx.weak_entity();
        let mode_options = ProxyMode::ALL
            .iter()
            .map(|mode| (mode.label_zh(), *mode))
            .collect::<Vec<_>>();
        let mode_hint = match self.mode {
            ProxyMode::Rule => weir_text!("按规则分流", "Rule-based routing"),
            ProxyMode::Global => weir_text!("全部走代理", "All traffic via proxy"),
            ProxyMode::Direct => weir_text!("全部直连", "All traffic direct"),
        };

        let mode_card = flat_card(p)
            .flex_1()
            .min_w_0()
            .h(px(card_h))
            .px(px(card_px))
            .py(px(card_py))
            .child(
                v_flex()
                    .size_full()
                    .items_start()
                    .justify_between()
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .child(caps_label(weir_text!("模式切换", "Mode"), p))
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(p.faint)
                                    .child(mode_hint),
                            ),
                    )
                    .child(segmented_control(
                        "overview-mode",
                        mode_options,
                        self.mode,
                        p,
                        move |mode, _window, cx| {
                            let _ = weak_mode.update(cx, |app, cx| app.set_mode(mode, cx));
                        },
                    )),
            );

        let tun = self
            .supervisor
            .as_ref()
            .map(|snapshot| snapshot.tun.clone());
        let tun_enabled = self.tun_enabled();
        let system_proxy_on = self.config.system_proxy_on;
        let paused_memory = self.takeover_memory();
        let pending = self.tun_pending || self.core_pending;
        let card_state = takeover_card_state(system_proxy_on, tun_enabled, paused_memory);
        let paused_card = |label: &'static str,
                           switch_id: &'static str,
                           cx: &mut Context<Self>|
         -> AnyElement {
            flat_card(p)
                .flex_1()
                .min_w_0()
                .h(px(card_h))
                .px(px(card_px))
                .py(px(card_py))
                .child(
                    v_flex()
                        .size_full()
                        .justify_between()
                        .child(
                            h_flex()
                                .w_full()
                                .items_center()
                                .justify_between()
                                .child(caps_label(label, p))
                                .child(
                                    h_flex()
                                        .items_center()
                                        .gap(px(8.))
                                        .child(status_dot(p.faint, 5.5))
                                        .child(
                                            div()
                                                .id("overview-change-takeover")
                                                .role(Role::Button)
                                                .aria_label(weir_text!("更换方式", "Change method"))
                                                .cursor_pointer()
                                                .text_size(px(10.))
                                                .text_color(p.muted)
                                                .hover(move |style| style.text_color(p.fg))
                                                .on_click(cx.listener(|this, _, _window, cx| {
                                                    this.clear_paused_takeover(cx);
                                                }))
                                                .child(weir_text!("更换方式", "Change method")),
                                        ),
                                ),
                        )
                        .child(
                            h_flex()
                                .w_full()
                                .items_center()
                                .justify_between()
                                .gap(px(10.))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .truncate()
                                        .text_size(px(11.5))
                                        .text_color(p.muted)
                                        .child(weir_text!(
                                            "已随总开关暂停 · 点击上方一键恢复",
                                            "Paused with the master switch · resume above"
                                        )),
                                )
                                .child(
                                    Switch::new(switch_id)
                                        .checked(false)
                                        .disabled(true)
                                        .label(weir_text!("关", "Off")),
                                ),
                        ),
                )
                .into_any_element()
        };

        let takeover_card = match card_state {
            TakeoverCardState::Dual => {
                let system_entry = h_flex()
                    .flex_1()
                    .min_w_0()
                    .items_center()
                    .justify_between()
                    .gap(px(6.))
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .gap(px(1.))
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(p.fg)
                                    .child(weir_text!("系统代理", "System proxy")),
                            )
                            .child(
                                div()
                                    .min_w_0()
                                    .truncate()
                                    .text_size(px(10.))
                                    .text_color(p.muted)
                                    .child(weir_text!(
                                        "未接管 · 流量保持直连",
                                        "Inactive · traffic stays direct"
                                    )),
                            ),
                    )
                    .child(
                        Switch::new("overview-system-proxy")
                            .checked(false)
                            .disabled(pending)
                            .label(weir_text!("关", "Off"))
                            .on_change(cx.listener(|this, checked: &bool, window, cx| {
                                this.set_system_proxy_enabled(*checked, window, cx);
                            })),
                    );

                let (tun_sub, tun_control): (&'static str, AnyElement) = match tun.as_ref() {
                    None => (
                        if self.mock_mode {
                            weir_text!("演示预览", "Demo preview")
                        } else {
                            weir_text!("后台核心离线", "Background core offline")
                        },
                        Switch::new("overview-tun")
                            .checked(false)
                            .disabled(true)
                            .label(weir_text!("关", "Off"))
                            .into_any_element(),
                    ),
                    Some(info) if !info.installed => {
                        let weak_dialog = cx.weak_entity();
                        (
                            weir_text!("未安装 TUN 服务", "TUN service not installed"),
                            Button::new("overview-install-tun")
                                .small()
                                .outline()
                                .h(px(26.))
                                .px(px(8.))
                                .rounded(px(6.))
                                .label(weir_text!("安装服务", "Install service"))
                                .disabled(self.tun_pending)
                                .on_click(move |_, window, cx| {
                                    let _ = weak_dialog.update(cx, |app, cx| {
                                        app.open_tun_confirm_dialog(
                                            TunServiceAction::Install,
                                            window,
                                            cx,
                                        );
                                    });
                                })
                                .into_any_element(),
                        )
                    }
                    Some(info) if !info.service_running => (
                        weir_text!("服务未运行 · 请重新安装", "Service not running · reinstall"),
                        Switch::new("overview-tun")
                            .checked(false)
                            .disabled(true)
                            .label(weir_text!("关", "Off"))
                            .into_any_element(),
                    ),
                    Some(_) => (
                        weir_text!(
                            "未接管 · 点击开关开启",
                            "Inactive · flip the switch to start"
                        ),
                        Switch::new("overview-tun")
                            .checked(false)
                            .disabled(pending)
                            .label(weir_text!("关", "Off"))
                            .on_change(cx.listener(|this, checked: &bool, _window, cx| {
                                this.start_tun_enable(*checked, cx);
                            }))
                            .into_any_element(),
                    ),
                };
                let tun_entry = h_flex()
                    .flex_1()
                    .min_w_0()
                    .items_center()
                    .justify_between()
                    .gap(px(6.))
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .gap(px(1.))
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(p.fg)
                                    .child(weir_text!("虚拟网卡 (TUN)", "Virtual adapter (TUN)")),
                            )
                            .child(
                                div()
                                    .min_w_0()
                                    .truncate()
                                    .text_size(px(10.))
                                    .text_color(p.muted)
                                    .child(tun_sub),
                            ),
                    )
                    .child(tun_control);

                flat_card(p)
                    .flex_1()
                    .min_w_0()
                    .h(px(card_h))
                    .px(px(card_px))
                    .py(px(card_py))
                    .child(
                        v_flex()
                            .size_full()
                            .justify_between()
                            .child(
                                h_flex()
                                    .w_full()
                                    .items_center()
                                    .justify_between()
                                    .child(caps_label(
                                        weir_text!("流量接管", "Traffic takeover"),
                                        p,
                                    ))
                                    .child(
                                        div()
                                            .text_size(px(10.))
                                            .text_color(p.faint)
                                            .child(weir_text!("二选一接管", "Pick one mode")),
                                    ),
                            )
                            .child(
                                h_flex()
                                    .w_full()
                                    .items_center()
                                    .gap(px(8.))
                                    .child(system_entry)
                                    .child(div().w(px(1.)).h(px(26.)).bg(p.border))
                                    .child(tun_entry),
                            ),
                    )
                    .into_any_element()
            }
            TakeoverCardState::SystemProxy => {
                let desc: String = if self.supervisor.is_some() {
                    format!(
                        weir_text!("系统流量 → {}", "System traffic → {}"),
                        self.config.local_proxy
                    )
                } else {
                    weir_text!("流量经 Weir 转发", "Traffic routed through Weir").to_string()
                };
                flat_card(p)
                    .flex_1()
                    .min_w_0()
                    .h(px(card_h))
                    .px(px(card_px))
                    .py(px(card_py))
                    .child(
                        v_flex()
                            .size_full()
                            .justify_between()
                            .child(
                                h_flex()
                                    .w_full()
                                    .items_center()
                                    .justify_between()
                                    .child(caps_label(weir_text!("系统代理", "System proxy"), p))
                                    .child(status_dot(p.green, 5.5)),
                            )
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
                                            .gap(px(1.))
                                            .child(
                                                div()
                                                    .min_w_0()
                                                    .truncate()
                                                    .text_size(px(if compact {
                                                        11.5
                                                    } else {
                                                        12.5
                                                    }))
                                                    .text_color(p.muted)
                                                    .child(desc),
                                            )
                                            .child(
                                                div().text_size(px(10.)).text_color(p.faint).child(
                                                    weir_text!(
                                                        "已开启 · 关闭后可切换其它接管方式",
                                                        "On · turn off to switch takeover mode"
                                                    ),
                                                ),
                                            ),
                                    )
                                    .child(
                                        Switch::new("overview-system-proxy")
                                            .checked(true)
                                            .disabled(pending)
                                            .label(weir_text!("开", "On"))
                                            .on_change(cx.listener(
                                                |this, checked: &bool, window, cx| {
                                                    this.set_system_proxy_enabled(
                                                        *checked, window, cx,
                                                    );
                                                },
                                            )),
                                    ),
                            ),
                    )
                    .into_any_element()
            }
            TakeoverCardState::Tun => {
                let desc = weir_text!("流量经虚拟网卡转发", "Traffic routed via virtual adapter");
                flat_card(p)
                    .flex_1()
                    .min_w_0()
                    .h(px(card_h))
                    .px(px(card_px))
                    .py(px(card_py))
                    .child(
                        v_flex()
                            .size_full()
                            .justify_between()
                            .child(
                                h_flex()
                                    .w_full()
                                    .items_center()
                                    .justify_between()
                                    .child(caps_label(
                                        weir_text!("虚拟网卡 (TUN)", "Virtual adapter (TUN)"),
                                        p,
                                    ))
                                    .child(status_dot(p.green, 5.5)),
                            )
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
                                            .gap(px(1.))
                                            .child(
                                                div()
                                                    .min_w_0()
                                                    .truncate()
                                                    .text_size(px(if compact {
                                                        11.5
                                                    } else {
                                                        12.5
                                                    }))
                                                    .text_color(p.muted)
                                                    .child(desc),
                                            )
                                            .child(
                                                div().text_size(px(10.)).text_color(p.faint).child(
                                                    weir_text!(
                                                        "已开启 · 关闭后可切换其它接管方式",
                                                        "On · turn off to switch takeover mode"
                                                    ),
                                                ),
                                            ),
                                    )
                                    .child(
                                        Switch::new("overview-tun")
                                            .checked(true)
                                            .disabled(pending)
                                            .label(weir_text!("开", "On"))
                                            .on_change(cx.listener(
                                                |this, checked: &bool, _window, cx| {
                                                    this.start_tun_enable(*checked, cx);
                                                },
                                            )),
                                    ),
                            ),
                    )
                    .into_any_element()
            }
            TakeoverCardState::PausedSystemProxy => paused_card(
                weir_text!("系统代理", "System proxy"),
                "overview-system-proxy",
                cx,
            ),
            TakeoverCardState::PausedTun => paused_card(
                weir_text!("虚拟网卡 (TUN)", "Virtual adapter (TUN)"),
                "overview-tun",
                cx,
            ),
        };

        let active_id = self.active_node_id;
        let weak_sheet = cx.weak_entity();
        let node_card = match node {
            Some(node) => {
                let node_open = h_flex()
                    .id("overview-active-node-open")
                    .role(Role::Button)
                    .aria_label(weir_text!("查看节点", "View node"))
                    .cursor_pointer()
                    .tooltip(tip(weir_text!("查看节点", "View node")))
                    .flex_1()
                    .min_w_0()
                    .items_center()
                    .gap(px(12.))
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.go_to_page(Page::Proxies, window, cx);
                    }))
                    .child(region_badge(node.region.as_str(), true, p))
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .gap(px(2.))
                            .child(
                                div()
                                    .min_w_0()
                                    .truncate()
                                    .text_size(px(if compact { 13. } else { 14. }))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(p.fg)
                                    .child(node.name.clone()),
                            )
                            .child(
                                div()
                                    .min_w_0()
                                    .truncate()
                                    .text_size(px(11.))
                                    .text_color(p.muted)
                                    .child(format!(
                                        "{} · {} · {}",
                                        node.protocol, latency_str, node.group
                                    )),
                            ),
                    );
                flat_card(p)
                    .w_full()
                    .h(px(if compact { 62. } else { 74. }))
                    .px(px(card_px))
                    .child(
                        h_flex()
                            .size_full()
                            .items_center()
                            .gap(px(12.))
                            .child(node_open)
                            .child(
                                Button::new("test-active-node")
                                    .small()
                                    .outline()
                                    .h(px(30.))
                                    .px(px(10.))
                                    .rounded(px(8.))
                                    .icon(IconName::RefreshCw)
                                    .label(weir_text!("测试", "Test"))
                                    .loading(self.testing_active)
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.test_active_node(window, cx)
                                    })),
                            )
                            .child(
                                Button::new("active-node-details")
                                    .small()
                                    .ghost()
                                    .h(px(30.))
                                    .px(px(10.))
                                    .rounded(px(8.))
                                    .icon(IconName::PanelRight)
                                    .label(weir_text!("详情", "Details"))
                                    .on_click(move |_, window, cx| {
                                        let _ = weak_sheet.update(cx, |app, cx| {
                                            app.open_node_sheet(active_id, window, cx);
                                        });
                                    }),
                            ),
                    )
                    .into_any_element()
            }
            None => flat_card(p)
                .w_full()
                .h(px(if compact { 62. } else { 74. }))
                .px(px(card_px))
                .child(
                    h_flex()
                        .size_full()
                        .items_center()
                        .gap(px(12.))
                        .child(
                            v_flex()
                                .flex_1()
                                .min_w_0()
                                .gap(px(2.))
                                .child(
                                    div()
                                        .text_size(px(if compact { 13. } else { 14. }))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(p.fg)
                                        .child(weir_text!("暂无可用节点", "No nodes available")),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.))
                                        .text_color(p.muted)
                                        .child(weir_text!(
                                            "在 runtime\\profile.yaml 中添加节点与策略组，或等待后台核心返回快照。",
                                            "Add nodes and groups in runtime\\profile.yaml, or wait for a core snapshot."
                                        )),
                                ),
                        ),
                )
                .into_any_element(),
        };

        let top_cards: AnyElement = if compact && matches!(card_state, TakeoverCardState::Dual) {
            // Narrow English windows: stack the two cards so both takeover
            // entries get the full 744 px row and never wrap or overlap.
            v_flex()
                .w_full()
                .gap(px(10.))
                .child(mode_card)
                .child(takeover_card)
                .into_any_element()
        } else {
            h_flex()
                .w_full()
                .gap(px(if compact { 10. } else { 12. }))
                .child(mode_card)
                .child(takeover_card)
                .into_any_element()
        };

        v_flex()
            .w_full()
            .gap(px(if compact { 10. } else { 12. }))
            .child(top_cards)
            .child(node_card)
    }

    pub(crate) fn render_overview(
        &self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let p = palette(self.dark);
        let compact = is_compact(window);
        if self.needs_subscription_onboarding() {
            return self.render_subscription_onboarding(p, compact, cx);
        }
        let pad_x = if compact { 28. } else { 48. };

        v_flex()
            .size_full()
            .px(px(pad_x))
            .pt(px(if compact { 12. } else { 20. }))
            .pb(px(if compact { 8. } else { 12. }))
            .gap(px(if compact { 10. } else { 12. }))
            .child(self.overview_header(p, compact))
            .child(self.overview_stage(p, compact, cx))
            .child(self.overview_cards(p, compact, cx))
            .into_any_element()
    }
}

fn short_node_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        return weir_text!("暂无节点", "No node yet").to_string();
    }
    let mut chars = collapsed.chars();
    let mut out: String = chars.by_ref().take(32).collect();
    if chars.next().is_some() {
        out.push('…');
    }
    out
}

/// Overview right-card presentation: dual entry when both takeover modes are
/// off; the active single mode when on; or the remembered single mode while the
/// master switch is paused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TakeoverCardState {
    Dual,
    SystemProxy,
    Tun,
    PausedSystemProxy,
    PausedTun,
}

pub(crate) fn takeover_card_state(
    system_proxy_enabled: bool,
    tun_enabled: bool,
    paused_takeover: Option<TakeoverMemory>,
) -> TakeoverCardState {
    if tun_enabled {
        TakeoverCardState::Tun
    } else if system_proxy_enabled {
        TakeoverCardState::SystemProxy
    } else {
        match paused_takeover {
            Some(TakeoverMemory::SystemProxy) => TakeoverCardState::PausedSystemProxy,
            Some(TakeoverMemory::Tun) => TakeoverCardState::PausedTun,
            None => TakeoverCardState::Dual,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{TakeoverCardState, takeover_card_state};
    use crate::app::TakeoverMemory;

    #[test]
    fn takeover_card_is_dual_only_when_both_modes_are_off_and_no_memory() {
        assert_eq!(
            takeover_card_state(false, false, None),
            TakeoverCardState::Dual
        );
        assert_eq!(
            takeover_card_state(true, false, None),
            TakeoverCardState::SystemProxy
        );
        assert_eq!(
            takeover_card_state(false, true, None),
            TakeoverCardState::Tun
        );
    }

    #[test]
    fn takeover_card_never_renders_two_modes() {
        // Even if a corrupted snapshot reported both as on, only one takeover
        // mode card is rendered (TUN wins) and the other is hidden.
        assert_eq!(
            takeover_card_state(true, true, None),
            TakeoverCardState::Tun
        );
        assert_eq!(
            takeover_card_state(true, true, Some(TakeoverMemory::SystemProxy)),
            TakeoverCardState::Tun
        );
    }

    #[test]
    fn paused_master_switch_keeps_the_remembered_takeover_card() {
        assert_eq!(
            takeover_card_state(false, false, Some(TakeoverMemory::Tun)),
            TakeoverCardState::PausedTun
        );
        assert_eq!(
            takeover_card_state(false, false, Some(TakeoverMemory::SystemProxy)),
            TakeoverCardState::PausedSystemProxy
        );
        // Clearing the memory ("Change method") returns strictly to dual selection.
        assert_eq!(
            takeover_card_state(false, false, None),
            TakeoverCardState::Dual
        );
    }

    #[test]
    fn active_takeover_outranks_stale_pause_memory() {
        assert_eq!(
            takeover_card_state(true, false, Some(TakeoverMemory::Tun)),
            TakeoverCardState::SystemProxy
        );
        assert_eq!(
            takeover_card_state(false, true, Some(TakeoverMemory::SystemProxy)),
            TakeoverCardState::Tun
        );
    }
}
