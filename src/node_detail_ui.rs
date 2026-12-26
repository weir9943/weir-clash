//! Node detail sheet: real technical parameters from the active profile with
//! masked sensitive values by default, session-only reveal, and redacted copy.

use gpui_kit::component::{
    Disableable as _, IconName, Placement, Sizable as _, WindowExt as _,
    button::{Button, ButtonVariants as _},
    h_flex, v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use serde_json::Value;
use weir_contract::node_detail::{NodeDetail, mask_secret, mask_sni};
use weir_contract::weir_text;

use crate::app::WeirApp;
use crate::bridge::BridgeCommand;
use crate::mock::NodeInfo;
use crate::theme::{MONO_FAMILY, Palette, palette};
use crate::widgets::{
    LatencyTier, caps_label, latency_color, latency_text, latency_tier, region_badge, sans_title,
    status_dot,
};

pub(crate) fn mock_detail(node: &NodeInfo) -> NodeDetail {
    let upper = node.protocol.to_ascii_uppercase();
    let region = node.region.to_ascii_lowercase();
    let domain = format!("{}-{:02}.edge.example.test", region, node.id + 1);
    let is_v4 = node.id.is_multiple_of(3);
    let server = if is_v4 {
        format!("203.0.{}.{}", 113, 20 + (node.id % 200))
    } else {
        domain.clone()
    };
    let sni = format!("edge.{region}.example.test");
    let base = NodeDetail {
        name: node.name.clone(),
        group: node.group.clone(),
        source_file: "profile.yaml".to_string(),
        server,
        port: "443".to_string(),
        sni,
        udp: Some(true),
        ..NodeDetail::default()
    };
    if upper.contains("VLESS") {
        NodeDetail {
            kind: "vless".into(),
            protocol: "VLESS · TCP · Reality".into(),
            tls: "TLS 1.3 · Reality".into(),
            alpn: "h2, http/1.1".into(),
            fingerprint: "chrome".into(),
            uuid: "11111111-2222-3333-4444-555555555555".into(),
            public_key: "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_abcd".into(),
            short_id: "a1b2c3d4".into(),
            ..base
        }
    } else if upper.contains("TROJAN") {
        NodeDetail {
            kind: "trojan".into(),
            protocol: "Trojan · WS".into(),
            tls: "TLS".into(),
            alpn: "h2, http/1.1".into(),
            fingerprint: "chrome".into(),
            password: "demo-trojan-secret-9f3a".into(),
            ..base
        }
    } else if upper.contains("TUIC") {
        NodeDetail {
            kind: "tuic".into(),
            protocol: "TUIC v5".into(),
            tls: "TLS 1.3".into(),
            alpn: "h3".into(),
            fingerprint: "—".into(),
            uuid: "22222222-3333-4444-5555-666666666666".into(),
            password: "demo-tuic-secret-7b2c".into(),
            ..base
        }
    } else if upper.contains("HYSTERIA") {
        NodeDetail {
            kind: "hysteria2".into(),
            protocol: "Hysteria2".into(),
            tls: "TLS 1.3".into(),
            alpn: "h3".into(),
            fingerprint: "—".into(),
            password: "demo-hy2-secret-3d1e".into(),
            ..base
        }
    } else {
        NodeDetail {
            kind: "ss".into(),
            protocol: "Shadowsocks 2022".into(),
            tls: weir_text!("无 TLS", "No TLS").into(),
            alpn: "—".into(),
            fingerprint: "—".into(),
            password: "demo-ss-secret-5a6b".into(),
            ..base
        }
    }
}

fn info_row(label: &'static str, value: String, mono: bool, p: Palette) -> AnyElement {
    h_flex()
        .w_full()
        .items_start()
        .justify_between()
        .gap(px(14.))
        .min_h(px(24.))
        .child(
            div()
                .flex_shrink_0()
                .w(px(104.))
                .pt(px(1.))
                .child(caps_label(label, p)),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .text_right()
                .text_size(px(12.))
                .line_height(px(17.))
                .text_color(p.fg)
                .when(mono, |this| {
                    this.font_family(MONO_FAMILY).text_size(px(11.))
                })
                .child(value),
        )
        .into_any_element()
}

fn latency_value(dot: Hsla, text: Hsla, label: String) -> AnyElement {
    h_flex()
        .items_center()
        .gap(px(6.))
        .child(status_dot(dot, 5.5))
        .child(
            div()
                .font_family(MONO_FAMILY)
                .text_size(px(11.5))
                .text_color(text)
                .child(label),
        )
        .into_any_element()
}

impl WeirApp {
    pub(crate) fn reset_node_detail(&mut self, cx: &mut Context<Self>) {
        self.node_detail = None;
        self.node_detail_revealed = false;
        self.node_detail_loading = false;
        self.node_detail_error = None;
        self.node_detail_target = None;
        self.node_detail_copied = false;
        cx.notify();
    }

    pub(crate) fn apply_node_detail_event(
        &mut self,
        ok: bool,
        data: Value,
        message: String,
        cx: &mut Context<Self>,
    ) {
        if self.node_detail_target.is_none() {
            return;
        }
        self.node_detail_loading = false;
        if ok {
            match serde_json::from_value::<NodeDetail>(data) {
                Ok(detail) => {
                    let expected = self
                        .node_detail_target
                        .as_ref()
                        .map(|(name, _)| name.clone());
                    if expected.as_deref() == Some(detail.name.as_str()) {
                        self.node_detail = Some(detail);
                        self.node_detail_error = None;
                    }
                }
                Err(_) => {
                    self.node_detail_error = Some(
                        weir_text!("节点参数解析失败", "Could not parse node parameters")
                            .to_string(),
                    );
                }
            }
        } else {
            let clean = message.trim();
            self.node_detail_error = Some(if clean.is_empty() {
                weir_text!("节点参数读取失败", "Could not load node parameters").to_string()
            } else {
                clean.to_string()
            });
        }
        cx.notify();
    }

    pub(crate) fn open_node_sheet(
        &mut self,
        node_id: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let group_name = self
            .groups
            .get(self.selected_group)
            .map(|group| group.name.clone())
            .unwrap_or_default();
        let Some(node) = self
            .groups
            .get(self.selected_group)
            .and_then(|group| group.nodes.get(node_id))
            .cloned()
            .or_else(|| self.nodes.get(node_id).cloned())
        else {
            return;
        };
        let p = palette(self.dark);
        let weak = cx.weak_entity();
        let weak_close = cx.weak_entity();
        self.node_detail_revealed = false;
        self.node_detail_copied = false;
        self.node_detail_error = None;
        self.node_detail_target = Some((node.name.clone(), group_name.clone()));
        if self.mock_mode {
            self.node_detail = Some(mock_detail(&node));
            self.node_detail_loading = false;
        } else {
            self.node_detail = None;
            self.node_detail_loading = true;
            self.bridge.send(BridgeCommand::NodeDetail {
                name: node.name.clone(),
                group: group_name.clone(),
            });
        }
        cx.notify();

        let motion_seq = self.next_drawer_motion_seq();
        let reduce_motion = self.settings.reduce_motion;
        window.open_sheet_at(Placement::Right, cx, move |sheet, _, cx| {
            let Some(entity) = weak.upgrade() else {
                return sheet;
            };
            let app = entity.read(cx);
            let p = p;
            let sheet_node_name = node.name.clone();
            let live_node = app
                .groups
                .iter()
                .flat_map(|group| group.nodes.iter())
                .find(|candidate| candidate.name == node.name)
                .cloned()
                .unwrap_or_else(|| node.clone());
            let testing = live_node.testing;
            let (latency, tested) =
                live_node.latency_state(app.snapshot.jitter as i32, app.test_shift());
            let latency_str = if testing {
                weir_text!("测速中…", "Testing…").to_string()
            } else {
                latency_text(latency, tested)
            };
            let dot_color = if testing {
                p.muted
            } else {
                latency_color(latency, tested, p)
            };
            let latency_text_color = if testing {
                p.muted
            } else {
                match latency_tier(latency, tested) {
                    LatencyTier::Untested => p.faint,
                    LatencyTier::Good => p.fg,
                    LatencyTier::Elevated => p.muted,
                    LatencyTier::Bad => p.red.opacity(0.92),
                }
            };
            let active = app
                .groups
                .get(app.selected_group)
                .and_then(|group| group.nodes.get(group.active_node_id))
                .is_some_and(|active_node| active_node.name == node.name);
            let detail = app.node_detail.clone();
            let loading = app.node_detail_loading;
            let error = app.node_detail_error.clone();
            let revealed = app.node_detail_revealed;
            let copied = app.node_detail_copied;

            let head = v_flex()
                .gap(px(6.))
                .child(
                    h_flex()
                        .items_center()
                        .gap(px(8.))
                        .child(
                            div()
                                .flex_shrink_0()
                                .w(px(42.))
                                .flex()
                                .items_center()
                                .child(region_badge(node.region.as_str(), active, p)),
                        )
                        .child(status_dot(dot_color, 5.5))
                        .child(
                            div()
                                .text_size(px(11.))
                                .text_color(if active { p.fg } else { p.muted })
                                .child(if active {
                                    weir_text!("当前节点", "Current node")
                                } else {
                                    weir_text!("可用节点", "Available node")
                                }),
                        ),
                )
                .child(
                    div()
                        .text_size(px(18.))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(p.fg)
                        .child(sheet_node_name.clone()),
                );

            let mut body = v_flex().size_full().gap(px(10.)).pt(px(2.)).child(head);
            body = body.child(div().w_full().h(px(1.)).bg(p.border));

            if let Some(detail) = detail.as_ref() {
                let latency_row = h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap(px(14.))
                    .min_h(px(24.))
                    .child(
                        div()
                            .flex_shrink_0()
                            .w(px(104.))
                            .child(caps_label(weir_text!("延迟", "Latency"), p)),
                    )
                    .child(latency_value(
                        dot_color,
                        latency_text_color,
                        latency_str.clone(),
                    ));
                let public_rows = v_flex()
                    .w_full()
                    .gap(px(4.))
                    .child(caps_label(weir_text!("节点参数", "Node parameters"), p))
                    .child(latency_row)
                    .child(info_row(
                        weir_text!("协议与传输", "Protocol & transport"),
                        detail.protocol.clone(),
                        true,
                        p,
                    ))
                    .child(info_row(
                        weir_text!("TLS", "TLS"),
                        detail.tls.clone(),
                        true,
                        p,
                    ))
                    .child(info_row(
                        weir_text!("ALPN", "ALPN"),
                        detail.alpn.clone(),
                        true,
                        p,
                    ))
                    .child(info_row(
                        weir_text!("指纹", "Fingerprint"),
                        detail.fingerprint.clone(),
                        true,
                        p,
                    ))
                    .child(info_row(
                        weir_text!("UDP 转发", "UDP relay"),
                        detail.display_udp().to_string(),
                        false,
                        p,
                    ))
                    .child(info_row(
                        weir_text!("代理组", "Group"),
                        if detail.group.is_empty() {
                            "—".to_string()
                        } else {
                            detail.group.clone()
                        },
                        false,
                        p,
                    ))
                    .child(info_row(
                        weir_text!("来源文件", "Source file"),
                        detail.source_file.clone(),
                        true,
                        p,
                    ));
                body = body.child(public_rows);
                body = body.child(div().w_full().h(px(1.)).bg(p.border));

                let weak_reveal = weak.clone();
                let reveal_label = if revealed {
                    weir_text!("隐藏", "Hide")
                } else {
                    weir_text!("显示", "Show")
                };
                let sensitive_header = h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .child(caps_label(
                        weir_text!("敏感连接", "Sensitive connection"),
                        p,
                    ))
                    .child(
                        Button::new("node-detail-reveal")
                            .small()
                            .outline()
                            .w(px(56.))
                            .h(px(24.))
                            .px(px(8.))
                            .rounded(px(7.))
                            .label(reveal_label)
                            .on_click(move |_, _window, cx| {
                                let _ = weak_reveal.update(cx, |app, cx| {
                                    app.node_detail_revealed = !app.node_detail_revealed;
                                    app.node_detail_copied = false;
                                    cx.notify();
                                });
                            }),
                    );
                let address = if revealed {
                    detail.plain_address()
                } else {
                    detail.masked_address()
                };
                let sni = if detail.sni.trim().is_empty() {
                    "—".to_string()
                } else if revealed {
                    detail.sni.clone()
                } else {
                    mask_sni(&detail.sni)
                };
                let secret_value = |raw: &str| -> String {
                    if raw.trim().is_empty() {
                        "—".to_string()
                    } else if revealed {
                        raw.trim().to_string()
                    } else {
                        mask_secret(raw)
                    }
                };
                let mut secret_rows = v_flex().w_full().gap(px(4.)).child(sensitive_header);
                secret_rows = secret_rows
                    .child(info_row(weir_text!("服务器", "Server"), address, true, p))
                    .child(info_row(weir_text!("SNI", "SNI"), sni, true, p));
                if !detail.uuid.trim().is_empty() {
                    secret_rows =
                        secret_rows.child(info_row("UUID", secret_value(&detail.uuid), true, p));
                }
                if !detail.password.trim().is_empty() {
                    secret_rows = secret_rows.child(info_row(
                        weir_text!("密码", "Password"),
                        secret_value(&detail.password),
                        true,
                        p,
                    ));
                }
                if !detail.public_key.trim().is_empty() || !detail.short_id.trim().is_empty() {
                    secret_rows = secret_rows.child(info_row(
                        "Reality PublicKey",
                        secret_value(&detail.public_key),
                        true,
                        p,
                    ));
                    secret_rows = secret_rows.child(info_row(
                        "Reality ShortId",
                        secret_value(&detail.short_id),
                        true,
                        p,
                    ));
                }
                body = body.child(secret_rows);
            } else if loading {
                body = body.child(
                    div()
                        .w_full()
                        .py(px(12.))
                        .text_size(px(12.))
                        .text_color(p.muted)
                        .child(weir_text!(
                            "正在读取节点配置…",
                            "Loading node configuration…"
                        )),
                );
            } else if let Some(error) = error {
                body = body.child(
                    div()
                        .w_full()
                        .py(px(12.))
                        .text_size(px(12.))
                        .text_color(p.muted)
                        .child(error),
                );
            }

            body = body.child(div().w_full().h(px(1.)).bg(p.border));

            let weak_retest = weak.clone();
            let weak_copy = weak.clone();
            let weak_use = weak.clone();
            let retest_name = sheet_node_name.clone();
            let test_group = app
                .groups
                .get(app.selected_group)
                .map(|group| group.name.clone())
                .unwrap_or_default();
            let footer = h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .gap(px(6.))
                .child(
                    Button::new("node-detail-retest")
                        .small()
                        .outline()
                        .h(px(28.))
                        .px(px(9.))
                        .rounded(px(8.))
                        .label(weir_text!("重新测速", "Retest"))
                        .on_click(move |_, _window, cx| {
                            let name = retest_name.clone();
                            let _ = weak_retest.update(cx, |app, cx| {
                                app.retest_node(name, cx);
                            });
                        }),
                )
                .child(
                    Button::new("node-detail-use")
                        .small()
                        .primary()
                        .h(px(28.))
                        .px(px(10.))
                        .rounded(px(8.))
                        .icon(IconName::Check)
                        .label(weir_text!("设为当前节点", "Use this node"))
                        .disabled(active)
                        .on_click(move |_, window, cx| {
                            let group = test_group.clone();
                            let name = sheet_node_name.clone();
                            let _ = weak_use.update(cx, |app, cx| {
                                app.select_node_by_name(&group, &name, window, cx);
                            });
                            window.close_sheet(cx);
                        }),
                )
                .child({
                    let summary = detail
                        .as_ref()
                        .map(|detail| detail.redacted_summary(&latency_str))
                        .unwrap_or_default();
                    let label = if copied {
                        weir_text!("已复制摘要", "Copied")
                    } else {
                        weir_text!("复制脱敏摘要", "Copy summary")
                    };
                    Button::new("node-detail-copy")
                        .small()
                        .outline()
                        .h(px(28.))
                        .px(px(9.))
                        .rounded(px(8.))
                        .icon(IconName::Copy)
                        .label(label)
                        .disabled(summary.is_empty())
                        .on_click(move |_, _window, cx| {
                            if summary.is_empty() {
                                return;
                            }
                            cx.write_to_clipboard(ClipboardItem::new_string(summary.clone()));
                            let _ = weak_copy.update(cx, |app, cx| {
                                app.node_detail_copied = true;
                                tracing::info!(
                                    target: "weir::shell",
                                    "redacted node summary copied"
                                );
                                cx.notify();
                            });
                        })
                });

            let weak_close_inner = weak_close.clone();
            sheet
                .size(px(416.))
                .title(sans_title(
                    weir_text!("节点详情", "Node details"),
                    24.,
                    p.fg,
                ))
                .on_close(move |_, _, cx| {
                    let weak = weak_close_inner.clone();
                    let _ = weak.update(cx, |app, cx| app.reset_node_detail(cx));
                })
                .child(crate::motion_polish::settle_div(
                    body,
                    ("weir-drawer-enter", motion_seq),
                    crate::motion_polish::DRAWER_MS,
                    reduce_motion,
                ))
                .footer(footer)
        });
    }

    pub(crate) fn retest_node(&mut self, name: String, cx: &mut Context<Self>) {
        if name.trim().is_empty() {
            return;
        }
        if self.mock_mode {
            self.test_nonce = self.test_nonce.wrapping_add(1);
            cx.notify();
            return;
        }
        self.testing_active = true;
        self.testing_all = false;
        self.testing_generation = None;
        self.test_start_tick = self.snapshot.tick;
        self.begin_delay_testing(vec![name.clone()], cx);
        self.bridge.send(BridgeCommand::TestDelays(vec![name]));
        cx.notify();
    }

    pub(crate) fn select_node_by_name(
        &mut self,
        group_name: &str,
        node_name: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(group_ix) = self
            .groups
            .iter()
            .position(|group| group.name == group_name)
        else {
            return;
        };
        let Some(node_id) = self
            .groups
            .get(group_ix)
            .and_then(|group| group.nodes.iter().position(|node| node.name == node_name))
        else {
            return;
        };
        if self.selected_group != group_ix {
            self.set_selected_group(group_ix, window, cx);
        }
        self.select_node(node_id, window, cx);
    }
}

#[cfg(test)]
mod tests {
    use super::mock_detail;
    use crate::mock::NodeInfo;
    use weir_contract::node_detail::{mask_secret, mask_server};

    fn node(protocol: &str) -> NodeInfo {
        NodeInfo {
            id: 1,
            region: "JP".into(),
            group: "Proxy".into(),
            code: "02".into(),
            name: "Tokyo 01".into(),
            protocol: protocol.into(),
            multiplier: "live".into(),
            base_latency: 0,
            timeout: false,
            real: false,
            tested: true,
            testing: false,
            latency: Some(70),
        }
    }

    #[test]
    fn mock_details_cover_protocol_variants_and_mask_by_default() {
        let vless = mock_detail(&node("VLESS Reality"));
        assert_eq!(vless.protocol, "VLESS · TCP · Reality");
        assert_eq!(vless.tls, "TLS 1.3 · Reality");
        assert_eq!(vless.fingerprint, "chrome");
        assert!(!vless.uuid.is_empty());
        assert!(!vless.public_key.is_empty());
        let summary = vless.redacted_summary("70 ms");
        assert!(summary.contains("VLESS · TCP · Reality"));
        assert!(!summary.contains(&vless.server));
        assert!(!summary.contains(&vless.uuid));
        assert!(!summary.contains(&vless.public_key));
        assert!(!mask_server(&vless.server, &vless.port).contains(&vless.server));
        assert!(!mask_secret(&vless.uuid).contains(&vless.uuid));

        let trojan = mock_detail(&node("Trojan"));
        assert_eq!(trojan.protocol, "Trojan · WS");
        assert!(!trojan.password.is_empty());
        let hy2 = mock_detail(&node("Hysteria2"));
        assert_eq!(hy2.protocol, "Hysteria2");
        assert_eq!(hy2.udp, Some(true));
        let tuic = mock_detail(&node("TUIC v5"));
        assert_eq!(tuic.protocol, "TUIC v5");
        let ss = mock_detail(&node("Shadowsocks 2022"));
        assert_eq!(ss.protocol, "Shadowsocks 2022");
        assert_eq!(ss.tls, weir_contract::weir_text!("无 TLS", "No TLS"));
    }
}
