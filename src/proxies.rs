use std::time::Duration;

use gpui_kit::component::{
    ActiveTheme as _, Icon, IconName, IndexPath, Placement, SelectionKey, Sizable as _,
    WindowExt as _,
    button::Button,
    button::ButtonVariants as _,
    h_flex,
    list::{List, ListDelegate, ListItem, ListState},
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::app::{WeirApp, is_compact};
use crate::bridge::BridgeCommand;
use crate::mock::NodeInfo;
use crate::theme::{MONO_FAMILY, palette, tnum};
use crate::widgets::{
    caps_label, latency_color, latency_text, mono_label, region_badge, region_display, sans_title,
    search_input, status_dot,
};
use weir_contract::{OTHER_REGION, REGION_ORDER, normalize_region, weir_text};

pub(crate) fn region_breakdown(nodes: &[NodeInfo]) -> Vec<(&'static str, usize)> {
    let mut groups = Vec::new();
    for region in REGION_ORDER {
        let count = nodes
            .iter()
            .filter(|node| normalize_region(&node.region) == region)
            .count();
        if count > 0 {
            groups.push((region, count));
        }
    }
    let other = nodes
        .iter()
        .filter(|node| normalize_region(&node.region) == OTHER_REGION)
        .count();
    if other > 0 {
        groups.push((OTHER_REGION, other));
    }
    groups
}

fn node_subtext(node: &NodeInfo) -> String {
    if node.multiplier == "live" || node.multiplier.is_empty() {
        format!("{} · {}", node.protocol, node.group)
    } else {
        format!("{} · {} · {}", node.protocol, node.multiplier, node.group)
    }
}

pub struct ProxiesDelegate {
    pub(crate) nodes: Vec<NodeInfo>,
    pub(crate) filtered: Vec<usize>,
    pub(crate) active_node_id: usize,
    pub(crate) region: Option<&'static str>,
    pub(crate) query: String,
    pub(crate) jitter: i32,
    pub(crate) test_shift: i32,
    selected_ix: Option<IndexPath>,
    weak_app: WeakEntity<WeirApp>,
}

impl ProxiesDelegate {
    pub(crate) fn new(
        nodes: Vec<NodeInfo>,
        active_node_id: usize,
        weak_app: WeakEntity<WeirApp>,
    ) -> Self {
        let mut this = Self {
            nodes,
            filtered: Vec::new(),
            active_node_id,
            region: None,
            query: String::new(),
            jitter: 0,
            test_shift: 0,
            selected_ix: None,
            weak_app,
        };
        this.apply_filter();
        this
    }

    pub(crate) fn apply_filter(&mut self) {
        let query = self.query.trim().to_lowercase();
        self.filtered = self
            .nodes
            .iter()
            .filter(|node| {
                let in_region = self
                    .region
                    .is_none_or(|region| normalize_region(&node.region) == region);
                if !in_region {
                    return false;
                }
                if query.is_empty() {
                    return true;
                }
                node.name.to_lowercase().contains(&query)
                    || node.code.to_lowercase().contains(&query)
                    || node.region.to_lowercase().contains(&query)
                    || node.group.to_lowercase().contains(&query)
                    || node.protocol.to_lowercase().contains(&query)
            })
            .map(|node| node.id)
            .collect();
    }

    pub(crate) fn node_id_at(&self, ix: IndexPath) -> Option<usize> {
        self.filtered.get(ix.row).copied()
    }

    pub(crate) fn active_position(&self) -> Option<usize> {
        self.filtered
            .iter()
            .position(|id| *id == self.active_node_id)
    }

    fn latency_state(&self, node: &NodeInfo) -> (Option<u16>, bool) {
        node.latency_state(self.jitter, self.test_shift)
    }
}

impl ListDelegate for ProxiesDelegate {
    type Item = ListItem;

    fn items_count(&self, _section: usize, _cx: &App) -> usize {
        self.filtered.len()
    }

    fn item_key(&self, ix: IndexPath, _cx: &App) -> Option<SelectionKey> {
        self.filtered
            .get(ix.row)
            .and_then(|id| self.nodes.get(*id))
            .map(|node| SelectionKey::from(node.id as u64))
    }

    fn set_selected_index(
        &mut self,
        ix: Option<IndexPath>,
        _window: &mut Window,
        _cx: &mut Context<ListState<Self>>,
    ) {
        self.selected_ix = ix;
    }

    fn render_item(
        &mut self,
        ix: IndexPath,
        _window: &mut Window,
        cx: &mut Context<ListState<Self>>,
    ) -> Option<Self::Item> {
        let node_id = self.filtered.get(ix.row).copied()?;
        let node = self.nodes.get(node_id)?.clone();
        let active = node.id == self.active_node_id;
        let p = palette(cx.theme().is_dark());
        let (latency, tested) = self.latency_state(&node);
        let dot_color = latency_color(latency, tested, p);
        let latency_str = latency_text(latency, tested);

        let details = {
            let weak = self.weak_app.clone();
            div()
                .id(("node-info", node.id))
                .role(Role::Button)
                .aria_label(weir_text!("节点详情", "Node details"))
                .cursor_pointer()
                .flex_shrink_0()
                .size(px(26.))
                .rounded(px(8.))
                .flex()
                .items_center()
                .justify_center()
                .text_size(px(15.))
                .text_color(p.muted)
                .hover(move |style| style.bg(p.hover).text_color(p.fg))
                .on_click(move |_, window, cx| {
                    cx.stop_propagation();
                    let _ = weak.update(cx, |app, cx| app.open_node_sheet(node_id, window, cx));
                })
                .child(Icon::new(IconName::Info))
        };

        let row = h_flex()
            .w_full()
            .min_w_0()
            .items_center()
            .gap(px(10.))
            .child(
                div()
                    .flex_shrink_0()
                    .w(px(2.))
                    .h(px(18.))
                    .rounded(px(1.))
                    .bg(if active { p.fg } else { p.bg.opacity(0.0) }),
            )
            .child(
                div()
                    .flex_shrink_0()
                    .w(px(42.))
                    .flex()
                    .items_center()
                    .child(region_badge(node.region.as_str(), active, p)),
            )
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .gap(px(1.))
                    .child(
                        div()
                            .min_w_0()
                            .truncate()
                            .text_size(px(13.5))
                            .font_weight(if active {
                                FontWeight::MEDIUM
                            } else {
                                FontWeight::NORMAL
                            })
                            .text_color(p.fg)
                            .child(node.name.clone()),
                    )
                    .child(
                        div()
                            .min_w_0()
                            .truncate()
                            .text_size(px(10.5))
                            .text_color(p.muted)
                            .child(node_subtext(&node)),
                    ),
            )
            .child(
                h_flex()
                    .flex_shrink_0()
                    .w(px(78.))
                    .justify_end()
                    .items_center()
                    .gap(px(6.))
                    .child(status_dot(dot_color, 5.5))
                    .child(
                        div()
                            .font_family(MONO_FAMILY)
                            .font_features(tnum())
                            .text_size(px(12.))
                            .text_color(if !tested {
                                p.faint
                            } else if latency.is_none() {
                                p.red.opacity(0.92)
                            } else {
                                p.fg
                            })
                            .child(latency_str),
                    ),
            )
            .child(details);

        Some(
            ListItem::new(("proxy-node", node.id))
                .selected(active)
                .accessibility_label(node.name.clone())
                .h(px(46.))
                .px(px(12.))
                .py(px(0.))
                .border_b_1()
                .border_color(p.border)
                .child(row),
        )
    }

    fn render_empty(
        &mut self,
        _window: &mut Window,
        cx: &mut Context<ListState<Self>>,
    ) -> impl IntoElement {
        let p = palette(cx.theme().is_dark());
        v_flex()
            .size_full()
            .items_center()
            .justify_center()
            .gap(px(8.))
            .child(
                div()
                    .text_size(px(18.))
                    .text_color(p.muted)
                    .child(Icon::new(IconName::Search)),
            )
            .child(
                div()
                    .text_size(px(13.))
                    .text_color(p.fg)
                    .child(weir_text!("没有匹配的节点", "No matching nodes")),
            )
            .child(
                div()
                    .text_size(px(11.))
                    .text_color(p.muted)
                    .child(weir_text!(
                        "换个地区、协议或更短的关键词试试。",
                        "Try another region, protocol, or a shorter keyword."
                    )),
            )
    }
}

impl WeirApp {
    pub(crate) fn sync_proxy_list_selection(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let position = self.proxies_list.read(cx).delegate().active_position();
        let ix = position.map(|row| IndexPath::default().row(row));
        self.proxies_list.update(cx, |list, cx| {
            list.set_selected_index(ix, window, cx);
            cx.notify();
        });
    }

    pub(crate) fn set_proxy_region(
        &mut self,
        region: Option<&'static str>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.proxy_region = region;
        self.proxies_list.update(cx, |list, cx| {
            let delegate = list.delegate_mut();
            delegate.region = region;
            delegate.apply_filter();
            cx.notify();
        });
        self.sync_proxy_list_selection(window, cx);
        cx.notify();
    }

    pub(crate) fn set_proxy_query(
        &mut self,
        query: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.proxies_list.update(cx, |list, cx| {
            let delegate = list.delegate_mut();
            delegate.query = query;
            delegate.apply_filter();
            cx.notify();
        });
        self.sync_proxy_list_selection(window, cx);
        cx.notify();
    }

    pub(crate) fn test_all_nodes(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        if self.testing_all {
            return;
        }
        self.testing_all = true;
        if !self.mock_mode {
            let names: Vec<String> = self
                .groups
                .get(self.selected_group)
                .map(|group| group.nodes.iter().map(|node| node.name.clone()).collect())
                .unwrap_or_default();
            if names.is_empty() {
                self.testing_all = false;
                return;
            }
            self.testing_active = true;
            self.testing_generation = None;
            self.test_start_tick = self.snapshot.tick;
            self.bridge.send(BridgeCommand::TestDelays(names));
            self.trigger_radial_pulse(crate::widgets::RadialPulseKind::Sonar, cx);
            self.sync_radial(cx);
            cx.notify();
            return;
        }
        self.proxies_list.update(cx, |list, cx| {
            list.delegate_mut().test_shift = 0;
            cx.notify();
        });
        cx.notify();

        cx.spawn(async move |this, cx| {
            smol::Timer::after(Duration::from_millis(900)).await;
            let _ = this.update(cx, |app, cx| {
                if !app.testing_all {
                    return;
                }
                app.testing_all = false;
                app.test_nonce = app.test_nonce.wrapping_add(1);
                app.proxies_list.update(cx, |list, cx| {
                    list.delegate_mut().test_shift = app.test_shift();
                    cx.notify();
                });
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn open_node_sheet(
        &mut self,
        node_id: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(node) = self
            .groups
            .get(self.selected_group)
            .and_then(|group| group.nodes.get(node_id))
            .cloned()
        else {
            return;
        };
        let p = palette(self.dark);
        let (latency, tested) = node.latency_state(self.snapshot.jitter as i32, self.test_shift());
        let active = self
            .groups
            .get(self.selected_group)
            .map(|group| group.active_node_id == node.id)
            .unwrap_or(false);
        let weak = cx.weak_entity();

        window.open_sheet_at(Placement::Right, cx, move |sheet, _, _| {
            let node = node.clone();
            let p = p;
            let weak = weak.clone();
            let node_id = node_id;
            let latency_str = latency_text(latency, tested);
            let dot_color = latency_color(latency, tested, p);

            let detail_row = move |label: &'static str, value: String, mono: bool| {
                h_flex()
                    .w_full()
                    .items_start()
                    .justify_between()
                    .gap(px(16.))
                    .child(div().flex_shrink_0().w(px(92.)).child(caps_label(label, p)))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_right()
                            .text_size(px(12.5))
                            .text_color(p.fg)
                            .when(mono, |this| this.font_family(MONO_FAMILY))
                            .truncate()
                            .child(value),
                    )
            };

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
                        .child(node.name.clone()),
                )
                .child(mono_label(node.code.clone(), p.muted));

            let footer = h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .gap(px(10.))
                .child(
                    Button::new("sheet-close")
                        .small()
                        .ghost()
                        .label(weir_text!("关闭", "Close"))
                        .on_click(|_, window, cx| window.close_sheet(cx)),
                )
                .child(if active {
                    div()
                        .text_size(px(11.))
                        .text_color(p.muted)
                        .child(weir_text!("当前正在使用", "Currently in use"))
                        .into_any_element()
                } else {
                    Button::new("sheet-use")
                        .primary()
                        .label(weir_text!("使用此节点", "Use this node"))
                        .on_click(move |_, window, cx| {
                            let _ = weak.update(cx, |app, cx| {
                                app.select_node(node_id, window, cx);
                            });
                            window.close_sheet(cx);
                        })
                        .into_any_element()
                });

            sheet
                .size(px(392.))
                .title(sans_title(weir_text!("节点详情", "Node details"), 24., p.fg))
                .child(
                    v_flex()
                        .size_full()
                        .gap(px(18.))
                        .pt(px(4.))
                        .child(head)
                        .child(div().w_full().h(px(1.)).bg(p.border))
                        .child(
                            v_flex()
                                .w_full()
                                .gap(px(12.))
                                .child(detail_row(weir_text!("延迟", "Latency"), latency_str.clone(), true))
                                .child(detail_row(weir_text!("协议", "Protocol"), node.protocol.to_string(), false))
                                .child(detail_row(
                                    weir_text!("传输", "Transport"),
                                    if node.real {
                                        format!(
                                            weir_text!("{} · 经后台核心转发", "{} · relayed by core"),
                                            node.protocol
                                        )
                                    } else if node.region == "US" {
                                        "QUIC · TLS 1.3".to_string()
                                    } else {
                                        "TCP · TLS 1.3".to_string()
                                    },
                                    false,
                                ))
                                .child(detail_row(
                                    weir_text!("服务器", "Server"),
                                    if node.real {
                                        weir_text!("定义于 profile.yaml", "Defined in profile.yaml")
                                            .to_string()
                                    } else {
                                        format!("{}.node.weir.mock:443", node.code.to_lowercase())
                                    },
                                    true,
                                ))
                                .child(detail_row(
                                    weir_text!("分组", "Group"),
                                    if node.multiplier == "live" {
                                        node.group.clone()
                                    } else {
                                        format!("{} · {}", node.group, node.multiplier)
                                    },
                                    false,
                                ))
                                .child(detail_row(
                                    weir_text!("来源", "Source"),
                                    if node.real {
                                        weir_text!(
                                            "实时后台核心 · profile.yaml",
                                            "Live background core · profile.yaml"
                                        )
                                        .to_string()
                                    } else {
                                        weir_text!("演示数据 · --mock", "Demo data · --mock")
                                            .to_string()
                                    },
                                    false,
                                )),
                        )
                        .child(div().w_full().h(px(1.)).bg(p.border))
                        .child(
                            div()
                                .text_size(px(11.))
                                .text_color(p.muted)
                                .child(if node.real {
                                    weir_text!(
                                        "节点来自正在运行的后台核心，分组切换与延迟数据均为实时值。",
                                        "Nodes come from the running core; groups and latency are live."
                                    )
                                } else {
                                    weir_text!(
                                        "演示数据仅在 --mock 下启用，不代表真实流量。",
                                        "Demo data only appears under --mock and is not real traffic."
                                    )
                                }),
                        ),
                )
                .footer(footer)
        });
    }

    pub(crate) fn render_proxies(&self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let p = palette(self.dark);
        let compact = is_compact(window);
        let pad_x = if compact { 28. } else { 48. };
        let selected_nodes = self
            .groups
            .get(self.selected_group)
            .map(|group| group.nodes.clone())
            .unwrap_or_default();
        let regions = region_breakdown(&selected_nodes);

        let weak = cx.weak_entity();
        let mut tabs = Vec::with_capacity(regions.len() + 1);
        let all_active = self.proxy_region.is_none();
        tabs.push({
            let weak = weak.clone();
            let selected = all_active;
            div()
                .id("region-all")
                .role(Role::Button)
                .aria_label(weir_text!("全部地区", "All regions"))
                .cursor_pointer()
                .h(px(28.))
                .px(px(10.))
                .flex()
                .items_center()
                .rounded(px(8.))
                .text_size(px(12.))
                .font_weight(if selected {
                    FontWeight::MEDIUM
                } else {
                    FontWeight::NORMAL
                })
                .when(selected, |this| this.bg(p.selected).text_color(p.fg))
                .when(!selected, |this| {
                    this.text_color(p.muted)
                        .hover(move |style| style.bg(p.hover).text_color(p.fg))
                })
                .on_click(move |_, window, cx| {
                    let _ = weak.update(cx, |app, cx| {
                        app.set_proxy_region(None, window, cx);
                    });
                })
                .child(weir_text!("全部", "All"))
        });
        for (region_ix, (region, count)) in regions.iter().copied().enumerate() {
            let selected = self.proxy_region == Some(region);
            let weak = weak.clone();
            tabs.push(
                div()
                    .id(("region", region_ix))
                    .role(Role::Button)
                    .aria_label(format!("{} {count}", region_display(region)))
                    .cursor_pointer()
                    .h(px(28.))
                    .px(px(10.))
                    .flex()
                    .items_center()
                    .gap(px(5.))
                    .rounded(px(8.))
                    .text_size(px(12.))
                    .font_weight(if selected {
                        FontWeight::MEDIUM
                    } else {
                        FontWeight::NORMAL
                    })
                    .when(selected, |this| this.bg(p.selected).text_color(p.fg))
                    .when(!selected, |this| {
                        this.text_color(p.muted)
                            .hover(move |style| style.bg(p.hover).text_color(p.fg))
                    })
                    .on_click(move |_, window, cx| {
                        let _ = weak.update(cx, |app, cx| {
                            app.set_proxy_region(Some(region), window, cx);
                        });
                    })
                    .child(region_display(region))
                    .child(
                        div()
                            .font_family(MONO_FAMILY)
                            .font_features(tnum())
                            .text_size(px(10.))
                            .text_color(p.faint)
                            .child(count.to_string()),
                    ),
            );
        }

        let header = h_flex().w_full().items_end().justify_between().child(
            v_flex()
                .gap(px(4.))
                .child(sans_title(
                    weir_text!("节点", "Nodes"),
                    if compact { 28. } else { 36. },
                    p.fg,
                ))
                .child(div().text_size(px(12.)).text_color(p.muted).child(format!(
                    weir_text!("{} 个节点 · {} 个地区", "{} nodes · {} regions"),
                    selected_nodes.len(),
                    regions.len()
                ))),
        );

        let group_pills: Option<AnyElement> = if self.groups.len() > 1 {
            Some(
                h_flex()
                    .w_full()
                    .items_center()
                    .gap(px(6.))
                    .mt(px(if compact { 8. } else { 10. }))
                    .children(self.groups.iter().enumerate().map(|(ix, group)| {
                        let selected = ix == self.selected_group;
                        let weak = weak.clone();
                        let count = group.nodes.len();
                        h_flex()
                            .id(("group-pill", ix))
                            .role(Role::Button)
                            .aria_label(group.name.clone())
                            .cursor_pointer()
                            .h(px(30.))
                            .px(px(12.))
                            .gap(px(6.))
                            .items_center()
                            .rounded_full()
                            .border_1()
                            .border_color(if selected { p.fg } else { p.border })
                            .when(selected, |this| this.bg(p.fg).text_color(p.bg))
                            .when(!selected, |this| {
                                this.bg(p.bg)
                                    .text_color(p.muted)
                                    .hover(move |style| style.bg(p.hover).text_color(p.fg))
                            })
                            .on_click(move |_, window, cx| {
                                let _ = weak.update(cx, |app, cx| {
                                    app.set_selected_group(ix, window, cx);
                                });
                            })
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .font_weight(if selected {
                                        FontWeight::MEDIUM
                                    } else {
                                        FontWeight::NORMAL
                                    })
                                    .child(group.name.clone()),
                            )
                            .child(
                                div()
                                    .font_family(MONO_FAMILY)
                                    .font_features(tnum())
                                    .text_size(px(10.))
                                    .opacity(0.7)
                                    .child(count.to_string()),
                            )
                            .into_any_element()
                    }))
                    .into_any_element(),
            )
        } else {
            None
        };

        let test_button = Button::new("test-all-nodes")
            .small()
            .outline()
            .h(px(30.))
            .rounded(px(8.))
            .icon(IconName::RefreshCw)
            .label(if self.testing_all {
                weir_text!("测速中", "Testing")
            } else {
                weir_text!("测试全部", "Test all")
            })
            .loading(self.testing_all)
            .on_click(cx.listener(|this, _, window, cx| this.test_all_nodes(window, cx)));
        let toolbar: AnyElement = if compact {
            v_flex()
                .w_full()
                .gap(px(8.))
                .mt(px(8.))
                .child(
                    h_flex()
                        .w_full()
                        .items_center()
                        .gap(px(2.))
                        .flex_wrap()
                        .children(tabs),
                )
                .child(
                    h_flex()
                        .w_full()
                        .items_center()
                        .gap(px(8.))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(search_input(&self.proxies_search, p).w_full()),
                        )
                        .child(test_button),
                )
                .into_any_element()
        } else {
            h_flex()
                .w_full()
                .items_center()
                .gap(px(10.))
                .mt(px(10.))
                .child(
                    h_flex()
                        .flex_1()
                        .min_w_0()
                        .items_center()
                        .gap(px(2.))
                        .flex_wrap()
                        .children(tabs),
                )
                .child(search_input(&self.proxies_search, p).w(px(190.)))
                .child(test_button)
                .into_any_element()
        };

        let list_card = v_flex()
            .flex_1()
            .min_h_0()
            .w_full()
            .mt(px(12.))
            .bg(p.surface)
            .border_1()
            .border_color(p.border)
            .rounded(px(14.))
            .overflow_hidden()
            .child(
                h_flex()
                    .h(px(32.))
                    .flex_shrink_0()
                    .items_center()
                    .gap(px(10.))
                    .px(px(12.))
                    .border_b_1()
                    .border_color(p.border)
                    .text_size(px(10.5))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(p.muted)
                    .child(div().w(px(2.)))
                    .child(div().w(px(42.)).child(weir_text!("地区", "Region")))
                    .child(div().flex_1().child(weir_text!("节点", "Node")))
                    .child(
                        div()
                            .w(px(78.))
                            .text_right()
                            .child(weir_text!("延迟", "Latency")),
                    )
                    .child(div().w(px(26.))),
            )
            .child(
                div()
                    .relative()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .child(
                        List::new(&self.proxies_list)
                            .scrollbar_visible(true)
                            .pt(px(5.))
                            .pb(px(10.)),
                    )
                    .child(
                        div()
                            .absolute()
                            .bottom_0()
                            .left_0()
                            .right_0()
                            .h(px(18.))
                            .bg(linear_gradient(
                                180.,
                                linear_color_stop(p.surface.opacity(0.0), 0.0),
                                linear_color_stop(p.surface, 1.0),
                            )),
                    ),
            );

        v_flex()
            .size_full()
            .px(px(pad_x))
            .pt(px(if compact { 12. } else { 20. }))
            .pb(px(if compact { 8. } else { 12. }))
            .child(header)
            .when_some(group_pills, |this, pills| this.child(pills))
            .child(toolbar)
            .child(list_card)
            .into_any_element()
    }
}
