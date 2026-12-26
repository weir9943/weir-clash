use std::time::Duration;

use gpui_kit::component::{
    ActiveTheme as _, Icon, IconName, IndexPath, SelectionKey, Sizable as _,
    button::Button,
    h_flex,
    list::{List, ListDelegate, ListItem, ListState},
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::app::{WeirApp, is_compact};
use crate::bridge::BridgeCommand;
use crate::mock::NodeInfo;
use crate::theme::{MONO_FAMILY, Palette, palette, tnum};
use crate::widgets::{
    latency_color, latency_text, region_badge, region_display, sans_title, search_input, status_dot,
};
use weir_contract::{
    OTHER_REGION, REGION_ORDER, is_informational_node, normalize_region, weir_text,
};

pub(crate) fn region_breakdown(nodes: &[NodeInfo]) -> Vec<(&'static str, usize)> {
    let mut groups = Vec::new();
    let regular = || {
        nodes
            .iter()
            .filter(|node| !is_informational_node(&node.name))
    };
    for region in REGION_ORDER {
        let count = regular()
            .filter(|node| normalize_region(&node.region) == region)
            .count();
        if count > 0 {
            groups.push((region, count));
        }
    }
    let other = regular()
        .filter(|node| normalize_region(&node.region) == OTHER_REGION)
        .count();
    if other > 0 {
        groups.push((OTHER_REGION, other));
    }
    groups
}

fn node_subtext(node: &NodeInfo) -> String {
    if is_informational_node(&node.name) {
        return weir_text!("信息项", "Info").to_string();
    }
    if node.multiplier == "live" || node.multiplier.is_empty() {
        format!("{} · {}", node.protocol, node.group)
    } else {
        format!("{} · {} · {}", node.protocol, node.multiplier, node.group)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum NodeSort {
    #[default]
    Default,
    Latency,
}

pub(crate) fn node_latency_sort_ms(node: &NodeInfo, jitter: i32, test_shift: i32) -> Option<u16> {
    if is_informational_node(&node.name) {
        return None;
    }
    let (latency, tested) = node.latency_state(jitter, test_shift);
    if !tested {
        return None;
    }
    latency.filter(|ms| *ms > 0)
}

/// Visible node ids for the current region/query filter. Informational rows
/// always sink below real nodes while keeping their relative order.
fn node_search_key(node: &NodeInfo) -> String {
    format!(
        "{}\n{}\n{}\n{}\n{}",
        node.name, node.code, node.region, node.group, node.protocol
    )
    .to_lowercase()
}

fn filtered_node_ids_impl(
    nodes: &[NodeInfo],
    search_keys: Option<&[String]>,
    region: Option<&'static str>,
    query: &str,
    sort: NodeSort,
    jitter: i32,
    test_shift: i32,
) -> Vec<usize> {
    let query = query.trim().to_lowercase();
    let mut entries: Vec<(bool, Option<u16>, usize, usize)> = Vec::with_capacity(nodes.len());
    for (pos, node) in nodes.iter().enumerate() {
        if let Some(wanted) = region
            && normalize_region(&node.region) != wanted
        {
            continue;
        }
        if !query.is_empty() {
            let matched = match search_keys.and_then(|keys| keys.get(pos)) {
                Some(key) => key.contains(&query),
                None => {
                    node.name.to_lowercase().contains(&query)
                        || node.code.to_lowercase().contains(&query)
                        || node.region.to_lowercase().contains(&query)
                        || node.group.to_lowercase().contains(&query)
                        || node.protocol.to_lowercase().contains(&query)
                }
            };
            if !matched {
                continue;
            }
        }
        entries.push((
            is_informational_node(&node.name),
            node_latency_sort_ms(node, jitter, test_shift),
            pos,
            node.id,
        ));
    }
    match sort {
        NodeSort::Default => entries.sort_by_key(|(is_info, _, pos, _)| (*is_info, *pos)),
        NodeSort::Latency => entries.sort_by_key(|(is_info, latency, pos, _)| {
            let bucket = if *is_info {
                2u8
            } else if latency.is_some() {
                0u8
            } else {
                1u8
            };
            (bucket, latency.unwrap_or(u16::MAX), *pos)
        }),
    }
    entries.into_iter().map(|(_, _, _, id)| id).collect()
}

#[cfg(test)]
pub(crate) fn filtered_node_ids(
    nodes: &[NodeInfo],
    region: Option<&'static str>,
    query: &str,
) -> Vec<usize> {
    filtered_node_ids_impl(nodes, None, region, query, NodeSort::Default, 0, 0)
}

#[cfg(test)]
pub(crate) fn filtered_node_ids_sorted(
    nodes: &[NodeInfo],
    region: Option<&'static str>,
    query: &str,
    sort: NodeSort,
) -> Vec<usize> {
    filtered_node_ids_impl(nodes, None, region, query, sort, 0, 0)
}

pub struct ProxiesDelegate {
    pub(crate) nodes: Vec<NodeInfo>,
    search_keys: Vec<String>,
    subtexts: Vec<String>,
    pub(crate) filtered: Vec<usize>,
    pub(crate) active_node_id: usize,
    pub(crate) region: Option<&'static str>,
    pub(crate) query: String,
    pub(crate) sort: NodeSort,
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
            search_keys: Vec::new(),
            subtexts: Vec::new(),
            filtered: Vec::new(),
            active_node_id,
            region: None,
            query: String::new(),
            sort: NodeSort::Default,
            jitter: 0,
            test_shift: 0,
            selected_ix: None,
            weak_app,
        };
        this.refresh_caches();
        this.apply_filter();
        this
    }

    pub(crate) fn set_nodes(&mut self, nodes: Vec<NodeInfo>, active_node_id: usize) {
        self.nodes = nodes;
        self.active_node_id = active_node_id;
        self.refresh_caches();
        self.apply_filter();
    }

    fn refresh_caches(&mut self) {
        self.search_keys = self.nodes.iter().map(node_search_key).collect();
        self.subtexts = self.nodes.iter().map(node_subtext).collect();
    }

    pub(crate) fn apply_filter(&mut self) {
        if self.search_keys.len() != self.nodes.len() || self.subtexts.len() != self.nodes.len() {
            self.refresh_caches();
        }
        self.filtered = filtered_node_ids_impl(
            &self.nodes,
            Some(&self.search_keys),
            self.region,
            &self.query,
            self.sort,
            self.jitter,
            self.test_shift,
        );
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
        let node = self.nodes.get(node_id)?;
        let active = node.id == self.active_node_id;
        let p = palette(cx.theme().is_dark());
        let (latency, tested) = self.latency_state(node);
        let testing = node.testing;
        let dot_color = if testing {
            p.muted
        } else {
            latency_color(latency, tested, p)
        };
        let latency_str = if testing {
            weir_text!("测速中…", "Testing…").to_string()
        } else {
            latency_text(latency, tested)
        };
        let text_color = if testing {
            p.muted
        } else {
            match crate::widgets::latency_tier(latency, tested) {
                crate::widgets::LatencyTier::Untested => p.faint,
                crate::widgets::LatencyTier::Good => p.fg,
                crate::widgets::LatencyTier::Elevated => p.muted,
                crate::widgets::LatencyTier::Bad => p.red.opacity(0.92),
            }
        };
        let node_name = node.name.clone();
        let subtext = self
            .subtexts
            .get(node_id)
            .cloned()
            .unwrap_or_else(|| node_subtext(node));

        let details = {
            let weak = self.weak_app.clone();
            div()
                .id(("node-info", node_id))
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
                            .child(node_name.clone()),
                    )
                    .child(
                        div()
                            .min_w_0()
                            .truncate()
                            .text_size(px(10.5))
                            .text_color(p.muted)
                            .child(subtext),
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
                            .text_color(text_color)
                            .child(latency_str),
                    ),
            )
            .child(details);

        Some(
            ListItem::new(("proxy-node", node_id))
                .selected(active)
                .accessibility_label(node_name)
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
        let no_nodes = self.nodes.is_empty();
        let title = if no_nodes {
            weir_text!("暂无可用节点", "No nodes available")
        } else {
            weir_text!("没有匹配的节点", "No matching nodes")
        };
        let hint = if no_nodes {
            weir_text!(
                "按 Ctrl+V 粘贴订阅链接或单条节点（纯本地解析）",
                "Press Ctrl+V to paste a subscription URL or a node (parsed locally)"
            )
        } else {
            weir_text!(
                "换个地区、协议或更短的关键词试试。",
                "Try another region, protocol, or a shorter keyword."
            )
        };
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
            .child(div().text_size(px(13.)).text_color(p.fg).child(title))
            .child(div().text_size(px(11.)).text_color(p.muted).child(hint))
    }
}

fn proxy_sort_control(current: NodeSort, p: Palette, weak: &WeakEntity<WeirApp>) -> AnyElement {
    let options = [
        (
            NodeSort::Default,
            "node-sort-default",
            weir_text!("默认", "Default"),
            weir_text!("默认排序", "Default order"),
        ),
        (
            NodeSort::Latency,
            "node-sort-latency",
            weir_text!("按延迟", "Latency"),
            weir_text!("按延迟排序", "Sort by latency"),
        ),
    ];
    h_flex()
        .items_center()
        .gap(px(2.))
        .p(px(2.))
        .rounded(px(9.))
        .border_1()
        .border_color(p.border)
        .bg(p.bg)
        .children(options.into_iter().map(|(sort, id, label, aria)| {
            let selected = current == sort;
            let weak = weak.clone();
            div()
                .id(id)
                .role(Role::Button)
                .aria_label(aria)
                .cursor_pointer()
                .h(px(26.))
                .px(px(8.))
                .flex()
                .items_center()
                .rounded(px(7.))
                .text_size(px(11.5))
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
                        app.set_proxy_sort(sort, window, cx);
                    });
                })
                .child(label)
        }))
        .into_any_element()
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

    pub(crate) fn set_proxy_sort(
        &mut self,
        sort: NodeSort,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.proxy_sort == sort {
            return;
        }
        self.proxy_sort = sort;
        self.proxies_list.update(cx, |list, cx| {
            let delegate = list.delegate_mut();
            delegate.sort = sort;
            delegate.apply_filter();
            cx.notify();
        });
        self.sync_proxy_list_selection(window, cx);
        cx.notify();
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
                .map(|group| {
                    group
                        .nodes
                        .iter()
                        .filter(|node| !is_informational_node(&node.name))
                        .map(|node| node.name.clone())
                        .collect()
                })
                .unwrap_or_default();
            if names.is_empty() {
                self.testing_all = false;
                return;
            }
            self.testing_active = true;
            self.testing_generation = None;
            self.test_start_tick = self.snapshot.tick;
            self.begin_delay_testing(names.clone(), cx);
            self.bridge.send(BridgeCommand::TestDelays(names));
            self.trigger_radial_pulse(crate::widgets::RadialPulseKind::Sonar, cx);
            self.sync_radial(cx);
            cx.notify();
            return;
        }
        self.proxies_list.update(cx, |list, cx| {
            let delegate = list.delegate_mut();
            delegate.test_shift = 0;
            delegate.apply_filter();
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
                    let delegate = list.delegate_mut();
                    delegate.test_shift = app.test_shift();
                    delegate.apply_filter();
                    cx.notify();
                });
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn render_proxies(&self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let p = palette(self.dark);
        let compact = is_compact(window);
        let pad_x = crate::page_layout::page_pad_x(compact);
        let selected_nodes = self
            .groups
            .get(self.selected_group)
            .map(|group| group.nodes.as_slice())
            .unwrap_or(&[]);
        let regions = &self.proxies_regions;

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
        let sort_control = || proxy_sort_control(self.proxy_sort, p, &weak);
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
                        .child(sort_control())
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
                .child(sort_control())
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
            .items_center()
            .child(
                v_flex()
                    .w_full()
                    .max_w(px(crate::page_layout::PAGE_MAX_WIDTH))
                    .mx_auto()
                    .flex_1()
                    .min_h_0()
                    .px(px(pad_x))
                    .pt(px(if compact { 12. } else { 20. }))
                    .pb(px(if compact { 8. } else { 12. }))
                    .child(header)
                    .when_some(group_pills, |this, pills| this.child(pills))
                    .child(toolbar)
                    .child(list_card),
            )
            .into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use super::{NodeSort, filtered_node_ids, node_subtext, region_breakdown};
    use crate::mock::NodeInfo;
    use weir_contract::{OTHER_REGION, weir_text};

    fn node(id: usize, name: &str, region: &str) -> NodeInfo {
        NodeInfo {
            id,
            region: region.into(),
            group: "PROXY".into(),
            code: format!("{:02}", id + 1),
            name: name.into(),
            protocol: "VLESS".into(),
            multiplier: "live".into(),
            base_latency: 0,
            timeout: false,
            real: true,
            tested: false,
            testing: false,
            latency: None,
        }
    }

    #[test]
    fn cached_search_keys_preserve_filter_matches_and_info_sink_order() {
        let nodes = vec![
            node(0, "官网：任意.快车.com", OTHER_REGION),
            node(1, "香港 01", "HK"),
            node(2, "永久流量:20.0G", OTHER_REGION),
            node(3, "Tokyo Edge 02", "JP"),
        ];
        let keys: Vec<String> = nodes.iter().map(super::node_search_key).collect();
        for (region, query) in [
            (None, ""),
            (None, "香港"),
            (None, "流量"),
            (Some("JP"), "tokyo"),
            (Some("HK"), "vless"),
            (None, "missing"),
        ] {
            assert_eq!(
                super::filtered_node_ids_impl(
                    &nodes,
                    Some(&keys),
                    region,
                    query,
                    NodeSort::Default,
                    0,
                    0
                ),
                filtered_node_ids(&nodes, region, query),
                "cached filter diverged for region={region:?} query={query:?}"
            );
        }
    }

    #[test]
    fn info_rows_sink_and_keep_minimal_gray_label() {
        let nodes = vec![
            node(0, "官网：任意.快车.com", OTHER_REGION),
            node(1, "香港 01", "HK"),
            node(2, "永久流量:20.0G", OTHER_REGION),
            node(3, "马来西亚·AWS", "MY"),
            node(4, "剩余流量：120GB", OTHER_REGION),
            node(5, "印度·电信", "IN"),
            node(6, "土耳其·直连", "TR"),
            node(7, "意大利·直连", "IT"),
            node(8, "法国·直连", "FR"),
        ];
        let ids = filtered_node_ids(&nodes, None, "");
        assert_eq!(ids, vec![1, 3, 5, 6, 7, 8, 0, 2, 4]);
        let regions = region_breakdown(&nodes);
        assert_eq!(
            regions,
            vec![
                ("HK", 1),
                ("MY", 1),
                ("IN", 1),
                ("FR", 1),
                ("IT", 1),
                ("TR", 1)
            ]
        );
        assert!(regions.iter().all(|(region, _)| *region != OTHER_REGION));
        assert_eq!(node_subtext(&nodes[0]), weir_text!("信息项", "Info"));
        assert!(node_subtext(&nodes[1]).contains("VLESS"));
        let filtered = filtered_node_ids(&nodes, None, "香港");
        assert_eq!(filtered, vec![1]);
        let info_only = filtered_node_ids(&nodes, None, "流量");
        assert_eq!(info_only, vec![2, 4]);
    }

    fn node_with_latency(
        id: usize,
        name: &str,
        region: &str,
        tested: bool,
        latency: Option<u16>,
    ) -> NodeInfo {
        let mut item = node(id, name, region);
        item.tested = tested;
        item.latency = latency;
        item
    }

    #[test]
    fn latency_sort_orders_tested_ascending_and_sinks_untested_timeout_failed() {
        use super::filtered_node_ids_sorted;

        let nodes = vec![
            node_with_latency(0, "慢速 HK", "HK", true, Some(180)),
            node_with_latency(1, "快速 HK", "HK", true, Some(42)),
            node_with_latency(2, "未测 HK", "HK", false, None),
            node_with_latency(3, "超时 HK", "HK", true, None),
            node_with_latency(4, "中速 JP", "JP", true, Some(88)),
            node_with_latency(5, "快速 JP", "JP", true, Some(65)),
            node(6, "官网：任意.快车.com", OTHER_REGION),
        ];
        assert_eq!(
            filtered_node_ids_sorted(&nodes, None, "", NodeSort::Default),
            vec![0, 1, 2, 3, 4, 5, 6]
        );
        assert_eq!(
            filtered_node_ids_sorted(&nodes, None, "", NodeSort::Latency),
            vec![1, 5, 4, 0, 2, 3, 6],
            "tested nodes sort by latency ascending; untested, timeout and info rows sink stably"
        );
        assert_eq!(
            filtered_node_ids_sorted(&nodes, Some("HK"), "", NodeSort::Latency),
            vec![1, 0, 2, 3]
        );
        assert_eq!(
            filtered_node_ids_sorted(&nodes, Some("JP"), "快速", NodeSort::Latency),
            vec![5]
        );
        assert_eq!(
            filtered_node_ids_sorted(&nodes, Some("HK"), "超时", NodeSort::Latency),
            vec![3]
        );
    }
}
