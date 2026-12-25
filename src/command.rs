use std::cell::Cell;
use std::rc::Rc;

use gpui_kit::component::{
    ActiveTheme as _, Icon, IconName, IndexPath, WindowExt as _,
    command::{Command, CommandEntry, CommandGroup, CommandItem},
    dialog::DialogEntrance,
    h_flex, v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use weir_contract::weir_text;

use crate::app::{Page, TakeoverMemory, WeirApp, master_command_row};
use crate::mock::ProxyMode;
use crate::theme::{MONO_FAMILY, palette};

/// Leaves room for the dialog margin, query field and footer inside the
/// compact window; the palette must never push its last rows off-screen.
pub(crate) fn command_list_max_height(viewport_height: f32) -> f32 {
    (viewport_height - 220.0).clamp(180.0, 560.0)
}

pub(crate) fn command_nodes_caption(node_count: usize, group_count: Option<usize>) -> String {
    match group_count {
        Some(groups) => format!(
            weir_text!("{} 个节点 · {} 个分组", "{} nodes · {} groups"),
            node_count, groups
        ),
        None => format!(weir_text!("{} 个节点", "{} nodes"), node_count),
    }
}

pub(crate) fn command_escape_hint(query_present: bool) -> &'static str {
    if query_present {
        weir_text!("清空", "Clear")
    } else {
        weir_text!("关闭", "Close")
    }
}

#[derive(Clone)]
pub(crate) enum CommandTarget {
    Navigate(Page),
    SetMode(ProxyMode),
    ToggleTheme,
    ToggleSystemProxy,
    ToggleTun,
    ToggleCore,
    SelectNode(usize),
    OpenConsole,
}

/// System proxy row state honors the strict takeover mutual exclusion and the
/// master-switch pause memory so Ctrl+K mirrors the overview cards.
pub(crate) fn system_proxy_command_state(
    system_proxy_on: bool,
    tun_enabled: bool,
    remembered: Option<TakeoverMemory>,
) -> (&'static str, bool) {
    if tun_enabled {
        (
            weir_text!(
                "不可用 · 虚拟网卡 (TUN) 开启中，请先关闭",
                "Unavailable · TUN is on, turn it off first"
            ),
            false,
        )
    } else if system_proxy_on {
        (
            weir_text!("已开启 · 点击关闭", "On · click to turn off"),
            true,
        )
    } else if remembered == Some(TakeoverMemory::SystemProxy) {
        (
            weir_text!(
                "已随总开关暂停 · 点击恢复",
                "Paused with master switch · click to resume"
            ),
            false,
        )
    } else if remembered.is_some() {
        (
            weir_text!(
                "已关闭 · 点击开启并切换",
                "Off · click to enable and switch"
            ),
            false,
        )
    } else {
        (
            weir_text!("已关闭 · 点击开启", "Off · click to enable"),
            false,
        )
    }
}

/// TUN row state mirrors the same mutual-exclusion and pause-memory rule.
pub(crate) fn tun_command_state(
    system_proxy_on: bool,
    tun_enabled: bool,
    remembered: Option<TakeoverMemory>,
) -> (&'static str, bool) {
    if tun_enabled {
        (
            weir_text!("已开启 · 点击关闭", "On · click to turn off"),
            true,
        )
    } else if system_proxy_on {
        (
            weir_text!(
                "不可用 · 系统代理开启中，请先关闭",
                "Unavailable · system proxy is on, turn it off first"
            ),
            false,
        )
    } else if remembered == Some(TakeoverMemory::Tun) {
        (
            weir_text!(
                "已随总开关暂停 · 点击恢复",
                "Paused with master switch · click to resume"
            ),
            false,
        )
    } else if remembered.is_some() {
        (
            weir_text!(
                "已关闭 · 点击开启并切换",
                "Off · click to enable and switch"
            ),
            false,
        )
    } else {
        (
            weir_text!("已关闭 · 点击开启", "Off · click to enable"),
            false,
        )
    }
}

#[derive(Clone)]
struct CommandRowDef {
    label: String,
    caption: String,
    keywords: Vec<String>,
    leading: Option<IconName>,
    trailing: Option<String>,
    checked: bool,
    target: CommandTarget,
}

#[derive(Clone)]
struct CommandSectionDef {
    title: &'static str,
    rows: Vec<CommandRowDef>,
}

impl WeirApp {
    fn command_snapshot(&self) -> Vec<CommandSectionDef> {
        let mut sections = Vec::new();

        sections.push(CommandSectionDef {
            title: weir_text!("导航", "Navigation"),
            rows: vec![
                command_row(
                    weir_text!("概览", "Overview"),
                    weir_text!(
                        "延迟、模式、系统代理与虚拟网卡",
                        "Latency, mode, system proxy and TUN"
                    ),
                    vec!["home", "ring", "latency", weir_text!("概览", "overview")],
                    Some(IconName::LayoutDashboard),
                    None,
                    false,
                    CommandTarget::Navigate(Page::Overview),
                ),
                command_row(
                    weir_text!("节点", "Nodes"),
                    self.palette_nodes_caption(),
                    vec![
                        "nodes",
                        "servers",
                        "list",
                        weir_text!("节点", "nodes"),
                        weir_text!("分组", "groups"),
                    ],
                    Some(IconName::Network),
                    None,
                    false,
                    CommandTarget::Navigate(Page::Proxies),
                ),
                command_row(
                    weir_text!("流量", "Traffic"),
                    weir_text!("实时速率与活动连接", "Live rate and active connections"),
                    vec![
                        "connections",
                        "rate",
                        "chart",
                        weir_text!("流量", "traffic"),
                    ],
                    Some(IconName::ChartPie),
                    None,
                    false,
                    CommandTarget::Navigate(Page::Traffic),
                ),
                command_row(
                    weir_text!("设置", "Settings"),
                    weir_text!("外观、启动与维护", "Appearance, startup and maintenance"),
                    vec![
                        "theme",
                        "about",
                        "preferences",
                        weir_text!("设置", "settings"),
                    ],
                    Some(IconName::Settings),
                    None,
                    false,
                    CommandTarget::Navigate(Page::Settings),
                ),
            ],
        });

        let system_proxy_on = self.config.system_proxy_on;
        let tun_enabled = self
            .supervisor
            .as_ref()
            .map(|snapshot| snapshot.tun.enabled)
            .unwrap_or(false);
        let remembered = self.takeover_memory();
        let (system_proxy_caption, system_proxy_checked) =
            system_proxy_command_state(system_proxy_on, tun_enabled, remembered);
        let (tun_caption, tun_checked) =
            tun_command_state(system_proxy_on, tun_enabled, remembered);
        let (core_label, core_caption) =
            master_command_row(self.proxy_on, tun_enabled, system_proxy_on, remembered);
        let mut proxy_rows = vec![
            command_row(
                weir_text!("系统代理", "System proxy"),
                system_proxy_caption,
                vec![
                    "system",
                    "proxy",
                    "toggle",
                    "on",
                    "off",
                    weir_text!("系统代理", "system proxy"),
                ],
                Some(IconName::Globe),
                None,
                system_proxy_checked,
                CommandTarget::ToggleSystemProxy,
            ),
            command_row(
                weir_text!("虚拟网卡 (TUN)", "Virtual NIC (TUN)"),
                tun_caption,
                vec![
                    "tun",
                    "vpn",
                    "virtual",
                    "nic",
                    weir_text!("虚拟网卡", "virtual nic"),
                    "tun",
                ],
                Some(IconName::Network),
                None,
                tun_checked,
                CommandTarget::ToggleTun,
            ),
            command_row(
                core_label,
                core_caption,
                vec![
                    "core",
                    "pause",
                    "resume",
                    "stop",
                    "start",
                    weir_text!("核心", "core"),
                    weir_text!("暂停", "pause"),
                    weir_text!("恢复", "resume"),
                ],
                None,
                None,
                false,
                CommandTarget::ToggleCore,
            ),
        ];
        for mode in ProxyMode::ALL {
            let caption = match mode {
                ProxyMode::Rule => weir_text!("按规则分流", "Route by rules"),
                ProxyMode::Global => {
                    weir_text!("全部流量走所选节点", "Send all traffic via selected node")
                }
                ProxyMode::Direct => weir_text!("全部直连", "Connect directly"),
            };
            let icon = match mode {
                ProxyMode::Rule => IconName::Settings2,
                ProxyMode::Global => IconName::Globe,
                ProxyMode::Direct => IconName::ArrowRight,
            };
            proxy_rows.push(command_row(
                &format!(weir_text!("{}模式", "{} mode"), mode.label_zh()),
                caption.to_string(),
                vec!["mode", "routing", "policy", mode.label(), mode.label_zh()],
                Some(icon),
                None,
                self.mode == mode,
                CommandTarget::SetMode(mode),
            ));
        }
        sections.push(CommandSectionDef {
            title: weir_text!("代理", "Proxy"),
            rows: proxy_rows,
        });

        sections.push(CommandSectionDef {
            title: weir_text!("外观", "Appearance"),
            rows: vec![command_row(
                if self.dark {
                    weir_text!("切换到纸白", "Switch to Paper")
                } else {
                    weir_text!("切换到墨黑", "Switch to Ink")
                },
                format!(
                    weir_text!("当前：{}", "Current: {}"),
                    if self.dark {
                        weir_text!("墨黑", "Ink")
                    } else {
                        weir_text!("纸白", "Paper")
                    }
                ),
                vec![
                    "theme",
                    "paper",
                    "ink",
                    "dark",
                    "light",
                    "appearance",
                    weir_text!("主题", "theme"),
                ],
                Some(if self.dark {
                    IconName::Sun
                } else {
                    IconName::Moon
                }),
                None,
                false,
                CommandTarget::ToggleTheme,
            )],
        });

        sections.push(CommandSectionDef {
            title: weir_text!("控制台", "Console"),
            rows: vec![command_row(
                weir_text!("打开 CLI 控制台", "Open CLI console"),
                weir_text!(
                    "安全体检 (audit) 与 AI Agent 集成（纯黑终端视图，按需启动）",
                    "Security audit and AI agent integration (black terminal view, launched on demand)"
                ),
                vec![
                    "console",
                    "cli",
                    "terminal",
                    "audit",
                    "ai",
                    weir_text!("控制台", "console"),
                    weir_text!("体检", "audit"),
                    weir_text!("终端", "terminal"),
                ],
                Some(IconName::SquareTerminal),
                None,
                false,
                CommandTarget::OpenConsole,
            )],
        });

        let jitter = self.snapshot.jitter as i32;
        let test_shift = self.test_shift();
        let node_rows = self
            .nodes
            .iter()
            .map(|node| {
                let latency = node
                    .latency_ms(jitter, test_shift)
                    .map(|ms| format!("{ms} ms"))
                    .unwrap_or_else(|| weir_text!("超时", "Timeout").to_string());
                command_row(
                    &node.name,
                    format!(
                        "{} · {} · {} · {}",
                        crate::widgets::region_display(&node.region),
                        node.protocol,
                        latency,
                        node.group
                    ),
                    vec![
                        node.code.clone(),
                        node.region.to_string(),
                        crate::widgets::region_display(&node.region).to_string(),
                        node.protocol.to_string(),
                        node.group.to_string(),
                    ],
                    None,
                    Some(latency),
                    node.id == self.active_node_id,
                    CommandTarget::SelectNode(node.id),
                )
            })
            .collect();
        sections.push(CommandSectionDef {
            title: weir_text!("节点", "Nodes"),
            rows: node_rows,
        });

        sections
    }

    pub(crate) fn open_command_palette(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if window.has_active_dialog(cx) {
            return;
        }
        let sections = Rc::new(self.command_snapshot());
        let command_state = self.command_state.clone();
        command_state.update(cx, |state, cx| {
            state.set_query("", window, cx);
        });

        let weak = cx.weak_entity();
        let focus_on_mount = Rc::new(Cell::new(true));
        let list_max_h = command_list_max_height(window.viewport_size().height.as_f32());

        window.open_dialog(cx, move |dialog, window, _| {
            let dialog_w = 620.0_f32
                .min(window.viewport_size().width.as_f32() - 48.0)
                .max(320.0);
            let sections_entries = sections.clone();
            let sections_confirm = sections.clone();
            let state = command_state.clone();
            let weak = weak.clone();
            let focus_on_mount = focus_on_mount.clone();

            dialog
                .close_button(false)
                .p_0()
                .w(px(dialog_w))
                .centered()
                .overlay_closable(true)
                .entrance(DialogEntrance::FadeSlide)
                .content(move |content, window, cx| {
                    if focus_on_mount.replace(false) {
                        let state = state.clone();
                        window.defer(cx, move |window, cx| {
                            let handle = state.read(cx).focus_handle(cx);
                            handle.focus(window, cx);
                        });
                    }
                    let entries = build_command_entries(&sections_entries);
                    let confirm_owner = weak.clone();
                    let confirm_sections = sections_confirm.clone();
                    let command = with_command_entries(
                        Command::new(&state)
                            .bordered(false)
                            .rounded(px(14.))
                            .placeholder(weir_text!("搜索命令或节点…", "Search commands or nodes…"))
                            .max_h(px(list_max_h))
                            .empty(|_, _, cx| {
                                let p = palette(cx.theme().is_dark());
                                v_flex()
                                    .w_full()
                                    .items_center()
                                    .gap(px(6.))
                                    .py(px(30.))
                                    .child(
                                        div()
                                            .text_size(px(18.))
                                            .text_color(p.muted)
                                            .child(Icon::new(IconName::Search)),
                                    )
                                    .child(div().text_size(px(13.)).text_color(p.fg).child(
                                        weir_text!("没有匹配的结果。", "No matching results."),
                                    ))
                                    .child(div().text_size(px(11.)).text_color(p.muted).child(
                                        weir_text!(
                                            "试试“节点”“墨黑”“规则”或地区代码。",
                                            "Try \"nodes\", \"Ink\", \"Rule\" or a region code."
                                        ),
                                    ))
                            })
                            .footer(|state, _, cx| {
                                let p = palette(cx.theme().is_dark());
                                let esc_label = command_escape_hint(!state.query(cx).is_empty());
                                h_flex()
                                    .w_full()
                                    .items_center()
                                    .justify_between()
                                    .px(px(14.))
                                    .py(px(9.))
                                    .border_t_1()
                                    .border_color(p.border)
                                    .child(
                                        h_flex()
                                            .items_center()
                                            .gap(px(14.))
                                            .child(footer_hint(
                                                "↑↓",
                                                weir_text!("选择", "Select"),
                                                p,
                                            ))
                                            .child(footer_hint(
                                                "Enter",
                                                weir_text!("确认", "Confirm"),
                                                p,
                                            ))
                                            .child(footer_hint("Esc", esc_label, p)),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(10.5))
                                            .text_color(p.faint)
                                            .child(weir_text!("Weir 命令", "Weir commands")),
                                    )
                            })
                            .on_confirm(move |ix: IndexPath, window, cx| {
                                let target = confirm_sections
                                    .get(ix.section)
                                    .and_then(|section| section.rows.get(ix.row))
                                    .map(|row| row.target.clone());
                                if let Some(target) = target {
                                    let _ = confirm_owner.update(cx, |app, cx| {
                                        app.apply_command(target, window, cx);
                                    });
                                }
                                window.close_dialog(cx);
                            }),
                        entries,
                    );
                    content.child(command)
                })
        });
    }

    fn apply_command(
        &mut self,
        target: CommandTarget,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match target {
            CommandTarget::Navigate(page) => self.go_to_page(page, window, cx),
            CommandTarget::SetMode(mode) => self.set_mode(mode, cx),
            CommandTarget::ToggleTheme => self.toggle_theme(window, cx),
            CommandTarget::ToggleSystemProxy => {
                let tun_enabled = self
                    .supervisor
                    .as_ref()
                    .map(|snapshot| snapshot.tun.enabled)
                    .unwrap_or(false);
                let next = !self.config.system_proxy_on;
                if next && tun_enabled {
                    self.tun_error = Some(
                        weir_text!(
                            "虚拟网卡 (TUN) 已开启；系统代理与 TUN 互斥，请先关闭虚拟网卡 (TUN)",
                            "TUN is on; system proxy and TUN are mutually exclusive, turn off TUN first"
                        )
                        .to_string(),
                    );
                    cx.notify();
                } else {
                    self.set_system_proxy_enabled(next, window, cx);
                }
            }
            CommandTarget::ToggleTun => {
                let tun_enabled = self
                    .supervisor
                    .as_ref()
                    .map(|snapshot| snapshot.tun.enabled)
                    .unwrap_or(false);
                let next = !tun_enabled;
                if next && self.config.system_proxy_on {
                    self.tun_error = Some(
                        weir_text!(
                            "系统代理已开启；系统代理与虚拟网卡 (TUN) 互斥，请先关闭系统代理",
                            "System proxy is on; system proxy and TUN are mutually exclusive, turn off the system proxy first"
                        )
                        .to_string(),
                    );
                    cx.notify();
                } else {
                    self.start_tun_enable(next, cx);
                }
            }
            CommandTarget::ToggleCore => self.toggle_core(window, cx),
            CommandTarget::SelectNode(id) => self.select_node(id, window, cx),
            CommandTarget::OpenConsole => self.open_console(window, cx),
        }
    }
}

fn command_row(
    label: &str,
    caption: impl Into<String>,
    keywords: impl IntoIterator<Item = impl Into<String>>,
    leading: Option<IconName>,
    trailing: Option<String>,
    checked: bool,
    target: CommandTarget,
) -> CommandRowDef {
    CommandRowDef {
        label: label.to_string(),
        caption: caption.into(),
        keywords: keywords.into_iter().map(Into::into).collect(),
        leading,
        trailing,
        checked,
        target,
    }
}

fn build_command_entries(sections: &[CommandSectionDef]) -> Vec<CommandEntry> {
    let mut entries = Vec::new();
    for (section_ix, section) in sections.iter().enumerate() {
        if section_ix > 0 {
            entries.push(CommandEntry::Separator);
        }
        let mut group = CommandGroup::new().label(section.title);
        for row in &section.rows {
            group = group.item(command_item(row.clone()));
        }
        entries.push(CommandEntry::Group(group));
    }
    entries
}

fn command_item(row: CommandRowDef) -> CommandItem {
    let label = row.label.clone();
    let keywords = row.keywords.clone();
    CommandItem::new()
        .label(label)
        .keywords(keywords)
        .child(move |_, cx| {
            let p = palette(cx.theme().is_dark());
            h_flex()
                .w_full()
                .min_w_0()
                .items_center()
                .gap(px(10.))
                .when_some(row.leading.clone(), |this, icon| {
                    this.child(
                        div()
                            .flex_shrink_0()
                            .text_size(px(15.))
                            .text_color(p.muted)
                            .child(Icon::new(icon)),
                    )
                })
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .gap(px(1.))
                        .child(
                            div()
                                .min_w_0()
                                .truncate()
                                .text_size(px(13.))
                                .text_color(p.fg)
                                .child(row.label.clone()),
                        )
                        .when(!row.caption.is_empty(), |this| {
                            this.child(
                                div()
                                    .min_w_0()
                                    .truncate()
                                    .text_size(px(10.5))
                                    .text_color(p.muted)
                                    .child(row.caption.clone()),
                            )
                        }),
                )
                .when_some(row.trailing.clone(), |this, trailing| {
                    this.child(
                        div()
                            .flex_shrink_0()
                            .font_family(MONO_FAMILY)
                            .text_size(px(10.5))
                            .text_color(p.muted)
                            .child(trailing),
                    )
                })
                .when(row.checked, |this| {
                    this.child(
                        div()
                            .flex_shrink_0()
                            .text_size(px(14.))
                            .text_color(p.fg)
                            .child(Icon::new(IconName::Check)),
                    )
                })
        })
}

fn with_command_entries(
    command: Command,
    entries: impl IntoIterator<Item = CommandEntry>,
) -> Command {
    entries
        .into_iter()
        .fold(command, |command, entry| match entry {
            CommandEntry::Item(item) => command.item(item),
            CommandEntry::Group(group) => command.group(group),
            CommandEntry::Separator => command.separator(),
        })
}

fn footer_hint(
    keys: &'static str,
    label: &'static str,
    p: crate::theme::Palette,
) -> impl IntoElement {
    h_flex()
        .items_center()
        .gap(px(5.))
        .child(
            div()
                .font_family(MONO_FAMILY)
                .text_size(px(10.))
                .text_color(p.fg.opacity(0.85))
                .child(keys),
        )
        .child(div().text_size(px(10.5)).text_color(p.muted).child(label))
}

#[cfg(test)]
mod tests {
    use super::{
        command_escape_hint, command_list_max_height, command_nodes_caption,
        system_proxy_command_state, tun_command_state,
    };
    use crate::app::TakeoverMemory;
    use weir_contract::weir_text;

    #[test]
    fn command_palette_list_height_fits_compact_and_standard_windows() {
        assert_eq!(command_list_max_height(740.0), 520.0);
        assert_eq!(command_list_max_height(640.0), 420.0);
        assert_eq!(command_list_max_height(360.0), 180.0);
        assert_eq!(command_list_max_height(1200.0), 560.0);
        for viewport in [640.0_f32, 720.0, 740.0, 900.0, 1400.0] {
            let list = command_list_max_height(viewport);
            // query field + footer + focus ring + dialog gaps stay inside the viewport
            assert!(
                list + 220.0 <= viewport.max(400.0),
                "viewport {viewport}: list {list} leaves no room for chrome"
            );
        }
    }

    #[test]
    fn command_palette_copy_tracks_escape_and_unique_node_counts() {
        assert_eq!(command_escape_hint(false), weir_text!("关闭", "Close"));
        assert_eq!(command_escape_hint(true), weir_text!("清空", "Clear"));
        assert_eq!(
            command_nodes_caption(150, Some(2)),
            format!(
                weir_text!("{} 个节点 · {} 个分组", "{} nodes · {} groups"),
                150, 2
            )
        );
        assert_eq!(
            command_nodes_caption(150, None),
            format!(weir_text!("{} 个节点", "{} nodes"), 150)
        );
    }

    #[test]
    fn command_palette_system_proxy_state_maps_to_windows_proxy() {
        assert_eq!(
            system_proxy_command_state(false, false, None),
            (
                weir_text!("已关闭 · 点击开启", "Off · click to enable"),
                false
            )
        );
        assert_eq!(
            system_proxy_command_state(true, false, None),
            (
                weir_text!("已开启 · 点击关闭", "On · click to turn off"),
                true
            )
        );
    }

    #[test]
    fn command_palette_reflects_strict_mutual_exclusion() {
        let (sys_caption, sys_checked) = system_proxy_command_state(false, true, None);
        assert!(sys_caption.contains(weir_text!("不可用", "Unavailable")));
        assert!(!sys_checked);
        assert_eq!(
            tun_command_state(false, true, None),
            (
                weir_text!("已开启 · 点击关闭", "On · click to turn off"),
                true
            )
        );

        let (tun_caption, tun_checked) = tun_command_state(true, false, None);
        assert!(tun_caption.contains(weir_text!("不可用", "Unavailable")));
        assert!(!tun_checked);
        assert_eq!(
            system_proxy_command_state(true, false, None),
            (
                weir_text!("已开启 · 点击关闭", "On · click to turn off"),
                true
            )
        );

        assert_eq!(
            system_proxy_command_state(false, false, None),
            (
                weir_text!("已关闭 · 点击开启", "Off · click to enable"),
                false
            )
        );
        assert_eq!(
            tun_command_state(false, false, None),
            (
                weir_text!("已关闭 · 点击开启", "Off · click to enable"),
                false
            )
        );
    }

    #[test]
    fn command_palette_reflects_pause_memory_and_switch_choice() {
        assert_eq!(
            tun_command_state(false, false, Some(TakeoverMemory::Tun)),
            (
                weir_text!(
                    "已随总开关暂停 · 点击恢复",
                    "Paused with master switch · click to resume"
                ),
                false
            )
        );
        assert_eq!(
            system_proxy_command_state(false, false, Some(TakeoverMemory::SystemProxy)),
            (
                weir_text!(
                    "已随总开关暂停 · 点击恢复",
                    "Paused with master switch · click to resume"
                ),
                false
            )
        );
        assert_eq!(
            system_proxy_command_state(false, false, Some(TakeoverMemory::Tun)),
            (
                weir_text!(
                    "已关闭 · 点击开启并切换",
                    "Off · click to enable and switch"
                ),
                false
            )
        );
        assert_eq!(
            tun_command_state(false, false, Some(TakeoverMemory::SystemProxy)),
            (
                weir_text!(
                    "已关闭 · 点击开启并切换",
                    "Off · click to enable and switch"
                ),
                false
            )
        );
    }
}
