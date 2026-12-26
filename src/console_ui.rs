//! Theme-native CLI console view: compact command bar, left action sidebar
//! and wide output pane. Rendering only: all actions spawn `weir.exe` through
//! `console.rs`.

use gpui_kit::component::{
    Disableable as _, Icon, IconName, Sizable as _, TitleBar,
    button::{Button, ButtonVariants as _},
    h_flex,
    scroll::ScrollableElement as _,
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use weir_contract::weir_text;

use crate::app::{WeirApp, is_compact};
use crate::console::{
    AI_TARGET_DEFS, AUDIT_CHECK_DEFS, CONSOLE_SHORTCUTS, ConsoleCopyTarget, ConsoleFilter,
    ConsoleModule, LineKind, ShortcutRun, console_line_is_issue, console_stats,
    filtered_console_lines, preview_lines,
};
use crate::theme::{MONO_FAMILY, Palette, SANS_FAMILY, palette, tnum};

const SIDEBAR_WIDTH: f32 = 264.;
const COMPACT_SIDEBAR_WIDTH: f32 = 252.;

const AUDIT_OPTIONS: [&str; 4] = [
    weir_text!("连通性", "Connectivity"),
    weir_text!("DNS 泄露", "DNS leak"),
    "UDP-STUN",
    weir_text!("出口纯净度", "Egress quality"),
];

fn line_color(kind: LineKind, p: Palette) -> Hsla {
    match kind {
        LineKind::Command | LineKind::Summary => p.fg,
        LineKind::Info => p.muted,
        LineKind::Pass => p.green,
        LineKind::Warn => p.amber,
        LineKind::Leak | LineKind::Fail => p.red,
        LineKind::Dim => p.faint,
        LineKind::Output => p.fg.opacity(0.9),
    }
}

fn status_color(status: &str, p: Palette) -> Hsla {
    match status {
        "PASS" | "REACHABLE" | "DONE" => p.green,
        "WARN" | "RISK" | "DEGRADED" | "SKIP" | "LEAK" => p.amber,
        "FAIL" | "TIMEOUT" | "BLOCKED" | "HTTP_ERROR" => p.red,
        "RUNNING" => p.fg,
        "INFO" => p.muted,
        _ => p.faint,
    }
}

fn card_surface(p: Palette) -> Div {
    v_flex()
        .bg(p.surface)
        .border_1()
        .border_color(p.border)
        .rounded(px(14.))
}

fn status_pill(dot: Hsla, label: impl Into<SharedString>, p: Palette) -> impl IntoElement {
    let label: SharedString = label.into();
    h_flex()
        .items_center()
        .gap(px(5.))
        .h(px(24.))
        .px(px(8.))
        .rounded(px(999.))
        .border_1()
        .border_color(p.border)
        .bg(p.surface)
        .child(div().flex_shrink_0().size(px(6.)).rounded_full().bg(dot))
        .child(
            div()
                .text_size(px(10.5))
                .text_color(p.muted)
                .whitespace_nowrap()
                .child(label),
        )
}

fn check_row(
    id: (&'static str, usize),
    checked: bool,
    disabled: bool,
    label: impl Into<SharedString>,
    p: Palette,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let label: SharedString = label.into();
    h_flex()
        .id(id)
        .role(Role::Button)
        .aria_label(label.clone())
        .when(!disabled, |this| this.cursor_pointer())
        .w_full()
        .items_center()
        .gap(px(8.))
        .min_h(px(26.))
        .px(px(4.))
        .py(px(2.))
        .rounded(px(6.))
        .when(!disabled, |this| this.hover(move |style| style.bg(p.hover)))
        .on_click(on_click)
        .child(
            div()
                .flex_shrink_0()
                .size(px(15.))
                .rounded(px(4.))
                .border_1()
                .border_color(if disabled {
                    p.border
                } else if checked {
                    p.fg
                } else {
                    p.border
                })
                .bg(if checked { p.fg } else { p.bg })
                .flex()
                .items_center()
                .justify_center()
                .when(checked, |this| {
                    this.child(
                        div()
                            .text_size(px(10.))
                            .text_color(p.bg)
                            .child(Icon::new(IconName::Check)),
                    )
                }),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .truncate()
                .text_size(px(12.))
                .text_color(if disabled {
                    p.muted
                } else if checked {
                    p.fg
                } else {
                    p.muted
                })
                .child(label),
        )
}

fn filter_tab(
    id: &'static str,
    label: &'static str,
    selected: bool,
    filter: ConsoleFilter,
    p: Palette,
    weak: WeakEntity<WeirApp>,
) -> impl IntoElement {
    div()
        .id(id)
        .role(Role::Button)
        .aria_label(label)
        .cursor_pointer()
        .h(px(26.))
        .px(px(9.))
        .flex()
        .items_center()
        .rounded(px(7.))
        .text_size(px(11.))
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
        .on_click(move |_, _, cx| {
            let _ = weak.update(cx, |app, cx| {
                if let Some(console) = app.console.as_mut() {
                    console.filter = filter;
                }
                cx.notify();
            });
        })
        .child(label)
}

fn module_tab(
    id: &'static str,
    label: &'static str,
    selected: bool,
    module: ConsoleModule,
    p: Palette,
    weak: WeakEntity<WeirApp>,
) -> impl IntoElement {
    div()
        .id(id)
        .role(Role::Button)
        .aria_label(label)
        .cursor_pointer()
        .flex_1()
        .min_w_0()
        .h(px(28.))
        .px(px(4.))
        .flex()
        .items_center()
        .justify_center()
        .rounded(px(8.))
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
        .on_click(move |_, _, cx| {
            let _ = weak.update(cx, |app, cx| {
                if let Some(console) = app.console.as_mut()
                    && !console.running
                {
                    console.module = module;
                }
                cx.notify();
            });
        })
        .child(label)
}

impl WeirApp {
    fn console_header(&self, compact: bool, cx: &mut Context<Self>) -> impl IntoElement {
        let p = palette(self.dark);
        let snapshot = self.supervisor.as_ref();
        let online = snapshot.is_some();
        let tun_on = snapshot
            .map(|snapshot| snapshot.tun.enabled)
            .unwrap_or(false);
        let takeover = if tun_on {
            "TUN"
        } else if self.config.system_proxy_on {
            weir_text!("系统代理", "System proxy")
        } else {
            weir_text!("未接管", "Not active")
        };
        let takeover_dot = if tun_on || self.config.system_proxy_on {
            p.green
        } else {
            p.muted
        };
        let local_proxy = if self.config.local_proxy.trim().is_empty() {
            format!(
                "127.0.0.1:{}",
                weir_contract::config_schema::DEFAULT_MIXED_PORT
            )
        } else {
            self.config.local_proxy.clone()
        };
        let console = self.console.as_ref();
        let module = console
            .map(|console| console.module)
            .unwrap_or(ConsoleModule::Audit);
        let running = console.map(|console| console.running).unwrap_or(false);
        let running_loader = self.dot_matrix_console.clone();
        let draft = console
            .map(|console| console.command_draft.clone())
            .unwrap_or_default();
        let selected_any = console.is_some_and(|console| match module {
            ConsoleModule::Audit => console.audit_checks.iter().any(|checked| *checked),
            ConsoleModule::Ai => console.ai_targets.iter().any(|checked| *checked),
            ConsoleModule::Shortcuts => !console.command_draft.trim().is_empty(),
        });
        let can_execute = !running && selected_any;
        let weak_execute = cx.weak_entity();
        let weak_stop = cx.weak_entity();
        let weak_close = cx.weak_entity();

        TitleBar::new()
            .h(px(52.))
            .bg(p.bg)
            .border_color(p.border)
            .pl(px(if compact { 12. } else { 18. }))
            .pr(px(0.))
            .child(
                h_flex()
                    .flex_1()
                    .h_full()
                    .items_center()
                    .gap(px(if compact { 8. } else { 12. }))
                    .justify_between()
                    .child(
                        h_flex()
                            .flex_shrink_0()
                            .items_center()
                            .gap(px(if compact { 6. } else { 9. }))
                            .child(
                                div()
                                    .text_size(px(15.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(p.fg)
                                    .whitespace_nowrap()
                                    .child(weir_text!("Weir 控制台", "Weir Console")),
                            )
                            .when(!compact, |this| {
                                this.child(
                                    div()
                                        .font_family(MONO_FAMILY)
                                        .text_size(px(10.))
                                        .text_color(p.faint)
                                        .child(format!(
                                            "v{}",
                                            weir_contract::build_info::DISPLAY_VERSION
                                        )),
                                )
                            })
                            .child(status_pill(
                                if online { p.green } else { p.amber },
                                if online {
                                    weir_text!("在线", "Online")
                                } else {
                                    weir_text!("离线", "Offline")
                                },
                                p,
                            ))
                            .child(status_pill(takeover_dot, takeover, p))
                            .child(status_pill(p.muted, local_proxy, p)),
                    )
                    .child(
                        h_flex()
                            .flex_1()
                            .min_w_0()
                            .h(px(34.))
                            .items_center()
                            .gap(px(8.))
                            .px(px(11.))
                            .rounded(px(10.))
                            .border_1()
                            .border_color(p.border)
                            .bg(p.surface)
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, window, cx| {
                                    this.focus_handle.focus(window, cx);
                                    cx.stop_propagation();
                                    cx.notify();
                                }),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .font_family(MONO_FAMILY)
                                    .text_size(px(12.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(p.muted)
                                    .child("weir"),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .font_family(MONO_FAMILY)
                                    .text_size(px(12.))
                                    .text_color(if draft.is_empty() { p.faint } else { p.fg })
                                    .child(if draft.is_empty() {
                                        weir_text!(
                                            "输入命令，Enter 执行，↑/↓ 浏览历史",
                                            "Type a command; Enter runs, ↑/↓ browses history"
                                        )
                                        .to_string()
                                    } else {
                                        draft
                                    }),
                            )
                            .when(running, move |this| {
                                this.child(
                                    div()
                                        .flex_shrink_0()
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .child(running_loader.clone()),
                                )
                            }),
                    )
                    .child(
                        h_flex()
                            .flex_shrink_0()
                            .items_center()
                            .gap(px(6.))
                            .mr(px(if compact { 8. } else { 14. }))
                            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                            .when(running, |this| {
                                this.child(
                                    Button::new("console-stop")
                                        .small()
                                        .outline()
                                        .h(px(30.))
                                        .px(px(11.))
                                        .rounded(px(8.))
                                        .label(weir_text!("停止", "Stop"))
                                        .on_click(move |_, _, cx| {
                                            let _ = weak_stop.update(cx, |app, cx| {
                                                app.stop_console_run(cx);
                                            });
                                        }),
                                )
                            })
                            .when(!running, |this| {
                                this.child(
                                    Button::new("console-execute")
                                        .small()
                                        .primary()
                                        .h(px(30.))
                                        .px(px(11.))
                                        .rounded(px(8.))
                                        .label(weir_text!("执行", "Run"))
                                        .disabled(!can_execute)
                                        .on_click(move |_, window, cx| {
                                            let _ = weak_execute.update(cx, |app, cx| {
                                                app.run_console_primary(window, cx);
                                            });
                                        }),
                                )
                            })
                            .child(
                                Button::new("console-close")
                                    .small()
                                    .ghost()
                                    .h(px(30.))
                                    .px(px(10.))
                                    .rounded(px(8.))
                                    .label(weir_text!("关闭", "Close"))
                                    .on_click(move |_, window, cx| {
                                        let _ = weak_close.update(cx, |app, cx| {
                                            app.close_console(window, cx);
                                        });
                                    }),
                            ),
                    ),
            )
    }

    fn console_sidebar(&self, compact: bool, cx: &mut Context<Self>) -> impl IntoElement {
        let p = palette(self.dark);
        let Some(console) = self.console.as_ref() else {
            return card_surface(p);
        };
        let module = console.module;
        let running = console.running;
        let weak = cx.weak_entity();
        let module_bar = h_flex()
            .w_full()
            .items_center()
            .gap(px(2.))
            .p(px(2.))
            .rounded(px(10.))
            .bg(p.bg)
            .border_1()
            .border_color(p.border)
            .child(module_tab(
                "console-module-audit",
                weir_text!("安全体检", "Audit"),
                module == ConsoleModule::Audit,
                ConsoleModule::Audit,
                p,
                weak.clone(),
            ))
            .child(module_tab(
                "console-module-ai",
                weir_text!("AI 集成", "AI"),
                module == ConsoleModule::Ai,
                ConsoleModule::Ai,
                p,
                weak.clone(),
            ))
            .child(module_tab(
                "console-module-shortcuts",
                weir_text!("快捷命令", "Shortcuts"),
                module == ConsoleModule::Shortcuts,
                ConsoleModule::Shortcuts,
                p,
                weak.clone(),
            ));

        let module_key: usize = match module {
            ConsoleModule::Audit => 0,
            ConsoleModule::Ai => 1,
            ConsoleModule::Shortcuts => 2,
        };
        let module_bar = crate::motion_polish::settle_div(
            module_bar,
            ("weir-console-modules", module_key),
            crate::motion_polish::SEGMENT_MS,
            self.settings.reduce_motion,
        );

        let body: AnyElement = match module {
            ConsoleModule::Audit => {
                let mut checks = v_flex().w_full().gap(px(2.));
                for (ix, (id, title, _desc)) in AUDIT_CHECK_DEFS.iter().enumerate() {
                    let weak_row = cx.weak_entity();
                    let checked = console.audit_checks[ix];
                    let status = console.stage_status.get(*id).cloned();
                    let row = h_flex()
                        .w_full()
                        .items_center()
                        .gap(px(6.))
                        .child(div().flex_1().min_w_0().child(check_row(
                            ("console-audit-check", ix),
                            checked,
                            running,
                            AUDIT_OPTIONS[ix],
                            p,
                            move |_: &ClickEvent, _window, cx| {
                                let _ = weak_row.update(cx, |app, cx| {
                                    if let Some(console) = app.console.as_mut()
                                        && !console.running
                                    {
                                        console.audit_checks[ix] = !console.audit_checks[ix];
                                    }
                                    cx.notify();
                                });
                            },
                        )))
                        .when_some(status, |this, status| {
                            let color = status_color(&status, p);
                            this.child(
                                div()
                                    .flex_shrink_0()
                                    .px(px(6.))
                                    .h(px(18.))
                                    .flex()
                                    .items_center()
                                    .rounded(px(999.))
                                    .border_1()
                                    .border_color(color.opacity(0.35))
                                    .text_size(px(9.5))
                                    .text_color(color)
                                    .child(status),
                            )
                        })
                        .child(
                            div()
                                .flex_shrink_0()
                                .max_w(px(96.))
                                .truncate()
                                .text_size(px(10.))
                                .text_color(p.faint)
                                .child(*title),
                        );
                    checks = checks.child(row);
                }
                let weak_audit = cx.weak_entity();
                let weak_webrtc = cx.weak_entity();
                v_flex()
                    .w_full()
                    .gap(px(8.))
                    .child(checks)
                    .child(
                        Button::new("console-run-audit")
                            .small()
                            .primary()
                            .w_full()
                            .h(px(34.))
                            .rounded(px(9.))
                            .label(weir_text!("运行体检", "Run audit"))
                            .disabled(running)
                            .on_click(move |_, window, cx| {
                                let _ = weak_audit.update(cx, |app, cx| {
                                    app.start_console_run(window, cx);
                                });
                            }),
                    )
                    .child(
                        Button::new("console-webrtc")
                            .small()
                            .outline()
                            .w_full()
                            .h(px(32.))
                            .rounded(px(9.))
                            .label(weir_text!(
                                "浏览器 WebRTC 检测",
                                "Browser WebRTC check"
                            ))
                            .disabled(running)
                            .on_click(move |_, window, cx| {
                                let _ = weak_webrtc.update(cx, |app, cx| {
                                    app.start_console_webrtc(window, cx);
                                });
                            }),
                    )
                    .child(
                        div()
                            .text_size(px(10.5))
                            .line_height(px(16.))
                            .text_color(p.faint)
                            .child(weir_text!(
                                "系统级 UDP/STUN 在终端内执行；WebRTC 仅打开系统浏览器检测页。",
                                "System UDP/STUN runs here; WebRTC opens the system browser check page."
                            )),
                    )
                    .into_any_element()
            }
            ConsoleModule::Ai => {
                let mut targets = v_flex().w_full().gap(px(2.));
                for (ix, (_id, label, _paths)) in AI_TARGET_DEFS.iter().enumerate() {
                    let weak_row = cx.weak_entity();
                    let checked = console.ai_targets[ix];
                    targets = targets.child(check_row(
                        ("console-ai-target", ix),
                        checked,
                        running,
                        *label,
                        p,
                        move |_: &ClickEvent, _window, cx| {
                            let _ = weak_row.update(cx, |app, cx| {
                                if let Some(console) = app.console.as_mut()
                                    && !console.running
                                {
                                    console.ai_targets[ix] = !console.ai_targets[ix];
                                }
                                cx.notify();
                            });
                        },
                    ));
                }
                let weak_mcp = cx.weak_entity();
                let weak_dry = cx.weak_entity();
                let weak_ai = cx.weak_entity();
                v_flex()
                    .w_full()
                    .gap(px(8.))
                    .child(targets)
                    .child(
                        div().w_full().h(px(1.)).bg(p.border),
                    )
                    .child(check_row(
                        ("console-ai-forced", 5),
                        true,
                        true,
                        weir_text!("自动注入 NO_PROXY", "Auto-inject NO_PROXY"),
                        p,
                        |_, _, _| {},
                    ))
                    .child(check_row(
                        ("console-ai-mcp", 6),
                        console.with_mcp,
                        running,
                        weir_text!("同时接入 MCP", "Also configure MCP"),
                        p,
                        move |_: &ClickEvent, _window, cx| {
                            let _ = weak_mcp.update(cx, |app, cx| {
                                if let Some(console) = app.console.as_mut()
                                    && !console.running
                                {
                                    console.with_mcp = !console.with_mcp;
                                }
                                cx.notify();
                            });
                        },
                    ))
                    .child(check_row(
                        ("console-ai-dry", 7),
                        console.dry_run,
                        running,
                        weir_text!("仅预览不写入", "Preview only"),
                        p,
                        move |_: &ClickEvent, _window, cx| {
                            let _ = weak_dry.update(cx, |app, cx| {
                                if let Some(console) = app.console.as_mut()
                                    && !console.running
                                {
                                    console.dry_run = !console.dry_run;
                                }
                                cx.notify();
                            });
                        },
                    ))
                    .child(
                        Button::new("console-run-ai")
                            .small()
                            .primary()
                            .w_full()
                            .h(px(34.))
                            .rounded(px(9.))
                            .label(weir_text!("运行集成", "Run integration"))
                            .disabled(running)
                            .on_click(move |_, window, cx| {
                                let _ = weak_ai.update(cx, |app, cx| {
                                    app.start_console_run(window, cx);
                                });
                            }),
                    )
                    .child(
                        div()
                            .text_size(px(10.5))
                            .line_height(px(16.))
                            .text_color(p.faint)
                            .child(weir_text!(
                                "默认仅预览，写前自动备份；强制注入回环与内网 NO_PROXY。",
                                "Preview by default with pre-write backups; loopback and private NO_PROXY are forced."
                            )),
                    )
                    .into_any_element()
            }
            ConsoleModule::Shortcuts => {
                let mut groups = v_flex().w_full().gap(px(4.));
                let mut last_category = "";
                for (ix, shortcut) in CONSOLE_SHORTCUTS.iter().enumerate() {
                    if shortcut.category != last_category {
                        last_category = shortcut.category;
                        if ix > 0 {
                            groups = groups.child(div().w_full().h(px(1.)).bg(p.border));
                        }
                        groups = groups.child(
                            div()
                                .pt(px(4.))
                                .text_size(px(10.5))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(p.faint)
                                .child(shortcut.category),
                        );
                    }
                    let weak_shortcut = cx.weak_entity();
                    let command = shortcut.command;
                    let is_template = shortcut.run == ShortcutRun::Template;
                    let label = command.strip_prefix("weir ").unwrap_or(command);
                    groups = groups.child(
                        div()
                            .id(("console-shortcut", ix))
                            .role(Role::Button)
                            .aria_label(command)
                            .cursor_pointer()
                            .w_full()
                            .min_h(px(30.))
                            .px(px(8.))
                            .py(px(4.))
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(6.))
                            .rounded(px(8.))
                            .text_size(px(11.5))
                            .text_color(p.fg)
                            .hover(move |style| style.bg(p.hover))
                            .on_click(move |_, window, cx| {
                                let _ = weak_shortcut.update(cx, |app, cx| {
                                    app.run_console_shortcut(command, window, cx);
                                });
                            })
                            .child(div().min_w_0().truncate().child(label))
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .text_size(px(9.5))
                                    .text_color(p.faint)
                                    .child(if is_template {
                                        weir_text!("填入", "Fill")
                                    } else {
                                        weir_text!("运行", "Run")
                                    }),
                            ),
                    );
                }
                groups.into_any_element()
            }
        };

        card_surface(p)
            .w(px(if compact {
                COMPACT_SIDEBAR_WIDTH
            } else {
                SIDEBAR_WIDTH
            }))
            .flex_shrink_0()
            .h_full()
            .p(px(10.))
            .gap(px(10.))
            .overflow_hidden()
            .child(module_bar)
            .child(
                v_flex()
                    .id("console-sidebar-scroll")
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_y_scrollbar()
                    .px(px(2.))
                    .pt(px(2.))
                    .pb(px(20.))
                    .child(body),
            )
    }

    fn console_output_pane(&self, compact: bool, cx: &mut Context<Self>) -> impl IntoElement {
        let p = palette(self.dark);
        let Some(console) = self.console.as_ref() else {
            return card_surface(p).flex_1().min_w_0().h_full();
        };
        let stats = console_stats(&console.lines);
        let filter = console.filter;
        let has_lines = !console.lines.is_empty();
        let has_issues = console
            .lines
            .iter()
            .any(|line| console_line_is_issue(line.kind));
        let has_report = console.report_path.is_some();
        let copied_all = console.copy_feedback_matches("all");
        let copied_issues = console.copy_feedback_matches("issues");
        let weak_all = cx.weak_entity();
        let weak_issues = cx.weak_entity();
        let weak_report = cx.weak_entity();
        let weak_clear = cx.weak_entity();
        let weak_filter_all = cx.weak_entity();
        let weak_filter_issues = cx.weak_entity();

        let toolbar_left = h_flex()
            .items_center()
            .gap(px(6.))
            .flex_wrap()
            .child(
                h_flex()
                    .items_center()
                    .gap(px(5.))
                    .child(
                        h_flex()
                            .items_center()
                            .gap(px(5.))
                            .h(px(26.))
                            .px(px(8.))
                            .rounded(px(8.))
                            .bg(p.bg)
                            .border_1()
                            .border_color(p.border)
                            .child(div().size(px(6.)).rounded_full().bg(p.green))
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(p.muted)
                                    .child(weir_text!("通过", "Pass")),
                            )
                            .child(
                                div()
                                    .font_family(MONO_FAMILY)
                                    .font_features(tnum())
                                    .text_size(px(11.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(p.fg)
                                    .child(stats.pass.to_string()),
                            ),
                    )
                    .child(
                        h_flex()
                            .items_center()
                            .gap(px(5.))
                            .h(px(26.))
                            .px(px(8.))
                            .rounded(px(8.))
                            .bg(p.bg)
                            .border_1()
                            .border_color(p.border)
                            .child(div().size(px(6.)).rounded_full().bg(p.amber))
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(p.muted)
                                    .child(weir_text!("关注", "Warn")),
                            )
                            .child(
                                div()
                                    .font_family(MONO_FAMILY)
                                    .font_features(tnum())
                                    .text_size(px(11.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(p.fg)
                                    .child(stats.warn.to_string()),
                            ),
                    )
                    .child(
                        h_flex()
                            .items_center()
                            .gap(px(5.))
                            .h(px(26.))
                            .px(px(8.))
                            .rounded(px(8.))
                            .bg(p.bg)
                            .border_1()
                            .border_color(p.border)
                            .child(div().size(px(6.)).rounded_full().bg(p.red))
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(p.muted)
                                    .child(weir_text!("失败", "Fail")),
                            )
                            .child(
                                div()
                                    .font_family(MONO_FAMILY)
                                    .font_features(tnum())
                                    .text_size(px(11.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(p.fg)
                                    .child(stats.fail.to_string()),
                            ),
                    ),
            )
            .child(
                h_flex()
                    .items_center()
                    .gap(px(2.))
                    .p(px(2.))
                    .rounded(px(9.))
                    .border_1()
                    .border_color(p.border)
                    .bg(p.bg)
                    .child(filter_tab(
                        "console-filter-all",
                        weir_text!("全部", "All"),
                        filter == ConsoleFilter::All,
                        ConsoleFilter::All,
                        p,
                        weak_filter_all,
                    ))
                    .child(filter_tab(
                        "console-filter-issues",
                        weir_text!("仅异常", "Issues"),
                        filter == ConsoleFilter::Issues,
                        ConsoleFilter::Issues,
                        p,
                        weak_filter_issues,
                    )),
            );

        let toolbar_right = h_flex()
            .items_center()
            .gap(px(6.))
            .flex_wrap()
            .child(
                Button::new("console-copy-all")
                    .small()
                    .outline()
                    .h(px(28.))
                    .px(px(9.))
                    .rounded(px(8.))
                    .label(if copied_all {
                        weir_text!("已复制", "Copied")
                    } else {
                        weir_text!("复制全部", "Copy all")
                    })
                    .disabled(!has_lines)
                    .on_click(move |_, _, cx| {
                        let _ = weak_all.update(cx, |app, cx| {
                            app.copy_console_view(ConsoleCopyTarget::All, cx);
                        });
                    }),
            )
            .child(
                Button::new("console-copy-issues")
                    .small()
                    .outline()
                    .h(px(28.))
                    .px(px(9.))
                    .rounded(px(8.))
                    .label(if copied_issues {
                        weir_text!("已复制", "Copied")
                    } else {
                        weir_text!("复制异常", "Copy issues")
                    })
                    .disabled(!has_issues)
                    .on_click(move |_, _, cx| {
                        let _ = weak_issues.update(cx, |app, cx| {
                            app.copy_console_view(ConsoleCopyTarget::Issues, cx);
                        });
                    }),
            )
            .child(
                Button::new("console-open-report")
                    .small()
                    .outline()
                    .h(px(28.))
                    .px(px(9.))
                    .rounded(px(8.))
                    .label(weir_text!("打开报告", "Open report"))
                    .disabled(!has_report)
                    .on_click(move |_, _, cx| {
                        let _ = weak_report.update(cx, |app, cx| {
                            app.open_console_report(cx);
                        });
                    }),
            )
            .child(
                Button::new("console-clear-output")
                    .small()
                    .ghost()
                    .h(px(28.))
                    .px(px(9.))
                    .rounded(px(8.))
                    .label(weir_text!("清空", "Clear"))
                    .disabled(!has_lines)
                    .on_click(move |_, _, cx| {
                        let _ = weak_clear.update(cx, |app, cx| {
                            app.clear_console_output(cx);
                        });
                    }),
            );

        let toolbar = h_flex()
            .w_full()
            .items_center()
            .justify_between()
            .gap(px(10.))
            .flex_wrap()
            .px(px(if compact { 10. } else { 14. }))
            .py(px(9.))
            .border_b_1()
            .border_color(p.border)
            .child(toolbar_left)
            .child(toolbar_right);

        let preview = if console.module == ConsoleModule::Ai {
            preview_lines(&console.last_result)
        } else {
            Vec::new()
        };
        let mut body = v_flex()
            .id("console-output")
            .flex_1()
            .min_h_0()
            .w_full()
            .track_scroll(&console.scroll)
            .overflow_y_scrollbar()
            .px(px(if compact { 8. } else { 12. }))
            .pt(px(10.))
            .pb(px(20.))
            .gap(px(4.));

        if !preview.is_empty() {
            body = body
                .child(
                    div()
                        .px(px(8.))
                        .pb(px(2.))
                        .text_size(px(10.5))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(p.faint)
                        .child(weir_text!("集成预览", "Integration preview")),
                )
                .child(
                    v_flex()
                        .w_full()
                        .gap(px(1.))
                        .pb(px(8.))
                        .children(preview.into_iter().map(|(kind, text)| {
                            div()
                                .w_full()
                                .px(px(8.))
                                .py(px(2.))
                                .rounded(px(5.))
                                .bg(p.bg)
                                .font_family(MONO_FAMILY)
                                .text_size(px(if compact { 10. } else { 10.5 }))
                                .line_height(px(17.))
                                .text_color(line_color(kind, p))
                                .child(text)
                        })),
                );
        }

        let visible = filtered_console_lines(&console.lines, filter);
        if visible.is_empty() {
            let message = if has_lines && filter == ConsoleFilter::Issues {
                weir_text!("当前视图没有异常项", "No issues in the current view")
            } else {
                weir_text!("等待执行…", "Waiting to run…")
            };
            body = body.child(
                v_flex()
                    .flex_1()
                    .w_full()
                    .items_center()
                    .justify_center()
                    .gap(px(6.))
                    .py(px(64.))
                    .child(
                        div()
                            .text_size(px(13.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(p.muted)
                            .child(message),
                    )
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(p.faint)
                            .child(weir_text!(
                                "顶部输入 weir 命令或从左侧运行操作；输出可单行复制或按当前过滤视图 Ctrl+C 复制。",
                                "Type a weir command above or run an action from the sidebar; click a line or press Ctrl+C to copy the current view."
                            )),
                    ),
            );
        } else {
            for (ix, line) in console.lines.iter().enumerate() {
                if filter == ConsoleFilter::Issues && !console_line_is_issue(line.kind) {
                    continue;
                }
                let key = format!("line:{ix}");
                let copied = console.copy_feedback_matches(&key);
                let weak_line = cx.weak_entity();
                let text = line.text.clone();
                let kind = line.kind;
                body = body.child(
                    h_flex()
                        .id(("console-line", ix))
                        .role(Role::Button)
                        .aria_label(weir_text!("复制该行", "Copy line"))
                        .group("console-line")
                        .cursor_pointer()
                        .w_full()
                        .items_start()
                        .justify_between()
                        .gap(px(10.))
                        .rounded(px(6.))
                        .px(px(8.))
                        .py(px(4.))
                        .hover(move |style| style.bg(p.hover))
                        .on_click(move |_, _, cx| {
                            let _ = weak_line.update(cx, |app, cx| {
                                app.copy_console_line(ix, cx);
                            });
                        })
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .font_family(MONO_FAMILY)
                                .text_size(px(if compact { 11. } else { 11.5 }))
                                .line_height(px(18.))
                                .text_color(line_color(kind, p))
                                .when(
                                    matches!(kind, LineKind::Command | LineKind::Summary),
                                    |this| this.font_weight(FontWeight::SEMIBOLD),
                                )
                                .child(text),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .pt(px(2.))
                                .text_size(px(10.))
                                .text_color(if copied { p.green } else { p.faint })
                                .opacity(if copied { 1.0 } else { 0.65 })
                                .group_hover("console-line", |style| style.opacity(1.0))
                                .child(if copied {
                                    weir_text!("已复制", "Copied")
                                } else {
                                    weir_text!("复制", "Copy")
                                }),
                        ),
                );
            }
        }

        card_surface(p)
            .flex_1()
            .min_w_0()
            .h_full()
            .overflow_hidden()
            .child(toolbar)
            .child(body)
    }

    pub(crate) fn render_console(&self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let compact = is_compact(window);
        let p = palette(self.dark);
        let Some(_) = self.console.as_ref() else {
            return div().size_full().bg(p.bg).into_any_element();
        };
        v_flex()
            .size_full()
            .track_focus(&self.focus_handle)
            .on_key_down(cx.listener(Self::on_global_key_down))
            .on_action(cx.listener(Self::on_open_command_action))
            .on_action(cx.listener(Self::on_go_overview))
            .on_action(cx.listener(Self::on_go_proxies))
            .on_action(cx.listener(Self::on_go_traffic))
            .on_action(cx.listener(Self::on_go_settings))
            .bg(p.bg)
            .text_color(p.fg)
            .font_family(SANS_FAMILY)
            .text_size(px(12.5))
            .child(self.console_header(compact, cx))
            .child(
                h_flex()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .gap(px(if compact { 10. } else { 14. }))
                    .px(px(if compact { 10. } else { 18. }))
                    .pt(px(if compact { 8. } else { 12. }))
                    .pb(px(if compact { 12. } else { 18. }))
                    .child(self.console_sidebar(compact, cx))
                    .child(self.console_output_pane(compact, cx)),
            )
            .into_any_element()
    }
}
