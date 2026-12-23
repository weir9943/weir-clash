//! Pure-black right-angle CLI console view (`// inputs & targets`,
//! `// parameters · config.json`, `// output stream`). Rendering only: all
//! actions spawn `weir.exe` through `console.rs`.

use gpui_kit::component::{TitleBar, h_flex, scroll::ScrollableElement as _, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use weir_contract::weir_text;

use crate::app::{WeirApp, is_compact};
use crate::console::{
    AI_TARGET_DEFS, AUDIT_CHECK_DEFS, CONSOLE_SHORTCUTS, ConsoleModule, LineKind, ShortcutRun,
    preview_lines,
};
use crate::theme::MONO_FAMILY;

const C_BG: u32 = 0x000000;
const C_WHITE: u32 = 0xF2F2F2;
const C_TEXT: u32 = 0xD4D4D4;
const C_GRAY: u32 = 0x9A9A9A;
const C_DIM: u32 = 0x5E5E5E;
const C_BORDER: u32 = 0xB0B0B0;
const C_BORDER_SOFT: u32 = 0x3A3A3A;
const C_GREEN: u32 = 0x4ADE80;
const C_AMBER: u32 = 0xFACC15;
const C_RED: u32 = 0xF87171;

const AUDIT_OPTIONS: [&str; 4] = [
    weir_text!("连通性", "Connectivity"),
    weir_text!("DNS 泄露", "DNS leak"),
    "UDP-STUN",
    weir_text!("出口纯净度", "Egress quality"),
];

fn c(hex: u32) -> Hsla {
    rgb(hex).into()
}

fn line_color(kind: LineKind) -> Hsla {
    match kind {
        LineKind::Command | LineKind::Summary => c(0xFFFFFF),
        LineKind::Info => c(C_GRAY),
        LineKind::Pass => c(C_GREEN),
        LineKind::Warn => c(C_AMBER),
        LineKind::Leak | LineKind::Fail => c(C_RED),
        LineKind::Dim => c(C_DIM),
        LineKind::Output => c(C_TEXT),
    }
}

fn status_color(status: &str) -> Hsla {
    match status {
        "PASS" | "REACHABLE" | "DONE" => c(C_GREEN),
        "WARN" | "RISK" | "DEGRADED" | "SKIP" | "LEAK" => c(C_AMBER),
        "FAIL" | "TIMEOUT" | "BLOCKED" | "HTTP_ERROR" => c(C_RED),
        "RUNNING" => c(C_WHITE),
        "INFO" => c(C_GRAY),
        _ => c(C_DIM),
    }
}

fn badge_title(text: &str) -> impl IntoElement {
    h_flex()
        .items_center()
        .gap(px(8.))
        .child(
            div()
                .flex_shrink_0()
                .bg(c(C_WHITE))
                .text_color(c(C_BG))
                .font_family(MONO_FAMILY)
                .font_weight(FontWeight::BOLD)
                .text_size(px(11.))
                .px(px(5.))
                .py(px(1.))
                .child("//"),
        )
        .child(
            div()
                .font_family(MONO_FAMILY)
                .text_size(px(12.5))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(c(C_WHITE))
                .child(text.to_string()),
        )
}

fn term_box() -> Div {
    v_flex()
        .bg(c(C_BG))
        .border_1()
        .border_color(c(C_BORDER))
        .rounded(px(0.))
}

fn kv(label: &'static str, value: String, value_color: Hsla) -> impl IntoElement {
    h_flex()
        .items_center()
        .gap(px(5.))
        .child(
            div()
                .font_family(MONO_FAMILY)
                .text_size(px(10.))
                .text_color(c(C_DIM))
                .child(label),
        )
        .child(
            div()
                .font_family(MONO_FAMILY)
                .text_size(px(11.))
                .text_color(value_color)
                .child(value),
        )
}

fn term_tab(
    id: (&'static str, usize),
    label: &'static str,
    active: bool,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .role(Role::Button)
        .aria_label(label)
        .cursor_pointer()
        .h(px(28.))
        .px(px(10.))
        .flex()
        .items_center()
        .justify_center()
        .rounded(px(0.))
        .border_1()
        .border_color(c(if active { C_WHITE } else { C_BORDER_SOFT }))
        .bg(c(if active { C_WHITE } else { C_BG }))
        .text_color(c(if active { C_BG } else { C_GRAY }))
        .font_family(MONO_FAMILY)
        .text_size(px(11.))
        .font_weight(if active {
            FontWeight::BOLD
        } else {
            FontWeight::MEDIUM
        })
        .on_click(on_click)
        .child(label)
}

fn term_check(
    id: (&'static str, usize),
    checked: bool,
    label: impl Into<SharedString>,
    disabled: bool,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let label: SharedString = label.into();
    h_flex()
        .id(id)
        .role(Role::Button)
        .aria_label(label.clone())
        .cursor_pointer()
        .items_center()
        .gap(px(8.))
        .py(px(1.))
        .on_click(on_click)
        .child(
            div()
                .flex_shrink_0()
                .size(px(12.))
                .border_1()
                .border_color(c(if disabled {
                    C_DIM
                } else if checked {
                    C_WHITE
                } else {
                    C_GRAY
                }))
                .bg(c(if checked { C_WHITE } else { C_BG }))
                .flex()
                .items_center()
                .justify_center()
                .when(checked, |this| {
                    this.child(
                        div()
                            .font_family(MONO_FAMILY)
                            .text_size(px(10.))
                            .line_height(px(11.))
                            .font_weight(FontWeight::BOLD)
                            .text_color(c(C_BG))
                            .child("×"),
                    )
                }),
        )
        .child(
            div()
                .font_family(MONO_FAMILY)
                .text_size(px(11.))
                .line_height(px(15.))
                .text_color(c(if disabled {
                    C_DIM
                } else if checked {
                    C_WHITE
                } else {
                    C_GRAY
                }))
                .child(label),
        )
}

fn section_rule() -> Div {
    div().h(px(1.)).w_full().bg(c(C_BORDER_SOFT))
}

impl WeirApp {
    fn console_header(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let online = self.supervisor.is_some();
        let snapshot = self.supervisor.as_ref();
        let takeover = if snapshot.map(|s| s.tun.enabled).unwrap_or(false) {
            "TUN"
        } else if self.config.system_proxy_on {
            weir_text!("系统代理", "System proxy")
        } else {
            weir_text!("未接管", "Not active")
        };
        let weak_close = cx.weak_entity();
        TitleBar::new()
            .h(px(44.))
            .bg(c(C_BG))
            .border_color(c(C_BORDER_SOFT))
            .pl(px(16.))
            .pr(px(0.))
            .child(
                h_flex()
                    .flex_1()
                    .h_full()
                    .items_center()
                    .justify_between()
                    .child(
                        h_flex()
                            .items_center()
                            .gap(px(8.))
                            .child(
                                div()
                                    .font_family(MONO_FAMILY)
                                    .text_size(px(16.))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(c(0xFFFFFF))
                                    .child(weir_text!("Weir 控制台", "Weir Console")),
                            )
                            .child(
                                div()
                                    .font_family(MONO_FAMILY)
                                    .text_size(px(13.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(c(C_GRAY))
                                    .child("_CLI"),
                            )
                            .child(
                                div()
                                    .font_family(MONO_FAMILY)
                                    .text_size(px(10.))
                                    .text_color(c(C_DIM))
                                    .child(format!(
                                        "v{} · {}",
                                        weir_contract::build_info::DISPLAY_VERSION,
                                        match weir_contract::build_info::BUILD_CHANNEL {
                                            "dev" => "DEV",
                                            "preview" => "PREVIEW",
                                            _ => "STABLE",
                                        }
                                    )),
                            ),
                    )
                    .child(
                        h_flex()
                            .items_center()
                            .gap(px(14.))
                            .mr(px(8.))
                            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                            .child(
                                h_flex()
                                    .items_center()
                                    .gap(px(7.))
                                    .child(div().size(px(7.)).rounded_full().bg(c(if online {
                                        C_GREEN
                                    } else {
                                        C_AMBER
                                    })))
                                    .child(
                                        div()
                                            .font_family(MONO_FAMILY)
                                            .text_size(px(11.))
                                            .text_color(c(C_WHITE))
                                            .child(if online {
                                                weir_text!("系统状态: 在线", "System: online")
                                            } else {
                                                weir_text!("系统状态: 离线", "System: offline")
                                            }),
                                    )
                                    .child(
                                        div()
                                            .font_family(MONO_FAMILY)
                                            .text_size(px(11.))
                                            .text_color(c(C_DIM))
                                            .child("·"),
                                    )
                                    .child(
                                        div()
                                            .font_family(MONO_FAMILY)
                                            .text_size(px(11.))
                                            .text_color(c(C_GRAY))
                                            .child(format!(
                                                weir_text!("接管: {}", "Takeover: {}"),
                                                takeover
                                            )),
                                    ),
                            )
                            .child(
                                div()
                                    .id("console-close")
                                    .role(Role::Button)
                                    .aria_label(weir_text!("关闭控制台", "Close console"))
                                    .cursor_pointer()
                                    .h(px(26.))
                                    .px(px(10.))
                                    .flex()
                                    .items_center()
                                    .border_1()
                                    .border_color(c(C_BORDER_SOFT))
                                    .bg(c(C_BG))
                                    .hover(|style| style.bg(c(0x1C1C1C)))
                                    .font_family(MONO_FAMILY)
                                    .text_size(px(11.))
                                    .text_color(c(C_WHITE))
                                    .on_click(move |_, window, cx| {
                                        let _ = weak_close.update(cx, |app, cx| {
                                            app.close_console(window, cx);
                                        });
                                    })
                                    .child(weir_text!("[ 关闭 ]", "[ Close ]")),
                            ),
                    ),
            )
    }

    fn console_left(&self, compact: bool, cx: &mut Context<Self>) -> impl IntoElement {
        let Some(console) = self.console.as_ref() else {
            return term_box().p(px(12.));
        };
        let snapshot = self.supervisor.as_ref();
        let online = snapshot.is_some();
        let takeover = if snapshot.map(|s| s.tun.enabled).unwrap_or(false) {
            "TUN"
        } else if self.config.system_proxy_on {
            weir_text!("系统代理", "System proxy")
        } else {
            weir_text!("未接管", "Not active")
        };
        let takeover_active = takeover != weir_text!("未接管", "Not active");
        let core_label = match snapshot {
            Some(s) => format!(
                "{} · {}",
                if s.healthy {
                    weir_text!("在线", "Online")
                } else {
                    weir_text!("异常", "Error")
                },
                s.slot
            ),
            None => weir_text!("离线", "Offline").to_string(),
        };
        let mode_label = self.mode.api().to_string();
        let proxy_label = self.config.local_proxy.clone();

        let weak_tab_audit = cx.weak_entity();
        let weak_tab_ai = cx.weak_entity();

        let mut body = v_flex().flex_1().min_h_0().w_full().gap(px(8.));
        match console.module {
            ConsoleModule::Audit => {
                body = body.child(
                    h_flex()
                        .w_full()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .font_family(MONO_FAMILY)
                                .text_size(px(11.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(c(C_WHITE))
                                .child(weir_text!("目标检测清单", "Target checks")),
                        )
                        .child(
                            div()
                                .font_family(MONO_FAMILY)
                                .text_size(px(9.5))
                                .text_color(c(C_DIM))
                                .child(weir_text!("CHECKS · 并发探测", "CHECKS · parallel probes")),
                        ),
                );
                for (ix, (id, title, desc)) in AUDIT_CHECK_DEFS.iter().enumerate() {
                    let status = console.stage_status.get(*id).cloned();
                    let (status_text, color) = match status.as_deref() {
                        Some(s) => (s.to_string(), status_color(s)),
                        None => (weir_text!("待运行", "Pending").to_string(), c(C_DIM)),
                    };
                    let checked = console.audit_checks[ix];
                    body = body.child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .gap(px(10.))
                            .py(px(3.))
                            .border_b_1()
                            .border_color(c(0x1E1E1E))
                            .child(
                                div()
                                    .font_family(MONO_FAMILY)
                                    .text_size(px(10.))
                                    .text_color(c(if checked { C_GRAY } else { C_DIM }))
                                    .child(format!("[{:02}]", ix + 1)),
                            )
                            .child(
                                v_flex()
                                    .flex_1()
                                    .min_w_0()
                                    .gap(px(1.))
                                    .child(
                                        div()
                                            .font_family(MONO_FAMILY)
                                            .text_size(px(11.5))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(c(if checked { C_WHITE } else { C_DIM }))
                                            .child(*title),
                                    )
                                    .child(
                                        div()
                                            .w_full()
                                            .font_family(MONO_FAMILY)
                                            .text_size(px(9.5))
                                            .line_height(px(13.))
                                            .text_color(c(C_DIM))
                                            .child(*desc),
                                    ),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .font_family(MONO_FAMILY)
                                    .text_size(px(10.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(color)
                                    .child(status_text),
                            ),
                    );
                }
                let weak_webrtc = cx.weak_entity();
                body = body.child(
                    h_flex()
                        .w_full()
                        .items_center()
                        .justify_between()
                        .gap(px(10.))
                        .pt(px(2.))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .font_family(MONO_FAMILY)
                                .text_size(px(9.5))
                                .line_height(px(13.))
                                .text_color(c(C_DIM))
                                .child(weir_text!(
                                    "系统级 UDP/STUN 非浏览器 WebRTC；WebRTC 请在系统浏览器单独验证（无内嵌 WebView）",
                                    "UDP/STUN runs at system level, not browser WebRTC; verify WebRTC separately in your system browser (no embedded WebView)"
                                )),
                        )
                        .child(
                            div()
                                .id("console-webrtc")
                                .role(Role::Button)
                                .aria_label(weir_text!(
                                    "打开系统浏览器 WebRTC 检测",
                                    "Open WebRTC check in system browser"
                                ))
                                .cursor_pointer()
                                .flex_shrink_0()
                                .h(px(24.))
                                .px(px(8.))
                                .flex()
                                .items_center()
                                .border_1()
                                .border_color(c(C_BORDER_SOFT))
                                .bg(c(C_BG))
                                .hover(|style| style.bg(c(0x1C1C1C)))
                                .font_family(MONO_FAMILY)
                                .text_size(px(9.5))
                                .text_color(c(C_GRAY))
                                .on_click(move |_, window, cx| {
                                    let _ = weak_webrtc.update(cx, |app, cx| {
                                        app.start_console_webrtc(window, cx);
                                    });
                                })
                                .child(weir_text!(
                                    "[ 浏览器 WebRTC 检测 ]",
                                    "[ Browser WebRTC check ]"
                                )),
                        ),
                );
            }
            ConsoleModule::Ai => {
                body = body.child(
                    h_flex()
                        .w_full()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .font_family(MONO_FAMILY)
                                .text_size(px(11.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(c(C_WHITE))
                                .child(weir_text!(
                                    "目标 Agent 与 --dry-run 配置预览",
                                    "Target agents and --dry-run preview"
                                )),
                        )
                        .child(
                            div()
                                .font_family(MONO_FAMILY)
                                .text_size(px(9.5))
                                .text_color(c(C_DIM))
                                .child("BIND / DIFF"),
                        ),
                );
                for (ix, (id, label, paths)) in AI_TARGET_DEFS.iter().enumerate() {
                    let selected = console.ai_targets[ix];
                    body = body.child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .gap(px(8.))
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .font_family(MONO_FAMILY)
                                    .text_size(px(10.))
                                    .text_color(c(if selected { C_WHITE } else { C_DIM }))
                                    .child(if selected { "■" } else { "□" }),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .w(px(92.))
                                    .font_family(MONO_FAMILY)
                                    .text_size(px(11.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(c(if selected { C_WHITE } else { C_DIM }))
                                    .child(*label),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .font_family(MONO_FAMILY)
                                    .text_size(px(9.5))
                                    .text_color(c(if selected { C_GRAY } else { C_DIM }))
                                    .child(format!("{id} · {paths}")),
                            ),
                    );
                }
                body = body.child(section_rule());
                if let Some(sandbox) = console.sandbox.as_ref() {
                    body = body.child(
                        div()
                            .w_full()
                            .font_family(MONO_FAMILY)
                            .text_size(px(9.5))
                            .line_height(px(14.))
                            .text_color(c(C_AMBER))
                            .child(format!(
                                "SANDBOX · --config-root {}",
                                crate::console::sanitize_console_text(sandbox)
                            )),
                    );
                }
                let preview = preview_lines(&console.last_result);
                let mut preview_box = v_flex()
                    .id("console-preview")
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_y_scrollbar()
                    .px(px(4.))
                    .pt(px(6.))
                    .pb(px(10.))
                    .pr(px(10.))
                    .gap(px(2.));
                if preview.is_empty() {
                    preview_box = preview_box
                        .child(
                            div()
                                .font_family(MONO_FAMILY)
                                .text_size(px(10.))
                                .line_height(px(15.))
                                .text_color(c(C_DIM))
                                .child(weir_text!(
                                    "尚无预览。点右侧 [ 执行集成 ]（默认不写入）运行 weir ai bind --dry-run，diff 会显示在此。",
                                    "No preview yet. Click [ Run integration ] on the right (dry-run by default) to run weir ai bind --dry-run and show the diff here."
                                )),
                        )
                        .child(
                            div()
                                .font_family(MONO_FAMILY)
                                .text_size(px(9.5))
                                .text_color(c(C_DIM))
                                .child(weir_text!(
                                    "强制注入 NO_PROXY: 127.0.0.1,localhost,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16",
                                    "NO_PROXY force-injected: 127.0.0.1,localhost,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"
                                )),
                        );
                } else {
                    for (kind, text) in preview {
                        preview_box = preview_box.child(
                            div()
                                .flex_shrink_0()
                                .w_full()
                                .font_family(MONO_FAMILY)
                                .text_size(px(10.))
                                .line_height(px(15.))
                                .text_color(line_color(kind))
                                .child(text),
                        );
                    }
                }
                body = body.child(
                    v_flex()
                        .relative()
                        .flex_1()
                        .min_h_0()
                        .w_full()
                        .child(preview_box)
                        .child(
                            div()
                                .absolute()
                                .left(px(0.))
                                .right(px(0.))
                                .bottom(px(0.))
                                .h(px(8.))
                                .bg(c(C_BG)),
                        ),
                );
            }
        }

        term_box()
            .flex_1()
            .min_w_0()
            .h_full()
            .p(px(if compact { 9. } else { 12. }))
            .gap(px(8.))
            .overflow_hidden()
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .child(badge_title(weir_text!(
                        "源输入与检测目标",
                        "Inputs & targets"
                    )))
                    .child(
                        div()
                            .font_family(MONO_FAMILY)
                            .text_size(px(9.5))
                            .text_color(c(C_DIM))
                            .child("INPUT / TARGETS"),
                    ),
            )
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .gap(px(8.))
                    .child(term_tab(
                        ("console-tab-audit", 0),
                        weir_text!("[ 安全体检 · AUDIT ]", "[ Security audit · AUDIT ]"),
                        console.module == ConsoleModule::Audit,
                        move |_: &ClickEvent, _window, cx| {
                            let _ = weak_tab_audit.update(cx, |app, cx| {
                                if let Some(console) = app.console.as_mut()
                                    && !console.running
                                {
                                    console.module = ConsoleModule::Audit;
                                }
                                cx.notify();
                            });
                        },
                    ))
                    .child(term_tab(
                        ("console-tab-ai", 1),
                        weir_text!("[ AI AGENT 集成 · AI ]", "[ AI AGENT integration · AI ]"),
                        console.module == ConsoleModule::Ai,
                        move |_: &ClickEvent, _window, cx| {
                            let _ = weak_tab_ai.update(cx, |app, cx| {
                                if let Some(console) = app.console.as_mut()
                                    && !console.running
                                {
                                    console.module = ConsoleModule::Ai;
                                }
                                cx.notify();
                            });
                        },
                    )),
            )
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .gap(px(12.))
                    .flex_wrap()
                    .child(kv(
                        weir_text!("接管状态", "Takeover"),
                        takeover.to_string(),
                        c(if takeover_active { C_WHITE } else { C_GRAY }),
                    ))
                    .child(kv(
                        weir_text!("本地代理", "Local proxy"),
                        proxy_label,
                        c(C_TEXT),
                    ))
                    .child(kv(weir_text!("路由", "Route"), mode_label, c(C_TEXT)))
                    .child(kv(
                        weir_text!("核心", "Core"),
                        core_label,
                        c(if online { C_TEXT } else { C_AMBER }),
                    )),
            )
            .child(section_rule())
            .child(body)
    }

    fn console_right(
        &self,
        right_w: f32,
        compact: bool,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let Some(console) = self.console.as_ref() else {
            return term_box().w(px(right_w));
        };
        let module = console.module;
        let running = console.running;
        let selected_any = match module {
            ConsoleModule::Audit => console.audit_checks.iter().any(|v| *v),
            ConsoleModule::Ai => console.ai_targets.iter().any(|v| *v),
        };
        let can_run = !running && selected_any;

        let weak_mode_audit = cx.weak_entity();
        let weak_mode_ai = cx.weak_entity();

        let mut checks = v_flex().w_full().gap(px(2.));
        match module {
            ConsoleModule::Audit => {
                for ix in 0..4 {
                    let weak = cx.weak_entity();
                    let checked = console.audit_checks[ix];
                    checks = checks.child(term_check(
                        ("console-audit-check", ix),
                        checked,
                        AUDIT_OPTIONS[ix],
                        false,
                        move |_: &ClickEvent, _window, cx| {
                            let _ = weak.update(cx, |app, cx| {
                                if let Some(console) = app.console.as_mut()
                                    && !console.running
                                {
                                    console.audit_checks[ix] = !console.audit_checks[ix];
                                }
                                cx.notify();
                            });
                        },
                    ));
                }
            }
            ConsoleModule::Ai => {
                for ix in 0..5 {
                    let weak = cx.weak_entity();
                    let checked = console.ai_targets[ix];
                    let label = AI_TARGET_DEFS[ix].1;
                    checks = checks.child(term_check(
                        ("console-ai-target", ix),
                        checked,
                        label,
                        false,
                        move |_: &ClickEvent, _window, cx| {
                            let _ = weak.update(cx, |app, cx| {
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
                checks = checks.child(section_rule()).child(term_check(
                    ("console-ai-check", 5),
                    true,
                    weir_text!("自动补全 NO_PROXY（强制）", "Auto-fill NO_PROXY (forced)"),
                    true,
                    |_, _, _| {},
                ));
                let weak_mcp = cx.weak_entity();
                checks = checks.child(term_check(
                    ("console-ai-check", 6),
                    console.with_mcp,
                    weir_text!(
                        "同步接入 MCP (--with-mcp)",
                        "Also configure MCP (--with-mcp)"
                    ),
                    false,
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
                ));
                let weak_dry = cx.weak_entity();
                checks = checks.child(term_check(
                    ("console-ai-check", 7),
                    console.dry_run,
                    weir_text!("仅预览不写入 (--dry-run)", "Preview only (--dry-run)"),
                    false,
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
                ));
            }
        }

        let info_text: String = match module {
            ConsoleModule::Audit => weir_text!(
                "只读体检：并发探测国内、海外与 AI 端点，对比直连/代理出口 IP；DNS 回显与随机域名探测识别本地运营商；系统级 UDP STUN 检测出口（非浏览器 WebRTC）；出口摘要本地缓存。全程脱敏，不含节点凭据。",
                "Read-only audit: probes domestic, overseas and AI endpoints in parallel and compares direct vs proxy egress IP; DNS echo plus random-domain probes detect the local ISP resolver; system-level UDP STUN checks egress (not browser WebRTC); egress summaries are cached briefly. Fully redacted, no node credentials."
            )
            .to_string(),
            ConsoleModule::Ai => format!(
                weir_text!(
                    "写入本地代理与 weir mcp 配置；强制注入 NO_PROXY（127.0.0.1,localhost,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16）；写前自动备份，支持 --unbind --apply 逐字节还原。{}",
                    "Writes local proxy and weir mcp config; force-injects NO_PROXY (127.0.0.1,localhost,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16); backs up before writing and supports byte-exact restore via --unbind --apply. {}"
                ),
                match console.sandbox.as_ref() {
                    Some(_) => weir_text!(
                        "沙箱演练：仅写入 --config-root 目录（不触碰真实用户目录）。",
                        "Sandbox: writes only under --config-root (real user directories untouched)."
                    ),
                    None => weir_text!(
                        "默认仅预览不写入；取消勾选后按 Full 闸门落盘。",
                        "Dry-run by default; uncheck to write under the Full gate."
                    ),
                }
            ),
        };

        let exec_label = if running {
            weir_text!("[ 运行中… ]", "[ Running… ]").to_string()
        } else if module == ConsoleModule::Audit {
            weir_text!("[ 执行体检 ]", "[ Run audit ]").to_string()
        } else {
            weir_text!("[ 执行集成 ]", "[ Run integration ]").to_string()
        };
        let weak_exec = cx.weak_entity();

        term_box()
            .w(px(right_w))
            .flex_shrink_0()
            .h_full()
            .p(px(if compact { 9. } else { 12. }))
            .gap(px(4.))
            .overflow_hidden()
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .child(badge_title(weir_text!(
                        "参数配置 · 配置.JSON",
                        "Parameters · config.json"
                    )))
                    .child(
                        div()
                            .font_family(MONO_FAMILY)
                            .text_size(px(9.5))
                            .text_color(c(C_DIM))
                            .child("CONFIG"),
                    ),
            )
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .gap(px(8.))
                    .child(term_tab(
                        ("console-mode-audit", 0),
                        weir_text!("[ 安全体检 ]", "[ Security audit ]"),
                        module == ConsoleModule::Audit,
                        move |_: &ClickEvent, _window, cx| {
                            let _ = weak_mode_audit.update(cx, |app, cx| {
                                if let Some(console) = app.console.as_mut()
                                    && !console.running
                                {
                                    console.module = ConsoleModule::Audit;
                                }
                                cx.notify();
                            });
                        },
                    ))
                    .child(term_tab(
                        ("console-mode-ai", 1),
                        weir_text!("[ AI 集成 ]", "[ AI integration ]"),
                        module == ConsoleModule::Ai,
                        move |_: &ClickEvent, _window, cx| {
                            let _ = weak_mode_ai.update(cx, |app, cx| {
                                if let Some(console) = app.console.as_mut()
                                    && !console.running
                                {
                                    console.module = ConsoleModule::Ai;
                                }
                                cx.notify();
                            });
                        },
                    )),
            )
            .child(section_rule())
            .child(checks)
            .child(section_rule())
            .child(
                v_flex()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .gap(px(3.))
                    .pb(px(8.))
                    .overflow_hidden()
                    .child(
                        div()
                            .font_family(MONO_FAMILY)
                            .text_size(px(9.5))
                            .text_color(c(C_DIM))
                            .child(weir_text!("MODULE INFO · 模块信息", "MODULE INFO")),
                    )
                    .child(
                        div()
                            .w_full()
                            .font_family(MONO_FAMILY)
                            .text_size(px(9.5))
                            .line_height(px(14.))
                            .text_color(c(C_GRAY))
                            .child(info_text),
                    ),
            )
            .child(
                div()
                    .id("console-execute")
                    .role(Role::Button)
                    .aria_label(exec_label.clone())
                    .cursor_pointer()
                    .w_full()
                    .h(px(40.))
                    .flex()
                    .items_center()
                    .justify_center()
                    .border_1()
                    .border_color(c(if can_run { C_WHITE } else { C_BORDER_SOFT }))
                    .bg(c(if can_run { C_WHITE } else { 0x181818 }))
                    .text_color(c(if can_run { C_BG } else { C_DIM }))
                    .font_family(MONO_FAMILY)
                    .text_size(px(14.))
                    .font_weight(FontWeight::BOLD)
                    .on_click(move |_, window, cx| {
                        let _ = weak_exec.update(cx, |app, cx| {
                            app.start_console_run(window, cx);
                        });
                    })
                    .child(exec_label),
            )
            .child(
                v_flex()
                    .w_full()
                    .h(px(50.))
                    .flex_shrink_0()
                    .overflow_hidden()
                    .px(px(4.))
                    .py(px(3.))
                    .gap(px(1.))
                    .child(
                        div()
                            .flex_shrink_0()
                            .font_family(MONO_FAMILY)
                            .text_size(px(9.5))
                            .line_height(px(12.))
                            .text_color(c(C_DIM))
                            .child(weir_text!(
                                "STATUS LOG · 迷你状态日志",
                                "STATUS LOG · mini log"
                            )),
                    )
                    .children(
                        console
                            .mini_log
                            .iter()
                            .skip(console.mini_log.len().saturating_sub(2))
                            .map(|line| {
                                div()
                                    .flex_shrink_0()
                                    .w_full()
                                    .truncate()
                                    .font_family(MONO_FAMILY)
                                    .text_size(px(9.))
                                    .line_height(px(13.))
                                    .text_color(c(C_GRAY))
                                    .child(line.clone())
                            }),
                    ),
            )
    }

    fn console_output(&self, compact: bool, cx: &mut Context<Self>) -> impl IntoElement {
        let Some(console) = self.console.as_ref() else {
            return term_box();
        };
        let _ = cx;
        // Viewport height is an exact multiple of the 16 px row pitch; with the
        // 4 px top padding and no bottom padding, scrolling to the bottom lands
        // on row boundaries so the first and last visible rows are never clipped.
        let rows = if compact { 8. } else { 10. };
        let mut out = v_flex()
            .id("console-output")
            .w_full()
            .h(px(rows * 16.))
            .min_h_0()
            .track_scroll(&console.scroll)
            .overflow_y_scroll()
            .px(px(2.))
            .pt(px(4.));
        if console.lines.is_empty() {
            out = out
                .items_center()
                .justify_center()
                .gap(px(5.))
                .child(
                    div()
                        .font_family(MONO_FAMILY)
                        .text_size(px(11.5))
                        .text_color(c(C_GRAY))
                        .child(weir_text!("等待执行…", "Waiting to run…")),
                )
                .child(
                    div()
                        .font_family(MONO_FAMILY)
                        .text_size(px(10.))
                        .text_color(c(C_DIM))
                        .child(weir_text!(
                            "所有按钮均经子进程调用 weir.exe CLI；UI 不复制业务逻辑",
                            "Every button calls the weir.exe CLI as a child process; the UI duplicates no business logic"
                        )),
                );
        } else {
            for line in &console.lines {
                out = out.child(
                    div()
                        .flex_shrink_0()
                        .w_full()
                        .font_family(MONO_FAMILY)
                        .text_size(px(if compact { 10. } else { 10.5 }))
                        .line_height(px(16.))
                        .text_color(line_color(line.kind))
                        .when(
                            line.kind == LineKind::Command || line.kind == LineKind::Summary,
                            |this| this.font_weight(FontWeight::SEMIBOLD),
                        )
                        .child(line.text.clone()),
                );
            }
        }
        term_box()
            .w_full()
            .flex_shrink_0()
            .p(px(if compact { 8. } else { 10. }))
            .gap(px(6.))
            .overflow_hidden()
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .child(badge_title(weir_text!("输出流", "Output stream")))
                    .child(
                        div()
                            .font_family(MONO_FAMILY)
                            .text_size(px(9.5))
                            .text_color(c(C_DIM))
                            .child(weir_text!(
                                "STDOUT / STDERR · REAL-TIME · 脱敏结构化摘要",
                                "STDOUT / STDERR · REAL-TIME · redacted structured summary"
                            )),
                    ),
            )
            .child(section_rule())
            .child(out)
    }

    fn console_shortcut_strip(&self, compact: bool, cx: &mut Context<Self>) -> impl IntoElement {
        let Some(console) = self.console.as_ref() else {
            return term_box();
        };
        let running = console.running;
        let draft = console.command_draft.clone();
        let mut chips = h_flex().w_full().items_center().gap(px(3.)).flex_wrap();
        let mut last_category = "";
        for (ix, shortcut) in CONSOLE_SHORTCUTS.iter().enumerate() {
            if shortcut.category != last_category {
                if !last_category.is_empty() {
                    chips = chips.child(div().w(px(4.)));
                }
                last_category = shortcut.category;
                chips = chips.child(
                    div()
                        .font_family(MONO_FAMILY)
                        .text_size(px(8.))
                        .text_color(c(C_DIM))
                        .pr(px(1.))
                        .child(shortcut.category),
                );
            }
            let weak = cx.weak_entity();
            let command = shortcut.command;
            let chip_label = command.strip_prefix("weir ").unwrap_or(command);
            let is_template = shortcut.run == ShortcutRun::Template;
            chips = chips.child(
                div()
                    .id(("console-shortcut", ix))
                    .role(Role::Button)
                    .aria_label(format!(
                        "{command} · {}",
                        if is_template { "template" } else { "run" }
                    ))
                    .cursor_pointer()
                    .h(px(19.))
                    .px(px(3.))
                    .flex()
                    .items_center()
                    .border_1()
                    .border_color(c(C_BORDER_SOFT))
                    .bg(c(C_BG))
                    .hover(|style| style.bg(c(0x1C1C1C)).border_color(c(C_BORDER)))
                    .font_family(MONO_FAMILY)
                    .text_size(px(8.))
                    .text_color(c(if is_template { C_GRAY } else { C_TEXT }))
                    .on_click(move |_, window, cx| {
                        let _ = weak.update(cx, |app, cx| {
                            app.run_console_shortcut(command, window, cx);
                        });
                    })
                    .child(chip_label),
            );
        }
        let weak_exec = cx.weak_entity();
        let weak_clear = cx.weak_entity();
        let has_draft = !draft.is_empty();
        let draft_label = if has_draft {
            draft.clone()
        } else {
            weir_text!(
                "点击上方模板填入，或直接输入 weir 命令后回车…",
                "Click a template above or type a weir command and press Enter…"
            )
            .to_string()
        };
        let prompt = h_flex()
            .w_full()
            .items_center()
            .gap(px(6.))
            .h(px(26.))
            .px(px(7.))
            .border_1()
            .border_color(c(C_BORDER_SOFT))
            .bg(c(C_BG))
            .child(
                div()
                    .font_family(MONO_FAMILY)
                    .text_size(px(10.))
                    .font_weight(FontWeight::BOLD)
                    .text_color(c(C_WHITE))
                    .child("$"),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .font_family(MONO_FAMILY)
                    .text_size(px(10.))
                    .text_color(c(if has_draft { C_WHITE } else { C_DIM }))
                    .child(draft_label),
            )
            .child(
                div()
                    .id("console-draft-run")
                    .role(Role::Button)
                    .aria_label(weir_text!("执行模板命令", "Run template command"))
                    .cursor_pointer()
                    .h(px(20.))
                    .px(px(6.))
                    .flex()
                    .items_center()
                    .border_1()
                    .border_color(c(if has_draft && !running {
                        C_WHITE
                    } else {
                        C_BORDER_SOFT
                    }))
                    .font_family(MONO_FAMILY)
                    .text_size(px(9.))
                    .text_color(c(if has_draft && !running {
                        C_WHITE
                    } else {
                        C_DIM
                    }))
                    .when(has_draft && !running, |this| {
                        this.hover(|style| style.bg(c(C_WHITE)).text_color(c(C_BG)))
                    })
                    .on_click(move |_, window, cx| {
                        if !has_draft || running {
                            return;
                        }
                        let _ = weak_exec.update(cx, |app, cx| {
                            app.execute_console_draft(window, cx);
                        });
                    })
                    .child(weir_text!("[ 执行 ]", "[ Run ]")),
            )
            .child(
                div()
                    .id("console-draft-clear")
                    .role(Role::Button)
                    .aria_label(weir_text!("清空模板命令", "Clear template command"))
                    .cursor_pointer()
                    .h(px(20.))
                    .px(px(6.))
                    .flex()
                    .items_center()
                    .border_1()
                    .border_color(c(C_BORDER_SOFT))
                    .font_family(MONO_FAMILY)
                    .text_size(px(9.))
                    .text_color(c(C_GRAY))
                    .hover(|style| style.bg(c(0x1C1C1C)))
                    .on_click(move |_, _window, cx| {
                        let _ = weak_clear.update(cx, |app, cx| app.clear_console_draft(cx));
                    })
                    .child(weir_text!("[ 清空 ]", "[ Clear ]")),
            );
        term_box()
            .w_full()
            .flex_shrink_0()
            .px(px(if compact { 8. } else { 10. }))
            .pt(px(if compact { 6. } else { 7. }))
            .pb(px(0.))
            .gap(px(4.))
            .overflow_hidden()
            .child(chips)
            .child(prompt)
    }

    pub(crate) fn render_console(&self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let compact = is_compact(window);
        let right_w = if compact { 320. } else { 392. };
        let Some(_) = self.console.as_ref() else {
            return div().size_full().bg(c(C_BG)).into_any_element();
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
            .bg(c(C_BG))
            .text_color(c(C_WHITE))
            .font_family(MONO_FAMILY)
            .text_size(px(12.))
            .rounded(px(0.))
            .child(self.console_header(cx))
            .child(self.console_shortcut_strip(compact, cx))
            .child(
                v_flex()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .p(px(if compact { 8. } else { 10. }))
                    .gap(px(8.))
                    .child(
                        h_flex()
                            .w_full()
                            .flex_1()
                            .min_h_0()
                            .gap(px(8.))
                            .child(self.console_left(compact, cx))
                            .child(self.console_right(right_w, compact, cx)),
                    )
                    .child(self.console_output(compact, cx)),
            )
            .into_any_element()
    }
}
