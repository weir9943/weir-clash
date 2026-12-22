//! UWP loopback exemption panel for the Advanced & maintenance sheet.
//! All host mutations go through the supervisor RPC (SystemBackend) or stay in
//! the local demo fixture under `--mock`; this module never spawns processes.

use gpui_kit::component::{
    Disableable as _, Sizable as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::Input,
    scroll::ScrollableElement as _,
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use serde::Deserialize;
use serde_json::Value;
use weir_contract::weir_text;

use crate::app::WeirApp;
use crate::bridge::BridgeCommand;
use crate::theme::{MONO_FAMILY, palette};
use crate::widgets::status_dot;

#[derive(Clone, Debug, Default)]
pub(crate) struct UwpUiState {
    pub expanded: bool,
    pub loading: bool,
    pub busy: bool,
    pub loaded: bool,
    pub elevated: bool,
    pub backend: String,
    pub apps: Vec<UwpAppView>,
    pub notice: Option<String>,
    pub query: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub(crate) struct UwpAppView {
    pub name: String,
    pub family: String,
    #[serde(default)]
    pub sid: String,
    #[serde(default)]
    pub exempt: bool,
}

impl UwpAppView {
    pub(crate) fn toggle_target(&self) -> String {
        if !self.family.is_empty() {
            self.family.clone()
        } else {
            self.sid.clone()
        }
    }
}

pub(crate) fn mock_apps() -> Vec<UwpAppView> {
    vec![
        UwpAppView {
            name: "Microsoft.WindowsStore".into(),
            family: "Microsoft.WindowsStore_8wekyb3d8bbwe".into(),
            sid: "S-1-15-2-1600000000-1-2-3-4-5-6".into(),
            exempt: true,
        },
        UwpAppView {
            name: "Microsoft.WindowsCalculator".into(),
            family: "Microsoft.WindowsCalculator_8wekyb3d8bbwe".into(),
            sid: "S-1-15-2-1600000000-7-8-9-10-11-12".into(),
            exempt: false,
        },
        UwpAppView {
            name: "Microsoft.Windows.Photos".into(),
            family: "Microsoft.Windows.Photos_8wekyb3d8bbwe".into(),
            sid: "S-1-15-2-1600000000-13-14-15-16-17-18".into(),
            exempt: false,
        },
        UwpAppView {
            name: "Microsoft.XboxApp".into(),
            family: "Microsoft.XboxApp_8wekyb3d8bbwe".into(),
            sid: "S-1-15-2-1600000000-19-20-21-22-23-24".into(),
            exempt: false,
        },
        UwpAppView {
            name: "Microsoft.WindowsTerminal".into(),
            family: "Microsoft.WindowsTerminal_8wekyb3d8bbwe".into(),
            sid: "S-1-15-2-1600000000-25-26-27-28-29-30".into(),
            exempt: false,
        },
    ]
}

pub(crate) fn filter_apps<'a>(apps: &'a [UwpAppView], query: &str) -> Vec<(usize, &'a UwpAppView)> {
    let query = query.trim().to_ascii_lowercase();
    apps.iter()
        .enumerate()
        .filter(|(_, app)| {
            query.is_empty()
                || app.name.to_ascii_lowercase().contains(&query)
                || app.family.to_ascii_lowercase().contains(&query)
                || app.sid.to_ascii_lowercase().contains(&query)
        })
        .collect()
}

pub(crate) fn parse_payload(data: &Value, state: &mut UwpUiState) -> Result<(), String> {
    let apps = data
        .get("apps")
        .and_then(Value::as_array)
        .ok_or_else(|| "malformed UWP list payload".to_string())?;
    let parsed: Vec<UwpAppView> = apps
        .iter()
        .filter_map(|entry| serde_json::from_value::<UwpAppView>(entry.clone()).ok())
        .collect();
    state.apps = parsed;
    state.elevated = data
        .get("elevated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    state.backend = data
        .get("backend")
        .and_then(Value::as_str)
        .unwrap_or("system")
        .to_string();
    state.loaded = true;
    state.loading = false;
    state.busy = false;
    Ok(())
}

impl WeirApp {
    pub(crate) fn toggle_uwp_panel(&mut self, cx: &mut Context<Self>) {
        self.uwp.expanded = !self.uwp.expanded;
        if self.uwp.expanded && !self.uwp.loaded && !self.uwp.loading {
            self.request_uwp_list(cx);
        }
        cx.notify();
    }

    pub(crate) fn request_uwp_list(&mut self, cx: &mut Context<Self>) {
        if self.mock_mode {
            self.uwp.apps = mock_apps();
            self.uwp.loaded = true;
            self.uwp.loading = false;
            self.uwp.busy = false;
            self.uwp.elevated = false;
            self.uwp.backend = "memory".to_string();
            self.uwp.notice = None;
            cx.notify();
            return;
        }
        self.uwp.loading = true;
        self.uwp.notice = None;
        self.bridge.send(BridgeCommand::UwpList);
        cx.notify();
    }

    pub(crate) fn uwp_set_exempt(&mut self, target: String, exempt: bool, cx: &mut Context<Self>) {
        if target.is_empty() || self.uwp.busy || self.uwp.loading {
            return;
        }
        if self.mock_mode {
            if let Some(app) = self
                .uwp
                .apps
                .iter_mut()
                .find(|app| app.toggle_target().eq_ignore_ascii_case(&target))
            {
                app.exempt = exempt;
            }
            self.uwp.notice = None;
            cx.notify();
            return;
        }
        self.uwp.busy = true;
        self.uwp.notice = None;
        self.bridge.send(BridgeCommand::UwpExempt {
            target: Some(target),
            all: false,
            exempt,
        });
        cx.notify();
    }

    pub(crate) fn uwp_set_all(&mut self, exempt: bool, cx: &mut Context<Self>) {
        if self.uwp.busy || self.uwp.loading {
            return;
        }
        if self.mock_mode {
            for app in &mut self.uwp.apps {
                app.exempt = exempt;
            }
            self.uwp.notice = None;
            cx.notify();
            return;
        }
        self.uwp.busy = true;
        self.uwp.notice = None;
        if exempt {
            self.bridge.send(BridgeCommand::UwpExempt {
                target: None,
                all: true,
                exempt: true,
            });
        } else {
            self.bridge.send(BridgeCommand::UwpClear);
        }
        cx.notify();
    }

    pub(crate) fn apply_uwp_event(
        &mut self,
        op: &'static str,
        ok: bool,
        data: Value,
        message: String,
        cx: &mut Context<Self>,
    ) {
        if !matches!(op, "uwp_list" | "uwp_exempt" | "uwp_clear") {
            return;
        }
        self.uwp.loading = false;
        self.uwp.busy = false;
        if ok {
            if let Err(_err) = parse_payload(&data, &mut self.uwp) {
                self.uwp.notice = Some(
                    weir_text!(
                        "UWP 列表解析失败，请重试",
                        "Could not parse the UWP list; retry"
                    )
                    .to_string(),
                );
            } else {
                self.uwp.notice = None;
            }
        } else {
            let clean = message.trim();
            self.uwp.notice = Some(if clean.is_empty() {
                weir_text!("UWP 操作失败", "UWP operation failed").to_string()
            } else {
                clean.to_string()
            });
        }
        cx.notify();
    }

    pub(crate) fn render_uwp_panel(&self, weak: WeakEntity<WeirApp>) -> AnyElement {
        let p = palette(self.dark);
        let state = &self.uwp;
        let busy = state.busy || state.loading;
        let exempt_count = state.apps.iter().filter(|app| app.exempt).count();
        let weak_toggle = weak.clone();
        let weak_all = weak.clone();
        let weak_clear = weak.clone();
        let header = h_flex()
            .w_full()
            .items_center()
            .justify_between()
            .gap(px(8.))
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
                            .child(weir_text!("UWP 回环豁免", "UWP loopback exemptions")),
                    )
                    .child(
                        div()
                            .text_size(px(10.5))
                            .text_color(p.muted)
                            .child(weir_text!(
                                "仅系统代理时让商店 / UWP 应用联网",
                                "Let Store / UWP apps reach the proxy without TUN"
                            )),
                    ),
            )
            .child(
                Button::new("advanced-uwp-toggle")
                    .small()
                    .outline()
                    .h(px(26.))
                    .px(px(9.))
                    .rounded(px(8.))
                    .label(if state.expanded {
                        weir_text!("收起", "Hide")
                    } else {
                        weir_text!("管理", "Manage")
                    })
                    .on_click(move |_, _window, cx| {
                        let _ = weak_toggle.update(cx, |app, cx| app.toggle_uwp_panel(cx));
                    }),
            );
        let mut panel = v_flex().w_full().gap(px(6.)).child(header);
        if !state.expanded {
            return panel.into_any_element();
        }
        if let Some(notice) = &state.notice {
            panel = panel.child(
                div()
                    .w_full()
                    .text_size(px(10.5))
                    .line_height(px(15.))
                    .text_color(p.red)
                    .child(notice.clone()),
            );
        }
        let actions = h_flex()
            .w_full()
            .items_center()
            .justify_between()
            .gap(px(8.))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .font_family(MONO_FAMILY)
                    .text_size(px(9.5))
                    .text_color(p.muted)
                    .child(format!(
                        "{} · {}",
                        weir_text!("应用", "Apps"),
                        filter_apps(&state.apps, &state.query).len()
                    )),
            )
            .child(
                Button::new("uwp-exempt-all")
                    .small()
                    .ghost()
                    .h(px(24.))
                    .px(px(7.))
                    .rounded(px(7.))
                    .label(weir_text!("全部豁免", "Exempt all"))
                    .disabled(busy || !state.loaded || state.apps.is_empty())
                    .on_click(move |_, _window, cx| {
                        let _ = weak_all.update(cx, |app, cx| app.uwp_set_all(true, cx));
                    }),
            )
            .child(
                Button::new("uwp-restore-defaults")
                    .small()
                    .ghost()
                    .h(px(24.))
                    .px(px(7.))
                    .rounded(px(7.))
                    .label(weir_text!("恢复默认", "Restore defaults"))
                    .disabled(busy || !state.loaded || exempt_count == 0)
                    .on_click(move |_, _window, cx| {
                        let _ = weak_clear.update(cx, |app, cx| app.uwp_set_all(false, cx));
                    }),
            );
        panel = panel.child(actions);
        panel = panel.child(
            v_flex()
                .w_full()
                .gap(px(4.))
                .child(
                    Input::new(&self.uwp_search)
                        .with_size(gpui_kit::component::Size::Small)
                        .h(px(28.))
                        .rounded(px(8.))
                        .px(px(8.))
                        .cleanable(true),
                )
                .when(!state.elevated && !self.mock_mode && !state.loading, |this| {
                    this.child(
                        div()
                            .text_size(px(10.))
                            .text_color(p.amber)
                            .child(weir_text!(
                                "写入需管理员权限：请以管理员身份运行 Weir（不自动弹 UAC）",
                                "Changes need administrator rights: run Weir as administrator (no UAC prompt)"
                            )),
                    )
                }),
        );
        if state.loading {
            panel = panel.child(
                div()
                    .w_full()
                    .py(px(8.))
                    .text_size(px(11.))
                    .text_color(p.muted)
                    .child(weir_text!("正在读取 UWP 应用…", "Loading UWP apps…")),
            );
            return panel.into_any_element();
        }
        if !state.loaded {
            panel = panel.child(
                div()
                    .w_full()
                    .py(px(8.))
                    .text_size(px(11.))
                    .text_color(p.muted)
                    .child(weir_text!(
                        "展开后点击管理以读取本机 UWP 应用",
                        "Open Manage to load local UWP apps"
                    )),
            );
            return panel.into_any_element();
        }
        let filtered = filter_apps(&state.apps, &state.query);
        let list = v_flex()
            .w_full()
            .max_h(px(210.))
            .overflow_y_scrollbar()
            .border_1()
            .border_color(p.border)
            .rounded(px(8.))
            .when(filtered.is_empty(), |this| {
                this.child(
                    div()
                        .w_full()
                        .py(px(12.))
                        .flex()
                        .justify_center()
                        .text_size(px(11.))
                        .text_color(p.muted)
                        .child(weir_text!("没有匹配的 UWP 应用", "No matching UWP apps")),
                )
            });
        let list = filtered.into_iter().fold(list, |list, (ix, app)| {
            let weak = weak.clone();
            let target = app.toggle_target();
            let exempt = app.exempt;
            let row = h_flex()
                .w_full()
                .items_center()
                .gap(px(8.))
                .min_h(px(34.))
                .px(px(9.))
                .py(px(3.))
                .border_b_1()
                .border_color(p.border)
                .child(status_dot(if exempt { p.green } else { p.faint }, 4.5))
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .gap(px(1.))
                        .child(
                            div()
                                .min_w_0()
                                .truncate()
                                .text_size(px(11.))
                                .text_color(p.fg)
                                .child(app.name.clone()),
                        )
                        .child(
                            div()
                                .min_w_0()
                                .truncate()
                                .font_family(MONO_FAMILY)
                                .text_size(px(9.))
                                .text_color(p.muted)
                                .child(app.family.clone()),
                        ),
                )
                .child(
                    Button::new(("uwp-row-toggle", ix))
                        .small()
                        .outline()
                        .h(px(22.))
                        .px(px(7.))
                        .rounded(px(6.))
                        .label(if exempt {
                            weir_text!("取消", "Remove")
                        } else {
                            weir_text!("豁免", "Exempt")
                        })
                        .disabled(busy)
                        .on_click(move |_, _window, cx| {
                            let target = target.clone();
                            let _ = weak.update(cx, |app, cx| {
                                app.uwp_set_exempt(target, !exempt, cx);
                            });
                        }),
                );
            list.child(row)
        });
        panel.child(list).into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use super::{UwpUiState, filter_apps, mock_apps, parse_payload};
    use serde_json::json;

    #[test]
    fn payload_parsing_and_local_filter_cover_name_family_and_sid() {
        let payload = json!({
            "kind": "uwp.list",
            "backend": "memory",
            "elevated": true,
            "apps": [
                {"name": "Microsoft.WindowsStore", "family": "Microsoft.WindowsStore_8wekyb3d8bbwe", "sid": "S-1-15-2-1", "exempt": true},
                {"name": "Microsoft.WindowsCalculator", "family": "Microsoft.WindowsCalculator_8wekyb3d8bbwe", "sid": "S-1-15-2-2", "exempt": false}
            ]
        });
        let mut state = UwpUiState::default();
        parse_payload(&payload, &mut state).expect("parse payload");
        assert!(state.loaded && state.elevated);
        assert_eq!(state.apps.len(), 2);
        assert!(filter_apps(&state.apps, "store").len() == 1);
        assert!(filter_apps(&state.apps, "calculator").len() == 1);
        assert!(filter_apps(&state.apps, "S-1-15-2-2").len() == 1);
        assert!(filter_apps(&state.apps, "  ").len() == 2);
        assert!(filter_apps(&state.apps, "missing").is_empty());

        let apps = mock_apps();
        assert_eq!(apps.iter().filter(|app| app.exempt).count(), 1);
        assert!(filter_apps(&apps, "terminal").len() == 1);
        assert_eq!(
            apps[0].toggle_target(),
            "Microsoft.WindowsStore_8wekyb3d8bbwe"
        );
    }
}
