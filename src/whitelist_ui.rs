//! Per-application whitelist drawer (TUN-only). The shell enumerates desktop
//! processes locally and only sends compact `PROCESS-NAME` / `PROCESS-PATH`
//! entries to L1, which compiles and preflights the final rule set.

use gpui_kit::component::{
    Disableable as _, IconName, Placement, Sizable as _, WindowExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::{Input, InputState},
    scroll::ScrollableElement as _,
    switch::Switch,
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use weir_contract::{AppWhitelistEntry, AppWhitelistSnapshot, weir_text};

use crate::app::WeirApp;
use crate::bridge::BridgeCommand;
use crate::os_integration::RunningApp;
use crate::theme::{MONO_FAMILY, palette};
use crate::widgets::{flat_card, sans_title};

/// Masks the per-user profile segment for display so screenshots and shared
/// views never expose the local Windows account name.
fn display_running_path(path: &str) -> String {
    let lower = path.to_ascii_lowercase();
    let marker = "\\users\\";
    if let Some(pos) = lower.find(marker) {
        let name_start = pos + marker.len();
        if let Some(rel) = path[name_start..].find('\\') {
            let mut masked = String::with_capacity(path.len());
            masked.push_str(&path[..name_start]);
            masked.push_str("[user]");
            masked.push_str(&path[name_start + rel..]);
            return masked;
        }
    }
    path.to_string()
}

impl WeirApp {
    pub(crate) fn current_whitelist(&self) -> AppWhitelistSnapshot {
        self.whitelist_pending_view
            .clone()
            .or_else(|| {
                self.supervisor
                    .as_ref()
                    .map(|snapshot| snapshot.app_whitelist.clone())
            })
            .unwrap_or_default()
    }

    fn send_whitelist(&mut self, next: AppWhitelistSnapshot, cx: &mut Context<Self>) {
        let apps: Vec<(String, String)> = next
            .apps
            .iter()
            .map(|app| (app.kind.clone(), app.value.clone()))
            .collect();
        self.bridge.send(BridgeCommand::SetAppWhitelist {
            enabled: next.enabled,
            target_group: next.target_group.clone(),
            apps,
        });
        self.whitelist_pending_view = Some(next);
        cx.notify();
    }

    pub(crate) fn set_whitelist_enabled(&mut self, enabled: bool, cx: &mut Context<Self>) {
        let mut next = self.current_whitelist();
        next.enabled = enabled;
        self.send_whitelist(next, cx);
    }

    pub(crate) fn add_whitelist_entry(
        &mut self,
        kind: &str,
        value: &str,
        cx: &mut Context<Self>,
    ) -> bool {
        if value.trim().is_empty() {
            return false;
        }
        let mut next = self.current_whitelist();
        let entry = AppWhitelistEntry {
            kind: kind.to_string(),
            value: value.trim().to_string(),
        };
        if next.apps.iter().any(|existing| {
            existing.kind == entry.kind && existing.value.eq_ignore_ascii_case(&entry.value)
        }) {
            return false;
        }
        next.apps.push(entry);
        self.send_whitelist(next, cx);
        true
    }

    pub(crate) fn remove_whitelist_entry(&mut self, index: usize, cx: &mut Context<Self>) {
        let mut next = self.current_whitelist();
        if index < next.apps.len() {
            next.apps.remove(index);
            self.send_whitelist(next, cx);
        }
    }

    pub(crate) fn add_whitelist_from_input(
        &mut self,
        source: Entity<InputState>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let raw = source.read(cx).value().trim().to_string();
        if raw.is_empty() {
            return;
        }
        let looks_like_path = raw.contains('\\') || raw.contains('/') || raw.contains(':');
        let kind = if looks_like_path { "path" } else { "name" };
        if self.add_whitelist_entry(kind, &raw, cx) {
            source.update(cx, |input, cx| input.set_value("", window, cx));
        }
    }

    pub(crate) fn apply_whitelist_exe_path(
        &mut self,
        path: std::path::PathBuf,
        path_prefix: bool,
        cx: &mut Context<Self>,
    ) {
        let text = path.to_string_lossy().to_string();
        if path_prefix {
            let prefix = path
                .parent()
                .map(|parent| format!("{}\\", parent.to_string_lossy()))
                .unwrap_or(text);
            self.add_whitelist_entry("path", &prefix, cx);
        } else {
            let name = path
                .file_name()
                .map(|name| name.to_string_lossy().to_string())
                .unwrap_or(text);
            self.add_whitelist_entry("name", &name, cx);
        }
    }

    pub(crate) fn pick_whitelist_exe(&mut self, path_prefix: bool, cx: &mut Context<Self>) {
        if !crate::sub_ui::begin_file_dialog(&mut self.file_dialog_busy) {
            return;
        }
        cx.spawn(async move |this, cx| {
            let path = smol::unblock(crate::os_integration::pick_executable).await;
            let _ = this.update(cx, |app, cx| {
                app.file_dialog_busy = false;
                if let Some(path) = path {
                    app.apply_whitelist_exe_path(path, path_prefix, cx);
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn refresh_running_apps(&mut self, cx: &mut Context<Self>) {
        self.running_apps = crate::os_integration::list_running_apps();
        cx.notify();
    }

    pub(crate) fn open_whitelist_sheet(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.refresh_running_apps(cx);
        let weak = cx.weak_entity();
        let motion_seq = self.next_drawer_motion_seq();
        let reduce_motion = self.settings.reduce_motion;
        window.open_sheet_at(Placement::Right, cx, move |sheet, _window, cx| {
            let Some(entity) = weak.upgrade() else {
                return sheet;
            };
            let app = entity.read(cx);
            let p = palette(app.dark);
            let state = app.current_whitelist();
            let tun_on = app.tun_enabled();
            let enabled = state.enabled;
            let apps = state.apps.clone();
            let running: Vec<RunningApp> = app.running_apps.clone();
            let input = app.whitelist_path_input.clone();

            let weak_toggle = weak.clone();
            let weak_refresh = weak.clone();
            let weak_pick_name = weak.clone();
            let weak_pick_path = weak.clone();
            let weak_input = weak.clone();
            let input_for_click = input.clone();

            let mut content = v_flex()
                .w_full()
                .gap(px(10.))
                .child(
                    flat_card(p)
                        .w_full()
                        .px(px(13.))
                        .py(px(11.))
                        .child(
                            v_flex()
                                .w_full()
                                .gap(px(4.))
                                .child(
                                    h_flex()
                                        .w_full()
                                        .items_center()
                                        .justify_between()
                                        .gap(px(10.))
                                        .child(
                                            div()
                                                .text_size(px(13.))
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(p.fg)
                                                .child(weir_text!(
                                                    "分应用代理（白名单）",
                                                    "Per-app proxy (whitelist)"
                                                )),
                                        )
                                        .child(
                                            Switch::new("whitelist-enabled")
                                                .checked(enabled)
                                                .on_change(move |next, _window, cx| {
                                                    let next = *next;
                                                    let _ = weak_toggle.update(cx, |app, cx| {
                                                        app.set_whitelist_enabled(next, cx);
                                                    });
                                                }),
                                        ),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.))
                                        .line_height(px(16.))
                                        .text_color(p.amber)
                                        .child(weir_text!(
                                            "仅在虚拟网卡 (TUN) 模式下生效；开启后仅所选应用走代理，其余直连。",
                                            "Effective only in TUN mode. When on, only selected apps use the proxy; everything else goes direct."
                                        )),
                                )
                                .child(
                                    div()
                                        .text_size(px(10.5))
                                        .text_color(if tun_on { p.green } else { p.muted })
                                        .child(if tun_on {
                                            weir_text!(
                                                "虚拟网卡已开启 · 规则将即时热载",
                                                "TUN is active · rules hot-reload immediately"
                                            )
                                            .to_string()
                                        } else {
                                            weir_text!(
                                                "当前未开启 TUN：规则保持零侵入，开启后自动生效",
                                                "TUN is off: existing rules stay untouched until TUN is enabled"
                                            )
                                            .to_string()
                                        }),
                                ),
                        ),
                )
                .child(
                    v_flex()
                        .w_full()
                        .gap(px(6.))
                        .child(
                            h_flex()
                                .w_full()
                                .items_center()
                                .justify_between()
                                .child(
                                    div()
                                        .text_size(px(11.)
                                        )
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(p.muted)
                                        .child(format!(
                                            weir_text!(
                                                "已选应用 · {}",
                                                "SELECTED APPS · {}"
                                            ),
                                            apps.len()
                                        )),
                                ),
                        )
                        .when(apps.is_empty(), |this| {
                            this.child(
                                flat_card(p).w_full().px(px(12.)).py(px(10.)).child(
                                    div().text_size(px(11.5)).text_color(p.muted).child(
                                        weir_text!(
                                            "尚未选择应用。可从下方运行中的桌面进程勾选，或手动选择 .exe / 应用目录。",
                                            "No apps selected yet. Pick from running desktop apps below, or choose an .exe / app folder manually."
                                        ),
                                    ),
                                ),
                            )
                        })
                        .children(apps.iter().enumerate().map(|(index, entry)| {
                            let weak_remove = weak.clone();
                            let kind_label = if entry.kind == "path" {
                                "PATH"
                            } else {
                                "NAME"
                            };
                            h_flex()
                                .w_full()
                                .items_center()
                                .justify_between()
                                .gap(px(8.))
                                .px(px(10.))
                                .py(px(6.))
                                .rounded(px(8.))
                                .border_1()
                                .border_color(p.border)
                                .child(
                                    h_flex()
                                        .flex_1()
                                        .min_w_0()
                                        .items_center()
                                        .gap(px(8.))
                                        .child(
                                            div()
                                                .flex_shrink_0()
                                                .font_family(MONO_FAMILY)
                                                .text_size(px(9.5))
                                                .text_color(p.faint)
                                                .child(kind_label),
                                        )
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .truncate()
                                                .text_size(px(11.5))
                                                .text_color(p.fg)
                                                .child(entry.value.clone()),
                                        ),
                                )
                                .child(
                                    Button::new(SharedString::from(format!(
                                        "whitelist-remove-{index}"
                                    )))
                                    .small()
                                    .ghost()
                                    .h(px(24.))
                                    .px(px(8.))
                                    .rounded(px(7.))
                                    .label(weir_text!("移除", "Remove"))
                                    .on_click(move |_, _window, cx| {
                                        let _ = weak_remove.update(cx, |app, cx| {
                                            app.remove_whitelist_entry(index, cx);
                                        });
                                    }),
                                )
                        })),
                )
                .child(
                    v_flex()
                        .w_full()
                        .gap(px(7.))
                        .child(
                            h_flex()
                                .w_full()
                                .items_center()
                                .gap(px(6.))
                                .child(
                                    Button::new("whitelist-pick-name")
                                        .outline()
                                        .small()
                                        .h(px(30.))
                                        .px(px(10.))
                                        .rounded(px(8.))
                                        .label(weir_text!(
                                            "选择 .exe",
                                            "Choose .exe"
                                        ))
                                        .on_click(move |_, _window, cx| {
                                            let _ = weak_pick_name.update(cx, |app, cx| {
                                                app.pick_whitelist_exe(false, cx);
                                            });
                                        }),
                                )
                                .child(
                                    Button::new("whitelist-pick-path")
                                        .outline()
                                        .small()
                                        .h(px(30.))
                                        .px(px(10.))
                                        .rounded(px(8.))
                                        .label(weir_text!(
                                            "选择应用目录前缀",
                                            "Choose app folder prefix"
                                        ))
                                        .on_click(move |_, _window, cx| {
                                            let _ = weak_pick_path.update(cx, |app, cx| {
                                                app.pick_whitelist_exe(true, cx);
                                            });
                                        }),
                                ),
                        )
                        .child(
                            h_flex()
                                .w_full()
                                .gap(px(6.))
                                .items_center()
                                .child(
                                    div().flex_1().min_w_0().child(
                                        Input::new(&input)
                                            .w_full()
                                            .h(px(32.))
                                            .aria_label(weir_text!(
                                                "手动输入应用名、.exe 或目录路径",
                                                "Type an app name, .exe or folder path"
                                            )),
                                    ),
                                )
                                .child(
                                    Button::new("whitelist-add-input")
                                        .primary()
                                        .small()
                                        .h(px(32.))
                                        .px(px(10.))
                                        .rounded(px(8.))
                                        .label(weir_text!("添加", "Add"))
                                        .on_click(move |_, window, cx| {
                                            let input = input_for_click.clone();
                                            let _ = weak_input.update(cx, |app, cx| {
                                                app.add_whitelist_from_input(input, window, cx);
                                            });
                                        }),
                                ),
                        ),
                )
                .child(
                    div()
                        .w_full()
                        .h(px(1.))
                        .bg(p.border),
                )
                .child(
                    h_flex()
                        .w_full()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .text_size(px(11.))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(p.muted)
                                .child(weir_text!(
                                    "运行中的桌面应用",
                                    "RUNNING DESKTOP APPS"
                                )),
                        )
                        .child(
                            Button::new("whitelist-refresh-apps")
                                .small()
                                .ghost()
                                .h(px(26.))
                                .px(px(8.))
                                .rounded(px(7.))
                                .icon(IconName::RotateCw)
                                .label(weir_text!("刷新列表", "Refresh"))
                                .on_click(move |_, _window, cx| {
                                    let _ = weak_refresh.update(cx, |app, cx| {
                                        app.refresh_running_apps(cx);
                                    });
                                }),
                        ),
                );

            if running.is_empty() {
                content = content.child(
                    flat_card(p).w_full().px(px(12.)).py(px(10.)).child(
                        div().text_size(px(11.)).text_color(p.muted).child(weir_text!(
                            "未发现可添加的桌面应用；请手动选择 .exe 或输入目录路径。",
                            "No desktop apps found. Choose an .exe or type a folder path manually."
                        )),
                    ),
                );
            } else {
                let rows: Vec<AnyElement> = running
                    .iter()
                    .take(60)
                    .map(|running_app| {
                        let selected = apps.iter().any(|entry| {
                            entry.kind == "name"
                                && entry.value.eq_ignore_ascii_case(&running_app.name)
                        });
                        let weak_add = weak.clone();
                        let name = running_app.name.clone();
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .gap(px(8.))
                            .px(px(10.))
                            .py(px(5.))
                            .rounded(px(8.))
                            .hover(move |style| style.bg(p.hover))
                            .child(
                                v_flex()
                                    .flex_1()
                                    .min_w_0()
                                    .gap(px(1.))
                                    .child(
                                        div()
                                            .text_size(px(11.5))
                                            .text_color(p.fg)
                                            .truncate()
                                            .child(running_app.name.clone()),
                                    )
                                    .child(
                                        div()
                                            .font_family(MONO_FAMILY)
                                            .text_size(px(9.5))
                                            .text_color(p.faint)
                                            .truncate()
                                            .child(display_running_path(&running_app.path)),
                                    ),
                            )
                            .child(
                                Button::new(SharedString::from(format!(
                                    "whitelist-run-{}",
                                    running_app.name
                                )))
                                .small()
                                .ghost()
                                .h(px(24.))
                                .px(px(8.))
                                .rounded(px(7.))
                                .label(if selected {
                                    weir_text!("已选", "Added")
                                } else {
                                    weir_text!("添加", "Add")
                                })
                                .disabled(selected)
                                .on_click(move |_, _window, cx| {
                                    let name = name.clone();
                                    let _ = weak_add.update(cx, |app, cx| {
                                        app.add_whitelist_entry("name", &name, cx);
                                    });
                                }),
                            )
                            .into_any_element()
                    })
                    .collect();
                content = content.child(
                    v_flex()
                        .w_full()
                        .gap(px(1.))
                        .overflow_y_scrollbar()
                        .children(rows),
                );
            }

            sheet
                .size(px(440.))
                .title(sans_title(
                    weir_text!("分应用代理", "Per-app proxy"),
                    24.,
                    p.fg,
                ))
                .child(crate::motion_polish::settle_div(
                    div().size_full().child(
                        v_flex()
                            .id("whitelist-sheet-scroll")
                            .size_full()
                            .gap(px(10.))
                            .pt(px(2.))
                            .overflow_y_scrollbar()
                            .child(content),
                    ),
                    ("weir-drawer-enter", motion_seq),
                    crate::motion_polish::DRAWER_MS,
                    reduce_motion,
                ))
        });
    }
}
