//! Consumer subscription surfaces: the overview onboarding card and the
//! right-hand management sheet. All network work runs in L1; the shell only
//! sends ids/URLs and renders snapshot state.

use gpui_kit::component::{
    Disableable as _, Icon, IconName, Placement, Sizable as _, WindowExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::{Input, InputState},
    scroll::ScrollableElement as _,
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use weir_contract::local_nodes::{
    self as parser, ImportInput, LOCAL_DOCUMENT_MAX_BYTES, decode_text_bytes,
};
use weir_contract::{SubscriptionEntry, SubscriptionSnapshot, SubscriptionUsage, weir_text};

use crate::app::WeirApp;
use crate::bridge::BridgeCommand;
use crate::theme::{MONO_FAMILY, Palette, palette};
use crate::widgets::{flat_card, sans_title};

/// Shared with clipboard detection, remote fetch and the cleaner (4 MiB).
const LOCAL_YAML_MAX_BYTES: u64 = LOCAL_DOCUMENT_MAX_BYTES as u64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LocalYamlReadError {
    Unreadable,
    TooLarge,
    InvalidUtf8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SubscriptionSheetFeedback {
    pub is_error: bool,
    pub message: String,
}

pub(crate) fn subscription_sheet_feedback(
    error: Option<&str>,
    notice: Option<&str>,
) -> Option<SubscriptionSheetFeedback> {
    if let Some(message) = error.map(str::trim).filter(|message| !message.is_empty()) {
        return Some(SubscriptionSheetFeedback {
            is_error: true,
            message: message.to_string(),
        });
    }
    notice
        .map(str::trim)
        .filter(|message| !message.is_empty())
        .map(|message| SubscriptionSheetFeedback {
            is_error: false,
            message: message.to_string(),
        })
}

pub(crate) fn read_local_yaml_file(path: &std::path::Path) -> Result<String, LocalYamlReadError> {
    let metadata = std::fs::metadata(path).map_err(|_| LocalYamlReadError::Unreadable)?;
    if !metadata.is_file() {
        return Err(LocalYamlReadError::Unreadable);
    }
    if metadata.len() > LOCAL_YAML_MAX_BYTES {
        return Err(LocalYamlReadError::TooLarge);
    }
    let bytes = std::fs::read(path).map_err(|_| LocalYamlReadError::Unreadable)?;
    if bytes.len() as u64 > LOCAL_YAML_MAX_BYTES {
        return Err(LocalYamlReadError::TooLarge);
    }
    let text = decode_text_bytes(&bytes).map_err(|_| LocalYamlReadError::InvalidUtf8)?;
    if text.len() as u64 > LOCAL_YAML_MAX_BYTES {
        return Err(LocalYamlReadError::TooLarge);
    }
    Ok(text)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LocalFileImport {
    Yaml { name: String, yaml: String },
    Nodes { text: String },
}

/// Routes a local file through the shared import classifier so URI/Base64
/// node lists, provider-only Clash YAML and Sing-box JSON are handled with the
/// same rules as clipboard paste and remote subscriptions.
pub(crate) fn route_local_file_import(name: &str, text: &str) -> Result<LocalFileImport, String> {
    match parser::detect_import(text).map_err(|err| err.message())? {
        ImportInput::Yaml(yaml) => Ok(LocalFileImport::Yaml {
            name: name.to_string(),
            yaml,
        }),
        ImportInput::Nodes(_) => Ok(LocalFileImport::Nodes {
            text: text.to_string(),
        }),
        ImportInput::RemoteUrl(_) => Err(weir_text!(
            "该文件包含订阅链接；请将链接粘贴到订阅输入框导入",
            "This file contains a subscription URL; paste the link into the subscription input instead"
        )
        .to_string()),
    }
}

/// Single-flight guard for native file pickers: returns false while a dialog
/// is already open so rapid clicks never spawn a second picker.
pub(crate) fn begin_file_dialog(busy: &mut bool) -> bool {
    if *busy {
        return false;
    }
    *busy = true;
    true
}

pub(crate) fn subscription_onboarding_needed(
    mock_mode: bool,
    has_supervisor: bool,
    has_profile: bool,
    entries_empty: bool,
    skipped: bool,
) -> bool {
    !mock_mode && has_supervisor && !has_profile && entries_empty && !skipped
}

pub(crate) fn format_bytes(value: u64) -> String {
    if value == 0 {
        return "0 B".to_string();
    }
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut scaled = value as f64;
    let mut unit = 0usize;
    while scaled >= 1024.0 && unit + 1 < UNITS.len() {
        scaled /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{} {}", value, UNITS[unit])
    } else {
        format!("{:.1} {}", scaled, UNITS[unit])
    }
}

pub(crate) fn subscription_schedule_hours(entry: &SubscriptionEntry) -> u16 {
    if !entry.auto_update {
        return 0;
    }
    match entry.auto_interval_hours {
        12 | 24 | 72 => entry.auto_interval_hours,
        _ => 24,
    }
}

pub(crate) fn usage_summary(usage: &SubscriptionUsage) -> Option<String> {
    if !usage.has_any() {
        return None;
    }
    let used = usage.used();
    let mut parts = Vec::new();
    if usage.total > 0 {
        parts.push(format!(
            weir_text!("已用 {} / 剩余 {}", "{} used / {} left"),
            format_bytes(used),
            format_bytes(usage.remaining().unwrap_or(0))
        ));
    } else {
        parts.push(format!(
            weir_text!("已用 {}", "{} used"),
            format_bytes(used)
        ));
    }
    if usage.expire > 0 {
        let expiry = chrono::DateTime::from_timestamp(usage.expire as i64, 0)
            .map(|dt| dt.format("%Y-%m-%d").to_string())
            .unwrap_or_default();
        if !expiry.is_empty() {
            parts.push(format!(weir_text!("到期 {}", "expires {}"), expiry));
        }
    }
    Some(parts.join(" · "))
}

impl WeirApp {
    pub(crate) fn subscription_snapshot(&self) -> SubscriptionSnapshot {
        self.supervisor
            .as_ref()
            .map(|snapshot| snapshot.subscriptions.clone())
            .unwrap_or_default()
    }

    pub(crate) fn needs_subscription_onboarding(&self) -> bool {
        let Some(supervisor) = self.supervisor.as_ref() else {
            return false;
        };
        let subs = &supervisor.subscriptions;
        subscription_onboarding_needed(
            self.mock_mode,
            true,
            subs.has_profile,
            subs.entries.is_empty(),
            self.prefs.onboarding_skipped,
        )
    }

    pub(crate) fn skip_onboarding(&mut self, cx: &mut Context<Self>) {
        if !self.prefs.onboarding_skipped {
            self.prefs.onboarding_skipped = true;
            self.prefs.save();
            tracing::info!(target: "weir::subscription", "onboarding skipped");
        }
        cx.notify();
    }

    pub(crate) fn add_subscription_from_input(
        &mut self,
        source: Entity<InputState>,
        cx: &mut Context<Self>,
    ) {
        let raw = source.read(cx).value().trim().to_string();
        self.smart_import_from_text(&raw, cx);
    }

    pub(crate) fn import_subscription_file(&mut self, cx: &mut Context<Self>) {
        if !begin_file_dialog(&mut self.file_dialog_busy) {
            return;
        }
        cx.notify();
        cx.spawn(async move |this, cx| {
            let path = smol::unblock(crate::os_integration::pick_yaml_file).await;
            let _ = this.update(cx, |app, cx| {
                app.file_dialog_busy = false;
                if let Some(path) = path {
                    app.import_subscription_path(path, cx);
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn import_subscription_path(
        &mut self,
        path: std::path::PathBuf,
        cx: &mut Context<Self>,
    ) {
        let name = path
            .file_stem()
            .map(|stem| stem.to_string_lossy().to_string())
            .unwrap_or_default();
        match read_local_yaml_file(&path) {
            Ok(text) => match route_local_file_import(&name, &text) {
                Ok(LocalFileImport::Yaml { name, yaml }) => {
                    self.tun_error = None;
                    self.tun_notice = Some(
                        weir_text!(
                            "正在清洗并校验本地配置…",
                            "Cleaning and validating local profile…"
                        )
                        .to_string(),
                    );
                    self.bridge
                        .send(BridgeCommand::SubscriptionImportYaml { name, yaml });
                    cx.notify();
                }
                Ok(LocalFileImport::Nodes { text }) => {
                    self.tun_error = None;
                    self.tun_notice = Some(
                        weir_text!(
                            "正在校验并写入本地自建配置…",
                            "Validating and saving local nodes…"
                        )
                        .to_string(),
                    );
                    self.pending_profile_notice_seq = self
                        .supervisor
                        .as_ref()
                        .map(|supervisor| supervisor.config.seq);
                    self.bridge.send(BridgeCommand::LocalNodesImport { text });
                    cx.notify();
                }
                Err(message) => {
                    self.tun_notice = None;
                    self.tun_error = Some(message);
                    cx.notify();
                }
            },
            Err(err) => {
                self.tun_notice = None;
                self.tun_error = Some(
                    match err {
                        LocalYamlReadError::TooLarge => {
                            weir_text!("文件过大，最大 4 MiB", "File is too large (max 4 MiB)")
                        }
                        LocalYamlReadError::InvalidUtf8 => {
                            weir_text!(
                                "文件不是有效的 UTF-8/UTF-16 文本",
                                "File is not valid UTF-8/UTF-16 text"
                            )
                        }
                        LocalYamlReadError::Unreadable => {
                            weir_text!("无法读取所选文件", "Could not read the selected file")
                        }
                    }
                    .to_string(),
                );
                cx.notify();
            }
        }
    }

    pub(crate) fn select_subscription(&mut self, id: String, cx: &mut Context<Self>) {
        self.tun_error = None;
        self.tun_notice = Some(
            weir_text!(
                "正在切换订阅并预检…",
                "Switching subscription and running preflight…"
            )
            .to_string(),
        );
        self.bridge.send(BridgeCommand::SubscriptionSelect(id));
        cx.notify();
    }

    pub(crate) fn refresh_subscription(&mut self, id: String, cx: &mut Context<Self>) {
        self.tun_error = None;
        self.tun_notice = Some(weir_text!("正在刷新订阅…", "Refreshing subscription…").to_string());
        self.bridge.send(BridgeCommand::SubscriptionRefresh(id));
        cx.notify();
    }

    pub(crate) fn delete_subscription(&mut self, id: String, cx: &mut Context<Self>) {
        self.tun_error = None;
        self.tun_notice = Some(weir_text!("正在删除订阅…", "Removing subscription…").to_string());
        self.bridge.send(BridgeCommand::SubscriptionDelete(id));
        cx.notify();
    }

    pub(crate) fn set_subscription_schedule(
        &mut self,
        id: String,
        hours: u16,
        cx: &mut Context<Self>,
    ) {
        self.tun_error = None;
        self.bridge
            .send(BridgeCommand::SubscriptionSetSchedule { id, hours });
        cx.notify();
    }

    pub(crate) fn begin_subscription_edit(
        &mut self,
        id: String,
        remark: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.subscription_edit_id = Some(id);
        self.subscription_edit_remark_input
            .update(cx, |input, cx| input.set_value(remark, window, cx));
        self.subscription_edit_url_input
            .update(cx, |input, cx| input.set_value("", window, cx));
        cx.notify();
    }

    pub(crate) fn cancel_subscription_edit(&mut self, cx: &mut Context<Self>) {
        self.subscription_edit_id = None;
        cx.notify();
    }

    pub(crate) fn save_subscription_edit(&mut self, cx: &mut Context<Self>) {
        let Some(id) = self.subscription_edit_id.take() else {
            return;
        };
        let remark = self
            .subscription_edit_remark_input
            .read(cx)
            .value()
            .trim()
            .to_string();
        let url_raw = self
            .subscription_edit_url_input
            .read(cx)
            .value()
            .trim()
            .to_string();
        let url = if url_raw.is_empty() {
            None
        } else {
            Some(url_raw)
        };
        self.tun_error = None;
        self.tun_notice = Some(
            weir_text!(
                "正在保存订阅备注与链接…",
                "Saving subscription remark and URL…"
            )
            .to_string(),
        );
        self.bridge.send(BridgeCommand::SubscriptionEdit {
            id,
            remark: Some(remark),
            url,
        });
        cx.notify();
    }

    pub(crate) fn render_subscription_onboarding(
        &self,
        p: Palette,
        compact: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let weak = cx.weak_entity();
        let weak_pick = cx.weak_entity();
        let weak_skip = cx.weak_entity();
        let busy = self.subscription_snapshot().busy;
        let input = self.onboarding_url_input.clone();
        let pad_x = if compact { 28. } else { 48. };
        let weak_drop = cx.weak_entity();
        let card = flat_card(p)
            .id("subscription-onboarding-drop")
            .w_full()
            .max_w(px(680.))
            .on_drop(move |paths: &ExternalPaths, _window, cx| {
                if let Some(path) = paths.paths().first().cloned() {
                    let _ = weak_drop.update(cx, |app, cx| {
                        app.import_subscription_path(path, cx);
                    });
                }
            })
            .px(px(if compact { 22. } else { 32. }))
            .py(px(if compact { 22. } else { 30. }))
            .child(
                v_flex()
                    .w_full()
                    .gap(px(if compact { 12. } else { 16. }))
                    .child(
                        div()
                            .text_size(px(11.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(p.muted)
                            .child(weir_text!(
                                "首次使用 · 导入订阅或节点",
                                "GET STARTED · IMPORT A SUBSCRIPTION OR NODE"
                            )),
                    )
                    .child(sans_title(
                        weir_text!("把订阅交给 Weir，即刻开始。", "Bring your subscription. Weir handles the rest."),
                        if compact { 24. } else { 30. },
                        p.fg,
                    ))
                    .child(
                        div()
                            .text_size(px(12.5))
                            .line_height(px(20.))
                            .text_color(p.muted)
                            .child(weir_text!(
                                "粘贴订阅链接、节点 URI（vless、vmess、trojan、ss、hysteria2、tuic、anytls）或本地 YAML；纯本地解析，失败时保留上一份可用配置。",
                                "Paste a subscription URL, node URIs (vless, vmess, trojan, ss, hysteria2, tuic, anytls), or a local YAML. Parsed locally; failed checks keep the last-good profile."
                            )),
                    )
                    .child(
                        h_flex()
                            .w_full()
                            .gap(px(8.))
                            .items_center()
                            .when(compact, |this| this.flex_col().items_stretch())
                            .child(
                                div().flex_1().min_w_0().child(
                                    Input::new(&input)
                                        .w_full()
                                        .h(px(36.))
                                        .aria_label(weir_text!(
                                            "订阅链接或节点",
                                            "Subscription URL or node"
                                        )),
                                ),
                            )
                            .child(
                                Button::new("onboarding-sub-import")
                                    .primary()
                                    .small()
                                    .h(px(36.))
                                    .px(px(14.))
                                    .rounded(px(9.))
                                    .label(weir_text!("一键导入", "Import"))
                                    .disabled(busy)
                                    .on_click(move |_, _window, cx| {
                                        let input = input.clone();
                                        let _ = weak.update(cx, |app, cx| {
                                            app.add_subscription_from_input(input, cx);
                                        });
                                    }),
                            ),
                    )
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .gap(px(10.))
                            .when(compact, |this| this.flex_col().items_start())
                            .child(
                                Button::new("onboarding-sub-file")
                                    .outline()
                                    .small()
                                    .h(px(32.))
                                    .px(px(12.))
                                    .rounded(px(9.))
                                    .icon(IconName::FileText)
                                    .label(weir_text!("选择本地 YAML", "Choose local YAML"))
                                    .disabled(busy)
                                    .on_click(move |_, _window, cx| {
                                        let _ = weak_pick.update(cx, |app, cx| {
                                            app.import_subscription_file(cx);
                                        });
                                    }),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(p.faint)
                                    .child(weir_text!(
                                        "链接仅存本机，日志与诊断自动脱敏",
                                        "Links stay local and are redacted from logs"
                                    )),
                            ),
                    ),
            );

        v_flex()
            .size_full()
            .px(px(pad_x))
            .pt(px(if compact { 12. } else { 20. }))
            .pb(px(if compact { 8. } else { 12. }))
            .gap(px(if compact { 10. } else { 14. }))
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .child(sans_title(
                        weir_text!("概览", "Overview"),
                        if compact { 32. } else { 40. },
                        p.fg,
                    ))
                    .child(
                        Button::new("onboarding-skip")
                            .ghost()
                            .small()
                            .h(px(30.))
                            .px(px(10.))
                            .rounded(px(8.))
                            .label(weir_text!("跳过，先进入", "Skip for now"))
                            .on_click(move |_, _window, cx| {
                                let _ = weak_skip.update(cx, |app, cx| {
                                    app.skip_onboarding(cx);
                                });
                            }),
                    ),
            )
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(card),
            )
            .into_any_element()
    }

    pub(crate) fn close_subscription_sheet_feedback(&mut self, cx: &mut Context<Self>) {
        if !self.subscription_sheet_open {
            return;
        }
        self.subscription_edit_id = None;
        self.subscription_sheet_open = false;
        self.tun_error = None;
        self.tun_notice = None;
        cx.notify();
    }

    pub(crate) fn open_subscription_sheet(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.subscription_sheet_open = true;
        self.tun_error = None;
        self.tun_notice = None;
        let weak = cx.weak_entity();
        let motion_seq = self.next_drawer_motion_seq();
        let reduce_motion = self.settings.reduce_motion;
        window.open_sheet_at(Placement::Right, cx, move |sheet, _window, cx| {
            let Some(entity) = weak.upgrade() else {
                return sheet;
            };
            let app = entity.read(cx);
            let p = palette(app.dark);
            let subs = app.subscription_snapshot();
            let input = app.subscription_url_input.clone();
            let feedback = subscription_sheet_feedback(app.tun_error.as_deref(), app.tun_notice.as_deref())
                .map(|feedback| subscription_feedback_banner(feedback, p));
            let weak_add = weak.clone();
            let weak_pick = weak.clone();
            let weak_close = weak.clone();
            let input_for_click = input.clone();
            let busy = subs.busy;
            let edit_id = app.subscription_edit_id.clone();
            let remark_input = app.subscription_edit_remark_input.clone();
            let url_input = app.subscription_edit_url_input.clone();

            let header = v_flex()
                .w_full()
                .gap(px(8.))
                .child(
                    div()
                        .text_size(px(11.))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(p.muted)
                        .child(weir_text!(
                            "多订阅管理 · 静默更新可选",
                            "SUBSCRIPTIONS · OPTIONAL AUTO-REFRESH"
                        )),
                )
                .child(
                    h_flex()
                        .w_full()
                        .gap(px(8.))
                        .items_center()
                        .child(
                            div().flex_1().min_w_0().child(
                                Input::new(&input)
                                    .w_full()
                                    .h(px(34.))
                                    .aria_label(weir_text!("订阅链接", "Subscription URL")),
                            ),
                        )
                        .child(
                            Button::new("sub-sheet-add")
                                .primary()
                                .small()
                                .h(px(34.))
                                .px(px(12.))
                                .rounded(px(8.))
                                .label(weir_text!("添加", "Add"))
                                .disabled(busy)
                                .on_click(move |_, _window, cx| {
                                    let input = input_for_click.clone();
                                    let _ = weak_add.update(cx, |app, cx| {
                                        app.add_subscription_from_input(input, cx);
                                    });
                                }),
                        ),
                )
                .child(
                    h_flex()
                        .w_full()
                        .items_center()
                        .justify_between()
                        .gap(px(8.))
                        .child(
                            Button::new("sub-sheet-pick")
                                .outline()
                                .small()
                                .h(px(30.))
                                .px(px(10.))
                                .rounded(px(8.))
                                .icon(IconName::FileText)
                                .label(weir_text!("导入本地 YAML", "Import local YAML"))
                                .disabled(busy)
                                .on_click(move |_, _window, cx| {
                                    let _ = weak_pick.update(cx, |app, cx| {
                                        app.import_subscription_file(cx);
                                    });
                                }),
                        )
                        .child(
                            div()
                                .text_size(px(10.5))
                                .text_color(p.faint)
                                .child(weir_text!(
                                    "拉取超时或校验失败时保留上一份可用配置",
                                    "Timeouts or failed checks keep the last-good profile"
                                )),
                        ),
                );

            let list: AnyElement = if subs.entries.is_empty() {
                flat_card(p)
                    .w_full()
                    .p(px(14.))
                    .child(
                        div().text_size(px(12.)).text_color(p.muted).child(weir_text!(
                            "尚未保存订阅。粘贴链接或导入本地 YAML 即可开始。",
                            "No saved subscriptions yet. Paste a URL or import a local YAML."
                        )),
                    )
                    .into_any_element()
            } else {
                v_flex()
                    .w_full()
                    .gap(px(8.))
                    .children(subs.entries.iter().map(|entry| {
                        let editing = edit_id.as_deref() == Some(entry.id.as_str());
                        subscription_entry_card(
                            entry,
                            busy,
                            p,
                            &weak,
                            editing,
                            &remark_input,
                            &url_input,
                        )
                    }))
                    .into_any_element()
            };

            let footer = div()
                .w_full()
                .text_size(px(10.5))
                .line_height(px(16.))
                .text_color(p.faint)
                .child(weir_text!(
                    "订阅链接只保存在本机，所有日志、诊断包与控制台输出均替换为 [redacted-url]。",
                    "Subscription URLs stay on this device and render as [redacted-url] in logs, diagnostics and console output."
                ));

            sheet
                .size(px(440.))
                .title(sans_title(
                    weir_text!("订阅管理", "Subscriptions"),
                    24.,
                    p.fg,
                ))
                .on_close(move |_, _, cx| {
                    let _ = weak_close.update(cx, |app, cx| {
                        app.close_subscription_sheet_feedback(cx);
                    });
                })
                .child(crate::motion_polish::settle_div(
                    div().size_full().child(
                        v_flex()
                            .id("sub-sheet-scroll")
                            .size_full()
                            .gap(px(12.))
                            .pt(px(2.))
                            .overflow_y_scrollbar()
                            .child(header)
                            .when_some(feedback, |this, feedback| this.child(feedback))
                            .child(
                                div()
                                    .w_full()
                                    .h(px(1.))
                                    .bg(p.border),
                            )
                            .child(list)
                            .child(footer),
                    ),
                    ("weir-drawer-enter", motion_seq),
                    crate::motion_polish::DRAWER_MS,
                    reduce_motion,
                ))
        });
    }
}

fn subscription_feedback_banner(feedback: SubscriptionSheetFeedback, p: Palette) -> AnyElement {
    let accent = if feedback.is_error { p.red } else { p.green };
    h_flex()
        .id("sub-sheet-feedback")
        .w_full()
        .items_start()
        .gap(px(8.))
        .px(px(10.))
        .py(px(8.))
        .rounded(px(9.))
        .border_1()
        .border_color(accent.opacity(0.35))
        .bg(p.surface)
        .child(
            div()
                .flex_shrink_0()
                .pt(px(1.))
                .text_size(px(14.))
                .text_color(accent)
                .child(Icon::new(if feedback.is_error {
                    IconName::TriangleAlert
                } else {
                    IconName::Check
                })),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .text_size(px(11.5))
                .line_height(px(17.))
                .text_color(p.fg)
                .child(feedback.message),
        )
        .into_any_element()
}

fn subscription_entry_card(
    entry: &SubscriptionEntry,
    busy: bool,
    p: Palette,
    weak: &WeakEntity<WeirApp>,
    editing: bool,
    remark_input: &Entity<InputState>,
    url_input: &Entity<InputState>,
) -> AnyElement {
    let weak_select = weak.clone();
    let weak_refresh = weak.clone();
    let weak_delete = weak.clone();
    let weak_edit = weak.clone();
    let id_select = entry.id.clone();
    let id_refresh = entry.id.clone();
    let id_delete = entry.id.clone();
    let id_edit = entry.id.clone();
    let remark_edit = entry.remark.clone();
    let usage = usage_summary(&entry.usage);
    let active = entry.active;
    let schedule = subscription_schedule_hours(entry);
    let display_name = if entry.remark.trim().is_empty() {
        entry.name.clone()
    } else {
        entry.remark.clone()
    };
    let status = if active {
        weir_text!("当前使用中", "Active").to_string()
    } else if !entry.has_saved {
        weir_text!("未保存有效配置", "No valid saved profile").to_string()
    } else {
        weir_text!("已就绪", "Ready").to_string()
    };
    let mut card = flat_card(p).w_full().px(px(13.)).py(px(11.)).child(
        v_flex()
            .w_full()
            .gap(px(5.))
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap(px(8.))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_size(px(13.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(p.fg)
                            .child(display_name),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .text_size(px(10.))
                            .text_color(if active { p.green } else { p.faint })
                            .child(status),
                    ),
            )
            .when(!entry.remark.trim().is_empty(), |this| {
                this.child(
                    div()
                        .text_size(px(10.))
                        .text_color(p.faint)
                        .truncate()
                        .child(entry.name.clone()),
                )
            })
            .child(
                div()
                    .font_family(MONO_FAMILY)
                    .text_size(px(10.))
                    .text_color(p.muted)
                    .truncate()
                    .child(if entry.host.is_empty() {
                        if entry.id == "local-nodes" {
                            weir_text!("本地自建节点", "Local self-built nodes").to_string()
                        } else {
                            weir_text!("本地 YAML 文件", "Local YAML file").to_string()
                        }
                    } else {
                        entry.host.clone()
                    }),
            )
            .when_some(usage, |this, usage| {
                this.child(div().text_size(px(11.)).text_color(p.muted).child(usage))
            })
            .when(entry.skipped_nodes > 0, |this| {
                this.child(div().text_size(px(11.)).text_color(p.amber).child(format!(
                    weir_text!(
                        "已跳过 {} 个无效节点，保留 {} 个可用节点",
                        "Skipped {} invalid nodes, kept {} usable nodes"
                    ),
                    entry.skipped_nodes, entry.total_nodes
                )))
            })
            .when(!entry.last_error.is_empty(), |this| {
                this.child(
                    div()
                        .text_size(px(10.5))
                        .text_color(p.red)
                        .child(entry.last_error.clone()),
                )
            })
            .when(editing, |this| {
                let weak_save = weak.clone();
                let weak_cancel = weak.clone();
                this.child(
                    v_flex()
                        .w_full()
                        .gap(px(6.))
                        .pt(px(4.))
                        .child(
                            Input::new(remark_input)
                                .w_full()
                                .h(px(32.))
                                .aria_label(weir_text!(
                                    "订阅备注名称",
                                    "Subscription remark name"
                                )),
                        )
                        .child(
                            Input::new(url_input)
                                .w_full()
                                .h(px(32.))
                                .aria_label(weir_text!(
                                    "新的订阅链接",
                                    "New subscription URL"
                                )),
                        )
                        .child(
                            div()
                                .text_size(px(10.))
                                .line_height(px(15.))
                                .text_color(p.faint)
                                .child(weir_text!(
                                    "链接留空仅保存备注；更换链接会保留当前可用配置直至下次刷新。",
                                    "Leave the URL blank to save the remark only; a new URL keeps the last-good profile until refreshed."
                                )),
                        )
                        .child(
                            h_flex()
                                .w_full()
                                .items_center()
                                .gap(px(6.))
                                .child(
                                    Button::new(SharedString::from(format!(
                                        "sub-save-{}",
                                        entry.id
                                    )))
                                    .small()
                                    .primary()
                                    .h(px(26.))
                                    .px(px(10.))
                                    .rounded(px(7.))
                                    .label(weir_text!("保存", "Save"))
                                    .disabled(busy)
                                    .on_click(move |_, _window, cx| {
                                        let _ = weak_save.update(cx, |app, cx| {
                                            app.save_subscription_edit(cx);
                                        });
                                    }),
                                )
                                .child(
                                    Button::new(SharedString::from(format!(
                                        "sub-cancel-{}",
                                        entry.id
                                    )))
                                    .small()
                                    .ghost()
                                    .h(px(26.))
                                    .px(px(8.))
                                    .rounded(px(7.))
                                    .label(weir_text!("取消", "Cancel"))
                                    .on_click(move |_, _window, cx| {
                                        let _ = weak_cancel.update(cx, |app, cx| {
                                            app.cancel_subscription_edit(cx);
                                        });
                                    }),
                                ),
                        ),
                )
            })
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap(px(6.))
                    .pt(px(2.))
                    .child(
                        h_flex()
                            .items_center()
                            .gap(px(6.))
                            .when(!active && entry.has_saved, |this| {
                                this.child(
                                    Button::new(SharedString::from(format!(
                                        "sub-use-{}",
                                        entry.id
                                    )))
                                    .small()
                                    .primary()
                                    .h(px(26.))
                                    .px(px(10.))
                                    .rounded(px(7.))
                                    .label(weir_text!("切换", "Use"))
                                    .disabled(busy)
                                    .on_click(move |_, _window, cx| {
                                        let id = id_select.clone();
                                        let _ = weak_select.update(cx, |app, cx| {
                                            app.select_subscription(id, cx);
                                        });
                                    }),
                                )
                            })
                            .when(!entry.host.is_empty(), |this| {
                                this.child(
                                    Button::new(SharedString::from(format!(
                                        "sub-refresh-{}",
                                        entry.id
                                    )))
                                    .small()
                                    .ghost()
                                    .h(px(26.))
                                    .px(px(8.))
                                    .rounded(px(7.))
                                    .label(weir_text!("刷新", "Refresh"))
                                    .disabled(busy)
                                    .on_click(move |_, _window, cx| {
                                        let id = id_refresh.clone();
                                        let _ = weak_refresh.update(cx, |app, cx| {
                                            app.refresh_subscription(id, cx);
                                        });
                                    }),
                                )
                            })
                            .child(
                                Button::new(SharedString::from(format!("sub-edit-{}", entry.id)))
                                    .small()
                                    .ghost()
                                    .h(px(26.))
                                    .px(px(8.))
                                    .rounded(px(7.))
                                    .label(weir_text!("编辑", "Edit"))
                                    .disabled(busy)
                                    .on_click(move |_, window, cx| {
                                        let id = id_edit.clone();
                                        let remark = remark_edit.clone();
                                        let _ = weak_edit.update(cx, |app, cx| {
                                            app.begin_subscription_edit(id, remark, window, cx);
                                        });
                                    }),
                            )
                            .child(
                                Button::new(SharedString::from(format!("sub-delete-{}", entry.id)))
                                    .small()
                                    .ghost()
                                    .h(px(26.))
                                    .px(px(8.))
                                    .rounded(px(7.))
                                    .label(weir_text!("删除", "Remove"))
                                    .disabled(busy)
                                    .on_click(move |_, _window, cx| {
                                        let id = id_delete.clone();
                                        let _ = weak_delete.update(cx, |app, cx| {
                                            app.delete_subscription(id, cx);
                                        });
                                    }),
                            ),
                    )
            ),
    );
    if !entry.host.is_empty() {
        let mut schedule_row = h_flex()
            .w_full()
            .items_center()
            .gap(px(4.))
            .pt(px(2.))
            .child(
                div()
                    .pr(px(2.))
                    .text_size(px(10.))
                    .text_color(p.muted)
                    .child(weir_text!("定时更新", "Schedule")),
            );
        let options = [
            (0u16, weir_text!("关闭", "Off")),
            (12u16, weir_text!("12 小时", "12h")),
            (24u16, weir_text!("24 小时", "24h")),
            (72u16, weir_text!("72 小时", "72h")),
        ];
        for (hours, label) in options {
            let selected = schedule == hours;
            let weak_schedule = weak.clone();
            let id_schedule = entry.id.clone();
            schedule_row = schedule_row.child(
                div()
                    .id(SharedString::from(format!(
                        "sub-schedule-{}-{hours}",
                        entry.id
                    )))
                    .role(Role::Button)
                    .aria_label(label)
                    .cursor_pointer()
                    .h(px(24.))
                    .px(px(7.))
                    .flex()
                    .items_center()
                    .rounded(px(7.))
                    .text_size(px(10.))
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
                    .on_click(move |_, _window, cx| {
                        let id = id_schedule.clone();
                        let _ = weak_schedule.update(cx, |app, cx| {
                            app.set_subscription_schedule(id, hours, cx);
                        });
                    })
                    .child(label),
            );
        }
        card = card.child(schedule_row);
    }
    if !entry.updated_at.is_empty() {
        card = card.child(
            div()
                .pt(px(3.))
                .text_size(px(10.))
                .text_color(p.faint)
                .child(format!(
                    weir_text!("上次更新 {}", "Updated {}"),
                    entry.updated_at
                )),
        );
    }
    card.into_any_element()
}

#[cfg(test)]
mod tests {
    use super::{
        LOCAL_YAML_MAX_BYTES, LocalFileImport, LocalYamlReadError, read_local_yaml_file,
        route_local_file_import, subscription_onboarding_needed, subscription_schedule_hours,
        subscription_sheet_feedback,
    };
    use weir_contract::{SubscriptionEntry, weir_text};

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "weir-sub-ui-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn subscription_sheet_inline_feedback_prefers_errors_and_ignores_blank() {
        assert_eq!(subscription_sheet_feedback(None, None), None);
        assert_eq!(subscription_sheet_feedback(Some("  "), Some("\t")), None);
        let error = subscription_sheet_feedback(
            Some("invalid profile input"),
            Some("importing local profile"),
        )
        .expect("error feedback");
        assert!(error.is_error);
        assert!(error.message.starts_with("invalid profile"));
        let notice = subscription_sheet_feedback(None, Some("local profile imported"))
            .expect("notice feedback");
        assert!(!notice.is_error);
        assert_eq!(notice.message, "local profile imported");
    }

    #[test]
    fn subscription_schedule_hours_maps_legacy_and_explicit_intervals() {
        let mut entry = SubscriptionEntry {
            auto_update: true,
            ..SubscriptionEntry::default()
        };
        assert_eq!(subscription_schedule_hours(&entry), 24);
        entry.auto_interval_hours = 12;
        assert_eq!(subscription_schedule_hours(&entry), 12);
        entry.auto_interval_hours = 72;
        assert_eq!(subscription_schedule_hours(&entry), 72);
        entry.auto_interval_hours = 5;
        assert_eq!(subscription_schedule_hours(&entry), 24);
        entry.auto_update = false;
        assert_eq!(subscription_schedule_hours(&entry), 0);
    }

    #[test]
    fn local_yaml_reader_handles_valid_oversize_and_invalid_utf8_files() {
        let dir = temp_dir("yaml");
        let valid = dir.join("valid.yaml");
        std::fs::write(&valid, "proxies:\n  - { name: A }\n").unwrap();
        assert!(read_local_yaml_file(&valid).unwrap().contains("proxies:"));

        let invalid = dir.join("invalid.yaml");
        std::fs::write(&invalid, [0xff, 0xfe, 0x00]).unwrap();
        assert_eq!(
            read_local_yaml_file(&invalid),
            Err(LocalYamlReadError::InvalidUtf8)
        );

        let oversized = dir.join("oversized.yaml");
        let file = std::fs::File::create(&oversized).unwrap();
        file.set_len(8 * 1024 * 1024 + 1).unwrap();
        drop(file);
        assert_eq!(
            read_local_yaml_file(&oversized),
            Err(LocalYamlReadError::TooLarge)
        );
        assert_eq!(
            read_local_yaml_file(&dir),
            Err(LocalYamlReadError::Unreadable)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn onboarding_is_bypassed_when_skipped_profile_present_or_mock() {
        assert!(subscription_onboarding_needed(
            false, true, false, true, false
        ));
        assert!(
            !subscription_onboarding_needed(false, true, false, true, true),
            "persisted skip keeps the user out of the onboarding lock"
        );
        assert!(!subscription_onboarding_needed(
            false, true, true, true, false
        ));
        assert!(!subscription_onboarding_needed(
            false, true, false, false, false
        ));
        assert!(!subscription_onboarding_needed(
            true, true, false, true, false
        ));
        assert!(!subscription_onboarding_needed(
            false, false, false, true, false
        ));
    }

    fn base64_encode(input: &str) -> String {
        const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let bytes = input.as_bytes();
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b = [
                chunk[0],
                chunk.get(1).copied().unwrap_or(0),
                chunk.get(2).copied().unwrap_or(0),
            ];
            out.push(TABLE[(b[0] >> 2) as usize] as char);
            out.push(TABLE[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(b[2] & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    #[test]
    fn local_file_routes_provider_yaml_singbox_uri_base64_and_rejects_urls() {
        let provider_yaml = r#"proxy-providers:
  airport:
    type: http
    url: https://providers.example.test/nodes.yaml
proxy-groups:
  - name: PROXY
    type: select
    use: [airport]
rules:
  - MATCH,PROXY
"#;
        match route_local_file_import("provider.yaml", provider_yaml).expect("provider YAML route")
        {
            LocalFileImport::Yaml { name, yaml } => {
                assert_eq!(name, "provider.yaml");
                assert!(yaml.contains("proxy-providers:"));
            }
            _ => panic!("provider YAML must route to YAML import"),
        }

        let singbox = r#"{"inbounds":[{"type":"mixed","tag":"mixed"}],"outbounds":[{"type":"vless","tag":"proxy","server":"a.example.test","server_port":443,"uuid":"11111111-2222-3333-4444-555555555555"}],"route":{"rules":[]}}"#;
        let err = route_local_file_import("singbox.json", singbox).unwrap_err();
        assert!(err.contains("Sing-box"), "message must name Sing-box");
        assert!(!err.contains("a.example.test"));
        assert!(!err.contains("11111111-2222-3333-4444-555555555555"));

        let uri_file = "# comment\n\ntrojan://file-secret@a.example.test:443#Node\n";
        match route_local_file_import("nodes.txt", uri_file).expect("URI route") {
            LocalFileImport::Nodes { text } => assert_eq!(text, uri_file),
            _ => panic!("URI file must route to local nodes"),
        }
        let encoded = base64_encode(uri_file);
        match route_local_file_import("nodes.b64", &encoded).expect("Base64 route") {
            LocalFileImport::Nodes { text } => assert_eq!(text, encoded),
            _ => panic!("Base64 file must route to local nodes"),
        }
        let mixed = "\n\n# comment\n\ntrojan://hidden-pass@a.example.test:443#Ok\n\nnot-a-uri\n";
        let err = route_local_file_import("mixed.txt", mixed).unwrap_err();
        assert!(
            err.contains('7'),
            "raw line number must be preserved: {err}"
        );
        assert!(!err.contains("hidden-pass"));
        assert!(!err.contains("a.example.test"));

        let err = route_local_file_import(
            "url.txt",
            "https://sub.example.test/path?token=local-secret",
        )
        .unwrap_err();
        assert!(err.contains(weir_text!("订阅链接", "subscription URL")));
        assert!(!err.contains("local-secret"));
        assert!(!err.contains("sub.example.test"));
    }

    #[test]
    fn local_yaml_reader_enforces_shared_limit_and_decodes_utf16_bom() {
        let dir = temp_dir("yaml-limits");
        let boundary = dir.join("boundary.yaml");
        std::fs::write(&boundary, vec![b'#'; LOCAL_YAML_MAX_BYTES as usize]).unwrap();
        let text = read_local_yaml_file(&boundary).expect("exact limit is accepted");
        assert_eq!(text.len() as u64, LOCAL_YAML_MAX_BYTES);

        let over = dir.join("over.yaml");
        std::fs::write(&over, vec![b'#'; LOCAL_YAML_MAX_BYTES as usize + 1]).unwrap();
        assert_eq!(
            read_local_yaml_file(&over),
            Err(LocalYamlReadError::TooLarge)
        );

        let yaml = "proxies:\n  - { name: A, type: trojan, server: a.example.test, port: 443, password: p }\n";
        let mut utf16 = vec![0xFF, 0xFE];
        for unit in yaml.encode_utf16() {
            utf16.extend_from_slice(&unit.to_le_bytes());
        }
        let utf16_path = dir.join("utf16.yaml");
        std::fs::write(&utf16_path, utf16).unwrap();
        let decoded = read_local_yaml_file(&utf16_path).expect("UTF-16 BOM decoded");
        assert_eq!(decoded, yaml);
        assert!(matches!(
            route_local_file_import("utf16.yaml", &decoded),
            Ok(LocalFileImport::Yaml { .. })
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
