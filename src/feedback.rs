//! Dev-build `!` feedback entry: visibility rules, feedback assistant,
//! shared GitHub issue-form rules and strict URL prefill.
//! The rule values are loaded from `.github/weir-issue-rules.json`, the same
//! file used by the Issue Gatekeeper workflow and its Node tests.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use gpui_kit::component::{
    Disableable as _, WindowExt as _,
    button::{Button, ButtonVariants as _},
    dialog::DialogEntrance,
    h_flex,
    input::Input,
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use regex::Regex;
use serde::Deserialize;
use weir_contract::{build_info, weir_text};

use crate::app::WeirApp;
use crate::theme::{MONO_FAMILY, Palette, palette};

const RULES_JSON: &str = include_str!("../.github/weir-issue-rules.json");

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct IssueField {
    pub id: String,
    pub label: String,
}

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct IssueRules {
    pub version_regex: String,
    pub summary_min_chars: usize,
    pub steps_min_chars: usize,
    pub environment_min_chars: usize,
    pub placeholder_values: Vec<String>,
    pub categories: Vec<String>,
    pub fields: BTreeMap<String, IssueField>,
    pub url_max_length: usize,
}

static RULES: LazyLock<IssueRules> = LazyLock::new(|| {
    serde_json::from_str(RULES_JSON).expect("embedded .github/weir-issue-rules.json is valid")
});
static VERSION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&RULES.version_regex).expect("version_regex in weir-issue-rules.json is valid")
});

pub(crate) fn rules() -> &'static IssueRules {
    &RULES
}

/// Rule 1 + Rule 2 from the product spec: stable builds never render the `!`
/// entry or its setting; dev builds show it by default and may hide it.
pub(crate) fn dev_bug_button_visible(is_dev_build: bool, show_pref: bool) -> bool {
    is_dev_build && show_pref
}

pub(crate) fn field_label(key: &str) -> &str {
    RULES
        .fields
        .get(key)
        .map(|field| field.label.as_str())
        .unwrap_or(key)
}

pub(crate) fn field_id(key: &str) -> &str {
    RULES
        .fields
        .get(key)
        .map(|field| field.id.as_str())
        .unwrap_or(key)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TextKind {
    Summary,
    Steps,
    Environment,
}

impl TextKind {
    fn min_chars(self) -> usize {
        match self {
            Self::Summary => RULES.summary_min_chars,
            Self::Steps => RULES.steps_min_chars,
            Self::Environment => RULES.environment_min_chars,
        }
    }
}

fn normalize_comparable(value: &str) -> String {
    value
        .to_lowercase()
        .chars()
        .filter(|ch| ch.is_alphanumeric())
        .collect()
}

pub(crate) fn is_placeholder(value: &str) -> bool {
    let comparable = normalize_comparable(value);
    if comparable.is_empty() {
        return true;
    }
    let placeholders: Vec<String> = RULES
        .placeholder_values
        .iter()
        .map(|item| normalize_comparable(item))
        .filter(|item| !item.is_empty())
        .collect();
    if placeholders.contains(&comparable) {
        return true;
    }
    if let Some(first) = comparable.chars().next()
        && comparable.chars().all(|ch| ch == first)
    {
        return true;
    }
    if comparable.chars().all(|ch| ch.is_ascii_digit()) {
        return true;
    }
    placeholders.iter().any(|item| {
        item.chars().count() >= 2
            && comparable.chars().count() >= item.chars().count()
            && comparable
                == item
                    .chars()
                    .cycle()
                    .take(comparable.chars().count())
                    .collect::<String>()
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CheckResult {
    pub ok: bool,
    pub message: String,
}

pub(crate) fn check_category(category: Option<&str>) -> CheckResult {
    match category {
        Some(value) if RULES.categories.iter().any(|item| item == value) => CheckResult {
            ok: true,
            message: format!(weir_text!("已选择：{}", "Selected: {}"), value),
        },
        _ => CheckResult {
            ok: false,
            message: weir_text!("请选择一个最接近的分类", "Pick the closest category").to_string(),
        },
    }
}

pub(crate) fn check_text(kind: TextKind, value: &str) -> CheckResult {
    let comparable = normalize_comparable(value);
    let min_chars = kind.min_chars();
    let count = comparable.chars().count();
    if count == 0 {
        return CheckResult {
            ok: false,
            message: match kind {
                TextKind::Summary => format!(
                    weir_text!(
                        "用一两句话说明现象（至少 {} 个字）",
                        "Describe the issue in a sentence or two (at least {} characters)"
                    ),
                    min_chars
                ),
                TextKind::Steps => format!(
                    weir_text!(
                        "按顺序写出点击步骤（至少 {} 个字）",
                        "List the steps in order (at least {} characters)"
                    ),
                    min_chars
                ),
                TextKind::Environment => format!(
                    weir_text!(
                        "环境摘要不能为空（至少 {} 个字）",
                        "Environment summary cannot be empty (at least {} characters)"
                    ),
                    min_chars
                ),
            },
        };
    }
    if count < min_chars {
        return CheckResult {
            ok: false,
            message: format!(
                weir_text!(
                    "再多写一点：至少 {} 个字（当前 {} 个字）",
                    "Add a little more: at least {} characters (currently {})"
                ),
                min_chars, count
            ),
        };
    }
    if is_placeholder(value) {
        return CheckResult {
            ok: false,
            message: weir_text!(
                "请填写真实情况，不要只写“无”“...”等占位内容",
                "Write what actually happened, not placeholder text such as \"none\" or \"...\""
            )
            .to_string(),
        };
    }
    CheckResult {
        ok: true,
        message: match kind {
            TextKind::Summary => {
                weir_text!("已就绪 · 简述清楚", "Ready · clear summary").to_string()
            }
            TextKind::Steps => {
                weir_text!("已就绪 · 步骤可复现", "Ready · reproducible steps").to_string()
            }
            TextKind::Environment => weir_text!("已就绪", "Ready").to_string(),
        },
    }
}

pub(crate) fn canonical_version_matches(version: &str) -> bool {
    VERSION_RE.is_match(version.trim())
}

#[derive(Clone, Debug)]
pub(crate) struct IssueDraft {
    pub version: String,
    pub category: String,
    pub summary: String,
    pub steps: String,
    pub environment: String,
}

impl IssueDraft {
    pub(crate) fn ready(&self) -> bool {
        canonical_version_matches(&self.version)
            && check_category(Some(&self.category)).ok
            && check_text(TextKind::Summary, &self.summary).ok
            && check_text(TextKind::Steps, &self.steps).ok
            && check_text(TextKind::Environment, &self.environment).ok
    }
}

pub(crate) fn encode_query_value(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*byte as char);
            }
            b' ' => out.push_str("%20"),
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

fn clip_chars(value: &str, max_chars: usize) -> String {
    let trimmed = value.trim();
    let count = trimmed.chars().count();
    if count <= max_chars {
        return trimmed.to_string();
    }
    if max_chars == 0 {
        return String::new();
    }
    let mut out: String = trimmed.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn render_prefill_url(
    repo_url: &str,
    version: &str,
    category: &str,
    summary: &str,
    steps: &str,
    environment: &str,
) -> String {
    let title = format!(
        weir_text!("[Bug] {}：{}", "[Bug] {}: {}"),
        category,
        clip_chars(summary, 36)
    );
    let mut parts: Vec<String> = Vec::with_capacity(9);
    parts.push("template=bug_report.yml".to_string());
    parts.push("labels=bug".to_string());
    parts.push(format!("title={}", encode_query_value(&title)));
    parts.push(format!(
        "{}={}",
        field_id("version"),
        encode_query_value(version)
    ));
    parts.push(format!(
        "{}={}",
        field_id("category"),
        encode_query_value(category)
    ));
    parts.push(format!(
        "{}={}",
        field_id("summary"),
        encode_query_value(summary)
    ));
    parts.push(format!(
        "{}={}",
        field_id("steps"),
        encode_query_value(steps)
    ));
    parts.push(format!(
        "{}={}",
        field_id("environment"),
        encode_query_value(environment)
    ));
    format!(
        "{}/issues/new?{}",
        repo_url.trim_end_matches('/'),
        parts.join("&")
    )
}

/// Builds a bounded GitHub Issue Form prefill URL. Never includes logs; long
/// free-text fields are clipped with `…` so the URL stays below
/// `url_max_length` while every required field remains present and valid.
pub(crate) fn build_prefill_url(repo_url: &str, draft: &IssueDraft) -> String {
    let max_len = RULES.url_max_length;
    let min_summary = RULES.summary_min_chars + 1;
    let min_steps = RULES.steps_min_chars + 1;
    let min_env = RULES.environment_min_chars + 1;
    let mut caps = (80usize, 160usize, 160usize);
    loop {
        let summary = clip_chars(&draft.summary, caps.0);
        let steps = clip_chars(&draft.steps, caps.1);
        let environment = clip_chars(&draft.environment, caps.2);
        let url = render_prefill_url(
            repo_url,
            &draft.version,
            &draft.category,
            &summary,
            &steps,
            &environment,
        );
        if url.len() <= max_len {
            return url;
        }
        if caps.2 > min_env {
            caps.2 = caps.2.saturating_sub(12).max(min_env);
        } else if caps.1 > min_steps {
            caps.1 = caps.1.saturating_sub(16).max(min_steps);
        } else if caps.0 > min_summary {
            caps.0 = caps.0.saturating_sub(8).max(min_summary);
        } else {
            return clip_url_fallback(url, max_len);
        }
    }
}

fn clip_url_fallback(mut url: String, max_len: usize) -> String {
    if url.len() <= max_len {
        return url;
    }
    while url.len() > max_len && !url.is_empty() {
        url.pop();
    }
    url
}

pub(crate) fn markdown_template(draft: &IssueDraft) -> String {
    format!(
        "### {}\n{}\n\n### {}\n{}\n\n### {}\n{}\n\n### {}\n{}\n\n### {}\n{}\n",
        field_label("version"),
        draft.version.trim(),
        field_label("category"),
        draft.category.trim(),
        field_label("summary"),
        draft.summary.trim(),
        field_label("steps"),
        draft.steps.trim(),
        field_label("environment"),
        draft.environment.trim(),
    )
}

pub(crate) fn environment_summary(app: &WeirApp, dpi_percent: u32) -> String {
    let kernel = if app.config.core_running && !app.config.core_label.is_empty() {
        format!(
            weir_text!("{} · 运行中", "{} · running"),
            app.config.core_label
        )
    } else if app.supervisor.is_some() {
        weir_text!(
            "后台核心已连接 · 内核未运行",
            "Background core connected · kernel not running"
        )
        .to_string()
    } else {
        weir_text!("后台核心离线", "Background core offline").to_string()
    };
    format!(
        weir_text!(
            "规范版本：{} | 系统：{} / {} · DPI {}% | 内核：{} | 脱敏：已开启（不含节点凭据、密码与用户名）",
            "Version: {} | OS: {} / {} · DPI {}% | Core: {} | Redaction: on (no node credentials, passwords or usernames)"
        ),
        build_info::standard_version_string(),
        build_info::PLATFORM_LABEL,
        std::env::consts::ARCH,
        dpi_percent,
        kernel,
    )
}

fn current_dpi(window: &Window) -> u32 {
    (window.scale_factor() * 100.0).round().max(1.0) as u32
}

fn current_draft(app: &WeirApp, cx: &App, dpi_percent: u32) -> IssueDraft {
    IssueDraft {
        version: build_info::standard_version_string(),
        category: app.feedback_category.clone().unwrap_or_default(),
        summary: app.feedback_summary.read(cx).value().to_string(),
        steps: app.feedback_steps.read(cx).value().to_string(),
        environment: environment_summary(app, dpi_percent),
    }
}

fn small_label(text: &'static str, p: Palette) -> impl IntoElement {
    h_flex()
        .items_center()
        .gap(px(6.))
        .child(div().w(px(14.)).h(px(1.)).bg(p.faint))
        .child(
            div()
                .text_size(px(11.))
                .font_weight(FontWeight::MEDIUM)
                .text_color(p.muted)
                .child(text),
        )
}

fn hint_row(result: &CheckResult, value_empty: bool, p: Palette) -> impl IntoElement {
    let color = if result.ok {
        p.green
    } else if value_empty {
        p.faint
    } else {
        p.amber
    };
    div()
        .w_full()
        .text_size(px(10.5))
        .line_height(px(15.))
        .text_color(color)
        .child(result.message.clone())
}

impl WeirApp {
    pub(crate) fn set_show_dev_bug_button(&mut self, show: bool, cx: &mut Context<Self>) {
        if self.settings.show_dev_bug_button != show {
            self.settings.show_dev_bug_button = show;
            self.persist_prefs();
            tracing::info!(target: "weir::feedback", show, "dev bug button visibility updated");
            cx.notify();
        }
    }

    pub(crate) fn open_feedback_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.feedback_category = None;
        self.feedback_include_diag = true;
        self.feedback_copied = false;
        self.feedback_status = None;
        let summary = self.feedback_summary.clone();
        let steps = self.feedback_steps.clone();
        summary.update(cx, |state, cx| state.set_value("", window, cx));
        steps.update(cx, |state, cx| state.set_value("", window, cx));
        let weak = cx.weak_entity();
        window.open_dialog(cx, move |dialog, window, _| {
            let dialog_w = 532.0_f32.min(window.viewport_size().width.as_f32() - 48.0).max(320.0);
            let weak_dialog = weak.clone();
            dialog
                .close_button(true)
                .w(px(dialog_w))
                .centered()
                .entrance(DialogEntrance::FadeSlide)
                .overlay_closable(true)
                .content(move |content, window, cx| {
                    let Some(entity) = weak_dialog.upgrade() else {
                        return content;
                    };
                    let app = entity.read(cx);
                    let p = palette(app.dark);
                    let dpi = current_dpi(window);
                    let draft = current_draft(app, cx, dpi);
                    let category_check = check_category(app.feedback_category.as_deref());
                    let summary_check = check_text(TextKind::Summary, &draft.summary);
                    let steps_check = check_text(TextKind::Steps, &draft.steps);
                    let ready = draft.ready();
                    let prefill_url = ready.then(|| build_prefill_url(build_info::REPO_URL, &draft));
                    let url_note = prefill_url.as_ref().map(|url| {
                        format!(
                            weir_text!(
                                "预填 URL 校验通过 · {} / {} 字符 · 字段与 Issue Form 一一对应",
                                "Prefill URL valid · {} / {} chars · fields match the issue form one-to-one"
                            ),
                            url.len(),
                            rules().url_max_length
                        )
                    });

                    let mut body = v_flex()
                        .w_full()
                        .items_center()
                        .gap(px(4.))
                        .pb(px(4.))
                        .child(
                            div()
                                .text_size(px(20.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(p.fg)
                                .child(weir_text!("反馈开发版问题", "Report a dev build issue")),
                        )
                        .child(
                            div()
                                .text_size(px(11.5))
                                .text_color(p.muted)
                                .child(weir_text!(
                                    "写两句大白话即可；版本、环境与脱敏状态会自动附上。",
                                    "Just describe it in plain words; version, environment and redaction status are attached automatically."
                                )),
                        )
                        .child(
                            v_flex()
                                .w_full()
                                .gap(px(12.))
                                .pt(px(12.))
                                // Step 1: category chips
                                .child(
                                    v_flex()
                                        .w_full()
                                        .gap(px(6.))
                                        .child(small_label(
                                            weir_text!("步骤 1 · 选分类", "Step 1 · Pick a category"),
                                            p,
                                        ))
                                        .child(
                                            h_flex()
                                                .w_full()
                                                .flex_wrap()
                                                .gap(px(6.))
                                                .children(rules().categories.iter().cloned().enumerate().map(
                                                    |(ix, category)| {
                                                        let selected = app.feedback_category.as_deref()
                                                            == Some(category.as_str());
                                                        let weak_chip = weak_dialog.clone();
                                                        let category_value = category.clone();
                                                        div()
                                                            .id(("feedback-category", ix))
                                                            .role(Role::Button)
                                                            .aria_label(category.clone())
                                                            .cursor_pointer()
                                                            .h(px(28.))
                                                            .px(px(11.))
                                                            .flex()
                                                            .items_center()
                                                            .justify_center()
                                                            .rounded(px(999.))
                                                            .border_1()
                                                            .border_color(if selected { p.fg } else { p.border })
                                                            .bg(if selected { p.fg } else { p.bg })
                                                            .text_color(if selected { p.bg } else { p.fg })
                                                            .text_size(px(11.5))
                                                            .font_weight(if selected {
                                                                FontWeight::MEDIUM
                                                            } else {
                                                                FontWeight::NORMAL
                                                            })
                                                            .hover(move |style| {
                                                                if selected {
                                                                    style
                                                                } else {
                                                                    style.bg(p.hover)
                                                                }
                                                            })
                                                            .on_click(move |_, _window, cx| {
                                                                let _ = weak_chip.update(cx, |app, cx| {
                                                                    app.feedback_category = Some(category_value.clone());
                                                                    app.feedback_copied = false;
                                                                    app.feedback_status = None;
                                                                    cx.notify();
                                                                });
                                                            })
                                                            .child(category.clone())
                                                    },
                                                )),
                                        )
                                        .child(hint_row(&category_check, app.feedback_category.is_none(), p)),
                                )
                                // Step 2: two plain-language inputs
                                .child(
                                    v_flex()
                                        .w_full()
                                        .gap(px(5.))
                                        .child(small_label(
                                            weir_text!("步骤 2 · 写两句", "Step 2 · Describe"),
                                            p,
                                        ))
                                        .child(
                                            div()
                                                .text_size(px(11.5))
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(p.fg)
                                                .child(weir_text!(
                                                    "遇到了什么问题（简述）",
                                                    "What went wrong (brief)"
                                                )),
                                        )
                                        .child(
                                            Input::new(&app.feedback_summary)
                                                .w_full()
                                                .h(px(36.))
                                                .aria_label(weir_text!(
                                                    "遇到了什么问题（简述）",
                                                    "What went wrong (brief)"
                                                )),
                                        )
                                        .child(hint_row(&summary_check, draft.summary.trim().is_empty(), p))
                                        .child(
                                            div()
                                                .pt(px(2.))
                                                .text_size(px(11.5))
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(p.fg)
                                                .child(weir_text!(
                                                    "你是怎么操作触发的（复现步骤）",
                                                    "What you did (steps to reproduce)"
                                                )),
                                        )
                                        .child(
                                            Input::new(&app.feedback_steps)
                                                .w_full()
                                                .h(px(36.))
                                                .aria_label(weir_text!(
                                                    "你是怎么操作触发的（复现步骤）",
                                                    "What you did (steps to reproduce)"
                                                )),
                                        )
                                        .child(hint_row(&steps_check, draft.steps.trim().is_empty(), p)),
                                )
                                // Step 3: auto environment summary
                                .child(
                                    v_flex()
                                        .w_full()
                                        .gap(px(6.))
                                        .child(small_label(
                                            weir_text!(
                                                "步骤 3 · 自动附上环境（只读）",
                                                "Step 3 · Environment (read-only)"
                                            ),
                                            p,
                                        ))
                                        .child(
                                            div()
                                                .w_full()
                                                .rounded(px(8.))
                                                .border_1()
                                                .border_color(p.border)
                                                .bg(p.surface)
                                                .px(px(10.))
                                                .py(px(8.))
                                                .font_family(MONO_FAMILY)
                                                .text_size(px(10.))
                                                .line_height(px(15.))
                                                .text_color(p.muted)
                                                .child(draft.environment.clone()),
                                        )
                                        .child({
                                            let weak_diag = weak_dialog.clone();
                                            let checked = app.feedback_include_diag;
                                            h_flex()
                                                .id("feedback-include-diag")
                                                .role(Role::Button)
                                                .aria_label(weir_text!(
                                                    "同时生成脱敏诊断文件并打开目录",
                                                    "Also export a redacted diagnostics file and open its folder"
                                                ))
                                                .cursor_pointer()
                                                .items_center()
                                                .gap(px(8.))
                                                .pt(px(2.))
                                                .on_click(move |_, _window, cx| {
                                                    let _ = weak_diag.update(cx, |app, cx| {
                                                        app.feedback_include_diag =
                                                            !app.feedback_include_diag;
                                                        cx.notify();
                                                    });
                                                })
                                                .child(
                                                    div()
                                                        .flex_shrink_0()
                                                        .size(px(15.))
                                                        .rounded(px(4.))
                                                        .border_1()
                                                        .border_color(if checked { p.fg } else { p.border })
                                                        .bg(if checked { p.fg } else { p.bg })
                                                        .flex()
                                                        .items_center()
                                                        .justify_center()
                                                        .when(checked, |this| {
                                                            this.child(
                                                                div()
                                                                    .text_size(px(10.))
                                                                    .text_color(p.bg)
                                                                    .child("✓"),
                                                            )
                                                        }),
                                                )
                                                .child(
                                                    div()
                                                        .text_size(px(11.5))
                                                        .text_color(p.fg)
                                                        .child(weir_text!(
                                                            "同时生成脱敏诊断文件并打开目录（提交时拖进网页即可）",
                                                            "Also export a redacted diagnostics file and open its folder (drag it into the issue when submitting)"
                                                        )),
                                                )
                                        }),
                                )
                                .child(
                                    div()
                                        .w_full()
                                        .text_size(px(10.5))
                                        .line_height(px(15.))
                                        .text_color(if ready { p.green } else { p.faint })
                                        .child(url_note.unwrap_or_else(|| {
                                            format!(
                                                weir_text!(
                                                    "填好分类与描述后自动校验预填 URL（上限 {} 字符，不含全量日志）。",
                                                    "Once the category and description are filled in, the prefill URL is validated (max {} characters, never includes full logs)."
                                                ),
                                                rules().url_max_length
                                            )
                                        })),
                                ),
                        );

                    if let Some(status) = app.feedback_status.as_ref() {
                        body = body.child(
                            div()
                                .w_full()
                                .pt(px(2.))
                                .text_size(px(10.5))
                                .line_height(px(15.))
                                .text_color(p.muted)
                                .child(status.clone()),
                        );
                    }

                    let weak_submit = weak_dialog.clone();
                    let weak_copy = weak_dialog.clone();
                    let weak_hide = weak_dialog.clone();
                    let submit_button = Button::new("feedback-submit-github")
                        .primary()
                        .h(px(36.))
                        .px(px(16.))
                        .rounded(px(999.))
                        .label(weir_text!(
                            "一键前往 GitHub 提交",
                            "Open GitHub to submit"
                        ))
                        .disabled(!ready)
                        .on_click(move |_, window, cx| {
                            let _ = weak_submit.update(cx, |app, cx| {
                                app.submit_feedback_from_dialog(window, cx);
                            });
                        });
                    let copy_button = Button::new("feedback-copy-markdown")
                        .outline()
                        .h(px(36.))
                        .px(px(14.))
                        .rounded(px(999.))
                        .label(if app.feedback_copied {
                            weir_text!("已复制规范反馈内容 ✓", "Feedback copied ✓")
                        } else {
                            weir_text!("复制规范反馈内容", "Copy feedback")
                        })
                        .on_click(move |_, window, cx| {
                            let _ = weak_copy.update(cx, |app, cx| {
                                app.copy_feedback_markdown(window, cx);
                            });
                        });

                    let mut footer = v_flex()
                        .w_full()
                        .gap(px(8.))
                        .pt(px(12.))
                        .child(
                            h_flex()
                                .w_full()
                                .items_center()
                                .gap(px(8.))
                                .child(submit_button)
                                .child(copy_button),
                        );
                    if build_info::IS_DEV_BUILD {
                        footer = footer.child(
                            h_flex()
                                .w_full()
                                .items_center()
                                .justify_between()
                                .child(
                                    div()
                                        .text_size(px(10.))
                                        .text_color(p.faint)
                                        .child(weir_text!(
                                            "开发版专属入口；稳定版不会显示右下角「!」。",
                                            "Dev-build only; stable builds hide the bottom-right \"!\"."
                                        )),
                                )
                                .child(
                                    div()
                                        .id("feedback-hide-button")
                                        .role(Role::Button)
                                        .aria_label(weir_text!("隐藏此按钮", "Hide this button"))
                                        .cursor_pointer()
                                        .text_size(px(10.5))
                                        .text_color(p.muted)
                                        .hover(move |style| style.text_color(p.fg))
                                        .on_click(move |_, window, cx| {
                                            let _ = weak_hide.update(cx, |app, cx| {
                                                app.set_show_dev_bug_button(false, cx);
                                            });
                                            window.close_dialog(cx);
                                        })
                                        .child(weir_text!("隐藏此按钮", "Hide this button")),
                                ),
                        );
                    }
                    body = body.child(footer);
                    content.child(body)
                })
        });
        cx.notify();
    }

    fn submit_feedback_from_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let dpi = current_dpi(window);
        let draft = current_draft(self, cx, dpi);
        if !draft.ready() {
            self.feedback_status = Some(
                weir_text!(
                    "请先补全分类、问题简述与复现步骤。",
                    "Complete the category, summary and steps first."
                )
                .to_string(),
            );
            cx.notify();
            return;
        }
        let mut diag_note = String::new();
        if self.feedback_include_diag {
            match self.export_diagnostics_now(window) {
                Ok(path) => {
                    let name = path
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| "weir-diagnostics.json".to_string());
                    crate::runtime::reveal_in_folder(&path);
                    diag_note = format!(
                        weir_text!(
                            " · 已导出并打开诊断目录：{}",
                            " · diagnostics exported and folder opened: {}"
                        ),
                        name
                    );
                }
                Err(err) => {
                    self.feedback_status = Some(format!(
                        weir_text!("诊断包导出失败：{}", "Diagnostics export failed: {}"),
                        err
                    ));
                    cx.notify();
                    return;
                }
            }
        }
        let url = build_prefill_url(build_info::REPO_URL, &draft);
        crate::runtime::open_url(&url);
        self.feedback_status = Some(format!(
            weir_text!(
                "已打开预填的 GitHub 表单（URL {} / {} 字符）{}",
                "Opened the prefilled GitHub form in your browser (URL {} / {} chars){}"
            ),
            url.len(),
            rules().url_max_length,
            diag_note
        ));
        tracing::info!(
            target: "weir::feedback",
            url_len = url.len(),
            "GitHub issue form prefill opened"
        );
        cx.notify();
    }

    fn copy_feedback_markdown(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let dpi = current_dpi(window);
        let draft = current_draft(self, cx, dpi);
        let markdown = markdown_template(&draft);
        cx.write_to_clipboard(ClipboardItem::new_string(markdown));
        self.feedback_copied = true;
        self.feedback_status = Some(
            weir_text!(
                "已复制 Markdown 模板，可粘贴到 Issue 或讨论区。",
                "Full Markdown template copied; paste it into the issue or discussion."
            )
            .to_string(),
        );
        cx.notify();
    }
}

#[cfg(test)]
mod tests {
    use super::{
        IssueDraft, TextKind, build_prefill_url, canonical_version_matches, check_category,
        check_text, dev_bug_button_visible, encode_query_value, field_label, is_placeholder,
        markdown_template, rules,
    };
    use weir_contract::{build_info, weir_text};

    #[test]
    fn dev_bug_button_visibility_matrix() {
        // 3 product combinations: dev/show, dev/hidden, stable/anything.
        assert!(dev_bug_button_visible(true, true));
        assert!(!dev_bug_button_visible(true, false));
        assert!(!dev_bug_button_visible(false, true));
        assert!(!dev_bug_button_visible(false, false));
    }

    #[test]
    fn canonical_version_token_matches_shared_rules_regex() {
        let standard = build_info::standard_version_string();
        assert!(
            canonical_version_matches(&standard),
            "standard version did not match shared rules regex: {standard}"
        );
        assert!(canonical_version_matches(
            "Weir 0.2.0 (394092fc45-dirty, 2026-12-18) · mihomo Meta v1.19.35 · Windows"
        ));
        assert!(!canonical_version_matches("Weir 0.2.0"));
        assert!(!canonical_version_matches("v0.2.0"));
    }

    #[test]
    fn validation_rejects_empty_short_and_placeholder_text() {
        assert!(!check_category(None).ok);
        assert!(check_category(Some(rules().categories[0].as_str())).ok);
        assert!(!check_text(TextKind::Summary, "").ok);
        assert!(!check_text(TextKind::Summary, "断流").ok);
        assert!(!check_text(TextKind::Steps, "1234567890123").ok);
        assert!(check_text(TextKind::Summary, "开启虚拟网卡后概览卡片消失").ok);
        assert!(check_text(TextKind::Steps, "打开 Weir 点击开关等待三秒后卡片消失").ok);
        assert!(is_placeholder(weir_text!("无", "none")));
        assert!(is_placeholder("..."));
        assert!(is_placeholder("test test"));
        assert!(!is_placeholder(weir_text!(
            "开启虚拟网卡后断流",
            "Traffic stalled after enabling TUN"
        )));
    }

    fn sample_draft() -> IssueDraft {
        IssueDraft {
            version: build_info::standard_version_string(),
            category: rules().categories[0].clone(),
            summary: "开启虚拟网卡后，概览页右侧的流量接管卡片变成了空白。".to_string(),
            steps: "1. 打开 Weir 并确认双卡正常 2. 点击虚拟网卡开关 3. 等待三秒后右侧卡片消失"
                .to_string(),
            environment:
                "规范版本：Weir 0.2.0-dev-0 | 系统：Windows / x86_64 · DPI 150% | 脱敏：已开启"
                    .to_string(),
        }
    }

    #[test]
    fn prefill_url_is_bounded_and_encodes_every_field_id() {
        let draft = sample_draft();
        assert!(draft.ready());
        let url = build_prefill_url("https://example.invalid/weir", &draft);
        assert!(url.starts_with("https://example.invalid/weir/issues/new?"));
        assert!(
            url.len() <= rules().url_max_length,
            "url too long: {}",
            url.len()
        );
        assert!(url.contains("template=bug_report.yml"));
        for key in ["version", "category", "summary", "steps", "environment"] {
            let id = super::field_id(key);
            assert!(url.contains(&format!("{id}=")), "missing {id}: {url}");
        }
        let encoded_category = encode_query_value(&draft.category);
        assert!(url.contains(&format!("category={encoded_category}")));
        assert!(url.contains("weir_version=Weir%200.2.0"));
        assert!(!url.contains(' '));
        assert!(!url.contains('\n'));
        assert_eq!(
            encode_query_value("a b&c=中文"),
            "a%20b%26c%3D%E4%B8%AD%E6%96%87"
        );
    }

    #[test]
    fn prefill_url_clips_extreme_inputs_under_limit() {
        let mut draft = sample_draft();
        draft.summary = "界面".repeat(500);
        draft.steps = "步骤".repeat(900);
        draft.environment = "环境".repeat(500);
        let url = build_prefill_url("https://example.invalid/weir", &draft);
        assert!(url.len() <= rules().url_max_length, "len={}", url.len());
        assert!(url.contains("summary="));
        assert!(url.contains("steps="));
        assert!(url.contains("environment="));
    }

    #[test]
    fn markdown_template_contains_gatekeeper_sections() {
        let markdown = markdown_template(&sample_draft());
        for key in ["version", "category", "summary", "steps", "environment"] {
            let label = field_label(key);
            assert!(
                markdown.contains(&format!("### {label}")),
                "missing {label}"
            );
        }
    }
}
