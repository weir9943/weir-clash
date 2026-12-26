//! On-demand theme-native CLI console (state + subprocess orchestration).
//! Every action spawns the real `weir.exe` binary and streams its stdout /
//! stderr; the UI never duplicates audit/ai business logic.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use gpui_kit::*;
use serde_json::Value;
use weir_contract::weir_text;

use crate::app::WeirApp;

/// Bounded stdout/stderr queue. Blocking readers apply natural OS pipe
/// backpressure while the window is hidden instead of growing memory.
const CONSOLE_OUTPUT_QUEUE: usize = 512;

pub const AUDIT_CHECK_DEFS: [(&str, &str, &str); 4] = [
    (
        "connectivity",
        weir_text!("连通性与分流", "Connectivity & routing"),
        weir_text!(
            "国内直连 / 海外常规 / AI 端点 · 直连与代理出口 IP 对比",
            "Domestic / overseas / AI endpoints · direct vs proxy egress IP"
        ),
    ),
    (
        "dns",
        weir_text!("DNS 泄露", "DNS leak"),
        weir_text!(
            "DNS 出口回显 + 随机域名 UDP 探测 · 本地运营商识别",
            "DNS egress echo + random-domain UDP probes · ISP resolver detection"
        ),
    ),
    (
        "stun",
        "UDP / STUN",
        weir_text!(
            "系统级 UDP STUN Binding Request（非浏览器 WebRTC）",
            "System-level UDP STUN Binding Request (not browser WebRTC)"
        ),
    ),
    (
        "ip",
        weir_text!("出口纯净度", "Egress IP quality"),
        weir_text!(
            "国家 / ASN / 组织 / 风控提示 · 本地短时缓存",
            "Country / ASN / org / risk hints · short-lived local cache"
        ),
    ),
];

pub const AI_TARGET_DEFS: [(&str, &str, &str); 5] = [
    (
        "codex",
        "Codex",
        ".codex/config.toml · .codex/weir-proxy.env",
    ),
    (
        "claude",
        "Claude Code",
        ".claude/settings.json · .claude.json (MCP)",
    ),
    (
        "cursor",
        "Cursor",
        ".cursor/mcp.json · .cursor/weir-proxy.env",
    ),
    ("gemini", "Gemini", ".gemini/settings.json"),
    (
        "terminal",
        weir_text!("终端代理", "Terminal proxy"),
        ".weir/proxy.env · .weir/proxy-env.ps1",
    ),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConsoleModule {
    Audit,
    Ai,
    Shortcuts,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LineKind {
    Command,
    Info,
    Pass,
    Warn,
    Leak,
    Fail,
    Dim,
    Output,
    Summary,
}

#[derive(Clone)]
pub(crate) struct ConsoleLine {
    pub kind: LineKind,
    pub text: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum ConsoleFilter {
    #[default]
    All,
    Issues,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ConsoleStats {
    pub pass: usize,
    pub warn: usize,
    pub fail: usize,
}

pub(crate) fn console_line_is_issue(kind: LineKind) -> bool {
    matches!(
        kind,
        LineKind::Warn | LineKind::Leak | LineKind::Fail | LineKind::Summary
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConsoleCopyTarget {
    All,
    Issues,
    Current,
}

pub(crate) fn filtered_console_lines(
    lines: &[ConsoleLine],
    filter: ConsoleFilter,
) -> Vec<&ConsoleLine> {
    lines
        .iter()
        .filter(|line| match filter {
            ConsoleFilter::All => true,
            ConsoleFilter::Issues => console_line_is_issue(line.kind),
        })
        .collect()
}

pub(crate) fn console_export_text(lines: &[ConsoleLine], filter: ConsoleFilter) -> String {
    filtered_console_lines(lines, filter)
        .into_iter()
        .map(console_single_line_text)
        .collect::<Vec<_>>()
        .join("\n")
}

pub(crate) fn console_single_line_text(line: &ConsoleLine) -> String {
    line.text.clone()
}

pub(crate) fn console_stats(lines: &[ConsoleLine]) -> ConsoleStats {
    let mut stats = ConsoleStats::default();
    for line in lines {
        match line.kind {
            LineKind::Pass => stats.pass += 1,
            LineKind::Warn | LineKind::Leak => stats.warn += 1,
            LineKind::Fail => stats.fail += 1,
            _ => {}
        }
    }
    stats
}

#[derive(Clone, Debug, Default)]
pub(crate) struct ConsoleHistory {
    entries: Vec<String>,
    cursor: Option<usize>,
    stash: Option<String>,
}

impl ConsoleHistory {
    pub(crate) const MAX_ENTRIES: usize = 64;

    #[cfg(test)]
    pub(crate) fn entries(&self) -> &[String] {
        &self.entries
    }

    pub(crate) fn record(&mut self, command: &str) -> bool {
        let trimmed = command.trim();
        if trimmed.is_empty() {
            return false;
        }
        if let Some(position) = self.entries.iter().position(|item| item == trimmed) {
            self.entries.remove(position);
        }
        self.entries.push(trimmed.to_string());
        if self.entries.len() > Self::MAX_ENTRIES {
            let overflow = self.entries.len() - Self::MAX_ENTRIES;
            self.entries.drain(0..overflow);
        }
        self.reset_navigation();
        true
    }

    pub(crate) fn navigate(&mut self, key: &str, draft: &mut String) -> bool {
        match key {
            "up" => {
                if self.entries.is_empty() {
                    return false;
                }
                let current = draft.clone();
                let next = match self.cursor {
                    Some(0) => 0,
                    Some(index) => index - 1,
                    None => {
                        self.stash = Some(current);
                        self.entries.len() - 1
                    }
                };
                self.cursor = Some(next);
                *draft = self.entries[next].clone();
                true
            }
            "down" => {
                let Some(index) = self.cursor else {
                    return false;
                };
                if index + 1 < self.entries.len() {
                    self.cursor = Some(index + 1);
                    *draft = self.entries[index + 1].clone();
                } else {
                    self.cursor = None;
                    *draft = self.stash.take().unwrap_or_default();
                }
                true
            }
            _ => false,
        }
    }

    pub(crate) fn reset_navigation(&mut self) {
        self.cursor = None;
        self.stash = None;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConsoleStream {
    Stdout,
    Stderr,
}

pub(crate) enum ConsoleMsg {
    Line(ConsoleStream, String),
    ReaderDone,
    Exit(Option<i32>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ShortcutRun {
    Direct,
    Template,
}

pub(crate) struct ConsoleShortcut {
    pub category: &'static str,
    pub command: &'static str,
    pub run: ShortcutRun,
}

pub(crate) const CONSOLE_SHORTCUTS: &[ConsoleShortcut] = &[
    ConsoleShortcut {
        category: weir_text!("体检", "Audit"),
        command: "weir audit",
        run: ShortcutRun::Direct,
    },
    ConsoleShortcut {
        category: weir_text!("设置", "Settings"),
        command: "weir settings list",
        run: ShortcutRun::Direct,
    },
    ConsoleShortcut {
        category: weir_text!("设置", "Settings"),
        command: "weir settings set log_level info",
        run: ShortcutRun::Template,
    },
    ConsoleShortcut {
        category: weir_text!("设置", "Settings"),
        command: "weir settings set speed_test_concurrency 16",
        run: ShortcutRun::Template,
    },
    ConsoleShortcut {
        category: weir_text!("规则与覆写", "Rules & override"),
        command: "weir rule list --effective",
        run: ShortcutRun::Direct,
    },
    ConsoleShortcut {
        category: weir_text!("规则与覆写", "Rules & override"),
        command: "weir override diff",
        run: ShortcutRun::Direct,
    },
    ConsoleShortcut {
        category: weir_text!("规则与覆写", "Rules & override"),
        command: "weir override validate",
        run: ShortcutRun::Direct,
    },
    ConsoleShortcut {
        category: weir_text!("规则与覆写", "Rules & override"),
        command: "weir override rollback",
        run: ShortcutRun::Template,
    },
    ConsoleShortcut {
        category: weir_text!("UWP 回环", "UWP loopback"),
        command: "weir uwp list",
        run: ShortcutRun::Direct,
    },
    ConsoleShortcut {
        category: "Schema",
        command: "weir schema",
        run: ShortcutRun::Direct,
    },
];

pub(crate) fn shortcut_args(command: &str) -> Option<Vec<String>> {
    let args: Vec<&str> = match command {
        "weir audit" => vec![
            "audit",
            "run",
            "--checks",
            "connectivity,dns,stun,ip",
            "--json",
            "--progress",
        ],
        "weir settings list" => vec!["settings", "list", "--json"],
        "weir rule list --effective" => vec!["rule", "list", "--effective", "--json"],
        "weir override diff" => vec!["override", "diff", "--json"],
        "weir override validate" => vec!["override", "validate", "--json"],
        "weir uwp list" => vec!["uwp", "list", "--json"],
        "weir schema" => vec!["schema"],
        _ => return None,
    };
    Some(args.into_iter().map(str::to_string).collect())
}

/// Parses a command template typed or filled by a shortcut chip. Arguments are
/// passed to `weir.exe` as separate argv entries; shell metacharacters are never
/// evaluated. Structured read/write commands get `--json` appended when absent.
pub(crate) fn parse_console_command(input: &str) -> Result<Vec<String>, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(weir_text!("命令为空", "Command is empty").to_string());
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_control() || matches!(ch, '`' | ';' | '|' | '&' | '>' | '<'))
    {
        return Err(weir_text!(
            "命令包含不支持的Shell元字符",
            "Command contains unsupported shell metacharacters"
        )
        .to_string());
    }
    let mut tokens: Vec<String> = trimmed.split_whitespace().map(str::to_string).collect();
    if tokens.len() > 32 || tokens.iter().any(|token| token.chars().count() > 240) {
        return Err(weir_text!("命令过长", "Command is too long").to_string());
    }
    let first = tokens.first().map(String::as_str).unwrap_or("");
    if matches!(first, "weir" | "weir.exe" | "WEIR" | "WEIR.EXE") {
        tokens.remove(0);
    } else if first == "audit" {
        tokens.insert(0, "weir".to_string());
        tokens.remove(0);
    } else {
        return Err(weir_text!("命令需以 weir 开头", "Command must start with `weir`").to_string());
    }
    if tokens.is_empty() {
        return Err(weir_text!("缺少子命令", "Missing subcommand").to_string());
    }
    let needs_json = matches!(tokens[0].as_str(), "settings" | "rule" | "override" | "uwp");
    if needs_json && !tokens.iter().any(|token| token == "--json") {
        tokens.push("--json".to_string());
    }
    if tokens[0] == "audit" && tokens.len() == 1 {
        tokens = shortcut_args("weir audit").unwrap_or(tokens);
    }
    Ok(tokens)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConsoleKeyAction {
    Ignored,
    Consumed,
    Execute,
    Close,
}

/// Applies one console prompt keystroke to the draft without spawning anything.
pub(crate) fn apply_console_key(
    draft: &mut String,
    running: bool,
    key: &str,
    key_char: Option<&str>,
    has_shortcut_modifier: bool,
) -> ConsoleKeyAction {
    if running || has_shortcut_modifier {
        return ConsoleKeyAction::Ignored;
    }
    match key {
        "backspace" => {
            draft.pop();
            ConsoleKeyAction::Consumed
        }
        "enter" => ConsoleKeyAction::Execute,
        "escape" => {
            if draft.is_empty() {
                ConsoleKeyAction::Close
            } else {
                draft.clear();
                ConsoleKeyAction::Consumed
            }
        }
        _ => {
            let Some(ch) = key_char else {
                return ConsoleKeyAction::Ignored;
            };
            if ch.chars().any(|c| c.is_control()) || draft.chars().count() >= 240 {
                return ConsoleKeyAction::Ignored;
            }
            draft.push_str(ch);
            ConsoleKeyAction::Consumed
        }
    }
}

pub struct ConsoleState {
    pub(crate) module: ConsoleModule,
    pub(crate) filter: ConsoleFilter,
    pub(crate) audit_checks: [bool; 4],
    pub(crate) ai_targets: [bool; 5],
    pub(crate) with_mcp: bool,
    pub(crate) dry_run: bool,
    pub(crate) sandbox: Option<String>,
    pub(crate) command_draft: String,
    pub(crate) history: ConsoleHistory,
    pub(crate) running: bool,
    pub(crate) lines: Vec<ConsoleLine>,
    pub(crate) scroll: ScrollHandle,
    pub(crate) stage_status: BTreeMap<String, String>,
    pub(crate) mini_log: Vec<String>,
    pub(crate) last_result: Option<Value>,
    pub(crate) last_error: Option<String>,
    pub(crate) last_exit: Option<i32>,
    pub(crate) last_elapsed_ms: Option<u64>,
    pub(crate) report_path: Option<String>,
    pub(crate) copy_feedback: Option<(String, Instant)>,
    pub(crate) started_at: Option<Instant>,
    exit_code: Option<Option<i32>>,
    readers_pending: usize,
    rx: Option<Receiver<ConsoleMsg>>,
    child: Option<Arc<Mutex<Child>>>,
}

impl ConsoleState {
    pub(crate) fn new(sandbox: Option<String>) -> Self {
        Self {
            module: ConsoleModule::Audit,
            filter: ConsoleFilter::All,
            audit_checks: [true; 4],
            ai_targets: [true; 5],
            with_mcp: true,
            dry_run: true,
            sandbox,
            command_draft: String::new(),
            history: ConsoleHistory::default(),
            running: false,
            lines: Vec::new(),
            scroll: ScrollHandle::new(),
            stage_status: BTreeMap::new(),
            mini_log: vec![
                weir_text!(
                    "READY · 选择参数后执行（weir.exe 子进程）",
                    "READY · pick options and run via the weir.exe CLI"
                )
                .to_string(),
            ],
            last_result: None,
            last_error: None,
            last_exit: None,
            last_elapsed_ms: None,
            report_path: None,
            copy_feedback: None,
            started_at: None,
            exit_code: None,
            readers_pending: 0,
            rx: None,
            child: None,
        }
    }

    pub(crate) fn clear_output(&mut self) {
        self.lines.clear();
        self.stage_status.clear();
        self.last_result = None;
        self.last_error = None;
        self.last_exit = None;
        self.last_elapsed_ms = None;
        self.report_path = None;
        self.filter = ConsoleFilter::All;
        self.copy_feedback = None;
    }

    pub(crate) fn set_copy_feedback(&mut self, key: impl Into<String>) {
        self.copy_feedback = Some((key.into(), Instant::now()));
    }

    pub(crate) fn copy_feedback_matches(&self, key: &str) -> bool {
        self.copy_feedback.as_ref().is_some_and(|(current, at)| {
            current == key && at.elapsed() < Duration::from_millis(1400)
        })
    }

    pub(crate) fn shutdown(&mut self) {
        if let Some(shared) = self.child.take()
            && let Ok(mut child) = shared.lock()
        {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.rx = None;
        self.running = false;
        self.started_at = None;
    }

    pub(crate) fn push_line(&mut self, kind: LineKind, text: impl Into<String>) {
        let mut line: String = text.into().chars().take(1200).collect();
        line = line.replace(['\r', '\n'], " ");
        line = sanitize_console_text(&line);
        if let Some(rest) = line.strip_prefix("■ ") {
            line = rest.to_string();
        }
        self.lines.push(ConsoleLine { kind, text: line });
        if self.lines.len() > 400 {
            let overflow = self.lines.len() - 400;
            self.lines.drain(0..overflow);
        }
        self.scroll.scroll_to_bottom();
    }

    pub(crate) fn push_mini(&mut self, text: impl Into<String>) {
        let raw: String = text.into().replace(['\r', '\n'], " ");
        let clean = sanitize_console_text(&raw);
        let line = compact_mini(&clean, 72, 24, 40);
        self.mini_log.push(line);
        if self.mini_log.len() > 4 {
            let overflow = self.mini_log.len() - 4;
            self.mini_log.drain(0..overflow);
        }
    }

    fn ingest_line(&mut self, stream: ConsoleStream, line: &str) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return;
        }
        match stream {
            ConsoleStream::Stdout => {
                if trimmed.starts_with('{')
                    && let Ok(value) = serde_json::from_str::<Value>(trimmed)
                {
                    self.last_result = Some(value.clone());
                    if let Some(saved) = value
                        .pointer("/data/saved_report")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|path| !path.is_empty())
                    {
                        self.report_path = Some(saved.to_string());
                    }
                    let lines = summarize_result(&value);
                    if value.get("ok").and_then(Value::as_bool) != Some(true) {
                        self.last_error = value
                            .pointer("/error/message")
                            .and_then(Value::as_str)
                            .map(str::to_string);
                    }
                    for (kind, text) in lines {
                        self.push_line(kind, text);
                    }
                    return;
                }
                if trimmed.len() > 1 {
                    self.push_line(LineKind::Output, line);
                }
            }
            ConsoleStream::Stderr => {
                if let Ok(value) = serde_json::from_str::<Value>(trimmed)
                    && value.get("event").and_then(Value::as_str) == Some("progress")
                {
                    let stage = value["stage"].as_str().unwrap_or("").to_string();
                    let status = value["status"].as_str().unwrap_or("").to_string();
                    let message = value["message"].as_str().unwrap_or("").to_string();
                    if AUDIT_CHECK_DEFS.iter().any(|(id, _, _)| *id == stage) {
                        self.stage_status.insert(stage, status.clone());
                    }
                    let kind = status_kind(&status);
                    self.push_line(kind, format!("[{status}] {message}"));
                    return;
                }
                self.push_line(LineKind::Dim, line);
            }
        }
    }

    fn maybe_finish(&mut self) {
        if !self.running || self.exit_code.is_none() || self.readers_pending > 0 {
            return;
        }
        self.running = false;
        let code = self.exit_code.take().unwrap_or(None);
        self.last_exit = code;
        let elapsed = self
            .started_at
            .take()
            .map(|started| started.elapsed().as_millis() as u64)
            .unwrap_or(0);
        self.last_elapsed_ms = Some(elapsed);
        let code_text = code
            .map(|c| c.to_string())
            .unwrap_or_else(|| "?".to_string());
        let kind = if code == Some(0) {
            LineKind::Summary
        } else {
            LineKind::Fail
        };
        self.push_line(
            kind,
            format!(
                weir_text!(
                    "■ 进程结束 exit={} · {} ms",
                    "■ Process exited exit={} · {} ms"
                ),
                code_text, elapsed
            ),
        );
        self.push_mini(format!("DONE · exit={code_text} · {elapsed} ms"));
        self.rx = None;
        self.child = None;
    }
}

impl Drop for ConsoleState {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn status_kind(status: &str) -> LineKind {
    match status {
        "PASS" | "REACHABLE" | "DONE" => LineKind::Pass,
        "WARN" | "RISK" | "DEGRADED" | "SKIP" | "RUNNING" => LineKind::Warn,
        "LEAK" => LineKind::Leak,
        "FAIL" | "TIMEOUT" | "BLOCKED" | "HTTP_ERROR" => LineKind::Fail,
        "INFO" => LineKind::Dim,
        _ => LineKind::Output,
    }
}

fn compact(value: &Value, max: usize) -> String {
    let text = serde_json::to_string(value).unwrap_or_default();
    if text.chars().count() > max {
        let mut cut: String = text.chars().take(max).collect();
        cut.push('…');
        cut
    } else {
        text
    }
}

/// Presentation-only summary of the CLI's structured JSON result. All business
/// decisions and redaction already happened inside `weir.exe`.
pub(crate) fn summarize_result(value: &Value) -> Vec<(LineKind, String)> {
    let mut out: Vec<(LineKind, String)> = Vec::new();
    if value.get("ok").and_then(Value::as_bool) != Some(true) {
        let err = &value["error"];
        let code = err["code"].as_str().unwrap_or("ERROR");
        let message = err["message"].as_str().unwrap_or("request failed");
        out.push((
            LineKind::Fail,
            format!(
                weir_text!("■ 失败 [{}] {}", "■ Failed [{}] {}"),
                code, message
            ),
        ));
        if let Some(details) = err.get("details")
            && !details.is_null()
        {
            out.push((
                LineKind::Dim,
                format!("  details: {}", compact(details, 360)),
            ));
        }
        return out;
    }
    let data = &value["data"];
    match data["kind"].as_str().unwrap_or("") {
        "audit" => {
            let status = data["summary"]["status"].as_str().unwrap_or("?");
            let headline = data["summary"]["headline"].as_str().unwrap_or("");
            out.push((
                status_kind(status),
                format!(
                    weir_text!("■ 体检结论：{} · {}", "■ Audit result: {} · {}"),
                    status, headline
                ),
            ));
            if let Some(checks) = data["checks"].as_array() {
                for check in checks {
                    let s = check["status"].as_str().unwrap_or("?");
                    out.push((
                        status_kind(s),
                        format!(
                            "  {s:<4} {} — {}",
                            check["title"].as_str().unwrap_or(""),
                            check["summary"].as_str().unwrap_or("")
                        ),
                    ));
                }
            }
            if let Some(counts) = data["summary"]["counts"].as_object() {
                out.push((
                    LineKind::Info,
                    format!(
                        weir_text!(
                            "  统计：通过 {} · 关注 {} · 泄露 {} · 失败 {}",
                            "  Summary: pass {} · warn {} · leak {} · fail {}"
                        ),
                        counts.get("pass").and_then(Value::as_u64).unwrap_or(0),
                        counts.get("warn").and_then(Value::as_u64).unwrap_or(0),
                        counts.get("leak").and_then(Value::as_u64).unwrap_or(0),
                        counts.get("fail").and_then(Value::as_u64).unwrap_or(0),
                    ),
                ));
            }
            if let Some(advice) = data["summary"]["advice"].as_array() {
                for line in advice.iter().filter_map(Value::as_str) {
                    out.push((LineKind::Info, format!("  → {line}")));
                }
            }
            if let Some(saved) = data["saved_report"].as_str() {
                out.push((
                    LineKind::Dim,
                    format!(weir_text!("  脱敏报告：{}", "  Redacted report: {}"), saved),
                ));
            }
        }
        "ai.doctor" => {
            let status = data["summary"]["status"].as_str().unwrap_or("?");
            let headline = data["summary"]["headline"].as_str().unwrap_or("");
            out.push((
                status_kind(status),
                format!(
                    weir_text!("■ AI 体检结论：{} · {}", "■ AI check result: {} · {}"),
                    status, headline
                ),
            ));
            if let Some(providers) = data["providers"].as_array() {
                for provider in providers {
                    let s = provider["status"].as_str().unwrap_or("?");
                    let ttfb = provider["ttfb_ms"]
                        .as_u64()
                        .map(|ms| format!("{ms} ms"))
                        .unwrap_or_else(|| "—".to_string());
                    out.push((
                        status_kind(s),
                        format!(
                            weir_text!("  {:<10} {} · 首包 {}", "  {:<10} {} · first byte {}"),
                            s,
                            provider["label"].as_str().unwrap_or(""),
                            ttfb
                        ),
                    ));
                }
            }
            if let Some(advice) = data["summary"]["advice"].as_array() {
                for line in advice.iter().filter_map(Value::as_str) {
                    out.push((LineKind::Info, format!("  → {line}")));
                }
            }
            if let Some(saved) = data["saved_report"].as_str() {
                out.push((
                    LineKind::Dim,
                    format!(weir_text!("  脱敏报告：{}", "  Redacted report: {}"), saved),
                ));
            }
        }
        "ai.bind" => {
            let action = data["action"].as_str().unwrap_or("bind");
            let dry = data["dry_run"].as_bool().unwrap_or(false);
            let applied = data["applied"].as_bool().unwrap_or(false);
            let files = data["files_changed"].as_u64().unwrap_or(0);
            out.push((
                LineKind::Summary,
                format!(
                    weir_text!(
                        "■ AI 集成 · {} · {} · 变更 {} 个文件 · applied={}",
                        "■ AI integration · {} · {} · {} files changed · applied={}"
                    ),
                    action,
                    if dry {
                        weir_text!("dry-run 预览", "dry-run preview")
                    } else {
                        weir_text!("apply 落盘", "applied to disk")
                    },
                    files,
                    applied
                ),
            ));
            if let Some(targets) = data["targets"].as_array() {
                for target in targets {
                    let label = target["label"].as_str().unwrap_or("");
                    if let Some(files) = target["files"].as_array() {
                        for file in files {
                            let act = file["action"].as_str().unwrap_or("");
                            let kind = match act {
                                "create" | "update" | "restore" | "delete" => LineKind::Pass,
                                _ => LineKind::Dim,
                            };
                            out.push((
                                kind,
                                format!(
                                    "  {label} · {} → {act}",
                                    file["path"].as_str().unwrap_or("")
                                ),
                            ));
                        }
                    }
                }
            }
            if data["proxy"].as_str().is_some() {
                out.push((
                    LineKind::Info,
                    format!(
                        weir_text!(
                            "  代理 {} · NO_PROXY 强制注入（含回环与内网段）",
                            "  Proxy {} · NO_PROXY force-injected (loopback and private ranges)"
                        ),
                        data["proxy"].as_str().unwrap_or("")
                    ),
                ));
            }
            if let Some(note) = data["note"].as_str() {
                out.push((LineKind::Info, format!("  → {note}")));
            }
        }
        "ai.route" => {
            let action = data["action"].as_str().unwrap_or("apply");
            let dry = data["dry_run"].as_bool().unwrap_or(false);
            out.push((
                LineKind::Summary,
                format!(
                    weir_text!(
                        "■ AI 分流 · {} · target={} · {} · valid={} applied={}",
                        "■ AI routing · {} · target={} · {} · valid={} applied={}"
                    ),
                    action,
                    data["target"].as_str().unwrap_or("—"),
                    if dry {
                        weir_text!("dry-run 预览", "dry-run preview")
                    } else {
                        weir_text!("apply 落盘", "applied to disk")
                    },
                    data["valid"].as_bool().unwrap_or(false),
                    data["applied"].as_bool().unwrap_or(false)
                ),
            ));
            if let Some(note) = data["note"].as_str() {
                out.push((LineKind::Info, format!("  → {note}")));
            }
        }
        "uwp.list" => {
            let count = data["count"].as_u64().unwrap_or(0);
            let exempt = data["exempt_count"].as_u64().unwrap_or(0);
            let elevated = data["elevated"].as_bool().unwrap_or(false);
            out.push((
                LineKind::Summary,
                format!(
                    weir_text!(
                        "■ UWP 回环 · {} 个应用 · {} 个已豁免 · elevated={}",
                        "■ UWP loopback · {} apps · {} exempt · elevated={}"
                    ),
                    count, exempt, elevated
                ),
            ));
            if let Some(apps) = data["apps"].as_array() {
                for app in apps.iter().filter(|app| app["exempt"] == true).take(8) {
                    out.push((
                        LineKind::Info,
                        format!(
                            "  ● {} · {}",
                            app["name"].as_str().unwrap_or(""),
                            app["family"].as_str().unwrap_or("")
                        ),
                    ));
                }
            }
            if !elevated {
                out.push((
                    LineKind::Warn,
                    weir_text!(
                        "  warning: 写入 UWP 豁免需要管理员进程（不自动弹 UAC）",
                        "  warning: changing UWP exemptions requires an elevated process (no UAC prompt)"
                    )
                    .to_string(),
                ));
            }
        }
        "" if data.get("schema").is_some() && data.get("commands").is_some() => {
            let commands = data["commands"].as_array().map(Vec::len).unwrap_or(0);
            out.push((
                LineKind::Summary,
                format!(
                    weir_text!("■ schema · {} 条命令", "■ schema · {} commands"),
                    commands
                ),
            ));
            out.push((
                LineKind::Info,
                format!(
                    "  version: {} · build: {}",
                    data["version"].as_str().unwrap_or("—"),
                    data["build"]["channel"].as_str().unwrap_or("—")
                ),
            ));
        }
        "" if data["keys"].is_array() => {
            let keys = data["keys"].as_array().cloned().unwrap_or_default();
            out.push((
                LineKind::Summary,
                format!(
                    weir_text!("■ settings · {} 项设置", "■ settings · {} keys"),
                    keys.len()
                ),
            ));
            for entry in keys {
                let effect = entry["effect"].as_str().unwrap_or("");
                let kind = match effect {
                    "live" => LineKind::Pass,
                    "core_restart" | "ui_restart" => LineKind::Warn,
                    _ => LineKind::Output,
                };
                out.push((
                    kind,
                    format!(
                        "  {} = {} · effect: {}",
                        entry["key"].as_str().unwrap_or(""),
                        compact(&entry["value"], 48),
                        effect
                    ),
                ));
            }
        }
        "" if data.get("key").is_some() && data.get("effect").is_some() => {
            let key = data["key"].as_str().unwrap_or("");
            let effect = data["effect"].as_str().unwrap_or("");
            let kind = match effect {
                "live" => LineKind::Pass,
                "core_restart" | "ui_restart" => LineKind::Warn,
                _ => LineKind::Output,
            };
            out.push((
                LineKind::Summary,
                format!(
                    "■ settings · {} = {} · changed={}",
                    key,
                    compact(&data["value"], 60),
                    data["changed"].as_bool().unwrap_or(false)
                ),
            ));
            out.push((kind, format!("  effect: {effect}")));
            out.push((
                LineKind::Info,
                format!(
                    "  applied={} · restart_required={} · core_reload={}",
                    data["applied"].as_bool().unwrap_or(false),
                    data["restart_required"].as_bool().unwrap_or(false),
                    compact(&data["core_reload"], 48)
                ),
            ));
            if let Some(hint) = data["hint"].as_str() {
                out.push((LineKind::Dim, format!("  hint: {hint}")));
            }
        }
        "" if data.get("total").is_some()
            && data["rules"].is_array()
            && data.get("counts").is_some() =>
        {
            out.push((
                LineKind::Summary,
                format!(
                    weir_text!(
                        "■ rule list · {} 条生效规则 · prepend={} profile={} append={}",
                        "■ rule list · {} effective rules · prepend={} profile={} append={}"
                    ),
                    data["total"].as_u64().unwrap_or(0),
                    data["counts"]["prepend"].as_u64().unwrap_or(0),
                    data["counts"]["profile"].as_u64().unwrap_or(0),
                    data["counts"]["append"].as_u64().unwrap_or(0)
                ),
            ));
            if let Some(rules) = data["rules"].as_array() {
                for entry in rules.iter().take(12) {
                    out.push((
                        LineKind::Info,
                        format!(
                            "  [{:>02}] {:<8} {}",
                            entry["index"].as_u64().unwrap_or(0),
                            entry["origin"].as_str().unwrap_or(""),
                            entry["rule"].as_str().unwrap_or("")
                        ),
                    ));
                }
            }
            if let Some(disabled) = data["disabled_matched"].as_u64()
                && disabled > 0
            {
                out.push((LineKind::Warn, format!("  disabled_matched: {disabled}")));
            }
            if let Some(unmatched) = data["unmatched_disable"].as_array()
                && !unmatched.is_empty()
            {
                out.push((
                    LineKind::Warn,
                    format!(
                        weir_text!(
                            "  warnings: {} 条 disable 未命中任何规则",
                            "  warnings: {} disable entries matched no rule"
                        ),
                        unmatched.len()
                    ),
                ));
            }
        }
        "" if data.get("has_backup").is_some() && data.get("added").is_some() => {
            out.push((
                LineKind::Summary,
                format!(
                    weir_text!(
                        "■ override diff · changed={} · backup={}",
                        "■ override diff · changed={} · backup={}"
                    ),
                    data["changed"].as_bool().unwrap_or(false),
                    data["has_backup"].as_bool().unwrap_or(false)
                ),
            ));
            for key in ["added", "removed", "changed_keys"] {
                if let Some(items) = data[key].as_array()
                    && !items.is_empty()
                {
                    let joined: Vec<&str> = items.iter().filter_map(Value::as_str).collect();
                    let kind = if key == "changed_keys" {
                        LineKind::Warn
                    } else {
                        LineKind::Info
                    };
                    out.push((kind, format!("  {key}: {}", joined.join(", "))));
                }
            }
        }
        "" if data.get("preflight").is_some() && data.get("valid").is_some() => {
            let valid = data["valid"].as_bool().unwrap_or(false);
            let mode = data["preflight"]["mode"].as_str().unwrap_or("—");
            let duration = data["preflight"]["duration_ms"].as_u64().unwrap_or(0);
            let warnings = data["warnings"].as_array().map(Vec::len).unwrap_or(0);
            let action = data["action"]
                .as_str()
                .or_else(|| data["format"].as_str())
                .unwrap_or("validate");
            out.push((
                if valid {
                    LineKind::Summary
                } else {
                    LineKind::Fail
                },
                format!(
                    "■ override {action} · valid={} · preflight={mode} {duration}ms",
                    valid
                ),
            ));
            if let Some(applied) = data["applied"].as_bool() {
                out.push((
                    LineKind::Info,
                    format!(
                        "  applied={} · changed={} · backup_written={} · reload={}",
                        applied,
                        data["changed"].as_bool().unwrap_or(false),
                        data["backup_written"].as_bool().unwrap_or(false),
                        data["reload"].as_str().unwrap_or("—")
                    ),
                ));
            }
            out.push((
                if warnings == 0 {
                    LineKind::Info
                } else {
                    LineKind::Warn
                },
                format!("  warnings: {warnings}"),
            ));
            if let Some(items) = data["warnings"].as_array() {
                for warning in items.iter().take(6) {
                    out.push((
                        LineKind::Warn,
                        format!(
                            "  warning: {}",
                            warning["message"]
                                .as_str()
                                .map(str::to_string)
                                .unwrap_or_else(|| compact(warning, 160))
                        ),
                    ));
                }
            }
            if let Some(items) = data["unmatched_disable"].as_array()
                && !items.is_empty()
            {
                out.push((
                    LineKind::Warn,
                    format!("  unmatched_disable: {}", items.len()),
                ));
            }
        }
        other => {
            if let Some(note) = data["note"].as_str() {
                out.push((LineKind::Summary, format!("■ {other} · {note}")));
            } else {
                out.push((
                    LineKind::Summary,
                    format!(
                        weir_text!("■ {} 完成：{}", "■ {} done: {}"),
                        other,
                        compact(data, 300)
                    ),
                ));
            }
        }
    }
    out
}

fn weir_exe_path() -> PathBuf {
    weir_contract::resolve_bin_tool(weir_contract::CORE_EXE_NAME)
        .unwrap_or_else(|| PathBuf::from(weir_contract::CORE_EXE_NAME))
}

pub(crate) fn sanitize_console_text(text: &str) -> String {
    const LOOPBACK_ORIGIN: &str = "http://127.0.0.1:";
    let bytes = text.as_bytes();
    let mut placeholders: Vec<String> = Vec::new();
    let mut masked = String::with_capacity(text.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if text[i..].starts_with(LOOPBACK_ORIGIN)
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            let mut j = i + LOOPBACK_ORIGIN.len();
            let port_start = j;
            while j < bytes.len() && bytes[j].is_ascii_digit() && j - port_start < 5 {
                j += 1;
            }
            let port_ok = j > port_start
                && (j == bytes.len() || !bytes[j].is_ascii_digit())
                && text[port_start..j]
                    .parse::<u16>()
                    .map(|port| port > 0)
                    .unwrap_or(false);
            if port_ok {
                masked.push('\u{E000}');
                masked.push_str(&format!("weir_loopback_{}", placeholders.len()));
                masked.push('\u{E001}');
                placeholders.push(text[i..j].to_string());
                i = j;
                continue;
            }
        }
        let ch = text[i..].chars().next().unwrap_or('\0');
        if ch == '\0' {
            break;
        }
        masked.push(ch);
        i += ch.len_utf8();
    }
    let mut clean = weir_diagnostics::redact_text(&masked);
    for (idx, origin) in placeholders.iter().enumerate() {
        let token = format!("\u{E000}weir_loopback_{idx}\u{E001}");
        clean = clean.replace(&token, origin);
    }
    clean
}

/// Keeps the head and the tail of long status lines so the redacted
/// A redacted profile path such as `--config-root <profile>\...` remains visible in STATUS LOG.
fn compact_mini(text: &str, max_chars: usize, head_chars: usize, tail_chars: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= max_chars {
        return text.to_string();
    }
    let head: String = chars.iter().take(head_chars).collect();
    let tail: String = chars
        .iter()
        .skip(chars.len().saturating_sub(tail_chars))
        .collect();
    format!("{head}…{tail}")
}

pub(crate) fn display_args(args: &[String]) -> String {
    args.iter()
        .map(|arg| {
            if arg.contains(' ') || arg.contains('"') {
                format!("\"{}\"", arg.replace('"', "\\\""))
            } else {
                arg.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn spawn_reader<R: Read + Send + 'static>(
    reader: R,
    stream: ConsoleStream,
    tx: SyncSender<ConsoleMsg>,
) {
    std::thread::Builder::new()
        .name("weir-console-reader".into())
        .spawn(move || {
            for line in BufReader::new(reader).lines() {
                match line {
                    Ok(line) => {
                        if tx.send(ConsoleMsg::Line(stream, line)).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = tx.send(ConsoleMsg::ReaderDone);
        })
        .ok();
}

fn spawn_weir(args: &[String]) -> Result<(Arc<Mutex<Child>>, Receiver<ConsoleMsg>), String> {
    let exe = weir_exe_path();
    let mut cmd = Command::new(&exe);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let mut child = cmd
        .spawn()
        .map_err(|err| format!("{}: {err}", exe.display()))?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let (tx, rx) = sync_channel::<ConsoleMsg>(CONSOLE_OUTPUT_QUEUE);
    if let Some(out) = stdout {
        spawn_reader(out, ConsoleStream::Stdout, tx.clone());
    }
    if let Some(err) = stderr {
        spawn_reader(err, ConsoleStream::Stderr, tx.clone());
    }
    let shared = Arc::new(Mutex::new(child));
    let waiter = shared.clone();
    let exit_tx = tx;
    std::thread::Builder::new()
        .name("weir-console-waiter".into())
        .spawn(move || {
            let code = loop {
                let status = waiter
                    .lock()
                    .ok()
                    .and_then(|mut child| child.try_wait().ok())
                    .flatten();
                if let Some(status) = status {
                    break status.code();
                }
                std::thread::sleep(Duration::from_millis(70));
            };
            let _ = exit_tx.send(ConsoleMsg::Exit(code));
        })
        .ok();
    Ok((shared, rx))
}

/// Returns the pages freed by dropping the console view to the OS so the
/// on-demand console really releases its footprint when closed.
#[cfg(target_os = "windows")]
fn trim_working_set() {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut std::ffi::c_void;
        fn SetProcessWorkingSetSize(process: *mut std::ffi::c_void, min: usize, max: usize) -> i32;
    }
    unsafe {
        let _ = SetProcessWorkingSetSize(GetCurrentProcess(), usize::MAX, usize::MAX);
    }
}

#[cfg(not(target_os = "windows"))]
fn trim_working_set() {}

impl WeirApp {
    pub(crate) fn open_console(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.console.is_some() {
            cx.notify();
            return;
        }
        let sandbox = self.console_sandbox.clone();
        self.console = Some(ConsoleState::new(sandbox));
        window.set_window_title(weir_text!("Weir 控制台", "Weir Console"));
        self.focus_handle.focus(window, cx);
        tracing::info!(target: "weir::console", "CLI console view opened");
        self.sync_radial(cx);
        cx.notify();
    }

    pub(crate) fn run_console_shortcut(
        &mut self,
        command: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(console) = self.console.as_ref() else {
            return;
        };
        if console.running {
            return;
        }
        if let Some(args) = shortcut_args(command) {
            if let Some(console) = self.console.as_mut() {
                console.history.record(command);
            }
            self.start_console_args(args, window, cx);
            return;
        }
        if let Some(console) = self.console.as_mut() {
            console.command_draft = command.to_string();
            console.history.reset_navigation();
            console.push_mini(format!("TEMPLATE · {command}"));
            cx.notify();
        }
    }

    pub(crate) fn run_console_primary(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(module) = self.console.as_ref().map(|console| console.module) else {
            return;
        };
        match module {
            ConsoleModule::Audit | ConsoleModule::Ai => self.start_console_run(window, cx),
            ConsoleModule::Shortcuts => self.execute_console_draft(window, cx),
        }
    }

    pub(crate) fn execute_console_draft(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(console) = self.console.as_ref() else {
            return;
        };
        if console.running {
            return;
        }
        let draft = console.command_draft.clone();
        let typed = draft.trim().to_string();
        match parse_console_command(&draft) {
            Ok(args) => {
                if let Some(console) = self.console.as_mut() {
                    console.history.record(&typed);
                    console.history.reset_navigation();
                }
                self.start_console_args(args, window, cx);
            }
            Err(message) => {
                if let Some(console) = self.console.as_mut() {
                    console.history.reset_navigation();
                    console.push_line(LineKind::Fail, format!("■ {message}"));
                    console.push_mini(format!("ERROR · {message}"));
                }
                cx.notify();
            }
        }
    }

    pub(crate) fn clear_console_output(&mut self, cx: &mut Context<Self>) {
        if let Some(console) = self.console.as_mut() {
            console.clear_output();
            console.push_mini(weir_text!(
                "CLEARED · 输出已清空",
                "CLEARED · output cleared"
            ));
            cx.notify();
        }
    }

    pub(crate) fn stop_console_run(&mut self, cx: &mut Context<Self>) {
        let Some(console) = self.console.as_mut() else {
            return;
        };
        if !console.running {
            return;
        }
        let elapsed = console
            .started_at
            .take()
            .map(|started| started.elapsed().as_millis() as u64);
        console.shutdown();
        console.readers_pending = 0;
        console.exit_code = None;
        console.last_exit = None;
        console.last_elapsed_ms = elapsed;
        console.push_line(
            LineKind::Warn,
            weir_text!("已停止当前命令", "Stopped the running command").to_string(),
        );
        console.push_mini(weir_text!("STOPPED · 已停止", "STOPPED · cancelled"));
        cx.notify();
    }

    pub(crate) fn copy_console_view(
        &mut self,
        target: ConsoleCopyTarget,
        cx: &mut Context<Self>,
    ) -> bool {
        let Some(console) = self.console.as_ref() else {
            return false;
        };
        let (filter, key) = match target {
            ConsoleCopyTarget::All => (ConsoleFilter::All, "all"),
            ConsoleCopyTarget::Issues => (ConsoleFilter::Issues, "issues"),
            ConsoleCopyTarget::Current => match console.filter {
                ConsoleFilter::All => (ConsoleFilter::All, "all"),
                ConsoleFilter::Issues => (ConsoleFilter::Issues, "issues"),
            },
        };
        let text = console_export_text(&console.lines, filter);
        if text.is_empty() {
            return false;
        }
        cx.write_to_clipboard(ClipboardItem::new_string(text));
        if let Some(console) = self.console.as_mut() {
            console.set_copy_feedback(key);
        }
        cx.notify();
        true
    }

    pub(crate) fn copy_console_line(&mut self, line_ix: usize, cx: &mut Context<Self>) -> bool {
        let Some(text) = self
            .console
            .as_ref()
            .and_then(|console| console.lines.get(line_ix))
            .map(console_single_line_text)
        else {
            return false;
        };
        if text.is_empty() {
            return false;
        }
        cx.write_to_clipboard(ClipboardItem::new_string(text));
        if let Some(console) = self.console.as_mut() {
            console.set_copy_feedback(format!("line:{line_ix}"));
        }
        cx.notify();
        true
    }

    pub(crate) fn open_console_report(&mut self, cx: &mut Context<Self>) -> bool {
        if self.mock_mode {
            return false;
        }
        let Some(display) = self
            .console
            .as_ref()
            .and_then(|console| console.report_path.clone())
        else {
            return false;
        };
        let Some(path) = resolve_console_report_path(&display) else {
            return false;
        };
        if !path.exists() {
            return false;
        }
        crate::runtime::open_url(&path.to_string_lossy());
        if let Some(console) = self.console.as_mut() {
            console.push_mini(weir_text!(
                "OPENED · 报告已打开",
                "OPENED · report launched"
            ));
        }
        cx.notify();
        true
    }

    pub(crate) fn handle_console_command_key(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        let key = event.keystroke.key.as_str();
        let modifiers = &event.keystroke.modifiers;
        let has_shortcut_modifier = modifiers.control || modifiers.alt || modifiers.platform;
        if key.eq_ignore_ascii_case("c")
            && modifiers.control
            && !modifiers.alt
            && !modifiers.platform
        {
            return self.copy_console_view(ConsoleCopyTarget::Current, cx);
        }
        if !has_shortcut_modifier && matches!(key, "up" | "down") {
            let handled = {
                let Some(console) = self.console.as_mut() else {
                    return false;
                };
                if console.running {
                    false
                } else {
                    console.history.navigate(key, &mut console.command_draft)
                }
            };
            if handled {
                cx.notify();
            }
            return handled;
        }
        let action = {
            let Some(console) = self.console.as_mut() else {
                return false;
            };
            let action = apply_console_key(
                &mut console.command_draft,
                console.running,
                key,
                event.keystroke.key_char.as_deref(),
                has_shortcut_modifier,
            );
            if action == ConsoleKeyAction::Consumed {
                console.history.reset_navigation();
            }
            action
        };
        match action {
            ConsoleKeyAction::Ignored => false,
            ConsoleKeyAction::Consumed => {
                cx.notify();
                true
            }
            ConsoleKeyAction::Execute => {
                self.execute_console_draft(window, cx);
                true
            }
            ConsoleKeyAction::Close => {
                self.close_console(window, cx);
                true
            }
        }
    }

    pub(crate) fn close_console(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(mut state) = self.console.take() {
            state.shutdown();
            drop(state);
            trim_working_set();
            tracing::info!(
                target: "weir::console",
                "CLI console view closed; child process reaped and state released"
            );
        }
        window.set_window_title("Weir");
        self.sync_radial(cx);
        cx.notify();
    }

    pub(crate) fn start_console_run(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(console) = self.console.as_ref() else {
            return;
        };
        if console.running {
            return;
        }
        if console.module == ConsoleModule::Shortcuts {
            self.execute_console_draft(window, cx);
            return;
        }
        let args: Vec<String> = match console.module {
            ConsoleModule::Audit => {
                let checks: Vec<&str> = AUDIT_CHECK_DEFS
                    .iter()
                    .enumerate()
                    .filter(|(ix, _)| console.audit_checks[*ix])
                    .map(|(_, (id, _, _))| *id)
                    .collect();
                if checks.is_empty() {
                    if let Some(console) = self.console.as_mut() {
                        console.push_mini(weir_text!(
                            "ERROR · 至少勾选一项体检",
                            "ERROR · select at least one check"
                        ));
                    }
                    cx.notify();
                    return;
                }
                vec![
                    "audit".into(),
                    "run".into(),
                    "--checks".into(),
                    checks.join(","),
                    "--json".into(),
                    "--progress".into(),
                ]
            }
            ConsoleModule::Ai => {
                let targets: Vec<&str> = AI_TARGET_DEFS
                    .iter()
                    .enumerate()
                    .filter(|(ix, _)| console.ai_targets[*ix])
                    .map(|(_, (id, _, _))| *id)
                    .collect();
                if targets.is_empty() {
                    if let Some(console) = self.console.as_mut() {
                        console.push_mini(weir_text!(
                            "ERROR · 至少勾选一个 Agent 目标",
                            "ERROR · select at least one agent target"
                        ));
                    }
                    cx.notify();
                    return;
                }
                let mut args = vec![
                    "ai".to_string(),
                    "bind".to_string(),
                    "--targets".into(),
                    targets.join(","),
                    "--json".into(),
                    "--progress".into(),
                ];
                if console.with_mcp {
                    args.push("--with-mcp".into());
                }
                args.push(if console.dry_run {
                    "--dry-run".into()
                } else {
                    "--apply".into()
                });
                if let Some(sandbox) = console.sandbox.clone() {
                    args.push("--config-root".into());
                    args.push(sandbox);
                }
                args
            }
            ConsoleModule::Shortcuts => {
                self.execute_console_draft(window, cx);
                return;
            }
        };
        self.start_console_args(args, window, cx);
    }

    pub(crate) fn start_console_webrtc(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.start_console_args(
            vec!["audit".into(), "webrtc".into(), "--json".into()],
            window,
            cx,
        );
    }

    fn start_console_args(
        &mut self,
        args: Vec<String>,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(console) = self.console.as_mut() else {
            return;
        };
        if console.running {
            return;
        }
        console.clear_output();
        console.exit_code = None;
        console.readers_pending = 2;
        console.running = true;
        console.started_at = Some(Instant::now());
        let display = sanitize_console_text(&format!("weir.exe {}", display_args(&args)));
        console.push_line(LineKind::Command, display.clone());
        console.push_mini(format!("RUNNING · {}", display));
        match spawn_weir(&args) {
            Ok((child, rx)) => {
                console.child = Some(child);
                console.rx = Some(rx);
            }
            Err(err) => {
                console.running = false;
                console.readers_pending = 0;
                console.last_error = Some(err.clone());
                console.push_line(
                    LineKind::Fail,
                    format!(
                        weir_text!("■ 无法启动 weir.exe：{}", "■ Failed to launch weir.exe: {}"),
                        err
                    ),
                );
                console.push_mini(format!("ERROR · {err}"));
            }
        }
        cx.notify();
    }

    pub(crate) fn tick_console(&mut self, cx: &mut Context<Self>) {
        let Some(console) = self.console.as_mut() else {
            return;
        };
        let feedback_expired = console
            .copy_feedback
            .as_ref()
            .is_some_and(|(_, at)| at.elapsed() >= Duration::from_millis(1400));
        if feedback_expired {
            console.copy_feedback = None;
        }
        let mut messages: Vec<ConsoleMsg> = Vec::new();
        if let Some(rx) = console.rx.as_ref() {
            while let Ok(message) = rx.try_recv() {
                messages.push(message);
                if messages.len() >= 4000 {
                    break;
                }
            }
        }
        if messages.is_empty() {
            if feedback_expired {
                cx.notify();
            }
            return;
        }
        for message in messages {
            match message {
                ConsoleMsg::Line(stream, line) => console.ingest_line(stream, &line),
                ConsoleMsg::ReaderDone => {
                    console.readers_pending = console.readers_pending.saturating_sub(1);
                    console.maybe_finish();
                }
                ConsoleMsg::Exit(code) => {
                    console.exit_code = Some(code);
                    console.maybe_finish();
                }
            }
        }
        console.scroll.scroll_to_bottom();
        cx.notify();
    }
}

/// Resolves a redacted `runtime\...` report path emitted by the CLI.
pub(crate) fn resolve_console_report_path(display: &str) -> Option<PathBuf> {
    let normalized = display.trim().replace('/', "\\");
    let relative = normalized.strip_prefix("runtime\\").unwrap_or(&normalized);
    if relative.is_empty()
        || relative
            .split('\\')
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return None;
    }
    Some(crate::config::runtime_home().join(relative))
}

/// Extracts the `--dry-run` diff preview from the last `ai.bind` result for the
/// left pane. Presentation only.
pub(crate) fn preview_lines(result: &Option<Value>) -> Vec<(LineKind, String)> {
    let mut out: Vec<(LineKind, String)> = Vec::new();
    let Some(value) = result.as_ref() else {
        return out;
    };
    if value.get("ok").and_then(Value::as_bool) != Some(true) {
        return out;
    }
    let data = &value["data"];
    if data["kind"].as_str() != Some("ai.bind") {
        return out;
    }
    if let Some(targets) = data["targets"].as_array() {
        for target in targets {
            let label = target["label"].as_str().unwrap_or("");
            if let Some(files) = target["files"].as_array() {
                for file in files {
                    let act = file["action"].as_str().unwrap_or("");
                    let diff = file["diff"].as_str().unwrap_or("");
                    if diff.is_empty() {
                        out.push((
                            LineKind::Dim,
                            format!(
                                weir_text!("── {} · {} [{}] 无差异", "── {} · {} [{}] no changes"),
                                label,
                                file["path"].as_str().unwrap_or(""),
                                act
                            ),
                        ));
                        continue;
                    }
                    out.push((
                        LineKind::Info,
                        format!(
                            "── {label} · {} [{act}]",
                            file["path"].as_str().unwrap_or("")
                        ),
                    ));
                    for line in diff.lines() {
                        let kind = if line.starts_with('+') {
                            LineKind::Pass
                        } else if line.starts_with('-') {
                            LineKind::Fail
                        } else if line.starts_with('…') {
                            LineKind::Dim
                        } else {
                            LineKind::Output
                        };
                        out.push((kind, format!("  {line}")));
                    }
                }
            }
        }
    }
    for (_, text) in out.iter_mut() {
        *text = sanitize_console_text(text);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{
        ConsoleState, LineKind, preview_lines, sanitize_console_text, status_kind, summarize_result,
    };
    use serde_json::Value;
    use weir_contract::weir_text;

    fn parse(raw: &str) -> Value {
        serde_json::from_str(raw).expect("valid test json")
    }

    #[test]
    fn status_kind_maps_green_yellow_red() {
        assert_eq!(status_kind("PASS"), LineKind::Pass);
        assert_eq!(status_kind("WARN"), LineKind::Warn);
        assert_eq!(status_kind("RISK"), LineKind::Warn);
        assert_eq!(status_kind("LEAK"), LineKind::Leak);
        assert_eq!(status_kind("TIMEOUT"), LineKind::Fail);
        assert_eq!(status_kind("INFO"), LineKind::Dim);
    }

    #[test]
    fn summarize_audit_result_is_redacted_presentation_only() {
        let value = parse(
            r#"{"ok":true,"data":{"kind":"audit","summary":{"status":"WARN","headline":"体检完成：存在需要关注的项目","counts":{"pass":2,"warn":2,"leak":0,"fail":0},"advice":["示例建议"]},"checks":[{"id":"dns","title":"DNS 泄露检测","status":"LEAK","summary":"DNS 泄露：解析器落入本地运营商"}],"saved_report":"runtime\\audit\\weir-audit-1.json"}}"#,
        );
        let lines = summarize_result(&value);
        assert!(lines.iter().any(|(k, t)| *k == LineKind::Warn
            && t.contains(weir_text!("体检结论：WARN", "Audit result: WARN"))));
        assert!(
            lines
                .iter()
                .any(|(k, t)| *k == LineKind::Leak && t.contains("DNS 泄露"))
        );
        assert!(lines.iter().any(|(_, t)| t.contains("→ 示例建议")));
    }

    #[test]
    fn summarize_error_envelope_reports_code_and_message() {
        let value = parse(
            r#"{"ok":false,"error":{"code":"AGENT_READ_ONLY","message":"Agent control is Read-only"}}"#,
        );
        let lines = summarize_result(&value);
        assert!(
            lines
                .iter()
                .any(|(k, t)| *k == LineKind::Fail && t.contains("AGENT_READ_ONLY"))
        );
    }

    #[test]
    fn console_shortcuts_cover_five_categories_and_parse_templates() {
        use super::{CONSOLE_SHORTCUTS, ShortcutRun, parse_console_command, shortcut_args};
        let commands: Vec<&str> = CONSOLE_SHORTCUTS.iter().map(|item| item.command).collect();
        for wanted in [
            "weir audit",
            "weir settings list",
            "weir settings set log_level info",
            "weir settings set speed_test_concurrency 16",
            "weir rule list --effective",
            "weir override diff",
            "weir override validate",
            "weir override rollback",
            "weir uwp list",
            "weir schema",
        ] {
            assert!(commands.contains(&wanted), "missing shortcut {wanted}");
        }
        let categories: std::collections::BTreeSet<&str> =
            CONSOLE_SHORTCUTS.iter().map(|item| item.category).collect();
        assert_eq!(categories.len(), 5);
        assert_eq!(
            CONSOLE_SHORTCUTS
                .iter()
                .filter(|item| item.run == ShortcutRun::Template)
                .count(),
            3
        );
        assert_eq!(
            shortcut_args("weir settings list").unwrap(),
            vec!["settings", "list", "--json"]
        );
        assert!(shortcut_args("weir settings set log_level info").is_none());
        assert_eq!(
            parse_console_command("weir settings set log_level info").unwrap(),
            vec!["settings", "set", "log_level", "info", "--json"]
        );
        assert_eq!(
            parse_console_command("weir uwp list --json").unwrap(),
            vec!["uwp", "list", "--json"]
        );
        assert_eq!(
            parse_console_command("weir schema").unwrap(),
            vec!["schema"]
        );
        assert_eq!(
            parse_console_command("weir audit").unwrap(),
            shortcut_args("weir audit").unwrap()
        );
        assert!(parse_console_command("").is_err());
        assert!(parse_console_command("rm -rf /").is_err());
        assert!(parse_console_command("weir settings list; whoami").is_err());
    }

    #[test]
    fn summarize_highlights_effect_warnings_and_error_codes() {
        let live = parse(
            r#"{"ok":true,"data":{"key":"speed_test_concurrency","value":16,"changed":true,"effect":"live","applied":true,"restart_required":false,"core_reload":null,"hint":"Applied immediately."}}"#,
        );
        let lines = summarize_result(&live);
        assert!(
            lines
                .iter()
                .any(|(k, t)| *k == LineKind::Pass && t.contains("effect: live"))
        );
        let core = parse(
            r#"{"ok":true,"data":{"key":"log_level","value":"info","changed":true,"effect":"core_restart","applied":true,"restart_required":false,"core_reload":"hot_reloaded","hint":"Applied immediately."}}"#,
        );
        assert!(
            summarize_result(&core)
                .iter()
                .any(|(k, t)| *k == LineKind::Warn && t.contains("effect: core_restart"))
        );
        let validation = parse(
            r#"{"ok":true,"data":{"valid":true,"format":"structured","preflight":{"mode":"mihomo_t","duration_ms":42,"valid":true,"issue":null},"warnings":[{"rule":"DOMAIN,x,Ghost","target":"Ghost","message":"rule target Ghost not found"}],"unmatched_disable":["DOMAIN,gone.test,DIRECT"],"summary":{}}}"#,
        );
        let lines = summarize_result(&validation);
        assert!(
            lines
                .iter()
                .any(|(_, t)| t.contains("preflight=mihomo_t 42ms"))
        );
        assert!(
            lines
                .iter()
                .any(|(k, t)| *k == LineKind::Warn && t.contains("warnings: 1"))
        );
        assert!(
            lines
                .iter()
                .any(|(k, t)| *k == LineKind::Warn && t.contains("rule target Ghost"))
        );
        assert!(
            lines
                .iter()
                .any(|(k, t)| *k == LineKind::Warn && t.contains("unmatched_disable: 1"))
        );
        let uwp = parse(
            r#"{"ok":true,"data":{"kind":"uwp.list","elevated":true,"count":1,"exempt_count":1,"apps":[{"name":"Microsoft.WindowsStore","family":"Microsoft.WindowsStore_8wekyb3d8bbwe","sid":"S-1-15-2-1","exempt":true}]}}"#,
        );
        let lines = summarize_result(&uwp);
        assert!(
            lines
                .iter()
                .any(|(_, t)| t.contains("UWP loopback") || t.contains("UWP 回环"))
        );
        assert!(
            lines
                .iter()
                .any(|(_, t)| t.contains("Microsoft.WindowsStore"))
        );
    }

    #[test]
    fn preview_lines_render_dry_run_diff_with_plus_minus_colors() {
        let value = parse(
            r#"{"ok":true,"data":{"kind":"ai.bind","action":"bind","dry_run":true,"targets":[{"id":"codex","label":"Codex","files":[{"path":".codex/config.toml","action":"update","diff":" # existing\n+[mcp_servers.weir]\n-old"}]}]}}"#,
        );
        let lines = preview_lines(&Some(value));
        assert!(
            lines
                .iter()
                .any(|(k, t)| *k == LineKind::Pass && t.contains("+[mcp_servers.weir]"))
        );
        assert!(
            lines
                .iter()
                .any(|(k, t)| *k == LineKind::Fail && t.contains("-old"))
        );
        assert!(lines.iter().any(|(k, _)| *k == LineKind::Info));
    }

    #[test]
    fn console_paths_are_redacted_before_display() {
        let raw = "--config-root C:\\Users\\alice\\Desktop\\weir sandbox";
        let clean = sanitize_console_text(raw);
        assert!(
            !clean.contains("alice"),
            "sanitized console text must omit user names"
        );
        assert!(
            clean.contains("C:\\Users\\[user]\\Desktop\\weir"),
            "sanitized console text must replace the user profile root"
        );
        let mut state = ConsoleState::new(Some(raw.to_string()));
        state.push_line(LineKind::Command, raw);
        state.push_mini(raw);
        assert!(!state.lines[0].text.contains("alice"));
        assert!(state.mini_log.last().unwrap().contains("C:\\Users\\[user]"));
        let long = "RUNNING · weir.exe ai bind --targets codex --json --progress --with-mcp --dry-run --config-root C:\\Users\\alice\\Desktop\\Weir";
        state.push_mini(long);
        let mini = state.mini_log.last().unwrap();
        assert!(
            mini.chars().count() <= 72,
            "mini log must stay within 72 characters"
        );
        assert!(
            mini.contains("C:\\Users\\[user]\\Desktop\\Weir"),
            "mini log must replace the user profile root"
        );
        assert!(!mini.contains("alice"), "mini log must omit user names");
    }

    #[test]
    fn console_state_sanitizes_lines_and_shutdown_is_safe() {
        let mut state = ConsoleState::new(None);
        state.push_line(LineKind::Info, "hello\nworld");
        assert_eq!(state.lines[0].text, "hello world");
        state.shutdown();
        assert!(!state.running);
    }

    #[test]
    fn console_keeps_loopback_origin_but_redacts_external_urls_and_credentials() {
        let raw = "代理 http://127.0.0.1:54134 · 远端 https://node.example.com/link?token=abc123 secret=topsecret path=C:\\Users\\alice\\Desktop\\weir token=xyz789";
        let clean = sanitize_console_text(raw);
        assert!(
            clean.contains("http://127.0.0.1:54134"),
            "sanitized console text must keep loopback origins"
        );
        assert!(
            !clean.contains("node.example.com"),
            "sanitized console text must omit external hosts"
        );
        assert!(
            !clean.contains("abc123"),
            "sanitized console text must omit URL tokens"
        );
        assert!(
            !clean.contains("topsecret"),
            "sanitized console text must omit secret values"
        );
        assert!(
            !clean.contains("xyz789"),
            "sanitized console text must omit inline tokens"
        );
        assert!(
            !clean.contains("alice"),
            "sanitized console text must omit user names"
        );
        assert!(
            clean.contains("C:\\Users\\[user]\\Desktop\\weir"),
            "sanitized console text must replace the user profile root"
        );

        let in_path = sanitize_console_text("GET http://127.0.0.1:7897/version?token=abc123");
        assert!(
            in_path.starts_with("GET http://127.0.0.1:7897/version"),
            "sanitized request path must keep the loopback origin"
        );
        assert!(
            !in_path.contains("abc123"),
            "sanitized request path must omit the query token"
        );

        let invalid = sanitize_console_text("bad http://127.0.0.1:99999/x");
        assert!(
            !invalid.contains("99999"),
            "invalid console URL must be redacted"
        );
        assert!(
            invalid.contains("[redacted-url]"),
            "invalid console URL must use the redacted URL marker"
        );
    }

    #[test]
    fn console_filter_exports_stats_and_single_line_copy_text() {
        use super::{
            ConsoleFilter, ConsoleLine, ConsoleStats, LineKind, console_export_text,
            console_single_line_text, console_stats, filtered_console_lines,
        };
        let lines = vec![
            ConsoleLine {
                kind: LineKind::Command,
                text: "weir.exe audit".into(),
            },
            ConsoleLine {
                kind: LineKind::Pass,
                text: "PASS domestic".into(),
            },
            ConsoleLine {
                kind: LineKind::Warn,
                text: "WARN fake-ip".into(),
            },
            ConsoleLine {
                kind: LineKind::Leak,
                text: "LEAK dns".into(),
            },
            ConsoleLine {
                kind: LineKind::Fail,
                text: "FAIL timeout".into(),
            },
            ConsoleLine {
                kind: LineKind::Summary,
                text: "Audit result WARN".into(),
            },
            ConsoleLine {
                kind: LineKind::Info,
                text: "advice".into(),
            },
        ];
        assert_eq!(
            filtered_console_lines(&lines, ConsoleFilter::All)
                .iter()
                .map(|line| line.text.as_str())
                .collect::<Vec<_>>(),
            vec![
                "weir.exe audit",
                "PASS domestic",
                "WARN fake-ip",
                "LEAK dns",
                "FAIL timeout",
                "Audit result WARN",
                "advice"
            ]
        );
        let issues = filtered_console_lines(&lines, ConsoleFilter::Issues);
        assert_eq!(
            issues
                .iter()
                .map(|line| line.text.as_str())
                .collect::<Vec<_>>(),
            vec![
                "WARN fake-ip",
                "LEAK dns",
                "FAIL timeout",
                "Audit result WARN"
            ]
        );
        assert_eq!(
            console_export_text(&lines, ConsoleFilter::All),
            "weir.exe audit\nPASS domestic\nWARN fake-ip\nLEAK dns\nFAIL timeout\nAudit result WARN\nadvice"
        );
        assert_eq!(
            console_export_text(&lines, ConsoleFilter::Issues),
            "WARN fake-ip\nLEAK dns\nFAIL timeout\nAudit result WARN"
        );
        assert_eq!(console_single_line_text(&lines[2]), "WARN fake-ip");
        assert_eq!(
            console_stats(&lines),
            ConsoleStats {
                pass: 1,
                warn: 2,
                fail: 1
            }
        );
    }

    #[test]
    fn console_history_navigation_dedupes_and_restores_draft() {
        use super::ConsoleHistory;
        let mut history = ConsoleHistory::default();
        assert!(history.record("weir settings list"));
        assert!(history.record("weir audit"));
        assert!(history.record("weir settings list"));
        assert!(!history.record("   "));
        assert_eq!(
            history.entries(),
            &["weir audit".to_string(), "weir settings list".to_string()]
        );
        let mut draft = "partial".to_string();
        assert!(history.navigate("up", &mut draft));
        assert_eq!(draft, "weir settings list");
        assert!(history.navigate("up", &mut draft));
        assert_eq!(draft, "weir audit");
        assert!(history.navigate("up", &mut draft));
        assert_eq!(draft, "weir audit");
        assert!(history.navigate("down", &mut draft));
        assert_eq!(draft, "weir settings list");
        assert!(history.navigate("down", &mut draft));
        assert_eq!(draft, "partial");
        assert!(!history.navigate("down", &mut draft));
        assert!(!history.navigate("left", &mut draft));
    }
}
