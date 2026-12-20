//! On-demand pure-black CLI console (state + subprocess orchestration).
//! Every action spawns the real `weir.exe` binary and streams its stdout /
//! stderr; the UI never duplicates audit/ai business logic.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use gpui_kit::*;
use serde_json::Value;
use weir_contract::weir_text;

use crate::app::WeirApp;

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

pub struct ConsoleState {
    pub(crate) module: ConsoleModule,
    pub(crate) audit_checks: [bool; 4],
    pub(crate) ai_targets: [bool; 5],
    pub(crate) with_mcp: bool,
    pub(crate) dry_run: bool,
    pub(crate) sandbox: Option<String>,
    pub(crate) running: bool,
    pub(crate) lines: Vec<ConsoleLine>,
    pub(crate) scroll: ScrollHandle,
    pub(crate) stage_status: BTreeMap<String, String>,
    pub(crate) mini_log: Vec<String>,
    pub(crate) last_result: Option<Value>,
    pub(crate) last_error: Option<String>,
    pub(crate) last_exit: Option<i32>,
    pub(crate) last_elapsed_ms: Option<u64>,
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
            audit_checks: [true; 4],
            ai_targets: [true; 5],
            with_mcp: true,
            dry_run: true,
            sandbox,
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
            started_at: None,
            exit_code: None,
            readers_pending: 0,
            rx: None,
            child: None,
        }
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
    tx: Sender<ConsoleMsg>,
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
    let (tx, rx) = channel::<ConsoleMsg>();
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
        tracing::info!(target: "weir::console", "CLI console view opened");
        self.sync_radial(cx);
        cx.notify();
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
        console.lines.clear();
        console.stage_status.clear();
        console.last_result = None;
        console.last_error = None;
        console.last_exit = None;
        console.last_elapsed_ms = None;
        console.exit_code = None;
        console.readers_pending = 2;
        console.running = true;
        console.started_at = Some(Instant::now());
        let display = sanitize_console_text(&format!("weir.exe {}", display_args(&args)));
        console.push_line(LineKind::Command, format!("$ {display}"));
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
        assert!(!clean.contains("alice"), "{clean}");
        assert!(
            clean.contains("C:\\Users\\[user]\\Desktop\\weir"),
            "{clean}"
        );
        let mut state = ConsoleState::new(Some(raw.to_string()));
        state.push_line(LineKind::Command, raw);
        state.push_mini(raw);
        assert!(!state.lines[0].text.contains("alice"));
        assert!(state.mini_log.last().unwrap().contains("C:\\Users\\[user]"));
        let long = "RUNNING · weir.exe ai bind --targets codex --json --progress --with-mcp --dry-run --config-root C:\\Users\\alice\\Desktop\\Weir";
        state.push_mini(long);
        let mini = state.mini_log.last().unwrap();
        assert!(mini.chars().count() <= 72, "{mini}");
        assert!(mini.contains("C:\\Users\\[user]\\Desktop\\Weir"), "{mini}");
        assert!(!mini.contains("alice"), "{mini}");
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
        assert!(clean.contains("http://127.0.0.1:54134"), "{clean}");
        assert!(!clean.contains("node.example.com"), "{clean}");
        assert!(!clean.contains("abc123"), "{clean}");
        assert!(!clean.contains("topsecret"), "{clean}");
        assert!(!clean.contains("xyz789"), "{clean}");
        assert!(!clean.contains("alice"), "{clean}");
        assert!(
            clean.contains("C:\\Users\\[user]\\Desktop\\weir"),
            "{clean}"
        );

        let in_path = sanitize_console_text("GET http://127.0.0.1:7897/version?token=abc123");
        assert!(
            in_path.starts_with("GET http://127.0.0.1:7897/version"),
            "{in_path}"
        );
        assert!(!in_path.contains("abc123"), "{in_path}");

        let invalid = sanitize_console_text("bad http://127.0.0.1:99999/x");
        assert!(!invalid.contains("99999"), "{invalid}");
        assert!(invalid.contains("[redacted-url]"), "{invalid}");
    }
}
