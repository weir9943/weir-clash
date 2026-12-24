//! `weir ai` — one-stop integration for overseas AI agents: endpoint doctor,
//! managed AI routing rules and sandboxable local bind/unbind.

use std::fs;
use std::path::Path;
use std::thread;

use serde_json::{Value, json};
use weir_contract::{RuntimePaths, weir_text};

use crate::agent::{self, AgentError, Source, sanitize_external};
use crate::probe::{self, ProbeError, ProbeErrorKind, Progress};

// ---------------------------------------------------------------------------
// doctor
// ---------------------------------------------------------------------------

struct EndpointDef {
    id: &'static str,
    provider: &'static str,
    label: &'static str,
    host: &'static str,
    url: &'static str,
}

const PROVIDERS: &[(&str, &str)] = &[
    ("openai", "OpenAI / Codex"),
    ("anthropic", "Anthropic / Claude"),
    ("gemini", "Google Gemini"),
    ("cursor", "Cursor"),
    ("copilot", "GitHub Copilot"),
];

const ENDPOINTS: &[EndpointDef] = &[
    EndpointDef {
        id: "openai_models",
        provider: "openai",
        label: "OpenAI API",
        host: "api.openai.com",
        url: "https://api.openai.com/v1/models",
    },
    EndpointDef {
        id: "openai_codex",
        provider: "openai",
        label: weir_text!("Codex 后端", "Codex backend"),
        host: "chatgpt.com",
        url: "https://chatgpt.com/backend-api/codex/responses",
    },
    EndpointDef {
        id: "anthropic_messages",
        provider: "anthropic",
        label: "Anthropic API",
        host: "api.anthropic.com",
        url: "https://api.anthropic.com/v1/messages",
    },
    EndpointDef {
        id: "gemini_models",
        provider: "gemini",
        label: "Gemini API",
        host: "generativelanguage.googleapis.com",
        url: "https://generativelanguage.googleapis.com/v1beta/models?key=weir-probe-invalid",
    },
    EndpointDef {
        id: "cursor_api",
        provider: "cursor",
        label: "Cursor API",
        host: "api2.cursor.sh",
        url: "https://api2.cursor.sh/",
    },
    EndpointDef {
        id: "copilot_models",
        provider: "copilot",
        label: "GitHub Copilot API",
        host: "api.githubcopilot.com",
        url: "https://api.githubcopilot.com/models",
    },
];

const AUTH_HINT_KEYWORDS: &[&str] = &[
    "api key",
    "api_key",
    "unregistered callers",
    "missing required authorization",
    "missing bearer",
    "authentication",
    "credential",
];

/// Classifies an HTTP response into REACHABLE / RISK / HTTP_ERROR.
/// 403/429 is egress-IP risk unless the body clearly reports a missing/invalid
/// credential rather than a geo/bot block.
pub fn classify_http_status(status: u16, body: &str) -> (&'static str, String) {
    let lower = body.to_ascii_lowercase();
    match status {
        200..=399 => (
            "REACHABLE",
            format!(
                weir_text!("已到达（HTTP {status}）", "Reachable (HTTP {status})"),
                status = status
            ),
        ),
        403 | 429 => {
            let auth_hint = AUTH_HINT_KEYWORDS.iter().any(|k| lower.contains(k));
            if auth_hint {
                (
                    "REACHABLE",
                    format!(
                        weir_text!(
                            "已到达（HTTP {status}，鉴权/凭据问题而非 IP 风控）",
                            "Reachable (HTTP {status}; auth/credential issue, not IP risk control)"
                        ),
                        status = status
                    ),
                )
            } else {
                (
                    "RISK",
                    format!(
                        weir_text!(
                            "已到达但触发 HTTP {status} 出口 IP 风控/限流",
                            "Reachable but HTTP {status} egress IP risk/rate-limit triggered"
                        ),
                        status = status
                    ),
                )
            }
        }
        500..=599 => (
            "HTTP_ERROR",
            format!(
                weir_text!(
                    "目标服务端错误（HTTP {status}）",
                    "Target server error (HTTP {status})"
                ),
                status = status
            ),
        ),
        400 | 401 | 404 | 405 => (
            "REACHABLE",
            format!(
                weir_text!(
                    "已到达（HTTP {status}，仅缺少凭据或方法不符）",
                    "Reachable (HTTP {status}; only missing credentials or method mismatch)"
                ),
                status = status
            ),
        ),
        _ => (
            "REACHABLE",
            format!(
                weir_text!("已到达（HTTP {status}）", "Reachable (HTTP {status})"),
                status = status
            ),
        ),
    }
}

fn transport_status(err: &ProbeError) -> (&'static str, String) {
    match err.kind {
        ProbeErrorKind::Timeout => (
            "TIMEOUT",
            format!(
                weir_text!("网络超时（{} ms）", "Network timeout ({} ms)"),
                err.elapsed_ms
            ),
        ),
        ProbeErrorKind::Dns => (
            "BLOCKED",
            format!(
                weir_text!("DNS 解析失败（{}）", "DNS resolution failed ({})"),
                err.message
            ),
        ),
        ProbeErrorKind::FakeIp => (
            "BLOCKED",
            format!(
                weir_text!(
                    "DNS 被 Fake-IP 虚拟网卡拦截（{}）",
                    "DNS intercepted by a Fake-IP virtual adapter ({})"
                ),
                err.message
            ),
        ),
        ProbeErrorKind::Tls => (
            "BLOCKED",
            format!(
                weir_text!(
                    "TLS 握手失败/被阻断（{}）",
                    "TLS handshake failed/blocked ({})"
                ),
                err.message
            ),
        ),
        ProbeErrorKind::Connection => (
            "BLOCKED",
            format!(
                weir_text!("连接失败/被重置（{}）", "Connection failed/reset ({})"),
                err.message
            ),
        ),
        ProbeErrorKind::Proxy => (
            "BLOCKED",
            format!(
                weir_text!("本地代理不可用（{}）", "Local proxy unavailable ({})"),
                err.message
            ),
        ),
        ProbeErrorKind::Protocol | ProbeErrorKind::Other => (
            "BLOCKED",
            format!(
                weir_text!("网络错误（{}）", "Network error ({})"),
                err.message
            ),
        ),
    }
}

fn advice_for(status: &str) -> &'static str {
    match status {
        "RISK" => weir_text!(
            "出口 IP 被目标服务风控：建议在节点页切换到更纯净的落地节点（原生/住宅），或改用 TCP Reality 节点降低特征，并用 weir ai route --node <干净节点> 固定 AI 出口",
            "Egress IP is flagged by the target service: switch to a cleaner exit node (native/residential) on the Nodes page, or use a TCP Reality node to reduce fingerprinting, and pin the AI egress with weir ai route --node <clean-node>"
        ),
        "TIMEOUT" => weir_text!(
            "网络超时：检查节点存活、后台核心健康与 AI 分流规则（weir ai route --dry-run 预览、--apply 写入）",
            "Network timeout: check node availability, core health and AI routing rules (preview with weir ai route --dry-run, apply with --apply)"
        ),
        "BLOCKED" => weir_text!(
            "网络阻断/连接或 TLS 失败：确认节点可用，避免仅依赖系统代理的 UDP/QUIC 路径；可尝试切换节点或协议",
            "Network blocked / connection or TLS failure: verify the node is usable and do not rely only on the system-proxy UDP/QUIC path; try another node or protocol"
        ),
        "HTTP_ERROR" => weir_text!(
            "目标服务端返回 5xx：稍后重试或切换节点",
            "Target server returned 5xx: retry later or switch nodes"
        ),
        _ => "",
    }
}

fn provider_status(endpoint_statuses: &[&str]) -> &'static str {
    if endpoint_statuses.is_empty() {
        return "FAIL";
    }
    if endpoint_statuses.contains(&"RISK") {
        return "RISK";
    }
    let first = endpoint_statuses[0];
    if endpoint_statuses.iter().all(|s| *s == first) {
        return match first {
            "REACHABLE" => "REACHABLE",
            "TIMEOUT" => "TIMEOUT",
            "BLOCKED" => "BLOCKED",
            "HTTP_ERROR" => "HTTP_ERROR",
            _ => "DEGRADED",
        };
    }
    if endpoint_statuses.iter().all(|s| *s == "REACHABLE") {
        "REACHABLE"
    } else {
        "DEGRADED"
    }
}

fn body_snippet(body: &str) -> String {
    sanitize_external(body, 140)
}

fn bump_count(counts: &mut serde_json::Map<String, Value>, key: &str) {
    if let Some(n) = counts.get(key).and_then(Value::as_u64) {
        counts.insert(key.to_string(), json!(n + 1));
    }
}

pub fn doctor(home: &Path, args: &Value, progress_enabled: bool) -> Result<Value, AgentError> {
    if !args.is_object() {
        return Err(AgentError::new(
            "BAD_PARAM",
            "arguments must be a JSON object",
        ));
    }
    if let Some(key) = args.as_object().and_then(|map| map.keys().next()) {
        return Err(AgentError::new(
            "BAD_PARAM",
            format!("unknown argument: {}", sanitize_external(key, 32)),
        ));
    }
    let ctx = probe::runtime_context(home);
    let mut progress = Progress::new(progress_enabled, "ai.doctor");
    progress.emit(
        "session",
        "RUNNING",
        &format!(
            weir_text!(
                "开始 AI 端点体检：{} 个端点 · {}",
                "Starting AI endpoint check: {} endpoints · {}"
            ),
            ENDPOINTS.len(),
            if ctx.proxy_usable().is_some() {
                weir_text!("经本地混合代理", "via local mixed proxy")
            } else {
                weir_text!("核心离线，直连探测", "core offline, direct probe")
            }
        ),
    );
    let proxy = ctx.proxy_url.clone();
    let timeout_ms = 7_000u64;
    let results: Vec<Result<probe::HttpResult, ProbeError>> = thread::scope(|scope| {
        let handles: Vec<_> = ENDPOINTS
            .iter()
            .map(|def| {
                let url = def.url;
                let proxy = proxy.clone();
                scope.spawn(move || probe::http_probe(url, proxy.as_deref(), timeout_ms, 8 * 1024))
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| {
                handle.join().unwrap_or_else(|_| {
                    Err(ProbeError::new(
                        ProbeErrorKind::Other,
                        "probe thread panic",
                        0,
                    ))
                })
            })
            .collect()
    });

    let via_proxy = ctx.proxy_usable().is_some();
    let mut endpoints_json: Vec<Value> = Vec::new();
    let mut grouped: Vec<(&str, Vec<Value>)> =
        PROVIDERS.iter().map(|(id, _)| (*id, Vec::new())).collect();
    for (def, result) in ENDPOINTS.iter().zip(results.iter()) {
        let (status, detail, http_status, ttfb_ms, total_ms, snippet): (
            &'static str,
            String,
            Option<u16>,
            Option<u64>,
            Option<u64>,
            String,
        ) = match result {
            Ok(res) => {
                let (status, detail) = classify_http_status(res.status, &res.body);
                let snippet = if status == "RISK" {
                    body_snippet(&res.body)
                } else {
                    String::new()
                };
                (
                    status,
                    detail,
                    Some(res.status),
                    Some(res.ttfb_ms),
                    Some(res.total_ms),
                    snippet,
                )
            }
            Err(err) => {
                let (status, detail) = transport_status(err);
                (
                    status,
                    detail,
                    None,
                    Some(err.elapsed_ms),
                    Some(err.elapsed_ms),
                    String::new(),
                )
            }
        };
        let advice = advice_for(status);
        let entry = json!({
            "id": def.id,
            "provider": def.provider,
            "label": def.label,
            "host": def.host,
            "url": def.url,
            "via": if via_proxy { "proxy" } else { "direct" },
            "status": status,
            "http_status": http_status,
            "ttfb_ms": ttfb_ms,
            "total_ms": total_ms,
            "detail": sanitize_external(&detail, 200),
            "body_snippet": snippet,
            "advice": advice,
        });
        progress.emit(
            def.provider,
            status,
            &format!(
                "{} · {} · {}{}",
                def.label,
                sanitize_external(def.host, 64),
                sanitize_external(&detail, 120),
                ttfb_ms
                    .map(|ms| format!(" · {} ms", ms))
                    .unwrap_or_default()
            ),
        );
        if let Some((_, list)) = grouped.iter_mut().find(|(id, _)| *id == def.provider) {
            list.push(entry.clone());
        }
        endpoints_json.push(entry);
    }

    let mut providers_json: Vec<Value> = Vec::new();
    let mut counts = serde_json::Map::new();
    for key in [
        "reachable",
        "risk",
        "timeout",
        "blocked",
        "http_error",
        "degraded",
    ] {
        counts.insert(key.into(), json!(0u64));
    }
    for (id, label) in PROVIDERS {
        let entries: Vec<Value> = endpoints_json
            .iter()
            .filter(|e| e["provider"] == *id)
            .cloned()
            .collect();
        let statuses: Vec<&str> = entries
            .iter()
            .filter_map(|e| e["status"].as_str())
            .collect();
        let status = provider_status(&statuses);
        for status_item in &statuses {
            let key = match *status_item {
                "REACHABLE" => "reachable",
                "RISK" => "risk",
                "TIMEOUT" => "timeout",
                "BLOCKED" => "blocked",
                "HTTP_ERROR" => "http_error",
                _ => "degraded",
            };
            bump_count(&mut counts, key);
        }
        if status == "DEGRADED" {
            bump_count(&mut counts, "degraded");
        }
        let ttfb = entries.iter().filter_map(|e| e["ttfb_ms"].as_u64()).max();
        let http_status = entries.iter().find_map(|e| e["http_status"].as_u64());
        progress.emit(
            "providers",
            status,
            &format!(
                weir_text!(
                    "{label}：{status}（首包 {} ms）",
                    "{label}: {status} (first byte {} ms)"
                ),
                ttfb.map(|v| v.to_string())
                    .unwrap_or_else(|| "—".to_string()),
                label = label,
                status = status
            ),
        );
        providers_json.push(json!({
            "id": id,
            "label": label,
            "status": status,
            "ttfb_ms": ttfb,
            "http_status": http_status,
            "endpoints": entries,
        }));
    }

    let count = |key: &str| counts.get(key).and_then(Value::as_u64).unwrap_or(0);
    let reachable = count("reachable");
    let risk = count("risk");
    let timeout = count("timeout");
    let blocked = count("blocked");
    let http_error = count("http_error");
    let degraded = count("degraded");
    let total = endpoints_json.len() as u64;
    let (summary_status, headline) = if reachable == total && total > 0 {
        (
            "PASS",
            weir_text!(
                "全部 AI Agent 端点可达，未触发出口 IP 风控",
                "All AI agent endpoints are reachable with no egress IP risk control"
            ),
        )
    } else if reachable == 0 && risk == 0 {
        (
            "FAIL",
            weir_text!(
                "AI Agent 端点全部不可达（网络超时/阻断）",
                "All AI agent endpoints are unreachable (network timeout/blocked)"
            ),
        )
    } else if risk > 0 {
        (
            "WARN",
            weir_text!(
                "部分端点已到达但触发 403/429 出口 IP 风控",
                "Some endpoints are reachable but hit 403/429 egress IP risk control"
            ),
        )
    } else {
        (
            "WARN",
            weir_text!(
                "部分端点存在超时/阻断/异常，其余可达",
                "Some endpoints timed out/were blocked/failed; the rest are reachable"
            ),
        )
    };
    let mut advice: Vec<String> = Vec::new();
    if risk > 0 {
        advice.push(
            weir_text!(
                "已到达但触发 403/429 出口 IP 风控：建议换用更纯净的落地节点（原生/住宅），或改用 TCP Reality 节点降低特征，并用 weir ai route --node <干净节点> 固定 AI 出口",
                "Reachable but hit 403/429 egress IP risk control: switch to a cleaner exit node (native/residential), or use a TCP Reality node to reduce fingerprinting, and pin the AI egress with weir ai route --node <clean-node>"
            )
            .to_string(),
        );
    }
    if timeout > 0 || blocked > 0 {
        advice.push(
            weir_text!(
                "网络超时/阻断：检查节点存活、后台核心健康与 AI 分流规则（weir ai route --dry-run 预览、--apply 写入），避免仅依赖系统代理的 UDP/QUIC 路径",
                "Network timeout/blocked: check node availability, core health and AI routing rules (preview with weir ai route --dry-run, apply with --apply); avoid relying only on the system-proxy UDP/QUIC path"
            )
            .to_string(),
        );
    }
    if http_error > 0 {
        advice.push(
            weir_text!(
                "目标服务端返回 5xx：稍后重试或切换节点",
                "Target server returned 5xx: retry later or switch nodes"
            )
            .to_string(),
        );
    }
    if degraded > 0 {
        advice.push(
            weir_text!(
                "同一提供方的多个端点结果不一致：请结合逐端点明细定位（可能为局部节点波动）",
                "Endpoints of the same provider reported inconsistent results: inspect the per-endpoint details (possibly local node jitter)"
            )
            .to_string(),
        );
    }
    if advice.is_empty() {
        advice.push(
            weir_text!(
                "所有 AI 端点可达：可运行 weir ai route --dry-run 预览 AI 分流规则，或用 weir ai bind --dry-run 预览本地集成",
                "All AI endpoints are reachable: run weir ai route --dry-run to preview AI routing rules, or weir ai bind --dry-run to preview local integration"
            )
            .to_string(),
        );
    }
    if !ctx.supervisor_online {
        advice.push(
            weir_text!(
                "后台核心离线：当前为直连探测，请在 Weir 启动后复检以获得经代理的真实结论",
                "Core is offline: this was a direct probe; re-run after starting Weir for an accurate proxied result"
            )
            .to_string(),
        );
    }

    let mut data = json!({
        "schema": 1,
        "kind": "ai.doctor",
        "generated_at": probe::now_string(),
        "context": {
            "proxy": ctx.proxy_url.clone(),
            "takeover": ctx.takeover,
            "mode": sanitize_external(&ctx.mode, 24),
            "core_healthy": ctx.core_running && ctx.healthy,
            "via": if via_proxy { "proxy" } else { "direct" },
        },
        "providers": providers_json,
        "endpoints": endpoints_json,
        "summary": {
            "status": summary_status,
            "counts": {
                "reachable": reachable,
                "risk": risk,
                "timeout": timeout,
                "blocked": blocked,
                "http_error": http_error,
                "degraded": degraded,
            },
            "headline": headline,
            "advice": advice,
        },
        "saved_report": Value::Null,
    });
    let saved = probe::write_redacted_report(home, "audit", "weir-ai-doctor", &data);
    if let Some(map) = data.as_object_mut() {
        map.insert(
            "saved_report".into(),
            saved.map(Value::String).unwrap_or(Value::Null),
        );
    }
    probe::append_log_line(
        home,
        "ai.log",
        &format!(
            "ai.doctor status={} reachable={reachable} risk={risk} timeout={timeout} blocked={blocked}",
            summary_status
        ),
    );
    progress.emit(
        "session",
        summary_status,
        &format!(
            weir_text!(
                "{headline}（可达 {reachable} / 风控 {risk} / 超时 {timeout} / 阻断 {blocked} / 其他 {http_error}）",
                "{headline} (reachable {reachable} / risk {risk} / timeout {timeout} / blocked {blocked} / other {http_error})"
            ),
            headline = headline,
            reachable = reachable,
            risk = risk,
            timeout = timeout,
            blocked = blocked,
            http_error = http_error
        ),
    );
    Ok(data)
}

// ---------------------------------------------------------------------------
// route
// ---------------------------------------------------------------------------

/// Compact set of mainstream AI domains routed to the chosen clean egress.
pub const AI_DOMAIN_SUFFIXES: &[&str] = &[
    "openai.com",
    "chatgpt.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "anthropic.com",
    "claude.ai",
    "claude.com",
    "claudeusercontent.com",
    "generativelanguage.googleapis.com",
    "aistudio.google.com",
    "gemini.google.com",
    "deepmind.com",
    "cursor.com",
    "cursor.sh",
    "cursorusercontent.com",
    "githubcopilot.com",
    "copilot-proxy.githubusercontent.com",
];

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct RouteState {
    schema: u32,
    target: String,
    managed_rules: Vec<String>,
    previous_rules: Option<Vec<String>>,
    applied_rules: Vec<String>,
    applied_at: String,
}

fn route_state_path(home: &Path) -> std::path::PathBuf {
    RuntimePaths::new(home)
        .home
        .join("ai")
        .join("route-state.json")
}

fn clean_target(raw: &str) -> Result<String, AgentError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 128 {
        return Err(AgentError::new(
            "BAD_PARAM",
            "target name must be 1..=128 characters",
        ));
    }
    if trimmed
        .chars()
        .any(|c| c == ',' || c == '\n' || c == '\r' || c.is_control())
    {
        return Err(AgentError::new(
            "BAD_PARAM",
            "target name must not contain commas or control characters",
        ));
    }
    Ok(trimmed.to_string())
}

fn arg_str(args: &Value, key: &str) -> Result<Option<String>, AgentError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(AgentError::new(
            "BAD_PARAM",
            format!("{key} must be a string"),
        )),
    }
}

fn arg_bool(args: &Value, key: &str) -> Result<bool, AgentError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => Err(AgentError::new(
            "BAD_PARAM",
            format!("{key} must be a boolean"),
        )),
    }
}

fn arg_u64(args: &Value, key: &str) -> Result<Option<u64>, AgentError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value.as_u64().map(Some).ok_or_else(|| {
            AgentError::new("BAD_PARAM", format!("{key} must be a non-negative integer"))
        }),
    }
}

fn current_rules(override_value: &Value) -> Result<(Vec<String>, bool), AgentError> {
    match override_value.get("rules") {
        None | Some(Value::Null) => Ok((Vec::new(), false)),
        Some(Value::Array(items)) => {
            let mut rules = Vec::with_capacity(items.len());
            for item in items {
                let Some(text) = item.as_str() else {
                    return Err(AgentError::new(
                        "CONFIG_REJECTED",
                        "runtime/override.json rules must be an array of strings",
                    ));
                };
                rules.push(text.to_string());
            }
            Ok((rules, true))
        }
        Some(Value::Object(_)) => Err(AgentError::new(
            "CONFIG_FORMAT",
            "runtime/override.json uses structured rules slots; ai route manages only the legacy flat rules array (add AI rules with `weir rule add --pos prepend` instead)",
        )),
        Some(_) => Err(AgentError::new(
            "CONFIG_REJECTED",
            "runtime/override.json rules must be an array of strings",
        )),
    }
}

fn patch_rules(
    home: &Path,
    source: Source,
    partial: Value,
    dry_run: bool,
    if_revision: Option<u64>,
) -> Result<Value, AgentError> {
    let mut params = serde_json::Map::new();
    params.insert("partial".into(), partial);
    params.insert("dry_run".into(), json!(dry_run));
    if let Some(rev) = if_revision {
        params.insert("if_revision".into(), json!(rev));
    }
    agent::execute(
        home,
        source,
        "config",
        Some("patch"),
        &Value::Object(params),
    )
}

pub fn route(
    home: &Path,
    source: Source,
    args: &Value,
    progress_enabled: bool,
) -> Result<Value, AgentError> {
    let Some(map) = args.as_object() else {
        return Err(AgentError::new(
            "BAD_PARAM",
            "arguments must be a JSON object",
        ));
    };
    for key in map.keys() {
        if !matches!(
            key.as_str(),
            "group" | "node" | "dry_run" | "apply" | "reset" | "if_revision"
        ) {
            return Err(AgentError::new(
                "BAD_PARAM",
                format!("unknown argument: {}", sanitize_external(key, 32)),
            ));
        }
    }
    let group = arg_str(args, "group")?;
    let node = arg_str(args, "node")?;
    let dry_run_flag = arg_bool(args, "dry_run")?;
    let apply = arg_bool(args, "apply")?;
    let reset = arg_bool(args, "reset")?;
    let if_revision = arg_u64(args, "if_revision")?;
    if dry_run_flag && apply {
        return Err(AgentError::new(
            "BAD_PARAM",
            "--dry-run and --apply are mutually exclusive",
        ));
    }
    if group.is_some() && node.is_some() {
        return Err(AgentError::new(
            "BAD_PARAM",
            "--group and --node are mutually exclusive",
        ));
    }
    if reset && (group.is_some() || node.is_some()) {
        return Err(AgentError::new(
            "BAD_PARAM",
            "--reset cannot be combined with --group/--node",
        ));
    }
    let dry_run = !apply;
    if apply {
        agent::require_full_gate(home)?;
    }
    let paths = RuntimePaths::new(home);
    if paths.active_override() != paths.override_json {
        return Err(AgentError::new(
            "CONFIG_FORMAT",
            "active override is not runtime/override.json; ai route only manages override.json",
        ));
    }
    let Some(snapshot) = probe::snapshot_if_online(home) else {
        return Err(AgentError::new(
            "SUPERVISOR_OFFLINE",
            "Weir supervisor is offline; start Weir or `weir supervise` first.",
        ));
    };
    let raw = fs::read_to_string(&paths.override_json).map_err(|err| {
        AgentError::new(
            "CONFIG_REJECTED",
            format!("cannot read runtime/override.json: {err}"),
        )
    })?;
    let override_value: Value = serde_json::from_str(&raw).map_err(|err| {
        AgentError::new(
            "CONFIG_REJECTED",
            format!(
                "runtime/override.json is not valid JSON: {}",
                sanitize_external(&err.to_string(), 120)
            ),
        )
    })?;
    if !override_value.is_object() {
        return Err(AgentError::new(
            "CONFIG_REJECTED",
            "runtime/override.json must be a JSON object",
        ));
    }
    let (current, had_rules) = current_rules(&override_value)?;
    let mut progress = Progress::new(progress_enabled, "ai.route");
    let action = if reset { "reset" } else { "apply" };
    progress.emit(
        "session",
        "RUNNING",
        &format!(
            weir_text!(
                "AI 分流规则 {}：{} · override.json",
                "AI routing rules {}: {} · override.json"
            ),
            if reset {
                weir_text!("恢复", "restore")
            } else {
                weir_text!("写入", "write")
            },
            if dry_run {
                weir_text!("dry-run 预览", "dry-run preview")
            } else {
                weir_text!("apply 落盘", "apply to disk")
            }
        ),
    );

    let state_path = route_state_path(home);
    let existing_state: Option<RouteState> = fs::read_to_string(&state_path)
        .ok()
        .and_then(|text| serde_json::from_str::<RouteState>(&text).ok());

    let (target, managed_rules, candidate_rules_for_output, previous_rules, partial, note): (
        String,
        Vec<String>,
        Value,
        Option<Vec<String>>,
        Value,
        String,
    ) = if reset {
        let Some(state) = existing_state.clone() else {
            return Err(AgentError::new(
                "NOT_FOUND",
                "no managed AI route found (runtime\\ai\\route-state.json missing)",
            ));
        };
        let remaining: Vec<String> = current
            .iter()
            .filter(|rule| !state.managed_rules.iter().any(|m| m == *rule))
            .cloned()
            .collect();
        let partial = if state.previous_rules.is_some() && current == state.applied_rules {
            json!({ "rules": state.previous_rules.clone() })
        } else if remaining.is_empty() && state.previous_rules.is_none() {
            json!({ "rules": null })
        } else {
            json!({ "rules": remaining.clone() })
        };
        let resulting = match &partial["rules"] {
            Value::Array(items) => Value::Array(items.clone()),
            Value::Null => Value::Null,
            other => other.clone(),
        };
        (
            state.target.clone(),
            Vec::new(),
            resulting,
            state.previous_rules.clone(),
            partial,
            weir_text!(
                "恢复应用 AI 分流规则之前的 rules（原无 rules 则删除该键）；经受保护字段锁定与 mihomo -t 沙箱预检",
                "Restore the rules from before AI routing was applied (drop the key if there were none); guarded by protected-field lock and mihomo -t sandbox preflight"
            )
            .to_string(),
        )
    } else {
        let target = if let Some(group_name) = group {
            let clean = clean_target(&group_name)?;
            let known = snapshot.data.groups.iter().any(|g| g.name == clean)
                || snapshot.data.groups.iter().any(|g| g.name == clean)
                || snapshot.data.proxies.iter().any(|p| p.name == clean);
            if !known {
                return Err(AgentError::new(
                    "NODE_NOT_FOUND",
                    format!(
                        "group not found in current snapshot: {}",
                        sanitize_external(&clean, 64)
                    ),
                ));
            }
            clean
        } else if let Some(node_name) = node {
            let clean = clean_target(&node_name)?;
            if !snapshot.data.proxies.iter().any(|p| p.name == clean) {
                return Err(AgentError::new(
                    "NODE_NOT_FOUND",
                    format!(
                        "node not found in current snapshot: {}",
                        sanitize_external(&clean, 64)
                    ),
                ));
            }
            clean
        } else {
            let active = snapshot
                .data
                .proxies
                .iter()
                .find(|p| p.active)
                .map(|p| p.name.clone())
                .or_else(|| {
                    snapshot
                        .data
                        .groups
                        .first()
                        .filter(|g| !g.now.is_empty())
                        .map(|g| g.now.clone())
                });
            let Some(active) = active else {
                return Err(AgentError::new(
                    "NO_PROXIES",
                    "no active node is available; pass --group or --node explicitly",
                ));
            };
            clean_target(&active)?
        };
        let managed: Vec<String> = AI_DOMAIN_SUFFIXES
            .iter()
            .map(|suffix| format!("DOMAIN-SUFFIX,{suffix},{target}"))
            .collect();
        let old_managed: Vec<String> = existing_state
            .as_ref()
            .map(|s| s.managed_rules.clone())
            .unwrap_or_default();
        let base: Vec<String> = current
            .iter()
            .filter(|rule| !old_managed.iter().any(|m| m == *rule))
            .cloned()
            .collect();
        let mut candidate = managed.clone();
        candidate.extend(base);
        let previous_rules = match &existing_state {
            Some(state) => state.previous_rules.clone(),
            None => had_rules.then(|| current.clone()),
        };
        let note = format!(
            weir_text!(
                "已把 {} 条 AI 域名规则写入 runtime/override.json 的 rules 并指向 {}；经受保护字段锁定 + mihomo -t 沙箱预检 + 失败拒载",
                "Wrote {} AI domain rules to rules in runtime/override.json pointing to {}; guarded by protected-field lock + mihomo -t sandbox preflight + reject on failure"
            ),
            candidate
                .len()
                .saturating_sub(current.len())
                .max(managed.len()),
            sanitize_external(&target, 64)
        );
        (
            target.clone(),
            managed,
            json!(candidate),
            previous_rules,
            json!({ "rules": candidate }),
            note,
        )
    };

    progress.emit(
        "validate",
        "RUNNING",
        weir_text!(
            "调用 L1 config_patch（受保护字段锁定 + mihomo -t 预检）…",
            "Calling L1 config_patch (protected-field lock + mihomo -t preflight)…"
        ),
    );
    let patch = patch_rules(home, source, partial, dry_run, if_revision)?;
    let changed = patch
        .get("changed")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let valid = patch.get("valid").and_then(Value::as_bool).unwrap_or(false);
    let applied = patch
        .get("applied")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let preflight = patch.get("preflight").cloned().unwrap_or(Value::Null);
    let diff = patch.get("diff").cloned().unwrap_or(Value::Null);
    let revision = patch.get("revision").cloned().unwrap_or(json!(0));

    if !dry_run {
        if reset {
            let _ = fs::remove_file(&state_path);
        } else {
            if let Some(dir) = state_path.parent() {
                let _ = fs::create_dir_all(dir);
            }
            let final_rules: Vec<String> = candidate_rules_for_output
                .as_array()
                .map(|items| {
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let state = RouteState {
                schema: 1,
                target: target.clone(),
                managed_rules: managed_rules.clone(),
                previous_rules: previous_rules.clone(),
                applied_rules: final_rules,
                applied_at: probe::now_string(),
            };
            match serde_json::to_string_pretty(&state) {
                Ok(text) => {
                    if let Err(err) =
                        weir_contract::write_bytes_atomic(&state_path, text.as_bytes())
                    {
                        probe::append_log_line(
                            home,
                            "ai.log",
                            &format!("ai.state_write_failed err={err}"),
                        );
                    }
                }
                Err(err) => {
                    probe::append_log_line(
                        home,
                        "ai.log",
                        &format!("ai.state_encode_failed err={err}"),
                    );
                }
            }
        }
    }
    let status = if valid { "PASS" } else { "FAIL" };
    progress.emit(
        "route",
        status,
        &format!(
            "action={} target={} changed={} valid={} applied={}",
            action,
            sanitize_external(&target, 64),
            changed,
            valid,
            applied
        ),
    );
    probe::append_log_line(
        home,
        "ai.log",
        &format!(
            "ai.route action={action} target={} dry_run={dry_run} changed={changed} applied={applied} revision={revision}",
            sanitize_external(&target, 64)
        ),
    );
    progress.emit(
        "session",
        if valid { "DONE" } else { "FAIL" },
        if dry_run {
            weir_text!(
                "dry-run 完成：未写入 override.json",
                "dry-run finished: override.json was not written"
            )
        } else if applied || !changed {
            weir_text!(
                "AI 分流规则已生效（mihomo -t 预检通过）",
                "AI routing rules are active (mihomo -t preflight passed)"
            )
        } else {
            weir_text!("规则未变更", "Rules unchanged")
        },
    );
    Ok(json!({
        "schema": 1,
        "kind": "ai.route",
        "action": action,
        "dry_run": dry_run,
        "target": target,
        "managed_rules": managed_rules,
        "rules": candidate_rules_for_output,
        "changed": changed,
        "valid": valid,
        "applied": applied,
        "preflight": preflight,
        "diff": diff,
        "revision": revision,
        "note": note,
    }))
}

pub fn bind(
    home: &Path,
    source: Source,
    args: &Value,
    progress_enabled: bool,
) -> Result<Value, AgentError> {
    crate::ai_bind::bind(home, source, args, progress_enabled)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_distinguishes_auth_from_ip_risk() {
        let (status, detail) = classify_http_status(
            401,
            r#"{"error":{"message":"Missing bearer authentication"}}"#,
        );
        assert_eq!(status, "REACHABLE");
        assert!(detail.contains("401"));

        let (status, detail) = classify_http_status(
            403,
            r#"{"error":{"message":"Country, region, or territory not supported"}}"#,
        );
        assert_eq!(status, "RISK");
        assert!(detail.contains(weir_text!("风控", "risk")));

        let (status, _) = classify_http_status(429, "Too Many Requests");
        assert_eq!(status, "RISK");

        let (status, _) = classify_http_status(
            403,
            r#"{"error":{"message":"API key not valid. Please pass a valid API key."}}"#,
        );
        assert_eq!(status, "REACHABLE");

        let (status, detail) = classify_http_status(405, "Method Not Allowed");
        assert_eq!(status, "REACHABLE");
        assert!(detail.contains("405"));
        assert_eq!(classify_http_status(502, "bad gateway").0, "HTTP_ERROR");
    }

    #[test]
    fn provider_status_aggregation_prefers_risk_then_degraded() {
        assert_eq!(provider_status(&["REACHABLE", "REACHABLE"]), "REACHABLE");
        assert_eq!(provider_status(&["REACHABLE", "RISK"]), "RISK");
        assert_eq!(provider_status(&["REACHABLE", "TIMEOUT"]), "DEGRADED");
        assert_eq!(provider_status(&["TIMEOUT", "TIMEOUT"]), "TIMEOUT");
        assert_eq!(provider_status(&["BLOCKED", "BLOCKED"]), "BLOCKED");
        assert_eq!(provider_status(&["REACHABLE", "HTTP_ERROR"]), "DEGRADED");
    }

    #[test]
    fn ai_rules_cover_required_domains() {
        let rules: Vec<String> = AI_DOMAIN_SUFFIXES
            .iter()
            .map(|s| format!("DOMAIN-SUFFIX,{s},node"))
            .collect();
        for needle in [
            "openai.com",
            "chatgpt.com",
            "anthropic.com",
            "claude.ai",
            "generativelanguage.googleapis.com",
            "cursor.com",
            "githubcopilot.com",
        ] {
            assert!(
                rules.iter().any(|r| r.contains(&format!(",{needle},"))),
                "missing {needle}"
            );
        }
        assert_eq!(AI_DOMAIN_SUFFIXES.len(), 17);
    }

    #[test]
    fn clean_target_rejects_rule_injection() {
        assert!(clean_target("Tokyo-15").is_ok());
        assert!(clean_target("a,DIRECT").is_err());
        assert!(clean_target("").is_err());
        assert!(clean_target("bad\nname").is_err());
    }

    #[test]
    fn transport_status_separates_timeout_from_block() {
        let timeout = ProbeError::new(ProbeErrorKind::Timeout, "timed out", 4500);
        assert_eq!(transport_status(&timeout).0, "TIMEOUT");
        let dns = ProbeError::new(ProbeErrorKind::Dns, "dns failed", 120);
        assert_eq!(transport_status(&dns).0, "BLOCKED");
        let tls = ProbeError::new(ProbeErrorKind::Tls, "handshake", 300);
        assert_eq!(transport_status(&tls).0, "BLOCKED");
    }
}
