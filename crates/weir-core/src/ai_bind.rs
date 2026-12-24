//! `weir ai bind` — generate or safely update local proxy + `weir mcp` configs
//! for mainstream AI agents, with mandatory NO_PROXY injection, managed
//! backups and byte-exact `--unbind`. `--config-root` redirects every path
//! (including the backup area) into an isolated sandbox directory.

use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use weir_contract::{RuntimePaths, weir_text};

use crate::agent::{self, AgentError, Source, sanitize_external};
use crate::probe::{self, Progress};

pub const NO_PROXY_LIST: &str = "127.0.0.1,localhost,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16";
pub const TARGETS: [(&str, &str); 5] = [
    ("codex", "Codex"),
    ("claude", "Claude Code"),
    ("cursor", "Cursor"),
    ("gemini", "Gemini"),
    ("terminal", weir_text!("终端代理", "Terminal proxy")),
];
const BLOCK_START: &str = "# >>> weir-ai-bind >>>";
const BLOCK_END: &str = "# <<< weir-ai-bind <<<";

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ManifestFileEntry {
    target: String,
    path: String,
    existed: bool,
    backup: Option<String>,
    sha256_before: Option<String>,
    sha256_after: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BindManifest {
    schema: u32,
    bound_at: String,
    config_root: String,
    proxy: String,
    no_proxy: String,
    targets: Vec<String>,
    files: Vec<ManifestFileEntry>,
}

struct BuildCtx {
    exe: String,
    proxy: String,
    with_mcp: bool,
}

#[derive(Clone)]
struct PlannedFile {
    target: &'static str,
    rel: String,
    path: PathBuf,
    existed: bool,
    action: &'static str,
    before: Vec<u8>,
    after: Vec<u8>,
    diff: String,
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn bad(message: impl Into<String>) -> AgentError {
    AgentError::new("BAD_PARAM", message)
}

fn arg_str(args: &Value, key: &str) -> Result<Option<String>, AgentError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(bad(format!("{key} must be a string"))),
    }
}

fn arg_bool(args: &Value, key: &str) -> Result<bool, AgentError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => Err(bad(format!("{key} must be a boolean"))),
    }
}

fn parse_targets(raw: Option<&Value>) -> Result<Vec<&'static str>, AgentError> {
    let mut names: Vec<String> = match raw {
        None | Some(Value::Null) => TARGETS.iter().map(|(id, _)| id.to_string()).collect(),
        Some(Value::String(text)) => text
            .split(',')
            .map(|part| part.trim().to_ascii_lowercase())
            .filter(|part| !part.is_empty())
            .collect(),
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .map(|part| part.trim().to_ascii_lowercase())
            .filter(|part| !part.is_empty())
            .collect(),
        Some(_) => return Err(bad("targets must be a comma-separated string")),
    };
    if names.is_empty() {
        return Err(bad(
            "targets must select at least one of codex,claude,cursor,gemini,terminal",
        ));
    }
    for name in &names {
        if !TARGETS.iter().any(|(id, _)| id == name) {
            return Err(bad(format!(
                "unknown target: {} (expected codex,claude,cursor,gemini,terminal)",
                sanitize_external(name, 32)
            )));
        }
    }
    names.sort();
    names.dedup();
    Ok(TARGETS
        .iter()
        .filter(|(id, _)| names.iter().any(|n| n == id))
        .map(|(id, _)| *id)
        .collect())
}

fn proxy_env_pairs(proxy: &str) -> [(&'static str, String); 5] {
    [
        ("HTTP_PROXY", proxy.to_string()),
        ("HTTPS_PROXY", proxy.to_string()),
        ("ALL_PROXY", proxy.to_string()),
        ("NO_PROXY", NO_PROXY_LIST.to_string()),
        ("no_proxy", NO_PROXY_LIST.to_string()),
    ]
}

fn env_file_content(proxy: &str, header: &str) -> String {
    format!(
        "# {header}\nHTTP_PROXY={proxy}\nHTTPS_PROXY={proxy}\nALL_PROXY={proxy}\nNO_PROXY={NO_PROXY_LIST}\nno_proxy={NO_PROXY_LIST}\n"
    )
}

fn ps1_file_content(proxy: &str) -> String {
    format!(
        "# Weir AI bind: PowerShell proxy env (dot-source this file)\n$env:HTTP_PROXY = \"{proxy}\"\n$env:HTTPS_PROXY = \"{proxy}\"\n$env:ALL_PROXY = \"{proxy}\"\n$env:NO_PROXY = \"{NO_PROXY_LIST}\"\n$env:no_proxy = \"{NO_PROXY_LIST}\"\n"
    )
}

fn toml_escape(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

fn mcp_entry(exe: &str, proxy: &str) -> Value {
    let mut env = Map::new();
    for (key, value) in proxy_env_pairs(proxy) {
        env.insert(key.to_string(), Value::String(value));
    }
    json!({
        "command": exe,
        "args": ["mcp"],
        "env": Value::Object(env),
    })
}

fn codex_block(ctx: &BuildCtx) -> String {
    let mut lines = vec![
        BLOCK_START.to_string(),
        "# managed by `weir ai bind`; restore with `weir ai unbind --apply`".to_string(),
        "[mcp_servers.weir]".to_string(),
        format!("command = \"{}\"", toml_escape(&ctx.exe)),
        "args = [\"mcp\"]".to_string(),
        "[mcp_servers.weir.env]".to_string(),
    ];
    for (key, value) in proxy_env_pairs(&ctx.proxy) {
        lines.push(format!("{key} = \"{}\"", toml_escape(&value)));
    }
    lines.push(BLOCK_END.to_string());
    lines.join("\n")
}

fn merge_marker_block(existing: Option<&str>, block: &str) -> String {
    match existing {
        Some(text) if text.contains(BLOCK_START) && text.contains(BLOCK_END) => {
            let start = text.find(BLOCK_START).unwrap_or(0);
            let end_marker = text.find(BLOCK_END).unwrap_or(text.len());
            let end = (end_marker + BLOCK_END.len()).min(text.len());
            let mut out = String::new();
            out.push_str(&text[..start]);
            out.push_str(block);
            out.push_str(&text[end..]);
            out
        }
        Some(text) if !text.trim().is_empty() => {
            let mut out = text.trim_end().to_string();
            out.push_str("\n\n");
            out.push_str(block);
            out.push('\n');
            out
        }
        _ => format!("{block}\n"),
    }
}

fn merge_json_file(
    existing: Option<&[u8]>,
    rel: &str,
    mutate: impl FnOnce(&mut Map<String, Value>),
) -> Result<String, AgentError> {
    let mut map: Map<String, Value> = match existing {
        None => Map::new(),
        Some(bytes) => {
            let text = String::from_utf8_lossy(bytes);
            if text.trim().is_empty() {
                Map::new()
            } else {
                match serde_json::from_str::<Value>(text.trim_start_matches('\u{feff}')) {
                    Ok(Value::Object(obj)) => obj,
                    Ok(_) => {
                        return Err(AgentError::new(
                            "AI_BIND_FAILED",
                            format!(
                                weir_text!(
                                    "{rel} 顶层不是 JSON 对象，已拒载且未写入任何文件",
                                    "{rel} top-level value is not a JSON object; rejected without writing any file"
                                ),
                                rel = rel
                            ),
                        ));
                    }
                    Err(err) => {
                        return Err(AgentError::new(
                            "AI_BIND_FAILED",
                            format!(
                                weir_text!(
                                    "{rel} 不是合法 JSON（{}），已拒载且未写入任何文件",
                                    "{rel} is not valid JSON ({}); rejected without writing any file"
                                ),
                                sanitize_external(&err.to_string(), 80),
                                rel = rel
                            ),
                        ));
                    }
                }
            }
        }
    };
    mutate(&mut map);
    let mut text = serde_json::to_string_pretty(&Value::Object(map))
        .map_err(|err| AgentError::new("INTERNAL", err.to_string()))?;
    text.push('\n');
    Ok(text)
}

fn ensure_object_child<'a>(
    map: &'a mut Map<String, Value>,
    key: &str,
) -> &'a mut Map<String, Value> {
    let slot = map
        .entry(key.to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if !slot.is_object() {
        *slot = Value::Object(Map::new());
    }
    slot.as_object_mut().expect("object inserted above")
}

fn inject_env(map: &mut Map<String, Value>, proxy: &str) {
    let env = ensure_object_child(map, "env");
    for (key, value) in proxy_env_pairs(proxy) {
        env.insert(key.to_string(), Value::String(value));
    }
}

fn inject_mcp(map: &mut Map<String, Value>, entry: &Value) {
    let servers = ensure_object_child(map, "mcpServers");
    servers.insert("weir".to_string(), entry.clone());
}

fn read_existing(path: &Path, rel: &str) -> Result<Option<Vec<u8>>, AgentError> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(AgentError::new(
            "AI_BIND_FAILED",
            format!(
                weir_text!("无法读取 {rel}: {}", "Cannot read {rel}: {}"),
                sanitize_external(&err.to_string(), 120),
                rel = rel
            ),
        )),
    }
}

fn push_plan(
    plans: &mut Vec<PlannedFile>,
    target: &'static str,
    root: &Path,
    rel: &str,
    after: String,
) -> Result<(), AgentError> {
    let path = root.join(rel);
    let before = read_existing(&path, rel)?.unwrap_or_default();
    let existed = path.exists();
    let after_bytes = after.into_bytes();
    let action = if !existed {
        "create"
    } else if before == after_bytes {
        "unchanged"
    } else {
        "update"
    };
    let diff = if before == after_bytes {
        String::new()
    } else {
        line_diff(
            &String::from_utf8_lossy(&before),
            &String::from_utf8_lossy(&after_bytes),
        )
    };
    plans.push(PlannedFile {
        target,
        rel: rel.to_string(),
        path,
        existed,
        action,
        before,
        after: after_bytes,
        diff,
    });
    Ok(())
}

fn plan_target(
    target: &'static str,
    root: &Path,
    ctx: &BuildCtx,
) -> Result<Vec<PlannedFile>, AgentError> {
    let mut plans = Vec::new();
    match target {
        "codex" => {
            if ctx.with_mcp {
                let rel = ".codex/config.toml";
                let existing = read_existing(&root.join(rel), rel)?;
                let text = existing
                    .as_ref()
                    .map(|b| String::from_utf8_lossy(b).to_string());
                let after = merge_marker_block(text.as_deref(), &codex_block(ctx));
                push_plan(&mut plans, target, root, rel, after)?;
            }
            push_plan(
                &mut plans,
                target,
                root,
                ".codex/weir-proxy.env",
                env_file_content(&ctx.proxy, "Weir AI bind: Codex proxy env"),
            )?;
        }
        "claude" => {
            let rel = ".claude/settings.json";
            let existing = read_existing(&root.join(rel), rel)?;
            let after = merge_json_file(existing.as_deref(), rel, |map| {
                inject_env(map, &ctx.proxy);
            })?;
            push_plan(&mut plans, target, root, rel, after)?;
            if ctx.with_mcp {
                let rel = ".claude.json";
                let existing = read_existing(&root.join(rel), rel)?;
                let entry = mcp_entry(&ctx.exe, &ctx.proxy);
                let after = merge_json_file(existing.as_deref(), rel, |map| {
                    inject_mcp(map, &entry);
                })?;
                push_plan(&mut plans, target, root, rel, after)?;
            }
        }
        "cursor" => {
            push_plan(
                &mut plans,
                target,
                root,
                ".cursor/weir-proxy.env",
                env_file_content(&ctx.proxy, "Weir AI bind: Cursor proxy env"),
            )?;
            if ctx.with_mcp {
                let rel = ".cursor/mcp.json";
                let existing = read_existing(&root.join(rel), rel)?;
                let entry = mcp_entry(&ctx.exe, &ctx.proxy);
                let after = merge_json_file(existing.as_deref(), rel, |map| {
                    inject_mcp(map, &entry);
                })?;
                push_plan(&mut plans, target, root, rel, after)?;
            }
        }
        "gemini" => {
            let rel = ".gemini/settings.json";
            let existing = read_existing(&root.join(rel), rel)?;
            let entry = mcp_entry(&ctx.exe, &ctx.proxy);
            let after = merge_json_file(existing.as_deref(), rel, |map| {
                inject_env(map, &ctx.proxy);
                if ctx.with_mcp {
                    inject_mcp(map, &entry);
                }
            })?;
            push_plan(&mut plans, target, root, rel, after)?;
        }
        _ => {
            push_plan(
                &mut plans,
                target,
                root,
                ".weir/proxy.env",
                env_file_content(&ctx.proxy, "Weir AI bind: terminal proxy env"),
            )?;
            push_plan(
                &mut plans,
                target,
                root,
                ".weir/proxy-env.ps1",
                ps1_file_content(&ctx.proxy),
            )?;
        }
    }
    Ok(plans)
}

fn line_diff(before: &str, after: &str) -> String {
    if before == after {
        return String::new();
    }
    let a: Vec<&str> = before.lines().collect();
    let b: Vec<&str> = after.lines().collect();
    let mut prefix = 0usize;
    while prefix < a.len() && prefix < b.len() && a[prefix] == b[prefix] {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while suffix < a.len() - prefix
        && suffix < b.len() - prefix
        && a[a.len() - 1 - suffix] == b[b.len() - 1 - suffix]
    {
        suffix += 1;
    }
    let am = &a[prefix..a.len() - suffix];
    let bm = &b[prefix..b.len() - suffix];
    let mut ops: Vec<(char, String)> = Vec::new();
    for line in &a[..prefix] {
        ops.push((' ', line.to_string()));
    }
    if am.len().saturating_mul(bm.len()) > 160_000 {
        for line in am {
            ops.push(('-', line.to_string()));
        }
        for line in bm {
            ops.push(('+', line.to_string()));
        }
    } else {
        let n = am.len();
        let m = bm.len();
        let mut dp = vec![vec![0u32; m + 1]; n + 1];
        for i in (0..n).rev() {
            for j in (0..m).rev() {
                dp[i][j] = if am[i] == bm[j] {
                    dp[i + 1][j + 1] + 1
                } else {
                    dp[i + 1][j].max(dp[i][j + 1])
                };
            }
        }
        let (mut i, mut j) = (0usize, 0usize);
        while i < n && j < m {
            if am[i] == bm[j] {
                ops.push((' ', am[i].to_string()));
                i += 1;
                j += 1;
            } else if dp[i + 1][j] >= dp[i][j + 1] {
                ops.push(('-', am[i].to_string()));
                i += 1;
            } else {
                ops.push(('+', bm[j].to_string()));
                j += 1;
            }
        }
        while i < n {
            ops.push(('-', am[i].to_string()));
            i += 1;
        }
        while j < m {
            ops.push(('+', bm[j].to_string()));
            j += 1;
        }
    }
    for line in &a[a.len() - suffix..] {
        ops.push((' ', line.to_string()));
    }
    let context = 2usize;
    let mut keep = vec![false; ops.len()];
    for (idx, (tag, _)) in ops.iter().enumerate() {
        if *tag != ' ' {
            let start = idx.saturating_sub(context);
            let end = (idx + context).min(ops.len().saturating_sub(1));
            for flag in keep.iter_mut().take(end + 1).skip(start) {
                *flag = true;
            }
        }
    }
    let mut out: Vec<String> = Vec::new();
    let mut last_kept: Option<usize> = None;
    for (idx, (tag, line)) in ops.iter().enumerate() {
        if !keep[idx] {
            continue;
        }
        if let Some(prev) = last_kept
            && idx > prev + 1
        {
            out.push("…".to_string());
        }
        out.push(format!("{tag}{line}"));
        last_kept = Some(idx);
        if out.len() >= 400 {
            out.push("… (diff truncated)".to_string());
            break;
        }
    }
    out.join("\n")
}

fn resolve_config_root(raw: Option<&str>) -> Result<(PathBuf, bool), AgentError> {
    if let Some(dir) = raw {
        let trimmed = dir.trim();
        if trimmed.is_empty() {
            return Err(bad("--config-root must not be empty"));
        }
        let path = PathBuf::from(trimmed);
        let abs = std::path::absolute(&path).unwrap_or(path);
        if abs.exists() && !abs.is_dir() {
            return Err(bad("--config-root must be a directory"));
        }
        Ok((abs, true))
    } else {
        let home_dir = std::env::var("USERPROFILE")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .or_else(|| {
                std::env::var("HOME")
                    .ok()
                    .filter(|value| !value.trim().is_empty())
            })
            .ok_or_else(|| {
                AgentError::new(
                    "INTERNAL",
                    "cannot resolve user home directory; pass --config-root",
                )
            })?;
        Ok((PathBuf::from(home_dir), false))
    }
}

fn resolve_proxy_url(home: &Path) -> Result<String, AgentError> {
    if let Some(snapshot) = probe::snapshot_if_online(home) {
        return Ok(format!("http://127.0.0.1:{}", snapshot.mixed_port));
    }
    let paths = RuntimePaths::new(home);
    if let Ok(text) = std::fs::read_to_string(&paths.runtime_file)
        && let Ok(value) = serde_json::from_str::<Value>(&text)
        && let Some(port) = value.get("mixed_port").and_then(Value::as_u64)
        && (1..=65535).contains(&port)
    {
        return Ok(format!("http://127.0.0.1:{port}"));
    }
    Err(AgentError::new(
        "SUPERVISOR_OFFLINE",
        "Weir supervisor is offline and the local port is unknown; start Weir first.",
    ))
}

fn backup_root(home: &Path, root: &Path, sandbox: bool) -> PathBuf {
    if sandbox {
        root.join(".weir-backup")
    } else {
        RuntimePaths::new(home).home.join("backups").join("ai-bind")
    }
}

fn backup_display(home: &Path, sandbox: bool) -> String {
    if sandbox {
        ".weir-backup/manifest.json".to_string()
    } else {
        "runtime\\backups\\ai-bind\\manifest.json".replace(
            "runtime",
            &RuntimePaths::new(home)
                .home
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "runtime".to_string()),
        )
    }
}

fn safe_rel_path(rel: &str) -> Option<PathBuf> {
    let path = Path::new(rel);
    if path.is_absolute() {
        return None;
    }
    for component in path.components() {
        if !matches!(component, Component::Normal(_)) {
            return None;
        }
    }
    Some(path.to_path_buf())
}

fn safe_backup_path(backup_dir: &Path, backup_rel: &str) -> Option<PathBuf> {
    let rel = safe_rel_path(backup_rel)?;
    let mut components = rel.components();
    let first = components.next()?;
    if !matches!(first, Component::Normal(name) if name == "files") || components.next().is_none() {
        return None;
    }
    let base = std::fs::canonicalize(backup_dir).ok()?;
    let candidate = backup_dir.join(&rel);
    if let Ok(canonical) = std::fs::canonicalize(&candidate) {
        if !canonical.starts_with(&base) {
            return None;
        }
    } else if !candidate.starts_with(backup_dir) {
        return None;
    }
    Some(candidate)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|err| err.to_string())?;
    }
    let tmp = path.with_file_name(format!(
        "{}.weir-tmp",
        path.file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "file".to_string())
    ));
    std::fs::write(&tmp, bytes).map_err(|err| err.to_string())?;
    std::fs::rename(&tmp, path).map_err(|err| {
        let _ = std::fs::remove_file(&tmp);
        err.to_string()
    })
}

fn plan_json(plans: &[PlannedFile]) -> Vec<Value> {
    let mut out: Vec<Value> = Vec::new();
    for target in TARGETS.iter().map(|(id, _)| *id) {
        let files: Vec<Value> = plans
            .iter()
            .filter(|plan| plan.target == target)
            .map(|plan| {
                json!({
                    "path": plan.rel,
                    "action": plan.action,
                    "existed": plan.existed,
                    "diff": weir_diagnostics::redact_text(&plan.diff),
                    "sha256_before": if plan.existed { Some(sha256_hex(&plan.before)) } else { None },
                    "sha256_after": sha256_hex(&plan.after),
                })
            })
            .collect();
        if files.is_empty() {
            continue;
        }
        let label = TARGETS
            .iter()
            .find(|(id, _)| *id == target)
            .map(|(_, label)| *label)
            .unwrap_or(target);
        out.push(json!({
            "id": target,
            "label": label,
            "files": files,
        }));
    }
    out
}

pub fn bind(
    home: &Path,
    source: Source,
    args: &Value,
    progress_enabled: bool,
) -> Result<Value, AgentError> {
    let Some(map) = args.as_object() else {
        return Err(bad("arguments must be a JSON object"));
    };
    for key in map.keys() {
        if !matches!(
            key.as_str(),
            "targets" | "with_mcp" | "dry_run" | "apply" | "unbind" | "config_root"
        ) {
            return Err(bad(format!(
                "unknown argument: {}",
                sanitize_external(key, 32)
            )));
        }
    }
    let dry_run_flag = arg_bool(args, "dry_run")?;
    let apply = arg_bool(args, "apply")?;
    let unbind = arg_bool(args, "unbind")?;
    let with_mcp = arg_bool(args, "with_mcp")?;
    if dry_run_flag && apply {
        return Err(bad("--dry-run and --apply are mutually exclusive"));
    }
    let dry_run = !apply;
    if apply {
        agent::require_full_gate(home)?;
    }
    let targets = parse_targets(args.get("targets"))?;
    let (root, sandbox) = resolve_config_root(arg_str(args, "config_root")?.as_deref())?;
    let backup_dir = backup_root(home, &root, sandbox);
    let manifest_path = backup_dir.join("manifest.json");
    let mut progress = Progress::new(progress_enabled, "ai.bind");
    let action = if unbind { "unbind" } else { "bind" };
    progress.emit(
        "session",
        "RUNNING",
        &format!(
            weir_text!("ai bind {}：targets={} · {}", "ai bind {}: targets={} · {}"),
            action,
            targets.join(","),
            if dry_run {
                weir_text!("dry-run 预览", "dry-run preview")
            } else {
                weir_text!("apply 落盘", "apply to disk")
            }
        ),
    );
    let _ = source;
    if unbind {
        return run_unbind(
            home,
            root,
            sandbox,
            backup_dir,
            manifest_path,
            dry_run,
            &mut progress,
        );
    }

    let proxy = resolve_proxy_url(home)?;
    let exe = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "weir.exe".to_string());
    let ctx = BuildCtx {
        exe,
        proxy: proxy.clone(),
        with_mcp,
    };
    let mut plans: Vec<PlannedFile> = Vec::new();
    for target in &targets {
        let target_plans = plan_target(target, &root, &ctx)?;
        plans.extend(target_plans);
    }

    let changed_plans: Vec<&PlannedFile> =
        plans.iter().filter(|p| p.action != "unchanged").collect();
    let mut applied = false;
    let mut backup_manifest = Value::Null;
    if !dry_run && !changed_plans.is_empty() {
        std::fs::create_dir_all(backup_dir.join("files")).map_err(|err| {
            AgentError::new(
                "AI_BIND_FAILED",
                format!(
                    weir_text!("无法创建备份目录: {}", "Cannot create backup directory: {}"),
                    sanitize_external(&err.to_string(), 120)
                ),
            )
        })?;
        let mut manifest = std::fs::read_to_string(&manifest_path)
            .ok()
            .and_then(|text| serde_json::from_str::<BindManifest>(&text).ok())
            .unwrap_or_else(|| BindManifest {
                schema: 1,
                bound_at: probe::now_string(),
                config_root: root.display().to_string(),
                proxy: proxy.clone(),
                no_proxy: NO_PROXY_LIST.to_string(),
                targets: Vec::new(),
                files: Vec::new(),
            });
        manifest.bound_at = probe::now_string();
        manifest.config_root = root.display().to_string();
        manifest.proxy = proxy.clone();
        manifest.no_proxy = NO_PROXY_LIST.to_string();
        manifest.targets = targets.iter().map(|t| t.to_string()).collect();
        for plan in &changed_plans {
            let sha_after = sha256_hex(&plan.after);
            if let Some(existing) = manifest
                .files
                .iter_mut()
                .find(|entry| entry.path == plan.rel && entry.target == plan.target)
            {
                existing.sha256_after = sha_after;
                continue;
            }
            let (backup, sha_before) = if plan.existed {
                let name = format!(
                    "files/{}__{}.orig",
                    plan.target,
                    plan.rel.replace(['/', '\\'], "_")
                );
                let backup_path = backup_dir.join(&name);
                if let Some(parent) = backup_path.parent() {
                    std::fs::create_dir_all(parent).map_err(|err| {
                        AgentError::new(
                            "AI_BIND_FAILED",
                            format!(
                                weir_text!("无法创建备份: {}", "Cannot create backup: {}"),
                                sanitize_external(&err.to_string(), 120)
                            ),
                        )
                    })?;
                }
                std::fs::write(&backup_path, &plan.before).map_err(|err| {
                    AgentError::new(
                        "AI_BIND_FAILED",
                        format!(
                            weir_text!("写入备份失败: {}", "Failed to write backup: {}"),
                            sanitize_external(&err.to_string(), 120)
                        ),
                    )
                })?;
                (Some(name), Some(sha256_hex(&plan.before)))
            } else {
                (None, None)
            };
            manifest.files.push(ManifestFileEntry {
                target: plan.target.to_string(),
                path: plan.rel.clone(),
                existed: plan.existed,
                backup,
                sha256_before: sha_before,
                sha256_after: sha_after,
            });
        }
        let manifest_text = serde_json::to_string_pretty(&manifest)
            .map_err(|err| AgentError::new("INTERNAL", err.to_string()))?;
        write_atomic(&manifest_path, manifest_text.as_bytes()).map_err(|err| {
            AgentError::new(
                "AI_BIND_FAILED",
                format!(
                    weir_text!(
                        "写入备份清单失败: {}",
                        "Failed to write backup manifest: {}"
                    ),
                    sanitize_external(&err, 120)
                ),
            )
        })?;
        for plan in &changed_plans {
            write_atomic(&plan.path, &plan.after).map_err(|err| {
                AgentError::new(
                    "AI_BIND_FAILED",
                    format!(
                        weir_text!(
                            "写入 {} 失败（备份清单已保存，可运行 weir ai unbind --apply 还原）: {}",
                            "Failed to write {} (backup manifest saved; run weir ai unbind --apply to restore): {}"
                        ),
                        plan.rel,
                        sanitize_external(&err, 120)
                    ),
                )
            })?;
            progress.emit(
                plan.target,
                "PASS",
                &format!("{} → {}", plan.rel, plan.action),
            );
        }
        applied = true;
        backup_manifest = Value::String(backup_display(home, sandbox));
    } else if dry_run {
        for plan in &plans {
            progress.emit(
                plan.target,
                "PASS",
                &format!(
                    weir_text!("{} → {}（dry-run）", "{} → {} (dry-run)"),
                    plan.rel, plan.action
                ),
            );
        }
    }

    let files_changed = changed_plans.len();
    let config_root_display = weir_diagnostics::redact_text(&root.display().to_string());
    let backup_root_display = if sandbox {
        ".weir-backup".to_string()
    } else {
        weir_diagnostics::redact_text(&backup_dir.display().to_string())
    };
    let note = if dry_run {
        weir_text!(
            "dry-run 预览：未写入任何文件；去掉 --dry-run 或改用 --apply 落盘",
            "dry-run preview: no files were written; drop --dry-run or use --apply to write changes"
        )
        .to_string()
    } else if files_changed == 0 {
        weir_text!(
            "所有目标文件已是最新状态，无需写入",
            "All target files are already up to date; nothing to write"
        )
        .to_string()
    } else {
        format!(
            weir_text!(
                "已写入 {files_changed} 个文件；原始内容已备份，可用 weir ai bind --unbind --apply 逐字节还原",
                "Wrote {files_changed} files; originals were backed up and can be restored byte-for-byte with weir ai bind --unbind --apply"
            ),
            files_changed = files_changed
        )
    };
    progress.emit(
        "session",
        if dry_run { "DONE" } else { "PASS" },
        &format!(
            weir_text!(
                "ai bind {}：{} 个文件待变更，applied={}",
                "ai bind {}: {} files to change, applied={}"
            ),
            if dry_run {
                weir_text!("dry-run 完成", "dry-run finished")
            } else {
                weir_text!("完成", "done")
            },
            files_changed,
            applied
        ),
    );
    probe::append_log_line(
        home,
        "ai.log",
        &format!(
            "ai.bind action=bind targets={} dry_run={dry_run} files_changed={files_changed} applied={applied}",
            targets.join(",")
        ),
    );
    Ok(json!({
        "schema": 1,
        "kind": "ai.bind",
        "action": "bind",
        "dry_run": dry_run,
        "applied": applied,
        "config_root": sanitize_external(&config_root_display, 200),
        "backup_root": sanitize_external(&backup_root_display, 200),
        "proxy": proxy,
        "no_proxy": NO_PROXY_LIST,
        "targets": plan_json(&plans),
        "files_changed": files_changed,
        "backup_manifest": backup_manifest,
        "note": note,
    }))
}

fn run_unbind(
    home: &Path,
    root: PathBuf,
    sandbox: bool,
    backup_dir: PathBuf,
    manifest_path: PathBuf,
    dry_run: bool,
    progress: &mut Progress,
) -> Result<Value, AgentError> {
    let manifest: BindManifest = std::fs::read_to_string(&manifest_path)
        .ok()
        .and_then(|text| serde_json::from_str::<BindManifest>(&text).ok())
        .ok_or_else(|| {
            AgentError::new("NOT_FOUND", "no ai bind manifest found; nothing to unbind")
        })?;
    let mut restore_entries: Vec<Value> = Vec::new();
    let mut restore_map: Vec<(usize, String, bool)> = Vec::new(); // (manifest idx, rel, existed)
    let mut changed = 0usize;
    let mut targets_json: Vec<Value> = Vec::new();
    let mut backup_files_to_remove: Vec<PathBuf> = Vec::new();
    let mut had_error: Option<AgentError> = None;

    for entry in &manifest.files {
        let Some(rel_path) = safe_rel_path(&entry.path) else {
            return Err(AgentError::new(
                "AI_BIND_FAILED",
                format!(
                    "manifest contains unsafe path: {}",
                    sanitize_external(&entry.path, 80)
                ),
            ));
        };
        let path = root.join(&rel_path);
        let validated_backup = match entry.backup.as_deref() {
            Some(backup_rel) => {
                Some(safe_backup_path(&backup_dir, backup_rel).ok_or_else(|| {
                    AgentError::new(
                        "AI_BIND_FAILED",
                        format!(
                            "manifest contains unsafe backup path: {}",
                            sanitize_external(backup_rel, 80)
                        ),
                    )
                })?)
            }
            None => None,
        };
        let current = std::fs::read(&path).ok();
        let (action, after_bytes, diff, sha_after): (
            &str,
            Option<Vec<u8>>,
            String,
            Option<String>,
        ) = if entry.existed {
            let backup_rel = entry.backup.as_deref().ok_or_else(|| {
                AgentError::new("AI_BIND_FAILED", "manifest backup entry missing")
            })?;
            let backup_path = validated_backup.as_ref().ok_or_else(|| {
                AgentError::new("AI_BIND_FAILED", "manifest backup entry missing")
            })?;
            let original = std::fs::read(backup_path).map_err(|err| {
                AgentError::new(
                    "AI_BIND_FAILED",
                    format!(
                        weir_text!("无法读取备份 {}: {}", "Cannot read backup {}: {}"),
                        sanitize_external(backup_rel, 80),
                        sanitize_external(&err.to_string(), 80)
                    ),
                )
            })?;
            if let Some(expected) = &entry.sha256_before
                && &sha256_hex(&original) != expected
            {
                return Err(AgentError::new(
                    "AI_BIND_FAILED",
                    format!(
                        weir_text!("备份文件校验失败: {}", "Backup file checksum mismatch: {}"),
                        sanitize_external(backup_rel, 80)
                    ),
                ));
            }
            let unchanged = current.as_deref() == Some(original.as_slice());
            let current_text = current
                .as_ref()
                .map(|b| String::from_utf8_lossy(b).to_string())
                .unwrap_or_default();
            let diff = if unchanged {
                String::new()
            } else {
                line_diff(&current_text, &String::from_utf8_lossy(&original))
            };
            (
                if unchanged { "unchanged" } else { "restore" },
                Some(original),
                diff,
                Some(sha256_hex(current.as_deref().unwrap_or_default())),
            )
        } else if current.is_some() {
            let current_text =
                String::from_utf8_lossy(current.as_deref().unwrap_or_default()).to_string();
            ("delete", None, line_diff(&current_text, ""), None)
        } else {
            ("unchanged", None, String::new(), None)
        };
        if action != "unchanged" {
            changed += 1;
        }
        let idx = restore_entries.len();
        restore_entries.push(json!({
            "path": entry.path,
            "action": action,
            "existed": entry.existed,
            "diff": weir_diagnostics::redact_text(&diff),
            "sha256_before": entry.sha256_before.clone(),
            "sha256_after": sha_after,
            "target": entry.target,
        }));
        restore_map.push((idx, entry.path.clone(), entry.existed));
        if !dry_run && action != "unchanged" {
            match (&path, action, &after_bytes) {
                (_, "restore", Some(bytes)) => {
                    write_atomic(&path, bytes).map_err(|err| {
                        AgentError::new(
                            "AI_BIND_FAILED",
                            format!(
                                weir_text!("还原 {} 失败: {}", "Failed to restore {}: {}"),
                                entry.path,
                                sanitize_external(&err, 120)
                            ),
                        )
                    })?;
                    if let Some(expected) = &entry.sha256_before {
                        let now = sha256_hex(&std::fs::read(&path).unwrap_or_default());
                        if &now != expected {
                            return Err(AgentError::new(
                                "AI_BIND_FAILED",
                                format!(
                                    weir_text!(
                                        "还原 {} 后校验不一致",
                                        "Checksum mismatch after restoring {}"
                                    ),
                                    entry.path
                                ),
                            ));
                        }
                    }
                    progress.emit(
                        &entry.target,
                        "PASS",
                        &format!(
                            weir_text!("{} → 已逐字节还原", "{} → restored byte-for-byte"),
                            entry.path
                        ),
                    );
                }
                (_, "delete", _) => {
                    match std::fs::remove_file(&path) {
                        Ok(()) => {}
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                        Err(err) => {
                            return Err(AgentError::new(
                                "AI_BIND_FAILED",
                                format!(
                                    weir_text!("删除 {} 失败: {}", "Failed to delete {}: {}"),
                                    entry.path,
                                    sanitize_external(&err.to_string(), 120)
                                ),
                            ));
                        }
                    }
                    progress.emit(
                        &entry.target,
                        "PASS",
                        &format!(weir_text!("{} → 已删除", "{} → deleted"), entry.path),
                    );
                }
                _ => {}
            }
        }
        if let Some(backup) = validated_backup {
            backup_files_to_remove.push(backup);
        }
    }
    if !dry_run {
        for backup in backup_files_to_remove {
            let _ = std::fs::remove_file(&backup);
        }
        let _ = std::fs::remove_file(&manifest_path);
        let _ = std::fs::remove_dir(backup_dir.join("files"));
        let _ = std::fs::remove_dir(&backup_dir);
        if sandbox {
            let _ = std::fs::remove_dir(root.join(".weir-backup"));
        }
    }
    let _ = had_error.take();

    for target in &manifest.targets {
        let files: Vec<Value> = restore_entries
            .iter()
            .filter(|entry| entry["target"] == target.as_str())
            .map(|entry| {
                let mut obj = entry.as_object().cloned().unwrap_or_default();
                obj.remove("target");
                Value::Object(obj)
            })
            .collect();
        if files.is_empty() {
            continue;
        }
        let label = TARGETS
            .iter()
            .find(|(id, _)| *id == target)
            .map(|(_, label)| *label)
            .unwrap_or(target.as_str());
        targets_json.push(json!({ "id": target, "label": label, "files": files }));
    }

    let config_root_display = weir_diagnostics::redact_text(&root.display().to_string());
    let backup_root_display = if sandbox {
        ".weir-backup".to_string()
    } else {
        weir_diagnostics::redact_text(&backup_dir.display().to_string())
    };
    let applied = !dry_run && changed > 0;
    let note = if dry_run {
        weir_text!(
            "dry-run 预览：未改动任何文件；添加 --apply 执行逐字节还原",
            "dry-run preview: no files were changed; add --apply to restore byte-for-byte"
        )
        .to_string()
    } else if changed == 0 {
        weir_text!(
            "所有文件已与绑定前一致，无需还原",
            "All files already match their pre-bind state; nothing to restore"
        )
        .to_string()
    } else {
        format!(
            weir_text!(
                "已逐字节还原/删除 {changed} 个文件并清理受管备份清单",
                "Restored/deleted {changed} files byte-for-byte and cleaned up the managed backup manifest"
            ),
            changed = changed
        )
    };
    progress.emit(
        "session",
        if dry_run { "DONE" } else { "PASS" },
        &format!(
            weir_text!(
                "ai unbind {}：{changed} 个文件{}",
                "ai unbind {}: {changed} files{}"
            ),
            if dry_run {
                weir_text!("dry-run 完成", "dry-run finished")
            } else {
                weir_text!("完成", "done")
            },
            if applied {
                weir_text!("已还原", "restored")
            } else {
                ""
            },
            changed = changed
        ),
    );
    probe::append_log_line(
        home,
        "ai.log",
        &format!("ai.bind action=unbind dry_run={dry_run} changed={changed} applied={applied}"),
    );
    Ok(json!({
        "schema": 1,
        "kind": "ai.bind",
        "action": "unbind",
        "dry_run": dry_run,
        "applied": applied,
        "config_root": sanitize_external(&config_root_display, 200),
        "backup_root": sanitize_external(&backup_root_display, 200),
        "proxy": manifest.proxy,
        "no_proxy": manifest.no_proxy,
        "targets": targets_json,
        "files_changed": changed,
        "backup_manifest": if dry_run { Value::String(backup_display(home, sandbox)) } else { Value::Null },
        "note": note,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn temp_root(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "weir-ai-bind-{tag}-{}-{}",
            std::process::id(),
            probe::random_hex(4)
        ));
        let _ = std::fs::remove_dir_all(&root);
        root
    }

    fn fake_home(tag: &str) -> PathBuf {
        let home = temp_root(tag).join("home");
        std::fs::create_dir_all(home.join("run")).unwrap();
        std::fs::write(
            home.join("run").join("runtime.json"),
            r#"{"mixed_port":54134,"api_port":54135,"secret":"x"}"#,
        )
        .unwrap();
        std::fs::write(home.join("settings.json"), r#"{"agent_control":"full"}"#).unwrap();
        home
    }

    #[test]
    fn no_proxy_constant_is_complete_and_injected_everywhere() {
        for needle in [
            "127.0.0.1",
            "localhost",
            "::1",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
        ] {
            assert!(NO_PROXY_LIST.contains(needle), "missing {needle}");
        }
        let env = env_file_content("http://127.0.0.1:54134", "test");
        assert!(env.contains(&format!("NO_PROXY={NO_PROXY_LIST}")));
        assert!(env.contains(&format!("no_proxy={NO_PROXY_LIST}")));
        let entry = mcp_entry("C:\\Weir\\weir.exe", "http://127.0.0.1:54134");
        assert_eq!(entry["args"][0], "mcp");
        assert_eq!(entry["env"]["NO_PROXY"], NO_PROXY_LIST);
        assert_eq!(entry["env"]["no_proxy"], NO_PROXY_LIST);
        assert_eq!(entry["env"]["HTTPS_PROXY"], "http://127.0.0.1:54134");
    }

    #[test]
    fn sandbox_bind_then_unbind_restores_bytes_exactly() {
        let base = temp_root("roundtrip");
        let home = fake_home("roundtrip");
        let sandbox = base.join("sandbox");
        let codex_dir = sandbox.join(".codex");
        let claude_dir = sandbox.join(".claude");
        std::fs::create_dir_all(&codex_dir).unwrap();
        std::fs::create_dir_all(&claude_dir).unwrap();
        let original_codex = b"# my codex config\nmodel = \"gpt-5\"\n".to_vec();
        let original_claude = br#"{
  "theme": "dark",
  "env": {
    "KEEP_ME": "1"
  }
}
"#
        .to_vec();
        std::fs::write(codex_dir.join("config.toml"), &original_codex).unwrap();
        std::fs::write(claude_dir.join("settings.json"), &original_claude).unwrap();

        let args = json!({
            "targets": "codex,claude,terminal",
            "with_mcp": true,
            "apply": true,
            "config_root": sandbox.display().to_string(),
        });
        let result = bind(&home, Source::Cli, &args, false).unwrap();
        assert_eq!(result["kind"], "ai.bind");
        assert_eq!(result["applied"], true);
        assert_eq!(result["proxy"], "http://127.0.0.1:54134");
        assert_eq!(result["no_proxy"], NO_PROXY_LIST);
        assert!(result["files_changed"].as_u64().unwrap() >= 4);

        // Codex config got a managed MCP block + proxy env with NO_PROXY.
        let codex_after = std::fs::read_to_string(codex_dir.join("config.toml")).unwrap();
        assert!(
            codex_after.contains("# my codex config"),
            "existing content preserved"
        );
        assert!(codex_after.contains("[mcp_servers.weir]"));
        assert!(codex_after.contains(&format!("NO_PROXY = \"{NO_PROXY_LIST}\"")));
        assert!(codex_after.contains("command = \""));
        let env_after = std::fs::read_to_string(codex_dir.join("weir-proxy.env")).unwrap();
        assert!(env_after.contains(&format!("NO_PROXY={NO_PROXY_LIST}")));
        // Claude settings merged env, keeping unrelated keys; mcp goes to .claude.json.
        let claude_after: Value = serde_json::from_str(
            &std::fs::read_to_string(claude_dir.join("settings.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(claude_after["theme"], "dark");
        assert_eq!(claude_after["env"]["KEEP_ME"], "1");
        assert_eq!(claude_after["env"]["NO_PROXY"], NO_PROXY_LIST);
        assert_eq!(claude_after["env"]["no_proxy"], NO_PROXY_LIST);
        let claude_mcp: Value =
            serde_json::from_str(&std::fs::read_to_string(sandbox.join(".claude.json")).unwrap())
                .unwrap();
        assert_eq!(claude_mcp["mcpServers"]["weir"]["args"][0], "mcp");
        assert_eq!(
            claude_mcp["mcpServers"]["weir"]["env"]["NO_PROXY"],
            NO_PROXY_LIST
        );
        // Terminal env files exist.
        assert!(sandbox.join(".weir/proxy.env").is_file());
        let ps1 = std::fs::read_to_string(sandbox.join(".weir/proxy-env.ps1")).unwrap();
        assert!(ps1.contains("$env:NO_PROXY"));
        // Backup manifest lives inside the sandbox.
        let manifest_path = sandbox.join(".weir-backup").join("manifest.json");
        assert!(manifest_path.is_file());

        // Dry-run unbind previews restore without touching the filesystem.
        let dry = bind(
            &home,
            Source::Cli,
            &json!({"unbind": true, "dry_run": true, "config_root": sandbox.display().to_string()}),
            false,
        )
        .unwrap();
        assert_eq!(dry["dry_run"], true);
        assert_eq!(dry["applied"], false);
        assert!(codex_dir.join("weir-proxy.env").is_file());
        assert!(manifest_path.is_file());

        // Real unbind restores byte-exact originals and removes created files.
        let unbind = bind(
            &home,
            Source::Cli,
            &json!({"unbind": true, "apply": true, "config_root": sandbox.display().to_string()}),
            false,
        )
        .unwrap();
        assert_eq!(unbind["kind"], "ai.bind");
        assert_eq!(unbind["action"], "unbind");
        assert_eq!(unbind["applied"], true);
        assert_eq!(
            std::fs::read(codex_dir.join("config.toml")).unwrap(),
            original_codex
        );
        assert_eq!(
            std::fs::read(claude_dir.join("settings.json")).unwrap(),
            original_claude
        );
        assert!(!codex_dir.join("weir-proxy.env").exists());
        assert!(!sandbox.join(".claude.json").exists());
        assert!(!sandbox.join(".weir/proxy.env").exists());
        assert!(!manifest_path.exists());

        // Second unbind finds nothing to restore.
        let again = bind(
            &home,
            Source::Cli,
            &json!({"unbind": true, "apply": true, "config_root": sandbox.display().to_string()}),
            false,
        );
        assert_eq!(again.unwrap_err().code, "NOT_FOUND");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn dry_run_writes_nothing_and_apply_requires_full_gate() {
        let base = temp_root("dryrun");
        let home = fake_home("dryrun");
        let sandbox = base.join("sandbox");
        let result = bind(
            &home,
            Source::Cli,
            &json!({
                "targets": "codex,claude,cursor,gemini,terminal",
                "with_mcp": true,
                "dry_run": true,
                "config_root": sandbox.display().to_string(),
            }),
            false,
        )
        .unwrap();
        assert_eq!(result["dry_run"], true);
        assert_eq!(result["applied"], false);
        assert!(!sandbox.exists(), "dry-run must not create sandbox files");
        let targets = result["targets"].as_array().unwrap();
        assert_eq!(targets.len(), 5);
        let codex = targets.iter().find(|t| t["id"] == "codex").unwrap();
        let diff = codex["files"][0]["diff"].as_str().unwrap();
        assert!(diff.contains("+[mcp_servers.weir]"), "{diff}");
        assert!(diff.contains(&format!("+NO_PROXY = \"{NO_PROXY_LIST}\"")));

        // Read-only gate blocks --apply before any write.
        std::fs::write(
            home.join("settings.json"),
            r#"{"agent_control":"read-only"}"#,
        )
        .unwrap();
        let blocked = bind(
            &home,
            Source::Cli,
            &json!({
                "targets": "codex",
                "apply": true,
                "config_root": sandbox.display().to_string(),
            }),
            false,
        );
        let err = blocked.unwrap_err();
        assert_eq!(err.code, "AGENT_READ_ONLY");
        assert!(!sandbox.exists());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn invalid_json_target_is_rejected_without_partial_writes() {
        let base = temp_root("badjson");
        let home = fake_home("badjson");
        let sandbox = base.join("sandbox");
        let claude_dir = sandbox.join(".claude");
        std::fs::create_dir_all(&claude_dir).unwrap();
        std::fs::write(claude_dir.join("settings.json"), "{not json").unwrap();
        let err = bind(
            &home,
            Source::Cli,
            &json!({
                "targets": "codex,claude",
                "apply": true,
                "config_root": sandbox.display().to_string(),
            }),
            false,
        )
        .unwrap_err();
        assert_eq!(err.code, "AI_BIND_FAILED");
        assert!(
            !sandbox.join(".codex/weir-proxy.env").exists(),
            "no partial writes"
        );
        assert!(!sandbox.join(".weir-backup").exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn safe_backup_path_rejects_traversal_and_outside_paths() {
        let base = temp_root("backup-path");
        let backup = base.join(".weir-backup");
        std::fs::create_dir_all(backup.join("files")).unwrap();
        std::fs::write(backup.join("files").join("codex__config.toml.orig"), b"x").unwrap();
        assert!(safe_backup_path(&backup, "files/codex__config.toml.orig").is_some());
        for bad in [
            "../escape.yaml",
            "files/../../escape.yaml",
            "/etc/passwd",
            r"C:\Windows\win.ini",
            r"files\..\..\escape",
            "other/file.orig",
            "files",
            "",
        ] {
            assert!(
                safe_backup_path(&backup, bad).is_none(),
                "unsafe backup path must be rejected"
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn unbind_rejects_manifest_backup_path_traversal() {
        let base = temp_root("backup-traversal");
        let home = fake_home("backup-traversal");
        let sandbox = base.join("sandbox");
        std::fs::create_dir_all(sandbox.join(".weir-backup").join("files")).unwrap();
        let outside = base.join("escape.txt");
        std::fs::write(&outside, b"do not touch").unwrap();
        let manifest = json!({
            "schema": 1,
            "bound_at": "2026-01-01T00:00:00Z",
            "config_root": sandbox.display().to_string(),
            "proxy": "http://127.0.0.1:1",
            "no_proxy": NO_PROXY_LIST,
            "targets": ["claude"],
            "files": [{
                "target": "claude",
                "path": ".claude/settings.json",
                "existed": true,
                "backup": "../../escape.txt",
                "sha256_before": null,
                "sha256_after": "00"
            }]
        });
        std::fs::write(
            sandbox.join(".weir-backup").join("manifest.json"),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();
        let err = bind(
            &home,
            Source::Cli,
            &json!({
                "unbind": true,
                "apply": true,
                "config_root": sandbox.display().to_string(),
            }),
            false,
        )
        .unwrap_err();
        assert_eq!(err.code, "AI_BIND_FAILED");
        assert_eq!(std::fs::read(&outside).unwrap(), b"do not touch");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn diff_marks_added_and_removed_lines() {
        let diff = line_diff("a\nb\nc\n", "a\nB\nc\nd\n");
        assert!(diff.contains("-b"), "{diff}");
        assert!(diff.contains("+B"), "{diff}");
        assert!(diff.contains("+d"), "{diff}");
        assert_eq!(line_diff("same\n", "same\n"), "");
    }
}
