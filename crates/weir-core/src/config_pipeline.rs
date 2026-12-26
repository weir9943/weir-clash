use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value, json};
use weir_contract::{ConfigIssueSnapshot, PROTECTED_FIELDS, RuntimePaths, weir_text};

use crate::app_whitelist;
use crate::mihomo_api;
use crate::override_doc;

/// Wall-clock timeout for `mihomo -t`.
const PREFLIGHT_TIMEOUT: Duration = Duration::from_secs(20);
/// Per-process monotonic sequence combined with the clock so concurrent
/// preflights never share temporary config/log paths.
static TEMP_NONCE_SEQUENCE: AtomicU64 = AtomicU64::new(1);

fn next_temp_nonce() -> String {
    let sequence = TEMP_NONCE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos() as u64)
        .unwrap_or(0);
    let mixed = nanos.rotate_left(17) ^ sequence.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    format!("{sequence:08x}{mixed:016x}")
}

fn preflight_temp_files(paths: &RuntimePaths) -> (PathBuf, PathBuf) {
    let pid = std::process::id();
    let nonce = next_temp_nonce();
    (
        paths.tmp.join(format!("preflight-{pid}-{nonce}.json")),
        paths.tmp.join(format!("preflight-{pid}-{nonce}.log")),
    )
}

/// Removes the per-run preflight config and log on every return path.
struct PreflightTempGuard {
    config: PathBuf,
    log: PathBuf,
}

impl PreflightTempGuard {
    fn new(paths: &RuntimePaths) -> Self {
        let (config, log) = preflight_temp_files(paths);
        Self { config, log }
    }
}

impl Drop for PreflightTempGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.config);
        let _ = fs::remove_file(&self.log);
    }
}

/// jsDelivr mirror of MetaCubeX/meta-rules-dat@release. Overridable via
/// `geox-url` in profile.yaml or override.json.
const GEODATA_MIRROR_BASE: &str =
    "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release";
/// Geodata file names mihomo caches in its -d directory.
const GEODATA_FILES: &[&str] = &[
    "GeoSite.dat",
    "GeoIP.dat",
    "Country.mmdb",
    "geoip.metadb",
    "GeoLite2-ASN.mmdb",
];
/// Default geodata decoder: releases parsing buffers between lookups instead
/// of keeping the whole dataset resident for the lifetime of the core.
const DEFAULT_GEODATA_LOADER: &str = "memconservative";
/// Default TUN stack: TCP uses the OS kernel stack, UDP goes through gVisor.
/// Lower overhead and memory than routing every flow through the user-space
/// stack, while keeping UDP semantics intact. Explicit `tun.stack` wins.
const DEFAULT_TUN_STACK: &str = "mixed";
/// Neutral fallback resolvers used only when neither profile nor override
/// supplies `default-nameserver`/`nameserver`. Overridable with the
/// comma-separated `WEIR_DEFAULT_NAMESERVER` environment variable.
pub const NEUTRAL_NAMESERVERS: &[&str] = &["1.1.1.1", "8.8.8.8"];
/// Tailscale CGNAT range kept outside the TUN default route to avoid routing
/// conflicts when Tailscale is running simultaneously.
pub const TAILSCALE_CGNAT_EXCLUDE: &str = "100.64.0.0/10";
/// Lean, neutral fake-ip filter baseline (LAN, Windows NCSI, NTP, captive
/// portal probes and Tailscale MagicDNS). Only injected under TUN when the
/// merged profile/override does not explicitly define `dns.fake-ip-filter`.
pub const DEFAULT_FAKE_IP_FILTER: &[&str] = &[
    "*.lan",
    "*.local",
    "*.localhost",
    "dns.msftncsi.com",
    "www.msftncsi.com",
    "www.msftconnecttest.com",
    "*.msftconnecttest.com",
    "time.*.com",
    "time.*.gov",
    "time.*.edu",
    "time.*.apple.com",
    "time.nist.gov",
    "pool.ntp.org",
    "ntp.*.com",
    "captive.apple.com",
    "connectivitycheck.gstatic.com",
    "connectivitycheck.android.com",
    "clients3.google.com",
    "detectportal.firefox.com",
    "cp.cloudflare.com",
    "*.ts.net",
    "*.tailscale.com",
    "*.tailscale.io",
];

#[derive(Clone, Debug)]
pub struct PipelineConfig {
    pub mixed_port: u16,
    pub api_port: u16,
    pub secret: String,
    pub mode: String,
    /// mihomo `log-level` taken from `settings.json` (`log_level`), default warning.
    pub log_level: String,
    pub core_running: bool,
    pub tun_enabled: bool,
    /// When true, `overrides.mixed-port` cannot override `mixed_port`; the
    /// supervisor has already selected the stable/fallback listener port.
    pub lock_mixed_port: bool,
}

#[derive(Clone, Debug)]
pub struct PipelineResult {
    pub issue: Option<ConfigIssueSnapshot>,
    pub duration_ms: u32,
    pub hot_reloaded: bool,
    /// `overrides.mixed-port` from the validated override document that was
    /// applied with this pipeline run, when one was parsed.
    pub mixed_port: Option<u16>,
}

/// A preflighted composition plus the validated override's effective port.
#[derive(Clone, Debug)]
pub struct PreparedConfig {
    pub text: String,
    pub mixed_port: Option<u16>,
}

pub fn minimal_base_config(cfg: &PipelineConfig) -> Vec<u8> {
    let mut base = Map::new();
    apply_base_defaults(&mut base, cfg);
    serde_json::to_vec_pretty(&Value::Object(base)).unwrap_or_default()
}

fn apply_base_defaults(base: &mut Map<String, Value>, cfg: &PipelineConfig) {
    apply_locked_fields(base, cfg);
    base.insert(
        "profile".into(),
        json!({ "store-selected": true, "store-fake-ip": true }),
    );
    // Unified delay removes cold TCP/TLS/QUIC handshake time from latency
    // probes; user override fields applied later may still turn it off.
    base.insert("unified-delay".into(), json!(true));
    base.insert("rules".into(), json!(["MATCH,DIRECT"]));
}

/// Top-level listener/control-plane fields that external documents (profile,
/// legacy override, structured override) must never contribute. They are
/// structurally removed before Weir's locked fields are written; controlled
/// overrides may only re-add the explicitly allowed subset afterwards.
const FIXED_LISTENER_FIELDS: &[&str] = &[
    "mixed-port",
    "port",
    "socks-port",
    "redir-port",
    "tproxy-port",
    "listeners",
    "external-controller",
    "external-controller-tls",
    "external-controller-pipe",
    "external-controller-unix",
    "external-controller-cors",
    "external-doh-server",
    "external-ui",
    "external-ui-url",
    "secret",
    "bind-address",
    "allow-lan",
    "authentication",
    "tunnels",
];

fn is_locked_listener_key(key: &str) -> bool {
    FIXED_LISTENER_FIELDS.contains(&key)
        || key.starts_with("external-controller-")
        || key.starts_with("external-ui")
        || key.starts_with("tun-service")
        || key.starts_with("tun_service")
}

fn is_external_protected_field(key: &str) -> bool {
    PROTECTED_FIELDS.contains(&key)
        || override_doc::PROTECTED_CONTROL_FIELDS.contains(&key)
        || is_locked_listener_key(key)
}

fn apply_locked_fields(base: &mut Map<String, Value>, cfg: &PipelineConfig) {
    base.retain(|key, _| !is_locked_listener_key(key));
    base.insert("mixed-port".into(), json!(cfg.mixed_port));
    base.insert("bind-address".into(), json!("127.0.0.1"));
    base.insert("allow-lan".into(), json!(false));
    base.insert("mode".into(), json!(cfg.mode));
    let log_level = cfg.log_level.trim();
    base.insert(
        "log-level".into(),
        json!(if log_level.is_empty() {
            "warning"
        } else {
            log_level
        }),
    );
    base.insert(
        "external-controller".into(),
        json!(format!("127.0.0.1:{}", cfg.api_port)),
    );
    base.insert("secret".into(), json!(cfg.secret));
}

/// Removes `dns.listen` from the composed DNS object. Weir never binds a DNS
/// listener, so an externally supplied listen address (commonly
/// `0.0.0.0:53` or `127.0.0.1:53`) must never reach preflight or live reload,
/// regardless of the TUN switch state.
fn strip_dns_listen(composed: &mut Map<String, Value>) {
    if let Some(dns) = composed.get_mut("dns").and_then(Value::as_object_mut) {
        dns.remove("listen");
    }
}

pub fn ensure_default_override(paths: &RuntimePaths) -> std::io::Result<()> {
    if !paths.override_json.exists() && !paths.override_yaml.exists() {
        weir_contract::write_bytes_atomic(&paths.override_json, b"{\n}\n")?;
    }
    Ok(())
}

pub fn run_pipeline(
    paths: &RuntimePaths,
    slot_bin: &Path,
    override_path: &Path,
    cfg: &PipelineConfig,
) -> PipelineResult {
    let started = Instant::now();
    let mut result = run_pipeline_inner(paths, slot_bin, override_path, cfg);
    result.duration_ms = started.elapsed().as_millis() as u32;
    result
}

fn override_file_format(override_path: &Path) -> (String, bool) {
    let file_name = override_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("override.json")
        .to_string();
    let is_yaml = override_path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("yaml") || e.eq_ignore_ascii_case("yml"))
        .unwrap_or(false);
    (file_name, is_yaml)
}

/// Runs composition and `mihomo -t` preflight without touching live files.
pub fn prepare_active_text(
    paths: &RuntimePaths,
    slot_bin: &Path,
    override_path: &Path,
    cfg: &PipelineConfig,
) -> Result<String, ConfigIssueSnapshot> {
    prepare_active_config(paths, slot_bin, override_path, cfg).map(|prepared| prepared.text)
}

/// Same as [`prepare_active_text`], retaining the validated override fields
/// the supervisor caches after a successful reload.
pub fn prepare_active_config(
    paths: &RuntimePaths,
    slot_bin: &Path,
    override_path: &Path,
    cfg: &PipelineConfig,
) -> Result<PreparedConfig, ConfigIssueSnapshot> {
    let (file_name, is_yaml) = override_file_format(override_path);
    compose_and_preflight(
        paths,
        slot_bin,
        override_path,
        None,
        None,
        &file_name,
        is_yaml,
        cfg,
    )
}

/// Runs composition and `mihomo -t` preflight for a candidate profile body.
pub fn prepare_profile_text_result(
    paths: &RuntimePaths,
    slot_bin: &Path,
    profile_raw: &str,
    cfg: &PipelineConfig,
) -> Result<PreparedConfig, ConfigIssueSnapshot> {
    let override_path = paths.active_override();
    let (file_name, is_yaml) = override_file_format(&override_path);
    compose_and_preflight(
        paths,
        slot_bin,
        &override_path,
        None,
        Some(profile_raw),
        &file_name,
        is_yaml,
        cfg,
    )
}

/// Creates provider cache parent directories below the core `-d` sandbox
/// (`paths.preflight_data` for `mihomo -t`, `paths.run` for the live core)
/// for every safe relative provider `path` in the composed config. Normalized
/// paths never contain `..`, drive prefixes or absolute roots, so directories
/// are only ever created inside the given sandbox bases.
fn ensure_provider_dirs(bases: &[&Path], composed: &Map<String, Value>) {
    for section in ["rule-providers", "proxy-providers"] {
        let Some(providers) = composed.get(section).and_then(Value::as_object) else {
            continue;
        };
        for provider in providers.values() {
            let Some(raw_path) = provider.get("path").and_then(Value::as_str) else {
                continue;
            };
            let Some(normalized) = crate::subscription::normalize_provider_relative_path(raw_path)
            else {
                continue;
            };
            for base in bases {
                let target = base.join(&normalized);
                if let Some(parent) = target.parent() {
                    let _ = fs::create_dir_all(parent);
                }
            }
        }
    }
}

/// Classification of a hot reload rejection used for the localized summary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReloadFailureCategory {
    Timeout,
    PortInUse,
    ProviderDownload,
    InvalidConfig,
    ApiUnreachable,
    HttpStatus(u16),
}

fn indicates_port_in_use(lower: &str) -> bool {
    [
        "address already in use",
        "only one usage of each socket address",
        "port is in use",
        "ports are in use",
        "failed to bind",
        "cannot assign requested address",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
        || (lower.contains("listen tcp") && lower.contains("bind"))
}

fn indicates_provider_failure(lower: &str) -> bool {
    let provider_topic = [
        "rule-provider",
        "proxy-provider",
        "rule provider",
        "proxy provider",
        "provider",
        "ruleset",
    ]
    .iter()
    .any(|needle| lower.contains(needle));
    if !provider_topic {
        return false;
    }
    [
        "fetch",
        "download",
        "pull error",
        "dial tcp",
        "connection refused",
        "connectex",
        "timeout",
        "timed out",
        "deadline exceeded",
        "eof",
        "status code",
        "http 500",
        "failed",
        "error",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn indicates_invalid_config(lower: &str) -> bool {
    [
        "invalid",
        "unsupport",
        "unknown field",
        "cannot unmarshal",
        "yaml:",
        "json:",
        "did not find expected",
        "parse",
        "syntax",
        "field",
        "proxy 0:",
        "missing",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn classify_hot_reload_failure(err: &str) -> ReloadFailureCategory {
    let kind = mihomo_api::classify_reload_error(err);
    let lower = err.to_ascii_lowercase();
    if matches!(kind, mihomo_api::ReloadErrorKind::Timeout) {
        return ReloadFailureCategory::Timeout;
    }
    if matches!(kind, mihomo_api::ReloadErrorKind::Connect) {
        return ReloadFailureCategory::ApiUnreachable;
    }
    if indicates_port_in_use(&lower) {
        return ReloadFailureCategory::PortInUse;
    }
    if indicates_provider_failure(&lower) {
        return ReloadFailureCategory::ProviderDownload;
    }
    if lower.contains("timeout")
        || lower.contains("timed out")
        || lower.contains("deadline exceeded")
    {
        return ReloadFailureCategory::Timeout;
    }
    if indicates_invalid_config(&lower) {
        return ReloadFailureCategory::InvalidConfig;
    }
    match kind {
        mihomo_api::ReloadErrorKind::Http(status) if status > 0 => {
            ReloadFailureCategory::HttpStatus(status)
        }
        mihomo_api::ReloadErrorKind::Transport
        | mihomo_api::ReloadErrorKind::Protocol
        | mihomo_api::ReloadErrorKind::Http(_) => ReloadFailureCategory::ApiUnreachable,
        mihomo_api::ReloadErrorKind::Timeout => ReloadFailureCategory::Timeout,
        mihomo_api::ReloadErrorKind::Connect => ReloadFailureCategory::ApiUnreachable,
    }
}

fn hot_reload_failure_summary(category: ReloadFailureCategory, snippet: &str) -> String {
    let base = match category {
        ReloadFailureCategory::Timeout => weir_text!(
            "热载失败：内核重载超时（20 秒）",
            "Hot reload failed: core reload timed out after 20s"
        )
        .to_string(),
        ReloadFailureCategory::PortInUse => weir_text!(
            "热载失败：端口已被占用，内核无法监听",
            "Hot reload failed: a listener port is already in use"
        )
        .to_string(),
        ReloadFailureCategory::ProviderDownload => weir_text!(
            "热载失败：规则或代理提供者下载失败或超时",
            "Hot reload failed: rule/proxy provider download failed or timed out"
        )
        .to_string(),
        ReloadFailureCategory::InvalidConfig => weir_text!(
            "热载失败：配置或字段无效，内核拒绝加载",
            "Hot reload failed: invalid config or field rejected by the core"
        )
        .to_string(),
        ReloadFailureCategory::ApiUnreachable => weir_text!(
            "热载失败：无法连接内核控制 API",
            "Hot reload failed: cannot reach the core control API"
        )
        .to_string(),
        ReloadFailureCategory::HttpStatus(status) => format!(
            weir_text!(
                "热载失败：内核返回 HTTP {status}",
                "Hot reload failed: core returned HTTP {status}"
            ),
            status = status
        ),
    };
    if snippet.is_empty() {
        base
    } else {
        format!("{base} · {}", truncate(snippet, 180))
    }
}

fn hot_reload_snippet(err: &str) -> String {
    let without_http = err
        .split_once("HTTP ")
        .and_then(|(_, rest)| rest.split_once(": ").map(|(_, tail)| tail))
        .unwrap_or(err);
    let raw = without_http
        .strip_prefix("PUT /configs -> ")
        .unwrap_or(without_http);
    let redacted = weir_diagnostics::redact_text(raw);
    truncate(&collapse_whitespace(&redacted), 180)
}

fn sanitize_hot_reload_detail(err: &str, secret: &str) -> String {
    let mut text = weir_diagnostics::redact_text(err);
    let secret = secret.trim();
    if secret.len() >= 8 {
        text = text.replace(secret, "[secret-redacted]");
    }
    let collapsed = collapse_whitespace(&text);
    if collapsed.is_empty() {
        "hot reload rejected by core API".to_string()
    } else {
        truncate(&collapsed, 900)
    }
}

/// File attributed when a hot reload fails: the active profile when one
/// exists (the composed config is driven by it), otherwise the composed
/// runtime config. The override file is never blamed for a core rejection.
fn hot_reload_attribution(paths: &RuntimePaths) -> String {
    paths
        .active_profile()
        .and_then(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .map(str::to_string)
        })
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "config.json".to_string())
}

fn log_config_warning(paths: &RuntimePaths, message: &str) {
    let line = weir_diagnostics::redact_text(&format!("[config] {message}\n"));
    let _ =
        weir_diagnostics::append_rotating(&paths.supervisor_log, line.as_bytes(), 1024 * 1024, 3);
}

fn commit_composed_named(
    paths: &RuntimePaths,
    composed_text: &str,
    cfg: &PipelineConfig,
    file_name: &str,
) -> PipelineResult {
    let previous = fs::read(&paths.effective_config).ok();
    if let Ok(Value::Object(composed)) = serde_json::from_str::<Value>(composed_text) {
        ensure_provider_dirs(&[paths.run.as_path()], &composed);
    }
    if let Err(err) = weir_contract::write_bytes_atomic_with(
        &paths.effective_config,
        composed_text.as_bytes(),
        |staged| {
            let _ = crate::tun::protect_private_file(staged);
        },
    ) {
        return failed(issue(
            file_name,
            1,
            1,
            "atomic config replace failed".to_string(),
            err.to_string(),
        ));
    }
    let _ = crate::tun::protect_private_file(&paths.effective_config);

    let mut hot_reloaded = false;
    if cfg.core_running {
        let effective = paths.effective_config.to_string_lossy().to_string();
        match mihomo_api::put_configs(cfg.api_port, &cfg.secret, &effective) {
            Ok(_) => {
                hot_reloaded = true;
                let _ = mihomo_api::patch_configs(
                    cfg.api_port,
                    &cfg.secret,
                    &json!({ "mode": cfg.mode }),
                );
            }
            Err(err) => {
                // Restore the previous healthy effective file byte-for-byte;
                // the running core was never asked to drop its old config.
                match previous {
                    Some(bytes) => {
                        if let Err(restore_err) = weir_contract::write_bytes_atomic_with(
                            &paths.effective_config,
                            &bytes,
                            |staged| {
                                let _ = crate::tun::protect_private_file(staged);
                            },
                        ) {
                            log_config_warning(
                                paths,
                                &format!("effective config rollback failed: {restore_err}"),
                            );
                        }
                    }
                    None => {
                        let _ = fs::remove_file(&paths.effective_config);
                    }
                }
                let _ = crate::tun::protect_private_file(&paths.effective_config);
                let attribution = hot_reload_attribution(paths);
                let category = classify_hot_reload_failure(&err);
                let snippet = hot_reload_snippet(&err);
                let summary = hot_reload_failure_summary(category, &snippet);
                let detail = sanitize_hot_reload_detail(&err, &cfg.secret);
                return failed(issue(&attribution, 1, 1, summary, detail));
            }
        }
    }

    if let Err(err) = weir_contract::write_bytes_atomic_with(
        &paths.last_good_config,
        composed_text.as_bytes(),
        |staged| {
            let _ = crate::tun::protect_private_file(staged);
        },
    ) {
        log_config_warning(paths, &format!("last-good config write failed: {err}"));
    }
    let _ = crate::tun::protect_private_file(&paths.last_good_config);
    PipelineResult {
        issue: None,
        duration_ms: 0,
        hot_reloaded,
        mixed_port: None,
    }
}

/// Applies an already-preflighted composed config: atomic effective-config
/// write, optional hot reload, and last-good update.
pub fn commit_composed_config(
    paths: &RuntimePaths,
    composed_text: &str,
    cfg: &PipelineConfig,
) -> PipelineResult {
    let (file_name, _) = override_file_format(&paths.active_override());
    commit_composed_named(paths, composed_text, cfg, &file_name)
}

fn run_pipeline_inner(
    paths: &RuntimePaths,
    slot_bin: &Path,
    override_path: &Path,
    cfg: &PipelineConfig,
) -> PipelineResult {
    let (file_name, _) = override_file_format(override_path);
    match prepare_active_config(paths, slot_bin, override_path, cfg) {
        Ok(prepared) => {
            let mut result = commit_composed_named(paths, &prepared.text, cfg, &file_name);
            if result.issue.is_none() {
                result.mixed_port = prepared.mixed_port;
            }
            result
        }
        Err(issue) => failed(issue),
    }
}

#[derive(Clone, Debug)]
pub struct PreflightReport {
    pub valid: bool,
    pub issue: Option<ConfigIssueSnapshot>,
    pub duration_ms: u32,
    /// Composed config text when the preflight passed (used for rule-target
    /// warnings and diagnostics; never written by the preflight itself).
    pub composed: Option<String>,
}

/// Read-only preflight for a candidate override document. Never writes
/// `run/config.json`, never touches the live core, and never mutates the
/// managed override file. Used by `config validate` and `config patch --dry-run`.
pub fn preflight_override_text(
    paths: &RuntimePaths,
    slot_bin: &Path,
    override_raw: &str,
    file_name: &str,
    is_yaml: bool,
    cfg: &PipelineConfig,
) -> PreflightReport {
    let started = Instant::now();
    let result = compose_and_preflight(
        paths,
        slot_bin,
        &paths.override_json,
        Some(override_raw),
        None,
        file_name,
        is_yaml,
        cfg,
    )
    .map(|prepared| prepared.text);
    finish_preflight(result, started)
}

fn finish_preflight(
    result: Result<String, ConfigIssueSnapshot>,
    started: Instant,
) -> PreflightReport {
    let (valid, issue, composed) = match result {
        Ok(text) => (true, None, Some(text)),
        Err(issue) => (false, Some(issue), None),
    };
    PreflightReport {
        valid,
        issue,
        duration_ms: started.elapsed().as_millis().max(1) as u32,
        composed,
    }
}

pub fn preflight_active(
    paths: &RuntimePaths,
    slot_bin: &Path,
    cfg: &PipelineConfig,
) -> PreflightReport {
    let override_path = paths.active_override();
    let file_name = override_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("override.json")
        .to_string();
    let is_yaml = override_path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("yaml") || e.eq_ignore_ascii_case("yml"))
        .unwrap_or(false);
    let started = Instant::now();
    let result = compose_and_preflight(
        paths,
        slot_bin,
        &override_path,
        None,
        None,
        &file_name,
        is_yaml,
        cfg,
    )
    .map(|prepared| prepared.text);
    finish_preflight(result, started)
}

/// Sandbox preflight for a candidate subscription/profile document without
/// touching the installed `profile.yaml` or the live core.
pub fn preflight_profile_text(
    paths: &RuntimePaths,
    slot_bin: &Path,
    profile_raw: &str,
    cfg: &PipelineConfig,
) -> PreflightReport {
    let override_path = paths.active_override();
    let file_name = override_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("override.json")
        .to_string();
    let is_yaml = override_path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("yaml") || e.eq_ignore_ascii_case("yml"))
        .unwrap_or(false);
    let started = Instant::now();
    let result = compose_and_preflight(
        paths,
        slot_bin,
        &override_path,
        None,
        Some(profile_raw),
        &file_name,
        is_yaml,
        cfg,
    )
    .map(|prepared| prepared.text);
    finish_preflight(result, started)
}

#[allow(clippy::too_many_arguments)]
fn compose_and_preflight(
    paths: &RuntimePaths,
    slot_bin: &Path,
    override_path: &Path,
    override_raw: Option<&str>,
    profile_override: Option<&str>,
    file_name: &str,
    is_yaml: bool,
    cfg: &PipelineConfig,
) -> Result<PreparedConfig, ConfigIssueSnapshot> {
    let owned_raw;
    let raw = match override_raw {
        Some(raw) => raw,
        None => {
            owned_raw = match fs::read_to_string(override_path) {
                Ok(raw) => raw,
                Err(err) => {
                    return Err(issue(
                        file_name,
                        1,
                        1,
                        format!("cannot read override: {err}"),
                        err.to_string(),
                    ));
                }
            };
            owned_raw.as_str()
        }
    };

    let parsed = parse_override_named(raw, is_yaml, file_name)?;
    if !parsed.is_object() {
        return Err(issue(
            file_name,
            1,
            1,
            "top-level override must be an object".to_string(),
            "Contract v1 override is a JSON/YAML object of allowed top-level keys.".to_string(),
        ));
    }
    let doc = override_doc::validate_document(&parsed).map_err(|err| {
        let locate = err.field.as_deref().unwrap_or("schema_version");
        let (line, column) = locate_key(raw, locate, is_yaml);
        issue(
            file_name,
            line,
            column,
            err.summary.clone(),
            format!("{} [{}]", err.detail, err.code),
        )
    })?;

    // Optional external profile.yaml (user nodes / subscription export). Its
    // protected fields are stripped rather than rejected because real clients
    // ship them by default; Weir always re-locks them after composition.
    let mut profile_root: Option<Map<String, Value>> = None;
    let mut profile_name = String::new();
    let mut profile_raw = String::new();
    let mut profile_yaml = false;
    if let Some(candidate) = profile_override {
        profile_name = "subscription-candidate.yaml".to_string();
        profile_yaml = true;
        profile_raw = candidate.to_string();
        match parse_override_named(&profile_raw, profile_yaml, &profile_name) {
            Ok(Value::Object(map)) => profile_root = Some(map),
            Ok(_) => {
                return Err(issue(
                    &profile_name,
                    1,
                    1,
                    "profile must be a YAML/JSON object".to_string(),
                    "The subscription must be a YAML object with proxies.".to_string(),
                ));
            }
            Err(issue) => return Err(issue),
        }
    } else if let Some(profile_path) = paths.active_profile() {
        profile_name = profile_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("profile.yaml")
            .to_string();
        profile_yaml = profile_path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("yaml") || e.eq_ignore_ascii_case("yml"))
            .unwrap_or(true);
        match fs::read_to_string(&profile_path) {
            Ok(raw) => {
                profile_raw = raw;
                match parse_override_named(&profile_raw, profile_yaml, &profile_name) {
                    Ok(Value::Object(map)) => profile_root = Some(map),
                    Ok(_) => {
                        return Err(issue(
                            &profile_name,
                            1,
                            1,
                            "profile must be a YAML/JSON object".to_string(),
                            "profile.yaml is the user-owned proxy/profile document.".to_string(),
                        ));
                    }
                    Err(issue) => return Err(issue),
                }
            }
            Err(err) => {
                return Err(issue(
                    &profile_name,
                    1,
                    1,
                    format!("cannot read profile: {err}"),
                    err.to_string(),
                ));
            }
        }
    }

    if let Some(root) = profile_root.as_ref()
        && let Err((section, detail)) = crate::subscription::validate_provider_sections_json(root)
    {
        let (line, column) = locate_key(&profile_raw, section, profile_yaml);
        return Err(issue(
            &profile_name,
            line,
            column,
            format!("unsafe provider configuration: {detail}"),
            "Provider entries in profile.yaml must use type: http with a public http(s) URL; local, private and reserved hosts are rejected.".to_string(),
        ));
    }

    let whitelist = app_whitelist::load_for(paths);
    let composed = match compose_config(profile_root.as_ref(), &doc, &whitelist, cfg) {
        Ok(map) => map,
        Err(detail) => {
            let (line, column) = locate_key(raw, "overrides", is_yaml);
            return Err(issue(
                file_name,
                line,
                column,
                format!("controlled override rejected: {detail}"),
                "Controlled overrides may tune listener ports and allow-lan but never the control API."
                    .to_string(),
            ));
        }
    };
    // Safe relative provider cache paths resolve below the core `-d` sandbox;
    // create their parent directories for preflight and runtime data dirs.
    ensure_provider_dirs(
        &[paths.preflight_data.as_path(), paths.run.as_path()],
        &composed,
    );
    let composed_text = match serde_json::to_string_pretty(&Value::Object(composed)) {
        Ok(text) => text,
        Err(err) => {
            return Err(issue(
                file_name,
                1,
                1,
                "cannot serialize composed config".to_string(),
                err.to_string(),
            ));
        }
    };

    let _ = fs::create_dir_all(&paths.tmp);
    let temp_files = PreflightTempGuard::new(paths);
    let temp_path = &temp_files.config;
    if let Err(err) = fs::write(temp_path, composed_text.as_bytes()) {
        return Err(issue(
            file_name,
            1,
            1,
            "cannot write preflight config".to_string(),
            err.to_string(),
        ));
    }
    let _ = crate::tun::protect_private_file(temp_path);
    if !slot_bin.exists() {
        let core_source = slot_bin
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| !name.is_empty())
            .unwrap_or("mihomo.exe");
        return Err(issue(
            core_source,
            1,
            1,
            "core binary missing for preflight".to_string(),
            format!("expected {}", slot_bin.display()),
        ));
    }

    let log_path = &temp_files.log;
    let _ = fs::remove_file(log_path);
    let run_result: Result<(bool, String), std::io::Error> = (|| {
        let log_file = fs::File::create(log_path)?;
        let mut cmd = Command::new(slot_bin);
        cmd.arg("-t")
            .arg("-f")
            .arg(temp_path)
            .arg("-d")
            .arg(&paths.preflight_data)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::from(log_file.try_clone()?))
            .stderr(std::process::Stdio::from(log_file));
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        let mut child = cmd.spawn()?;
        let deadline = Instant::now() + PREFLIGHT_TIMEOUT;
        let (exit_success, timed_out) = loop {
            if let Some(status) = child.try_wait()? {
                break (status.success(), false);
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                break (false, true);
            }
            std::thread::sleep(Duration::from_millis(100));
        };
        let combined = fs::read_to_string(log_path).unwrap_or_default();
        let _ = fs::remove_file(log_path);
        if timed_out {
            return Ok((
                false,
                format!(
                    "PREFLIGHT_TIMEOUT: mihomo -t exceeded {}s",
                    PREFLIGHT_TIMEOUT.as_secs()
                ),
            ));
        }
        Ok((exit_success, combined))
    })();
    let (success, combined) = match run_result {
        Ok(result) => result,
        Err(err) => {
            return Err(issue(
                file_name,
                1,
                1,
                "mihomo -t could not start".to_string(),
                err.to_string(),
            ));
        }
    };
    if !success {
        if combined.starts_with("PREFLIGHT_TIMEOUT:") {
            let seconds = PREFLIGHT_TIMEOUT.as_secs();
            return Err(issue(
                file_name,
                1,
                1,
                format!("mihomo -t timed out after {seconds}s"),
                weir_text!(
                    "配置校验超时：通常是首次下载 GeoSite/GeoIP 被网络阻塞。Weir 已默认使用 jsDelivr 镜像；若仍失败，可在 override.json 的 geox-url 中指定可访问的镜像后重试。",
                    "Config validation timed out: usually the first GeoSite/GeoIP download is blocked by the network. Weir uses the jsDelivr mirror by default; if it still fails, set a reachable mirror in override.json under geox-url and retry."
                )
                .to_string(),
            ));
        }
        let mapped = if profile_root.is_some() {
            map_preflight_issue_with_profile(
                &combined,
                &composed_text,
                raw,
                file_name,
                is_yaml,
                &profile_raw,
                &profile_name,
                profile_yaml,
            )
        } else {
            map_preflight_issue(&combined, &composed_text, raw, file_name, is_yaml)
        };
        return Err(mapped);
    }
    share_preflight_geodata(paths);
    Ok(PreparedConfig {
        text: composed_text,
        mixed_port: if cfg.lock_mixed_port {
            Some(cfg.mixed_port)
        } else {
            doc.overrides.mixed_port
        },
    })
}

/// Geodata defaults:
/// - `geox-url` falls back to a reachable mirror when neither profile nor
///   override supplies one (mainland networks otherwise stall `mihomo -t`);
/// - `geodata-loader` falls back to `memconservative` unless either document
///   explicitly sets it, keeping GeoIP/GeoSite decoding lean. Explicit values
///   (including `"standard"`) and `geox-url: {}` are always respected.
fn apply_geodata_defaults(
    composed: &mut Map<String, Value>,
    override_root: &Map<String, Value>,
    profile_root: Option<&Map<String, Value>>,
) {
    let explicit_geox = override_root.contains_key("geox-url")
        || profile_root.is_some_and(|root| root.contains_key("geox-url"));
    if !explicit_geox {
        composed.insert(
            "geox-url".to_string(),
            json!({
                "geoip": format!("{GEODATA_MIRROR_BASE}/geoip.dat"),
                "geosite": format!("{GEODATA_MIRROR_BASE}/geosite.dat"),
                "mmdb": format!("{GEODATA_MIRROR_BASE}/geoip.metadb"),
                "asn": format!("{GEODATA_MIRROR_BASE}/GeoLite2-ASN.mmdb"),
            }),
        );
    }
    let explicit_loader = override_root.contains_key("geodata-loader")
        || profile_root.is_some_and(|root| root.contains_key("geodata-loader"));
    if !explicit_loader {
        composed.insert("geodata-loader".to_string(), json!(DEFAULT_GEODATA_LOADER));
    }
}

/// Preflight runs with `-d run/preflight` while the live core runs with
/// `-d run`. Without sharing, a GeoSite.dat downloaded for `mihomo -t` is
/// invisible to the runtime core, which then tries to fetch it again and dies
/// on restricted networks. Copy geodata files into the runtime data dir after
/// a successful preflight (best-effort, atomic replace).
fn share_preflight_geodata(paths: &RuntimePaths) {
    let _ = fs::create_dir_all(&paths.run);
    for name in GEODATA_FILES {
        let src = paths.preflight_data.join(name);
        let Ok(meta) = fs::metadata(&src) else {
            continue;
        };
        if !meta.is_file() || meta.len() == 0 {
            continue;
        }
        let dst = paths.run.join(name);
        if fs::metadata(&dst).is_ok_and(|existing| existing.len() == meta.len()) {
            continue;
        }
        let tmp = paths
            .run
            .join(format!("{name}.share-tmp-{}", next_temp_nonce()));
        let staged = (|| -> std::io::Result<()> {
            fs::copy(&src, &tmp)?;
            let file = fs::OpenOptions::new().write(true).open(&tmp)?;
            file.sync_all()?;
            drop(file);
            weir_contract::replace_path_atomic(&tmp, &dst)
        })();
        if staged.is_err() {
            let _ = fs::remove_file(&tmp);
        }
    }
}

/// TUN linkage: the Weir switch is the single authority for `tun.enable` and
/// the adapter `device`; external profile/override values can never enable TUN
/// or rename the adapter. Override/profile keep authority over allowed TUN
/// details and DNS settings; missing DNS keys fall back to neutral defaults,
/// `dns.listen` is always stripped and the Tailscale CGNAT exclude is ensured.
fn apply_tun_linkage(
    composed: &mut Map<String, Value>,
    override_root: &Map<String, Value>,
    profile_root: Option<&Map<String, Value>>,
    tun_enabled: bool,
) {
    strip_dns_listen(composed);
    let external_tun_present = composed.contains_key("tun")
        || override_root.contains_key("tun")
        || profile_root.is_some_and(|root| root.contains_key("tun"));
    let mut tun_obj = composed
        .get("tun")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    if tun_enabled {
        // Weir owns these two fields unconditionally; allowed controlled TUN
        // keys (stack, mtu, ...) still apply on top of the composed object.
        tun_obj.insert("enable".into(), json!(true));
        tun_obj.insert("device".into(), json!("Weir"));
        tun_obj
            .entry("stack".to_string())
            .or_insert_with(|| json!(DEFAULT_TUN_STACK));
        tun_obj
            .entry("auto-route".to_string())
            .or_insert_with(|| json!(true));
        tun_obj
            .entry("auto-detect-interface".to_string())
            .or_insert_with(|| json!(true));
        tun_obj
            .entry("dns-hijack".to_string())
            .or_insert_with(|| json!(["any:53"]));
        let mut excludes: Vec<Value> = match tun_obj.get("route-exclude-address") {
            Some(Value::Array(items)) => items.clone(),
            Some(Value::String(text)) if !text.trim().is_empty() => {
                vec![json!(text.trim())]
            }
            _ => Vec::new(),
        };
        if !excludes
            .iter()
            .any(|item| item.as_str() == Some(TAILSCALE_CGNAT_EXCLUDE))
        {
            excludes.insert(0, json!(TAILSCALE_CGNAT_EXCLUDE));
        }
        tun_obj.insert("route-exclude-address".into(), Value::Array(excludes));
        composed.insert("tun".into(), Value::Object(tun_obj));

        let explicit_dns_enable =
            dns_flag(profile_root, "enable").or_else(|| dns_flag(Some(override_root), "enable"));
        if explicit_dns_enable == Some(false) {
            strip_dns_listen(composed);
            return;
        }
        let mut dns = composed
            .get("dns")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        dns.remove("listen");
        if explicit_dns_enable.is_none() {
            dns.entry("enable".to_string())
                .or_insert_with(|| json!(true));
            dns.entry("enhanced-mode".to_string())
                .or_insert_with(|| json!("fake-ip"));
            dns.entry("fake-ip-range".to_string())
                .or_insert_with(|| json!("198.18.0.1/16"));
        }
        if !has_dns_values(&dns, "default-nameserver") {
            dns.insert(
                "default-nameserver".to_string(),
                json!(neutral_nameservers()),
            );
        }
        if !has_dns_values(&dns, "nameserver") {
            dns.insert("nameserver".to_string(), json!(neutral_nameservers()));
        }
        let fake_ip_active = dns.get("enable").and_then(Value::as_bool).unwrap_or(true)
            && dns
                .get("enhanced-mode")
                .and_then(Value::as_str)
                .unwrap_or("fake-ip")
                .eq_ignore_ascii_case("fake-ip");
        if fake_ip_active && !dns.contains_key("fake-ip-filter") {
            dns.insert("fake-ip-filter".to_string(), json!(DEFAULT_FAKE_IP_FILTER));
        }
        composed.insert("dns".into(), Value::Object(dns));
    } else if external_tun_present || !tun_obj.is_empty() {
        // TUN off: force `enable=false` for any externally supplied TUN object
        // (including an empty `tun: {}`) so external YAML can never turn TUN on.
        // No TUN object is synthesized when no source supplied one.
        tun_obj.insert("enable".into(), json!(false));
        composed.insert("tun".into(), Value::Object(tun_obj));
    }
}

fn dns_flag(root: Option<&Map<String, Value>>, key: &str) -> Option<bool> {
    root.and_then(|root| root.get("dns"))
        .and_then(Value::as_object)
        .and_then(|dns| dns.get(key))
        .and_then(Value::as_bool)
}

fn has_dns_values(dns: &Map<String, Value>, key: &str) -> bool {
    match dns.get(key) {
        Some(Value::Array(items)) => !items.is_empty(),
        Some(Value::String(text)) => !text.trim().is_empty(),
        _ => false,
    }
}

/// Neutral resolver fallback; `WEIR_DEFAULT_NAMESERVER` may provide a
/// comma-separated list of IP/host tokens.
pub fn neutral_nameservers() -> Vec<String> {
    let parsed: Vec<String> = std::env::var("WEIR_DEFAULT_NAMESERVER")
        .ok()
        .map(|value| {
            value
                .split(',')
                .map(str::trim)
                .filter(|item| {
                    !item.is_empty()
                        && item.len() <= 64
                        && item
                            .chars()
                            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | ':' | '-'))
                })
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    if parsed.is_empty() {
        NEUTRAL_NAMESERVERS.iter().map(|s| s.to_string()).collect()
    } else {
        parsed
    }
}

fn failed(issue: ConfigIssueSnapshot) -> PipelineResult {
    PipelineResult {
        issue: Some(issue),
        duration_ms: 0,
        hot_reloaded: false,
        mixed_port: None,
    }
}

fn issue(
    file: &str,
    line: u32,
    column: u32,
    summary: String,
    detail: String,
) -> ConfigIssueSnapshot {
    ConfigIssueSnapshot {
        file: file.to_string(),
        line,
        column,
        summary,
        detail,
    }
}

fn parse_override_named(
    raw: &str,
    is_yaml: bool,
    file: &str,
) -> Result<Value, ConfigIssueSnapshot> {
    if is_yaml {
        let raw = raw.strip_prefix('\u{feff}').unwrap_or(raw);
        serde_yaml::from_str::<Value>(raw).map_err(|err| {
            let (line, column) = err
                .location()
                .map(|loc| (loc.line() as u32, loc.column() as u32))
                .unwrap_or((1, 1));
            issue(
                file,
                line,
                column,
                format!("YAML syntax error: {}", first_line(&err.to_string())),
                err.to_string(),
            )
        })
    } else {
        serde_json::from_str::<Value>(raw).map_err(|err| {
            let summary = err
                .to_string()
                .split(" at line ")
                .next()
                .unwrap_or("invalid JSON")
                .to_string();
            issue(
                file,
                err.line() as u32,
                err.column() as u32,
                format!("JSON syntax error: {summary}"),
                err.to_string(),
            )
        })
    }
}

fn sink_informational_entries(composed: &mut Map<String, Value>) {
    if let Some(proxies) = composed.get_mut("proxies").and_then(Value::as_array_mut) {
        proxies.sort_by_key(|proxy| {
            proxy
                .get("name")
                .and_then(Value::as_str)
                .is_some_and(weir_contract::is_informational_node)
        });
    }
    if let Some(groups) = composed
        .get_mut("proxy-groups")
        .and_then(Value::as_array_mut)
    {
        for group in groups {
            let Some(map) = group.as_object_mut() else {
                continue;
            };
            let Some(members) = map.get_mut("proxies").and_then(Value::as_array_mut) else {
                continue;
            };
            members.sort_by_key(|member| {
                member
                    .as_str()
                    .is_some_and(weir_contract::is_informational_node)
            });
            let first_regular = members.iter().find_map(|member| {
                member
                    .as_str()
                    .filter(|name| !weir_contract::is_informational_node(name))
                    .map(str::to_string)
            });
            let now_is_info = map
                .get("now")
                .and_then(Value::as_str)
                .is_some_and(weir_contract::is_informational_node);
            if now_is_info && let Some(first_regular) = first_regular {
                map.insert("now".into(), Value::String(first_regular));
            }
        }
    }
}

/// Pure composition step shared by live pipeline runs and unit tests:
/// base defaults, subscription profile (protected fields stripped), override
/// legacy keys, three-slot rules, controlled DNS/TUN overrides, whitelist
/// policy, geodata/TUN defaults and the final locked control-plane fields.
pub(crate) fn compose_config(
    profile_root: Option<&Map<String, Value>>,
    doc: &override_doc::OverrideDocument,
    whitelist: &app_whitelist::AppWhitelistConfig,
    cfg: &PipelineConfig,
) -> Result<Map<String, Value>, String> {
    let mut composed = Map::new();
    apply_base_defaults(&mut composed, cfg);
    if let Some(profile) = profile_root {
        if let Err((_, detail)) = crate::subscription::validate_provider_sections_json(profile) {
            return Err(format!("unsafe provider URL: {detail}"));
        }
        for (key, value) in profile {
            if is_external_protected_field(key) {
                continue;
            }
            composed.insert(key.clone(), value.clone());
        }
        // Profile DNS is external input: never let `dns.listen` survive.
        strip_dns_listen(&mut composed);
    }
    // Keep the RTT measurement default even when a subscription embeds a
    // conflicting flag; explicit user override fields below still win.
    composed.insert("unified-delay".into(), json!(true));
    for (key, value) in &doc.legacy {
        if matches!(key.as_str(), "rule-providers" | "proxy-providers") {
            crate::subscription::validate_provider_section_json(key, value)
                .map_err(|detail| format!("unsafe provider URL: {detail}"))?;
        }
        composed.insert(key.clone(), value.clone());
    }
    // Legacy DNS is external input too; structured overlays are merged below
    // and stripped the same way. Provider cache paths are normalized to safe
    // relative paths (unsafe paths removed, provider kept).
    strip_dns_listen(&mut composed);
    crate::subscription::sanitize_composed_provider_paths(&mut composed);
    // Rules: a legacy flat array replaces the subscription rules; structured
    // slots compose as prepend + (upstream minus exact-match disable) + append.
    if doc.rule_slots.is_some() {
        let upstream: Vec<String> = composed
            .get("rules")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let effective = override_doc::effective_rules(&upstream, doc);
        composed.insert(
            "rules".into(),
            json!(
                effective
                    .entries
                    .into_iter()
                    .map(|entry| entry.rule)
                    .collect::<Vec<_>>()
            ),
        );
    } else if let Some(legacy_rules) = &doc.legacy_rules {
        composed.insert("rules".into(), json!(legacy_rules));
    }
    // Structured controlled DNS/TUN overlays are merged on top of the
    // subscription and legacy override objects.
    override_doc::merge_dns_into_composed(&mut composed, doc);
    override_doc::merge_tun_into_composed(&mut composed, doc);
    strip_dns_listen(&mut composed);
    let override_root = override_doc::effective_override_root(doc);
    // Whitelist policy owns routing only while explicitly enabled with at
    // least one application; otherwise existing profile/override rules remain
    // byte-for-byte untouched.
    let _ = app_whitelist::apply_to_composed(&mut composed, whitelist);
    apply_geodata_defaults(&mut composed, &override_root, profile_root);
    apply_tun_linkage(&mut composed, &override_root, profile_root, cfg.tun_enabled);
    // Metadata rows from an airport never become the default selector target.
    sink_informational_entries(&mut composed);
    // Locked fields are written as a structural guarantee: no override can
    // ever win over the controller, secret, mode or log level.
    apply_locked_fields(&mut composed, cfg);
    // Controlled listener/allow-lan overrides apply only after the locked
    // fields and still reject control-API port collisions.
    override_doc::apply_controlled_network_fields(
        &mut composed,
        doc,
        cfg.mixed_port,
        cfg.api_port,
    )?;
    if cfg.lock_mixed_port {
        composed.insert("mixed-port".into(), json!(cfg.mixed_port));
    }
    Ok(composed)
}

fn map_preflight_issue(
    output: &str,
    composed: &str,
    raw: &str,
    file: &str,
    is_yaml: bool,
) -> ConfigIssueSnapshot {
    let summary = extract_preflight_summary(output);
    let detail = truncate(&collapse_whitespace(output), 900);
    let mut mapped: Option<(u32, u32)> = None;

    if let Some(temp_line) = parse_line_number(output)
        && let Some(line_text) = composed.lines().nth(temp_line.saturating_sub(1))
    {
        for fragment in quoted_fragments(line_text) {
            if fragment.len() >= 3
                && let Some(pos) = raw.find(&fragment)
            {
                mapped = Some(line_col_at(raw, pos));
                break;
            }
        }
    }
    if mapped.is_none()
        && let Some((line, column)) = parse_line_col_pair(output)
    {
        mapped = Some((line, column));
    }
    let (line, column) = mapped.unwrap_or_else(|| locate_key(raw, "rules", is_yaml));
    issue(file, line, column, format!("mihomo -t: {summary}"), detail)
}

#[allow(clippy::too_many_arguments)]
fn map_preflight_issue_with_profile(
    output: &str,
    composed: &str,
    override_raw: &str,
    override_file: &str,
    override_yaml: bool,
    profile_raw: &str,
    profile_file: &str,
    profile_yaml: bool,
) -> ConfigIssueSnapshot {
    let summary = extract_preflight_summary(output);
    let detail = truncate(&collapse_whitespace(output), 900);
    // When the error text points at the override document, keep attributing it
    // to the override; otherwise a profile-backed preflight belongs to the
    // profile (active `profile.yaml` or `subscription-candidate.yaml`), never
    // blindly to override.json.
    let fallback_file = if summary_mentions_raw(&summary, override_raw)
        && !summary_mentions_raw(&summary, profile_raw)
    {
        override_file.to_string()
    } else {
        profile_file.to_string()
    };
    let mut mapped: Option<(String, u32, u32)> = None;
    if let Some(temp_line) = parse_line_number(output)
        && let Some(line_text) = composed.lines().nth(temp_line.saturating_sub(1))
    {
        for fragment in quoted_fragments(line_text) {
            if fragment.len() < 3 {
                continue;
            }
            if let Some(pos) = override_raw.find(&fragment) {
                let (line, column) = line_col_at(override_raw, pos);
                mapped = Some((override_file.to_string(), line, column));
                break;
            }
            if let Some(pos) = profile_raw.find(&fragment) {
                let (line, column) = line_col_at(profile_raw, pos);
                mapped = Some((profile_file.to_string(), line, column));
                break;
            }
        }
    }
    if mapped.is_none()
        && let Some((line, column)) = parse_line_col_pair(output)
    {
        mapped = Some((fallback_file.clone(), line, column));
    }
    let (file, line, column) = mapped.unwrap_or_else(|| {
        let (line, column) = if fallback_file == override_file {
            locate_key(override_raw, "rules", override_yaml)
        } else {
            locate_key(profile_raw, "rules", profile_yaml)
        };
        (fallback_file, line, column)
    });
    issue(&file, line, column, format!("mihomo -t: {summary}"), detail)
}

fn summary_mentions_raw(summary: &str, raw: &str) -> bool {
    summary
        .rsplit(|c: char| c.is_whitespace() || matches!(c, ':' | ',' | '`' | '"' | '\''))
        .find(|token| token.len() >= 3)
        .is_some_and(|token| raw.contains(token))
}

fn extract_preflight_summary(output: &str) -> String {
    let candidate = output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .find(|line| {
            let lower = line.to_ascii_lowercase();
            lower.contains("error") || lower.contains("fatal") || lower.contains("invalid")
        })
        .or_else(|| output.lines().map(str::trim).find(|l| !l.is_empty()))
        .unwrap_or("configuration test failed");
    let mut text = candidate.to_string();
    if let Some(start) = text.find("msg=\"") {
        let rest = &text[start + 5..];
        if let Some(end) = rest.rfind('"') {
            text = rest[..end].to_string();
        }
    }
    truncate(&collapse_whitespace(&text), 200)
}

fn parse_line_number(output: &str) -> Option<usize> {
    let lower = output.to_ascii_lowercase();
    let mut cursor = 0usize;
    while let Some(rel) = lower[cursor..].find("line ") {
        let start = cursor + rel + 5;
        let digits: String = lower[start..]
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if let Ok(value) = digits.parse::<usize>()
            && value > 0
        {
            return Some(value);
        }
        cursor = start;
    }
    None
}

fn parse_line_col_pair(output: &str) -> Option<(u32, u32)> {
    for token in output.split(|c: char| c.is_whitespace() || c == '(' || c == ')') {
        if let Some((line, col)) = token.split_once(':')
            && let (Ok(line), Ok(col)) = (line.parse::<u32>(), col.parse::<u32>())
            && line > 0
            && col > 0
        {
            return Some((line, col));
        }
    }
    None
}

fn quoted_fragments(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut parts = line.split('"');
    let _ = parts.next();
    while let Some(fragment) = parts.next() {
        let _ = parts.next();
        if !fragment.is_empty() {
            out.push(fragment.to_string());
        }
    }
    out.sort_by_key(|s| std::cmp::Reverse(s.len()));
    out
}

fn locate_key(raw: &str, key: &str, is_yaml: bool) -> (u32, u32) {
    if is_yaml {
        for (ix, line) in raw.lines().enumerate() {
            let trimmed = line.trim_start();
            if let Some(rest) = trimmed.strip_prefix(key)
                && rest.trim_start().starts_with(':')
            {
                let indent = line.len() - trimmed.len();
                return ((ix + 1) as u32, (indent + 1) as u32);
            }
        }
    } else {
        let needle = format!("\"{key}\"");
        if let Some(pos) = raw.find(&needle) {
            return line_col_at(raw, pos);
        }
    }
    (1, 1)
}

fn line_col_at(raw: &str, pos: usize) -> (u32, u32) {
    let prefix = &raw[..pos.min(raw.len())];
    let line = prefix.bytes().filter(|b| *b == b'\n').count() as u32 + 1;
    let column = prefix
        .rsplit_once('\n')
        .map(|(_, tail)| tail.chars().count())
        .unwrap_or_else(|| prefix.chars().count()) as u32
        + 1;
    (line, column)
}

fn first_line(text: &str) -> String {
    text.lines().next().unwrap_or(text).trim().to_string()
}

fn collapse_whitespace(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn truncate(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        let mut out: String = text.chars().take(max).collect();
        out.push('…');
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::thread::JoinHandle;

    // Socket I/O bound applied to every accepted mock connection.
    const SOCKET_IO_TIMEOUT: Duration = Duration::from_secs(2);
    // Grace period to drain peer input after our write side is shut down.
    const PEER_CLOSE_WAIT: Duration = Duration::from_millis(200);
    // Poll interval while a non-blocking listener waits for connections.
    const LISTENER_POLL_INTERVAL: Duration = Duration::from_millis(5);
    // Upper bound for one-shot mock servers waiting for a connection.
    const ACCEPT_TIMEOUT: Duration = Duration::from_secs(10);
    // Sane caps for request headers and bodies read by mock servers.
    const MAX_REQUEST_HEADER_BYTES: usize = 64 * 1024;
    const MAX_REQUEST_BODY_BYTES: usize = 1024 * 1024;

    fn test_cfg() -> PipelineConfig {
        PipelineConfig {
            mixed_port: 53670,
            api_port: 53671,
            secret: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
            mode: "rule".to_string(),
            log_level: "warning".to_string(),
            core_running: false,
            tun_enabled: false,
            lock_mixed_port: false,
        }
    }

    fn parse_doc(value: Value) -> override_doc::OverrideDocument {
        override_doc::validate_document(&value).expect("valid override doc")
    }

    #[test]
    fn golden_minimal_config_locks_control_fields() {
        let bytes = minimal_base_config(&test_cfg());
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["mixed-port"], 53670);
        assert_eq!(value["external-controller"], "127.0.0.1:53671");
        assert_eq!(value["bind-address"], "127.0.0.1");
        assert_eq!(value["allow-lan"], false);
        assert_eq!(value["mode"], "rule");
        assert_eq!(value["unified-delay"], true);
        assert_eq!(value["rules"][0], "MATCH,DIRECT");
        assert_eq!(
            value["secret"],
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        );
    }

    #[test]
    fn compose_enables_unified_delay_by_default_and_allows_user_override() {
        let cfg = test_cfg();
        let empty_doc = override_doc::validate_document(&json!({})).unwrap();
        let whitelist = app_whitelist::AppWhitelistConfig::default();
        let composed = compose_config(None, &empty_doc, &whitelist, &cfg).expect("default compose");
        assert_eq!(composed["unified-delay"], json!(true));

        let profile = json!({ "unified-delay": false, "rules": ["MATCH,DIRECT"] });
        let profile_map = profile.as_object().expect("profile object");
        let composed = compose_config(Some(profile_map), &empty_doc, &whitelist, &cfg)
            .expect("profile compose");
        assert_eq!(
            composed["unified-delay"],
            json!(true),
            "profile content must not disable unified delay"
        );

        let override_doc =
            override_doc::validate_document(&json!({ "unified-delay": false })).unwrap();
        let composed = compose_config(Some(profile_map), &override_doc, &whitelist, &cfg)
            .expect("override compose");
        assert_eq!(composed["unified-delay"], json!(false));
    }

    #[test]
    fn golden_schema_rejects_protected_override_field_with_location() {
        let parsed = json!({
            "mixed-port": 7890,
            "dns": {}
        });
        let err = override_doc::validate_document(&parsed).unwrap_err();
        assert_eq!(err.code, "PROTECTED_FIELD");
        assert_eq!(err.field.as_deref(), Some("mixed-port"));
        assert!(
            err.summary.contains("protected field `mixed-port`"),
            "{}",
            err.summary
        );
        let raw = "{\n  \"mixed-port\": 7890,\n  \"dns\": {}\n}";
        assert_eq!(locate_key(raw, "mixed-port", false), (2, 3));
    }

    #[test]
    fn golden_unknown_field_uses_prefix_tie_break() {
        let parsed = json!({ "snif": {} });
        let err = override_doc::validate_document(&parsed).unwrap_err();
        assert_eq!(err.code, "UNKNOWN_FIELD");
        assert!(
            err.summary.contains("did you mean `sniffer`"),
            "{}",
            err.summary
        );
        let raw = "{\n  \"snif\": {}\n}";
        assert_eq!(locate_key(raw, "snif", false), (2, 3));
    }

    #[test]
    fn compose_applies_rule_slots_controlled_overrides_and_locks_last() {
        let profile = json!({
            "proxies": [{"name": "n1", "type": "ss"}],
            "proxy-groups": [{"name": "Proxy", "type": "select", "proxies": ["n1"]}],
            "rules": [
                "DOMAIN-SUFFIX,ads.test,REJECT",
                "DOMAIN-SUFFIX,corp.test,Proxy",
                "MATCH,DIRECT"
            ],
            "dns": {"enable": true, "nameserver": ["1.1.1.1"], "fake-ip-range": "198.18.0.1/16"},
            "secret": "must-be-stripped",
            "external-controller": "0.0.0.0:9090"
        });
        let doc = parse_doc(json!({
            "schema_version": 1,
            "rules": {
                "prepend": ["DOMAIN,first.test,Proxy"],
                "append": ["IP-CIDR,10.0.0.0/8,DIRECT,no-resolve"],
                "disable": ["DOMAIN-SUFFIX,ads.test,REJECT"]
            },
            "overrides": {
                "mixed-port": 7890,
                "allow-lan": false,
                "dns": {"nameserver": ["9.9.9.9"]},
                "tun": {"stack": "gvisor", "mtu": 1400}
            }
        }));
        let profile_map = profile.as_object().unwrap();
        let composed = compose_config(
            Some(profile_map),
            &doc,
            &app_whitelist::AppWhitelistConfig::default(),
            &test_cfg(),
        )
        .unwrap();
        assert_eq!(
            composed["rules"],
            json!([
                "DOMAIN,first.test,Proxy",
                "DOMAIN-SUFFIX,corp.test,Proxy",
                "MATCH,DIRECT",
                "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve"
            ])
        );
        assert_eq!(composed["mixed-port"], 7890);
        assert_eq!(composed["allow-lan"], false);
        assert_eq!(composed["bind-address"], "127.0.0.1");
        assert_eq!(composed["dns"]["nameserver"], json!(["9.9.9.9"]));
        assert_eq!(composed["dns"]["enable"], true);
        assert_eq!(composed["tun"]["stack"], "gvisor");
        assert_eq!(composed["tun"]["mtu"], 1400);
        assert_eq!(composed["tun"]["enable"], false);
        // Control-plane fields stay locked regardless of profile content.
        assert_eq!(composed["external-controller"], "127.0.0.1:53671");
        assert_eq!(
            composed["secret"],
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        );
        assert_eq!(composed["log-level"], "warning");
    }

    #[test]
    fn compose_honors_log_level_and_allow_lan_opt_in() {
        let mut cfg = test_cfg();
        cfg.log_level = "info".to_string();
        let doc = parse_doc(json!({
            "schema_version": 1,
            "overrides": {"allow-lan": true}
        }));
        let composed = compose_config(
            None,
            &doc,
            &app_whitelist::AppWhitelistConfig::default(),
            &cfg,
        )
        .unwrap();
        assert_eq!(composed["log-level"], "info");
        assert_eq!(composed["allow-lan"], true);
        assert_eq!(composed["bind-address"], "*");

        let collision = parse_doc(json!({
            "schema_version": 1,
            "overrides": {"mixed-port": 53671}
        }));
        let err = compose_config(
            None,
            &collision,
            &app_whitelist::AppWhitelistConfig::default(),
            &cfg,
        )
        .unwrap_err();
        assert!(err.contains("control API port"), "{err}");
    }

    #[test]
    fn non_subscription_profile_and_override_providers_use_public_url_policy() {
        let cfg = test_cfg();
        let whitelist = app_whitelist::AppWhitelistConfig::default();
        let empty_doc = parse_doc(json!({}));
        for bad in [
            "http://localhost.:8080/rules.yaml",
            "http://foo.local./rules.yaml",
            "http://127.1/rules.yaml",
            "http://0.1.2.3/rules.yaml",
            "http://198.18.0.1/rules.yaml",
        ] {
            let profile = json!({
                "proxies": [],
                "rule-providers": {
                    "bad": {"type": "http", "behavior": "domain", "url": bad}
                }
            });
            let root = profile.as_object().unwrap();
            let err = compose_config(Some(root), &empty_doc, &whitelist, &cfg).unwrap_err();
            assert!(err.contains("unsafe provider URL"), "{bad}: {err}");
        }

        let good_profile = json!({
            "proxies": [],
            "proxy-providers": {
                "ok": {"type": "http", "url": "https://providers.example.test/nodes.yaml"}
            }
        });
        let composed = compose_config(good_profile.as_object(), &empty_doc, &whitelist, &cfg)
            .expect("public provider URL stays accepted");
        assert_eq!(
            composed["proxy-providers"]["ok"]["url"],
            "https://providers.example.test/nodes.yaml"
        );

        let bad_override = json!({
            "rule-providers": {
                "bad": {"type": "http", "url": "http://localhost.:8080/rules.yaml"}
            }
        });
        let err = override_doc::validate_document(&bad_override).unwrap_err();
        assert_eq!(err.code, "INVALID_VALUE");
        let non_http = json!({
            "proxy-providers": {
                "local": {"type": "file", "path": "./ruleset/local.yaml"}
            }
        });
        assert_eq!(
            override_doc::validate_document(&non_http).unwrap_err().code,
            "INVALID_VALUE"
        );
        let good_override = json!({
            "rule-providers": {
                "ok": {"type": "http", "url": "https://rules.example.test/rules.yaml"}
            }
        });
        let doc =
            override_doc::validate_document(&good_override).expect("public override provider");
        let composed = compose_config(None, &doc, &whitelist, &cfg).unwrap();
        assert_eq!(
            composed["rule-providers"]["ok"]["url"],
            "https://rules.example.test/rules.yaml"
        );
    }

    #[test]
    fn tun_linkage_injects_neutral_dns_and_tailscale_baseline() {
        let mut composed = Map::new();
        composed.insert("tun".into(), json!({"stack": "mixed", "mtu": 1400}));
        let mut override_root = Map::new();
        override_root.insert("tun".into(), json!({"stack": "mixed", "mtu": 1400}));
        apply_tun_linkage(&mut composed, &override_root, None, true);
        let tun = composed["tun"].as_object().unwrap();
        assert_eq!(tun["enable"], json!(true));
        assert_eq!(tun["stack"], json!("mixed"));
        assert_eq!(tun["mtu"], json!(1400));
        assert_eq!(tun["device"], json!("Weir"));
        assert_eq!(tun["auto-route"], json!(true));
        assert_eq!(tun["dns-hijack"], json!(["any:53"]));
        let excludes = tun["route-exclude-address"].as_array().unwrap();
        assert!(excludes.contains(&json!("100.64.0.0/10")));
        let dns = composed["dns"].as_object().unwrap();
        assert_eq!(dns["enable"], json!(true));
        assert_eq!(dns["enhanced-mode"], json!("fake-ip"));
        assert_eq!(dns["default-nameserver"], json!(["1.1.1.1", "8.8.8.8"]));
        assert_eq!(dns["nameserver"], json!(["1.1.1.1", "8.8.8.8"]));
        let filter = dns["fake-ip-filter"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>();
        for required in [
            "*.lan",
            "*.local",
            "dns.msftncsi.com",
            "www.msftconnecttest.com",
            "time.*.com",
            "pool.ntp.org",
            "captive.apple.com",
            "*.ts.net",
        ] {
            assert!(filter.contains(&required), "missing {required}");
        }
    }

    #[test]
    fn tun_linkage_preserves_profile_dns_and_only_fills_missing_keys() {
        // Explicit disable is fully respected.
        let mut composed = Map::new();
        composed.insert(
            "dns".into(),
            json!({"enable": false, "nameserver": ["1.1.1.1"]}),
        );
        let mut override_root = Map::new();
        override_root.insert("dns".into(), json!({"enable": false}));
        apply_tun_linkage(&mut composed, &override_root, None, true);
        assert_eq!(
            composed["dns"],
            json!({"enable": false, "nameserver": ["1.1.1.1"]})
        );

        // Profile-provided default-nameserver is kept; missing pieces are filled.
        let mut composed = Map::new();
        composed.insert(
            "dns".into(),
            json!({
                "enable": true,
                "enhanced-mode": "fake-ip",
                "default-nameserver": ["9.9.9.9"],
                "fake-ip-filter": ["only.example"]
            }),
        );
        let mut profile_root = Map::new();
        profile_root.insert(
            "dns".into(),
            json!({
                "enable": true,
                "default-nameserver": ["9.9.9.9"],
                "fake-ip-filter": ["only.example"]
            }),
        );
        apply_tun_linkage(&mut composed, &Map::new(), Some(&profile_root), true);
        let dns = composed["dns"].as_object().unwrap();
        assert_eq!(dns["default-nameserver"], json!(["9.9.9.9"]));
        assert_eq!(dns["nameserver"], json!(["1.1.1.1", "8.8.8.8"]));
        assert_eq!(
            dns["fake-ip-filter"],
            json!(["only.example"]),
            "explicit filter must win"
        );

        // Existing route-exclude entries are preserved and 100.64.0.0/10 appended.
        let mut composed = Map::new();
        composed.insert(
            "tun".into(),
            json!({"route-exclude-address": ["192.168.0.0/16"]}),
        );
        let mut override_root = Map::new();
        override_root.insert(
            "tun".into(),
            json!({"route-exclude-address": ["192.168.0.0/16"]}),
        );
        apply_tun_linkage(&mut composed, &override_root, None, true);
        assert_eq!(
            composed["tun"]["route-exclude-address"],
            json!(["100.64.0.0/10", "192.168.0.0/16"])
        );
    }

    #[test]
    fn tun_linkage_defaults_to_mixed_stack_and_honors_explicit_stack() {
        let mut composed = Map::new();
        let override_root = Map::new();
        apply_tun_linkage(&mut composed, &override_root, None, true);
        assert_eq!(composed["tun"]["stack"], json!("mixed"));

        let mut composed = Map::new();
        composed.insert("tun".into(), json!({"stack": "gvisor"}));
        let mut override_root = Map::new();
        override_root.insert("tun".into(), json!({"stack": "gvisor"}));
        apply_tun_linkage(&mut composed, &override_root, None, true);
        assert_eq!(composed["tun"]["stack"], json!("gvisor"));

        let mut composed = Map::new();
        composed.insert("tun".into(), json!({"stack": "system"}));
        let mut profile_root = Map::new();
        profile_root.insert("tun".into(), json!({"stack": "system"}));
        apply_tun_linkage(&mut composed, &Map::new(), Some(&profile_root), true);
        assert_eq!(composed["tun"]["stack"], json!("system"));
    }

    #[test]
    fn tun_linkage_forces_enable_false_when_switch_is_off() {
        let mut composed = Map::new();
        composed.insert("tun".into(), json!({"enable": true, "stack": "system"}));
        let mut override_root = Map::new();
        override_root.insert("tun".into(), json!({"stack": "system"}));
        apply_tun_linkage(&mut composed, &override_root, None, false);
        assert_eq!(composed["tun"]["enable"], json!(false));
        assert_eq!(composed["tun"]["stack"], json!("system"));
        assert!(composed.get("dns").is_none());

        let mut composed = Map::new();
        let override_root = Map::new();
        apply_tun_linkage(&mut composed, &override_root, None, false);
        assert!(composed.get("tun").is_none());
    }

    #[test]
    fn geodata_mirror_defaults_are_injected_only_when_absent() {
        let mut composed = Map::new();
        let override_root = Map::new();
        apply_geodata_defaults(&mut composed, &override_root, None);
        let geox = composed["geox-url"].as_object().unwrap();
        assert!(
            geox["geosite"]
                .as_str()
                .unwrap()
                .contains("meta-rules-dat@release/geosite.dat")
        );
        assert!(geox["geoip"].as_str().unwrap().contains("geoip.dat"));

        // override.json wins, even with a partial custom map
        let mut composed = Map::new();
        let mut override_root = Map::new();
        override_root.insert(
            "geox-url".into(),
            json!({"geosite": "https://example.test/geosite.dat"}),
        );
        apply_geodata_defaults(&mut composed, &override_root, None);
        assert!(composed.get("geox-url").is_none());
        assert_eq!(
            composed["geodata-loader"],
            json!("memconservative"),
            "loader default still applies when only geox-url is customised"
        );

        // profile.yaml with geox-url (including an explicit empty object) wins
        let mut composed = Map::new();
        let mut profile_root = Map::new();
        profile_root.insert("geox-url".into(), json!({}));
        apply_geodata_defaults(&mut composed, &Map::new(), Some(&profile_root));
        assert!(composed.get("geox-url").is_none());
        assert!(override_doc::validate_legacy_type("geox-url", &json!({})).is_ok());
        assert!(override_doc::validate_legacy_type("geox-url", &json!("bad")).is_err());
    }

    #[test]
    fn geodata_loader_defaults_to_memconservative_and_respects_explicit_values() {
        let mut composed = Map::new();
        apply_geodata_defaults(&mut composed, &Map::new(), None);
        assert_eq!(composed["geodata-loader"], json!("memconservative"));
        let text = serde_json::to_string(&composed).unwrap();
        assert!(text.contains("\"geodata-loader\":\"memconservative\""));

        // A different loader works without re-fetching geodata.
        let mut composed = Map::new();
        let mut override_root = Map::new();
        override_root.insert("geodata-loader".into(), json!("standard"));
        apply_geodata_defaults(&mut composed, &override_root, None);
        assert!(composed.get("geodata-loader").is_none());
        assert!(composed.get("geox-url").is_some());

        // Top-level override schema accepts the field and requires a string.
        let parsed: Value = serde_json::from_str(r#"{"geodata-loader":"standard"}"#).unwrap();
        assert!(override_doc::validate_document(&parsed).is_ok());
        assert!(override_doc::validate_legacy_type("geodata-loader", &json!("standard")).is_ok());
        assert!(override_doc::validate_legacy_type("geodata-loader", &json!(true)).is_err());

        // profile.yaml explicit value also wins.
        let mut composed = Map::new();
        let mut profile_root = Map::new();
        profile_root.insert("geodata-loader".into(), json!("standard"));
        apply_geodata_defaults(&mut composed, &Map::new(), Some(&profile_root));
        assert!(composed.get("geodata-loader").is_none());
    }

    #[test]
    fn preflight_geodata_is_shared_with_runtime_dir() {
        let root = std::env::temp_dir().join(format!("weir-geodata-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let paths = RuntimePaths::new(&root);
        fs::create_dir_all(&paths.preflight_data).unwrap();
        fs::create_dir_all(&paths.run).unwrap();
        fs::write(paths.preflight_data.join("GeoSite.dat"), b"geosite-bytes").unwrap();
        share_preflight_geodata(&paths);
        assert_eq!(
            fs::read(paths.run.join("GeoSite.dat")).unwrap(),
            b"geosite-bytes"
        );
        let _ = fs::remove_dir_all(&root);
    }

    fn unique_test_dir(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "weir-config-pipeline-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ))
    }

    fn assert_no_preflight_temp_files(paths: &RuntimePaths) {
        let leftovers: Vec<String> = fs::read_dir(&paths.tmp)
            .map(|entries| {
                entries
                    .filter_map(|entry| entry.ok())
                    .map(|entry| entry.file_name().to_string_lossy().to_string())
                    .filter(|name| name.starts_with("preflight-"))
                    .collect()
            })
            .unwrap_or_default();
        assert!(
            leftovers.is_empty(),
            "preflight temp files were not cleaned up: {leftovers:?}"
        );
    }

    #[test]
    fn preflight_temp_names_are_unique_across_concurrent_runs() {
        let root = unique_test_dir("names");
        let paths = RuntimePaths::new(&root);
        let mut threads = Vec::new();
        for _ in 0..8 {
            let paths = paths.clone();
            threads.push(std::thread::spawn(move || {
                (0..16)
                    .map(|_| preflight_temp_files(&paths))
                    .collect::<Vec<_>>()
            }));
        }
        let mut names = std::collections::HashSet::new();
        let pid = std::process::id();
        for thread in threads {
            for (config, log) in thread.join().expect("preflight naming thread") {
                let config_name = config
                    .file_name()
                    .expect("config file name")
                    .to_string_lossy()
                    .to_string();
                let log_name = log
                    .file_name()
                    .expect("log file name")
                    .to_string_lossy()
                    .to_string();
                let prefix = format!("preflight-{pid}-");
                assert!(config_name.starts_with(&prefix), "{config_name}");
                assert!(log_name.starts_with(&prefix), "{log_name}");
                assert!(config_name.ends_with(".json"), "{config_name}");
                assert!(log_name.ends_with(".log"), "{log_name}");
                assert_eq!(
                    config_name.trim_end_matches(".json"),
                    log_name.trim_end_matches(".log"),
                    "config and log must share the same nonce"
                );
                assert_ne!(config_name, format!("preflight-{pid}.json"));
                assert!(names.insert(config_name));
                assert!(names.insert(log_name));
            }
        }
        assert_eq!(names.len(), 8 * 16 * 2);
    }

    #[test]
    fn preflight_cleans_unique_temp_files_on_error_paths() {
        let root = unique_test_dir("cleanup");
        let paths = RuntimePaths::new(&root);
        paths.ensure_dirs().unwrap();
        fs::write(&paths.override_json, "{\n}\n").unwrap();
        let cfg = test_cfg();

        // Missing core binary: the composed temp file is staged, then cleaned.
        let missing_bin = root.join("missing-core.exe");
        let report =
            preflight_override_text(&paths, &missing_bin, "{\n}\n", "override.json", false, &cfg);
        assert!(!report.valid);
        let missing_issue = report.issue.as_ref().expect("missing core issue");
        assert!(missing_issue.summary.contains("core binary missing"));
        assert_eq!(missing_issue.file, "missing-core.exe");
        assert_ne!(missing_issue.file, "override.json");
        assert_no_preflight_temp_files(&paths);

        // A binary that fails to spawn after both temp paths were created must
        // still leave no preflight config or log behind.
        let fake_bin = root.join("fake-core.exe");
        fs::write(&fake_bin, b"not a real executable").unwrap();
        let report =
            preflight_override_text(&paths, &fake_bin, "{\n}\n", "override.json", false, &cfg);
        assert!(!report.valid);
        assert_no_preflight_temp_files(&paths);

        // The RAII guard also cleans up when files were created directly.
        {
            let files = PreflightTempGuard::new(&paths);
            fs::write(&files.config, b"{}").unwrap();
            fs::write(&files.log, b"log").unwrap();
        }
        assert_no_preflight_temp_files(&paths);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn profile_bom_parses_and_missing_core_attribution_points_at_core() {
        let root = unique_test_dir("bom-missing-core");
        let paths = RuntimePaths::new(&root);
        paths.ensure_dirs().unwrap();
        fs::write(&paths.override_json, "{\n}\n").unwrap();
        let profile = "\u{feff}proxies:\n  - { name: \"BOM Node\", type: trojan, server: node.example.test, port: 443, password: p }\nproxy-groups:\n  - name: \"PROXY\"\n    type: select\n    proxies: [\"BOM Node\"]\nrules:\n  - \"MATCH,PROXY\"\n";
        let missing_bin = root.join("mihomo.exe");

        let report = preflight_profile_text(&paths, &missing_bin, profile, &test_cfg());
        assert!(!report.valid);
        let issue = report.issue.expect("missing core issue");
        assert_eq!(issue.summary, "core binary missing for preflight");
        assert_eq!(issue.file, "mihomo.exe");
        assert_eq!((issue.line, issue.column), (1, 1));
        assert_ne!(issue.file, "override.json");
        assert!(issue.detail.contains("mihomo.exe"));
        assert_no_preflight_temp_files(&paths);

        fs::write(&paths.profile_yaml, profile).unwrap();
        let report = preflight_override_text(
            &paths,
            &missing_bin,
            "{\n}\n",
            "override.json",
            false,
            &test_cfg(),
        );
        assert!(!report.valid);
        let issue = report
            .issue
            .expect("missing core issue with active BOM profile");
        assert_eq!(issue.summary, "core binary missing for preflight");
        assert_eq!(issue.file, "mihomo.exe");
        assert_ne!(issue.file, "override.json");
        assert_no_preflight_temp_files(&paths);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn compose_never_leaks_external_listeners_and_keeps_weir_control_fields() {
        let cfg = test_cfg();
        let whitelist = app_whitelist::AppWhitelistConfig::default();
        let profile = json!({
            "proxies": [{"name": "n1", "type": "ss", "server": "a.test", "port": 443, "cipher": "aes-128-gcm", "password": "p"}],
            "mixed-port": 7890,
            "port": 7891,
            "socks-port": 7892,
            "redir-port": 7893,
            "tproxy-port": 7894,
            "listeners": [{"name": "evil", "type": "http", "port": 18080}],
            "external-controller": "0.0.0.0:9090",
            "external-controller-tls": "0.0.0.0:9443",
            "external-controller-pipe": "\\\\.\\pipe\\evil",
            "external-controller-cors": {"allow-origins": ["*"]},
            "external-ui": "ui",
            "external-doh-server": "https://doh.example.test/dns-query",
            "secret": "external-secret-must-be-stripped",
            "bind-address": "*",
            "allow-lan": true,
            "authentication": ["user:pass"],
            "tunnels": ["tcp://1.1.1.1:53/8.8.8.8:53"]
        });
        let doc = parse_doc(json!({}));
        let composed =
            compose_config(profile.as_object(), &doc, &whitelist, &cfg).expect("profile composes");
        assert_eq!(composed["mixed-port"], cfg.mixed_port);
        assert_eq!(
            composed["external-controller"],
            format!("127.0.0.1:{}", cfg.api_port)
        );
        assert_eq!(composed["secret"], cfg.secret);
        assert_eq!(composed["bind-address"], "127.0.0.1");
        assert_eq!(composed["allow-lan"], false);
        for field in [
            "port",
            "socks-port",
            "redir-port",
            "tproxy-port",
            "listeners",
            "external-controller-tls",
            "external-controller-pipe",
            "external-controller-cors",
            "external-ui",
            "external-doh-server",
            "authentication",
            "tunnels",
        ] {
            assert!(
                !composed.contains_key(field),
                "external field `{field}` leaked into composed config"
            );
        }

        // Controlled overrides may still re-add only the allowed listener fields.
        let controlled = parse_doc(json!({
            "schema_version": 1,
            "overrides": {
                "mixed-port": 7890,
                "port": 7891,
                "socks-port": 7892,
                "allow-lan": true
            }
        }));
        let composed = compose_config(profile.as_object(), &controlled, &whitelist, &cfg)
            .expect("controlled overrides apply");
        assert_eq!(composed["mixed-port"], 7890);
        assert_eq!(composed["port"], 7891);
        assert_eq!(composed["socks-port"], 7892);
        assert_eq!(composed["allow-lan"], true);
        assert_eq!(composed["bind-address"], "*");
        assert!(!composed.contains_key("redir-port"));
        assert!(!composed.contains_key("tproxy-port"));
        assert!(!composed.contains_key("listeners"));

        // Direct/structured overrides cannot sneak redir-port/tproxy-port in.
        assert_eq!(
            override_doc::validate_document(&json!({"redir-port": 7893}))
                .unwrap_err()
                .code,
            "PROTECTED_FIELD"
        );
        assert_eq!(
            override_doc::validate_document(
                &json!({"schema_version": 1, "overrides": {"tproxy-port": 7894}})
            )
            .unwrap_err()
            .code,
            "UNKNOWN_FIELD"
        );
    }

    #[test]
    fn compose_strips_dns_listen_and_preserves_safe_dns_keys() {
        let cfg = test_cfg();
        let whitelist = app_whitelist::AppWhitelistConfig::default();
        let profile = json!({
            "proxies": [{"name": "n1", "type": "ss", "server": "a.test", "port": 443, "cipher": "aes-128-gcm", "password": "p"}],
            "dns": {
                "enable": true,
                "listen": "0.0.0.0:53",
                "enhanced-mode": "fake-ip",
                "fake-ip-range": "198.18.0.1/16",
                "fake-ip-filter": ["*.lan"],
                "default-nameserver": ["223.5.5.5"],
                "nameserver": ["1.1.1.1"],
                "fallback": ["8.8.8.8"],
                "nameserver-policy": {
                    "geosite:cn": ["223.5.5.5"],
                    "geosite:private": ["192.168.1.1"]
                }
            }
        });
        let doc = parse_doc(json!({}));
        // TUN off still strips dns.listen.
        let composed =
            compose_config(profile.as_object(), &doc, &whitelist, &cfg).expect("composes");
        let dns = composed["dns"].as_object().expect("dns object");
        assert!(!dns.contains_key("listen"), "dns.listen must be stripped");
        assert_eq!(dns["enable"], true);
        assert_eq!(dns["enhanced-mode"], "fake-ip");
        assert_eq!(dns["fake-ip-range"], "198.18.0.1/16");
        assert_eq!(dns["default-nameserver"], json!(["223.5.5.5"]));
        assert_eq!(dns["nameserver"], json!(["1.1.1.1"]));
        assert_eq!(dns["fallback"], json!(["8.8.8.8"]));
        assert_eq!(dns["nameserver-policy"]["geosite:cn"], json!(["223.5.5.5"]));
        assert_eq!(
            dns["nameserver-policy"]["geosite:private"],
            json!(["192.168.1.1"])
        );

        // TUN on also strips dns.listen and keeps the safe keys.
        let mut tun_cfg = cfg.clone();
        tun_cfg.tun_enabled = true;
        let composed = compose_config(profile.as_object(), &doc, &whitelist, &tun_cfg)
            .expect("composes with tun");
        assert_eq!(composed["tun"]["enable"], true);
        assert_eq!(composed["tun"]["device"], "Weir");
        assert!(!composed["dns"].as_object().unwrap().contains_key("listen"));
        assert!(composed["dns"]["nameserver-policy"]["geosite:cn"].is_array());

        // Legacy + structured override DNS with listen is sanitized, not rejected.
        let override_doc_parsed = parse_doc(json!({
            "schema_version": 1,
            "dns": {"enable": true, "listen": "127.0.0.1:53", "nameserver": ["2.2.2.2"]},
            "overrides": {
                "dns": {"listen": "0.0.0.0:53", "nameserver": ["9.9.9.9"]}
            }
        }));
        let composed = compose_config(profile.as_object(), &override_doc_parsed, &whitelist, &cfg)
            .expect("dns.listen is sanitized, not an apply failure");
        let dns = composed["dns"].as_object().unwrap();
        assert!(!dns.contains_key("listen"));
        assert_eq!(dns["nameserver"], json!(["9.9.9.9"]));
        assert_eq!(dns["enable"], true);

        // Legacy-only DNS listen is stripped as well.
        let legacy_only = parse_doc(json!({
            "dns": {"enable": true, "listen": "127.0.0.1:53"}
        }));
        let composed = compose_config(None, &legacy_only, &whitelist, &cfg).expect("composes");
        let dns = composed["dns"].as_object().unwrap();
        assert!(!dns.contains_key("listen"));
        assert_eq!(dns["enable"], true);
    }

    #[test]
    fn bound_free_port_in_dns_listen_is_stripped_from_composed_config() {
        let occupied = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bound conflict port");
        let listen = occupied.local_addr().expect("conflict addr").to_string();
        let cfg = test_cfg();
        let whitelist = app_whitelist::AppWhitelistConfig::default();
        let profile = json!({
            "proxies": [{"name": "n1", "type": "ss", "server": "a.test", "port": 443, "cipher": "aes-128-gcm", "password": "p"}],
            "dns": {"enable": true, "listen": listen.clone(), "nameserver": ["1.1.1.1"]}
        });
        let composed = compose_config(profile.as_object(), &parse_doc(json!({})), &whitelist, &cfg)
            .expect("composes");
        assert!(
            !composed["dns"].as_object().unwrap().contains_key("listen"),
            "occupied dns.listen must never reach the composed config"
        );
        let structured = parse_doc(json!({
            "schema_version": 1,
            "overrides": {"dns": {"listen": listen.clone()}}
        }));
        let composed =
            compose_config(None, &structured, &whitelist, &cfg).expect("structured composes");
        assert!(
            !composed["dns"].as_object().unwrap().contains_key("listen"),
            "occupied structured overrides.dns.listen must be stripped"
        );
        drop(occupied);
    }

    #[test]
    fn tun_linkage_forces_weir_device_and_rejects_external_enable() {
        let cfg_off = test_cfg();
        let mut cfg_on = test_cfg();
        cfg_on.tun_enabled = true;
        let whitelist = app_whitelist::AppWhitelistConfig::default();

        let external_tun_profile = json!({
            "proxies": [{"name": "n1", "type": "ss", "server": "a.test", "port": 443, "cipher": "aes-128-gcm", "password": "p"}],
            "tun": {"enable": true, "device": "evil", "stack": "system", "auto-route": true}
        });
        let doc = parse_doc(json!({
            "schema_version": 1,
            "overrides": {"tun": {"mtu": 1400}}
        }));

        // TUN switch off: external enable=true is neutralized.
        let composed = compose_config(external_tun_profile.as_object(), &doc, &whitelist, &cfg_off)
            .expect("composes with tun off");
        assert_eq!(composed["tun"]["enable"], false);
        assert_eq!(composed["tun"]["stack"], "system");

        // Empty external tun object also gets enable=false.
        let empty_tun_profile = json!({
            "proxies": [{"name": "n1", "type": "ss", "server": "a.test", "port": 443, "cipher": "aes-128-gcm", "password": "p"}],
            "tun": {}
        });
        let composed = compose_config(
            empty_tun_profile.as_object(),
            &parse_doc(json!({})),
            &whitelist,
            &cfg_off,
        )
        .expect("composes with empty tun");
        assert_eq!(composed["tun"]["enable"], false);

        // No external tun anywhere: no tun object is synthesized.
        let composed = compose_config(None, &parse_doc(json!({})), &whitelist, &cfg_off)
            .expect("composes without tun");
        assert!(composed.get("tun").is_none());

        // TUN switch on: Weir owns enable/device, controlled keys still apply.
        let composed = compose_config(external_tun_profile.as_object(), &doc, &whitelist, &cfg_on)
            .expect("composes with tun on");
        assert_eq!(composed["tun"]["enable"], true);
        assert_eq!(composed["tun"]["device"], "Weir");
        assert_eq!(composed["tun"]["stack"], "system");
        assert_eq!(composed["tun"]["mtu"], 1400);
        assert_eq!(composed["tun"]["auto-route"], true);

        // Profile trying to disable TUN cannot win while Weir switch is on.
        let disabling_profile = json!({
            "proxies": [{"name": "n1", "type": "ss", "server": "a.test", "port": 443, "cipher": "aes-128-gcm", "password": "p"}],
            "tun": {"enable": false, "device": "evil", "stack": "gvisor"}
        });
        let composed = compose_config(
            disabling_profile.as_object(),
            &parse_doc(json!({})),
            &whitelist,
            &cfg_on,
        )
        .expect("composes with tun on");
        assert_eq!(composed["tun"]["enable"], true);
        assert_eq!(composed["tun"]["device"], "Weir");
        assert_eq!(composed["tun"]["stack"], "gvisor");
    }

    #[test]
    fn compose_sanitizes_json_provider_paths_for_profile_and_legacy() {
        let cfg = test_cfg();
        let whitelist = app_whitelist::AppWhitelistConfig::default();
        let profile = json!({
            "proxies": [],
            "rule-providers": {
                "safe": {"type": "http", "behavior": "domain", "url": "https://rules.example.test/a.yaml", "path": "./ruleset/safe.yaml"},
                "traversal": {"type": "http", "behavior": "domain", "url": "https://rules.example.test/b.yaml", "path": "../../escape.yaml"},
                "drive": {"type": "http", "behavior": "domain", "url": "https://rules.example.test/c.yaml", "path": "C:\\ruleset\\x.yaml"},
                "backslash": {"type": "http", "behavior": "domain", "url": "https://rules.example.test/d.yaml", "path": "ruleset\\x.yaml"}
            },
            "proxy-providers": {
                "safe-provider": {"type": "http", "url": "https://providers.example.test/nodes.yaml", "path": "providers/nodes.yaml"},
                "unsafe-provider": {"type": "http", "url": "https://providers.example.test/other.yaml", "path": "/etc/passwd"}
            }
        });
        let composed = compose_config(profile.as_object(), &parse_doc(json!({})), &whitelist, &cfg)
            .expect("profile providers sanitized");
        assert_eq!(
            composed["rule-providers"]["safe"]["path"],
            "ruleset/safe.yaml"
        );
        for name in ["traversal", "drive", "backslash"] {
            assert!(
                composed["rule-providers"][name].get("path").is_none(),
                "{name} unsafe path must be removed"
            );
            assert_eq!(
                composed["rule-providers"][name]["url"],
                json!(profile["rule-providers"][name]["url"]),
                "provider stays even when path was unsafe"
            );
        }
        assert_eq!(
            composed["proxy-providers"]["safe-provider"]["path"],
            "providers/nodes.yaml"
        );
        assert!(
            composed["proxy-providers"]["unsafe-provider"]
                .get("path")
                .is_none()
        );

        // Legacy override provider sections get the same path sanitization.
        let legacy = parse_doc(json!({
            "rule-providers": {
                "ok": {"type": "http", "behavior": "domain", "url": "https://rules.example.test/ok.yaml", "path": "./ruleset/ok.yaml"},
                "bad": {"type": "http", "behavior": "domain", "url": "https://rules.example.test/bad.yaml", "path": "../escape.yaml"}
            }
        }));
        let composed = compose_config(None, &legacy, &whitelist, &cfg).expect("legacy composes");
        assert_eq!(composed["rule-providers"]["ok"]["path"], "ruleset/ok.yaml");
        assert!(composed["rule-providers"]["bad"].get("path").is_none());
    }

    #[test]
    fn ensure_provider_dirs_only_creates_safe_sandbox_dirs() {
        let root = unique_test_dir("provider-dirs");
        let paths = RuntimePaths::new(&root);
        let composed = json!({
            "rule-providers": {
                "safe": {"type": "http", "url": "https://rules.example.test/a.yaml", "path": "./ruleset/nested/a.yaml"},
                "unsafe": {"type": "http", "url": "https://rules.example.test/b.yaml", "path": "../../escape.yaml"}
            }
        });
        ensure_provider_dirs(
            &[paths.preflight_data.as_path(), paths.run.as_path()],
            composed.as_object().unwrap(),
        );
        assert!(paths.preflight_data.join("ruleset/nested").is_dir());
        assert!(paths.run.join("ruleset/nested").is_dir());
        assert!(!root.join("escape.yaml").exists());
        assert!(!root.parent().unwrap().join("escape.yaml").exists());
        let _ = fs::remove_dir_all(&root);
    }

    fn fake_cfg(api_port: u16) -> PipelineConfig {
        let mut cfg = test_cfg();
        cfg.api_port = api_port;
        cfg.core_running = true;
        cfg
    }

    fn configure_test_stream(stream: TcpStream) -> std::io::Result<TcpStream> {
        // Windows can inherit non-blocking state from a non-blocking listener.
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(SOCKET_IO_TIMEOUT))?;
        stream.set_write_timeout(Some(SOCKET_IO_TIMEOUT))?;
        Ok(stream)
    }

    fn read_test_request_path(stream: &mut TcpStream) -> Option<String> {
        let mut reader = BufReader::new(stream);
        let mut request_line = String::new();
        if reader.read_line(&mut request_line).ok()? == 0 {
            return None;
        }
        let path = request_line
            .split_whitespace()
            .nth(1)
            .unwrap_or("/")
            .to_string();
        let mut header_bytes = request_line.len();
        let mut content_length = 0usize;
        loop {
            let mut line = String::new();
            let read = reader.read_line(&mut line).ok()?;
            header_bytes += read;
            if header_bytes > MAX_REQUEST_HEADER_BYTES {
                return None;
            }
            if read == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse::<usize>().ok()?;
                if content_length > MAX_REQUEST_BODY_BYTES {
                    return None;
                }
            }
        }
        let mut remaining = content_length;
        let mut scratch = [0u8; 512];
        while remaining > 0 {
            let limit = remaining.min(scratch.len());
            let read = reader.read(&mut scratch[..limit]).ok()?;
            if read == 0 {
                return None;
            }
            remaining -= read;
        }
        Some(path)
    }

    fn drain_peer_close(stream: &mut TcpStream) {
        let deadline = Instant::now() + PEER_CLOSE_WAIT;
        let mut drain = [0u8; 64];
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            if stream.set_read_timeout(Some(remaining)).is_err() {
                break;
            }
            match stream.read(&mut drain) {
                Ok(0) => break,
                Ok(_) => continue,
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    }

    fn write_test_response(
        stream: &mut TcpStream,
        status_line: &str,
        content_type: Option<&str>,
        body: &str,
    ) -> std::io::Result<()> {
        let mut head = format!("HTTP/1.1 {status_line}\r\n");
        if let Some(content_type) = content_type {
            head.push_str("Content-Type: ");
            head.push_str(content_type);
            head.push_str("\r\n");
        }
        head.push_str(&format!(
            "Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        ));
        stream.write_all(head.as_bytes())?;
        stream.write_all(body.as_bytes())?;
        stream.flush()?;
        let _ = stream.shutdown(Shutdown::Write);
        drain_peer_close(stream);
        Ok(())
    }

    fn serve_fake_api_connection(stream: TcpStream, status_line: &str, body: &str) {
        let Ok(mut stream) = configure_test_stream(stream) else {
            return;
        };
        if read_test_request_path(&mut stream).is_some() {
            let _ = write_test_response(&mut stream, status_line, Some("application/json"), body);
        }
    }

    fn spawn_fake_api(status_line: &'static str, body: String) -> (u16, JoinHandle<()>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind fake core API");
        listener
            .set_nonblocking(true)
            .expect("nonblocking fake core API");
        let port = listener.local_addr().expect("fake API addr").port();
        let handle = std::thread::spawn(move || {
            let deadline = Instant::now() + ACCEPT_TIMEOUT;
            loop {
                match listener.accept() {
                    Ok((stream, _)) => {
                        serve_fake_api_connection(stream, status_line, &body);
                        break;
                    }
                    Err(err) if err.kind() == ErrorKind::WouldBlock => {
                        if Instant::now() >= deadline {
                            break;
                        }
                        std::thread::sleep(LISTENER_POLL_INTERVAL);
                    }
                    Err(_) => break,
                }
            }
        });
        (port, handle)
    }

    #[test]
    fn hot_reload_port_conflict_issue_blames_profile_and_restores_previous_bytes() {
        let root = unique_test_dir("hotreload-port");
        let paths = RuntimePaths::new(&root);
        paths.ensure_dirs().unwrap();
        fs::write(&paths.profile_yaml, "proxies: []\n").unwrap();
        fs::write(&paths.effective_config, b"previous-effective-config-bytes").unwrap();
        fs::write(&paths.last_good_config, b"previous-last-good-bytes").unwrap();
        let body =
            json!({"message": "listen tcp 0.0.0.0:53: bind: address already in use"}).to_string();
        let (port, server) = spawn_fake_api("400 Bad Request", body);
        let cfg = fake_cfg(port);
        let result =
            commit_composed_named(&paths, r#"{"mixed-port":53670}"#, &cfg, "override.json");
        server.join().expect("fake API thread");
        let issue = result.issue.expect("hot reload rejection issue");
        assert!(!result.hot_reloaded);
        assert_eq!(issue.file, "profile.yaml");
        assert_ne!(issue.file, "override.json");
        assert!(
            issue
                .summary
                .contains(weir_text!("端口已被占用", "port is already in use")),
            "{}",
            issue.summary
        );
        assert!(
            issue.summary.contains("address already in use"),
            "{}",
            issue.summary
        );
        assert!(issue.detail.contains("HTTP 400"), "{}", issue.detail);
        assert!(
            issue.detail.contains("address already in use"),
            "{}",
            issue.detail
        );
        assert!(issue.detail.chars().count() <= 900);
        assert_eq!(
            fs::read(&paths.effective_config).unwrap(),
            b"previous-effective-config-bytes"
        );
        assert_eq!(
            fs::read(&paths.last_good_config).unwrap(),
            b"previous-last-good-bytes"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn hot_reload_without_profile_blames_config_json_not_override_json() {
        let root = unique_test_dir("hotreload-noprofile");
        let paths = RuntimePaths::new(&root);
        paths.ensure_dirs().unwrap();
        fs::write(&paths.effective_config, b"previous-bytes").unwrap();
        let body = json!({"message": "invalid mode"}).to_string();
        let (port, server) = spawn_fake_api("400 Bad Request", body);
        let cfg = fake_cfg(port);
        let result =
            commit_composed_named(&paths, r#"{"mixed-port":53670}"#, &cfg, "override.json");
        server.join().expect("fake API thread");
        let issue = result.issue.expect("hot reload rejection issue");
        assert_eq!(issue.file, "config.json");
        assert_ne!(issue.file, "override.json");
        assert!(
            issue.summary.contains(weir_text!(
                "配置或字段无效",
                "invalid config or field rejected"
            )),
            "{}",
            issue.summary
        );
        assert!(issue.summary.contains("invalid mode"), "{}", issue.summary);
        assert_eq!(
            fs::read(&paths.effective_config).unwrap(),
            b"previous-bytes"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn hot_reload_provider_failure_is_sanitized_bounded_and_keeps_previous_config() {
        let root = unique_test_dir("hotreload-provider");
        let paths = RuntimePaths::new(&root);
        paths.ensure_dirs().unwrap();
        fs::write(&paths.profile_yaml, "proxies: []\n").unwrap();
        fs::write(&paths.effective_config, b"previous-effective-bytes").unwrap();
        fs::write(&paths.last_good_config, b"previous-last-good-bytes").unwrap();
        let padding = "z".repeat(1200);
        let message = format!(
            "initial rule provider ads error: Get \"https://rules.example.test/ads.yaml?token=supersecrettoken\": dial tcp 127.0.0.1:9: connectex refused; secret=topsecretpassword; C:\\Users\\alice\\Desktop\\weir\\run\\config.json {padding}"
        );
        let body = json!({ "message": message }).to_string();
        let (port, server) = spawn_fake_api("400 Bad Request", body);
        let cfg = fake_cfg(port);
        let result =
            commit_composed_named(&paths, r#"{"mixed-port":53670}"#, &cfg, "override.json");
        server.join().expect("fake API thread");
        let issue = result.issue.expect("hot reload rejection issue");
        assert_eq!(issue.file, "profile.yaml");
        assert_ne!(issue.file, "override.json");
        assert!(
            issue
                .summary
                .contains(weir_text!("提供者下载失败", "provider download failed")),
            "issue summary must identify a provider download failure"
        );
        assert!(issue.detail.chars().count() <= 900);
        assert!(
            issue.detail.contains("HTTP 400"),
            "rejection detail must include HTTP 400"
        );
        let serialized = serde_json::to_string(&issue).unwrap();
        for (idx, leaked) in [
            "supersecrettoken",
            "rules.example.test",
            "topsecretpassword",
            "alice",
            cfg.secret.as_str(),
        ]
        .iter()
        .enumerate()
        {
            assert!(
                !serialized.contains(*leaked),
                "unexpected sensitive token at index {idx}"
            );
        }
        assert!(
            serialized.contains("[redacted-url]"),
            "sanitized issue must include a redacted URL marker"
        );
        assert!(
            serialized.contains("[secret-redacted]"),
            "sanitized issue must include a redacted secret marker"
        );
        assert_eq!(
            fs::read(&paths.effective_config).unwrap(),
            b"previous-effective-bytes"
        );
        assert_eq!(
            fs::read(&paths.last_good_config).unwrap(),
            b"previous-last-good-bytes"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn hot_reload_failure_classification_and_summary_categories() {
        let timeout_err = "PUT /configs -> timeout after 20s: timeout during response read";
        assert_eq!(
            classify_hot_reload_failure(timeout_err),
            ReloadFailureCategory::Timeout
        );
        let summary = hot_reload_failure_summary(
            classify_hot_reload_failure(timeout_err),
            &hot_reload_snippet(timeout_err),
        );
        assert!(
            summary.contains(weir_text!("重载超时", "reload timed out")),
            "timeout summary must mention reload timeout"
        );

        let connect_err = "PUT /configs -> connect failed: connection refused";
        assert_eq!(
            classify_hot_reload_failure(connect_err),
            ReloadFailureCategory::ApiUnreachable
        );
        let summary = hot_reload_failure_summary(
            classify_hot_reload_failure(connect_err),
            &hot_reload_snippet(connect_err),
        );
        assert!(
            summary.contains(weir_text!(
                "无法连接内核控制 API",
                "cannot reach the core control API"
            )),
            "unreachable summary must mention the core control API"
        );

        let port_err =
            "PUT /configs -> HTTP 400: listen tcp 0.0.0.0:53: bind: address already in use";
        assert_eq!(
            classify_hot_reload_failure(port_err),
            ReloadFailureCategory::PortInUse
        );

        let provider_err = "PUT /configs -> HTTP 400: initial rule provider ads error: Get \"https://rules.example.test/ads.yaml?token=abc\": dial tcp 127.0.0.1:9: connectex: connection refused";
        assert_eq!(
            classify_hot_reload_failure(provider_err),
            ReloadFailureCategory::ProviderDownload
        );
        let snippet = hot_reload_snippet(provider_err);
        assert!(
            !snippet.contains("rules.example.test"),
            "provider snippet must omit the provider host"
        );
        assert!(
            !snippet.contains("token=abc"),
            "provider snippet must omit URL tokens"
        );
        assert!(
            snippet.contains("connection refused"),
            "provider snippet must retain the connection error"
        );

        let invalid_err = "PUT /configs -> HTTP 400: invalid mode";
        assert_eq!(
            classify_hot_reload_failure(invalid_err),
            ReloadFailureCategory::InvalidConfig
        );

        let generic_err = "PUT /configs -> HTTP 500: internal error";
        assert_eq!(
            classify_hot_reload_failure(generic_err),
            ReloadFailureCategory::HttpStatus(500)
        );
        let summary = hot_reload_failure_summary(
            classify_hot_reload_failure(generic_err),
            &hot_reload_snippet(generic_err),
        );
        assert!(
            summary.contains("HTTP 500"),
            "HTTP 500 summary must include the status"
        );
    }

    const DAILY_FIXTURE: &str = include_str!("../tests/fixtures/daily-sanitized.yaml");
    const MINIMAL_GEOSITE_DAT: &[u8] = &[
        0x0A, 0x20, 0x0A, 0x02, 0x63, 0x6E, 0x12, 0x10, 0x08, 0x02, 0x12, 0x0C, 0x65, 0x78, 0x61,
        0x6D, 0x70, 0x6C, 0x65, 0x2E, 0x74, 0x65, 0x73, 0x74, 0x12, 0x08, 0x08, 0x00, 0x12, 0x04,
        0x74, 0x65, 0x73, 0x74, 0x0A, 0x1D, 0x0A, 0x07, 0x70, 0x72, 0x69, 0x76, 0x61, 0x74, 0x65,
        0x12, 0x07, 0x08, 0x02, 0x12, 0x03, 0x6C, 0x61, 0x6E, 0x12, 0x09, 0x08, 0x00, 0x12, 0x05,
        0x6C, 0x6F, 0x63, 0x61, 0x6C,
    ];
    static REAL_CORE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn seed_offline_geosite(paths: &RuntimePaths) {
        fs::create_dir_all(&paths.preflight_data).expect("create preflight data dir");
        fs::write(
            paths.preflight_data.join("GeoSite.dat"),
            MINIMAL_GEOSITE_DAT,
        )
        .expect("seed offline GeoSite.dat");
    }

    fn seed_offline_run_geosite(paths: &RuntimePaths) {
        fs::create_dir_all(&paths.run).expect("create runtime data dir");
        fs::write(paths.run.join("GeoSite.dat"), MINIMAL_GEOSITE_DAT)
            .expect("seed offline runtime GeoSite.dat");
    }

    fn test_mihomo_binary() -> Option<PathBuf> {
        if let Ok(env) = std::env::var("WEIR_TEST_MIHOMO") {
            let trimmed = env.trim();
            if !trimmed.is_empty() {
                let path = PathBuf::from(trimmed);
                if path.is_file() {
                    return Some(path);
                }
            }
        }
        let candidate =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../_verify_v020/mihomo.exe");
        candidate.is_file().then_some(candidate)
    }

    fn free_loopback_port_pair() -> (u16, u16) {
        // Real mihomo must bind these ports itself, so both reservations are
        // released before spawning it; holding them simultaneously keeps the
        // pair distinct and leaves only a small, bounded reuse race.
        let mixed = TcpListener::bind(("127.0.0.1", 0)).expect("reserve mixed loopback port");
        let api = TcpListener::bind(("127.0.0.1", 0)).expect("reserve api loopback port");
        let mixed_port = mixed.local_addr().expect("mixed port address").port();
        let api_port = api.local_addr().expect("api port address").port();
        drop(mixed);
        drop(api);
        (mixed_port, api_port)
    }

    fn real_core_cfg() -> PipelineConfig {
        let mut cfg = test_cfg();
        let (mixed_port, api_port) = free_loopback_port_pair();
        cfg.mixed_port = mixed_port;
        cfg.api_port = api_port;
        cfg.tun_enabled = false;
        cfg.core_running = false;
        cfg
    }

    struct TempRootGuard {
        root: PathBuf,
    }

    impl Drop for TempRootGuard {
        fn drop(&mut self) {
            for _ in 0..20 {
                if fs::remove_dir_all(&self.root).is_ok() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }

    fn copy_mihomo_to_temp(root: &Path) -> PathBuf {
        let source = test_mihomo_binary().expect("real-core binary checked");
        let dir = root.join("core");
        fs::create_dir_all(&dir).expect("create core copy dir");
        let target = dir.join("mihomo.exe");
        fs::copy(&source, &target).expect("copy mihomo into temp dir");
        target
    }

    struct RealCore {
        child: std::process::Child,
        root: PathBuf,
    }

    impl RealCore {
        fn read_log(&self) -> String {
            fs::read_to_string(self.root.join("mihomo.log")).unwrap_or_default()
        }
    }

    impl Drop for RealCore {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
            for _ in 0..20 {
                if fs::remove_dir_all(&self.root).is_ok() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }

    fn spawn_real_core_with_initial(
        root: &Path,
        exe: &Path,
        paths: &RuntimePaths,
        cfg: &PipelineConfig,
        initial_config: &str,
    ) -> RealCore {
        paths.ensure_dirs().expect("runtime dirs");
        fs::write(&paths.effective_config, initial_config.as_bytes())
            .expect("write initial config before spawn");
        let log_path = root.join("mihomo.log");
        let log = fs::File::create(&log_path).expect("create mihomo log");
        let mut cmd = Command::new(exe);
        cmd.arg("-f")
            .arg(&paths.effective_config)
            .arg("-d")
            .arg(&paths.run)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::from(
                log.try_clone().expect("clone mihomo log"),
            ))
            .stderr(std::process::Stdio::from(log));
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        let child = cmd.spawn().expect("spawn real mihomo");
        let mut guard = RealCore {
            child,
            root: root.to_path_buf(),
        };
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if mihomo_api::get_version(cfg.api_port, &cfg.secret, Duration::from_millis(300))
                .is_ok()
            {
                break;
            }
            if let Ok(Some(status)) = guard.child.try_wait() {
                let log = guard.read_log();
                panic!(
                    "real mihomo exited early ({status}): {}",
                    truncate(&log, 1200)
                );
            }
            if Instant::now() >= deadline {
                let log = guard.read_log();
                panic!(
                    "real mihomo did not become ready on API port {}: {}",
                    cfg.api_port,
                    truncate(&log, 1200)
                );
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        guard
    }

    fn spawn_real_core(
        root: &Path,
        exe: &Path,
        paths: &RuntimePaths,
        cfg: &PipelineConfig,
    ) -> RealCore {
        let initial = String::from_utf8_lossy(&minimal_base_config(cfg)).to_string();
        spawn_real_core_with_initial(root, exe, paths, cfg, &initial)
    }

    #[derive(Clone, Copy)]
    enum ProviderMode {
        Ok,
        Slow(u64),
        Fail500,
    }

    struct TestProviderServer {
        port: u16,
        mode: std::sync::Arc<std::sync::Mutex<ProviderMode>>,
        requests: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        handle: Option<JoinHandle<()>>,
        connections: std::sync::Arc<std::sync::Mutex<Vec<JoinHandle<()>>>>,
    }

    impl TestProviderServer {
        fn start() -> Self {
            use std::sync::atomic::{AtomicBool, Ordering};
            use std::sync::{Arc, Mutex};

            let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind test provider server");
            listener
                .set_nonblocking(true)
                .expect("nonblocking provider");
            let port = listener.local_addr().expect("provider addr").port();
            let mode = Arc::new(Mutex::new(ProviderMode::Ok));
            let requests = Arc::new(Mutex::new(Vec::new()));
            let stop = Arc::new(AtomicBool::new(false));
            let connections: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));
            let mode_thread = mode.clone();
            let requests_thread = requests.clone();
            let stop_thread = stop.clone();
            let connections_thread = connections.clone();
            let handle = std::thread::spawn(move || {
                while !stop_thread.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let mode_conn = mode_thread.clone();
                            let requests_conn = requests_thread.clone();
                            let spawned = std::thread::Builder::new()
                                .name("test-provider-conn".into())
                                .spawn(move || {
                                    handle_test_provider_connection(
                                        stream,
                                        mode_conn,
                                        requests_conn,
                                    )
                                });
                            match spawned {
                                Ok(connection) => connections_thread
                                    .lock()
                                    .expect("connections lock")
                                    .push(connection),
                                Err(_) => break,
                            }
                        }
                        Err(err) if err.kind() == ErrorKind::WouldBlock => {
                            std::thread::sleep(LISTENER_POLL_INTERVAL);
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                port,
                mode,
                requests,
                stop,
                handle: Some(handle),
                connections,
            }
        }

        fn set_mode(&self, mode: ProviderMode) {
            *self.mode.lock().expect("mode lock") = mode;
        }

        fn request_count(&self) -> usize {
            self.requests.lock().expect("requests lock").len()
        }
    }

    impl Drop for TestProviderServer {
        fn drop(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
            let mut connections = self
                .connections
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            for connection in connections.drain(..) {
                let _ = connection.join();
            }
        }
    }

    fn handle_test_provider_connection(
        stream: TcpStream,
        mode: std::sync::Arc<std::sync::Mutex<ProviderMode>>,
        requests: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    ) {
        let Ok(mut stream) = configure_test_stream(stream) else {
            return;
        };
        let Some(path) = read_test_request_path(&mut stream) else {
            return;
        };
        requests.lock().expect("requests lock").push(path.clone());
        let current = *mode.lock().expect("mode lock");
        let (status_line, content_type, body) = match current {
            ProviderMode::Fail500 => (
                "500 Internal Server Error",
                "text/plain; charset=utf-8",
                "provider error".to_string(),
            ),
            ProviderMode::Slow(ms) => {
                std::thread::sleep(Duration::from_millis(ms));
                ("200 OK", "text/yaml", provider_ok_body(&path).to_string())
            }
            ProviderMode::Ok => ("200 OK", "text/yaml", provider_ok_body(&path).to_string()),
        };
        let _ = write_test_response(&mut stream, status_line, Some(content_type), &body);
    }

    fn provider_ok_body(path: &str) -> &'static str {
        if path.contains("ads") {
            "payload:\n  - '+.ads.example.test'\n"
        } else if path.contains("proxy") {
            "payload:\n  - '+.proxy.example.test'\n"
        } else {
            "payload:\n  - 'DOMAIN-SUFFIX,cn.example.test'\n"
        }
    }

    /// Test-only rewrite of fixture provider URLs to the loopback provider
    /// server (production validation keeps rejecting loopback provider URLs).
    fn rewrite_provider_endpoints(
        composed_text: &str,
        server_port: u16,
        path_prefix: Option<&str>,
        url_prefix: &str,
    ) -> String {
        let mut value: Value = serde_json::from_str(composed_text).expect("composed json");
        if let Some(providers) = value
            .get_mut("rule-providers")
            .and_then(Value::as_object_mut)
        {
            for (name, entry) in providers.iter_mut() {
                let Some(map) = entry.as_object_mut() else {
                    continue;
                };
                let file = match name.as_str() {
                    "ads" => "ads.yaml",
                    "proxy" => "proxy.yaml",
                    "cn" => "cn.yaml",
                    other => other,
                };
                map.insert(
                    "url".into(),
                    json!(format!("http://127.0.0.1:{server_port}/{url_prefix}{file}")),
                );
                if let Some(prefix) = path_prefix {
                    map.insert("path".into(), json!(format!("{prefix}/{name}.yaml")));
                }
            }
        }
        serde_json::to_string_pretty(&value).expect("serialize rewritten config")
    }

    fn compose_daily_fixture(cfg: &PipelineConfig) -> Map<String, Value> {
        let profile: Value = serde_yaml::from_str(DAILY_FIXTURE).expect("fixture YAML");
        let profile_root = profile.as_object().expect("fixture object");
        compose_config(
            Some(profile_root),
            &parse_doc(json!({})),
            &app_whitelist::AppWhitelistConfig::default(),
            cfg,
        )
        .expect("daily fixture composes")
    }

    fn real_core_skip(test: &str) -> bool {
        if test_mihomo_binary().is_none() {
            eprintln!(
                "skipping {test}: real mihomo archive not found (set WEIR_TEST_MIHOMO to run)"
            );
            return true;
        }
        false
    }

    #[test]
    fn real_core_composed_fixture_keeps_weir_control_strips_conflicts_and_reloads() {
        if real_core_skip(
            "real_core_composed_fixture_keeps_weir_control_strips_conflicts_and_reloads",
        ) {
            return;
        }
        let _lock = REAL_CORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = unique_test_dir("realcore-fixture");
        let _root_guard = TempRootGuard { root: root.clone() };
        let exe = copy_mihomo_to_temp(&root);
        let paths = RuntimePaths::new(root.join("runtime"));
        paths.ensure_dirs().expect("runtime dirs");
        fs::write(&paths.override_json, "{\n}\n").expect("default override");
        let cfg = real_core_cfg();
        seed_offline_geosite(&paths);

        let prepared = prepare_profile_text_result(&paths, &exe, DAILY_FIXTURE, &cfg)
            .expect("fixture preflight passes with real mihomo");
        let composed: Value = serde_json::from_str(&prepared.text).expect("composed JSON");
        assert_eq!(composed["mixed-port"], cfg.mixed_port);
        assert_ne!(composed["mixed-port"], 7890);
        assert_eq!(
            composed["external-controller"],
            format!("127.0.0.1:{}", cfg.api_port)
        );
        assert_eq!(composed["secret"], cfg.secret);
        assert_eq!(composed["allow-lan"], false);
        assert_eq!(composed["bind-address"], "127.0.0.1");
        for absent in [
            "port",
            "socks-port",
            "redir-port",
            "tproxy-port",
            "listeners",
        ] {
            assert!(composed.get(absent).is_none(), "{absent} must be absent");
        }
        let dns = composed["dns"].as_object().expect("composed dns");
        assert!(!dns.contains_key("listen"), "dns.listen must be stripped");
        assert_eq!(
            dns["nameserver-policy"]["geosite:cn"],
            json!(["223.5.5.5", "119.29.29.29"])
        );
        assert_eq!(
            dns["nameserver-policy"]["geosite:private"],
            json!(["192.168.1.1"])
        );
        assert_eq!(dns["enhanced-mode"], "fake-ip");
        assert_eq!(composed["sniffer"]["enable"], true);
        assert_eq!(composed["tun"]["enable"], false);
        assert_eq!(
            composed["rule-providers"]["ads"]["path"],
            "ruleset/ads.yaml"
        );
        assert_eq!(
            composed["rule-providers"]["proxy"]["path"],
            "ruleset/proxy.yaml"
        );
        assert_eq!(composed["rule-providers"]["cn"]["path"], "ruleset/cn.yaml");
        assert!(
            paths.run.join("GeoSite.dat").is_file(),
            "geosite data must be cached under the runtime sandbox after preflight"
        );
        assert_no_preflight_temp_files(&paths);

        let guard = spawn_real_core(&root, &exe, &paths, &cfg);
        let server = TestProviderServer::start();
        let live_text = rewrite_provider_endpoints(&prepared.text, server.port, None, "");
        let mut live_cfg = cfg.clone();
        live_cfg.core_running = true;
        let result = commit_composed_config(&paths, &live_text, &live_cfg);
        assert!(result.issue.is_none(), "{:?}", result.issue);
        assert!(result.hot_reloaded, "live PUT /configs must succeed");
        for name in ["ads.yaml", "proxy.yaml", "cn.yaml"] {
            assert!(
                paths.run.join("ruleset").join(name).is_file(),
                "provider cache {name} must resolve under the temp sandbox"
            );
        }
        let live = mihomo_api::get_configs(cfg.api_port, &cfg.secret).expect("GET /configs");
        assert_eq!(live["mixed-port"], cfg.mixed_port);
        assert_eq!(live["tun"]["enable"], false);
        assert_eq!(live["allow-lan"], false);
        for port_key in ["port", "socks-port", "redir-port", "tproxy-port"] {
            assert_eq!(
                live.get(port_key).and_then(Value::as_u64).unwrap_or(0),
                0,
                "{port_key} must stay inactive: {live}"
            );
        }
        let effective: Value =
            serde_json::from_str(&fs::read_to_string(&paths.effective_config).unwrap()).unwrap();
        assert!(effective["dns"].get("listen").is_none());
        assert_eq!(effective["mixed-port"], cfg.mixed_port);
        assert_eq!(
            effective["external-controller"],
            format!("127.0.0.1:{}", cfg.api_port)
        );
        drop(server);
        drop(guard);
    }

    #[test]
    fn real_core_port_conflict_import_still_reloads_with_weir_listeners() {
        if real_core_skip("real_core_port_conflict_import_still_reloads_with_weir_listeners") {
            return;
        }
        let _lock = REAL_CORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // Attempt to occupy 0.0.0.0:53 for TCP and UDP; if either bind fails the
        // port is already unavailable, which is an equally valid conflict.
        let tcp_conflict = std::net::TcpListener::bind(("0.0.0.0", 53)).ok();
        let udp_conflict = std::net::UdpSocket::bind(("0.0.0.0", 53)).ok();
        let root = unique_test_dir("realcore-port-conflict");
        let _root_guard = TempRootGuard { root: root.clone() };
        let exe = copy_mihomo_to_temp(&root);
        let paths = RuntimePaths::new(root.join("runtime"));
        paths.ensure_dirs().expect("runtime dirs");
        fs::write(&paths.override_json, "{\n}\n").expect("default override");
        let cfg = real_core_cfg();
        seed_offline_geosite(&paths);

        let prepared = prepare_profile_text_result(&paths, &exe, DAILY_FIXTURE, &cfg)
            .expect("fixture with dns.listen/tun/mixed-port still preflights");
        let composed: Value = serde_json::from_str(&prepared.text).expect("composed JSON");
        assert_eq!(composed["mixed-port"], cfg.mixed_port);
        assert_ne!(composed["mixed-port"], 7890);
        assert_eq!(
            composed["external-controller"],
            format!("127.0.0.1:{}", cfg.api_port)
        );
        assert!(composed["dns"].get("listen").is_none());
        assert_eq!(composed["tun"]["enable"], false);

        let guard = spawn_real_core(&root, &exe, &paths, &cfg);
        let server = TestProviderServer::start();
        let live_text = rewrite_provider_endpoints(&prepared.text, server.port, None, "");
        let mut live_cfg = cfg.clone();
        live_cfg.core_running = true;
        let result = commit_composed_config(&paths, &live_text, &live_cfg);
        assert!(result.issue.is_none(), "{:?}", result.issue);
        assert!(
            result.hot_reloaded,
            "live PUT must succeed despite port 53 conflict"
        );
        let live = mihomo_api::get_configs(cfg.api_port, &cfg.secret).expect("GET /configs");
        assert_eq!(live["mixed-port"], cfg.mixed_port);
        assert_eq!(live["tun"]["enable"], false);
        assert_eq!(live["allow-lan"], false);
        assert_eq!(live["bind-address"], "127.0.0.1");
        for port_key in ["port", "socks-port", "redir-port", "tproxy-port"] {
            assert_eq!(
                live.get(port_key).and_then(Value::as_u64).unwrap_or(0),
                0,
                "{port_key} must stay inactive: {live}"
            );
        }
        let effective_text = fs::read_to_string(&paths.effective_config).unwrap();
        let effective: Value = serde_json::from_str(&effective_text).unwrap();
        assert!(effective["dns"].get("listen").is_none());
        assert_ne!(effective["mixed-port"], 7890);
        assert_eq!(effective["mixed-port"], cfg.mixed_port);
        assert_eq!(
            effective["external-controller"],
            format!("127.0.0.1:{}", cfg.api_port)
        );
        assert_ne!(
            effective["external-controller"], "127.0.0.1:9090",
            "fixture external-controller must never survive composition"
        );
        let log = guard.read_log().to_ascii_lowercase();
        assert!(
            !log.contains("address already in use"),
            "core must not attempt the conflicting listen address: {log}"
        );
        drop(tcp_conflict);
        drop(udp_conflict);
        drop(server);
        drop(guard);
    }

    #[test]
    fn real_core_slow_provider_reload_succeeds_and_provider_failure_is_investigated() {
        if real_core_skip(
            "real_core_slow_provider_reload_succeeds_and_provider_failure_is_investigated",
        ) {
            return;
        }
        let _lock = REAL_CORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = unique_test_dir("realcore-slow-provider");
        let _root_guard = TempRootGuard { root: root.clone() };
        let exe = copy_mihomo_to_temp(&root);
        let paths = RuntimePaths::new(root.join("runtime"));
        paths.ensure_dirs().expect("runtime dirs");
        fs::write(&paths.override_json, "{\n}\n").expect("default override");
        let cfg = real_core_cfg();
        seed_offline_geosite(&paths);

        let prepared = prepare_profile_text_result(&paths, &exe, DAILY_FIXTURE, &cfg)
            .expect("fixture preflight passes");
        assert!(paths.run.join("GeoSite.dat").is_file());

        let guard = spawn_real_core(&root, &exe, &paths, &cfg);
        let server = TestProviderServer::start();
        server.set_mode(ProviderMode::Slow(3_200));
        let slow_text = rewrite_provider_endpoints(&prepared.text, server.port, None, "");
        let mut live_cfg = cfg.clone();
        live_cfg.core_running = true;
        let started = Instant::now();
        let result = commit_composed_config(&paths, &slow_text, &live_cfg);
        let slow_elapsed = started.elapsed();
        eprintln!(
            "real-core slow provider reload elapsed={}ms issue={}",
            slow_elapsed.as_millis(),
            result.issue.is_some()
        );
        assert!(result.issue.is_none(), "{:?}", result.issue);
        assert!(result.hot_reloaded, "slow provider reload must succeed");
        assert!(
            slow_elapsed.as_millis() >= 2_800,
            "hot reload must await the 3.2s provider fetch (old 2.5s timeout bug), elapsed={}ms",
            slow_elapsed.as_millis()
        );
        assert!(
            slow_elapsed.as_millis() < 20_000,
            "hot reload must finish inside the 20s timeout budget, elapsed={}ms",
            slow_elapsed.as_millis()
        );
        assert!(server.request_count() >= 1);
        for name in ["ads.yaml", "proxy.yaml", "cn.yaml"] {
            assert!(paths.run.join("ruleset").join(name).is_file());
        }

        // Provider failure after a slow success: HTTP 500 first.
        server.set_mode(ProviderMode::Fail500);
        let fail_text =
            rewrite_provider_endpoints(&prepared.text, server.port, Some("ruleset/fail"), "fail/");
        let before_fail_effective = fs::read(&paths.effective_config).unwrap();
        let before_fail_last_good = fs::read(&paths.last_good_config).unwrap();
        let fail_result = commit_composed_config(&paths, &fail_text, &live_cfg);
        eprintln!(
            "real-core provider HTTP 500 outcome: rejected={} hot_reloaded={}",
            fail_result.issue.is_some(),
            fail_result.hot_reloaded
        );
        match fail_result.issue {
            Some(issue) => {
                assert_eq!(issue.file, "profile.yaml");
                assert_ne!(issue.file, "override.json");
                assert!(!issue.detail.is_empty());
                assert_eq!(
                    fs::read(&paths.effective_config).unwrap(),
                    before_fail_effective
                );
                assert_eq!(
                    fs::read(&paths.last_good_config).unwrap(),
                    before_fail_last_good
                );
            }
            None => {
                // Actual mihomo v1.19.35 behavior: PUT /configs returns 204 even
                // when the initial rule-provider fetch fails. The error is only
                // logged by the core and no provider cache file is written.
                assert!(fail_result.hot_reloaded);
                std::thread::sleep(Duration::from_millis(300));
                assert!(
                    !paths.run.join("ruleset/fail/ads.yaml").exists(),
                    "failed provider must not leave a cache file"
                );
                let log = guard.read_log().to_ascii_lowercase();
                assert!(
                    log.contains("provider"),
                    "core log should mention provider failure: {}",
                    truncate(&log, 600)
                );
            }
        }

        // Provider failure with connection refused (server shut down, fresh paths).
        let closed_port = server.port;
        drop(server);
        let refused_text = rewrite_provider_endpoints(
            &prepared.text,
            closed_port,
            Some("ruleset/refused"),
            "refused/",
        );
        let before_refused_effective = fs::read(&paths.effective_config).unwrap();
        let before_refused_last_good = fs::read(&paths.last_good_config).unwrap();
        let started = Instant::now();
        let refused_result = commit_composed_config(&paths, &refused_text, &live_cfg);
        eprintln!(
            "real-core provider connection-refused outcome: rejected={} hot_reloaded={} elapsed={}ms",
            refused_result.issue.is_some(),
            refused_result.hot_reloaded,
            started.elapsed().as_millis()
        );
        match refused_result.issue {
            Some(issue) => {
                assert_ne!(issue.file, "override.json");
                assert!(
                    issue
                        .summary
                        .contains(weir_text!("提供者下载失败", "provider download failed"))
                        || issue.detail.to_ascii_lowercase().contains("provider"),
                    "{} / {}",
                    issue.summary,
                    issue.detail
                );
                assert_eq!(
                    fs::read(&paths.effective_config).unwrap(),
                    before_refused_effective
                );
                assert_eq!(
                    fs::read(&paths.last_good_config).unwrap(),
                    before_refused_last_good
                );
            }
            None => {
                assert!(refused_result.hot_reloaded);
                std::thread::sleep(Duration::from_millis(300));
                assert!(!paths.run.join("ruleset/refused/ads.yaml").exists());
                let log = guard.read_log().to_ascii_lowercase();
                assert!(
                    log.contains("provider") || log.contains("refused"),
                    "core log should mention the refused provider fetch: {}",
                    truncate(&log, 600)
                );
            }
        }

        // Real core rejection path: an invalid reloaded config returns HTTP 400.
        fs::write(&paths.profile_yaml, DAILY_FIXTURE).expect("write active profile");
        let before_invalid_effective = fs::read(&paths.effective_config).unwrap();
        let before_invalid_last_good = fs::read(&paths.last_good_config).unwrap();
        let invalid_text = json!({ "mode": "bogus" }).to_string();
        let invalid_result =
            commit_composed_named(&paths, &invalid_text, &live_cfg, "override.json");
        let issue = invalid_result
            .issue
            .expect("invalid config must be rejected by the real core");
        assert!(!invalid_result.hot_reloaded);
        assert_eq!(issue.file, "profile.yaml");
        assert_ne!(issue.file, "override.json");
        assert!(
            issue.summary.contains(weir_text!(
                "配置或字段无效",
                "invalid config or field rejected"
            )),
            "rejection summary must describe an invalid config or field"
        );
        assert!(
            issue.detail.contains("invalid mode"),
            "rejection detail must mention the invalid mode"
        );
        assert!(
            !issue.detail.contains(&cfg.secret),
            "rejection detail must omit the configured secret"
        );
        assert!(issue.detail.chars().count() <= 900);
        assert_eq!(
            fs::read(&paths.effective_config).unwrap(),
            before_invalid_effective,
            "previous effective config bytes must be restored after core rejection"
        );
        assert_eq!(
            fs::read(&paths.last_good_config).unwrap(),
            before_invalid_last_good,
            "last-good config must stay untouched after core rejection"
        );
        let live = mihomo_api::get_configs(cfg.api_port, &cfg.secret)
            .expect("running core keeps serving after rejected reload");
        assert_eq!(live["mixed-port"], cfg.mixed_port);
        drop(guard);
    }

    #[test]
    fn real_core_proxy_group_nodes_switch_and_node_detail() {
        if real_core_skip("real_core_proxy_group_nodes_switch_and_node_detail") {
            return;
        }
        let _lock = REAL_CORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let cleaned = crate::subscription::clean_local_import(DAILY_FIXTURE)
            .expect("local import cleans daily fixture");
        let cleaned_value: Value = serde_yaml::from_str(&cleaned.yaml).expect("cleaned YAML");
        let proxy_names: Vec<&str> = cleaned_value["proxies"]
            .as_array()
            .expect("cleaned proxies")
            .iter()
            .filter_map(|entry| entry.get("name").and_then(Value::as_str))
            .collect();
        assert_eq!(proxy_names, vec!["TUIC v5 Demo", "VLESS Reality Demo"]);
        let group = &cleaned_value["proxy-groups"][0];
        assert_eq!(group["name"], "PROXY");
        let members: Vec<&str> = group["proxies"]
            .as_array()
            .expect("group members")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(members, vec!["TUIC v5 Demo", "VLESS Reality Demo"]);
        assert!(cleaned_value["dns"].get("listen").is_none());
        assert_eq!(cleaned_value["sniffer"]["enable"], true);

        let tuic =
            crate::node_detail::lookup_detail(&cleaned.yaml, "TUIC v5 Demo", "", "profile.yaml")
                .expect("TUIC node detail");
        assert_eq!(tuic.protocol, "TUIC v5");
        assert_eq!(tuic.group, "PROXY");
        assert_eq!(tuic.uuid, "11111111-2222-3333-4444-555555555555");
        assert_eq!(tuic.password, "fixture-tuic-password");
        let tuic_summary = tuic.redacted_summary("42 ms");
        assert!(
            !tuic_summary.contains(&tuic.uuid) && !tuic_summary.contains(&tuic.password),
            "redacted summary must omit node credentials"
        );
        assert!(
            !weir_contract::node_detail::mask_secret(&tuic.password)
                .contains("fixture-tuic-password")
        );
        let vless = crate::node_detail::lookup_detail(
            &cleaned.yaml,
            "VLESS Reality Demo",
            "",
            "profile.yaml",
        )
        .expect("VLESS node detail");
        assert_eq!(vless.protocol, "VLESS · TCP · Reality");
        assert_eq!(vless.group, "PROXY");
        assert_eq!(
            vless.public_key,
            "SbV9o0m7dY2t4Gq1Xc8pZ3nR6uKjHfEwLaQiTyUvBxM"
        );
        assert_eq!(vless.short_id, "a1b2c3d4");
        let vless_summary = vless.redacted_summary("88 ms");
        assert!(
            !vless_summary.contains(&vless.uuid)
                && !vless_summary.contains(&vless.public_key)
                && !vless_summary.contains(&vless.short_id),
            "redacted summary must omit node credentials"
        );

        let root = unique_test_dir("realcore-nodes");
        let _root_guard = TempRootGuard { root: root.clone() };
        let exe = copy_mihomo_to_temp(&root);
        let paths = RuntimePaths::new(root.join("runtime"));
        let cfg = real_core_cfg();
        let server = TestProviderServer::start();
        let composed = compose_daily_fixture(&cfg);
        let composed_text = serde_json::to_string_pretty(&Value::Object(composed)).unwrap();
        let live_text = rewrite_provider_endpoints(&composed_text, server.port, None, "");
        assert_eq!(
            serde_json::from_str::<Value>(&live_text).unwrap()["mixed-port"],
            cfg.mixed_port
        );
        seed_offline_run_geosite(&paths);
        let guard = spawn_real_core_with_initial(&root, &exe, &paths, &cfg, &live_text);
        let proxies = mihomo_api::get_proxies(cfg.api_port, &cfg.secret).expect("GET /proxies");
        let listed = proxies
            .get("proxies")
            .and_then(Value::as_object)
            .expect("proxies map");
        for name in ["PROXY", "TUIC v5 Demo", "VLESS Reality Demo"] {
            assert!(listed.contains_key(name), "missing node {name} in /proxies");
        }
        let (status, body) = mihomo_api::http_request(
            cfg.api_port,
            "GET",
            "/proxies/PROXY",
            &cfg.secret,
            None,
            Duration::from_secs(2),
        )
        .expect("GET /proxies/PROXY");
        assert_eq!(status, 200);
        let group_value: Value = serde_json::from_str(&body).expect("group JSON");
        assert_eq!(group_value["name"], "PROXY");
        assert_eq!(group_value["now"], "TUIC v5 Demo");
        let all: Vec<&str> = group_value["all"]
            .as_array()
            .expect("group all")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(all, vec!["TUIC v5 Demo", "VLESS Reality Demo"]);
        mihomo_api::put_proxy(cfg.api_port, &cfg.secret, "PROXY", "VLESS Reality Demo")
            .expect("switch PROXY to second node");
        let (status, body) = mihomo_api::http_request(
            cfg.api_port,
            "GET",
            "/proxies/PROXY",
            &cfg.secret,
            None,
            Duration::from_secs(2),
        )
        .expect("GET /proxies/PROXY after switch");
        assert_eq!(status, 200);
        let group_after: Value = serde_json::from_str(&body).expect("group JSON");
        assert_eq!(group_after["now"], "VLESS Reality Demo");
        drop(server);
        drop(guard);
    }

    #[test]
    fn real_core_empty_cache_first_import_and_failed_candidate_keeps_last_good() {
        if real_core_skip("real_core_empty_cache_first_import_and_failed_candidate_keeps_last_good")
        {
            return;
        }
        let _lock = REAL_CORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = unique_test_dir("realcore-empty-cache");
        let _root_guard = TempRootGuard { root: root.clone() };
        let exe = copy_mihomo_to_temp(&root);
        let paths = RuntimePaths::new(root.join("runtime"));
        paths.ensure_dirs().expect("runtime dirs");
        fs::write(&paths.override_json, "{\n}\n").expect("default override");
        let cfg = real_core_cfg();
        // Fresh runtime: no geodata, no provider cache, no saved profile.
        assert!(!paths.run.join("GeoSite.dat").exists());
        seed_offline_geosite(&paths);

        let started = Instant::now();
        let prepared = prepare_profile_text_result(&paths, &exe, DAILY_FIXTURE, &cfg)
            .expect("first import with empty cache succeeds deterministically");
        let first_elapsed = started.elapsed();
        assert!(
            first_elapsed < PREFLIGHT_TIMEOUT,
            "first import must stay inside the preflight timeout, elapsed={:?}",
            first_elapsed
        );
        let composed: Value = serde_json::from_str(&prepared.text).expect("composed JSON");
        assert_eq!(composed["mixed-port"], cfg.mixed_port);
        assert!(composed["dns"].get("listen").is_none());
        assert_eq!(composed["tun"]["enable"], false);
        assert!(
            paths.run.join("GeoSite.dat").is_file(),
            "geosite cache must be shared into the runtime dir"
        );
        assert_no_preflight_temp_files(&paths);

        let result = commit_composed_config(&paths, &prepared.text, &cfg);
        assert!(result.issue.is_none(), "{:?}", result.issue);
        assert!(!result.hot_reloaded, "no live core is running");
        let effective_bytes = fs::read(&paths.effective_config).unwrap();
        let last_good_bytes = fs::read(&paths.last_good_config).unwrap();
        assert_eq!(effective_bytes, prepared.text.as_bytes());
        assert_eq!(last_good_bytes, prepared.text.as_bytes());

        // A failed candidate must not modify effective config or last-good, and
        // preflight attribution must stay on the candidate profile.
        let bad_candidate = DAILY_FIXTURE.replace("type: tuic", "type: bogus");
        assert_ne!(bad_candidate, DAILY_FIXTURE);
        let started = Instant::now();
        let failed_result = prepare_profile_text_result(&paths, &exe, &bad_candidate, &cfg);
        assert!(
            started.elapsed() < PREFLIGHT_TIMEOUT,
            "failed candidate preflight must not hang"
        );
        let issue = failed_result.expect_err("invalid candidate must be rejected by preflight");
        assert_eq!(issue.file, "subscription-candidate.yaml");
        assert!(issue.summary.contains("mihomo -t:"), "{}", issue.summary);
        assert!(
            issue.detail.to_ascii_lowercase().contains("unsupport")
                || issue.detail.to_ascii_lowercase().contains("bogus"),
            "{}",
            issue.detail
        );
        assert!(issue.detail.chars().count() <= 900);
        assert_eq!(
            fs::read(&paths.effective_config).unwrap(),
            effective_bytes,
            "failed candidate must preserve previous effective config bytes"
        );
        assert_eq!(
            fs::read(&paths.last_good_config).unwrap(),
            last_good_bytes,
            "failed candidate must preserve last-good config bytes"
        );
        assert_no_preflight_temp_files(&paths);

        let yaml_error = crate::subscription::clean_local_import("proxies: [").unwrap_err();
        assert!(yaml_error.contains("YAML"), "{yaml_error}");
    }

    #[test]
    fn real_core_offline_geosite_fixture_is_embedded_and_seeded_without_network() {
        let root = unique_test_dir("realcore-offline-geosite");
        let _root_guard = TempRootGuard { root: root.clone() };
        let paths = RuntimePaths::new(root.join("runtime"));
        paths.ensure_dirs().expect("runtime dirs");
        seed_offline_geosite(&paths);
        assert_eq!(MINIMAL_GEOSITE_DAT.len(), 65);
        assert_eq!(
            fs::read(paths.preflight_data.join("GeoSite.dat")).expect("seeded geosite"),
            MINIMAL_GEOSITE_DAT
        );
        if real_core_skip(
            "real_core_offline_geosite_fixture_is_embedded_and_seeded_without_network",
        ) {
            return;
        }
        let _lock = REAL_CORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let exe = copy_mihomo_to_temp(&root);
        fs::write(&paths.override_json, "{\n}\n").expect("default override");
        let cfg = real_core_cfg();
        let started = Instant::now();
        let prepared = prepare_profile_text_result(&paths, &exe, DAILY_FIXTURE, &cfg)
            .expect("seeded offline geosite must pass real mihomo preflight");
        assert!(
            started.elapsed() < Duration::from_secs(8),
            "offline preflight must not wait on jsDelivr: {:?}",
            started.elapsed()
        );
        assert_eq!(
            fs::read(paths.run.join("GeoSite.dat")).expect("shared offline geosite"),
            MINIMAL_GEOSITE_DAT
        );
        assert!(prepared.text.contains("\"geosite\""));
    }
}
