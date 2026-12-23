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
    base.insert("rules".into(), json!(["MATCH,DIRECT"]));
}

fn apply_locked_fields(base: &mut Map<String, Value>, cfg: &PipelineConfig) {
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

fn commit_composed_named(
    paths: &RuntimePaths,
    composed_text: &str,
    cfg: &PipelineConfig,
    file_name: &str,
) -> PipelineResult {
    let previous = fs::read(&paths.effective_config).ok();
    let staged = paths.run.join(format!(
        "config.json.tmp-{}-{}",
        std::process::id(),
        next_temp_nonce()
    ));
    if let Err(err) = fs::write(&staged, composed_text.as_bytes()) {
        return failed(issue(
            file_name,
            1,
            1,
            "cannot stage composed config".to_string(),
            err.to_string(),
        ));
    }
    let _ = crate::tun::protect_private_file(&staged);
    if let Err(err) = fs::rename(&staged, &paths.effective_config) {
        let _ = fs::remove_file(&staged);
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
                        let _ = fs::write(&paths.effective_config, bytes);
                    }
                    None => {
                        let _ = fs::remove_file(&paths.effective_config);
                    }
                }
                let _ = crate::tun::protect_private_file(&paths.effective_config);
                return failed(issue(
                    file_name,
                    1,
                    1,
                    "hot reload rejected by core API".to_string(),
                    err,
                ));
            }
        }
    }

    let _ = fs::write(&paths.last_good_config, composed_text.as_bytes());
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
        return Err(issue(
            file_name,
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
        mixed_port: doc.overrides.mixed_port,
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
        if fs::copy(&src, &tmp).is_err() {
            continue;
        }
        if fs::rename(&tmp, &dst).is_err() {
            let _ = fs::remove_file(&dst);
            if fs::rename(&tmp, &dst).is_err() {
                let _ = fs::remove_file(&tmp);
            }
        }
    }
}

/// TUN linkage: the Weir switch is the single authority for `tun.enable`.
/// Override/profile keep authority over TUN details and DNS settings; missing
/// DNS keys fall back to neutral defaults and the Tailscale CGNAT exclude is
/// always ensured.
fn apply_tun_linkage(
    composed: &mut Map<String, Value>,
    override_root: &Map<String, Value>,
    profile_root: Option<&Map<String, Value>>,
    tun_enabled: bool,
) {
    let mut tun_obj = composed
        .get("tun")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    if tun_enabled {
        tun_obj.insert("enable".into(), json!(true));
        tun_obj
            .entry("device".to_string())
            .or_insert_with(|| json!("Weir"));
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
            return;
        }
        let mut dns = composed
            .get("dns")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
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
    } else if !tun_obj.is_empty() {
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
            if PROTECTED_FIELDS.contains(&key.as_str()) {
                continue;
            }
            composed.insert(key.clone(), value.clone());
        }
    }
    for (key, value) in &doc.legacy {
        if matches!(key.as_str(), "rule-providers" | "proxy-providers") {
            crate::subscription::validate_provider_section_json(key, value)
                .map_err(|detail| format!("unsafe provider URL: {detail}"))?;
        }
        composed.insert(key.clone(), value.clone());
    }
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
        mapped = Some((override_file.to_string(), line, column));
    }
    let (file, line, column) = mapped.unwrap_or_else(|| {
        let (line, column) = locate_key(override_raw, "rules", override_yaml);
        (override_file.to_string(), line, column)
    });
    let _ = profile_yaml;
    issue(&file, line, column, format!("mihomo -t: {summary}"), detail)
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

    fn test_cfg() -> PipelineConfig {
        PipelineConfig {
            mixed_port: 53670,
            api_port: 53671,
            secret: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
            mode: "rule".to_string(),
            log_level: "warning".to_string(),
            core_running: false,
            tun_enabled: false,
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
        assert_eq!(value["rules"][0], "MATCH,DIRECT");
        assert_eq!(
            value["secret"],
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        );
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
        assert!(
            report
                .issue
                .as_ref()
                .is_some_and(|issue| issue.summary.contains("core binary missing"))
        );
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
}
