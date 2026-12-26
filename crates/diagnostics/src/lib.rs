use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use chrono::Local;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use weir_contract::{CONTRACT_VERSION, RuntimePaths, redact_sensitive};

pub const LOG_MAX_BYTES: u64 = 5 * 1024 * 1024;
pub const LOG_KEEP_FILES: usize = 3;

/// Redacts credentials (via contract) plus Windows user-profile path segments.
pub fn redact_text(input: &str) -> String {
    let clean = redact_sensitive(input);
    let mut with_user = redact_windows_users(&clean);
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let trimmed = profile.trim_end_matches(['\\', '/']);
        if trimmed.len() > 6 {
            let forward = trimmed.replace('\\', "/");
            with_user = with_user.replace(&forward, "C:\\Users\\[user]");
            with_user = with_user.replace(trimmed, "C:\\Users\\[user]");
        }
    }
    with_user
}

fn redact_windows_users(input: &str) -> String {
    const PREFIXES: [&[u8]; 4] = [
        b"c:\\users\\",
        b"c:/users/",
        b"c:\\\\users\\\\",
        b"c:\\\\Users\\\\",
    ];
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    while i < len {
        let mut matched: Option<usize> = None;
        for prefix in PREFIXES {
            let plen = prefix.len();
            if i + plen <= len
                && bytes[i..i + plen].eq_ignore_ascii_case(prefix)
                && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
            {
                matched = Some(plen);
                break;
            }
        }
        if let Some(plen) = matched {
            let mut j = i + plen;
            while j < len {
                let b = bytes[j];
                if b == b'\\'
                    || b == b'/'
                    || b.is_ascii_whitespace()
                    || matches!(b, b'"' | b'\'' | b',' | b')')
                {
                    break;
                }
                j += 1;
            }
            if j > i + plen {
                out.push_str(&input[i..i + plen]);
                out.push_str("[user]");
                i = j;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        if ch == '\0' {
            break;
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

struct RollingFileWriter {
    base: PathBuf,
}

impl Write for RollingFileWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let raw = String::from_utf8_lossy(data);
        let clean = redact_text(&raw);
        append_rotating(&self.base, clean.as_bytes(), LOG_MAX_BYTES, LOG_KEEP_FILES)?;
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub fn append_rotating(base: &Path, data: &[u8], max_bytes: u64, keep: usize) -> io::Result<()> {
    if let Some(parent) = base.parent() {
        fs::create_dir_all(parent)?;
    }
    let current = fs::metadata(base).map(|m| m.len()).unwrap_or(0);
    if current > 0 && current + data.len() as u64 > max_bytes {
        rotate(base, keep)?;
    }
    let mut file = OpenOptions::new().create(true).append(true).open(base)?;
    file.write_all(data)?;
    file.flush()
}

fn rotate(base: &Path, keep: usize) -> io::Result<()> {
    if keep <= 1 {
        let _ = fs::remove_file(base);
        return Ok(());
    }
    let name = base
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "ui.log".to_string());
    let parent = base.parent().unwrap_or_else(|| Path::new("."));
    let _ = fs::remove_file(parent.join(format!("{name}.{}", keep - 1)));
    for ix in (1..keep - 1).rev() {
        let from = parent.join(format!("{name}.{ix}"));
        let to = parent.join(format!("{name}.{}", ix + 1));
        if from.exists() {
            let _ = fs::rename(from, to);
        }
    }
    let first = parent.join(format!("{name}.1"));
    if base.exists() {
        let _ = fs::rename(base, first);
    }
    Ok(())
}

/// Installs redacted rolling tracing (5 MB x 3) via tracing-appender's
/// non-blocking worker. Keep the returned guard alive for process lifetime.
pub fn init_logging(log_dir: &Path, log_name: &str) -> tracing_appender::non_blocking::WorkerGuard {
    let _ = fs::create_dir_all(log_dir);
    let writer = RollingFileWriter {
        base: log_dir.join(log_name),
    };
    let (non_blocking, guard) = tracing_appender::non_blocking(writer);
    let _ = tracing_subscriber::fmt()
        .with_writer(non_blocking)
        .with_ansi(false)
        .with_target(true)
        .try_init();
    guard
}

pub fn install_panic_hook(log_dir: PathBuf) {
    std::panic::set_hook(Box::new(move |info| {
        let payload = info
            .payload()
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "unknown panic".to_string());
        let location = info
            .location()
            .map(|loc| format!("{}:{}:{}", loc.file(), loc.line(), loc.column()))
            .unwrap_or_else(|| "unknown".to_string());
        let line = format!(
            "[{}] panic at {location}: {payload}\n",
            Local::now().format("%Y-%m-%d %H:%M:%S")
        );
        let clean = redact_text(&line);
        let _ = append_rotating(&log_dir.join("panic.log"), clean.as_bytes(), 1024 * 1024, 3);
    }));
}

fn read_tail(path: &Path, max_bytes: usize) -> String {
    let Ok(bytes) = fs::read(path) else {
        return String::new();
    };
    let start = bytes.len().saturating_sub(max_bytes);
    let slice = &bytes[start..];
    let text = String::from_utf8_lossy(slice).to_string();
    redact_text(&text)
}

fn safe_json(path: &Path) -> Value {
    fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .map(|value| Value::String(redact_text(&value.to_string())))
        .unwrap_or(Value::Null)
}

fn sanitize_external(input: &str, max_chars: usize) -> String {
    let mut cleaned = String::with_capacity(input.len());
    let mut last_space = false;
    for ch in input.chars() {
        let mapped = if ch.is_control()
            || ch.is_whitespace()
            || matches!(
                ch as u32,
                0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2069 | 0xFEFF
            ) {
            ' '
        } else {
            ch
        };
        if mapped == ' ' {
            if !last_space && !cleaned.is_empty() {
                cleaned.push(' ');
                last_space = true;
            }
        } else {
            cleaned.push(mapped);
            last_space = false;
        }
    }
    let redacted = redact_text(cleaned.trim());
    let mut chars = redacted.trim().chars();
    let mut out: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        out.pop();
        out.push('…');
    }
    out
}

fn trajectory_summary() -> Vec<Value> {
    weir_contract::trajectory::snapshot()
        .into_iter()
        .map(|event| {
            json!({
                "seq": event.seq,
                "timestamp_ms": event.timestamp_ms,
                "kind": sanitize_external(&event.kind, 64),
                "detail": sanitize_external(&event.detail, 240),
            })
        })
        .collect()
}

#[cfg(target_os = "windows")]
fn process_resource_summary() -> Value {
    use std::ffi::c_void;

    #[repr(C)]
    struct ProcessMemoryCounters {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn GetProcessHandleCount(process: *mut c_void, count: *mut u32) -> i32;
    }
    #[link(name = "psapi")]
    unsafe extern "system" {
        fn GetProcessMemoryInfo(
            process: *mut c_void,
            counters: *mut ProcessMemoryCounters,
            cb: u32,
        ) -> i32;
    }

    let process = unsafe { GetCurrentProcess() };
    let mut memory = ProcessMemoryCounters {
        cb: std::mem::size_of::<ProcessMemoryCounters>() as u32,
        page_fault_count: 0,
        peak_working_set_size: 0,
        working_set_size: 0,
        quota_peak_paged_pool_usage: 0,
        quota_paged_pool_usage: 0,
        quota_peak_non_paged_pool_usage: 0,
        quota_non_paged_pool_usage: 0,
        pagefile_usage: 0,
        peak_pagefile_usage: 0,
    };
    let memory_ok = unsafe { GetProcessMemoryInfo(process, &mut memory, memory.cb) != 0 };
    let mut handles = 0u32;
    let handles_ok = unsafe { GetProcessHandleCount(process, &mut handles) != 0 };
    json!({
        "platform": std::env::consts::OS,
        "working_set_bytes": if memory_ok { Some(memory.working_set_size as u64) } else { None },
        "handle_count": if handles_ok { Some(handles) } else { None },
    })
}

#[cfg(not(target_os = "windows"))]
fn process_resource_summary() -> Value {
    json!({
        "platform": std::env::consts::OS,
        "working_set_bytes": Value::Null,
        "handle_count": Value::Null,
    })
}

fn sha256_file(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    let digest = Sha256::digest(&bytes);
    Some(digest.iter().map(|b| format!("{b:02x}")).collect())
}

/// Registers persisted subscription URLs (if any) with the global redaction
/// filter so diagnostics, logs and feedback never emit tokens or query values.
pub fn register_urls_from_home(home: &Path) {
    let Some(bytes) = fs::read(home.join("subscriptions.json")).ok() else {
        return;
    };
    let Ok(value) = serde_json::from_slice::<Value>(&bytes) else {
        return;
    };
    if let Some(entries) = value.get("entries").and_then(Value::as_array) {
        for entry in entries {
            if let Some(url) = entry.get("url").and_then(Value::as_str) {
                weir_contract::register_redacted_url(url);
            }
        }
    }
}

/// Builds a local, redacted JSON diagnostics bundle. No network, no telemetry.
pub fn export_bundle(
    home: &Path,
    out_dir: &Path,
    app_version: &str,
    dpi: &str,
) -> Result<PathBuf, String> {
    let paths = RuntimePaths::new(home);
    register_urls_from_home(home);
    let manifest: Value = fs::read(&paths.manifest)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or(Value::Null);
    let slots = json!({
        "active_slot": manifest.get("active_slot").cloned().unwrap_or(Value::Null),
        "last_known_good": manifest.get("last_known_good").cloned().unwrap_or(Value::Null),
        "slots": manifest.get("slots").cloned().unwrap_or(Value::Null),
    });
    let runtime_ports = fs::read(&paths.runtime_file)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .map(|value| {
            json!({
                "mixed_port": value.get("mixed_port").cloned().unwrap_or(Value::Null),
                "api_port": value.get("api_port").cloned().unwrap_or(Value::Null),
            })
        })
        .unwrap_or(Value::Null);
    let boot_guard: Value = fs::read(paths.home.join("boot_guard.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or(Value::Null);
    let settings: Value = fs::read(paths.home.join("settings.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or(Value::Null);
    let supervisor_tail = read_tail(&paths.supervisor_log, 48 * 1024);
    let config_errors: Vec<String> = supervisor_tail
        .lines()
        .filter(|line| {
            line.contains("config rejected")
                || line.contains("mihomo -t")
                || line.contains("unknown field")
                || line.contains("protected field")
        })
        .rev()
        .take(12)
        .map(str::to_string)
        .collect();
    let report = json!({
        "schema": 1,
        "generated_at": Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        "app_version": app_version,
        "build": weir_contract::build_info::build_json(),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "dpi": dpi,
        "contract_version": CONTRACT_VERSION,
        "runtime_home_relative": "runtime",
        "ports": runtime_ports,
        "slots": Value::String(slots.to_string()),
        "boot_guard": Value::String(redact_text(&boot_guard.to_string())),
        "settings": Value::String(redact_text(&settings.to_string())),
        "override_sha256": sha256_file(&paths.override_json),
        "profile_present": paths.active_profile().is_some(),
        "config_error_summaries": config_errors,
        "resources": process_resource_summary(),
        "trajectory": trajectory_summary(),
        "logs": {
            "ui": read_tail(&paths.logs.join("ui.log"), 64 * 1024),
            "supervisor": supervisor_tail,
            "mihomo": read_tail(&paths.mihomo_log, 48 * 1024),
            "panic": read_tail(&paths.logs.join("panic.log"), 16 * 1024),
        },
        "telemetry": "none",
    });
    let _ = safe_json(&paths.manifest);
    let text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
    let clean = redact_text(&text);
    let _ = fs::create_dir_all(out_dir);
    let target = out_dir.join(format!(
        "weir-diagnostics-{}.json",
        Local::now().format("%Y%m%d-%H%M%S")
    ));
    weir_contract::write_bytes_atomic(&target, clean.as_bytes()).map_err(|e| e.to_string())?;
    prune_reports(out_dir, "weir-diagnostics-", 20);
    Ok(target)
}

fn prune_reports(dir: &Path, prefix: &str, keep: usize) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut reports: Vec<(String, PathBuf)> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().to_string();
            (name.starts_with(prefix) && name.ends_with(".json")).then_some((name, entry.path()))
        })
        .collect();
    if reports.len() <= keep {
        return;
    }
    reports.sort_by(|a, b| b.0.cmp(&a.0));
    for (_, path) in reports.into_iter().skip(keep) {
        let _ = fs::remove_file(path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    static COUNTER: AtomicU32 = AtomicU32::new(0);

    #[test]
    fn redacts_paths_and_credentials() {
        let raw = "C:\\Users\\alice\\Desktop\\weir secret=abc123 https://sub.example.com/link?token=xyz 550e8400-e29b-41d4-a716-446655440000";
        let clean = redact_text(raw);
        assert!(!clean.contains("alice"), "{clean}");
        assert!(clean.contains("C:\\Users\\[user]\\Desktop"), "{clean}");
        assert!(!clean.contains("abc123"), "{clean}");
        assert!(!clean.contains("sub.example.com"), "{clean}");
        assert!(!clean.contains("550e8400"), "{clean}");
    }

    #[test]
    fn export_bundle_has_zero_plaintext_leaks() {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("weir-diag-test-{}-{id}", std::process::id()));
        let home = root.join("runtime");
        let out = root.join("out");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(home.join("logs")).unwrap();
        let secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let bearer = "Bearer topsecretbearer";
        let uuid = "550e8400-e29b-41d4-a716-446655440000";
        let url = "https://sub.example.com/link?token=leakme";
        let path = "C:\\Users\\alice\\Desktop\\private\\notes.txt";
        let log_body = format!("token: abc123 secret={secret} {bearer} {uuid} {url} path={path}\n");
        fs::write(home.join("logs").join("ui.log"), &log_body).unwrap();
        fs::write(
            home.join("logs").join("supervisor.log"),
            format!("config rejected: {log_body}"),
        )
        .unwrap();
        fs::write(home.join("logs").join("mihomo.log"), &log_body).unwrap();
        fs::write(home.join("settings.json"), r#"{"update_mode":"auto"}"#).unwrap();
        fs::write(
            home.join("boot_guard.json"),
            r#"{"current_version":"0.2.0"}"#,
        )
        .unwrap();
        fs::write(home.join("run").join("runtime.json.tmp"), "{}").ok();
        fs::create_dir_all(home.join("run")).unwrap();
        fs::write(
            home.join("run").join("runtime.json"),
            format!(r#"{{"mixed_port":53670,"api_port":53671,"secret":"{secret}"}}"#),
        )
        .unwrap();
        let exported = export_bundle(&home, &out, "0.2.0", "150%").unwrap();
        let text = fs::read_to_string(&exported).unwrap();
        for needle in [
            "abc123",
            secret,
            uuid,
            "sub.example.com",
            "leakme",
            "alice",
            "topsecretbearer",
        ] {
            assert!(!text.contains(needle), "leaked {needle}: {text}");
        }
        assert!(text.contains("[user]"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn export_bundle_includes_process_resource_summary() {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("weir-diag-resources-{}-{id}", std::process::id()));
        let home = root.join("runtime");
        let out = root.join("out");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&home).unwrap();
        weir_contract::trajectory::record(
            "resume_check",
            "authorization: Bearer topsecret url=https://secret.example/path?token=leakme",
        );
        let exported = export_bundle(&home, &out, "0.3.3", "100%").unwrap();
        let text = fs::read_to_string(&exported).unwrap();
        let value: Value = serde_json::from_str(&text).expect("exported json");
        let resources = value
            .get("resources")
            .and_then(Value::as_object)
            .expect("export must include process resource summary");
        assert!(resources.contains_key("working_set_bytes"));
        assert!(resources.contains_key("handle_count"));
        let trajectory = value
            .get("trajectory")
            .and_then(Value::as_array)
            .expect("export must include bounded trajectory array");
        assert!(
            trajectory.iter().any(|event| event["detail"]
                .as_str()
                .is_some_and(|detail| detail.contains("[secret-redacted]"))),
            "trajectory must retain redacted markers: {trajectory:?}"
        );
        for needle in ["topsecret", "leakme", "secret.example"] {
            assert!(!text.contains(needle), "leaked {needle}: {text}");
        }
        let _ = fs::remove_dir_all(&root);
    }
}
