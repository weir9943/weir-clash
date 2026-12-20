use std::fs::{self, File};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use chrono::Local;
use serde::{Deserialize, Serialize};
use sysproxy::Sysproxy;
use weir_contract::SystemProxySnapshot;
use winreg::RegKey;
use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE};

const INTERNET_SETTINGS: &str = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RawProxySnapshot {
    pub proxy_enable: u32,
    pub proxy_server: Option<String>,
    pub proxy_override: Option<String>,
    pub auto_config_url: Option<String>,
    pub captured_at: String,
    pub owned: bool,
    pub restored_at: Option<String>,
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct RestoreOutcome {
    pub restored: bool,
    pub receipt_present: bool,
    pub original_enabled: bool,
    pub detail: String,
}

fn now() -> String {
    Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

fn read_raw() -> Result<RawProxySnapshot, String> {
    let key = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(INTERNET_SETTINGS, KEY_READ)
        .map_err(|e| format!("open Internet Settings: {e}"))?;
    Ok(RawProxySnapshot {
        proxy_enable: key.get_value::<u32, _>("ProxyEnable").unwrap_or(0),
        proxy_server: key.get_value::<String, _>("ProxyServer").ok(),
        proxy_override: key.get_value::<String, _>("ProxyOverride").ok(),
        auto_config_url: key.get_value::<String, _>("AutoConfigURL").ok(),
        captured_at: now(),
        owned: true,
        restored_at: None,
    })
}

fn write_raw_exact(snap: &RawProxySnapshot) -> Result<(), String> {
    let key = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(INTERNET_SETTINGS, KEY_SET_VALUE)
        .map_err(|e| format!("open Internet Settings for write: {e}"))?;
    key.set_value("ProxyEnable", &snap.proxy_enable)
        .map_err(|e| format!("write ProxyEnable: {e}"))?;
    match &snap.proxy_server {
        Some(v) => key
            .set_value("ProxyServer", v)
            .map_err(|e| format!("write ProxyServer: {e}"))?,
        None => {
            let _ = key.delete_value("ProxyServer");
        }
    }
    match &snap.proxy_override {
        Some(v) => key
            .set_value("ProxyOverride", v)
            .map_err(|e| format!("write ProxyOverride: {e}"))?,
        None => {
            let _ = key.delete_value("ProxyOverride");
        }
    }
    match &snap.auto_config_url {
        Some(v) => key
            .set_value("AutoConfigURL", v)
            .map_err(|e| format!("write AutoConfigURL: {e}"))?,
        None => {
            let _ = key.delete_value("AutoConfigURL");
        }
    }
    Ok(())
}

fn receipt_backup(path: &Path) -> PathBuf {
    path.with_extension("json.bak")
}

fn read_receipt_file(path: &Path) -> Option<RawProxySnapshot> {
    let bytes = fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

pub fn read_receipt(path: &Path) -> Option<RawProxySnapshot> {
    read_receipt_file(path).or_else(|| read_receipt_file(&receipt_backup(path)))
}

fn write_synced_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let tmp = path.with_extension("json.tmp");
    let mut file = File::create(&tmp).map_err(|e| e.to_string())?;
    file.write_all(bytes).map_err(|e| e.to_string())?;
    file.sync_all().map_err(|e| e.to_string())?;
    drop(file);
    fs::rename(&tmp, path).map_err(|e| e.to_string())
}

fn write_receipt(path: &Path, snap: &RawProxySnapshot) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(snap).map_err(|e| e.to_string())?;
    write_synced_atomic(path, &bytes)?;
    let _ = write_synced_atomic(&receipt_backup(path), &bytes);
    Ok(())
}

fn parse_endpoint(proxy_server: &str) -> Option<(String, u16)> {
    let chosen = if proxy_server.contains('=') {
        proxy_server
            .split(';')
            .find(|part| part.trim().to_ascii_lowercase().starts_with("http="))
            .or_else(|| proxy_server.split(';').next())?
            .split('=')
            .nth(1)
            .unwrap_or("")
            .trim()
    } else {
        proxy_server.trim()
    };
    let (host, port) = chosen.rsplit_once(':')?;
    let host = host.trim_matches(|c| c == '[' || c == ']').to_string();
    let port = port.trim().parse::<u16>().ok()?;
    Some((host, port))
}

fn endpoint_is_weir_port(proxy_server: &str, port: u16) -> bool {
    parse_endpoint(proxy_server).is_some_and(|(host, parsed_port)| {
        parsed_port == port
            && (host.eq_ignore_ascii_case("127.0.0.1") || host.eq_ignore_ascii_case("localhost"))
    })
}

fn raw_points_to_weir(raw: &RawProxySnapshot, port: u16) -> bool {
    raw.proxy_enable == 1
        && raw
            .proxy_server
            .as_deref()
            .is_some_and(|server| endpoint_is_weir_port(server, port))
}

fn capture_direct_snapshot(mut raw: RawProxySnapshot) -> RawProxySnapshot {
    raw.proxy_enable = 0;
    raw.proxy_server = None;
    raw.proxy_override = None;
    raw.owned = true;
    raw.restored_at = None;
    raw
}

fn disable_proxy() {
    let disable = Sysproxy {
        enable: false,
        host: String::new(),
        port: 0,
        bypass: String::new(),
    };
    let _ = disable.set_system_proxy();
}

pub fn enable_system_proxy(
    receipt_path: &Path,
    endpoint: &str,
    port: u16,
) -> Result<SystemProxySnapshot, String> {
    // Preserve the original snapshot across retries: only capture when no owned
    // receipt exists, so an already-enabled session never becomes its own backup.
    let mut original = match read_receipt(receipt_path) {
        Some(existing) if existing.owned => existing,
        _ => {
            let raw = read_raw()?;
            if raw_points_to_weir(&raw, port) {
                capture_direct_snapshot(raw)
            } else {
                raw
            }
        }
    };
    original.owned = true;
    original.restored_at = None;
    write_receipt(receipt_path, &original)?;

    let target = Sysproxy {
        enable: true,
        host: "127.0.0.1".to_string(),
        port,
        bypass: "localhost;127.*;<local>".to_string(),
    };
    target
        .set_system_proxy()
        .map_err(|e| format!("sysproxy apply failed: {e}"))?;

    // Some Windows builds update WinINet per-connection options without
    // mirroring the registry snapshot the UI and dead-man switch rely on.
    let raw = read_raw()?;
    let expected_server = format!("127.0.0.1:{port}");
    if raw.proxy_enable != 1 || raw.proxy_server.as_deref() != Some(expected_server.as_str()) {
        let mut synced = raw;
        synced.proxy_enable = 1;
        synced.proxy_server = Some(expected_server);
        synced.proxy_override = Some("localhost;127.*;<local>".to_string());
        write_raw_exact(&synced)?;
        target
            .set_system_proxy()
            .map_err(|e| format!("sysproxy notify failed: {e}"))?;
        let verify = read_raw()?;
        if verify.proxy_enable != 1 {
            return Err("system proxy did not report enabled after apply".to_string());
        }
    }

    Ok(SystemProxySnapshot {
        enabled: true,
        endpoint: endpoint.to_string(),
        receipt_present: true,
        recovered_on_startup: false,
    })
}

pub fn restore_from_receipt(receipt_path: &Path) -> Result<RestoreOutcome, String> {
    restore_from_receipt_for_port(receipt_path, None)
}

pub fn restore_from_receipt_for_port(
    receipt_path: &Path,
    weir_port: Option<u16>,
) -> Result<RestoreOutcome, String> {
    let Some(mut snap) = read_receipt(receipt_path) else {
        if let Some(port) = weir_port {
            return clear_orphaned_endpoint(receipt_path, port, false);
        }
        return Ok(RestoreOutcome {
            restored: false,
            receipt_present: false,
            original_enabled: false,
            detail: "no receipt".to_string(),
        });
    };
    if !snap.owned {
        return Ok(RestoreOutcome {
            restored: false,
            receipt_present: true,
            original_enabled: snap.proxy_enable == 1,
            detail: "already restored".to_string(),
        });
    }
    if let Some(port) = weir_port {
        let current = read_raw()?;
        if !raw_points_to_weir(&current, port) {
            snap.owned = false;
            snap.restored_at = Some(now());
            let _ = write_receipt(receipt_path, &snap);
            return Ok(RestoreOutcome {
                restored: false,
                receipt_present: true,
                original_enabled: snap.proxy_enable == 1,
                detail: "current system proxy no longer points to Weir; left untouched".to_string(),
            });
        }
    }

    let bypass = snap.proxy_override.clone().unwrap_or_default();
    if snap.proxy_enable == 1 {
        if let Some((host, port)) = snap.proxy_server.as_deref().and_then(parse_endpoint) {
            let target = Sysproxy {
                enable: true,
                host,
                port,
                bypass,
            };
            let _ = target.set_system_proxy();
        }
    } else {
        disable_proxy();
    }

    // Exact receipt replay: WinINet options refresh through sysproxy-rs above,
    // then the raw values are restored byte-for-byte, including absent keys.
    write_raw_exact(&snap)?;
    snap.owned = false;
    snap.restored_at = Some(now());
    write_receipt(receipt_path, &snap)?;
    Ok(RestoreOutcome {
        restored: true,
        receipt_present: true,
        original_enabled: snap.proxy_enable == 1,
        detail: format!("restored ProxyEnable={}", snap.proxy_enable),
    })
}

/// Reconciles an orphaned or corrupt receipt at startup. When the registry is
/// still enabled and points at this Weir port, the dirty proxy is cleared.
pub fn reconcile_startup(receipt_path: &Path, mixed_port: u16) -> Result<RestoreOutcome, String> {
    if read_receipt(receipt_path).is_some() {
        return restore_from_receipt_for_port(receipt_path, Some(mixed_port));
    }
    clear_orphaned_endpoint(receipt_path, mixed_port, true)
}

fn clear_orphaned_endpoint(
    receipt_path: &Path,
    port: u16,
    receipt_missing: bool,
) -> Result<RestoreOutcome, String> {
    let raw = read_raw()?;
    if !raw_points_to_weir(&raw, port) {
        return Ok(RestoreOutcome {
            restored: false,
            receipt_present: !receipt_missing,
            original_enabled: false,
            detail: "no receipt".to_string(),
        });
    }
    disable_proxy();
    let mut clean = raw;
    clean.proxy_enable = 0;
    clean.proxy_server = None;
    clean.proxy_override = None;
    clean.owned = false;
    clean.restored_at = Some(now());
    write_raw_exact(&clean)?;
    let _ = receipt_path;
    Ok(RestoreOutcome {
        restored: true,
        receipt_present: !receipt_missing,
        original_enabled: false,
        detail: "cleared orphaned Weir system proxy endpoint".to_string(),
    })
}

pub fn snapshot(receipt_path: &Path, recovered_on_startup: bool) -> SystemProxySnapshot {
    let raw = read_raw().ok();
    let enabled = raw.as_ref().map(|r| r.proxy_enable == 1).unwrap_or(false);
    let endpoint = raw
        .as_ref()
        .and_then(|r| r.proxy_server.clone())
        .unwrap_or_default();
    SystemProxySnapshot {
        enabled,
        endpoint,
        receipt_present: read_receipt(receipt_path).is_some(),
        recovered_on_startup,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_matching_requires_loopback_and_exact_port() {
        assert!(endpoint_is_weir_port("127.0.0.1:47890", 47890));
        assert!(endpoint_is_weir_port(
            "http=127.0.0.1:47890;https=127.0.0.1:47890",
            47890
        ));
        assert!(!endpoint_is_weir_port("127.0.0.1:47891", 47890));
        assert!(!endpoint_is_weir_port("10.0.0.1:47890", 47890));
        let raw = RawProxySnapshot {
            proxy_enable: 1,
            proxy_server: Some("127.0.0.1:47890".to_string()),
            proxy_override: None,
            auto_config_url: None,
            captured_at: String::new(),
            owned: true,
            restored_at: None,
        };
        assert!(raw_points_to_weir(&raw, 47890));
        let direct = capture_direct_snapshot(raw);
        assert_eq!(direct.proxy_enable, 0);
        assert!(direct.proxy_server.is_none());
    }

    #[test]
    fn receipt_syncs_main_and_backup_copies() {
        let dir = std::env::temp_dir().join(format!(
            "weir-sysproxy-receipt-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let path = dir.join("receipt.json");
        let snap = RawProxySnapshot {
            proxy_enable: 1,
            proxy_server: Some("10.0.0.2:8080".to_string()),
            proxy_override: None,
            auto_config_url: None,
            captured_at: String::new(),
            owned: true,
            restored_at: None,
        };
        write_receipt(&path, &snap).unwrap();
        assert!(receipt_backup(&path).is_file());
        assert!(read_receipt_file(&path).is_some());
        fs::write(&path, b"{corrupt").unwrap();
        let recovered = read_receipt(&path).expect("backup receipt must be used");
        assert_eq!(recovered.proxy_server.as_deref(), Some("10.0.0.2:8080"));
        let _ = fs::remove_dir_all(&dir);
    }
}
