use std::fs;
use std::path::{Path, PathBuf};

use chrono::Local;
use serde::{Deserialize, Serialize};
use sysproxy::Sysproxy;
use weir_contract::SystemProxySnapshot;

use crate::sysproxy_owner::{
    ProxyOwnership, classify_system_proxy, external_proxy_conflict_message, preferred_endpoint,
};

const INTERNET_SETTINGS: &str = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
const WEIR_PROXY_BYPASS: &str = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RawProxySnapshot {
    pub proxy_enable: u32,
    pub proxy_server: Option<String>,
    pub proxy_override: Option<String>,
    pub auto_config_url: Option<String>,
    pub captured_at: String,
    pub owned: bool,
    pub restored_at: Option<String>,
    /// Endpoint Weir actually wrote while owning the system proxy. Keeping it
    /// on the receipt lets port changes and startup reconciliation recognize
    /// our own previous endpoint instead of mistaking it for a foreign proxy.
    #[serde(default)]
    pub owned_endpoint: Option<String>,
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct RestoreOutcome {
    pub restored: bool,
    pub receipt_present: bool,
    pub original_enabled: bool,
    pub detail: String,
}

trait ProxyBackend {
    fn read_raw(&self) -> Result<RawProxySnapshot, String>;
    fn write_raw_exact(&self, snap: &RawProxySnapshot) -> Result<(), String>;
    fn apply_enable(&self, host: &str, port: u16, bypass: &str) -> Result<(), String>;
    fn apply_disable(&self) -> Result<(), String>;
}

struct WindowsProxyBackend;

fn now() -> String {
    Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

fn read_raw_os() -> Result<RawProxySnapshot, String> {
    use winreg::RegKey;
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ};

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
        owned_endpoint: None,
    })
}

fn write_raw_exact_os(snap: &RawProxySnapshot) -> Result<(), String> {
    use winreg::RegKey;
    use winreg::enums::{HKEY_CURRENT_USER, KEY_SET_VALUE};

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

impl ProxyBackend for WindowsProxyBackend {
    fn read_raw(&self) -> Result<RawProxySnapshot, String> {
        read_raw_os()
    }

    fn write_raw_exact(&self, snap: &RawProxySnapshot) -> Result<(), String> {
        write_raw_exact_os(snap)
    }

    fn apply_enable(&self, host: &str, port: u16, bypass: &str) -> Result<(), String> {
        Sysproxy {
            enable: true,
            host: host.to_string(),
            port,
            bypass: bypass.to_string(),
        }
        .set_system_proxy()
        .map_err(|e| format!("sysproxy apply failed: {e}"))
    }

    fn apply_disable(&self) -> Result<(), String> {
        Sysproxy {
            enable: false,
            host: String::new(),
            port: 0,
            bypass: String::new(),
        }
        .set_system_proxy()
        .map_err(|e| format!("sysproxy disable failed: {e}"))
    }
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
    weir_contract::write_bytes_atomic(path, bytes).map_err(|e| e.to_string())
}

fn write_receipt(path: &Path, snap: &RawProxySnapshot) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(snap).map_err(|e| e.to_string())?;
    write_synced_atomic(path, &bytes)?;
    let _ = write_synced_atomic(&receipt_backup(path), &bytes);
    Ok(())
}

fn capture_direct_snapshot(mut raw: RawProxySnapshot) -> RawProxySnapshot {
    raw.proxy_enable = 0;
    raw.proxy_server = None;
    raw.proxy_override = None;
    raw.owned = true;
    raw.restored_at = None;
    raw.owned_endpoint = None;
    raw
}

fn endpoint_port(endpoint: &str) -> Option<u16> {
    endpoint
        .trim()
        .rsplit(':')
        .next()
        .and_then(|value| value.parse::<u16>().ok())
        .filter(|port| *port > 0)
}

fn receipt_owned_port(snap: &RawProxySnapshot, fallback: u16) -> u16 {
    snap.owned_endpoint
        .as_deref()
        .and_then(endpoint_port)
        .unwrap_or(fallback)
}

fn bounded_endpoint_detail(endpoints: &[String]) -> String {
    let joined = endpoints.join(", ");
    let mut out: String = joined.chars().take(160).collect();
    if joined.chars().count() > 160 {
        out.push('…');
    }
    out
}

fn snapshot_with_backend(
    receipt_path: &Path,
    recovered_on_startup: bool,
    weir_port: Option<u16>,
    backend: &dyn ProxyBackend,
) -> SystemProxySnapshot {
    let raw = backend.read_raw().ok();
    let enabled = raw.as_ref().is_some_and(|r| {
        r.proxy_enable == 1
            || r.auto_config_url
                .as_deref()
                .is_some_and(|url| !url.trim().is_empty())
    });
    let endpoint = raw
        .as_ref()
        .and_then(|r| r.proxy_server.clone())
        .unwrap_or_default();
    let receipt = read_receipt(receipt_path);
    let visible_port = receipt
        .as_ref()
        .filter(|receipt| receipt.owned)
        .and_then(|receipt| receipt.owned_endpoint.as_deref())
        .and_then(endpoint_port)
        .or(weir_port);
    let ownership = match (raw.as_ref(), visible_port) {
        (Some(raw), Some(port)) => classify_system_proxy(
            raw.proxy_enable,
            raw.proxy_server.as_deref(),
            raw.auto_config_url.as_deref(),
            port,
        ),
        _ => ProxyOwnership {
            enabled,
            owned_by_weir: false,
            external_active: false,
            external_endpoints: Vec::new(),
        },
    };
    SystemProxySnapshot {
        enabled,
        endpoint,
        receipt_present: read_receipt(receipt_path).is_some(),
        recovered_on_startup,
        owned_by_weir: ownership.owned_by_weir,
        external_proxy_detected: ownership.external_active,
        external_proxy_endpoint: bounded_endpoint_detail(&ownership.external_endpoints),
    }
}

pub fn snapshot(receipt_path: &Path, recovered_on_startup: bool) -> SystemProxySnapshot {
    snapshot_for_port(receipt_path, recovered_on_startup, None)
}

pub fn snapshot_for_port(
    receipt_path: &Path,
    recovered_on_startup: bool,
    weir_port: Option<u16>,
) -> SystemProxySnapshot {
    snapshot_with_backend(
        receipt_path,
        recovered_on_startup,
        weir_port,
        &WindowsProxyBackend,
    )
}

/// Read-only ownership probe for preflight reminders and runtime reconciliation.
pub fn probe_ownership(weir_port: u16) -> Result<ProxyOwnership, String> {
    let raw = read_raw_os()?;
    Ok(classify_system_proxy(
        raw.proxy_enable,
        raw.proxy_server.as_deref(),
        raw.auto_config_url.as_deref(),
        weir_port,
    ))
}

fn enable_with_backend(
    receipt_path: &Path,
    endpoint: &str,
    port: u16,
    backend: &dyn ProxyBackend,
) -> Result<SystemProxySnapshot, String> {
    let raw = backend.read_raw()?;
    let ownership = classify_system_proxy(
        raw.proxy_enable,
        raw.proxy_server.as_deref(),
        raw.auto_config_url.as_deref(),
        port,
    );
    if ownership.external_active {
        return Err(external_proxy_conflict_message(
            &ownership.external_endpoints,
        ));
    }

    // Preserve the original snapshot across retries: only capture when no owned
    // receipt exists, so an already-enabled session never becomes its own backup.
    let mut original = match read_receipt(receipt_path) {
        Some(existing) if existing.owned => existing,
        _ => {
            if ownership.owned_by_weir {
                capture_direct_snapshot(raw)
            } else {
                raw
            }
        }
    };
    original.owned = true;
    original.restored_at = None;
    original.owned_endpoint = Some(format!("127.0.0.1:{port}"));
    write_receipt(receipt_path, &original)?;

    backend.apply_enable("127.0.0.1", port, WEIR_PROXY_BYPASS)?;

    // Some Windows builds update WinINet per-connection options without
    // mirroring the registry snapshot the UI and dead-man switch rely on.
    let raw = backend.read_raw()?;
    let expected_server = format!("127.0.0.1:{port}");
    if raw.proxy_enable != 1 || raw.proxy_server.as_deref() != Some(expected_server.as_str()) {
        let mut synced = raw;
        synced.proxy_enable = 1;
        synced.proxy_server = Some(expected_server);
        synced.proxy_override = Some(WEIR_PROXY_BYPASS.to_string());
        backend.write_raw_exact(&synced)?;
        backend.apply_enable("127.0.0.1", port, WEIR_PROXY_BYPASS)?;
        let verify = backend.read_raw()?;
        let after = classify_system_proxy(
            verify.proxy_enable,
            verify.proxy_server.as_deref(),
            verify.auto_config_url.as_deref(),
            port,
        );
        if !after.owned_by_weir {
            return Err("system proxy did not report enabled after apply".to_string());
        }
    }

    Ok(SystemProxySnapshot {
        enabled: true,
        endpoint: endpoint.to_string(),
        receipt_present: true,
        recovered_on_startup: false,
        owned_by_weir: true,
        external_proxy_detected: false,
        external_proxy_endpoint: String::new(),
    })
}

pub fn enable_system_proxy(
    receipt_path: &Path,
    endpoint: &str,
    port: u16,
) -> Result<SystemProxySnapshot, String> {
    enable_with_backend(receipt_path, endpoint, port, &WindowsProxyBackend)
}

fn refresh_owned_endpoint_with_backend(
    receipt_path: &Path,
    endpoint: &str,
    new_port: u16,
    backend: &dyn ProxyBackend,
) -> Result<bool, String> {
    let Some(mut snap) = read_receipt(receipt_path) else {
        return Ok(false);
    };
    if !snap.owned {
        return Ok(false);
    }
    let old_port = receipt_owned_port(&snap, new_port);
    let current = backend.read_raw()?;
    let ownership = classify_system_proxy(
        current.proxy_enable,
        current.proxy_server.as_deref(),
        current.auto_config_url.as_deref(),
        old_port,
    );
    if !ownership.owned_by_weir {
        return Ok(false);
    }
    backend.apply_enable("127.0.0.1", new_port, WEIR_PROXY_BYPASS)?;
    let raw = backend.read_raw()?;
    let expected_server = format!("127.0.0.1:{new_port}");
    if raw.proxy_enable != 1 || raw.proxy_server.as_deref() != Some(expected_server.as_str()) {
        let mut synced = raw;
        synced.proxy_enable = 1;
        synced.proxy_server = Some(expected_server.clone());
        synced.proxy_override = Some(WEIR_PROXY_BYPASS.to_string());
        backend.write_raw_exact(&synced)?;
        backend.apply_enable("127.0.0.1", new_port, WEIR_PROXY_BYPASS)?;
    }
    let verify = backend.read_raw()?;
    let after = classify_system_proxy(
        verify.proxy_enable,
        verify.proxy_server.as_deref(),
        verify.auto_config_url.as_deref(),
        new_port,
    );
    if !after.owned_by_weir {
        return Err("system proxy did not follow the new Weir endpoint".to_string());
    }
    snap.owned_endpoint = Some(endpoint.to_string());
    write_receipt(receipt_path, &snap)?;
    Ok(true)
}

/// Re-points a Weir-owned system proxy to the new listener port while keeping
/// the original snapshot intact. Returns false when Weir no longer owns the
/// current system proxy (external takeover is always left untouched).
pub fn refresh_owned_endpoint(
    receipt_path: &Path,
    endpoint: &str,
    new_port: u16,
) -> Result<bool, String> {
    refresh_owned_endpoint_with_backend(receipt_path, endpoint, new_port, &WindowsProxyBackend)
}

fn restore_from_receipt_with_backend(
    receipt_path: &Path,
    weir_port: u16,
    backend: &dyn ProxyBackend,
) -> Result<RestoreOutcome, String> {
    let Some(mut snap) = read_receipt(receipt_path) else {
        return clear_orphaned_endpoint_with_backend(receipt_path, weir_port, false, backend);
    };
    if !snap.owned {
        return Ok(RestoreOutcome {
            restored: false,
            receipt_present: true,
            original_enabled: snap.proxy_enable == 1,
            detail: "already restored".to_string(),
        });
    }

    let current = backend.read_raw()?;
    let owned_port = receipt_owned_port(&snap, weir_port);
    let ownership = classify_system_proxy(
        current.proxy_enable,
        current.proxy_server.as_deref(),
        current.auto_config_url.as_deref(),
        owned_port,
    );
    if !ownership.owned_by_weir {
        snap.owned = false;
        snap.restored_at = Some(now());
        snap.owned_endpoint = None;
        let _ = write_receipt(receipt_path, &snap);
        return Ok(RestoreOutcome {
            restored: false,
            receipt_present: true,
            original_enabled: snap.proxy_enable == 1,
            detail: "current system proxy no longer points to Weir; left untouched".to_string(),
        });
    }

    let bypass = snap.proxy_override.clone().unwrap_or_default();
    if snap.proxy_enable == 1 {
        if let Some((host, port)) = snap.proxy_server.as_deref().and_then(preferred_endpoint) {
            let _ = backend.apply_enable(&host, port, &bypass);
        }
    } else {
        let _ = backend.apply_disable();
    }

    // Exact receipt replay: WinINet options refresh through sysproxy-rs above,
    // then the raw values are restored byte-for-byte, including absent keys.
    backend.write_raw_exact(&snap)?;
    snap.owned = false;
    snap.restored_at = Some(now());
    snap.owned_endpoint = None;
    write_receipt(receipt_path, &snap)?;
    Ok(RestoreOutcome {
        restored: true,
        receipt_present: true,
        original_enabled: snap.proxy_enable == 1,
        detail: format!("restored ProxyEnable={}", snap.proxy_enable),
    })
}

/// Restores the original snapshot only while the registry still points at
/// Weir's own listener port. A foreign takeover is always left untouched.
pub fn restore_from_receipt_for_port(
    receipt_path: &Path,
    weir_port: Option<u16>,
) -> Result<RestoreOutcome, String> {
    let Some(port) = weir_port else {
        return Err("system proxy restore requires the Weir listener port".to_string());
    };
    restore_from_receipt_with_backend(receipt_path, port, &WindowsProxyBackend)
}

fn reconcile_startup_with_backend(
    receipt_path: &Path,
    mixed_port: u16,
    backend: &dyn ProxyBackend,
) -> Result<RestoreOutcome, String> {
    if read_receipt(receipt_path).is_some() {
        return restore_from_receipt_with_backend(receipt_path, mixed_port, backend);
    }
    clear_orphaned_endpoint_with_backend(receipt_path, mixed_port, true, backend)
}

/// Reconciles an orphaned or corrupt receipt at startup. When the registry is
/// still enabled and points at this Weir port, the dirty proxy is cleared.
pub fn reconcile_startup(receipt_path: &Path, mixed_port: u16) -> Result<RestoreOutcome, String> {
    reconcile_startup_with_backend(receipt_path, mixed_port, &WindowsProxyBackend)
}

fn clear_orphaned_endpoint_with_backend(
    receipt_path: &Path,
    port: u16,
    receipt_missing: bool,
    backend: &dyn ProxyBackend,
) -> Result<RestoreOutcome, String> {
    let raw = backend.read_raw()?;
    let ownership = classify_system_proxy(
        raw.proxy_enable,
        raw.proxy_server.as_deref(),
        raw.auto_config_url.as_deref(),
        port,
    );
    if !ownership.owned_by_weir {
        return Ok(RestoreOutcome {
            restored: false,
            receipt_present: !receipt_missing,
            original_enabled: raw.proxy_enable == 1,
            detail: if ownership.external_active {
                "external system proxy active; left untouched".to_string()
            } else {
                "no receipt".to_string()
            },
        });
    }
    let _ = backend.apply_disable();
    let mut clean = raw;
    clean.proxy_enable = 0;
    clean.proxy_server = None;
    clean.proxy_override = None;
    clean.owned = false;
    clean.restored_at = Some(now());
    backend.write_raw_exact(&clean)?;
    let _ = receipt_path;
    Ok(RestoreOutcome {
        restored: true,
        receipt_present: !receipt_missing,
        original_enabled: false,
        detail: "cleared orphaned Weir system proxy endpoint".to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct MemoryBackend {
        state: RefCell<RawProxySnapshot>,
        writes: RefCell<Vec<String>>,
    }

    impl MemoryBackend {
        fn new(proxy_enable: u32, proxy_server: Option<&str>) -> Self {
            Self {
                state: RefCell::new(RawProxySnapshot {
                    proxy_enable,
                    proxy_server: proxy_server.map(str::to_string),
                    proxy_override: None,
                    auto_config_url: None,
                    captured_at: String::new(),
                    owned: true,
                    restored_at: None,
                    owned_endpoint: None,
                }),
                writes: RefCell::new(Vec::new()),
            }
        }

        fn write_count(&self) -> usize {
            self.writes.borrow().len()
        }

        fn snapshot_state(&self) -> RawProxySnapshot {
            self.state.borrow().clone()
        }

        fn force_server(&self, server: Option<&str>) {
            self.state.borrow_mut().proxy_server = server.map(str::to_string);
        }

        fn set_proxy_enable(&self, enable: u32) {
            self.state.borrow_mut().proxy_enable = enable;
        }

        fn set_auto_config_url(&self, url: Option<&str>) {
            self.state.borrow_mut().auto_config_url = url.map(str::to_string);
        }
    }

    impl ProxyBackend for MemoryBackend {
        fn read_raw(&self) -> Result<RawProxySnapshot, String> {
            Ok(self.state.borrow().clone())
        }

        fn write_raw_exact(&self, snap: &RawProxySnapshot) -> Result<(), String> {
            *self.state.borrow_mut() = snap.clone();
            self.writes.borrow_mut().push("exact".to_string());
            Ok(())
        }

        fn apply_enable(&self, host: &str, port: u16, bypass: &str) -> Result<(), String> {
            {
                let mut state = self.state.borrow_mut();
                state.proxy_enable = 1;
                state.proxy_server = Some(format!("{host}:{port}"));
                state.proxy_override = Some(bypass.to_string());
            }
            self.writes.borrow_mut().push("enable".to_string());
            Ok(())
        }

        fn apply_disable(&self) -> Result<(), String> {
            {
                let mut state = self.state.borrow_mut();
                state.proxy_enable = 0;
                state.proxy_server = None;
            }
            self.writes.borrow_mut().push("disable".to_string());
            Ok(())
        }
    }

    fn temp_receipt(tag: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "weir-sysproxy-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("receipt.json");
        (dir, path)
    }

    #[test]
    fn receipt_syncs_main_and_backup_copies() {
        let (dir, path) = temp_receipt("receipt");
        let snap = RawProxySnapshot {
            proxy_enable: 1,
            proxy_server: Some("10.0.0.2:8080".to_string()),
            proxy_override: None,
            auto_config_url: None,
            captured_at: String::new(),
            owned: true,
            restored_at: None,
            owned_endpoint: None,
        };
        write_receipt(&path, &snap).unwrap();
        assert!(receipt_backup(&path).is_file());
        assert!(read_receipt_file(&path).is_some());
        fs::write(&path, b"{corrupt").unwrap();
        let recovered = read_receipt(&path).expect("backup receipt must be used");
        assert_eq!(recovered.proxy_server.as_deref(), Some("10.0.0.2:8080"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn enable_refuses_external_proxy_and_leaves_registry_untouched() {
        let (dir, path) = temp_receipt("foreign");
        let backend = MemoryBackend::new(1, Some("127.0.0.1:7890"));
        let err = enable_with_backend(&path, "127.0.0.1:47890", 47890, &backend).unwrap_err();
        assert!(err.contains("127.0.0.1:7890"), "{err}");
        assert_eq!(backend.snapshot_state().proxy_enable, 1);
        assert_eq!(
            backend.snapshot_state().proxy_server.as_deref(),
            Some("127.0.0.1:7890")
        );
        assert_eq!(backend.write_count(), 0);
        assert!(read_receipt(&path).is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn weir_owned_proxy_is_fully_restored_without_orphan() {
        let (dir, path) = temp_receipt("owned-exit");
        let backend = MemoryBackend::new(0, None);
        let snap = enable_with_backend(&path, "127.0.0.1:47890", 47890, &backend).unwrap();
        assert!(snap.enabled && snap.owned_by_weir && !snap.external_proxy_detected);
        assert_eq!(
            backend.snapshot_state().proxy_server.as_deref(),
            Some("127.0.0.1:47890")
        );

        let outcome = restore_from_receipt_with_backend(&path, 47890, &backend).unwrap();
        assert!(outcome.restored);
        assert_eq!(backend.snapshot_state().proxy_enable, 0);
        assert!(backend.snapshot_state().proxy_server.is_none());
        assert!(!read_receipt(&path).unwrap().owned);

        let second = restore_from_receipt_with_backend(&path, 47890, &backend).unwrap();
        assert!(!second.restored);
        assert_eq!(second.detail, "already restored");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn port_change_refreshes_owned_endpoint_and_restore_stays_clean() {
        let (dir, path) = temp_receipt("port-change");
        let backend = MemoryBackend::new(0, None);
        enable_with_backend(&path, "127.0.0.1:17890", 17890, &backend).unwrap();
        assert_eq!(
            read_receipt(&path).unwrap().owned_endpoint.as_deref(),
            Some("127.0.0.1:17890")
        );

        let refreshed =
            refresh_owned_endpoint_with_backend(&path, "127.0.0.1:17891", 17891, &backend).unwrap();
        assert!(refreshed);
        assert_eq!(
            backend.snapshot_state().proxy_server.as_deref(),
            Some("127.0.0.1:17891")
        );
        assert_eq!(
            read_receipt(&path).unwrap().owned_endpoint.as_deref(),
            Some("127.0.0.1:17891")
        );

        // Restore uses the receipt's owned endpoint even when the caller's
        // current runtime port drifted to a different value.
        let outcome = restore_from_receipt_with_backend(&path, 17999, &backend).unwrap();
        assert!(outcome.restored);
        assert_eq!(backend.snapshot_state().proxy_enable, 0);
        assert!(backend.snapshot_state().proxy_server.is_none());
        assert!(read_receipt(&path).unwrap().owned_endpoint.is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn port_change_refresh_leaves_foreign_proxy_and_pac_untouched() {
        let (dir, path) = temp_receipt("refresh-foreign");
        let backend = MemoryBackend::new(0, None);
        enable_with_backend(&path, "127.0.0.1:17890", 17890, &backend).unwrap();
        backend.force_server(Some("127.0.0.1:7890"));
        let writes_before = backend.write_count();
        let refreshed =
            refresh_owned_endpoint_with_backend(&path, "127.0.0.1:17891", 17891, &backend).unwrap();
        assert!(!refreshed);
        assert_eq!(backend.write_count(), writes_before);
        assert_eq!(
            backend.snapshot_state().proxy_server.as_deref(),
            Some("127.0.0.1:7890")
        );

        let pac_dir = temp_receipt("refresh-pac");
        let pac_backend = MemoryBackend::new(0, None);
        enable_with_backend(&pac_dir.1, "127.0.0.1:17890", 17890, &pac_backend).unwrap();
        pac_backend.force_server(None);
        pac_backend.set_proxy_enable(0);
        pac_backend.set_auto_config_url(Some("http://pac.example.test/proxy.pac"));
        let pac_writes = pac_backend.write_count();
        let refreshed =
            refresh_owned_endpoint_with_backend(&pac_dir.1, "127.0.0.1:17891", 17891, &pac_backend)
                .unwrap();
        assert!(!refreshed);
        assert_eq!(pac_backend.write_count(), pac_writes);
        assert_eq!(
            pac_backend.snapshot_state().auto_config_url.as_deref(),
            Some("http://pac.example.test/proxy.pac")
        );
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&pac_dir.0);
    }

    #[test]
    fn external_takeover_is_never_cleared_by_disable_exit_or_reconcile() {
        let (dir, path) = temp_receipt("takeover");
        let backend = MemoryBackend::new(0, None);
        enable_with_backend(&path, "127.0.0.1:47890", 47890, &backend).unwrap();
        backend.force_server(Some("127.0.0.1:7890"));
        let writes_before = backend.write_count();

        let outcome = restore_from_receipt_with_backend(&path, 47890, &backend).unwrap();
        assert!(!outcome.restored);
        assert!(
            outcome.detail.contains("left untouched"),
            "{}",
            outcome.detail
        );
        assert_eq!(
            backend.snapshot_state().proxy_server.as_deref(),
            Some("127.0.0.1:7890")
        );
        assert_eq!(backend.write_count(), writes_before);
        assert!(!read_receipt(&path).unwrap().owned);

        let orphan_path = dir.join("orphan.json");
        let orphan = reconcile_startup_with_backend(&orphan_path, 47890, &backend).unwrap();
        assert!(!orphan.restored);
        assert!(
            orphan.detail.contains("left untouched"),
            "{}",
            orphan.detail
        );
        assert_eq!(
            backend.snapshot_state().proxy_server.as_deref(),
            Some("127.0.0.1:7890")
        );
        assert_eq!(backend.write_count(), writes_before);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn orphan_cleanup_removes_only_dead_weir_endpoint() {
        let (dir, path) = temp_receipt("orphan");
        let weir_dead = MemoryBackend::new(1, Some("127.0.0.1:47890"));
        let outcome = reconcile_startup_with_backend(&path, 47890, &weir_dead).unwrap();
        assert!(outcome.restored);
        assert_eq!(weir_dead.snapshot_state().proxy_enable, 0);
        assert!(weir_dead.snapshot_state().proxy_server.is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mixed_protocol_external_endpoint_blocks_cleanup_and_reports_drift() {
        let (dir, path) = temp_receipt("mixed");
        let backend = MemoryBackend::new(1, Some("http=127.0.0.1:47890;https=10.0.0.2:8443"));
        let snap = snapshot_with_backend(&path, false, Some(47890), &backend);
        assert!(snap.enabled && !snap.owned_by_weir && snap.external_proxy_detected);
        assert!(snap.external_proxy_endpoint.contains("10.0.0.2:8443"));
        let receipt = RawProxySnapshot {
            proxy_enable: 0,
            proxy_server: None,
            proxy_override: None,
            auto_config_url: None,
            captured_at: String::new(),
            owned: true,
            restored_at: None,
            owned_endpoint: Some("127.0.0.1:47890".to_string()),
        };
        write_receipt(&path, &receipt).unwrap();
        let writes_before = backend.write_count();
        let outcome = restore_from_receipt_with_backend(&path, 47890, &backend).unwrap();
        assert!(!outcome.restored);
        assert_eq!(backend.write_count(), writes_before);
        assert_eq!(
            backend.snapshot_state().proxy_server.as_deref(),
            Some("http=127.0.0.1:47890;https=10.0.0.2:8443")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn snapshot_distinguishes_owned_foreign_and_disabled_states() {
        let (dir, path) = temp_receipt("snapshot");
        let foreign = MemoryBackend::new(1, Some("127.0.0.1:7890"));
        let snap = snapshot_with_backend(&path, true, Some(47890), &foreign);
        assert!(snap.enabled && snap.external_proxy_detected && !snap.owned_by_weir);
        assert_eq!(snap.external_proxy_endpoint, "127.0.0.1:7890");
        assert!(snap.recovered_on_startup);

        let owned = MemoryBackend::new(1, Some("http=127.0.0.1:47890;https=localhost:47890"));
        let snap = snapshot_with_backend(&path, false, Some(47890), &owned);
        assert!(snap.enabled && snap.owned_by_weir && !snap.external_proxy_detected);

        let disabled = MemoryBackend::new(0, Some("127.0.0.1:7890"));
        let snap = snapshot_with_backend(&path, false, Some(47890), &disabled);
        assert!(!snap.enabled && !snap.owned_by_weir && !snap.external_proxy_detected);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unguarded_restore_without_port_is_rejected() {
        let (dir, path) = temp_receipt("unguarded");
        let err = restore_from_receipt_for_port(&path, None).unwrap_err();
        assert!(err.contains("requires the Weir listener port"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn default_bypass_covers_loopback_and_private_ranges() {
        assert_eq!(
            WEIR_PROXY_BYPASS,
            "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>"
        );
        let entries: Vec<&str> = WEIR_PROXY_BYPASS.split(';').collect();
        for expected in [
            "localhost",
            "127.*",
            "10.*",
            "172.16.*",
            "172.31.*",
            "192.168.*",
            "<local>",
        ] {
            assert!(
                entries.contains(&expected),
                "missing bypass entry {expected}"
            );
        }
        let (dir, path) = temp_receipt("bypass");
        let backend = MemoryBackend::new(0, None);
        enable_with_backend(&path, "127.0.0.1:47890", 47890, &backend).unwrap();
        assert_eq!(
            backend.snapshot_state().proxy_override.as_deref(),
            Some(WEIR_PROXY_BYPASS)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pure_pac_conflict_is_detected_and_blocks_enable_without_touching_registry() {
        let (dir, path) = temp_receipt("pure-pac");
        let pac_url = "http://pac.example.test/proxy.pac";
        let backend = MemoryBackend::new(0, None);
        backend.set_auto_config_url(Some(pac_url));

        let snapshot = snapshot_with_backend(&path, false, Some(47890), &backend);
        assert!(snapshot.enabled && snapshot.external_proxy_detected);
        assert!(!snapshot.owned_by_weir);
        assert!(snapshot.external_proxy_endpoint.contains("PAC"));
        assert!(snapshot.external_proxy_endpoint.contains(pac_url));

        let err = enable_with_backend(&path, "127.0.0.1:47890", 47890, &backend).unwrap_err();
        assert!(err.contains("PAC"), "{err}");
        assert!(err.contains(pac_url), "{err}");
        assert!(err.contains("Weir"), "{err}");
        assert_eq!(backend.write_count(), 0);
        assert_eq!(backend.snapshot_state().proxy_enable, 0);
        assert_eq!(
            backend.snapshot_state().auto_config_url.as_deref(),
            Some(pac_url)
        );
        assert!(read_receipt(&path).is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pac_and_proxy_server_coexist_as_external_conflict() {
        let (dir, path) = temp_receipt("pac-proxy");
        let pac_url = "http://pac.example.test/proxy.pac";
        let backend = MemoryBackend::new(1, Some("127.0.0.1:7890"));
        backend.set_auto_config_url(Some(pac_url));

        let snapshot = snapshot_with_backend(&path, false, Some(47890), &backend);
        assert!(snapshot.enabled && snapshot.external_proxy_detected);
        assert!(!snapshot.owned_by_weir);
        assert!(snapshot.external_proxy_endpoint.contains("127.0.0.1:7890"));
        assert!(snapshot.external_proxy_endpoint.contains("PAC"));
        assert!(snapshot.external_proxy_endpoint.contains(pac_url));

        let err = enable_with_backend(&path, "127.0.0.1:47890", 47890, &backend).unwrap_err();
        assert!(err.contains("127.0.0.1:7890"), "{err}");
        assert!(err.contains("PAC"), "{err}");
        assert_eq!(backend.write_count(), 0);
        assert_eq!(
            backend.snapshot_state().proxy_server.as_deref(),
            Some("127.0.0.1:7890")
        );
        assert_eq!(
            backend.snapshot_state().auto_config_url.as_deref(),
            Some(pac_url)
        );
        assert!(read_receipt(&path).is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn exit_and_orphan_cleanup_never_clear_external_auto_config_url() {
        let (dir, path) = temp_receipt("pac-exit");
        let pac_url = "http://pac.example.test/proxy.pac";
        let backend = MemoryBackend::new(0, None);
        enable_with_backend(&path, "127.0.0.1:47890", 47890, &backend).unwrap();
        backend.set_auto_config_url(Some(pac_url));
        let writes_before = backend.write_count();

        let outcome = restore_from_receipt_with_backend(&path, 47890, &backend).unwrap();
        assert!(!outcome.restored);
        assert!(
            outcome.detail.contains("left untouched"),
            "{}",
            outcome.detail
        );
        assert_eq!(backend.write_count(), writes_before);
        let state = backend.snapshot_state();
        assert_eq!(state.auto_config_url.as_deref(), Some(pac_url));
        assert_eq!(state.proxy_server.as_deref(), Some("127.0.0.1:47890"));
        assert!(!read_receipt(&path).unwrap().owned);

        let orphan_dir = dir.join("orphan");
        fs::create_dir_all(&orphan_dir).unwrap();
        let orphan_path = orphan_dir.join("receipt.json");
        let orphan = MemoryBackend::new(1, Some("127.0.0.1:47890"));
        orphan.set_auto_config_url(Some(pac_url));
        let orphan_writes = orphan.write_count();
        let outcome =
            clear_orphaned_endpoint_with_backend(&orphan_path, 47890, true, &orphan).unwrap();
        assert!(!outcome.restored);
        assert!(
            outcome.detail.contains("left untouched"),
            "{}",
            outcome.detail
        );
        assert_eq!(orphan.write_count(), orphan_writes);
        let orphan_state = orphan.snapshot_state();
        assert_eq!(orphan_state.auto_config_url.as_deref(), Some(pac_url));
        assert_eq!(orphan_state.proxy_enable, 1);
        assert_eq!(
            orphan_state.proxy_server.as_deref(),
            Some("127.0.0.1:47890")
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
