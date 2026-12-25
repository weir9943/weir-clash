//! Read-only detection of active third-party proxy TUN adapters.
//!
//! This module never changes routes, adapters or driver state. It only
//! enumerates active network adapters and classifies names that belong to
//! other proxy clients so Weir can warn before enabling its own virtual NIC.

use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use weir_contract::weir_text;

/// Adapter enumeration is a Win32 boundary walk; a short TTL keeps 5 Hz UI and
/// 1 Hz tray snapshots from re-entering IP Helper while still noticing changes.
const ADAPTER_SCAN_TTL: Duration = Duration::from_secs(4);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdapterInfo {
    pub name: String,
    pub description: String,
    pub if_type: u32,
    pub oper_status: u32,
}

const IF_TYPE_TUNNEL: u32 = 131;
const IF_TYPE_PPP: u32 = 23;
const IF_OPER_STATUS_UP: u32 = 1;
const MAX_ADAPTERS: usize = 256;
const MAX_WIDE_CHARS: usize = 512;

/// Native prefix layout used only to derive field offsets and prefix size.
#[cfg(any(target_os = "windows", test))]
#[allow(dead_code)]
#[repr(C)]
#[derive(Clone, Copy)]
struct AdapterAddressesPrefix {
    length: u32,
    if_index: u32,
    next: *const AdapterAddressesPrefix,
    adapter_name: *const u8,
    first_unicast: *const std::ffi::c_void,
    first_anycast: *const std::ffi::c_void,
    first_multicast: *const std::ffi::c_void,
    first_dns_server: *const std::ffi::c_void,
    dns_suffix: *const u16,
    description: *const u16,
    friendly_name: *const u16,
    physical_address: [u8; 8],
    physical_address_length: u32,
    flags: u32,
    mtu: u32,
    if_type: u32,
    oper_status: u32,
}

#[cfg(any(target_os = "windows", test))]
const ADAPTER_ADDRESSES_PREFIX_SIZE: usize = std::mem::size_of::<AdapterAddressesPrefix>();

#[cfg(any(target_os = "windows", test))]
fn read_ne_u32(data: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(std::mem::size_of::<u32>())?;
    let raw: [u8; 4] = data.get(offset..end)?.try_into().ok()?;
    Some(u32::from_ne_bytes(raw))
}

#[cfg(any(target_os = "windows", test))]
fn read_ne_usize(data: &[u8], offset: usize) -> Option<usize> {
    let end = offset.checked_add(std::mem::size_of::<usize>())?;
    let mut raw = [0_u8; std::mem::size_of::<usize>()];
    raw.copy_from_slice(data.get(offset..end)?);
    Some(usize::from_ne_bytes(raw))
}

#[cfg(any(target_os = "windows", test))]
fn wide_ptr_to_string(data: &[u8], base: usize, address: usize) -> String {
    let Some(start) = address.checked_sub(base) else {
        return String::new();
    };
    if start >= data.len() {
        return String::new();
    }
    let mut units = Vec::new();
    let mut offset = start;
    while units.len() < MAX_WIDE_CHARS {
        let Some(end) = offset.checked_add(2) else {
            break;
        };
        let Some(chunk) = data.get(offset..end) else {
            break;
        };
        let Ok(pair) = <[u8; 2]>::try_from(chunk) else {
            break;
        };
        let unit = u16::from_ne_bytes(pair);
        if unit == 0 {
            break;
        }
        units.push(unit);
        offset = end;
    }
    if units.is_empty() {
        return String::new();
    }
    String::from_utf16_lossy(&units).trim().to_string()
}

#[cfg(any(target_os = "windows", test))]
fn parse_adapter_entry(data: &[u8], base: usize, offset: usize) -> Option<(AdapterInfo, usize)> {
    let prefix_end = offset.checked_add(ADAPTER_ADDRESSES_PREFIX_SIZE)?;
    data.get(offset..prefix_end)?;
    let length = read_ne_u32(
        data,
        offset + std::mem::offset_of!(AdapterAddressesPrefix, length),
    )? as usize;
    if length < ADAPTER_ADDRESSES_PREFIX_SIZE {
        return None;
    }
    let entry_end = offset.checked_add(length)?;
    data.get(offset..entry_end)?;
    let if_type = read_ne_u32(
        data,
        offset + std::mem::offset_of!(AdapterAddressesPrefix, if_type),
    )?;
    let oper_status = read_ne_u32(
        data,
        offset + std::mem::offset_of!(AdapterAddressesPrefix, oper_status),
    )?;
    let description_address = read_ne_usize(
        data,
        offset + std::mem::offset_of!(AdapterAddressesPrefix, description),
    )?;
    let friendly_address = read_ne_usize(
        data,
        offset + std::mem::offset_of!(AdapterAddressesPrefix, friendly_name),
    )?;
    let next = read_ne_usize(
        data,
        offset + std::mem::offset_of!(AdapterAddressesPrefix, next),
    )?;
    Some((
        AdapterInfo {
            name: wide_ptr_to_string(data, base, friendly_address),
            description: wide_ptr_to_string(data, base, description_address),
            if_type,
            oper_status,
        },
        next,
    ))
}

#[cfg(any(target_os = "windows", test))]
fn parse_adapters(data: &[u8]) -> Vec<AdapterInfo> {
    let base = data.as_ptr() as usize;
    let mut adapters = Vec::new();
    let mut offset = 0_usize;
    while adapters.len() < MAX_ADAPTERS {
        let Some((info, next)) = parse_adapter_entry(data, base, offset) else {
            break;
        };
        adapters.push(info);
        if next == 0 {
            break;
        }
        let Some(next_offset) = next.checked_sub(base) else {
            break;
        };
        if next_offset >= data.len()
            || next_offset < offset.saturating_add(ADAPTER_ADDRESSES_PREFIX_SIZE)
        {
            break;
        }
        offset = next_offset;
    }
    adapters
}

const PROXY_ADAPTER_TOKENS: &[&str] = &[
    "clash",
    "mihomo",
    "meta tunnel",
    "sing-box",
    "singbox",
    "v2ray",
    "xray",
    "wintun",
    "tap-windows",
    "wireguard",
    "openvpn",
    "tun2socks",
    "flclash",
    "nekoray",
    "nekobox",
    "netch",
    "hiddify",
    "karing",
    "shadowrocket",
    "surge",
];

const IGNORED_ADAPTER_TOKENS: &[&str] = &[
    "tailscale",
    "zerotier",
    "teredo",
    "isatap",
    "6to4",
    "pseudo-interface",
    "loopback",
    "bluetooth",
    "hyper-v",
    "vmware",
    "virtualbox",
    "wan miniport",
    "kernel debug",
    "npcap",
    "wi-fi direct",
];

fn normalized_text(adapter: &AdapterInfo) -> String {
    format!("{} {}", adapter.name, adapter.description)
        .to_ascii_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn is_weir_adapter(text: &str) -> bool {
    text.split(|ch: char| !ch.is_ascii_alphanumeric())
        .any(|token| token == "weir")
}

fn is_ignored_adapter(text: &str) -> bool {
    IGNORED_ADAPTER_TOKENS
        .iter()
        .any(|token| text.contains(token))
}

fn looks_like_proxy_adapter(text: &str, if_type: u32) -> bool {
    if PROXY_ADAPTER_TOKENS
        .iter()
        .any(|token| text.contains(token))
    {
        return true;
    }
    let is_tunnel_type = if_type == IF_TYPE_TUNNEL || if_type == IF_TYPE_PPP;
    if !is_tunnel_type {
        return false;
    }
    text.split(|ch: char| !ch.is_ascii_alphanumeric())
        .any(|token| matches!(token, "tun" | "tunnel" | "vpn" | "proxy" | "meta"))
}

/// Returns display names of active adapters owned by other proxy clients.
/// Weir's own adapter and known non-proxy virtual adapters are excluded.
pub fn external_proxy_adapters(adapters: &[AdapterInfo]) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    for adapter in adapters {
        if adapter.oper_status != IF_OPER_STATUS_UP {
            continue;
        }
        let text = normalized_text(adapter);
        if text.is_empty() || is_weir_adapter(&text) || is_ignored_adapter(&text) {
            continue;
        }
        if !looks_like_proxy_adapter(&text, adapter.if_type) {
            continue;
        }
        let label = if adapter.name.trim().is_empty() {
            adapter.description.trim().to_string()
        } else {
            adapter.name.trim().to_string()
        };
        if !label.is_empty() && !found.iter().any(|item| item == &label) {
            found.push(label);
        }
    }
    found.sort_by_key(|name| name.to_ascii_lowercase());
    found
}

pub fn format_adapter_names(names: &[String]) -> String {
    const MAX_NAMES: usize = 3;
    let mut shown: Vec<String> = names.iter().take(MAX_NAMES).cloned().collect();
    if names.len() > MAX_NAMES {
        shown.push(format!("+{}", names.len() - MAX_NAMES));
    }
    shown.join(", ")
}

pub fn external_tun_conflict_message(names: &[String]) -> String {
    format!(
        weir_text!(
            "检测到其他代理的虚拟网卡正在运行（{}）。为避免抢占路由表，请先关闭对方的 TUN/虚拟网卡后再开启 Weir 虚拟网卡",
            "Another proxy's virtual adapter is active ({}). Close its TUN or virtual adapter before enabling Weir TUN so route tables are not contested"
        ),
        format_adapter_names(names)
    )
}

#[derive(Clone, Debug, Default)]
struct ExternalTunCache {
    fetched_at: Option<Instant>,
    names: Vec<String>,
}

impl ExternalTunCache {
    fn get(
        &mut self,
        now: Instant,
        ttl: Duration,
        refresh: impl FnOnce() -> Result<Vec<String>, String>,
    ) -> Result<Vec<String>, String> {
        if let Some(fetched_at) = self.fetched_at
            && now.saturating_duration_since(fetched_at) < ttl
        {
            return Ok(self.names.clone());
        }
        let names = refresh()?;
        self.fetched_at = Some(now);
        self.names = names.clone();
        Ok(names)
    }

    fn invalidate(&mut self) {
        self.fetched_at = None;
        self.names.clear();
    }
}

fn external_tun_cache() -> &'static Mutex<ExternalTunCache> {
    static CACHE: OnceLock<Mutex<ExternalTunCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(ExternalTunCache::default()))
}

/// Forces the next scan to hit `GetAdaptersAddresses` immediately.
pub fn invalidate_external_tun_cache() {
    let mut cache = external_tun_cache()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    cache.invalidate();
}

/// Read-only scan for third-party active proxy TUN adapters.
pub fn scan_external_tun() -> Result<Vec<String>, String> {
    let mut cache = external_tun_cache()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    cache.get(Instant::now(), ADAPTER_SCAN_TTL, || {
        let adapters = list_active_adapters()?;
        Ok(external_proxy_adapters(&adapters))
    })
}

#[cfg(target_os = "windows")]
fn list_active_adapters() -> Result<Vec<AdapterInfo>, String> {
    use std::ffi::c_void;
    use std::ptr;

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetAdaptersAddresses(
            family: u32,
            flags: u32,
            reserved: *mut c_void,
            addresses: *mut c_void,
            size: *mut u32,
        ) -> u32;
    }

    const AF_UNSPEC: u32 = 0;
    const GAA_FLAG_SKIP_UNICAST: u32 = 0x1;
    const GAA_FLAG_SKIP_ANYCAST: u32 = 0x2;
    const GAA_FLAG_SKIP_MULTICAST: u32 = 0x4;
    const GAA_FLAG_SKIP_DNS_SERVER: u32 = 0x8;
    const ERROR_SUCCESS: u32 = 0;
    const ERROR_BUFFER_OVERFLOW: u32 = 111;
    const ERROR_NO_DATA: u32 = 232;
    const WORD_BYTES: usize = std::mem::size_of::<u64>();

    let flags = GAA_FLAG_SKIP_UNICAST
        | GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST
        | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size = 0_u32;
    let probe = unsafe {
        GetAdaptersAddresses(
            AF_UNSPEC,
            flags,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut size,
        )
    };
    if probe == ERROR_NO_DATA {
        return Ok(Vec::new());
    }
    if probe != ERROR_BUFFER_OVERFLOW && probe != ERROR_SUCCESS {
        return Err(format!("GetAdaptersAddresses size query failed: {probe}"));
    }
    if size == 0 {
        return Ok(Vec::new());
    }

    // u64 backing storage gives the adapter buffer 8-byte alignment and the
    // parser reads fields only through bounds-checked byte slices.
    let word_count = (size as usize).div_ceil(WORD_BYTES);
    let mut words = vec![0_u64; word_count];
    let mut capacity_bytes = words.len().saturating_mul(WORD_BYTES);
    let mut status = unsafe {
        GetAdaptersAddresses(
            AF_UNSPEC,
            flags,
            ptr::null_mut(),
            words.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if status == ERROR_BUFFER_OVERFLOW && (size as usize) > capacity_bytes {
        let needed = size as usize;
        words = vec![0_u64; needed.div_ceil(WORD_BYTES)];
        capacity_bytes = words.len().saturating_mul(WORD_BYTES);
        status = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC,
                flags,
                ptr::null_mut(),
                words.as_mut_ptr().cast(),
                &mut size,
            )
        };
    }
    if status == ERROR_NO_DATA {
        return Ok(Vec::new());
    }
    if status != ERROR_SUCCESS {
        return Err(format!("GetAdaptersAddresses failed: {status}"));
    }
    let used_bytes = (size as usize)
        .min(capacity_bytes)
        .min(words.len().saturating_mul(WORD_BYTES));
    // SAFETY: `words` owns `capacity_bytes` initialized bytes, `used_bytes` is
    // clamped to that allocation, and the slice does not outlive the buffer.
    let data = unsafe { std::slice::from_raw_parts(words.as_ptr().cast::<u8>(), used_bytes) };
    Ok(parse_adapters(data))
}

#[cfg(not(target_os = "windows"))]
fn list_active_adapters() -> Result<Vec<AdapterInfo>, String> {
    Ok(Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_tun_cache_reuses_scan_within_ttl_and_refreshes_after_expiry() {
        let mut cache = ExternalTunCache::default();
        let ttl = Duration::from_secs(4);
        let t0 = Instant::now();
        let mut scans = 0u32;
        let first = cache
            .get(t0, ttl, || {
                scans += 1;
                Ok(vec!["Meta".to_string()])
            })
            .expect("initial scan");
        assert_eq!(first, vec!["Meta".to_string()]);
        let cached = cache
            .get(t0 + Duration::from_secs(3), ttl, || {
                panic!("cache hit must not re-enumerate adapters")
            })
            .expect("cached scan");
        assert_eq!(cached, first);
        let refreshed = cache
            .get(t0 + Duration::from_secs(5), ttl, || {
                scans += 1;
                Ok(vec!["Other".to_string()])
            })
            .expect("expired scan");
        assert_eq!(refreshed, vec!["Other".to_string()]);
        assert_eq!(scans, 2);
    }

    #[test]
    fn external_tun_cache_does_not_cache_errors() {
        let mut cache = ExternalTunCache::default();
        let ttl = Duration::from_secs(4);
        let t0 = Instant::now();
        let err = cache
            .get(t0, ttl, || Err("scan failed".to_string()))
            .expect_err("first scan error");
        assert_eq!(err, "scan failed");
        let recovered = cache
            .get(t0 + Duration::from_millis(100), ttl, || {
                Ok(vec!["Meta".to_string()])
            })
            .expect("retry succeeds");
        assert_eq!(recovered, vec!["Meta".to_string()]);
    }

    fn adapter(name: &str, description: &str, if_type: u32, up: bool) -> AdapterInfo {
        AdapterInfo {
            name: name.to_string(),
            description: description.to_string(),
            if_type,
            oper_status: if up { IF_OPER_STATUS_UP } else { 2 },
        }
    }

    fn write_u32_ne(buf: &mut [u8], offset: usize, value: u32) {
        buf[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
    }

    fn write_usize_ne(buf: &mut [u8], offset: usize, value: usize) {
        let raw = value.to_ne_bytes();
        buf[offset..offset + raw.len()].copy_from_slice(&raw);
    }

    fn write_wide_ne(buf: &mut [u8], offset: usize, text: &str) -> usize {
        let mut cursor = offset;
        for unit in text.encode_utf16().chain(std::iter::once(0)) {
            let raw = unit.to_ne_bytes();
            buf[cursor..cursor + 2].copy_from_slice(&raw);
            cursor += 2;
        }
        cursor
    }

    #[test]
    fn detects_active_third_party_proxy_adapters_and_skips_weir() {
        let adapters = vec![
            adapter("Weir", "Wintun Userspace Tunnel", IF_TYPE_TUNNEL, true),
            adapter("Meta", "Clash Meta Tunnel", IF_TYPE_TUNNEL, true),
            adapter("Ethernet", "Intel Ethernet", 6, true),
            adapter("WLAN", "Mihomo Tunnel", IF_TYPE_TUNNEL, false),
        ];
        assert_eq!(external_proxy_adapters(&adapters), vec!["Meta".to_string()]);
    }

    #[test]
    fn generic_tunnel_names_are_detected_but_known_coexistence_adapters_ignored() {
        let adapters = vec![
            adapter(
                "External TUN",
                "Generic Tunnel Adapter",
                IF_TYPE_TUNNEL,
                true,
            ),
            adapter("Tailscale", "Tailscale Tunnel", IF_TYPE_TUNNEL, true),
            adapter(
                "Teredo",
                "Teredo Tunneling Pseudo-Interface",
                IF_TYPE_TUNNEL,
                true,
            ),
            adapter("ZeroTier One", "ZeroTier Virtual Port", 6, true),
            adapter("VPN Client", "OpenVPN TAP-Windows6", 6, true),
        ];
        assert_eq!(
            external_proxy_adapters(&adapters),
            vec!["External TUN".to_string(), "VPN Client".to_string()]
        );
    }

    #[test]
    fn conflict_message_lists_adapter_names_in_both_languages() {
        let names = vec!["Meta".to_string(), "Clash".to_string()];
        let message = external_tun_conflict_message(&names);
        assert!(message.contains("Meta"));
        assert!(message.contains("Clash"));
        assert!(message.contains("TUN"));
        assert!(!format_adapter_names(&[]).contains("+"));
    }

    #[test]
    fn parser_reads_bounded_utf16_strings_and_stops_on_cycles() {
        let prefix = ADAPTER_ADDRESSES_PREFIX_SIZE;
        let name_len = "Weir".encode_utf16().count() * 2 + 2;
        let desc_len = "Wintun Tunnel".encode_utf16().count() * 2 + 2;
        let desc_offset = prefix + name_len;
        let mut buf = vec![0_u8; desc_offset + desc_len];
        let base = buf.as_ptr() as usize;
        write_u32_ne(
            &mut buf,
            std::mem::offset_of!(AdapterAddressesPrefix, length),
            prefix as u32,
        );
        write_u32_ne(
            &mut buf,
            std::mem::offset_of!(AdapterAddressesPrefix, if_type),
            IF_TYPE_TUNNEL,
        );
        write_u32_ne(
            &mut buf,
            std::mem::offset_of!(AdapterAddressesPrefix, oper_status),
            IF_OPER_STATUS_UP,
        );
        write_usize_ne(
            &mut buf,
            std::mem::offset_of!(AdapterAddressesPrefix, description),
            base + desc_offset,
        );
        write_usize_ne(
            &mut buf,
            std::mem::offset_of!(AdapterAddressesPrefix, friendly_name),
            base + prefix,
        );
        write_usize_ne(
            &mut buf,
            std::mem::offset_of!(AdapterAddressesPrefix, next),
            base,
        );
        let written = write_wide_ne(&mut buf, prefix, "Weir");
        assert_eq!(written, desc_offset);
        write_wide_ne(&mut buf, desc_offset, "Wintun Tunnel");

        let parsed = parse_adapters(&buf);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].name, "Weir");
        assert_eq!(parsed[0].description, "Wintun Tunnel");
        assert_eq!(parsed[0].if_type, IF_TYPE_TUNNEL);
        assert_eq!(parsed[0].oper_status, IF_OPER_STATUS_UP);
    }

    #[test]
    fn parser_rejects_out_of_bounds_pointers_and_truncated_buffers() {
        let prefix = ADAPTER_ADDRESSES_PREFIX_SIZE;
        let mut buf = vec![0_u8; prefix + 8];
        let base = buf.as_ptr() as usize;
        let end_address = base + buf.len();
        let tail_address = end_address.saturating_sub(1);
        write_u32_ne(
            &mut buf,
            std::mem::offset_of!(AdapterAddressesPrefix, length),
            prefix as u32,
        );
        write_u32_ne(
            &mut buf,
            std::mem::offset_of!(AdapterAddressesPrefix, if_type),
            IF_TYPE_TUNNEL,
        );
        write_u32_ne(
            &mut buf,
            std::mem::offset_of!(AdapterAddressesPrefix, oper_status),
            IF_OPER_STATUS_UP,
        );
        write_usize_ne(
            &mut buf,
            std::mem::offset_of!(AdapterAddressesPrefix, friendly_name),
            end_address,
        );
        write_usize_ne(
            &mut buf,
            std::mem::offset_of!(AdapterAddressesPrefix, description),
            1,
        );
        write_usize_ne(
            &mut buf,
            std::mem::offset_of!(AdapterAddressesPrefix, next),
            end_address,
        );

        let parsed = parse_adapters(&buf);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].name, "");
        assert_eq!(parsed[0].description, "");
        assert!(parse_adapters(&buf[..prefix - 1]).is_empty());

        write_usize_ne(
            &mut buf,
            std::mem::offset_of!(AdapterAddressesPrefix, friendly_name),
            tail_address,
        );
        write_usize_ne(
            &mut buf,
            std::mem::offset_of!(AdapterAddressesPrefix, next),
            0,
        );
        let tail = parse_adapters(&buf);
        assert_eq!(tail.len(), 1);
        assert_eq!(tail[0].name, "");
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_adapter_enumeration_is_read_only_and_bounded() {
        let adapters = list_active_adapters().expect("read-only adapter scan should succeed");
        assert!(adapters.len() <= MAX_ADAPTERS);
        assert!(
            adapters
                .iter()
                .all(|adapter| adapter.name.chars().count() <= MAX_WIDE_CHARS)
        );
    }
}
