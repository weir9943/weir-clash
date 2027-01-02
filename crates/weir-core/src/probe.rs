//! Pure-Rust probe primitives shared by `weir audit` and `weir ai`: standard
//! HTTP/HTTPS via ureq, UDP STUN Binding Requests (RFC 5389), a minimal UDP
//! DNS query, system resolver discovery and redacted progress/report helpers.
//! No WebView, no Node.js, no telemetry, no third-party AGPL code.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use serde_json::{Value, json};
use weir_contract::{RuntimePaths, SupervisorSnapshot, read_control_info, rpc_call_from};

use crate::agent::sanitize_external;

pub const WEIR_UA: &str = "Weir/0.2 (+local audit; no telemetry)";

#[derive(Clone, Debug)]
pub struct HttpResult {
    pub status: u16,
    pub ttfb_ms: u64,
    pub total_ms: u64,
    pub body: String,
    pub truncated: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeErrorKind {
    Timeout,
    Dns,
    FakeIp,
    Tls,
    Connection,
    Proxy,
    Protocol,
    Other,
}

impl ProbeErrorKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Dns => "dns",
            Self::FakeIp => "fake-ip",
            Self::Tls => "tls",
            Self::Connection => "connection",
            Self::Proxy => "proxy",
            Self::Protocol => "protocol",
            Self::Other => "other",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ProbeError {
    pub kind: ProbeErrorKind,
    pub message: String,
    pub elapsed_ms: u64,
}

impl ProbeError {
    pub fn new(kind: ProbeErrorKind, message: impl Into<String>, elapsed_ms: u64) -> Self {
        Self {
            kind,
            message: sanitize_external(&message.into(), 200),
            elapsed_ms,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProbePolicy {
    allow_loopback_test: bool,
    allow_tun_fake_ip: bool,
    skip_local_dns_on_proxy: bool,
    allow_basic_auth: bool,
}

impl ProbePolicy {
    pub const STRICT: Self = Self {
        allow_loopback_test: false,
        allow_tun_fake_ip: false,
        skip_local_dns_on_proxy: false,
        allow_basic_auth: false,
    };
    #[cfg(test)]
    pub(crate) const LOOPBACK_TEST: Self = Self {
        allow_loopback_test: true,
        allow_tun_fake_ip: false,
        skip_local_dns_on_proxy: false,
        allow_basic_auth: false,
    };
    pub(crate) fn for_audit_takeover(takeover: &str) -> Self {
        Self {
            allow_loopback_test: false,
            allow_tun_fake_ip: takeover == "tun",
            skip_local_dns_on_proxy: false,
            allow_basic_auth: false,
        }
    }
    pub(crate) fn for_audit_dns_echo(takeover: &str) -> Self {
        Self {
            skip_local_dns_on_proxy: true,
            ..Self::for_audit_takeover(takeover)
        }
    }
    pub fn allows_tun_fake_ip(self) -> bool {
        self.allow_tun_fake_ip
    }
    pub(crate) fn skips_local_dns_on_proxy(self) -> bool {
        self.skip_local_dns_on_proxy
    }
}

fn tls_config() -> Arc<ClientConfig> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            Arc::new(
                ClientConfig::builder()
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            )
        })
        .clone()
}

struct ParsedUrl {
    https: bool,
    host: String,
    port: u16,
    path: String,
    userinfo: Option<String>,
}

fn parse_url(url: &str) -> Option<ParsedUrl> {
    if url.contains('\\') || url.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
        return None;
    }
    let (scheme, rest) = url.split_once("://")?;
    let https = match scheme.to_ascii_lowercase().as_str() {
        "https" => true,
        "http" => false,
        _ => return None,
    };
    let split = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..split];
    let path = if split >= rest.len() {
        "/".to_string()
    } else {
        let tail = &rest[split..];
        let without_fragment = tail.split('#').next().unwrap_or("");
        if without_fragment.starts_with('?') {
            format!("/{without_fragment}")
        } else if without_fragment.is_empty() {
            "/".to_string()
        } else {
            without_fragment.to_string()
        }
    };
    // Strip optional userinfo before parsing host and port; callers that must
    // fail closed on credentials reject URLs with `userinfo` set.
    let userinfo = authority.rsplit_once('@').map(|(raw, _)| raw.to_string());
    let authority = authority.rsplit('@').next().unwrap_or("");
    if authority.is_empty() {
        return None;
    }
    let default_port = if https { 443 } else { 80 };
    let (host, port) = if authority.starts_with('[') {
        let close = authority.find(']')?;
        let host = &authority[..=close];
        let remainder = &authority[close + 1..];
        let port = if remainder.is_empty() {
            default_port
        } else {
            let port_text = remainder.strip_prefix(':')?;
            if port_text.is_empty() || !port_text.chars().all(|ch| ch.is_ascii_digit()) {
                return None;
            }
            port_text.parse::<u16>().ok().filter(|port| *port != 0)?
        };
        (host.to_string(), port)
    } else if authority.contains(':') {
        let (host, port_text) = authority.rsplit_once(':')?;
        if host.contains(':') {
            return None;
        }
        if port_text.is_empty() || !port_text.chars().all(|ch| ch.is_ascii_digit()) {
            return None;
        }
        (
            host.to_string(),
            port_text.parse::<u16>().ok().filter(|port| *port != 0)?,
        )
    } else {
        (authority.to_string(), default_port)
    };
    if host.is_empty() {
        return None;
    }
    Some(ParsedUrl {
        https,
        host,
        port,
        path,
        userinfo,
    })
}

fn host_header(parsed: &ParsedUrl) -> String {
    let default_port = if parsed.https { 443 } else { 80 };
    if parsed.port == default_port {
        parsed.host.clone()
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    }
}

fn remaining_timeout(deadline: Instant) -> Duration {
    deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(50))
}

fn deadline_remaining(deadline: Instant) -> Option<Duration> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    (!remaining.is_zero()).then_some(remaining)
}

fn ip_is_forbidden(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || octets[0] == 0
                || octets == [255, 255, 255, 255]
                || (octets[0] == 100 && (64..=127).contains(&octets[1]))
                || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
                || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
                || (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
                || (octets[0] == 192 && octets[1] == 88 && octets[2] == 99)
                || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
                || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
                || octets[0] >= 240
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return ip_is_forbidden(IpAddr::V4(mapped));
            }
            let segments = v6.segments();
            // Deprecated IPv4-compatible block `::/96` embeds an IPv4 address.
            if segments[..6] == [0, 0, 0, 0, 0, 0] {
                return true;
            }
            let first = segments[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80
                || (first & 0xffc0) == 0xfec0
                || (first == 0x0064 && segments[1] == 0xff9b)
                || (first == 0x0100 && segments[1] == 0 && segments[2] == 0 && segments[3] == 0)
                || (first == 0x2001
                    && (segments[1] == 0x0db8
                        || (segments[1] & 0xfff0) == 0x0010
                        || (segments[1] & 0xfff0) == 0x0020))
                || first == 0x2001 && segments[1] == 0x0000
                || first == 0x2002
        }
    }
}

fn ip_is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

fn ip_is_fake_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            octets[0] == 198 && (octets[1] == 18 || octets[1] == 19)
        }
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .is_some_and(|mapped| ip_is_fake_ip(IpAddr::V4(mapped))),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum HostClass {
    Ip(IpAddr),
    Domain(String),
    Invalid,
}

/// Normalizes a host for policy and display checks: lowercases ASCII, strips
/// every trailing dot, removes IPv6 brackets and canonicalizes literals.
/// Returns `None` for empty hosts, empty labels, non-ASCII characters or
/// control characters.
pub(crate) fn normalize_host(host: &str) -> Option<String> {
    if host.is_empty() || host.len() > 300 {
        return None;
    }
    if host
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace() || !ch.is_ascii())
    {
        return None;
    }
    let (inner, bracketed) = if let Some(rest) = host.strip_prefix('[') {
        (rest.strip_suffix(']')?, true)
    } else if host.ends_with(']') {
        return None;
    } else {
        (host, false)
    };
    if inner.is_empty() {
        return None;
    }
    if bracketed || inner.contains(':') {
        let v6 = inner.parse::<std::net::Ipv6Addr>().ok()?;
        return Some(v6.to_string());
    }
    let lowered = inner.to_ascii_lowercase();
    let stripped = lowered.trim_end_matches('.');
    if stripped.is_empty() || stripped.len() > 253 {
        return None;
    }
    for label in stripped.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return None;
        }
    }
    Some(stripped.to_string())
}

fn canonical_ipv4_literal(host: &str) -> Option<std::net::Ipv4Addr> {
    let mut octets = [0u8; 4];
    let mut count = 0usize;
    for part in host.split('.') {
        if count >= 4 || part.is_empty() || part.len() > 3 {
            return None;
        }
        if !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        if part.len() > 1 && part.starts_with('0') {
            return None;
        }
        octets[count] = part.parse::<u8>().ok()?;
        count += 1;
    }
    (count == 4).then(|| std::net::Ipv4Addr::from(octets))
}

fn is_ipv4_number_label(label: &str) -> bool {
    if label.is_empty() {
        return false;
    }
    if let Some(hex) = label.strip_prefix("0x") {
        return !hex.is_empty() && hex.bytes().all(|byte| byte.is_ascii_hexdigit());
    }
    label.bytes().all(|byte| byte.is_ascii_digit())
}

fn classify_host(host: &str) -> HostClass {
    let Some(normalized) = normalize_host(host) else {
        return HostClass::Invalid;
    };
    if let Ok(ip) = normalized.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => {
                if canonical_ipv4_literal(&normalized).is_some() {
                    HostClass::Ip(IpAddr::V4(v4))
                } else {
                    HostClass::Invalid
                }
            }
            IpAddr::V6(v6) => HostClass::Ip(IpAddr::V6(v6)),
        };
    }
    let labels: Vec<&str> = normalized.split('.').collect();
    let last = labels.last().copied().unwrap_or("");
    if is_ipv4_number_label(last) {
        // Reject octal, hex, shorthand (`127.1`), integer (`2130706433`)
        // and overflowing numeric hosts before any DNS lookup happens.
        return HostClass::Invalid;
    }
    HostClass::Domain(normalized)
}

fn host_is_local_name(host: &str) -> bool {
    let Some(normalized) = normalize_host(host) else {
        return true;
    };
    let lower = normalized.trim_matches(|ch| ch == '[' || ch == ']');
    if lower.is_empty() {
        return true;
    }
    matches!(
        lower,
        "localhost"
            | "localhost.localdomain"
            | "ip6-localhost"
            | "ip6-loopback"
            | "localhost4"
            | "localhost6"
    ) || lower.ends_with(".localhost")
        || lower.ends_with(".local")
}

fn host_is_loopback_name(host: &str) -> bool {
    let Some(normalized) = normalize_host(host) else {
        return false;
    };
    let lower = normalized.trim_matches(|ch| ch == '[' || ch == ']');
    !lower.is_empty()
        && (matches!(
            lower,
            "localhost"
                | "localhost.localdomain"
                | "ip6-localhost"
                | "ip6-loopback"
                | "localhost4"
                | "localhost6"
        ) || lower.ends_with(".localhost"))
}

pub(crate) fn static_host_forbidden(host: &str) -> bool {
    match classify_host(host) {
        HostClass::Invalid => true,
        HostClass::Ip(ip) => ip_is_forbidden(ip),
        HostClass::Domain(domain) => host_is_local_name(&domain),
    }
}

#[cfg(test)]
pub(crate) mod test_dns {
    use super::*;
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};

    fn overrides() -> &'static Mutex<HashMap<String, Vec<IpAddr>>> {
        static OVERRIDES: OnceLock<Mutex<HashMap<String, Vec<IpAddr>>>> = OnceLock::new();
        OVERRIDES.get_or_init(|| Mutex::new(HashMap::new()))
    }

    pub(crate) struct OverrideGuard {
        host: String,
    }

    impl Drop for OverrideGuard {
        fn drop(&mut self) {
            if let Ok(mut map) = overrides().lock() {
                map.remove(&self.host);
            }
        }
    }

    pub(crate) fn override_host(host: &str, ips: &[IpAddr]) -> OverrideGuard {
        let key = host.trim_end_matches('.').to_ascii_lowercase();
        overrides()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(key.clone(), ips.to_vec());
        OverrideGuard { host: key }
    }

    pub(super) fn lookup(host: &str, port: u16) -> Option<Vec<SocketAddr>> {
        let key = host.trim_end_matches('.').to_ascii_lowercase();
        overrides()
            .lock()
            .ok()?
            .get(&key)
            .map(|ips| ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect())
    }
}

fn resolve_host_addresses(host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    #[cfg(test)]
    if let Some(addrs) = test_dns::lookup(host, port) {
        return Ok(addrs);
    }
    (host, port)
        .to_socket_addrs()
        .map(|addrs| addrs.collect::<Vec<_>>())
}

fn validate_target_host(
    host: &str,
    allow_loopback_test: bool,
    started: Instant,
) -> Result<(), ProbeError> {
    match classify_host(host) {
        HostClass::Invalid => Err(ProbeError::new(
            ProbeErrorKind::Protocol,
            "blocked invalid target host",
            started.elapsed().as_millis() as u64,
        )),
        HostClass::Ip(ip) => {
            let blocked = ip_is_forbidden(ip) && !(allow_loopback_test && ip_is_loopback(ip));
            if blocked {
                Err(ProbeError::new(
                    ProbeErrorKind::Protocol,
                    "blocked non-public target address",
                    started.elapsed().as_millis() as u64,
                ))
            } else {
                Ok(())
            }
        }
        HostClass::Domain(domain) => {
            let blocked = host_is_local_name(&domain)
                && !(allow_loopback_test && host_is_loopback_name(&domain));
            if blocked {
                Err(ProbeError::new(
                    ProbeErrorKind::Protocol,
                    "blocked local target host",
                    started.elapsed().as_millis() as u64,
                ))
            } else {
                Ok(())
            }
        }
    }
}

/// Validates a host before handing it to the trusted local proxy without
/// consulting the system resolver, which may return TUN Fake-IP addresses.
fn validate_proxy_target_host(host: &str, started: Instant) -> Result<(), ProbeError> {
    validate_target_host(host, false, started)
}

fn decode_userinfo_component(raw: &str) -> Option<Vec<u8>> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let high = hex_nibble(*bytes.get(index + 1)?)?;
            let low = hex_nibble(*bytes.get(index + 2)?)?;
            out.push((high << 4) | low);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    Some(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn credentials_contain_control(bytes: &[u8]) -> bool {
    bytes.iter().any(|byte| byte.is_ascii_control())
}

fn base64_encode_bytes(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn basic_authorization_value(userinfo: &str) -> Option<String> {
    if credentials_contain_control(userinfo.as_bytes()) {
        return None;
    }
    let (raw_user, raw_pass) = userinfo.split_once(':').unwrap_or((userinfo, ""));
    let user = decode_userinfo_component(raw_user)?;
    let pass = decode_userinfo_component(raw_pass)?;
    if credentials_contain_control(&user) || credentials_contain_control(&pass) {
        return None;
    }
    let mut joined = Vec::with_capacity(user.len().saturating_add(pass.len()).saturating_add(1));
    joined.extend_from_slice(&user);
    joined.push(b':');
    joined.extend_from_slice(&pass);
    Some(format!("Basic {}", base64_encode_bytes(&joined)))
}

fn validate_public_http_url_with_policy(
    url: &str,
    policy: ProbePolicy,
    started: Instant,
) -> Result<ParsedUrl, ProbeError> {
    let parsed = parse_url(url).ok_or_else(|| {
        ProbeError::new(
            ProbeErrorKind::Protocol,
            "invalid http url",
            started.elapsed().as_millis() as u64,
        )
    })?;
    if let Some(userinfo) = parsed.userinfo.as_deref() {
        if !policy.allow_basic_auth {
            return Err(ProbeError::new(
                ProbeErrorKind::Protocol,
                "blocked url with credentials",
                started.elapsed().as_millis() as u64,
            ));
        }
        if basic_authorization_value(userinfo).is_none() {
            return Err(ProbeError::new(
                ProbeErrorKind::Protocol,
                "invalid url credentials",
                started.elapsed().as_millis() as u64,
            ));
        }
    }
    if policy.allow_loopback_test {
        validate_target_host(&parsed.host, true, started)?;
    } else {
        validate_proxy_target_host(&parsed.host, started)?;
    }
    Ok(parsed)
}

fn validate_public_http_url(
    url: &str,
    allow_loopback_test: bool,
    started: Instant,
) -> Result<ParsedUrl, ProbeError> {
    let policy = ProbePolicy {
        allow_loopback_test,
        allow_tun_fake_ip: false,
        skip_local_dns_on_proxy: false,
        allow_basic_auth: false,
    };
    validate_public_http_url_with_policy(url, policy, started)
}

fn resolve_target_addresses(
    host: &str,
    port: u16,
    deadline: Instant,
    started: Instant,
) -> Result<Vec<SocketAddr>, ProbeError> {
    let remaining = deadline_remaining(deadline).ok_or_else(|| {
        ProbeError::new(
            ProbeErrorKind::Timeout,
            "dns resolution deadline exceeded",
            started.elapsed().as_millis() as u64,
        )
    })?;
    let spawn_host = host.to_string();
    let (tx, rx) = std::sync::mpsc::sync_channel::<Result<Vec<SocketAddr>, String>>(1);
    let spawned = std::thread::Builder::new()
        .name("weir-probe-dns".into())
        .spawn(move || {
            let result = resolve_host_addresses(&spawn_host, port).map_err(|err| err.to_string());
            let _ = tx.send(result);
        });
    if spawned.is_err() {
        return Err(ProbeError::new(
            ProbeErrorKind::Dns,
            format!("cannot start resolver for {host}"),
            started.elapsed().as_millis() as u64,
        ));
    }
    let resolved = match rx.recv_timeout(remaining) {
        Ok(Ok(addrs)) => addrs,
        Ok(Err(err)) => {
            return Err(ProbeError::new(
                ProbeErrorKind::Dns,
                format!("resolve {host}: {err}"),
                started.elapsed().as_millis() as u64,
            ));
        }
        Err(_) => {
            return Err(ProbeError::new(
                ProbeErrorKind::Timeout,
                format!("dns resolution for {host} timed out"),
                started.elapsed().as_millis() as u64,
            ));
        }
    };
    if resolved.is_empty() {
        return Err(ProbeError::new(
            ProbeErrorKind::Dns,
            format!("no address for {host}"),
            started.elapsed().as_millis() as u64,
        ));
    }
    Ok(resolved)
}

fn resolve_public_first(
    host: &str,
    port: u16,
    deadline: Instant,
    allow_loopback: bool,
    started: Instant,
) -> Result<SocketAddr, ProbeError> {
    let policy = ProbePolicy {
        allow_loopback_test: allow_loopback,
        allow_tun_fake_ip: false,
        skip_local_dns_on_proxy: false,
        allow_basic_auth: false,
    };
    resolve_public_first_with_policy(host, port, deadline, policy, started)
}

fn resolve_public_first_with_policy(
    host: &str,
    port: u16,
    deadline: Instant,
    policy: ProbePolicy,
    started: Instant,
) -> Result<SocketAddr, ProbeError> {
    let lookup_host = match classify_host(host) {
        HostClass::Invalid => {
            return Err(ProbeError::new(
                ProbeErrorKind::Protocol,
                "blocked invalid target host",
                started.elapsed().as_millis() as u64,
            ));
        }
        HostClass::Ip(ip) => {
            let blocked =
                ip_is_forbidden(ip) && !(policy.allow_loopback_test && ip_is_loopback(ip));
            if blocked {
                return Err(ProbeError::new(
                    ProbeErrorKind::Protocol,
                    "blocked non-public target address",
                    started.elapsed().as_millis() as u64,
                ));
            }
            return Ok(SocketAddr::new(ip, port));
        }
        HostClass::Domain(domain) => {
            let blocked = host_is_local_name(&domain)
                && !(policy.allow_loopback_test && host_is_loopback_name(&domain));
            if blocked {
                return Err(ProbeError::new(
                    ProbeErrorKind::Protocol,
                    "blocked local target host",
                    started.elapsed().as_millis() as u64,
                ));
            }
            domain
        }
    };
    let resolved = resolve_target_addresses(&lookup_host, port, deadline, started)?;
    let blocked_resolution = resolved.iter().any(|addr| {
        let ip = addr.ip();
        ip_is_forbidden(ip)
            && !(policy.allow_loopback_test && ip_is_loopback(ip))
            && !(policy.allow_tun_fake_ip && ip_is_fake_ip(ip))
    });
    if blocked_resolution {
        let kind =
            if !policy.allow_tun_fake_ip && resolved.iter().any(|addr| ip_is_fake_ip(addr.ip())) {
                ProbeErrorKind::FakeIp
            } else {
                ProbeErrorKind::Protocol
            };
        let message = if kind == ProbeErrorKind::FakeIp {
            "resolved address is in the fake-ip range"
        } else {
            "resolved address is not public"
        };
        return Err(ProbeError::new(
            kind,
            message,
            started.elapsed().as_millis() as u64,
        ));
    }
    resolved
        .iter()
        .find(|addr| addr.is_ipv4())
        .or_else(|| resolved.first())
        .copied()
        .ok_or_else(|| {
            ProbeError::new(
                ProbeErrorKind::Dns,
                format!("no address for {host}"),
                started.elapsed().as_millis() as u64,
            )
        })
}

fn validate_proxy_target_resolution(
    host: &str,
    port: u16,
    deadline: Instant,
    allow_loopback_test: bool,
    started: Instant,
) -> Result<(), ProbeError> {
    let HostClass::Domain(domain) = classify_host(host) else {
        return Ok(());
    };
    let resolved = resolve_target_addresses(&domain, port, deadline, started)?;
    // The local mixed proxy may be reached through a TUN Fake-IP adapter, so a
    // domain resolving into the Fake-IP range is allowed only on the proxy
    // path; every other forbidden range stays blocked.
    let blocked = resolved.iter().any(|addr| {
        let ip = addr.ip();
        ip_is_forbidden(ip) && !(allow_loopback_test && ip_is_loopback(ip)) && !ip_is_fake_ip(ip)
    });
    if blocked {
        return Err(ProbeError::new(
            ProbeErrorKind::Protocol,
            "resolved address is not public",
            started.elapsed().as_millis() as u64,
        ));
    }
    Ok(())
}

fn connect_with_timeout(
    addr: SocketAddr,
    timeout: Duration,
    started: Instant,
) -> Result<TcpStream, ProbeError> {
    TcpStream::connect_timeout(&addr, timeout).map_err(|err| {
        let kind = if matches!(
            err.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
        ) {
            ProbeErrorKind::Timeout
        } else {
            ProbeErrorKind::Connection
        };
        ProbeError::new(
            kind,
            format!("connect {addr}: {err}"),
            started.elapsed().as_millis() as u64,
        )
    })
}

fn io_probe_error(err: &std::io::Error, elapsed_ms: u64) -> ProbeError {
    let lower = err.to_string().to_ascii_lowercase();
    let kind = if matches!(
        err.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    ) || lower.contains("timed out")
        || lower.contains("timeout")
    {
        ProbeErrorKind::Timeout
    } else if lower.contains("certificate")
        || lower.contains("tls")
        || lower.contains("handshake")
        || lower.contains("alert")
        || lower.contains("peer")
    {
        ProbeErrorKind::Tls
    } else {
        ProbeErrorKind::Connection
    };
    ProbeError::new(kind, err.to_string(), elapsed_ms)
}

fn read_connect_response(stream: &mut TcpStream, deadline: Instant) -> Result<(), ProbeError> {
    let started = Instant::now();
    let mut buf = Vec::new();
    let mut chunk = [0u8; 512];
    loop {
        let Some(remaining) = deadline_remaining(deadline) else {
            return Err(ProbeError::new(
                ProbeErrorKind::Timeout,
                "proxy CONNECT deadline exceeded",
                started.elapsed().as_millis() as u64,
            ));
        };
        let _ = stream.set_read_timeout(Some(remaining));
        let n = stream.read(&mut chunk).map_err(|err| {
            ProbeError::new(
                ProbeErrorKind::Proxy,
                format!("proxy CONNECT read failed: {err}"),
                started.elapsed().as_millis() as u64,
            )
        })?;
        if n == 0 {
            return Err(ProbeError::new(
                ProbeErrorKind::Proxy,
                "proxy closed connection during CONNECT",
                started.elapsed().as_millis() as u64,
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_header_end(&buf) {
            let head = String::from_utf8_lossy(&buf[..pos]);
            let status_line = head.lines().next().unwrap_or("");
            let status = status_line
                .split_whitespace()
                .nth(1)
                .and_then(|code| code.parse::<u16>().ok())
                .unwrap_or(0);
            if status == 200 {
                return Ok(());
            }
            return Err(ProbeError::new(
                ProbeErrorKind::Proxy,
                format!("proxy CONNECT rejected with HTTP {status}"),
                started.elapsed().as_millis() as u64,
            ));
        }
        if buf.len() > 16 * 1024 {
            return Err(ProbeError::new(
                ProbeErrorKind::Proxy,
                "proxy CONNECT response too large",
                started.elapsed().as_millis() as u64,
            ));
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|window| window == b"\r\n\r\n")
}

fn decode_chunked(raw: &[u8], max_body: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut ix = 0usize;
    while ix < raw.len() && out.len() <= max_body {
        let Some(line_end) = raw[ix..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let line = String::from_utf8_lossy(&raw[ix..ix + line_end]);
        let size_text = line.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_text, 16) else {
            break;
        };
        ix += line_end + 2;
        if size == 0 {
            break;
        }
        let end = ix.saturating_add(size).min(raw.len());
        out.extend_from_slice(&raw[ix..end]);
        ix = end.saturating_add(2).min(raw.len());
        if end < ix && ix >= raw.len() {
            break;
        }
    }
    out.truncate(max_body);
    out
}

struct RawHttp {
    status: u16,
    location: Option<String>,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    truncated: bool,
    ttfb_ms: u64,
}

trait TimedRead: Read {
    fn apply_read_deadline(&self, deadline: Instant) -> bool;
}

impl TimedRead for TcpStream {
    fn apply_read_deadline(&self, deadline: Instant) -> bool {
        let Some(remaining) = deadline_remaining(deadline) else {
            return false;
        };
        let _ = self.set_read_timeout(Some(remaining));
        true
    }
}

impl TimedRead for StreamOwned<ClientConnection, TcpStream> {
    fn apply_read_deadline(&self, deadline: Instant) -> bool {
        let Some(remaining) = deadline_remaining(deadline) else {
            return false;
        };
        let _ = self.sock.set_read_timeout(Some(remaining));
        true
    }
}

fn read_http_response<S: TimedRead>(
    stream: &mut S,
    started: Instant,
    deadline: Instant,
    max_body: usize,
) -> Result<RawHttp, ProbeError> {
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let mut ttfb_ms: Option<u64> = None;
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if !stream.apply_read_deadline(deadline) {
            return Err(ProbeError::new(
                ProbeErrorKind::Timeout,
                "response header deadline exceeded",
                started.elapsed().as_millis() as u64,
            ));
        }
        let n = stream
            .read(&mut chunk)
            .map_err(|err| io_probe_error(&err, started.elapsed().as_millis() as u64))?;
        if n == 0 {
            return Err(ProbeError::new(
                ProbeErrorKind::Connection,
                "connection closed before response headers",
                started.elapsed().as_millis() as u64,
            ));
        }
        if ttfb_ms.is_none() {
            ttfb_ms = Some(started.elapsed().as_millis() as u64);
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > 64 * 1024 {
            return Err(ProbeError::new(
                ProbeErrorKind::Protocol,
                "response headers too large",
                started.elapsed().as_millis() as u64,
            ));
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| {
            ProbeError::new(
                ProbeErrorKind::Protocol,
                format!("bad status line: {}", sanitize_external(status_line, 80)),
                started.elapsed().as_millis() as u64,
            )
        })?;
    let mut location: Option<String> = None;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name_lower = name.trim().to_ascii_lowercase();
        let value = value.trim();
        headers.push((name_lower.clone(), value.to_string()));
        match name_lower.as_str() {
            "location" => location = Some(value.to_string()),
            "content-length" => content_length = value.parse::<usize>().ok(),
            "transfer-encoding" => {
                chunked = value.to_ascii_lowercase().contains("chunked");
            }
            _ => {}
        }
    }
    let mut raw = buf[header_end + 4..].to_vec();
    let raw_cap = max_body.saturating_mul(2).saturating_add(16 * 1024);
    while raw.len() < raw_cap {
        if !stream.apply_read_deadline(deadline) {
            return Err(ProbeError::new(
                ProbeErrorKind::Timeout,
                "response body deadline exceeded",
                started.elapsed().as_millis() as u64,
            ));
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            Err(err) => {
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) {
                    return Err(io_probe_error(&err, started.elapsed().as_millis() as u64));
                }
                break;
            }
        }
    }
    let mut body = if chunked {
        decode_chunked(&raw, max_body.saturating_add(1))
    } else if let Some(length) = content_length {
        raw.truncate(length.min(raw.len()));
        raw
    } else {
        raw
    };
    let truncated = body.len() > max_body;
    body.truncate(max_body);
    Ok(RawHttp {
        status,
        location,
        headers,
        body,
        truncated,
        ttfb_ms: ttfb_ms.unwrap_or(0),
    })
}

const MAX_REDIRECTS: usize = 4;
const MIN_REDIRECT_DEADLINE: Duration = Duration::from_millis(100);
const MAX_CONNECT_TIMEOUT: Duration = Duration::from_millis(5_000);

#[allow(clippy::too_many_arguments)]
fn http_hop_with(
    url: &str,
    proxy: Option<&str>,
    deadline: Instant,
    started: Instant,
    max_body: usize,
    user_agent: &str,
    extra_headers: &[(&str, &str)],
    authorization_header: Option<&str>,
    policy: ProbePolicy,
) -> Result<RawHttp, ProbeError> {
    if deadline_remaining(deadline).is_none() {
        return Err(ProbeError::new(
            ProbeErrorKind::Timeout,
            "http hop deadline exceeded",
            started.elapsed().as_millis() as u64,
        ));
    }
    let parsed = validate_public_http_url_with_policy(url, policy, started)?;
    let mut stream = if let Some(proxy_url) = proxy {
        if !policy.skips_local_dns_on_proxy() {
            validate_proxy_target_resolution(
                &parsed.host,
                parsed.port,
                deadline,
                policy.allow_loopback_test,
                started,
            )?;
        }
        let proxy_stripped = proxy_url
            .strip_prefix("http://")
            .unwrap_or(proxy_url)
            .trim_end_matches('/');
        let (proxy_host, proxy_port) = proxy_stripped
            .rsplit_once(':')
            .and_then(|(h, p)| p.parse::<u16>().ok().map(|port| (h.to_string(), port)))
            .unwrap_or_else(|| (proxy_stripped.to_string(), 80));
        // The proxy endpoint is trusted local loopback config; the target host
        // was already validated by `validate_public_http_url` above.
        let proxy_addr = resolve_public_first(&proxy_host, proxy_port, deadline, true, started)
            .map_err(|err| ProbeError::new(ProbeErrorKind::Proxy, err.message, err.elapsed_ms))?;
        let connect_timeout = deadline_remaining(deadline).ok_or_else(|| {
            ProbeError::new(
                ProbeErrorKind::Timeout,
                "proxy connect deadline exceeded",
                started.elapsed().as_millis() as u64,
            )
        })?;
        let mut stream = connect_with_timeout(
            proxy_addr,
            connect_timeout.min(MAX_CONNECT_TIMEOUT),
            started,
        )
        .map_err(|err| ProbeError::new(ProbeErrorKind::Proxy, err.message, err.elapsed_ms))?;
        let _ = stream.set_write_timeout(Some(remaining_timeout(deadline)));
        let connect_req = format!(
            "CONNECT {}:{} HTTP/1.1\r\nHost: {}:{}\r\nUser-Agent: {}\r\nProxy-Connection: Keep-Alive\r\n\r\n",
            parsed.host, parsed.port, parsed.host, parsed.port, user_agent
        );
        stream
            .write_all(connect_req.as_bytes())
            .and_then(|_| stream.flush())
            .map_err(|err| {
                ProbeError::new(
                    ProbeErrorKind::Proxy,
                    format!("proxy CONNECT write failed: {err}"),
                    started.elapsed().as_millis() as u64,
                )
            })?;
        read_connect_response(&mut stream, deadline)?;
        stream
    } else {
        let addr =
            resolve_public_first_with_policy(&parsed.host, parsed.port, deadline, policy, started)?;
        let connect_timeout = deadline_remaining(deadline).ok_or_else(|| {
            ProbeError::new(
                ProbeErrorKind::Timeout,
                "connect deadline exceeded",
                started.elapsed().as_millis() as u64,
            )
        })?;
        connect_with_timeout(addr, connect_timeout.min(MAX_CONNECT_TIMEOUT), started)?
    };
    let _ = stream.set_read_timeout(Some(remaining_timeout(deadline)));
    let _ = stream.set_write_timeout(Some(remaining_timeout(deadline)));
    let request_path = if !parsed.https && proxy.is_some() {
        format!("http://{}{}", host_header(&parsed), parsed.path)
    } else {
        parsed.path.clone()
    };
    let mut request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
        request_path,
        host_header(&parsed),
        user_agent
    );
    for (name, value) in extra_headers {
        request.push_str(name);
        request.push_str(": ");
        request.push_str(value);
        request.push_str("\r\n");
    }
    if let Some(value) = authorization_header {
        request.push_str("Authorization: ");
        request.push_str(value);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    if parsed.https {
        let server_name = ServerName::try_from(parsed.host.clone())
            .map_err(|_| ProbeError::new(ProbeErrorKind::Protocol, "invalid tls server name", 0))?;
        let connection = ClientConnection::new(tls_config(), server_name).map_err(|err| {
            ProbeError::new(
                ProbeErrorKind::Tls,
                format!("tls init failed: {err}"),
                started.elapsed().as_millis() as u64,
            )
        })?;
        let mut tls = StreamOwned::new(connection, stream);
        tls.write_all(request.as_bytes())
            .and_then(|_| tls.flush())
            .map_err(|err| io_probe_error(&err, started.elapsed().as_millis() as u64))?;
        read_http_response(&mut tls, started, deadline, max_body)
    } else {
        stream
            .write_all(request.as_bytes())
            .and_then(|_| stream.flush())
            .map_err(|err| io_probe_error(&err, started.elapsed().as_millis() as u64))?;
        read_http_response(&mut stream, started, deadline, max_body)
    }
}

/// Raw HTTP response used by subscription download: preserves response headers
/// (notably `Subscription-Userinfo`), binary body and custom request UA while
/// sharing the same rustls/TCP transport as probes.
#[derive(Clone, Debug)]
pub struct FetchedHttp {
    pub status: u16,
    pub body: Vec<u8>,
    pub headers: Vec<(String, String)>,
    pub ttfb_ms: u64,
    pub truncated: bool,
}

impl FetchedHttp {
    pub fn header(&self, name: &str) -> Option<&str> {
        let wanted = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(key, _)| key == &wanted)
            .map(|(_, value)| value.as_str())
    }
}

/// Performs one GET with a custom User-Agent, keeping headers and raw body.
/// Follows up to four redirects; connection/read/write timeouts all derive
/// from `timeout_ms`.
pub fn http_get_custom(
    url: &str,
    proxy: Option<&str>,
    timeout_ms: u64,
    max_body: usize,
    user_agent: &str,
) -> Result<FetchedHttp, ProbeError> {
    http_get_custom_policy(url, proxy, timeout_ms, max_body, user_agent, false, false)
}

/// Subscription fetches are the only path allowed to turn embedded URL
/// userinfo into an origin-scoped Basic authorization header.
pub fn http_get_subscription(
    url: &str,
    proxy: Option<&str>,
    timeout_ms: u64,
    max_body: usize,
    user_agent: &str,
) -> Result<FetchedHttp, ProbeError> {
    http_get_custom_policy(url, proxy, timeout_ms, max_body, user_agent, false, true)
}

#[cfg(test)]
pub(crate) fn http_get_subscription_for_test(
    url: &str,
    proxy: Option<&str>,
    timeout_ms: u64,
    max_body: usize,
    user_agent: &str,
) -> Result<FetchedHttp, ProbeError> {
    http_get_custom_policy(url, proxy, timeout_ms, max_body, user_agent, true, true)
}

fn check_redirect_transition(
    current: &str,
    next: &str,
    started: Instant,
) -> Result<(), ProbeError> {
    let current_https = current.to_ascii_lowercase().starts_with("https://");
    let next_lower = next.to_ascii_lowercase();
    let next_https = next_lower.starts_with("https://");
    let next_http = next_lower.starts_with("http://");
    if !next_https && !next_http {
        return Err(ProbeError::new(
            ProbeErrorKind::Protocol,
            "refused unsupported redirect scheme",
            started.elapsed().as_millis() as u64,
        ));
    }
    if current_https && !next_https {
        return Err(ProbeError::new(
            ProbeErrorKind::Protocol,
            "refused https to http redirect",
            started.elapsed().as_millis() as u64,
        ));
    }
    Ok(())
}

fn resolve_redirect_target(
    current: &str,
    location: &str,
    proxy: Option<&str>,
    deadline: Instant,
    policy: ProbePolicy,
    started: Instant,
) -> Result<String, ProbeError> {
    let next = absolute_redirect(current, location);
    check_redirect_transition(current, &next, started)?;
    let parsed = validate_public_http_url_with_policy(&next, policy, started)?;
    if parsed.userinfo.is_some() {
        return Err(ProbeError::new(
            ProbeErrorKind::Protocol,
            "redirect url must not contain credentials",
            started.elapsed().as_millis() as u64,
        ));
    }
    match proxy {
        Some(_) if !policy.skips_local_dns_on_proxy() => {
            validate_proxy_target_resolution(
                &parsed.host,
                parsed.port,
                deadline,
                policy.allow_loopback_test,
                started,
            )?;
        }
        Some(_) => {}
        None => {
            resolve_public_first_with_policy(&parsed.host, parsed.port, deadline, policy, started)?;
        }
    }
    Ok(next)
}

fn parsed_url_origin(parsed: &ParsedUrl) -> (bool, String, u16) {
    (parsed.https, parsed.host.to_ascii_lowercase(), parsed.port)
}

#[allow(clippy::too_many_arguments)]
fn http_follow_redirects(
    url: &str,
    proxy: Option<&str>,
    timeout_ms: u64,
    max_body: usize,
    user_agent: &str,
    extra_headers: &[(&str, &str)],
    policy: ProbePolicy,
    deadline_message: &'static str,
) -> Result<(RawHttp, u64, Instant), ProbeError> {
    let started = Instant::now();
    let deadline = started + Duration::from_millis(timeout_ms);
    let initial = validate_public_http_url_with_policy(url, policy, started)?;
    let initial_origin = parsed_url_origin(&initial);
    let mut authorization_header = if policy.allow_basic_auth {
        initial
            .userinfo
            .as_deref()
            .and_then(basic_authorization_value)
    } else {
        None
    };
    let mut current = url.to_string();
    let mut first_ttfb: Option<u64> = None;
    for _hop in 0..MAX_REDIRECTS {
        match deadline_remaining(deadline) {
            Some(remaining) if remaining >= MIN_REDIRECT_DEADLINE => {}
            _ => {
                return Err(ProbeError::new(
                    ProbeErrorKind::Timeout,
                    deadline_message,
                    started.elapsed().as_millis() as u64,
                ));
            }
        }
        let raw = http_hop_with(
            &current,
            proxy,
            deadline,
            started,
            max_body,
            user_agent,
            extra_headers,
            authorization_header.as_deref(),
            policy,
        )?;
        if first_ttfb.is_none() {
            first_ttfb = Some(raw.ttfb_ms);
        }
        if matches!(raw.status, 301 | 302 | 303 | 307 | 308)
            && let Some(location) = raw.location.as_deref()
        {
            let next =
                resolve_redirect_target(&current, location, proxy, deadline, policy, started)?;
            if let Some(parsed) = parse_url(&next)
                && parsed_url_origin(&parsed) != initial_origin
            {
                authorization_header = None;
            }
            current = next;
            continue;
        }
        let ttfb_ms = first_ttfb.unwrap_or(raw.ttfb_ms);
        return Ok((raw, ttfb_ms, started));
    }
    Err(ProbeError::new(
        ProbeErrorKind::Protocol,
        "too many redirects",
        started.elapsed().as_millis() as u64,
    ))
}

fn http_get_custom_policy(
    url: &str,
    proxy: Option<&str>,
    timeout_ms: u64,
    max_body: usize,
    user_agent: &str,
    allow_loopback_test: bool,
    allow_basic_auth: bool,
) -> Result<FetchedHttp, ProbeError> {
    let policy = ProbePolicy {
        allow_loopback_test,
        allow_tun_fake_ip: false,
        skip_local_dns_on_proxy: false,
        allow_basic_auth,
    };
    let (raw, ttfb_ms, _started) = http_follow_redirects(
        url,
        proxy,
        timeout_ms,
        max_body,
        user_agent,
        &[],
        policy,
        "subscription fetch deadline exceeded",
    )?;
    Ok(FetchedHttp {
        status: raw.status,
        body: raw.body,
        headers: raw.headers,
        ttfb_ms,
        truncated: raw.truncated,
    })
}

/// Performs one HTTP GET with an optional explicit HTTP proxy. Uses a
/// dedicated rustls client with correct CONNECT tunnels and origin-form
/// requests (unlike ureq's proxy path, which sends absolute-form URIs inside
/// TLS tunnels). Status >= 400 is returned as a normal `HttpResult` so callers
/// can classify 401/403/429.
pub fn http_probe(
    url: &str,
    proxy: Option<&str>,
    timeout_ms: u64,
    max_body: usize,
) -> Result<HttpResult, ProbeError> {
    http_probe_with_policy(url, proxy, timeout_ms, max_body, ProbePolicy::STRICT)
}

pub fn http_probe_with_policy(
    url: &str,
    proxy: Option<&str>,
    timeout_ms: u64,
    max_body: usize,
    policy: ProbePolicy,
) -> Result<HttpResult, ProbeError> {
    let (raw, ttfb_ms, started) = http_follow_redirects(
        url,
        proxy,
        timeout_ms,
        max_body,
        WEIR_UA,
        &[],
        policy,
        "probe deadline exceeded",
    )?;
    Ok(HttpResult {
        status: raw.status,
        ttfb_ms,
        total_ms: started.elapsed().as_millis() as u64,
        body: String::from_utf8_lossy(&raw.body).to_string(),
        truncated: raw.truncated,
    })
}

#[cfg(test)]
pub(crate) fn http_probe_for_test(
    url: &str,
    proxy: Option<&str>,
    timeout_ms: u64,
    max_body: usize,
) -> Result<HttpResult, ProbeError> {
    http_probe_with_policy(url, proxy, timeout_ms, max_body, ProbePolicy::LOOPBACK_TEST)
}

fn absolute_redirect(base: &str, location: &str) -> String {
    let mut location = location.trim();
    if let Some((cut, _)) = location.match_indices("http").nth(1) {
        location = location[..cut].trim_end();
    }
    let lower = location.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return location.to_string();
    }
    if let Some(colon) = location.find(':') {
        let scheme = &location[..colon];
        if !scheme.is_empty()
            && scheme.starts_with(|ch: char| ch.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '+' | '-' | '.'))
        {
            return location.to_string();
        }
    }
    let scheme = if base.to_ascii_lowercase().starts_with("https://") {
        "https"
    } else {
        "http"
    };
    if let Some(rest) = location.strip_prefix("//") {
        return format!("{scheme}://{rest}");
    }
    let host = base
        .split_once("://")
        .map(|(_, rest)| rest.split('/').next().unwrap_or(""))
        .unwrap_or("");
    if location.starts_with('/') {
        format!("{scheme}://{host}{location}")
    } else {
        format!("{scheme}://{host}/{location}")
    }
}

// ---------------------------------------------------------------------------
// STUN (RFC 5389) over raw UDP
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct StunResult {
    pub server: String,
    pub mapped_ip: String,
    pub mapped_port: u16,
    pub rtt_ms: u64,
}

const STUN_MAGIC: u32 = 0x2112_A442;

fn pseudo_random_bytes(len: usize) -> Vec<u8> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut state = (nanos as u64) ^ ((std::process::id() as u64) << 32) ^ 0x9E37_79B9_7F4A_7C15;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.push((state & 0xff) as u8);
    }
    out
}

pub fn random_hex(bytes: usize) -> String {
    pseudo_random_bytes(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Sends a STUN Binding Request to `server` (`host:port`) and decodes the
/// mapped address. Pure UDP, system resolver.
pub fn stun_probe(server: &str, timeout_ms: u64) -> Result<StunResult, ProbeError> {
    let started = Instant::now();
    let target = if server.contains(':') {
        server.to_string()
    } else {
        format!("{server}:3478")
    };
    let addrs: Vec<SocketAddr> = target
        .to_socket_addrs()
        .map_err(|err| ProbeError::new(ProbeErrorKind::Dns, err.to_string(), 0))?
        .collect();
    let Some(addr) = addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or_else(|| addrs.first())
        .copied()
    else {
        return Err(ProbeError::new(
            ProbeErrorKind::Dns,
            "no address resolved",
            started.elapsed().as_millis() as u64,
        ));
    };
    let bind = if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind)
        .map_err(|err| ProbeError::new(ProbeErrorKind::Connection, err.to_string(), 0))?;
    let _ = socket.set_read_timeout(Some(Duration::from_millis(timeout_ms)));
    let mut txid = [0u8; 12];
    txid.copy_from_slice(&pseudo_random_bytes(12));
    let mut request = Vec::with_capacity(20);
    request.extend_from_slice(&0x0001u16.to_be_bytes());
    request.extend_from_slice(&0u16.to_be_bytes());
    request.extend_from_slice(&STUN_MAGIC.to_be_bytes());
    request.extend_from_slice(&txid);
    socket
        .send_to(&request, addr)
        .map_err(|err| ProbeError::new(ProbeErrorKind::Connection, err.to_string(), 0))?;

    let deadline = started + Duration::from_millis(timeout_ms);
    let mut buf = [0u8; 512];
    loop {
        match socket.recv_from(&mut buf) {
            Ok((len, from)) => {
                if let Some((ip, port)) = parse_stun_response(&buf[..len], &txid) {
                    return Ok(StunResult {
                        server: server.to_string(),
                        mapped_ip: ip,
                        mapped_port: port,
                        rtt_ms: started.elapsed().as_millis() as u64,
                    });
                }
                // Wrong transaction: keep waiting for our own response.
                let _ = from;
                if Instant::now() >= deadline {
                    return Err(ProbeError::new(
                        ProbeErrorKind::Timeout,
                        "stun response mismatch / timeout",
                        started.elapsed().as_millis() as u64,
                    ));
                }
            }
            Err(err) => {
                return Err(ProbeError::new(
                    ProbeErrorKind::Timeout,
                    format!("stun recv: {err}"),
                    started.elapsed().as_millis() as u64,
                ));
            }
        }
    }
}

fn parse_stun_response(data: &[u8], txid: &[u8; 12]) -> Option<(String, u16)> {
    if data.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([data[0], data[1]]);
    if msg_type != 0x0101 {
        return None;
    }
    if u32::from_be_bytes([data[4], data[5], data[6], data[7]]) != STUN_MAGIC {
        return None;
    }
    if &data[8..20] != txid {
        return None;
    }
    let mut ix = 20usize;
    let mut mapped: Option<(String, u16)> = None;
    while ix + 4 <= data.len() {
        let attr = u16::from_be_bytes([data[ix], data[ix + 1]]);
        let len = u16::from_be_bytes([data[ix + 2], data[ix + 3]]) as usize;
        let start = ix + 4;
        let end = start.checked_add(len)?;
        if end > data.len() {
            break;
        }
        let value = &data[start..end];
        match attr {
            0x0020 if value.len() >= 8 && value[1] == 0x01 => {
                let port = u16::from_be_bytes([value[2], value[3]]) ^ 0x2112;
                let magic = STUN_MAGIC.to_be_bytes();
                let ip = [
                    value[4] ^ magic[0],
                    value[5] ^ magic[1],
                    value[6] ^ magic[2],
                    value[7] ^ magic[3],
                ];
                mapped = Some((std::net::Ipv4Addr::from(ip).to_string(), port));
            }
            0x0001 if value.len() >= 8 && value[1] == 0x01 => {
                let port = u16::from_be_bytes([value[2], value[3]]);
                let ip = [value[4], value[5], value[6], value[7]];
                mapped = Some((std::net::Ipv4Addr::from(ip).to_string(), port));
            }
            _ => {}
        }
        let padded = (len + 3) & !3;
        ix = start.saturating_add(padded);
    }
    mapped
}

// ---------------------------------------------------------------------------
// Minimal UDP DNS query + system resolver discovery
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct DnsUdpProbe {
    pub server: String,
    pub qname: String,
    pub responded: bool,
    pub from: Option<String>,
    pub rcode: Option<u8>,
    pub rtt_ms: u64,
    pub source_matches: bool,
    pub question_matches: bool,
    pub answer_count: u16,
    pub answers: Vec<String>,
}

impl DnsUdpProbe {
    fn empty(server: &str, qname: &str) -> Self {
        Self {
            server: server.to_string(),
            qname: qname.to_string(),
            responded: false,
            from: None,
            rcode: None,
            rtt_ms: 0,
            source_matches: false,
            question_matches: false,
            answer_count: 0,
            answers: Vec::new(),
        }
    }

    pub fn is_expected_nxdomain(&self) -> bool {
        self.responded
            && self.source_matches
            && self.question_matches
            && self.rcode == Some(3)
            && self.answer_count == 0
            && self.answers.is_empty()
    }

    /// True when a TUN Fake-IP DNS endpoint synthesized an address inside
    /// `198.18.0.0/15` for a random domain. This is expected virtual DNS
    /// behavior, not a hijacked upstream resolver.
    pub fn is_fake_ip_synthetic(&self) -> bool {
        self.responded
            && self.source_matches
            && self.question_matches
            && self.rcode == Some(0)
            && !self.answers.is_empty()
            && is_fake_ipv4(&self.server)
            && self.answers.iter().all(|answer| is_fake_ipv4(answer))
    }
}

pub fn is_fake_ipv4(value: &str) -> bool {
    value
        .trim()
        .parse::<std::net::Ipv4Addr>()
        .is_ok_and(|addr| matches!(addr.octets(), [198, 18 | 19, _, _]))
}

pub fn system_dns_servers() -> Vec<String> {
    #[cfg(target_os = "windows")]
    {
        windows_dns_servers()
    }
    #[cfg(not(target_os = "windows"))]
    {
        let mut servers = Vec::new();
        if let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") {
            for line in text.lines() {
                if let Some(rest) = line.trim().strip_prefix("nameserver") {
                    let addr = rest.trim();
                    if !addr.is_empty() {
                        servers.push(addr.to_string());
                    }
                }
            }
        }
        servers.truncate(6);
        servers
    }
}

#[cfg(target_os = "windows")]
fn windows_dns_servers() -> Vec<String> {
    use std::ffi::c_void;

    #[repr(C)]
    struct IpAddrString {
        next: *mut IpAddrString,
        ip_address: [u8; 16],
        ip_mask: [u8; 16],
        context: u32,
    }

    #[repr(C)]
    struct FixedInfo {
        host_name: [u8; 132],
        domain_name: [u8; 132],
        current_dns_server: *mut IpAddrString,
        dns_server_list: IpAddrString,
        node_type: u32,
        scope_id: [u8; 260],
        enable_routing: u32,
        enable_proxy: u32,
        enable_dns: u32,
    }

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetNetworkParams(info: *mut c_void, size: *mut u32) -> u32;
    }

    let mut servers = Vec::new();
    let mut buffer = Box::new([0u64; 1024]);
    let mut size = (buffer.len() * std::mem::size_of::<u64>()) as u32;
    let rc =
        unsafe { GetNetworkParams(buffer.as_mut_ptr().cast::<c_void>(), &mut size as *mut u32) };
    if rc != 0 {
        return servers;
    }
    let info = unsafe { &*(buffer.as_ptr() as *const FixedInfo) };
    let mut cursor: *const IpAddrString = &info.dns_server_list;
    let mut guard = 0usize;
    while !cursor.is_null() && guard < 16 {
        guard += 1;
        let entry = unsafe { &*cursor };
        let raw = &entry.ip_address;
        let end = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
        if let Ok(text) = std::str::from_utf8(&raw[..end]) {
            let trimmed = text.trim();
            if !trimmed.is_empty() && trimmed != "0.0.0.0" && !servers.iter().any(|s| s == trimmed)
            {
                servers.push(trimmed.to_string());
            }
        }
        cursor = entry.next;
    }
    servers.truncate(6);
    servers
}

fn encode_dns_name(name: &str, out: &mut Vec<u8>) {
    for label in name.trim_end_matches('.').split('.') {
        let bytes = label.as_bytes();
        let len = bytes.len().min(63);
        out.push(len as u8);
        out.extend_from_slice(&bytes[..len]);
    }
    out.push(0);
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedDnsReply {
    rcode: u8,
    question_matches: bool,
    answer_count: u16,
    answers: Vec<String>,
}

fn read_dns_name(packet: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut offset = start;
    let mut next = start;
    let mut jumped = false;
    let mut jumps = 0usize;
    let mut total = 0usize;
    loop {
        let length = *packet.get(offset)?;
        if length == 0 {
            if !jumped {
                next = offset + 1;
            }
            break;
        }
        match length & 0xC0 {
            0x00 => {
                let length = usize::from(length);
                let begin = offset + 1;
                let end = begin.checked_add(length)?;
                let label = packet.get(begin..end)?;
                if label.iter().any(|byte| *byte == 0 || *byte == b'.') {
                    return None;
                }
                total = total.checked_add(length + 1)?;
                if total > 255 || labels.len() >= 64 {
                    return None;
                }
                labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
                offset = end;
                if !jumped {
                    next = offset;
                }
            }
            0xC0 => {
                let pointer =
                    (usize::from(length & 0x3f) << 8) | usize::from(*packet.get(offset + 1)?);
                if pointer >= packet.len() {
                    return None;
                }
                if !jumped {
                    next = offset + 2;
                    jumped = true;
                }
                jumps += 1;
                if jumps > 16 {
                    return None;
                }
                offset = pointer;
            }
            _ => return None,
        }
    }
    Some((labels.join("."), next))
}

fn parse_dns_reply(packet: &[u8], expected_id: u16, qname: &str) -> Option<ParsedDnsReply> {
    if packet.len() < 12 || u16::from_be_bytes([packet[0], packet[1]]) != expected_id {
        return None;
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if flags & 0x8000 == 0 || ((flags >> 11) & 0x0f) != 0 {
        return None;
    }
    let qdcount = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let ancount = usize::from(u16::from_be_bytes([packet[6], packet[7]]));
    if qdcount > 16 || ancount > 256 {
        return None;
    }
    let wanted = qname.trim_end_matches('.').to_ascii_lowercase();
    let mut offset = 12usize;
    let mut question_matches = qdcount == 1;
    for index in 0..qdcount {
        let (name, after_name) = read_dns_name(packet, offset)?;
        let after_question = after_name.checked_add(4)?;
        if after_question > packet.len() {
            return None;
        }
        let qtype = u16::from_be_bytes([packet[after_name], packet[after_name + 1]]);
        let qclass = u16::from_be_bytes([packet[after_name + 2], packet[after_name + 3]]);
        if index == 0 && (name != wanted || qtype != 1 || qclass != 1) {
            question_matches = false;
        }
        offset = after_question;
    }
    let mut answers = Vec::new();
    for _ in 0..ancount {
        let (_name, after_name) = read_dns_name(packet, offset)?;
        let after_header = after_name.checked_add(10)?;
        if after_header > packet.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([packet[after_name], packet[after_name + 1]]);
        let rclass = u16::from_be_bytes([packet[after_name + 2], packet[after_name + 3]]);
        let rdlength = usize::from(u16::from_be_bytes([
            packet[after_name + 8],
            packet[after_name + 9],
        ]));
        let rdata_start = after_header;
        let rdata_end = rdata_start.checked_add(rdlength)?;
        if rdata_end > packet.len() {
            return None;
        }
        if rclass == 1 {
            match rtype {
                1 if rdlength == 4 => {
                    answers.push(
                        std::net::Ipv4Addr::from([
                            packet[rdata_start],
                            packet[rdata_start + 1],
                            packet[rdata_start + 2],
                            packet[rdata_start + 3],
                        ])
                        .to_string(),
                    );
                }
                28 if rdlength == 16 => {
                    let mut bytes = [0u8; 16];
                    bytes.copy_from_slice(&packet[rdata_start..rdata_end]);
                    answers.push(std::net::Ipv6Addr::from(bytes).to_string());
                }
                _ => {}
            }
        }
        offset = rdata_end;
    }
    Some(ParsedDnsReply {
        rcode: u8::try_from(flags & 0x000f).ok()?,
        question_matches,
        answer_count: u16::try_from(ancount).ok()?,
        answers,
    })
}

fn dns_server_socket(server: &str) -> Option<SocketAddr> {
    let trimmed = server.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, 53));
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = match tail.strip_prefix(':') {
            Some(port) => port.parse::<u16>().ok().filter(|port| *port != 0)?,
            None => 53,
        };
        return Some(SocketAddr::new(host.parse::<IpAddr>().ok()?, port));
    }
    let (host, port) = if let Some((host, port_text)) = trimmed.rsplit_once(':') {
        if host.contains(':') {
            (trimmed, 53u16)
        } else {
            (
                host,
                port_text.parse::<u16>().ok().filter(|port| *port != 0)?,
            )
        }
    } else {
        (trimmed, 53u16)
    };
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, port));
    }
    (host, port).to_socket_addrs().ok()?.next()
}

fn dns_udp_probe_at(
    server: &str,
    destination: SocketAddr,
    expected_source: SocketAddr,
    qname: &str,
    timeout_ms: u64,
) -> DnsUdpProbe {
    let started = Instant::now();
    let mut result = DnsUdpProbe::empty(server, qname);
    let bind_address = if destination.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let Ok(socket) = UdpSocket::bind(bind_address) else {
        return result;
    };
    let _ = socket.set_read_timeout(Some(Duration::from_millis(timeout_ms)));
    let id_bytes = pseudo_random_bytes(2);
    let id = u16::from_be_bytes([id_bytes[0], id_bytes[1]]);
    let mut query = Vec::with_capacity(64);
    query.extend_from_slice(&id.to_be_bytes());
    query.extend_from_slice(&0x0100u16.to_be_bytes());
    query.extend_from_slice(&1u16.to_be_bytes());
    query.extend_from_slice(&0u16.to_be_bytes());
    query.extend_from_slice(&0u16.to_be_bytes());
    query.extend_from_slice(&0u16.to_be_bytes());
    encode_dns_name(qname, &mut query);
    query.extend_from_slice(&1u16.to_be_bytes());
    query.extend_from_slice(&1u16.to_be_bytes());
    if socket.send_to(&query, destination).is_err() {
        return result;
    }
    let mut buf = [0u8; 512];
    match socket.recv_from(&mut buf) {
        Ok((len, from)) => {
            result.rtt_ms = started.elapsed().as_millis() as u64;
            result.from = Some(from.ip().to_string());
            result.source_matches = from == expected_source;
            if let Some(parsed) = parse_dns_reply(&buf[..len], id, qname) {
                result.responded = true;
                result.rcode = Some(parsed.rcode);
                result.question_matches = parsed.question_matches;
                result.answer_count = parsed.answer_count;
                result.answers = parsed.answers;
            }
        }
        Err(_) => {
            result.rtt_ms = started.elapsed().as_millis() as u64;
        }
    }
    result
}

/// Sends a standard recursive DNS query (A/IN) over UDP to `server:53`.
pub fn dns_udp_probe(server: &str, qname: &str, timeout_ms: u64) -> DnsUdpProbe {
    let Some(destination) = dns_server_socket(server) else {
        return DnsUdpProbe::empty(server, qname);
    };
    let expected_source = SocketAddr::new(destination.ip(), 53);
    dns_udp_probe_at(server, destination, expected_source, qname, timeout_ms)
}

// ---------------------------------------------------------------------------
// Default browser helper (never a WebView)
// ---------------------------------------------------------------------------

pub fn open_default_browser(url: &str) -> Result<(), String> {
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err("only http(s) URLs can be opened".to_string());
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        let mut cmd = Command::new("cmd");
        cmd.args(["/C", "start", "", url]);
        cmd.creation_flags(0x0800_0000);
        cmd.spawn().map(|_| ()).map_err(|err| err.to_string())
    }
    #[cfg(not(target_os = "windows"))]
    {
        Command::new("xdg-open")
            .arg(url)
            .spawn()
            .map(|_| ())
            .map_err(|err| err.to_string())
    }
}

// ---------------------------------------------------------------------------
// Runtime context, egress IP/geo, redacted report & progress
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct RuntimeContext {
    pub supervisor_online: bool,
    pub core_running: bool,
    pub healthy: bool,
    pub mode: String,
    pub mixed_port: Option<u16>,
    pub system_proxy_enabled: bool,
    pub tun_enabled: bool,
    pub takeover: &'static str,
    pub proxy_url: Option<String>,
}

impl RuntimeContext {
    pub fn proxy_usable(&self) -> Option<&str> {
        self.proxy_url.as_deref()
    }

    pub fn to_json(&self) -> Value {
        json!({
            "supervisor_online": self.supervisor_online,
            "core_running": self.core_running,
            "healthy": self.healthy,
            "takeover": self.takeover,
            "mode": sanitize_external(&self.mode, 24),
            "proxy": self.proxy_url.clone(),
            "mixed_port": self.mixed_port,
        })
    }
}

pub fn snapshot_if_online(home: &Path) -> Option<SupervisorSnapshot> {
    let paths = RuntimePaths::new(home);
    let control = read_control_info(&paths.control_file)?;
    let response = rpc_call_from(
        control.port,
        &control.token,
        1,
        "snapshot",
        json!({}),
        Duration::from_millis(1_500),
        "internal",
    )
    .ok()?;
    if !response.ok {
        return None;
    }
    serde_json::from_value(response.data).ok()
}

pub fn runtime_context(home: &Path) -> RuntimeContext {
    let Some(snapshot) = snapshot_if_online(home) else {
        return RuntimeContext {
            supervisor_online: false,
            core_running: false,
            healthy: false,
            mode: String::new(),
            mixed_port: None,
            system_proxy_enabled: false,
            tun_enabled: false,
            takeover: "none",
            proxy_url: None,
        };
    };
    let healthy_core = snapshot.core_running && snapshot.healthy;
    let takeover = if snapshot.tun.enabled {
        "tun"
    } else if snapshot.system_proxy.owned_by_weir {
        "system_proxy"
    } else {
        "none"
    };
    RuntimeContext {
        supervisor_online: true,
        core_running: snapshot.core_running,
        healthy: snapshot.healthy,
        mode: snapshot.mode.clone(),
        mixed_port: Some(snapshot.mixed_port),
        system_proxy_enabled: snapshot.system_proxy.owned_by_weir,
        tun_enabled: snapshot.tun.enabled,
        takeover,
        proxy_url: healthy_core.then(|| format!("http://127.0.0.1:{}", snapshot.mixed_port)),
    }
}

#[derive(Clone, Debug)]
pub struct AuditConfig {
    pub dns_echo_url: String,
    pub ip_echo_urls: Vec<String>,
    pub geo_urls: Vec<String>,
    pub stun_servers: Vec<String>,
    pub stun_baseline_servers: Vec<String>,
    pub domestic_urls: Vec<String>,
    pub overseas_urls: Vec<String>,
    pub ai_urls: Vec<String>,
    pub dns_probe_domain: String,
    pub timeout_ms: u64,
    pub cache_ttl_secs: u64,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            dns_echo_url: "https://edns.ip-api.com/json".to_string(),
            ip_echo_urls: vec![
                "https://api.ipify.org?format=json".to_string(),
                "https://www.cloudflare.com/cdn-cgi/trace".to_string(),
            ],
            geo_urls: vec![
                "https://ipwho.is/".to_string(),
                "https://ipinfo.io/json".to_string(),
                "https://api.ip.sb/geoip".to_string(),
            ],
            stun_servers: vec![
                "stun.cloudflare.com:3478".to_string(),
                "stun.l.google.com:19302".to_string(),
                "stun1.l.google.com:19302".to_string(),
            ],
            stun_baseline_servers: vec!["stun.miwifi.com:3478".to_string()],
            domestic_urls: vec![
                "https://www.baidu.com/".to_string(),
                "https://www.qq.com/".to_string(),
            ],
            overseas_urls: vec![
                "https://www.gstatic.com/generate_204".to_string(),
                "https://www.cloudflare.com/cdn-cgi/trace".to_string(),
            ],
            ai_urls: vec![
                "https://api.openai.com/v1/models".to_string(),
                "https://api.anthropic.com/v1/messages".to_string(),
                "https://generativelanguage.googleapis.com/v1beta/models".to_string(),
            ],
            dns_probe_domain: "example.com".to_string(),
            timeout_ms: 4_500,
            cache_ttl_secs: 600,
        }
    }
}

fn valid_http_url(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 300
        && validate_public_http_url(trimmed, false, Instant::now()).is_ok()
}

fn string_list(value: Option<&Value>, fallback: &[String], cap: usize) -> Vec<String> {
    let Some(Value::Array(items)) = value else {
        return fallback.to_vec();
    };
    let mut out: Vec<String> = items
        .iter()
        .filter_map(Value::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    out.truncate(cap);
    if out.is_empty() {
        fallback.to_vec()
    } else {
        out
    }
}

pub fn load_audit_config(home: &Path) -> AuditConfig {
    let mut cfg = AuditConfig::default();
    let raw = std::fs::read_to_string(RuntimePaths::new(home).home.join("audit.json")).ok();
    let Some(value) = raw.and_then(|text| serde_json::from_str::<Value>(&text).ok()) else {
        return cfg;
    };
    let Some(map) = value.as_object() else {
        return cfg;
    };
    if let Some(url) = map.get("dns_echo_url").and_then(Value::as_str)
        && valid_http_url(url)
    {
        cfg.dns_echo_url = url.trim().to_string();
    }
    let urls = |key: &str| -> Vec<String> {
        string_list(map.get(key), &[], 8)
            .into_iter()
            .filter(|u| valid_http_url(u))
            .collect()
    };
    let ip_urls = urls("ip_echo_urls");
    if !ip_urls.is_empty() {
        cfg.ip_echo_urls = ip_urls;
    }
    let geo_urls = urls("geo_urls");
    if !geo_urls.is_empty() {
        cfg.geo_urls = geo_urls;
    }
    let domestic = urls("domestic_urls");
    if !domestic.is_empty() {
        cfg.domestic_urls = domestic;
    }
    let overseas = urls("overseas_urls");
    if !overseas.is_empty() {
        cfg.overseas_urls = overseas;
    }
    let ai_urls = urls("ai_urls");
    if !ai_urls.is_empty() {
        cfg.ai_urls = ai_urls;
    }
    let stun = string_list(map.get("stun_servers"), &[], 6);
    if !stun.is_empty() {
        cfg.stun_servers = stun;
    }
    let baseline = string_list(
        map.get("stun_baseline_servers"),
        &cfg.stun_baseline_servers,
        4,
    );
    cfg.stun_baseline_servers = baseline;
    if let Some(domain) = map.get("dns_probe_domain").and_then(Value::as_str) {
        let clean = domain.trim().trim_matches('.');
        if !clean.is_empty()
            && clean.len() <= 120
            && clean
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        {
            cfg.dns_probe_domain = clean.to_string();
        }
    }
    if let Some(timeout) = map.get("timeout_ms").and_then(Value::as_u64) {
        cfg.timeout_ms = timeout.clamp(1_000, 15_000);
    }
    if let Some(ttl) = map.get("cache_ttl_secs").and_then(Value::as_u64) {
        cfg.cache_ttl_secs = ttl.clamp(30, 86_400);
    }
    cfg
}

/// Extracts the egress IP from common JSON (`{"ip": "..."}`) or Cloudflare
/// `cdn-cgi/trace` (`ip=...`) responses.
pub fn parse_ip_echo(body: &str) -> Option<String> {
    if let Ok(value) = serde_json::from_str::<Value>(body)
        && let Some(ip) = value.get("ip").and_then(Value::as_str)
    {
        let clean = ip.trim();
        if !clean.is_empty() {
            return Some(clean.to_string());
        }
    }
    for line in body.lines() {
        if let Some(rest) = line.trim().strip_prefix("ip=") {
            let clean = rest.trim();
            if !clean.is_empty() && clean.len() <= 64 {
                return Some(clean.to_string());
            }
        }
    }
    let trimmed = body.trim();
    if !trimmed.is_empty()
        && trimmed.len() <= 64
        && trimmed
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == '.' || c == ':')
        && trimmed.parse::<std::net::IpAddr>().is_ok()
    {
        return Some(trimmed.to_string());
    }
    None
}

/// Fetches the egress IP using the configured echo URLs.
pub fn fetch_ip_echo(
    urls: &[String],
    proxy: Option<&str>,
    timeout_ms: u64,
) -> Result<(String, String), ProbeError> {
    fetch_ip_echo_with_policy(urls, proxy, timeout_ms, ProbePolicy::STRICT)
}

pub(crate) fn fetch_ip_echo_with_policy(
    urls: &[String],
    proxy: Option<&str>,
    timeout_ms: u64,
    policy: ProbePolicy,
) -> Result<(String, String), ProbeError> {
    let mut last_err = ProbeError::new(ProbeErrorKind::Other, "no ip echo configured", 0);
    for url in urls {
        match http_probe_with_policy(url, proxy, timeout_ms, 8 * 1024, policy) {
            Ok(result) if (200..400).contains(&result.status) => {
                if let Some(ip) = parse_ip_echo(&result.body) {
                    return Ok((ip, host_of(url)));
                }
                last_err = ProbeError::new(
                    ProbeErrorKind::Protocol,
                    format!("unrecognized ip echo response from {}", host_of(url)),
                    result.total_ms,
                );
            }
            Ok(result) => {
                last_err = ProbeError::new(
                    ProbeErrorKind::Protocol,
                    format!("ip echo HTTP {} from {}", result.status, host_of(url)),
                    result.total_ms,
                );
            }
            Err(err) => last_err = err,
        }
    }
    Err(last_err)
}

/// Masks the host part of an IP address so shareable diagnostics never reveal
/// a full public address (which could coincide with a node server endpoint).
pub fn mask_ip(ip: &str) -> String {
    let trimmed = ip.trim();
    if trimmed.contains('*') || trimmed == "hidden" {
        return trimmed.to_string();
    }
    if let Ok(v4) = trimmed.parse::<std::net::Ipv4Addr>() {
        let o = v4.octets();
        return format!("{}.{}.*.*", o[0], o[1]);
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(trimmed);
    if let Ok(v6) = unbracketed.parse::<std::net::Ipv6Addr>() {
        return mask_ipv6(v6);
    }
    if trimmed.contains(':') {
        let groups: Vec<&str> = trimmed.split(':').filter(|g| !g.is_empty()).collect();
        if groups.len() >= 2 {
            return format!("{}:{}:*:*:*:*:*:*", groups[0], groups[1]);
        }
        return "IPv6:*".to_string();
    }
    "hidden".to_string()
}

fn ipv6_is_local_keep(v6: std::net::Ipv6Addr) -> bool {
    if v6.is_loopback() || v6.is_unspecified() {
        return true;
    }
    match v6.to_ipv4_mapped() {
        Some(v4) => v4.is_loopback() || v4.is_unspecified(),
        None => false,
    }
}

fn mask_ipv6(v6: std::net::Ipv6Addr) -> String {
    if let Some(mapped) = v6.to_ipv4_mapped() {
        let o = mapped.octets();
        return format!("::ffff:{}.{}.*.*", o[0], o[1]);
    }
    let segments = v6.segments();
    format!("{:x}:{:x}:*:*:*:*:*:*", segments[0], segments[1])
}

fn parse_ipv6_prefix(candidate: &str) -> Option<(std::net::Ipv6Addr, usize)> {
    if let Ok(v6) = candidate.parse::<std::net::Ipv6Addr>() {
        return Some((v6, candidate.len()));
    }
    let bytes = candidate.as_bytes();
    let last = *bytes.last()?;
    if bytes.len() > 1 && matches!(last, b'.' | b':') {
        let head = &candidate[..candidate.len() - 1];
        if let Ok(v6) = head.parse::<std::net::Ipv6Addr>() {
            return Some((v6, head.len()));
        }
    }
    None
}

pub fn host_of(url: &str) -> String {
    let without_scheme = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(without_scheme)
        .to_string()
}

/// Masks every non-loopback IPv4 or IPv6 literal inside free-form text.
/// Handles dotted quads with optional `:port`, compressed and full IPv6 forms,
/// bracketed `[v6]:port` and IPv4-mapped IPv6. Idempotent: already-masked
/// forms (`a.b.*.*`, `2001:db8:*:*:*:*:*:*`) are left untouched.
pub fn mask_ips_in_text(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    while i < len {
        // Bracketed IPv6 literal, optionally followed by `:port`.
        if bytes[i] == b'[' {
            let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            if prev_ok && let Some(offset) = bytes[i + 1..].iter().position(|byte| *byte == b']') {
                let end = i + 1 + offset;
                let inner = &input[i + 1..end];
                if let Ok(v6) = inner.parse::<std::net::Ipv6Addr>() {
                    out.push('[');
                    if ipv6_is_local_keep(v6) {
                        out.push_str(inner);
                    } else {
                        out.push_str(&mask_ipv6(v6));
                    }
                    out.push(']');
                    i = end + 1;
                    if i < len && bytes[i] == b':' {
                        let mut j = i + 1;
                        while j < len && bytes[j].is_ascii_digit() {
                            j += 1;
                        }
                        if j > i + 1 {
                            out.push_str(&input[i..j]);
                            i = j;
                        }
                    }
                    continue;
                }
            }
        }
        // Bare IPv6 literal: hex digits, colons and dots (embedded IPv4).
        let prev_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'.');
        if prev_ok && (bytes[i].is_ascii_hexdigit() || bytes[i] == b':') {
            let start = i;
            let mut j = i;
            let mut has_colon = false;
            while j < len {
                let byte = bytes[j];
                if byte.is_ascii_hexdigit() || byte == b':' {
                    if byte == b':' {
                        has_colon = true;
                    }
                    j += 1;
                } else if byte == b'.' {
                    j += 1;
                } else {
                    break;
                }
            }
            if has_colon && j > start {
                let candidate = &input[start..j];
                if let Some((v6, used)) = parse_ipv6_prefix(candidate) {
                    if ipv6_is_local_keep(v6) {
                        out.push_str(&candidate[..used]);
                    } else {
                        out.push_str(&mask_ipv6(v6));
                    }
                    out.push_str(&candidate[used..]);
                    i = j;
                    continue;
                }
            }
        }
        if bytes[i].is_ascii_digit() {
            let start = i;
            let mut j = i;
            let mut dots = 0usize;
            while j < len {
                let b = bytes[j];
                if b.is_ascii_digit() {
                    j += 1;
                } else if b == b'.' {
                    dots += 1;
                    j += 1;
                } else {
                    break;
                }
            }
            let prev_ok = start == 0
                || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'.');
            let next_ok = j == len || !(bytes[j].is_ascii_alphanumeric() || bytes[j] == b'.');
            let candidate = &input[start..j];
            let octets_ok = dots == 3
                && candidate.ends_with(|c: char| c.is_ascii_digit())
                && candidate
                    .split('.')
                    .all(|part| !part.is_empty() && part.len() <= 3 && part.parse::<u16>().is_ok());
            if prev_ok
                && next_ok
                && octets_ok
                && let Ok(v4) = candidate.parse::<std::net::Ipv4Addr>()
            {
                let o = v4.octets();
                if o[0] == 127 || v4.is_unspecified() {
                    out.push_str(candidate);
                } else {
                    out.push_str(&mask_ip(candidate));
                }
                i = j;
                continue;
            }
            out.push_str(&input[start..j]);
            i = j;
            continue;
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

pub fn clean_field(value: &str, max: usize) -> String {
    sanitize_external(value.trim(), max)
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct EgressGeo {
    pub ip: String,
    pub country: String,
    pub country_code: String,
    pub region: String,
    pub city: String,
    pub asn: String,
    pub org: String,
    pub isp: String,
    pub source: String,
}

impl EgressGeo {
    pub fn to_json(&self) -> Value {
        json!({
            "ip": clean_field(&self.ip, 64),
            "country": clean_field(&self.country, 64),
            "country_code": clean_field(&self.country_code, 8),
            "region": clean_field(&self.region, 64),
            "city": clean_field(&self.city, 64),
            "asn": clean_field(&self.asn, 32),
            "org": clean_field(&self.org, 120),
            "isp": clean_field(&self.isp, 120),
            "source": clean_field(&self.source, 64),
        })
    }
}

fn value_text(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

fn normalize_asn(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.to_ascii_uppercase().starts_with("AS") {
        return trimmed.to_ascii_uppercase();
    }
    if trimmed.chars().all(|c| c.is_ascii_digit()) {
        return format!("AS{trimmed}");
    }
    trimmed.to_string()
}

fn parse_geo_body(body: &str, source: &str) -> Option<EgressGeo> {
    let value: Value = serde_json::from_str(body).ok()?;
    let connection = value.get("connection");
    let ip = value_text(value.get("ip").or_else(|| value.get("query")));
    if ip.is_empty() {
        return None;
    }
    let country = value_text(value.get("country").or_else(|| value.get("country_name")));
    let mut country_code = value_text(
        value
            .get("country_code")
            .or_else(|| value.get("countryCode")),
    );
    if country_code.is_empty()
        && country.len() == 2
        && country.chars().all(|c| c.is_ascii_alphabetic())
    {
        country_code = country.to_ascii_uppercase();
    }
    let region = value_text(value.get("region").or_else(|| value.get("regionName")));
    let city = value_text(value.get("city"));
    let mut asn = value_text(value.get("asn"));
    let mut org = value_text(value.get("org").or_else(|| value.get("organization")));
    let mut isp = value_text(value.get("isp"));
    if let Some(conn) = connection {
        if asn.is_empty() {
            asn = value_text(conn.get("asn"));
        }
        if org.is_empty() {
            org = value_text(conn.get("org").or_else(|| conn.get("asn_organization")));
        }
        if isp.is_empty() {
            isp = value_text(conn.get("isp"));
        }
    }
    if org.is_empty() {
        org = value_text(value.get("asn_organization"));
    }
    // ipinfo style: org = "AS64496 EXAMPLE TRANSIT"
    if let Some(rest) = org.strip_prefix("AS") {
        let mut parts = rest.splitn(2, ' ');
        if let Some(number) = parts.next()
            && !number.is_empty()
            && number.chars().all(|c| c.is_ascii_digit())
        {
            if asn.is_empty() {
                asn = format!("AS{number}");
            }
            if let Some(name) = parts.next() {
                org = name.trim().to_string();
            }
        }
    }
    Some(EgressGeo {
        ip,
        country,
        country_code: country_code.to_ascii_uppercase(),
        region,
        city,
        asn: normalize_asn(&asn),
        org,
        isp,
        source: source.to_string(),
    })
}

/// Fetches exit IP + geo/ASN/org through the configured providers.
pub fn fetch_ip_geo(
    urls: &[String],
    proxy: Option<&str>,
    timeout_ms: u64,
) -> Result<EgressGeo, ProbeError> {
    fetch_ip_geo_with_policy(urls, proxy, timeout_ms, ProbePolicy::STRICT)
}

pub(crate) fn fetch_ip_geo_with_policy(
    urls: &[String],
    proxy: Option<&str>,
    timeout_ms: u64,
    policy: ProbePolicy,
) -> Result<EgressGeo, ProbeError> {
    let mut last_err = ProbeError::new(ProbeErrorKind::Other, "no geo provider configured", 0);
    for url in urls {
        match http_probe_with_policy(url, proxy, timeout_ms, 32 * 1024, policy) {
            Ok(result) if (200..300).contains(&result.status) => {
                if let Some(mut geo) = parse_geo_body(&result.body, &host_of(url)) {
                    geo.source = geo.source.clone();
                    return Ok(geo);
                }
                last_err = ProbeError::new(
                    ProbeErrorKind::Protocol,
                    format!("unrecognized geo response from {}", host_of(url)),
                    result.total_ms,
                );
            }
            Ok(result) => {
                last_err = ProbeError::new(
                    ProbeErrorKind::Protocol,
                    format!("geo provider HTTP {} from {}", result.status, host_of(url)),
                    result.total_ms,
                );
            }
            Err(err) => last_err = err,
        }
    }
    Err(last_err)
}

/// Heuristic: does this resolver geo/ASN look like a local Chinese ISP resolver?
pub fn resolver_looks_local(china_geo: &str, resolver_ip: &str, baseline_ip: &str) -> bool {
    let lower = china_geo.to_ascii_lowercase();
    let keywords = [
        "china",
        "chinatelecom",
        "china unicom",
        "unicom",
        "cmnet",
        "china mobile",
        "cernet",
        "cnnic",
        "beijing",
        "shanghai",
        "guangdong",
        "zhejiang",
        "jiangsu",
    ];
    if keywords.iter().any(|k| lower.contains(k)) {
        return true;
    }
    !resolver_ip.is_empty() && !baseline_ip.is_empty() && resolver_ip == baseline_ip
}

pub fn now_string() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

pub fn stamp_compact() -> String {
    chrono::Local::now().format("%Y%m%d-%H%M%S").to_string()
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub struct Progress {
    enabled: bool,
    op: &'static str,
    seq: u64,
}

impl Progress {
    pub fn new(enabled: bool, op: &'static str) -> Self {
        Self {
            enabled,
            op,
            seq: 0,
        }
    }

    pub fn emit(&mut self, stage: &str, status: &str, message: &str) {
        if !self.enabled {
            return;
        }
        self.seq = self.seq.saturating_add(1);
        let event = json!({
            "event": "progress",
            "op": self.op,
            "seq": self.seq,
            "stage": sanitize_external(stage, 48),
            "status": sanitize_external(status, 16),
            "message": sanitize_external(&mask_ips_in_text(message), 320),
        });
        if let Ok(line) = serde_json::to_string(&event) {
            eprintln!("{line}");
        }
    }
}

/// Writes a fully redacted report under `<home>/<dir>/<prefix>-<stamp>.json`
/// and returns the stable display path `runtime\<dir>\<name>`.
pub fn write_redacted_report(home: &Path, dir: &str, prefix: &str, data: &Value) -> Option<String> {
    let out_dir = RuntimePaths::new(home).home.join(dir);
    std::fs::create_dir_all(&out_dir).ok()?;
    let name = format!("{prefix}-{}.json", stamp_compact());
    let text = serde_json::to_string_pretty(data).ok()?;
    let clean = weir_diagnostics::redact_text(&text);
    let target = out_dir.join(&name);
    weir_contract::write_bytes_atomic(&target, clean.as_bytes()).ok()?;
    prune_reports(&out_dir, &format!("{prefix}-"), 20);
    Some(format!("runtime\\{dir}\\{name}"))
}

fn prune_reports(dir: &Path, prefix: &str, keep: usize) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut reports: Vec<(String, std::path::PathBuf)> = entries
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
        let _ = std::fs::remove_file(path);
    }
}

pub fn append_log_line(home: &Path, log_name: &str, line: &str) {
    let log_path = RuntimePaths::new(home).logs.join(log_name);
    let clean = weir_diagnostics::redact_text(&format!("[{}] {line}\n", now_string()));
    let _ = weir_diagnostics::append_rotating(&log_path, clean.as_bytes(), 1024 * 1024, 3);
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, UdpSocket};
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    fn spawn_single_response(
        delay: Duration,
        response: Vec<u8>,
    ) -> (u16, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                if !delay.is_zero() {
                    std::thread::sleep(delay);
                }
                let _ = stream.write_all(&response);
            }
        });
        (port, handle)
    }

    fn spawn_optional_response(
        stop: Arc<AtomicBool>,
        response: Vec<u8>,
    ) -> (u16, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let until = Instant::now() + Duration::from_secs(2);
            while !stop.load(Ordering::Relaxed) && Instant::now() < until {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let mut buf = [0u8; 2048];
                        let _ = stream.read(&mut buf);
                        let _ = stream.write_all(&response);
                        break;
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        (port, handle)
    }

    fn spawn_stalled_server() -> (u16, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let mut wait = [0u8; 8];
                let _ = stream.read(&mut wait);
            }
        });
        (port, handle)
    }

    #[test]
    fn parse_ip_echo_supports_json_trace_and_plain() {
        assert_eq!(
            parse_ip_echo(r#"{"ip":"203.0.113.9"}"#).as_deref(),
            Some("203.0.113.9")
        );
        assert_eq!(
            parse_ip_echo("fl=1\nip=198.51.100.7\nts=1\n").as_deref(),
            Some("198.51.100.7")
        );
        assert_eq!(
            parse_ip_echo(" 2001:db8::1 \n").as_deref(),
            Some("2001:db8::1")
        );
        assert!(parse_ip_echo("not an ip 123").is_none());
    }

    #[test]
    fn parse_geo_handles_ipwho_ipinfo_and_ipsb_shapes() {
        let who: Value = serde_json::from_str(
            r#"{"ip":"203.0.113.10","success":true,"country":"United States","country_code":"US","region":"Virginia","city":"Ashburn","connection":{"asn":64496,"org":"Example Transit AS","isp":"Example Transit AS"}}"#,
        )
        .unwrap();
        let geo = parse_geo_body(&who.to_string(), "ipwho.is").unwrap();
        assert_eq!(geo.ip, "203.0.113.10");
        assert_eq!(geo.country_code, "US");
        assert_eq!(geo.asn, "AS64496");
        assert_eq!(geo.org, "Example Transit AS");

        let info: Value = serde_json::from_str(
            r#"{"ip":"203.0.113.1","city":"Frankfurt","country":"DE","org":"AS24940 Hetzner Online GmbH"}"#,
        )
        .unwrap();
        let geo = parse_geo_body(&info.to_string(), "ipinfo.io").unwrap();
        assert_eq!(geo.country_code, "DE");
        assert_eq!(geo.asn, "AS24940");
        assert_eq!(geo.org, "Hetzner Online GmbH");

        let sb: Value = serde_json::from_str(
            r#"{"ip":"198.51.100.2","country":"Japan","country_code":"JP","asn":"AS9009","asn_organization":"M247","isp":"M247"}"#,
        )
        .unwrap();
        let geo = parse_geo_body(&sb.to_string(), "api.ip.sb").unwrap();
        assert_eq!(geo.country_code, "JP");
        assert_eq!(geo.asn, "AS9009");
        assert_eq!(geo.org, "M247");
    }

    #[test]
    fn resolver_heuristic_flags_chinese_isps_and_baseline_match() {
        assert!(resolver_looks_local(
            "China - Example Telecom",
            "203.0.113.20",
            ""
        ));
        assert!(resolver_looks_local("CN - China Unicom", "1.2.3.4", ""));
        assert!(!resolver_looks_local(
            "United States - Example DNS",
            "203.0.113.53",
            ""
        ));
        assert!(resolver_looks_local("Unknown", "10.0.0.1", "10.0.0.1"));
        assert!(!resolver_looks_local("Unknown", "10.0.0.1", "10.0.0.2"));
    }

    #[test]
    fn parse_url_handles_schemes_ports_and_paths() {
        let a = parse_url("https://api.openai.com/v1/models").unwrap();
        assert!(a.https);
        assert_eq!(a.host, "api.openai.com");
        assert_eq!(a.port, 443);
        assert_eq!(a.path, "/v1/models");
        let b = parse_url("http://127.0.0.1:8080/x?y=1").unwrap();
        assert!(!b.https);
        assert_eq!(b.port, 8080);
        assert_eq!(b.path, "/x?y=1");
        assert_eq!(host_header(&a), "api.openai.com");
        assert_eq!(host_header(&b), "127.0.0.1:8080");
        assert!(parse_url("not a url").is_none());
    }

    #[test]
    fn basic_authorization_value_handles_percent_encoded_userinfo() {
        assert_eq!(
            basic_authorization_value("user:p%40ss%3Aword").as_deref(),
            Some("Basic dXNlcjpwQHNzOndvcmQ=")
        );
        assert_eq!(
            basic_authorization_value("user").as_deref(),
            Some("Basic dXNlcjo=")
        );
        assert!(basic_authorization_value("user:p%0d").is_none());
    }

    #[test]
    fn parse_url_handles_bracketed_ipv6_userinfo_and_rejects_malformed_authority() {
        let v6 = parse_url("http://[::1]:8080/x").unwrap();
        assert_eq!(v6.host, "[::1]");
        assert_eq!(v6.port, 8080);
        assert_eq!(v6.path, "/x");
        let v6_default = parse_url("https://[2606:4700:4700::1111]/").unwrap();
        assert_eq!(v6_default.host, "[2606:4700:4700::1111]");
        assert_eq!(v6_default.port, 443);
        let userinfo = parse_url("https://user:pass@sub.example.test:8443/api?token=1").unwrap();
        assert_eq!(userinfo.host, "sub.example.test");
        assert_eq!(userinfo.port, 8443);
        let fragment = parse_url("https://example.com/a?x=1#frag").unwrap();
        assert_eq!(fragment.path, "/a?x=1");
        let bare_fragment = parse_url("https://example.com#frag").unwrap();
        assert_eq!(bare_fragment.host, "example.com");
        assert_eq!(bare_fragment.path, "/");
        for bad in [
            "http://::1/x",
            "http://[::1/x",
            "http://example.com:99999/",
            "http://example.com:http/",
            "http://example.com:/x",
            "http://exa mple.com/",
            "http://user@/x",
        ] {
            assert!(parse_url(bad).is_none(), "accepted {bad:?}");
        }
    }

    #[test]
    fn decode_chunked_reads_sizes_and_stops_at_terminal_chunk() {
        let raw = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        assert_eq!(decode_chunked(raw, 100), b"hello world");
        assert_eq!(decode_chunked(raw, 5), b"hello");
        let mut raw2 = b"4;ext=1\r\nWiki\r\n0\r\n\r\n".to_vec();
        assert_eq!(decode_chunked(&raw2, 100), b"Wiki");
        raw2.clear();
        assert_eq!(decode_chunked(&raw2, 100), b"");
    }

    #[test]
    fn absolute_redirect_repairs_concatenated_locations() {
        assert_eq!(
            absolute_redirect(
                "https://edns.ip-api.com/json",
                "https://abc.edns.ip-api.com/json"
            ),
            "https://abc.edns.ip-api.com/json"
        );
        assert_eq!(
            absolute_redirect(
                "https://edns.ip-api.com/json",
                "https://abc.edns.ip-api.com/jsonhttps://edns.ip-api.com/json"
            ),
            "https://abc.edns.ip-api.com/json"
        );
        assert_eq!(
            absolute_redirect("https://example.com/a/b", "/next"),
            "https://example.com/next"
        );
        assert_eq!(
            absolute_redirect("https://example.com/a", "//cdn.example.com/x"),
            "https://cdn.example.com/x"
        );
    }

    #[test]
    fn dns_packet_encoder_builds_standard_qname() {
        let mut out = Vec::new();
        encode_dns_name("weir-abc.example.com", &mut out);
        assert_eq!(
            out,
            vec![
                8, b'w', b'e', b'i', b'r', b'-', b'a', b'b', b'c', 7, b'e', b'x', b'a', b'm', b'p',
                b'l', b'e', 3, b'c', b'o', b'm', 0
            ]
        );
    }

    #[test]
    fn mask_ip_hides_host_but_keeps_prefix_and_is_idempotent() {
        assert_eq!(mask_ip("203.0.113.10"), "203.0.*.*");
        assert_eq!(mask_ip("198.51.100.20"), "198.51.*.*");
        assert_eq!(mask_ip("203.0.*.*"), "203.0.*.*");
        assert_eq!(mask_ip("2001:db8:1:2:3:4:5:6"), "2001:db8:*:*:*:*:*:*");
        assert_eq!(mask_ip("not-an-ip"), "hidden");
    }

    #[test]
    fn mask_ips_in_text_keeps_loopback_and_masks_public_addresses() {
        let raw = "exit 203.0.113.10:34537 via http://127.0.0.1:54134 resolver 198.51.100.53 (198.18.0.2)";
        let masked = mask_ips_in_text(raw);
        assert_eq!(
            masked,
            "exit 203.0.*.*:34537 via http://127.0.0.1:54134 resolver 198.51.*.* (198.18.*.*)"
        );
        assert_eq!(mask_ips_in_text(&masked), masked, "idempotent");
        assert_eq!(
            mask_ips_in_text("ts 2026-12-19 20:00:00 v1.19.35"),
            "ts 2026-12-19 20:00:00 v1.19.35"
        );
    }

    #[test]
    fn mask_ips_in_text_redacts_ipv6_forms_and_keeps_loopback() {
        assert_eq!(
            mask_ips_in_text("v6 2606:4700:4700::1111 done"),
            "v6 2606:4700:*:*:*:*:*:* done"
        );
        assert_eq!(
            mask_ips_in_text("full 2001:db8:1:2:3:4:5:6!"),
            "full 2001:db8:*:*:*:*:*:*!"
        );
        assert_eq!(
            mask_ips_in_text("http://[2001:db8::1]:8080/x"),
            "http://[2001:db8:*:*:*:*:*:*]:8080/x"
        );
        assert_eq!(
            mask_ips_in_text("mapped [::ffff:203.0.113.10]:443 and ::ffff:203.0.113.10"),
            "mapped [::ffff:203.0.*.*]:443 and ::ffff:203.0.*.*"
        );
        assert_eq!(
            mask_ips_in_text("local http://[::1]:7890 and ::1 and [::ffff:127.0.0.1]:1"),
            "local http://[::1]:7890 and ::1 and [::ffff:127.0.0.1]:1"
        );
        assert_eq!(
            mask_ips_in_text("addr 2001:db8::1."),
            "addr 2001:db8:*:*:*:*:*:*."
        );
        for sample in [
            "v6 2606:4700:4700::1111",
            "http://[2001:db8::1]:8080/x",
            "mapped ::ffff:203.0.113.10",
            "local [::1]:7890",
        ] {
            let once = mask_ips_in_text(sample);
            assert_eq!(mask_ips_in_text(&once), once, "idempotent for {sample}");
        }
        assert_eq!(
            mask_ipv6("2001:db8::1".parse().unwrap()),
            "2001:db8:*:*:*:*:*:*"
        );
    }

    #[test]
    fn ssrf_policy_blocks_noncanonical_ipv4_reserved_ranges_and_local_names() {
        for host in [
            "localhost",
            "localhost.",
            "localhost.:8080",
            "foo.local.",
            "printer.local",
            "bar.localhost.",
            "127.0.0.1",
            "127.0.0.1.",
            "127.1",
            "0x7f000001",
            "0X7F000001",
            "2130706433",
            "0177.0.0.1",
            "0x7f.0.0.1",
            "0.1.2.3",
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.254",
            "192.0.0.1",
            "192.0.0.8",
            "240.0.0.1",
            "255.255.255.255",
            "999.999.999.999",
            "256.0.0.1",
            "1.2.3.4.5",
            "foo.123",
            "::1",
            "::",
            "[::1]",
            "fe80::1",
            "fc00::1",
            "[::ffff:127.0.0.1]",
            "::ffff:10.0.0.1",
            "[fec0::1]",
            "fec0::1",
            "bad..example.com",
            ".example.com",
            "example..com",
            "exa\u{0001}mple.com",
            " example.com",
            "exa mple.com",
            "",
            "[",
            "[]",
            "::ffff:127.0.0.1%1",
        ] {
            assert!(static_host_forbidden(host), "must reject {host:?}");
        }
        for host in [
            "1.1.1.1",
            "8.8.8.8",
            "example.com",
            "example.com.",
            "Example.COM.",
            "sub.example.com",
            "2606:4700:4700::1111",
            "[2606:4700:4700::1111]",
        ] {
            assert!(!static_host_forbidden(host), "must accept {host:?}");
        }
    }

    #[test]
    fn noncanonical_ipv4_literals_are_rejected_before_resolution() {
        let started = Instant::now();
        for host in [
            "127.1",
            "0x7f000001",
            "2130706433",
            "0177.0.0.1",
            "bad..example.com",
        ] {
            let deadline = Instant::now() + Duration::from_secs(1);
            let err = resolve_public_first(host, 80, deadline, false, started)
                .expect_err("non-canonical host must be blocked");
            assert_eq!(err.kind, ProbeErrorKind::Protocol, "{host}");
            assert!(err.message.contains("blocked"), "{}", err.message);
        }
        let deadline = Instant::now() + Duration::from_secs(1);
        assert!(resolve_public_first("127.0.0.1", 80, deadline, false, started).is_err());
    }

    #[test]
    fn host_of_strips_scheme_and_path() {
        assert_eq!(
            host_of("https://api.openai.com/v1/models"),
            "api.openai.com"
        );
        assert_eq!(
            host_of("https://api.ipify.org?format=json"),
            "api.ipify.org"
        );
    }

    #[test]
    fn audit_config_ignores_bad_overrides() {
        let dir = std::env::temp_dir().join(format!("weir-audit-cfg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("audit.json"),
            r#"{"dns_echo_url":"javascript:alert(1)","timeout_ms":999999,"cache_ttl_secs":1,"dns_probe_domain":"bad domain!","stun_servers":["stun.example.com:3478"]}"#,
        )
        .unwrap();
        let cfg = load_audit_config(&dir);
        assert_eq!(cfg.dns_echo_url, "https://edns.ip-api.com/json");
        assert_eq!(cfg.timeout_ms, 15_000);
        assert_eq!(cfg.cache_ttl_secs, 30);
        assert_eq!(cfg.dns_probe_domain, "example.com");
        assert_eq!(cfg.stun_servers, vec!["stun.example.com:3478"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ssrf_policy_blocks_non_public_literal_and_local_hosts() {
        for host in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "[::1]",
            "localhost",
            "printer.local",
        ] {
            assert!(static_host_forbidden(host), "{host}");
        }
        assert!(!static_host_forbidden("1.1.1.1"));
        assert!(!static_host_forbidden("example.com"));
        assert!(!static_host_forbidden("2606:4700:4700::1111"));
    }

    #[test]
    fn public_target_resolution_rejects_loopback_unless_test_switch_is_on() {
        let deadline = Instant::now() + Duration::from_secs(1);
        let started = Instant::now();
        assert!(resolve_public_first("127.0.0.1", 80, deadline, false, started).is_err());
        assert!(resolve_public_first("10.0.0.1", 80, deadline, false, started).is_err());
        assert!(resolve_public_first("127.0.0.1", 80, deadline, true, started).is_ok());
        let err = http_get_custom("http://127.0.0.1:9/sub", None, 200, 1024, WEIR_UA)
            .expect_err("loopback subscription fetch must be blocked");
        assert!(
            err.message.contains("non-public") || err.message.contains("blocked"),
            "{}",
            err.message
        );
    }

    #[test]
    fn fake_ip_dns_results_are_classified_but_literal_fake_ip_stays_protocol_blocked() {
        let _guard = test_dns::override_host(
            "fakeip-probe.example.test",
            &["198.18.0.10".parse().unwrap()],
        );
        let started = Instant::now();
        let deadline = started + Duration::from_secs(1);
        let err = resolve_public_first("fakeip-probe.example.test", 80, deadline, false, started)
            .expect_err("fake-ip DNS resolution must stay blocked for direct access");
        assert_eq!(err.kind, ProbeErrorKind::FakeIp);
        let literal = resolve_public_first("198.18.0.1", 80, deadline, false, started)
            .expect_err("literal fake-ip address must stay blocked");
        assert_eq!(literal.kind, ProbeErrorKind::Protocol);
        assert!(static_host_forbidden("198.18.0.1"));
    }

    #[test]
    fn fake_ip_policy_allows_only_domain_resolution_under_audit_tun() {
        let _fake = test_dns::override_host(
            "fakeip-policy.example.test",
            &["198.18.0.42".parse().unwrap()],
        );
        let started = Instant::now();
        let deadline = started + Duration::from_secs(1);
        let strict =
            resolve_public_first("fakeip-policy.example.test", 443, deadline, false, started)
                .expect_err("strict policy must keep rejecting fake-ip resolution");
        assert_eq!(strict.kind, ProbeErrorKind::FakeIp);
        let audit = ProbePolicy::for_audit_takeover("tun");
        assert!(audit.allows_tun_fake_ip());
        assert!(!ProbePolicy::for_audit_takeover("system_proxy").allows_tun_fake_ip());
        assert!(!ProbePolicy::for_audit_takeover("none").allows_tun_fake_ip());
        let resolved = resolve_public_first_with_policy(
            "fakeip-policy.example.test",
            443,
            deadline,
            audit,
            started,
        )
        .expect("audit TUN policy may dial a domain-resolved fake-ip");
        assert_eq!(resolved.ip(), "198.18.0.42".parse::<IpAddr>().unwrap());
        let literal =
            resolve_public_first_with_policy("198.18.0.42", 443, deadline, audit, started)
                .expect_err("literal fake-ip must stay blocked even under audit TUN policy");
        assert_eq!(literal.kind, ProbeErrorKind::Protocol);
        let literal_http = http_probe_with_policy("http://198.18.0.42/", None, 200, 1024, audit)
            .expect_err("literal fake-ip URL must stay blocked");
        assert_eq!(literal_http.kind, ProbeErrorKind::Protocol);
        let _private = test_dns::override_host(
            "private-policy.example.test",
            &["10.0.0.7".parse().unwrap()],
        );
        let private = resolve_public_first_with_policy(
            "private-policy.example.test",
            443,
            deadline,
            audit,
            started,
        )
        .expect_err("private resolution must stay blocked under audit TUN policy");
        assert_eq!(private.kind, ProbeErrorKind::Protocol);
        let _loopback = test_dns::override_host(
            "loopback-policy.example.test",
            &["127.0.0.1".parse().unwrap()],
        );
        let loopback = resolve_public_first_with_policy(
            "loopback-policy.example.test",
            443,
            deadline,
            audit,
            started,
        )
        .expect_err("loopback resolution must stay blocked under audit TUN policy");
        assert_eq!(loopback.kind, ProbeErrorKind::Protocol);
        let non_audit = http_get_custom(
            "http://fakeip-policy.example.test/sub",
            None,
            200,
            1024,
            WEIR_UA,
        )
        .expect_err("non-audit fetch must stay strict for fake-ip domains");
        assert_eq!(non_audit.kind, ProbeErrorKind::FakeIp);
    }

    fn dns_question_bytes(qname: &str) -> Vec<u8> {
        let mut question = Vec::new();
        encode_dns_name(qname, &mut question);
        question.extend_from_slice(&1u16.to_be_bytes());
        question.extend_from_slice(&1u16.to_be_bytes());
        question
    }

    fn dns_reply_header(id: u16, flags: u16, ancount: u16) -> Vec<u8> {
        let mut packet = Vec::new();
        packet.extend_from_slice(&id.to_be_bytes());
        packet.extend_from_slice(&flags.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&ancount.to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes());
        packet
    }

    fn spawn_udp_dns_reply(
        hijack_answer: Option<[u8; 4]>,
    ) -> (SocketAddr, std::thread::JoinHandle<()>) {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let mut query = [0u8; 512];
            let Ok((len, from)) = socket.recv_from(&mut query) else {
                return;
            };
            if len < 12 {
                return;
            }
            let id = [query[0], query[1]];
            let question = &query[12..len];
            let mut reply = Vec::new();
            reply.extend_from_slice(&id);
            match hijack_answer {
                None => {
                    reply.extend_from_slice(&0x8183u16.to_be_bytes());
                    reply.extend_from_slice(&1u16.to_be_bytes());
                    reply.extend_from_slice(&0u16.to_be_bytes());
                }
                Some(_ip) => {
                    reply.extend_from_slice(&0x8180u16.to_be_bytes());
                    reply.extend_from_slice(&1u16.to_be_bytes());
                    reply.extend_from_slice(&1u16.to_be_bytes());
                }
            }
            reply.extend_from_slice(&0u16.to_be_bytes());
            reply.extend_from_slice(&0u16.to_be_bytes());
            reply.extend_from_slice(question);
            if let Some(ip) = hijack_answer {
                reply.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                reply.extend_from_slice(&ip);
            }
            let _ = socket.send_to(&reply, from);
        });
        (addr, handle)
    }

    #[test]
    fn dns_response_parser_requires_nxdomain_and_matching_question() {
        let id = 0x1234;
        let qname = "weir-abcd.example.com";
        let question = dns_question_bytes(qname);
        let mut nxdomain = dns_reply_header(id, 0x8183, 0);
        nxdomain.extend_from_slice(&question);
        let parsed = parse_dns_reply(&nxdomain, id, qname).expect("valid nxdomain");
        assert_eq!(parsed.rcode, 3);
        assert!(parsed.question_matches);
        assert_eq!(parsed.answer_count, 0);
        assert!(parsed.answers.is_empty());

        let mut hijacked = dns_reply_header(id, 0x8180, 1);
        hijacked.extend_from_slice(&question);
        hijacked.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        hijacked.extend_from_slice(&[203, 0, 113, 10]);
        let parsed = parse_dns_reply(&hijacked, id, qname).expect("valid noerror answer");
        assert_eq!(parsed.rcode, 0);
        assert_eq!(parsed.answer_count, 1);
        assert_eq!(parsed.answers, vec!["203.0.113.10".to_string()]);

        let mut other_question = dns_reply_header(id, 0x8183, 0);
        other_question.extend_from_slice(&dns_question_bytes("other.example.com"));
        let parsed = parse_dns_reply(&other_question, id, qname).expect("parseable question");
        assert!(!parsed.question_matches);

        let mut query_not_reply = nxdomain.clone();
        query_not_reply[2] = 0x01;
        assert!(parse_dns_reply(&query_not_reply, id, qname).is_none());
        assert!(parse_dns_reply(&nxdomain, id ^ 1, qname).is_none());
        assert!(parse_dns_reply(&nxdomain[..11], id, qname).is_none());
    }

    #[test]
    fn dns_udp_probe_classifies_nxdomain_hijack_and_source_mismatch() {
        let qname = "weir-abcd.example.com";
        let (addr, handle) = spawn_udp_dns_reply(None);
        let nx = dns_udp_probe_at("127.0.0.1", addr, addr, qname, 1_000);
        handle.join().unwrap();
        assert!(nx.responded);
        assert!(nx.source_matches);
        assert!(nx.question_matches);
        assert_eq!(nx.rcode, Some(3));
        assert_eq!(nx.answer_count, 0);
        assert!(nx.is_expected_nxdomain());

        let (addr, handle) = spawn_udp_dns_reply(Some([203, 0, 113, 10]));
        let hijack = dns_udp_probe_at("127.0.0.1", addr, addr, qname, 1_000);
        handle.join().unwrap();
        assert!(hijack.responded);
        assert_eq!(hijack.rcode, Some(0));
        assert_eq!(hijack.answer_count, 1);
        assert_eq!(hijack.answers, vec!["203.0.113.10".to_string()]);
        assert!(!hijack.is_expected_nxdomain());

        let (addr, handle) = spawn_udp_dns_reply(None);
        let wrong_source = SocketAddr::new(addr.ip(), addr.port().wrapping_add(1).max(1));
        let mismatch = dns_udp_probe_at("127.0.0.1", addr, wrong_source, qname, 1_000);
        handle.join().unwrap();
        assert!(mismatch.responded);
        assert!(!mismatch.source_matches);
        assert!(!mismatch.is_expected_nxdomain());
    }

    #[test]
    fn custom_http_get_rejects_embedded_credentials_without_subscription_policy() {
        let err = http_get_custom(
            "https://user:pass@example.test/sub",
            None,
            300,
            1024,
            WEIR_UA,
        )
        .expect_err("default custom GET must reject embedded credentials");
        assert_eq!(err.kind, ProbeErrorKind::Protocol);
        let mentions_policy = err.message.contains("credentials");
        assert!(
            mentions_policy,
            "default policy error must mention credentials"
        );
    }

    #[test]
    fn strict_http_probe_blocks_non_public_initial_urls() {
        let blocked = [
            "http://127.0.0.1/",
            "http://10.1.2.3/",
            "http://172.16.0.1/",
            "http://192.168.1.1/",
            "http://169.254.169.254/latest/meta-data",
            "http://0.0.0.0/",
            "http://224.0.0.1/",
            "http://255.255.255.255/",
            "http://192.0.2.1/",
            "http://198.51.100.1/",
            "http://203.0.113.1/",
            "http://[::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:10.0.0.1]/",
            "http://[fe80::1]/",
            "http://[2001:db8::1]/",
            "http://localhost:8080/",
            "http://printer.local/",
            "https://user:pass@example.com/",
            "http://example.com:0/",
            "https://",
            "http://example.com\\@127.0.0.1/",
        ];
        let proxy = "http://127.0.0.1:9";
        for (index, url) in blocked.iter().enumerate() {
            let direct = http_probe(url, None, 300, 1024)
                .expect_err("strict probe must reject non-public direct targets");
            assert_eq!(
                direct.kind,
                ProbeErrorKind::Protocol,
                "blocked direct case {index}"
            );
            let via_proxy = http_probe(url, Some(proxy), 300, 1024)
                .expect_err("strict probe must reject non-public proxied targets");
            assert_eq!(
                via_proxy.kind,
                ProbeErrorKind::Protocol,
                "blocked proxy case {index}"
            );
        }
    }

    #[test]
    fn strict_http_probe_blocks_domain_resolving_to_private_address() {
        let _private = test_dns::override_host(
            "private-resolve.example.test",
            &["10.20.30.40".parse().unwrap()],
        );
        let err = http_probe("http://private-resolve.example.test/", None, 500, 1024)
            .expect_err("domain resolving private must be blocked");
        assert_eq!(
            err.kind,
            ProbeErrorKind::Protocol,
            "resolved private must be protocol blocked"
        );
        assert!(
            err.message.contains("not public") || err.message.contains("blocked"),
            "resolved private error must mention public policy"
        );
        let _loopback = test_dns::override_host(
            "loopback-resolve.example.test",
            &["127.0.0.1".parse().unwrap()],
        );
        let err = http_probe("http://loopback-resolve.example.test/", None, 500, 1024)
            .expect_err("domain resolving loopback must be blocked");
        assert_eq!(
            err.kind,
            ProbeErrorKind::Protocol,
            "resolved loopback must be protocol blocked"
        );
    }

    #[test]
    fn proxy_probe_blocks_domain_resolving_to_private_or_loopback_by_default() {
        for (host, address) in [
            ("proxy-private.example.test", "10.20.30.40"),
            ("proxy-loopback.example.test", "127.0.0.1"),
        ] {
            let _guard = test_dns::override_host(host, &[address.parse().unwrap()]);
            let err = http_probe(
                &format!("http://{host}/"),
                Some("http://127.0.0.1:9"),
                500,
                1024,
            )
            .expect_err("proxy path must preflight DNS resolution by default");
            assert_eq!(
                err.kind,
                ProbeErrorKind::Protocol,
                "{host} must be blocked before proxy CONNECT: {}",
                err.message
            );
            assert!(
                err.message.contains("not public") || err.message.contains("blocked"),
                "proxy preflight failure must come from public resolution policy: {}",
                err.message
            );
        }
        let _fake = test_dns::override_host(
            "proxy-fakeip-domain.example.test",
            &["198.18.0.42".parse().unwrap()],
        );
        let err = http_probe(
            "http://proxy-fakeip-domain.example.test/",
            Some("http://127.0.0.1:9"),
            500,
            1024,
        )
        .expect_err("mock proxy is closed");
        assert_eq!(
            err.kind,
            ProbeErrorKind::Proxy,
            "fake-ip domain resolution must stay allowed on proxy path: {}",
            err.message
        );
    }

    #[test]
    fn proxy_redirect_target_blocks_domain_resolving_to_private_or_loopback_by_default() {
        let started = Instant::now();
        let deadline = started + Duration::from_secs(1);
        for (host, address) in [
            ("proxy-redirect-private.example.test", "10.20.30.40"),
            ("proxy-redirect-loopback.example.test", "127.0.0.1"),
        ] {
            let _guard = test_dns::override_host(host, &[address.parse().unwrap()]);
            let location = format!("https://{host}/next");
            let err = resolve_redirect_target(
                "https://example.com/start",
                &location,
                Some("http://127.0.0.1:9"),
                deadline,
                ProbePolicy::STRICT,
                started,
            )
            .expect_err("proxy redirect must preflight DNS resolution by default");
            assert_eq!(
                err.kind,
                ProbeErrorKind::Protocol,
                "{host} redirect must be blocked before proxy CONNECT: {}",
                err.message
            );
        }
        let _fake = test_dns::override_host(
            "proxy-redirect-fakeip.example.test",
            &["198.18.0.42".parse().unwrap()],
        );
        let next = resolve_redirect_target(
            "https://example.com/start",
            "https://proxy-redirect-fakeip.example.test/next",
            Some("http://127.0.0.1:9"),
            deadline,
            ProbePolicy::STRICT,
            started,
        )
        .expect("fake-ip domain resolution must stay allowed on proxy redirect");
        assert!(next.contains("proxy-redirect-fakeip.example.test"));
    }

    #[test]
    fn audit_dns_echo_policy_skips_proxy_target_dns_preflight() {
        let _private = test_dns::override_host(
            "audit-echo-proxy-private.example.test",
            &["10.20.30.40".parse().unwrap()],
        );
        let policy = ProbePolicy::for_audit_dns_echo("none");
        assert!(policy.skips_local_dns_on_proxy());
        assert!(!ProbePolicy::STRICT.skips_local_dns_on_proxy());
        assert!(!ProbePolicy::for_audit_takeover("none").skips_local_dns_on_proxy());
        let err = http_probe_with_policy(
            "http://audit-echo-proxy-private.example.test/json",
            Some("http://127.0.0.1:9"),
            500,
            1024,
            policy,
        )
        .expect_err("mock proxy is closed");
        assert_eq!(
            err.kind,
            ProbeErrorKind::Proxy,
            "audit echo policy must skip local DNS preflight: {}",
            err.message
        );
        assert!(!err.message.contains("not public"));
        let started = Instant::now();
        let deadline = started + Duration::from_secs(1);
        let next = resolve_redirect_target(
            "https://example.com/start",
            "https://audit-echo-proxy-private.example.test/next",
            Some("http://127.0.0.1:9"),
            deadline,
            policy,
            started,
        )
        .expect("audit echo redirect target must not pre-resolve locally");
        assert!(next.contains("audit-echo-proxy-private.example.test"));
    }

    #[test]
    fn proxy_probe_still_blocks_literal_private_and_fake_ip_targets() {
        for target in [
            "http://10.20.30.40/",
            "http://127.0.0.1/",
            "http://198.18.0.10/",
            "http://198.19.255.1/",
            "http://localhost/",
            "http://printer.local/",
        ] {
            let err = http_probe(target, Some("http://127.0.0.1:9"), 300, 1024)
                .expect_err("non-public literal/local host must stay blocked on proxy path");
            assert_eq!(err.kind, ProbeErrorKind::Protocol, "{target}");
        }
    }

    #[test]
    fn http_probe_blocks_redirect_to_non_public_targets() {
        for location in [
            "http://10.0.0.1/internal",
            "http://169.254.169.254/latest/meta-data",
            "http://192.168.1.1/admin",
        ] {
            let response = format!(
                "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let (port, handle) = spawn_single_response(Duration::ZERO, response.into_bytes());
            let url = format!("http://127.0.0.1:{port}/start");
            let err = http_probe_for_test(&url, None, 1_000, 1024)
                .expect_err("redirect to private target must be blocked");
            handle.join().unwrap();
            assert_eq!(err.kind, ProbeErrorKind::Protocol);
            assert!(err.message.contains("blocked"), "redirect must be blocked");
        }
    }

    #[test]
    fn redirect_target_policy_blocks_loopback_and_private_under_production_policy() {
        let started = Instant::now();
        let deadline = started + Duration::from_secs(1);
        for (index, location) in [
            "http://127.0.0.1:9/secret",
            "http://[::1]:9/secret",
            "http://localhost:9/secret",
            "http://10.0.0.1/secret",
            "http://169.254.169.254/latest/meta-data",
        ]
        .iter()
        .enumerate()
        {
            let err = resolve_redirect_target(
                "http://example.com/start",
                location,
                None,
                deadline,
                ProbePolicy::STRICT,
                started,
            )
            .expect_err("production redirect policy must block non-public targets");
            assert_eq!(
                err.kind,
                ProbeErrorKind::Protocol,
                "redirect policy case {index}"
            );
        }
    }

    #[test]
    fn redirect_transition_rejects_downgrade_and_unsupported_schemes() {
        let started = Instant::now();
        let deadline = started + Duration::from_secs(1);
        let err = check_redirect_transition(
            "https://example.com/start",
            "http://example.com/next",
            started,
        )
        .expect_err("https to http downgrade must be rejected");
        assert_eq!(err.kind, ProbeErrorKind::Protocol);
        assert!(
            err.message.contains("https to http"),
            "downgrade error must be explicit"
        );
        let err = resolve_redirect_target(
            "https://example.com/start",
            "http://example.com/next",
            None,
            deadline,
            ProbePolicy::STRICT,
            started,
        )
        .expect_err("redirect target must reject https downgrade");
        assert_eq!(err.kind, ProbeErrorKind::Protocol);

        let err = check_redirect_transition(
            "https://example.com/start",
            "ftp://example.com/next",
            started,
        )
        .expect_err("unsupported redirect scheme must be rejected");
        assert_eq!(err.kind, ProbeErrorKind::Protocol);
        assert!(
            err.message.contains("unsupported redirect scheme"),
            "unsupported scheme error must be explicit"
        );
        assert!(
            check_redirect_transition("http://example.com/a", "https://example.com/b", started)
                .is_ok(),
            "upgrade redirect must be allowed"
        );
        assert!(
            check_redirect_transition("https://example.com/a", "https://example.com/b", started)
                .is_ok(),
            "same-scheme https redirect must be allowed"
        );
        assert_eq!(
            absolute_redirect("https://example.com/a", "ftp://example.com/b"),
            "ftp://example.com/b"
        );
        assert_eq!(
            absolute_redirect("https://example.com/a", "javascript:alert(1)"),
            "javascript:alert(1)"
        );
    }

    #[test]
    fn http_probe_keeps_one_deadline_across_redirect_hops() {
        let stop = Arc::new(AtomicBool::new(false));
        let ok_response =
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec();
        let (ok_port, ok_handle) = spawn_optional_response(stop.clone(), ok_response);
        let redirect = format!(
            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{ok_port}/final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let (redirect_port, redirect_handle) =
            spawn_single_response(Duration::from_millis(550), redirect.into_bytes());
        let url = format!("http://127.0.0.1:{redirect_port}/start");
        let started = Instant::now();
        let err = http_probe_for_test(&url, None, 600, 1024)
            .expect_err("shared deadline must expire across redirect hops");
        let elapsed = started.elapsed();
        stop.store(true, Ordering::Relaxed);
        redirect_handle.join().unwrap();
        ok_handle.join().unwrap();
        assert_eq!(err.kind, ProbeErrorKind::Timeout);
        assert!(
            elapsed < Duration::from_secs(2),
            "shared deadline must not wait for a fresh per-hop timeout"
        );
    }

    #[test]
    fn http_probe_enforces_deadline_during_read_stage() {
        let (port, handle) = spawn_stalled_server();
        let url = format!("http://127.0.0.1:{port}/stall");
        let started = Instant::now();
        let err = http_probe_for_test(&url, None, 150, 1024)
            .expect_err("read stage must honor the shared deadline");
        assert_eq!(err.kind, ProbeErrorKind::Timeout);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "read deadline must not hang"
        );
        handle.join().unwrap();
    }

    #[test]
    fn strict_http_probe_blocks_loopback_while_test_helper_reaches_local_mock() {
        let response =
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec();
        let (port, handle) = spawn_single_response(Duration::ZERO, response);
        let url = format!("http://127.0.0.1:{port}/local");
        let blocked = http_probe(&url, None, 800, 1024)
            .expect_err("production probe must block loopback targets");
        assert_eq!(blocked.kind, ProbeErrorKind::Protocol);
        assert!(
            blocked.message.contains("blocked"),
            "loopback block must be explicit"
        );
        let ok = http_probe_for_test(&url, None, 800, 1024)
            .expect("test-only helper must allow loopback mock");
        handle.join().unwrap();
        assert_eq!(ok.status, 200);
        assert_eq!(ok.body, "ok");
    }

    #[test]
    fn public_http_urls_pass_strict_validation_without_network() {
        let started = Instant::now();
        for (index, url) in [
            "https://api.openai.com/v1/models",
            "https://www.gstatic.com/generate_204",
            "https://api.ipify.org?format=json",
            "http://example.com/",
            "https://1.1.1.1/sub",
            "https://[2606:4700:4700::1111]/",
        ]
        .iter()
        .enumerate()
        {
            assert!(
                validate_public_http_url(url, false, started).is_ok(),
                "public url case {index} must validate"
            );
        }
        for (index, url) in [
            "https://localhost/",
            "http://127.0.0.1/",
            "http://10.0.0.1/",
            "http://169.254.169.254/",
            "http://[::1]/",
            "http://printer.local/",
            "https://user:pass@example.com/",
        ]
        .iter()
        .enumerate()
        {
            assert!(
                validate_public_http_url(url, false, started).is_err(),
                "blocked url case {index} must reject"
            );
        }
    }

    #[test]
    fn audit_reports_are_pruned_to_bounded_count() {
        let root = std::env::temp_dir().join(format!(
            "weir-report-prune-{}-{}",
            std::process::id(),
            super::stamp_compact()
        ));
        let audit = root.join("audit");
        std::fs::create_dir_all(&audit).unwrap();
        for index in 0..25 {
            std::fs::write(audit.join(format!("weir-audit-{index:02}.json")), b"{}").unwrap();
        }
        super::prune_reports(&audit, "weir-audit-", 20);
        let remaining = std::fs::read_dir(&audit).unwrap().count();
        assert_eq!(remaining, 20);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn valid_http_url_rejects_malformed_and_non_public_values() {
        for (index, value) in [
            "",
            "https://",
            "http://",
            "https:///x",
            "not a url",
            "ftp://example.com/",
            "https://127.0.0.1/",
            "http://10.0.0.1/",
            "http://172.16.0.1/",
            "http://192.168.1.1/",
            "http://169.254.169.254/latest/meta-data",
            "http://[::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[fe80::1]/",
            "http://localhost:8080/",
            "http://printer.local/",
            "https://user:pass@example.com/",
            "https://example.com:0/",
            "https://example.com:99999/",
            "http://example.com\\@127.0.0.1/",
        ]
        .iter()
        .enumerate()
        {
            assert!(!valid_http_url(value), "invalid audit url case {index}");
        }
    }

    #[test]
    fn valid_http_url_accepts_defaults_and_public_https_urls() {
        let defaults = AuditConfig::default();
        let mut urls = vec![defaults.dns_echo_url.clone()];
        urls.extend(defaults.ip_echo_urls);
        urls.extend(defaults.geo_urls);
        urls.extend(defaults.domestic_urls);
        urls.extend(defaults.overseas_urls);
        urls.extend(defaults.ai_urls);
        for (index, url) in urls.iter().enumerate() {
            assert!(
                valid_http_url(url),
                "default audit url case {index} must be valid"
            );
        }
        for (index, url) in [
            "https://api.openai.com/v1/models",
            "http://example.com/health",
            "https://1.1.1.1/sub",
            "https://[2606:4700:4700::1111]/",
        ]
        .iter()
        .enumerate()
        {
            assert!(
                valid_http_url(url),
                "public audit url case {index} must be valid"
            );
        }
    }

    #[test]
    fn audit_config_falls_back_when_url_overrides_are_non_public() {
        let dir = std::env::temp_dir().join(format!("weir-audit-cfg-urls-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("audit.json"),
            r#"{"dns_echo_url":"http://127.0.0.1:8080/echo","ip_echo_urls":["http://10.0.0.1/ip"],"geo_urls":["http://169.254.169.254/geo"],"domestic_urls":["http://localhost/"],"overseas_urls":["https://"],"ai_urls":["https://api.openai.com/v1/models","http://192.168.1.1/ai"]}"#,
        )
        .unwrap();
        let cfg = load_audit_config(&dir);
        let defaults = AuditConfig::default();
        assert_eq!(cfg.dns_echo_url, defaults.dns_echo_url);
        assert_eq!(cfg.ip_echo_urls, defaults.ip_echo_urls);
        assert_eq!(cfg.geo_urls, defaults.geo_urls);
        assert_eq!(cfg.domestic_urls, defaults.domestic_urls);
        assert_eq!(cfg.overseas_urls, defaults.overseas_urls);
        assert_eq!(cfg.ai_urls, vec!["https://api.openai.com/v1/models"]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
