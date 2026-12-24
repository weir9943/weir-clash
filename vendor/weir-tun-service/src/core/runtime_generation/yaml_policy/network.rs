//! Public HTTP(S) URL and relative provider path policy for the server-side
//! runtime configuration gate.

use super::super::assets::{destination_key, validate_destination};
use super::reject;
use super::{PROVIDER_PATH_INVALID, PROVIDER_URL_INVALID};
use crate::core::auth::ServiceError;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use url::{Host, Url};

const MAX_PROVIDER_PATH_BYTES: usize = 160;
const MAX_PROVIDER_PATH_SEGMENT_BYTES: usize = 64;
const MAX_PROVIDER_URL_BYTES: usize = 4096;

pub(super) fn validate_provider_url(raw: &str) -> Result<(), ServiceError> {
    let invalid = || reject(PROVIDER_URL_INVALID);
    if raw.is_empty() || raw.len() > MAX_PROVIDER_URL_BYTES {
        return Err(invalid());
    }
    if raw.chars().any(|ch| ch.is_whitespace() || ch.is_control()) || raw.contains('\\') {
        return Err(invalid());
    }
    let url = Url::parse(raw).map_err(|_| invalid())?;
    if !matches!(url.scheme(), "http" | "https") || url.port() == Some(0) {
        return Err(invalid());
    }
    let Some(host) = url.host() else {
        return Err(invalid());
    };
    let forbidden = match host {
        Host::Ipv4(ip) => ipv4_forbidden(ip),
        Host::Ipv6(ip) => ipv6_forbidden(ip),
        Host::Domain(domain) => domain_forbidden(domain),
    };
    if forbidden {
        return Err(invalid());
    }
    Ok(())
}

fn ipv4_forbidden(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || a == 0
        || (a == 100 && (64..=127).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 192 && b == 88 && c == 99)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 240
}

fn ipv6_forbidden(ip: Ipv6Addr) -> bool {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return ipv4_forbidden(mapped);
    }
    let segments = ip.segments();
    if segments[..6] == [0, 0, 0, 0, 0, 0] {
        return true;
    }
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return true;
    }
    let first = segments[0];
    if first & 0xfe00 == 0xfc00
        || first & 0xffc0 == 0xfe80
        || first & 0xffc0 == 0xfec0
        || first == 0x2002
    {
        return true;
    }
    if first == 0x0064 && segments[1] == 0xff9b {
        return true;
    }
    if first == 0x0100 && segments[1] == 0 && segments[2] == 0 && segments[3] == 0 {
        return true;
    }
    if first == 0x2001
        && (segments[1] == 0x0db8 || segments[1] == 0x0002 || (segments[1] & 0xfff0) == 0x0010)
    {
        return true;
    }
    if first == 0x3fff && (segments[1] & 0xf000) == 0 {
        return true;
    }
    false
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

fn domain_forbidden(host: &str) -> bool {
    let normalized = host.trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() || normalized.len() > 253 {
        return true;
    }
    if is_ipv4_number_label(normalized.rsplit('.').next().unwrap_or("")) {
        return true;
    }
    if !normalized.contains('.') {
        return true;
    }
    if matches!(
        normalized.as_str(),
        "localhost"
            | "localhost.localdomain"
            | "ip6-localhost"
            | "ip6-loopback"
            | "localhost4"
            | "localhost6"
            | "local"
            | "localdomain"
    ) || normalized.ends_with(".localhost")
        || normalized.ends_with(".local")
        || normalized.ends_with(".localdomain")
    {
        return true;
    }
    for label in normalized.split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return true;
        }
    }
    false
}

pub(super) fn normalize_provider_path(raw: &str) -> Result<String, ServiceError> {
    let invalid = || reject(PROVIDER_PATH_INVALID);
    let path = raw.trim();
    if path.is_empty()
        || path.len() > MAX_PROVIDER_PATH_BYTES
        || path.len() != raw.len()
        || path.starts_with('/')
        || path.contains('\\')
        || path.contains(':')
        || path.contains("//")
        || path.chars().any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(invalid());
    }
    let mut segments = Vec::new();
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".."
            || segment.starts_with('.')
            || segment.ends_with('.')
            || segment.len() > MAX_PROVIDER_PATH_SEGMENT_BYTES
            || !segment
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_'))
        {
            return Err(invalid());
        }
        segments.push(segment);
    }
    if segments.is_empty() {
        return Err(invalid());
    }
    let normalized = segments.join("/");
    if normalized.len() > MAX_PROVIDER_PATH_BYTES {
        return Err(invalid());
    }
    validate_destination(&normalized).map_err(|_| invalid())?;
    let key = destination_key(Path::new(&normalized)).map_err(|_| invalid())?;
    if key != normalized {
        return Err(invalid());
    }
    Ok(normalized)
}
