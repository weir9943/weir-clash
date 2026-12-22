//! Node detail data shared by the supervisor RPC and the shell detail sheet.
//! Sensitive values are carried separately from presentation helpers so the UI
//! can mask them by default and reveal them only for the active sheet session.

use serde::{Deserialize, Serialize};

use crate::weir_text;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeDetail {
    pub name: String,
    pub group: String,
    pub source_file: String,
    pub kind: String,
    /// Public protocol + transport + security combination, e.g. `VLESS · TCP · Reality`.
    pub protocol: String,
    pub tls: String,
    pub alpn: String,
    pub fingerprint: String,
    pub udp: Option<bool>,
    pub server: String,
    pub port: String,
    pub sni: String,
    pub uuid: String,
    pub password: String,
    pub public_key: String,
    pub short_id: String,
}

pub const MASK: &str = "••••••";

fn looks_like_ipv4(host: &str) -> bool {
    let parts: Vec<&str> = host.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|part| {
            !part.is_empty()
                && part.len() <= 3
                && part.chars().all(|ch| ch.is_ascii_digit())
                && part.parse::<u16>().is_ok_and(|octet| octet <= 255)
        })
}

/// Masks the host part of a server address while keeping enough shape for the
/// user to recognize the region without exposing the real endpoint.
pub fn mask_host(host: &str) -> String {
    let host = host.trim();
    if host.is_empty() {
        return "—".to_string();
    }
    if looks_like_ipv4(host) {
        let parts: Vec<&str> = host.split('.').collect();
        return format!("{}.{}.***.***", parts[0], parts[1]);
    }
    if host.contains(':') {
        let groups: Vec<&str> = host.split(':').filter(|part| !part.is_empty()).collect();
        return match groups.as_slice() {
            [first, second, ..] => format!("{first}:{second}:***"),
            [only] => format!("{only}:***"),
            [] => "***".to_string(),
        };
    }
    let labels: Vec<&str> = host.split('.').filter(|label| !label.is_empty()).collect();
    match labels.len() {
        0 => "***".to_string(),
        1 => mask_label(labels[0]),
        2 => format!("{}.{}", mask_label(labels[0]), labels[1]),
        _ => {
            let tail = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
            format!("{}.{tail}", mask_label(labels[0]))
        }
    }
}

fn mask_label(label: &str) -> String {
    if let Some((prefix, _)) = label.split_once('-') {
        let prefix: String = prefix.chars().take(6).collect();
        return format!("{prefix}-***");
    }
    let head: String = label.chars().take(2).collect();
    format!("{head}***")
}

pub fn mask_server(host: &str, port: &str) -> String {
    let masked = mask_host(host);
    let port = port.trim();
    if port.is_empty() {
        masked
    } else {
        format!("{masked}:{port}")
    }
}

pub fn mask_sni(sni: &str) -> String {
    let sni = sni.trim();
    if sni.is_empty() {
        return "—".to_string();
    }
    mask_host(sni)
}

/// Keeps at most four leading/trailing characters of non-trivial secrets so a
/// screenshot or shoulder-surf is never enough to reconstruct a credential.
pub fn mask_secret(value: &str) -> String {
    let value = value.trim();
    if value.is_empty() {
        return "—".to_string();
    }
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= 8 {
        return MASK.to_string();
    }
    let head: String = chars.iter().take(2).collect();
    let tail: String = chars.iter().skip(chars.len() - 2).collect();
    format!("{head}{MASK}{tail}")
}

impl NodeDetail {
    pub fn masked_address(&self) -> String {
        mask_server(&self.server, &self.port)
    }

    pub fn plain_address(&self) -> String {
        let server = self.server.trim();
        let port = self.port.trim();
        if server.is_empty() {
            "—".to_string()
        } else if port.is_empty() {
            server.to_string()
        } else {
            format!("{server}:{port}")
        }
    }

    pub fn display_udp(&self) -> &'static str {
        match self.udp {
            Some(true) => weir_text!("支持", "Supported"),
            Some(false) => weir_text!("不支持", "Unsupported"),
            None => "—",
        }
    }

    /// Redacted summary safe for clipboard and logs: protocol, latency and a
    /// masked address only. Credentials and raw endpoints never appear.
    pub fn redacted_summary(&self, latency_label: &str) -> String {
        format!(
            "{} · {} · {} · {}",
            weir_text!("节点摘要", "Node summary"),
            self.protocol,
            latency_label,
            self.masked_address()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{NodeDetail, mask_host, mask_secret, mask_server, mask_sni};

    fn sample() -> NodeDetail {
        NodeDetail {
            name: "Tokyo 01".into(),
            group: "Proxy".into(),
            source_file: "profile.yaml".into(),
            kind: "vless".into(),
            protocol: "VLESS · TCP · Reality".into(),
            tls: "TLS · Reality".into(),
            alpn: "h2".into(),
            fingerprint: "chrome".into(),
            udp: Some(true),
            server: "203.0.113.42".into(),
            port: "443".into(),
            sni: "edge.tokyo.example.com".into(),
            uuid: "11111111-2222-3333-4444-555555555555".into(),
            password: "top-secret-password".into(),
            public_key: "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_abcd".into(),
            short_id: "abcd1234".into(),
        }
    }

    #[test]
    fn masks_ipv4_ipv6_and_domain_shapes() {
        assert_eq!(mask_server("203.0.113.42", "443"), "203.0.***.***:443");
        assert_eq!(mask_host("203.0.113.42"), "203.0.***.***");
        assert_eq!(
            mask_server("hk-01.example.com", "443"),
            "hk-***.example.com:443"
        );
        assert_eq!(mask_host("edge.tokyo.example.com"), "ed***.example.com");
        assert_eq!(mask_host("example.com"), "ex***.com");
        assert_eq!(mask_host("2001:db8:abcd::1"), "2001:db8:***");
        assert_eq!(mask_host(""), "—");
        assert!(!mask_host("203.0.113.42").contains("113"));
        assert!(!mask_host("hk-01.example.com").contains("01"));
        assert_eq!(
            mask_sni("edge.tokyo.example.com"),
            "ed***.example.com".to_string()
        );
        assert_eq!(mask_sni(""), "—");
    }

    #[test]
    fn masks_credentials_and_never_leaks_them_in_summary() {
        assert_eq!(mask_secret(""), "—");
        assert_eq!(mask_secret("short"), super::MASK);
        assert_eq!(mask_secret("abcd1234"), super::MASK);
        assert_eq!(mask_secret("abcdefghij"), "ab••••••ij");
        let detail = sample();
        let summary = detail.redacted_summary("86 ms");
        assert!(summary.contains("VLESS · TCP · Reality"));
        assert!(summary.contains("86 ms"));
        assert!(summary.contains("203.0.***.***:443"));
        for secret in [
            detail.server.as_str(),
            detail.sni.as_str(),
            detail.uuid.as_str(),
            detail.password.as_str(),
            detail.public_key.as_str(),
            detail.short_id.as_str(),
            "11111111",
            "top-secret",
        ] {
            assert!(
                !summary.contains(secret),
                "redacted summary must hide sensitive input"
            );
        }
        assert!(!mask_secret(&detail.uuid).contains("11111111-2222"));
        assert!(!mask_secret(&detail.password).contains("secret-password"));
    }
}
