//! Pure system-proxy endpoint parsing and ownership classification.
//!
//! The Windows registry layer stays in `sysproxy_guard`; these helpers decide
//! whether the currently enabled proxy belongs to Weir, another client, or a
//! mixed/hand-edited configuration without touching the registry.

use weir_contract::weir_text;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyEndpoint {
    pub protocol: String,
    pub host: String,
    pub port: u16,
}

impl ProxyEndpoint {
    pub fn display(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct ProxyOwnership {
    pub enabled: bool,
    pub owned_by_weir: bool,
    pub external_active: bool,
    pub external_endpoints: Vec<String>,
}

pub fn normalize_host(raw: &str) -> String {
    raw.trim()
        .trim_matches(|ch| ch == '[' || ch == ']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

pub fn host_is_weir_loopback(host: &str) -> bool {
    let host = normalize_host(host);
    host == "127.0.0.1" || host == "localhost"
}

fn parse_host_port(raw: &str) -> Option<(String, u16)> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    let (host, port) = raw.rsplit_once(':')?;
    let port = port.trim().parse::<u16>().ok().filter(|port| *port > 0)?;
    let host = host.trim().trim_matches(|ch| ch == '[' || ch == ']');
    if host.is_empty() {
        return None;
    }
    Some((host.to_string(), port))
}

/// Parses every protocol segment in a Windows `ProxyServer` value.
///
/// Accepts bare `host:port`, per-protocol `http=host:port;https=host:port`
/// and any mixture. Invalid segments are skipped.
pub fn parse_proxy_endpoints(proxy_server: &str) -> Vec<ProxyEndpoint> {
    let trimmed = proxy_server.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for segment in trimmed.split(';') {
        let segment = segment.trim();
        if segment.is_empty() {
            continue;
        }
        let (protocol, endpoint) = match segment.split_once('=') {
            Some((protocol, endpoint)) => (protocol.trim().to_ascii_lowercase(), endpoint.trim()),
            None => (String::new(), segment),
        };
        if let Some((host, port)) = parse_host_port(endpoint) {
            out.push(ProxyEndpoint {
                protocol,
                host,
                port,
            });
        }
    }
    out
}

/// Selects the endpoint used when replaying an original snapshot receipt.
pub fn preferred_endpoint(proxy_server: &str) -> Option<(String, u16)> {
    let endpoints = parse_proxy_endpoints(proxy_server);
    let chosen = endpoints
        .iter()
        .find(|endpoint| endpoint.protocol == "http")
        .or_else(|| endpoints.first())?;
    Some((chosen.host.clone(), chosen.port))
}

fn endpoint_is_weir(endpoint: &ProxyEndpoint, weir_port: u16) -> bool {
    endpoint.port == weir_port && host_is_weir_loopback(&endpoint.host)
}

pub fn endpoint_is_weir_port(proxy_server: &str, weir_port: u16) -> bool {
    let endpoints = parse_proxy_endpoints(proxy_server);
    !endpoints.is_empty()
        && endpoints
            .iter()
            .all(|endpoint| endpoint_is_weir(endpoint, weir_port))
}

/// Classifies the current registry state relative to Weir's listener port.
///
/// Ownership requires `ProxyEnable=1`, no active `AutoConfigURL` PAC, and every
/// parsed endpoint pointing to a Weir loopback port. Any PAC URL, foreign,
/// mixed or malformed enabled value is reported as external so Weir never
/// clears another client's proxy.
pub fn classify_system_proxy(
    proxy_enable: u32,
    proxy_server: Option<&str>,
    auto_config_url: Option<&str>,
    weir_port: u16,
) -> ProxyOwnership {
    let pac = auto_config_url.map(str::trim).filter(|url| !url.is_empty());
    let mut pac_endpoints = Vec::new();
    if let Some(url) = pac {
        pac_endpoints.push(pac_display(url));
    }
    if proxy_enable != 1 {
        return ProxyOwnership {
            enabled: pac.is_some(),
            owned_by_weir: false,
            external_active: pac.is_some(),
            external_endpoints: pac_endpoints,
        };
    }
    let Some(proxy_server) = proxy_server
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return ProxyOwnership {
            enabled: true,
            owned_by_weir: false,
            external_active: true,
            external_endpoints: pac_endpoints,
        };
    };
    let endpoints = parse_proxy_endpoints(proxy_server);
    if endpoints.is_empty() {
        let mut external = vec![proxy_server.to_string()];
        external.extend(pac_endpoints);
        return ProxyOwnership {
            enabled: true,
            owned_by_weir: false,
            external_active: true,
            external_endpoints: external,
        };
    }
    let mut foreign: Vec<String> = endpoints
        .iter()
        .filter(|endpoint| !endpoint_is_weir(endpoint, weir_port))
        .map(ProxyEndpoint::display)
        .collect();
    foreign.extend(pac_endpoints);
    let owned_by_weir = foreign.is_empty();
    ProxyOwnership {
        enabled: true,
        owned_by_weir,
        external_active: !owned_by_weir,
        external_endpoints: foreign,
    }
}

fn pac_display(url: &str) -> String {
    const MAX_PAC_CHARS: usize = 160;
    let mut label = format!("PAC {url}");
    if label.chars().count() > MAX_PAC_CHARS {
        label = label.chars().take(MAX_PAC_CHARS - 1).collect();
        label.push('…');
    }
    label
}

pub fn external_proxy_conflict_message(endpoints: &[String]) -> String {
    let detail = if endpoints.is_empty() {
        String::new()
    } else {
        format!(" ({})", endpoints.join(", "))
    };
    format!(
        weir_text!(
            "检测到其他网络代理正在接管系统代理{}。建议先关闭对方代理后再切换到 Weir，避免互相抢占",
            "Another network proxy is controlling the system proxy{}. Close it before switching to Weir to avoid contention"
        ),
        detail
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_every_protocol_segment_and_ipv6_hosts() {
        let endpoints =
            parse_proxy_endpoints("http=127.0.0.1:7890;https=proxy.example:8443;socks=[::1]:1080");
        assert_eq!(endpoints.len(), 3);
        assert_eq!(endpoints[0].protocol, "http");
        assert_eq!(endpoints[0].display(), "127.0.0.1:7890");
        assert_eq!(endpoints[1].display(), "proxy.example:8443");
        assert_eq!(endpoints[2].display(), "::1:1080");
        assert_eq!(
            preferred_endpoint("https=proxy.example:8443;http=127.0.0.1:7890"),
            Some(("127.0.0.1".to_string(), 7890))
        );
    }

    #[test]
    fn ownership_requires_every_endpoint_to_point_at_weir() {
        let owned = classify_system_proxy(1, Some("127.0.0.1:47890"), None, 47890);
        assert!(owned.enabled && owned.owned_by_weir && !owned.external_active);
        assert!(endpoint_is_weir_port(
            "http=127.0.0.1:47890;https=localhost:47890",
            47890
        ));

        let foreign = classify_system_proxy(1, Some("127.0.0.1:7890"), None, 47890);
        assert!(foreign.enabled && !foreign.owned_by_weir && foreign.external_active);
        assert_eq!(foreign.external_endpoints, vec!["127.0.0.1:7890"]);

        let mixed = classify_system_proxy(
            1,
            Some("http=127.0.0.1:47890;https=10.0.0.2:8443"),
            None,
            47890,
        );
        assert!(!mixed.owned_by_weir && mixed.external_active);
        assert_eq!(mixed.external_endpoints, vec!["10.0.0.2:8443"]);
        assert!(!endpoint_is_weir_port(
            "http=127.0.0.1:47890;https=10.0.0.2:8443",
            47890
        ));
    }

    #[test]
    fn disabled_or_malformed_external_state_is_classified_safely() {
        let off = classify_system_proxy(0, Some("127.0.0.1:7890"), None, 47890);
        assert!(!off.enabled && !off.owned_by_weir && !off.external_active);

        let malformed = classify_system_proxy(1, Some("not-an-endpoint"), None, 47890);
        assert!(malformed.enabled && malformed.external_active);
        assert!(!malformed.owned_by_weir);

        let missing = classify_system_proxy(1, None, None, 47890);
        assert!(missing.enabled && missing.external_active);

        let owned = classify_system_proxy(1, Some("127.0.0.1:47890"), None, 47890);
        assert!(owned.owned_by_weir);
        let message = external_proxy_conflict_message(&["127.0.0.1:7890".to_string()]);
        assert!(message.contains("127.0.0.1:7890"));
        assert!(message.contains("Weir"));
    }

    #[test]
    fn pure_pac_and_coexisting_pac_are_external_conflicts() {
        let pac = classify_system_proxy(0, None, Some("http://pac.example.test/proxy.pac"), 47890);
        assert!(pac.enabled && !pac.owned_by_weir && pac.external_active);
        assert_eq!(pac.external_endpoints.len(), 1);
        assert!(pac.external_endpoints[0].contains("PAC"));
        assert!(
            pac.external_endpoints[0].contains("http://pac.example.test/proxy.pac"),
            "{:?}",
            pac.external_endpoints
        );

        let blank = classify_system_proxy(0, Some("127.0.0.1:7890"), Some("   "), 47890);
        assert!(!blank.enabled && !blank.external_active);

        let coexisting = classify_system_proxy(
            1,
            Some("http=127.0.0.1:7890"),
            Some("http://pac.example.test/proxy.pac"),
            47890,
        );
        assert!(coexisting.enabled && !coexisting.owned_by_weir && coexisting.external_active);
        assert!(
            coexisting
                .external_endpoints
                .iter()
                .any(|item| item == "127.0.0.1:7890")
        );
        assert!(
            coexisting
                .external_endpoints
                .iter()
                .any(|item| item.contains("PAC"))
        );

        let owned_endpoint_with_pac = classify_system_proxy(
            1,
            Some("127.0.0.1:47890"),
            Some("http://pac.example.test/proxy.pac"),
            47890,
        );
        assert!(owned_endpoint_with_pac.external_active);
        assert!(!owned_endpoint_with_pac.owned_by_weir);
        assert!(
            owned_endpoint_with_pac
                .external_endpoints
                .iter()
                .all(|item| item.contains("PAC"))
        );
        let message = external_proxy_conflict_message(&coexisting.external_endpoints);
        assert!(message.contains("PAC"));
        assert!(message.contains("Weir"));
    }
}
