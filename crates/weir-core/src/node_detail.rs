//! Read-only extraction of technical node parameters from the active local
//! profile. Values are returned only through the UI-scoped RPC; nothing raw is
//! ever written to logs.

use serde_json::Value;
use weir_contract::node_detail::NodeDetail;

fn string_at(value: &Value, key: &str) -> String {
    match value.get(key) {
        Some(Value::String(text)) => text.trim().to_string(),
        Some(Value::Number(number)) => number.to_string(),
        Some(Value::Bool(flag)) => flag.to_string(),
        _ => String::new(),
    }
}

fn first_string_at(value: &Value, keys: &[&str]) -> String {
    for key in keys {
        let found = string_at(value, key);
        if !found.is_empty() {
            return found;
        }
    }
    String::new()
}

fn normalize_transport(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ws" | "websocket" => "WS",
        "grpc" => "gRPC",
        "h2" => "H2",
        "http" => "HTTP",
        "quic" => "QUIC",
        "httpupgrade" => "WS",
        "xhttp" | "splithttp" => "XHTTP",
        _ => "TCP",
    }
}

fn alpn_text(value: &Value) -> String {
    match value.get("alpn") {
        Some(Value::Array(items)) => {
            let joined: Vec<String> = items
                .iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(str::to_string)
                .collect();
            if joined.is_empty() {
                "—".to_string()
            } else {
                joined.join(", ")
            }
        }
        Some(Value::String(text)) if !text.trim().is_empty() => text.trim().to_string(),
        _ => "—".to_string(),
    }
}

fn protocol_label(kind: &str, transport: &str, reality: bool, tls: bool) -> String {
    match kind {
        "vless" => {
            let mut label = format!("VLESS · {transport}");
            if reality {
                label.push_str(" · Reality");
            } else if tls {
                label.push_str(" · TLS");
            }
            label
        }
        "vmess" => {
            let mut label = format!("VMess · {transport}");
            if reality {
                label.push_str(" · Reality");
            } else if tls {
                label.push_str(" · TLS");
            }
            label
        }
        "trojan" => format!("Trojan · {transport}"),
        "ss" => "Shadowsocks".to_string(),
        "hysteria2" | "hy2" => "Hysteria2".to_string(),
        "tuic" => "TUIC v5".to_string(),
        "anytls" => "AnyTLS · TLS".to_string(),
        "" => "Proxy".to_string(),
        other => other.to_ascii_uppercase(),
    }
}

fn find_group_in_profile(root: &Value, name: &str) -> String {
    let Some(groups) = root.get("proxy-groups").and_then(Value::as_array) else {
        return String::new();
    };
    for group in groups {
        let group_name = string_at(group, "name");
        let members = group
            .get("proxies")
            .or_else(|| group.get("all"))
            .and_then(Value::as_array);
        if members.is_some_and(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .any(|member| member == name)
        }) {
            return group_name;
        }
    }
    String::new()
}

pub fn detail_from_proxy(proxy: &Value, group: &str, source_file: &str) -> Option<NodeDetail> {
    let name = string_at(proxy, "name");
    if name.is_empty() {
        return None;
    }
    let kind = string_at(proxy, "type").to_ascii_lowercase();
    let server = string_at(proxy, "server");
    let port = string_at(proxy, "port");
    let reality_opts = proxy.get("reality-opts");
    let reality = reality_opts.is_some_and(Value::is_object);
    let tls_flag = proxy.get("tls").and_then(Value::as_bool).unwrap_or(false)
        || reality
        || matches!(
            kind.as_str(),
            "trojan" | "tuic" | "hysteria2" | "hy2" | "anytls"
        );
    let raw_network = string_at(proxy, "network");
    let transport = if !raw_network.is_empty() {
        normalize_transport(&raw_network)
    } else if proxy.get("ws-opts").is_some() {
        "WS"
    } else if proxy.get("grpc-opts").is_some() {
        "gRPC"
    } else if matches!(kind.as_str(), "hysteria2" | "hy2" | "tuic") {
        "QUIC"
    } else {
        "TCP"
    };
    let protocol = if kind == "ss" {
        let cipher = string_at(proxy, "cipher");
        if cipher.starts_with("2022-") {
            "Shadowsocks 2022".to_string()
        } else {
            "Shadowsocks".to_string()
        }
    } else {
        protocol_label(&kind, transport, reality, tls_flag)
    };
    let tls = if reality {
        weir_contract::weir_text!("TLS 1.3 · Reality", "TLS 1.3 · Reality").to_string()
    } else if !tls_flag {
        weir_contract::weir_text!("无 TLS", "No TLS").to_string()
    } else if matches!(kind.as_str(), "tuic" | "hysteria2" | "hy2" | "anytls") {
        "TLS 1.3".to_string()
    } else {
        "TLS".to_string()
    };
    let fingerprint = {
        let explicit = first_string_at(proxy, &["client-fingerprint", "fingerprint"]);
        if !explicit.is_empty() {
            explicit
        } else if reality {
            "chrome".to_string()
        } else {
            "—".to_string()
        }
    };
    let udp = proxy
        .get("udp")
        .and_then(Value::as_bool)
        .or_else(|| matches!(kind.as_str(), "hysteria2" | "hy2" | "tuic").then_some(true));
    let sni = first_string_at(proxy, &["servername", "sni", "peer", "server-name"]);
    let (public_key, short_id) = match reality_opts {
        Some(opts) if opts.is_object() => (
            first_string_at(opts, &["public-key", "publickey"]),
            first_string_at(opts, &["short-id", "shortid"]),
        ),
        _ => (String::new(), String::new()),
    };
    let password = first_string_at(proxy, &["password", "auth"]);
    Some(NodeDetail {
        name,
        group: group.to_string(),
        source_file: source_file.to_string(),
        kind,
        protocol,
        tls,
        alpn: alpn_text(proxy),
        fingerprint,
        udp,
        server,
        port,
        sni,
        uuid: string_at(proxy, "uuid"),
        password,
        public_key,
        short_id,
    })
}

/// Extracts one node from a raw profile document (YAML or JSON).
pub fn lookup_detail(
    profile_text: &str,
    name: &str,
    group: &str,
    source_file: &str,
) -> Result<NodeDetail, String> {
    let profile_text = profile_text
        .strip_prefix('\u{feff}')
        .unwrap_or(profile_text);
    let root: Value = serde_yaml::from_str(profile_text)
        .map_err(|_| "active profile is not valid YAML".to_string())?;
    let proxies = root
        .get("proxies")
        .and_then(Value::as_array)
        .ok_or_else(|| "active profile has no inline proxies".to_string())?;
    let proxy = proxies
        .iter()
        .find(|entry| string_at(entry, "name") == name)
        .ok_or_else(|| "node is not defined in the active profile".to_string())?;
    let resolved_group = if group.trim().is_empty() {
        find_group_in_profile(&root, name)
    } else {
        group.trim().to_string()
    };
    detail_from_proxy(proxy, &resolved_group, source_file)
        .ok_or_else(|| "node entry is incomplete".to_string())
}

#[cfg(test)]
mod tests {
    use super::lookup_detail;

    const PROFILE: &str = r#"
proxies:
  - name: "Tokyo Reality"
    type: vless
    server: 203.0.113.42
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: edge.tokyo.example.com
    client-fingerprint: chrome
    alpn: [h2, http/1.1]
    udp: true
    network: tcp
    reality-opts:
      public-key: AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_abcd
      short-id: abcd1234
  - name: "Trojan WS"
    type: trojan
    server: hk-01.example.com
    port: 8443
    password: top-secret-password
    sni: edge.hk.example.com
    network: ws
    ws-opts:
      path: /ws
      headers:
        Host: cdn.example.com
  - name: "TUIC"
    type: tuic
    server: 198.51.100.7
    port: 443
    uuid: 22222222-3333-4444-5555-666666666666
    password: tuic-pass
    sni: tuic.example.com
    alpn: h3
proxy-groups:
  - name: "Local Nodes"
    type: select
    proxies: ["Tokyo Reality", "Trojan WS", "TUIC"]
"#;

    #[test]
    fn extracts_vless_reality_public_and_sensitive_fields() {
        let detail =
            lookup_detail(PROFILE, "Tokyo Reality", "Local Nodes", "profile.yaml").expect("detail");
        assert_eq!(detail.protocol, "VLESS · TCP · Reality");
        assert_eq!(detail.tls, "TLS 1.3 · Reality");
        assert_eq!(detail.alpn, "h2, http/1.1");
        assert_eq!(detail.fingerprint, "chrome");
        assert_eq!(detail.udp, Some(true));
        assert_eq!(detail.group, "Local Nodes");
        assert_eq!(detail.source_file, "profile.yaml");
        assert_eq!(detail.server, "203.0.113.42");
        assert_eq!(detail.port, "443");
        assert_eq!(detail.sni, "edge.tokyo.example.com");
        assert_eq!(detail.uuid, "11111111-2222-3333-4444-555555555555");
        assert_eq!(
            detail.public_key,
            "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_abcd"
        );
        assert_eq!(detail.short_id, "abcd1234");
    }

    #[test]
    fn extracts_trojan_ws_tuic_and_resolves_group_when_omitted() {
        let trojan =
            lookup_detail(PROFILE, "Trojan WS", "", "local-nodes.json").expect("trojan detail");
        assert_eq!(trojan.protocol, "Trojan · WS");
        assert_eq!(trojan.tls, "TLS");
        assert_eq!(trojan.group, "Local Nodes");
        assert_eq!(trojan.source_file, "local-nodes.json");
        assert_eq!(trojan.password, "top-secret-password");
        assert_eq!(trojan.alpn, "—");
        assert_eq!(trojan.udp, None);

        let tuic = lookup_detail(PROFILE, "TUIC", "Local Nodes", "profile.yaml").expect("tuic");
        assert_eq!(tuic.protocol, "TUIC v5");
        assert_eq!(tuic.tls, "TLS 1.3");
        assert_eq!(tuic.alpn, "h3");
        assert_eq!(tuic.udp, Some(true));
        assert_eq!(tuic.uuid, "22222222-3333-4444-5555-666666666666");
        assert_eq!(tuic.password, "tuic-pass");
        assert!(lookup_detail(PROFILE, "Missing", "", "profile.yaml").is_err());
    }

    #[test]
    fn sanitized_daily_fixture_extracts_nodes_and_masks_credentials() {
        let fixture = include_str!("../tests/fixtures/daily-sanitized.yaml");
        let tuic = lookup_detail(fixture, "TUIC v5 Demo", "PROXY", "profile.yaml")
            .expect("TUIC fixture node");
        assert_eq!(tuic.protocol, "TUIC v5");
        assert_eq!(tuic.tls, "TLS 1.3");
        assert_eq!(tuic.kind, "tuic");
        assert_eq!(tuic.group, "PROXY");
        assert_eq!(tuic.server, "203.0.113.10");
        assert_eq!(tuic.port, "8443");
        assert_eq!(tuic.uuid, "11111111-2222-3333-4444-555555555555");
        assert_eq!(tuic.password, "fixture-tuic-password");
        assert_eq!(tuic.sni, "tuic.example.test");
        let summary = tuic.redacted_summary("42 ms");
        assert!(
            summary.contains("TUIC v5"),
            "redacted summary must include the protocol"
        );
        assert!(
            summary.contains("203.0.***.***:8443"),
            "redacted summary must mask the server address"
        );
        for (idx, secret) in [
            tuic.uuid.as_str(),
            tuic.password.as_str(),
            tuic.sni.as_str(),
            "11111111-2222",
            "fixture-tuic-password",
            "tuic.example.test",
            "203.0.113.10",
        ]
        .iter()
        .enumerate()
        {
            assert!(
                !summary.contains(*secret),
                "unexpected sensitive token at index {idx}"
            );
        }
        assert!(!weir_contract::node_detail::mask_secret(&tuic.uuid).contains("11111111-2222"));
        assert!(
            !weir_contract::node_detail::mask_secret(&tuic.password)
                .contains("fixture-tuic-password")
        );
        assert_eq!(
            weir_contract::node_detail::mask_secret(&tuic.password),
            "fi••••••rd"
        );

        let vless = lookup_detail(fixture, "VLESS Reality Demo", "", "profile.yaml")
            .expect("VLESS fixture node");
        assert_eq!(vless.protocol, "VLESS · TCP · Reality");
        assert_eq!(vless.tls, "TLS 1.3 · Reality");
        assert_eq!(vless.kind, "vless");
        assert_eq!(vless.group, "PROXY");
        assert_eq!(vless.server, "203.0.113.20");
        assert_eq!(vless.port, "443");
        assert_eq!(vless.uuid, "66666666-7777-8888-9999-aaaaaaaaaaaa");
        assert_eq!(
            vless.public_key,
            "SbV9o0m7dY2t4Gq1Xc8pZ3nR6uKjHfEwLaQiTyUvBxM"
        );
        assert_eq!(vless.short_id, "a1b2c3d4");
        assert_eq!(vless.fingerprint, "chrome");
        let summary = vless.redacted_summary("88 ms");
        assert!(
            summary.contains("VLESS · TCP · Reality"),
            "redacted summary must include the protocol"
        );
        assert!(
            summary.contains("203.0.***.***:443"),
            "redacted summary must mask the server address"
        );
        for (idx, secret) in [
            vless.uuid.as_str(),
            vless.public_key.as_str(),
            vless.short_id.as_str(),
            vless.sni.as_str(),
            "66666666-7777",
            "SbV9o0m7dY2t",
            "a1b2c3d4",
            "reality.example.test",
            "203.0.113.20",
        ]
        .iter()
        .enumerate()
        {
            assert!(
                !summary.contains(*secret),
                "unexpected sensitive token at index {idx}"
            );
        }
        assert!(!weir_contract::node_detail::mask_secret(&vless.uuid).contains("66666666-7777"));
        assert!(!weir_contract::node_detail::mask_secret(&vless.public_key).contains("o0m7dY2t"));
    }

    #[test]
    fn lookup_detail_accepts_utf8_bom_profile() {
        let fixture = include_str!("../tests/fixtures/daily-sanitized.yaml");
        let with_bom = format!("\u{feff}{fixture}");
        let tuic = lookup_detail(&with_bom, "TUIC v5 Demo", "PROXY", "profile.yaml")
            .expect("BOM profile node detail");
        assert_eq!(tuic.port, "8443");
        assert_eq!(tuic.uuid, "11111111-2222-3333-4444-555555555555");
    }
}
