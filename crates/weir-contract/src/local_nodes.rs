//! Pure local parsing for subscription URLs, proxy-node URIs, Base64 node
//! lists and Clash/mihomo YAML profiles. No network, no filesystem and no
//! third-party converter is involved; sensitive URI parts never appear in
//! error messages or redacted summaries.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use crate::weir_text;

/// Clipboard/input cap for local node lists. Keeps the JSON-line control RPC
/// comfortably below the supervisor request line limit even after escaping.
pub const LOCAL_IMPORT_MAX_BYTES: usize = 32 * 1024;
/// Raw Clash YAML or subscription document cap shared by clipboard detection,
/// local file import and the subscription cleaner (4 MiB).
pub const LOCAL_DOCUMENT_MAX_BYTES: usize = 4 * 1024 * 1024;
pub const LOCAL_NODES_STORE_FILE: &str = "local-nodes.json";

/// Strict text encoding failures; callers surface a bilingual message without
/// ever falling back to lossy replacement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextDecodeError {
    InvalidUtf8,
    InvalidUtf16,
}

/// Decodes UTF-8 (optional BOM) or UTF-16 LE/BE with BOM strictly. Invalid
/// byte sequences and odd-length UTF-16 payloads are rejected.
pub fn decode_text_bytes(bytes: &[u8]) -> Result<String, TextDecodeError> {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8(bytes[3..].to_vec()).map_err(|_| TextDecodeError::InvalidUtf8);
    }
    if bytes.starts_with(&[0xFF, 0xFE]) {
        return decode_utf16_units(&bytes[2..], u16::from_le_bytes);
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        return decode_utf16_units(&bytes[2..], u16::from_be_bytes);
    }
    String::from_utf8(bytes.to_vec()).map_err(|_| TextDecodeError::InvalidUtf8)
}

fn decode_utf16_units(
    bytes: &[u8],
    to_unit: fn([u8; 2]) -> u16,
) -> Result<String, TextDecodeError> {
    if !bytes.len().is_multiple_of(2) {
        return Err(TextDecodeError::InvalidUtf16);
    }
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| to_unit(*pair))
        .collect();
    String::from_utf16(&units).map_err(|_| TextDecodeError::InvalidUtf16)
}

#[derive(Clone, PartialEq)]
pub enum ImportInput {
    RemoteUrl(String),
    Nodes(Vec<Value>),
    Yaml(String),
}

impl std::fmt::Debug for ImportInput {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RemoteUrl(url) => formatter
                .debug_tuple("RemoteUrl")
                .field(&redacted_remote_host(url))
                .finish(),
            Self::Nodes(nodes) => formatter
                .debug_struct("Nodes")
                .field("count", &nodes.len())
                .field("protocols", &redacted_nodes_summary(nodes))
                .finish(),
            Self::Yaml(text) => formatter
                .debug_struct("Yaml")
                .field("lines", &text.lines().count())
                .finish(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeError {
    UnsupportedScheme,
    MissingServer,
    InvalidPort,
    MissingCredential,
    MissingUuid,
    InvalidBase64,
    InvalidPayload,
}

impl NodeError {
    pub fn message(self) -> &'static str {
        match self {
            Self::UnsupportedScheme => weir_text!("不支持的节点协议", "unsupported node scheme"),
            Self::MissingServer => weir_text!("缺少服务器地址", "missing server address"),
            Self::InvalidPort => weir_text!("端口无效", "invalid port"),
            Self::MissingCredential => weir_text!("缺少认证凭据", "missing credential"),
            Self::MissingUuid => weir_text!("缺少 UUID", "missing UUID"),
            Self::InvalidBase64 => weir_text!("Base64 解码失败", "invalid Base64"),
            Self::InvalidPayload => weir_text!("节点内容无法识别", "unrecognized node payload"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportError {
    Empty,
    TooLarge,
    Unsupported,
    UnsupportedSingBox,
    InvalidNode { line: usize, reason: NodeError },
}

impl ImportError {
    pub fn message(self) -> String {
        match self {
            Self::Empty => weir_text!(
                "剪贴板为空，未发现可导入内容",
                "Clipboard is empty; nothing to import"
            )
            .to_string(),
            Self::TooLarge => weir_text!(
                "内容过大（节点列表上限 32 KiB，订阅/YAML 上限 4 MiB），请精简后重试",
                "Content is too large (node lists are limited to 32 KiB and subscriptions/YAML to 4 MiB); trim it and try again"
            )
            .to_string(),
            Self::Unsupported => weir_text!(
                "无法识别：支持订阅链接、节点 URI（vless、vmess、trojan、ss、hysteria2、tuic、anytls）、Base64 节点列表或 Clash YAML",
                "Unrecognized input: paste a subscription URL, node URIs (vless, vmess, trojan, ss, hysteria2, tuic, anytls), a Base64 node list, or Clash YAML"
            )
            .to_string(),
            Self::UnsupportedSingBox => weir_text!(
                "暂不支持 Sing-box JSON 配置；请转换为 Clash/mihomo YAML 后再导入",
                "Sing-box JSON profiles are not supported; convert to Clash/mihomo YAML before importing"
            )
            .to_string(),
            Self::InvalidNode { line, reason } => format!(
                weir_text!("第 {} 行节点无法解析：{}", "Line {} node could not be parsed: {}"),
                line,
                reason.message()
            ),
        }
    }
}

/// Classifies user input without touching the network. Remote URLs are only
/// validated syntactically; actual fetching stays in the existing L1 path.
pub fn detect_import(raw: &str) -> Result<ImportInput, ImportError> {
    let without_bom = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let trimmed = without_bom.trim();
    if trimmed.is_empty() {
        return Err(ImportError::Empty);
    }
    if trimmed.len() > LOCAL_DOCUMENT_MAX_BYTES {
        return Err(ImportError::TooLarge);
    }
    if let Some(url) = remote_url_candidate(trimmed) {
        return Ok(ImportInput::RemoteUrl(url));
    }
    if looks_like_clash_yaml(trimmed) {
        return Ok(ImportInput::Yaml(trimmed.to_string()));
    }
    if looks_like_singbox_json(trimmed) {
        return Err(ImportError::UnsupportedSingBox);
    }
    if trimmed.len() > LOCAL_IMPORT_MAX_BYTES {
        return Err(ImportError::TooLarge);
    }
    // Keep original line positions for mixed URI blocks.
    if let Some(result) = parse_uri_block(without_bom) {
        return result.map(ImportInput::Nodes);
    }
    if let Some(decoded) = decode_base64_text(trimmed) {
        let decoded_raw = decoded.strip_prefix('\u{feff}').unwrap_or(&decoded);
        let decoded_trimmed = decoded_raw.trim();
        if !decoded_trimmed.is_empty() && decoded_trimmed != trimmed {
            if looks_like_clash_yaml(decoded_trimmed) {
                return Ok(ImportInput::Yaml(decoded_trimmed.to_string()));
            }
            if looks_like_singbox_json(decoded_trimmed) {
                return Err(ImportError::UnsupportedSingBox);
            }
            if let Some(result) = parse_uri_block(decoded_raw) {
                return result.map(ImportInput::Nodes);
            }
        }
    }
    Err(ImportError::Unsupported)
}

pub fn parse_node_uri(uri: &str) -> Result<Value, NodeError> {
    let trimmed = uri.trim();
    let (scheme, rest) = trimmed
        .split_once("://")
        .ok_or(NodeError::UnsupportedScheme)?;
    match scheme.to_ascii_lowercase().as_str() {
        "vless" => parse_vless(rest),
        "vmess" => parse_vmess(rest),
        "trojan" => parse_trojan(rest),
        "ss" => parse_ss(rest),
        "hysteria2" | "hy2" => parse_hysteria2(rest),
        "tuic" => parse_tuic(rest),
        "anytls" => parse_anytls(rest),
        _ => Err(NodeError::UnsupportedScheme),
    }
}

/// Host-only preview for a subscription URL; never includes credentials,
/// path, query or fragment.
pub fn redacted_remote_host(url: &str) -> String {
    let Some((_, rest)) = url.trim().split_once("://") else {
        return String::new();
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit('@').next().unwrap_or("");
    if authority.starts_with('[') {
        return authority
            .split(']')
            .next()
            .map(|host| format!("{host}]"))
            .unwrap_or_default()
            .to_ascii_lowercase();
    }
    authority
        .rsplit_once(':')
        .filter(|(_, port)| !port.is_empty() && port.chars().all(|ch| ch.is_ascii_digit()))
        .map(|(host, _)| host.to_string())
        .unwrap_or_else(|| authority.to_string())
        .to_ascii_lowercase()
}

/// Protocol counts for a fully redacted preview (never names servers or
/// credentials).
pub fn protocol_counts(nodes: &[Value]) -> Vec<(String, usize)> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for node in nodes {
        let kind = node
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("node")
            .to_ascii_lowercase();
        *counts.entry(kind).or_insert(0) += 1;
    }
    counts.into_iter().collect()
}

pub fn redacted_nodes_summary(nodes: &[Value]) -> String {
    protocol_counts(nodes)
        .into_iter()
        .map(|(kind, count)| format!("{kind}×{count}"))
        .collect::<Vec<_>>()
        .join(" · ")
}

/// Merges incoming nodes into the unified self-built list by name; a repeated
/// name replaces the existing node in place while preserving list order.
pub fn merge_local_nodes(existing: &[Value], incoming: &[Value]) -> Vec<Value> {
    let mut merged: Vec<Value> = existing
        .iter()
        .filter(|node| node.is_object())
        .cloned()
        .collect();
    for node in incoming {
        let Some(name) = node.get("name").and_then(Value::as_str) else {
            continue;
        };
        if let Some(slot) = merged
            .iter_mut()
            .find(|current| current.get("name").and_then(Value::as_str) == Some(name))
        {
            *slot = node.clone();
        } else {
            merged.push(node.clone());
        }
    }
    merged
}

pub fn local_profile_group_name() -> &'static str {
    weir_text!("我的自建", "Local Nodes")
}

/// Builds a minimal, complete mihomo profile around the unified node list:
/// one select group, private-network direct rules and a clean neutral DNS
/// template. Serialized as JSON, which is valid YAML for mihomo and the
/// existing cleaning pipeline.
pub fn render_local_profile(nodes: &[Value]) -> String {
    let group = local_profile_group_name();
    let (ordered, members) = ordered_nodes_and_members(nodes);
    let mut rules = vec![
        json!("DOMAIN-SUFFIX,local,DIRECT"),
        json!("IP-CIDR,127.0.0.0/8,DIRECT,no-resolve"),
        json!("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve"),
        json!("IP-CIDR,172.16.0.0/12,DIRECT,no-resolve"),
        json!("IP-CIDR,192.168.0.0/16,DIRECT,no-resolve"),
        json!("IP-CIDR,100.64.0.0/10,DIRECT,no-resolve"),
        json!("IP-CIDR,169.254.0.0/16,DIRECT,no-resolve"),
        json!("IP-CIDR,224.0.0.0/4,DIRECT,no-resolve"),
        json!("IP-CIDR6,::1/128,DIRECT,no-resolve"),
        json!("IP-CIDR6,fc00::/7,DIRECT,no-resolve"),
        json!("IP-CIDR6,fe80::/10,DIRECT,no-resolve"),
    ];
    rules.push(json!(format!("MATCH,{group}")));
    let document = json!({
        "proxies": ordered,
        "proxy-groups": [{
            "name": group,
            "type": "select",
            "proxies": members,
        }],
        "rules": rules,
        "dns": {
            "enable": true,
            "ipv6": false,
            "enhanced-mode": "fake-ip",
            "fake-ip-range": "198.18.0.1/16",
            "default-nameserver": ["1.1.1.1", "8.8.8.8"],
            "nameserver": ["1.1.1.1", "8.8.8.8"],
        },
    });
    serde_json::to_string_pretty(&document).unwrap_or_default()
}

/// Renders parsed node objects as a minimal Clash/mihomo profile with a single
/// `PROXY` select group and `MATCH` rule. Used to convert URI/Base64
/// subscriptions before the regular security cleaner runs.
pub fn render_clash_profile(nodes: &[Value]) -> String {
    let (ordered, members) = ordered_nodes_and_members(nodes);
    let document = json!({
        "proxies": ordered,
        "proxy-groups": [{
            "name": "PROXY",
            "type": "select",
            "proxies": members,
        }],
        "rules": ["MATCH,PROXY"],
    });
    serde_json::to_string_pretty(&document).unwrap_or_default()
}

fn ordered_nodes_and_members(nodes: &[Value]) -> (Vec<Value>, Vec<Value>) {
    let (regular, informational): (Vec<&Value>, Vec<&Value>) = nodes.iter().partition(|node| {
        !node
            .get("name")
            .and_then(Value::as_str)
            .is_some_and(crate::is_informational_node)
    });
    let ordered: Vec<Value> = regular
        .iter()
        .chain(informational.iter())
        .map(|node| (*node).clone())
        .collect();
    let mut members: Vec<Value> = regular
        .iter()
        .filter_map(|node| node.get("name").and_then(Value::as_str))
        .map(|name| json!(name))
        .collect();
    members.push(json!("DIRECT"));
    members.extend(
        informational
            .iter()
            .filter_map(|node| node.get("name").and_then(Value::as_str))
            .map(|name| json!(name)),
    );
    (ordered, members)
}

fn remote_url_candidate(input: &str) -> Option<String> {
    if input.len() > LOCAL_IMPORT_MAX_BYTES
        || input.lines().count() != 1
        || input
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return None;
    }
    let lower = input.to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return None;
    }
    let host = redacted_remote_host(input);
    (!host.is_empty()).then(|| input.to_string())
}

const CLASH_SECTION_KEYS: &[&str] = &[
    "proxies",
    "proxy-providers",
    "proxy-groups",
    "rule-providers",
    "rules",
];

fn is_clash_section_key(key: &str) -> bool {
    CLASH_SECTION_KEYS.contains(&key)
}

/// True when text is a JSON object shaped like a Sing-box profile; used to
/// return an explicit unsupported message instead of a YAML parse error.
pub fn looks_like_singbox_json(text: &str) -> bool {
    let trimmed = text.trim_start_matches('\u{feff}').trim();
    if !trimmed.starts_with('{') {
        return false;
    }
    let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(trimmed)
    else {
        return false;
    };
    let is_array = |key: &str| map.get(key).is_some_and(serde_json::Value::is_array);
    let is_object = |key: &str| map.get(key).is_some_and(serde_json::Value::is_object);
    is_array("outbounds") || (is_array("inbounds") && is_object("route"))
}

/// Conservative Clash/mihomo profile classifier. Only top-level section keys
/// with a plausible YAML shape (or a JSON object with those keys) are
/// recognized; arbitrary prose that merely mentions a key stays unsupported.
pub fn looks_like_clash_yaml(text: &str) -> bool {
    let trimmed = text.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.starts_with('{') {
        return match serde_json::from_str::<serde_json::Value>(trimmed) {
            Ok(serde_json::Value::Object(map)) => map.keys().any(|key| is_clash_section_key(key)),
            _ => false,
        };
    }
    let mut lines = trimmed.lines();
    while let Some(raw_line) = lines.next() {
        let line = raw_line.trim_end();
        let leading = line.trim_start();
        if leading.is_empty()
            || leading.starts_with('#')
            || leading == "---"
            || leading == "..."
            || line.starts_with(' ')
            || line.starts_with('\t')
        {
            continue;
        }
        let Some((raw_key, raw_value)) = line.split_once(':') else {
            continue;
        };
        let key = raw_key.trim().trim_matches(|ch| ch == '"' || ch == '\'');
        if !is_clash_section_key(key) {
            continue;
        }
        let raw_value = raw_value.trim();
        let value = if raw_value.starts_with('#') {
            ""
        } else {
            raw_value.split(" #").next().unwrap_or(raw_value).trim()
        };
        if !value.is_empty() {
            let inline_ok = if key == "rules" {
                value.starts_with('[')
            } else {
                value.starts_with('[') || value.starts_with('{') || value.starts_with('&')
            };
            if inline_ok {
                return true;
            }
            continue;
        }
        // An empty value must be followed by an indented or `- ` block item
        // before the next top-level key; prose paragraphs fail this check.
        let look = lines.clone();
        for raw_candidate in look {
            let candidate = raw_candidate.trim_end();
            let candidate_trimmed = candidate.trim_start();
            if candidate_trimmed.is_empty() || candidate_trimmed.starts_with('#') {
                continue;
            }
            let block_item_ok = if key == "rules" {
                candidate_trimmed.starts_with('-')
            } else {
                candidate_trimmed.starts_with('-') || candidate_trimmed.contains(':')
            };
            let indented = candidate.starts_with(' ') || candidate.starts_with('\t');
            if block_item_ok && (indented || candidate_trimmed.starts_with('-')) {
                return true;
            }
            break;
        }
    }
    false
}

/// Parses a newline-separated node URI list without applying the clipboard
/// size cap. Empty lines and `#` comments are ignored while original 1-based
/// line numbers are preserved in errors.
pub fn parse_node_list(text: &str) -> Result<Vec<Value>, ImportError> {
    let mut entries: Vec<(usize, &str)> = Vec::new();
    for (index, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        entries.push((index + 1, line));
    }
    if entries.is_empty() {
        return Err(ImportError::Unsupported);
    }
    let supported = entries
        .iter()
        .filter(|(_, line)| scheme_of(line).is_some())
        .count();
    if supported == 0 {
        return Err(ImportError::Unsupported);
    }
    if supported != entries.len() {
        let bad_line = entries
            .iter()
            .find(|(_, line)| scheme_of(line).is_none())
            .map(|(line, _)| *line)
            .unwrap_or(1);
        return Err(ImportError::InvalidNode {
            line: bad_line,
            reason: NodeError::UnsupportedScheme,
        });
    }
    let mut nodes = Vec::with_capacity(entries.len());
    for (line_no, line) in entries {
        match parse_node_uri(line) {
            Ok(node) => nodes.push(node),
            Err(reason) => {
                return Err(ImportError::InvalidNode {
                    line: line_no,
                    reason,
                });
            }
        }
    }
    Ok(ensure_unique_names(nodes))
}

fn parse_uri_block(text: &str) -> Option<Result<Vec<Value>, ImportError>> {
    match parse_node_list(text) {
        Ok(nodes) => Some(Ok(nodes)),
        Err(ImportError::Unsupported) => None,
        Err(err) => Some(Err(err)),
    }
}

fn scheme_of(uri: &str) -> Option<&'static str> {
    let (scheme, _) = uri.split_once("://")?;
    match scheme.to_ascii_lowercase().as_str() {
        "vless" => Some("vless"),
        "vmess" => Some("vmess"),
        "trojan" => Some("trojan"),
        "ss" => Some("ss"),
        "hysteria2" | "hy2" => Some("hysteria2"),
        "tuic" => Some("tuic"),
        "anytls" => Some("anytls"),
        _ => None,
    }
}

fn ensure_unique_names(mut nodes: Vec<Value>) -> Vec<Value> {
    let mut used: BTreeMap<String, usize> = BTreeMap::new();
    for (ix, node) in nodes.iter_mut().enumerate() {
        let Some(map) = node.as_object_mut() else {
            continue;
        };
        let kind = map
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("node")
            .to_string();
        let raw_name = map
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let base = clean_node_name(&raw_name, &kind, ix + 1);
        let count = used.entry(base.clone()).or_insert(0);
        *count += 1;
        let name = if *count == 1 {
            base
        } else {
            format!("{base} ({})", *count)
        };
        map.insert("name".to_string(), Value::String(name));
    }
    nodes
}

fn clean_node_name(raw: &str, kind: &str, index: usize) -> String {
    let cleaned: String = raw.chars().filter(|ch| !ch.is_control()).collect();
    let cleaned = cleaned.trim();
    if cleaned.is_empty() {
        return format!("{kind}-{index}");
    }
    let mut chars = cleaned.chars();
    let mut out: String = chars.by_ref().take(80).collect();
    if chars.next().is_some() {
        out.push('…');
    }
    out
}

struct UriParts {
    userinfo: String,
    host: String,
    port: u16,
    ports_override: Option<String>,
    query: Vec<(String, String)>,
    fragment: String,
}

fn split_uri(rest: &str) -> Result<UriParts, NodeError> {
    let (before_fragment, fragment_raw) = rest.split_once('#').unwrap_or((rest, ""));
    let (main, query_raw) = before_fragment
        .split_once('?')
        .unwrap_or((before_fragment, ""));
    let authority = main.split_once('/').map(|(head, _)| head).unwrap_or(main);
    let (userinfo_raw, hostport) = authority.rsplit_once('@').unwrap_or(("", authority));
    let (host, port, ports_override) = parse_host_port(hostport)?;
    Ok(UriParts {
        userinfo: percent_decode(userinfo_raw),
        host,
        port,
        ports_override,
        query: parse_query(query_raw),
        fragment: percent_decode(fragment_raw).trim().to_string(),
    })
}

fn parse_host_port(hostport: &str) -> Result<(String, u16, Option<String>), NodeError> {
    let hostport = hostport.trim().trim_end_matches('/');
    let (host_raw, port_raw) = if let Some(rest) = hostport.strip_prefix('[') {
        let (host, after) = rest.rsplit_once(']').ok_or(NodeError::MissingServer)?;
        let port = after.strip_prefix(':').ok_or(NodeError::InvalidPort)?;
        (host.to_string(), port.to_string())
    } else {
        let (host, port) = hostport.rsplit_once(':').ok_or(NodeError::InvalidPort)?;
        (host.to_string(), port.to_string())
    };
    let host = host_raw.trim().to_string();
    if host.is_empty() || host.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
        return Err(NodeError::MissingServer);
    }
    let port_raw = port_raw.trim().trim_end_matches('/');
    let digits: String = port_raw
        .chars()
        .take_while(|ch| ch.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        return Err(NodeError::InvalidPort);
    }
    let port = digits.parse::<u16>().map_err(|_| NodeError::InvalidPort)?;
    if port == 0 {
        return Err(NodeError::InvalidPort);
    }
    let ports_override =
        (port_raw.contains('-') || port_raw.contains(',') || port_raw.contains(':'))
            .then(|| port_raw.to_string());
    Ok((host, port, ports_override))
}

fn parse_query(raw: &str) -> Vec<(String, String)> {
    raw.split('&')
        .filter(|part| !part.is_empty())
        .filter_map(|part| {
            let (key, value) = part.split_once('=').unwrap_or((part, ""));
            let key = percent_decode(key).trim().to_ascii_lowercase();
            if key.is_empty() {
                None
            } else {
                Some((key, percent_decode(value)))
            }
        })
        .collect()
}

fn qget<'a>(query: &'a [(String, String)], keys: &[&str]) -> Option<&'a str> {
    query
        .iter()
        .find(|(key, _)| keys.iter().any(|wanted| key == wanted))
        .map(|(_, value)| value.trim())
        .filter(|value| !value.is_empty())
}

fn qbool(query: &[(String, String)], keys: &[&str]) -> bool {
    qget(query, keys).is_some_and(|value| {
        matches!(
            value.to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut ix = 0usize;
    while ix < bytes.len() {
        if bytes[ix] == b'%' && ix + 2 < bytes.len() {
            let hi = hex_value(bytes[ix + 1]);
            let lo = hex_value(bytes[ix + 2]);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                out.push((hi << 4) | lo);
                ix += 3;
                continue;
            }
        }
        out.push(bytes[ix]);
        ix += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = input
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    if clean.is_empty() {
        return None;
    }
    let mut vals: Vec<u8> = Vec::with_capacity(clean.len());
    for byte in clean {
        if byte == b'=' {
            continue;
        }
        let val = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        vals.push(val);
    }
    if vals.is_empty() || vals.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(vals.len() * 3 / 4);
    for chunk in vals.chunks(4) {
        match chunk {
            [a, b, c, d] => {
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
                out.push((c << 6) | d);
            }
            [a, b, c] => {
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
            }
            [a, b] => out.push((a << 2) | (b >> 4)),
            _ => {}
        }
    }
    Some(out)
}

fn decode_base64_text(input: &str) -> Option<String> {
    String::from_utf8(decode_base64(input)?).ok()
}

fn alpn_value(query: &[(String, String)]) -> Option<Value> {
    let raw = qget(query, &["alpn"])?;
    let list: Vec<Value> = raw
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(|item| Value::String(item.to_string()))
        .collect();
    (!list.is_empty()).then_some(Value::Array(list))
}

fn apply_transport(
    map: &mut Map<String, Value>,
    query: &[(String, String)],
    default_tcp: bool,
) -> Result<(), NodeError> {
    let network = qget(query, &["type", "network"])
        .map(str::to_ascii_lowercase)
        .unwrap_or_else(|| "tcp".to_string());
    let network = match network.as_str() {
        "tcp" | "raw" => "tcp",
        "ws" | "websocket" => "ws",
        "grpc" => "grpc",
        "h2" => "h2",
        "http" => "http",
        "httpupgrade" => "ws",
        other if !other.is_empty() => other,
        _ => "tcp",
    };
    if !(default_tcp && network == "tcp") {
        map.insert("network".to_string(), json!(network));
    }
    let host = qget(query, &["host"]).unwrap_or("");
    let path = qget(query, &["path"]).unwrap_or("");
    match network {
        "ws" => {
            let mut ws = Map::new();
            ws.insert(
                "path".to_string(),
                json!(if path.is_empty() { "/" } else { path }),
            );
            if !host.is_empty() {
                ws.insert("headers".to_string(), json!({ "Host": host }));
            }
            map.insert("ws-opts".to_string(), Value::Object(ws));
        }
        "grpc" => {
            let service = qget(query, &["servicename", "service_name", "path"])
                .unwrap_or(path)
                .trim_start_matches('/');
            map.insert(
                "grpc-opts".to_string(),
                json!({ "grpc-service-name": service }),
            );
        }
        "h2" if !host.is_empty() || !path.is_empty() => {
            let mut opts = Map::new();
            if !host.is_empty() {
                opts.insert("host".to_string(), json!([host]));
            }
            if !path.is_empty() {
                opts.insert("path".to_string(), json!(path));
            }
            map.insert("h2-opts".to_string(), Value::Object(opts));
        }
        "http" if !host.is_empty() || !path.is_empty() => {
            let mut opts = Map::new();
            if !path.is_empty() {
                opts.insert("path".to_string(), json!([path]));
            }
            if !host.is_empty() {
                opts.insert("headers".to_string(), json!({ "Host": [host] }));
            }
            map.insert("http-opts".to_string(), Value::Object(opts));
        }
        _ => {}
    }
    Ok(())
}

fn apply_tls_common(
    map: &mut Map<String, Value>,
    query: &[(String, String)],
    host: &str,
    default_tls: bool,
) {
    let security = qget(query, &["security"])
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let tls = default_tls || matches!(security.as_str(), "tls" | "reality");
    if tls {
        map.insert("tls".to_string(), json!(true));
    }
    if let Some(sni) = qget(query, &["sni", "peer", "servername"]) {
        map.insert("servername".to_string(), json!(sni));
    } else if tls && !host.is_empty() && security == "reality" {
        map.insert("servername".to_string(), json!(host));
    }
    if let Some(fp) = qget(query, &["fp", "fingerprint"]) {
        map.insert("client-fingerprint".to_string(), json!(fp));
    }
    if let Some(alpn) = alpn_value(query) {
        map.insert("alpn".to_string(), alpn);
    }
    if qbool(query, &["allowinsecure", "insecure", "skip-cert-verify"]) {
        map.insert("skip-cert-verify".to_string(), json!(true));
    }
}

fn parse_vless(rest: &str) -> Result<Value, NodeError> {
    let parts = split_uri(rest)?;
    if parts.userinfo.trim().is_empty() {
        return Err(NodeError::MissingUuid);
    }
    let name = clean_node_name(&parts.fragment, "vless", 1);
    let mut map = Map::new();
    map.insert("name".to_string(), json!(name));
    map.insert("type".to_string(), json!("vless"));
    map.insert("server".to_string(), json!(parts.host));
    map.insert("port".to_string(), json!(parts.port));
    map.insert("uuid".to_string(), json!(parts.userinfo.trim()));
    map.insert("udp".to_string(), json!(true));
    let security = qget(&parts.query, &["security"])
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    apply_tls_common(&mut map, &parts.query, &parts.host, false);
    if security == "reality" {
        if let Some(pbk) = qget(&parts.query, &["pbk", "publickey", "public-key"]) {
            let sid = qget(&parts.query, &["sid", "shortid", "short-id"]).unwrap_or("");
            map.insert(
                "reality-opts".to_string(),
                json!({ "public-key": pbk, "short-id": sid }),
            );
        }
        map.entry("client-fingerprint".to_string())
            .or_insert_with(|| json!("chrome"));
    }
    if let Some(flow) = qget(&parts.query, &["flow"]) {
        map.insert("flow".to_string(), json!(flow));
    }
    if let Some(encoding) = qget(&parts.query, &["packetencoding", "packet-encoding"]) {
        map.insert("packet-encoding".to_string(), json!(encoding));
    }
    apply_transport(&mut map, &parts.query, true)?;
    Ok(Value::Object(map))
}

fn parse_vmess(rest: &str) -> Result<Value, NodeError> {
    let (payload, fragment) = rest.split_once('#').unwrap_or((rest, ""));
    let payload = percent_decode(payload.trim());
    let payload = payload.trim();
    let decoded = decode_base64_text(payload).ok_or(NodeError::InvalidBase64)?;
    let data: Value = serde_json::from_str(&decoded).map_err(|_| NodeError::InvalidPayload)?;
    let field = |key: &str| -> String {
        match data.get(key) {
            Some(Value::String(text)) => text.trim().to_string(),
            Some(Value::Number(number)) => number.to_string(),
            _ => String::new(),
        }
    };
    let server = field("add");
    if server.is_empty() {
        return Err(NodeError::MissingServer);
    }
    let port = field("port")
        .parse::<u16>()
        .ok()
        .filter(|port| *port > 0)
        .ok_or(NodeError::InvalidPort)?;
    let uuid = field("id");
    if uuid.is_empty() {
        return Err(NodeError::MissingUuid);
    }
    let fragment = percent_decode(fragment);
    let preferred_name = field("ps");
    let raw_name = if preferred_name.is_empty() {
        fragment.trim()
    } else {
        preferred_name.as_str()
    };
    let mut map = Map::new();
    map.insert(
        "name".to_string(),
        json!(clean_node_name(raw_name, "vmess", 1)),
    );
    map.insert("type".to_string(), json!("vmess"));
    map.insert("server".to_string(), json!(server));
    map.insert("port".to_string(), json!(port));
    map.insert("uuid".to_string(), json!(uuid));
    map.insert(
        "alterId".to_string(),
        json!(field("aid").parse::<u32>().unwrap_or(0)),
    );
    let cipher = field("scy");
    map.insert(
        "cipher".to_string(),
        json!(if cipher.is_empty() {
            "auto"
        } else {
            cipher.as_str()
        }),
    );
    map.insert("udp".to_string(), json!(true));
    let tls = field("tls").eq_ignore_ascii_case("tls");
    if tls {
        map.insert("tls".to_string(), json!(true));
        let sni = field("sni");
        let host = field("host");
        if !sni.is_empty() {
            map.insert("servername".to_string(), json!(sni));
        } else if !host.is_empty() {
            map.insert("servername".to_string(), json!(host));
        }
        if let Some(alpn) = alpn_value(&[("alpn".to_string(), field("alpn"))]) {
            map.insert("alpn".to_string(), alpn);
        }
    }
    let fp = field("fp");
    if !fp.is_empty() {
        map.insert("client-fingerprint".to_string(), json!(fp));
    }
    let network = field("net").to_ascii_lowercase();
    let network = if network.is_empty() {
        "tcp".to_string()
    } else if network == "websocket" {
        "ws".to_string()
    } else {
        network
    };
    if network != "tcp" {
        map.insert("network".to_string(), json!(network));
    }
    let host = field("host");
    let path = field("path");
    if network == "ws" {
        let mut ws = Map::new();
        ws.insert(
            "path".to_string(),
            json!(if path.is_empty() { "/" } else { path.as_str() }),
        );
        if !host.is_empty() {
            ws.insert("headers".to_string(), json!({ "Host": host }));
        }
        map.insert("ws-opts".to_string(), Value::Object(ws));
    } else if network == "grpc" {
        map.insert(
            "grpc-opts".to_string(),
            json!({ "grpc-service-name": path.trim_start_matches('/') }),
        );
    }
    Ok(Value::Object(map))
}

fn parse_trojan(rest: &str) -> Result<Value, NodeError> {
    let parts = split_uri(rest)?;
    let password = parts.userinfo.trim();
    if password.is_empty() {
        return Err(NodeError::MissingCredential);
    }
    let mut map = Map::new();
    map.insert(
        "name".to_string(),
        json!(clean_node_name(&parts.fragment, "trojan", 1)),
    );
    map.insert("type".to_string(), json!("trojan"));
    map.insert("server".to_string(), json!(parts.host));
    map.insert("port".to_string(), json!(parts.port));
    map.insert("password".to_string(), json!(password));
    map.insert("udp".to_string(), json!(true));
    apply_tls_common(&mut map, &parts.query, &parts.host, true);
    map.remove("servername");
    if let Some(sni) = qget(&parts.query, &["sni", "peer"])
        .map(str::to_string)
        .or_else(|| qget(&parts.query, &["host"]).map(str::to_string))
    {
        map.insert("sni".to_string(), json!(sni));
    }
    apply_transport(&mut map, &parts.query, true)?;
    Ok(Value::Object(map))
}

fn parse_ss(rest: &str) -> Result<Value, NodeError> {
    let (without_fragment, fragment_raw) = rest.split_once('#').unwrap_or((rest, ""));
    let (main, query_raw) = without_fragment
        .split_once('?')
        .unwrap_or((without_fragment, ""));
    let main = main.trim().trim_end_matches('/');
    let (userinfo_raw, hostport_raw) = if let Some((user, host)) = main.rsplit_once('@') {
        (
            user.to_string(),
            host.trim().trim_end_matches('/').to_string(),
        )
    } else {
        let decoded = decode_base64_text(main).ok_or(NodeError::InvalidBase64)?;
        let (user, host) = decoded.rsplit_once('@').ok_or(NodeError::InvalidPayload)?;
        (
            user.to_string(),
            host.trim().trim_end_matches('/').to_string(),
        )
    };
    let (host, port, _) = parse_host_port(&hostport_raw)?;
    let userinfo = percent_decode(&userinfo_raw);
    let credentials = decode_base64_text(&userinfo)
        .filter(|decoded| decoded.contains(':'))
        .unwrap_or(userinfo);
    let (cipher, password) = credentials
        .split_once(':')
        .ok_or(NodeError::MissingCredential)?;
    if cipher.trim().is_empty() || password.trim().is_empty() {
        return Err(NodeError::MissingCredential);
    }
    let query = parse_query(query_raw);
    let fragment = percent_decode(fragment_raw);
    let mut map = Map::new();
    map.insert(
        "name".to_string(),
        json!(clean_node_name(fragment.trim(), "ss", 1)),
    );
    map.insert("type".to_string(), json!("ss"));
    map.insert("server".to_string(), json!(host));
    map.insert("port".to_string(), json!(port));
    map.insert("cipher".to_string(), json!(cipher.trim()));
    map.insert("password".to_string(), json!(password));
    map.insert("udp".to_string(), json!(true));
    if let Some(plugin_raw) = qget(&query, &["plugin"]) {
        apply_ss_plugin(&mut map, plugin_raw);
    }
    Ok(Value::Object(map))
}

fn apply_ss_plugin(map: &mut Map<String, Value>, raw: &str) {
    let mut parts = raw.split(';');
    let name = parts.next().unwrap_or("").trim();
    if name.is_empty() {
        return;
    }
    let mut opts: Map<String, Value> = Map::new();
    for part in parts {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((key, value)) = part.split_once('=') {
            opts.insert(key.trim().to_string(), json!(value.trim()));
        } else {
            opts.insert(part.to_string(), json!(true));
        }
    }
    let lower = name.to_ascii_lowercase();
    let take = |opts: &Map<String, Value>, keys: &[&str]| -> Option<String> {
        keys.iter().find_map(|wanted| {
            opts.iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(wanted))
                .and_then(|(_, value)| value.as_str().map(str::to_string))
        })
    };
    if matches!(lower.as_str(), "obfs-local" | "simple-obfs" | "obfs") {
        let mut mapped = Map::new();
        if let Some(mode) = take(&opts, &["obfs", "mode"]) {
            mapped.insert("mode".to_string(), json!(mode));
        }
        if let Some(host) = take(&opts, &["obfs-host", "host"]) {
            mapped.insert("host".to_string(), json!(host));
        }
        map.insert("plugin".to_string(), json!("obfs"));
        map.insert("plugin-opts".to_string(), Value::Object(mapped));
    } else if lower == "v2ray-plugin" {
        let mut mapped = Map::new();
        mapped.insert("mode".to_string(), json!("websocket"));
        if opts
            .iter()
            .any(|(key, value)| key.eq_ignore_ascii_case("tls") && value == &json!(true))
        {
            mapped.insert("tls".to_string(), json!(true));
        }
        if let Some(host) = take(&opts, &["host"]) {
            mapped.insert("host".to_string(), json!(host));
        }
        if let Some(path) = take(&opts, &["path"]) {
            mapped.insert("path".to_string(), json!(path));
        }
        map.insert("plugin".to_string(), json!("v2ray-plugin"));
        map.insert("plugin-opts".to_string(), Value::Object(mapped));
    } else {
        map.insert("plugin".to_string(), json!(name));
        if !opts.is_empty() {
            map.insert("plugin-opts".to_string(), Value::Object(opts));
        }
    }
}

fn parse_hysteria2(rest: &str) -> Result<Value, NodeError> {
    let parts = split_uri(rest)?;
    let password = parts.userinfo.trim().trim_start_matches(':').to_string();
    let password = if password.is_empty() {
        qget(&parts.query, &["auth", "password"])
            .unwrap_or("")
            .to_string()
    } else {
        password
    };
    if password.is_empty() {
        return Err(NodeError::MissingCredential);
    }
    let mut map = Map::new();
    map.insert(
        "name".to_string(),
        json!(clean_node_name(&parts.fragment, "hysteria2", 1)),
    );
    map.insert("type".to_string(), json!("hysteria2"));
    map.insert("server".to_string(), json!(parts.host));
    map.insert("port".to_string(), json!(parts.port));
    let mut ports = parts.ports_override.clone();
    if let Some(value) = qget(&parts.query, &["ports", "mport"]) {
        ports = Some(value.to_string());
    }
    if let Some(ports) = ports {
        map.insert("ports".to_string(), json!(ports));
    }
    map.insert("password".to_string(), json!(password));
    if let Some(sni) = qget(&parts.query, &["sni", "peer"]) {
        map.insert("sni".to_string(), json!(sni));
    }
    if qbool(
        &parts.query,
        &["insecure", "allowinsecure", "skip-cert-verify"],
    ) {
        map.insert("skip-cert-verify".to_string(), json!(true));
    }
    if let Some(obfs) = qget(&parts.query, &["obfs"]) {
        map.insert("obfs".to_string(), json!(obfs));
        if let Some(password) = qget(
            &parts.query,
            &["obfs-password", "obfs_password", "obfspassword"],
        ) {
            map.insert("obfs-password".to_string(), json!(password));
        }
    }
    if let Some(up) = qget(&parts.query, &["up", "upmbps", "up_mbps"]) {
        map.insert("up".to_string(), json!(up));
    }
    if let Some(down) = qget(&parts.query, &["down", "downmbps", "down_mbps"]) {
        map.insert("down".to_string(), json!(down));
    }
    if let Some(alpn) = alpn_value(&parts.query) {
        map.insert("alpn".to_string(), alpn);
    }
    if let Some(fp) = qget(&parts.query, &["fp", "fingerprint"]) {
        map.insert("fingerprint".to_string(), json!(fp));
    }
    Ok(Value::Object(map))
}

fn parse_tuic(rest: &str) -> Result<Value, NodeError> {
    let parts = split_uri(rest)?;
    let (uuid, password) = parts
        .userinfo
        .split_once(':')
        .ok_or(NodeError::MissingCredential)?;
    let uuid = uuid.trim();
    let password = password.trim();
    if uuid.is_empty() || password.is_empty() {
        return Err(NodeError::MissingCredential);
    }
    let mut map = Map::new();
    map.insert(
        "name".to_string(),
        json!(clean_node_name(&parts.fragment, "tuic", 1)),
    );
    map.insert("type".to_string(), json!("tuic"));
    map.insert("server".to_string(), json!(parts.host));
    map.insert("port".to_string(), json!(parts.port));
    map.insert("uuid".to_string(), json!(uuid));
    map.insert("password".to_string(), json!(password));
    if let Some(sni) = qget(&parts.query, &["sni", "peer"]) {
        map.insert("sni".to_string(), json!(sni));
    }
    if let Some(alpn) = alpn_value(&parts.query) {
        map.insert("alpn".to_string(), alpn);
    }
    if let Some(controller) = qget(
        &parts.query,
        &[
            "congestion_control",
            "congestion-controller",
            "congestioncontrol",
        ],
    ) {
        map.insert("congestion-controller".to_string(), json!(controller));
    }
    if let Some(mode) = qget(&parts.query, &["udp_relay_mode", "udp-relay-mode"]) {
        map.insert("udp-relay-mode".to_string(), json!(mode));
    }
    if qbool(&parts.query, &["reduce_rtt", "reduce-rtt"]) {
        map.insert("reduce-rtt".to_string(), json!(true));
    }
    if qbool(&parts.query, &["disable_sni", "disable-sni"]) {
        map.insert("disable-sni".to_string(), json!(true));
    }
    if qbool(
        &parts.query,
        &["allow_insecure", "allowinsecure", "insecure"],
    ) {
        map.insert("skip-cert-verify".to_string(), json!(true));
    }
    Ok(Value::Object(map))
}

fn parse_anytls(rest: &str) -> Result<Value, NodeError> {
    let parts = split_uri(rest)?;
    let password = parts.userinfo.trim();
    if password.is_empty() {
        return Err(NodeError::MissingCredential);
    }
    let mut map = Map::new();
    map.insert(
        "name".to_string(),
        json!(clean_node_name(&parts.fragment, "anytls", 1)),
    );
    map.insert("type".to_string(), json!("anytls"));
    map.insert("server".to_string(), json!(parts.host));
    map.insert("port".to_string(), json!(parts.port));
    map.insert("password".to_string(), json!(password));
    map.insert("udp".to_string(), json!(true));
    if let Some(sni) = qget(&parts.query, &["sni", "peer"]) {
        map.insert("sni".to_string(), json!(sni));
    }
    if qbool(
        &parts.query,
        &["insecure", "allowinsecure", "skip-cert-verify"],
    ) {
        map.insert("skip-cert-verify".to_string(), json!(true));
    }
    if let Some(fp) = qget(&parts.query, &["fp", "fingerprint", "client-fingerprint"]) {
        map.insert("client-fingerprint".to_string(), json!(fp));
    }
    if let Some(alpn) = alpn_value(&parts.query) {
        map.insert("alpn".to_string(), alpn);
    }
    Ok(Value::Object(map))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{
        ImportError, ImportInput, decode_text_bytes, detect_import, looks_like_clash_yaml,
        looks_like_singbox_json, merge_local_nodes, parse_node_list, parse_node_uri,
        protocol_counts, redacted_nodes_summary, redacted_remote_host, render_clash_profile,
        render_local_profile,
    };
    use crate::weir_text;
    use serde_json::Value;

    fn base64(input: &str) -> String {
        const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let bytes = input.as_bytes();
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b = [
                chunk[0],
                chunk.get(1).copied().unwrap_or(0),
                chunk.get(2).copied().unwrap_or(0),
            ];
            out.push(TABLE[(b[0] >> 2) as usize] as char);
            out.push(TABLE[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(b[2] & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    #[test]
    fn local_parser_supports_all_requested_uri_schemes() {
        let vless = parse_node_uri(
            "vless://11111111-2222-3333-4444-555555555555@example.test:443?security=reality&sni=www.example.test&pbk=pubkey123&sid=abcd&flow=xtls-rprx-vision&fp=chrome&type=tcp#Tokyo%20VLESS",
        )
        .unwrap();
        assert_eq!(vless["type"], "vless");
        assert_eq!(vless["server"], "example.test");
        assert_eq!(vless["port"], 443);
        assert_eq!(vless["reality-opts"]["public-key"], "pubkey123");
        assert_eq!(vless["flow"], "xtls-rprx-vision");
        assert_eq!(vless["name"], "Tokyo VLESS");

        let trojan = parse_node_uri(
            "trojan://p%40ss@example.test:8443?sni=example.test&type=ws&path=%2Fws&host=cdn.example.test#Trojan%20WS",
        )
        .unwrap();
        assert_eq!(trojan["type"], "trojan");
        assert_eq!(trojan["password"], "p@ss");
        assert_eq!(trojan["network"], "ws");
        assert_eq!(trojan["ws-opts"]["path"], "/ws");
        assert_eq!(trojan["ws-opts"]["headers"]["Host"], "cdn.example.test");

        let ss_userinfo = base64("aes-256-gcm:secret-pass");
        let ss = parse_node_uri(&format!(
            "ss://{ss_userinfo}@example.test:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dbing.com#SS%20Node"
        ))
        .unwrap();
        assert_eq!(ss["type"], "ss");
        assert_eq!(ss["cipher"], "aes-256-gcm");
        assert_eq!(ss["password"], "secret-pass");
        assert_eq!(ss["plugin"], "obfs");
        assert_eq!(ss["plugin-opts"]["mode"], "http");

        let hysteria = parse_node_uri(
            "hy2://hy-pass@example.test:443?insecure=1&sni=example.test&obfs=salamander&obfs-password=obfs-pass&up=20&down=100#HY2",
        )
        .unwrap();
        assert_eq!(hysteria["type"], "hysteria2");
        assert_eq!(hysteria["password"], "hy-pass");
        assert_eq!(hysteria["obfs"], "salamander");
        assert_eq!(hysteria["skip-cert-verify"], true);

        let tuic = parse_node_uri(
            "tuic://11111111-2222-3333-4444-555555555555:tuic-pass@example.test:443?sni=example.test&alpn=h3&congestion_control=bbr&udp_relay_mode=native#TUIC",
        )
        .unwrap();
        assert_eq!(tuic["type"], "tuic");
        assert_eq!(tuic["uuid"], "11111111-2222-3333-4444-555555555555");
        assert_eq!(tuic["password"], "tuic-pass");
        assert_eq!(tuic["congestion-controller"], "bbr");
        assert_eq!(tuic["alpn"], serde_json::json!(["h3"]));

        let anytls =
            parse_node_uri("anytls://any-pass@example.test:443?sni=example.test&insecure=1#AnyTLS")
                .unwrap();
        assert_eq!(anytls["type"], "anytls");
        assert_eq!(anytls["password"], "any-pass");
        assert_eq!(anytls["skip-cert-verify"], true);
    }

    #[test]
    fn vmess_base64_json_is_parsed_locally() {
        let payload = serde_json::json!({
            "v": "2",
            "ps": "VMess WS",
            "add": "vmess.example.test",
            "port": "443",
            "id": "11111111-2222-3333-4444-555555555555",
            "aid": "0",
            "scy": "auto",
            "net": "ws",
            "type": "none",
            "host": "cdn.example.test",
            "path": "/vm",
            "tls": "tls",
            "sni": "vmess.example.test"
        });
        let uri = format!("vmess://{}", base64(&payload.to_string()));
        let node = parse_node_uri(&uri).unwrap();
        assert_eq!(node["type"], "vmess");
        assert_eq!(node["server"], "vmess.example.test");
        assert_eq!(node["port"], 443);
        assert_eq!(node["uuid"], "11111111-2222-3333-4444-555555555555");
        assert_eq!(node["network"], "ws");
        assert_eq!(node["tls"], true);
        assert_eq!(node["ws-opts"]["path"], "/vm");
        assert_eq!(node["name"], "VMess WS");
    }

    #[test]
    fn base64_node_lists_and_yaml_are_recognized_without_network() {
        let list = "trojan://secret@a.example.test:443#A\nvless://11111111-2222-3333-4444-555555555555@b.example.test:443#B";
        let wrapped = base64(list);
        match detect_import(&wrapped).unwrap() {
            ImportInput::Nodes(nodes) => {
                assert_eq!(nodes.len(), 2);
                assert_eq!(nodes[0]["name"], "A");
                assert_eq!(nodes[1]["name"], "B");
            }
            _ => panic!("base64 node list not recognized"),
        }
        let yaml =
            "proxies:\n  - { name: A, type: trojan, server: a.test, port: 443, password: p }\n";
        match detect_import(yaml).unwrap() {
            ImportInput::Yaml(text) => assert!(text.contains("proxies:")),
            _ => panic!("yaml not recognized"),
        }
        let url = detect_import("https://sub.example.test/path?token=secret#frag").unwrap();
        match url {
            ImportInput::RemoteUrl(raw) => {
                assert!(
                    raw == "https://sub.example.test/path?token=secret#frag",
                    "remote URL must stay intact after detection"
                );
                assert_eq!(redacted_remote_host(&raw), "sub.example.test");
            }
            _ => panic!("remote URL not recognized"),
        }
    }

    #[test]
    fn large_pasted_yaml_is_accepted_while_oversized_node_lists_are_rejected() {
        let mut yaml = String::from("proxies:\n");
        for index in 0..1200 {
            yaml.push_str(&format!(
                "  - {{ name: node-{index}, type: trojan, server: a.example.test, port: 443, password: p }}\n"
            ));
        }
        assert!(yaml.len() > 32 * 1024);
        assert!(yaml.len() < 8 * 1024 * 1024);
        match detect_import(&yaml).expect("large YAML recognized") {
            ImportInput::Yaml(text) => assert_eq!(text, yaml.trim()),
            _ => panic!("expected YAML"),
        }
        let huge_nodes = format!(
            "trojan://pass@example.test:443#ok\n{}",
            "A".repeat(40 * 1024)
        );
        assert_eq!(detect_import(&huge_nodes), Err(ImportError::TooLarge));
    }

    #[test]
    fn invalid_inputs_report_redacted_errors() {
        assert_eq!(detect_import("   "), Err(ImportError::Empty));
        assert_eq!(
            detect_import("ftp://example.test/x"),
            Err(ImportError::Unsupported)
        );
        let err =
            detect_import("trojan://secret-password@example.test:443#ok\nnot-a-uri").unwrap_err();
        assert!(matches!(err, ImportError::InvalidNode { line: 2, .. }));
        let message = err.message();
        assert!(!message.contains("secret-password"));
        let bad = parse_node_uri("trojan://@example.test:443").unwrap_err();
        assert_eq!(
            bad.message(),
            weir_text!("缺少认证凭据", "missing credential")
        );
    }

    #[test]
    fn merged_local_profile_is_complete_and_redacted_summary_hides_secrets() {
        let first = detect_import(
            "trojan://first-secret@a.example.test:443#Primary\nvless://11111111-2222-3333-4444-555555555555@b.example.test:443#Secondary",
        )
        .unwrap();
        let ImportInput::Nodes(first_nodes) = first else {
            panic!("expected nodes");
        };
        let second = detect_import(
            "trojan://second-secret@a.example.test:8443#Primary\nhy2://third-secret@c.example.test:443#Third",
        )
        .unwrap();
        let ImportInput::Nodes(second_nodes) = second else {
            panic!("expected nodes");
        };
        let merged = merge_local_nodes(&first_nodes, &second_nodes);
        assert_eq!(merged.len(), 3, "same name replaces in place");
        assert_eq!(merged[0]["port"], 8443);
        assert_eq!(merged[2]["type"], "hysteria2");
        assert_eq!(
            protocol_counts(&merged),
            vec![
                ("hysteria2".to_string(), 1),
                ("trojan".to_string(), 1),
                ("vless".to_string(), 1),
            ]
        );
        let summary = redacted_nodes_summary(&merged);
        assert!(summary.contains("trojan×1"));
        for secret in [
            "first-secret",
            "second-secret",
            "third-secret",
            "a.example.test",
            "11111111-2222-3333-4444-555555555555",
        ] {
            assert!(
                !summary.contains(secret),
                "redacted summary must hide sensitive input"
            );
        }
        let profile_text = render_local_profile(&merged);
        let profile: Value = serde_json::from_str(&profile_text).unwrap();
        assert_eq!(profile["proxies"].as_array().unwrap().len(), 3);
        assert_eq!(profile["proxy-groups"][0]["type"], "select");
        assert_eq!(
            profile["proxy-groups"][0]["name"],
            weir_text!("我的自建", "Local Nodes")
        );
        assert_eq!(profile["proxy-groups"][0]["proxies"][3], "DIRECT");
        let rules = profile["rules"].as_array().unwrap();
        assert!(
            rules
                .iter()
                .any(|rule| rule.as_str().is_some_and(|text| text.starts_with("MATCH,")))
        );
        assert_eq!(profile["dns"]["enable"], true);
        assert_eq!(profile["dns"]["enhanced-mode"], "fake-ip");
        assert_eq!(
            profile["dns"]["nameserver"],
            serde_json::json!(["1.1.1.1", "8.8.8.8"])
        );
        assert!(
            !profile["proxy-groups"][0]["name"]
                .as_str()
                .unwrap_or("")
                .is_empty()
        );
    }

    #[test]
    fn provider_only_and_policy_sections_classify_as_clash_yaml() {
        let provider_only = r#"
proxy-providers:
  airport:
    type: http
    url: https://providers.example.test/nodes.yaml
proxy-groups:
  - name: PROXY
    type: select
    use: [airport]
rules:
  - MATCH,PROXY
"#;
        assert!(looks_like_clash_yaml(provider_only));
        match detect_import(provider_only).expect("provider-only YAML recognized") {
            ImportInput::Yaml(text) => assert!(text.contains("proxy-providers:")),
            _ => panic!("expected provider-only YAML"),
        }
        for section in [
            "proxies: []",
            "proxy-providers: {}",
            "proxy-groups:\n  - name: PROXY",
            "rule-providers: {}",
            "rules:\n  - MATCH,DIRECT",
            "rules: [MATCH,DIRECT]",
            "{\"proxy-providers\":{},\"rules\":[\"MATCH,DIRECT\"]}",
        ] {
            assert!(
                looks_like_clash_yaml(section),
                "section must be recognized: {section}"
            );
        }
        for prose in [
            "just some text",
            "the proxies are unavailable today",
            "rules: please be kind",
            "proxies: are not available",
            "{\"message\":\"contains \\\"proxies\\\" in a string\"}",
            "  proxies:\n    are indented prose",
            "proxies:\n  this is just prose",
            "rules:\n  this is just prose",
            "version: 1\nname: demo",
        ] {
            assert!(
                !looks_like_clash_yaml(prose),
                "arbitrary text must not be classified as Clash YAML: {prose}"
            );
        }
    }

    #[test]
    fn singbox_json_reports_explicit_unsupported_message() {
        let singbox = r#"{"log":{"level":"info"},"inbounds":[{"type":"mixed","tag":"mixed"}],"outbounds":[{"type":"vless","tag":"proxy","server":"a.example.test","server_port":443,"uuid":"11111111-2222-3333-4444-555555555555"}],"route":{"rules":[]}}"#;
        assert!(looks_like_singbox_json(singbox));
        let err = detect_import(singbox).unwrap_err();
        assert_eq!(err, ImportError::UnsupportedSingBox);
        let message = err.message();
        assert!(message.contains("Sing-box"), "message must name Sing-box");
        for secret in ["a.example.test", "11111111-2222-3333-4444-555555555555"] {
            assert!(!message.contains(secret), "message must stay redacted");
        }
    }

    #[test]
    fn parse_node_list_preserves_original_raw_line_numbers() {
        let raw = "# header\n\ntrojan://pass@a.example.test:443#A\n\nnot-a-uri\n";
        let err = parse_node_list(raw).unwrap_err();
        assert_eq!(
            err,
            ImportError::InvalidNode {
                line: 5,
                reason: super::NodeError::UnsupportedScheme,
            }
        );
        let raw_second = "# header\nnot-a-uri\ntrojan://pass@a.example.test:443#A\n";
        let err = parse_node_list(raw_second).unwrap_err();
        assert_eq!(
            err,
            ImportError::InvalidNode {
                line: 2,
                reason: super::NodeError::UnsupportedScheme,
            }
        );
        let parsed = parse_node_list("# header\n\ntrojan://pass@a.example.test:443#A\n")
            .expect("node list with comments and blank lines");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0]["name"], "A");
    }

    #[test]
    fn base64_standard_url_safe_and_whitespace_node_lists_are_detected() {
        let payload = "trojan://pass@a.example.test:443#\u{07ff}\u{07ff}\u{07ff}";
        let standard = base64(payload);
        assert!(
            standard.contains('/') || standard.contains('+'),
            "fixture must exercise the standard alphabet tail"
        );
        let url_safe = standard.replace('+', "-").replace('/', "_");
        let wrapped = standard
            .as_bytes()
            .chunks(12)
            .map(|chunk| std::str::from_utf8(chunk).unwrap())
            .collect::<Vec<_>>()
            .join("\n  ");
        for candidate in [standard.as_str(), url_safe.as_str(), wrapped.as_str()] {
            match detect_import(candidate).expect("base64 node list decoded") {
                ImportInput::Nodes(nodes) => {
                    assert_eq!(nodes.len(), 1);
                    assert_eq!(nodes[0]["type"], "trojan");
                }
                _ => panic!("base64 URI list must become nodes"),
            }
        }
    }

    #[test]
    fn strict_text_decoding_accepts_utf8_utf16_bom_and_rejects_lossy_bytes() {
        assert_eq!(decode_text_bytes(b"plain"), Ok("plain".to_string()));
        assert_eq!(
            decode_text_bytes(b"\xEF\xBB\xBFproxies: []"),
            Ok("proxies: []".to_string())
        );
        let mut utf16le = vec![0xFF, 0xFE];
        for unit in "proxies: []".encode_utf16() {
            utf16le.extend_from_slice(&unit.to_le_bytes());
        }
        assert_eq!(decode_text_bytes(&utf16le), Ok("proxies: []".to_string()));
        assert!(decode_text_bytes(&[0xFF, 0xFE, 0x00]).is_err());
        assert!(decode_text_bytes(&[0xFF, 0x00]).is_err());
    }

    #[test]
    fn rendered_clash_profile_is_cleanable_and_keeps_info_rows_last() {
        let nodes = vec![
            json!({"name": "剩余流量：120GB", "type": "trojan", "server": "a.test", "port": 443, "password": "p"}),
            json!({"name": "Tokyo 01", "type": "trojan", "server": "b.test", "port": 443, "password": "p"}),
        ];
        let rendered = render_clash_profile(&nodes);
        let doc: Value = serde_json::from_str(&rendered).expect("profile json");
        assert_eq!(doc["proxies"][0]["name"], "Tokyo 01");
        assert_eq!(doc["proxies"][1]["name"], "剩余流量：120GB");
        assert_eq!(doc["proxy-groups"][0]["name"], "PROXY");
        assert_eq!(doc["proxy-groups"][0]["type"], "select");
        assert_eq!(doc["proxy-groups"][0]["proxies"][0], "Tokyo 01");
        assert_eq!(doc["proxy-groups"][0]["proxies"][1], "DIRECT");
        assert_eq!(doc["proxy-groups"][0]["proxies"][2], "剩余流量：120GB");
        assert_eq!(doc["rules"][0], "MATCH,PROXY");
    }

    #[test]
    fn local_profile_sinks_informational_rows_after_real_nodes() {
        let nodes = vec![
            json!({"name": "官网：任意.快车.com", "type": "trojan", "server": "a.test", "port": 443, "password": "p"}),
            json!({"name": "香港 01", "type": "trojan", "server": "b.test", "port": 443, "password": "p"}),
            json!({"name": "剩余流量：120GB", "type": "trojan", "server": "a.test", "port": 443, "password": "p"}),
            json!({"name": "马来西亚·AWS", "type": "trojan", "server": "c.test", "port": 443, "password": "p"}),
        ];
        let rendered = super::render_local_profile(&nodes);
        let doc: Value = serde_json::from_str(&rendered).expect("profile json");
        let proxies = doc["proxies"].as_array().unwrap();
        assert_eq!(proxies[0]["name"], "香港 01");
        assert_eq!(proxies[1]["name"], "马来西亚·AWS");
        let members = doc["proxy-groups"][0]["proxies"].as_array().unwrap();
        assert_eq!(members[0], "香港 01");
        assert_eq!(members[1], "马来西亚·AWS");
        assert_eq!(members[2], "DIRECT");
        assert_eq!(members[3], "官网：任意.快车.com");
        assert_eq!(members[4], "剩余流量：120GB");
    }
}
