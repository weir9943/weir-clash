use std::collections::{BTreeMap, BTreeSet};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Local};
use serde_json::Value;
use tungstenite::Message;
use tungstenite::client::IntoClientRequest;
use tungstenite::http::HeaderValue;
use weir_contract::{ConnectionSnapshot, DataPlaneSnapshot, ProxyGroupSnapshot, ProxyNodeSnapshot};

use crate::mihomo_api;

const POLL_INTERVAL: Duration = Duration::from_millis(200);
const WS_RETRY: Duration = Duration::from_millis(450);
const WS_RETRY_MAX: Duration = Duration::from_secs(5);
const WS_READ_TIMEOUT: Duration = Duration::from_secs(1);
const WS_PING_INTERVAL: Duration = Duration::from_secs(5);
const WS_IDLE_TIMEOUT: Duration = Duration::from_secs(20);

pub struct DataPlaneCollector {
    shared: Arc<Mutex<DataPlaneSnapshot>>,
    stop: Arc<AtomicBool>,
}

/// Section request used by the light snapshot poller. Revisions allow the
/// supervisor to skip cloning unchanged node/connection tables entirely.
#[derive(Clone, Copy, Debug)]
pub struct DataPlaneQuery {
    pub include_proxies: bool,
    pub include_connections: bool,
    pub proxies_since: Option<u64>,
    pub connections_since: Option<u64>,
}

impl DataPlaneQuery {
    pub fn full() -> Self {
        Self {
            include_proxies: true,
            include_connections: true,
            proxies_since: None,
            connections_since: None,
        }
    }
}

impl DataPlaneCollector {
    pub fn start(api_port: u16, secret: String, profile_path: String) -> Self {
        let shared = Arc::new(Mutex::new(DataPlaneSnapshot {
            profile_path,
            ..Default::default()
        }));
        let stop = Arc::new(AtomicBool::new(false));

        {
            let shared = shared.clone();
            let stop = stop.clone();
            let secret = secret.clone();
            std::thread::Builder::new()
                .name("weir-poll".into())
                .spawn(move || poll_loop(api_port, &secret, shared, stop))
                .ok();
        }
        {
            let shared = shared.clone();
            let stop = stop.clone();
            let secret = secret.clone();
            std::thread::Builder::new()
                .name("weir-ws-traffic".into())
                .spawn(move || ws_traffic_loop(api_port, &secret, shared, stop))
                .ok();
        }
        {
            let shared = shared.clone();
            let stop = stop.clone();
            let secret = secret.clone();
            std::thread::Builder::new()
                .name("weir-ws-connections".into())
                .spawn(move || ws_connections_loop(api_port, &secret, shared, stop))
                .ok();
        }
        Self { shared, stop }
    }

    pub fn snapshot(&self) -> DataPlaneSnapshot {
        self.snapshot_for(&DataPlaneQuery::full())
    }

    /// Clones only the requested heavy sections. Omitted sections are returned
    /// empty with `*_included = false` while revisions and live rates stay
    /// current for the light poller.
    pub fn snapshot_for(&self, query: &DataPlaneQuery) -> DataPlaneSnapshot {
        let guard = self
            .shared
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let include_proxies =
            query.include_proxies && query.proxies_since != Some(guard.nodes_revision);
        let include_connections =
            query.include_connections && query.connections_since != Some(guard.connections_rev);
        DataPlaneSnapshot {
            traffic_down: guard.traffic_down,
            traffic_up: guard.traffic_up,
            connections: if include_connections {
                guard.connections.clone()
            } else {
                Vec::new()
            },
            proxies: if include_proxies {
                guard.proxies.clone()
            } else {
                Vec::new()
            },
            groups: if include_proxies {
                guard.groups.clone()
            } else {
                Vec::new()
            },
            group: if include_proxies {
                guard.group.clone()
            } else {
                String::new()
            },
            profile_path: guard.profile_path.clone(),
            ws_traffic: guard.ws_traffic,
            ws_connections: guard.ws_connections,
            nodes_revision: guard.nodes_revision,
            connections_rev: guard.connections_rev,
            delay_test: guard.delay_test.clone(),
            proxies_included: include_proxies,
            connections_included: include_connections,
        }
    }

    #[cfg(test)]
    fn from_test_state(snapshot: DataPlaneSnapshot) -> Self {
        Self {
            shared: Arc::new(Mutex::new(snapshot)),
            stop: Arc::new(AtomicBool::new(false)),
        }
    }
}

impl Drop for DataPlaneCollector {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn poll_loop(
    api_port: u16,
    secret: &str,
    shared: Arc<Mutex<DataPlaneSnapshot>>,
    stop: Arc<AtomicBool>,
) {
    let mut last_totals: Option<(u64, u64, Instant)> = None;
    while !stop.load(Ordering::Relaxed) {
        let started = Instant::now();
        let mut conns_ok = false;
        if let Ok(value) = mihomo_api::get_connections(api_port, secret) {
            let download_total = value
                .get("downloadTotal")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let upload_total = value
                .get("uploadTotal")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let connections = parse_connections(&value);
            let now = Instant::now();
            let (mut down, mut up) = (0.0f64, 0.0f64);
            if let Some((last_down, last_up, last_at)) = last_totals {
                let elapsed = now.duration_since(last_at).as_secs_f64().max(0.001);
                if download_total >= last_down {
                    down = (download_total - last_down) as f64 / elapsed;
                }
                if upload_total >= last_up {
                    up = (upload_total - last_up) as f64 / elapsed;
                }
            }
            last_totals = Some((download_total, upload_total, now));
            if let Ok(mut guard) = shared.lock() {
                let changed = guard.connections != connections;
                if changed {
                    guard.connections = connections;
                    guard.connections_rev = guard.connections_rev.wrapping_add(1);
                }
                guard.traffic_down = down;
                guard.traffic_up = up;
            }
            conns_ok = true;
        }
        if !conns_ok {
            last_totals = None;
        }

        if let Some((group, proxies, groups)) = collect_proxy_state(api_port, secret)
            && let Ok(mut guard) = shared.lock()
            && (guard.group != group || guard.proxies != proxies || guard.groups != groups)
        {
            guard.group = group;
            guard.proxies = proxies;
            guard.groups = groups;
            guard.nodes_revision = guard.nodes_revision.wrapping_add(1);
        }

        let spent = started.elapsed();
        if spent < POLL_INTERVAL {
            std::thread::sleep(POLL_INTERVAL - spent);
        }
    }
}

fn ws_request(
    api_port: u16,
    secret: &str,
    path: &str,
) -> Result<tungstenite::http::Request<()>, String> {
    let url = format!("ws://127.0.0.1:{api_port}{path}");
    let mut request = url.into_client_request().map_err(|e| e.to_string())?;
    let auth = HeaderValue::from_str(&format!("Bearer {secret}")).map_err(|e| e.to_string())?;
    request.headers_mut().insert("Authorization", auth);
    Ok(request)
}

fn apply_ws_read_timeout(
    socket: &mut tungstenite::WebSocket<tungstenite::stream::MaybeTlsStream<TcpStream>>,
) {
    if let tungstenite::stream::MaybeTlsStream::Plain(tcp) = socket.get_mut() {
        let _ = tcp.set_read_timeout(Some(WS_READ_TIMEOUT));
    }
}

fn ws_backoff_sleep(stop: &AtomicBool, backoff_ms: &mut u64) {
    let step = (*backoff_ms).min(50);
    let mut slept = 0u64;
    while slept < *backoff_ms && !stop.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(step.min(*backoff_ms - slept)));
        slept += step;
    }
    *backoff_ms = (*backoff_ms)
        .saturating_mul(2)
        .min(WS_RETRY_MAX.as_millis() as u64);
}

fn ws_traffic_loop(
    api_port: u16,
    secret: &str,
    shared: Arc<Mutex<DataPlaneSnapshot>>,
    stop: Arc<AtomicBool>,
) {
    let mut backoff_ms = WS_RETRY.as_millis() as u64;
    while !stop.load(Ordering::Relaxed) {
        let socket = ws_request(api_port, secret, "/traffic")
            .and_then(|request| tungstenite::connect(request).map_err(|e| e.to_string()));
        let Ok((mut socket, _)) = socket else {
            mark_ws(&shared, true, false);
            ws_backoff_sleep(&stop, &mut backoff_ms);
            continue;
        };
        apply_ws_read_timeout(&mut socket);
        mark_ws(&shared, true, true);
        let mut last_rx = Instant::now();
        let mut last_ping = Instant::now();
        loop {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            if last_ping.elapsed() >= WS_PING_INTERVAL {
                if socket.send(Message::Ping(Vec::new().into())).is_err() {
                    break;
                }
                last_ping = Instant::now();
            }
            match socket.read() {
                Ok(Message::Text(text)) => {
                    last_rx = Instant::now();
                    backoff_ms = WS_RETRY.as_millis() as u64;
                    if let Ok(value) = serde_json::from_str::<Value>(text.as_str()) {
                        let down = value.get("down").and_then(Value::as_f64).unwrap_or(0.0);
                        let up = value.get("up").and_then(Value::as_f64).unwrap_or(0.0);
                        if let Ok(mut guard) = shared.lock() {
                            // REST delta sampling at 5 Hz keeps the waveform smooth;
                            // the traffic websocket keeps liveness and covers bursts.
                            if guard.traffic_down == 0.0 && guard.traffic_up == 0.0 {
                                guard.traffic_down = down;
                                guard.traffic_up = up;
                            }
                        }
                    }
                }
                Ok(Message::Ping(_)) | Ok(Message::Pong(_)) => {
                    last_rx = Instant::now();
                    last_ping = Instant::now();
                }
                Ok(Message::Close(_)) => break,
                Ok(_) => {
                    last_rx = Instant::now();
                }
                Err(tungstenite::Error::Io(err))
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    if last_rx.elapsed() >= WS_IDLE_TIMEOUT {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        mark_ws(&shared, true, false);
        ws_backoff_sleep(&stop, &mut backoff_ms);
    }
}

fn ws_connections_loop(
    api_port: u16,
    secret: &str,
    shared: Arc<Mutex<DataPlaneSnapshot>>,
    stop: Arc<AtomicBool>,
) {
    let mut backoff_ms = WS_RETRY.as_millis() as u64;
    while !stop.load(Ordering::Relaxed) {
        let socket = ws_request(api_port, secret, "/connections")
            .and_then(|request| tungstenite::connect(request).map_err(|e| e.to_string()));
        let Ok((mut socket, _)) = socket else {
            mark_ws(&shared, false, false);
            ws_backoff_sleep(&stop, &mut backoff_ms);
            continue;
        };
        apply_ws_read_timeout(&mut socket);
        mark_ws(&shared, false, true);
        let mut last_rx = Instant::now();
        let mut last_ping = Instant::now();
        loop {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            if last_ping.elapsed() >= WS_PING_INTERVAL {
                if socket.send(Message::Ping(Vec::new().into())).is_err() {
                    break;
                }
                last_ping = Instant::now();
            }
            match socket.read() {
                Ok(Message::Text(text)) => {
                    last_rx = Instant::now();
                    backoff_ms = WS_RETRY.as_millis() as u64;
                    if let Ok(value) = serde_json::from_str::<Value>(text.as_str()) {
                        let connections = parse_connections(&value);
                        if let Ok(mut guard) = shared.lock()
                            && guard.connections != connections
                        {
                            guard.connections = connections;
                            guard.connections_rev = guard.connections_rev.wrapping_add(1);
                        }
                    }
                }
                Ok(Message::Ping(_)) | Ok(Message::Pong(_)) => {
                    last_rx = Instant::now();
                    last_ping = Instant::now();
                }
                Ok(Message::Close(_)) => break,
                Ok(_) => {
                    last_rx = Instant::now();
                }
                Err(tungstenite::Error::Io(err))
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    if last_rx.elapsed() >= WS_IDLE_TIMEOUT {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        mark_ws(&shared, false, false);
        ws_backoff_sleep(&stop, &mut backoff_ms);
    }
}

fn mark_ws(shared: &Arc<Mutex<DataPlaneSnapshot>>, traffic: bool, state: bool) {
    if let Ok(mut guard) = shared.lock() {
        if traffic {
            guard.ws_traffic = state;
        } else {
            guard.ws_connections = state;
        }
    }
}

fn parse_connections(value: &Value) -> Vec<ConnectionSnapshot> {
    let mut out = Vec::new();
    let Some(items) = value.get("connections").and_then(Value::as_array) else {
        return out;
    };
    let now = Local::now();
    for item in items {
        let id = item
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if id.is_empty() {
            continue;
        }
        let meta = item.get("metadata").cloned().unwrap_or(Value::Null);
        let host = meta
            .get("host")
            .and_then(Value::as_str)
            .filter(|host| !host.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                let ip = meta
                    .get("destinationIP")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let port = meta
                    .get("destinationPort")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if ip.is_empty() {
                    "—".to_string()
                } else if port.is_empty() {
                    ip.to_string()
                } else {
                    format!("{ip}:{port}")
                }
            });
        let process = meta
            .get("processPath")
            .and_then(Value::as_str)
            .filter(|path| !path.is_empty())
            .map(|path| {
                std::path::Path::new(path)
                    .file_name()
                    .map(|name| name.to_string_lossy().to_string())
                    .unwrap_or_else(|| path.to_string())
            })
            .unwrap_or_else(|| "—".to_string());
        let rule = item
            .get("rule")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let payload = item
            .get("rulePayload")
            .and_then(Value::as_str)
            .unwrap_or("");
        let chains = item
            .get("chains")
            .and_then(Value::as_array)
            .map(|list| {
                list.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(" → ")
            })
            .unwrap_or_default();
        let mut rule_text = rule;
        if !payload.is_empty() {
            rule_text = format!("{rule_text} {payload}");
        }
        if !chains.is_empty() {
            rule_text = format!("{rule_text} · {chains}");
        }
        let network = meta
            .get("network")
            .and_then(Value::as_str)
            .unwrap_or("tcp")
            .to_uppercase();
        let duration_secs = item
            .get("start")
            .and_then(Value::as_str)
            .and_then(|start| DateTime::parse_from_rfc3339(start).ok())
            .map(|start| {
                now.signed_duration_since(start.with_timezone(&Local))
                    .num_seconds()
                    .max(0) as u64
            })
            .unwrap_or(0);
        out.push(ConnectionSnapshot {
            id,
            host,
            process,
            rule: rule_text,
            network,
            upload: item.get("upload").and_then(Value::as_u64).unwrap_or(0),
            download: item.get("download").and_then(Value::as_u64).unwrap_or(0),
            duration_secs,
        });
    }
    out
}

pub(crate) fn is_primary_group_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "proxy" | "proxies" | "select" | "proxy group" | "节点选择" | "代理" | "🚀 节点选择"
    ) || lower.contains("节点选择")
}

fn is_policy_group_kind(kind: &str) -> bool {
    matches!(
        kind.trim().to_ascii_lowercase().as_str(),
        "selector" | "urltest" | "fallback" | "loadbalance" | "relay"
    )
}

fn is_builtin_proxy_name(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_uppercase().as_str(),
        "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" | "COMPATIBLE" | "GLOBAL"
    )
}

fn entry_provider_name(entry: &Value) -> Option<&str> {
    entry
        .get("provider")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|name| !name.is_empty())
}

fn parse_proxy_node(
    name: &str,
    group: &str,
    entry: &Value,
    provider: Option<&str>,
    active: bool,
) -> ProxyNodeSnapshot {
    let kind = entry
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("Proxy")
        .to_string();
    let history = entry
        .get("history")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let tested = !history.is_empty();
    let last_delay = history
        .last()
        .and_then(|item| item.get("delay"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let latency_ms = if last_delay > 0 {
        Some(last_delay.min(u16::MAX as u64) as u16)
    } else {
        None
    };
    let alive = entry
        .get("alive")
        .and_then(Value::as_bool)
        .unwrap_or(tested && latency_ms.is_some());
    let mut region = weir_contract::infer_region(name).to_string();
    if region == weir_contract::OTHER_REGION
        && let Some(provider) = provider
    {
        let from_provider = weir_contract::infer_region(provider);
        if from_provider != weir_contract::OTHER_REGION {
            region = from_provider.to_string();
        }
    }
    ProxyNodeSnapshot {
        name: name.to_string(),
        group: group.to_string(),
        kind,
        region,
        active,
        alive,
        tested,
        latency_ms,
    }
}

struct ProviderIndex<'a> {
    providers: Vec<(String, Vec<(&'a str, &'a Value)>)>,
    by_name: BTreeMap<String, (String, &'a Value)>,
}

fn index_providers<'a>(value: Option<&'a Value>) -> ProviderIndex<'a> {
    let mut providers: Vec<(String, Vec<(&'a str, &'a Value)>)> = Vec::new();
    let mut by_name: BTreeMap<String, (String, &'a Value)> = BTreeMap::new();
    let Some(value) = value else {
        return ProviderIndex { providers, by_name };
    };
    let root = value.get("providers").unwrap_or(value);
    let entries: Vec<(String, &'a Value)> = match root {
        Value::Object(map) => map
            .iter()
            .filter_map(|(key, entry)| {
                entry.get("proxies").and_then(Value::as_array)?;
                let name = entry
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|name| !name.is_empty())
                    .unwrap_or(key.as_str());
                Some((name.to_string(), entry))
            })
            .collect(),
        Value::Array(items) => items
            .iter()
            .filter_map(|entry| {
                entry.get("proxies").and_then(Value::as_array)?;
                let name = entry
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|name| !name.is_empty())?;
                Some((name.to_string(), entry))
            })
            .collect(),
        _ => Vec::new(),
    };
    for (provider_name, provider) in entries {
        let Some(items) = provider.get("proxies").and_then(Value::as_array) else {
            continue;
        };
        let mut nodes: Vec<(&'a str, &'a Value)> = Vec::new();
        for item in items {
            let Some(name) = item
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|name| !name.is_empty())
            else {
                continue;
            };
            let kind = item.get("type").and_then(Value::as_str).unwrap_or("Proxy");
            if is_policy_group_kind(kind) {
                continue;
            }
            nodes.push((name, item));
            by_name
                .entry(name.to_string())
                .or_insert_with(|| (provider_name.clone(), item));
        }
        if !nodes.is_empty() {
            providers.push((provider_name, nodes));
        }
    }
    ProviderIndex { providers, by_name }
}

fn finalize_selection(now: &str, nodes: &mut [ProxyNodeSnapshot]) -> String {
    let selected = if !now.is_empty() {
        now.to_string()
    } else {
        nodes
            .iter()
            .find(|node| !weir_contract::is_informational_node(&node.name))
            .or_else(|| nodes.first())
            .map(|node| node.name.clone())
            .unwrap_or_default()
    };
    for node in nodes.iter_mut() {
        node.active = !selected.is_empty() && node.name == selected;
    }
    selected
}

fn sync_union_active(union: &mut [ProxyNodeSnapshot], groups: &[ProxyGroupSnapshot]) {
    for node in union.iter_mut() {
        node.active = groups.iter().any(|group| {
            group
                .nodes
                .iter()
                .any(|member| member.active && member.name == node.name)
        });
    }
}

fn collect_provider_nodes(
    providers: &ProviderIndex<'_>,
    group_name: &str,
    seen: &mut BTreeSet<String>,
) -> Vec<ProxyNodeSnapshot> {
    let mut nodes = Vec::new();
    for (provider_name, entries) in &providers.providers {
        for &(name, entry) in entries {
            if !seen.insert(name.to_string()) {
                continue;
            }
            nodes.push(parse_proxy_node(
                name,
                group_name,
                entry,
                Some(provider_name.as_str()),
                false,
            ));
        }
    }
    nodes
}

fn fallback_proxy_state(
    map: Option<&serde_json::Map<String, Value>>,
    providers: &ProviderIndex<'_>,
) -> (String, Vec<ProxyNodeSnapshot>, Vec<ProxyGroupSnapshot>) {
    let mut groups: Vec<ProxyGroupSnapshot> = Vec::new();
    let mut union: Vec<ProxyNodeSnapshot> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for (provider_name, entries) in &providers.providers {
        let mut group_nodes: Vec<ProxyNodeSnapshot> = Vec::new();
        for &(name, entry) in entries {
            if !seen.insert(name.to_string()) {
                continue;
            }
            group_nodes.push(parse_proxy_node(
                name,
                provider_name,
                entry,
                Some(provider_name.as_str()),
                false,
            ));
        }
        if group_nodes.is_empty() {
            continue;
        }
        group_nodes.sort_by_key(|node| weir_contract::is_informational_node(&node.name));
        let selected = finalize_selection("", &mut group_nodes);
        union.extend(group_nodes.iter().cloned());
        groups.push(ProxyGroupSnapshot {
            name: provider_name.clone(),
            kind: "Provider".to_string(),
            now: selected,
            nodes: group_nodes,
        });
    }
    if let Some(map) = map {
        let mut standalone: Vec<ProxyNodeSnapshot> = Vec::new();
        for (name, entry) in map {
            if is_builtin_proxy_name(name) {
                continue;
            }
            let kind = entry.get("type").and_then(Value::as_str).unwrap_or("Proxy");
            if is_policy_group_kind(kind) {
                continue;
            }
            if !seen.insert(name.clone()) {
                continue;
            }
            standalone.push(parse_proxy_node(
                name,
                "",
                entry,
                entry_provider_name(entry),
                false,
            ));
        }
        if !standalone.is_empty() {
            standalone.sort_by_key(|node| weir_contract::is_informational_node(&node.name));
            if let Some(first) = groups.first_mut() {
                let group_name = first.name.clone();
                for node in &mut standalone {
                    node.group = group_name.clone();
                }
                first.nodes.extend(standalone.iter().cloned());
                first
                    .nodes
                    .sort_by_key(|node| weir_contract::is_informational_node(&node.name));
                let previous_now = first.now.clone();
                let selected = finalize_selection(&previous_now, &mut first.nodes);
                first.now = selected;
                union.extend(standalone);
            } else {
                let selected = finalize_selection("", &mut standalone);
                union = standalone.clone();
                groups.push(ProxyGroupSnapshot {
                    name: "PROXY".to_string(),
                    kind: "Selector".to_string(),
                    now: selected,
                    nodes: standalone,
                });
            }
        }
    }
    sync_union_active(&mut union, &groups);
    union.sort_by_key(|node| weir_contract::is_informational_node(&node.name));
    let primary = groups
        .first()
        .map(|group| group.name.clone())
        .unwrap_or_default();
    (primary, union, groups)
}

fn parse_proxy_state(
    value: &Value,
    providers_value: Option<&Value>,
    allow_provider_fallback: bool,
) -> (String, Vec<ProxyNodeSnapshot>, Vec<ProxyGroupSnapshot>) {
    let providers = index_providers(providers_value);
    let map = value.get("proxies").and_then(Value::as_object);
    let mut group_entries: Vec<(String, &Value)> = map
        .into_iter()
        .flat_map(|map| map.iter())
        .filter(|(name, entry)| {
            !name.eq_ignore_ascii_case("GLOBAL")
                && entry
                    .get("type")
                    .and_then(Value::as_str)
                    .is_some_and(is_policy_group_kind)
                && entry.get("all").and_then(Value::as_array).is_some()
        })
        .map(|(name, entry)| (name.clone(), entry))
        .collect();
    group_entries.sort_by(|(a, _), (b, _)| {
        let rank = |name: &str| if is_primary_group_name(name) { 0 } else { 1 };
        rank(a).cmp(&rank(b)).then_with(|| a.cmp(b))
    });
    if group_entries.is_empty() {
        if !allow_provider_fallback {
            return (String::new(), Vec::new(), Vec::new());
        }
        return fallback_proxy_state(map, &providers);
    }
    let mut groups = Vec::new();
    let mut union: Vec<ProxyNodeSnapshot> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for (group_name, group) in &group_entries {
        let now = group.get("now").and_then(Value::as_str).unwrap_or("");
        let kind = group
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("Selector")
            .to_string();
        let mut group_nodes = Vec::new();
        let mut group_seen: BTreeSet<String> = BTreeSet::new();
        for member in group
            .get("all")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(name) = member.as_str() else {
                continue;
            };
            if name.eq_ignore_ascii_case("DIRECT") || name.eq_ignore_ascii_case("REJECT") {
                continue;
            }
            if !group_seen.insert(name.to_string()) {
                continue;
            }
            let resolved: Option<(&Value, Option<&str>)> =
                if let Some(entry) = map.and_then(|map| map.get(name)) {
                    let kind = entry.get("type").and_then(Value::as_str).unwrap_or("Proxy");
                    if is_policy_group_kind(kind) {
                        None
                    } else {
                        Some((entry, entry_provider_name(entry)))
                    }
                } else if let Some((provider, entry)) = providers.by_name.get(name) {
                    Some((*entry, Some(provider.as_str())))
                } else {
                    None
                };
            let Some((entry, provider_name)) = resolved else {
                continue;
            };
            let node = parse_proxy_node(name, group_name, entry, provider_name, now == name);
            if seen.insert(name.to_string()) {
                union.push(node.clone());
            }
            group_nodes.push(node);
        }
        group_nodes.sort_by_key(|node| weir_contract::is_informational_node(&node.name));
        let selected = finalize_selection(now, &mut group_nodes);
        groups.push(ProxyGroupSnapshot {
            name: group_name.clone(),
            kind,
            now: selected,
            nodes: group_nodes,
        });
    }
    if allow_provider_fallback && union.is_empty() && !providers.providers.is_empty() {
        let primary_name = groups
            .first()
            .map(|group| group.name.clone())
            .unwrap_or_else(|| "PROXY".to_string());
        let mut provider_nodes = collect_provider_nodes(&providers, &primary_name, &mut seen);
        if !provider_nodes.is_empty() {
            provider_nodes.sort_by_key(|node| weir_contract::is_informational_node(&node.name));
            if let Some(first) = groups.first_mut() {
                let selected = finalize_selection(&first.now, &mut provider_nodes);
                first.now = selected;
                first.nodes = provider_nodes.clone();
            } else {
                let selected = finalize_selection("", &mut provider_nodes);
                groups.push(ProxyGroupSnapshot {
                    name: primary_name,
                    kind: "Provider".to_string(),
                    now: selected,
                    nodes: provider_nodes.clone(),
                });
            }
            union = provider_nodes;
        }
    }
    sync_union_active(&mut union, &groups);
    union.sort_by_key(|node| weir_contract::is_informational_node(&node.name));
    let primary = groups
        .first()
        .map(|group| group.name.clone())
        .unwrap_or_default();
    (primary, union, groups)
}

fn parse_proxies(value: &Value) -> (String, Vec<ProxyNodeSnapshot>, Vec<ProxyGroupSnapshot>) {
    parse_proxy_state(value, None, false)
}

fn parse_proxies_with_providers(
    value: &Value,
    providers_value: Option<&Value>,
) -> (String, Vec<ProxyNodeSnapshot>, Vec<ProxyGroupSnapshot>) {
    parse_proxy_state(value, providers_value, true)
}

fn get_providers(api_port: u16, secret: &str) -> Result<Value, String> {
    let (status, body) = mihomo_api::http_request(
        api_port,
        "GET",
        "/providers/proxies",
        secret,
        None,
        Duration::from_millis(900),
    )?;
    if status != 200 {
        return Err(format!("GET /providers/proxies -> HTTP {status}"));
    }
    serde_json::from_str(&body).map_err(|e| format!("invalid /providers/proxies JSON: {e}"))
}

fn has_unresolved_group_members(value: &Value) -> bool {
    let Some(map) = value.get("proxies").and_then(Value::as_object) else {
        return true;
    };
    let mut group_names: BTreeSet<&str> = BTreeSet::new();
    for (name, entry) in map {
        if entry
            .get("type")
            .and_then(Value::as_str)
            .is_some_and(is_policy_group_kind)
            && entry.get("all").and_then(Value::as_array).is_some()
        {
            group_names.insert(name.as_str());
        }
    }
    for (_, entry) in map {
        if !entry
            .get("type")
            .and_then(Value::as_str)
            .is_some_and(is_policy_group_kind)
        {
            continue;
        }
        for member in entry
            .get("all")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(name) = member.as_str() else {
                continue;
            };
            if is_builtin_proxy_name(name) || group_names.contains(name) {
                continue;
            }
            if !map.contains_key(name) {
                return true;
            }
        }
    }
    false
}

fn collect_proxy_state(
    api_port: u16,
    secret: &str,
) -> Option<(String, Vec<ProxyNodeSnapshot>, Vec<ProxyGroupSnapshot>)> {
    let proxies_value = mihomo_api::get_proxies(api_port, secret).ok()?;
    let parsed = parse_proxies(&proxies_value);
    let embedded = proxies_value
        .get("providers")
        .filter(|value| value.is_object() || value.is_array());
    if !parsed.1.is_empty()
        && !parsed.2.is_empty()
        && embedded.is_none()
        && !has_unresolved_group_members(&proxies_value)
    {
        return Some(parsed);
    }
    let providers_value = match embedded {
        Some(value) => Some(value.clone()),
        None => get_providers(api_port, secret).ok(),
    };
    Some(parse_proxies_with_providers(
        &proxies_value,
        providers_value.as_ref(),
    ))
}

// The built-in GLOBAL selector defaults to DIRECT on a fresh core, so global
// mode must bind it to the primary group to follow the user's chosen node.
pub(crate) fn global_selector_target(value: &Value) -> Option<String> {
    let (primary, _, _) = parse_proxies(value);
    (!primary.is_empty()).then_some(primary)
}

#[cfg(test)]
mod tests {
    use super::{
        DataPlaneCollector, DataPlaneQuery, collect_proxy_state, global_selector_target,
        parse_proxies, parse_proxies_with_providers,
    };
    use serde_json::json;
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::time::{Duration, Instant};
    use weir_contract::{ConnectionSnapshot, DataPlaneSnapshot, ProxyNodeSnapshot};

    #[test]
    fn snapshot_for_omits_unrequested_sections_and_honors_revision_skips() {
        let mut source = DataPlaneSnapshot {
            traffic_down: 123.0,
            nodes_revision: 5,
            connections_rev: 9,
            ..DataPlaneSnapshot::default()
        };
        source.proxies.push(ProxyNodeSnapshot {
            name: "Node A".to_string(),
            ..Default::default()
        });
        source.connections.push(ConnectionSnapshot {
            id: "conn-1".to_string(),
            ..Default::default()
        });
        let collector = DataPlaneCollector::from_test_state(source);

        let light = collector.snapshot_for(&DataPlaneQuery {
            include_proxies: false,
            include_connections: false,
            proxies_since: None,
            connections_since: None,
        });
        assert!(light.proxies.is_empty());
        assert!(light.connections.is_empty());
        assert!(!light.proxies_included);
        assert!(!light.connections_included);
        assert_eq!(light.nodes_revision, 5);
        assert_eq!(light.connections_rev, 9);
        assert_eq!(light.traffic_down, 123.0);

        let skipped = collector.snapshot_for(&DataPlaneQuery {
            include_proxies: true,
            include_connections: true,
            proxies_since: Some(5),
            connections_since: Some(9),
        });
        assert!(skipped.proxies.is_empty());
        assert!(skipped.connections.is_empty());
        assert!(!skipped.proxies_included);
        assert!(!skipped.connections_included);

        let changed = collector.snapshot_for(&DataPlaneQuery {
            include_proxies: true,
            include_connections: true,
            proxies_since: Some(4),
            connections_since: Some(8),
        });
        assert_eq!(changed.proxies.len(), 1);
        assert_eq!(changed.connections.len(), 1);
        assert!(changed.proxies_included);
        assert!(changed.connections_included);
        assert_eq!(changed.nodes_revision, 5);
        assert_eq!(changed.connections_rev, 9);
    }

    #[test]
    fn parse_proxies_keeps_every_selector_group_and_skips_builtin_global() {
        let value = json!({
            "proxies": {
                "GLOBAL": {"type": "Selector", "now": "PROXY", "all": ["PROXY"]},
                "节点选择": {"type": "Selector", "now": "香港 01", "all": ["香港 01", "东京 01"]},
                "AI": {"type": "Selector", "now": "东京 01", "all": ["东京 01", "洛杉矶 01", "DIRECT"]},
                "DIRECT": {"type": "Direct"},
                "香港 01": {"type": "Http", "history": [{"delay": 35}]},
                "东京 01": {"type": "Http", "history": []},
                "洛杉矶 01": {"type": "Vless", "history": [{"delay": 150}]}
            }
        });
        let (primary, union, groups) = parse_proxies(&value);
        assert_eq!(primary, "节点选择");
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].name, "节点选择");
        assert_eq!(groups[1].name, "AI");
        assert_eq!(groups[0].nodes.len(), 2);
        assert!(groups[0].nodes[0].active);
        assert_eq!(groups[0].nodes[0].latency_ms, Some(35));
        assert_eq!(groups[1].nodes.len(), 2);
        assert!(groups[1].nodes[0].active);
        assert_eq!(groups[1].nodes[1].latency_ms, Some(150));
        // Union keeps every unique real node; primary group entries win.
        assert_eq!(union.len(), 3);
        assert_eq!(union[0].group, "节点选择");
        assert_eq!(union[2].group, "AI");
        assert!(!union.iter().any(|node| node.group == "GLOBAL"));
    }

    #[test]
    fn global_selector_target_binds_primary_group_not_builtin_direct() {
        let value = json!({
            "proxies": {
                "GLOBAL": {"type": "Selector", "now": "DIRECT", "all": ["DIRECT", "REJECT", "香港 01", "节点选择"]},
                "节点选择": {"type": "Selector", "now": "香港 01", "all": ["香港 01", "东京 01"]},
                "香港 01": {"type": "Http"},
                "东京 01": {"type": "Http"}
            }
        });
        assert_eq!(global_selector_target(&value).as_deref(), Some("节点选择"));

        let no_selector_groups = json!({
            "proxies": {
                "GLOBAL": {"type": "Selector", "now": "DIRECT", "all": ["DIRECT"]},
                "DIRECT": {"type": "Direct"}
            }
        });
        assert_eq!(global_selector_target(&no_selector_groups), None);
    }

    #[test]
    fn info_rows_sink_to_bottom_and_regions_are_classified() {
        let value = json!({
            "proxies": {
                "节点选择": {
                    "type": "Selector",
                    "now": "马来西亚·AWS",
                    "all": ["官网：任意.快车.com", "马来西亚·AWS", "永久流量:20.0G", "印度·电信", "土耳其·直连", "意大利·直连", "新加坡 01"]
                },
                "官网：任意.快车.com": {"type": "Vless", "history": []},
                "永久流量:20.0G": {"type": "Vless", "history": []},
                "马来西亚·AWS": {"type": "Vless", "history": [{"delay": 60}]},
                "印度·电信": {"type": "Vless", "history": []},
                "土耳其·直连": {"type": "Vless", "history": []},
                "意大利·直连": {"type": "Vless", "history": []},
                "新加坡 01": {"type": "Trojan", "history": []}
            }
        });
        let (primary, union, groups) = parse_proxies(&value);
        assert_eq!(primary, "节点选择");
        let nodes = &groups[0].nodes;
        assert_eq!(nodes[0].name, "马来西亚·AWS");
        assert_eq!(nodes[0].region, "MY");
        assert!(nodes[0].active);
        assert_eq!(nodes[1].region, "IN");
        assert_eq!(nodes[2].region, "TR");
        assert_eq!(nodes[3].region, "IT");
        assert_eq!(nodes[4].region, "SG");
        assert_eq!(nodes[5].name, "官网：任意.快车.com");
        assert_eq!(nodes[6].name, "永久流量:20.0G");
        assert_eq!(union.last().unwrap().name, "永久流量:20.0G");
    }

    #[test]
    fn duplicate_group_members_are_counted_once() {
        let value = json!({
            "proxies": {
                "GLOBAL": {"type": "Selector", "now": "PROXY", "all": ["PROXY"]},
                "PROXY": {
                    "type": "Selector",
                    "now": "香港 01",
                    "all": ["香港 01", "香港 01", "东京 01", "香港 01", "DIRECT"]
                },
                "香港 01": {"type": "Http", "history": []},
                "东京 01": {"type": "Http", "history": []},
                "DIRECT": {"type": "Direct"}
            }
        });
        let (_, union, groups) = parse_proxies(&value);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].nodes.len(), 2);
        let names: Vec<&str> = groups[0]
            .nodes
            .iter()
            .map(|node| node.name.as_str())
            .collect();
        assert_eq!(names, vec!["香港 01", "东京 01"]);
        assert_eq!(union.len(), 2);
    }

    fn read_mock_request(stream: &mut TcpStream) -> String {
        stream.set_nonblocking(false).expect("blocking mock stream");
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
        let mut buf = Vec::new();
        let mut chunk = [0u8; 512];
        loop {
            let n = stream.read(&mut chunk).unwrap_or(0);
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            let Some(head_end) = buf.windows(4).position(|window| window == b"\r\n\r\n") else {
                continue;
            };
            let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
            let mut content_length = 0usize;
            for line in head.lines().skip(1) {
                if let Some((name, value)) = line.split_once(':')
                    && name.trim().eq_ignore_ascii_case("content-length")
                {
                    content_length = value.trim().parse().unwrap_or(0);
                }
            }
            let total = head_end + 4 + content_length;
            while buf.len() < total {
                let n = stream.read(&mut chunk).unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            break;
        }
        String::from_utf8_lossy(&buf).to_string()
    }

    fn write_mock_response(stream: &mut TcpStream, body: &str) {
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(head.as_bytes());
        let _ = stream.write_all(body.as_bytes());
        let _ = stream.flush();
        let _ = stream.shutdown(Shutdown::Write);
        let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
        let mut drain = [0u8; 64];
        while matches!(stream.read(&mut drain), Ok(n) if n > 0) {}
    }

    fn spawn_mock_api(responses: Vec<String>) -> (u16, std::thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind mock core API");
        listener
            .set_nonblocking(true)
            .expect("nonblocking mock API listener");
        let port = listener.local_addr().expect("mock API address").port();
        let handle = std::thread::spawn(move || {
            let mut requests = Vec::new();
            let deadline = Instant::now() + Duration::from_secs(5);
            for body in responses {
                loop {
                    if Instant::now() >= deadline {
                        return requests;
                    }
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                            let request = read_mock_request(&mut stream);
                            requests.push(request);
                            write_mock_response(&mut stream, &body);
                            break;
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => return requests,
                    }
                }
            }
            requests
        });
        (port, handle)
    }

    #[test]
    fn provider_endpoint_fallback_renders_nodes_regions_and_default_selection() {
        let proxies = json!({
            "proxies": {
                "GLOBAL": {"type": "Selector", "now": "PROXY", "all": ["PROXY"]},
                "PROXY": {
                    "type": "URLTest",
                    "now": "",
                    "all": ["node-alpha", "node-beta"]
                },
                "DIRECT": {"type": "Direct"}
            }
        })
        .to_string();
        let providers = json!({
            "providers": {
                "HK Provider": {
                    "name": "HK Provider",
                    "type": "Proxy",
                    "vehicleType": "HTTP",
                    "proxies": [
                        {"name": "node-alpha", "type": "Vless", "history": [{"delay": 42}]}
                    ]
                },
                "JP Provider": {
                    "type": "Proxy",
                    "vehicleType": "HTTP",
                    "proxies": [
                        {"name": "node-beta", "type": "Trojan", "history": []}
                    ]
                }
            }
        })
        .to_string();
        let (port, handle) = spawn_mock_api(vec![proxies, providers]);
        let (primary, union, groups) =
            collect_proxy_state(port, "test-secret").expect("proxy state from mock API");
        let requests = handle.join().expect("mock API thread");
        assert_eq!(requests.len(), 2);
        assert!(requests[0].starts_with("GET /proxies "));
        assert!(requests[1].starts_with("GET /providers/proxies "));
        assert!(
            requests[1]
                .to_ascii_lowercase()
                .contains("authorization: bearer test-secret")
        );
        assert_eq!(primary, "PROXY");
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].kind, "URLTest");
        assert_eq!(groups[0].now, "node-alpha");
        assert_eq!(groups[0].nodes.len(), 2);
        assert_eq!(groups[0].nodes[0].name, "node-alpha");
        assert_eq!(groups[0].nodes[0].region, "HK");
        assert_eq!(groups[0].nodes[0].latency_ms, Some(42));
        assert!(groups[0].nodes[0].active);
        assert_eq!(groups[0].nodes[1].name, "node-beta");
        assert_eq!(groups[0].nodes[1].region, "JP");
        assert!(!groups[0].nodes[1].active);
        assert_eq!(union.len(), 2);
        assert_eq!(union[0].region, "HK");
    }

    #[test]
    fn provider_fallback_handles_array_shape_standalone_nodes_and_malformed_payloads() {
        let proxies = json!({
            "proxies": {
                "HK 01": {"type": "Vless", "history": [{"delay": 30}]},
                "DIRECT": {"type": "Direct"}
            }
        });
        let providers = json!({
            "providers": [
                {
                    "name": "SG Provider",
                    "proxies": [
                        {"name": "SG 02", "type": "Trojan", "history": []}
                    ]
                }
            ]
        });
        let (primary, union, groups) = parse_proxies_with_providers(&proxies, Some(&providers));
        assert_eq!(primary, "SG Provider");
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].nodes.len(), 2);
        assert!(groups[0].nodes.iter().any(|node| node.name == "HK 01"));
        assert!(groups[0].nodes.iter().any(|node| node.name == "SG 02"));
        assert!(groups[0].nodes[0].active || groups[0].nodes[1].active);
        assert_eq!(union.len(), 2);

        for malformed in [
            json!(null),
            json!({}),
            json!({"providers": null}),
            json!({"providers": {"broken": {"proxies": "not-an-array"}}}),
            json!({"providers": {"no-name": {"proxies": [{"type": "Vless"}]}}}),
        ] {
            let (primary, union, groups) =
                parse_proxies_with_providers(&json!({"proxies": {}}), Some(&malformed));
            assert!(primary.is_empty() && union.is_empty() && groups.is_empty());
        }
    }

    #[test]
    fn url_test_fallback_and_load_balance_groups_are_recognized() {
        let value = json!({
            "proxies": {
                "GLOBAL": {"type": "Selector", "now": "DIRECT", "all": ["DIRECT"]},
                "AUTO": {
                    "type": "URLTest",
                    "now": "",
                    "all": ["Hong Kong 01", "Tokyo 01"]
                },
                "FAILOVER": {
                    "type": "Fallback",
                    "now": "Tokyo 01",
                    "all": ["Tokyo 01", "Hong Kong 01"]
                },
                "BALANCE": {
                    "type": "LoadBalance",
                    "now": "Hong Kong 01",
                    "all": ["Hong Kong 01", "Tokyo 01"]
                },
                "Hong Kong 01": {"type": "Vless", "history": [{"delay": 20}]},
                "Tokyo 01": {"type": "Trojan", "history": []}
            }
        });
        let (primary, union, groups) = parse_proxies(&value);
        assert_eq!(groups.len(), 3);
        assert_eq!(primary, "AUTO");
        assert_eq!(groups[0].kind, "URLTest");
        assert_eq!(groups[0].now, "Hong Kong 01");
        assert!(groups[0].nodes[0].active);
        let kinds: Vec<&str> = groups.iter().map(|group| group.kind.as_str()).collect();
        assert!(kinds.contains(&"Fallback"));
        assert!(kinds.contains(&"LoadBalance"));
        assert_eq!(union.len(), 2);
    }

    #[test]
    fn offline_mock_api_failure_returns_none_without_panicking() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("reserve closed port");
        let port = listener.local_addr().expect("closed port address").port();
        drop(listener);
        assert!(collect_proxy_state(port, "test-secret").is_none());
    }
}
