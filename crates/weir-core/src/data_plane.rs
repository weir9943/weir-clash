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
        self.shared
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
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

        if let Ok(proxies_value) = mihomo_api::get_proxies(api_port, secret) {
            let (group, proxies, groups) = parse_proxies(&proxies_value);
            if let Ok(mut guard) = shared.lock()
                && (guard.group != group || guard.proxies != proxies || guard.groups != groups)
            {
                guard.group = group;
                guard.proxies = proxies;
                guard.groups = groups;
                guard.proxy_rev = guard.proxy_rev.wrapping_add(1);
            }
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

fn parse_proxies(value: &Value) -> (String, Vec<ProxyNodeSnapshot>, Vec<ProxyGroupSnapshot>) {
    let Some(map) = value.get("proxies").and_then(Value::as_object) else {
        return (String::new(), Vec::new(), Vec::new());
    };
    let mut selector_groups: Vec<(String, &Value)> = map
        .iter()
        .filter(|(name, entry)| {
            !name.eq_ignore_ascii_case("GLOBAL")
                && entry.get("type").and_then(Value::as_str) == Some("Selector")
                && entry.get("all").and_then(Value::as_array).is_some()
        })
        .map(|(name, entry)| (name.clone(), entry))
        .collect();
    selector_groups.sort_by(|(a, _), (b, _)| {
        let rank = |name: &str| if is_primary_group_name(name) { 0 } else { 1 };
        rank(a).cmp(&rank(b)).then_with(|| a.cmp(b))
    });
    if selector_groups.is_empty() {
        return (String::new(), Vec::new(), Vec::new());
    }

    let mut groups = Vec::new();
    let mut union: Vec<ProxyNodeSnapshot> = Vec::new();
    let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for (group_name, group) in &selector_groups {
        let now = group.get("now").and_then(Value::as_str).unwrap_or("");
        let mut group_nodes = Vec::new();
        let mut group_seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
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
            let Some(entry) = map.get(name) else {
                continue;
            };
            let kind = entry
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("Proxy")
                .to_string();
            if matches!(
                kind.as_str(),
                "Selector" | "URLTest" | "Fallback" | "LoadBalance" | "Relay"
            ) {
                continue;
            }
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
            let node = ProxyNodeSnapshot {
                name: name.to_string(),
                group: group_name.clone(),
                kind,
                region: weir_contract::infer_region(name).to_string(),
                active: now == name,
                alive,
                tested,
                latency_ms,
            };
            if seen.insert(name.to_string()) {
                union.push(node.clone());
            }
            group_nodes.push(node);
        }
        group_nodes.sort_by_key(|node| weir_contract::is_informational_node(&node.name));
        groups.push(ProxyGroupSnapshot {
            name: group_name.clone(),
            kind: "Selector".to_string(),
            now: now.to_string(),
            nodes: group_nodes,
        });
    }
    union.sort_by_key(|node| weir_contract::is_informational_node(&node.name));
    let primary = groups
        .first()
        .map(|group| group.name.clone())
        .unwrap_or_default();
    (primary, union, groups)
}

// The built-in GLOBAL selector defaults to DIRECT on a fresh core, so global
// mode must bind it to the primary group to follow the user's chosen node.
pub(crate) fn global_selector_target(value: &Value) -> Option<String> {
    let (primary, _, _) = parse_proxies(value);
    (!primary.is_empty()).then_some(primary)
}

#[cfg(test)]
mod tests {
    use super::{global_selector_target, parse_proxies};
    use serde_json::json;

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
}
