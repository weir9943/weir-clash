use std::collections::VecDeque;
use std::sync::mpsc::{Receiver, TrySendError, sync_channel};
use std::time::Duration;

use weir_contract::weir_text;

pub const PUSH_INTERVAL: Duration = Duration::from_millis(200);
pub const HISTORY_POINTS: usize = 120;
pub const CONNECTION_COUNT: usize = 240;
pub const NODE_COUNT: usize = 364;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ProxyMode {
    Rule,
    Global,
    Direct,
}

impl ProxyMode {
    pub const ALL: [Self; 3] = [Self::Rule, Self::Global, Self::Direct];

    pub fn label(self) -> &'static str {
        match self {
            Self::Rule => "Rule",
            Self::Global => "Global",
            Self::Direct => "Direct",
        }
    }

    pub fn label_zh(self) -> &'static str {
        match self {
            Self::Rule => weir_text!("规则", "Rule"),
            Self::Global => weir_text!("全局", "Global"),
            Self::Direct => weir_text!("直连", "Direct"),
        }
    }

    pub fn api(self) -> &'static str {
        match self {
            Self::Rule => "rule",
            Self::Global => "global",
            Self::Direct => "direct",
        }
    }

    pub fn from_api(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "rule" => Some(Self::Rule),
            "global" => Some(Self::Global),
            "direct" => Some(Self::Direct),
            _ => None,
        }
    }
}

#[derive(Clone)]
pub struct NodeInfo {
    pub id: usize,
    pub region: String,
    pub group: String,
    pub code: String,
    pub name: String,
    pub protocol: String,
    pub multiplier: String,
    pub base_latency: u16,
    pub timeout: bool,
    pub real: bool,
    pub tested: bool,
    pub testing: bool,
    pub latency: Option<u16>,
}

impl NodeInfo {
    pub fn latency_ms(&self, jitter: i32, test_shift: i32) -> Option<u16> {
        if self.real {
            return if self.tested { self.latency } else { None };
        }
        if self.timeout {
            None
        } else {
            Some((self.base_latency as i32 + jitter + test_shift).clamp(4, 999) as u16)
        }
    }

    /// (latency, has_been_tested). Real nodes start untested and show an em dash.
    pub fn latency_state(&self, jitter: i32, test_shift: i32) -> (Option<u16>, bool) {
        if self.real {
            (self.latency_ms(jitter, test_shift), self.tested)
        } else {
            (self.latency_ms(jitter, test_shift), true)
        }
    }
}

#[derive(Clone)]
pub struct TrafficPoint {
    pub label: String,
    pub down: f64,
    pub up: f64,
}

#[derive(Clone)]
pub struct ConnectionRow {
    pub id: u64,
    pub conn_id: String,
    pub host: String,
    pub process: String,
    pub rule: String,
    pub network: String,
    pub upload: u64,
    pub download: u64,
    pub duration_secs: u64,
}

#[derive(Clone)]
pub struct Snapshot {
    pub tick: u64,
    pub ring_phase: u32,
    pub jitter: i16,
    pub traffic_down: f64,
    pub traffic_up: f64,
    pub history: Vec<TrafficPoint>,
    pub connections: Vec<ConnectionRow>,
}

impl Snapshot {
    pub fn empty() -> Self {
        Self {
            tick: 0,
            ring_phase: 0,
            jitter: 0,
            traffic_down: 0.0,
            traffic_up: 0.0,
            history: (0..HISTORY_POINTS)
                .map(|_| TrafficPoint {
                    label: String::new(),
                    down: 0.0,
                    up: 0.0,
                })
                .collect(),
            connections: Vec::new(),
        }
    }
}

struct ConnState {
    row: ConnectionRow,
    up_rate: f64,
    down_rate: f64,
    phase: f64,
}

pub struct MockState {
    tick: u64,
    history: VecDeque<TrafficPoint>,
    connections: Vec<ConnState>,
}

impl MockState {
    pub fn new() -> Self {
        let mut history = VecDeque::with_capacity(HISTORY_POINTS);
        for t in 0..(HISTORY_POINTS as u64 - 1) {
            let (down, up) = rates_at(t as f64);
            history.push_back(TrafficPoint {
                label: format!("t{t}"),
                down,
                up,
            });
        }

        let mut connections = Vec::with_capacity(CONNECTION_COUNT);
        for i in 0..CONNECTION_COUNT {
            let seed = (i as f64 + 1.0) * 0.618_033_988_75;
            let down_rate = 12_000.0 + ((seed * 97.0).sin().abs()) * 780_000.0;
            let up_rate = 1_500.0 + ((seed * 53.0 + 0.7).sin().abs()) * 86_000.0;
            let duration_secs = 4 + ((seed * 271.0) as u64 % 2_400);
            let row = ConnectionRow {
                id: 1_000 + i as u64,
                conn_id: format!("mock-{}", 1_000 + i),
                host: make_host(i),
                process: PROCESSES[i % PROCESSES.len()].to_string(),
                rule: RULES[i % RULES.len()].to_string(),
                network: if i % 7 == 0 { "UDP" } else { "TCP" }.to_string(),
                upload: (up_rate * duration_secs as f64 * 0.35) as u64,
                download: (down_rate * duration_secs as f64 * 0.35) as u64,
                duration_secs,
            };
            connections.push(ConnState {
                row,
                up_rate,
                down_rate,
                phase: seed * std::f64::consts::TAU,
            });
        }

        Self {
            tick: HISTORY_POINTS as u64 - 1,
            history,
            connections,
        }
    }

    pub fn snapshot(&mut self) -> Snapshot {
        self.tick += 1;
        let t = self.tick;
        let (down, up) = rates_at(t as f64);

        self.history.pop_front();
        self.history.push_back(TrafficPoint {
            label: format!("t{t}"),
            down,
            up,
        });

        let wave = t as f64 * 0.37;
        for conn in &mut self.connections {
            let down = conn.down_rate * (1.0 + 0.28 * (wave + conn.phase).sin());
            let up = conn.up_rate * (1.0 + 0.24 * (wave * 1.3 + conn.phase).cos());
            conn.row.download = conn.row.download.saturating_add((down * 0.2) as u64);
            conn.row.upload = conn.row.upload.saturating_add((up * 0.2) as u64);
            conn.row.duration_secs += 1;
        }

        let jitter = (((t / 2) * 3) % 5) as i16 - 2;
        Snapshot {
            tick: t,
            ring_phase: (t % 360) as u32,
            jitter,
            traffic_down: down,
            traffic_up: up,
            history: self.history.iter().cloned().collect(),
            connections: self.connections.iter().map(|c| c.row.clone()).collect(),
        }
    }
}

pub fn spawn_mock(mut state: MockState) -> (Snapshot, Receiver<Snapshot>) {
    let initial = state.snapshot();
    let (tx, rx) = sync_channel::<Snapshot>(2);

    std::thread::Builder::new()
        .name("weir-mock".into())
        .spawn(move || {
            loop {
                std::thread::sleep(PUSH_INTERVAL);
                let snapshot = state.snapshot();
                match tx.try_send(snapshot) {
                    Ok(()) | Err(TrySendError::Full(_)) => {}
                    Err(TrySendError::Disconnected(_)) => break,
                }
            }
        })
        .expect("failed to spawn mock data thread");

    (initial, rx)
}

pub fn build_nodes() -> Vec<NodeInfo> {
    const REGION_SPECS: [(&str, &str, &str, &str, usize, u16, u16); 6] = [
        (
            "HK",
            "Hong Kong",
            weir_text!("香港", "Hong Kong"),
            "Hong Kong",
            72,
            14,
            52,
        ),
        (
            "JP",
            "Japan",
            weir_text!("东京", "Tokyo"),
            "Tokyo",
            64,
            28,
            62,
        ),
        (
            "SG",
            "Singapore",
            weir_text!("新加坡", "Singapore"),
            "Singapore",
            58,
            42,
            72,
        ),
        (
            "US",
            "United States",
            weir_text!("洛杉矶", "Los Angeles"),
            "Los Angeles",
            70,
            138,
            132,
        ),
        (
            "TW",
            "Taiwan",
            weir_text!("台北", "Taipei"),
            "Taipei",
            54,
            18,
            58,
        ),
        (
            "UK",
            "United Kingdom",
            weir_text!("伦敦", "London"),
            "London",
            46,
            170,
            142,
        ),
    ];
    const PROTOCOLS: [&str; 5] = [
        "Hysteria2",
        "VLESS Reality",
        "Trojan",
        "TUIC v5",
        "Shadowsocks 2022",
    ];
    const MULTIPLIERS: [&str; 4] = ["0.5x", "1.0x", "1.5x", "2.0x"];

    let mut nodes = Vec::with_capacity(NODE_COUNT);
    for (region_ix, (region, group, city_zh, city_en, count, base, spread)) in
        REGION_SPECS.into_iter().enumerate()
    {
        for i in 0..count {
            let n = i + 1;
            let code = format!("{region}-{:02}", n);
            let name = match (i + region_ix) % 6 {
                0 => format!(
                    weir_text!(
                        "{} {:02} · {} IEPL 专线 | {}",
                        "{} {:02} · {} IEPL dedicated line | {}"
                    ),
                    city_zh, n, city_en, code
                ),
                1 => format!(
                    weir_text!(
                        "{} {:02} · {} BGP Premium 低延迟线路 | {}",
                        "{} {:02} · {} BGP Premium low-latency line | {}"
                    ),
                    city_zh, n, city_en, code
                ),
                2 => format!(
                    weir_text!(
                        "{} {:02} · 流媒体家宽解锁 Residential (原生 IP · ChatGPT / Netflix) | {}",
                        "{} {:02} · Streaming residential unlock (native IP · ChatGPT / Netflix) | {}"
                    ),
                    city_zh, n, code
                ),
                3 => format!(
                    weir_text!(
                        "{} {:02} · {} Cloud Edge 备用入口 | {}",
                        "{} {:02} · {} Cloud Edge backup entry | {}"
                    ),
                    city_zh, n, city_en, code
                ),
                4 => format!(
                    weir_text!(
                        "{} {:02} · 游戏专线 Game Low-Latency | {}",
                        "{} {:02} · Game Low-Latency dedicated line | {}"
                    ),
                    city_zh, n, code
                ),
                _ => format!("{city_zh} {n:02} | {code}"),
            };
            let base_latency = base + ((i * 37 + region_ix * 13) % spread as usize) as u16;
            let timeout = (i * 7 + region_ix * 11) % 67 == 19;
            nodes.push(NodeInfo {
                id: nodes.len(),
                region: region.to_string(),
                group: group.to_string(),
                code,
                name,
                protocol: PROTOCOLS[(i + region_ix) % PROTOCOLS.len()].to_string(),
                multiplier: MULTIPLIERS[(i * 3 + region_ix) % MULTIPLIERS.len()].to_string(),
                base_latency,
                timeout,
                real: false,
                tested: true,
                testing: false,
                latency: None,
            });
        }
    }
    nodes
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let value = bytes as f64;
    if value >= GB {
        format!("{:.2} GB", value / GB)
    } else if value >= MB {
        format!("{:.2} MB", value / MB)
    } else if value >= KB {
        format!("{:.1} KB", value / KB)
    } else {
        format!("{bytes} B")
    }
}

pub fn format_rate(bytes_per_sec: f64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    if bytes_per_sec >= MB {
        format!("{:.2} MB/s", bytes_per_sec / MB)
    } else {
        format!("{:.0} KB/s", bytes_per_sec / KB)
    }
}

pub fn format_duration(secs: u64) -> String {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if h > 0 {
        format!("{h}:{m:02}:{s:02}")
    } else {
        format!("{m:02}:{s:02}")
    }
}

fn rates_at(t: f64) -> (f64, f64) {
    let down = 3_900_000.0
        + 1_250_000.0 * (t * 0.17).sin()
        + 620_000.0 * (t * 0.43 + 1.1).sin()
        + 240_000.0 * (t * 0.91).cos();
    let up = 560_000.0 + 190_000.0 * (t * 0.23 + 0.7).sin() + 85_000.0 * (t * 0.61).cos();
    (down.max(180_000.0), up.max(48_000.0))
}

const DOMAINS: [&str; 24] = [
    "api.github.com",
    "www.youtube.com",
    "chatgpt.com",
    "cdn.jsdelivr.net",
    "docs.rs",
    "registry.npmjs.org",
    "x.com",
    "music.163.com",
    "www.bilibili.com",
    "gateway.icloud.com",
    "steamcommunity.com",
    "open.feishu.cn",
    "api.openai.com",
    "raw.githubusercontent.com",
    "crates.io",
    "telegram.org",
    "www.figma.com",
    "notion.so",
    "discord.com",
    "www.netflix.com",
    "api.cloudflare.com",
    "translate.googleapis.com",
    "objects.githubusercontent.com",
    "www.wikipedia.org",
];

const PROCESSES: [&str; 14] = [
    "chrome.exe",
    "msedge.exe",
    "Code.exe",
    "Spotify.exe",
    "WeChat.exe",
    "Telegram.exe",
    "curl.exe",
    "Steam.exe",
    "Docker Desktop.exe",
    "WindowsTerminal.exe",
    "Figma.exe",
    "Notion.exe",
    "Discord.exe",
    "Weir.exe",
];

const RULES: [&str; 16] = [
    "RULE-SET,ai → AI",
    "DOMAIN-SUFFIX,github.com → HK",
    "DOMAIN-SUFFIX,google.com → JP",
    "MATCH → Proxy",
    "DOMAIN-KEYWORD,telegram → SG",
    "RULE-SET,streaming → US",
    "DOMAIN-SUFFIX,feishu.cn → Direct",
    "RULE-SET,dev → Proxy",
    "DOMAIN-SUFFIX,jsdelivr.net → Direct",
    "RULE-SET,apple → Direct",
    "DOMAIN-SUFFIX,discord.com → JP",
    "IP-CIDR,1.1.1.1/32 → Proxy",
    "RULE-SET,game → TW",
    "DOMAIN-SUFFIX,openai.com → US",
    "RULE-SET,ads → Reject",
    "DOMAIN-SUFFIX,qq.com → Direct",
];

fn make_host(i: usize) -> String {
    let domain = DOMAINS[i % DOMAINS.len()];
    let port = if i.is_multiple_of(9) { 8443 } else { 443 };
    if i < DOMAINS.len() {
        format!("{domain}:{port}")
    } else if i.is_multiple_of(3) {
        format!("edge-{:02}.{}:{port}", i - DOMAINS.len() + 1, domain)
    } else {
        format!("{domain}:{port}")
    }
}
