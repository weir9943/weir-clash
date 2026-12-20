use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use gpui_kit::component::{
    Icon, IconName, IndexPath, Sizable as _, Theme, TitleBar, WindowExt as _,
    button::{Button, ButtonVariants as _},
    command::CommandState,
    h_flex,
    input::{InputEvent, InputState},
    list::{ListEvent, ListState},
    notification::Notification,
    table::TableState,
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::bridge::{BridgeCommand, BridgeEvent, BridgeHandle, spawn_bridge};
use crate::config::{ConfigIssue, ConfigUiState};
use crate::mock::{
    HISTORY_POINTS, MockState, NodeInfo, ProxyMode, Snapshot, TrafficPoint, build_nodes, spawn_mock,
};
use crate::os_integration::RunningApp;
use crate::prefs::StoredPrefs;
use crate::proxies::{ProxiesDelegate, region_breakdown};
use crate::radial::RadialEntity;
use crate::theme::{SANS_FAMILY, SERIF_FAMILY, TITLEBAR_H, apply_theme, palette};
use crate::traffic::ConnectionsDelegate;
use crate::ui_diff::{UiDiff, overview_fp, proxies_header_fp, root_notify_needed, traffic_fp};
use crate::update::{UpdaterEvent, spawn_update_loop};
use crate::widgets::{RadialPulseKind, radial_base_state, tip};
use weir_contract::{
    AgentControl, AppWhitelistSnapshot, DataPlaneSnapshot, ProxyNodeSnapshot, SupervisorSnapshot,
    infer_region, normalize_region, weir_text,
};

gpui_kit::actions!(
    weir,
    [
        OpenCommandPalette,
        GoOverview,
        GoProxies,
        GoTraffic,
        GoSettings
    ]
);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TakeoverMemory {
    SystemProxy,
    Tun,
}

impl TakeoverMemory {
    pub fn from_snapshot(raw: Option<&str>) -> Option<Self> {
        match raw {
            Some("system_proxy") => Some(Self::SystemProxy),
            Some("tun") => Some(Self::Tun),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct ModePending {
    previous: ProxyMode,
    target: ProxyMode,
}

#[derive(Clone, Copy, Debug)]
struct SystemProxyPending {
    previous: bool,
    target: bool,
}

/// Overview master-switch pill copy for every core/takeover/pause combination.
pub(crate) fn master_pill_text(
    testing_active: bool,
    core_ready: bool,
    tun_enabled: bool,
    system_proxy_on: bool,
    remembered: Option<TakeoverMemory>,
) -> &'static str {
    if testing_active {
        return weir_text!("测试延迟中", "Testing latency");
    }
    if core_ready {
        if tun_enabled {
            weir_text!(
                "虚拟网卡中 · 点击暂停",
                "Virtual adapter on · click to pause"
            )
        } else if system_proxy_on {
            weir_text!("系统代理中 · 点击暂停", "System proxy on · click to pause")
        } else {
            weir_text!("核心就绪 · 点击暂停", "Core ready · click to pause")
        }
    } else {
        match remembered {
            Some(TakeoverMemory::Tun) => {
                weir_text!("已暂停 · 点击恢复虚拟网卡", "Paused · click to resume TUN")
            }
            Some(TakeoverMemory::SystemProxy) => weir_text!(
                "已暂停 · 点击恢复系统代理",
                "Paused · click to resume system proxy"
            ),
            None => weir_text!("已暂停 · 点击恢复核心", "Paused · click to resume core"),
        }
    }
}

/// Ctrl+K command-palette copy for the master switch row, derived from the
/// same state as the overview pill and tray.
pub(crate) fn master_command_row(
    core_ready: bool,
    tun_enabled: bool,
    system_proxy_on: bool,
    remembered: Option<TakeoverMemory>,
) -> (&'static str, &'static str) {
    if core_ready {
        if tun_enabled {
            (
                weir_text!(
                    "暂停核心与虚拟网卡 (TUN)",
                    "Pause core & virtual adapter (TUN)"
                ),
                weir_text!(
                    "先安全回收虚拟网卡，再暂停核心并记住该方式",
                    "Safely release the virtual adapter, then pause the core and remember this mode"
                ),
            )
        } else if system_proxy_on {
            (
                weir_text!("暂停核心与系统代理", "Pause core & system proxy"),
                weir_text!(
                    "先还原系统代理，再暂停核心并记住该方式",
                    "Restore the system proxy, then pause the core and remember this mode"
                ),
            )
        } else {
            (
                weir_text!("暂停核心", "Pause core"),
                weir_text!(
                    "停止本地核心；主机保持直连，不改变接管方式",
                    "Stop the local core; host stays direct, takeover mode unchanged"
                ),
            )
        }
    } else {
        match remembered {
            Some(TakeoverMemory::Tun) => (
                weir_text!(
                    "恢复核心与虚拟网卡 (TUN)",
                    "Resume core & virtual adapter (TUN)"
                ),
                weir_text!(
                    "一键恢复后台核心与暂停前的虚拟网卡接管",
                    "Restore the background core and the paused virtual adapter takeover in one click"
                ),
            ),
            Some(TakeoverMemory::SystemProxy) => (
                weir_text!("恢复核心与系统代理", "Resume core & system proxy"),
                weir_text!(
                    "一键恢复后台核心与暂停前的系统代理接管",
                    "Restore the background core and the paused system proxy takeover in one click"
                ),
            ),
            None => (
                weir_text!("恢复核心", "Resume core"),
                weir_text!(
                    "重新启动本地核心；保持未接管",
                    "Restart the local core; stay in direct mode"
                ),
            ),
        }
    }
}

pub(crate) fn latency_test_allowed(testing_active: bool, has_active_node: bool) -> bool {
    !testing_active && has_active_node
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Page {
    #[default]
    Overview,
    Proxies,
    Traffic,
    Settings,
}

impl Page {
    pub const ALL: [Self; 4] = [Self::Overview, Self::Proxies, Self::Traffic, Self::Settings];

    pub fn label(self) -> &'static str {
        match self {
            Self::Overview => weir_text!("概览", "Overview"),
            Self::Proxies => weir_text!("节点", "Nodes"),
            Self::Traffic => weir_text!("流量", "Traffic"),
            Self::Settings => weir_text!("设置", "Settings"),
        }
    }

    pub fn icon(self) -> IconName {
        match self {
            Self::Overview => IconName::LayoutDashboard,
            Self::Proxies => IconName::Network,
            Self::Traffic => IconName::ChartPie,
            Self::Settings => IconName::Settings,
        }
    }
}

#[derive(Clone)]
pub struct LaunchOptions {
    pub page: Page,
    pub dark: bool,
    pub compact: bool,
    pub open_command: bool,
    pub open_sheet: bool,
    pub open_config: bool,
    pub open_advanced: bool,
    pub simulate_config_error: bool,
    pub node_id: Option<usize>,
    pub mock: bool,
    pub minimized: bool,
    pub open_console: bool,
    pub console_sandbox: Option<String>,
    pub open_about: bool,
    pub open_feedback: bool,
    pub open_subscriptions: bool,
    pub open_whitelist: bool,
    pub rollback_notice: Option<String>,
}

impl Default for LaunchOptions {
    fn default() -> Self {
        Self {
            page: Page::Overview,
            dark: false,
            compact: false,
            open_command: false,
            open_sheet: false,
            open_config: false,
            open_advanced: false,
            simulate_config_error: false,
            node_id: None,
            mock: false,
            minimized: false,
            open_console: false,
            console_sandbox: None,
            open_about: false,
            open_feedback: false,
            open_subscriptions: false,
            open_whitelist: false,
            rollback_notice: None,
        }
    }
}

#[derive(Clone)]
pub struct SettingsState {
    pub reduce_motion: bool,
    pub launch_at_login: bool,
    pub start_minimized: bool,
    pub update_mode: String,
    pub update_track: String,
    pub agent_control: AgentControl,
    pub show_dev_bug_button: bool,
}

impl Default for SettingsState {
    fn default() -> Self {
        Self {
            reduce_motion: false,
            launch_at_login: false,
            start_minimized: true,
            update_mode: "auto".to_string(),
            update_track: "stable".to_string(),
            agent_control: AgentControl::ReadOnly,
            show_dev_bug_button: true,
        }
    }
}

/// One Selector strategy group as shown on the Nodes page.
#[derive(Clone)]
pub struct GroupUi {
    pub name: String,
    pub now: String,
    pub nodes: Vec<NodeInfo>,
    pub active_node_id: usize,
}

pub struct WeirApp {
    pub(crate) focus_handle: FocusHandle,
    pub(crate) page: Page,
    pub(crate) dark: bool,
    pub(crate) snapshot: Snapshot,
    pub(crate) proxy_on: bool,
    pub(crate) mode: ProxyMode,
    /// Nodes of the primary strategy group (drives overview + CLI active node).
    pub(crate) nodes: Vec<NodeInfo>,
    pub(crate) active_node_id: usize,
    /// All Selector strategy groups from the live controller.
    pub(crate) groups: Vec<GroupUi>,
    pub(crate) selected_group: usize,
    pub(crate) testing_active: bool,
    pub(crate) testing_all: bool,
    pub(crate) radial: Entity<RadialEntity>,
    diff: UiDiff,
    mode_pending: Option<ModePending>,
    system_proxy_pending: Option<SystemProxyPending>,
    tun_optimistic: Option<bool>,
    synced_nodes_proxy_rev: u64,
    synced_groups_proxy_rev: u64,
    synced_connections_rev: u64,
    synced_traffic_history: bool,
    history_rev: u64,
    proxies_regions: Vec<(&'static str, usize)>,
    delay_generation_seen: u64,
    delay_batch_seq_seen: u64,
    delay_results_cache: std::collections::BTreeMap<String, Option<u16>>,
    pub(crate) testing_generation: Option<u64>,
    window_presented: bool,
    seen_visible: bool,
    first_frame_rendered: bool,
    first_frame_at: Option<Instant>,
    first_snapshot_at: Option<Instant>,
    page_fade_seq: u64,
    stats_enabled: bool,
    stats_root_renders: u64,
    stats_snapshots: u64,
    stats_last_log: Instant,
    pub(crate) update_ready: Option<String>,
    pub(crate) update_available: Option<String>,
    pub(crate) update_status: String,
    pub(crate) update_last_check: String,
    pub(crate) rollback_notice: Option<String>,
    updater_rx: Receiver<UpdaterEvent>,
    pub(crate) test_start_tick: u64,
    pub(crate) test_nonce: u32,
    pub(crate) proxy_region: Option<&'static str>,
    pub(crate) settings: SettingsState,
    pub(crate) proxies_list: Entity<ListState<ProxiesDelegate>>,
    pub(crate) proxies_search: Entity<InputState>,
    pub(crate) traffic_table: Entity<TableState<ConnectionsDelegate>>,
    pub(crate) traffic_filter: Entity<InputState>,
    pub(crate) command_state: Entity<CommandState>,
    pub(crate) config: ConfigUiState,
    pub(crate) supervisor: Option<SupervisorSnapshot>,
    pub(crate) validate_base_seq: u64,
    pub(crate) bridge: BridgeHandle,
    pub(crate) mock_mode: bool,
    pub(crate) prefs: StoredPrefs,
    mock_rx: Option<Receiver<Snapshot>>,
    /// True while the window is minimized/occluded: polling, WS processing and
    /// the radial matrix animation are all suspended (0 Hz idle).
    pub(crate) window_paused: bool,
    paused_flag: Arc<AtomicBool>,
    resume_tx: smol::channel::Sender<()>,
    pub(crate) tun_pending: bool,
    pub(crate) core_pending: bool,
    pub(crate) tun_notice: Option<String>,
    pub(crate) takeover_notice: Option<String>,
    pub(crate) tun_error: Option<String>,
    pub(crate) console: Option<crate::console::ConsoleState>,
    pub(crate) console_sandbox: Option<String>,
    pub(crate) about_copied: bool,
    pub(crate) feedback_category: Option<String>,
    pub(crate) feedback_summary: Entity<InputState>,
    pub(crate) feedback_steps: Entity<InputState>,
    pub(crate) feedback_include_diag: bool,
    pub(crate) feedback_copied: bool,
    pub(crate) feedback_status: Option<String>,
    pub(crate) onboarding_url_input: Entity<InputState>,
    pub(crate) subscription_url_input: Entity<InputState>,
    pub(crate) whitelist_path_input: Entity<InputState>,
    pub(crate) running_apps: Vec<RunningApp>,
    pub(crate) whitelist_pending_view: Option<AppWhitelistSnapshot>,
    last_subscription_notice: String,
    last_subscription_busy: bool,
    _subscriptions: Vec<Subscription>,
}

pub(crate) fn is_compact(window: &Window) -> bool {
    let viewport = window.viewport_size();
    viewport.width < px(960.) || viewport.height < px(700.)
}

fn node_info_from_proxy(ix: usize, proxy: &ProxyNodeSnapshot, group_name: &str) -> NodeInfo {
    let region = if proxy.region.trim().is_empty() {
        infer_region(&proxy.name).to_string()
    } else {
        normalize_region(&proxy.region).to_string()
    };
    NodeInfo {
        id: ix,
        region,
        group: group_name.to_string(),
        code: format!("{:02}", ix + 1),
        name: proxy.name.clone(),
        protocol: proxy.kind.to_uppercase(),
        multiplier: "live".to_string(),
        base_latency: 0,
        timeout: false,
        real: true,
        tested: proxy.tested,
        latency: proxy.latency_ms,
    }
}

fn primary_nodes_from_data(data: &DataPlaneSnapshot) -> (Vec<NodeInfo>, usize) {
    if let Some(group) = data.groups.first() {
        let mut nodes = Vec::with_capacity(group.nodes.len());
        let mut active = 0usize;
        for (ix, proxy) in group.nodes.iter().enumerate() {
            if proxy.active || (!group.now.is_empty() && proxy.name == group.now) {
                active = ix;
            }
            nodes.push(node_info_from_proxy(ix, proxy, &group.name));
        }
        return (nodes, active);
    }
    let mut nodes = Vec::with_capacity(data.proxies.len());
    let mut active = 0usize;
    for (ix, proxy) in data.proxies.iter().enumerate() {
        if proxy.active {
            active = ix;
        }
        nodes.push(node_info_from_proxy(ix, proxy, &proxy.group));
    }
    (nodes, active)
}

fn overlay_delay_results(
    cache: &std::collections::BTreeMap<String, Option<u16>>,
    nodes: &mut [NodeInfo],
) {
    if cache.is_empty() {
        return;
    }
    for node in nodes.iter_mut() {
        if let Some(value) = cache.get(&node.name) {
            node.tested = true;
            node.latency = *value;
        }
    }
}

impl WeirApp {
    pub(crate) fn new(window: &mut Window, cx: &mut Context<Self>, launch: LaunchOptions) -> Self {
        let focus_handle = cx.focus_handle();
        let prefs = StoredPrefs::load();
        let settings = SettingsState {
            reduce_motion: prefs.reduce_motion,
            launch_at_login: prefs.launch_at_login,
            start_minimized: prefs.start_minimized,
            update_mode: prefs.update_mode.clone(),
            update_track: prefs.update_track.clone(),
            agent_control: prefs.agent_control,
            show_dev_bug_button: prefs.show_dev_bug_button,
        };
        let (initial, mock_rx, nodes, active_node_id, initial_proxy_on) = if launch.mock {
            let (initial, rx) = spawn_mock(MockState::new());
            let nodes = build_nodes();
            let active = launch
                .node_id
                .unwrap_or(0)
                .min(nodes.len().saturating_sub(1));
            (initial, Some(rx), nodes, active, true)
        } else {
            (Snapshot::empty(), None, Vec::new(), 0, false)
        };
        let groups = if launch.mock {
            vec![GroupUi {
                name: weir_text!("模拟节点", "Mock nodes").to_string(),
                now: nodes
                    .get(active_node_id)
                    .map(|node| node.name.clone())
                    .unwrap_or_default(),
                nodes: nodes.clone(),
                active_node_id,
            }]
        } else {
            Vec::new()
        };
        let weak_app = cx.weak_entity();

        let mut delegate = ProxiesDelegate::new(nodes.clone(), active_node_id, weak_app.clone());
        delegate.jitter = initial.jitter as i32;
        let initial_position = delegate.active_position();
        let proxies_list = cx.new(|cx| ListState::new(delegate, window, cx));
        proxies_list.update(cx, |list, cx| {
            list.set_selected_index(
                initial_position.map(|row| IndexPath::default().row(row)),
                window,
                cx,
            );
        });

        let proxies_search = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(weir_text!("搜索节点或地区…", "Search nodes or regions…"))
        });

        let traffic_filter = cx.new(|cx| {
            InputState::new(window, cx).placeholder(weir_text!(
                "筛选主机、进程或规则…",
                "Filter hosts, processes, or rules…"
            ))
        });

        let feedback_summary = cx.new(|cx| {
            InputState::new(window, cx).placeholder(weir_text!(
                "用一两句话说明发生了什么…",
                "Describe what happened in a sentence or two…"
            ))
        });
        let feedback_steps = cx.new(|cx| {
            InputState::new(window, cx).placeholder(weir_text!(
                "例如：1. 打开软件 2. 点击… 3. 看到…",
                "e.g. 1. Open the app 2. Click… 3. See…"
            ))
        });
        let onboarding_url_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(weir_text!(
                "粘贴订阅链接（https://…）",
                "Paste subscription URL (https://…)"
            ))
        });
        let subscription_url_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(weir_text!(
                "粘贴新的订阅链接…",
                "Paste a new subscription URL…"
            ))
        });
        let whitelist_path_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(weir_text!(
                "输入应用名、.exe 或目录路径…",
                "App name, .exe or folder path…"
            ))
        });

        let traffic_compact = is_compact(window);
        let traffic_table = cx.new(|cx| {
            TableState::new(
                ConnectionsDelegate::new(&initial, weak_app.clone(), traffic_compact),
                window,
                cx,
            )
            .col_movable(false)
            .col_resizable(false)
            .sortable(false)
            .col_selectable(false)
            .cell_selectable(false)
        });

        let command_state = cx.new(|cx| CommandState::new(window, cx));

        let mut subscriptions = Vec::new();
        let proxy_search_source = proxies_search.clone();
        subscriptions.push(cx.subscribe_in(
            &proxies_search,
            window,
            move |this: &mut WeirApp, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::Change) {
                    let query = proxy_search_source.read(cx).value().to_string();
                    this.set_proxy_query(query, window, cx);
                }
            },
        ));

        let traffic_filter_source = traffic_filter.clone();
        subscriptions.push(cx.subscribe_in(
            &traffic_filter,
            window,
            move |this: &mut WeirApp, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::Change) {
                    let query = traffic_filter_source.read(cx).value().to_string();
                    this.set_connection_filter(query, window, cx);
                }
            },
        ));

        subscriptions.push(cx.subscribe_in(
            &feedback_summary,
            window,
            move |this: &mut WeirApp, _, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) {
                    this.feedback_copied = false;
                    this.feedback_status = None;
                    cx.notify();
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &feedback_steps,
            window,
            move |this: &mut WeirApp, _, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) {
                    this.feedback_copied = false;
                    this.feedback_status = None;
                    cx.notify();
                }
            },
        ));

        subscriptions.push(cx.subscribe_in(
            &proxies_list,
            window,
            move |this: &mut WeirApp, _, event: &ListEvent, window, cx| {
                if let ListEvent::Confirm(ix) = event {
                    let node_id = this.proxies_list.read(cx).delegate().node_id_at(*ix);
                    if let Some(node_id) = node_id {
                        this.select_node(node_id, window, cx);
                    }
                }
            },
        ));

        subscriptions.push(cx.observe_window_visibility(
            window,
            |this: &mut WeirApp, visibility, _window, cx| {
                let visible = matches!(visibility, WindowVisibility::Visible);
                this.set_window_visible(visible, cx);
            },
        ));

        subscriptions.push(
            cx.observe_window_bounds(window, |this: &mut WeirApp, window, cx| {
                this.sync_traffic_compact_layout(window, cx);
            }),
        );

        let paused_flag = Arc::new(AtomicBool::new(false));
        let (resume_tx, resume_rx) = smol::channel::unbounded::<()>();
        let task_paused = paused_flag.clone();
        let radial = cx.new(|_| RadialEntity::new());
        cx.set_reduce_motion(settings.reduce_motion);
        let stats_enabled = std::env::var("WEIR_UI_STATS")
            .map(|value| value.trim() == "1")
            .unwrap_or(false);
        let mut app = Self {
            focus_handle: focus_handle.clone(),
            page: launch.page,
            dark: launch.dark,
            snapshot: initial,
            proxy_on: initial_proxy_on,
            mode: ProxyMode::Rule,
            nodes,
            active_node_id,
            groups,
            selected_group: 0,
            testing_active: false,
            testing_all: false,
            radial,
            diff: UiDiff::default(),
            mode_pending: None,
            system_proxy_pending: None,
            tun_optimistic: None,
            synced_nodes_proxy_rev: 0,
            synced_groups_proxy_rev: 0,
            synced_connections_rev: 0,
            synced_traffic_history: false,
            history_rev: 0,
            proxies_regions: Vec::new(),
            delay_generation_seen: 0,
            delay_batch_seq_seen: 0,
            delay_results_cache: std::collections::BTreeMap::new(),
            testing_generation: None,
            window_presented: false,
            seen_visible: false,
            first_frame_rendered: false,
            first_frame_at: None,
            first_snapshot_at: None,
            page_fade_seq: 0,
            stats_enabled,
            stats_root_renders: 0,
            stats_snapshots: 0,
            stats_last_log: Instant::now(),
            update_ready: None,
            update_available: None,
            update_status: String::new(),
            update_last_check: String::new(),
            rollback_notice: launch.rollback_notice,
            updater_rx: spawn_update_loop(
                crate::config::runtime_home(),
                std::env::current_exe().unwrap_or_default(),
                weir_contract::build_info::DISPLAY_VERSION,
            ),
            test_start_tick: 0,
            test_nonce: 0,
            proxy_region: None,
            settings,
            proxies_list,
            proxies_search,
            traffic_table,
            traffic_filter,
            command_state,
            config: if launch.mock {
                ConfigUiState::mock(launch.simulate_config_error)
            } else {
                ConfigUiState::offline()
            },
            supervisor: None,
            validate_base_seq: 0,
            bridge: spawn_bridge(),
            mock_mode: launch.mock,
            prefs,
            mock_rx,
            window_paused: false,
            paused_flag,
            resume_tx,
            tun_pending: false,
            core_pending: false,
            tun_notice: None,
            takeover_notice: None,
            tun_error: None,
            console: launch
                .open_console
                .then(|| crate::console::ConsoleState::new(launch.console_sandbox.clone())),
            console_sandbox: launch.console_sandbox.clone(),
            about_copied: false,
            feedback_category: None,
            feedback_summary,
            feedback_steps,
            feedback_include_diag: true,
            feedback_copied: false,
            feedback_status: None,
            onboarding_url_input,
            subscription_url_input,
            whitelist_path_input,
            running_apps: Vec::new(),
            whitelist_pending_view: None,
            last_subscription_notice: String::new(),
            last_subscription_busy: false,
            _subscriptions: subscriptions,
        };
        app.sync_radial(cx);
        let loop_started = Instant::now();

        cx.spawn(async move |this, cx| {
            loop {
                let tick_ms = if loop_started.elapsed() < Duration::from_millis(1500) {
                    25
                } else {
                    200
                };
                smol::Timer::after(Duration::from_millis(tick_ms)).await;
                if task_paused.load(Ordering::Relaxed) {
                    // Hidden/minimized: park this task until the window is visible again.
                    let _ = resume_rx.recv().await;
                    continue;
                }
                let updated = this.update(cx, |app, cx| {
                    if crate::runtime::shell_exit_requested() {
                        cx.quit();
                        return;
                    }
                    // Hidden/minimized: no 5 Hz drain, no WS-driven state application,
                    // no radial phase advance. The observer resumes us instantly.
                    if app.window_paused {
                        return;
                    }
                    let mut latest = None;
                    if let Some(rx) = app.mock_rx.as_ref() {
                        while let Ok(snapshot) = rx.try_recv() {
                            latest = Some(snapshot);
                        }
                    }
                    if let Some(snapshot) = latest {
                        app.apply_snapshot(snapshot, cx);
                    }
                    let mut events = Vec::new();
                    while let Ok(event) = app.bridge.rx.try_recv() {
                        events.push(event);
                    }
                    for event in events {
                        match event {
                            BridgeEvent::Snapshot(snapshot) => {
                                app.apply_supervisor_snapshot(*snapshot, cx);
                            }
                            BridgeEvent::Offline(reason) => {
                                app.apply_supervisor_offline(&reason, cx);
                            }
                            BridgeEvent::ActionResult { op, ok, message } => {
                                app.apply_bridge_action(op, ok, message, cx);
                            }
                        }
                    }
                    while let Ok(event) = app.updater_rx.try_recv() {
                        match event {
                            UpdaterEvent::Ready(version) => {
                                app.update_ready = Some(version);
                                app.update_available = None;
                                cx.notify();
                            }
                            UpdaterEvent::Available(version) => {
                                app.update_available = Some(version);
                                cx.notify();
                            }
                            UpdaterEvent::Status { line, last_check } => {
                                app.update_status = line;
                                if !last_check.is_empty() {
                                    app.update_last_check = last_check;
                                }
                                cx.notify();
                            }
                        }
                    }
                    if app.config.validating
                        && app.supervisor.is_some()
                        && app
                            .supervisor
                            .as_ref()
                            .map(|s| s.config.seq != app.validate_base_seq)
                            .unwrap_or(false)
                    {
                        app.config.validating = false;
                    }
                    app.tick_traffic_freeze(cx);
                    if app.stats_enabled && app.stats_last_log.elapsed() >= Duration::from_secs(6) {
                        let (ticker_spawns, edge_starts, pulse_starts) =
                            crate::radial::debug_counters();
                        tracing::info!(
                            target: "weir::stats",
                            root_renders = app.stats_root_renders,
                            radial_renders = crate::radial::render_count(),
                            snapshots = app.stats_snapshots,
                            ticker_spawns,
                            edge_starts,
                            pulse_starts,
                            "ui render stats"
                        );
                        app.stats_root_renders = 0;
                        app.stats_snapshots = 0;
                        app.stats_last_log = Instant::now();
                    }
                    app.tick_console(cx);
                });
                if updated.is_err() {
                    break;
                }
            }
        })
        .detach();

        focus_handle.focus(window, cx);
        app
    }

    pub(crate) fn tun_enabled(&self) -> bool {
        if let Some(target) = self.tun_optimistic {
            return target;
        }
        self.supervisor
            .as_ref()
            .map(|snapshot| snapshot.tun.enabled)
            .unwrap_or(false)
    }

    pub(crate) fn takeover_memory(&self) -> Option<TakeoverMemory> {
        TakeoverMemory::from_snapshot(
            self.supervisor
                .as_ref()
                .and_then(|snapshot| snapshot.paused_takeover.as_deref()),
        )
    }

    /// Forwards a transient pulse to the radial child entity only.
    pub(crate) fn trigger_radial_pulse(&mut self, kind: RadialPulseKind, cx: &mut Context<Self>) {
        if self.settings.reduce_motion || self.window_paused || self.page != Page::Overview {
            return;
        }
        self.radial
            .update(cx, |radial, cx| radial.trigger_pulse(kind, cx));
    }

    pub(crate) fn sync_radial(&mut self, cx: &mut Context<Self>) {
        let base = radial_base_state(
            self.proxy_on,
            self.tun_enabled() || self.config.system_proxy_on,
            self.config.issue.is_some(),
        );
        let testing_progress = self.testing_progress();
        let reduce_motion = self.settings.reduce_motion;
        let paused = self.window_paused;
        let active = self.page == Page::Overview && self.console.is_none();
        self.radial.update(cx, |radial, cx| {
            radial.set_inputs(base, testing_progress, reduce_motion, paused, active, cx);
        });
    }

    /// Presents the hidden window once warm-up data or the short 150 ms cap is
    /// reached, so the first visible frame is already populated.
    pub(crate) fn begin_presentation(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.window_presented {
            return;
        }
        cx.spawn_in(window, async move |this, cx| {
            loop {
                let done = this
                    .update_in(cx, |app, window, cx| {
                        if app.window_presented {
                            return true;
                        }
                        let warm_ms = crate::start_elapsed_ms();
                        let snapshot_ready = app.first_snapshot_at.is_some() || app.mock_mode;
                        let frame_ready = app.first_frame_rendered;
                        let grace_elapsed = app.first_frame_at.is_some_and(|frame_at| {
                            frame_at.elapsed() >= Duration::from_millis(150)
                        });
                        if (frame_ready && (snapshot_ready || grace_elapsed)) || warm_ms >= 600 {
                            app.window_presented = true;
                            app.seen_visible = true;
                            window.activate_window();
                            window.refresh();
                            app.sync_radial(cx);
                            cx.notify();
                            tracing::info!(
                                target: "weir::shell",
                                elapsed_ms = crate::start_elapsed_ms(),
                                snapshot_ready,
                                first_frame = frame_ready,
                                "shell window presented"
                            );
                            return true;
                        }
                        window.refresh();
                        false
                    })
                    .unwrap_or(true);
                if done {
                    break;
                }
                smol::Timer::after(Duration::from_millis(8)).await;
            }
        })
        .detach();
    }

    pub(crate) fn present_minimized(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.window_presented {
            return;
        }
        self.window_presented = true;
        self.seen_visible = true;
        window.minimize_window();
        self.set_window_visible(false, cx);
        tracing::info!(
            target: "weir::shell",
            elapsed_ms = crate::start_elapsed_ms(),
            "shell window presented minimized"
        );
    }

    pub(crate) fn clear_paused_takeover(&mut self, cx: &mut Context<Self>) {
        if self.core_pending || self.tun_pending || self.supervisor.is_none() {
            return;
        }
        self.takeover_notice = None;
        self.tun_error = None;
        self.bridge.send(BridgeCommand::ClearPausedTakeover);
        self.sync_radial(cx);
        cx.notify();
    }

    pub(crate) fn dismiss_status_capsule(&mut self, cx: &mut Context<Self>) {
        self.tun_error = None;
        self.tun_notice = None;
        self.takeover_notice = None;
        cx.notify();
    }

    pub(crate) fn test_shift(&self) -> i32 {
        ((self.test_nonce as i32 * 7) % 9) - 4
    }

    pub(crate) fn testing_progress(&self) -> Option<f32> {
        if !self.testing_active {
            return None;
        }
        if !self.mock_mode {
            if let Some(supervisor) = self.supervisor.as_ref() {
                let delay = &supervisor.data.delay_test;
                if delay.running && delay.total > 0 {
                    return Some((delay.done as f32 / delay.total as f32).clamp(0.04, 1.0));
                }
            }
            return Some(0.04);
        }
        let ticks = self.snapshot.tick.saturating_sub(self.test_start_tick) as f32;
        Some((0.12 + ticks * 0.24).min(0.92))
    }

    pub(crate) fn sync_traffic_compact_layout(&mut self, window: &Window, cx: &mut Context<Self>) {
        let compact = is_compact(window);
        let mut changed = false;
        self.traffic_table.update(cx, |table, cx| {
            if table.delegate_mut().set_compact(compact) {
                table.refresh(cx);
                changed = true;
            }
        });
        if changed {
            cx.notify();
        }
    }

    /// Window became hidden or visible again.
    pub(crate) fn set_window_visible(&mut self, visible: bool, cx: &mut Context<Self>) {
        if visible {
            self.seen_visible = true;
        } else if !self.seen_visible {
            // Initial hidden-window warm-up keeps polling for the first snapshot.
            return;
        }
        if visible == !self.window_paused {
            return;
        }
        self.window_paused = !visible;
        self.paused_flag.store(!visible, Ordering::Relaxed);
        self.bridge.set_visible(visible);
        if visible {
            let _ = self.resume_tx.try_send(());
        }
        tracing::info!(
            target: "weir::shell",
            visible,
            "window visibility changed; polling pause={}",
            self.window_paused
        );
        self.sync_radial(cx);
        if visible {
            cx.notify();
        }
    }

    pub(crate) fn start_tun_enable(&mut self, enabled: bool, cx: &mut Context<Self>) {
        if self.tun_pending || self.core_pending {
            return;
        }
        if self.supervisor.is_none() {
            self.tun_error = Some(
                weir_text!(
                    "后台核心离线，无法切换虚拟网卡",
                    "Background core offline; cannot toggle the virtual adapter"
                )
                .to_string(),
            );
            cx.notify();
            return;
        }
        self.tun_pending = true;
        self.tun_optimistic = Some(enabled);
        self.tun_error = None;
        self.takeover_notice = None;
        self.tun_notice = Some(if enabled {
            weir_text!(
                "正在开启虚拟网卡并交接后台核心…",
                "Enabling the virtual adapter and handing over the core…"
            )
            .to_string()
        } else {
            weir_text!(
                "正在关闭虚拟网卡并恢复普通模式…",
                "Disabling the virtual adapter and restoring normal mode…"
            )
            .to_string()
        });
        self.bridge.send(BridgeCommand::SetTunEnabled(enabled));
        self.trigger_radial_pulse(
            if enabled {
                RadialPulseKind::TakeoverOn
            } else {
                RadialPulseKind::TakeoverOff
            },
            cx,
        );
        self.sync_radial(cx);
        cx.notify();
    }

    pub(crate) fn begin_install_tun(&mut self, cx: &mut Context<Self>) {
        if self.tun_pending || self.supervisor.is_none() {
            return;
        }
        self.tun_pending = true;
        self.tun_error = None;
        self.tun_notice = Some(
            weir_text!(
                "已请求管理员授权：请在“用户账户控制”窗口核对“Weir TUN Service”并点击“是”…",
                "Admin authorization requested: verify \"Weir TUN Service\" in the User Account Control prompt and click Yes…"
            )
            .to_string(),
        );
        self.bridge.send(BridgeCommand::InstallTunService);
        cx.notify();
    }

    pub(crate) fn begin_update_tun(&mut self, cx: &mut Context<Self>) {
        if self.tun_pending || self.supervisor.is_none() {
            return;
        }
        self.tun_pending = true;
        self.tun_error = None;
        self.tun_notice = Some(
            weir_text!(
                "已请求管理员授权：请在“用户账户控制”窗口核对“Weir TUN Service”并点击“是”…",
                "Admin authorization requested: verify \"Weir TUN Service\" in the User Account Control prompt and click Yes…"
            )
            .to_string(),
        );
        self.bridge.send(BridgeCommand::UpdateTunService);
        cx.notify();
    }

    pub(crate) fn begin_uninstall_tun(&mut self, cx: &mut Context<Self>) {
        if self.tun_pending || self.supervisor.is_none() {
            return;
        }
        self.tun_pending = true;
        self.tun_error = None;
        self.tun_notice = Some(
            weir_text!(
                "正在关闭虚拟网卡；随后会弹出管理员授权窗口（卸载 Weir TUN Service，请点击“是”）…",
                "Disabling the virtual adapter; an admin prompt will follow to remove Weir TUN Service (click Yes)…"
            )
            .to_string(),
        );
        self.bridge.send(BridgeCommand::UninstallTunService);
        cx.notify();
    }

    fn apply_bridge_action(
        &mut self,
        op: &'static str,
        ok: bool,
        message: String,
        cx: &mut Context<Self>,
    ) {
        match op {
            "set_core_enabled" => {
                self.core_pending = false;
                self.tun_notice = None;
                if ok {
                    self.tun_error = None;
                    if message.trim().is_empty() {
                        self.takeover_notice = None;
                    } else {
                        tracing::warn!(target: "weir::core", "core resumed with takeover warning");
                        self.takeover_notice = Some(message);
                    }
                    tracing::info!(target: "weir::core", "master switch action completed");
                } else {
                    tracing::warn!(target: "weir::core", "master switch action failed");
                    self.tun_optimistic = None;
                    if let Some(supervisor) = self.supervisor.as_ref() {
                        self.proxy_on = supervisor.core_running && supervisor.healthy;
                        self.config.system_proxy_on = supervisor.system_proxy.enabled;
                    }
                    self.takeover_notice = None;
                    self.tun_error = Some(message);
                }
                self.sync_radial(cx);
                cx.notify();
            }
            "set_mode" => {
                let pending = self.mode_pending.take();
                if !ok {
                    let previous = pending.map(|pending| pending.previous);
                    if let Some(previous) = previous {
                        self.mode = previous;
                        let pulse = match previous {
                            ProxyMode::Rule => RadialPulseKind::ModeRule,
                            ProxyMode::Global => RadialPulseKind::ModeGlobal,
                            ProxyMode::Direct => RadialPulseKind::ModeDirect,
                        };
                        self.trigger_radial_pulse(pulse, cx);
                    } else if let Some(mode) = self
                        .supervisor
                        .as_ref()
                        .and_then(|snapshot| ProxyMode::from_api(&snapshot.mode))
                    {
                        self.mode = mode;
                    }
                    self.takeover_notice = None;
                    self.tun_error = Some(format!(
                        weir_text!("模式切换失败：{}", "Mode switch failed: {}"),
                        message
                    ));
                    tracing::warn!(target: "weir::core", "mode switch failed: {message}");
                }
                self.sync_radial(cx);
                cx.notify();
            }
            "set_system_proxy" => {
                let pending = self.system_proxy_pending.take();
                self.tun_notice = None;
                if ok {
                    self.tun_error = None;
                } else {
                    let previous = pending
                        .map(|pending| pending.previous)
                        .or_else(|| {
                            self.supervisor
                                .as_ref()
                                .map(|snapshot| snapshot.system_proxy.enabled)
                        })
                        .unwrap_or(false);
                    self.config.system_proxy_on = previous;
                    self.takeover_notice = None;
                    self.tun_error = Some(format!(
                        weir_text!("系统代理切换失败：{}", "System proxy switch failed: {}"),
                        message
                    ));
                    tracing::warn!(target: "weir::core", "system proxy switch failed: {message}");
                    self.trigger_radial_pulse(
                        if previous {
                            RadialPulseKind::TakeoverOn
                        } else {
                            RadialPulseKind::TakeoverOff
                        },
                        cx,
                    );
                }
                self.sync_radial(cx);
                cx.notify();
            }
            "test_delays" => {
                if !ok {
                    let was_testing = self.testing_active;
                    self.testing_active = false;
                    self.testing_all = false;
                    self.testing_generation = None;
                    self.proxies_list.update(cx, |_list, cx| cx.notify());
                    if !message.trim().is_empty() {
                        self.tun_error = Some(format!(
                            weir_text!("测速未完成：{}", "Speed test incomplete: {}"),
                            message
                        ));
                    }
                    if was_testing {
                        self.trigger_radial_pulse(RadialPulseKind::SonarSettle, cx);
                    }
                    self.sync_radial(cx);
                    cx.notify();
                }
            }
            "test_delays_accepted" => {}
            "set_tun_enabled" => {
                self.tun_pending = false;
                self.tun_notice = None;
                if ok {
                    self.tun_error = None;
                    self.takeover_notice = None;
                    tracing::info!(target: "weir::tun", op, "UI action completed");
                } else {
                    tracing::warn!(target: "weir::tun", op, "UI action failed");
                    self.tun_optimistic = None;
                    self.takeover_notice = None;
                    self.tun_error = Some(message);
                }
                self.sync_radial(cx);
                cx.notify();
            }
            "install_tun_service" | "uninstall_tun_service" | "update_tun_service" => {
                self.tun_pending = false;
                self.tun_notice = None;
                if ok {
                    self.tun_error = None;
                    self.takeover_notice = None;
                    tracing::info!(target: "weir::tun", op, "UI action completed");
                } else {
                    tracing::warn!(target: "weir::tun", op, "UI action failed");
                    self.tun_error = Some(message);
                }
                self.sync_radial(cx);
                cx.notify();
            }
            "subscription_add"
            | "subscription_import_yaml"
            | "subscription_select"
            | "subscription_delete" => {
                if !ok {
                    self.tun_notice = None;
                    self.tun_error = Some(message);
                    cx.notify();
                }
            }
            "subscription_clear_notice" => {}
            "set_app_whitelist" => {
                self.whitelist_pending_view = None;
                if ok {
                    self.tun_error = None;
                } else {
                    self.tun_notice = None;
                    self.tun_error = Some(message);
                }
                cx.notify();
            }
            _ => {}
        }
    }

    fn apply_supervisor_snapshot(&mut self, snapshot: SupervisorSnapshot, cx: &mut Context<Self>) {
        self.stats_snapshots = self.stats_snapshots.wrapping_add(1);
        let first_contact = self.supervisor.is_none();
        let previous_error_seq = self.config.error_seq;
        let had_issue = self.config.issue.is_some();
        let next_issue = snapshot.config.error.as_ref().map(|issue| ConfigIssue {
            file: issue.file.clone(),
            line: issue.line,
            column: issue.column,
            summary: issue.summary.clone(),
            detail: issue.detail.clone(),
        });
        let next_seq = snapshot.config.seq;
        let config_recovered = had_issue && next_issue.is_none();
        if next_issue.is_some() && (!had_issue || previous_error_seq != next_seq) {
            self.config.dismissed_seq = None;
        }
        if next_issue.is_none() {
            self.config.dismissed_seq = None;
        }
        self.config.override_path = snapshot.override_path.clone();
        self.config.effective_path = snapshot.effective_path.clone();
        self.config.core_label = snapshot.core_label();
        self.config.local_proxy = snapshot.local_proxy();
        self.config.checked_at = snapshot.config.checked_at.clone();
        self.config.duration_ms = snapshot.config.duration_ms;
        self.config.issue = next_issue;
        self.config.error_seq = next_seq;
        self.config.core_running = snapshot.core_running && snapshot.healthy;
        self.config.slot = snapshot.slot.clone();
        self.config.last_good_at = snapshot.config.last_good_at.clone();
        if self.config.validating && next_seq != self.validate_base_seq {
            self.config.validating = false;
        }

        // Optimistic values stay visible until the snapshot confirms them or an
        // action result rolls them back.
        if let Some(pending) = self.system_proxy_pending {
            if !self.core_pending && snapshot.system_proxy.enabled == pending.target {
                self.system_proxy_pending = None;
                self.config.system_proxy_on = pending.target;
            }
        } else if !self.core_pending {
            self.config.system_proxy_on = snapshot.system_proxy.enabled;
        }
        if let Some(target) = self.tun_optimistic
            && !self.core_pending
            && snapshot.tun.enabled == target
        {
            self.tun_optimistic = None;
        }
        let mut testing_flags_changed = false;
        if !self.core_pending {
            let ready = snapshot.core_running && snapshot.healthy;
            self.proxy_on = ready;
            if !ready && (self.testing_active || self.testing_all) {
                self.testing_active = false;
                self.testing_all = false;
                self.testing_generation = None;
                testing_flags_changed = true;
            }
        }
        if let Some(pending) = self.mode_pending {
            if let Some(mode) = ProxyMode::from_api(&snapshot.mode)
                && mode == pending.target
            {
                self.mode = mode;
                self.mode_pending = None;
            }
        } else if let Some(mode) = ProxyMode::from_api(&snapshot.mode) {
            self.mode = mode;
        }
        if first_contact {
            tracing::info!(
                target: "weir::bridge",
                supervisor_pid = snapshot.supervisor_pid,
                slot = %snapshot.slot,
                mixed_port = snapshot.mixed_port,
                proxies = snapshot.data.proxies.len(),
                groups = snapshot.data.groups.len(),
                ws_traffic = snapshot.data.ws_traffic,
                ws_connections = snapshot.data.ws_connections,
                elapsed_ms = crate::start_elapsed_ms(),
                "shell connected to L1 supervisor"
            );
        }
        self.supervisor = Some(snapshot);
        if let Some(supervisor) = self.supervisor.as_ref() {
            let subs = &supervisor.subscriptions;
            let became_idle = self.last_subscription_busy && !subs.busy;
            self.last_subscription_busy = subs.busy;
            if (!subs.last_notice.is_empty()
                && (subs.last_notice != self.last_subscription_notice || became_idle))
                || (subs.last_notice_error && subs.last_notice != self.last_subscription_notice)
            {
                self.last_subscription_notice = subs.last_notice.clone();
                if subs.last_notice_error {
                    self.tun_notice = None;
                    self.tun_error = Some(subs.last_notice.clone());
                } else {
                    self.tun_error = None;
                    self.tun_notice = Some(subs.last_notice.clone());
                }
            }
            if self.whitelist_pending_view.as_ref() == Some(&supervisor.app_whitelist) {
                self.whitelist_pending_view = None;
            }
        }
        if self.first_snapshot_at.is_none() {
            self.first_snapshot_at = Some(Instant::now());
            tracing::info!(
                target: "weir::shell",
                elapsed_ms = crate::start_elapsed_ms(),
                "shell first snapshot ready"
            );
        }
        let shell_changed = self
            .supervisor
            .as_ref()
            .map(|supervisor| self.diff.observe_shell(supervisor))
            .unwrap_or(false);
        self.snapshot.tick = self.snapshot.tick.wrapping_add(1);
        self.snapshot.ring_phase = (self.snapshot.tick % 360) as u32;
        self.snapshot.jitter = 0;
        if let Some(supervisor) = self.supervisor.as_ref() {
            self.snapshot.traffic_down = supervisor.data.traffic_down.max(0.0);
            self.snapshot.traffic_up = supervisor.data.traffic_up.max(0.0);
        }
        let mut page_changed = false;
        if !self.mock_mode {
            if self.sync_delay_test_from_snapshot(cx) {
                testing_flags_changed = true;
            }
            page_changed = match self.page {
                Page::Overview => self.sync_overview_visible(),
                Page::Proxies => self.sync_proxies_visible(cx),
                Page::Traffic => self.sync_traffic_visible(cx),
                Page::Settings => false,
            };
        }
        self.sync_radial(cx);
        if config_recovered {
            self.trigger_radial_pulse(RadialPulseKind::Recover, cx);
        }
        if root_notify_needed(shell_changed, page_changed, testing_flags_changed) {
            cx.notify();
        }
    }

    fn build_group_views(&self, data: &DataPlaneSnapshot) -> Vec<GroupUi> {
        let mut views: Vec<GroupUi> = Vec::new();
        for group in &data.groups {
            let mut nodes = Vec::with_capacity(group.nodes.len());
            let mut active = 0usize;
            for (ix, proxy) in group.nodes.iter().enumerate() {
                let region = if proxy.region.trim().is_empty() {
                    infer_region(&proxy.name).to_string()
                } else {
                    normalize_region(&proxy.region).to_string()
                };
                let is_active = proxy.active || (!group.now.is_empty() && proxy.name == group.now);
                if is_active {
                    active = ix;
                }
                nodes.push(NodeInfo {
                    id: ix,
                    region,
                    group: group.name.clone(),
                    code: format!("{:02}", ix + 1),
                    name: proxy.name.clone(),
                    protocol: proxy.kind.to_uppercase(),
                    multiplier: "live".to_string(),
                    base_latency: 0,
                    timeout: false,
                    real: true,
                    tested: proxy.tested,
                    latency: proxy.latency_ms,
                });
            }
            views.push(GroupUi {
                name: group.name.clone(),
                now: group.now.clone(),
                nodes,
                active_node_id: active,
            });
        }
        if views.is_empty() && !data.proxies.is_empty() {
            let mut nodes = Vec::with_capacity(data.proxies.len());
            let mut active = 0usize;
            for (ix, proxy) in data.proxies.iter().enumerate() {
                let region = if proxy.region.trim().is_empty() {
                    infer_region(&proxy.name).to_string()
                } else {
                    normalize_region(&proxy.region).to_string()
                };
                if proxy.active {
                    active = ix;
                }
                nodes.push(NodeInfo {
                    id: ix,
                    region,
                    group: proxy.group.clone(),
                    code: format!("{:02}", ix + 1),
                    name: proxy.name.clone(),
                    protocol: proxy.kind.to_uppercase(),
                    multiplier: "live".to_string(),
                    base_latency: 0,
                    timeout: false,
                    real: true,
                    tested: proxy.tested,
                    latency: proxy.latency_ms,
                });
            }
            let name = if data.group.is_empty() {
                weir_text!("策略组", "Proxy group").to_string()
            } else {
                data.group.clone()
            };
            views.push(GroupUi {
                name,
                now: nodes
                    .get(active)
                    .map(|node| node.name.clone())
                    .unwrap_or_default(),
                nodes,
                active_node_id: active,
            });
        }
        views
    }

    fn sync_delay_test_from_snapshot(&mut self, cx: &mut Context<Self>) -> bool {
        let Some(delay) = self
            .supervisor
            .as_ref()
            .map(|supervisor| supervisor.data.delay_test.clone())
        else {
            return false;
        };
        let generation_changed = delay.generation != self.delay_generation_seen;
        if generation_changed {
            self.delay_generation_seen = delay.generation;
            self.delay_batch_seq_seen = 0;
            self.delay_results_cache.clear();
            if self.testing_active && self.testing_generation.is_none() {
                self.testing_generation = Some(delay.generation);
            }
        }
        let batch_is_new = !delay.results.is_empty()
            && (generation_changed || delay.batch_seq != self.delay_batch_seq_seen);
        if batch_is_new {
            self.delay_batch_seq_seen = delay.batch_seq;
            self.apply_delay_batch(&delay.results, cx);
        }
        let bound =
            self.testing_generation.is_some() && self.testing_generation == Some(delay.generation);
        if bound && !delay.running && (self.testing_active || self.testing_all) {
            let was_testing = self.testing_active;
            self.testing_active = false;
            self.testing_all = false;
            self.testing_generation = None;
            self.proxies_list.update(cx, |_list, cx| cx.notify());
            if was_testing {
                self.trigger_radial_pulse(RadialPulseKind::SonarSettle, cx);
            }
            return true;
        }
        false
    }

    fn apply_delay_batch(
        &mut self,
        results: &std::collections::BTreeMap<String, Option<u16>>,
        cx: &mut Context<Self>,
    ) {
        for (name, value) in results {
            self.delay_results_cache.insert(name.clone(), *value);
        }
        let apply = |nodes: &mut Vec<NodeInfo>| {
            for node in nodes.iter_mut() {
                if let Some(value) = results.get(&node.name) {
                    node.tested = true;
                    node.latency = *value;
                }
            }
        };
        apply(&mut self.nodes);
        for group in &mut self.groups {
            apply(&mut group.nodes);
        }
        if self.page == Page::Proxies {
            let list = self.proxies_list.clone();
            list.update(cx, |list, cx| {
                let delegate = list.delegate_mut();
                for node in delegate.nodes.iter_mut() {
                    if let Some(value) = results.get(&node.name) {
                        node.tested = true;
                        node.latency = *value;
                    }
                }
                cx.notify();
            });
        }
    }

    fn sync_overview_visible(&mut self) -> bool {
        let Some(supervisor) = self.supervisor.take() else {
            return false;
        };
        let proxy_rev = supervisor.data.proxy_rev;
        if self.synced_nodes_proxy_rev != proxy_rev {
            let (mut nodes, active) = primary_nodes_from_data(&supervisor.data);
            overlay_delay_results(&self.delay_results_cache, &mut nodes);
            self.nodes = nodes;
            self.active_node_id = active;
            self.synced_nodes_proxy_rev = proxy_rev;
        }
        let fp = overview_fp(
            &supervisor.data,
            &self.nodes,
            self.active_node_id,
            self.testing_active,
            self.snapshot.jitter as i32,
            self.test_shift(),
        );
        self.supervisor = Some(supervisor);
        self.diff.observe_overview(fp)
    }

    fn sync_proxies_visible(&mut self, cx: &mut Context<Self>) -> bool {
        let Some(supervisor) = self.supervisor.take() else {
            return false;
        };
        let proxy_rev = supervisor.data.proxy_rev;
        if self.synced_groups_proxy_rev != proxy_rev {
            let mut views = self.build_group_views(&supervisor.data);
            for view in &mut views {
                overlay_delay_results(&self.delay_results_cache, &mut view.nodes);
            }
            let previous_name = self
                .groups
                .get(self.selected_group)
                .map(|group| group.name.clone());
            let next_selected = previous_name
                .and_then(|name| views.iter().position(|group| group.name == name))
                .unwrap_or(0)
                .min(views.len().saturating_sub(1));
            self.groups = views;
            self.selected_group = next_selected;
            self.synced_groups_proxy_rev = proxy_rev;
            if let Some(primary) = self.groups.first() {
                self.nodes = primary.nodes.clone();
                self.active_node_id = primary.active_node_id;
            } else {
                self.nodes.clear();
                self.active_node_id = 0;
            }
            self.synced_nodes_proxy_rev = proxy_rev;
            let selected_nodes = self
                .groups
                .get(self.selected_group)
                .map(|group| group.nodes.as_slice())
                .unwrap_or(&[]);
            self.proxies_regions = region_breakdown(selected_nodes);
            self.push_selected_group_to_delegate(cx);
        }
        let group_summary: Vec<(String, usize)> = self
            .groups
            .iter()
            .map(|group| (group.name.clone(), group.nodes.len()))
            .collect();
        let fp = proxies_header_fp(
            &group_summary,
            self.selected_group,
            &self.proxies_regions,
            self.proxy_region,
            self.testing_all,
        );
        self.supervisor = Some(supervisor);
        self.diff.observe_proxies(fp)
    }

    fn sync_traffic_visible(&mut self, cx: &mut Context<Self>) -> bool {
        let Some(supervisor) = self.supervisor.take() else {
            return false;
        };
        let connections_rev = supervisor.data.connections_rev;
        if self.synced_connections_rev != connections_rev {
            self.synced_connections_rev = connections_rev;
            let table = self.traffic_table.clone();
            let connections = &supervisor.data.connections;
            table.update(cx, |table, cx| {
                table.delegate_mut().apply_live(connections);
                cx.notify();
            });
        }
        if !self.synced_traffic_history {
            self.synced_traffic_history = true;
            self.ensure_history_shape();
        }
        self.append_traffic_history_sample(&supervisor.data);
        let (total, visible) = {
            let table = self.traffic_table.read(cx);
            let delegate = table.delegate();
            (delegate.total_count(), delegate.visible_count())
        };
        let fp = traffic_fp(&supervisor.data, self.history_rev, total, visible);
        self.supervisor = Some(supervisor);
        self.diff.observe_traffic(fp)
    }

    fn ensure_history_shape(&mut self) {
        if self.snapshot.history.len() != HISTORY_POINTS {
            self.snapshot.history = (0..HISTORY_POINTS)
                .map(|_| TrafficPoint {
                    label: String::new(),
                    down: 0.0,
                    up: 0.0,
                })
                .collect();
        }
    }

    fn append_traffic_history_sample(&mut self, data: &DataPlaneSnapshot) {
        let down = data.traffic_down.max(0.0);
        let up = data.traffic_up.max(0.0);
        let any_activity = down > 0.0
            || up > 0.0
            || self
                .snapshot
                .history
                .iter()
                .any(|point| point.down > 0.0 || point.up > 0.0);
        if !any_activity {
            return;
        }
        self.ensure_history_shape();
        if !self.snapshot.history.is_empty() {
            self.snapshot.history.remove(0);
        }
        self.snapshot.history.push(TrafficPoint {
            label: format!("t{}", self.snapshot.tick),
            down,
            up,
        });
        self.history_rev = self.history_rev.wrapping_add(1);
    }

    pub(crate) fn push_selected_group_to_delegate(&mut self, cx: &mut Context<Self>) {
        let nodes = self
            .groups
            .get(self.selected_group)
            .map(|group| group.nodes.clone())
            .unwrap_or_default();
        let active = self
            .groups
            .get(self.selected_group)
            .map(|group| group.active_node_id)
            .unwrap_or(0);
        if let Some(region) = self.proxy_region
            && !nodes.iter().any(|node| node.region == region)
        {
            self.proxy_region = None;
        }
        let region = self.proxy_region;
        self.proxies_list.update(cx, |list, cx| {
            let delegate = list.delegate_mut();
            delegate.nodes = nodes;
            delegate.active_node_id = active;
            delegate.region = region;
            delegate.apply_filter();
            cx.notify();
        });
    }

    fn apply_supervisor_offline(&mut self, reason: &str, cx: &mut Context<Self>) {
        if self.supervisor.is_some() {
            tracing::warn!(target: "weir::bridge", %reason, "L1 supervisor unreachable; shell keeps last UI state");
        }
        self.supervisor = None;
        self.config.core_running = false;
        self.config.validating = false;
        self.proxy_on = false;
        self.testing_active = false;
        self.testing_all = false;
        self.testing_generation = None;
        self.tun_pending = false;
        self.core_pending = false;
        self.mode_pending = None;
        self.system_proxy_pending = None;
        self.tun_optimistic = None;
        self.tun_notice = None;
        self.diff.reset();
        if !self.mock_mode {
            self.nodes.clear();
            self.active_node_id = 0;
            self.proxy_region = None;
            self.groups.clear();
            self.proxies_regions.clear();
            self.selected_group = 0;
            self.snapshot = Snapshot::empty();
            self.synced_nodes_proxy_rev = 0;
            self.synced_groups_proxy_rev = 0;
            self.synced_connections_rev = 0;
            self.synced_traffic_history = false;
            self.delay_generation_seen = 0;
            self.delay_batch_seq_seen = 0;
            self.delay_results_cache.clear();
            let table = self.traffic_table.clone();
            let snapshot = &self.snapshot;
            table.update(cx, |table, cx| {
                table.delegate_mut().apply_snapshot(snapshot);
                cx.notify();
            });
            self.proxies_list.update(cx, |list, cx| {
                let delegate = list.delegate_mut();
                delegate.nodes.clear();
                delegate.active_node_id = 0;
                delegate.region = None;
                delegate.apply_filter();
                cx.notify();
            });
        }
        self.sync_radial(cx);
        cx.notify();
    }

    pub(crate) fn persist_prefs(&mut self) {
        self.prefs.reduce_motion = self.settings.reduce_motion;
        self.prefs.launch_at_login = self.settings.launch_at_login;
        self.prefs.start_minimized = self.settings.start_minimized;
        self.prefs.update_mode = self.settings.update_mode.clone();
        self.prefs.update_track = self.settings.update_track.clone();
        self.prefs.agent_control = self.settings.agent_control;
        self.prefs.show_dev_bug_button = self.settings.show_dev_bug_button;
        self.prefs.save();
    }

    pub(crate) fn set_agent_control(&mut self, control: AgentControl, cx: &mut Context<Self>) {
        if self.settings.agent_control != control {
            self.settings.agent_control = control;
            self.persist_prefs();
            tracing::info!(target: "weir::settings", mode = control.as_str(), "agent control updated");
            cx.notify();
        }
    }

    pub(crate) fn set_update_mode(&mut self, mode: &str, cx: &mut Context<Self>) {
        self.settings.update_mode = mode.to_string();
        self.persist_prefs();
        cx.notify();
    }

    pub(crate) fn set_update_track(&mut self, track: &str, cx: &mut Context<Self>) {
        self.settings.update_track = track.to_string();
        self.persist_prefs();
        cx.notify();
    }

    pub(crate) fn bottom_capsule_visible(&self) -> bool {
        self.config.capsule_visible()
            || self.rollback_notice.is_some()
            || self.update_ready.is_some()
            || self.update_available.is_some()
            || self.tun_pending
            || self.core_pending
            || self.takeover_notice.is_some()
            || self.tun_error.is_some()
    }

    pub(crate) fn dismiss_rollback_notice(&mut self, cx: &mut Context<Self>) {
        self.rollback_notice = None;
        cx.notify();
    }

    pub(crate) fn dismiss_update_notice(&mut self, cx: &mut Context<Self>) {
        self.update_available = None;
        cx.notify();
    }

    pub(crate) fn toggle_setting(&mut self, key: &str, value: bool, cx: &mut Context<Self>) {
        match key {
            "reduce_motion" => {
                self.settings.reduce_motion = value;
                cx.set_reduce_motion(value);
                self.sync_radial(cx);
            }
            "launch_at_login" => match crate::prefs::apply_auto_launch(value) {
                Ok(()) => self.settings.launch_at_login = value,
                Err(err) => {
                    tracing::warn!(target: "weir::settings", %err, "auto-launch update failed");
                    return;
                }
            },
            "start_minimized" => self.settings.start_minimized = value,
            "show_dev_bug_button" => {
                if weir_contract::build_info::IS_DEV_BUILD {
                    self.settings.show_dev_bug_button = value;
                }
            }
            _ => return,
        }
        self.persist_prefs();
        cx.notify();
    }

    fn apply_snapshot(&mut self, snapshot: Snapshot, cx: &mut Context<Self>) {
        self.snapshot = snapshot;
        let jitter = self.snapshot.jitter as i32;

        if self.page == Page::Proxies {
            let shift = self.test_shift();
            self.proxies_list.update(cx, |list, cx| {
                let delegate = list.delegate_mut();
                delegate.jitter = jitter;
                delegate.test_shift = shift;
                cx.notify();
            });
        }
        if self.page == Page::Traffic {
            let table = self.traffic_table.clone();
            let snapshot = &self.snapshot;
            table.update(cx, |table, cx| {
                table.delegate_mut().apply_snapshot(snapshot);
                cx.notify();
            });
        }
        self.sync_radial(cx);
        cx.notify();
    }

    pub(crate) fn apply_active_node(&mut self, node_id: usize, cx: &mut Context<Self>) {
        if let Some(group) = self.groups.get_mut(self.selected_group) {
            if node_id >= group.nodes.len() {
                return;
            }
            group.active_node_id = node_id;
            group.now = group.nodes[node_id].name.clone();
        }
        if self.selected_group == 0 {
            if node_id >= self.nodes.len() {
                return;
            }
            self.active_node_id = node_id;
        }
        if self.mock_mode {
            self.testing_active = false;
        }
        let shift = self.test_shift();
        self.proxies_list.update(cx, |list, cx| {
            let delegate = list.delegate_mut();
            delegate.active_node_id = node_id;
            delegate.test_shift = shift;
            cx.notify();
        });
        cx.notify();
    }

    pub(crate) fn select_node(
        &mut self,
        node_id: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let changed = self.active_node_id != node_id
            || self
                .groups
                .get(self.selected_group)
                .map(|group| group.active_node_id != node_id)
                .unwrap_or(false);
        if self.mock_mode {
            self.apply_active_node(node_id, cx);
        } else if let Some(group) = self.groups.get(self.selected_group) {
            let Some(node) = group.nodes.get(node_id).cloned() else {
                return;
            };
            let group_name = group.name.clone();
            self.bridge.send(BridgeCommand::SelectProxy {
                group: group_name,
                name: node.name.clone(),
            });
            self.apply_active_node(node_id, cx);
        }
        if changed {
            self.trigger_radial_pulse(RadialPulseKind::NodeSwitch, cx);
        }
        self.sync_proxy_list_selection(window, cx);
    }

    pub(crate) fn set_selected_group(
        &mut self,
        index: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if index >= self.groups.len() || index == self.selected_group {
            return;
        }
        self.selected_group = index;
        self.proxy_region = None;
        self.push_selected_group_to_delegate(cx);
        self.sync_proxy_list_selection(window, cx);
        cx.notify();
    }

    pub(crate) fn close_connection(&mut self, conn_id: String, cx: &mut Context<Self>) {
        if !self.mock_mode {
            self.bridge.send(BridgeCommand::CloseConnection(conn_id));
        }
        cx.notify();
    }

    pub(crate) fn set_mode(&mut self, mode: ProxyMode, cx: &mut Context<Self>) {
        if self.mode == mode {
            return;
        }
        let previous = self.mode;
        self.mode = mode;
        if self.supervisor.is_some() && !self.mock_mode {
            self.mode_pending = Some(ModePending {
                previous,
                target: mode,
            });
            self.bridge
                .send(BridgeCommand::SetMode(mode.api().to_string()));
        }
        let pulse = match mode {
            ProxyMode::Rule => RadialPulseKind::ModeRule,
            ProxyMode::Global => RadialPulseKind::ModeGlobal,
            ProxyMode::Direct => RadialPulseKind::ModeDirect,
        };
        self.trigger_radial_pulse(pulse, cx);
        self.sync_radial(cx);
        cx.notify();
    }

    pub(crate) fn set_system_proxy_enabled(
        &mut self,
        on: bool,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.core_pending || self.tun_pending {
            return;
        }
        self.takeover_notice = None;
        self.tun_error = None;
        let previous = self.config.system_proxy_on;
        self.config.system_proxy_on = on;
        if self.supervisor.is_some() && !self.mock_mode {
            self.system_proxy_pending = Some(SystemProxyPending {
                previous,
                target: on,
            });
            self.tun_notice = Some(
                if on {
                    weir_text!("正在开启系统代理…", "Enabling the system proxy…")
                } else {
                    weir_text!("正在还原系统代理…", "Restoring the system proxy…")
                }
                .to_string(),
            );
            self.bridge.send(BridgeCommand::SetSystemProxy(on));
        }
        self.trigger_radial_pulse(
            if on {
                RadialPulseKind::TakeoverOn
            } else {
                RadialPulseKind::TakeoverOff
            },
            cx,
        );
        self.sync_radial(cx);
        cx.notify();
    }

    pub(crate) fn set_proxy(&mut self, on: bool, _window: &mut Window, cx: &mut Context<Self>) {
        if self.proxy_on != on {
            self.proxy_on = on;
            self.config.system_proxy_on = on;
            if !on {
                self.testing_active = false;
            }
            cx.notify();
        }
    }

    /// Master switch: pauses/resumes the local core and, via L1 memory,
    /// restores the previous takeover mode in one click.
    pub(crate) fn toggle_core(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.core_pending || self.tun_pending {
            return;
        }
        let resuming = !self.proxy_on;
        if self.supervisor.is_some() && !self.mock_mode {
            self.core_pending = true;
            self.takeover_notice = None;
            self.tun_error = None;
            let tun_on = self.tun_enabled();
            let system_proxy_on = self.config.system_proxy_on;
            let message = if resuming {
                match self.takeover_memory() {
                    Some(TakeoverMemory::Tun) => {
                        weir_text!(
                            "正在恢复核心与虚拟网卡…",
                            "Resuming the core and virtual adapter…"
                        )
                    }
                    Some(TakeoverMemory::SystemProxy) => {
                        weir_text!(
                            "正在恢复核心与系统代理…",
                            "Resuming the core and system proxy…"
                        )
                    }
                    None => weir_text!("正在恢复本地核心…", "Resuming the local core…"),
                }
            } else if tun_on {
                weir_text!(
                    "正在安全回收虚拟网卡并暂停核心…",
                    "Safely releasing the virtual adapter and pausing the core…"
                )
            } else if system_proxy_on {
                weir_text!(
                    "正在还原系统代理并暂停核心…",
                    "Restoring the system proxy and pausing the core…"
                )
            } else {
                weir_text!("正在暂停本地核心…", "Pausing the local core…")
            };
            self.tun_notice = Some(message.to_string());
            self.proxy_on = resuming;
            if !resuming {
                self.config.system_proxy_on = false;
                if tun_on {
                    self.tun_optimistic = Some(false);
                }
            }
            self.bridge.send(BridgeCommand::SetCoreEnabled(resuming));
            self.trigger_radial_pulse(
                if resuming {
                    RadialPulseKind::TakeoverOn
                } else {
                    RadialPulseKind::TakeoverOff
                },
                cx,
            );
            self.sync_radial(cx);
            cx.notify();
        } else {
            self.set_proxy(!self.proxy_on, window, cx);
            self.trigger_radial_pulse(
                if resuming {
                    RadialPulseKind::TakeoverOn
                } else {
                    RadialPulseKind::TakeoverOff
                },
                cx,
            );
            self.sync_radial(cx);
        }
    }

    pub(crate) fn set_dark(&mut self, dark: bool, _window: &mut Window, cx: &mut Context<Self>) {
        if self.dark == dark {
            return;
        }
        self.dark = dark;
        apply_theme(dark, cx);
        self.radial.update(cx, |_radial, cx| cx.notify());
        cx.notify();
    }

    pub(crate) fn toggle_theme(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.set_dark(!self.dark, window, cx);
    }

    pub(crate) fn go_to_page(&mut self, page: Page, window: &mut Window, cx: &mut Context<Self>) {
        if self.page == page {
            return;
        }
        self.page = page;
        self.page_fade_seq = self.page_fade_seq.wrapping_add(1);
        match page {
            Page::Proxies => {
                let jitter = self.snapshot.jitter as i32;
                let shift = self.test_shift();
                let list = self.proxies_list.clone();
                list.update(cx, |list, cx| {
                    let delegate = list.delegate_mut();
                    delegate.jitter = jitter;
                    delegate.test_shift = shift;
                    cx.notify();
                });
                if self.mock_mode {
                    self.push_selected_group_to_delegate(cx);
                } else {
                    let _ = self.sync_proxies_visible(cx);
                }
                self.sync_proxy_list_selection(window, cx);
            }
            Page::Traffic => {
                if self.mock_mode {
                    let table = self.traffic_table.clone();
                    let snapshot = &self.snapshot;
                    table.update(cx, |table, cx| {
                        table.delegate_mut().apply_snapshot(snapshot);
                        table.refresh(cx);
                        cx.notify();
                    });
                } else {
                    self.synced_traffic_history = false;
                    let _ = self.sync_traffic_visible(cx);
                    let table = self.traffic_table.clone();
                    table.update(cx, |table, cx| {
                        table.refresh(cx);
                        cx.notify();
                    });
                }
            }
            Page::Overview => {
                if !self.mock_mode {
                    let rev = self
                        .supervisor
                        .as_ref()
                        .map(|supervisor| supervisor.data.proxy_rev)
                        .unwrap_or(0);
                    if self.synced_nodes_proxy_rev != rev
                        && let Some(supervisor) = self.supervisor.as_ref()
                    {
                        let (mut nodes, active) = primary_nodes_from_data(&supervisor.data);
                        overlay_delay_results(&self.delay_results_cache, &mut nodes);
                        self.nodes = nodes;
                        self.active_node_id = active;
                        self.synced_nodes_proxy_rev = rev;
                    }
                    let _ = self.sync_overview_visible();
                }
            }
            Page::Settings => {}
        }
        self.sync_radial(cx);
        cx.notify();
    }

    pub(crate) fn test_active_node(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !latency_test_allowed(self.testing_active, !self.nodes.is_empty()) {
            return;
        }
        if !self.mock_mode {
            let Some(node) = self.nodes.get(self.active_node_id).cloned() else {
                return;
            };
            self.testing_active = true;
            self.testing_all = false;
            self.testing_generation = None;
            self.test_start_tick = self.snapshot.tick;
            self.bridge
                .send(BridgeCommand::TestDelays(vec![node.name.clone()]));
            self.trigger_radial_pulse(RadialPulseKind::Sonar, cx);
            self.sync_radial(cx);
            cx.notify();
            return;
        }
        self.testing_active = true;
        self.test_start_tick = self.snapshot.tick;
        self.trigger_radial_pulse(RadialPulseKind::Sonar, cx);
        self.sync_radial(cx);
        cx.notify();

        cx.spawn_in(window, async move |this, cx| {
            smol::Timer::after(Duration::from_millis(900)).await;
            let _ = this.update_in(cx, |app, window, cx| {
                if !app.testing_active {
                    return;
                }
                app.testing_active = false;
                app.test_nonce = app.test_nonce.wrapping_add(1);
                let shift = app.test_shift();
                app.proxies_list.update(cx, |list, cx| {
                    list.delegate_mut().test_shift = shift;
                    cx.notify();
                });
                let node = app.nodes.get(app.active_node_id);
                let latency = node.and_then(|node| {
                    node.latency_ms(app.snapshot.jitter as i32, shift)
                        .map(|ms| format!("{} ms", ms))
                        .or_else(|| Some(weir_text!("超时", "Timeout").to_string()))
                });
                if let (Some(node), Some(latency)) = (node, latency) {
                    window.push_notification(
                        Notification::new()
                            .title(weir_text!("延迟已刷新", "Latency refreshed"))
                            .message(format!("{} · {}", node.code, latency))
                            .autohide(true),
                        cx,
                    );
                }
                app.trigger_radial_pulse(RadialPulseKind::SonarSettle, cx);
                app.sync_radial(cx);
                cx.notify();
            });
        })
        .detach();
    }

    fn on_open_command_action(
        &mut self,
        _: &OpenCommandPalette,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_command_palette(window, cx);
    }

    fn navigate_shortcut(&mut self, page: Page, window: &mut Window, cx: &mut Context<Self>) {
        if self.console.is_some() || window.has_active_dialog(cx) {
            return;
        }
        self.go_to_page(page, window, cx);
    }

    fn on_go_overview(&mut self, _: &GoOverview, window: &mut Window, cx: &mut Context<Self>) {
        self.navigate_shortcut(Page::Overview, window, cx);
    }

    fn on_go_proxies(&mut self, _: &GoProxies, window: &mut Window, cx: &mut Context<Self>) {
        self.navigate_shortcut(Page::Proxies, window, cx);
    }

    fn on_go_traffic(&mut self, _: &GoTraffic, window: &mut Window, cx: &mut Context<Self>) {
        self.navigate_shortcut(Page::Traffic, window, cx);
    }

    fn on_go_settings(&mut self, _: &GoSettings, window: &mut Window, cx: &mut Context<Self>) {
        self.navigate_shortcut(Page::Settings, window, cx);
    }

    pub(crate) fn apply_launch_overlay(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.focus_handle.focus(window, cx);
        if self.page == Page::Proxies {
            self.sync_proxy_list_selection(window, cx);
        }
        if self.config.capsule_visible() {
            self.config.dismissed_seq = None;
        }
    }

    fn render_titlebar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let p = palette(self.dark);
        TitleBar::new()
            .h(px(TITLEBAR_H))
            .bg(p.bg)
            .border_color(p.border)
            .pl(px(18.))
            .pr(px(0.))
            .child(
                h_flex()
                    .flex_1()
                    .h_full()
                    .items_center()
                    .justify_between()
                    .child(
                        h_flex().items_center().gap(px(9.)).child(
                            div()
                                .id("titlebar-brand")
                                .role(Role::Button)
                                .aria_label(weir_text!("返回概览", "Back to overview"))
                                .cursor_pointer()
                                .tooltip(tip(weir_text!("返回概览", "Back to overview")))
                                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.go_to_page(Page::Overview, window, cx);
                                }))
                                .rounded(px(6.))
                                .hover(move |style| style.text_color(p.muted))
                                .font_family(SERIF_FAMILY)
                                .text_size(px(21.))
                                .text_color(p.fg)
                                .child("Weir"),
                        ),
                    )
                    .child(
                        h_flex()
                            .items_center()
                            .gap(px(4.))
                            .mr(px(8.))
                            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                            .child(
                                h_flex()
                                    .id("titlebar-command")
                                    .role(Role::Button)
                                    .aria_label(weir_text!("打开命令面板", "Open command palette"))
                                    .cursor_pointer()
                                    .h(px(26.))
                                    .px(px(9.))
                                    .gap(px(6.))
                                    .items_center()
                                    .rounded_full()
                                    .border_1()
                                    .border_color(p.border)
                                    .bg(p.bg)
                                    .text_color(p.muted)
                                    .hover(move |style| style.bg(p.hover).text_color(p.fg))
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.open_command_palette(window, cx);
                                    }))
                                    .child(
                                        div().text_size(px(12.)).child(Icon::new(IconName::Search)),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.5))
                                            .child(weir_text!("命令", "Commands")),
                                    )
                                    .child(
                                        div()
                                            .font_family(crate::theme::MONO_FAMILY)
                                            .text_size(px(10.))
                                            .text_color(p.faint)
                                            .child("Ctrl K"),
                                    ),
                            )
                            .child(
                                Button::new("theme-toggle")
                                    .ghost()
                                    .small()
                                    .icon(if self.dark {
                                        IconName::Sun
                                    } else {
                                        IconName::Moon
                                    })
                                    .tooltip(if self.dark {
                                        weir_text!("切换到纸白外观", "Switch to Paper theme")
                                    } else {
                                        weir_text!("切换到墨黑外观", "Switch to Ink theme")
                                    })
                                    .accessibility_label(weir_text!(
                                        "切换明暗外观",
                                        "Toggle light/dark theme"
                                    ))
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.toggle_theme(window, cx);
                                    })),
                            ),
                    ),
            )
    }

    fn render_nav(&self, compact: bool, cx: &mut Context<Self>) -> impl IntoElement {
        let p = palette(self.dark);
        let weak = cx.weak_entity();
        let show_dev_feedback = crate::feedback::dev_bug_button_visible(
            weir_contract::build_info::IS_DEV_BUILD,
            self.settings.show_dev_bug_button,
        );
        let weak_feedback = cx.weak_entity();
        let center = h_flex().h_full().items_center().gap(px(4.)).children(
            Page::ALL.into_iter().enumerate().map(|(ix, page)| {
                let active = self.page == page;
                let weak = weak.clone();
                v_flex()
                    .id(("nav-item", ix))
                    .role(Role::Button)
                    .aria_label(page.label())
                    .cursor_pointer()
                    .w(px(if compact { 104. } else { 128. }))
                    .h_full()
                    .items_center()
                    .justify_center()
                    .gap(px(4.))
                    .rounded(px(8.))
                    .text_color(if active { p.fg } else { p.muted })
                    .hover(move |style| style.bg(p.hover).text_color(p.fg))
                    .active(|style| style.opacity(0.82))
                    .on_click(move |_, window, cx| {
                        let _ = weak.update(cx, |app, cx| app.go_to_page(page, window, cx));
                    })
                    .child(
                        h_flex().w_full().justify_center().child(
                            v_flex()
                                .items_center()
                                .gap(px(4.))
                                .child(
                                    h_flex()
                                        .items_center()
                                        .gap(px(7.))
                                        .child(
                                            div().text_size(px(16.)).child(Icon::new(page.icon())),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(12.5))
                                                .font_weight(if active {
                                                    FontWeight::MEDIUM
                                                } else {
                                                    FontWeight::NORMAL
                                                })
                                                .child(page.label()),
                                        ),
                                )
                                .child(div().w(px(18.)).h(px(1.5)).rounded_full().bg(if active {
                                    p.fg
                                } else {
                                    p.bg.opacity(0.0)
                                })),
                        ),
                    )
            }),
        );
        let right_slot = div()
            .flex_1()
            .h_full()
            .flex()
            .items_center()
            .justify_end()
            .pr(px(if compact { 12. } else { 18. }))
            .when(show_dev_feedback, |this| {
                this.child(
                    Button::new("dev-bug-feedback")
                        .ghost()
                        .small()
                        .rounded_full()
                        .w(px(30.))
                        .h(px(30.))
                        .px(px(0.))
                        .border_1()
                        .border_color(p.border)
                        .bg(p.bg)
                        .text_color(p.muted)
                        .text_size(px(14.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .label("!")
                        .tooltip(weir_text!("反馈开发版问题", "Report a dev build issue"))
                        .accessibility_label(weir_text!(
                            "反馈开发版问题",
                            "Report a dev build issue"
                        ))
                        .on_click(move |_, window, cx| {
                            let _ = weak_feedback.update(cx, |app, cx| {
                                app.open_feedback_dialog(window, cx);
                            });
                        }),
                )
            });
        h_flex()
            .w_full()
            .flex_shrink_0()
            .h(px(if compact { 54. } else { 62. }))
            .border_t_1()
            .border_color(p.border)
            .bg(p.bg)
            .items_center()
            .child(div().flex_1().h_full())
            .child(center)
            .child(right_slot)
    }

    /// Bottom capsule for core/takeover transitions, warnings and errors.
    fn render_tun_capsule(&self, compact: bool, cx: &mut Context<Self>) -> Option<AnyElement> {
        let p = palette(self.dark);
        let (text, is_error) = if let Some(error) = self.tun_error.as_ref() {
            (error.clone(), true)
        } else if let Some(notice) = self.takeover_notice.as_ref() {
            (notice.clone(), false)
        } else {
            (self.tun_notice.clone()?, false)
        };
        let weak_close = cx.weak_entity();
        Some(
            h_flex()
                .max_w(px(if compact { 700. } else { 860. }))
                .w_full()
                .h(px(36.))
                .px(px(14.))
                .gap(px(10.))
                .items_center()
                .rounded_full()
                .border_1()
                .border_color(p.border)
                .bg(p.bg)
                .child(if is_error {
                    div()
                        .flex_shrink_0()
                        .text_size(px(15.))
                        .text_color(p.red)
                        .child(Icon::new(IconName::TriangleAlert))
                        .into_any_element()
                } else {
                    gpui_kit::component::badge::Badge::new()
                        .dot()
                        .color(p.amber)
                        .child(div().size(px(5.5)))
                        .into_any_element()
                })
                .child(
                    div()
                        .flex_shrink_1()
                        .min_w_0()
                        .truncate()
                        .text_size(px(11.5))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(p.fg)
                        .child(text),
                )
                .child(div().flex_1())
                .child(
                    div()
                        .id("tun-capsule-close")
                        .role(Role::Button)
                        .aria_label(weir_text!("关闭提示", "Dismiss notice"))
                        .cursor_pointer()
                        .flex_shrink_0()
                        .size(px(24.))
                        .flex()
                        .items_center()
                        .justify_center()
                        .rounded(px(7.))
                        .text_color(p.muted)
                        .hover(move |style| style.bg(p.hover).text_color(p.fg))
                        .on_click(move |_, _window, cx| {
                            let _ = weak_close.update(cx, |app, cx| app.dismiss_status_capsule(cx));
                        })
                        .child(div().text_size(px(14.)).child(Icon::new(IconName::Close))),
                )
                .into_any_element(),
        )
    }
}

impl Render for WeirApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if !self.first_frame_rendered {
            self.first_frame_rendered = true;
            self.first_frame_at = Some(Instant::now());
            tracing::info!(
                target: "weir::shell",
                elapsed_ms = crate::start_elapsed_ms(),
                snapshot_ready = self.first_snapshot_at.is_some(),
                "shell first frame rendered"
            );
        }
        self.stats_root_renders = self.stats_root_renders.wrapping_add(1);
        if self.console.is_some() {
            return self.render_console(window, cx);
        }
        let p = palette(self.dark);
        let compact = is_compact(window);
        let content = match self.page {
            Page::Overview => self.render_overview(window, cx),
            Page::Proxies => self.render_proxies(window, cx),
            Page::Traffic => self.render_traffic(window, cx),
            Page::Settings => self.render_settings(window, cx),
        };
        let content: AnyElement = if self.page_fade_seq > 0 {
            div()
                .size_full()
                .child(content)
                .with_animation(
                    ("weir-page-fade", self.page_fade_seq),
                    Animation::new(Duration::from_millis(130))
                        .with_easing(|t| 1.0 - (1.0 - t).powi(3)),
                    |this, delta| this.opacity(0.84 + 0.16 * delta),
                )
                .into_any_element()
        } else {
            content
        };

        let capsule = self
            .render_config_capsule(compact, cx)
            .or_else(|| self.render_tun_capsule(compact, cx))
            .or_else(|| self.render_update_capsule(compact, cx));

        v_flex()
            .size_full()
            .track_focus(&self.focus_handle)
            .bg(p.bg)
            .text_color(p.fg)
            .font_family(SANS_FAMILY)
            .text_size(px(13.))
            .on_action(cx.listener(Self::on_open_command_action))
            .on_action(cx.listener(Self::on_go_overview))
            .on_action(cx.listener(Self::on_go_proxies))
            .on_action(cx.listener(Self::on_go_traffic))
            .on_action(cx.listener(Self::on_go_settings))
            .child(self.render_titlebar(cx))
            .child(div().flex_1().min_h_0().w_full().child(content))
            .when_some(capsule, |this, capsule| {
                this.child(
                    h_flex()
                        .w_full()
                        .flex_shrink_0()
                        .justify_center()
                        .px(px(if compact { 16. } else { 32. }))
                        .pb(px(4.))
                        .child(capsule),
                )
            })
            .child(self.render_nav(compact, cx))
            .into_any_element()
    }
}

#[allow(dead_code)]
pub(crate) fn _assert_theme_is_installed(cx: &App) -> bool {
    Theme::global(cx).font_family == SANS_FAMILY
}

#[cfg(test)]
mod tests {
    use super::{TakeoverMemory, latency_test_allowed, master_command_row, master_pill_text};
    use weir_contract::weir_text;

    #[test]
    fn master_pill_copy_covers_every_state() {
        assert_eq!(
            master_pill_text(false, false, false, false, Some(TakeoverMemory::Tun)),
            weir_text!("已暂停 · 点击恢复虚拟网卡", "Paused · click to resume TUN")
        );
        assert_eq!(
            master_pill_text(
                false,
                false,
                false,
                false,
                Some(TakeoverMemory::SystemProxy)
            ),
            weir_text!(
                "已暂停 · 点击恢复系统代理",
                "Paused · click to resume system proxy"
            )
        );
        assert_eq!(
            master_pill_text(false, false, false, false, None),
            weir_text!("已暂停 · 点击恢复核心", "Paused · click to resume core")
        );
        assert_eq!(
            master_pill_text(false, true, false, false, None),
            weir_text!("核心就绪 · 点击暂停", "Core ready · click to pause")
        );
        assert_eq!(
            master_pill_text(false, true, true, false, None),
            weir_text!(
                "虚拟网卡中 · 点击暂停",
                "Virtual adapter on · click to pause"
            )
        );
        assert_eq!(
            master_pill_text(false, true, false, true, None),
            weir_text!("系统代理中 · 点击暂停", "System proxy on · click to pause")
        );
        assert_eq!(
            master_pill_text(true, true, true, false, None),
            weir_text!("测试延迟中", "Testing latency")
        );
    }

    #[test]
    fn command_palette_master_row_matches_the_pause_memory() {
        assert_eq!(
            master_command_row(false, false, false, Some(TakeoverMemory::Tun)).0,
            weir_text!(
                "恢复核心与虚拟网卡 (TUN)",
                "Resume core & virtual adapter (TUN)"
            )
        );
        assert_eq!(
            master_command_row(false, false, false, Some(TakeoverMemory::SystemProxy)).0,
            weir_text!("恢复核心与系统代理", "Resume core & system proxy")
        );
        assert_eq!(
            master_command_row(false, false, false, None).0,
            weir_text!("恢复核心", "Resume core")
        );
        assert_eq!(
            master_command_row(true, true, false, None).0,
            weir_text!(
                "暂停核心与虚拟网卡 (TUN)",
                "Pause core & virtual adapter (TUN)"
            )
        );
        assert_eq!(
            master_command_row(true, false, true, None).0,
            weir_text!("暂停核心与系统代理", "Pause core & system proxy")
        );
        assert_eq!(
            master_command_row(true, false, false, None).0,
            weir_text!("暂停核心", "Pause core")
        );
        assert_eq!(
            master_command_row(true, false, false, Some(TakeoverMemory::Tun)).0,
            weir_text!("暂停核心", "Pause core"),
            "pause memory is only honored while the core is paused"
        );
    }

    #[test]
    fn takeover_memory_parses_only_known_modes() {
        assert_eq!(
            TakeoverMemory::from_snapshot(Some("tun")),
            Some(TakeoverMemory::Tun)
        );
        assert_eq!(
            TakeoverMemory::from_snapshot(Some("system_proxy")),
            Some(TakeoverMemory::SystemProxy)
        );
        assert_eq!(TakeoverMemory::from_snapshot(Some("none")), None);
        assert_eq!(TakeoverMemory::from_snapshot(None), None);
    }

    #[test]
    fn latency_test_gate_blocks_double_clicks_while_testing() {
        assert!(latency_test_allowed(false, true));
        assert!(!latency_test_allowed(true, true));
        assert!(!latency_test_allowed(false, false));
        assert!(!latency_test_allowed(true, false));
        // Repeated clicks during an active test are rejected; once the result
        // arrives and clears the flag the next click is accepted again.
        let mut testing = false;
        assert!(latency_test_allowed(testing, true));
        testing = true;
        for _ in 0..5 {
            assert!(!latency_test_allowed(testing, true));
        }
        testing = false;
        assert!(latency_test_allowed(testing, true));
    }
}
