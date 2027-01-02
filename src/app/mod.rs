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
use crate::dot_matrix_loader::{DotMatrixEntity, DotMatrixMode};
use crate::live_rates::{RateReadout, TrafficChart};
use crate::mock::{
    HISTORY_POINTS, MockState, NodeInfo, ProxyMode, Snapshot, TrafficPoint, build_nodes, spawn_mock,
};
use crate::os_integration::RunningApp;
use crate::prefs::StoredPrefs;
use crate::proxies::{NodeSort, ProxiesDelegate, region_breakdown};
use crate::radial::RadialEntity;
use crate::theme::{SANS_FAMILY, SERIF_FAMILY, TITLEBAR_H, palette};
use crate::traffic::ConnectionsDelegate;
use crate::ui_diff::{UiDiff, overview_fp, proxies_header_fp, root_notify_needed, traffic_fp};
use crate::update::{UpdaterEvent, spawn_update_loop};
use crate::update_ui::{UpdateCardState, UpdateUiState, update_card_should_float};
use crate::widgets::{RadialPulseKind, radial_base_state, tip};
use weir_contract::{
    AppWhitelistSnapshot, DataPlaneSnapshot, ProxyNodeSnapshot, SubscriptionSnapshot,
    SupervisorSnapshot, infer_region, is_informational_node, normalize_region, weir_text,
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

mod settings;
mod view;

pub(crate) const MAX_VISIBLE_TOASTS: usize = 1;

pub(crate) fn apply_notification_bounds(theme: &mut Theme) {
    theme.notification.max_items = MAX_VISIBLE_TOASTS;
}

use settings::PortApplyTracker as PortApplyTrackerState;
#[cfg(test)]
pub(crate) use settings::parse_preferred_port_input;
#[cfg(test)]
pub(crate) use settings::{
    DEFAULT_PORT_APPLY_TIMEOUT, PortApplyOutcome, PortApplyTracker, TUN_PORT_APPLY_TIMEOUT,
    apply_update_channel_selection, port_apply_notice, sync_prefs_from_settings,
};
pub use settings::{LaunchOptions, SettingsState};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum VisibilityEffect {
    IgnoreWarmup,
    Pause,
    Resume,
    Unchanged,
}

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
pub(crate) struct NodeSelectionPending {
    pub(crate) group_index: usize,
    pub(crate) previous_node_id: usize,
    pub(crate) previous_active_node_id: usize,
    pub(crate) target_node_id: usize,
}

#[derive(Clone, Debug)]
pub(crate) struct SubscriptionEditPending {
    pub(crate) id: String,
}

pub(crate) fn rollback_node_selection_state(
    groups: &mut [GroupUi],
    active_node_id: &mut usize,
    pending: NodeSelectionPending,
) {
    if let Some(group) = groups.get_mut(pending.group_index)
        && let Some(previous) = group.nodes.get(pending.previous_node_id)
    {
        group.active_node_id = pending.previous_node_id;
        group.now = previous.name.clone();
    }
    if pending.group_index == 0 {
        *active_node_id = pending.previous_active_node_id;
    }
}

pub(crate) fn restore_subscription_edit_after_failure(
    edit_id: &mut Option<String>,
    pending: Option<SubscriptionEditPending>,
) {
    if let Some(pending) = pending {
        *edit_id = Some(pending.id);
    }
}

#[derive(Clone, Copy, Debug)]
struct SystemProxyPending {
    previous: bool,
    target: bool,
}

/// Overview master-switch pill copy for every core/takeover/pause combination.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SubscriptionNoticeAction {
    Baseline(u64),
    Consume(u64),
    Show {
        seq: u64,
        message: String,
        error: bool,
    },
}

/// Pure cursor transition for one-shot subscription notices. A fresh mount
/// baselines the supervisor cursor without replaying history; an increasing
/// cursor emits exactly once unless the notice is empty.
pub(crate) fn subscription_notice_action(
    previous: Option<u64>,
    seq: u64,
    message: &str,
    error: bool,
) -> SubscriptionNoticeAction {
    match previous {
        None => SubscriptionNoticeAction::Baseline(seq),
        Some(prev) if seq < prev => SubscriptionNoticeAction::Baseline(seq),
        Some(prev) if seq > prev => {
            if message.is_empty() {
                SubscriptionNoticeAction::Consume(seq)
            } else {
                SubscriptionNoticeAction::Show {
                    seq,
                    message: message.to_string(),
                    error,
                }
            }
        }
        Some(_) => SubscriptionNoticeAction::Consume(seq),
    }
}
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
                "已通过 TUN 接管流量 · 点击暂停",
                "TUN takeover active · click to pause"
            )
        } else if system_proxy_on {
            weir_text!(
                "已通过系统代理接管流量 · 点击暂停",
                "System proxy takeover active · click to pause"
            )
        } else {
            weir_text!(
                "核心已就绪 · 未接管流量",
                "Core ready · not taking over traffic"
            )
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

/// Heavy snapshot sections required by each page. Nodes are needed by the
/// overview and node list; the full connection table only by Traffic.
pub(crate) fn page_data_needs(page: Page) -> (bool, bool) {
    match page {
        Page::Overview | Page::Proxies => (true, false),
        Page::Traffic => (false, true),
        Page::Settings => (false, false),
    }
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
    pub(crate) dot_matrix_update: Entity<DotMatrixEntity>,
    pub(crate) dot_matrix_console: Entity<DotMatrixEntity>,
    pub(crate) drawer_motion_seq: u64,
    capsule_motion_seq: u64,
    capsule_last_visible: bool,
    diff: UiDiff,
    mode_pending: Option<ModePending>,
    node_selection_pending: Option<NodeSelectionPending>,
    pub(crate) subscription_edit_pending: Option<SubscriptionEditPending>,
    pub(crate) subscription_delete_pending: Option<String>,
    system_proxy_pending: Option<SystemProxyPending>,
    tun_optimistic: Option<bool>,
    synced_nodes_revision: u64,
    synced_groups_revision: u64,
    synced_connections_rev: u64,
    synced_traffic_history: bool,
    history_rev: u64,
    pub(crate) proxies_regions: Vec<(&'static str, usize)>,
    delay_generation_seen: u64,
    delay_batch_seq_seen: u64,
    delay_results_cache: std::collections::BTreeMap<String, Option<u16>>,
    delay_testing_names: std::collections::BTreeSet<String>,
    pub(crate) testing_generation: Option<u64>,
    pub(crate) autostart_pending: bool,
    pub(crate) autostart_probe_requested: bool,
    pub(crate) autostart_status: Option<weir_contract::autostart::AutostartStatus>,
    main_window_gate: weir_contract::instance::MainWindowGate,
    last_valid_window_size: Option<(f32, f32)>,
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
    pub(crate) update_checking: bool,
    pub(crate) rollback_notice: Option<String>,
    pub(crate) update_ui: UpdateUiState,
    updater_rx: Receiver<UpdaterEvent>,
    pub(crate) updater_tx: std::sync::mpsc::Sender<UpdaterEvent>,
    pub(crate) test_start_tick: u64,
    pub(crate) test_nonce: u32,
    pub(crate) proxy_region: Option<&'static str>,
    pub(crate) proxy_sort: NodeSort,
    pub(crate) settings: SettingsState,
    system_reduce_motion: bool,
    pub(crate) qa_mock_subscription: Option<SubscriptionSnapshot>,
    pub(crate) qa_mock_subscription_error: Option<String>,
    pub(crate) proxies_list: Entity<ListState<ProxiesDelegate>>,
    pub(crate) proxies_search: Entity<InputState>,
    pub(crate) traffic_table: Entity<TableState<ConnectionsDelegate>>,
    pub(crate) traffic_filter: Entity<InputState>,
    pub(crate) rate_readout: Entity<RateReadout>,
    pub(crate) traffic_chart: Entity<TrafficChart>,
    pub(crate) command_state: Entity<CommandState>,
    pub(crate) config: ConfigUiState,
    pub(crate) runtime_read_only: bool,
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
    pub(crate) tun_error_code: Option<(String, String)>,
    pub(crate) external_notice: Option<String>,
    external_notice_fp: Option<String>,
    dismissed_external_notice_fp: Option<String>,
    pub(crate) version_notice: Option<String>,
    pub(crate) notice_copy: crate::error_copy::CopyFeedbackState,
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
    pub(crate) subscription_edit_id: Option<String>,
    pub(crate) subscription_edit_remark_input: Entity<InputState>,
    pub(crate) subscription_edit_url_input: Entity<InputState>,
    pub(crate) subscription_sheet_open: bool,
    pub(crate) mixed_port_input: Entity<InputState>,
    pub(crate) whitelist_path_input: Entity<InputState>,
    pub(crate) pending_import: Option<crate::local_import::PendingImport>,
    pub(crate) import_notice: Option<String>,
    pub(crate) file_dialog_busy: bool,
    pub(crate) running_apps: Vec<RunningApp>,
    pub(crate) whitelist_pending_view: Option<AppWhitelistSnapshot>,
    pub(crate) node_detail: Option<weir_contract::node_detail::NodeDetail>,
    pub(crate) node_detail_revealed: bool,
    pub(crate) node_detail_loading: bool,
    pub(crate) node_detail_error: Option<String>,
    pub(crate) node_detail_target: Option<(String, String)>,
    pub(crate) node_detail_copied: bool,
    pub(crate) uwp: crate::uwp_ui::UwpUiState,
    pub(crate) uwp_search: Entity<InputState>,
    last_subscription_notice: String,
    last_subscription_notice_seq: Option<u64>,
    port_conflict_notice_fp: Option<u16>,
    port_apply: PortApplyTrackerState,
    last_subscription_busy: bool,
    pub(crate) pending_profile_notice_seq: Option<u64>,
    _subscriptions: Vec<Subscription>,
}

pub(crate) fn is_compact(window: &Window) -> bool {
    let viewport = window.viewport_size();
    viewport.width < px(960.) || viewport.height < px(700.)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WindowCloseAction {
    ExitUiKeepDaemon,
    FullExit,
}

pub(crate) fn window_close_action(explicit_quit: bool, tray_ready: bool) -> WindowCloseAction {
    if explicit_quit || !tray_ready {
        WindowCloseAction::FullExit
    } else {
        WindowCloseAction::ExitUiKeepDaemon
    }
}

pub(crate) fn on_app_quit_should_notify_l1(
    close_action: Option<WindowCloseAction>,
    explicit_full_exit: bool,
) -> bool {
    explicit_full_exit || matches!(close_action, Some(WindowCloseAction::FullExit))
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum PresentationWindowAction {
    Present,
    Resize(f32, f32),
}

fn window_work_area(window: &Window, cx: &App) -> Option<(f32, f32)> {
    let display = window.display(cx).or_else(|| cx.primary_display())?;
    let bounds = display.visible_bounds();
    let width = bounds.size.width.as_f32();
    let height = bounds.size.height.as_f32();
    (width.is_finite() && height.is_finite() && width > 0.0 && height > 0.0)
        .then_some((width, height))
}

pub(crate) fn presentation_window_action(
    width: f32,
    height: f32,
    last_valid: Option<(f32, f32)>,
    work_area: Option<(f32, f32)>,
) -> PresentationWindowAction {
    if weir_contract::instance::main_window_size_valid_for_work_area(width, height, work_area) {
        return PresentationWindowAction::Present;
    }
    let (recovered_width, recovered_height) =
        weir_contract::instance::recover_main_window_size_for_work_area(
            width, height, last_valid, work_area,
        )
        .unwrap_or((
            weir_contract::instance::MAIN_WINDOW_DEFAULT_WIDTH,
            weir_contract::instance::MAIN_WINDOW_DEFAULT_HEIGHT,
        ));
    PresentationWindowAction::Resize(recovered_width, recovered_height)
}

pub(crate) fn mixed_port_placeholder() -> &'static str {
    weir_text!("如 17890", "e.g. 17890")
}

/// Applies external proxy or adapter conflict state while remembering a
/// dismissed fingerprint. Returns true only when a new notice becomes visible.
pub(crate) fn update_external_conflict_notice(
    external_notice: &mut Option<String>,
    external_notice_fp: &mut Option<String>,
    dismissed_external_notice_fp: &mut Option<String>,
    conflict: Option<(String, String)>,
    ignore_external_tun_conflict: bool,
) -> bool {
    if ignore_external_tun_conflict {
        *external_notice = None;
        *external_notice_fp = None;
        *dismissed_external_notice_fp = None;
        return false;
    }
    match conflict {
        Some((fingerprint, message)) => {
            if dismissed_external_notice_fp.as_deref() == Some(fingerprint.as_str()) {
                *external_notice = None;
                *external_notice_fp = None;
                false
            } else if external_notice_fp.as_deref() != Some(fingerprint.as_str()) {
                *external_notice = Some(message);
                *external_notice_fp = Some(fingerprint);
                *dismissed_external_notice_fp = None;
                true
            } else {
                false
            }
        }
        None => {
            *external_notice = None;
            *external_notice_fp = None;
            *dismissed_external_notice_fp = None;
            false
        }
    }
}

/// Dismisses the currently visible external conflict notice and remembers its
/// fingerprint so the next snapshots with the same state stay silent.
pub(crate) fn dismiss_external_conflict_notice(
    external_notice: &mut Option<String>,
    external_notice_fp: &mut Option<String>,
    dismissed_external_notice_fp: &mut Option<String>,
) {
    let was_visible = external_notice.take().is_some();
    let current_fp = external_notice_fp.take();
    if was_visible && let Some(fingerprint) = current_fp {
        *dismissed_external_notice_fp = Some(fingerprint);
    }
}

/// Builds a gentle, read-only coexistence reminder for external proxies or
/// third-party TUN adapters. The fingerprint prevents dismissed notices from
/// reappearing until the external state actually changes.
fn external_conflict_notice(
    snapshot: &weir_contract::SupervisorSnapshot,
) -> Option<(String, String)> {
    let mut fingerprint = Vec::new();
    let mut parts = Vec::new();
    if snapshot.system_proxy.external_proxy_detected {
        let endpoint = snapshot.system_proxy.external_proxy_endpoint.trim();
        let detail = if endpoint.is_empty() {
            String::new()
        } else {
            format!(" ({endpoint})")
        };
        parts.push(format!(
            weir_text!(
                "检测到其他网络代理正在接管系统代理{}。建议先关闭对方代理后再切换到 Weir，避免互相抢占",
                "Another network proxy is controlling the system proxy{}. Close it before switching to Weir to avoid contention"
            ),
            detail
        ));
        fingerprint.push(format!("proxy:{endpoint}"));
    }
    if snapshot.tun.external_tun_detected {
        let detail = snapshot.tun.external_tun_detail.trim();
        let suffix = if detail.is_empty() {
            String::new()
        } else {
            format!(" ({detail})")
        };
        parts.push(format!(
            weir_text!(
                "检测到其他代理的虚拟网卡正在运行{}。为避免抢占路由表，请先关闭对方的 TUN/虚拟网卡后再开启 Weir 虚拟网卡",
                "Another proxy's virtual adapter is active{}. Close its TUN or virtual adapter before enabling Weir TUN so route tables are not contested"
            ),
            suffix
        ));
        fingerprint.push(format!("tun:{detail}"));
    }
    if parts.is_empty() {
        None
    } else {
        Some((fingerprint.join("|"), parts.join(" · ")))
    }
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
        testing: false,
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
    testing_names: &std::collections::BTreeSet<String>,
    nodes: &mut [NodeInfo],
) {
    for node in nodes.iter_mut() {
        if let Some(value) = cache.get(&node.name) {
            node.tested = true;
            node.testing = false;
            node.latency = value.filter(|ms| *ms > 0);
        } else if testing_names.contains(&node.name) {
            node.tested = false;
            node.testing = true;
            node.latency = None;
        }
    }
}

impl WeirApp {
    pub(crate) fn new(window: &mut Window, cx: &mut Context<Self>, launch: LaunchOptions) -> Self {
        let system_reduce_motion = cx.reduce_motion();
        let focus_handle = cx.focus_handle();
        let prefs = StoredPrefs::load();
        let settings = SettingsState {
            reduce_motion: prefs.reduce_motion,
            start_minimized: prefs.start_minimized,
            update_mode: prefs.update_mode.clone(),
            update_channel: prefs.effective_update_channel(),
            autostart_mode: prefs.effective_autostart_mode(),
            agent_control: prefs.agent_control,
            show_dev_bug_button: prefs.show_dev_bug_button,
            ignore_external_tun_conflict: prefs.ignore_external_tun_conflict,
        };
        let qa_subscription_mode = if launch.mock {
            std::env::var("WEIR_QA_SUBSCRIPTION_MODE").ok()
        } else {
            None
        };
        let qa_mock_subscription = qa_subscription_mode
            .as_deref()
            .and_then(crate::mock::qa_mock_subscription);
        let qa_mock_subscription_error = qa_subscription_mode
            .as_deref()
            .and_then(crate::mock::qa_mock_subscription_error);
        let qa_mock_long_error = if launch.mock
            && std::env::var("WEIR_QA_NOTICE").ok().as_deref() == Some("long_error")
        {
            Some(crate::mock::qa_long_error_message())
        } else {
            None
        };
        let (initial, mock_rx, nodes, active_node_id, initial_proxy_on) = if launch.mock {
            let nodes = build_nodes();
            let active = launch
                .node_id
                .unwrap_or(0)
                .min(nodes.len().saturating_sub(1));
            let qa_traffic = std::env::var("WEIR_QA_TRAFFIC_MODE").ok();
            if let Some(snapshot) = qa_traffic
                .as_deref()
                .and_then(crate::mock::qa_traffic_snapshot)
            {
                (snapshot, None, nodes, active, true)
            } else {
                let (initial, rx) = spawn_mock(MockState::new());
                (initial, Some(rx), nodes, active, true)
            }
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
        let initial_regions = groups
            .first()
            .map(|group| region_breakdown(&group.nodes))
            .unwrap_or_default();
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
                "粘贴订阅链接、节点 URI 或 YAML…",
                "Paste subscription URL, node URI, or YAML…"
            ))
        });
        let subscription_url_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(weir_text!(
                "粘贴订阅链接或节点 URI…",
                "Paste subscription URL or node URI…"
            ))
        });
        let subscription_edit_remark_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(weir_text!("订阅备注名称…", "Subscription remark…"))
        });
        let subscription_edit_url_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(weir_text!(
                "输入新的订阅链接（留空则保持不变）…",
                "Enter a new subscription URL (leave blank to keep current)…"
            ))
        });
        let whitelist_path_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(weir_text!(
                "输入应用名、.exe 或目录路径…",
                "App name, .exe or folder path…"
            ))
        });
        let mixed_port_input =
            cx.new(|cx| InputState::new(window, cx).placeholder(mixed_port_placeholder()));
        let uwp_search = cx.new(|cx| {
            InputState::new(window, cx).placeholder(weir_text!(
                "搜索 UWP 应用名、包族或 SID…",
                "Search UWP name, family, or SID…"
            ))
        });

        let traffic_compact = is_compact(window);
        let rate_readout = cx.new(|_| RateReadout::new(traffic_compact, weak_app.clone()));
        let traffic_chart = cx.new(|_| TrafficChart::new(traffic_compact));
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

        let uwp_search_source = uwp_search.clone();
        subscriptions.push(cx.subscribe_in(
            &uwp_search,
            window,
            move |this: &mut WeirApp, _, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) {
                    this.uwp.query = uwp_search_source.read(cx).value().to_string();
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
            |this: &mut WeirApp, visibility, window, cx| {
                let visible = matches!(visibility, WindowVisibility::Visible);
                this.set_window_visible(visible, cx);
                this.sync_dot_matrix_loaders(window, cx);
            },
        ));

        subscriptions.push(
            cx.observe_window_bounds(window, |this: &mut WeirApp, window, cx| {
                let viewport = window.viewport_size();
                let width = viewport.width.as_f32();
                let height = viewport.height.as_f32();
                let work_area = window_work_area(window, cx);
                if weir_contract::instance::main_window_size_valid_for_work_area(
                    width, height, work_area,
                ) {
                    this.last_valid_window_size = Some((width, height));
                }
                this.sync_traffic_compact_layout(window, cx);
            }),
        );

        let paused_flag = Arc::new(AtomicBool::new(false));
        let (resume_tx, resume_rx) = smol::channel::unbounded::<()>();
        let task_paused = paused_flag.clone();
        let radial = cx.new(|_| RadialEntity::new());
        let dot_matrix_update = cx.new(|_| DotMatrixEntity::new(18.));
        let dot_matrix_console = cx.new(|_| DotMatrixEntity::new(12.));
        cx.set_reduce_motion(crate::motion_polish::effective_reduce_motion(
            settings.reduce_motion,
            system_reduce_motion,
        ));
        let stats_enabled = std::env::var("WEIR_UI_STATS")
            .map(|value| value.trim() == "1")
            .unwrap_or(false);
        let runtime_read_only = !launch.mock
            && crate::config::runtime_access_blocks_takeover(crate::config::runtime_access(
                &crate::config::runtime_home(),
            ));
        let simulate_update_available = launch.simulate_update_available
            && weir_contract::build_info::IS_DEV_BUILD
            && !launch.mock;
        let update_home = crate::config::runtime_home();
        let mut update_ui = UpdateUiState::load(
            &update_home,
            weir_contract::build_info::DISPLAY_VERSION,
            launch.mock,
            simulate_update_available,
            prefs.update_mode != "off" || simulate_update_available,
        );
        if launch.mock {
            match std::env::var("WEIR_QA_UPDATE_STATE").ok().as_deref() {
                Some("downloading") => {
                    update_ui.card = UpdateCardState::Downloading {
                        version: "0.3.5-dev.1".into(),
                        downloaded: 42_000_000,
                        total: 100_000_000,
                        verifying: false,
                    };
                    update_ui.hidden = false;
                }
                Some("verifying") => {
                    update_ui.card = UpdateCardState::Downloading {
                        version: "0.3.5-dev.1".into(),
                        downloaded: 100_000_000,
                        total: 100_000_000,
                        verifying: true,
                    };
                    update_ui.hidden = false;
                }
                Some("available") => {
                    update_ui.card = UpdateCardState::Available {
                        version: "0.3.5-dev.1".into(),
                        notes: Vec::new(),
                    };
                    update_ui.hidden = false;
                }
                _ => {}
            }
        }
        let (updater_rx, updater_tx) = if simulate_update_available {
            let (tx, rx) = std::sync::mpsc::channel();
            (rx, tx)
        } else {
            spawn_update_loop(
                update_home,
                std::env::current_exe().unwrap_or_default(),
                weir_contract::build_info::DISPLAY_VERSION,
            )
        };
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
            dot_matrix_update,
            dot_matrix_console,
            drawer_motion_seq: 0,
            capsule_motion_seq: 0,
            capsule_last_visible: false,
            diff: UiDiff::default(),
            mode_pending: None,
            node_selection_pending: None,
            subscription_edit_pending: None,
            subscription_delete_pending: None,
            system_proxy_pending: None,
            tun_optimistic: None,
            synced_nodes_revision: 0,
            synced_groups_revision: 0,
            synced_connections_rev: 0,
            synced_traffic_history: false,
            history_rev: 0,
            proxies_regions: initial_regions,
            delay_generation_seen: 0,
            delay_batch_seq_seen: 0,
            delay_results_cache: std::collections::BTreeMap::new(),
            delay_testing_names: std::collections::BTreeSet::new(),
            testing_generation: None,
            autostart_pending: false,
            autostart_probe_requested: false,
            autostart_status: None,
            main_window_gate: weir_contract::instance::MainWindowGate::new(),
            last_valid_window_size: None,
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
            update_checking: false,
            rollback_notice: launch.rollback_notice,
            update_ui,
            updater_rx,
            updater_tx,
            test_start_tick: 0,
            test_nonce: 0,
            proxy_region: None,
            proxy_sort: NodeSort::Default,
            settings,
            system_reduce_motion,
            qa_mock_subscription,
            qa_mock_subscription_error,
            proxies_list,
            proxies_search,
            traffic_table,
            traffic_filter,
            rate_readout,
            traffic_chart,
            command_state,
            config: if launch.mock {
                ConfigUiState::mock(launch.simulate_config_error)
            } else {
                ConfigUiState::offline()
            },
            runtime_read_only,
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
            tun_error: qa_mock_long_error,
            tun_error_code: None,
            external_notice: None,
            external_notice_fp: None,
            dismissed_external_notice_fp: None,
            version_notice: None,
            notice_copy: crate::error_copy::CopyFeedbackState::default(),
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
            subscription_edit_id: None,
            subscription_edit_remark_input,
            subscription_edit_url_input,
            subscription_sheet_open: false,
            mixed_port_input,
            whitelist_path_input,
            pending_import: None,
            import_notice: None,
            file_dialog_busy: false,
            running_apps: Vec::new(),
            whitelist_pending_view: None,
            node_detail: None,
            node_detail_revealed: false,
            node_detail_loading: false,
            node_detail_error: None,
            node_detail_target: None,
            node_detail_copied: false,
            uwp: crate::uwp_ui::UwpUiState::default(),
            uwp_search,
            last_subscription_notice: String::new(),
            last_subscription_notice_seq: None,
            port_conflict_notice_fp: None,
            port_apply: PortApplyTrackerState::new(),
            last_subscription_busy: false,
            pending_profile_notice_seq: None,
            _subscriptions: subscriptions,
        };
        if WeirApp::startup_autostart_probe_needed(app.mock_mode, app.settings.autostart_mode) {
            app.spawn_autostart_probe(cx);
        }
        app.sync_radial(cx);
        let loop_started = Instant::now();

        cx.spawn(async move |this, cx| {
            loop {
                if task_paused.load(Ordering::Relaxed) {
                    // Hidden/minimized: park this task until the window is visible again.
                    let _ = resume_rx.recv().await;
                } else {
                    let tick_ms = if loop_started.elapsed() < Duration::from_millis(1500) {
                        25
                    } else {
                        200
                    };
                    smol::Timer::after(Duration::from_millis(tick_ms)).await;
                }
                if task_paused.load(Ordering::Relaxed) {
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
                            BridgeEvent::HandshakeNotice(notice) => {
                                if notice.trim().is_empty() {
                                    app.version_notice = None;
                                } else {
                                    app.version_notice = Some(notice);
                                }
                                cx.notify();
                            }
                            BridgeEvent::ActionResult {
                                op,
                                ok,
                                message,
                                code,
                            } => {
                                app.apply_bridge_action(op, ok, message, code, cx);
                            }
                            BridgeEvent::Data {
                                op,
                                ok,
                                data,
                                message,
                            } => {
                                app.apply_bridge_data(op, ok, data, message, cx);
                            }
                            BridgeEvent::PortApplyResult {
                                request_seq,
                                ok,
                                message,
                                conflict,
                                actual_port,
                            } => {
                                if let Some(outcome) = app.port_apply.on_rpc_result(
                                    request_seq,
                                    ok,
                                    message,
                                    conflict,
                                    actual_port,
                                ) {
                                    app.apply_port_apply_outcome(outcome, cx);
                                }
                            }
                        }
                    }
                    while let Ok(event) = app.updater_rx.try_recv() {
                        match event {
                            UpdaterEvent::Ready(version) => {
                                app.update_ready = Some(version.clone());
                                app.update_available = None;
                                app.on_update_ready_event(version, cx);
                            }
                            UpdaterEvent::Available(version) => {
                                app.update_available = Some(version.clone());
                                app.update_ready = None;
                                app.on_update_available_event(version, cx);
                            }
                            UpdaterEvent::DownloadProgress {
                                version,
                                downloaded,
                                total,
                            } => {
                                app.on_update_download_progress(version, downloaded, total, cx);
                            }
                            UpdaterEvent::Verifying(version) => {
                                app.on_update_verifying(version, cx);
                            }
                            UpdaterEvent::DownloadFailed {
                                version,
                                kind,
                                detail,
                            } => {
                                app.on_update_download_failed(version, kind, detail, cx);
                            }
                            UpdaterEvent::Status {
                                line,
                                last_check,
                                clear_offers,
                            } => {
                                app.update_status = line;
                                if clear_offers {
                                    app.update_ready = None;
                                    app.update_available = None;
                                    app.update_ui.clear_offers();
                                }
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
                    app.tick_port_apply(cx);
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

        let (proxies, connections) = page_data_needs(app.page);
        app.bridge.set_data_needs(proxies, connections);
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

    pub(crate) fn reduce_motion_enabled(&self) -> bool {
        crate::motion_polish::effective_reduce_motion(
            self.settings.reduce_motion,
            self.system_reduce_motion,
        )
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
        if self.reduce_motion_enabled() || self.window_paused || self.page != Page::Overview {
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
        let reduce_motion = self.reduce_motion_enabled();
        let paused = self.window_paused;
        let active = self.page == Page::Overview && self.console.is_none();
        self.radial.update(cx, |radial, cx| {
            radial.set_inputs(base, testing_progress, reduce_motion, paused, active, cx);
        });
    }

    pub(crate) fn next_drawer_motion_seq(&mut self) -> u64 {
        self.drawer_motion_seq = self.drawer_motion_seq.wrapping_add(1);
        self.drawer_motion_seq
    }

    pub(crate) fn sync_dot_matrix_loaders(&mut self, window: &Window, cx: &mut Context<Self>) {
        let reduce_motion = self.reduce_motion_enabled();
        let compact = is_compact(window);
        let viewport_height = window.viewport_size().height.as_f32();
        let card_mode = match &self.update_ui.card {
            UpdateCardState::Downloading { verifying, .. } => Some(if *verifying {
                DotMatrixMode::VerifyPulse
            } else {
                DotMatrixMode::DownloadRipple
            }),
            _ => None,
        };
        let card_active = card_mode.is_some() && !self.window_paused && self.console.is_none();
        let card_visible = card_active
            && update_card_should_float(
                &self.update_ui.card,
                self.update_ui.hidden,
                false,
                self.page == Page::Overview,
                compact,
                viewport_height,
            );
        self.dot_matrix_update.update(cx, |loader, cx| {
            loader.set_inputs(
                card_mode.unwrap_or(DotMatrixMode::DownloadRipple),
                card_active,
                card_visible,
                reduce_motion,
                cx,
            );
        });
        let console_visible = self.console.is_some() && !self.window_paused;
        let console_running =
            console_visible && self.console.as_ref().is_some_and(|console| console.running);
        self.dot_matrix_console.update(cx, |loader, cx| {
            loader.set_inputs(
                DotMatrixMode::VerifyPulse,
                console_running,
                console_visible,
                reduce_motion,
                cx,
            );
        });
    }

    pub(crate) fn window_ready_for_summon(&self, window: &Window, cx: &App) -> bool {
        let viewport = window.viewport_size();
        let work_area = window_work_area(window, cx);
        self.main_window_gate.is_presented()
            && self.first_frame_rendered
            && weir_contract::instance::main_window_size_valid_for_work_area(
                viewport.width.as_f32(),
                viewport.height.as_f32(),
                work_area,
            )
    }

    pub(crate) fn poll_shell_summon(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let seq = weir_contract::instance::shell_summon_sequence();
        let ready = self.window_ready_for_summon(window, cx);
        match self.main_window_gate.note_summon(seq, ready) {
            weir_contract::instance::ShellSummonDecision::Ignore => {}
            weir_contract::instance::ShellSummonDecision::DeferPendingShow => {
                tracing::info!(
                    target: "weir::shell",
                    summon_seq = seq,
                    "summon received before window ready; pending_show_on_ready set"
                );
            }
            weir_contract::instance::ShellSummonDecision::ShowNow => {
                self.present_existing_window(window, cx);
            }
        }
    }

    pub(crate) fn tray_ready(&self) -> bool {
        self.supervisor
            .as_ref()
            .is_some_and(|snapshot| snapshot.tray_ready)
    }

    fn present_existing_window(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let viewport = window.viewport_size();
        let width = viewport.width.as_f32();
        let height = viewport.height.as_f32();
        let work_area = window_work_area(window, cx);
        if let Some((recovered_width, recovered_height)) =
            weir_contract::instance::recover_main_window_size_for_work_area(
                width,
                height,
                self.last_valid_window_size,
                work_area,
            )
        {
            self.last_valid_window_size = Some((recovered_width, recovered_height));
            window.resize(size(px(recovered_width), px(recovered_height)));
            window.refresh();
            tracing::warn!(
                target: "weir::shell",
                width,
                height,
                recovered_width,
                recovered_height,
                "collapsed window size recovered on summon"
            );
        }
        crate::runtime::show_main_window();
        self.main_window_gate.mark_presented();
        self.seen_visible = true;
        window.activate_window();
        window.refresh();
        self.sync_radial(cx);
        cx.notify();
        tracing::info!(
            target: "weir::shell",
            elapsed_ms = crate::start_elapsed_ms(),
            "shell window summoned"
        );
    }

    /// Presents the hidden window once warm-up data or the short 150 ms cap is
    /// reached, so the first visible frame is already populated.
    pub(crate) fn begin_presentation(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.main_window_gate.is_presented() {
            return;
        }
        cx.spawn_in(window, async move |this, cx| {
            loop {
                let done = this
                    .update_in(cx, |app, window, cx| {
                        if app.main_window_gate.is_presented() {
                            return true;
                        }
                        let warm_ms = crate::start_elapsed_ms();
                        let snapshot_ready = app.first_snapshot_at.is_some() || app.mock_mode;
                        let frame_ready = app.first_frame_rendered;
                        let grace_elapsed = app.first_frame_at.is_some_and(|frame_at| {
                            frame_at.elapsed() >= Duration::from_millis(150)
                        });
                        let viewport = window.viewport_size();
                        let width = viewport.width.as_f32();
                        let height = viewport.height.as_f32();
                        let work_area = window_work_area(window, cx);
                        match presentation_window_action(
                            width,
                            height,
                            app.last_valid_window_size,
                            work_area,
                        ) {
                            PresentationWindowAction::Resize(recovered_width, recovered_height) => {
                                app.last_valid_window_size =
                                    Some((recovered_width, recovered_height));
                                window.resize(size(px(recovered_width), px(recovered_height)));
                                window.refresh();
                                tracing::warn!(
                                    target: "weir::shell",
                                    width,
                                    height,
                                    recovered_width,
                                    recovered_height,
                                    "invalid window size clamped before presentation"
                                );
                                return false;
                            }
                            PresentationWindowAction::Present => {}
                        }
                        let ready =
                            (frame_ready && (snapshot_ready || grace_elapsed)) || warm_ms >= 600;
                        if ready {
                            let pending_show = app.main_window_gate.pending_show_on_ready();
                            let _ = app.main_window_gate.take_show_on_ready_in_work_area(
                                frame_ready,
                                width,
                                height,
                                work_area,
                            );
                            app.main_window_gate.mark_presented();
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
                                pending_show,
                                width,
                                height,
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
        if self.main_window_gate.is_presented() {
            return;
        }
        self.main_window_gate.mark_presented();
        self.seen_visible = true;
        window.minimize_window();
        self.set_window_visible(false, cx);
        self.sync_dot_matrix_loaders(window, cx);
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
        self.tun_error_code = None;
        self.tun_notice = None;
        self.takeover_notice = None;
        dismiss_external_conflict_notice(
            &mut self.external_notice,
            &mut self.external_notice_fp,
            &mut self.dismissed_external_notice_fp,
        );
        self.version_notice = None;
        self.port_conflict_notice_fp = None;
        cx.notify();
    }

    pub(crate) fn copy_capsule_error(
        &mut self,
        key: &'static str,
        title: &str,
        message: &str,
        detail: Option<&str>,
        code: &str,
        cx: &mut Context<Self>,
    ) {
        let text = crate::error_copy::format_error_copy(title, message, detail, code);
        cx.write_to_clipboard(ClipboardItem::new_string(text));
        let generation = self.notice_copy.mark(key, Instant::now());
        cx.notify();
        cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(Duration::from_millis(crate::error_copy::COPIED_FEEDBACK_MS))
                .await;
            let _ = this.update(cx, |app, cx| {
                if app.notice_copy.clear_if(key, generation) {
                    cx.notify();
                }
            });
        })
        .detach();
    }

    pub(crate) fn capsule_copied(&self, key: &str) -> bool {
        self.notice_copy.is_copied(key, Instant::now())
    }

    pub(crate) fn tun_error_code_text(&self) -> &str {
        self.tun_error_code
            .as_ref()
            .filter(|(message, _)| self.tun_error.as_deref() == Some(message.as_str()))
            .map(|(_, code)| code.as_str())
            .unwrap_or("TUN_OPERATION_FAILED")
    }

    pub(crate) fn palette_nodes_caption(&self) -> String {
        let node_count = self.nodes.len();
        let groups_fresh = self
            .supervisor
            .as_ref()
            .is_none_or(|snapshot| snapshot.data.nodes_revision == self.synced_groups_revision);
        let group_count = (groups_fresh && !self.groups.is_empty()).then_some(self.groups.len());
        crate::command::command_nodes_caption(node_count, group_count)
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
        let rate = self.rate_readout.clone();
        rate.update(cx, |rate, cx| rate.set_compact(compact, cx));
        let chart = self.traffic_chart.clone();
        chart.update(cx, |chart, cx| chart.set_compact(compact, cx));
        if changed {
            cx.notify();
        }
    }

    /// Pure visibility transition used by the pause/resume state machine.
    pub(crate) fn visibility_effect(
        seen_visible: bool,
        window_paused: bool,
        visible: bool,
    ) -> VisibilityEffect {
        if !visible && !seen_visible {
            // Initial hidden-window warm-up keeps polling for the first snapshot.
            return VisibilityEffect::IgnoreWarmup;
        }
        match (window_paused, !visible) {
            (false, true) => VisibilityEffect::Pause,
            (true, false) => VisibilityEffect::Resume,
            _ => VisibilityEffect::Unchanged,
        }
    }

    /// Window became hidden or visible again.
    pub(crate) fn set_window_visible(&mut self, visible: bool, cx: &mut Context<Self>) {
        let effect = Self::visibility_effect(self.seen_visible, self.window_paused, visible);
        if visible {
            self.seen_visible = true;
        }
        if matches!(
            effect,
            VisibilityEffect::IgnoreWarmup | VisibilityEffect::Unchanged
        ) {
            return;
        }
        let pause = effect == VisibilityEffect::Pause;
        self.window_paused = pause;
        self.paused_flag.store(pause, Ordering::Relaxed);
        self.bridge.set_visible(!pause);
        if !pause {
            // Wakes the parked shell loop immediately so the restored frame
            // processes fresh bridge events without waiting for the next tick.
            let _ = self.resume_tx.try_send(());
        }
        tracing::info!(
            target: "weir::shell",
            visible,
            "window visibility changed; polling pause={}",
            self.window_paused
        );
        self.sync_radial(cx);
        if !pause {
            cx.notify();
        }
    }

    pub(crate) fn start_tun_enable(&mut self, enabled: bool, cx: &mut Context<Self>) {
        if self.runtime_read_only {
            cx.notify();
            return;
        }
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

    fn apply_bridge_data(
        &mut self,
        op: &'static str,
        ok: bool,
        data: serde_json::Value,
        message: String,
        cx: &mut Context<Self>,
    ) {
        if op == "node_detail" {
            self.apply_node_detail_event(ok, data, message, cx);
        } else {
            self.apply_uwp_event(op, ok, data, message, cx);
        }
    }

    fn apply_bridge_action(
        &mut self,
        op: &'static str,
        ok: bool,
        message: String,
        code: Option<String>,
        cx: &mut Context<Self>,
    ) {
        if !ok {
            self.tun_error_code = Some((
                message.clone(),
                code.unwrap_or_else(|| "TUN_ACTION_FAILED".to_string()),
            ));
        }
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
                        self.config.system_proxy_on = supervisor.system_proxy.owned_by_weir;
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
                                .map(|snapshot| snapshot.system_proxy.owned_by_weir)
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
                    self.clear_delay_testing_flags(cx);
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
            | "local_nodes_import" => {
                if !ok {
                    self.pending_profile_notice_seq = None;
                    self.tun_notice = None;
                    self.tun_error = Some(message);
                    cx.notify();
                }
            }
            "subscription_delete" => {
                self.subscription_delete_pending = None;
                if ok {
                    self.pending_profile_notice_seq = None;
                    self.tun_notice = None;
                    self.tun_error = None;
                } else {
                    self.pending_profile_notice_seq = None;
                    self.tun_notice = None;
                    self.tun_error = Some(message);
                }
                cx.notify();
            }
            "subscription_refresh" | "subscription_set_auto" => {
                if ok {
                    self.tun_error = None;
                    self.tun_notice = None;
                } else {
                    self.tun_notice = None;
                    self.tun_error = Some(message);
                }
                cx.notify();
            }
            "subscription_edit" => {
                let pending = self.subscription_edit_pending.take();
                if ok {
                    self.tun_error = None;
                    self.tun_notice = None;
                } else {
                    restore_subscription_edit_after_failure(
                        &mut self.subscription_edit_id,
                        pending,
                    );
                    self.tun_notice = None;
                    self.tun_error = Some(message);
                }
                cx.notify();
            }
            "select_proxy" => {
                let pending = self.node_selection_pending.take();
                if ok {
                    self.tun_error = None;
                } else {
                    if let Some(pending) = pending {
                        self.rollback_pending_node_selection(pending, cx);
                    }
                    let detail = if message.trim().is_empty() {
                        weir_text!("节点切换失败", "Node switch failed").to_string()
                    } else {
                        format!(
                            weir_text!("节点切换失败：{}", "Node switch failed: {}"),
                            message
                        )
                    };
                    self.tun_notice = None;
                    self.tun_error = Some(detail);
                    tracing::warn!(target: "weir::bridge", "proxy selection failed");
                }
                cx.notify();
            }
            "subscription_clear_notice" => {}
            "set_preferred_mixed_port" => {
                if ok {
                    self.tun_error = None;
                    self.tun_notice = None;
                    self.config.validating = false;
                } else {
                    self.tun_notice = None;
                    self.tun_error = Some(message);
                }
                cx.notify();
            }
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
            if !self.core_pending && snapshot.system_proxy.owned_by_weir == pending.target {
                self.system_proxy_pending = None;
                self.config.system_proxy_on = pending.target;
            }
        } else if !self.core_pending {
            self.config.system_proxy_on = snapshot.system_proxy.owned_by_weir;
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
        let external_conflict = external_conflict_notice(&snapshot);
        let newly_shown = update_external_conflict_notice(
            &mut self.external_notice,
            &mut self.external_notice_fp,
            &mut self.dismissed_external_notice_fp,
            external_conflict,
            self.settings.ignore_external_tun_conflict,
        );
        if newly_shown {
            tracing::info!(
                target: "weir::conflict",
                "external proxy or virtual adapter conflict detected"
            );
        }
        if let Some(outcome) = self.port_apply.on_snapshot(&snapshot) {
            self.apply_port_apply_outcome(outcome, cx);
        }
        if let Some(conflict) = snapshot.mixed_port_conflict {
            if self.port_conflict_notice_fp != Some(conflict) {
                self.port_conflict_notice_fp = Some(conflict);
                self.tun_error = None;
                self.tun_notice = Some(format!(
                    weir_text!(
                        "指定端口 {} 已被占用，当前本地代理已回退到 127.0.0.1:{}；请释放该端口或改设其他固定端口",
                        "Requested port {} is occupied; local proxy fell back to 127.0.0.1:{}. Free the port or choose another fixed port"
                    ),
                    conflict, snapshot.mixed_port
                ));
            }
        } else {
            self.port_conflict_notice_fp = None;
        }
        self.supervisor = Some(snapshot);
        if let Some(supervisor) = self.supervisor.as_ref() {
            let subs = &supervisor.subscriptions;
            self.last_subscription_busy = subs.busy;
            match subscription_notice_action(
                self.last_subscription_notice_seq,
                subs.notice_seq,
                &subs.last_notice,
                subs.last_notice_error,
            ) {
                SubscriptionNoticeAction::Baseline(seq)
                | SubscriptionNoticeAction::Consume(seq) => {
                    self.last_subscription_notice_seq = Some(seq);
                    self.last_subscription_notice = subs.last_notice.clone();
                }
                SubscriptionNoticeAction::Show {
                    seq,
                    message,
                    error,
                } => {
                    self.last_subscription_notice_seq = Some(seq);
                    self.last_subscription_notice = message.clone();
                    if error {
                        self.tun_notice = None;
                        self.tun_error = Some(message);
                    } else {
                        self.tun_error = None;
                        self.tun_notice = Some(message);
                    }
                }
            }
            if let Some(base_seq) = self.pending_profile_notice_seq
                && supervisor.config.seq != base_seq
            {
                self.pending_profile_notice_seq = None;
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
        self.sync_live_rate_entities(cx);
        self.sync_radial(cx);
        if config_recovered {
            self.trigger_radial_pulse(RadialPulseKind::Recover, cx);
        }
        if root_notify_needed(shell_changed, page_changed, testing_flags_changed) {
            cx.notify();
        }
    }

    pub(crate) fn sync_live_rate_entities(&mut self, cx: &mut Context<Self>) {
        let (total, _visible) = {
            let table = self.traffic_table.read(cx);
            let delegate = table.delegate();
            (delegate.total_count(), delegate.visible_count())
        };
        let down = self.snapshot.traffic_down;
        let up = self.snapshot.traffic_up;
        let history_rev = self.history_rev;
        if self.page == Page::Overview {
            let rate = self.rate_readout.clone();
            rate.update(cx, |rate, cx| rate.set_rates(down, up, cx));
        }
        if self.page == Page::Traffic {
            let chart = self.traffic_chart.clone();
            let history = &self.snapshot.history;
            chart.update(cx, |chart, cx| {
                chart.set_live(down, up, total, history_rev, history, cx)
            });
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
                    testing: false,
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
                    testing: false,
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

    pub(crate) fn begin_delay_testing(&mut self, names: Vec<String>, cx: &mut Context<Self>) {
        self.delay_testing_names = names.into_iter().collect();
        self.delay_results_cache.clear();
        self.delay_batch_seq_seen = 0;
        self.apply_delay_testing_flags(cx);
    }

    pub(crate) fn clear_delay_testing_flags(&mut self, cx: &mut Context<Self>) {
        self.delay_testing_names.clear();
        self.apply_delay_testing_flags(cx);
    }

    fn apply_delay_testing_flags(&mut self, cx: &mut Context<Self>) {
        let names = self.delay_testing_names.clone();
        let apply = |nodes: &mut Vec<NodeInfo>| {
            for node in nodes.iter_mut() {
                if names.contains(&node.name) {
                    node.tested = false;
                    node.testing = true;
                    node.latency = None;
                } else if node.testing {
                    node.testing = false;
                }
            }
        };
        apply(&mut self.nodes);
        for group in &mut self.groups {
            apply(&mut group.nodes);
        }
        let list = self.proxies_list.clone();
        list.update(cx, |list, cx| {
            let delegate = list.delegate_mut();
            for node in delegate.nodes.iter_mut() {
                if names.contains(&node.name) {
                    node.tested = false;
                    node.testing = true;
                    node.latency = None;
                } else if node.testing {
                    node.testing = false;
                }
            }
            delegate.apply_filter();
            cx.notify();
        });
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
            if !self.delay_testing_names.is_empty() {
                self.apply_delay_testing_flags(cx);
            }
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
            self.clear_delay_testing_flags(cx);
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
            self.delay_testing_names.remove(name);
            self.delay_results_cache
                .insert(name.clone(), value.filter(|ms| *ms > 0));
        }
        let apply = |nodes: &mut Vec<NodeInfo>| {
            for node in nodes.iter_mut() {
                if let Some(value) = results.get(&node.name) {
                    node.tested = true;
                    node.testing = false;
                    node.latency = value.filter(|ms| *ms > 0);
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
                        node.testing = false;
                        node.latency = value.filter(|ms| *ms > 0);
                    }
                }
                delegate.apply_filter();
                cx.notify();
            });
        }
    }

    fn sync_overview_visible(&mut self) -> bool {
        let Some(supervisor) = self.supervisor.take() else {
            return false;
        };
        let nodes_revision = supervisor.data.nodes_revision;
        if supervisor.data.proxies_included && self.synced_nodes_revision != nodes_revision {
            let (mut nodes, active) = primary_nodes_from_data(&supervisor.data);
            overlay_delay_results(
                &self.delay_results_cache,
                &self.delay_testing_names,
                &mut nodes,
            );
            self.nodes = nodes;
            self.active_node_id = active;
            let mut views = self.build_group_views(&supervisor.data);
            for view in &mut views {
                overlay_delay_results(
                    &self.delay_results_cache,
                    &self.delay_testing_names,
                    &mut view.nodes,
                );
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
            self.synced_groups_revision = nodes_revision;
            self.proxies_regions = self
                .groups
                .get(self.selected_group)
                .map(|group| region_breakdown(&group.nodes))
                .unwrap_or_default();
            self.synced_nodes_revision = nodes_revision;
        }
        let fp = overview_fp(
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
        let nodes_revision = supervisor.data.nodes_revision;
        if supervisor.data.proxies_included && self.synced_groups_revision != nodes_revision {
            let mut views = self.build_group_views(&supervisor.data);
            for view in &mut views {
                overlay_delay_results(
                    &self.delay_results_cache,
                    &self.delay_testing_names,
                    &mut view.nodes,
                );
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
            self.synced_groups_revision = nodes_revision;
            if let Some(primary) = self.groups.first() {
                self.nodes = primary.nodes.clone();
                self.active_node_id = primary.active_node_id;
            } else {
                self.nodes.clear();
                self.active_node_id = 0;
            }
            self.synced_nodes_revision = nodes_revision;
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
        let mut connections_changed = false;
        if supervisor.data.connections_included && self.synced_connections_rev != connections_rev {
            self.synced_connections_rev = connections_rev;
            connections_changed = true;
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
        let fp = traffic_fp(total, visible);
        self.supervisor = Some(supervisor);
        let fp_changed = self.diff.observe_traffic(fp);
        fp_changed || connections_changed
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
        self.proxies_regions = region_breakdown(&nodes);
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
        let sort = self.proxy_sort;
        self.proxies_list.update(cx, |list, cx| {
            let delegate = list.delegate_mut();
            delegate.region = region;
            delegate.sort = sort;
            delegate.set_nodes(nodes, active);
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
            self.history_rev = self.history_rev.wrapping_add(1);
            self.synced_nodes_revision = 0;
            self.synced_groups_revision = 0;
            self.synced_connections_rev = 0;
            self.synced_traffic_history = false;
            self.delay_generation_seen = 0;
            self.delay_batch_seq_seen = 0;
            self.delay_results_cache.clear();
            self.delay_testing_names.clear();
            let table = self.traffic_table.clone();
            let snapshot = &self.snapshot;
            table.update(cx, |table, cx| {
                table.delegate_mut().apply_snapshot(snapshot);
                cx.notify();
            });
            self.proxies_list.update(cx, |list, cx| {
                let delegate = list.delegate_mut();
                delegate.region = None;
                delegate.set_nodes(Vec::new(), 0);
                cx.notify();
            });
        }
        self.sync_live_rate_entities(cx);
        self.sync_radial(cx);
        cx.notify();
    }

    pub(crate) fn bottom_capsule_visible(&self) -> bool {
        self.runtime_read_only
            || self.pending_import.is_some()
            || self.import_notice.is_some()
            || self.config.capsule_visible()
            || self.rollback_notice.is_some()
            || self.tun_pending
            || self.core_pending
            || self.takeover_notice.is_some()
            || self.tun_error.is_some()
            || self.tun_notice.is_some()
            || self.external_notice.is_some()
            || self.version_notice.is_some()
    }

    pub(crate) fn dismiss_rollback_notice(&mut self, cx: &mut Context<Self>) {
        self.rollback_notice = None;
        cx.notify();
    }

    fn apply_snapshot(&mut self, snapshot: Snapshot, cx: &mut Context<Self>) {
        self.snapshot = snapshot;
        self.history_rev = self.history_rev.wrapping_add(1);
        let jitter = self.snapshot.jitter as i32;

        if self.page == Page::Proxies {
            let shift = self.test_shift();
            self.proxies_list.update(cx, |list, cx| {
                let delegate = list.delegate_mut();
                delegate.jitter = jitter;
                delegate.test_shift = shift;
                delegate.apply_filter();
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
        self.sync_live_rate_entities(cx);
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

    fn rollback_pending_node_selection(
        &mut self,
        pending: NodeSelectionPending,
        cx: &mut Context<Self>,
    ) {
        rollback_node_selection_state(&mut self.groups, &mut self.active_node_id, pending);
        if self.selected_group == pending.group_index {
            let active = self
                .groups
                .get(pending.group_index)
                .map(|group| group.active_node_id)
                .unwrap_or(pending.previous_node_id);
            let shift = self.test_shift();
            self.proxies_list.update(cx, |list, cx| {
                let delegate = list.delegate_mut();
                delegate.active_node_id = active;
                delegate.test_shift = shift;
                cx.notify();
            });
        }
        let _ = pending.target_node_id;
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
            let previous_node_id = group.active_node_id;
            let previous_active_node_id = self.active_node_id;
            let group_index = self.selected_group;
            self.node_selection_pending = Some(NodeSelectionPending {
                group_index,
                previous_node_id,
                previous_active_node_id,
                target_node_id: node_id,
            });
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
        if self.runtime_read_only {
            cx.notify();
            return;
        }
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
        if self.runtime_read_only {
            cx.notify();
            return;
        }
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
        if self.runtime_read_only {
            cx.notify();
            return;
        }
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

    pub(crate) fn go_to_page(&mut self, page: Page, window: &mut Window, cx: &mut Context<Self>) {
        if self.page == page {
            return;
        }
        self.page = page;
        self.page_fade_seq = self.page_fade_seq.wrapping_add(1);
        let (need_proxies, need_connections) = page_data_needs(page);
        self.bridge.set_data_needs(need_proxies, need_connections);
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
                    // Entering the node page must reflect latency/testing state
                    // that changed while another page was active. On a first
                    // visit groups are empty until the forced snapshot lands.
                    if !self.groups.is_empty() {
                        self.push_selected_group_to_delegate(cx);
                    }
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
                    let _ = self.sync_overview_visible();
                }
            }
            Page::Settings => self.ensure_autostart_probe(cx),
        }
        self.sync_live_rate_entities(cx);
        self.sync_radial(cx);
        cx.notify();
    }

    pub(crate) fn test_active_node(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !latency_test_allowed(self.testing_active, !self.nodes.is_empty()) {
            return;
        }
        if !self.mock_mode {
            let Some(node) = self
                .nodes
                .get(self.active_node_id)
                .filter(|node| !is_informational_node(&node.name))
                .cloned()
            else {
                return;
            };
            self.testing_active = true;
            self.testing_all = false;
            self.testing_generation = None;
            self.test_start_tick = self.snapshot.tick;
            self.begin_delay_testing(vec![node.name.clone()], cx);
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

    pub(crate) fn on_open_command_action(
        &mut self,
        _: &OpenCommandPalette,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !crate::command::command_palette_open_allowed(
            self.console.is_some(),
            window.has_active_dialog(cx),
        ) {
            return;
        }
        self.open_command_palette(window, cx);
    }

    fn navigate_shortcut(&mut self, page: Page, window: &mut Window, cx: &mut Context<Self>) {
        if self.console.is_some() || window.has_active_dialog(cx) {
            return;
        }
        self.go_to_page(page, window, cx);
    }

    pub(crate) fn on_go_overview(
        &mut self,
        _: &GoOverview,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.navigate_shortcut(Page::Overview, window, cx);
    }

    pub(crate) fn on_go_proxies(
        &mut self,
        _: &GoProxies,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.navigate_shortcut(Page::Proxies, window, cx);
    }

    pub(crate) fn on_go_traffic(
        &mut self,
        _: &GoTraffic,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.navigate_shortcut(Page::Traffic, window, cx);
    }

    pub(crate) fn on_go_settings(
        &mut self,
        _: &GoSettings,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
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
        if self.page == Page::Settings {
            self.ensure_autostart_probe(cx);
        }
    }
}

#[allow(dead_code)]
pub(crate) fn _assert_theme_is_installed(cx: &App) -> bool {
    Theme::global(cx).font_family == SANS_FAMILY
}

#[cfg(test)]
mod tests {
    use super::{
        TakeoverMemory, VisibilityEffect, external_conflict_notice, latency_test_allowed,
        master_command_row, master_pill_text,
    };
    use weir_contract::{SupervisorSnapshot, weir_text};

    #[test]
    fn external_proxy_and_tun_conflicts_produce_gentle_bilingual_notice() {
        let mut snapshot = SupervisorSnapshot::default();
        assert!(external_conflict_notice(&snapshot).is_none());

        snapshot.system_proxy.external_proxy_detected = true;
        snapshot.system_proxy.external_proxy_endpoint = "127.0.0.1:7890".into();
        let (fingerprint, message) =
            external_conflict_notice(&snapshot).expect("foreign system proxy notice");
        assert!(fingerprint.contains("127.0.0.1:7890"));
        assert!(message.contains("127.0.0.1:7890"));
        assert!(message.contains(weir_text!("建议先关闭", "Close it before switching")));

        snapshot.tun.external_tun_detected = true;
        snapshot.tun.external_tun_detail = "Meta".into();
        let (fingerprint, message) =
            external_conflict_notice(&snapshot).expect("combined conflict notice");
        assert!(fingerprint.contains("tun:Meta"));
        assert!(message.contains("Meta"));
        assert!(message.contains(weir_text!("虚拟网卡", "virtual adapter")));

        snapshot.system_proxy.external_proxy_detected = false;
        snapshot.system_proxy.external_proxy_endpoint.clear();
        snapshot.tun.external_tun_detected = false;
        snapshot.tun.external_tun_detail.clear();
        assert!(external_conflict_notice(&snapshot).is_none());
    }

    #[test]
    fn visibility_state_machine_ignores_warmup_and_pauses_resumes_cleanly() {
        use super::WeirApp;
        assert_eq!(
            WeirApp::visibility_effect(false, false, false),
            VisibilityEffect::IgnoreWarmup,
            "initial minimized warm-up stays active until first presentation"
        );
        assert_eq!(
            WeirApp::visibility_effect(true, false, false),
            VisibilityEffect::Pause
        );
        assert_eq!(
            WeirApp::visibility_effect(true, true, false),
            VisibilityEffect::Unchanged
        );
        assert_eq!(
            WeirApp::visibility_effect(true, true, true),
            VisibilityEffect::Resume
        );
        assert_eq!(
            WeirApp::visibility_effect(true, false, true),
            VisibilityEffect::Unchanged
        );
        assert_eq!(
            WeirApp::visibility_effect(false, false, true),
            VisibilityEffect::Unchanged
        );
    }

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
            weir_text!(
                "核心已就绪 · 未接管流量",
                "Core ready · not taking over traffic"
            )
        );
        assert_eq!(
            master_pill_text(false, true, true, false, None),
            weir_text!(
                "已通过 TUN 接管流量 · 点击暂停",
                "TUN takeover active · click to pause"
            )
        );
        assert_eq!(
            master_pill_text(false, true, false, true, None),
            weir_text!(
                "已通过系统代理接管流量 · 点击暂停",
                "System proxy takeover active · click to pause"
            )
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
