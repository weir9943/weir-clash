//! Field-level visibility fingerprints used to gate root page re-renders.

use crate::mock::{NodeInfo, format_rate};
use weir_contract::{
    AppWhitelistSnapshot, DataPlaneSnapshot, SubscriptionSnapshot, SupervisorSnapshot,
};

#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct ShellFp {
    pub core_running: bool,
    pub healthy: bool,
    pub meta: bool,
    pub version: String,
    pub slot: String,
    pub last_known_good: String,
    pub mode: String,
    pub mixed_port: u16,
    pub mixed_port_fallback: bool,
    pub preferred_mixed_port: Option<u16>,
    pub mixed_port_conflict: Option<u16>,
    pub security_degraded: bool,
    pub api_port: u16,
    pub override_path: String,
    pub effective_path: String,
    pub profile_path: String,
    pub config_verified: bool,
    pub config_checked_at: String,
    pub config_duration_ms: u32,
    pub config_last_good_at: String,
    pub config_seq: u64,
    pub config_reload_count: u64,
    pub config_error: Option<String>,
    pub system_proxy_enabled: bool,
    pub system_proxy_endpoint: String,
    pub system_proxy_receipt_present: bool,
    pub system_proxy_recovered: bool,
    pub system_proxy_external_detected: bool,
    pub system_proxy_external_endpoint: String,
    pub tun_installed: bool,
    pub tun_service_running: bool,
    pub tun_enabled: bool,
    pub tun_service_version: String,
    pub tun_service_upgrade_required: bool,
    pub tun_service_epoch: u16,
    pub tun_bundled_service_version: String,
    pub tun_service_alignment: String,
    pub tun_core_pid: Option<u32>,
    pub tun_active_owner: bool,
    pub tun_wintun_ready: bool,
    pub tun_wintun_detail: String,
    pub tun_last_error: String,
    pub tun_external_detected: bool,
    pub tun_external_detail: String,
    pub paused_takeover: Option<String>,
    pub last_failover: Option<String>,
    pub subscriptions: SubscriptionSnapshot,
    pub app_whitelist: AppWhitelistSnapshot,
}

pub(crate) fn shell_fp(snapshot: &SupervisorSnapshot) -> ShellFp {
    let error = snapshot.config.error.as_ref().map(|issue| {
        format!(
            "{}:{}:{}:{}:{}",
            issue.file, issue.line, issue.column, issue.summary, issue.detail
        )
    });
    let failover = snapshot.last_failover.as_ref().map(|event| {
        format!(
            "{}:{}:{}:{}:{}:{}",
            event.at, event.from_slot, event.to_slot, event.reason, event.probe_ms, event.attempts
        )
    });
    ShellFp {
        core_running: snapshot.core_running,
        healthy: snapshot.healthy,
        meta: snapshot.meta,
        version: snapshot.version.clone(),
        slot: snapshot.slot.clone(),
        last_known_good: snapshot.last_known_good.clone(),
        mode: snapshot.mode.clone(),
        mixed_port: snapshot.mixed_port,
        mixed_port_fallback: snapshot.mixed_port_fallback,
        preferred_mixed_port: snapshot.preferred_mixed_port,
        mixed_port_conflict: snapshot.mixed_port_conflict,
        security_degraded: snapshot.security_degraded,
        api_port: snapshot.api_port,
        override_path: snapshot.override_path.clone(),
        effective_path: snapshot.effective_path.clone(),
        profile_path: snapshot.profile_path.clone(),
        config_verified: snapshot.config.verified,
        config_checked_at: snapshot.config.checked_at.clone(),
        config_duration_ms: snapshot.config.duration_ms,
        config_last_good_at: snapshot.config.last_good_at.clone(),
        config_seq: snapshot.config.seq,
        config_reload_count: snapshot.config.reload_count,
        config_error: error,
        system_proxy_enabled: snapshot.system_proxy.owned_by_weir,
        system_proxy_endpoint: snapshot.system_proxy.endpoint.clone(),
        system_proxy_receipt_present: snapshot.system_proxy.receipt_present,
        system_proxy_recovered: snapshot.system_proxy.recovered_on_startup,
        system_proxy_external_detected: snapshot.system_proxy.external_proxy_detected,
        system_proxy_external_endpoint: snapshot.system_proxy.external_proxy_endpoint.clone(),
        tun_installed: snapshot.tun.installed,
        tun_service_running: snapshot.tun.service_running,
        tun_enabled: snapshot.tun.enabled,
        tun_service_version: snapshot.tun.service_version.clone(),
        tun_service_upgrade_required: snapshot.tun.service_upgrade_required,
        tun_service_epoch: snapshot.tun.service_epoch,
        tun_bundled_service_version: snapshot.tun.bundled_service_version.clone(),
        tun_service_alignment: snapshot.tun.service_alignment.clone(),
        tun_core_pid: snapshot.tun.core_pid,
        tun_active_owner: snapshot.tun.active_owner,
        tun_wintun_ready: snapshot.tun.wintun_ready,
        tun_wintun_detail: snapshot.tun.wintun_detail.clone(),
        tun_last_error: snapshot.tun.last_error.clone(),
        tun_external_detected: snapshot.tun.external_tun_detected,
        tun_external_detail: snapshot.tun.external_tun_detail.clone(),
        paused_takeover: snapshot.paused_takeover.clone(),
        last_failover: failover,
        subscriptions: snapshot.subscriptions.clone(),
        app_whitelist: snapshot.app_whitelist.clone(),
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct OverviewFp {
    pub rate_down: String,
    pub rate_up: String,
    pub active_name: String,
    pub active_protocol: String,
    pub active_group: String,
    pub active_latency: Option<u16>,
    pub active_tested: bool,
    pub node_count: usize,
    pub testing_active: bool,
}

pub(crate) fn overview_fp(
    data: &DataPlaneSnapshot,
    nodes: &[NodeInfo],
    active_node_id: usize,
    testing_active: bool,
    jitter: i32,
    test_shift: i32,
) -> OverviewFp {
    let node = nodes.get(active_node_id);
    let (latency, tested) = node
        .map(|node| node.latency_state(jitter, test_shift))
        .unwrap_or((None, false));
    OverviewFp {
        rate_down: format_rate(data.traffic_down.max(0.0)),
        rate_up: format_rate(data.traffic_up.max(0.0)),
        active_name: node.map(|node| node.name.clone()).unwrap_or_default(),
        active_protocol: node.map(|node| node.protocol.clone()).unwrap_or_default(),
        active_group: node.map(|node| node.group.clone()).unwrap_or_default(),
        active_latency: latency,
        active_tested: tested,
        node_count: nodes.len(),
        testing_active,
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ProxiesHeaderFp {
    pub groups: Vec<(String, usize)>,
    pub selected_group: usize,
    pub regions: Vec<(&'static str, usize)>,
    pub proxy_region: Option<&'static str>,
    pub testing_all: bool,
}

pub(crate) fn proxies_header_fp(
    groups: &[(String, usize)],
    selected_group: usize,
    regions: &[(&'static str, usize)],
    proxy_region: Option<&'static str>,
    testing_all: bool,
) -> ProxiesHeaderFp {
    ProxiesHeaderFp {
        groups: groups.to_vec(),
        selected_group,
        regions: regions.to_vec(),
        proxy_region,
        testing_all,
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct TrafficFp {
    pub rate_down: String,
    pub rate_up: String,
    pub history_rev: u64,
    pub total_count: usize,
    pub visible_count: usize,
}

pub(crate) fn traffic_fp(
    data: &DataPlaneSnapshot,
    history_rev: u64,
    total_count: usize,
    visible_count: usize,
) -> TrafficFp {
    TrafficFp {
        rate_down: format_rate(data.traffic_down.max(0.0)),
        rate_up: format_rate(data.traffic_up.max(0.0)),
        history_rev,
        total_count,
        visible_count,
    }
}

#[derive(Default)]
pub(crate) struct UiDiff {
    shell: Option<ShellFp>,
    overview: Option<OverviewFp>,
    proxies: Option<ProxiesHeaderFp>,
    traffic: Option<TrafficFp>,
}

impl UiDiff {
    pub(crate) fn reset(&mut self) {
        *self = Self::default();
    }

    pub(crate) fn observe_shell(&mut self, snapshot: &SupervisorSnapshot) -> bool {
        let next = shell_fp(snapshot);
        let changed = self.shell.as_ref() != Some(&next);
        self.shell = Some(next);
        changed
    }

    pub(crate) fn observe_overview(&mut self, next: OverviewFp) -> bool {
        let changed = self.overview.as_ref() != Some(&next);
        self.overview = Some(next);
        changed
    }

    pub(crate) fn observe_proxies(&mut self, next: ProxiesHeaderFp) -> bool {
        let changed = self.proxies.as_ref() != Some(&next);
        self.proxies = Some(next);
        changed
    }

    pub(crate) fn observe_traffic(&mut self, next: TrafficFp) -> bool {
        let changed = self.traffic.as_ref() != Some(&next);
        self.traffic = Some(next);
        changed
    }

    #[cfg(test)]
    pub(crate) fn invalidate_proxies(&mut self) {
        self.proxies = None;
    }

    #[cfg(test)]
    pub(crate) fn invalidate_traffic(&mut self) {
        self.traffic = None;
    }
}

pub(crate) fn root_notify_needed(
    shell_changed: bool,
    active_page_visible_changed: bool,
    testing_flags_changed: bool,
) -> bool {
    shell_changed || active_page_visible_changed || testing_flags_changed
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn base_snapshot() -> SupervisorSnapshot {
        serde_json::from_value(json!({
            "contract": 1,
            "supervisor_pid": 1,
            "core_running": true,
            "healthy": true,
            "meta": true,
            "version": "v1.19.35",
            "slot": "slot-a",
            "last_known_good": "slot-a",
            "mixed_port": 7890,
            "api_port": 9090,
            "mode": "rule",
            "override_path": "runtime/override.json",
            "effective_path": "runtime/run/config.json",
            "config": {
                "verified": true,
                "checked_at": "t0",
                "duration_ms": 5,
                "error": null,
                "last_good_at": "t0",
                "seq": 1,
                "reload_count": 0
            },
            "system_proxy": {
                "enabled": false,
                "endpoint": "",
                "receipt_present": false,
                "recovered_on_startup": false
            },
            "last_failover": null,
            "started_at": "s",
            "updated_at": "u0",
            "data": {
                "traffic_down": 0.0,
                "traffic_up": 0.0,
                "connections": [],
                "proxies": [],
                "groups": [],
                "group": "",
                "profile_path": "",
                "ws_traffic": true,
                "ws_connections": true
            }
        }))
        .expect("snapshot fixture")
    }

    fn node(name: &str, latency: Option<u16>) -> NodeInfo {
        NodeInfo {
            id: 0,
            region: "JP".to_string(),
            group: "PROXY".to_string(),
            code: "01".to_string(),
            name: name.to_string(),
            protocol: "HTTP".to_string(),
            multiplier: "live".to_string(),
            base_latency: 0,
            timeout: false,
            real: true,
            tested: latency.is_some(),
            latency,
        }
    }

    #[test]
    fn shell_fingerprint_ignores_volatile_data_and_timestamps() {
        let mut first = base_snapshot();
        first.revision = 1;
        first.updated_at = "u1".to_string();
        let mut second = first.clone();
        second.revision = 99;
        second.updated_at = "u2".to_string();
        second.data.traffic_down = 4096.0;
        second.data.proxy_rev = 42;
        let mut diff = UiDiff::default();
        assert!(diff.observe_shell(&first));
        assert!(
            !diff.observe_shell(&second),
            "identical visible shell state must not notify"
        );
        let mut third = second.clone();
        third.mode = "direct".to_string();
        assert!(diff.observe_shell(&third));
        let mut fourth = third.clone();
        fourth.tun.enabled = true;
        assert!(diff.observe_shell(&fourth));
    }

    #[test]
    fn unchanged_snapshots_never_require_a_root_notify() {
        let mut data = base_snapshot().data;
        data.traffic_down = 0.0;
        data.traffic_up = 0.0;
        let nodes = vec![node("Tokyo-01", Some(42))];
        let mut diff = UiDiff::default();
        let first = overview_fp(&data, &nodes, 0, false, 0, 0);
        assert!(diff.observe_overview(first.clone()));
        let shell_changed = false;
        let page_changed = diff.observe_overview(first);
        assert!(!page_changed);
        assert!(!root_notify_needed(shell_changed, page_changed, false));

        // A new tick/revision or connection churn is invisible on Overview.
        data.connections_rev += 7;
        data.proxy_rev += 3;
        let page_changed = diff.observe_overview(overview_fp(&data, &nodes, 0, false, 0, 0));
        assert!(!page_changed);
        assert!(!root_notify_needed(false, page_changed, false));

        // Visible rate changes must notify the overview.
        data.traffic_down = 3000.0;
        let page_changed = diff.observe_overview(overview_fp(&data, &nodes, 0, false, 0, 0));
        assert!(page_changed);
        assert!(root_notify_needed(false, page_changed, false));

        // Latency change on the active node is visible on Overview.
        let slow = vec![node("Tokyo-01", Some(180))];
        let page_changed = diff.observe_overview(overview_fp(&data, &slow, 0, false, 0, 0));
        assert!(page_changed);
    }

    #[test]
    fn proxies_header_ignores_latency_only_updates() {
        let mut diff = UiDiff::default();
        let groups = vec![("PROXY".to_string(), 300usize)];
        let regions = vec![("JP", 120usize), ("US", 180usize)];
        let first = proxies_header_fp(&groups, 0, &regions, None, false);
        assert!(diff.observe_proxies(first.clone()));
        // Only the ListDelegate latency cells changed: header fingerprint stays equal.
        assert!(!diff.observe_proxies(first));
        // Group counts or testing state are visible in the header.
        assert!(diff.observe_proxies(proxies_header_fp(&groups, 0, &regions, None, true)));
        let other = vec![("PROXY".to_string(), 301usize)];
        assert!(diff.observe_proxies(proxies_header_fp(&other, 0, &regions, None, false)));
        diff.invalidate_proxies();
        assert!(diff.observe_proxies(proxies_header_fp(&other, 0, &regions, None, false)));
    }

    #[test]
    fn traffic_fingerprint_tracks_history_rates_and_counts() {
        let data = base_snapshot().data;
        let mut diff = UiDiff::default();
        assert!(diff.observe_traffic(traffic_fp(&data, 0, 0, 0)));
        assert!(!diff.observe_traffic(traffic_fp(&data, 0, 0, 0)));
        // Appending a history point or changing counts is visible.
        assert!(diff.observe_traffic(traffic_fp(&data, 1, 0, 0)));
        assert!(diff.observe_traffic(traffic_fp(&data, 1, 4, 3)));
        assert!(!diff.observe_traffic(traffic_fp(&data, 1, 4, 3)));
        let mut flowing = data.clone();
        flowing.traffic_up = 2048.0;
        assert!(diff.observe_traffic(traffic_fp(&flowing, 1, 4, 3)));
        diff.invalidate_traffic();
        assert!(diff.observe_traffic(traffic_fp(&flowing, 1, 4, 3)));
    }
}
