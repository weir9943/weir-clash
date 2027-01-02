use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel};
use std::time::{Duration, Instant};

use chrono::Local;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use weir_contract::{
    AgentControl, AppWhitelistEntry, CONTRACT_VERSION, ConfigIssueSnapshot, ConfigStatusSnapshot,
    ControlInfo, DataPlaneSnapshot, FailoverSnapshot, ProxyGroupSnapshot, ProxyNodeSnapshot,
    RpcRequest, RpcResponse, RuntimePaths, SupervisorSnapshot, TrayStatus, TunSnapshot,
    normalize_slot, weir_text,
};

use crate::agent::{sanitize_external, sanitize_name, sanitize_rule, sanitize_text};
use crate::app_whitelist::{self, AppWhitelistConfig};
use crate::config_pipeline::{
    PipelineConfig, PreparedConfig, commit_composed_config, ensure_default_override,
    minimal_base_config, preflight_active, preflight_override_text, prepare_active_config,
    prepare_profile_text_result, run_pipeline,
};
use crate::data_plane::{DataPlaneCollector, DataPlaneQuery};
use crate::delay_test::{DelayProbe, DelayTestRunner};
use crate::mihomo_api;
use crate::subscription::{
    CleanOutcome, DeletePlan, FetchedSubscription, PendingJob, SubscriptionManager,
};
use crate::sysproxy_guard;
use crate::takeover::{PauseTakeoverMemory, TakeoverMode};
use crate::tun::{self, TunError};

pub const HEALTH_PROBE_LIMIT: Duration = Duration::from_secs(10);
const PROBE_INTERVAL: Duration = Duration::from_millis(250);
const AUDIT_MAX_BYTES: u64 = 1024 * 1024;
const AUDIT_KEEP_FILES: usize = 3;
const SUPERVISOR_LOG_MAX_BYTES: u64 = 2 * 1024 * 1024;
const MIHOMO_LOG_MAX_BYTES: u64 = 2 * 1024 * 1024;
const LOG_KEEP_FILES: usize = 3;
const NODE_LIST_MAX: u64 = 100;
const CONNECTIONS_MAX: u64 = 100;
const MODE_STATE_FILE: &str = "routing-mode";

/// Returns explicit host `GOGC`/`GOMEMLIMIT` values for the normal core.
/// Missing or blank variables are omitted so mihomo keeps native Go runtime
/// defaults unless the host environment explicitly overrides them.
fn core_go_runtime_env(lookup: impl Fn(&str) -> Option<OsString>) -> Vec<(&'static str, OsString)> {
    let mut env = Vec::with_capacity(2);
    for key in ["GOGC", "GOMEMLIMIT"] {
        if let Some(value) = lookup(key)
            && !value.to_string_lossy().trim().is_empty()
        {
            env.push((key, value));
        }
    }
    env
}

fn apply_core_go_runtime_env(cmd: &mut Command) -> Vec<(&'static str, OsString)> {
    let overrides = core_go_runtime_env(|key| std::env::var_os(key));
    for (key, value) in &overrides {
        cmd.env(key, value);
    }
    overrides
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OpAccess {
    Read,
    Preflight,
    Export,
    Write,
}

impl OpAccess {
    fn requires_full(self) -> bool {
        self == Self::Write
    }

    fn audits(self) -> bool {
        matches!(self, Self::Write | Self::Export)
    }
}

fn classify_op(op: &str, params: &Value) -> OpAccess {
    match op {
        "ping" | "snapshot" | "status" | "agent_status" | "tun_status" | "node_list"
        | "connections_list" | "config_inspect" | "config_validate" | "test_delays_status"
        | "node_detail" | "uwp_list" | "resume_check" => OpAccess::Read,
        "config_patch" => {
            if params
                .get("dry_run")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                OpAccess::Preflight
            } else {
                OpAccess::Write
            }
        }
        "diagnostics_export" => OpAccess::Export,
        _ => OpAccess::Write,
    }
}

fn maintenance_op(op: &str) -> bool {
    matches!(
        op,
        "ping" | "snapshot" | "status" | "shutdown" | "switch_slot"
    )
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RuntimeConfig {
    mixed_port: u16,
    api_port: u16,
    secret: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
struct SlotInfo {
    version: String,
    meta: bool,
    installed_at: String,
    healthy: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Manifest {
    contract: u32,
    active_slot: String,
    last_known_good: String,
    slots: BTreeMap<String, SlotInfo>,
    updated_at: String,
}

impl Manifest {
    fn save(&mut self, path: &Path) -> Result<(), String> {
        self.updated_at = now();
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        weir_contract::write_bytes_atomic(path, &bytes).map_err(|e| e.to_string())
    }
}

// Local YAML imports carry up to 8 MiB documents JSON-escaped on one line.
const CONTROL_MAX_LINE: usize = 16 * 1024 * 1024;
const CONTROL_READ_TIMEOUT: Duration = Duration::from_secs(3);
const CORE_RESTART_MAX_ATTEMPTS: u32 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResumeHealth {
    Healthy,
    CoreUnreachable,
    MixedPortUnreachable,
    TunRouteDown,
}

fn classify_resume_health(
    core_version_ok: bool,
    mixed_port_ok: bool,
    tun_expected: bool,
    tun_healthy: bool,
) -> ResumeHealth {
    if !core_version_ok {
        return ResumeHealth::CoreUnreachable;
    }
    if !mixed_port_ok {
        return ResumeHealth::MixedPortUnreachable;
    }
    if tun_expected && !tun_healthy {
        return ResumeHealth::TunRouteDown;
    }
    ResumeHealth::Healthy
}

#[derive(Clone, Debug)]
enum ProfileJob {
    Subscription {
        job: PendingJob,
        fetched: FetchedSubscription,
        affects_active: bool,
    },
    LocalImport {
        name: String,
        raw_yaml: String,
        cleaned: CleanOutcome,
    },
    LocalNodes {
        name: String,
        cleaned: CleanOutcome,
        nodes: Vec<Value>,
    },
    Select {
        id: String,
        yaml: String,
    },
    DeleteCommit {
        id: String,
        yaml: String,
        plan: DeletePlan,
        tun_was_enabled: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConfigJobKind {
    Watch,
    AfterDelete,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TunJobKind {
    Install,
    Update,
    Uninstall,
}

enum WorkerEvent {
    ProfilePrepared {
        job: Box<ProfileJob>,
        result: Result<PreparedConfig, ConfigIssueSnapshot>,
    },
    ConfigPrepared {
        kind: ConfigJobKind,
        result: Result<PreparedConfig, ConfigIssueSnapshot>,
    },
    TunFinished {
        kind: TunJobKind,
        result: Result<String, TunError>,
    },
}

fn is_lower_hex_64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn persist_private_token(path: &Path, token: &str) -> std::io::Result<()> {
    weir_contract::write_bytes_atomic_with(path, token.as_bytes(), |staged| {
        let _ = crate::tun::protect_private_file(staged);
    })?;
    let _ = crate::tun::protect_private_file(path);
    Ok(())
}

struct ProbeInfo {
    version: String,
    meta: bool,
    probe_ms: u64,
    attempts: u32,
}

struct ProbeFailure {
    reason: String,
    probe_ms: u64,
    attempts: u32,
}

/// Removes metadata/info rows and duplicate names before scheduling probes.
fn sanitize_delay_names(names: Vec<String>) -> Vec<String> {
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::with_capacity(names.len());
    for name in names {
        if name.trim().is_empty() || weir_contract::is_informational_node(&name) {
            continue;
        }
        if seen.insert(name.clone()) {
            out.push(name);
        }
    }
    out
}

pub struct Supervisor {
    paths: RuntimePaths,
    runtime: RuntimeConfig,
    /// Cached `overrides.mixed-port` (or runtime fallback). Refreshed only at
    /// bootstrap and after a validated config apply; hot paths read memory.
    effective_mixed_port: u16,
    mixed_port_fallback: bool,
    preferred_mixed_port: Option<u16>,
    mixed_port_conflict: Option<u16>,
    manifest: Manifest,
    child: Option<Child>,
    core_running: bool,
    healthy: bool,
    meta: bool,
    version: String,
    slot: String,
    last_known_good: String,
    mode: String,
    config: ConfigStatusSnapshot,
    last_failover: Option<FailoverSnapshot>,
    sysproxy_recovered: bool,
    last_override_hash: Option<u64>,
    last_profile_hash: Option<u64>,
    last_override_stamp: Option<FileStamp>,
    last_profile_stamp: Option<FileStamp>,
    collector: Option<DataPlaneCollector>,
    delay_url: String,
    delay_runner: DelayTestRunner,
    subscriptions: SubscriptionManager,
    tun_service_version: String,
    tun_service_epoch: u16,
    tun_service_upgrade_required: bool,
    tun_service_alignment: String,
    started_at: String,
    token: String,
    ui_token: String,
    control_port: u16,
    shutdown_requested: bool,
    last_watch: Instant,
    last_log_guard: Instant,
    revision: u64,
    worker_tx: Sender<WorkerEvent>,
    worker_rx: Receiver<WorkerEvent>,
    profile_apply_inflight: bool,
    config_apply_inflight: bool,
    tun_job_inflight: bool,
    core_restart_attempts: u32,
    next_core_restart_at: Option<Instant>,
    core_watchdog_failed: bool,
    tun_enabled: bool,
    tun_installed: bool,
    tun_service_running: bool,
    tun_core_pid: Option<u32>,
    tun_active_owner: bool,
    tun_wintun_ready: bool,
    tun_wintun_detail: String,
    tun_last_error: String,
    core_paused: bool,
    standby_core_pending_at: Option<Instant>,
    session_end_cleaned: bool,
    paused_takeover: PauseTakeoverMemory,
    last_tun_state_poll: Instant,
    #[cfg(test)]
    tun_runtime_hook: Option<TunRuntimeHook>,
    #[cfg(test)]
    tun_disable_hook: Option<TunDisableHook>,
    #[cfg(target_os = "windows")]
    child_job: Option<isize>,
}

#[cfg(test)]
type TunRuntimeHook = Box<dyn FnMut(&Path, &str, u16) -> Result<(), String> + Send>;
#[cfg(test)]
type TunDisableHook = Box<dyn FnMut() -> Result<(), TunError> + Send>;

#[cfg(target_os = "windows")]
mod child_job {
    use std::ffi::c_void;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateJobObjectW(attrs: *mut c_void, name: *const u16) -> *mut c_void;
        fn SetInformationJobObject(
            job: *mut c_void,
            class: u32,
            info: *mut c_void,
            len: u32,
        ) -> i32;
        fn AssignProcessToJobObject(job: *mut c_void, process: *mut c_void) -> i32;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }

    /// Job with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE so a forced L1 death
    /// (Task Manager / Stop-Process -Force) never leaves an orphaned core
    /// holding the mixed/API ports.
    pub fn create_kill_on_close() -> Option<isize> {
        unsafe {
            let job = CreateJobObjectW(std::ptr::null_mut(), std::ptr::null());
            if job.is_null() {
                return None;
            }
            // JOBOBJECT_EXTENDED_LIMIT_INFORMATION is 144 bytes on x64;
            // BasicLimitInformation.LimitFlags sits at byte offset 16.
            let mut info = [0u64; 18];
            *(info.as_mut_ptr().cast::<u8>().add(16) as *mut u32) = 0x0000_2000;
            let ok = SetInformationJobObject(job, 9, info.as_mut_ptr().cast(), 144);
            if ok == 0 {
                CloseHandle(job);
                return None;
            }
            Some(job as isize)
        }
    }

    pub fn assign(job: isize, process: *mut c_void) -> bool {
        unsafe { AssignProcessToJobObject(job as *mut c_void, process) != 0 }
    }

    pub fn close(job: isize) {
        unsafe {
            CloseHandle(job as *mut c_void);
        }
    }
}

fn now() -> String {
    Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

pub(crate) fn record_trajectory_event(kind: &str, detail: &str) {
    let sanitized = weir_diagnostics::redact_text(&sanitize_external(detail, 240));
    weir_contract::trajectory::record(kind, &sanitized);
}

fn normalize_mode(value: &str) -> Option<&'static str> {
    match value.trim().to_ascii_lowercase().as_str() {
        "rule" => Some("rule"),
        "global" => Some("global"),
        "direct" => Some("direct"),
        _ => None,
    }
}

fn saved_mode_or_rule(value: Option<&str>) -> &'static str {
    value.and_then(normalize_mode).unwrap_or("rule")
}

fn hot_reload_allowed(allow_hot_reload: bool, core_running: bool, healthy: bool) -> bool {
    allow_hot_reload && core_running && healthy
}

fn tun_core_adoption_allowed(alignment: &tun::ServiceAlignment) -> bool {
    !alignment.upgrade_required
}

fn tun_service_upgrade_error(alignment: &tun::ServiceAlignment) -> Option<TunError> {
    if !alignment.upgrade_required {
        return None;
    }
    Some(tun::service_upgrade_required_error())
}

fn hash_bytes(bytes: &[u8]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    bytes.hash(&mut hasher);
    hasher.finish()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: Option<std::time::SystemTime>,
}

fn file_stamp(path: &Path) -> Option<FileStamp> {
    fs::metadata(path).ok().map(|metadata| FileStamp {
        len: metadata.len(),
        modified: metadata.modified().ok(),
    })
}

fn cached_file_hash(
    current: Option<FileStamp>,
    cached_stamp: Option<FileStamp>,
    cached_hash: Option<u64>,
    read_hash: impl FnOnce() -> Option<u64>,
) -> (Option<u64>, Option<FileStamp>) {
    if current.is_some() && current == cached_stamp && cached_hash.is_some() {
        return (cached_hash, current);
    }
    match current {
        None => (None, None),
        Some(stamp) => match read_hash() {
            Some(hash) => (Some(hash), Some(stamp)),
            None => (None, None),
        },
    }
}

fn watched_file_hash(
    path: &Path,
    cached_stamp: Option<FileStamp>,
    cached_hash: Option<u64>,
) -> (Option<u64>, Option<FileStamp>) {
    let current = file_stamp(path);
    cached_file_hash(current, cached_stamp, cached_hash, || {
        fs::read(path).ok().map(|bytes| hash_bytes(&bytes))
    })
}

fn bound_log_file(path: &Path, max_bytes: u64, keep: usize) {
    let over = fs::metadata(path)
        .map(|metadata| metadata.len() > max_bytes)
        .unwrap_or(false);
    if !over {
        return;
    }
    let _ = weir_diagnostics::append_rotating(path, &[], max_bytes, keep);
    if fs::metadata(path)
        .map(|metadata| metadata.len() > max_bytes)
        .unwrap_or(false)
    {
        if let Ok(bytes) = fs::read(path) {
            let start = bytes.len().saturating_sub(128 * 1024);
            let name = path
                .file_name()
                .map(|value| value.to_string_lossy().to_string())
                .unwrap_or_else(|| "mihomo.log".to_string());
            let backup = path.with_file_name(format!("{name}.1"));
            let _ = fs::write(backup, &bytes[start..]);
        }
        if let Ok(file) = OpenOptions::new().write(true).truncate(true).open(path) {
            drop(file);
        }
    }
}

static MIHOMO_LOG_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn spawn_mihomo_log_reader<R>(mut reader: R, path: std::path::PathBuf)
where
    R: Read + Send + 'static,
{
    let _ = std::thread::Builder::new()
        .name("weir-mihomo-log".into())
        .spawn(move || {
            let mut buf = [0u8; 8192];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let clean =
                            weir_diagnostics::redact_text(&String::from_utf8_lossy(&buf[..n]));
                        let _guard = MIHOMO_LOG_LOCK
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        let _ = weir_diagnostics::append_rotating(
                            &path,
                            clean.as_bytes(),
                            MIHOMO_LOG_MAX_BYTES,
                            LOG_KEEP_FILES,
                        );
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        });
}

/// Static node/group projection from the last preflighted effective config.
/// It is only used when no healthy live `/proxies` source is available, so a
/// cold start, paused core or crashed core still renders the imported nodes.
fn static_data_plane_from_paths(paths: &RuntimePaths) -> Option<DataPlaneSnapshot> {
    let bytes = fs::read(&paths.effective_config).ok()?;
    let root: Value = serde_json::from_slice(&bytes).ok()?;
    let entries = root.get("proxies").and_then(Value::as_array);
    let mut kinds: BTreeMap<String, String> = BTreeMap::new();
    if let Some(entries) = entries {
        for entry in entries {
            let Some(name) = entry.get("name").and_then(Value::as_str) else {
                continue;
            };
            if name.trim().is_empty() {
                continue;
            }
            let kind = entry
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("Proxy")
                .to_string();
            kinds.insert(name.to_string(), kind);
        }
    }
    let mut raw_groups: Vec<(String, String, Vec<String>, String)> = Vec::new();
    if let Some(groups) = root.get("proxy-groups").and_then(Value::as_array) {
        for group in groups {
            let Some(name) = group.get("name").and_then(Value::as_str) else {
                continue;
            };
            let kind = group
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("Selector")
                .to_string();
            let members: Vec<String> = group
                .get("proxies")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .filter(|member| {
                    !member.eq_ignore_ascii_case("DIRECT") && !member.eq_ignore_ascii_case("REJECT")
                })
                .map(str::to_string)
                .collect();
            let now = group
                .get("now")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_default();
            raw_groups.push((name.to_string(), kind, members, now));
        }
    }
    let mut groups: Vec<ProxyGroupSnapshot> = Vec::new();
    for (name, kind, members, now) in raw_groups {
        let mut nodes: Vec<ProxyNodeSnapshot> = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for member in &members {
            if !seen.insert(member.clone()) {
                continue;
            }
            let Some(proxy_kind) = kinds.get(member) else {
                continue;
            };
            nodes.push(ProxyNodeSnapshot {
                name: member.clone(),
                group: name.clone(),
                kind: proxy_kind.clone(),
                region: weir_contract::infer_region(member).to_string(),
                active: false,
                alive: true,
                tested: false,
                latency_ms: None,
            });
        }
        if nodes.is_empty() {
            continue;
        }
        let selected = if !now.is_empty() && nodes.iter().any(|node| node.name == now) {
            now
        } else {
            nodes
                .iter()
                .find(|node| !weir_contract::is_informational_node(&node.name))
                .map(|node| node.name.clone())
                .unwrap_or_else(|| nodes[0].name.clone())
        };
        for node in &mut nodes {
            node.active = node.name == selected;
        }
        nodes.sort_by_key(|node| weir_contract::is_informational_node(&node.name));
        groups.push(ProxyGroupSnapshot {
            name,
            kind,
            now: selected,
            nodes,
        });
    }
    if groups.is_empty() && !kinds.is_empty() {
        let mut nodes: Vec<ProxyNodeSnapshot> = kinds
            .iter()
            .map(|(name, kind)| ProxyNodeSnapshot {
                name: name.clone(),
                group: "Proxy".to_string(),
                kind: kind.clone(),
                region: weir_contract::infer_region(name).to_string(),
                active: false,
                alive: true,
                tested: false,
                latency_ms: None,
            })
            .collect();
        nodes.sort_by_key(|node| weir_contract::is_informational_node(&node.name));
        if let Some(selected) = nodes
            .iter()
            .find(|node| !weir_contract::is_informational_node(&node.name))
            .or_else(|| nodes.first())
            .map(|node| node.name.clone())
        {
            for node in &mut nodes {
                node.active = node.name == selected;
            }
            groups.push(ProxyGroupSnapshot {
                name: "Proxy".to_string(),
                kind: "Selector".to_string(),
                now: selected,
                nodes,
            });
        }
    }
    if groups.is_empty() {
        return None;
    }
    groups.sort_by(|a, b| {
        let rank = |name: &str| {
            if crate::data_plane::is_primary_group_name(name) {
                0
            } else {
                1
            }
        };
        rank(&a.name)
            .cmp(&rank(&b.name))
            .then_with(|| a.name.cmp(&b.name))
    });
    let primary = groups
        .first()
        .map(|group| group.name.clone())
        .unwrap_or_default();
    let mut union: Vec<ProxyNodeSnapshot> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for group in &groups {
        for node in &group.nodes {
            if seen.insert(node.name.clone()) {
                union.push(node.clone());
            }
        }
    }
    Some(DataPlaneSnapshot {
        proxies: union,
        groups,
        group: primary,
        profile_path: paths
            .active_profile()
            .map(|path| path.display().to_string())
            .unwrap_or_default(),
        nodes_revision: hash_bytes(&bytes).max(1),
        proxies_included: true,
        connections_included: false,
        ..DataPlaneSnapshot::default()
    })
}

fn random_secret_hex() -> Result<String, String> {
    let mut buf = [0u8; 32];
    fill_random(&mut buf)?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(target_os = "windows")]
fn fill_random(buf: &mut [u8]) -> Result<(), String> {
    #[link(name = "bcrypt")]
    unsafe extern "system" {
        fn BCryptGenRandom(
            algorithm: *mut core::ffi::c_void,
            buffer: *mut u8,
            len: u32,
            flags: u32,
        ) -> i32;
    }
    let status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            buf.as_mut_ptr(),
            buf.len() as u32,
            0x0000_0002,
        )
    };
    if status != 0 {
        return Err(format!("BCryptGenRandom failed with status {status}"));
    }
    Ok(())
}

#[cfg(not(target_os = "windows"))]
fn fill_random(_buf: &mut [u8]) -> Result<(), String> {
    Err("no operating-system CSPRNG is available".to_string())
}

fn pick_free_port() -> Result<u16, String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    drop(listener);
    Ok(port)
}

fn pick_free_port_excluding(excluded: u16) -> Result<u16, String> {
    for _ in 0..16 {
        let port = pick_free_port()?;
        if port != excluded {
            return Ok(port);
        }
    }
    Err("cannot pick a distinct loopback mixed port".to_string())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MixedPortSelection {
    port: u16,
    preferred: Option<u16>,
    fallback: bool,
    conflict: Option<u16>,
    legacy_port: Option<u16>,
}

fn mixed_port_bindable(port: u16, api_port: u16) -> bool {
    port != 0 && port != api_port && TcpListener::bind(("127.0.0.1", port)).is_ok()
}

fn scan_mixed_port_fallback_with<P>(api_port: u16, mut bindable: P) -> Option<u16>
where
    P: FnMut(u16, u16) -> bool,
{
    use weir_contract::config_schema::{MIXED_PORT_RANGE_END, MIXED_PORT_RANGE_START};
    (MIXED_PORT_RANGE_START..=MIXED_PORT_RANGE_END).find(|port| bindable(*port, api_port))
}

fn select_mixed_port_with<P, F>(
    preferred: Option<u16>,
    api_port: u16,
    mut bindable: P,
    mut dynamic_fallback: F,
) -> Result<MixedPortSelection, String>
where
    P: FnMut(u16, u16) -> bool,
    F: FnMut(u16) -> Result<u16, String>,
{
    use weir_contract::config_schema::DEFAULT_MIXED_PORT;
    if let Some(port) = preferred {
        if bindable(port, api_port) {
            return Ok(MixedPortSelection {
                port,
                preferred: Some(port),
                fallback: false,
                conflict: None,
                legacy_port: None,
            });
        }
        let fallback = match scan_mixed_port_fallback_with(api_port, &mut bindable) {
            Some(port) => port,
            None => dynamic_fallback(api_port)?,
        };
        return Ok(MixedPortSelection {
            port: fallback,
            preferred: Some(port),
            fallback: true,
            conflict: Some(port),
            legacy_port: None,
        });
    }
    if bindable(DEFAULT_MIXED_PORT, api_port) {
        return Ok(MixedPortSelection {
            port: DEFAULT_MIXED_PORT,
            preferred: None,
            fallback: false,
            conflict: None,
            legacy_port: None,
        });
    }
    let fallback = match scan_mixed_port_fallback_with(api_port, &mut bindable) {
        Some(port) => port,
        None => dynamic_fallback(api_port)?,
    };
    Ok(MixedPortSelection {
        port: fallback,
        preferred: None,
        fallback: true,
        conflict: None,
        legacy_port: None,
    })
}

/// Deterministic listener selection: a free fixed port wins outright; an
/// occupied fixed port falls back inside 17890..=17990 and records the
/// conflict so UI/CLI can explain what happened. Automatic mode prefers 17890
/// and only steps forward when it is occupied.
fn select_mixed_port(preferred: Option<u16>, api_port: u16) -> Result<MixedPortSelection, String> {
    select_mixed_port_with(
        preferred,
        api_port,
        mixed_port_bindable,
        pick_free_port_excluding,
    )
}

fn requested_mixed_port(paths: &RuntimePaths) -> Option<u16> {
    crate::settings::preferred_mixed_port(&paths.home)
        .or_else(|| crate::override_store::effective_mixed_port(paths))
}

/// Requested control port. `0` means the OS assigns an ephemeral loopback
/// port; `WEIR_CONTROL_PORT` is honored only as an explicit test/integration
/// override and invalid values fall back to `0`, never to a fixed port.
fn desired_control_port(override_value: Option<&str>) -> u16 {
    override_value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(0)
}

fn bind_control_listener(requested_port: u16) -> Result<(TcpListener, u16), String> {
    let listener = TcpListener::bind(("127.0.0.1", requested_port))
        .map_err(|e| format!("control port {requested_port} unavailable: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    Ok((listener, port))
}

fn control_exe_path() -> String {
    let text = std::env::current_exe()
        .map(|path| path.to_string_lossy().to_string())
        .unwrap_or_default();
    text.strip_prefix(r"\\?\")
        .unwrap_or(text.as_str())
        .to_string()
}

fn control_record_is_stale(info: &ControlInfo, live_image: Option<&str>) -> bool {
    if info.contract != CONTRACT_VERSION
        || info.port == 0
        || info.pid == 0
        || info.exe_path.trim().is_empty()
    {
        return true;
    }
    match live_image {
        Some(image) => !weir_contract::autostart::same_exe_path(image, &info.exe_path),
        None => true,
    }
}

/// Removes a stale `run/control.json` before a new supervisor starts. A live
/// record matching its process image is left for the subsequent atomic write.
fn cleanup_stale_control_file(path: &Path) -> bool {
    let Ok(bytes) = fs::read(path) else {
        return false;
    };
    let stale = match serde_json::from_slice::<ControlInfo>(&bytes) {
        Ok(info) => {
            let live_image = (info.pid != 0)
                .then(|| weir_contract::instance::process_image_path(info.pid))
                .flatten();
            control_record_is_stale(&info, live_image.as_deref())
        }
        Err(_) => true,
    };
    if stale {
        fs::remove_file(path).is_ok()
    } else {
        false
    }
}

fn write_private_control_info(path: &Path, info: &ControlInfo) -> std::io::Result<()> {
    let bytes =
        serde_json::to_vec_pretty(info).map_err(|err| std::io::Error::other(err.to_string()))?;
    write_private_bytes_atomic(path, &bytes)
}

fn write_private_bytes_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    weir_contract::write_bytes_atomic_with(path, bytes, |staged| {
        let _ = crate::tun::protect_private_file(staged);
    })?;
    let _ = crate::tun::protect_private_file(path);
    Ok(())
}

fn write_override_backup_file(path: &Path, raw: &str) -> std::io::Result<()> {
    weir_contract::write_bytes_atomic(path, raw.as_bytes())
}

fn remove_control_file_if_owned(path: &Path, pid: u32, token: &str) -> bool {
    let Ok(bytes) = fs::read(path) else {
        return false;
    };
    let Ok(info) = serde_json::from_slice::<ControlInfo>(&bytes) else {
        return false;
    };
    if info.pid != pid || info.token != token {
        return false;
    }
    fs::remove_file(path).is_ok()
}

impl Supervisor {
    pub fn bootstrap(paths: RuntimePaths) -> Result<(Self, TcpListener), String> {
        paths.ensure_dirs().map_err(|e| e.to_string())?;
        ensure_default_override(&paths).map_err(|e| e.to_string())?;

        let (runtime, port_selection) = load_or_create_runtime_with_selection(&paths)?;
        let manifest = load_or_bootstrap_manifest(&paths)?;
        let active_slot = manifest.active_slot.clone();
        let last_known_good = manifest.last_known_good.clone();

        let control_override = std::env::var("WEIR_CONTROL_PORT").ok();
        let requested_control_port = desired_control_port(control_override.as_deref());
        let stale_control_removed = cleanup_stale_control_file(&paths.control_file);
        let (listener, control_port) = bind_control_listener(requested_control_port)?;

        let started_at = now();
        let token = random_secret_hex()?;
        let ui_token = match std::env::var("WEIR_UI_TOKEN")
            .ok()
            .map(|value| value.trim().to_ascii_lowercase())
            .filter(|value| is_lower_hex_64(value))
        {
            Some(value) => value,
            None => random_secret_hex()?,
        };
        let (worker_tx, worker_rx) = channel();
        let subscriptions = SubscriptionManager::new(&paths);
        let profile_recovery = recover_active_profile(&paths, &subscriptions);
        let profile_path = paths
            .active_profile()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let collector = Some(DataPlaneCollector::start(
            runtime.api_port,
            runtime.secret.clone(),
            profile_path,
        ));
        let delay_url = std::env::var("WEIR_DELAY_URL")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| weir_contract::config_schema::SPEED_TEST_URL_DEFAULT.to_string());
        let saved_mode_text = fs::read_to_string(paths.run.join(MODE_STATE_FILE)).ok();
        let initial_mode = saved_mode_or_rule(saved_mode_text.as_deref()).to_string();
        let scm = tun::scm_state();
        let tun_alignment = tun::probe_alignment(scm.installed, scm.running);
        let initial_mixed_port = port_selection.port;
        let legacy_mixed_port = port_selection.legacy_port;
        let mut sup = Self {
            paths,
            runtime,
            effective_mixed_port: initial_mixed_port,
            mixed_port_fallback: port_selection.fallback,
            preferred_mixed_port: port_selection.preferred,
            mixed_port_conflict: port_selection.conflict,
            manifest,
            child: None,
            core_running: false,
            healthy: false,
            meta: false,
            version: String::new(),
            slot: active_slot.clone(),
            last_known_good: last_known_good.clone(),
            mode: initial_mode,
            config: ConfigStatusSnapshot {
                verified: true,
                checked_at: String::new(),
                duration_ms: 0,
                error: None,
                last_good_at: String::new(),
                seq: 0,
                reload_count: 0,
            },
            last_failover: None,
            sysproxy_recovered: false,
            last_override_hash: None,
            last_profile_hash: None,
            last_override_stamp: None,
            last_profile_stamp: None,
            collector,
            delay_url,
            delay_runner: DelayTestRunner::new(),
            subscriptions,
            tun_service_version: if scm.installed {
                if tun_alignment.installed_version.is_empty() {
                    format!("weir-tun-service-ipc v{}", tun::BUNDLED_TUN_SERVICE_VERSION)
                } else {
                    tun_alignment.installed_version.clone()
                }
            } else {
                String::new()
            },
            tun_service_epoch: tun_alignment.epoch,
            tun_service_upgrade_required: tun_alignment.upgrade_required,
            tun_service_alignment: tun_alignment.detail.clone(),
            started_at,
            token,
            ui_token,
            control_port,
            shutdown_requested: false,
            last_watch: Instant::now(),
            last_log_guard: Instant::now(),
            revision: 0,
            worker_tx,
            worker_rx,
            profile_apply_inflight: false,
            config_apply_inflight: false,
            tun_job_inflight: false,
            core_restart_attempts: 0,
            next_core_restart_at: None,
            core_watchdog_failed: false,
            tun_enabled: false,
            tun_installed: scm.installed,
            tun_service_running: scm.running,
            tun_core_pid: None,
            tun_active_owner: false,
            tun_wintun_ready: false,
            tun_wintun_detail: String::new(),
            tun_last_error: String::new(),
            core_paused: false,
            standby_core_pending_at: None,
            session_end_cleaned: false,
            paused_takeover: PauseTakeoverMemory::default(),
            last_tun_state_poll: Instant::now(),
            #[cfg(test)]
            tun_runtime_hook: None,
            #[cfg(test)]
            tun_disable_hook: None,
            #[cfg(target_os = "windows")]
            child_job: None,
        };
        sup.log("supervisor bootstrap begin");
        if let Some(detail) = profile_recovery {
            sup.log(detail);
        }
        let _ = persist_private_token(&sup.paths.run.join("ui.token"), &sup.ui_token);

        // Dead-man self-heal: a previous abnormal exit may have left the OS
        // pointing at a dead loopback port. Reconcile before touching anything.
        match sysproxy_guard::reconcile_startup_for_migration(
            &sup.paths.sysproxy_receipt,
            sup.effective_mixed_port(),
            legacy_mixed_port,
        ) {
            Ok(outcome) if outcome.restored => {
                sup.sysproxy_recovered = true;
                sup.log(format!(
                    "startup sysproxy reconciliation: {}",
                    outcome.detail
                ));
            }
            Ok(_) => {}
            Err(err) => sup.log(format!("startup sysproxy reconciliation failed: {err}")),
        }

        // Wintun capability on the active slot binary (cached for snapshots).
        let (wintun_ready, wintun_detail) = tun::wintun_self_check(&sup.slot_bin_path());
        sup.tun_wintun_ready = wintun_ready;
        sup.tun_wintun_detail = wintun_detail;

        // TUN adoption: a previous L1 may have crashed while weir_tun_service was
        // hosting the core. Never spawn a second mihomo on the same ports, and
        // never silently adopt a stale service binary that requires an update.
        let adopt_tun_core = tun_core_adoption_allowed(&tun_alignment);
        if scm.installed && scm.running && !adopt_tun_core {
            sup.log(format!(
                "skipping stale TUN core adoption: {}",
                sanitize_text(&tun_alignment.detail)
            ));
        }
        let session_present = tun::read_session(&sup.paths).is_some();
        if scm.installed
            && scm.running
            && !session_present
            && let Ok(status) = tun::query_service_status(&sup.paths)
            && status.is_active
        {
            sup.log(
                "TUN service core is active without local tun-session.json; attempting safe owner reclaim",
            );
            match tun::reclaim_clash_session(&sup.paths, Duration::from_secs(8)) {
                Ok(()) => {
                    sup.log("reclaimed orphan TUN core without local session proof");
                    sup.flush_dns_cache_best_effort("orphan TUN reclaim");
                }
                Err(err) => sup.log(format!(
                    "safe reclaim of orphan TUN core failed: {} ({})",
                    sanitize_text(&err.message),
                    err.code
                )),
            }
            std::thread::sleep(Duration::from_millis(600));
            sup.clear_tun_runtime_state();
        }
        let mut adopted_tun_core = false;
        if scm.installed
            && scm.running
            && adopt_tun_core
            && session_present
            && let Ok(status) = tun::query_service_status(&sup.paths)
            && status.is_active
            && status.desired_core_should_be_running
            && status.core_pid.is_some()
        {
            match sup.probe_existing_core() {
                Ok(info) => {
                    sup.tun_enabled = true;
                    sup.tun_active_owner = true;
                    sup.tun_core_pid = status.core_pid;
                    adopted_tun_core = true;
                    let slot = sup.slot.clone();
                    sup.mark_healthy(&slot, &info);
                    if let Ok(cfg) =
                        mihomo_api::get_configs(sup.runtime.api_port, &sup.runtime.secret)
                        && let Some(adopted_mode) = cfg
                            .get("mode")
                            .and_then(Value::as_str)
                            .and_then(normalize_mode)
                    {
                        sup.mode = adopted_mode.to_string();
                        sup.persist_mode(adopted_mode);
                        sup.log(format!("adopted TUN core mode={adopted_mode}"));
                    }
                    sup.log(format!(
                        "adopted TUN core hosted by weir_tun_service pid={:?} version={} probe_ms={}",
                        status.core_pid, info.version, info.probe_ms
                    ));
                }
                Err(failure) => {
                    sup.log(format!(
                        "stale TUN core from weir_tun_service is unhealthy ({}); stopping it",
                        failure.reason
                    ));
                    let _ = tun::stop_clash(&sup.paths);
                    std::thread::sleep(Duration::from_millis(600));
                    sup.flush_dns_cache_best_effort("bootstrap stale TUN cleanup");
                }
            }
        }

        // Initial compose + offline preflight. When we just adopted a healthy
        // service-hosted TUN core, verify/write the effective config locally
        // without a redundant PUT /configs (the running core already has it).
        let _ = sup.revalidate_config_with_mode(true, !adopted_tun_core);
        if sup.tun_enabled
            && let Err(err) = sup.sync_tun_runtime_result()
        {
            sup.log(format!(
                "bootstrap TUN runtime sync failed: {}",
                sanitize_text(&err.message)
            ));
        }
        if !sup.paths.effective_config.exists() {
            let cfg = sup.pipeline_config(false);
            let base = minimal_base_config(&cfg);
            let mut write_failed = false;
            if let Err(err) = write_private_bytes_atomic(&sup.paths.effective_config, &base) {
                sup.log(format!("minimal effective config write failed: {err}"));
                write_failed = true;
            }
            if let Err(err) = write_private_bytes_atomic(&sup.paths.last_good_config, &base) {
                sup.log(format!("minimal last-good config write failed: {err}"));
                write_failed = true;
            }
            if !write_failed {
                sup.log("effective config was absent; wrote locked minimal base config");
            }
        }

        let initial_slot = sup.manifest.active_slot.clone();
        if sup.tun_enabled {
            // Core is already healthy under weir_tun_service; skip local spawn.
            let _ = &initial_slot;
        } else {
            match sup.spawn_and_probe(&initial_slot) {
                Ok(info) => {
                    sup.mark_healthy(&initial_slot, &info);
                    sup.slot = initial_slot.clone();
                    sup.last_known_good = initial_slot.clone();
                    sup.update_manifest_slot(&initial_slot, true, &info);
                    sup.manifest.active_slot = initial_slot.clone();
                    sup.manifest.last_known_good = initial_slot;
                    let _ = sup.manifest.save(&sup.paths.manifest);
                    sup.log(format!(
                        "core healthy slot={} version={} meta={} probe_ms={} attempts={}",
                        sup.slot, info.version, info.meta, info.probe_ms, info.attempts
                    ));
                }
                Err(failure) => {
                    sup.log(format!(
                        "initial slot {} failed health probe after {} ms ({} attempts): {}",
                        initial_slot, failure.probe_ms, failure.attempts, failure.reason
                    ));
                    sup.manifest
                        .slots
                        .entry(initial_slot.clone())
                        .or_insert_with(|| SlotInfo {
                            installed_at: now(),
                            ..Default::default()
                        })
                        .healthy = false;
                    let candidate_failover = if last_known_good != initial_slot {
                        Some((last_known_good.clone(), failure))
                    } else {
                        None
                    };
                    if let Some((lkg, first_failure)) = candidate_failover {
                        match sup.spawn_and_probe(&lkg) {
                            Ok(info) => {
                                sup.mark_healthy(&lkg, &info);
                                sup.slot = lkg.clone();
                                sup.last_known_good = lkg.clone();
                                sup.update_manifest_slot(&lkg, true, &info);
                                sup.manifest.active_slot = lkg.clone();
                                sup.manifest.last_known_good = lkg.clone();
                                let _ = sup.manifest.save(&sup.paths.manifest);
                                sup.last_failover = Some(FailoverSnapshot {
                                    at: now(),
                                    from_slot: initial_slot,
                                    to_slot: lkg.clone(),
                                    reason: first_failure.reason,
                                    probe_ms: first_failure.probe_ms,
                                    attempts: first_failure.attempts,
                                });
                                sup.log(format!("rolled back to last-known-good slot {lkg}"));
                            }
                            Err(second) => {
                                sup.log(format!(
                                    "last-known-good slot {lkg} also failed: {} ({} ms)",
                                    second.reason, second.probe_ms
                                ));
                            }
                        }
                    }
                    let _ = sup.manifest.save(&sup.paths.manifest);
                }
            }
        }

        if sup.mode == "global" {
            sup.persist_mode("global");
        }

        let control = ControlInfo {
            contract: CONTRACT_VERSION,
            port: sup.control_port,
            token: sup.token.clone(),
            pid: std::process::id(),
            exe_path: control_exe_path(),
        };
        write_private_control_info(&sup.paths.control_file, &control).map_err(|e| e.to_string())?;
        sup.log(format!(
            "control endpoint ready on 127.0.0.1:{} (contract v{}, pid={}, stale_removed={})",
            sup.control_port,
            CONTRACT_VERSION,
            std::process::id(),
            stale_control_removed
        ));
        Ok((sup, listener))
    }

    pub fn run(mut self, listener: TcpListener) {
        loop {
            self.harvest_worker_events();
            self.harvest_delay_completions();
            self.harvest_subscription();
            self.maybe_auto_refresh_subscription();
            self.maybe_start_pending_standby_core();
            self.check_core_watchdog();
            match listener.accept() {
                Ok((stream, _)) => {
                    self.handle_connection(stream);
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(err) => {
                    self.log(format!("accept error: {err}"));
                }
            }
            if self.shutdown_requested {
                break;
            }
            if self.last_watch.elapsed() >= Duration::from_millis(300) {
                self.last_watch = Instant::now();
                if self.last_log_guard.elapsed() >= Duration::from_secs(5) {
                    self.last_log_guard = Instant::now();
                    bound_log_file(&self.paths.mihomo_log, MIHOMO_LOG_MAX_BYTES, LOG_KEEP_FILES);
                }
                let active = self.paths.active_override();
                let mut changed = false;
                let (override_hash, override_stamp) =
                    watched_file_hash(&active, self.last_override_stamp, self.last_override_hash);
                if let Some(hash) = override_hash
                    && self.last_override_hash != Some(hash)
                {
                    changed = true;
                }
                let (profile_hash, profile_stamp) = match self.paths.active_profile() {
                    Some(profile) => {
                        watched_file_hash(&profile, self.last_profile_stamp, self.last_profile_hash)
                    }
                    None => (None, None),
                };
                if self.last_profile_hash != profile_hash {
                    changed = true;
                }
                if self.last_tun_state_poll.elapsed() >= Duration::from_secs(1) {
                    self.last_tun_state_poll = Instant::now();
                    let scm = tun::scm_state();
                    let service_changed = scm.installed != self.tun_installed
                        || scm.running != self.tun_service_running;
                    self.tun_installed = scm.installed;
                    self.tun_service_running = scm.running;
                    if service_changed {
                        self.refresh_tun_alignment();
                    }
                }
                if changed && !self.apply_inflight() {
                    if override_hash.is_some() {
                        self.last_override_hash = override_hash;
                        self.last_override_stamp = override_stamp;
                    }
                    self.last_profile_hash = profile_hash;
                    self.last_profile_stamp = profile_stamp;
                    self.spawn_active_config_worker(ConfigJobKind::Watch);
                }
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        if let Err(err) = sysproxy_guard::restore_from_receipt_for_port(
            &self.paths.sysproxy_receipt,
            Some(self.effective_mixed_port()),
        ) {
            self.log(format!("final system proxy reconciliation failed: {err}"));
        }
        if self.tun_enabled {
            let _ = tun::stop_clash(&self.paths);
            self.tun_enabled = false;
            self.tun_active_owner = false;
            self.tun_core_pid = None;
        }
        if !self.session_end_cleaned {
            self.flush_dns_cache_best_effort("run exit");
        }
        self.stop_core();
        let _ =
            remove_control_file_if_owned(&self.paths.control_file, std::process::id(), &self.token);
        self.log("supervisor stopped");
    }

    fn handle_connection(&mut self, mut stream: TcpStream) {
        // Sockets accepted from a non-blocking listener inherit non-blocking mode
        // on Windows. Serve each connection in blocking mode with explicit timeouts.
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        let line = match read_control_line(&mut stream) {
            Ok(line) => line,
            Err(err) => {
                let response = RpcResponse::err(0, "BAD_REQUEST", err);
                let _ = write_line(stream, &response);
                return;
            }
        };
        if line.trim().is_empty() {
            return;
        }
        let request: RpcRequest = match serde_json::from_str(&line) {
            Ok(req) => req,
            Err(err) => {
                let response = RpcResponse::err(0, "BAD_REQUEST", err.to_string());
                let _ = write_line(stream, &response);
                return;
            }
        };
        let response = self.dispatch(request);
        let _ = write_line(stream, &response);
    }

    fn dispatch(&mut self, req: RpcRequest) -> RpcResponse {
        let id = req.id;
        if req.v != CONTRACT_VERSION {
            return RpcResponse::err(id, "CONTRACT_VERSION", "unsupported contract version");
        }
        let ui_credential = req.auth == self.ui_token;
        let cli_credential = req.auth == self.token;
        if !ui_credential && !cli_credential {
            return RpcResponse::err(id, "UNAUTHORIZED", "invalid control token");
        }
        if ui_credential && req.source != "ui" {
            return RpcResponse::err(id, "UNAUTHORIZED", "ui credential only allows ui source");
        }
        if cli_credential && req.source == "ui" {
            return RpcResponse::err(id, "UNAUTHORIZED", "ui credential required for ui source");
        }
        let source = req.source.clone();
        let is_agent = matches!(source.as_str(), "cli" | "mcp");
        let access = classify_op(&req.op, &req.params);
        let subject = audit_subject(&req.op, &req.params);
        let if_revision = req.params.get("if_revision").and_then(Value::as_u64);
        let op_name = req.op.clone();
        if let Some(denied) = self.authorize(&req, access) {
            if is_agent {
                let code = denied
                    .error
                    .as_ref()
                    .map(|e| e.code.clone())
                    .unwrap_or_default();
                let result = if matches!(code.as_str(), "AGENT_CONTROL_OFF" | "AGENT_READ_ONLY") {
                    "denied"
                } else if code == "REVISION_CONFLICT" {
                    "conflict"
                } else {
                    "error"
                };
                self.audit_agent(
                    &source,
                    &op_name,
                    &subject,
                    result,
                    Some(&code),
                    if_revision,
                );
            }
            return denied;
        }
        let response = self.execute_request(req);
        if is_agent && access.audits() {
            let (result, error_code) = if response.ok {
                let rejected = op_name == "revalidate_config"
                    && response
                        .data
                        .pointer("/config/verified")
                        .and_then(Value::as_bool)
                        == Some(false);
                if rejected {
                    ("rejected".to_string(), Some("CONFIG_REJECTED".to_string()))
                } else {
                    ("ok".to_string(), None)
                }
            } else {
                let code = response
                    .error
                    .as_ref()
                    .map(|e| e.code.clone())
                    .unwrap_or_else(|| "ERROR".to_string());
                let label = match code.as_str() {
                    "CONFIG_REJECTED" | "CONFIG_FORMAT" => "rejected",
                    _ => "error",
                };
                (label.to_string(), Some(code))
            };
            self.audit_agent(
                &source,
                &op_name,
                &subject,
                &result,
                error_code.as_deref(),
                if_revision,
            );
        }
        response
    }

    fn authorize(&self, req: &RpcRequest, access: OpAccess) -> Option<RpcResponse> {
        let id = req.id;
        match req.source.as_str() {
            "ui" => None,
            "internal" => {
                if maintenance_op(&req.op) {
                    None
                } else {
                    Some(RpcResponse::err(
                        id,
                        "UNAUTHORIZED",
                        "internal source only allows maintenance ops",
                    ))
                }
            }
            "cli" | "mcp" => {
                if req.op == "node_detail" {
                    return Some(RpcResponse::err(
                        id,
                        "UNAUTHORIZED",
                        "node_detail is UI-only and never exposed to CLI/MCP",
                    ));
                }
                if matches!(
                    req.op.as_str(),
                    "install_tun_service" | "uninstall_tun_service" | "update_tun_service"
                ) {
                    return Some(RpcResponse::err(
                        id,
                        "UNAUTHORIZED",
                        "TUN service installation is UI-only and never triggers UAC from CLI/MCP",
                    ));
                }
                let mode = self.agent_control();
                if !mode.allows_reads() {
                    return Some(RpcResponse::err(
                        id,
                        "AGENT_CONTROL_OFF",
                        "Agent control is Off; enable Read-only or Full in Weir Settings -> SYSTEM.",
                    ));
                }
                if access.requires_full() && !mode.allows_writes() {
                    return Some(RpcResponse::err(
                        id,
                        "AGENT_READ_ONLY",
                        "Agent control is Read-only; this operation requires Full.",
                    ));
                }
                if access.requires_full()
                    && let Some(value) = req.params.get("if_revision")
                {
                    match value.as_u64() {
                        Some(rev) if rev == self.revision => {}
                        Some(rev) => {
                            return Some(RpcResponse::err_data(
                                id,
                                "REVISION_CONFLICT",
                                format!(
                                    "revision conflict: expected {rev}, current {}",
                                    self.revision
                                ),
                                json!({ "revision": self.revision }),
                            ));
                        }
                        None => {
                            return Some(RpcResponse::err(
                                id,
                                "BAD_PARAM",
                                "if_revision must be a non-negative integer",
                            ));
                        }
                    }
                }
                None
            }
            _ => Some(RpcResponse::err(
                id,
                "UNAUTHORIZED",
                "unknown request source",
            )),
        }
    }

    fn audit_agent(
        &self,
        source: &str,
        op: &str,
        subject: &str,
        result: &str,
        error_code: Option<&str>,
        if_revision: Option<u64>,
    ) {
        let entry = json!({
            "time": now(),
            "source": source,
            "op": sanitize_external(op, 48),
            "subject": sanitize_external(subject, 120),
            "result": result,
            "error_code": error_code,
            "revision": self.revision,
            "if_revision": if_revision,
        });
        let line = format!("{}\n", serde_json::to_string(&entry).unwrap_or_default());
        let clean = weir_diagnostics::redact_text(&line);
        let _ = weir_diagnostics::append_rotating(
            &self.paths.logs.join("agent-audit.log"),
            clean.as_bytes(),
            AUDIT_MAX_BYTES,
            AUDIT_KEEP_FILES,
        );
    }

    fn apply_inflight(&self) -> bool {
        self.profile_apply_inflight || self.config_apply_inflight
    }

    /// Serializes background preflight workers against synchronous config
    /// applies so they cannot race on shared temp or effective config files
    /// or publish a stale result after a newer change.
    fn reject_apply_busy(&self, id: u64) -> Option<RpcResponse> {
        self.apply_inflight().then(|| {
            RpcResponse::err(
                id,
                "SUBSCRIPTION_BUSY",
                "another profile or config apply is running",
            )
        })
    }

    fn execute_request(&mut self, req: RpcRequest) -> RpcResponse {
        self.harvest_delay_completions();
        let id = req.id;
        match req.op.as_str() {
            "ping" => RpcResponse::ok(
                id,
                json!({ "pong": true, "pid": std::process::id(), "revision": self.revision }),
            ),
            "snapshot" => RpcResponse::ok(id, self.snapshot_value_for_params(&req.params)),
            "status" => RpcResponse::ok(
                id,
                serde_json::to_value(self.tray_status()).unwrap_or(Value::Null),
            ),
            "resume_check" => RpcResponse::ok(id, self.reconcile_after_resume()),
            "agent_status" => RpcResponse::ok(id, self.agent_status_value()),
            "node_list" => self.handle_node_list(id, &req.params),
            "node_detail" => self.handle_node_detail(id, &req.params),
            "uwp_list" => match crate::uwp::system_list() {
                Ok(data) => RpcResponse::ok(id, data),
                Err(failure) => RpcResponse::err(id, failure.code, failure.message),
            },
            "uwp_exempt" => self.handle_uwp_exempt(id, &req.params),
            "uwp_clear" => match crate::uwp::system_clear() {
                Ok(data) => RpcResponse::ok(id, data),
                Err(failure) => RpcResponse::err(id, failure.code, failure.message),
            },
            "connections_list" => self.handle_connections_list(id, &req.params),
            "config_inspect" => self.handle_config_inspect(id),
            "config_validate" => self.handle_config_validate(id),
            "config_patch" => self.handle_config_patch(id, &req.params),
            "diagnostics_export" => self.handle_diagnostics_export(id, &req.source),
            "revalidate_config" => {
                if let Some(busy) = self.reject_apply_busy(id) {
                    return busy;
                }
                self.revalidate_config(true, true);
                RpcResponse::ok(id, self.snapshot_value())
            }
            "set_preferred_mixed_port" => {
                if let Some(busy) = self.reject_apply_busy(id) {
                    return busy;
                }
                let value = match req.params.get("port") {
                    None | Some(Value::Null) => Value::Null,
                    Some(raw) => {
                        let Some(port) = raw
                            .as_u64()
                            .and_then(|number| u16::try_from(number).ok())
                            .filter(|port| {
                                *port
                                    >= weir_contract::config_schema::PREFERRED_MIXED_PORT_MIN as u16
                            })
                        else {
                            return RpcResponse::err(
                                id,
                                "BAD_PARAM",
                                "preferred mixed port must be 1024..=65535 or null",
                            );
                        };
                        json!(port)
                    }
                };
                let previous_setting = crate::settings::read_map_or_empty(&self.paths.home)
                    .get("preferred_mixed_port")
                    .cloned();
                match crate::settings::set_value(&self.paths.home, "preferred_mixed_port", value) {
                    Ok(_) => match self.revalidate_config_with_mode(true, true) {
                        Ok(()) => RpcResponse::ok(id, self.snapshot_value()),
                        Err(err) => {
                            if let Err(restore_err) = crate::settings::set_value(
                                &self.paths.home,
                                "preferred_mixed_port",
                                previous_setting.unwrap_or(Value::Null),
                            ) {
                                self.log(format!(
                                    "preferred port settings rollback failed: {}",
                                    sanitize_text(&restore_err.message)
                                ));
                            }
                            RpcResponse::err(id, err.code, sanitize_text(&err.message))
                        }
                    },
                    Err(err) => RpcResponse::err(id, err.code, sanitize_text(&err.message)),
                }
            }
            "set_mode" => {
                let Some(mode) = req
                    .params
                    .get("mode")
                    .and_then(Value::as_str)
                    .and_then(normalize_mode)
                else {
                    return RpcResponse::err(
                        id,
                        "BAD_PARAM",
                        "mode must be rule, global, or direct",
                    );
                };
                if !(self.core_running && self.healthy) {
                    return RpcResponse::err(id, "CORE_OFFLINE", "core is not healthy");
                }
                let previous_mode = self.mode.clone();
                let previous_effective_bytes = fs::read(&self.paths.effective_config).ok();
                let previous_last_good_bytes = fs::read(&self.paths.last_good_config).ok();
                let mut global_target = None;
                if mode == "global" {
                    match self.bind_global_selector() {
                        Ok(target) => global_target = target,
                        Err(err) => return RpcResponse::err(id, "CORE_API", err),
                    }
                }
                match mihomo_api::patch_configs(
                    self.runtime.api_port,
                    &self.runtime.secret,
                    &json!({ "mode": mode }),
                ) {
                    Ok(()) => {
                        if let Err(err) = self.sync_persisted_mode_file(mode) {
                            let _ = mihomo_api::patch_configs(
                                self.runtime.api_port,
                                &self.runtime.secret,
                                &json!({ "mode": previous_mode }),
                            );
                            return RpcResponse::err(
                                id,
                                "INTERNAL",
                                format!("cannot persist mode to composed configs: {err}"),
                            );
                        }
                        if self.tun_enabled
                            && self.tun_active_owner
                            && let Err(err) = self.sync_tun_runtime_result()
                        {
                            let _ = mihomo_api::patch_configs(
                                self.runtime.api_port,
                                &self.runtime.secret,
                                &json!({ "mode": previous_mode }),
                            );
                            Self::restore_config_file(
                                &self.paths.effective_config,
                                previous_effective_bytes.as_deref(),
                            );
                            Self::restore_config_file(
                                &self.paths.last_good_config,
                                previous_last_good_bytes.as_deref(),
                            );
                            return RpcResponse::err(id, "CORE_API", sanitize_text(&err.message));
                        }
                        self.mode = mode.to_string();
                        self.persist_mode(mode);
                        self.bump_revision();
                        self.log(format!("mode changed to {mode}"));
                        if let Some(target) = global_target {
                            self.log(format!(
                                "GLOBAL selector bound to {}",
                                sanitize_name(&target)
                            ));
                        }
                        RpcResponse::ok(id, self.snapshot_value())
                    }
                    Err(err) => RpcResponse::err(id, "CORE_API", err),
                }
            }
            "set_system_proxy" => {
                let enabled = req
                    .params
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                match self.set_system_proxy_request(enabled) {
                    Ok(()) => RpcResponse::ok(id, self.snapshot_value()),
                    Err((code, message)) => RpcResponse::err(id, code, sanitize_text(&message)),
                }
            }
            "set_core_enabled" => {
                if let Some(busy) = self.reject_apply_busy(id) {
                    return busy;
                }
                let enabled = req
                    .params
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if enabled {
                    match self.resume_core_with_memory() {
                        Ok(warning) => {
                            let mut data = self.snapshot_value();
                            if let Some(warning) = warning
                                && let Some(map) = data.as_object_mut()
                            {
                                map.insert("resume_warning".into(), Value::String(warning));
                            }
                            RpcResponse::ok(id, data)
                        }
                        Err((code, message)) => RpcResponse::err(id, code, sanitize_text(&message)),
                    }
                } else {
                    match self.pause_core_with_memory() {
                        Ok(()) => RpcResponse::ok(id, self.snapshot_value()),
                        Err((code, message)) => RpcResponse::err(id, code, sanitize_text(&message)),
                    }
                }
            }
            "clear_paused_takeover" => {
                if let Some(cleared) = self.paused_takeover.clear() {
                    self.bump_revision();
                    self.log(format!(
                        "paused takeover memory cleared ({}); dual selection restored",
                        cleared.as_str()
                    ));
                }
                RpcResponse::ok(id, self.snapshot_value())
            }
            "switch_slot" => {
                if let Some(busy) = self.reject_apply_busy(id) {
                    return busy;
                }
                let Some(slot) = req
                    .params
                    .get("slot")
                    .and_then(Value::as_str)
                    .and_then(normalize_slot)
                else {
                    return RpcResponse::err(id, "BAD_PARAM", "slot must be slot-a or slot-b");
                };
                if self.tun_enabled {
                    match self.set_tun_enabled(false) {
                        Ok(()) => {}
                        Err(err) => {
                            return RpcResponse::err(id, err.code, sanitize_text(&err.message));
                        }
                    }
                }
                match self.switch_slot(&slot) {
                    Ok(()) => {
                        self.bump_revision();
                        RpcResponse::ok(id, self.snapshot_value())
                    }
                    Err(err) => RpcResponse::err(id, "SWITCH_SLOT", err),
                }
            }
            "select_proxy" => {
                let mut group = req
                    .params
                    .get("group")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let name = req
                    .params
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                if name.is_empty() {
                    return RpcResponse::err(id, "BAD_PARAM", "name is required");
                }
                if group.is_empty() {
                    let proxies = self
                        .collector
                        .as_ref()
                        .map(|c| c.snapshot().proxies)
                        .unwrap_or_default();
                    match proxies.into_iter().find(|p| p.name == name) {
                        Some(found) => group = found.group,
                        None => {
                            return RpcResponse::err(id, "NODE_NOT_FOUND", "no such node");
                        }
                    }
                }
                if group.is_empty() {
                    return RpcResponse::err(id, "BAD_PARAM", "group is required");
                }
                if !(self.core_running && self.healthy) {
                    return RpcResponse::err(id, "CORE_OFFLINE", "core is not healthy");
                }
                match mihomo_api::put_proxy(
                    self.runtime.api_port,
                    &self.runtime.secret,
                    &group,
                    &name,
                ) {
                    Ok(()) => {
                        self.bump_revision();
                        self.log(format!(
                            "proxy selected group={} name={}",
                            sanitize_name(&group),
                            sanitize_name(&name)
                        ));
                        RpcResponse::ok(id, self.snapshot_value())
                    }
                    Err(err) => RpcResponse::err(id, "CORE_API", err),
                }
            }
            "test_delays" => {
                if !(self.core_running && self.healthy) {
                    return RpcResponse::err(id, "CORE_OFFLINE", "core is not healthy");
                }
                let names: Vec<String> = req
                    .params
                    .get("names")
                    .and_then(Value::as_array)
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(Value::as_str)
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                let mut names = sanitize_delay_names(names);
                if names.is_empty() {
                    let proxies = self
                        .collector
                        .as_ref()
                        .map(|c| c.snapshot().proxies)
                        .unwrap_or_default();
                    if req.params.get("active").and_then(Value::as_bool) == Some(true) {
                        match proxies
                            .iter()
                            .find(|p| p.active && !weir_contract::is_informational_node(&p.name))
                        {
                            Some(active) => names.push(active.name.clone()),
                            None => {
                                return RpcResponse::err(
                                    id,
                                    "NO_PROXIES",
                                    "no active node is available",
                                );
                            }
                        }
                    } else {
                        names = sanitize_delay_names(proxies.into_iter().map(|p| p.name).collect());
                    }
                }
                if names.is_empty() {
                    return RpcResponse::err(id, "NO_PROXIES", "no proxy nodes are available");
                }
                let tuning = crate::settings::speed_test_settings(&self.paths.home);
                let test_url = req
                    .params
                    .get("url")
                    .and_then(Value::as_str)
                    .filter(|value| !value.trim().is_empty())
                    .map(str::to_string)
                    .or_else(|| tuning.url.clone())
                    .unwrap_or_else(|| self.delay_url.clone());
                let api_port = self.runtime.api_port;
                let secret = self.runtime.secret.clone();
                let timeout_ms = tuning.timeout_ms;
                let concurrency = tuning.concurrency;
                let probe: DelayProbe = std::sync::Arc::new(move |name: &str| {
                    mihomo_api::get_delay(api_port, &secret, name, &test_url, timeout_ms).ok()
                });
                let total = names.len();
                let generation =
                    self.delay_runner
                        .submit_with_concurrency(names, probe, concurrency);
                self.log(format!(
                    "delay test accepted generation={generation} total={total} concurrency={concurrency}"
                ));
                RpcResponse::ok(
                    id,
                    json!({
                        "accepted": true,
                        "running": true,
                        "generation": generation,
                        "total": total,
                        "done": 0,
                        "results": {},
                        "revision": self.revision,
                    }),
                )
            }
            "test_delays_status" => {
                let status = self.delay_runner.status();
                RpcResponse::ok(
                    id,
                    json!({
                        "running": status.running,
                        "cancelled": status.cancelled,
                        "generation": status.generation,
                        "total": status.total,
                        "done": status.done,
                        "batch_seq": status.batch_seq,
                        "results": status.results,
                        "revision": self.revision,
                    }),
                )
            }
            "subscription_add" => {
                let Some(url) = req.params.get("url").and_then(Value::as_str) else {
                    return RpcResponse::err(id, "BAD_PARAM", "url is required");
                };
                let name = req
                    .params
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let proxy = self.subscription_proxy();
                match self.subscriptions.start_add(url, name, proxy) {
                    Ok(()) => {
                        self.bump_revision();
                        self.log("subscription download started");
                        RpcResponse::ok(id, json!({ "accepted": true, "busy": true }))
                    }
                    Err(err) => RpcResponse::err(id, "BAD_PARAM", err),
                }
            }
            "subscription_refresh" => {
                let Some(entry_id) = req.params.get("id").and_then(Value::as_str) else {
                    return RpcResponse::err(id, "BAD_PARAM", "id is required");
                };
                let proxy = self.subscription_proxy();
                match self.subscriptions.start_refresh(entry_id, proxy) {
                    Ok(()) => {
                        self.bump_revision();
                        self.log(format!("subscription refresh started id={entry_id}"));
                        RpcResponse::ok(id, json!({ "accepted": true, "busy": true }))
                    }
                    Err(err) => RpcResponse::err(id, "BAD_PARAM", err),
                }
            }
            "local_nodes_import" => {
                let Some(text) = req.params.get("text").and_then(Value::as_str) else {
                    return RpcResponse::err(id, "BAD_PARAM", "text is required");
                };
                if self.apply_inflight() {
                    return RpcResponse::err(
                        id,
                        "SUBSCRIPTION_BUSY",
                        "another profile apply is running",
                    );
                }
                self.subscriptions.clear_notice();
                let prepared = match crate::local_nodes::prepare_import(&self.paths, text) {
                    Ok(prepared) => prepared,
                    Err(err) => {
                        self.subscriptions.note_error(err.clone());
                        return RpcResponse::err(id, "CONFIG_REJECTED", sanitize_text(&err));
                    }
                };
                let cleaned = match self.subscriptions.prepare_local_nodes(&prepared.yaml) {
                    Ok(cleaned) => cleaned,
                    Err(err) => {
                        self.subscriptions.note_error(err.clone());
                        return RpcResponse::err(id, "CONFIG_REJECTED", sanitize_text(&err));
                    }
                };
                let node_count = prepared.nodes.len();
                let worker_yaml = cleaned.yaml.clone();
                let name = weir_text!("我的自建", "Local Nodes").to_string();
                self.spawn_profile_worker(
                    ProfileJob::LocalNodes {
                        name,
                        cleaned,
                        nodes: prepared.nodes,
                    },
                    worker_yaml,
                );
                self.log(format!("local nodes preflight started nodes={node_count}"));
                RpcResponse::ok(
                    id,
                    json!({ "accepted": true, "pending": true, "revision": self.revision }),
                )
            }
            "subscription_import_yaml" => {
                let Some(yaml) = req.params.get("yaml").and_then(Value::as_str) else {
                    return RpcResponse::err(id, "BAD_PARAM", "yaml is required");
                };
                if yaml.len() > 8 * 1024 * 1024 {
                    return RpcResponse::err(id, "BAD_PARAM", "profile file is too large");
                }
                if self.apply_inflight() {
                    return RpcResponse::err(
                        id,
                        "SUBSCRIPTION_BUSY",
                        "another profile apply is running",
                    );
                }
                self.subscriptions.clear_notice();
                let raw_yaml = yaml.to_string();
                let name = req
                    .params
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let cleaned = match self.subscriptions.prepare_local(&name, yaml) {
                    Ok(cleaned) => cleaned,
                    Err(err) => {
                        self.subscriptions.note_error(err.clone());
                        return RpcResponse::err(id, "CONFIG_REJECTED", sanitize_text(&err));
                    }
                };
                let worker_yaml = cleaned.yaml.clone();
                self.spawn_profile_worker(
                    ProfileJob::LocalImport {
                        name,
                        raw_yaml,
                        cleaned,
                    },
                    worker_yaml,
                );
                self.log("local subscription preflight started in background");
                RpcResponse::ok(
                    id,
                    json!({ "accepted": true, "pending": true, "revision": self.revision }),
                )
            }
            "subscription_select" => {
                let Some(entry_id) = req.params.get("id").and_then(Value::as_str) else {
                    return RpcResponse::err(id, "BAD_PARAM", "id is required");
                };
                if self.apply_inflight() {
                    return RpcResponse::err(
                        id,
                        "SUBSCRIPTION_BUSY",
                        "another profile apply is running",
                    );
                }
                let yaml = match self.subscriptions.prepare_select(entry_id) {
                    Ok(yaml) => yaml,
                    Err(err) => return RpcResponse::err(id, "NOT_FOUND", sanitize_text(&err)),
                };
                self.spawn_profile_worker(
                    ProfileJob::Select {
                        id: entry_id.to_string(),
                        yaml: yaml.clone(),
                    },
                    yaml,
                );
                self.log(format!(
                    "subscription switch preflight started id={entry_id}"
                ));
                RpcResponse::ok(
                    id,
                    json!({ "accepted": true, "pending": true, "revision": self.revision }),
                )
            }
            "subscription_delete" => {
                let Some(entry_id) = req.params.get("id").and_then(Value::as_str) else {
                    return RpcResponse::err(id, "BAD_PARAM", "id is required");
                };
                if self.apply_inflight() {
                    return RpcResponse::err(
                        id,
                        "SUBSCRIPTION_BUSY",
                        "another profile apply is running",
                    );
                }
                self.subscriptions.cancel_pending_for(entry_id);
                let plan = match self.subscriptions.plan_delete(entry_id) {
                    Ok(plan) => plan,
                    Err(err) => return RpcResponse::err(id, "NOT_FOUND", sanitize_text(&err)),
                };
                if !plan.was_active() {
                    match self.subscriptions.commit_delete(plan) {
                        Ok(_) => {
                            self.bump_revision();
                            self.log(format!("subscription deleted id={entry_id}"));
                            return RpcResponse::ok(id, self.snapshot_value());
                        }
                        Err(err) => {
                            self.subscriptions.note_error(err.clone());
                            return RpcResponse::err(id, "INTERNAL", sanitize_text(&err));
                        }
                    }
                }
                let tun_was_enabled = self.tun_enabled;
                if tun_was_enabled {
                    match self.set_tun_enabled(false) {
                        Ok(()) => {
                            self.log(format!(
                                "subscription delete transaction disabled TUN id={entry_id}"
                            ));
                        }
                        Err(err) => {
                            self.tun_last_error = err.message.clone();
                            self.log(format!(
                                "TUN disable before subscription delete failed: {} ({})",
                                sanitize_text(&err.message),
                                err.code
                            ));
                            return RpcResponse::err(id, err.code, sanitize_text(&err.message));
                        }
                    }
                }
                if let Some(yaml) = plan.next_yaml().map(str::to_string) {
                    if yaml.trim().is_empty() {
                        self.subscriptions.note_error(
                            "fallback profile is empty; subscription was kept".to_string(),
                        );
                        return RpcResponse::err(
                            id,
                            "CONFIG_REJECTED",
                            "fallback profile is empty; subscription was kept",
                        );
                    }
                    self.spawn_profile_worker(
                        ProfileJob::DeleteCommit {
                            id: entry_id.to_string(),
                            yaml: yaml.clone(),
                            plan,
                            tun_was_enabled,
                        },
                        yaml,
                    );
                    self.log(format!(
                        "subscription delete prepared id={entry_id}; fallback preflight started"
                    ));
                    return RpcResponse::ok(
                        id,
                        json!({ "accepted": true, "pending": true, "revision": self.revision }),
                    );
                }
                match self.subscriptions.commit_delete(plan) {
                    Ok(_) => {
                        self.clear_tun_runtime_state();
                        if !tun_was_enabled {
                            self.config.verified = true;
                            self.config.error = None;
                        }
                        self.bump_revision();
                        self.spawn_active_config_worker(ConfigJobKind::AfterDelete);
                        self.log(format!(
                            "subscription deleted id={entry_id}; TUN stopped before commit; reconciling config"
                        ));
                        RpcResponse::ok(
                            id,
                            json!({ "accepted": true, "pending": true, "revision": self.revision }),
                        )
                    }
                    Err(err) => {
                        self.subscriptions.note_error(err.clone());
                        if tun_was_enabled {
                            let _ = self.set_tun_enabled(true);
                        }
                        RpcResponse::err(id, "INTERNAL", sanitize_text(&err))
                    }
                }
            }
            "subscription_set_auto" => {
                let Some(entry_id) = req.params.get("id").and_then(Value::as_str) else {
                    return RpcResponse::err(id, "BAD_PARAM", "id is required");
                };
                let result = match req
                    .params
                    .get("auto_interval_hours")
                    .and_then(Value::as_u64)
                {
                    Some(hours) => match u16::try_from(hours) {
                        Ok(hours) => self.subscriptions.set_auto_schedule(entry_id, hours),
                        Err(_) => Err(weir_text!(
                            "自动更新周期仅支持关闭、12、24 或 72 小时",
                            "Auto-update interval must be off, 12, 24 or 72 hours"
                        )
                        .to_string()),
                    },
                    None => {
                        let auto = req
                            .params
                            .get("auto_update")
                            .and_then(Value::as_bool)
                            .unwrap_or(true);
                        self.subscriptions.set_auto(entry_id, auto)
                    }
                };
                match result {
                    Ok(()) => {
                        self.bump_revision();
                        RpcResponse::ok(id, self.snapshot_value())
                    }
                    Err(err) => RpcResponse::err(id, "NOT_FOUND", sanitize_text(&err)),
                }
            }
            "subscription_edit" => {
                let Some(entry_id) = req.params.get("id").and_then(Value::as_str) else {
                    return RpcResponse::err(id, "BAD_PARAM", "id is required");
                };
                if self.subscriptions.is_busy() {
                    return RpcResponse::err(
                        id,
                        "SUBSCRIPTION_BUSY",
                        "another subscription task is running",
                    );
                }
                let remark = req.params.get("remark").and_then(Value::as_str);
                let url = req.params.get("url").and_then(Value::as_str);
                match self.subscriptions.update_entry(entry_id, remark, url) {
                    Ok(url_changed) => {
                        self.bump_revision();
                        self.log(format!(
                            "subscription edited id={entry_id} url_changed={url_changed}"
                        ));
                        RpcResponse::ok(id, self.snapshot_value())
                    }
                    Err(err) => RpcResponse::err(id, "BAD_PARAM", sanitize_text(&err)),
                }
            }
            "subscription_clear_notice" => {
                self.subscriptions.clear_notice();
                self.bump_revision();
                RpcResponse::ok(id, self.snapshot_value())
            }
            "app_whitelist_set" => {
                if let Some(busy) = self.reject_apply_busy(id) {
                    return busy;
                }
                let enabled = req
                    .params
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let target_group = req
                    .params
                    .get("target_group")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let mut apps: Vec<AppWhitelistEntry> = Vec::new();
                if let Some(items) = req.params.get("apps").and_then(Value::as_array) {
                    for item in items.iter().take(256) {
                        let kind = item.get("kind").and_then(Value::as_str).unwrap_or("name");
                        let value = item.get("value").and_then(Value::as_str).unwrap_or("");
                        match app_whitelist::normalize_entry(kind, value) {
                            Ok(entry) => {
                                if !apps.iter().any(|existing| existing == &entry) {
                                    apps.push(entry);
                                }
                            }
                            Err(err) => {
                                return RpcResponse::err(id, "BAD_PARAM", err);
                            }
                        }
                    }
                }
                let new_cfg = AppWhitelistConfig {
                    enabled,
                    target_group,
                    apps,
                };
                let previous = app_whitelist::load_for(&self.paths);
                if let Err(err) = app_whitelist::save(&self.paths.home, &new_cfg) {
                    return RpcResponse::err(id, "INTERNAL", sanitize_text(&err));
                }
                let _ = self.revalidate_config_with_mode(true, true);
                if let Some(issue) = self.config.error.clone() {
                    let _ = app_whitelist::save(&self.paths.home, &previous);
                    let _ = self.revalidate_config_with_mode(true, true);
                    return RpcResponse::err(id, "CONFIG_REJECTED", sanitize_text(&issue.summary));
                }
                self.bump_revision();
                self.log(format!(
                    "app whitelist updated enabled={} apps={}",
                    new_cfg.enabled,
                    new_cfg.apps.len()
                ));
                RpcResponse::ok(id, self.snapshot_value())
            }
            "connection_close" => {
                let handle = req
                    .params
                    .get("handle")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let target = if let Some(handle) = handle.clone() {
                    let connections = self
                        .collector
                        .as_ref()
                        .map(|c| c.snapshot().connections)
                        .unwrap_or_default();
                    connections
                        .into_iter()
                        .find(|conn| connection_handle(&conn.id) == handle)
                        .map(|conn| conn.id)
                } else {
                    req.params
                        .get("id")
                        .and_then(Value::as_str)
                        .filter(|id| !id.is_empty())
                        .map(str::to_string)
                };
                let Some(close_id) = target else {
                    let code = if handle.is_some() {
                        "CONNECTION_NOT_FOUND"
                    } else {
                        "BAD_PARAM"
                    };
                    let message = if handle.is_some() {
                        "no active connection matches that handle"
                    } else {
                        "id or handle is required"
                    };
                    return RpcResponse::err(id, code, message);
                };
                if !(self.core_running && self.healthy) {
                    return RpcResponse::err(id, "CORE_OFFLINE", "core is not healthy");
                }
                match mihomo_api::delete_connection(
                    self.runtime.api_port,
                    &self.runtime.secret,
                    &close_id,
                ) {
                    Ok(()) => {
                        self.bump_revision();
                        let returned = handle.unwrap_or_else(|| connection_handle(&close_id));
                        RpcResponse::ok(
                            id,
                            json!({ "closed": returned, "revision": self.revision }),
                        )
                    }
                    Err(err) => RpcResponse::err(id, "CORE_API", err),
                }
            }
            "tun_status" => RpcResponse::ok(
                id,
                json!({ "tun": self.tun_snapshot(), "revision": self.revision }),
            ),
            "set_tun_enabled" => {
                if let Some(busy) = self.reject_apply_busy(id) {
                    return busy;
                }
                let enabled = match param_bool(&req.params, "enabled") {
                    Ok(Some(value)) => value,
                    Ok(None) => {
                        return RpcResponse::err(id, "BAD_PARAM", "enabled must be a boolean");
                    }
                    Err(err) => return RpcResponse::err(id, "BAD_PARAM", err),
                };
                match self.set_tun_enabled(enabled) {
                    Ok(()) => {
                        self.bump_revision();
                        RpcResponse::ok(id, self.snapshot_value())
                    }
                    Err(err) => RpcResponse::err(id, err.code, sanitize_text(&err.message)),
                }
            }
            "install_tun_service" | "update_tun_service" => {
                if self.tun_job_inflight {
                    return RpcResponse::err(
                        id,
                        "TUN_SERVICE_BUSY",
                        "another TUN service operation is running",
                    );
                }
                let kind = if req.op == "update_tun_service" {
                    TunJobKind::Update
                } else {
                    TunJobKind::Install
                };
                if kind == TunJobKind::Update
                    && let Err(err) = self.prepare_tun_service_update()
                {
                    return RpcResponse::err(id, err.code, sanitize_text(&err.message));
                }
                let paths = self.paths.clone();
                let slot_bin = self.slot_bin_path();
                let tx = self.worker_tx.clone();
                let spawned = std::thread::Builder::new()
                    .name("weir-tun-install".into())
                    .spawn(move || {
                        let result = match kind {
                            TunJobKind::Install => tun::install_service(&paths, &slot_bin),
                            TunJobKind::Update => tun::update_service(&paths, &slot_bin),
                            TunJobKind::Uninstall => tun::uninstall_service(&paths),
                        };
                        let _ = tx.send(WorkerEvent::TunFinished { kind, result });
                    });
                if let Err(err) = spawned {
                    return RpcResponse::err(
                        id,
                        "INTERNAL",
                        format!("cannot start TUN worker: {err}"),
                    );
                }
                self.tun_job_inflight = true;
                self.tun_last_error.clear();
                self.log(format!(
                    "tun service {} started in background",
                    if kind == TunJobKind::Update {
                        "update"
                    } else {
                        "install"
                    }
                ));
                RpcResponse::ok(
                    id,
                    json!({ "accepted": true, "pending": true, "revision": self.revision }),
                )
            }
            "uninstall_tun_service" => {
                if let Some(busy) = self.reject_apply_busy(id) {
                    return busy;
                }
                if self.tun_job_inflight {
                    return RpcResponse::err(
                        id,
                        "TUN_SERVICE_BUSY",
                        "another TUN service operation is running",
                    );
                }
                if self.tun_enabled {
                    match self.set_tun_enabled(false) {
                        Ok(()) => {}
                        Err(err) => {
                            return RpcResponse::err(id, err.code, sanitize_text(&err.message));
                        }
                    }
                }
                let paths = self.paths.clone();
                let tx = self.worker_tx.clone();
                let spawned = std::thread::Builder::new()
                    .name("weir-tun-uninstall".into())
                    .spawn(move || {
                        let result = tun::uninstall_service(&paths);
                        let _ = tx.send(WorkerEvent::TunFinished {
                            kind: TunJobKind::Uninstall,
                            result,
                        });
                    });
                if let Err(err) = spawned {
                    return RpcResponse::err(
                        id,
                        "INTERNAL",
                        format!("cannot start TUN worker: {err}"),
                    );
                }
                self.tun_job_inflight = true;
                self.tun_last_error.clear();
                self.log("tun service uninstall started in background");
                RpcResponse::ok(
                    id,
                    json!({ "accepted": true, "pending": true, "revision": self.revision }),
                )
            }
            "shutdown" => {
                self.delay_runner.cancel_active();
                if self.tun_enabled {
                    match tun::stop_clash(&self.paths) {
                        Ok(()) => {
                            self.tun_enabled = false;
                            self.tun_active_owner = false;
                            self.tun_core_pid = None;
                            self.log("TUN stopped for shutdown");
                        }
                        Err(err) => {
                            self.log(format!("TUN stop during shutdown failed: {}", err.message))
                        }
                    }
                }
                match sysproxy_guard::restore_from_receipt_for_port(
                    &self.paths.sysproxy_receipt,
                    Some(self.effective_mixed_port()),
                ) {
                    Ok(outcome) => {
                        self.log(format!(
                            "shutdown system proxy reconciliation: {}",
                            outcome.detail
                        ));
                    }
                    Err(err) => self.log(format!("shutdown system proxy restore failed: {err}")),
                }
                self.log(format!("shutdown dns flush ok={}", tun::flush_dns_cache()));
                self.shutdown_requested = true;
                self.log("shutdown requested over control contract");
                RpcResponse::ok(id, self.snapshot_value())
            }
            "session_end" => {
                self.cleanup_for_session_end();
                RpcResponse::ok(id, json!({ "cleaned": true }))
            }
            other => RpcResponse::err(id, "UNKNOWN_OP", format!("unknown op {other}")),
        }
    }

    fn agent_status_value(&self) -> Value {
        let data = self
            .collector
            .as_ref()
            .map(|c| c.snapshot())
            .unwrap_or_default();
        let active = data.proxies.iter().find(|p| p.active);
        let sys = sysproxy_guard::snapshot_for_port(
            &self.paths.sysproxy_receipt,
            self.sysproxy_recovered,
            Some(self.effective_mixed_port()),
        );
        let external_tun = crate::net_conflict::scan_external_tun().unwrap_or_default();
        let config_error = self.config.error.as_ref().map(issue_json);
        json!({
            "version": weir_contract::build_info::DISPLAY_VERSION,
            "build": weir_contract::build_info::build_json(),
            "contract": CONTRACT_VERSION,
            "slot": sanitize_text(&self.slot),
            "last_known_good": sanitize_text(&self.last_known_good),
            "core": {
                "running": self.core_running,
                "healthy": self.healthy,
                "version": sanitize_text(&self.version),
                "meta": self.meta,
            },
            "mode": sanitize_text(&self.mode),
            "system_proxy": {
                "enabled": sys.enabled,
                "owned_by_weir": sys.owned_by_weir,
                "endpoint": sanitize_text(&sys.endpoint),
                "receipt_present": sys.receipt_present,
                "recovered_on_startup": sys.recovered_on_startup,
                "external_proxy_detected": sys.external_proxy_detected,
                "external_proxy_endpoint": sanitize_text(&sys.external_proxy_endpoint),
            },
            "active_node": active.map(|p| sanitize_name(&p.name)),
            "active_group": if data.group.is_empty() {
                Value::Null
            } else {
                Value::String(sanitize_name(&data.group))
            },
            "revision": self.revision,
            "agent_control": self.agent_control().as_str(),
            "config": {
                "verified": self.config.verified,
                "checked_at": sanitize_text(&self.config.checked_at),
                "duration_ms": self.config.duration_ms,
                "reload_count": self.config.reload_count,
                "last_good_at": sanitize_text(&self.config.last_good_at),
                "error": config_error,
            },
            "traffic": {
                "down_bps": (data.traffic_down.max(0.0) * 10.0).round() / 10.0,
                "up_bps": (data.traffic_up.max(0.0) * 10.0).round() / 10.0,
                "connections": data.connections.len(),
                "profile_present": self.paths.active_profile().is_some(),
                "ws_traffic": data.ws_traffic,
                "ws_connections": data.ws_connections,
            },
            "tun": {
                "installed": self.tun_installed,
                "service_running": self.tun_service_running,
                "enabled": self.tun_enabled,
                "wintun_ready": self.tun_wintun_ready,
                "core_pid": self.tun_core_pid,
                "last_error": sanitize_text(&self.tun_last_error),
                "external_tun_detected": !external_tun.is_empty(),
                "external_tun_detail": sanitize_text(
                    &crate::net_conflict::format_adapter_names(&external_tun)
                ),
            },
        })
    }

    fn handle_node_detail(&self, id: u64, params: &Value) -> RpcResponse {
        let name = match param_str(params, "name") {
            Ok(Some(value)) if !value.trim().is_empty() && value.chars().count() <= 256 => value,
            Ok(_) => return RpcResponse::err(id, "BAD_PARAM", "name is required"),
            Err(err) => return RpcResponse::err(id, "BAD_PARAM", err),
        };
        let group = match param_str(params, "group") {
            Ok(value) => value.unwrap_or_default(),
            Err(err) => return RpcResponse::err(id, "BAD_PARAM", err),
        };
        let Some(profile) = self.paths.active_profile() else {
            return RpcResponse::err(id, "NOT_FOUND", "no active profile is available");
        };
        let Ok(raw) = fs::read_to_string(&profile) else {
            return RpcResponse::err(id, "NOT_FOUND", "active profile cannot be read");
        };
        let source_file = if self.subscriptions.active_id() == "local-nodes" {
            "local-nodes.json"
        } else {
            "profile.yaml"
        };
        match crate::node_detail::lookup_detail(&raw, name.trim(), group.trim(), source_file) {
            Ok(detail) => match serde_json::to_value(detail) {
                Ok(value) => RpcResponse::ok(id, value),
                Err(_) => RpcResponse::err(id, "INTERNAL", "cannot serialize node detail"),
            },
            Err(_) => RpcResponse::err(
                id,
                "NODE_NOT_FOUND",
                "node is not defined in the active profile",
            ),
        }
    }

    fn handle_uwp_exempt(&self, id: u64, params: &Value) -> RpcResponse {
        let target = match param_str(params, "target") {
            Ok(value) => value.filter(|text| !text.trim().is_empty()),
            Err(err) => return RpcResponse::err(id, "BAD_PARAM", err),
        };
        let all = params.get("all").and_then(Value::as_bool).unwrap_or(false);
        let exempt = params
            .get("exempt")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let parsed = match target.as_deref() {
            Some(raw) => match crate::uwp::UwpTarget::parse(raw) {
                Ok(target) => Some(target),
                Err(failure) => return RpcResponse::err(id, failure.code, failure.message),
            },
            None => None,
        };
        if parsed.is_none() && !all {
            return RpcResponse::err(id, "BAD_PARAM", "provide target or all");
        }
        match crate::uwp::system_apply(parsed.as_ref(), all, exempt) {
            Ok(data) => RpcResponse::ok(id, data),
            Err(failure) => RpcResponse::err(id, failure.code, failure.message),
        }
    }

    fn handle_node_list(&self, id: u64, params: &Value) -> RpcResponse {
        let region = match param_str(params, "region") {
            Ok(value) => value
                .map(|v| v.trim().to_ascii_uppercase())
                .filter(|v| !v.is_empty()),
            Err(err) => return RpcResponse::err(id, "BAD_PARAM", err),
        };
        let query = match param_str(params, "query") {
            Ok(value) => value
                .map(|v| v.trim().to_lowercase())
                .filter(|v| !v.is_empty()),
            Err(err) => return RpcResponse::err(id, "BAD_PARAM", err),
        };
        if query.as_ref().is_some_and(|q| q.chars().count() > 128) {
            return RpcResponse::err(id, "BAD_PARAM", "query must be at most 128 characters");
        }
        let limit = match param_u64(params, "limit") {
            Ok(Some(value)) if (1..=NODE_LIST_MAX).contains(&value) => value,
            Ok(Some(_)) => {
                return RpcResponse::err(id, "BAD_PARAM", "limit must be between 1 and 100");
            }
            Ok(None) => 20,
            Err(err) => return RpcResponse::err(id, "BAD_PARAM", err),
        };
        let offset = match param_u64(params, "offset") {
            Ok(Some(value)) if value <= 1_000_000 => value,
            Ok(Some(_)) => {
                return RpcResponse::err(id, "BAD_PARAM", "offset must be <= 1000000");
            }
            Ok(None) => 0,
            Err(err) => return RpcResponse::err(id, "BAD_PARAM", err),
        };
        let proxies = self
            .collector
            .as_ref()
            .map(|c| c.snapshot().proxies)
            .unwrap_or_default();
        let filtered: Vec<&ProxyNodeSnapshot> = proxies
            .iter()
            .filter(|proxy| {
                let region_ok = region.as_ref().is_none_or(|wanted| {
                    proxy.region.eq_ignore_ascii_case(wanted)
                        || weir_contract::normalize_region(&proxy.region) == wanted.as_str()
                });
                let query_ok = query.as_ref().is_none_or(|q| {
                    proxy.name.to_lowercase().contains(q)
                        || proxy.group.to_lowercase().contains(q)
                        || proxy.kind.to_lowercase().contains(q)
                });
                region_ok && query_ok
            })
            .collect();
        let total = filtered.len();
        let page: Vec<Value> = filtered
            .iter()
            .skip(offset as usize)
            .take(limit as usize)
            .map(|proxy| {
                json!({
                    "name": sanitize_name(&proxy.name),
                    "group": sanitize_name(&proxy.group),
                    "kind": sanitize_external(&proxy.kind, 32),
                    "region": sanitize_external(&proxy.region, 16),
                    "active": proxy.active,
                    "alive": proxy.alive,
                    "tested": proxy.tested,
                    "latency_ms": proxy.latency_ms,
                })
            })
            .collect();
        RpcResponse::ok(
            id,
            json!({
                "total": total,
                "offset": offset,
                "limit": limit,
                "returned": page.len(),
                "nodes": page,
                "revision": self.revision,
            }),
        )
    }

    fn handle_connections_list(&self, id: u64, params: &Value) -> RpcResponse {
        let query = match param_str(params, "query") {
            Ok(value) => value
                .map(|v| v.trim().to_lowercase())
                .filter(|v| !v.is_empty()),
            Err(err) => return RpcResponse::err(id, "BAD_PARAM", err),
        };
        if query.as_ref().is_some_and(|q| q.chars().count() > 128) {
            return RpcResponse::err(id, "BAD_PARAM", "query must be at most 128 characters");
        }
        let limit = match param_u64(params, "limit") {
            Ok(Some(value)) if (1..=CONNECTIONS_MAX).contains(&value) => value,
            Ok(Some(_)) => {
                return RpcResponse::err(id, "BAD_PARAM", "limit must be between 1 and 100");
            }
            Ok(None) => 20,
            Err(err) => return RpcResponse::err(id, "BAD_PARAM", err),
        };
        let data = self
            .collector
            .as_ref()
            .map(|c| c.snapshot())
            .unwrap_or_default();
        let total = data.connections.len();
        let filtered: Vec<_> = data
            .connections
            .iter()
            .filter(|conn| {
                query.as_ref().is_none_or(|q| {
                    conn.host.to_lowercase().contains(q)
                        || conn.process.to_lowercase().contains(q)
                        || conn.rule.to_lowercase().contains(q)
                        || conn.network.to_lowercase().contains(q)
                })
            })
            .collect();
        let matched = filtered.len();
        let page: Vec<Value> = filtered
            .into_iter()
            .take(limit as usize)
            .map(|conn| {
                json!({
                    "id": connection_handle(&conn.id),
                    "host": sanitize_text(&conn.host),
                    "process": sanitize_external(&conn.process, 96),
                    "rule": sanitize_rule(&conn.rule),
                    "network": sanitize_external(&conn.network, 16),
                    "upload": conn.upload,
                    "download": conn.download,
                    "duration_secs": conn.duration_secs,
                })
            })
            .collect();
        RpcResponse::ok(
            id,
            json!({
                "total": total,
                "matched": matched,
                "limit": limit,
                "returned": page.len(),
                "connections": page,
                "revision": self.revision,
            }),
        )
    }

    fn handle_config_inspect(&self, id: u64) -> RpcResponse {
        let override_path = self.paths.active_override();
        let file = if override_path == self.paths.override_yaml {
            "runtime\\override.yaml"
        } else {
            "runtime\\override.json"
        };
        let raw = fs::read_to_string(&override_path).unwrap_or_default();
        let parsed = serde_json::from_str::<Value>(&raw).ok();
        let valid_json = parsed.is_some();
        let keys: Vec<String> = parsed
            .as_ref()
            .and_then(Value::as_object)
            .map(|map| map.keys().cloned().collect())
            .unwrap_or_default();
        let digest = Sha256::digest(raw.as_bytes());
        let sha256: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        let redacted = weir_diagnostics::redact_text(&raw);
        let truncated = redacted.chars().count() > 12_000;
        let content = sanitize_external(&redacted, 12_000);
        RpcResponse::ok(
            id,
            json!({
                "file": file,
                "sha256": sha256,
                "valid_json": valid_json,
                "keys": keys,
                "content": content,
                "truncated": truncated,
                "revision": self.revision,
            }),
        )
    }

    fn handle_config_validate(&self, id: u64) -> RpcResponse {
        let cfg = self.pipeline_config(self.core_running && self.healthy);
        let report = preflight_active(&self.paths, &self.slot_bin_path(), &cfg);
        RpcResponse::ok(
            id,
            json!({
                "valid": report.valid,
                "issue": report.issue.as_ref().map(issue_json),
                "duration_ms": report.duration_ms,
                "revision": self.revision,
            }),
        )
    }

    fn handle_config_patch(&mut self, id: u64, params: &Value) -> RpcResponse {
        for key in ["path", "file", "target", "filename", "source"] {
            if params.get(key).is_some() {
                return RpcResponse::err(
                    id,
                    "FORBIDDEN_PATH",
                    "config patch only manages runtime/override.json; arbitrary paths are not accepted",
                );
            }
        }
        let dry_run = match param_bool(params, "dry_run") {
            Ok(value) => value.unwrap_or(false),
            Err(err) => return RpcResponse::err(id, "BAD_PARAM", err),
        };
        if !dry_run && let Some(busy) = self.reject_apply_busy(id) {
            return busy;
        }
        let Some(partial) = params.get("partial").and_then(Value::as_object) else {
            return RpcResponse::err(id, "BAD_PARAM", "partial must be a JSON object");
        };
        let encoded_len = serde_json::to_string(partial)
            .map(|text| text.len())
            .unwrap_or(usize::MAX);
        if encoded_len > 64 * 1024 {
            return RpcResponse::err(id, "BAD_PARAM", "partial is too large");
        }
        if self.paths.active_override() != self.paths.override_json {
            return RpcResponse::err(
                id,
                "CONFIG_FORMAT",
                "active override is not runtime/override.json; patch is read-only for YAML overrides",
            );
        }
        let current_raw = match fs::read_to_string(&self.paths.override_json) {
            Ok(raw) => raw,
            Err(err) => {
                return RpcResponse::err(
                    id,
                    "CONFIG_REJECTED",
                    format!("cannot read runtime/override.json: {err}"),
                );
            }
        };
        let mut candidate_value: Value = match serde_json::from_str(&current_raw) {
            Ok(value @ Value::Object(_)) => value,
            Ok(_) => {
                return RpcResponse::err(
                    id,
                    "CONFIG_REJECTED",
                    "runtime/override.json must be a JSON object",
                );
            }
            Err(err) => {
                return RpcResponse::err(
                    id,
                    "CONFIG_REJECTED",
                    format!(
                        "runtime/override.json is not valid JSON: {}",
                        sanitize_text(&err.to_string())
                    ),
                );
            }
        };
        let before_obj = candidate_value.as_object().cloned().unwrap_or_default();
        let before_sha = sha256_hex(current_raw.as_bytes());
        merge_patch(&mut candidate_value, &Value::Object(partial.clone()));
        // Structured schema gate before any preflight or write: protected
        // control-plane fields and invalid slots reject with structured errors.
        if let Err(err) = crate::override_doc::validate_document(&candidate_value) {
            let code = if err.code == "PROTECTED_FIELD" {
                "PROTECTED_FIELD"
            } else {
                "CONFIG_REJECTED"
            };
            let details = json!({
                "field": err.field,
                "path": err.path,
                "detail": err.detail,
                "schema_code": err.code,
                "protected_fields": if err.code == "PROTECTED_FIELD" {
                    json!(crate::override_doc::PROTECTED_CONTROL_FIELDS)
                } else {
                    Value::Null
                },
                "applied": false,
                "revision": self.revision,
            });
            return RpcResponse::err_data(id, code, sanitize_text(&err.summary), details);
        }
        let after_obj = candidate_value.as_object().cloned().unwrap_or_default();
        let (added_raw, removed_raw, changed_raw) = diff_keys(&before_obj, &after_obj);
        let changed_any =
            !(added_raw.is_empty() && removed_raw.is_empty() && changed_raw.is_empty());
        let clean_keys = |keys: Vec<String>| -> Vec<String> {
            keys.into_iter()
                .map(|key| sanitize_external(&key, 64))
                .collect()
        };
        let added = clean_keys(added_raw);
        let removed = clean_keys(removed_raw);
        let changed = clean_keys(changed_raw);
        let candidate_text = match serde_json::to_string_pretty(&candidate_value) {
            Ok(text) => format!("{text}\n"),
            Err(err) => {
                return RpcResponse::err(id, "INTERNAL", format!("serialize failed: {err}"));
            }
        };
        let after_sha = sha256_hex(candidate_text.as_bytes());
        let cfg = self.pipeline_config(self.core_running && self.healthy);
        let slot_bin = self.slot_bin_path();
        let report = preflight_override_text(
            &self.paths,
            &slot_bin,
            &candidate_text,
            "override.json",
            false,
            &cfg,
        );
        let diff = json!({
            "added": added,
            "removed": removed,
            "changed": changed,
            "before_sha256": before_sha,
            "after_sha256": after_sha,
        });
        let preflight = json!({
            "valid": report.valid,
            "duration_ms": report.duration_ms,
            "issue": report.issue.as_ref().map(issue_json),
        });
        if dry_run {
            return RpcResponse::ok(
                id,
                json!({
                    "dry_run": true,
                    "valid": report.valid,
                    "changed": changed_any,
                    "applied": false,
                    "diff": diff,
                    "preflight": preflight,
                    "issue": report.issue.as_ref().map(issue_json),
                    "revision": self.revision,
                }),
            );
        }
        if !report.valid {
            let message = report
                .issue
                .as_ref()
                .map(|issue| sanitize_text(&issue.summary))
                .unwrap_or_else(|| "configuration preflight rejected".to_string());
            return RpcResponse::err_data(
                id,
                "CONFIG_REJECTED",
                message,
                json!({
                    "dry_run": false,
                    "valid": false,
                    "changed": changed_any,
                    "applied": false,
                    "diff": diff,
                    "preflight": preflight,
                    "issue": report.issue.as_ref().map(issue_json),
                    "revision": self.revision,
                }),
            );
        }
        if !changed_any {
            return RpcResponse::ok(
                id,
                json!({
                    "dry_run": false,
                    "valid": true,
                    "changed": false,
                    "applied": false,
                    "diff": diff,
                    "preflight": preflight,
                    "issue": null,
                    "revision": self.revision,
                }),
            );
        }
        // Rotate override.json.bak before the atomic replace so every applied
        // patch can be rolled back with `weir override rollback`.
        let backup_path = crate::override_store::backup_path(&self.paths);
        if let Err(err) = write_override_backup_file(&backup_path, &current_raw) {
            return RpcResponse::err(
                id,
                "INTERNAL",
                format!("cannot back up override.json; patch aborted: {err}"),
            );
        }
        let previous_effective_bytes = fs::read(&self.paths.effective_config).ok();
        let previous_last_good_bytes = fs::read(&self.paths.last_good_config).ok();
        if let Err(err) =
            weir_contract::write_bytes_atomic(&self.paths.override_json, candidate_text.as_bytes())
        {
            return RpcResponse::err(id, "INTERNAL", format!("cannot replace override: {err}"));
        }
        let revalidate_result = self.revalidate_config_with_mode(true, true);
        if revalidate_result.is_err() || !self.config.verified {
            let failure = self
                .config
                .error
                .clone()
                .unwrap_or_else(|| ConfigIssueSnapshot {
                    file: "override.json".to_string(),
                    line: 1,
                    column: 1,
                    summary: format!(
                        "override patch rejected: {}",
                        revalidate_result
                            .as_ref()
                            .err()
                            .map(|err| sanitize_text(&err.message))
                            .unwrap_or_else(|| "hot reload rejected".to_string())
                    ),
                    detail:
                        "override patch did not verify; previous override and config were restored"
                            .to_string(),
                });
            if let Err(restore_err) =
                weir_contract::write_bytes_atomic(&self.paths.override_json, current_raw.as_bytes())
            {
                self.log(format!(
                    "override.json rollback failed: {}",
                    sanitize_text(&restore_err.to_string())
                ));
                return RpcResponse::err(
                    id,
                    "INTERNAL",
                    format!("cannot restore override.json after failed patch: {restore_err}"),
                );
            }
            let rollback_result = self.revalidate_config_with_mode(true, true);
            if let Err(err) = rollback_result {
                self.log(format!(
                    "rollback revalidation failed: {}",
                    sanitize_text(&err.message)
                ));
            }
            Self::restore_config_file(
                &self.paths.effective_config,
                previous_effective_bytes.as_deref(),
            );
            Self::restore_config_file(
                &self.paths.last_good_config,
                previous_last_good_bytes.as_deref(),
            );
            self.config.checked_at = now();
            self.config.seq = self.config.seq.saturating_add(1);
            self.config.verified = false;
            self.config.error = Some(failure.clone());
            self.bump_revision();
            let message = sanitize_text(&failure.summary);
            return RpcResponse::err_data(
                id,
                "CONFIG_REJECTED",
                message,
                json!({
                    "dry_run": false,
                    "valid": false,
                    "changed": changed_any,
                    "applied": false,
                    "diff": diff,
                    "preflight": preflight,
                    "issue": Some(issue_json(&failure)),
                    "revision": self.revision,
                }),
            );
        }
        RpcResponse::ok(
            id,
            json!({
                "dry_run": false,
                "valid": true,
                "changed": true,
                "applied": true,
                "diff": diff,
                "preflight": preflight,
                "issue": null,
                "revision": self.revision,
                "reload_count": self.config.reload_count,
            }),
        )
    }

    fn handle_diagnostics_export(&self, id: u64, source: &str) -> RpcResponse {
        let out_dir = self.paths.home.join("diagnostics");
        let dpi = if source == "mcp" { "mcp" } else { "cli" };
        match weir_diagnostics::export_bundle(
            &self.paths.home,
            &out_dir,
            weir_contract::build_info::DISPLAY_VERSION,
            dpi,
        ) {
            Ok(path) => {
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "weir-diagnostics.json".to_string());
                let bytes = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                RpcResponse::ok(
                    id,
                    json!({
                        "exported": true,
                        "file": format!("runtime\\diagnostics\\{name}"),
                        "name": name,
                        "bytes": bytes,
                        "revision": self.revision,
                    }),
                )
            }
            Err(err) => RpcResponse::err(id, "DIAGNOSTICS", sanitize_text(&err)),
        }
    }

    fn service_tun_active(&self) -> bool {
        self.tun_enabled && self.tun_active_owner
    }

    fn pipeline_config(&self, core_running: bool) -> PipelineConfig {
        let core_running = core_running && !self.service_tun_active();
        PipelineConfig {
            mixed_port: self.effective_mixed_port,
            api_port: self.runtime.api_port,
            secret: self.runtime.secret.clone(),
            mode: self.mode.clone(),
            log_level: crate::settings::effective_log_level(&self.paths.home),
            core_running,
            tun_enabled: self.tun_enabled,
            lock_mixed_port: self.mixed_port_fallback
                || crate::settings::preferred_mixed_port(&self.paths.home).is_some(),
        }
    }

    /// Proxy listener port: a controlled `overrides.mixed-port` wins over the
    /// randomly selected runtime port so system proxy and probes stay aligned.
    fn effective_mixed_port(&self) -> u16 {
        self.effective_mixed_port
    }

    fn subscription_proxy(&self) -> Option<String> {
        if self.core_running && self.healthy {
            Some(format!("http://127.0.0.1:{}", self.effective_mixed_port()))
        } else {
            None
        }
    }

    fn revalidate_config(&mut self, force: bool, _from_watcher: bool) {
        if let Err(err) = self.revalidate_config_with_mode(force, true) {
            self.log(format!("config revalidation failed: {}", err.message));
        }
    }

    fn restore_port_state(
        &mut self,
        runtime_port: u16,
        effective: u16,
        fallback: bool,
        preferred: Option<u16>,
        conflict: Option<u16>,
    ) {
        self.runtime.mixed_port = runtime_port;
        self.effective_mixed_port = effective;
        self.mixed_port_fallback = fallback;
        self.preferred_mixed_port = preferred;
        self.mixed_port_conflict = conflict;
        if let Err(err) = save_runtime_config(&self.paths, &self.runtime) {
            self.log(format!("persist restored mixed port failed: {err}"));
        }
        self.refresh_sysproxy_for_port_change(effective);
    }

    fn reconcile_requested_mixed_port(&mut self) -> bool {
        let requested = requested_mixed_port(&self.paths);
        if requested == self.preferred_mixed_port && self.mixed_port_conflict.is_none() {
            return false;
        }
        use weir_contract::config_schema::DEFAULT_MIXED_PORT;
        let old = self.effective_mixed_port;
        if requested == Some(old) {
            self.preferred_mixed_port = requested;
            self.mixed_port_fallback = false;
            self.mixed_port_conflict = None;
            return false;
        }
        if requested.is_none() && old == DEFAULT_MIXED_PORT && self.core_running && self.healthy {
            self.preferred_mixed_port = None;
            self.mixed_port_fallback = false;
            self.mixed_port_conflict = None;
            return false;
        }
        let selection = match select_mixed_port(requested, self.runtime.api_port) {
            Ok(selection) => selection,
            Err(err) => {
                self.log(format!("mixed port selection failed: {err}"));
                return false;
            }
        };
        let changed = selection.port != old;
        self.preferred_mixed_port = selection.preferred;
        self.mixed_port_fallback = selection.fallback;
        self.mixed_port_conflict = selection.conflict;
        if let Some(conflict) = selection.conflict {
            self.log(format!(
                "requested mixed port {conflict} is occupied; using fallback {}",
                selection.port
            ));
        }
        if !changed {
            return false;
        }
        self.refresh_sysproxy_for_port_change(selection.port);
        self.runtime.mixed_port = selection.port;
        self.effective_mixed_port = selection.port;
        if let Err(err) = save_runtime_config(&self.paths, &self.runtime) {
            self.log(format!("persist selected mixed port failed: {err}"));
        }
        true
    }

    fn revalidate_config_with_mode(
        &mut self,
        force: bool,
        allow_hot_reload: bool,
    ) -> Result<(), TunError> {
        let override_path = self.paths.active_override();
        let override_stamp = file_stamp(&override_path);
        let bytes = fs::read(&override_path).unwrap_or_default();
        let hash = hash_bytes(&bytes);
        let profile_path = self.paths.active_profile();
        let profile_stamp = profile_path.as_deref().and_then(file_stamp);
        let profile_hash = profile_path
            .as_deref()
            .and_then(|profile| fs::read(profile).ok().map(|bytes| hash_bytes(&bytes)));
        if !force && self.last_override_hash == Some(hash) && self.last_profile_hash == profile_hash
        {
            return Ok(());
        }
        self.last_override_hash = Some(hash);
        self.last_profile_hash = profile_hash;
        self.last_override_stamp = override_stamp;
        self.last_profile_stamp = if profile_hash.is_some() {
            profile_stamp
        } else {
            None
        };

        let previous_runtime_port = self.runtime.mixed_port;
        let previous_effective = self.effective_mixed_port;
        let previous_fallback = self.mixed_port_fallback;
        let previous_preferred = self.preferred_mixed_port;
        let previous_conflict = self.mixed_port_conflict;
        let previous_effective_bytes = fs::read(&self.paths.effective_config).ok();
        let previous_last_good_bytes = fs::read(&self.paths.last_good_config).ok();
        let port_changed = self.reconcile_requested_mixed_port();
        let was_running = self.core_running && self.healthy && !self.tun_enabled;

        let slot_bin = self.slot_bin_path();
        let hot_reload_core =
            hot_reload_allowed(allow_hot_reload, self.core_running, self.healthy) && !port_changed;
        let cfg = self.pipeline_config(hot_reload_core);
        let result = run_pipeline(&self.paths, &slot_bin, &override_path, &cfg);
        let hot_reloaded = result.hot_reloaded;
        self.config.checked_at = now();
        self.config.duration_ms = result.duration_ms.max(1);
        self.config.seq = self.config.seq.saturating_add(1);
        match result.issue {
            Some(issue) => {
                self.restore_port_state(
                    previous_runtime_port,
                    previous_effective,
                    previous_fallback,
                    previous_preferred,
                    previous_conflict,
                );
                self.config.verified = false;
                let summary = sanitize_text(&issue.summary);
                self.log(format!(
                    "config rejected at {}:{}:{}: {} ({} ms) — previous healthy config stays active",
                    issue.file, issue.line, issue.column, summary, self.config.duration_ms
                ));
                self.config.error = Some(issue);
                Err(TunError::new("CONFIG_REJECTED", summary))
            }
            None => {
                if result.hot_reloaded {
                    self.config.reload_count = self.config.reload_count.saturating_add(1);
                }
                self.effective_mixed_port = result.mixed_port.unwrap_or(self.runtime.mixed_port);
                self.config.verified = true;
                self.config.error = None;
                self.config.last_good_at = now();
                if port_changed && self.tun_enabled && self.tun_active_owner {
                    if let Err(err) = self.apply_tun_runtime_after_port_change() {
                        self.restore_port_state(
                            previous_runtime_port,
                            previous_effective,
                            previous_fallback,
                            previous_preferred,
                            previous_conflict,
                        );
                        if let Some(bytes) = previous_effective_bytes.as_deref() {
                            let _ = weir_contract::write_bytes_atomic(
                                &self.paths.effective_config,
                                bytes,
                            );
                            let _ = crate::tun::protect_private_file(&self.paths.effective_config);
                        }
                        if let Some(bytes) = previous_last_good_bytes.as_deref() {
                            let _ = weir_contract::write_bytes_atomic(
                                &self.paths.last_good_config,
                                bytes,
                            );
                            let _ = crate::tun::protect_private_file(&self.paths.last_good_config);
                        }
                        self.log(format!(
                            "TUN mixed port apply failed; restored {}: {}",
                            previous_effective,
                            sanitize_text(&err.message)
                        ));
                        if let Err(resync) = self.sync_tun_runtime_result() {
                            self.log(format!(
                                "TUN runtime resync after rollback failed: {}",
                                sanitize_text(&resync.message)
                            ));
                        }
                        return Err(err);
                    }
                } else if port_changed && was_running {
                    self.log(format!(
                        "mixed port changed to {}; restarting core",
                        self.effective_mixed_port
                    ));
                    self.restart_normal_core();
                }
                if self.tun_enabled
                    && self.tun_active_owner
                    && !port_changed
                    && let Err(err) = self.sync_tun_runtime_result()
                {
                    Self::restore_config_file(
                        &self.paths.effective_config,
                        previous_effective_bytes.as_deref(),
                    );
                    Self::restore_config_file(
                        &self.paths.last_good_config,
                        previous_last_good_bytes.as_deref(),
                    );
                    self.log(format!(
                        "TUN runtime sync failed after config reload; restored effective config: {}",
                        sanitize_text(&err.message)
                    ));
                    return Err(err);
                }
                self.bump_revision();
                if self.delay_runner.cancel_active() {
                    self.log("active delay test cancelled after config reload");
                }
                self.log(format!(
                    "config verified in {} ms (hot_reloaded={})",
                    self.config.duration_ms, hot_reloaded
                ));
                self.sync_global_selector_for_stage("config reload");
                Ok(())
            }
        }
    }

    fn tun_snapshot(&self) -> TunSnapshot {
        let external = crate::net_conflict::scan_external_tun().unwrap_or_default();
        TunSnapshot {
            installed: self.tun_installed,
            service_running: self.tun_service_running,
            enabled: self.tun_enabled,
            service_version: self.tun_service_version.clone(),
            service_upgrade_required: self.tun_service_upgrade_required,
            service_epoch: self.tun_service_epoch,
            bundled_service_version: if self.tun_installed {
                tun::BUNDLED_TUN_SERVICE_VERSION.to_string()
            } else {
                String::new()
            },
            service_alignment: self.tun_service_alignment.clone(),
            core_pid: self.tun_core_pid,
            active_owner: self.tun_active_owner,
            wintun_ready: self.tun_wintun_ready,
            wintun_detail: self.tun_wintun_detail.clone(),
            last_error: self.tun_last_error.clone(),
            external_tun_detected: !external.is_empty(),
            external_tun_detail: crate::net_conflict::format_adapter_names(&external),
        }
    }

    fn warn_on_empty_rule_providers(&self, yaml: &str) {
        let Ok(providers) =
            mihomo_api::get_rule_providers(self.runtime.api_port, &self.runtime.secret)
        else {
            return;
        };
        if let Some(warning) = tun::rule_provider_warning(yaml, &providers) {
            self.log(format!("TUN rule provider warning: {warning}"));
        }
    }

    fn mark_tun_sync_failure(&mut self, err: &TunError) {
        if tun::is_service_upgrade_required_error(err) {
            self.mark_tun_service_upgrade_required("service upgrade required");
        }
        self.tun_last_error = err.message.clone();
        self.config.checked_at = now();
        self.config.duration_ms = 1;
        self.config.seq = self.config.seq.saturating_add(1);
        self.config.verified = false;
        let detail = sanitize_text(&err.message);
        let summary = format!(
            weir_text!(
                "TUN 运行时配置同步失败：{}",
                "TUN runtime configuration sync failed: {}"
            ),
            detail
        );
        self.config.error = Some(ConfigIssueSnapshot {
            file: "effective_config".to_string(),
            line: 1,
            column: 1,
            summary,
            detail,
        });
        self.bump_revision();
    }

    /// Re-stages the effective config into weir_tun_service and loads the
    /// resulting generation into the live service-hosted core. Returns an
    /// error when staging or the core config reload fails.
    fn sync_tun_runtime_result(&mut self) -> Result<(), TunError> {
        let result = self.sync_tun_runtime_inner();
        if let Err(err) = &result {
            self.mark_tun_sync_failure(err);
        }
        result
    }

    fn sync_tun_runtime_inner(&mut self) -> Result<(), TunError> {
        let yaml = fs::read_to_string(&self.paths.effective_config).map_err(|err| {
            let message = format!("cannot read effective config for TUN staging: {err}");
            self.tun_last_error = message.clone();
            TunError::new("TUN_STAGE_FAILED", message)
        })?;
        #[cfg(test)]
        if let Some(hook) = self.tun_runtime_hook.as_mut() {
            let port = self.effective_mixed_port;
            if let Err(message) = hook(&self.paths.effective_config, &yaml, port) {
                self.tun_last_error = message.clone();
                return Err(TunError::new("TUN_STAGE_FAILED", message));
            }
            self.tun_core_pid = tun::query_service_status(&self.paths)
                .ok()
                .and_then(|status| status.core_pid);
            self.warn_on_empty_rule_providers(&yaml);
            self.tun_last_error.clear();
            self.log("TUN runtime restaged through test hook");
            return Ok(());
        }
        let core_path = tun::installed_core_path();
        match tun::stage_runtime(&self.paths, &yaml, &core_path.to_string_lossy()) {
            Ok(tun::RuntimeStagingOutcome::Staged { config_path }) => {
                mihomo_api::put_configs(self.runtime.api_port, &self.runtime.secret, &config_path)
                    .map_err(|err| {
                        let message = format!("TUN staged config reload failed: {err}");
                        self.tun_last_error = message.clone();
                        TunError::new("TUN_CONFIG_RELOAD_FAILED", message)
                    })?;
                self.tun_core_pid = tun::query_service_status(&self.paths)
                    .ok()
                    .and_then(|status| status.core_pid);
                self.warn_on_empty_rule_providers(&yaml);
                self.tun_last_error.clear();
                self.log("TUN runtime staged and reloaded into the live core");
                Ok(())
            }
            Ok(tun::RuntimeStagingOutcome::Restarted(_session)) => {
                self.tun_core_pid = tun::query_service_status(&self.paths)
                    .ok()
                    .and_then(|status| status.core_pid);
                self.warn_on_empty_rule_providers(&yaml);
                self.tun_last_error.clear();
                self.log("TUN runtime restaged with a service-side core restart");
                Ok(())
            }
            Err(err) => {
                self.tun_last_error = err.message.clone();
                self.log(format!("TUN runtime staging failed: {}", err.message));
                Err(err)
            }
        }
    }

    fn restore_config_file(path: &Path, bytes: Option<&[u8]>) {
        match bytes {
            Some(bytes) => {
                let _ = weir_contract::write_bytes_atomic(path, bytes);
                let _ = crate::tun::protect_private_file(path);
            }
            None => {
                let _ = fs::remove_file(path);
            }
        }
    }

    fn wait_for_effective_port_ready(&self, timeout: Duration) -> Result<(), TunError> {
        let deadline = Instant::now() + timeout;
        loop {
            let tcp_ok = TcpStream::connect_timeout(
                &std::net::SocketAddr::from(([127, 0, 0, 1], self.effective_mixed_port())),
                Duration::from_millis(150),
            )
            .is_ok();
            let meta_ok = mihomo_api::get_version(
                self.runtime.api_port,
                &self.runtime.secret,
                Duration::from_millis(350),
            )
            .ok()
            .and_then(|json| json.get("meta").and_then(Value::as_bool))
            .unwrap_or(false);
            if tcp_ok && meta_ok {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(TunError::new(
                    "TUN_PORT_APPLY_FAILED",
                    format!(
                        "TUN core did not listen on 127.0.0.1:{} within {} ms",
                        self.effective_mixed_port(),
                        timeout.as_millis()
                    ),
                ));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn apply_tun_runtime_after_port_change(&mut self) -> Result<(), TunError> {
        self.sync_tun_runtime_result()?;
        #[cfg(test)]
        if self.tun_runtime_hook.is_some() {
            return Ok(());
        }
        self.wait_for_effective_port_ready(Duration::from_secs(8))
    }

    #[allow(unused_assignments)]
    fn probe_existing_core(&self) -> Result<ProbeInfo, ProbeFailure> {
        let started = Instant::now();
        let mut attempts = 0u32;
        let mut last_error = String::new();
        loop {
            attempts += 1;
            let tcp_ok = TcpStream::connect_timeout(
                &std::net::SocketAddr::from(([127, 0, 0, 1], self.effective_mixed_port())),
                Duration::from_millis(150),
            )
            .is_ok();
            match mihomo_api::get_version(
                self.runtime.api_port,
                &self.runtime.secret,
                Duration::from_millis(350),
            ) {
                Ok(json) => {
                    let meta = json.get("meta").and_then(Value::as_bool).unwrap_or(false);
                    if tcp_ok && meta {
                        return Ok(ProbeInfo {
                            version: json
                                .get("version")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string(),
                            meta,
                            probe_ms: started.elapsed().as_millis() as u64,
                            attempts,
                        });
                    }
                    last_error = if tcp_ok {
                        "version endpoint did not report meta=true".to_string()
                    } else {
                        "api port reachable but mixed port not accepting".to_string()
                    };
                }
                Err(err) => {
                    last_error = if tcp_ok {
                        format!("mixed port ready; API not ready: {err}")
                    } else {
                        format!("ports not ready: {err}")
                    };
                }
            }
            let elapsed = started.elapsed();
            if elapsed >= HEALTH_PROBE_LIMIT {
                let reason = if last_error.is_empty() {
                    "health probe timed out".to_string()
                } else {
                    last_error.clone()
                };
                return Err(ProbeFailure {
                    reason: format!("{} after {} attempts", reason, attempts),
                    probe_ms: elapsed.as_millis() as u64,
                    attempts,
                });
            }
            let remaining = HEALTH_PROBE_LIMIT.saturating_sub(elapsed);
            std::thread::sleep(PROBE_INTERVAL.min(remaining));
        }
    }

    /// Composes and writes the effective config for the requested TUN state
    /// without hot reloading the currently running core.
    fn apply_composed_config(&mut self, tun_enabled: bool) -> Result<(), TunError> {
        let override_path = self.paths.active_override();
        let slot_bin = self.slot_bin_path();
        let mut cfg = self.pipeline_config(false);
        cfg.tun_enabled = tun_enabled;
        let result = run_pipeline(&self.paths, &slot_bin, &override_path, &cfg);
        self.config.checked_at = now();
        self.config.duration_ms = result.duration_ms.max(1);
        self.config.seq = self.config.seq.saturating_add(1);
        match result.issue {
            Some(issue) => {
                self.config.verified = false;
                let summary = sanitize_text(&issue.summary);
                self.log(format!(
                    "config rejected during TUN transition at {}:{}:{}: {}",
                    issue.file, issue.line, issue.column, summary
                ));
                self.config.error = Some(issue.clone());
                Err(TunError::new(
                    "CONFIG_REJECTED",
                    format!("{}:{}:{} {}", issue.file, issue.line, issue.column, summary),
                ))
            }
            None => {
                self.effective_mixed_port = result.mixed_port.unwrap_or(self.runtime.mixed_port);
                self.config.verified = true;
                self.config.error = None;
                self.config.last_good_at = now();
                Ok(())
            }
        }
    }

    /// Binds the built-in GLOBAL selector to the primary proxy group so global
    /// mode actually follows the user's selected node (fresh cores default GLOBAL to DIRECT).
    fn bind_global_selector(&self) -> Result<Option<String>, String> {
        let value = mihomo_api::get_proxies(self.runtime.api_port, &self.runtime.secret)?;
        let Some(target) = crate::data_plane::global_selector_target(&value) else {
            return Ok(None);
        };
        mihomo_api::put_proxy(
            self.runtime.api_port,
            &self.runtime.secret,
            "GLOBAL",
            &target,
        )?;
        Ok(Some(target))
    }

    fn persist_mode(&self, mode: &str) {
        if let Err(err) = weir_contract::write_bytes_atomic(
            &self.paths.run.join(MODE_STATE_FILE),
            mode.as_bytes(),
        ) {
            self.log(format!("persist mode failed: {err}"));
        }
    }

    fn sync_persisted_mode_file(&self, mode: &str) -> Result<(), String> {
        if !self.paths.effective_config.exists() {
            return Ok(());
        }
        let raw = fs::read_to_string(&self.paths.effective_config)
            .map_err(|err| format!("cannot read effective config: {err}"))?;
        let mut value: Value = serde_json::from_str(&raw)
            .map_err(|err| format!("effective config is not valid JSON: {err}"))?;
        let Some(object) = value.as_object_mut() else {
            return Err("effective config root is not an object".to_string());
        };
        object.insert("mode".to_string(), Value::String(mode.to_string()));
        let text = serde_json::to_string_pretty(&value)
            .map_err(|err| format!("cannot serialize effective config: {err}"))?;
        write_private_bytes_atomic(&self.paths.effective_config, text.as_bytes())
            .map_err(|err| format!("cannot write effective config: {err}"))?;
        write_private_bytes_atomic(&self.paths.last_good_config, text.as_bytes())
            .map_err(|err| format!("cannot write last-good config: {err}"))?;
        let _ = crate::tun::protect_private_file(&self.paths.effective_config);
        let _ = crate::tun::protect_private_file(&self.paths.last_good_config);
        Ok(())
    }

    fn sync_global_selector_for_stage(&mut self, stage: &str) {
        if self.mode != "global" || !(self.core_running && self.healthy) {
            return;
        }
        match self.bind_global_selector() {
            Ok(Some(target)) => self.log(format!(
                "GLOBAL selector bound to {} after {stage}",
                sanitize_name(&target)
            )),
            Ok(None) => self.log(format!(
                "GLOBAL selector binding skipped after {stage}: no selector group"
            )),
            Err(err) => self.log(format!(
                "GLOBAL selector rebind failed after {stage}: {}",
                sanitize_text(&err)
            )),
        }
    }

    fn restart_normal_core(&mut self) {
        let slot = if self.paths.slot_binary_resolved(&self.slot).exists() {
            self.slot.clone()
        } else {
            self.last_known_good.clone()
        };
        match self.spawn_and_probe(&slot) {
            Ok(info) => {
                self.mark_healthy(&slot, &info);
                self.slot = slot.clone();
                self.update_manifest_slot(&slot, true, &info);
                self.log(format!(
                    "normal core resumed slot={} probe_ms={}",
                    slot, info.probe_ms
                ));
            }
            Err(failure) => {
                self.log(format!(
                    "normal core resume failed slot={} reason={}",
                    slot, failure.reason
                ));
            }
        }
    }

    fn resume_core_for_explicit_takeover(&mut self) -> Result<(), String> {
        let slot = self.manifest.last_known_good.clone();
        match self.spawn_and_probe(&slot) {
            Ok(info) => {
                self.mark_healthy(&slot, &info);
                self.slot = slot.clone();
                self.update_manifest_slot(&slot, true, &info);
                self.bump_revision();
                self.log(format!(
                    "core resumed before explicit takeover on {slot} in {} ms",
                    info.probe_ms
                ));
                Ok(())
            }
            Err(failure) => Err(failure.reason),
        }
    }

    fn set_system_proxy_request(&mut self, enabled: bool) -> Result<(), (&'static str, String)> {
        if enabled {
            if let Err(conflict) = crate::takeover::guard_enable_system_proxy(self.tun_enabled) {
                return Err((conflict.code(), conflict.message().to_string()));
            }
            if let Ok(ownership) = sysproxy_guard::probe_ownership(self.effective_mixed_port())
                && ownership.external_active
            {
                return Err((
                    "EXTERNAL_PROXY_ACTIVE",
                    crate::sysproxy_owner::external_proxy_conflict_message(
                        &ownership.external_endpoints,
                    ),
                ));
            }
            let was_paused = self.paused_takeover.remembered().is_some();
            if !(self.core_running && self.healthy) {
                if was_paused {
                    self.resume_core_for_explicit_takeover().map_err(|reason| {
                        (
                            "CORE_UNHEALTHY",
                            format!(
                                weir_text!("后台核心恢复失败：{}", "Core recovery failed: {}"),
                                sanitize_text(&reason)
                            ),
                        )
                    })?;
                    self.paused_takeover.clear();
                } else {
                    return Err((
                        "CORE_UNHEALTHY",
                        "core health probe has not passed".to_string(),
                    ));
                }
            }
            let endpoint = format!("127.0.0.1:{}", self.effective_mixed_port());
            match sysproxy_guard::enable_system_proxy(
                &self.paths.sysproxy_receipt,
                &endpoint,
                self.effective_mixed_port(),
            ) {
                Ok(_) => {
                    self.paused_takeover.clear();
                    self.bump_revision();
                    self.log(format!("system proxy enabled -> {endpoint}"));
                    Ok(())
                }
                Err(err) => {
                    self.log(format!("system proxy enable failed: {err}"));
                    Err(("SYSPROXY", err))
                }
            }
        } else {
            let remembered = self.paused_takeover.remembered() == Some(TakeoverMode::SystemProxy);
            match sysproxy_guard::restore_from_receipt_for_port(
                &self.paths.sysproxy_receipt,
                Some(self.effective_mixed_port()),
            ) {
                Ok(outcome) => {
                    if remembered {
                        self.paused_takeover.clear();
                        self.log("paused system proxy memory cleared by explicit disable");
                    }
                    self.bump_revision();
                    self.log(format!("system proxy disable: {}", outcome.detail));
                    Ok(())
                }
                Err(err) => Err(("SYSPROXY", err)),
            }
        }
    }

    /// Master-switch pause: first safely remove any active takeover (TUN or
    /// system proxy) so the host immediately returns to direct connectivity,
    /// then stop the core and remember the removed mode for one-click resume.
    fn cleanup_for_session_end(&mut self) {
        if self.session_end_cleaned {
            return;
        }
        self.session_end_cleaned = true;
        self.log("session end cleanup begin");
        match sysproxy_guard::restore_from_receipt_for_port(
            &self.paths.sysproxy_receipt,
            Some(self.effective_mixed_port()),
        ) {
            Ok(outcome) => self.log(format!("session end system proxy: {}", outcome.detail)),
            Err(err) => self.log(format!("session end system proxy restore failed: {err}")),
        }
        let service_active = tun::query_service_status(&self.paths)
            .is_ok_and(|status| status.is_active || status.core_pid.is_some());
        if self.tun_enabled || tun::read_session(&self.paths).is_some() || service_active {
            match tun::stop_clash_with_timeout(&self.paths, Duration::from_millis(850)) {
                Ok(()) => self.log("session end TUN stopped and desired state cleared"),
                Err(err) => self.log(format!(
                    "session end TUN stop failed: {} ({})",
                    err.message, err.code
                )),
            }
        }
        self.tun_enabled = false;
        self.tun_active_owner = false;
        self.tun_core_pid = None;
        self.log(format!(
            "session end dns flush ok={}",
            tun::flush_dns_cache()
        ));
        self.shutdown_requested = true;
        self.log("session end cleanup complete");
    }

    fn flush_dns_cache_best_effort(&self, stage: &str) {
        let ok = tun::flush_dns_cache();
        self.log(format!("{stage} dns flush ok={ok}"));
    }

    fn pause_core_with_memory(&mut self) -> Result<(), (&'static str, String)> {
        self.core_paused = true;
        self.standby_core_pending_at = None;
        let system_proxy_enabled = sysproxy_guard::snapshot_for_port(
            &self.paths.sysproxy_receipt,
            self.sysproxy_recovered,
            Some(self.effective_mixed_port()),
        )
        .owned_by_weir;
        let active = TakeoverMode::from_flags(system_proxy_enabled, self.tun_enabled);
        if active == TakeoverMode::None && !(self.core_running && self.healthy) {
            self.log("core pause requested; already paused, takeover memory preserved");
            return Ok(());
        }
        match active {
            TakeoverMode::Tun => {
                if let Err(err) = self.set_tun_enabled(false) {
                    if self.tun_enabled {
                        return Err((err.code, sanitize_text(&err.message)));
                    }
                    // TUN itself is already reclaimed; finish pausing safely so
                    // the host stays direct and the remembered mode is kept.
                    self.log(format!(
                        "TUN reclaimed during pause, normal core restart reported: {}",
                        sanitize_text(&err.message)
                    ));
                }
                self.stop_core();
                self.paused_takeover.remember_on_pause(TakeoverMode::Tun);
                self.bump_revision();
                self.log(
                    "core paused by master switch; TUN reclaimed, paused_takeover=tun remembered",
                );
                Ok(())
            }
            TakeoverMode::SystemProxy => {
                match sysproxy_guard::restore_from_receipt_for_port(
                    &self.paths.sysproxy_receipt,
                    Some(self.effective_mixed_port()),
                ) {
                    Ok(outcome) => {
                        self.log(format!(
                            "system proxy restored for master pause: {}",
                            outcome.detail
                        ));
                    }
                    Err(err) => return Err(("SYSPROXY", sanitize_text(&err))),
                }
                self.stop_core();
                self.paused_takeover
                    .remember_on_pause(TakeoverMode::SystemProxy);
                self.bump_revision();
                self.log(
                    "core paused by master switch; system proxy restored, paused_takeover=system_proxy remembered",
                );
                Ok(())
            }
            TakeoverMode::None => {
                self.stop_core();
                self.paused_takeover.remember_on_pause(TakeoverMode::None);
                self.bump_revision();
                self.log("core paused by master switch; no takeover active (dual stays dual)");
                Ok(())
            }
        }
    }

    /// Master-switch resume: restore core health first, then re-apply the
    /// remembered takeover in one step. If re-enabling that takeover fails,
    /// stay in the healthy core-ready state and surface a warning string.
    fn resume_core_with_memory(&mut self) -> Result<Option<String>, (&'static str, String)> {
        if !(self.core_running && self.healthy) {
            let slot = self.manifest.last_known_good.clone();
            match self.spawn_and_probe(&slot) {
                Ok(info) => {
                    self.mark_healthy(&slot, &info);
                    self.slot = slot.clone();
                    self.update_manifest_slot(&slot, true, &info);
                    self.core_paused = false;
                    self.bump_revision();
                    self.log(format!("core resumed on {slot} in {} ms", info.probe_ms));
                }
                Err(failure) => return Err(("PROBE_FAILED", failure.reason)),
            }
        }
        self.core_paused = false;
        let Some(remembered) = self.paused_takeover.take_for_resume() else {
            self.log("core resumed; no paused takeover memory");
            return Ok(None);
        };
        match remembered {
            TakeoverMode::SystemProxy => {
                let endpoint = format!("127.0.0.1:{}", self.effective_mixed_port());
                match sysproxy_guard::enable_system_proxy(
                    &self.paths.sysproxy_receipt,
                    &endpoint,
                    self.effective_mixed_port(),
                ) {
                    Ok(_) => {
                        self.bump_revision();
                        self.log(format!(
                            "core resumed; remembered system proxy restored -> {endpoint}"
                        ));
                        Ok(None)
                    }
                    Err(err) => {
                        let message = format!(
                            weir_text!(
                                "核心已恢复，但系统代理未能自动恢复：{}。已停留在核心就绪状态。",
                                "Core resumed, but the system proxy could not be restored automatically: {}. Staying in core-ready state."
                            ),
                            sanitize_text(&err)
                        );
                        self.log(format!(
                            "auto-resume system proxy failed: {}",
                            sanitize_text(&err)
                        ));
                        self.bump_revision();
                        Ok(Some(sanitize_text(&message)))
                    }
                }
            }
            TakeoverMode::Tun => match self.enable_tun() {
                Ok(()) => {
                    self.bump_revision();
                    self.log("core resumed; remembered TUN restored one-click");
                    Ok(None)
                }
                Err(err) => {
                    if !(self.core_running && self.healthy) {
                        self.restart_normal_core();
                    }
                    let core_ready = self.core_running && self.healthy;
                    let suffix = if core_ready {
                        weir_text!("已停留在核心就绪状态。", "Staying in core-ready state.")
                    } else {
                        weir_text!(
                            "核心正在恢复，请稍候重试。",
                            "Core is recovering; retry shortly."
                        )
                    };
                    let message = format!(
                        weir_text!(
                            "核心已恢复，但虚拟网卡未能自动恢复：{}。{suffix}",
                            "Core resumed, but the virtual adapter could not be restored automatically: {}. {suffix}"
                        ),
                        sanitize_text(&err.message),
                        suffix = suffix
                    );
                    self.log(format!(
                        "auto-resume TUN failed code={} message={} core_ready={core_ready}",
                        err.code,
                        sanitize_text(&err.message)
                    ));
                    self.bump_revision();
                    Ok(Some(sanitize_text(&message)))
                }
            },
            TakeoverMode::None => Ok(None),
        }
    }

    fn set_tun_enabled(&mut self, enabled: bool) -> Result<(), TunError> {
        self.delay_runner.cancel_active();
        record_trajectory_event(
            "tun_switch",
            if enabled {
                "tun enable requested"
            } else {
                "tun disable requested"
            },
        );
        if enabled == self.tun_enabled {
            if enabled {
                self.paused_takeover.clear();
            } else if self.paused_takeover.remembered() == Some(TakeoverMode::Tun) {
                self.paused_takeover.clear();
                self.log("paused TUN memory cleared by explicit disable");
            }
            return Ok(());
        }
        if enabled {
            let system_proxy_enabled = sysproxy_guard::snapshot_for_port(
                &self.paths.sysproxy_receipt,
                self.sysproxy_recovered,
                Some(self.effective_mixed_port()),
            )
            .owned_by_weir;
            if let Err(conflict) = crate::takeover::guard_enable_tun(system_proxy_enabled) {
                return Err(TunError::new(conflict.code(), conflict.message()));
            }
            let was_paused = self.paused_takeover.remembered().is_some();
            if !(self.core_running && self.healthy) {
                if was_paused {
                    self.resume_core_for_explicit_takeover().map_err(|reason| {
                        TunError::new(
                            "TUN_START_FAILED",
                            format!(
                                weir_text!("后台核心恢复失败：{}", "Core recovery failed: {}"),
                                sanitize_text(&reason)
                            ),
                        )
                    })?;
                    self.paused_takeover.clear();
                    self.bump_revision();
                } else {
                    return Err(TunError::new(
                        "TUN_START_FAILED",
                        weir_text!(
                            "后台核心尚未就绪，无法开启虚拟网卡",
                            "Core is not ready yet; cannot enable the virtual adapter"
                        ),
                    ));
                }
            }
            let result = self.enable_tun();
            crate::net_conflict::invalidate_external_tun_cache();
            record_trajectory_event(
                "tun_switch",
                if result.is_ok() {
                    "tun enabled"
                } else {
                    "tun enable failed"
                },
            );
            if result.is_ok() {
                self.paused_takeover.clear();
            }
            result
        } else {
            let result = self.disable_tun();
            crate::net_conflict::invalidate_external_tun_cache();
            record_trajectory_event(
                "tun_switch",
                if result.is_ok() {
                    "tun disabled"
                } else {
                    "tun disable failed"
                },
            );
            if result.is_ok() {
                self.paused_takeover.clear();
            }
            result
        }
    }

    fn guard_tun_service_for_enable(
        &mut self,
        scm: tun::ScmState,
        alignment: &tun::ServiceAlignment,
    ) -> Result<(), TunError> {
        self.tun_installed = scm.installed;
        self.tun_service_running = scm.running;
        self.apply_tun_alignment(alignment);
        if !scm.installed {
            return Err(TunError::new(
                "TUN_SERVICE_NOT_INSTALLED",
                weir_text!(
                    "Weir TUN 服务尚未安装；请在“设置 → 虚拟网卡（TUN）服务”中安装（需要管理员授权）",
                    "Weir TUN service is not installed; install it in Settings → Virtual adapter (TUN) service (administrator authorization required)"
                ),
            ));
        }
        if !scm.running {
            return Err(TunError::new(
                "TUN_SERVICE_UNAVAILABLE",
                weir_text!(
                    "Weir TUN 服务未运行；请重新安装或启动服务",
                    "Weir TUN service is not running; reinstall or start the service"
                ),
            ));
        }
        if let Some(err) = tun_service_upgrade_error(alignment) {
            return Err(err);
        }
        Ok(())
    }

    fn ignore_external_tun_conflict_setting(home: &std::path::Path) -> bool {
        crate::settings::read_map_or_empty(home)
            .get("ignore_external_tun_conflict")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    }

    fn external_tun_conflict_gate(
        adapters: &[String],
        ignore_external_tun_conflict: bool,
    ) -> Result<(), TunError> {
        if ignore_external_tun_conflict || adapters.is_empty() {
            return Ok(());
        }
        Err(TunError::new(
            "EXTERNAL_TUN_ACTIVE",
            crate::net_conflict::external_tun_conflict_message(adapters),
        ))
    }

    fn enable_tun(&mut self) -> Result<(), TunError> {
        // Strict mutual exclusion: the system proxy must be turned off first.
        let system_proxy_enabled = sysproxy_guard::snapshot_for_port(
            &self.paths.sysproxy_receipt,
            self.sysproxy_recovered,
            Some(self.effective_mixed_port()),
        )
        .owned_by_weir;
        if let Err(conflict) = crate::takeover::guard_enable_tun(system_proxy_enabled) {
            return Err(TunError::new(conflict.code(), conflict.message()));
        }
        if let Ok(ownership) = sysproxy_guard::probe_ownership(self.effective_mixed_port())
            && ownership.external_active
        {
            return Err(TunError::new(
                "EXTERNAL_PROXY_ACTIVE",
                crate::sysproxy_owner::external_proxy_conflict_message(
                    &ownership.external_endpoints,
                ),
            ));
        }
        let ignore_external_tun_conflict =
            Self::ignore_external_tun_conflict_setting(&self.paths.home);
        if ignore_external_tun_conflict {
            self.log("external TUN conflict check bypassed by settings.json coexist preference");
        }
        match crate::net_conflict::scan_external_tun() {
            Ok(adapters) => {
                Self::external_tun_conflict_gate(&adapters, ignore_external_tun_conflict)?;
            }
            Err(err) => self.log(format!(
                "external TUN adapter scan unavailable: {}",
                sanitize_text(&err)
            )),
        }
        let scm = tun::scm_state();
        let alignment = tun::probe_alignment(scm.installed, scm.running);
        self.guard_tun_service_for_enable(scm, &alignment)?;
        tun::ensure_bundled_tun_components()?;
        let (ready, detail) = tun::wintun_self_check(&self.slot_bin_path());
        self.tun_wintun_ready = ready;
        self.tun_wintun_detail = detail.clone();
        if !ready {
            return Err(TunError::new("TUN_WINTUN_UNAVAILABLE", detail));
        }
        if !(self.core_running && self.healthy) {
            return Err(TunError::new(
                "TUN_START_FAILED",
                weir_text!(
                    "后台核心尚未就绪，无法开启虚拟网卡",
                    "Core is not ready yet; cannot enable the virtual adapter"
                ),
            ));
        }
        if let Err(err) = tun::service_protocol() {
            if tun::is_service_upgrade_required_error(&err) {
                self.mark_tun_service_upgrade_required("service upgrade required");
                return Err(err);
            }
            return Err(TunError::new("TUN_SERVICE_UNAVAILABLE", err.message));
        }
        tun::ensure_owner_token(&self.paths)?;
        // Preflight + write the TUN-enabled effective config before touching the live core.
        self.apply_composed_config(true)?;
        // The ProgramData cores directory is ACL-hardened for the service only;
        // a non-elevated client must not stat into it. The service validates
        // the approved core path itself and reports a clear error if missing.
        let core_path = tun::installed_core_path();
        let yaml = match fs::read_to_string(&self.paths.effective_config) {
            Ok(text) => text,
            Err(err) => {
                let _ = self.apply_composed_config(false);
                return Err(TunError::new(
                    "TUN_START_FAILED",
                    format!(
                        weir_text!(
                            "无法读取合成配置: {err}",
                            "Cannot read the composed config: {err}"
                        ),
                        err = err
                    ),
                ));
            }
        };
        let slot = self.slot.clone();
        self.stop_core();
        let core_path_text = core_path.to_string_lossy().to_string();
        if let Err(err) = tun::start_clash(&self.paths, &yaml, &core_path_text) {
            let upgrade_required = tun::is_service_upgrade_required_error(&err);
            self.log(format!(
                "tun start via service failed: {} ({})",
                err.message, err.code
            ));
            self.tun_last_error = err.message.clone();
            if upgrade_required {
                self.mark_tun_service_upgrade_required("service upgrade required");
            }
            let _ = self.apply_composed_config(false);
            self.restart_normal_core();
            self.flush_dns_cache_best_effort("TUN start failure");
            if upgrade_required {
                return Err(err);
            }
            return Err(TunError::new("TUN_START_FAILED", err.message));
        }
        match self.probe_existing_core() {
            Ok(info) => {
                self.tun_enabled = true;
                self.tun_active_owner = true;
                self.tun_core_pid = tun::query_service_status(&self.paths)
                    .ok()
                    .and_then(|status| status.core_pid);
                self.tun_last_error.clear();
                self.mark_healthy(&slot, &info);
                self.warn_on_empty_rule_providers(&yaml);
                self.log(format!(
                    "tun enabled via weir_tun_service version={} probe_ms={}",
                    info.version, info.probe_ms
                ));
                Ok(())
            }
            Err(failure) => {
                let _ = tun::stop_clash(&self.paths);
                std::thread::sleep(Duration::from_millis(500));
                self.flush_dns_cache_best_effort("TUN start failure cleanup");
                self.tun_last_error = failure.reason.clone();
                self.log(format!(
                    "tun core failed probe after {} ms: {}",
                    failure.probe_ms, failure.reason
                ));
                let _ = self.apply_composed_config(false);
                self.restart_normal_core();
                Err(TunError::new(
                    "TUN_START_FAILED",
                    format!(
                        weir_text!(
                            "TUN 内核健康探测失败：{}",
                            "TUN core health probe failed: {}"
                        ),
                        failure.reason
                    ),
                ))
            }
        }
    }

    fn disable_tun(&mut self) -> Result<(), TunError> {
        #[cfg(test)]
        if let Some(hook) = self.tun_disable_hook.as_mut() {
            return hook();
        }
        let scm = tun::scm_state();
        self.tun_installed = scm.installed;
        self.tun_service_running = scm.running;
        if let Err(err) = tun::stop_clash(&self.paths) {
            self.tun_last_error = err.message.clone();
            self.log(format!("tun stop failed: {} ({})", err.message, err.code));
            return Err(TunError::new("TUN_STOP_FAILED", err.message));
        }
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            let status = tun::query_service_status(&self.paths).ok();
            let inactive = status
                .as_ref()
                .is_some_and(|status| !status.is_active && status.core_pid.is_none());
            let api_down = mihomo_api::get_version(
                self.runtime.api_port,
                &self.runtime.secret,
                Duration::from_millis(200),
            )
            .is_err();
            if inactive && api_down {
                break;
            }
            if Instant::now() >= deadline {
                self.tun_last_error = weir_text!(
                    "TUN 服务内核未在 8 秒内退出",
                    "TUN service core did not exit within 8 seconds"
                )
                .to_string();
                return Err(TunError::new(
                    "TUN_STOP_FAILED",
                    self.tun_last_error.clone(),
                ));
            }
            std::thread::sleep(Duration::from_millis(150));
        }
        self.tun_enabled = false;
        self.tun_active_owner = false;
        self.tun_core_pid = None;
        self.tun_last_error.clear();
        self.flush_dns_cache_best_effort("TUN disable");
        if let Err(err) = self.apply_composed_config(false) {
            self.log(format!(
                "tun disabled but config compose failed: {}",
                err.message
            ));
            return Err(err);
        }
        self.restart_normal_core();
        if self.core_running && self.healthy {
            self.log("tun disabled; L1 core resumed on normal privileges");
            Ok(())
        } else {
            Err(TunError::new(
                "TUN_STOP_FAILED",
                weir_text!(
                    "TUN 已关闭，但普通权限后台内核重启失败；请检查配置或重启 Weir",
                    "TUN is off, but the normal-privilege core failed to restart; check the config or restart Weir"
                ),
            ))
        }
    }

    fn slot_bin_path(&self) -> std::path::PathBuf {
        if self.paths.slot_binary_resolved(&self.slot).exists() {
            self.paths.slot_binary_resolved(&self.slot)
        } else {
            self.paths.slot_binary_resolved(&self.last_known_good)
        }
    }

    fn bump_revision(&mut self) {
        self.revision = self.revision.saturating_add(1);
    }

    fn agent_control(&self) -> AgentControl {
        let path = self.paths.home.join("settings.json");
        fs::read(path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .and_then(|value| {
                value
                    .get("agent_control")
                    .and_then(Value::as_str)
                    .map(AgentControl::parse)
            })
            .unwrap_or_default()
    }

    fn refresh_sysproxy_for_port_change(&mut self, new_port: u16) {
        let endpoint = format!("127.0.0.1:{new_port}");
        match sysproxy_guard::refresh_owned_endpoint(
            &self.paths.sysproxy_receipt,
            &endpoint,
            new_port,
        ) {
            Ok(true) => self.log(format!("system proxy receipt refreshed -> {endpoint}")),
            Ok(false) => {}
            Err(err) => self.log(format!("system proxy receipt refresh failed: {err}")),
        }
    }

    fn repick_runtime_ports_if_occupied(&mut self) -> Result<(), ProbeFailure> {
        #[cfg(target_os = "windows")]
        let api_busy = matches!(
            mihomo_api::tcp_listener_owner(self.runtime.api_port),
            Ok(Some(_))
        );
        #[cfg(not(target_os = "windows"))]
        let api_busy = false;
        let mixed_busy = TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], self.effective_mixed_port)),
            Duration::from_millis(120),
        )
        .is_ok();
        let requested = requested_mixed_port(&self.paths);
        let requested_changed = requested != self.preferred_mixed_port;
        let has_conflict = self.mixed_port_conflict.is_some();
        if !api_busy && !mixed_busy && !requested_changed && !has_conflict {
            return Ok(());
        }
        let fail = |reason: String| ProbeFailure {
            reason,
            probe_ms: 0,
            attempts: 0,
        };
        let api_port = if api_busy || self.runtime.api_port == 0 {
            pick_free_port().map_err(fail)?
        } else {
            self.runtime.api_port
        };
        let selection = select_mixed_port(requested, api_port).map_err(fail)?;
        let old_port = self.effective_mixed_port;
        if old_port != selection.port {
            self.refresh_sysproxy_for_port_change(selection.port);
        }
        self.runtime.mixed_port = selection.port;
        self.runtime.api_port = api_port;
        self.effective_mixed_port = selection.port;
        self.mixed_port_fallback = selection.fallback;
        self.preferred_mixed_port = selection.preferred;
        self.mixed_port_conflict = selection.conflict;
        save_runtime_config(&self.paths, &self.runtime).map_err(fail)?;
        if let Some(conflict) = selection.conflict {
            self.log(format!(
                "requested mixed port {conflict} is occupied; using fallback {}",
                selection.port
            ));
        } else {
            self.log(format!(
                "runtime ports selected mixed={} api={} fallback={}",
                selection.port, api_port, selection.fallback
            ));
        }
        self.last_override_hash = None;
        self.last_profile_hash = None;
        self.last_override_stamp = None;
        self.last_profile_stamp = None;
        let _ = self.revalidate_config_with_mode(true, false);
        self.collector = None;
        let profile_path = self
            .paths
            .active_profile()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        self.collector = Some(DataPlaneCollector::start(
            self.runtime.api_port,
            self.runtime.secret.clone(),
            profile_path,
        ));
        Ok(())
    }

    fn spawn_and_probe(&mut self, slot: &str) -> Result<ProbeInfo, ProbeFailure> {
        let bin = self.paths.slot_binary_resolved(slot);
        if !bin.exists() {
            return Err(ProbeFailure {
                reason: format!("core binary missing at {}", bin.display()),
                probe_ms: 0,
                attempts: 0,
            });
        }
        self.stop_core();
        self.repick_runtime_ports_if_occupied()?;
        bound_log_file(&self.paths.mihomo_log, MIHOMO_LOG_MAX_BYTES, LOG_KEEP_FILES);
        let mut cmd = Command::new(&bin);
        cmd.arg("-d")
            .arg(&self.paths.run)
            .arg("-f")
            .arg(&self.paths.effective_config)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let go_env = apply_core_go_runtime_env(&mut cmd);
        if !go_env.is_empty() {
            let summary = go_env
                .iter()
                .map(|(key, value)| format!("{key}={}", value.to_string_lossy()))
                .collect::<Vec<_>>()
                .join(" ");
            self.log(format!("core go runtime environment overrides: {summary}"));
        }
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(err) => {
                return Err(ProbeFailure {
                    reason: format!("spawn failed: {err}"),
                    probe_ms: 0,
                    attempts: 0,
                });
            }
        };
        if let Some(stdout) = child.stdout.take() {
            spawn_mihomo_log_reader(stdout, self.paths.mihomo_log.clone());
        }
        if let Some(stderr) = child.stderr.take() {
            spawn_mihomo_log_reader(stderr, self.paths.mihomo_log.clone());
        }
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::io::AsRawHandle as _;
            if self.child_job.is_none() {
                self.child_job = child_job::create_kill_on_close();
                if self.child_job.is_none() {
                    self.log(
                        "warning: could not create child job object; force-kill may orphan core",
                    );
                }
            }
            if let Some(job) = self.child_job
                && !child_job::assign(job, child.as_raw_handle().cast())
            {
                self.log("warning: could not assign core to kill-on-close job object");
            }
        }
        let probe = self.probe_child(&mut child);
        match probe {
            Ok(info) => {
                self.child = Some(child);
                Ok(info)
            }
            Err(failure) => {
                let _ = child.kill();
                let _ = child.wait();
                Err(failure)
            }
        }
    }

    #[allow(unused_assignments)]
    fn probe_child(&self, child: &mut Child) -> Result<ProbeInfo, ProbeFailure> {
        let started = Instant::now();
        let mut attempts = 0u32;
        let mut last_error = String::new();
        loop {
            if let Ok(Some(status)) = child.try_wait() {
                return Err(ProbeFailure {
                    reason: format!("core exited before healthy: {status}"),
                    probe_ms: started.elapsed().as_millis() as u64,
                    attempts,
                });
            }
            attempts += 1;
            let tcp_ok = TcpStream::connect_timeout(
                &std::net::SocketAddr::from(([127, 0, 0, 1], self.effective_mixed_port())),
                Duration::from_millis(150),
            )
            .is_ok();
            let mut api_owned_by_child = true;
            #[cfg(target_os = "windows")]
            {
                match mihomo_api::tcp_listener_owner(self.runtime.api_port) {
                    Ok(Some(owner)) if owner == child.id() => {}
                    Ok(Some(owner)) => {
                        return Err(ProbeFailure {
                            reason: format!(
                                "API port {} is owned by unexpected process pid={owner}",
                                self.runtime.api_port
                            ),
                            probe_ms: started.elapsed().as_millis() as u64,
                            attempts,
                        });
                    }
                    Ok(None) => {
                        last_error = format!(
                            "API port {} is not yet owned by the spawned core",
                            self.runtime.api_port
                        );
                        api_owned_by_child = false;
                    }
                    Err(err) => {
                        last_error = format!("cannot verify API port ownership: {err}");
                        api_owned_by_child = false;
                    }
                }
            }
            if api_owned_by_child {
                let version = mihomo_api::get_version(
                    self.runtime.api_port,
                    &self.runtime.secret,
                    Duration::from_millis(350),
                );
                match version {
                    Ok(json) => {
                        let meta = json.get("meta").and_then(Value::as_bool).unwrap_or(false);
                        if tcp_ok && meta {
                            return Ok(ProbeInfo {
                                version: json
                                    .get("version")
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .to_string(),
                                meta,
                                probe_ms: started.elapsed().as_millis() as u64,
                                attempts,
                            });
                        }
                        if tcp_ok && !meta {
                            last_error = "version endpoint did not report meta=true".to_string();
                        } else {
                            last_error =
                                "api port reachable but mixed port not accepting".to_string();
                        }
                    }
                    Err(err) => {
                        last_error = if tcp_ok {
                            format!("mixed port ready; API not ready: {err}")
                        } else {
                            format!("ports not ready: {err}")
                        };
                    }
                }
            }
            let elapsed = started.elapsed();
            if elapsed >= HEALTH_PROBE_LIMIT {
                let reason = if last_error.is_empty() {
                    "health probe timed out".to_string()
                } else {
                    last_error.clone()
                };
                return Err(ProbeFailure {
                    reason: format!("{} after {} attempts", reason, attempts),
                    probe_ms: elapsed.as_millis() as u64,
                    attempts,
                });
            }
            let remaining = HEALTH_PROBE_LIMIT.saturating_sub(elapsed);
            std::thread::sleep(PROBE_INTERVAL.min(remaining));
        }
    }

    fn mark_healthy(&mut self, slot: &str, info: &ProbeInfo) {
        self.core_running = true;
        self.healthy = true;
        self.core_paused = false;
        self.standby_core_pending_at = None;
        self.meta = info.meta;
        self.version = info.version.clone();
        self.slot = slot.to_string();
        self.core_restart_attempts = 0;
        self.next_core_restart_at = None;
        self.core_watchdog_failed = false;
        self.sync_global_selector_for_stage("core healthy");
    }

    fn update_manifest_slot(&mut self, slot: &str, healthy: bool, info: &ProbeInfo) {
        let entry = self
            .manifest
            .slots
            .entry(slot.to_string())
            .or_insert_with(|| SlotInfo {
                installed_at: now(),
                ..Default::default()
            });
        entry.version = info.version.clone();
        entry.meta = info.meta;
        entry.healthy = healthy;
    }

    fn switch_slot(&mut self, candidate: &str) -> Result<(), String> {
        if !self.paths.slot_binary_resolved(candidate).exists() {
            return Err(format!("candidate binary missing: {}", candidate));
        }
        if self.paused_takeover.clear().is_some() {
            self.log("paused takeover memory cleared by explicit slot switch");
        }
        if self.sysproxy_receipt_owned() {
            let _ = sysproxy_guard::restore_from_receipt_for_port(
                &self.paths.sysproxy_receipt,
                Some(self.effective_mixed_port()),
            );
            self.log("system proxy restored before slot switch");
        }
        let previous_lkg = self.last_known_good.clone();
        self.log(format!(
            "slot upgrade probe started: active={} candidate={} limit={}s",
            self.slot,
            candidate,
            HEALTH_PROBE_LIMIT.as_secs()
        ));
        self.stop_core();
        match self.spawn_and_probe(candidate) {
            Ok(info) => {
                self.mark_healthy(candidate, &info);
                self.last_known_good = candidate.to_string();
                self.update_manifest_slot(candidate, true, &info);
                self.manifest.active_slot = candidate.to_string();
                self.manifest.last_known_good = candidate.to_string();
                let _ = self.manifest.save(&self.paths.manifest);
                self.last_failover = None;
                self.log(format!(
                    "slot {} healthy in {} ms; promoted to last-known-good",
                    candidate, info.probe_ms
                ));
                Ok(())
            }
            Err(failure) => {
                self.log(format!(
                    "slot {} failed 10s health probe after {} ms / {} attempts: {} — rolling back to {}",
                    candidate, failure.probe_ms, failure.attempts, failure.reason, previous_lkg
                ));
                self.manifest
                    .slots
                    .entry(candidate.to_string())
                    .or_insert_with(|| SlotInfo {
                        installed_at: now(),
                        ..Default::default()
                    })
                    .healthy = false;
                self.slot = previous_lkg.clone();
                let failover = FailoverSnapshot {
                    at: now(),
                    from_slot: candidate.to_string(),
                    to_slot: previous_lkg.clone(),
                    reason: failure.reason.clone(),
                    probe_ms: failure.probe_ms,
                    attempts: failure.attempts,
                };
                match self.spawn_and_probe(&previous_lkg) {
                    Ok(info) => {
                        self.mark_healthy(&previous_lkg, &info);
                        self.update_manifest_slot(&previous_lkg, true, &info);
                        self.manifest.active_slot = previous_lkg.clone();
                        self.manifest.last_known_good = previous_lkg.clone();
                        let _ = self.manifest.save(&self.paths.manifest);
                        self.log(format!(
                            "rollback complete: slot {} healthy in {} ms",
                            previous_lkg, info.probe_ms
                        ));
                    }
                    Err(second) => {
                        self.log(format!(
                            "rollback slot {} also failed: {}",
                            previous_lkg, second.reason
                        ));
                    }
                }
                self.last_failover = Some(failover);
                Ok(())
            }
        }
    }

    fn sysproxy_receipt_owned(&self) -> bool {
        sysproxy_guard::read_receipt(&self.paths.sysproxy_receipt)
            .map(|r| r.owned)
            .unwrap_or(false)
    }

    fn stop_core(&mut self) {
        self.delay_runner.cancel_active();
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.core_running = false;
        self.healthy = false;
    }

    fn apply_tun_alignment(&mut self, alignment: &tun::ServiceAlignment) {
        let next_version = if self.tun_installed {
            if alignment.installed_version.is_empty() {
                format!("weir-tun-service-ipc v{}", tun::BUNDLED_TUN_SERVICE_VERSION)
            } else {
                alignment.installed_version.clone()
            }
        } else {
            String::new()
        };
        let changed = self.tun_service_version != next_version
            || self.tun_service_epoch != alignment.epoch
            || self.tun_service_upgrade_required != alignment.upgrade_required
            || self.tun_service_alignment != alignment.detail;
        self.tun_service_version = next_version;
        self.tun_service_epoch = alignment.epoch;
        self.tun_service_upgrade_required = alignment.upgrade_required;
        self.tun_service_alignment = alignment.detail.clone();
        if changed {
            self.bump_revision();
        }
        if alignment.upgrade_required {
            self.log(format!(
                "tun service upgrade required: {}",
                sanitize_text(&alignment.detail)
            ));
        }
    }

    fn mark_tun_service_upgrade_required(&mut self, detail: &str) {
        let next_detail = if detail.trim().is_empty() {
            self.tun_service_alignment.clone()
        } else {
            detail.to_string()
        };
        if !self.tun_service_upgrade_required || self.tun_service_alignment != next_detail {
            self.tun_service_upgrade_required = true;
            self.tun_service_alignment = next_detail;
            self.bump_revision();
        }
    }

    fn refresh_tun_alignment(&mut self) {
        let alignment = tun::probe_alignment(self.tun_installed, self.tun_service_running);
        self.apply_tun_alignment(&alignment);
    }

    fn clear_tun_runtime_state(&mut self) {
        self.tun_enabled = false;
        self.tun_active_owner = false;
        self.tun_core_pid = None;
        tun::clear_session(&self.paths);
    }

    fn prepare_tun_service_update(&mut self) -> Result<(), TunError> {
        if self.tun_enabled {
            self.set_tun_enabled(false)?;
            self.clear_tun_runtime_state();
            self.bump_revision();
            self.log("TUN disabled before service update");
        }
        Ok(())
    }

    fn maybe_auto_refresh_subscription(&mut self) {
        if self.subscriptions.is_busy() {
            return;
        }
        let proxy = self.subscription_proxy();
        if let Some(entry_id) = self.subscriptions.start_auto_refresh(proxy) {
            self.log(format!("subscription auto refresh started id={entry_id}"));
        }
    }

    fn harvest_worker_events(&mut self) {
        loop {
            match self.worker_rx.try_recv() {
                Ok(WorkerEvent::ProfilePrepared { job, result }) => {
                    self.profile_apply_inflight = false;
                    self.finish_profile_job(*job, result);
                }
                Ok(WorkerEvent::ConfigPrepared { kind, result }) => {
                    self.config_apply_inflight = false;
                    self.finish_config_job(kind, result);
                }
                Ok(WorkerEvent::TunFinished { kind, result }) => {
                    self.tun_job_inflight = false;
                    self.finish_tun_job(kind, result);
                }
                Err(TryRecvError::Empty) | Err(TryRecvError::Disconnected) => break,
            }
        }
    }

    fn spawn_profile_worker(&mut self, job: ProfileJob, yaml: String) {
        if self.apply_inflight() {
            self.fail_profile_job(
                job,
                "another profile or config apply is running".to_string(),
            );
            return;
        }
        let paths = self.paths.clone();
        let slot_bin = self.slot_bin_path();
        let cfg = self.pipeline_config(false);
        let tx = self.worker_tx.clone();
        let worker_job = job.clone();
        let spawned = std::thread::Builder::new()
            .name("weir-profile-preflight".into())
            .spawn(move || {
                let result = prepare_profile_text_result(&paths, &slot_bin, &yaml, &cfg);
                let _ = tx.send(WorkerEvent::ProfilePrepared {
                    job: Box::new(worker_job),
                    result,
                });
            });
        match spawned {
            Ok(_) => self.profile_apply_inflight = true,
            Err(err) => self.fail_profile_job(job, format!("cannot start profile worker: {err}")),
        }
    }

    fn spawn_active_config_worker(&mut self, kind: ConfigJobKind) {
        if self.apply_inflight() {
            return;
        }
        let paths = self.paths.clone();
        let slot_bin = self.slot_bin_path();
        let cfg = self.pipeline_config(false);
        let tx = self.worker_tx.clone();
        let spawned = std::thread::Builder::new()
            .name("weir-config-preflight".into())
            .spawn(move || {
                let override_path = paths.active_override();
                let result = prepare_active_config(&paths, &slot_bin, &override_path, &cfg);
                let _ = tx.send(WorkerEvent::ConfigPrepared { kind, result });
            });
        match spawned {
            Ok(_) => self.config_apply_inflight = true,
            Err(err) => self.log(format!("cannot start config worker: {err}")),
        }
    }

    fn preflight_rejected_message(issue: &ConfigIssueSnapshot) -> String {
        format!(
            weir_text!(
                "mihomo -t 预检未通过：{}；已保留上一份可用配置",
                "mihomo -t preflight failed: {}; the last-good profile was kept"
            ),
            sanitize_text(&issue.summary)
        )
    }

    fn fail_profile_job(&mut self, job: ProfileJob, err: String) {
        match job {
            ProfileJob::Subscription {
                job: pending_job, ..
            } => {
                self.subscriptions
                    .record_failure(Some(&pending_job), err.clone());
                self.log(format!(
                    "subscription apply failed id={} reason={}",
                    pending_job.id,
                    sanitize_text(&err)
                ));
            }
            ProfileJob::LocalImport { .. } | ProfileJob::LocalNodes { .. } => {
                self.subscriptions.note_error(err.clone());
                self.log(format!(
                    "local subscription rejected: {}",
                    sanitize_text(&err)
                ));
            }
            ProfileJob::Select { id, .. } => {
                self.subscriptions.note_error(err.clone());
                self.log(format!(
                    "subscription switch failed id={id}: {}",
                    sanitize_text(&err)
                ));
            }
            ProfileJob::DeleteCommit {
                id,
                plan,
                tun_was_enabled,
                ..
            } => {
                self.subscriptions.note_error(err.clone());
                self.log(format!(
                    "subscription delete fallback failed id={id}: {}; store preserved",
                    sanitize_text(&err)
                ));
                if tun_was_enabled && let Err(restore) = self.set_tun_enabled(true) {
                    self.log(format!(
                        "TUN re-enable after failed subscription delete rollback failed: {}",
                        sanitize_text(&restore.message)
                    ));
                }
                let _ = plan;
            }
        }
    }

    fn finish_profile_job(
        &mut self,
        job: ProfileJob,
        result: Result<PreparedConfig, ConfigIssueSnapshot>,
    ) {
        let empty_before =
            !(self.core_running && self.healthy) && self.paths.active_profile().is_none();
        if let ProfileJob::Subscription {
            job: pending_job,
            fetched,
            affects_active: false,
        } = &job
        {
            match result {
                Ok(_) => {
                    let skipped = fetched.cleaned.skipped_count();
                    let total = fetched.cleaned.total_proxies;
                    let id = pending_job.id.clone();
                    let name_hint = pending_job.name_hint.clone();
                    let fetched_owned = fetched.clone();
                    let pending_owned = pending_job.clone();
                    if let Err(err) = self
                        .subscriptions
                        .commit_success(&pending_owned, fetched_owned)
                    {
                        self.subscriptions
                            .note_error(format!("cannot persist subscription: {err}"));
                        self.log(format!(
                            "subscription persist failed id={} error={}",
                            id,
                            sanitize_text(&err)
                        ));
                        return;
                    }
                    self.bump_revision();
                    self.log(format!(
                        "subscription applied id={} name={} nodes={} skipped={} active=false",
                        id,
                        sanitize_name(&name_hint),
                        total,
                        skipped
                    ));
                }
                Err(issue) => {
                    let err = Self::preflight_rejected_message(&issue);
                    self.fail_profile_job(job, err);
                }
            }
            return;
        }
        let composed = match result {
            Ok(composed) => composed,
            Err(issue) => {
                let err = Self::preflight_rejected_message(&issue);
                self.fail_profile_job(job, err);
                return;
            }
        };
        let composed_text = composed.text;
        let composed_mixed_port = composed.mixed_port;
        let yaml = match &job {
            ProfileJob::Subscription { fetched, .. } => fetched.cleaned.yaml.clone(),
            ProfileJob::LocalImport { cleaned, .. } | ProfileJob::LocalNodes { cleaned, .. } => {
                cleaned.yaml.clone()
            }
            ProfileJob::Select { yaml, .. } | ProfileJob::DeleteCommit { yaml, .. } => yaml.clone(),
        };
        let profile_path = self.paths.profile_yaml.clone();
        let previous = fs::read(&profile_path).ok();
        let previous_effective_bytes = fs::read(&self.paths.effective_config).ok();
        let previous_last_good = fs::read(&self.paths.last_good_config).ok();
        let stage_profile = |bytes: &[u8], message: &str| -> Result<(), String> {
            if let Err(err) = write_private_bytes_atomic(&profile_path, bytes) {
                return Err(format!("{}{}", message, err));
            }
            Ok(())
        };
        let stage_error = weir_text!(
            "无法替换配置文件：{}",
            "Cannot replace the profile file: {}"
        );
        if let Err(message) = stage_profile(yaml.as_bytes(), stage_error) {
            self.fail_profile_job(job, message);
            return;
        }
        let active_override = self.paths.active_override();
        let override_stamp = file_stamp(&active_override);
        self.last_override_hash = fs::read(&active_override)
            .ok()
            .map(|bytes| hash_bytes(&bytes));
        self.last_override_stamp = if self.last_override_hash.is_some() {
            override_stamp
        } else {
            None
        };
        let profile_stamp = file_stamp(&profile_path);
        self.last_profile_hash = fs::read(&profile_path).ok().map(|bytes| hash_bytes(&bytes));
        self.last_profile_stamp = if self.last_profile_hash.is_some() {
            profile_stamp
        } else {
            None
        };
        let cfg = self.pipeline_config(self.core_running && self.healthy);
        let outcome = commit_composed_config(&self.paths, &composed_text, &cfg);
        match outcome.issue {
            Some(issue) => {
                let summary = sanitize_text(&issue.summary);
                match previous {
                    Some(bytes) => {
                        let _ = write_private_bytes_atomic(&profile_path, &bytes);
                    }
                    None => {
                        let _ = fs::remove_file(&profile_path);
                    }
                }
                if let Some(bytes) = previous_last_good {
                    let _ = write_private_bytes_atomic(&self.paths.last_good_config, &bytes);
                }
                let _ = crate::tun::protect_private_file(&profile_path);
                let _ = crate::tun::protect_private_file(&self.paths.last_good_config);
                let restored_profile_stamp = file_stamp(&profile_path);
                self.last_profile_hash =
                    fs::read(&profile_path).ok().map(|bytes| hash_bytes(&bytes));
                self.last_profile_stamp = if self.last_profile_hash.is_some() {
                    restored_profile_stamp
                } else {
                    None
                };
                self.config.checked_at = now();
                self.config.duration_ms = outcome.duration_ms.max(1);
                self.config.seq = self.config.seq.saturating_add(1);
                self.config.verified = false;
                self.config.error = Some(issue);
                let err = format!(
                    weir_text!(
                        "热载被内核拒绝：{}；已恢复上一份可用配置",
                        "Hot reload rejected: {}; the previous profile was restored"
                    ),
                    summary
                );
                self.fail_profile_job(job, err);
            }
            None => {
                self.effective_mixed_port = composed_mixed_port.unwrap_or(self.runtime.mixed_port);
                self.config.checked_at = now();
                self.config.duration_ms = outcome.duration_ms.max(1);
                self.config.seq = self.config.seq.saturating_add(1);
                if outcome.hot_reloaded {
                    self.config.reload_count = self.config.reload_count.saturating_add(1);
                }
                self.config.verified = true;
                self.config.error = None;
                self.config.last_good_at = now();
                if self.tun_enabled
                    && self.tun_active_owner
                    && let Err(err) = self.sync_tun_runtime_result()
                {
                    Self::restore_config_file(&profile_path, previous.as_deref());
                    let _ = crate::tun::protect_private_file(&profile_path);
                    Self::restore_config_file(
                        &self.paths.effective_config,
                        previous_effective_bytes.as_deref(),
                    );
                    Self::restore_config_file(
                        &self.paths.last_good_config,
                        previous_last_good.as_deref(),
                    );
                    let restored_profile_stamp = file_stamp(&profile_path);
                    self.last_profile_hash =
                        fs::read(&profile_path).ok().map(|bytes| hash_bytes(&bytes));
                    self.last_profile_stamp = if self.last_profile_hash.is_some() {
                        restored_profile_stamp
                    } else {
                        None
                    };
                    let message = format!(
                        weir_text!(
                            "TUN 运行时同步失败：{}；已恢复上一份可用配置",
                            "TUN runtime sync failed: {}; the previous profile was restored"
                        ),
                        sanitize_text(&err.message)
                    );
                    self.fail_profile_job(job, message);
                    return;
                }
                self.bump_revision();
                if self.delay_runner.cancel_active() {
                    self.log("active delay test cancelled after config reload");
                }
                self.log(format!(
                    "config verified in {} ms (hot_reloaded={})",
                    self.config.duration_ms, outcome.hot_reloaded
                ));
                self.sync_global_selector_for_stage("config reload");
                self.complete_profile_job(job);
                if empty_before && !self.core_paused && !self.tun_enabled && !self.core_running {
                    self.standby_core_pending_at =
                        Some(Instant::now() + Duration::from_millis(350));
                    self.log("first import accepted; standby core start scheduled");
                }
            }
        }
    }

    fn maybe_start_pending_standby_core(&mut self) {
        let Some(due) = self.standby_core_pending_at else {
            return;
        };
        if Instant::now() < due {
            return;
        }
        self.standby_core_pending_at = None;
        if self.core_paused || self.tun_enabled || (self.core_running && self.healthy) {
            return;
        }
        let slot = if self.paths.slot_binary_resolved(&self.slot).exists() {
            self.slot.clone()
        } else {
            self.last_known_good.clone()
        };
        self.log(format!(
            "starting standby core after first import slot={slot}"
        ));
        match self.spawn_and_probe(&slot) {
            Ok(info) => {
                self.mark_healthy(&slot, &info);
                self.slot = slot.clone();
                self.update_manifest_slot(&slot, true, &info);
                self.bump_revision();
                self.log(format!(
                    "standby core ready slot={} probe_ms={}",
                    slot, info.probe_ms
                ));
            }
            Err(failure) => {
                self.log(format!(
                    "standby core start failed slot={} reason={}",
                    slot, failure.reason
                ));
            }
        }
    }

    fn complete_profile_job(&mut self, job: ProfileJob) {
        match job {
            ProfileJob::Subscription { job, fetched, .. } => {
                let skipped = fetched.cleaned.skipped_count();
                let total = fetched.cleaned.total_proxies;
                let id = job.id.clone();
                let name = sanitize_name(&job.name_hint);
                if let Err(err) = self.subscriptions.commit_success(&job, fetched) {
                    self.subscriptions
                        .note_error(format!("cannot persist subscription: {err}"));
                    self.log(format!(
                        "subscription persist failed id={} error={}",
                        id,
                        sanitize_text(&err)
                    ));
                    return;
                }
                self.bump_revision();
                self.log(format!(
                    "subscription applied id={} name={} nodes={} skipped={} active=true",
                    id, name, total, skipped
                ));
            }
            ProfileJob::LocalImport {
                name,
                raw_yaml,
                cleaned,
            } => {
                if let Err(err) = self.subscriptions.commit_local(&name, &raw_yaml, &cleaned) {
                    self.subscriptions
                        .note_error(format!("cannot persist local profile: {err}"));
                    self.log(format!(
                        "local subscription persist failed: {}",
                        sanitize_text(&err)
                    ));
                } else {
                    self.bump_revision();
                    self.log(format!(
                        "local subscription applied nodes={} skipped={}",
                        cleaned.total_proxies,
                        cleaned.skipped_nodes.len()
                    ));
                }
            }
            ProfileJob::LocalNodes {
                name,
                cleaned,
                nodes,
            } => {
                if let Err(err) = self
                    .subscriptions
                    .commit_local_nodes(&name, &cleaned, &nodes)
                {
                    self.subscriptions
                        .note_error(format!("cannot persist local nodes profile: {err}"));
                    self.log(format!(
                        "local nodes persist failed: {}",
                        sanitize_text(&err)
                    ));
                } else {
                    self.bump_revision();
                    self.log(format!(
                        "local nodes applied nodes={} skipped={}",
                        cleaned.total_proxies,
                        cleaned.skipped_nodes.len()
                    ));
                }
            }
            ProfileJob::Select { id, .. } => {
                if let Err(err) = self.subscriptions.commit_select(&id) {
                    self.subscriptions
                        .note_error(format!("cannot persist subscription switch: {err}"));
                    self.log(format!(
                        "subscription switch persist failed id={} error={}",
                        id,
                        sanitize_text(&err)
                    ));
                    return;
                }
                self.bump_revision();
                self.log(format!("subscription switched id={id}"));
            }
            ProfileJob::DeleteCommit { id, plan, .. } => {
                if let Err(err) = self.subscriptions.commit_delete(plan) {
                    self.subscriptions
                        .note_error(format!("cannot persist subscription delete: {err}"));
                    self.log(format!(
                        "subscription delete commit failed id={id} error={}",
                        sanitize_text(&err)
                    ));
                    return;
                }
                self.bump_revision();
                self.log(format!(
                    "subscription deleted id={id} after fallback commit"
                ));
            }
        }
    }

    fn finish_config_job(
        &mut self,
        kind: ConfigJobKind,
        result: Result<PreparedConfig, ConfigIssueSnapshot>,
    ) {
        if kind == ConfigJobKind::AfterDelete && self.tun_enabled {
            self.log("last profile removed while TUN is active; disabling TUN before onboarding");
            match self.set_tun_enabled(false) {
                Ok(()) => {
                    self.clear_tun_runtime_state();
                    self.config.checked_at = now();
                    self.config.verified = true;
                    self.config.error = None;
                    self.config.last_good_at = now();
                    self.bump_revision();
                    self.log("TUN disabled after last profile deletion; onboarding restored");
                }
                Err(err) => {
                    let summary = sanitize_text(&err.message);
                    self.config.checked_at = now();
                    self.config.verified = false;
                    self.config.error = Some(ConfigIssueSnapshot {
                        file: "config.json".to_string(),
                        line: 1,
                        column: 1,
                        summary: summary.clone(),
                        detail: summary.clone(),
                    });
                    self.bump_revision();
                    self.log(format!(
                        "TUN disable after last profile deletion failed: {summary}"
                    ));
                }
            }
            return;
        }
        match result {
            Err(issue) => {
                self.config.checked_at = now();
                self.config.duration_ms = 1;
                self.config.seq = self.config.seq.saturating_add(1);
                self.config.verified = false;
                self.log(format!(
                    "config rejected at {}:{}:{}: {} — previous healthy config stays active",
                    issue.file, issue.line, issue.column, issue.summary
                ));
                self.config.error = Some(issue);
            }
            Ok(prepared) => {
                let previous_effective_bytes = fs::read(&self.paths.effective_config).ok();
                let previous_last_good_bytes = fs::read(&self.paths.last_good_config).ok();
                let cfg = self.pipeline_config(self.core_running && self.healthy);
                let outcome = commit_composed_config(&self.paths, &prepared.text, &cfg);
                self.config.checked_at = now();
                self.config.duration_ms = outcome.duration_ms.max(1);
                self.config.seq = self.config.seq.saturating_add(1);
                match outcome.issue {
                    Some(issue) => {
                        self.config.verified = false;
                        self.log(format!(
                            "config rejected at {}:{}:{}: {} — previous healthy config stays active",
                            issue.file, issue.line, issue.column, issue.summary
                        ));
                        self.config.error = Some(issue);
                    }
                    None => {
                        if outcome.hot_reloaded {
                            self.config.reload_count = self.config.reload_count.saturating_add(1);
                        }
                        self.effective_mixed_port =
                            prepared.mixed_port.unwrap_or(self.runtime.mixed_port);
                        self.config.verified = true;
                        self.config.error = None;
                        self.config.last_good_at = now();
                        self.bump_revision();
                        if self.delay_runner.cancel_active() {
                            self.log("active delay test cancelled after background config reload");
                        }
                        let label = match kind {
                            ConfigJobKind::Watch => "config verified in background",
                            ConfigJobKind::AfterDelete => {
                                "config verified after subscription delete"
                            }
                        };
                        self.log(format!(
                            "{label}: {} ms (hot_reloaded={})",
                            self.config.duration_ms, outcome.hot_reloaded
                        ));
                        if self.tun_enabled
                            && self.tun_active_owner
                            && let Err(err) = self.sync_tun_runtime_result()
                        {
                            Self::restore_config_file(
                                &self.paths.effective_config,
                                previous_effective_bytes.as_deref(),
                            );
                            Self::restore_config_file(
                                &self.paths.last_good_config,
                                previous_last_good_bytes.as_deref(),
                            );
                            self.log(format!(
                                "TUN runtime sync failed after background config reload; restored effective config: {}",
                                sanitize_text(&err.message)
                            ));
                            return;
                        }
                        self.sync_global_selector_for_stage("background config reload");
                    }
                }
            }
        }
    }

    fn finish_tun_job(&mut self, kind: TunJobKind, result: Result<String, TunError>) {
        if kind == TunJobKind::Update {
            self.clear_tun_runtime_state();
        }
        match kind {
            TunJobKind::Install | TunJobKind::Update => match result {
                Ok(detail) => {
                    let scm = tun::scm_state();
                    self.tun_installed = scm.installed;
                    self.tun_service_running = scm.running;
                    let (ready, wd) = tun::wintun_self_check(&self.slot_bin_path());
                    self.tun_wintun_ready = ready;
                    self.tun_wintun_detail = wd;
                    self.tun_last_error.clear();
                    self.refresh_tun_alignment();
                    self.log(format!(
                        "tun service {}: {detail}",
                        if kind == TunJobKind::Update {
                            "updated"
                        } else {
                            "installed"
                        }
                    ));
                    self.bump_revision();
                }
                Err(err) => {
                    if kind == TunJobKind::Update {
                        let scm = tun::scm_state();
                        self.tun_installed = scm.installed;
                        self.tun_service_running = scm.running;
                        self.refresh_tun_alignment();
                    }
                    self.tun_last_error = err.message.clone();
                    self.log(format!(
                        "tun service {} failed: {} ({})",
                        if kind == TunJobKind::Update {
                            "update"
                        } else {
                            "install"
                        },
                        err.message,
                        err.code
                    ));
                    self.bump_revision();
                }
            },
            TunJobKind::Uninstall => match result {
                Ok(detail) => {
                    self.tun_installed = false;
                    self.tun_service_running = false;
                    self.tun_core_pid = None;
                    self.tun_active_owner = false;
                    self.tun_last_error.clear();
                    self.log(format!("tun service uninstalled: {detail}"));
                    self.bump_revision();
                }
                Err(err) => {
                    self.tun_last_error = err.message.clone();
                    self.log(format!(
                        "tun service uninstall failed: {} ({})",
                        err.message, err.code
                    ));
                    self.bump_revision();
                }
            },
        }
    }

    fn check_core_watchdog(&mut self) {
        if self.shutdown_requested || self.tun_enabled {
            return;
        }
        if let Some(child) = self.child.as_mut() {
            let exited = child.try_wait().ok().flatten();
            if let Some(status) = exited {
                self.child = None;
                self.core_running = false;
                self.healthy = false;
                self.log(format!(
                    "watchdog: mihomo exited unexpectedly ({status}); healthy=false"
                ));
                self.core_restart_attempts = 0;
                self.next_core_restart_at = Some(Instant::now());
                self.core_watchdog_failed = false;
            }
        }
        if self.core_watchdog_failed {
            return;
        }
        if let Some(due) = self.next_core_restart_at
            && Instant::now() >= due
        {
            self.watchdog_restart_core();
        }
    }

    fn probe_resume_health(&self) -> ResumeHealth {
        let core_version_ok = mihomo_api::get_version(
            self.runtime.api_port,
            &self.runtime.secret,
            Duration::from_millis(600),
        )
        .is_ok();
        let mixed_port_ok = TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], self.effective_mixed_port())),
            Duration::from_millis(200),
        )
        .is_ok();
        let tun_expected = self.tun_enabled;
        let tun_healthy = if tun_expected {
            let scm = tun::scm_state();
            let status = tun::query_service_status(&self.paths).ok();
            scm.installed
                && scm.running
                && status
                    .as_ref()
                    .is_some_and(|status| status.is_active || status.core_pid.is_some())
        } else {
            true
        };
        classify_resume_health(core_version_ok, mixed_port_ok, tun_expected, tun_healthy)
    }

    fn reconcile_after_resume(&mut self) -> Value {
        crate::net_conflict::invalidate_external_tun_cache();
        if self.core_paused || self.paused_takeover.remembered().is_some() {
            record_trajectory_event("resume_check", "resume_check: paused");
            self.log("resume_check: paused");
            return json!({
                "status": "paused",
                "action": "none",
                "restarted": false,
            });
        }
        let health = self.probe_resume_health();
        self.apply_resume_health(health)
    }

    fn apply_resume_health(&mut self, health: ResumeHealth) -> Value {
        match health {
            ResumeHealth::Healthy => {
                record_trajectory_event("resume_check", "resume_check: healthy");
                self.log("resume_check: healthy");
                json!({
                    "status": "healthy",
                    "action": "none",
                    "restarted": false,
                })
            }
            ResumeHealth::TunRouteDown => {
                record_trajectory_event("resume_check", "resume_check: tun_unhealthy");
                self.log("resume_check: tun unhealthy");
                if self.tun_enabled && self.tun_active_owner {
                    match self.sync_tun_runtime_result() {
                        Ok(()) => {
                            record_trajectory_event(
                                "tun_switch",
                                "tun restore after resume restaged once",
                            );
                            self.log("resume_check: tun runtime restaged once");
                            json!({
                                "status": "recovering",
                                "action": "tun_restage",
                                "restarted": true,
                            })
                        }
                        Err(err) => {
                            let message = sanitize_text(&err.message);
                            self.tun_last_error = err.message.clone();
                            self.log(format!("resume_check: tun restage failed: {message}"));
                            record_trajectory_event(
                                "resume_check",
                                &format!("resume_check: tun_restage_failed: {message}"),
                            );
                            json!({
                                "status": "unhealthy",
                                "action": "tun_restage_failed",
                                "restarted": false,
                                "detail": message,
                            })
                        }
                    }
                } else {
                    json!({
                        "status": "unhealthy",
                        "action": "none",
                        "restarted": false,
                    })
                }
            }
            ResumeHealth::CoreUnreachable | ResumeHealth::MixedPortUnreachable => {
                let reason = if matches!(health, ResumeHealth::CoreUnreachable) {
                    "core_unreachable"
                } else {
                    "mixed_port_unreachable"
                };
                record_trajectory_event("resume_check", &format!("resume_check: {reason}"));
                self.log(format!("resume_check: {reason}"));
                if self.shutdown_requested
                    || self.core_paused
                    || self.paused_takeover.remembered().is_some()
                {
                    self.log("resume_check: recovery skipped while paused");
                    return json!({
                        "status": "paused",
                        "action": "none",
                        "restarted": false,
                    });
                }
                if self.tun_enabled {
                    if !self.tun_active_owner {
                        return json!({
                            "status": "unhealthy",
                            "action": "tun_unavailable",
                            "restarted": false,
                        });
                    }
                    return match self.sync_tun_runtime_result() {
                        Ok(()) => {
                            record_trajectory_event(
                                "tun_switch",
                                "tun restore after resume core loss restaged once",
                            );
                            self.log("resume_check: tun runtime restaged once");
                            json!({
                                "status": "recovering",
                                "action": "tun_restage",
                                "restarted": true,
                            })
                        }
                        Err(err) => {
                            let message = sanitize_text(&err.message);
                            self.tun_last_error = err.message.clone();
                            self.log(format!("resume_check: tun recovery failed: {message}"));
                            record_trajectory_event(
                                "resume_check",
                                &format!("resume_check: tun_recovery_failed: {message}"),
                            );
                            json!({
                                "status": "unhealthy",
                                "action": "tun_restage_failed",
                                "restarted": false,
                                "detail": message,
                            })
                        }
                    };
                }
                if self.core_watchdog_failed
                    || self.core_restart_attempts >= CORE_RESTART_MAX_ATTEMPTS
                {
                    record_trajectory_event("resume_check", "resume_check: recovery_exhausted");
                    self.log("resume_check: bounded recovery already exhausted");
                    return json!({
                        "status": "unhealthy",
                        "action": "exhausted",
                        "restarted": false,
                    });
                }
                if self.next_core_restart_at.is_some() {
                    self.log("resume_check: bounded core recovery already scheduled");
                    return json!({
                        "status": "recovering",
                        "action": "already_scheduled",
                        "restarted": false,
                    });
                }
                self.stop_core();
                self.next_core_restart_at = Some(Instant::now());
                self.core_watchdog_failed = false;
                record_trajectory_event(
                    "watchdog_switch",
                    "resume recovery scheduled bounded core restart",
                );
                self.log("resume_check: scheduled one bounded core recovery");
                json!({
                    "status": "recovering",
                    "action": "core_restart_scheduled",
                    "restarted": false,
                })
            }
        }
    }

    fn watchdog_restart_core(&mut self) {
        if self.core_restart_attempts >= CORE_RESTART_MAX_ATTEMPTS {
            self.handle_core_restart_exhausted();
            return;
        }
        self.next_core_restart_at = None;
        self.core_restart_attempts = self.core_restart_attempts.saturating_add(1);
        let slot = if self.paths.slot_binary_resolved(&self.slot).exists() {
            self.slot.clone()
        } else {
            self.last_known_good.clone()
        };
        self.log(format!(
            "watchdog: restarting core attempt {}/{} slot={slot}",
            self.core_restart_attempts, CORE_RESTART_MAX_ATTEMPTS
        ));
        record_trajectory_event(
            "watchdog_switch",
            &format!(
                "watchdog restart attempt {}/{} slot={slot}",
                self.core_restart_attempts, CORE_RESTART_MAX_ATTEMPTS
            ),
        );
        match self.spawn_and_probe(&slot) {
            Ok(info) => {
                self.mark_healthy(&slot, &info);
                self.update_manifest_slot(&slot, true, &info);
                self.bump_revision();
                record_trajectory_event(
                    "watchdog_switch",
                    &format!("watchdog restart succeeded slot={slot}"),
                );
                self.log(format!(
                    "watchdog: core restarted slot={slot} in {} ms",
                    info.probe_ms
                ));
            }
            Err(failure) => {
                self.log(format!(
                    "watchdog: core restart attempt {}/{} failed: {}",
                    self.core_restart_attempts, CORE_RESTART_MAX_ATTEMPTS, failure.reason
                ));
                record_trajectory_event(
                    "watchdog_switch",
                    &format!(
                        "watchdog restart attempt {}/{} failed slot={slot}",
                        self.core_restart_attempts, CORE_RESTART_MAX_ATTEMPTS
                    ),
                );
                if self.core_restart_attempts >= CORE_RESTART_MAX_ATTEMPTS {
                    self.handle_core_restart_exhausted();
                } else {
                    let delay = Duration::from_secs(1 << (self.core_restart_attempts - 1));
                    self.next_core_restart_at = Some(Instant::now() + delay);
                }
            }
        }
    }

    fn handle_core_restart_exhausted(&mut self) {
        if self.core_watchdog_failed {
            return;
        }
        self.core_watchdog_failed = true;
        self.next_core_restart_at = None;
        self.healthy = false;
        self.core_running = false;
        record_trajectory_event(
            "watchdog_switch",
            "watchdog restart exhausted; core offline",
        );
        self.log(
            "watchdog: core is unavailable after bounded restarts; restoring system proxy and reporting offline",
        );
        match sysproxy_guard::restore_from_receipt_for_port(
            &self.paths.sysproxy_receipt,
            Some(self.effective_mixed_port()),
        ) {
            Ok(outcome) => self.log(format!(
                "watchdog: system proxy reconciliation: {}",
                outcome.detail
            )),
            Err(err) => self.log(format!("watchdog: system proxy restore failed: {err}")),
        }
        self.bump_revision();
    }

    fn harvest_subscription(&mut self) {
        if self.apply_inflight() {
            return;
        }
        let Some(outcome) = self.subscriptions.poll() else {
            return;
        };
        match outcome.result {
            Ok(fetched) => {
                let affects_active = outcome.job.kind == crate::subscription::JobKind::Add
                    || self.subscriptions.active_id() == outcome.job.id
                    || self.subscriptions.active_id().is_empty();
                let worker_yaml = fetched.cleaned.yaml.clone();
                let job = ProfileJob::Subscription {
                    job: outcome.job,
                    fetched,
                    affects_active,
                };
                self.spawn_profile_worker(job, worker_yaml);
            }
            Err(err) => {
                self.subscriptions
                    .record_failure(Some(&outcome.job), err.clone());
                self.log(format!(
                    "subscription fetch failed id={} reason={}",
                    outcome.job.id,
                    sanitize_text(&err)
                ));
            }
        }
    }

    fn harvest_delay_completions(&mut self) {
        while let Some(event) = self.delay_runner.take_completion() {
            self.bump_revision();
            self.log(format!(
                "delay test finished generation={} done={}/{} cancelled={}",
                event.generation, event.done, event.total, event.cancelled
            ));
        }
    }

    fn snapshot(&self) -> SupervisorSnapshot {
        self.snapshot_with_query(&DataPlaneQuery::full())
    }

    fn snapshot_value_for_params(&self, params: &Value) -> Value {
        let Some(object) = params.as_object() else {
            return self.snapshot_value();
        };
        if !object.contains_key("include_proxies") && !object.contains_key("include_connections") {
            return self.snapshot_value();
        }
        let query = DataPlaneQuery {
            include_proxies: object
                .get("include_proxies")
                .and_then(Value::as_bool)
                .unwrap_or(true),
            include_connections: object
                .get("include_connections")
                .and_then(Value::as_bool)
                .unwrap_or(true),
            proxies_since: object.get("proxies_since").and_then(Value::as_u64),
            connections_since: object.get("connections_since").and_then(Value::as_u64),
        };
        serde_json::to_value(self.snapshot_with_query(&query)).unwrap_or(Value::Null)
    }

    fn tray_status(&self) -> TrayStatus {
        TrayStatus {
            core_running: self.core_running,
            healthy: self.healthy,
            version: self.version.clone(),
            tun_enabled: self.tun_enabled,
            system_proxy_owned: sysproxy_guard::snapshot_for_port(
                &self.paths.sysproxy_receipt,
                self.sysproxy_recovered,
                Some(self.effective_mixed_port()),
            )
            .owned_by_weir,
            paused_takeover: self
                .paused_takeover
                .remembered()
                .map(|mode| mode.as_str().to_string()),
        }
    }

    fn snapshot_with_query(&self, query: &DataPlaneQuery) -> SupervisorSnapshot {
        let override_path = self.paths.active_override();
        SupervisorSnapshot {
            contract: CONTRACT_VERSION,
            revision: self.revision,
            supervisor_pid: std::process::id(),
            supervisor_version: weir_contract::build_info::DISPLAY_VERSION.to_string(),
            tray_ready: crate::tray::is_ready(),
            core_running: self.core_running,
            healthy: self.healthy,
            meta: self.meta,
            version: self.version.clone(),
            slot: self.slot.clone(),
            last_known_good: self.last_known_good.clone(),
            mixed_port: self.effective_mixed_port(),
            mixed_port_fallback: self.mixed_port_fallback,
            preferred_mixed_port: self.preferred_mixed_port,
            mixed_port_conflict: self.mixed_port_conflict,
            security_degraded: tun::private_acl_degraded(),
            api_port: self.runtime.api_port,
            mode: self.mode.clone(),
            override_path: override_path.display().to_string(),
            effective_path: self.paths.effective_config.display().to_string(),
            config: self.config.clone(),
            system_proxy: sysproxy_guard::snapshot_for_port(
                &self.paths.sysproxy_receipt,
                self.sysproxy_recovered,
                Some(self.effective_mixed_port()),
            ),
            last_failover: self.last_failover.clone(),
            started_at: self.started_at.clone(),
            updated_at: now(),
            profile_path: self
                .paths
                .active_profile()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
            tun: self.tun_snapshot(),
            paused_takeover: self
                .paused_takeover
                .remembered()
                .map(|mode| mode.as_str().to_string()),
            data: {
                let mut data = match self.collector.as_ref() {
                    Some(collector) => collector.snapshot_for(query),
                    None => DataPlaneSnapshot {
                        proxies_included: query.include_proxies,
                        connections_included: query.include_connections,
                        ..DataPlaneSnapshot::default()
                    },
                };
                data.delay_test = self.delay_runner.snapshot();
                let live_empty = data.proxies.is_empty() && data.groups.is_empty();
                if query.include_proxies
                    && data.proxies_included
                    && (live_empty || !(self.core_running && self.healthy))
                    && let Some(static_data) = static_data_plane_from_paths(&self.paths)
                {
                    let mut static_data = static_data;
                    static_data.delay_test = data.delay_test;
                    static_data.traffic_down = data.traffic_down;
                    static_data.traffic_up = data.traffic_up;
                    static_data.ws_traffic = data.ws_traffic;
                    static_data.ws_connections = data.ws_connections;
                    static_data.connections = data.connections;
                    static_data.connections_rev = data.connections_rev;
                    static_data.connections_included = data.connections_included;
                    data = static_data;
                }
                data
            },
            subscriptions: self.subscriptions.snapshot(),
            app_whitelist: app_whitelist::load_for(&self.paths).snapshot(),
        }
    }

    fn snapshot_value(&self) -> Value {
        serde_json::to_value(self.snapshot()).unwrap_or(Value::Null)
    }

    fn log(&self, message: impl AsRef<str>) {
        let clean = weir_diagnostics::redact_text(message.as_ref());
        let line = format!("[{}] {}\n", now(), clean);
        let _ = weir_diagnostics::append_rotating(
            &self.paths.supervisor_log,
            line.as_bytes(),
            SUPERVISOR_LOG_MAX_BYTES,
            LOG_KEEP_FILES,
        );
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    pub fn ui_token(&self) -> &str {
        &self.ui_token
    }

    pub fn control_port(&self) -> u16 {
        self.control_port
    }
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let _ = sysproxy_guard::restore_from_receipt_for_port(
                &self.paths.sysproxy_receipt,
                Some(self.effective_mixed_port()),
            );
            if tun::read_session(&self.paths).is_some() {
                let _ = tun::stop_clash_with_timeout(&self.paths, Duration::from_millis(500));
            }
            let _ = tun::flush_dns_cache();
        }
        #[cfg(target_os = "windows")]
        if let Some(job) = self.child_job.take() {
            child_job::close(job);
        }
    }
}

fn profile_text_is_object(text: &str) -> bool {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    !text.trim().is_empty()
        && serde_yaml::from_str::<serde_yaml::Value>(text)
            .ok()
            .is_some_and(|value| value.is_mapping())
}

fn recover_active_profile(
    paths: &RuntimePaths,
    subscriptions: &SubscriptionManager,
) -> Option<String> {
    if let Some(path) = paths.active_profile()
        && let Ok(text) = fs::read_to_string(&path)
        && profile_text_is_object(&text)
    {
        return None;
    }
    let subscription_state_present =
        subscriptions.has_valid_entries() || !subscriptions.active_id().trim().is_empty();
    let source = subscriptions
        .last_good_for_active()
        .map(|(_, yaml)| yaml)
        .or_else(|| subscriptions.any_saved_yaml().map(|(_, yaml)| yaml))
        .or_else(|| fs::read_to_string(&paths.profile_json).ok())
        .or_else(|| {
            subscription_state_present
                .then(|| fs::read_to_string(paths.run.join("last-good-subscription.yaml")).ok())
                .flatten()
        });
    let source = source?;
    if !profile_text_is_object(&source) {
        return None;
    }
    if let Some(path) = paths.active_profile()
        && let Ok(bytes) = fs::read(&path)
    {
        let _ = weir_contract::backup_corrupt_bytes(&path, &bytes);
    }
    match write_private_bytes_atomic(&paths.profile_yaml, source.as_bytes()) {
        Ok(()) => Some("recovered profile.yaml from persisted subscription data".to_string()),
        Err(err) => Some(format!("profile recovery failed: {err}")),
    }
}

fn save_runtime_config(paths: &RuntimePaths, cfg: &RuntimeConfig) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(cfg).map_err(|e| e.to_string())?;
    write_private_bytes_atomic(&paths.runtime_file, &bytes).map_err(|e| e.to_string())
}

#[cfg(test)]
fn runtime_ports_free(mixed_port: u16, api_port: u16) -> bool {
    if mixed_port == 0 || api_port == 0 || mixed_port == api_port {
        return false;
    }
    let Ok(mixed) = TcpListener::bind(("127.0.0.1", mixed_port)) else {
        return false;
    };
    let Ok(api) = TcpListener::bind(("127.0.0.1", api_port)) else {
        return false;
    };
    drop(api);
    drop(mixed);
    true
}

fn existing_core_healthy(cfg: &RuntimeConfig) -> bool {
    let mixed_ok = TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], cfg.mixed_port)),
        Duration::from_millis(150),
    )
    .is_ok();
    if !mixed_ok {
        return false;
    }
    mihomo_api::get_version(cfg.api_port, &cfg.secret, Duration::from_millis(350))
        .ok()
        .and_then(|json| json.get("meta").and_then(Value::as_bool))
        .unwrap_or(false)
}

fn load_or_create_runtime_with_selection(
    paths: &RuntimePaths,
) -> Result<(RuntimeConfig, MixedPortSelection), String> {
    let existing = fs::read(&paths.runtime_file)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<RuntimeConfig>(&bytes).ok())
        .filter(|cfg| {
            cfg.mixed_port > 0
                && cfg.api_port > 0
                && cfg.mixed_port != cfg.api_port
                && is_lower_hex_64(&cfg.secret)
        });
    let requested = requested_mixed_port(paths);
    if let Some(cfg) = existing.as_ref() {
        // A legacy random high port must migrate back to the stable default
        // range on startup even if an older core still answers on that port.
        let legacy_random_port = requested.is_none()
            && !(weir_contract::config_schema::MIXED_PORT_RANGE_START
                ..=weir_contract::config_schema::MIXED_PORT_RANGE_END)
                .contains(&cfg.mixed_port);
        // An active service-hosted core keeps its ports and runtime secret so
        // bootstrap can adopt it without restarting the tunnel.
        if existing_core_healthy(cfg) && !legacy_random_port {
            let conflict = requested.filter(|port| *port != cfg.mixed_port);
            return Ok((
                cfg.clone(),
                MixedPortSelection {
                    port: cfg.mixed_port,
                    preferred: requested,
                    fallback: conflict.is_some(),
                    conflict,
                    legacy_port: None,
                },
            ));
        }
    }
    let api_port = match existing.as_ref().map(|cfg| cfg.api_port) {
        Some(port)
            if port > 0
                && port != weir_contract::config_schema::DEFAULT_MIXED_PORT
                && requested != Some(port)
                && mixed_port_bindable(port, 0) =>
        {
            port
        }
        _ => pick_free_port()?,
    };
    let selection = select_mixed_port(requested, api_port)?;
    let legacy_mixed_port = existing
        .as_ref()
        .map(|cfg| cfg.mixed_port)
        .filter(|port| *port != selection.port);
    let secret = match existing.as_ref() {
        Some(cfg) => cfg.secret.clone(),
        None => random_secret_hex()?,
    };
    let cfg = RuntimeConfig {
        mixed_port: selection.port,
        api_port,
        secret,
    };
    save_runtime_config(paths, &cfg)?;
    Ok((
        cfg,
        MixedPortSelection {
            legacy_port: legacy_mixed_port,
            ..selection
        },
    ))
}

#[cfg(test)]
fn load_or_create_runtime(paths: &RuntimePaths) -> Result<RuntimeConfig, String> {
    load_or_create_runtime_with_selection(paths).map(|(cfg, _)| cfg)
}

fn load_or_bootstrap_manifest(paths: &RuntimePaths) -> Result<Manifest, String> {
    let existing_manifest = fs::read(&paths.manifest).ok();
    if let Some(bytes) = existing_manifest.as_deref()
        && let Ok(mut manifest) = serde_json::from_slice::<Manifest>(bytes)
        && manifest.contract == CONTRACT_VERSION
    {
        if manifest.slots.is_empty() {
            for slot in ["slot-a", "slot-b"] {
                if paths.slot_binary_resolved(slot).exists() {
                    manifest.slots.insert(
                        slot.to_string(),
                        SlotInfo {
                            installed_at: now(),
                            ..Default::default()
                        },
                    );
                }
            }
        }
        if !paths.slot_binary_resolved(&manifest.active_slot).exists() {
            if paths.slot_binary_resolved("slot-a").exists() {
                manifest.active_slot = "slot-a".to_string();
            } else if paths.slot_binary_resolved("slot-b").exists() {
                manifest.active_slot = "slot-b".to_string();
            }
        }
        if !paths
            .slot_binary_resolved(&manifest.last_known_good)
            .exists()
        {
            manifest.last_known_good = manifest.active_slot.clone();
        }
        return Ok(manifest);
    }
    if let Some(bytes) = existing_manifest.as_deref() {
        let valid_contract = serde_json::from_slice::<Manifest>(bytes)
            .map(|manifest| manifest.contract == CONTRACT_VERSION)
            .unwrap_or(false);
        if !valid_contract {
            let _ = weir_contract::backup_corrupt_bytes(&paths.manifest, bytes);
        }
    }
    let active = if paths.slot_binary_resolved("slot-a").exists() {
        "slot-a"
    } else if paths.slot_binary_resolved("slot-b").exists() {
        "slot-b"
    } else {
        "slot-a"
    };
    let mut slots = BTreeMap::new();
    for slot in ["slot-a", "slot-b"] {
        if paths.slot_binary_resolved(slot).exists() {
            slots.insert(
                slot.to_string(),
                SlotInfo {
                    version: String::new(),
                    meta: false,
                    installed_at: now(),
                    healthy: false,
                },
            );
        }
    }
    let manifest = Manifest {
        contract: CONTRACT_VERSION,
        active_slot: active.to_string(),
        last_known_good: active.to_string(),
        slots,
        updated_at: now(),
    };
    let bytes = serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?;
    weir_contract::write_bytes_atomic(&paths.manifest, &bytes).map_err(|e| e.to_string())?;
    Ok(manifest)
}

fn param_str(params: &Value, key: &str) -> Result<Option<String>, &'static str> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err("parameter must be a string"),
    }
}

fn param_u64(params: &Value, key: &str) -> Result<Option<u64>, &'static str> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .map(Some)
            .ok_or("parameter must be a non-negative integer"),
    }
}

fn param_bool(params: &Value, key: &str) -> Result<Option<bool>, &'static str> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(value)) => Ok(Some(*value)),
        Some(_) => Err("parameter must be a boolean"),
    }
}

fn issue_json(issue: &ConfigIssueSnapshot) -> Value {
    json!({
        "file": sanitize_external(&issue.file, 96),
        "line": issue.line,
        "column": issue.column,
        "summary": sanitize_text(&issue.summary),
        "detail": sanitize_rule(&issue.detail),
    })
}

fn audit_subject(op: &str, params: &Value) -> String {
    match op {
        "set_mode" => params
            .get("mode")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        "set_system_proxy" => {
            if params
                .get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                "on".to_string()
            } else {
                "off".to_string()
            }
        }
        "select_proxy" => params
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        "test_delays" => match params.get("names").and_then(Value::as_array) {
            Some(items) => items
                .iter()
                .filter_map(Value::as_str)
                .take(4)
                .collect::<Vec<_>>()
                .join(","),
            None => {
                if params.get("active").and_then(Value::as_bool) == Some(true) {
                    "active".to_string()
                } else {
                    "all".to_string()
                }
            }
        },
        "connection_close" => params
            .get("handle")
            .or_else(|| params.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        "config_patch" => match params.get("partial").and_then(Value::as_object) {
            Some(map) => format!(
                "override.json keys={}",
                map.keys().take(8).cloned().collect::<Vec<_>>().join(",")
            ),
            None => "override.json".to_string(),
        },
        "revalidate_config" => "override.json".to_string(),
        "set_preferred_mixed_port" => "settings.json".to_string(),
        "set_tun_enabled" => {
            if params
                .get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                "on".to_string()
            } else {
                "off".to_string()
            }
        }
        "diagnostics_export" => "diagnostics".to_string(),
        "subscription_add" => "[redacted-url]".to_string(),
        "subscription_edit" => "[redacted-url]".to_string(),
        "subscription_set_auto" => "subscription-schedule".to_string(),
        "node_detail" => "node-detail".to_string(),
        "uwp_exempt" => params
            .get("target")
            .and_then(Value::as_str)
            .unwrap_or("uwp")
            .to_string(),
        "local_nodes_import" => "local-nodes".to_string(),
        "subscription_import_yaml" => params
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("local-profile")
            .to_string(),
        "app_whitelist_set" => "app-whitelist".to_string(),
        other => other.to_string(),
    }
}

fn connection_handle(raw_id: &str) -> String {
    let digest = Sha256::digest(raw_id.as_bytes());
    let hex: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
    format!("conn_{hex}")
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn merge_patch(target: &mut Value, patch: &Value) {
    let Value::Object(patch_map) = patch else {
        *target = patch.clone();
        return;
    };
    if !target.is_object() {
        *target = Value::Object(Map::new());
    }
    if let Some(target_map) = target.as_object_mut() {
        for (key, value) in patch_map {
            if value.is_null() {
                target_map.remove(key);
            } else if let Some(existing) = target_map.get_mut(key) {
                merge_patch(existing, value);
            } else {
                target_map.insert(key.clone(), value.clone());
            }
        }
    }
}

fn diff_keys(
    before: &Map<String, Value>,
    after: &Map<String, Value>,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();
    for (key, value) in after {
        match before.get(key) {
            None => added.push(key.clone()),
            Some(old) if old != value => changed.push(key.clone()),
            Some(_) => {}
        }
    }
    for key in before.keys() {
        if !after.contains_key(key) {
            removed.push(key.clone());
        }
    }
    added.sort();
    removed.sort();
    changed.sort();
    (added, removed, changed)
}

fn read_control_line(stream: &mut TcpStream) -> Result<String, String> {
    let deadline = Instant::now() + CONTROL_READ_TIMEOUT;
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("control request read timeout".to_string());
        }
        stream
            .set_read_timeout(Some(remaining))
            .map_err(|err| err.to_string())?;
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let received = chunk.get(..n).unwrap_or(&[]);
                if let Some(pos) = received.iter().position(|byte| *byte == b'\n') {
                    if buf.len().saturating_add(pos + 1) > CONTROL_MAX_LINE {
                        return Err("control request line too large".to_string());
                    }
                    buf.extend_from_slice(received.get(..=pos).unwrap_or(&[]));
                    break;
                }
                buf.extend_from_slice(received);
                if buf.len() > CONTROL_MAX_LINE {
                    return Err("control request line too large".to_string());
                }
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                // A non-blocking accept can surface WouldBlock before the request
                // arrives; retry until the shared deadline instead of rejecting.
                if Instant::now() >= deadline {
                    return Err("control request read timeout".to_string());
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(err) => return Err(err.to_string()),
        }
    }
    if buf.len() > CONTROL_MAX_LINE {
        return Err("control request line too large".to_string());
    }
    String::from_utf8(buf).map_err(|_| "control request is not valid UTF-8".to_string())
}

fn write_line(mut stream: TcpStream, response: &RpcResponse) -> std::io::Result<()> {
    let mut line = serde_json::to_string(response).unwrap_or_else(|_| "{}".to_string());
    line.push('\n');
    stream.write_all(line.as_bytes())?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delay_test;
    use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
    use std::net::Shutdown;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::thread::JoinHandle;
    use weir_contract::{rpc_call, rpc_call_from};

    // Socket I/O bound applied to every accepted fake API connection.
    const SOCKET_IO_TIMEOUT: Duration = Duration::from_secs(2);
    // Grace period to drain peer input after our write side is shut down.
    const PEER_CLOSE_WAIT: Duration = Duration::from_millis(200);
    // Poll interval while the fake API listener waits for connections.
    const LISTENER_POLL_INTERVAL: Duration = Duration::from_millis(2);
    // Sane caps for request headers and bodies read by the fake API.
    const MAX_REQUEST_HEADER_BYTES: usize = 64 * 1024;
    const MAX_REQUEST_BODY_BYTES: usize = 1024 * 1024;

    #[test]
    fn core_go_runtime_env_defaults_and_respects_explicit_overrides() {
        fn pairs<V: AsRef<std::ffi::OsStr>>(
            env: Vec<(&'static str, V)>,
        ) -> Vec<(&'static str, String)> {
            env.into_iter()
                .map(|(key, value)| (key, value.as_ref().to_string_lossy().into_owned()))
                .collect()
        }
        assert!(pairs(core_go_runtime_env(|_| None)).is_empty());
        // Blank host values are treated as unset and never get defaults injected.
        assert!(
            pairs(core_go_runtime_env(|key| Some(OsString::from(
                if key == "GOGC" { "   " } else { "" }
            ))))
            .is_empty()
        );
        assert_eq!(
            pairs(core_go_runtime_env(|key| {
                (key == "GOGC").then(|| OsString::from("200"))
            })),
            vec![("GOGC", "200".to_string())]
        );
        assert_eq!(
            pairs(core_go_runtime_env(|key| {
                (key == "GOMEMLIMIT").then(|| OsString::from("256MiB"))
            })),
            vec![("GOMEMLIMIT", "256MiB".to_string())]
        );
        // Explicit values, including `off`, are passed through untouched.
        assert_eq!(
            pairs(core_go_runtime_env(|key| Some(OsString::from(
                if key == "GOGC" { "off" } else { "256MiB" }
            )))),
            vec![
                ("GOGC", "off".to_string()),
                ("GOMEMLIMIT", "256MiB".to_string())
            ]
        );
    }

    #[test]
    fn merge_patch_merges_objects_deletes_null_and_replaces_scalars() {
        let mut target =
            json!({"dns": {"enable": true, "listen": "0.0.0.0:53"}, "rules": ["MATCH,DIRECT"]});
        merge_patch(
            &mut target,
            &json!({"dns": {"enable": false}, "rules": ["MATCH,Proxy"], "sniffer": {"enable": true}}),
        );
        assert_eq!(target["dns"]["enable"], false);
        assert_eq!(target["dns"]["listen"], "0.0.0.0:53");
        assert_eq!(target["rules"], json!(["MATCH,Proxy"]));
        assert_eq!(target["sniffer"]["enable"], true);
        merge_patch(&mut target, &json!({"sniffer": null}));
        assert!(target.get("sniffer").is_none());
    }

    #[test]
    fn connection_handle_is_opaque_and_stable() {
        let raw = "b3c36443-c925-423f-adf4-30eb2833f115";
        let handle = connection_handle(raw);
        assert!(handle.starts_with("conn_"));
        assert_eq!(handle.len(), 5 + 16);
        assert!(!handle.contains(raw));
        assert_eq!(handle, connection_handle(raw));
        assert_ne!(handle, connection_handle("another-id"));
    }

    #[test]
    fn adopted_tun_core_skips_redundant_hot_reload() {
        assert!(!hot_reload_allowed(false, true, true));
        assert!(hot_reload_allowed(true, true, true));
        assert!(!hot_reload_allowed(true, false, true));
        assert!(!hot_reload_allowed(true, true, false));
    }

    #[test]
    fn saved_mode_defaults_to_rule_and_accepts_known_modes() {
        assert_eq!(saved_mode_or_rule(None), "rule");
        assert_eq!(saved_mode_or_rule(Some("")), "rule");
        assert_eq!(saved_mode_or_rule(Some("bogus")), "rule");
        assert_eq!(saved_mode_or_rule(Some("global")), "global");
        assert_eq!(saved_mode_or_rule(Some("GLOBAL\n")), "global");
        assert_eq!(saved_mode_or_rule(Some("direct")), "direct");
    }

    #[test]
    fn classify_op_gates_dry_run_separately_from_apply() {
        assert_eq!(classify_op("node_list", &json!({})), OpAccess::Read);
        assert_eq!(
            classify_op("config_patch", &json!({"dry_run": true})),
            OpAccess::Preflight
        );
        assert_eq!(
            classify_op("config_patch", &json!({"dry_run": false})),
            OpAccess::Write
        );
        assert_eq!(classify_op("config_patch", &json!({})), OpAccess::Write);
        assert_eq!(
            classify_op("diagnostics_export", &json!({})),
            OpAccess::Export
        );
        assert!(maintenance_op("switch_slot"));
        assert!(maintenance_op("snapshot"));
        assert!(!maintenance_op("set_mode"));
    }

    #[derive(Default)]
    struct FakeApiStats {
        delays: AtomicUsize,
        in_flight: AtomicUsize,
        max_in_flight: AtomicUsize,
        config_puts: AtomicUsize,
    }

    fn configure_fake_api_stream(stream: TcpStream) -> std::io::Result<TcpStream> {
        // Windows can inherit non-blocking state from a non-blocking listener.
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(SOCKET_IO_TIMEOUT))?;
        stream.set_write_timeout(Some(SOCKET_IO_TIMEOUT))?;
        Ok(stream)
    }

    fn read_fake_api_request(stream: &mut TcpStream) -> Option<(String, String)> {
        let mut reader = BufReader::new(stream);
        let mut request_line = String::new();
        if reader.read_line(&mut request_line).ok()? == 0 {
            return None;
        }
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or("").to_string();
        let path = parts.next().unwrap_or("").to_string();
        let mut header_bytes = request_line.len();
        let mut content_length = 0usize;
        loop {
            let mut line = String::new();
            let read = reader.read_line(&mut line).ok()?;
            header_bytes += read;
            if header_bytes > MAX_REQUEST_HEADER_BYTES {
                return None;
            }
            if read == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse::<usize>().ok()?;
                if content_length > MAX_REQUEST_BODY_BYTES {
                    return None;
                }
            }
        }
        let mut remaining = content_length;
        let mut scratch = [0u8; 512];
        while remaining > 0 {
            let limit = remaining.min(scratch.len());
            let read = reader.read(&mut scratch[..limit]).ok()?;
            if read == 0 {
                return None;
            }
            remaining -= read;
        }
        Some((method, path))
    }

    fn drain_fake_api_peer_close(stream: &mut TcpStream) {
        let deadline = Instant::now() + PEER_CLOSE_WAIT;
        let mut drain = [0u8; 64];
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            if stream.set_read_timeout(Some(remaining)).is_err() {
                break;
            }
            match stream.read(&mut drain) {
                Ok(0) => break,
                Ok(_) => continue,
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    }

    fn write_fake_api_response(
        stream: &mut TcpStream,
        status_line: &str,
        content_type: Option<&str>,
        body: &str,
    ) -> std::io::Result<()> {
        let mut head = format!("HTTP/1.1 {status_line}\r\n");
        if let Some(content_type) = content_type {
            head.push_str("Content-Type: ");
            head.push_str(content_type);
            head.push_str("\r\n");
        }
        head.push_str(&format!(
            "Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        ));
        stream.write_all(head.as_bytes())?;
        stream.write_all(body.as_bytes())?;
        stream.flush()?;
        let _ = stream.shutdown(Shutdown::Write);
        drain_fake_api_peer_close(stream);
        Ok(())
    }

    fn fake_api_handle_conn(stream: TcpStream, delay_ms: u64, stats: Arc<FakeApiStats>) {
        let Ok(mut stream) = configure_fake_api_stream(stream) else {
            return;
        };
        let Some((method, path)) = read_fake_api_request(&mut stream) else {
            return;
        };
        if method == "PUT" && path.starts_with("/configs") {
            stats.config_puts.fetch_add(1, Ordering::SeqCst);
        }
        let is_delay = method == "GET" && path.starts_with("/proxies/") && path.contains("/delay");
        if is_delay {
            stats.delays.fetch_add(1, Ordering::Relaxed);
            let now = stats.in_flight.fetch_add(1, Ordering::AcqRel) + 1;
            stats.max_in_flight.fetch_max(now, Ordering::AcqRel);
            std::thread::sleep(Duration::from_millis(delay_ms));
            stats.in_flight.fetch_sub(1, Ordering::AcqRel);
            let _ = write_fake_api_response(
                &mut stream,
                "200 OK",
                Some("application/json"),
                "{\"delay\":42}",
            );
        } else {
            let _ = write_fake_api_response(&mut stream, "204 No Content", None, "");
        }
    }

    fn spawn_fake_mihomo_api(
        delay_ms: u64,
    ) -> (u16, Arc<FakeApiStats>, Arc<AtomicBool>, JoinHandle<()>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind fake core api");
        listener
            .set_nonblocking(true)
            .expect("nonblocking fake api");
        let port = listener.local_addr().expect("fake api addr").port();
        let stats = Arc::new(FakeApiStats::default());
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stats = stats.clone();
        let thread_stop = stop.clone();
        let handle = std::thread::Builder::new()
            .name("fake-mihomo-api".into())
            .spawn(move || {
                let mut connections: Vec<JoinHandle<()>> = Vec::new();
                while !thread_stop.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let stats = thread_stats.clone();
                            let spawned = std::thread::Builder::new()
                                .name("fake-mihomo-conn".into())
                                .spawn(move || fake_api_handle_conn(stream, delay_ms, stats));
                            match spawned {
                                Ok(connection) => connections.push(connection),
                                Err(_) => break,
                            }
                        }
                        Err(err) if err.kind() == ErrorKind::WouldBlock => {
                            std::thread::sleep(LISTENER_POLL_INTERVAL);
                        }
                        Err(_) => break,
                    }
                }
                for connection in connections {
                    let _ = connection.join();
                }
            })
            .expect("spawn fake api");
        (port, stats, stop, handle)
    }

    fn build_stress_supervisor(home: &Path, api_port: u16, control_port: u16) -> Supervisor {
        let paths = RuntimePaths::new(home.to_path_buf());
        paths.ensure_dirs().expect("ensure runtime dirs");
        fs::write(&paths.override_json, "{\n}\n").expect("write override");
        let override_hash = hash_bytes(&fs::read(&paths.override_json).expect("read override"));
        let override_stamp = file_stamp(&paths.override_json);
        let mixed_port = if api_port == u16::MAX {
            1
        } else {
            api_port + 1
        };
        let runtime = RuntimeConfig {
            mixed_port,
            api_port,
            secret: "stress-secret".to_string(),
        };
        let manifest = Manifest {
            contract: CONTRACT_VERSION,
            active_slot: "slot-a".to_string(),
            last_known_good: "slot-a".to_string(),
            slots: BTreeMap::new(),
            updated_at: now(),
        };
        let config = ConfigStatusSnapshot {
            verified: true,
            checked_at: now(),
            duration_ms: 1,
            error: None,
            last_good_at: now(),
            seq: 1,
            reload_count: 0,
        };
        let subscriptions = SubscriptionManager::new(&paths);
        let (worker_tx, worker_rx) = channel();
        let effective_mixed_port = runtime.mixed_port;
        Supervisor {
            paths,
            runtime,
            effective_mixed_port,
            mixed_port_fallback: false,
            preferred_mixed_port: None,
            mixed_port_conflict: None,
            manifest,
            child: None,
            core_running: true,
            healthy: true,
            meta: true,
            version: "v1.19.35".to_string(),
            slot: "slot-a".to_string(),
            last_known_good: "slot-a".to_string(),
            mode: "rule".to_string(),
            config,
            last_failover: None,
            sysproxy_recovered: false,
            last_override_hash: Some(override_hash),
            last_profile_hash: None,
            last_override_stamp: override_stamp,
            last_profile_stamp: None,
            collector: None,
            delay_url: "http://127.0.0.1/generate_204".to_string(),
            delay_runner: DelayTestRunner::new(),
            subscriptions,
            tun_service_version: String::new(),
            tun_service_epoch: 0,
            tun_service_upgrade_required: false,
            tun_service_alignment: String::new(),
            started_at: now(),
            token: "stress-cli-token".to_string(),
            ui_token: "stress-token".to_string(),
            control_port,
            shutdown_requested: false,
            last_watch: Instant::now(),
            last_log_guard: Instant::now(),
            revision: 0,
            worker_tx,
            worker_rx,
            profile_apply_inflight: false,
            config_apply_inflight: false,
            tun_job_inflight: false,
            core_restart_attempts: 0,
            next_core_restart_at: None,
            core_watchdog_failed: false,
            tun_enabled: false,
            tun_installed: false,
            tun_service_running: false,
            tun_core_pid: None,
            tun_active_owner: false,
            tun_wintun_ready: false,
            tun_wintun_detail: String::new(),
            tun_last_error: String::new(),
            core_paused: false,
            standby_core_pending_at: None,
            session_end_cleaned: false,
            paused_takeover: PauseTakeoverMemory::default(),
            last_tun_state_poll: Instant::now(),
            #[cfg(test)]
            tun_runtime_hook: None,
            #[cfg(test)]
            tun_disable_hook: None,
            #[cfg(target_os = "windows")]
            child_job: None,
        }
    }

    #[test]
    fn delay_names_skip_metadata_rows_and_deduplicate() {
        let names = sanitize_delay_names(vec![
            "node-a".to_string(),
            "\u{5269}\u{4f59}\u{6d41}\u{91cf}\u{ff1a}120GB".to_string(),
            "Expire: 2027-01-01".to_string(),
            "node-a".to_string(),
            "node-b".to_string(),
        ]);
        assert_eq!(names, vec!["node-a".to_string(), "node-b".to_string()]);
    }

    #[test]
    fn light_snapshot_omits_heavy_sections_and_tray_status_stays_minimal() {
        let home = std::env::temp_dir().join(format!(
            "weir-light-snapshot-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let sup = build_stress_supervisor(&home, 45000, 54000);
        let light = sup.snapshot_value_for_params(&json!({
            "include_proxies": false,
            "include_connections": false
        }));
        assert_eq!(light["data"]["proxies"], json!([]));
        assert_eq!(light["data"]["connections"], json!([]));
        assert_eq!(light["data"]["proxies_included"], json!(false));
        assert_eq!(light["data"]["connections_included"], json!(false));
        assert_eq!(light["core_running"], json!(true));
        assert!(light["data"].get("delay_test").is_some());

        let proxies_only = sup.snapshot_value_for_params(&json!({
            "include_proxies": true,
            "include_connections": false
        }));
        assert_eq!(proxies_only["data"]["proxies_included"], json!(true));
        assert_eq!(proxies_only["data"]["connections_included"], json!(false));

        let tray = serde_json::to_value(sup.tray_status()).expect("tray status json");
        assert!(tray.get("data").is_none(), "tray status must stay minimal");
        assert_eq!(tray["core_running"], json!(true));
        assert_eq!(tray["healthy"], json!(true));
        assert_eq!(tray["tun_enabled"], json!(false));
        assert_eq!(tray["system_proxy_owned"], json!(false));
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn cached_file_hash_skips_read_when_metadata_matches() {
        let stamp = Some(FileStamp {
            len: 128,
            modified: None,
        });
        let (hash, next) = cached_file_hash(stamp, stamp, Some(7), || {
            panic!("unchanged metadata must not read the file")
        });
        assert_eq!(hash, Some(7));
        assert_eq!(next, stamp);
    }

    #[test]
    fn cached_file_hash_reads_when_metadata_changes() {
        let old = Some(FileStamp {
            len: 64,
            modified: None,
        });
        let new = Some(FileStamp {
            len: 65,
            modified: None,
        });
        let mut reads = 0u32;
        let (hash, next) = cached_file_hash(new, old, Some(7), || {
            reads += 1;
            Some(8)
        });
        assert_eq!(reads, 1);
        assert_eq!(hash, Some(8));
        assert_eq!(next, new);
    }

    #[test]
    fn delay_test_300_nodes_never_blocks_control_rpcs() {
        const PROBE_MS: u64 = 60;
        // The old blocking bug stalled control RPCs for 12-25 seconds. Keep the
        // average tight while allowing one shared-CI scheduling spike up to 1 s.
        const MAX_RPC_AVG_MS: f64 = 150.0;
        const MAX_RPC_PEAK_MS: f64 = 1_000.0;
        let (api_port, stats, stop_api, api_thread) = spawn_fake_mihomo_api(PROBE_MS);
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind control listener");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let control_port = listener.local_addr().expect("control addr").port();
        let home = std::env::temp_dir().join(format!(
            "weir-delay-stress-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let sup = build_stress_supervisor(&home, api_port, control_port);
        let sup_thread = std::thread::Builder::new()
            .name("stress-supervisor".into())
            .spawn(move || sup.run(listener))
            .expect("spawn supervisor");

        let mut seq = 1u64;
        let mut call = |op: &str, params: Value, timeout_ms: u64| -> (f64, RpcResponse) {
            let t = Instant::now();
            let response = rpc_call(
                control_port,
                "stress-token",
                seq,
                op,
                params,
                Duration::from_millis(timeout_ms),
            )
            .unwrap_or_else(|err| panic!("rpc {op} failed: {err}"));
            seq += 1;
            (t.elapsed().as_secs_f64() * 1000.0, response)
        };

        let names: Vec<String> = (0..300).map(|ix| format!("node-{ix:03}")).collect();
        let started = Instant::now();
        let (accept_ms, accepted) = call(
            "test_delays",
            json!({ "names": names, "url": "http://127.0.0.1/generate_204" }),
            4_000,
        );
        assert!(accepted.ok, "test_delays rejected: {:?}", accepted.error);
        assert_eq!(accepted.data["accepted"], json!(true));
        assert_eq!(accepted.data["total"], json!(300));
        let generation = accepted
            .data
            .get("generation")
            .and_then(Value::as_u64)
            .expect("generation");
        assert!(
            accept_ms <= MAX_RPC_PEAK_MS,
            "test_delays acceptance blocked for {accept_ms:.2} ms"
        );

        let mut snapshot_ms = Vec::new();
        let mut select_ms = Vec::new();
        let mut mode_ms = Vec::new();
        let mut saw_running_snapshot = false;
        for round in 0..6 {
            let (ms, snap) = call("snapshot", json!({}), 2_000);
            assert!(snap.ok);
            snapshot_ms.push(ms);
            let delay = &snap.data["data"]["delay_test"];
            if delay["generation"].as_u64() == Some(generation)
                && delay["running"].as_bool() == Some(true)
            {
                saw_running_snapshot = true;
            }
            let (ms, selected) = call(
                "select_proxy",
                json!({ "group": "PROXY", "name": format!("node-{:03}", round * 7 + 1) }),
                4_000,
            );
            assert!(selected.ok, "select_proxy failed: {:?}", selected.error);
            select_ms.push(ms);
            let mode = if round % 2 == 0 { "direct" } else { "rule" };
            let (ms, switched) = call("set_mode", json!({ "mode": mode }), 4_000);
            assert!(switched.ok, "set_mode failed: {:?}", switched.error);
            mode_ms.push(ms);
            std::thread::sleep(Duration::from_millis(15));
        }
        assert!(
            saw_running_snapshot,
            "control RPCs did not overlap the running batch"
        );

        let mut status_ms = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(12);
        let final_status = loop {
            let (ms, status) = call("test_delays_status", json!({}), 2_000);
            assert!(status.ok, "status failed: {:?}", status.error);
            status_ms.push(ms);
            let same_generation = status.data["generation"].as_u64() == Some(generation);
            if same_generation && status.data["running"].as_bool() == Some(false) {
                break status.data;
            }
            assert!(
                Instant::now() < deadline,
                "300-node batch did not finish in time"
            );
            std::thread::sleep(Duration::from_millis(40));
        };
        let elapsed = started.elapsed();
        assert_eq!(final_status["total"], json!(300));
        assert_eq!(final_status["done"], json!(300));
        assert_eq!(final_status["cancelled"], json!(false));
        let results = final_status["results"].as_object().expect("results map");
        assert_eq!(results.len(), 300);
        assert_eq!(results["node-000"], json!(42));
        assert_eq!(results["node-299"], json!(42));
        let batch_seq = final_status["batch_seq"].as_u64().unwrap_or(0);
        assert!(
            (1..40).contains(&batch_seq),
            "expected coalesced batches, got batch_seq={batch_seq}"
        );
        assert!(
            final_status["revision"].as_u64().unwrap_or(0) >= 1,
            "completed batch must bump revision"
        );
        assert_eq!(stats.delays.load(Ordering::Relaxed), 300);
        let peak = stats.max_in_flight.load(Ordering::Acquire);
        assert!(
            (2..=delay_test::DELAY_TEST_CONCURRENCY).contains(&peak),
            "bounded probe concurrency violated: peak={peak}"
        );
        for (label, values) in [
            ("snapshot", &snapshot_ms),
            ("select_proxy", &select_ms),
            ("set_mode", &mode_ms),
            ("status", &status_ms),
        ] {
            let max = values.iter().cloned().fold(0.0_f64, f64::max);
            let avg = values.iter().sum::<f64>() / values.len() as f64;
            println!(
                "[delay-stress] {label}: calls={} avg_ms={avg:.2} max_ms={max:.2}",
                values.len()
            );
            assert!(
                avg <= MAX_RPC_AVG_MS,
                "{label} RPC average latency too high during batch: avg {avg:.2} ms"
            );
            assert!(
                max <= MAX_RPC_PEAK_MS,
                "{label} RPC blocked during batch: max {max:.2} ms"
            );
        }
        println!(
            "[delay-stress] 300 nodes done in {} ms, accept_ms={accept_ms:.2}, peak_probe_concurrency={peak}, batch_seq={batch_seq}",
            elapsed.as_millis()
        );

        let (_, after) = call("snapshot", json!({}), 2_000);
        assert!(after.ok);
        assert_eq!(after.data["data"]["delay_test"]["running"], json!(false));
        assert_eq!(after.data["data"]["delay_test"]["done"], json!(300));

        let (_, shutdown) = call("shutdown", json!({}), 2_000);
        assert!(shutdown.ok);
        sup_thread.join().expect("join supervisor");
        stop_api.store(true, Ordering::Release);
        api_thread.join().expect("join fake api");
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn control_credentials_separate_ui_and_cli_sources() {
        let (api_port, _stats, stop_api, api_thread) = spawn_fake_mihomo_api(1);
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind control listener");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let control_port = listener.local_addr().expect("control addr").port();
        let home = std::env::temp_dir().join(format!(
            "weir-token-isolation-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let sup = build_stress_supervisor(&home, api_port, control_port);
        let sup_thread = std::thread::Builder::new()
            .name("token-isolation-supervisor".into())
            .spawn(move || sup.run(listener))
            .expect("spawn supervisor");

        let cli_as_ui = rpc_call_from(
            control_port,
            "stress-cli-token",
            1,
            "snapshot",
            json!({}),
            Duration::from_secs(2),
            "ui",
        )
        .expect("rpc");
        assert!(!cli_as_ui.ok);
        assert_eq!(
            cli_as_ui.error.as_ref().map(|e| e.code.as_str()),
            Some("UNAUTHORIZED")
        );

        let ui_as_cli = rpc_call_from(
            control_port,
            "stress-token",
            2,
            "snapshot",
            json!({}),
            Duration::from_secs(2),
            "cli",
        )
        .expect("rpc");
        assert!(!ui_as_cli.ok);
        assert_eq!(
            ui_as_cli.error.as_ref().map(|e| e.code.as_str()),
            Some("UNAUTHORIZED")
        );

        let internal = rpc_call_from(
            control_port,
            "stress-cli-token",
            3,
            "snapshot",
            json!({}),
            Duration::from_secs(2),
            "internal",
        )
        .expect("rpc");
        assert!(internal.ok);

        let ui_ok = rpc_call_from(
            control_port,
            "stress-token",
            4,
            "snapshot",
            json!({}),
            Duration::from_secs(2),
            "ui",
        )
        .expect("rpc");
        assert!(ui_ok.ok);

        let shutdown = rpc_call_from(
            control_port,
            "stress-token",
            5,
            "shutdown",
            json!({}),
            Duration::from_secs(2),
            "ui",
        )
        .expect("rpc");
        assert!(shutdown.ok);
        sup_thread.join().expect("join supervisor");
        stop_api.store(true, Ordering::Release);
        api_thread.join().expect("join fake api");
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn control_request_delayed_after_accept_is_not_bad_request() {
        use std::io::{BufRead, BufReader, Write};

        let (api_port, _stats, stop_api, api_thread) = spawn_fake_mihomo_api(1);
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind control listener");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let control_port = listener.local_addr().expect("control addr").port();
        let home = std::env::temp_dir().join(format!(
            "weir-token-delay-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let sup = build_stress_supervisor(&home, api_port, control_port);
        let sup_thread = std::thread::Builder::new()
            .name("delayed-request-supervisor".into())
            .spawn(move || sup.run(listener))
            .expect("spawn supervisor");

        // Connect first and delay the request bytes so the supervisor accepts the
        // socket before anything is readable; this exposes inherited non-blocking
        // sockets on Windows.
        let mut stream = TcpStream::connect(("127.0.0.1", control_port)).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("read timeout");
        std::thread::sleep(Duration::from_millis(80));
        let request = RpcRequest {
            v: CONTRACT_VERSION,
            id: 1,
            auth: "stress-cli-token".to_string(),
            op: "snapshot".to_string(),
            params: json!({}),
            source: "ui".to_string(),
        };
        let mut line = serde_json::to_string(&request).expect("serialize request");
        line.push('\n');
        stream.write_all(line.as_bytes()).expect("write request");
        stream.flush().expect("flush request");
        let mut reader = BufReader::new(stream);
        let mut response_line = String::new();
        reader.read_line(&mut response_line).expect("read response");
        let response: RpcResponse = serde_json::from_str(&response_line).expect("parse response");
        assert!(!response.ok);
        assert_eq!(
            response.error.as_ref().map(|e| e.code.as_str()),
            Some("UNAUTHORIZED")
        );

        let shutdown = rpc_call_from(
            control_port,
            "stress-token",
            2,
            "shutdown",
            json!({}),
            Duration::from_secs(2),
            "ui",
        )
        .expect("shutdown rpc");
        assert!(shutdown.ok);
        sup_thread.join().expect("join supervisor");
        stop_api.store(true, Ordering::Release);
        api_thread.join().expect("join fake api");
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn oversized_mihomo_log_is_rotated_or_bounded() {
        let home = unique_test_home("log-bound");
        let path = home.join("mihomo.log");
        fs::create_dir_all(&home).unwrap();
        std::fs::write(&path, vec![b'a'; 2048]).unwrap();
        bound_log_file(&path, 512, 3);
        let base_len = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        assert!(base_len <= 512, "base log must stay bounded");
        assert!(home.join("mihomo.log.1").exists());
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn mixed_port_selection_prefers_stable_default_and_steps_on_conflict() {
        let all_free = |_port: u16, _api: u16| true;
        let fallback = |_api: u16| Ok(60000);
        let first = select_mixed_port_with(None, 60001, all_free, fallback).expect("default port");
        assert_eq!(first.port, 17890);
        assert!(!first.fallback);
        assert_eq!(first.conflict, None);
        let second = select_mixed_port_with(None, 60001, all_free, fallback).expect("stable reuse");
        assert_eq!(second, first);

        let occupied_default = |port: u16, _api: u16| port != 17890;
        let stepped =
            select_mixed_port_with(None, 60001, occupied_default, fallback).expect("step port");
        assert_eq!(stepped.port, 17891);
        assert!(stepped.fallback);
        assert_eq!(stepped.conflict, None);
    }

    #[test]
    fn fixed_mixed_port_binds_when_free_and_reports_conflict_on_occupation() {
        let all_free = |_port: u16, _api: u16| true;
        let fallback = |_api: u16| Ok(60000);
        let fixed = select_mixed_port_with(Some(54134), 60001, all_free, fallback)
            .expect("fixed free port");
        assert_eq!(fixed.port, 54134);
        assert_eq!(fixed.preferred, Some(54134));
        assert!(!fixed.fallback);
        assert_eq!(fixed.conflict, None);

        let blocked = |port: u16, _api: u16| port != 54134 && port != 17890;
        let conflict = select_mixed_port_with(Some(54134), 60001, blocked, fallback)
            .expect("conflict fallback");
        assert_eq!(conflict.port, 17891);
        assert_eq!(conflict.preferred, Some(54134));
        assert!(conflict.fallback);
        assert_eq!(conflict.conflict, Some(54134));
    }

    #[test]
    fn bootstrap_selection_reuses_free_fixed_port_and_reports_occupied_conflict() {
        let home = unique_test_home("fixed-port-selection");
        let paths = RuntimePaths::new(&home);
        paths.ensure_dirs().unwrap();
        // The port must be released before selection probes it; another
        // process binding it in between is a small, bounded race.
        let probe = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let free_port = probe.local_addr().unwrap().port();
        drop(probe);
        fs::write(
            home.join("settings.json"),
            format!(r#"{{"preferred_mixed_port":{free_port}}}"#),
        )
        .unwrap();
        let (runtime, selection) =
            load_or_create_runtime_with_selection(&paths).expect("fixed selection");
        assert_eq!(runtime.mixed_port, free_port);
        assert_eq!(selection.port, free_port);
        assert_eq!(selection.preferred, Some(free_port));
        assert!(!selection.fallback);
        assert_eq!(selection.conflict, None);

        let occupied = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let occupied_port = occupied.local_addr().unwrap().port();
        fs::write(
            home.join("settings.json"),
            format!(r#"{{"preferred_mixed_port":{occupied_port}}}"#),
        )
        .unwrap();
        let (fallback_runtime, fallback_selection) =
            load_or_create_runtime_with_selection(&paths).expect("fallback selection");
        assert_ne!(fallback_runtime.mixed_port, occupied_port);
        assert_eq!(fallback_selection.preferred, Some(occupied_port));
        assert!(fallback_selection.fallback);
        assert_eq!(fallback_selection.conflict, Some(occupied_port));
        drop(occupied);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn static_snapshot_keeps_nodes_when_core_is_paused_or_missing() {
        let home = unique_test_home("static-nodes");
        let mut sup = build_stress_supervisor(&home, 1, 1);
        sup.core_running = false;
        sup.healthy = false;
        fs::write(
            &sup.paths.effective_config,
            serde_json::to_vec(&json!({
                "proxies": [
                    {"name": "Tokyo-01", "type": "trojan", "server": "a.example.test", "port": 443},
                    {"name": "Osaka-02", "type": "ss", "server": "b.example.test", "port": 443}
                ],
                "proxy-groups": [
                    {"name": "节点选择", "type": "Selector", "proxies": ["Tokyo-01", "Osaka-02"]}
                ]
            }))
            .unwrap(),
        )
        .unwrap();
        let snapshot = sup.snapshot();
        assert!(!snapshot.core_running);
        assert_eq!(snapshot.data.groups.len(), 1);
        assert_eq!(snapshot.data.groups[0].name, "节点选择");
        assert_eq!(snapshot.data.groups[0].now, "Tokyo-01");
        assert_eq!(snapshot.data.groups[0].nodes.len(), 2);
        assert!(snapshot.data.groups[0].nodes[0].active);
        assert_eq!(snapshot.data.groups[0].nodes[0].region, "JP");
        assert!(snapshot.data.nodes_revision > 0);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn first_import_schedules_standby_core_but_manual_pause_is_respected() {
        let home = unique_test_home("standby-first-import");
        let mut sup = build_stress_supervisor(&home, 1, 1);
        sup.core_running = false;
        sup.healthy = false;
        let yaml = "proxies:\n  - { name: Tokyo-01, type: trojan, server: a.example.test, port: 443, password: p }\n";
        let cleaned = crate::subscription::clean_local_import(yaml).expect("clean local import");
        let composed = json!({
            "mixed-port": sup.runtime.mixed_port,
            "proxies": [{"name": "Tokyo-01", "type": "trojan", "server": "a.example.test", "port": 443}],
            "proxy-groups": [{"name": "Proxy", "type": "Selector", "proxies": ["Tokyo-01"]}]
        })
        .to_string();
        sup.finish_profile_job(
            ProfileJob::LocalImport {
                name: "first".to_string(),
                raw_yaml: yaml.to_string(),
                cleaned: cleaned.clone(),
            },
            Ok(PreparedConfig {
                text: composed.clone(),
                mixed_port: None,
            }),
        );
        assert!(sup.standby_core_pending_at.is_some());
        assert!(!sup.core_running);
        assert!(!sup.tun_enabled);
        let snapshot = sup.snapshot();
        assert!(!snapshot.system_proxy.owned_by_weir);
        assert!(!snapshot.tun.enabled);
        assert!(!snapshot.data.proxies.is_empty());
        assert_eq!(snapshot.subscriptions.notice_seq, 1);
        assert!(snapshot.subscriptions.last_notice.contains("1"));

        let second_home = unique_test_home("standby-paused");
        let mut paused = build_stress_supervisor(&second_home, 1, 1);
        paused.core_running = false;
        paused.healthy = false;
        paused.core_paused = true;
        paused.finish_profile_job(
            ProfileJob::LocalImport {
                name: "paused".to_string(),
                raw_yaml: yaml.to_string(),
                cleaned,
            },
            Ok(PreparedConfig {
                text: composed,
                mixed_port: None,
            }),
        );
        assert!(paused.standby_core_pending_at.is_none());
        assert!(!paused.core_running);
        paused.standby_core_pending_at = Some(Instant::now() - Duration::from_secs(1));
        paused.maybe_start_pending_standby_core();
        assert!(
            !paused.core_running,
            "manual pause must not auto-start core"
        );
        let _ = fs::remove_dir_all(&home);
        let _ = fs::remove_dir_all(&second_home);
    }

    #[test]
    fn cached_mixed_port_ignores_disk_until_reload_and_refreshes_on_apply() {
        let home = std::env::temp_dir().join(format!(
            "weir-port-cache-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let mut sup = build_stress_supervisor(&home, 1, 1);
        sup.core_running = false;
        sup.healthy = false;
        sup.runtime.mixed_port = 12001;
        sup.effective_mixed_port = 12001;

        // A different valid override on disk must not be read by snapshot().
        fs::write(
            &sup.paths.override_json,
            r#"{"schema_version":1,"overrides":{"mixed-port":17999}}"#,
        )
        .unwrap();
        assert_eq!(sup.snapshot().mixed_port, 12001);

        // Even malformed bytes cannot affect snapshot(): that would require I/O.
        fs::write(&sup.paths.override_json, "{not valid json").unwrap();
        assert_eq!(sup.snapshot().mixed_port, 12001);

        // Completing a validated reload publishes the parsed override value.
        sup.finish_config_job(
            ConfigJobKind::Watch,
            Ok(PreparedConfig {
                text: "{\"mixed-port\":17999}".to_string(),
                mixed_port: Some(17999),
            }),
        );
        assert_eq!(sup.snapshot().mixed_port, 17999);

        // A rejected candidate keeps the last healthy cached port.
        sup.finish_config_job(
            ConfigJobKind::Watch,
            Err(ConfigIssueSnapshot {
                file: "override.json".to_string(),
                line: 1,
                column: 1,
                summary: "rejected".to_string(),
                detail: "invalid".to_string(),
            }),
        );
        assert_eq!(sup.snapshot().mixed_port, 17999);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn subscription_proxy_tracks_healthy_core_and_effective_mixed_port() {
        let home = std::env::temp_dir().join(format!(
            "weir-sub-proxy-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let mut sup = build_stress_supervisor(&home, 1, 1);
        sup.effective_mixed_port = 18765;
        assert_eq!(
            sup.subscription_proxy().as_deref(),
            Some("http://127.0.0.1:18765")
        );
        sup.healthy = false;
        assert!(sup.subscription_proxy().is_none());
        sup.healthy = true;
        sup.core_running = false;
        assert!(sup.subscription_proxy().is_none());
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn watchdog_marks_core_unhealthy_and_schedules_bounded_restart() {
        let home = std::env::temp_dir().join(format!(
            "weir-watchdog-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let mut sup = build_stress_supervisor(&home, 1, 1);
        let mut child = Command::new("cmd")
            .args(["/C", "exit", "0"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn dummy child");
        let deadline = Instant::now() + Duration::from_secs(5);
        while child.try_wait().expect("poll dummy child").is_none() {
            assert!(
                Instant::now() < deadline,
                "dummy child did not exit in time"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        sup.child = Some(child);
        sup.core_running = true;
        sup.healthy = true;
        sup.check_core_watchdog();
        assert!(!sup.core_running);
        assert!(!sup.healthy);
        assert_eq!(sup.core_restart_attempts, 1);
        assert!(sup.next_core_restart_at.is_some());
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn resume_check_keeps_healthy_core_untouched_and_schedules_bounded_recovery_when_lost() {
        assert_eq!(
            classify_resume_health(true, true, false, false),
            ResumeHealth::Healthy
        );
        assert_eq!(
            classify_resume_health(false, true, false, false),
            ResumeHealth::CoreUnreachable
        );
        assert_eq!(
            classify_resume_health(true, false, false, false),
            ResumeHealth::MixedPortUnreachable
        );
        assert_eq!(
            classify_resume_health(true, true, true, false),
            ResumeHealth::TunRouteDown
        );

        let home = unique_test_home("resume-self-heal");
        let mut sup = build_stress_supervisor(&home, 1, 1);
        sup.core_running = true;
        sup.healthy = true;
        sup.tun_enabled = false;
        sup.next_core_restart_at = None;
        sup.core_restart_attempts = 0;
        let healthy = sup.apply_resume_health(ResumeHealth::Healthy);
        assert_eq!(healthy["status"], "healthy");
        assert_eq!(healthy["action"], "none");
        assert!(sup.core_running && sup.healthy);
        assert!(sup.next_core_restart_at.is_none());
        assert_eq!(sup.core_restart_attempts, 0);
        assert!(
            weir_contract::trajectory::snapshot()
                .iter()
                .any(|event| event.detail.contains("resume_check: healthy")),
            "healthy resume probe must record resume_check: healthy trajectory"
        );

        let lost = sup.apply_resume_health(ResumeHealth::CoreUnreachable);
        assert_eq!(lost["status"], "recovering");
        assert_eq!(lost["action"], "core_restart_scheduled");
        assert!(!sup.core_running);
        assert!(!sup.healthy);
        assert!(sup.next_core_restart_at.is_some());
        assert_eq!(sup.core_restart_attempts, 0);

        let duplicate = sup.apply_resume_health(ResumeHealth::MixedPortUnreachable);
        assert_eq!(duplicate["action"], "already_scheduled");
        assert_eq!(
            sup.core_restart_attempts, 0,
            "duplicate resume signals must not queue unbounded restarts"
        );
        let _ = fs::remove_dir_all(&home);
    }

    fn unique_test_home(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "weir-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ))
    }

    #[test]
    fn external_tun_conflict_gate_follows_coexist_preference_from_settings() {
        let adapters = vec!["Meta".to_string()];
        let home = unique_test_home("coexist-setting");
        fs::create_dir_all(&home).unwrap();
        let default_ignore = Supervisor::ignore_external_tun_conflict_setting(&home);
        assert!(!default_ignore);
        let blocked = Supervisor::external_tun_conflict_gate(&adapters, default_ignore)
            .expect_err("external adapter must block when preference is off");
        assert_eq!(blocked.code, "EXTERNAL_TUN_ACTIVE");
        fs::write(
            home.join("settings.json"),
            br#"{"ignore_external_tun_conflict":true}"#,
        )
        .unwrap();
        let enabled_ignore = Supervisor::ignore_external_tun_conflict_setting(&home);
        assert!(enabled_ignore);
        assert!(Supervisor::external_tun_conflict_gate(&adapters, enabled_ignore).is_ok());
        assert!(Supervisor::external_tun_conflict_gate(&[], false).is_ok());
        fs::write(home.join("settings.json"), b"{not valid json").unwrap();
        assert!(!Supervisor::ignore_external_tun_conflict_setting(&home));
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn stale_runtime_ports_are_replaced_when_occupied_after_reboot() {
        let home = unique_test_home("runtime-stale-ports");
        let paths = RuntimePaths::new(&home);
        paths.ensure_dirs().unwrap();
        let occupied_mixed = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let occupied_api = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let old_mixed = occupied_mixed.local_addr().unwrap().port();
        let old_api = occupied_api.local_addr().unwrap().port();
        let stale = RuntimeConfig {
            mixed_port: old_mixed,
            api_port: old_api,
            secret: "a".repeat(64),
        };
        fs::write(&paths.runtime_file, serde_json::to_vec(&stale).unwrap()).unwrap();
        let fresh = load_or_create_runtime(&paths).expect("runtime recovery");
        assert_ne!(fresh.mixed_port, old_mixed);
        assert_ne!(fresh.api_port, old_api);
        assert_ne!(fresh.mixed_port, fresh.api_port);
        assert!(runtime_ports_free(fresh.mixed_port, fresh.api_port));
        let persisted: RuntimeConfig =
            serde_json::from_slice(&fs::read(&paths.runtime_file).unwrap()).unwrap();
        assert_eq!(persisted.mixed_port, fresh.mixed_port);
        assert_eq!(persisted.api_port, fresh.api_port);
        drop(occupied_mixed);
        drop(occupied_api);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn empty_subscription_table_does_not_restore_a_stale_last_good_backup() {
        let home = unique_test_home("stale-last-good-gate");
        let paths = RuntimePaths::new(&home);
        paths.ensure_dirs().unwrap();
        let yaml = "proxies:\n  - { name: stale, type: trojan, server: a.example.test, port: 443, password: p }\n";
        fs::write(paths.run.join("last-good-subscription.yaml"), yaml).unwrap();
        assert!(!paths.profile_yaml.exists());

        let subscriptions = SubscriptionManager::new(&paths);
        assert!(subscriptions.active_id().is_empty());
        assert!(subscriptions.snapshot().entries.is_empty());
        assert!(
            recover_active_profile(&paths, &subscriptions).is_none(),
            "an empty subscription table must not resurrect last-good data"
        );
        assert!(!paths.profile_yaml.exists());
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn last_good_backup_still_restores_when_subscription_state_exists() {
        let home = unique_test_home("last-good-gate-active");
        let paths = RuntimePaths::new(&home);
        paths.ensure_dirs().unwrap();
        let yaml = "proxies:\n  - { name: active, type: trojan, server: a.example.test, port: 443, password: p }\n";
        fs::write(
            home.join("subscriptions.json"),
            br#"{"version":1,"active_id":"sub_a","entries":[{"id":"sub_a","name":"A","url":"https://sub.example.test/a"}]}"#,
        )
        .unwrap();
        fs::write(paths.run.join("last-good-subscription.yaml"), yaml).unwrap();

        let subscriptions = SubscriptionManager::new(&paths);
        assert_eq!(subscriptions.active_id(), "sub_a");
        assert!(recover_active_profile(&paths, &subscriptions).is_some());
        assert_eq!(fs::read_to_string(&paths.profile_yaml).unwrap(), yaml);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn deleting_the_only_subscription_keeps_onboarding_after_supervisor_restart() {
        let home = unique_test_home("delete-last-ghost-profile");
        let paths = RuntimePaths::new(&home);
        paths.ensure_dirs().unwrap();
        let mut subscriptions = SubscriptionManager::new(&paths);
        let raw = "proxies:\n  - { name: only, type: trojan, server: a.example.test, port: 443, password: p }\n";
        let cleaned = subscriptions.prepare_local("only", raw).unwrap();
        subscriptions.commit_local("only", raw, &cleaned).unwrap();
        let id = subscriptions.active_id().to_string();
        fs::write(&paths.profile_yaml, cleaned.yaml.as_bytes()).unwrap();

        assert_eq!(subscriptions.delete(&id).unwrap().as_deref(), Some(""));
        assert!(!paths.profile_yaml.exists());
        assert!(!paths.run.join("last-good-subscription.yaml").exists());

        let restarted_subscriptions = SubscriptionManager::new(&paths);
        assert!(recover_active_profile(&paths, &restarted_subscriptions).is_none());
        let restarted = build_stress_supervisor(&home, 1, 1);
        let snapshot = restarted.snapshot();
        assert!(!snapshot.subscriptions.has_profile);
        assert!(snapshot.subscriptions.entries.is_empty());
        assert!(
            !snapshot.subscriptions.has_profile && snapshot.subscriptions.entries.is_empty(),
            "onboarding condition must hold after restart"
        );
        assert!(!paths.profile_yaml.exists());
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn profile_recovery_restores_from_saved_subscription_when_profile_is_corrupt() {
        let home = unique_test_home("profile-recovery");
        let paths = RuntimePaths::new(&home);
        paths.ensure_dirs().unwrap();
        let saved_dir = home.join("subscriptions");
        fs::create_dir_all(&saved_dir).unwrap();
        let yaml = "proxies:\n  - { name: ok, type: trojan, server: a.example.test, port: 443, password: p }\n";
        fs::write(saved_dir.join("sub_a.yaml"), yaml).unwrap();
        fs::write(
            home.join("subscriptions.json"),
            br#"{"version":1,"active_id":"sub_a","entries":[{"id":"sub_a","name":"A","url":"https://sub.example.test/a"}]}"#,
        )
        .unwrap();
        fs::write(&paths.profile_yaml, b"{truncated").unwrap();
        let subscriptions = SubscriptionManager::new(&paths);
        assert_eq!(subscriptions.active_id(), "sub_a");
        assert!(recover_active_profile(&paths, &subscriptions).is_some());
        assert_eq!(fs::read_to_string(&paths.profile_yaml).unwrap(), yaml);
        assert_eq!(
            fs::read(home.join("profile.yaml.corrupt")).unwrap(),
            b"{truncated"
        );
        assert!(recover_active_profile(&paths, &subscriptions).is_none());
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn cold_start_keeps_intact_profile_after_stale_control_runtime_and_metadata_damage() {
        let home = unique_test_home("cold-start-recovery");
        let paths = RuntimePaths::new(&home);
        paths.ensure_dirs().unwrap();
        let yaml = "proxies:\n  - { name: ok, type: trojan, server: a.example.test, port: 443, password: p }\n";
        fs::write(&paths.profile_yaml, yaml).unwrap();
        fs::write(
            home.join("settings.json"),
            br#"{"dark":true,"onboarding_skipped":true}"#,
        )
        .unwrap();
        let saved_dir = home.join("subscriptions");
        fs::create_dir_all(&saved_dir).unwrap();
        fs::write(saved_dir.join("sub_a.yaml"), yaml).unwrap();
        fs::write(home.join("subscriptions.json"), b"{truncated").unwrap();
        fs::write(&paths.manifest, b"{truncated").unwrap();
        let stale_control = ControlInfo {
            contract: CONTRACT_VERSION,
            port: 47811,
            token: "b".repeat(64),
            pid: std::process::id(),
            exe_path: r"C:\Old\Weir\bin\weir.exe".to_string(),
        };
        fs::write(
            &paths.control_file,
            serde_json::to_vec(&stale_control).unwrap(),
        )
        .unwrap();
        assert!(cleanup_stale_control_file(&paths.control_file));
        assert!(!paths.control_file.exists());

        let occupied_mixed = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let occupied_api = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let old_mixed = occupied_mixed.local_addr().unwrap().port();
        let old_api = occupied_api.local_addr().unwrap().port();
        fs::write(
            &paths.runtime_file,
            serde_json::json!({
                "mixed_port": old_mixed,
                "api_port": old_api,
                "secret": "c".repeat(64),
            })
            .to_string(),
        )
        .unwrap();
        let runtime = load_or_create_runtime(&paths).expect("fresh runtime ports");
        assert_ne!(runtime.mixed_port, old_mixed);
        assert_ne!(runtime.api_port, old_api);
        let manifest = load_or_bootstrap_manifest(&paths).expect("rebuilt manifest");
        assert_eq!(manifest.contract, CONTRACT_VERSION);
        assert_eq!(
            fs::read(home.join("manifest.json.corrupt")).unwrap(),
            b"{truncated"
        );
        let subscriptions = SubscriptionManager::new(&paths);
        let snapshot = subscriptions.snapshot();
        assert!(snapshot.has_profile);
        assert_eq!(subscriptions.active_id(), "sub_a");
        assert_eq!(snapshot.entries.len(), 1);
        assert!(snapshot.entries[0].has_saved);
        assert!(recover_active_profile(&paths, &subscriptions).is_none());
        assert_eq!(fs::read_to_string(&paths.profile_yaml).unwrap(), yaml);
        let settings: Value =
            serde_json::from_slice(&fs::read(home.join("settings.json")).unwrap()).unwrap();
        assert_eq!(settings["dark"], true);
        assert_eq!(settings["onboarding_skipped"], true);
        drop(occupied_mixed);
        drop(occupied_api);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn desired_control_port_defaults_to_ephemeral_and_honors_override() {
        assert_eq!(desired_control_port(None), 0);
        assert_eq!(desired_control_port(Some("")), 0);
        assert_eq!(desired_control_port(Some("   ")), 0);
        assert_eq!(desired_control_port(Some("0")), 0);
        assert_eq!(desired_control_port(Some("not-a-port")), 0);
        assert_eq!(desired_control_port(Some(" 54321 ")), 54321);
    }

    #[test]
    fn control_listener_binds_ephemeral_loopback_port_and_persists_owner_metadata() {
        let (listener, port) = bind_control_listener(desired_control_port(None)).expect("bind");
        assert_ne!(port, 0);
        let addr = listener.local_addr().expect("listener addr");
        assert!(addr.ip().is_loopback());
        drop(listener);

        let home = unique_test_home("control-meta");
        let paths = RuntimePaths::new(&home);
        paths.ensure_dirs().unwrap();
        let info = ControlInfo {
            contract: CONTRACT_VERSION,
            port,
            token: "a".repeat(64),
            pid: std::process::id(),
            exe_path: r"C:\Apps\Weir\bin\weir.exe".to_string(),
        };
        write_private_control_info(&paths.control_file, &info).unwrap();
        let parsed = weir_contract::read_control_info(&paths.control_file).expect("control reads");
        assert_eq!(parsed.port, port);
        assert_eq!(parsed.pid, std::process::id());
        assert_eq!(parsed.exe_path, info.exe_path);
        assert!(info.has_owner_metadata());
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn stale_control_file_is_cleaned_before_start_and_owned_file_removal_is_safe() {
        let home = unique_test_home("control-stale");
        let paths = RuntimePaths::new(&home);
        paths.ensure_dirs().unwrap();

        fs::write(&paths.control_file, b"not json").unwrap();
        assert!(cleanup_stale_control_file(&paths.control_file));
        assert!(!paths.control_file.exists());

        fs::write(
            &paths.control_file,
            br#"{"contract":1,"port":47811,"token":"legacy"}"#,
        )
        .unwrap();
        assert!(cleanup_stale_control_file(&paths.control_file));
        assert!(!paths.control_file.exists());

        let dead = ControlInfo {
            contract: CONTRACT_VERSION,
            port: 50000,
            token: "b".repeat(64),
            pid: u32::MAX,
            exe_path: r"C:\Apps\Weir\bin\weir.exe".to_string(),
        };
        write_private_control_info(&paths.control_file, &dead).unwrap();
        assert!(cleanup_stale_control_file(&paths.control_file));
        assert!(!paths.control_file.exists());

        assert!(control_record_is_stale(&dead, None));
        let live = ControlInfo {
            pid: 42,
            ..dead.clone()
        };
        assert!(!control_record_is_stale(
            &live,
            Some(r"c:/apps/weir/bin/WEIR.EXE")
        ));
        assert!(control_record_is_stale(&live, Some(r"C:\Other\weir.exe")));
        assert!(control_record_is_stale(
            &ControlInfo {
                port: 0,
                ..live.clone()
            },
            Some(r"C:\Apps\Weir\bin\weir.exe")
        ));

        let owned = ControlInfo {
            contract: CONTRACT_VERSION,
            port: 50001,
            token: "c".repeat(64),
            pid: std::process::id(),
            exe_path: r"C:\Apps\Weir\bin\weir.exe".to_string(),
        };
        write_private_control_info(&paths.control_file, &owned).unwrap();
        assert!(!remove_control_file_if_owned(
            &paths.control_file,
            std::process::id(),
            "wrong-token"
        ));
        assert!(paths.control_file.exists());
        assert!(remove_control_file_if_owned(
            &paths.control_file,
            std::process::id(),
            &owned.token
        ));
        assert!(!paths.control_file.exists());
        let _ = fs::remove_dir_all(&home);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn live_supervisor_control_record_is_not_treated_as_stale() {
        let home = unique_test_home("control-live");
        let paths = RuntimePaths::new(&home);
        paths.ensure_dirs().unwrap();
        let image = weir_contract::instance::process_image_path(std::process::id())
            .expect("current process image");
        let info = ControlInfo {
            contract: CONTRACT_VERSION,
            port: 50002,
            token: "d".repeat(64),
            pid: std::process::id(),
            exe_path: image,
        };
        write_private_control_info(&paths.control_file, &info).unwrap();
        assert!(!cleanup_stale_control_file(&paths.control_file));
        assert!(paths.control_file.exists());
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn apply_inflight_blocks_concurrent_profile_and_config_mutations() {
        let home = unique_test_home("apply-inflight");
        let mut sup = build_stress_supervisor(&home, 1, 1);
        assert!(!sup.apply_inflight());
        let request = |id: u64, op: &str, params: Value| RpcRequest {
            v: CONTRACT_VERSION,
            id,
            auth: "stress-token".to_string(),
            op: op.to_string(),
            params,
            source: "ui".to_string(),
        };

        sup.profile_apply_inflight = true;
        assert!(sup.apply_inflight());
        let blocked = [
            ("local_nodes_import", json!({ "text": "proxies: []" })),
            ("subscription_import_yaml", json!({ "yaml": "proxies: []" })),
            ("subscription_select", json!({ "id": "sub-1" })),
            ("revalidate_config", json!({})),
            ("config_patch", json!({ "partial": {} })),
            ("app_whitelist_set", json!({ "enabled": false, "apps": [] })),
            ("set_tun_enabled", json!({ "enabled": true })),
            ("set_core_enabled", json!({ "enabled": false })),
            ("switch_slot", json!({ "slot": "slot-a" })),
        ];
        for (index, (op, params)) in blocked.into_iter().enumerate() {
            let response = sup.execute_request(request(index as u64 + 1, op, params));
            assert!(
                !response.ok,
                "{op} must be rejected while an apply is inflight"
            );
            assert_eq!(
                response.error.as_ref().map(|error| error.code.as_str()),
                Some("SUBSCRIPTION_BUSY"),
                "{op}"
            );
        }

        sup.profile_apply_inflight = false;
        sup.config_apply_inflight = true;
        assert!(sup.apply_inflight());
        let response = sup.execute_request(request(50, "revalidate_config", json!({})));
        assert_eq!(
            response.error.as_ref().map(|error| error.code.as_str()),
            Some("SUBSCRIPTION_BUSY")
        );
        sup.spawn_active_config_worker(ConfigJobKind::Watch);
        assert!(sup.config_apply_inflight);
        sup.config_apply_inflight = false;
        assert!(!sup.apply_inflight());
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn update_tun_service_is_rejected_for_cli_and_mcp_but_allowed_for_ui() {
        let home = unique_test_home("tun-ui-only");
        let sup = build_stress_supervisor(&home, 1, 1);
        for op in [
            "install_tun_service",
            "uninstall_tun_service",
            "update_tun_service",
        ] {
            for source in ["cli", "mcp"] {
                let req = RpcRequest {
                    v: CONTRACT_VERSION,
                    id: 1,
                    auth: "stress-cli-token".to_string(),
                    op: op.to_string(),
                    params: json!({}),
                    source: source.to_string(),
                };
                let access = classify_op(&req.op, &req.params);
                let denied = sup
                    .authorize(&req, access)
                    .unwrap_or_else(|| panic!("{op} from {source} must be rejected"));
                assert!(!denied.ok);
                let error = denied.error.expect("error");
                assert_eq!(error.code, "UNAUTHORIZED");
                assert!(error.message.contains("UI-only"), "{}", error.message);
            }
        }
        let ui = RpcRequest {
            v: CONTRACT_VERSION,
            id: 2,
            auth: "stress-token".to_string(),
            op: "update_tun_service".to_string(),
            params: json!({}),
            source: "ui".to_string(),
        };
        let access = classify_op(&ui.op, &ui.params);
        assert!(
            sup.authorize(&ui, access).is_none(),
            "UI caller must pass the permission gate"
        );
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn node_detail_is_rejected_for_cli_and_mcp_but_allowed_for_ui() {
        let home = unique_test_home("node-detail-ui-only");
        let sup = build_stress_supervisor(&home, 1, 1);
        for source in ["cli", "mcp"] {
            let req = RpcRequest {
                v: CONTRACT_VERSION,
                id: 1,
                auth: "stress-cli-token".to_string(),
                op: "node_detail".to_string(),
                params: json!({"name": "node"}),
                source: source.to_string(),
            };
            let access = classify_op(&req.op, &req.params);
            let denied = sup
                .authorize(&req, access)
                .unwrap_or_else(|| panic!("node_detail from {source} must be rejected"));
            assert!(!denied.ok);
            let error = denied.error.expect("error");
            assert_eq!(error.code, "UNAUTHORIZED");
            assert!(error.message.contains("UI-only"), "{}", error.message);
        }
        let ui = RpcRequest {
            v: CONTRACT_VERSION,
            id: 2,
            auth: "stress-token".to_string(),
            op: "node_detail".to_string(),
            params: json!({"name": "node"}),
            source: "ui".to_string(),
        };
        let access = classify_op(&ui.op, &ui.params);
        assert!(
            sup.authorize(&ui, access).is_none(),
            "UI caller must pass the permission gate"
        );
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn broken_local_yaml_import_is_rejected_without_touching_active_state() {
        let home = unique_test_home("local-yaml-broken");
        let mut sup = build_stress_supervisor(&home, 1, 1);
        let paths = sup.paths.clone();
        let active_profile = "proxies:\n  - { name: safe, type: trojan, server: safe.example.test, port: 443, password: p }\n";
        let active_effective = "{\"mixed-port\":53670,\"rules\":[\"MATCH,DIRECT\"]}";
        fs::write(&paths.profile_yaml, active_profile).unwrap();
        fs::write(&paths.effective_config, active_effective).unwrap();
        let before_profile = fs::read(&paths.profile_yaml).unwrap();
        let before_effective = fs::read(&paths.effective_config).unwrap();
        let response = sup.execute_request(RpcRequest {
            v: CONTRACT_VERSION,
            id: 1,
            auth: "stress-token".to_string(),
            op: "subscription_import_yaml".to_string(),
            params: json!({
                "name": "broken",
                "yaml": "proxies:\n  - { name: [broken"
            }),
            source: "ui".to_string(),
        });
        assert!(!response.ok);
        assert_eq!(
            response.error.as_ref().map(|error| error.code.as_str()),
            Some("CONFIG_REJECTED")
        );
        let message = response
            .error
            .map(|error| error.message)
            .unwrap_or_default();
        assert!(!message.is_empty());
        assert!(!message.contains("override.json"), "{message}");
        assert_eq!(fs::read(&paths.profile_yaml).unwrap(), before_profile);
        assert_eq!(fs::read(&paths.effective_config).unwrap(), before_effective);
        let snapshot = sup.snapshot();
        assert!(snapshot.core_running && snapshot.healthy);
        assert_eq!(snapshot.config.seq, 1);
        assert!(snapshot.subscriptions.last_notice_error);
        assert!(!snapshot.subscriptions.last_notice.contains("override.json"));
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn profile_hot_reload_failure_attributes_profile_and_restores_previous_files() {
        let home = unique_test_home("profile-reload-failed");
        let mut sup = build_stress_supervisor(&home, 1, 1);
        let paths = sup.paths.clone();
        let previous_profile = b"proxies:\n  - { name: safe, type: trojan, server: safe.example.test, port: 443, password: p }\n";
        let previous_effective = b"{\"mixed-port\":53670,\"rules\":[\"MATCH,DIRECT\"]}";
        let previous_last_good =
            b"{\"mixed-port\":53670,\"rules\":[\"MATCH,DIRECT\"],\"last_good\":true}";
        fs::write(&paths.profile_yaml, previous_profile).unwrap();
        fs::write(&paths.effective_config, previous_effective).unwrap();
        fs::write(&paths.last_good_config, previous_last_good).unwrap();
        let candidate_raw = "proxies:\n  - { name: candidate, type: trojan, server: candidate.example.test, port: 443, password: p }\n";
        let cleaned =
            crate::subscription::clean_local_import(candidate_raw).expect("clean candidate");
        let prepared = PreparedConfig {
            text: "{\"mixed-port\":53670,\"rules\":[\"MATCH,DIRECT\"]}".to_string(),
            mixed_port: None,
        };
        sup.finish_profile_job(
            ProfileJob::LocalImport {
                name: "candidate".to_string(),
                raw_yaml: candidate_raw.to_string(),
                cleaned,
            },
            Ok(prepared),
        );
        let issue = sup.config.error.clone().expect("hot reload issue");
        assert_eq!(issue.file, "profile.yaml");
        assert_ne!(issue.file, "override.json");
        assert!(
            issue
                .summary
                .contains(weir_text!("热载失败", "Hot reload failed")),
            "{}",
            issue.summary
        );
        assert!(issue.detail.contains("PUT /configs"), "{}", issue.detail);
        assert!(!issue.detail.contains("stress-secret"));
        assert_eq!(fs::read(&paths.profile_yaml).unwrap(), previous_profile);
        assert_eq!(
            fs::read(&paths.effective_config).unwrap(),
            previous_effective
        );
        assert_eq!(
            fs::read(&paths.last_good_config).unwrap(),
            previous_last_good
        );
        assert!(sup.core_running && sup.healthy);
        let snapshot = sup.snapshot();
        assert_eq!(
            snapshot
                .config
                .error
                .as_ref()
                .map(|issue| issue.file.as_str()),
            Some("profile.yaml")
        );
        assert!(snapshot.subscriptions.last_notice_error);
        assert!(!snapshot.subscriptions.last_notice.contains("override.json"));
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn live_override_reload_succeeds_without_interrupting_running_core() {
        let (api_port, _stats, stop_api, api_thread) = spawn_fake_mihomo_api(0);
        let home = unique_test_home("override-reload-live");
        let mut sup = build_stress_supervisor(&home, api_port, 1);
        let paths = sup.paths.clone();
        let composed = "{\"mixed-port\":53670,\"rules\":[\"DOMAIN-SUFFIX,corp.test,DIRECT\",\"MATCH,DIRECT\"]}";
        let prepared = PreparedConfig {
            text: composed.to_string(),
            mixed_port: None,
        };
        sup.finish_config_job(ConfigJobKind::Watch, Ok(prepared));
        assert!(sup.core_running && sup.healthy);
        assert!(sup.config.verified);
        assert!(sup.config.error.is_none());
        assert_eq!(sup.config.reload_count, 1);
        assert_eq!(sup.config.seq, 2);
        assert_eq!(
            fs::read_to_string(&paths.effective_config).unwrap(),
            composed
        );
        assert_eq!(
            fs::read_to_string(&paths.last_good_config).unwrap(),
            composed
        );
        stop_api.store(true, Ordering::Release);
        api_thread.join().expect("join fake api");
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn override_backup_write_failure_returns_error_for_patch_abort() {
        let home = unique_test_home("override-backup-fail");
        let paths = RuntimePaths::new(&home);
        paths.ensure_dirs().unwrap();
        let backup = crate::override_store::backup_path(&paths);
        fs::create_dir_all(&backup).unwrap();
        assert!(
            write_override_backup_file(&backup, "{}").is_err(),
            "a backup write failure must abort config_patch before replacing override.json"
        );
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn legacy_random_port_63990_migrates_to_default_17890_on_bootstrap() {
        let home = unique_test_home("legacy-port-migration");
        let paths = RuntimePaths::new(&home);
        paths.ensure_dirs().unwrap();
        let api_probe = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let api_port = api_probe.local_addr().unwrap().port();
        drop(api_probe);
        let legacy = RuntimeConfig {
            mixed_port: 63990,
            api_port,
            secret: "a".repeat(64),
        };
        fs::write(&paths.runtime_file, serde_json::to_vec(&legacy).unwrap()).unwrap();
        let (runtime, selection) =
            load_or_create_runtime_with_selection(&paths).expect("runtime migration");
        assert_eq!(runtime.mixed_port, 17890);
        assert_eq!(selection.port, 17890);
        assert_eq!(selection.preferred, None);
        assert!(!selection.fallback);
        assert_eq!(selection.conflict, None);
        assert_eq!(
            selection.legacy_port,
            Some(63990),
            "legacy mixed_port must stay available for owned sysproxy receipt matching"
        );
        let persisted: RuntimeConfig =
            serde_json::from_slice(&fs::read(&paths.runtime_file).unwrap()).unwrap();
        assert_eq!(persisted.mixed_port, 17890);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn tun_active_profile_apply_rolls_back_when_staging_fails() {
        let (api_port, stats, stop_api, api_thread) = spawn_fake_mihomo_api(0);
        let home = unique_test_home("tun-profile-stage-failure");
        let mut sup = build_stress_supervisor(&home, api_port, 1);
        sup.tun_enabled = true;
        sup.tun_active_owner = true;
        let previous_profile = b"proxies:\n  - { name: safe, type: trojan, server: safe.example.test, port: 443, password: p }\n";
        let previous_effective = b"{\"mixed-port\":53670,\"rules\":[\"MATCH,DIRECT\"]}";
        let previous_last_good =
            b"{\"mixed-port\":53670,\"rules\":[\"MATCH,DIRECT\"],\"last_good\":true}";
        fs::write(&sup.paths.profile_yaml, previous_profile).unwrap();
        fs::write(&sup.paths.effective_config, previous_effective).unwrap();
        fs::write(&sup.paths.last_good_config, previous_last_good).unwrap();
        sup.tun_runtime_hook = Some(Box::new(|_path, _yaml, _port| {
            Err("simulated TUN staged reload failure".to_string())
        }));
        let raw = "proxies:\n  - { name: Tokyo-01, type: trojan, server: a.example.test, port: 443, password: p }\n";
        let cleaned = crate::subscription::clean_local_import(raw).expect("clean candidate");
        let composed = json!({
            "mixed-port": sup.runtime.mixed_port,
            "proxies": [{"name": "Tokyo-01", "type": "trojan", "server": "a.example.test", "port": 443}],
            "proxy-groups": [{"name": "Proxy", "type": "Selector", "proxies": ["Tokyo-01"]}]
        })
        .to_string();
        sup.finish_profile_job(
            ProfileJob::LocalImport {
                name: "reimport".to_string(),
                raw_yaml: raw.to_string(),
                cleaned,
            },
            Ok(PreparedConfig {
                text: composed,
                mixed_port: None,
            }),
        );
        assert_eq!(stats.config_puts.load(Ordering::SeqCst), 0);
        assert!(
            !sup.config.verified,
            "TUN staging failure must clear verified instead of reporting success"
        );
        let issue = sup
            .config
            .error
            .as_ref()
            .expect("TUN failure must write an error");
        assert!(
            issue
                .summary
                .contains("simulated TUN staged reload failure"),
            "{}",
            issue.summary
        );
        assert_eq!(fs::read(&sup.paths.profile_yaml).unwrap(), previous_profile);
        assert_eq!(
            fs::read(&sup.paths.effective_config).unwrap(),
            previous_effective
        );
        assert_eq!(
            fs::read(&sup.paths.last_good_config).unwrap(),
            previous_last_good
        );
        assert!(
            sup.snapshot().subscriptions.last_notice_error,
            "TUN staging rollback must surface a failure receipt"
        );
        stop_api.store(true, Ordering::Release);
        api_thread.join().expect("join fake api");
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn set_mode_recomposes_effective_and_last_good_mode() {
        let (api_port, _stats, stop_api, api_thread) = spawn_fake_mihomo_api(0);
        let home = unique_test_home("set-mode-persist");
        let mut sup = build_stress_supervisor(&home, api_port, 1);
        let effective = json!({
            "mixed-port": sup.runtime.mixed_port,
            "mode": "rule",
            "rules": ["MATCH,DIRECT"]
        })
        .to_string();
        fs::write(&sup.paths.effective_config, &effective).unwrap();
        fs::write(&sup.paths.last_good_config, &effective).unwrap();
        let response = sup.execute_request(RpcRequest {
            v: CONTRACT_VERSION,
            id: 1,
            auth: "stress-token".to_string(),
            op: "set_mode".to_string(),
            params: json!({ "mode": "direct" }),
            source: "ui".to_string(),
        });
        assert!(response.ok, "{:?}", response.error);
        assert_eq!(sup.mode, "direct");
        for path in [&sup.paths.effective_config, &sup.paths.last_good_config] {
            let value: Value =
                serde_json::from_slice(&fs::read(path).unwrap()).expect("JSON config");
            assert_eq!(value["mode"], json!("direct"), "{path:?}");
        }
        assert_eq!(
            fs::read_to_string(sup.paths.run.join(MODE_STATE_FILE)).unwrap(),
            "direct"
        );
        stop_api.store(true, Ordering::Release);
        api_thread.join().expect("join fake api");
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn tun_port_change_submits_new_mixed_port_to_service_runtime() {
        let home = unique_test_home("tun-port-change");
        let mut sup = build_stress_supervisor(&home, 61001, 1);
        sup.tun_enabled = true;
        sup.tun_active_owner = true;
        sup.effective_mixed_port = 27890;
        sup.runtime.mixed_port = 27890;
        let effective = "{\"mixed-port\":27890,\"rules\":[\"MATCH,DIRECT\"]}\n";
        fs::write(&sup.paths.effective_config, effective).unwrap();
        let captured: Arc<std::sync::Mutex<Vec<(String, u16)>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let captured_for_hook = Arc::clone(&captured);
        sup.tun_runtime_hook = Some(Box::new(move |_path, yaml, port| {
            captured_for_hook
                .lock()
                .expect("capture lock")
                .push((yaml.to_string(), port));
            Ok(())
        }));
        sup.apply_tun_runtime_after_port_change()
            .expect("TUN runtime port apply");
        let seen = captured.lock().expect("capture lock");
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].1, 27890);
        assert!(seen[0].0.contains("\"mixed-port\":27890"));
        assert!(sup.tun_last_error.is_empty());
        assert_eq!(
            sup.snapshot().supervisor_version,
            weir_contract::build_info::DISPLAY_VERSION
        );
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn tun_port_change_failure_surfaces_error_and_keeps_last_error() {
        let home = unique_test_home("tun-port-failure");
        let mut sup = build_stress_supervisor(&home, 61002, 1);
        sup.tun_enabled = true;
        sup.tun_active_owner = true;
        sup.effective_mixed_port = 27891;
        fs::write(
            &sup.paths.effective_config,
            "{\"mixed-port\":27891,\"rules\":[\"MATCH,DIRECT\"]}\n",
        )
        .unwrap();
        sup.tun_runtime_hook = Some(Box::new(|_path, _yaml, _port| {
            Err("simulated TUN staged reload failure".to_string())
        }));
        let err = sup
            .apply_tun_runtime_after_port_change()
            .expect_err("TUN reload failure");
        assert_eq!(err.code, "TUN_STAGE_FAILED");
        assert_eq!(sup.tun_last_error, "simulated TUN staged reload failure");
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn tun_active_pipeline_config_disables_client_hot_reload() {
        let home = unique_test_home("tun-pipeline-core-running");
        let mut sup = build_stress_supervisor(&home, 61003, 1);
        assert!(sup.pipeline_config(true).core_running);
        sup.tun_enabled = true;
        sup.tun_active_owner = true;
        assert!(
            !sup.pipeline_config(true).core_running,
            "TUN-hosted core must never receive a client-path config PUT"
        );
        sup.tun_active_owner = false;
        assert!(sup.pipeline_config(true).core_running);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn tun_active_profile_apply_stages_service_config_without_client_put() {
        let (api_port, stats, stop_api, api_thread) = spawn_fake_mihomo_api(0);
        let home = unique_test_home("tun-profile-stage-only");
        let mut sup = build_stress_supervisor(&home, api_port, 1);
        sup.tun_enabled = true;
        sup.tun_active_owner = true;
        let staged = Arc::new(std::sync::Mutex::new(Vec::<(
            std::path::PathBuf,
            String,
            u16,
        )>::new()));
        let staged_hook = Arc::clone(&staged);
        sup.tun_runtime_hook = Some(Box::new(move |path, yaml, port| {
            staged_hook.lock().expect("stage lock").push((
                path.to_path_buf(),
                yaml.to_string(),
                port,
            ));
            Ok(())
        }));
        let raw = "proxies:\n  - { name: Tokyo-01, type: trojan, server: a.example.test, port: 443, password: p }\n";
        let cleaned = crate::subscription::clean_local_import(raw).expect("clean candidate");
        let composed = json!({
            "mixed-port": sup.runtime.mixed_port,
            "proxies": [{"name": "Tokyo-01", "type": "trojan", "server": "a.example.test", "port": 443}],
            "proxy-groups": [{"name": "Proxy", "type": "Selector", "proxies": ["Tokyo-01"]}]
        })
        .to_string();
        sup.finish_profile_job(
            ProfileJob::LocalImport {
                name: "reimport".to_string(),
                raw_yaml: raw.to_string(),
                cleaned,
            },
            Ok(PreparedConfig {
                text: composed.clone(),
                mixed_port: None,
            }),
        );
        assert_eq!(
            stats.config_puts.load(Ordering::SeqCst),
            0,
            "TUN-active profile apply must not PUT the client config path"
        );
        let staged = staged.lock().expect("stage lock");
        assert_eq!(staged.len(), 1, "TUN runtime must be staged exactly once");
        assert_eq!(staged[0].0, sup.paths.effective_config);
        assert!(staged[0].1.contains("Tokyo-01"));
        assert_eq!(staged[0].2, sup.effective_mixed_port);
        drop(staged);
        assert_eq!(
            fs::read_to_string(&sup.paths.effective_config).unwrap(),
            composed
        );
        assert!(sup.config.verified);
        assert!(sup.config.error.is_none());
        assert!(sup.snapshot().subscriptions.has_profile);
        assert!(sup.tun_last_error.is_empty());
        stop_api.store(true, Ordering::Release);
        api_thread.join().expect("join fake api");
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn tun_delete_last_profile_disables_tun_and_reimport_succeeds() {
        let (api_port, stats, stop_api, api_thread) = spawn_fake_mihomo_api(0);
        let home = unique_test_home("tun-delete-reimport");
        let mut sup = build_stress_supervisor(&home, api_port, 1);
        let raw = "proxies:\n  - { name: Only-01, type: trojan, server: a.example.test, port: 443, password: p }\n";
        let cleaned = sup
            .subscriptions
            .prepare_local("only", raw)
            .expect("prepare local");
        sup.subscriptions
            .commit_local("only", raw, &cleaned)
            .expect("commit local");
        fs::write(&sup.paths.profile_yaml, cleaned.yaml.as_bytes()).unwrap();
        let id = sup.subscriptions.snapshot().entries[0].id.clone();
        sup.tun_enabled = true;
        sup.tun_active_owner = true;
        sup.tun_core_pid = Some(4242);
        let disable_calls = Arc::new(AtomicUsize::new(0));
        let disable_count = Arc::clone(&disable_calls);
        sup.tun_disable_hook = Some(Box::new(move || {
            disable_count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }));
        let stage_calls = Arc::new(AtomicUsize::new(0));
        let stage_count = Arc::clone(&stage_calls);
        sup.tun_runtime_hook = Some(Box::new(move |_path, _yaml, _port| {
            stage_count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }));

        let response = sup.execute_request(RpcRequest {
            v: CONTRACT_VERSION,
            id: 1,
            auth: "stress-token".to_string(),
            op: "subscription_delete".to_string(),
            params: json!({ "id": id }),
            source: "ui".to_string(),
        });
        assert!(response.ok, "{:?}", response.error);
        assert_eq!(disable_calls.load(Ordering::SeqCst), 1);
        assert_eq!(stage_calls.load(Ordering::SeqCst), 0);
        assert!(!sup.tun_enabled);
        assert!(!sup.tun_active_owner);
        assert!(sup.tun_core_pid.is_none());
        assert!(!sup.paths.profile_yaml.exists());
        let snapshot = sup.snapshot();
        assert!(snapshot.subscriptions.entries.is_empty());
        assert!(!snapshot.subscriptions.has_profile);
        assert!(!snapshot.tun.enabled);

        let raw_again = "proxies:\n  - { name: Again-01, type: trojan, server: b.example.test, port: 443, password: p }\n";
        let cleaned_again =
            crate::subscription::clean_local_import(raw_again).expect("clean again");
        let composed_again = json!({
            "mixed-port": sup.runtime.mixed_port,
            "proxies": [{"name": "Again-01", "type": "trojan", "server": "b.example.test", "port": 443}],
            "proxy-groups": [{"name": "Proxy", "type": "Selector", "proxies": ["Again-01"]}]
        })
        .to_string();
        sup.finish_profile_job(
            ProfileJob::LocalImport {
                name: "again".to_string(),
                raw_yaml: raw_again.to_string(),
                cleaned: cleaned_again,
            },
            Ok(PreparedConfig {
                text: composed_again.clone(),
                mixed_port: None,
            }),
        );
        assert_eq!(
            stats.config_puts.load(Ordering::SeqCst),
            1,
            "reimport must hot reload the normal core after TUN is disabled"
        );
        assert_eq!(stage_calls.load(Ordering::SeqCst), 0);
        assert_eq!(disable_calls.load(Ordering::SeqCst), 1);
        assert!(!sup.tun_enabled);
        assert!(sup.paths.profile_yaml.exists());
        assert_eq!(
            fs::read_to_string(&sup.paths.effective_config).unwrap(),
            composed_again
        );
        let snapshot = sup.snapshot();
        assert_eq!(snapshot.subscriptions.entries.len(), 1);
        assert!(snapshot.subscriptions.has_profile);
        assert!(sup.config.verified);
        stop_api.store(true, Ordering::Release);
        api_thread.join().expect("join fake api");
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn after_delete_config_job_disables_tun_without_staging_empty_config() {
        let (api_port, stats, stop_api, api_thread) = spawn_fake_mihomo_api(0);
        let home = unique_test_home("after-delete-tun-disabled");
        let mut sup = build_stress_supervisor(&home, api_port, 1);
        sup.tun_enabled = true;
        sup.tun_active_owner = true;
        sup.tun_core_pid = Some(777);
        let disable_calls = Arc::new(AtomicUsize::new(0));
        let disable_count = Arc::clone(&disable_calls);
        sup.tun_disable_hook = Some(Box::new(move || {
            disable_count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }));
        let stage_calls = Arc::new(AtomicUsize::new(0));
        let stage_count = Arc::clone(&stage_calls);
        sup.tun_runtime_hook = Some(Box::new(move |_path, _yaml, _port| {
            stage_count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }));
        sup.finish_config_job(
            ConfigJobKind::AfterDelete,
            Ok(PreparedConfig {
                text: "{\"mixed-port\":53670,\"rules\":[\"MATCH,DIRECT\"]}".to_string(),
                mixed_port: None,
            }),
        );
        assert_eq!(disable_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            stats.config_puts.load(Ordering::SeqCst),
            0,
            "no profile delete may push an empty config to a live TUN core"
        );
        assert_eq!(stage_calls.load(Ordering::SeqCst), 0);
        assert!(!sup.tun_enabled);
        assert!(!sup.tun_active_owner);
        assert!(sup.tun_core_pid.is_none());
        assert!(sup.config.verified);
        assert!(sup.config.error.is_none());
        stop_api.store(true, Ordering::Release);
        api_thread.join().expect("join fake api");
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn ordinary_delete_last_profile_and_reimport_use_client_hot_reload() {
        let (api_port, stats, stop_api, api_thread) = spawn_fake_mihomo_api(0);
        let home = unique_test_home("ordinary-delete-reimport");
        let mut sup = build_stress_supervisor(&home, api_port, 1);
        assert!(!sup.tun_enabled);
        let raw = "proxies:\n  - { name: Normal-01, type: trojan, server: a.example.test, port: 443, password: p }\n";
        let cleaned = sup
            .subscriptions
            .prepare_local("normal", raw)
            .expect("prepare local");
        sup.subscriptions
            .commit_local("normal", raw, &cleaned)
            .expect("commit local");
        fs::write(&sup.paths.profile_yaml, cleaned.yaml.as_bytes()).unwrap();
        let id = sup.subscriptions.snapshot().entries[0].id.clone();
        let deleted = sup.subscriptions.delete(&id).expect("delete last profile");
        assert_eq!(deleted.as_deref(), Some(""));
        assert!(sup.paths.active_profile().is_none());
        sup.finish_config_job(
            ConfigJobKind::AfterDelete,
            Ok(PreparedConfig {
                text: "{\"mixed-port\":53670,\"rules\":[\"MATCH,DIRECT\"]}".to_string(),
                mixed_port: None,
            }),
        );
        assert_eq!(stats.config_puts.load(Ordering::SeqCst), 1);
        assert!(sup.config.verified);
        assert!(!sup.snapshot().subscriptions.has_profile);

        let raw_again = "proxies:\n  - { name: Normal-02, type: trojan, server: b.example.test, port: 443, password: p }\n";
        let cleaned_again =
            crate::subscription::clean_local_import(raw_again).expect("clean again");
        let composed_again = json!({
            "mixed-port": sup.runtime.mixed_port,
            "proxies": [{"name": "Normal-02", "type": "trojan", "server": "b.example.test", "port": 443}],
            "proxy-groups": [{"name": "Proxy", "type": "Selector", "proxies": ["Normal-02"]}]
        })
        .to_string();
        sup.finish_profile_job(
            ProfileJob::LocalImport {
                name: "normal-again".to_string(),
                raw_yaml: raw_again.to_string(),
                cleaned: cleaned_again,
            },
            Ok(PreparedConfig {
                text: composed_again.clone(),
                mixed_port: None,
            }),
        );
        assert_eq!(stats.config_puts.load(Ordering::SeqCst), 2);
        assert!(sup.config.verified);
        assert!(!sup.tun_enabled);
        assert!(sup.paths.profile_yaml.exists());
        let snapshot = sup.snapshot();
        assert_eq!(snapshot.subscriptions.entries.len(), 1);
        assert!(snapshot.subscriptions.has_profile);
        stop_api.store(true, Ordering::Release);
        api_thread.join().expect("join fake api");
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn service_not_installed_guard_is_actionable_blocks_pipe_probe() {
        let home = unique_test_home("tun-not-installed-guard");
        let mut sup = build_stress_supervisor(&home, 1, 1);
        let scm = tun::ScmState::default();
        let alignment = tun::evaluate_alignment(
            false,
            false,
            None,
            None,
            None,
            tun::BUNDLED_TUN_SERVICE_VERSION,
        );
        let err = sup
            .guard_tun_service_for_enable(scm, &alignment)
            .expect_err("missing service must be rejected before any pipe probe");
        assert_eq!(err.code, "TUN_SERVICE_NOT_INSTALLED");
        assert!(
            err.message.contains(weir_text!("安装", "install")),
            "{}",
            err.message
        );
        assert!(
            err.message.contains("设置") || err.message.contains("Settings"),
            "{}",
            err.message
        );
        assert!(!sup.tun_enabled);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn stale_tun_service_hash_mismatch_blocks_enable_and_startup_adoption() {
        let current = tun::ServiceProtocolInfo {
            build_version: tun::BUNDLED_TUN_SERVICE_VERSION.to_string(),
            epoch: tun::PROTOCOL_EPOCH,
            revision: tun::MIN_SERVICE_REVISION,
            min_client_revision: 2,
            binary_sha256: "same".to_string(),
            seed_and_remote_provider: true,
        };
        let stale = tun::evaluate_alignment(
            true,
            true,
            Some(&current),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
            tun::BUNDLED_TUN_SERVICE_VERSION,
        );
        assert!(stale.upgrade_required, "{}", stale.detail);
        assert!(stale.detail.contains("differs"), "{}", stale.detail);
        assert!(!tun_core_adoption_allowed(&stale));
        let error = tun_service_upgrade_error(&stale).expect("stale service must be rejected");
        assert_eq!(error.code, "TUN_SERVICE_UNAVAILABLE");
        assert_eq!(error.message, tun::service_upgrade_required_message());
        assert!(
            error.message.contains("更新服务") || error.message.contains("Update service"),
            "{}",
            error.message
        );

        let home = unique_test_home("tun-hash-mismatch");
        let mut sup = build_stress_supervisor(&home, 1, 1);
        sup.core_running = true;
        sup.healthy = true;
        sup.tun_enabled = false;
        let scm = tun::ScmState {
            installed: true,
            running: true,
            pid: None,
        };
        let err = sup
            .guard_tun_service_for_enable(scm, &stale)
            .expect_err("stale installed service must not start");
        assert_eq!(err.code, "TUN_SERVICE_UNAVAILABLE");
        assert!(sup.tun_service_upgrade_required);
        assert!(sup.tun_service_alignment.contains("differs"));
        assert!(!sup.tun_enabled, "rejected enable must not mark TUN active");

        let aligned = tun::evaluate_alignment(
            true,
            true,
            Some(&current),
            Some("same"),
            Some("same"),
            tun::BUNDLED_TUN_SERVICE_VERSION,
        );
        assert!(!aligned.upgrade_required, "{}", aligned.detail);
        assert!(tun_core_adoption_allowed(&aligned));
        assert!(tun_service_upgrade_error(&aligned).is_none());
        sup.guard_tun_service_for_enable(scm, &aligned)
            .expect("aligned service passes enable guard");
        assert!(!sup.tun_service_upgrade_required);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn legacy_tun_service_without_capability_blocks_enable_with_bilingual_guidance() {
        let home = unique_test_home("tun-legacy-capability");
        let mut sup = build_stress_supervisor(&home, 1, 1);
        sup.core_running = true;
        sup.healthy = true;
        sup.tun_enabled = false;
        let scm = tun::ScmState {
            installed: true,
            running: true,
            pid: None,
        };
        let legacy = tun::ServiceProtocolInfo {
            build_version: tun::BUNDLED_TUN_SERVICE_VERSION.to_string(),
            epoch: tun::PROTOCOL_EPOCH,
            revision: 6,
            min_client_revision: 2,
            binary_sha256: String::new(),
            seed_and_remote_provider: false,
        };
        let stale = tun::evaluate_alignment(
            true,
            true,
            Some(&legacy),
            None,
            Some("bundled-sha"),
            tun::BUNDLED_TUN_SERVICE_VERSION,
        );
        assert!(stale.upgrade_required, "{}", stale.detail);
        let err = sup
            .guard_tun_service_for_enable(scm, &stale)
            .expect_err("legacy service must block enable without disk hash access");
        assert_eq!(err.code, "TUN_SERVICE_UNAVAILABLE");
        assert_eq!(err.message, tun::service_upgrade_required_message());
        assert!(sup.tun_service_upgrade_required);
        assert!(!sup.tun_enabled, "rejected enable must not mark TUN active");

        let current = tun::ServiceProtocolInfo {
            build_version: tun::BUNDLED_TUN_SERVICE_VERSION.to_string(),
            epoch: tun::PROTOCOL_EPOCH,
            revision: 6,
            min_client_revision: 2,
            binary_sha256: "bundled-sha".to_string(),
            seed_and_remote_provider: true,
        };
        let aligned = tun::evaluate_alignment(
            true,
            true,
            Some(&current),
            None,
            Some("bundled-sha"),
            tun::BUNDLED_TUN_SERVICE_VERSION,
        );
        assert!(!aligned.upgrade_required, "{}", aligned.detail);
        sup.guard_tun_service_for_enable(scm, &aligned)
            .expect("capable service must pass enable guard");
        assert!(!sup.tun_service_upgrade_required);

        let legacy_error = tun::service_upgrade_required_error();
        sup.mark_tun_sync_failure(&legacy_error);
        assert!(sup.tun_service_upgrade_required);
        assert_eq!(sup.tun_last_error, tun::service_upgrade_required_message());
        assert!(
            !sup.tun_last_error.contains("copied asset")
                && !sup.tun_last_error.contains("remote provider")
        );
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn tun_service_update_pre_disable_and_finish_cleanup_converge_state() {
        let home = unique_test_home("tun-update-state");
        let mut sup = build_stress_supervisor(&home, 1, 1);
        sup.tun_enabled = true;
        sup.tun_active_owner = true;
        sup.tun_core_pid = Some(4242);
        fs::write(
            tun::session_path(&sup.paths),
            br#"{"generation":7,"token":"test-token"}"#,
        )
        .unwrap();
        let disable_calls = Arc::new(AtomicUsize::new(0));
        let disable_calls_hook = Arc::clone(&disable_calls);
        sup.tun_disable_hook = Some(Box::new(move || {
            disable_calls_hook.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }));
        let revision = sup.revision;
        sup.prepare_tun_service_update()
            .expect("pre-disable succeeds before update");
        assert_eq!(disable_calls.load(Ordering::SeqCst), 1);
        assert!(!sup.tun_enabled);
        assert!(!sup.tun_active_owner);
        assert_eq!(sup.tun_core_pid, None);
        assert!(!tun::session_path(&sup.paths).exists());
        assert!(sup.revision > revision);

        sup.tun_enabled = true;
        sup.tun_active_owner = true;
        sup.tun_core_pid = Some(5151);
        sup.tun_disable_hook = Some(Box::new(|| {
            Err(TunError::new("TUN_STOP_FAILED", "simulated stop failure"))
        }));
        let err = sup
            .prepare_tun_service_update()
            .expect_err("failed stop must abort update pre-disable");
        assert_eq!(err.code, "TUN_STOP_FAILED");
        assert!(sup.tun_enabled);
        assert!(sup.tun_active_owner);
        assert_eq!(sup.tun_core_pid, Some(5151));

        fs::write(
            tun::session_path(&sup.paths),
            br#"{"generation":8,"token":"stale-token"}"#,
        )
        .unwrap();
        sup.clear_tun_runtime_state();
        assert!(!sup.tun_enabled);
        assert!(!sup.tun_active_owner);
        assert_eq!(sup.tun_core_pid, None);
        assert!(!tun::session_path(&sup.paths).exists());

        let stale = tun::ServiceAlignment {
            upgrade_required: true,
            epoch: tun::PROTOCOL_EPOCH,
            installed_version: tun::BUNDLED_TUN_SERVICE_VERSION.to_string(),
            detail: "installed service binary differs from bundled bin/weir-tun-service.exe"
                .to_string(),
        };
        sup.tun_installed = true;
        sup.apply_tun_alignment(&stale);
        assert!(sup.tun_service_upgrade_required);
        assert_eq!(sup.tun_service_alignment, stale.detail);
        let aligned = tun::ServiceAlignment {
            upgrade_required: false,
            epoch: tun::PROTOCOL_EPOCH,
            installed_version: tun::BUNDLED_TUN_SERVICE_VERSION.to_string(),
            detail: "service matches bundled release".to_string(),
        };
        sup.apply_tun_alignment(&aligned);
        assert!(!sup.tun_service_upgrade_required);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn audit_subject_redacts_subscription_edit_url_and_schedule_metadata() {
        let subject = audit_subject(
            "subscription_edit",
            &json!({
                "id": "sub",
                "remark": "primary",
                "url": "https://sub.example.test/api?token=must-not-leak"
            }),
        );
        assert_eq!(subject, "[redacted-url]");
        assert!(!subject.contains("must-not-leak"));
        assert_eq!(
            audit_subject(
                "subscription_set_auto",
                &json!({"id": "sub", "auto_interval_hours": 12})
            ),
            "subscription-schedule"
        );
    }

    #[test]
    fn resume_check_and_due_subscription_refresh_converge_without_deadlock_and_keep_last_good() {
        use std::io::{Read, Write};

        let home = unique_test_home("resume-sub-refresh-race");
        let paths = RuntimePaths::new(&home);
        paths.ensure_dirs().expect("runtime dirs");
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind slow 500 server");
        let port = listener.local_addr().expect("slow server addr").port();
        let server = std::thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            std::thread::sleep(Duration::from_millis(250));
            let _ = stream.write_all(
                b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        });

        let schedules = [
            (
                "sub12",
                12u16,
                "proxies:\n  - { name: n12, type: trojan, server: a.example.test, port: 443, password: p }\n",
            ),
            (
                "sub24",
                24u16,
                "proxies:\n  - { name: n24, type: trojan, server: b.example.test, port: 443, password: p }\n",
            ),
            (
                "sub72",
                72u16,
                "proxies:\n  - { name: n72, type: trojan, server: c.example.test, port: 443, password: p }\n",
            ),
        ];
        let entries: Vec<Value> = schedules
            .iter()
            .map(|(id, hours, _)| {
                json!({
                    "id": id,
                    "name": id,
                    "url": format!("http://127.0.0.1:{port}/{id}.yaml"),
                    "auto_update": true,
                    "auto_interval_hours": hours,
                    "last_success_unix": 0
                })
            })
            .collect();
        fs::create_dir_all(home.join("subscriptions")).expect("create subscription store dir");
        for (id, _, yaml) in schedules {
            fs::write(crate::subscription::saved_path(&home, id), yaml).expect("seed last-good");
        }
        fs::write(
            home.join("subscriptions.json"),
            serde_json::to_vec(&json!({
                "version": 1,
                "active_id": "sub12",
                "entries": entries
            }))
            .expect("encode store"),
        )
        .expect("write store");
        let profile_last_good = b"resume-last-good-profile";
        fs::write(&paths.profile_yaml, profile_last_good).expect("seed active profile");

        let mut sup = build_stress_supervisor(&home, 1, 1);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        let plan = sup.subscriptions.due_schedule_plan(now);
        assert_eq!(
            plan.iter().map(|(id, _)| id.as_str()).collect::<Vec<_>>(),
            vec!["sub12", "sub24", "sub72"]
        );
        assert_eq!(
            plan.iter().map(|(_, hours)| *hours).collect::<Vec<_>>(),
            vec![12, 24, 72]
        );

        sup.maybe_auto_refresh_subscription();
        assert!(
            sup.subscriptions.is_busy(),
            "scheduled refresh should be in flight while resume_check runs"
        );
        let resume = sup.reconcile_after_resume();
        assert_eq!(resume["status"], "recovering");
        assert_eq!(resume["action"], "core_restart_scheduled");
        assert!(sup.next_core_restart_at.is_some());

        let deadline = Instant::now() + Duration::from_secs(5);
        while sup.subscriptions.has_pending() {
            sup.harvest_subscription();
            if sup.subscriptions.has_pending() {
                assert!(
                    Instant::now() < deadline,
                    "resume_check and scheduled refresh must converge without deadlock"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        assert!(server.join().is_ok(), "local 500 server should finish");
        assert_eq!(
            fs::read(&paths.profile_yaml).expect("read active profile"),
            profile_last_good,
            "failed scheduled refresh must not overwrite the active last-good profile"
        );
        assert_eq!(
            fs::read(crate::subscription::saved_path(&home, "sub12"))
                .expect("read saved subscription"),
            schedules[0].2.as_bytes(),
            "failed scheduled refresh must keep the saved last-good YAML"
        );
        let snapshot = sup.subscriptions.snapshot();
        assert_eq!(snapshot.active_id, "sub12");
        assert!(!snapshot.busy);
        assert!(
            snapshot.entries[0].last_error.contains("last-good")
                || snapshot.entries[0]
                    .last_error
                    .contains(weir_text!("上一份可用配置", "last-good")),
            "failure notice must mention last-good retention: {}",
            snapshot.entries[0].last_error
        );
        let stored: Value = serde_json::from_slice(
            &fs::read(home.join("subscriptions.json")).expect("read persisted store"),
        )
        .expect("parse persisted store");
        assert_eq!(stored["entries"][0]["auto_failures"], 1);
        assert!(
            stored["entries"][0]["last_auto_attempt_unix"]
                .as_u64()
                .unwrap_or(0)
                > 0
        );
        let _ = fs::remove_dir_all(&home);
    }
}
