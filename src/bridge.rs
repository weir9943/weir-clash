use std::net::{SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::sync::mpsc::{Receiver, Sender, channel, sync_channel};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use serde_json::json;
use weir_contract::{
    CORE_EXE_NAME, ControlInfo, RpcResponse, RuntimePaths, SupervisorSnapshot, instance,
    read_control_info, resolve_bin_tool, resolve_home, rpc_call_from,
};

pub const BRIDGE_INTERVAL: Duration = Duration::from_millis(200);
const SNAPSHOT_FAILURE_LIMIT: u32 = 4;
const SLOW_FAILURE_LIMIT: u32 = 8;
const RESPAWN_BACKOFF: Duration = Duration::from_secs(2);
const RESPAWN_BACKOFF_MAX: Duration = Duration::from_secs(30);
const UI_TOKEN_ENV: &str = "WEIR_UI_TOKEN";
const UI_TOKEN_FILE: &str = "ui.token";
const CONTROL_VERIFY_ERROR_PREFIX: &str = "control endpoint verification failed";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TransportFailure {
    Slow,
    Dead,
}

fn valid_hex64(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn random_ui_token() -> Result<String, String> {
    let mut bytes = [0_u8; 32];
    #[cfg(target_os = "windows")]
    {
        #[link(name = "bcrypt")]
        unsafe extern "system" {
            fn BCryptGenRandom(
                algorithm: *mut std::ffi::c_void,
                buffer: *mut u8,
                len: u32,
                flags: u32,
            ) -> i32;
        }
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                bytes.as_mut_ptr(),
                bytes.len() as u32,
                2,
            )
        };
        if status != 0 {
            return Err(format!("BCryptGenRandom failed with status {status}"));
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        return Err("no operating-system CSPRNG is available for the UI token".to_string());
    }
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn env_ui_token() -> Option<String> {
    std::env::var(UI_TOKEN_ENV)
        .ok()
        .map(|value| value.trim().to_ascii_lowercase())
        .filter(|value| valid_hex64(value))
}

fn file_ui_token(paths: &RuntimePaths) -> Option<String> {
    std::fs::read_to_string(paths.run.join(UI_TOKEN_FILE))
        .ok()
        .map(|value| value.trim().to_ascii_lowercase())
        .filter(|value| valid_hex64(value))
}

fn initial_ui_token(paths: &RuntimePaths) -> Result<String, String> {
    if let Some(token) = env_ui_token().or_else(|| file_ui_token(paths)) {
        Ok(token)
    } else {
        random_ui_token()
    }
}

fn reload_ui_token(paths: &RuntimePaths, current: &mut String) -> bool {
    let candidate = file_ui_token(paths).or_else(env_ui_token);
    if let Some(candidate) = candidate
        && candidate != *current
    {
        *current = candidate;
        return true;
    }
    false
}

fn classify_transport_failure(err: &str, port: u16) -> TransportFailure {
    let lower = err.to_ascii_lowercase();
    if lower.contains("timed out")
        || lower.contains("timeout")
        || lower.contains("would block")
        || lower.contains("wouldblock")
        || lower.contains("10060")
    {
        return TransportFailure::Slow;
    }
    // Explicit refusal is conclusive; probing afterwards can race with
    // ephemeral port reuse and misclassify a dead endpoint as slow.
    if lower.contains("connection refused")
        || lower.contains("actively refused")
        || lower.contains("10061")
    {
        return TransportFailure::Dead;
    }
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    if TcpStream::connect_timeout(&addr, Duration::from_millis(120)).is_ok() {
        return TransportFailure::Slow;
    }
    TransportFailure::Dead
}

fn control_port_accepts(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&addr, Duration::from_millis(120)).is_ok()
}

pub(crate) fn version_mismatch_notice(
    ui_version: &str,
    disk_version: Option<&str>,
    supervisor_version: Option<&str>,
) -> String {
    format!(
        weir_contract::weir_text!(
            "程序目录版本不一致（Weir.exe v{} / bin\\weir.exe v{} / 后台核心 v{}）：请下载最新安装包覆盖安装一次以修复；不兼容操作已快速结束",
            "Program directory version mismatch (Weir.exe v{} / bin\\weir.exe v{} / supervisor v{}): reinstall the latest package over this folder once to repair. Incompatible operations fail fast."
        ),
        ui_version,
        disk_version.unwrap_or("?"),
        supervisor_version.unwrap_or("?")
    )
}

/// Canonical path of the supervisor binary expected to own the control port.
fn expected_control_exe() -> Option<String> {
    resolve_bin_tool(CORE_EXE_NAME).map(|path| {
        std::fs::canonicalize(&path)
            .unwrap_or(path)
            .to_string_lossy()
            .to_string()
    })
}

fn control_info_is_trusted(info: &ControlInfo, expected_exe: Option<&str>) -> bool {
    instance::verify_control_endpoint(info, expected_exe).is_ok()
}

/// Port from a verified control record; an unrelated listener on a stale or
/// fixed port is never treated as a live supervisor.
fn trusted_control_port(paths: &RuntimePaths, expected_exe: Option<&str>) -> Option<u16> {
    let info = read_control_info(&paths.control_file)?;
    (info.port != 0 && control_info_is_trusted(&info, expected_exe)).then_some(info.port)
}

#[allow(clippy::too_many_arguments)]
fn call_ui(
    info: &ControlInfo,
    ui_token: &mut String,
    paths: &RuntimePaths,
    expected_exe: Option<&str>,
    seq: u64,
    op: &str,
    params: serde_json::Value,
    timeout: Duration,
) -> Result<RpcResponse, String> {
    let verify = || {
        instance::verify_control_endpoint(info, expected_exe)
            .map_err(|err| format!("{CONTROL_VERIFY_ERROR_PREFIX}: {err}"))
    };
    verify()?;
    let first = rpc_call_from(info.port, ui_token, seq, op, params.clone(), timeout, "ui");
    if let Ok(response) = &first
        && !response.ok
        && response
            .error
            .as_ref()
            .is_some_and(|error| error.code == "UNAUTHORIZED")
        && reload_ui_token(paths, ui_token)
    {
        verify()?;
        return rpc_call_from(info.port, ui_token, seq, op, params, timeout, "ui");
    }
    first
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LossRecovery {
    Wait,
    WaitBackoff,
    RespawnNow,
    QuitNow,
}

/// Distinguishes an intentional full quit (pipe signal or marker) from an
/// unexpected L1 loss that the shell should heal by respawning the supervisor.
fn loss_recovery_action(
    exit_requested: bool,
    quit_marker: bool,
    failures: u32,
    cooldown_ready: bool,
) -> LossRecovery {
    if exit_requested || quit_marker {
        LossRecovery::QuitNow
    } else if failures < SNAPSHOT_FAILURE_LIMIT {
        LossRecovery::Wait
    } else if cooldown_ready {
        LossRecovery::RespawnNow
    } else {
        LossRecovery::WaitBackoff
    }
}

fn quit_marker_present(paths: &RuntimePaths) -> bool {
    paths.run.join(weir_contract::SHELL_QUIT_MARKER).is_file()
}

fn shell_quit_pending(paths: &RuntimePaths) -> bool {
    crate::runtime::shell_exit_requested() || quit_marker_present(paths)
}

fn handle_shell_quit(paths: &RuntimePaths) -> bool {
    if !shell_quit_pending(paths) {
        return false;
    }
    if quit_marker_present(paths) && !crate::runtime::shell_exit_requested() {
        // The /quit pipe may have been missed (UI busy/not ready); the marker
        // still closes the shell and suppresses supervisor auto-respawn.
        crate::runtime::schedule_shell_exit();
    }
    tracing::info!(
        target: "weir::bridge",
        "intentional shell quit detected; stopping supervisor auto-respawn"
    );
    true
}

fn read_fresh_control_with_verifier(
    paths: &RuntimePaths,
    rejected: Option<&(u16, String)>,
    verify: impl Fn(&ControlInfo) -> bool,
) -> Option<ControlInfo> {
    let info = read_control_info(&paths.control_file)?;
    if rejected.is_some_and(|(port, token)| *port == info.port && *token == info.token) {
        return None;
    }
    if !verify(&info) {
        tracing::debug!(
            target: "weir::bridge",
            port = info.port,
            "control endpoint failed owner verification; refusing to send credentials"
        );
        return None;
    }
    Some(info)
}

fn read_fresh_control(
    paths: &RuntimePaths,
    rejected: Option<&(u16, String)>,
    expected_exe: Option<&str>,
) -> Option<ControlInfo> {
    read_fresh_control_with_verifier(paths, rejected, |info| {
        control_info_is_trusted(info, expected_exe)
    })
}

#[derive(Clone, Debug)]
pub enum BridgeCommand {
    RevalidateConfig,
    SetPreferredMixedPort {
        port: Option<u16>,
        request_seq: u64,
    },
    SetMode(String),
    SetSystemProxy(bool),
    SetCoreEnabled(bool),
    SelectProxy {
        group: String,
        name: String,
    },
    TestDelays(Vec<String>),
    CloseConnection(String),
    SetTunEnabled(bool),
    InstallTunService,
    UninstallTunService,
    UpdateTunService,
    ClearPausedTakeover,
    SubscriptionAdd {
        url: String,
        name: Option<String>,
    },
    SubscriptionImportYaml {
        name: String,
        yaml: String,
    },
    LocalNodesImport {
        text: String,
    },
    SubscriptionSelect(String),
    SubscriptionRefresh(String),
    SubscriptionDelete(String),
    SubscriptionSetAuto {
        id: String,
        auto: bool,
    },
    SetAppWhitelist {
        enabled: bool,
        target_group: String,
        apps: Vec<(String, String)>,
    },
    NodeDetail {
        name: String,
        group: String,
    },
    UwpList,
    UwpExempt {
        target: Option<String>,
        all: bool,
        exempt: bool,
    },
    UwpClear,
}

#[derive(Clone, Debug)]
pub enum BridgeEvent {
    Snapshot(Box<SupervisorSnapshot>),
    Offline(String),
    HandshakeNotice(String),
    ActionResult {
        op: &'static str,
        ok: bool,
        message: String,
    },
    Data {
        op: &'static str,
        ok: bool,
        data: serde_json::Value,
        message: String,
    },
    PortApplyResult {
        request_seq: u64,
        ok: bool,
        message: String,
        conflict: Option<u16>,
        actual_port: Option<u16>,
    },
}

pub struct BridgeHandle {
    pub rx: Receiver<BridgeEvent>,
    tx: Sender<BridgeCommand>,
    visible: Arc<(Mutex<bool>, Condvar)>,
}

impl BridgeHandle {
    pub fn send(&self, command: BridgeCommand) {
        let _ = self.tx.send(command);
    }

    /// Pauses/resumes the 5 Hz snapshot poller. While hidden the bridge thread parks
    /// on a condvar so the UI process performs zero polling work (0 Hz).
    pub fn set_visible(&self, visible: bool) {
        let (lock, cv) = &*self.visible;
        if let Ok(mut guard) = lock.lock() {
            *guard = visible;
            if visible {
                cv.notify_all();
            }
        }
    }
}

pub(crate) fn os_thread_id() -> u32 {
    #[cfg(target_os = "windows")]
    unsafe {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetCurrentThreadId() -> u32;
        }
        GetCurrentThreadId()
    }
    #[cfg(not(target_os = "windows"))]
    {
        0
    }
}

fn wait_until_visible(visible: &Arc<(Mutex<bool>, Condvar)>) {
    let (lock, cv) = &**visible;
    let mut guard = match lock.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    if !*guard {
        tracing::info!(
            target: "weir::bridge",
            tid = os_thread_id(),
            "snapshot poller parked (window hidden, 0 Hz)"
        );
    }
    while !*guard {
        guard = match cv.wait(guard) {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
    }
}

pub fn spawn_bridge() -> BridgeHandle {
    let (event_tx, event_rx) = sync_channel::<BridgeEvent>(16);
    let (cmd_tx, cmd_rx) = channel::<BridgeCommand>();
    let visible = Arc::new((Mutex::new(true), Condvar::new()));
    let thread_visible = visible.clone();

    std::thread::Builder::new()
        .name("weir-bridge".into())
        .spawn(move || {
            let paths = RuntimePaths::new(resolve_home());
            let expected_exe = expected_control_exe();
            let mut control: Option<ControlInfo> = None;
            let mut rejected_control: Option<(u16, String)> = None;
            let mut seq = 1u64;
            let mut consecutive_failures = 0u32;
            let mut slow_failures = 0u32;
            let mut offline_announced = false;
            let mut next_spawn = Instant::now();
            let mut last_error = String::new();
            let mut ui_token = match initial_ui_token(&paths) {
                Ok(token) => token,
                Err(error) => {
                    tracing::error!(
                        target: "weir::bridge",
                        "cannot initialize the UI token: {error}"
                    );
                    return;
                }
            };
            let mut respawn_backoff = RESPAWN_BACKOFF;
            let ui_version = weir_contract::build_info::DISPLAY_VERSION;
            let install_root = std::env::current_exe()
                .ok()
                .and_then(|exe| exe.parent().map(std::path::Path::to_path_buf));
            let disk_core_version = install_root
                .as_deref()
                .and_then(crate::runtime::probe_disk_core_version);
            let mut handshake_restart_attempted = false;
            let mut handshake_blocked = false;
            let mut handshake_notice = String::new();

            loop {
                if handle_shell_quit(&paths) {
                    return;
                }
                wait_until_visible(&thread_visible);
                if handle_shell_quit(&paths) {
                    return;
                }
                // Commands are fire-and-forget from the UI thread; the next
                // snapshot reflects the supervisor's authoritative state.
                while let Ok(command) = cmd_rx.try_recv() {
                    let port_request_seq = match &command {
                        BridgeCommand::SetPreferredMixedPort { request_seq, .. } => {
                            Some(*request_seq)
                        }
                        _ => None,
                    };
                    if control.is_none() {
                        control = read_fresh_control(
                            &paths,
                            rejected_control.as_ref(),
                            expected_exe.as_deref(),
                        );
                        if control.is_some() {
                            rejected_control = None;
                        }
                    }
                    let Some(info) = control.as_ref() else {
                        tracing::warn!(
                            target: "weir::bridge",
                            "dropping command while supervisor is offline"
                        );
                        if let Some(request_seq) = port_request_seq {
                            let message = if handshake_blocked {
                                weir_contract::weir_text!(
                                    "后台核心版本不兼容，无法应用本地代理端口，请覆盖安装一次",
                                    "Background core version mismatch; cannot apply the local proxy port. Reinstall the package once."
                                )
                            } else {
                                weir_contract::weir_text!(
                                    "后台核心离线，无法应用本地代理端口",
                                    "Background core is offline; cannot apply the local proxy port"
                                )
                            };
                            let _ = event_tx.try_send(BridgeEvent::PortApplyResult {
                                request_seq,
                                ok: false,
                                message: message.to_string(),
                                conflict: None,
                                actual_port: None,
                            });
                        }
                        continue;
                    };
                    seq = seq.wrapping_add(1);
                    let (op, params, timeout_ms, report): (&str, _, u64, bool) = match command {
                        BridgeCommand::NodeDetail { name, group } => (
                            "node_detail",
                            json!({ "name": name, "group": group }),
                            5_000,
                            false,
                        ),
                        BridgeCommand::UwpList => {
                            ("uwp_list", json!({}), 25_000, false)
                        }
                        BridgeCommand::UwpExempt {
                            target,
                            all,
                            exempt,
                        } => (
                            "uwp_exempt",
                            json!({ "target": target, "all": all, "exempt": exempt }),
                            180_000,
                            false,
                        ),
                        BridgeCommand::UwpClear => ("uwp_clear", json!({}), 90_000, false),
                        _ => match command {
                        BridgeCommand::RevalidateConfig => {
                            ("revalidate_config", json!({}), 6_000u64, false)
                        }
                        BridgeCommand::SetPreferredMixedPort { port, .. } => (
                            "set_preferred_mixed_port",
                            json!({ "port": port }),
                            30_000u64,
                            false,
                        ),
                        BridgeCommand::SetMode(mode) => {
                            ("set_mode", json!({ "mode": mode }), 4_000, true)
                        }
                        BridgeCommand::SetSystemProxy(enabled) => (
                            "set_system_proxy",
                            json!({ "enabled": enabled }),
                            10_000,
                            true,
                        ),
                        BridgeCommand::SetCoreEnabled(enabled) => (
                            "set_core_enabled",
                            json!({ "enabled": enabled }),
                            60_000,
                            true,
                        ),
                        BridgeCommand::SelectProxy { group, name } => (
                            "select_proxy",
                            json!({ "group": group, "name": name }),
                            4_000,
                            false,
                        ),
                        BridgeCommand::TestDelays(names) => (
                            "test_delays",
                            json!({ "names": names }),
                            4_000,
                            true,
                        ),
                        BridgeCommand::CloseConnection(id) => {
                            ("connection_close", json!({ "id": id }), 3_000, false)
                        }
                        BridgeCommand::SetTunEnabled(enabled) => (
                            "set_tun_enabled",
                            json!({ "enabled": enabled }),
                            60_000,
                            true,
                        ),
                        BridgeCommand::InstallTunService => {
                            ("install_tun_service", json!({}), 200_000, true)
                        }
                        BridgeCommand::UninstallTunService => {
                            ("uninstall_tun_service", json!({}), 200_000, true)
                        }
                        BridgeCommand::UpdateTunService => {
                            ("update_tun_service", json!({}), 200_000, true)
                        }
                        BridgeCommand::ClearPausedTakeover => (
                            "clear_paused_takeover",
                            json!({}),
                            4_000,
                            false,
                        ),
                        BridgeCommand::SubscriptionAdd { url, name } => (
                            "subscription_add",
                            json!({ "url": url, "name": name }),
                            8_000,
                            true,
                        ),
                        BridgeCommand::SubscriptionImportYaml { name, yaml } => (
                            "subscription_import_yaml",
                            json!({ "name": name, "yaml": yaml }),
                            30_000,
                            true,
                        ),
                        BridgeCommand::LocalNodesImport { text } => (
                            "local_nodes_import",
                            json!({ "text": text }),
                            30_000,
                            true,
                        ),
                        BridgeCommand::SubscriptionSelect(id) => (
                            "subscription_select",
                            json!({ "id": id }),
                            30_000,
                            true,
                        ),
                        BridgeCommand::SubscriptionRefresh(id) => (
                            "subscription_refresh",
                            json!({ "id": id }),
                            4_000,
                            false,
                        ),
                        BridgeCommand::SubscriptionDelete(id) => (
                            "subscription_delete",
                            json!({ "id": id }),
                            30_000,
                            true,
                        ),
                        BridgeCommand::SubscriptionSetAuto { id, auto } => (
                            "subscription_set_auto",
                            json!({ "id": id, "auto_update": auto }),
                            4_000,
                            false,
                        ),
                        BridgeCommand::SetAppWhitelist {
                            enabled,
                            target_group,
                            apps,
                        } => {
                            let apps: Vec<serde_json::Value> = apps
                                .into_iter()
                                .map(|(kind, value)| json!({ "kind": kind, "value": value }))
                                .collect();
                            (
                                "app_whitelist_set",
                                json!({
                                    "enabled": enabled,
                                    "target_group": target_group,
                                    "apps": apps,
                                }),
                                30_000,
                                true,
                            )
                        }
                        _ => unreachable!("bridge command handled above"),
                    }
                    };
                    let is_data_op = matches!(
                        op,
                        "node_detail" | "uwp_list" | "uwp_exempt" | "uwp_clear"
                    );
                    let outcome = call_ui(
                        info,
                        &mut ui_token,
                        &paths,
                        expected_exe.as_deref(),
                        seq,
                        op,
                        params,
                        Duration::from_millis(timeout_ms),
                    );
                    if let Some(request_seq) = port_request_seq {
                        match outcome {
                            Ok(response) if response.ok => {
                                let snapshot = serde_json::from_value::<SupervisorSnapshot>(
                                    response.data,
                                )
                                .ok();
                                let conflict =
                                    snapshot.as_ref().and_then(|value| value.mixed_port_conflict);
                                let actual_port =
                                    snapshot.as_ref().map(|value| value.mixed_port);
                                let _ = event_tx.try_send(BridgeEvent::PortApplyResult {
                                    request_seq,
                                    ok: true,
                                    message: String::new(),
                                    conflict,
                                    actual_port,
                                });
                            }
                            Ok(response) => {
                                let message = response
                                    .error
                                    .map(|error| error.message)
                                    .unwrap_or_else(|| "rejected".to_string());
                                tracing::warn!(
                                    target: "weir::bridge",
                                    op = "set_preferred_mixed_port",
                                    "port command rejected"
                                );
                                let _ = event_tx.try_send(BridgeEvent::PortApplyResult {
                                    request_seq,
                                    ok: false,
                                    message,
                                    conflict: None,
                                    actual_port: None,
                                });
                            }
                            Err(_) => {
                                tracing::warn!(
                                    target: "weir::bridge",
                                    op = "set_preferred_mixed_port",
                                    "port command transport failed"
                                );
                                let _ = event_tx.try_send(BridgeEvent::PortApplyResult {
                                    request_seq,
                                    ok: false,
                                    message: weir_contract::weir_text!(
                                        "与后台核心通信失败，请重试",
                                        "Could not reach the background core. Please retry."
                                    )
                                    .to_string(),
                                    conflict: None,
                                    actual_port: None,
                                });
                            }
                        }
                        continue;
                    }
                    match outcome {
                        Ok(response) if response.ok => {
                            tracing::info!(target: "weir::bridge", op, "command accepted");
                            if is_data_op {
                                let _ = event_tx.try_send(BridgeEvent::Data {
                                    op,
                                    ok: true,
                                    data: response.data,
                                    message: String::new(),
                                });
                            } else if report {
                                let message = response
                                    .data
                                    .get("resume_warning")
                                    .and_then(serde_json::Value::as_str)
                                    .unwrap_or("")
                                    .to_string();
                                let report_op = if op == "test_delays" {
                                    "test_delays_accepted"
                                } else {
                                    op
                                };
                                let _ = event_tx.try_send(BridgeEvent::ActionResult {
                                    op: report_op,
                                    ok: true,
                                    message,
                                });
                            }
                        }
                        Ok(response) => {
                            let message = response
                                .error
                                .map(|e| e.message)
                                .unwrap_or_else(|| "rejected".to_string());
                            tracing::warn!(target: "weir::bridge", op, %message, "command rejected");
                            if is_data_op {
                                let _ = event_tx.try_send(BridgeEvent::Data {
                                    op,
                                    ok: false,
                                    data: serde_json::Value::Null,
                                    message,
                                });
                            } else if report {
                                let _ = event_tx.try_send(BridgeEvent::ActionResult {
                                    op,
                                    ok: false,
                                    message,
                                });
                            }
                        }
                        Err(err) => {
                            tracing::warn!(target: "weir::bridge", op, %err, "command transport failed");
                            if is_data_op {
                                let _ = event_tx.try_send(BridgeEvent::Data {
                                    op,
                                    ok: false,
                                    data: serde_json::Value::Null,
                                    message: weir_contract::weir_text!(
                                        "与后台核心通信失败，请重试",
                                        "Could not reach the background core. Please retry."
                                    )
                                    .to_string(),
                                });
                            } else if report {
                                let _ = event_tx.try_send(BridgeEvent::ActionResult {
                                    op,
                                    ok: false,
                                    message: if op == "set_tun_enabled" {
                                        weir_contract::weir_text!(
                                            "操作超时：请稍后在界面确认虚拟网卡状态",
                                            "Operation timed out. Check the virtual adapter status in the app later."
                                        )
                                        .to_string()
                                    } else {
                                        weir_contract::weir_text!(
                                            "与后台核心通信失败，请重试",
                                            "Could not reach the background core. Please retry."
                                        )
                                        .to_string()
                                    },
                                });
                            }
                        }
                    }
                }

                if control.is_none() {
                    control = read_fresh_control(
                        &paths,
                        rejected_control.as_ref(),
                        expected_exe.as_deref(),
                    );
                    if control.is_some() {
                        rejected_control = None;
                    }
                }
                if control.is_none() && !shell_quit_pending(&paths) && Instant::now() >= next_spawn
                {
                    let known_port = trusted_control_port(&paths, expected_exe.as_deref())
                        .filter(|port| control_port_accepts(*port));
                    if known_port.is_some() {
                        let _ = reload_ui_token(&paths, &mut ui_token);
                        next_spawn = Instant::now() + respawn_backoff;
                        respawn_backoff = (respawn_backoff * 2).min(RESPAWN_BACKOFF_MAX);
                    } else {
                        next_spawn = Instant::now() + respawn_backoff;
                        respawn_backoff = (respawn_backoff * 2).min(RESPAWN_BACKOFF_MAX);
                        if spawn_supervisor(&ui_token) {
                            tracing::info!(target: "weir::bridge", "spawned detached Weir supervisor (bin/weir.exe supervise)");
                        }
                    }
                    control = read_fresh_control(
                        &paths,
                        rejected_control.as_ref(),
                        expected_exe.as_deref(),
                    );
                    if control.is_some() {
                        rejected_control = None;
                    }
                }

                if let Some(info) = control.as_ref() {
                    seq = seq.wrapping_add(1);
                    match call_ui(
                        info,
                        &mut ui_token,
                        &paths,
                        expected_exe.as_deref(),
                        seq,
                        "snapshot",
                        json!({}),
                        Duration::from_millis(450),
                    ) {
                        Ok(response) if response.ok => {
                            if let Ok(snapshot) =
                                serde_json::from_value::<SupervisorSnapshot>(response.data)
                            {
                                consecutive_failures = 0;
                                slow_failures = 0;
                                rejected_control = None;
                                offline_announced = false;
                                respawn_backoff = RESPAWN_BACKOFF;
                                last_error.clear();
                                let handshake =
                                    crate::runtime::evaluate_supervisor_handshake(
                                        ui_version,
                                        disk_core_version.as_deref(),
                                        Some(snapshot.supervisor_version.as_str()),
                                    );
                                match handshake {
                                    crate::runtime::SupervisorHandshake::Compatible => {
                                        handshake_blocked = false;
                                        if !handshake_notice.is_empty() {
                                            let _ = event_tx.try_send(
                                                BridgeEvent::HandshakeNotice(String::new()),
                                            );
                                            handshake_notice.clear();
                                        }
                                        let _ = event_tx.try_send(BridgeEvent::Snapshot(Box::new(
                                            snapshot,
                                        )));
                                    }
                                    crate::runtime::SupervisorHandshake::RestartSupervisor {
                                        supervisor_version,
                                        disk_version,
                                    } if !handshake_restart_attempted => {
                                        handshake_restart_attempted = true;
                                        tracing::info!(
                                            target: "weir::bridge",
                                            running = %supervisor_version,
                                            disk = %disk_version,
                                            "stale supervisor version detected; gracefully restarting from disk binary"
                                        );
                                        let _ = call_ui(
                                            info,
                                            &mut ui_token,
                                            &paths,
                                            expected_exe.as_deref(),
                                            seq,
                                            "shutdown",
                                            json!({}),
                                            Duration::from_millis(2500),
                                        );
                                        let deadline = Instant::now() + Duration::from_secs(3);
                                        while Instant::now() < deadline
                                            && control_port_accepts(info.port)
                                        {
                                            std::thread::sleep(Duration::from_millis(80));
                                        }
                                        control = None;
                                        rejected_control = None;
                                        consecutive_failures = 0;
                                        slow_failures = 0;
                                        next_spawn = Instant::now();
                                        continue;
                                    }
                                    crate::runtime::SupervisorHandshake::RestartSupervisor {
                                        ..
                                    }
                                    | crate::runtime::SupervisorHandshake::SplitBrain { .. } => {
                                        handshake_blocked = true;
                                        let notice = version_mismatch_notice(
                                            ui_version,
                                            disk_core_version.as_deref(),
                                            Some(snapshot.supervisor_version.as_str()),
                                        );
                                        if handshake_notice != notice {
                                            handshake_notice = notice.clone();
                                            let _ = event_tx.try_send(
                                                BridgeEvent::HandshakeNotice(notice),
                                            );
                                        }
                                        tracing::warn!(
                                            target: "weir::bridge",
                                            "supervisor/disk version mismatch blocks incompatible RPCs"
                                        );
                                        control = None;
                                        rejected_control = None;
                                        next_spawn =
                                            Instant::now() + Duration::from_secs(3600);
                                        continue;
                                    }
                                }
                            }
                        }
                        Ok(response) => {
                            let code = response
                                .error
                                .as_ref()
                                .map(|error| error.code.clone())
                                .unwrap_or_default();
                            if code == "UNAUTHORIZED" {
                                let _ = reload_ui_token(&paths, &mut ui_token);
                                control = None;
                                rejected_control = None;
                                consecutive_failures = 0;
                                slow_failures = 0;
                                last_error.clear();
                            } else {
                                consecutive_failures += 1;
                                last_error = response
                                    .error
                                    .map(|e| e.message)
                                    .unwrap_or_else(|| "snapshot rejected".to_string());
                            }
                        }
                        Err(err) if err.starts_with(CONTROL_VERIFY_ERROR_PREFIX) => {
                            // The endpoint no longer belongs to the recorded
                            // supervisor: drop it so the next loop re-reads the
                            // control file or respawns a genuine supervisor.
                            control = None;
                            rejected_control = None;
                            consecutive_failures = 0;
                            slow_failures = 0;
                            last_error = err;
                        }
                        Err(err) => match classify_transport_failure(&err, info.port) {
                            TransportFailure::Slow => {
                                slow_failures = slow_failures.saturating_add(1);
                                last_error = err;
                                if slow_failures >= SLOW_FAILURE_LIMIT && !offline_announced {
                                    offline_announced = true;
                                    let _ = event_tx.try_send(BridgeEvent::Offline(
                                        last_error.clone(),
                                    ));
                                }
                            }
                            TransportFailure::Dead => {
                                consecutive_failures += 1;
                                slow_failures = 0;
                                last_error = err;
                            }
                        },
                    }
                }

                if consecutive_failures >= SNAPSHOT_FAILURE_LIMIT {
                    let action = loss_recovery_action(
                        crate::runtime::shell_exit_requested(),
                        quit_marker_present(&paths),
                        SNAPSHOT_FAILURE_LIMIT,
                        Instant::now() >= next_spawn,
                    );
                    consecutive_failures = 0;
                    slow_failures = 0;
                    rejected_control = control.take().map(|info| (info.port, info.token));
                    if !offline_announced {
                        offline_announced = true;
                        let _ = event_tx.try_send(BridgeEvent::Offline(if last_error.is_empty() {
                            "supervisor unreachable".to_string()
                        } else {
                            last_error.clone()
                        }));
                    }
                    match action {
                        LossRecovery::QuitNow => {
                            if handle_shell_quit(&paths) {
                                return;
                            }
                        }
                        LossRecovery::RespawnNow => {
                            next_spawn = Instant::now() + respawn_backoff;
                            respawn_backoff = (respawn_backoff * 2).min(RESPAWN_BACKOFF_MAX);
                            let live_port = trusted_control_port(&paths, expected_exe.as_deref())
                                .filter(|port| control_port_accepts(*port));
                            if live_port.is_some() {
                                let _ = reload_ui_token(&paths, &mut ui_token);
                                tracing::info!(
                                    target: "weir::bridge",
                                    "control port is alive; skipping respawn and retrying the existing supervisor"
                                );
                            } else if spawn_supervisor(&ui_token) {
                                tracing::info!(
                                    target: "weir::bridge",
                                    "respawning detached Weir supervisor after unexpected loss"
                                );
                            }
                            control = read_fresh_control(
                                &paths,
                                rejected_control.as_ref(),
                                expected_exe.as_deref(),
                            );
                            if control.is_some() {
                                rejected_control = None;
                            }
                        }
                        LossRecovery::Wait | LossRecovery::WaitBackoff => {}
                    }
                }

                std::thread::sleep(BRIDGE_INTERVAL);
            }
        })
        .expect("failed to spawn weir bridge thread");

    BridgeHandle {
        rx: event_rx,
        tx: cmd_tx,
        visible,
    }
}

fn spawn_supervisor(ui_token: &str) -> bool {
    // One console binary carries both CLI/MCP and the L1 daemon (`supervise`).
    // Portable layout: resolved as `<root>/bin/weir.exe`; flat dev builds
    // resolve to the sibling binary next to the shell.
    let Some(core) = resolve_bin_tool(CORE_EXE_NAME) else {
        return false;
    };
    let mut cmd = Command::new(core);
    cmd.arg("supervise")
        .env(UI_TOKEN_ENV, ui_token)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        // DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW
        cmd.creation_flags(0x0000_0008 | 0x0000_0200 | 0x0800_0000);
    }
    cmd.spawn().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "windows")]
    #[test]
    fn generated_ui_token_uses_the_os_csprng() {
        let token = random_ui_token().expect("OS CSPRNG must produce a token");
        assert_eq!(token.len(), 64);
        assert!(valid_hex64(&token));
    }

    #[test]
    fn intentional_quit_wins_over_unexpected_loss_respawn() {
        // Pipe signal and/or marker always mean quit, even at max failures.
        assert_eq!(
            loss_recovery_action(true, false, SNAPSHOT_FAILURE_LIMIT, true),
            LossRecovery::QuitNow
        );
        assert_eq!(
            loss_recovery_action(false, true, SNAPSHOT_FAILURE_LIMIT, true),
            LossRecovery::QuitNow
        );
        // Unexpected loss without marker waits for the failure threshold, then respawns.
        assert_eq!(
            loss_recovery_action(false, false, SNAPSHOT_FAILURE_LIMIT - 1, true),
            LossRecovery::Wait
        );
        assert_eq!(
            loss_recovery_action(false, false, SNAPSHOT_FAILURE_LIMIT, true),
            LossRecovery::RespawnNow
        );
        assert_eq!(
            loss_recovery_action(false, false, SNAPSHOT_FAILURE_LIMIT, false),
            LossRecovery::WaitBackoff
        );
    }

    #[test]
    fn visibility_gate_parks_the_bridge_until_the_window_is_visible() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let visible = Arc::new((Mutex::new(false), Condvar::new()));
        let resumed = Arc::new(AtomicBool::new(false));
        let thread_visible = visible.clone();
        let thread_resumed = resumed.clone();
        let handle = std::thread::spawn(move || {
            wait_until_visible(&thread_visible);
            thread_resumed.store(true, Ordering::SeqCst);
        });
        std::thread::sleep(Duration::from_millis(60));
        assert!(
            !resumed.load(Ordering::SeqCst),
            "bridge thread must stay parked while hidden"
        );
        {
            let (lock, cv) = &*visible;
            let mut guard = lock.lock().unwrap();
            *guard = true;
            cv.notify_all();
        }
        handle.join().expect("bridge visibility thread");
        assert!(
            resumed.load(Ordering::SeqCst),
            "bridge thread must resume immediately when visible"
        );
    }

    #[test]
    fn transport_failures_distinguish_timeouts_from_dead_ports() {
        assert_eq!(
            classify_transport_failure("operation timed out", 1),
            TransportFailure::Slow
        );
        assert_eq!(
            classify_transport_failure("timed out waiting for response", 1),
            TransportFailure::Slow
        );
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        assert_eq!(
            classify_transport_failure("connection refused", port),
            TransportFailure::Dead,
            "explicit refusal must win even while a probe could connect"
        );
        assert_eq!(
            classify_transport_failure(
                "No connection could be made because the target machine actively refused it. (os error 10061)",
                port
            ),
            TransportFailure::Dead
        );
        drop(listener);
        assert_eq!(
            classify_transport_failure("connection refused", port),
            TransportFailure::Dead
        );
    }

    #[test]
    fn ui_token_round_trips_from_private_file() {
        let dir = std::env::temp_dir().join(format!(
            "weir-bridge-token-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let paths = RuntimePaths::new(&dir);
        std::fs::create_dir_all(&paths.run).unwrap();
        let token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        std::fs::write(paths.run.join(UI_TOKEN_FILE), token).unwrap();
        let mut current = "f".repeat(64);
        assert!(reload_ui_token(&paths, &mut current));
        assert_eq!(current, token);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_control_is_rejected_until_new_supervisor_token_appears() {
        let dir = std::env::temp_dir().join(format!(
            "weir-bridge-control-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let paths = RuntimePaths::new(&dir);
        std::fs::create_dir_all(&paths.run).unwrap();
        let rejected = (47811u16, "old-token".to_string());
        let old = ControlInfo {
            contract: weir_contract::CONTRACT_VERSION,
            port: 47811,
            token: "old-token".to_string(),
            pid: 4242,
            exe_path: r"C:\Apps\Weir\bin\weir.exe".to_string(),
        };
        weir_contract::write_control_info(&paths.control_file, &old).unwrap();
        assert!(read_fresh_control_with_verifier(&paths, Some(&rejected), |_| true).is_none());
        let fresh = ControlInfo {
            contract: weir_contract::CONTRACT_VERSION,
            port: 47811,
            token: "new-token".to_string(),
            pid: 4242,
            exe_path: r"C:\Apps\Weir\bin\weir.exe".to_string(),
        };
        weir_contract::write_control_info(&paths.control_file, &fresh).unwrap();
        let adopted = read_fresh_control_with_verifier(&paths, Some(&rejected), |_| true)
            .expect("fresh control");
        assert_eq!(adopted.token, "new-token");
        assert_eq!(adopted.pid, 4242);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn untrusted_control_record_is_never_adopted_for_token_delivery() {
        let dir = std::env::temp_dir().join(format!(
            "weir-bridge-untrusted-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let paths = RuntimePaths::new(&dir);
        std::fs::create_dir_all(&paths.run).unwrap();
        let fake = ControlInfo {
            contract: weir_contract::CONTRACT_VERSION,
            port: 47811,
            token: "new-token".to_string(),
            pid: 4242,
            exe_path: r"C:\Apps\Weir\bin\weir.exe".to_string(),
        };
        weir_contract::write_control_info(&paths.control_file, &fake).unwrap();
        assert!(
            read_fresh_control_with_verifier(&paths, None, |_| false).is_none(),
            "failed owner verification must discard the control record"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn call_ui_refuses_unverified_endpoint_before_sending_token() {
        let dir = std::env::temp_dir().join(format!(
            "weir-bridge-call-verify-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let paths = RuntimePaths::new(&dir);
        std::fs::create_dir_all(&paths.run).unwrap();
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let mut token = "f".repeat(64);
        let info = ControlInfo {
            contract: weir_contract::CONTRACT_VERSION,
            port,
            token: "legacy".to_string(),
            pid: std::process::id(),
            exe_path: r"C:\Program Files\Evil\server.exe".to_string(),
        };
        let error = call_ui(
            &info,
            &mut token,
            &paths,
            Some(r"C:\Apps\Weir\bin\weir.exe"),
            1,
            "snapshot",
            json!({}),
            Duration::from_millis(200),
        )
        .expect_err("unverified endpoint must be refused");
        assert!(
            error.contains("verification failed"),
            "unexpected error: {error}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
