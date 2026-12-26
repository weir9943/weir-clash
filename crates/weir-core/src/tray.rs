//! Lightweight tray host that lives inside the L1 daemon process (`weir.exe
//! supervise`), not in the GPUI shell. Closing the Weir window destroys the
//! ~80 MB UI process, while this small tray thread keeps forwarding and can
//! re-open the UI instantly. The tray icon reuses icon resource ordinal 1
//! embedded by `build.rs`, so it matches the app/EXE icon exactly.

use std::time::{Duration, Instant};

use muda::{CheckMenuItem, Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
use serde_json::json;
use tray_icon::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use weir_contract::{
    RpcResponse, RuntimePaths, SHELL_QUIT_MARKER, TrayStatus, resolve_home, rpc_call_from,
    weir_text,
};

const OPEN_ID: &str = "weir-tray-open";
const SYSPROXY_ID: &str = "weir-tray-sysproxy";
const TUN_ID: &str = "weir-tray-tun";
const QUIT_ID: &str = "weir-tray-quit";
#[cfg(target_os = "windows")]
const SESSION_END_WINDOW_TITLE: &str = "WeirSessionEndHook";
const OPEN_DEBOUNCE_WINDOW: Duration = Duration::from_millis(600);
const RESUME_DEBOUNCE_WINDOW: Duration = Duration::from_millis(2000);

struct OpenDebounce {
    window: Duration,
    last_triggered: Option<Instant>,
}

impl OpenDebounce {
    fn new(window: Duration) -> Self {
        Self {
            window,
            last_triggered: None,
        }
    }

    fn allow(&mut self, now: Instant) -> bool {
        if self
            .last_triggered
            .is_some_and(|last| now.saturating_duration_since(last) < self.window)
        {
            return false;
        }
        self.last_triggered = Some(now);
        true
    }

    fn reset(&mut self) {
        self.last_triggered = None;
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum TrayOpenAction {
    Summoned,
    SpawnUi(std::path::PathBuf),
    MissingUi,
}

fn plan_tray_open(summoned: bool, ui: Option<std::path::PathBuf>) -> TrayOpenAction {
    if summoned {
        TrayOpenAction::Summoned
    } else if let Some(ui) = ui {
        TrayOpenAction::SpawnUi(ui)
    } else {
        TrayOpenAction::MissingUi
    }
}

fn attempt_tray_open<F>(debounce: &mut OpenDebounce, now: Instant, open: F) -> bool
where
    F: FnOnce() -> bool,
{
    if !debounce.allow(now) {
        return false;
    }
    if open() {
        true
    } else {
        debounce.reset();
        false
    }
}

struct ResumeDebounce {
    window: Duration,
    pending_at: Option<Instant>,
}

impl ResumeDebounce {
    fn new(window: Duration) -> Self {
        Self {
            window,
            pending_at: None,
        }
    }

    fn trigger(&mut self, now: Instant) {
        self.pending_at = Some(now);
    }

    fn take_due(&mut self, now: Instant) -> bool {
        if let Some(at) = self.pending_at
            && now.saturating_duration_since(at) >= self.window
        {
            self.pending_at = None;
            return true;
        }
        false
    }
}

fn resume_debounce_state() -> &'static std::sync::Mutex<ResumeDebounce> {
    static STATE: std::sync::OnceLock<std::sync::Mutex<ResumeDebounce>> =
        std::sync::OnceLock::new();
    STATE.get_or_init(|| std::sync::Mutex::new(ResumeDebounce::new(RESUME_DEBOUNCE_WINDOW)))
}

fn note_resume_trigger() {
    let mut state = resume_debounce_state()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    state.trigger(Instant::now());
}

fn take_due_resume_trigger(now: Instant) -> bool {
    let mut state = resume_debounce_state()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    state.take_due(now)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TrayMenuSnapshot {
    sysproxy_checked: bool,
    sysproxy_enabled: bool,
    sysproxy_text: String,
    tun_checked: bool,
    tun_enabled: bool,
    tun_text: String,
}

fn tray_menu_snapshot(status: &TrayStatus) -> TrayMenuSnapshot {
    let system_proxy_on = status.system_proxy_owned;
    let tun_on = status.tun_enabled;
    let core_ready = status.core_running && status.healthy;
    if tun_on {
        return TrayMenuSnapshot {
            sysproxy_checked: false,
            sysproxy_enabled: false,
            sysproxy_text: weir_text!(
                "系统代理（需先关闭 TUN）",
                "System proxy (turn off TUN first)"
            )
            .to_string(),
            tun_checked: true,
            tun_enabled: true,
            tun_text: weir_text!("虚拟网卡 (TUN)", "Virtual adapter (TUN)").to_string(),
        };
    }
    if system_proxy_on {
        return TrayMenuSnapshot {
            sysproxy_checked: true,
            sysproxy_enabled: true,
            sysproxy_text: weir_text!("系统代理", "System proxy").to_string(),
            tun_checked: false,
            tun_enabled: false,
            tun_text: weir_text!(
                "虚拟网卡 (TUN)（需先关闭系统代理）",
                "Virtual adapter (TUN) (turn off system proxy first)"
            )
            .to_string(),
        };
    }
    if !core_ready && status.paused_takeover.as_deref() == Some("tun") {
        return TrayMenuSnapshot {
            sysproxy_checked: false,
            sysproxy_enabled: true,
            sysproxy_text: weir_text!("系统代理（点击切换）", "System proxy (click to switch)")
                .to_string(),
            tun_checked: false,
            tun_enabled: true,
            tun_text: weir_text!(
                "虚拟网卡 (TUN)（已暂停 · 点击恢复）",
                "Virtual adapter (TUN) (paused · click to resume)"
            )
            .to_string(),
        };
    }
    if !core_ready && status.paused_takeover.as_deref() == Some("system_proxy") {
        return TrayMenuSnapshot {
            sysproxy_checked: false,
            sysproxy_enabled: true,
            sysproxy_text: weir_text!(
                "系统代理（已暂停 · 点击恢复）",
                "System proxy (paused · click to resume)"
            )
            .to_string(),
            tun_checked: false,
            tun_enabled: true,
            tun_text: weir_text!(
                "虚拟网卡 (TUN)（点击切换）",
                "Virtual adapter (TUN) (click to switch)"
            )
            .to_string(),
        };
    }
    TrayMenuSnapshot {
        sysproxy_checked: false,
        sysproxy_enabled: true,
        sysproxy_text: weir_text!("系统代理", "System proxy").to_string(),
        tun_checked: false,
        tun_enabled: true,
        tun_text: weir_text!("虚拟网卡 (TUN)", "Virtual adapter (TUN)").to_string(),
    }
}

fn sync_tray_presentation<FT, FM>(
    status: &TrayStatus,
    last_tooltip: &mut Option<String>,
    last_menu: &mut Option<TrayMenuSnapshot>,
    mut set_tooltip: FT,
    mut apply_menu: FM,
) where
    FT: FnMut(&str),
    FM: FnMut(&TrayMenuSnapshot),
{
    let menu = tray_menu_snapshot(status);
    if last_menu.as_ref() != Some(&menu) {
        apply_menu(&menu);
        *last_menu = Some(menu);
    }
    let tooltip = tray_tooltip_text(status);
    if last_tooltip.as_deref() != Some(tooltip.as_str()) {
        set_tooltip(&tooltip);
        *last_tooltip = Some(tooltip);
    }
}

fn apply_tray_menu(
    sysproxy_item: &CheckMenuItem,
    tun_item: &CheckMenuItem,
    menu: &TrayMenuSnapshot,
) {
    sysproxy_item.set_checked(menu.sysproxy_checked);
    sysproxy_item.set_enabled(menu.sysproxy_enabled);
    sysproxy_item.set_text(menu.sysproxy_text.clone());
    tun_item.set_checked(menu.tun_checked);
    tun_item.set_enabled(menu.tun_enabled);
    tun_item.set_text(menu.tun_text.clone());
}

pub fn spawn(control_port: u16, token: String) {
    if std::env::var("WEIR_NO_TRAY").ok().as_deref() == Some("1") {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("weir-tray".into())
        .spawn(move || run_tray(control_port, token));
}

fn rpc(
    port: u16,
    token: &str,
    op: &str,
    params: serde_json::Value,
    timeout_ms: u64,
) -> Option<RpcResponse> {
    rpc_call_from(
        port,
        token,
        1,
        op,
        params,
        Duration::from_millis(timeout_ms),
        "ui",
    )
    .ok()
}

fn fetch_status(port: u16, token: &str) -> Option<TrayStatus> {
    let response = rpc(port, token, "status", json!({}), 800)?;
    if !response.ok {
        return None;
    }
    serde_json::from_value::<TrayStatus>(response.data).ok()
}

fn run_tray(port: u16, token: String) {
    let paths = RuntimePaths::new(resolve_home());
    let quit_marker = paths.run.join(SHELL_QUIT_MARKER);
    let menu = Menu::new();
    let open_item = MenuItem::with_id(OPEN_ID, weir_text!("打开 Weir", "Open Weir"), true, None);
    let sysproxy_item = CheckMenuItem::with_id(
        SYSPROXY_ID,
        weir_text!("系统代理", "System proxy"),
        true,
        false,
        None,
    );
    let tun_item = CheckMenuItem::with_id(
        TUN_ID,
        weir_text!("虚拟网卡 (TUN)", "Virtual adapter (TUN)"),
        true,
        false,
        None,
    );
    let separator = PredefinedMenuItem::separator();
    let quit_item = MenuItem::with_id(QUIT_ID, weir_text!("退出全部", "Quit all"), true, None);
    let _ = menu.append(&open_item);
    let _ = menu.append(&sysproxy_item);
    let _ = menu.append(&tun_item);
    let _ = menu.append(&separator);
    let _ = menu.append(&quit_item);

    // Windows picks the best DPI-appropriate frame from the embedded ICO.
    #[cfg(target_os = "windows")]
    let icon = tray_icon::Icon::from_resource(1, None).ok();
    #[cfg(not(target_os = "windows"))]
    let icon: Option<tray_icon::Icon> = None;
    let mut builder = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_tooltip(weir_text!("Weir · 本地代理", "Weir · Local proxy"))
        .with_menu_on_left_click(false);
    if let Some(icon) = icon {
        builder = builder.with_icon(icon);
    }
    let tray = match builder.build() {
        Ok(tray) => {
            log_line(&format!(
                "[tray] registered pid={} thread=weir-tray\n",
                std::process::id()
            ));
            tray
        }
        Err(err) => {
            let line = format!("[tray] tray icon unavailable: {err}\n");
            log_line(&line);
            return;
        }
    };
    #[cfg(target_os = "windows")]
    let _session_window = {
        let window = install_session_end_window();
        if window.is_none() {
            log_line("[tray] session-end hidden window unavailable\n");
        }
        window
    };

    let open_id = MenuId::new(OPEN_ID);
    let sysproxy_id = MenuId::new(SYSPROXY_ID);
    let tun_id = MenuId::new(TUN_ID);
    let quit_id = MenuId::new(QUIT_ID);
    let mut quit_requested = false;
    let mut last_poll = std::time::Instant::now() - Duration::from_secs(5);
    let mut last_error = String::new();
    let mut open_debounce = OpenDebounce::new(OPEN_DEBOUNCE_WINDOW);
    let mut last_tooltip: Option<String> = None;
    let mut last_menu: Option<TrayMenuSnapshot> = None;

    loop {
        // Pump Win32 messages on the tray thread for ~500 ms, then refresh state.
        pump_messages(500);
        while let Ok(event) = TrayIconEvent::receiver().try_recv() {
            match event {
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                }
                | TrayIconEvent::DoubleClick {
                    button: MouseButton::Left,
                    ..
                } => {
                    let _ = attempt_tray_open(&mut open_debounce, Instant::now(), open_weir);
                }
                _ => {}
            }
        }
        while let Ok(event) = MenuEvent::receiver().try_recv() {
            if event.id == open_id {
                let _ = attempt_tray_open(&mut open_debounce, Instant::now(), open_weir);
            } else if event.id == sysproxy_id {
                if let Some(status) = fetch_status(port, &token) {
                    let next = !status.system_proxy_owned;
                    let outcome = rpc(
                        port,
                        &token,
                        "set_system_proxy",
                        json!({ "enabled": next }),
                        15_000,
                    );
                    log_outcome("sysproxy", &outcome, &mut last_error);
                }
            } else if event.id == tun_id {
                if let Some(status) = fetch_status(port, &token) {
                    let next = !status.tun_enabled;
                    let outcome = rpc(
                        port,
                        &token,
                        "set_tun_enabled",
                        json!({ "enabled": next }),
                        60_000,
                    );
                    log_outcome("tun", &outcome, &mut last_error);
                }
            } else if event.id == quit_id {
                // Full quit: mark the exit intent and close the UI first, then
                // restore system proxy / stop TUN / stop the core and exit.
                let ui_notified = notify_shell_quit(&quit_marker);
                let _ = rpc(port, &token, "shutdown", json!({}), 8_000);
                log_line(&format!(
                    "[tray] quit all requested; ui_pipe={ui_notified}\n"
                ));
                quit_requested = true;
            }
        }
        if quit_requested {
            break;
        }
        if take_due_resume_trigger(Instant::now()) {
            crate::net_conflict::invalidate_external_tun_cache();
            crate::supervisor::record_trajectory_event("resume_check", "resume_check: requested");
            let outcome = rpc(port, &token, "resume_check", json!({}), 8_000);
            let status = match outcome {
                Some(response) if response.ok => response
                    .data
                    .get("status")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("unknown")
                    .to_string(),
                _ => "request_failed".to_string(),
            };
            log_line(&format!("[tray] resume_check status={status}\n"));
        }
        if last_poll.elapsed() >= Duration::from_millis(1000) {
            last_poll = std::time::Instant::now();
            if let Some(status) = fetch_status(port, &token) {
                sync_tray_presentation(
                    &status,
                    &mut last_tooltip,
                    &mut last_menu,
                    |text| {
                        let _ = tray.set_tooltip(Some(text));
                    },
                    |menu| apply_tray_menu(&sysproxy_item, &tun_item, menu),
                );
                last_error.clear();
            } else if last_error.is_empty() {
                last_error = "supervisor unreachable".to_string();
            }
        }
    }
}

fn tray_tooltip_text(status: &TrayStatus) -> String {
    let core_ready = status.core_running && status.healthy;
    if status.tun_enabled {
        weir_text!(
            "Weir · 正在接管（虚拟网卡 TUN）",
            "Weir · Active (virtual adapter TUN)"
        )
        .to_string()
    } else if status.system_proxy_owned {
        weir_text!(
            "Weir · 正在接管（系统代理）",
            "Weir · Active (system proxy)"
        )
        .to_string()
    } else if !core_ready {
        match status.paused_takeover.as_deref() {
            Some("tun") => weir_text!(
                "Weir · 已暂停（点击恢复虚拟网卡）",
                "Weir · Paused (click to resume virtual adapter)"
            )
            .to_string(),
            Some("system_proxy") => weir_text!(
                "Weir · 已暂停（点击恢复系统代理）",
                "Weir · Paused (click to resume system proxy)"
            )
            .to_string(),
            _ => weir_text!(
                "Weir · 已暂停（点击恢复核心）",
                "Weir · Paused (click to resume core)"
            )
            .to_string(),
        }
    } else {
        weir_text!("Weir · 核心就绪", "Weir · Core ready").to_string()
    }
}

/// Tray reflects the same strict mutual exclusion and pause memory as L1 and
/// the overview master switch. While paused with a remembered takeover, the
/// remembered item invites one-click restore; clicking any takeover item is an
/// explicit choice that clears that memory in L1 and switches normally.
fn log_outcome(op: &str, outcome: &Option<RpcResponse>, last_error: &mut String) {
    let message = match outcome {
        Some(response) if response.ok => {
            last_error.clear();
            return;
        }
        Some(response) => response
            .error
            .as_ref()
            .map(|err| format!("{}: {}", err.code, err.message))
            .unwrap_or_else(|| "rejected".to_string()),
        None => "transport failed".to_string(),
    };
    if *last_error != message {
        *last_error = message.clone();
        log_line(&format!("[tray] {op} failed: {message}\n"));
    }
}

fn log_line(line: &str) {
    let paths = RuntimePaths::new(resolve_home());
    let _ = weir_diagnostics::append_rotating(
        &paths.logs.join("tray.log"),
        line.as_bytes(),
        1024 * 1024,
        3,
    );
}

fn run_session_end_actions<P, T, D>(mut proxy: P, mut tun_stop: T, mut dns: D)
where
    P: FnMut(),
    T: FnMut(),
    D: FnMut(),
{
    proxy();
    tun_stop();
    dns();
}

fn session_end_cleanup() {
    use std::sync::atomic::{AtomicBool, Ordering};
    static HANDLED: AtomicBool = AtomicBool::new(false);
    if HANDLED.swap(true, Ordering::SeqCst) {
        return;
    }
    log_line("[tray] session end cleanup begin\n");
    let paths = RuntimePaths::new(resolve_home());
    let mixed_port = std::fs::read(&paths.runtime_file)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .and_then(|value| value.get("mixed_port").and_then(serde_json::Value::as_u64))
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port > 0);
    run_session_end_actions(
        || {
            let _ = crate::sysproxy_guard::restore_from_receipt_for_port(
                &paths.sysproxy_receipt,
                Some(mixed_port.unwrap_or(0)),
            );
        },
        || {
            if crate::tun::read_session(&paths).is_some() {
                let _ = crate::tun::stop_clash_with_timeout(&paths, Duration::from_millis(900));
            }
        },
        || {
            let _ = crate::tun::flush_dns_cache();
        },
    );
    log_line("[tray] session end cleanup complete\n");
}

#[cfg(target_os = "windows")]
struct SessionEndWindow(*mut std::ffi::c_void);

#[cfg(target_os = "windows")]
impl Drop for SessionEndWindow {
    fn drop(&mut self) {
        if !self.0.is_null() {
            #[link(name = "user32")]
            unsafe extern "system" {
                fn DestroyWindow(hwnd: *mut std::ffi::c_void) -> i32;
            }
            unsafe {
                let _ = DestroyWindow(self.0);
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn install_session_end_window() -> Option<SessionEndWindow> {
    use std::ffi::c_void;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetModuleHandleW(name: *const u16) -> *mut c_void;
    }
    #[link(name = "user32")]
    unsafe extern "system" {
        fn RegisterClassW(class: *const WndClassW) -> u16;
        fn CreateWindowExW(
            ex_style: u32,
            class_name: *const u16,
            window_name: *const u16,
            style: u32,
            x: i32,
            y: i32,
            width: i32,
            height: i32,
            parent: *mut c_void,
            menu: *mut c_void,
            instance: *mut c_void,
            param: *mut c_void,
        ) -> *mut c_void;
        fn DefWindowProcW(hwnd: *mut c_void, msg: u32, wparam: usize, lparam: isize) -> isize;
    }
    #[repr(C)]
    struct WndClassW {
        style: u32,
        lpfn_wnd_proc: unsafe extern "system" fn(*mut c_void, u32, usize, isize) -> isize,
        cb_cls_extra: i32,
        cb_wnd_extra: i32,
        instance: *mut c_void,
        icon: *mut c_void,
        cursor: *mut c_void,
        background: *mut c_void,
        menu_name: *const u16,
        class_name: *const u16,
    }
    unsafe extern "system" fn wnd_proc(
        hwnd: *mut c_void,
        msg: u32,
        wparam: usize,
        lparam: isize,
    ) -> isize {
        const WM_QUERYENDSESSION: u32 = 0x0011;
        const WM_ENDSESSION: u32 = 0x0016;
        const WM_POWERBROADCAST: u32 = 0x0218;
        const PBT_APMRESUMESUSPEND: usize = 0x0007;
        const PBT_APMRESUMEAUTOMATIC: usize = 0x0012;
        const WM_DEVICECHANGE: u32 = 0x0219;
        match msg {
            WM_QUERYENDSESSION => 1,
            WM_ENDSESSION => {
                if wparam != 0 {
                    session_end_cleanup();
                }
                0
            }
            WM_POWERBROADCAST
                if wparam == PBT_APMRESUMEAUTOMATIC || wparam == PBT_APMRESUMESUSPEND =>
            {
                note_resume_trigger();
                1
            }
            WM_DEVICECHANGE if matches!(wparam, 0x8000 | 0x8004 | 0x0007) => {
                note_resume_trigger();
                0
            }
            _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }
    let class_name: Vec<u16> = "WeirSessionEndHook"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let window_name: Vec<u16> = SESSION_END_WINDOW_TITLE
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    // Never reuse the main UI title "Weir": this window must stay hidden and
    // tool/no-activate so single-instance summon cannot wake or match it.
    let ex_style = 0x0000_0080 | 0x0800_0000; // WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE
    unsafe {
        let instance = GetModuleHandleW(std::ptr::null());
        let class = WndClassW {
            style: 0,
            lpfn_wnd_proc: wnd_proc,
            cb_cls_extra: 0,
            cb_wnd_extra: 0,
            instance,
            icon: std::ptr::null_mut(),
            cursor: std::ptr::null_mut(),
            background: std::ptr::null_mut(),
            menu_name: std::ptr::null(),
            class_name: class_name.as_ptr(),
        };
        if RegisterClassW(&class) == 0 {
            return None;
        }
        let hwnd = CreateWindowExW(
            ex_style,
            class_name.as_ptr(),
            window_name.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            instance,
            std::ptr::null_mut(),
        );
        if hwnd.is_null() {
            None
        } else {
            Some(SessionEndWindow(hwnd))
        }
    }
}

/// Marks an intentional full quit and asks the shell's `/quit` pipe endpoint
/// to close immediately. The marker suppresses supervisor auto-respawn even if
/// the UI is between restarts or the pipe call times out.
fn notify_shell_quit(marker: &std::path::Path) -> bool {
    if let Some(parent) = marker.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(marker, b"quit\n");
    #[cfg(target_os = "windows")]
    {
        post_shell_quit_pipe(Duration::from_millis(600))
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

#[cfg(target_os = "windows")]
fn post_shell_quit_pipe(timeout: Duration) -> bool {
    const REQUEST: &[u8] =
        b"POST /quit HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    post_pipe_request(REQUEST, 400, timeout, "weir-ui-quit").is_some()
}

#[cfg(target_os = "windows")]
fn post_shell_summon_pipe(timeout: Duration) -> bool {
    const REQUEST: &[u8] =
        b"POST /summon HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    post_pipe_request(REQUEST, 400, timeout, "weir-ui-summon").is_some_and(|bytes| {
        let text = String::from_utf8_lossy(&bytes);
        text.starts_with("HTTP/1.1 200") || text.starts_with("HTTP/1.0 200")
    })
}

#[cfg(target_os = "windows")]
fn post_pipe_request(
    request: &'static [u8],
    wait_ms: u32,
    timeout: Duration,
    thread_name: &'static str,
) -> Option<Vec<u8>> {
    let (tx, rx) = std::sync::mpsc::channel();
    let _ = std::thread::Builder::new()
        .name(thread_name.into())
        .spawn(move || {
            let _ = tx.send(shell_pipe_roundtrip(request, wait_ms));
        });
    rx.recv_timeout(timeout).ok().flatten()
}

#[cfg(target_os = "windows")]
fn shell_pipe_roundtrip(request: &[u8], wait_ms: u32) -> Option<Vec<u8>> {
    use std::ffi::c_void;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            sec: *mut c_void,
            disp: u32,
            flags: u32,
            tmpl: *mut c_void,
        ) -> *mut c_void;
        fn WaitNamedPipeW(name: *const u16, timeout: u32) -> i32;
        fn WriteFile(
            h: *mut c_void,
            buf: *const u8,
            len: u32,
            written: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
        fn ReadFile(
            h: *mut c_void,
            buf: *mut u8,
            len: u32,
            read: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
        fn CloseHandle(h: *mut c_void) -> i32;
    }
    let pipe = weir_contract::instance::shell_pipe_path(&resolve_home());
    let name: Vec<u16> = pipe.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let _ = WaitNamedPipeW(name.as_ptr(), wait_ms);
        let handle = CreateFileW(
            name.as_ptr(),
            0x8000_0000 | 0x4000_0000,
            0,
            std::ptr::null_mut(),
            3,
            0,
            std::ptr::null_mut(),
        );
        if handle.is_null() || handle == (!0usize as *mut c_void) {
            return None;
        }
        let mut written = 0u32;
        let accepted = WriteFile(
            handle,
            request.as_ptr(),
            request.len() as u32,
            &mut written,
            std::ptr::null_mut(),
        ) != 0;
        let mut response = None;
        if accepted {
            let mut buf = [0u8; 512];
            let mut read = 0u32;
            let _ = ReadFile(
                handle,
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut read,
                std::ptr::null_mut(),
            );
            if read > 0 {
                response = Some(buf[..read as usize].to_vec());
            }
        }
        CloseHandle(handle);
        response
    }
}

#[cfg(target_os = "windows")]
fn build_ui_command(ui: &std::path::Path) -> std::process::Command {
    use std::os::windows::process::CommandExt;
    let mut cmd = std::process::Command::new(ui);
    if let Some(root) = weir_contract::app_root_for(ui) {
        cmd.current_dir(root);
    }
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    // DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
    cmd.creation_flags(0x0000_0008 | 0x0000_0200);
    cmd
}

/// Re-opens the GPUI shell through the single-instance summon pipe so an
/// unready window can defer display, or spawns a fresh `Weir.exe` from the
/// installation root when the pipe endpoint is not running. Returns false when
/// no UI binary is available or the fallback spawn fails so the debounce can
/// rearm for the next click.
fn open_weir() -> bool {
    crate::supervisor::record_trajectory_event("tray_summon", "tray open requested");
    #[cfg(target_os = "windows")]
    {
        let summoned = post_shell_summon_pipe(Duration::from_millis(600));
        let ui = if summoned {
            None
        } else {
            weir_contract::resolve_ui_binary()
        };
        match plan_tray_open(summoned, ui) {
            TrayOpenAction::Summoned => true,
            TrayOpenAction::SpawnUi(ui) => {
                let mut cmd = build_ui_command(&ui);
                match cmd.spawn() {
                    Ok(_) => {
                        crate::supervisor::record_trajectory_event(
                            "tray_summon",
                            "tray spawned Weir.exe fallback",
                        );
                        true
                    }
                    Err(err) => {
                        log_line(&format!("[tray] failed to launch UI: {err}\n"));
                        false
                    }
                }
            }
            TrayOpenAction::MissingUi => {
                log_line("[tray] Weir.exe not found beside the Weir launcher\n");
                false
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

/// Minimal Win32 message pump using raw FFI so the tray thread receives its
/// icon/menu messages without pulling in a GUI framework.
#[cfg(target_os = "windows")]
fn pump_messages(timeout_ms: u32) {
    #[link(name = "user32")]
    unsafe extern "system" {
        fn MsgWaitForMultipleObjects(
            count: u32,
            handles: *const *mut std::ffi::c_void,
            wait_all: i32,
            milliseconds: u32,
            wake_mask: u32,
        ) -> u32;
        fn PeekMessageW(
            msg: *mut Msg,
            hwnd: *mut std::ffi::c_void,
            min: u32,
            max: u32,
            remove: u32,
        ) -> i32;
        fn TranslateMessage(msg: *const Msg) -> i32;
        fn DispatchMessageW(msg: *const Msg) -> isize;
    }
    #[repr(C)]
    struct Msg {
        hwnd: *mut std::ffi::c_void,
        message: u32,
        _pad: u32,
        wparam: usize,
        lparam: isize,
        time: u32,
        pt_x: i32,
        pt_y: i32,
        lprivate: u32,
        _pad2: u32,
    }
    unsafe {
        // QS_ALLINPUT: wake on any message posted to this thread.
        MsgWaitForMultipleObjects(0, std::ptr::null(), 0, timeout_ms, 0x04FF);
        let mut msg = Msg {
            hwnd: std::ptr::null_mut(),
            message: 0,
            _pad: 0,
            wparam: 0,
            lparam: 0,
            time: 0,
            pt_x: 0,
            pt_y: 0,
            lprivate: 0,
            _pad2: 0,
        };
        while PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, 1 /* PM_REMOVE */) != 0 {
            if msg.message == 0x0012 {
                // WM_QUIT
                break;
            }
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

#[cfg(not(target_os = "windows"))]
fn pump_messages(_timeout_ms: u32) {
    std::thread::sleep(Duration::from_millis(_timeout_ms as u64));
}

#[cfg(test)]
mod tests {
    use super::*;
    use weir_contract::weir_text;

    fn snapshot(core_ready: bool, sysproxy: bool, tun: bool, paused: Option<&str>) -> TrayStatus {
        TrayStatus {
            core_running: core_ready,
            healthy: core_ready,
            paused_takeover: paused.map(str::to_string),
            system_proxy_owned: sysproxy,
            tun_enabled: tun,
            ..Default::default()
        }
    }

    #[test]
    fn session_end_actions_restore_proxy_then_stop_tun_then_flush_dns_within_budget() {
        let started = std::time::Instant::now();
        let order = std::cell::RefCell::new(Vec::new());
        run_session_end_actions(
            || {
                order.borrow_mut().push("proxy");
                std::thread::sleep(Duration::from_millis(10));
            },
            || {
                order.borrow_mut().push("tun");
                std::thread::sleep(Duration::from_millis(10));
            },
            || {
                order.borrow_mut().push("dns");
            },
        );
        assert_eq!(*order.borrow(), vec!["proxy", "tun", "dns"]);
        assert!(started.elapsed() < Duration::from_millis(1500));
    }

    #[test]
    fn tray_tooltip_tracks_pause_memory_and_takeover() {
        assert_eq!(
            tray_tooltip_text(&snapshot(true, false, false, None)),
            weir_text!("Weir · 核心就绪", "Weir · Core ready")
        );
        assert_eq!(
            tray_tooltip_text(&snapshot(false, false, false, Some("tun"))),
            weir_text!(
                "Weir · 已暂停（点击恢复虚拟网卡）",
                "Weir · Paused (click to resume virtual adapter)"
            )
        );
        assert_eq!(
            tray_tooltip_text(&snapshot(false, false, false, Some("system_proxy"))),
            weir_text!(
                "Weir · 已暂停（点击恢复系统代理）",
                "Weir · Paused (click to resume system proxy)"
            )
        );
        assert_eq!(
            tray_tooltip_text(&snapshot(false, false, false, None)),
            weir_text!(
                "Weir · 已暂停（点击恢复核心）",
                "Weir · Paused (click to resume core)"
            )
        );
        assert_eq!(
            tray_tooltip_text(&snapshot(false, true, false, None)),
            weir_text!(
                "Weir · 正在接管（系统代理）",
                "Weir · Active (system proxy)"
            )
        );
        assert_eq!(
            tray_tooltip_text(&snapshot(true, false, true, None)),
            weir_text!(
                "Weir · 正在接管（虚拟网卡 TUN）",
                "Weir · Active (virtual adapter TUN)"
            )
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn session_end_window_hides_from_main_window_title() {
        assert_ne!(SESSION_END_WINDOW_TITLE, "Weir");
        assert!(SESSION_END_WINDOW_TITLE.starts_with("WeirSessionEndHook"));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn tray_open_plan_spawns_install_root_ui_when_pipe_unreachable() {
        let base = std::env::temp_dir().join(format!(
            "weir-tray-open-fixture-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        let install = base.join("Weir Installed App");
        let bin = install.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let ui = install.join("Weir.exe");
        let cli = bin.join("weir.exe");
        std::fs::write(&ui, b"stub-ui").unwrap();
        std::fs::write(&cli, b"stub-cli").unwrap();
        let resolved = weir_contract::resolve_ui_binary_for(&cli).expect("ui from install root");
        assert_eq!(resolved, ui);
        assert_eq!(
            plan_tray_open(false, Some(resolved.clone())),
            TrayOpenAction::SpawnUi(resolved.clone())
        );
        assert_eq!(
            plan_tray_open(true, Some(resolved.clone())),
            TrayOpenAction::Summoned
        );
        assert_eq!(plan_tray_open(false, None), TrayOpenAction::MissingUi);
        let command = build_ui_command(&resolved);
        assert_eq!(command.get_program(), resolved.as_os_str());
        assert_eq!(command.get_current_dir(), Some(install.as_path()));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn tray_open_attempt_rearms_debounce_after_failed_fallback() {
        let start = Instant::now();
        let mut debounce = OpenDebounce::new(OPEN_DEBOUNCE_WINDOW);
        let mut attempts = 0u32;
        assert!(!attempt_tray_open(&mut debounce, start, || {
            attempts += 1;
            false
        }));
        assert_eq!(attempts, 1);
        assert!(attempt_tray_open(
            &mut debounce,
            start + Duration::from_millis(50),
            || {
                attempts += 1;
                true
            }
        ));
        assert_eq!(attempts, 2);
        assert!(!attempt_tray_open(
            &mut debounce,
            start + Duration::from_millis(100),
            || {
                attempts += 1;
                true
            }
        ));
        assert_eq!(attempts, 2);
    }

    #[test]
    fn tray_open_debounce_merges_double_click_within_600ms() {
        let start = Instant::now();
        let mut debounce = OpenDebounce::new(OPEN_DEBOUNCE_WINDOW);
        assert!(debounce.allow(start), "first click opens Weir");
        assert!(
            !debounce.allow(start + Duration::from_millis(120)),
            "second click/double-click inside debounce is merged"
        );
        assert!(
            !debounce.allow(start + Duration::from_millis(599)),
            "boundary inside 600ms stays suppressed"
        );
        assert!(
            debounce.allow(start + Duration::from_millis(600)),
            "a new click after 600ms opens Weir again"
        );
        assert!(!debounce.allow(start + Duration::from_millis(700)));
        assert!(debounce.allow(start + Duration::from_millis(1200)));
    }

    #[test]
    fn resume_debounce_merges_power_and_network_signals() {
        assert!(RESUME_DEBOUNCE_WINDOW >= Duration::from_millis(1500));
        assert!(RESUME_DEBOUNCE_WINDOW <= Duration::from_millis(2500));
        let start = Instant::now();
        let mut debounce = ResumeDebounce::new(RESUME_DEBOUNCE_WINDOW);
        assert!(!debounce.take_due(start));
        debounce.trigger(start);
        assert!(!debounce.take_due(start + Duration::from_millis(800)));
        debounce.trigger(start + Duration::from_millis(800));
        assert!(
            !debounce.take_due(start + Duration::from_millis(2000)),
            "a second signal inside the window must extend the merged deadline"
        );
        assert!(!debounce.take_due(start + Duration::from_millis(2799)));
        assert!(
            debounce.take_due(start + Duration::from_millis(2800)),
            "merged debounce expires once from the latest trigger"
        );
        assert!(
            !debounce.take_due(start + Duration::from_millis(3000)),
            "one debounced expiry fires only once"
        );
    }

    #[test]
    fn tray_presentation_skips_redundant_tooltip_and_menu_writes() {
        let ready = snapshot(true, false, false, None);
        let mut last_tooltip: Option<String> = None;
        let mut last_menu: Option<TrayMenuSnapshot> = None;
        let mut tooltip_writes = 0;
        let mut menu_writes = 0;
        sync_tray_presentation(
            &ready,
            &mut last_tooltip,
            &mut last_menu,
            |_| tooltip_writes += 1,
            |_| menu_writes += 1,
        );
        sync_tray_presentation(
            &ready,
            &mut last_tooltip,
            &mut last_menu,
            |_| tooltip_writes += 1,
            |_| menu_writes += 1,
        );
        assert_eq!(tooltip_writes, 1, "unchanged tooltip must not rewrite");
        assert_eq!(menu_writes, 1, "unchanged menu must not rewrite");
        let menu = last_menu.as_ref().expect("menu snapshot");
        assert!(menu.sysproxy_enabled);
        assert!(menu.tun_enabled);
        assert!(!menu.tun_checked);

        let tun_on = snapshot(true, false, true, None);
        sync_tray_presentation(
            &tun_on,
            &mut last_tooltip,
            &mut last_menu,
            |_| tooltip_writes += 1,
            |_| menu_writes += 1,
        );
        assert_eq!(tooltip_writes, 2);
        assert_eq!(menu_writes, 2);
        let menu = last_menu.as_ref().expect("updated menu snapshot");
        assert!(menu.tun_checked);
        assert!(!menu.sysproxy_enabled);
        assert!(menu.sysproxy_text.contains("TUN"));
        sync_tray_presentation(
            &tun_on,
            &mut last_tooltip,
            &mut last_menu,
            |_| tooltip_writes += 2,
            |_| menu_writes += 2,
        );
        assert_eq!(tooltip_writes, 2, "1Hz repeat leaves tooltip untouched");
        assert_eq!(menu_writes, 2, "1Hz repeat leaves menu untouched");
    }
}
