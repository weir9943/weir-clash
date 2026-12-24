//! Lightweight tray host that lives inside the L1 daemon process (`weir.exe
//! supervise`), not in the GPUI shell. Closing the Weir window destroys the
//! ~80 MB UI process, while this small tray thread keeps forwarding and can
//! re-open the UI instantly. The tray icon reuses icon resource ordinal 1
//! embedded by `build.rs`, so it matches the app/EXE icon exactly.

use std::time::Duration;

use muda::{CheckMenuItem, Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
use serde_json::json;
use tray_icon::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use weir_contract::{
    RpcResponse, RuntimePaths, SHELL_QUIT_MARKER, SupervisorSnapshot, resolve_home, rpc_call_from,
    weir_text,
};

const OPEN_ID: &str = "weir-tray-open";
const SYSPROXY_ID: &str = "weir-tray-sysproxy";
const TUN_ID: &str = "weir-tray-tun";
const QUIT_ID: &str = "weir-tray-quit";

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

fn fetch_snapshot(port: u16, token: &str) -> Option<SupervisorSnapshot> {
    let response = rpc(port, token, "snapshot", json!({}), 800)?;
    if !response.ok {
        return None;
    }
    serde_json::from_value::<SupervisorSnapshot>(response.data).ok()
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
                } => open_weir(),
                _ => {}
            }
        }
        while let Ok(event) = MenuEvent::receiver().try_recv() {
            if event.id == open_id {
                open_weir();
            } else if event.id == sysproxy_id {
                if let Some(snapshot) = fetch_snapshot(port, &token) {
                    let next = !snapshot.system_proxy.owned_by_weir;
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
                if let Some(snapshot) = fetch_snapshot(port, &token) {
                    let next = !snapshot.tun.enabled;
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
        if last_poll.elapsed() >= Duration::from_millis(1000) {
            last_poll = std::time::Instant::now();
            if let Some(snapshot) = fetch_snapshot(port, &token) {
                sync_menu_state(&sysproxy_item, &tun_item, &snapshot);
                let _ = tray.set_tooltip(Some(tray_tooltip_text(&snapshot)));
                last_error.clear();
            } else if last_error.is_empty() {
                last_error = "supervisor unreachable".to_string();
            }
        }
    }
}

fn tray_tooltip_text(snapshot: &SupervisorSnapshot) -> String {
    let core_ready = snapshot.core_running && snapshot.healthy;
    if snapshot.tun.enabled {
        weir_text!(
            "Weir · 正在接管（虚拟网卡 TUN）",
            "Weir · Active (virtual adapter TUN)"
        )
        .to_string()
    } else if snapshot.system_proxy.owned_by_weir {
        weir_text!(
            "Weir · 正在接管（系统代理）",
            "Weir · Active (system proxy)"
        )
        .to_string()
    } else if !core_ready {
        match snapshot.paused_takeover.as_deref() {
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
fn sync_menu_state(
    sysproxy_item: &CheckMenuItem,
    tun_item: &CheckMenuItem,
    snapshot: &SupervisorSnapshot,
) {
    let system_proxy_on = snapshot.system_proxy.owned_by_weir;
    let tun_on = snapshot.tun.enabled;
    let core_ready = snapshot.core_running && snapshot.healthy;
    sysproxy_item.set_checked(system_proxy_on && !tun_on);
    tun_item.set_checked(tun_on);
    if tun_on {
        sysproxy_item.set_enabled(false);
        sysproxy_item.set_text(weir_text!(
            "系统代理（需先关闭 TUN）",
            "System proxy (turn off TUN first)"
        ));
        tun_item.set_enabled(true);
        tun_item.set_text(weir_text!("虚拟网卡 (TUN)", "Virtual adapter (TUN)"));
    } else if system_proxy_on {
        tun_item.set_enabled(false);
        tun_item.set_text(weir_text!(
            "虚拟网卡 (TUN)（需先关闭系统代理）",
            "Virtual adapter (TUN) (turn off system proxy first)"
        ));
        sysproxy_item.set_enabled(true);
        sysproxy_item.set_text(weir_text!("系统代理", "System proxy"));
    } else if !core_ready && snapshot.paused_takeover.as_deref() == Some("tun") {
        sysproxy_item.set_enabled(true);
        sysproxy_item.set_text(weir_text!(
            "系统代理（点击切换）",
            "System proxy (click to switch)"
        ));
        tun_item.set_enabled(true);
        tun_item.set_text(weir_text!(
            "虚拟网卡 (TUN)（已暂停 · 点击恢复）",
            "Virtual adapter (TUN) (paused · click to resume)"
        ));
    } else if !core_ready && snapshot.paused_takeover.as_deref() == Some("system_proxy") {
        tun_item.set_enabled(true);
        tun_item.set_text(weir_text!(
            "虚拟网卡 (TUN)（点击切换）",
            "Virtual adapter (TUN) (click to switch)"
        ));
        sysproxy_item.set_enabled(true);
        sysproxy_item.set_text(weir_text!(
            "系统代理（已暂停 · 点击恢复）",
            "System proxy (paused · click to resume)"
        ));
    } else {
        sysproxy_item.set_enabled(true);
        tun_item.set_enabled(true);
        sysproxy_item.set_text(weir_text!("系统代理", "System proxy"));
        tun_item.set_text(weir_text!("虚拟网卡 (TUN)", "Virtual adapter (TUN)"));
    }
}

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
        match msg {
            WM_QUERYENDSESSION => 1,
            WM_ENDSESSION => {
                if wparam != 0 {
                    session_end_cleanup();
                }
                0
            }
            _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }
    let class_name: Vec<u16> = "WeirSessionEndHook"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let window_name: Vec<u16> = "Weir".encode_utf16().chain(std::iter::once(0)).collect();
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
            0,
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
    let (tx, rx) = std::sync::mpsc::channel();
    let _ = std::thread::Builder::new()
        .name("weir-ui-quit".into())
        .spawn(move || {
            let _ = tx.send(ui_pipe_quit_once());
        });
    rx.recv_timeout(timeout).unwrap_or(false)
}

#[cfg(target_os = "windows")]
fn ui_pipe_quit_once() -> bool {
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
    let req =
        b"POST /quit HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    unsafe {
        let _ = WaitNamedPipeW(name.as_ptr(), 400);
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
            return false;
        }
        let mut written = 0u32;
        let mut accepted = WriteFile(
            handle,
            req.as_ptr(),
            req.len() as u32,
            &mut written,
            std::ptr::null_mut(),
        ) != 0;
        if accepted {
            let mut buf = [0u8; 256];
            let mut read = 0u32;
            let _ = ReadFile(
                handle,
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut read,
                std::ptr::null_mut(),
            );
            accepted = read > 0;
        }
        CloseHandle(handle);
        accepted
    }
}

/// Re-opens the GPUI shell: summons an existing Weir window (minimized or in
/// the background) or spawns a fresh `Weir.exe`, which reconnects to
/// the still-running L1 control endpoint in well under a second.
fn open_weir() {
    #[cfg(target_os = "windows")]
    {
        use std::ffi::c_void;
        use std::os::windows::process::CommandExt;
        #[link(name = "user32")]
        unsafe extern "system" {
            fn FindWindowW(class: *const u16, title: *const u16) -> *mut c_void;
            fn ShowWindow(hwnd: *mut c_void, cmd: i32) -> i32;
            fn SetForegroundWindow(hwnd: *mut c_void) -> i32;
            fn IsIconic(hwnd: *mut c_void) -> i32;
            fn SetWindowPos(
                hwnd: *mut c_void,
                after: *mut c_void,
                x: i32,
                y: i32,
                cx: i32,
                cy: i32,
                flags: u32,
            ) -> i32;
        }
        let title: Vec<u16> = "Weir".encode_utf16().chain(std::iter::once(0)).collect();
        let hwnd = unsafe { FindWindowW(std::ptr::null(), title.as_ptr()) };
        if !hwnd.is_null() {
            unsafe {
                if IsIconic(hwnd) != 0 {
                    ShowWindow(hwnd, 9); // SW_RESTORE
                }
                ShowWindow(hwnd, 5); // SW_SHOW
                SetWindowPos(
                    hwnd,
                    (-1isize) as *mut c_void,
                    0,
                    0,
                    0,
                    0,
                    0x0001 | 0x0002 | 0x0040,
                );
                SetWindowPos(
                    hwnd,
                    (-2isize) as *mut c_void,
                    0,
                    0,
                    0,
                    0,
                    0x0001 | 0x0002 | 0x0040,
                );
                SetForegroundWindow(hwnd);
            }
            return;
        }
        let Some(ui) = weir_contract::resolve_ui_binary() else {
            log_line("[tray] Weir.exe not found beside the Weir launcher\n");
            return;
        };
        let mut cmd = std::process::Command::new(ui);
        cmd.stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        // DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
        cmd.creation_flags(0x0000_0008 | 0x0000_0200);
        if let Err(err) = cmd.spawn() {
            log_line(&format!("[tray] failed to launch UI: {err}\n"));
        }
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

    fn snapshot(
        core_ready: bool,
        sysproxy: bool,
        tun: bool,
        paused: Option<&str>,
    ) -> SupervisorSnapshot {
        let mut snapshot = SupervisorSnapshot {
            core_running: core_ready,
            healthy: core_ready,
            paused_takeover: paused.map(str::to_string),
            ..Default::default()
        };
        snapshot.system_proxy.enabled = sysproxy;
        snapshot.system_proxy.owned_by_weir = sysproxy;
        snapshot.tun.enabled = tun;
        snapshot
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
}
