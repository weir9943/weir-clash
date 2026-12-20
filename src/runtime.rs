use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use weir_contract::{RuntimePaths, SHELL_QUIT_MARKER, resolve_home};

static SHELL_QUIT_REQUESTED: AtomicBool = AtomicBool::new(false);

pub fn shell_exit_requested() -> bool {
    SHELL_QUIT_REQUESTED.load(Ordering::SeqCst)
}

/// Called by the L1 tray (via `/quit`) or the bridge when it observes an
/// intentional quit marker. Notifies the GPUI window to close without
/// resurrecting the supervisor.
pub fn schedule_shell_exit() {
    if SHELL_QUIT_REQUESTED.swap(true, Ordering::SeqCst) {
        return;
    }
    tracing::info!(
        target: "weir::ipc",
        "shell quit requested; closing Weir window and suppressing supervisor auto-respawn"
    );
    let _ = std::thread::Builder::new()
        .name("weir-quit".into())
        .spawn(|| {
            std::thread::sleep(Duration::from_millis(40));
            close_weir_windows();
        });
}

pub fn clear_stale_quit_marker() {
    let paths = RuntimePaths::new(resolve_home());
    let _ = std::fs::remove_file(paths.run.join(SHELL_QUIT_MARKER));
}

#[cfg(target_os = "windows")]
fn close_weir_windows() {
    use std::ffi::c_void;
    #[link(name = "user32")]
    unsafe extern "system" {
        fn FindWindowW(class: *const u16, title: *const u16) -> *mut c_void;
        fn PostMessageW(hwnd: *mut c_void, msg: u32, wparam: usize, lparam: isize) -> i32;
    }
    let title: Vec<u16> = "Weir".encode_utf16().chain(std::iter::once(0)).collect();
    let hwnd = unsafe { FindWindowW(std::ptr::null(), title.as_ptr()) };
    if !hwnd.is_null() {
        unsafe {
            PostMessageW(hwnd, 0x0010, 0, 0); // WM_CLOSE
        }
    }
}

#[cfg(not(target_os = "windows"))]
fn close_weir_windows() {}

pub fn init_logging() {
    let paths = RuntimePaths::new(resolve_home());
    weir_diagnostics::register_urls_from_home(&paths.home);
    let _ = std::fs::create_dir_all(&paths.logs);
    let guard = weir_diagnostics::init_logging(&paths.logs, "ui.log");
    // Keep the non-blocking tracing-appender worker alive for process lifetime.
    Box::leak(Box::new(guard));
    weir_diagnostics::install_panic_hook(paths.logs);
}

/// Relaunches the shell after the old shell quits. L1 supervisor + mihomo are untouched.
pub fn relaunch_shell() {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let exe = exe.to_string_lossy().to_string();
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        let mut cmd = std::process::Command::new("cmd.exe");
        cmd.args([
            "/C",
            &format!("ping -n 2 127.0.0.1 >nul & start \"\" \"{exe}\""),
        ]);
        cmd.creation_flags(0x0800_0000);
        let _ = cmd.spawn();
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = std::process::Command::new(exe).spawn();
    }
    tracing::info!(target: "weir::shell", "relaunch scheduled; L1 data plane left untouched");
}

/// Brings the existing Weir window to the foreground (used by the single-instance summon pipe).
pub fn summon_weir_window() {
    #[cfg(target_os = "windows")]
    {
        use std::ffi::c_void;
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
        if hwnd.is_null() {
            return;
        }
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
    }
}

pub fn open_url(url: &str) {
    #[cfg(target_os = "windows")]
    {
        use std::ffi::c_void;
        #[link(name = "shell32")]
        unsafe extern "system" {
            fn ShellExecuteW(
                hwnd: *mut c_void,
                operation: *const u16,
                file: *const u16,
                parameters: *const u16,
                directory: *const u16,
                show_cmd: i32,
            ) -> *mut c_void;
        }
        let url = url.to_string();
        // ShellExecuteW may pump messages; keep it off the GPUI input thread so
        // the 5 Hz task never re-enters an already-borrowed App.
        let _ = std::thread::Builder::new()
            .name("weir-open-url".into())
            .spawn(move || {
                let wide =
                    |text: &str| -> Vec<u16> { text.encode_utf16().chain(Some(0)).collect() };
                let operation = wide("open");
                let file = wide(&url);
                unsafe {
                    ShellExecuteW(
                        std::ptr::null_mut(),
                        operation.as_ptr(),
                        file.as_ptr(),
                        std::ptr::null(),
                        std::ptr::null(),
                        1,
                    );
                }
            });
    }
    #[cfg(not(target_os = "windows"))]
    {
        tracing::info!(target: "weir::shell", %url, "open_url requested");
    }
}

pub fn reveal_in_folder(path: &std::path::Path) {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        let path = path.to_path_buf();
        let _ = std::thread::Builder::new()
            .name("weir-reveal".into())
            .spawn(move || {
                let _ = std::process::Command::new("explorer.exe")
                    .arg(format!("/select,{}", path.display()))
                    .creation_flags(0x0800_0000)
                    .spawn();
            });
    }
    #[cfg(not(target_os = "windows"))]
    {
        tracing::info!(target: "weir::shell", path = %path.display(), "reveal requested");
    }
}

const PIPE_PATH: &str = r"\\.\pipe\weir-shell-v1";

#[cfg(target_os = "windows")]
fn current_user_sid_string() -> Option<String> {
    use std::ffi::c_void;
    type Handle = *mut c_void;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> Handle;
        fn CloseHandle(handle: Handle) -> i32;
        fn LocalFree(mem: *mut c_void) -> *mut c_void;
    }
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
        fn GetTokenInformation(
            token: Handle,
            class: u32,
            info: *mut c_void,
            len: u32,
            ret_len: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, out: *mut *mut u16) -> i32;
    }
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    unsafe {
        let mut token: Handle = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return None;
        }
        let mut needed = 0u32;
        let _ = GetTokenInformation(
            token,
            TOKEN_USER_CLASS,
            std::ptr::null_mut(),
            0,
            &mut needed,
        );
        if needed == 0 {
            CloseHandle(token);
            return None;
        }
        let mut buffer = vec![0u8; needed as usize];
        let ok = GetTokenInformation(
            token,
            TOKEN_USER_CLASS,
            buffer.as_mut_ptr().cast(),
            needed,
            &mut needed,
        );
        if ok == 0 {
            CloseHandle(token);
            return None;
        }
        let sid = *(buffer.as_ptr() as *const *mut c_void);
        let mut wide: *mut u16 = std::ptr::null_mut();
        if sid.is_null() || ConvertSidToStringSidW(sid, &mut wide) == 0 {
            CloseHandle(token);
            return None;
        }
        let mut len = 0usize;
        while *wide.add(len) != 0 {
            len += 1;
        }
        let sid_string = String::from_utf16_lossy(std::slice::from_raw_parts(wide, len));
        LocalFree(wide.cast());
        CloseHandle(token);
        Some(sid_string)
    }
}

#[cfg(target_os = "windows")]
fn pipe_sddl() -> Option<String> {
    let sid = current_user_sid_string()?;
    if !sid.starts_with("S-1-") {
        return None;
    }
    Some(format!("D:P(A;;GA;;;{sid})"))
}

pub fn acquire_single_instance() -> bool {
    let Ok(instance) = single_instance::SingleInstance::new("weir-shell-single-instance-v1") else {
        return false;
    };
    if instance.is_single() {
        std::mem::forget(instance);
        start_ipc_server();
        true
    } else {
        notify_existing_instance();
        false
    }
}

fn start_ipc_server() {
    std::thread::Builder::new()
        .name("weir-ipc".into())
        .spawn(|| {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            rt.block_on(async {
                use kode_bridge::ipc_http_server::{HttpResponse, IpcHttpServer, Router};
                #[cfg(target_os = "windows")]
                let sddl = match pipe_sddl() {
                    Some(sddl) => sddl,
                    None => {
                        tracing::error!(
                            target: "weir::ipc",
                            "could not resolve current user SID; refusing to create the summon pipe with an unrestricted ACL"
                        );
                        return;
                    }
                };
                let router = Router::new()
                    .get("/ping", |_| async move {
                        HttpResponse::json(&serde_json::json!({ "ok": true }))
                    })
                    .post("/summon", |_| async move {
                        summon_weir_window();
                        HttpResponse::json(&serde_json::json!({ "summoned": true }))
                    })
                    .post("/quit", |_| async move {
                        schedule_shell_exit();
                        HttpResponse::json(&serde_json::json!({ "quitting": true }))
                    });
                match IpcHttpServer::new(PIPE_PATH) {
                    Ok(mut server) => {
                        #[cfg(target_os = "windows")]
                        {
                            server = server.with_listener_security_descriptor(&sddl);
                            tracing::info!(
                                target: "weir::ipc",
                                "summon pipe DACL restricted to current user SID"
                            );
                        }
                        server = server.router(router);
                        if let Err(err) = server.serve().await {
                            tracing::warn!(target: "weir::ipc", %err, "summon pipe server stopped");
                        }
                    }
                    Err(err) => {
                        tracing::warn!(target: "weir::ipc", %err, "cannot create summon pipe");
                    }
                }
            });
        })
        .ok();
}

fn notify_existing_instance() {
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return;
    };
    rt.block_on(async {
        for _ in 0..3 {
            if let Ok(client) = kode_bridge::IpcHttpClient::new(PIPE_PATH)
                && client
                    .post("/summon")
                    .timeout(Duration::from_secs(2))
                    .send()
                    .await
                    .is_ok()
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    });
}
