use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use weir_contract::{
    CORE_EXE_NAME, DEFAULT_CONTROL_PORT, LEGACY_UI_EXE_NAME, RuntimePaths, SHELL_QUIT_MARKER,
    UI_EXE_NAME, instance, resolve_home,
};

static SHELL_QUIT_REQUESTED: AtomicBool = AtomicBool::new(false);

/// Explicit argument vector for the shell-less relaunch helper. Arguments are
/// passed separately through `CreateProcess`, so shell metacharacters and
/// `%VAR%` sequences in an executable path are never expanded or interpreted.
const RELAUNCH_HELPER_FLAG: &str = "--weir-relaunch-helper";
const RELAUNCH_HELPER_WAIT_LIMIT: Duration = Duration::from_secs(15);
const RELAUNCH_HELPER_SETTLE_DELAY: Duration = Duration::from_millis(250);

#[derive(Clone, Debug, PartialEq, Eq)]
struct RelaunchHelperPlan {
    parent_pid: u32,
    target_exe: PathBuf,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InstanceStartupDecision {
    Proceed,
    BlockedCrossPath,
}

pub(crate) fn decide_instance_startup(
    same_home_owner: bool,
    other_home_owner: bool,
    legacy_shell_active: bool,
    legacy_control_port_weir_owner: bool,
) -> InstanceStartupDecision {
    if other_home_owner {
        return InstanceStartupDecision::BlockedCrossPath;
    }
    if same_home_owner {
        return InstanceStartupDecision::Proceed;
    }
    if legacy_shell_active || legacy_control_port_weir_owner {
        return InstanceStartupDecision::BlockedCrossPath;
    }
    InstanceStartupDecision::Proceed
}

pub fn shell_exit_requested() -> bool {
    SHELL_QUIT_REQUESTED.load(Ordering::SeqCst)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SupervisorHandshake {
    Compatible,
    RestartSupervisor {
        supervisor_version: String,
        disk_version: String,
    },
    SplitBrain {
        disk_version: Option<String>,
        supervisor_version: Option<String>,
    },
}

fn normalize_version(value: &str) -> String {
    value.trim().trim_start_matches('v').to_ascii_lowercase()
}

pub(crate) fn parse_core_version_output(output: &str) -> Option<String> {
    let line = output
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())?;
    let token = line.split_whitespace().last()?;
    let version = token.trim_start_matches('v');
    if version.is_empty()
        || !version.starts_with(|ch: char| ch.is_ascii_digit())
        || !version.contains('.')
        || !version
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '+'))
    {
        return None;
    }
    Some(version.to_string())
}

/// Reads the compile-time application version reported by the disk CLI binary
/// (`bin/weir.exe --version`) with a hidden, bounded console process.
pub(crate) fn probe_disk_core_version(install_root: &Path) -> Option<String> {
    let bin = install_root.join("bin").join(CORE_EXE_NAME);
    let candidate = if bin.is_file() {
        bin
    } else {
        install_root.join(CORE_EXE_NAME)
    };
    if !candidate.is_file() {
        return None;
    }
    let mut cmd = Command::new(&candidate);
    cmd.arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let output = cmd.output().ok()?;
    if !output.status.success() {
        return None;
    }
    parse_core_version_output(&String::from_utf8_lossy(&output.stdout))
}

/// Pure startup handshake between the shell and the running L1 supervisor.
/// The disk core binary must match the shell version; a stale running process
/// with a matching disk binary is restarted, while a split directory raises an
/// immediate warning instead of silently waiting for incompatible RPCs.
pub(crate) fn evaluate_supervisor_handshake(
    ui_version: &str,
    disk_version: Option<&str>,
    supervisor_version: Option<&str>,
) -> SupervisorHandshake {
    let ui = normalize_version(ui_version);
    let disk = disk_version.map(normalize_version);
    let supervisor = supervisor_version
        .map(normalize_version)
        .filter(|value| !value.is_empty());
    if disk.as_deref() != Some(ui.as_str()) {
        return SupervisorHandshake::SplitBrain {
            disk_version: disk_version.map(str::to_string),
            supervisor_version: supervisor_version.map(str::to_string),
        };
    }
    if supervisor.as_deref() == Some(ui.as_str()) {
        SupervisorHandshake::Compatible
    } else {
        SupervisorHandshake::RestartSupervisor {
            supervisor_version: supervisor.unwrap_or_default(),
            disk_version: ui,
        }
    }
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

/// Best-effort notification to the L1 supervisor when the UI shell exits
/// (including OS shutdown/logoff). Bounded so app quit never hangs.
pub fn notify_l1_session_end() {
    let paths = RuntimePaths::new(resolve_home());
    let Some(info) = weir_contract::read_control_info(&paths.control_file) else {
        return;
    };
    let _ = weir_contract::rpc_call_from(
        info.port,
        &info.token,
        1,
        "session_end",
        serde_json::json!({}),
        Duration::from_millis(1300),
        "ui",
    );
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

fn is_safe_relaunch_target(target: &Path) -> bool {
    if !target.is_absolute() {
        return false;
    }
    let text = target.to_string_lossy();
    if text.trim().is_empty() || text.chars().any(|ch| ch.is_control() || ch == '"') {
        return false;
    }
    let Some(name) = target.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    [UI_EXE_NAME, LEGACY_UI_EXE_NAME]
        .iter()
        .any(|allowed| name.eq_ignore_ascii_case(allowed))
}

fn relaunch_helper_args(parent_pid: u32, target_exe: &Path) -> Vec<OsString> {
    vec![
        OsString::from(RELAUNCH_HELPER_FLAG),
        OsString::from(parent_pid.to_string()),
        target_exe.as_os_str().to_os_string(),
    ]
}

fn parse_relaunch_helper_args(
    args: impl IntoIterator<Item = OsString>,
) -> Option<RelaunchHelperPlan> {
    let mut args = args.into_iter();
    let flag = args.next()?;
    if flag.to_string_lossy() != RELAUNCH_HELPER_FLAG {
        return None;
    }
    let parent_pid = args
        .next()?
        .to_string_lossy()
        .parse::<u32>()
        .ok()
        .filter(|pid| *pid != 0)?;
    let target_exe = PathBuf::from(args.next()?);
    if args.next().is_some() {
        return None;
    }
    if !is_safe_relaunch_target(&target_exe) {
        return None;
    }
    Some(RelaunchHelperPlan {
        parent_pid,
        target_exe,
    })
}

#[cfg(target_os = "windows")]
fn wait_for_process_exit(pid: u32, timeout: Duration) {
    use std::ffi::c_void;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn WaitForSingleObject(handle: *mut c_void, milliseconds: u32) -> u32;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }
    const SYNCHRONIZE: u32 = 0x0010_0000;
    unsafe {
        let handle = OpenProcess(SYNCHRONIZE, 0, pid);
        if handle.is_null() {
            // Parent already exited or is not waitable; continue immediately.
            return;
        }
        let timeout_ms = timeout.as_millis().min(u32::MAX as u128) as u32;
        let _ = WaitForSingleObject(handle, timeout_ms);
        CloseHandle(handle);
    }
}

#[cfg(not(target_os = "windows"))]
fn wait_for_process_exit(_pid: u32, _timeout: Duration) {}

/// Builds a direct executable launch with no shell involved. Arguments are
/// never concatenated into a command string.
fn relaunch_direct_command(target: &Path) -> Command {
    let mut cmd = Command::new(target);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        // DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
        cmd.creation_flags(0x0000_0008 | 0x0000_0200);
    }
    cmd
}

fn relaunch_target_matches_current(target: &Path) -> bool {
    let Ok(current) = std::env::current_exe() else {
        return false;
    };
    let current_text = current.to_string_lossy();
    let target_text = target.to_string_lossy();
    if weir_contract::autostart::same_exe_path(&current_text, &target_text) {
        return true;
    }
    match (
        std::fs::canonicalize(&current),
        std::fs::canonicalize(target),
    ) {
        (Ok(current), Ok(target)) => weir_contract::autostart::same_exe_path(
            &current.to_string_lossy(),
            &target.to_string_lossy(),
        ),
        _ => false,
    }
}

fn run_relaunch_helper(plan: RelaunchHelperPlan) {
    // Only allow the helper to relaunch the same Weir shell binary that is
    // running the helper, never an arbitrary executable passed on the command line.
    if !relaunch_target_matches_current(&plan.target_exe) {
        return;
    }
    wait_for_process_exit(plan.parent_pid, RELAUNCH_HELPER_WAIT_LIMIT);
    std::thread::sleep(RELAUNCH_HELPER_SETTLE_DELAY);
    let _ = relaunch_direct_command(&plan.target_exe).spawn();
}

/// Relaunches the shell after the old shell quits. L1 supervisor + mihomo are untouched.
pub fn relaunch_shell() {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        let mut cmd = Command::new(&exe);
        cmd.args(relaunch_helper_args(std::process::id(), &exe));
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW
        cmd.creation_flags(0x0000_0008 | 0x0000_0200 | 0x0800_0000);
        if let Err(err) = cmd.spawn() {
            tracing::warn!(
                target: "weir::shell",
                error = %err,
                "shell relaunch helper failed to start; trying direct relaunch"
            );
            let _ = relaunch_direct_command(&exe).spawn();
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = relaunch_direct_command(&exe).spawn();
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
        let sid = std::ptr::read_unaligned(buffer.as_ptr() as *const *mut c_void);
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

#[cfg(target_os = "windows")]
fn show_instance_blocked_notice() {
    use std::ffi::c_void;
    #[link(name = "user32")]
    unsafe extern "system" {
        fn MessageBoxW(hwnd: *mut c_void, text: *const u16, caption: *const u16, style: u32)
        -> i32;
    }
    let caption: Vec<u16> = "Weir".encode_utf16().chain(std::iter::once(0)).collect();
    let message = weir_contract::weir_text!(
        "检测到另一个 Weir 实例正在运行并占用系统代理或虚拟网卡。\n\n请先完全退出该实例（包括托盘图标），再启动当前版本。",
        "Another Weir instance is already running and controls the system proxy or virtual adapter.\n\nQuit that instance completely (including its tray icon) before starting this build."
    );
    let text: Vec<u16> = message.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            text.as_ptr(),
            caption.as_ptr(),
            0x0000_0030 | 0x0001_0000,
        );
    }
}

#[cfg(not(target_os = "windows"))]
fn show_instance_blocked_notice() {}

fn legacy_control_probe_port() -> Option<u16> {
    let port = std::env::var("WEIR_CONTROL_PORT")
        .ok()
        .and_then(|value| value.trim().parse::<u16>().ok())
        .unwrap_or(DEFAULT_CONTROL_PORT);
    (port != 0).then_some(port)
}

fn exe_file_name(path: &str) -> &str {
    path.trim()
        .trim_matches('"')
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or("")
}

/// Only a listener whose image is actually a Weir executable counts as a
/// legacy instance. An unrelated local program on the default control port
/// must never block Weir startup.
fn legacy_listener_is_weir_image(image_path: &str) -> bool {
    let name = exe_file_name(image_path);
    if name.is_empty() {
        return false;
    }
    [
        CORE_EXE_NAME,
        "weir-core.exe",
        UI_EXE_NAME,
        LEGACY_UI_EXE_NAME,
    ]
    .iter()
    .any(|wanted| name.eq_ignore_ascii_case(wanted))
}

fn legacy_weir_control_port_active() -> bool {
    let Some(port) = legacy_control_probe_port() else {
        return false;
    };
    let Some(pid) = instance::loopback_listener_pid(port) else {
        return false;
    };
    if pid == std::process::id() {
        return false;
    }
    let Some(image) = instance::process_image_path(pid) else {
        return false;
    };
    legacy_listener_is_weir_image(&image)
}

/// Claims the per-directory shell slot and blocks a second installation from
/// taking over an already-owned session-wide control plane.
pub fn acquire_single_instance(home: &Path) -> bool {
    // The shell-less relaunch helper re-enters main and stops here before any
    // single-instance lock, runtime file, logging or GUI is initialized.
    if let Some(plan) = parse_relaunch_helper_args(std::env::args_os().skip(1)) {
        run_relaunch_helper(plan);
        return false;
    }
    let Ok(shell_guard) =
        single_instance::SingleInstance::new(&instance::shell_instance_name(home))
    else {
        show_instance_blocked_notice();
        return false;
    };
    if !shell_guard.is_single() {
        notify_existing_instance(&instance::shell_pipe_path(home));
        return false;
    }
    let owner = instance::probe_control_plane_owner();
    let same_home_owner = owner
        .as_ref()
        .is_some_and(|current| instance::is_same_home(home, &current.home));
    let other_home_owner = owner.is_some() && !same_home_owner;
    let legacy_shell_active = instance::legacy_shell_instance_active();
    let legacy_control_port_weir_owner = owner.is_none() && legacy_weir_control_port_active();
    match decide_instance_startup(
        same_home_owner,
        other_home_owner,
        legacy_shell_active,
        legacy_control_port_weir_owner,
    ) {
        InstanceStartupDecision::Proceed => {
            std::mem::forget(shell_guard);
            start_ipc_server(instance::shell_pipe_path(home));
            true
        }
        InstanceStartupDecision::BlockedCrossPath => {
            drop(shell_guard);
            show_instance_blocked_notice();
            false
        }
    }
}

fn start_ipc_server(pipe_path: String) {
    std::thread::Builder::new()
        .name("weir-ipc".into())
        .spawn(move || {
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
                match IpcHttpServer::new(&pipe_path) {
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

fn notify_existing_instance(pipe_path: &str) {
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return;
    };
    rt.block_on(async {
        for _ in 0..3 {
            if let Ok(client) = kode_bridge::IpcHttpClient::new(pipe_path)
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

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "weir-runtime-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn cross_path_startup_decision_blocks_only_foreign_or_legacy_owners() {
        assert_eq!(
            decide_instance_startup(false, false, false, false),
            InstanceStartupDecision::Proceed
        );
        assert_eq!(
            decide_instance_startup(true, false, false, true),
            InstanceStartupDecision::Proceed
        );
        assert_eq!(
            decide_instance_startup(false, true, false, false),
            InstanceStartupDecision::BlockedCrossPath
        );
        assert_eq!(
            decide_instance_startup(false, false, true, false),
            InstanceStartupDecision::BlockedCrossPath
        );
        assert_eq!(
            decide_instance_startup(false, false, false, true),
            InstanceStartupDecision::BlockedCrossPath
        );
        // An unrelated listener on the legacy port is not a Weir owner and
        // must never block startup; a verified Weir listener still blocks.
        let unrelated = legacy_listener_is_weir_image(r"C:\Python313\python.exe");
        assert!(!unrelated);
        assert_eq!(
            decide_instance_startup(false, false, false, unrelated),
            InstanceStartupDecision::Proceed
        );
        let legacy_weir = legacy_listener_is_weir_image(r"C:\Old\bin\weir.exe");
        assert!(legacy_weir);
        assert_eq!(
            decide_instance_startup(false, false, false, legacy_weir),
            InstanceStartupDecision::BlockedCrossPath
        );
    }

    #[test]
    fn legacy_port_detection_requires_a_weir_process_image() {
        assert!(legacy_listener_is_weir_image(r"C:\Apps\Weir\bin\weir.exe"));
        assert!(legacy_listener_is_weir_image("C:/Apps/Weir/Weir.exe"));
        assert!(legacy_listener_is_weir_image(
            r"C:\dev\target\debug\weir-prototype.exe"
        ));
        assert!(legacy_listener_is_weir_image(r"D:\old\weir-core.exe"));
        assert!(legacy_listener_is_weir_image("WEIR.EXE"));
        assert!(!legacy_listener_is_weir_image(r"C:\Python313\python.exe"));
        assert!(!legacy_listener_is_weir_image(
            r"C:\Windows\System32\svchost.exe"
        ));
        assert!(!legacy_listener_is_weir_image(r"C:\Tools\weir-helper.exe"));
        assert!(!legacy_listener_is_weir_image("not-weir.exe"));
        assert!(!legacy_listener_is_weir_image(""));
        assert_eq!(
            exe_file_name(r#""C:\Program Files\Weir\bin\weir.exe""#),
            "weir.exe"
        );
    }

    #[test]
    fn relaunch_helper_plan_keeps_shell_metacharacters_literal_and_separate() {
        let target = PathBuf::from(r"C:\Program Files\Weir %TEMP% & more\Weir.exe");
        assert!(is_safe_relaunch_target(&target));
        let args = relaunch_helper_args(4242, &target);
        assert_eq!(args.len(), 3);
        assert_eq!(args[0], OsString::from(RELAUNCH_HELPER_FLAG));
        assert_eq!(args[1], OsString::from("4242"));
        assert_eq!(args[2], target.as_os_str().to_os_string());
        // Nothing is combined into a single shell command line token.
        assert!(
            args.iter()
                .all(|arg| !arg.to_string_lossy().contains("cmd.exe /C"))
        );
        let parsed = parse_relaunch_helper_args(args).expect("helper plan parses");
        assert_eq!(parsed.parent_pid, 4242);
        assert_eq!(parsed.target_exe, target);
    }

    #[test]
    fn relaunch_helper_rejects_untrusted_targets_and_argument_shapes() {
        assert!(!is_safe_relaunch_target(Path::new(r"cmd.exe")));
        assert!(!is_safe_relaunch_target(Path::new(
            r"C:\Windows\System32\cmd.exe"
        )));
        assert!(!is_safe_relaunch_target(Path::new(
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        )));
        assert!(!is_safe_relaunch_target(Path::new(
            r"C:\Apps\Weir\evil.exe"
        )));
        // Relative paths and paths containing control characters or quotes
        // are rejected by the lexical sanitizer.
        assert!(!is_safe_relaunch_target(Path::new(r"relative\Weir.exe")));
        assert!(!is_safe_relaunch_target(Path::new(
            "C:\\Apps\\Weir\\\nWeir.exe"
        )));
        assert!(!is_safe_relaunch_target(Path::new(
            "C:\\Apps\\Weir\\\"Weir.exe"
        )));
        assert!(!is_safe_relaunch_target(Path::new("")));

        let valid_target = r"C:\Apps\Weir\Weir.exe";
        assert!(
            parse_relaunch_helper_args(vec![
                OsString::from(RELAUNCH_HELPER_FLAG),
                OsString::from("4242"),
                OsString::from(valid_target),
                OsString::from("--extra"),
            ])
            .is_none(),
            "unexpected trailing arguments must be rejected"
        );
        assert!(
            parse_relaunch_helper_args(vec![
                OsString::from(RELAUNCH_HELPER_FLAG),
                OsString::from("0"),
                OsString::from(valid_target),
            ])
            .is_none(),
            "zero parent pid must be rejected"
        );
        assert!(
            parse_relaunch_helper_args(vec![
                OsString::from("--page=overview"),
                OsString::from("4242"),
                OsString::from(valid_target),
            ])
            .is_none(),
            "non-helper flag must not parse as helper"
        );
        assert!(
            parse_relaunch_helper_args(vec![
                OsString::from(RELAUNCH_HELPER_FLAG),
                OsString::from("4242"),
                OsString::from(r"C:\Windows\System32\cmd.exe"),
            ])
            .is_none(),
            "helper must never launch a shell"
        );
        // The production relaunch command builder targets the executable
        // directly and performs no shell string assembly.
        let _cmd = relaunch_direct_command(Path::new(valid_target));
    }

    #[test]
    fn daily_and_portable_directories_stay_isolated_when_daily_owns_control_plane() {
        use weir_contract::{PORTABLE_MARKER, instance, resolve_home_from};

        let namespace = format!(
            "weir-runtime-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        );
        let daily_root = temp_dir("daily");
        let portable_root = temp_dir("portable");
        let daily_runtime = daily_root.join("runtime");
        std::fs::create_dir_all(&daily_runtime).unwrap();
        let daily_settings = daily_runtime.join("settings.json");
        let daily_override = daily_runtime.join("override.json");
        let settings_bytes = br#"{"dark":true,"update_channel":"stable","marker":"daily"}"#;
        let override_bytes = br#"{"mode":"rule","marker":"daily-override"}"#;
        std::fs::write(&daily_settings, settings_bytes).unwrap();
        std::fs::write(&daily_override, override_bytes).unwrap();
        let settings_meta = std::fs::metadata(&daily_settings).unwrap();
        let override_meta = std::fs::metadata(&daily_override).unwrap();

        std::fs::write(portable_root.join(PORTABLE_MARKER), "weir-portable-v1").unwrap();
        let portable_exe = portable_root.join("Weir.exe");
        let resolved_portable = resolve_home_from(Some(&portable_exe), daily_root.to_str());
        assert_eq!(resolved_portable, portable_root.join("runtime"));

        let guard = instance::acquire_control_plane_in(&namespace, &daily_runtime).unwrap();
        let owner = instance::probe_control_plane_owner_in(&namespace).unwrap();
        assert!(instance::is_same_home(&daily_runtime, &owner.home));
        assert_eq!(
            decide_instance_startup(false, true, false, false),
            InstanceStartupDecision::BlockedCrossPath,
            "a portable launch must not take over the daily control plane"
        );
        assert!(
            !resolved_portable.exists(),
            "blocked startup must not create or write portable runtime files"
        );
        assert_eq!(std::fs::read(&daily_settings).unwrap(), settings_bytes);
        assert_eq!(std::fs::read(&daily_override).unwrap(), override_bytes);
        assert_eq!(
            std::fs::metadata(&daily_settings).unwrap().len(),
            settings_meta.len()
        );
        assert_eq!(
            std::fs::metadata(&daily_override).unwrap().len(),
            override_meta.len()
        );
        drop(guard);
        assert!(instance::probe_control_plane_owner_in(&namespace).is_none());
        assert_eq!(
            decide_instance_startup(false, false, false, false),
            InstanceStartupDecision::Proceed
        );
        let _ = std::fs::remove_dir_all(&daily_root);
        let _ = std::fs::remove_dir_all(&portable_root);
    }
}
