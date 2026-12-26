//! Per-user process ownership guards shared by the shell and the supervisor.
//! Same-directory launches reuse the existing shell; a different-directory
//! launch must never take over the session-wide network/proxy/TUN control plane.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

pub const DEFAULT_INSTANCE_NAMESPACE: &str = "weir-v2";
pub const LEGACY_SHELL_MUTEX: &str = "weir-shell-single-instance-v1";
pub const MAIN_WINDOW_MIN_WIDTH: f32 = 800.0;
pub const MAIN_WINDOW_MIN_HEIGHT: f32 = 640.0;
pub const MAIN_WINDOW_DEFAULT_WIDTH: f32 = 1120.0;
pub const MAIN_WINDOW_DEFAULT_HEIGHT: f32 = 740.0;
const OWNER_MAP_SIZE: usize = 1024;
const OWNER_HEADER: usize = 16;
const OWNER_MAGIC: &[u8; 8] = b"WEIROW02";

static SHELL_SUMMON_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShellSummonDecision {
    Ignore,
    ShowNow,
    DeferPendingShow,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MainWindowGate {
    presented: bool,
    pending_show_on_ready: bool,
    last_summon_seq: u64,
}

impl MainWindowGate {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn note_summon(&mut self, seq: u64, window_ready: bool) -> ShellSummonDecision {
        let (next_seq, decision) = evaluate_shell_summon(self.last_summon_seq, seq, window_ready);
        self.last_summon_seq = next_seq;
        if decision == ShellSummonDecision::DeferPendingShow {
            self.pending_show_on_ready = true;
        }
        decision
    }

    pub fn mark_presented(&mut self) {
        self.presented = true;
        self.pending_show_on_ready = false;
    }

    pub fn pending_show_on_ready(&self) -> bool {
        self.pending_show_on_ready
    }

    pub fn is_presented(&self) -> bool {
        self.presented
    }

    pub fn take_show_on_ready(&mut self, frame_ready: bool, width: f32, height: f32) -> bool {
        if self.pending_show_on_ready && frame_ready && main_window_size_valid(width, height) {
            self.pending_show_on_ready = false;
            return true;
        }
        false
    }
}

pub fn reset_shell_summon_sequence() {
    SHELL_SUMMON_SEQUENCE.store(0, Ordering::SeqCst);
}

pub fn request_shell_summon() -> u64 {
    SHELL_SUMMON_SEQUENCE
        .fetch_add(1, Ordering::SeqCst)
        .wrapping_add(1)
}

pub fn shell_summon_sequence() -> u64 {
    SHELL_SUMMON_SEQUENCE.load(Ordering::SeqCst)
}

pub fn evaluate_shell_summon(
    last_seen: u64,
    current: u64,
    window_ready: bool,
) -> (u64, ShellSummonDecision) {
    if current <= last_seen {
        (last_seen, ShellSummonDecision::Ignore)
    } else if window_ready {
        (current, ShellSummonDecision::ShowNow)
    } else {
        (current, ShellSummonDecision::DeferPendingShow)
    }
}

pub fn main_window_size_valid(width: f32, height: f32) -> bool {
    width.is_finite()
        && height.is_finite()
        && width >= MAIN_WINDOW_MIN_WIDTH
        && height >= MAIN_WINDOW_MIN_HEIGHT
}

pub fn recover_main_window_size(
    current_width: f32,
    current_height: f32,
    last_valid: Option<(f32, f32)>,
) -> Option<(f32, f32)> {
    if main_window_size_valid(current_width, current_height) {
        return None;
    }
    let fallback = last_valid
        .filter(|(width, height)| main_window_size_valid(*width, *height))
        .unwrap_or((MAIN_WINDOW_DEFAULT_WIDTH, MAIN_WINDOW_DEFAULT_HEIGHT));
    Some(fallback)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlPlaneOwner {
    pub home: String,
    pub pid: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlPlaneAcquireError {
    SameHome,
    OtherHome(Option<ControlPlaneOwner>),
    Unavailable(String),
}

impl std::fmt::Display for ControlPlaneAcquireError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SameHome => formatter.write_str(
                "a Weir instance from the same directory already owns the control plane",
            ),
            Self::OtherHome(_) => {
                formatter.write_str("another Weir installation owns the control plane")
            }
            Self::Unavailable(reason) => {
                write!(
                    formatter,
                    "cannot acquire control-plane ownership: {reason}"
                )
            }
        }
    }
}

pub fn normalized_home_key(path: &Path) -> String {
    let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| {
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(path))
                .unwrap_or_else(|_| path.to_path_buf())
        }
    });
    normalize_home_text(&resolved.to_string_lossy())
}

fn normalize_home_text(raw: &str) -> String {
    let mut text = raw.trim().replace('/', "\\");
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        text = format!(r"\\{rest}");
    } else if let Some(rest) = text.strip_prefix(r"\\?\") {
        text = rest.to_string();
    }
    while text.len() > 3 && text.ends_with('\\') {
        text.pop();
    }
    text.to_lowercase()
}

pub fn is_same_home(home: &Path, owner_home: &str) -> bool {
    !owner_home.trim().is_empty() && normalized_home_key(home) == normalize_home_text(owner_home)
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

pub fn home_fingerprint(home: &Path) -> String {
    format!("{:016x}", fnv1a64(normalized_home_key(home).as_bytes()))
}

pub fn shell_instance_name(home: &Path) -> String {
    format!("weir-shell-single-instance-v2-{}", home_fingerprint(home))
}

pub fn shell_pipe_path(home: &Path) -> String {
    format!(r"\\.\pipe\weir-shell-v2-{}", home_fingerprint(home))
}

pub fn control_mutex_name(namespace: &str) -> String {
    format!(r"Local\{namespace}-control-plane-owner")
}

pub fn control_map_name(namespace: &str) -> String {
    format!(r"Local\{namespace}-control-plane-owner-map")
}

#[cfg(target_os = "windows")]
mod platform {
    use std::ffi::c_void;
    use std::sync::atomic::{Ordering, fence};
    use std::time::{Duration, Instant};

    use super::*;

    type Handle = *mut c_void;
    const ERROR_ALREADY_EXISTS: u32 = 183;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x0000_1000;
    const PAGE_READWRITE: u32 = 0x04;
    const FILE_MAP_READ: u32 = 0x0004;
    const FILE_MAP_WRITE: u32 = 0x0002;
    const INVALID_HANDLE_VALUE: Handle = (-1isize) as Handle;
    const OWNER_READY_TIMEOUT: Duration = Duration::from_millis(600);
    const OWNER_READY_POLL: Duration = Duration::from_millis(3);

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateMutexW(attrs: *mut c_void, initial_owner: i32, name: *const u16) -> Handle;
        fn OpenMutexW(access: u32, inherit: i32, name: *const u16) -> Handle;
        fn CreateFileMappingW(
            file: Handle,
            attrs: *mut c_void,
            protect: u32,
            size_hi: u32,
            size_lo: u32,
            name: *const u16,
        ) -> Handle;
        fn OpenFileMappingW(access: u32, inherit: i32, name: *const u16) -> Handle;
        fn MapViewOfFile(
            mapping: Handle,
            access: u32,
            offset_hi: u32,
            offset_lo: u32,
            bytes: usize,
        ) -> *mut c_void;
        fn UnmapViewOfFile(base: *const c_void) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
        fn GetLastError() -> u32;
        fn SetLastError(code: u32);
        fn GetCurrentProcessId() -> u32;
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
        fn QueryFullProcessImageNameW(
            process: Handle,
            flags: u32,
            name: *mut u16,
            size: *mut u32,
        ) -> i32;
    }

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetExtendedTcpTable(
            table: *mut c_void,
            size: *mut u32,
            order: i32,
            af: u32,
            table_class: i32,
            reserved: u32,
        ) -> u32;
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    #[derive(Debug)]
    pub struct ControlPlaneGuard {
        mutex: Handle,
        mapping: Handle,
        view: *mut c_void,
    }

    unsafe impl Send for ControlPlaneGuard {}

    impl Drop for ControlPlaneGuard {
        fn drop(&mut self) {
            unsafe {
                if !self.view.is_null() {
                    UnmapViewOfFile(self.view);
                }
                if !self.mapping.is_null() {
                    CloseHandle(self.mapping);
                }
                if !self.mutex.is_null() {
                    CloseHandle(self.mutex);
                }
            }
        }
    }

    fn write_owner(view: *mut c_void, home: &str) {
        let bytes = home.as_bytes();
        let len = bytes.len().min(OWNER_MAP_SIZE - OWNER_HEADER);
        unsafe {
            let ptr = view as *mut u8;
            // Invalidate any previous ready marker first, then fill the record
            // and publish the magic only after the payload is visible.
            std::ptr::write_bytes(ptr, 0, OWNER_MAP_SIZE);
            fence(Ordering::Release);
            let pid = GetCurrentProcessId().to_le_bytes();
            std::ptr::copy_nonoverlapping(pid.as_ptr(), ptr.add(8), 4);
            let len_bytes = (len as u32).to_le_bytes();
            std::ptr::copy_nonoverlapping(len_bytes.as_ptr(), ptr.add(12), 4);
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr.add(OWNER_HEADER), len);
            fence(Ordering::Release);
            std::ptr::copy_nonoverlapping(OWNER_MAGIC.as_ptr(), ptr, OWNER_MAGIC.len());
            fence(Ordering::SeqCst);
        }
    }

    unsafe fn read_owner_view(view: *const c_void) -> Option<ControlPlaneOwner> {
        let bytes = unsafe { std::slice::from_raw_parts(view as *const u8, OWNER_MAP_SIZE) };
        fence(Ordering::Acquire);
        if &bytes[..8] != OWNER_MAGIC {
            return None;
        }
        let pid = u32::from_le_bytes(bytes[8..12].try_into().ok()?);
        let len = u32::from_le_bytes(bytes[12..16].try_into().ok()?) as usize;
        if pid == 0 || len == 0 || len > OWNER_MAP_SIZE - OWNER_HEADER {
            return None;
        }
        let home = std::str::from_utf8(&bytes[OWNER_HEADER..OWNER_HEADER + len])
            .ok()?
            .to_string();
        fence(Ordering::Acquire);
        // Re-check the ready marker so a concurrent rewrite cannot be mistaken
        // for a complete owner record.
        if &bytes[..8] != OWNER_MAGIC {
            return None;
        }
        Some(ControlPlaneOwner { home, pid })
    }

    fn read_owner_mapping(namespace: &str) -> Option<ControlPlaneOwner> {
        let map_name = wide(&control_map_name(namespace));
        unsafe {
            let mapping = OpenFileMappingW(FILE_MAP_READ, 0, map_name.as_ptr());
            if mapping.is_null() {
                return None;
            }
            let view = MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, OWNER_MAP_SIZE);
            let owner = if view.is_null() {
                None
            } else {
                let parsed = read_owner_view(view);
                UnmapViewOfFile(view);
                parsed
            };
            CloseHandle(mapping);
            owner
        }
    }

    fn control_mutex_exists(namespace: &str) -> bool {
        let name = wide(&control_mutex_name(namespace));
        unsafe {
            let mutex = OpenMutexW(SYNCHRONIZE, 0, name.as_ptr());
            if mutex.is_null() {
                false
            } else {
                CloseHandle(mutex);
                true
            }
        }
    }

    /// The mutex becomes visible before the owner mapping exists and before
    /// its payload is published. Wait a short bounded time for a complete
    /// record instead of treating the initialization window as "no owner".
    fn read_owner_ready(namespace: &str, timeout: Duration) -> Option<ControlPlaneOwner> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(owner) = read_owner_mapping(namespace) {
                return Some(owner);
            }
            if !control_mutex_exists(namespace) {
                return None;
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(OWNER_READY_POLL);
        }
    }

    pub fn acquire_in(
        namespace: &str,
        home: &Path,
    ) -> Result<ControlPlaneGuard, ControlPlaneAcquireError> {
        let mutex_name = wide(&control_mutex_name(namespace));
        let deadline = Instant::now() + Duration::from_millis(1_500);
        unsafe {
            loop {
                SetLastError(0);
                let mutex = CreateMutexW(std::ptr::null_mut(), 0, mutex_name.as_ptr());
                let last_error = GetLastError();
                if mutex.is_null() {
                    return Err(ControlPlaneAcquireError::Unavailable(format!(
                        "CreateMutexW failed ({last_error})"
                    )));
                }
                if last_error == ERROR_ALREADY_EXISTS {
                    CloseHandle(mutex);
                    if let Some(current) = read_owner_ready(namespace, OWNER_READY_TIMEOUT) {
                        if is_same_home(home, &current.home) {
                            return Err(ControlPlaneAcquireError::SameHome);
                        }
                        return Err(ControlPlaneAcquireError::OtherHome(Some(current)));
                    }
                    // The owner exited or is still publishing its record.
                    // Retry acquisition so a released mutex is not misread as
                    // a foreign live owner and an in-flight publisher gets time
                    // to finish writing the mapping.
                    if Instant::now() < deadline {
                        std::thread::yield_now();
                        continue;
                    }
                    return if control_mutex_exists(namespace) {
                        Err(ControlPlaneAcquireError::OtherHome(None))
                    } else {
                        Err(ControlPlaneAcquireError::Unavailable(
                            "control-plane ownership changed during acquisition; retry".to_string(),
                        ))
                    };
                }
                let map_name = wide(&control_map_name(namespace));
                let mapping = CreateFileMappingW(
                    INVALID_HANDLE_VALUE,
                    std::ptr::null_mut(),
                    PAGE_READWRITE,
                    0,
                    OWNER_MAP_SIZE as u32,
                    map_name.as_ptr(),
                );
                if mapping.is_null() {
                    let error = GetLastError();
                    CloseHandle(mutex);
                    return Err(ControlPlaneAcquireError::Unavailable(format!(
                        "CreateFileMappingW failed ({error})"
                    )));
                }
                let view = MapViewOfFile(
                    mapping,
                    FILE_MAP_READ | FILE_MAP_WRITE,
                    0,
                    0,
                    OWNER_MAP_SIZE,
                );
                if view.is_null() {
                    let error = GetLastError();
                    CloseHandle(mapping);
                    CloseHandle(mutex);
                    return Err(ControlPlaneAcquireError::Unavailable(format!(
                        "MapViewOfFile failed ({error})"
                    )));
                }
                write_owner(view, &normalized_home_key(home));
                return Ok(ControlPlaneGuard {
                    mutex,
                    mapping,
                    view,
                });
            }
        }
    }

    pub fn probe_in(namespace: &str) -> Option<ControlPlaneOwner> {
        let name = wide(&control_mutex_name(namespace));
        unsafe {
            let mutex = OpenMutexW(SYNCHRONIZE, 0, name.as_ptr());
            if mutex.is_null() {
                return None;
            }
            CloseHandle(mutex);
        }
        read_owner_ready(namespace, OWNER_READY_TIMEOUT)
    }

    pub fn process_image_path(pid: u32) -> Option<String> {
        if pid == 0 {
            return None;
        }
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return None;
            }
            let mut buffer = vec![0u16; 32_768];
            let mut len = buffer.len() as u32;
            let ok = QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut len);
            CloseHandle(handle);
            if ok == 0 || len == 0 {
                return None;
            }
            let take = (len as usize).min(buffer.len());
            Some(String::from_utf16_lossy(&buffer[..take]))
        }
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    #[allow(dead_code)]
    struct MibTcpRowOwnerPid {
        state: u32,
        local_addr: u32,
        local_port: u32,
        remote_addr: u32,
        remote_port: u32,
        owning_pid: u32,
    }

    /// Owning PID of a loopback TCP listener on `port`, used to verify that
    /// the process accepting the control connection is the recorded Weir
    /// supervisor before any credential is sent.
    pub fn loopback_listener_pid(port: u16) -> Option<u32> {
        if port == 0 {
            return None;
        }
        const AF_INET: u32 = 2;
        const TCP_TABLE_OWNER_PID_LISTENER: i32 = 3;
        const NO_ERROR: u32 = 0;
        const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
        let mut buffer: Vec<u8> = Vec::new();
        for _ in 0..4 {
            let mut size = 0_u32;
            let probe = unsafe {
                GetExtendedTcpTable(
                    std::ptr::null_mut(),
                    &mut size,
                    0,
                    AF_INET,
                    TCP_TABLE_OWNER_PID_LISTENER,
                    0,
                )
            };
            if probe != ERROR_INSUFFICIENT_BUFFER && probe != NO_ERROR {
                return None;
            }
            if size == 0 {
                return None;
            }
            buffer.resize(size as usize, 0);
            let status = unsafe {
                GetExtendedTcpTable(
                    buffer.as_mut_ptr().cast(),
                    &mut size,
                    0,
                    AF_INET,
                    TCP_TABLE_OWNER_PID_LISTENER,
                    0,
                )
            };
            if status == ERROR_INSUFFICIENT_BUFFER {
                // The table grew between the size probe and the read; retry.
                continue;
            }
            if status != NO_ERROR {
                return None;
            }
            let bytes = buffer.get(..size as usize).unwrap_or(&buffer);
            if bytes.len() < std::mem::size_of::<u32>() {
                return None;
            }
            let count = bytes
                .get(..4)
                .and_then(|head| head.try_into().ok())
                .map(u32::from_ne_bytes)
                .unwrap_or(0) as usize;
            let row_size = std::mem::size_of::<MibTcpRowOwnerPid>();
            let rows_offset = std::mem::size_of::<u32>();
            for index in 0..count {
                let start = rows_offset.saturating_add(index.saturating_mul(row_size));
                let Some(row_bytes) = start
                    .checked_add(row_size)
                    .and_then(|end| bytes.get(start..end))
                else {
                    break;
                };
                let row: MibTcpRowOwnerPid =
                    unsafe { std::ptr::read_unaligned(row_bytes.as_ptr().cast()) };
                let local_port = u16::from_be((row.local_port & 0xffff) as u16);
                let loopback_or_any =
                    row.local_addr == u32::from_ne_bytes([127, 0, 0, 1]) || row.local_addr == 0;
                if local_port == port && loopback_or_any {
                    return Some(row.owning_pid);
                }
            }
            return None;
        }
        None
    }

    pub fn legacy_shell_active() -> bool {
        let name = wide(LEGACY_SHELL_MUTEX);
        unsafe {
            let mutex = OpenMutexW(SYNCHRONIZE, 0, name.as_ptr());
            if mutex.is_null() {
                false
            } else {
                CloseHandle(mutex);
                true
            }
        }
    }
}

#[cfg(not(target_os = "windows"))]
mod platform {
    use super::*;

    #[derive(Debug)]
    pub struct ControlPlaneGuard {
        _private: (),
    }

    pub fn acquire_in(
        _namespace: &str,
        _home: &Path,
    ) -> Result<ControlPlaneGuard, ControlPlaneAcquireError> {
        Ok(ControlPlaneGuard { _private: () })
    }

    pub fn probe_in(_namespace: &str) -> Option<ControlPlaneOwner> {
        None
    }

    pub fn process_image_path(_pid: u32) -> Option<String> {
        None
    }

    pub fn loopback_listener_pid(_port: u16) -> Option<u32> {
        None
    }

    pub fn legacy_shell_active() -> bool {
        false
    }
}

pub use platform::ControlPlaneGuard;
pub use platform::{loopback_listener_pid, process_image_path};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlEndpointError {
    InvalidRecord,
    InvalidPort,
    ListenerNotFound,
    ProcessImageUnavailable,
    UntrustedImage,
    PidMismatch { recorded: u32, actual: u32 },
    ExeMismatch,
}

impl std::fmt::Display for ControlEndpointError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidRecord => {
                formatter.write_str("control record is not a contract v1 record")
            }
            Self::InvalidPort => formatter.write_str("control record has no usable port"),
            Self::ListenerNotFound => {
                formatter.write_str("no loopback listener owns the control port")
            }
            Self::ProcessImageUnavailable => {
                formatter.write_str("cannot resolve the listening process image")
            }
            Self::UntrustedImage => {
                formatter.write_str("control endpoint is not owned by the expected Weir supervisor")
            }
            Self::PidMismatch { recorded, actual } => write!(
                formatter,
                "control listener pid {actual} does not match recorded pid {recorded}"
            ),
            Self::ExeMismatch => {
                formatter.write_str("control listener image does not match the recorded executable")
            }
        }
    }
}

fn image_file_name(image_path: &str) -> &str {
    image_path
        .trim()
        .trim_matches('"')
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or("")
}

/// True when the image path names the bundled supervisor binary.
pub fn is_weir_core_image(image_path: &str) -> bool {
    image_file_name(image_path).eq_ignore_ascii_case(crate::CORE_EXE_NAME)
}

fn paths_equivalent(left: &str, right: &str) -> bool {
    if crate::autostart::same_exe_path(left, right) {
        return true;
    }
    let left = left.trim().trim_matches('"');
    let right = right.trim().trim_matches('"');
    if left.is_empty() || right.is_empty() {
        return false;
    }
    match (std::fs::canonicalize(left), std::fs::canonicalize(right)) {
        (Ok(left), Ok(right)) => {
            crate::autostart::same_exe_path(&left.to_string_lossy(), &right.to_string_lossy())
        }
        _ => false,
    }
}

/// Pure same-origin check for a control endpoint before a client sends the
/// plaintext UI token. A new record must match both the recorded PID and
/// executable path; a legacy record (no PID/path) is accepted only when the
/// listening image matches the expected supervisor binary on this machine.
pub fn validate_control_owner(
    recorded_pid: u32,
    recorded_exe: &str,
    expected_exe: Option<&str>,
    listener_pid: Option<u32>,
    listener_image: Option<&str>,
) -> Result<(), ControlEndpointError> {
    let listener_pid = listener_pid.ok_or(ControlEndpointError::ListenerNotFound)?;
    let listener_image = listener_image
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or(ControlEndpointError::ProcessImageUnavailable)?;
    let recorded_exe = recorded_exe.trim();
    let expected = expected_exe
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let legacy = recorded_pid == 0 && recorded_exe.is_empty();
    if !legacy && (recorded_pid == 0 || recorded_exe.is_empty()) {
        return Err(ControlEndpointError::InvalidRecord);
    }
    if let Some(expected) = expected {
        if !paths_equivalent(listener_image, expected) {
            return Err(ControlEndpointError::UntrustedImage);
        }
        if !legacy {
            if recorded_pid != listener_pid {
                return Err(ControlEndpointError::PidMismatch {
                    recorded: recorded_pid,
                    actual: listener_pid,
                });
            }
            if !paths_equivalent(recorded_exe, expected)
                || !paths_equivalent(listener_image, recorded_exe)
            {
                return Err(ControlEndpointError::ExeMismatch);
            }
        }
        if !is_weir_core_image(listener_image) {
            return Err(ControlEndpointError::UntrustedImage);
        }
        Ok(())
    } else {
        // Without a known supervisor path the record alone cannot prove
        // same-origin ownership, so fail closed rather than trusting metadata
        // that a local process could have written into the control file.
        Err(ControlEndpointError::UntrustedImage)
    }
}

/// Resolve the current owner of the control port and verify its PID/image
/// against the control record before use.
pub fn verify_control_endpoint(
    info: &crate::ControlInfo,
    expected_exe: Option<&str>,
) -> Result<(), ControlEndpointError> {
    if info.contract != crate::CONTRACT_VERSION {
        return Err(ControlEndpointError::InvalidRecord);
    }
    if info.port == 0 {
        return Err(ControlEndpointError::InvalidPort);
    }
    let listener_pid =
        loopback_listener_pid(info.port).ok_or(ControlEndpointError::ListenerNotFound)?;
    let listener_image =
        process_image_path(listener_pid).ok_or(ControlEndpointError::ProcessImageUnavailable)?;
    validate_control_owner(
        info.pid,
        &info.exe_path,
        expected_exe,
        Some(listener_pid),
        Some(&listener_image),
    )
}

pub fn acquire_control_plane(home: &Path) -> Result<ControlPlaneGuard, ControlPlaneAcquireError> {
    platform::acquire_in(DEFAULT_INSTANCE_NAMESPACE, home)
}

pub fn acquire_control_plane_in(
    namespace: &str,
    home: &Path,
) -> Result<ControlPlaneGuard, ControlPlaneAcquireError> {
    platform::acquire_in(namespace, home)
}

pub fn probe_control_plane_owner() -> Option<ControlPlaneOwner> {
    platform::probe_in(DEFAULT_INSTANCE_NAMESPACE)
}

pub fn probe_control_plane_owner_in(namespace: &str) -> Option<ControlPlaneOwner> {
    platform::probe_in(namespace)
}

pub fn legacy_shell_instance_active() -> bool {
    platform::legacy_shell_active()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    use crate::RUNTIME_DIR_NAME;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "weir-instance-{tag}-{}-{}",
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
    fn shell_names_are_stable_and_directory_scoped() {
        let root = Path::new(r"C:\Apps\Weir");
        let other = Path::new(r"C:\Portable\Weir");
        assert_eq!(
            shell_pipe_path(root),
            format!(r"\\.\pipe\weir-shell-v2-{}", home_fingerprint(root))
        );
        assert_ne!(home_fingerprint(root), home_fingerprint(other));
        assert_ne!(shell_instance_name(root), shell_instance_name(other));
        assert!(shell_pipe_path(root).starts_with(r"\\.\pipe\weir-shell-v2-"));
        assert!(!shell_pipe_path(root).contains("weir-shell-v1"));
    }

    #[test]
    fn summon_before_window_ready_sets_pending_show_on_ready() {
        assert_eq!(
            evaluate_shell_summon(0, 1, false),
            (1, ShellSummonDecision::DeferPendingShow)
        );
        assert_eq!(
            evaluate_shell_summon(1, 1, false),
            (1, ShellSummonDecision::Ignore)
        );
        assert_eq!(
            evaluate_shell_summon(1, 2, true),
            (2, ShellSummonDecision::ShowNow)
        );
        let mut gate = MainWindowGate::new();
        assert_eq!(
            gate.note_summon(1, false),
            ShellSummonDecision::DeferPendingShow
        );
        assert!(gate.pending_show_on_ready());
        assert!(!gate.take_show_on_ready(false, 1120.0, 740.0));
        assert!(!gate.take_show_on_ready(true, 799.0, 640.0));
        assert!(gate.pending_show_on_ready());
        assert!(gate.take_show_on_ready(true, 1120.0, 740.0));
        assert!(!gate.pending_show_on_ready());
        gate.mark_presented();
        assert!(gate.is_presented());
        assert_eq!(gate.note_summon(2, true), ShellSummonDecision::ShowNow);
        assert_eq!(gate.note_summon(2, true), ShellSummonDecision::Ignore);
    }

    #[test]
    fn collapsed_window_size_recovers_to_last_valid_or_minimum() {
        assert!(main_window_size_valid(800.0, 640.0));
        assert!(main_window_size_valid(1120.0, 740.0));
        assert!(!main_window_size_valid(799.0, 640.0));
        assert!(!main_window_size_valid(800.0, 639.0));
        assert!(!main_window_size_valid(0.0, 0.0));
        assert!(!main_window_size_valid(f32::NAN, 740.0));
        assert!(!main_window_size_valid(1120.0, f32::INFINITY));
        assert_eq!(recover_main_window_size(1120.0, 740.0, None), None);
        assert_eq!(
            recover_main_window_size(320.0, 240.0, Some((1000.0, 700.0))),
            Some((1000.0, 700.0))
        );
        assert_eq!(
            recover_main_window_size(0.0, 0.0, None),
            Some((MAIN_WINDOW_DEFAULT_WIDTH, MAIN_WINDOW_DEFAULT_HEIGHT))
        );
        assert_eq!(
            recover_main_window_size(320.0, 240.0, Some((200.0, 100.0))),
            Some((MAIN_WINDOW_DEFAULT_WIDTH, MAIN_WINDOW_DEFAULT_HEIGHT))
        );
    }

    #[test]
    fn portable_runtime_marker_is_resolved_and_contained() {
        let root = temp_dir("portable");
        std::fs::write(root.join(crate::PORTABLE_MARKER), "weir-portable-v1").unwrap();
        std::fs::create_dir_all(root.join("bin")).unwrap();
        let ui = root.join("Weir.exe");
        let cli = root.join("bin").join("weir.exe");
        let daily = temp_dir("daily");
        assert_eq!(
            crate::resolve_home_from(Some(&ui), daily.to_str()),
            root.join(RUNTIME_DIR_NAME),
            "portable marker must override an inherited WEIR_HOME"
        );
        assert_eq!(
            crate::resolve_home_from(Some(&cli), None),
            root.join(RUNTIME_DIR_NAME)
        );
        let plain = temp_dir("plain");
        let plain_exe = plain.join("Weir.exe");
        assert_eq!(
            crate::resolve_home_from(Some(&plain_exe), daily.to_str()),
            daily.to_path_buf(),
            "unmarked layouts keep the explicit environment override"
        );
        assert_eq!(
            crate::resolve_home_from(Some(&plain_exe), None),
            plain.join(RUNTIME_DIR_NAME)
        );
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&daily);
        let _ = std::fs::remove_dir_all(&plain);
    }

    #[test]
    fn control_plane_guard_blocks_cross_directory_owner_until_released() {
        let namespace = format!(
            "weir-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        );
        let daily = temp_dir("daily-guard");
        let portable = temp_dir("portable-guard");
        let guard = acquire_control_plane_in(&namespace, &daily).expect("first owner");
        let owner = probe_control_plane_owner_in(&namespace).expect("owner mapping");
        assert_eq!(owner.pid, std::process::id());
        assert!(is_same_home(&daily, &owner.home));
        assert!(matches!(
            acquire_control_plane_in(&namespace, &daily),
            Err(ControlPlaneAcquireError::SameHome)
        ));
        match acquire_control_plane_in(&namespace, &portable) {
            Err(ControlPlaneAcquireError::OtherHome(Some(current))) => {
                assert!(is_same_home(&daily, &current.home));
            }
            other => panic!("expected cross-directory block, got {other:?}"),
        }
        drop(guard);
        assert!(probe_control_plane_owner_in(&namespace).is_none());
        let next = acquire_control_plane_in(&namespace, &portable).expect("released lock");
        drop(next);
        let _ = std::fs::remove_dir_all(&daily);
        let _ = std::fs::remove_dir_all(&portable);
    }

    #[test]
    fn concurrent_acquire_and_probe_never_observe_an_incomplete_owner_record() {
        use std::sync::{Arc, Barrier};

        let namespace = format!(
            "weir-race-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        );
        let home = temp_dir("race");
        let barrier = Arc::new(Barrier::new(8));
        let mut threads = Vec::new();
        for _ in 0..8 {
            let namespace = namespace.clone();
            let home = home.clone();
            let barrier = barrier.clone();
            threads.push(std::thread::spawn(move || {
                barrier.wait();
                for _ in 0..30 {
                    if let Some(owner) = probe_control_plane_owner_in(&namespace) {
                        assert!(
                            !owner.home.is_empty() && owner.pid != 0,
                            "probe observed an incomplete owner record"
                        );
                    }
                    match acquire_control_plane_in(&namespace, &home) {
                        Ok(guard) => drop(guard),
                        Err(ControlPlaneAcquireError::SameHome) => {}
                        Err(ControlPlaneAcquireError::OtherHome(Some(owner))) => {
                            assert!(
                                !owner.home.is_empty() && owner.pid != 0,
                                "acquire observed an incomplete owner record"
                            );
                        }
                        Err(ControlPlaneAcquireError::OtherHome(None)) => {
                            panic!("acquire observed a missing owner record after bounded retry")
                        }
                        Err(ControlPlaneAcquireError::Unavailable(reason)) => {
                            panic!("unexpected unavailable error: {reason}")
                        }
                    }
                    std::thread::yield_now();
                }
            }));
        }
        for thread in threads {
            thread.join().expect("race thread");
        }
        assert!(probe_control_plane_owner_in(&namespace).is_none());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn control_owner_validation_requires_matching_pid_image_and_expected_supervisor() {
        let expected = r"C:\Apps\Weir\bin\weir.exe";
        let image = r"c:/apps/weir/bin/WEIR.EXE";

        assert_eq!(
            validate_control_owner(
                4242,
                r"\\?\C:\Apps\Weir\bin\weir.exe",
                Some(expected),
                Some(4242),
                Some(image)
            ),
            Ok(())
        );
        // A legacy record without PID/image metadata is accepted only when the
        // listener is the expected supervisor binary.
        assert_eq!(
            validate_control_owner(0, "", Some(expected), Some(4242), Some(image)),
            Ok(())
        );
        assert_eq!(
            validate_control_owner(
                0,
                "",
                Some(expected),
                Some(4242),
                Some(r"C:\Program Files\Evil\server.exe")
            ),
            Err(ControlEndpointError::UntrustedImage)
        );
        assert_eq!(
            validate_control_owner(4242, expected, Some(expected), Some(9), Some(image)),
            Err(ControlEndpointError::PidMismatch {
                recorded: 4242,
                actual: 9
            })
        );
        assert_eq!(
            validate_control_owner(4242, expected, Some(expected), Some(4242), None),
            Err(ControlEndpointError::ProcessImageUnavailable)
        );
        assert_eq!(
            validate_control_owner(4242, expected, Some(expected), None, Some(image)),
            Err(ControlEndpointError::ListenerNotFound)
        );
        assert_eq!(
            validate_control_owner(
                4242,
                r"C:\Other\weir.exe",
                Some(expected),
                Some(4242),
                Some(r"C:\Other\weir.exe")
            ),
            Err(ControlEndpointError::UntrustedImage)
        );
        // A partial record (PID but no path, or vice versa) is rejected.
        assert_eq!(
            validate_control_owner(4242, "", Some(expected), Some(4242), Some(image)),
            Err(ControlEndpointError::InvalidRecord)
        );
        assert_eq!(
            validate_control_owner(0, expected, Some(expected), Some(4242), Some(image)),
            Err(ControlEndpointError::InvalidRecord)
        );
        // Without an expected path the check fails closed even for a
        // self-consistent record naming a Weir core image.
        assert!(matches!(
            validate_control_owner(0, "", None, Some(4242), Some(image)),
            Err(ControlEndpointError::UntrustedImage)
        ));
        assert!(matches!(
            validate_control_owner(
                4242,
                r"C:\Apps\Weir\bin\weir.exe",
                None,
                Some(4242),
                Some(image)
            ),
            Err(ControlEndpointError::UntrustedImage)
        ));
        assert!(matches!(
            validate_control_owner(
                4242,
                r"C:\Other\weir.exe",
                None,
                Some(4242),
                Some(r"C:\Other\weir.exe")
            ),
            Err(ControlEndpointError::UntrustedImage)
        ));
        assert!(is_weir_core_image(image));
        assert!(is_weir_core_image(r"C:\Apps\Weir\bin\weir.exe"));
        assert!(!is_weir_core_image(r"C:\Program Files\Evil\python.exe"));
        assert!(!is_weir_core_image(""));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn process_image_and_loopback_listener_owner_resolve_current_test_process() {
        let image = process_image_path(std::process::id()).expect("current process image");
        assert!(!image.trim().is_empty());
        assert!(process_image_path(u32::MAX).is_none());
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind loopback");
        let port = listener.local_addr().expect("addr").port();
        assert_eq!(loopback_listener_pid(port), Some(std::process::id()));
        drop(listener);
        assert!(loopback_listener_pid(0).is_none());
    }
}
