//! Per-user process ownership guards shared by the shell and the supervisor.
//! Same-directory launches reuse the existing shell; a different-directory
//! launch must never take over the session-wide network/proxy/TUN control plane.

use std::path::Path;

pub const DEFAULT_INSTANCE_NAMESPACE: &str = "weir-v2";
pub const LEGACY_SHELL_MUTEX: &str = "weir-shell-single-instance-v1";
const OWNER_MAP_SIZE: usize = 1024;
const OWNER_HEADER: usize = 16;
const OWNER_MAGIC: &[u8; 8] = b"WEIROW02";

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

    use super::*;

    type Handle = *mut c_void;
    const ERROR_ALREADY_EXISTS: u32 = 183;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const PAGE_READWRITE: u32 = 0x04;
    const FILE_MAP_READ: u32 = 0x0004;
    const FILE_MAP_WRITE: u32 = 0x0002;
    const INVALID_HANDLE_VALUE: Handle = (-1isize) as Handle;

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
            std::ptr::write_bytes(ptr, 0, OWNER_MAP_SIZE);
            std::ptr::copy_nonoverlapping(OWNER_MAGIC.as_ptr(), ptr, OWNER_MAGIC.len());
            let pid = GetCurrentProcessId().to_le_bytes();
            std::ptr::copy_nonoverlapping(pid.as_ptr(), ptr.add(8), 4);
            let len_bytes = (len as u32).to_le_bytes();
            std::ptr::copy_nonoverlapping(len_bytes.as_ptr(), ptr.add(12), 4);
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr.add(OWNER_HEADER), len);
        }
    }

    unsafe fn read_owner_view(view: *const c_void) -> Option<ControlPlaneOwner> {
        let bytes = unsafe { std::slice::from_raw_parts(view as *const u8, OWNER_MAP_SIZE) };
        if &bytes[..8] != OWNER_MAGIC {
            return None;
        }
        let pid = u32::from_le_bytes(bytes[8..12].try_into().ok()?);
        let len = u32::from_le_bytes(bytes[12..16].try_into().ok()?) as usize;
        if len > OWNER_MAP_SIZE - OWNER_HEADER {
            return None;
        }
        let home = std::str::from_utf8(&bytes[OWNER_HEADER..OWNER_HEADER + len])
            .ok()?
            .to_string();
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

    pub fn acquire_in(
        namespace: &str,
        home: &Path,
    ) -> Result<ControlPlaneGuard, ControlPlaneAcquireError> {
        let mutex_name = wide(&control_mutex_name(namespace));
        unsafe {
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
                let owner = read_owner_mapping(namespace);
                if owner
                    .as_ref()
                    .is_some_and(|current| is_same_home(home, &current.home))
                {
                    return Err(ControlPlaneAcquireError::SameHome);
                }
                return Err(ControlPlaneAcquireError::OtherHome(owner));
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
            Ok(ControlPlaneGuard {
                mutex,
                mapping,
                view,
            })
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
        Some(read_owner_mapping(namespace).unwrap_or(ControlPlaneOwner {
            home: String::new(),
            pid: 0,
        }))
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

    pub fn legacy_shell_active() -> bool {
        false
    }
}

pub use platform::ControlPlaneGuard;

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
}
