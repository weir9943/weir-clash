//! Cooperative exclusion between Service supervision and local Sidecar execution.
use anyhow::{Context as _, Result, bail};
#[cfg(unix)]
use std::fs::OpenOptions;
use std::{
    fs::File,
    path::{Path, PathBuf},
};

#[derive(Debug)]
pub struct CoreExecutionGuard {
    #[cfg(unix)]
    _file: File,
    #[cfg(windows)]
    _reservation: windows_lock::Reservation,
}

#[cfg(unix)]
impl Drop for CoreExecutionGuard {
    fn drop(&mut self) {
        // fork can briefly inherit this open file description before exec closes it.
        let _ = self._file.unlock();
    }
}

impl CoreExecutionGuard {
    pub fn acquire() -> Result<Self> {
        #[cfg(unix)]
        return Self::acquire_at(&coordination_path()?);
        #[cfg(windows)]
        {
            Self::acquire_windows_at(
                windows_lock::NAME,
                &coordination_path()?,
                windows_fallback::require_no_registered_services,
                || windows_fallback::require_no_core_process(false),
            )
        }
    }

    #[cfg(windows)]
    fn acquire_windows_at(
        name: &str,
        path: &Path,
        require_services_absent: impl FnOnce() -> Result<()>,
        require_cores_absent: impl FnOnce() -> Result<()>,
    ) -> Result<Self> {
        let reservation = windows_lock::Reservation::try_acquire(name, path)?
            .context("another Service or Sidecar owns core execution")?;
        if !reservation.has_legacy_lock() {
            require_services_absent()?;
        }
        require_cores_absent()?;
        Ok(Self {
            _reservation: reservation,
        })
    }

    #[cfg(any(unix, test))]
    fn acquire_at(path: &Path) -> Result<Self> {
        #[cfg(windows)]
        {
            Self::acquire_windows_at(&test_coordination_name(path), path, || Ok(()), || Ok(()))
        }
        #[cfg(unix)]
        {
            let file = open_coordination_file(path)?;
            match file.try_lock() {
                Ok(()) => Ok(Self { _file: file }),
                Err(std::fs::TryLockError::WouldBlock) => {
                    bail!("another Service or Sidecar owns core execution")
                }
                Err(std::fs::TryLockError::Error(error)) => {
                    Err(error).context("could not reserve core execution")
                }
            }
        }
    }

    /// Keep the reservation until the OS confirms exit, even if killing or event delivery fails.
    pub fn release_after_exit(
        self,
        pid: u32,
        mut terminated: tokio::sync::oneshot::Receiver<()>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut events_open = true;
            while !process_has_exited(pid) {
                tokio::select! {
                    result = &mut terminated, if events_open => {
                        if result.is_ok() { break; }
                        events_open = false;
                    }
                    _ = tokio::time::sleep(std::time::Duration::from_millis(50)) => {}
                }
            }
            drop(self);
        })
    }

    pub fn is_held() -> Result<bool> {
        #[cfg(windows)]
        {
            Ok(
                windows_lock::Reservation::try_acquire(windows_lock::NAME, &coordination_path()?)?
                    .is_none(),
            )
        }
        #[cfg(unix)]
        {
            let file = open_coordination_file(&coordination_path()?)?;
            match file.try_lock() {
                Ok(()) => {
                    file.unlock()?;
                    Ok(false)
                }
                Err(std::fs::TryLockError::WouldBlock) => Ok(true),
                Err(std::fs::TryLockError::Error(error)) => Err(error.into()),
            }
        }
    }
}

#[cfg(all(windows, test))]
fn test_coordination_name(path: &Path) -> String {
    use sha2::{Digest as _, Sha256};
    let digest: String = Sha256::digest(path.as_os_str().as_encoded_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!(r"Global\clash-verge-execution-test-{digest}")
}

#[cfg(unix)]
fn process_has_exited(pid: u32) -> bool {
    (unsafe { platform_lib::kill(pid as i32, 0) }) == -1
        && std::io::Error::last_os_error().raw_os_error() == Some(platform_lib::ESRCH)
}

#[cfg(windows)]
fn process_has_exited(pid: u32) -> bool {
    use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
    use windows_sys::Win32::{
        Foundation::{ERROR_INVALID_PARAMETER, WAIT_OBJECT_0},
        System::Threading::{OpenProcess, SYNCHRONIZATION_SYNCHRONIZE, WaitForSingleObject},
    };
    let raw = unsafe { OpenProcess(SYNCHRONIZATION_SYNCHRONIZE, 0, pid) };
    if raw.is_null() {
        return std::io::Error::last_os_error().raw_os_error()
            == Some(ERROR_INVALID_PARAMETER as i32);
    }
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
    (unsafe { WaitForSingleObject(handle.as_raw_handle(), 0) }) == WAIT_OBJECT_0
}

fn coordination_path() -> Result<PathBuf> {
    #[cfg(unix)]
    let root = PathBuf::from("/tmp");
    #[cfg(windows)]
    let root = coordination_root()?;
    // Core execution is exclusive system-wide between the Service and any Sidecar.
    #[cfg(feature = "test")]
    let name = "weir-tun-service.core-execution-test.lock";
    #[cfg(not(feature = "test"))]
    let name = "weir-tun-service.core-execution.lock";
    Ok(root.join(name))
}

#[cfg(windows)]
fn coordination_base_dir() -> Result<PathBuf> {
    #[cfg(any(test, feature = "test"))]
    {
        Ok(std::env::temp_dir())
    }
    #[cfg(not(any(test, feature = "test")))]
    {
        program_data_directory()
    }
}

/// The execution coordination lock lives in a dedicated protected directory
/// outside the service's mutable state directory, so legacy repair can still
/// reserve execution while the old state directory is being quarantined.
#[cfg(windows)]
fn coordination_root() -> Result<PathBuf> {
    #[cfg(any(test, feature = "test"))]
    let root = coordination_base_dir()?.join(format!(
        "weir-tun-service-coordination-test-{}",
        std::process::id()
    ));
    #[cfg(not(any(test, feature = "test")))]
    let root = coordination_base_dir()?.join("Weir").join("tun-service");
    anyhow::ensure!(
        root.is_absolute(),
        "core execution coordination directory is not absolute: {root:?}"
    );
    Ok(root)
}

#[cfg(all(windows, not(any(test, feature = "test"))))]
fn program_data_directory() -> Result<PathBuf> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt as _;
    use windows_sys::Win32::{
        System::Com::CoTaskMemFree,
        UI::Shell::{FOLDERID_ProgramData, SHGetKnownFolderPath},
    };
    let mut raw = std::ptr::null_mut();
    let status =
        unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramData, 0, std::ptr::null_mut(), &mut raw) };
    if status < 0 || raw.is_null() {
        if !raw.is_null() {
            unsafe { CoTaskMemFree(raw.cast()) };
        }
        bail!(
            "failed to resolve ProgramData: SHGetKnownFolderPath returned HRESULT 0x{:08X}",
            status as u32
        );
    }
    let mut length = 0usize;
    unsafe {
        while *raw.add(length) != 0 {
            length += 1;
        }
    }
    let path = PathBuf::from(OsString::from_wide(unsafe {
        std::slice::from_raw_parts(raw, length)
    }));
    unsafe { CoTaskMemFree(raw.cast()) };
    anyhow::ensure!(
        path.is_absolute(),
        "resolved ProgramData path is not absolute: {path:?}"
    );
    Ok(path)
}

#[cfg(windows)]
fn current_user_sid_string() -> Result<String> {
    use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{
            Authorization::ConvertSidToStringSidW, GetTokenInformation, TOKEN_QUERY, TOKEN_USER,
            TokenUser,
        },
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };
    let mut raw_token = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) } == 0 {
        return Err(std::io::Error::last_os_error())
            .context("failed to open the current process token");
    }
    let token = unsafe { OwnedHandle::from_raw_handle(raw_token) };
    let mut required = 0u32;
    unsafe {
        let _ = GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            std::ptr::null_mut(),
            0,
            &mut required,
        );
    }
    anyhow::ensure!(required != 0, "failed to size the current user SID buffer");
    let mut buffer = vec![0usize; (required as usize).div_ceil(std::mem::size_of::<usize>())];
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            required,
            &mut required,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error()).context("failed to read the current user SID");
    }
    let sid = unsafe { (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut raw = std::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut raw) } == 0 || raw.is_null() {
        return Err(std::io::Error::last_os_error())
            .context("failed to format the current user SID");
    }
    let mut length = 0usize;
    unsafe {
        while *raw.add(length) != 0 {
            length += 1;
        }
    }
    let text = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(raw, length) });
    unsafe { LocalFree(raw.cast()) };
    Ok(text)
}

#[cfg(windows)]
fn sid_to_string(sid: *mut std::ffi::c_void) -> Option<String> {
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{Authorization::ConvertSidToStringSidW, IsValidSid},
    };
    if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
        return None;
    }
    let mut raw = std::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut raw) } == 0 || raw.is_null() {
        return None;
    }
    let mut length = 0usize;
    unsafe {
        while *raw.add(length) != 0 {
            length += 1;
        }
    }
    let text = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(raw, length) });
    unsafe { LocalFree(raw.cast()) };
    Some(text)
}

/// Only SYSTEM and Builtin Administrators may own or be granted access by the
/// coordination objects. Test builds additionally accept the current user's
/// owner-rights descriptor so unit tests can run without elevation.
#[cfg(windows)]
fn sid_is_trusted_for_coordination(
    sid: *mut std::ffi::c_void,
    allow_test_owner_or_rights: bool,
) -> bool {
    use windows_sys::Win32::Security::{
        IsValidSid, IsWellKnownSid, WinBuiltinAdministratorsSid, WinCreatorOwnerRightsSid,
        WinLocalSystemSid,
    };
    if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
        return false;
    }
    if unsafe { IsWellKnownSid(sid, WinLocalSystemSid) } != 0
        || unsafe { IsWellKnownSid(sid, WinBuiltinAdministratorsSid) } != 0
    {
        return true;
    }
    if !allow_test_owner_or_rights {
        return false;
    }
    if unsafe { IsWellKnownSid(sid, WinCreatorOwnerRightsSid) } != 0 {
        return true;
    }
    match (sid_to_string(sid), current_user_sid_string().ok()) {
        (Some(candidate), Some(current)) => candidate.eq_ignore_ascii_case(&current),
        _ => false,
    }
}

#[cfg(all(windows, any(test, feature = "test")))]
fn coordination_sddl(directory: bool) -> Result<String> {
    let flags = if directory { "OICI" } else { "" };
    Ok(format!(
        "D:P(A;{flags};FA;;;OW)(A;{flags};FA;;;SY)(A;{flags};FA;;;BA)"
    ))
}

#[cfg(all(windows, not(any(test, feature = "test"))))]
fn coordination_sddl(directory: bool) -> Result<String> {
    let owner = if current_user_sid_string()?.eq_ignore_ascii_case("S-1-5-18") {
        "O:SY"
    } else {
        "O:BA"
    };
    let aces = if directory {
        "(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
    } else {
        "(A;;FA;;;SY)(A;;FA;;;BA)"
    };
    Ok(format!("{owner}D:P{aces}"))
}

#[cfg(windows)]
struct LocalSecurityDescriptor(*mut std::ffi::c_void);

#[cfg(windows)]
impl Drop for LocalSecurityDescriptor {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { windows_sys::Win32::Foundation::LocalFree(self.0) };
        }
    }
}

#[cfg(windows)]
impl LocalSecurityDescriptor {
    fn from_sddl(sddl: &str) -> Result<Self> {
        use windows_sys::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };
        let wide: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
        let mut descriptor = std::ptr::null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                std::ptr::null_mut(),
            )
        } == 0
            || descriptor.is_null()
        {
            return Err(std::io::Error::last_os_error())
                .context("could not build coordination security descriptor");
        }
        Ok(Self(descriptor))
    }
}

#[cfg(windows)]
fn create_coordination_directory(path: &Path) -> Result<()> {
    use std::os::windows::ffi::OsStrExt as _;
    use windows_sys::Win32::{
        Foundation::ERROR_ALREADY_EXISTS, Security::SECURITY_ATTRIBUTES,
        Storage::FileSystem::CreateDirectoryW,
    };
    let sddl = coordination_sddl(true)?;
    let descriptor = LocalSecurityDescriptor::from_sddl(&sddl)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    if unsafe { CreateDirectoryW(wide.as_ptr(), &attributes) } == 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_ALREADY_EXISTS as i32) {
            return Err(error).with_context(|| {
                format!("failed to create protected coordination directory {path:?}")
            });
        }
    }
    Ok(())
}

#[cfg(windows)]
fn validate_coordination_directory(path: &Path) -> Result<()> {
    use std::os::windows::{
        ffi::OsStrExt as _,
        io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle},
    };
    use windows_sys::Win32::{
        Foundation::INVALID_HANDLE_VALUE,
        Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_DISK,
            GetFileInformationByHandle, GetFileType, OPEN_EXISTING, READ_CONTROL,
        },
    };
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("could not open coordination directory {path:?}"));
    }
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(handle.as_raw_handle(), &mut information) } == 0
        || information.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
        || information.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || unsafe { GetFileType(handle.as_raw_handle()) } != FILE_TYPE_DISK
    {
        bail!("coordination directory {path:?} is not an ordinary directory");
    }
    validate_coordination_security(
        handle.as_raw_handle(),
        &format!("coordination directory {path:?}"),
    )
}

#[cfg(windows)]
fn validate_coordination_security(handle: *mut std::ffi::c_void, label: &str) -> Result<()> {
    use std::ffi::c_void;
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
        Security::{
            ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, GetAce,
            GetSecurityDescriptorControl, IsValidAcl, IsValidSid, OWNER_SECURITY_INFORMATION,
            PSECURITY_DESCRIPTOR, PSID,
        },
    };
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const ACCESS_DENIED_ACE_TYPE: u8 = 1;
    const INHERIT_ONLY_ACE_FLAG: u8 = 0x08;
    const SE_DACL_PRESENT: u16 = 0x0004;
    const SE_DACL_PROTECTED: u16 = 0x1000;

    let allow_test_owner_or_rights = cfg!(any(test, feature = "test"));
    let mut owner: PSID = std::ptr::null_mut();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 || descriptor.is_null() || owner.is_null() {
        if !descriptor.is_null() {
            unsafe { LocalFree(descriptor) };
        }
        bail!("failed to inspect {label} security descriptor: Windows error {status}");
    }
    let outcome = (|| -> Result<()> {
        if !sid_is_trusted_for_coordination(owner, allow_test_owner_or_rights) {
            bail!("{label} is owned by an account other than SYSTEM or Administrators");
        }
        if dacl.is_null() || unsafe { IsValidAcl(dacl) } == 0 {
            bail!("{label} has no valid DACL");
        }
        let mut control = 0u16;
        let mut revision = 0u32;
        if unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) } == 0
            || control & SE_DACL_PROTECTED == 0
            || control & SE_DACL_PRESENT == 0
        {
            bail!("{label} does not have a protected DACL");
        }
        let ace_count = unsafe { (*dacl).AceCount } as u32;
        for index in 0..ace_count {
            let mut ace: *mut c_void = std::ptr::null_mut();
            if unsafe { GetAce(dacl, index, &mut ace) } == 0 || ace.is_null() {
                bail!("{label} has an unreadable DACL");
            }
            let header = unsafe { &*ace.cast::<ACE_HEADER>() };
            if header.AceFlags & INHERIT_ONLY_ACE_FLAG != 0 {
                continue;
            }
            match header.AceType {
                ACCESS_DENIED_ACE_TYPE => continue,
                ACCESS_ALLOWED_ACE_TYPE => {
                    let ace_size = usize::from(header.AceSize);
                    let sid_offset = std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart);
                    if ace_size < sid_offset + 8 {
                        bail!("{label} DACL contains a truncated ACE");
                    }
                    let allowed = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
                    let sid: PSID = std::ptr::addr_of!(allowed.SidStart).cast_mut().cast();
                    let sub_authorities = usize::from(unsafe { *sid.cast::<u8>().add(1) });
                    let required = 8usize
                        .checked_add(
                            4usize
                                .checked_mul(sub_authorities)
                                .ok_or_else(|| anyhow::anyhow!("{label} DACL SID is too large"))?,
                        )
                        .ok_or_else(|| anyhow::anyhow!("{label} DACL SID is too large"))?;
                    if ace_size - sid_offset < required || unsafe { IsValidSid(sid) } == 0 {
                        bail!("{label} DACL contains an invalid SID");
                    }
                    if !sid_is_trusted_for_coordination(sid, allow_test_owner_or_rights) {
                        bail!("{label} DACL grants access to an untrusted principal");
                    }
                }
                _ => bail!("{label} DACL carries an ACE type that cannot be verified"),
            }
        }
        Ok(())
    })();
    unsafe { LocalFree(descriptor) };
    outcome
}

#[cfg(windows)]
fn ensure_coordination_root(root: &Path) -> Result<()> {
    let base = coordination_base_dir()?;
    let relative = root.strip_prefix(&base).map_err(|_| {
        anyhow::anyhow!("coordination directory {root:?} is outside its base {base:?}")
    })?;
    let mut current = base;
    for component in relative.components() {
        let std::path::Component::Normal(name) = component else {
            bail!("coordination directory contains an unsupported component: {root:?}");
        };
        current.push(name);
        match std::fs::symlink_metadata(&current) {
            Ok(_) => validate_coordination_directory(&current)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                create_coordination_directory(&current).with_context(|| {
                    format!("failed to prepare protected coordination directory {current:?}")
                })?;
                validate_coordination_directory(&current)?;
            }
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("failed to inspect coordination directory {current:?}")
                });
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn open_coordination_file(path: &Path) -> Result<File> {
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    match OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o444)
        .open(path)
    {
        Ok(file) => {
            file.set_permissions(std::fs::Permissions::from_mode(0o444))?;
            Ok(file)
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(platform_lib::O_NOFOLLOW | platform_lib::O_NONBLOCK)
                .open(path)?;
            anyhow::ensure!(
                file.metadata()?.is_file(),
                "coordination entry is not a regular file"
            );
            Ok(file)
        }
        Err(error) => Err(error.into()),
    }
}

#[cfg(windows)]
fn open_coordination_file(path: &Path) -> Result<File> {
    use std::os::windows::{
        ffi::OsStrExt as _,
        io::{AsRawHandle as _, FromRawHandle as _},
    };
    use windows_sys::Win32::{
        Foundation::{
            ERROR_ALREADY_EXISTS, GetLastError, INVALID_HANDLE_VALUE, LocalFree, SetLastError,
        },
        Security::{
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
            },
            SECURITY_ATTRIBUTES,
        },
        Storage::FileSystem::{
            CreateFileW, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE,
            OPEN_ALWAYS,
        },
    };
    let parent = path
        .parent()
        .context("coordination lock path has no parent")?;
    if let Ok(root) = coordination_root()
        && root == parent
    {
        ensure_coordination_root(&root)?;
    }
    validate_coordination_directory(parent)?;
    let sddl = coordination_sddl(false)?;
    let mut wide_sddl: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
    let mut descriptor: *mut std::ffi::c_void = std::ptr::null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide_sddl.as_mut_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    } == 0
        || descriptor.is_null()
    {
        return Err(std::io::Error::last_os_error())
            .context("could not create coordination lock permissions");
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    unsafe { SetLastError(0) };
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0x80000000,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &attributes,
            OPEN_ALWAYS,
            FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    let error = std::io::Error::last_os_error();
    let already_existed = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
    unsafe {
        LocalFree(descriptor);
    }
    if handle == INVALID_HANDLE_VALUE {
        return Err(error).with_context(|| {
            format!("could not open or create legacy core execution lock {path:?}")
        });
    }
    let file = unsafe { File::from_raw_handle(handle) };
    anyhow::ensure!(
        file.metadata()?.is_file() && !std::fs::symlink_metadata(path)?.file_type().is_symlink(),
        "coordination entry is not a regular file"
    );
    validate_coordination_security(
        file.as_raw_handle(),
        &format!("core execution lock {path:?}"),
    )?;
    if already_existed {
        validate_coordination_security(
            file.as_raw_handle(),
            &format!("existing core execution lock {path:?}"),
        )?;
    }
    Ok(file)
}

#[cfg(windows)]
pub(super) fn coordination_entry_unavailable(error: &anyhow::Error, path: &Path) -> bool {
    let permission_or_missing = error.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| {
                matches!(
                    io.kind(),
                    std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::NotFound
                )
            })
    });
    permission_or_missing
        && matches!(
            std::fs::symlink_metadata(path),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::NotFound
                )
        )
}

#[cfg(feature = "client")]
pub async fn check_sidecar_available() -> Result<()> {
    // GUI lifecycle requests can retry for minutes; occupancy checks need their own deadline.
    let inspection = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        crate::inspect_installation(&[]),
    )
    .await;
    let ipc_failed = match inspection {
        Ok(Ok(status)) => {
            anyhow::ensure!(
                status.protocol.supports_client(
                    crate::ProtocolVersion::current(),
                    crate::MIN_REQUIRED_SERVICE_REVISION
                ),
                "service upgrade is required before Sidecar handoff"
            );
            anyhow::ensure!(
                !status.core_busy,
                "the service has an active or recovering core session"
            );
            false
        }
        Ok(Err(_)) | Err(_) => true,
    };
    tokio::task::spawn_blocking(move || -> Result<()> {
        #[cfg(windows)]
        {
            if ipc_failed {
                windows_fallback::require_stopped_service()?;
            }
            windows_fallback::require_no_core_process(false)?;
        }
        #[cfg(unix)]
        {
            let mut command = std::process::Command::new("ps");
            command.args(["-axo", "comm="]);
            let output = command
                .output()
                .context("could not inspect remaining cores")?;
            anyhow::ensure!(output.status.success(), "could not inspect remaining cores");
            require_no_unix_core_processes(&String::from_utf8_lossy(&output.stdout), ipc_failed)?;
        }
        Ok(())
    })
    .await
    .context("core process inspection failed")?
}

#[cfg(all(unix, feature = "client"))]
fn require_no_unix_core_processes(processes: &str, include_service: bool) -> Result<()> {
    // A residual helper outranks a core so the refusal stays repairable in any ps order.
    let mut remaining_core = None;
    for process in processes.lines() {
        let executable = Path::new(process.trim());
        let name = executable
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        if ["weir-mihomo", "weir-mihomo-alpha", "weir-mihomo-al"].contains(&name) {
            remaining_core.get_or_insert(name);
        }
        if include_service && ["weir-tun-service", "clash-verge-ser"].contains(&name) {
            return Err(ResidualServiceError {
                process: executable.to_path_buf(),
            }
            .into());
        }
    }
    if let Some(name) = remaining_core {
        bail!("process {name} remains after IPC failure; refusing a second core");
    }
    Ok(())
}

/// A Service helper still runs without answering IPC; only reinstalling the Service replaces it.
#[cfg(feature = "client")]
#[derive(Debug)]
pub struct ResidualServiceError {
    process: PathBuf,
}

#[cfg(feature = "client")]
impl std::fmt::Display for ResidualServiceError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "service process {} is running without IPC; reinstall the service to replace it",
            self.process.display()
        )
    }
}

#[cfg(feature = "client")]
impl std::error::Error for ResidualServiceError {}

#[cfg(feature = "client")]
pub async fn reserve_sidecar() -> Result<CoreExecutionGuard> {
    check_sidecar_available().await?;
    CoreExecutionGuard::acquire()
}

#[cfg(windows)]
#[path = "execution_windows.rs"]
mod windows_fallback;

#[cfg(windows)]
#[path = "execution_windows_lock.rs"]
mod windows_lock;

#[cfg(all(
    windows,
    feature = "client",
    feature = "standalone",
    not(feature = "test")
))]
pub(crate) fn reserve_legacy_install_repair() -> Result<CoreExecutionGuard> {
    anyhow::ensure!(
        unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() } != 0,
        "legacy service directory recovery requires an elevated installer"
    );
    let guard = CoreExecutionGuard::acquire()?;
    windows_fallback::require_stopped_service()
        .context("stop the service before repairing its legacy state directory")?;
    windows_fallback::require_no_core_process(true)
        .context("stop remaining service and core processes before repairing legacy state")?;
    Ok(guard)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(windows)]
    fn set_test_dacl(path: &Path, sddl: &str) {
        use std::os::windows::ffi::OsStrExt as _;
        use windows_sys::Win32::{
            Foundation::LocalFree,
            Security::{
                Authorization::{
                    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
                },
                DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, SetFileSecurityW,
            },
        };
        let sddl: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
        let mut descriptor = std::ptr::null_mut();
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let converted = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(converted, 0);
        let secured = unsafe {
            SetFileSecurityW(
                wide.as_ptr(),
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                descriptor,
            )
        };
        unsafe {
            LocalFree(descriptor);
        }
        assert_ne!(secured, 0);
    }

    #[cfg(windows)]
    const TEST_COORDINATION_DIR_SDDL: &str = "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    #[cfg(windows)]
    const TEST_COORDINATION_FILE_SDDL: &str = "D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)";

    #[cfg(windows)]
    fn test_coordination_dir(tag: &str) -> Result<PathBuf> {
        let root = std::env::temp_dir().join(format!("execution-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir(&root)?;
        set_test_dacl(&root, TEST_COORDINATION_DIR_SDDL);
        Ok(root)
    }

    #[cfg(windows)]
    #[test]
    fn coordination_path_stays_inside_the_protected_coordination_root() -> Result<()> {
        let path = coordination_path()?;
        assert_eq!(
            path.parent().map(Path::to_path_buf),
            Some(coordination_root()?)
        );
        assert_eq!(
            path.file_name().and_then(|name| name.to_str()),
            Some(if cfg!(feature = "test") {
                "weir-tun-service.core-execution-test.lock"
            } else {
                "weir-tun-service.core-execution.lock"
            })
        );
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn unavailable_coordination_entry_only_skips_legacy_lock_when_path_is_inaccessible_or_missing()
    -> Result<()> {
        let root = test_coordination_dir("unavailable-probe")?;
        let path = root.join("core.lock");
        let denied = anyhow::Error::new(std::io::Error::from(
            std::io::ErrorKind::PermissionDenied,
        ))
        .context("could not open coordination directory");
        assert!(coordination_entry_unavailable(&denied, &path));
        assert!(std::fs::write(&path, b"").is_ok());
        assert!(!coordination_entry_unavailable(&denied, &path));
        let other = anyhow::Error::new(std::io::Error::other("unrelated failure"));
        assert!(!coordination_entry_unavailable(&other, &path));
        std::fs::remove_file(&path)?;
        std::fs::remove_dir(&root)?;
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn permissive_coordination_directory_is_rejected() -> Result<()> {
        let root =
            std::env::temp_dir().join(format!("execution-permissive-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir(&root)?;
        set_test_dacl(&root, "D:P(A;;FA;;;WD)(A;;FA;;;SY)(A;;FA;;;BA)");
        let error = open_coordination_file(&root.join("core.lock"))
            .expect_err("permissive directory must be rejected");
        assert!(format!("{error:#}").contains("DACL"), "got {error:#}");
        std::fs::remove_dir(&root)?;
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn permissive_existing_lock_file_is_rejected() -> Result<()> {
        let root = test_coordination_dir("permissive-file")?;
        let path = root.join("core.lock");
        std::fs::write(&path, b"")?;
        set_test_dacl(&path, "D:P(A;;FA;;;WD)(A;;FA;;;SY)(A;;FA;;;BA)");
        let error =
            open_coordination_file(&path).expect_err("permissive lock file DACL must be rejected");
        assert!(format!("{error:#}").contains("DACL"), "got {error:#}");
        std::fs::remove_file(&path)?;
        std::fs::remove_dir(&root)?;
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn missing_legacy_lock_does_not_require_parent_write_access() -> Result<()> {
        let root = test_coordination_dir("readonly-parent")?;
        let path = root.join("core.lock");
        set_test_dacl(
            &root,
            "D:P(D;;0x2;;;WD)(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)",
        );
        let result = (|| -> Result<()> {
            let name = test_coordination_name(&path);
            for service_absent in [false, true] {
                let refused = CoreExecutionGuard::acquire_windows_at(
                    &name,
                    &path,
                    || {
                        assert!(CoreExecutionGuard::acquire_at(&path).is_err());
                        anyhow::ensure!(service_absent, "registered stopped service");
                        Ok(())
                    },
                    || {
                        assert!(service_absent);
                        assert!(CoreExecutionGuard::acquire_at(&path).is_err());
                        anyhow::bail!("surviving core after owner exit")
                    },
                );
                let message = refused.unwrap_err().to_string();
                assert!(message.contains(if service_absent {
                    "surviving core"
                } else {
                    "registered stopped service"
                }));
            }
            let first = CoreExecutionGuard::acquire_at(&path)?;
            assert!(CoreExecutionGuard::acquire_at(&path).is_err());
            drop(first);
            drop(CoreExecutionGuard::acquire_at(&path)?);
            Ok(())
        })();
        assert!(!path.exists());
        std::fs::remove_dir(&root)?;
        result
    }

    #[cfg(windows)]
    #[test]
    fn unreadable_legacy_file_fails_closed_without_leaking_the_mutex() -> Result<()> {
        let root = test_coordination_dir("unreadable")?;
        let path = root.join("core.lock");
        std::fs::write(&path, b"")?;
        set_test_dacl(&path, "D:P(D;;GR;;;WD)(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)");
        let refused = CoreExecutionGuard::acquire_at(&path);
        set_test_dacl(&path, TEST_COORDINATION_FILE_SDDL);
        let message = refused.unwrap_err().to_string();
        assert!(message.contains("legacy core execution lock"));
        assert!(message.contains(path.file_name().unwrap().to_str().unwrap()));
        drop(CoreExecutionGuard::acquire_at(&path)?);
        std::fs::remove_file(&path)?;
        std::fs::remove_dir(&root)?;
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn legacy_and_global_reservations_exclude_each_other() -> Result<()> {
        let root = test_coordination_dir("legacy-bridge")?;
        let path = root.join("core.lock");
        let legacy = open_coordination_file(&path)?;
        legacy.try_lock()?;
        assert!(CoreExecutionGuard::acquire_at(&path).is_err());
        legacy.unlock()?;
        let modern = CoreExecutionGuard::acquire_at(&path)?;
        assert!(matches!(
            legacy.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        drop(modern);
        legacy.try_lock()?;
        drop(legacy);
        std::fs::remove_file(&path)?;
        std::fs::remove_dir(&root)?;
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn child_reservation_holder() -> Result<()> {
        if let Some(path) = std::env::var_os("CLASH_VERGE_TEST_HOLD_LOCK") {
            let path = Path::new(&path);
            let _guard = CoreExecutionGuard::acquire_at(path)?;
            std::fs::write(path.with_extension("ready"), b"ready")?;
            loop {
                std::thread::park();
            }
        }
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn terminated_process_releases_both_reservations() -> Result<()> {
        use std::os::windows::io::{FromRawHandle as _, OwnedHandle};
        use windows_sys::Win32::System::Threading::OpenMutexW;
        let root = test_coordination_dir("crash")?;
        let path = root.join("core.lock");
        let ready = path.with_extension("ready");
        let mut keep_mutex_alive = None;
        let mut child = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", "execution::tests::child_reservation_holder"])
            .env("CLASH_VERGE_TEST_HOLD_LOCK", &path)
            .spawn()?;
        let result = (|| -> Result<()> {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !ready.exists() {
                anyhow::ensure!(
                    std::time::Instant::now() < deadline && child.try_wait()?.is_none(),
                    "child did not reserve execution"
                );
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            assert!(CoreExecutionGuard::acquire_at(&path).is_err());
            let wide: Vec<u16> = test_coordination_name(&path)
                .encode_utf16()
                .chain(Some(0))
                .collect();
            let handle = unsafe { OpenMutexW(0x00100000, 0, wide.as_ptr()) };
            anyhow::ensure!(
                !handle.is_null(),
                "could not retain mutex for abandonment test"
            );
            keep_mutex_alive = Some(unsafe { OwnedHandle::from_raw_handle(handle) });
            Ok(())
        })();
        let _ = child.kill();
        child.wait()?;
        let result = result.and_then(|()| {
            let checked = std::cell::Cell::new(false);
            let refused = CoreExecutionGuard::acquire_windows_at(
                &test_coordination_name(&path),
                &path,
                || panic!("the legacy lock exists"),
                || {
                    checked.set(true);
                    anyhow::bail!("residual core is still running");
                },
            );
            match refused {
                Ok(_) => anyhow::bail!("a surviving core must block the reservation"),
                Err(error) => {
                    anyhow::ensure!(
                        checked.get(),
                        "reservation was refused before checking surviving cores: {error:#}"
                    );
                    anyhow::ensure!(
                        error.to_string().contains("residual core"),
                        "unexpected refusal: {error:#}"
                    );
                }
            }
            drop(CoreExecutionGuard::acquire_at(&path)?);
            Ok(())
        });
        drop(keep_mutex_alive);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&ready);
        let _ = std::fs::remove_dir(&root);
        result
    }

    #[tokio::test]
    async fn termination_event_releases_reservation_even_when_pid_still_exists() -> Result<()> {
        #[cfg(windows)]
        let (path, root) = {
            let root = test_coordination_dir("reused-pid")?;
            let path = root.join("core.lock");
            (path, Some(root))
        };
        #[cfg(unix)]
        let (path, root) = (
            std::env::temp_dir().join(format!("execution-reused-pid-test-{}", std::process::id())),
            None::<PathBuf>,
        );
        let guard = CoreExecutionGuard::acquire_at(&path).context("initial reservation")?;
        let (terminated, receiver) = tokio::sync::oneshot::channel();
        let waiter = guard.release_after_exit(std::process::id(), receiver);
        assert!(CoreExecutionGuard::acquire_at(&path).is_err());
        terminated
            .send(())
            .map_err(|_| anyhow::anyhow!("exit observer dropped"))?;
        tokio::time::timeout(std::time::Duration::from_secs(1), waiter).await??;
        drop(CoreExecutionGuard::acquire_at(&path).context("reservation after termination event")?);
        std::fs::remove_file(&path)?;
        if let Some(root) = root {
            let _ = std::fs::remove_dir(root);
        }
        Ok(())
    }

    #[cfg(all(unix, feature = "client"))]
    #[test]
    fn linux_truncated_alpha_core_blocks_fallback() {
        for ipc_failed in [false, true] {
            assert!(require_no_unix_core_processes("weir-mihomo-al", ipc_failed).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn fifo_coordination_entry_does_not_block() -> Result<()> {
        use std::os::unix::ffi::OsStrExt as _;
        let path = std::env::temp_dir().join(format!("execution-fifo-test-{}", std::process::id()));
        let name = std::ffi::CString::new(path.as_os_str().as_bytes())?;
        anyhow::ensure!(unsafe { platform_lib::mkfifo(name.as_ptr(), 0o600) } == 0);
        let mut child = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", "execution::tests::child_lock_probe"])
            .env("CLASH_VERGE_TEST_LOCK", &path)
            .spawn()?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let result = loop {
            if let Some(status) = child.try_wait()? {
                break Some(status);
            }
            if std::time::Instant::now() >= deadline {
                break None;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        if result.is_none() {
            child.kill()?;
            child.wait()?;
        }
        std::fs::remove_file(path)?;
        assert!(
            result.is_some_and(|status| status.success()),
            "opening a FIFO must fail without waiting for a writer"
        );
        Ok(())
    }
    #[cfg(all(target_os = "macos", feature = "client"))]
    #[test]
    fn any_residual_helper_blocks_the_fallback_repairably() -> Result<()> {
        for residual in [
            "/Library/PrivilegedHelperTools/com.weir.tun.service.bundle/Contents/MacOS/weir-tun-service".to_owned(),
            "weir-tun-service".into(),
            "/tmp/weir-tun-service".into(),
        ] {
            let refusal = require_no_unix_core_processes(&residual, true).expect_err("residual helper must block");
            assert!(
                refusal.downcast_ref::<ResidualServiceError>().is_some(),
                "a residual helper must stay repairable: {residual}"
            );
        }
        for residual in [
            "/tmp/weir-mihomo\nweir-tun-service".to_owned(),
            "/Library/Application Support/weir-tun-service/cores/weir-mihomo".to_owned(),
        ] {
            assert!(
                require_no_unix_core_processes(&residual, true).is_err(),
                "residual state must remain blocked: {residual}"
            );
        }
        assert!(require_no_unix_core_processes("weir-tun-service", false).is_ok());
        Ok(())
    }

    #[test]
    fn child_lock_probe() -> Result<()> {
        if let Some(path) = std::env::var_os("CLASH_VERGE_TEST_LOCK") {
            assert!(CoreExecutionGuard::acquire_at(Path::new(&path)).is_err());
        }
        Ok(())
    }

    #[test]
    fn reservation_excludes_other_processes_until_drop() -> Result<()> {
        #[cfg(windows)]
        let (path, root) = {
            let root = test_coordination_dir("lock")?;
            let path = root.join("core.lock");
            (path, Some(root))
        };
        #[cfg(unix)]
        let (path, root) = (
            std::env::temp_dir().join(format!("execution-lock-test-{}", std::process::id())),
            None::<PathBuf>,
        );
        let first = CoreExecutionGuard::acquire_at(&path)?;
        assert!(CoreExecutionGuard::acquire_at(&path).is_err());
        let child = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", "execution::tests::child_lock_probe"])
            .env("CLASH_VERGE_TEST_LOCK", &path)
            .status()?;
        assert!(child.success());
        drop(first);
        drop(CoreExecutionGuard::acquire_at(&path)?);
        std::fs::remove_file(&path)?;
        if let Some(root) = root {
            let _ = std::fs::remove_dir(root);
        }
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn reservation_survives_stop_request_until_process_exit() -> Result<()> {
        let root = std::env::temp_dir().join(format!("execution-exit-test-{}", std::process::id()));
        let mut child = std::process::Command::new("sleep").arg("30").spawn()?;
        let guard = CoreExecutionGuard::acquire_at(&root)?;
        let (_sender, receiver) = tokio::sync::oneshot::channel();
        let waiter = guard.release_after_exit(child.id(), receiver);
        assert!(CoreExecutionGuard::acquire_at(&root).is_err());
        child.kill()?;
        child.wait()?;
        tokio::time::timeout(std::time::Duration::from_secs(2), waiter).await??;
        drop(CoreExecutionGuard::acquire_at(&root)?);
        std::fs::remove_file(root)?;
        Ok(())
    }
}
