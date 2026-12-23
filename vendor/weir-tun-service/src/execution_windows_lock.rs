use anyhow::{Context as _, Result, bail};
use std::{
    os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle},
    path::Path,
    sync::mpsc,
    thread,
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, GetLastError, LocalFree, SetLastError,
        WAIT_ABANDONED, WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
        Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
            SE_KERNEL_OBJECT,
        },
        DACL_SECURITY_INFORMATION, GetAce, GetSecurityDescriptorControl, IsValidAcl, IsValidSid,
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    },
    System::Threading::{CreateMutexExW, ReleaseMutex, WaitForSingleObject},
};

#[cfg(not(feature = "test"))]
pub(super) const NAME: &str = r"Global\weir-tun-service.core-execution";
#[cfg(feature = "test")]
pub(super) const NAME: &str = r"Global\weir-tun-service.core-execution-test";

/// SYNCHRONIZE | MUTEX_MODIFY_STATE plus READ_CONTROL for security review of
/// an existing mutex object.
const MUTEX_ACCESS: u32 = 0x0010_0001 | 0x0002_0000;
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;
const INHERIT_ONLY_ACE_FLAG: u8 = 0x08;
const SE_DACL_PRESENT: u16 = 0x0004;
const SE_DACL_PROTECTED: u16 = 0x1000;

#[derive(Debug)]
pub(super) struct Reservation {
    release: Option<mpsc::Sender<()>>,
    worker: Option<thread::JoinHandle<()>>,
    legacy: bool,
}

impl Reservation {
    pub(super) fn try_acquire(name: &str, path: &Path) -> Result<Option<Self>> {
        let name = name.to_owned();
        let path = path.to_owned();
        let (ready_tx, ready_rx) = mpsc::sync_channel(0);
        let (release_tx, release_rx) = mpsc::channel();
        // Windows mutex ownership belongs to a thread, while a guard crosses Tokio threads.
        // Each attempt needs its own owner thread so same-process probes cannot acquire recursively.
        let worker = thread::Builder::new()
            .name("core-execution-lock".into())
            .spawn(move || {
                let acquired = (|| -> Result<Option<(MutexOwner, Option<std::fs::File>)>> {
                    let Some(owner) = MutexOwner::try_acquire(&name)? else {
                        return Ok(None);
                    };
                    let legacy = match super::open_coordination_file(&path) {
                        Ok(file) => {
                            match file.try_lock() {
                                Ok(()) => {}
                                Err(std::fs::TryLockError::WouldBlock) => return Ok(None),
                                Err(std::fs::TryLockError::Error(error)) => {
                                    return Err(error).with_context(|| {
                                        format!(
                                            "could not reserve legacy core execution lock {path:?}"
                                        )
                                    });
                                }
                            }
                            Some(file)
                        }
                        // A missing or protected coordination entry means this
                        // account cannot participate in legacy file-lock
                        // coordination; the caller must then prove no legacy
                        // service or core is running. An accessible but
                        // invalid lock file still fails closed inside
                        // open_coordination_file.
                        Err(error) if super::coordination_entry_unavailable(&error, &path) => {
                            None
                        }
                        Err(error) => return Err(error),
                    };
                    Ok(Some((owner, legacy)))
                })();
                match acquired {
                    Ok(Some((owner, legacy))) => {
                        if ready_tx.send(Ok(Some(legacy.is_some()))).is_ok() {
                            let _ = release_rx.recv();
                        }
                        drop(legacy);
                        drop(owner);
                    }
                    Ok(None) => {
                        let _ = ready_tx.send(Ok(None));
                    }
                    Err(error) => {
                        let _ = ready_tx.send(Err(error));
                    }
                }
            })
            .context("could not start core execution lock owner")?;
        let ready = ready_rx
            .recv()
            .context("core execution lock owner exited before reporting readiness");
        match ready.and_then(|result| result) {
            Ok(Some(legacy)) => Ok(Some(Self {
                release: Some(release_tx),
                worker: Some(worker),
                legacy,
            })),
            result => {
                drop(release_tx);
                let _ = worker.join();
                result.map(|_| None)
            }
        }
    }

    pub(super) fn has_legacy_lock(&self) -> bool {
        self.legacy
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        drop(self.release.take());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

struct MutexOwner(OwnedHandle);

impl MutexOwner {
    fn try_acquire(name: &str) -> Result<Option<Self>> {
        let user_sid = super::current_user_sid_string()
            .context("cannot determine the current user SID for mutex permissions")?;
        let sddl = mutex_sddl_for(&user_sid)?;
        let descriptor = LocalDescriptor::from_sddl(&sddl)?;
        // Explicit owner rights (RC only) prevent the creator from implicitly
        // receiving WRITE_DAC; only the current user, SYSTEM and Administrators
        // get access. Authenticated Users are never granted the mutex.
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        };
        let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        unsafe { SetLastError(0) };
        let raw = unsafe { CreateMutexExW(&attributes, wide.as_ptr(), 0, MUTEX_ACCESS) };
        let last_error = unsafe { GetLastError() };
        let error = std::io::Error::from_raw_os_error(last_error as i32);
        let already_existed = last_error == ERROR_ALREADY_EXISTS;
        if raw.is_null() {
            if last_error == ERROR_ACCESS_DENIED {
                // The mutex already exists with a DACL that excludes this
                // account (for example a SYSTEM-owned service mutex).
                return Ok(None);
            }
            return Err(error)
                .with_context(|| format!("could not open core execution mutex {name:?}"));
        }
        let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
        if already_existed {
            validate_existing_mutex(&handle, name, &user_sid)?;
        }
        match unsafe { WaitForSingleObject(handle.as_raw_handle(), 0) } {
            // The caller checks for surviving cores while holding the reservation.
            WAIT_OBJECT_0 | WAIT_ABANDONED => Ok(Some(Self(handle))),
            WAIT_TIMEOUT => Ok(None),
            _ => bail!(
                "could not reserve core execution mutex {name:?}: {}",
                std::io::Error::last_os_error()
            ),
        }
    }
}

impl Drop for MutexOwner {
    fn drop(&mut self) {
        unsafe {
            ReleaseMutex(self.0.as_raw_handle());
        }
    }
}

/// Mutex DACL: SYSTEM and Administrators retain full control, the creator's
/// own user account receives only SYNCHRONIZE | MUTEX_MODIFY_STATE, and the
/// owner-rights entry is limited to READ_CONTROL. Authenticated Users (AU)
/// and Everyone (WD) are not granted any access.
fn mutex_sddl_for(user_sid: &str) -> Result<String> {
    let valid_sid = user_sid.starts_with("S-1-")
        && user_sid.len() <= 128
        && user_sid.strip_prefix("S-1-").is_some_and(|body| {
            !body.is_empty()
                && body
                    .split('-')
                    .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
        });
    anyhow::ensure!(
        valid_sid,
        "current user SID is invalid for core execution mutex permissions"
    );
    Ok(format!(
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;RC;;;OW)(A;;0x00100001;;;{user_sid})"
    ))
}

fn mutex_sid_is_trusted(sid: PSID, current_user_sid: &str) -> bool {
    use windows_sys::Win32::Security::{
        IsWellKnownSid, WinBuiltinAdministratorsSid, WinCreatorOwnerRightsSid, WinLocalSystemSid,
    };
    if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
        return false;
    }
    if unsafe { IsWellKnownSid(sid, WinLocalSystemSid) } != 0
        || unsafe { IsWellKnownSid(sid, WinBuiltinAdministratorsSid) } != 0
        || unsafe { IsWellKnownSid(sid, WinCreatorOwnerRightsSid) } != 0
    {
        return true;
    }
    super::sid_to_string(sid).is_some_and(|value| value.eq_ignore_ascii_case(current_user_sid))
}

fn is_personal_user_sid_text(sid: &str) -> bool {
    sid.starts_with("S-1-5-21-")
        && sid.len() <= 128
        && sid.strip_prefix("S-1-5-").is_some_and(|body| {
            let mut parts = body.split('-');
            parts.next() == Some("21")
                && parts.count() >= 4
                && sid
                    .strip_prefix("S-1-5-21-")
                    .is_some_and(|rest| rest.split('-').all(|part| {
                        !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())
                    }))
        })
}

/// An existing mutex may belong to the installed Service (SYSTEM/Administrators)
/// or to an unelevated Sidecar created by a personal user account. The latter
/// is legitimate contention, not an untrusted object to reject.
fn mutex_sid_is_allowed_in_existing(sid: PSID, current_user_sid: &str) -> bool {
    mutex_sid_is_trusted(sid, current_user_sid)
        || super::sid_to_string(sid).is_some_and(|value| is_personal_user_sid_text(&value))
}

fn validate_existing_mutex(handle: &OwnedHandle, name: &str, current_user_sid: &str) -> Result<()> {
    let mut owner: PSID = std::ptr::null_mut();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let status = unsafe {
        GetSecurityInfo(
            handle.as_raw_handle(),
            SE_KERNEL_OBJECT,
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
        bail!("failed to inspect existing core execution mutex {name:?}: Windows error {status}");
    }
    let outcome = (|| -> Result<()> {
        if !mutex_sid_is_allowed_in_existing(owner, current_user_sid) {
            bail!("existing core execution mutex {name:?} is owned by an untrusted account");
        }
        if dacl.is_null() || unsafe { IsValidAcl(dacl) } == 0 {
            bail!("existing core execution mutex {name:?} has no valid DACL");
        }
        let mut control = 0u16;
        let mut revision = 0u32;
        if unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) } == 0
            || control & SE_DACL_PROTECTED == 0
            || control & SE_DACL_PRESENT == 0
        {
            bail!("existing core execution mutex {name:?} does not have a protected DACL");
        }
        let acl = unsafe { std::ptr::read_unaligned(dacl) };
        let acl_size = usize::from(acl.AclSize);
        let acl_start = dacl.addr();
        let acl_data_start = acl_start
            .checked_add(std::mem::size_of::<ACL>())
            .ok_or_else(|| {
                anyhow::anyhow!("existing core execution mutex DACL bounds are invalid")
            })?;
        let acl_end = acl_start.checked_add(acl_size).ok_or_else(|| {
            anyhow::anyhow!("existing core execution mutex DACL bounds are invalid")
        })?;
        if acl_size < std::mem::size_of::<ACL>() || acl_end < acl_data_start {
            bail!("existing core execution mutex {name:?} has a truncated DACL");
        }
        let ace_count = u32::from(acl.AceCount);
        for index in 0..ace_count {
            let mut ace: *mut std::ffi::c_void = std::ptr::null_mut();
            if unsafe { GetAce(dacl, index, &mut ace) } == 0 || ace.is_null() {
                bail!("existing core execution mutex {name:?} has an unreadable DACL");
            }
            let ace_start = ace.addr();
            let header_end = ace_start
                .checked_add(std::mem::size_of::<ACE_HEADER>())
                .ok_or_else(|| {
                    anyhow::anyhow!("existing core execution mutex DACL ACE bounds are invalid")
                })?;
            if ace_start < acl_data_start || header_end > acl_end {
                bail!(
                    "existing core execution mutex {name:?} DACL contains an out-of-bounds ACE"
                );
            }
            let header = unsafe { std::ptr::read_unaligned(ace.cast::<ACE_HEADER>()) };
            let ace_size = usize::from(header.AceSize);
            let ace_end = ace_start.checked_add(ace_size).ok_or_else(|| {
                anyhow::anyhow!("existing core execution mutex DACL ACE bounds are invalid")
            })?;
            if ace_size < std::mem::size_of::<ACE_HEADER>() || ace_end > acl_end {
                bail!(
                    "existing core execution mutex {name:?} DACL contains an ACE with an invalid size"
                );
            }
            if header.AceFlags & INHERIT_ONLY_ACE_FLAG != 0 {
                continue;
            }
            match header.AceType {
                ACCESS_DENIED_ACE_TYPE => continue,
                ACCESS_ALLOWED_ACE_TYPE => {
                    let sid_offset = std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart);
                    if ace_size < sid_offset + 8 {
                        bail!(
                            "existing core execution mutex {name:?} DACL contains a truncated ACE"
                        );
                    }
                    // The SID tail extends past the fixed ACCESS_ALLOWED_ACE prefix,
                    // so derive it from validated raw ACE bytes instead of a Rust reference.
                    let sid: PSID = unsafe { ace.cast::<u8>().add(sid_offset) }
                        .cast::<std::ffi::c_void>();
                    let sub_authorities =
                        usize::from(unsafe { std::ptr::read(sid.cast::<u8>().add(1)) });
                    let required = 8usize
                        .checked_add(4usize.checked_mul(sub_authorities).ok_or_else(|| {
                            anyhow::anyhow!("existing core execution mutex DACL SID is too large")
                        })?)
                        .ok_or_else(|| {
                            anyhow::anyhow!("existing core execution mutex DACL SID is too large")
                        })?;
                    if ace_size - sid_offset < required || unsafe { IsValidSid(sid) } == 0 {
                        bail!(
                            "existing core execution mutex {name:?} DACL contains an invalid SID"
                        );
                    }
                    if !mutex_sid_is_allowed_in_existing(sid, current_user_sid) {
                        bail!(
                            "existing core execution mutex {name:?} DACL grants access to an untrusted principal"
                        );
                    }
                }
                _ => {
                    bail!(
                        "existing core execution mutex {name:?} DACL carries an ACE type that cannot be verified"
                    );
                }
            }
        }
        Ok(())
    })();
    unsafe { LocalFree(descriptor) };
    outcome
}

struct LocalDescriptor(*mut std::ffi::c_void);

impl LocalDescriptor {
    fn from_sddl(sddl: &str) -> Result<Self> {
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
                .context("could not create core execution mutex permissions");
        }
        Ok(Self(descriptor))
    }
}

impl Drop for LocalDescriptor {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { LocalFree(self.0) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;

    struct OwnedSid(PSID);

    impl Drop for OwnedSid {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { LocalFree(self.0) };
            }
        }
    }

    fn sid(value: &str) -> OwnedSid {
        let wide: Vec<u16> = value.encode_utf16().chain(Some(0)).collect();
        let mut raw: PSID = std::ptr::null_mut();
        assert_ne!(
            unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut raw) },
            0
        );
        OwnedSid(raw)
    }

    #[test]
    fn mutex_dacl_excludes_authenticated_users_and_grants_only_expected_principals() {
        let user = "S-1-5-21-1-2-3-1001";
        let sddl = mutex_sddl_for(user).expect("valid SID");
        assert!(sddl.contains("(A;;GA;;;SY)"));
        assert!(sddl.contains("(A;;GA;;;BA)"));
        assert!(sddl.contains("(A;;RC;;;OW)"));
        assert!(sddl.contains(&format!("(A;;0x00100001;;;{user})")));
        assert!(!sddl.contains(";;;AU)"));
        assert!(!sddl.contains(";;;WD)"));
        assert!(!sddl.contains(";;;BU)"));
        assert!(mutex_sddl_for("S-1-5-21;D").is_err());
        assert!(mutex_sddl_for("").is_err());
        assert!(mutex_sddl_for("S-1-5-21-\"><").is_err());
    }

    #[test]
    fn mutex_owner_validation_accepts_only_system_admins_owner_rights_and_current_user() {
        let current = "S-1-5-21-1-2-3-1001";
        assert!(mutex_sid_is_trusted(sid("S-1-5-18").0, current));
        assert!(mutex_sid_is_trusted(sid("S-1-5-32-544").0, current));
        assert!(mutex_sid_is_trusted(sid("S-1-3-4").0, current));
        assert!(mutex_sid_is_trusted(sid(current).0, current));
        assert!(!mutex_sid_is_trusted(sid("S-1-5-11").0, current));
        assert!(!mutex_sid_is_trusted(sid("S-1-1-0").0, current));
        assert!(!mutex_sid_is_trusted(std::ptr::null_mut(), current));
        assert!(is_personal_user_sid_text("S-1-5-21-1-2-3-1001"));
        assert!(mutex_sid_is_allowed_in_existing(
            sid("S-1-5-21-9-8-7-1002").0,
            current
        ));
        assert!(!is_personal_user_sid_text("S-1-1-0"));
        assert!(!is_personal_user_sid_text("S-1-5-21-1-2-3-1001;D"));
        assert!(!mutex_sid_is_allowed_in_existing(sid("S-1-1-0").0, current));
    }
}
