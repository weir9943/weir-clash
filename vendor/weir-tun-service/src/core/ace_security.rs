//! Shared Windows DACL and ACE boundary validation for service security checks.

use std::ffi::c_void;
use std::mem::size_of;

use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
    Authorization::{
        ConvertSidToStringSidW, DENY_ACCESS, EXPLICIT_ACCESS_W, GRANT_ACCESS,
        GetExplicitEntriesFromAclW, TRUSTEE_IS_SID,
    },
    GetAclInformation, INHERIT_ONLY_ACE, IsValidAcl, IsValidSid, PSID,
};

pub(crate) struct InspectedAce {
    pub ace_flags: u8,
    pub mask: u32,
    pub sid: *mut c_void,
}

pub(crate) fn dacl_is_valid(dacl: *mut ACL) -> bool {
    !dacl.is_null() && unsafe { IsValidAcl(dacl) } != 0
}

/// Validates ACE header, mask and SID bounds before any caller reads them.
pub(crate) fn inspect_allowed_ace(ace: *mut c_void) -> Result<InspectedAce, &'static str> {
    if ace.is_null() {
        return Err("null ACE");
    }
    let header = unsafe { &*ace.cast::<ACE_HEADER>() };
    let ace_size = usize::from(header.AceSize);
    if ace_size < size_of::<ACE_HEADER>() {
        return Err("truncated ACE header");
    }
    if ace_size < size_of::<ACCESS_ALLOWED_ACE>() {
        return Err("truncated allowed ACE");
    }
    let allowed = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
    let sid_offset = std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart);
    let sid_bytes = ace_size - sid_offset;
    if sid_bytes < 8 {
        return Err("truncated SID");
    }
    let sid = std::ptr::addr_of!(allowed.SidStart)
        .cast_mut()
        .cast::<c_void>();
    let subauthorities = usize::from(unsafe { *sid.cast::<u8>().add(1) });
    let required = 8usize
        .checked_add(4usize.checked_mul(subauthorities).ok_or("SID too large")?)
        .ok_or("SID too large")?;
    if sid_bytes < required || unsafe { IsValidSid(sid) } == 0 {
        return Err("invalid SID");
    }
    Ok(InspectedAce {
        ace_flags: header.AceFlags,
        mask: allowed.Mask,
        sid,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DaclAceMode {
    Allow,
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DaclAce {
    pub mode: DaclAceMode,
    pub inherit_only: bool,
    pub trustee_sid: String,
}

/// Reads the DACL through structured Win32 APIs so callers never parse ACL,
/// ACE or SID pointers in Rust.
pub(crate) fn inspect_dacl_aces(dacl: *mut ACL) -> Result<Vec<DaclAce>, &'static str> {
    if !dacl_is_valid(dacl) {
        return Err("is unreadable");
    }
    let mut size_info = ACL_SIZE_INFORMATION::default();
    if unsafe {
        GetAclInformation(
            dacl,
            (&mut size_info as *mut ACL_SIZE_INFORMATION).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    } == 0
    {
        return Err("is unreadable");
    }
    if (size_info.AclBytesInUse as usize) < size_of::<ACL>() {
        return Err("is truncated");
    }
    let mut count = 0_u32;
    let mut explicit: *mut EXPLICIT_ACCESS_W = std::ptr::null_mut();
    let status = unsafe { GetExplicitEntriesFromAclW(dacl, &mut count, &mut explicit) };
    if status != 0 || count != size_info.AceCount || (count != 0 && explicit.is_null()) {
        if !explicit.is_null() {
            unsafe { windows_sys::Win32::Foundation::LocalFree(explicit.cast()) };
        }
        return Err("is unreadable");
    }
    if count == 0 {
        if !explicit.is_null() {
            unsafe { windows_sys::Win32::Foundation::LocalFree(explicit.cast()) };
        }
        return Ok(Vec::new());
    }
    let entries = unsafe { std::slice::from_raw_parts(explicit, count as usize) };
    let mut aces = Vec::with_capacity(entries.len());
    let outcome = (|| -> Result<(), &'static str> {
        for entry in entries {
            let mode = if entry.grfAccessMode == GRANT_ACCESS {
                DaclAceMode::Allow
            } else if entry.grfAccessMode == DENY_ACCESS {
                DaclAceMode::Deny
            } else {
                return Err("contains an unsupported ACE type");
            };
            if entry.Trustee.TrusteeForm != TRUSTEE_IS_SID {
                return Err("contains a malformed ACE");
            }
            let sid: PSID = entry.Trustee.ptstrName.cast();
            let trustee_sid = sid_to_string(sid).ok_or("contains an invalid SID")?;
            aces.push(DaclAce {
                mode,
                inherit_only: entry.grfInheritance & INHERIT_ONLY_ACE != 0,
                trustee_sid,
            });
        }
        Ok(())
    })();
    unsafe { windows_sys::Win32::Foundation::LocalFree(explicit.cast()) };
    outcome?;
    Ok(aces)
}

fn sid_to_string(sid: PSID) -> Option<String> {
    if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
        return None;
    }
    let mut raw: *mut u16 = std::ptr::null_mut();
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
    unsafe { windows_sys::Win32::Foundation::LocalFree(raw.cast()) };
    Some(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
    use windows_sys::Win32::Security::GetLengthSid;

    fn raw_ace(ace_size: u16, mask: u32) -> Vec<u8> {
        let mut ace = vec![0_u8; 32];
        ace[0] = 0;
        ace[1] = 0;
        ace[2] = (ace_size & 0xff) as u8;
        ace[3] = (ace_size >> 8) as u8;
        ace[4..8].copy_from_slice(&mask.to_le_bytes());
        ace
    }

    #[test]
    fn rejects_truncated_ace_before_reading_mask_or_sid() {
        for size in [0_u16, 4, 8, 12] {
            let mut ace = raw_ace(size, 0x1f_01ff);
            assert!(
                inspect_allowed_ace(ace.as_mut_ptr().cast()).is_err(),
                "size {size}"
            );
        }
        let null: *mut c_void = std::ptr::null_mut();
        assert!(inspect_allowed_ace(null).is_err());
    }

    #[test]
    fn rejects_sid_longer_than_ace_size() {
        let mut ace = raw_ace(16, 0x1f_01ff);
        ace[9] = 5;
        assert!(inspect_allowed_ace(ace.as_mut_ptr().cast()).is_err());
    }

    #[test]
    fn accepts_well_formed_allowed_ace() -> Result<(), Box<dyn std::error::Error>> {
        let mut wide: Vec<u16> = "S-1-5-21-1-2-3-1001".encode_utf16().collect();
        wide.push(0);
        let mut sid = std::ptr::null_mut();
        let converted = unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut sid) };
        assert_ne!(converted, 0);
        let sid_len = unsafe { GetLengthSid(sid) } as usize;
        let ace_size = 8 + sid_len;
        let mut ace = vec![0_u8; ace_size];
        ace[2] = (ace_size & 0xff) as u8;
        ace[3] = (ace_size >> 8) as u8;
        let mask = 0x1f_01ff_u32;
        ace[4..8].copy_from_slice(&mask.to_le_bytes());
        unsafe {
            std::ptr::copy_nonoverlapping(sid.cast::<u8>(), ace.as_mut_ptr().add(8), sid_len);
            LocalFree(sid);
        }
        let inspected = inspect_allowed_ace(ace.as_mut_ptr().cast())?;
        assert_eq!(inspected.mask, mask);
        Ok(())
    }

    struct OwnedDescriptor(*mut c_void);

    impl Drop for OwnedDescriptor {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { LocalFree(self.0) };
            }
        }
    }

    fn descriptor_from_sddl(sddl: &str) -> OwnedDescriptor {
        let wide: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
        let mut descriptor = std::ptr::null_mut();
        let converted = unsafe {
            windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                windows_sys::Win32::Security::Authorization::SDDL_REVISION_1,
                &mut descriptor,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(converted, 0);
        OwnedDescriptor(descriptor)
    }

    fn descriptor_dacl(descriptor: &OwnedDescriptor) -> *mut ACL {
        let mut present = 0;
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut defaulted = 0;
        let ok = unsafe {
            windows_sys::Win32::Security::GetSecurityDescriptorDacl(
                descriptor.0,
                &mut present,
                &mut dacl,
                &mut defaulted,
            )
        };
        assert_ne!(ok, 0);
        assert_ne!(present, 0);
        assert!(!dacl.is_null());
        dacl
    }

    #[test]
    fn inspect_dacl_aces_reads_structured_modes_flags_and_numeric_sids()
    -> Result<(), Box<dyn std::error::Error>> {
        let descriptor = descriptor_from_sddl(
            "O:SYD:P(A;;GA;;;SY)(A;IO;FA;;;WD)(D;;FA;;;AU)(A;;RC;;;OW)(A;;0x100001;;;S-1-5-21-1-2-3-1001)",
        );
        let aces = inspect_dacl_aces(descriptor_dacl(&descriptor))?;
        assert_eq!(aces.len(), 5);
        assert_eq!(aces[0].mode, DaclAceMode::Allow);
        assert!(!aces[0].inherit_only);
        assert_eq!(aces[0].trustee_sid, "S-1-5-18");
        assert_eq!(aces[1].mode, DaclAceMode::Allow);
        assert!(aces[1].inherit_only);
        assert_eq!(aces[1].trustee_sid, "S-1-1-0");
        assert_eq!(aces[2].mode, DaclAceMode::Deny);
        assert_eq!(aces[2].trustee_sid, "S-1-5-11");
        assert_eq!(aces[3].trustee_sid, "S-1-3-4");
        assert_eq!(aces[4].trustee_sid, "S-1-5-21-1-2-3-1001");
        Ok(())
    }

    #[test]
    fn inspect_dacl_aces_rejects_null_and_unsupported_aces() {
        assert_eq!(
            inspect_dacl_aces(std::ptr::null_mut()),
            Err("is unreadable")
        );
        #[repr(align(8))]
        struct AclStorage([u64; 16]);
        let mut storage = AclStorage([0; 16]);
        let acl: *mut ACL = storage.0.as_mut_ptr().cast();
        assert_ne!(
            unsafe {
                windows_sys::Win32::Security::InitializeAcl(
                    acl,
                    std::mem::size_of_val(&storage.0) as u32,
                    windows_sys::Win32::Security::ACL_REVISION,
                )
            },
            0
        );
        let mut ace = raw_ace(20, 0x1f01ff);
        ace[0] = 9;
        ace[8..20].copy_from_slice(&[1, 1, 0, 0, 0, 0, 0, 5, 0, 0, 0, 0]);
        ace.truncate(20);
        assert_ne!(
            unsafe {
                windows_sys::Win32::Security::AddAce(
                    acl,
                    windows_sys::Win32::Security::ACL_REVISION,
                    0xffff_ffff,
                    ace.as_ptr().cast(),
                    ace.len() as u32,
                )
            },
            0
        );
        assert_eq!(inspect_dacl_aces(acl), Err("is unreadable"));
    }
}
