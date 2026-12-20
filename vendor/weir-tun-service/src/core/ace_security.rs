//! Shared Windows DACL and ACE boundary validation for service security checks.

use std::ffi::c_void;
use std::mem::size_of;

use windows_sys::Win32::Security::{ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, IsValidAcl, IsValidSid};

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
}
