//! Thin Windows-native helpers for the consumer flows: process enumeration
//! (Toolhelp32 + QueryFullProcessImageNameW) and standard open-file dialogs.
//! No extra crates; all FFI is local and read-only.

use std::path::PathBuf;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RunningApp {
    pub name: String,
    pub path: String,
}

#[cfg(target_os = "windows")]
mod win {
    use std::ffi::c_void;

    pub type Handle = *mut c_void;

    #[repr(C)]
    pub struct ProcessEntry32W {
        pub dw_size: u32,
        pub cnt_usage: u32,
        pub th32_process_id: u32,
        pub th32_default_heap_id: usize,
        pub th32_module_id: u32,
        pub cnt_threads: u32,
        pub th32_parent_process_id: u32,
        pub pc_pri_class_base: i32,
        pub dw_flags: u32,
        pub sz_exe_file: [u16; 260],
    }

    #[repr(C)]
    pub struct OpenFileNameW {
        pub l_struct_size: u32,
        pub hwnd_owner: *mut c_void,
        pub h_instance: *mut c_void,
        pub lpstr_filter: *const u16,
        pub lpstr_custom_filter: *mut u16,
        pub n_max_cust_filter: u32,
        pub n_filter_index: u32,
        pub lpstr_file: *mut u16,
        pub n_max_file: u32,
        pub lpstr_file_title: *mut u16,
        pub n_max_file_title: u32,
        pub lpstr_initial_dir: *const u16,
        pub lpstr_title: *const u16,
        pub flags: u32,
        pub n_file_offset: u16,
        pub n_file_extension: u16,
        pub lpstr_def_ext: *const u16,
        pub l_cust_data: isize,
        pub lpfn_hook: *mut c_void,
        pub lp_template_name: *const u16,
        pub pv_reserved: *mut c_void,
        pub dw_reserved: u32,
        pub flags_ex: u32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        pub fn CreateToolhelp32Snapshot(flags: u32, process_id: u32) -> Handle;
        pub fn Process32FirstW(snapshot: Handle, entry: *mut ProcessEntry32W) -> i32;
        pub fn Process32NextW(snapshot: Handle, entry: *mut ProcessEntry32W) -> i32;
        pub fn OpenProcess(access: u32, inherit: i32, process_id: u32) -> Handle;
        pub fn QueryFullProcessImageNameW(
            process: Handle,
            flags: u32,
            exe_name: *mut u16,
            size: *mut u32,
        ) -> i32;
        pub fn CloseHandle(handle: Handle) -> i32;
    }

    #[link(name = "comdlg32")]
    unsafe extern "system" {
        pub fn GetOpenFileNameW(info: *mut OpenFileNameW) -> i32;
    }

    #[link(name = "ole32")]
    unsafe extern "system" {
        pub fn CoInitializeEx(reserved: *mut c_void, coinit: u32) -> i32;
        pub fn CoUninitialize();
    }
}

#[cfg(target_os = "windows")]
fn wide(input: &str) -> Vec<u16> {
    input.encode_utf16().chain(std::iter::once(0)).collect()
}

fn noise_process(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "system"
            | "idle"
            | "registry"
            | "memory compression"
            | "smss.exe"
            | "csrss.exe"
            | "wininit.exe"
            | "services.exe"
            | "lsass.exe"
            | "winlogon.exe"
            | "fontdrvhost.exe"
            | "dwm.exe"
            | "svchost.exe"
            | "sihost.exe"
            | "taskhostw.exe"
            | "ctfmon.exe"
            | "conhost.exe"
            | "dllhost.exe"
            | "searchindexer.exe"
            | "runtimebroker.exe"
            | "startmenuexperiencehost.exe"
            | "shellexperiencehost.exe"
            | "applicationframehost.exe"
            | "textinputhost.exe"
            | "weir.exe"
            | "weir-prototype.exe"
            | "weir-tun-service.exe"
            | "mihomo.exe"
            | "weir-mihomo.exe"
    )
}

fn system_path(path: &str) -> bool {
    let lower = path.replace('/', "\\").to_ascii_lowercase();
    lower.contains("\\windows\\system32\\")
        || lower.contains("\\windows\\syswow64\\")
        || lower.contains("\\windows\\winsxs\\")
}

/// Enumerates visible desktop application processes, filtering Windows system
/// noise and Weir's own binaries. Sorted by executable name for a stable UI.
pub(crate) fn list_running_apps() -> Vec<RunningApp> {
    #[cfg(target_os = "windows")]
    unsafe {
        use win::*;
        const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        const INVALID_HANDLE_VALUE: Handle = (-1isize) as Handle;
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE || snapshot.is_null() {
            return Vec::new();
        }
        let mut entry = ProcessEntry32W {
            dw_size: std::mem::size_of::<ProcessEntry32W>() as u32,
            cnt_usage: 0,
            th32_process_id: 0,
            th32_default_heap_id: 0,
            th32_module_id: 0,
            cnt_threads: 0,
            th32_parent_process_id: 0,
            pc_pri_class_base: 0,
            dw_flags: 0,
            sz_exe_file: [0; 260],
        };
        let mut seen: std::collections::BTreeMap<String, RunningApp> =
            std::collections::BTreeMap::new();
        if Process32FirstW(snapshot, &mut entry) != 0 {
            loop {
                let end = entry
                    .sz_exe_file
                    .iter()
                    .position(|ch| *ch == 0)
                    .unwrap_or(entry.sz_exe_file.len());
                let name = String::from_utf16_lossy(&entry.sz_exe_file[..end]);
                if !name.is_empty() && !noise_process(&name) {
                    let process =
                        OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, entry.th32_process_id);
                    if !process.is_null() {
                        let mut buffer = [0u16; 1024];
                        let mut size = buffer.len() as u32;
                        if QueryFullProcessImageNameW(process, 0, buffer.as_mut_ptr(), &mut size)
                            != 0
                            && size > 0
                        {
                            let path = String::from_utf16_lossy(&buffer[..size as usize]);
                            if !system_path(&path) && !noise_process(&name) {
                                let key = path.to_ascii_lowercase();
                                seen.entry(key).or_insert_with(|| RunningApp {
                                    name: name.clone(),
                                    path,
                                });
                            }
                        }
                        CloseHandle(process);
                    }
                }
                if Process32NextW(snapshot, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snapshot);
        let mut apps: Vec<RunningApp> = seen.into_values().collect();
        apps.sort_by(|a, b| {
            a.name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase())
                .then_with(|| a.path.cmp(&b.path))
        });
        apps
    }
    #[cfg(not(target_os = "windows"))]
    {
        Vec::new()
    }
}

#[cfg(target_os = "windows")]
fn open_file_dialog_on_sta_thread(
    title: String,
    filter_label: String,
    pattern: String,
) -> Option<PathBuf> {
    use win::*;
    const OFN_PATHMUSTEXIST: u32 = 0x0000_0800;
    const OFN_FILEMUSTEXIST: u32 = 0x0000_1000;
    const OFN_NOCHANGEDIR: u32 = 0x0000_0008;
    const COINIT_APARTMENTTHREADED: u32 = 0x0000_0002;
    const COINIT_DISABLE_OLE1DDE: u32 = 0x0000_0004;
    let filter: Vec<u16> = format!("{filter_label} ({pattern})\0{pattern}\0\0")
        .encode_utf16()
        .collect();
    let title_wide = wide(&title);
    let mut file_buffer = vec![0u16; 32768];
    unsafe {
        let hr = CoInitializeEx(
            std::ptr::null_mut(),
            COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE,
        );
        if hr < 0 {
            return None;
        }
        let mut info = OpenFileNameW {
            l_struct_size: std::mem::size_of::<OpenFileNameW>() as u32,
            hwnd_owner: std::ptr::null_mut(),
            h_instance: std::ptr::null_mut(),
            lpstr_filter: filter.as_ptr(),
            lpstr_custom_filter: std::ptr::null_mut(),
            n_max_cust_filter: 0,
            n_filter_index: 1,
            lpstr_file: file_buffer.as_mut_ptr(),
            n_max_file: file_buffer.len() as u32,
            lpstr_file_title: std::ptr::null_mut(),
            n_max_file_title: 0,
            lpstr_initial_dir: std::ptr::null(),
            lpstr_title: title_wide.as_ptr(),
            flags: OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR,
            n_file_offset: 0,
            n_file_extension: 0,
            lpstr_def_ext: std::ptr::null(),
            l_cust_data: 0,
            lpfn_hook: std::ptr::null_mut(),
            lp_template_name: std::ptr::null(),
            pv_reserved: std::ptr::null_mut(),
            dw_reserved: 0,
            flags_ex: 0,
        };
        let selected = GetOpenFileNameW(&mut info) != 0;
        CoUninitialize();
        if !selected {
            return None;
        }
        let end = file_buffer
            .iter()
            .position(|ch| *ch == 0)
            .unwrap_or(file_buffer.len());
        if end == 0 {
            return None;
        }
        let text = String::from_utf16(&file_buffer[..end]).ok()?;
        (!text.is_empty()).then(|| PathBuf::from(text))
    }
}

fn open_file_dialog(title: &str, filter_label: &str, pattern: &str) -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        let title = title.to_string();
        let filter_label = filter_label.to_string();
        let pattern = pattern.to_string();
        std::thread::Builder::new()
            .name("weir-file-dialog".into())
            .spawn(move || open_file_dialog_on_sta_thread(title, filter_label, pattern))
            .ok()?
            .join()
            .ok()
            .flatten()
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (title, filter_label, pattern);
        None
    }
}

pub(crate) fn pick_yaml_file() -> Option<PathBuf> {
    open_file_dialog(
        weir_contract::weir_text!("选择订阅 YAML 文件", "Choose subscription YAML file"),
        weir_contract::weir_text!("YAML 配置", "YAML profile"),
        "*.yaml;*.yml",
    )
}

pub(crate) fn pick_executable() -> Option<PathBuf> {
    open_file_dialog(
        weir_contract::weir_text!("选择应用程序", "Choose application"),
        weir_contract::weir_text!("应用程序", "Application"),
        "*.exe",
    )
}
