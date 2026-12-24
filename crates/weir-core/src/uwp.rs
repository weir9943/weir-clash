//! UWP AppContainer loopback exemptions for system-proxy-only sessions.
//!
//! Real writes use the absolute System32 `CheckNetIsolation.exe` path with
//! validated, non-shell arguments and never trigger UAC. Installed packages
//! are enumerated read-only from the current user's AppModel repository.
//! Every behavior is backend-injected so tests stay on `MemoryBackend`.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::Serialize;
use serde_json::{Value, json};
use weir_contract::weir_text;

use crate::agent::{AgentError, require_full_gate, require_read_gate, sanitize_external};

const APPX_PACKAGES_KEY: &str = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
const MAX_TARGET_LEN: usize = 160;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UwpFailure {
    pub code: &'static str,
    pub message: String,
}

impl UwpFailure {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct UwpAppView {
    pub name: String,
    pub family: String,
    pub sid: String,
    pub exempt: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UwpTarget {
    Name(String),
    Sid(String),
}

impl UwpTarget {
    pub fn parse(raw: &str) -> Result<Self, UwpFailure> {
        let target = raw.trim();
        if target.is_empty() || target.chars().count() > MAX_TARGET_LEN {
            return Err(UwpFailure::new(
                "BAD_PARAM",
                "UWP target must be 1..=160 characters",
            ));
        }
        if target
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
        {
            return Err(UwpFailure::new(
                "BAD_PARAM",
                "UWP target must not contain whitespace or control characters",
            ));
        }
        let is_sid_prefix = target
            .as_bytes()
            .get(..4)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"S-1-"));
        if is_sid_prefix {
            let parts: Vec<&str> = target.split('-').collect();
            let valid = parts.len() >= 5
                && parts[0].eq_ignore_ascii_case("S")
                && parts[1] == "1"
                && parts[2] == "15"
                && parts[3] == "2"
                && parts[4..]
                    .iter()
                    .all(|part| !part.is_empty() && part.chars().all(|ch| ch.is_ascii_digit()));
            if !valid {
                return Err(UwpFailure::new(
                    "BAD_PARAM",
                    "UWP SID must look like S-1-15-2-<numeric groups>",
                ));
            }
            return Ok(Self::Sid(target.to_string()));
        }
        let valid_name = target.len() >= 3
            && target
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'));
        if !valid_name {
            return Err(UwpFailure::new(
                "BAD_PARAM",
                "UWP package family name contains unsupported characters",
            ));
        }
        Ok(Self::Name(target.to_string()))
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Name(value) | Self::Sid(value) => value,
        }
    }

    fn checknet_flag(&self) -> String {
        match self {
            Self::Name(value) => format!("-n={value}"),
            Self::Sid(value) => format!("-p={value}"),
        }
    }
}

pub trait UwpBackend {
    fn backend_name(&self) -> &'static str;
    fn elevated(&self) -> bool;
    fn installed(&self) -> Result<Vec<UwpAppView>, String>;
    /// Maps exemption identifier (`sid`, or moniker when no SID is known) to a
    /// package-family/moniker string reported by `CheckNetIsolation -s`.
    fn exemptions(&self) -> Result<BTreeMap<String, String>, String>;
    fn add(&self, target: &UwpTarget) -> Result<(), UwpFailure>;
    fn remove(&self, target: &UwpTarget) -> Result<(), UwpFailure>;
    fn clear(&self) -> Result<(), UwpFailure>;
}

fn exemption_matches(app: &UwpAppView, exemptions: &BTreeMap<String, String>) -> bool {
    let lower_family = app.family.to_ascii_lowercase();
    let lower_name = app.name.to_ascii_lowercase();
    exemptions.iter().any(|(key, value)| {
        let lower_value = value.to_ascii_lowercase();
        (!app.sid.is_empty() && key.eq_ignore_ascii_case(&app.sid))
            || (!app.sid.is_empty() && value.eq_ignore_ascii_case(&app.sid))
            || lower_value == lower_family
            || lower_value == lower_name
            || lower_value.starts_with(&format!("{lower_name}_"))
            || (!lower_family.is_empty() && key.eq_ignore_ascii_case(&lower_family))
    })
}

fn list_with_backend(backend: &dyn UwpBackend) -> Result<Value, UwpFailure> {
    let installed = backend
        .installed()
        .map_err(|err| UwpFailure::new("UWP_FAILED", err))?;
    let exemptions = backend
        .exemptions()
        .map_err(|err| UwpFailure::new("UWP_FAILED", err))?;
    let mut apps: Vec<UwpAppView> = installed
        .into_iter()
        .map(|mut app| {
            app.exempt = exemption_matches(&app, &exemptions);
            app
        })
        .collect();
    let matched = apps.iter().filter(|app| app.exempt).count();
    if matched < exemptions.len() {
        for (key, moniker) in &exemptions {
            let already = apps.iter().any(|app| {
                (!app.sid.is_empty() && app.sid.eq_ignore_ascii_case(key))
                    || app.family.eq_ignore_ascii_case(moniker)
                    || app.sid.eq_ignore_ascii_case(moniker)
            });
            if !already {
                apps.push(UwpAppView {
                    name: moniker.clone(),
                    family: moniker.clone(),
                    sid: if key.starts_with("S-1-") {
                        key.clone()
                    } else {
                        String::new()
                    },
                    exempt: true,
                });
            }
        }
    }
    apps.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| a.family.cmp(&b.family))
    });
    apps.dedup_by(|a, b| a.family.eq_ignore_ascii_case(&b.family) && a.sid == b.sid);
    let exempt_count = apps.iter().filter(|app| app.exempt).count();
    Ok(json!({
        "kind": "uwp.list",
        "backend": backend.backend_name(),
        "elevated": backend.elevated(),
        "count": apps.len(),
        "exempt_count": exempt_count,
        "apps": apps,
    }))
}

fn refresh_payload(backend: &dyn UwpBackend, extra: Value) -> Result<Value, UwpFailure> {
    let mut payload = list_with_backend(backend)?;
    if let (Some(map), Some(extra_map)) = (payload.as_object_mut(), extra.as_object()) {
        for (key, value) in extra_map {
            map.insert(key.clone(), value.clone());
        }
    }
    Ok(payload)
}

fn apply_with_backend(
    backend: &dyn UwpBackend,
    target: Option<&UwpTarget>,
    all: bool,
    exempt: bool,
) -> Result<Value, UwpFailure> {
    if all {
        if exempt {
            let installed = backend
                .installed()
                .map_err(|err| UwpFailure::new("UWP_FAILED", err))?;
            let existing = backend
                .exemptions()
                .map_err(|err| UwpFailure::new("UWP_FAILED", err))?;
            let mut applied = 0u32;
            for app in installed {
                if exemption_matches(&app, &existing) {
                    continue;
                }
                let raw = if !app.sid.is_empty() {
                    app.sid.clone()
                } else if !app.family.is_empty() {
                    app.family.clone()
                } else {
                    continue;
                };
                let parsed = UwpTarget::parse(&raw)?;
                backend.add(&parsed)?;
                applied += 1;
            }
            return refresh_payload(
                backend,
                json!({ "action": "exempt_all", "changed": applied }),
            );
        }
        backend.clear()?;
        return refresh_payload(
            backend,
            json!({ "action": "restore_defaults", "changed": null }),
        );
    }
    let target = target.ok_or_else(|| {
        UwpFailure::new("BAD_PARAM", "provide a package family name, SID, or --all")
    })?;
    if exempt {
        backend.add(target)?;
    } else {
        backend.remove(target)?;
    }
    refresh_payload(
        backend,
        json!({
            "action": if exempt { "exempt" } else { "unexempt" },
            "target": target.as_str(),
        }),
    )
}

pub fn cli_list(home: &std::path::Path, mock: bool) -> Result<Value, AgentError> {
    require_read_gate(home)?;
    let result = if mock {
        list_with_backend(&memory_fixture())
    } else {
        system_list()
    };
    result.map_err(to_agent_error)
}

pub fn cli_exempt(
    home: &std::path::Path,
    target: Option<&str>,
    all: bool,
    exempt: bool,
    mock: bool,
) -> Result<Value, AgentError> {
    require_full_gate(home)?;
    let parsed = match target {
        Some(raw) => Some(UwpTarget::parse(raw).map_err(to_agent_error)?),
        None => None,
    };
    if parsed.is_none() && !all {
        return Err(AgentError::new("BAD_PARAM", "provide <sid|name> or --all"));
    }
    if parsed.is_some() && all {
        return Err(AgentError::new(
            "BAD_PARAM",
            "use either <sid|name> or --all, not both",
        ));
    }
    let result = if mock {
        apply_with_backend(&memory_fixture(), parsed.as_ref(), all, exempt)
    } else {
        system_apply(parsed.as_ref(), all, exempt)
    };
    result.map_err(to_agent_error)
}

pub fn cli_clear(home: &std::path::Path, mock: bool) -> Result<Value, AgentError> {
    require_full_gate(home)?;
    let result = if mock {
        clear_with_backend(&memory_fixture())
    } else {
        system_clear()
    };
    result.map_err(to_agent_error)
}

fn clear_with_backend(backend: &dyn UwpBackend) -> Result<Value, UwpFailure> {
    backend.clear()?;
    refresh_payload(backend, json!({ "action": "restore_defaults" }))
}

fn to_agent_error(failure: UwpFailure) -> AgentError {
    AgentError::new(failure.code, sanitize_external(&failure.message, 240))
}

fn elevation_result(elevated: bool) -> Result<(), UwpFailure> {
    if elevated {
        return Ok(());
    }
    Err(UwpFailure::new(
        "UWP_ELEVATION_REQUIRED",
        weir_text!(
            "UWP 回环豁免需要管理员权限：请以管理员身份运行 Weir 或终端后重试（不会自动弹出 UAC）",
            "UWP loopback exemptions require administrator rights: rerun Weir or the terminal as administrator (no UAC prompt is triggered automatically)"
        ),
    ))
}

fn ensure_elevated() -> Result<(), UwpFailure> {
    elevation_result(weir_contract::autostart::is_process_elevated())
}

pub fn system_list() -> Result<Value, UwpFailure> {
    list_with_backend(&SystemBackend)
}

pub fn system_apply(
    target: Option<&UwpTarget>,
    all: bool,
    exempt: bool,
) -> Result<Value, UwpFailure> {
    ensure_elevated()?;
    apply_with_backend(&SystemBackend, target, all, exempt)
}

pub fn system_clear() -> Result<Value, UwpFailure> {
    ensure_elevated()?;
    clear_with_backend(&SystemBackend)
}

/// Small deterministic fixture used by `--mock` CLI calls, UI demos and tests.
pub struct MemoryBackend {
    apps: std::cell::RefCell<Vec<UwpAppView>>,
    exemptions: std::cell::RefCell<BTreeMap<String, String>>,
    elevated: std::cell::Cell<bool>,
    fail_next: std::cell::Cell<bool>,
}

impl MemoryBackend {
    pub fn with_apps(apps: Vec<UwpAppView>, exempt: &[&str], elevated: bool) -> Self {
        let mut map = BTreeMap::new();
        for target in exempt {
            if let Some(app) = apps.iter().find(|app| {
                app.family.eq_ignore_ascii_case(target) || app.name.eq_ignore_ascii_case(target)
            }) {
                let key = if app.sid.is_empty() {
                    app.family.clone()
                } else {
                    app.sid.clone()
                };
                map.insert(key, app.family.clone());
            } else {
                map.insert((*target).to_string(), (*target).to_string());
            }
        }
        Self {
            apps: std::cell::RefCell::new(apps),
            exemptions: std::cell::RefCell::new(map),
            elevated: std::cell::Cell::new(elevated),
            fail_next: std::cell::Cell::new(false),
        }
    }

    pub fn fail_next(&self) {
        self.fail_next.set(true);
    }
}

impl UwpBackend for MemoryBackend {
    fn backend_name(&self) -> &'static str {
        "memory"
    }

    fn elevated(&self) -> bool {
        self.elevated.get()
    }

    fn installed(&self) -> Result<Vec<UwpAppView>, String> {
        Ok(self.apps.borrow().clone())
    }

    fn exemptions(&self) -> Result<BTreeMap<String, String>, String> {
        Ok(self.exemptions.borrow().clone())
    }

    fn add(&self, target: &UwpTarget) -> Result<(), UwpFailure> {
        if self.fail_next.replace(false) {
            return Err(UwpFailure::new("UWP_FAILED", "simulated backend failure"));
        }
        let apps = self.apps.borrow();
        let found = apps.iter().find(|app| match target {
            UwpTarget::Sid(sid) => app.sid.eq_ignore_ascii_case(sid),
            UwpTarget::Name(name) => {
                app.family.eq_ignore_ascii_case(name) || app.name.eq_ignore_ascii_case(name)
            }
        });
        let Some(app) = found else {
            return Err(UwpFailure::new(
                "UWP_FAILED",
                "package family or SID is not installed",
            ));
        };
        let key = if app.sid.is_empty() {
            app.family.clone()
        } else {
            app.sid.clone()
        };
        self.exemptions.borrow_mut().insert(key, app.family.clone());
        Ok(())
    }

    fn remove(&self, target: &UwpTarget) -> Result<(), UwpFailure> {
        if self.fail_next.replace(false) {
            return Err(UwpFailure::new("UWP_FAILED", "simulated backend failure"));
        }
        let apps = self.apps.borrow();
        let mut exemptions = self.exemptions.borrow_mut();
        let matched = apps.iter().find(|app| match target {
            UwpTarget::Sid(sid) => app.sid.eq_ignore_ascii_case(sid),
            UwpTarget::Name(name) => {
                app.family.eq_ignore_ascii_case(name) || app.name.eq_ignore_ascii_case(name)
            }
        });
        if let Some(app) = matched {
            exemptions.remove(&app.sid);
            exemptions.remove(&app.family);
            exemptions.retain(|key, value| {
                !key.eq_ignore_ascii_case(&app.family)
                    && !key.eq_ignore_ascii_case(&app.name)
                    && !value.eq_ignore_ascii_case(&app.family)
                    && !value.eq_ignore_ascii_case(&app.name)
            });
        } else {
            exemptions.retain(|key, value| {
                !key.eq_ignore_ascii_case(target.as_str())
                    && !value.eq_ignore_ascii_case(target.as_str())
            });
        }
        Ok(())
    }

    fn clear(&self) -> Result<(), UwpFailure> {
        if self.fail_next.replace(false) {
            return Err(UwpFailure::new("UWP_FAILED", "simulated backend failure"));
        }
        self.exemptions.borrow_mut().clear();
        Ok(())
    }
}

pub fn memory_fixture() -> MemoryBackend {
    MemoryBackend::with_apps(
        vec![
            UwpAppView {
                name: "Microsoft.WindowsStore".into(),
                family: "Microsoft.WindowsStore_8wekyb3d8bbwe".into(),
                sid: "S-1-15-2-1600000000-1-2-3-4-5-6".into(),
                exempt: false,
            },
            UwpAppView {
                name: "Microsoft.WindowsCalculator".into(),
                family: "Microsoft.WindowsCalculator_8wekyb3d8bbwe".into(),
                sid: "S-1-15-2-1600000000-7-8-9-10-11-12".into(),
                exempt: false,
            },
            UwpAppView {
                name: "Microsoft.Photos".into(),
                family: "Microsoft.Windows.Photos_8wekyb3d8bbwe".into(),
                sid: "S-1-15-2-1600000000-13-14-15-16-17-18".into(),
                exempt: false,
            },
            UwpAppView {
                name: "Microsoft.XboxApp".into(),
                family: "Microsoft.XboxApp_8wekyb3d8bbwe".into(),
                sid: "S-1-15-2-1600000000-19-20-21-22-23-24".into(),
                exempt: false,
            },
        ],
        &["Microsoft.WindowsStore_8wekyb3d8bbwe"],
        false,
    )
}

pub struct SystemBackend;

#[cfg(target_os = "windows")]
fn system_directory() -> Option<PathBuf> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    }
    let mut buffer = [0u16; 1024];
    let len = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if len == 0 || len >= buffer.len() {
        return None;
    }
    let path = PathBuf::from(String::from_utf16_lossy(&buffer[..len]));
    let is_system32 = path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("System32"));
    (path.is_absolute() && is_system32).then_some(path)
}

#[cfg(not(target_os = "windows"))]
fn system_directory() -> Option<PathBuf> {
    None
}

fn system32_tool(name: &str) -> PathBuf {
    #[cfg(target_os = "windows")]
    let base = system_directory().unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32"));
    #[cfg(not(target_os = "windows"))]
    let base = system_directory().unwrap_or_else(|| PathBuf::from("System32"));
    base.join(name)
}

fn decode_output(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    String::from_utf8_lossy(bytes).to_string()
}

fn run_checknet(args: &[String]) -> Result<(bool, String), String> {
    let exe = system32_tool("CheckNetIsolation.exe");
    if !exe.is_file() {
        return Err("CheckNetIsolation.exe was not found under System32".to_string());
    }
    let mut command = std::process::Command::new(&exe);
    command
        .arg("LoopbackExempt")
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000);
    }
    let output = command
        .output()
        .map_err(|err| format!("cannot run CheckNetIsolation.exe: {err}"))?;
    let mut text = decode_output(&output.stdout);
    let stderr = decode_output(&output.stderr);
    if !stderr.trim().is_empty() {
        text.push('\n');
        text.push_str(&stderr);
    }
    Ok((output.status.success(), text.trim().to_string()))
}

fn value_after_colon(line: &str) -> Option<String> {
    let (_, right) = line.split_once(':').or_else(|| line.split_once('：'))?;
    let value = right.trim();
    (!value.is_empty()).then(|| value.to_string())
}

fn parse_exemptions(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let mut pending_name = String::new();
    let mut pending_sid = String::new();
    let flush = |map: &mut BTreeMap<String, String>, name: &mut String, sid: &mut String| {
        if !sid.is_empty() {
            let moniker = if name.is_empty() {
                sid.clone()
            } else {
                name.clone()
            };
            map.insert(std::mem::take(sid), moniker);
        }
        name.clear();
        sid.clear();
    };
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            flush(&mut map, &mut pending_name, &mut pending_sid);
            continue;
        }
        let Some(value) = value_after_colon(trimmed) else {
            continue;
        };
        if value.starts_with("S-1-") {
            pending_sid = value;
        } else if pending_name.is_empty() {
            pending_name = value;
        }
    }
    flush(&mut map, &mut pending_name, &mut pending_sid);
    map
}

#[cfg(target_os = "windows")]
fn sid_to_string(bytes: &[u8]) -> Option<String> {
    use std::ffi::c_void;
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn ConvertSidToStringSidW(sid: *mut c_void, out: *mut *mut u16) -> i32;
        fn IsValidSid(sid: *mut c_void) -> i32;
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LocalFree(mem: *mut c_void) -> *mut c_void;
    }
    if !(8..=68).contains(&bytes.len()) {
        return None;
    }
    let mut words = [0usize; 9];
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), words.as_mut_ptr().cast::<u8>(), bytes.len());
    }
    let sid = words.as_mut_ptr().cast::<c_void>();
    if unsafe { IsValidSid(sid) } == 0 {
        return None;
    }
    let mut out: *mut u16 = std::ptr::null_mut();
    let ok = unsafe { ConvertSidToStringSidW(sid, &mut out) };
    if ok == 0 || out.is_null() {
        return None;
    }
    let mut len = 0usize;
    while unsafe { *out.add(len) } != 0 {
        len += 1;
    }
    let text = unsafe { String::from_utf16_lossy(std::slice::from_raw_parts(out, len)) };
    unsafe {
        LocalFree(out.cast::<c_void>());
    }
    Some(text)
}

#[cfg(not(target_os = "windows"))]
fn sid_to_string(_bytes: &[u8]) -> Option<String> {
    None
}

fn family_parts(key: &str) -> (String, String) {
    let parts: Vec<&str> = key.split('_').filter(|part| !part.is_empty()).collect();
    if parts.len() >= 2 {
        let name = parts[0].to_string();
        let family = format!("{}_{}", parts[0], parts[parts.len() - 1]);
        (name, family)
    } else {
        (key.to_string(), key.to_string())
    }
}

#[cfg(target_os = "windows")]
fn installed_from_registry() -> Result<Vec<UwpAppView>, String> {
    use winreg::RegKey;
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ};
    let root = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(APPX_PACKAGES_KEY, KEY_READ)
        .map_err(|err| format!("cannot open AppModel repository: {err}"))?;
    let mut apps = Vec::new();
    for key_name in root.enum_keys().flatten() {
        let Ok(sub) = root.open_subkey_with_flags(&key_name, KEY_READ) else {
            continue;
        };
        let (name, family) = family_parts(&key_name);
        let sid = sub
            .get_raw_value("PackageSid")
            .ok()
            .and_then(|raw| sid_to_string(&raw.bytes))
            .unwrap_or_default();
        apps.push(UwpAppView {
            name,
            family,
            sid,
            exempt: false,
        });
    }
    Ok(apps)
}

#[cfg(not(target_os = "windows"))]
fn installed_from_registry() -> Result<Vec<UwpAppView>, String> {
    Err("UWP packages are only available on Windows".to_string())
}

impl UwpBackend for SystemBackend {
    fn backend_name(&self) -> &'static str {
        "system"
    }

    fn elevated(&self) -> bool {
        weir_contract::autostart::is_process_elevated()
    }

    fn installed(&self) -> Result<Vec<UwpAppView>, String> {
        installed_from_registry()
    }

    fn exemptions(&self) -> Result<BTreeMap<String, String>, String> {
        let (ok, text) = run_checknet(&["-s".to_string()])?;
        if !ok {
            return Err(format!(
                "CheckNetIsolation -s failed: {}",
                sanitize_external(&text, 160)
            ));
        }
        Ok(parse_exemptions(&text))
    }

    fn add(&self, target: &UwpTarget) -> Result<(), UwpFailure> {
        run_write(&["-a".to_string(), target.checknet_flag()])
    }

    fn remove(&self, target: &UwpTarget) -> Result<(), UwpFailure> {
        run_write(&["-d".to_string(), target.checknet_flag()])
    }

    fn clear(&self) -> Result<(), UwpFailure> {
        run_write(&["-c".to_string()])
    }
}

fn run_write(args: &[String]) -> Result<(), UwpFailure> {
    let (ok, text) = run_checknet(args).map_err(|err| UwpFailure::new("UWP_FAILED", err))?;
    if ok {
        return Ok(());
    }
    Err(UwpFailure::new(
        "UWP_FAILED",
        format!(
            "CheckNetIsolation failed: {}",
            sanitize_external(&text, 200)
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "windows")]
    #[test]
    fn sid_to_string_rejects_empty_oversized_and_malformed_buffers() {
        assert!(sid_to_string(&[]).is_none());
        assert!(sid_to_string(&[0u8; 69]).is_none());
        assert!(sid_to_string(&[0u8; 12]).is_none());
        let mut invalid_subauth = [0u8; 12];
        invalid_subauth[0] = 1;
        invalid_subauth[1] = 255;
        assert!(sid_to_string(&invalid_subauth).is_none());
    }

    fn installed() -> Vec<UwpAppView> {
        vec![
            UwpAppView {
                name: "Microsoft.WindowsStore".into(),
                family: "Microsoft.WindowsStore_8wekyb3d8bbwe".into(),
                sid: "S-1-15-2-1-2-3-4-5-6".into(),
                exempt: false,
            },
            UwpAppView {
                name: "Microsoft.WindowsCalculator".into(),
                family: "Microsoft.WindowsCalculator_8wekyb3d8bbwe".into(),
                sid: "S-1-15-2-7-8-9-10-11-12".into(),
                exempt: false,
            },
        ]
    }

    #[test]
    fn target_validation_blocks_shell_metacharacters() {
        assert_eq!(
            UwpTarget::parse("Microsoft.WindowsStore_8wekyb3d8bbwe").unwrap(),
            UwpTarget::Name("Microsoft.WindowsStore_8wekyb3d8bbwe".into())
        );
        assert_eq!(
            UwpTarget::parse("S-1-15-2-1-2-3-4-5-6").unwrap(),
            UwpTarget::Sid("S-1-15-2-1-2-3-4-5-6".into())
        );
        for bad in [
            "",
            "a b",
            "app&calc",
            "app;calc",
            "app\"calc",
            "S-1-5-21-1",
            "S-1-15-2-x",
            "S-1-15-2-1\n-2",
        ] {
            assert!(UwpTarget::parse(bad).is_err(), "accepted {bad:?}");
        }
        assert_eq!(
            UwpTarget::parse("Microsoft.WindowsStore_8wekyb3d8bbwe")
                .unwrap()
                .checknet_flag(),
            "-n=Microsoft.WindowsStore_8wekyb3d8bbwe"
        );
        assert_eq!(
            UwpTarget::parse("S-1-15-2-1-2-3-4-5-6")
                .unwrap()
                .checknet_flag(),
            "-p=S-1-15-2-1-2-3-4-5-6"
        );
    }

    #[test]
    fn non_ascii_targets_are_rejected_without_panicking() {
        for (raw, expected_code) in [
            ("测试", "BAD_PARAM"),
            ("测", "BAD_PARAM"),
            ("测试应用", "BAD_PARAM"),
            ("应用_8wekyb3d8bbwe", "BAD_PARAM"),
            ("😀", "BAD_PARAM"),
            ("😀😀😀", "BAD_PARAM"),
            ("S-1-测", "BAD_PARAM"),
            ("S-1-15-2-1-2-3-4-\u{4e2d}", "BAD_PARAM"),
            ("微软.WindowsStore_8wekyb3d8bbwe", "BAD_PARAM"),
            ("abc测试def", "BAD_PARAM"),
            ("S-1-", "BAD_PARAM"),
        ] {
            let error = UwpTarget::parse(raw).expect_err("non-ASCII target must fail");
            assert_eq!(error.code, expected_code, "{raw:?}");
        }
        assert_eq!(
            UwpTarget::parse("S-1-15-2-1-2-3-4-5-6").unwrap(),
            UwpTarget::Sid("S-1-15-2-1-2-3-4-5-6".into())
        );
        assert_eq!(
            UwpTarget::parse("Microsoft.WindowsStore_8wekyb3d8bbwe").unwrap(),
            UwpTarget::Name("Microsoft.WindowsStore_8wekyb3d8bbwe".into())
        );
        assert_eq!(
            UwpTarget::parse("测试abc").expect_err("mixed").message,
            "UWP package family name contains unsupported characters"
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn system32_tool_resolves_from_windows_system_directory() {
        let dir =
            system_directory().expect("GetSystemDirectoryW must resolve the system directory");
        assert!(dir.is_absolute(), "{}", dir.display());
        assert!(
            dir.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.eq_ignore_ascii_case("System32")),
            "{}",
            dir.display()
        );
        let tool = system32_tool("CheckNetIsolation.exe");
        assert!(tool.is_absolute());
        assert_eq!(tool.parent(), Some(dir.as_path()));
        assert_eq!(
            tool.file_name().and_then(|name| name.to_str()),
            Some("CheckNetIsolation.exe")
        );
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn system32_tool_compiles_and_joins_tool_name_off_windows() {
        let tool = system32_tool("CheckNetIsolation.exe");
        assert_eq!(
            tool.file_name().and_then(|name| name.to_str()),
            Some("CheckNetIsolation.exe")
        );
        assert!(system_directory().is_none());
    }

    #[test]
    fn parses_localized_checknetisolation_listing() {
        let output = "List of Loopback Exemptions
[1] -----
    Name: microsoft.windowscamera_8wekyb3d8bbwe
    SID:  S-1-15-2-111-222
[2] -----
    Name: Microsoft.WindowsStore_8wekyb3d8bbwe
    SID:  S-1-15-2-333-444";
        let map = parse_exemptions(output);
        assert_eq!(
            map.get("S-1-15-2-111-222").map(String::as_str),
            Some("microsoft.windowscamera_8wekyb3d8bbwe")
        );
        assert_eq!(
            map.get("S-1-15-2-333-444").map(String::as_str),
            Some("Microsoft.WindowsStore_8wekyb3d8bbwe")
        );
    }

    #[test]
    fn memory_backend_lists_exempts_clears_and_restores() {
        let backend = MemoryBackend::with_apps(installed(), &["S-1-15-2-1-2-3-4-5-6"], true);
        let listed = list_with_backend(&backend).expect("list");
        assert_eq!(listed["count"], 2);
        assert_eq!(listed["exempt_count"], 1);
        assert_eq!(listed["elevated"], true);
        let apps = listed["apps"].as_array().unwrap();
        assert!(
            apps.iter()
                .any(|app| app["name"] == "Microsoft.WindowsStore" && app["exempt"] == true)
        );
        assert!(
            apps.iter()
                .any(|app| app["name"] == "Microsoft.WindowsCalculator" && app["exempt"] == false)
        );

        let added = apply_with_backend(
            &backend,
            Some(&UwpTarget::parse("Microsoft.WindowsCalculator_8wekyb3d8bbwe").unwrap()),
            false,
            true,
        )
        .expect("exempt one");
        assert_eq!(added["exempt_count"], 2);
        assert_eq!(added["action"], "exempt");

        let removed = apply_with_backend(
            &backend,
            Some(&UwpTarget::parse("S-1-15-2-1-2-3-4-5-6").unwrap()),
            false,
            false,
        )
        .expect("unexempt one");
        assert_eq!(removed["exempt_count"], 1);
        assert_eq!(removed["action"], "unexempt");

        backend.clear().expect("clear");
        let after_clear = list_with_backend(&backend).expect("list after clear");
        assert_eq!(after_clear["exempt_count"], 0);

        let all = apply_with_backend(&backend, None, true, true).expect("exempt all");
        assert_eq!(all["exempt_count"], 2);
        let reset = clear_with_backend(&backend).expect("restore defaults");
        assert_eq!(reset["exempt_count"], 0);
    }

    #[test]
    fn non_elevated_writes_return_clear_uac_hint_without_triggering_uac() {
        let failure = elevation_result(false).expect_err("must require elevation");
        assert_eq!(failure.code, "UWP_ELEVATION_REQUIRED");
        assert!(
            failure
                .message
                .contains(weir_text!("管理员", "administrator"))
        );
        assert!(elevation_result(true).is_ok());
    }

    #[test]
    fn failing_backend_returns_structured_error() {
        let backend = MemoryBackend::with_apps(installed(), &[], true);
        backend.fail_next();
        let failure = apply_with_backend(
            &backend,
            Some(&UwpTarget::parse("S-1-15-2-7-8-9-10-11-12").unwrap()),
            false,
            true,
        )
        .expect_err("simulated failure");
        assert_eq!(failure.code, "UWP_FAILED");
    }

    #[test]
    fn cli_handlers_enforce_read_and_full_gates() {
        let home = std::env::temp_dir().join(format!(
            "weir-uwp-gate-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(home.join("settings.json"), br#"{"agent_control":"off"}"#).unwrap();
        assert_eq!(cli_list(&home, true).unwrap_err().code, "AGENT_CONTROL_OFF");
        assert_eq!(
            cli_exempt(&home, Some("S-1-15-2-1-2-3-4-5-6"), false, true, true)
                .unwrap_err()
                .code,
            "AGENT_CONTROL_OFF"
        );
        std::fs::write(
            home.join("settings.json"),
            br#"{"agent_control":"read-only"}"#,
        )
        .unwrap();
        assert_eq!(cli_list(&home, true).expect("read allowed")["count"], 4);
        assert_eq!(
            cli_exempt(&home, Some("S-1-15-2-1-2-3-4-5-6"), false, true, true)
                .unwrap_err()
                .code,
            "AGENT_READ_ONLY"
        );
        assert_eq!(cli_clear(&home, true).unwrap_err().code, "AGENT_READ_ONLY");
        std::fs::write(home.join("settings.json"), br#"{"agent_control":"full"}"#).unwrap();
        let listed = cli_list(&home, true).expect("full read");
        assert_eq!(listed["backend"], "memory");
        let error = cli_exempt(&home, Some("bad name"), false, true, true).unwrap_err();
        assert_eq!(error.code, "BAD_PARAM");
        let _ = std::fs::remove_dir_all(&home);
    }
}
