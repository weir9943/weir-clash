//! Dual-mode per-user autostart management shared by the Weir shell and CLI.
//!
//! Two registration mechanisms are supported:
//!
//! * `user` (default, no UAC): writes a quoted `"<Weir.exe>" --autostart`
//!   command under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Weir`.
//! * `elevated` (one-time UAC): registers a per-user scheduled task named
//!   `WeirAutoStart` with an immediate logon trigger (no Explorer startup
//!   delay), battery restrictions disabled, no execution time limit and high
//!   start priority.
//!
//! RunLevel policy for the elevated task: the task is *registered* through a
//! one-time UAC consent, but the action runs with `LeastPrivilege` so the
//! launched `Weir.exe` keeps the normal user token. Running the UI elevated
//! would create `runtime/` files, logs and `run/control.json` owned by the
//! Administrators group and expose the shell to UIPI quirks, which can break
//! the unelevated CLI and MCP bridge. Installing the TUN service is a separate
//! system-level concern handled by `weir-tun-service` and stays untouched.
//!
//! The module is backend-injected ([`AutostartBackend`]) so all state-machine
//! rules (mutual exclusion, path drift, double registration, XML escaping)
//! are unit-testable without touching the real registry or Task Scheduler.

use std::cell::{Cell, RefCell};
use std::path::Path;

use serde::Serialize;

use crate::weir_text;

pub const AUTOSTART_RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
pub const AUTOSTART_RUN_VALUE: &str = "Weir";
pub const AUTOSTART_TASK_NAME: &str = "WeirAutoStart";
pub const AUTOSTART_FLAG: &str = "--autostart";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AutostartMode {
    #[default]
    Off,
    User,
    Elevated,
}

impl AutostartMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::User => "user",
            Self::Elevated => "elevated",
        }
    }

    pub fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "user" => Self::User,
            "elevated" => Self::Elevated,
            _ => Self::Off,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutostartFailure {
    pub code: &'static str,
    pub message: String,
}

impl AutostartFailure {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    fn from_backend(err: String) -> Self {
        Self::new("AUTOSTART_FAILED", err)
    }
}

/// Read-only snapshot of the real system registration state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AutostartStatus {
    pub current_exe: String,
    pub run_registered: bool,
    pub run_command: String,
    pub run_matches_current: bool,
    pub task_registered: bool,
    pub task_command: String,
    pub task_matches_current: bool,
    pub path_drift: bool,
    pub double_registered: bool,
}

impl AutostartStatus {
    pub fn detected_mode(&self) -> AutostartMode {
        match (self.run_registered, self.task_registered) {
            (false, false) => AutostartMode::Off,
            (true, false) => AutostartMode::User,
            (false, true) => AutostartMode::Elevated,
            (true, true) => AutostartMode::Elevated,
        }
    }

    pub fn healthy_for(&self, mode: AutostartMode) -> bool {
        match mode {
            AutostartMode::Off => !self.run_registered && !self.task_registered,
            AutostartMode::User => {
                self.run_registered && self.run_matches_current && !self.task_registered
            }
            AutostartMode::Elevated => {
                self.task_registered && self.task_matches_current && !self.run_registered
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedCommand {
    pub exe: String,
    pub has_autostart_flag: bool,
}

/// Parses a Run value or task action command line into its executable path and
/// flags. Quoted paths are required for our own writes; unquoted legacy values
/// are split on the first whitespace.
pub fn parse_command_line(command: &str) -> Option<ParsedCommand> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (exe, rest) = if let Some(after_quote) = trimmed.strip_prefix('"') {
        let end = after_quote.find('"')?;
        (after_quote[..end].to_string(), &after_quote[end + 1..])
    } else {
        match trimmed.find(char::is_whitespace) {
            Some(ix) => (trimmed[..ix].to_string(), &trimmed[ix..]),
            None => (trimmed.to_string(), ""),
        }
    };
    if exe.is_empty() {
        return None;
    }
    let has_autostart_flag = rest
        .split_whitespace()
        .any(|token| token.eq_ignore_ascii_case(AUTOSTART_FLAG));
    Some(ParsedCommand {
        exe,
        has_autostart_flag,
    })
}

pub fn same_exe_path(a: &str, b: &str) -> bool {
    fn normalize(value: &str) -> String {
        let trimmed = value.trim().trim_matches('"');
        let trimmed = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
        trimmed
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    }
    !a.trim().is_empty() && normalize(a) == normalize(b)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum InstallLocation {
    /// Under `%LOCALAPPDATA%` (per-user installer default).
    PerUser,
    /// Any other non-system, non-temporary local folder (portable layout).
    Portable,
}

impl InstallLocation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PerUser => "per-user",
            Self::Portable => "portable",
        }
    }
}

fn env_dir(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().replace('/', "\\"))
        .map(|value| value.trim_end_matches('\\').to_ascii_lowercase())
        .filter(|value| !value.is_empty())
}

/// Boundary check for `%LOCALAPPDATA%` and portable layouts.
///
/// The elevated task only elevates the one-time `schtasks` registration; its
/// action runs with `LeastPrivilege`, so `runtime/` and `run/control.json`
/// stay owned and writable by the normal user token in both layouts. Paths in
/// temporary or Windows system folders are rejected because they are either
/// ephemeral or writable by other principals.
pub fn install_location(exe: &Path) -> Result<InstallLocation, String> {
    let text = exe
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    for name in ["TEMP", "TMP"] {
        if let Some(dir) = env_dir(name)
            && (text == dir || text.starts_with(&format!("{dir}\\")))
        {
            return Err(weir_text!(
                "拒绝把临时目录中的可执行文件注册为自启目标",
                "Refusing to autostart an executable from a temporary directory"
            )
            .to_string());
        }
    }
    if let Some(windir) = env_dir("WINDIR")
        && (text == windir || text.starts_with(&format!("{windir}\\")))
    {
        return Err(weir_text!(
            "拒绝把 Windows 系统目录中的可执行文件注册为自启目标",
            "Refusing to autostart an executable from the Windows system directory"
        )
        .to_string());
    }
    if let Some(local) = env_dir("LOCALAPPDATA")
        && text.starts_with(&format!("{local}\\"))
    {
        return Ok(InstallLocation::PerUser);
    }
    Ok(InstallLocation::Portable)
}

/// Lexical validation for an executable path that will be persisted into the
/// registry or an elevated scheduled task.
pub fn validate_exe_path(exe: &Path) -> Result<(), String> {
    let text = exe.to_string_lossy();
    if text.is_empty() {
        return Err(weir_text!("可执行文件路径为空", "Executable path is empty").to_string());
    }
    if text.starts_with(r"\\") {
        return Err(weir_text!(
            "不支持网络路径或设备路径作为自启目标",
            "Network or device paths cannot be used for autostart"
        )
        .to_string());
    }
    if !exe.is_absolute() {
        return Err(weir_text!(
            "自启目标必须是绝对路径",
            "Autostart target must be an absolute path"
        )
        .to_string());
    }
    if text.chars().any(|ch| ch.is_control() || ch == '"') {
        return Err(weir_text!(
            "自启路径包含不支持的字符",
            "Autostart path contains unsupported characters"
        )
        .to_string());
    }
    let Some(name) = exe.file_name().and_then(|name| name.to_str()) else {
        return Err(
            weir_text!("自启路径缺少文件名", "Autostart path has no file name").to_string(),
        );
    };
    let valid_name = name.eq_ignore_ascii_case(crate::UI_EXE_NAME)
        || name.eq_ignore_ascii_case(crate::LEGACY_UI_EXE_NAME);
    if !valid_name {
        return Err(weir_text!(
            "自启目标必须是 Weir.exe",
            "Autostart target must be Weir.exe"
        )
        .to_string());
    }
    install_location(exe)?;
    Ok(())
}

fn utf16le_units(bytes: &[u8]) -> Vec<u16> {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect()
}

pub fn run_command_line(exe: &Path) -> String {
    format!("\"{}\" {}", exe.display(), AUTOSTART_FLAG)
}

fn xml_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn validate_sid(sid: &str) -> Result<(), String> {
    let body = sid.strip_prefix("S-1-").unwrap_or("");
    let valid = !body.is_empty()
        && body
            .split('-')
            .all(|part| !part.is_empty() && part.chars().all(|ch| ch.is_ascii_digit()));
    if !valid {
        return Err(weir_text!(
            "当前用户 SID 无效，拒绝生成计划任务",
            "Current user SID is invalid; refusing to build the scheduled task"
        )
        .to_string());
    }
    Ok(())
}

/// Builds the `WeirAutoStart` Task Scheduler XML definition (schema 1.2).
///
/// The task action deliberately uses `LeastPrivilege`: UAC is only required to
/// register the fast logon task (the admin boundary), while the launched shell
/// runs as the normal user so `runtime/` and `run/control.json` stay readable
/// and writable by the unelevated CLI/MCP.
pub fn task_xml(exe: &Path, user_sid: &str) -> Result<String, String> {
    validate_exe_path(exe)?;
    validate_sid(user_sid)?;
    let Some(workdir) = exe.parent() else {
        return Err(weir_text!("自启路径缺少目录", "Autostart path has no directory").to_string());
    };
    let command = xml_escape(&exe.to_string_lossy());
    let directory = xml_escape(&workdir.to_string_lossy());
    let sid = xml_escape(user_sid);
    let mut xml = String::new();
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n");
    xml.push_str(
        "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n",
    );
    xml.push_str("  <RegistrationInfo>\n");
    xml.push_str("    <Author>Weir</Author>\n");
    xml.push_str("    <Description>Weir fast autostart at user logon</Description>\n");
    xml.push_str(&format!("    <URI>\\{AUTOSTART_TASK_NAME}</URI>\n"));
    xml.push_str("  </RegistrationInfo>\n");
    xml.push_str("  <Triggers>\n");
    xml.push_str("    <LogonTrigger>\n");
    xml.push_str("      <Enabled>true</Enabled>\n");
    xml.push_str(&format!("      <UserId>{sid}</UserId>\n"));
    xml.push_str("      <Delay>PT0S</Delay>\n");
    xml.push_str("    </LogonTrigger>\n");
    xml.push_str("  </Triggers>\n");
    xml.push_str("  <Principals>\n");
    xml.push_str("    <Principal id=\"Author\">\n");
    xml.push_str(&format!("      <UserId>{sid}</UserId>\n"));
    xml.push_str("      <LogonType>InteractiveToken</LogonType>\n");
    xml.push_str("      <RunLevel>LeastPrivilege</RunLevel>\n");
    xml.push_str("    </Principal>\n");
    xml.push_str("  </Principals>\n");
    xml.push_str("  <Settings>\n");
    xml.push_str("    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n");
    xml.push_str("    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n");
    xml.push_str("    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n");
    xml.push_str("    <AllowHardTerminate>true</AllowHardTerminate>\n");
    xml.push_str("    <StartWhenAvailable>true</StartWhenAvailable>\n");
    xml.push_str("    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\n");
    xml.push_str("    <IdleSettings>\n");
    xml.push_str("      <StopOnIdleEnd>false</StopOnIdleEnd>\n");
    xml.push_str("      <RestartOnIdle>false</RestartOnIdle>\n");
    xml.push_str("    </IdleSettings>\n");
    xml.push_str("    <AllowStartOnDemand>true</AllowStartOnDemand>\n");
    xml.push_str("    <Enabled>true</Enabled>\n");
    xml.push_str("    <Hidden>false</Hidden>\n");
    xml.push_str("    <RunOnlyIfIdle>false</RunOnlyIfIdle>\n");
    xml.push_str("    <WakeToRun>false</WakeToRun>\n");
    xml.push_str("    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\n");
    xml.push_str("    <Priority>4</Priority>\n");
    xml.push_str("  </Settings>\n");
    xml.push_str("  <Actions Context=\"Author\">\n");
    xml.push_str("    <Exec>\n");
    xml.push_str(&format!("      <Command>{command}</Command>\n"));
    xml.push_str(&format!("      <Arguments>{AUTOSTART_FLAG}</Arguments>\n"));
    xml.push_str(&format!(
        "      <WorkingDirectory>{directory}</WorkingDirectory>\n"
    ));
    xml.push_str("    </Exec>\n");
    xml.push_str("  </Actions>\n");
    xml.push_str("</Task>\n");
    Ok(xml)
}

/// Encodes task XML as UTF-16 LE with a BOM, the canonical `schtasks /XML`
/// input encoding produced by Windows Task Scheduler exports.
pub fn encode_task_xml(xml: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(2 + xml.len() * 2);
    bytes.extend_from_slice(&[0xFF, 0xFE]);
    for unit in xml.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

/// Extracts the `<Command>` value from a Task Scheduler XML document.
pub fn extract_task_command(xml: &str) -> Option<String> {
    let start = xml.find("<Command>")? + "<Command>".len();
    let end = xml[start..].find("</Command>")? + start;
    let raw = xml[start..end].trim();
    if raw.is_empty() {
        return None;
    }
    Some(
        raw.replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
            .replace("&amp;", "&"),
    )
}

/// Injectable persistence boundary. `SystemBackend` talks to the real Windows
/// registry / Task Scheduler; `MemoryBackend` backs unit tests.
pub trait AutostartBackend {
    fn read_run_value(&self) -> Result<Option<String>, String>;
    fn write_run_value(&self, command: &str) -> Result<(), String>;
    fn delete_run_value(&self) -> Result<(), String>;
    /// Returns the registered task action command, or `None` when the task
    /// does not exist (read-only probe).
    fn read_task_command(&self) -> Result<Option<String>, String>;
    fn register_task(&self, xml: &str) -> Result<(), AutostartFailure>;
    fn delete_task(&self) -> Result<(), AutostartFailure>;
    fn current_user_sid(&self) -> Option<String>;
}

/// Read-only probe for registration state, path drift and double registration.
pub fn probe(backend: &dyn AutostartBackend, current_exe: &Path) -> AutostartStatus {
    let run_value = backend.read_run_value().ok().flatten();
    let task_command = backend.read_task_command().ok().flatten();
    let current = current_exe.to_string_lossy().to_string();
    let (run_registered, run_command, run_matches_current) = match run_value {
        Some(command) => {
            let matches = parse_command_line(&command).is_some_and(|parsed| {
                parsed.has_autostart_flag && same_exe_path(&parsed.exe, &current)
            });
            (true, command, matches)
        }
        None => (false, String::new(), false),
    };
    let (task_registered, task_command, task_matches_current) = match task_command {
        Some(command) => {
            let matches = same_exe_path(&command, &current);
            (true, command, matches)
        }
        None => (false, String::new(), false),
    };
    let path_drift =
        (run_registered && !run_matches_current) || (task_registered && !task_matches_current);
    AutostartStatus {
        current_exe: current,
        run_registered,
        run_command,
        run_matches_current,
        task_registered,
        task_command,
        task_matches_current,
        path_drift,
        double_registered: run_registered && task_registered,
    }
}

/// Applies one autostart mode with strict mutual exclusion:
///
/// * `Off`: removes the Run value and the scheduled task (when present).
/// * `User`: removes a residual scheduled task first, then writes the quoted
///   `"<Weir.exe>" --autostart` Run value.
/// * `Elevated`: removes a residual Run value first, then registers the
///   `WeirAutoStart` scheduled task.
pub fn apply(
    backend: &dyn AutostartBackend,
    mode: AutostartMode,
    current_exe: &Path,
) -> Result<(), AutostartFailure> {
    match mode {
        AutostartMode::Off => {
            let run_present = backend
                .read_run_value()
                .map_err(AutostartFailure::from_backend)?
                .is_some();
            if run_present {
                backend
                    .delete_run_value()
                    .map_err(AutostartFailure::from_backend)?;
            }
            let task_present = backend
                .read_task_command()
                .map_err(AutostartFailure::from_backend)?
                .is_some();
            if task_present {
                backend.delete_task()?;
            }
        }
        AutostartMode::User => {
            validate_exe_path(current_exe).map_err(AutostartFailure::from_backend)?;
            let task_present = backend
                .read_task_command()
                .map_err(AutostartFailure::from_backend)?
                .is_some();
            if task_present {
                backend.delete_task()?;
            }
            let command = run_command_line(current_exe);
            backend
                .write_run_value(&command)
                .map_err(AutostartFailure::from_backend)?;
        }
        AutostartMode::Elevated => {
            validate_exe_path(current_exe).map_err(AutostartFailure::from_backend)?;
            let run_present = backend
                .read_run_value()
                .map_err(AutostartFailure::from_backend)?
                .is_some();
            if run_present {
                backend
                    .delete_run_value()
                    .map_err(AutostartFailure::from_backend)?;
            }
            let sid = backend.current_user_sid().ok_or_else(|| {
                AutostartFailure::new(
                    "AUTOSTART_FAILED",
                    weir_text!(
                        "无法读取当前用户 SID，不能注册极速自启",
                        "Cannot read the current user SID; fast autostart was not registered"
                    ),
                )
            })?;
            let xml = task_xml(current_exe, &sid).map_err(AutostartFailure::from_backend)?;
            backend.register_task(&xml)?;
        }
    }
    Ok(())
}

/// In-memory backend used by unit tests across the workspace.
pub struct MemoryBackend {
    run: RefCell<Option<String>>,
    task_xml: RefCell<Option<String>>,
    sid: RefCell<String>,
    pub task_delete_needs_elevation: Cell<bool>,
    pub task_register_needs_elevation: Cell<bool>,
    pub fail_run_write: Cell<bool>,
}

impl Default for MemoryBackend {
    fn default() -> Self {
        Self::with_state(None, None)
    }
}

impl MemoryBackend {
    pub fn with_state(run: Option<&str>, task_xml: Option<&str>) -> Self {
        Self {
            run: RefCell::new(run.map(str::to_string)),
            task_xml: RefCell::new(task_xml.map(str::to_string)),
            sid: RefCell::new("S-1-5-21-0-0-0-1001".to_string()),
            task_delete_needs_elevation: Cell::new(false),
            task_register_needs_elevation: Cell::new(false),
            fail_run_write: Cell::new(false),
        }
    }

    pub fn run_value(&self) -> Option<String> {
        self.run.borrow().clone()
    }

    pub fn task_xml_value(&self) -> Option<String> {
        self.task_xml.borrow().clone()
    }
}

impl AutostartBackend for MemoryBackend {
    fn read_run_value(&self) -> Result<Option<String>, String> {
        Ok(self.run.borrow().clone())
    }

    fn write_run_value(&self, command: &str) -> Result<(), String> {
        if self.fail_run_write.get() {
            return Err("simulated registry write failure".to_string());
        }
        *self.run.borrow_mut() = Some(command.to_string());
        Ok(())
    }

    fn delete_run_value(&self) -> Result<(), String> {
        *self.run.borrow_mut() = None;
        Ok(())
    }

    fn read_task_command(&self) -> Result<Option<String>, String> {
        Ok(self
            .task_xml
            .borrow()
            .as_deref()
            .and_then(extract_task_command))
    }

    fn register_task(&self, xml: &str) -> Result<(), AutostartFailure> {
        if self.task_register_needs_elevation.get() {
            return Err(AutostartFailure::new(
                "AUTOSTART_ELEVATION_REQUIRED",
                "simulated elevation required",
            ));
        }
        *self.task_xml.borrow_mut() = Some(xml.to_string());
        Ok(())
    }

    fn delete_task(&self) -> Result<(), AutostartFailure> {
        if self.task_delete_needs_elevation.get() {
            return Err(AutostartFailure::new(
                "AUTOSTART_ELEVATION_REQUIRED",
                "simulated elevation required",
            ));
        }
        *self.task_xml.borrow_mut() = None;
        Ok(())
    }

    fn current_user_sid(&self) -> Option<String> {
        Some(self.sid.borrow().clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exe(path: &str) -> std::path::PathBuf {
        std::path::PathBuf::from(path)
    }

    #[test]
    fn mode_parses_known_values_and_defaults_to_off() {
        assert_eq!(AutostartMode::parse("off"), AutostartMode::Off);
        assert_eq!(AutostartMode::parse("user"), AutostartMode::User);
        assert_eq!(AutostartMode::parse(" Elevated "), AutostartMode::Elevated);
        assert_eq!(AutostartMode::parse("bogus"), AutostartMode::Off);
        assert_eq!(AutostartMode::default(), AutostartMode::Off);
        assert_eq!(AutostartMode::User.as_str(), "user");
    }

    #[test]
    fn exe_path_validation_rejects_dangerous_shapes() {
        assert!(validate_exe_path(&exe(r"C:\Apps\Weir\Weir.exe")).is_ok());
        assert!(validate_exe_path(&exe(r"C:\src\weir\weir-prototype.exe")).is_ok());
        assert!(validate_exe_path(&exe(r"relative\Weir.exe")).is_err());
        assert!(validate_exe_path(&exe(r"\\server\share\Weir.exe")).is_err());
        assert!(validate_exe_path(&exe(r"C:\Apps\Weir\evil.exe")).is_err());
        assert!(validate_exe_path(&exe(r"C:\Apps\Weir\Weir.exe")).is_ok());
        let injected = std::path::PathBuf::from("C:\\Apps\\We\"ir\\Weir.exe");
        assert!(validate_exe_path(&injected).is_err());
    }

    #[test]
    fn install_location_classifies_per_user_portable_and_rejects_temp() {
        let local = std::env::var("LOCALAPPDATA").expect("LOCALAPPDATA");
        let per_user = std::path::PathBuf::from(local)
            .join("Programs")
            .join("Weir")
            .join("Weir.exe");
        assert_eq!(
            install_location(&per_user).unwrap(),
            InstallLocation::PerUser
        );
        assert_eq!(
            install_location(&exe(r"D:\Tools\Weir\Weir.exe")).unwrap(),
            InstallLocation::Portable
        );
        let temp_exe = std::env::temp_dir().join("Weir.exe");
        assert!(install_location(&temp_exe).is_err());
        assert!(validate_exe_path(&temp_exe).is_err());
    }

    #[test]
    fn command_line_round_trips_quoted_paths_and_flags() {
        let command = run_command_line(&exe(r"C:\Program Files\Weir\Weir.exe"));
        assert_eq!(command, r#""C:\Program Files\Weir\Weir.exe" --autostart"#);
        let parsed = parse_command_line(&command).expect("parse");
        assert_eq!(parsed.exe, r"C:\Program Files\Weir\Weir.exe");
        assert!(parsed.has_autostart_flag);
        let legacy = parse_command_line(r#""C:\Weir\Weir.exe" --minimized"#).expect("legacy");
        assert!(!legacy.has_autostart_flag);
        assert!(parse_command_line("   ").is_none());
        assert!(parse_command_line("\"unterminated").is_none());
    }

    #[test]
    fn exe_path_comparison_is_case_and_slash_insensitive() {
        assert!(same_exe_path(
            r"C:\Apps\Weir\Weir.exe",
            r"c:/apps/weir/WEIR.EXE"
        ));
        assert!(same_exe_path(
            r"\\?\C:\Apps\Weir\Weir.exe",
            r"C:\Apps\Weir\Weir.exe"
        ));
        assert!(!same_exe_path(
            r"C:\Apps\Weir\Weir.exe",
            r"D:\Apps\Weir\Weir.exe"
        ));
        assert!(!same_exe_path("", ""));
    }

    #[test]
    fn task_xml_encodes_fast_logon_trigger_and_policy() {
        let xml = task_xml(&exe(r"C:\Apps\Weir\Weir.exe"), "S-1-5-21-0-0-0-1001").expect("xml");
        assert!(xml.contains("<LogonTrigger>"));
        assert!(xml.contains("<Delay>PT0S</Delay>"));
        assert!(xml.contains("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"));
        assert!(xml.contains("<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>"));
        assert!(xml.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
        assert!(xml.contains("<Priority>4</Priority>"));
        assert!(xml.contains("<RunLevel>LeastPrivilege</RunLevel>"));
        assert!(xml.contains("<Command>C:\\Apps\\Weir\\Weir.exe</Command>"));
        assert!(xml.contains("<Arguments>--autostart</Arguments>"));
        assert!(xml.contains("<URI>\\WeirAutoStart</URI>"));
        assert_eq!(
            extract_task_command(&xml).as_deref(),
            Some(r"C:\Apps\Weir\Weir.exe")
        );
    }

    #[test]
    fn task_xml_escapes_xml_metacharacters() {
        let xml = task_xml(&exe(r"C:\A&B\Weir<1>\Weir.exe"), "S-1-5-21-0-0-0-1001").expect("xml");
        assert!(xml.contains("<Command>C:\\A&amp;B\\Weir&lt;1&gt;\\Weir.exe</Command>"));
        assert_eq!(
            extract_task_command(&xml).as_deref(),
            Some(r"C:\A&B\Weir<1>\Weir.exe")
        );
        assert!(task_xml(&exe(r"C:\Apps\Weir\Weir.exe"), "S-1-5-21;evil").is_err());
    }

    #[test]
    fn task_xml_utf16_round_trip_keeps_content() {
        let xml = task_xml(&exe(r"C:\Apps\Weir\Weir.exe"), "S-1-5-21-0-0-0-1001").expect("xml");
        let encoded = encode_task_xml(&xml);
        assert_eq!(&encoded[..2], &[0xFF, 0xFE]);
        let units = super::utf16le_units(&encoded[2..]);
        assert_eq!(String::from_utf16(&units).expect("utf16"), xml);
    }

    #[test]
    fn apply_user_writes_run_value_and_removes_task() {
        let backend = MemoryBackend::default();
        let current = exe(r"C:\Apps\Weir\Weir.exe");
        apply(&backend, AutostartMode::User, &current).expect("apply user");
        assert_eq!(
            backend.run_value().as_deref(),
            Some(r#""C:\Apps\Weir\Weir.exe" --autostart"#)
        );
        assert!(backend.task_xml_value().is_none());
        let status = probe(&backend, &current);
        assert!(status.run_registered && status.run_matches_current);
        assert!(!status.task_registered);
        assert!(!status.path_drift && !status.double_registered);
        assert!(status.healthy_for(AutostartMode::User));
    }

    #[test]
    fn apply_elevated_registers_task_and_removes_run_value() {
        let backend = MemoryBackend::with_state(Some(r#""C:\Old\Weir.exe" --autostart"#), None);
        let current = exe(r"C:\Apps\Weir\Weir.exe");
        apply(&backend, AutostartMode::Elevated, &current).expect("apply elevated");
        assert!(backend.run_value().is_none());
        assert!(backend.task_xml_value().is_some());
        let status = probe(&backend, &current);
        assert!(status.task_registered && status.task_matches_current);
        assert!(!status.run_registered);
        assert!(status.healthy_for(AutostartMode::Elevated));
    }

    #[test]
    fn switching_modes_never_leaves_double_registration() {
        let current = exe(r"C:\Apps\Weir\Weir.exe");
        let backend = MemoryBackend::default();
        apply(&backend, AutostartMode::Elevated, &current).expect("elevated");
        apply(&backend, AutostartMode::User, &current).expect("user");
        let status = probe(&backend, &current);
        assert!(!status.double_registered);
        assert!(status.healthy_for(AutostartMode::User));

        apply(&backend, AutostartMode::Elevated, &current).expect("elevated again");
        apply(&backend, AutostartMode::Off, &current).expect("off");
        let status = probe(&backend, &current);
        assert!(!status.run_registered && !status.task_registered);
        assert!(status.healthy_for(AutostartMode::Off));
    }

    #[test]
    fn switching_to_user_requires_elevation_when_task_removal_is_denied() {
        let current = exe(r"C:\Apps\Weir\Weir.exe");
        let backend = MemoryBackend::default();
        apply(&backend, AutostartMode::Elevated, &current).expect("elevated");
        backend.task_delete_needs_elevation.set(true);
        let failure = apply(&backend, AutostartMode::User, &current).expect_err("needs UAC");
        assert_eq!(failure.code, "AUTOSTART_ELEVATION_REQUIRED");
        assert!(backend.run_value().is_none());
        assert!(backend.task_xml_value().is_some());
        backend.task_delete_needs_elevation.set(false);
        apply(&backend, AutostartMode::User, &current).expect("retry user");
        assert!(backend.run_value().is_some());
        assert!(backend.task_xml_value().is_none());
    }

    #[test]
    fn probe_detects_path_drift_and_double_registration() {
        let current = exe(r"C:\New\Weir.exe");
        let backend = MemoryBackend::with_state(
            Some(r#""C:\Old\Weir.exe" --autostart"#),
            Some(&task_xml(&exe(r"C:\Old\Weir.exe"), "S-1-5-21-0-0-0-1001").unwrap()),
        );
        let status = probe(&backend, &current);
        assert!(status.run_registered && status.task_registered);
        assert!(status.double_registered);
        assert!(status.path_drift);
        assert!(!status.run_matches_current && !status.task_matches_current);
        assert!(!status.healthy_for(AutostartMode::User));
        assert!(!status.healthy_for(AutostartMode::Elevated));
    }

    #[test]
    fn legacy_minimized_run_value_is_reported_as_drift() {
        let current = exe(r"C:\Apps\Weir\Weir.exe");
        let backend =
            MemoryBackend::with_state(Some(r#""C:\Apps\Weir\Weir.exe" --minimized"#), None);
        let status = probe(&backend, &current);
        assert!(status.run_registered);
        assert!(!status.run_matches_current);
        assert!(status.path_drift);
    }
}

#[cfg(target_os = "windows")]
mod windows_impl {
    use std::ffi::c_void;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};

    use crate::weir_text;

    use super::{
        AUTOSTART_RUN_KEY, AUTOSTART_RUN_VALUE, AUTOSTART_TASK_NAME, AutostartBackend,
        AutostartFailure, encode_task_xml, extract_task_command,
    };

    type Handle = *mut c_void;
    type Hkey = *mut c_void;
    const HKEY_CURRENT_USER: Hkey = 0x8000_0001usize as Hkey;
    const KEY_QUERY_VALUE: u32 = 0x0001;
    const KEY_SET_VALUE: u32 = 0x0002;
    const REG_SZ: u32 = 1;
    const REG_EXPAND_SZ: u32 = 2;
    const ERROR_FILE_NOT_FOUND: i32 = 2;
    const ERROR_MORE_DATA: i32 = 234;
    const ERROR_SUCCESS: i32 = 0;
    const CR_PROC_NO_WINDOW: u32 = 0x0800_0000;
    const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;
    const ERROR_CANCELLED: u32 = 1223;
    const WAIT_OBJECT_0: u32 = 0;
    const PROCESS_WAIT_MS: u32 = 30_000;

    #[repr(C)]
    struct ShellExecuteInfoW {
        cb_size: u32,
        f_mask: u32,
        hwnd: *mut c_void,
        lp_verb: *const u16,
        lp_file: *const u16,
        lp_parameters: *const u16,
        lp_directory: *const u16,
        n_show: i32,
        h_inst_app: *mut c_void,
        lp_id_list: *mut c_void,
        lp_class: *const u16,
        hkey_class: *mut c_void,
        dw_hot_key: u32,
        h_icon_or_monitor: *mut c_void,
        h_process: *mut c_void,
    }

    #[repr(C)]
    #[derive(Default)]
    struct TokenElevation {
        token_is_elevated: u32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> Handle;
        fn CloseHandle(handle: Handle) -> i32;
        fn LocalFree(mem: *mut c_void) -> *mut c_void;
        fn GetLastError() -> u32;
        fn WaitForSingleObject(handle: Handle, ms: u32) -> u32;
        fn GetExitCodeProcess(handle: Handle, code: *mut u32) -> i32;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegOpenKeyExW(
            key: Hkey,
            sub_key: *const u16,
            options: u32,
            sam: u32,
            result: *mut Hkey,
        ) -> i32;
        fn RegQueryValueExW(
            key: Hkey,
            value_name: *const u16,
            reserved: *mut u32,
            value_type: *mut u32,
            data: *mut u8,
            data_len: *mut u32,
        ) -> i32;
        fn RegSetValueExW(
            key: Hkey,
            value_name: *const u16,
            reserved: u32,
            value_type: u32,
            data: *const u8,
            data_len: u32,
        ) -> i32;
        fn RegDeleteValueW(key: Hkey, value_name: *const u16) -> i32;
        fn RegCloseKey(key: Hkey) -> i32;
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

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn ShellExecuteExW(info: *mut ShellExecuteInfoW) -> i32;
    }

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn schtasks_exe() -> PathBuf {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        PathBuf::from(root).join("System32").join("schtasks.exe")
    }

    fn read_reg_string(key: &str, value: &str) -> Result<Option<String>, String> {
        unsafe {
            let mut handle: Hkey = std::ptr::null_mut();
            let sub = wide(key);
            let rc = RegOpenKeyExW(
                HKEY_CURRENT_USER,
                sub.as_ptr(),
                0,
                KEY_QUERY_VALUE,
                &mut handle,
            );
            if rc == ERROR_FILE_NOT_FOUND {
                return Ok(None);
            }
            if rc != ERROR_SUCCESS {
                return Err(format!("RegOpenKeyExW failed with code {rc}"));
            }
            let name = wide(value);
            let mut value_type = 0u32;
            let mut len = 0u32;
            let mut rc = RegQueryValueExW(
                handle,
                name.as_ptr(),
                std::ptr::null_mut(),
                &mut value_type,
                std::ptr::null_mut(),
                &mut len,
            );
            if rc != ERROR_SUCCESS && rc != ERROR_MORE_DATA {
                RegCloseKey(handle);
                return if rc == ERROR_FILE_NOT_FOUND {
                    Ok(None)
                } else {
                    Err(format!("RegQueryValueExW size query failed with code {rc}"))
                };
            }
            let mut buffer = vec![0u8; len.max(2) as usize];
            let mut read_len = buffer.len() as u32;
            rc = RegQueryValueExW(
                handle,
                name.as_ptr(),
                std::ptr::null_mut(),
                &mut value_type,
                buffer.as_mut_ptr(),
                &mut read_len,
            );
            RegCloseKey(handle);
            if rc == ERROR_FILE_NOT_FOUND {
                return Ok(None);
            }
            if rc != ERROR_SUCCESS {
                return Err(format!("RegQueryValueExW failed with code {rc}"));
            }
            if value_type != REG_SZ && value_type != REG_EXPAND_SZ {
                return Ok(None);
            }
            let units: Vec<u16> = super::utf16le_units(&buffer[..read_len as usize])
                .into_iter()
                .take_while(|unit| *unit != 0)
                .collect();
            Ok(Some(String::from_utf16_lossy(&units)))
        }
    }

    fn write_reg_string(key: &str, value: &str, data: &str) -> Result<(), String> {
        unsafe {
            let mut handle: Hkey = std::ptr::null_mut();
            let sub = wide(key);
            let rc = RegOpenKeyExW(
                HKEY_CURRENT_USER,
                sub.as_ptr(),
                0,
                KEY_SET_VALUE,
                &mut handle,
            );
            if rc != ERROR_SUCCESS {
                return Err(format!("RegOpenKeyExW failed with code {rc}"));
            }
            let name = wide(value);
            let data_wide = wide(data);
            let rc = RegSetValueExW(
                handle,
                name.as_ptr(),
                0,
                REG_SZ,
                data_wide.as_ptr().cast::<u8>(),
                (data_wide.len() * 2) as u32,
            );
            RegCloseKey(handle);
            if rc != ERROR_SUCCESS {
                return Err(format!("RegSetValueExW failed with code {rc}"));
            }
            Ok(())
        }
    }

    fn delete_reg_value(key: &str, value: &str) -> Result<(), String> {
        unsafe {
            let mut handle: Hkey = std::ptr::null_mut();
            let sub = wide(key);
            let rc = RegOpenKeyExW(
                HKEY_CURRENT_USER,
                sub.as_ptr(),
                0,
                KEY_SET_VALUE,
                &mut handle,
            );
            if rc == ERROR_FILE_NOT_FOUND {
                return Ok(());
            }
            if rc != ERROR_SUCCESS {
                return Err(format!("RegOpenKeyExW failed with code {rc}"));
            }
            let name = wide(value);
            let rc = RegDeleteValueW(handle, name.as_ptr());
            RegCloseKey(handle);
            if rc != ERROR_SUCCESS && rc != ERROR_FILE_NOT_FOUND {
                return Err(format!("RegDeleteValueW failed with code {rc}"));
            }
            Ok(())
        }
    }

    fn decode_process_output(bytes: &[u8]) -> String {
        if bytes.len() >= 4
            && bytes
                .as_chunks::<2>()
                .0
                .iter()
                .take(32)
                .any(|pair| pair[1] == 0)
        {
            return String::from_utf16_lossy(&super::utf16le_units(bytes));
        }
        String::from_utf8_lossy(bytes).to_string()
    }

    fn run_schtasks_direct(args: &[&str]) -> Result<(bool, String), String> {
        use std::os::windows::process::CommandExt;
        let output = Command::new(schtasks_exe())
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .creation_flags(CR_PROC_NO_WINDOW)
            .output()
            .map_err(|err| format!("cannot run schtasks.exe: {err}"))?;
        let mut text = decode_process_output(&output.stdout);
        let stderr = decode_process_output(&output.stderr);
        if !stderr.trim().is_empty() {
            text.push('\n');
            text.push_str(&stderr);
        }
        Ok((output.status.success(), text.trim().to_string()))
    }

    fn run_schtasks_elevated(args: &[&str]) -> Result<bool, AutostartFailure> {
        let exe = schtasks_exe();
        if !exe.is_file() {
            return Err(AutostartFailure::new(
                "AUTOSTART_FAILED",
                "schtasks.exe was not found under System32",
            ));
        }
        let params = args
            .iter()
            .map(|arg| {
                if arg.contains('"') || arg.contains('\n') || arg.contains('\r') {
                    Err(AutostartFailure::new(
                        "AUTOSTART_FAILED",
                        "schtasks parameter contains unsupported characters",
                    ))
                } else if arg.contains(' ') {
                    Ok(format!("\"{arg}\""))
                } else {
                    Ok((*arg).to_string())
                }
            })
            .collect::<Result<Vec<_>, _>>()?
            .join(" ");
        let verb = wide("runas");
        let file = wide(&exe.to_string_lossy());
        let params_wide = wide(&params);
        let mut info = ShellExecuteInfoW {
            cb_size: std::mem::size_of::<ShellExecuteInfoW>() as u32,
            f_mask: SEE_MASK_NOCLOSEPROCESS,
            hwnd: std::ptr::null_mut(),
            lp_verb: verb.as_ptr(),
            lp_file: file.as_ptr(),
            lp_parameters: params_wide.as_ptr(),
            lp_directory: std::ptr::null(),
            n_show: 0,
            h_inst_app: std::ptr::null_mut(),
            lp_id_list: std::ptr::null_mut(),
            lp_class: std::ptr::null(),
            hkey_class: std::ptr::null_mut(),
            dw_hot_key: 0,
            h_icon_or_monitor: std::ptr::null_mut(),
            h_process: std::ptr::null_mut(),
        };
        unsafe {
            if ShellExecuteExW(&mut info) == 0 {
                let code = GetLastError();
                if code == ERROR_CANCELLED {
                    return Err(AutostartFailure::new(
                        "UAC_CANCELLED",
                        weir_text!(
                            "已取消管理员授权（UAC）；自启设置未更改",
                            "Administrator authorization (UAC) was cancelled; autostart was not changed"
                        ),
                    ));
                }
                return Err(AutostartFailure::new(
                    "AUTOSTART_FAILED",
                    format!("cannot start elevated schtasks.exe (Win32 error {code})"),
                ));
            }
            if info.h_process.is_null() {
                return Err(AutostartFailure::new(
                    "AUTOSTART_FAILED",
                    "elevated schtasks.exe returned no process handle",
                ));
            }
            let wait = WaitForSingleObject(info.h_process, PROCESS_WAIT_MS);
            if wait != WAIT_OBJECT_0 {
                CloseHandle(info.h_process);
                return Err(AutostartFailure::new(
                    "AUTOSTART_FAILED",
                    "timed out waiting for elevated schtasks.exe",
                ));
            }
            let mut exit_code = 1u32;
            GetExitCodeProcess(info.h_process, &mut exit_code);
            CloseHandle(info.h_process);
            Ok(exit_code == 0)
        }
    }

    pub fn is_process_elevated() -> bool {
        unsafe {
            let mut token: Handle = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), 0x0008, &mut token) == 0 {
                return false;
            }
            let mut info = TokenElevation::default();
            let mut len = 0u32;
            let ok = GetTokenInformation(
                token,
                20,
                (&mut info as *mut TokenElevation).cast::<c_void>(),
                std::mem::size_of::<TokenElevation>() as u32,
                &mut len,
            );
            CloseHandle(token);
            ok != 0 && info.token_is_elevated != 0
        }
    }

    fn current_user_sid() -> Option<String> {
        unsafe {
            let mut token: Handle = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), 0x0008, &mut token) == 0 {
                return None;
            }
            let mut needed = 0u32;
            let _ = GetTokenInformation(token, 1, std::ptr::null_mut(), 0, &mut needed);
            if needed == 0 {
                CloseHandle(token);
                return None;
            }
            let mut buffer = vec![0u8; needed as usize];
            let ok = GetTokenInformation(
                token,
                1,
                buffer.as_mut_ptr().cast::<c_void>(),
                needed,
                &mut needed,
            );
            if ok == 0 {
                CloseHandle(token);
                return None;
            }
            let sid = *(buffer.as_ptr() as *const *mut c_void);
            CloseHandle(token);
            if sid.is_null() {
                return None;
            }
            let mut out: *mut u16 = std::ptr::null_mut();
            if ConvertSidToStringSidW(sid, &mut out) == 0 || out.is_null() {
                return None;
            }
            let mut len = 0usize;
            while *out.add(len) != 0 {
                len += 1;
            }
            let text = String::from_utf16_lossy(std::slice::from_raw_parts(out, len));
            LocalFree(out.cast());
            Some(text)
        }
    }

    fn temp_xml_path() -> Result<PathBuf, String> {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir();
        let path = dir.join(format!("weir-autostart-{}-{stamp}.xml", std::process::id()));
        if path.to_string_lossy().contains('"') {
            return Err("temporary directory path contains an unsupported quote".to_string());
        }
        Ok(path)
    }

    /// Real Windows backend.
    ///
    /// `elevate = true` (shell UI) elevates only the `schtasks.exe` task
    /// registration/removal call through a standard UAC consent; the launched
    /// Weir instance still runs with the user's normal token. `elevate = false`
    /// (CLI) never pops UAC and returns a clear elevation error instead.
    pub struct SystemBackend {
        pub elevate: bool,
    }

    impl SystemBackend {
        pub fn new(elevate: bool) -> Self {
            Self { elevate }
        }
    }

    impl AutostartBackend for SystemBackend {
        fn read_run_value(&self) -> Result<Option<String>, String> {
            read_reg_string(AUTOSTART_RUN_KEY, AUTOSTART_RUN_VALUE)
        }

        fn write_run_value(&self, command: &str) -> Result<(), String> {
            write_reg_string(AUTOSTART_RUN_KEY, AUTOSTART_RUN_VALUE, command)
        }

        fn delete_run_value(&self) -> Result<(), String> {
            delete_reg_value(AUTOSTART_RUN_KEY, AUTOSTART_RUN_VALUE)
        }

        fn read_task_command(&self) -> Result<Option<String>, String> {
            let (ok, output) =
                run_schtasks_direct(&["/Query", "/TN", AUTOSTART_TASK_NAME, "/XML"])?;
            if !ok {
                return Ok(None);
            }
            Ok(extract_task_command(&output))
        }

        fn register_task(&self, xml: &str) -> Result<(), AutostartFailure> {
            let path = temp_xml_path().map_err(AutostartFailure::from_backend)?;
            let bytes = encode_task_xml(xml);
            std::fs::write(&path, bytes).map_err(|err| {
                AutostartFailure::new("AUTOSTART_FAILED", format!("cannot write task XML: {err}"))
            })?;
            let path_text = path.to_string_lossy().to_string();
            let args = [
                "/Create",
                "/TN",
                AUTOSTART_TASK_NAME,
                "/XML",
                path_text.as_str(),
                "/F",
            ];
            let outcome = if self.elevate {
                run_schtasks_elevated(&args).map(|ok| (ok, String::new()))
            } else {
                run_schtasks_direct(&args).map_err(AutostartFailure::from_backend)
            };
            let _ = std::fs::remove_file(&path);
            let (ok, text) = outcome?;
            if ok {
                Ok(())
            } else if !self.elevate && !is_process_elevated() {
                Err(AutostartFailure::new(
                    "AUTOSTART_ELEVATION_REQUIRED",
                    weir_text!(
                        "注册极速自启（计划任务 WeirAutoStart）需要管理员权限：请在 Weir 设置中切换，或以管理员身份重新运行该命令",
                        "Registering fast autostart (scheduled task WeirAutoStart) requires administrator rights: switch it in Weir Settings or rerun this command from an elevated prompt"
                    ),
                ))
            } else {
                Err(AutostartFailure::new(
                    "AUTOSTART_FAILED",
                    format!("schtasks /Create failed: {text}"),
                ))
            }
        }

        fn delete_task(&self) -> Result<(), AutostartFailure> {
            let args = ["/Delete", "/TN", AUTOSTART_TASK_NAME, "/F"];
            let outcome = if self.elevate {
                run_schtasks_elevated(&args).map(|ok| (ok, String::new()))
            } else {
                run_schtasks_direct(&args).map_err(AutostartFailure::from_backend)
            };
            let (ok, text) = outcome?;
            if ok {
                Ok(())
            } else if !self.elevate && !is_process_elevated() {
                Err(AutostartFailure::new(
                    "AUTOSTART_ELEVATION_REQUIRED",
                    weir_text!(
                        "移除极速自启（计划任务 WeirAutoStart）需要管理员权限：请在 Weir 设置中切换，或以管理员身份重新运行该命令",
                        "Removing fast autostart (scheduled task WeirAutoStart) requires administrator rights: switch it in Weir Settings or rerun this command from an elevated prompt"
                    ),
                ))
            } else {
                Err(AutostartFailure::new(
                    "AUTOSTART_FAILED",
                    format!("schtasks /Delete failed: {text}"),
                ))
            }
        }

        fn current_user_sid(&self) -> Option<String> {
            current_user_sid()
        }
    }
}

#[cfg(target_os = "windows")]
pub use windows_impl::{SystemBackend, is_process_elevated};

#[cfg(not(target_os = "windows"))]
pub struct SystemBackend {
    pub elevate: bool,
}

#[cfg(not(target_os = "windows"))]
impl SystemBackend {
    pub fn new(elevate: bool) -> Self {
        Self { elevate }
    }
}

#[cfg(not(target_os = "windows"))]
pub fn is_process_elevated() -> bool {
    false
}

#[cfg(not(target_os = "windows"))]
impl AutostartBackend for SystemBackend {
    fn read_run_value(&self) -> Result<Option<String>, String> {
        Ok(None)
    }
    fn write_run_value(&self, _command: &str) -> Result<(), String> {
        Err("autostart is only supported on Windows".to_string())
    }
    fn delete_run_value(&self) -> Result<(), String> {
        Ok(())
    }
    fn read_task_command(&self) -> Result<Option<String>, String> {
        Ok(None)
    }
    fn register_task(&self, _xml: &str) -> Result<(), AutostartFailure> {
        Err(AutostartFailure::new(
            "AUTOSTART_FAILED",
            "autostart is only supported on Windows",
        ))
    }
    fn delete_task(&self) -> Result<(), AutostartFailure> {
        Ok(())
    }
    fn current_user_sid(&self) -> Option<String> {
        None
    }
}

#[cfg(target_os = "windows")]
pub fn system_autostart_backend(elevate: bool) -> SystemBackend {
    SystemBackend::new(elevate)
}
