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
//! Elevation boundary: the unprivileged process never writes a task XML file
//! or passes an executable/XML path across `runas`. It re-launches its own
//! executable with a hidden, strictly validated helper subcommand
//! ([`AUTOSTART_HELPER_FLAG`]); the elevated helper derives the `Weir.exe`
//! target from its own `current_exe()`, builds the XML in memory, stages it in
//! a directory protected for SYSTEM/Administrators only, invokes the real
//! System32 `schtasks.exe` and removes the staging directory immediately.
//!
//! The module is backend-injected ([`AutostartBackend`]) so all state-machine
//! rules (mutual exclusion, path drift, double registration, XML escaping,
//! registration ordering) are unit-testable without touching the real
//! registry or Task Scheduler.

use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::weir_text;

pub const AUTOSTART_RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
pub const AUTOSTART_RUN_VALUE: &str = "Weir";
pub const AUTOSTART_TASK_NAME: &str = "WeirAutoStart";
pub const AUTOSTART_FLAG: &str = "--autostart";

/// Hidden first argument that switches `Weir.exe` / `bin/weir.exe` into the
/// controlled elevated autostart helper. Ordinary launches never match it.
pub const AUTOSTART_HELPER_FLAG: &str = "--weir-autostart-helper";
pub const HELPER_EXIT_OK: i32 = 0;
pub const HELPER_EXIT_FAILED: i32 = 1;
pub const HELPER_EXIT_USAGE: i32 = 2;

/// Protected-DACL staging descriptors: Builtin Administrators owns the object
/// and only LocalSystem/Administrators have access; no ordinary-user ACEs.
const PROTECTED_STAGING_DIR_SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
const PROTECTED_STAGING_FILE_SDDL: &str = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";

/// Strictly validated elevated helper request. The helper never accepts a
/// task XML path or executable path from its low-privilege parent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AutostartHelperCommand {
    Register { sid: String },
    Remove,
}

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

fn ordinary_file_exists(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_file())
}

fn resolve_ui_exe(
    current_exe: &Path,
    allow_self_ui_name: bool,
    exists: impl Fn(&Path) -> bool,
) -> Result<PathBuf, String> {
    let dir = current_exe
        .parent()
        .ok_or_else(|| "Autostart target has no executable directory".to_string())?;
    let is_bin_dir = dir
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case(crate::BIN_DIR_NAME));
    // Inside the portable `bin/` layout the GUI entry lives at `<root>/Weir.exe`;
    // never resolve `Weir.exe` beside `weir.exe` because that is the CLI itself.
    let search_dir = if is_bin_dir {
        dir.parent()
            .ok_or_else(|| "Weir bin directory has no installation root".to_string())?
    } else {
        dir
    };
    // The elevated GUI helper IS `Weir.exe` at the install root. Exact case
    // keeps a flat-layout CLI `weir.exe` from ever resolving to itself.
    if allow_self_ui_name && !is_bin_dir {
        let exact_gui_name = current_exe
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name == crate::UI_EXE_NAME || name == crate::LEGACY_UI_EXE_NAME);
        if exact_gui_name && exists(current_exe) {
            return Ok(current_exe.to_path_buf());
        }
    }
    for name in [crate::UI_EXE_NAME, crate::LEGACY_UI_EXE_NAME] {
        let candidate = search_dir.join(name);
        if exists(&candidate)
            && !same_exe_path(&candidate.to_string_lossy(), &current_exe.to_string_lossy())
        {
            return Ok(candidate);
        }
    }
    Err("Weir.exe was not found beside the running executable".to_string())
}

/// Resolves the sibling GUI `Weir.exe` for a CLI binary path. Never returns
/// `current_exe` itself, matching the CLI self-exclusion invariant.
pub fn ui_exe_for(current_exe: &Path) -> Option<PathBuf> {
    resolve_ui_exe(current_exe, false, ordinary_file_exists).ok()
}

/// Target resolution used by the elevated helper and its parent. The elevated
/// GUI process resolves to itself; a CLI binary under `bin/` resolves to the
/// root `Weir.exe`. The result is validated as a real, ordinary `Weir.exe`.
pub fn elevated_target_exe(current_exe: &Path) -> Result<PathBuf, String> {
    let target = resolve_ui_exe(current_exe, true, ordinary_file_exists)?;
    validate_exe_path(&target)?;
    if !ordinary_file_exists(&target) {
        return Err("Autostart target is not an ordinary file".to_string());
    }
    Ok(target)
}

/// Parses arguments following the helper flag (`register <sid>` or `remove`).
pub fn parse_helper_args(args: &[String]) -> Result<AutostartHelperCommand, String> {
    match args.first().map(String::as_str) {
        Some("register") => {
            if args.len() != 2 {
                return Err("register requires exactly one user SID argument".to_string());
            }
            let sid = &args[1];
            validate_helper_sid(sid)?;
            Ok(AutostartHelperCommand::Register { sid: sid.clone() })
        }
        Some("remove") => {
            if args.len() != 1 {
                return Err("remove takes no arguments".to_string());
            }
            Ok(AutostartHelperCommand::Remove)
        }
        _ => Err("unknown autostart helper command".to_string()),
    }
}

/// Parses the full argument vector (excluding argv[0]) for the controlled
/// helper dispatch. `Ok(None)` means this is an ordinary launch.
pub fn parse_helper_invocation(args: &[String]) -> Result<Option<AutostartHelperCommand>, String> {
    if args.first().map(String::as_str) != Some(AUTOSTART_HELPER_FLAG) {
        return Ok(None);
    }
    parse_helper_args(&args[1..]).map(Some)
}

/// Runs the hidden elevated autostart helper when invoked with the helper
/// flag. Both the GUI and CLI entry points call this before any single-instance
/// or UI initialization so the helper works while Weir is already running.
pub fn try_run_helper_from_env() -> Option<i32> {
    let mut args = std::env::args_os();
    let _program = args.next();
    let first = args.next()?;
    if first.to_str() != Some(AUTOSTART_HELPER_FLAG) {
        return None;
    }
    let mut rest = Vec::new();
    for argument in args {
        match argument.into_string() {
            Ok(value) => rest.push(value),
            Err(_) => {
                eprintln!("weir autostart helper: arguments must be valid Unicode");
                return Some(HELPER_EXIT_USAGE);
            }
        }
    }
    Some(run_helper(&rest))
}

fn run_helper(rest: &[String]) -> i32 {
    match parse_helper_args(rest) {
        Ok(AutostartHelperCommand::Register { sid }) => match helper_register_platform(&sid) {
            Ok(()) => HELPER_EXIT_OK,
            Err(error) => {
                eprintln!("weir autostart helper: {error}");
                HELPER_EXIT_FAILED
            }
        },
        Ok(AutostartHelperCommand::Remove) => match helper_remove_platform() {
            Ok(()) => HELPER_EXIT_OK,
            Err(error) => {
                eprintln!("weir autostart helper: {error}");
                HELPER_EXIT_FAILED
            }
        },
        Err(error) => {
            eprintln!("weir autostart helper: {error}");
            HELPER_EXIT_USAGE
        }
    }
}

#[cfg(target_os = "windows")]
fn helper_register_platform(sid: &str) -> Result<(), String> {
    windows_impl::helper_register(sid)
}

#[cfg(not(target_os = "windows"))]
fn helper_register_platform(_sid: &str) -> Result<(), String> {
    Err("autostart helper is only supported on Windows".to_string())
}

#[cfg(target_os = "windows")]
fn helper_remove_platform() -> Result<(), String> {
    windows_impl::helper_remove()
}

#[cfg(not(target_os = "windows"))]
fn helper_remove_platform() -> Result<(), String> {
    Err("autostart helper is only supported on Windows".to_string())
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
    for name in ["PUBLIC", "PROGRAMDATA", "ALLUSERSPROFILE"] {
        if let Some(dir) = env_dir(name)
            && (text == dir || text.starts_with(&format!("{dir}\\")))
        {
            return Err(weir_text!(
                "拒绝把公用目录中的可执行文件注册为自启目标",
                "Refusing to autostart an executable from a shared public directory"
            )
            .to_string());
        }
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
        && sid.len() <= 128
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

fn validate_helper_sid(sid: &str) -> Result<(), String> {
    validate_sid(sid)?;
    let Some(rest) = sid.strip_prefix("S-1-5-21-") else {
        return Err("autostart helper accepts only interactive domain user SIDs".to_string());
    };
    let parts: Vec<&str> = rest.split('-').collect();
    if parts.len() < 4
        || parts
            .iter()
            .any(|part| part.is_empty() || !part.chars().all(|ch| ch.is_ascii_digit()))
    {
        return Err("autostart helper rejected a malformed domain user SID".to_string());
    }
    let rid = parts
        .last()
        .and_then(|part| part.parse::<u64>().ok())
        .ok_or_else(|| "autostart helper rejected an invalid user RID".to_string())?;
    if rid < 1000 {
        return Err(
            "autostart helper rejected a well-known or non-interactive account SID".to_string(),
        );
    }
    Ok(())
}

fn validate_helper_target(target: &Path) -> Result<(), String> {
    validate_exe_path(target)?;
    let metadata = std::fs::symlink_metadata(target).map_err(|err| {
        format!(
            "cannot inspect the autostart target {}: {err}",
            target.display()
        )
    })?;
    if !metadata.file_type().is_file() {
        return Err("autostart target is not an ordinary file".to_string());
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err("autostart target is a reparse point".to_string());
        }
    }
    let canonical_raw = std::fs::canonicalize(target).map_err(|err| {
        format!(
            "cannot canonicalize the autostart target {}: {err}",
            target.display()
        )
    })?;
    let canonical = {
        #[cfg(target_os = "windows")]
        {
            let text = canonical_raw.to_string_lossy();
            match text.strip_prefix(r"\\?\") {
                Some(stripped) => PathBuf::from(stripped),
                None => canonical_raw,
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            canonical_raw
        }
    };
    validate_exe_path(&canonical)?;
    if !same_exe_path(&canonical.to_string_lossy(), &target.to_string_lossy()) {
        return Err("autostart target resolves through a link or reparse point".to_string());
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
/// * `Elevated`: registers the `WeirAutoStart` scheduled task first and only
///   removes a residual Run value after registration succeeded. A cancelled
///   UAC prompt or failed registration leaves the existing Run value intact.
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
            // Registration succeeded: only now retire the legacy per-user Run value.
            let run_present = backend
                .read_run_value()
                .map_err(AutostartFailure::from_backend)?
                .is_some();
            if run_present {
                backend
                    .delete_run_value()
                    .map_err(AutostartFailure::from_backend)?;
            }
        }
    }
    Ok(())
}

/// In-memory backend used by unit tests across the workspace.
pub struct MemoryBackend {
    run: RefCell<Option<String>>,
    task_xml: RefCell<Option<String>>,
    sid: RefCell<String>,
    ops: RefCell<Vec<&'static str>>,
    pub task_delete_needs_elevation: Cell<bool>,
    pub task_register_needs_elevation: Cell<bool>,
    pub fail_task_register: Cell<bool>,
    pub fail_run_write: Cell<bool>,
    pub fail_run_delete: Cell<bool>,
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
            ops: RefCell::new(Vec::new()),
            task_delete_needs_elevation: Cell::new(false),
            task_register_needs_elevation: Cell::new(false),
            fail_task_register: Cell::new(false),
            fail_run_write: Cell::new(false),
            fail_run_delete: Cell::new(false),
        }
    }

    pub fn run_value(&self) -> Option<String> {
        self.run.borrow().clone()
    }

    pub fn task_xml_value(&self) -> Option<String> {
        self.task_xml.borrow().clone()
    }

    /// Mutation order recorded since creation or the last [`Self::take_operations`].
    pub fn operations(&self) -> Vec<&'static str> {
        self.ops.borrow().clone()
    }

    pub fn take_operations(&self) -> Vec<&'static str> {
        std::mem::take(&mut *self.ops.borrow_mut())
    }

    fn record(&self, operation: &'static str) {
        self.ops.borrow_mut().push(operation);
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
        self.record("write_run_value");
        *self.run.borrow_mut() = Some(command.to_string());
        Ok(())
    }

    fn delete_run_value(&self) -> Result<(), String> {
        self.record("delete_run_value");
        if self.fail_run_delete.get() {
            return Err("simulated registry delete failure".to_string());
        }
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
        self.record("register_task");
        if self.task_register_needs_elevation.get() {
            return Err(AutostartFailure::new(
                "AUTOSTART_ELEVATION_REQUIRED",
                "simulated elevation required",
            ));
        }
        if self.fail_task_register.get() {
            return Err(AutostartFailure::new(
                "AUTOSTART_FAILED",
                "simulated task registration failure",
            ));
        }
        *self.task_xml.borrow_mut() = Some(xml.to_string());
        Ok(())
    }

    fn delete_task(&self) -> Result<(), AutostartFailure> {
        self.record("delete_task");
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
    fn helper_sid_validation_rejects_well_known_and_system_sids() {
        assert!(validate_helper_sid("S-1-5-21-1-2-3-1001").is_ok());
        assert!(validate_helper_sid("S-1-5-21-123456789-123456789-123456789-1002").is_ok());
        for rejected in [
            "S-1-5-18",
            "S-1-5-19",
            "S-1-5-20",
            "S-1-5-32-544",
            "S-1-1-0",
            "S-1-5-21-1-2-3-500",
            "S-1-5-21-1-2-3-501",
            "S-1-5-21-1-2-3-503",
            "S-1-5-21-1-2-3-1001\"><Command>",
            "S-1-5-21-1-2-3-x",
            "S-1-5-21-1-2-3",
        ] {
            assert!(
                validate_helper_sid(rejected).is_err(),
                "well-known or malformed helper SID must be rejected"
            );
        }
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
        assert!(xml.contains("<WorkingDirectory>C:\\Apps\\Weir</WorkingDirectory>"));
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
        assert!(xml.contains("<WorkingDirectory>C:\\A&amp;B\\Weir&lt;1&gt;</WorkingDirectory>"));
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
    fn apply_elevated_registers_task_before_removing_run_value() {
        let backend = MemoryBackend::with_state(Some(r#""C:\Old\Weir.exe" --autostart"#), None);
        let current = exe(r"C:\Apps\Weir\Weir.exe");
        apply(&backend, AutostartMode::Elevated, &current).expect("apply elevated");
        assert_eq!(
            backend.operations(),
            vec!["register_task", "delete_run_value"]
        );
        assert!(backend.run_value().is_none());
        assert!(backend.task_xml_value().is_some());
    }

    #[test]
    fn apply_elevated_keeps_run_value_when_uac_is_cancelled() {
        let original = r#""C:\Apps\Weir\Weir.exe" --autostart"#;
        let backend = MemoryBackend::with_state(Some(original), None);
        backend.task_register_needs_elevation.set(true);
        let current = exe(r"C:\Apps\Weir\Weir.exe");
        let failure =
            apply(&backend, AutostartMode::Elevated, &current).expect_err("cancelled elevation");
        assert_eq!(failure.code, "AUTOSTART_ELEVATION_REQUIRED");
        assert_eq!(backend.run_value().as_deref(), Some(original));
        assert!(backend.task_xml_value().is_none());
        assert_eq!(backend.operations(), vec!["register_task"]);

        backend.task_register_needs_elevation.set(false);
        apply(&backend, AutostartMode::Elevated, &current).expect("retry elevated");
        assert!(backend.run_value().is_none());
        assert!(backend.task_xml_value().is_some());
    }

    #[test]
    fn apply_elevated_keeps_run_value_when_registration_fails() {
        let original = r#""C:\Apps\Weir\Weir.exe" --autostart"#;
        let backend = MemoryBackend::with_state(Some(original), None);
        backend.fail_task_register.set(true);
        let current = exe(r"C:\Apps\Weir\Weir.exe");
        let failure =
            apply(&backend, AutostartMode::Elevated, &current).expect_err("registration failed");
        assert_eq!(failure.code, "AUTOSTART_FAILED");
        assert_eq!(backend.run_value().as_deref(), Some(original));
        assert!(backend.task_xml_value().is_none());
        assert!(!backend.operations().contains(&"delete_run_value"));
    }

    #[test]
    fn failed_run_cleanup_after_registration_keeps_task_and_reports_error() {
        let original = r#""C:\Old\Weir.exe" --autostart"#;
        let backend = MemoryBackend::with_state(Some(original), None);
        backend.fail_run_delete.set(true);
        let current = exe(r"C:\Apps\Weir\Weir.exe");
        let failure =
            apply(&backend, AutostartMode::Elevated, &current).expect_err("cleanup failed");
        assert_eq!(failure.code, "AUTOSTART_FAILED");
        assert!(backend.task_xml_value().is_some());
        assert_eq!(backend.run_value().as_deref(), Some(original));
        assert_eq!(
            backend.operations(),
            vec!["register_task", "delete_run_value"]
        );
    }

    #[test]
    fn helper_invocation_requires_the_exact_flag_and_controlled_arguments() {
        let sid = "S-1-5-21-0-0-0-1001";
        let invocation = vec![
            AUTOSTART_HELPER_FLAG.to_string(),
            "register".to_string(),
            sid.to_string(),
        ];
        assert_eq!(
            parse_helper_invocation(&invocation).unwrap(),
            Some(AutostartHelperCommand::Register {
                sid: sid.to_string()
            })
        );
        assert_eq!(
            parse_helper_invocation(&[AUTOSTART_HELPER_FLAG.to_string(), "remove".to_string()])
                .unwrap(),
            Some(AutostartHelperCommand::Remove)
        );
        // Ordinary launches never enter the helper, including lookalike commands.
        assert_eq!(
            parse_helper_invocation(&["register".to_string(), sid.to_string()]).unwrap(),
            None
        );
        assert_eq!(
            parse_helper_invocation(&["--autostart".to_string()]).unwrap(),
            None
        );
        for rejected in [
            vec![
                AUTOSTART_HELPER_FLAG.to_string(),
                "register".to_string(),
                "arbitrary.exe".to_string(),
            ],
            vec![
                AUTOSTART_HELPER_FLAG.to_string(),
                "register".to_string(),
                "S-1-5-21-0-0-0-1001\"><Command>".to_string(),
            ],
            vec![
                AUTOSTART_HELPER_FLAG.to_string(),
                "register".to_string(),
                sid.to_string(),
                "--extra".to_string(),
            ],
            vec![
                AUTOSTART_HELPER_FLAG.to_string(),
                "remove".to_string(),
                "extra".to_string(),
            ],
            vec![AUTOSTART_HELPER_FLAG.to_string(), "exec".to_string()],
            vec![AUTOSTART_HELPER_FLAG.to_string()],
            vec![
                AUTOSTART_HELPER_FLAG.to_string(),
                "register".to_string(),
                format!("S-1-5-21-{}", "9".repeat(130)),
            ],
        ] {
            assert!(
                parse_helper_invocation(&rejected).is_err(),
                "must reject helper arguments {rejected:?}"
            );
        }
    }

    #[test]
    fn target_resolution_derives_portable_bin_and_flat_gui_layouts() {
        let bin_cli = exe(r"C:\Apps\Weir\bin\weir.exe");
        let root_gui = exe(r"C:\Apps\Weir\Weir.exe");
        let exists =
            |path: &std::path::Path| path == root_gui.as_path() || path == bin_cli.as_path();
        // Portable layout: bin/weir.exe -> root/Weir.exe for both CLI and helper.
        assert_eq!(resolve_ui_exe(&bin_cli, false, exists).unwrap(), root_gui);
        assert_eq!(resolve_ui_exe(&bin_cli, true, exists).unwrap(), root_gui);
        // GUI at the install root resolves to itself for the elevated helper only.
        assert_eq!(resolve_ui_exe(&root_gui, true, exists).unwrap(), root_gui);
        assert!(resolve_ui_exe(&root_gui, false, exists).is_err());

        // Flat dev layout: CLI weir.exe must never resolve to itself; it picks
        // the sibling legacy GUI binary when present.
        let flat_cli = exe(r"C:\src\weir.exe");
        let legacy_gui = exe(r"C:\src\weir-prototype.exe");
        let flat_exists =
            |path: &std::path::Path| path == flat_cli.as_path() || path == legacy_gui.as_path();
        assert_eq!(ui_exe_for_with(&flat_cli, &flat_exists), Some(legacy_gui));
        let only_cli = |path: &std::path::Path| path == flat_cli.as_path();
        assert!(resolve_ui_exe(&flat_cli, true, only_cli).is_err());
        assert!(resolve_ui_exe(&flat_cli, false, only_cli).is_err());
    }

    fn ui_exe_for_with(current: &Path, exists: &dyn Fn(&Path) -> bool) -> Option<PathBuf> {
        resolve_ui_exe(current, false, exists).ok()
    }

    #[test]
    fn protected_staging_security_descriptors_exclude_ordinary_users() {
        for sddl in [PROTECTED_STAGING_DIR_SDDL, PROTECTED_STAGING_FILE_SDDL] {
            let upper = sddl.to_ascii_uppercase();
            assert!(
                upper.starts_with("O:BA"),
                "owner must be Administrators: {sddl}"
            );
            assert!(
                upper.contains("D:P"),
                "SDDL must have a protected DACL: {sddl}"
            );
            assert!(upper.contains(";;;SY)"));
            assert!(upper.contains(";;;BA)"));
            for untrusted in [";;;AU)", ";;;WD)", ";;;OW)", ";;;BU)", ";;;DU)", ";;;IU)"] {
                assert!(
                    !upper.contains(untrusted),
                    "SDDL must exclude ordinary users ({untrusted}): {sddl}"
                );
            }
        }
        assert!(PROTECTED_STAGING_DIR_SDDL.contains("OICI"));
        assert!(!PROTECTED_STAGING_FILE_SDDL.contains("OICI"));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn elevated_target_validates_the_resolved_sibling_layout() -> Result<(), String> {
        let root = std::env::temp_dir().join(format!(
            "weir-autostart-target-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|value| value.as_nanos())
                .unwrap_or(0)
        ));
        let bin = root.join("bin");
        std::fs::create_dir_all(&bin).map_err(|err| err.to_string())?;
        let cli = bin.join("weir.exe");
        let gui = root.join("Weir.exe");
        std::fs::write(&cli, b"stub").map_err(|err| err.to_string())?;
        std::fs::write(&gui, b"stub").map_err(|err| err.to_string())?;
        assert_eq!(resolve_ui_exe(&cli, true, ordinary_file_exists), Ok(gui));
        // Temporary install locations are rejected even when the layout resolves.
        assert!(elevated_target_exe(&cli).is_err());
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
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
    use std::ffi::{OsString, c_void};
    use std::io::Write as _;
    use std::os::windows::ffi::{OsStrExt as _, OsStringExt as _};
    use std::os::windows::io::FromRawHandle as _;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    use crate::weir_text;

    use super::{
        AUTOSTART_HELPER_FLAG, AUTOSTART_RUN_KEY, AUTOSTART_RUN_VALUE, AUTOSTART_TASK_NAME,
        AutostartBackend, AutostartFailure, PROTECTED_STAGING_DIR_SDDL,
        PROTECTED_STAGING_FILE_SDDL, elevated_target_exe, encode_task_xml, extract_task_command,
        task_xml, validate_helper_sid, validate_helper_target,
    };

    type Handle = *mut c_void;
    type Hkey = *mut c_void;
    const HKEY_CURRENT_USER: Hkey = 0x8000_0001usize as Hkey;
    const KEY_QUERY_VALUE: u32 = 0x0001;
    const KEY_SET_VALUE: u32 = 0x0002;
    const REG_SZ: u32 = 1;
    const REG_EXPAND_SZ: u32 = 2;
    const ERROR_FILE_NOT_FOUND: i32 = 2;
    const ERROR_ALREADY_EXISTS: i32 = 183;
    const ERROR_MORE_DATA: i32 = 234;
    const ERROR_SUCCESS: i32 = 0;
    const CR_PROC_NO_WINDOW: u32 = 0x0800_0000;
    const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;
    const ERROR_CANCELLED: u32 = 1223;
    const WAIT_OBJECT_0: u32 = 0;
    const PROCESS_WAIT_MS: u32 = 30_000;
    const INVALID_HANDLE_VALUE: Handle = !0usize as Handle;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const READ_CONTROL: u32 = 0x0002_0000;
    const FILE_SHARE_READ: u32 = 1;
    const FILE_SHARE_WRITE: u32 = 2;
    const FILE_SHARE_DELETE: u32 = 4;
    const CREATE_NEW: u32 = 1;
    const OPEN_EXISTING: u32 = 3;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_TYPE_DISK: u32 = 1;
    const SE_FILE_OBJECT: i32 = 1;
    const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const SE_DACL_PRESENT: u16 = 0x0004;
    const SE_DACL_PROTECTED: u16 = 0x1000;
    const SDDL_REVISION_1: u32 = 1;
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const ACCESS_DENIED_ACE_TYPE: u8 = 1;
    const INHERIT_ONLY_ACE_FLAG: u8 = 0x08;
    const WIN_LOCAL_SYSTEM_SID: i32 = 22;
    const WIN_BUILTIN_ADMINISTRATORS_SID: i32 = 26;
    const WIN_CREATOR_OWNER_RIGHTS_SID: i32 = 71;
    const STAGING_ROOT_DIR_NAME: &str = "WeirAutostart";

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

    #[repr(C)]
    #[allow(dead_code)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    #[allow(dead_code)]
    struct FileTime {
        low_date_time: u32,
        high_date_time: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    #[allow(dead_code)]
    struct ByHandleFileInformation {
        file_attributes: u32,
        creation_time: FileTime,
        last_access_time: FileTime,
        last_write_time: FileTime,
        volume_serial_number: u32,
        file_size_high: u32,
        file_size_low: u32,
        number_of_links: u32,
        file_index_high: u32,
        file_index_low: u32,
    }

    #[repr(C)]
    struct AceHeader {
        ace_type: u8,
        ace_flags: u8,
        ace_size: u16,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct AclHeader {
        acl_revision: u8,
        sbz1: u8,
        acl_size: u16,
        ace_count: u16,
        sbz2: u16,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    const FOLDERID_PROGRAM_DATA: Guid = Guid {
        data1: 0x62AB_5D82,
        data2: 0xFDC1,
        data3: 0x4DC3,
        data4: [0xA9, 0xDD, 0x07, 0x0D, 0x1D, 0x49, 0x5D, 0x97],
    };

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> Handle;
        fn CloseHandle(handle: Handle) -> i32;
        fn LocalFree(mem: *mut c_void) -> *mut c_void;
        fn GetLastError() -> u32;
        fn WaitForSingleObject(handle: Handle, ms: u32) -> u32;
        fn GetExitCodeProcess(handle: Handle, code: *mut u32) -> i32;
        fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
        fn CreateDirectoryW(path: *const u16, attributes: *const SecurityAttributes) -> i32;
        fn CreateFileW(
            path: *const u16,
            access: u32,
            share: u32,
            attributes: *const SecurityAttributes,
            disposition: u32,
            flags: u32,
            template: Handle,
        ) -> Handle;
        fn GetFileInformationByHandle(
            handle: Handle,
            information: *mut ByHandleFileInformation,
        ) -> i32;
        fn GetFileType(handle: Handle) -> u32;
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
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string: *const u16,
            revision: u32,
            descriptor: *mut *mut c_void,
            size: *mut u32,
        ) -> i32;
        fn GetSecurityInfo(
            handle: Handle,
            object_type: i32,
            security_info: u32,
            owner: *mut *mut c_void,
            group: *mut *mut c_void,
            dacl: *mut *mut c_void,
            sacl: *mut *mut c_void,
            descriptor: *mut *mut c_void,
        ) -> u32;
        fn GetSecurityDescriptorControl(
            descriptor: *mut c_void,
            control: *mut u16,
            revision: *mut u32,
        ) -> i32;
        fn GetAce(dacl: *mut c_void, index: u32, ace: *mut *mut c_void) -> i32;
        fn IsValidAcl(dacl: *mut c_void) -> i32;
        fn IsValidSid(sid: *mut c_void) -> i32;
        fn CreateWellKnownSid(
            kind: i32,
            domain: *mut c_void,
            sid: *mut c_void,
            size: *mut u32,
        ) -> i32;
        fn EqualSid(a: *mut c_void, b: *mut c_void) -> i32;
    }

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn ShellExecuteExW(info: *mut ShellExecuteInfoW) -> i32;
        fn SHGetKnownFolderPath(
            folder: *const Guid,
            flags: u32,
            token: Handle,
            path: *mut *mut u16,
        ) -> i32;
    }

    #[link(name = "ole32")]
    unsafe extern "system" {
        fn CoTaskMemFree(value: *mut c_void);
    }

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn wide_path(path: &Path) -> Result<Vec<u16>, String> {
        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        if wide.contains(&0) {
            return Err("path contains an embedded NUL".to_string());
        }
        wide.push(0);
        Ok(wide)
    }

    fn system32_dir() -> Result<PathBuf, String> {
        let mut buffer = vec![0u16; 260];
        loop {
            let length =
                unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
            if length == 0 {
                return Err(format!(
                    "GetSystemDirectoryW failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            if length < buffer.len() {
                return Ok(PathBuf::from(OsString::from_wide(&buffer[..length])));
            }
            buffer.resize(length + 1, 0);
        }
    }

    fn schtasks_exe() -> Result<PathBuf, String> {
        Ok(system32_dir()?.join("schtasks.exe"))
    }

    fn program_data_dir() -> Result<PathBuf, String> {
        let mut raw: *mut u16 = std::ptr::null_mut();
        let status = unsafe {
            SHGetKnownFolderPath(&FOLDERID_PROGRAM_DATA, 0, std::ptr::null_mut(), &mut raw)
        };
        if status < 0 || raw.is_null() {
            if !raw.is_null() {
                unsafe { CoTaskMemFree(raw.cast()) };
            }
            return Err(format!(
                "SHGetKnownFolderPath(FOLDERID_ProgramData) failed with HRESULT 0x{:08X}",
                status as u32
            ));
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
        if !path.is_absolute() {
            return Err(
                "SHGetKnownFolderPath(FOLDERID_ProgramData) returned a non-absolute path"
                    .to_string(),
            );
        }
        Ok(path)
    }

    struct LocalSecurityDescriptor(*mut c_void);

    impl LocalSecurityDescriptor {
        fn as_ptr(&self) -> *mut c_void {
            self.0
        }
    }

    impl Drop for LocalSecurityDescriptor {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { LocalFree(self.0) };
            }
        }
    }

    fn security_descriptor(sddl: &str) -> Result<LocalSecurityDescriptor, String> {
        let wide = wide(sddl);
        let mut descriptor: *mut c_void = std::ptr::null_mut();
        let converted = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                std::ptr::null_mut(),
            )
        };
        if converted == 0 || descriptor.is_null() {
            return Err(format!(
                "cannot build the protected staging security descriptor: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(LocalSecurityDescriptor(descriptor))
    }

    fn sid_matches_well_known(sid: *mut c_void, kind: i32) -> bool {
        if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
            return false;
        }
        // SECURITY_MAX_SID_SIZE (68 bytes) rounded up to 8-byte words.
        let mut buffer = [0u64; 9];
        let mut size = (std::mem::size_of_val(&buffer)) as u32;
        if unsafe {
            CreateWellKnownSid(
                kind,
                std::ptr::null_mut(),
                buffer.as_mut_ptr().cast::<c_void>(),
                &mut size,
            )
        } == 0
        {
            return false;
        }
        unsafe { EqualSid(sid, buffer.as_mut_ptr().cast::<c_void>()) != 0 }
    }

    fn sid_to_string(sid: *mut c_void) -> Option<String> {
        if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
            return None;
        }
        let mut out: *mut u16 = std::ptr::null_mut();
        if unsafe { ConvertSidToStringSidW(sid, &mut out) } == 0 || out.is_null() {
            return None;
        }
        let mut length = 0usize;
        unsafe {
            while *out.add(length) != 0 {
                length += 1;
            }
        }
        let text = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(out, length) });
        unsafe { LocalFree(out.cast()) };
        Some(text)
    }

    fn sid_is_system_or_admin(sid: *mut c_void) -> bool {
        sid_matches_well_known(sid, WIN_LOCAL_SYSTEM_SID)
            || sid_matches_well_known(sid, WIN_BUILTIN_ADMINISTRATORS_SID)
    }

    fn sid_is_test_trusted(sid: *mut c_void) -> bool {
        if sid_matches_well_known(sid, WIN_CREATOR_OWNER_RIGHTS_SID) {
            return true;
        }
        match (sid_to_string(sid), current_user_sid()) {
            (Some(candidate), Some(current)) => candidate.eq_ignore_ascii_case(&current),
            _ => false,
        }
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
        let exe = schtasks_exe()?;
        if !exe.is_file() {
            return Err("schtasks.exe was not found under System32".to_string());
        }
        let output = Command::new(&exe)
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

    fn ensure_safe_helper_args(args: &[&str]) -> Result<String, AutostartFailure> {
        if args.is_empty() {
            return Err(AutostartFailure::new(
                "AUTOSTART_FAILED",
                "autostart helper requires a command",
            ));
        }
        for arg in args {
            if arg.is_empty()
                || !arg
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))
            {
                return Err(AutostartFailure::new(
                    "AUTOSTART_FAILED",
                    "autostart helper argument contains unsupported characters",
                ));
            }
        }
        Ok(args.join(" "))
    }

    /// Launches the running executable again through UAC with only the hidden
    /// helper subcommand and strictly validated arguments. No XML file path,
    /// task command or arbitrary executable crosses the elevation boundary.
    fn run_helper_elevated(args: &[&str]) -> Result<(), AutostartFailure> {
        let exe = std::env::current_exe().map_err(|err| {
            AutostartFailure::new(
                "AUTOSTART_FAILED",
                format!("cannot resolve the running Weir executable: {err}"),
            )
        })?;
        if !std::fs::metadata(&exe).is_ok_and(|metadata| metadata.is_file()) {
            return Err(AutostartFailure::new(
                "AUTOSTART_FAILED",
                "running Weir executable is not an ordinary file",
            ));
        }
        let exe_text = exe.to_string_lossy();
        if exe_text.contains('"') || exe_text.contains('\n') || exe_text.contains('\r') {
            return Err(AutostartFailure::new(
                "AUTOSTART_FAILED",
                "Weir executable path contains unsupported characters",
            ));
        }
        let parameters = ensure_safe_helper_args(args)?;
        let parameters = format!("{AUTOSTART_HELPER_FLAG} {parameters}");
        let verb = wide("runas");
        let file = wide(&exe_text);
        let params_wide = wide(&parameters);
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
                    format!("cannot start elevated autostart helper (Win32 error {code})"),
                ));
            }
            if info.h_process.is_null() {
                return Err(AutostartFailure::new(
                    "AUTOSTART_FAILED",
                    "elevated autostart helper returned no process handle",
                ));
            }
            let wait = WaitForSingleObject(info.h_process, PROCESS_WAIT_MS);
            if wait != WAIT_OBJECT_0 {
                CloseHandle(info.h_process);
                return Err(AutostartFailure::new(
                    "AUTOSTART_FAILED",
                    "timed out waiting for the elevated autostart helper",
                ));
            }
            let mut exit_code = 1u32;
            GetExitCodeProcess(info.h_process, &mut exit_code);
            CloseHandle(info.h_process);
            if exit_code == 0 {
                Ok(())
            } else {
                Err(AutostartFailure::new(
                    "AUTOSTART_FAILED",
                    format!("elevated autostart helper failed with exit code {exit_code}"),
                ))
            }
        }
    }

    fn validate_protected_security(
        handle: Handle,
        label: &str,
        allow_test_owner_or_rights: bool,
    ) -> Result<(), String> {
        let mut owner: *mut c_void = std::ptr::null_mut();
        let mut dacl: *mut c_void = std::ptr::null_mut();
        let mut descriptor: *mut c_void = std::ptr::null_mut();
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
            return Err(format!(
                "cannot inspect {label} security descriptor: Windows error {status}"
            ));
        }
        let result =
            validate_security_parts(owner, dacl, descriptor, label, allow_test_owner_or_rights);
        unsafe { LocalFree(descriptor) };
        result
    }

    fn validate_security_parts(
        owner: *mut c_void,
        dacl: *mut c_void,
        descriptor: *mut c_void,
        label: &str,
        allow_test_owner_or_rights: bool,
    ) -> Result<(), String> {
        if owner.is_null() || unsafe { IsValidSid(owner) } == 0 {
            return Err(format!("{label} has an invalid owner SID"));
        }
        let owner_trusted = sid_is_system_or_admin(owner)
            || (allow_test_owner_or_rights && sid_is_test_trusted(owner));
        if !owner_trusted {
            return Err(format!(
                "{label} is owned by an account other than SYSTEM or Administrators"
            ));
        }
        if dacl.is_null() || unsafe { IsValidAcl(dacl) } == 0 {
            return Err(format!("{label} has no valid DACL"));
        }
        let mut control = 0u16;
        let mut revision = 0u32;
        if unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) } == 0
            || control & SE_DACL_PROTECTED == 0
            || control & SE_DACL_PRESENT == 0
        {
            return Err(format!("{label} does not have a protected DACL"));
        }
        let ace_count = unsafe { (*dacl.cast::<AclHeader>()).ace_count } as u32;
        for index in 0..ace_count {
            let mut ace: *mut c_void = std::ptr::null_mut();
            if unsafe { GetAce(dacl, index, &mut ace) } == 0 || ace.is_null() {
                return Err(format!("{label} has an unreadable DACL"));
            }
            let header = unsafe { &*ace.cast::<AceHeader>() };
            if header.ace_flags & INHERIT_ONLY_ACE_FLAG != 0 {
                continue;
            }
            match header.ace_type {
                ACCESS_DENIED_ACE_TYPE => continue,
                ACCESS_ALLOWED_ACE_TYPE => {
                    let ace_size = usize::from(header.ace_size);
                    if ace_size < 16 {
                        return Err(format!("{label} DACL contains a truncated ACE"));
                    }
                    let sid = unsafe { ace.cast::<u8>().add(8).cast::<c_void>() };
                    let sub_authorities = unsafe { *sid.cast::<u8>().add(1) } as usize;
                    if sub_authorities > 15 {
                        return Err(format!("{label} DACL contains an out-of-bounds SID"));
                    }
                    let sid_size = 8 + 4 * sub_authorities;
                    if sid_size > ace_size - 8 {
                        return Err(format!("{label} DACL contains an out-of-bounds SID"));
                    }
                    if unsafe { IsValidSid(sid) } == 0 {
                        return Err(format!("{label} DACL contains an invalid SID"));
                    }
                    let sid_trusted = sid_is_system_or_admin(sid)
                        || (allow_test_owner_or_rights && sid_is_test_trusted(sid));
                    if !sid_trusted {
                        return Err(format!(
                            "{label} DACL grants access to an untrusted principal"
                        ));
                    }
                }
                _ => {
                    return Err(format!(
                        "{label} DACL carries an ACE type that cannot be verified"
                    ));
                }
            }
        }
        Ok(())
    }

    fn open_protected_path(path: &Path, directory: bool, label: &str) -> Result<Handle, String> {
        let wide = wide_path(path)?;
        let flags = FILE_FLAG_OPEN_REPARSE_POINT
            | if directory {
                FILE_FLAG_BACKUP_SEMANTICS
            } else {
                FILE_ATTRIBUTE_NORMAL
            };
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                READ_CONTROL,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                flags,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(format!(
                "cannot open {label} {path:?}: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut information = ByHandleFileInformation::default();
        let ordinary = unsafe { GetFileInformationByHandle(handle, &mut information) } != 0
            && information.file_attributes & FILE_ATTRIBUTE_REPARSE_POINT == 0
            && (information.file_attributes & FILE_ATTRIBUTE_DIRECTORY != 0) == directory
            && unsafe { GetFileType(handle) } == FILE_TYPE_DISK;
        if !ordinary {
            unsafe { CloseHandle(handle) };
            return Err(format!(
                "{label} {path:?} is not an ordinary file system entry"
            ));
        }
        if let Err(error) = validate_protected_security(handle, label, cfg!(test)) {
            unsafe { CloseHandle(handle) };
            return Err(error);
        }
        Ok(handle)
    }

    fn ensure_protected_directory(path: &Path) -> Result<(), String> {
        let descriptor = security_descriptor(PROTECTED_STAGING_DIR_SDDL)?;
        let attributes = SecurityAttributes {
            n_length: std::mem::size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: descriptor.as_ptr(),
            b_inherit_handle: 0,
        };
        let wide = wide_path(path)?;
        let created = unsafe { CreateDirectoryW(wide.as_ptr(), &attributes) };
        let error = std::io::Error::last_os_error();
        drop(descriptor);
        if created == 0 && error.raw_os_error() != Some(ERROR_ALREADY_EXISTS) {
            return Err(format!(
                "cannot create protected staging directory {path:?}: {error}"
            ));
        }
        let handle = open_protected_path(path, true, "protected staging directory")?;
        unsafe { CloseHandle(handle) };
        Ok(())
    }

    struct StagingRun {
        directory: PathBuf,
        file: PathBuf,
    }

    impl Drop for StagingRun {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.file);
            let _ = std::fs::remove_dir(&self.directory);
        }
    }

    fn write_protected_staging_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
        let descriptor = security_descriptor(PROTECTED_STAGING_FILE_SDDL)?;
        let attributes = SecurityAttributes {
            n_length: std::mem::size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: descriptor.as_ptr(),
            b_inherit_handle: 0,
        };
        let wide = wide_path(path)?;
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_WRITE | READ_CONTROL,
                0,
                &attributes,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        let error = std::io::Error::last_os_error();
        drop(descriptor);
        if handle == INVALID_HANDLE_VALUE {
            return Err(format!(
                "cannot create protected task XML {path:?}: {error}"
            ));
        }
        let validation = validate_protected_security(handle, "task XML file", cfg!(test));
        if let Err(error) = validation {
            unsafe { CloseHandle(handle) };
            return Err(error);
        }
        let mut file = unsafe { std::fs::File::from_raw_handle(handle) };
        file.write_all(bytes)
            .map_err(|err| format!("cannot write task XML {path:?}: {err}"))?;
        file.sync_all()
            .map_err(|err| format!("cannot flush task XML {path:?}: {err}"))
    }

    impl StagingRun {
        fn create(bytes: &[u8]) -> Result<Self, String> {
            let root = program_data_dir()?.join(STAGING_ROOT_DIR_NAME);
            ensure_protected_directory(&root)?;
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|value| value.as_nanos())
                .unwrap_or(0);
            let mut created = None;
            for attempt in 0..32u32 {
                let candidate = root.join(format!("run-{}-{stamp}-{attempt}", std::process::id()));
                let descriptor = security_descriptor(PROTECTED_STAGING_DIR_SDDL)?;
                let attributes = SecurityAttributes {
                    n_length: std::mem::size_of::<SecurityAttributes>() as u32,
                    lp_security_descriptor: descriptor.as_ptr(),
                    b_inherit_handle: 0,
                };
                let wide = wide_path(&candidate)?;
                let result = unsafe { CreateDirectoryW(wide.as_ptr(), &attributes) };
                let error = std::io::Error::last_os_error();
                drop(descriptor);
                if result != 0 {
                    created = Some(candidate);
                    break;
                }
                if error.raw_os_error() != Some(ERROR_ALREADY_EXISTS) {
                    return Err(format!(
                        "cannot create protected autostart staging directory {candidate:?}: {error}"
                    ));
                }
            }
            let directory = created.ok_or_else(|| {
                "could not allocate a unique autostart staging directory".to_string()
            })?;
            let handle = match open_protected_path(&directory, true, "autostart staging directory")
            {
                Ok(handle) => handle,
                Err(error) => {
                    let _ = std::fs::remove_dir(&directory);
                    return Err(error);
                }
            };
            unsafe { CloseHandle(handle) };
            let file = directory.join("task.xml");
            if let Err(error) = write_protected_staging_file(&file, bytes) {
                let _ = std::fs::remove_file(&file);
                let _ = std::fs::remove_dir(&directory);
                return Err(error);
            }
            Ok(Self { directory, file })
        }
    }

    fn register_task_protected(bytes: &[u8]) -> Result<(), String> {
        let staging = StagingRun::create(bytes)?;
        let path_text = staging.file.to_string_lossy().into_owned();
        if path_text.contains('"') || path_text.contains('\n') || path_text.contains('\r') {
            return Err("autostart staging path contains unsupported characters".to_string());
        }
        let path_arg = path_text.as_str();
        let outcome = run_schtasks_direct(&[
            "/Create",
            "/TN",
            AUTOSTART_TASK_NAME,
            "/XML",
            path_arg,
            "/F",
        ]);
        drop(staging);
        let (ok, text) = outcome?;
        if ok {
            Ok(())
        } else {
            Err(format!("schtasks /Create failed: {text}"))
        }
    }

    pub fn helper_register(sid: &str) -> Result<(), String> {
        if !is_process_elevated() {
            return Err("autostart helper requires an elevated process token".to_string());
        }
        validate_helper_sid(sid)?;
        let current_sid = current_user_sid().ok_or_else(|| {
            "cannot resolve the current user SID for autostart registration".to_string()
        })?;
        if !sid.eq_ignore_ascii_case(&current_sid) {
            return Err(
                "autostart helper SID does not match the elevated user account".to_string(),
            );
        }
        let current = std::env::current_exe()
            .map_err(|err| format!("cannot resolve the helper executable: {err}"))?;
        let target = elevated_target_exe(&current)?;
        validate_helper_target(&target)?;
        let xml = task_xml(&target, sid)?;
        let bytes = encode_task_xml(&xml);
        register_task_protected(&bytes)
    }

    pub fn helper_remove() -> Result<(), String> {
        if !is_process_elevated() {
            return Err("autostart helper requires an elevated process token".to_string());
        }
        let (ok, text) = run_schtasks_direct(&["/Delete", "/TN", AUTOSTART_TASK_NAME, "/F"])?;
        if ok {
            Ok(())
        } else {
            Err(format!("schtasks /Delete failed: {text}"))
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
            let sid = std::ptr::read_unaligned(buffer.as_ptr() as *const *mut c_void);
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

    /// Real Windows backend.
    ///
    /// `elevate = true` (shell UI) relaunches the running executable through a
    /// one-time UAC consent with the hidden helper subcommand. The helper
    /// derives the target `Weir.exe` from its own `current_exe()`, builds the
    /// task XML in memory, stages it under a SYSTEM/Administrators-only
    /// ProgramData directory, calls the real System32 `schtasks.exe` and cleans
    /// up immediately. The launched Weir instance still runs with the user's
    /// normal token (`LeastPrivilege`). `elevate = false` (CLI) never pops UAC
    /// and returns a clear elevation error instead.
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
            let current = std::env::current_exe().map_err(|err| {
                AutostartFailure::new(
                    "AUTOSTART_FAILED",
                    format!("cannot resolve the running Weir executable: {err}"),
                )
            })?;
            let target = elevated_target_exe(&current).map_err(AutostartFailure::from_backend)?;
            validate_helper_target(&target).map_err(AutostartFailure::from_backend)?;
            let sid = current_user_sid().ok_or_else(|| {
                AutostartFailure::new(
                    "AUTOSTART_FAILED",
                    weir_text!(
                        "无法读取当前用户 SID，不能注册极速自启",
                        "Cannot read the current user SID; fast autostart was not registered"
                    ),
                )
            })?;
            let expected = task_xml(&target, &sid).map_err(AutostartFailure::from_backend)?;
            if xml != expected.as_str() {
                return Err(AutostartFailure::new(
                    "AUTOSTART_FAILED",
                    "scheduled task definition does not match the installed Weir target",
                ));
            }
            if self.elevate {
                return run_helper_elevated(&["register", &sid]);
            }
            if !is_process_elevated() {
                return Err(AutostartFailure::new(
                    "AUTOSTART_ELEVATION_REQUIRED",
                    weir_text!(
                        "注册极速自启（计划任务 WeirAutoStart）需要管理员权限：请在 Weir 设置中切换，或以管理员身份重新运行该命令",
                        "Registering fast autostart (scheduled task WeirAutoStart) requires administrator rights: switch it in Weir Settings or rerun this command from an elevated prompt"
                    ),
                ));
            }
            let bytes = encode_task_xml(&expected);
            register_task_protected(&bytes)
                .map_err(|err| AutostartFailure::new("AUTOSTART_FAILED", err))
        }

        fn delete_task(&self) -> Result<(), AutostartFailure> {
            if self.elevate {
                return run_helper_elevated(&["remove"]);
            }
            if !is_process_elevated() {
                return Err(AutostartFailure::new(
                    "AUTOSTART_ELEVATION_REQUIRED",
                    weir_text!(
                        "移除极速自启（计划任务 WeirAutoStart）需要管理员权限：请在 Weir 设置中切换，或以管理员身份重新运行该命令",
                        "Removing fast autostart (scheduled task WeirAutoStart) requires administrator rights: switch it in Weir Settings or rerun this command from an elevated prompt"
                    ),
                ));
            }
            let (ok, text) = run_schtasks_direct(&["/Delete", "/TN", AUTOSTART_TASK_NAME, "/F"])
                .map_err(AutostartFailure::from_backend)?;
            if ok {
                Ok(())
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

    #[cfg(test)]
    mod tests {
        use super::*;

        fn temp_label(tag: &str) -> String {
            format!(
                "weir-autostart-{tag}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|value| value.as_nanos())
                    .unwrap_or(0)
            )
        }

        #[test]
        fn protected_directory_creation_and_validation_use_restricted_dacl() -> Result<(), String> {
            let user_sid =
                current_user_sid().ok_or_else(|| "current user SID unavailable".to_string())?;
            if user_sid.eq_ignore_ascii_case("S-1-5-18") {
                // Running as SYSTEM cannot create a non-privileged owner for this test.
                return Ok(());
            }
            let path = std::env::temp_dir().join(temp_label("acl-dir"));
            // Use a test-only descriptor that pins a non-privileged owner and keeps
            // owner rights so cleanup works, while proving the protected-DACL verifier.
            let test_sddl =
                format!("O:{user_sid}D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
            let descriptor = security_descriptor(&test_sddl)?;
            let attributes = SecurityAttributes {
                n_length: std::mem::size_of::<SecurityAttributes>() as u32,
                lp_security_descriptor: descriptor.as_ptr(),
                b_inherit_handle: 0,
            };
            let wide = wide_path(&path)?;
            let created = unsafe { CreateDirectoryW(wide.as_ptr(), &attributes) };
            drop(descriptor);
            if created == 0 {
                return Err(format!(
                    "cannot create test directory: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let result = (|| -> Result<(), String> {
                let handle = open_protected_path(&path, true, "test directory")?;
                let strict = validate_protected_security(handle, "test directory", false);
                let relaxed = validate_protected_security(handle, "test directory", true);
                unsafe { CloseHandle(handle) };
                if strict.is_ok() {
                    return Err("non-SYSTEM/Administrators owner must be rejected".to_string());
                }
                relaxed
            })();
            let _ = std::fs::remove_dir(&path);
            result
        }

        #[test]
        fn permissive_directory_entries_are_rejected() -> Result<(), String> {
            let path = std::env::temp_dir().join(temp_label("acl-bad-dir"));
            let descriptor =
                security_descriptor("D:P(A;OICI;FA;;;WD)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")?;
            let attributes = SecurityAttributes {
                n_length: std::mem::size_of::<SecurityAttributes>() as u32,
                lp_security_descriptor: descriptor.as_ptr(),
                b_inherit_handle: 0,
            };
            let wide = wide_path(&path)?;
            let created = unsafe { CreateDirectoryW(wide.as_ptr(), &attributes) };
            let error = std::io::Error::last_os_error();
            drop(descriptor);
            if created == 0 {
                return Err(format!("cannot create permissive test directory: {error}"));
            }
            let result = match open_protected_path(&path, true, "permissive directory") {
                Ok(handle) => {
                    unsafe { CloseHandle(handle) };
                    Err("permissive directory DACL must be rejected".to_string())
                }
                Err(_) => Ok(()),
            };
            let _ = std::fs::remove_dir(&path);
            result
        }

        #[test]
        fn staging_guard_removes_staged_file_and_run_directory() -> Result<(), String> {
            let base = std::env::temp_dir().join(temp_label("staging"));
            std::fs::create_dir(&base).map_err(|err| err.to_string())?;
            let run = base.join("run");
            let descriptor =
                security_descriptor("D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")?;
            let attributes = SecurityAttributes {
                n_length: std::mem::size_of::<SecurityAttributes>() as u32,
                lp_security_descriptor: descriptor.as_ptr(),
                b_inherit_handle: 0,
            };
            let wide = wide_path(&run)?;
            let created = unsafe { CreateDirectoryW(wide.as_ptr(), &attributes) };
            let error = std::io::Error::last_os_error();
            drop(descriptor);
            if created == 0 {
                let _ = std::fs::remove_dir(&base);
                return Err(format!("cannot create staging test directory: {error}"));
            }
            let file = run.join("task.xml");
            std::fs::write(&file, b"staged").map_err(|err| err.to_string())?;
            let staging = StagingRun {
                directory: run.clone(),
                file: file.clone(),
            };
            drop(staging);
            let cleaned = !file.exists() && !run.exists();
            let _ = std::fs::remove_dir(&base);
            if cleaned {
                Ok(())
            } else {
                Err("staging cleanup left files behind".to_string())
            }
        }

        #[test]
        fn system32_schtasks_path_ignores_system_root_environment() -> Result<(), String> {
            let path = schtasks_exe()?;
            let name = path
                .file_name()
                .and_then(|value| value.to_str())
                .unwrap_or_default();
            if !name.eq_ignore_ascii_case("schtasks.exe") {
                return Err(format!("unexpected schtasks path {path:?}"));
            }
            let system_dir = system32_dir()?;
            if path.parent() != Some(system_dir.as_path()) {
                return Err(format!(
                    "schtasks must resolve under GetSystemDirectoryW, got {path:?}"
                ));
            }
            Ok(())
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
