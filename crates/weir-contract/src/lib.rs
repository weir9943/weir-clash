use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};

#[cfg(all(feature = "lang-zh", feature = "lang-en"))]
compile_error!("features `lang-zh` and `lang-en` are mutually exclusive");
#[cfg(not(any(feature = "lang-zh", feature = "lang-en")))]
compile_error!("exactly one of `lang-zh` or `lang-en` must be enabled");
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub mod autostart;
pub mod build_info;
pub mod config_schema;
pub mod instance;
pub mod local_nodes;
pub mod node_detail;
pub mod node_filter;
pub mod region;
pub mod trajectory;

pub const CONTRACT_VERSION: u32 = 1;
pub const DEFAULT_CONTROL_PORT: u16 = 47811;
pub const RUNTIME_DIR_NAME: &str = "runtime";
pub const BIN_DIR_NAME: &str = "bin";
/// Marker shipped at the portable root by `scripts/stage_portable.ps1`.
pub const PORTABLE_MARKER: &str = ".portable";
/// Single visible GUI entry point at the portable root.
pub const UI_EXE_NAME: &str = "Weir.exe";
/// Legacy GUI binary name kept only for development-tree fallbacks.
pub const LEGACY_UI_EXE_NAME: &str = "weir-prototype.exe";
/// CLI, MCP and L1 supervisor live inside `bin/`.
pub const CORE_EXE_NAME: &str = "weir.exe";

/// Compile-time language selection for human-facing copy. Both branches are
/// required at every call site, while the unselected literal is not emitted
/// into the binary.
#[cfg(feature = "lang-zh")]
#[macro_export]
macro_rules! weir_text {
    ($zh:expr, $en:expr $(,)?) => {
        $zh
    };
}
#[cfg(feature = "lang-en")]
#[macro_export]
macro_rules! weir_text {
    ($zh:expr, $en:expr $(,)?) => {
        $en
    };
}

pub use node_filter::is_informational_node;
pub use region::{OTHER_REGION, REGION_ORDER, infer_region, normalize_region};

/// Written by the L1 tray before an intentional full quit so the UI never
/// auto-respawns the supervisor; cleared when a fresh shell starts.
pub const SHELL_QUIT_MARKER: &str = "shell-quit-intent";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum AgentControl {
    Off,
    #[default]
    ReadOnly,
    Full,
}

impl AgentControl {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::ReadOnly => "read-only",
            Self::Full => "full",
        }
    }

    pub fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "off" => Self::Off,
            "full" => Self::Full,
            _ => Self::ReadOnly,
        }
    }

    pub fn allows_reads(self) -> bool {
        self != Self::Off
    }

    pub fn allows_writes(self) -> bool {
        self == Self::Full
    }
}

pub const PROTECTED_FIELDS: &[&str] = &[
    "mixed-port",
    "port",
    "socks-port",
    "redir-port",
    "tproxy-port",
    "listeners",
    "external-controller",
    "external-controller-tls",
    "external-controller-pipe",
    "external-controller-unix",
    "external-doh-server",
    "external-ui",
    "external-ui-url",
    "secret",
    "bind-address",
    "allow-lan",
    "authentication",
    "tunnels",
    "external-controller-cors",
];

pub const ALLOWED_OVERRIDE_FIELDS: &[&str] = &[
    "dns",
    "sniffer",
    "rules",
    "rule-providers",
    "proxies",
    "proxy-groups",
    "proxy-providers",
    "tun",
    "hosts",
    "unified-delay",
    "tcp-concurrent",
    "find-process-mode",
    "global-client-fingerprint",
    "keep-alive-interval",
    "geox-url",
    "geodata-loader",
];

/// True when `dir` is the portable `bin/` subdirectory.
pub fn is_bin_dir(dir: &Path) -> bool {
    dir.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case(BIN_DIR_NAME))
}

/// Portable application root for an executable. Both `Weir.exe` at the root
/// and `bin/weir.exe` resolve to the same directory.
pub fn app_root_for(exe: &Path) -> Option<PathBuf> {
    let dir = exe.parent()?;
    if is_bin_dir(dir) {
        dir.parent().map(Path::to_path_buf)
    } else {
        Some(dir.to_path_buf())
    }
}

/// Finds a sibling tool following the installed/portable layout rooted at
/// `exe`: `bin/<name>` from the root, `<name>` from inside `bin/`, or the flat
/// development target directory. Never returns `exe` itself.
pub fn resolve_bin_tool_for(exe: &Path, name: &str) -> Option<PathBuf> {
    let dir = exe.parent()?;
    let mut candidates = Vec::with_capacity(3);
    if is_bin_dir(dir) {
        candidates.push(dir.join(name));
    } else {
        candidates.push(dir.join(BIN_DIR_NAME).join(name));
        candidates.push(dir.join(name));
    }
    let exe_text = exe.to_string_lossy();
    candidates.into_iter().find(|path| {
        path.is_file() && !crate::autostart::same_exe_path(&path.to_string_lossy(), &exe_text)
    })
}

/// Finds a sibling tool for the current executable. `WEIR_BIN_DIR` overrides
/// discovery for development/test layouts.
pub fn resolve_bin_tool(name: &str) -> Option<PathBuf> {
    if let Ok(override_dir) = std::env::var("WEIR_BIN_DIR")
        && !override_dir.trim().is_empty()
    {
        let candidate = PathBuf::from(override_dir).join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    let exe = std::env::current_exe().ok()?;
    resolve_bin_tool_for(&exe, name)
}

/// Resolves the GUI shell binary relative to `exe`: `<root>/Weir.exe` for a
/// process running in `<root>/bin/`, or a sibling UI binary for flat layouts.
/// Never returns `exe` itself, including on case-insensitive Windows paths.
pub fn resolve_ui_binary_for(exe: &Path) -> Option<PathBuf> {
    let dir = exe.parent()?;
    let search_dir = if is_bin_dir(dir) { dir.parent()? } else { dir };
    let exe_text = exe.to_string_lossy();
    for name in [UI_EXE_NAME, LEGACY_UI_EXE_NAME] {
        let candidate = search_dir.join(name);
        if candidate.is_file()
            && !crate::autostart::same_exe_path(&candidate.to_string_lossy(), &exe_text)
        {
            return Some(candidate);
        }
    }
    None
}

/// Resolves the GUI shell binary for the current executable.
pub fn resolve_ui_binary() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    resolve_ui_binary_for(&exe)
}

/// Resolves the bundled `bin/mihomo.exe` inside the installation tree rooted
/// at `exe`. Never derives the install root from the runtime directory or cwd.
pub fn bundled_core_binary_for(exe: &Path) -> Option<PathBuf> {
    let root = app_root_for(exe)?;
    let candidate = root.join(BIN_DIR_NAME).join("mihomo.exe");
    candidate.is_file().then_some(candidate)
}

/// True when `root` carries the portable distribution marker.
pub fn is_portable_root(root: &Path) -> bool {
    root.join(PORTABLE_MARKER).is_file()
}

/// Pure resolver used by `resolve_home` and unit tests. Only the explicit
/// portable marker pins runtime to `<root>/runtime`; unmarked installations
/// honor `WEIR_HOME` first so non-portable installs can keep mutable state in
/// a separate user-writable runtime directory even when the install root is
/// read-only or contains an old runtime folder.
pub fn resolve_home_from(exe: Option<&Path>, env_home: Option<&str>) -> PathBuf {
    let portable = exe
        .and_then(app_root_for)
        .is_some_and(|root| is_portable_root(&root));
    resolve_home_from_parts(exe, env_home, portable)
}

pub fn resolve_home_from_parts(
    exe: Option<&Path>,
    env_home: Option<&str>,
    portable_marker: bool,
) -> PathBuf {
    if let Some(exe) = exe
        && let Some(root) = app_root_for(exe)
        && portable_marker
    {
        return root.join(RUNTIME_DIR_NAME);
    }
    if let Some(value) = env_home.map(str::trim).filter(|value| !value.is_empty()) {
        return PathBuf::from(value);
    }
    if let Some(exe) = exe
        && let Some(exe_dir) = exe.parent()
    {
        // A binary inside `bin/` always maps to `<root>/runtime`; never create
        // `bin/runtime` by accident.
        if is_bin_dir(exe_dir)
            && let Some(root) = exe_dir.parent()
        {
            return root.join(RUNTIME_DIR_NAME);
        }
        // Cargo workspace development tree: target/<profile>/binary.
        if let Some(workspace) = exe_dir.parent().and_then(|p| p.parent())
            && workspace.join("Cargo.toml").exists()
        {
            return workspace.join(RUNTIME_DIR_NAME);
        }
        return exe_dir.join(RUNTIME_DIR_NAME);
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        return PathBuf::from(local).join("Weir");
    }
    PathBuf::from(RUNTIME_DIR_NAME)
}

pub fn resolve_home() -> PathBuf {
    let exe = std::env::current_exe().ok();
    let env_home = std::env::var("WEIR_HOME").ok();
    resolve_home_from(exe.as_deref(), env_home.as_deref())
}

static ATOMIC_TEMP_SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
const ATOMIC_REPLACE_RETRIES: usize = 5;
const ATOMIC_REPLACE_BACKOFF_MS: [u64; ATOMIC_REPLACE_RETRIES] = [20, 40, 80, 160, 320];

fn atomic_temp_path(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("weir");
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let sequence = ATOMIC_TEMP_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    path.with_file_name(format!(
        ".{name}.tmp-{}-{nonce}-{sequence}",
        std::process::id()
    ))
}

fn transient_replace_error(error: &std::io::Error) -> bool {
    #[cfg(windows)]
    {
        matches!(error.raw_os_error(), Some(5 | 32))
    }
    #[cfg(not(windows))]
    {
        let _ = error;
        false
    }
}

#[cfg(windows)]
fn replace_path(tmp: &Path, path: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt as _;
    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
    unsafe extern "system" {
        fn MoveFileExW(existing: *const u16, new: *const u16, flags: u32) -> i32;
    }
    let wide = |value: &Path| -> Vec<u16> {
        value
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    };
    let source = wide(tmp);
    let destination = wide(path);
    let result = unsafe {
        MoveFileExW(
            source.as_ptr(),
            destination.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if result != 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(not(windows))]
fn replace_path(tmp: &Path, path: &Path) -> std::io::Result<()> {
    fs::rename(tmp, path)
}

fn replace_with_retry<R>(tmp: &Path, path: &Path, mut replace: R) -> std::io::Result<()>
where
    R: FnMut(&Path, &Path) -> std::io::Result<()>,
{
    let mut attempt = 0;
    loop {
        match replace(tmp, path) {
            Ok(()) => return Ok(()),
            Err(error) if transient_replace_error(&error) && attempt < ATOMIC_REPLACE_RETRIES => {
                std::thread::sleep(std::time::Duration::from_millis(
                    ATOMIC_REPLACE_BACKOFF_MS[attempt],
                ));
                attempt += 1;
            }
            Err(error) => return Err(error),
        }
    }
}

/// Atomically replaces `destination` with an already-synced sibling file,
/// retrying transient Windows sharing/access locks without removing the
/// previous destination on failure.
pub fn replace_path_atomic(staged: &Path, destination: &Path) -> std::io::Result<()> {
    replace_with_retry(staged, destination, replace_path)
}

fn write_bytes_atomic_with_writer<F, W>(
    path: &Path,
    bytes: &[u8],
    before_rename: F,
    write_temp: W,
) -> std::io::Result<()>
where
    F: FnOnce(&Path),
    W: FnOnce(&Path, &[u8]) -> std::io::Result<()>,
{
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = atomic_temp_path(path);
    let outcome = (|| -> std::io::Result<()> {
        write_temp(&tmp, bytes)?;
        before_rename(&tmp);
        replace_path_atomic(&tmp, path)?;
        Ok(())
    })();
    if outcome.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    outcome
}

/// Writes bytes through a unique sibling temp file, flushes it to disk, then
/// replaces the destination with a single rename. `before_rename` may tighten
/// ACLs on the staged file before it becomes visible at the final path.
pub fn write_bytes_atomic_with<F>(
    path: &Path,
    bytes: &[u8],
    before_rename: F,
) -> std::io::Result<()>
where
    F: FnOnce(&Path),
{
    write_bytes_atomic_with_writer(path, bytes, before_rename, |tmp, data| {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(tmp)?;
        file.write_all(data)?;
        file.sync_all()
    })
}

pub fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    write_bytes_atomic_with(path, bytes, |_| {})
}

/// Preserves the first corrupt copy of a metadata file beside it without
/// replacing an earlier backup. Callers decide when recovery should proceed.
pub fn backup_corrupt_bytes(path: &Path, bytes: &[u8]) -> std::io::Result<Option<PathBuf>> {
    let Some(name) = path.file_name().and_then(|value| value.to_str()) else {
        return Ok(None);
    };
    let backup = path.with_file_name(format!("{name}.corrupt"));
    if backup.exists() {
        return Ok(Some(backup));
    }
    write_bytes_atomic(&backup, bytes)?;
    Ok(Some(backup))
}

#[derive(Clone, Debug)]
pub struct RuntimePaths {
    pub home: PathBuf,
    install_root: Option<PathBuf>,
    pub manifest: PathBuf,
    pub override_json: PathBuf,
    pub override_yaml: PathBuf,
    pub profile_yaml: PathBuf,
    pub profile_json: PathBuf,
    pub cores: PathBuf,
    pub run: PathBuf,
    pub tmp: PathBuf,
    pub preflight_data: PathBuf,
    pub control_file: PathBuf,
    pub runtime_file: PathBuf,
    pub effective_config: PathBuf,
    pub last_good_config: PathBuf,
    pub receipts: PathBuf,
    pub sysproxy_receipt: PathBuf,
    pub logs: PathBuf,
    pub supervisor_log: PathBuf,
    pub mihomo_log: PathBuf,
}

impl RuntimePaths {
    pub fn new(home: impl Into<PathBuf>) -> Self {
        let install_root = std::env::current_exe()
            .ok()
            .and_then(|exe| app_root_for(&exe));
        Self::with_install_root(home, install_root)
    }

    pub fn for_executable(home: impl Into<PathBuf>, exe: &Path) -> Self {
        Self::with_install_root(home, app_root_for(exe))
    }

    pub fn with_install_root(home: impl Into<PathBuf>, install_root: Option<PathBuf>) -> Self {
        let home = home.into();
        let cores = home.join("cores");
        let run = home.join("run");
        let receipts = home.join("receipts");
        let logs = home.join("logs");
        Self {
            manifest: home.join("manifest.json"),
            override_json: home.join("override.json"),
            override_yaml: home.join("override.yaml"),
            profile_yaml: home.join("profile.yaml"),
            profile_json: home.join("profile.json"),
            cores,
            run: run.clone(),
            tmp: run.join("tmp"),
            preflight_data: run.join("preflight"),
            control_file: run.join("control.json"),
            runtime_file: run.join("runtime.json"),
            effective_config: run.join("config.json"),
            last_good_config: run.join("last-good.json"),
            sysproxy_receipt: receipts.join("sysproxy-original.json"),
            receipts,
            logs: logs.clone(),
            supervisor_log: logs.join("supervisor.log"),
            mihomo_log: logs.join("mihomo.log"),
            home,
            install_root,
        }
    }

    pub fn install_root(&self) -> Option<&Path> {
        self.install_root.as_deref()
    }

    pub fn slot_dir(&self, slot: &str) -> PathBuf {
        self.cores.join(slot)
    }

    pub fn slot_binary(&self, slot: &str) -> PathBuf {
        self.cores.join(slot).join("mihomo.exe")
    }

    /// Core bundled under `<install_root>/bin/mihomo.exe`. The install root is
    /// captured from the executable layout and never inferred from runtime home.
    pub fn bundled_core_binary(&self) -> Option<PathBuf> {
        if let Ok(dir) = std::env::var("WEIR_BIN_DIR")
            && !dir.trim().is_empty()
        {
            let candidate = PathBuf::from(dir).join("mihomo.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        let root = self.install_root.clone().or_else(|| {
            std::env::current_exe()
                .ok()
                .and_then(|exe| app_root_for(&exe))
        })?;
        let candidate = root.join(BIN_DIR_NAME).join("mihomo.exe");
        candidate.is_file().then_some(candidate)
    }

    /// Resolves the slot binary, falling back to the bundled `bin/mihomo.exe`
    /// for slot-a so a clean portable tree needs no `runtime/cores` copy.
    pub fn slot_binary_resolved(&self, slot: &str) -> PathBuf {
        let slot_path = self.slot_binary(slot);
        if slot_path.exists() {
            return slot_path;
        }
        if slot == "slot-a"
            && let Some(bundled) = self.bundled_core_binary()
        {
            return bundled;
        }
        slot_path
    }

    pub fn ensure_dirs(&self) -> std::io::Result<()> {
        fs::create_dir_all(&self.home)?;
        fs::create_dir_all(&self.cores)?;
        fs::create_dir_all(&self.run)?;
        fs::create_dir_all(&self.tmp)?;
        fs::create_dir_all(&self.preflight_data)?;
        fs::create_dir_all(&self.receipts)?;
        fs::create_dir_all(&self.logs)?;
        Ok(())
    }

    pub fn active_override(&self) -> PathBuf {
        if self.override_json.exists() {
            self.override_json.clone()
        } else if self.override_yaml.exists() {
            self.override_yaml.clone()
        } else {
            self.override_json.clone()
        }
    }

    pub fn active_profile(&self) -> Option<PathBuf> {
        if self.profile_yaml.exists() {
            Some(self.profile_yaml.clone())
        } else if self.profile_json.exists() {
            Some(self.profile_json.clone())
        } else {
            None
        }
    }
}

pub fn normalize_slot(value: &str) -> Option<String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "a" | "slot-a" | "slota" => Some("slot-a".to_string()),
        "b" | "slot-b" | "slotb" => Some("slot-b".to_string()),
        _ => None,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ControlInfo {
    pub contract: u32,
    pub port: u16,
    pub token: String,
    /// Owning supervisor process id. Legacy control files omit this field.
    #[serde(default)]
    pub pid: u32,
    /// Full path of the supervising executable. Legacy control files omit this field.
    #[serde(default)]
    pub exe_path: String,
}

impl ControlInfo {
    /// True when the record carries enough identity metadata to verify the
    /// listening process before sending the plaintext UI token.
    pub fn has_owner_metadata(&self) -> bool {
        self.pid != 0 && !self.exe_path.trim().is_empty()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct ConfigIssueSnapshot {
    pub file: String,
    pub line: u32,
    pub column: u32,
    pub summary: String,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConfigStatusSnapshot {
    pub verified: bool,
    pub checked_at: String,
    pub duration_ms: u32,
    pub error: Option<ConfigIssueSnapshot>,
    pub last_good_at: String,
    pub seq: u64,
    pub reload_count: u64,
}

impl Default for ConfigStatusSnapshot {
    fn default() -> Self {
        Self {
            verified: true,
            checked_at: String::new(),
            duration_ms: 0,
            error: None,
            last_good_at: String::new(),
            seq: 0,
            reload_count: 0,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct SystemProxySnapshot {
    pub enabled: bool,
    pub endpoint: String,
    pub receipt_present: bool,
    pub recovered_on_startup: bool,
    /// True only while the active registry proxy points at Weir's own loopback
    /// listener. External proxy takeovers are reported separately.
    #[serde(default)]
    pub owned_by_weir: bool,
    #[serde(default)]
    pub external_proxy_detected: bool,
    #[serde(default)]
    pub external_proxy_endpoint: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct FailoverSnapshot {
    pub at: String,
    pub from_slot: String,
    pub to_slot: String,
    pub reason: String,
    pub probe_ms: u64,
    pub attempts: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq)]
pub struct ProxyNodeSnapshot {
    pub name: String,
    pub group: String,
    pub kind: String,
    pub region: String,
    pub active: bool,
    pub alive: bool,
    pub tested: bool,
    pub latency_ms: Option<u16>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq)]
pub struct ProxyGroupSnapshot {
    pub name: String,
    pub kind: String,
    pub now: String,
    #[serde(default)]
    pub nodes: Vec<ProxyNodeSnapshot>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct TunSnapshot {
    pub installed: bool,
    pub service_running: bool,
    pub enabled: bool,
    #[serde(default)]
    pub service_version: String,
    /// True when the installed service protocol/version/hash does not match
    /// the bundled `bin/` service and an in-place service update is advised.
    #[serde(default)]
    pub service_upgrade_required: bool,
    #[serde(default)]
    pub service_epoch: u16,
    #[serde(default)]
    pub bundled_service_version: String,
    #[serde(default)]
    pub service_alignment: String,
    #[serde(default)]
    pub core_pid: Option<u32>,
    #[serde(default)]
    pub active_owner: bool,
    #[serde(default)]
    pub wintun_ready: bool,
    #[serde(default)]
    pub wintun_detail: String,
    #[serde(default)]
    pub last_error: String,
    /// Read-only detection of active third-party proxy TUN adapters.
    #[serde(default)]
    pub external_tun_detected: bool,
    #[serde(default)]
    pub external_tun_detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq)]
pub struct ConnectionSnapshot {
    pub id: String,
    pub host: String,
    pub process: String,
    pub rule: String,
    pub network: String,
    pub upload: u64,
    pub download: u64,
    pub duration_secs: u64,
}

/// Background delay-test progress and the most recent coalesced result batch.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq)]
pub struct DelayTestSnapshot {
    #[serde(default)]
    pub running: bool,
    #[serde(default)]
    pub cancelled: bool,
    #[serde(default)]
    pub generation: u64,
    #[serde(default)]
    pub total: u32,
    #[serde(default)]
    pub done: u32,
    #[serde(default)]
    pub batch_seq: u64,
    #[serde(default)]
    pub results: std::collections::BTreeMap<String, Option<u16>>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq)]
pub struct SubscriptionUsage {
    #[serde(default)]
    pub upload: u64,
    #[serde(default)]
    pub download: u64,
    #[serde(default)]
    pub total: u64,
    #[serde(default)]
    pub expire: u64,
}

impl SubscriptionUsage {
    pub fn used(&self) -> u64 {
        self.upload.saturating_add(self.download)
    }

    pub fn remaining(&self) -> Option<u64> {
        (self.total > 0).then(|| self.total.saturating_sub(self.used()))
    }

    pub fn has_any(&self) -> bool {
        self.total > 0 || self.expire > 0 || self.used() > 0
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq)]
pub struct SubscriptionEntry {
    pub id: String,
    pub name: String,
    /// User-defined remark; empty falls back to the fetched subscription name.
    #[serde(default)]
    pub remark: String,
    /// Host-only display form; path/query tokens are never exposed.
    pub host: String,
    #[serde(default)]
    pub active: bool,
    #[serde(default)]
    pub auto_update: bool,
    /// Scheduled refresh period in hours; 0 means disabled and unknown values
    /// fall back to the legacy 24-hour cadence.
    #[serde(default)]
    pub auto_interval_hours: u16,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub last_error: String,
    #[serde(default)]
    pub skipped_nodes: u32,
    #[serde(default)]
    pub total_nodes: u32,
    #[serde(default)]
    pub usage: SubscriptionUsage,
    #[serde(default)]
    pub has_saved: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq)]
pub struct SubscriptionSnapshot {
    #[serde(default)]
    pub entries: Vec<SubscriptionEntry>,
    #[serde(default)]
    pub active_id: String,
    #[serde(default)]
    pub has_profile: bool,
    #[serde(default)]
    pub busy: bool,
    #[serde(default)]
    pub busy_action: String,
    #[serde(default)]
    pub last_notice: String,
    #[serde(default)]
    pub last_notice_error: bool,
    /// Monotonic event cursor for one-shot subscription notices. A freshly
    /// attached UI baselines this value on its first snapshot so historical
    /// notices are never replayed after closing/reopening the shell.
    #[serde(default)]
    pub notice_seq: u64,
}

/// Per-application whitelist proxy configuration (TUN mode only).
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq)]
pub struct AppWhitelistEntry {
    /// Executable name (`PROCESS-NAME`) or directory prefix (`PROCESS-PATH`).
    pub value: String,
    /// `name` or `path`.
    #[serde(default)]
    pub kind: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq)]
pub struct AppWhitelistSnapshot {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub target_group: String,
    #[serde(default)]
    pub apps: Vec<AppWhitelistEntry>,
    #[serde(default)]
    pub tun_only: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DataPlaneSnapshot {
    pub traffic_down: f64,
    pub traffic_up: f64,
    pub connections: Vec<ConnectionSnapshot>,
    pub proxies: Vec<ProxyNodeSnapshot>,
    #[serde(default)]
    pub groups: Vec<ProxyGroupSnapshot>,
    pub group: String,
    pub profile_path: String,
    pub ws_traffic: bool,
    pub ws_connections: bool,
    #[serde(default)]
    pub nodes_revision: u64,
    #[serde(default)]
    pub connections_rev: u64,
    #[serde(default)]
    pub delay_test: DelayTestSnapshot,
    /// True when `proxies`/`groups` reflect the complete current node set.
    /// Light snapshots leave them empty while still reporting `nodes_revision`.
    #[serde(default = "default_true")]
    pub proxies_included: bool,
    /// True when `connections` reflects the complete current connection table.
    #[serde(default = "default_true")]
    pub connections_included: bool,
}

impl Default for DataPlaneSnapshot {
    fn default() -> Self {
        Self {
            traffic_down: 0.0,
            traffic_up: 0.0,
            connections: Vec::new(),
            proxies: Vec::new(),
            groups: Vec::new(),
            group: String::new(),
            profile_path: String::new(),
            ws_traffic: false,
            ws_connections: false,
            nodes_revision: 0,
            connections_rev: 0,
            delay_test: DelayTestSnapshot::default(),
            proxies_included: true,
            connections_included: true,
        }
    }
}

/// Minimal status consumed by the tray menu, avoiding a full data-plane snapshot.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct TrayStatus {
    pub core_running: bool,
    pub healthy: bool,
    pub version: String,
    pub tun_enabled: bool,
    pub system_proxy_owned: bool,
    pub paused_takeover: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct SupervisorSnapshot {
    pub contract: u32,
    #[serde(default)]
    pub revision: u64,
    pub supervisor_pid: u32,
    /// Compile-time application version reported by the running supervisor for
    /// the shell/supervisor handshake. Older supervisors omit this field.
    #[serde(default)]
    pub supervisor_version: String,
    /// True once the L1 tray icon thread has registered the system tray icon.
    #[serde(default)]
    pub tray_ready: bool,
    pub core_running: bool,
    pub healthy: bool,
    pub meta: bool,
    pub version: String,
    pub slot: String,
    pub last_known_good: String,
    pub mixed_port: u16,
    #[serde(default)]
    pub mixed_port_fallback: bool,
    #[serde(default)]
    pub preferred_mixed_port: Option<u16>,
    #[serde(default)]
    pub mixed_port_conflict: Option<u16>,
    /// True when the runtime filesystem cannot hold NTFS private ACLs (for
    /// example exFAT/FAT32); normal mode continues with read-only degradation.
    #[serde(default)]
    pub security_degraded: bool,
    pub api_port: u16,
    pub mode: String,
    pub override_path: String,
    pub effective_path: String,
    pub config: ConfigStatusSnapshot,
    pub system_proxy: SystemProxySnapshot,
    pub last_failover: Option<FailoverSnapshot>,
    pub started_at: String,
    pub updated_at: String,
    #[serde(default)]
    pub profile_path: String,
    #[serde(default)]
    pub tun: TunSnapshot,
    /// Takeover mode that was active when the master switch paused the core:
    /// `"tun"` or `"system_proxy"`. Cleared on one-click resume, explicit
    /// takeover changes, and direct takeover-mode switches.
    #[serde(default)]
    pub paused_takeover: Option<String>,
    #[serde(default)]
    pub data: DataPlaneSnapshot,
    #[serde(default)]
    pub subscriptions: SubscriptionSnapshot,
    #[serde(default)]
    pub app_whitelist: AppWhitelistSnapshot,
}

impl SupervisorSnapshot {
    pub fn core_label(&self) -> String {
        if self.core_running && self.healthy && !self.version.is_empty() {
            format!(
                "{} · {} · {}",
                self.version,
                if self.meta { "meta" } else { "non-meta" },
                self.slot
            )
        } else if !self.version.is_empty() {
            format!("{} · {}", self.version, self.slot)
        } else {
            "Core offline".to_string()
        }
    }

    pub fn local_proxy(&self) -> String {
        format!("127.0.0.1:{}", self.mixed_port)
    }
}

fn default_rpc_source() -> String {
    "ui".to_string()
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RpcRequest {
    pub v: u32,
    pub id: u64,
    pub auth: String,
    pub op: String,
    #[serde(default)]
    pub params: Value,
    #[serde(default = "default_rpc_source")]
    pub source: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RpcError {
    pub code: String,
    pub message: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RpcResponse {
    pub v: u32,
    pub id: u64,
    pub ok: bool,
    #[serde(default)]
    pub data: Value,
    #[serde(default)]
    pub error: Option<RpcError>,
}

impl RpcResponse {
    pub fn ok(id: u64, data: Value) -> Self {
        Self {
            v: CONTRACT_VERSION,
            id,
            ok: true,
            data,
            error: None,
        }
    }

    pub fn err(id: u64, code: &str, message: impl Into<String>) -> Self {
        Self {
            v: CONTRACT_VERSION,
            id,
            ok: false,
            data: Value::Null,
            error: Some(RpcError {
                code: code.to_string(),
                message: message.into(),
            }),
        }
    }

    pub fn err_data(id: u64, code: &str, message: impl Into<String>, data: Value) -> Self {
        Self {
            v: CONTRACT_VERSION,
            id,
            ok: false,
            data,
            error: Some(RpcError {
                code: code.to_string(),
                message: message.into(),
            }),
        }
    }
}

pub fn write_control_info(path: &Path, info: &ControlInfo) -> std::io::Result<()> {
    let bytes = serde_json::to_vec_pretty(info).unwrap_or_default();
    write_bytes_atomic(path, &bytes)
}

pub fn read_control_info(path: &Path) -> Option<ControlInfo> {
    let bytes = fs::read(path).ok()?;
    let info: ControlInfo = serde_json::from_slice(&bytes).ok()?;
    // A zero port can never identify a live supervisor endpoint; rejecting it
    // prevents legacy readers from falling back to a fixed well-known port.
    (info.contract == CONTRACT_VERSION && info.port != 0).then_some(info)
}

pub fn rpc_call(
    port: u16,
    token: &str,
    id: u64,
    op: &str,
    params: Value,
    timeout: Duration,
) -> Result<RpcResponse, String> {
    rpc_call_from(port, token, id, op, params, timeout, "ui")
}

pub fn rpc_call_from(
    port: u16,
    token: &str,
    id: u64,
    op: &str,
    params: Value,
    timeout: Duration,
    source: &str,
) -> Result<RpcResponse, String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, timeout).map_err(|e| e.to_string())?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let request = RpcRequest {
        v: CONTRACT_VERSION,
        id,
        auth: token.to_string(),
        op: op.to_string(),
        params,
        source: source.to_string(),
    };
    let mut line = serde_json::to_string(&request).map_err(|e| e.to_string())?;
    line.push('\n');
    stream
        .write_all(line.as_bytes())
        .map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;
    let mut reader = BufReader::new(stream);
    let mut response_line = String::new();
    reader
        .read_line(&mut response_line)
        .map_err(|e| e.to_string())?;
    if response_line.trim().is_empty() {
        return Err("empty response".to_string());
    }
    serde_json::from_str(&response_line).map_err(|e| e.to_string())
}

pub const REDACTED_URL_CACHE_CAPACITY: usize = 256;

static REGISTERED_URLS: std::sync::OnceLock<std::sync::Mutex<Vec<String>>> =
    std::sync::OnceLock::new();

/// Registers a subscription URL (or any temporary user-entered URL) so every
/// log, diagnostics bundle and feedback rendering replaces it with the
/// canonical `[redacted-url]` marker, including its token/query payload.
/// The registry is bounded and LRU-ordered: re-registering refreshes recency
/// and the least recently used entry is evicted at capacity.
pub fn register_redacted_url(url: &str) {
    let trimmed = url.trim();
    if trimmed.len() < 8 {
        return;
    }
    let registry = REGISTERED_URLS.get_or_init(|| std::sync::Mutex::new(Vec::new()));
    if let Ok(mut urls) = registry.lock() {
        if let Some(index) = urls.iter().position(|existing| existing == trimmed) {
            let existing = urls.remove(index);
            urls.push(existing);
            return;
        }
        if urls.len() >= REDACTED_URL_CACHE_CAPACITY {
            urls.remove(0);
        }
        urls.push(trimmed.to_string());
    }
}

pub fn registered_redacted_urls() -> Vec<String> {
    REGISTERED_URLS
        .get()
        .and_then(|registry| registry.lock().ok().map(|urls| urls.clone()))
        .unwrap_or_default()
}

/// Replaces registered URLs and any other `http(s)://` span with
/// `[redacted-url]` before the credential scanner runs.
pub fn redact_urls_pass(input: &str) -> String {
    let mut working = input.to_string();
    for url in registered_redacted_urls() {
        if !url.is_empty() {
            working = working.replace(&url, "[redacted-url]");
        }
    }
    let bytes = working.as_bytes();
    let len = bytes.len();
    let lower = working.to_ascii_lowercase();
    let lower_bytes = lower.as_bytes();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    while i < len {
        let scheme_len = if lower_bytes
            .get(i..)
            .is_some_and(|tail| tail.starts_with(b"https://"))
        {
            Some(8)
        } else if lower_bytes
            .get(i..)
            .is_some_and(|tail| tail.starts_with(b"http://"))
        {
            Some(7)
        } else {
            None
        };
        if let Some(scheme_len) = scheme_len
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            out.push_str("[redacted-url]");
            let mut j = i + scheme_len;
            while j < len && !is_url_end(bytes[j]) {
                j += 1;
            }
            i = j;
            continue;
        }
        let ch = working[i..].chars().next().unwrap_or('\0');
        if ch == '\0' {
            break;
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

pub fn redact_sensitive(input: &str) -> String {
    let prepared = redact_urls_pass(input);
    let input = prepared.as_str();
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    while i < len {
        // UUID (8-4-4-4-12)
        if i + 36 <= len
            && let Some(candidate) = input.get(i..i + 36)
        {
            let boundary_ok = i == 0 || !is_word_byte(bytes[i - 1]);
            let end_ok = i + 36 == len || !is_word_byte(bytes[i + 36]);
            if boundary_ok && end_ok && is_uuid(candidate) {
                out.push_str("[uuid-redacted]");
                i += 36;
                continue;
            }
        }
        // Standalone bearer tokens ("Bearer <token>")
        let boundary_ok = i == 0 || !is_word_byte(bytes[i - 1]);
        if boundary_ok
            && i + 7 <= len
            && input
                .get(i..i + 7)
                .is_some_and(|chunk| chunk.eq_ignore_ascii_case("bearer "))
        {
            out.push_str("Bearer [secret-redacted]");
            let mut j = i + 7;
            while j < len {
                let b = bytes[j];
                if b.is_ascii_whitespace()
                    || matches!(b, b'"' | b'\'' | b',' | b';' | b')' | b']' | b'}')
                {
                    break;
                }
                j += 1;
            }
            i = j;
            continue;
        }
        // key=value / key: value / JSON "key": "value"
        if boundary_ok && let Some((value_start, value_end)) = sensitive_value_span(&input[i..]) {
            let candidate = &input[i + value_start..i + value_end];
            let already_redacted =
                candidate.starts_with("[secret-redacted") || candidate.starts_with("[redacted-url");
            if !already_redacted {
                out.push_str(&input[i..i + value_start]);
                out.push_str("[secret-redacted]");
                i += value_end;
                continue;
            }
        }
        // Long hex token (secrets, controller tokens)
        if bytes[i].is_ascii_hexdigit() {
            let boundary_ok = i == 0 || !is_word_byte(bytes[i - 1]);
            let mut j = i;
            while j < len && bytes[j].is_ascii_hexdigit() {
                j += 1;
            }
            let end_ok = j == len || !is_word_byte(bytes[j]);
            if boundary_ok && end_ok && j - i >= 32 {
                out.push_str("[secret-redacted]");
                i = j;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn is_url_end(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b',' | b';' | b')' | b']' | b'}')
}

fn is_uuid(s: &str) -> bool {
    if s.len() != 36 {
        return false;
    }
    for (ix, b) in s.bytes().enumerate() {
        if matches!(ix, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn sensitive_value_span(s: &str) -> Option<(usize, usize)> {
    const KEYS: &[&str] = &[
        "subscription-url",
        "subscription_url",
        "subscription",
        "authorization",
        "password",
        "secret",
        "token",
        "uuid",
    ];
    let bytes = s.as_bytes();
    for key in KEYS {
        if bytes.len() <= key.len() || !s.is_char_boundary(key.len()) {
            continue;
        }
        if !s[..key.len()].eq_ignore_ascii_case(key) {
            continue;
        }
        let next = bytes[key.len()];
        if !(next.is_ascii_whitespace() || matches!(next, b'"' | b'\'' | b':' | b'=')) {
            continue;
        }
        let mut j = key.len();
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        if j < bytes.len() && matches!(bytes[j], b'"' | b'\'') {
            j += 1;
        }
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        if j >= bytes.len() || !matches!(bytes[j], b':' | b'=') {
            continue;
        }
        j += 1;
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        let quote = if j < bytes.len() && matches!(bytes[j], b'"' | b'\'') {
            let q = bytes[j];
            j += 1;
            Some(q)
        } else {
            None
        };
        let value_start = j;
        while j < bytes.len() {
            if let Some(q) = quote {
                if bytes[j] == q {
                    break;
                }
            } else if bytes[j].is_ascii_whitespace()
                || matches!(bytes[j], b',' | b';' | b'"' | b'\'' | b'}' | b']' | b')')
            {
                break;
            }
            j += 1;
        }
        if j > value_start {
            if quote.is_none() && s[value_start..j].eq_ignore_ascii_case("bearer") {
                let mut k = j;
                while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                    k += 1;
                }
                while k < bytes.len() {
                    let b = bytes[k];
                    if b.is_ascii_whitespace() || matches!(b, b',' | b';' | b'"' | b'\'') {
                        break;
                    }
                    k += 1;
                }
                if k > j {
                    return Some((value_start, k));
                }
            }
            return Some((value_start, j));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{AgentControl, redact_sensitive};

    #[test]
    fn redacts_uuid_url_secret_and_hex_tokens() {
        let raw = "node=550e8400-e29b-41d4-a716-446655440000 subscription=https://sub.example.com/link?token=abc123 secret=topsecret token: xyz789 \"uuid\": \"123e4567-e89b-12d3-a456-426614174000\" hex=0123456789abcdef0123456789abcdef0123456789abcdef";
        let clean = redact_sensitive(raw);
        assert!(
            clean.contains("[uuid-redacted]"),
            "redacted output must include the UUID marker"
        );
        assert!(
            clean.contains("subscription=[redacted-url]"),
            "redacted output must include the URL marker"
        );
        assert!(
            clean.contains("secret=[secret-redacted]"),
            "redacted output must mask secret assignments"
        );
        assert!(
            clean.contains("token: [secret-redacted]"),
            "redacted output must mask token headers"
        );
        assert!(
            clean.contains("hex=[secret-redacted]"),
            "redacted output must mask hexadecimal values"
        );
        assert!(
            clean.contains("[redacted-url]"),
            "redacted output must include the redacted URL marker"
        );
        assert!(!clean.contains("550e8400-e29b-41d4-a716-446655440000"));
        assert!(!clean.contains("sub.example.com"));
        assert!(!clean.contains("topsecret"));
        assert!(!clean.contains("abc123"));
    }

    #[test]
    fn redacts_plain_urls_to_scheme_only() {
        let clean = redact_sensitive("fetch https://example.com/very/secret.json?key=1 now");
        assert_eq!(clean, "fetch [redacted-url] now");
    }

    #[test]
    fn redacts_userinfo_urls_without_residual_identity_fragments() {
        for raw in [
            "fetch https://user:pass@domain/path?a=1 done",
            "fetch https://user%40name:p%3Ass%3Aword@example.test/path?a=1 done",
        ] {
            let clean = redact_sensitive(raw);
            assert_eq!(clean, "fetch [redacted-url] done");
            let pass = super::redact_urls_pass(raw);
            assert_eq!(pass, "fetch [redacted-url] done");
            let has_fragment = clean.contains("user")
                || clean.contains("domain")
                || clean.contains("example.test")
                || clean.contains('@')
                || clean.contains("path?a=1");
            assert!(
                !has_fragment,
                "redacted URL must not leave userinfo or path fragments"
            );
        }
    }

    #[test]
    fn contract_v1_regression_surface_is_locked() {
        assert_eq!(super::CONTRACT_VERSION, 1);
        assert_eq!(super::DEFAULT_CONTROL_PORT, 47811);
        assert!(super::PROTECTED_FIELDS.contains(&"mixed-port"));
        assert!(super::PROTECTED_FIELDS.contains(&"secret"));
        assert!(super::PROTECTED_FIELDS.contains(&"external-controller"));
        assert!(super::ALLOWED_OVERRIDE_FIELDS.contains(&"dns"));
        assert!(super::ALLOWED_OVERRIDE_FIELDS.contains(&"rules"));
        assert!(super::ALLOWED_OVERRIDE_FIELDS.contains(&"proxies"));
        assert!(super::ALLOWED_OVERRIDE_FIELDS.contains(&"geodata-loader"));
    }

    #[test]
    fn registered_subscription_urls_are_replaced_with_canonical_marker() {
        let url = "https://sub.example.test/api/v1/client/subscribe?token=VerySecretToken123";
        super::register_redacted_url(url);
        let raw = format!("fetched {url} and token=othersecret");
        let clean = redact_sensitive(&raw);
        assert!(
            !clean.contains("VerySecretToken123"),
            "redaction must remove the registered URL token"
        );
        assert!(
            !clean.contains("sub.example.test"),
            "redaction must remove the registered URL host"
        );
        assert!(
            clean.contains("fetched [redacted-url] and"),
            "redaction must preserve surrounding log text"
        );
        assert!(
            clean.contains("token=[secret-redacted]"),
            "redaction must mask inline token assignments"
        );
    }

    #[test]
    fn redacted_url_registry_is_bounded_lru_with_refresh_and_eviction() {
        let nonce = format!(
            "lru-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        );
        let touched = format!("https://{nonce}-touched.example/sub?token=secret");
        super::register_redacted_url(&touched);
        for index in 0..320 {
            super::register_redacted_url(&format!(
                "https://{nonce}-old-{index}.example/sub?token=secret"
            ));
        }
        super::register_redacted_url(&touched);
        for index in 0..120 {
            super::register_redacted_url(&format!(
                "https://{nonce}-new-{index}.example/sub?token=secret"
            ));
        }
        let urls = super::registered_redacted_urls();
        assert!(
            urls.len() <= 256,
            "redacted URL registry must stay bounded, got {} entries",
            urls.len()
        );
        assert!(
            urls.iter().any(|url| url == &touched),
            "re-registered URL must refresh recency and survive eviction"
        );
        assert!(
            urls.iter()
                .any(|url| url.contains(&format!("{nonce}-new-119.example"))),
            "newest registered URL must remain registered"
        );
        assert!(
            !urls
                .iter()
                .any(|url| url.contains(&format!("{nonce}-old-0.example"))),
            "oldest unused URL must be evicted once capacity is exceeded"
        );
        let clean = redact_sensitive(&format!("fetch {touched} done"));
        assert!(clean.contains("[redacted-url]"));
        assert!(!clean.contains(&nonce), "recent URL must remain redacted");
    }

    #[test]
    fn trajectory_ring_is_bounded_fifo_and_sanitizes_text() {
        let nonce = format!(
            "traj-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        );
        for index in 0..80 {
            super::trajectory::record(
                "test_event",
                &format!(
                    "{nonce}-item-{index} authorization: Bearer topsecret token=abc123 url=https://secret.example/x"
                ),
            );
        }
        let events = super::trajectory::snapshot();
        assert_eq!(events.len(), 64);
        assert_eq!(events.len(), super::trajectory::TRAJECTORY_CAPACITY);
        assert!(
            events.windows(2).all(|pair| pair[0].seq < pair[1].seq),
            "trajectory sequence must be monotonic FIFO"
        );
        assert!(
            events
                .last()
                .is_some_and(|event| event.detail.contains(&format!("{nonce}-item-79"))),
            "newest trajectory event must be retained"
        );
        assert!(
            events
                .iter()
                .all(|event| !event.detail.contains(&format!("{nonce}-item-0 "))),
            "oldest trajectory event must be evicted beyond 64 entries"
        );
        assert!(
            events
                .iter()
                .all(|event| !event.detail.contains("topsecret")
                    && !event.detail.contains("abc123")
                    && !event.detail.contains("secret.example")),
            "trajectory details must be redacted"
        );
        assert!(
            events
                .iter()
                .any(|event| event.detail.contains("[secret-redacted]")),
            "trajectory must retain the canonical secret marker"
        );
    }

    #[test]
    fn redaction_handles_non_ascii_text() {
        let clean = redact_sensitive("中文日志 secret=abc https://例子.测试/path 你好");
        assert!(!clean.contains("abc"));
        assert!(clean.contains("中文日志"));
    }

    #[test]
    fn redaction_keeps_json_lines_parseable() {
        let line = r#"{"subject":"secret=topsecret123","result":"error"}"#;
        let clean = redact_sensitive(line);
        assert!(
            !clean.contains("topsecret123"),
            "redaction must remove the secret assignment value"
        );
        let parsed: serde_json::Value = serde_json::from_str(&clean).unwrap();
        assert_eq!(parsed["subject"], "secret=[secret-redacted]");
        assert_eq!(parsed["result"], "error");
        let twice = redact_sensitive(&clean);
        assert_eq!(twice, clean, "redaction must be idempotent");
        let bearer = redact_sensitive("Authorization: Bearer topsecret123");
        assert_eq!(redact_sensitive(&bearer), bearer);
    }

    #[test]
    fn snapshot_paused_takeover_is_additive_and_backward_compatible() {
        let mut value = serde_json::to_value(super::SupervisorSnapshot::default()).unwrap();
        assert!(value.get("paused_takeover").is_some());
        assert!(value["paused_takeover"].is_null());
        value
            .as_object_mut()
            .unwrap()
            .remove("paused_takeover")
            .expect("field present");
        let legacy: super::SupervisorSnapshot = serde_json::from_value(value).unwrap();
        assert_eq!(legacy.paused_takeover, None);

        let remembered = super::SupervisorSnapshot {
            paused_takeover: Some("tun".to_string()),
            ..Default::default()
        };
        let encoded = serde_json::to_value(&remembered).unwrap();
        assert_eq!(encoded["paused_takeover"], "tun");
    }

    #[test]
    fn home_resolution_handles_portable_bin_layout_and_env_override() {
        use std::path::{Path, PathBuf};
        let root = Path::new(r"C:\Apps\Weir");
        let bin_exe = root.join("bin").join("weir.exe");
        assert_eq!(
            super::resolve_home_from(Some(&bin_exe), None),
            root.join("runtime"),
            "bin/weir.exe must never create bin/runtime"
        );
        let ui_exe = root.join("Weir.exe");
        assert_eq!(
            super::resolve_home_from(Some(&ui_exe), None),
            root.join("runtime")
        );
        assert_eq!(
            super::resolve_home_from(Some(&bin_exe), Some(r"D:\isolated-home")),
            PathBuf::from(r"D:\isolated-home")
        );
        assert_eq!(super::app_root_for(&bin_exe).unwrap(), root.to_path_buf());
        assert_eq!(super::app_root_for(&ui_exe).unwrap(), root.to_path_buf());
    }

    fn non_portable_fixture_base(tag: &str) -> std::path::PathBuf {
        let base = std::env::temp_dir().join(format!(
            "weir-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&base).unwrap();
        base
    }

    #[test]
    fn non_portable_fixture_child_mode() {
        if std::env::var_os("WEIR_FIXTURE_CHILD").is_none() {
            return;
        }
        let install = std::path::PathBuf::from(
            std::env::var_os("WEIR_FIXTURE_INSTALL").expect("fixture install path"),
        );
        let runtime = std::path::PathBuf::from(
            std::env::var_os("WEIR_FIXTURE_RUNTIME").expect("fixture runtime path"),
        );
        let exe = std::env::current_exe().expect("current exe");
        assert_eq!(
            super::app_root_for(&exe).as_deref(),
            Some(install.as_path())
        );
        assert_eq!(super::resolve_home(), runtime);
        let ui = super::resolve_ui_binary().expect("ui binary");
        assert_eq!(ui, install.join("Weir.exe"));
        let service = super::resolve_bin_tool("weir-tun-service.exe").expect("tun service");
        assert_eq!(service, install.join("bin").join("weir-tun-service.exe"));
        let paths = super::RuntimePaths::new(super::resolve_home());
        let core = paths.bundled_core_binary().expect("bundled core");
        assert_eq!(core, install.join("bin").join("mihomo.exe"));
        assert_eq!(paths.slot_binary_resolved("slot-a"), core);
        paths.ensure_dirs().expect("fixture runtime dirs");
        std::fs::write(paths.run.join("fixture.txt"), b"ok").expect("state write");
        let stale = install.join("runtime");
        if stale.is_dir() {
            assert!(
                std::fs::read_dir(&stale)
                    .expect("stale runtime listing")
                    .next()
                    .is_none(),
                "non-portable runtime must stay outside install_dir/runtime"
            );
        }
    }

    #[test]
    fn non_portable_install_fixture_uses_user_runtime_and_install_binaries() {
        let base = non_portable_fixture_base("non-portable-fixture");
        let install = base.join("Weir Install Dir");
        let bin = install.join("bin");
        let user_runtime = base.join("Weir User Data").join("runtime");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(install.join("runtime")).unwrap();
        std::fs::create_dir_all(&user_runtime).unwrap();
        std::fs::write(install.join("Weir.exe"), b"stub-ui").unwrap();
        std::fs::write(bin.join("mihomo.exe"), b"stub-core").unwrap();
        std::fs::write(bin.join("weir-tun-service.exe"), b"stub-service").unwrap();
        std::fs::write(bin.join("weir-tun-service-install.exe"), b"stub-installer").unwrap();
        std::fs::write(
            bin.join("weir-tun-service-uninstall.exe"),
            b"stub-uninstaller",
        )
        .unwrap();
        let test_exe = std::env::current_exe().unwrap();
        std::fs::copy(&test_exe, bin.join("weir.exe")).unwrap();
        let system_root = std::env::var_os("SystemRoot")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"));
        let system32 = system_root.join("System32");
        let cwd = if system32.is_dir() {
            system32
        } else {
            system_root
        };
        let output = std::process::Command::new(bin.join("weir.exe"))
            .arg("non_portable_fixture_child_mode")
            .arg("--nocapture")
            .current_dir(&cwd)
            .env("WEIR_FIXTURE_CHILD", "1")
            .env("WEIR_FIXTURE_INSTALL", &install)
            .env("WEIR_FIXTURE_RUNTIME", &user_runtime)
            .env("WEIR_HOME", &user_runtime)
            .env_remove("WEIR_BIN_DIR")
            .output()
            .expect("spawn fixture child");
        assert!(
            output.status.success(),
            "fixture child failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(user_runtime.join("run").join("fixture.txt").is_file());
        assert_eq!(
            std::fs::read_dir(install.join("runtime")).unwrap().count(),
            0,
            "install_dir/runtime must remain untouched in non-portable mode"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn existing_sibling_runtime_anchors_unmarked_self_managed_folders() {
        let base = std::env::temp_dir().join(format!(
            "weir-home-anchor-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        let root = base.join("self-managed-weir");
        let runtime = root.join("runtime");
        let bin = root.join("bin");
        std::fs::create_dir_all(&runtime).unwrap();
        std::fs::create_dir_all(&bin).unwrap();
        let ui_exe = root.join("Weir.exe");
        let cli_exe = bin.join("weir.exe");
        let other_home = base.join("other-home");
        let other_text = other_home.to_string_lossy().to_string();
        assert!(!root.join(super::PORTABLE_MARKER).exists());
        for exe in [&ui_exe, &cli_exe] {
            assert_eq!(
                super::resolve_home_from(Some(exe), Some(&other_text)),
                other_home,
                "an unmarked non-portable install must honor the explicit user runtime override"
            );
            assert_eq!(
                super::resolve_home_from_parts(Some(exe), Some(&other_text), false),
                other_home
            );
            assert_eq!(
                super::resolve_home_from(Some(exe), None),
                runtime,
                "without an override an unmarked nested install still uses its sibling runtime/"
            );
        }
        assert_eq!(
            super::resolve_home_from(Some(&ui_exe), None),
            super::resolve_home_from(Some(&cli_exe), None)
        );
        std::fs::write(root.join(super::PORTABLE_MARKER), "weir-portable-v1").unwrap();
        for exe in [&ui_exe, &cli_exe] {
            assert_eq!(
                super::resolve_home_from(Some(exe), Some(&other_text)),
                runtime,
                "only the explicit .portable marker pins runtime beside the executable"
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn control_info_round_trips_owner_metadata_and_keeps_legacy_records_readable() {
        let dir = std::env::temp_dir().join(format!(
            "weir-contract-control-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("control.json");

        let current = super::ControlInfo {
            contract: super::CONTRACT_VERSION,
            port: 54321,
            token: "a".repeat(64),
            pid: 4242,
            exe_path: r"C:\Apps\Weir\bin\weir.exe".to_string(),
        };
        assert!(current.has_owner_metadata());
        super::write_control_info(&path, &current).unwrap();
        let parsed = super::read_control_info(&path).expect("new record parses");
        assert_eq!(parsed.port, 54321);
        assert_eq!(parsed.pid, 4242);
        assert_eq!(parsed.exe_path, current.exe_path);
        let raw: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(raw["pid"], serde_json::json!(4242));
        assert_eq!(raw["exe_path"], serde_json::json!(current.exe_path));

        // Legacy records without identity metadata still parse for diagnostics;
        // endpoint verification rejects them unless the listener image matches.
        std::fs::write(
            &path,
            br#"{"contract":1,"port":47811,"token":"legacy-token"}"#,
        )
        .unwrap();
        let legacy = super::read_control_info(&path).expect("legacy record parses");
        assert_eq!(legacy.port, 47811);
        assert_eq!(legacy.pid, 0);
        assert!(legacy.exe_path.is_empty());
        assert!(!legacy.has_owner_metadata());

        // A zero port is rejected so no client can fall back to a fixed port.
        std::fs::write(
            &path,
            br#"{"contract":1,"port":0,"token":"broken","pid":1,"exe_path":"C:\\Weir\\bin\\weir.exe"}"#,
        )
        .unwrap();
        assert!(super::read_control_info(&path).is_none());

        // Contract mismatches are ignored.
        std::fs::write(
            &path,
            br#"{"contract":2,"port":54321,"token":"other","pid":1,"exe_path":"C:\\Weir\\bin\\weir.exe"}"#,
        )
        .unwrap();
        assert!(super::read_control_info(&path).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn atomic_test_dir(label: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "weir-contract-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn atomic_write_replaces_target_and_leaves_no_temp_files() {
        let dir = atomic_test_dir("atomic");
        let target = dir.join("state.json");
        std::fs::write(&target, b"old").unwrap();
        super::write_bytes_atomic(&target, b"new").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"new");
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "temp files must be cleaned");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn atomic_write_writer_failure_never_truncates_existing_target() {
        let dir = atomic_test_dir("writer-fail");
        let target = dir.join("state.json");
        std::fs::write(&target, b"original-good-bytes").unwrap();
        let outcome = super::write_bytes_atomic_with_writer(
            &target,
            b"replacement-bytes",
            |_| {},
            |tmp, data| {
                std::fs::write(tmp, &data[..4])?;
                Err(std::io::Error::other("simulated full disk"))
            },
        );
        assert!(outcome.is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"original-good-bytes");
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "failed temp files must be cleaned");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn atomic_replace_retries_transient_windows_errors_and_succeeds() {
        let dir = atomic_test_dir("retry-ok");
        let tmp = dir.join("staged");
        let target = dir.join("target");
        std::fs::write(&tmp, b"new").unwrap();
        let mut attempts = 0;
        super::replace_with_retry(&tmp, &target, |source, destination| {
            attempts += 1;
            if attempts <= 3 {
                let code = if attempts == 2 { 32 } else { 5 };
                return Err(std::io::Error::from_raw_os_error(code));
            }
            std::fs::rename(source, destination)
        })
        .unwrap();
        assert_eq!(attempts, 4);
        assert_eq!(std::fs::read(&target).unwrap(), b"new");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn atomic_replace_exhaustion_preserves_target_and_returns_last_error() {
        let dir = atomic_test_dir("retry-exhaust");
        let target = dir.join("state.json");
        std::fs::write(&target, b"original").unwrap();
        let mut attempts = 0;
        let outcome = super::write_bytes_atomic_with_writer(
            &target,
            b"new",
            |_| {},
            |tmp, data| std::fs::write(tmp, data),
        );
        assert!(outcome.is_ok(), "baseline atomic write must succeed");
        let outcome = super::write_bytes_atomic_with_writer(
            &target,
            b"another",
            |_| {},
            |tmp, data| std::fs::write(tmp, data),
        );
        assert!(outcome.is_ok());
        let error = super::replace_with_retry(&target, &target, |_, _| {
            attempts += 1;
            Err(std::io::Error::from_raw_os_error(32))
        })
        .expect_err("persistent sharing violations must fail");
        assert_eq!(error.raw_os_error(), Some(32));
        assert_eq!(attempts, super::ATOMIC_REPLACE_RETRIES + 1);
        assert_eq!(std::fs::read(&target).unwrap(), b"another");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn snapshot_additive_port_and_security_fields_are_backward_compatible() {
        let mut value = serde_json::to_value(super::SupervisorSnapshot::default()).unwrap();
        let map = value.as_object_mut().unwrap();
        for key in [
            "mixed_port_fallback",
            "preferred_mixed_port",
            "mixed_port_conflict",
            "security_degraded",
        ] {
            map.remove(key).expect("new snapshot field present");
        }
        let legacy: super::SupervisorSnapshot = serde_json::from_value(value).unwrap();
        assert!(!legacy.mixed_port_fallback);
        assert_eq!(legacy.preferred_mixed_port, None);
        assert_eq!(legacy.mixed_port_conflict, None);
        assert!(!legacy.security_degraded);

        let mut subs = serde_json::to_value(super::SubscriptionSnapshot::default()).unwrap();
        subs.as_object_mut().unwrap().remove("notice_seq");
        let legacy_subs: super::SubscriptionSnapshot = serde_json::from_value(subs).unwrap();
        assert_eq!(legacy_subs.notice_seq, 0);

        let mut subs = serde_json::to_value(super::SubscriptionSnapshot {
            entries: vec![super::SubscriptionEntry::default()],
            ..super::SubscriptionSnapshot::default()
        })
        .unwrap();
        let entry = subs["entries"][0].as_object_mut().unwrap();
        entry.remove("remark");
        entry.remove("auto_interval_hours");
        let legacy_subs: super::SubscriptionSnapshot = serde_json::from_value(subs).unwrap();
        assert_eq!(legacy_subs.entries[0].remark, "");
        assert_eq!(legacy_subs.entries[0].auto_interval_hours, 0);
    }

    #[test]
    fn agent_control_and_regions_are_stable() {
        assert_eq!(AgentControl::default(), AgentControl::ReadOnly);
        assert_eq!(AgentControl::parse("off"), AgentControl::Off);
        assert_eq!(AgentControl::parse("FULL"), AgentControl::Full);
        assert_eq!(AgentControl::parse("garbage"), AgentControl::ReadOnly);
        assert!(AgentControl::ReadOnly.allows_reads());
        assert!(!AgentControl::ReadOnly.allows_writes());
        assert!(AgentControl::Full.allows_writes());
        assert_eq!(super::infer_region("Tokyo-15"), "JP");
        assert_eq!(super::infer_region("Osaka-65"), "JP");
        assert_eq!(super::infer_region("London-180"), "UK");
        assert_eq!(super::infer_region("Australia Plus"), "AU");
        assert_eq!(super::infer_region("mystery node"), "OTHER");
        assert_eq!(super::normalize_region("jp"), "JP");
        assert_eq!(super::normalize_region("LO"), "OTHER");
    }
}
