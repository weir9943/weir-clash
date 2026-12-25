use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::boot_guard::record_pending_package_update;
use crate::model::ReleaseNoteSection;
use crate::package::{
    PACKAGE_REQUIRED_FILES, PackageFile, extract_package_zip, package_aggregate_sha256,
    safe_version_component, validate_rollback_path,
};
use crate::verify::sha256_hex;

pub const STAGED_SCHEMA: u32 = 1;
pub const ROLLBACK_SCHEMA: u32 = 1;
pub const WHATS_NEW_SCHEMA: u32 = 1;
pub const WHATS_NEW_FILE: &str = "whats_new.json";
pub const PENDING_RELEASE_FILE: &str = "pending_release.json";
pub const SKIPPED_STATE_FILE: &str = "skipped.json";
const STAGED_FILE_NAME: &str = "staged.json";
const PACKAGE_ZIP_NAME: &str = "package.zip";
const PAYLOAD_DIR_NAME: &str = "payload";
const ROLLBACK_MANIFEST_NAME: &str = "manifest.json";

#[derive(Clone, Copy, Debug)]
pub struct ApplyLimits {
    pub lock_attempts: u32,
    pub lock_backoff_ms: u64,
    pub wait_parent_ms: u64,
    pub supervisor_wait_ms: u64,
}

impl Default for ApplyLimits {
    fn default() -> Self {
        Self {
            lock_attempts: 80,
            lock_backoff_ms: 150,
            wait_parent_ms: 15_000,
            supervisor_wait_ms: 12_000,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedPackage {
    pub schema: u32,
    pub version: String,
    pub lang: String,
    pub package_sha256: String,
    pub package_size: u64,
    pub files: Vec<PackageFile>,
    #[serde(default)]
    pub release_notes: Vec<ReleaseNoteSection>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackManifest {
    pub schema: u32,
    pub version: String,
    pub files: Vec<PackageFile>,
    pub aggregate_sha256: String,
    #[serde(default)]
    pub created_at: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppliedUpdate {
    pub version: String,
    pub previous_version: String,
    pub rollback_dir: PathBuf,
    pub portable: bool,
    pub files_updated: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppliedRollback {
    pub version: String,
    pub previous_version: String,
    pub rollback_dir: PathBuf,
    pub portable: bool,
    pub files_restored: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RollbackCandidate {
    pub version: String,
    pub rollback_dir: PathBuf,
    pub aggregate_sha256: String,
    pub created_at: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct WhatsNewRecord {
    #[serde(default)]
    pub schema: u32,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub lang: String,
    #[serde(default)]
    pub release_notes: Vec<ReleaseNoteSection>,
    #[serde(default)]
    pub pending_show: bool,
    #[serde(default)]
    pub acknowledged_version: String,
    #[serde(default)]
    pub updated_at: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PendingRelease {
    #[serde(default)]
    pub schema: u32,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub lang: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub release_notes: Vec<ReleaseNoteSection>,
    #[serde(default)]
    pub recorded_at: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SkippedState {
    #[serde(default)]
    pub skipped_version: String,
}

pub trait ApplyPlatform {
    fn sync_installed_version(&mut self, install_root: &Path, version: &str) -> Result<(), String>;
    fn launch_new_application(&mut self, exe: &Path, home: &Path) -> Result<(), String>;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SystemPlatform;

impl ApplyPlatform for SystemPlatform {
    fn sync_installed_version(&mut self, install_root: &Path, version: &str) -> Result<(), String> {
        sync_installed_display_version(install_root, version)
    }

    fn launch_new_application(&mut self, exe: &Path, home: &Path) -> Result<(), String> {
        launch_application_process(exe, home)
    }
}

#[cfg(target_os = "windows")]
fn sync_installed_display_version(install_root: &Path, version: &str) -> Result<(), String> {
    if install_root.join(".portable").is_file() {
        return Ok(());
    }
    use winreg::RegKey;
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};
    let key_path = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Weir";
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    match hkcu.open_subkey_with_flags(key_path, KEY_READ | KEY_WRITE) {
        Ok(key) => key
            .set_value("DisplayVersion", &version.to_string())
            .map_err(|err| format!("cannot update uninstall DisplayVersion: {err}")),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("cannot open uninstall registry key: {err}")),
    }
}

#[cfg(not(target_os = "windows"))]
fn sync_installed_display_version(_install_root: &Path, _version: &str) -> Result<(), String> {
    Ok(())
}

fn launch_application_process(exe: &Path, home: &Path) -> Result<(), String> {
    let mut cmd = Command::new(exe);
    if let Some(root) = exe.parent() {
        cmd.current_dir(root);
    }
    let _ = home;
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        // DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
        cmd.creation_flags(0x0000_0008 | 0x0000_0200);
    }
    cmd.spawn()
        .map(|_| ())
        .map_err(|err| format!("cannot launch updated application: {err}"))
}

pub fn updater_root(home: &Path) -> PathBuf {
    home.join("updater")
}

pub fn staging_root(home: &Path) -> PathBuf {
    updater_root(home).join("staging")
}

pub fn rollback_root(home: &Path) -> PathBuf {
    updater_root(home).join("rollback")
}

pub fn handoff_root(home: &Path) -> PathBuf {
    updater_root(home).join("handoff")
}

pub fn staged_manifest_path(home: &Path) -> PathBuf {
    updater_root(home).join(STAGED_FILE_NAME)
}

pub fn whats_new_path(home: &Path) -> PathBuf {
    updater_root(home).join(WHATS_NEW_FILE)
}

pub fn pending_release_path(home: &Path) -> PathBuf {
    updater_root(home).join(PENDING_RELEASE_FILE)
}

pub fn skipped_state_path(home: &Path) -> PathBuf {
    updater_root(home).join(SKIPPED_STATE_FILE)
}

fn now_local_timestamp() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| format!("cannot create state directory: {err}"))?;
    }
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|err| format!("cannot serialize updater state: {err}"))?;
    weir_contract::write_bytes_atomic(path, &bytes)
        .map_err(|err| format!("cannot persist updater state: {err}"))
}

pub fn load_whats_new(home: &Path) -> Option<WhatsNewRecord> {
    let bytes = fs::read(whats_new_path(home)).ok()?;
    serde_json::from_slice::<WhatsNewRecord>(&bytes).ok()
}

pub fn save_whats_new(home: &Path, record: &WhatsNewRecord) -> Result<(), String> {
    write_json_atomic(&whats_new_path(home), record)
}

pub fn record_whats_new_pending(
    home: &Path,
    version: &str,
    lang: &str,
    release_notes: &[ReleaseNoteSection],
) -> Result<(), String> {
    let record = WhatsNewRecord {
        schema: WHATS_NEW_SCHEMA,
        version: version.to_string(),
        lang: lang.to_string(),
        release_notes: release_notes.to_vec(),
        pending_show: true,
        acknowledged_version: String::new(),
        updated_at: now_local_timestamp(),
    };
    save_whats_new(home, &record)
}

fn restore_whats_new_raw(home: &Path, previous: Option<&[u8]>) {
    let path = whats_new_path(home);
    match previous {
        Some(bytes) => {
            let _ = weir_contract::write_bytes_atomic(&path, bytes);
        }
        None => {
            let _ = fs::remove_file(path);
        }
    }
}

pub fn acknowledge_whats_new(home: &Path, version: &str) -> Result<WhatsNewRecord, String> {
    let mut record = load_whats_new(home).unwrap_or_default();
    record.schema = WHATS_NEW_SCHEMA;
    if record.version.is_empty() || record.version != version {
        record.version = version.to_string();
        record.lang = weir_contract::build_info::LANG_CODE.to_string();
    }
    record.pending_show = false;
    record.acknowledged_version = version.to_string();
    record.updated_at = now_local_timestamp();
    save_whats_new(home, &record)?;
    Ok(record)
}

pub fn whats_new_should_show(home: &Path, current_version: &str) -> Option<WhatsNewRecord> {
    let record = load_whats_new(home)?;
    let pending = record.pending_show
        && record.version == current_version
        && record.acknowledged_version != current_version;
    pending.then_some(record)
}

pub fn load_pending_release(home: &Path) -> Option<PendingRelease> {
    let bytes = fs::read(pending_release_path(home)).ok()?;
    serde_json::from_slice::<PendingRelease>(&bytes).ok()
}

pub fn save_pending_release(
    home: &Path,
    version: &str,
    lang: &str,
    notes: &str,
    release_notes: &[ReleaseNoteSection],
) -> Result<(), String> {
    let record = PendingRelease {
        schema: WHATS_NEW_SCHEMA,
        version: version.to_string(),
        lang: lang.to_string(),
        notes: notes.to_string(),
        release_notes: release_notes.to_vec(),
        recorded_at: now_local_timestamp(),
    };
    write_json_atomic(&pending_release_path(home), &record)
}

pub fn clear_pending_release(home: &Path) {
    let _ = fs::remove_file(pending_release_path(home));
}

pub fn load_skipped_version(home: &Path) -> Option<String> {
    let bytes = fs::read(skipped_state_path(home)).ok()?;
    let state: SkippedState = serde_json::from_slice(&bytes).ok()?;
    let version = state.skipped_version.trim().to_string();
    (!version.is_empty()).then_some(version)
}

pub fn set_skipped_version(home: &Path, version: &str) -> Result<(), String> {
    let trimmed = version.trim();
    if trimmed.is_empty() {
        return Err("skipped version is empty".to_string());
    }
    let state = SkippedState {
        skipped_version: trimmed.to_string(),
    };
    write_json_atomic(&skipped_state_path(home), &state)
}

pub fn clear_skipped_version(home: &Path) {
    let _ = fs::remove_file(skipped_state_path(home));
}

pub fn stage_dir_for(home: &Path, version: &str) -> Result<PathBuf, String> {
    let safe = safe_version_component(version)?;
    Ok(staging_root(home).join(safe))
}

pub fn rollback_dir_for(home: &Path, version: &str) -> Result<PathBuf, String> {
    let safe = safe_version_component(version)?;
    Ok(rollback_root(home).join(safe))
}

fn is_reparse_or_symlink(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return true;
    };
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return true;
        }
    }
    false
}

fn remove_dir_safe(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err("refusing to remove a symlink directory".to_string());
            }
            #[cfg(target_os = "windows")]
            {
                use std::os::windows::fs::MetadataExt;
                if meta.file_attributes() & 0x400 != 0 {
                    return Err("refusing to remove a reparse-point directory".to_string());
                }
            }
            fs::remove_dir_all(path).map_err(|err| format!("cannot remove directory: {err}"))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("cannot inspect directory: {err}")),
    }
}

fn write_sync_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut file = fs::File::create(path).map_err(|err| format!("cannot create file: {err}"))?;
    file.write_all(bytes)
        .map_err(|err| format!("cannot write file: {err}"))?;
    file.sync_all()
        .map_err(|err| format!("cannot flush file: {err}"))
}

fn read_staged_manifest(home: &Path) -> Result<StagedPackage, String> {
    let path = staged_manifest_path(home);
    let bytes = fs::read(&path).map_err(|err| format!("cannot read staged manifest: {err}"))?;
    let staged: StagedPackage =
        serde_json::from_slice(&bytes).map_err(|err| format!("invalid staged manifest: {err}"))?;
    if staged.schema != STAGED_SCHEMA {
        return Err("unsupported staged manifest schema".to_string());
    }
    safe_version_component(&staged.version)?;
    if staged.package_sha256.len() != 64
        || !staged
            .package_sha256
            .chars()
            .all(|ch| ch.is_ascii_hexdigit())
    {
        return Err("staged package digest is invalid".to_string());
    }
    Ok(staged)
}

fn verify_staged_payload(home: &Path, staged: &StagedPackage) -> Result<PathBuf, String> {
    let payload = stage_dir_for(home, &staged.version)?.join(PAYLOAD_DIR_NAME);
    if is_reparse_or_symlink(&payload) || !payload.is_dir() {
        return Err("staged payload directory is missing".to_string());
    }
    let mut present = std::collections::BTreeSet::new();
    for file in &staged.files {
        if !file.path.starts_with("bin/") && file.path != "Weir.exe" {
            return Err("staged manifest contains a disallowed path".to_string());
        }
        present.insert(file.path.clone());
        file.verify(&payload.join(&file.path))?;
    }
    for required in PACKAGE_REQUIRED_FILES {
        if !present.contains(*required) {
            return Err("staged payload is missing a required application binary".to_string());
        }
    }
    Ok(payload)
}

/// Downloads are already verified against the Minisign-signed manifest digest
/// by the caller. This function verifies the package again, extracts only the
/// whitelisted binaries and atomically records the staged manifest.
pub fn stage_package(
    home: &Path,
    version: &str,
    lang: &str,
    package_bytes: &[u8],
    expected_sha256: &str,
) -> Result<StagedPackage, String> {
    stage_package_with_notes(home, version, lang, package_bytes, expected_sha256, &[])
}

pub fn stage_package_with_notes(
    home: &Path,
    version: &str,
    lang: &str,
    package_bytes: &[u8],
    expected_sha256: &str,
    release_notes: &[ReleaseNoteSection],
) -> Result<StagedPackage, String> {
    let version = safe_version_component(version)?;
    let expected_sha = expected_sha256.trim().to_ascii_lowercase();
    if expected_sha.len() != 64 || !expected_sha.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Err("package digest is invalid".to_string());
    }
    if package_bytes.len() as u64 > crate::package::MAX_PACKAGE_ZIP_BYTES {
        return Err("package size exceeds the limit".to_string());
    }
    let actual = sha256_hex(package_bytes);
    if actual != expected_sha {
        return Err("package sha256 mismatch".to_string());
    }
    let root = staging_root(home);
    fs::create_dir_all(&root).map_err(|err| format!("cannot create staging root: {err}"))?;
    let version_dir = root.join(version);
    if version_dir.exists() {
        remove_dir_safe(&version_dir)?;
    }
    let pointer = staged_manifest_path(home);
    if let Ok(previous) = read_staged_manifest(home)
        && previous.version == version
    {
        let _ = fs::remove_file(&pointer);
    }
    fs::create_dir_all(&version_dir)
        .map_err(|err| format!("cannot create staging folder: {err}"))?;
    let result = (|| -> Result<StagedPackage, String> {
        write_sync_file(&version_dir.join(PACKAGE_ZIP_NAME), package_bytes)?;
        let payload = version_dir.join(PAYLOAD_DIR_NAME);
        let mut files = extract_package_zip(package_bytes, &payload)?;
        files.sort_by(|left, right| left.path.cmp(&right.path));
        let staged = StagedPackage {
            schema: STAGED_SCHEMA,
            version: version.to_string(),
            lang: lang.to_string(),
            package_sha256: actual.clone(),
            package_size: package_bytes.len() as u64,
            files,
            release_notes: release_notes.to_vec(),
        };
        let bytes = serde_json::to_vec_pretty(&staged)
            .map_err(|err| format!("cannot serialize staged manifest: {err}"))?;
        weir_contract::write_bytes_atomic(&pointer, bytes.as_slice())
            .map_err(|err| format!("cannot persist staged manifest: {err}"))?;
        Ok(staged)
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(&version_dir);
    } else {
        cleanup_other_staging(home, version);
    }
    result
}

fn cleanup_other_staging(home: &Path, keep_version: &str) {
    let Ok(entries) = fs::read_dir(staging_root(home)) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name != keep_version {
            let _ = remove_dir_safe(&entry.path());
        }
    }
}

pub fn load_staged_update(home: &Path) -> Result<StagedPackage, String> {
    let staged = read_staged_manifest(home)?;
    verify_staged_payload(home, &staged)?;
    Ok(staged)
}

pub fn load_staged_for_version(home: &Path, version: &str) -> Result<StagedPackage, String> {
    let staged = load_staged_update(home)?;
    if staged.version != version {
        return Err("staged release version does not match the requested version".to_string());
    }
    Ok(staged)
}

pub fn clear_staged_update(home: &Path) {
    let _ = fs::remove_file(staged_manifest_path(home));
    let Ok(entries) = fs::read_dir(staging_root(home)) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if let Ok(dir) = stage_dir_for(home, &name) {
            let _ = remove_dir_safe(&dir);
        }
    }
}

pub fn cleanup_handoff_artifacts(home: &Path) {
    let dir = handoff_root(home);
    let Ok(entries) = fs::read_dir(&dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        let helper = (name.starts_with("apply-update-") || name.starts_with("apply-rollback-"))
            && name.ends_with(".exe");
        if helper || name.ends_with(".tmp") {
            let _ = fs::remove_file(path);
        }
    }
}

fn process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(target_os = "windows")]
    unsafe {
        use std::ffi::c_void;
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
            fn WaitForSingleObject(handle: *mut c_void, milliseconds: u32) -> u32;
            fn CloseHandle(handle: *mut c_void) -> i32;
        }
        let handle = OpenProcess(0x0010_0000, 0, pid);
        if handle.is_null() {
            return false;
        }
        let result = WaitForSingleObject(handle, 0);
        CloseHandle(handle);
        result == 0x0000_0102
    }
    #[cfg(not(target_os = "windows"))]
    {
        Path::new("/proc").join(pid.to_string()).exists()
    }
}

fn wait_for_parent_exit(pid: u32, timeout: Duration) {
    if pid == 0 {
        return;
    }
    let deadline = Instant::now() + timeout;
    while process_alive(pid) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn control_port_open(port: u16) -> bool {
    std::net::TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_millis(150),
    )
    .is_ok()
}

#[cfg(target_os = "windows")]
fn terminate_process(pid: u32) -> bool {
    use std::ffi::c_void;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn TerminateProcess(handle: *mut c_void, code: u32) -> i32;
        fn WaitForSingleObject(handle: *mut c_void, milliseconds: u32) -> u32;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }
    unsafe {
        let handle = OpenProcess(0x0001 | 0x0010_0000, 0, pid);
        if handle.is_null() {
            return false;
        }
        let ok = TerminateProcess(handle, 1) != 0;
        let _ = WaitForSingleObject(handle, 2_000);
        CloseHandle(handle);
        ok
    }
}

#[cfg(not(target_os = "windows"))]
fn terminate_process(_pid: u32) -> bool {
    false
}

#[cfg(target_os = "windows")]
fn process_image(pid: u32) -> Option<String> {
    use std::ffi::c_void;
    type Handle = *mut c_void;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
        fn QueryFullProcessImageNameW(
            process: Handle,
            flags: u32,
            exe_name: *mut u16,
            size: *mut u32,
        ) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
    }
    unsafe {
        let handle = OpenProcess(0x1000, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut buffer = [0u16; 1024];
        let mut size = buffer.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut size);
        CloseHandle(handle);
        if ok == 0 || size == 0 {
            return None;
        }
        Some(String::from_utf16_lossy(&buffer[..size as usize]))
    }
}

#[cfg(not(target_os = "windows"))]
fn process_image(_pid: u32) -> Option<String> {
    None
}

#[cfg(target_os = "windows")]
fn same_process_path(left: &str, right: &str) -> bool {
    let left = left
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    let right = right
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    left == right
}

#[cfg(not(target_os = "windows"))]
fn same_process_path(left: &str, right: &str) -> bool {
    left == right
}

#[cfg(target_os = "windows")]
fn list_pids() -> Vec<u32> {
    use std::ffi::c_void;
    type Handle = *mut c_void;
    #[repr(C)]
    struct ProcessEntry32W {
        dw_size: u32,
        cnt_usage: u32,
        th32_process_id: u32,
        th32_default_heap_id: usize,
        th32_module_id: u32,
        cnt_threads: u32,
        th32_parent_process_id: u32,
        pc_pri_class_base: i32,
        dw_flags: u32,
        sz_exe_file: [u16; 260],
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateToolhelp32Snapshot(flags: u32, process_id: u32) -> Handle;
        fn Process32FirstW(snapshot: Handle, entry: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(snapshot: Handle, entry: *mut ProcessEntry32W) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
    }
    const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot.is_null() || snapshot == (-1isize as Handle) {
        return Vec::new();
    }
    let mut pids = Vec::new();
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
    unsafe {
        if Process32FirstW(snapshot, &mut entry) != 0 {
            loop {
                if entry.th32_process_id != 0 && entry.th32_process_id != std::process::id() {
                    pids.push(entry.th32_process_id);
                }
                if Process32NextW(snapshot, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snapshot);
    }
    pids
}

#[cfg(not(target_os = "windows"))]
fn list_pids() -> Vec<u32> {
    Vec::new()
}

fn should_terminate_image(install_root: &Path, image: &str) -> bool {
    let bin = install_root.join("bin");
    for name in ["weir.exe", "mihomo.exe"] {
        let target = bin.join(name);
        let target_text = target.to_string_lossy();
        if same_process_path(image, &target_text) {
            return true;
        }
        if let (Ok(target_canon), Ok(image_canon)) =
            (fs::canonicalize(&target), fs::canonicalize(image))
            && same_process_path(
                &target_canon.to_string_lossy(),
                &image_canon.to_string_lossy(),
            )
        {
            return true;
        }
    }
    false
}

fn terminate_install_root_children(install_root: &Path) {
    for pid in list_pids() {
        if let Some(image) = process_image(pid)
            && should_terminate_image(install_root, &image)
        {
            let _ = terminate_process(pid);
        }
    }
}

/// Asks the same-installation supervisor to shut down cleanly, waits for its
/// control endpoint to disappear, then terminates only leftover processes whose
/// image path is this installation's own bin/weir.exe or bin/mihomo.exe.
pub fn stop_install_root_processes(home: &Path, install_root: &Path, wait_timeout: Duration) {
    let control_path = home.join("run").join("control.json");
    let mut control_port = None;
    if let Some(info) = weir_contract::read_control_info(&control_path) {
        control_port = Some(info.port);
        let _ = weir_contract::rpc_call_from(
            info.port,
            &info.token,
            1,
            "shutdown",
            json!({}),
            Duration::from_secs(5),
            "internal",
        );
    }
    let deadline = Instant::now() + wait_timeout;
    while Instant::now() < deadline {
        let port_closed = control_port.is_none_or(|port| !control_port_open(port));
        let file_gone = !control_path.exists();
        if port_closed && file_gone {
            break;
        }
        std::thread::sleep(Duration::from_millis(80));
    }
    if control_port.is_some_and(control_port_open) {
        terminate_install_root_children(install_root);
    } else {
        let children = list_pids()
            .into_iter()
            .filter(|pid| {
                process_image(*pid)
                    .as_deref()
                    .is_some_and(|image| should_terminate_image(install_root, image))
            })
            .count();
        if children > 0 {
            terminate_install_root_children(install_root);
        }
    }
    let settle = Instant::now() + Duration::from_millis(250);
    while Instant::now() < settle {
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn is_lock_error(err: &std::io::Error) -> bool {
    #[cfg(target_os = "windows")]
    {
        matches!(err.raw_os_error(), Some(5 | 32 | 33))
    }
    #[cfg(not(target_os = "windows"))]
    {
        matches!(err.raw_os_error(), Some(13 | 16 | 26))
    }
}

fn move_with_retry(from: &Path, to: &Path, limits: ApplyLimits) -> Result<(), String> {
    let mut attempt = 0u32;
    loop {
        attempt = attempt.saturating_add(1);
        match fs::rename(from, to) {
            Ok(()) => return Ok(()),
            Err(err) if is_lock_error(&err) && attempt < limits.lock_attempts => {
                std::thread::sleep(Duration::from_millis(limits.lock_backoff_ms.max(1)));
            }
            Err(err) => {
                return Err(format!(
                    "cannot move {} to {} after {attempt} attempt(s): {err}",
                    from.display(),
                    to.display()
                ));
            }
        }
    }
}

fn collect_old_package_files(install_root: &Path) -> Result<(Vec<PackageFile>, String), String> {
    let exe = install_root.join("Weir.exe");
    let meta = fs::symlink_metadata(&exe).map_err(|err| format!("cannot stat Weir.exe: {err}"))?;
    if !meta.file_type().is_file() || is_reparse_or_symlink(&exe) {
        return Err("current Weir.exe is not a regular file".to_string());
    }
    let exe_bytes = fs::read(&exe).map_err(|err| format!("cannot read current Weir.exe: {err}"))?;
    let exe_hash = sha256_hex(&exe_bytes);
    let mut files = vec![PackageFile {
        path: "Weir.exe".to_string(),
        sha256: exe_hash.clone(),
        size: exe_bytes.len() as u64,
    }];
    let bin = install_root.join("bin");
    if bin.exists() {
        if is_reparse_or_symlink(&bin) || !bin.is_dir() {
            return Err("current bin path is not a regular directory".to_string());
        }
        let entries = fs::read_dir(&bin).map_err(|err| format!("cannot read bin: {err}"))?;
        for entry in entries {
            let entry = entry.map_err(|err| format!("cannot iterate bin: {err}"))?;
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if !validate_rollback_path(&format!("bin/{name}")) {
                return Err("current bin contains an unsupported entry".to_string());
            }
            let meta = fs::symlink_metadata(&path)
                .map_err(|err| format!("cannot stat bin entry: {err}"))?;
            if !meta.file_type().is_file() || is_reparse_or_symlink(&path) {
                return Err("current bin contains a non-regular entry".to_string());
            }
            let bytes = fs::read(&path).map_err(|err| format!("cannot read bin file: {err}"))?;
            files.push(PackageFile {
                path: format!("bin/{name}"),
                sha256: sha256_hex(&bytes),
                size: bytes.len() as u64,
            });
        }
    }
    files.sort_by(|left, right| left.path.cmp(&right.path));
    Ok((files, exe_hash))
}

fn copy_preserved_bin_files(
    install_root: &Path,
    payload_bin: &Path,
    staged: &StagedPackage,
) -> Result<(), String> {
    let old_bin = install_root.join("bin");
    let names = ["weir-uninstall.exe", "wintun.dll"];
    for name in names {
        if staged
            .files
            .iter()
            .any(|file| file.path.eq_ignore_ascii_case(&format!("bin/{name}")))
        {
            continue;
        }
        let source = old_bin.join(name);
        if !source.is_file() || is_reparse_or_symlink(&source) {
            continue;
        }
        let bytes =
            fs::read(&source).map_err(|err| format!("cannot read preserved file: {err}"))?;
        write_sync_file(&payload_bin.join(name), &bytes)?;
    }
    Ok(())
}

fn write_rollback_manifest(rollback_dir: &Path, manifest: &RollbackManifest) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(manifest)
        .map_err(|err| format!("cannot serialize rollback manifest: {err}"))?;
    weir_contract::write_bytes_atomic(&rollback_dir.join(ROLLBACK_MANIFEST_NAME), &bytes)
        .map_err(|err| format!("cannot persist rollback manifest: {err}"))
}

fn remove_payload_leftovers(staging_dir: &Path) {
    let _ = remove_dir_safe(&staging_dir.join(PAYLOAD_DIR_NAME));
}

#[allow(clippy::too_many_arguments)]
fn restore_after_failed_apply(
    install_root: &Path,
    rollback_dir: &Path,
    old_exe_moved: bool,
    old_bin_moved: bool,
    new_exe_moved: bool,
    new_bin_moved: bool,
    limits: ApplyLimits,
) -> Result<(), String> {
    let mut errors = Vec::new();
    if new_bin_moved && let Err(err) = remove_dir_safe(&install_root.join("bin")) {
        errors.push(err);
    }
    if new_exe_moved
        && let Err(err) = fs::remove_file(install_root.join("Weir.exe"))
        && err.kind() != std::io::ErrorKind::NotFound
    {
        errors.push(format!("cannot remove new Weir.exe: {err}"));
    }
    if old_bin_moved
        && rollback_dir.join("bin").exists()
        && let Err(err) =
            move_with_retry(&rollback_dir.join("bin"), &install_root.join("bin"), limits)
    {
        errors.push(err);
    }
    if old_exe_moved
        && rollback_dir.join("Weir.exe").exists()
        && let Err(err) = move_with_retry(
            &rollback_dir.join("Weir.exe"),
            &install_root.join("Weir.exe"),
            limits,
        )
    {
        errors.push(err);
    }
    if errors.is_empty() {
        let _ = remove_dir_safe(rollback_dir);
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

/// Applies a verified staged package transactionally. Old root Weir.exe and the
/// entire bin directory are moved into `runtime/updater/rollback/<old_version>`
/// with a SHA-256 manifest, new files are moved in, and every failure restores
/// the complete old tree before returning an error.
pub fn apply_staged_update_with_platform<P: ApplyPlatform>(
    home: &Path,
    install_root: &Path,
    from_version: &str,
    expected_version: &str,
    platform: &mut P,
    limits: ApplyLimits,
) -> Result<AppliedUpdate, String> {
    let staged = load_staged_for_version(home, expected_version)?;
    safe_version_component(from_version)?;
    let payload = verify_staged_payload(home, &staged)?;
    let payload_bin = payload.join("bin");
    if !payload_bin.is_dir() || is_reparse_or_symlink(&payload_bin) {
        return Err("staged payload bin directory is missing".to_string());
    }
    let install_root = fs::canonicalize(install_root)
        .map_err(|err| format!("cannot resolve install root: {err}"))?;
    let root_bin = install_root.join("bin");
    if !root_bin.is_dir() || is_reparse_or_symlink(&root_bin) {
        return Err("current installation bin directory is missing".to_string());
    }
    copy_preserved_bin_files(&install_root, &payload_bin, &staged)?;
    let portable = install_root.join(".portable").is_file();
    let (old_files, old_exe_sha) = collect_old_package_files(&install_root)?;
    let rollback_manifest = RollbackManifest {
        schema: ROLLBACK_SCHEMA,
        version: from_version.to_string(),
        aggregate_sha256: package_aggregate_sha256(&old_files),
        files: old_files,
        created_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
    };
    let rollback_dir = rollback_dir_for(home, from_version)?;
    fs::create_dir_all(rollback_root(home))
        .map_err(|err| format!("cannot create rollback root: {err}"))?;
    if rollback_dir.exists() {
        remove_dir_safe(&rollback_dir)?;
    }
    fs::create_dir_all(&rollback_dir)
        .map_err(|err| format!("cannot create rollback folder: {err}"))?;

    let mut old_exe_moved = false;
    let mut old_bin_moved = false;
    let mut new_exe_moved = false;
    let mut new_bin_moved = false;

    let stage_result = (|| -> Result<(), String> {
        move_with_retry(
            &install_root.join("Weir.exe"),
            &rollback_dir.join("Weir.exe"),
            limits,
        )?;
        old_exe_moved = true;
        move_with_retry(&root_bin, &rollback_dir.join("bin"), limits)?;
        old_bin_moved = true;
        write_rollback_manifest(&rollback_dir, &rollback_manifest)?;
        move_with_retry(
            &payload.join("Weir.exe"),
            &install_root.join("Weir.exe"),
            limits,
        )?;
        new_exe_moved = true;
        move_with_retry(&payload_bin, &root_bin, limits)?;
        new_bin_moved = true;
        Ok(())
    })();
    if let Err(err) = stage_result {
        let restore = restore_after_failed_apply(
            &install_root,
            &rollback_dir,
            old_exe_moved,
            old_bin_moved,
            new_exe_moved,
            new_bin_moved,
            limits,
        );
        clear_staged_update(home);
        return match restore {
            Ok(()) => Err(format!("package apply failed and was rolled back: {err}")),
            Err(restore_err) => Err(format!(
                "package apply failed: {err}; rollback also failed: {restore_err}"
            )),
        };
    }

    if !portable && let Err(err) = platform.sync_installed_version(&install_root, expected_version)
    {
        tracing::warn!(
            target: "weir::updater",
            "installed DisplayVersion sync failed after package swap: {err}"
        );
    }

    if let Err(err) = record_pending_package_update(
        home,
        from_version,
        expected_version,
        &rollback_dir,
        &rollback_manifest.aggregate_sha256,
        &staged.package_sha256,
        Some(&old_exe_sha),
    ) {
        let restore = restore_after_failed_apply(
            &install_root,
            &rollback_dir,
            true,
            true,
            true,
            true,
            limits,
        );
        clear_staged_update(home);
        return match restore {
            Ok(()) => Err(format!(
                "cannot record pending package update; restored old package: {err}"
            )),
            Err(restore_err) => Err(format!(
                "cannot record pending package update: {err}; rollback also failed: {restore_err}"
            )),
        };
    }

    let previous_whats_new = fs::read(whats_new_path(home)).ok();
    if let Err(err) =
        record_whats_new_pending(home, expected_version, &staged.lang, &staged.release_notes)
    {
        let restore = restore_after_failed_apply(
            &install_root,
            &rollback_dir,
            true,
            true,
            true,
            true,
            limits,
        );
        crate::boot_guard::clear_pending_update(home);
        clear_staged_update(home);
        return match restore {
            Ok(()) => Err(format!(
                "cannot record release notes for the updated version; restored old package: {err}"
            )),
            Err(restore_err) => Err(format!(
                "cannot record release notes: {err}; rollback also failed: {restore_err}"
            )),
        };
    }

    let new_exe = install_root.join("Weir.exe");
    if let Err(err) = platform.launch_new_application(&new_exe, home) {
        let restore = restore_after_failed_apply(
            &install_root,
            &rollback_dir,
            true,
            true,
            true,
            true,
            limits,
        );
        restore_whats_new_raw(home, previous_whats_new.as_deref());
        crate::boot_guard::clear_pending_update(home);
        clear_staged_update(home);
        return match restore {
            Ok(()) => Err(format!(
                "cannot launch updated application; restored old package: {err}"
            )),
            Err(restore_err) => Err(format!(
                "cannot launch updated application: {err}; rollback also failed: {restore_err}"
            )),
        };
    }

    if let Ok(version_dir) = stage_dir_for(home, expected_version) {
        remove_payload_leftovers(&version_dir);
    }
    clear_pending_release(home);
    clear_staged_update(home);
    Ok(AppliedUpdate {
        version: expected_version.to_string(),
        previous_version: from_version.to_string(),
        rollback_dir,
        portable,
        files_updated: staged.files.len(),
    })
}

fn new_nonce() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    format!("{}-{nanos}", std::process::id())
}

fn append_log(home: &Path, line: &str) {
    let dir = handoff_root(home);
    let _ = fs::create_dir_all(&dir);
    if let Ok(mut file) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("apply-update.log"))
    {
        let _ = writeln!(
            file,
            "[{}] {line}",
            chrono::Local::now().format("%Y-%m-%d %H:%M:%S")
        );
    }
}

/// Copies the current `bin/weir.exe` to a controlled runtime helper path,
/// verifies the copy, writes the quit marker and launches the hidden
/// `apply-update` handoff process detached from the shell.
pub fn launch_apply_handoff(home: &Path, exe: &Path, version: &str) -> Result<(), String> {
    let staged = load_staged_for_version(home, version)?;
    let install_root = exe
        .parent()
        .ok_or_else(|| "cannot resolve install root from executable path".to_string())?;
    let core = if install_root.join("bin").join("weir.exe").is_file() {
        install_root.join("bin").join("weir.exe")
    } else {
        exe.with_file_name("weir.exe")
    };
    let core_meta =
        fs::symlink_metadata(&core).map_err(|err| format!("missing weir.exe: {err}"))?;
    if !core_meta.file_type().is_file() || core_meta.len() == 0 || is_reparse_or_symlink(&core) {
        return Err("handoff helper source is not a usable weir.exe".to_string());
    }
    let source_bytes =
        fs::read(&core).map_err(|err| format!("cannot read handoff helper source: {err}"))?;
    let source_hash = sha256_hex(&source_bytes);
    let handoff_dir = handoff_root(home);
    fs::create_dir_all(&handoff_dir)
        .map_err(|err| format!("cannot create handoff directory: {err}"))?;
    let helper = handoff_dir.join(format!("apply-update-{}.exe", new_nonce()));
    write_sync_file(&helper, &source_bytes)?;
    let copied_hash = sha256_hex(
        &fs::read(&helper).map_err(|err| format!("cannot re-read handoff helper: {err}"))?,
    );
    if copied_hash != source_hash {
        let _ = fs::remove_file(&helper);
        return Err("handoff helper copy digest mismatch".to_string());
    }
    let run_dir = home.join("run");
    fs::create_dir_all(&run_dir).map_err(|err| format!("cannot create run directory: {err}"))?;
    let quit_marker = run_dir.join(weir_contract::SHELL_QUIT_MARKER);
    weir_contract::write_bytes_atomic(&quit_marker, b"update")
        .map_err(|err| format!("cannot write quit marker: {err}"))?;

    let mut cmd = Command::new(&helper);
    cmd.arg("apply-update")
        .arg("--home")
        .arg(home)
        .arg("--root")
        .arg(install_root)
        .arg("--version")
        .arg(&staged.version)
        .arg("--from-version")
        .arg(weir_contract::build_info::DISPLAY_VERSION)
        .arg("--parent-pid")
        .arg(std::process::id().to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        // DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW
        cmd.creation_flags(0x0000_0008 | 0x0000_0200 | 0x0800_0000);
    }
    if let Err(err) = cmd.spawn() {
        let _ = fs::remove_file(&helper);
        let _ = fs::remove_file(&quit_marker);
        return Err(format!("cannot launch update handoff helper: {err}"));
    }
    append_log(home, "handoff helper launched");
    Ok(())
}

fn parse_args(args: &[String]) -> Result<(PathBuf, PathBuf, String, String, u32), String> {
    let value = |key: &str| -> Option<&str> {
        args.iter()
            .position(|item| item == key)
            .and_then(|ix| args.get(ix + 1))
            .map(String::as_str)
    };
    let home = PathBuf::from(value("--home").ok_or_else(|| "missing --home".to_string())?);
    let root = PathBuf::from(value("--root").ok_or_else(|| "missing --root".to_string())?);
    let version = value("--version")
        .ok_or_else(|| "missing --version".to_string())?
        .to_string();
    let from_version = value("--from-version")
        .ok_or_else(|| "missing --from-version".to_string())?
        .to_string();
    let parent_pid = value("--parent-pid")
        .and_then(|raw| raw.parse::<u32>().ok())
        .unwrap_or(0);
    Ok((home, root, version, from_version, parent_pid))
}

/// Hidden `apply-update` CLI entrypoint invoked by the copied `bin/weir.exe`.
pub fn run_apply_update_cli(args: &[String]) -> i32 {
    let Ok((home, root, version, from_version, parent_pid)) = parse_args(args) else {
        eprintln!("invalid apply-update arguments");
        return 2;
    };
    append_log(&home, "apply-update helper started");
    let limits = ApplyLimits::default();
    wait_for_parent_exit(parent_pid, Duration::from_millis(limits.wait_parent_ms));
    stop_install_root_processes(
        &home,
        &root,
        Duration::from_millis(limits.supervisor_wait_ms),
    );
    let mut platform = SystemPlatform;
    match apply_staged_update_with_platform(
        &home,
        &root,
        &from_version,
        &version,
        &mut platform,
        limits,
    ) {
        Ok(applied) => {
            append_log(
                &home,
                &format!(
                    "package update applied version={} files={}",
                    applied.version, applied.files_updated
                ),
            );
            0
        }
        Err(err) => {
            append_log(&home, &format!("package update failed: {err}"));
            let old_exe = root.join("Weir.exe");
            if old_exe.is_file() {
                let _ = launch_application_process(&old_exe, &home);
            }
            1
        }
    }
}

/// Verifies a rollback snapshot manifest and returns its validated file list
/// plus the old root Weir.exe bytes for self-replacement.
pub fn verify_rollback_snapshot(
    rollback_dir: &Path,
    expected_version: &str,
    expected_aggregate: &str,
) -> Result<(RollbackManifest, Vec<u8>), String> {
    if is_reparse_or_symlink(rollback_dir) || !rollback_dir.is_dir() {
        return Err("rollback directory is missing or unsafe".to_string());
    }
    let manifest_path = rollback_dir.join(ROLLBACK_MANIFEST_NAME);
    let bytes =
        fs::read(&manifest_path).map_err(|err| format!("cannot read rollback manifest: {err}"))?;
    let manifest: RollbackManifest = serde_json::from_slice(&bytes)
        .map_err(|err| format!("invalid rollback manifest: {err}"))?;
    if manifest.schema != ROLLBACK_SCHEMA {
        return Err("unsupported rollback manifest schema".to_string());
    }
    if !expected_version.is_empty() && manifest.version != expected_version {
        return Err("rollback manifest version mismatch".to_string());
    }
    let aggregate = package_aggregate_sha256(&manifest.files);
    if !aggregate.eq_ignore_ascii_case(&manifest.aggregate_sha256)
        || (!expected_aggregate.is_empty()
            && !aggregate.eq_ignore_ascii_case(expected_aggregate.trim()))
    {
        return Err("rollback manifest digest mismatch".to_string());
    }
    let mut has_exe = false;
    for file in &manifest.files {
        if !validate_rollback_path(&file.path) {
            return Err("rollback manifest contains an unsafe path".to_string());
        }
        if file.path == "Weir.exe" {
            has_exe = true;
        }
        file.verify(&rollback_dir.join(&file.path))?;
    }
    if !has_exe {
        return Err("rollback manifest is missing Weir.exe".to_string());
    }
    let exe_bytes = fs::read(rollback_dir.join("Weir.exe"))
        .map_err(|err| format!("cannot read rollback exe: {err}"))?;
    Ok((manifest, exe_bytes))
}

/// Scans `runtime/updater/rollback/` and returns the newest snapshot that
/// passes full manifest + file SHA-256 verification and is older than the
/// running version.
pub fn find_valid_rollback_snapshot(
    home: &Path,
    current_version: &str,
) -> Option<RollbackCandidate> {
    let root = rollback_root(home);
    let entries = fs::read_dir(&root).ok()?;
    let mut candidates = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if is_reparse_or_symlink(&path) || !path.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if safe_version_component(&name).is_err() || name == current_version {
            continue;
        }
        let Ok((manifest, _)) = verify_rollback_snapshot(&path, &name, "") else {
            continue;
        };
        if crate::model::version_is_newer(&manifest.version, current_version) {
            continue;
        }
        candidates.push(RollbackCandidate {
            version: manifest.version.clone(),
            rollback_dir: path,
            aggregate_sha256: manifest.aggregate_sha256.clone(),
            created_at: manifest.created_at.clone(),
        });
    }
    candidates.sort_by(|left, right| {
        left.created_at
            .cmp(&right.created_at)
            .then_with(|| left.version.cmp(&right.version))
    });
    candidates.pop()
}

fn clear_update_etags(home: &Path) {
    let Ok(entries) = fs::read_dir(updater_root(home)) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with("etag-") && name.ends_with(".txt") {
            let _ = fs::remove_file(entry.path());
        }
    }
}

fn stage_rollback_snapshot(
    snapshot_dir: &Path,
    manifest: &RollbackManifest,
    stage_dir: &Path,
) -> Result<(), String> {
    fs::create_dir_all(stage_dir.join("bin"))
        .map_err(|err| format!("cannot create rollback stage: {err}"))?;
    let mut has_exe = false;
    for file in &manifest.files {
        if !validate_rollback_path(&file.path) {
            return Err("rollback manifest contains an unsafe path".to_string());
        }
        let source = snapshot_dir.join(&file.path);
        let bytes = fs::read(&source).map_err(|err| format!("cannot read snapshot file: {err}"))?;
        let destination = stage_dir.join(&file.path);
        write_sync_file(&destination, &bytes)?;
        file.verify(&destination)?;
        if file.path == "Weir.exe" {
            has_exe = true;
        }
    }
    if !has_exe {
        return Err("rollback snapshot is missing Weir.exe".to_string());
    }
    Ok(())
}

fn restore_current_package(
    install_root: &Path,
    backup_dir: &Path,
    moved_current_exe: bool,
    moved_current_bin: bool,
    moved_target_exe: bool,
    moved_target_bin: bool,
    limits: ApplyLimits,
) -> Result<(), String> {
    let mut errors = Vec::new();
    if moved_target_bin && let Err(err) = remove_dir_safe(&install_root.join("bin")) {
        errors.push(err);
    }
    if moved_target_exe
        && let Err(err) = fs::remove_file(install_root.join("Weir.exe"))
        && err.kind() != std::io::ErrorKind::NotFound
    {
        errors.push(format!("cannot remove restored Weir.exe: {err}"));
    }
    if moved_current_bin
        && backup_dir.join("bin").exists()
        && let Err(err) =
            move_with_retry(&backup_dir.join("bin"), &install_root.join("bin"), limits)
    {
        errors.push(err);
    }
    if moved_current_exe
        && backup_dir.join("Weir.exe").exists()
        && let Err(err) = move_with_retry(
            &backup_dir.join("Weir.exe"),
            &install_root.join("Weir.exe"),
            limits,
        )
    {
        errors.push(err);
    }
    if errors.is_empty() {
        let _ = remove_dir_safe(backup_dir);
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

/// Restores the complete previous package from a verified rollback snapshot
/// transactionally, refreshes the installed DisplayVersion, clears update
/// validators, records the abandoned version in `skipped.json`, and acks any
/// pending What's New card for that version before launching the old build.
pub fn perform_manual_rollback_with_platform<P: ApplyPlatform>(
    home: &Path,
    install_root: &Path,
    from_version: &str,
    target_version: &str,
    platform: &mut P,
    limits: ApplyLimits,
) -> Result<AppliedRollback, String> {
    if from_version == target_version {
        return Err("rollback target matches the running version".to_string());
    }
    safe_version_component(from_version)?;
    let target = safe_version_component(target_version)?;
    let snapshot_dir = rollback_dir_for(home, target)?;
    let (manifest, _exe_bytes) = verify_rollback_snapshot(&snapshot_dir, target, "")?;
    let install_root = fs::canonicalize(install_root)
        .map_err(|err| format!("cannot resolve install root: {err}"))?;
    let root_bin = install_root.join("bin");
    if !install_root.join("Weir.exe").is_file()
        || is_reparse_or_symlink(&install_root.join("Weir.exe"))
    {
        return Err("current Weir.exe is missing or unsafe".to_string());
    }
    if !root_bin.is_dir() || is_reparse_or_symlink(&root_bin) {
        return Err("current installation bin directory is missing".to_string());
    }
    let portable = install_root.join(".portable").is_file();
    let stage_dir = handoff_root(home).join(format!("rollback-stage-{}", new_nonce()));
    if stage_dir.exists() {
        remove_dir_safe(&stage_dir)?;
    }
    if let Err(err) = stage_rollback_snapshot(&snapshot_dir, &manifest, &stage_dir) {
        let _ = remove_dir_safe(&stage_dir);
        return Err(err);
    }
    let backup_dir = updater_root(home)
        .join("failed")
        .join(format!("manual-{}", new_nonce()));
    if let Err(err) = fs::create_dir_all(&backup_dir) {
        let _ = remove_dir_safe(&stage_dir);
        return Err(format!("cannot create rollback backup directory: {err}"));
    }
    let previous_whats_new = fs::read(whats_new_path(home)).ok();
    let previous_skipped = fs::read(skipped_state_path(home)).ok();
    let previous_guard = fs::read(crate::boot_guard::guard_path(home)).ok();

    let mut moved_current_exe = false;
    let mut moved_current_bin = false;
    let mut moved_target_exe = false;
    let mut moved_target_bin = false;
    let swap_result = (|| -> Result<(), String> {
        move_with_retry(
            &install_root.join("Weir.exe"),
            &backup_dir.join("Weir.exe"),
            limits,
        )?;
        moved_current_exe = true;
        move_with_retry(&root_bin, &backup_dir.join("bin"), limits)?;
        moved_current_bin = true;
        move_with_retry(
            &stage_dir.join("Weir.exe"),
            &install_root.join("Weir.exe"),
            limits,
        )?;
        moved_target_exe = true;
        move_with_retry(&stage_dir.join("bin"), &root_bin, limits)?;
        moved_target_bin = true;
        Ok(())
    })();
    if let Err(err) = swap_result {
        let restore = restore_current_package(
            &install_root,
            &backup_dir,
            moved_current_exe,
            moved_current_bin,
            moved_target_exe,
            moved_target_bin,
            limits,
        );
        let _ = remove_dir_safe(&stage_dir);
        return match restore {
            Ok(()) => Err(format!(
                "manual rollback swap failed and was restored: {err}"
            )),
            Err(restore_err) => Err(format!(
                "manual rollback swap failed: {err}; restoring the current package also failed: {restore_err}"
            )),
        };
    }

    let commit = (|| -> Result<(), String> {
        if !portable {
            platform.sync_installed_version(&install_root, &manifest.version)?;
        }
        clear_update_etags(home);
        clear_pending_release(home);
        set_skipped_version(home, from_version)?;
        acknowledge_whats_new(home, from_version)?;
        crate::boot_guard::record_manual_rollback_state(home, from_version, &manifest.version)?;
        let target_exe = install_root.join("Weir.exe");
        platform.launch_new_application(&target_exe, home)?;
        Ok(())
    })();
    if let Err(err) = commit {
        let restore =
            restore_current_package(&install_root, &backup_dir, true, true, true, true, limits);
        restore_whats_new_raw(home, previous_whats_new.as_deref());
        restore_state_raw(skipped_state_path(home), previous_skipped.as_deref());
        restore_state_raw(
            crate::boot_guard::guard_path(home),
            previous_guard.as_deref(),
        );
        let _ = remove_dir_safe(&stage_dir);
        let _ = remove_dir_safe(&backup_dir);
        return match restore {
            Ok(()) => Err(format!("manual rollback failed and was restored: {err}")),
            Err(restore_err) => Err(format!(
                "manual rollback failed: {err}; restoring the current package also failed: {restore_err}"
            )),
        };
    }

    let files_restored = manifest.files.len();
    let _ = remove_dir_safe(&backup_dir);
    let _ = remove_dir_safe(&stage_dir);
    let _ = remove_dir_safe(&snapshot_dir);
    clear_staged_update(home);
    Ok(AppliedRollback {
        version: manifest.version,
        previous_version: from_version.to_string(),
        rollback_dir: snapshot_dir,
        portable,
        files_restored,
    })
}

fn restore_state_raw(path: PathBuf, previous: Option<&[u8]>) {
    match previous {
        Some(bytes) => {
            let _ = weir_contract::write_bytes_atomic(&path, bytes);
        }
        None => {
            let _ = fs::remove_file(path);
        }
    }
}

fn parse_rollback_args(args: &[String]) -> Result<(PathBuf, PathBuf, String, String, u32), String> {
    let value = |key: &str| -> Option<&str> {
        args.iter()
            .position(|item| item == key)
            .and_then(|ix| args.get(ix + 1))
            .map(String::as_str)
    };
    let home = PathBuf::from(value("--home").ok_or_else(|| "missing --home".to_string())?);
    let root = PathBuf::from(value("--root").ok_or_else(|| "missing --root".to_string())?);
    let from_version = value("--from-version")
        .ok_or_else(|| "missing --from-version".to_string())?
        .to_string();
    let target_version = value("--target-version")
        .ok_or_else(|| "missing --target-version".to_string())?
        .to_string();
    let parent_pid = value("--parent-pid")
        .and_then(|raw| raw.parse::<u32>().ok())
        .unwrap_or(0);
    Ok((home, root, from_version, target_version, parent_pid))
}

pub fn trigger_manual_rollback(
    home: &Path,
    exe: &Path,
    from_version: &str,
    target_version: &str,
) -> Result<(), String> {
    if from_version == target_version {
        return Err("rollback target matches the running version".to_string());
    }
    let target = safe_version_component(target_version)?;
    let snapshot_dir = rollback_dir_for(home, target)?;
    verify_rollback_snapshot(&snapshot_dir, target, "")?;
    let install_root = exe
        .parent()
        .ok_or_else(|| "cannot resolve install root from executable path".to_string())?;
    let core = install_root.join("bin").join("weir.exe");
    let core_meta =
        fs::symlink_metadata(&core).map_err(|err| format!("missing weir.exe: {err}"))?;
    if !core_meta.file_type().is_file() || core_meta.len() == 0 || is_reparse_or_symlink(&core) {
        return Err("handoff helper source is not a usable weir.exe".to_string());
    }
    let source_bytes =
        fs::read(&core).map_err(|err| format!("cannot read handoff helper source: {err}"))?;
    let source_hash = sha256_hex(&source_bytes);
    let handoff_dir = handoff_root(home);
    fs::create_dir_all(&handoff_dir)
        .map_err(|err| format!("cannot create handoff directory: {err}"))?;
    let helper = handoff_dir.join(format!("apply-rollback-{}.exe", new_nonce()));
    write_sync_file(&helper, &source_bytes)?;
    let copied_hash = sha256_hex(
        &fs::read(&helper).map_err(|err| format!("cannot re-read handoff helper: {err}"))?,
    );
    if copied_hash != source_hash {
        let _ = fs::remove_file(&helper);
        return Err("handoff helper copy digest mismatch".to_string());
    }
    let run_dir = home.join("run");
    fs::create_dir_all(&run_dir).map_err(|err| format!("cannot create run directory: {err}"))?;
    let quit_marker = run_dir.join(weir_contract::SHELL_QUIT_MARKER);
    weir_contract::write_bytes_atomic(&quit_marker, b"rollback")
        .map_err(|err| format!("cannot write quit marker: {err}"))?;
    let mut cmd = Command::new(&helper);
    cmd.arg("apply-rollback")
        .arg("--home")
        .arg(home)
        .arg("--root")
        .arg(install_root)
        .arg("--from-version")
        .arg(from_version)
        .arg("--target-version")
        .arg(target_version)
        .arg("--parent-pid")
        .arg(std::process::id().to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0000_0008 | 0x0000_0200 | 0x0800_0000);
    }
    if let Err(err) = cmd.spawn() {
        let _ = fs::remove_file(&helper);
        let _ = fs::remove_file(&quit_marker);
        return Err(format!("cannot launch rollback handoff helper: {err}"));
    }
    append_log(home, "rollback handoff helper launched");
    Ok(())
}

pub fn run_apply_rollback_cli(args: &[String]) -> i32 {
    let Ok((home, root, from_version, target_version, parent_pid)) = parse_rollback_args(args)
    else {
        eprintln!("invalid apply-rollback arguments");
        return 2;
    };
    append_log(&home, "apply-rollback helper started");
    let limits = ApplyLimits::default();
    wait_for_parent_exit(parent_pid, Duration::from_millis(limits.wait_parent_ms));
    stop_install_root_processes(
        &home,
        &root,
        Duration::from_millis(limits.supervisor_wait_ms),
    );
    let mut platform = SystemPlatform;
    match perform_manual_rollback_with_platform(
        &home,
        &root,
        &from_version,
        &target_version,
        &mut platform,
        limits,
    ) {
        Ok(applied) => {
            append_log(
                &home,
                &format!(
                    "manual rollback applied version={} files={}",
                    applied.version, applied.files_restored
                ),
            );
            0
        }
        Err(err) => {
            append_log(&home, &format!("manual rollback failed: {err}"));
            let old_exe = root.join("Weir.exe");
            if old_exe.is_file() {
                let _ = launch_application_process(&old_exe, &home);
            }
            1
        }
    }
}
