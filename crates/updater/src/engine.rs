use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use weir_contract::CONTRACT_VERSION;

use crate::boot_guard::{is_blacklisted, prev_path_for, record_pending_update};
use crate::model::{TrackRelease, UpdateManifest, UpdateMode, UpdateTrack, version_is_newer};
use crate::verify::{sha256_hex, verify_bytes, verify_manifest_bytes};

const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
const MAX_MANIFEST_SIG_BYTES: usize = 64 * 1024;
const MAX_UPDATE_ASSET_BYTES: usize = 64 * 1024 * 1024;
const HTTP_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckOutcome {
    Disabled,
    NotModified,
    UpToDate { latest: String },
    Available { version: String },
    Ready { version: String },
    Error(String),
}

pub struct UpdateEngine {
    pub home: PathBuf,
    /// Explicit runtime override (WEIR_UPDATE_FEED / --feed). Empty means use
    /// the compiled channel defaults below.
    pub feed_url: String,
    pub feed_stable: Option<String>,
    pub feed_nightly: Option<String>,
    pub current_version: String,
    pub public_key: String,
    pub exe: PathBuf,
}

struct HttpResponse {
    status: u16,
    body: Vec<u8>,
    etag: Option<String>,
    location: Option<String>,
}

fn non_empty(value: Option<String>) -> Option<String> {
    value.filter(|v| !v.trim().is_empty())
}

fn compiled_default(value: Option<&'static str>) -> Option<String> {
    non_empty(value.map(str::to_string))
}

impl UpdateEngine {
    pub fn from_env(home: PathBuf, exe: PathBuf, current_version: &str) -> Option<Self> {
        #[cfg(any(debug_assertions, test))]
        let feed_url = non_empty(std::env::var("WEIR_UPDATE_FEED").ok()).unwrap_or_default();
        #[cfg(not(any(debug_assertions, test)))]
        let feed_url = String::new();
        let feed_stable = compiled_default(option_env!("WEIR_BUILD_FEED_STABLE"));
        let feed_nightly = compiled_default(option_env!("WEIR_BUILD_FEED_NIGHTLY"));
        if feed_url.is_empty() && feed_stable.is_none() && feed_nightly.is_none() {
            return None;
        }
        #[cfg(any(debug_assertions, test))]
        let public_key = non_empty(std::env::var("WEIR_UPDATE_PUBKEY").ok())
            .or_else(|| non_empty(fs::read_to_string(home.join("update-pubkey.txt")).ok()))
            .or_else(|| compiled_default(option_env!("WEIR_BUILD_PUBKEY")))
            .unwrap_or_default();
        #[cfg(not(any(debug_assertions, test)))]
        let public_key = compiled_default(option_env!("WEIR_BUILD_PUBKEY")).unwrap_or_default();
        Some(Self {
            home,
            feed_url,
            feed_stable,
            feed_nightly,
            current_version: current_version.to_string(),
            public_key,
            exe,
        })
    }

    pub fn feed_for(&self, track: UpdateTrack) -> Option<&str> {
        let explicit = self.feed_url.trim();
        if !explicit.is_empty() {
            return Some(explicit);
        }
        let channel = match track {
            UpdateTrack::Stable => self.feed_stable.as_deref(),
            UpdateTrack::Nightly => self.feed_nightly.as_deref(),
        };
        channel.map(str::trim).filter(|value| !value.is_empty())
    }

    fn dir(&self) -> PathBuf {
        self.home.join("updater")
    }

    fn etag_path(&self, track: UpdateTrack) -> PathBuf {
        self.dir().join(format!("etag-{}.txt", track.as_str()))
    }

    pub fn check(
        &self,
        track: UpdateTrack,
        mode: UpdateMode,
        proxy_port: Option<u16>,
    ) -> CheckOutcome {
        if mode == UpdateMode::Off {
            return CheckOutcome::Disabled;
        }
        let Some(feed_url) = self.feed_for(track) else {
            return CheckOutcome::Error(format!(
                "no update feed configured for {} channel",
                track.as_str()
            ));
        };
        let etag = fs::read_to_string(self.etag_path(track))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let response = match http_get(feed_url, etag.as_deref(), proxy_port, MAX_MANIFEST_BYTES) {
            Ok(response) => response,
            Err(err) => return CheckOutcome::Error(format!("feed fetch failed: {err}")),
        };
        if response.status == 304 {
            self.record_status(track, "not_modified", &self.current_version);
            return CheckOutcome::NotModified;
        }
        if response.status != 200 {
            return CheckOutcome::Error(format!("feed returned HTTP {}", response.status));
        }
        let signature_url = sibling_signature_url(feed_url);
        let signature_response =
            match http_get(&signature_url, None, proxy_port, MAX_MANIFEST_SIG_BYTES) {
                Ok(response) => response,
                Err(err) => {
                    return CheckOutcome::Error(format!("manifest signature fetch failed: {err}"));
                }
            };
        if signature_response.status != 200 {
            return CheckOutcome::Error(format!(
                "manifest signature returned HTTP {}",
                signature_response.status
            ));
        }
        let signature_text = match String::from_utf8(signature_response.body) {
            Ok(text) => text,
            Err(_) => return CheckOutcome::Error("manifest signature is not UTF-8".to_string()),
        };
        if let Err(err) = verify_manifest_bytes(&response.body, &signature_text, &self.public_key) {
            self.record_status(track, "signature_rejected", &err);
            return CheckOutcome::Error(err);
        }
        if let Some(next_etag) = response.etag.as_deref() {
            let _ = fs::create_dir_all(self.dir());
            let _ = fs::write(self.etag_path(track), next_etag);
        }
        let manifest: UpdateManifest = match serde_json::from_slice(&response.body) {
            Ok(manifest) => manifest,
            Err(err) => return CheckOutcome::Error(format!("invalid update manifest: {err}")),
        };
        if manifest.schema != 1 {
            return CheckOutcome::Error(format!("unsupported manifest schema {}", manifest.schema));
        }
        if manifest.min_contract > CONTRACT_VERSION {
            return CheckOutcome::Error(format!(
                "release requires contract v{} (current v{})",
                manifest.min_contract, CONTRACT_VERSION
            ));
        }
        let Some(release) = manifest.release_for(track) else {
            return CheckOutcome::Error(format!("no {} release in manifest", track.as_str()));
        };
        if let Err(err) = language_gate(release) {
            self.record_status(track, "language_mismatch", &err);
            return CheckOutcome::Error(err);
        }
        if !version_is_newer(&release.version, &self.current_version) {
            self.record_status(track, "up_to_date", &release.version);
            return CheckOutcome::UpToDate {
                latest: release.version.clone(),
            };
        }
        if is_blacklisted(&self.home, &release.version) {
            self.record_status(track, "blacklisted", &release.version);
            return CheckOutcome::UpToDate {
                latest: release.version.clone(),
            };
        }
        match mode {
            UpdateMode::Off => CheckOutcome::Disabled,
            UpdateMode::Notify => {
                self.record_status(track, "available", &release.version);
                CheckOutcome::Available {
                    version: release.version.clone(),
                }
            }
            UpdateMode::Auto => match self.install_ui_update(release, proxy_port) {
                Ok(()) => {
                    self.record_status(track, "ready", &release.version);
                    CheckOutcome::Ready {
                        version: release.version.clone(),
                    }
                }
                Err(err) => {
                    self.record_status(track, "error", &err);
                    CheckOutcome::Error(err)
                }
            },
        }
    }

    pub fn install_ui_update(
        &self,
        release: &TrackRelease,
        proxy_port: Option<u16>,
    ) -> Result<(), String> {
        language_gate(release)?;
        let bytes = download_verified(&release.ui, &self.public_key, proxy_port)?;
        if !self.exe.exists() {
            return Err(format!(
                "current executable missing at {}",
                self.exe.display()
            ));
        }
        let prev = prev_path_for(&self.exe);
        let current_bytes =
            fs::read(&self.exe).map_err(|e| format!("cannot read current exe: {e}"))?;
        fs::write(&prev, &current_bytes).map_err(|e| format!("cannot backup .prev: {e}"))?;
        let prev_hash = sha256_hex(&current_bytes);
        let staged = self.exe.with_file_name(format!(
            "{}.download",
            self.exe
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| weir_contract::UI_EXE_NAME.to_string())
        ));
        fs::write(&staged, &bytes).map_err(|e| format!("cannot stage update: {e}"))?;
        record_pending_update(
            &self.home,
            &self.current_version,
            &release.version,
            Some(&prev_hash),
        )?;
        if let Err(err) = self_replace::self_replace(&staged) {
            let _ = fs::remove_file(&staged);
            return Err(format!("self-replace failed: {err}"));
        }
        let _ = fs::remove_file(&staged);
        tracing::info!(
            target: "weir::updater",
            version = %release.version,
            "UI update atomically staged; restart will boot new version"
        );
        Ok(())
    }

    /// Kernel track: verify into the inactive A/B slot, sandbox preflight with
    /// the live composed config, then ask L1 to probe and promote it.
    pub fn install_core_update(
        &self,
        release: &TrackRelease,
        proxy_port: Option<u16>,
        core_exe: &Path,
    ) -> Result<String, String> {
        language_gate(release)?;
        let Some(asset) = release.core.as_ref() else {
            return Err("manifest has no core asset for this release".to_string());
        };
        let bytes = download_verified(asset, &self.public_key, proxy_port)?;
        let manifest_path = self.home.join("manifest.json");
        let manifest: Value = serde_json::from_slice(
            &fs::read(&manifest_path).map_err(|e| format!("cannot read manifest.json: {e}"))?,
        )
        .map_err(|e| format!("invalid manifest.json: {e}"))?;
        let active = manifest
            .get("active_slot")
            .and_then(Value::as_str)
            .unwrap_or("slot-a");
        let candidate = if active == "slot-a" {
            "slot-b"
        } else {
            "slot-a"
        };
        let slot_dir = self.home.join("cores").join(candidate);
        fs::create_dir_all(&slot_dir).map_err(|e| e.to_string())?;
        let binary = slot_dir.join("mihomo.exe");
        let staged = slot_dir.join("mihomo-pending.exe");
        let _ = fs::remove_file(&staged);
        fs::write(&staged, &bytes).map_err(|e| e.to_string())?;
        let mut preflight_cmd = Command::new(&staged);
        preflight_cmd
            .arg("-t")
            .arg("-f")
            .arg(self.home.join("run").join("config.json"))
            .arg("-d")
            .arg(self.home.join("run").join("preflight"));
        let (preflight_status, preflight_log) = run_command_with_deadline(
            preflight_cmd,
            Duration::from_secs(20),
            &slot_dir.join("preflight.log"),
        )
        .map_err(|e| format!("candidate core preflight failed to start: {e}"))?;
        if !preflight_status.success() {
            let _ = fs::remove_file(&staged);
            return Err(format!(
                "candidate core failed mihomo -t: {}",
                String::from_utf8_lossy(&preflight_log).trim()
            ));
        }
        let prev = slot_dir.join("mihomo.exe.prev");
        let had_prev = if binary.exists() {
            fs::copy(&binary, &prev).is_ok()
        } else {
            false
        };
        fs::rename(&staged, &binary).map_err(|e| e.to_string())?;
        let mut switch_cmd = Command::new(core_exe);
        switch_cmd.args(["rpc", "switch-slot", candidate]);
        let (switch_status, output) = match run_command_with_deadline(
            switch_cmd,
            Duration::from_secs(45),
            &slot_dir.join("switch-slot.log"),
        ) {
            Ok(result) => result,
            Err(err) => {
                if had_prev {
                    let _ = fs::rename(&prev, &binary);
                } else {
                    let _ = fs::remove_file(&binary);
                }
                return Err(format!("cannot invoke supervisor switch-slot: {err}"));
            }
        };
        if !switch_status.success() {
            if had_prev {
                let _ = fs::rename(&prev, &binary);
            } else {
                let _ = fs::remove_file(&binary);
            }
            return Err(format!(
                "supervisor switch-slot failed: {}",
                String::from_utf8_lossy(&output).trim()
            ));
        }
        let snapshot: Value = serde_json::from_slice(&output).unwrap_or(Value::Null);
        let slot_now = snapshot.get("slot").and_then(Value::as_str).unwrap_or("");
        if slot_now != candidate || snapshot.get("last_failover").is_some_and(|v| !v.is_null()) {
            if had_prev {
                let _ = fs::rename(&prev, &binary);
            } else {
                let _ = fs::remove_file(&binary);
            }
            return Err(format!(
                "candidate {candidate} failed 10s probe; supervisor rolled back"
            ));
        }
        self.record_status(UpdateTrack::Stable, "core_ready", candidate);
        Ok(candidate.to_string())
    }

    fn record_status(&self, track: UpdateTrack, status: &str, detail: &str) {
        let _ = fs::create_dir_all(self.dir());
        let payload = json!({
            "track": track.as_str(),
            "status": status,
            "detail": detail,
            "checked_at": chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        });
        let _ = fs::write(
            self.dir().join("status.json"),
            serde_json::to_vec_pretty(&payload).unwrap_or_default(),
        );
    }
}

/// Hard language gate: a zh package never installs an en release (or vice
/// versa), even when both point at the same channel and version.
pub fn language_gate(release: &TrackRelease) -> Result<(), String> {
    let expected = weir_contract::build_info::LANG_CODE;
    if release.lang.trim().eq_ignore_ascii_case(expected) {
        return Ok(());
    }
    let found = if release.lang.trim().is_empty() {
        "missing"
    } else {
        release.lang.trim()
    };
    Err(format!(
        "release language mismatch: package is `{expected}`, manifest offers `{found}`"
    ))
}

fn download_verified(
    asset: &crate::model::UpdateAsset,
    public_key: &str,
    proxy_port: Option<u16>,
) -> Result<Vec<u8>, String> {
    if asset.size > MAX_UPDATE_ASSET_BYTES as u64 {
        return Err(format!(
            "asset size {} exceeds the {} byte limit",
            asset.size, MAX_UPDATE_ASSET_BYTES
        ));
    }
    let response = http_get(&asset.url, None, proxy_port, MAX_UPDATE_ASSET_BYTES)
        .map_err(|err| format!("download failed: {err}"))?;
    if response.status != 200 {
        return Err(format!("download returned HTTP {}", response.status));
    }
    verify_bytes(&response.body, asset, public_key)?;
    Ok(response.body)
}

fn sibling_signature_url(feed_url: &str) -> String {
    match feed_url.split_once('?') {
        Some((base, query)) => format!("{base}.minisig?{query}"),
        None => format!("{feed_url}.minisig"),
    }
}

fn origin_parts(url: &str) -> Option<(String, String)> {
    let (scheme, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return None;
    }
    Some((scheme.to_ascii_lowercase(), authority.to_ascii_lowercase()))
}

fn resolve_same_origin_redirect(current: &str, location: &str) -> Result<String, String> {
    let location = location.trim();
    if location.is_empty()
        || location
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err("invalid redirect location".to_string());
    }
    let (current_scheme, current_authority) =
        origin_parts(current).ok_or_else(|| "invalid current URL".to_string())?;
    if current_scheme != "https" {
        return Err("only https feed URLs are allowed".to_string());
    }
    let next = if location.starts_with("https://") {
        location.to_string()
    } else if location.starts_with("http://") {
        return Err("refused https to http redirect".to_string());
    } else if location.starts_with("//") {
        return Err("refused protocol-relative redirect".to_string());
    } else if location.starts_with('/') {
        format!("https://{current_authority}{location}")
    } else {
        return Err("refused non-same-origin redirect".to_string());
    };
    let (next_scheme, next_authority) =
        origin_parts(&next).ok_or_else(|| "invalid redirect URL".to_string())?;
    if next_scheme != "https" || next_authority != current_authority {
        return Err("refused cross-origin or downgraded redirect".to_string());
    }
    Ok(next)
}

fn http_get(
    url: &str,
    etag: Option<&str>,
    proxy_port: Option<u16>,
    max_body: usize,
) -> Result<HttpResponse, String> {
    let mut current = url.to_string();
    for _ in 0..5 {
        let response = request_with_proxy(&current, etag, proxy_port, max_body)?;
        if matches!(response.status, 301 | 302 | 303 | 307 | 308) {
            let Some(location) = response.location.as_deref() else {
                return Err("redirect response is missing Location".to_string());
            };
            current = resolve_same_origin_redirect(&current, location)?;
            continue;
        }
        return Ok(response);
    }
    Err("too many redirects".to_string())
}

fn request_with_proxy(
    url: &str,
    etag: Option<&str>,
    proxy_port: Option<u16>,
    max_body: usize,
) -> Result<HttpResponse, String> {
    if let Some(port) = proxy_port
        && let Ok(proxy) = ureq::Proxy::new(format!("http://127.0.0.1:{port}"))
    {
        let agent = ureq::AgentBuilder::new()
            .timeout(HTTP_TIMEOUT)
            .https_only(true)
            .redirects(0)
            .proxy(proxy)
            .build();
        if let Ok(response) = request(&agent, url, etag, max_body) {
            return Ok(response);
        }
    }
    let agent = ureq::AgentBuilder::new()
        .timeout(HTTP_TIMEOUT)
        .https_only(true)
        .redirects(0)
        .build();
    request(&agent, url, etag, max_body)
}

fn request(
    agent: &ureq::Agent,
    url: &str,
    etag: Option<&str>,
    max_body: usize,
) -> Result<HttpResponse, String> {
    let mut req = agent.get(url);
    if let Some(etag) = etag {
        req = req.set("If-None-Match", etag);
    }
    match req.call() {
        Ok(resp) => {
            let status = resp.status();
            let etag = resp.header("etag").map(str::to_string);
            let location = resp.header("location").map(str::to_string);
            let mut body = Vec::new();
            let reader = resp.into_reader();
            reader
                .take((max_body as u64).saturating_add(1))
                .read_to_end(&mut body)
                .map_err(|e| e.to_string())?;
            if body.len() > max_body {
                return Err(format!("response exceeded {max_body} byte limit"));
            }
            Ok(HttpResponse {
                status,
                body,
                etag,
                location,
            })
        }
        Err(ureq::Error::Status(304, resp)) => Ok(HttpResponse {
            status: 304,
            body: Vec::new(),
            etag: resp.header("etag").map(str::to_string),
            location: None,
        }),
        Err(ureq::Error::Status(code, _)) => Err(format!("HTTP {code}")),
        Err(err) => Err(err.to_string()),
    }
}

fn run_command_with_deadline(
    mut command: Command,
    timeout: Duration,
    log_path: &Path,
) -> Result<(std::process::ExitStatus, Vec<u8>), String> {
    let log = fs::File::create(log_path).map_err(|e| e.to_string())?;
    command
        .stdin(Stdio::null())
        .stdout(Stdio::from(log.try_clone().map_err(|e| e.to_string())?))
        .stderr(Stdio::from(log));
    let mut child = command.spawn().map_err(|e| e.to_string())?;
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            let mut output = Vec::new();
            let _ = fs::File::open(log_path).and_then(|mut file| file.read_to_end(&mut output));
            let _ = fs::remove_file(log_path);
            return Ok((status, output));
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let _ = fs::remove_file(log_path);
            return Err(format!("command timed out after {}s", timeout.as_secs()));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn engine() -> UpdateEngine {
        UpdateEngine {
            home: PathBuf::from("."),
            feed_url: String::new(),
            feed_stable: Some("https://example.test/stable.json".into()),
            feed_nightly: Some("https://example.test/nightly.json".into()),
            current_version: "0.2.0".into(),
            public_key: String::new(),
            exe: PathBuf::from("Weir.exe"),
        }
    }

    #[test]
    fn update_manifest_schema_requires_language_match() {
        use crate::model::{TrackRelease, UpdateAsset};
        let asset = UpdateAsset {
            url: "https://example.test/ui.exe".into(),
            sha256: "00".into(),
            size: 1,
            signature: "sig".into(),
        };
        let release = |lang: &str| TrackRelease {
            version: "0.2.1".into(),
            published_at: String::new(),
            notes: String::new(),
            lang: lang.into(),
            ui: asset.clone(),
            core: None,
        };
        assert!(language_gate(&release(weir_contract::build_info::LANG_CODE)).is_ok());
        let other = if weir_contract::build_info::LANG_CODE == "zh" {
            "en"
        } else {
            "zh"
        };
        assert!(language_gate(&release(other)).is_err());
        assert!(language_gate(&release("")).is_err());
    }

    #[test]
    fn feed_prefers_runtime_override_then_channel_default() {
        let mut e = engine();
        assert_eq!(
            e.feed_for(UpdateTrack::Stable),
            Some("https://example.test/stable.json")
        );
        assert_eq!(
            e.feed_for(UpdateTrack::Nightly),
            Some("https://example.test/nightly.json")
        );
        e.feed_url = "https://example.test/local.json".into();
        assert_eq!(
            e.feed_for(UpdateTrack::Stable),
            Some("https://example.test/local.json")
        );
        assert_eq!(
            e.feed_for(UpdateTrack::Nightly),
            Some("https://example.test/local.json")
        );
        e.feed_url.clear();
        e.feed_nightly = None;
        assert_eq!(e.feed_for(UpdateTrack::Nightly), None);
    }

    #[test]
    fn stable_and_preview_feeds_never_cross() {
        let e = engine();
        let stable = e.feed_for(UpdateTrack::Stable).expect("stable feed");
        let preview = e.feed_for(UpdateTrack::Nightly).expect("preview feed");
        assert_ne!(stable, preview);
        assert!(stable.contains("stable.json"));
        assert!(preview.contains("nightly.json"));
        // A stable-track client without a stable feed must not silently fall
        // back to the preview feed (and the reverse).
        let mut only_preview = engine();
        only_preview.feed_stable = None;
        assert_eq!(only_preview.feed_for(UpdateTrack::Stable), None);
        let mut only_stable = engine();
        only_stable.feed_nightly = None;
        assert_eq!(only_stable.feed_for(UpdateTrack::Nightly), None);
    }

    #[test]
    fn manifest_signature_url_is_adjacent_to_feed() {
        assert_eq!(
            sibling_signature_url("https://example.test/releases/update-manifest-zh.json"),
            "https://example.test/releases/update-manifest-zh.json.minisig"
        );
        assert_eq!(
            sibling_signature_url("https://example.test/feed?channel=stable"),
            "https://example.test/feed.minisig?channel=stable"
        );
    }

    #[test]
    fn redirect_policy_allows_only_same_origin_https() {
        let base = "https://example.test/releases/update-manifest.json";
        assert_eq!(
            resolve_same_origin_redirect(base, "https://example.test/releases/other.json").unwrap(),
            "https://example.test/releases/other.json"
        );
        assert_eq!(
            resolve_same_origin_redirect(base, "/releases/other.json").unwrap(),
            "https://example.test/releases/other.json"
        );
        assert!(resolve_same_origin_redirect(base, "http://example.test/x").is_err());
        assert!(resolve_same_origin_redirect(base, "https://evil.test/x").is_err());
        assert!(resolve_same_origin_redirect(base, "//evil.test/x").is_err());
        assert!(resolve_same_origin_redirect(base, "relative/path").is_err());
    }
}
