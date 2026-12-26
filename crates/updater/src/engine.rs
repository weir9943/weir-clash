use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;

use crate::boot_guard::{has_blacklist, is_blacklisted};
use crate::handoff::{
    StagedPackage, clear_staged_update, load_skipped_version, load_staged_update,
    save_pending_release, stage_package_with_notes,
};
use crate::model::{
    ReleaseNoteSection, StageProgress, TrackRelease, UPDATE_CONTRACT_VERSION,
    UPDATE_MANIFEST_SCHEMA, UpdateAsset, UpdateManifest, UpdateMode, UpdateTrack,
    manifest_contract_compatible, version_differs, version_is_newer,
};
use crate::verify::{sha256_hex, verify_manifest_bytes};

const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
const MAX_MANIFEST_SIG_BYTES: usize = 64 * 1024;
const MAX_PACKAGE_BYTES: usize = 256 * 1024 * 1024;
const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const HTTP_READ_IDLE_TIMEOUT: Duration = Duration::from_secs(8);
const HTTP_WRITE_TIMEOUT: Duration = Duration::from_secs(8);
const TRANSFER_MAX_ATTEMPTS: usize = 3;
const TRANSFER_RETRY_BACKOFF: [Duration; 2] = [Duration::from_secs(1), Duration::from_secs(2)];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckErrorKind {
    NetworkTimeout,
    ProxyUnavailable,
    SourceRejected,
    SignatureRejected,
    Other,
}

impl CheckErrorKind {
    /// Stable, desensitized code used for UI logs and diagnostics.
    pub fn code(self) -> &'static str {
        match self {
            Self::NetworkTimeout => "network_timeout",
            Self::ProxyUnavailable => "proxy_unavailable",
            Self::SourceRejected => "source_rejected",
            Self::SignatureRejected => "signature_rejected",
            Self::Other => "other",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckError {
    pub kind: CheckErrorKind,
    pub detail: String,
}

impl CheckError {
    pub fn new(kind: CheckErrorKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
        }
    }
}

impl std::fmt::Display for CheckError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.detail)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckOutcome {
    Disabled,
    NotModified,
    UpToDate {
        latest: String,
    },
    Available {
        version: String,
        channel_switch: bool,
    },
    Ready {
        version: String,
        channel_switch: bool,
    },
    Error(CheckError),
}

pub struct UpdateEngine {
    pub home: PathBuf,
    /// Explicit runtime override (WEIR_UPDATE_FEED / --feed). Empty means use
    /// the compiled channel defaults below.
    pub feed_url: String,
    /// Compiled rolling Dev channel manifest URL.
    pub feed_dev: Option<String>,
    pub feed_stable: Option<String>,
    pub feed_nightly: Option<String>,
    pub current_version: String,
    /// Channel of the running build. `None` means unknown and keeps the strict
    /// same-channel anti-downgrade gate for every target track.
    pub current_track: Option<UpdateTrack>,
    pub public_key: String,
    pub exe: PathBuf,
}

#[cfg(test)]
struct HeadlessTestPlatform;

#[cfg(test)]
impl crate::handoff::ApplyPlatform for HeadlessTestPlatform {
    fn sync_installed_version(
        &mut self,
        _install_root: &Path,
        _version: &str,
    ) -> Result<(), String> {
        Ok(())
    }

    fn launch_new_application(&mut self, _exe: &Path, _home: &Path) -> Result<(), String> {
        Ok(())
    }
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
        let feed_dev = compiled_default(option_env!("WEIR_BUILD_FEED_DEV"));
        let feed_stable = compiled_default(option_env!("WEIR_BUILD_FEED_STABLE"));
        let feed_nightly = compiled_default(option_env!("WEIR_BUILD_FEED_NIGHTLY"));
        if feed_url.is_empty()
            && feed_dev.is_none()
            && feed_stable.is_none()
            && feed_nightly.is_none()
        {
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
            feed_dev,
            feed_stable,
            feed_nightly,
            current_version: current_version.to_string(),
            current_track: None,
            public_key,
            exe,
        })
    }

    /// Marks the channel of the running build so an explicit cross-channel
    /// switch can be distinguished from a same-channel downgrade.
    pub fn with_current_track(mut self, track: UpdateTrack) -> Self {
        self.current_track = Some(track);
        self
    }

    /// True only when the running build's channel is known and differs from
    /// the requested target track.
    pub fn is_channel_switch(&self, track: UpdateTrack) -> bool {
        self.current_track.is_some_and(|current| current != track)
    }

    pub fn feed_for(&self, track: UpdateTrack) -> Option<&str> {
        let explicit = self.feed_url.trim();
        if !explicit.is_empty() {
            return Some(explicit);
        }
        let channel = match track {
            UpdateTrack::Dev => self.feed_dev.as_deref(),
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

    fn manifest_cache_path(&self, track: UpdateTrack) -> PathBuf {
        self.dir().join(format!("manifest-{}.json", track.as_str()))
    }

    fn manifest_signature_cache_path(&self, track: UpdateTrack) -> PathBuf {
        self.dir()
            .join(format!("manifest-{}.json.minisig", track.as_str()))
    }

    fn clear_validator_cache(&self, track: UpdateTrack) {
        let _ = fs::remove_file(self.etag_path(track));
        let _ = fs::remove_file(self.manifest_cache_path(track));
        let _ = fs::remove_file(self.manifest_signature_cache_path(track));
    }

    fn read_cached_validator_manifest(&self, track: UpdateTrack) -> Option<(Vec<u8>, String)> {
        let body = fs::read(self.manifest_cache_path(track)).ok()?;
        let signature = fs::read_to_string(self.manifest_signature_cache_path(track)).ok()?;
        if body.is_empty()
            || body.len() > MAX_MANIFEST_BYTES
            || signature.len() > MAX_MANIFEST_SIG_BYTES
        {
            return None;
        }
        Some((body, signature))
    }

    fn persist_validator_cache(
        &self,
        track: UpdateTrack,
        body: &[u8],
        signature: &str,
        etag: &str,
    ) -> std::io::Result<()> {
        weir_contract::write_bytes_atomic(&self.manifest_cache_path(track), body)?;
        weir_contract::write_bytes_atomic(
            &self.manifest_signature_cache_path(track),
            signature.as_bytes(),
        )?;
        weir_contract::write_bytes_atomic(&self.etag_path(track), etag.as_bytes())
    }

    fn validate_manifest_for_track(
        &self,
        track: UpdateTrack,
        body: &[u8],
        signature_text: &str,
    ) -> Result<(UpdateManifest, TrackRelease), CheckOutcome> {
        if let Err(err) = verify_manifest_bytes(body, signature_text, &self.public_key) {
            self.clear_validator_cache(track);
            self.record_status(track, "signature_rejected", &err);
            return Err(CheckOutcome::Error(CheckError::new(
                CheckErrorKind::SignatureRejected,
                err,
            )));
        }
        let manifest: UpdateManifest = match serde_json::from_slice(body) {
            Ok(manifest) => manifest,
            Err(err) => {
                self.clear_validator_cache(track);
                return Err(CheckOutcome::Error(CheckError::new(
                    CheckErrorKind::SourceRejected,
                    format!("invalid update manifest: {err}"),
                )));
            }
        };
        if manifest.schema != UPDATE_MANIFEST_SCHEMA {
            self.clear_validator_cache(track);
            return Err(CheckOutcome::Error(CheckError::new(
                CheckErrorKind::SourceRejected,
                format!("unsupported manifest schema {}", manifest.schema),
            )));
        }
        if !manifest_contract_compatible(&manifest, UPDATE_CONTRACT_VERSION) {
            self.clear_validator_cache(track);
            return Err(CheckOutcome::Error(CheckError::new(
                CheckErrorKind::SourceRejected,
                format!(
                    "release requires contract v{} (current v{})",
                    manifest.min_contract, UPDATE_CONTRACT_VERSION
                ),
            )));
        }
        let Some(release) = manifest.release_for(track).cloned() else {
            self.clear_validator_cache(track);
            return Err(CheckOutcome::Error(CheckError::new(
                CheckErrorKind::SourceRejected,
                format!("no {} release in manifest", track.as_str()),
            )));
        };
        if let Err(err) = language_gate(&release) {
            self.clear_validator_cache(track);
            self.record_status(track, "language_mismatch", &err);
            return Err(CheckOutcome::Error(CheckError::new(
                CheckErrorKind::SourceRejected,
                err,
            )));
        }
        if let Err(err) = validate_release_package(&release) {
            self.clear_validator_cache(track);
            self.record_status(track, "package_rejected", &err);
            return Err(CheckOutcome::Error(CheckError::new(
                CheckErrorKind::SourceRejected,
                err,
            )));
        }
        Ok((manifest, release))
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_verified_manifest(
        &self,
        track: UpdateTrack,
        mode: UpdateMode,
        session: &mut TransferSession<'_>,
        manual: bool,
        expected_version: Option<&str>,
        progress: &(dyn Fn(StageProgress) + Send + Sync),
        channel_switch: bool,
        manifest: &UpdateManifest,
        release: &TrackRelease,
    ) -> CheckOutcome {
        // Same-channel checks keep the strict anti-downgrade gate. An explicit
        // cross-channel switch may move to any different release, including a
        // numerically lower stable after preview, while an equal version stays
        // up to date.
        let eligible = if channel_switch {
            version_differs(&release.version, &self.current_version)
        } else {
            version_is_newer(&release.version, &self.current_version)
        };
        if !eligible {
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
        if let Some(expected) = expected_version
            && release.version != expected
        {
            let detail = "release version changed before download".to_string();
            self.record_status(track, "error", &detail);
            return CheckOutcome::Error(CheckError::new(CheckErrorKind::Other, detail));
        }
        if !manual && load_skipped_version(&self.home).as_deref() == Some(release.version.as_str())
        {
            self.record_status(track, "skipped", &release.version);
            return CheckOutcome::UpToDate {
                latest: release.version.clone(),
            };
        }
        if let Err(err) = save_pending_release(
            &self.home,
            &release.version,
            &release.lang,
            &release.notes,
            &manifest.release_notes,
        ) {
            tracing::warn!(
                target: "weir::updater",
                %err,
                "failed to cache signed release notes"
            );
        }
        match mode {
            UpdateMode::Off => CheckOutcome::Disabled,
            UpdateMode::Notify => {
                let status = if channel_switch {
                    "available_switch"
                } else {
                    "available"
                };
                self.record_status(track, status, &release.version);
                CheckOutcome::Available {
                    version: release.version.clone(),
                    channel_switch,
                }
            }
            UpdateMode::Auto => {
                match self.stage_release_package(
                    release,
                    session,
                    &manifest.release_notes,
                    progress,
                ) {
                    Ok(_) => {
                        let status = if channel_switch {
                            "ready_switch"
                        } else {
                            "ready"
                        };
                        self.record_status(track, status, &release.version);
                        CheckOutcome::Ready {
                            version: release.version.clone(),
                            channel_switch,
                        }
                    }
                    Err(err) => {
                        self.record_status(track, "error", &err);
                        CheckOutcome::Error(CheckError::new(classify_error_detail(&err), err))
                    }
                }
            }
        }
    }

    pub fn check(
        &self,
        track: UpdateTrack,
        mode: UpdateMode,
        proxy_port: Option<u16>,
    ) -> CheckOutcome {
        self.check_inner(track, mode, proxy_port, false, None, &|_| {})
    }

    /// Manual checks bypass the ignored/skipped version marker so a user can
    /// intentionally re-pull a release they previously rolled back from.
    pub fn check_manual(
        &self,
        track: UpdateTrack,
        mode: UpdateMode,
        proxy_port: Option<u16>,
    ) -> CheckOutcome {
        self.check_inner(track, mode, proxy_port, true, None, &|_| {})
    }

    /// Explicitly downloads and stages the exact version the user approved from
    /// the notification card, reporting chunk progress and verification state.
    pub fn download_update_for_version(
        &self,
        track: UpdateTrack,
        proxy_port: Option<u16>,
        expected_version: &str,
        progress: &(dyn Fn(StageProgress) + Send + Sync),
    ) -> CheckOutcome {
        self.check_inner(
            track,
            UpdateMode::Auto,
            proxy_port,
            true,
            Some(expected_version),
            progress,
        )
    }

    fn check_inner(
        &self,
        track: UpdateTrack,
        mode: UpdateMode,
        proxy_port: Option<u16>,
        manual: bool,
        expected_version: Option<&str>,
        progress: &(dyn Fn(StageProgress) + Send + Sync),
    ) -> CheckOutcome {
        if mode == UpdateMode::Off {
            return CheckOutcome::Disabled;
        }
        let channel_switch = self.is_channel_switch(track);
        let Some(feed_url) = self.feed_for(track) else {
            return CheckOutcome::Error(CheckError::new(
                CheckErrorKind::Other,
                format!("no update feed configured for {} channel", track.as_str()),
            ));
        };
        // Channel switches, manual checks and non-empty blacklists must always
        // fetch the full signed manifest: replaying a stored validator could
        // answer 304 and hide the switch, manual refresh, or blacklist check.
        let etag = if channel_switch || manual || has_blacklist(&self.home) {
            None
        } else {
            fs::read_to_string(self.etag_path(track))
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };
        let mut session = TransferSession::new(&self.home, proxy_port);
        let mut response = match http_get(
            &mut session,
            "manifest",
            feed_url,
            etag.as_deref(),
            MAX_MANIFEST_BYTES,
        ) {
            Ok(response) => response,
            Err(err) => {
                let mut error = err.into_check_error();
                error.detail = format!("feed fetch failed: {}", error.detail);
                return CheckOutcome::Error(error);
            }
        };
        if response.status == 304 {
            if has_blacklist(&self.home) {
                self.clear_validator_cache(track);
                self.record_status(
                    track,
                    "error",
                    "cached validator cannot mask a blacklisted update",
                );
                return CheckOutcome::Error(CheckError::new(
                    CheckErrorKind::SourceRejected,
                    "feed answered 304 while a version is blacklisted",
                ));
            }
            if channel_switch || manual {
                self.clear_validator_cache(track);
                self.record_status(track, "error", "unexpected 304 without a validator");
                return CheckOutcome::Error(CheckError::new(
                    CheckErrorKind::SourceRejected,
                    "feed answered 304 for a forced full manifest check",
                ));
            }
            let cached =
                self.read_cached_validator_manifest(track)
                    .and_then(|(body, signature)| {
                        self.validate_manifest_for_track(track, &body, &signature)
                            .ok()
                    });
            if let Some((manifest, release)) = cached {
                if version_is_newer(&release.version, &self.current_version) {
                    return self.finish_verified_manifest(
                        track,
                        mode,
                        &mut session,
                        manual,
                        expected_version,
                        progress,
                        channel_switch,
                        &manifest,
                        &release,
                    );
                }
                self.record_status(track, "not_modified", &self.current_version);
                return CheckOutcome::NotModified;
            }
            self.clear_validator_cache(track);
            tracing::warn!(
                target: "weir::updater",
                "cached manifest unavailable for HTTP 304; refetching full manifest"
            );
            response = match http_get(&mut session, "manifest", feed_url, None, MAX_MANIFEST_BYTES)
            {
                Ok(response) => response,
                Err(err) => {
                    let mut error = err.into_check_error();
                    error.detail = format!("feed refetch failed: {}", error.detail);
                    return CheckOutcome::Error(error);
                }
            };
            if response.status == 304 {
                return CheckOutcome::Error(CheckError::new(
                    CheckErrorKind::SourceRejected,
                    "feed repeated HTTP 304 without a conditional validator",
                ));
            }
        }
        if response.status != 200 {
            return CheckOutcome::Error(CheckError::new(
                CheckErrorKind::SourceRejected,
                format!("feed returned HTTP {}", response.status),
            ));
        }
        let signature_url = sibling_signature_url(feed_url);
        let signature_response = match http_get(
            &mut session,
            "manifest_signature",
            &signature_url,
            None,
            MAX_MANIFEST_SIG_BYTES,
        ) {
            Ok(response) => response,
            Err(err) => {
                let mut error = err.into_check_error();
                error.detail = format!("manifest signature fetch failed: {}", error.detail);
                return CheckOutcome::Error(error);
            }
        };
        if signature_response.status != 200 {
            return CheckOutcome::Error(CheckError::new(
                CheckErrorKind::SourceRejected,
                format!(
                    "manifest signature returned HTTP {}",
                    signature_response.status
                ),
            ));
        }
        let signature_text = match String::from_utf8(signature_response.body) {
            Ok(text) => text,
            Err(_) => {
                return CheckOutcome::Error(CheckError::new(
                    CheckErrorKind::SignatureRejected,
                    "manifest signature is not UTF-8",
                ));
            }
        };
        let (manifest, release) =
            match self.validate_manifest_for_track(track, &response.body, &signature_text) {
                Ok(verified) => verified,
                Err(outcome) => return outcome,
            };
        // Persist the signed manifest and validator together only after every
        // structural, contract, track, language and package check passed.
        if let Some(next_etag) = response
            .etag
            .as_deref()
            .map(str::trim)
            .filter(|etag| !etag.is_empty())
            && !has_blacklist(&self.home)
            && let Err(err) =
                self.persist_validator_cache(track, &response.body, &signature_text, next_etag)
        {
            self.clear_validator_cache(track);
            tracing::warn!(
                target: "weir::updater",
                %err,
                "failed to persist validated manifest cache"
            );
        }
        self.finish_verified_manifest(
            track,
            mode,
            &mut session,
            manual,
            expected_version,
            progress,
            channel_switch,
            &manifest,
            &release,
        )
    }

    #[cfg(test)]
    fn check_with_installer<F>(
        &self,
        track: UpdateTrack,
        mode: UpdateMode,
        proxy_port: Option<u16>,
        replace: F,
    ) -> CheckOutcome
    where
        F: FnOnce(&Path) -> Result<(), String>,
    {
        match self.check(track, mode, proxy_port) {
            CheckOutcome::Ready {
                version,
                channel_switch,
            } => {
                let staged_exe = crate::handoff::stage_dir_for(&self.home, &version)
                    .map(|dir| dir.join("payload").join("Weir.exe"))
                    .unwrap_or_default();
                if let Err(err) = replace(&staged_exe) {
                    clear_staged_update(&self.home);
                    let detail = format!("self-replace failed: {err}");
                    self.record_status(track, "error", &detail);
                    return CheckOutcome::Error(CheckError::new(
                        classify_error_detail(&detail),
                        detail,
                    ));
                }
                let Some(install_root) = self.exe.parent() else {
                    clear_staged_update(&self.home);
                    let detail = "current executable has no install root".to_string();
                    self.record_status(track, "error", &detail);
                    return CheckOutcome::Error(CheckError::new(CheckErrorKind::Other, detail));
                };
                let mut platform = HeadlessTestPlatform;
                let limits = crate::handoff::ApplyLimits {
                    lock_attempts: 4,
                    lock_backoff_ms: 1,
                    wait_parent_ms: 0,
                    supervisor_wait_ms: 0,
                };
                match crate::handoff::apply_staged_update_with_platform(
                    &self.home,
                    install_root,
                    &self.current_version,
                    &version,
                    &mut platform,
                    limits,
                ) {
                    Ok(_) => CheckOutcome::Ready {
                        version,
                        channel_switch,
                    },
                    Err(err) => {
                        self.record_status(track, "error", &err);
                        CheckOutcome::Error(CheckError::new(classify_error_detail(&err), err))
                    }
                }
            }
            other => other,
        }
    }

    fn stage_release_package(
        &self,
        release: &TrackRelease,
        session: &mut TransferSession<'_>,
        release_notes: &[ReleaseNoteSection],
        progress: &(dyn Fn(StageProgress) + Send + Sync),
    ) -> Result<StagedPackage, String> {
        language_gate(release)?;
        validate_release_package(release)?;
        let package = release
            .package
            .as_ref()
            .ok_or_else(|| "manifest release has no package payload".to_string())?;
        let expected_sha = package.sha256.trim().to_ascii_lowercase();
        if let Ok(staged) = load_staged_update(&self.home)
            && staged.version == release.version
            && staged.lang.eq_ignore_ascii_case(release.lang.trim())
            && staged.package_sha256.eq_ignore_ascii_case(&expected_sha)
        {
            verify_staged_assets(&staged, release)?;
            progress(StageProgress::Verifying);
            return Ok(staged);
        }
        let total = package.size;
        progress(StageProgress::Downloading {
            downloaded: 0,
            total,
        });
        let last_percent = std::sync::atomic::AtomicU64::new(u64::MAX);
        let on_chunk = |downloaded: u64| {
            let percent = downloaded
                .saturating_mul(100)
                .checked_div(total)
                .unwrap_or(0);
            let previous = last_percent.swap(percent, std::sync::atomic::Ordering::Relaxed);
            if previous != percent || (total > 0 && downloaded >= total) {
                progress(StageProgress::Downloading { downloaded, total });
            }
        };
        let part_path = self.package_part_path(release, &expected_sha)?;
        fs::create_dir_all(self.dir())
            .map_err(|err| format!("cannot create updater directory: {err}"))?;
        if let Ok(entries) = fs::read_dir(self.dir()) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.ends_with(".part") && entry.path() != part_path {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
        let download = download_package_to_part(
            session,
            "package",
            &package.url,
            package.size,
            &part_path,
            &on_chunk,
        );
        let bytes = match download {
            Ok(bytes) => {
                let _ = fs::remove_file(&part_path);
                bytes
            }
            Err(err) => {
                let _ = fs::remove_file(&part_path);
                return Err(format!("package download failed: {}", err.detail()));
            }
        };
        progress(StageProgress::Verifying);
        if package.size > 0 && bytes.len() as u64 != package.size {
            return Err(format!(
                "package size mismatch: expected {} bytes, got {}",
                package.size,
                bytes.len()
            ));
        }
        let actual = sha256_hex(&bytes);
        if !actual.eq_ignore_ascii_case(&expected_sha) {
            return Err("package sha256 mismatch".to_string());
        }
        let staged = stage_package_with_notes(
            &self.home,
            &release.version,
            &release.lang,
            &bytes,
            &expected_sha,
            release_notes,
        )?;
        if let Err(err) = verify_staged_assets(&staged, release) {
            clear_staged_update(&self.home);
            return Err(err);
        }
        Ok(staged)
    }

    fn package_part_path(
        &self,
        release: &TrackRelease,
        expected_sha: &str,
    ) -> Result<PathBuf, String> {
        let safe_version = crate::package::safe_version_component(&release.version)?;
        let lang: String = release
            .lang
            .trim()
            .to_ascii_lowercase()
            .chars()
            .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))
            .collect();
        let lang = if lang.is_empty() {
            "unknown".to_string()
        } else {
            lang
        };
        let digest_prefix = &expected_sha[..expected_sha.len().min(12)];
        Ok(self.dir().join(format!(
            "package-{safe_version}-{lang}-{digest_prefix}.part"
        )))
    }

    fn record_status(&self, track: UpdateTrack, status: &str, detail: &str) {
        let _ = fs::create_dir_all(self.dir());
        let payload = json!({
            "track": track.as_str(),
            "status": status,
            "detail": detail,
            "checked_at": chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        });
        let _ = weir_contract::write_bytes_atomic(
            &self.dir().join("status.json"),
            &serde_json::to_vec_pretty(&payload).unwrap_or_default(),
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

fn sibling_signature_url(feed_url: &str) -> String {
    match feed_url.split_once('?') {
        Some((base, query)) => format!("{base}.minisig?{query}"),
        None => format!("{feed_url}.minisig"),
    }
}

const MAX_REDIRECT_AUTHORITY_BYTES: usize = 255;

/// Validates and normalizes a redirect authority (host plus optional numeric
/// port). Userinfo (`@`), backslashes, whitespace, control characters and
/// malformed hosts or ports are rejected so policy checks compare the exact
/// host that a client would connect to.
fn parse_authority(authority: &str) -> Option<String> {
    if authority.is_empty()
        || authority.len() > MAX_REDIRECT_AUTHORITY_BYTES
        || authority.contains('@')
        || authority.contains('\\')
        || authority
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return None;
    }
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => {
            if port.is_empty() || !port.chars().all(|ch| ch.is_ascii_digit()) {
                return None;
            }
            let port: u16 = port.parse().ok()?;
            if port == 0 {
                return None;
            }
            (host, Some(port))
        }
        None => (authority, None),
    };
    if host.is_empty()
        || host.len() > 253
        || host.split('.').any(|label| {
            label.is_empty()
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
        })
    {
        return None;
    }
    let mut normalized = host.to_ascii_lowercase();
    if let Some(port) = port {
        normalized.push(':');
        normalized.push_str(&port.to_string());
    }
    Some(normalized)
}

fn origin_parts(url: &str) -> Option<(String, String)> {
    let (scheme, rest) = url.split_once("://")?;
    if scheme.is_empty()
        || !scheme
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '+' | '-' | '.'))
    {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = parse_authority(authority)?;
    Some((scheme.to_ascii_lowercase(), authority))
}

const GITHUB_RELEASE_HOSTS: &[&str] = &["github.com", "www.github.com"];
const GITHUB_ASSET_HOSTS: &[&str] = &[
    "release-assets.githubusercontent.com",
    "objects.githubusercontent.com",
];

fn authority_host(authority: &str) -> &str {
    authority.split(':').next().unwrap_or(authority)
}

fn trusted_github_asset_hop(current_authority: &str, next_authority: &str) -> bool {
    GITHUB_RELEASE_HOSTS.contains(&authority_host(current_authority))
        && GITHUB_ASSET_HOSTS.contains(&authority_host(next_authority))
}

fn allow_local_http(url: &str) -> bool {
    if !cfg!(any(debug_assertions, test)) {
        return false;
    }
    let Some((scheme, rest)) = url.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority
        .rsplit('@')
        .next()
        .unwrap_or(authority)
        .split(':')
        .next()
        .unwrap_or("");
    host.eq_ignore_ascii_case("127.0.0.1") || host.eq_ignore_ascii_case("localhost")
}

fn resolve_trusted_redirect(current: &str, location: &str) -> Result<String, String> {
    let location = location.trim();
    if location.is_empty()
        || location.contains('\\')
        || location
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err("invalid redirect location".to_string());
    }
    let (current_scheme, current_authority) =
        origin_parts(current).ok_or_else(|| "invalid current URL".to_string())?;
    let local_http = allow_local_http(current);
    if current_scheme != "https" && !local_http {
        return Err("only https feed URLs are allowed".to_string());
    }
    let base_scheme = if local_http { "http" } else { "https" };
    let next = if location.starts_with("https://") {
        location.to_string()
    } else if location.starts_with("http://") {
        if local_http && allow_local_http(location) {
            location.to_string()
        } else {
            return Err("refused https to http redirect".to_string());
        }
    } else if location.starts_with("//") {
        return Err("refused protocol-relative redirect".to_string());
    } else if location.starts_with('/') {
        format!("{base_scheme}://{current_authority}{location}")
    } else {
        return Err("refused relative redirect".to_string());
    };
    let (next_scheme, next_authority) =
        origin_parts(&next).ok_or_else(|| "invalid redirect URL".to_string())?;
    let allowed_scheme = if local_http {
        next_scheme == "http"
    } else {
        next_scheme == "https"
    };
    if !allowed_scheme {
        return Err("refused cross-origin or downgraded redirect".to_string());
    }
    if next_authority == current_authority
        || (!local_http && trusted_github_asset_hop(&current_authority, &next_authority))
    {
        Ok(next)
    } else {
        Err("refused cross-origin redirect".to_string())
    }
}

fn is_timeout_detail(detail: &str) -> bool {
    let lower = detail.to_ascii_lowercase();
    lower.contains("timed out")
        || lower.contains("timeout")
        || lower.contains("time out")
        || lower.contains("deadline exceeded")
        || lower.contains("10060")
        || lower.contains("wsaetimedout")
}

fn validate_release_package(release: &TrackRelease) -> Result<(), String> {
    let Some(package) = release.package.as_ref() else {
        return Err("manifest release has no package payload".to_string());
    };
    if package.url.trim().is_empty() {
        return Err("package payload URL is empty".to_string());
    }
    let digest = package.sha256.trim();
    if digest.len() != 64 || !digest.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Err("package payload digest is invalid".to_string());
    }
    if package.size > MAX_PACKAGE_BYTES as u64 {
        return Err("package payload exceeds the size limit".to_string());
    }
    Ok(())
}

fn verify_staged_asset(
    staged: &StagedPackage,
    path: &str,
    asset: &UpdateAsset,
) -> Result<(), String> {
    let Some(file) = staged.files.iter().find(|file| file.path == path) else {
        return Err("staged package is missing a manifest-declared binary".to_string());
    };
    if asset.size > 0 && file.size != asset.size {
        return Err("staged binary size does not match the signed manifest".to_string());
    }
    if !file.sha256.eq_ignore_ascii_case(asset.sha256.trim()) {
        return Err("staged binary digest does not match the signed manifest".to_string());
    }
    Ok(())
}

fn verify_staged_assets(staged: &StagedPackage, release: &TrackRelease) -> Result<(), String> {
    verify_staged_asset(staged, "Weir.exe", &release.ui)?;
    if let Some(core) = release.core.as_ref() {
        verify_staged_asset(staged, "bin/mihomo.exe", core)?;
    }
    Ok(())
}

fn classify_error_detail(detail: &str) -> CheckErrorKind {
    let lower = detail.to_ascii_lowercase();
    if lower.contains("minisign")
        || lower.contains("signature")
        || lower.contains("sha256 mismatch")
    {
        CheckErrorKind::SignatureRejected
    } else if is_timeout_detail(detail) {
        CheckErrorKind::NetworkTimeout
    } else if lower.contains("http ")
        || lower.contains("redirect")
        || lower.contains("manifest")
        || lower.contains("language mismatch")
        || lower.contains("schema")
        || lower.contains("package payload")
    {
        CheckErrorKind::SourceRejected
    } else {
        CheckErrorKind::Other
    }
}

#[derive(Debug)]
enum HttpError {
    Transport { detail: String, proxy_only: bool },
    Source(String),
}

impl HttpError {
    fn transport(detail: impl Into<String>, proxy_only: bool) -> Self {
        Self::Transport {
            detail: detail.into(),
            proxy_only,
        }
    }

    fn detail(&self) -> &str {
        match self {
            Self::Transport { detail, .. } | Self::Source(detail) => detail,
        }
    }

    fn into_check_error(self) -> CheckError {
        match self {
            Self::Source(detail) => CheckError::new(CheckErrorKind::SourceRejected, detail),
            Self::Transport { detail, proxy_only } => {
                let kind = if is_timeout_detail(&detail) {
                    CheckErrorKind::NetworkTimeout
                } else if proxy_only {
                    CheckErrorKind::ProxyUnavailable
                } else {
                    CheckErrorKind::Other
                };
                CheckError::new(kind, detail)
            }
        }
    }

    fn merge(proxy: Self, direct: Self) -> Self {
        match (proxy, direct) {
            (_, Self::Source(detail)) => Self::Source(detail),
            (
                Self::Transport {
                    detail: proxy_detail,
                    ..
                },
                Self::Transport {
                    detail: direct_detail,
                    ..
                },
            ) => {
                // Both routes already failed. This is a general transport
                // failure, never a definitive "local proxy not ready" verdict.
                let timeout = is_timeout_detail(&proxy_detail) || is_timeout_detail(&direct_detail);
                Self::Transport {
                    detail: format!(
                        "proxy request failed: {proxy_detail}; direct request failed: {direct_detail}"
                    ),
                    proxy_only: timeout,
                }
            }
            (Self::Source(detail), _) => Self::Source(detail),
        }
    }
}

#[derive(Debug)]
struct TransferSession<'a> {
    home: &'a Path,
    proxy_port: Option<u16>,
    proxy_exhausted: bool,
}

impl<'a> TransferSession<'a> {
    fn new(home: &'a Path, proxy_port: Option<u16>) -> Self {
        Self {
            home,
            proxy_port,
            proxy_exhausted: false,
        }
    }

    fn effective_proxy_port(&self) -> Option<u16> {
        if self.proxy_exhausted {
            None
        } else {
            self.proxy_port
        }
    }

    fn mark_proxy_exhausted(&mut self, phase: &str) {
        if self.proxy_port.is_some() && !self.proxy_exhausted {
            self.proxy_exhausted = true;
            self.log_route(phase, "proxy -> retry -> direct_fallback");
        }
    }

    fn log_route(&self, phase: &str, transition: &str) {
        append_route_log(self.home, phase, transition);
    }
}

fn append_route_log(home: &Path, phase: &str, transition: &str) {
    if !home.is_absolute() {
        return;
    }
    let paths = weir_contract::RuntimePaths::new(home.to_path_buf());
    let Some(parent) = paths.supervisor_log.parent() else {
        return;
    };
    if fs::create_dir_all(parent).is_err() {
        return;
    }
    let line = format!(
        "[{}] [updater] route phase={} {}\n",
        chrono::Local::now().format("%Y-%m-%d %H:%M:%S"),
        phase,
        transition
    );
    if let Ok(mut file) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&paths.supervisor_log)
    {
        let _ = file.write_all(line.as_bytes());
    }
}

fn with_route_retries<T, F>(
    session: &mut TransferSession<'_>,
    phase: &str,
    mut operation: F,
) -> Result<T, HttpError>
where
    F: FnMut(Option<u16>, bool) -> Result<T, HttpError>,
{
    let mut proxy_error = None;
    if let Some(port) = session.effective_proxy_port() {
        for attempt in 1..=TRANSFER_MAX_ATTEMPTS {
            match operation(Some(port), true) {
                Ok(value) => {
                    session.log_route(phase, "path=proxy status=ok");
                    return Ok(value);
                }
                Err(err @ HttpError::Source(_)) => return Err(err),
                Err(err) => {
                    if attempt < TRANSFER_MAX_ATTEMPTS {
                        session.log_route(
                            phase,
                            &format!(
                                "proxy -> retry attempt={}/{}",
                                attempt + 1,
                                TRANSFER_MAX_ATTEMPTS
                            ),
                        );
                        std::thread::sleep(TRANSFER_RETRY_BACKOFF[attempt - 1]);
                    } else {
                        proxy_error = Some(err);
                    }
                }
            }
        }
        session.mark_proxy_exhausted(phase);
    }
    let direct_label = if session.proxy_port.is_some() {
        "direct_fallback"
    } else {
        "direct"
    };
    for attempt in 1..=TRANSFER_MAX_ATTEMPTS {
        match operation(None, false) {
            Ok(value) => {
                session.log_route(phase, &format!("path={direct_label} status=ok"));
                return Ok(value);
            }
            Err(err @ HttpError::Source(_)) => return Err(err),
            Err(err) => {
                if attempt < TRANSFER_MAX_ATTEMPTS {
                    session.log_route(
                        phase,
                        &format!(
                            "{direct_label} -> retry attempt={}/{}",
                            attempt + 1,
                            TRANSFER_MAX_ATTEMPTS
                        ),
                    );
                    std::thread::sleep(TRANSFER_RETRY_BACKOFF[attempt - 1]);
                } else if let Some(proxy_error) = proxy_error {
                    return Err(HttpError::merge(proxy_error, err));
                } else {
                    return Err(err);
                }
            }
        }
    }
    Err(HttpError::transport("transfer retries exhausted", false))
}

struct RawHttpResponse {
    status: u16,
    etag: Option<String>,
    location: Option<String>,
    content_range: Option<String>,
    response: ureq::Response,
}

impl RawHttpResponse {
    fn new(status: u16, response: ureq::Response) -> Self {
        Self {
            status,
            etag: response.header("etag").map(str::to_string),
            location: response.header("location").map(str::to_string),
            content_range: response.header("content-range").map(str::to_string),
            response,
        }
    }
}

fn http_get(
    session: &mut TransferSession<'_>,
    phase: &str,
    url: &str,
    etag: Option<&str>,
    max_body: usize,
) -> Result<HttpResponse, HttpError> {
    let mut current = url.to_string();
    for _ in 0..5 {
        let response = with_route_retries(session, phase, |proxy_port, via_proxy| {
            let raw = open_response(proxy_port, via_proxy, &current, etag, None)?;
            read_http_response(raw, max_body, via_proxy)
        })?;
        if matches!(response.status, 301 | 302 | 303 | 307 | 308) {
            let Some(location) = response.location.as_deref() else {
                return Err(HttpError::Source(
                    "redirect response is missing Location".to_string(),
                ));
            };
            current = resolve_trusted_redirect(&current, location).map_err(HttpError::Source)?;
            continue;
        }
        return Ok(response);
    }
    Err(HttpError::Source("too many redirects".to_string()))
}

fn read_http_response(
    raw: RawHttpResponse,
    max_body: usize,
    via_proxy: bool,
) -> Result<HttpResponse, HttpError> {
    let RawHttpResponse {
        status,
        etag,
        location,
        response,
        ..
    } = raw;
    if status == 304 {
        return Ok(HttpResponse {
            status,
            body: Vec::new(),
            etag,
            location,
        });
    }
    let mut body = Vec::new();
    let mut reader = response
        .into_reader()
        .take((max_body as u64).saturating_add(1));
    reader
        .read_to_end(&mut body)
        .map_err(|err| HttpError::transport(err.to_string(), via_proxy))?;
    if body.len() > max_body {
        return Err(HttpError::Source(format!(
            "response exceeded {max_body} byte limit"
        )));
    }
    Ok(HttpResponse {
        status,
        body,
        etag,
        location,
    })
}

fn open_response(
    route_port: Option<u16>,
    via_proxy: bool,
    url: &str,
    etag: Option<&str>,
    range: Option<u64>,
) -> Result<RawHttpResponse, HttpError> {
    let https_only = !allow_local_http(url);
    let connector = tls_connector()?;
    let proxy = if via_proxy {
        let port =
            route_port.ok_or_else(|| HttpError::transport("missing local proxy port", true))?;
        let proxy = ureq::Proxy::new(format!("http://127.0.0.1:{port}"))
            .map_err(|err| HttpError::transport(err.to_string(), true))?;
        Some(proxy)
    } else {
        None
    };
    let agent = build_agent(https_only, proxy, connector);
    let mut req = agent.get(url);
    if let Some(etag) = etag {
        req = req.set("If-None-Match", etag);
    }
    if let Some(offset) = range {
        req = req.set("Range", &format!("bytes={offset}-"));
    }
    match req.call() {
        Ok(response) => {
            let status = response.status();
            Ok(RawHttpResponse::new(status, response))
        }
        Err(ureq::Error::Status(304, response)) => Ok(RawHttpResponse::new(304, response)),
        Err(ureq::Error::Status(code, _)) => Err(HttpError::Source(format!("HTTP {code}"))),
        Err(err) => Err(HttpError::transport(err.to_string(), via_proxy)),
    }
}

fn tls_connector() -> Result<Arc<ureq::native_tls::TlsConnector>, HttpError> {
    ureq::native_tls::TlsConnector::new()
        .map(Arc::new)
        .map_err(|err| HttpError::transport(format!("TLS backend unavailable: {err}"), false))
}

fn build_agent(
    https_only: bool,
    proxy: Option<ureq::Proxy>,
    connector: Arc<ureq::native_tls::TlsConnector>,
) -> ureq::Agent {
    let mut builder = ureq::AgentBuilder::new()
        .timeout_connect(HTTP_CONNECT_TIMEOUT)
        .timeout_read(HTTP_READ_IDLE_TIMEOUT)
        .timeout_write(HTTP_WRITE_TIMEOUT)
        .https_only(https_only)
        .redirects(0)
        .tls_connector(connector);
    if let Some(proxy) = proxy {
        builder = builder.proxy(proxy);
    }
    builder.build()
}

fn parse_content_range(value: &str) -> Option<(u64, u64)> {
    let rest = value.trim().strip_prefix("bytes ")?;
    let (range, total) = rest.split_once('/')?;
    let (start, end) = range.split_once('-')?;
    let start: u64 = start.trim().parse().ok()?;
    let end: u64 = end.trim().parse().ok()?;
    if end < start {
        return None;
    }
    let total = if total.trim() == "*" {
        0
    } else {
        total.trim().parse::<u64>().ok()?
    };
    Some((start, total))
}

fn download_package_to_part(
    session: &mut TransferSession<'_>,
    phase: &str,
    url: &str,
    expected_size: u64,
    part_path: &Path,
    on_chunk: &(dyn Fn(u64) + Send + Sync),
) -> Result<Vec<u8>, HttpError> {
    with_route_retries(session, phase, |proxy_port, via_proxy| {
        download_package_attempt(
            url,
            proxy_port,
            via_proxy,
            expected_size,
            part_path,
            on_chunk,
        )
    })
}

fn download_package_attempt(
    url: &str,
    route_port: Option<u16>,
    via_proxy: bool,
    expected_size: u64,
    part_path: &Path,
    on_chunk: &(dyn Fn(u64) + Send + Sync),
) -> Result<Vec<u8>, HttpError> {
    let mut current = url.to_string();
    for _ in 0..5 {
        let offset = fs::metadata(part_path).map(|meta| meta.len()).unwrap_or(0);
        let raw = open_response(
            route_port,
            via_proxy,
            &current,
            None,
            (offset > 0).then_some(offset),
        )?;
        let RawHttpResponse {
            status,
            location,
            content_range,
            response,
            ..
        } = raw;
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            let Some(location) = location.as_deref() else {
                return Err(HttpError::Source(
                    "redirect response is missing Location".to_string(),
                ));
            };
            current = resolve_trusted_redirect(&current, location).map_err(HttpError::Source)?;
            continue;
        }
        if status != 200 && status != 206 {
            return Err(HttpError::Source(format!(
                "package download returned HTTP {status}"
            )));
        }
        let append = status == 206;
        if append {
            if offset == 0 {
                return Err(HttpError::Source(
                    "unexpected HTTP 206 without a partial download".to_string(),
                ));
            }
            let Some(content_range) = content_range.as_deref() else {
                return Err(HttpError::Source(
                    "HTTP 206 response is missing Content-Range".to_string(),
                ));
            };
            let Some((start, total)) = parse_content_range(content_range) else {
                return Err(HttpError::Source(
                    "invalid Content-Range header".to_string(),
                ));
            };
            if start != offset {
                return Err(HttpError::Source(
                    "Content-Range start does not match partial download".to_string(),
                ));
            }
            if expected_size > 0 && total != 0 && total != expected_size {
                return Err(HttpError::Source(
                    "Content-Range total does not match package size".to_string(),
                ));
            }
        }
        let mut file = if append {
            OpenOptions::new().append(true).open(part_path)
        } else {
            File::create(part_path)
        }
        .map_err(|err| HttpError::Source(format!("cannot open package part file: {err}")))?;
        if !append && offset > 0 {
            on_chunk(0);
        }
        let mut reader = response.into_reader();
        let mut buffer = [0u8; 64 * 1024];
        let mut written = if append { offset } else { 0 };
        let max_allowed = if expected_size > 0 {
            expected_size
        } else {
            MAX_PACKAGE_BYTES as u64
        };
        loop {
            let read = reader
                .read(&mut buffer)
                .map_err(|err| HttpError::transport(err.to_string(), via_proxy))?;
            if read == 0 {
                break;
            }
            written = written.saturating_add(read as u64);
            if written > max_allowed {
                return Err(HttpError::Source(
                    "package download exceeded expected size".to_string(),
                ));
            }
            file.write_all(&buffer[..read]).map_err(|err| {
                HttpError::Source(format!("cannot write package part file: {err}"))
            })?;
            on_chunk(written);
        }
        file.flush()
            .map_err(|err| HttpError::Source(format!("cannot flush package part file: {err}")))?;
        if expected_size > 0 && written < expected_size {
            return Err(HttpError::transport(
                format!("package download ended early at {written} of {expected_size} bytes"),
                via_proxy,
            ));
        }
        return fs::read(part_path)
            .map_err(|err| HttpError::Source(format!("cannot read package part file: {err}")));
    }
    Err(HttpError::Source("too many redirects".to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::path::Path;
    use std::sync::{Arc, Mutex as StdMutex};

    use serde_json::Value;

    use crate::boot_guard::prev_path_for;
    use crate::test_http::{MockHttpRequest, MockHttpResponse, MockHttpServer};
    use crate::test_zip::valid_package_bytes;

    fn engine() -> UpdateEngine {
        UpdateEngine {
            home: PathBuf::from("."),
            feed_url: String::new(),
            feed_dev: None,
            feed_stable: Some("https://example.test/stable.json".into()),
            feed_nightly: Some("https://example.test/nightly.json".into()),
            current_version: "0.2.0".into(),
            current_track: None,
            public_key: String::new(),
            exe: PathBuf::from("Weir.exe"),
        }
    }

    fn fresh_home(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "weir-updater-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).expect("create temp home");
        dir
    }

    fn test_keypair() -> (minisign::KeyPair, String) {
        let pair = minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519)
            .expect("generate keypair");
        let public_key = pair.pk.to_box().expect("public key box").into_string();
        (pair, public_key)
    }

    fn sign_bytes(pair: &minisign::KeyPair, bytes: &[u8]) -> String {
        minisign::sign(
            None,
            &pair.sk,
            std::io::Cursor::new(bytes),
            None,
            Some("weir release asset"),
        )
        .expect("sign bytes")
        .into_string()
    }

    #[allow(clippy::too_many_arguments)]
    fn manifest_bytes(
        track: &str,
        version: &str,
        lang: &str,
        ui_url: &str,
        ui_bytes: &[u8],
        ui_signature: &str,
        core_url: &str,
        core_bytes: &[u8],
        core_signature: &str,
        package_url: &str,
    ) -> Vec<u8> {
        let asset = |url: &str, bytes: &[u8], signature: &str| {
            json!({
                "url": url,
                "sha256": sha256_hex(bytes),
                "size": bytes.len(),
                "signature": signature,
            })
        };
        let package_bytes = valid_package_bytes(ui_bytes, core_bytes, &[]);
        let mut channels = serde_json::Map::new();
        channels.insert(
            track.to_string(),
            json!({
                "version": version,
                "published_at": "2026-12-22T08:08:39Z",
                "notes": format!("Weir {version} ({track}, {lang})"),
                "lang": lang,
                "ui": asset(ui_url, ui_bytes, ui_signature),
                "core": asset(core_url, core_bytes, core_signature),
                "package": {
                    "url": package_url,
                    "sha256": sha256_hex(&package_bytes),
                    "size": package_bytes.len(),
                },
            }),
        );
        serde_json::to_vec(&json!({
            "schema": UPDATE_MANIFEST_SCHEMA,
            "min_contract": UPDATE_CONTRACT_VERSION,
            "core_recommended": "v1.19.35",
            "channels": Value::Object(channels),
        }))
        .expect("serialize manifest")
    }

    fn manifest_with_fields(
        version: &str,
        lang: &str,
        schema: u32,
        min_contract: u32,
        track: Option<&str>,
    ) -> Vec<u8> {
        let mut channels = serde_json::Map::new();
        if let Some(track) = track {
            channels.insert(
                track.to_string(),
                json!({
                    "version": version,
                    "published_at": "2026-12-22T08:08:39Z",
                    "notes": format!("Weir {version} ({track}, {lang})"),
                    "lang": lang,
                    "ui": {
                        "url": "https://example.test/Weir.exe",
                        "sha256": "00".repeat(32),
                        "size": 1,
                        "signature": "sig",
                    },
                    "package": {
                        "url": "https://example.test/Weir-zh-portable.zip",
                        "sha256": "11".repeat(32),
                        "size": 1,
                    },
                }),
            );
        }
        serde_json::to_vec(&json!({
            "schema": schema,
            "min_contract": min_contract,
            "core_recommended": "v1.19.35",
            "channels": Value::Object(channels),
        }))
        .expect("serialize manifest")
    }

    struct MockFeed {
        routes: Arc<StdMutex<HashMap<String, Vec<u8>>>>,
        requests: Arc<StdMutex<Vec<String>>>,
        if_none_match: Arc<StdMutex<Vec<String>>>,
        server: MockHttpServer,
    }

    impl MockFeed {
        fn start<F>(build_routes: F) -> Self
        where
            F: FnOnce(&str) -> HashMap<String, Vec<u8>>,
        {
            let routes = Arc::new(StdMutex::new(HashMap::new()));
            let requests = Arc::new(StdMutex::new(Vec::new()));
            let if_none_match = Arc::new(StdMutex::new(Vec::new()));
            let routes_for_build = Arc::clone(&routes);
            let routes_for_handler = Arc::clone(&routes);
            let requests_for_handler = Arc::clone(&requests);
            let if_none_match_for_handler = Arc::clone(&if_none_match);
            let server = MockHttpServer::start(move |base| {
                *routes_for_build.lock().unwrap() = build_routes(base);
                let routes = Arc::clone(&routes_for_handler);
                let requests = Arc::clone(&requests_for_handler);
                let if_none_match = Arc::clone(&if_none_match_for_handler);
                move |request: &MockHttpRequest| {
                    requests.lock().unwrap().push(request.path.clone());
                    if_none_match
                        .lock()
                        .unwrap()
                        .push(request.if_none_match.clone());
                    let body = match routes.lock().unwrap().get(&request.path) {
                        Some(body) => body.clone(),
                        None => return MockHttpResponse::new(404, Vec::new()),
                    };
                    let digest = sha256_hex(&body);
                    let etag = format!("\"{}\"", &digest[..24]);
                    if !request.if_none_match.is_empty() && request.if_none_match == etag {
                        return MockHttpResponse::new(304, Vec::new()).header("ETag", etag);
                    }
                    MockHttpResponse::new(200, body)
                        .header("Content-Type", "application/octet-stream")
                        .header("ETag", etag)
                }
            });
            Self {
                routes,
                requests,
                if_none_match,
                server,
            }
        }

        fn url(&self, path: &str) -> String {
            self.server.url(path)
        }

        fn set_route(&self, path: &str, body: Vec<u8>) {
            self.routes.lock().unwrap().insert(path.to_string(), body);
        }

        fn requests(&self) -> Vec<String> {
            self.requests.lock().unwrap().clone()
        }

        fn if_none_match_headers(&self) -> Vec<String> {
            self.if_none_match.lock().unwrap().clone()
        }

        fn clear_requests(&self) {
            self.requests.lock().unwrap().clear();
            self.if_none_match.lock().unwrap().clear();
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
            package: None,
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
    fn redirect_policy_allows_same_origin_and_trusted_github_asset_hops() {
        let base = "https://example.test/releases/update-manifest.json";
        assert_eq!(
            resolve_trusted_redirect(base, "https://example.test/releases/other.json").unwrap(),
            "https://example.test/releases/other.json"
        );
        assert_eq!(
            resolve_trusted_redirect(base, "/releases/other.json").unwrap(),
            "https://example.test/releases/other.json"
        );
        assert!(resolve_trusted_redirect(base, "http://example.test/x").is_err());
        assert!(resolve_trusted_redirect(base, "https://evil.test/x").is_err());
        assert!(resolve_trusted_redirect(base, "//evil.test/x").is_err());
        assert!(resolve_trusted_redirect(base, "relative/path").is_err());

        let github = "https://github.com/weir9943/weir-clash/releases/download/nightly/update-manifest-zh.json";
        let asset = "https://release-assets.githubusercontent.com/github-production-release-asset/1504070468/blob?sp=r&sig=x";
        assert_eq!(
            resolve_trusted_redirect(github, asset).unwrap(),
            asset.to_string()
        );
        assert!(
            resolve_trusted_redirect(
                github,
                "https://objects.githubusercontent.com/github-production-release-asset/x"
            )
            .is_ok()
        );
        assert!(
            resolve_trusted_redirect(
                "https://github.com.evil.test/releases/download/nightly/x.json",
                asset
            )
            .is_err()
        );
        assert!(
            resolve_trusted_redirect(
                "https://release-assets.githubusercontent.com/x",
                "https://evil.test/x"
            )
            .is_err()
        );
    }

    #[test]
    fn redirect_policy_rejects_userinfo_ports_and_malformed_authorities() {
        let base = "https://example.test/releases/update-manifest.json";
        let github = "https://github.com/weir9943/weir-clash/releases/download/nightly/update-manifest-zh.json";

        for location in [
            "https://release-assets.githubusercontent.com:443@evil.test/x",
            "https://release-assets.githubusercontent.com@evil.test/x",
            "https://github.com@evil.test/x",
            "https://user@release-assets.githubusercontent.com/x",
            "https://evil.test@release-assets.githubusercontent.com/x",
        ] {
            assert!(
                resolve_trusted_redirect(github, location).is_err(),
                "userinfo redirect must be rejected: {location}"
            );
        }
        assert!(resolve_trusted_redirect(base, "https://example.test@evil.test/x").is_err());
        assert!(resolve_trusted_redirect(base, "https://evil.test@example.test/x").is_err());

        for location in [
            "https://release-assets.githubusercontent.com:notaport/x",
            "https://release-assets.githubusercontent.com:/x",
            "https://release-assets.githubusercontent.com:99999/x",
            "https://release-assets.githubusercontent.com:0/x",
            "https://github.com:8443/x",
            "https://github.com./x",
            "https://.github.com/x",
            "https://-github.com/x",
            "https://github.com:443:444/x",
            "https:///x",
            "https://[::1]/x",
            "https://github.com\\@release-assets.githubusercontent.com/x",
            "/\\evil.test/x",
        ] {
            assert!(
                resolve_trusted_redirect(github, location).is_err(),
                "malformed or cross-origin redirect must be rejected: {location}"
            );
        }

        assert!(
            resolve_trusted_redirect(
                github,
                "https://release-assets.githubusercontent.com:443/github-production-release-asset/x"
            )
            .is_ok(),
            "default-port GitHub asset hop stays allowed"
        );
        assert!(
            resolve_trusted_redirect(
                github,
                "https://github.com/weir9943/weir-clash/releases/download/v0.2.0/Weir-zh.exe"
            )
            .is_ok(),
            "same-origin GitHub release redirect stays allowed"
        );
        let asset = "https://release-assets.githubusercontent.com/github-production-release-asset/1504070468/blob?sp=r&sig=x";
        assert_eq!(
            resolve_trusted_redirect(github, asset).unwrap(),
            asset.to_string()
        );
    }

    #[test]
    fn etag_is_persisted_only_after_full_manifest_validation() {
        let lang = weir_contract::build_info::LANG_CODE;
        let other_lang = if lang == "zh" { "en" } else { "zh" };
        let (pair, public_key) = test_keypair();
        let track = UpdateTrack::Nightly;
        let manifest_path = format!("/nightly/update-manifest-{lang}.json");
        let sig_path = format!("{manifest_path}.minisig");
        let feed = MockFeed::start(|_base| HashMap::new());
        let feed_url = feed.url(&manifest_path);

        let invalid_cases: Vec<(&str, Vec<u8>, bool)> = vec![
            (
                "schema",
                manifest_with_fields(
                    "0.3.0-preview.2",
                    lang,
                    UPDATE_MANIFEST_SCHEMA + 1,
                    UPDATE_CONTRACT_VERSION,
                    Some("nightly"),
                ),
                true,
            ),
            (
                "min_contract",
                manifest_with_fields(
                    "0.3.0-preview.2",
                    lang,
                    UPDATE_MANIFEST_SCHEMA,
                    UPDATE_CONTRACT_VERSION + 1,
                    Some("nightly"),
                ),
                true,
            ),
            (
                "track",
                manifest_with_fields(
                    "0.3.0-preview.2",
                    lang,
                    UPDATE_MANIFEST_SCHEMA,
                    UPDATE_CONTRACT_VERSION,
                    Some("stable"),
                ),
                true,
            ),
            (
                "language",
                manifest_with_fields(
                    "0.3.0-preview.2",
                    other_lang,
                    UPDATE_MANIFEST_SCHEMA,
                    UPDATE_CONTRACT_VERSION,
                    Some("nightly"),
                ),
                true,
            ),
            (
                "structure",
                br#"{"schema":1,"min_contract":1,"core_recommended":"v1.19.35","channels":{"nightly":{"version":"0.3.0-preview.2"}}}"#.to_vec(),
                true,
            ),
            (
                "signature",
                manifest_with_fields(
                    "0.3.0-preview.2",
                    lang,
                    UPDATE_MANIFEST_SCHEMA,
                    UPDATE_CONTRACT_VERSION,
                    Some("nightly"),
                ),
                false,
            ),
        ];
        for (name, manifest, sign_matches) in invalid_cases {
            let home = fresh_home(&format!("etag-{name}"));
            let engine = UpdateEngine {
                home: home.clone(),
                feed_url: String::new(),
                feed_dev: None,
                feed_stable: None,
                feed_nightly: Some(feed_url.clone()),
                current_version: "0.3.0-preview.1".into(),
                current_track: Some(UpdateTrack::Nightly),
                public_key: public_key.clone(),
                exe: PathBuf::from("Weir.exe"),
            };
            feed.set_route(&manifest_path, manifest.clone());
            let signed = if sign_matches {
                manifest.clone()
            } else {
                let mut different = manifest.clone();
                different.push(b' ');
                different
            };
            feed.set_route(&sig_path, sign_bytes(&pair, &signed).into_bytes());
            feed.clear_requests();
            let outcome = engine.check(track, UpdateMode::Notify, None);
            assert!(
                matches!(outcome, CheckOutcome::Error(_)),
                "case {name} must be rejected: {outcome:?}"
            );
            assert!(
                !engine.etag_path(track).exists(),
                "case {name} must not persist an ETag"
            );
            let _ = fs::remove_dir_all(&home);
        }

        let home = fresh_home("etag-valid");
        let engine = UpdateEngine {
            home: home.clone(),
            feed_url: String::new(),
            feed_dev: None,
            feed_stable: None,
            feed_nightly: Some(feed_url),
            current_version: "0.3.0-preview.1".into(),
            current_track: Some(UpdateTrack::Nightly),
            public_key,
            exe: PathBuf::from("Weir.exe"),
        };
        let valid = manifest_with_fields(
            "0.3.0-preview.2",
            lang,
            UPDATE_MANIFEST_SCHEMA,
            UPDATE_CONTRACT_VERSION,
            Some("nightly"),
        );
        let valid_etag = format!("\"{}\"", &sha256_hex(&valid)[..24]);
        feed.set_route(&manifest_path, valid.clone());
        feed.set_route(&sig_path, sign_bytes(&pair, &valid).into_bytes());
        feed.clear_requests();
        assert_eq!(
            engine.check(track, UpdateMode::Notify, None),
            CheckOutcome::Available {
                version: "0.3.0-preview.2".into(),
                channel_switch: false,
            }
        );
        assert!(
            feed.if_none_match_headers()
                .iter()
                .all(|value| value.is_empty()),
            "rejected responses must not leave a stale validator: {:?}",
            feed.if_none_match_headers()
        );
        assert_eq!(
            fs::read_to_string(engine.etag_path(track)).expect("valid manifest persists an ETag"),
            valid_etag
        );
        feed.clear_requests();
        assert_eq!(
            engine.check(track, UpdateMode::Notify, None),
            CheckOutcome::Available {
                version: "0.3.0-preview.2".into(),
                channel_switch: false,
            },
            "a 304 with a newer validated cached manifest must keep the update available"
        );
        assert_eq!(feed.if_none_match_headers(), vec![valid_etag.clone()]);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn manual_check_never_sends_if_none_match_and_refreshes_full_manifest() {
        let lang = weir_contract::build_info::LANG_CODE;
        let (pair, public_key) = test_keypair();
        let feed = MockFeed::start(|_| HashMap::new());
        let newer_ui = b"stable-ui-0.3.1-manual-refresh".to_vec();
        let original = b"stable-ui-0.3.0-manual-refresh".to_vec();
        let (_manifest_path, manifest) =
            publish_release(&feed, &pair, lang, "stable", "0.3.1", &newer_ui);
        let etag = mock_etag(&manifest);

        let home = fresh_home("manual-bypass-etag");
        let exe = seed_exe(&home, &original);
        let engine = engine_for(
            &feed,
            lang,
            &home,
            &exe,
            &public_key,
            "0.3.0",
            Some(UpdateTrack::Stable),
        );
        feed.clear_requests();
        assert_eq!(
            engine.check(UpdateTrack::Stable, UpdateMode::Notify, None),
            CheckOutcome::Available {
                version: "0.3.1".into(),
                channel_switch: false,
            }
        );
        assert_eq!(
            fs::read_to_string(engine.etag_path(UpdateTrack::Stable)).expect("validator persisted"),
            etag
        );

        feed.clear_requests();
        assert_eq!(
            engine.check_manual(UpdateTrack::Stable, UpdateMode::Notify, None),
            CheckOutcome::Available {
                version: "0.3.1".into(),
                channel_switch: false,
            },
            "manual check must refetch and re-verify the full signed manifest"
        );
        let headers = feed.if_none_match_headers();
        assert!(
            headers.iter().all(|value| value.is_empty()),
            "manual check must not send If-None-Match: {headers:?}"
        );
        assert!(
            feed.requests()
                .iter()
                .any(|path| path.ends_with(".minisig")),
            "manual check must fetch the manifest signature: {:?}",
            feed.requests()
        );
        assert_eq!(read_status_json(&home)["status"], "available");
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn not_modified_with_cached_newer_manifest_keeps_update_available() {
        let lang = weir_contract::build_info::LANG_CODE;
        let (pair, public_key) = test_keypair();
        let feed = MockFeed::start(|_| HashMap::new());
        let newer_ui = b"stable-ui-0.3.1-cached-304".to_vec();
        let original = b"stable-ui-0.3.0-cached-304".to_vec();
        let (_manifest_path, manifest) =
            publish_release(&feed, &pair, lang, "stable", "0.3.1", &newer_ui);
        let etag = mock_etag(&manifest);

        let home = fresh_home("cached-304-available");
        let exe = seed_exe(&home, &original);
        let engine = engine_for(
            &feed,
            lang,
            &home,
            &exe,
            &public_key,
            "0.3.0",
            Some(UpdateTrack::Stable),
        );
        feed.clear_requests();
        assert_eq!(
            engine.check(UpdateTrack::Stable, UpdateMode::Notify, None),
            CheckOutcome::Available {
                version: "0.3.1".into(),
                channel_switch: false,
            }
        );
        assert_eq!(
            fs::read_to_string(engine.etag_path(UpdateTrack::Stable)).expect("validator persisted"),
            etag
        );

        feed.clear_requests();
        assert_eq!(
            engine.check(UpdateTrack::Stable, UpdateMode::Notify, None),
            CheckOutcome::Available {
                version: "0.3.1".into(),
                channel_switch: false,
            },
            "304 must re-compare the cached signed manifest and keep UpdateAvailable"
        );
        let headers = feed.if_none_match_headers();
        assert!(
            headers.iter().any(|value| value == &etag),
            "background check should replay the persisted ETag: {headers:?}"
        );
        assert_eq!(read_status_json(&home)["status"], "available");
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn preview_manifest_discovers_higher_version_and_stable_feed_never_pulls_preview() {
        let lang = weir_contract::build_info::LANG_CODE;
        let (pair, public_key) = test_keypair();
        let preview_ui = b"preview-ui-binary-fixture-0.3.0-preview.2".to_vec();
        let stable_ui = b"stable-ui-binary-fixture-0.2.0".to_vec();
        let core = b"core-binary-fixture".to_vec();
        let preview_ui_sig = sign_bytes(&pair, &preview_ui);
        let stable_ui_sig = sign_bytes(&pair, &stable_ui);
        let core_sig = sign_bytes(&pair, &core);
        let feed = MockFeed::start(|base| {
            let mut routes = HashMap::new();
            let preview_ui_url = format!("{base}/assets/preview-ui.exe");
            let stable_ui_url = format!("{base}/assets/stable-ui.exe");
            let core_url = format!("{base}/assets/mihomo.exe");
            let package_url = format!("{base}/assets/package.zip");
            let nightly = manifest_bytes(
                "nightly",
                "0.3.0-preview.2",
                lang,
                &preview_ui_url,
                &preview_ui,
                &preview_ui_sig,
                &core_url,
                &core,
                &core_sig,
                &package_url,
            );
            let nightly_sig = sign_bytes(&pair, &nightly);
            let nightly_path = format!("/nightly/update-manifest-{lang}.json");
            routes.insert(nightly_path.clone(), nightly);
            routes.insert(format!("{nightly_path}.minisig"), nightly_sig.into_bytes());

            let stable = manifest_bytes(
                "stable",
                "0.2.0",
                lang,
                &stable_ui_url,
                &stable_ui,
                &stable_ui_sig,
                &core_url,
                &core,
                &core_sig,
                &package_url,
            );
            let stable_sig = sign_bytes(&pair, &stable);
            let stable_path = format!("/stable/update-manifest-{lang}.json");
            routes.insert(stable_path.clone(), stable);
            routes.insert(format!("{stable_path}.minisig"), stable_sig.into_bytes());
            routes.insert("/assets/preview-ui.exe".into(), preview_ui.clone());
            routes.insert("/assets/stable-ui.exe".into(), stable_ui.clone());
            routes.insert("/assets/mihomo.exe".into(), core.clone());
            routes
        });
        let nightly_feed = feed.url(&format!("/nightly/update-manifest-{lang}.json"));
        let stable_feed = feed.url(&format!("/stable/update-manifest-{lang}.json"));

        let home = fresh_home("preview-available");
        let engine = UpdateEngine {
            home: home.clone(),
            feed_url: String::new(),
            feed_dev: None,
            feed_stable: Some(stable_feed.clone()),
            feed_nightly: Some(nightly_feed.clone()),
            current_version: "0.3.0-preview.1".into(),
            current_track: Some(UpdateTrack::Nightly),
            public_key: public_key.clone(),
            exe: PathBuf::from("Weir.exe"),
        };
        feed.clear_requests();
        let outcome = engine.check(UpdateTrack::Nightly, UpdateMode::Notify, None);
        assert_eq!(
            outcome,
            CheckOutcome::Available {
                version: "0.3.0-preview.2".into(),
                channel_switch: false,
            }
        );
        let requests = feed.requests();
        assert!(
            requests
                .iter()
                .any(|path| path == &format!("/nightly/update-manifest-{lang}.json")),
            "preview channel must request the nightly manifest: {requests:?}"
        );
        assert!(
            requests.iter().any(|path| path.ends_with(".minisig")),
            "manifest signature must be fetched: {requests:?}"
        );
        assert!(
            requests.iter().all(|path| !path.starts_with("/stable/")),
            "preview check must never touch the stable feed: {requests:?}"
        );

        let home = fresh_home("preview-latest");
        let latest_engine = UpdateEngine {
            home: home.clone(),
            feed_url: String::new(),
            feed_dev: None,
            feed_stable: Some(stable_feed.clone()),
            feed_nightly: Some(nightly_feed.clone()),
            current_version: "0.3.0-preview.2".into(),
            current_track: Some(UpdateTrack::Nightly),
            public_key: public_key.clone(),
            exe: PathBuf::from("Weir.exe"),
        };
        assert_eq!(
            latest_engine.check(UpdateTrack::Nightly, UpdateMode::Notify, None),
            CheckOutcome::UpToDate {
                latest: "0.3.0-preview.2".into()
            }
        );

        let home = fresh_home("stable-isolated");
        let stable_engine = UpdateEngine {
            home: home.clone(),
            feed_url: String::new(),
            feed_dev: None,
            feed_stable: Some(stable_feed),
            feed_nightly: Some(nightly_feed),
            current_version: "0.2.0".into(),
            current_track: Some(UpdateTrack::Stable),
            public_key,
            exe: PathBuf::from("Weir.exe"),
        };
        feed.clear_requests();
        let stable_outcome = stable_engine.check(UpdateTrack::Stable, UpdateMode::Notify, None);
        assert_eq!(
            stable_outcome,
            CheckOutcome::UpToDate {
                latest: "0.2.0".into()
            }
        );
        let requests = feed.requests();
        assert!(
            requests.iter().all(|path| path.starts_with("/stable/")),
            "stable channel must never fetch preview manifests: {requests:?}"
        );
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn official_preview_2_manifest_signature_and_schema_verify() {
        const REAL_PREVIEW_2_MANIFEST_ZH: &str = r#"{
  "schema": 1,
  "min_contract": 1,
  "core_recommended": "v1.19.35",
  "channels": {
    "nightly": {
      "version": "0.3.0-preview.2",
      "published_at": "2026-12-22T08:08:39Z",
      "notes": "Weir 0.3.0-preview.2 (preview, zh)",
      "lang": "zh",
      "ui": {
        "url": "https://github.com/weir9943/weir-clash/releases/download/v0.3.0-preview.2/Weir-zh.exe",
        "sha256": "c72f8fb2287c2f70f67f4222413bb57c850bf9fb390e8d8d1452f28b37e20805",
        "size": 31676928,
        "signature": "untrusted comment: weir release asset\nRUT/9Pu9UTbUP9LtYOxg9huMOCXPkQPe25FSkiVuj2zy6sL03BhG8JQSS4kw3B74DZsmo5Rg1dFCgNBVsogid7ssZlZmJtn1+AU=\ntrusted comment: timestamp:1797926919\n9ytO+VZyyRKfjKo2SoBWmP/GSwLv9BWSTYX1DORNbrAbUJwPpS7rU5I8tuaufc70lHFvHr+7s4+UD4Tgq5FyAA==\n"
      },
      "core": {
        "url": "https://github.com/weir9943/weir-clash/releases/download/v0.3.0-preview.2/mihomo.exe",
        "sha256": "c9fd94ddd922bbf0151d046f3b3db4f4be02da9f8bfc32cf288acde0cd507f27",
        "size": 61241856,
        "signature": "untrusted comment: weir release asset\nRUT/9Pu9UTbUPyRImWR178+MGXJUGKSfVjqugYMqZN2BXU1txrO5thfLaJTqzVEADAiFzODZFSMvlO3v7vnuPAwhWR/+MLJmEQE=\ntrusted comment: timestamp:1797926919\nwJ/M2Pt1hCbkgaSL51kce4CrFGbtF/dg4JUHmAccgyedSj9YXFnHpzwoMpZzZbV+gws0KYV5T/3ljIJIAx5LBA==\n"
      }
    }
  }
}"#;
        const REAL_PREVIEW_2_SIG_ZH: &str = "untrusted comment: weir release asset\nRUT/9Pu9UTbUPz43XIOZWXdCiiO16IyLJcBYyx9d+I4MAcaK007NJ38hwmohixEXG+0kLLvNw23hubSNuJL0tR9466V3fHuW6A4=\ntrusted comment: timestamp:1797926919\nS58aNzw6RhbgfmIUD9TWIEWjhv6Tsh6WYJ5S7mOw/1FcxTHS2FxchI0yoI5nhLEA+xP/g41Cfe291FhmgALcDg==\n";
        const RELEASE_PUBKEY: &str = "untrusted comment: minisign public key\nRWT/9Pu9UTbUPxLbkzTA+S8M+I5qKbriAHEmsIaBTa4giD1thgdWhsR9";

        // The Windows release runner writes json.dumps output with CRLF, and
        // that exact byte stream is what Minisign signs.
        let official_manifest = REAL_PREVIEW_2_MANIFEST_ZH.replace('\n', "\r\n");
        verify_manifest_bytes(
            official_manifest.as_bytes(),
            REAL_PREVIEW_2_SIG_ZH,
            RELEASE_PUBKEY,
        )
        .expect("official preview.2 manifest signature must verify");
        let manifest: UpdateManifest =
            serde_json::from_str(&official_manifest).expect("parse official manifest");
        assert_eq!(manifest.schema, 1);
        assert_eq!(manifest.min_contract, 1);
        assert_eq!(manifest.core_recommended, "v1.19.35");
        let release = manifest
            .release_for(UpdateTrack::Nightly)
            .expect("nightly channel");
        assert_eq!(release.version, "0.3.0-preview.2");
        assert_eq!(release.lang, "zh");
        assert!(
            release
                .ui
                .url
                .ends_with("/releases/download/v0.3.0-preview.2/Weir-zh.exe")
        );
        assert!(manifest.release_for(UpdateTrack::Stable).is_none());
        assert!(version_is_newer("0.3.0-preview.2", "0.3.0-preview.1"));
        assert!(!version_is_newer("0.3.0-preview.2", "0.3.0-preview.2"));
        assert!(version_is_newer("0.3.0", "0.3.0-preview.2"));
    }

    #[test]
    fn native_tls_connector_initializes_for_https_updates() {
        let connector = tls_connector().expect("native TLS backend must initialize");
        let agent = build_agent(true, None, connector);
        let _ = agent;
    }

    #[test]
    fn redirect_policy_accepts_real_github_release_asset_location_format() {
        let github = "https://github.com/weir9943/weir-clash/releases/download/nightly/update-manifest-zh.json";
        let release_asset = concat!(
            "https://release-assets.githubusercontent.com/github-production-release-asset/",
            "1504070468/2c4471a2-5e82-4f16-bc52-0a27cc962d41?",
            "sp=r&sv=2024-11-04&sr=b&spr=https&se=2026-12-22T21%3A30%3A00Z&",
            "rscd=attachment%3B+filename%3Dupdate-manifest-zh.json&",
            "rsct=application%2Foctet-stream&skoid=00000000-0000-0000-0000-000000000001&",
            "sktid=00000000-0000-0000-0000-000000000002&skt=2026-12-22T20%3A30%3A00Z&",
            "ske=2026-12-22T21%3A30%3A00Z&sks=b&skv=2024-11-04&",
            "sig=AbCdEf0123456789%2Bxyz%2Fabc%3D&",
            "jwt=eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjE3OTc5ODQ2MDB9.signature-part&",
            "response-content-disposition=attachment%3B+filename%3Dupdate-manifest-zh.json&",
            "response-content-type=application%2Foctet-stream"
        );
        assert_eq!(
            resolve_trusted_redirect(github, release_asset).unwrap(),
            release_asset
        );
        let objects = "https://objects.githubusercontent.com/github-production-release-asset/1504070468/2c4471a2-5e82-4f16-bc52-0a27cc962d41?sp=r&sig=signed-token";
        assert_eq!(resolve_trusted_redirect(github, objects).unwrap(), objects);
        let first = resolve_trusted_redirect(github, release_asset).unwrap();
        let second = concat!(
            "https://release-assets.githubusercontent.com/github-production-release-asset/",
            "1504070468/2c4471a2-5e82-4f16-bc52-0a27cc962d41?sp=r&sig=second-hop"
        );
        assert_eq!(
            resolve_trusted_redirect(&first, second).unwrap(),
            second,
            "same-origin second hop after the GitHub asset redirect must stay allowed"
        );
        for rejected in [
            "https://release-assets.githubusercontent.com.evil.test/x?token=a",
            "https://objects.githubusercontent.com@evil.test/x",
            "http://release-assets.githubusercontent.com/x",
            "//release-assets.githubusercontent.com/x",
        ] {
            assert!(
                resolve_trusted_redirect(github, rejected).is_err(),
                "must reject untrusted redirect: {rejected}"
            );
        }
    }

    #[test]
    fn transport_and_validation_errors_map_to_stable_categories() {
        let timeout = HttpError::transport("Network Error: timed out reading response", true);
        assert_eq!(
            timeout.into_check_error().kind,
            CheckErrorKind::NetworkTimeout
        );
        let proxy_refused = HttpError::transport(
            "proxy request failed: Connection Failed: actively refused; direct request failed: dns failure",
            true,
        );
        assert_eq!(
            proxy_refused.into_check_error().kind,
            CheckErrorKind::ProxyUnavailable
        );
        let source = HttpError::Source("HTTP 404".to_string());
        assert_eq!(
            source.into_check_error().kind,
            CheckErrorKind::SourceRejected
        );
        assert_eq!(
            classify_error_detail("minisign manifest signature rejected: bad key"),
            CheckErrorKind::SignatureRejected
        );
        assert_eq!(
            classify_error_detail("release language mismatch: package is `zh`"),
            CheckErrorKind::SourceRejected
        );
        assert_eq!(
            classify_error_detail("feed returned HTTP 502"),
            CheckErrorKind::SourceRejected
        );
        assert_eq!(
            classify_error_detail("unexpected local failure"),
            CheckErrorKind::Other
        );
        assert_eq!(CheckErrorKind::NetworkTimeout.code(), "network_timeout");
        assert_eq!(CheckErrorKind::ProxyUnavailable.code(), "proxy_unavailable");
        assert_eq!(CheckErrorKind::SourceRejected.code(), "source_rejected");
        assert_eq!(
            CheckErrorKind::SignatureRejected.code(),
            "signature_rejected"
        );
        assert_eq!(CheckErrorKind::Other.code(), "other");
    }

    fn publish_release(
        feed: &MockFeed,
        pair: &minisign::KeyPair,
        lang: &str,
        track: &str,
        version: &str,
        ui_bytes: &[u8],
    ) -> (String, Vec<u8>) {
        let asset_base = format!("/assets/{track}/{version}");
        let ui_url = feed.url(&format!("{asset_base}/Weir-{lang}.exe"));
        let core_url = feed.url(&format!("{asset_base}/mihomo.exe"));
        let package_url = feed.url(&format!("{asset_base}/Weir-{lang}-portable.zip"));
        let core_bytes = b"core-binary-fixture".to_vec();
        let package_bytes = valid_package_bytes(ui_bytes, &core_bytes, &[]);
        let ui_sig = sign_bytes(pair, ui_bytes);
        let core_sig = sign_bytes(pair, &core_bytes);
        let manifest = manifest_bytes(
            track,
            version,
            lang,
            &ui_url,
            ui_bytes,
            &ui_sig,
            &core_url,
            &core_bytes,
            &core_sig,
            &package_url,
        );
        let manifest_path = format!("/{track}/update-manifest-{lang}.json");
        let signature = sign_bytes(pair, &manifest);
        feed.set_route(&manifest_path, manifest.clone());
        feed.set_route(&format!("{manifest_path}.minisig"), signature.into_bytes());
        feed.set_route(&format!("{asset_base}/Weir-{lang}.exe"), ui_bytes.to_vec());
        feed.set_route(&format!("{asset_base}/mihomo.exe"), core_bytes);
        feed.set_route(
            &format!("{asset_base}/Weir-{lang}-portable.zip"),
            package_bytes,
        );
        (manifest_path, manifest)
    }

    fn publish_fields_manifest(
        feed: &MockFeed,
        pair: &minisign::KeyPair,
        path: &str,
        manifest: Vec<u8>,
    ) {
        let signature = sign_bytes(pair, &manifest);
        feed.set_route(path, manifest);
        feed.set_route(&format!("{path}.minisig"), signature.into_bytes());
    }

    fn mock_etag(manifest: &[u8]) -> String {
        format!("\"{}\"", &sha256_hex(manifest)[..24])
    }

    fn seed_exe(home: &Path, bytes: &[u8]) -> PathBuf {
        let exe = home.join("Weir.exe");
        fs::write(&exe, bytes).expect("write fixture exe");
        let bin = home.join("bin");
        fs::create_dir_all(&bin).expect("create fixture bin");
        for (name, data) in [
            ("weir.exe", b"old-cli-fixture".as_slice()),
            ("mihomo.exe", b"old-core-fixture".as_slice()),
            ("weir-tun-service.exe", b"old-tun-fixture".as_slice()),
            (
                "weir-tun-service-install.exe",
                b"old-tun-install".as_slice(),
            ),
            (
                "weir-tun-service-uninstall.exe",
                b"old-tun-uninstall".as_slice(),
            ),
            ("weir-uninstall.exe", b"old-uninstaller".as_slice()),
        ] {
            fs::write(bin.join(name), data).expect("write fixture bin file");
        }
        exe
    }

    fn engine_for(
        feed: &MockFeed,
        lang: &str,
        home: &Path,
        exe: &Path,
        public_key: &str,
        current_version: &str,
        current_track: Option<UpdateTrack>,
    ) -> UpdateEngine {
        UpdateEngine {
            home: home.to_path_buf(),
            feed_url: String::new(),
            feed_dev: None,
            feed_stable: Some(feed.url(&format!("/stable/update-manifest-{lang}.json"))),
            feed_nightly: Some(feed.url(&format!("/nightly/update-manifest-{lang}.json"))),
            current_version: current_version.to_string(),
            current_track,
            public_key: public_key.to_string(),
            exe: exe.to_path_buf(),
        }
    }

    fn simulated_replace(_exe: &Path) -> impl FnOnce(&Path) -> Result<(), String> + '_ {
        move |_staged| Ok(())
    }

    fn restore_exe_replace(exe: &Path) -> impl FnOnce(&Path) -> Result<(), String> + '_ {
        move |staged| {
            fs::copy(staged, exe)
                .map(|_| ())
                .map_err(|err| err.to_string())
        }
    }

    fn read_status_json(home: &Path) -> Value {
        serde_json::from_slice(
            &fs::read(home.join("updater").join("status.json")).expect("read status.json"),
        )
        .expect("parse status.json")
    }

    fn assert_not_installed(home: &Path, exe: &Path, original_exe: &[u8]) {
        assert_eq!(fs::read(exe).expect("exe remains"), original_exe);
        assert!(
            !prev_path_for(exe).exists(),
            "rejected or blocked update must not create a .prev backup"
        );
        assert!(
            crate::boot_guard::load_state(home)
                .pending_version
                .is_none(),
            "rejected or blocked update must not record a pending version"
        );
    }

    #[test]
    fn current_track_marks_only_known_mismatches_as_switches() {
        let unknown = engine();
        assert!(!unknown.is_channel_switch(UpdateTrack::Stable));
        assert!(!unknown.is_channel_switch(UpdateTrack::Nightly));
        let stable = engine().with_current_track(UpdateTrack::Stable);
        assert!(!stable.is_channel_switch(UpdateTrack::Stable));
        assert!(stable.is_channel_switch(UpdateTrack::Nightly));
        let nightly = engine().with_current_track(UpdateTrack::Nightly);
        assert!(nightly.is_channel_switch(UpdateTrack::Stable));
        assert!(!nightly.is_channel_switch(UpdateTrack::Nightly));
    }

    #[test]
    fn same_channel_stable_allows_upgrade_and_blocks_equal_or_lower() {
        let lang = weir_contract::build_info::LANG_CODE;
        let (pair, public_key) = test_keypair();
        let feed = MockFeed::start(|_| HashMap::new());
        let stable_ui = b"stable-ui-0.3.1-fixture".to_vec();
        let original = b"stable-ui-0.3.0-fixture".to_vec();
        publish_release(&feed, &pair, lang, "stable", "0.3.1", &stable_ui);

        let home = fresh_home("stable-chain-notify");
        let exe = seed_exe(&home, &original);
        let engine = engine_for(
            &feed,
            lang,
            &home,
            &exe,
            &public_key,
            "0.3.0",
            Some(UpdateTrack::Stable),
        );
        feed.clear_requests();
        assert_eq!(
            engine.check(UpdateTrack::Stable, UpdateMode::Notify, None),
            CheckOutcome::Available {
                version: "0.3.1".into(),
                channel_switch: false,
            }
        );
        assert_not_installed(&home, &exe, &original);
        let status = read_status_json(&home);
        assert_eq!(status["track"], "stable");
        assert_eq!(status["status"], "available");
        assert_eq!(status["detail"], "0.3.1");
        assert!(
            feed.requests()
                .iter()
                .all(|path| path.starts_with("/stable/") || path.starts_with("/assets/stable/")),
            "stable check must only touch stable routes: {:?}",
            feed.requests()
        );
        let _ = fs::remove_dir_all(&home);

        let home = fresh_home("stable-chain-auto");
        let exe = seed_exe(&home, &original);
        let engine = engine_for(
            &feed,
            lang,
            &home,
            &exe,
            &public_key,
            "0.3.0",
            Some(UpdateTrack::Stable),
        );
        let outcome = engine.check_with_installer(
            UpdateTrack::Stable,
            UpdateMode::Auto,
            None,
            simulated_replace(&exe),
        );
        assert_eq!(
            outcome,
            CheckOutcome::Ready {
                version: "0.3.1".into(),
                channel_switch: false,
            }
        );
        assert_eq!(fs::read(&exe).expect("installed exe"), stable_ui);
        assert_eq!(
            fs::read(
                home.join("updater")
                    .join("rollback")
                    .join("0.3.0")
                    .join("Weir.exe")
            )
            .expect("rollback package exe"),
            original
        );
        let guard = crate::boot_guard::load_state(&home);
        assert_eq!(guard.pending_version.as_deref(), Some("0.3.1"));
        assert_eq!(guard.current_version, "0.3.0");
        assert!(guard.pending_rollback_dir.contains("0.3.0"));
        let status = read_status_json(&home);
        assert_eq!(status["track"], "stable");
        assert_eq!(status["status"], "ready");
        assert_eq!(status["detail"], "0.3.1");
        let _ = fs::remove_dir_all(&home);

        for (current, candidate) in [("0.3.1", "0.3.1"), ("0.3.0", "0.2.9"), ("0.3.1", "0.3.0")] {
            let candidate_ui = format!("stable-ui-{candidate}-fixture").into_bytes();
            publish_release(&feed, &pair, lang, "stable", candidate, &candidate_ui);
            for auto in [false, true] {
                let home = fresh_home("stable-chain-blocked");
                let exe = seed_exe(&home, &original);
                let engine = engine_for(
                    &feed,
                    lang,
                    &home,
                    &exe,
                    &public_key,
                    current,
                    Some(UpdateTrack::Stable),
                );
                let outcome = if auto {
                    engine.check_with_installer(
                        UpdateTrack::Stable,
                        UpdateMode::Auto,
                        None,
                        simulated_replace(&exe),
                    )
                } else {
                    engine.check(UpdateTrack::Stable, UpdateMode::Notify, None)
                };
                assert_eq!(
                    outcome,
                    CheckOutcome::UpToDate {
                        latest: candidate.into(),
                    },
                    "same-channel stable must reject {candidate} over {current} (auto={auto})"
                );
                assert_not_installed(&home, &exe, &original);
                let status = read_status_json(&home);
                assert_eq!(status["track"], "stable");
                assert_eq!(status["status"], "up_to_date");
                let _ = fs::remove_dir_all(&home);
            }
        }

        publish_release(&feed, &pair, lang, "stable", "0.3.1", &stable_ui);
        let home = fresh_home("stable-chain-blacklisted");
        let exe = seed_exe(&home, &original);
        let mut guard = crate::boot_guard::load_state(&home);
        guard.blacklist.push("0.3.1".into());
        crate::boot_guard::save_state(&home, &guard).expect("seed blacklist");
        let engine = engine_for(
            &feed,
            lang,
            &home,
            &exe,
            &public_key,
            "0.3.0",
            Some(UpdateTrack::Stable),
        );
        let outcome = engine.check_with_installer(
            UpdateTrack::Stable,
            UpdateMode::Auto,
            None,
            simulated_replace(&exe),
        );
        assert_eq!(
            outcome,
            CheckOutcome::UpToDate {
                latest: "0.3.1".into(),
            }
        );
        assert_not_installed(&home, &exe, &original);
        let status = read_status_json(&home);
        assert_eq!(status["track"], "stable");
        assert_eq!(status["status"], "blacklisted");
        assert_eq!(status["detail"], "0.3.1");
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn same_channel_preview_allows_upgrade_and_blocks_equal_or_reverse() {
        let lang = weir_contract::build_info::LANG_CODE;
        let (pair, public_key) = test_keypair();
        let feed = MockFeed::start(|_| HashMap::new());
        let preview_1 = b"preview-ui-0.3.0-preview.1".to_vec();
        let preview_2 = b"preview-ui-0.3.0-preview.2".to_vec();
        publish_release(&feed, &pair, lang, "nightly", "0.3.0-preview.1", &preview_1);
        publish_release(&feed, &pair, lang, "nightly", "0.3.0-preview.2", &preview_2);

        let home = fresh_home("preview-chain-notify");
        let exe = seed_exe(&home, &preview_1);
        let engine = engine_for(
            &feed,
            lang,
            &home,
            &exe,
            &public_key,
            "0.3.0-preview.1",
            Some(UpdateTrack::Nightly),
        );
        feed.clear_requests();
        assert_eq!(
            engine.check(UpdateTrack::Nightly, UpdateMode::Notify, None),
            CheckOutcome::Available {
                version: "0.3.0-preview.2".into(),
                channel_switch: false,
            }
        );
        assert_not_installed(&home, &exe, &preview_1);
        let status = read_status_json(&home);
        assert_eq!(status["track"], "nightly");
        assert_eq!(status["status"], "available");
        assert_eq!(status["detail"], "0.3.0-preview.2");
        assert!(
            feed.requests()
                .iter()
                .all(|path| path.starts_with("/nightly/") || path.starts_with("/assets/nightly/")),
            "preview check must only touch nightly routes: {:?}",
            feed.requests()
        );
        let _ = fs::remove_dir_all(&home);

        let home = fresh_home("preview-chain-auto");
        let exe = seed_exe(&home, &preview_1);
        let engine = engine_for(
            &feed,
            lang,
            &home,
            &exe,
            &public_key,
            "0.3.0-preview.1",
            Some(UpdateTrack::Nightly),
        );
        let outcome = engine.check_with_installer(
            UpdateTrack::Nightly,
            UpdateMode::Auto,
            None,
            simulated_replace(&exe),
        );
        assert_eq!(
            outcome,
            CheckOutcome::Ready {
                version: "0.3.0-preview.2".into(),
                channel_switch: false,
            }
        );
        assert_eq!(fs::read(&exe).expect("installed preview exe"), preview_2);
        assert_eq!(
            fs::read(
                home.join("updater")
                    .join("rollback")
                    .join("0.3.0-preview.1")
                    .join("Weir.exe")
            )
            .expect("rollback package exe"),
            preview_1
        );
        let guard = crate::boot_guard::load_state(&home);
        assert_eq!(guard.pending_version.as_deref(), Some("0.3.0-preview.2"));
        assert_eq!(guard.current_version, "0.3.0-preview.1");
        let status = read_status_json(&home);
        assert_eq!(status["track"], "nightly");
        assert_eq!(status["status"], "ready");
        assert_eq!(status["detail"], "0.3.0-preview.2");
        let _ = fs::remove_dir_all(&home);

        for (current, candidate) in [
            ("0.3.0-preview.2", "0.3.0-preview.2"),
            ("0.3.0-preview.2", "0.3.0-preview.1"),
        ] {
            if candidate == "0.3.0-preview.1" {
                publish_release(&feed, &pair, lang, "nightly", "0.3.0-preview.1", &preview_1);
            } else {
                publish_release(&feed, &pair, lang, "nightly", "0.3.0-preview.2", &preview_2);
            }
            for auto in [false, true] {
                let home = fresh_home("preview-chain-blocked");
                let exe = seed_exe(&home, &preview_1);
                let engine = engine_for(
                    &feed,
                    lang,
                    &home,
                    &exe,
                    &public_key,
                    current,
                    Some(UpdateTrack::Nightly),
                );
                let outcome = if auto {
                    engine.check_with_installer(
                        UpdateTrack::Nightly,
                        UpdateMode::Auto,
                        None,
                        simulated_replace(&exe),
                    )
                } else {
                    engine.check(UpdateTrack::Nightly, UpdateMode::Notify, None)
                };
                assert_eq!(
                    outcome,
                    CheckOutcome::UpToDate {
                        latest: candidate.into(),
                    },
                    "same-channel preview must reject {candidate} over {current} (auto={auto})"
                );
                assert_not_installed(&home, &exe, &preview_1);
                let status = read_status_json(&home);
                assert_eq!(status["track"], "nightly");
                assert_eq!(status["status"], "up_to_date");
                let _ = fs::remove_dir_all(&home);
            }
        }
    }

    #[test]
    fn stable_to_preview_switch_marks_switch_and_same_channel_stays_blocked() {
        let lang = weir_contract::build_info::LANG_CODE;
        let (pair, public_key) = test_keypair();
        let feed = MockFeed::start(|_| HashMap::new());
        let preview_ui = b"preview-ui-0.3.1-preview.2".to_vec();
        let older_preview_ui = b"preview-ui-0.3.1-preview.1".to_vec();
        let decoy_stable_ui = b"stable-ui-9.9.9".to_vec();
        publish_release(
            &feed,
            &pair,
            lang,
            "nightly",
            "0.3.1-preview.2",
            &preview_ui,
        );
        publish_release(
            &feed,
            &pair,
            lang,
            "nightly",
            "0.3.1-preview.1",
            &older_preview_ui,
        );
        publish_release(&feed, &pair, lang, "stable", "9.9.9", &decoy_stable_ui);
        let original = b"stable-ui-0.3.1".to_vec();

        // Explicit switch from a stable 0.3.1 build to preview 0.3.1-preview.2,
        // which is numerically lower than the running stable core.
        publish_release(
            &feed,
            &pair,
            lang,
            "nightly",
            "0.3.1-preview.2",
            &preview_ui,
        );
        let home = fresh_home("switch-stable-notify");
        let exe = seed_exe(&home, &original);
        let engine = engine_for(
            &feed,
            lang,
            &home,
            &exe,
            &public_key,
            "0.3.1",
            Some(UpdateTrack::Stable),
        );
        feed.clear_requests();
        assert_eq!(
            engine.check(UpdateTrack::Nightly, UpdateMode::Notify, None),
            CheckOutcome::Available {
                version: "0.3.1-preview.2".into(),
                channel_switch: true,
            }
        );
        assert_not_installed(&home, &exe, &original);
        let status = read_status_json(&home);
        assert_eq!(status["track"], "nightly");
        assert_eq!(status["status"], "available_switch");
        assert_eq!(status["detail"], "0.3.1-preview.2");
        let requests = feed.requests();
        assert!(
            requests
                .iter()
                .any(|path| path == &format!("/nightly/update-manifest-{lang}.json")),
            "switch must fetch the nightly manifest: {requests:?}"
        );
        assert!(
            requests
                .iter()
                .all(|path| !path.starts_with("/stable/") && !path.starts_with("/assets/stable/")),
            "switch to preview must never touch the stable feed: {requests:?}"
        );
        let _ = fs::remove_dir_all(&home);

        // Explicit switch to a numerically newer preview version installs in Auto.
        publish_release(
            &feed,
            &pair,
            lang,
            "nightly",
            "0.3.1-preview.1",
            &older_preview_ui,
        );
        let home = fresh_home("switch-stable-auto");
        let exe = seed_exe(&home, &original);
        let engine = engine_for(
            &feed,
            lang,
            &home,
            &exe,
            &public_key,
            "0.3.0",
            Some(UpdateTrack::Stable),
        );
        let outcome = engine.check_with_installer(
            UpdateTrack::Nightly,
            UpdateMode::Auto,
            None,
            simulated_replace(&exe),
        );
        assert_eq!(
            outcome,
            CheckOutcome::Ready {
                version: "0.3.1-preview.1".into(),
                channel_switch: true,
            }
        );
        assert_eq!(
            fs::read(&exe).expect("installed preview exe"),
            older_preview_ui
        );
        assert_eq!(
            fs::read(
                home.join("updater")
                    .join("rollback")
                    .join("0.3.0")
                    .join("Weir.exe")
            )
            .expect("rollback package exe"),
            original
        );
        let guard = crate::boot_guard::load_state(&home);
        assert_eq!(guard.pending_version.as_deref(), Some("0.3.1-preview.1"));
        assert_eq!(guard.current_version, "0.3.0");
        let status = read_status_json(&home);
        assert_eq!(status["track"], "nightly");
        assert_eq!(status["status"], "ready_switch");
        assert_eq!(status["detail"], "0.3.1-preview.1");
        let _ = fs::remove_dir_all(&home);

        // Without a channel mismatch the same preview target stays blocked.
        publish_release(
            &feed,
            &pair,
            lang,
            "nightly",
            "0.3.1-preview.2",
            &preview_ui,
        );
        for current_track in [Some(UpdateTrack::Nightly), None] {
            for auto in [false, true] {
                let home = fresh_home("switch-stable-no-mismatch");
                let exe = seed_exe(&home, &original);
                let engine = engine_for(
                    &feed,
                    lang,
                    &home,
                    &exe,
                    &public_key,
                    "0.3.1",
                    current_track,
                );
                let outcome = if auto {
                    engine.check_with_installer(
                        UpdateTrack::Nightly,
                        UpdateMode::Auto,
                        None,
                        simulated_replace(&exe),
                    )
                } else {
                    engine.check(UpdateTrack::Nightly, UpdateMode::Notify, None)
                };
                assert_eq!(
                    outcome,
                    CheckOutcome::UpToDate {
                        latest: "0.3.1-preview.2".into(),
                    },
                    "same or unknown channel must not adopt preview over stable (auto={auto})"
                );
                assert_not_installed(&home, &exe, &original);
                let status = read_status_json(&home);
                assert_eq!(status["track"], "nightly");
                assert_eq!(status["status"], "up_to_date");
                let _ = fs::remove_dir_all(&home);
            }
        }
    }

    #[test]
    fn preview_to_stable_switch_allows_lower_stable_and_keeps_all_validation_gates() {
        let lang = weir_contract::build_info::LANG_CODE;
        let other_lang = if lang == "zh" { "en" } else { "zh" };
        let (pair, public_key) = test_keypair();
        let feed = MockFeed::start(|_| HashMap::new());
        let stable_ui = b"stable-ui-0.3.1-fixture".to_vec();
        let (stable_path, stable_manifest) =
            publish_release(&feed, &pair, lang, "stable", "0.3.1", &stable_ui);
        let original = b"preview-ui-0.4.0-preview.1".to_vec();

        let home = fresh_home("switch-preview-notify");
        let exe = seed_exe(&home, &original);
        let engine = engine_for(
            &feed,
            lang,
            &home,
            &exe,
            &public_key,
            "0.4.0-preview.1",
            Some(UpdateTrack::Nightly),
        );
        feed.clear_requests();
        assert_eq!(
            engine.check(UpdateTrack::Stable, UpdateMode::Notify, None),
            CheckOutcome::Available {
                version: "0.3.1".into(),
                channel_switch: true,
            }
        );
        assert_not_installed(&home, &exe, &original);
        let status = read_status_json(&home);
        assert_eq!(status["track"], "stable");
        assert_eq!(status["status"], "available_switch");
        assert_eq!(status["detail"], "0.3.1");
        let requests = feed.requests();
        assert!(
            requests.iter().any(|path| path == &stable_path),
            "switch must fetch the stable manifest: {requests:?}"
        );
        assert!(
            requests
                .iter()
                .all(|path| !path.starts_with("/nightly/") && !path.starts_with("/assets/nightly/")),
            "switch to stable must never touch the nightly feed: {requests:?}"
        );
        let _ = fs::remove_dir_all(&home);

        // preview 0.3.1-preview.2 -> stable 0.3.1: Auto installs and records
        // the target track and switch status.
        let home = fresh_home("switch-preview-auto");
        let exe = seed_exe(&home, &original);
        let engine = engine_for(
            &feed,
            lang,
            &home,
            &exe,
            &public_key,
            "0.3.1-preview.2",
            Some(UpdateTrack::Nightly),
        );
        let outcome = engine.check_with_installer(
            UpdateTrack::Stable,
            UpdateMode::Auto,
            None,
            simulated_replace(&exe),
        );
        assert_eq!(
            outcome,
            CheckOutcome::Ready {
                version: "0.3.1".into(),
                channel_switch: true,
            }
        );
        assert_eq!(fs::read(&exe).expect("installed stable exe"), stable_ui);
        assert_eq!(
            fs::read(
                home.join("updater")
                    .join("rollback")
                    .join("0.3.1-preview.2")
                    .join("Weir.exe")
            )
            .expect("rollback package exe"),
            original
        );
        let guard = crate::boot_guard::load_state(&home);
        assert_eq!(guard.pending_version.as_deref(), Some("0.3.1"));
        assert_eq!(guard.current_version, "0.3.1-preview.2");
        let status = read_status_json(&home);
        assert_eq!(status["track"], "stable");
        assert_eq!(status["status"], "ready_switch");
        assert_eq!(status["detail"], "0.3.1");
        let _ = fs::remove_dir_all(&home);

        // Equal version strings stay up to date even across channels.
        for auto in [false, true] {
            let home = fresh_home("switch-preview-equal");
            let exe = seed_exe(&home, &original);
            let engine = engine_for(
                &feed,
                lang,
                &home,
                &exe,
                &public_key,
                "0.3.1",
                Some(UpdateTrack::Nightly),
            );
            let outcome = if auto {
                engine.check_with_installer(
                    UpdateTrack::Stable,
                    UpdateMode::Auto,
                    None,
                    simulated_replace(&exe),
                )
            } else {
                engine.check(UpdateTrack::Stable, UpdateMode::Notify, None)
            };
            assert_eq!(
                outcome,
                CheckOutcome::UpToDate {
                    latest: "0.3.1".into(),
                }
            );
            assert_not_installed(&home, &exe, &original);
            let status = read_status_json(&home);
            assert_eq!(status["track"], "stable");
            assert_eq!(status["status"], "up_to_date");
            let _ = fs::remove_dir_all(&home);
        }

        // An unknown running channel keeps the strict same-channel gate.
        let home = fresh_home("switch-preview-unknown");
        let exe = seed_exe(&home, &original);
        let engine = engine_for(
            &feed,
            lang,
            &home,
            &exe,
            &public_key,
            "0.4.0-preview.1",
            None,
        );
        assert_eq!(
            engine.check(UpdateTrack::Stable, UpdateMode::Notify, None),
            CheckOutcome::UpToDate {
                latest: "0.3.1".into(),
            }
        );
        assert_not_installed(&home, &exe, &original);
        let _ = fs::remove_dir_all(&home);

        // A tampered manifest signature must still reject the switch.
        let home = fresh_home("switch-preview-tampered-sig");
        let exe = seed_exe(&home, &original);
        let mut tampered = stable_manifest;
        tampered.push(b' ');
        feed.set_route(
            &format!("{stable_path}.minisig"),
            sign_bytes(&pair, &tampered).into_bytes(),
        );
        let engine = engine_for(
            &feed,
            lang,
            &home,
            &exe,
            &public_key,
            "0.4.0-preview.1",
            Some(UpdateTrack::Nightly),
        );
        match engine.check_with_installer(
            UpdateTrack::Stable,
            UpdateMode::Auto,
            None,
            simulated_replace(&exe),
        ) {
            CheckOutcome::Error(err) => {
                assert_eq!(err.kind, CheckErrorKind::SignatureRejected, "{err:?}");
                assert!(err.detail.contains("signature"), "{err:?}");
            }
            other => panic!("tampered switch manifest must be rejected: {other:?}"),
        }
        assert_not_installed(&home, &exe, &original);
        assert!(!engine.etag_path(UpdateTrack::Stable).exists());
        assert_eq!(read_status_json(&home)["status"], "signature_rejected");
        let _ = fs::remove_dir_all(&home);

        let rejection_cases: Vec<(&str, Vec<u8>, CheckErrorKind, &str)> = vec![
            (
                "min_contract",
                manifest_with_fields(
                    "0.3.1",
                    lang,
                    UPDATE_MANIFEST_SCHEMA,
                    UPDATE_CONTRACT_VERSION + 1,
                    Some("stable"),
                ),
                CheckErrorKind::SourceRejected,
                "contract",
            ),
            (
                "language",
                manifest_with_fields(
                    "0.3.1",
                    other_lang,
                    UPDATE_MANIFEST_SCHEMA,
                    UPDATE_CONTRACT_VERSION,
                    Some("stable"),
                ),
                CheckErrorKind::SourceRejected,
                "language mismatch",
            ),
            (
                "missing_stable",
                manifest_with_fields(
                    "0.3.1",
                    lang,
                    UPDATE_MANIFEST_SCHEMA,
                    UPDATE_CONTRACT_VERSION,
                    Some("nightly"),
                ),
                CheckErrorKind::SourceRejected,
                "no stable release in manifest",
            ),
        ];
        for (name, manifest, expected_kind, expected_detail) in rejection_cases {
            publish_fields_manifest(&feed, &pair, &stable_path, manifest);
            let home = fresh_home(&format!("switch-preview-reject-{name}"));
            let exe = seed_exe(&home, &original);
            let engine = engine_for(
                &feed,
                lang,
                &home,
                &exe,
                &public_key,
                "0.4.0-preview.1",
                Some(UpdateTrack::Nightly),
            );
            match engine.check_with_installer(
                UpdateTrack::Stable,
                UpdateMode::Auto,
                None,
                simulated_replace(&exe),
            ) {
                CheckOutcome::Error(err) => {
                    assert_eq!(err.kind, expected_kind, "case {name}: {err:?}");
                    assert!(err.detail.contains(expected_detail), "case {name}: {err:?}");
                }
                other => panic!("case {name} must be rejected: {other:?}"),
            }
            assert_not_installed(&home, &exe, &original);
            assert!(
                !engine.etag_path(UpdateTrack::Stable).exists(),
                "case {name} must not persist an ETag"
            );
            let _ = fs::remove_dir_all(&home);
        }

        // A blacklisted target version stays blocked even for an explicit switch.
        publish_release(&feed, &pair, lang, "stable", "0.3.1", &stable_ui);
        let home = fresh_home("switch-preview-blacklisted");
        let exe = seed_exe(&home, &original);
        let mut guard = crate::boot_guard::load_state(&home);
        guard.blacklist.push("0.3.1".into());
        crate::boot_guard::save_state(&home, &guard).expect("seed blacklist");
        let engine = engine_for(
            &feed,
            lang,
            &home,
            &exe,
            &public_key,
            "0.4.0-preview.1",
            Some(UpdateTrack::Nightly),
        );
        let outcome = engine.check_with_installer(
            UpdateTrack::Stable,
            UpdateMode::Auto,
            None,
            simulated_replace(&exe),
        );
        assert_eq!(
            outcome,
            CheckOutcome::UpToDate {
                latest: "0.3.1".into(),
            }
        );
        assert_not_installed(&home, &exe, &original);
        let status = read_status_json(&home);
        assert_eq!(status["track"], "stable");
        assert_eq!(status["status"], "blacklisted");
        assert_eq!(status["detail"], "0.3.1");
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn channel_switch_bypasses_stale_etag_while_same_channel_keeps_304() {
        let lang = weir_contract::build_info::LANG_CODE;
        let (pair, public_key) = test_keypair();
        let feed = MockFeed::start(|_| HashMap::new());
        let stable_ui = b"stable-ui-0.3.1-etag".to_vec();
        let preview_ui = b"preview-ui-0.3.1-preview.2-etag".to_vec();
        publish_release(&feed, &pair, lang, "stable", "0.3.1", &stable_ui);
        publish_release(
            &feed,
            &pair,
            lang,
            "nightly",
            "0.3.1-preview.2",
            &preview_ui,
        );
        let stable_manifest = feed
            .routes
            .lock()
            .unwrap()
            .get(&format!("/stable/update-manifest-{lang}.json"))
            .cloned()
            .expect("stable manifest route");
        let nightly_manifest = feed
            .routes
            .lock()
            .unwrap()
            .get(&format!("/nightly/update-manifest-{lang}.json"))
            .cloned()
            .expect("nightly manifest route");
        let stable_etag = mock_etag(&stable_manifest);
        let nightly_etag = mock_etag(&nightly_manifest);

        // Same-channel stable check persists the stable validator.
        let home = fresh_home("etag-switch-stable");
        let original = b"stable-ui-0.3.1".to_vec();
        let exe = seed_exe(&home, &original);
        let stable_engine = engine_for(
            &feed,
            lang,
            &home,
            &exe,
            &public_key,
            "0.3.1",
            Some(UpdateTrack::Stable),
        );
        feed.clear_requests();
        assert_eq!(
            stable_engine.check(UpdateTrack::Stable, UpdateMode::Notify, None),
            CheckOutcome::UpToDate {
                latest: "0.3.1".into(),
            }
        );
        assert_eq!(
            fs::read_to_string(stable_engine.etag_path(UpdateTrack::Stable))
                .expect("stable ETag persisted"),
            stable_etag
        );

        // A repeated same-channel check replays the ETag and keeps 304 behavior.
        feed.clear_requests();
        assert_eq!(
            stable_engine.check(UpdateTrack::Stable, UpdateMode::Notify, None),
            CheckOutcome::NotModified
        );
        assert_eq!(feed.if_none_match_headers(), vec![stable_etag.clone()]);
        assert_eq!(read_status_json(&home)["status"], "not_modified");

        // Even with a matching stored nightly validator, an explicit stable ->
        // preview switch must not send it: 304 would otherwise hide the switch.
        fs::create_dir_all(home.join("updater")).expect("create updater dir");
        fs::write(stable_engine.etag_path(UpdateTrack::Nightly), &nightly_etag)
            .expect("seed stale nightly ETag");
        feed.clear_requests();
        assert_eq!(
            stable_engine.check(UpdateTrack::Nightly, UpdateMode::Notify, None),
            CheckOutcome::Available {
                version: "0.3.1-preview.2".into(),
                channel_switch: true,
            }
        );
        let headers = feed.if_none_match_headers();
        assert!(
            headers.iter().all(|value| value.is_empty()),
            "channel switch must not replay stored validators: {headers:?}"
        );
        let status = read_status_json(&home);
        assert_eq!(status["track"], "nightly");
        assert_eq!(status["status"], "available_switch");

        // The switch check still persists the new ETag after full validation.
        fs::remove_file(stable_engine.etag_path(UpdateTrack::Nightly)).expect("remove seeded ETag");
        feed.clear_requests();
        assert_eq!(
            stable_engine.check(UpdateTrack::Nightly, UpdateMode::Notify, None),
            CheckOutcome::Available {
                version: "0.3.1-preview.2".into(),
                channel_switch: true,
            }
        );
        assert_eq!(
            fs::read_to_string(stable_engine.etag_path(UpdateTrack::Nightly))
                .expect("nightly ETag persisted after switch"),
            nightly_etag
        );
        let _ = fs::remove_dir_all(&home);

        // A stored stable validator must not mask an explicit preview -> stable switch.
        let home = fresh_home("etag-switch-preview");
        let preview_exe = b"preview-ui-0.4.0-preview.1".to_vec();
        let exe = seed_exe(&home, &preview_exe);
        let preview_engine = engine_for(
            &feed,
            lang,
            &home,
            &exe,
            &public_key,
            "0.4.0-preview.1",
            Some(UpdateTrack::Nightly),
        );
        fs::create_dir_all(home.join("updater")).expect("create updater dir");
        fs::write(preview_engine.etag_path(UpdateTrack::Stable), &stable_etag)
            .expect("seed stale stable ETag");
        feed.clear_requests();
        assert_eq!(
            preview_engine.check(UpdateTrack::Stable, UpdateMode::Notify, None),
            CheckOutcome::Available {
                version: "0.3.1".into(),
                channel_switch: true,
            }
        );
        let headers = feed.if_none_match_headers();
        assert!(
            headers.iter().all(|value| value.is_empty()),
            "preview -> stable switch must not replay stored validators: {headers:?}"
        );
        assert_eq!(
            fs::read_to_string(preview_engine.etag_path(UpdateTrack::Stable))
                .expect("stable ETag persisted after switch"),
            stable_etag
        );

        // Once the stable build runs, same-channel checks reuse the persisted
        // validator and return 304 again.
        let installed_stable = engine_for(
            &feed,
            lang,
            &home,
            &exe,
            &public_key,
            "0.3.1",
            Some(UpdateTrack::Stable),
        );
        feed.clear_requests();
        assert_eq!(
            installed_stable.check(UpdateTrack::Stable, UpdateMode::Notify, None),
            CheckOutcome::NotModified
        );
        assert_eq!(feed.if_none_match_headers(), vec![stable_etag.clone()]);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn rollback_blocks_next_auto_check_by_blacklist_even_with_stale_etag() {
        let lang = weir_contract::build_info::LANG_CODE;
        let (pair, public_key) = test_keypair();
        let feed = MockFeed::start(|_| HashMap::new());
        let original = b"stable-ui-0.3.0-original".to_vec();
        let bad_ui = b"stable-ui-0.3.1-bad".to_vec();
        publish_release(&feed, &pair, lang, "stable", "0.3.1", &bad_ui);

        let home = fresh_home("rollback-blacklist");
        let exe = seed_exe(&home, &original);
        let engine = engine_for(
            &feed,
            lang,
            &home,
            &exe,
            &public_key,
            "0.3.0",
            Some(UpdateTrack::Stable),
        );
        let outcome = engine.check_with_installer(
            UpdateTrack::Stable,
            UpdateMode::Auto,
            None,
            simulated_replace(&exe),
        );
        assert_eq!(
            outcome,
            CheckOutcome::Ready {
                version: "0.3.1".into(),
                channel_switch: false,
            }
        );
        assert_eq!(fs::read(&exe).expect("installed bad exe"), bad_ui);
        assert_eq!(
            fs::read(
                home.join("updater")
                    .join("rollback")
                    .join("0.3.0")
                    .join("Weir.exe")
            )
            .expect("rollback package exe"),
            original
        );
        assert!(engine.etag_path(UpdateTrack::Stable).exists());

        let first = crate::boot_guard::startup_check_with_replacer(&home, &exe, "0.3.1", |_| {
            Err("replacement must not run".to_string())
        });
        assert_eq!(
            first,
            crate::boot_guard::StartupOutcome::PendingAttempt { attempt: 0 }
        );
        let second = crate::boot_guard::startup_check_with_replacer(&home, &exe, "0.3.1", |_| {
            Err("replacement must not run".to_string())
        });
        assert_eq!(
            second,
            crate::boot_guard::StartupOutcome::PendingAttempt { attempt: 1 }
        );
        let rolled_back = crate::boot_guard::startup_check_with_replacer(
            &home,
            &exe,
            "0.3.1",
            restore_exe_replace(&exe),
        );
        assert!(
            matches!(
                rolled_back,
                crate::boot_guard::StartupOutcome::RolledBack(_)
            ),
            "third launch must roll back the bad version: {rolled_back:?}"
        );
        assert_eq!(fs::read(&exe).expect("restored exe"), original);
        assert!(
            !engine.etag_path(UpdateTrack::Stable).exists(),
            "rollback must remove cached validators"
        );
        let guard = crate::boot_guard::load_state(&home);
        assert!(guard.blacklist.iter().any(|entry| entry == "0.3.1"));
        assert!(guard.pending_version.is_none());

        feed.clear_requests();
        let blocked = engine.check_with_installer(
            UpdateTrack::Stable,
            UpdateMode::Auto,
            None,
            simulated_replace(&exe),
        );
        assert_eq!(
            blocked,
            CheckOutcome::UpToDate {
                latest: "0.3.1".into(),
            }
        );
        assert_eq!(read_status_json(&home)["status"], "blacklisted");
        assert!(
            feed.requests()
                .iter()
                .all(|path| !path.starts_with("/assets/")),
            "blacklisted version must not be downloaded again: {:?}",
            feed.requests()
        );
        assert_eq!(fs::read(&exe).expect("exe stays restored"), original);

        let manifest = feed
            .routes
            .lock()
            .unwrap()
            .get(&format!("/stable/update-manifest-{lang}.json"))
            .cloned()
            .expect("stable manifest route");
        let stale_etag = mock_etag(&manifest);
        fs::create_dir_all(home.join("updater")).expect("create updater dir");
        fs::write(engine.etag_path(UpdateTrack::Stable), &stale_etag).expect("seed stale ETag");
        feed.clear_requests();
        let blocked_with_etag = engine.check_with_installer(
            UpdateTrack::Stable,
            UpdateMode::Auto,
            None,
            simulated_replace(&exe),
        );
        assert_eq!(
            blocked_with_etag,
            CheckOutcome::UpToDate {
                latest: "0.3.1".into(),
            },
            "a stale validator returning 304 must not mask the blacklist"
        );
        let headers = feed.if_none_match_headers();
        assert!(
            headers.iter().all(|value| value.is_empty()),
            "blacklisted updates must not replay cached validators: {headers:?}"
        );
        assert_eq!(read_status_json(&home)["status"], "blacklisted");
        assert!(
            feed.requests()
                .iter()
                .all(|path| !path.starts_with("/assets/")),
            "stale ETag variant must not download assets: {:?}",
            feed.requests()
        );
        assert_eq!(fs::read(&exe).expect("exe stays restored"), original);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn failed_replace_clears_pending_update_fields() {
        let lang = weir_contract::build_info::LANG_CODE;
        let (pair, public_key) = test_keypair();
        let feed = MockFeed::start(|_| HashMap::new());
        let original = b"stable-ui-0.3.0-original".to_vec();
        let candidate_ui = b"stable-ui-0.3.1-candidate".to_vec();
        publish_release(&feed, &pair, lang, "stable", "0.3.1", &candidate_ui);

        let home = fresh_home("replace-failure");
        let exe = seed_exe(&home, &original);
        let engine = engine_for(
            &feed,
            lang,
            &home,
            &exe,
            &public_key,
            "0.3.0",
            Some(UpdateTrack::Stable),
        );
        let outcome =
            engine.check_with_installer(UpdateTrack::Stable, UpdateMode::Auto, None, |_staged| {
                Err("simulated replace failure".to_string())
            });
        assert!(matches!(outcome, CheckOutcome::Error(_)));
        assert_eq!(fs::read(&exe).expect("exe remains"), original);
        let guard = crate::boot_guard::load_state(&home);
        assert!(guard.pending_version.is_none());
        assert!(guard.pending_lang.is_empty());
        assert!(guard.pending_from_version.is_empty());
        assert!(guard.pending_prev_sha256.is_empty());
        assert!(guard.pending_rollback_dir.is_empty());
        assert!(guard.pending_package_sha256.is_empty());
        assert!(guard.pending_rollback_sha256.is_empty());
        assert!(!guard.pending_active);
        assert_eq!(guard.startup_crashes, 0);
        let status = read_status_json(&home);
        assert_eq!(status["track"], "stable");
        assert_eq!(status["status"], "error");
        let leftovers: Vec<String> = fs::read_dir(&home)
            .expect("read temp home")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().to_string())
            .filter(|name| name.ends_with(".download") || name.starts_with("restore-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "failed replace must not leave staged downloads: {leftovers:?}"
        );
        let _ = fs::remove_dir_all(&home);
    }
}
