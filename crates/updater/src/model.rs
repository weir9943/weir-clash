use serde::{Deserialize, Serialize};

pub const UPDATE_MANIFEST_SCHEMA: u32 = 2;
pub const UPDATE_CONTRACT_VERSION: u32 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UpdateTrack {
    Dev,
    Stable,
    Nightly,
}

impl UpdateTrack {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dev => "dev",
            Self::Stable => "stable",
            Self::Nightly => "nightly",
        }
    }

    pub fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "stable" => Self::Stable,
            "nightly" | "preview" => Self::Nightly,
            _ => Self::Dev,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UpdateMode {
    Auto,
    Notify,
    Off,
}

impl UpdateMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Notify => "notify",
            Self::Off => "off",
        }
    }

    pub fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "off" => Self::Off,
            "auto" => Self::Auto,
            _ => Self::Notify,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ReleaseNoteSection {
    pub title: String,
    #[serde(default)]
    pub items: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StageProgress {
    Downloading { downloaded: u64, total: u64 },
    Verifying,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UpdateAsset {
    pub url: String,
    pub sha256: String,
    #[serde(default)]
    pub size: u64,
    pub signature: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UpdatePackage {
    pub url: String,
    pub sha256: String,
    #[serde(default)]
    pub size: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TrackRelease {
    pub version: String,
    #[serde(default)]
    pub published_at: String,
    #[serde(default)]
    pub notes: String,
    /// Interface language of this build (`zh` or `en`). Checked before any
    /// download or package staging so language tracks never overwrite each other.
    #[serde(default)]
    pub lang: String,
    pub ui: UpdateAsset,
    #[serde(default)]
    pub core: Option<UpdateAsset>,
    #[serde(default)]
    pub package: Option<UpdatePackage>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct UpdateChannels {
    #[serde(default)]
    pub dev: Option<TrackRelease>,
    #[serde(default)]
    pub stable: Option<TrackRelease>,
    #[serde(default)]
    pub nightly: Option<TrackRelease>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UpdateManifest {
    pub schema: u32,
    #[serde(default = "default_min_contract")]
    pub min_contract: u32,
    pub core_recommended: String,
    #[serde(default)]
    pub release_notes: Vec<ReleaseNoteSection>,
    #[serde(default)]
    pub channels: UpdateChannels,
}

impl UpdateManifest {
    pub fn release_for(&self, track: UpdateTrack) -> Option<&TrackRelease> {
        match track {
            UpdateTrack::Dev => self.channels.dev.as_ref(),
            UpdateTrack::Stable => self.channels.stable.as_ref(),
            UpdateTrack::Nightly => self.channels.nightly.as_ref(),
        }
    }
}

/// A manifest carrying `min_contract = N` requires an updater that implements
/// contract version N or newer. Legacy contract-1 clients must refuse a
/// contract-2 manifest instead of applying an incomplete single-file update.
pub fn manifest_contract_compatible(manifest: &UpdateManifest, client_contract: u32) -> bool {
    manifest.min_contract <= client_contract
}

pub fn version_is_newer(candidate: &str, current: &str) -> bool {
    fn parse(value: &str) -> (Vec<u64>, Option<(String, Option<u64>)>) {
        let trimmed = value.trim().trim_start_matches('v');
        // Build metadata (`+...`) never participates in precedence: strip it
        // before looking for the prerelease suffix so `1.0.0+build` stays
        // stable and `1.0.0-preview.1+sha` keeps its prerelease identifiers.
        let without_build = match trimmed.split_once('+') {
            Some((core, _build)) => core,
            None => trimmed,
        };
        let (core, pre) = match without_build.split_once('-') {
            Some((core, pre)) => (core, Some(pre)),
            None => (without_build, None),
        };
        let numbers = core
            .split('.')
            .map(|part| part.parse::<u64>().unwrap_or(0))
            .collect::<Vec<_>>();
        let pre = pre.filter(|value| !value.is_empty()).map(|value| {
            let lower = value.to_ascii_lowercase();
            match lower.rsplit_once(['-', '.']) {
                Some((label, number))
                    if !number.is_empty() && number.chars().all(|ch| ch.is_ascii_digit()) =>
                {
                    (label.to_string(), number.parse::<u64>().ok())
                }
                _ => (lower, None),
            }
        });
        (numbers, pre)
    }
    let (a, a_pre) = parse(candidate);
    let (b, b_pre) = parse(current);
    let len = a.len().max(b.len());
    for ix in 0..len {
        let av = a.get(ix).copied().unwrap_or(0);
        let bv = b.get(ix).copied().unwrap_or(0);
        if av != bv {
            return av > bv;
        }
    }
    match (a_pre, b_pre) {
        (None, None) => false,
        // A stable release is newer than any prerelease with the same core.
        (None, Some(_)) => true,
        (Some(_), None) => false,
        (Some((a_label, a_num)), Some((b_label, b_num))) => {
            if a_label == b_label {
                match (a_num, b_num) {
                    (Some(an), Some(bn)) => return an > bn,
                    (Some(_), None) => return true,
                    (None, Some(_)) => return false,
                    (None, None) => return false,
                }
            }
            a_label > b_label
        }
    }
}

/// Returns true when two version strings differ in release precedence in
/// either direction. Build metadata and equivalent numeric identifiers compare
/// as equal, matching [`version_is_newer`]. Used to allow explicit
/// cross-channel switches to move to any different release while keeping equal
/// versions up to date.
pub fn version_differs(candidate: &str, current: &str) -> bool {
    version_is_newer(candidate, current) || version_is_newer(current, candidate)
}

fn default_min_contract() -> u32 {
    UPDATE_CONTRACT_VERSION
}

#[cfg(test)]
mod tests {
    use super::{UpdateTrack, version_is_newer};

    #[test]
    fn version_compare_handles_dev_prerelease_counts() {
        assert!(version_is_newer("0.2.1", "0.2.0"));
        assert!(!version_is_newer("0.2.0", "0.2.0"));
        assert!(version_is_newer("0.2.0-dev-5", "0.2.0-dev-4"));
        assert!(!version_is_newer("0.2.0-dev-4", "0.2.0-dev-4"));
        assert!(version_is_newer("0.2.1-dev-1", "0.2.0-dev-99"));
        assert!(version_is_newer("0.2.0", "0.2.0-dev-5"));
        assert!(!version_is_newer("0.2.0-dev-5", "0.2.0"));
        assert!(version_is_newer("v0.2.0-dev-12", "0.2.0-dev-9"));
        assert!(!version_is_newer("0.2.0-dev-99", "0.2.0"));
        assert!(version_is_newer("0.2.1", "0.2.0-dev-99"));
    }

    #[test]
    fn version_compare_handles_semver_prerelease_suffixes() {
        assert!(version_is_newer("0.2.1-preview.2", "0.2.1-preview.1"));
        assert!(!version_is_newer("0.2.1-preview.1", "0.2.1-preview.1"));
        assert!(!version_is_newer("0.2.1-preview.1", "0.2.1-preview.2"));
        assert!(version_is_newer("0.2.1", "0.2.1-preview.9"));
        assert!(!version_is_newer("0.2.1-preview.9", "0.2.1"));
        assert!(version_is_newer("0.2.1-rc.1", "0.2.1-preview.9"));
        assert!(version_is_newer("0.2.1-preview.1", "0.2.0"));
        assert!(!version_is_newer("0.2.0", "0.2.1-preview.1"));
        assert!(version_is_newer("v0.2.1-dev.3", "0.2.1-dev.2"));
    }

    #[test]
    fn version_compare_ignores_semver_build_metadata() {
        // Build metadata never creates or affects a prerelease ordering.
        assert!(!version_is_newer("1.0.0+build1", "1.0.0"));
        assert!(!version_is_newer("1.0.0", "1.0.0+build1"));
        assert!(!version_is_newer("1.0.0+build2", "1.0.0+build1"));
        assert!(version_is_newer("1.0.1+build1", "1.0.0+build2"));
        assert!(version_is_newer("1.0.0+build1", "0.9.9+build2"));
        assert!(version_is_newer("0.3.0+abc", "0.3.0-preview.1"));

        // Prerelease plus build metadata compares as the same prerelease.
        assert!(version_is_newer(
            "1.0.0-preview.2+abc",
            "1.0.0-preview.1+xyz"
        ));
        assert!(!version_is_newer("1.0.0-preview.1+abc", "1.0.0-preview.1"));
        assert!(!version_is_newer("1.0.0-preview.1", "1.0.0-preview.1+abc"));
        assert!(!version_is_newer("1.0.0-preview.1+abc", "1.0.0-preview.2"));
        assert!(version_is_newer("1.0.0-preview.10+abc", "1.0.0-preview.2"));
        assert!(version_is_newer("1.0.0", "1.0.0-preview.1+abc"));
        assert!(!version_is_newer("1.0.0-preview.1+abc", "1.0.0"));
        assert!(version_is_newer("1.0.0+build", "1.0.0-preview.1+build"));

        // Multiple `+` and `-` separators keep build metadata out of parsing.
        assert!(!version_is_newer("1.0.0+build-1+2", "1.0.0"));
        assert!(!version_is_newer("1.0.0+preview.2", "1.0.0+preview.1"));
        assert!(version_is_newer(
            "1.0.0-alpha-2+build+meta",
            "1.0.0-alpha-1+build"
        ));
        assert!(!version_is_newer(
            "1.0.0-preview.1+build-2",
            "1.0.0-preview.1"
        ));
        assert!(!version_is_newer(
            "1.0.0-preview.1",
            "1.0.0-preview.1+build-2"
        ));
        assert!(!version_is_newer("v1.0.0+meta", "v1.0.0"));
        // `+` before `-` means everything after `+` is build metadata.
        assert!(!version_is_newer("1.0.0+build-preview.9", "1.0.0"));
        // Leading zeros in numeric identifiers keep numeric ordering.
        assert!(version_is_newer("1.0.0-preview.010", "1.0.0-preview.9"));
        assert!(!version_is_newer("1.0.0+001", "1.0.0+0001"));
    }

    #[test]
    fn version_compare_handles_preview_2_progression() {
        assert!(version_is_newer("0.3.0-preview.2", "0.3.0-preview.1"));
        assert!(!version_is_newer("0.3.0-preview.2", "0.3.0-preview.2"));
        assert!(!version_is_newer("0.3.0-preview.1", "0.3.0-preview.2"));
        assert!(version_is_newer("0.3.0-preview.10", "0.3.0-preview.2"));
        assert!(version_is_newer("0.3.0", "0.3.0-preview.2"));
        assert!(!version_is_newer("0.3.0-preview.2", "0.3.0"));
    }

    #[test]
    fn version_differs_detects_cross_channel_moves_but_not_equal_versions() {
        use super::version_differs;
        assert!(version_differs("0.3.1", "0.4.0-preview.1"));
        assert!(version_differs("0.4.0-preview.1", "0.3.1"));
        assert!(version_differs("0.3.1-preview.2", "0.3.1"));
        assert!(version_differs("0.3.1", "0.3.1-preview.2"));
        assert!(version_differs("0.3.0-preview.2", "0.3.0-preview.1"));
        assert!(!version_differs("0.3.0-preview.2", "0.3.0-preview.2"));
        assert!(!version_differs("v0.3.1", "0.3.1"));
        assert!(!version_differs("1.0.0+build1", "1.0.0"));
        assert!(!version_differs("1.0.0", "1.0.0+build1"));
    }

    #[test]
    fn manifest_keeps_stable_and_preview_channels_isolated() {
        let asset = crate::model::UpdateAsset {
            url: "https://example.test/Weir-zh.exe".into(),
            sha256: "00".repeat(32),
            size: 1,
            signature: "sig".into(),
        };
        let release = |version: &str| crate::model::TrackRelease {
            version: version.into(),
            published_at: String::new(),
            notes: String::new(),
            lang: "zh".into(),
            ui: asset.clone(),
            core: None,
            package: None,
        };
        let stable_only: crate::model::UpdateManifest = serde_json::from_value(serde_json::json!({
            "schema": 2,
            "min_contract": 2,
            "core_recommended": "v1.19.35",
            "channels": { "stable": release("0.2.1") }
        }))
        .expect("stable manifest");
        assert!(stable_only.release_for(UpdateTrack::Stable).is_some());
        assert!(
            stable_only.release_for(UpdateTrack::Nightly).is_none(),
            "stable manifest must never answer preview requests"
        );
        let preview_only: crate::model::UpdateManifest =
            serde_json::from_value(serde_json::json!({
                "schema": 2,
                "min_contract": 2,
                "core_recommended": "v1.19.35",
                "channels": { "nightly": release("0.2.1-preview.1") }
            }))
            .expect("preview manifest");
        assert!(preview_only.release_for(UpdateTrack::Stable).is_none());
        let preview = preview_only
            .release_for(UpdateTrack::Nightly)
            .expect("preview release");
        assert_eq!(preview.version, "0.2.1-preview.1");
        assert!(version_is_newer(&preview.version, "0.2.0"));
    }

    #[test]
    fn dev_manifest_parses_structured_release_notes_sections() {
        let manifest: crate::model::UpdateManifest = serde_json::from_value(serde_json::json!({
            "schema": 2,
            "min_contract": 2,
            "core_recommended": "v1.19.35",
            "release_notes": [
                {"title": "New features", "items": ["Right-corner card", "Rollback entry"]},
                {"title": "Reliability", "items": ["Port apply state machine"]}
            ],
            "channels": {}
        }))
        .expect("manifest with release notes");
        assert_eq!(manifest.release_notes.len(), 2);
        assert_eq!(manifest.release_notes[0].title, "New features");
        assert_eq!(manifest.release_notes[0].items.len(), 2);
        assert_eq!(
            manifest.release_notes[1].items,
            vec!["Port apply state machine"]
        );
        let legacy: crate::model::UpdateManifest = serde_json::from_value(serde_json::json!({
            "schema": 2,
            "min_contract": 2,
            "core_recommended": "v1.19.35",
            "channels": {}
        }))
        .expect("legacy manifest without notes");
        assert!(legacy.release_notes.is_empty());
    }

    #[test]
    fn min_contract_two_blocks_legacy_single_file_clients() {
        use super::{UPDATE_CONTRACT_VERSION, manifest_contract_compatible};
        let manifest: crate::model::UpdateManifest = serde_json::from_value(serde_json::json!({
            "schema": 2,
            "min_contract": 2,
            "core_recommended": "v1.19.35",
            "channels": {}
        }))
        .expect("manifest");
        assert!(!manifest_contract_compatible(&manifest, 1));
        assert!(manifest_contract_compatible(
            &manifest,
            UPDATE_CONTRACT_VERSION
        ));
        let future: crate::model::UpdateManifest = serde_json::from_value(serde_json::json!({
            "schema": 2,
            "min_contract": 3,
            "core_recommended": "v1.19.35",
            "channels": {}
        }))
        .expect("future manifest");
        assert!(!manifest_contract_compatible(
            &future,
            UPDATE_CONTRACT_VERSION
        ));
    }
}
