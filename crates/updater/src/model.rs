use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UpdateTrack {
    Stable,
    Nightly,
}

impl UpdateTrack {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Nightly => "nightly",
        }
    }

    pub fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "nightly" => Self::Nightly,
            _ => Self::Stable,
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
            "notify" => Self::Notify,
            _ => Self::Auto,
        }
    }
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
pub struct TrackRelease {
    pub version: String,
    #[serde(default)]
    pub published_at: String,
    #[serde(default)]
    pub notes: String,
    /// Interface language of this build (`zh` or `en`). Checked before any
    /// download or self-replace so language tracks never overwrite each other.
    #[serde(default)]
    pub lang: String,
    pub ui: UpdateAsset,
    #[serde(default)]
    pub core: Option<UpdateAsset>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct UpdateChannels {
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
    pub channels: UpdateChannels,
}

impl UpdateManifest {
    pub fn release_for(&self, track: UpdateTrack) -> Option<&TrackRelease> {
        match track {
            UpdateTrack::Stable => self.channels.stable.as_ref(),
            UpdateTrack::Nightly => self.channels.nightly.as_ref(),
        }
    }
}

pub fn version_is_newer(candidate: &str, current: &str) -> bool {
    fn parse(value: &str) -> (Vec<u64>, Option<(String, Option<u64>)>) {
        let trimmed = value.trim().trim_start_matches('v');
        let (core, pre) = match trimmed.split_once(['-', '+']) {
            Some((core, pre)) => (core, Some(pre)),
            None => (trimmed, None),
        };
        let numbers = core
            .split('.')
            .map(|part| part.parse::<u64>().unwrap_or(0))
            .collect::<Vec<_>>();
        let pre = pre.filter(|value| !value.is_empty()).map(|value| {
            let (label, number) = match value.rsplit_once('-') {
                Some((label, number)) => (label.to_ascii_lowercase(), number.parse::<u64>().ok()),
                None => (value.to_ascii_lowercase(), None),
            };
            (label, number)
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

fn default_min_contract() -> u32 {
    1
}

#[cfg(test)]
mod tests {
    use super::version_is_newer;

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
}
