//! Build-time single source of truth for Weir's version metadata.
//!
//! `crates/weir-contract/build.rs` computes every constant below from the
//! workspace manifest, `.git`, `Cargo.lock` and `WEIR_BUILD_*` environment
//! variables. UI, About, CLI, MCP, diagnostics, feedback and release manifests
//! all read this module.

include!(concat!(env!("OUT_DIR"), "/build_meta.rs"));

/// Compile-time interface language (`zh` or `en`). The update manifest uses
/// this to guarantee that packages from different languages never overwrite
/// each other.
#[cfg(feature = "lang-zh")]
pub const LANG_CODE: &str = "zh";
#[cfg(feature = "lang-en")]
pub const LANG_CODE: &str = "en";
pub const LANG: &str = LANG_CODE;

pub fn is_en() -> bool {
    LANG_CODE == "en"
}

pub const THIRD_PARTY_NOTICES: &str =
    include_str!(concat!(env!("OUT_DIR"), "/third_party_notices.txt"));

pub const PLATFORM_LABEL: &str = if cfg!(target_os = "windows") {
    "Windows"
} else if cfg!(target_os = "macos") {
    "macOS"
} else if cfg!(target_os = "linux") {
    "Linux"
} else {
    "Unknown"
};

pub fn format_display_version(base: &str, is_dev: bool, commit_count: u64) -> String {
    if is_dev {
        let core = base.split(['-', '+']).next().unwrap_or(base);
        format!("{core}-dev-{commit_count}")
    } else {
        base.to_string()
    }
}

/// Feedback gating is intentionally distinct from the version suffix: both
/// `dev` and `preview` builds expose the `!` entry and its setting, while
/// `stable` builds always hide them.
pub fn feedback_enabled_for_channel(channel: &str) -> bool {
    matches!(
        channel.trim().to_ascii_lowercase().as_str(),
        "dev" | "preview"
    )
}

/// `Weir 0.2.0-dev-320 (394092fc45, 2026-12-18) · mihomo Meta v1.19.35 · Windows`
pub fn standard_version_string() -> String {
    format!(
        "Weir {} ({}, {}) · mihomo Meta {} · {}",
        DISPLAY_VERSION, COMMIT_LABEL, BUILD_DATE, MIHOMO_VERSION, PLATFORM_LABEL
    )
}

pub fn build_json() -> serde_json::Value {
    serde_json::json!({
        "version": DISPLAY_VERSION,
        "lang": LANG_CODE,
        "base_version": BASE_VERSION,
        "channel": BUILD_CHANNEL,
        "is_dev_build": IS_DEV_BUILD,
        "feedback_enabled": FEEDBACK_ENABLED,
        "commit": COMMIT_HASH,
        "dirty": COMMIT_DIRTY,
        "commit_label": COMMIT_LABEL,
        "commit_count": GIT_COMMIT_COUNT,
        "build_date": BUILD_DATE,
        "mihomo": MIHOMO_VERSION,
        "platform": PLATFORM_LABEL,
        "third_party_crates": THIRD_PARTY_CRATE_COUNT,
        "third_party_other_crates": THIRD_PARTY_OTHER_COUNT,
        "repo_url": REPO_URL,
        "standard": standard_version_string(),
    })
}

pub fn notices() -> impl Iterator<Item = &'static str> {
    THIRD_PARTY_NOTICES
        .lines()
        .filter(|line| !line.trim().is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dev_and_stable_display_versions_follow_channel() {
        assert_eq!(format_display_version("0.2.0", false, 320), "0.2.0");
        assert_eq!(format_display_version("0.2.0", true, 320), "0.2.0-dev-320");
        assert_eq!(format_display_version("1.4.2", false, 9), "1.4.2");
        assert_eq!(format_display_version("1.4.2", true, 0), "1.4.2-dev-0");
        assert_eq!(
            format_display_version("0.3.0-preview.1", false, 12),
            "0.3.0-preview.1"
        );
        assert_eq!(
            format_display_version("0.3.0-preview.1", true, 0),
            "0.3.0-dev-0",
            "dev builds must not stack a second -preview suffix"
        );
    }

    #[test]
    fn feedback_channel_gate_enables_preview_and_dev_only() {
        assert!(feedback_enabled_for_channel("dev"));
        assert!(feedback_enabled_for_channel("preview"));
        assert!(feedback_enabled_for_channel("PreView"));
        assert!(!feedback_enabled_for_channel("stable"));
        assert!(!feedback_enabled_for_channel(""));
        assert_eq!(
            FEEDBACK_ENABLED,
            feedback_enabled_for_channel(BUILD_CHANNEL)
        );
    }

    #[test]
    fn compiled_metadata_is_self_consistent() {
        assert!(
            BASE_VERSION
                .split(['-', '+'])
                .next()
                .unwrap_or("")
                .split('.')
                .count()
                == 3
        );
        let expected = format_display_version(BASE_VERSION, IS_DEV_BUILD, GIT_COMMIT_COUNT);
        assert_eq!(DISPLAY_VERSION, expected);
        assert_eq!(IS_DEV_BUILD, BUILD_CHANNEL == "dev");
        assert_eq!(FEEDBACK_ENABLED, BUILD_CHANNEL != "stable");
        assert_eq!(
            FEEDBACK_ENABLED,
            feedback_enabled_for_channel(BUILD_CHANNEL)
        );
        assert_eq!(COMMIT_HASH.len(), 10);
        assert!(COMMIT_HASH.chars().all(|ch| ch.is_ascii_hexdigit()));
        assert_eq!(
            COMMIT_LABEL,
            if COMMIT_DIRTY {
                format!("{COMMIT_HASH}-dirty")
            } else {
                COMMIT_HASH.to_string()
            }
        );
        assert_eq!(BUILD_DATE.len(), 10);
        assert_eq!(BUILD_DATE.as_bytes()[4], b'-');
        assert_eq!(BUILD_DATE.as_bytes()[7], b'-');
        let notice_count = notices().count();
        assert!(notice_count > 100);
        assert_eq!(
            THIRD_PARTY_CRATE_COUNT, notice_count,
            "third-party count must equal Cargo.lock-derived notices"
        );
        assert_eq!(
            THIRD_PARTY_OTHER_COUNT,
            THIRD_PARTY_CRATE_COUNT.saturating_sub(2)
        );
        assert!(standard_version_string().starts_with(&format!("Weir {DISPLAY_VERSION} (")));
        assert!(standard_version_string().contains(MIHOMO_VERSION));
        assert!(REPO_URL.starts_with("https://"));
        assert!(LANG_CODE == "zh" || LANG_CODE == "en");
        assert_eq!(build_json()["lang"], LANG_CODE);
    }
}
