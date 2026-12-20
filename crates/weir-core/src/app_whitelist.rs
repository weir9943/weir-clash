//! Per-application whitelist proxy policy for TUN mode. The persisted policy
//! is compiled into native mihomo process rules plus a final `MATCH,DIRECT`.
//! Disabled or empty policies never touch the existing rule set.

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use weir_contract::{AppWhitelistEntry, AppWhitelistSnapshot, RuntimePaths};

pub const APP_WHITELIST_FILE: &str = "app-whitelist.json";

#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq)]
pub struct AppWhitelistConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub target_group: String,
    #[serde(default)]
    pub apps: Vec<AppWhitelistEntry>,
}

impl AppWhitelistConfig {
    pub fn snapshot(&self) -> AppWhitelistSnapshot {
        AppWhitelistSnapshot {
            enabled: self.enabled,
            target_group: self.target_group.clone(),
            apps: self.apps.clone(),
            tun_only: true,
        }
    }

    pub fn is_active(&self) -> bool {
        self.enabled && !self.apps.is_empty()
    }
}

pub fn config_path(home: &Path) -> std::path::PathBuf {
    home.join(APP_WHITELIST_FILE)
}

pub fn load(home: &Path) -> AppWhitelistConfig {
    fs::read(config_path(home))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<AppWhitelistConfig>(&bytes).ok())
        .map(|mut cfg| {
            cfg.apps = cfg
                .apps
                .into_iter()
                .filter_map(|entry| normalize_entry(&entry.kind, &entry.value).ok())
                .collect();
            cfg
        })
        .unwrap_or_default()
}

pub fn load_for(paths: &RuntimePaths) -> AppWhitelistConfig {
    load(&paths.home)
}

pub fn save(home: &Path, cfg: &AppWhitelistConfig) -> Result<(), String> {
    let path = config_path(home);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let tmp = path.with_extension("json.tmp");
    let bytes = serde_json::to_vec_pretty(cfg).map_err(|e| e.to_string())?;
    fs::write(&tmp, bytes).map_err(|e| e.to_string())?;
    fs::rename(&tmp, &path).map_err(|e| e.to_string())
}

fn invalid_chars(value: &str) -> bool {
    value
        .chars()
        .any(|ch| ch.is_control() || matches!(ch, ',' | '\n' | '\r' | '"' | '\0'))
}

/// Validates and canonicalizes one entry. `kind` is `"name"` for
/// `PROCESS-NAME` (executable basename) or `"path"` for `PROCESS-PATH`
/// (executable path or application directory prefix).
pub fn normalize_entry(kind: &str, raw_value: &str) -> Result<AppWhitelistEntry, String> {
    let raw = raw_value.trim().trim_matches('"');
    if raw.is_empty() {
        return Err("empty application entry".to_string());
    }
    if invalid_chars(raw) || raw.len() > 260 {
        return Err("application entry contains invalid characters".to_string());
    }
    match kind.trim().to_ascii_lowercase().as_str() {
        "name" => {
            let name = raw
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(raw)
                .trim()
                .to_string();
            if name.is_empty() || name == "." || name == ".." {
                return Err("invalid executable name".to_string());
            }
            Ok(AppWhitelistEntry {
                value: name,
                kind: "name".to_string(),
            })
        }
        "path" => {
            let mut path = raw.replace('/', "\\");
            while path.contains("\\\\") && !path.starts_with("\\\\") {
                path = path.replace("\\\\", "\\");
            }
            if !(path.len() >= 3 && path.as_bytes()[1] == b':' && path.as_bytes()[2] == b'\\')
                && !path.starts_with("\\\\")
            {
                return Err("application path must be absolute".to_string());
            }
            let lower = path.to_ascii_lowercase();
            if lower.contains("\\..\\") || lower.ends_with("\\..") {
                return Err("application path must not contain traversal".to_string());
            }
            // A directory prefix keeps the trailing separator so sibling
            // folders with a shared name do not match accidentally.
            if !path.ends_with('\\')
                && !lower.ends_with(".exe")
                && !lower.ends_with(".com")
                && !lower.ends_with(".bat")
                && !lower.ends_with(".cmd")
            {
                path.push('\\');
            }
            Ok(AppWhitelistEntry {
                value: path,
                kind: "path".to_string(),
            })
        }
        _ => Err("application entry kind must be `name` or `path`".to_string()),
    }
}

/// Chooses the proxy group referenced by whitelist rules. An explicit group is
/// honored only when present in the composed config; otherwise the first
/// selector/primary group wins.
pub fn resolve_target_group(preferred: &str, groups: &[String]) -> Option<String> {
    let preferred = preferred.trim();
    if !preferred.is_empty() && groups.iter().any(|group| group == preferred) {
        return Some(preferred.to_string());
    }
    groups
        .iter()
        .find(|group| crate::data_plane::is_primary_group_name(group))
        .cloned()
        .or_else(|| groups.first().cloned())
}

/// Compiles whitelist rules. Returns `(rules, resolved_target_group)` only
/// when the policy is active, has at least one application and a usable group.
pub fn compile_rules(cfg: &AppWhitelistConfig, groups: &[String]) -> Option<(Vec<String>, String)> {
    if !cfg.is_active() {
        return None;
    }
    let target = resolve_target_group(&cfg.target_group, groups)?;
    let mut rules = Vec::with_capacity(cfg.apps.len() + 1);
    for app in &cfg.apps {
        let Ok(normalized) = normalize_entry(&app.kind, &app.value) else {
            continue;
        };
        let matcher = if normalized.kind == "path" {
            "PROCESS-PATH"
        } else {
            "PROCESS-NAME"
        };
        rules.push(format!("{matcher},{},{target}", normalized.value));
    }
    if rules.is_empty() {
        return None;
    }
    rules.push("MATCH,DIRECT".to_string());
    Some((rules, target))
}

/// Applies the whitelist policy to a composed config map. Returns the resolved
/// target group when the policy was injected.
pub fn apply_to_composed(
    composed: &mut serde_json::Map<String, serde_json::Value>,
    cfg: &AppWhitelistConfig,
) -> Option<String> {
    if !cfg.is_active() {
        return None;
    }
    let groups: Vec<String> = composed
        .get("proxy-groups")
        .and_then(serde_json::Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|group| {
                    group
                        .get("name")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_string)
                })
                .collect()
        })
        .unwrap_or_default();
    let (rules, target) = compile_rules(cfg, &groups)?;
    composed.insert(
        "find-process-mode".to_string(),
        serde_json::Value::String("strict".to_string()),
    );
    composed.insert(
        "rules".to_string(),
        serde_json::Value::Array(rules.into_iter().map(serde_json::Value::String).collect()),
    );
    Some(target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn entry(kind: &str, value: &str) -> AppWhitelistEntry {
        AppWhitelistEntry {
            value: value.to_string(),
            kind: kind.to_string(),
        }
    }

    #[test]
    fn compiles_name_and_path_prefix_rules_with_direct_fallback() {
        let cfg = AppWhitelistConfig {
            enabled: true,
            target_group: "PROXY".into(),
            apps: vec![
                entry("name", "chrome.exe"),
                entry("path", r"C:\Program Files\Acme\app"),
            ],
        };
        let mut composed = serde_json::Map::new();
        composed.insert(
            "proxy-groups".into(),
            json!([{"name": "PROXY", "type": "select", "proxies": ["a"]}]),
        );
        composed.insert(
            "rules".into(),
            json!(["DOMAIN-SUFFIX,example.test,PROXY", "MATCH,PROXY"]),
        );
        let target = apply_to_composed(&mut composed, &cfg).unwrap();
        assert_eq!(target, "PROXY");
        assert_eq!(composed["find-process-mode"], json!("strict"));
        assert_eq!(
            composed["rules"],
            json!([
                "PROCESS-NAME,chrome.exe,PROXY",
                "PROCESS-PATH,C:\\Program Files\\Acme\\app\\,PROXY",
                "MATCH,DIRECT"
            ])
        );
    }

    #[test]
    fn disabled_or_empty_policy_leaves_existing_rules_untouched() {
        let mut composed = serde_json::Map::new();
        composed.insert("rules".into(), json!(["MATCH,PROXY"]));
        composed.insert(
            "proxy-groups".into(),
            json!([{"name": "PROXY", "type": "select", "proxies": ["a"]}]),
        );
        let disabled = AppWhitelistConfig {
            enabled: false,
            target_group: "PROXY".into(),
            apps: vec![entry("name", "chrome.exe")],
        };
        assert!(apply_to_composed(&mut composed, &disabled).is_none());
        assert_eq!(composed["rules"], json!(["MATCH,PROXY"]));
        assert!(composed.get("find-process-mode").is_none());

        let empty = AppWhitelistConfig {
            enabled: true,
            target_group: "PROXY".into(),
            apps: vec![],
        };
        assert!(apply_to_composed(&mut composed, &empty).is_none());
        assert!(composed.get("find-process-mode").is_none());
    }

    #[test]
    fn normalizes_entries_and_rejects_rule_injection() {
        let name = normalize_entry("name", r"C:\Program Files\Demo\demo.exe").unwrap();
        assert_eq!(name.value, "demo.exe");
        assert_eq!(name.kind, "name");
        let dir = normalize_entry("path", "C:/Program Files/Demo").unwrap();
        assert_eq!(dir.value, r"C:\Program Files\Demo\");
        let exe = normalize_entry("path", r"C:\Program Files\Demo\demo.exe").unwrap();
        assert_eq!(exe.value, r"C:\Program Files\Demo\demo.exe");
        assert!(normalize_entry("name", "evil.exe,MATCH,PROXY").is_err());
        assert!(normalize_entry("path", r"..\relative\dir").is_err());
        assert!(normalize_entry("path", r"C:\Apps\..\Windows").is_err());
        assert!(normalize_entry("other", "x.exe").is_err());
    }

    #[test]
    fn resolves_declared_group_else_primary_else_first() {
        let groups = vec![
            "Auto".to_string(),
            "节点选择".to_string(),
            "Backup".to_string(),
        ];
        assert_eq!(resolve_target_group("Backup", &groups).unwrap(), "Backup");
        assert_eq!(
            resolve_target_group("Missing", &groups).unwrap(),
            "节点选择"
        );
        assert_eq!(
            resolve_target_group("", &["Custom".to_string()]).unwrap(),
            "Custom"
        );
        assert!(resolve_target_group("", &[]).is_none());
    }
}
