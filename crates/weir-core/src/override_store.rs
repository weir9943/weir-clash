//! Transactional write pipeline for `runtime/override.json`.
//!
//! Every mutation follows the same order:
//! 1. structured schema validation (protected fields rejected before any IO),
//! 2. compose against the read-only subscription profile and preflight with
//!    `mihomo -t -f <temp>` (or strict structural validation when no core
//!    binary is available),
//! 3. on failure: reject unchanged, nothing is written,
//! 4. on success: rotate `override.json.bak`, atomically replace
//!    `override.json`, then let the caller trigger a core reload.
//!
//! `rollback` restores `override.json.bak` without rotating it; `reset` writes
//! the v0.2.0-compatible empty document `{}` through the same pipeline.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde_json::{Map, Value, json};
use weir_contract::{ConfigIssueSnapshot, RuntimePaths};

use crate::config_pipeline::{self, PipelineConfig};
use crate::override_doc::{self, OverrideDocument, OverrideError, RuleWarning};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackupPolicy {
    /// Move the current file to `override.json.bak` before replacing it.
    Rotate,
    /// Leave any existing `.bak` untouched (used by rollback).
    Keep,
}

#[derive(Clone, Debug)]
pub struct PreflightOutcome {
    pub valid: bool,
    /// `mihomo_t` (real core dry-run) or `structural_only` (no core installed).
    pub mode: &'static str,
    pub issue: Option<ConfigIssueSnapshot>,
    pub duration_ms: u32,
    pub composed: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ApplyError {
    pub code: &'static str,
    pub message: String,
    pub details: Value,
}

impl ApplyError {
    fn new(code: &'static str, message: impl Into<String>, details: Value) -> Self {
        Self {
            code,
            message: message.into(),
            details,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ApplyReport {
    pub dry_run: bool,
    pub valid: bool,
    pub changed: bool,
    pub applied: bool,
    pub preflight_mode: &'static str,
    pub preflight_duration_ms: u32,
    pub issue: Option<ConfigIssueSnapshot>,
    pub warnings: Vec<RuleWarning>,
    pub unmatched_disable: Vec<String>,
    pub diff: Value,
    pub backup_written: bool,
    pub existed_before: bool,
    pub previous_raw: Option<String>,
}

fn issue_json(issue: &ConfigIssueSnapshot) -> Value {
    json!({
        "file": issue.file,
        "line": issue.line,
        "column": issue.column,
        "summary": issue.summary,
        "detail": issue.detail,
    })
}

impl ApplyReport {
    pub fn preflight_json(&self) -> Value {
        json!({
            "mode": self.preflight_mode,
            "duration_ms": self.preflight_duration_ms,
            "valid": self.valid,
            "issue": self.issue.as_ref().map(issue_json),
        })
    }

    pub fn to_json(&self, document: &Value) -> Value {
        json!({
            "dry_run": self.dry_run,
            "valid": self.valid,
            "changed": self.changed,
            "applied": self.applied,
            "backup_written": self.backup_written,
            "preflight": self.preflight_json(),
            "warnings": self.warnings,
            "unmatched_disable": self.unmatched_disable,
            "diff": self.diff,
            "document": document,
        })
    }
}

fn override_error_to_apply(err: OverrideError) -> ApplyError {
    let mut details = json!({
        "code": err.code,
        "field": err.field,
        "path": err.path,
        "detail": err.detail,
    });
    if err.code == "PROTECTED_FIELD" {
        details["protected_fields"] = json!(override_doc::PROTECTED_CONTROL_FIELDS);
    }
    ApplyError::new(err.code, err.summary, details)
}

pub fn backup_path(paths: &RuntimePaths) -> PathBuf {
    paths.override_json.with_file_name("override.json.bak")
}

fn require_managed_json(paths: &RuntimePaths) -> Result<(), ApplyError> {
    if paths.active_override() != paths.override_json {
        return Err(ApplyError::new(
            "CONFIG_FORMAT",
            "active override is runtime/override.yaml; write commands only manage runtime/override.json",
            json!({ "active_override": "runtime/override.yaml" }),
        ));
    }
    Ok(())
}

fn read_json_object(raw: &str, label: &str) -> Result<Map<String, Value>, ApplyError> {
    match serde_json::from_str::<Value>(raw) {
        Ok(Value::Object(map)) => Ok(map),
        Ok(_) => Err(ApplyError::new(
            "CONFIG_REJECTED",
            format!("{label} must be a JSON object"),
            json!({ "file": label }),
        )),
        Err(err) => Err(ApplyError::new(
            "CONFIG_REJECTED",
            format!("{label} is not valid JSON: {err}"),
            json!({ "file": label }),
        )),
    }
}

/// Reads and validates the current managed override.json document.
pub fn load_current_document(
    paths: &RuntimePaths,
) -> Result<(String, OverrideDocument), ApplyError> {
    require_managed_json(paths)?;
    let raw = match fs::read_to_string(&paths.override_json) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => "{}".to_string(),
        Err(err) => {
            return Err(ApplyError::new(
                "CONFIG_REJECTED",
                format!("cannot read runtime/override.json: {err}"),
                json!({}),
            ));
        }
    };
    let map = if raw.trim().is_empty() {
        Map::new()
    } else {
        read_json_object(&raw, "runtime/override.json")?
    };
    let doc = override_doc::validate_document(&Value::Object(map.clone()))
        .map_err(override_error_to_apply)?;
    Ok((raw, doc))
}

/// Upstream subscription rules from the read-only active profile.
pub fn read_upstream_rules(paths: &RuntimePaths) -> Vec<String> {
    let Some(profile) = paths.active_profile() else {
        return Vec::new();
    };
    let Ok(raw) = fs::read_to_string(profile) else {
        return Vec::new();
    };
    let Ok(value) = serde_yaml::from_str::<Value>(&raw) else {
        return Vec::new();
    };
    value
        .get("rules")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Top-level key diff between two JSON objects (null/missing handled by caller).
pub fn diff_values(
    before: &Map<String, Value>,
    after: &Map<String, Value>,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();
    for key in after.keys() {
        match before.get(key) {
            None => added.push(key.clone()),
            Some(old) if old != &after[key] => changed.push(key.clone()),
            Some(_) => {}
        }
    }
    for key in before.keys() {
        if !after.contains_key(key) {
            removed.push(key.clone());
        }
    }
    added.sort();
    removed.sort();
    changed.sort();
    (added, removed, changed)
}

fn rule_slot_counts(value: Option<&Value>) -> Value {
    let empty = Map::new();
    let rules = match value {
        Some(Value::Object(map)) => map
            .get("rules")
            .and_then(Value::as_object)
            .unwrap_or(&empty),
        _ => &empty,
    };
    let count = |key: &str| {
        rules
            .get(key)
            .and_then(Value::as_array)
            .map(Vec::len)
            .unwrap_or(0)
    };
    let replace_mode = rules.get("replace").and_then(Value::as_array).map(Vec::len);
    json!({
        "prepend": count("prepend"),
        "append": count("append"),
        "disable": count("disable"),
        "replace": replace_mode,
    })
}

/// Precise top-level-and-rules diff used by `weir override diff`.
pub fn describe_diff(before_raw: Option<&str>, after_raw: &str) -> Value {
    let parse = |raw: Option<&str>| -> Value {
        raw.and_then(|text| serde_json::from_str::<Value>(text).ok())
            .unwrap_or_else(|| json!({}))
    };
    let before = parse(before_raw);
    let after = parse(Some(after_raw));
    let before_map = before.as_object().cloned().unwrap_or_default();
    let after_map = after.as_object().cloned().unwrap_or_default();
    let (added, removed, changed) = diff_values(&before_map, &after_map);
    let changed_any = before != after;
    json!({
        "changed": changed_any,
        "added": added,
        "removed": removed,
        "changed_keys": changed,
        "before_sha256": before_raw.map(|raw| sha256_hex(raw.as_bytes())),
        "after_sha256": sha256_hex(after_raw.as_bytes()),
        "rules": {
            "before": rule_slot_counts(Some(&before)),
            "after": rule_slot_counts(Some(&after)),
        },
    })
}

/// Strict fallback preflight used when no core binary is installed: JSON
/// syntax plus the full structured schema (protected fields, ranges, rules).
pub fn structural_preflight(candidate_text: &str) -> PreflightOutcome {
    let started = Instant::now();
    let duration = |started: Instant| started.elapsed().as_millis().max(1) as u32;
    let parsed = match serde_json::from_str::<Value>(candidate_text) {
        Ok(value) => value,
        Err(err) => {
            return PreflightOutcome {
                valid: false,
                mode: "structural_only",
                issue: Some(ConfigIssueSnapshot {
                    file: "override.json".to_string(),
                    line: err.line() as u32,
                    column: err.column() as u32,
                    summary: format!(
                        "JSON syntax error: {}",
                        err.to_string()
                            .split(" at line ")
                            .next()
                            .unwrap_or("invalid JSON")
                    ),
                    detail: err.to_string(),
                }),
                duration_ms: duration(started),
                composed: None,
            };
        }
    };
    match override_doc::validate_document(&parsed) {
        Ok(_) => PreflightOutcome {
            valid: true,
            mode: "structural_only",
            issue: None,
            duration_ms: duration(started),
            composed: None,
        },
        Err(err) => PreflightOutcome {
            valid: false,
            mode: "structural_only",
            issue: Some(ConfigIssueSnapshot {
                file: "override.json".to_string(),
                line: 1,
                column: 1,
                summary: err.summary.clone(),
                detail: format!("{} [{}]", err.detail, err.code),
            }),
            duration_ms: duration(started),
            composed: None,
        },
    }
}

/// Builds a production preflight closure: real `mihomo -t` when the slot
/// binary exists, strict structural validation otherwise.
pub fn production_preflight<'a>(
    paths: &'a RuntimePaths,
    slot_bin: &'a Path,
    cfg: &'a PipelineConfig,
) -> impl FnMut(&str) -> PreflightOutcome + 'a {
    move |candidate_text: &str| {
        if slot_bin.is_file() {
            let report = config_pipeline::preflight_override_text(
                paths,
                slot_bin,
                candidate_text,
                "override.json",
                false,
                cfg,
            );
            PreflightOutcome {
                valid: report.valid,
                mode: "mihomo_t",
                issue: report.issue,
                duration_ms: report.duration_ms,
                composed: report.composed,
            }
        } else {
            structural_preflight(candidate_text)
        }
    }
}

fn collect_warnings(
    paths: &RuntimePaths,
    doc: &OverrideDocument,
    composed_text: Option<&str>,
) -> (Vec<RuleWarning>, Vec<String>) {
    let upstream = read_upstream_rules(paths);
    let effective = override_doc::effective_rules(&upstream, doc);
    let mut warnings = Vec::new();
    if let Some(text) = composed_text
        && let Ok(Value::Object(composed)) = serde_json::from_str::<Value>(text)
        && (composed.contains_key("proxy-groups") || composed.contains_key("proxies"))
    {
        warnings = override_doc::rule_target_warnings(&composed, Some(&upstream), doc, 50);
    }
    (warnings, effective.unmatched_disable)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let staged = path.with_extension(format!("tmp-{}", std::process::id()));
    fs::write(&staged, bytes).map_err(|err| format!("cannot stage {}: {err}", path.display()))?;
    if let Err(err) = fs::rename(&staged, path) {
        let _ = fs::remove_file(&staged);
        return Err(format!(
            "atomic replace failed for {}: {err}",
            path.display()
        ));
    }
    Ok(())
}

/// Core transactional apply of a full override document value.
pub fn apply_candidate_with<P>(
    paths: &RuntimePaths,
    candidate: &Value,
    dry_run: bool,
    backup: BackupPolicy,
    mut preflight: P,
) -> Result<(ApplyReport, Value), ApplyError>
where
    P: FnMut(&str) -> PreflightOutcome,
{
    require_managed_json(paths)?;
    let doc = override_doc::validate_document(candidate).map_err(override_error_to_apply)?;
    let canonical = override_doc::to_value(&doc);
    let candidate_text = format!(
        "{}\n",
        serde_json::to_string_pretty(&canonical).map_err(|err| ApplyError::new(
            "INTERNAL",
            format!("cannot serialize override: {err}"),
            json!({})
        ))?
    );

    let existed_before = paths.override_json.is_file();
    let previous_raw = if existed_before {
        fs::read_to_string(&paths.override_json).ok()
    } else {
        None
    };
    let before_map = previous_raw
        .as_deref()
        .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
        .and_then(|value| value.as_object().cloned())
        .unwrap_or_default();
    let after_map = canonical.as_object().cloned().unwrap_or_default();
    let (added, removed, changed_keys) = diff_values(&before_map, &after_map);
    let changed_any = before_map != after_map;
    let before_sha = previous_raw
        .as_deref()
        .map(|raw| sha256_hex(raw.as_bytes()));
    let after_sha = sha256_hex(candidate_text.as_bytes());
    let diff = json!({
        "added": added,
        "removed": removed,
        "changed": changed_keys,
        "before_sha256": before_sha,
        "after_sha256": after_sha,
        "rules": {
            "before": rule_slot_counts(previous_raw.as_deref().and_then(|r| serde_json::from_str::<Value>(r).ok()).as_ref()),
            "after": rule_slot_counts(Some(&canonical)),
        },
    });

    let outcome = preflight(&candidate_text);
    let (warnings, unmatched_disable) = collect_warnings(paths, &doc, outcome.composed.as_deref());
    let base_report = |valid: bool, applied: bool, backup_written: bool| ApplyReport {
        dry_run,
        valid,
        changed: changed_any,
        applied,
        preflight_mode: outcome.mode,
        preflight_duration_ms: outcome.duration_ms,
        issue: outcome.issue.clone(),
        warnings: warnings.clone(),
        unmatched_disable: unmatched_disable.clone(),
        diff: diff.clone(),
        backup_written,
        existed_before,
        previous_raw: previous_raw.clone(),
    };

    if !outcome.valid {
        let message = outcome
            .issue
            .as_ref()
            .map(|issue| issue.summary.clone())
            .unwrap_or_else(|| "configuration preflight rejected".to_string());
        if dry_run {
            return Ok((base_report(false, false, false), canonical));
        }
        return Err(ApplyError::new(
            "CONFIG_REJECTED",
            message,
            json!({
                "dry_run": false,
                "valid": false,
                "changed": changed_any,
                "applied": false,
                "backup_written": false,
                "preflight": {
                    "mode": outcome.mode,
                    "duration_ms": outcome.duration_ms,
                    "valid": false,
                    "issue": outcome.issue.as_ref().map(issue_json),
                },
                "warnings": warnings,
                "unmatched_disable": unmatched_disable,
                "diff": diff,
            }),
        ));
    }
    if dry_run {
        return Ok((base_report(true, false, false), canonical));
    }
    if !changed_any {
        return Ok((base_report(true, false, false), canonical));
    }

    let mut backup_written = false;
    if matches!(backup, BackupPolicy::Rotate)
        && existed_before
        && let Some(raw) = previous_raw.as_deref()
    {
        write_atomic(&backup_path(paths), raw.as_bytes()).map_err(|err| {
            ApplyError::new(
                "INTERNAL",
                format!("cannot write override.json.bak: {err}"),
                json!({}),
            )
        })?;
        backup_written = true;
    }
    write_atomic(&paths.override_json, candidate_text.as_bytes()).map_err(|err| {
        ApplyError::new(
            "INTERNAL",
            format!("cannot replace override.json: {err}"),
            json!({}),
        )
    })?;
    Ok((base_report(true, true, backup_written), canonical))
}

/// Error code/message payload helper for preflight rejection details.
pub fn rejected_details(report: &ApplyReport, canonical: &Value) -> Value {
    json!({
        "dry_run": report.dry_run,
        "valid": false,
        "changed": report.changed,
        "applied": false,
        "backup_written": false,
        "preflight": report.preflight_json(),
        "warnings": report.warnings,
        "unmatched_disable": report.unmatched_disable,
        "diff": report.diff,
        "document": canonical,
    })
}

/// Restores `override.json` from `override.json.bak` after a failed reload.
/// Returns Ok(false) when no backup exists.
pub fn restore_backup(paths: &RuntimePaths) -> Result<bool, String> {
    let backup = backup_path(paths);
    let bytes = match fs::read(&backup) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(format!("cannot read override.json.bak: {err}")),
    };
    write_atomic(&paths.override_json, &bytes)?;
    Ok(true)
}

/// Restores the pre-apply state recorded in an [`ApplyReport`] (used when a
/// hot reload rejects a freshly written override).
pub fn undo_apply(paths: &RuntimePaths, report: &ApplyReport) -> Result<(), String> {
    if report.backup_written
        && let Some(previous) = report.previous_raw.as_deref()
    {
        write_atomic(&paths.override_json, previous.as_bytes())?;
        return Ok(());
    }
    if report.existed_before {
        if let Some(previous) = report.previous_raw.as_deref() {
            write_atomic(&paths.override_json, previous.as_bytes())?;
        }
        return Ok(());
    }
    match fs::remove_file(&paths.override_json) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("cannot remove override.json: {err}")),
    }
}

/// Validates and canonicalizes a single rule string for CLI rule operations.
pub fn normalize_rule_input(rule: &str) -> Result<String, ApplyError> {
    let trimmed = rule.trim();
    if trimmed.is_empty() {
        return Err(ApplyError::new(
            "BAD_PARAM",
            "rule must not be empty",
            json!({}),
        ));
    }
    if trimmed.chars().count() > 512 {
        return Err(ApplyError::new(
            "BAD_PARAM",
            "rule exceeds 512 characters",
            json!({}),
        ));
    }
    if trimmed.chars().any(|ch| ch.is_control()) {
        return Err(ApplyError::new(
            "BAD_PARAM",
            "rule must not contain control characters or line breaks",
            json!({}),
        ));
    }
    if !trimmed.contains(',') {
        return Err(ApplyError::new(
            "BAD_PARAM",
            "rule must use the mihomo `TYPE,payload,target` form",
            json!({}),
        ));
    }
    Ok(trimmed.to_string())
}

/// Adds a managed rule to `rules.prepend` or `rules.append` (dry-run aware).
pub fn add_rule_with<P>(
    paths: &RuntimePaths,
    slot: &str,
    rule: &str,
    dry_run: bool,
    preflight: P,
) -> Result<(ApplyReport, Value), ApplyError>
where
    P: FnMut(&str) -> PreflightOutcome,
{
    if !matches!(slot, "prepend" | "append") {
        return Err(ApplyError::new(
            "BAD_PARAM",
            "rule add --pos must be prepend or append",
            json!({ "pos": slot }),
        ));
    }
    let rule = normalize_rule_input(rule)?;
    let (_, mut doc) = load_current_document(paths)?;
    let slots = doc
        .rule_slots
        .get_or_insert_with(|| override_doc::RuleSlots {
            replace: doc.legacy_rules.take(),
            ..override_doc::RuleSlots::default()
        });
    let other = if slot == "prepend" {
        "append"
    } else {
        "prepend"
    };
    let other_list = if other == "prepend" {
        &slots.prepend
    } else {
        &slots.append
    };
    if other_list.contains(&rule) {
        return Err(ApplyError::new(
            "BAD_PARAM",
            format!("rule already exists in rules.{other}; remove it first"),
            json!({ "rule": rule, "slot": other }),
        ));
    }
    let target = if slot == "prepend" {
        &mut slots.prepend
    } else {
        &mut slots.append
    };
    if target.contains(&rule) {
        let canonical = override_doc::to_value(&doc);
        let report = ApplyReport {
            dry_run,
            valid: true,
            changed: false,
            applied: false,
            preflight_mode: "skipped",
            preflight_duration_ms: 0,
            issue: None,
            warnings: Vec::new(),
            unmatched_disable: Vec::new(),
            diff: json!({"added": [], "removed": [], "changed": []}),
            backup_written: false,
            existed_before: paths.override_json.is_file(),
            previous_raw: None,
        };
        return Ok((report, canonical));
    }
    target.push(rule);
    doc.structured = true;
    let canonical = override_doc::to_value(&doc);
    apply_candidate_with(paths, &canonical, dry_run, BackupPolicy::Rotate, preflight)
}

/// Removes a rule: with an explicit slot it only touches that slot; without a
/// slot it removes from `prepend`/`append`, or adds the rule to the exact
/// match `disable` list when it is not managed locally.
pub fn remove_rule_with<P>(
    paths: &RuntimePaths,
    rule: &str,
    pos: Option<&str>,
    dry_run: bool,
    preflight: P,
) -> Result<(ApplyReport, Value, &'static str), ApplyError>
where
    P: FnMut(&str) -> PreflightOutcome,
{
    if let Some(pos) = pos
        && !matches!(pos, "prepend" | "append" | "disable")
    {
        return Err(ApplyError::new(
            "BAD_PARAM",
            "rule remove --pos must be prepend, append or disable",
            json!({ "pos": pos }),
        ));
    }
    let rule = normalize_rule_input(rule)?;
    let (_, mut doc) = load_current_document(paths)?;
    let slots = doc
        .rule_slots
        .get_or_insert_with(|| override_doc::RuleSlots {
            replace: doc.legacy_rules.take(),
            ..override_doc::RuleSlots::default()
        });
    let mut changed = false;
    let mut touched_slot = "disable";
    match pos {
        Some("prepend") => {
            let before = slots.prepend.len();
            slots.prepend.retain(|item| item != &rule);
            changed = slots.prepend.len() != before;
            touched_slot = "prepend";
        }
        Some("append") => {
            let before = slots.append.len();
            slots.append.retain(|item| item != &rule);
            changed = slots.append.len() != before;
            touched_slot = "append";
        }
        Some("disable") => {
            let before = slots.disable.len();
            slots.disable.retain(|item| item != &rule);
            changed = slots.disable.len() != before;
            touched_slot = "disable";
        }
        _ => {
            let before_prepend = slots.prepend.len();
            slots.prepend.retain(|item| item != &rule);
            let before_append = slots.append.len();
            slots.append.retain(|item| item != &rule);
            let removed_managed =
                slots.prepend.len() != before_prepend || slots.append.len() != before_append;
            if removed_managed {
                changed = true;
                touched_slot = "prepend/append";
            } else if !slots.disable.contains(&rule) {
                slots.disable.push(rule);
                changed = true;
                touched_slot = "disable";
            }
        }
    }
    if !changed {
        let canonical = override_doc::to_value(&doc);
        let report = ApplyReport {
            dry_run,
            valid: true,
            changed: false,
            applied: false,
            preflight_mode: "skipped",
            preflight_duration_ms: 0,
            issue: None,
            warnings: Vec::new(),
            unmatched_disable: Vec::new(),
            diff: json!({"added": [], "removed": [], "changed": []}),
            backup_written: false,
            existed_before: paths.override_json.is_file(),
            previous_raw: None,
        };
        return Ok((report, canonical, touched_slot));
    }
    doc.structured = true;
    let canonical = override_doc::to_value(&doc);
    let (report, canonical) =
        apply_candidate_with(paths, &canonical, dry_run, BackupPolicy::Rotate, preflight)?;
    Ok((report, canonical, touched_slot))
}

/// Restores `override.json.bak` into `override.json` through the preflight
/// gate. The backup file itself is kept so the rollback is idempotent.
pub fn rollback_with<P>(
    paths: &RuntimePaths,
    dry_run: bool,
    mut preflight: P,
) -> Result<(ApplyReport, Value), ApplyError>
where
    P: FnMut(&str) -> PreflightOutcome,
{
    require_managed_json(paths)?;
    let backup = backup_path(paths);
    let raw = match fs::read_to_string(&backup) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(ApplyError::new(
                "NOT_FOUND",
                "runtime/override.json.bak does not exist",
                json!({ "backup": "runtime/override.json.bak" }),
            ));
        }
        Err(err) => {
            return Err(ApplyError::new(
                "INTERNAL",
                format!("cannot read override.json.bak: {err}"),
                json!({}),
            ));
        }
    };
    let map = read_json_object(&raw, "override.json.bak")?;
    let doc =
        override_doc::validate_document(&Value::Object(map)).map_err(override_error_to_apply)?;
    let canonical = override_doc::to_value(&doc);
    let current_raw = fs::read_to_string(&paths.override_json).unwrap_or_default();
    let outcome = preflight(&raw);
    let (warnings, unmatched_disable) = collect_warnings(paths, &doc, outcome.composed.as_deref());
    let diff = describe_diff(Some(&current_raw), &raw);
    let changed_any = current_raw != raw;
    if !outcome.valid {
        let message = outcome
            .issue
            .as_ref()
            .map(|issue| issue.summary.clone())
            .unwrap_or_else(|| "configuration preflight rejected".to_string());
        return Err(ApplyError::new(
            "CONFIG_REJECTED",
            message,
            json!({
                "dry_run": dry_run,
                "valid": false,
                "changed": changed_any,
                "applied": false,
                "preflight": {
                    "mode": outcome.mode,
                    "duration_ms": outcome.duration_ms,
                    "valid": false,
                    "issue": outcome.issue.as_ref().map(issue_json),
                },
                "warnings": warnings,
                "unmatched_disable": unmatched_disable,
                "diff": diff,
            }),
        ));
    }
    let mut applied = false;
    if !dry_run && changed_any {
        write_atomic(&paths.override_json, raw.as_bytes()).map_err(|err| {
            ApplyError::new(
                "INTERNAL",
                format!("cannot replace override.json: {err}"),
                json!({}),
            )
        })?;
        applied = true;
    }
    let report = ApplyReport {
        dry_run,
        valid: true,
        changed: changed_any,
        applied,
        preflight_mode: outcome.mode,
        preflight_duration_ms: outcome.duration_ms,
        issue: None,
        warnings,
        unmatched_disable,
        diff,
        backup_written: false,
        existed_before: paths.override_json.is_file(),
        previous_raw: Some(current_raw),
    };
    Ok((report, canonical))
}

/// Resets `override.json` to the v0.2.0-compatible empty document `{}` through
/// the full pipeline.
pub fn reset_with<P>(
    paths: &RuntimePaths,
    dry_run: bool,
    preflight: P,
) -> Result<(ApplyReport, Value), ApplyError>
where
    P: FnMut(&str) -> PreflightOutcome,
{
    apply_candidate_with(paths, &json!({}), dry_run, BackupPolicy::Rotate, preflight)
}

/// Summary of the active override for `weir override show` and the UI.
pub fn show_active(paths: &RuntimePaths) -> Result<Value, ApplyError> {
    let active = paths.active_override();
    let file = if active == paths.override_json {
        "runtime/override.json"
    } else {
        "runtime/override.yaml"
    };
    let raw = fs::read_to_string(&active).unwrap_or_default();
    let sha256 = sha256_hex(raw.as_bytes());
    let backup = backup_path(paths);
    let backup_exists = backup.is_file();
    let backup_sha256 = fs::read(&backup).ok().map(|bytes| sha256_hex(&bytes));
    let redacted = weir_diagnostics::redact_text(&raw);
    let truncated = redacted.chars().count() > 12_000;
    let content: String = redacted.chars().take(12_000).collect();
    if active != paths.override_json {
        return Ok(json!({
            "file": file,
            "sha256": sha256,
            "valid": null,
            "format": "yaml",
            "backup_exists": backup_exists,
            "backup_sha256": backup_sha256,
            "content": content,
            "truncated": truncated,
        }));
    }
    let parsed: Result<Value, _> = serde_json::from_str(&raw);
    let (valid, format, doc_summary, error) = match parsed {
        Ok(value) => match override_doc::validate_document(&value) {
            Ok(doc) => {
                let format = if doc.has_structured_payload() {
                    "structured"
                } else if doc.is_effectively_empty() {
                    "empty"
                } else {
                    "legacy"
                };
                (true, format, Some(document_summary(&doc)), None)
            }
            Err(err) => (
                false,
                "invalid",
                None,
                Some(
                    json!({"code": err.code, "field": err.field, "path": err.path, "message": err.summary}),
                ),
            ),
        },
        Err(_) if raw.trim().is_empty() => (
            true,
            "empty",
            Some(document_summary(&OverrideDocument::default())),
            None,
        ),
        Err(err) => (
            false,
            "invalid",
            None,
            Some(json!({"code": "INVALID_JSON", "message": format!("invalid JSON: {err}")})),
        ),
    };
    let mut out = json!({
        "file": file,
        "sha256": sha256,
        "valid": valid,
        "format": format,
        "backup_exists": backup_exists,
        "backup_sha256": backup_sha256,
        "content": content,
        "truncated": truncated,
    });
    if let Some(summary) = doc_summary {
        out["summary"] = summary;
    }
    if let Some(err) = error {
        out["error"] = err;
    }
    Ok(out)
}

fn document_summary(doc: &OverrideDocument) -> Value {
    let empty_slots = override_doc::RuleSlots::default();
    let slots = doc.rule_slots.as_ref().unwrap_or(&empty_slots);
    let legacy_rules: Vec<String> = doc.legacy_rules.clone().unwrap_or_default();
    json!({
        "schema_version": doc.schema_version,
        "structured": doc.structured,
        "legacy_keys": doc.legacy.keys().cloned().collect::<Vec<_>>(),
        "legacy_rules": legacy_rules,
        "rules": {
            "prepend": slots.prepend,
            "append": slots.append,
            "disable": slots.disable,
            "replace": slots.replace,
        },
        "overrides": {
            "mixed-port": doc.overrides.mixed_port,
            "port": doc.overrides.port,
            "socks-port": doc.overrides.socks_port,
            "allow-lan": doc.overrides.allow_lan,
            "dns": doc.overrides.dns.is_some(),
            "tun": doc.overrides.tun.as_ref().map(|t| t.keys().cloned().collect::<Vec<_>>()),
        },
    })
}

/// `weir override diff`: compares `override.json.bak` (before) with the
/// current file (after).
pub fn diff_active(paths: &RuntimePaths) -> Result<Value, ApplyError> {
    let backup = backup_path(paths);
    let has_backup = backup.is_file();
    let current_raw = fs::read_to_string(&paths.override_json).unwrap_or_default();
    let backup_raw = if has_backup {
        fs::read_to_string(&backup).ok()
    } else {
        None
    };
    let mut diff = describe_diff(backup_raw.as_deref(), &current_raw);
    diff["file"] = json!("runtime/override.json");
    diff["has_backup"] = json!(has_backup);
    Ok(diff)
}

/// Returns the structured `overrides.mixed-port` of the active override when
/// the document is valid; `None` falls back to the runtime mixed port.
pub fn effective_mixed_port(paths: &RuntimePaths) -> Option<u16> {
    if paths.active_override() != paths.override_json {
        return None;
    }
    let raw = fs::read_to_string(&paths.override_json).ok()?;
    let value: Value = serde_json::from_str(&raw).ok()?;
    let doc = override_doc::validate_document(&value).ok()?;
    doc.overrides.mixed_port
}

/// Read-only validation of an arbitrary candidate text (`override validate`).
pub fn validate_text_with<P>(
    paths: &RuntimePaths,
    candidate_text: &str,
    preflight: P,
) -> Result<Value, ApplyError>
where
    P: FnMut(&str) -> PreflightOutcome,
{
    let map = match read_json_object(candidate_text, "override candidate") {
        Ok(map) => map,
        Err(err) => {
            return Err(ApplyError::new(
                "CONFIG_REJECTED",
                err.message.clone(),
                json!({
                    "valid": false,
                    "preflight": {
                        "mode": "schema",
                        "duration_ms": 0,
                        "valid": false,
                        "issue": {
                            "file": "override.json",
                            "line": 1,
                            "column": 1,
                            "summary": err.message,
                            "detail": err.message,
                        },
                    },
                    "warnings": [],
                    "unmatched_disable": [],
                }),
            ));
        }
    };
    let doc =
        override_doc::validate_document(&Value::Object(map)).map_err(override_error_to_apply)?;
    let mut preflight = preflight;
    let outcome = preflight(candidate_text);
    let (warnings, unmatched_disable) = collect_warnings(paths, &doc, outcome.composed.as_deref());
    if !outcome.valid {
        let message = outcome
            .issue
            .as_ref()
            .map(|issue| issue.summary.clone())
            .unwrap_or_else(|| "configuration preflight rejected".to_string());
        return Err(ApplyError::new(
            "CONFIG_REJECTED",
            message,
            json!({
                "valid": false,
                "preflight": {
                    "mode": outcome.mode,
                    "duration_ms": outcome.duration_ms,
                    "valid": false,
                    "issue": outcome.issue.as_ref().map(issue_json),
                },
                "warnings": warnings,
                "unmatched_disable": unmatched_disable,
            }),
        ));
    }
    let format = if doc.has_structured_payload() {
        "structured"
    } else if doc.is_effectively_empty() {
        "empty"
    } else {
        "legacy"
    };
    Ok(json!({
        "valid": true,
        "format": format,
        "preflight": {
            "mode": outcome.mode,
            "duration_ms": outcome.duration_ms,
            "valid": true,
            "issue": null,
        },
        "warnings": warnings,
        "unmatched_disable": unmatched_disable,
        "summary": document_summary(&doc),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_paths(tag: &str) -> RuntimePaths {
        let root = std::env::temp_dir().join(format!(
            "weir-override-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let paths = RuntimePaths::new(root);
        paths.ensure_dirs().unwrap();
        paths
    }

    fn pass_preflight(_: &str) -> PreflightOutcome {
        PreflightOutcome {
            valid: true,
            mode: "mihomo_t",
            issue: None,
            duration_ms: 1,
            composed: None,
        }
    }

    fn failing_preflight(_: &str) -> PreflightOutcome {
        PreflightOutcome {
            valid: false,
            mode: "mihomo_t",
            issue: Some(ConfigIssueSnapshot {
                file: "override.json".to_string(),
                line: 1,
                column: 1,
                summary: "mihomo -t: bad rule".to_string(),
                detail: "parse error".to_string(),
            }),
            duration_ms: 2,
            composed: None,
        }
    }

    fn write_profile(paths: &RuntimePaths) {
        fs::write(
            &paths.profile_yaml,
            "proxies:\n- name: n1\n  type: ss\nproxy-groups:\n- name: Proxy\n  type: select\n  proxies: [n1]\nrules:\n- DOMAIN-SUFFIX,ads.test,REJECT\n- MATCH,DIRECT\n",
        )
        .unwrap();
    }

    #[test]
    fn protected_field_rejected_before_any_write() {
        let paths = temp_paths("protected");
        fs::write(&paths.override_json, "{\"dns\":{}}\n").unwrap();
        let candidate =
            json!({"schema_version": 1, "overrides": {"external-controller": "0.0.0.0:9090"}});
        let err = apply_candidate_with(
            &paths,
            &candidate,
            false,
            BackupPolicy::Rotate,
            pass_preflight,
        )
        .unwrap_err();
        assert_eq!(err.code, "PROTECTED_FIELD");
        assert_eq!(err.details["field"], "overrides");
        assert!(err.details["protected_fields"].is_array());
        assert_eq!(
            fs::read_to_string(&paths.override_json).unwrap(),
            "{\"dns\":{}}\n"
        );
        assert!(!backup_path(&paths).exists());
        let _ = fs::remove_dir_all(&paths.home);
    }

    #[test]
    fn dry_run_failure_never_writes_or_rotates_backup() {
        let paths = temp_paths("dryfail");
        write_profile(&paths);
        fs::write(&paths.override_json, "{\"dns\":{}}\n").unwrap();
        let candidate = json!({"schema_version": 1, "rules": {"prepend": ["DOMAIN,a.test,Proxy"]}});
        let err = apply_candidate_with(
            &paths,
            &candidate,
            false,
            BackupPolicy::Rotate,
            failing_preflight,
        )
        .unwrap_err();
        assert_eq!(err.code, "CONFIG_REJECTED");
        assert_eq!(err.details["applied"], false);
        assert_eq!(
            fs::read_to_string(&paths.override_json).unwrap(),
            "{\"dns\":{}}\n"
        );
        assert!(!backup_path(&paths).exists());

        let (report, _) = apply_candidate_with(
            &paths,
            &candidate,
            true,
            BackupPolicy::Rotate,
            failing_preflight,
        )
        .unwrap();
        assert!(report.dry_run);
        assert!(!report.valid);
        assert!(!report.applied);
        assert_eq!(
            fs::read_to_string(&paths.override_json).unwrap(),
            "{\"dns\":{}}\n"
        );
        assert!(!backup_path(&paths).exists());
        let _ = fs::remove_dir_all(&paths.home);
    }

    #[test]
    fn apply_writes_backup_then_atomic_replace_and_rollback_restores() {
        let paths = temp_paths("rollback");
        write_profile(&paths);
        let original = "{\"dns\":{\"enable\":true}}\n";
        fs::write(&paths.override_json, original).unwrap();

        let candidate = json!({
            "schema_version": 1,
            "rules": {"prepend": ["DOMAIN-SUFFIX,example.test,Proxy"]}
        });
        let (report, canonical) = apply_candidate_with(
            &paths,
            &candidate,
            false,
            BackupPolicy::Rotate,
            pass_preflight,
        )
        .unwrap();
        assert!(report.applied);
        assert!(report.backup_written);
        assert_eq!(canonical["schema_version"], 1);
        let first_written = fs::read_to_string(&paths.override_json).unwrap();
        let written: Value = serde_json::from_str(&first_written).unwrap();
        assert_eq!(
            written["rules"]["prepend"][0],
            "DOMAIN-SUFFIX,example.test,Proxy"
        );
        assert_eq!(fs::read_to_string(backup_path(&paths)).unwrap(), original);

        // Second apply rotates .bak to the first structured version.
        let candidate2 = json!({
            "schema_version": 1,
            "rules": {"prepend": ["DOMAIN-SUFFIX,example.test,Proxy"], "append": ["MATCH,DIRECT"]}
        });
        let (report2, _) = apply_candidate_with(
            &paths,
            &candidate2,
            false,
            BackupPolicy::Rotate,
            pass_preflight,
        )
        .unwrap();
        assert!(report2.applied);
        assert_eq!(
            fs::read_to_string(backup_path(&paths)).unwrap(),
            first_written
        );

        // Rollback restores the previous file byte-for-byte and keeps .bak.
        let backup_before = fs::read_to_string(backup_path(&paths)).unwrap();
        let (rb, rb_doc) = rollback_with(&paths, false, pass_preflight).unwrap();
        assert!(rb.applied);
        assert_eq!(
            fs::read_to_string(&paths.override_json).unwrap(),
            backup_before
        );
        assert_eq!(
            fs::read_to_string(backup_path(&paths)).unwrap(),
            backup_before
        );
        assert_eq!(
            rb_doc["rules"]["prepend"][0],
            "DOMAIN-SUFFIX,example.test,Proxy"
        );
        let _ = fs::remove_dir_all(&paths.home);
    }

    #[test]
    fn rule_add_remove_reset_flow_keeps_slots_consistent() {
        let paths = temp_paths("rules");
        write_profile(&paths);
        fs::write(&paths.override_json, "{}\n").unwrap();

        let (report, doc) = add_rule_with(
            &paths,
            "prepend",
            "DOMAIN,first.test,Proxy",
            false,
            pass_preflight,
        )
        .unwrap();
        assert!(report.applied);
        assert_eq!(doc["rules"]["prepend"], json!(["DOMAIN,first.test,Proxy"]));
        // Duplicate add in the same slot is a no-op without touching disk.
        let (dup, _) = add_rule_with(
            &paths,
            "prepend",
            "DOMAIN,first.test,Proxy",
            false,
            pass_preflight,
        )
        .unwrap();
        assert!(!dup.changed);
        assert!(!dup.applied);
        // Same rule in the other slot is rejected.
        let err = add_rule_with(
            &paths,
            "append",
            "DOMAIN,first.test,Proxy",
            false,
            pass_preflight,
        )
        .unwrap_err();
        assert_eq!(err.code, "BAD_PARAM");

        let (report, doc, _) = remove_rule_with(
            &paths,
            "DOMAIN,first.test,Proxy",
            None,
            false,
            pass_preflight,
        )
        .unwrap();
        assert!(report.applied);
        assert_eq!(
            doc,
            json!({}),
            "last structured rule removal normalizes to {{}}"
        );

        // Removing an upstream rule adds it to the exact-match disable slot.
        let (report, doc, slot) = remove_rule_with(
            &paths,
            "DOMAIN-SUFFIX,ads.test,REJECT",
            None,
            false,
            pass_preflight,
        )
        .unwrap();
        assert!(report.applied);
        assert_eq!(slot, "disable");
        assert_eq!(
            doc["rules"]["disable"],
            json!(["DOMAIN-SUFFIX,ads.test,REJECT"])
        );
        // With an explicit slot the disable entry can be removed again.
        let (report, doc, _) = remove_rule_with(
            &paths,
            "DOMAIN-SUFFIX,ads.test,REJECT",
            Some("disable"),
            false,
            pass_preflight,
        )
        .unwrap();
        assert!(report.applied);
        assert_eq!(doc, json!({}));

        let (reset, doc) = reset_with(&paths, false, pass_preflight).unwrap();
        assert!(reset.valid);
        assert_eq!(doc, json!({}));
        let _ = fs::remove_dir_all(&paths.home);
    }

    #[test]
    fn rule_target_warnings_flag_missing_groups_with_rollback_hint() {
        let paths = temp_paths("warn");
        write_profile(&paths);
        fs::write(&paths.override_json, "{}\n").unwrap();
        let candidate = json!({
            "schema_version": 1,
            "rules": {"prepend": ["DOMAIN,ok.test,Proxy", "DOMAIN,gone.test,GhostGroup"]}
        });
        let composed = json!({
            "proxy-groups": [{"name": "Proxy"}],
            "proxies": [{"name": "n1"}],
            "rules": ["DOMAIN,ok.test,Proxy", "DOMAIN,gone.test,GhostGroup"]
        });
        let preflight = |_: &str| PreflightOutcome {
            valid: true,
            mode: "mihomo_t",
            issue: None,
            duration_ms: 1,
            composed: Some(serde_json::to_string(&composed).unwrap()),
        };
        let (report, _) =
            apply_candidate_with(&paths, &candidate, false, BackupPolicy::Rotate, preflight)
                .unwrap();
        assert!(report.applied);
        assert_eq!(report.warnings.len(), 1);
        assert_eq!(report.warnings[0].target, "GhostGroup");
        assert!(report.warnings[0].message.contains("override rollback"));
        let _ = fs::remove_dir_all(&paths.home);
    }

    #[test]
    fn validate_reports_protected_fields_and_structural_fallback() {
        let paths = temp_paths("validate");
        write_profile(&paths);
        let err = validate_text_with(&paths, r#"{"secret":"x"}"#, pass_preflight).unwrap_err();
        assert_eq!(err.code, "PROTECTED_FIELD");
        let ok = validate_text_with(
            &paths,
            r#"{"schema_version":1,"rules":{"append":["MATCH,DIRECT"]}}"#,
            structural_preflight,
        )
        .unwrap();
        assert_eq!(ok["valid"], true);
        assert_eq!(ok["preflight"]["mode"], "structural_only");
        let bad = validate_text_with(&paths, "{not json", structural_preflight).unwrap_err();
        assert_eq!(bad.code, "CONFIG_REJECTED");
        assert_eq!(bad.details["preflight"]["valid"], false);
        assert_eq!(bad.details["preflight"]["mode"], "schema");
        let _ = fs::remove_dir_all(&paths.home);
    }

    #[test]
    fn effective_mixed_port_reads_only_valid_structured_override() {
        let paths = temp_paths("port");
        fs::write(
            &paths.override_json,
            r#"{"schema_version":1,"overrides":{"mixed-port":7890}}"#,
        )
        .unwrap();
        assert_eq!(effective_mixed_port(&paths), Some(7890));
        fs::write(&paths.override_json, r#"{"secret":"x"}"#).unwrap();
        assert_eq!(effective_mixed_port(&paths), None);
        fs::write(
            &paths.override_json,
            r#"{"schema_version":1,"rules":{"prepend":["MATCH,DIRECT"]}}"#,
        )
        .unwrap();
        assert_eq!(effective_mixed_port(&paths), None);
        let _ = fs::remove_dir_all(&paths.home);
    }

    #[test]
    fn undo_apply_restores_previous_bytes_or_removes_new_file() {
        let paths = temp_paths("undo");
        write_profile(&paths);
        fs::write(&paths.override_json, "{\"dns\":{}}\n").unwrap();
        let (report, _) = add_rule_with(
            &paths,
            "prepend",
            "DOMAIN,a.test,Proxy",
            false,
            pass_preflight,
        )
        .unwrap();
        assert!(report.applied);
        undo_apply(&paths, &report).unwrap();
        assert_eq!(
            fs::read_to_string(&paths.override_json).unwrap(),
            "{\"dns\":{}}\n"
        );

        fs::remove_file(&paths.override_json).unwrap();
        fs::remove_file(backup_path(&paths)).unwrap();
        let (report, _) = add_rule_with(
            &paths,
            "prepend",
            "DOMAIN,b.test,Proxy",
            false,
            pass_preflight,
        )
        .unwrap();
        assert!(paths.override_json.is_file());
        undo_apply(&paths, &report).unwrap();
        assert!(!paths.override_json.exists());
        let _ = fs::remove_dir_all(&paths.home);
    }
}
