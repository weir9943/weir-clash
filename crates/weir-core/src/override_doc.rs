//! Structured model for the declarative `runtime/override.json` layer.
//!
//! Two on-disk shapes are accepted:
//!
//! * Legacy flat v0.2.0 documents: an object whose top-level keys are drawn
//!   from `ALLOWED_OVERRIDE_FIELDS` (with a flat `rules` array replacing the
//!   subscription rules).
//! * Structured documents (`"schema_version": 1`) that add three rule slots
//!   (`rules.prepend`, `rules.append`, `rules.disable`), an optional
//!   `rules.replace` list for lossless migration of the legacy array, and a
//!   strictly allowlisted `overrides` object for controlled network fields.
//!
//! Protected control-plane fields (`external-controller*`, `secret`,
//! `external-ui*`, TUN service hash anchors and elevation paths) are rejected
//! everywhere with a structured error and never reach disk.

use serde::Serialize;
use serde_json::{Map, Value, json};
use weir_contract::{ALLOWED_OVERRIDE_FIELDS, PROTECTED_FIELDS};

pub const OVERRIDE_SCHEMA_VERSION: u64 = 1;
pub const STRUCTURED_TOP_KEYS: &[&str] = &["schema_version", "rules", "overrides"];
pub const RULE_SLOT_KEYS: &[&str] = &["prepend", "append", "disable", "replace"];

/// Control-plane fields and TUN service anchors that may never be overridden,
/// whether at the top level or inside the structured `overrides` object.
pub const PROTECTED_CONTROL_FIELDS: &[&str] = &[
    "external-controller",
    "external-controller-tls",
    "external-controller-unix",
    "external-controller-pipe",
    "external-controller-cors",
    "external-doh-server",
    "secret",
    "external-ui",
    "external-ui-url",
    "bind-address",
    "authentication",
    "listeners",
    "tunnels",
    "tun-service",
    "tun_service",
    "tun-service-path",
    "tun_service_path",
    "tun-service-hash",
    "tun_service_hash",
    "tun-service-sha256",
    "tun_service_sha256",
    "tun-hash",
    "tun_hash",
    "elevation-path",
    "elevation_path",
    "service-binary",
    "service_binary",
    "service-path",
    "service_path",
];

pub const CONTROLLED_OVERRIDE_KEYS: &[&str] = &[
    "mixed-port",
    "port",
    "socks-port",
    "allow-lan",
    "dns",
    "tun",
];

pub const CONTROLLED_TUN_KEYS: &[&str] = &[
    "stack",
    "mtu",
    "auto-route",
    "auto-detect-interface",
    "strict-route",
    "udp-timeout",
    "dns-hijack",
    "route-exclude-address",
    "endpoint-independent-nat",
    "gso",
];

const BUILTIN_RULE_TARGETS: &[&str] = &[
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "PASS",
    "COMPATIBLE",
    "GLOBAL",
];
const MAX_RULE_LEN: usize = 512;
const MIN_PORT: u64 = 1024;
const MAX_PORT: u64 = 65535;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverrideError {
    /// Structured error code: PROTECTED_FIELD, UNKNOWN_FIELD, INVALID_TYPE,
    /// INVALID_VALUE or UNSUPPORTED_SCHEMA.
    pub code: &'static str,
    /// Top-level key to locate in the source text, when available.
    pub field: Option<String>,
    /// Dotted path of the offending field (for details payloads).
    pub path: Option<String>,
    pub summary: String,
    pub detail: String,
}

impl OverrideError {
    fn new(
        code: &'static str,
        field: Option<&str>,
        path: Option<String>,
        summary: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            code,
            field: field.map(str::to_string),
            path,
            summary: summary.into(),
            detail: detail.into(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuleSlots {
    pub prepend: Vec<String>,
    pub append: Vec<String>,
    pub disable: Vec<String>,
    /// Legacy full-replacement list migrated from the flat `rules` array.
    pub replace: Option<Vec<String>>,
}

impl RuleSlots {
    pub fn is_empty(&self) -> bool {
        self.prepend.is_empty()
            && self.append.is_empty()
            && self.disable.is_empty()
            && self.replace.is_none()
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ControlledOverrides {
    pub mixed_port: Option<u16>,
    pub port: Option<u16>,
    pub socks_port: Option<u16>,
    pub allow_lan: Option<bool>,
    pub dns: Option<Map<String, Value>>,
    pub tun: Option<Map<String, Value>>,
}

impl ControlledOverrides {
    pub fn is_empty(&self) -> bool {
        self.mixed_port.is_none()
            && self.port.is_none()
            && self.socks_port.is_none()
            && self.allow_lan.is_none()
            && self.dns.is_none()
            && self.tun.is_none()
    }
}

#[derive(Clone, Debug, Default)]
pub struct OverrideDocument {
    /// Legacy top-level mihomo keys (never contains `rules`, `schema_version`
    /// or `overrides`).
    pub legacy: Map<String, Value>,
    pub schema_version: Option<u64>,
    /// Flat `rules` array from a legacy v0.2.0 document.
    pub legacy_rules: Option<Vec<String>>,
    /// Structured rule slots; `None` when the document uses a flat array or
    /// has no rules key at all.
    pub rule_slots: Option<RuleSlots>,
    pub overrides: ControlledOverrides,
    /// True when the document uses any structured key.
    pub structured: bool,
}

impl OverrideDocument {
    pub fn has_structured_payload(&self) -> bool {
        let slots_present = self
            .rule_slots
            .as_ref()
            .is_some_and(|slots| !slots.is_empty());
        slots_present || !self.overrides.is_empty()
    }

    pub fn is_effectively_empty(&self) -> bool {
        self.legacy.is_empty() && self.legacy_rules.is_none() && !self.has_structured_payload()
    }

    pub fn slot_rules(&self, slot: &str) -> Vec<String> {
        let Some(slots) = self.rule_slots.as_ref() else {
            return Vec::new();
        };
        match slot {
            "prepend" => slots.prepend.clone(),
            "append" => slots.append.clone(),
            "disable" => slots.disable.clone(),
            "replace" => slots.replace.clone().unwrap_or_default(),
            _ => Vec::new(),
        }
    }
}

fn protected_control_detail(field: &str) -> String {
    format!(
        "`{field}` is locked by Weir and cannot be overridden. Protected control-plane fields: {}.",
        PROTECTED_CONTROL_FIELDS.join(", ")
    )
}

fn invalid_rule(field: &str, index: usize, reason: &str) -> OverrideError {
    OverrideError::new(
        "INVALID_VALUE",
        field.split('.').next(),
        Some(format!("{field}[{index}]")),
        format!("invalid rule in `{field}[{index}]`: {reason}"),
        "Rules must be non-empty single-line strings in mihomo `TYPE,payload,target` form."
            .to_string(),
    )
}

fn parse_rule_list(value: &Value, field: &str) -> Result<Vec<String>, OverrideError> {
    let Some(items) = value.as_array() else {
        return Err(OverrideError::new(
            "INVALID_TYPE",
            field.split('.').next(),
            Some(field.to_string()),
            format!("invalid type for `{field}`: expected array of rule strings"),
            "Rule slots are arrays of non-empty mihomo rule strings.".to_string(),
        ));
    };
    let mut out = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let Some(raw) = item.as_str() else {
            return Err(invalid_rule(field, index, "expected a string"));
        };
        let rule = raw.trim();
        if rule.is_empty() {
            return Err(invalid_rule(field, index, "rule must not be empty"));
        }
        if rule.chars().count() > MAX_RULE_LEN {
            return Err(invalid_rule(
                field,
                index,
                &format!("rule exceeds {MAX_RULE_LEN} characters"),
            ));
        }
        if rule.chars().any(|ch| ch.is_control()) {
            return Err(invalid_rule(
                field,
                index,
                "rule must not contain control characters or line breaks",
            ));
        }
        if !rule.contains(',') {
            return Err(invalid_rule(
                field,
                index,
                "expected mihomo rule form `TYPE,payload,target`",
            ));
        }
        out.push(rule.to_string());
    }
    Ok(out)
}

fn parse_port(value: &Value, path: &str) -> Result<u16, OverrideError> {
    let Some(number) = value.as_u64() else {
        return Err(OverrideError::new(
            "INVALID_TYPE",
            Some("overrides"),
            Some(path.to_string()),
            format!("invalid type for `{path}`: expected integer port"),
            format!("Ports must be integers in {MIN_PORT}..={MAX_PORT}."),
        ));
    };
    if !(MIN_PORT..=MAX_PORT).contains(&number) {
        return Err(OverrideError::new(
            "INVALID_VALUE",
            Some("overrides"),
            Some(path.to_string()),
            format!("`{path}` must be between {MIN_PORT} and {MAX_PORT}"),
            "Only unprivileged TCP ports are accepted.".to_string(),
        ));
    }
    Ok(number as u16)
}

fn parse_string_list(value: &Value, path: &str) -> Result<(), OverrideError> {
    let Some(items) = value.as_array() else {
        return Err(OverrideError::new(
            "INVALID_TYPE",
            Some("overrides"),
            Some(path.to_string()),
            format!("invalid type for `{path}`: expected array of strings"),
            "Expected a list of non-empty single-line strings.".to_string(),
        ));
    };
    if items.iter().all(|item| {
        item.as_str()
            .is_some_and(|s| !s.trim().is_empty() && !s.chars().any(|c| c.is_control()))
    }) {
        Ok(())
    } else {
        Err(OverrideError::new(
            "INVALID_VALUE",
            Some("overrides"),
            Some(path.to_string()),
            format!("every entry in `{path}` must be a non-empty single-line string"),
            "Empty, non-string or control-character entries are rejected.".to_string(),
        ))
    }
}

fn parse_controlled_tun(value: &Value) -> Result<Map<String, Value>, OverrideError> {
    let Some(tun) = value.as_object() else {
        return Err(OverrideError::new(
            "INVALID_TYPE",
            Some("overrides"),
            Some("overrides.tun".to_string()),
            "invalid type for `overrides.tun`: expected object".to_string(),
            format!("Allowed keys: {}.", CONTROLLED_TUN_KEYS.join(", ")),
        ));
    };
    let mut out = Map::new();
    for (key, val) in tun {
        let path = format!("overrides.tun.{key}");
        if PROTECTED_CONTROL_FIELDS.contains(&key.as_str()) {
            return Err(OverrideError::new(
                "PROTECTED_FIELD",
                Some("overrides"),
                Some(path.clone()),
                format!("protected field `{key}` cannot be overridden"),
                protected_control_detail(key),
            ));
        }
        if !CONTROLLED_TUN_KEYS.contains(&key.as_str()) {
            return Err(OverrideError::new(
                "UNKNOWN_FIELD",
                Some("overrides"),
                Some(path.clone()),
                format!("unknown field `overrides.tun.{key}`"),
                format!(
                    "Controlled TUN keys: {}. `enable` and `device` stay owned by Weir.",
                    CONTROLLED_TUN_KEYS.join(", ")
                ),
            ));
        }
        match key.as_str() {
            "stack" => {
                let Some(text) = val.as_str() else {
                    return Err(OverrideError::new(
                        "INVALID_TYPE",
                        Some("overrides"),
                        Some(path),
                        "invalid type for `overrides.tun.stack`: expected string".to_string(),
                        "Allowed values: system, gvisor, mixed.".to_string(),
                    ));
                };
                let lower = text.trim().to_ascii_lowercase();
                if !matches!(lower.as_str(), "system" | "gvisor" | "mixed") {
                    return Err(OverrideError::new(
                        "INVALID_VALUE",
                        Some("overrides"),
                        Some(path),
                        "`overrides.tun.stack` must be system, gvisor or mixed".to_string(),
                        "Unknown TUN stacks are rejected before preflight.".to_string(),
                    ));
                }
                out.insert(key.clone(), json!(lower));
            }
            "mtu" => {
                let Some(number) = val.as_u64() else {
                    return Err(OverrideError::new(
                        "INVALID_TYPE",
                        Some("overrides"),
                        Some(path),
                        "invalid type for `overrides.tun.mtu`: expected integer".to_string(),
                        "MTU must be an integer in 576..=65535.".to_string(),
                    ));
                };
                if !(576..=65535).contains(&number) {
                    return Err(OverrideError::new(
                        "INVALID_VALUE",
                        Some("overrides"),
                        Some(path),
                        "`overrides.tun.mtu` must be between 576 and 65535".to_string(),
                        "Out-of-range MTU values break the virtual adapter.".to_string(),
                    ));
                }
                out.insert(key.clone(), json!(number));
            }
            "udp-timeout" => {
                let Some(number) = val.as_u64() else {
                    return Err(OverrideError::new(
                        "INVALID_TYPE",
                        Some("overrides"),
                        Some(path),
                        "invalid type for `overrides.tun.udp-timeout`: expected integer"
                            .to_string(),
                        "UDP timeout must be an integer in 1..=600 seconds.".to_string(),
                    ));
                };
                if !(1..=600).contains(&number) {
                    return Err(OverrideError::new(
                        "INVALID_VALUE",
                        Some("overrides"),
                        Some(path),
                        "`overrides.tun.udp-timeout` must be between 1 and 600".to_string(),
                        "Out-of-range UDP timeouts are rejected.".to_string(),
                    ));
                }
                out.insert(key.clone(), json!(number));
            }
            "auto-route"
            | "auto-detect-interface"
            | "strict-route"
            | "endpoint-independent-nat"
            | "gso" => {
                let Some(flag) = val.as_bool() else {
                    return Err(OverrideError::new(
                        "INVALID_TYPE",
                        Some("overrides"),
                        Some(path.clone()),
                        format!("invalid type for `{path}`: expected boolean"),
                        "TUN switches accept only true or false.".to_string(),
                    ));
                };
                out.insert(key.clone(), json!(flag));
            }
            "dns-hijack" | "route-exclude-address" => {
                parse_string_list(val, &path)?;
                out.insert(key.clone(), val.clone());
            }
            _ => {}
        }
    }
    Ok(out)
}

fn parse_controlled_overrides(value: &Value) -> Result<ControlledOverrides, OverrideError> {
    let Some(map) = value.as_object() else {
        return Err(OverrideError::new(
            "INVALID_TYPE",
            Some("overrides"),
            Some("overrides".to_string()),
            "invalid type for `overrides`: expected object".to_string(),
            format!("Allowed keys: {}.", CONTROLLED_OVERRIDE_KEYS.join(", ")),
        ));
    };
    let mut out = ControlledOverrides::default();
    for (key, val) in map {
        let path = format!("overrides.{key}");
        if PROTECTED_CONTROL_FIELDS.contains(&key.as_str()) {
            return Err(OverrideError::new(
                "PROTECTED_FIELD",
                Some("overrides"),
                Some(path),
                format!("protected field `{key}` cannot be overridden"),
                protected_control_detail(key),
            ));
        }
        match key.as_str() {
            "mixed-port" => out.mixed_port = Some(parse_port(val, &path)?),
            "port" => out.port = Some(parse_port(val, &path)?),
            "socks-port" => out.socks_port = Some(parse_port(val, &path)?),
            "allow-lan" => {
                let Some(flag) = val.as_bool() else {
                    return Err(OverrideError::new(
                        "INVALID_TYPE",
                        Some("overrides"),
                        Some(path),
                        "invalid type for `overrides.allow-lan`: expected boolean".to_string(),
                        "allow-lan accepts only true or false.".to_string(),
                    ));
                };
                out.allow_lan = Some(flag);
            }
            "dns" => {
                let Some(dns) = val.as_object() else {
                    return Err(OverrideError::new(
                        "INVALID_TYPE",
                        Some("overrides"),
                        Some(path),
                        "invalid type for `overrides.dns`: expected object".to_string(),
                        "DNS overrides are merged over the subscription DNS object.".to_string(),
                    ));
                };
                for dns_key in dns.keys() {
                    if PROTECTED_CONTROL_FIELDS.contains(&dns_key.as_str()) {
                        return Err(OverrideError::new(
                            "PROTECTED_FIELD",
                            Some("overrides"),
                            Some(format!("overrides.dns.{dns_key}")),
                            format!("protected field `{dns_key}` cannot be overridden"),
                            protected_control_detail(dns_key),
                        ));
                    }
                }
                out.dns = Some(dns.clone());
            }
            "tun" => out.tun = Some(parse_controlled_tun(val)?),
            other => {
                return Err(OverrideError::new(
                    "UNKNOWN_FIELD",
                    Some("overrides"),
                    Some(path),
                    format!("unknown field `overrides.{other}`"),
                    format!(
                        "Controlled override keys: {}. Protected fields are always rejected.",
                        CONTROLLED_OVERRIDE_KEYS.join(", ")
                    ),
                ));
            }
        }
    }
    Ok(out)
}

/// Validates a legacy top-level field value; mirrors the Contract v1 checks.
pub fn validate_legacy_type(key: &str, value: &Value) -> Result<(), &'static str> {
    match key {
        "dns" | "sniffer" | "rule-providers" | "proxy-providers" | "tun" | "hosts" | "geox-url" => {
            if value.is_object() {
                Ok(())
            } else {
                Err("expected object")
            }
        }
        "rules" => {
            let Some(items) = value.as_array() else {
                return Err("expected array of rule strings");
            };
            if items
                .iter()
                .all(|item| item.as_str().is_some_and(|s| !s.trim().is_empty()))
            {
                Ok(())
            } else {
                Err("every rule must be a non-empty string")
            }
        }
        "proxies" | "proxy-groups" => {
            let Some(items) = value.as_array() else {
                return Err("expected array of objects");
            };
            if items.iter().all(Value::is_object) {
                Ok(())
            } else {
                Err("every entry must be an object")
            }
        }
        "unified-delay" | "tcp-concurrent" => {
            if value.is_boolean() {
                Ok(())
            } else {
                Err("expected boolean")
            }
        }
        "find-process-mode" | "global-client-fingerprint" | "geodata-loader" => {
            if value.is_string() {
                Ok(())
            } else {
                Err("expected string")
            }
        }
        "keep-alive-interval" => {
            if value.is_number() {
                Ok(())
            } else {
                Err("expected number")
            }
        }
        _ => Ok(()),
    }
}

fn parse_rule_slots(value: &Value) -> Result<RuleSlots, OverrideError> {
    let Some(map) = value.as_object() else {
        return Err(OverrideError::new(
            "INVALID_TYPE",
            Some("rules"),
            Some("rules".to_string()),
            "invalid type for `rules`: expected object or array of rule strings".to_string(),
            "Structured rules use {prepend, append, disable}; the legacy array form stays accepted."
                .to_string(),
        ));
    };
    let mut slots = RuleSlots::default();
    for (key, val) in map {
        let path = format!("rules.{key}");
        match key.as_str() {
            "prepend" => slots.prepend = parse_rule_list(val, &path)?,
            "append" => slots.append = parse_rule_list(val, &path)?,
            "disable" => slots.disable = parse_rule_list(val, &path)?,
            "replace" => slots.replace = Some(parse_rule_list(val, &path)?),
            other => {
                return Err(OverrideError::new(
                    "UNKNOWN_FIELD",
                    Some("rules"),
                    Some(path),
                    format!("unknown field `rules.{other}`"),
                    format!("Allowed rule slot keys: {}.", RULE_SLOT_KEYS.join(", ")),
                ));
            }
        }
    }
    Ok(slots)
}

/// Parses and validates an override document object.
pub fn parse_document(root: &Map<String, Value>) -> Result<OverrideDocument, OverrideError> {
    let mut doc = OverrideDocument::default();
    for (key, value) in root {
        match key.as_str() {
            "schema_version" => {
                let Some(version) = value.as_u64() else {
                    return Err(OverrideError::new(
                        "INVALID_TYPE",
                        Some("schema_version"),
                        Some("schema_version".to_string()),
                        "invalid type for `schema_version`: expected integer 1".to_string(),
                        "Only schema_version 1 is supported.".to_string(),
                    ));
                };
                if version != OVERRIDE_SCHEMA_VERSION {
                    return Err(OverrideError::new(
                        "UNSUPPORTED_SCHEMA",
                        Some("schema_version"),
                        Some("schema_version".to_string()),
                        format!("unsupported override schema_version `{version}`"),
                        format!("Supported version: {OVERRIDE_SCHEMA_VERSION}."),
                    ));
                }
                doc.schema_version = Some(version);
                doc.structured = true;
            }
            "rules" => match value {
                Value::Array(_) => {
                    doc.legacy_rules = Some(parse_rule_list(value, "rules")?);
                }
                Value::Object(_) => {
                    doc.rule_slots = Some(parse_rule_slots(value)?);
                    doc.structured = true;
                }
                _ => {
                    return Err(OverrideError::new(
                        "INVALID_TYPE",
                        Some("rules"),
                        Some("rules".to_string()),
                        "invalid type for `rules`: expected object or array of rule strings".to_string(),
                        "Structured rules use {prepend, append, disable}; the legacy array form stays accepted."
                            .to_string(),
                    ));
                }
            },
            "overrides" => {
                doc.overrides = parse_controlled_overrides(value)?;
                doc.structured = true;
            }
            other => {
                if PROTECTED_FIELDS.contains(&other) || PROTECTED_CONTROL_FIELDS.contains(&other) {
                    return Err(OverrideError::new(
                        "PROTECTED_FIELD",
                        Some(other),
                        Some(other.to_string()),
                        format!("protected field `{other}` cannot be overridden"),
                        "Weir locks service control-plane fields and TUN anchors on every apply; use overrides.* for supported network fields."
                            .to_string(),
                    ));
                }
                if !ALLOWED_OVERRIDE_FIELDS.contains(&other) {
                    let summary = match nearest_override_key(other) {
                        Some(candidate) => {
                            format!("unknown field `{other}` — did you mean `{candidate}`?")
                        }
                        None => format!("unknown field `{other}`"),
                    };
                    return Err(OverrideError::new(
                        "UNKNOWN_FIELD",
                        Some(other),
                        Some(other.to_string()),
                        summary,
                        "Contract v1 schema rejects unknown top-level keys before touching the core."
                            .to_string(),
                    ));
                }
                if let Err(detail) = validate_legacy_type(other, value) {
                    return Err(OverrideError::new(
                        "INVALID_TYPE",
                        Some(other),
                        Some(other.to_string()),
                        format!("invalid type for `{other}`: {detail}"),
                        "Contract v1 schema checked before temp compose and mihomo -t.".to_string(),
                    ));
                }
                if (other == "rule-providers" || other == "proxy-providers")
                    && let Err(detail) =
                        crate::subscription::validate_provider_section_json(other, value)
                {
                    return Err(OverrideError::new(
                        "INVALID_VALUE",
                        Some(other),
                        Some(other.to_string()),
                        format!("unsafe provider configuration: {detail}"),
                        "Provider entries must use type: http with a public http(s) URL; local, private and reserved hosts are rejected.".to_string(),
                    ));
                }
                doc.legacy.insert(key.clone(), value.clone());
            }
        }
    }
    Ok(doc)
}

pub fn validate_document(value: &Value) -> Result<OverrideDocument, OverrideError> {
    let Some(root) = value.as_object() else {
        return Err(OverrideError::new(
            "INVALID_TYPE",
            None,
            None,
            "top-level override must be an object".to_string(),
            "Contract v1 override is a JSON/YAML object of allowed keys.".to_string(),
        ));
    };
    parse_document(root)
}

/// Serializes a document back to its canonical on-disk JSON value. Legacy-only
/// documents keep the v0.2.0 flat shape; structured keys appear only when
/// structured features are actually used, and an empty document writes `{}`.
pub fn to_value(doc: &OverrideDocument) -> Value {
    let mut out = Map::new();
    if !doc.has_structured_payload() && doc.legacy_rules.is_some() {
        // Pure legacy replacement rules: stay flat for v0.2.0 readability.
        for (key, value) in &doc.legacy {
            out.insert(key.clone(), value.clone());
        }
        if let Some(rules) = &doc.legacy_rules {
            out.insert("rules".into(), json!(rules));
        }
        return Value::Object(out);
    }
    if !doc.has_structured_payload() {
        for (key, value) in &doc.legacy {
            out.insert(key.clone(), value.clone());
        }
        return Value::Object(out);
    }
    out.insert("schema_version".into(), json!(OVERRIDE_SCHEMA_VERSION));
    for (key, value) in &doc.legacy {
        out.insert(key.clone(), value.clone());
    }
    if let Some(slots) = &doc.rule_slots {
        let mut rules = Map::new();
        if let Some(replace) = &slots.replace {
            rules.insert("replace".into(), json!(replace));
        }
        if !slots.prepend.is_empty() {
            rules.insert("prepend".into(), json!(slots.prepend));
        }
        if !slots.append.is_empty() {
            rules.insert("append".into(), json!(slots.append));
        }
        if !slots.disable.is_empty() {
            rules.insert("disable".into(), json!(slots.disable));
        }
        if !rules.is_empty() {
            out.insert("rules".into(), Value::Object(rules));
        }
    }
    let mut overrides = Map::new();
    if let Some(port) = doc.overrides.mixed_port {
        overrides.insert("mixed-port".into(), json!(port));
    }
    if let Some(port) = doc.overrides.port {
        overrides.insert("port".into(), json!(port));
    }
    if let Some(port) = doc.overrides.socks_port {
        overrides.insert("socks-port".into(), json!(port));
    }
    if let Some(allow_lan) = doc.overrides.allow_lan {
        overrides.insert("allow-lan".into(), json!(allow_lan));
    }
    if let Some(dns) = &doc.overrides.dns {
        overrides.insert("dns".into(), Value::Object(dns.clone()));
    }
    if let Some(tun) = &doc.overrides.tun {
        overrides.insert("tun".into(), Value::Object(tun.clone()));
    }
    if !overrides.is_empty() {
        out.insert("overrides".into(), Value::Object(overrides));
    }
    Value::Object(out)
}

fn deep_merge_into(base: &mut Map<String, Value>, overlay: &Map<String, Value>) {
    for (key, value) in overlay {
        match (base.get_mut(key), value) {
            (Some(Value::Object(existing)), Value::Object(incoming)) => {
                deep_merge_into(existing, incoming);
            }
            _ => {
                base.insert(key.clone(), value.clone());
            }
        }
    }
}

/// Merges `overrides.dns` over the composed DNS object. `dns.listen` is never
/// honored: Weir does not bind a DNS listener, so external listener addresses
/// are dropped instead of rejected.
pub fn merge_dns_into_composed(composed: &mut Map<String, Value>, doc: &OverrideDocument) {
    let Some(overlay) = &doc.overrides.dns else {
        return;
    };
    let mut base = composed
        .get("dns")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    deep_merge_into(&mut base, overlay);
    base.remove("listen");
    composed.insert("dns".into(), Value::Object(base));
}

/// Merges `overrides.tun` over the composed TUN object.
pub fn merge_tun_into_composed(composed: &mut Map<String, Value>, doc: &OverrideDocument) {
    let Some(overlay) = &doc.overrides.tun else {
        return;
    };
    let mut base = composed
        .get("tun")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    for (key, value) in overlay {
        base.insert(key.clone(), value.clone());
    }
    composed.insert("tun".into(), Value::Object(base));
}

/// Synthetic root map combining legacy keys with structured dns/tun overlays,
/// used by geodata defaults and TUN linkage so explicit override values win.
pub fn effective_override_root(doc: &OverrideDocument) -> Map<String, Value> {
    let mut root = doc.legacy.clone();
    if let Some(overlay) = &doc.overrides.dns {
        let mut base = root
            .get("dns")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        deep_merge_into(&mut base, overlay);
        base.remove("listen");
        root.insert("dns".into(), Value::Object(base));
    }
    if let Some(dns) = root.get_mut("dns").and_then(Value::as_object_mut) {
        dns.remove("listen");
    }
    if let Some(overlay) = &doc.overrides.tun {
        let mut base = root
            .get("tun")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        for (key, value) in overlay {
            base.insert(key.clone(), value.clone());
        }
        root.insert("tun".into(), Value::Object(base));
    }
    root
}

/// Applies controlled listener/allow-lan overrides after the locked fields are
/// written. The control API port and `secret`/`external-controller*` remain
/// owned by Weir; collisions with the API port or between listeners reject.
pub fn apply_controlled_network_fields(
    composed: &mut Map<String, Value>,
    doc: &OverrideDocument,
    cfg_mixed_port: u16,
    api_port: u16,
) -> Result<(), String> {
    let effective_mixed = doc.overrides.mixed_port.unwrap_or(cfg_mixed_port);
    if effective_mixed == api_port {
        return Err(format!(
            "mixed-port {effective_mixed} collides with the Weir control API port"
        ));
    }
    if let Some(port) = doc.overrides.port {
        if port == api_port {
            return Err(format!(
                "port {port} collides with the Weir control API port"
            ));
        }
        if port == effective_mixed {
            return Err(format!("port {port} collides with mixed-port"));
        }
    }
    if let Some(socks) = doc.overrides.socks_port {
        if socks == api_port {
            return Err(format!(
                "socks-port {socks} collides with the Weir control API port"
            ));
        }
        if socks == effective_mixed {
            return Err(format!("socks-port {socks} collides with mixed-port"));
        }
        if doc.overrides.port == Some(socks) {
            return Err(format!("socks-port {socks} collides with port"));
        }
    }
    composed.insert("mixed-port".into(), json!(effective_mixed));
    if let Some(port) = doc.overrides.port {
        composed.insert("port".into(), json!(port));
    }
    if let Some(socks) = doc.overrides.socks_port {
        composed.insert("socks-port".into(), json!(socks));
    }
    match doc.overrides.allow_lan {
        Some(true) => {
            composed.insert("allow-lan".into(), json!(true));
            composed.insert("bind-address".into(), json!("*"));
        }
        Some(false) => {
            composed.insert("allow-lan".into(), json!(false));
            composed.insert("bind-address".into(), json!("127.0.0.1"));
        }
        None => {}
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize)]
pub struct RuleEntry {
    pub rule: String,
    pub origin: &'static str,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct EffectiveRules {
    pub entries: Vec<RuleEntry>,
    pub disabled_matched: Vec<String>,
    pub unmatched_disable: Vec<String>,
}

/// Computes effective rules from upstream (subscription) rules and the
/// document's rule configuration:
/// `prepend + (upstream minus disabled) + append`.
/// A `rules.replace` list (or a legacy flat array) replaces the upstream list.
pub fn effective_rules(upstream_rules: &[String], doc: &OverrideDocument) -> EffectiveRules {
    let mut result = EffectiveRules::default();
    if let Some(slots) = &doc.rule_slots {
        let base: Vec<(String, &'static str)> = match &slots.replace {
            Some(replace) => replace.iter().map(|r| (r.clone(), "replace")).collect(),
            None => upstream_rules
                .iter()
                .map(|r| (r.clone(), "profile"))
                .collect(),
        };
        let mut kept: Vec<(String, &'static str)> = Vec::with_capacity(base.len());
        for (rule, origin) in base {
            let trimmed = rule.trim();
            if slots.disable.iter().any(|d| d == trimmed) {
                result.disabled_matched.push(rule);
            } else {
                kept.push((rule, origin));
            }
        }
        for entry in &slots.disable {
            if !result.disabled_matched.iter().any(|m| m == entry) {
                result.unmatched_disable.push(entry.clone());
            }
        }
        result
            .entries
            .extend(slots.prepend.iter().map(|rule| RuleEntry {
                rule: rule.clone(),
                origin: "prepend",
            }));
        result.entries.extend(
            kept.into_iter()
                .map(|(rule, origin)| RuleEntry { rule, origin }),
        );
        result
            .entries
            .extend(slots.append.iter().map(|rule| RuleEntry {
                rule: rule.clone(),
                origin: "append",
            }));
    } else if let Some(legacy) = &doc.legacy_rules {
        result.entries.extend(legacy.iter().map(|rule| RuleEntry {
            rule: rule.clone(),
            origin: "replace",
        }));
    } else {
        result
            .entries
            .extend(upstream_rules.iter().map(|rule| RuleEntry {
                rule: rule.clone(),
                origin: "profile",
            }));
    }
    result
}

pub fn effective_rule_strings(upstream_rules: &[String], doc: &OverrideDocument) -> Vec<String> {
    effective_rules(upstream_rules, doc)
        .entries
        .into_iter()
        .map(|entry| entry.rule)
        .collect()
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct RuleWarning {
    pub rule: String,
    pub target: String,
    pub message: String,
}

/// Extracts the target group of a simple mihomo rule. Logical rules
/// (`AND`/`OR`/`NOT` with parentheses) are skipped.
pub fn rule_target(rule: &str) -> Option<String> {
    let trimmed = rule.trim();
    if trimmed.is_empty() || trimmed.contains('(') {
        return None;
    }
    let parts: Vec<&str> = trimmed.split(',').map(str::trim).collect();
    if parts.len() < 2 {
        return None;
    }
    let kind = parts[0].to_ascii_uppercase();
    let target = if matches!(kind.as_str(), "MATCH" | "FINAL") {
        parts.get(1)?
    } else {
        parts.get(2)?
    };
    let target = target.trim();
    if target.is_empty() || target.eq_ignore_ascii_case("no-resolve") {
        return None;
    }
    Some(target.to_string())
}

/// Returns warnings for effective rules whose target is neither a built-in
/// action nor a proxy-group/proxy present in the currently composed config.
pub fn rule_target_warnings(
    composed: &Map<String, Value>,
    upstream_rules: Option<&[String]>,
    doc: &OverrideDocument,
    limit: usize,
) -> Vec<RuleWarning> {
    let mut known: std::collections::BTreeSet<String> = BUILTIN_RULE_TARGETS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    if let Some(Value::Array(groups)) = composed.get("proxy-groups") {
        for group in groups {
            if let Some(name) = group.get("name").and_then(Value::as_str) {
                known.insert(name.to_string());
            }
        }
    }
    if let Some(Value::Array(proxies)) = composed.get("proxies") {
        for proxy in proxies {
            if let Some(name) = proxy.get("name").and_then(Value::as_str) {
                known.insert(name.to_string());
            }
        }
    }
    let effective = effective_rules(upstream_rules.unwrap_or(&[]), doc);
    let mut warnings = Vec::new();
    for entry in &effective.entries {
        if warnings.len() >= limit {
            break;
        }
        // Managed additions are the rules most likely to drift after a
        // subscription switch; check them first, then the rest.
        if entry.origin == "profile" {
            continue;
        }
        if let Some(target) = rule_target(&entry.rule)
            && !known.contains(&target)
        {
            warnings.push(RuleWarning {
                rule: entry.rule.clone(),
                target: target.clone(),
                message: format!(
                    "rule target `{target}` was not found in the current subscription; add it to proxy-groups/proxies or run `weir override rollback` to restore override.json.bak"
                ),
            });
        }
    }
    warnings
}

fn nearest_override_key(key: &str) -> Option<&'static str> {
    let mut best: Option<(&'static str, usize, usize)> = None;
    let structured = ["schema_version", "rules", "overrides"];
    for candidate in ALLOWED_OVERRIDE_FIELDS
        .iter()
        .copied()
        .chain(structured.iter().copied())
    {
        let distance = levenshtein(key, candidate);
        if distance <= 3 {
            let prefix = key
                .bytes()
                .zip(candidate.bytes())
                .take_while(|(a, b)| a == b)
                .count();
            let better = match best {
                None => true,
                Some((_, best_distance, best_prefix)) => {
                    distance < best_distance || (distance == best_distance && prefix > best_prefix)
                }
            };
            if better {
                best = Some((candidate, distance, prefix));
            }
        }
    }
    best.map(|(candidate, _, _)| candidate)
}

fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut current = vec![0usize; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        current[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            current[j + 1] = (prev[j + 1] + 1).min(current[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut current);
    }
    prev[b.len()]
}

/// Machine-readable override schema embedded in `weir schema`.
pub fn override_schema_json() -> Value {
    json!({
        "file": "runtime/override.json",
        "backup_file": "runtime/override.json.bak",
        "schema_version": OVERRIDE_SCHEMA_VERSION,
        "top_level_keys": ALLOWED_OVERRIDE_FIELDS,
        "structured_keys": {
            "schema_version": {"type": "integer", "const": OVERRIDE_SCHEMA_VERSION},
            "rules": {
                "type": "object",
                "description": "Three-slot rule overlay applied on top of the read-only subscription rules.",
                "slots": {
                    "prepend": {"type": "array<string>", "description": "Rules inserted before the upstream rules (highest priority)."},
                    "append": {"type": "array<string>", "description": "Fallback rules appended after the upstream rules."},
                    "disable": {"type": "array<string>", "description": "Exact-match upstream rules to suppress."},
                    "replace": {"type": "array<string>", "description": "Optional full replacement of upstream rules; kept for lossless migration of the legacy flat array."}
                }
            },
            "overrides": {
                "type": "object",
                "description": "Optional controlled network overrides; protected fields are always rejected.",
                "keys": {
                    "mixed-port": {"type": "integer", "min": MIN_PORT, "max": MAX_PORT, "description": "Local mixed proxy port; adopted by system proxy and health probes."},
                    "port": {"type": "integer", "min": MIN_PORT, "max": MAX_PORT, "description": "Optional extra HTTP proxy listener."},
                    "socks-port": {"type": "integer", "min": MIN_PORT, "max": MAX_PORT, "description": "Optional extra SOCKS5 listener."},
                    "allow-lan": {"type": "boolean", "description": "Opt-in LAN exposure; binds the proxy listeners to all interfaces while the control API stays loopback-only."},
                    "dns": {"type": "object", "description": "Deep-merged over the subscription DNS object."},
                    "tun": {
                        "type": "object",
                        "description": "TUN advanced stack parameters; `enable` and `device` stay owned by Weir.",
                        "keys": {
                            "stack": {"type": "enum", "values": ["system", "gvisor", "mixed"]},
                            "mtu": {"type": "integer", "min": 576, "max": 65535},
                            "auto-route": {"type": "boolean"},
                            "auto-detect-interface": {"type": "boolean"},
                            "strict-route": {"type": "boolean"},
                            "udp-timeout": {"type": "integer", "min": 1, "max": 600},
                            "dns-hijack": {"type": "array<string>"},
                            "route-exclude-address": {"type": "array<string>"},
                            "endpoint-independent-nat": {"type": "boolean"},
                            "gso": {"type": "boolean"}
                        }
                    }
                }
            }
        },
        "protected_fields": {
            "control_plane_and_tun_anchors": PROTECTED_CONTROL_FIELDS,
            "legacy_locked_fields": PROTECTED_FIELDS,
            "behavior": "Rejected with error code PROTECTED_FIELD before any file is written."
        },
        "transaction": [
            "schema validation (structured errors, protected fields rejected)",
            "compose against the read-only subscription profile",
            "mihomo -t -f <temp> preflight (strict structural validation when no core binary is installed)",
            "on failure: reject unchanged, no file writes",
            "on success: write override.json.bak, atomically replace override.json, trigger core reload"
        ]
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(raw: &str) -> Result<OverrideDocument, OverrideError> {
        let value: Value = serde_json::from_str(raw).unwrap();
        validate_document(&value)
    }

    #[test]
    fn legacy_flat_document_round_trips_unchanged() {
        let doc = parse(r#"{"dns":{"enable":true},"rules":["DOMAIN,a.test,DIRECT"]}"#).unwrap();
        assert!(!doc.structured);
        assert_eq!(
            to_value(&doc),
            json!({"dns":{"enable":true},"rules":["DOMAIN,a.test,DIRECT"]})
        );
    }

    #[test]
    fn structured_rule_slots_round_trip_with_schema_version() {
        let doc = parse(
            r#"{
                "schema_version": 1,
                "rules": {
                    "prepend": ["DOMAIN-SUFFIX,a.test,Proxy"],
                    "append": ["MATCH,DIRECT"],
                    "disable": ["DOMAIN-SUFFIX,ads.test,REJECT"]
                }
            }"#,
        )
        .unwrap();
        assert!(doc.structured);
        let value = to_value(&doc);
        assert_eq!(value["schema_version"], 1);
        assert_eq!(value["rules"]["prepend"][0], "DOMAIN-SUFFIX,a.test,Proxy");
        assert_eq!(value["rules"]["append"][0], "MATCH,DIRECT");
        assert_eq!(
            value["rules"]["disable"][0],
            "DOMAIN-SUFFIX,ads.test,REJECT"
        );
    }

    #[test]
    fn empty_structured_document_normalizes_to_empty_object() {
        let doc = parse(
            r#"{"schema_version": 1, "rules": {"prepend": [], "append": [], "disable": []}}"#,
        )
        .unwrap();
        assert_eq!(to_value(&doc), json!({}));
    }

    #[test]
    fn protected_control_fields_are_hard_rejected_everywhere() {
        for (idx, raw) in [
            r#"{"external-controller":"0.0.0.0:9090"}"#,
            r#"{"external-controller-unix":"/tmp/x.sock"}"#,
            r#"{"external-controller-pipe":"\\\\.\\pipe\\x"}"#,
            r#"{"secret":"hunter2"}"#,
            r#"{"external-ui":"../x"}"#,
            r#"{"tun-service-hash":"deadbeef"}"#,
            r#"{"elevation-path":"C:/x.exe"}"#,
            r#"{"schema_version":1,"overrides":{"secret":"x"}}"#,
            r#"{"schema_version":1,"overrides":{"external-controller":"127.0.0.1:1"}}"#,
            r#"{"schema_version":1,"overrides":{"external-ui":"ui"}}"#,
            r#"{"schema_version":1,"overrides":{"dns":{"external-controller":"127.0.0.1:1"}}}"#,
            r#"{"schema_version":1,"overrides":{"tun":{"tun_hash":"deadbeef"}}}"#,
        ]
        .iter()
        .enumerate()
        {
            let err = parse(raw).unwrap_err();
            assert_eq!(
                err.code, "PROTECTED_FIELD",
                "protected field rejection code mismatch at index {idx}"
            );
            assert!(
                err.summary.contains("protected field"),
                "protected field summary missing at index {idx}"
            );
        }
    }

    #[test]
    fn unknown_and_invalid_fields_report_structured_errors() {
        let err = parse(r#"{"snif":{}}"#).unwrap_err();
        assert_eq!(err.code, "UNKNOWN_FIELD");
        assert!(
            err.summary.contains("did you mean `sniffer`"),
            "{}",
            err.summary
        );

        let err = parse(r#"{"schema_version":2}"#).unwrap_err();
        assert_eq!(err.code, "UNSUPPORTED_SCHEMA");

        let err = parse(r#"{"schema_version":1,"rules":"nope"}"#).unwrap_err();
        assert_eq!(err.code, "INVALID_TYPE");

        let err =
            parse(r#"{"schema_version":1,"rules":{"prepend":["DOMAIN-SUFFIX"]}}"#).unwrap_err();
        assert_eq!(err.code, "INVALID_VALUE");

        let err = parse(r#"{"schema_version":1,"overrides":{"mixed-port":80}}"#).unwrap_err();
        assert_eq!(err.code, "INVALID_VALUE");

        let err = parse(r#"{"schema_version":1,"overrides":{"tun":{"enable":true}}}"#).unwrap_err();
        assert_eq!(err.code, "UNKNOWN_FIELD");

        let err =
            parse(r#"{"schema_version":1,"overrides":{"bind-address":"0.0.0.0"}}"#).unwrap_err();
        assert_eq!(err.code, "PROTECTED_FIELD");
    }

    #[test]
    fn controlled_network_fields_apply_after_lock_and_reject_port_collisions() {
        let doc = parse(
            r#"{
                "schema_version": 1,
                "overrides": {
                    "mixed-port": 7890,
                    "port": 7891,
                    "socks-port": 7892,
                    "allow-lan": true
                }
            }"#,
        )
        .unwrap();
        let mut composed = Map::new();
        composed.insert("mixed-port".into(), json!(53670));
        composed.insert("allow-lan".into(), json!(false));
        composed.insert("bind-address".into(), json!("127.0.0.1"));
        apply_controlled_network_fields(&mut composed, &doc, 53670, 53671).unwrap();
        assert_eq!(composed["mixed-port"], 7890);
        assert_eq!(composed["port"], 7891);
        assert_eq!(composed["socks-port"], 7892);
        assert_eq!(composed["allow-lan"], true);
        assert_eq!(composed["bind-address"], "*");

        let collision = parse(r#"{"schema_version":1,"overrides":{"port":53671}}"#).unwrap();
        let mut composed = Map::new();
        assert!(
            apply_controlled_network_fields(&mut composed, &collision, 53670, 53671)
                .unwrap_err()
                .contains("control API port")
        );
        let same =
            parse(r#"{"schema_version":1,"overrides":{"mixed-port":7890,"socks-port":7890}}"#)
                .unwrap();
        let mut composed = Map::new();
        assert!(
            apply_controlled_network_fields(&mut composed, &same, 53670, 53671)
                .unwrap_err()
                .contains("collides with mixed-port")
        );
    }

    #[test]
    fn dns_and_tun_overrides_deep_merge_over_existing_objects() {
        let doc = parse(
            r#"{
                "schema_version": 1,
                "overrides": {
                    "dns": {"nameserver": ["9.9.9.9"], "fake-ip-filter": ["one.test"]},
                    "tun": {"stack": "gvisor", "mtu": 1400}
                }
            }"#,
        )
        .unwrap();
        let mut composed = Map::new();
        composed.insert(
            "dns".into(),
            json!({"enable": true, "nameserver": ["1.1.1.1"], "fake-ip-range": "198.18.0.1/16"}),
        );
        composed.insert("tun".into(), json!({"stack": "mixed", "auto-route": true}));
        merge_dns_into_composed(&mut composed, &doc);
        merge_tun_into_composed(&mut composed, &doc);
        assert_eq!(composed["dns"]["enable"], true);
        assert_eq!(composed["dns"]["nameserver"], json!(["9.9.9.9"]));
        assert_eq!(composed["dns"]["fake-ip-range"], "198.18.0.1/16");
        assert_eq!(composed["dns"]["fake-ip-filter"], json!(["one.test"]));
        assert_eq!(composed["tun"]["stack"], "gvisor");
        assert_eq!(composed["tun"]["mtu"], 1400);
        assert_eq!(composed["tun"]["auto-route"], true);
    }

    #[test]
    fn dns_listen_is_dropped_from_structured_and_legacy_dns_without_rejecting() {
        let doc = parse(
            r#"{
                "schema_version": 1,
                "dns": {"enable": true, "listen": "0.0.0.0:53", "nameserver": ["1.1.1.1"]},
                "overrides": {"dns": {"listen": "127.0.0.1:53", "fake-ip-filter": ["one.test"]}}
            }"#,
        )
        .expect("dns.listen is sanitized, not rejected");
        let mut composed = Map::new();
        composed.insert(
            "dns".into(),
            json!({"enable": true, "listen": "0.0.0.0:53", "nameserver": ["9.9.9.9"]}),
        );
        merge_dns_into_composed(&mut composed, &doc);
        let dns = composed["dns"].as_object().unwrap();
        assert!(!dns.contains_key("listen"));
        assert_eq!(dns["enable"], true);
        assert_eq!(dns["nameserver"], json!(["9.9.9.9"]));
        assert_eq!(dns["fake-ip-filter"], json!(["one.test"]));

        let root = effective_override_root(&doc);
        assert!(
            !root["dns"].as_object().unwrap().contains_key("listen"),
            "effective override root must not carry dns.listen"
        );
    }

    #[test]
    fn effective_rules_apply_prepend_upstream_disabled_append_in_order() {
        let upstream = vec![
            "DOMAIN-SUFFIX,ads.test,REJECT".to_string(),
            "DOMAIN-SUFFIX,corp.test,Proxy".to_string(),
            "MATCH,DIRECT".to_string(),
        ];
        let doc = parse(
            r#"{
                "schema_version": 1,
                "rules": {
                    "prepend": ["DOMAIN,first.test,Proxy"],
                    "append": ["IP-CIDR,10.0.0.0/8,DIRECT,no-resolve"],
                    "disable": ["DOMAIN-SUFFIX,ads.test,REJECT", "DOMAIN-SUFFIX,missing.test,REJECT"]
                }
            }"#,
        )
        .unwrap();
        let effective = effective_rules(&upstream, &doc);
        let rules: Vec<&str> = effective.entries.iter().map(|e| e.rule.as_str()).collect();
        assert_eq!(
            rules,
            vec![
                "DOMAIN,first.test,Proxy",
                "DOMAIN-SUFFIX,corp.test,Proxy",
                "MATCH,DIRECT",
                "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
            ]
        );
        assert_eq!(
            effective
                .entries
                .iter()
                .map(|e| e.origin)
                .collect::<Vec<_>>(),
            vec!["prepend", "profile", "profile", "append"]
        );
        assert_eq!(
            effective.disabled_matched,
            vec!["DOMAIN-SUFFIX,ads.test,REJECT".to_string()]
        );
        assert_eq!(
            effective.unmatched_disable,
            vec!["DOMAIN-SUFFIX,missing.test,REJECT".to_string()]
        );
    }

    #[test]
    fn disable_only_matches_exact_upstream_rules() {
        let upstream = vec!["DOMAIN-SUFFIX,ads.test,REJECT".to_string()];
        let doc =
            parse(r#"{"schema_version":1,"rules":{"disable":["DOMAIN-SUFFIX,ADS.TEST,REJECT"]}}"#)
                .unwrap();
        let effective = effective_rules(&upstream, &doc);
        assert_eq!(effective.entries.len(), 1);
        assert!(effective.disabled_matched.is_empty());
        assert_eq!(effective.unmatched_disable.len(), 1);
    }

    #[test]
    fn legacy_rules_array_behaves_as_replace_and_migrates_losslessly() {
        let upstream = vec!["MATCH,DIRECT".to_string()];
        let mut doc = parse(r#"{"rules":["DOMAIN,a.test,Proxy"]}"#).unwrap();
        let rules = effective_rule_strings(&upstream, &doc);
        assert_eq!(rules, vec!["DOMAIN,a.test,Proxy"]);

        // Adding a structured slot migrates the flat array into `replace`.
        doc.rule_slots = Some(RuleSlots {
            prepend: vec!["DOMAIN,b.test,Proxy".to_string()],
            replace: doc.legacy_rules.take(),
            ..RuleSlots::default()
        });
        doc.structured = true;
        let value = to_value(&doc);
        assert_eq!(value["schema_version"], 1);
        assert_eq!(value["rules"]["replace"][0], "DOMAIN,a.test,Proxy");
        let rules = effective_rule_strings(&upstream, &doc);
        assert_eq!(rules, vec!["DOMAIN,b.test,Proxy", "DOMAIN,a.test,Proxy"]);
    }

    #[test]
    fn rule_targets_flag_missing_groups_and_skip_logical_rules() {
        let upstream = vec!["DOMAIN-SUFFIX,corp.test,Proxy".to_string()];
        let doc = parse(
            r#"{
                "schema_version": 1,
                "rules": {
                    "prepend": [
                        "DOMAIN,ok.test,Proxy",
                        "DOMAIN,missing.test,GhostGroup",
                        "AND,((DOMAIN,a.test),(NETWORK,UDP)),Proxy"
                    ]
                }
            }"#,
        )
        .unwrap();
        let mut composed = Map::new();
        composed.insert("proxy-groups".into(), json!([{"name": "Proxy"}]));
        let warnings = rule_target_warnings(&composed, Some(&upstream), &doc, 10);
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].target, "GhostGroup");
        assert!(warnings[0].message.contains("override.json.bak"));
        assert_eq!(rule_target("MATCH,DIRECT"), Some("DIRECT".to_string()));
        assert_eq!(
            rule_target("DOMAIN-SUFFIX,a.test,Proxy,no-resolve"),
            Some("Proxy".to_string())
        );
    }

    #[test]
    fn schema_json_lists_slots_controlled_keys_and_protected_fields() {
        let schema = override_schema_json();
        assert_eq!(schema["file"], "runtime/override.json");
        assert_eq!(schema["schema_version"], 1);
        for slot in ["prepend", "append", "disable", "replace"] {
            assert!(
                schema["structured_keys"]["rules"]["slots"]
                    .get(slot)
                    .is_some()
            );
        }
        for key in [
            "mixed-port",
            "port",
            "socks-port",
            "allow-lan",
            "dns",
            "tun",
        ] {
            assert!(
                schema["structured_keys"]["overrides"]["keys"]
                    .get(key)
                    .is_some(),
                "missing controlled key {key}"
            );
        }
        let protected = schema["protected_fields"]["control_plane_and_tun_anchors"]
            .as_array()
            .unwrap();
        for field in [
            "external-controller",
            "external-controller-unix",
            "external-controller-pipe",
            "secret",
            "external-ui",
        ] {
            assert!(
                protected.contains(&json!(field)),
                "missing protected {field}"
            );
        }
    }
}
