//! Server-side validation and sanitization of the client-provided core YAML.
//!
//! The client filters its composed configuration, but the service runs the
//! core as LocalSystem and must enforce its own policy before writing
//! `config.yaml` or starting the core. This module implements a bounded,
//! line-oriented parser for the subset the service needs to police: top-level
//! mapping keys and the `rule-providers` / `proxy-providers` maps.

mod flow;
mod network;

use self::flow::{FlowValue, parse_flow_value, serialize_flow_value};
use self::network::{normalize_provider_path, validate_provider_url};
use super::assets::invalid_asset;
use crate::core::auth::ServiceError;
use std::collections::{BTreeMap, BTreeSet};

const MAX_CONFIG_BYTES: usize = 4 * 1024 * 1024;
const MAX_LINE_BYTES: usize = 64 * 1024;
const MAX_YAML_INDENT: usize = 128;
const MAX_JSON_DEPTH: usize = 64;
const MAX_SECTION_PROVIDERS: usize = 4096;
const MAX_PROVIDER_NAME_BYTES: usize = 256;
const MAX_SECRET_BYTES: usize = 128;

const TOO_LARGE: &str = "runtime configuration is too large";
const INVALID_CONTROL_CHARS: &str = "runtime configuration contains invalid control characters";
const LINE_TOO_LONG: &str = "runtime configuration line is too long";
const MALFORMED_YAML: &str = "runtime configuration YAML is malformed";
const ROOT_NOT_MAPPING: &str = "runtime configuration YAML root must be a mapping";
const DISALLOWED_KEY: &str = "runtime configuration contains a disallowed control-plane key";
const DUPLICATE_KEYS: &str = "runtime configuration contains duplicate top-level keys";
const INVALID_CONTROL_VALUE: &str =
    "runtime configuration control-plane key must have a safe scalar value";
const INCONSISTENT_CONTROL: &str = "runtime configuration control-plane settings are inconsistent";
const TOO_DEEP: &str = "runtime configuration YAML nesting is too deep";
const PROVIDER_SECTION_NOT_MAPPING: &str =
    "runtime configuration provider section must be a mapping";
const PROVIDER_ENTRY_NOT_MAPPING: &str = "runtime configuration provider entry must be a mapping";
const PROVIDER_NOT_HTTP: &str = "runtime configuration provider is not an allowed http provider";
const PROVIDER_URL_INVALID: &str =
    "runtime configuration provider URL must be a public http(s) URL";
const PROVIDER_PATH_INVALID: &str =
    "runtime configuration provider path must be a safe relative path";
const PROVIDER_FIELDS_MALFORMED: &str = "runtime configuration provider fields are malformed";
const TOO_MANY_PROVIDERS: &str = "runtime configuration provider section has too many entries";
const SERIALIZE_FAILED: &str = "runtime configuration could not be serialized";

fn reject(message: &'static str) -> ServiceError {
    invalid_asset(message)
}

/// Validates the bundle YAML and returns the server-sanitized document that
/// may be written to the runtime generation.
pub(super) fn sanitize_runtime_config(yaml: &str) -> Result<String, ServiceError> {
    let yaml = yaml.strip_prefix('\u{feff}').unwrap_or(yaml);
    validate_config_bounds(yaml)?;
    if let Some(result) = sanitize_json_if_valid(yaml) {
        return result;
    }
    sanitize_yaml(yaml)
}

fn validate_config_bounds(yaml: &str) -> Result<(), ServiceError> {
    if yaml.len() > MAX_CONFIG_BYTES {
        return Err(reject(TOO_LARGE));
    }
    if yaml.contains('\u{feff}')
        || yaml
            .chars()
            .any(|ch| ch == '\0' || (ch.is_control() && !matches!(ch, '\n' | '\r' | '\t')))
    {
        return Err(reject(INVALID_CONTROL_CHARS));
    }
    if yaml.split('\n').any(|line| line.len() > MAX_LINE_BYTES) {
        return Err(reject(LINE_TOO_LONG));
    }
    Ok(())
}

fn normalize_key(key: &str) -> String {
    key.trim().to_ascii_lowercase()
}

const HARD_REJECTED_KEYS: &[&str] = &[
    "listeners",
    "redir-port",
    "tproxy-port",
    "external-controller-tls",
    "external-controller-pipe",
    "external-controller-unix",
    "external-controller-cors",
    "external-ui",
    "external-ui-url",
    "external-doh-server",
    "authentication",
    "tunnels",
];

fn is_forbidden_top_level(key: &str) -> bool {
    let normalized = normalize_key(key);
    normalized == "<<"
        || HARD_REJECTED_KEYS.contains(&normalized.as_str())
        || normalized.starts_with("external-controller-")
        || normalized.starts_with("external-ui")
        || normalized.starts_with("tun-service")
        || normalized.starts_with("tun_service")
}

/// Server-managed keys that the current client legitimately includes in the
/// composed TUN configuration. They are removed from the client document and
/// re-emitted from validated, canonical server-owned values.
fn controlled_key(key: &str) -> Option<&'static str> {
    match normalize_key(key).as_str() {
        "mixed-port" => Some("mixed-port"),
        "port" => Some("port"),
        "socks-port" => Some("socks-port"),
        "bind-address" => Some("bind-address"),
        "allow-lan" => Some("allow-lan"),
        "external-controller" => Some("external-controller"),
        "secret" => Some("secret"),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// JSON form (the client currently sends a pretty-printed JSON document, which
// is also valid YAML).
// ---------------------------------------------------------------------------

fn sanitize_json_if_valid(yaml: &str) -> Option<Result<String, ServiceError>> {
    let value = match serde_json::from_str::<serde_json::Value>(yaml) {
        Ok(value) => value,
        Err(_) => return None,
    };
    Some(sanitize_json(value))
}

fn check_json_depth(value: &serde_json::Value, depth: usize) -> Result<(), ServiceError> {
    if depth > MAX_JSON_DEPTH {
        return Err(reject(TOO_DEEP));
    }
    match value {
        serde_json::Value::Array(items) => {
            for item in items {
                check_json_depth(item, depth + 1)?;
            }
        }
        serde_json::Value::Object(map) => {
            for item in map.values() {
                check_json_depth(item, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

enum JsonControlled {
    Port(u16),
    Bool(bool),
    BindAddress(&'static str),
    ExternalController(String),
    Secret(String),
}

impl JsonControlled {
    fn into_json(self) -> serde_json::Value {
        match self {
            JsonControlled::Port(port) => serde_json::Value::from(port),
            JsonControlled::Bool(flag) => serde_json::Value::Bool(flag),
            JsonControlled::BindAddress(value) => serde_json::Value::String(value.to_owned()),
            JsonControlled::ExternalController(value) | JsonControlled::Secret(value) => {
                serde_json::Value::String(value)
            }
        }
    }
}

fn sanitize_json(value: serde_json::Value) -> Result<String, ServiceError> {
    check_json_depth(&value, 0)?;
    let serde_json::Value::Object(mut root) = value else {
        return Err(reject(ROOT_NOT_MAPPING));
    };
    let mut seen = BTreeSet::new();
    let mut controlled: BTreeMap<&'static str, JsonControlled> = BTreeMap::new();
    let keys: Vec<String> = root.keys().cloned().collect();
    for key in keys {
        let normalized = normalize_key(&key);
        if normalized.is_empty() || !seen.insert(normalized.clone()) {
            return Err(reject(DUPLICATE_KEYS));
        }
        if is_forbidden_top_level(&key) {
            return Err(reject(DISALLOWED_KEY));
        }
        if let Some(canonical) = controlled_key(&key) {
            let value = root.remove(&key).unwrap_or(serde_json::Value::Null);
            let parsed = validate_controlled_json(canonical, value)?;
            controlled.insert(canonical, parsed);
            continue;
        }
        if normalized == "rule-providers" || normalized == "proxy-providers" {
            let section = if normalized == "rule-providers" {
                "rule-providers"
            } else {
                "proxy-providers"
            };
            let mut section_value = root.remove(&key).unwrap_or(serde_json::Value::Null);
            sanitize_provider_section_json(section, &mut section_value)?;
            root.insert(section.to_owned(), section_value);
        }
    }
    validate_network_pair_json(&controlled)?;
    for (key, value) in controlled {
        root.insert(key.to_owned(), value.into_json());
    }
    serde_json::to_string_pretty(&serde_json::Value::Object(root))
        .map_err(|_| reject(SERIALIZE_FAILED))
}

fn validate_controlled_json(
    key: &'static str,
    value: serde_json::Value,
) -> Result<JsonControlled, ServiceError> {
    match key {
        "mixed-port" | "port" | "socks-port" => {
            let port = match &value {
                serde_json::Value::Number(number) => {
                    number.as_u64().and_then(|value| u16::try_from(value).ok())
                }
                serde_json::Value::String(text) => parse_port_text(text),
                _ => None,
            }
            .ok_or_else(|| reject(INVALID_CONTROL_VALUE))?;
            Ok(JsonControlled::Port(port))
        }
        "allow-lan" => match value {
            serde_json::Value::Bool(flag) => Ok(JsonControlled::Bool(flag)),
            _ => Err(reject(INVALID_CONTROL_VALUE)),
        },
        "bind-address" => {
            let text = value
                .as_str()
                .ok_or_else(|| reject(INVALID_CONTROL_VALUE))?;
            Ok(JsonControlled::BindAddress(validate_bind_address(text)?))
        }
        "external-controller" => {
            let text = value
                .as_str()
                .ok_or_else(|| reject(INVALID_CONTROL_VALUE))?;
            Ok(JsonControlled::ExternalController(
                validate_loopback_controller(text)?,
            ))
        }
        "secret" => {
            let text = value
                .as_str()
                .ok_or_else(|| reject(INVALID_CONTROL_VALUE))?;
            validate_secret(text)?;
            Ok(JsonControlled::Secret(text.to_owned()))
        }
        _ => Err(reject(INVALID_CONTROL_VALUE)),
    }
}

fn validate_network_pair_json(
    controlled: &BTreeMap<&'static str, JsonControlled>,
) -> Result<(), ServiceError> {
    let allow_lan = match controlled.get("allow-lan") {
        Some(JsonControlled::Bool(flag)) => Some(*flag),
        _ => None,
    };
    let bind_address = match controlled.get("bind-address") {
        Some(JsonControlled::BindAddress(value)) => Some(*value),
        _ => None,
    };
    validate_network_pair(allow_lan, bind_address)
}

fn sanitize_provider_section_json(
    _section: &str,
    value: &mut serde_json::Value,
) -> Result<(), ServiceError> {
    let Some(providers) = value.as_object_mut() else {
        return Err(reject(PROVIDER_SECTION_NOT_MAPPING));
    };
    if providers.len() > MAX_SECTION_PROVIDERS {
        return Err(reject(TOO_MANY_PROVIDERS));
    }
    let names: Vec<String> = providers.keys().cloned().collect();
    for name in names {
        validate_provider_name(&name)?;
        let Some(entry) = providers.get_mut(&name) else {
            continue;
        };
        let Some(map) = entry.as_object_mut() else {
            return Err(reject(PROVIDER_ENTRY_NOT_MAPPING));
        };
        validate_provider_map_json(map)?;
    }
    Ok(())
}

fn validate_provider_map_json(
    map: &mut serde_json::Map<String, serde_json::Value>,
) -> Result<(), ServiceError> {
    let mut seen = BTreeSet::new();
    let keys: Vec<String> = map.keys().cloned().collect();
    for key in &keys {
        let normalized = normalize_key(key);
        if normalized == "<<" || normalized.is_empty() || !seen.insert(normalized.clone()) {
            return Err(reject(PROVIDER_FIELDS_MALFORMED));
        }
        if normalized != *key && matches!(normalized.as_str(), "type" | "url" | "path") {
            return Err(reject(PROVIDER_FIELDS_MALFORMED));
        }
    }
    let kind_ok = map
        .get("type")
        .and_then(|value| value.as_str())
        .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("http"));
    if !kind_ok {
        return Err(reject(PROVIDER_NOT_HTTP));
    }
    let url = map
        .get("url")
        .and_then(|value| value.as_str())
        .ok_or_else(|| reject(PROVIDER_URL_INVALID))?;
    validate_provider_url(url)?;
    if let Some(path_value) = map.get("path") {
        let raw = path_value
            .as_str()
            .ok_or_else(|| reject(PROVIDER_PATH_INVALID))?;
        let normalized = normalize_provider_path(raw)?;
        map.insert("path".to_owned(), serde_json::Value::String(normalized));
    }
    map.insert(
        "type".to_owned(),
        serde_json::Value::String("http".to_owned()),
    );
    Ok(())
}

fn validate_provider_name(name: &str) -> Result<(), ServiceError> {
    if name.is_empty()
        || name.len() > MAX_PROVIDER_NAME_BYTES
        || name == "<<"
        || name.chars().any(|ch| ch.is_control())
    {
        return Err(reject(PROVIDER_FIELDS_MALFORMED));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// YAML line-oriented form.
// ---------------------------------------------------------------------------

struct YamlLine<'a> {
    content: &'a str,
    indent: usize,
    blank_or_comment: bool,
}

enum YamlScalar {
    Plain(String),
    Quoted(String),
    BlockOrFlow,
    Empty,
}

enum YamlControlled {
    Port(u16),
    Bool(bool),
    BindAddress(&'static str),
    ExternalController(String),
    Secret(String),
}

fn prepare_yaml_lines(yaml: &str) -> Result<Vec<YamlLine<'_>>, ServiceError> {
    let had_trailing_newline = yaml.ends_with('\n');
    let mut raw_lines: Vec<&str> = yaml.split('\n').collect();
    if had_trailing_newline {
        raw_lines.pop();
    }
    let mut lines = Vec::with_capacity(raw_lines.len());
    for raw in raw_lines {
        let content = raw.strip_suffix('\r').unwrap_or(raw);
        let mut indent = 0usize;
        for ch in content.chars() {
            match ch {
                ' ' => indent += 1,
                '\t' => return Err(reject(MALFORMED_YAML)),
                _ => break,
            }
        }
        let trimmed = &content[indent..];
        let blank_or_comment = trimmed.is_empty() || trimmed.starts_with('#');
        if !blank_or_comment && indent > MAX_YAML_INDENT {
            return Err(reject(TOO_DEEP));
        }
        lines.push(YamlLine {
            content,
            indent,
            blank_or_comment,
        });
    }
    Ok(lines)
}

fn strip_yaml_comment(input: &str) -> &str {
    let mut single = false;
    let mut double = false;
    let mut escaped = false;
    let mut previous_was_space = true;
    let mut chars = input.char_indices().peekable();
    while let Some((offset, ch)) = chars.next() {
        if double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                double = false;
            }
            previous_was_space = ch.is_whitespace();
            continue;
        }
        if single {
            if ch == '\'' {
                if let Some(&(_, '\'')) = chars.peek() {
                    chars.next();
                    previous_was_space = false;
                    continue;
                }
                single = false;
            }
            previous_was_space = ch.is_whitespace();
            continue;
        }
        match ch {
            '"' => double = true,
            '\'' => single = true,
            '#' if previous_was_space => return &input[..offset],
            _ => {}
        }
        previous_was_space = ch.is_whitespace();
    }
    input
}

fn clean_inline_scalar(raw: &str) -> &str {
    strip_yaml_comment(raw).trim()
}

fn find_double_quote_end(input: &str) -> Result<usize, ServiceError> {
    let mut escaped = false;
    for (offset, ch) in input.char_indices().skip(1) {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '"' => return Ok(offset + ch.len_utf8()),
            _ => {}
        }
    }
    Err(reject(MALFORMED_YAML))
}

fn find_single_quote_end(input: &str) -> Result<usize, ServiceError> {
    let mut chars = input.char_indices().skip(1).peekable();
    while let Some((offset, ch)) = chars.next() {
        if ch == '\'' {
            if let Some(&(_, '\'')) = chars.peek() {
                chars.next();
                continue;
            }
            return Ok(offset + ch.len_utf8());
        }
    }
    Err(reject(MALFORMED_YAML))
}

fn decode_single_quoted(input: &str) -> Result<String, ServiceError> {
    if !input.starts_with('\'') || !input.ends_with('\'') || input.len() < 2 {
        return Err(reject(MALFORMED_YAML));
    }
    Ok(input[1..input.len() - 1].replace("''", "'"))
}

fn find_plain_mapping_colon(input: &str) -> Option<usize> {
    let mut chars = input.char_indices().peekable();
    while let Some((offset, ch)) = chars.next() {
        if ch == ':' {
            match chars.peek() {
                None => return Some(offset),
                Some((_, next)) if next.is_whitespace() => return Some(offset),
                _ => {}
            }
        }
    }
    None
}

fn parse_mapping_entry(line: &str) -> Result<(String, &str), ServiceError> {
    if line.is_empty() {
        return Err(reject(MALFORMED_YAML));
    }
    let first = line.as_bytes()[0];
    if matches!(
        first,
        b'!' | b'&'
            | b'*'
            | b'{'
            | b'}'
            | b'['
            | b']'
            | b'|'
            | b'>'
            | b'?'
            | b'%'
            | b'@'
            | b'`'
            | b'-'
            | b','
    ) || line.starts_with("---")
        || line.starts_with("...")
    {
        return Err(reject(MALFORMED_YAML));
    }
    let (key, after) = if line.starts_with('"') {
        let end = find_double_quote_end(line)?;
        let key: String = serde_json::from_str(&line[..end]).map_err(|_| reject(MALFORMED_YAML))?;
        (key, &line[end..])
    } else if line.starts_with('\'') {
        let end = find_single_quote_end(line)?;
        let key = decode_single_quoted(&line[..end])?;
        (key, &line[end..])
    } else {
        let Some(colon) = find_plain_mapping_colon(line) else {
            return Err(reject(MALFORMED_YAML));
        };
        let key = line[..colon].trim_end_matches([' ', '\t']).to_owned();
        if key.is_empty()
            || key.chars().any(|ch| {
                ch.is_control()
                    || matches!(
                        ch,
                        '{' | '}' | '[' | ']' | '&' | '*' | '!' | '|' | '>' | '%' | '@' | '`'
                    )
            })
        {
            return Err(reject(MALFORMED_YAML));
        }
        (key, &line[colon..])
    };
    if key.is_empty() || key.chars().any(|ch| ch.is_control()) {
        return Err(reject(MALFORMED_YAML));
    }
    let after = after.trim_start_matches([' ', '\t']);
    let Some(rest) = after.strip_prefix(':') else {
        return Err(reject(MALFORMED_YAML));
    };
    Ok((key, rest.trim_start_matches([' ', '\t'])))
}

fn parse_scalar(raw: &str) -> Result<YamlScalar, ServiceError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(YamlScalar::Empty);
    }
    if trimmed.starts_with('"') {
        let end = find_double_quote_end(trimmed)?;
        if !trimmed[end..].trim().is_empty() {
            return Err(reject(MALFORMED_YAML));
        }
        let value: String =
            serde_json::from_str(&trimmed[..end]).map_err(|_| reject(MALFORMED_YAML))?;
        return Ok(YamlScalar::Quoted(value));
    }
    if trimmed.starts_with('\'') {
        let end = find_single_quote_end(trimmed)?;
        if !trimmed[end..].trim().is_empty() {
            return Err(reject(MALFORMED_YAML));
        }
        return Ok(YamlScalar::Quoted(decode_single_quoted(&trimmed[..end])?));
    }
    if trimmed.starts_with('|')
        || trimmed.starts_with('>')
        || trimmed.starts_with('{')
        || trimmed.starts_with('[')
        || trimmed.starts_with('&')
        || trimmed.starts_with('*')
        || trimmed.starts_with('!')
    {
        return Ok(YamlScalar::BlockOrFlow);
    }
    Ok(YamlScalar::Plain(trimmed.to_owned()))
}

fn scalar_as_string(scalar: &YamlScalar) -> Result<String, ServiceError> {
    match scalar {
        YamlScalar::Plain(value) if !value.starts_with(['&', '*', '!']) => Ok(value.clone()),
        YamlScalar::Quoted(value) => Ok(value.clone()),
        _ => Err(reject(INVALID_CONTROL_VALUE)),
    }
}

fn has_meaningful_lines(lines: &[YamlLine<'_>]) -> bool {
    lines.iter().any(|line| !line.blank_or_comment)
}

fn find_block_end(lines: &[YamlLine<'_>], start: usize) -> usize {
    let mut index = start;
    while index < lines.len() {
        let line = &lines[index];
        if !line.blank_or_comment && line.indent == 0 {
            break;
        }
        index += 1;
    }
    index
}

fn validate_top_level_value(inline: &str) -> Result<(), ServiceError> {
    if inline.is_empty() || inline.starts_with('|') || inline.starts_with('>') {
        return Ok(());
    }
    if inline.starts_with('{') || inline.starts_with('[') {
        parse_flow_value(inline)?;
        return Ok(());
    }
    if inline.starts_with('"') || inline.starts_with('\'') {
        parse_scalar(inline)?;
        return Ok(());
    }
    if inline.starts_with(['&', '*', '!', '@', '`']) {
        return Err(reject(MALFORMED_YAML));
    }
    Ok(())
}

fn sanitize_yaml(yaml: &str) -> Result<String, ServiceError> {
    let lines = prepare_yaml_lines(yaml)?;
    let mut seen = BTreeSet::new();
    let mut output: Vec<String> = Vec::new();
    let mut controlled: BTreeMap<&'static str, YamlControlled> = BTreeMap::new();
    let mut changed = false;
    let mut saw_top_level = false;
    let mut index = 0usize;
    while index < lines.len() {
        let line = &lines[index];
        if line.blank_or_comment {
            output.push(line.content.to_owned());
            index += 1;
            continue;
        }
        if line.indent != 0 {
            return Err(reject(MALFORMED_YAML));
        }
        saw_top_level = true;
        let (key, rest_raw) = parse_mapping_entry(line.content)?;
        let normalized = normalize_key(&key);
        if normalized.is_empty() || !seen.insert(normalized.clone()) {
            return Err(reject(DUPLICATE_KEYS));
        }
        if is_forbidden_top_level(&key) {
            return Err(reject(DISALLOWED_KEY));
        }
        let block_end = find_block_end(&lines, index + 1);
        let block = &lines[index + 1..block_end];
        if let Some(canonical) = controlled_key(&key) {
            if has_meaningful_lines(block) {
                return Err(reject(INVALID_CONTROL_VALUE));
            }
            let inline = clean_inline_scalar(rest_raw);
            let scalar = parse_scalar(inline)?;
            let value = validate_controlled_yaml(canonical, scalar)?;
            controlled.insert(canonical, value);
            changed = true;
        } else if normalized == "rule-providers" || normalized == "proxy-providers" {
            let section = if normalized == "rule-providers" {
                "rule-providers"
            } else {
                "proxy-providers"
            };
            let inline = clean_inline_scalar(rest_raw);
            let (section_lines, section_changed) =
                sanitize_provider_section_yaml(section, inline, block, &key)?;
            output.extend(section_lines);
            changed |= section_changed;
        } else {
            let inline = clean_inline_scalar(rest_raw);
            validate_top_level_value(inline)?;
            output.extend(
                lines[index..block_end]
                    .iter()
                    .map(|entry| entry.content.to_owned()),
            );
        }
        index = block_end;
    }
    if !saw_top_level {
        return Err(reject(ROOT_NOT_MAPPING));
    }
    validate_network_pair_yaml(&controlled)?;
    if !changed {
        return Ok(yaml.to_owned());
    }
    for (key, value) in controlled {
        output.push(render_controlled_yaml(key, value));
    }
    let mut result = output.join("\n");
    if !result.ends_with('\n') {
        result.push('\n');
    }
    Ok(result)
}

fn validate_controlled_yaml(
    key: &'static str,
    scalar: YamlScalar,
) -> Result<YamlControlled, ServiceError> {
    match key {
        "mixed-port" | "port" | "socks-port" => {
            let text = scalar_as_string(&scalar).map_err(|_| reject(INVALID_CONTROL_VALUE))?;
            let port = parse_port_text(&text).ok_or_else(|| reject(INVALID_CONTROL_VALUE))?;
            Ok(YamlControlled::Port(port))
        }
        "allow-lan" => {
            let text = scalar_as_string(&scalar).map_err(|_| reject(INVALID_CONTROL_VALUE))?;
            let flag = if text.eq_ignore_ascii_case("true") {
                true
            } else if text.eq_ignore_ascii_case("false") {
                false
            } else {
                return Err(reject(INVALID_CONTROL_VALUE));
            };
            Ok(YamlControlled::Bool(flag))
        }
        "bind-address" => {
            let text = scalar_as_string(&scalar).map_err(|_| reject(INVALID_CONTROL_VALUE))?;
            Ok(YamlControlled::BindAddress(validate_bind_address(&text)?))
        }
        "external-controller" => {
            let text = scalar_as_string(&scalar).map_err(|_| reject(INVALID_CONTROL_VALUE))?;
            Ok(YamlControlled::ExternalController(
                validate_loopback_controller(&text)?,
            ))
        }
        "secret" => {
            let text = scalar_as_string(&scalar).map_err(|_| reject(INVALID_CONTROL_VALUE))?;
            validate_secret(&text)?;
            Ok(YamlControlled::Secret(text))
        }
        _ => Err(reject(INVALID_CONTROL_VALUE)),
    }
}

fn validate_network_pair_yaml(
    controlled: &BTreeMap<&'static str, YamlControlled>,
) -> Result<(), ServiceError> {
    let allow_lan = match controlled.get("allow-lan") {
        Some(YamlControlled::Bool(flag)) => Some(*flag),
        _ => None,
    };
    let bind_address = match controlled.get("bind-address") {
        Some(YamlControlled::BindAddress(value)) => Some(*value),
        _ => None,
    };
    validate_network_pair(allow_lan, bind_address)
}

fn render_controlled_yaml(key: &'static str, value: YamlControlled) -> String {
    match value {
        YamlControlled::Port(port) => format!("{key}: {port}"),
        YamlControlled::Bool(flag) => format!("{key}: {flag}"),
        YamlControlled::BindAddress(value) => format!("{key}: {}", yaml_quote(value)),
        YamlControlled::ExternalController(value) | YamlControlled::Secret(value) => {
            format!("{key}: {}", yaml_quote(&value))
        }
    }
}

fn yaml_quote(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "\"\"".to_owned())
}

fn validate_bind_address(text: &str) -> Result<&'static str, ServiceError> {
    match text {
        "127.0.0.1" => Ok("127.0.0.1"),
        "*" => Ok("*"),
        _ => Err(reject(INVALID_CONTROL_VALUE)),
    }
}

fn validate_network_pair(
    allow_lan: Option<bool>,
    bind_address: Option<&'static str>,
) -> Result<(), ServiceError> {
    match (allow_lan, bind_address) {
        (Some(true), Some("*")) | (Some(false), Some("127.0.0.1")) => Ok(()),
        (Some(true), Some(_)) | (Some(false), Some(_)) => Err(reject(INCONSISTENT_CONTROL)),
        (Some(true), None) => Err(reject(INCONSISTENT_CONTROL)),
        (None, Some("*")) => Err(reject(INCONSISTENT_CONTROL)),
        _ => Ok(()),
    }
}

fn parse_port_text(text: &str) -> Option<u16> {
    if text.is_empty() || text.len() > 5 || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse::<u16>().ok()
}

fn validate_loopback_controller(raw: &str) -> Result<String, ServiceError> {
    if raw.is_empty()
        || raw.len() > 64
        || raw.chars().any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(reject(INVALID_CONTROL_VALUE));
    }
    let (host, port) = if let Some(rest) = raw.strip_prefix('[') {
        let Some((host, after)) = rest.split_once(']') else {
            return Err(reject(INVALID_CONTROL_VALUE));
        };
        let Some(port) = after.strip_prefix(':') else {
            return Err(reject(INVALID_CONTROL_VALUE));
        };
        (format!("[{host}]"), port)
    } else {
        let Some((host, port)) = raw.rsplit_once(':') else {
            return Err(reject(INVALID_CONTROL_VALUE));
        };
        (host.to_owned(), port)
    };
    let port = parse_port_text(port)
        .filter(|port| *port != 0)
        .ok_or_else(|| reject(INVALID_CONTROL_VALUE))?;
    let canonical = match host.as_str() {
        "127.0.0.1" | "localhost" => "127.0.0.1",
        "[::1]" => "[::1]",
        _ => return Err(reject(INVALID_CONTROL_VALUE)),
    };
    Ok(format!("{canonical}:{port}"))
}

fn validate_secret(text: &str) -> Result<(), ServiceError> {
    if text.is_empty()
        || text.len() > MAX_SECRET_BYTES
        || !text.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'-' | b'_' | b'.' | b'~' | b'+' | b'/' | b'=')
        })
    {
        return Err(reject(INVALID_CONTROL_VALUE));
    }
    Ok(())
}

fn parse_provider_scalar(field_inline: &str) -> Result<String, ServiceError> {
    match parse_scalar(field_inline)? {
        YamlScalar::Plain(value) if !value.starts_with(['&', '*', '!']) => Ok(value),
        YamlScalar::Quoted(value) => Ok(value),
        _ => Err(reject(PROVIDER_FIELDS_MALFORMED)),
    }
}

fn sanitize_provider_section_yaml(
    section: &str,
    inline: &str,
    block: &[YamlLine<'_>],
    original_key: &str,
) -> Result<(Vec<String>, bool), ServiceError> {
    if !inline.is_empty() {
        if has_meaningful_lines(block) {
            return Err(reject(PROVIDER_SECTION_NOT_MAPPING));
        }
        let flow = parse_flow_value(inline)?;
        let mut providers = match flow {
            FlowValue::Map(providers) => providers,
            _ => return Err(reject(PROVIDER_SECTION_NOT_MAPPING)),
        };
        validate_provider_section_flow_map(&mut providers)?;
        let line = format!(
            "{section}: {}",
            serialize_flow_value(&FlowValue::Map(providers))
        );
        return Ok((vec![line], true));
    }
    let (section_lines, block_changed) = sanitize_provider_block(section, block)?;
    let changed = block_changed || original_key != section;
    Ok((section_lines, changed))
}

fn validate_provider_section_flow_map(
    providers: &mut BTreeMap<String, FlowValue>,
) -> Result<(), ServiceError> {
    if providers.len() > MAX_SECTION_PROVIDERS {
        return Err(reject(TOO_MANY_PROVIDERS));
    }
    for (name, entry) in providers.iter_mut() {
        validate_provider_name(name)?;
        let map = match entry {
            FlowValue::Map(map) => map,
            _ => return Err(reject(PROVIDER_ENTRY_NOT_MAPPING)),
        };
        validate_provider_flow_map(map)?;
    }
    Ok(())
}

fn validate_provider_flow_map(map: &mut BTreeMap<String, FlowValue>) -> Result<(), ServiceError> {
    let mut seen = BTreeSet::new();
    for key in map.keys() {
        let normalized = normalize_key(key);
        if normalized == "<<" || normalized.is_empty() || !seen.insert(normalized.clone()) {
            return Err(reject(PROVIDER_FIELDS_MALFORMED));
        }
        if normalized != *key && matches!(normalized.as_str(), "type" | "url" | "path") {
            return Err(reject(PROVIDER_FIELDS_MALFORMED));
        }
    }
    let kind_ok = match map.get("type") {
        Some(FlowValue::Plain(value)) | Some(FlowValue::Quoted(value)) => {
            value.trim().eq_ignore_ascii_case("http")
        }
        _ => false,
    };
    if !kind_ok {
        return Err(reject(PROVIDER_NOT_HTTP));
    }
    let url = match map.get("url") {
        Some(FlowValue::Plain(value)) | Some(FlowValue::Quoted(value)) => value.clone(),
        _ => return Err(reject(PROVIDER_URL_INVALID)),
    };
    validate_provider_url(&url)?;
    if let Some(value) = map.get("path") {
        let raw = match value {
            FlowValue::Plain(value) | FlowValue::Quoted(value) => value.clone(),
            _ => return Err(reject(PROVIDER_PATH_INVALID)),
        };
        let normalized = normalize_provider_path(&raw)?;
        map.insert("path".to_owned(), FlowValue::Quoted(normalized));
    }
    map.insert("type".to_owned(), FlowValue::Quoted("http".to_owned()));
    Ok(())
}

fn sanitize_provider_block(
    section: &str,
    block: &[YamlLine<'_>],
) -> Result<(Vec<String>, bool), ServiceError> {
    let mut provider_indent: Option<usize> = None;
    let mut entries: Vec<Vec<usize>> = Vec::new();
    let mut current: Option<Vec<usize>> = None;
    let mut prefix: Vec<usize> = Vec::new();
    for (index, line) in block.iter().enumerate() {
        if line.blank_or_comment {
            if let Some(entry) = current.as_mut() {
                entry.push(index);
            } else {
                prefix.push(index);
            }
            continue;
        }
        let base = match provider_indent {
            Some(base) => base,
            None => {
                provider_indent = Some(line.indent);
                line.indent
            }
        };
        if line.indent < base {
            return Err(reject(PROVIDER_FIELDS_MALFORMED));
        }
        if line.indent == base {
            if let Some(entry) = current.take() {
                entries.push(entry);
            }
            current = Some(vec![index]);
        } else {
            let Some(entry) = current.as_mut() else {
                return Err(reject(PROVIDER_FIELDS_MALFORMED));
            };
            entry.push(index);
        }
    }
    if let Some(entry) = current.take() {
        entries.push(entry);
    }
    if entries.len() > MAX_SECTION_PROVIDERS {
        return Err(reject(TOO_MANY_PROVIDERS));
    }
    let mut output = Vec::new();
    output.push(format!("{section}:"));
    for index in prefix {
        output.push(block[index].content.to_owned());
    }
    let base = provider_indent.unwrap_or(0);
    let mut seen_names = BTreeSet::new();
    let mut content_changed = false;
    for entry in entries {
        let first_index = entry[0];
        let first = &block[first_index];
        let (name, rest_raw) = parse_mapping_entry(&first.content[base..])?;
        validate_provider_name(&name)?;
        if !seen_names.insert(name.clone()) {
            return Err(reject(PROVIDER_FIELDS_MALFORMED));
        }
        let inline = clean_inline_scalar(rest_raw);
        if !inline.is_empty() {
            if entry[1..]
                .iter()
                .any(|index| !block[*index].blank_or_comment)
            {
                return Err(reject(PROVIDER_ENTRY_NOT_MAPPING));
            }
            let flow = parse_flow_value(inline)?;
            let mut map = match flow {
                FlowValue::Map(map) => map,
                _ => return Err(reject(PROVIDER_ENTRY_NOT_MAPPING)),
            };
            validate_provider_flow_map(&mut map)?;
            output.push(format!(
                "{}{}: {}",
                " ".repeat(base),
                yaml_quote(&name),
                serialize_flow_value(&FlowValue::Map(map))
            ));
            content_changed = true;
            for index in &entry[1..] {
                output.push(block[*index].content.to_owned());
            }
            continue;
        }
        output.push(first.content.to_owned());
        let mut seen_fields = BTreeSet::new();
        let mut kind: Option<String> = None;
        let mut url: Option<String> = None;
        let mut field_indent: Option<usize> = None;
        let mut active_scalar = false;
        for index in &entry[1..] {
            let line = &block[*index];
            if line.blank_or_comment {
                output.push(line.content.to_owned());
                continue;
            }
            let fi = match field_indent {
                Some(indent) => indent,
                None => {
                    let indent = line.indent;
                    field_indent = Some(indent);
                    indent
                }
            };
            if line.indent < fi {
                return Err(reject(PROVIDER_FIELDS_MALFORMED));
            }
            if line.indent > fi {
                if active_scalar {
                    return Err(reject(PROVIDER_FIELDS_MALFORMED));
                }
                output.push(line.content.to_owned());
                continue;
            }
            let (field_key, field_rest) = parse_mapping_entry(&line.content[fi..])?;
            let field_normalized = normalize_key(&field_key);
            if field_normalized == "<<"
                || field_normalized.is_empty()
                || !seen_fields.insert(field_normalized.clone())
            {
                return Err(reject(PROVIDER_FIELDS_MALFORMED));
            }
            if field_normalized != field_key
                && matches!(field_normalized.as_str(), "type" | "url" | "path")
            {
                return Err(reject(PROVIDER_FIELDS_MALFORMED));
            }
            let field_inline = clean_inline_scalar(field_rest);
            match field_normalized.as_str() {
                "type" => {
                    let value = parse_provider_scalar(field_inline)?;
                    if !value.trim().eq_ignore_ascii_case("http") {
                        return Err(reject(PROVIDER_NOT_HTTP));
                    }
                    kind = Some("http".to_owned());
                    active_scalar = true;
                    output.push(line.content.to_owned());
                }
                "url" => {
                    let value = parse_provider_scalar(field_inline)?;
                    validate_provider_url(&value)?;
                    url = Some(value);
                    active_scalar = true;
                    output.push(line.content.to_owned());
                }
                "path" => {
                    let value = parse_provider_scalar(field_inline)?;
                    let normalized = normalize_provider_path(&value)?;
                    active_scalar = true;
                    if normalized != value || field_key != "path" {
                        output.push(format!(
                            "{}path: {}",
                            " ".repeat(fi),
                            yaml_quote(&normalized)
                        ));
                        content_changed = true;
                    } else {
                        output.push(line.content.to_owned());
                    }
                }
                _ => {
                    active_scalar = false;
                    output.push(line.content.to_owned());
                }
            }
        }
        if kind.is_none() || url.is_none() {
            return Err(reject(PROVIDER_NOT_HTTP));
        }
    }
    Ok((output, content_changed))
}

#[cfg(test)]
mod tests;
