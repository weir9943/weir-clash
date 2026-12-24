//! Bounded YAML flow subset parser used for inline provider maps.

use super::{
    decode_single_quoted, find_double_quote_end, find_single_quote_end, reject, yaml_quote,
};
use crate::core::auth::ServiceError;
use std::collections::BTreeMap;

const MAX_FLOW_DEPTH: usize = 32;
const MAX_FLOW_NODES: usize = 16_384;
const FLOW_MALFORMED: &str = "runtime configuration flow value is malformed";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum FlowValue {
    Plain(String),
    Quoted(String),
    Map(BTreeMap<String, FlowValue>),
    Seq(Vec<FlowValue>),
}

// ---------------------------------------------------------------------------
// YAML flow subset parser for inline provider maps.
// ---------------------------------------------------------------------------

struct FlowParser<'a> {
    input: &'a str,
    position: usize,
    nodes: usize,
}

impl<'a> FlowParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            input,
            position: 0,
            nodes: 0,
        }
    }

    fn parse(mut self) -> Result<FlowValue, ServiceError> {
        let value = self.parse_value(0)?;
        self.skip_whitespace();
        if self.position != self.input.len() {
            return Err(reject(FLOW_MALFORMED));
        }
        Ok(value)
    }

    fn remaining(&self) -> &'a str {
        &self.input[self.position..]
    }

    fn peek(&self) -> Option<char> {
        self.remaining().chars().next()
    }

    fn bump(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.position += ch.len_utf8();
        Some(ch)
    }

    fn skip_whitespace(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t' | '\r' | '\n')) {
            self.position += 1;
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<FlowValue, ServiceError> {
        if depth > MAX_FLOW_DEPTH {
            return Err(reject(FLOW_MALFORMED));
        }
        self.nodes = self.nodes.saturating_add(1);
        if self.nodes > MAX_FLOW_NODES {
            return Err(reject(FLOW_MALFORMED));
        }
        self.skip_whitespace();
        match self.peek() {
            Some('{') => self.parse_map(depth),
            Some('[') => self.parse_seq(depth),
            Some('"') => Ok(FlowValue::Quoted(self.parse_double_quoted()?)),
            Some('\'') => Ok(FlowValue::Quoted(self.parse_single_quoted()?)),
            Some(_) => {
                let value = self.parse_plain(&[',', '}', ']'])?;
                Ok(FlowValue::Plain(value))
            }
            None => Err(reject(FLOW_MALFORMED)),
        }
    }

    fn parse_map(&mut self, depth: usize) -> Result<FlowValue, ServiceError> {
        self.bump();
        let mut map = BTreeMap::new();
        self.skip_whitespace();
        if self.peek() == Some('}') {
            self.bump();
            return Ok(FlowValue::Map(map));
        }
        loop {
            let key = self.parse_key()?;
            self.skip_whitespace();
            if self.bump() != Some(':') {
                return Err(reject(FLOW_MALFORMED));
            }
            self.skip_whitespace();
            if matches!(self.peek(), Some(',' | '}') | None) {
                return Err(reject(FLOW_MALFORMED));
            }
            let value = self.parse_value(depth + 1)?;
            if map.insert(key, value).is_some() {
                return Err(reject(FLOW_MALFORMED));
            }
            self.skip_whitespace();
            match self.bump() {
                Some(',') => {
                    self.skip_whitespace();
                    if self.peek() == Some('}') {
                        self.bump();
                        return Ok(FlowValue::Map(map));
                    }
                }
                Some('}') => return Ok(FlowValue::Map(map)),
                _ => return Err(reject(FLOW_MALFORMED)),
            }
        }
    }

    fn parse_seq(&mut self, depth: usize) -> Result<FlowValue, ServiceError> {
        self.bump();
        let mut items = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(']') {
            self.bump();
            return Ok(FlowValue::Seq(items));
        }
        loop {
            items.push(self.parse_value(depth + 1)?);
            self.skip_whitespace();
            match self.bump() {
                Some(',') => {
                    self.skip_whitespace();
                    if self.peek() == Some(']') {
                        self.bump();
                        return Ok(FlowValue::Seq(items));
                    }
                }
                Some(']') => return Ok(FlowValue::Seq(items)),
                _ => return Err(reject(FLOW_MALFORMED)),
            }
        }
    }

    fn parse_key(&mut self) -> Result<String, ServiceError> {
        self.skip_whitespace();
        match self.peek() {
            Some('"') => self.parse_double_quoted(),
            Some('\'') => self.parse_single_quoted(),
            Some(_) => {
                let start = self.position;
                while let Some(ch) = self.peek() {
                    if matches!(ch, ':' | ',' | '}' | ']') {
                        break;
                    }
                    self.position += ch.len_utf8();
                }
                let text = self.input[start..self.position].trim();
                if text.is_empty()
                    || text.starts_with(['&', '*', '!'])
                    || text.chars().any(|ch| ch.is_control())
                {
                    return Err(reject(FLOW_MALFORMED));
                }
                Ok(text.to_owned())
            }
            None => Err(reject(FLOW_MALFORMED)),
        }
    }

    fn parse_plain(&mut self, delimiters: &[char]) -> Result<String, ServiceError> {
        let start = self.position;
        while let Some(ch) = self.peek() {
            if delimiters.contains(&ch) {
                break;
            }
            self.position += ch.len_utf8();
        }
        let text = self.input[start..self.position].trim();
        if text.is_empty()
            || text.starts_with(['&', '*', '!', '@', '`'])
            || text.chars().any(|ch| ch.is_control())
        {
            return Err(reject(FLOW_MALFORMED));
        }
        Ok(text.to_owned())
    }

    fn parse_double_quoted(&mut self) -> Result<String, ServiceError> {
        let rest = self.remaining();
        let end = find_double_quote_end(rest).map_err(|_| reject(FLOW_MALFORMED))?;
        let value: String =
            serde_json::from_str(&rest[..end]).map_err(|_| reject(FLOW_MALFORMED))?;
        self.position += end;
        Ok(value)
    }

    fn parse_single_quoted(&mut self) -> Result<String, ServiceError> {
        let rest = self.remaining();
        let end = find_single_quote_end(rest).map_err(|_| reject(FLOW_MALFORMED))?;
        let value = decode_single_quoted(&rest[..end]).map_err(|_| reject(FLOW_MALFORMED))?;
        self.position += end;
        Ok(value)
    }
}

pub(super) fn parse_flow_value(input: &str) -> Result<FlowValue, ServiceError> {
    FlowParser::new(input).parse()
}

pub(super) fn serialize_flow_value(value: &FlowValue) -> String {
    let mut output = String::new();
    write_flow_value(value, &mut output);
    output
}

fn write_flow_value(value: &FlowValue, output: &mut String) {
    match value {
        FlowValue::Quoted(text) => output.push_str(&yaml_quote(text)),
        FlowValue::Plain(text) => {
            if flow_plain_is_safe(text) {
                output.push_str(text);
            } else {
                output.push_str(&yaml_quote(text));
            }
        }
        FlowValue::Map(map) => {
            output.push('{');
            for (index, (key, item)) in map.iter().enumerate() {
                if index > 0 {
                    output.push_str(", ");
                }
                output.push_str(&yaml_quote(key));
                output.push_str(": ");
                write_flow_value(item, output);
            }
            output.push('}');
        }
        FlowValue::Seq(items) => {
            output.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    output.push_str(", ");
                }
                write_flow_value(item, output);
            }
            output.push(']');
        }
    }
}

fn flow_plain_is_safe(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 1024
        && !text.starts_with(['&', '*', '!', '@', '`', '|', '>', '?'])
        && text.bytes().all(|byte| {
            byte.is_ascii_graphic()
                && !matches!(
                    byte,
                    b',' | b'{' | b'}' | b'[' | b']' | b':' | b'#' | b'"' | b'\'' | b'\\'
                )
        })
}
