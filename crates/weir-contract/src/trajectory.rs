use std::collections::VecDeque;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub const TRAJECTORY_CAPACITY: usize = 64;
const KIND_MAX_CHARS: usize = 48;
const DETAIL_MAX_CHARS: usize = 240;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrajectoryEvent {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub kind: String,
    pub detail: String,
}

#[derive(Default)]
struct TrajectoryRing {
    next_seq: u64,
    events: VecDeque<TrajectoryEvent>,
}

fn ring() -> &'static Mutex<TrajectoryRing> {
    static RING: OnceLock<Mutex<TrajectoryRing>> = OnceLock::new();
    RING.get_or_init(|| Mutex::new(TrajectoryRing::default()))
}

fn is_invisible_or_bidi(ch: char) -> bool {
    matches!(
        ch as u32,
        0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2069 | 0xFEFF
    )
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut chars = text.chars();
    let mut out: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        out.pop();
        out.push('…');
    }
    out
}

fn sanitize_field(input: &str, max_chars: usize) -> String {
    let mut cleaned = String::with_capacity(input.len());
    let mut last_space = false;
    for ch in input.chars() {
        let mapped = if ch.is_control() || ch.is_whitespace() || is_invisible_or_bidi(ch) {
            ' '
        } else {
            ch
        };
        if mapped == ' ' {
            if !last_space && !cleaned.is_empty() {
                cleaned.push(' ');
                last_space = true;
            }
        } else {
            cleaned.push(mapped);
            last_space = false;
        }
    }
    let trimmed = cleaned.trim();
    let redacted = crate::redact_sensitive(trimmed);
    truncate_chars(redacted.trim(), max_chars)
}

fn timestamp_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

/// Appends a sanitized event to the bounded 64-entry process trajectory ring.
pub fn record(kind: &str, detail: &str) {
    let kind = sanitize_field(kind, KIND_MAX_CHARS);
    if kind.is_empty() {
        return;
    }
    let detail = sanitize_field(detail, DETAIL_MAX_CHARS);
    let mut ring = ring().lock().unwrap_or_else(|error| error.into_inner());
    ring.next_seq = ring.next_seq.wrapping_add(1);
    let seq = ring.next_seq;
    while ring.events.len() >= TRAJECTORY_CAPACITY {
        ring.events.pop_front();
    }
    ring.events.push_back(TrajectoryEvent {
        seq,
        timestamp_ms: timestamp_ms(),
        kind,
        detail,
    });
}

/// Returns the trajectory snapshot from oldest to newest.
pub fn snapshot() -> Vec<TrajectoryEvent> {
    ring()
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .events
        .iter()
        .cloned()
        .collect()
}

#[doc(hidden)]
pub fn clear() {
    let mut ring = ring().lock().unwrap_or_else(|error| error.into_inner());
    ring.events.clear();
}
