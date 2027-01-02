//! Consumer subscription lifecycle: download with a Clash-compatible UA,
//! `Subscription-Userinfo` parsing, tolerant cleaning before `mihomo -t`,
//! multi-subscription storage and last-good retention.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chrono::Local;
use serde::Deserializer as SerdeDeserializer;
use serde::de::{
    DeserializeSeed, EnumAccess, Error as DeError, MapAccess, SeqAccess, VariantAccess, Visitor,
};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use serde_yaml::Value as YamlValue;
use serde_yaml::value::{Tag, TaggedValue};
use sha2::{Digest, Sha256};
use weir_contract::local_nodes::{
    ImportError as LocalImportError, TextDecodeError, decode_text_bytes, looks_like_clash_yaml,
    looks_like_singbox_json, parse_node_list, render_clash_profile,
};
use weir_contract::{
    RuntimePaths, SubscriptionEntry, SubscriptionSnapshot, SubscriptionUsage,
    is_informational_node, register_redacted_url, weir_text,
};

use crate::probe;

pub const SUBSCRIPTION_UA: &str = "clash.meta mihomo/1.19.35 (Weir)";
pub const SUBSCRIPTION_FETCH_TIMEOUT_MS: u64 = 15_000;
pub const SUBSCRIPTION_MAX_BYTES: usize = weir_contract::local_nodes::LOCAL_DOCUMENT_MAX_BYTES;
pub const AUTO_UPDATE_INTERVAL_SECS: u64 = 24 * 60 * 60;
const AUTO_REFRESH_BACKOFF_SECS: [u64; 4] = [300, 900, 3600, 21_600];
const STORE_FILE: &str = "subscriptions.json";
const SUB_DIR: &str = "subscriptions";
const RECOVERED_PROFILE_ID: &str = "recovered-profile";

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
struct StoredSubscription {
    id: String,
    name: String,
    #[serde(default)]
    remark: String,
    url: String,
    #[serde(default)]
    auto_update: bool,
    #[serde(default)]
    auto_interval_hours: u16,
    #[serde(default)]
    created_at: String,
    #[serde(default)]
    updated_at: String,
    #[serde(default)]
    last_attempt_at: String,
    #[serde(default)]
    last_error: String,
    #[serde(default)]
    last_success_unix: u64,
    #[serde(default)]
    last_auto_attempt_unix: u64,
    #[serde(default)]
    auto_failures: u32,
    #[serde(default)]
    skipped_nodes: u32,
    #[serde(default)]
    total_nodes: u32,
    #[serde(default)]
    usage: SubscriptionUsage,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SubscriptionStore {
    #[serde(default = "store_version")]
    version: u32,
    #[serde(default)]
    active_id: String,
    #[serde(default)]
    entries: Vec<StoredSubscription>,
}

fn store_version() -> u32 {
    1
}

fn auto_refresh_backoff_secs(failures: u32) -> u64 {
    let index = match failures {
        0 | 1 => 0,
        2 => 1,
        3 => 2,
        _ => 3,
    };
    AUTO_REFRESH_BACKOFF_SECS[index]
}

fn effective_auto_interval_hours(entry: &StoredSubscription) -> u64 {
    if !entry.auto_update {
        return 0;
    }
    match entry.auto_interval_hours {
        12 | 24 | 72 => u64::from(entry.auto_interval_hours),
        _ => 24,
    }
}

fn auto_refresh_due(entry: &StoredSubscription, now: u64) -> bool {
    let interval_hours = effective_auto_interval_hours(entry);
    if interval_hours == 0 {
        return false;
    }
    let interval_secs = interval_hours.saturating_mul(60 * 60);
    let stale = entry.last_success_unix == 0
        || now.saturating_sub(entry.last_success_unix) >= interval_secs;
    if !stale {
        return false;
    }
    if entry.last_auto_attempt_unix == 0 {
        return true;
    }
    now.saturating_sub(entry.last_auto_attempt_unix)
        >= auto_refresh_backoff_secs(entry.auto_failures)
}

impl Default for SubscriptionStore {
    fn default() -> Self {
        Self {
            version: 1,
            active_id: String::new(),
            entries: Vec::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct CleanOutcome {
    pub yaml: String,
    pub total_proxies: usize,
    pub skipped_nodes: Vec<String>,
    pub warnings: Vec<String>,
}

impl CleanOutcome {
    pub fn skipped_count(&self) -> u32 {
        self.skipped_nodes.len() as u32
    }
}

#[derive(Clone, Debug)]
pub struct FetchedSubscription {
    pub cleaned: CleanOutcome,
    pub usage: SubscriptionUsage,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JobKind {
    Add,
    Refresh,
    AutoRefresh,
}

#[derive(Clone, Debug)]
pub struct PendingJob {
    pub id: String,
    pub url: String,
    pub name_hint: String,
    pub auto_update: bool,
    pub kind: JobKind,
    pub token: u64,
}

#[derive(Clone, Debug)]
pub struct JobOutcome {
    pub job: PendingJob,
    pub result: Result<FetchedSubscription, String>,
}

#[derive(Clone, Debug)]
pub struct DeletePlan {
    id: String,
    was_active: bool,
    next_yaml: Option<String>,
    last_active: bool,
    candidate_store: SubscriptionStore,
    store_before: SubscriptionStore,
    saved_bytes: Option<Vec<u8>>,
    profile_bytes: Option<Vec<u8>>,
    profile_json_bytes: Option<Vec<u8>>,
    last_good_bytes: Option<Vec<u8>>,
    local_nodes_bytes: Option<Vec<u8>>,
}

impl DeletePlan {
    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn was_active(&self) -> bool {
        self.was_active
    }

    pub fn next_yaml(&self) -> Option<&str> {
        self.next_yaml.as_deref()
    }

    pub fn is_last_active(&self) -> bool {
        self.last_active
    }
}

pub struct SubscriptionManager {
    paths: RuntimePaths,
    store: SubscriptionStore,
    pending: Option<PendingJob>,
    next_job_token: u64,
    tx: Sender<JobOutcome>,
    rx: Receiver<JobOutcome>,
    busy_action: String,
    last_notice: String,
    last_notice_error: bool,
    notice_seq: u64,
    last_auto_sweep: Option<Instant>,
}

impl SubscriptionManager {
    pub fn new(paths: &RuntimePaths) -> Self {
        let store = load_store(&paths.home);
        let (tx, rx) = channel();
        Self {
            paths: paths.clone(),
            store,
            pending: None,
            next_job_token: 0,
            tx,
            rx,
            busy_action: String::new(),
            last_notice: String::new(),
            last_notice_error: false,
            notice_seq: 0,
            last_auto_sweep: None,
        }
    }

    fn publish_notice(&mut self, notice: String, error: bool) {
        self.last_notice = notice;
        self.last_notice_error = error;
        self.notice_seq = self.notice_seq.wrapping_add(1);
    }

    pub fn snapshot(&self) -> SubscriptionSnapshot {
        let busy = self.pending.is_some();
        let entries = self
            .store
            .entries
            .iter()
            .map(|entry| SubscriptionEntry {
                id: entry.id.clone(),
                name: entry.name.clone(),
                remark: entry.remark.clone(),
                host: url_host(&entry.url),
                active: entry.id == self.store.active_id,
                auto_update: entry.auto_update,
                auto_interval_hours: if effective_auto_interval_hours(entry) == 0 {
                    0
                } else {
                    effective_auto_interval_hours(entry) as u16
                },
                updated_at: entry.updated_at.clone(),
                last_error: entry.last_error.clone(),
                skipped_nodes: entry.skipped_nodes,
                total_nodes: entry.total_nodes,
                usage: entry.usage.clone(),
                has_saved: saved_path(&self.paths.home, &entry.id).is_file(),
            })
            .collect();
        SubscriptionSnapshot {
            entries,
            active_id: self.store.active_id.clone(),
            has_profile: self.paths.active_profile().is_some(),
            busy,
            busy_action: if busy {
                self.busy_action.clone()
            } else {
                String::new()
            },
            last_notice: self.last_notice.clone(),
            last_notice_error: self.last_notice_error,
            notice_seq: self.notice_seq,
        }
    }

    pub fn is_busy(&self) -> bool {
        self.pending.is_some()
    }

    pub fn clear_notice(&mut self) {
        self.last_notice.clear();
        self.last_notice_error = false;
    }

    pub fn start_add(
        &mut self,
        url: &str,
        name: Option<String>,
        proxy: Option<String>,
    ) -> Result<(), String> {
        if self.is_busy() {
            return Err(weir_text!(
                "已有订阅任务在进行中，请稍候",
                "Another subscription task is already running"
            )
            .to_string());
        }
        let url = validate_subscription_url(url)?;
        register_redacted_url(&url);
        let id = subscription_id(&url);
        let existing = self.store.entries.iter().find(|entry| entry.id == id);
        let name_hint = name
            .map(|n| n.trim().to_string())
            .filter(|n| !n.is_empty())
            .or_else(|| existing.map(|e| e.name.clone()))
            .unwrap_or_else(|| default_name(&url));
        let job = PendingJob {
            id,
            url,
            name_hint,
            auto_update: existing.map(|e| e.auto_update).unwrap_or(true),
            kind: if existing.is_some() {
                JobKind::Refresh
            } else {
                JobKind::Add
            },
            token: 0,
        };
        self.spawn(job, proxy, "add");
        Ok(())
    }

    pub fn start_refresh(&mut self, id: &str, proxy: Option<String>) -> Result<(), String> {
        if self.is_busy() {
            return Err(weir_text!(
                "已有订阅任务在进行中，请稍候",
                "Another subscription task is already running"
            )
            .to_string());
        }
        let Some(entry) = self.store.entries.iter().find(|entry| entry.id == id) else {
            return Err(weir_text!("订阅不存在", "Subscription not found").to_string());
        };
        register_redacted_url(&entry.url);
        let job = PendingJob {
            id: entry.id.clone(),
            url: entry.url.clone(),
            name_hint: entry.name.clone(),
            auto_update: entry.auto_update,
            kind: JobKind::Refresh,
            token: 0,
        };
        self.spawn(job, proxy, "refresh");
        Ok(())
    }

    pub fn start_auto_refresh(&mut self, proxy: Option<String>) -> Option<String> {
        if self.is_busy()
            || self
                .last_auto_sweep
                .is_some_and(|last| last.elapsed() < Duration::from_secs(60))
        {
            return None;
        }
        self.last_auto_sweep = Some(Instant::now());
        let now = now_unix();
        let due = self
            .store
            .entries
            .iter()
            .find(|entry| auto_refresh_due(entry, now))
            .cloned()?;
        register_redacted_url(&due.url);
        let id = due.id.clone();
        if let Some(entry) = self.store.entries.iter_mut().find(|e| e.id == id) {
            entry.last_auto_attempt_unix = now;
        }
        let _ = save_store(&self.paths.home, &self.store);
        let job = PendingJob {
            id: due.id,
            url: due.url,
            name_hint: due.name,
            auto_update: true,
            kind: JobKind::AutoRefresh,
            token: 0,
        };
        self.spawn(job, proxy, "auto refresh");
        Some(id)
    }

    fn spawn(&mut self, mut job: PendingJob, proxy: Option<String>, action: &str) {
        self.next_job_token = self.next_job_token.wrapping_add(1).max(1);
        job.token = self.next_job_token;
        let worker_job = job.clone();
        let tx = self.tx.clone();
        let _ = std::thread::Builder::new()
            .name("weir-subscription".into())
            .spawn(move || {
                #[cfg(test)]
                let result = fetch_subscription_for_test(&worker_job.url, proxy.as_deref());
                #[cfg(not(test))]
                let result = fetch_subscription(&worker_job.url, proxy.as_deref());
                let _ = tx.send(JobOutcome {
                    job: worker_job,
                    result,
                });
            });
        self.pending = Some(job);
        self.busy_action = action.to_string();
    }

    pub fn poll(&mut self) -> Option<JobOutcome> {
        loop {
            match self.rx.try_recv() {
                Ok(outcome) => {
                    let Some(pending) = self.pending.as_ref() else {
                        continue;
                    };
                    if outcome.job.token != pending.token {
                        continue;
                    }
                    self.pending = None;
                    self.busy_action.clear();
                    return Some(outcome);
                }
                Err(TryRecvError::Empty) | Err(TryRecvError::Disconnected) => return None,
            }
        }
    }

    pub fn cancel_pending_for(&mut self, id: &str) -> bool {
        if self
            .pending
            .as_ref()
            .is_some_and(|pending| pending.id == id)
        {
            self.pending = None;
            self.busy_action.clear();
            true
        } else {
            false
        }
    }

    pub fn has_pending(&self) -> bool {
        self.pending.is_some()
    }

    #[cfg(test)]
    pub(crate) fn due_schedule_plan(&self, now: u64) -> Vec<(String, u16)> {
        self.store
            .entries
            .iter()
            .filter(|entry| auto_refresh_due(entry, now))
            .map(|entry| {
                (
                    entry.id.clone(),
                    effective_auto_interval_hours(entry) as u16,
                )
            })
            .collect()
    }

    pub fn pending_id(&self) -> Option<&str> {
        self.pending.as_ref().map(|job| job.id.as_str())
    }

    /// Called after `mihomo -t` and hot reload succeeded. Persists the cleaned
    /// YAML as this subscription's last-good snapshot and makes it active.
    pub fn commit_success(
        &mut self,
        job: &PendingJob,
        fetched: FetchedSubscription,
    ) -> Result<(), String> {
        let existing = self.store.entries.iter().any(|entry| entry.id == job.id);
        if !existing && job.kind != JobKind::Add {
            return Err(weir_text!(
                "订阅已删除，刷新结果已丢弃",
                "The subscription was deleted; the refresh result was discarded"
            )
            .to_string());
        }
        let saved = saved_path(&self.paths.home, &job.id);
        let previous_saved = fs::read(&saved).ok();
        write_saved(&self.paths.home, &job.id, &fetched.cleaned.yaml)
            .map_err(|err| err.to_string())?;
        let now = timestamp();
        let mut candidate = self.store.clone();
        let entry = if let Some(entry) = candidate
            .entries
            .iter_mut()
            .find(|entry| entry.id == job.id)
        {
            entry.url = job.url.clone();
            entry.name = job.name_hint.clone();
            entry.updated_at = now.clone();
            entry.last_attempt_at = now;
            entry.last_error.clear();
            entry.last_success_unix = now_unix();
            entry.auto_failures = 0;
            entry.last_auto_attempt_unix = 0;
            entry.skipped_nodes = fetched.cleaned.skipped_count();
            entry.total_nodes = fetched.cleaned.total_proxies as u32;
            entry.usage = fetched.usage.clone();
            entry.clone()
        } else {
            let entry = StoredSubscription {
                id: job.id.clone(),
                name: job.name_hint.clone(),
                remark: String::new(),
                url: job.url.clone(),
                auto_update: job.auto_update,
                auto_interval_hours: if job.auto_update { 24 } else { 0 },
                created_at: now.clone(),
                updated_at: now.clone(),
                last_attempt_at: now,
                last_error: String::new(),
                last_success_unix: now_unix(),
                last_auto_attempt_unix: 0,
                auto_failures: 0,
                skipped_nodes: fetched.cleaned.skipped_count(),
                total_nodes: fetched.cleaned.total_proxies as u32,
                usage: fetched.usage.clone(),
            };
            candidate.entries.push(entry.clone());
            entry
        };
        if job.kind == JobKind::Add
            || candidate.active_id == entry.id
            || candidate.active_id.is_empty()
        {
            candidate.active_id = entry.id.clone();
        }
        let notice = skipped_notice(entry.skipped_nodes, entry.total_nodes);
        if let Err(err) = save_store(&self.paths.home, &candidate) {
            match previous_saved {
                Some(bytes) => {
                    let _ =
                        write_saved(&self.paths.home, &job.id, &String::from_utf8_lossy(&bytes));
                }
                None => {
                    let _ = fs::remove_file(&saved);
                }
            }
            return Err(err);
        }
        self.store = candidate;
        self.publish_notice(notice, false);
        Ok(())
    }

    pub fn record_failure(&mut self, job: Option<&PendingJob>, error: String) {
        let now = timestamp();
        if let Some(job) = job {
            if let Some(entry) = self
                .store
                .entries
                .iter_mut()
                .find(|entry| entry.id == job.id)
            {
                entry.last_attempt_at = now;
                entry.last_error = error.clone();
                if job.kind == JobKind::AutoRefresh {
                    entry.auto_failures = entry.auto_failures.saturating_add(1);
                    entry.last_auto_attempt_unix = now_unix();
                }
            }
            let _ = save_store(&self.paths.home, &self.store);
        }
        self.publish_notice(error, true);
    }

    pub fn note_local_success(&mut self, skipped: u32, total: u32) {
        self.publish_notice(skipped_notice(skipped, total), false);
    }

    pub fn note_error(&mut self, error: String) {
        self.publish_notice(error, true);
    }

    /// Returns cleaned YAML for an existing saved subscription. The caller
    /// preflights and applies it before calling `commit_select`.
    pub fn prepare_select(&self, id: &str) -> Result<String, String> {
        if !self.store.entries.iter().any(|entry| entry.id == id) {
            return Err(weir_text!("订阅不存在", "Subscription not found").to_string());
        }
        let path = saved_path(&self.paths.home, id);
        fs::read_to_string(&path).map_err(|_| {
            weir_text!(
                "该订阅尚未保存有效配置，请先刷新",
                "This subscription has no valid saved profile; refresh it first"
            )
            .to_string()
        })
    }

    pub fn commit_select(&mut self, id: &str) -> Result<(), String> {
        let mut candidate = self.store.clone();
        candidate.active_id = id.to_string();
        let notice = candidate
            .entries
            .iter()
            .find(|entry| entry.id == id)
            .map(|entry| skipped_notice(entry.skipped_nodes, entry.total_nodes));
        save_store(&self.paths.home, &candidate)?;
        self.store = candidate;
        if let Some(notice) = notice {
            self.publish_notice(notice, false);
        }
        Ok(())
    }

    /// Computes a transactional delete without mutating the store or files.
    pub fn plan_delete(&self, id: &str) -> Result<DeletePlan, String> {
        let Some(pos) = self.store.entries.iter().position(|entry| entry.id == id) else {
            return Err(weir_text!("订阅不存在", "Subscription not found").to_string());
        };
        let mut candidate = self.store.clone();
        let was_active = candidate.active_id == id;
        candidate.entries.remove(pos);
        let next = if !was_active {
            None
        } else if let Some(next) = candidate.entries.iter().find_map(|entry| {
            fs::read_to_string(saved_path(&self.paths.home, &entry.id))
                .ok()
                .map(|yaml| (entry.id.clone(), yaml))
        }) {
            candidate.active_id = next.0.clone();
            Some(next)
        } else {
            candidate.active_id.clear();
            None
        };
        let last_active = was_active && next.is_none();
        let next_yaml = next.map(|(_, yaml)| yaml);
        let local_nodes_path = self
            .paths
            .home
            .join(weir_contract::local_nodes::LOCAL_NODES_STORE_FILE);
        Ok(DeletePlan {
            id: id.to_string(),
            was_active,
            next_yaml,
            last_active,
            candidate_store: candidate,
            store_before: self.store.clone(),
            saved_bytes: fs::read(saved_path(&self.paths.home, id)).ok(),
            profile_bytes: if last_active {
                fs::read(&self.paths.profile_yaml).ok()
            } else {
                None
            },
            profile_json_bytes: if last_active {
                fs::read(&self.paths.profile_json).ok()
            } else {
                None
            },
            last_good_bytes: if last_active {
                fs::read(self.paths.run.join("last-good-subscription.yaml")).ok()
            } else {
                None
            },
            local_nodes_bytes: if id == "local-nodes" {
                fs::read(&local_nodes_path).ok()
            } else {
                None
            },
        })
    }

    fn restore_delete_file(path: &Path, bytes: Option<&[u8]>) {
        match bytes {
            Some(bytes) => {
                let _ = weir_contract::write_bytes_atomic_with(path, bytes, |staged| {
                    let _ = crate::tun::protect_private_file(staged);
                });
                let _ = crate::tun::protect_private_file(path);
            }
            None => {
                let _ = fs::remove_file(path);
            }
        }
    }

    /// Commits a prepared delete after fallback preflight and TUN safety checks.
    /// A store write or file cleanup failure restores the previous store/files.
    pub fn commit_delete(&mut self, plan: DeletePlan) -> Result<Option<String>, String> {
        if plan.candidate_store.active_id.is_empty()
            && plan
                .candidate_store
                .entries
                .iter()
                .any(|entry| entry.id == plan.id)
        {
            return Err(
                weir_text!("删除事务状态无效", "Delete transaction state is invalid").to_string(),
            );
        }
        save_store(&self.paths.home, &plan.candidate_store)?;
        let saved = saved_path(&self.paths.home, &plan.id);
        let local_nodes_path = self
            .paths
            .home
            .join(weir_contract::local_nodes::LOCAL_NODES_STORE_FILE);
        let last_good = self.paths.run.join("last-good-subscription.yaml");
        let cleanup_result = (|| -> Result<(), String> {
            remove_if_exists(&saved)?;
            if plan.id == "local-nodes" {
                remove_if_exists(&local_nodes_path)?;
            }
            if plan.last_active {
                remove_if_exists(&self.paths.profile_yaml)?;
                remove_if_exists(&last_good)?;
                remove_if_exists(&self.paths.profile_json)?;
            }
            Ok(())
        })();
        if let Err(err) = cleanup_result {
            let _ = save_store(&self.paths.home, &plan.store_before);
            Self::restore_delete_file(&saved, plan.saved_bytes.as_deref());
            if plan.id == "local-nodes" {
                Self::restore_delete_file(&local_nodes_path, plan.local_nodes_bytes.as_deref());
            }
            if plan.last_active {
                Self::restore_delete_file(&self.paths.profile_yaml, plan.profile_bytes.as_deref());
                Self::restore_delete_file(&last_good, plan.last_good_bytes.as_deref());
                Self::restore_delete_file(
                    &self.paths.profile_json,
                    plan.profile_json_bytes.as_deref(),
                );
            }
            return Err(err);
        }
        self.store = plan.candidate_store;
        if !plan.was_active {
            return Ok(None);
        }
        if let Some(yaml) = plan.next_yaml {
            return Ok(Some(yaml));
        }
        Ok(Some(String::new()))
    }

    /// Removes a subscription and its saved YAML. Returns the next active
    /// cleaned YAML when another subscription should be applied, or an empty
    /// string when no subscription remains and the active profile was removed.
    pub fn delete(&mut self, id: &str) -> Result<Option<String>, String> {
        let plan = self.plan_delete(id)?;
        self.commit_delete(plan)
    }

    pub fn set_auto(&mut self, id: &str, auto_update: bool) -> Result<(), String> {
        let Some(entry) = self.store.entries.iter_mut().find(|entry| entry.id == id) else {
            return Err(weir_text!("订阅不存在", "Subscription not found").to_string());
        };
        entry.auto_update = auto_update;
        if auto_update && !matches!(entry.auto_interval_hours, 12 | 24 | 72) {
            entry.auto_interval_hours = 24;
        }
        if !auto_update {
            entry.auto_interval_hours = 0;
        }
        save_store(&self.paths.home, &self.store)
    }

    pub fn set_auto_schedule(&mut self, id: &str, hours: u16) -> Result<(), String> {
        if !matches!(hours, 0 | 12 | 24 | 72) {
            return Err(weir_text!(
                "自动更新周期仅支持关闭、12、24 或 72 小时",
                "Auto-update interval must be off, 12, 24 or 72 hours"
            )
            .to_string());
        }
        let Some(entry) = self.store.entries.iter_mut().find(|entry| entry.id == id) else {
            return Err(weir_text!("订阅不存在", "Subscription not found").to_string());
        };
        entry.auto_update = hours > 0;
        entry.auto_interval_hours = hours;
        save_store(&self.paths.home, &self.store)
    }

    pub fn update_entry(
        &mut self,
        id: &str,
        remark: Option<&str>,
        url: Option<&str>,
    ) -> Result<bool, String> {
        let cleaned_remark = match remark {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.chars().count() > 80 {
                    return Err(weir_text!(
                        "备注名称不能超过 80 个字符",
                        "Remark name cannot exceed 80 characters"
                    )
                    .to_string());
                }
                if trimmed.chars().any(char::is_control) {
                    return Err(weir_text!(
                        "备注名称包含控制字符",
                        "Remark name contains control characters"
                    )
                    .to_string());
                }
                Some(trimmed.to_string())
            }
            None => None,
        };
        let new_url = match url {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Err(
                        weir_text!("订阅链接不能为空", "Subscription URL cannot be empty")
                            .to_string(),
                    );
                }
                Some(validate_subscription_url(trimmed)?)
            }
            None => None,
        };
        let Some(current_url) = self
            .store
            .entries
            .iter()
            .find(|entry| entry.id == id)
            .map(|entry| entry.url.clone())
        else {
            return Err(weir_text!("订阅不存在", "Subscription not found").to_string());
        };
        let url_changed = new_url
            .as_ref()
            .is_some_and(|candidate| candidate != &current_url);
        if let Some(candidate) = new_url.as_ref()
            && url_changed
        {
            register_redacted_url(candidate);
        }
        let mut candidate_store = self.store.clone();
        let Some(entry) = candidate_store
            .entries
            .iter_mut()
            .find(|entry| entry.id == id)
        else {
            return Err(weir_text!("订阅不存在", "Subscription not found").to_string());
        };
        if let Some(cleaned_remark) = cleaned_remark {
            entry.remark = cleaned_remark;
        }
        if url_changed && let Some(new_url) = new_url {
            entry.url = new_url;
        }
        save_store(&self.paths.home, &candidate_store)?;
        self.store = candidate_store;
        Ok(url_changed)
    }

    /// Applies a locally selected YAML file immediately. The caller preflights
    /// and applies the returned YAML first, then calls `commit_local`.
    pub fn prepare_local(&mut self, name: &str, raw_yaml: &str) -> Result<CleanOutcome, String> {
        let cleaned = clean_local_import(raw_yaml)?;
        let id = local_id(name, raw_yaml);
        self.pending = None;
        self.busy_action.clear();
        let _ = id;
        Ok(cleaned)
    }

    pub fn commit_local(
        &mut self,
        name: &str,
        raw_yaml: &str,
        cleaned: &CleanOutcome,
    ) -> Result<(), String> {
        let now = timestamp();
        let id = local_id(name, raw_yaml);
        let entry_name = if name.trim().is_empty() {
            weir_text!("本地订阅", "Local profile").to_string()
        } else {
            name.trim().to_string()
        };
        let saved = saved_path(&self.paths.home, &id);
        let previous_saved = fs::read(&saved).ok();
        write_saved(&self.paths.home, &id, &cleaned.yaml).map_err(|err| err.to_string())?;
        let mut candidate = self.store.clone();
        if let Some(entry) = candidate.entries.iter_mut().find(|e| e.id == id) {
            entry.name = entry_name;
            entry.updated_at = now.clone();
            entry.last_attempt_at = now;
            entry.last_error.clear();
            entry.last_success_unix = now_unix();
            entry.skipped_nodes = cleaned.skipped_count();
            entry.total_nodes = cleaned.total_proxies as u32;
            entry.url.clear();
        } else {
            candidate.entries.push(StoredSubscription {
                id: id.clone(),
                name: entry_name,
                remark: String::new(),
                url: String::new(),
                auto_update: false,
                auto_interval_hours: 0,
                created_at: now.clone(),
                updated_at: now.clone(),
                last_attempt_at: now,
                last_error: String::new(),
                last_success_unix: now_unix(),
                last_auto_attempt_unix: 0,
                auto_failures: 0,
                skipped_nodes: cleaned.skipped_count(),
                total_nodes: cleaned.total_proxies as u32,
                usage: SubscriptionUsage::default(),
            });
        }
        candidate.active_id = id.clone();
        let notice = skipped_notice(cleaned.skipped_count(), cleaned.total_proxies as u32);
        if let Err(err) = save_store(&self.paths.home, &candidate) {
            match previous_saved {
                Some(bytes) => {
                    let _ = write_saved(&self.paths.home, &id, &String::from_utf8_lossy(&bytes));
                }
                None => {
                    let _ = fs::remove_file(&saved);
                }
            }
            return Err(err);
        }
        self.store = candidate;
        self.publish_notice(notice, false);
        Ok(())
    }

    /// Cleans and validates a locally generated self-built node profile. DNS
    /// stays because the document is generated in-process, never downloaded.
    pub fn prepare_local_nodes(&self, raw_yaml: &str) -> Result<CleanOutcome, String> {
        clean_local_nodes_profile(raw_yaml)
    }

    /// Persists the unified Local Nodes entry under a stable id so every
    /// subsequent paste updates the same saved profile and entry.
    pub fn commit_local_nodes(
        &mut self,
        name: &str,
        cleaned: &CleanOutcome,
        nodes: &[serde_json::Value],
    ) -> Result<(), String> {
        let now = timestamp();
        let id = "local-nodes".to_string();
        let entry_name = if name.trim().is_empty() {
            weir_text!("我的自建", "Local Nodes").to_string()
        } else {
            name.trim().to_string()
        };
        write_saved(&self.paths.home, &id, &cleaned.yaml).map_err(|err| err.to_string())?;
        crate::local_nodes::save_nodes(&self.paths.home, nodes)?;
        if let Some(entry) = self.store.entries.iter_mut().find(|e| e.id == id) {
            entry.name = entry_name;
            entry.updated_at = now.clone();
            entry.last_attempt_at = now;
            entry.last_error.clear();
            entry.last_success_unix = now_unix();
            entry.skipped_nodes = cleaned.skipped_count();
            entry.total_nodes = cleaned.total_proxies as u32;
            entry.url.clear();
        } else {
            self.store.entries.push(StoredSubscription {
                id: id.clone(),
                name: entry_name,
                remark: String::new(),
                url: String::new(),
                auto_update: false,
                auto_interval_hours: 0,
                created_at: now.clone(),
                updated_at: now.clone(),
                last_attempt_at: now,
                last_error: String::new(),
                last_success_unix: now_unix(),
                last_auto_attempt_unix: 0,
                auto_failures: 0,
                skipped_nodes: cleaned.skipped_count(),
                total_nodes: cleaned.total_proxies as u32,
                usage: SubscriptionUsage::default(),
            });
        }
        self.store.active_id = id;
        let notice = skipped_notice(cleaned.skipped_count(), cleaned.total_proxies as u32);
        save_store(&self.paths.home, &self.store)?;
        self.publish_notice(notice, false);
        Ok(())
    }

    /// Ensures the active subscription is still backed by its last-good saved
    /// copy. Used when the live profile is missing or failed preflight.
    pub fn last_good_for_active(&self) -> Option<(String, String)> {
        let entry = self
            .store
            .entries
            .iter()
            .find(|entry| entry.id == self.store.active_id)?;
        let yaml = fs::read_to_string(saved_path(&self.paths.home, &entry.id)).ok()?;
        Some((entry.id.clone(), yaml))
    }

    pub fn any_saved_yaml(&self) -> Option<(String, String)> {
        self.store.entries.iter().find_map(|entry| {
            fs::read_to_string(saved_path(&self.paths.home, &entry.id))
                .ok()
                .map(|yaml| (entry.id.clone(), yaml))
        })
    }

    pub fn has_valid_entries(&self) -> bool {
        self.store
            .entries
            .iter()
            .any(|entry| saved_path(&self.paths.home, &entry.id).is_file())
    }

    pub fn active_id(&self) -> &str {
        &self.store.active_id
    }

    pub fn active_usage(&self) -> Option<SubscriptionUsage> {
        self.store
            .entries
            .iter()
            .find(|entry| entry.id == self.store.active_id)
            .map(|entry| entry.usage.clone())
    }
}

pub fn skipped_notice(skipped: u32, total: u32) -> String {
    if skipped == 0 {
        format!(
            weir_text!(
                "订阅已更新 · {total} 个节点",
                "Subscription updated · {total} nodes"
            ),
            total = total
        )
    } else {
        format!(
            weir_text!(
                "已跳过 {skipped} 个无效节点 · 保留 {kept} 个可用节点",
                "Skipped {skipped} invalid nodes · kept {kept} usable nodes"
            ),
            skipped = skipped,
            kept = total
        )
    }
}

fn subscription_dir(home: &Path) -> PathBuf {
    home.join(SUB_DIR)
}

fn remove_if_exists(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("cannot remove {}: {err}", path.display())),
    }
}

fn store_path(home: &Path) -> PathBuf {
    home.join(STORE_FILE)
}

fn valid_subscription_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

pub fn saved_path(home: &Path, id: &str) -> PathBuf {
    let safe_id = if valid_subscription_id(id) {
        id
    } else {
        "__invalid__"
    };
    subscription_dir(home).join(format!("{safe_id}.yaml"))
}

fn write_saved(home: &Path, id: &str, yaml: &str) -> std::io::Result<()> {
    if !valid_subscription_id(id) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid subscription id",
        ));
    }
    let dir = subscription_dir(home);
    let path = dir.join(format!("{id}.yaml"));
    weir_contract::write_bytes_atomic_with(&path, yaml.as_bytes(), |staged| {
        let _ = crate::tun::protect_private_file(staged);
    })?;
    let _ = crate::tun::protect_private_file(&path);
    Ok(())
}

fn active_profile_bytes(home: &Path) -> Option<Vec<u8>> {
    for name in ["profile.yaml", "profile.json"] {
        let path = home.join(name);
        if path.is_file()
            && let Ok(bytes) = fs::read(&path)
            && !bytes.is_empty()
        {
            return Some(bytes);
        }
    }
    None
}

fn saved_profile_ids(home: &Path) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    let Ok(entries) = fs::read_dir(subscription_dir(home)) else {
        return ids;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|value| value.to_str()) else {
            continue;
        };
        let Some(id) = name.strip_suffix(".yaml") else {
            continue;
        };
        if valid_subscription_id(id) {
            ids.insert(id.to_string());
        }
    }
    ids
}

fn recovered_saved_entry(home: &Path, id: &str) -> StoredSubscription {
    let saved = saved_path(home, id);
    let total_nodes = fs::read_to_string(&saved)
        .ok()
        .and_then(|raw| {
            let raw = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
            serde_yaml::from_str::<YamlValue>(raw).ok()
        })
        .and_then(|doc| {
            doc.as_mapping()
                .and_then(|map| map.get(YamlValue::String("proxies".into())))
                .and_then(YamlValue::as_sequence)
                .map(|items| items.len() as u32)
        })
        .unwrap_or(0);
    let updated_unix = fs::metadata(&saved)
        .ok()
        .and_then(|meta| meta.modified().ok())
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let updated_at = if updated_unix > 0 {
        chrono::DateTime::from_timestamp(updated_unix as i64, 0)
            .map(|time| {
                time.with_timezone(&Local)
                    .format("%Y-%m-%d %H:%M:%S")
                    .to_string()
            })
            .unwrap_or_default()
    } else {
        String::new()
    };
    StoredSubscription {
        id: id.to_string(),
        name: id.to_string(),
        remark: String::new(),
        url: String::new(),
        auto_update: false,
        auto_interval_hours: 0,
        created_at: updated_at.clone(),
        updated_at: updated_at.clone(),
        last_attempt_at: updated_at,
        last_error: String::new(),
        last_success_unix: updated_unix,
        last_auto_attempt_unix: 0,
        auto_failures: 0,
        skipped_nodes: 0,
        total_nodes,
        usage: SubscriptionUsage::default(),
    }
}

fn load_store(home: &Path) -> SubscriptionStore {
    let path = store_path(home);
    let mut repaired = false;
    let mut persist_recovery = true;
    let mut store = match fs::read(&path) {
        Ok(bytes) => match serde_json::from_slice::<SubscriptionStore>(&bytes) {
            Ok(store) => store,
            Err(_) => {
                let _ = weir_contract::backup_corrupt_bytes(&path, &bytes);
                repaired = true;
                SubscriptionStore::default()
            }
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => SubscriptionStore::default(),
        Err(_) => {
            persist_recovery = false;
            SubscriptionStore::default()
        }
    };
    let original_len = store.entries.len();
    store
        .entries
        .retain(|entry| valid_subscription_id(&entry.id));
    if store.entries.len() != original_len {
        repaired = true;
    }
    let mut seen = BTreeSet::new();
    let before_dedupe = store.entries.len();
    store.entries.retain(|entry| seen.insert(entry.id.clone()));
    if store.entries.len() != before_dedupe {
        repaired = true;
    }
    for id in saved_profile_ids(home) {
        if !store.entries.iter().any(|entry| entry.id == id) {
            store.entries.push(recovered_saved_entry(home, &id));
            repaired = true;
        }
    }
    if store.entries.is_empty() {
        if let Some(bytes) = active_profile_bytes(home)
            && let Ok(text) = std::str::from_utf8(&bytes)
            && write_saved(home, RECOVERED_PROFILE_ID, text).is_ok()
        {
            store
                .entries
                .push(recovered_saved_entry(home, RECOVERED_PROFILE_ID));
            store.active_id = RECOVERED_PROFILE_ID.to_string();
            repaired = true;
        } else if !store.active_id.is_empty() {
            store.active_id.clear();
            repaired = true;
        }
    } else {
        let active_valid = !store.active_id.is_empty()
            && store
                .entries
                .iter()
                .any(|entry| entry.id == store.active_id && saved_path(home, &entry.id).is_file());
        if !active_valid {
            let previous = std::mem::take(&mut store.active_id);
            let profile_bytes = active_profile_bytes(home);
            let profile_match = profile_bytes.and_then(|bytes| {
                store
                    .entries
                    .iter()
                    .find(|entry| {
                        let saved = saved_path(home, &entry.id);
                        saved.is_file()
                            && fs::read(&saved).ok().as_deref() == Some(bytes.as_slice())
                    })
                    .map(|entry| entry.id.clone())
            });
            let chosen = profile_match.or_else(|| {
                let with_saved: Vec<&StoredSubscription> = store
                    .entries
                    .iter()
                    .filter(|entry| saved_path(home, &entry.id).is_file())
                    .collect();
                if with_saved.len() == 1 {
                    Some(with_saved[0].id.clone())
                } else {
                    with_saved.first().map(|entry| entry.id.clone())
                }
            });
            let chosen = chosen.or_else(|| store.entries.first().map(|entry| entry.id.clone()));
            if let Some(id) = chosen {
                store.active_id = id;
            }
            if store.active_id != previous {
                repaired = true;
            }
        }
    }
    for entry in &store.entries {
        if !entry.url.is_empty() {
            register_redacted_url(&entry.url);
        }
    }
    if repaired && persist_recovery {
        let _ = save_store(home, &store);
    }
    store
}

fn save_store(home: &Path, store: &SubscriptionStore) -> Result<(), String> {
    let path = store_path(home);
    let bytes = serde_json::to_vec_pretty(store).map_err(|e| e.to_string())?;
    weir_contract::write_bytes_atomic_with(&path, &bytes, |staged| {
        let _ = crate::tun::protect_private_file(staged);
    })
    .map_err(|e| e.to_string())?;
    let _ = crate::tun::protect_private_file(&path);
    Ok(())
}

pub fn validate_subscription_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(weir_text!("请输入订阅链接", "Enter a subscription URL").to_string());
    }
    let lower = trimmed.to_ascii_lowercase();
    if !(lower.starts_with("https://") || lower.starts_with("http://")) {
        return Err(weir_text!(
            "订阅链接需以 http:// 或 https:// 开头",
            "Subscription URL must start with http:// or https://"
        )
        .to_string());
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(weir_text!(
            "订阅链接包含空白或控制字符",
            "Subscription URL contains whitespace or control characters"
        )
        .to_string());
    }
    if trimmed.contains('\\') {
        return Err(weir_text!(
            "订阅链接包含不支持的反斜杠字符",
            "Subscription URL contains unsupported backslash characters"
        )
        .to_string());
    }
    let host = url_host(trimmed);
    if host.is_empty() {
        return Err(weir_text!("订阅链接缺少主机名", "Subscription URL has no host").to_string());
    }
    if probe::static_host_forbidden(&host) {
        return Err(weir_text!(
            "订阅链接必须指向公网地址，不能使用本机、内网或保留地址",
            "Subscription URL must point to a public address, not a local, private or reserved host"
        )
        .to_string());
    }
    Ok(trimmed.to_string())
}

/// Host-only display form; never includes path, query, fragment or userinfo.
/// The host is normalized (lowercase ASCII, trailing dots stripped) so policy
/// checks and display always agree.
pub fn url_host(url: &str) -> String {
    let Some((_, rest)) = url.split_once("://") else {
        return String::new();
    };
    let authority = rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .rsplit('@')
        .next()
        .unwrap_or("");
    if authority.is_empty() {
        return String::new();
    }
    let host = if let Some(rest) = authority.strip_prefix('[') {
        let Some((inside, after)) = rest.split_once(']') else {
            return String::new();
        };
        let port_ok = after.is_empty()
            || after
                .strip_prefix(':')
                .is_some_and(|port| !port.is_empty() && port.chars().all(|ch| ch.is_ascii_digit()));
        if !port_ok {
            return String::new();
        }
        format!("[{inside}]")
    } else {
        let host = authority
            .rsplit_once(':')
            .filter(|(_, port)| !port.is_empty() && port.chars().all(|ch| ch.is_ascii_digit()))
            .map(|(host, _)| host.to_string())
            .unwrap_or_else(|| authority.to_string());
        if host.contains(':') {
            return String::new();
        }
        host
    };
    let Some(normalized) = probe::normalize_host(&host) else {
        return String::new();
    };
    if normalized.contains(':') {
        format!("[{normalized}]")
    } else {
        normalized
    }
}

fn default_name(url: &str) -> String {
    let host = url_host(url);
    if host.is_empty() {
        weir_text!("远程订阅", "Remote subscription").to_string()
    } else {
        host
    }
}

fn subscription_id(url: &str) -> String {
    let digest = Sha256::digest(url.as_bytes());
    digest.iter().take(6).map(|b| format!("{b:02x}")).collect()
}

fn local_id(name: &str, raw_yaml: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(name.as_bytes());
    hasher.update(b"\0");
    hasher.update(raw_yaml.as_bytes());
    let digest = hasher.finalize();
    format!(
        "local-{}",
        digest
            .iter()
            .take(5)
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    )
}

fn timestamp() -> String {
    Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Parses `upload=...; download=...; total=...; expire=...` into byte counts
/// and a unix expiry timestamp. Unknown or malformed fields are ignored.
pub fn parse_userinfo(header: &str) -> SubscriptionUsage {
    let mut usage = SubscriptionUsage::default();
    for part in header.split([';', ',']) {
        let Some((key, value)) = part.split_once('=') else {
            continue;
        };
        let Ok(number) = value.trim().parse::<u64>() else {
            continue;
        };
        match key.trim().to_ascii_lowercase().as_str() {
            "upload" => usage.upload = number,
            "download" => usage.download = number,
            "total" => usage.total = number,
            "expire" => usage.expire = number,
            _ => {}
        }
    }
    usage
}

/// Fetches, parses and cleans a subscription. Returns a readable error with no
/// URL content so callers can store/display it without extra redaction. Direct
/// fetch runs first; a public hostname resolving into the Fake-IP range is
/// retried through `proxy` when supplied.
pub fn fetch_subscription(url: &str, proxy: Option<&str>) -> Result<FetchedSubscription, String> {
    fetch_subscription_policy(url, proxy, false)
}

#[cfg(test)]
pub(crate) fn fetch_subscription_for_test(
    url: &str,
    proxy: Option<&str>,
) -> Result<FetchedSubscription, String> {
    fetch_subscription_policy(url, proxy, true)
}

fn subscription_http_get(
    url: &str,
    proxy: Option<&str>,
    allow_loopback_test: bool,
) -> Result<probe::FetchedHttp, probe::ProbeError> {
    #[cfg(test)]
    if allow_loopback_test {
        return probe::http_get_subscription_for_test(
            url,
            proxy,
            SUBSCRIPTION_FETCH_TIMEOUT_MS,
            SUBSCRIPTION_MAX_BYTES,
            SUBSCRIPTION_UA,
        );
    }
    #[cfg(not(test))]
    let _ = allow_loopback_test;
    probe::http_get_subscription(
        url,
        proxy,
        SUBSCRIPTION_FETCH_TIMEOUT_MS,
        SUBSCRIPTION_MAX_BYTES,
        SUBSCRIPTION_UA,
    )
}

fn fetch_subscription_policy(
    url: &str,
    proxy: Option<&str>,
    allow_loopback_test: bool,
) -> Result<FetchedSubscription, String> {
    let target = if allow_loopback_test {
        url.to_string()
    } else {
        validate_subscription_url(url)?
    };
    let direct = subscription_http_get(&target, None, allow_loopback_test);
    let fetched = match direct {
        Ok(response) => Ok(response),
        Err(err) if err.kind == probe::ProbeErrorKind::FakeIp => match proxy {
            Some(proxy_url) => {
                match subscription_http_get(&target, Some(proxy_url), allow_loopback_test) {
                    Ok(response) => Ok(response),
                    Err(proxy_err)
                        if matches!(
                            proxy_err.kind,
                            probe::ProbeErrorKind::Proxy | probe::ProbeErrorKind::FakeIp
                        ) =>
                    {
                        Err(err)
                    }
                    Err(proxy_err) => Err(proxy_err),
                }
            }
            None => Err(err),
        },
        Err(err) => Err(err),
    };
    let response = fetched.map_err(|err| match err.kind {
        probe::ProbeErrorKind::Timeout => weir_text!(
            "订阅拉取超时，已保留上一份可用配置",
            "Subscription fetch timed out; the last-good profile was kept"
        )
        .to_string(),
        probe::ProbeErrorKind::FakeIp => weir_text!(
            "检测到系统 Fake-IP 虚拟网卡拦截了 DNS 解析，已拒绝直连；请暂停其他工具的 TUN 模式后重试，或启动 Weir 核心后刷新订阅；已保留上一份可用配置",
            "DNS resolution was intercepted by a system Fake-IP virtual adapter, so direct fetch was blocked; pause other tools' TUN mode and try again, or start the Weir core and refresh; the last-good profile was kept"
        )
        .to_string(),
        _ => format!(
            weir_text!(
                "订阅拉取失败：{}；已保留上一份可用配置",
                "Subscription fetch failed: {}; the last-good profile was kept"
            ),
            err.kind.label()
        ),
    })?;
    if response.status != 200 {
        return Err(format!(
            weir_text!(
                "订阅服务器返回 HTTP {}；已保留上一份可用配置",
                "Subscription server returned HTTP {}; the last-good profile was kept"
            ),
            response.status
        ));
    }
    if response.truncated || response.body.len() > SUBSCRIPTION_MAX_BYTES {
        return Err(weir_text!(
            "订阅内容超过 4 MiB 上限；已保留上一份可用配置",
            "Subscription response exceeded the 4 MiB limit; the last-good profile was kept"
        )
        .to_string());
    }
    if response.body.is_empty() {
        return Err(weir_text!(
            "订阅内容为空；已保留上一份可用配置",
            "Subscription response was empty; the last-good profile was kept"
        )
        .to_string());
    }
    let raw = decode_text_bytes(&response.body).map_err(subscription_decode_error)?;
    let cleaned = clean_remote_subscription(&raw)?;
    let usage = response
        .header("subscription-userinfo")
        .map(parse_userinfo)
        .unwrap_or_default();
    Ok(FetchedSubscription { cleaned, usage })
}

fn subscription_decode_error(err: TextDecodeError) -> String {
    match err {
        TextDecodeError::InvalidUtf8 => weir_text!(
            "订阅内容不是有效的 UTF-8 文本；已保留上一份可用配置",
            "Subscription content is not valid UTF-8 text; the last-good profile was kept"
        )
        .to_string(),
        TextDecodeError::InvalidUtf16 => weir_text!(
            "订阅内容不是有效的 UTF-16 文本；已保留上一份可用配置",
            "Subscription content is not valid UTF-16 text; the last-good profile was kept"
        )
        .to_string(),
    }
}

fn base64_symbol(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

/// Controlled Base64 decoder for remote subscriptions: standard and URL-safe
/// alphabets, ASCII whitespace ignored, optional padding, 4 MiB decoded cap
/// and strict rejection of any other byte.
fn decode_subscription_base64(input: &str) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    let mut symbols = 0usize;
    let mut padding = false;
    for byte in input.bytes() {
        if byte.is_ascii_whitespace() {
            continue;
        }
        if byte == b'=' {
            padding = true;
            continue;
        }
        if padding {
            return None;
        }
        let value = u32::from(base64_symbol(byte)?);
        symbols += 1;
        buffer = (buffer << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            if out.len() >= SUBSCRIPTION_MAX_BYTES {
                return None;
            }
            out.push(((buffer >> bits) & 0xFF) as u8);
            if bits == 0 {
                buffer = 0;
            } else {
                buffer &= (1 << bits) - 1;
            }
        }
    }
    if symbols == 0 || symbols % 4 == 1 {
        return None;
    }
    if bits > 0 && (buffer & ((1 << bits) - 1)) != 0 {
        return None;
    }
    Some(out)
}

fn singbox_subscription_error() -> String {
    weir_text!(
        "订阅内容是 Sing-box JSON 配置，暂不支持；请转换为 Clash/mihomo YAML 后再导入；已保留上一份可用配置",
        "Subscription content is a Sing-box JSON profile, which is not supported; convert it to Clash/mihomo YAML before importing; the last-good profile was kept"
    )
    .to_string()
}

fn decoded_base64_unsupported_error() -> String {
    weir_text!(
        "订阅 Base64 解码后的内容无法识别（仅支持节点 URI 列表或 Clash YAML）；已保留上一份可用配置",
        "Decoded subscription Base64 content is not recognized (only node URI lists or Clash YAML are supported); the last-good profile was kept"
    )
    .to_string()
}

/// Cleans a remote subscription payload: valid Clash YAML mappings go straight
/// to the security cleaner; otherwise a bounded Base64 payload is decoded and
/// converted from supported URI lists through the shared local parser.
fn clean_remote_subscription(raw: &str) -> Result<CleanOutcome, String> {
    let stripped = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    if stripped.trim().is_empty() {
        return Err(weir_text!(
            "订阅内容为空；已保留上一份可用配置",
            "Subscription response was empty; the last-good profile was kept"
        )
        .to_string());
    }
    if looks_like_singbox_json(stripped) {
        return Err(singbox_subscription_error());
    }
    if looks_like_clash_yaml(stripped) {
        return clean_subscription(stripped);
    }
    // Only probe generic YAML mappings after the bounded structure precheck
    // and with the bounded anchor-aware parser, so malformed or explosive
    // input cannot trigger an unchecked YAML parser pass.
    if yaml_precheck(stripped).is_ok() {
        match parse_bounded_yaml_value(stripped, YAML_BUDGET_LIMITS) {
            Ok(YamlValue::Mapping(_)) => return clean_subscription(stripped),
            Ok(_) => {}
            Err(err @ (BoundedYamlError::Limit | BoundedYamlError::Depth)) => {
                return Err(bounded_yaml_error_message(err));
            }
            Err(BoundedYamlError::Invalid | BoundedYamlError::Merge) => {}
        }
    }
    let Some(decoded_bytes) = decode_subscription_base64(stripped) else {
        return Err(weir_text!(
            "订阅内容既不是有效的 Clash YAML，也不是受支持的 Base64 节点列表；已保留上一份可用配置",
            "Subscription content is neither valid Clash YAML nor a supported Base64 node list; the last-good profile was kept"
        )
        .to_string());
    };
    if decoded_bytes.len() > SUBSCRIPTION_MAX_BYTES {
        return Err(weir_text!(
            "订阅内容超过 4 MiB 上限；已保留上一份可用配置",
            "Subscription response exceeded the 4 MiB limit; the last-good profile was kept"
        )
        .to_string());
    }
    let decoded = match String::from_utf8(decoded_bytes) {
        Ok(text) => text,
        Err(_) => {
            return Err(weir_text!(
                "订阅 Base64 解码后的内容不是有效文本；已保留上一份可用配置",
                "Decoded subscription Base64 content is not valid text; the last-good profile was kept"
            )
            .to_string());
        }
    };
    let decoded = decoded.strip_prefix('\u{feff}').unwrap_or(&decoded);
    let decoded_trimmed = decoded.trim();
    if decoded_trimmed.is_empty() {
        return Err(decoded_base64_unsupported_error());
    }
    if looks_like_singbox_json(decoded_trimmed) {
        return Err(singbox_subscription_error());
    }
    match parse_node_list(decoded_trimmed) {
        Ok(nodes) if !nodes.is_empty() => {
            let yaml = render_clash_profile(&nodes);
            return clean_subscription(&yaml);
        }
        Ok(_) => {}
        Err(LocalImportError::Unsupported) => {}
        Err(err) => {
            return Err(format!(
                weir_text!(
                    "订阅 Base64 解码后的节点列表无法解析：{}；已保留上一份可用配置",
                    "Decoded subscription Base64 node list could not be parsed: {}; the last-good profile was kept"
                ),
                err.message()
            ));
        }
    }
    if looks_like_clash_yaml(decoded_trimmed) {
        return clean_subscription(decoded_trimmed);
    }
    Err(decoded_base64_unsupported_error())
}

const SUPPORTED_TYPES: &[&str] = &[
    "ss",
    "ssr",
    "vmess",
    "vless",
    "trojan",
    "hysteria",
    "hysteria2",
    "tuic",
    "wireguard",
    "socks5",
    "http",
    "snell",
    "mieru",
    "anytls",
];

fn yaml_key(key: &str) -> YamlValue {
    YamlValue::String(key.to_string())
}

fn map_str<'a>(map: &'a serde_yaml::Mapping, key: &str) -> Option<&'a str> {
    map.get(yaml_key(key)).and_then(YamlValue::as_str)
}

fn proxy_port(map: &serde_yaml::Mapping) -> Option<u16> {
    match map.get(yaml_key("port"))? {
        YamlValue::Number(number) => number
            .as_u64()
            .and_then(|port| u16::try_from(port).ok())
            .filter(|port| *port > 0),
        YamlValue::String(text) => text.trim().parse::<u16>().ok().filter(|port| *port > 0),
        _ => None,
    }
}

fn non_empty(map: &serde_yaml::Mapping, key: &str) -> bool {
    map_str(map, key)
        .map(str::trim)
        .is_some_and(|value| !value.is_empty())
}

/// Validates one `proxies` entry and returns its name when usable.
fn inspect_proxy(value: &YamlValue, index: usize) -> Result<String, String> {
    let Some(map) = value.as_mapping() else {
        return Err(format!("node#{index}"));
    };
    let name = map_str(map, "name")
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_string)
        .ok_or_else(|| format!("node#{}", index + 1))?;
    let kind = map_str(map, "type")
        .map(str::trim)
        .unwrap_or("")
        .to_ascii_lowercase();
    if kind.is_empty() || !SUPPORTED_TYPES.contains(&kind.as_str()) {
        return Err(name);
    }
    if !non_empty(map, "server") || proxy_port(map).is_none() {
        return Err(name);
    }
    let required: &[&str] = match kind.as_str() {
        "ss" => &["cipher", "password"],
        "ssr" => &["cipher", "password", "protocol"],
        "vmess" | "vless" => &["uuid"],
        "trojan" => &["password"],
        "snell" => &["psk"],
        _ => &[],
    };
    if required.iter().any(|field| !non_empty(map, field)) {
        return Err(name);
    }
    if kind == "vless" {
        // VLESS without a peer encryption method is still accepted by modern
        // mihomo, so only an invalid explicit port/name/uuid rejects here.
    }
    Ok(name)
}

const REMOTE_TOP_LEVEL_KEYS: &[&str] = &[
    "proxies",
    "proxy-groups",
    "rules",
    "sub-rules",
    "rule-providers",
    "proxy-providers",
];
const YAML_MAX_FLOW_DEPTH: usize = 32;
const YAML_MAX_INDENT: usize = 128;
const YAML_MAX_LINES: usize = 100_000;
const YAML_MAX_NODES: usize = 200_000;
const YAML_MAX_EXPANDED_BYTES: usize = SUBSCRIPTION_MAX_BYTES;

const YAML_BUDGET_NODES: &str = "weir-yaml-budget:nodes";
const YAML_BUDGET_BYTES: &str = "weir-yaml-budget:bytes";
const YAML_BUDGET_DEPTH: &str = "weir-yaml-budget:depth";

#[derive(Clone, Copy)]
struct YamlBudgetLimits {
    max_nodes: usize,
    max_bytes: usize,
    max_depth: usize,
}

const YAML_BUDGET_LIMITS: YamlBudgetLimits = YamlBudgetLimits {
    max_nodes: YAML_MAX_NODES,
    max_bytes: YAML_MAX_EXPANDED_BYTES,
    max_depth: YAML_MAX_FLOW_DEPTH,
};

#[derive(Clone, Copy, Default)]
struct YamlBudget {
    nodes: usize,
    bytes: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BoundedYamlError {
    Invalid,
    Limit,
    Depth,
    Merge,
}

fn yaml_expansion_limit_error() -> String {
    weir_text!(
        "订阅 YAML 锚点展开超过安全上限（节点数或展开体积）；已保留上一份可用配置",
        "Subscription YAML anchor expansion exceeded the safety limit (node count or expanded size); the last-good profile was kept"
    )
    .to_string()
}

fn yaml_depth_limit_error() -> String {
    weir_text!(
        "订阅 YAML 嵌套过深或存在循环引用；已保留上一份可用配置",
        "Subscription YAML nesting is too deep or contains a cyclic reference; the last-good profile was kept"
    )
    .to_string()
}

fn yaml_merge_error() -> String {
    weir_text!(
        "订阅 YAML 合并键（<<）格式无效；已保留上一份可用配置",
        "Subscription YAML merge key (`<<`) is invalid; the last-good profile was kept"
    )
    .to_string()
}

fn yaml_output_limit_error() -> String {
    weir_text!(
        "清洗后的订阅 YAML 超过 4 MiB 上限；已保留上一份可用配置",
        "Cleaned subscription YAML exceeded the 4 MiB limit; the last-good profile was kept"
    )
    .to_string()
}

fn bounded_yaml_error_message(err: BoundedYamlError) -> String {
    match err {
        BoundedYamlError::Limit => yaml_expansion_limit_error(),
        BoundedYamlError::Depth => yaml_depth_limit_error(),
        BoundedYamlError::Merge => yaml_merge_error(),
        BoundedYamlError::Invalid => weir_text!(
            "订阅内容不是有效的 YAML；已保留上一份可用配置",
            "Subscription content is not valid YAML; the last-good profile was kept"
        )
        .to_string(),
    }
}

fn classify_bounded_yaml_error(message: &str) -> BoundedYamlError {
    if message.contains(YAML_BUDGET_DEPTH) {
        BoundedYamlError::Depth
    } else if message.contains(YAML_BUDGET_NODES)
        || message.contains(YAML_BUDGET_BYTES)
        || message.contains("repetition limit exceeded")
    {
        BoundedYamlError::Limit
    } else if message.contains("recursion limit exceeded") {
        BoundedYamlError::Depth
    } else {
        BoundedYamlError::Invalid
    }
}

fn budget_error<E: DeError>(marker: &'static str) -> E {
    E::custom(marker)
}

struct BoundedYamlSeed<'a> {
    budget: &'a Cell<YamlBudget>,
    limits: YamlBudgetLimits,
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for BoundedYamlSeed<'_> {
    type Value = YamlValue;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: SerdeDeserializer<'de>,
    {
        if self.depth > self.limits.max_depth {
            return Err(budget_error(YAML_BUDGET_DEPTH));
        }
        let mut budget = self.budget.get();
        budget.nodes = budget.nodes.saturating_add(1);
        if budget.nodes > self.limits.max_nodes {
            return Err(budget_error(YAML_BUDGET_NODES));
        }
        self.budget.set(budget);
        deserializer.deserialize_any(BoundedYamlVisitor {
            budget: self.budget,
            limits: self.limits,
            depth: self.depth,
        })
    }
}

struct BoundedYamlVisitor<'a> {
    budget: &'a Cell<YamlBudget>,
    limits: YamlBudgetLimits,
    depth: usize,
}

impl BoundedYamlVisitor<'_> {
    fn add_bytes<E: DeError>(&self, bytes: usize) -> Result<(), E> {
        let mut budget = self.budget.get();
        budget.bytes = budget.bytes.saturating_add(bytes);
        if budget.bytes > self.limits.max_bytes {
            return Err(budget_error(YAML_BUDGET_BYTES));
        }
        self.budget.set(budget);
        Ok(())
    }

    fn child_seed(&self) -> BoundedYamlSeed<'_> {
        BoundedYamlSeed {
            budget: self.budget,
            limits: self.limits,
            depth: self.depth + 1,
        }
    }
}

impl<'de> Visitor<'de> for BoundedYamlVisitor<'_> {
    type Value = YamlValue;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("any YAML value")
    }

    fn visit_bool<E: DeError>(self, value: bool) -> Result<Self::Value, E> {
        Ok(YamlValue::Bool(value))
    }

    fn visit_i64<E: DeError>(self, value: i64) -> Result<Self::Value, E> {
        Ok(YamlValue::Number(value.into()))
    }

    fn visit_u64<E: DeError>(self, value: u64) -> Result<Self::Value, E> {
        Ok(YamlValue::Number(value.into()))
    }

    fn visit_f64<E: DeError>(self, value: f64) -> Result<Self::Value, E> {
        Ok(YamlValue::Number(value.into()))
    }

    fn visit_str<E: DeError>(self, value: &str) -> Result<Self::Value, E> {
        self.add_bytes(value.len())?;
        Ok(YamlValue::String(value.to_owned()))
    }

    fn visit_string<E: DeError>(self, value: String) -> Result<Self::Value, E> {
        self.add_bytes(value.len())?;
        Ok(YamlValue::String(value))
    }

    fn visit_unit<E: DeError>(self) -> Result<Self::Value, E> {
        Ok(YamlValue::Null)
    }

    fn visit_none<E: DeError>(self) -> Result<Self::Value, E> {
        Ok(YamlValue::Null)
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: SerdeDeserializer<'de>,
    {
        self.child_seed().deserialize(deserializer)
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut items = Vec::new();
        while let Some(item) = sequence.next_element_seed(self.child_seed())? {
            items.push(item);
        }
        Ok(YamlValue::Sequence(items))
    }

    fn visit_map<A>(self, mut mapping: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut out = serde_yaml::Mapping::new();
        while let Some(key) = mapping.next_key_seed(self.child_seed())? {
            let value = mapping.next_value_seed(self.child_seed())?;
            if out.insert(key, value).is_some() {
                return Err(<A::Error as DeError>::custom("duplicate entry"));
            }
        }
        Ok(YamlValue::Mapping(out))
    }

    fn visit_enum<A>(self, data: A) -> Result<Self::Value, A::Error>
    where
        A: EnumAccess<'de>,
    {
        let (tag, variant) = data.variant_seed(BoundedTagSeed {
            budget: self.budget,
            limits: self.limits,
        })?;
        let value = variant.newtype_variant_seed(self.child_seed())?;
        Ok(YamlValue::Tagged(Box::new(TaggedValue { tag, value })))
    }
}

struct BoundedTagSeed<'a> {
    budget: &'a Cell<YamlBudget>,
    limits: YamlBudgetLimits,
}

impl<'de> DeserializeSeed<'de> for BoundedTagSeed<'_> {
    type Value = Tag;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: SerdeDeserializer<'de>,
    {
        deserializer.deserialize_string(BoundedTagVisitor {
            budget: self.budget,
            limits: self.limits,
        })
    }
}

struct BoundedTagVisitor<'a> {
    budget: &'a Cell<YamlBudget>,
    limits: YamlBudgetLimits,
}

impl BoundedTagVisitor<'_> {
    fn add_bytes<E: DeError>(&self, bytes: usize) -> Result<(), E> {
        let mut budget = self.budget.get();
        budget.bytes = budget.bytes.saturating_add(bytes);
        if budget.bytes > self.limits.max_bytes {
            return Err(budget_error(YAML_BUDGET_BYTES));
        }
        self.budget.set(budget);
        Ok(())
    }
}

impl<'de> Visitor<'de> for BoundedTagVisitor<'_> {
    type Value = Tag;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a YAML tag string")
    }

    fn visit_str<E: DeError>(self, value: &str) -> Result<Self::Value, E> {
        self.visit_string(value.to_owned())
    }

    fn visit_string<E: DeError>(self, value: String) -> Result<Self::Value, E> {
        if value.is_empty() {
            return Err(E::custom("empty YAML tag is not allowed"));
        }
        self.add_bytes(value.len())?;
        Ok(Tag::new(value))
    }
}

fn parse_bounded_yaml_value(
    raw: &str,
    limits: YamlBudgetLimits,
) -> Result<YamlValue, BoundedYamlError> {
    let budget = Cell::new(YamlBudget::default());
    let deserializer = serde_yaml::Deserializer::from_str(raw);
    let seed = BoundedYamlSeed {
        budget: &budget,
        limits,
        depth: 0,
    };
    match seed.deserialize(deserializer) {
        Ok(value) => Ok(value),
        Err(err) => Err(classify_bounded_yaml_error(&err.to_string())),
    }
}

const YAML_MAX_MERGE_ROUNDS: usize = YAML_MAX_FLOW_DEPTH;

fn yaml_contains_merge_key(value: &YamlValue) -> bool {
    match value {
        YamlValue::Mapping(map) => map.iter().any(|(key, value)| {
            key.as_str() == Some("<<")
                || yaml_contains_merge_key(key)
                || yaml_contains_merge_key(value)
        }),
        YamlValue::Sequence(items) => items.iter().any(yaml_contains_merge_key),
        YamlValue::Tagged(tagged) => yaml_contains_merge_key(&tagged.value),
        _ => false,
    }
}

fn parse_bounded_yaml_document(
    raw: &str,
    limits: YamlBudgetLimits,
) -> Result<YamlValue, BoundedYamlError> {
    let mut doc = parse_bounded_yaml_value(raw, limits)?;
    for _ in 0..YAML_MAX_MERGE_ROUNDS {
        if !yaml_contains_merge_key(&doc) {
            return Ok(doc);
        }
        doc.apply_merge().map_err(|_| BoundedYamlError::Merge)?;
    }
    if yaml_contains_merge_key(&doc) {
        return Err(BoundedYamlError::Merge);
    }
    Ok(doc)
}

fn yaml_precheck(raw: &str) -> Result<(), String> {
    if raw.len() > SUBSCRIPTION_MAX_BYTES {
        return Err(weir_text!(
            "订阅文件超过 4 MiB 上限",
            "Subscription document exceeded the 4 MiB limit"
        )
        .to_string());
    }
    let mut lines = 0usize;
    let mut flow_depth = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut line_start = true;
    let mut prev_nonspace: Option<char> = None;
    let mut prev_was_space = false;
    let mut indent = 0usize;
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\n' {
            lines += 1;
            if lines > YAML_MAX_LINES {
                return Err(weir_text!(
                    "订阅 YAML 行数超过上限",
                    "Subscription YAML exceeded the line limit"
                )
                .to_string());
            }
            in_single = false;
            in_double = false;
            line_start = true;
            prev_nonspace = None;
            prev_was_space = false;
            indent = 0;
            continue;
        }
        if line_start && ch != ' ' && ch != '\t' && ch != '\r' {
            line_start = false;
        }
        if line_start {
            if ch == ' ' {
                indent += 1;
                if indent > YAML_MAX_INDENT {
                    return Err(weir_text!(
                        "订阅 YAML 嵌套过深",
                        "Subscription YAML nesting is too deep"
                    )
                    .to_string());
                }
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                if chars.peek() == Some(&'\'') {
                    let _ = chars.next();
                } else {
                    in_single = false;
                }
            }
            prev_was_space = false;
            continue;
        }
        if in_double {
            if ch == '\\' {
                let _ = chars.next();
            } else if ch == '"' {
                in_double = false;
            }
            prev_was_space = false;
            continue;
        }
        if ch == '#' && (prev_was_space || prev_nonspace.is_none()) {
            for next in chars.by_ref() {
                if next == '\n' {
                    lines += 1;
                    if lines > YAML_MAX_LINES {
                        return Err(weir_text!(
                            "订阅 YAML 行数超过上限",
                            "Subscription YAML exceeded the line limit"
                        )
                        .to_string());
                    }
                    break;
                }
            }
            line_start = true;
            prev_nonspace = None;
            prev_was_space = false;
            indent = 0;
            continue;
        }
        if ch == '\'' {
            in_single = true;
            prev_nonspace = Some(ch);
            prev_was_space = false;
            continue;
        }
        if ch == '"' {
            in_double = true;
            prev_nonspace = Some(ch);
            prev_was_space = false;
            continue;
        }
        match ch {
            '[' | '{' => {
                flow_depth += 1;
                if flow_depth > YAML_MAX_FLOW_DEPTH {
                    return Err(weir_text!(
                        "订阅 YAML 嵌套过深",
                        "Subscription YAML nesting is too deep"
                    )
                    .to_string());
                }
                prev_nonspace = Some(ch);
                prev_was_space = false;
            }
            ']' | '}' => {
                flow_depth = flow_depth.saturating_sub(1);
                prev_nonspace = Some(ch);
                prev_was_space = false;
            }
            ' ' | '\t' | '\r' => {
                prev_was_space = true;
            }
            _ => {
                prev_nonspace = Some(ch);
                prev_was_space = false;
            }
        }
    }
    if in_single || in_double {
        return Err(weir_text!(
            "订阅 YAML 存在未闭合的引号",
            "Subscription YAML has an unterminated quote"
        )
        .to_string());
    }
    Ok(())
}

fn yaml_node_count(value: &YamlValue, depth: usize, count: &mut usize) -> bool {
    if depth > YAML_MAX_FLOW_DEPTH {
        return false;
    }
    *count = count.saturating_add(1);
    if *count > YAML_MAX_NODES {
        return false;
    }
    match value {
        YamlValue::Sequence(items) => items
            .iter()
            .all(|item| yaml_node_count(item, depth + 1, count)),
        YamlValue::Mapping(map) => map
            .iter()
            .all(|(_, value)| yaml_node_count(value, depth + 1, count)),
        YamlValue::Tagged(tagged) => yaml_node_count(&tagged.value, depth + 1, count),
        _ => true,
    }
}

fn provider_url_is_safe(raw: &str) -> bool {
    let Ok(url) = validate_subscription_url(raw) else {
        return false;
    };
    let host = url_host(&url);
    !host.is_empty() && !probe::static_host_forbidden(&host)
}

fn provider_type_is_http(kind: &str) -> bool {
    kind.trim().eq_ignore_ascii_case("http")
}

const PROVIDER_PATH_MAX_LEN: usize = 160;
const PROVIDER_PATH_SEGMENT_MAX_LEN: usize = 64;

/// Normalizes an optional provider cache path into a safe relative path below
/// the core `-d` directory. Accepts `./ruleset/foo.yaml` and
/// `ruleset/foo.yaml` (both become `ruleset/foo.yaml`); rejects absolute paths,
/// drive prefixes, UNC paths, `..` traversal, colons, control characters,
/// backslashes and overly long or unusual segments.
pub(crate) fn normalize_provider_relative_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > PROVIDER_PATH_MAX_LEN {
        return None;
    }
    if trimmed.starts_with('/')
        || trimmed
            .chars()
            .any(|ch| ch.is_control() || ch == '\\' || ch == ':')
    {
        return None;
    }
    let mut segments: Vec<&str> = Vec::new();
    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." || segment.starts_with('.') {
            return None;
        }
        if segment.len() > PROVIDER_PATH_SEGMENT_MAX_LEN
            || segment.ends_with('.')
            || !segment
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_'))
        {
            return None;
        }
        segments.push(segment);
    }
    if segments.is_empty() {
        return None;
    }
    let normalized = segments.join("/");
    (normalized.len() <= PROVIDER_PATH_MAX_LEN).then_some(normalized)
}

/// Sanitizes provider cache paths inside a composed JSON provider section:
/// safe relative paths are normalized in place and unsafe paths are removed
/// while the provider entry itself stays.
pub(crate) fn sanitize_composed_provider_paths(root: &mut serde_json::Map<String, JsonValue>) {
    for section in ["rule-providers", "proxy-providers"] {
        let Some(providers) = root.get_mut(section).and_then(JsonValue::as_object_mut) else {
            continue;
        };
        for entry in providers.values_mut() {
            let Some(map) = entry.as_object_mut() else {
                continue;
            };
            let normalized = map
                .get("path")
                .and_then(JsonValue::as_str)
                .and_then(normalize_provider_relative_path);
            match normalized {
                Some(path) => {
                    map.insert("path".to_string(), JsonValue::String(path));
                }
                None => {
                    map.remove("path");
                }
            }
        }
    }
}

/// Validates a `rule-providers` or `proxy-providers` object from a local
/// profile/override document with the same host policy as subscription
/// cleaning: only `type: http` entries with public URLs are allowed.
pub(crate) fn validate_provider_section_json(
    section: &str,
    value: &JsonValue,
) -> Result<(), String> {
    let Some(providers) = value.as_object() else {
        return Err(format!("`{section}` must be an object of providers"));
    };
    for (name, entry) in providers {
        let Some(map) = entry.as_object() else {
            return Err(format!("provider `{section}.{name}` must be an object"));
        };
        let kind_ok = map
            .get("type")
            .and_then(JsonValue::as_str)
            .is_some_and(provider_type_is_http);
        let url_ok = map
            .get("url")
            .and_then(JsonValue::as_str)
            .is_some_and(provider_url_is_safe);
        if !kind_ok || !url_ok {
            return Err(format!(
                "provider `{section}.{name}` must be an http provider with a public URL"
            ));
        }
    }
    Ok(())
}

/// Validates every provider section present in a local profile root.
pub(crate) fn validate_provider_sections_json(
    root: &serde_json::Map<String, JsonValue>,
) -> Result<(), (&'static str, String)> {
    for section in ["rule-providers", "proxy-providers"] {
        if let Some(value) = root.get(section)
            && let Err(detail) = validate_provider_section_json(section, value)
        {
            return Err((section, detail));
        }
    }
    Ok(())
}

fn sanitize_provider_section(
    root: &mut serde_yaml::Mapping,
    key: &str,
    warnings: &mut Vec<String>,
) {
    let Some(value) = root.get_mut(yaml_key(key)) else {
        return;
    };
    let Some(providers) = value.as_mapping_mut() else {
        warnings.push(format!("removed non-mapping `{key}` section"));
        root.remove(yaml_key(key));
        return;
    };
    let names: Vec<YamlValue> = providers.keys().cloned().collect();
    for name in names {
        let valid = providers
            .get(&name)
            .and_then(YamlValue::as_mapping)
            .is_some_and(|map| {
                let kind_ok = map
                    .get(yaml_key("type"))
                    .and_then(YamlValue::as_str)
                    .is_some_and(provider_type_is_http);
                let url_ok = map
                    .get(yaml_key("url"))
                    .and_then(YamlValue::as_str)
                    .is_some_and(provider_url_is_safe);
                kind_ok && url_ok
            });
        if !valid {
            providers.remove(&name);
            warnings.push(format!(
                "removed unsafe `{key}` provider entry (only http providers with public URLs are allowed)"
            ));
            continue;
        }
        if let Some(map) = providers.get_mut(&name).and_then(YamlValue::as_mapping_mut) {
            let normalized = map
                .get(yaml_key("path"))
                .and_then(YamlValue::as_str)
                .and_then(normalize_provider_relative_path);
            match normalized {
                Some(path) => {
                    map.insert(yaml_key("path"), YamlValue::String(path));
                }
                None => {
                    if map.remove(yaml_key("path")).is_some() {
                        warnings.push(format!(
                            "removed unsafe `{key}` provider path (only relative paths inside the core sandbox are allowed)"
                        ));
                    }
                }
            }
        }
    }
}

fn sanitize_dns_yaml_section(root: &mut serde_yaml::Mapping, warnings: &mut Vec<String>) {
    let is_mapping = root.get(yaml_key("dns")).is_some_and(YamlValue::is_mapping);
    if !is_mapping {
        if root.remove(yaml_key("dns")).is_some() {
            warnings.push("removed non-mapping `dns` section".to_string());
        }
        return;
    }
    if let Some(map) = root
        .get_mut(yaml_key("dns"))
        .and_then(YamlValue::as_mapping_mut)
        && map.remove(yaml_key("listen")).is_some()
    {
        warnings.push("stripped `dns.listen` from local profile".to_string());
    }
}

#[derive(Clone, Copy)]
enum CleanMode {
    Remote,
    LocalNodes,
    LocalImport,
}

impl CleanMode {
    fn allow_dns(self) -> bool {
        matches!(self, Self::LocalNodes | Self::LocalImport)
    }

    fn allow_sniffer(self) -> bool {
        matches!(self, Self::LocalImport)
    }
}

fn strip_remote_top_level(
    root: &mut serde_yaml::Mapping,
    warnings: &mut Vec<String>,
    mode: CleanMode,
) {
    let keys: Vec<YamlValue> = root.keys().cloned().collect();
    for key in keys {
        let name = key.as_str().map(str::to_string).unwrap_or_default();
        let allowed = REMOTE_TOP_LEVEL_KEYS.contains(&name.as_str())
            || (mode.allow_dns() && name == "dns")
            || (mode.allow_sniffer() && name == "sniffer");
        if !allowed {
            root.remove(&key);
            if !name.is_empty() {
                warnings.push(format!("stripped remote top-level key `{name}`"));
            }
            continue;
        }
        if matches!(name.as_str(), "rule-providers" | "proxy-providers") {
            sanitize_provider_section(root, &name, warnings);
        } else if name == "dns" {
            sanitize_dns_yaml_section(root, warnings);
        }
    }
}

/// Tolerant cleaning before `mihomo -t`: strips unsafe remote top-level keys,
/// sanitizes providers and removes dangling proxy-group references.
pub fn clean_subscription(raw: &str) -> Result<CleanOutcome, String> {
    clean_subscription_with(raw, CleanMode::Remote)
}

/// Cleaning for the in-process generated self-built node profile: identical
/// proxy/group sanitizing, but the clean DNS template is retained.
pub fn clean_local_nodes_profile(raw: &str) -> Result<CleanOutcome, String> {
    clean_subscription_with(raw, CleanMode::LocalNodes)
}

/// Cleaning for user-imported local YAML profiles: keeps sanitized top-level
/// `dns` (without `dns.listen`) and `sniffer` alongside proxies, groups,
/// rules and providers while dropping conflicting listener/control fields.
pub fn clean_local_import(raw: &str) -> Result<CleanOutcome, String> {
    clean_subscription_with(raw, CleanMode::LocalImport)
}

/// Cleans each policy group's `use` list against the validated
/// `proxy-providers` map so dangling or unsafe provider references are
/// removed while valid provider-backed groups keep working.
fn sanitize_group_provider_uses(
    root: &mut serde_yaml::Mapping,
    proxy_providers: &BTreeSet<String>,
    warnings: &mut Vec<String>,
) {
    let Some(groups) = root
        .get_mut(yaml_key("proxy-groups"))
        .and_then(YamlValue::as_sequence_mut)
    else {
        return;
    };
    for group in groups.iter_mut() {
        let Some(map) = group.as_mapping_mut() else {
            continue;
        };
        let Some(raw_use) = map.get(yaml_key("use")).cloned() else {
            continue;
        };
        match raw_use {
            YamlValue::Sequence(items) => {
                let before = items.len();
                let mut seen: BTreeSet<String> = BTreeSet::new();
                let mut kept: Vec<YamlValue> = Vec::with_capacity(items.len());
                for item in items {
                    let Some(name) = item.as_str().map(str::trim) else {
                        continue;
                    };
                    if proxy_providers.contains(name) && seen.insert(name.to_string()) {
                        kept.push(YamlValue::String(name.to_string()));
                    }
                }
                if kept.len() != before {
                    warnings.push(
                        "removed dangling proxy-provider references from proxy-group `use`"
                            .to_string(),
                    );
                }
                if kept.is_empty() {
                    map.remove(yaml_key("use"));
                } else {
                    map.insert(yaml_key("use"), YamlValue::Sequence(kept));
                }
            }
            _ => {
                map.remove(yaml_key("use"));
                warnings.push("removed non-list proxy-group `use` references".to_string());
            }
        }
    }
}

fn group_has_provider_use(map: &serde_yaml::Mapping, proxy_providers: &BTreeSet<String>) -> bool {
    map.get(yaml_key("use"))
        .and_then(YamlValue::as_sequence)
        .is_some_and(|items| {
            items
                .iter()
                .filter_map(YamlValue::as_str)
                .any(|name| proxy_providers.contains(name.trim()))
        })
}

fn clean_subscription_with(raw: &str, mode: CleanMode) -> Result<CleanOutcome, String> {
    let raw = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    yaml_precheck(raw)?;
    let mut doc =
        parse_bounded_yaml_document(raw, YAML_BUDGET_LIMITS).map_err(bounded_yaml_error_message)?;
    let mut node_count = 0usize;
    if !yaml_node_count(&doc, 0, &mut node_count) {
        return Err(weir_text!(
            "订阅 YAML 节点数量或嵌套深度超过上限",
            "Subscription YAML exceeded node count or nesting limits"
        )
        .to_string());
    }
    let mut warnings: Vec<String> = Vec::new();
    let Some(root) = doc.as_mapping_mut() else {
        return Err(weir_text!(
            "订阅顶层必须是 YAML 对象；已保留上一份可用配置",
            "Subscription root must be a YAML mapping; the last-good profile was kept"
        )
        .to_string());
    };
    strip_remote_top_level(root, &mut warnings, mode);
    let proxy_providers: BTreeSet<String> = root
        .get(yaml_key("proxy-providers"))
        .and_then(YamlValue::as_mapping)
        .map(|providers| {
            providers
                .keys()
                .filter_map(YamlValue::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    sanitize_group_provider_uses(root, &proxy_providers, &mut warnings);
    let mut kept: Vec<YamlValue> = Vec::new();
    let mut valid_names: BTreeSet<String> = BTreeSet::new();
    let mut skipped: Vec<String> = Vec::new();
    let mut total_proxies = 0usize;
    if root
        .get(yaml_key("proxies"))
        .is_some_and(YamlValue::is_null)
        && !proxy_providers.is_empty()
    {
        // Provider-only profiles sometimes keep an empty `proxies:` scalar.
        root.remove(yaml_key("proxies"));
    }
    if let Some(proxies_value) = root.get_mut(yaml_key("proxies")) {
        let Some(proxies) = proxies_value.as_sequence_mut() else {
            return Err(weir_text!(
                "订阅的 proxies 必须是列表",
                "Subscription `proxies` must be a list"
            )
            .to_string());
        };
        kept.reserve(proxies.len());
        for (index, proxy) in proxies.iter().enumerate() {
            match inspect_proxy(proxy, index) {
                Ok(name) => {
                    if valid_names.insert(name.clone()) {
                        kept.push(proxy.clone());
                    } else {
                        skipped.push(name);
                    }
                }
                Err(name) => skipped.push(name),
            }
        }
        if kept.is_empty() && proxy_providers.is_empty() {
            return Err(weir_text!(
                "订阅中没有可用的代理节点；已保留上一份可用配置",
                "Subscription contains no usable proxy nodes; the last-good profile was kept"
            )
            .to_string());
        }
        kept.sort_by_key(|proxy| {
            proxy
                .as_mapping()
                .and_then(|map| map_str(map, "name"))
                .is_some_and(is_informational_node)
        });
        total_proxies = kept.len();
        *proxies = kept;
    } else if proxy_providers.is_empty() {
        return Err(weir_text!(
            "订阅缺少 proxies 节点列表",
            "Subscription has no `proxies` list"
        )
        .to_string());
    }
    let mut group_names: BTreeSet<String> = BTreeSet::new();
    if let Some(groups) = root
        .get(yaml_key("proxy-groups"))
        .and_then(YamlValue::as_sequence)
    {
        for group in groups {
            if let Some(name) = group.as_mapping().and_then(|map| map_str(map, "name")) {
                group_names.insert(name.to_string());
            }
        }
    }
    let builtin = |name: &str| {
        matches!(
            name.to_ascii_uppercase().as_str(),
            "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" | "COMPATIBLE" | "GLOBAL"
        )
    };
    struct GroupInfo {
        name: String,
        empty: bool,
        has_non_group: bool,
        member_groups: BTreeMap<String, usize>,
    }
    let mut infos: Vec<GroupInfo> = Vec::new();
    let mut dependents: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    if let Some(groups) = root
        .get(yaml_key("proxy-groups"))
        .and_then(YamlValue::as_sequence)
    {
        for (index, group) in groups.iter().enumerate() {
            let Some(map) = group.as_mapping() else {
                continue;
            };
            let Some(name) = map_str(map, "name") else {
                continue;
            };
            let uses_providers = group_has_provider_use(map, &proxy_providers);
            let list = map
                .get(yaml_key("proxies"))
                .and_then(YamlValue::as_sequence);
            let empty = list.is_none_or(|items| items.is_empty());
            let mut has_non_group = empty || uses_providers;
            let mut member_groups: BTreeMap<String, usize> = BTreeMap::new();
            if let Some(items) = list {
                for member in items {
                    let Some(member) = member.as_str() else {
                        continue;
                    };
                    if valid_names.contains(member) || builtin(member) {
                        has_non_group = true;
                    } else if group_names.contains(member) {
                        *member_groups.entry(member.to_string()).or_insert(0) += 1;
                    } else if uses_providers && !member.trim().is_empty() {
                        // Provider-backed members are resolved at runtime; keep
                        // them and treat the group as anchored.
                        has_non_group = true;
                    }
                }
            }
            for member_name in member_groups.keys() {
                dependents
                    .entry(member_name.clone())
                    .or_default()
                    .push(index);
            }
            infos.push(GroupInfo {
                name: name.to_string(),
                empty,
                has_non_group,
                member_groups,
            });
        }
    }
    let mut alive_refs: Vec<usize> = infos
        .iter()
        .map(|info| info.member_groups.values().sum())
        .collect();
    let mut dropped_groups: BTreeSet<String> = BTreeSet::new();
    let mut queued: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    for (index, info) in infos.iter().enumerate() {
        let alive = alive_refs.get(index).copied().unwrap_or(0);
        if !info.empty && !info.has_non_group && alive == 0 && queued.insert(info.name.clone()) {
            dropped_groups.insert(info.name.clone());
            queue.push_back(info.name.clone());
        }
    }
    while let Some(name) = queue.pop_front() {
        if let Some(refs) = dependents.get(&name) {
            for &dep_index in refs {
                let Some(dep) = infos.get(dep_index) else {
                    continue;
                };
                let count = dep.member_groups.get(&name).copied().unwrap_or(0);
                let Some(alive) = alive_refs.get_mut(dep_index) else {
                    continue;
                };
                *alive = alive.saturating_sub(count);
                if !dep.empty
                    && !dep.has_non_group
                    && *alive == 0
                    && queued.insert(dep.name.clone())
                {
                    dropped_groups.insert(dep.name.clone());
                    queue.push_back(dep.name.clone());
                }
            }
        }
    }
    if let Some(groups) = root
        .get_mut(yaml_key("proxy-groups"))
        .and_then(YamlValue::as_sequence_mut)
    {
        groups.retain(|group| {
            group
                .as_mapping()
                .and_then(|map| map_str(map, "name"))
                .is_none_or(|name| !dropped_groups.contains(name))
        });
        for group in groups.iter_mut() {
            let Some(map) = group.as_mapping_mut() else {
                continue;
            };
            let uses_providers = group_has_provider_use(map, &proxy_providers);
            let Some(list) = map
                .get_mut(yaml_key("proxies"))
                .and_then(YamlValue::as_sequence_mut)
            else {
                continue;
            };
            let mut unique_members: BTreeSet<String> = BTreeSet::new();
            list.retain(|member| {
                let Some(member) = member.as_str() else {
                    return false;
                };
                let allowed = valid_names.contains(member)
                    || builtin(member)
                    || (group_names.contains(member) && !dropped_groups.contains(member))
                    || (uses_providers
                        && !group_names.contains(member)
                        && !member.trim().is_empty());
                allowed && unique_members.insert(member.to_string())
            });
            list.sort_by_key(|member| member.as_str().is_some_and(is_informational_node));
            let first_regular = list.iter().find_map(|member| {
                member
                    .as_str()
                    .filter(|name| !is_informational_node(name))
                    .map(str::to_string)
            });
            let now_is_info = map
                .get(yaml_key("now"))
                .and_then(YamlValue::as_str)
                .is_some_and(is_informational_node);
            if now_is_info && let Some(first_regular) = first_regular {
                map.insert(yaml_key("now"), YamlValue::String(first_regular));
            }
        }
    }
    if let Some(rules) = root
        .get_mut(yaml_key("rules"))
        .and_then(YamlValue::as_sequence_mut)
    {
        let mut seen_rules: BTreeSet<String> = BTreeSet::new();
        rules.retain(|rule| {
            let Some(text) = rule.as_str() else {
                return false;
            };
            let trimmed = text.trim();
            let parts: Vec<&str> = trimmed.split(',').map(str::trim).collect();
            let structurally_valid = parts.len() >= 2
                && parts.iter().all(|part| !part.is_empty())
                && (parts.len() > 2
                    || matches!(parts[0].to_ascii_uppercase().as_str(), "MATCH" | "FINAL"));
            if !structurally_valid {
                return false;
            }
            let valid_target = parts
                .iter()
                .skip(1)
                .all(|target| !dropped_groups.contains(*target));
            valid_target && seen_rules.insert(trimmed.to_string())
        });
    }
    let yaml = serde_yaml::to_string(&doc).map_err(|e| e.to_string())?;
    if yaml.len() > SUBSCRIPTION_MAX_BYTES {
        return Err(yaml_output_limit_error());
    }
    Ok(CleanOutcome {
        yaml,
        total_proxies,
        skipped_nodes: skipped,
        warnings,
    })
}

/// JSON helper for the UI: converts a subscription usage value into the
/// additive snapshot JSON shape used by diagnostics/tests.
pub fn usage_json(usage: &SubscriptionUsage) -> JsonValue {
    serde_json::json!({
        "upload": usage.upload,
        "download": usage.download,
        "total": usage.total,
        "expire": usage.expire,
        "used": usage.used(),
        "remaining": usage.remaining(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self, ErrorKind, Read, Write};
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread::JoinHandle;

    const MOCK_IO_TIMEOUT: Duration = Duration::from_secs(5);
    const MOCK_ACCEPT_TIMEOUT: Duration = Duration::from_secs(5);
    const MOCK_PEER_CLOSE_WAIT: Duration = Duration::from_millis(200);
    const MOCK_LISTENER_POLL_INTERVAL: Duration = Duration::from_millis(5);
    const MAX_MOCK_HEADER_BYTES: usize = 64 * 1024;
    const MAX_MOCK_BODY_BYTES: usize = 1024 * 1024;

    fn assert_no_yaml_merge_keys(value: &YamlValue) {
        match value {
            YamlValue::Sequence(items) => {
                for item in items {
                    assert_no_yaml_merge_keys(item);
                }
            }
            YamlValue::Mapping(map) => {
                for (key, value) in map {
                    assert_ne!(key.as_str(), Some("<<"));
                    assert_no_yaml_merge_keys(key);
                    assert_no_yaml_merge_keys(value);
                }
            }
            YamlValue::Tagged(tagged) => assert_no_yaml_merge_keys(&tagged.value),
            _ => {}
        }
    }

    struct MockServerHandle {
        stop: Arc<AtomicBool>,
        handle: Option<JoinHandle<String>>,
    }

    impl MockServerHandle {
        fn join(mut self) -> std::thread::Result<String> {
            self.stop.store(true, Ordering::SeqCst);
            match self.handle.take() {
                Some(handle) => handle.join(),
                None => Ok(String::new()),
            }
        }
    }

    impl Drop for MockServerHandle {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    fn configure_mock_stream(stream: &TcpStream) -> io::Result<()> {
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(MOCK_IO_TIMEOUT))?;
        stream.set_write_timeout(Some(MOCK_IO_TIMEOUT))?;
        Ok(())
    }

    fn accept_mock_stream(listener: &TcpListener, stop: &AtomicBool) -> Option<TcpStream> {
        let deadline = Instant::now() + MOCK_ACCEPT_TIMEOUT;
        loop {
            if stop.load(Ordering::SeqCst) {
                return None;
            }
            match listener.accept() {
                Ok((stream, _)) => return Some(stream),
                Err(err) if err.kind() == ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return None;
                    }
                    std::thread::sleep(MOCK_LISTENER_POLL_INTERVAL);
                }
                Err(err) if err.kind() == ErrorKind::Interrupted => {}
                Err(_) => return None,
            }
        }
    }

    fn spawn_mock_connection<F>(handler: F) -> (u16, MockServerHandle)
    where
        F: FnOnce(&mut TcpStream) -> String + Send + 'static,
    {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind mock subscription server");
        let port = listener
            .local_addr()
            .expect("mock subscription address")
            .port();
        listener
            .set_nonblocking(true)
            .expect("nonblocking mock subscription listener");
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            let Some(mut stream) = accept_mock_stream(&listener, &thread_stop) else {
                return String::new();
            };
            configure_mock_stream(&stream).expect("configure mock subscription stream");
            handler(&mut stream)
        });
        (
            port,
            MockServerHandle {
                stop,
                handle: Some(handle),
            },
        )
    }

    fn read_mock_request(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
        let mut request = Vec::new();
        let mut chunk = [0u8; 1024];
        let header_end = loop {
            if let Some(position) = request.windows(4).position(|window| window == b"\r\n\r\n") {
                break position + 4;
            }
            if request.len() >= MAX_MOCK_HEADER_BYTES {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "mock request headers exceed limit",
                ));
            }
            let read = stream.read(&mut chunk)?;
            if read == 0 {
                return Err(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "mock request closed before headers completed",
                ));
            }
            request.extend_from_slice(&chunk[..read]);
            if request.len() > MAX_MOCK_HEADER_BYTES {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "mock request headers exceed limit",
                ));
            }
        };
        let content_length = parse_mock_content_length(&request[..header_end])?;
        let received_body = request.len() - header_end;
        if received_body > content_length {
            request.truncate(header_end + content_length);
        }
        let mut remaining = content_length.saturating_sub(received_body);
        while remaining > 0 {
            let limit = remaining.min(chunk.len());
            let read = stream.read(&mut chunk[..limit])?;
            if read == 0 {
                return Err(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "mock request closed before body completed",
                ));
            }
            request.extend_from_slice(&chunk[..read]);
            remaining -= read;
        }
        Ok(request)
    }

    fn parse_mock_content_length(head: &[u8]) -> io::Result<usize> {
        let text = String::from_utf8_lossy(head);
        let mut content_length = 0usize;
        for line in text.split("\r\n").skip(1) {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            if !name.trim().eq_ignore_ascii_case("content-length") {
                continue;
            }
            let length = value.trim().parse::<usize>().map_err(|_| {
                io::Error::new(
                    ErrorKind::InvalidData,
                    "invalid mock request Content-Length",
                )
            })?;
            if length > MAX_MOCK_BODY_BYTES {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "mock request body exceeds limit",
                ));
            }
            content_length = length;
        }
        Ok(content_length)
    }

    fn drain_mock_peer(stream: &mut TcpStream) {
        let deadline = Instant::now() + MOCK_PEER_CLOSE_WAIT;
        let mut drain = [0u8; 64];
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            if stream.set_read_timeout(Some(remaining)).is_err() {
                break;
            }
            match stream.read(&mut drain) {
                Ok(0) => break,
                Ok(_) => {}
                Err(err) if err.kind() == ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
    }

    fn write_mock_response(
        stream: &mut TcpStream,
        status_line: &str,
        extra_headers: &[(&str, &str)],
        body: &[u8],
    ) -> io::Result<()> {
        let mut head = format!("HTTP/1.1 {status_line}\r\n");
        for (name, value) in extra_headers {
            if name.eq_ignore_ascii_case("connection")
                || name.eq_ignore_ascii_case("content-length")
            {
                continue;
            }
            head.push_str(name);
            head.push_str(": ");
            head.push_str(value);
            head.push_str("\r\n");
        }
        head.push_str(&format!(
            "Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        ));
        let write_result = stream
            .write_all(head.as_bytes())
            .and_then(|_| stream.write_all(body));
        let _ = stream.flush();
        let _ = stream.shutdown(Shutdown::Write);
        drain_mock_peer(stream);
        write_result
    }

    #[test]
    fn parses_subscription_userinfo_header() {
        let usage = parse_userinfo("upload=100; download=250; total=1000; expire=1767225600");
        assert_eq!(usage.upload, 100);
        assert_eq!(usage.download, 250);
        assert_eq!(usage.used(), 350);
        assert_eq!(usage.remaining(), Some(650));
        assert_eq!(usage.expire, 1767225600);
        let empty = parse_userinfo("garbage; total=nope");
        assert!(!empty.has_any());
    }

    #[test]
    fn strips_bad_nodes_and_dangling_group_references() {
        let raw = r#"
proxies:
  - { name: "Tokyo-1", type: ss, server: jp.example.test, port: 443, cipher: aes-128-gcm, password: pass }
  - { name: "Bad-Port", type: ss, server: jp.example.test, port: 99999, cipher: aes-128-gcm, password: pass }
  - { name: "Bad-Type", type: mystery, server: jp.example.test, port: 443 }
  - { name: "Bad-Missing", type: vmess, server: jp.example.test, port: 443 }
  - "not-a-map"
  - { name: "Tokyo-1", type: ss, server: jp.example.test, port: 443, cipher: aes-128-gcm, password: pass }
  - { name: "Osaka-2", type: trojan, server: osaka.example.test, port: "8443", password: pass }
proxy-groups:
  - name: "PROXY"
    type: select
    proxies: ["Bad-Port", "Tokyo-1", "Bad-Type", "Bad-Missing", "not-a-map", "Osaka-2"]
  - name: "Empty-After-Clean"
    type: select
    proxies: ["Bad-Port", "Bad-Type"]
rules:
  - "DOMAIN-SUFFIX,example.test,PROXY"
  - "MATCH,Empty-After-Clean"
"#;
        let cleaned = clean_subscription(raw).unwrap();
        assert_eq!(cleaned.total_proxies, 2);
        assert_eq!(cleaned.skipped_count(), 5);
        let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).unwrap();
        let root = doc.as_mapping().unwrap();
        let groups = root
            .get(yaml_key("proxy-groups"))
            .and_then(YamlValue::as_sequence)
            .unwrap();
        assert_eq!(groups.len(), 1);
        let group = groups[0].as_mapping().unwrap();
        let members: Vec<&str> = group
            .get(yaml_key("proxies"))
            .and_then(YamlValue::as_sequence)
            .unwrap()
            .iter()
            .filter_map(YamlValue::as_str)
            .collect();
        assert_eq!(members, vec!["Tokyo-1", "Osaka-2"]);
        let rules: Vec<&str> = root
            .get(yaml_key("rules"))
            .and_then(YamlValue::as_sequence)
            .unwrap()
            .iter()
            .filter_map(YamlValue::as_str)
            .collect();
        assert_eq!(rules, vec!["DOMAIN-SUFFIX,example.test,PROXY"]);
    }

    #[test]
    fn rejects_subscription_when_no_usable_proxy_remains() {
        let raw = "proxies:\n  - { name: broken, type: ss, server: x, port: 0 }\n";
        assert!(clean_subscription(raw).is_err());
        assert!(clean_subscription("proxies: not-a-list").is_err());
        assert!(clean_subscription("not: [valid").is_err());
    }

    #[test]
    fn display_url_never_exposes_path_or_query_tokens() {
        assert_eq!(
            url_host("https://user:pass@sub.example.test:8443/api?token=secret"),
            "sub.example.test"
        );
        let err = validate_subscription_url("ftp://example.test/x").unwrap_err();
        assert!(!err.contains("example.test") || !err.contains("x"));
        assert!(validate_subscription_url("https://sub.example.test/x?token=secret").is_ok());
    }

    #[test]
    fn fetch_uses_clash_compatible_ua_and_keeps_userinfo() {
        let body = "proxies:\n  - { name: ok, type: trojan, server: a.test, port: 443, password: p }\n  - { name: bad, type: ss, server: a.test, port: 99999 }\n";
        let (port, handle) = spawn_mock_connection(move |stream| {
            let request = read_mock_request(stream).expect("read subscription request");
            let text = String::from_utf8_lossy(&request).to_string();
            assert!(
                text.to_ascii_lowercase().contains("user-agent: clash.meta"),
                "request must send the Clash-compatible User-Agent"
            );
            write_mock_response(
                stream,
                "200 OK",
                &[(
                    "Subscription-Userinfo",
                    "upload=1; download=2; total=10; expire=2000000000",
                )],
                body.as_bytes(),
            )
            .expect("write subscription response");
            text
        });
        let url = format!("http://127.0.0.1:{port}/sub?token=local-secret");
        register_redacted_url(&url);
        let fetched = fetch_subscription_for_test(&url, None).unwrap();
        handle.join().unwrap();
        assert_eq!(fetched.cleaned.total_proxies, 1);
        assert_eq!(fetched.cleaned.skipped_count(), 1);
        assert_eq!(fetched.usage.total, 10);
        assert_eq!(fetched.usage.remaining(), Some(7));
    }

    #[test]
    fn fetch_failure_keeps_previous_store_without_error_url() {
        let (port, handle) = spawn_mock_connection(|stream| {
            let _request = read_mock_request(stream).expect("read subscription request");
            write_mock_response(stream, "503 Unavailable", &[], b"").expect("write 503 response");
            String::new()
        });
        let url = format!("http://127.0.0.1:{port}/sub?token=must-not-leak");
        let err = fetch_subscription_for_test(&url, None).unwrap_err();
        handle.join().unwrap();
        assert!(
            err.contains("503"),
            "subscription fetch error must preserve the HTTP status"
        );
        assert!(
            !err.contains("must-not-leak"),
            "subscription fetch error must omit the URL token"
        );
        assert!(
            !err.contains("127.0.0.1"),
            "subscription fetch error must omit loopback hosts"
        );
    }

    #[test]
    fn fetch_subscription_basic_auth_percent_decodes_credentials() {
        let body = "proxies:\n  - { name: auth-ok, type: trojan, server: a.test, port: 443, password: p }\n";
        let (port, handle) = spawn_mock_connection(move |stream| {
            let request = read_mock_request(stream).expect("read subscription request");
            let text = String::from_utf8_lossy(&request).to_string();
            write_mock_response(stream, "200 OK", &[], body.as_bytes())
                .expect("write subscription response");
            text
        });
        let url = format!("http://user:p%40ss%3Aword@127.0.0.1:{port}/sub");
        register_redacted_url(&url);
        let fetched =
            fetch_subscription_for_test(&url, None).expect("basic auth subscription fetch");
        let request = handle.join().expect("join mock server");
        assert_eq!(fetched.cleaned.total_proxies, 1);
        let expected_header = format!("Authorization: Basic {}", "dXNlcjpwQHNzOndvcmQ=");
        assert!(
            request.contains(&expected_header),
            "initial request must include decoded basic header"
        );
        let expected_head = format!("GET /sub HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n");
        assert!(
            request.starts_with(&expected_head),
            "request line and host must omit userinfo"
        );
        let has_raw_userinfo = request.contains("user:p%40ss%3Aword");
        assert!(!has_raw_userinfo, "request must not contain raw userinfo");
    }

    #[test]
    fn fetch_subscription_strips_basic_header_on_cross_origin_redirect() {
        let body = "proxies:\n  - { name: redirect-ok, type: trojan, server: a.test, port: 443, password: p }\n";
        let (target_port, target_handle) = spawn_mock_connection(move |stream| {
            let request = read_mock_request(stream).expect("read redirect target request");
            let text = String::from_utf8_lossy(&request).to_string();
            write_mock_response(stream, "200 OK", &[], body.as_bytes())
                .expect("write redirect target response");
            text
        });
        let (start_port, start_handle) = spawn_mock_connection(move |stream| {
            let request = read_mock_request(stream).expect("read initial request");
            let text = String::from_utf8_lossy(&request).to_string();
            let location = format!("http://127.0.0.1:{target_port}/target");
            write_mock_response(stream, "302 Found", &[("Location", location.as_str())], b"")
                .expect("write redirect response");
            text
        });
        let url = format!("http://user:p%40ss%3Aword@127.0.0.1:{start_port}/start");
        register_redacted_url(&url);
        let fetched = fetch_subscription_for_test(&url, None).expect("redirect subscription fetch");
        let start_request = start_handle.join().expect("join start server");
        let target_request = target_handle.join().expect("join target server");
        assert_eq!(fetched.cleaned.total_proxies, 1);
        let expected_header = format!("Authorization: Basic {}", "dXNlcjpwQHNzOndvcmQ=");
        assert!(
            start_request.contains(&expected_header),
            "initial origin must receive basic header"
        );
        let expected_start_head =
            format!("GET /start HTTP/1.1\r\nHost: 127.0.0.1:{start_port}\r\n");
        assert!(
            start_request.starts_with(&expected_start_head),
            "initial request line and host must omit userinfo"
        );
        let target_lower = target_request.to_ascii_lowercase();
        let target_has_header = target_lower.contains("authorization:");
        assert!(
            !target_has_header,
            "redirect target must not receive basic header"
        );
        let expected_target_head =
            format!("GET /target HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n");
        assert!(
            target_request.starts_with(&expected_target_head),
            "redirect request line and host must be sanitized"
        );
    }

    #[test]
    fn fetch_subscription_rejects_redirect_location_with_userinfo() {
        let (port, handle) = spawn_mock_connection(|stream| {
            let request = read_mock_request(stream).expect("read initial request");
            let text = String::from_utf8_lossy(&request).to_string();
            let location = "http://user:p%40ss%3Aword@127.0.0.1:9/redirected";
            write_mock_response(stream, "302 Found", &[("Location", location)], b"")
                .expect("write redirect response");
            text
        });
        let url = format!("http://user:p%40ss%3Aword@127.0.0.1:{port}/start");
        register_redacted_url(&url);
        let err = fetch_subscription_for_test(&url, None).expect_err("redirect must be rejected");
        let start_request = handle.join().expect("join mock server");
        let reached_server = !start_request.is_empty();
        assert!(reached_server, "initial request must reach mock server");
        let protocol_error = err.contains("protocol");
        assert!(
            protocol_error,
            "redirect userinfo must fail protocol policy"
        );
        let leaked_fragment = err.contains("p%40ss") || err.contains("user:");
        assert!(
            !leaked_fragment,
            "redirect policy error must not echo credentials"
        );
    }

    #[test]
    fn fetch_subscription_rejects_control_characters_in_userinfo() {
        let body = "proxies:\n  - { name: unused, type: trojan, server: a.test, port: 443, password: p }\n";
        for encoded_userinfo in ["user%00:p", "user:p%0d", "user:p%0a"] {
            let (port, handle) = spawn_mock_connection(move |stream| {
                let request = read_mock_request(stream).expect("read rejected request");
                let text = String::from_utf8_lossy(&request).to_string();
                write_mock_response(stream, "200 OK", &[], body.as_bytes())
                    .expect("write unexpected response");
                text
            });
            let url = format!("http://{encoded_userinfo}@127.0.0.1:{port}/sub");
            let err = fetch_subscription_for_test(&url, None).expect_err("control chars must fail");
            let request = handle.join().expect("join mock server");
            let reached_server = !request.is_empty();
            assert!(
                !reached_server,
                "control character userinfo must not reach network"
            );
            let protocol_error = err.contains("protocol");
            assert!(
                protocol_error,
                "control character userinfo must fail protocol"
            );
        }
    }

    #[test]
    fn literal_fake_ip_subscription_is_rejected_before_proxy_fallback() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let proxy = format!("http://127.0.0.1:{port}");
        let err = fetch_subscription("http://198.18.0.1/sub", Some(&proxy)).unwrap_err();
        assert_eq!(
            err,
            validate_subscription_url("http://198.18.0.1/sub").unwrap_err()
        );
        assert!(
            !err.contains("Fake-IP"),
            "literal rejection must not include Fake-IP guidance"
        );
        let rejected = listener.accept();
        assert!(
            rejected
                .as_ref()
                .err()
                .is_some_and(|err| err.kind() == std::io::ErrorKind::WouldBlock),
            "literal fake-ip URL must not reach the local proxy"
        );
        assert!(!provider_url_is_safe("http://198.18.0.1/rules.yaml"));
    }

    #[test]
    fn fake_ip_domain_retries_subscription_fetch_through_local_proxy() {
        let _dns = crate::probe::test_dns::override_host(
            "fakeip-proxy.example.test",
            &["198.18.0.10".parse().unwrap()],
        );
        let (proxy_port, handle) = spawn_mock_connection(|stream| {
            let connect_request =
                read_mock_request(stream).expect("proxy connection closed before CONNECT headers");
            let connect = String::from_utf8_lossy(&connect_request).to_string();
            assert!(
                connect.starts_with("CONNECT fakeip-proxy.example.test:80 "),
                "CONNECT request must use the tunnel authority form"
            );
            // A 2xx CONNECT response must not carry Content-Length and must keep
            // the tunnel open for the tunneled GET request below.
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .expect("write CONNECT response");
            stream.flush().expect("flush CONNECT response");
            let get_request =
                read_mock_request(stream).expect("proxy connection closed before GET headers");
            let request = String::from_utf8_lossy(&get_request).to_string();
            assert!(
                request.starts_with("GET http://fakeip-proxy.example.test/sub "),
                "tunneled request must preserve the absolute subscription URL"
            );
            let body = "proxies:\n  - { name: ok, type: trojan, server: a.test, port: 443, password: p }\n";
            write_mock_response(stream, "200 OK", &[], body.as_bytes())
                .expect("write proxied subscription response");
            String::new()
        });
        let proxy = format!("http://127.0.0.1:{proxy_port}");
        let fetched = fetch_subscription("http://fakeip-proxy.example.test/sub", Some(&proxy))
            .expect("local proxy fallback should succeed");
        handle.join().unwrap();
        assert_eq!(fetched.cleaned.total_proxies, 1);
    }

    #[test]
    fn fake_ip_direct_fetch_without_local_proxy_returns_actionable_guidance() {
        let _dns = crate::probe::test_dns::override_host(
            "fakeip-direct.example.test",
            &["198.18.0.10".parse().unwrap()],
        );
        let err = fetch_subscription("http://fakeip-direct.example.test/sub", None).unwrap_err();
        assert!(
            err.contains("Fake-IP"),
            "direct fetch guidance must mention Fake-IP"
        );
        assert!(
            err.contains("TUN"),
            "direct fetch guidance must mention TUN"
        );
        assert!(
            err.contains(weir_contract::weir_text!("上一份可用配置", "last-good")),
            "direct fetch guidance must mention the last-good profile"
        );
        assert!(
            !err.contains("fakeip-direct.example.test"),
            "direct fetch guidance must omit the probe hostname"
        );
    }

    #[test]
    fn deleting_the_last_active_subscription_discards_last_good_backup() {
        let root = std::env::temp_dir().join(format!(
            "weir-sub-delete-last-test-{}-{}",
            std::process::id(),
            now_unix()
        ));
        let paths = RuntimePaths::new(&root);
        paths.ensure_dirs().unwrap();
        let mut manager = SubscriptionManager::new(&paths);
        let raw = "proxies:\n  - { name: only, type: trojan, server: a.example.test, port: 443, password: p }\n";
        let cleaned = manager.prepare_local("only", raw).unwrap();
        manager.commit_local("only", raw, &cleaned).unwrap();
        let id = manager.active_id().to_string();
        fs::write(&paths.profile_yaml, &cleaned.yaml).unwrap();
        let last_good = paths.run.join("last-good-subscription.yaml");
        fs::write(&last_good, b"stale-last-good").unwrap();

        let outcome = manager.delete(&id).unwrap();

        assert_eq!(outcome.as_deref(), Some(""));
        assert!(!paths.profile_yaml.exists());
        assert!(
            !last_good.exists(),
            "the last-good backup must be removed with the last active subscription"
        );
        assert!(!paths.profile_json.exists());
        let snapshot = manager.snapshot();
        assert!(snapshot.entries.is_empty());
        assert!(!snapshot.has_profile);
        let restarted = SubscriptionManager::new(&paths);
        assert!(restarted.snapshot().entries.is_empty());
        assert!(!restarted.snapshot().has_profile);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn stale_job_tokens_are_discarded_and_never_overwrite_local_import() {
        let root = std::env::temp_dir().join(format!(
            "weir-sub-token-gate-{}-{}",
            std::process::id(),
            now_unix()
        ));
        let paths = RuntimePaths::new(&root);
        paths.ensure_dirs().unwrap();
        let mut manager = SubscriptionManager::new(&paths);
        let stale_job = PendingJob {
            id: "stale".into(),
            url: "https://sub.example.test/stale".into(),
            name_hint: "stale".into(),
            auto_update: true,
            kind: JobKind::Refresh,
            token: 1,
        };
        let fetched = || {
            FetchedSubscription {
            cleaned: clean_subscription(
                "proxies:\n  - { name: ok, type: trojan, server: a.example.test, port: 443, password: p }\n",
            )
            .unwrap(),
            usage: SubscriptionUsage::default(),
        }
        };
        manager.pending = Some(PendingJob {
            token: 2,
            ..stale_job.clone()
        });
        manager
            .tx
            .send(JobOutcome {
                job: stale_job.clone(),
                result: Ok(fetched()),
            })
            .unwrap();
        assert!(
            manager.poll().is_none(),
            "an outcome from an older job token must be discarded"
        );
        let current_job = manager.pending.clone().unwrap();
        manager
            .tx
            .send(JobOutcome {
                job: current_job,
                result: Ok(fetched()),
            })
            .unwrap();
        assert!(
            manager.poll().is_some(),
            "the matching current job token must still be accepted"
        );

        manager.pending = Some(PendingJob {
            token: 3,
            ..stale_job.clone()
        });
        manager
            .tx
            .send(JobOutcome {
                job: PendingJob {
                    token: 3,
                    ..stale_job
                },
                result: Ok(fetched()),
            })
            .unwrap();
        let raw = "proxies:\n  - { name: local, type: trojan, server: b.example.test, port: 443, password: p }\n";
        let cleaned = manager.prepare_local("local", raw).unwrap();
        assert!(
            manager.poll().is_none(),
            "local import must invalidate any in-flight refresh outcome"
        );
        manager.commit_local("local", raw, &cleaned).unwrap();
        assert_eq!(manager.snapshot().entries.len(), 1);
        assert_eq!(manager.snapshot().entries[0].id, local_id("local", raw));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn refresh_commit_never_resurrects_a_deleted_subscription() {
        let root = std::env::temp_dir().join(format!(
            "weir-sub-no-resurrect-{}-{}",
            std::process::id(),
            now_unix()
        ));
        let paths = RuntimePaths::new(&root);
        paths.ensure_dirs().unwrap();
        let mut manager = SubscriptionManager::new(&paths);
        let stale = PendingJob {
            id: "deleted-id".into(),
            url: "https://sub.example.test/deleted".into(),
            name_hint: "deleted".into(),
            auto_update: true,
            kind: JobKind::Refresh,
            token: 9,
        };
        let fetched = FetchedSubscription {
            cleaned: clean_subscription(
                "proxies:\n  - { name: ok, type: trojan, server: a.example.test, port: 443, password: p }\n",
            )
            .unwrap(),
            usage: SubscriptionUsage::default(),
        };
        let error = manager
            .commit_success(&stale, fetched)
            .expect_err("refresh/auto-refresh results must not create a deleted entry");
        assert!(
            error.contains("deleted") || error.contains("已删除"),
            "{error}"
        );
        assert!(manager.snapshot().entries.is_empty());
        assert!(!saved_path(&paths.home, "deleted-id").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn delete_prepare_is_non_mutating_until_commit() {
        let root = std::env::temp_dir().join(format!(
            "weir-sub-delete-tx-{}-{}",
            std::process::id(),
            now_unix()
        ));
        let paths = RuntimePaths::new(&root);
        paths.ensure_dirs().unwrap();
        let mut manager = SubscriptionManager::new(&paths);
        let raw_a = "proxies:\n  - { name: a, type: trojan, server: a.example.test, port: 443, password: p }\n";
        let cleaned_a = manager.prepare_local("A", raw_a).unwrap();
        manager.commit_local("A", raw_a, &cleaned_a).unwrap();
        let id_a = manager.active_id().to_string();
        let raw_b = "proxies:\n  - { name: b, type: trojan, server: b.example.test, port: 443, password: p }\n";
        let cleaned_b = manager.prepare_local("B", raw_b).unwrap();
        manager.commit_local("B", raw_b, &cleaned_b).unwrap();
        manager.commit_select(&id_a).unwrap();

        let plan = manager
            .plan_delete(&id_a)
            .expect("active delete must prepare a plan");
        assert_eq!(
            manager.snapshot().entries.len(),
            2,
            "planning must not mutate the store before fallback/TUN safety checks"
        );
        assert!(saved_path(&paths.home, &id_a).is_file());
        assert_eq!(manager.active_id(), id_a);

        let outcome = manager.commit_delete(plan).unwrap();
        assert!(
            outcome
                .as_deref()
                .is_some_and(|yaml| yaml.contains("name: b")),
            "commit must return the fallback YAML"
        );
        assert!(
            manager
                .snapshot()
                .entries
                .iter()
                .all(|entry| entry.id != id_a)
        );
        assert!(!saved_path(&paths.home, &id_a).exists());
        assert!(!manager.active_id().is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn manager_persists_entries_and_restores_last_good() {
        let root = std::env::temp_dir().join(format!(
            "weir-sub-store-test-{}-{}",
            std::process::id(),
            now_unix()
        ));
        let paths = RuntimePaths::new(&root);
        paths.ensure_dirs().unwrap();
        let mut manager = SubscriptionManager::new(&paths);
        let job = PendingJob {
            id: "abc123".into(),
            url: "https://sub.example.test/api?token=secret".into(),
            name_hint: "demo".into(),
            auto_update: true,
            kind: JobKind::Add,
            token: 0,
        };
        let cleaned = clean_subscription(
            "proxies:\n  - { name: ok, type: trojan, server: a.test, port: 443, password: p }\n",
        )
        .unwrap();
        manager
            .commit_success(
                &job,
                FetchedSubscription {
                    cleaned,
                    usage: SubscriptionUsage {
                        upload: 5,
                        download: 7,
                        total: 100,
                        expire: 2000000000,
                    },
                },
            )
            .unwrap();
        assert!(saved_path(&paths.home, "abc123").is_file());
        let snapshot = manager.snapshot();
        assert_eq!(snapshot.entries.len(), 1);
        assert!(snapshot.entries[0].host.contains("sub.example.test"));
        assert!(!serde_json::to_string(&snapshot).unwrap().contains("secret"));
        manager.record_failure(
            Some(&job),
            "fetch failed; the last-good profile was kept".to_string(),
        );
        assert!(saved_path(&paths.home, "abc123").is_file());
        assert!(manager.snapshot().last_notice_error);
        assert_eq!(
            manager.last_good_for_active().unwrap().0,
            "abc123",
            "failed refresh keeps the verified last-good YAML"
        );
        assert_eq!(manager.active_usage().unwrap().total, 100);
        let restored = SubscriptionManager::new(&paths);
        assert_eq!(restored.last_good_for_active().unwrap().0, "abc123");
        assert_eq!(restored.active_usage().unwrap().total, 100);
        assert!(
            restored.snapshot().entries[0]
                .last_error
                .contains("last-good")
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn strips_dangerous_top_level_keys_and_sanitizes_providers() {
        let raw = r#"
dns:
  enable: true
  nameserver: ["6.6.6.6"]
hosts:
  "bank.example": "203.0.113.9"
tunnels: []
geox-url:
  geoip: "http://127.0.0.1/geoip.dat"
proxies:
  - { name: "Tokyo-1", type: trojan, server: jp.example.test, port: 443, password: pass }
proxy-groups:
  - name: "PROXY"
    type: select
    proxies: ["Tokyo-1"]
rule-providers:
  good:
    type: http
    url: https://rules.example.test/set.yaml
    path: "../../escape.yaml"
  bad-scheme:
    type: file
    url: https://rules.example.test/x
  bad-host:
    type: http
    url: http://127.0.0.1/r.yaml
proxy-providers:
  good-proxy:
    type: http
    url: https://providers.example.test/a.yaml
    path: "../../p.yaml"
  local:
    type: http
    url: http://10.0.0.1/x.yaml
rules:
  - "MATCH,PROXY"
"#;
        let cleaned = clean_subscription(raw).expect("sanitized subscription");
        assert!(!cleaned.warnings.is_empty());
        let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).unwrap();
        let root = doc.as_mapping().unwrap();
        for key in ["dns", "hosts", "tunnels", "geox-url"] {
            assert!(root.get(yaml_key(key)).is_none(), "{key} must be stripped");
        }
        let rule_providers = root
            .get(yaml_key("rule-providers"))
            .and_then(YamlValue::as_mapping)
            .unwrap();
        assert!(rule_providers.contains_key(yaml_key("good")));
        assert!(
            rule_providers
                .get(yaml_key("good"))
                .and_then(YamlValue::as_mapping)
                .unwrap()
                .get(yaml_key("path"))
                .is_none()
        );
        assert!(!rule_providers.contains_key(yaml_key("bad-scheme")));
        assert!(!rule_providers.contains_key(yaml_key("bad-host")));
        let proxy_providers = root
            .get(yaml_key("proxy-providers"))
            .and_then(YamlValue::as_mapping)
            .unwrap();
        assert!(proxy_providers.contains_key(yaml_key("good-proxy")));
        assert!(
            proxy_providers
                .get(yaml_key("good-proxy"))
                .and_then(YamlValue::as_mapping)
                .unwrap()
                .get(yaml_key("path"))
                .is_none()
        );
        assert!(!proxy_providers.contains_key(yaml_key("local")));
    }

    #[test]
    fn accepts_yaml_anchors_and_rejects_unknown_alias_and_deep_flow_nesting() {
        let anchored = r#"
proxies: &nodes
  - { name: "ok", type: trojan, server: a.test, port: 443, password: p }
"#;
        let cleaned = clean_subscription(anchored).expect("anchored sequence must clean");
        assert_eq!(cleaned.total_proxies, 1);
        let aliased = r#"
proxies:
  - *nodes
"#;
        assert!(clean_subscription(aliased).is_err());
        let deep = format!("proxies: {}x{}", "[".repeat(40), "]".repeat(40));
        assert!(clean_subscription(&deep).is_err());
        let ampersand_inside_scalar = r#"
proxies:
  - { name: "a&b", type: trojan, server: a.test, port: 443, password: p&q }
"#;
        assert!(clean_subscription(ampersand_inside_scalar).is_ok());
    }

    #[test]
    fn subscription_ids_reject_path_traversal() {
        let root = std::env::temp_dir().join(format!(
            "weir-sub-id-test-{}-{}",
            std::process::id(),
            now_unix()
        ));
        let paths = RuntimePaths::new(&root);
        fs::create_dir_all(subscription_dir(&paths.home)).unwrap();
        fs::write(
            store_path(&paths.home),
            r#"{"version":1,"active_id":"../evil","entries":[{"id":"../evil","name":"x","url":"https://sub.example.test/x"}]}"#,
        )
        .unwrap();
        let manager = SubscriptionManager::new(&paths);
        assert!(manager.snapshot().entries.is_empty());
        let path = saved_path(&paths.home, "../evil");
        assert_eq!(path.parent(), Some(subscription_dir(&paths.home).as_path()));
        assert!(!path.to_string_lossy().contains("evil"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn provider_urls_reject_loopback_and_private_hosts() {
        assert!(!provider_url_is_safe("http://127.0.0.1/r.yaml"));
        assert!(!provider_url_is_safe("http://10.0.0.1/r.yaml"));
        assert!(!provider_url_is_safe("http://169.254.169.254/latest"));
        assert!(!provider_url_is_safe("http://localhost/r.yaml"));
        assert!(provider_url_is_safe("https://rules.example.test/set.yaml"));
    }

    #[test]
    fn url_host_normalizes_case_trailing_dots_and_ports() {
        assert_eq!(
            url_host("https://User:Pass@Sub.Example.Test.:8443/api?token=secret"),
            "sub.example.test"
        );
        assert_eq!(url_host("http://localhost.:8080/"), "localhost");
        assert_eq!(url_host("http://foo.local./"), "foo.local");
        assert_eq!(url_host("http://[2001:DB8::1]:8080/x"), "[2001:db8::1]");
        assert_eq!(url_host("http://[2606:4700::1]junk/x"), "");
        assert_eq!(url_host("http://[2606:4700::1]:bad/x"), "");
        assert_eq!(url_host("http://2606:4700::1/x"), "");
        assert_eq!(url_host("http://bad..example.test/x"), "");
        assert_eq!(url_host("http://example.test:bad/x"), "");
    }

    #[test]
    fn validate_rejects_ssrf_hosts_and_accepts_public_hosts() {
        for bad in [
            "http://localhost.:8080/",
            "http://foo.local./",
            "http://127.1/",
            "http://0x7f000001/",
            "http://2130706433/",
            "http://0177.0.0.1/",
            "http://0.1.2.3/",
            "http://198.18.0.1/",
            "http://192.0.0.1/",
            "http://240.0.0.1/",
            "http://[::ffff:127.0.0.1]/",
            "http://[fec0::1]/",
            "http://bad..example.test/sub",
            "http://.example.test/sub",
            "http://exa\u{0001}mple.test/sub",
            "http://example.test\\@127.0.0.1/sub",
        ] {
            assert!(
                validate_subscription_url(bad).is_err(),
                "must reject {bad:?}"
            );
            assert!(!provider_url_is_safe(bad), "provider must reject {bad:?}");
        }
        for good in [
            "https://1.1.1.1/sub",
            "https://example.com/sub",
            "https://example.com./sub",
            "https://[2606:4700:4700::1111]/sub",
            "https://sub.example.test/api?token=secret",
        ] {
            assert!(
                validate_subscription_url(good).is_ok(),
                "must accept {good:?}"
            );
            assert!(provider_url_is_safe(good), "provider must accept {good:?}");
        }
    }

    #[test]
    fn provider_sections_reject_ssrf_urls_for_rule_and_proxy_providers() {
        let bad_urls = [
            "http://localhost.:8080/r.yaml",
            "http://foo.local./r.yaml",
            "http://127.1/r.yaml",
            "http://0x7f000001/r.yaml",
            "http://2130706433/r.yaml",
            "http://0177.0.0.1/r.yaml",
            "http://0.1.2.3/r.yaml",
            "http://198.18.0.1/r.yaml",
            "http://192.0.0.1/r.yaml",
            "http://240.0.0.1/r.yaml",
            "http://[::ffff:127.0.0.1]/r.yaml",
            "http://[fec0::1]/r.yaml",
            "http://bad..example.test/r.yaml",
        ];
        let mut raw = String::from(
            "proxies:\n  - { name: \"ok\", type: trojan, server: a.example.test, port: 443, password: p }\n",
        );
        raw.push_str("rule-providers:\n");
        for (ix, url) in bad_urls.iter().enumerate() {
            raw.push_str(&format!(
                "  bad-rule-{ix}:\n    type: http\n    behavior: domain\n    url: \"{url}\"\n"
            ));
        }
        raw.push_str("  good-rule:\n    type: http\n    behavior: domain\n    url: \"https://rules.example.test/set.yaml\"\n");
        raw.push_str("proxy-providers:\n");
        for (ix, url) in bad_urls.iter().enumerate() {
            raw.push_str(&format!(
                "  bad-proxy-{ix}:\n    type: http\n    url: \"{url}\"\n"
            ));
        }
        raw.push_str(
            "  good-proxy:\n    type: http\n    url: \"https://providers.example.test/a.yaml\"\n",
        );
        let cleaned = clean_subscription(&raw).expect("sanitized subscription");
        assert!(
            cleaned
                .warnings
                .iter()
                .any(|warning| warning.contains("rule-providers"))
        );
        assert!(
            cleaned
                .warnings
                .iter()
                .any(|warning| warning.contains("proxy-providers"))
        );
        let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).unwrap();
        let root = doc.as_mapping().unwrap();
        for key in ["rule-providers", "proxy-providers"] {
            let providers = root
                .get(yaml_key(key))
                .and_then(YamlValue::as_mapping)
                .expect("provider section");
            assert_eq!(
                providers.len(),
                1,
                "{key} must keep only the public provider"
            );
        }
    }

    #[test]
    fn store_and_saved_profile_writes_leave_no_temp_files() {
        let root = std::env::temp_dir().join(format!(
            "weir-sub-acl-test-{}-{}",
            std::process::id(),
            now_unix()
        ));
        let paths = RuntimePaths::new(&root);
        paths.ensure_dirs().unwrap();
        let mut manager = SubscriptionManager::new(&paths);
        let job = PendingJob {
            id: "acl123".into(),
            url: "https://sub.example.test/api?token=secret".into(),
            name_hint: "acl".into(),
            auto_update: true,
            kind: JobKind::Add,
            token: 0,
        };
        let cleaned = clean_subscription(
            "proxies:\n  - { name: ok, type: trojan, server: a.example.test, port: 443, password: p }\n",
        )
        .unwrap();
        manager
            .commit_success(
                &job,
                FetchedSubscription {
                    cleaned,
                    usage: SubscriptionUsage::default(),
                },
            )
            .unwrap();
        let saved = saved_path(&paths.home, "acl123");
        assert!(saved.is_file());
        assert!(!saved.with_extension("yaml.tmp").exists());
        let store = store_path(&paths.home);
        assert!(store.is_file());
        assert!(!store.with_extension("json.tmp").exists());
        let parsed: serde_json::Value = serde_json::from_slice(&fs::read(&store).unwrap()).unwrap();
        assert_eq!(parsed["version"], 1);
        manager.record_failure(Some(&job), "retry".into());
        assert!(store.is_file());
        assert!(!store.with_extension("json.tmp").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn corrupt_store_recovers_saved_profile_and_backs_up_original() {
        let root = std::env::temp_dir().join(format!(
            "weir-sub-recover-test-{}-{}",
            std::process::id(),
            now_unix()
        ));
        let paths = RuntimePaths::new(&root);
        paths.ensure_dirs().unwrap();
        fs::create_dir_all(subscription_dir(&paths.home)).unwrap();
        let yaml = "proxies:\n  - { name: ok, type: trojan, server: a.example.test, port: 443, password: p }\n";
        fs::write(saved_path(&paths.home, "acl123"), yaml).unwrap();
        fs::write(&paths.profile_yaml, yaml).unwrap();
        fs::write(store_path(&paths.home), b"{truncated").unwrap();
        let manager = SubscriptionManager::new(&paths);
        let snapshot = manager.snapshot();
        assert_eq!(snapshot.entries.len(), 1);
        assert_eq!(snapshot.entries[0].id, "acl123");
        assert!(snapshot.entries[0].active && snapshot.entries[0].has_saved);
        assert_eq!(snapshot.entries[0].total_nodes, 1);
        assert_eq!(manager.active_id(), "acl123");
        assert!(snapshot.has_profile);
        assert_eq!(
            fs::read(root.join("subscriptions.json.corrupt")).unwrap(),
            b"{truncated"
        );
        let repaired: SubscriptionStore =
            serde_json::from_slice(&fs::read(store_path(&paths.home)).unwrap()).unwrap();
        assert_eq!(repaired.active_id, "acl123");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn missing_store_and_mismatched_active_id_recover_from_profile_state() {
        let root = std::env::temp_dir().join(format!(
            "weir-sub-active-repair-{}-{}",
            std::process::id(),
            now_unix()
        ));
        let paths = RuntimePaths::new(&root);
        paths.ensure_dirs().unwrap();
        fs::create_dir_all(subscription_dir(&paths.home)).unwrap();
        let yaml_a = "proxies:\n  - { name: A, type: trojan, server: a.example.test, port: 443, password: p }\n";
        let yaml_b = "proxies:\n  - { name: B, type: trojan, server: b.example.test, port: 443, password: p }\n";
        fs::write(saved_path(&paths.home, "sub_a"), yaml_a).unwrap();
        fs::write(saved_path(&paths.home, "sub_b"), yaml_b).unwrap();
        fs::write(
            store_path(&paths.home),
            r#"{"version":1,"active_id":"missing","entries":[{"id":"sub_a","name":"A","url":"https://sub.example.test/a"},{"id":"sub_b","name":"B","url":"https://sub.example.test/b"}]}"#,
        )
        .unwrap();
        fs::write(&paths.profile_yaml, yaml_b).unwrap();
        let manager = SubscriptionManager::new(&paths);
        assert_eq!(manager.active_id(), "sub_b");
        assert_eq!(manager.snapshot().entries.len(), 2);

        let root2 = std::env::temp_dir().join(format!(
            "weir-sub-profile-only-{}-{}",
            std::process::id(),
            now_unix()
        ));
        let paths2 = RuntimePaths::new(&root2);
        paths2.ensure_dirs().unwrap();
        fs::write(&paths2.profile_yaml, yaml_a).unwrap();
        let manager2 = SubscriptionManager::new(&paths2);
        let snapshot = manager2.snapshot();
        assert_eq!(snapshot.entries.len(), 1);
        assert_eq!(snapshot.entries[0].id, RECOVERED_PROFILE_ID);
        assert!(snapshot.entries[0].active && snapshot.entries[0].has_saved);
        assert_eq!(manager2.active_id(), RECOVERED_PROFILE_ID);
        assert_eq!(
            fs::read(saved_path(&paths2.home, RECOVERED_PROFILE_ID)).unwrap(),
            yaml_a.as_bytes()
        );
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&root2);
    }

    #[test]
    fn info_rows_sink_below_real_nodes_and_never_become_default() {
        let raw = r#"
proxies:
  - { name: "官网：任意.快车.com", type: ss, server: info.example.test, port: 443, cipher: aes-128-gcm, password: pass }
  - { name: "香港 01", type: ss, server: hk.example.test, port: 443, cipher: aes-128-gcm, password: pass }
  - { name: "永久流量:20.0G", type: ss, server: info.example.test, port: 443, cipher: aes-128-gcm, password: pass }
  - { name: "马来西亚·AWS", type: ss, server: my.example.test, port: 443, cipher: aes-128-gcm, password: pass }
  - { name: "剩余流量：120GB", type: ss, server: info.example.test, port: 443, cipher: aes-128-gcm, password: pass }
  - { name: "印度·电信", type: ss, server: in.example.test, port: 443, cipher: aes-128-gcm, password: pass }
  - { name: "距离下次重置还有 12 天", type: ss, server: info.example.test, port: 443, cipher: aes-128-gcm, password: pass }
proxy-groups:
  - name: "PROXY"
    type: select
    now: "官网：任意.快车.com"
    proxies: ["官网：任意.快车.com", "香港 01", "永久流量:20.0G", "马来西亚·AWS", "剩余流量：120GB", "印度·电信", "距离下次重置还有 12 天", "DIRECT"]
rules:
  - "MATCH,PROXY"
"#;
        let cleaned = clean_subscription(raw).unwrap();
        assert_eq!(cleaned.total_proxies, 7);
        let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).unwrap();
        let root = doc.as_mapping().unwrap();
        let proxy_names: Vec<&str> = root
            .get(yaml_key("proxies"))
            .and_then(YamlValue::as_sequence)
            .unwrap()
            .iter()
            .filter_map(|proxy| proxy.as_mapping().and_then(|map| map_str(map, "name")))
            .collect();
        assert_eq!(&proxy_names[..3], &["香港 01", "马来西亚·AWS", "印度·电信"]);
        let group = root
            .get(yaml_key("proxy-groups"))
            .and_then(YamlValue::as_sequence)
            .unwrap()[0]
            .as_mapping()
            .unwrap();
        let members: Vec<&str> = group
            .get(yaml_key("proxies"))
            .and_then(YamlValue::as_sequence)
            .unwrap()
            .iter()
            .filter_map(YamlValue::as_str)
            .collect();
        assert_eq!(members[0], "香港 01");
        assert!(members[..4].contains(&"DIRECT"));
        assert_eq!(
            &members[4..],
            &[
                "官网：任意.快车.com",
                "永久流量:20.0G",
                "剩余流量：120GB",
                "距离下次重置还有 12 天",
            ]
        );
        assert_eq!(
            group.get(yaml_key("now")).and_then(YamlValue::as_str),
            Some("香港 01"),
            "a persisted info-row selection falls back to the first real node"
        );
    }

    #[test]
    fn normalize_provider_relative_path_accepts_safe_relative_paths_only() {
        assert_eq!(
            normalize_provider_relative_path("./ruleset/foo.yaml").as_deref(),
            Some("ruleset/foo.yaml")
        );
        assert_eq!(
            normalize_provider_relative_path("ruleset/foo.yaml").as_deref(),
            Some("ruleset/foo.yaml")
        );
        assert_eq!(
            normalize_provider_relative_path("ruleset//nested/./bar.yml").as_deref(),
            Some("ruleset/nested/bar.yml")
        );
        for bad in [
            "",
            "   ",
            "/etc/passwd",
            "//server/share/x.yaml",
            "C:/ruleset/foo.yaml",
            "C:\\ruleset\\foo.yaml",
            "ruleset\\foo.yaml",
            "../escape.yaml",
            "ruleset/../../escape.yaml",
            "ruleset/./../escape.yaml",
            "ruleset/foo.yaml:stream",
            "ruleset/foo\x00.yaml",
            "ruleset/foo\n.yaml",
            "ruleset/.hidden.yaml",
            "ruleset/foo.yaml.",
            "ruleset/foo bar.yaml",
            "ruleset\\..\\escape.yaml",
        ] {
            assert!(
                normalize_provider_relative_path(bad).is_none(),
                "must reject provider path {bad:?}"
            );
        }
        let too_long = format!("ruleset/{}.yaml", "a".repeat(200));
        assert!(normalize_provider_relative_path(&too_long).is_none());
    }

    #[test]
    fn subscription_provider_safe_paths_are_normalized_and_unsafe_paths_removed() {
        let raw = r#"
proxies:
  - { name: "Tokyo-1", type: trojan, server: jp.example.test, port: 443, password: pass }
proxy-groups:
  - name: "PROXY"
    type: select
    proxies: ["Tokyo-1"]
rule-providers:
  safe:
    type: http
    behavior: domain
    url: https://rules.example.test/set.yaml
    path: "./ruleset/safe.yaml"
  unsafe:
    type: http
    behavior: domain
    url: https://rules.example.test/other.yaml
    path: "../../escape.yaml"
proxy-providers:
  safe-provider:
    type: http
    url: https://providers.example.test/a.yaml
    path: "providers/safe.yaml"
  unsafe-provider:
    type: http
    url: https://providers.example.test/b.yaml
    path: "C:\\Users\\alice\\provider.yaml"
rules:
  - "MATCH,PROXY"
"#;
        let cleaned = clean_subscription(raw).expect("sanitized subscription");
        let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).unwrap();
        let root = doc.as_mapping().unwrap();
        let rule_providers = root
            .get(yaml_key("rule-providers"))
            .and_then(YamlValue::as_mapping)
            .unwrap();
        let safe_path = rule_providers
            .get(yaml_key("safe"))
            .and_then(YamlValue::as_mapping)
            .and_then(|map| map.get(yaml_key("path")))
            .and_then(YamlValue::as_str);
        assert_eq!(
            safe_path,
            Some("ruleset/safe.yaml"),
            "safe relative provider path must be preserved and normalized"
        );
        let unsafe_entry = rule_providers
            .get(yaml_key("unsafe"))
            .and_then(YamlValue::as_mapping)
            .expect("provider with unsafe path is kept");
        assert!(unsafe_entry.get(yaml_key("path")).is_none());
        let proxy_providers = root
            .get(yaml_key("proxy-providers"))
            .and_then(YamlValue::as_mapping)
            .unwrap();
        assert_eq!(
            proxy_providers
                .get(yaml_key("safe-provider"))
                .and_then(YamlValue::as_mapping)
                .and_then(|map| map.get(yaml_key("path")))
                .and_then(YamlValue::as_str),
            Some("providers/safe.yaml")
        );
        assert!(
            proxy_providers
                .get(yaml_key("unsafe-provider"))
                .and_then(YamlValue::as_mapping)
                .is_some_and(|map| map.get(yaml_key("path")).is_none()),
            "unsafe provider path is removed while the provider stays"
        );
    }

    #[test]
    fn local_import_keeps_sanitized_dns_and_sniffer_and_drops_conflicting_fields() {
        let raw = r#"
mixed-port: 7890
port: 7891
socks-port: 7892
redir-port: 7893
tproxy-port: 7894
external-controller: 127.0.0.1:9090
secret: external-secret-must-go
allow-lan: true
bind-address: "*"
listeners:
  - { name: evil, type: http, port: 18080 }
tun:
  enable: true
  stack: system
dns:
  enable: true
  listen: 0.0.0.0:53
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter: ["*.lan"]
  nameserver:
    - 1.1.1.1
  default-nameserver:
    - 223.5.5.5
  nameserver-policy:
    "geosite:cn":
      - 223.5.5.5
    "geosite:private":
      - 192.168.1.1
sniffer:
  enable: true
  sniff:
    TLS:
      ports: [443]
hosts:
  "bank.example": "203.0.113.9"
proxies:
  - { name: "TUIC v5 Demo", type: tuic, server: 203.0.113.10, port: 8443, uuid: 11111111-2222-3333-4444-555555555555, password: pass }
proxy-groups:
  - name: "PROXY"
    type: select
    proxies: ["TUIC v5 Demo"]
rule-providers:
  safe:
    type: http
    behavior: domain
    url: https://rules.example.test/set.yaml
    path: "./ruleset/safe.yaml"
rules:
  - "MATCH,PROXY"
"#;
        let cleaned = clean_local_import(raw).expect("local import cleaned");
        let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).unwrap();
        let root = doc.as_mapping().unwrap();
        for key in [
            "mixed-port",
            "port",
            "socks-port",
            "redir-port",
            "tproxy-port",
            "external-controller",
            "secret",
            "allow-lan",
            "bind-address",
            "listeners",
            "tun",
            "hosts",
        ] {
            assert!(
                root.get(yaml_key(key)).is_none(),
                "{key} must be stripped from local import"
            );
        }
        let dns = root
            .get(yaml_key("dns"))
            .and_then(YamlValue::as_mapping)
            .expect("sanitized dns is preserved for local import");
        assert!(dns.get(yaml_key("listen")).is_none(), "dns.listen stripped");
        assert_eq!(
            dns.get(yaml_key("enhanced-mode"))
                .and_then(YamlValue::as_str),
            Some("fake-ip")
        );
        let policy = dns
            .get(yaml_key("nameserver-policy"))
            .and_then(YamlValue::as_mapping)
            .expect("nameserver-policy preserved");
        assert!(policy.contains_key(yaml_key("geosite:cn")));
        assert!(policy.contains_key(yaml_key("geosite:private")));
        let sniffer = root
            .get(yaml_key("sniffer"))
            .and_then(YamlValue::as_mapping)
            .expect("sniffer preserved for local import");
        assert_eq!(
            sniffer.get(yaml_key("enable")).and_then(YamlValue::as_bool),
            Some(true)
        );
        assert!(root.get(yaml_key("proxies")).is_some());
        assert!(root.get(yaml_key("proxy-groups")).is_some());
        assert!(root.get(yaml_key("rules")).is_some());
        let provider_path = root
            .get(yaml_key("rule-providers"))
            .and_then(YamlValue::as_mapping)
            .and_then(|providers| providers.get(yaml_key("safe")))
            .and_then(YamlValue::as_mapping)
            .and_then(|map| map.get(yaml_key("path")))
            .and_then(YamlValue::as_str);
        assert_eq!(provider_path, Some("ruleset/safe.yaml"));
    }

    #[test]
    fn remote_subscription_still_strips_dns_and_sniffer() {
        let raw = r#"
sniffer:
  enable: true
dns:
  enable: true
  listen: 0.0.0.0:53
proxies:
  - { name: ok, type: trojan, server: a.example.test, port: 443, password: p }
"#;
        let cleaned = clean_subscription(raw).unwrap();
        let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).unwrap();
        let root = doc.as_mapping().unwrap();
        assert!(root.get(yaml_key("dns")).is_none());
        assert!(root.get(yaml_key("sniffer")).is_none());
    }

    #[test]
    fn deduplicated_and_skipped_nodes_keep_group_counts_consistent() {
        let raw = r#"
proxies:
  - { name: "A", type: trojan, server: a.example.test, port: 443, password: p }
  - { name: "B", type: trojan, server: b.example.test, port: 443, password: p }
  - { name: "A", type: trojan, server: a.example.test, port: 443, password: p }
  - { name: "Bad-Port", type: ss, server: bad.example.test, port: 99999, cipher: aes-128-gcm, password: p }
  - { name: "C", type: trojan, server: c.example.test, port: 443, password: p }
  - { name: "B", type: trojan, server: b.example.test, port: 443, password: p }
proxy-groups:
  - name: "PROXY"
    type: select
    now: "A"
    proxies: ["A", "B", "A", "Bad-Port", "C", "B", "DIRECT"]
rules:
  - "MATCH,PROXY"
"#;
        let cleaned = clean_local_import(raw).expect("duplicate nodes cleaned");
        assert_eq!(cleaned.total_proxies, 3);
        assert_eq!(cleaned.skipped_count(), 3);
        let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).unwrap();
        let root = doc.as_mapping().unwrap();
        let groups = root
            .get(yaml_key("proxy-groups"))
            .and_then(YamlValue::as_sequence)
            .unwrap();
        assert_eq!(groups.len(), 1);
        let members: Vec<&str> = groups[0]
            .as_mapping()
            .and_then(|map| map.get(yaml_key("proxies")))
            .and_then(YamlValue::as_sequence)
            .unwrap()
            .iter()
            .filter_map(YamlValue::as_str)
            .collect();
        assert_eq!(members, vec!["A", "B", "C", "DIRECT"]);
        assert_eq!(
            members.iter().filter(|member| **member != "DIRECT").count(),
            cleaned.total_proxies
        );
        let notice = skipped_notice(cleaned.skipped_count(), cleaned.total_proxies as u32);
        assert!(notice.contains('3'), "{notice}");
    }

    #[test]
    fn local_import_accepts_utf8_bom_for_small_and_multi_node_documents() {
        let small = format!(
            "\u{feff}{}",
            r#"proxies:
  - { name: "BOM One", type: trojan, server: a.example.test, port: 443, password: p }
proxy-groups:
  - name: "PROXY"
    type: select
    proxies: ["BOM One"]
rules:
  - "MATCH,PROXY"
"#
        );
        let cleaned = clean_local_import(&small).expect("small BOM local YAML");
        assert_eq!(cleaned.total_proxies, 1);
        assert_eq!(cleaned.skipped_count(), 0);
        assert!(!cleaned.yaml.starts_with('\u{feff}'));
        let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).unwrap();
        let names: Vec<&str> = doc
            .as_mapping()
            .and_then(|root| root.get(yaml_key("proxies")))
            .and_then(YamlValue::as_sequence)
            .unwrap()
            .iter()
            .filter_map(|proxy| proxy.as_mapping().and_then(|map| map_str(map, "name")))
            .collect();
        assert_eq!(names, vec!["BOM One"]);

        let multi = format!(
            "\u{feff}{}",
            r#"proxies:
  - { name: "HK BOM 1", type: trojan, server: hk.example.test, port: 443, password: p }
  - { name: "JP BOM 2", type: trojan, server: jp.example.test, port: 443, password: p }
  - { name: "SG BOM 3", type: trojan, server: sg.example.test, port: 443, password: p }
  - { name: "US BOM 4", type: trojan, server: us.example.test, port: 443, password: p }
proxy-groups:
  - name: "PROXY"
    type: select
    proxies: ["HK BOM 1", "JP BOM 2", "SG BOM 3", "US BOM 4"]
rules:
  - "MATCH,PROXY"
"#
        );
        let cleaned = clean_local_import(&multi).expect("multi-node BOM local YAML");
        assert_eq!(cleaned.total_proxies, 4);
        assert_eq!(cleaned.skipped_count(), 0);
        assert!(!cleaned.yaml.starts_with('\u{feff}'));
        let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).unwrap();
        let root = doc.as_mapping().unwrap();
        let group_members = root
            .get(yaml_key("proxy-groups"))
            .and_then(YamlValue::as_sequence)
            .and_then(|groups| groups.first())
            .and_then(YamlValue::as_mapping)
            .and_then(|group| group.get(yaml_key("proxies")))
            .and_then(YamlValue::as_sequence)
            .map(|members| members.len())
            .unwrap_or(0);
        assert_eq!(group_members, 4);

        let root = std::env::temp_dir().join(format!(
            "weir-sub-bom-test-{}-{}",
            std::process::id(),
            now_unix()
        ));
        let paths = RuntimePaths::new(&root);
        paths.ensure_dirs().unwrap();
        let mut manager = SubscriptionManager::new(&paths);
        let prepared = manager
            .prepare_local("bom.yaml", &multi)
            .expect("prepare local BOM file");
        assert_eq!(prepared.total_proxies, 4);
        manager
            .commit_local("bom.yaml", &multi, &prepared)
            .expect("commit local BOM file");
        let snapshot = manager.snapshot();
        assert_eq!(snapshot.entries.len(), 1);
        assert_eq!(snapshot.entries[0].total_nodes, 4);
        let saved = fs::read_to_string(saved_path(&paths.home, &snapshot.entries[0].id)).unwrap();
        assert!(!saved.starts_with('\u{feff}'));
        let _ = fs::remove_dir_all(&root);
    }

    fn base64_encode(input: &str) -> String {
        const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let bytes = input.as_bytes();
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b = [
                chunk[0],
                chunk.get(1).copied().unwrap_or(0),
                chunk.get(2).copied().unwrap_or(0),
            ];
            out.push(TABLE[(b[0] >> 2) as usize] as char);
            out.push(TABLE[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(b[2] & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    fn serve_once(status_line: &'static str, body: Vec<u8>) -> (u16, MockServerHandle) {
        spawn_mock_connection(move |stream| {
            let request = read_mock_request(stream).expect("read subscription request");
            write_mock_response(stream, status_line, &[], &body).expect("write mock response");
            String::from_utf8_lossy(&request).to_string()
        })
    }

    #[test]
    fn provider_only_subscription_is_cleaned_and_keeps_use_groups_and_rules() {
        let raw = r#"
proxy-providers:
  airport:
    type: http
    url: https://providers.example.test/nodes.yaml
    path: providers/airport.yaml
proxy-groups:
  - name: PROXY
    type: select
    use: [airport]
  - name: AUTO
    type: url-test
    use: [airport]
    url: http://www.gstatic.com/generate_204
    interval: 300
rules:
  - DOMAIN-SUFFIX,example.test,PROXY
  - MATCH,AUTO
"#;
        let cleaned = clean_subscription(raw).expect("provider-only subscription cleaned");
        assert_eq!(cleaned.total_proxies, 0);
        assert_eq!(cleaned.skipped_count(), 0);
        let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).unwrap();
        let root = doc.as_mapping().unwrap();
        let providers = root
            .get(yaml_key("proxy-providers"))
            .and_then(YamlValue::as_mapping)
            .expect("proxy-providers preserved");
        assert!(providers.contains_key(yaml_key("airport")));
        let groups = root
            .get(yaml_key("proxy-groups"))
            .and_then(YamlValue::as_sequence)
            .expect("proxy-groups preserved");
        assert_eq!(groups.len(), 2);
        let first = groups[0].as_mapping().unwrap();
        let uses: Vec<&str> = first
            .get(yaml_key("use"))
            .and_then(YamlValue::as_sequence)
            .expect("use preserved")
            .iter()
            .filter_map(YamlValue::as_str)
            .collect();
        assert_eq!(uses, vec!["airport"]);
        let rules = root
            .get(yaml_key("rules"))
            .and_then(YamlValue::as_sequence)
            .expect("rules preserved");
        assert_eq!(rules.len(), 2);

        let empty_list = format!("proxies: []\n{raw}");
        let cleaned = clean_subscription(&empty_list).expect("empty proxies with provider");
        assert_eq!(cleaned.total_proxies, 0);
        let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).unwrap();
        let root = doc.as_mapping().unwrap();
        assert_eq!(
            root.get(yaml_key("proxies"))
                .and_then(YamlValue::as_sequence)
                .map(|items| items.len()),
            Some(0)
        );

        let null_list = format!("proxies:\n{raw}");
        let cleaned = clean_subscription(&null_list).expect("null proxies with provider");
        assert_eq!(cleaned.total_proxies, 0);
        let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).unwrap();
        let root = doc.as_mapping().unwrap();
        assert!(root.get(yaml_key("proxy-providers")).is_some());
    }

    #[test]
    fn mixed_inline_and_provider_config_preserves_provider_members_use_and_rules() {
        let raw = r#"
proxies:
  - { name: "Inline A", type: trojan, server: a.example.test, port: 443, password: p }
  - { name: "Inline Bad", type: ss, server: b.example.test, port: 99999 }
proxy-providers:
  airport:
    type: http
    url: https://providers.example.test/nodes.yaml
  local:
    type: http
    url: http://127.0.0.1/private.yaml
proxy-groups:
  - name: PROXY
    type: select
    use: [airport, ghost]
    proxies: ["Inline A", "Provider Node X", "DIRECT", "Provider Node X"]
  - name: DEAD
    type: select
    proxies: ["Inline Bad"]
rules:
  - "DOMAIN-SUFFIX,example.test,PROXY"
  - "MATCH,DEAD"
"#;
        let cleaned = clean_subscription(raw).expect("mixed provider config cleaned");
        assert_eq!(cleaned.total_proxies, 1, "only inline nodes count");
        assert_eq!(cleaned.skipped_count(), 1);
        assert!(
            cleaned
                .warnings
                .iter()
                .any(|warning| warning.contains("proxy-providers"))
        );
        assert!(
            cleaned
                .warnings
                .iter()
                .any(|warning| warning.contains("`use`"))
        );
        let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).unwrap();
        let root = doc.as_mapping().unwrap();
        let providers = root
            .get(yaml_key("proxy-providers"))
            .and_then(YamlValue::as_mapping)
            .unwrap();
        assert!(providers.contains_key(yaml_key("airport")));
        assert!(!providers.contains_key(yaml_key("local")));
        let groups = root
            .get(yaml_key("proxy-groups"))
            .and_then(YamlValue::as_sequence)
            .unwrap();
        assert_eq!(groups.len(), 1);
        let group = groups[0].as_mapping().unwrap();
        let uses: Vec<&str> = group
            .get(yaml_key("use"))
            .and_then(YamlValue::as_sequence)
            .unwrap()
            .iter()
            .filter_map(YamlValue::as_str)
            .collect();
        assert_eq!(uses, vec!["airport"]);
        let members: Vec<&str> = group
            .get(yaml_key("proxies"))
            .and_then(YamlValue::as_sequence)
            .unwrap()
            .iter()
            .filter_map(YamlValue::as_str)
            .collect();
        assert_eq!(members, vec!["Inline A", "Provider Node X", "DIRECT"]);
        let rules: Vec<&str> = root
            .get(yaml_key("rules"))
            .and_then(YamlValue::as_sequence)
            .unwrap()
            .iter()
            .filter_map(YamlValue::as_str)
            .collect();
        assert_eq!(rules, vec!["DOMAIN-SUFFIX,example.test,PROXY"]);
    }

    #[test]
    fn provider_only_without_valid_providers_is_rejected() {
        let private_and_file = r#"
proxy-providers:
  local:
    type: http
    url: http://127.0.0.1/private.yaml
  file:
    type: file
    url: https://providers.example.test/x.yaml
proxy-groups:
  - name: PROXY
    type: select
    use: [local, file]
rules:
  - MATCH,PROXY
"#;
        assert!(clean_subscription(private_and_file).is_err());
        assert!(clean_subscription("proxies: []\n").is_err());
        let dangling_use = r#"
proxy-groups:
  - name: PROXY
    type: select
    use: [ghost]
rules:
  - MATCH,PROXY
"#;
        assert!(clean_subscription(dangling_use).is_err());
    }

    #[test]
    fn remote_provider_only_yaml_and_singbox_json_are_handled() {
        let provider_yaml = r#"proxy-providers:
  airport:
    type: http
    url: https://providers.example.test/nodes.yaml
proxy-groups:
  - name: PROXY
    type: select
    use: [airport]
rules:
  - MATCH,PROXY
"#;
        let (port, handle) = serve_once("200 OK", provider_yaml.as_bytes().to_vec());
        let url = format!("http://127.0.0.1:{port}/sub?token=must-not-leak");
        register_redacted_url(&url);
        let fetched =
            fetch_subscription_for_test(&url, None).expect("provider-only subscription imported");
        handle.join().expect("mock server");
        assert_eq!(fetched.cleaned.total_proxies, 0);
        let doc: YamlValue = serde_yaml::from_str(&fetched.cleaned.yaml).unwrap();
        let root = doc.as_mapping().unwrap();
        assert!(root.get(yaml_key("proxy-providers")).is_some());
        let groups = root
            .get(yaml_key("proxy-groups"))
            .and_then(YamlValue::as_sequence)
            .unwrap();
        assert!(
            groups[0]
                .as_mapping()
                .and_then(|map| map.get(yaml_key("use")))
                .and_then(YamlValue::as_sequence)
                .is_some_and(|items| items.iter().any(|item| item.as_str() == Some("airport")))
        );

        let singbox = r#"{"inbounds":[{"type":"mixed","tag":"mixed"}],"outbounds":[{"type":"vless","tag":"proxy","server":"a.example.test","server_port":443,"uuid":"11111111-2222-3333-4444-555555555555"}],"route":{"rules":[]}}"#;
        let (port, handle) = serve_once("200 OK", singbox.as_bytes().to_vec());
        let url = format!("http://127.0.0.1:{port}/sub?token=must-not-leak");
        register_redacted_url(&url);
        let err = fetch_subscription_for_test(&url, None).unwrap_err();
        handle.join().expect("mock server");
        assert!(err.contains("Sing-box"));
        assert!(err.contains(weir_contract::weir_text!("上一份可用配置", "last-good")));
        assert!(!err.contains("a.example.test"));
        assert!(!err.contains("must-not-leak"));
    }

    #[test]
    fn base64_decoder_accepts_standard_url_safe_whitespace_and_rejects_bad_input() {
        assert_eq!(
            decode_subscription_base64("dHJvamFu").unwrap(),
            b"trojan".to_vec()
        );
        assert_eq!(
            decode_subscription_base64("dHJv\namFu\r\n").unwrap(),
            b"trojan".to_vec()
        );
        assert_eq!(decode_subscription_base64("Pz8/").unwrap(), b"???".to_vec());
        assert_eq!(decode_subscription_base64("Pz8_").unwrap(), b"???".to_vec());
        for bad in ["", "A", "====", "Pz8_*", "Pz8_=A", "AB"] {
            assert!(
                decode_subscription_base64(bad).is_none(),
                "invalid base64 must be rejected"
            );
        }
    }

    #[test]
    fn remote_base64_subscription_decodes_standard_whitespace_payload() {
        let payload = "trojan://secret-pass@a.example.test:443#Tokyo%2001\nvless://11111111-2222-3333-4444-555555555555@b.example.test:443#Osaka";
        let encoded = base64_encode(payload);
        let wrapped = encoded
            .as_bytes()
            .chunks(24)
            .map(|chunk| std::str::from_utf8(chunk).unwrap())
            .collect::<Vec<_>>()
            .join("\r\n\t ");
        let (port, handle) = serve_once("200 OK", wrapped.into_bytes());
        let url = format!("http://127.0.0.1:{port}/sub?token=must-not-leak");
        register_redacted_url(&url);
        let fetched =
            fetch_subscription_for_test(&url, None).expect("base64 subscription imported");
        let request = handle.join().expect("mock server");
        assert!(request.starts_with("GET /sub"));
        assert_eq!(fetched.cleaned.total_proxies, 2);
        assert_eq!(fetched.cleaned.skipped_count(), 0);
        let doc: YamlValue = serde_yaml::from_str(&fetched.cleaned.yaml).unwrap();
        let root = doc.as_mapping().unwrap();
        let names: Vec<&str> = root
            .get(yaml_key("proxies"))
            .and_then(YamlValue::as_sequence)
            .unwrap()
            .iter()
            .filter_map(|proxy| proxy.as_mapping().and_then(|map| map_str(map, "name")))
            .collect();
        assert_eq!(names, vec!["Tokyo 01", "Osaka"]);
        let groups = root
            .get(yaml_key("proxy-groups"))
            .and_then(YamlValue::as_sequence)
            .unwrap();
        assert_eq!(
            groups[0].as_mapping().and_then(|map| map_str(map, "name")),
            Some("PROXY")
        );
    }

    #[test]
    fn remote_url_safe_base64_subscription_decodes_node_list() {
        let payload = "trojan://pass@a.example.test:443#\u{07ff}\u{07ff}\u{07ff}";
        let standard = base64_encode(payload);
        let url_safe = standard.replace('+', "-").replace('/', "_");
        assert!(
            url_safe.contains('_') || url_safe.contains('-'),
            "fixture must exercise URL-safe alphabet characters"
        );
        let wrapped = url_safe
            .as_bytes()
            .chunks(10)
            .map(|chunk| std::str::from_utf8(chunk).unwrap())
            .collect::<Vec<_>>()
            .join("\n ");
        let (port, handle) = serve_once("200 OK", wrapped.into_bytes());
        let url = format!("http://127.0.0.1:{port}/sub?token=must-not-leak");
        register_redacted_url(&url);
        let fetched = fetch_subscription_for_test(&url, None).expect("url-safe base64 imported");
        handle.join().expect("mock server");
        assert_eq!(fetched.cleaned.total_proxies, 1);
        let doc: YamlValue = serde_yaml::from_str(&fetched.cleaned.yaml).unwrap();
        let proxy = doc
            .as_mapping()
            .unwrap()
            .get(yaml_key("proxies"))
            .and_then(YamlValue::as_sequence)
            .and_then(|items| items.first())
            .and_then(YamlValue::as_mapping)
            .unwrap();
        assert_eq!(map_str(proxy, "type"), Some("trojan"));
    }

    #[test]
    fn remote_base64_malformed_and_unsupported_return_bilingual_errors_without_leaks() {
        let cases: Vec<(Vec<u8>, &str)> = vec![
            (b"%%% not base64 or yaml %%%".to_vec(), "Base64"),
            (
                base64_encode("hello world not a node list").into_bytes(),
                "Base64",
            ),
            (vec![0xff, 0x00, 0xfe], "UTF-8"),
            (vec![0xff, 0xfe, 0x00], "UTF-16"),
        ];
        for (body, needle) in cases {
            let (port, handle) = serve_once("200 OK", body);
            let url = format!("http://127.0.0.1:{port}/sub?token=must-not-leak");
            register_redacted_url(&url);
            let err = fetch_subscription_for_test(&url, None).unwrap_err();
            handle.join().expect("mock server");
            assert!(err.contains(needle), "error must mention {needle}: {err}");
            if needle == "Base64" {
                assert!(err.contains("YAML"), "error must mention YAML: {err}");
            }
            assert!(
                err.contains(weir_contract::weir_text!("上一份可用配置", "last-good")),
                "error must mention last-good retention"
            );
            assert!(!err.contains("must-not-leak"));
            assert!(!err.contains("127.0.0.1"));
        }
        let malformed_nodes =
            base64_encode("trojan://secret-pass@a.example.test:443#Ok\nnot-a-node");
        let (port, handle) = serve_once("200 OK", malformed_nodes.into_bytes());
        let url = format!("http://127.0.0.1:{port}/sub?token=must-not-leak");
        register_redacted_url(&url);
        let err = fetch_subscription_for_test(&url, None).unwrap_err();
        handle.join().expect("mock server");
        assert!(err.contains("Base64"));
        assert!(
            err.contains('2'),
            "line number must survive decoded parsing"
        );
        assert!(!err.contains("secret-pass"));
        assert!(!err.contains("must-not-leak"));
    }

    #[test]
    fn base64_decoded_growth_beyond_limit_is_rejected() {
        let huge = "A".repeat(((SUBSCRIPTION_MAX_BYTES / 3) + 4) * 4);
        assert!(decode_subscription_base64(&huge).is_none());
    }

    #[test]
    fn auto_refresh_backoff_escalates_and_resets_after_success() {
        let now = 1_000_000u64;
        let mut entry = StoredSubscription {
            auto_update: true,
            last_success_unix: now.saturating_sub(AUTO_UPDATE_INTERVAL_SECS + 1),
            ..StoredSubscription::default()
        };
        assert!(auto_refresh_due(&entry, now));
        entry.last_auto_attempt_unix = now - 299;
        entry.auto_failures = 1;
        assert!(!auto_refresh_due(&entry, now));
        entry.last_auto_attempt_unix = now - 300;
        assert!(auto_refresh_due(&entry, now));
        entry.auto_failures = 2;
        entry.last_auto_attempt_unix = now - 899;
        assert!(!auto_refresh_due(&entry, now));
        entry.last_auto_attempt_unix = now - 900;
        assert!(auto_refresh_due(&entry, now));
        entry.auto_failures = 3;
        entry.last_auto_attempt_unix = now - 3600;
        assert!(auto_refresh_due(&entry, now));
        entry.auto_failures = 4;
        entry.last_auto_attempt_unix = now - 21_599;
        assert!(!auto_refresh_due(&entry, now));
        entry.last_auto_attempt_unix = now - 21_600;
        assert!(auto_refresh_due(&entry, now));
        entry.auto_failures = 99;
        entry.last_auto_attempt_unix = now - 21_600;
        assert!(auto_refresh_due(&entry, now));
        entry.last_success_unix = now - 60;
        assert!(!auto_refresh_due(&entry, now));
        entry.auto_update = false;
        assert!(!auto_refresh_due(&entry, now));
    }

    #[test]
    fn persistence_failure_rolls_back_saved_profile_and_keeps_previous_store() {
        let root = std::env::temp_dir().join(format!(
            "weir-sub-persist-rollback-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let paths = RuntimePaths::new(&root);
        paths.ensure_dirs().unwrap();
        let mut manager = SubscriptionManager::new(&paths);
        let yaml = "proxies:\n  - { name: ok, type: trojan, server: a.example.test, port: 443, password: p }\n";
        let cleaned = clean_local_import(yaml).expect("clean local import");
        let id = local_id("persist.yaml", yaml);
        let saved = saved_path(&paths.home, &id);
        if let Some(parent) = saved.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&saved, b"old-saved-yaml").unwrap();
        fs::create_dir_all(store_path(&paths.home)).unwrap();
        let err = manager
            .commit_local("persist.yaml", yaml, &cleaned)
            .expect_err("store persistence failure must surface");
        assert!(!err.is_empty());
        assert_eq!(fs::read(&saved).unwrap(), b"old-saved-yaml");
        assert!(manager.snapshot().entries.is_empty());
        assert_eq!(manager.snapshot().notice_seq, 0);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn repeated_success_notices_advance_the_monotonic_cursor() {
        let root = std::env::temp_dir().join(format!(
            "weir-sub-notice-seq-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let paths = RuntimePaths::new(&root);
        paths.ensure_dirs().unwrap();
        let mut manager = SubscriptionManager::new(&paths);
        let yaml = "proxies:\n  - { name: ok, type: trojan, server: a.example.test, port: 443, password: p }\n";
        let cleaned = clean_local_import(yaml).expect("clean local import");
        manager
            .commit_local("notice.yaml", yaml, &cleaned)
            .expect("first commit");
        let first = manager.snapshot();
        assert_eq!(first.notice_seq, 1);
        manager
            .commit_local("notice.yaml", yaml, &cleaned)
            .expect("second commit");
        let second = manager.snapshot();
        assert_eq!(second.notice_seq, 2);
        assert_eq!(first.last_notice, second.last_notice);
        let _ = fs::remove_dir_all(&root);
    }

    fn temp_home(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "weir-sub-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let paths = RuntimePaths::new(&root);
        paths.ensure_dirs().unwrap();
        root
    }

    #[test]
    fn subscription_remark_and_url_edit_persist_with_legacy_store_compatibility() {
        let root = temp_home("edit-meta");
        let paths = RuntimePaths::new(&root);
        fs::create_dir_all(root.join("subscriptions")).unwrap();
        fs::write(
            root.join("subscriptions/sublegacy.yaml"),
            "proxies:\n  - { name: ok, type: trojan, server: a.example.test, port: 443, password: p }\n",
        )
        .unwrap();
        fs::write(
            root.join("subscriptions.json"),
            br#"{"version":1,"active_id":"sublegacy","entries":[{"id":"sublegacy","name":"Legacy","url":"https://old.example.test/api?token=old-secret","auto_update":true}]}"#,
        )
        .unwrap();
        let mut manager = SubscriptionManager::new(&paths);
        let snapshot = manager.snapshot();
        let entry = &snapshot.entries[0];
        assert_eq!(entry.remark, "");
        assert_eq!(
            entry.auto_interval_hours, 24,
            "legacy auto_update entries surface the compatible 24-hour cadence"
        );
        assert_eq!(entry.host, "old.example.test");
        assert_eq!(effective_auto_interval_hours(&manager.store.entries[0]), 24);
        assert!(
            !serde_json::to_string(&snapshot)
                .unwrap()
                .contains("old-secret")
        );

        assert!(
            manager
                .update_entry(
                    "sublegacy",
                    Some(" 主力机场 "),
                    Some("https://new.example.test/sub?token=new-secret"),
                )
                .expect("editing remark and URL must persist")
        );
        let snapshot = manager.snapshot();
        assert_eq!(snapshot.entries[0].remark, "主力机场");
        assert_eq!(snapshot.entries[0].host, "new.example.test");
        assert_eq!(snapshot.entries[0].name, "Legacy");
        assert!(
            !serde_json::to_string(&snapshot)
                .unwrap()
                .contains("new-secret")
        );
        assert!(saved_path(&paths.home, "sublegacy").is_file());

        assert!(
            manager
                .update_entry(
                    "sublegacy",
                    Some("主力机场"),
                    Some("ftp://bad.example.test/x")
                )
                .is_err(),
            "invalid URL edits must be rejected"
        );
        assert_eq!(manager.snapshot().entries[0].host, "new.example.test");
        manager
            .set_auto_schedule("sublegacy", 12)
            .expect("12-hour schedule must persist");
        assert_eq!(manager.snapshot().entries[0].auto_interval_hours, 12);
        assert!(
            manager.set_auto_schedule("sublegacy", 5).is_err(),
            "unsupported schedules must be rejected"
        );

        let reloaded = SubscriptionManager::new(&paths);
        let snapshot = reloaded.snapshot();
        assert_eq!(snapshot.entries[0].remark, "主力机场");
        assert_eq!(snapshot.entries[0].host, "new.example.test");
        assert_eq!(snapshot.entries[0].auto_interval_hours, 12);
        assert!(
            !serde_json::to_string(&snapshot)
                .unwrap()
                .contains("new-secret"),
            "snapshot must keep exposing host-only URLs"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn auto_refresh_interval_respects_per_subscription_hours_and_legacy_default() {
        let now = 10_000_000u64;
        let mut entry = StoredSubscription {
            auto_update: true,
            auto_interval_hours: 12,
            last_success_unix: now - (12 * 3600 - 1),
            ..StoredSubscription::default()
        };
        assert!(!auto_refresh_due(&entry, now));
        entry.last_success_unix = now - 12 * 3600;
        assert!(auto_refresh_due(&entry, now));

        entry.auto_interval_hours = 72;
        entry.last_success_unix = now - (24 * 3600);
        assert!(!auto_refresh_due(&entry, now));
        entry.last_success_unix = now - 72 * 3600;
        assert!(auto_refresh_due(&entry, now));

        entry.auto_interval_hours = 0;
        entry.last_success_unix = now - (24 * 3600 - 1);
        assert!(!auto_refresh_due(&entry, now));
        assert_eq!(effective_auto_interval_hours(&entry), 24);
        entry.last_success_unix = now - 24 * 3600;
        assert!(auto_refresh_due(&entry, now));

        entry.auto_interval_hours = 5;
        assert_eq!(effective_auto_interval_hours(&entry), 24);
        entry.auto_interval_hours = 0;
        entry.auto_update = false;
        assert_eq!(effective_auto_interval_hours(&entry), 0);
        assert!(!auto_refresh_due(&entry, now));
    }

    #[test]
    fn scheduled_refresh_failure_keeps_last_good_profile_and_store_active() {
        let root = temp_home("scheduled-rollback");
        let paths = RuntimePaths::new(&root);
        let mut manager = SubscriptionManager::new(&paths);
        let job = PendingJob {
            id: "sched1".into(),
            url: "https://sub.example.test/api?token=secret".into(),
            name_hint: "scheduled".into(),
            auto_update: true,
            kind: JobKind::Add,
            token: 0,
        };
        let yaml = "proxies:\n  - { name: ok, type: trojan, server: a.example.test, port: 443, password: p }\n";
        let cleaned = clean_subscription(yaml).unwrap();
        manager
            .commit_success(
                &job,
                FetchedSubscription {
                    cleaned,
                    usage: SubscriptionUsage::default(),
                },
            )
            .unwrap();
        let saved_before = fs::read(saved_path(&paths.home, "sched1")).unwrap();
        fs::write(&paths.profile_yaml, "active-profile-before").unwrap();
        let auto_job = PendingJob {
            id: "sched1".into(),
            url: job.url.clone(),
            name_hint: job.name_hint.clone(),
            auto_update: true,
            kind: JobKind::AutoRefresh,
            token: 0,
        };
        manager.record_failure(
            Some(&auto_job),
            "mihomo -t preflight failed; the last-good profile was kept".into(),
        );
        assert_eq!(
            fs::read(saved_path(&paths.home, "sched1")).unwrap(),
            saved_before,
            "scheduled refresh failure must keep the saved last-good YAML intact"
        );
        assert_eq!(
            fs::read(&paths.profile_yaml).unwrap(),
            b"active-profile-before",
            "scheduled refresh failure must never overwrite the active profile"
        );
        let snapshot = manager.snapshot();
        assert_eq!(snapshot.active_id, "sched1");
        assert!(snapshot.last_notice_error);
        assert!(snapshot.entries[0].last_error.contains("last-good"));
        assert_eq!(manager.store.entries[0].auto_failures, 1);
        assert_eq!(manager.last_good_for_active().unwrap().0, "sched1");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn dirty_corpus_yaml_anchor_merge_forms_are_safely_flattened() {
        let anchored = r#"
base: &base
  type: trojan
  server: a.example.test
  port: 443
  password: p
proxies:
  - <<: *base
    name: merged
"#;
        let cleaned = clean_subscription(anchored).expect("merge key must clean");
        let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).unwrap();
        assert_no_yaml_merge_keys(&doc);
        let proxy = doc
            .as_mapping()
            .unwrap()
            .get(yaml_key("proxies"))
            .and_then(YamlValue::as_sequence)
            .and_then(|items| items.first())
            .and_then(YamlValue::as_mapping)
            .unwrap();
        assert_eq!(map_str(proxy, "name"), Some("merged"));
        assert_eq!(map_str(proxy, "server"), Some("a.example.test"));
        let aliased = r#"
anchors:
  name: &node_name alias
proxies:
  - { name: *node_name, type: trojan, server: a.example.test, port: 443, password: p }
"#;
        let cleaned = clean_subscription(aliased).expect("scalar alias must clean");
        let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).unwrap();
        assert_no_yaml_merge_keys(&doc);
        let proxy = doc
            .as_mapping()
            .unwrap()
            .get(yaml_key("proxies"))
            .and_then(YamlValue::as_sequence)
            .and_then(|items| items.first())
            .and_then(YamlValue::as_mapping)
            .unwrap();
        assert_eq!(map_str(proxy, "name"), Some("alias"));
    }

    #[test]
    fn yaml_anchors_aliases_and_merge_keys_clean_into_flat_profile() {
        let raw = r#"
provider_url: &provider_url "https://rules.example.test/ads.yaml"
proxy_defaults: &proxy_defaults
  type: trojan
  server: a.example.test
  port: 443
  password: p
edge_defaults: &edge_defaults
  sni: edge.example.test
node_name: &node_name "Anchor Node"
node_two_name: &node_two_name "Multi Merge Node"
group_defaults: &group_defaults
  type: select
  proxies: [*node_name, *node_two_name, DIRECT]
provider_defaults: &provider_defaults
  type: http
  behavior: domain
  format: yaml
  url: *provider_url
  interval: 86400
path_defaults: &path_defaults
  path: ./ruleset/merged.yaml
rule_defaults: &rule_defaults
  - "DOMAIN-SUFFIX,example.test,PROXY"
  - "MATCH,PROXY"
proxies:
  - <<: *proxy_defaults
    name: *node_name
  - <<: [*proxy_defaults, *edge_defaults]
    name: *node_two_name
    password: p2
proxy-groups:
  - <<: *group_defaults
    name: PROXY
rule-providers:
  ads:
    <<: *provider_defaults
    path: ./ruleset/ads.yaml
  merged:
    <<: [*provider_defaults, *path_defaults]
rules: *rule_defaults
"#;
        let cleaned = clean_subscription(raw).expect("anchored subscription must clean");
        assert_eq!(cleaned.total_proxies, 2);
        assert_eq!(cleaned.skipped_count(), 0);
        assert_no_yaml_merge_keys(&(serde_yaml::from_str::<YamlValue>(&cleaned.yaml).unwrap()));
        for marker in ["&proxy_defaults", "*proxy_defaults", "*node_name", "<<:"] {
            assert!(
                !cleaned.yaml.contains(marker),
                "flattened output must not retain {marker}"
            );
        }
        let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).unwrap();
        let root = doc.as_mapping().unwrap();
        for stripped in [
            "proxy_defaults",
            "edge_defaults",
            "group_defaults",
            "rule_defaults",
        ] {
            assert!(!root.contains_key(yaml_key(stripped)));
        }
        let proxies = root
            .get(yaml_key("proxies"))
            .and_then(YamlValue::as_sequence)
            .unwrap();
        let first = proxies[0].as_mapping().unwrap();
        assert_eq!(map_str(first, "name"), Some("Anchor Node"));
        assert_eq!(map_str(first, "type"), Some("trojan"));
        assert_eq!(map_str(first, "server"), Some("a.example.test"));
        assert_eq!(proxy_port(first), Some(443));
        assert_eq!(map_str(first, "password"), Some("p"));
        let second = proxies[1].as_mapping().unwrap();
        assert_eq!(map_str(second, "name"), Some("Multi Merge Node"));
        assert_eq!(map_str(second, "server"), Some("a.example.test"));
        assert_eq!(proxy_port(second), Some(443));
        assert_eq!(map_str(second, "sni"), Some("edge.example.test"));
        assert_eq!(map_str(second, "password"), Some("p2"));
        let groups = root
            .get(yaml_key("proxy-groups"))
            .and_then(YamlValue::as_sequence)
            .unwrap();
        let group = groups[0].as_mapping().unwrap();
        assert_eq!(map_str(group, "name"), Some("PROXY"));
        let members: Vec<&str> = group
            .get(yaml_key("proxies"))
            .and_then(YamlValue::as_sequence)
            .unwrap()
            .iter()
            .filter_map(YamlValue::as_str)
            .collect();
        assert_eq!(members, vec!["Anchor Node", "Multi Merge Node", "DIRECT"]);
        let providers = root
            .get(yaml_key("rule-providers"))
            .and_then(YamlValue::as_mapping)
            .unwrap();
        let ads = providers
            .get(yaml_key("ads"))
            .and_then(YamlValue::as_mapping)
            .unwrap();
        assert_eq!(map_str(ads, "type"), Some("http"));
        assert_eq!(map_str(ads, "path"), Some("ruleset/ads.yaml"));
        let merged = providers
            .get(yaml_key("merged"))
            .and_then(YamlValue::as_mapping)
            .unwrap();
        assert_eq!(map_str(merged, "type"), Some("http"));
        assert_eq!(
            map_str(merged, "url"),
            Some("https://rules.example.test/ads.yaml")
        );
        assert_eq!(map_str(merged, "path"), Some("ruleset/merged.yaml"));
        let rules = root
            .get(yaml_key("rules"))
            .and_then(YamlValue::as_sequence)
            .unwrap();
        let rules: Vec<&str> = rules.iter().filter_map(YamlValue::as_str).collect();
        assert_eq!(
            rules,
            vec!["DOMAIN-SUFFIX,example.test,PROXY", "MATCH,PROXY"]
        );
        let remote = clean_remote_subscription(raw).expect("remote anchored profile must clean");
        assert_eq!(remote.total_proxies, 2);
    }

    #[test]
    fn local_import_supports_anchor_templates_and_sanitized_overlays() {
        let raw = r#"
shared_dns: &shared_dns
  enable: true
  listen: 0.0.0.0:53
  enhanced-mode: fake-ip
node_defaults: &node_defaults
  type: trojan
  server: local.example.test
  port: 443
  password: p
proxies:
  - <<: *node_defaults
    name: Local Anchor Node
proxy-groups:
  - &group_base
    name: PROXY
    type: select
    proxies: ["Local Anchor Node", DIRECT]
rules: &rule_list
  - "MATCH,PROXY"
dns: *shared_dns
sniffer:
  enable: true
"#;
        let cleaned = clean_local_import(raw).expect("anchored local YAML must clean");
        assert_eq!(cleaned.total_proxies, 1);
        assert_no_yaml_merge_keys(&(serde_yaml::from_str::<YamlValue>(&cleaned.yaml).unwrap()));
        let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).unwrap();
        let root = doc.as_mapping().unwrap();
        let dns = root
            .get(yaml_key("dns"))
            .and_then(YamlValue::as_mapping)
            .unwrap();
        assert_eq!(
            dns.get(yaml_key("enable")).and_then(YamlValue::as_bool),
            Some(true)
        );
        assert!(dns.get(yaml_key("listen")).is_none());
        assert!(
            cleaned
                .warnings
                .iter()
                .any(|warning| warning.contains("dns.listen"))
        );
        let sniffer = root
            .get(yaml_key("sniffer"))
            .and_then(YamlValue::as_mapping)
            .unwrap();
        assert_eq!(
            sniffer.get(yaml_key("enable")).and_then(YamlValue::as_bool),
            Some(true)
        );
        assert!(root.get(yaml_key("shared_dns")).is_none());
        assert!(root.get(yaml_key("node_defaults")).is_none());
    }

    #[test]
    fn yaml_chained_merge_keys_expand_and_strip_hidden_top_level_fields() {
        let raw = r#"
base: &base
  external-controller: 0.0.0.0:9090
  external-ui: dashboard
  geox-url: https://geo.example.test/mmdb
  rules:
    - "MATCH,PROXY"
mid: &mid
  <<: *base
  secret: "hidden"
<<: *mid
proxy_base: &proxy_base
  type: trojan
  server: chain.example.test
  port: 443
  password: p
proxy_mid: &proxy_mid
  <<: *proxy_base
  sni: edge.example.test
proxies:
  - <<: *proxy_mid
    name: Chained Node
"#;
        let cleaned = clean_subscription(raw).expect("chained merge keys must clean");
        let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).unwrap();
        assert_no_yaml_merge_keys(&doc);
        let root = doc.as_mapping().unwrap();
        for stripped in ["external-controller", "external-ui", "geox-url", "secret"] {
            assert!(
                root.get(yaml_key(stripped)).is_none(),
                "hidden dangerous key `{stripped}` must be stripped"
            );
        }
        let rules = root
            .get(yaml_key("rules"))
            .and_then(YamlValue::as_sequence)
            .expect("chained merge must preserve allowed top-level rules");
        let rule_values: Vec<&str> = rules.iter().filter_map(YamlValue::as_str).collect();
        assert_eq!(rule_values, vec!["MATCH,PROXY"]);
        let proxy = root
            .get(yaml_key("proxies"))
            .and_then(YamlValue::as_sequence)
            .and_then(|items| items.first())
            .and_then(YamlValue::as_mapping)
            .expect("chained proxy must remain usable");
        assert_eq!(map_str(proxy, "name"), Some("Chained Node"));
        assert_eq!(map_str(proxy, "type"), Some("trojan"));
        assert_eq!(map_str(proxy, "server"), Some("chain.example.test"));
        assert_eq!(proxy_port(proxy), Some(443));
        assert_eq!(map_str(proxy, "password"), Some("p"));
        assert_eq!(map_str(proxy, "sni"), Some("edge.example.test"));
        for expected_warning in ["external-controller", "external-ui", "geox-url"] {
            assert!(
                cleaned
                    .warnings
                    .iter()
                    .any(|warning| warning.contains(expected_warning)),
                "hidden top-level key `{expected_warning}` must be recorded"
            );
        }
    }

    #[test]
    fn yaml_chained_merge_keys_do_not_hide_dns_listen_or_provider_path() {
        let raw = r#"
dns_base: &dns_base
  enable: true
  listen: 0.0.0.0:53
  enhanced-mode: fake-ip
dns_mid: &dns_mid
  <<: *dns_base
  fallback:
    - "https://dns.example.test/dns-query"
dns:
  <<: *dns_mid
provider_base: &provider_base
  path: ../../escape.yaml
  interval: 86400
provider_mid: &provider_mid
  <<: *provider_base
  behavior: domain
rule-providers:
  ads:
    type: http
    url: https://rules.example.test/ads.yaml
    <<: *provider_mid
proxies:
  - { name: Local Node, type: trojan, server: local.example.test, port: 443, password: p }
"#;
        let cleaned = clean_local_import(raw).expect("chained local anchors must clean");
        let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).unwrap();
        assert_no_yaml_merge_keys(&doc);
        let root = doc.as_mapping().unwrap();
        let dns = root
            .get(yaml_key("dns"))
            .and_then(YamlValue::as_mapping)
            .expect("dns mapping");
        assert_eq!(
            dns.get(yaml_key("enable")).and_then(YamlValue::as_bool),
            Some(true)
        );
        assert_eq!(
            dns.get(yaml_key("enhanced-mode"))
                .and_then(YamlValue::as_str),
            Some("fake-ip")
        );
        assert!(
            dns.get(yaml_key("listen")).is_none(),
            "nested merge must not hide dns.listen"
        );
        let fallback = dns
            .get(yaml_key("fallback"))
            .and_then(YamlValue::as_sequence)
            .expect("fallback from chained merge");
        assert_eq!(
            fallback.first().and_then(YamlValue::as_str),
            Some("https://dns.example.test/dns-query")
        );
        let providers = root
            .get(yaml_key("rule-providers"))
            .and_then(YamlValue::as_mapping)
            .expect("rule providers");
        let ads = providers
            .get(yaml_key("ads"))
            .and_then(YamlValue::as_mapping)
            .expect("provider entry must survive");
        assert_eq!(map_str(ads, "type"), Some("http"));
        assert_eq!(
            map_str(ads, "url"),
            Some("https://rules.example.test/ads.yaml")
        );
        assert_eq!(map_str(ads, "behavior"), Some("domain"));
        assert_eq!(
            ads.get(yaml_key("interval")).and_then(YamlValue::as_u64),
            Some(86400)
        );
        assert!(
            ads.get(yaml_key("path")).is_none(),
            "nested merge must not hide unsafe provider path"
        );
        assert!(
            cleaned
                .warnings
                .iter()
                .any(|warning| warning.contains("dns.listen"))
        );
        assert!(
            cleaned
                .warnings
                .iter()
                .any(|warning| warning.contains("provider path"))
        );
    }

    #[test]
    fn yaml_serialized_output_exceeding_limit_is_rejected() {
        let mut raw = String::from(
            "proxies:\n  - name: size\n    type: trojan\n    server: a.example.test\n    port: 443\n    password: p\n    extra: ",
        );
        for _ in 0..24 {
            raw.push('[');
        }
        for index in 0..90_000 {
            if index > 0 {
                raw.push(',');
            }
            raw.push_str("null");
        }
        for _ in 0..24 {
            raw.push(']');
        }
        raw.push('\n');
        assert!(
            raw.len() < SUBSCRIPTION_MAX_BYTES,
            "fixture input must stay within the 4 MiB request limit"
        );
        let expected = weir_text!(
            "清洗后的订阅 YAML 超过 4 MiB 上限；已保留上一份可用配置",
            "Cleaned subscription YAML exceeded the 4 MiB limit; the last-good profile was kept"
        )
        .to_string();
        match clean_subscription(&raw) {
            Ok(outcome) => panic!(
                "serialized output of {} bytes must be rejected before persist",
                outcome.yaml.len()
            ),
            Err(err) => assert_eq!(err, expected),
        }
        assert_eq!(clean_local_import(&raw).unwrap_err(), expected);
    }

    #[test]
    fn yaml_anchor_expansion_bombs_cycles_and_budget_limits_are_rejected() {
        let expected_expansion = weir_text!(
            "订阅 YAML 锚点展开超过安全上限（节点数或展开体积）；已保留上一份可用配置",
            "Subscription YAML anchor expansion exceeded the safety limit (node count or expanded size); the last-good profile was kept"
        )
        .to_string();
        let expected_depth = weir_text!(
            "订阅 YAML 嵌套过深或存在循环引用；已保留上一份可用配置",
            "Subscription YAML nesting is too deep or contains a cyclic reference; the last-good profile was kept"
        )
        .to_string();
        let expected_merge = weir_text!(
            "订阅 YAML 合并键（<<）格式无效；已保留上一份可用配置",
            "Subscription YAML merge key (`<<`) is invalid; the last-good profile was kept"
        )
        .to_string();

        let mut laughs = String::from("a: &a [lol, lol, lol, lol, lol, lol, lol, lol, lol]\n");
        for level in 1..=8u8 {
            let previous = (b'a' + level - 1) as char;
            let current = (b'a' + level) as char;
            laughs.push_str(&format!(
                "{current}: &{current} [*{previous}, *{previous}, *{previous}, *{previous}, *{previous}, *{previous}, *{previous}, *{previous}, *{previous}]\n"
            ));
        }
        laughs.push_str(
            "proxies:\n  - { name: ok, type: trojan, server: a.example.test, port: 443, password: p }\n",
        );
        assert_eq!(clean_subscription(&laughs).unwrap_err(), expected_expansion);

        let cyclic = "loop: &loop [*loop]\nproxies:\n  - { name: ok, type: trojan, server: a.example.test, port: 443, password: p }\n";
        assert_eq!(clean_subscription(cyclic).unwrap_err(), expected_depth);

        let mut volume = String::from("blob: &blob \"");
        volume.push_str(&"x".repeat(1024));
        volume.push_str("\"\nitems:\n");
        for _ in 0..5000 {
            volume.push_str("  - *blob\n");
        }
        volume.push_str(
            "proxies:\n  - { name: ok, type: trojan, server: a.example.test, port: 443, password: p }\n",
        );
        assert_eq!(clean_subscription(&volume).unwrap_err(), expected_expansion);

        let mut nested = String::from("n0: &n0 { value: 1 }\n");
        for level in 1..=36usize {
            nested.push_str(&format!(
                "n{level}: &n{level} {{ child: *n{} }}\n",
                level - 1
            ));
        }
        nested.push_str(
            "proxies:\n  - { name: ok, type: trojan, server: a.example.test, port: 443, password: p }\n",
        );
        assert_eq!(clean_subscription(&nested).unwrap_err(), expected_depth);

        let mut nodes = String::new();
        for index in 0..1500 {
            nodes.push_str(&format!("padding-{index}: value\n"));
        }
        nodes.push_str("n0: &n0 [leaf]\n");
        for level in 1..=18usize {
            let previous = level - 1;
            nodes.push_str(&format!(
                "n{level}: &n{level} [*n{previous}, *n{previous}]\n"
            ));
        }
        nodes.push_str(
            "proxies:\n  - { name: ok, type: trojan, server: a.example.test, port: 443, password: p }\n",
        );
        assert_eq!(clean_subscription(&nodes).unwrap_err(), expected_expansion);

        let bad_merge = "base: &base scalar\nproxies:\n  - <<: *base\n    name: broken\n";
        assert_eq!(clean_subscription(bad_merge).unwrap_err(), expected_merge);
    }

    #[test]
    fn bounded_yaml_parser_enforces_node_byte_and_depth_budgets() {
        let limits = YamlBudgetLimits {
            max_nodes: 4,
            max_bytes: 1024,
            max_depth: 8,
        };
        assert_eq!(
            parse_bounded_yaml_value("a: [1, 2, 3, 4]\n", limits),
            Err(BoundedYamlError::Limit)
        );
        let limits = YamlBudgetLimits {
            max_nodes: 64,
            max_bytes: 3,
            max_depth: 8,
        };
        assert_eq!(
            parse_bounded_yaml_value("a: \"abcdef\"\n", limits),
            Err(BoundedYamlError::Limit)
        );
        let limits = YamlBudgetLimits {
            max_nodes: 64,
            max_bytes: 1024,
            max_depth: 1,
        };
        assert_eq!(
            parse_bounded_yaml_value("a: { b: { c: 1 } }\n", limits),
            Err(BoundedYamlError::Depth)
        );
    }

    #[test]
    fn dirty_corpus_bom_nonstandard_indent_tabs_and_trailing_are_bounded() {
        let tabs = "proxies:\n\t- { name: tab, type: trojan, server: a.example.test, port: 443, password: p }\n";
        assert!(
            clean_subscription(tabs).is_err(),
            "tab-indented YAML must be rejected safely"
        );
        let bom = "\u{feff}proxies:\r\n - { name: \"BOM Node\", type: trojan, server: a.example.test, port: 443, password: p }\r\nproxy-groups:\r\n - name: \"PROXY\"\r\n   type: select\r\n   proxies: [\"BOM Node\"]\r\nrules:\r\n - \"MATCH,PROXY\"\r\n";
        let cleaned = clean_subscription(bom).expect("BOM plus CRLF indentation must clean safely");
        assert!(cleaned.yaml.contains("BOM Node"));
        let trailing = "proxies:\n  - { name: ok, type: trojan, server: a.example.test, port: 443, password: p }\nnot: [valid\n";
        assert!(
            clean_subscription(trailing).is_err(),
            "malformed trailing content must be rejected safely"
        );
    }

    #[test]
    fn dirty_corpus_conflicting_control_fields_are_stripped_or_locked() {
        let raw = r#"mode: rule
mixed-port: 7890
external-controller: 0.0.0.0:9090
secret: "airport-secret"
tun:
  enable: true
  stack: gvisor
dns:
  enable: true
  listen: 0.0.0.0:53
  enhanced-mode: fake-ip
sniffer:
  enable: true
proxies:
  - { name: good, type: trojan, server: a.example.test, port: 443, password: p }
proxy-groups:
  - name: PROXY
    type: select
    proxies: [good]
rules:
  - MATCH,PROXY
"#;
        let cleaned = clean_subscription(raw).expect("remote dirty profile should be sanitized");
        let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).expect("cleaned YAML parses");
        let root = doc.as_mapping().expect("mapping root");
        for key in [
            "tun",
            "dns",
            "sniffer",
            "external-controller",
            "secret",
            "mixed-port",
        ] {
            assert!(
                root.get(yaml_key(key)).is_none(),
                "conflicting remote field `{key}` must be stripped"
            );
        }
        assert!(root.get(yaml_key("proxies")).is_some());
        assert!(
            cleaned
                .warnings
                .iter()
                .any(|warning| warning.contains("external-controller")),
            "stripping must be recorded as a redacted policy warning"
        );
    }

    #[test]
    fn dirty_corpus_large_ruleset_deduplicates_and_drops_invalid_entries() {
        let mut raw = String::from(
            "proxies:\n  - { name: good, type: trojan, server: a.example.test, port: 443, password: p }\nproxy-groups:\n  - name: PROXY\n    type: select\n    proxies: [good]\nrules:\n",
        );
        for index in 0..8_000 {
            raw.push_str(&format!(
                "  - \"DOMAIN-SUFFIX,site{index}.example.test,PROXY\"\n"
            ));
        }
        raw.push_str("  - \"DOMAIN-SUFFIX,site0.example.test,PROXY\"\n");
        raw.push_str("  - \"not-a-rule\"\n");
        raw.push_str("  - 123\n");
        raw.push_str("  - \"DOMAIN,missing-target\"\n");
        raw.push_str("  - \"MATCH,PROXY\"\n");
        let cleaned = clean_subscription(&raw).expect("large wild ruleset must still clean");
        let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).expect("cleaned YAML parses");
        let rules = doc
            .as_mapping()
            .and_then(|root| root.get(yaml_key("rules")))
            .and_then(YamlValue::as_sequence)
            .expect("rules sequence");
        assert_eq!(
            rules.len(),
            8_001,
            "duplicate, non-string and malformed rules must be dropped while valid rules remain"
        );
        assert!(rules.iter().all(YamlValue::is_string));
        assert!(rules.iter().all(|rule| rule.as_str() != Some("not-a-rule")));
        assert!(
            rules
                .iter()
                .all(|rule| rule.as_str() != Some("DOMAIN,missing-target")),
            "rules without a target policy must be dropped"
        );
        let unique: BTreeSet<&str> = rules.iter().filter_map(YamlValue::as_str).collect();
        assert_eq!(
            unique.len(),
            rules.len(),
            "duplicate rules must be deduplicated"
        );
    }

    #[test]
    fn dirty_corpus_dead_providers_are_bounded_and_unsafe_entries_removed() {
        let raw = r#"proxies:
  - { name: good, type: trojan, server: a.example.test, port: 443, password: p }
proxy-groups:
  - name: PROXY
    type: select
    proxies: [good]
rule-providers:
  dead-public:
    type: http
    behavior: domain
    url: https://dead.invalid/rules.yaml
    path: ./ruleset/dead.yaml
  private:
    type: http
    behavior: domain
    url: http://127.0.0.1/rules.yaml
    path: rules/private.yaml
  escape:
    type: http
    behavior: domain
    url: https://rules.example.test/escape.yaml
    path: ../../escape.yaml
proxy-providers:
  dead-sub:
    type: http
    url: https://dead.invalid/sub.yaml
    path: proxies/dead.yaml
  local-file:
    type: file
    url: https://dead.invalid/file.yaml
    path: proxies/file.yaml
rules:
  - MATCH,PROXY
"#;
        let cleaned =
            clean_subscription(raw).expect("dead public providers must not crash cleaning");
        let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).expect("cleaned YAML parses");
        let root = doc.as_mapping().expect("mapping root");
        let rule_providers = root
            .get(yaml_key("rule-providers"))
            .and_then(YamlValue::as_mapping)
            .expect("rule providers");
        assert!(rule_providers.contains_key(yaml_key("dead-public")));
        assert!(!rule_providers.contains_key(yaml_key("private")));
        let escape = rule_providers
            .get(yaml_key("escape"))
            .and_then(YamlValue::as_mapping)
            .expect("public provider with unsafe path is retained after path sanitization");
        assert!(
            escape.get(yaml_key("path")).is_none(),
            "unsafe traversal path must be stripped from the provider entry"
        );
        let proxy_providers = root
            .get(yaml_key("proxy-providers"))
            .and_then(YamlValue::as_mapping)
            .expect("proxy providers");
        assert!(proxy_providers.contains_key(yaml_key("dead-sub")));
        assert!(!proxy_providers.contains_key(yaml_key("local-file")));
    }

    #[test]
    fn dirty_corpus_html_504_and_cloudflare_pages_are_rejected_without_echo() {
        let pages = [
            (
                "html_504",
                "<html><body><h1>504 Gateway Time-out</h1><p>secret-token-504</p></body></html>",
            ),
            (
                "cloudflare",
                "<!DOCTYPE html><html><head><title>Just a moment...</title></head><body>cf-challenge-secret</body></html>",
            ),
        ];
        for (name, body) in pages {
            let err = clean_remote_subscription(body)
                .expect_err("HTML error pages must never be accepted as a subscription");
            assert!(
                err.contains("last-good") || err.contains("上一份"),
                "{name} rejection must mention the preserved last-good profile: {err}"
            );
            assert!(
                !err.contains("<html"),
                "{name} error must not echo raw HTML"
            );
            assert!(
                !err.contains("secret-token-504"),
                "{name} error must not echo body secrets"
            );
            assert!(
                !err.contains("cf-challenge-secret"),
                "{name} error must not echo body secrets"
            );
        }
    }
}
