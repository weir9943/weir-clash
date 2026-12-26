//! Asynchronous, bounded-concurrency delay test scheduler.
//!
//! Supervisor RPC handlers only enqueue work here; probes run on background
//! threads and publish coalesced result batches into the shared snapshot.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use weir_contract::DelayTestSnapshot;

/// Upper bound of in-flight delay probes per batch. Kept below the core's
/// connection/DNS pool burst limit so queued nodes are not timed artificially high.
pub const DELAY_TEST_CONCURRENCY: usize = 6;
/// Per-node probe timeout passed to the core delay endpoint.
pub const DELAY_TEST_NODE_TIMEOUT_MS: u64 = 4_500;
/// Minimum interval between visible result batches.
pub const DELAY_TEST_FLUSH_INTERVAL: Duration = Duration::from_millis(200);

pub type DelayProbe = Arc<dyn Fn(&str) -> Option<u16> + Send + Sync + 'static>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DelayTestCompletion {
    pub generation: u64,
    pub done: u32,
    pub total: u32,
    pub cancelled: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DelayTestStatus {
    pub running: bool,
    pub cancelled: bool,
    pub generation: u64,
    pub total: u32,
    pub done: u32,
    pub batch_seq: u64,
    pub results: BTreeMap<String, Option<u16>>,
}

struct Inner {
    generation: u64,
    running: bool,
    cancelled: bool,
    total: u32,
    done: u32,
    batch_seq: u64,
    pending: BTreeMap<String, Option<u16>>,
    last_batch: BTreeMap<String, Option<u16>>,
    collected: BTreeMap<String, Option<u16>>,
    last_flush: Instant,
    cancel: Arc<AtomicBool>,
}

impl Inner {
    fn new() -> Self {
        Self {
            generation: 0,
            running: false,
            cancelled: false,
            total: 0,
            done: 0,
            batch_seq: 0,
            pending: BTreeMap::new(),
            last_batch: BTreeMap::new(),
            collected: BTreeMap::new(),
            last_flush: Instant::now(),
            cancel: Arc::new(AtomicBool::new(false)),
        }
    }

    fn flush(&mut self) {
        if !self.pending.is_empty() {
            self.last_batch = std::mem::take(&mut self.pending);
            self.batch_seq = self.batch_seq.saturating_add(1);
        }
        self.last_flush = Instant::now();
        if self.done >= self.total {
            self.running = false;
        }
    }
}

struct Shared {
    inner: Mutex<Inner>,
    completion: Mutex<Option<DelayTestCompletion>>,
    idle: Condvar,
    #[cfg(test)]
    discarded: AtomicUsize,
}

/// Cheap, cloneable handle shared between the supervisor and its RPC handlers.
#[derive(Clone)]
pub struct DelayTestRunner {
    shared: Arc<Shared>,
}

impl Default for DelayTestRunner {
    fn default() -> Self {
        Self::new()
    }
}

impl DelayTestRunner {
    pub fn new() -> Self {
        Self {
            shared: Arc::new(Shared {
                inner: Mutex::new(Inner::new()),
                completion: Mutex::new(None),
                idle: Condvar::new(),
                #[cfg(test)]
                discarded: AtomicUsize::new(0),
            }),
        }
    }

    /// Cancels any active generation and starts a new background batch.
    /// Returns the new generation id immediately; this call never waits on probes.
    #[cfg(test)]
    pub fn submit(&self, names: Vec<String>, probe: DelayProbe) -> u64 {
        self.submit_with_concurrency(names, probe, DELAY_TEST_CONCURRENCY)
    }

    /// Same as [`Self::submit`] with an explicit worker bound (from
    /// `settings.json` `speed_test_concurrency`, already range-clamped).
    pub fn submit_with_concurrency(
        &self,
        names: Vec<String>,
        probe: DelayProbe,
        concurrency: usize,
    ) -> u64 {
        let concurrency = concurrency.clamp(1, 64);
        let generation;
        let cancel = Arc::new(AtomicBool::new(false));
        let total = names.len().min(u32::MAX as usize) as u32;
        {
            let mut inner = lock(&self.shared.inner);
            inner.cancel.store(true, Ordering::Release);
            inner.generation = inner.generation.saturating_add(1);
            generation = inner.generation;
            inner.running = total > 0;
            inner.cancelled = false;
            inner.total = total;
            inner.done = 0;
            inner.batch_seq = 0;
            inner.pending.clear();
            inner.last_batch.clear();
            inner.collected.clear();
            inner.last_flush = Instant::now();
            inner.cancel = cancel.clone();
        }
        if total == 0 {
            self.shared.idle.notify_all();
            return generation;
        }

        let names = Arc::new(names);
        let next = Arc::new(AtomicUsize::new(0));
        let workers = concurrency.min(names.len());
        let mut started = 0usize;
        for worker in 0..workers {
            let shared = self.shared.clone();
            let names = names.clone();
            let next = next.clone();
            let probe = probe.clone();
            let cancel = cancel.clone();
            let spawned = std::thread::Builder::new()
                .name(format!("weir-delay-{worker}"))
                .spawn(move || {
                    loop {
                        if cancel.load(Ordering::Acquire) {
                            break;
                        }
                        let index = next.fetch_add(1, Ordering::AcqRel);
                        let Some(name) = names.get(index) else {
                            break;
                        };
                        let result = probe(name);
                        record(&shared, generation, &cancel, name, result);
                    }
                });
            if spawned.is_ok() {
                started += 1;
            }
        }
        if started == 0 {
            let mut inner = lock(&self.shared.inner);
            if inner.generation == generation {
                inner.cancelled = true;
                inner.running = false;
                publish_completion(
                    &self.shared,
                    DelayTestCompletion {
                        generation,
                        done: 0,
                        total,
                        cancelled: true,
                    },
                );
            }
            drop(inner);
            self.shared.idle.notify_all();
        }
        generation
    }

    /// Cancels the active generation. Late probe results are discarded.
    pub fn cancel_active(&self) -> bool {
        let mut inner = lock(&self.shared.inner);
        if !inner.running {
            return false;
        }
        inner.cancel.store(true, Ordering::Release);
        inner.running = false;
        inner.cancelled = true;
        inner.pending.clear();
        let event = DelayTestCompletion {
            generation: inner.generation,
            done: inner.done,
            total: inner.total,
            cancelled: true,
        };
        publish_completion(&self.shared, event);
        drop(inner);
        self.shared.idle.notify_all();
        true
    }

    pub fn snapshot(&self) -> DelayTestSnapshot {
        let inner = lock(&self.shared.inner);
        DelayTestSnapshot {
            running: inner.running,
            cancelled: inner.cancelled,
            generation: inner.generation,
            total: inner.total,
            done: inner.done,
            batch_seq: inner.batch_seq,
            results: inner.last_batch.clone(),
        }
    }

    pub fn status(&self) -> DelayTestStatus {
        let inner = lock(&self.shared.inner);
        DelayTestStatus {
            running: inner.running,
            cancelled: inner.cancelled,
            generation: inner.generation,
            total: inner.total,
            done: inner.done,
            batch_seq: inner.batch_seq,
            results: inner.collected.clone(),
        }
    }

    pub fn take_completion(&self) -> Option<DelayTestCompletion> {
        lock(&self.shared.completion).take()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn publish_completion(shared: &Shared, event: DelayTestCompletion) {
    *lock(&shared.completion) = Some(event);
}

fn record(
    shared: &Shared,
    generation: u64,
    cancel: &Arc<AtomicBool>,
    name: &str,
    result: Option<u16>,
) {
    let completion = {
        let mut inner = lock(&shared.inner);
        if inner.generation != generation || cancel.load(Ordering::Acquire) {
            drop(inner);
            #[cfg(test)]
            {
                shared.discarded.fetch_add(1, Ordering::AcqRel);
                shared.idle.notify_all();
            }
            return;
        }
        inner.pending.insert(name.to_string(), result);
        inner.collected.insert(name.to_string(), result);
        inner.done = inner.done.saturating_add(1).min(inner.total);
        let finished = inner.done >= inner.total;
        if finished || inner.last_flush.elapsed() >= DELAY_TEST_FLUSH_INTERVAL {
            inner.flush();
        }
        finished.then(|| DelayTestCompletion {
            generation,
            done: inner.done,
            total: inner.total,
            cancelled: false,
        })
    };
    if let Some(event) = completion {
        publish_completion(shared, event);
        shared.idle.notify_all();
    }
}

/// Generous client-side wait budget derived from per-node timeouts only.
/// This is intentionally not a whole-batch cutoff: it scales with node count.
pub fn client_deadline(total: u64) -> Duration {
    let workers = DELAY_TEST_CONCURRENCY as u64;
    let waves = total.max(1).div_ceil(workers);
    let per_wave = DELAY_TEST_NODE_TIMEOUT_MS + 1_500;
    Duration::from_millis(waves * per_wave)
        .saturating_add(Duration::from_secs(20))
        .max(Duration::from_secs(30))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    fn signal_counter(counter: &(Mutex<usize>, Condvar)) {
        let (lock, ready) = counter;
        let mut count = lock.lock().unwrap_or_else(|error| error.into_inner());
        *count += 1;
        ready.notify_all();
    }

    fn wait_counter(counter: &(Mutex<usize>, Condvar), expected: usize, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        let (lock, ready) = counter;
        let mut count = lock.lock().unwrap_or_else(|error| error.into_inner());
        while *count < expected {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                panic!(
                    "counter did not reach {expected} before timeout (current {})",
                    *count
                );
            };
            let (next, _) = ready
                .wait_timeout(count, remaining)
                .unwrap_or_else(|error| error.into_inner());
            count = next;
        }
    }

    fn wait_done(runner: &DelayTestRunner, timeout: Duration) -> DelayTestStatus {
        let deadline = Instant::now() + timeout;
        let mut inner = lock(&runner.shared.inner);
        while inner.running {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                panic!("runner did not finish in time");
            };
            let (next, _) = runner
                .shared
                .idle
                .wait_timeout(inner, remaining)
                .unwrap_or_else(|error| error.into_inner());
            inner = next;
        }
        drop(inner);
        runner.status()
    }

    fn wait_discarded(runner: &DelayTestRunner, expected: usize, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        let mut inner = lock(&runner.shared.inner);
        while runner.shared.discarded.load(Ordering::Acquire) < expected {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                panic!(
                    "late results were not discarded in time (discarded {})",
                    runner.shared.discarded.load(Ordering::Acquire)
                );
            };
            let (next, _) = runner
                .shared
                .idle
                .wait_timeout(inner, remaining)
                .unwrap_or_else(|error| error.into_inner());
            inner = next;
        }
    }

    #[test]
    fn submit_300_nodes_is_nonblocking_bounded_and_completes_with_coalesced_batches() {
        let runner = DelayTestRunner::new();
        let active = Arc::new(AtomicUsize::new(0));
        let max_active = Arc::new(AtomicUsize::new(0));
        let calls = Arc::new(AtomicU64::new(0));
        let first_wave = Arc::new((Mutex::new(0usize), Condvar::new()));
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let probe: DelayProbe = {
            let active = active.clone();
            let max_active = max_active.clone();
            let calls = calls.clone();
            let first_wave = first_wave.clone();
            let gate = gate.clone();
            Arc::new(move |name: &str| {
                calls.fetch_add(1, Ordering::Relaxed);
                let now = active.fetch_add(1, Ordering::AcqRel) + 1;
                max_active.fetch_max(now, Ordering::AcqRel);
                signal_counter(&first_wave);
                {
                    let (lock, ready) = &*gate;
                    let mut open = lock.lock().unwrap_or_else(|error| error.into_inner());
                    while !*open {
                        open = ready.wait(open).unwrap_or_else(|error| error.into_inner());
                    }
                }
                active.fetch_sub(1, Ordering::AcqRel);
                let n: u64 = name
                    .rsplit('-')
                    .next()
                    .and_then(|part| part.parse().ok())
                    .unwrap_or(0);
                Some((20 + n % 200) as u16)
            })
        };
        let names: Vec<String> = (0..300).map(|ix| format!("node-{ix:03}")).collect();

        let generation = runner.submit(names, probe);
        assert!(runner.status().running);

        wait_counter(&first_wave, DELAY_TEST_CONCURRENCY, Duration::from_secs(3));

        // Snapshot reads stay consistent while the gated first wave is running.
        let mut reads = 0u32;
        let mut saw_running = false;
        while reads < 60 {
            let snap = runner.snapshot();
            if snap.running && snap.generation == generation {
                saw_running = true;
            }
            reads += 1;
        }
        assert!(saw_running, "snapshot should expose the running batch");

        {
            let (lock, ready) = &*gate;
            let mut open = lock.lock().unwrap_or_else(|error| error.into_inner());
            *open = true;
            ready.notify_all();
        }

        let status = wait_done(&runner, Duration::from_secs(10));
        assert_eq!(status.generation, generation);
        assert_eq!(status.total, 300);
        assert_eq!(status.done, 300);
        assert!(!status.cancelled);
        assert_eq!(status.results.len(), 300);
        assert_eq!(calls.load(Ordering::Relaxed), 300);
        assert_eq!(status.results.get("node-000"), Some(&Some(20)));
        assert_eq!(status.results.get("node-299"), Some(&Some(119)));
        let peak = max_active.load(Ordering::Acquire);
        assert!(
            (2..=DELAY_TEST_CONCURRENCY).contains(&peak),
            "bounded concurrency violated: peak {peak}"
        );
        assert!(
            status.batch_seq > 0 && status.batch_seq <= 300,
            "results must publish at least one batch, batch_seq={}",
            status.batch_seq
        );
        let completion = runner.take_completion().expect("completion event");
        assert_eq!(completion.generation, generation);
        assert_eq!(completion.done, 300);
        assert!(!completion.cancelled);
        assert!(runner.take_completion().is_none());
    }

    #[test]
    fn new_submission_cancels_old_generation_and_discards_late_results() {
        let runner = DelayTestRunner::new();
        let started = Arc::new((Mutex::new(0usize), Condvar::new()));
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let finished = Arc::new((Mutex::new(0usize), Condvar::new()));
        let slow: DelayProbe = {
            let started = started.clone();
            let release = release.clone();
            let finished = finished.clone();
            Arc::new(move |_| {
                signal_counter(&started);
                {
                    let (lock, ready) = &*release;
                    let mut open = lock.lock().unwrap_or_else(|error| error.into_inner());
                    while !*open {
                        open = ready.wait(open).unwrap_or_else(|error| error.into_inner());
                    }
                }
                signal_counter(&finished);
                Some(999)
            })
        };
        let old_names: Vec<String> = (0..200).map(|ix| format!("old-{ix}")).collect();
        let old_gen = runner.submit(old_names, slow);
        wait_counter(&started, DELAY_TEST_CONCURRENCY, Duration::from_secs(3));

        let fast: DelayProbe = Arc::new(|_| Some(15));
        let new_names = vec!["fresh-a".to_string(), "fresh-b".to_string()];
        let new_gen = runner.submit(new_names, fast);
        assert!(new_gen > old_gen);
        assert!(runner.status().running);

        let status = wait_done(&runner, Duration::from_secs(3));
        assert_eq!(status.generation, new_gen);
        assert_eq!(status.done, 2);
        assert_eq!(status.results.len(), 2);
        assert!(status.results.contains_key("fresh-a"));
        assert!(!status.results.contains_key("old-0"));

        {
            let (lock, ready) = &*release;
            let mut open = lock.lock().unwrap_or_else(|error| error.into_inner());
            *open = true;
            ready.notify_all();
        }
        wait_counter(&finished, DELAY_TEST_CONCURRENCY, Duration::from_secs(3));
        wait_discarded(&runner, DELAY_TEST_CONCURRENCY, Duration::from_secs(3));
        let after = runner.status();
        assert_eq!(after.generation, new_gen);
        assert_eq!(after.results.len(), 2);
        assert!(!after.results.contains_key("old-0"));
        let snapshot = runner.snapshot();
        assert_eq!(snapshot.generation, new_gen);
        assert!(!snapshot.running);
        assert!(snapshot.results.contains_key("fresh-b"));
    }

    #[test]
    fn cancel_active_marks_cancelled_and_ignores_late_probe_results() {
        let runner = DelayTestRunner::new();
        let started = Arc::new((Mutex::new(0usize), Condvar::new()));
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let finished = Arc::new((Mutex::new(0usize), Condvar::new()));
        let probe: DelayProbe = {
            let started = started.clone();
            let release = release.clone();
            let finished = finished.clone();
            Arc::new(move |_| {
                signal_counter(&started);
                {
                    let (lock, ready) = &*release;
                    let mut open = lock.lock().unwrap_or_else(|error| error.into_inner());
                    while !*open {
                        open = ready.wait(open).unwrap_or_else(|error| error.into_inner());
                    }
                }
                signal_counter(&finished);
                Some(42)
            })
        };
        let names: Vec<String> = (0..40).map(|ix| format!("slow-{ix}")).collect();
        let generation = runner.submit(names, probe);
        wait_counter(&started, DELAY_TEST_CONCURRENCY, Duration::from_secs(3));
        assert!(runner.cancel_active());
        let status = runner.status();
        assert_eq!(status.generation, generation);
        assert!(!status.running);
        assert!(status.cancelled);
        assert!(!runner.cancel_active());
        let completion = runner.take_completion().expect("cancel completion");
        assert!(completion.cancelled);
        assert_eq!(completion.generation, generation);
        {
            let (lock, ready) = &*release;
            let mut open = lock.lock().unwrap_or_else(|error| error.into_inner());
            *open = true;
            ready.notify_all();
        }
        wait_counter(&finished, DELAY_TEST_CONCURRENCY, Duration::from_secs(3));
        wait_discarded(&runner, DELAY_TEST_CONCURRENCY, Duration::from_secs(3));
        let after = runner.status();
        assert!(after.cancelled);
        assert!(!after.running);
        assert!(
            after.results.len() < 40,
            "late results must not be recorded after cancel"
        );
    }

    #[test]
    fn none_results_are_retained_and_counted() {
        let runner = DelayTestRunner::new();
        let probe: DelayProbe = Arc::new(
            |name: &str| {
                if name.ends_with('0') { None } else { Some(30) }
            },
        );
        let names: Vec<String> = (0..20).map(|ix| format!("n-{ix}")).collect();
        let generation = runner.submit(names, probe);
        let status = wait_done(&runner, Duration::from_secs(2));
        assert_eq!(status.generation, generation);
        assert_eq!(status.done, 20);
        assert_eq!(status.results.len(), 20);
        assert_eq!(status.results.get("n-0"), Some(&None));
        assert_eq!(status.results.get("n-1"), Some(&Some(30)));
        let snap = runner.snapshot();
        assert!(!snap.running);
        assert_eq!(snap.done, 20);
        assert!(!snap.results.is_empty());
    }

    #[test]
    fn client_deadline_scales_with_node_count() {
        let small = client_deadline(1);
        let large = client_deadline(300);
        assert!(small >= Duration::from_secs(30));
        assert!(large > Duration::from_secs(120));
        assert!(client_deadline(500) > large);
    }
}
