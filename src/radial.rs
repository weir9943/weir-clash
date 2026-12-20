//! Isolated window-clock entity for the concentric radial dot matrix.
//!
//! The shell owns no animation timer: this child entity schedules its own
//! real-time phase ticks and short transition frames, so only its canvas is
//! re-rendered without rebuilding cards, labels or navigation.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use gpui_kit::component::ActiveTheme as _;
use gpui_kit::*;

use crate::theme::palette;
use crate::widgets::{
    RADIAL_PULSE_MS, RadialBaseState, RadialEdge, RadialPulse, RadialPulseKind, RadialVisual,
    radial_canvas, radial_phase5, radial_step_key, radial_step_period_ms,
};

pub(crate) const RADIAL_EDGE_MS: u64 = 110;
const RADIAL_FRAME_MS: u64 = 16;

static RENDER_COUNT: AtomicU64 = AtomicU64::new(0);
static TICKER_SPAWNS: AtomicU64 = AtomicU64::new(0);
static EDGE_STARTS: AtomicU64 = AtomicU64::new(0);
static PULSE_STARTS: AtomicU64 = AtomicU64::new(0);

pub(crate) fn render_count() -> u64 {
    RENDER_COUNT.load(Ordering::Relaxed)
}

pub(crate) fn debug_counters() -> (u64, u64, u64) {
    (
        TICKER_SPAWNS.load(Ordering::Relaxed),
        EDGE_STARTS.load(Ordering::Relaxed),
        PULSE_STARTS.load(Ordering::Relaxed),
    )
}

#[derive(Clone, Copy, Debug, Default)]
struct RadialClock {
    started: Option<Instant>,
    accumulated_ms: u64,
}

impl RadialClock {
    fn start(&mut self, now: Instant) {
        if self.started.is_none() {
            self.started = Some(now);
        }
    }

    fn pause(&mut self, now: Instant) {
        if let Some(started) = self.started.take() {
            self.accumulated_ms = self
                .accumulated_ms
                .saturating_add(now.saturating_duration_since(started).as_millis() as u64);
        }
    }

    fn elapsed_ms(&self, now: Instant) -> u64 {
        let running = self
            .started
            .map(|started| now.saturating_duration_since(started).as_millis() as u64)
            .unwrap_or(0);
        self.accumulated_ms.saturating_add(running)
    }
}

#[derive(Clone, Copy)]
struct EdgeState {
    from_base: RadialBaseState,
    from_phase: u32,
    started: Instant,
}

#[derive(Clone, Copy)]
struct PulseState {
    kind: RadialPulseKind,
    started: Instant,
}

pub(crate) struct RadialEntity {
    base: RadialBaseState,
    testing_progress: Option<f32>,
    reduce_motion: bool,
    paused: bool,
    active: bool,
    clock: RadialClock,
    shown_base: RadialBaseState,
    shown_phase: u32,
    edge: Option<EdgeState>,
    pulse: Option<PulseState>,
    ticker: Option<Task<()>>,
}

impl RadialEntity {
    pub(crate) fn new() -> Self {
        Self {
            base: RadialBaseState::PausedOrOffline,
            testing_progress: None,
            reduce_motion: false,
            paused: false,
            active: false,
            clock: RadialClock::default(),
            shown_base: RadialBaseState::PausedOrOffline,
            shown_phase: 0,
            edge: None,
            pulse: None,
            ticker: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn set_inputs(
        &mut self,
        base: RadialBaseState,
        testing_progress: Option<f32>,
        reduce_motion: bool,
        paused: bool,
        active: bool,
        cx: &mut Context<Self>,
    ) {
        let testing_progress = testing_progress.map(|value| value.clamp(0.0, 1.0));
        if self.base == base
            && self.testing_progress == testing_progress
            && self.reduce_motion == reduce_motion
            && self.paused == paused
            && self.active == active
        {
            return;
        }
        let now = Instant::now();
        if active && !paused {
            self.clock.start(now);
        } else {
            self.clock.pause(now);
        }
        self.base = base;
        self.testing_progress = testing_progress;
        self.reduce_motion = reduce_motion;
        self.paused = paused;
        self.active = active;
        if reduce_motion || paused || !active {
            self.edge = None;
            self.pulse = None;
            self.ticker = None;
            if reduce_motion {
                self.shown_base = base;
                self.shown_phase = radial_phase5(self.clock.elapsed_ms(now));
            }
            cx.notify();
            return;
        }
        self.update_derived(now);
        self.reschedule(cx);
        cx.notify();
    }

    pub(crate) fn trigger_pulse(&mut self, kind: RadialPulseKind, cx: &mut Context<Self>) {
        if self.reduce_motion || self.paused || !self.active {
            return;
        }
        PULSE_STARTS.fetch_add(1, Ordering::Relaxed);
        self.pulse = Some(PulseState {
            kind,
            started: Instant::now(),
        });
        self.reschedule(cx);
        cx.notify();
    }

    fn edge_allowed(&self, from: RadialBaseState, to: RadialBaseState) -> bool {
        !self.reduce_motion
            && !self.paused
            && self.active
            && self.testing_progress.is_none()
            && from != RadialBaseState::ConfigRejected
            && to != RadialBaseState::ConfigRejected
    }

    fn update_derived(&mut self, now: Instant) {
        if self.reduce_motion || self.paused || !self.active {
            if self.reduce_motion {
                self.shown_base = self.base;
                self.shown_phase = radial_phase5(self.clock.elapsed_ms(now));
                self.edge = None;
                self.pulse = None;
            }
            return;
        }
        let elapsed = self.clock.elapsed_ms(now);
        let phase = radial_phase5(elapsed);
        let base = self.base;
        let changed = self.shown_base != base
            || radial_step_key(self.shown_base, self.shown_phase) != radial_step_key(base, phase);
        if changed {
            let base_changed = self.shown_base != base;
            // Phase steps stay crisp 5 Hz / 2.5 Hz binary frames. Only a state
            // change (ready <-> takeover <-> paused) eases briefly, and a pulse
            // overlay always animates on real elapsed time before settling.
            if base_changed && self.edge_allowed(self.shown_base, base) {
                EDGE_STARTS.fetch_add(1, Ordering::Relaxed);
                self.edge = Some(EdgeState {
                    from_base: self.shown_base,
                    from_phase: self.shown_phase,
                    started: now,
                });
            } else {
                self.edge = None;
            }
            self.shown_base = base;
            self.shown_phase = phase;
        }
        if self.edge.as_ref().is_some_and(|edge| {
            now.saturating_duration_since(edge.started) >= Duration::from_millis(RADIAL_EDGE_MS)
        }) {
            self.edge = None;
        }
        if self.pulse.as_ref().is_some_and(|pulse| {
            now.saturating_duration_since(pulse.started) >= Duration::from_millis(RADIAL_PULSE_MS)
        }) {
            self.pulse = None;
        }
    }

    fn needs_phase_ticks(&self) -> bool {
        !matches!(self.base, RadialBaseState::PausedOrOffline) && self.testing_progress.is_none()
    }

    fn next_wake(&self, now: Instant) -> Option<Duration> {
        if !self.active || self.paused || self.reduce_motion {
            return None;
        }
        let mut delay_ms: Option<u64> = None;
        let edge_active = self.edge.as_ref().is_some_and(|edge| {
            now.saturating_duration_since(edge.started) < Duration::from_millis(RADIAL_EDGE_MS)
        });
        let pulse_active = self.pulse.as_ref().is_some_and(|pulse| {
            now.saturating_duration_since(pulse.started) < Duration::from_millis(RADIAL_PULSE_MS)
        });
        if edge_active || pulse_active {
            delay_ms = Some(RADIAL_FRAME_MS);
        }
        if self.needs_phase_ticks() {
            let elapsed = self.clock.elapsed_ms(now);
            let period = radial_step_period_ms(self.base);
            let remaining = (period - (elapsed % period)).max(1);
            delay_ms = Some(delay_ms.map_or(remaining, |delay| delay.min(remaining)));
        }
        delay_ms.map(Duration::from_millis)
    }

    fn reschedule(&mut self, cx: &mut Context<Self>) {
        self.ticker = None;
        if self.next_wake(Instant::now()).is_none() {
            return;
        }
        TICKER_SPAWNS.fetch_add(1, Ordering::Relaxed);
        let task = cx.spawn(async move |this, cx| {
            while let Some(delay) = this
                .update(cx, |this, _| this.next_wake(Instant::now()))
                .ok()
                .flatten()
            {
                smol::Timer::after(delay).await;
                let keep_going = this.update(cx, |this, cx| {
                    let now = Instant::now();
                    this.update_derived(now);
                    cx.notify();
                    this.next_wake(now).is_some()
                });
                if !matches!(keep_going, Ok(true)) {
                    break;
                }
            }
        });
        self.ticker = Some(task);
    }

    fn edge_view(&self, now: Instant) -> Option<RadialEdge> {
        if self.reduce_motion || self.paused || !self.active {
            return None;
        }
        let edge = self.edge?;
        let span = Duration::from_millis(RADIAL_EDGE_MS);
        let elapsed = now.saturating_duration_since(edge.started);
        if elapsed >= span {
            return None;
        }
        Some(RadialEdge {
            from_base: edge.from_base,
            from_phase: edge.from_phase,
            progress: elapsed.as_secs_f32() / span.as_secs_f32(),
        })
    }

    fn pulse_view(&self, now: Instant) -> Option<RadialPulse> {
        if self.reduce_motion || self.paused || !self.active {
            return None;
        }
        let pulse = self.pulse?;
        let elapsed_ms = now
            .saturating_duration_since(pulse.started)
            .as_millis()
            .min(u32::MAX as u128) as u32;
        (elapsed_ms < RADIAL_PULSE_MS as u32).then_some(RadialPulse {
            kind: pulse.kind,
            elapsed_ms,
        })
    }

    fn visual(&self, now: Instant) -> RadialVisual {
        RadialVisual {
            base: self.shown_base,
            phase: self.shown_phase,
            testing_progress: self.testing_progress,
            pulse: self.pulse_view(now),
            reduce_motion: self.reduce_motion || self.paused,
        }
    }
}

impl Render for RadialEntity {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        RENDER_COUNT.fetch_add(1, Ordering::Relaxed);
        let now = Instant::now();
        self.update_derived(now);
        let visual = self.visual(now);
        let edge = self.edge_view(now);
        let palette = palette(cx.theme().is_dark());
        radial_canvas(visual, edge, palette)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        EdgeState, PulseState, RADIAL_EDGE_MS, RADIAL_FRAME_MS, RadialClock, RadialEntity,
    };
    use crate::widgets::{
        RADIAL_PULSE_MS, RadialBaseState, RadialPulseKind, radial_phase5, radial_step_key,
        radial_step_period_ms,
    };
    use std::time::{Duration, Instant};

    fn animated_entity(base: RadialBaseState, t0: Instant) -> RadialEntity {
        let mut entity = RadialEntity::new();
        entity.base = base;
        entity.active = true;
        entity.shown_base = base;
        entity.shown_phase = 0;
        entity.clock = RadialClock {
            started: Some(t0),
            accumulated_ms: 0,
        };
        entity.update_derived(t0);
        entity
    }

    #[test]
    fn delta_time_is_consistent_across_display_rates() {
        let t0 = Instant::now();
        let end = t0 + Duration::from_millis(1_130);
        for base in [RadialBaseState::TakeoverActive, RadialBaseState::CoreReady] {
            let mut results = Vec::new();
            let mut end_ms = 0u64;
            for hz in [60u64, 120, 144] {
                let mut entity = animated_entity(base, t0);
                let step_ms = 1000 / hz;
                let mut t = 0u64;
                while t <= 1_130 {
                    entity.update_derived(t0 + Duration::from_millis(t));
                    t += step_ms.max(1);
                }
                entity.update_derived(end);
                end_ms = entity.clock.elapsed_ms(end);
                results.push((
                    entity.shown_phase,
                    radial_step_key(entity.shown_base, entity.shown_phase),
                ));
            }
            assert!(end_ms >= 1_100, "elapsed clock drifted: {end_ms}");
            assert_eq!(results[0], results[1], "60 vs 120 Hz diverged for {base:?}");
            assert_eq!(
                results[1], results[2],
                "120 vs 144 Hz diverged for {base:?}"
            );
            assert_eq!(
                results[0].1,
                radial_step_key(base, radial_phase5(end_ms)),
                "visual step key must match wall-clock time for {base:?}"
            );
        }
        assert_eq!(radial_step_period_ms(RadialBaseState::TakeoverActive), 200);
        assert_eq!(radial_step_period_ms(RadialBaseState::CoreReady), 400);
        assert_eq!(radial_phase5(1_000), 5);
        assert_eq!(radial_step_key(RadialBaseState::TakeoverActive, 5), 5);
        assert_eq!(radial_step_key(RadialBaseState::CoreReady, 5), 2);
    }

    #[test]
    fn phase_steps_keep_discrete_boundary_wakeups_without_frame_bursts() {
        let t0 = Instant::now();
        let mut entity = animated_entity(RadialBaseState::TakeoverActive, t0);
        assert_eq!(entity.shown_phase, 0);
        assert_eq!(
            entity.next_wake(t0),
            Some(Duration::from_millis(200)),
            "idle phase tick waits for the next 5 Hz boundary"
        );

        let boundary = t0 + Duration::from_millis(200);
        entity.update_derived(boundary);
        assert_eq!(entity.shown_phase, 1);
        assert!(
            entity.edge.is_none(),
            "phase steps remain crisp binary frames without 60 fps bursts"
        );
        assert!(entity.edge_view(boundary).is_none());
        assert_eq!(
            entity.next_wake(boundary),
            Some(Duration::from_millis(200)),
            "next wakeup is the following phase boundary"
        );
        entity.update_derived(t0 + Duration::from_millis(400));
        assert_eq!(entity.shown_phase, 2);
        assert!(entity.edge.is_none());
    }

    #[test]
    fn base_state_change_eases_briefly_then_stops_all_frames() {
        let t0 = Instant::now();
        let mut entity = animated_entity(RadialBaseState::TakeoverActive, t0);
        entity.update_derived(t0 + Duration::from_millis(200));
        let switched = t0 + Duration::from_millis(250);
        entity.base = RadialBaseState::PausedOrOffline;
        entity.update_derived(switched);
        let edge = entity.edge.expect("state change starts a short edge blend");
        assert_eq!(edge.from_base, RadialBaseState::TakeoverActive);
        assert_eq!(edge.from_phase, 1);
        let view = entity.edge_view(switched).expect("edge view at start");
        assert_eq!(view.progress, 0.0);
        assert_eq!(
            entity.next_wake(switched),
            Some(Duration::from_millis(RADIAL_FRAME_MS)),
            "state-change easing raises frames briefly"
        );

        let mid = switched + Duration::from_millis(RADIAL_EDGE_MS / 2);
        entity.update_derived(mid);
        let mid_view = entity.edge_view(mid).expect("edge view mid-way");
        assert!((mid_view.progress - 0.5).abs() < 0.05);

        let settled = switched + Duration::from_millis(RADIAL_EDGE_MS);
        entity.update_derived(settled);
        assert!(entity.edge.is_none(), "edge settles onto the binary frame");
        assert!(entity.edge_view(settled).is_none());
        assert!(
            entity.next_wake(settled).is_none(),
            "after settling into paused/offline, zero frames are scheduled"
        );

        let resumed = t0 + Duration::from_millis(700);
        entity.base = RadialBaseState::CoreReady;
        entity.update_derived(resumed);
        let edge = entity.edge.expect("resume starts a short edge blend");
        assert_eq!(edge.from_base, RadialBaseState::PausedOrOffline);
        assert_eq!(
            entity.next_wake(resumed),
            Some(Duration::from_millis(RADIAL_FRAME_MS))
        );
        entity.update_derived(resumed + Duration::from_millis(RADIAL_EDGE_MS));
        assert!(entity.edge.is_none());
        let next = entity.next_wake(resumed + Duration::from_millis(RADIAL_EDGE_MS));
        assert!(
            next.is_some_and(|delay| delay > Duration::from_millis(RADIAL_FRAME_MS)),
            "frames stop after the resume edge settles: {next:?}"
        );
    }

    #[test]
    fn core_ready_keeps_half_rate_with_the_same_clock() {
        let t0 = Instant::now();
        let mut entity = animated_entity(RadialBaseState::CoreReady, t0);
        entity.update_derived(t0 + Duration::from_millis(200));
        assert_eq!(
            radial_step_key(entity.shown_base, entity.shown_phase),
            0,
            "CoreReady holds its frame for the full 400 ms step"
        );
        assert!(entity.edge.is_none());
        assert_eq!(
            entity.next_wake(t0 + Duration::from_millis(200)),
            Some(Duration::from_millis(200)),
            "no frame is scheduled before the 400 ms CoreReady step"
        );
        entity.update_derived(t0 + Duration::from_millis(400));
        assert_eq!(radial_step_key(entity.shown_base, entity.shown_phase), 1);
        assert!(
            entity.edge.is_none(),
            "CoreReady phase steps stay crisp binary frames"
        );
        assert_eq!(
            entity.next_wake(t0 + Duration::from_millis(400)),
            Some(Duration::from_millis(400))
        );
    }

    #[test]
    fn reduce_motion_disables_edges_pulses_and_all_wakeups() {
        let t0 = Instant::now();
        let mut entity = animated_entity(RadialBaseState::TakeoverActive, t0);
        entity.reduce_motion = true;
        entity.pulse = Some(PulseState {
            kind: RadialPulseKind::Sonar,
            started: t0,
        });
        entity.edge = Some(EdgeState {
            from_base: RadialBaseState::TakeoverActive,
            from_phase: 0,
            started: t0,
        });
        let now = t0 + Duration::from_millis(250);
        entity.update_derived(now);
        assert_eq!(entity.visual(now).motion_phase(), 0);
        assert!(entity.visual(now).effective_pulse().is_none());
        assert!(entity.pulse_view(now).is_none());
        assert!(entity.edge_view(now).is_none());
        assert!(entity.edge.is_none());
        assert!(entity.pulse.is_none());
        assert!(
            entity.next_wake(now).is_none(),
            "reduced motion schedules zero animation wakeups"
        );
    }

    #[test]
    fn pause_stops_the_clock_and_all_wakeups_until_resume() {
        let t0 = Instant::now();
        let mut entity = animated_entity(RadialBaseState::TakeoverActive, t0);
        entity.clock.pause(t0 + Duration::from_millis(150));
        entity.paused = true;
        let frozen = t0 + Duration::from_secs(5);
        assert_eq!(entity.clock.elapsed_ms(frozen), 150);
        assert!(entity.next_wake(frozen).is_none());
        entity.paused = false;
        entity.clock.start(frozen);
        assert_eq!(
            entity.clock.elapsed_ms(frozen + Duration::from_millis(50)),
            200
        );
        assert_eq!(
            entity.next_wake(frozen + Duration::from_millis(1)),
            Some(Duration::from_millis(49))
        );
    }

    #[test]
    fn pulse_progress_tracks_real_elapsed_time_and_expires() {
        let t0 = Instant::now();
        let mut entity = animated_entity(RadialBaseState::TakeoverActive, t0);
        entity.pulse = Some(PulseState {
            kind: RadialPulseKind::Sonar,
            started: t0,
        });
        assert_eq!(
            entity.next_wake(t0),
            Some(Duration::from_millis(RADIAL_FRAME_MS))
        );
        let mid = t0 + Duration::from_millis(300);
        let pulse = entity.pulse_view(mid).expect("pulse mid-flight");
        assert_eq!(pulse.kind, RadialPulseKind::Sonar);
        assert_eq!(pulse.elapsed_ms, 300);
        let end = t0 + Duration::from_millis(RADIAL_PULSE_MS);
        entity.update_derived(end);
        assert!(entity.pulse.is_none());
        assert!(entity.pulse_view(end).is_none());
        assert!(entity.edge.is_none());
        assert_eq!(
            entity.next_wake(end),
            Some(Duration::from_millis(200)),
            "after a pulse the entity drops back to discrete phase wakeups"
        );
    }
}
