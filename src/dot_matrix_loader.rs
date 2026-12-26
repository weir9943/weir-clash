//! 4x4 dot-matrix micro loader for active download and verification states.
//!
//! The loader only schedules timer wakeups while it is active, visible and
//! motion is allowed. Idle, hidden, and reduced-motion states drop the ticker
//! and compute a static frame, so no background frames are requested.

use std::time::{Duration, Instant};

use gpui_kit::component::{ActiveTheme as _, h_flex, v_flex};
use gpui_kit::*;

use crate::theme::palette;

pub(crate) const DOT_MATRIX_CELLS: usize = 16;
pub(crate) const DOT_MATRIX_FRAME_MS: u64 = 100;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum DotMatrixMode {
    #[default]
    DownloadRipple,
    VerifyPulse,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DotMatrixFrame {
    pub(crate) cells: [u8; DOT_MATRIX_CELLS],
}

impl DotMatrixFrame {
    pub(crate) fn level(&self, row: usize, col: usize) -> u8 {
        self.cells[row * 4 + col]
    }
}

pub(crate) fn dot_matrix_frame(mode: DotMatrixMode, phase: u32) -> DotMatrixFrame {
    let mut cells = [0u8; DOT_MATRIX_CELLS];
    for row in 0..4 {
        for col in 0..4 {
            let level = match mode {
                DotMatrixMode::DownloadRipple => {
                    let wave = (phase % 6) as i32;
                    let diagonal = (row + col) as i32;
                    match (diagonal - wave).abs() {
                        0 => 2,
                        1 => 1,
                        _ => 0,
                    }
                }
                DotMatrixMode::VerifyPulse => {
                    let row = row as i32;
                    let col = col as i32;
                    let ring = 1 + ((row * 2).abs_diff(3) + (col * 2).abs_diff(3)) / 2;
                    let target = 1 + (phase % 3);
                    if ring == target {
                        2
                    } else if ring + 1 == target {
                        1
                    } else {
                        0
                    }
                }
            };
            cells[row * 4 + col] = level;
        }
    }
    DotMatrixFrame { cells }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct DotMatrixLoader {
    mode: DotMatrixMode,
    active: bool,
    visible: bool,
    reduce_motion: bool,
    started: Option<Instant>,
}

impl DotMatrixLoader {
    pub(crate) fn new() -> Self {
        Self {
            mode: DotMatrixMode::DownloadRipple,
            active: false,
            visible: true,
            reduce_motion: false,
            started: None,
        }
    }

    pub(crate) fn set_inputs(
        &mut self,
        mode: DotMatrixMode,
        active: bool,
        visible: bool,
        reduce_motion: bool,
    ) -> bool {
        if self.mode == mode
            && self.active == active
            && self.visible == visible
            && self.reduce_motion == reduce_motion
        {
            return false;
        }
        let was_ticking = self.should_tick();
        self.mode = mode;
        self.active = active;
        self.visible = visible;
        self.reduce_motion = reduce_motion;
        if !self.should_tick() {
            self.started = None;
        } else if !was_ticking || self.started.is_none() {
            self.started = Some(Instant::now());
        }
        true
    }

    pub(crate) fn should_tick(&self) -> bool {
        self.active && self.visible && !self.reduce_motion
    }

    pub(crate) fn next_wake(&self, now: Instant) -> Option<Duration> {
        if !self.should_tick() {
            return None;
        }
        let elapsed = self
            .started
            .map(|started| now.saturating_duration_since(started).as_millis() as u64)
            .unwrap_or(0);
        let remaining = (DOT_MATRIX_FRAME_MS - (elapsed % DOT_MATRIX_FRAME_MS)).max(1);
        Some(Duration::from_millis(remaining))
    }

    pub(crate) fn frame_for_elapsed(&self, elapsed_ms: u64) -> DotMatrixFrame {
        let phase = if self.should_tick() {
            (elapsed_ms / DOT_MATRIX_FRAME_MS) as u32
        } else {
            0
        };
        dot_matrix_frame(self.mode, phase)
    }

    pub(crate) fn frame_at(&self, now: Instant) -> DotMatrixFrame {
        let elapsed = self
            .started
            .map(|started| now.saturating_duration_since(started).as_millis() as u64)
            .unwrap_or(0);
        self.frame_for_elapsed(elapsed)
    }
}

pub(crate) struct DotMatrixEntity {
    loader: DotMatrixLoader,
    size: f32,
    ticker: Option<Task<()>>,
}

impl DotMatrixEntity {
    pub(crate) fn new(size: f32) -> Self {
        Self {
            loader: DotMatrixLoader::new(),
            size,
            ticker: None,
        }
    }

    pub(crate) fn set_inputs(
        &mut self,
        mode: DotMatrixMode,
        active: bool,
        visible: bool,
        reduce_motion: bool,
        cx: &mut Context<Self>,
    ) {
        let was_ticking = self.loader.should_tick();
        if !self.loader.set_inputs(mode, active, visible, reduce_motion) {
            return;
        }
        if self.loader.should_tick() {
            if !was_ticking || self.ticker.is_none() {
                self.reschedule(cx);
            }
        } else {
            self.ticker = None;
        }
        cx.notify();
    }

    fn reschedule(&mut self, cx: &mut Context<Self>) {
        self.ticker = None;
        if !self.loader.should_tick() {
            return;
        }
        let task = cx.spawn(async move |this, cx| {
            loop {
                let wake = this
                    .update(cx, |this, _| this.loader.next_wake(Instant::now()))
                    .ok()
                    .flatten();
                let Some(delay) = wake else {
                    break;
                };
                smol::Timer::after(delay).await;
                let keep = this.update(cx, |this, cx| {
                    if !this.loader.should_tick() {
                        return false;
                    }
                    cx.notify();
                    this.loader.next_wake(Instant::now()).is_some()
                });
                if !matches!(keep, Ok(true)) {
                    break;
                }
            }
        });
        self.ticker = Some(task);
    }
}

impl Render for DotMatrixEntity {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let frame = self.loader.frame_at(Instant::now());
        let palette = palette(cx.theme().is_dark());
        let cell = self.size / 4.0;
        let dot = (cell - 1.0).max(2.0);
        v_flex()
            .size(px(self.size))
            .justify_between()
            .children((0..4).map(|row| {
                h_flex()
                    .w_full()
                    .justify_between()
                    .children((0..4).map(|col| {
                        let level = frame.level(row, col);
                        div().size(px(dot)).rounded_full().bg(match level {
                            2 => palette.fg,
                            1 => palette.fg.opacity(0.55),
                            _ => palette.dot_soft,
                        })
                    }))
            }))
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DOT_MATRIX_CELLS, DOT_MATRIX_FRAME_MS, DotMatrixLoader, DotMatrixMode, dot_matrix_frame,
    };
    use std::time::{Duration, Instant};

    #[test]
    fn frames_are_4x4_and_modes_differ() {
        let ripple = dot_matrix_frame(DotMatrixMode::DownloadRipple, 0);
        let pulse = dot_matrix_frame(DotMatrixMode::VerifyPulse, 0);
        assert_eq!(ripple.cells.len(), DOT_MATRIX_CELLS);
        assert_eq!(pulse.cells.len(), DOT_MATRIX_CELLS);
        assert_ne!(ripple, pulse);
        assert_ne!(dot_matrix_frame(DotMatrixMode::DownloadRipple, 1), ripple);
        assert_ne!(dot_matrix_frame(DotMatrixMode::VerifyPulse, 1), pulse);
    }

    #[test]
    fn idle_reduced_motion_and_hidden_states_drop_all_wakeups() {
        let mut loader = DotMatrixLoader::new();
        assert!(loader.set_inputs(DotMatrixMode::DownloadRipple, true, true, false));
        let now = Instant::now();
        assert_eq!(
            loader.next_wake(now),
            Some(Duration::from_millis(DOT_MATRIX_FRAME_MS))
        );

        assert!(loader.set_inputs(DotMatrixMode::DownloadRipple, false, true, false));
        assert!(!loader.should_tick());
        assert!(loader.next_wake(now).is_none());

        assert!(loader.set_inputs(DotMatrixMode::DownloadRipple, true, false, false));
        assert!(loader.next_wake(now).is_none());

        assert!(loader.set_inputs(DotMatrixMode::DownloadRipple, true, true, true));
        assert!(!loader.should_tick());
        assert!(loader.next_wake(now).is_none());
        assert_eq!(
            loader.frame_for_elapsed(DOT_MATRIX_FRAME_MS * 5),
            dot_matrix_frame(DotMatrixMode::DownloadRipple, 0)
        );
    }
}
