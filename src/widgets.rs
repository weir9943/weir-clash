use std::f32::consts::TAU;

use gpui_kit::component::{Icon, IconName, badge::Badge, h_flex, tooltip::Tooltip};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::theme::{MONO_FAMILY, Palette, SANS_FAMILY};

/// Native GPUI tooltip builder shared by clickable overview regions.
pub fn tip(text: impl Into<SharedString>) -> impl Fn(&mut Window, &mut App) -> AnyView {
    let text: SharedString = text.into();
    move |window, cx| Tooltip::new(text.clone()).build(window, cx)
}

/// Modern sans-serif heading for Chinese page titles.
pub fn sans_title(text: impl Into<SharedString>, size: f32, color: Hsla) -> Div {
    div()
        .font_family(SANS_FAMILY)
        .text_size(px(size))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(color)
        .child(text.into())
}

pub fn caps_label(text: impl Into<SharedString>, p: Palette) -> Div {
    div()
        .text_size(px(11.))
        .font_weight(FontWeight::MEDIUM)
        .text_color(p.muted)
        .child(text.into())
}

/// Localized latency text shared by overview, node list and detail sheet.
pub fn latency_text(latency: Option<u16>, tested: bool) -> String {
    if !tested {
        weir_contract::weir_text!("未测试", "Untested").to_string()
    } else if let Some(ms) = latency {
        format!("{ms} ms")
    } else {
        weir_contract::weir_text!("超时", "Timeout").to_string()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LatencyTier {
    Untested,
    Good,
    Elevated,
    Bad,
}

/// Three calibrated thresholds shared by the node list and node details:
/// `< 200 ms` good, `200..=600 ms` elevated but usable (never red), and
/// `> 600 ms` or timeout/error bad.
pub fn latency_tier(latency: Option<u16>, tested: bool) -> LatencyTier {
    if !tested {
        return LatencyTier::Untested;
    }
    match latency {
        None => LatencyTier::Bad,
        Some(ms) if ms < 200 => LatencyTier::Good,
        Some(ms) if ms <= 600 => LatencyTier::Elevated,
        Some(_) => LatencyTier::Bad,
    }
}

pub fn latency_color(latency: Option<u16>, tested: bool, p: Palette) -> Hsla {
    match latency_tier(latency, tested) {
        LatencyTier::Untested => p.faint,
        LatencyTier::Good => p.green,
        LatencyTier::Elevated => p.amber,
        LatencyTier::Bad => p.red,
    }
}

pub fn flat_card(p: Palette) -> Div {
    div()
        .bg(p.surface)
        .border_1()
        .border_color(p.border)
        .rounded(px(16.))
}

pub fn status_dot(color: Hsla, size: f32) -> impl IntoElement {
    Badge::new().dot().color(color).child(div().size(px(size)))
}

/// Presentation label for a node region; the machine-facing region code stays
/// `OTHER` (CLI/MCP contract), while the localized UI shows `Other`.
pub fn region_display(region: &str) -> &str {
    if region.eq_ignore_ascii_case(weir_contract::OTHER_REGION) {
        weir_contract::weir_text!("其他", "Other")
    } else {
        region
    }
}

pub fn region_badge(region: &str, active: bool, p: Palette) -> Div {
    div()
        .flex_shrink_0()
        .h(px(22.))
        .px(px(7.))
        .flex()
        .items_center()
        .justify_center()
        .rounded(px(6.))
        .border_1()
        .border_color(if active { p.fg } else { p.border })
        .bg(if active { p.fg } else { p.bg })
        .text_color(if active { p.bg } else { p.fg })
        .font_family(MONO_FAMILY)
        .text_size(px(10.5))
        .font_weight(FontWeight::MEDIUM)
        .child(region_display(region).to_string())
}

pub fn search_input(
    state: &Entity<gpui_kit::component::input::InputState>,
    p: Palette,
) -> gpui_kit::component::input::Input {
    use gpui_kit::component::Sizable as _;
    gpui_kit::component::input::Input::new(state)
        .with_size(gpui_kit::component::Size::Small)
        .h(px(30.))
        .rounded(px(8.))
        .px(px(9.))
        .prefix(Icon::new(IconName::Search).text_color(p.muted))
        .cleanable(true)
}

pub fn segmented_control<T>(
    id_prefix: &'static str,
    options: Vec<(&'static str, T)>,
    selected: T,
    p: Palette,
    on_select: impl Fn(T, &mut Window, &mut App) + Clone + 'static,
) -> impl IntoElement
where
    T: Copy + PartialEq + 'static,
{
    h_flex()
        .h(px(28.))
        .p(px(2.))
        .gap(px(2.))
        .items_center()
        .rounded_full()
        .bg(p.selected)
        .children(
            options
                .into_iter()
                .enumerate()
                .map(move |(i, (label, value))| {
                    let is_selected = value == selected;
                    let on_select = on_select.clone();
                    div()
                        .id((id_prefix, i))
                        .role(Role::Button)
                        .aria_label(label)
                        .cursor_pointer()
                        .h_full()
                        .px(px(12.))
                        .flex()
                        .items_center()
                        .justify_center()
                        .rounded_full()
                        .text_size(px(11.))
                        .font_weight(if is_selected {
                            FontWeight::MEDIUM
                        } else {
                            FontWeight::NORMAL
                        })
                        .when(is_selected, |this| this.bg(p.fg).text_color(p.bg))
                        .when(!is_selected, |this| {
                            this.text_color(p.muted)
                                .hover(move |style| style.bg(p.bg).text_color(p.fg))
                        })
                        .active(|style| style.opacity(0.82))
                        .on_click(move |_, window, cx| on_select(value, window, cx))
                        .child(label)
                }),
        )
}

const RING_DOTS: [(f32, f32); 7] = [
    (0.34, 0.0118),
    (0.43, 0.0114),
    (0.52, 0.0110),
    (0.61, 0.0106),
    (0.70, 0.0102),
    (0.79, 0.0099),
    (0.88, 0.0096),
];

pub const RADIAL_PULSE_MS: u64 = 600;
const RADIAL_MAX_FRACTION: f32 = 0.47;
const LATTICE_STEP: f32 = 0.052;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RadialBaseState {
    PausedOrOffline,
    CoreReady,
    TakeoverActive,
    ConfigRejected,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RadialPulseKind {
    Sonar,
    SonarSettle,
    ModeRule,
    ModeGlobal,
    ModeDirect,
    NodeSwitch,
    TakeoverOn,
    TakeoverOff,
    Recover,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RadialPulse {
    pub kind: RadialPulseKind,
    pub elapsed_ms: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct RadialVisual {
    pub base: RadialBaseState,
    pub phase: u32,
    pub testing_progress: Option<f32>,
    pub pulse: Option<RadialPulse>,
    pub reduce_motion: bool,
}

impl RadialVisual {
    pub fn effective_pulse(&self) -> Option<RadialPulse> {
        if self.reduce_motion {
            return None;
        }
        let pulse = self.pulse?;
        (pulse.elapsed_ms < RADIAL_PULSE_MS as u32).then_some(pulse)
    }

    pub fn motion_phase(&self) -> u32 {
        if self.reduce_motion { 0 } else { self.phase }
    }
}

pub fn radial_base_state(
    core_ready: bool,
    takeover_active: bool,
    config_rejected: bool,
) -> RadialBaseState {
    if config_rejected {
        RadialBaseState::ConfigRejected
    } else if takeover_active {
        RadialBaseState::TakeoverActive
    } else if core_ready {
        RadialBaseState::CoreReady
    } else {
        RadialBaseState::PausedOrOffline
    }
}

/// The only bespoke visual: the original concentric radial dot matrix restored
/// verbatim — seven fixed rings with asymmetric arcs, sparse singles, and pure
/// ink / soft-gray contrast. The phase advances one discrete step per 5 Hz tick
/// while working; throughput and latency never feed the motif. Transient pulses
/// are overlay-only, and reduced motion renders the four static states.
/// Short cross-fade descriptor for a phase/base step. At rest the canvas
/// remains the original binary fg/soft-gray pattern.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct RadialEdge {
    pub from_base: RadialBaseState,
    pub from_phase: u32,
    pub progress: f32,
}

fn base_selection(base: RadialBaseState, ring_ix: usize, i: usize, n: usize, phase: u32) -> bool {
    match base {
        RadialBaseState::TakeoverActive => {
            first_version_dot_active(ring_ix, i, n, radial_step(phase, false))
        }
        RadialBaseState::CoreReady => ready_dot_active(ring_ix, i, n, radial_step(phase, true)),
        _ => false,
    }
}

/// Fill the parent-sized ring slot. The entity decides when to redraw; the
/// paint routine only receives the current frame model.
pub(crate) fn radial_canvas(
    visual: RadialVisual,
    edge: Option<RadialEdge>,
    p: Palette,
) -> impl IntoElement {
    gpui::canvas(
        |_, _, _| {},
        move |bounds, _, window, _| paint_radial(visual, bounds, window, p, edge),
    )
    .size_full()
}

pub(crate) fn radial_step_period_ms(base: RadialBaseState) -> u64 {
    match base {
        RadialBaseState::CoreReady => 400,
        _ => 200,
    }
}

pub(crate) fn radial_phase5(elapsed_ms: u64) -> u32 {
    ((elapsed_ms / 200) % 360) as u32
}

pub(crate) fn radial_step_key(base: RadialBaseState, phase: u32) -> u32 {
    match base {
        RadialBaseState::CoreReady => radial_step(phase, true) as u32,
        RadialBaseState::TakeoverActive | RadialBaseState::ConfigRejected => {
            radial_step(phase, false) as u32
        }
        RadialBaseState::PausedOrOffline => 0,
    }
}

fn smoothstep(value: f32) -> f32 {
    let x = value.clamp(0.0, 1.0);
    x * x * (3.0 - 2.0 * x)
}

fn ease_in_out(value: f32) -> f32 {
    let x = value.clamp(0.0, 1.0);
    if x < 0.5 {
        4.0 * x * x * x
    } else {
        1.0 - (-2.0 * x + 2.0).powi(3) / 2.0
    }
}

fn ease_out_cubic(value: f32) -> f32 {
    let x = value.clamp(0.0, 1.0);
    1.0 - (1.0 - x).powi(3)
}

fn wrap_pi(radians: f32) -> f32 {
    let wrapped = (radians + std::f32::consts::PI).rem_euclid(TAU) - std::f32::consts::PI;
    if wrapped <= -std::f32::consts::PI {
        wrapped + TAU
    } else {
        wrapped
    }
}

fn radial_t(ring_frac: f32) -> f32 {
    ((ring_frac - RING_DOTS[0].0) / (RING_DOTS[6].0 - RING_DOTS[0].0)).clamp(0.0, 1.0)
}

fn ring_dot_count(ring_frac: f32) -> usize {
    ((TAU * RADIAL_MAX_FRACTION * ring_frac) / LATTICE_STEP)
        .round()
        .max(8.0) as usize
}

fn lattice_theta(n: usize, index: usize) -> f32 {
    TAU * index as f32 / n as f32 - std::f32::consts::FRAC_PI_2
}

fn in_arc(i: usize, n: usize, shift: usize, span_fraction: f32) -> bool {
    let span = ((n as f32 * span_fraction).round() as usize).clamp(1, n);
    let relative = (i + n - shift % n) % n;
    relative < span
}

/// The first-version pattern, preserved exactly: one discrete step per working
/// tick, with a clockwise outer arc, counter-clockwise middle arc, and sparse
/// isolated rim dots. No symmetry is inferred from throughput.
fn first_version_dot_active(ring_ix: usize, i: usize, n: usize, step: usize) -> bool {
    let cw = |mult: usize| step.wrapping_mul(mult) % n;
    let ccw = |mult: usize| (n - (step.wrapping_mul(mult)) % n) % n;
    match ring_ix {
        6 => false,
        5 => (i + cw(1)).is_multiple_of(9),
        4 => in_arc(i, n, (n / 3 + cw(1)) % n, 0.28),
        3 => in_arc(i, n, (n / 2 + ccw(1)) % n, 0.46),
        2 => (i + cw(1)).is_multiple_of(3),
        1 => in_arc(i, n, (n / 4 + cw(1)) % n, 0.36),
        _ => (i + cw(1)).is_multiple_of(2),
    }
}

/// CoreReady keeps the same arcs and directions with slightly narrower spans,
/// fewer scattered dots, and the same slower half-rate phase.
fn ready_dot_active(ring_ix: usize, i: usize, n: usize, step: usize) -> bool {
    if !first_version_dot_active(ring_ix, i, n, step) {
        return false;
    }
    let cw = |mult: usize| step.wrapping_mul(mult) % n;
    let ccw = |mult: usize| (n - (step.wrapping_mul(mult)) % n) % n;
    match ring_ix {
        5 => (i + cw(1)).is_multiple_of(18),
        4 => in_arc(i, n, (n / 3 + cw(1)) % n, 0.20),
        3 => in_arc(i, n, (n / 2 + ccw(1)) % n, 0.34),
        2 => (i + cw(1)).is_multiple_of(6),
        1 => in_arc(i, n, (n / 4 + cw(1)) % n, 0.26),
        _ => true,
    }
}

/// Working rhythm comes only from the phase counter: takeover runs at 5 Hz,
/// CoreReady at half rate; reduced motion freezes phase at zero upstream.
fn radial_step(phase: u32, ready: bool) -> usize {
    if ready {
        (phase / 2) as usize
    } else {
        phase as usize
    }
}

fn initial_testing_dot(index: usize, n: usize, progress: f32) -> bool {
    (index as f32 + 0.5) / n as f32 <= progress.clamp(0.0, 1.0)
}

/// Whole-group nudge for mode and node changes: the complete constellation
/// swings one small angle around the centre and settles at t=1.
fn pulse_rotation_offset(kind: RadialPulseKind, t: f32) -> f32 {
    let bump = (std::f32::consts::PI * t.clamp(0.0, 1.0)).sin();
    match kind {
        RadialPulseKind::ModeGlobal => 0.22 * bump,
        RadialPulseKind::ModeDirect => -0.22 * bump,
        RadialPulseKind::ModeRule => 0.08 * bump,
        RadialPulseKind::NodeSwitch => 0.28 * bump,
        _ => 0.0,
    }
}

/// Radial order of a dot with a light angular skew, used by takeover fades.
fn takeover_order(ring_frac: f32, theta: f32) -> f32 {
    let radial = radial_t(ring_frac);
    let skew = 0.5 + 0.5 * (theta - 0.55).sin();
    (radial * 0.90 + skew * 0.10).clamp(0.0, 1.0)
}

fn takeover_lit_on(t: f32, order: f32) -> f32 {
    let front = ease_out_cubic(t) * 1.28;
    smoothstep(((front - order) / 0.22).clamp(0.0, 1.0))
}

fn takeover_remaining_off(t: f32, order: f32) -> f32 {
    let front = 1.28 - 1.42 * ease_in_out(t);
    smoothstep(((front - order) / 0.22).clamp(0.0, 1.0))
}

fn amber_arc(theta: f32) -> bool {
    let arc = |center: f32, half_width: f32| wrap_pi(theta - center).abs() < half_width;
    arc(std::f32::consts::PI * 1.15, 0.55) || arc(std::f32::consts::PI * 0.15, 0.55)
}

fn paint_dot(window: &mut Window, x: f32, y: f32, radius: f32, color: Hsla) {
    if radius <= 0.2 {
        return;
    }
    let dot = Bounds::new(
        point(px(x - radius), px(y - radius)),
        gpui_kit::size(px(radius * 2.0), px(radius * 2.0)),
    );
    window.paint_quad(fill(dot, color).corner_radii(px(radius)));
}

/// Clean, evenly spaced concentric highlight ring used by sonar pulses. It is
/// painted over the lattice so the underlying dot pattern is untouched.
fn paint_wavefront_ring(
    window: &mut Window,
    cx: f32,
    cy: f32,
    radius: f32,
    dot_radius: f32,
    color: Hsla,
) {
    if radius <= 1.0 || dot_radius <= 0.2 {
        return;
    }
    let count = ((TAU * radius) / (dot_radius * 4.0))
        .round()
        .clamp(24.0, 260.0) as usize;
    for i in 0..count {
        let theta = TAU * i as f32 / count as f32;
        paint_dot(
            window,
            cx + radius * theta.cos(),
            cy + radius * theta.sin(),
            dot_radius,
            color,
        );
    }
}

fn paint_radial(
    visual: RadialVisual,
    bounds: Bounds<Pixels>,
    window: &mut Window,
    p: Palette,
    edge: Option<RadialEdge>,
) {
    let d = bounds.size.width.as_f32().min(bounds.size.height.as_f32());
    if d <= 1.0 {
        return;
    }
    let cx = bounds.center().x.as_f32();
    let cy = bounds.center().y.as_f32();
    let max_radius = d * RADIAL_MAX_FRACTION;
    let phase = visual.motion_phase();
    let reduce = visual.reduce_motion;
    let testing = visual
        .testing_progress
        .map(|progress| progress.clamp(0.0, 1.0));
    let pulse = visual.effective_pulse();
    let edge = edge.filter(|edge| {
        !reduce
            && testing.is_none()
            && edge.progress < 1.0
            && visual.base != RadialBaseState::ConfigRejected
            && edge.from_base != RadialBaseState::ConfigRejected
    });
    let edge_t = edge.map(|edge| smoothstep(edge.progress.clamp(0.0, 1.0)));
    let pulse_kind = pulse.map(|pulse| pulse.kind);
    let pulse_t =
        pulse.map(|pulse| (pulse.elapsed_ms as f32 / RADIAL_PULSE_MS as f32).clamp(0.0, 1.0));

    let group_rotation = pulse_kind
        .zip(pulse_t)
        .map(|(kind, t)| pulse_rotation_offset(kind, t))
        .unwrap_or(0.0);
    let mode_nudge = match pulse_kind {
        Some(
            RadialPulseKind::ModeRule
            | RadialPulseKind::ModeGlobal
            | RadialPulseKind::ModeDirect
            | RadialPulseKind::NodeSwitch,
        ) => pulse_t
            .map(|t| (std::f32::consts::PI * t).sin())
            .unwrap_or(0.0),
        _ => 0.0,
    };
    let group_scale = 1.0 + 0.025 * mode_nudge;
    let warn_wave = if reduce {
        0.55
    } else {
        0.5 - 0.5 * (TAU * phase as f32 / 30.0).cos()
    };
    let active_step = radial_step(phase, false);
    let ready_step = radial_step(phase, true);

    for (ring_ix, (fraction, dot_fraction)) in RING_DOTS.iter().enumerate() {
        let ring_frac = *fraction;
        let lattice_radius = max_radius * ring_frac;
        let ring_radius = lattice_radius * group_scale;
        let base_dot_radius = d * *dot_fraction;
        let n = ring_dot_count(ring_frac);

        for i in 0..n {
            let theta = lattice_theta(n, i);
            let draw_theta = theta + group_rotation;
            let x = cx + ring_radius * draw_theta.cos();
            let y = cy + ring_radius * draw_theta.sin();
            let mut r = base_dot_radius;
            let mut color;
            let mut base_selected = false;

            match visual.base {
                RadialBaseState::PausedOrOffline => {
                    color = p.dot_soft.opacity(0.55);
                }
                RadialBaseState::CoreReady => {
                    base_selected = ready_dot_active(ring_ix, i, n, ready_step);
                    color = if base_selected { p.fg } else { p.dot_soft };
                }
                RadialBaseState::TakeoverActive => {
                    base_selected = first_version_dot_active(ring_ix, i, n, active_step);
                    color = if base_selected { p.fg } else { p.dot_soft };
                }
                RadialBaseState::ConfigRejected => {
                    if ring_ix == RING_DOTS.len() - 1 && amber_arc(theta) {
                        let alpha = 0.46 + 0.36 * warn_wave;
                        color = p.amber.opacity(alpha.clamp(0.0, 0.86));
                        r *= 1.06;
                    } else {
                        color = p.dot_soft.opacity(0.60);
                    }
                }
            }

            if let Some(progress) = testing {
                base_selected = initial_testing_dot(i, n, progress);
                color = if base_selected { p.fg } else { p.dot_soft };
                r = base_dot_radius;
            }

            let mut painted = false;
            if let (Some(kind), Some(t)) = (pulse_kind, pulse_t) {
                match kind {
                    RadialPulseKind::TakeoverOn => {
                        if base_selected {
                            let order = takeover_order(ring_frac, theta);
                            let lit = takeover_lit_on(t, order);
                            paint_dot(window, x, y, base_dot_radius, p.dot_soft);
                            if lit > 0.02 {
                                paint_dot(
                                    window,
                                    x,
                                    y,
                                    base_dot_radius * (0.90 + 0.10 * lit),
                                    p.fg.opacity(lit.clamp(0.0, 1.0)),
                                );
                            }
                            painted = true;
                        }
                    }
                    RadialPulseKind::TakeoverOff => {
                        paint_dot(window, x, y, r, color);
                        if first_version_dot_active(ring_ix, i, n, active_step) {
                            let order = takeover_order(ring_frac, theta);
                            let remaining = takeover_remaining_off(t, order);
                            if remaining > 0.02 {
                                paint_dot(
                                    window,
                                    x,
                                    y,
                                    base_dot_radius * (0.94 + 0.06 * remaining),
                                    p.fg.opacity(remaining.clamp(0.0, 1.0)),
                                );
                            }
                        }
                        painted = true;
                    }
                    RadialPulseKind::Recover
                        if ring_ix == RING_DOTS.len() - 1 && amber_arc(theta) =>
                    {
                        color = p.amber.opacity((0.55 * (1.0 - t)).clamp(0.0, 0.55));
                        r = base_dot_radius * 1.06;
                    }
                    _ => {}
                }
            }
            if !painted {
                let mut edge_painted = false;
                if let (Some(edge), Some(t)) = (edge, edge_t) {
                    let from_selected =
                        base_selection(edge.from_base, ring_ix, i, n, edge.from_phase);
                    let to_selected = base_selection(visual.base, ring_ix, i, n, phase);
                    if from_selected != to_selected {
                        let off_color = match visual.base {
                            RadialBaseState::PausedOrOffline => p.dot_soft.opacity(0.55),
                            _ => p.dot_soft,
                        };
                        paint_dot(window, x, y, base_dot_radius, off_color);
                        let overlay = if to_selected { t } else { 1.0 - t };
                        paint_dot(
                            window,
                            x,
                            y,
                            base_dot_radius,
                            p.fg.opacity(overlay.clamp(0.0, 1.0)),
                        );
                        edge_painted = true;
                    }
                }
                if !edge_painted {
                    paint_dot(window, x, y, r, color);
                }
            }
        }
    }

    if let (Some(kind), Some(t)) = (pulse_kind, pulse_t) {
        match kind {
            RadialPulseKind::Sonar => {
                let alpha = (1.0 - t) * 0.62;
                if alpha > 0.02 {
                    let wavefront = 0.12 + 0.84 * ease_out_cubic(t);
                    paint_wavefront_ring(
                        window,
                        cx,
                        cy,
                        max_radius * wavefront,
                        d * 0.0031,
                        p.fg.opacity(alpha),
                    );
                    let trailing = wavefront * 0.72;
                    if trailing > 0.08 {
                        paint_wavefront_ring(
                            window,
                            cx,
                            cy,
                            max_radius * trailing,
                            d * 0.0024,
                            p.fg.opacity(alpha * 0.42),
                        );
                    }
                }
            }
            RadialPulseKind::SonarSettle => {
                let alpha = (1.0 - t) * 0.38;
                let wavefront = 0.88 - 0.72 * ease_in_out(t);
                if alpha > 0.02 && wavefront > 0.05 {
                    paint_wavefront_ring(
                        window,
                        cx,
                        cy,
                        max_radius * wavefront,
                        d * 0.0027,
                        p.fg.opacity(alpha),
                    );
                }
            }
            _ => {}
        }
    }

    let center_radius = d * 0.026;
    match visual.base {
        RadialBaseState::PausedOrOffline => {
            let ring_radius = d * 0.030;
            let alpha = if reduce { 0.54 } else { 0.48 };
            paint_dot(window, cx, cy, ring_radius, p.faint.opacity(alpha));
            paint_dot(window, cx, cy, ring_radius * 0.56, p.bg);
        }
        RadialBaseState::CoreReady | RadialBaseState::TakeoverActive => {
            paint_dot(window, cx, cy, center_radius, p.fg);
        }
        RadialBaseState::ConfigRejected => {
            paint_dot(
                window,
                cx,
                cy,
                center_radius * 0.9,
                p.amber.opacity((0.50 + 0.38 * warn_wave).clamp(0.0, 0.92)),
            );
        }
    }

    if let Some(progress) = testing {
        paint_dot(
            window,
            cx,
            cy,
            center_radius * (0.9 + 0.22 * progress),
            p.fg.opacity(0.58 + 0.28 * progress),
        );
    }

    if let (Some(kind), Some(t)) = (pulse_kind, pulse_t) {
        match kind {
            RadialPulseKind::Sonar => {
                if t < 0.65 {
                    paint_dot(
                        window,
                        cx,
                        cy,
                        center_radius * (1.25 - 0.4 * t),
                        p.fg.opacity((0.85 * (1.0 - t / 0.65)).clamp(0.0, 0.9)),
                    );
                }
            }
            RadialPulseKind::SonarSettle => {
                if t < 0.9 {
                    paint_dot(
                        window,
                        cx,
                        cy,
                        center_radius * (1.1 - 0.2 * t),
                        p.fg.opacity((0.55 * (1.0 - t)).clamp(0.0, 0.6)),
                    );
                }
            }
            RadialPulseKind::TakeoverOn => {
                let eased = ease_in_out(t);
                paint_dot(
                    window,
                    cx,
                    cy,
                    center_radius * (1.0 + 0.18 * eased),
                    p.fg.opacity((0.55 + 0.45 * eased).clamp(0.0, 1.0)),
                );
            }
            RadialPulseKind::TakeoverOff => {
                let eased = ease_in_out(t);
                if eased < 0.98 {
                    paint_dot(
                        window,
                        cx,
                        cy,
                        center_radius * (1.0 - 0.2 * eased),
                        p.fg.opacity((0.92 * (1.0 - eased)).clamp(0.0, 0.92)),
                    );
                }
            }
            RadialPulseKind::Recover if visual.base != RadialBaseState::ConfigRejected => {
                paint_dot(
                    window,
                    cx,
                    cy,
                    center_radius * 0.9,
                    p.amber.opacity((0.5 * (1.0 - t)).clamp(0.0, 0.5)),
                );
            }
            _ => {}
        }
    }
}

#[allow(dead_code)]
pub fn sans_label(text: impl Into<SharedString>, color: Hsla) -> Div {
    div()
        .font_family(SANS_FAMILY)
        .text_size(px(12.))
        .text_color(color)
        .child(text.into())
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::{
        RADIAL_PULSE_MS, RING_DOTS, RadialBaseState, RadialPulse, RadialPulseKind, RadialVisual,
        first_version_dot_active, initial_testing_dot, pulse_rotation_offset, radial_base_state,
        radial_step, ready_dot_active, ring_dot_count, takeover_lit_on, takeover_order,
        takeover_remaining_off,
    };

    fn visual(
        base: RadialBaseState,
        reduce_motion: bool,
        pulse: Option<RadialPulse>,
    ) -> RadialVisual {
        RadialVisual {
            base,
            phase: 17,
            testing_progress: None,
            pulse,
            reduce_motion,
        }
    }

    fn selected_indices(ring_ix: usize, phase: u32, ready: bool) -> Vec<usize> {
        let n = ring_dot_count(RING_DOTS[ring_ix].0);
        let step = radial_step(phase, ready);
        (0..n)
            .filter(|&index| {
                if ready {
                    ready_dot_active(ring_ix, index, n, step)
                } else {
                    first_version_dot_active(ring_ix, index, n, step)
                }
            })
            .collect()
    }

    fn selection_set(phase: u32, ready: bool) -> HashSet<(usize, usize)> {
        let mut selected = HashSet::new();
        for ring_ix in 0..RING_DOTS.len() {
            for index in selected_indices(ring_ix, phase, ready) {
                selected.insert((ring_ix, index));
            }
        }
        selected
    }

    #[test]
    fn radial_base_maps_four_distinct_states() {
        assert_eq!(
            radial_base_state(false, false, false),
            RadialBaseState::PausedOrOffline
        );
        assert_eq!(
            radial_base_state(true, false, false),
            RadialBaseState::CoreReady
        );
        assert_eq!(
            radial_base_state(true, true, false),
            RadialBaseState::TakeoverActive
        );
        assert_eq!(
            radial_base_state(false, true, false),
            RadialBaseState::TakeoverActive
        );
        assert_eq!(
            radial_base_state(true, true, true),
            RadialBaseState::ConfigRejected
        );
        assert_eq!(
            radial_base_state(false, false, true),
            RadialBaseState::ConfigRejected
        );
        assert_ne!(RadialBaseState::PausedOrOffline, RadialBaseState::CoreReady);
        assert_ne!(RadialBaseState::CoreReady, RadialBaseState::TakeoverActive);
        assert_ne!(
            RadialBaseState::TakeoverActive,
            RadialBaseState::ConfigRejected
        );
    }

    #[test]
    fn reduced_motion_keeps_static_states_but_disables_transient_pulses() {
        let pulse = Some(RadialPulse {
            kind: RadialPulseKind::Sonar,
            elapsed_ms: 120,
        });
        let animated = visual(RadialBaseState::TakeoverActive, false, pulse);
        assert!(animated.effective_pulse().is_some());
        assert_eq!(animated.motion_phase(), 17);

        let reduced = visual(RadialBaseState::TakeoverActive, true, pulse);
        assert!(reduced.effective_pulse().is_none());
        assert_eq!(
            reduced.motion_phase(),
            0,
            "phase is frozen under reduced motion"
        );
        assert_eq!(reduced.base, RadialBaseState::TakeoverActive);
        // Four static bases remain distinguishable when pulse and phase motion
        // are disabled.
        let states = [
            visual(RadialBaseState::PausedOrOffline, true, None),
            visual(RadialBaseState::CoreReady, true, None),
            visual(RadialBaseState::TakeoverActive, true, None),
            visual(RadialBaseState::ConfigRejected, true, None),
        ];
        for (ix, left) in states.iter().enumerate() {
            for right in states.iter().skip(ix + 1) {
                assert_ne!(left.base, right.base);
            }
            assert!(left.effective_pulse().is_none());
            assert_eq!(left.motion_phase(), 0);
        }
        assert_eq!(
            selection_set(reduced.motion_phase(), false),
            selection_set(0, false),
            "reduced motion resolves to the frozen resting frame"
        );
    }

    #[test]
    fn first_version_pattern_matches_archived_ring_layout() {
        let active: Vec<usize> = (0..RING_DOTS.len())
            .map(|ring| selected_indices(ring, 0, false).len())
            .collect();
        assert_eq!(active, vec![10, 9, 10, 16, 11, 5, 0]);
        assert_eq!(active.iter().sum::<usize>(), 61);

        let ready: Vec<usize> = (0..RING_DOTS.len())
            .map(|ring| selected_indices(ring, 0, true).len())
            .collect();
        assert_eq!(ready, vec![10, 6, 5, 12, 8, 3, 0]);
        assert_eq!(ready.iter().sum::<usize>(), 44);
    }

    #[test]
    fn phase_advances_the_first_version_pattern_continuously() {
        assert_eq!(
            selected_indices(1, 0, false),
            vec![6, 7, 8, 9, 10, 11, 12, 13, 14]
        );
        assert_eq!(
            selected_indices(1, 1, false),
            vec![7, 8, 9, 10, 11, 12, 13, 14, 15],
            "ring 1 arc advances clockwise by one lattice dot per tick"
        );
        assert_eq!(
            selected_indices(3, 0, false),
            vec![
                17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32
            ]
        );
        assert_eq!(
            selected_indices(3, 1, false),
            vec![
                16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31
            ],
            "ring 3 arc advances counter-clockwise by one lattice dot per tick"
        );
        assert_eq!(
            selected_indices(4, 0, false),
            vec![13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23]
        );
        assert_eq!(
            selected_indices(4, 1, false),
            vec![14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24]
        );

        for ring in 1..=5 {
            for phase in 0..12 {
                assert_ne!(
                    selected_indices(ring, phase, false),
                    selected_indices(ring, phase + 1, false),
                    "ring {ring} must evolve on every 5 Hz phase tick"
                );
            }
        }
        assert_eq!(
            selected_indices(2, 7, false),
            selected_indices(2, 7, false),
            "the motif is deterministic from phase alone"
        );
    }

    #[test]
    fn core_ready_keeps_the_same_group_sparser_at_half_rate() {
        assert_eq!(radial_step(0, false), 0);
        assert_eq!(radial_step(1, false), 1);
        assert_eq!(radial_step(2, false), 2);
        assert_eq!(radial_step(1, true), 0);
        assert_eq!(radial_step(2, true), 1);
        assert_eq!(radial_step(3, true), 1);
        assert_eq!(radial_step(4, true), 2);

        let active = selection_set(0, false);
        let ready = selection_set(0, true);
        assert!(
            ready.len() < active.len(),
            "ready {} active {}",
            ready.len(),
            active.len()
        );
        assert!(ready.len() * 100 >= active.len() * 55);
        assert!(ready.len() * 100 <= active.len() * 85);
        assert!(
            ready.is_subset(&active),
            "at rest, CoreReady keeps the same arcs with slightly narrower spans"
        );
        assert_ne!(
            selected_indices(1, 0, true),
            selected_indices(1, 2, true),
            "CoreReady advances every second tick"
        );
        assert_eq!(
            selected_indices(1, 1, true),
            selected_indices(1, 0, true),
            "CoreReady holds for two ticks per lattice step"
        );
    }

    #[test]
    fn testing_progress_uses_the_first_version_angular_sweep() {
        assert!(!initial_testing_dot(0, 10, 0.0));
        assert!(initial_testing_dot(2, 10, 0.3));
        assert!(!initial_testing_dot(4, 10, 0.3));
        assert!(initial_testing_dot(9, 10, 1.0));
        assert_eq!(
            (0..10)
                .filter(|&index| initial_testing_dot(index, 10, 0.5))
                .collect::<Vec<_>>(),
            vec![0, 1, 2, 3, 4]
        );
    }

    #[test]
    fn mode_and_node_pulses_nudge_whole_group_and_settle() {
        for kind in [
            RadialPulseKind::ModeGlobal,
            RadialPulseKind::ModeRule,
            RadialPulseKind::NodeSwitch,
        ] {
            assert!(pulse_rotation_offset(kind, 0.0).abs() < 1e-5);
            assert!(pulse_rotation_offset(kind, 1.0).abs() < 1e-5);
            assert!(pulse_rotation_offset(kind, 0.5) > 0.05);
        }
        assert!(
            pulse_rotation_offset(RadialPulseKind::NodeSwitch, 0.5)
                > pulse_rotation_offset(RadialPulseKind::ModeGlobal, 0.5)
        );
        assert!(
            pulse_rotation_offset(RadialPulseKind::ModeGlobal, 0.5)
                > pulse_rotation_offset(RadialPulseKind::ModeRule, 0.5)
        );
        assert!(pulse_rotation_offset(RadialPulseKind::ModeDirect, 0.5) < -0.2);
        for kind in [
            RadialPulseKind::Sonar,
            RadialPulseKind::SonarSettle,
            RadialPulseKind::TakeoverOn,
            RadialPulseKind::TakeoverOff,
            RadialPulseKind::Recover,
        ] {
            assert_eq!(pulse_rotation_offset(kind, 0.5), 0.0);
        }
    }

    #[test]
    fn takeover_pulses_fade_in_and_out_within_600ms() {
        let inner = takeover_order(RING_DOTS[0].0, 0.0);
        let outer = takeover_order(RING_DOTS[6].0, 1.5);
        assert!(inner < 0.15 && outer > 0.90, "inner={inner} outer={outer}");

        let lit_inner = takeover_lit_on(0.36, inner);
        let lit_outer = takeover_lit_on(0.36, outer);
        assert!(lit_inner > 0.95, "inner lights first: {lit_inner}");
        assert!(lit_outer < 0.05, "outer waits its turn: {lit_outer}");
        assert!(takeover_lit_on(0.0, 0.0) < 0.01);
        assert!(takeover_lit_on(1.0, 1.0) > 0.99);

        let remaining_inner = takeover_remaining_off(0.45, inner);
        let remaining_outer = takeover_remaining_off(0.45, outer);
        assert!(
            remaining_outer < 0.05,
            "outer rim ebbs first: {remaining_outer}"
        );
        assert!(
            remaining_inner > 0.95,
            "inner clusters hold until the wave retreats: {remaining_inner}"
        );
        assert!(takeover_remaining_off(0.0, outer) > 0.99);
        assert!(takeover_remaining_off(1.0, inner) < 0.01);
    }

    #[test]
    fn pulses_auto_converge_within_500_to_700_ms() {
        assert!((500..=700).contains(&RADIAL_PULSE_MS));
        let kind = RadialPulseKind::TakeoverOn;
        let active = visual(
            RadialBaseState::CoreReady,
            false,
            Some(RadialPulse {
                kind,
                elapsed_ms: (RADIAL_PULSE_MS - 1) as u32,
            }),
        );
        assert!(active.effective_pulse().is_some());
        let settled = visual(
            RadialBaseState::CoreReady,
            false,
            Some(RadialPulse {
                kind,
                elapsed_ms: RADIAL_PULSE_MS as u32,
            }),
        );
        assert!(settled.effective_pulse().is_none());
        let no_pulse = visual(RadialBaseState::CoreReady, false, None);
        assert!(no_pulse.effective_pulse().is_none());
    }
}

#[cfg(test)]
mod latency_threshold_tests {
    use super::{LatencyTier, latency_color, latency_tier};
    use crate::theme::palette;

    #[test]
    fn latency_tiers_follow_calibrated_thresholds() {
        assert_eq!(latency_tier(None, false), LatencyTier::Untested);
        assert_eq!(latency_tier(None, true), LatencyTier::Bad);
        assert_eq!(latency_tier(Some(0), true), LatencyTier::Good);
        assert_eq!(latency_tier(Some(199), true), LatencyTier::Good);
        assert_eq!(latency_tier(Some(200), true), LatencyTier::Elevated);
        assert_eq!(latency_tier(Some(320), true), LatencyTier::Elevated);
        assert_eq!(latency_tier(Some(600), true), LatencyTier::Elevated);
        assert_eq!(latency_tier(Some(601), true), LatencyTier::Bad);
        let p = palette(false);
        assert_eq!(latency_color(Some(199), true, p), p.green);
        assert_eq!(latency_color(Some(200), true, p), p.amber);
        assert_eq!(latency_color(Some(600), true, p), p.amber);
        assert_ne!(latency_color(Some(600), true, p), p.red);
        assert_eq!(latency_color(Some(601), true, p), p.red);
        assert_eq!(latency_color(None, true, p), p.red);
        assert_eq!(latency_color(None, false, p), p.faint);
    }
}
