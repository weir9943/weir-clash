use gpui_kit::component::{ActiveTheme as _, chart::AreaChart, h_flex, v_flex};
use gpui_kit::*;
use weir_contract::weir_text;

use crate::app::{Page, WeirApp};
use crate::mock::{HISTORY_POINTS, TrafficPoint, format_rate};
use crate::theme::{MONO_FAMILY, Palette, SANS_FAMILY, palette, tnum};
use crate::widgets::tip;

/// Isolated live-rate readout for the overview stage. High-frequency traffic
/// updates notify only this entity, never the surrounding static cards/nav.
pub(crate) struct RateReadout {
    down: String,
    up: String,
    compact: bool,
    weak_app: WeakEntity<WeirApp>,
}

impl RateReadout {
    pub(crate) fn new(compact: bool, weak_app: WeakEntity<WeirApp>) -> Self {
        Self {
            down: format_rate(0.0),
            up: format_rate(0.0),
            compact,
            weak_app,
        }
    }

    pub(crate) fn set_compact(&mut self, compact: bool, cx: &mut Context<Self>) {
        if self.compact != compact {
            self.compact = compact;
            cx.notify();
        }
    }

    pub(crate) fn set_rates(&mut self, down: f64, up: f64, cx: &mut Context<Self>) {
        let down = format_rate(down.max(0.0));
        let up = format_rate(up.max(0.0));
        if self.down != down || self.up != up {
            self.down = down;
            self.up = up;
            cx.notify();
        }
    }
}

impl Render for RateReadout {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = palette(cx.theme().is_dark());
        let compact = self.compact;
        let rate_size = if compact { 17. } else { 20. };
        let rate_value_w = if compact { 92. } else { 112. };
        let weak = self.weak_app.clone();
        let rate_block = h_flex()
            .items_center()
            .gap(px(8.))
            .child(
                div()
                    .w(px(40.))
                    .flex_shrink_0()
                    .text_left()
                    .text_size(px(11.))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(p.muted)
                    .child(weir_text!("下行", "Down")),
            )
            .child(
                div()
                    .w(px(rate_value_w))
                    .text_right()
                    .whitespace_nowrap()
                    .font_family(MONO_FAMILY)
                    .font_features(tnum())
                    .text_size(px(rate_size))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(p.fg)
                    .child(self.down.clone()),
            );
        let up_block = h_flex()
            .items_center()
            .gap(px(8.))
            .child(
                div()
                    .w(px(40.))
                    .flex_shrink_0()
                    .text_left()
                    .text_size(px(11.))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(p.muted)
                    .child(weir_text!("上行", "Up")),
            )
            .child(
                div()
                    .w(px(rate_value_w))
                    .text_right()
                    .whitespace_nowrap()
                    .font_family(MONO_FAMILY)
                    .font_features(tnum())
                    .text_size(px(rate_size))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(p.muted)
                    .child(self.up.clone()),
            );
        v_flex()
            .id("overview-rate-link")
            .role(Role::Button)
            .aria_label(weir_text!("查看流量", "View traffic"))
            .cursor_pointer()
            .tooltip(tip(weir_text!("查看流量", "View traffic")))
            .items_end()
            .gap(px(1.))
            .mt(px(1.))
            .on_click(move |_, window, cx| {
                let _ = weak.update(cx, |app, cx| app.go_to_page(Page::Traffic, window, cx));
            })
            .child(rate_block)
            .child(up_block)
    }
}

fn metric_block(
    label: &'static str,
    value: String,
    dot: Hsla,
    p: Palette,
    compact: bool,
) -> impl IntoElement {
    v_flex()
        .gap(px(3.))
        .child(
            h_flex()
                .items_center()
                .gap(px(6.))
                .child(crate::widgets::status_dot(dot, 5.5))
                .child(crate::widgets::caps_label(label, p)),
        )
        .child(
            div()
                .font_family(SANS_FAMILY)
                .font_features(tnum())
                .font_weight(FontWeight::MEDIUM)
                .text_size(px(if compact { 22. } else { 26. }))
                .text_color(p.fg)
                .child(value),
        )
}

/// Isolated traffic chart + live rate metric card. The traffic page shell and
/// virtualized connection table stay untouched while samples stream at 5 Hz.
pub(crate) struct TrafficChart {
    history: Vec<TrafficPoint>,
    history_rev: u64,
    down: String,
    up: String,
    total_count: usize,
    compact: bool,
}

impl TrafficChart {
    pub(crate) fn new(compact: bool) -> Self {
        Self {
            history: (0..HISTORY_POINTS)
                .map(|_| TrafficPoint {
                    label: String::new(),
                    down: 0.0,
                    up: 0.0,
                })
                .collect(),
            history_rev: u64::MAX,
            down: format_rate(0.0),
            up: format_rate(0.0),
            total_count: 0,
            compact,
        }
    }

    pub(crate) fn set_compact(&mut self, compact: bool, cx: &mut Context<Self>) {
        if self.compact != compact {
            self.compact = compact;
            cx.notify();
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn set_live(
        &mut self,
        down: f64,
        up: f64,
        total_count: usize,
        history_rev: u64,
        history: &[TrafficPoint],
        cx: &mut Context<Self>,
    ) {
        let mut changed = false;
        let down = format_rate(down.max(0.0));
        if self.down != down {
            self.down = down;
            changed = true;
        }
        let up = format_rate(up.max(0.0));
        if self.up != up {
            self.up = up;
            changed = true;
        }
        if self.total_count != total_count {
            self.total_count = total_count;
            changed = true;
        }
        if self.history_rev != history_rev || self.history.len() != history.len() {
            self.history_rev = history_rev;
            self.history = history.to_vec();
            changed = true;
        }
        if changed {
            cx.notify();
        }
    }
}

impl Render for TrafficChart {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = palette(cx.theme().is_dark());
        let compact = self.compact;
        let history = self.history.clone();
        let chart = AreaChart::new(history)
            .id("traffic-rate-chart")
            .x(|d| d.label.clone())
            .y(|d| d.down.max(0.0))
            .stroke(p.fg)
            .fill(p.fg.opacity(if cx.theme().is_dark() { 0.18 } else { 0.11 }))
            .linear()
            .name("Down")
            .y(|d| d.up.max(0.0))
            .stroke(p.muted)
            .fill(
                p.muted
                    .opacity(if cx.theme().is_dark() { 0.10 } else { 0.07 }),
            )
            .linear()
            .name("Up")
            .x_axis(false)
            .grid(false)
            .y_axis(false)
            .appear(false)
            .tick_margin(1);
        v_flex()
            .w_full()
            .h(px(if compact { 152. } else { 176. }))
            .flex_shrink_0()
            .mt(if compact { px(10.) } else { px(14.) })
            .px(px(18.))
            .pt(px(12.))
            .pb(px(8.))
            .bg(p.surface)
            .border_1()
            .border_color(p.border)
            .rounded(px(16.))
            .gap(px(4.))
            .child(
                h_flex()
                    .w_full()
                    .flex_shrink_0()
                    .items_start()
                    .justify_between()
                    .child(
                        h_flex()
                            .items_start()
                            .gap(px(30.))
                            .child(metric_block(
                                weir_text!("下载", "Download"),
                                self.down.clone(),
                                p.fg,
                                p,
                                compact,
                            ))
                            .child(metric_block(
                                weir_text!("上传", "Upload"),
                                self.up.clone(),
                                p.muted,
                                p,
                                compact,
                            )),
                    )
                    .child(
                        div()
                            .pt(px(2.))
                            .text_size(px(10.5))
                            .text_color(p.muted)
                            .child(format!(
                                weir_text!("{} 条连接", "{} connections"),
                                self.total_count
                            )),
                    ),
            )
            .child(div().flex_1().min_h_0().w_full().child(chart))
    }
}
