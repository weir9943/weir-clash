//! Restrained UI micro-transitions shared by segmented controls and overlays.
//!
//! GPUI's animation elements already resolve to their final state and request
//! no frames when reduced motion is enabled. App helpers also skip animation
//! construction explicitly so reduced motion switches instantly with zero
//! scheduled frames.

use std::time::Duration;

use gpui_kit::component::h_flex;
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::theme::Palette;

pub(crate) const SEGMENT_MS: u64 = 120;
pub(crate) const OVERLAY_MS: u64 = 140;
pub(crate) const DRAWER_MS: u64 = 120;

pub(crate) fn effective_motion_ms(base_ms: u64, reduce_motion: bool) -> u64 {
    if reduce_motion { 0 } else { base_ms }
}

pub(crate) fn fade_progress(delta: f32, reduce_motion: bool) -> f32 {
    if reduce_motion {
        1.0
    } else {
        0.86 + 0.14 * delta.clamp(0.0, 1.0)
    }
}

fn ease_out_cubic(t: f32) -> f32 {
    1.0 - (1.0 - t.clamp(0.0, 1.0)).powi(3)
}

pub(crate) fn settle_div(
    element: Div,
    id: impl Into<ElementId>,
    base_ms: u64,
    reduce_motion: bool,
) -> AnyElement {
    let duration_ms = effective_motion_ms(base_ms, reduce_motion);
    if duration_ms == 0 {
        return element.into_any_element();
    }
    element
        .with_animation(
            id,
            Animation::new(Duration::from_millis(duration_ms)).with_easing(ease_out_cubic),
            |this, delta| this.opacity(fade_progress(delta, false)),
        )
        .into_any_element()
}

pub(crate) fn polished_segmented_control<T>(
    id_prefix: &'static str,
    options: Vec<(&'static str, T)>,
    selected: T,
    selected_key: usize,
    reduce_motion: bool,
    p: Palette,
    on_select: impl Fn(T, &mut Window, &mut App) + Clone + 'static,
) -> AnyElement
where
    T: Copy + PartialEq + 'static,
{
    let animate = effective_motion_ms(SEGMENT_MS, reduce_motion) > 0;
    if !animate {
        return crate::widgets::segmented_control(id_prefix, options, selected, p, on_select)
            .into_any_element();
    }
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
                        .with_animation(
                            format!("weir-segmented-{id_prefix}-{i}-{selected_key}"),
                            Animation::new(Duration::from_millis(SEGMENT_MS))
                                .with_easing(ease_out_cubic),
                            |this, delta| this.opacity(fade_progress(delta, false)),
                        )
                        .into_any_element()
                }),
        )
        .into_any_element()
}
