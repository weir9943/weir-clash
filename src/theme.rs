use std::sync::Arc;

use gpui_kit::component::{Theme, ThemeMode};
use gpui_kit::{App, FontFeatures, Hsla, px, rgb};

pub const TITLEBAR_H: f32 = 42.;
/// Brand-only serif (the "Weir" wordmark). Never used for Chinese page titles.
pub const SERIF_FAMILY: &str = "Georgia";
/// Modern sans-serif with full CJK coverage; Chinese headings use this family
/// directly so they never fall back to a thin SimSun serif.
pub const SANS_FAMILY: &str = "Microsoft YaHei UI";
pub const MONO_FAMILY: &str = "Consolas";

#[derive(Clone, Copy)]
pub struct Palette {
    pub bg: Hsla,
    pub surface: Hsla,
    pub border: Hsla,
    pub fg: Hsla,
    pub muted: Hsla,
    pub faint: Hsla,
    pub hover: Hsla,
    pub selected: Hsla,
    pub track: Hsla,
    pub overlay: Hsla,
    pub dot_soft: Hsla,
    pub green: Hsla,
    pub amber: Hsla,
    pub red: Hsla,
}

fn solid(hex: u32) -> Hsla {
    rgb(hex).into()
}

fn alpha(hex: u32, a: f32) -> Hsla {
    let color: Hsla = rgb(hex).into();
    color.opacity(a)
}

pub fn palette(dark: bool) -> Palette {
    if dark {
        Palette {
            bg: solid(0x111111),
            surface: solid(0x181818),
            border: solid(0x262626),
            fg: solid(0xF5F5F5),
            muted: solid(0x8E8E8E),
            faint: solid(0x5E5E5E),
            hover: solid(0x1C1C1C),
            selected: solid(0x222222),
            track: solid(0x343434),
            overlay: alpha(0x000000, 0.62),
            dot_soft: solid(0x363636),
            green: solid(0x4CC38A),
            amber: solid(0xE2B15A),
            red: solid(0xE07872),
        }
    } else {
        Palette {
            bg: solid(0xFFFFFF),
            surface: solid(0xFAFAFA),
            border: solid(0xEAEAEA),
            fg: solid(0x111111),
            muted: solid(0x6E6E6E),
            faint: solid(0xA3A3A3),
            hover: solid(0xF5F5F5),
            selected: solid(0xF2F2F2),
            track: solid(0xE6E6E6),
            overlay: alpha(0x000000, 0.30),
            dot_soft: solid(0xD9D9D9),
            green: solid(0x2F9E68),
            amber: solid(0xC98A29),
            red: solid(0xC9524C),
        }
    }
}

pub fn tnum() -> FontFeatures {
    FontFeatures(Arc::new(vec![("tnum".into(), 1)]))
}

pub fn apply_theme(dark: bool, cx: &mut App) {
    Theme::change(
        if dark {
            ThemeMode::Dark
        } else {
            ThemeMode::Light
        },
        None,
        cx,
    );
    let p = palette(dark);
    let primary_hover = if dark {
        solid(0xE4E4E4)
    } else {
        solid(0x2C2C2C)
    };
    let primary_active = if dark {
        solid(0xFFFFFF)
    } else {
        solid(0x000000)
    };
    let scrollbar_thumb = p.faint.opacity(0.55);

    Theme::update(cx, |theme| {
        theme.font_family = SANS_FAMILY.into();
        theme.font_size = px(13.);
        theme.mono_font_family = MONO_FAMILY.into();
        theme.mono_font_size = px(12.);
        theme.radius = px(8.);
        theme.radius_lg = px(14.);
        theme.window_radius = px(0.);
        theme.shadow = false;
        theme.focus_ring = true;
        theme.sheet.margin_top = px(TITLEBAR_H);
        theme.list.active_highlight = false;
        // Keep dialog/drawer micro-transitions in the restrained 120-150 ms band.
        theme.motion.duration_normal = std::time::Duration::from_millis(140);

        theme.background = p.bg;
        theme.foreground = p.fg;
        theme.border = p.border;
        theme.input = p.border;
        theme.ring = p.fg;
        theme.caret = p.fg;
        theme.selection = p.fg.opacity(if dark { 0.22 } else { 0.14 });
        theme.popover = p.bg;
        theme.popover_foreground = p.fg;
        theme.overlay = p.overlay;

        theme.primary = p.fg;
        theme.primary_foreground = p.bg;
        theme.primary_hover = primary_hover;
        theme.primary_active = primary_active;
        theme.secondary = p.surface;
        theme.secondary_hover = p.hover;
        theme.secondary_active = p.selected;
        theme.secondary_foreground = p.fg;
        theme.muted = p.track;
        theme.muted_foreground = p.muted;
        theme.accent = p.selected;
        theme.accent_foreground = p.fg;

        theme.button = p.bg;
        theme.button_hover = p.hover;
        theme.button_active = p.selected;
        theme.button_foreground = p.fg;
        theme.button_primary = p.fg;
        theme.button_primary_hover = primary_hover;
        theme.button_primary_active = primary_active;
        theme.button_primary_foreground = p.bg;
        theme.button_secondary = p.surface;
        theme.button_secondary_hover = p.hover;
        theme.button_secondary_active = p.selected;
        theme.button_secondary_foreground = p.fg;

        theme.tab = p.bg;
        theme.tab_active = p.selected;
        theme.tab_active_foreground = p.fg;
        theme.tab_bar = p.bg;
        theme.tab_bar_segmented = p.track;
        theme.tab_foreground = p.muted;

        theme.table = p.surface;
        theme.table_even = p.surface;
        theme.table_head = p.surface;
        theme.table_head_foreground = p.muted;
        theme.table_foot = p.surface;
        theme.table_foot_foreground = p.muted;
        theme.table_hover = p.hover;
        theme.table_row_border = p.border;
        theme.table_active = p.selected;
        theme.table_active_border = p.border;

        theme.colors.list = p.surface;
        theme.list_even = p.surface;
        theme.list_head = p.surface;
        theme.list_hover = p.hover;
        theme.list_active = p.selected;
        theme.list_active_border = p.fg;
        theme.list_highlight_foreground = p.fg;

        theme.sidebar = p.surface;
        theme.sidebar_foreground = p.fg;
        theme.sidebar_border = p.border;
        theme.sidebar_accent = p.selected;
        theme.sidebar_accent_foreground = p.fg;
        theme.sidebar_primary = p.fg;
        theme.sidebar_primary_foreground = p.bg;

        theme.title_bar = p.bg;
        theme.title_bar_border = p.border;
        theme.status_bar = p.bg;
        theme.status_bar_border = p.border;
        theme.window_border = p.border;

        theme.switch = p.track;
        theme.switch_thumb = p.bg;
        theme.progress_bar = p.fg;
        theme.skeleton = p.hover;
        theme.scrollbar = p.bg.opacity(0.0);
        theme.scrollbar_thumb = scrollbar_thumb;
        theme.scrollbar_thumb_hover = p.muted;
        theme.group_box = p.surface;
        theme.group_box_foreground = p.fg;
        theme.description_list_label = p.surface;
        theme.description_list_label_foreground = p.fg;

        theme.chart_1 = p.fg;
        theme.chart_2 = p.muted;
        theme.chart_3 = p.faint;
        theme.chart_4 = p.fg.opacity(0.75);
        theme.chart_5 = p.muted.opacity(0.65);
        theme.chart_grid = p.border;
        theme.chart_bullish = p.green;
        theme.chart_bearish = p.red;

        theme.danger = p.red;
        theme.danger_hover = p.red.opacity(0.85);
        theme.danger_active = p.red.opacity(0.75);
        theme.danger_foreground = p.bg;
        theme.success = p.green;
        theme.success_hover = p.green.opacity(0.85);
        theme.success_active = p.green.opacity(0.75);
        theme.success_foreground = p.bg;
        theme.warning = p.amber;
        theme.warning_hover = p.amber.opacity(0.85);
        theme.warning_active = p.amber.opacity(0.75);
        theme.warning_foreground = p.bg;
        theme.info = p.fg;
        theme.info_hover = primary_hover;
        theme.info_active = primary_active;
        theme.info_foreground = p.bg;

        theme.link = p.fg;
        theme.link_hover = p.muted;
        theme.link_active = p.fg;
        theme.red = p.red;
        theme.green = p.green;
        theme.yellow = p.amber;
        theme.blue = p.fg;
        theme.red_light = p.red.opacity(0.6);
        theme.green_light = p.green.opacity(0.6);
        theme.yellow_light = p.amber.opacity(0.6);
        theme.blue_light = p.muted;
        theme.magenta = p.muted;
        theme.cyan = p.muted;
        theme.magenta_light = p.faint;
        theme.cyan_light = p.faint;
    });
}
