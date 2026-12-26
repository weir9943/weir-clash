pub(crate) const PAGE_MAX_WIDTH: f32 = 1080.;
const PAGE_PAD_X: f32 = 48.;
const PAGE_PAD_X_COMPACT: f32 = 28.;

pub(crate) fn page_pad_x(compact: bool) -> f32 {
    if compact {
        PAGE_PAD_X_COMPACT
    } else {
        PAGE_PAD_X
    }
}

#[cfg(test)]
pub(crate) fn page_content_width(viewport_width: f32) -> f32 {
    if viewport_width.is_finite() && viewport_width > 0.0 {
        viewport_width.min(PAGE_MAX_WIDTH)
    } else {
        0.0
    }
}

#[cfg(test)]
pub(crate) fn page_content_left(viewport_width: f32) -> f32 {
    ((viewport_width - page_content_width(viewport_width)) * 0.5).max(0.0)
}

#[cfg(test)]
pub(crate) fn page_title_left(viewport_width: f32, compact: bool) -> f32 {
    page_content_left(viewport_width) + page_pad_x(compact)
}
