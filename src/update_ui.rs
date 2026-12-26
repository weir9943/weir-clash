use std::path::Path;
use std::time::Duration;

use gpui_kit::component::{
    Disableable as _, Icon, IconName, Sizable as _, WindowExt as _, button::Button,
    button::ButtonVariants as _, dialog::DialogEntrance, h_flex, scroll::ScrollableElement as _,
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use weir_contract::weir_text;
use weir_updater::{
    CheckErrorKind, ReleaseNoteSection, RollbackCandidate, acknowledge_whats_new,
    find_valid_rollback_snapshot, load_pending_release, load_skipped_version, load_whats_new,
    set_skipped_version, trigger_manual_rollback, version_is_newer,
};

use crate::app::WeirApp;
use crate::dot_matrix_loader::DotMatrixEntity;
use crate::theme::{MONO_FAMILY, Palette, palette};

const CARD_WIDTH: f32 = 388.;
const CARD_WIDTH_COMPACT: f32 = 344.;
const CARD_BOTTOM: f32 = 78.;
const CARD_BOTTOM_COMPACT: f32 = 68.;
const CARD_RIGHT: f32 = 20.;
const CARD_RIGHT_COMPACT: f32 = 16.;
const UPDATE_CARD_RESERVE: f32 = 112.;
const UPDATE_CARD_RESERVE_DOWNLOADING: f32 = 126.;
const UPDATE_CARD_OVERVIEW_MIN_HEIGHT: f32 = 740.;
pub(crate) const BOTTOM_CAPSULE_HEIGHT: f32 = 36.;
pub(crate) const BOTTOM_CAPSULE_CARD_GAP: f32 = 8.;
pub(crate) const UPDATE_CARD_CAPSULE_CLEARANCE: f32 =
    BOTTOM_CAPSULE_HEIGHT + BOTTOM_CAPSULE_CARD_GAP;
const UPDATE_CARD_FLOW_HEIGHT: f32 = 0.;
const BOTTOM_CAPSULE_FLOW_HEIGHT: f32 = 0.;

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct BottomOverlayMetrics {
    pub nav_height: f32,
    pub capsule_bottom: f32,
    pub capsule_height: f32,
    pub capsule_flow_height: f32,
    pub card_base_bottom: f32,
    pub card_capsule_clearance: f32,
    pub card_raised_bottom: f32,
}

pub(crate) fn bottom_nav_height(compact: bool) -> f32 {
    if compact { 54. } else { 62. }
}

pub(crate) fn bottom_overlay_metrics(compact: bool) -> BottomOverlayMetrics {
    let nav_height = bottom_nav_height(compact);
    let card_base_bottom = if compact {
        CARD_BOTTOM_COMPACT
    } else {
        CARD_BOTTOM
    };
    BottomOverlayMetrics {
        nav_height,
        capsule_bottom: nav_height + 4.,
        capsule_height: BOTTOM_CAPSULE_HEIGHT,
        capsule_flow_height: BOTTOM_CAPSULE_FLOW_HEIGHT,
        card_base_bottom,
        card_capsule_clearance: UPDATE_CARD_CAPSULE_CLEARANCE,
        card_raised_bottom: card_base_bottom + UPDATE_CARD_CAPSULE_CLEARANCE,
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct BottomCapsuleOverlayPlacement {
    pub absolute: bool,
    pub bottom: f32,
    pub height: f32,
    pub flow_height: f32,
    pub mouse_passthrough_outside_content: bool,
}

pub(crate) fn bottom_capsule_overlay_placement(compact: bool) -> BottomCapsuleOverlayPlacement {
    let metrics = bottom_overlay_metrics(compact);
    BottomCapsuleOverlayPlacement {
        absolute: true,
        bottom: metrics.capsule_bottom,
        height: metrics.capsule_height,
        flow_height: metrics.capsule_flow_height,
        mouse_passthrough_outside_content: true,
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct UpdateCardOverlayPlacement {
    pub absolute: bool,
    pub right: f32,
    pub bottom: f32,
    pub flow_height: f32,
}

pub(crate) fn update_card_overlay_placement(
    compact: bool,
    capsule_present: bool,
) -> UpdateCardOverlayPlacement {
    let metrics = bottom_overlay_metrics(compact);
    UpdateCardOverlayPlacement {
        absolute: true,
        right: if compact {
            CARD_RIGHT_COMPACT
        } else {
            CARD_RIGHT
        },
        bottom: if capsule_present {
            metrics.card_raised_bottom
        } else {
            metrics.card_base_bottom
        },
        flow_height: UPDATE_CARD_FLOW_HEIGHT,
    }
}

pub(crate) fn update_card_reserve_height(card: &UpdateCardState) -> f32 {
    match card {
        UpdateCardState::Hidden => 0.,
        UpdateCardState::Downloading { .. } | UpdateCardState::Failed { .. } => {
            UPDATE_CARD_RESERVE_DOWNLOADING
        }
        _ => UPDATE_CARD_RESERVE,
    }
}

/// The update card is an absolute root-viewport overlay. Bottom capsules only
/// raise the overlay offset; they never trigger reserved flow height.
pub(crate) fn update_card_should_float(
    card: &UpdateCardState,
    hidden: bool,
    _capsule_present: bool,
    overview_page: bool,
    viewport_height: f32,
) -> bool {
    if hidden || matches!(card, UpdateCardState::Hidden) {
        return false;
    }
    if overview_page {
        let extra = update_card_reserve_height(card) - UPDATE_CARD_RESERVE;
        if viewport_height < UPDATE_CARD_OVERVIEW_MIN_HEIGHT + extra {
            return false;
        }
    }
    true
}

fn update_card_animation_key(card: &UpdateCardState) -> usize {
    match card {
        UpdateCardState::Hidden => 0,
        UpdateCardState::WhatsNew { .. } => 1,
        UpdateCardState::Available { .. } => 2,
        UpdateCardState::Downloading { .. } => 3,
        UpdateCardState::Ready { .. } => 4,
        UpdateCardState::Failed { .. } => 5,
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub(crate) enum UpdateCardState {
    #[default]
    Hidden,
    WhatsNew {
        version: String,
        notes: Vec<ReleaseNoteSection>,
    },
    Available {
        version: String,
        notes: Vec<ReleaseNoteSection>,
    },
    Downloading {
        version: String,
        downloaded: u64,
        total: u64,
        verifying: bool,
    },
    Ready {
        version: String,
        notes: Vec<ReleaseNoteSection>,
    },
    Failed {
        version: String,
        reason: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UpdateModalKind {
    Available,
    Ready,
    Installed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UpdateModalState {
    pub kind: UpdateModalKind,
    pub version: String,
    pub notes: Vec<ReleaseNoteSection>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UpdateDrawerStage {
    Available,
    Downloading,
    Ready,
    Failed,
}

impl UpdateDrawerStage {
    pub(crate) fn can_view(self) -> bool {
        matches!(self, Self::Available | Self::Ready)
    }

    pub(crate) fn can_download(self) -> bool {
        matches!(self, Self::Available)
    }

    pub(crate) fn can_restart(self) -> bool {
        matches!(self, Self::Ready)
    }

    pub(crate) fn can_retry(self) -> bool {
        matches!(self, Self::Failed)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UpdateDrawerEntry {
    pub version: String,
    pub stage: UpdateDrawerStage,
    pub failure_reason: Option<String>,
}

impl UpdateDrawerEntry {
    pub(crate) fn can_view(&self) -> bool {
        self.stage.can_view()
    }

    pub(crate) fn can_download(&self) -> bool {
        self.stage.can_download()
    }

    pub(crate) fn can_restart(&self) -> bool {
        self.stage.can_restart()
    }

    pub(crate) fn can_retry(&self) -> bool {
        self.stage.can_retry()
    }
}

#[derive(Clone, Debug)]
pub(crate) struct UpdateUiState {
    pub card: UpdateCardState,
    pub hidden: bool,
    pub modal: Option<UpdateModalState>,
    pub current_version: String,
    pub current_notes: Vec<ReleaseNoteSection>,
    pub rollback: Option<RollbackCandidate>,
    pub last_error: Option<String>,
    offer: Option<UpdateDrawerEntry>,
}

impl Default for UpdateUiState {
    fn default() -> Self {
        Self {
            card: UpdateCardState::Hidden,
            hidden: false,
            modal: None,
            current_version: String::new(),
            current_notes: Vec::new(),
            rollback: None,
            last_error: None,
            offer: None,
        }
    }
}

fn offer_from_card(card: &UpdateCardState) -> Option<UpdateDrawerEntry> {
    match card {
        UpdateCardState::Available { version, .. } => Some(UpdateDrawerEntry {
            version: version.clone(),
            stage: UpdateDrawerStage::Available,
            failure_reason: None,
        }),
        UpdateCardState::Downloading { version, .. } => Some(UpdateDrawerEntry {
            version: version.clone(),
            stage: UpdateDrawerStage::Downloading,
            failure_reason: None,
        }),
        UpdateCardState::Ready { version, .. } => Some(UpdateDrawerEntry {
            version: version.clone(),
            stage: UpdateDrawerStage::Ready,
            failure_reason: None,
        }),
        UpdateCardState::Failed { version, reason } => Some(UpdateDrawerEntry {
            version: version.clone(),
            stage: UpdateDrawerStage::Failed,
            failure_reason: Some(reason.clone()),
        }),
        UpdateCardState::Hidden | UpdateCardState::WhatsNew { .. } => None,
    }
}

fn pending_notes(home: &Path, version: &str) -> Vec<ReleaseNoteSection> {
    load_pending_release(home)
        .filter(|record| record.version == version)
        .map(|record| record.release_notes)
        .unwrap_or_default()
}

impl UpdateUiState {
    pub(crate) fn load(
        home: &Path,
        current_version: &str,
        mock_mode: bool,
        simulate_available: bool,
        allow_cached_available: bool,
    ) -> Self {
        let mut state = Self {
            current_version: current_version.to_string(),
            ..Self::default()
        };
        if mock_mode {
            return state;
        }
        let record = load_whats_new(home);
        if let Some(record) = record.as_ref()
            && record.version == current_version
        {
            state.current_notes = record.release_notes.clone();
        }
        state.rollback = find_valid_rollback_snapshot(home, current_version);
        if let Some(record) = record
            && record.pending_show
            && record.version == current_version
            && record.acknowledged_version != current_version
        {
            state.card = UpdateCardState::WhatsNew {
                version: record.version,
                notes: record.release_notes,
            };
            return state;
        }
        if (simulate_available || allow_cached_available)
            && let Ok(staged) = weir_updater::load_staged_update(home)
            && version_is_newer(&staged.version, current_version)
            && load_skipped_version(home).as_deref() != Some(staged.version.as_str())
        {
            let cached = pending_notes(home, &staged.version);
            state.card = UpdateCardState::Ready {
                version: staged.version,
                notes: if cached.is_empty() {
                    staged.release_notes
                } else {
                    cached
                },
            };
            state.offer = offer_from_card(&state.card);
            return state;
        }
        if (simulate_available || allow_cached_available)
            && let Some(pending) = load_pending_release(home)
            && version_is_newer(&pending.version, current_version)
            && load_skipped_version(home).as_deref() != Some(pending.version.as_str())
        {
            state.card = UpdateCardState::Available {
                version: pending.version,
                notes: pending.release_notes,
            };
            state.offer = offer_from_card(&state.card);
        }
        state
    }

    pub(crate) fn card_is_visible(&self) -> bool {
        !self.hidden && !matches!(self.card, UpdateCardState::Hidden)
    }

    pub(crate) fn clear_dismissed_for_manual_check(&mut self, home: &Path) {
        weir_updater::clear_skipped_version(home);
        self.hidden = false;
    }

    pub(crate) fn on_available(
        &mut self,
        home: &Path,
        version: String,
        notes: Vec<ReleaseNoteSection>,
    ) -> bool {
        self.on_available_inner(home, version, notes, false)
    }

    pub(crate) fn on_manual_available(
        &mut self,
        home: &Path,
        version: String,
        notes: Vec<ReleaseNoteSection>,
    ) -> bool {
        if load_skipped_version(home).as_deref() == Some(version.as_str()) {
            weir_updater::clear_skipped_version(home);
        }
        self.hidden = false;
        self.on_available_inner(home, version, notes, true)
    }

    fn on_available_inner(
        &mut self,
        home: &Path,
        version: String,
        notes: Vec<ReleaseNoteSection>,
        manual: bool,
    ) -> bool {
        if !manual && matches!(self.card, UpdateCardState::WhatsNew { .. }) {
            return false;
        }
        if let UpdateCardState::Downloading {
            version: active, ..
        } = &self.card
            && active == &version
        {
            if manual {
                self.hidden = false;
            }
            return false;
        }
        if let UpdateCardState::Ready { version: ready, .. } = &self.card
            && ready == &version
        {
            if manual {
                self.hidden = false;
            }
            self.offer = Some(UpdateDrawerEntry {
                version,
                stage: UpdateDrawerStage::Ready,
                failure_reason: None,
            });
            return false;
        }
        if !manual && load_skipped_version(home).as_deref() == Some(version.as_str()) {
            self.offer = Some(UpdateDrawerEntry {
                version,
                stage: UpdateDrawerStage::Available,
                failure_reason: None,
            });
            return false;
        }
        let notes = if notes.is_empty() {
            pending_notes(home, &version)
        } else {
            notes
        };
        self.card = UpdateCardState::Available {
            version: version.clone(),
            notes,
        };
        self.offer = Some(UpdateDrawerEntry {
            version,
            stage: UpdateDrawerStage::Available,
            failure_reason: None,
        });
        self.hidden = false;
        self.last_error = None;
        true
    }

    pub(crate) fn on_ready(&mut self, version: String, notes: Vec<ReleaseNoteSection>) -> bool {
        self.on_ready_inner(version, notes, false)
    }

    pub(crate) fn on_manual_ready(
        &mut self,
        version: String,
        notes: Vec<ReleaseNoteSection>,
    ) -> bool {
        self.hidden = false;
        self.on_ready_inner(version, notes, true)
    }

    fn on_ready_inner(
        &mut self,
        version: String,
        notes: Vec<ReleaseNoteSection>,
        manual: bool,
    ) -> bool {
        if !manual && matches!(self.card, UpdateCardState::WhatsNew { .. }) {
            return false;
        }
        self.card = UpdateCardState::Ready {
            version: version.clone(),
            notes,
        };
        self.offer = Some(UpdateDrawerEntry {
            version,
            stage: UpdateDrawerStage::Ready,
            failure_reason: None,
        });
        self.hidden = false;
        self.last_error = None;
        true
    }

    pub(crate) fn begin_download(&mut self, target: &str) -> bool {
        let version = match &self.card {
            UpdateCardState::Available { version, .. }
            | UpdateCardState::Failed { version, .. }
                if version == target =>
            {
                version.clone()
            }
            _ => match &self.offer {
                Some(entry)
                    if matches!(
                        entry.stage,
                        UpdateDrawerStage::Available | UpdateDrawerStage::Failed
                    ) && entry.version == target =>
                {
                    entry.version.clone()
                }
                _ => return false,
            },
        };
        self.card = UpdateCardState::Downloading {
            version: version.clone(),
            downloaded: 0,
            total: 0,
            verifying: false,
        };
        self.offer = Some(UpdateDrawerEntry {
            version,
            stage: UpdateDrawerStage::Downloading,
            failure_reason: None,
        });
        self.hidden = false;
        self.last_error = None;
        true
    }

    pub(crate) fn on_download_progress(
        &mut self,
        version: &str,
        downloaded: u64,
        total: u64,
    ) -> bool {
        if let UpdateCardState::Downloading {
            version: active,
            downloaded: current_downloaded,
            total: current_total,
            verifying,
        } = &mut self.card
            && active == version
        {
            *current_downloaded = downloaded;
            *current_total = total;
            *verifying = false;
            return true;
        }
        false
    }

    pub(crate) fn on_verifying(&mut self, version: &str) -> bool {
        if let UpdateCardState::Downloading {
            version: active,
            verifying,
            ..
        } = &mut self.card
            && active == version
        {
            *verifying = true;
            return true;
        }
        false
    }

    pub(crate) fn on_download_failed(
        &mut self,
        _home: &Path,
        version: &str,
        reason: String,
    ) -> bool {
        if !matches!(&self.card, UpdateCardState::Downloading { version: active, .. } if active == version)
        {
            return false;
        }
        self.card = UpdateCardState::Failed {
            version: version.to_string(),
            reason: reason.clone(),
        };
        self.offer = Some(UpdateDrawerEntry {
            version: version.to_string(),
            stage: UpdateDrawerStage::Failed,
            failure_reason: Some(reason),
        });
        self.hidden = false;
        self.last_error = Some(version.to_string());
        true
    }

    pub(crate) fn dismiss_failed(&mut self) -> bool {
        if matches!(self.card, UpdateCardState::Failed { .. }) {
            self.card = UpdateCardState::Hidden;
            self.hidden = false;
            self.last_error = None;
            true
        } else {
            false
        }
    }

    pub(crate) fn on_handoff_failed(&mut self, version: &str, reason: String) -> bool {
        if !matches!(&self.card, UpdateCardState::Ready { version: active, .. } if active == version)
        {
            return false;
        }
        self.card = UpdateCardState::Failed {
            version: version.to_string(),
            reason: reason.clone(),
        };
        self.offer = Some(UpdateDrawerEntry {
            version: version.to_string(),
            stage: UpdateDrawerStage::Failed,
            failure_reason: Some(reason),
        });
        self.hidden = false;
        self.last_error = Some(version.to_string());
        true
    }

    pub(crate) fn dismiss_available(&mut self, home: &Path) -> bool {
        let UpdateCardState::Available { version, .. } = &self.card else {
            return false;
        };
        let version = version.clone();
        let _ = set_skipped_version(home, &version);
        self.offer = Some(UpdateDrawerEntry {
            version,
            stage: UpdateDrawerStage::Available,
            failure_reason: None,
        });
        self.card = UpdateCardState::Hidden;
        self.hidden = false;
        true
    }

    pub(crate) fn hide_card(&mut self) -> bool {
        match self.card {
            UpdateCardState::Hidden => false,
            _ => {
                if self.offer.is_none() {
                    self.offer = offer_from_card(&self.card);
                }
                self.hidden = true;
                true
            }
        }
    }

    pub(crate) fn defer_ready(&mut self) -> bool {
        if matches!(self.card, UpdateCardState::Ready { .. }) {
            if self.offer.is_none() {
                self.offer = offer_from_card(&self.card);
            }
            self.hidden = true;
            true
        } else {
            false
        }
    }

    pub(crate) fn open_notes_modal(&mut self, home: &Path) -> bool {
        let (kind, version, notes) = match &self.card {
            UpdateCardState::Available { version, notes } => (
                UpdateModalKind::Available,
                version.clone(),
                if notes.is_empty() {
                    pending_notes(home, version)
                } else {
                    notes.clone()
                },
            ),
            UpdateCardState::Ready { version, notes } => (
                UpdateModalKind::Ready,
                version.clone(),
                if notes.is_empty() {
                    pending_notes(home, version)
                } else {
                    notes.clone()
                },
            ),
            _ => {
                let Some(entry) = self.offer.as_ref() else {
                    return false;
                };
                let kind = match entry.stage {
                    UpdateDrawerStage::Available => UpdateModalKind::Available,
                    UpdateDrawerStage::Ready => UpdateModalKind::Ready,
                    UpdateDrawerStage::Downloading | UpdateDrawerStage::Failed => return false,
                };
                let version = entry.version.clone();
                let notes = pending_notes(home, &version);
                (kind, version, notes)
            }
        };
        self.modal = Some(UpdateModalState {
            kind,
            version,
            notes,
        });
        true
    }

    pub(crate) fn open_installed_modal(&mut self) -> bool {
        if self.current_notes.is_empty() {
            return false;
        }
        self.modal = Some(UpdateModalState {
            kind: UpdateModalKind::Installed,
            version: self.current_version.clone(),
            notes: self.current_notes.clone(),
        });
        true
    }

    pub(crate) fn acknowledge_whats_new(&mut self, home: &Path) -> bool {
        let UpdateCardState::WhatsNew { version, .. } = &self.card else {
            return false;
        };
        let version = version.clone();
        let _ = acknowledge_whats_new(home, &version);
        self.card = UpdateCardState::Hidden;
        self.hidden = false;
        true
    }

    pub(crate) fn open_whats_new_modal(&mut self, home: &Path) -> bool {
        let UpdateCardState::WhatsNew { version, notes } = &self.card else {
            return false;
        };
        let modal = UpdateModalState {
            kind: UpdateModalKind::Installed,
            version: version.clone(),
            notes: notes.clone(),
        };
        let version_for_ack = version.clone();
        let _ = acknowledge_whats_new(home, &version_for_ack);
        self.card = UpdateCardState::Hidden;
        self.hidden = false;
        self.modal = Some(modal);
        true
    }

    pub(crate) fn clear_offers(&mut self) {
        if matches!(
            self.card,
            UpdateCardState::Available { .. } | UpdateCardState::Ready { .. }
        ) {
            self.card = UpdateCardState::Hidden;
            self.hidden = false;
        }
        if self.offer.as_ref().is_some_and(|entry| {
            matches!(
                entry.stage,
                UpdateDrawerStage::Available | UpdateDrawerStage::Ready
            )
        }) {
            self.offer = None;
        }
    }

    pub(crate) fn current_available_version(&self) -> Option<&str> {
        match &self.card {
            UpdateCardState::Available { version, .. } => Some(version.as_str()),
            _ => self
                .offer
                .as_ref()
                .filter(|entry| matches!(entry.stage, UpdateDrawerStage::Available))
                .map(|entry| entry.version.as_str()),
        }
    }

    pub(crate) fn retry_version(&self) -> Option<&str> {
        match &self.card {
            UpdateCardState::Available { version, .. }
            | UpdateCardState::Failed { version, .. } => Some(version.as_str()),
            _ => self
                .offer
                .as_ref()
                .filter(|entry| {
                    matches!(
                        entry.stage,
                        UpdateDrawerStage::Available | UpdateDrawerStage::Failed
                    )
                })
                .map(|entry| entry.version.as_str()),
        }
    }

    pub(crate) fn drawer_entry(&self) -> Option<UpdateDrawerEntry> {
        offer_from_card(&self.card).or_else(|| self.offer.clone())
    }

    pub(crate) fn on_advanced_sheet_closed(&mut self) -> bool {
        if matches!(
            self.card,
            UpdateCardState::Available { .. } | UpdateCardState::Ready { .. }
        ) && self.hidden
        {
            self.hidden = false;
            return true;
        }
        false
    }

    pub(crate) fn close_modal(&mut self) {
        self.modal = None;
    }
}

pub(crate) fn download_status_line(
    version: &str,
    downloaded: u64,
    total: u64,
    verifying: bool,
) -> String {
    if verifying {
        return weir_text!("正在校验签名...", "Verifying signature...").to_string();
    }
    if let Some(percent) = downloaded.saturating_mul(100).checked_div(total) {
        let percent = percent.min(100);
        format!(
            weir_text!(
                "正在下载开发版 v{} · {}%",
                "Downloading dev build v{} · {}%"
            ),
            version, percent
        )
    } else if downloaded == 0 && total == 0 {
        format!(
            weir_text!("正在准备下载 v{}", "Preparing download v{}"),
            version
        )
    } else {
        format!(
            weir_text!("正在下载开发版 v{}", "Downloading dev build v{}"),
            version
        )
    }
}

fn update_card_button(id: &'static str, label: String, _p: Palette) -> Button {
    Button::new(id)
        .small()
        .h(px(28.))
        .px(px(10.))
        .rounded(px(8.))
        .label(label)
}

fn icon_block(icon: IconName, p: Palette, size: f32, radius: f32) -> impl IntoElement {
    div()
        .flex_shrink_0()
        .size(px(size))
        .rounded(px(radius))
        .border_1()
        .border_color(p.border)
        .bg(p.surface)
        .flex()
        .items_center()
        .justify_center()
        .text_color(p.fg)
        .child(Icon::new(icon).size(px((size * 0.44).max(14.))))
}

fn loader_icon_block(
    loader: Entity<DotMatrixEntity>,
    p: Palette,
    size: f32,
    radius: f32,
) -> impl IntoElement {
    div()
        .flex_shrink_0()
        .size(px(size))
        .rounded(px(radius))
        .border_1()
        .border_color(p.border)
        .bg(p.surface)
        .flex()
        .items_center()
        .justify_center()
        .child(loader)
}

fn version_badge(version: &str, p: Palette, background: Hsla) -> impl IntoElement {
    div()
        .flex_shrink_0()
        .h(px(22.))
        .px(px(8.))
        .rounded_full()
        .border_1()
        .border_color(p.border)
        .bg(background)
        .flex()
        .items_center()
        .font_family(MONO_FAMILY)
        .text_size(px(11.))
        .font_weight(FontWeight::MEDIUM)
        .text_color(p.fg)
        .child(format!("v{version}"))
}

fn close_icon_button(
    id: &'static str,
    label: &'static str,
    p: Palette,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .role(Role::Button)
        .aria_label(label)
        .cursor_pointer()
        .flex_shrink_0()
        .size(px(28.))
        .flex()
        .items_center()
        .justify_center()
        .rounded(px(8.))
        .text_color(p.muted)
        .hover(move |style| style.bg(p.hover).text_color(p.fg))
        .on_click(on_click)
        .child(div().text_size(px(15.)).child(Icon::new(IconName::Close)))
}

impl WeirApp {
    pub(crate) fn start_update_download(&mut self, cx: &mut Context<Self>) {
        let Some(version) = self.update_ui.retry_version().map(str::to_string) else {
            return;
        };
        if self.mock_mode {
            self.update_status = weir_text!(
                "演示预览不会下载更新",
                "Demo preview does not download updates"
            )
            .to_string();
            cx.notify();
            return;
        }
        if !self.update_ui.begin_download(&version) {
            return;
        }
        self.update_ui.modal = None;
        self.update_status = download_status_line(&version, 0, 0, false);
        let home = crate::config::runtime_home();
        let exe = std::env::current_exe().unwrap_or_default();
        let live = self.supervisor.as_ref().map(|snapshot| {
            (
                snapshot.core_running && snapshot.healthy,
                snapshot.mixed_port,
            )
        });
        let proxy_port = crate::update::preferred_proxy_port(
            live.map(|(ready, _)| ready).unwrap_or(false),
            live.map(|(_, port)| port),
            &home,
        );
        crate::update::spawn_update_download(
            home,
            exe,
            weir_contract::build_info::DISPLAY_VERSION,
            version,
            proxy_port,
            self.updater_tx.clone(),
        );
        cx.notify();
    }

    pub(crate) fn open_update_notes_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.update_ui.modal.is_none() {
            return;
        }
        let weak = cx.weak_entity();
        window.open_dialog(cx, move |dialog, window, _| {
            let weak_after = weak.clone();
            let weak_content = weak.clone();
            let dialog_w = 560.0_f32
                .min(window.viewport_size().width.as_f32() - 48.0)
                .max(320.0);
            dialog
                .close_button(false)
                .w(px(dialog_w))
                .centered()
                .entrance(DialogEntrance::FadeSlide)
                .overlay_closable(true)
                .keyboard(true)
                .on_close(move |_, _, cx| {
                    let _ = weak_after.update(cx, |app, cx| {
                        app.update_ui.close_modal();
                        cx.notify();
                    });
                })
                .content(move |content, _window, cx| {
                    let Some(entity) = weak_content.upgrade() else {
                        return content;
                    };
                    let app = entity.read(cx);
                    let p = palette(app.dark);
                    let Some(modal) = app.update_ui.modal.clone() else {
                        return content;
                    };
                    let rollback_version = app
                        .update_ui
                        .rollback
                        .as_ref()
                        .map(|candidate| candidate.version.clone());
                    let (title, icon) = match modal.kind {
                        UpdateModalKind::Installed => {
                            (weir_text!("新功能", "What's New"), IconName::Star)
                        }
                        UpdateModalKind::Available | UpdateModalKind::Ready => (
                            weir_text!("发现新版本", "Update available"),
                            IconName::Bell,
                        ),
                    };
                    let weak_close = weak_content.clone();
                    let header = h_flex()
                        .w_full()
                        .items_start()
                        .justify_between()
                        .gap(px(12.))
                        .child(
                            h_flex()
                                .flex_1()
                                .min_w_0()
                                .items_center()
                                .gap(px(12.))
                                .child(icon_block(icon, p, 48., 14.))
                                .child(
                                    v_flex()
                                        .flex_1()
                                        .min_w_0()
                                        .gap(px(5.))
                                        .child(
                                            div()
                                                .text_size(px(22.))
                                                .line_height(px(28.))
                                                .font_weight(FontWeight::BOLD)
                                                .text_color(p.fg)
                                                .child(title),
                                        )
                                        .child(
                                            h_flex()
                                                .items_center()
                                                .gap(px(6.))
                                                .child(version_badge(
                                                    &modal.version,
                                                    p,
                                                    p.surface,
                                                ))
                                                .child(
                                                    div()
                                                        .text_size(px(11.))
                                                        .text_color(p.muted)
                                                        .child(weir_text!(
                                                            "开发版更新日志",
                                                            "Dev release notes"
                                                        )),
                                                ),
                                        ),
                                ),
                        )
                        .child(close_icon_button(
                            "update-modal-close",
                            weir_text!("关闭更新日志", "Close release notes"),
                            p,
                            move |_, window, cx| {
                                window.close_dialog(cx);
                                let _ = weak_close.update(cx, |app, cx| {
                                    app.update_ui.close_modal();
                                    cx.notify();
                                });
                            },
                        ));

                    let notes_body: AnyElement = if modal.notes.is_empty() {
                        v_flex()
                            .w_full()
                            .rounded(px(12.))
                            .border_1()
                            .border_color(p.border)
                            .bg(p.surface)
                            .p(px(14.))
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .line_height(px(19.))
                                    .text_color(p.muted)
                                    .child(weir_text!(
                                        "此版本未附带结构化更新日志。",
                                        "No structured release notes were included for this version."
                                    )),
                            )
                            .into_any_element()
                    } else {
                        v_flex()
                            .id("update-notes-scroll")
                            .w_full()
                            .max_h(px(380.))
                            .overflow_y_scrollbar()
                            .gap(px(10.))
                            .pr(px(2.))
                            .children(modal.notes.iter().map(|section| {
                                v_flex()
                                    .w_full()
                                    .gap(px(7.))
                                    .rounded(px(12.))
                                    .border_1()
                                    .border_color(p.border)
                                    .bg(p.surface)
                                    .p(px(13.))
                                    .child(
                                        div()
                                            .text_size(px(13.))
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(p.fg)
                                            .child(section.title.clone()),
                                    )
                                    .children(section.items.iter().map(|item| {
                                        h_flex()
                                            .w_full()
                                            .items_start()
                                            .gap(px(8.))
                                            .child(
                                                div()
                                                    .flex_shrink_0()
                                                    .pt(px(7.))
                                                    .size(px(4.))
                                                    .rounded_full()
                                                    .bg(p.muted),
                                            )
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_w_0()
                                                    .text_size(px(12.5))
                                                    .line_height(px(19.))
                                                    .text_color(p.fg)
                                                    .child(item.clone()),
                                            )
                                    }))
                            }))
                            .into_any_element()
                    };

                    let weak_download = weak_content.clone();
                    let weak_restart = weak_content.clone();
                    let weak_rollback = weak_content.clone();
                    let footer: Option<AnyElement> = match modal.kind {
                        UpdateModalKind::Available => Some(
                            h_flex()
                                .w_full()
                                .justify_end()
                                .pt(px(2.))
                                .child(
                                    update_card_button(
                                        "update-modal-download",
                                        weir_text!("下载更新", "Download update").to_string(),
                                        p,
                                    )
                                    .outline()
                                    .on_click(move |_, window, cx| {
                                        window.close_dialog(cx);
                                        let _ = weak_download.update(cx, |app, cx| {
                                            app.update_ui.close_modal();
                                            app.start_update_download(cx);
                                        });
                                    })
                                    .into_any_element(),
                                )
                                .into_any_element(),
                        ),
                        UpdateModalKind::Ready => Some(
                            h_flex()
                                .w_full()
                                .justify_end()
                                .pt(px(2.))
                                .child(
                                    Button::new("update-modal-restart")
                                        .small()
                                        .primary()
                                        .h(px(28.))
                                        .px(px(12.))
                                        .rounded(px(8.))
                                        .label(weir_text!("重启更新", "Restart to update"))
                                        .on_click(move |_, window, cx| {
                                            window.close_dialog(cx);
                                            let _ = weak_restart.update(cx, |app, cx| {
                                                app.update_ui.close_modal();
                                                app.apply_ready_update_and_restart(cx);
                                            });
                                        })
                                        .into_any_element(),
                                )
                                .into_any_element(),
                        ),
                        UpdateModalKind::Installed => rollback_version.map(|rollback| {
                            let label = format!(
                                weir_text!(
                                    "遇到问题？回退到 v{}",
                                    "Having trouble? Roll back to v{}"
                                ),
                                rollback
                            );
                            h_flex()
                                .w_full()
                                .items_center()
                                .justify_between()
                                .pt(px(2.))
                                .child(
                                    div()
                                        .id("update-modal-rollback")
                                        .role(Role::Button)
                                        .aria_label(label.clone())
                                        .cursor_pointer()
                                        .rounded(px(7.))
                                        .px(px(4.))
                                        .py(px(4.))
                                        .text_size(px(11.5))
                                        .text_color(p.muted)
                                        .hover(move |style| style.text_color(p.fg).bg(p.hover))
                                        .on_click(move |_, window, cx| {
                                            window.close_dialog(cx);
                                            let weak = weak_rollback.clone();
                                            window.defer(cx, move |window, cx| {
                                                let _ = weak.update(cx, |app, cx| {
                                                    app.update_ui.close_modal();
                                                    app.open_rollback_confirm_dialog(window, cx);
                                                });
                                            });
                                        })
                                        .child(label),
                                )
                                .into_any_element()
                        }),
                    };

                    content.child(
                        v_flex()
                            .w_full()
                            .gap(px(14.))
                            .px(px(2.))
                            .pb(px(2.))
                            .child(header)
                            .child(notes_body)
                            .when_some(footer, |this, footer| {
                                this.child(div().w_full().h(px(1.)).bg(p.border)).child(footer)
                            }),
                    )
                })
        });
        cx.notify();
    }

    pub(crate) fn open_current_notes_dialog(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.update_ui.open_installed_modal() {
            self.open_update_notes_dialog(window, cx);
        }
    }

    pub(crate) fn open_update_notes_from_drawer(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let home = crate::config::runtime_home();
        if !self.update_ui.open_notes_modal(&home) {
            return;
        }
        window.close_sheet(cx);
        let weak = cx.weak_entity();
        window.defer(cx, move |window, cx| {
            let _ = weak.update(cx, |app, cx| {
                app.open_update_notes_dialog(window, cx);
            });
        });
        cx.notify();
    }

    pub(crate) fn open_rollback_confirm_dialog(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(target_version) = self
            .update_ui
            .rollback
            .as_ref()
            .map(|candidate| candidate.version.clone())
        else {
            return;
        };
        let weak = cx.weak_entity();
        window.open_dialog(cx, move |dialog, window, _| {
            let weak_cancel = weak.clone();
            let weak_confirm = weak.clone();
            let target_for_confirm = target_version.clone();
            let dialog_w = 440.0_f32
                .min(window.viewport_size().width.as_f32() - 48.0)
                .max(320.0);
            dialog
                .close_button(true)
                .w(px(dialog_w))
                .centered()
                .entrance(DialogEntrance::FadeSlide)
                .overlay_closable(true)
                .content(move |content, _window, cx| {
                    let Some(entity) = weak_cancel.upgrade() else {
                        return content;
                    };
                    let app = entity.read(cx);
                    let p = palette(app.dark);
                    let weak_confirm_button = weak_confirm.clone();
                    let target_confirm_button = target_for_confirm.clone();
                    let title = format!(
                        weir_text!(
                            "回退到上一版本 (v{})",
                            "Roll back to the previous version (v{})"
                        ),
                        target_for_confirm
                    );
                    content.child(
                        v_flex()
                            .w_full()
                            .gap(px(12.))
                            .px(px(4.))
                            .child(
                                div()
                                    .text_size(px(19.))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(p.fg)
                                    .child(title),
                            )
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .line_height(px(19.))
                                    .text_color(p.muted)
                                    .child(weir_text!(
                                        "Weir 将使用已通过 SHA-256 校验的整包快照还原 Weir.exe 与整个 bin\\ 目录，清理更新缓存并把当前版本记为稍后提醒，然后重新启动上一版本。",
                                        "Weir will restore Weir.exe and the entire bin\\ folder from a SHA-256-verified package snapshot, clear update caches, remember the abandoned version as skipped, and relaunch the previous version."
                                    )),
                            )
                            .child(
                                h_flex()
                                    .w_full()
                                    .justify_end()
                                    .gap(px(8.))
                                    .pt(px(4.))
                                    .child(
                                        Button::new("rollback-confirm-cancel")
                                            .small()
                                            .ghost()
                                            .h(px(28.))
                                            .px(px(10.))
                                            .rounded(px(8.))
                                            .label(weir_text!("取消", "Cancel"))
                                            .on_click(|_, window, cx| window.close_dialog(cx)),
                                    )
                                    .child(
                                        Button::new("rollback-confirm-apply")
                                            .small()
                                            .primary()
                                            .h(px(28.))
                                            .px(px(12.))
                                            .rounded(px(8.))
                                            .label(weir_text!("确认回退", "Roll back"))
                                            .on_click(move |_, window, cx| {
                                                window.close_dialog(cx);
                                                let _ = weak_confirm_button.update(cx, |app, cx| {
                                                    app.confirm_manual_rollback(&target_confirm_button, cx);
                                                });
                                            }),
                                    ),
                            ),
                    )
                })
        });
        cx.notify();
    }

    pub(crate) fn confirm_manual_rollback(&mut self, target_version: &str, cx: &mut Context<Self>) {
        if self.mock_mode {
            self.update_status = weir_text!(
                "演示预览不会执行整包回退",
                "Demo preview does not roll back packages"
            )
            .to_string();
            cx.notify();
            return;
        }
        let home = crate::config::runtime_home();
        let exe = std::env::current_exe().unwrap_or_default();
        let from_version = weir_contract::build_info::DISPLAY_VERSION;
        match trigger_manual_rollback(&home, &exe, from_version, target_version) {
            Ok(()) => {
                tracing::info!(
                    target: "weir::updater",
                    target = %target_version,
                    "manual rollback handoff launched; closing shell for atomic restore"
                );
                self.update_status = format!(
                    weir_text!("正在回退到 v{}…", "Rolling back to v{}…"),
                    target_version
                );
                cx.notify();
                cx.quit();
            }
            Err(_) => {
                tracing::warn!(
                    target: "weir::updater",
                    "manual rollback handoff could not be launched"
                );
                self.update_status = weir_text!(
                    "无法开始整包回退，请检查回退快照与安装目录权限后重试",
                    "Could not start package rollback. Check the rollback snapshot and install folder permissions."
                )
                .to_string();
                cx.notify();
            }
        }
    }

    pub(crate) fn on_update_available_event(&mut self, version: String, cx: &mut Context<Self>) {
        let home = crate::config::runtime_home();
        let notes = pending_notes(&home, &version);
        if self.update_ui.on_available(&home, version, notes) {
            self.update_available = self
                .update_ui
                .current_available_version()
                .map(str::to_string);
            cx.notify();
        }
    }

    pub(crate) fn on_update_ready_event(&mut self, version: String, cx: &mut Context<Self>) {
        let home = crate::config::runtime_home();
        let notes = pending_notes(&home, &version);
        self.update_ready = Some(version.clone());
        if self.update_ui.on_ready(version, notes) {
            cx.notify();
        }
    }

    fn sync_update_slots_from_offer(&mut self) {
        let Some(entry) = self.update_ui.drawer_entry() else {
            return;
        };
        match entry.stage {
            UpdateDrawerStage::Available | UpdateDrawerStage::Failed => {
                self.update_available = Some(entry.version);
                self.update_ready = None;
            }
            UpdateDrawerStage::Ready => {
                self.update_ready = Some(entry.version);
                self.update_available = None;
            }
            UpdateDrawerStage::Downloading => {}
        }
    }

    pub(crate) fn on_manual_update_available_event(
        &mut self,
        version: String,
        cx: &mut Context<Self>,
    ) {
        let home = crate::config::runtime_home();
        let notes = pending_notes(&home, &version);
        self.update_ui.clear_dismissed_for_manual_check(&home);
        self.update_ui.on_manual_available(&home, version, notes);
        self.sync_update_slots_from_offer();
        cx.notify();
    }

    pub(crate) fn on_manual_update_ready_event(&mut self, version: String, cx: &mut Context<Self>) {
        let home = crate::config::runtime_home();
        let notes = pending_notes(&home, &version);
        self.update_ui.clear_dismissed_for_manual_check(&home);
        self.update_ui.on_manual_ready(version, notes);
        self.sync_update_slots_from_offer();
        cx.notify();
    }

    pub(crate) fn on_update_download_progress(
        &mut self,
        version: String,
        downloaded: u64,
        total: u64,
        cx: &mut Context<Self>,
    ) {
        if self
            .update_ui
            .on_download_progress(&version, downloaded, total)
        {
            self.update_status = download_status_line(&version, downloaded, total, false);
            cx.notify();
        }
    }

    pub(crate) fn on_update_verifying(&mut self, version: String, cx: &mut Context<Self>) {
        if self.update_ui.on_verifying(&version) {
            self.update_status = download_status_line(&version, 0, 0, true);
            cx.notify();
        }
    }

    pub(crate) fn on_update_download_failed(
        &mut self,
        version: String,
        kind: CheckErrorKind,
        detail: String,
        cx: &mut Context<Self>,
    ) {
        let home = crate::config::runtime_home();
        let reason = crate::update::update_failure_reason(kind, &detail);
        if self.update_ui.on_download_failed(&home, &version, reason) {
            self.update_available = Some(version);
            self.update_ready = None;
            self.update_status = crate::update::update_failure_status(kind).to_string();
            cx.notify();
        }
    }

    pub(crate) fn dismiss_update_failure(&mut self, cx: &mut Context<Self>) {
        if self.update_ui.dismiss_failed() {
            self.update_available = None;
            self.update_ready = None;
            self.update_status = String::new();
            cx.notify();
        }
    }

    pub(crate) fn floating_update_card_allowed(
        &self,
        capsule_present: bool,
        overview_page: bool,
        viewport_height: f32,
    ) -> bool {
        update_card_should_float(
            &self.update_ui.card,
            self.update_ui.hidden,
            capsule_present,
            overview_page,
            viewport_height,
        )
    }

    pub(crate) fn render_update_card(
        &self,
        compact: bool,
        capsule_present: bool,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        if !self.update_ui.card_is_visible() {
            return None;
        }
        let p = palette(self.dark);
        let weak = cx.weak_entity();
        let width = if compact {
            CARD_WIDTH_COMPACT
        } else {
            CARD_WIDTH
        };
        let placement = update_card_overlay_placement(compact, capsule_present);
        let card = match &self.update_ui.card {
            UpdateCardState::Hidden => return None,
            UpdateCardState::WhatsNew { version, .. } => {
                let weak_close = weak.clone();
                let weak_view = weak.clone();
                v_flex()
                    .w_full()
                    .gap(px(10.))
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .gap(px(10.))
                            .child(icon_block(IconName::Star, p, 34., 10.))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_size(px(13.))
                                    .line_height(px(18.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(p.fg)
                                    .child(format!(
                                        weir_text!(
                                            "您当前使用的是版本 {}",
                                            "You're now on version {}"
                                        ),
                                        version
                                    )),
                            ),
                    )
                    .child(
                        h_flex()
                            .w_full()
                            .justify_end()
                            .gap(px(6.))
                            .child(
                                update_card_button(
                                    "update-card-whats-new-close",
                                    weir_text!("关闭", "Close").to_string(),
                                    p,
                                )
                                .ghost()
                                .on_click(move |_, _window, cx| {
                                    let _ = weak_close.update(cx, |app, cx| {
                                        let home = crate::config::runtime_home();
                                        if app.update_ui.acknowledge_whats_new(&home) {
                                            cx.notify();
                                        }
                                    });
                                }),
                            )
                            .child(
                                update_card_button(
                                    "update-card-whats-new-view",
                                    weir_text!("查看新功能", "See what's new").to_string(),
                                    p,
                                )
                                .outline()
                                .on_click(move |_, window, cx| {
                                    let opened = weak_view.update(cx, |app, cx| {
                                        let home = crate::config::runtime_home();
                                        let opened = app.update_ui.open_whats_new_modal(&home);
                                        if opened {
                                            cx.notify();
                                        }
                                        opened
                                    });
                                    if opened.unwrap_or(false) {
                                        let weak = weak_view.clone();
                                        let _ = weak.update(cx, |app, cx| {
                                            app.open_update_notes_dialog(window, cx);
                                        });
                                    }
                                }),
                            ),
                    )
            }
            UpdateCardState::Available { version, .. } => {
                let weak_close = weak.clone();
                let weak_view = weak.clone();
                let weak_download = weak.clone();
                v_flex()
                    .w_full()
                    .gap(px(10.))
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .gap(px(10.))
                            .child(icon_block(IconName::Bell, p, 34., 10.))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_size(px(13.))
                                    .line_height(px(18.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(p.fg)
                                    .child(format!(
                                        weir_text!("发现开发版 v{}", "Dev build v{} available"),
                                        version
                                    )),
                            ),
                    )
                    .child(
                        h_flex()
                            .w_full()
                            .justify_end()
                            .gap(px(6.))
                            .child(
                                update_card_button(
                                    "update-card-available-close",
                                    weir_text!("关闭", "Close").to_string(),
                                    p,
                                )
                                .ghost()
                                .on_click(move |_, _window, cx| {
                                    let _ = weak_close.update(cx, |app, cx| {
                                        let home = crate::config::runtime_home();
                                        if app.update_ui.dismiss_available(&home) {
                                            app.update_available = None;
                                            cx.notify();
                                        }
                                    });
                                }),
                            )
                            .child(
                                update_card_button(
                                    "update-card-available-view",
                                    weir_text!("查看更新", "View update").to_string(),
                                    p,
                                )
                                .ghost()
                                .on_click(move |_, window, cx| {
                                    let weak = weak_view.clone();
                                    let opened = weak.update(cx, |app, cx| {
                                        let home = crate::config::runtime_home();
                                        let opened = app.update_ui.open_notes_modal(&home);
                                        if opened {
                                            cx.notify();
                                        }
                                        opened
                                    });
                                    if opened.unwrap_or(false) {
                                        let _ = weak.update(cx, |app, cx| {
                                            app.open_update_notes_dialog(window, cx);
                                        });
                                    }
                                }),
                            )
                            .child(
                                update_card_button(
                                    "update-card-available-download",
                                    weir_text!("下载更新", "Download update").to_string(),
                                    p,
                                )
                                .outline()
                                .on_click(move |_, _window, cx| {
                                    let _ = weak_download.update(cx, |app, cx| {
                                        app.start_update_download(cx);
                                    });
                                }),
                            ),
                    )
            }
            UpdateCardState::Downloading {
                version,
                downloaded,
                total,
                verifying,
            } => {
                let weak_hide = weak.clone();
                let status = download_status_line(version, *downloaded, *total, *verifying);
                let ratio = if *verifying {
                    1.0
                } else if *total > 0 {
                    (*downloaded as f32 / *total as f32).clamp(0.0, 1.0)
                } else {
                    0.0
                };
                v_flex()
                    .w_full()
                    .gap(px(10.))
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .gap(px(10.))
                            .child(loader_icon_block(
                                self.dot_matrix_update.clone(),
                                p,
                                34.,
                                10.,
                            ))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_size(px(13.))
                                    .line_height(px(18.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(p.fg)
                                    .child(status.clone()),
                            ),
                    )
                    .child(
                        div()
                            .w_full()
                            .h(px(4.))
                            .rounded_full()
                            .bg(p.track)
                            .overflow_hidden()
                            .child(div().h_full().w(relative(ratio)).rounded_full().bg(p.fg)),
                    )
                    .child(
                        h_flex().w_full().justify_end().child(
                            update_card_button(
                                "update-card-downloading-hide",
                                weir_text!("隐藏", "Hide").to_string(),
                                p,
                            )
                            .ghost()
                            .on_click(move |_, _window, cx| {
                                let _ = weak_hide.update(cx, |app, cx| {
                                    if app.update_ui.hide_card() {
                                        cx.notify();
                                    }
                                });
                            }),
                        ),
                    )
            }
            UpdateCardState::Failed { version, reason } => {
                let weak_close = weak.clone();
                let weak_retry = weak.clone();
                v_flex()
                    .w_full()
                    .gap(px(10.))
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .gap(px(10.))
                            .child(icon_block(IconName::TriangleAlert, p, 34., 10.))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_size(px(13.))
                                    .line_height(px(18.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(p.fg)
                                    .child(format!(
                                        weir_text!("下载失败 · v{}", "Download failed · v{}"),
                                        version
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .w_full()
                            .min_w_0()
                            .text_size(px(11.5))
                            .line_height(px(16.))
                            .text_color(p.red)
                            .child(reason.clone()),
                    )
                    .child(
                        h_flex()
                            .w_full()
                            .justify_end()
                            .gap(px(6.))
                            .child(
                                update_card_button(
                                    "update-card-failed-close",
                                    weir_text!("关闭", "Close").to_string(),
                                    p,
                                )
                                .ghost()
                                .on_click(move |_, _window, cx| {
                                    let _ = weak_close.update(cx, |app, cx| {
                                        app.dismiss_update_failure(cx);
                                    });
                                }),
                            )
                            .child(
                                update_card_button(
                                    "update-card-failed-retry",
                                    weir_text!("重试下载", "Retry download").to_string(),
                                    p,
                                )
                                .primary()
                                .on_click(move |_, _window, cx| {
                                    let _ = weak_retry.update(cx, |app, cx| {
                                        app.start_update_download(cx);
                                    });
                                }),
                            ),
                    )
            }
            UpdateCardState::Ready { version, .. } => {
                let weak_later = weak.clone();
                let weak_view = weak.clone();
                let weak_restart = weak.clone();
                v_flex()
                    .w_full()
                    .gap(px(10.))
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .gap(px(10.))
                            .child(icon_block(IconName::Check, p, 34., 10.))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_size(px(13.))
                                    .line_height(px(18.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(p.fg)
                                    .child(format!(
                                        weir_text!("开发版 v{} 已就绪", "Dev build v{} is ready"),
                                        version
                                    )),
                            ),
                    )
                    .child(
                        h_flex()
                            .w_full()
                            .justify_end()
                            .gap(px(6.))
                            .child(
                                update_card_button(
                                    "update-card-ready-later",
                                    weir_text!("稍后", "Later").to_string(),
                                    p,
                                )
                                .ghost()
                                .on_click(move |_, _window, cx| {
                                    let _ = weak_later.update(cx, |app, cx| {
                                        if app.update_ui.defer_ready() {
                                            cx.notify();
                                        }
                                    });
                                }),
                            )
                            .child(
                                update_card_button(
                                    "update-card-ready-view",
                                    weir_text!("查看更新", "View update").to_string(),
                                    p,
                                )
                                .ghost()
                                .on_click(move |_, window, cx| {
                                    let weak = weak_view.clone();
                                    let opened = weak.update(cx, |app, cx| {
                                        let home = crate::config::runtime_home();
                                        let opened = app.update_ui.open_notes_modal(&home);
                                        if opened {
                                            cx.notify();
                                        }
                                        opened
                                    });
                                    if opened.unwrap_or(false) {
                                        let _ = weak.update(cx, |app, cx| {
                                            app.open_update_notes_dialog(window, cx);
                                        });
                                    }
                                }),
                            )
                            .child(
                                update_card_button(
                                    "update-card-ready-restart",
                                    weir_text!("重启更新", "Restart to update").to_string(),
                                    p,
                                )
                                .primary()
                                .on_click(move |_, _window, cx| {
                                    let _ = weak_restart.update(cx, |app, cx| {
                                        app.apply_ready_update_and_restart(cx);
                                    });
                                }),
                            ),
                    )
            }
        };
        let animation_key = update_card_animation_key(&self.update_ui.card);
        let motion_ms = crate::motion_polish::effective_motion_ms(
            crate::motion_polish::OVERLAY_MS,
            self.settings.reduce_motion,
        );
        let shadow = BoxShadow::new(
            px(0.),
            px(6.),
            p.overlay.opacity(if self.dark { 0.36 } else { 0.16 }),
        )
        .blur_radius(px(18.));
        Some(
            div()
                .id("update-floating-card")
                .absolute()
                .right(px(placement.right))
                .bottom(px(placement.bottom))
                .w(px(width))
                .rounded(px(12.))
                .border_1()
                .border_color(p.border)
                .bg(p.bg)
                .shadow(vec![shadow])
                .py(px(10.))
                .px(px(12.))
                .child(card)
                .with_animation(
                    ("weir-update-card", animation_key),
                    Animation::new(Duration::from_millis(motion_ms))
                        .with_easing(|t| 1.0 - (1.0 - t).powi(3)),
                    move |this, delta| {
                        this.opacity(0.55 + 0.45 * delta)
                            .bottom(px(placement.bottom - 6. * (1. - delta)))
                    },
                )
                .into_any_element(),
        )
    }

    pub(crate) fn render_advanced_update_notes(
        &self,
        p: Palette,
        weak: WeakEntity<WeirApp>,
    ) -> AnyElement {
        let has_notes = !self.update_ui.current_notes.is_empty();
        v_flex()
            .w_full()
            .gap(px(2.))
            .child(
                div()
                    .text_size(px(13.))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(p.fg)
                    .child(weir_text!("当前版本更新日志", "Current release notes")),
            )
            .child(
                div()
                    .text_size(px(10.5))
                    .line_height(px(14.))
                    .text_color(p.muted)
                    .child(weir_text!(
                        "随时重看已安装版本的更新内容",
                        "Re-read what changed in the installed build"
                    )),
            )
            .child(
                h_flex().w_full().justify_end().pt(px(2.)).child(
                    Button::new("advanced-view-update-notes")
                        .small()
                        .outline()
                        .h(px(26.))
                        .px(px(9.))
                        .rounded(px(8.))
                        .label(weir_text!("查看更新日志", "View release notes"))
                        .disabled(!has_notes)
                        .on_click(move |_, window, cx| {
                            let _ = weak.update(cx, |app, cx| {
                                app.open_current_notes_dialog(window, cx);
                            });
                        }),
                ),
            )
            .into_any_element()
    }

    pub(crate) fn render_advanced_rollback(
        &self,
        p: Palette,
        weak: WeakEntity<WeirApp>,
    ) -> Option<AnyElement> {
        let candidate = self.update_ui.rollback.as_ref()?;
        let target = candidate.version.clone();
        let label = format!(
            weir_text!(
                "回退到上一版本 (v{})",
                "Roll back to the previous version (v{})"
            ),
            target
        );
        let weak_button = weak.clone();
        Some(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .gap(px(10.))
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .gap(px(2.))
                        .child(
                            div()
                                .text_size(px(13.))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(p.fg)
                                .child(weir_text!("版本回退", "Version rollback")),
                        )
                        .child(
                            div()
                                .text_size(px(10.5))
                                .line_height(px(14.))
                                .text_color(p.muted)
                                .child(weir_text!(
                                    "SHA-256 整包快照一键恢复",
                                    "Restore via SHA-256 package snapshot"
                                )),
                        ),
                )
                .child(
                    Button::new("advanced-rollback-apply")
                        .small()
                        .outline()
                        .h(px(26.))
                        .px(px(9.))
                        .rounded(px(8.))
                        .label(label.clone())
                        .tooltip(label)
                        .on_click(move |_, window, cx| {
                            let _ = weak_button.update(cx, |app, cx| {
                                app.open_rollback_confirm_dialog(window, cx);
                            });
                        }),
                )
                .into_any_element(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{
        UpdateCardState, UpdateModalKind, UpdateUiState, download_status_line,
        update_card_reserve_height, update_card_should_float,
    };
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};
    use weir_contract::weir_text;
    use weir_updater::{ReleaseNoteSection, load_skipped_version, load_whats_new};

    fn temp_home(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "weir-update-ui-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).expect("create temp update ui home");
        dir
    }

    fn notes() -> Vec<ReleaseNoteSection> {
        vec![
            ReleaseNoteSection {
                title: "What's new".into(),
                items: vec!["Right-corner update card".into()],
            },
            ReleaseNoteSection {
                title: "Fixes".into(),
                items: vec!["Port apply state machine".into()],
            },
        ]
    }

    #[test]
    fn four_card_states_and_modal_lifecycle_transition_without_network() {
        let home = temp_home("four-states");
        let mut state = UpdateUiState::load(&home, "0.3.2-dev-1", false, false, true);
        assert_eq!(state.card, UpdateCardState::Hidden);
        assert!(state.on_available(&home, "0.3.3-dev-2".into(), notes()));
        assert!(matches!(
            state.card,
            UpdateCardState::Available { ref version, .. } if version == "0.3.3-dev-2"
        ));
        assert!(
            state.open_notes_modal(&home),
            "view update opens the centered notes modal"
        );
        assert_eq!(
            state.modal.as_ref().map(|modal| modal.kind),
            Some(UpdateModalKind::Available)
        );
        assert!(state.begin_download("0.3.3-dev-2"));
        assert!(matches!(
            state.card,
            UpdateCardState::Downloading { ref version, downloaded: 0, total: 0, verifying: false }
                if version == "0.3.3-dev-2"
        ));
        assert_eq!(
            download_status_line("0.3.3-dev-2", 48, 100, false),
            format!(
                weir_text!(
                    "正在下载开发版 v{} · {}%",
                    "Downloading dev build v{} · {}%"
                ),
                "0.3.3-dev-2", 48
            )
        );
        assert!(state.on_download_progress("0.3.3-dev-2", 48, 100));
        assert!(state.on_verifying("0.3.3-dev-2"));
        assert_eq!(
            download_status_line("0.3.3-dev-2", 48, 100, true),
            weir_text!("正在校验签名...", "Verifying signature...")
        );
        assert!(state.hide_card());
        assert!(!state.card_is_visible());
        assert!(state.on_ready("0.3.3-dev-2".into(), notes()));
        assert!(
            !state.hidden,
            "ready state becomes visible after a hidden download"
        );
        assert!(matches!(
            state.card,
            UpdateCardState::Ready { ref version, .. } if version == "0.3.3-dev-2"
        ));
        assert!(state.defer_ready());
        assert!(!state.card_is_visible());
        state.close_modal();
        assert!(state.modal.is_none());
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn whats_new_card_ack_persists_and_never_replays_after_reopen() {
        let home = temp_home("whats-new-ack");
        weir_updater::record_whats_new_pending(&home, "0.3.3-dev-2", "zh", &notes())
            .expect("write pending whats new");
        assert_eq!(
            load_whats_new(&home).expect("record").version,
            "0.3.3-dev-2"
        );
        let mut first = UpdateUiState::load(&home, "0.3.3-dev-2", false, false, true);
        assert!(matches!(
            first.card,
            UpdateCardState::WhatsNew { ref version, .. } if version == "0.3.3-dev-2"
        ));
        assert_eq!(
            first.current_notes,
            notes(),
            "installed current-version notes remain available in settings"
        );
        assert!(first.open_whats_new_modal(&home));
        assert_eq!(
            first.modal.as_ref().map(|modal| modal.kind),
            Some(UpdateModalKind::Installed)
        );
        assert_eq!(first.card, UpdateCardState::Hidden);
        let persisted = load_whats_new(&home).expect("whats_new persisted");
        assert!(!persisted.pending_show);
        assert_eq!(persisted.acknowledged_version, "0.3.3-dev-2");
        assert_eq!(persisted.release_notes, notes());

        let reopened = UpdateUiState::load(&home, "0.3.3-dev-2", false, false, true);
        assert_eq!(
            reopened.card,
            UpdateCardState::Hidden,
            "reopening the app after acknowledgment must not replay the card"
        );
        assert_eq!(
            reopened.current_notes,
            notes(),
            "settings can still re-open the installed release notes"
        );
        assert!(
            UpdateUiState::load(&home, "0.3.2-dev-1", false, false, true).card
                == UpdateCardState::Hidden,
            "a different running version never shows stale What's New notes"
        );
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn update_card_yields_to_bottom_capsule_and_keeps_overview_clear() {
        let passive = UpdateCardState::WhatsNew {
            version: "0.3.2-dev-35".into(),
            notes: notes(),
        };
        let available = UpdateCardState::Available {
            version: "0.3.3-dev-36".into(),
            notes: notes(),
        };
        let ready = UpdateCardState::Ready {
            version: "0.3.3-dev-36".into(),
            notes: notes(),
        };
        let downloading = UpdateCardState::Downloading {
            version: "0.3.3-dev-36".into(),
            downloaded: 0,
            total: 0,
            verifying: false,
        };
        for card in [&passive, &available, &ready] {
            assert!(update_card_should_float(card, false, false, true, 740.));
            assert!(
                update_card_should_float(card, false, true, true, 740.),
                "capsule avoidance raises the floating card instead of hiding it"
            );
            assert!(!update_card_should_float(card, false, false, true, 739.));
            assert!(!update_card_should_float(card, true, false, true, 740.));
            assert_eq!(update_card_reserve_height(card), 112.);
            assert!(update_card_should_float(card, false, false, true, 999.));
        }
        assert_eq!(update_card_reserve_height(&downloading), 126.);
        assert!(!update_card_should_float(
            &downloading,
            false,
            false,
            true,
            740.
        ));
        assert!(update_card_should_float(
            &downloading,
            false,
            false,
            true,
            760.
        ));
        assert!(update_card_should_float(
            &downloading,
            false,
            false,
            false,
            640.
        ));
        assert!(update_card_should_float(
            &downloading,
            false,
            true,
            false,
            760.
        ));
        assert_eq!(
            update_card_reserve_height(&UpdateCardState::Hidden),
            0.,
            "hidden cards never reserve layout space"
        );
        assert!(!update_card_should_float(
            &UpdateCardState::Hidden,
            false,
            false,
            false,
            740.
        ));
    }

    #[test]
    fn cached_available_card_restores_once_and_dismiss_skips_automatic_replay() {
        let home = temp_home("cached-available");
        weir_updater::save_pending_release(&home, "0.3.3-dev-2", "zh", "notes", &notes())
            .expect("cache pending release");
        let restored = UpdateUiState::load(&home, "0.3.2-dev-1", false, false, true);
        assert!(matches!(
            restored.card,
            UpdateCardState::Available { ref version, .. } if version == "0.3.3-dev-2"
        ));
        let mut dismissed = restored;
        assert!(dismissed.dismiss_available(&home));
        assert_eq!(dismissed.card, UpdateCardState::Hidden);
        assert_eq!(load_skipped_version(&home).as_deref(), Some("0.3.3-dev-2"));
        let after_restart = UpdateUiState::load(&home, "0.3.2-dev-1", false, false, true);
        assert_eq!(after_restart.card, UpdateCardState::Hidden);
        let simulated = UpdateUiState::load(&home, "0.3.2-dev-1", false, true, true);
        assert_eq!(
            simulated.card,
            UpdateCardState::Hidden,
            "skipped version stays hidden until a manual check or a newer release"
        );
        let _ = fs::remove_dir_all(&home);
    }
}
