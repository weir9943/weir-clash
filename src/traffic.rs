use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use gpui_kit::component::{
    ActiveTheme as _, Icon, IconName, SelectionKey, h_flex,
    scroll::ScrollableElement as _,
    table::{Column, ColumnSort, TableDelegate, TableState},
    v_flex,
};
use gpui_kit::*;

use crate::app::{WeirApp, is_compact};
use crate::mock::{ConnectionRow, Snapshot, format_bytes, format_duration};
use crate::theme::{MONO_FAMILY, Palette, palette, tnum};
use crate::widgets::{sans_title, search_input};
use weir_contract::{ConnectionSnapshot, weir_text};

const SCROLL_LOCK_MS: u64 = 450;
const TRAFFIC_ROW_PAD_X: f32 = 14.;
const TRAFFIC_COL_GAP: f32 = 10.;
const TRAFFIC_COMPACT_COL_GAP: f32 = 8.;
const TRAFFIC_FLEX_HOST: f32 = 3.0;
const TRAFFIC_FLEX_PROCESS: f32 = 1.5;
const TRAFFIC_FLEX_RULE: f32 = 2.5;
const TRAFFIC_NETWORK_WIDTH: f32 = 64.;
const TRAFFIC_UPLOAD_WIDTH: f32 = 88.;
const TRAFFIC_DOWNLOAD_WIDTH: f32 = 96.;
const TRAFFIC_DURATION_WIDTH: f32 = 72.;
const TRAFFIC_CLOSE_WIDTH: f32 = 44.;
const TRAFFIC_COMPACT_UPLOAD_WIDTH: f32 = 76.;
const TRAFFIC_COMPACT_DOWNLOAD_WIDTH: f32 = 84.;
const TRAFFIC_COMPACT_DURATION_WIDTH: f32 = 64.;
const TRAFFIC_COMPACT_CLOSE_WIDTH: f32 = 40.;

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct TrafficColumnWidths {
    pub container_width: f32,
    pub inner_width: f32,
    pub host: f32,
    pub process: f32,
    pub rule: f32,
    pub network: f32,
    pub upload: f32,
    pub download: f32,
    pub duration: f32,
    pub close: f32,
    pub gap: f32,
    pub columns: usize,
    pub right_gap: f32,
}

#[cfg(test)]
impl TrafficColumnWidths {
    pub(crate) fn column_sum(&self) -> f32 {
        self.host
            + self.process
            + self.rule
            + self.network
            + self.upload
            + self.download
            + self.duration
            + self.close
    }

    pub(crate) fn total_width(&self) -> f32 {
        self.column_sum()
            + self.gap * self.columns.saturating_sub(1) as f32
            + TRAFFIC_ROW_PAD_X * 2.0
    }
}

#[cfg(test)]
pub(crate) fn traffic_column_widths(compact: bool, container_width: f32) -> TrafficColumnWidths {
    let gap = if compact {
        TRAFFIC_COMPACT_COL_GAP
    } else {
        TRAFFIC_COL_GAP
    };
    let columns: usize = if compact { 6 } else { 8 };
    let network = if compact { 0.0 } else { TRAFFIC_NETWORK_WIDTH };
    let upload = if compact {
        TRAFFIC_COMPACT_UPLOAD_WIDTH
    } else {
        TRAFFIC_UPLOAD_WIDTH
    };
    let download = if compact {
        TRAFFIC_COMPACT_DOWNLOAD_WIDTH
    } else {
        TRAFFIC_DOWNLOAD_WIDTH
    };
    let duration = if compact {
        TRAFFIC_COMPACT_DURATION_WIDTH
    } else {
        TRAFFIC_DURATION_WIDTH
    };
    let close = if compact {
        TRAFFIC_COMPACT_CLOSE_WIDTH
    } else {
        TRAFFIC_CLOSE_WIDTH
    };
    let process_weight = if compact { 0.0 } else { TRAFFIC_FLEX_PROCESS };
    let total_weight = TRAFFIC_FLEX_HOST + process_weight + TRAFFIC_FLEX_RULE;
    let inner_width = (container_width - TRAFFIC_ROW_PAD_X * 2.0).max(0.0);
    let gaps_width = gap * columns.saturating_sub(1) as f32;
    let fixed_width = network + upload + download + duration + close;
    let flex_space = (inner_width - fixed_width - gaps_width).max(0.0);
    let host = flex_space * TRAFFIC_FLEX_HOST / total_weight;
    let process = flex_space * process_weight / total_weight;
    let rule = flex_space * TRAFFIC_FLEX_RULE / total_weight;
    let mut layout = TrafficColumnWidths {
        container_width,
        inner_width,
        host,
        process,
        rule,
        network,
        upload,
        download,
        duration,
        close,
        gap,
        columns,
        right_gap: 0.0,
    };
    layout.right_gap = (container_width - layout.total_width()).max(0.0);
    layout
}

fn traffic_flex_cell(weight: f32, child: impl IntoElement) -> impl IntoElement {
    h_flex().flex_1().flex_grow(weight).min_w_0().child(child)
}

fn traffic_fixed_cell(width: f32, child: impl IntoElement) -> impl IntoElement {
    h_flex()
        .w(px(width))
        .flex_shrink_0()
        .min_w_0()
        .justify_end()
        .child(child)
}

fn render_traffic_header(p: Palette, compact: bool) -> AnyElement {
    let gap = if compact {
        TRAFFIC_COMPACT_COL_GAP
    } else {
        TRAFFIC_COL_GAP
    };
    let mut cells = Vec::new();
    cells.push(
        traffic_flex_cell(
            TRAFFIC_FLEX_HOST,
            div().min_w_0().truncate().child(weir_text!("主机", "Host")),
        )
        .into_any_element(),
    );
    if !compact {
        cells.push(
            traffic_flex_cell(
                TRAFFIC_FLEX_PROCESS,
                div()
                    .min_w_0()
                    .truncate()
                    .child(weir_text!("进程", "Process")),
            )
            .into_any_element(),
        );
    }
    cells.push(
        traffic_flex_cell(
            TRAFFIC_FLEX_RULE,
            div().min_w_0().truncate().child(weir_text!("规则", "Rule")),
        )
        .into_any_element(),
    );
    if !compact {
        cells.push(
            traffic_fixed_cell(
                TRAFFIC_NETWORK_WIDTH,
                div()
                    .min_w_0()
                    .truncate()
                    .child(weir_text!("协议", "Protocol")),
            )
            .into_any_element(),
        );
    }
    cells.push(
        traffic_fixed_cell(
            if compact {
                TRAFFIC_COMPACT_UPLOAD_WIDTH
            } else {
                TRAFFIC_UPLOAD_WIDTH
            },
            div().child(weir_text!("上传", "Upload")),
        )
        .into_any_element(),
    );
    cells.push(
        traffic_fixed_cell(
            if compact {
                TRAFFIC_COMPACT_DOWNLOAD_WIDTH
            } else {
                TRAFFIC_DOWNLOAD_WIDTH
            },
            div().child(weir_text!("下载", "Download")),
        )
        .into_any_element(),
    );
    cells.push(
        traffic_fixed_cell(
            if compact {
                TRAFFIC_COMPACT_DURATION_WIDTH
            } else {
                TRAFFIC_DURATION_WIDTH
            },
            div().child(weir_text!("时长", "Duration")),
        )
        .into_any_element(),
    );
    cells.push(
        traffic_fixed_cell(
            if compact {
                TRAFFIC_COMPACT_CLOSE_WIDTH
            } else {
                TRAFFIC_CLOSE_WIDTH
            },
            div(),
        )
        .into_any_element(),
    );
    h_flex()
        .w_full()
        .h(px(34.))
        .flex_shrink_0()
        .items_center()
        .gap(px(gap))
        .px(px(TRAFFIC_ROW_PAD_X))
        .border_b_1()
        .border_color(p.border)
        .text_size(px(10.5))
        .font_weight(FontWeight::MEDIUM)
        .text_color(p.muted)
        .children(cells)
        .into_any_element()
}

fn render_traffic_row(
    conn: &ConnectionRow,
    compact: bool,
    p: Palette,
    weak: &WeakEntity<WeirApp>,
) -> AnyElement {
    let gap = if compact {
        TRAFFIC_COMPACT_COL_GAP
    } else {
        TRAFFIC_COL_GAP
    };
    let mut cells = Vec::new();
    cells.push(
        traffic_flex_cell(
            TRAFFIC_FLEX_HOST,
            div()
                .min_w_0()
                .truncate()
                .text_size(px(12.))
                .text_color(p.fg)
                .child(conn.host.clone()),
        )
        .into_any_element(),
    );
    if !compact {
        cells.push(
            traffic_flex_cell(
                TRAFFIC_FLEX_PROCESS,
                div()
                    .min_w_0()
                    .truncate()
                    .text_size(px(11.5))
                    .text_color(p.muted)
                    .child(conn.process.clone()),
            )
            .into_any_element(),
        );
    }
    cells.push(
        traffic_flex_cell(
            TRAFFIC_FLEX_RULE,
            div()
                .min_w_0()
                .truncate()
                .text_size(px(11.))
                .text_color(p.muted)
                .child(conn.rule.clone()),
        )
        .into_any_element(),
    );
    if !compact {
        cells.push(
            traffic_fixed_cell(
                TRAFFIC_NETWORK_WIDTH,
                div()
                    .min_w_0()
                    .truncate()
                    .font_family(MONO_FAMILY)
                    .text_size(px(10.5))
                    .text_color(p.muted)
                    .child(conn.network.clone()),
            )
            .into_any_element(),
        );
    }
    cells.push(
        traffic_fixed_cell(
            if compact {
                TRAFFIC_COMPACT_UPLOAD_WIDTH
            } else {
                TRAFFIC_UPLOAD_WIDTH
            },
            div()
                .font_family(MONO_FAMILY)
                .font_features(tnum())
                .text_size(px(11.5))
                .text_color(p.fg)
                .child(format_bytes(conn.upload)),
        )
        .into_any_element(),
    );
    cells.push(
        traffic_fixed_cell(
            if compact {
                TRAFFIC_COMPACT_DOWNLOAD_WIDTH
            } else {
                TRAFFIC_DOWNLOAD_WIDTH
            },
            div()
                .font_family(MONO_FAMILY)
                .font_features(tnum())
                .text_size(px(11.5))
                .text_color(p.fg)
                .child(format_bytes(conn.download)),
        )
        .into_any_element(),
    );
    cells.push(
        traffic_fixed_cell(
            if compact {
                TRAFFIC_COMPACT_DURATION_WIDTH
            } else {
                TRAFFIC_DURATION_WIDTH
            },
            div()
                .font_family(MONO_FAMILY)
                .font_features(tnum())
                .text_size(px(11.))
                .text_color(p.muted)
                .child(format_duration(conn.duration_secs)),
        )
        .into_any_element(),
    );
    let weak = weak.clone();
    let conn_id = conn.conn_id.clone();
    let close = div()
        .id(SharedString::from(format!("close-conn:{conn_id}")))
        .role(Role::Button)
        .aria_label(weir_text!("关闭连接", "Close connection"))
        .cursor_pointer()
        .flex()
        .items_center()
        .justify_center()
        .size(px(24.))
        .rounded(px(6.))
        .text_color(p.muted)
        .hover(move |style| style.bg(p.hover).text_color(p.red))
        .on_click(move |_, _window, cx| {
            let conn_id = conn_id.clone();
            let _ = weak.update(cx, |app, cx| {
                app.close_connection(conn_id, cx);
            });
        })
        .child(Icon::new(IconName::Close).text_size(px(12.)));
    cells.push(
        traffic_fixed_cell(
            if compact {
                TRAFFIC_COMPACT_CLOSE_WIDTH
            } else {
                TRAFFIC_CLOSE_WIDTH
            },
            close,
        )
        .into_any_element(),
    );
    h_flex()
        .id(SharedString::from(format!("traffic-row:{}", conn.conn_id)))
        .w_full()
        .h(px(34.))
        .flex_shrink_0()
        .items_center()
        .gap(px(gap))
        .px(px(TRAFFIC_ROW_PAD_X))
        .border_b_1()
        .border_color(p.border)
        .hover(move |style| style.bg(p.hover))
        .children(cells)
        .into_any_element()
}

fn render_traffic_empty(p: Palette, filtered: bool) -> AnyElement {
    v_flex()
        .flex_1()
        .min_h_0()
        .w_full()
        .items_center()
        .justify_center()
        .gap(px(6.))
        .text_size(px(13.))
        .text_color(p.muted)
        .child(if filtered {
            weir_text!("没有匹配的连接", "No matching connections")
        } else {
            weir_text!("暂无活动连接", "No active connections")
        })
        .child(
            div()
                .text_size(px(11.))
                .text_color(p.faint)
                .child(if filtered {
                    weir_text!(
                        "换个主机、进程或规则关键词试试。",
                        "Try a different host, process, or rule keyword."
                    )
                } else {
                    weir_text!(
                        "有流量经过时，连接会实时显示在这里。",
                        "Connections show up here live as traffic flows."
                    )
                }),
        )
        .into_any_element()
}

pub struct ConnectionsDelegate {
    /// Display order rows. Frozen (hover/scroll) keeps surviving row order while
    /// numeric fields update in place; unfrozen follows the controller order.
    all: Vec<ConnectionRow>,
    visible: Vec<usize>,
    filter: String,
    filter_query: String,
    filter_keys: Vec<String>,
    filter_keys_dirty: bool,
    compact: bool,
    columns: Vec<Column>,
    weak_app: Option<WeakEntity<WeirApp>>,
    next_row_id: u64,
    hovered: bool,
    scroll_lock_until: Option<Instant>,
    frozen: bool,
}

fn live_row(snapshot: &ConnectionSnapshot, id: u64) -> ConnectionRow {
    ConnectionRow {
        id,
        conn_id: snapshot.id.clone(),
        host: snapshot.host.clone(),
        process: snapshot.process.clone(),
        rule: snapshot.rule.clone(),
        network: snapshot.network.clone(),
        upload: snapshot.upload,
        download: snapshot.download,
        duration_secs: snapshot.duration_secs,
    }
}

fn update_row(row: &mut ConnectionRow, snapshot: &ConnectionSnapshot) -> bool {
    let mut metadata_changed = false;
    if row.host != snapshot.host {
        row.host.clone_from(&snapshot.host);
        metadata_changed = true;
    }
    if row.process != snapshot.process {
        row.process.clone_from(&snapshot.process);
        metadata_changed = true;
    }
    if row.rule != snapshot.rule {
        row.rule.clone_from(&snapshot.rule);
        metadata_changed = true;
    }
    if row.network != snapshot.network {
        row.network.clone_from(&snapshot.network);
        metadata_changed = true;
    }
    row.upload = snapshot.upload;
    row.download = snapshot.download;
    row.duration_secs = snapshot.duration_secs;
    metadata_changed
}

fn connection_search_key(conn: &ConnectionRow) -> String {
    format!(
        "{}\n{}\n{}\n{}",
        conn.host, conn.process, conn.rule, conn.network
    )
    .to_lowercase()
}

fn row_key_for(conn: &ConnectionRow) -> SelectionKey {
    SelectionKey::from(SharedString::from(conn.conn_id.clone()))
}

fn columns_for(compact: bool) -> Vec<Column> {
    if compact {
        // 800x640: hide secondary process/network columns and keep the key
        // host/rule/upload/download/duration + close action fully visible.
        vec![
            Column::new("host", weir_text!("主机", "Host"))
                .width(px(200.))
                .resizable(false)
                .movable(false),
            Column::new("rule", weir_text!("规则", "Rule"))
                .width(px(184.))
                .resizable(false)
                .movable(false),
            Column::new("upload", weir_text!("上传", "Upload"))
                .width(px(76.))
                .resizable(false)
                .movable(false)
                .text_right(),
            Column::new("download", weir_text!("下载", "Download"))
                .width(px(84.))
                .resizable(false)
                .movable(false)
                .text_right(),
            Column::new("duration", weir_text!("时长", "Duration"))
                .width(px(58.))
                .resizable(false)
                .movable(false)
                .text_right(),
            Column::new("close", "")
                .width(px(36.))
                .resizable(false)
                .movable(false)
                .text_center(),
        ]
    } else {
        vec![
            Column::new("host", weir_text!("主机", "Host"))
                .width(px(220.))
                .resizable(false)
                .movable(false),
            Column::new("process", weir_text!("进程", "Process"))
                .width(px(120.))
                .resizable(false)
                .movable(false),
            Column::new("rule", weir_text!("规则", "Rule"))
                .width(px(184.))
                .resizable(false)
                .movable(false),
            Column::new("network", weir_text!("协议", "Protocol"))
                .width(px(58.))
                .resizable(false)
                .movable(false)
                .text_center(),
            Column::new("upload", weir_text!("上传", "Upload"))
                .width(px(84.))
                .resizable(false)
                .movable(false)
                .text_right(),
            Column::new("download", weir_text!("下载", "Download"))
                .width(px(92.))
                .resizable(false)
                .movable(false)
                .text_right(),
            Column::new("duration", weir_text!("时长", "Duration"))
                .width(px(68.))
                .resizable(false)
                .movable(false)
                .text_right(),
            Column::new("close", "")
                .width(px(40.))
                .resizable(false)
                .movable(false)
                .text_center(),
        ]
    }
}

impl ConnectionsDelegate {
    pub(crate) fn new(snapshot: &Snapshot, weak_app: WeakEntity<WeirApp>, compact: bool) -> Self {
        let next_row_id = snapshot
            .connections
            .iter()
            .map(|row| row.id)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        let mut this = Self {
            all: snapshot.connections.clone(),
            visible: Vec::new(),
            filter: String::new(),
            filter_query: String::new(),
            filter_keys: Vec::new(),
            filter_keys_dirty: true,
            compact,
            columns: columns_for(compact),
            weak_app: Some(weak_app),
            next_row_id,
            hovered: false,
            scroll_lock_until: None,
            frozen: false,
        };
        this.apply_filter();
        this
    }

    pub(crate) fn set_compact(&mut self, compact: bool) -> bool {
        if self.compact == compact {
            return false;
        }
        self.compact = compact;
        self.columns = columns_for(compact);
        true
    }

    /// Mock-only snapshot replacement; live traffic uses `apply_live`.
    pub(crate) fn apply_snapshot(&mut self, snapshot: &Snapshot) {
        self.all.clone_from(&snapshot.connections);
        self.next_row_id = self
            .all
            .iter()
            .map(|row| row.id)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        self.filter_keys_dirty = true;
        self.apply_filter();
    }

    /// Incremental live update from the controller snapshot. Existing rows are
    /// moved by stable `conn_id`; metadata allocations are reused.
    pub(crate) fn apply_live(&mut self, connections: &[ConnectionSnapshot]) {
        if self.frozen {
            self.apply_live_frozen(connections);
        } else {
            self.apply_live_ordered(connections);
        }
        self.apply_filter();
    }

    fn apply_live_ordered(&mut self, connections: &[ConnectionSnapshot]) {
        let same_order = self.all.len() == connections.len()
            && self
                .all
                .iter()
                .zip(connections)
                .all(|(row, snapshot)| row.conn_id == snapshot.id);
        if same_order {
            let mut metadata_changed = false;
            for (row, snapshot) in self.all.iter_mut().zip(connections) {
                metadata_changed |= update_row(row, snapshot);
            }
            if metadata_changed {
                self.filter_keys_dirty = true;
            }
            return;
        }
        let mut pool: HashMap<String, ConnectionRow> = self
            .all
            .drain(..)
            .map(|row| (row.conn_id.clone(), row))
            .collect();
        let mut next = Vec::with_capacity(connections.len());
        for snapshot in connections {
            if let Some(mut row) = pool.remove(snapshot.id.as_str()) {
                update_row(&mut row, snapshot);
                next.push(row);
            } else {
                let id = self.next_row_id;
                self.next_row_id = self.next_row_id.saturating_add(1);
                next.push(live_row(snapshot, id));
            }
        }
        self.all = next;
        // Row order changed, so positional search keys must be rebuilt for the
        // next filtered query.
        self.filter_keys_dirty = true;
    }

    fn apply_live_frozen(&mut self, connections: &[ConnectionSnapshot]) {
        let incoming: HashMap<&str, &ConnectionSnapshot> = connections
            .iter()
            .map(|snapshot| (snapshot.id.as_str(), snapshot))
            .collect();
        let mut metadata_changed = false;
        for row in &mut self.all {
            if let Some(snapshot) = incoming.get(row.conn_id.as_str()) {
                metadata_changed |= update_row(row, snapshot);
            }
        }
        let before = self.all.len();
        self.all
            .retain(|row| incoming.contains_key(row.conn_id.as_str()));
        if self.all.len() != before {
            metadata_changed = true;
        }
        let existing: HashSet<String> = self.all.iter().map(|row| row.conn_id.clone()).collect();
        for snapshot in connections {
            if !existing.contains(snapshot.id.as_str()) {
                let id = self.next_row_id;
                self.next_row_id = self.next_row_id.saturating_add(1);
                self.all.push(live_row(snapshot, id));
                metadata_changed = true;
            }
        }
        self.filter_keys_dirty |= metadata_changed;
    }

    fn apply_filter(&mut self) {
        let query = self.filter.trim().to_lowercase();
        if query.is_empty() {
            self.visible = (0..self.all.len()).collect();
            self.filter_query.clear();
            return;
        }
        if self.filter_keys_dirty
            || self.filter_query != query
            || self.filter_keys.len() != self.all.len()
        {
            self.filter_keys = self.all.iter().map(connection_search_key).collect();
            self.filter_query = query.clone();
            self.filter_keys_dirty = false;
        }
        self.visible = self
            .filter_keys
            .iter()
            .enumerate()
            .filter(|(_, key)| key.contains(&query))
            .map(|(ix, _)| ix)
            .collect();
    }

    pub(crate) fn set_filter(&mut self, filter: String) {
        self.filter = filter;
        self.apply_filter();
    }

    pub(crate) fn visible_count(&self) -> usize {
        self.visible.len()
    }

    pub(crate) fn total_count(&self) -> usize {
        self.all.len()
    }

    pub(crate) fn is_frozen(&self) -> bool {
        self.frozen
    }

    /// Returns true when the frozen state changed.
    pub(crate) fn set_hovered(&mut self, hovered: bool, now: Instant) -> bool {
        self.hovered = hovered;
        self.refresh_frozen(now)
    }

    pub(crate) fn note_scroll(&mut self, now: Instant) {
        self.scroll_lock_until = Some(now + Duration::from_millis(SCROLL_LOCK_MS));
        self.frozen = true;
    }

    /// Returns true when the frozen state changed.
    pub(crate) fn release_scroll_if_due(&mut self, now: Instant) -> bool {
        if self.scroll_lock_until.is_some_and(|until| now >= until) {
            self.scroll_lock_until = None;
        }
        self.refresh_frozen(now)
    }

    fn refresh_frozen(&mut self, now: Instant) -> bool {
        let want = self.hovered || self.scroll_lock_until.is_some_and(|until| now < until);
        let changed = self.frozen != want;
        self.frozen = want;
        changed
    }

    fn row(&self, row_ix: usize) -> Option<&ConnectionRow> {
        self.visible.get(row_ix).and_then(|ix| self.all.get(*ix))
    }

    pub(crate) fn visible_rows(&self) -> Vec<ConnectionRow> {
        self.visible
            .iter()
            .filter_map(|ix| self.all.get(*ix).cloned())
            .collect()
    }

    #[cfg(test)]
    fn new_for_test(connections: Vec<ConnectionSnapshot>) -> Self {
        let mut this = Self {
            all: Vec::new(),
            visible: Vec::new(),
            filter: String::new(),
            filter_query: String::new(),
            filter_keys: Vec::new(),
            filter_keys_dirty: true,
            compact: false,
            columns: columns_for(false),
            weak_app: None,
            next_row_id: 1,
            hovered: false,
            scroll_lock_until: None,
            frozen: false,
        };
        this.apply_live(&connections);
        this
    }

    #[cfg(test)]
    fn ordered_ids(&self) -> Vec<&str> {
        self.all.iter().map(|row| row.conn_id.as_str()).collect()
    }
}

impl TableDelegate for ConnectionsDelegate {
    fn columns_count(&self, _cx: &App) -> usize {
        self.columns.len()
    }

    fn rows_count(&self, _cx: &App) -> usize {
        self.visible.len()
    }

    fn column(&self, col_ix: usize, _cx: &App) -> Column {
        self.columns[col_ix].clone()
    }

    fn row_key(&self, row_ix: usize, _cx: &App) -> Option<SelectionKey> {
        self.row(row_ix).map(row_key_for)
    }

    fn perform_sort(
        &mut self,
        _col_ix: usize,
        _sort: ColumnSort,
        _window: &mut Window,
        _cx: &mut Context<TableState<Self>>,
    ) {
    }

    fn render_td(
        &mut self,
        row_ix: usize,
        col_ix: usize,
        _window: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) -> impl IntoElement {
        let Some(conn) = self.row(row_ix) else {
            return div().into_any_element();
        };
        let p = palette(cx.theme().is_dark());
        let key = self
            .columns
            .get(col_ix)
            .map(|column| column.key.as_ref())
            .unwrap_or("");
        match key {
            "host" => div()
                .truncate()
                .text_size(px(12.))
                .text_color(p.fg)
                .child(conn.host.clone())
                .into_any_element(),
            "process" => div()
                .truncate()
                .text_size(px(11.5))
                .text_color(p.muted)
                .child(conn.process.clone())
                .into_any_element(),
            "rule" => div()
                .truncate()
                .text_size(px(11.))
                .text_color(p.muted)
                .child(conn.rule.clone())
                .into_any_element(),
            "network" => div()
                .font_family(MONO_FAMILY)
                .text_size(px(10.5))
                .text_color(p.muted)
                .child(conn.network.clone())
                .into_any_element(),
            "upload" => div()
                .font_family(MONO_FAMILY)
                .font_features(tnum())
                .text_size(px(11.5))
                .text_color(p.fg)
                .child(format_bytes(conn.upload))
                .into_any_element(),
            "download" => div()
                .font_family(MONO_FAMILY)
                .font_features(tnum())
                .text_size(px(11.5))
                .text_color(p.fg)
                .child(format_bytes(conn.download))
                .into_any_element(),
            "duration" => div()
                .font_family(MONO_FAMILY)
                .font_features(tnum())
                .text_size(px(11.))
                .text_color(p.muted)
                .child(format_duration(conn.duration_secs))
                .into_any_element(),
            "close" => {
                let weak = self.weak_app.clone();
                let conn_id = conn.conn_id.clone();
                let element_id = SharedString::from(format!("close-conn:{conn_id}"));
                div()
                    .id(element_id)
                    .role(Role::Button)
                    .aria_label(weir_text!("关闭连接", "Close connection"))
                    .cursor_pointer()
                    .flex()
                    .items_center()
                    .justify_center()
                    .size(px(24.))
                    .rounded(px(6.))
                    .text_color(p.muted)
                    .hover(move |style| style.bg(p.hover).text_color(p.red))
                    .on_click(move |_, _window, cx| {
                        let conn_id = conn_id.clone();
                        if let Some(weak) = weak.as_ref() {
                            let _ = weak.update(cx, |app, cx| {
                                app.close_connection(conn_id, cx);
                            });
                        }
                    })
                    .child(Icon::new(IconName::Close).text_size(px(12.)))
                    .into_any_element()
            }
            _ => div().into_any_element(),
        }
    }

    fn render_empty(
        &mut self,
        _window: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) -> impl IntoElement {
        let p = palette(cx.theme().is_dark());
        let filtered = !self.filter.trim().is_empty();
        v_flex()
            .size_full()
            .items_center()
            .justify_center()
            .gap(px(6.))
            .text_size(px(13.))
            .text_color(p.muted)
            .child(if filtered {
                weir_text!("没有匹配的连接", "No matching connections")
            } else {
                weir_text!("暂无活动连接", "No active connections")
            })
            .child(
                div()
                    .text_size(px(11.))
                    .text_color(p.faint)
                    .child(if filtered {
                        weir_text!(
                            "换个主机、进程或规则关键词试试。",
                            "Try a different host, process, or rule keyword."
                        )
                    } else {
                        weir_text!(
                            "有流量经过时，连接会实时显示在这里。",
                            "Connections show up here live as traffic flows."
                        )
                    }),
            )
    }
}

impl WeirApp {
    pub(crate) fn set_connection_filter(
        &mut self,
        filter: String,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.traffic_table.update(cx, |table, cx| {
            table.delegate_mut().set_filter(filter);
            table.refresh(cx);
            cx.notify();
        });
        cx.notify();
    }

    /// Freeze row order while the pointer is over the connection table.
    pub(crate) fn set_traffic_hovered(&mut self, hovered: bool, cx: &mut Context<Self>) {
        let now = std::time::Instant::now();
        let mut thawed = false;
        self.traffic_table.update(cx, |table, cx| {
            let changed = table.delegate_mut().set_hovered(hovered, now);
            cx.notify();
            thawed = changed && !table.delegate().is_frozen();
        });
        if thawed {
            self.reorder_traffic_rows_live(cx);
        }
    }

    /// Called from the 5 Hz shell loop to release a scroll freeze after idle.
    pub(crate) fn tick_traffic_freeze(&mut self, cx: &mut Context<Self>) {
        if self.page != crate::app::Page::Traffic {
            return;
        }
        let now = std::time::Instant::now();
        let mut thawed = false;
        self.traffic_table.update(cx, |table, cx| {
            let changed = table.delegate_mut().release_scroll_if_due(now);
            if changed {
                cx.notify();
            }
            thawed = changed && !table.delegate().is_frozen();
        });
        if thawed {
            self.reorder_traffic_rows_live(cx);
        }
    }

    fn reorder_traffic_rows_live(&mut self, cx: &mut Context<Self>) {
        let Some(supervisor) = self.supervisor.as_ref() else {
            return;
        };
        if !supervisor.data.connections_included {
            return;
        }
        let table = self.traffic_table.clone();
        let connections = &supervisor.data.connections;
        table.update(cx, |table, cx| {
            table.delegate_mut().apply_live(connections);
            cx.notify();
        });
    }

    pub(crate) fn render_traffic(&self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let p = palette(self.dark);
        let compact = is_compact(window);
        let pad_x = crate::page_layout::page_pad_x(compact);
        let visible_count = self.traffic_table.read(cx).delegate().visible_count();
        let total_count = self.traffic_table.read(cx).delegate().total_count();
        let rows = self.traffic_table.read(cx).delegate().visible_rows();
        let filtered = !self.traffic_filter.read(cx).value().trim().is_empty();

        let header = h_flex().w_full().items_end().justify_between().child(
            v_flex()
                .gap(px(4.))
                .child(sans_title(
                    weir_text!("流量", "Traffic"),
                    if compact { 28. } else { 36. },
                    p.fg,
                ))
                .child(
                    div()
                        .text_size(px(12.))
                        .text_color(p.muted)
                        .child(weir_text!(
                            "实时速率与活动连接",
                            "Live rates and active connections"
                        )),
                ),
        );

        let filter_row = h_flex()
            .w_full()
            .items_center()
            .gap(px(12.))
            .mt(px(12.))
            .child(search_input(&self.traffic_filter, p).w(px(if compact { 240. } else { 320. })))
            .child(div().flex_1())
            .child(
                div()
                    .font_family(MONO_FAMILY)
                    .font_features(tnum())
                    .text_size(px(11.))
                    .text_color(p.muted)
                    .child(format!(
                        weir_text!("显示 {} / {}", "Showing {} / {}"),
                        visible_count, total_count
                    )),
            );

        let table_for_scroll = self.traffic_table.clone();
        let weak_hover = cx.weak_entity();
        let weak_rows = cx.weak_entity();
        let table_body = if rows.is_empty() {
            render_traffic_empty(p, filtered)
        } else {
            let row_elements: Vec<AnyElement> = rows
                .iter()
                .map(|conn| render_traffic_row(conn, compact, p, &weak_rows))
                .collect();
            div()
                .id("traffic-rows-scroll")
                .flex_1()
                .min_h_0()
                .w_full()
                .overflow_y_scrollbar()
                .child(v_flex().w_full().children(row_elements))
                .into_any_element()
        };
        let table_card = v_flex()
            .id("traffic-table-card")
            .relative()
            .flex_1()
            .min_h_0()
            .w_full()
            .mt(px(10.))
            .bg(p.surface)
            .border_1()
            .border_color(p.border)
            .rounded(px(14.))
            .overflow_hidden()
            .on_hover(move |hovered, _window, cx| {
                let hovered = *hovered;
                let _ = weak_hover.update(cx, |app, cx| app.set_traffic_hovered(hovered, cx));
            })
            .on_scroll(move |_event, _window, cx| {
                let now = std::time::Instant::now();
                table_for_scroll.update(cx, |table, cx| {
                    table.delegate_mut().note_scroll(now);
                    cx.notify();
                });
            })
            .child(render_traffic_header(p, compact))
            .child(table_body)
            .child(
                div()
                    .absolute()
                    .bottom_0()
                    .left_0()
                    .right_0()
                    .h(px(20.))
                    .bg(linear_gradient(
                        180.,
                        linear_color_stop(p.surface.opacity(0.0), 0.0),
                        linear_color_stop(p.surface, 1.0),
                    )),
            );

        v_flex()
            .size_full()
            .items_center()
            .child(
                v_flex()
                    .w_full()
                    .max_w(px(crate::page_layout::PAGE_MAX_WIDTH))
                    .mx_auto()
                    .flex_1()
                    .min_h_0()
                    .px(px(pad_x))
                    .pt(px(if compact { 12. } else { 20. }))
                    .pb(px(if compact { 8. } else { 12. }))
                    .child(header)
                    .child(self.traffic_chart.clone())
                    .child(filter_row)
                    .child(table_card),
            )
            .into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use super::{ConnectionsDelegate, columns_for, row_key_for};
    use crate::mock::ConnectionRow;
    use weir_contract::ConnectionSnapshot;

    fn snapshot(id: &str, download: u64) -> ConnectionSnapshot {
        ConnectionSnapshot {
            id: id.to_string(),
            host: format!("{id}.example"),
            process: "app.exe".to_string(),
            rule: "MATCH".to_string(),
            network: "TCP".to_string(),
            upload: 1,
            download,
            duration_secs: 2,
        }
    }

    #[test]
    fn compact_traffic_columns_keep_required_fields_and_actions() {
        let compact = columns_for(true);
        let keys: Vec<&str> = compact.iter().map(|column| column.key.as_ref()).collect();
        assert_eq!(
            keys,
            vec!["host", "rule", "upload", "download", "duration", "close"]
        );
        let full = columns_for(false);
        assert_eq!(full.len(), 8);
        assert!(full.iter().any(|column| column.key.as_ref() == "process"));
        assert!(full.iter().any(|column| column.key.as_ref() == "network"));
    }

    #[test]
    fn filter_cache_tracks_order_and_metadata_changes() {
        let mut delegate =
            ConnectionsDelegate::new_for_test(vec![snapshot("a", 1), snapshot("b", 2)]);
        delegate.set_filter("example".to_string());
        assert_eq!(delegate.visible_count(), 2);
        delegate.apply_live(&[snapshot("b", 20), snapshot("a", 10)]);
        assert_eq!(delegate.visible_count(), 2);
        let mut changed = snapshot("a", 10);
        changed.host = "elsewhere.test".to_string();
        delegate.apply_live(&[changed, snapshot("b", 20)]);
        assert_eq!(delegate.visible_count(), 1);
    }

    #[test]
    fn row_key_is_stable_conn_id_not_positional_id() {
        let left = ConnectionRow {
            id: 1,
            conn_id: "kernel-uuid-a".to_string(),
            host: "a".to_string(),
            process: "p".to_string(),
            rule: "r".to_string(),
            network: "TCP".to_string(),
            upload: 0,
            download: 0,
            duration_secs: 0,
        };
        let mut moved = left.clone();
        moved.id = 999;
        assert_eq!(row_key_for(&left), row_key_for(&moved));
        let mut other = left.clone();
        other.conn_id = "kernel-uuid-b".to_string();
        assert_ne!(row_key_for(&left), row_key_for(&other));
    }

    #[test]
    fn hover_freeze_keeps_order_while_numbers_update_in_place() {
        let mut delegate = ConnectionsDelegate::new_for_test(vec![
            snapshot("a", 10),
            snapshot("b", 20),
            snapshot("c", 30),
        ]);
        let now = std::time::Instant::now();
        assert!(delegate.set_hovered(true, now));
        assert!(delegate.is_frozen());

        // Incoming order changes completely and a new connection appears.
        delegate.apply_live(&[
            snapshot("c", 31),
            snapshot("d", 40),
            snapshot("b", 22),
            snapshot("a", 11),
        ]);
        assert_eq!(delegate.ordered_ids(), vec!["a", "b", "c", "d"]);
        assert_eq!(delegate.row(0).map(|row| row.download), Some(11));
        assert_eq!(delegate.row(1).map(|row| row.download), Some(22));
        assert_eq!(delegate.row(2).map(|row| row.download), Some(31));
        assert_eq!(delegate.row(3).map(|row| row.download), Some(40));

        // Leaving the table unfreezes; the next live apply restores live order.
        assert!(delegate.set_hovered(false, now));
        assert!(!delegate.is_frozen());
        delegate.apply_live(&[
            snapshot("c", 32),
            snapshot("d", 41),
            snapshot("b", 23),
            snapshot("a", 12),
        ]);
        assert_eq!(delegate.ordered_ids(), vec!["c", "d", "b", "a"]);
        assert_eq!(delegate.row(0).map(|row| row.download), Some(32));
    }

    #[test]
    fn scroll_lock_freezes_then_releases_after_idle_timeout() {
        let mut delegate =
            ConnectionsDelegate::new_for_test(vec![snapshot("a", 1), snapshot("b", 2)]);
        let now = std::time::Instant::now();
        delegate.note_scroll(now);
        assert!(delegate.is_frozen());
        delegate.apply_live(&[snapshot("b", 20), snapshot("a", 10)]);
        assert_eq!(delegate.ordered_ids(), vec!["a", "b"]);

        // Hover false and timeout not reached keeps the lock.
        assert!(!delegate.set_hovered(false, now + std::time::Duration::from_millis(100)));
        assert!(delegate.is_frozen());
        // After the lock window the frozen state falls back to hover=false.
        assert!(delegate.release_scroll_if_due(now + std::time::Duration::from_millis(500)));
        assert!(!delegate.is_frozen());
        delegate.apply_live(&[snapshot("b", 21), snapshot("a", 11)]);
        assert_eq!(delegate.ordered_ids(), vec!["b", "a"]);
    }

    #[test]
    fn frozen_removal_keeps_remaining_relative_order() {
        let mut delegate = ConnectionsDelegate::new_for_test(vec![
            snapshot("a", 1),
            snapshot("b", 2),
            snapshot("c", 3),
        ]);
        let now = std::time::Instant::now();
        delegate.set_hovered(true, now);
        delegate.apply_live(&[snapshot("c", 33), snapshot("a", 11)]);
        assert_eq!(delegate.ordered_ids(), vec!["a", "c"]);
        assert_eq!(delegate.total_count(), 2);
    }
}
