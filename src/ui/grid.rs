use std::collections::BTreeMap;

use chrono::Utc;
use ratatui::Frame;
use ratatui::layout::{Constraint, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Cell, Paragraph, Row, Table};

use crate::events::{AppState, HostPhase, HostView, WaveStatus, WaveView};
use crate::ui::headless::format_age;
use crate::ui::theme::Theme;

/// Controls whether host tiles show tags (`Standard`) or compact names (`Compact`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GridDensity {
    Auto,
    Standard,
    Compact,
}

/// Resolved per-cell layout width class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CellDensity {
    Standard,
    Compact,
}

impl GridDensity {
    /// Resolves the effective cell density from user preference, host count, and terminal width.
    pub fn effective(self, host_count: usize, width: u16) -> CellDensity {
        match self {
            Self::Standard => CellDensity::Standard,
            Self::Compact => CellDensity::Compact,
            Self::Auto => {
                if host_count >= 48 || width < 80 {
                    CellDensity::Compact
                } else {
                    CellDensity::Standard
                }
            }
        }
    }

    /// Cycles between auto, standard, and compact densities.
    pub fn next(self) -> Self {
        match self {
            Self::Auto => Self::Standard,
            Self::Standard => Self::Compact,
            Self::Compact => Self::Auto,
        }
    }
}

/// Interactive hit regions recorded during each frame for mouse interaction.
#[derive(Debug, Clone, Default)]
pub struct HitTargets {
    pub host_cells: Vec<(Rect, String)>,
    pub plan_groups: Vec<(Rect, usize)>,
    pub popup_tabs: Vec<(Rect, usize)>,
    pub top_pane: Rect,
    pub bottom_left: Rect,
    pub bottom_right: Rect,
}

impl HitTargets {
    /// Clears per-frame regions before rendering a new frame.
    pub fn clear(&mut self) {
        self.host_cells.clear();
        self.plan_groups.clear();
        self.popup_tabs.clear();
        self.top_pane = Rect::default();
        self.bottom_left = Rect::default();
        self.bottom_right = Rect::default();
    }
}

/// Display data for a single rendered host cell.
#[derive(Debug, Clone)]
pub struct GridHostEntry<'a> {
    pub view: &'a HostView,
    pub auth_touch: bool,
    pub reboot_required: bool,
    pub recent_flash: bool,
}

/// Groups visible hosts by wave matching `filter` (host name, phase, or wave).
pub fn build_visible_hosts(state: &AppState, filter: &str) -> Vec<(i32, Vec<String>)> {
    let needle = filter.trim().to_ascii_lowercase();
    let mut by_wave: BTreeMap<i32, Vec<String>> = BTreeMap::new();

    for host in state.hosts.values() {
        if !needle.is_empty() && !matches_host_filter(host, &needle) {
            continue;
        }
        by_wave.entry(host.wave).or_default().push(host.name.clone());
    }

    by_wave.into_iter().collect()
}

fn matches_host_filter(host: &HostView, needle: &str) -> bool {
    if host.name.to_ascii_lowercase().contains(needle) {
        return true;
    }
    let phase = format!("{:?}", host.phase).to_ascii_lowercase();
    if phase.contains(needle) {
        return true;
    }
    let wave_label = format!("w{}", host.wave);
    wave_label == needle
}

/// Renders the wave-grouped adaptive host grid and returns the active column count.
pub fn render_host_grid(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &AppState,
    params: HostGridParams<'_>,
    hits: &mut HitTargets,
) -> usize {
    hits.top_pane = area;
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(params.theme.border(params.focused))
        .title(grid_title(state, params.filter));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width < 8 || inner.height == 0 {
        return 1;
    }

    let waves = build_visible_hosts(state, params.filter);
    if waves.is_empty() {
        let msg = if state.hosts.is_empty() {
            "Waiting for hosts..."
        } else {
            "No hosts match the current filter."
        };
        frame.render_widget(
            Paragraph::new(Span::styled(msg, params.theme.muted)),
            inner,
        );
        return 1;
    }

    let total_visible: usize = waves.iter().map(|(_, h)| h.len()).sum();
    let cell_density = params.density.effective(total_visible, inner.width);
    let cell_w: u16 = match cell_density {
        CellDensity::Standard => 28,
        CellDensity::Compact => 14,
    };
    let cols = (inner.width / cell_w).max(1) as usize;

    let rows = build_grid_rows(state, &waves, cols);
    let selected_row = params
        .selected_host
        .and_then(|sel| find_selected_row(&rows, sel))
        .unwrap_or(0);
    let visible_h = inner.height as usize;
    let scroll = if selected_row >= visible_h {
        selected_row + 1 - visible_h
    } else {
        0
    };

    let can_continue = state.exit_code.is_none() && !params.is_replay;
    let now = Utc::now();
    for (row_offset, row) in rows.iter().skip(scroll).take(visible_h).enumerate() {
        let y = inner.y + row_offset as u16;
        match row {
            GridRow::WaveHeader(wave) => {
                render_wave_header_row(
                    frame,
                    Rect::new(inner.x, y, inner.width, 1),
                    *wave,
                    state,
                    can_continue,
                    params.theme,
                );
            }
            GridRow::HostCells(names) => {
                for (col_idx, name) in names.iter().enumerate() {
                    let x = inner.x + (col_idx as u16) * cell_w;
                    let w = cell_w.min(inner.x + inner.width - x);
                    if w == 0 {
                        break;
                    }
                    let cell_rect = Rect::new(x, y, w, 1);
                    hits.host_cells.push((cell_rect, name.clone()));
                    if let Some(view) = state.hosts.get(name) {
                        let flash = now
                            .signed_duration_since(view.last_transition)
                            .num_milliseconds()
                            < 1_500;
                        let entry = GridHostEntry {
                            view,
                            auth_touch: view.auth_touch_since.is_some(),
                            reboot_required: host_reboot_flag(view),
                            recent_flash: flash,
                        };
                        let is_selected = params.selected_host == Some(name.as_str());
                        render_host_cell(
                            frame,
                            cell_rect,
                            &entry,
                            cell_density,
                            is_selected,
                            params.tick,
                            params.theme,
                        );
                    }
                }
            }
        }
    }

    cols
}

/// Parameters controlling host grid rendering.
pub struct HostGridParams<'a> {
    pub selected_host: Option<&'a str>,
    pub focused: bool,
    pub density: GridDensity,
    pub filter: &'a str,
    pub tick: u64,
    pub is_replay: bool,
    pub theme: &'a Theme,
}

enum GridRow {
    WaveHeader(i32),
    HostCells(Vec<String>),
}

fn grid_title(state: &AppState, filter: &str) -> String {
    if filter.trim().is_empty() {
        format!(" Hosts ({}) ", state.hosts.len())
    } else {
        format!(" Hosts (filter: {}) ", filter.trim())
    }
}

fn build_grid_rows(
    _state: &AppState,
    waves: &[(i32, Vec<String>)],
    cols: usize,
) -> Vec<GridRow> {
    let mut rows = Vec::new();
    for (wave, hosts) in waves {
        rows.push(GridRow::WaveHeader(*wave));
        for chunk in hosts.chunks(cols.max(1)) {
            rows.push(GridRow::HostCells(chunk.to_vec()));
        }
    }
    rows
}

fn find_selected_row(rows: &[GridRow], selected: &str) -> Option<usize> {
    rows.iter().position(|r| match r {
        GridRow::HostCells(names) => names.iter().any(|n| n == selected),
        GridRow::WaveHeader(_) => false,
    })
}

fn render_wave_header_row(
    frame: &mut Frame<'_>,
    area: Rect,
    wave: i32,
    state: &AppState,
    can_continue: bool,
    theme: &Theme,
) {
    let total = state.hosts.values().filter(|h| h.wave == wave).count();
    let done = state
        .hosts
        .values()
        .filter(|h| h.wave == wave && matches!(h.phase, HostPhase::Done | HostPhase::Skipped))
        .count();
    let bad = state
        .hosts
        .values()
        .filter(|h| h.wave == wave && matches!(h.phase, HostPhase::Failed | HostPhase::RolledBack))
        .count();

    let wave_view = state.waves.get(&wave);
    let label = if wave == 0 {
        format!("Wave {wave} (Canary)")
    } else {
        format!("Wave {wave}")
    };
    let bar = render_progress_bar(done + bad, total, 10);
    let counts = if bad > 0 {
        format!("{}/{total} ok:{done} err:{bad}", done + bad)
    } else {
        format!("{done}/{total} ok")
    };
    let (status_text, status_style) = wave_status_badge(wave_view, &counts, can_continue, theme);

    let line = Line::from(vec![
        Span::styled(format!("{label:<16} "), theme.header),
        Span::styled(format!("[{bar}] "), theme.accent),
        Span::styled(status_text, status_style),
    ]);
    frame.render_widget(Paragraph::new(line), area);
}

fn wave_status_badge(
    wave: Option<&WaveView>,
    counts: &str,
    can_continue: bool,
    theme: &Theme,
) -> (String, Style) {
    let Some(w) = wave else {
        return (counts.to_string(), theme.muted);
    };
    match w.status {
        WaveStatus::Pending => (format!("{counts} pending"), theme.muted),
        WaveStatus::Active => (format!("{counts} active"), theme.info),
        WaveStatus::Paused if can_continue => {
            (format!("{counts} Paused (w to advance)"), theme.warn)
        }
        WaveStatus::Paused => (format!("{counts} paused"), theme.warn),
        WaveStatus::Stopping => (format!("{counts} Stopping (draining)"), theme.warn),
        WaveStatus::Stopped if can_continue => {
            (format!("{counts} Wave stopped (w to continue)"), theme.err)
        }
        WaveStatus::Stopped => (format!("{counts} wave stopped"), theme.err),
        WaveStatus::Completed => (format!("{counts} completed"), theme.ok),
        WaveStatus::Aborted => (format!("{counts} aborted"), theme.err),
    }
}

fn render_progress_bar(completed: usize, total: usize, width: usize) -> String {
    if total == 0 {
        return " ".repeat(width);
    }
    let filled = (completed.min(total) * width) / total;
    let mut s = String::with_capacity(width);
    for idx in 0..width {
        if idx < filled {
            s.push('=');
        } else if idx == filled && completed < total {
            s.push('>');
        } else {
            s.push(' ');
        }
    }
    s
}

fn render_host_cell(
    frame: &mut Frame<'_>,
    area: Rect,
    entry: &GridHostEntry<'_>,
    density: CellDensity,
    selected: bool,
    tick: u64,
    theme: &Theme,
) {
    let ps = theme.phase_style(
        entry.view.phase,
        entry.auth_touch,
        entry.reboot_required,
        tick,
        entry.recent_flash,
    );
    let max_w = area.width as usize;

    let tag_part = match density {
        CellDensity::Standard if !ps.tag.is_empty() => format!(" [{}]", ps.tag),
        _ => String::new(),
    };
    let reserved = 3 + tag_part.len();
    let name_cap = max_w.saturating_sub(reserved).max(4);
    let name = truncate_name(&entry.view.name, name_cap);

    let mut row_style = ps.style;
    if selected {
        row_style = row_style.add_modifier(Modifier::REVERSED);
    }

    let line = Line::from(vec![
        Span::styled(format!(" {} ", ps.icon), row_style),
        Span::styled(name, row_style),
        Span::styled(tag_part, row_style),
    ]);
    frame.render_widget(Paragraph::new(line), area);
}

fn truncate_name(name: &str, max_chars: usize) -> String {
    let count = name.chars().count();
    if count <= max_chars {
        return name.to_string();
    }
    if max_chars <= 1 {
        return name.chars().take(max_chars).collect();
    }
    let prefix: String = name.chars().take(max_chars - 1).collect();
    format!("{prefix}~")
}

/// Returns whether `host` requires a reboot based on status report or diff metadata.
pub fn host_reboot_flag(host: &HostView) -> bool {
    if host.status.as_ref().and_then(|s| s.reboot_required) == Some(true) {
        return true;
    }
    if host.diff.as_ref().is_some_and(|d| d.reboot_required) {
        return true;
    }
    matches!(
        host.detail.as_deref(),
        Some("reboot required" | "test active, reboot required" | "boot updated, reboot required")
    )
}

/// Renders the interactive `pluto status` table view in the top pane.
pub fn render_status_grid(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &AppState,
    params: HostGridParams<'_>,
    hits: &mut HitTargets,
) {
    hits.top_pane = area;
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(params.theme.border(params.focused))
        .title(grid_title(state, params.filter));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height < 2 {
        return;
    }

    let needle = params.filter.trim().to_ascii_lowercase();
    let hosts: Vec<&HostView> = state
        .hosts
        .values()
        .filter(|h| needle.is_empty() || matches_host_filter(h, &needle))
        .collect();

    if hosts.is_empty() {
        frame.render_widget(
            Paragraph::new(Span::styled("No hosts matched.", params.theme.muted)),
            inner,
        );
        return;
    }

    let selected_idx = params
        .selected_host
        .and_then(|sel| hosts.iter().position(|h| h.name == sel))
        .unwrap_or(0);
    let visible_rows = inner.height.saturating_sub(1) as usize;
    let scroll = if selected_idx >= visible_rows && visible_rows > 0 {
        selected_idx + 1 - visible_rows
    } else {
        0
    };

    let header = Row::new([
        "Host",
        "Latency",
        "Gen",
        "Age",
        "Rev",
        "Reboot",
        "Failed",
        "Checks",
        "Lock / Error",
    ])
    .style(params.theme.header);

    let mut rows = Vec::new();
    for (vis_idx, host) in hosts.iter().skip(scroll).take(visible_rows).enumerate() {
        let row_y = inner.y + 1 + vis_idx as u16;
        hits.host_cells
            .push((Rect::new(inner.x, row_y, inner.width, 1), host.name.clone()));

        let is_selected = params.selected_host == Some(host.name.as_str());
        rows.push(build_status_row(host, is_selected, params.tick, params.theme));
    }

    let table = Table::new(
        rows,
        [
            Constraint::Length(18),
            Constraint::Length(9),
            Constraint::Length(6),
            Constraint::Length(6),
            Constraint::Length(12),
            Constraint::Length(7),
            Constraint::Length(14),
            Constraint::Length(8),
            Constraint::Min(12),
        ],
    )
    .header(header)
    .column_spacing(1);
    frame.render_widget(table, inner);
}

fn build_status_row<'a>(
    host: &'a HostView,
    selected: bool,
    tick: u64,
    theme: &'a Theme,
) -> Row<'a> {
    let base_style = if selected {
        theme.selected
    } else {
        Style::default()
    };

    let Some(st) = &host.status else {
        let ps = theme.phase_style(host.phase, false, false, tick, false);
        let msg = host.detail.as_deref().unwrap_or("probing...");
        return Row::new([
            Cell::from(format!("{} {}", ps.icon, host.name)),
            Cell::from("-"),
            Cell::from("-"),
            Cell::from("-"),
            Cell::from("-"),
            Cell::from("-"),
            Cell::from("-"),
            Cell::from(format_checks(host)),
            Cell::from(msg.to_string()),
        ])
        .style(base_style);
    };

    if !st.reachable {
        return Row::new([
            Cell::from(format!("✗ {}", host.name)).style(theme.err),
            Cell::from("err").style(theme.err),
            Cell::from("-"),
            Cell::from("-"),
            Cell::from("-"),
            Cell::from("-"),
            Cell::from("-"),
            Cell::from("-"),
            Cell::from(st.error.as_deref().unwrap_or("unreachable").to_string()).style(theme.err),
        ])
        .style(base_style);
    }

    let latency = st
        .latency_ms
        .map(|ms| format!("{ms}ms"))
        .unwrap_or_else(|| "-".into());
    let generation = st
        .generation
        .map(|g| g.to_string())
        .unwrap_or_else(|| "-".into());
    let age = st
        .generation_age_secs
        .map(format_age)
        .unwrap_or_else(|| "-".into());
    let rev: String = st
        .git_rev
        .as_deref()
        .unwrap_or("-")
        .chars()
        .take(10)
        .collect();
    let reboot = match st.reboot_required {
        Some(true) => Span::styled("yes", theme.warn),
        Some(false) => Span::styled("no", theme.ok),
        None => Span::raw("-"),
    };
    let failed = if st.failed_units.is_empty() {
        Span::raw("0")
    } else {
        Span::styled(
            format!("{} ({})", st.failed_units.len(), st.failed_units.join(",")),
            theme.err,
        )
    };
    let checks = format_checks_span(host, theme);
    let note = st
        .lock
        .as_ref()
        .map(|l| format!("locked by {} ({})", l.engineer, l.run_id))
        .unwrap_or_else(|| "-".into());

    Row::new([
        Cell::from(format!("✓ {}", host.name)),
        Cell::from(latency),
        Cell::from(generation),
        Cell::from(age),
        Cell::from(rev),
        Cell::from(reboot),
        Cell::from(failed),
        Cell::from(checks),
        Cell::from(note),
    ])
    .style(base_style)
}

fn format_checks(host: &HostView) -> String {
    if host.checks.is_empty() {
        "-".to_string()
    } else {
        let passed = host.checks.iter().filter(|c| c.passed).count();
        format!("{passed}/{}", host.checks.len())
    }
}

fn format_checks_span<'a>(host: &HostView, theme: &Theme) -> Span<'a> {
    let text = format_checks(host);
    if host.checks.is_empty() {
        Span::styled(text, theme.muted)
    } else if host.checks.iter().all(|c| c.passed) {
        Span::styled(text, theme.ok)
    } else {
        Span::styled(text, theme.err)
    }
}

#[cfg(test)]
mod tests {
    use chrono::Utc;

    use super::*;
    use crate::events::{EventEnvelope, PlutoEvent};

    #[test]
    fn host_reboot_flag_recognizes_all_mode_reboot_details() {
        let mut state = AppState::default();
        let now = Utc::now();
        for (host, detail, expected) in [
            ("h1", Some("reboot required"), true),
            ("h2", Some("test active, reboot required"), true),
            ("h3", Some("boot updated, reboot required"), true),
            ("h4", Some("test active"), false),
            ("h5", Some("boot updated"), false),
            ("h6", None, false),
        ] {
            state.apply(&EventEnvelope {
                ts: now,
                event: PlutoEvent::HostDiscovered {
                    host: host.to_string(),
                    wave: 1,
                    arch: "x86_64-linux".to_string(),
                    build_on_target: false,
                },
            });
            state.apply(&EventEnvelope {
                ts: now,
                event: PlutoEvent::HostPhase {
                    host: host.to_string(),
                    phase: HostPhase::Done,
                    detail: detail.map(ToString::to_string),
                },
            });
            assert_eq!(host_reboot_flag(&state.hosts[host]), expected, "host {host}");
        }
    }

    #[test]
    fn wave_status_badge_hides_continue_hints_when_finished_or_replaying() {
        let theme = Theme::new(true);
        let stopping = WaveView {
            wave: 1,
            status: WaveStatus::Stopping,
            ok: 0,
            failed: 1,
            rolled_back: 0,
        };
        assert_eq!(
            wave_status_badge(Some(&stopping), "1/3 ok:0 err:1", true, &theme).0,
            "1/3 ok:0 err:1 Stopping (draining)"
        );

        let stopped = WaveView {
            wave: 0,
            status: WaveStatus::Stopped,
            ok: 0,
            failed: 1,
            rolled_back: 0,
        };
        assert_eq!(
            wave_status_badge(Some(&stopped), "1/1 ok:0 err:1", true, &theme).0,
            "1/1 ok:0 err:1 Wave stopped (w to continue)"
        );
        assert_eq!(
            wave_status_badge(Some(&stopped), "1/1 ok:0 err:1", false, &theme).0,
            "1/1 ok:0 err:1 wave stopped"
        );
    }
}
