use std::collections::BTreeMap;

use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::Modifier;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Paragraph, Wrap};

use crate::events::{AppState, HostPhase};
use crate::ui::grid::{GridDensity, HitTargets, HostGridParams, render_host_grid};
use crate::ui::headless::{DiffGroup, group_host_diffs};
use crate::ui::theme::Theme;

/// Single selectable entry in the interactive `pluto plan` left list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanListEntry {
    DiffGroup(DiffGroup),
    Unchanged(Vec<String>),
    Failed(Vec<(String, String)>),
}

/// Parameters controlling interactive plan view rendering.
pub struct PlanViewParams<'a> {
    pub selected_idx: usize,
    pub diff_scroll: u16,
    pub filter: &'a str,
    pub left_focused: bool,
    pub tick: u64,
    pub theme: &'a Theme,
}

/// Builds grouped plan entries filtered by host name, summary, or diff text.
pub fn build_plan_entries(state: &AppState, filter: &str) -> Vec<PlanListEntry> {
    let needle = filter.trim().to_ascii_lowercase();
    let mut entries = Vec::new();

    for mut group in group_host_diffs(state) {
        if !needle.is_empty() {
            let group_text_match = group.summary.to_ascii_lowercase().contains(&needle)
                || group.raw_diff.to_ascii_lowercase().contains(&needle);
            if !group_text_match {
                group
                    .hosts
                    .retain(|h| h.to_ascii_lowercase().contains(&needle));
            }
            if group.hosts.is_empty() {
                continue;
            }
        }
        entries.push(PlanListEntry::DiffGroup(group));
    }

    let unchanged: Vec<String> = state
        .hosts
        .values()
        .filter(|h| h.phase == HostPhase::Skipped)
        .filter(|h| needle.is_empty() || h.name.to_ascii_lowercase().contains(&needle))
        .map(|h| h.name.clone())
        .collect();
    if !unchanged.is_empty() {
        entries.push(PlanListEntry::Unchanged(unchanged));
    }

    let failed: Vec<(String, String)> = state
        .hosts
        .values()
        .filter(|h| h.phase == HostPhase::Failed)
        .filter(|h| needle.is_empty() || h.name.to_ascii_lowercase().contains(&needle))
        .map(|h| {
            (
                h.name.clone(),
                h.detail.clone().unwrap_or_else(|| "failed".to_string()),
            )
        })
        .collect();
    if !failed.is_empty() {
        entries.push(PlanListEntry::Failed(failed));
    }

    entries
}

/// Renders either live eval/probe progress or the split grouped-diff inspector.
pub fn render_plan_view(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &AppState,
    params: &PlanViewParams<'_>,
    hits: &mut HitTargets,
) {
    let has_results = state
        .hosts
        .values()
        .any(|h| h.diff.is_some() || matches!(h.phase, HostPhase::Skipped | HostPhase::Failed));
    if !has_results {
        let grid_params = HostGridParams {
            selected_host: None,
            focused: true,
            density: GridDensity::Auto,
            filter: params.filter,
            tick: params.tick,
            is_replay: false,
            theme: params.theme,
        };
        render_host_grid(frame, area, state, grid_params, hits);
        return;
    }

    let entries = build_plan_entries(state, params.filter);
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(38), Constraint::Percentage(62)])
        .split(area);
    hits.bottom_left = cols[0];
    hits.bottom_right = cols[1];

    let selected = params.selected_idx.min(entries.len().saturating_sub(1));
    render_group_list(frame, cols[0], &entries, selected, params, hits);
    render_group_detail(frame, cols[1], state, entries.get(selected), params);
}

fn render_group_list(
    frame: &mut Frame<'_>,
    area: Rect,
    entries: &[PlanListEntry],
    selected: usize,
    params: &PlanViewParams<'_>,
    hits: &mut HitTargets,
) {
    let title = if params.filter.trim().is_empty() {
        " Diff groups ".to_string()
    } else {
        format!(" Diff groups (filter: {}) ", params.filter.trim())
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(params.theme.border(params.left_focused))
        .title(title);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if entries.is_empty() {
        frame.render_widget(
            Paragraph::new(Span::styled("No matching diff groups.", params.theme.muted)),
            inner,
        );
        return;
    }

    let visible_h = inner.height as usize;
    let scroll = if selected >= visible_h && visible_h > 0 {
        selected + 1 - visible_h
    } else {
        0
    };

    for (offset, entry) in entries.iter().skip(scroll).take(visible_h).enumerate() {
        let idx = scroll + offset;
        let row_rect = Rect::new(inner.x, inner.y + offset as u16, inner.width, 1);
        hits.plan_groups.push((row_rect, idx));
        let is_selected = idx == selected;
        let line = format_entry_row(entry, is_selected, params.theme);
        frame.render_widget(Paragraph::new(line), row_rect);
    }
}

fn format_entry_row<'a>(entry: &'a PlanListEntry, selected: bool, theme: &'a Theme) -> Line<'a> {
    let marker = if selected { "> " } else { "  " };
    let mut style = match entry {
        PlanListEntry::DiffGroup(g) if g.reboot_required => theme.warn,
        PlanListEntry::DiffGroup(_) => theme.accent,
        PlanListEntry::Unchanged(_) => theme.muted,
        PlanListEntry::Failed(_) => theme.err,
    };
    if selected {
        style = style.add_modifier(Modifier::REVERSED);
    }

    let label = match entry {
        PlanListEntry::DiffGroup(g) => {
            let rbt = if g.reboot_required { " [Reboot]" } else { "" };
            format!("{marker}[{:>2}] {}{rbt}", g.hosts.len(), g.summary)
        }
        PlanListEntry::Unchanged(hosts) => format!("{marker}[{:>2}] No changes (skipped)", hosts.len()),
        PlanListEntry::Failed(hosts) => format!("{marker}[{:>2}] Evaluation / probe failed", hosts.len()),
    };

    Line::from(Span::styled(label, style))
}

fn render_group_detail(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &AppState,
    entry: Option<&PlanListEntry>,
    params: &PlanViewParams<'_>,
) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(params.theme.border(!params.left_focused))
        .title(" Group details ");
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let Some(entry) = entry else {
        return;
    };

    let mut lines = Vec::new();
    match entry {
        PlanListEntry::DiffGroup(group) => {
            let mut header_spans = vec![Span::styled(
                format!(
                    "{} host{}: {}",
                    group.hosts.len(),
                    if group.hosts.len() == 1 { "" } else { "s" },
                    group.hosts.join(", ")
                ),
                params.theme.header,
            )];
            if group.reboot_required {
                header_spans.push(Span::styled(" [Reboot required]", params.theme.warn));
            }
            lines.push(Line::from(header_spans));
            lines.push(Line::from(Span::styled(
                format_wave_and_build_summary(state, &group.hosts),
                params.theme.muted,
            )));
            lines.push(Line::from(""));
            for diff_line in group.raw_diff.lines() {
                let style = if diff_line.starts_with("+ ") {
                    params.theme.ok
                } else if diff_line.starts_with("- ") {
                    params.theme.err
                } else if diff_line.starts_with("~ ") {
                    params.theme.warn
                } else {
                    params.theme.muted
                };
                lines.push(Line::from(Span::styled(diff_line.to_string(), style)));
            }
        }
        PlanListEntry::Unchanged(hosts) => {
            lines.push(Line::from(Span::styled(
                format!("Unchanged hosts ({}):", hosts.len()),
                params.theme.header,
            )));
            lines.push(Line::from(""));
            for host in hosts {
                lines.push(Line::from(Span::styled(format!("= {host}"), params.theme.muted)));
            }
        }
        PlanListEntry::Failed(hosts) => {
            lines.push(Line::from(Span::styled(
                format!("Failed hosts ({}):", hosts.len()),
                params.theme.err,
            )));
            lines.push(Line::from(""));
            for (host, err) in hosts {
                lines.push(Line::from(vec![
                    Span::styled(format!("✗ {host}: "), params.theme.err),
                    Span::raw(err.clone()),
                ]));
            }
        }
    }

    let p = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .scroll((params.diff_scroll, 0));
    frame.render_widget(p, inner);
}

fn format_wave_and_build_summary(state: &AppState, hosts: &[String]) -> String {
    let mut wave_counts: BTreeMap<i32, usize> = BTreeMap::new();
    let mut on_target = 0usize;
    let mut remote = 0usize;
    for name in hosts {
        if let Some(h) = state.hosts.get(name) {
            *wave_counts.entry(h.wave).or_default() += 1;
            if h.build_on_target {
                on_target += 1;
            } else {
                remote += 1;
            }
        }
    }
    let waves: Vec<String> = wave_counts
        .into_iter()
        .map(|(w, c)| format!("W{w} ({c})"))
        .collect();
    format!(
        "Waves: {} | Build: {remote} remote, {on_target} on-target",
        waves.join(" -> ")
    )
}
