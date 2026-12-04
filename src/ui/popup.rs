use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::Modifier;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Cell, Clear, Paragraph, Row, Table, Wrap};

use crate::events::{AppState, HostView, WaveStatus};
use crate::ui::grid::{HitTargets, host_reboot_flag};
use crate::ui::headless::format_age;
use crate::ui::theme::{Theme, format_elapsed};

/// Active centered modal dialog rendered over the main workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActivePopup {
    HostInspector {
        host: String,
        tab: usize,
        scroll: u16,
        search: String,
        searching: bool,
        match_idx: usize,
    },
    WaveControl {
        selected_idx: usize,
        confirm_continue: Option<i32>,
    },
    AbortConfirm,
    Help,
}

/// Renders whichever modal popup is currently open.
pub fn render_popup(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &AppState,
    popup: &ActivePopup,
    theme: &Theme,
    hits: &mut HitTargets,
) {
    match popup {
        ActivePopup::HostInspector {
            host,
            tab,
            scroll,
            search,
            searching,
            match_idx,
        } => {
            let box_area = centered_rect(area, 86, 82);
            frame.render_widget(Clear, box_area);
            render_host_inspector(
                frame,
                box_area,
                state,
                &InspectorArgs {
                    host,
                    tab: *tab,
                    scroll: *scroll,
                    search,
                    searching: *searching,
                    match_idx: *match_idx,
                    theme,
                },
                hits,
            );
        }
        ActivePopup::WaveControl {
            selected_idx,
            confirm_continue,
        } => {
            let box_area = centered_rect(area, 68, 60);
            frame.render_widget(Clear, box_area);
            render_wave_control(frame, box_area, state, *selected_idx, *confirm_continue, theme);
        }
        ActivePopup::AbortConfirm => {
            let box_area = fixed_centered_rect(area, 56, 7);
            frame.render_widget(Clear, box_area);
            render_abort_confirm(frame, box_area, theme);
        }
        ActivePopup::Help => {
            let box_area = centered_rect(area, 76, 78);
            frame.render_widget(Clear, box_area);
            render_help_modal(frame, box_area, theme);
        }
    }
}

struct InspectorArgs<'a> {
    host: &'a str,
    tab: usize,
    scroll: u16,
    search: &'a str,
    searching: bool,
    match_idx: usize,
    theme: &'a Theme,
}

fn render_host_inspector(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &AppState,
    args: &InspectorArgs<'_>,
    hits: &mut HitTargets,
) {
    let title = format!(" Host: {} ", args.host);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(args.theme.border_active)
        .title(title);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height < 4 {
        return;
    }

    let sections = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(2), Constraint::Min(1), Constraint::Length(1)])
        .split(inner);

    render_inspector_tabs(frame, sections[0], args.tab, args.theme, hits);

    match state.hosts.get(args.host) {
        Some(host) => match args.tab {
            0 => render_summary_tab(frame, sections[1], host, args.scroll, args.theme),
            1 => render_diff_tab(frame, sections[1], host, args.scroll, args.theme),
            _ => render_logs_tab(
                frame,
                sections[1],
                host,
                args.scroll,
                args.search,
                args.match_idx,
                args.theme,
            ),
        },
        None => {
            frame.render_widget(
                Paragraph::new(Span::styled("Host not found.", args.theme.muted)),
                sections[1],
            );
        }
    }

    let footer_text = if args.tab == 2 && args.searching {
        format!(" Search: {}_ (Enter: apply, Esc: cancel)", args.search)
    } else if args.tab == 2 {
        " [1/2/3] Tabs  [j/k/scroll] Scroll  [/] Search  [n/N] Next/Prev  [Esc] Close".to_string()
    } else {
        " [1/2/3] Tabs  [j/k/scroll] Scroll  [Esc] Close".to_string()
    };
    frame.render_widget(
        Paragraph::new(Span::styled(footer_text, args.theme.muted)),
        sections[2],
    );
}

fn render_inspector_tabs(
    frame: &mut Frame<'_>,
    area: Rect,
    active_tab: usize,
    theme: &Theme,
    hits: &mut HitTargets,
) {
    const LABELS: [&str; 3] = [" 1 Summary & checks ", " 2 Diff ", " 3 Logs "];
    let mut x = area.x;
    let mut spans = Vec::new();
    for (idx, label) in LABELS.iter().enumerate() {
        let w = (label.len() as u16).min(area.x + area.width - x);
        hits.popup_tabs.push((Rect::new(x, area.y, w, 1), idx));
        x = x.saturating_add(w + 2);
        let style = if idx == active_tab {
            theme.accent.add_modifier(Modifier::REVERSED)
        } else {
            theme.muted
        };
        spans.push(Span::styled(*label, style));
        spans.push(Span::raw("  "));
    }
    let lines = vec![
        Line::from(spans),
        Line::from(Span::styled(
            "-".repeat(area.width as usize),
            theme.border_inactive,
        )),
    ];
    frame.render_widget(Paragraph::new(lines), area);
}

fn render_summary_tab(
    frame: &mut Frame<'_>,
    area: Rect,
    host: &HostView,
    scroll: u16,
    theme: &Theme,
) {
    let build_mode = if host.build_on_target {
        "on-target"
    } else {
        "remote builder"
    };
    let reboot = if host_reboot_flag(host) { "yes" } else { "no" };
    let lock = host
        .lock_holder
        .as_ref()
        .map(|l| format!("{} ({})", l.engineer, l.run_id))
        .unwrap_or_else(|| "unlocked".to_string());

    let mut lines = vec![
        kv_line("Phase: ", format!("{:?}", host.phase), theme),
        kv_line(
            "Target: ",
            format!("wave {} | {} | {build_mode}", host.wave, host.arch),
            theme,
        ),
        kv_line("Reboot required: ", reboot.to_string(), theme),
        kv_line("Lock: ", lock, theme),
    ];

    if let Some(detail) = &host.detail {
        lines.push(kv_line("Detail: ", detail.clone(), theme));
    }
    if let Some(st) = &host.status {
        let gen_str = st
            .generation
            .map(|g| {
                let age = st
                    .generation_age_secs
                    .map(|s| format!(" ({} old)", format_age(s)))
                    .unwrap_or_default();
                format!("{g}{age}")
            })
            .unwrap_or_else(|| "-".to_string());
        lines.push(kv_line("Generation: ", gen_str, theme));
        if let Some(rev) = &st.git_rev {
            lines.push(kv_line("Revision: ", rev.clone(), theme));
        }
        if let Some(sys) = &st.current_system {
            lines.push(kv_line("Current system: ", sys.clone(), theme));
        }
        if !st.failed_units.is_empty() {
            lines.push(Line::from(vec![
                Span::styled("Failed units: ", theme.muted),
                Span::styled(st.failed_units.join(", "), theme.err),
            ]));
        }
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        format!("Checks ({}):", host.checks.len()),
        theme.header,
    )));
    if host.checks.is_empty() {
        lines.push(Line::from(Span::styled("  None recorded.", theme.muted)));
    } else {
        for chk in &host.checks {
            let (icon, style) = if chk.passed {
                ("✓", theme.ok)
            } else {
                ("✗", theme.err)
            };
            lines.push(Line::from(vec![
                Span::styled(format!("  {icon} {:<20} ", chk.name), style),
                Span::styled(format!("{}  ", format_elapsed(chk.elapsed_ms)), theme.muted),
                Span::raw(chk.message.clone()),
            ]));
        }
    }

    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .scroll((scroll, 0)),
        area,
    );
}

fn kv_line<'a>(label: &'static str, value: String, theme: &'a Theme) -> Line<'a> {
    Line::from(vec![
        Span::styled(label, theme.muted),
        Span::raw(value),
    ])
}

fn render_diff_tab(
    frame: &mut Frame<'_>,
    area: Rect,
    host: &HostView,
    scroll: u16,
    theme: &Theme,
) {
    let Some(diff) = &host.diff else {
        frame.render_widget(
            Paragraph::new(Span::styled("No diff recorded for this host.", theme.muted)),
            area,
        );
        return;
    };

    let mut lines = vec![
        Line::from(Span::styled(diff.summary.clone(), theme.header)),
        Line::from(""),
    ];
    for raw in diff.raw_diff.lines() {
        let style = if raw.starts_with("+ ") {
            theme.ok
        } else if raw.starts_with("- ") {
            theme.err
        } else if raw.starts_with("~ ") {
            theme.warn
        } else {
            theme.muted
        };
        lines.push(Line::from(Span::styled(raw.to_string(), style)));
    }

    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .scroll((scroll, 0)),
        area,
    );
}

fn render_logs_tab(
    frame: &mut Frame<'_>,
    area: Rect,
    host: &HostView,
    scroll: u16,
    search: &str,
    match_idx: usize,
    theme: &Theme,
) {
    if host.logs.is_empty() {
        frame.render_widget(
            Paragraph::new(Span::styled("No log lines captured.", theme.muted)),
            area,
        );
        return;
    }

    let needle = search.trim().to_ascii_lowercase();
    let matching_indices: Vec<usize> = if needle.is_empty() {
        Vec::new()
    } else {
        host.logs
            .iter()
            .enumerate()
            .filter(|(_, l)| l.line.to_ascii_lowercase().contains(&needle))
            .map(|(i, _)| i)
            .collect()
    };
    let focused_line = matching_indices.get(match_idx).copied();

    let lines: Vec<Line<'_>> = host
        .logs
        .iter()
        .enumerate()
        .map(|(idx, entry)| {
            let ts = entry.ts.format("%H:%M:%S").to_string();
            let is_match = !needle.is_empty() && entry.line.to_ascii_lowercase().contains(&needle);
            let msg_style = if focused_line == Some(idx) {
                theme.accent.add_modifier(Modifier::REVERSED)
            } else if is_match {
                theme.warn.add_modifier(Modifier::BOLD)
            } else {
                theme.ok
            };
            Line::from(vec![
                Span::styled(format!("[{ts}] "), theme.muted),
                Span::styled(entry.line.clone(), msg_style),
            ])
        })
        .collect();

    let effective_scroll = if let Some(target_idx) = focused_line {
        let h = area.height as usize;
        target_idx.saturating_sub(h / 2) as u16
    } else {
        scroll
    };

    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .scroll((effective_scroll, 0)),
        area,
    );
}

fn render_wave_control(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &AppState,
    selected_idx: usize,
    confirm_continue: Option<i32>,
    theme: &Theme,
) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(theme.border_active)
        .title(" Wave control ");
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height < 4 {
        return;
    }

    let sections = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(2), Constraint::Length(2)])
        .split(inner);

    let waves: Vec<_> = state.waves.values().collect();
    if waves.is_empty() {
        frame.render_widget(
            Paragraph::new(Span::styled("No waves active.", theme.muted)),
            sections[0],
        );
    } else {
        let header = Row::new(["Wave", "Status", "Ok", "Failed", "Rolled back"]).style(theme.header);
        let rows: Vec<Row<'_>> = waves
            .iter()
            .enumerate()
            .map(|(idx, w)| {
                let status_style = match w.status {
                    WaveStatus::Completed => theme.ok,
                    WaveStatus::Active => theme.info,
                    WaveStatus::Paused | WaveStatus::Stopping => theme.warn,
                    WaveStatus::Stopped | WaveStatus::Aborted => theme.err,
                    WaveStatus::Pending => theme.muted,
                };
                let mut row = Row::new([
                    Cell::from(format!("Wave {}", w.wave)),
                    Cell::from(format!("{:?}", w.status)).style(status_style),
                    Cell::from(w.ok.to_string()),
                    Cell::from(w.failed.to_string()),
                    Cell::from(w.rolled_back.to_string()),
                ]);
                if idx == selected_idx {
                    row = row.style(theme.selected);
                }
                row
            })
            .collect();

        let table = Table::new(
            rows,
            [
                Constraint::Length(10),
                Constraint::Length(24),
                Constraint::Length(6),
                Constraint::Length(8),
                Constraint::Length(12),
            ],
        )
        .header(header);
        frame.render_widget(table, sections[0]);
    }

    let hint = if let Some(wave) = confirm_continue {
        let suffix = if wave > 0 && !state.waves.keys().any(|w| *w <= 0) {
            " (no canary)"
        } else {
            ""
        };
        Line::from(Span::styled(
            format!("Continue wave {wave} despite failures{suffix}? [y/N]"),
            theme.warn.add_modifier(Modifier::BOLD),
        ))
    } else {
        Line::from(Span::styled(
            "[j/k] Select  [p] Pause/Resume  [Enter] Advance wave  [c] Continue stopped wave  [a] Abort  [Esc] Close",
            theme.muted,
        ))
    };
    frame.render_widget(Paragraph::new(hint).wrap(Wrap { trim: false }), sections[1]);
}

fn render_abort_confirm(frame: &mut Frame<'_>, area: Rect, theme: &Theme) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(theme.err)
        .title(" Abort rollout ");
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let lines = vec![
        Line::from("Abort remaining queued hosts and waves?"),
        Line::from(Span::styled(
            "In-flight hosts will finish or roll back safely.",
            theme.muted,
        )),
        Line::from(""),
        Line::from(Span::styled("Press [y] to confirm or [n/Esc] to cancel.", theme.warn)),
    ];
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

fn render_help_modal(frame: &mut Frame<'_>, area: Rect, theme: &Theme) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(theme.border_active)
        .title(" Keybindings & legend ");
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let lines = vec![
        Line::from(Span::styled("Navigation (Vim & Emacs):", theme.header)),
        Line::from("  h/j/k/l or C-b/C-n/C-p/C-f   Move selection / scroll focused pane"),
        Line::from("  g / G                        Jump to top / bottom"),
        Line::from("  C-a / C-e                    Row start / row end"),
        Line::from("  / or C-s                     Filter hosts by name, phase, or wave"),
        Line::from("  Tab                          Cycle pane focus"),
        Line::from("  Enter / Double-click         Inspect selected host (3 tabs)"),
        Line::from("  Esc / C-g / q                Close popup / quit"),
        Line::from(""),
        Line::from(Span::styled("Operators:", theme.header)),
        Line::from("  f        Jump to next failed or rolled-back host"),
        Line::from("  e        Cycle event stream filter (Important -> Warn/Err -> Verbose)"),
        Line::from("  z        Cycle grid density (Auto -> Standard -> Compact)"),
        Line::from("  p        Pause or resume waves"),
        Line::from("  w        Open wave control modal"),
        Line::from("  a        Abort remaining waves (confirmation prompt)"),
        Line::from("  ?        Toggle this help dialog"),
        Line::from(""),
        Line::from(Span::styled("Grid state icons:", theme.header)),
        Line::from(vec![
            Span::styled("  o Queued   ", theme.muted),
            Span::styled("⠋ Active   ", theme.info),
            Span::styled("! Auth   ", theme.cyan),
            Span::styled("✓ Done   ", theme.ok),
            Span::styled("↩ Rollback   ", theme.orange),
            Span::styled("✗ Failed   ", theme.err),
            Span::styled("= Skipped", theme.muted),
        ]),
    ];
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

fn centered_rect(area: Rect, percent_x: u16, percent_y: u16) -> Rect {
    let vert = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(area);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vert[1])[1]
}

fn fixed_centered_rect(area: Rect, width: u16, height: u16) -> Rect {
    let w = width.min(area.width);
    let h = height.min(area.height);
    let x = area.x + area.width.saturating_sub(w) / 2;
    let y = area.y + area.height.saturating_sub(h) / 2;
    Rect::new(x, y, w, h)
}
