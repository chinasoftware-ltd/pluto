use std::collections::BTreeSet;
use std::io::{self, IsTerminal};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crossterm::event::{
    self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEvent, KeyEventKind,
    KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::Modifier;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Paragraph, Wrap};
use ratatui::{Frame, Terminal};
use tokio::sync::{Notify, mpsc};
use tracing::warn;

use crate::events::{
    AppState, ControlMsg, DeployMode, EventReceiver, EventSeverity, HostPhase, HostView,
    PlutoEvent, RunRecorder, WaveStatus,
};
use crate::ui::grid::{
    GridDensity, HitTargets, HostGridParams, build_visible_hosts, render_host_grid,
    render_status_grid,
};
use crate::ui::headless::{
    format_apply_summary, format_build_summary, format_diff_summary, format_locks_table,
    format_status_table,
};
use crate::ui::plan_view::{PlanListEntry, PlanViewParams, build_plan_entries, render_plan_view};
use crate::ui::popup::{ActivePopup, render_popup};
use crate::ui::theme::{Theme, format_elapsed};

/// Active keyboard/scroll focus pane in the TUI layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaneFocus {
    Top,
    BottomLeft,
    BottomRight,
}

impl PaneFocus {
    fn next(self) -> Self {
        match self {
            Self::Top => Self::BottomLeft,
            Self::BottomLeft => Self::BottomRight,
            Self::BottomRight => Self::Top,
        }
    }
}

/// Filtering verbosity mode for the bottom-right event stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventFilter {
    Important,
    WarnErr,
    Verbose,
}

impl EventFilter {
    /// Cycles `Important -> WarnErr -> Verbose -> Important`.
    pub fn next(self) -> Self {
        match self {
            Self::Important => Self::WarnErr,
            Self::WarnErr => Self::Verbose,
            Self::Verbose => Self::Important,
        }
    }

    /// Human-readable label shown in the pane header.
    pub fn label(self) -> &'static str {
        match self {
            Self::Important => "Important",
            Self::WarnErr => "Warn/Err",
            Self::Verbose => "Verbose",
        }
    }
}

/// Interactive UI state owned exclusively by the TUI loop.
#[derive(Debug)]
pub struct TuiState {
    pub selected_host: Option<String>,
    pub selected_plan_idx: usize,
    pub focus: PaneFocus,
    pub density: GridDensity,
    pub event_filter: EventFilter,
    pub filter_text: String,
    pub filtering: bool,
    pub popup: Option<ActivePopup>,
    pub log_scroll: u16,
    pub event_scroll: u16,
    pub plan_diff_scroll: u16,
    pub follow_tail: bool,
    pub paused: bool,
    pub tick: u64,
    pub run_finished: bool,
    pub abort_requested: bool,
    pub is_replay: bool,
    pub started_at: Instant,
    pub last_click: Option<(Instant, String)>,
    pub hits: HitTargets,
    pub status_banner: Option<String>,
    pub cols: usize,
}

impl TuiState {
    /// Creates initial TUI state for a live or replayed run.
    pub fn new(is_replay: bool) -> Self {
        Self {
            selected_host: None,
            selected_plan_idx: 0,
            focus: PaneFocus::Top,
            density: GridDensity::Auto,
            event_filter: EventFilter::Important,
            filter_text: String::new(),
            filtering: false,
            popup: None,
            log_scroll: 0,
            event_scroll: 0,
            plan_diff_scroll: 0,
            follow_tail: true,
            paused: false,
            tick: 0,
            run_finished: false,
            abort_requested: false,
            is_replay,
            started_at: Instant::now(),
            last_click: None,
            hits: HitTargets::default(),
            status_banner: None,
            cols: 1,
        }
    }
}

/// Action returned by pure key/mouse handlers to the TUI runtime loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TuiAction {
    SendControl(ControlMsg),
    TriggerShutdown,
    Quit,
    ForceQuit,
}

/// Parameters required to run the interactive TUI event consumer.
pub struct TuiConsumerConfig {
    pub no_color: bool,
    pub is_replay: bool,
    pub run_id: Option<String>,
    pub recorder: Option<RunRecorder>,
    pub control_tx: Option<mpsc::Sender<ControlMsg>>,
    pub shutdown: Arc<Notify>,
}

struct TerminalGuard {
    _private: (),
}

impl TerminalGuard {
    fn enter() -> io::Result<Self> {
        install_panic_hook();
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
        Ok(Self { _private: () })
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        restore_terminal();
    }
}

fn restore_terminal() {
    let _ = disable_raw_mode();
    let mut stdout = io::stdout();
    let _ = execute!(
        stdout,
        LeaveAlternateScreen,
        DisableMouseCapture,
        crossterm::cursor::Show
    );
}

fn install_panic_hook() {
    static HOOK_INSTALLED: AtomicBool = AtomicBool::new(false);
    if HOOK_INSTALLED.swap(true, Ordering::SeqCst) {
        return;
    }
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        restore_terminal();
        prev(info);
    }));
}

/// Runs the interactive 10 FPS TUI event loop, recorder, and control channel bridge.
pub async fn run_tui_consumer(mut rx: EventReceiver, mut cfg: TuiConsumerConfig) -> AppState {
    let mut state = AppState::default();
    let mut ui = TuiState::new(cfg.is_replay);
    let theme = Theme::new(cfg.no_color);

    let guard = match TerminalGuard::enter() {
        Ok(g) => g,
        Err(err) => {
            warn!("failed to enter raw terminal mode: {err}");
            return drain_without_tui(&mut rx, &mut cfg.recorder).await;
        }
    };

    let mut terminal = match Terminal::new(CrosstermBackend::new(io::stdout())) {
        Ok(t) => t,
        Err(err) => {
            drop(guard);
            warn!("failed to initialize terminal backend: {err}");
            return drain_without_tui(&mut rx, &mut cfg.recorder).await;
        }
    };

    let stop_reader = Arc::new(AtomicBool::new(false));
    let (input_tx, mut input_rx) = mpsc::unbounded_channel::<Event>();
    let reader_handle = spawn_input_reader(Arc::clone(&stop_reader), input_tx);
    let mut ticker = tokio::time::interval(Duration::from_millis(100));
    let mut bus_open = true;
    let force_exit;

    loop {
        sync_selected_host(&state, &mut ui);
        let _ = terminal.draw(|frame| render_frame(frame, &state, &mut ui, &theme));

        tokio::select! {
            maybe_env = rx.recv(), if bus_open => match maybe_env {
                Some(env) => {
                    if let Some(rec) = &mut cfg.recorder
                        && let Err(err) = rec.record(&env)
                    {
                        warn!("failed to write run log: {err}");
                    }
                    if matches!(env.event, PlutoEvent::RunFinished { .. }) {
                        ui.run_finished = true;
                    }
                    state.apply(&env);
                }
                None => {
                    bus_open = false;
                    ui.run_finished = true;
                }
            },
            maybe_input = input_rx.recv() => {
                if let Some(ev) = maybe_input {
                    let actions = match ev {
                        Event::Key(key) if key.kind != KeyEventKind::Release => {
                            handle_key_event(key, &state, &mut ui)
                        }
                        Event::Mouse(mouse) => handle_mouse_event(mouse, &state, &mut ui),
                        _ => Vec::new(),
                    };
                    if dispatch_actions(&actions, &cfg).await {
                        force_exit = actions.contains(&TuiAction::ForceQuit);
                        break;
                    }
                }
            },
            _ = ticker.tick() => {
                ui.tick = ui.tick.wrapping_add(1);
            }
        }
    }

    stop_reader.store(true, Ordering::SeqCst);
    let _ = reader_handle.join();
    drop(terminal);
    drop(guard);

    state.dropped_logs = rx.dropped_logs();
    if force_exit {
        std::process::exit(130);
    }

    print_exit_summary(&state, cfg.no_color, cfg.run_id.as_deref(), cfg.is_replay);
    state
}

async fn drain_without_tui(rx: &mut EventReceiver, recorder: &mut Option<RunRecorder>) -> AppState {
    let mut state = AppState::default();
    while let Some(env) = rx.recv().await {
        if let Some(rec) = recorder
            && let Err(err) = rec.record(&env)
        {
            warn!("failed to write run log: {err}");
        }
        state.apply(&env);
    }
    state.dropped_logs = rx.dropped_logs();
    state
}

fn spawn_input_reader(
    stop: Arc<AtomicBool>,
    tx: mpsc::UnboundedSender<Event>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            match event::poll(Duration::from_millis(50)) {
                Ok(true) => {
                    if let Ok(ev) = event::read()
                        && tx.send(ev).is_err()
                    {
                        break;
                    }
                }
                Ok(false) => {}
                Err(_) => break,
            }
        }
    })
}

async fn dispatch_actions(actions: &[TuiAction], cfg: &TuiConsumerConfig) -> bool {
    let mut should_quit = false;
    for action in actions {
        match action {
            TuiAction::SendControl(msg) => {
                if let Some(tx) = &cfg.control_tx {
                    let _ = tx.send(*msg).await;
                }
            }
            TuiAction::TriggerShutdown => {
                cfg.shutdown.notify_waiters();
            }
            TuiAction::Quit | TuiAction::ForceQuit => {
                cfg.shutdown.notify_waiters();
                should_quit = true;
            }
        }
    }
    should_quit
}

fn print_exit_summary(state: &AppState, no_color: bool, run_id: Option<&str>, is_replay: bool) {
    if !io::stdout().is_terminal() && state.hosts.is_empty() {
        return;
    }
    match state.mode {
        Some(DeployMode::Diff) => print!("{}", format_diff_summary(state, no_color)),
        Some(DeployMode::Build) => print!("{}", format_build_summary(state, no_color)),
        Some(DeployMode::Status) => print!("{}", format_status_table(state, no_color)),
        Some(DeployMode::Locks) => print!("{}", format_locks_table(state, no_color)),
        Some(DeployMode::Exec) => {
            let total = state.hosts.len();
            let failed = state
                .hosts
                .values()
                .filter(|h| h.phase == HostPhase::Failed)
                .count();
            println!(
                "Exec summary: {}/{} ok, {} failed",
                total.saturating_sub(failed),
                total,
                failed
            );
        }
        Some(DeployMode::Apply | DeployMode::Rollback) => {
            print!("{}", format_apply_summary(state, no_color));
        }
        _ => {}
    }
    if let Some(id) = run_id
        && !is_replay
    {
        println!("\nRun log: pluto replay {id}");
    }
}

/// Renders one complete TUI frame cleanly into `frame`.
pub fn render_frame(frame: &mut Frame<'_>, state: &AppState, ui: &mut TuiState, theme: &Theme) {
    ui.hits.clear();
    let area = frame.area();
    if area.width < 16 || area.height < 6 {
        return;
    }

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(4), Constraint::Length(1)])
        .split(area);

    render_header_bar(frame, rows[0], state, ui, theme);

    if state.mode == Some(DeployMode::Diff) {
        let plan_params = PlanViewParams {
            selected_idx: ui.selected_plan_idx,
            diff_scroll: ui.plan_diff_scroll,
            filter: &ui.filter_text,
            left_focused: ui.focus != PaneFocus::BottomRight,
            tick: ui.tick,
            theme,
        };
        render_plan_view(frame, rows[1], state, &plan_params, &mut ui.hits);
    } else {
        let body = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
            .split(rows[1]);

        let grid_params = HostGridParams {
            selected_host: ui.selected_host.as_deref(),
            focused: ui.focus == PaneFocus::Top,
            density: ui.density,
            filter: &ui.filter_text,
            tick: ui.tick,
            is_replay: ui.is_replay,
            theme,
        };

        if state.mode == Some(DeployMode::Status) {
            render_status_grid(frame, body[0], state, grid_params, &mut ui.hits);
        } else {
            ui.cols = render_host_grid(frame, body[0], state, grid_params, &mut ui.hits);
        }

        render_bottom_panes(frame, body[1], state, ui, theme);
    }

    render_footer_bar(frame, rows[2], state, ui, theme);

    if let Some(popup) = &ui.popup {
        render_popup(frame, area, state, popup, theme, &mut ui.hits);
    }
}

fn render_header_bar(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &AppState,
    ui: &TuiState,
    theme: &Theme,
) {
    let total = state.hosts.len();
    let ok = state
        .hosts
        .values()
        .filter(|h| matches!(h.phase, HostPhase::Done | HostPhase::Skipped))
        .count();
    let rbk = state
        .hosts
        .values()
        .filter(|h| h.phase == HostPhase::RolledBack)
        .count();
    let failed = state
        .hosts
        .values()
        .filter(|h| h.phase == HostPhase::Failed)
        .count();
    let running = total.saturating_sub(ok + rbk + failed);

    let mode_tag = if ui.is_replay {
        "replay"
    } else {
        match state.mode {
            Some(DeployMode::Diff) => "diff (read-only)",
            Some(DeployMode::Build) => "build",
            Some(DeployMode::Apply) => "apply",
            Some(DeployMode::Rollback) => "rollback",
            Some(DeployMode::Exec) => "exec",
            Some(DeployMode::Status) => "status",
            Some(DeployMode::Locks) => "locks",
            Some(DeployMode::Replay) => "replay",
            None => "starting",
        }
    };
    let hive = if state.hive.is_empty() {
        "-"
    } else {
        &state.hive
    };
    let rev = if state.git_rev.is_empty() {
        "-"
    } else {
        &state.git_rev
    };
    let elapsed_ms = state
        .duration_ms
        .unwrap_or_else(|| ui.started_at.elapsed().as_millis() as u64);

    let mut spans = vec![
        Span::styled(format!(" pluto {mode_tag}"), theme.accent),
        Span::styled(" | ", theme.muted),
        Span::styled(hive, theme.header),
        Span::styled(format!(" | {rev} | "), theme.muted),
        Span::styled(format!("Ok:{ok} "), theme.ok),
        Span::styled(format!("Run:{running} "), theme.info),
    ];
    if rbk > 0 {
        spans.push(Span::styled(format!("Rbk:{rbk} "), theme.orange));
    }
    if failed > 0 {
        spans.push(Span::styled(format!("Err:{failed} "), theme.err));
    }
    spans.push(Span::styled(format!("| {}", format_elapsed(elapsed_ms)), theme.muted));

    if ui.run_finished {
        spans.push(Span::styled(" | Done (q)", theme.ok));
    }

    if let Some(auth_host) = state.active_auth_touch_host() {
        let auth_label = format!(" [Auth: Touch {auth_host}]");
        let auth_w = (auth_label.chars().count() as u16).min(area.width / 2);
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Min(1), Constraint::Length(auth_w)])
            .split(area);
        frame.render_widget(Paragraph::new(Line::from(spans)), cols[0]);
        frame.render_widget(
            Paragraph::new(Span::styled(
                auth_label,
                theme.cyan.add_modifier(Modifier::BOLD),
            )),
            cols[1],
        );
        return;
    }

    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn render_bottom_panes(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &AppState,
    ui: &mut TuiState,
    theme: &Theme,
) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(area);
    ui.hits.bottom_left = cols[0];
    ui.hits.bottom_right = cols[1];

    render_selected_host_tail(frame, cols[0], state, ui, theme);
    render_event_stream(frame, cols[1], state, ui, theme);
}

fn render_selected_host_tail(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &AppState,
    ui: &TuiState,
    theme: &Theme,
) {
    let host_opt = ui
        .selected_host
        .as_deref()
        .and_then(|name| state.hosts.get(name));
    let title = match host_opt {
        Some(h) => format!(" Selected: {} ({:?}) ", h.name, h.phase),
        None => " Selected host ".to_string(),
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(theme.border(ui.focus == PaneFocus::BottomLeft))
        .title(title);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let Some(host) = host_opt else {
        frame.render_widget(
            Paragraph::new(Span::styled("No host selected.", theme.muted)),
            inner,
        );
        return;
    };

    if inner.height < 2 {
        return;
    }

    let mut lines = Vec::new();
    lines.push(build_breadcrumb_line(host, theme));

    if let Some(detail) = &host.detail {
        let style = if matches!(host.phase, HostPhase::Failed) {
            theme.err
        } else if host.phase == HostPhase::RolledBack {
            theme.orange
        } else {
            theme.muted
        };
        lines.push(Line::from(Span::styled(detail.clone(), style)));
    }

    if !host.checks.is_empty() {
        let passed = host.checks.iter().filter(|c| c.passed).count();
        let chk_style = if passed == host.checks.len() {
            theme.ok
        } else {
            theme.err
        };
        lines.push(Line::from(Span::styled(
            format!("Checks: {passed}/{} passed", host.checks.len()),
            chk_style,
        )));
    }

    for entry in &host.logs {
        let ts = entry.ts.format("%H:%M:%S");
        lines.push(Line::from(vec![
            Span::styled(format!("[{ts}] "), theme.muted),
            Span::raw(entry.line.clone()),
        ]));
    }

    let max_scroll = lines.len().saturating_sub(inner.height as usize) as u16;
    let scroll = if ui.follow_tail {
        max_scroll
    } else {
        ui.log_scroll.min(max_scroll)
    };
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .scroll((scroll, 0)),
        inner,
    );
}

fn build_breadcrumb_line<'a>(host: &'a HostView, theme: &'a Theme) -> Line<'a> {
    const STEPS: [&str; 6] = ["Eval", "Build", "Pull", "Activate", "Soak", "Done"];
    let active_idx = match host.phase {
        HostPhase::Queued | HostPhase::Evaluating | HostPhase::Evaluated => 0,
        HostPhase::Building | HostPhase::BuildingOnTarget | HostPhase::Built => 1,
        HostPhase::Pulling => 2,
        HostPhase::Activating | HostPhase::Finalizing => 3,
        HostPhase::Soaking | HostPhase::Checking | HostPhase::Running => 4,
        HostPhase::Done | HostPhase::Skipped | HostPhase::RolledBack | HostPhase::Failed => 5,
    };

    let mut spans = Vec::new();
    for (idx, step) in STEPS.iter().enumerate() {
        if idx > 0 {
            spans.push(Span::styled(" > ", theme.muted));
        }
        let label = if idx == 5 && host.phase == HostPhase::RolledBack {
            "Rollback"
        } else if idx == 5 && host.phase == HostPhase::Failed {
            "Failed"
        } else if idx == 5 && host.phase == HostPhase::Skipped {
            "Skipped"
        } else {
            *step
        };
        if idx == active_idx {
            let style = match host.phase {
                HostPhase::Failed => theme.err.add_modifier(Modifier::BOLD),
                HostPhase::RolledBack => theme.orange.add_modifier(Modifier::BOLD),
                HostPhase::Done => theme.ok.add_modifier(Modifier::BOLD),
                _ => theme.accent,
            };
            spans.push(Span::styled(format!("[{label}]"), style));
        } else if idx < active_idx {
            spans.push(Span::styled(label, theme.ok));
        } else {
            spans.push(Span::styled(label, theme.muted));
        }
    }
    Line::from(spans)
}

fn render_event_stream(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &AppState,
    ui: &TuiState,
    theme: &Theme,
) {
    let title = format!(" Events ({}) (e: filter) ", ui.event_filter.label());
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(theme.border(ui.focus == PaneFocus::BottomRight))
        .title(title);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let entries = build_filtered_events(state, ui.event_filter);
    if entries.is_empty() {
        frame.render_widget(
            Paragraph::new(Span::styled("No events yet.", theme.muted)),
            inner,
        );
        return;
    }

    let lines: Vec<Line<'_>> = entries
        .into_iter()
        .map(|(ts, sev, scope, msg)| {
            let style = match sev {
                EventSeverity::Info => theme.info,
                EventSeverity::Warn => theme.warn,
                EventSeverity::Error => theme.err,
            };
            Line::from(vec![
                Span::styled(format!("{ts} "), theme.muted),
                Span::styled(format!("[{scope}] "), style),
                Span::raw(msg),
            ])
        })
        .collect();

    let max_scroll = lines.len().saturating_sub(inner.height as usize) as u16;
    let scroll = if ui.follow_tail {
        max_scroll
    } else {
        ui.event_scroll.min(max_scroll)
    };
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .scroll((scroll, 0)),
        inner,
    );
}

/// Filters and coalesces events according to the active `EventFilter`.
pub fn build_filtered_events(
    state: &AppState,
    filter: EventFilter,
) -> Vec<(String, EventSeverity, String, String)> {
    let mut out: Vec<(String, EventSeverity, String, String)> = Vec::new();
    for ev in &state.events {
        if filter == EventFilter::WarnErr && ev.severity == EventSeverity::Info {
            continue;
        }
        let ts = ev.ts.format("%H:%M:%S").to_string();
        if filter == EventFilter::Important
            && ev.severity == EventSeverity::Info
            && let Some(prev) = out.last_mut()
            && prev.2 == ev.scope
            && prev.1 == EventSeverity::Info
        {
            prev.0 = ts;
            prev.3 = ev.message.clone();
            continue;
        }
        out.push((ts, ev.severity, ev.scope.clone(), ev.message.clone()));
    }
    out
}

fn render_footer_bar(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &AppState,
    ui: &TuiState,
    theme: &Theme,
) {
    if ui.filtering {
        let line = Line::from(vec![
            Span::styled(" Filter: ", theme.accent),
            Span::raw(format!("{}_", ui.filter_text)),
            Span::styled("  (Enter: apply, Esc: clear)", theme.muted),
        ]);
        frame.render_widget(Paragraph::new(line), area);
        return;
    }

    if let Some(banner) = &ui.status_banner {
        frame.render_widget(Paragraph::new(Span::styled(format!(" {banner}"), theme.warn)), area);
        return;
    }

    let hints = if state.mode == Some(DeployMode::Diff) {
        " [j/k] Group  [/] Filter  [Tab] Pane  [?] Help  [q] Quit"
    } else {
        " [hjkl/arrows] Select  [Enter] Inspect  [f] Next err  [e] Events  [z] Density  [p] Pause  [w] Waves  [a] Abort  [?] Help  [q] Quit"
    };
    frame.render_widget(Paragraph::new(Span::styled(hints, theme.muted)), area);
}

fn sync_selected_host(state: &AppState, ui: &mut TuiState) {
    let waves = build_visible_hosts(state, &ui.filter_text);
    let visible: Vec<&str> = waves
        .iter()
        .flat_map(|(_, names)| names.iter().map(String::as_str))
        .collect();
    if visible.is_empty() {
        ui.selected_host = None;
        return;
    }
    if let Some(sel) = &ui.selected_host
        && visible.contains(&sel.as_str())
    {
        return;
    }
    ui.selected_host = Some(visible[0].to_string());
}

/// Processes a single keyboard event into UI state updates and control actions.
pub fn handle_key_event(key: KeyEvent, state: &AppState, ui: &mut TuiState) -> Vec<TuiAction> {
    if is_ctrl_char(&key, 'c') {
        return handle_ctrl_c(ui, state);
    }

    if ui.popup.is_some() {
        return handle_popup_key(key, state, ui);
    }

    if ui.filtering {
        return handle_filter_key(key, ui);
    }

    ui.status_banner = None;
    handle_main_key(key, state, ui)
}

fn handle_ctrl_c(ui: &mut TuiState, state: &AppState) -> Vec<TuiAction> {
    if ui.run_finished || ui.is_replay || matches!(state.mode, Some(DeployMode::Diff | DeployMode::Status)) {
        return vec![TuiAction::Quit];
    }
    if ui.abort_requested {
        return vec![TuiAction::ForceQuit];
    }
    ui.abort_requested = true;
    ui.status_banner = Some("Stopping after in-flight hosts settle (Ctrl-C again to force exit)".into());
    vec![
        TuiAction::SendControl(ControlMsg::AbortRemaining),
        TuiAction::TriggerShutdown,
    ]
}

fn handle_filter_key(key: KeyEvent, ui: &mut TuiState) -> Vec<TuiAction> {
    if is_ctrl_char(&key, 'g') || key.code == KeyCode::Esc {
        ui.filtering = false;
        ui.filter_text.clear();
        return Vec::new();
    }
    match key.code {
        KeyCode::Enter => ui.filtering = false,
        KeyCode::Backspace => {
            ui.filter_text.pop();
        }
        KeyCode::Char(c) => ui.filter_text.push(c),
        _ => {}
    }
    Vec::new()
}

fn handle_main_key(key: KeyEvent, state: &AppState, ui: &mut TuiState) -> Vec<TuiAction> {
    if is_ctrl_char(&key, 's') {
        ui.filtering = true;
        return Vec::new();
    }
    if is_ctrl_char(&key, 'g') {
        ui.filter_text.clear();
        return Vec::new();
    }
    if is_ctrl_char(&key, 'n') {
        return move_action(state, ui, MoveDir::Down);
    }
    if is_ctrl_char(&key, 'p') {
        return move_action(state, ui, MoveDir::Up);
    }
    if is_ctrl_char(&key, 'f') {
        return move_action(state, ui, MoveDir::Right);
    }
    if is_ctrl_char(&key, 'b') {
        return move_action(state, ui, MoveDir::Left);
    }
    if is_ctrl_char(&key, 'a') {
        return move_action(state, ui, MoveDir::RowStart);
    }
    if is_ctrl_char(&key, 'e') {
        return move_action(state, ui, MoveDir::RowEnd);
    }

    match key.code {
        KeyCode::Char('q') => {
            if ui.run_finished
                || ui.is_replay
                || matches!(
                    state.mode,
                    Some(DeployMode::Diff | DeployMode::Status | DeployMode::Locks)
                )
            {
                vec![TuiAction::Quit]
            } else {
                ui.popup = Some(ActivePopup::AbortConfirm);
                Vec::new()
            }
        }
        KeyCode::Char('?') => {
            ui.popup = Some(ActivePopup::Help);
            Vec::new()
        }
        KeyCode::Char('/') => {
            ui.filtering = true;
            Vec::new()
        }
        KeyCode::Tab => {
            ui.focus = ui.focus.next();
            Vec::new()
        }
        KeyCode::Char('j') | KeyCode::Down => move_action(state, ui, MoveDir::Down),
        KeyCode::Char('k') | KeyCode::Up => move_action(state, ui, MoveDir::Up),
        KeyCode::Char('h') | KeyCode::Left => move_action(state, ui, MoveDir::Left),
        KeyCode::Char('l') | KeyCode::Right => move_action(state, ui, MoveDir::Right),
        KeyCode::Char('g') | KeyCode::Home => move_action(state, ui, MoveDir::Top),
        KeyCode::Char('G') | KeyCode::End => move_action(state, ui, MoveDir::Bottom),
        KeyCode::Char('z') => {
            ui.density = ui.density.next();
            Vec::new()
        }
        KeyCode::Char('e') => {
            ui.event_filter = ui.event_filter.next();
            Vec::new()
        }
        KeyCode::Char('f') => {
            jump_next_failure(state, ui);
            Vec::new()
        }
        KeyCode::Char('w') => {
            ui.popup = Some(ActivePopup::WaveControl {
                selected_idx: 0,
                confirm_continue: None,
            });
            Vec::new()
        }
        KeyCode::Char('p') => {
            ui.paused = !ui.paused;
            let msg = if ui.paused {
                ControlMsg::PauseWaves
            } else {
                ControlMsg::ResumeWaves
            };
            vec![TuiAction::SendControl(msg)]
        }
        KeyCode::Char('a') => {
            ui.popup = Some(ActivePopup::AbortConfirm);
            Vec::new()
        }
        KeyCode::Enter => {
            open_inspector_for_selection(state, ui);
            Vec::new()
        }
        _ => Vec::new(),
    }
}

fn handle_popup_key(key: KeyEvent, state: &AppState, ui: &mut TuiState) -> Vec<TuiAction> {
    let Some(popup) = ui.popup.take() else {
        return Vec::new();
    };
    let mut actions = Vec::new();
    let next = match popup {
        ActivePopup::Help => {
            if matches!(key.code, KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q' | '?'))
                || is_ctrl_char(&key, 'g')
            {
                None
            } else {
                Some(ActivePopup::Help)
            }
        }
        ActivePopup::AbortConfirm => match key.code {
            KeyCode::Char('y' | 'Y') => {
                ui.abort_requested = true;
                ui.status_banner = Some("Aborting remaining waves after in-flight hosts settle".into());
                actions.push(TuiAction::SendControl(ControlMsg::AbortRemaining));
                None
            }
            KeyCode::Char('n' | 'N' | 'q') | KeyCode::Esc => None,
            _ if is_ctrl_char(&key, 'g') => None,
            _ => Some(ActivePopup::AbortConfirm),
        },
        ActivePopup::HostInspector {
            host,
            tab,
            scroll,
            search,
            searching,
            match_idx,
        } => handle_inspector_key(
            key,
            state,
            InspectorKeyState {
                host,
                tab,
                scroll,
                search,
                searching,
                match_idx,
            },
        ),
        ActivePopup::WaveControl {
            selected_idx,
            confirm_continue,
        } => {
            let (updated, ctrl) =
                handle_wave_popup_key(key, state, selected_idx, confirm_continue, ui);
            actions.extend(ctrl);
            updated
        }
    };
    ui.popup = next;
    actions
}

struct InspectorKeyState {
    host: String,
    tab: usize,
    scroll: u16,
    search: String,
    searching: bool,
    match_idx: usize,
}

fn handle_inspector_key(
    key: KeyEvent,
    state: &AppState,
    mut st: InspectorKeyState,
) -> Option<ActivePopup> {
    if st.searching {
        if key.code == KeyCode::Esc || is_ctrl_char(&key, 'g') {
            st.searching = false;
        } else if key.code == KeyCode::Enter {
            st.searching = false;
            st.match_idx = 0;
        } else if key.code == KeyCode::Backspace {
            st.search.pop();
        } else if let KeyCode::Char(c) = key.code {
            st.search.push(c);
        }
        return Some(ActivePopup::HostInspector {
            host: st.host,
            tab: st.tab,
            scroll: st.scroll,
            search: st.search,
            searching: st.searching,
            match_idx: st.match_idx,
        });
    }

    if matches!(key.code, KeyCode::Esc | KeyCode::Char('q')) || is_ctrl_char(&key, 'g') {
        return None;
    }

    match key.code {
        KeyCode::Char('1') => {
            st.tab = 0;
            st.scroll = 0;
        }
        KeyCode::Char('2') => {
            st.tab = 1;
            st.scroll = 0;
        }
        KeyCode::Char('3') => {
            st.tab = 2;
            st.scroll = 0;
        }
        KeyCode::Tab => {
            st.tab = (st.tab + 1) % 3;
            st.scroll = 0;
        }
        KeyCode::Char('j') | KeyCode::Down => st.scroll = st.scroll.saturating_add(1),
        KeyCode::Char('k') | KeyCode::Up => st.scroll = st.scroll.saturating_sub(1),
        KeyCode::Char('/') if st.tab == 2 => st.searching = true,
        KeyCode::Char('n') if st.tab == 2 && !st.search.is_empty() => {
            let count = count_log_matches(state, &st.host, &st.search);
            if count > 0 {
                st.match_idx = (st.match_idx + 1) % count;
            }
        }
        KeyCode::Char('N') if st.tab == 2 && !st.search.is_empty() => {
            let count = count_log_matches(state, &st.host, &st.search);
            if count > 0 {
                st.match_idx = (st.match_idx + count - 1) % count;
            }
        }
        _ => {}
    }

    Some(ActivePopup::HostInspector {
        host: st.host,
        tab: st.tab,
        scroll: st.scroll,
        search: st.search,
        searching: st.searching,
        match_idx: st.match_idx,
    })
}

fn count_log_matches(state: &AppState, host: &str, query: &str) -> usize {
    let needle = query.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return 0;
    }
    state
        .hosts
        .get(host)
        .map(|h| {
            h.logs
                .iter()
                .filter(|l| l.line.to_ascii_lowercase().contains(&needle))
                .count()
        })
        .unwrap_or(0)
}

fn handle_wave_popup_key(
    key: KeyEvent,
    state: &AppState,
    mut selected_idx: usize,
    mut confirm_continue: Option<i32>,
    ui: &mut TuiState,
) -> (Option<ActivePopup>, Vec<TuiAction>) {
    let waves: Vec<_> = state.waves.values().collect();
    if let Some(wave_id) = confirm_continue {
        return match key.code {
            KeyCode::Char('y' | 'Y') => {
                ui.paused = false;
                (
                    Some(ActivePopup::WaveControl {
                        selected_idx,
                        confirm_continue: None,
                    }),
                    vec![TuiAction::SendControl(ControlMsg::ContinueWave {
                        wave: wave_id,
                    })],
                )
            }
            KeyCode::Char('n' | 'N') | KeyCode::Esc => (
                Some(ActivePopup::WaveControl {
                    selected_idx,
                    confirm_continue: None,
                }),
                Vec::new(),
            ),
            _ => (
                Some(ActivePopup::WaveControl {
                    selected_idx,
                    confirm_continue: Some(wave_id),
                }),
                Vec::new(),
            ),
        };
    }

    if matches!(key.code, KeyCode::Esc | KeyCode::Char('q')) || is_ctrl_char(&key, 'g') {
        return (None, Vec::new());
    }

    let mut actions = Vec::new();
    match key.code {
        KeyCode::Char('j') | KeyCode::Down if !waves.is_empty() => {
            selected_idx = (selected_idx + 1).min(waves.len() - 1);
        }
        KeyCode::Char('k') | KeyCode::Up => {
            selected_idx = selected_idx.saturating_sub(1);
        }
        KeyCode::Char('p') => {
            ui.paused = !ui.paused;
            let msg = if ui.paused {
                ControlMsg::PauseWaves
            } else {
                ControlMsg::ResumeWaves
            };
            actions.push(TuiAction::SendControl(msg));
        }
        KeyCode::Enter | KeyCode::Char(' ') => {
            ui.paused = false;
            actions.push(TuiAction::SendControl(ControlMsg::AdvancePausedWave));
        }
        KeyCode::Char('c') => {
            if let Some(w) = waves.get(selected_idx)
                && w.status == WaveStatus::Stopped
            {
                confirm_continue = Some(w.wave);
            }
        }
        KeyCode::Char('a') => {
            return (Some(ActivePopup::AbortConfirm), Vec::new());
        }
        _ => {}
    }

    (
        Some(ActivePopup::WaveControl {
            selected_idx,
            confirm_continue,
        }),
        actions,
    )
}

#[derive(Clone, Copy)]
enum MoveDir {
    Left,
    Right,
    Up,
    Down,
    RowStart,
    RowEnd,
    Top,
    Bottom,
}

fn move_action(state: &AppState, ui: &mut TuiState, dir: MoveDir) -> Vec<TuiAction> {
    if state.mode == Some(DeployMode::Diff) {
        let count = build_plan_entries(state, &ui.filter_text).len();
        if count == 0 {
            return Vec::new();
        }
        if ui.focus == PaneFocus::BottomRight {
            match dir {
                MoveDir::Down => ui.plan_diff_scroll = ui.plan_diff_scroll.saturating_add(1),
                MoveDir::Up => ui.plan_diff_scroll = ui.plan_diff_scroll.saturating_sub(1),
                MoveDir::Top => ui.plan_diff_scroll = 0,
                _ => {}
            }
            return Vec::new();
        }
        let next = match dir {
            MoveDir::Down | MoveDir::Right => (ui.selected_plan_idx + 1).min(count - 1),
            MoveDir::Up | MoveDir::Left => ui.selected_plan_idx.saturating_sub(1),
            MoveDir::Top | MoveDir::RowStart => 0,
            MoveDir::Bottom | MoveDir::RowEnd => count - 1,
        };
        if next != ui.selected_plan_idx {
            ui.selected_plan_idx = next;
            ui.plan_diff_scroll = 0;
        }
        return Vec::new();
    }

    match ui.focus {
        PaneFocus::Top => move_grid_cursor(state, ui, dir),
        PaneFocus::BottomLeft => {
            ui.follow_tail = false;
            match dir {
                MoveDir::Down => ui.log_scroll = ui.log_scroll.saturating_add(1),
                MoveDir::Up => ui.log_scroll = ui.log_scroll.saturating_sub(1),
                MoveDir::Top => ui.log_scroll = 0,
                MoveDir::Bottom => ui.follow_tail = true,
                _ => {}
            }
        }
        PaneFocus::BottomRight => {
            ui.follow_tail = false;
            match dir {
                MoveDir::Down => ui.event_scroll = ui.event_scroll.saturating_add(1),
                MoveDir::Up => ui.event_scroll = ui.event_scroll.saturating_sub(1),
                MoveDir::Top => ui.event_scroll = 0,
                MoveDir::Bottom => ui.follow_tail = true,
                _ => {}
            }
        }
    }
    Vec::new()
}

fn move_grid_cursor(state: &AppState, ui: &mut TuiState, dir: MoveDir) {
    let flat: Vec<String> = build_visible_hosts(state, &ui.filter_text)
        .into_iter()
        .flat_map(|(_, names)| names)
        .collect();
    if flat.is_empty() {
        ui.selected_host = None;
        return;
    }

    let cols = if state.mode == Some(DeployMode::Status) {
        1
    } else {
        ui.cols.max(1)
    };
    let cur = ui
        .selected_host
        .as_deref()
        .and_then(|s| flat.iter().position(|n| n == s))
        .unwrap_or(0);

    let next = match dir {
        MoveDir::Left => cur.saturating_sub(1),
        MoveDir::Right => (cur + 1).min(flat.len() - 1),
        MoveDir::Up => cur.saturating_sub(cols),
        MoveDir::Down => (cur + cols).min(flat.len() - 1),
        MoveDir::RowStart => (cur / cols) * cols,
        MoveDir::RowEnd => ((cur / cols) * cols + cols - 1).min(flat.len() - 1),
        MoveDir::Top => 0,
        MoveDir::Bottom => flat.len() - 1,
    };

    ui.selected_host = Some(flat[next].clone());
    ui.follow_tail = true;
}

fn jump_next_failure(state: &AppState, ui: &mut TuiState) {
    let bad: Vec<String> = state
        .hosts
        .values()
        .filter(|h| matches!(h.phase, HostPhase::Failed | HostPhase::RolledBack))
        .map(|h| h.name.clone())
        .collect();
    if bad.is_empty() {
        return;
    }
    let next_idx = ui
        .selected_host
        .as_deref()
        .and_then(|cur| bad.iter().position(|n| n == cur))
        .map(|idx| (idx + 1) % bad.len())
        .unwrap_or(0);
    ui.selected_host = Some(bad[next_idx].clone());
    ui.follow_tail = true;
}

fn open_inspector_for_selection(state: &AppState, ui: &mut TuiState) {
    if state.mode == Some(DeployMode::Diff) {
        let entries = build_plan_entries(state, &ui.filter_text);
        if let Some(entry) = entries.get(ui.selected_plan_idx) {
            let host = match entry {
                PlanListEntry::DiffGroup(g) => g.hosts.first().cloned(),
                PlanListEntry::Unchanged(hosts) => hosts.first().cloned(),
                PlanListEntry::Failed(hosts) => hosts.first().map(|(h, _)| h.clone()),
            };
            if let Some(h) = host {
                ui.popup = Some(ActivePopup::HostInspector {
                    host: h,
                    tab: 1,
                    scroll: 0,
                    search: String::new(),
                    searching: false,
                    match_idx: 0,
                });
            }
        }
        return;
    }

    if let Some(host) = ui.selected_host.clone() {
        ui.popup = Some(ActivePopup::HostInspector {
            host,
            tab: 0,
            scroll: 0,
            search: String::new(),
            searching: false,
            match_idx: 0,
        });
    }
}

/// Processes a mouse click or scroll event against hit-tested layout regions.
pub fn handle_mouse_event(mouse: MouseEvent, state: &AppState, ui: &mut TuiState) -> Vec<TuiAction> {
    let col = mouse.column;
    let row = mouse.row;
    match mouse.kind {
        MouseEventKind::Down(MouseButton::Left) => handle_left_click(col, row, ui),
        MouseEventKind::ScrollUp => handle_scroll(col, row, true, state, ui),
        MouseEventKind::ScrollDown => handle_scroll(col, row, false, state, ui),
        _ => Vec::new(),
    }
}

fn handle_left_click(col: u16, row: u16, ui: &mut TuiState) -> Vec<TuiAction> {
    if let Some(ActivePopup::HostInspector {
        host,
        tab: _,
        scroll: _,
        search,
        searching,
        match_idx,
    }) = ui.popup.clone()
    {
        for (rect, tab_idx) in &ui.hits.popup_tabs {
            if rect_contains(*rect, col, row) {
                ui.popup = Some(ActivePopup::HostInspector {
                    host,
                    tab: *tab_idx,
                    scroll: 0,
                    search,
                    searching,
                    match_idx,
                });
                break;
            }
        }
        return Vec::new();
    }

    for (rect, name) in &ui.hits.host_cells {
        if rect_contains(*rect, col, row) {
            ui.focus = PaneFocus::Top;
            let now = Instant::now();
            let double_click = ui.last_click.as_ref().is_some_and(|(t, prev)| {
                prev == name && now.duration_since(*t) <= Duration::from_millis(450)
            });
            ui.selected_host = Some(name.clone());
            ui.follow_tail = true;
            ui.last_click = Some((now, name.clone()));
            if double_click {
                ui.popup = Some(ActivePopup::HostInspector {
                    host: name.clone(),
                    tab: 0,
                    scroll: 0,
                    search: String::new(),
                    searching: false,
                    match_idx: 0,
                });
            }
            return Vec::new();
        }
    }

    for (rect, idx) in &ui.hits.plan_groups {
        if rect_contains(*rect, col, row) {
            ui.selected_plan_idx = *idx;
            ui.plan_diff_scroll = 0;
            ui.focus = PaneFocus::Top;
            return Vec::new();
        }
    }

    if rect_contains(ui.hits.bottom_left, col, row) {
        ui.focus = PaneFocus::BottomLeft;
    } else if rect_contains(ui.hits.bottom_right, col, row) {
        ui.focus = PaneFocus::BottomRight;
    } else if rect_contains(ui.hits.top_pane, col, row) {
        ui.focus = PaneFocus::Top;
    }

    Vec::new()
}

fn handle_scroll(
    col: u16,
    row: u16,
    up: bool,
    state: &AppState,
    ui: &mut TuiState,
) -> Vec<TuiAction> {
    if let Some(ActivePopup::HostInspector {
        host,
        tab,
        mut scroll,
        search,
        searching,
        match_idx,
    }) = ui.popup.take()
    {
        scroll = if up {
            scroll.saturating_sub(2)
        } else {
            scroll.saturating_add(2)
        };
        ui.popup = Some(ActivePopup::HostInspector {
            host,
            tab,
            scroll,
            search,
            searching,
            match_idx,
        });
        return Vec::new();
    }

    let dir = if up { MoveDir::Up } else { MoveDir::Down };
    if rect_contains(ui.hits.bottom_left, col, row) {
        ui.focus = PaneFocus::BottomLeft;
    } else if rect_contains(ui.hits.bottom_right, col, row) {
        ui.focus = PaneFocus::BottomRight;
    } else if rect_contains(ui.hits.top_pane, col, row) {
        ui.focus = PaneFocus::Top;
    }
    move_action(state, ui, dir)
}

fn rect_contains(r: Rect, col: u16, row: u16) -> bool {
    col >= r.x && col < r.x.saturating_add(r.width) && row >= r.y && row < r.y.saturating_add(r.height)
}

fn is_ctrl_char(key: &KeyEvent, ch: char) -> bool {
    key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char(ch)
}

/// Counts unique hosts referenced in `state.events` vs `state.hosts` (helper for summary display).
pub fn collect_failed_or_rolled_back(state: &AppState) -> Vec<&str> {
    let mut names = BTreeSet::new();
    for h in state.hosts.values() {
        if matches!(h.phase, HostPhase::Failed | HostPhase::RolledBack) {
            names.insert(h.name.as_str());
        }
    }
    names.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use ratatui::backend::TestBackend;
    use crate::events::{EventEnvelope, HostStatusReport, LockInfo, LogStream};

    fn stamp(event: PlutoEvent) -> EventEnvelope {
        EventEnvelope {
            ts: Utc::now(),
            event,
        }
    }

    fn buffer_text(terminal: &Terminal<TestBackend>) -> String {
        let buf = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    fn sample_apply_state() -> AppState {
        let mut state = AppState::default();
        state.apply(&stamp(PlutoEvent::RunStarted {
            run_id: "r1".into(),
            hive: "office-edge".into(),
            git_rev: "a1b2c3d".into(),
            mode: DeployMode::Apply,
        }));
        state.apply(&stamp(PlutoEvent::HostDiscovered {
            host: "raspi-01".into(),
            wave: 0,
            arch: "aarch64-linux".into(),
            build_on_target: true,
        }));
        state.apply(&stamp(PlutoEvent::HostDiscovered {
            host: "nuc-01".into(),
            wave: 1,
            arch: "x86_64-linux".into(),
            build_on_target: false,
        }));
        state.apply(&stamp(PlutoEvent::HostPhase {
            host: "raspi-01".into(),
            phase: HostPhase::Done,
            detail: Some("reboot required".into()),
        }));
        state.apply(&stamp(PlutoEvent::HostPhase {
            host: "nuc-01".into(),
            phase: HostPhase::RolledBack,
            detail: Some("check failed".into()),
        }));
        state.apply(&stamp(PlutoEvent::AuthTouchRequired {
            host: "nuc-01".into(),
            started_at: Utc::now(),
        }));
        state.apply(&stamp(PlutoEvent::HostCheckResult {
            host: "nuc-01".into(),
            name: "api".into(),
            passed: false,
            elapsed_ms: 42,
            message: "HTTP 502".into(),
        }));
        state.apply(&stamp(PlutoEvent::HostLog {
            host: "nuc-01".into(),
            stream: LogStream::Stdout,
            line: "switch-to-configuration: ok".into(),
        }));
        state.apply(&stamp(PlutoEvent::WaveState {
            wave: 0,
            status: WaveStatus::Completed,
            ok: 1,
            failed: 0,
            rolled_back: 0,
        }));
        state.apply(&stamp(PlutoEvent::WaveState {
            wave: 1,
            status: WaveStatus::Stopped,
            ok: 0,
            failed: 0,
            rolled_back: 1,
        }));
        state
    }

    #[test]
    fn renders_apply_layout_at_large_and_compact_sizes() {
        let state = sample_apply_state();
        let theme = Theme::new(true);

        for (w, h) in [(120, 36), (80, 24)] {
            let mut ui = TuiState::new(false);
            let mut terminal = Terminal::new(TestBackend::new(w, h)).unwrap();
            terminal
                .draw(|f| render_frame(f, &state, &mut ui, &theme))
                .unwrap();
            let screen = buffer_text(&terminal);
            assert!(screen.contains("office-edge"));
            assert!(screen.contains("Auth: Touch nuc-01"));
            assert!(screen.contains("raspi-01"));
            assert!(screen.contains("nuc-01"));
        }
    }

    #[test]
    fn renders_200_host_fleet_without_panics() {
        let mut state = AppState::default();
        state.apply(&stamp(PlutoEvent::RunStarted {
            run_id: "big".into(),
            hive: "fleet-200".into(),
            git_rev: "beef001".into(),
            mode: DeployMode::Apply,
        }));
        for i in 0..200 {
            state.apply(&stamp(PlutoEvent::HostDiscovered {
                host: format!("node-{i:03}"),
                wave: i / 50,
                arch: "x86_64-linux".into(),
                build_on_target: false,
            }));
        }

        let mut ui = TuiState::new(false);
        let theme = Theme::new(false);
        let mut terminal = Terminal::new(TestBackend::new(120, 36)).unwrap();
        terminal
            .draw(|f| render_frame(f, &state, &mut ui, &theme))
            .unwrap();
        let screen = buffer_text(&terminal);
        assert!(screen.contains("Hosts (200)"));
        assert!(ui.cols >= 4);
    }

    #[test]
    fn renders_plan_status_and_all_modal_popups() {
        let theme = Theme::new(true);

        let mut plan_state = AppState::default();
        plan_state.apply(&stamp(PlutoEvent::RunStarted {
            run_id: "p1".into(),
            hive: "lab".into(),
            git_rev: "1234567".into(),
            mode: DeployMode::Diff,
        }));
        plan_state.apply(&stamp(PlutoEvent::HostDiscovered {
            host: "vm-01".into(),
            wave: 0,
            arch: "x86_64-linux".into(),
            build_on_target: false,
        }));
        plan_state.apply(&stamp(PlutoEvent::HostDiff {
            host: "vm-01".into(),
            reboot_required: true,
            summary: "+1 -0 ~0 pkgs".into(),
            raw_diff: "~ kernel\n+ jq 1.8.2".into(),
        }));
        let mut plan_ui = TuiState::new(false);
        let mut term_plan = Terminal::new(TestBackend::new(100, 28)).unwrap();
        term_plan
            .draw(|f| render_frame(f, &plan_state, &mut plan_ui, &theme))
            .unwrap();
        let plan_screen = buffer_text(&term_plan);
        assert!(plan_screen.contains("Diff groups"));
        assert!(plan_screen.contains("+ jq 1.8.2"));

        let mut st_state = AppState::default();
        st_state.apply(&stamp(PlutoEvent::RunStarted {
            run_id: "s1".into(),
            hive: "lab".into(),
            git_rev: "1234567".into(),
            mode: DeployMode::Status,
        }));
        st_state.apply(&stamp(PlutoEvent::HostDiscovered {
            host: "vm-01".into(),
            wave: 0,
            arch: "x86_64-linux".into(),
            build_on_target: false,
        }));
        st_state.apply(&stamp(PlutoEvent::HostStatus {
            host: "vm-01".into(),
            status: Box::new(HostStatusReport {
                reachable: true,
                latency_ms: Some(15),
                generation: Some(9),
                generation_age_secs: Some(120),
                lock: Some(LockInfo {
                    engineer: "alice".into(),
                    git_rev: "123".into(),
                    run_id: "r1".into(),
                    started_at: Utc::now(),
                }),
                ..HostStatusReport::default()
            }),
        }));
        let mut st_ui = TuiState::new(false);
        let mut term_st = Terminal::new(TestBackend::new(120, 30)).unwrap();
        term_st
            .draw(|f| render_frame(f, &st_state, &mut st_ui, &theme))
            .unwrap();
        assert!(buffer_text(&term_st).contains("locked by alice"));

        let apply_state = sample_apply_state();
        let mut ui = TuiState::new(false);
        ui.popup = Some(ActivePopup::HostInspector {
            host: "nuc-01".into(),
            tab: 2,
            scroll: 0,
            search: "switch".into(),
            searching: false,
            match_idx: 0,
        });
        let mut term = Terminal::new(TestBackend::new(120, 36)).unwrap();
        term.draw(|f| render_frame(f, &apply_state, &mut ui, &theme)).unwrap();
        assert!(buffer_text(&term).contains("switch-to-configuration: ok"));

        ui.popup = Some(ActivePopup::WaveControl {
            selected_idx: 1,
            confirm_continue: Some(1),
        });
        term.draw(|f| render_frame(f, &apply_state, &mut ui, &theme)).unwrap();
        assert!(buffer_text(&term).contains("Continue wave 1 despite failures?"));

        ui.popup = Some(ActivePopup::AbortConfirm);
        term.draw(|f| render_frame(f, &apply_state, &mut ui, &theme)).unwrap();
        assert!(buffer_text(&term).contains("Abort remaining queued hosts"));

        ui.popup = Some(ActivePopup::Help);
        term.draw(|f| render_frame(f, &apply_state, &mut ui, &theme)).unwrap();
        assert!(buffer_text(&term).contains("Keybindings & legend"));
    }

    #[test]
    fn handles_vim_emacs_mouse_and_control_actions() {
        let state = sample_apply_state();
        let theme = Theme::new(true);
        let mut ui = TuiState::new(false);
        ui.selected_host = Some("raspi-01".into());

        let mut term = Terminal::new(TestBackend::new(120, 36)).unwrap();
        term.draw(|f| render_frame(f, &state, &mut ui, &theme)).unwrap();

        let actions = handle_key_event(KeyEvent::from(KeyCode::Char('p')), &state, &mut ui);
        assert_eq!(actions, vec![TuiAction::SendControl(ControlMsg::PauseWaves)]);
        assert!(ui.paused);

        let _ = handle_key_event(KeyEvent::from(KeyCode::Char('f')), &state, &mut ui);
        assert_eq!(ui.selected_host.as_deref(), Some("nuc-01"));

        let _ = handle_key_event(KeyEvent::from(KeyCode::Char('e')), &state, &mut ui);
        assert_eq!(ui.event_filter, EventFilter::WarnErr);

        let _ = handle_key_event(KeyEvent::from(KeyCode::Char('z')), &state, &mut ui);
        assert_eq!(ui.density, GridDensity::Standard);

        let _ = handle_key_event(
            KeyEvent::new(KeyCode::Char('b'), KeyModifiers::CONTROL),
            &state,
            &mut ui,
        );
        assert_eq!(ui.selected_host.as_deref(), Some("raspi-01"));

        let _ = handle_key_event(KeyEvent::from(KeyCode::Char('w')), &state, &mut ui);
        let _ = handle_key_event(KeyEvent::from(KeyCode::Char('j')), &state, &mut ui);
        let _ = handle_key_event(KeyEvent::from(KeyCode::Char('c')), &state, &mut ui);
        let continue_act = handle_key_event(KeyEvent::from(KeyCode::Char('y')), &state, &mut ui);
        assert_eq!(
            continue_act,
            vec![TuiAction::SendControl(ControlMsg::ContinueWave { wave: 1 })]
        );
        assert!(!ui.paused);
        let _ = handle_key_event(KeyEvent::from(KeyCode::Char('p')), &state, &mut ui);
        assert!(ui.paused);
        let adv_act = handle_key_event(KeyEvent::from(KeyCode::Enter), &state, &mut ui);
        assert_eq!(
            adv_act,
            vec![TuiAction::SendControl(ControlMsg::AdvancePausedWave)]
        );
        assert!(!ui.paused);
        let _ = handle_key_event(KeyEvent::from(KeyCode::Esc), &state, &mut ui);
        assert!(ui.popup.is_none());

        let cell_rect = ui.hits.host_cells[1].0;
        let click = MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: cell_rect.x,
            row: cell_rect.y,
            modifiers: KeyModifiers::NONE,
        };
        handle_mouse_event(click, &state, &mut ui);
        handle_mouse_event(click, &state, &mut ui);
        assert!(matches!(ui.popup, Some(ActivePopup::HostInspector { .. })));

        term.draw(|f| render_frame(f, &state, &mut ui, &theme)).unwrap();
        let tab_rect = ui.hits.popup_tabs[2].0;
        handle_mouse_event(
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: tab_rect.x,
                row: tab_rect.y,
                modifiers: KeyModifiers::NONE,
            },
            &state,
            &mut ui,
        );
        assert!(matches!(ui.popup, Some(ActivePopup::HostInspector { tab: 2, .. })));
    }

    #[test]
    fn renders_auto_canary_wave_and_hides_continue_hint_on_replay() {
        let mut state = AppState::default();
        state.apply(&stamp(PlutoEvent::RunStarted {
            run_id: "r2".into(),
            hive: "prod".into(),
            git_rev: "abc".into(),
            mode: DeployMode::Apply,
        }));
        for name in ["alpha", "beta"] {
            state.apply(&stamp(PlutoEvent::HostDiscovered {
                host: name.into(),
                wave: 1,
                arch: "x86_64-linux".into(),
                build_on_target: false,
            }));
        }
        state.apply(&stamp(PlutoEvent::HostWaveAssigned {
            host: "alpha".into(),
            wave: 0,
        }));
        state.apply(&stamp(PlutoEvent::HostPhase {
            host: "alpha".into(),
            phase: HostPhase::Failed,
            detail: Some("boom".into()),
        }));
        state.apply(&stamp(PlutoEvent::WaveState {
            wave: 0,
            status: WaveStatus::Stopped,
            ok: 0,
            failed: 1,
            rolled_back: 0,
        }));

        let theme = Theme::new(true);
        let mut live_ui = TuiState::new(false);
        let mut live_term = Terminal::new(TestBackend::new(120, 30)).unwrap();
        live_term
            .draw(|f| render_frame(f, &state, &mut live_ui, &theme))
            .unwrap();
        let live_screen = buffer_text(&live_term);
        assert!(live_screen.contains("Wave 0 (Canary)"));
        assert!(live_screen.contains("Wave stopped (w to continue)"));

        let mut replay_ui = TuiState::new(true);
        let mut replay_term = Terminal::new(TestBackend::new(120, 30)).unwrap();
        replay_term
            .draw(|f| render_frame(f, &state, &mut replay_ui, &theme))
            .unwrap();
        let replay_screen = buffer_text(&replay_term);
        assert!(replay_screen.contains("Wave 0 (Canary)"));
        assert!(replay_screen.contains("wave stopped"));
        assert!(!replay_screen.contains("w to continue"));
    }
}
