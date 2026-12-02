use ratatui::style::{Color, Modifier, Style};

use crate::events::HostPhase;

/// Semantic terminal styles shared across Pluto TUI components.
#[derive(Debug, Clone)]
pub struct Theme {
    pub no_color: bool,
    pub accent: Style,
    pub border_active: Style,
    pub border_inactive: Style,
    pub header: Style,
    pub selected: Style,
    pub muted: Style,
    pub ok: Style,
    pub info: Style,
    pub warn: Style,
    pub err: Style,
    pub orange: Style,
    pub magenta: Style,
    pub cyan: Style,
    pub light_blue: Style,
}

impl Theme {
    /// Creates a theme tuned for dark and light terminals, or plain modifiers when `no_color` is set.
    pub fn new(no_color: bool) -> Self {
        if no_color {
            return Self {
                no_color: true,
                accent: Style::default().add_modifier(Modifier::BOLD),
                border_active: Style::default().add_modifier(Modifier::BOLD),
                border_inactive: Style::default().add_modifier(Modifier::DIM),
                header: Style::default().add_modifier(Modifier::BOLD),
                selected: Style::default().add_modifier(Modifier::REVERSED),
                muted: Style::default().add_modifier(Modifier::DIM),
                ok: Style::default(),
                info: Style::default(),
                warn: Style::default().add_modifier(Modifier::BOLD),
                err: Style::default().add_modifier(Modifier::BOLD),
                orange: Style::default().add_modifier(Modifier::BOLD),
                magenta: Style::default(),
                cyan: Style::default().add_modifier(Modifier::BOLD),
                light_blue: Style::default(),
            };
        }

        Self {
            no_color: false,
            accent: Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
            border_active: Style::default().fg(Color::Cyan),
            border_inactive: Style::default().fg(Color::DarkGray),
            header: Style::default().add_modifier(Modifier::BOLD),
            selected: Style::default().add_modifier(Modifier::REVERSED),
            muted: Style::default().fg(Color::DarkGray),
            ok: Style::default().fg(Color::Green),
            info: Style::default().fg(Color::Blue),
            warn: Style::default().fg(Color::Yellow),
            err: Style::default().fg(Color::Red),
            orange: Style::default().fg(Color::Indexed(208)),
            magenta: Style::default().fg(Color::Magenta),
            cyan: Style::default().fg(Color::Cyan),
            light_blue: Style::default().fg(Color::LightBlue),
        }
    }

    /// Returns border styling based on whether a pane currently holds focus.
    pub fn border(&self, focused: bool) -> Style {
        if focused {
            self.border_active
        } else {
            self.border_inactive
        }
    }

    /// Maps a host execution state into icon, short tag, and semantic style.
    pub fn phase_style(
        &self,
        phase: HostPhase,
        auth_touch: bool,
        reboot_required: bool,
        tick: u64,
        flash: bool,
    ) -> PhaseStyle {
        let spin = spinner_frame(tick);
        let mut res = if auth_touch {
            PhaseStyle {
                icon: "!",
                tag: "Auth",
                style: self.cyan.add_modifier(Modifier::BOLD),
            }
        } else {
            self.base_phase_style(phase, reboot_required, spin)
        };
        if flash {
            res.style = res.style.add_modifier(Modifier::BOLD);
        }
        res
    }

    fn base_phase_style(
        &self,
        phase: HostPhase,
        reboot_required: bool,
        spin: &'static str,
    ) -> PhaseStyle {
        match phase {
            HostPhase::Queued => PhaseStyle {
                icon: "o",
                tag: "",
                style: self.muted,
            },
            HostPhase::Evaluating | HostPhase::Evaluated => PhaseStyle {
                icon: spin,
                tag: "Eval",
                style: self.info,
            },
            HostPhase::Building => PhaseStyle {
                icon: spin,
                tag: "Build",
                style: self.info,
            },
            HostPhase::BuildingOnTarget => PhaseStyle {
                icon: spin,
                tag: "Build-T",
                style: self.light_blue,
            },
            HostPhase::Built => PhaseStyle {
                icon: spin,
                tag: "Built",
                style: self.cyan,
            },
            HostPhase::Pulling => PhaseStyle {
                icon: spin,
                tag: "Pull",
                style: self.cyan,
            },
            HostPhase::Activating | HostPhase::Finalizing => PhaseStyle {
                icon: spin,
                tag: "Activate",
                style: self.warn,
            },
            HostPhase::Soaking => PhaseStyle {
                icon: spin,
                tag: "Soak",
                style: self.magenta,
            },
            HostPhase::Checking | HostPhase::Running => PhaseStyle {
                icon: spin,
                tag: "Check",
                style: self.magenta,
            },
            HostPhase::Done => PhaseStyle {
                icon: "✓",
                tag: if reboot_required { "Reboot" } else { "" },
                style: if reboot_required {
                    self.warn
                } else {
                    self.ok
                },
            },
            HostPhase::RolledBack => PhaseStyle {
                icon: "↩",
                tag: "Rollback",
                style: self.orange,
            },
            HostPhase::Failed => PhaseStyle {
                icon: "✗",
                tag: "Failed",
                style: self.err,
            },
            HostPhase::Skipped => PhaseStyle {
                icon: "=",
                tag: "Skipped",
                style: self.muted,
            },
        }
    }
}

/// Visual encoding for one host cell in the grid or breadcrumb bar.
#[derive(Debug, Clone, Copy)]
pub struct PhaseStyle {
    pub icon: &'static str,
    pub tag: &'static str,
    pub style: Style,
}

/// Returns the braille spinner frame for animation tick `tick`.
pub fn spinner_frame(tick: u64) -> &'static str {
    const FRAMES: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
    FRAMES[(tick as usize) % FRAMES.len()]
}

/// Formats elapsed milliseconds as a compact duration string.
pub fn format_elapsed(ms: u64) -> String {
    if ms < 1_000 {
        return format!("{ms}ms");
    }
    let secs = ms / 1_000;
    if secs < 60 {
        let tenths = (ms % 1_000) / 100;
        return format!("{secs}.{tenths}s");
    }
    let mins = secs / 60;
    let rem = secs % 60;
    format!("{mins}m{rem:02}s")
}
