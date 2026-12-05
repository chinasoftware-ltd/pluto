/// Multi-column adaptive host grid and interactive status table widgets.
pub mod grid;
/// Plain-text and JSONL output consumers.
pub mod headless;
/// Uncluttered, height-capped inline live progress renderer for TTYs.
pub mod inline;
/// Interactive grouped-diff view for `pluto diff`.
pub mod plan_view;
/// Modal dialog widgets for host inspection, wave control, abort, and help.
pub mod popup;
/// Shared semantic styles and formatting helpers for TUI components.
pub mod theme;
/// Interactive terminal event loop, key/mouse handlers, and panic cleanup.
pub mod tui;

pub use headless::run_event_consumer;
pub use inline::{
    InlineConsumerConfig, UiPauseGuard, UiPauseHandle, UiPauseReceiver, run_inline_consumer,
    ui_pause_channel,
};
pub use tui::{TuiConsumerConfig, run_tui_consumer};