use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::sync::Arc;

use tokio::sync::{Notify, mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};

use crate::cli::ApplyArgs;
use crate::config::RolloutConfig;
use crate::error::ActivateError;
use crate::events::{ControlMsg, EventSender, PlutoEvent, WaveStatus};

/// Canary selection mode for the first rollout wave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanaryMode {
    None,
    Auto(usize),
    Explicit(usize),
}

/// Rollout concurrency, wave partitioning, and failure limit configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WavePolicy {
    pub concurrency: usize,
    pub canary: CanaryMode,
    pub batch_size: Option<usize>,
    pub max_failures: Option<usize>,
    pub pause_between_waves: bool,
}

impl WavePolicy {
    /// Builds a `WavePolicy` from hive rollout defaults and CLI overrides.
    pub fn from_rollout(rollout: &RolloutConfig, args: &ApplyArgs) -> Self {
        let canary = match args.canary {
            Some(0) => CanaryMode::None,
            Some(n) => CanaryMode::Explicit(n),
            None if rollout.canary == 0 => CanaryMode::None,
            None => CanaryMode::Auto(rollout.canary),
        };
        let max_failures = match args.max_failures {
            Some(cli) => cli.as_option(),
            None => rollout.max_failures,
        };
        Self {
            concurrency: args.concurrency.unwrap_or(rollout.concurrency).max(1),
            canary,
            batch_size: args.batch_size,
            max_failures,
            pause_between_waves: args.pause_between_waves,
        }
    }

    /// Returns the failure limit allowed for `wave`, or `None` for unlimited.
    pub fn max_failures_for_wave(&self, wave: i32) -> Option<usize> {
        if wave <= 0 {
            Some(0)
        } else {
            self.max_failures
        }
    }
}

/// Partitioning metadata extracted from a rollout item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaveItemKey<'a> {
    pub host: &'a str,
    pub wave: i32,
    pub canary_eligible: bool,
}

/// Ordered rollout wave containing its assigned items and any pre-check failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaveGroup<T> {
    pub wave: i32,
    pub items: Vec<T>,
    pub pre_failed: usize,
}

/// Partitions items into sequential waves according to `policy`.
pub fn partition_waves<T, FKey>(
    mut items: Vec<T>,
    policy: &WavePolicy,
    key_fn: FKey,
) -> Vec<WaveGroup<T>>
where
    FKey: Fn(&T) -> WaveItemKey<'_>,
{
    items.sort_by(|a, b| {
        let ka = key_fn(a);
        let kb = key_fn(b);
        ka.wave.cmp(&kb.wave).then_with(|| ka.host.cmp(kb.host))
    });
    if items.is_empty() {
        return Vec::new();
    }

    let has_explicit_canary = items.iter().any(|i| key_fn(i).wave <= 0);
    let mut groups = Vec::new();
    let rest = split_canary_wave(items, policy, has_explicit_canary, &key_fn, &mut groups);
    if rest.is_empty() {
        return groups;
    }

    append_remaining_waves(rest, policy.batch_size, &key_fn, &mut groups);
    groups
}

fn split_canary_wave<T, FKey>(
    mut items: Vec<T>,
    policy: &WavePolicy,
    has_explicit_canary: bool,
    key_fn: &FKey,
    groups: &mut Vec<WaveGroup<T>>,
) -> Vec<T>
where
    FKey: Fn(&T) -> WaveItemKey<'_>,
{
    match policy.canary {
        CanaryMode::None | CanaryMode::Explicit(0) | CanaryMode::Auto(0) => {
            if has_explicit_canary {
                return extract_explicit_canaries(items, key_fn, groups);
            }
            items
        }
        CanaryMode::Explicit(c) => {
            if !has_explicit_canary {
                // prefer reachable hosts within the same wave without jumping ahead to later waves
                items.sort_by(|a, b| {
                    let ka = key_fn(a);
                    let kb = key_fn(b);
                    ka.wave
                        .cmp(&kb.wave)
                        .then_with(|| (!ka.canary_eligible).cmp(&!kb.canary_eligible))
                        .then_with(|| ka.host.cmp(kb.host))
                });
            }
            let take = c.min(items.len());
            take_canary_prefix(items, take, key_fn, groups)
        }
        CanaryMode::Auto(_) if has_explicit_canary => {
            extract_explicit_canaries(items, key_fn, groups)
        }
        CanaryMode::Auto(_) if items.len() <= 1 => items,
        CanaryMode::Auto(c) => {
            let Some((chosen_wave, eligible)) = select_auto_canary_wave(&items, policy, key_fn)
            else {
                return items;
            };
            let take = c.min(items.len() - 1).min(eligible);
            items.sort_by(|a, b| {
                let ka = key_fn(a);
                let kb = key_fn(b);
                let a_cand = ka.wave == chosen_wave && ka.canary_eligible;
                let b_cand = kb.wave == chosen_wave && kb.canary_eligible;
                (!a_cand)
                    .cmp(&!b_cand)
                    .then_with(|| ka.wave.cmp(&kb.wave))
                    .then_with(|| ka.host.cmp(kb.host))
            });
            take_canary_prefix(items, take, key_fn, groups)
        }
    }
}

fn select_auto_canary_wave<T, FKey>(
    items: &[T],
    policy: &WavePolicy,
    key_fn: &FKey,
) -> Option<(i32, usize)>
where
    FKey: Fn(&T) -> WaveItemKey<'_>,
{
    let mut wave_counts: BTreeMap<i32, (usize, usize)> = BTreeMap::new();
    for item in items {
        let key = key_fn(item);
        let entry = wave_counts.entry(key.wave).or_default();
        if key.canary_eligible {
            entry.0 += 1;
        } else {
            entry.1 += 1;
        }
    }

    if let Some(batch_size) = policy.batch_size {
        let first_len = batch_size.max(1).min(items.len());
        let first_ineligible = items[..first_len]
            .iter()
            .filter(|i| !key_fn(i).canary_eligible)
            .count();
        if let Some(limit) = policy.max_failures_for_wave(1)
            && first_ineligible > limit
        {
            return None;
        }
        return wave_counts
            .into_iter()
            .find(|(_, (eligible, _))| *eligible > 0)
            .map(|(wave, (eligible, _))| (wave, eligible));
    }

    for (wave, (eligible, ineligible)) in wave_counts {
        if let Some(limit) = policy.max_failures_for_wave(wave)
            && ineligible > limit
        {
            return None;
        }
        if eligible > 0 {
            return Some((wave, eligible));
        }
    }
    None
}

fn take_canary_prefix<T, FKey>(
    mut items: Vec<T>,
    take: usize,
    key_fn: &FKey,
    groups: &mut Vec<WaveGroup<T>>,
) -> Vec<T>
where
    FKey: Fn(&T) -> WaveItemKey<'_>,
{
    let mut tail = items.split_off(take);
    groups.push(WaveGroup {
        wave: 0,
        items,
        pre_failed: 0,
    });
    tail.sort_by(|a, b| {
        let ka = key_fn(a);
        let kb = key_fn(b);
        ka.wave.cmp(&kb.wave).then_with(|| ka.host.cmp(kb.host))
    });
    tail
}

fn extract_explicit_canaries<T, FKey>(
    items: Vec<T>,
    key_fn: &FKey,
    groups: &mut Vec<WaveGroup<T>>,
) -> Vec<T>
where
    FKey: Fn(&T) -> WaveItemKey<'_>,
{
    let mut explicit: BTreeMap<i32, Vec<T>> = BTreeMap::new();
    let mut rest = Vec::new();
    for item in items {
        let w = key_fn(&item).wave;
        if w <= 0 {
            explicit.entry(w).or_default().push(item);
        } else {
            rest.push(item);
        }
    }
    for (wave, chunk) in explicit {
        groups.push(WaveGroup {
            wave,
            items: chunk,
            pre_failed: 0,
        });
    }
    rest
}

fn append_remaining_waves<T, FKey>(
    rest: Vec<T>,
    batch_size: Option<usize>,
    key_fn: &FKey,
    groups: &mut Vec<WaveGroup<T>>,
) where
    FKey: Fn(&T) -> WaveItemKey<'_>,
{
    match batch_size {
        Some(m) => {
            let size = m.max(1);
            let mut rest_iter = rest.into_iter().peekable();
            let mut offset = 0usize;
            while rest_iter.peek().is_some() {
                let chunk: Vec<T> = rest_iter.by_ref().take(size).collect();
                groups.push(WaveGroup {
                    wave: 1 + offset as i32,
                    items: chunk,
                    pre_failed: 0,
                });
                offset += 1;
            }
        }
        None => {
            let mut by_wave: BTreeMap<i32, Vec<T>> = BTreeMap::new();
            let min_wave = if groups.is_empty() { i32::MIN } else { 1 };
            for item in rest {
                let w = key_fn(&item).wave.max(min_wave);
                by_wave.entry(w).or_default().push(item);
            }
            for (wave, chunk) in by_wave {
                groups.push(WaveGroup {
                    wave,
                    items: chunk,
                    pre_failed: 0,
                });
            }
        }
    }
}

/// Outcome returned by a single host task inside a rollout wave.
#[derive(Debug)]
pub enum HostWaveOutcome {
    Ok,
    RolledBack,
    Failed,
    Aborted,
    LockHeld(ActivateError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WaveGateState {
    halted: bool,
    paused: bool,
}

/// Cooperative gate guarding the transition from non-mutating transfer to activation.
#[derive(Debug, Clone)]
pub struct WaveGate {
    rx: watch::Receiver<WaveGateState>,
}

impl WaveGate {
    /// Returns true if the wave has already been halted.
    pub fn is_halted(&self) -> bool {
        self.rx.borrow().halted
    }

    /// Resolves once the wave is halted by failure limit, abort, or interrupt.
    pub async fn wait_until_halted(&mut self) {
        loop {
            if self.rx.borrow_and_update().halted {
                return;
            }
            if self.rx.changed().await.is_err() {
                return;
            }
        }
    }

    /// Waits while the wave is paused and returns `false` if activation must abort.
    pub async fn wait_for_activation_clearance(&mut self) -> bool {
        loop {
            let state = *self.rx.borrow_and_update();
            if state.halted {
                return false;
            }
            if !state.paused {
                return true;
            }
            if self.rx.changed().await.is_err() {
                return false;
            }
        }
    }
}

/// Details of the wave that stopped after exceeding its failure limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoppedWave {
    pub wave: i32,
    pub failed: usize,
    pub rolled_back: usize,
    pub max_failures: usize,
}

/// Aggregated summary returned when `run_waves` finishes.
#[derive(Debug, Default)]
pub struct WaveRunOutcome {
    pub ok: usize,
    pub failed: usize,
    pub rolled_back: usize,
    pub aborted_hosts: usize,
    pub lock_err: Option<ActivateError>,
    pub stopped_wave: Option<StoppedWave>,
    pub aborted: bool,
    pub interrupted: bool,
}

/// Configuration for running sequential rollout waves.
pub struct WaveRunnerConfig {
    pub policy: WavePolicy,
    pub events: EventSender,
    pub control_rx: Option<mpsc::Receiver<ControlMsg>>,
    pub shutdown: Arc<Notify>,
    pub interactive_pause_tty: bool,
}

struct RunnerState {
    policy: WavePolicy,
    events: EventSender,
    control_rx: Option<mpsc::Receiver<ControlMsg>>,
    shut_rx: watch::Receiver<bool>,
    interactive_pause_tty: bool,
    paused: bool,
    interrupted: bool,
    aborted: bool,
    _shut_guard: AbortOnDrop,
}

struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Default)]
struct WaveStats {
    ok: usize,
    failed: usize,
    rolled_back: usize,
    aborted: usize,
    lock_err: Option<ActivateError>,
    limit_exceeded: bool,
    acknowledged_bad: usize,
    continued: bool,
}

impl WaveStats {
    fn total_bad(&self) -> usize {
        self.failed + self.rolled_back
    }

    fn exceeds_limit(&self, limit: Option<usize>) -> bool {
        let Some(limit) = limit else {
            return false;
        };
        let new_bad = self.total_bad().saturating_sub(self.acknowledged_bad);
        // after an operator continues a stopped wave, stop again on the next single failure
        let effective_limit = if self.continued { 0 } else { limit };
        new_bad > effective_limit
    }
}

/// Executes `waves` sequentially with bounded in-wave concurrency, failure limits, and pause control.
pub async fn run_waves<T, F, Fut>(
    waves: Vec<WaveGroup<T>>,
    cfg: WaveRunnerConfig,
    run_host: F,
) -> WaveRunOutcome
where
    T: Clone + Send + 'static,
    F: Fn(T, WaveGate) -> Fut,
    Fut: Future<Output = HostWaveOutcome> + Send + 'static,
{
    let mut outcome = WaveRunOutcome::default();
    if waves.is_empty() {
        return outcome;
    }

    for group in &waves {
        cfg.events.emit(PlutoEvent::WaveState {
            wave: group.wave,
            status: WaveStatus::Pending,
            ok: 0,
            failed: 0,
            rolled_back: 0,
        });
    }

    let mut state = RunnerState::new(cfg);
    let wave_ids: Vec<i32> = waves.iter().map(|g| g.wave).collect();
    let wave_sizes: Vec<usize> = waves.iter().map(|g| g.items.len()).collect();

    for (idx, group) in waves.into_iter().enumerate() {
        if state.interrupted || state.aborted {
            outcome.aborted_hosts += wave_sizes[idx..].iter().sum::<usize>();
            emit_aborted_waves(&state.events, &wave_ids[idx..]);
            break;
        }

        let wave_id = group.wave;
        let mut stats = execute_single_wave(&mut state, group, &run_host).await;
        outcome.ok += stats.ok;
        outcome.failed += stats.failed;
        outcome.rolled_back += stats.rolled_back;
        outcome.aborted_hosts += stats.aborted;
        if outcome.lock_err.is_none() {
            outcome.lock_err = stats.lock_err.take();
        }

        if state.interrupted || state.aborted {
            if state.interrupted {
                outcome.interrupted = true;
            } else {
                outcome.aborted = true;
            }
            outcome.aborted_hosts += wave_sizes[idx + 1..].iter().sum::<usize>();
            emit_wave_state(&state.events, wave_id, WaveStatus::Aborted, &stats);
            emit_aborted_waves(&state.events, &wave_ids[idx + 1..]);
            break;
        }

        if stats.limit_exceeded {
            outcome.aborted_hosts += wave_sizes[idx + 1..].iter().sum::<usize>();
            emit_aborted_waves(&state.events, &wave_ids[idx + 1..]);
            outcome.stopped_wave = Some(StoppedWave {
                wave: wave_id,
                failed: stats.failed,
                rolled_back: stats.rolled_back,
                max_failures: state.policy.max_failures_for_wave(wave_id).unwrap_or(0),
            });
            break;
        }

        emit_wave_state(&state.events, wave_id, WaveStatus::Completed, &stats);

        if idx + 1 < wave_ids.len() && (state.policy.pause_between_waves || state.paused) {
            let proceed = wait_between_waves(&mut state, wave_ids[idx + 1]).await;
            if !proceed {
                if state.interrupted {
                    outcome.interrupted = true;
                } else {
                    outcome.aborted = true;
                }
                outcome.aborted_hosts += wave_sizes[idx + 1..].iter().sum::<usize>();
                emit_aborted_waves(&state.events, &wave_ids[idx + 1..]);
                break;
            }
        }
    }

    outcome
}

impl RunnerState {
    fn new(cfg: WaveRunnerConfig) -> Self {
        let (shut_tx, shut_rx) = watch::channel(false);
        let shutdown = Arc::clone(&cfg.shutdown);
        let handle = tokio::spawn(async move {
            shutdown.notified().await;
            let _ = shut_tx.send(true);
        });
        Self {
            policy: cfg.policy,
            events: cfg.events,
            control_rx: cfg.control_rx,
            shut_rx,
            interactive_pause_tty: cfg.interactive_pause_tty,
            paused: false,
            interrupted: false,
            aborted: false,
            _shut_guard: AbortOnDrop(handle),
        }
    }

    fn is_shutting_down(&self) -> bool {
        *self.shut_rx.borrow()
    }
}

async fn execute_single_wave<T, F, Fut>(
    state: &mut RunnerState,
    group: WaveGroup<T>,
    run_host: &F,
) -> WaveStats
where
    T: Clone + Send + 'static,
    F: Fn(T, WaveGate) -> Fut,
    Fut: Future<Output = HostWaveOutcome> + Send + 'static,
{
    let wave = group.wave;
    let mut queue: VecDeque<T> = group.items.into();
    let mut aborted_items: Vec<T> = Vec::new();
    let mut in_flight: JoinSet<(T, HostWaveOutcome)> = JoinSet::new();
    let mut stats = WaveStats {
        failed: group.pre_failed,
        ..WaveStats::default()
    };
    let limit = state.policy.max_failures_for_wave(wave);
    if stats.exceeds_limit(limit) {
        stats.limit_exceeded = true;
    }

    let (gate_tx, gate_rx) = watch::channel(WaveGateState {
        halted: stats.limit_exceeded,
        paused: state.paused,
    });

    if !stats.limit_exceeded {
        emit_wave_state(&state.events, wave, WaveStatus::Active, &stats);
    }

    loop {
        if state.is_shutting_down() {
            state.interrupted = true;
        }

        let stop_launching = state.interrupted || state.aborted || stats.limit_exceeded;
        sync_wave_gate(&gate_tx, stop_launching, state.paused);
        while !stop_launching && !state.paused && in_flight.len() < state.policy.concurrency {
            let Some(item) = queue.pop_front() else {
                break;
            };
            let requeue = item.clone();
            let fut = run_host(item, WaveGate { rx: gate_rx.clone() });
            in_flight.spawn(async move { (requeue, fut.await) });
        }

        if in_flight.is_empty() {
            if should_stop_wave(state, &stats) {
                if handle_wave_stop(state, wave, &mut stats, &mut queue, &mut aborted_items).await {
                    continue;
                }
                break;
            }
            if stop_launching || queue.is_empty() {
                break;
            }
        }

        let control_open = state.control_rx.is_some();
        tokio::select! {
            Some(res) = in_flight.join_next(), if !in_flight.is_empty() => {
                record_host_result(&mut stats, &mut aborted_items, res);
                if stats.exceeds_limit(limit) {
                    stats.limit_exceeded = true;
                }
                if !stats.limit_exceeded || !in_flight.is_empty() {
                    let status = running_wave_status(state, &stats);
                    emit_wave_state(&state.events, wave, status, &stats);
                }
            }
            msg = recv_control(&mut state.control_rx), if control_open => {
                handle_active_control(state, wave, &stats, msg);
            }
            changed = state.shut_rx.changed(), if !state.interrupted => {
                if changed.is_ok() && *state.shut_rx.borrow() {
                    state.interrupted = true;
                }
            }
        }
    }

    stats.aborted += queue.len();
    stats
}

fn running_wave_status(state: &RunnerState, stats: &WaveStats) -> WaveStatus {
    if stats.limit_exceeded {
        WaveStatus::Stopping
    } else if state.paused {
        WaveStatus::Paused
    } else {
        WaveStatus::Active
    }
}

fn should_stop_wave(state: &RunnerState, stats: &WaveStats) -> bool {
    stats.limit_exceeded && !state.interrupted && !state.aborted
}

async fn handle_wave_stop<T>(
    state: &mut RunnerState,
    wave: i32,
    stats: &mut WaveStats,
    queue: &mut VecDeque<T>,
    aborted_items: &mut Vec<T>,
) -> bool {
    emit_wave_state(&state.events, wave, WaveStatus::Stopped, stats);
    if !wait_for_continue_wave(state, wave).await {
        return false;
    }
    for item in aborted_items.drain(..).rev() {
        queue.push_front(item);
    }
    stats.aborted = 0;
    stats.acknowledged_bad = stats.total_bad();
    stats.continued = true;
    stats.limit_exceeded = false;
    state.paused = false;
    emit_wave_state(&state.events, wave, WaveStatus::Active, stats);
    true
}

fn emit_wave_state(events: &EventSender, wave: i32, status: WaveStatus, stats: &WaveStats) {
    events.emit(PlutoEvent::WaveState {
        wave,
        status,
        ok: stats.ok,
        failed: stats.failed,
        rolled_back: stats.rolled_back,
    });
}

fn sync_wave_gate(tx: &watch::Sender<WaveGateState>, halted: bool, paused: bool) {
    tx.send_if_modified(|cur| {
        let next = WaveGateState { halted, paused };
        if *cur != next {
            *cur = next;
            true
        } else {
            false
        }
    });
}

fn record_host_result<T>(
    stats: &mut WaveStats,
    aborted_items: &mut Vec<T>,
    res: Result<(T, HostWaveOutcome), tokio::task::JoinError>,
) {
    match res {
        Ok((_, HostWaveOutcome::Ok)) => stats.ok += 1,
        Ok((_, HostWaveOutcome::RolledBack)) => stats.rolled_back += 1,
        Ok((_, HostWaveOutcome::Failed)) => stats.failed += 1,
        Ok((item, HostWaveOutcome::Aborted)) => {
            stats.aborted += 1;
            aborted_items.push(item);
        }
        Ok((_, HostWaveOutcome::LockHeld(err))) => {
            stats.failed += 1;
            if stats.lock_err.is_none() {
                stats.lock_err = Some(err);
            }
        }
        Err(_) => stats.failed += 1,
    }
}

fn handle_active_control(
    state: &mut RunnerState,
    wave: i32,
    stats: &WaveStats,
    msg: Option<ControlMsg>,
) {
    match msg {
        Some(ControlMsg::PauseWaves) => {
            state.paused = true;
            emit_wave_state(&state.events, wave, running_wave_status(state, stats), stats);
        }
        Some(ControlMsg::ResumeWaves | ControlMsg::AdvancePausedWave) => {
            state.paused = false;
            emit_wave_state(&state.events, wave, running_wave_status(state, stats), stats);
        }
        Some(ControlMsg::AbortRemaining) => {
            state.aborted = true;
        }
        Some(ControlMsg::ContinueWave { .. }) => {}
        None => {
            state.control_rx = None;
            if state.paused {
                state.aborted = true;
            }
        }
    }
}

async fn wait_for_continue_wave(state: &mut RunnerState, wave: i32) -> bool {
    if state.control_rx.is_none() {
        return false;
    }

    loop {
        if state.is_shutting_down() {
            state.interrupted = true;
            return false;
        }
        let control_open = state.control_rx.is_some();
        tokio::select! {
            msg = recv_control(&mut state.control_rx), if control_open => match msg {
                Some(ControlMsg::ContinueWave { wave: w }) if w == wave => return true,
                Some(ControlMsg::PauseWaves) => state.paused = true,
                Some(ControlMsg::ResumeWaves) => state.paused = false,
                Some(ControlMsg::AbortRemaining) | None => {
                    if msg.is_none() {
                        state.control_rx = None;
                    }
                    return false;
                }
                Some(_) => {}
            },
            changed = state.shut_rx.changed() => {
                if changed.is_ok() && *state.shut_rx.borrow() {
                    state.interrupted = true;
                    return false;
                }
            }
        }
    }
}

async fn wait_between_waves(state: &mut RunnerState, next_wave: i32) -> bool {
    state.events.emit(PlutoEvent::WaveState {
        wave: next_wave,
        status: WaveStatus::Paused,
        ok: 0,
        failed: 0,
        rolled_back: 0,
    });

    if state.control_rx.is_none() {
        if !state.interactive_pause_tty {
            return false;
        }
        return wait_for_tty_enter(state, next_wave).await;
    }

    loop {
        if state.is_shutting_down() {
            state.interrupted = true;
            return false;
        }
        let control_open = state.control_rx.is_some();
        tokio::select! {
            msg = recv_control(&mut state.control_rx), if control_open => match msg {
                Some(ControlMsg::AdvancePausedWave) => {
                    state.paused = false;
                    return true;
                }
                Some(ControlMsg::ResumeWaves) => {
                    state.paused = false;
                    return true;
                }
                Some(ControlMsg::PauseWaves) => {
                    state.paused = true;
                }
                Some(ControlMsg::AbortRemaining) | None => {
                    if msg.is_none() {
                        state.control_rx = None;
                    }
                    state.aborted = true;
                    return false;
                }
                Some(ControlMsg::ContinueWave { .. }) => {}
            },
            changed = state.shut_rx.changed() => {
                if changed.is_ok() && *state.shut_rx.borrow() {
                    state.interrupted = true;
                    return false;
                }
            }
        }
    }
}

async fn wait_for_tty_enter(state: &mut RunnerState, next_wave: i32) -> bool {
    eprintln!("Paused before wave {next_wave}. Press Enter to continue or Ctrl-C to abort...");
    let stdin_task = tokio::task::spawn_blocking(|| {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)
    });
    tokio::select! {
        res = stdin_task => match res {
            Ok(Ok(n)) if n > 0 => true,
            _ => {
                state.aborted = true;
                false
            }
        },
        changed = state.shut_rx.changed() => {
            if changed.is_ok() && *state.shut_rx.borrow() {
                state.interrupted = true;
            } else {
                state.aborted = true;
            }
            false
        }
    }
}

async fn recv_control(rx: &mut Option<mpsc::Receiver<ControlMsg>>) -> Option<ControlMsg> {
    match rx {
        Some(chan) => chan.recv().await,
        None => None,
    }
}

fn emit_aborted_waves(events: &EventSender, waves: &[i32]) {
    for &wave in waves {
        events.emit(PlutoEvent::WaveState {
            wave,
            status: WaveStatus::Aborted,
            ok: 0,
            failed: 0,
            rolled_back: 0,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use crate::cli::{ApplyAction, MaxFailures};
    use crate::events::EventBus;

    #[derive(Clone)]
    struct Item {
        host: &'static str,
        wave: i32,
        eligible: bool,
    }

    fn item(host: &'static str, wave: i32) -> Item {
        Item {
            host,
            wave,
            eligible: true,
        }
    }

    fn key(i: &Item) -> WaveItemKey<'_> {
        WaveItemKey {
            host: i.host,
            wave: i.wave,
            canary_eligible: i.eligible,
        }
    }

    fn base_policy() -> WavePolicy {
        WavePolicy {
            concurrency: 4,
            canary: CanaryMode::None,
            batch_size: None,
            max_failures: Some(0),
            pause_between_waves: false,
        }
    }

    fn group<T>(wave: i32, items: Vec<T>) -> WaveGroup<T> {
        WaveGroup {
            wave,
            items,
            pre_failed: 0,
        }
    }

    #[test]
    fn resolves_wave_policy_from_rollout_and_cli() {
        let rollout = RolloutConfig {
            concurrency: 16,
            canary: 1,
            max_failures: Some(0),
        };
        let default_args = ApplyArgs {
            action: ApplyAction::Switch,
            concurrency: None,
            canary: None,
            batch_size: None,
            max_failures: None,
            pause_between_waves: false,
            force: false,
            allow_release_upgrade: false,
            no_rollback: false,
        };
        let policy = WavePolicy::from_rollout(&rollout, &default_args);
        assert_eq!(policy.canary, CanaryMode::Auto(1));
        assert_eq!(policy.max_failures, Some(0));
        assert_eq!(policy.max_failures_for_wave(0), Some(0));
        assert_eq!(policy.max_failures_for_wave(1), Some(0));

        let ffa_rollout = RolloutConfig {
            concurrency: 16,
            canary: 1,
            max_failures: None,
        };
        let ffa = WavePolicy::from_rollout(&ffa_rollout, &default_args);
        assert_eq!(ffa.canary, CanaryMode::Auto(1));
        assert_eq!(ffa.max_failures_for_wave(0), Some(0));
        assert_eq!(ffa.max_failures_for_wave(1), None);

        let mut cli_override = default_args;
        cli_override.canary = Some(0);
        cli_override.max_failures = Some(MaxFailures::Unlimited);
        let overridden = WavePolicy::from_rollout(&rollout, &cli_override);
        assert_eq!(overridden.canary, CanaryMode::None);
        assert_eq!(overridden.max_failures_for_wave(0), Some(0));
        assert_eq!(overridden.max_failures_for_wave(1), None);
    }

    #[test]
    fn partitions_waves_across_canary_and_batch_modes() {
        let items = vec![
            item("h4", 2),
            item("h1", 0),
            item("h3", 1),
            item("h2", 0),
            item("h5", 2),
        ];

        let p_default = base_policy();
        let g1 = partition_waves(items.clone(), &p_default, key);
        assert_eq!(
            g1.iter().map(|g| (g.wave, g.items.len())).collect::<Vec<_>>(),
            vec![(0, 2), (1, 1), (2, 2)]
        );
        assert_eq!(g1[0].items.iter().map(|i| i.host).collect::<Vec<_>>(), vec!["h1", "h2"]);

        let mut p_canary = base_policy();
        p_canary.canary = CanaryMode::Explicit(1);
        let g2 = partition_waves(items.clone(), &p_canary, key);
        assert_eq!(
            g2.iter().map(|g| (g.wave, g.items.len())).collect::<Vec<_>>(),
            vec![(0, 1), (1, 2), (2, 2)]
        );
        assert_eq!(g2[0].items[0].host, "h1");
        assert_eq!(g2[1].items.iter().map(|i| i.host).collect::<Vec<_>>(), vec!["h2", "h3"]);

        let mut p_batch = base_policy();
        p_batch.batch_size = Some(2);
        let g3 = partition_waves(items.clone(), &p_batch, key);
        assert_eq!(
            g3.iter().map(|g| (g.wave, g.items.len())).collect::<Vec<_>>(),
            vec![(0, 2), (1, 2), (2, 1)]
        );

        let w1_only = vec![item("a", 1), item("b", 1), item("c", 1)];
        let g3_no_canary = partition_waves(w1_only, &p_batch, key);
        assert_eq!(
            g3_no_canary
                .iter()
                .map(|g| (g.wave, g.items.len()))
                .collect::<Vec<_>>(),
            vec![(1, 2), (2, 1)]
        );

        let mut p_both = base_policy();
        p_both.canary = CanaryMode::Explicit(1);
        p_both.batch_size = Some(2);
        let g4 = partition_waves(items, &p_both, key);
        assert_eq!(
            g4.iter().map(|g| (g.wave, g.items.len())).collect::<Vec<_>>(),
            vec![(0, 1), (1, 2), (2, 2)]
        );
    }

    #[test]
    fn auto_canary_handles_single_host_explicit_wave_and_reachability() {
        let mut p_auto = base_policy();
        p_auto.canary = CanaryMode::Auto(1);

        let single = partition_waves(vec![item("h1", 1)], &p_auto, key);
        assert_eq!(single.len(), 1);
        assert_eq!(single[0].wave, 1);

        let all_w1 = partition_waves(vec![item("b", 1), item("a", 1), item("c", 1)], &p_auto, key);
        assert_eq!(all_w1[0].wave, 0);
        assert_eq!(all_w1[0].items.iter().map(|i| i.host).collect::<Vec<_>>(), vec!["a"]);
        assert_eq!(all_w1[1].wave, 1);
        assert_eq!(all_w1[1].items.iter().map(|i| i.host).collect::<Vec<_>>(), vec!["b", "c"]);

        let mut p_auto_ffa = p_auto.clone();
        p_auto_ffa.max_failures = None;

        let with_unreachable_ffa = partition_waves(
            vec![
                Item {
                    host: "alpha",
                    wave: 1,
                    eligible: false,
                },
                item("beta", 1),
                item("gamma", 1),
            ],
            &p_auto_ffa,
            key,
        );
        assert_eq!(with_unreachable_ffa[0].wave, 0);
        assert_eq!(with_unreachable_ffa[0].items[0].host, "beta");
        assert_eq!(
            with_unreachable_ffa[1]
                .items
                .iter()
                .map(|i| i.host)
                .collect::<Vec<_>>(),
            vec!["alpha", "gamma"]
        );

        let blocked_staging_strict = partition_waves(
            vec![
                Item {
                    host: "staging",
                    wave: 1,
                    eligible: false,
                },
                item("prod-a", 2),
                item("prod-b", 2),
            ],
            &p_auto,
            key,
        );
        assert_eq!(
            blocked_staging_strict
                .iter()
                .map(|g| (g.wave, g.items.iter().map(|i| i.host).collect::<Vec<_>>()))
                .collect::<Vec<_>>(),
            vec![(1, vec!["staging"]), (2, vec!["prod-a", "prod-b"])]
        );

        let blocked_staging_ffa = partition_waves(
            vec![
                Item {
                    host: "staging",
                    wave: 1,
                    eligible: false,
                },
                item("prod-a", 2),
                item("prod-b", 2),
            ],
            &p_auto_ffa,
            key,
        );
        assert_eq!(
            blocked_staging_ffa
                .iter()
                .map(|g| (g.wave, g.items.iter().map(|i| i.host).collect::<Vec<_>>()))
                .collect::<Vec<_>>(),
            vec![(0, vec!["prod-a"]), (1, vec!["staging"]), (2, vec!["prod-b"])]
        );

        let mut p_explicit_one = base_policy();
        p_explicit_one.canary = CanaryMode::Explicit(1);
        let explicit_staging = partition_waves(
            vec![
                Item {
                    host: "staging",
                    wave: 1,
                    eligible: false,
                },
                item("prod-a", 2),
            ],
            &p_explicit_one,
            key,
        );
        assert_eq!(explicit_staging[0].wave, 0);
        assert_eq!(explicit_staging[0].items[0].host, "staging");

        let explicit_unreachable = partition_waves(
            vec![
                Item {
                    host: "alpha",
                    wave: 0,
                    eligible: false,
                },
                item("beta", 1),
            ],
            &p_auto,
            key,
        );
        assert_eq!(explicit_unreachable[0].wave, 0);
        assert_eq!(explicit_unreachable[0].items[0].host, "alpha");
        assert_eq!(explicit_unreachable[1].wave, 1);
        assert_eq!(explicit_unreachable[1].items[0].host, "beta");

        let mut p_auto_two = base_policy();
        p_auto_two.canary = CanaryMode::Auto(2);
        let pair = partition_waves(vec![item("a", 1), item("b", 1)], &p_auto_two, key);
        assert_eq!(pair[0].wave, 0);
        assert_eq!(pair[0].items.len(), 1);
        assert_eq!(pair[1].wave, 1);
        assert_eq!(pair[1].items.len(), 1);

        let single_w1_host = partition_waves(
            vec![item("staging", 1), item("prod-a", 2), item("prod-b", 2)],
            &p_auto_two,
            key,
        );
        assert_eq!(
            single_w1_host
                .iter()
                .map(|g| (g.wave, g.items.iter().map(|i| i.host).collect::<Vec<_>>()))
                .collect::<Vec<_>>(),
            vec![(0, vec!["staging"]), (2, vec!["prod-a", "prod-b"])]
        );

        let mut p_auto_two_ffa = p_auto_two;
        p_auto_two_ffa.max_failures = None;
        let one_reachable = partition_waves(
            vec![
                Item {
                    host: "alpha",
                    wave: 1,
                    eligible: false,
                },
                item("beta", 1),
                Item {
                    host: "gamma",
                    wave: 1,
                    eligible: false,
                },
            ],
            &p_auto_two_ffa,
            key,
        );
        assert_eq!(one_reachable[0].wave, 0);
        assert_eq!(
            one_reachable[0].items.iter().map(|i| i.host).collect::<Vec<_>>(),
            vec!["beta"]
        );
        assert_eq!(one_reachable[1].wave, 1);
        assert_eq!(
            one_reachable[1].items.iter().map(|i| i.host).collect::<Vec<_>>(),
            vec!["alpha", "gamma"]
        );

        let batch_items_a: Vec<Item> = [
            "h0", "h1", "h2", "h3", "h4", "h5", "h6", "h7", "h8", "h9",
        ]
        .into_iter()
        .map(|h| Item {
            host: h,
            wave: 1,
            eligible: h != "h9",
        })
        .collect();
        let mut p_batch_strict = p_auto.clone();
        p_batch_strict.batch_size = Some(5);
        let batch_a = partition_waves(batch_items_a, &p_batch_strict, key);
        assert_eq!(batch_a[0].wave, 0);
        assert_eq!(batch_a[0].items.iter().map(|i| i.host).collect::<Vec<_>>(), vec!["h0"]);
        assert_eq!(batch_a[1].wave, 1);
        assert_eq!(batch_a[1].items.len(), 5);

        let batch_items_b: Vec<Item> = [
            "h0", "h1", "h2", "h3", "h4", "h5", "h6", "h7", "h8", "h9",
        ]
        .into_iter()
        .map(|h| Item {
            host: h,
            wave: 1,
            eligible: h != "h4" && h != "h9",
        })
        .collect();
        let mut p_batch_one = p_batch_strict.clone();
        p_batch_one.max_failures = Some(1);
        let batch_b = partition_waves(batch_items_b, &p_batch_one, key);
        assert_eq!(batch_b[0].wave, 0);
        assert_eq!(batch_b[0].items.iter().map(|i| i.host).collect::<Vec<_>>(), vec!["h0"]);

        let batch_items_blocked: Vec<Item> = [
            "h0", "h1", "h2", "h3", "h4", "h5",
        ]
        .into_iter()
        .map(|h| Item {
            host: h,
            wave: 1,
            eligible: h != "h0",
        })
        .collect();
        let batch_blocked = partition_waves(batch_items_blocked, &p_batch_strict, key);
        assert_eq!(batch_blocked[0].wave, 1);
        assert_eq!(batch_blocked[0].items.len(), 5);
        assert_eq!(batch_blocked[1].wave, 2);
        assert_eq!(batch_blocked[1].items.len(), 1);
    }

    #[tokio::test]
    async fn canary_failure_stops_subsequent_waves() {
        let (tx, mut rx) = EventBus::channel();
        let waves = vec![group(0, vec!["c1"]), group(1, vec!["b1", "b2"])];
        let started = Arc::new(Mutex::new(Vec::new()));
        let started_ref = Arc::clone(&started);

        let outcome = run_waves(
            waves,
            WaveRunnerConfig {
                policy: base_policy(),
                events: tx,
                control_rx: None,
                shutdown: Arc::new(Notify::new()),
                interactive_pause_tty: false,
            },
            move |host, _| {
                let s = Arc::clone(&started_ref);
                async move {
                    s.lock().unwrap().push(host);
                    HostWaveOutcome::RolledBack
                }
            },
        )
        .await;

        assert_eq!(
            outcome.stopped_wave,
            Some(StoppedWave {
                wave: 0,
                failed: 0,
                rolled_back: 1,
                max_failures: 0,
            })
        );
        assert_eq!(started.lock().unwrap().as_slice(), &["c1"]);

        let mut events = Vec::new();
        while let Some(env) = rx.recv().await {
            events.push(env.event);
        }
        assert!(events.iter().any(|e| matches!(
            e,
            PlutoEvent::WaveState {
                wave: 0,
                status: WaveStatus::Stopped,
                rolled_back: 1,
                ..
            }
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            PlutoEvent::WaveState {
                wave: 1,
                status: WaveStatus::Aborted,
                ..
            }
        )));
    }

    #[tokio::test]
    async fn wave_stops_immediately_on_limit_and_allows_unlimited() {
        let waves = vec![group(1, vec!["h1", "h2", "h3"]), group(2, vec!["h4"])];

        let (tx, _rx) = EventBus::channel();
        let mut strict = base_policy();
        strict.concurrency = 1;
        strict.max_failures = Some(0);
        let strict_count = Arc::new(AtomicUsize::new(0));
        let strict_count_ref = Arc::clone(&strict_count);

        let strict_outcome = run_waves(
            waves.clone(),
            WaveRunnerConfig {
                policy: strict,
                events: tx,
                control_rx: None,
                shutdown: Arc::new(Notify::new()),
                interactive_pause_tty: false,
            },
            move |_, _| {
                let c = Arc::clone(&strict_count_ref);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    HostWaveOutcome::Failed
                }
            },
        )
        .await;

        assert_eq!(strict_count.load(Ordering::SeqCst), 1);
        assert_eq!(
            strict_outcome.stopped_wave,
            Some(StoppedWave {
                wave: 1,
                failed: 1,
                rolled_back: 0,
                max_failures: 0,
            })
        );

        let (tx2, _rx2) = EventBus::channel();
        let mut allow_one = base_policy();
        allow_one.concurrency = 1;
        allow_one.max_failures = Some(1);
        let allow_one_count = Arc::new(AtomicUsize::new(0));
        let allow_one_ref = Arc::clone(&allow_one_count);

        let allow_one_outcome = run_waves(
            waves.clone(),
            WaveRunnerConfig {
                policy: allow_one,
                events: tx2,
                control_rx: None,
                shutdown: Arc::new(Notify::new()),
                interactive_pause_tty: false,
            },
            move |_, _| {
                let c = Arc::clone(&allow_one_ref);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    HostWaveOutcome::Failed
                }
            },
        )
        .await;

        assert_eq!(allow_one_count.load(Ordering::SeqCst), 2);
        assert_eq!(
            allow_one_outcome.stopped_wave,
            Some(StoppedWave {
                wave: 1,
                failed: 2,
                rolled_back: 0,
                max_failures: 1,
            })
        );

        let (tx3, _rx3) = EventBus::channel();
        let mut unlimited = base_policy();
        unlimited.concurrency = 1;
        unlimited.max_failures = None;
        let unlimited_count = Arc::new(AtomicUsize::new(0));
        let unlimited_ref = Arc::clone(&unlimited_count);

        let unlimited_outcome = run_waves(
            waves,
            WaveRunnerConfig {
                policy: unlimited,
                events: tx3,
                control_rx: None,
                shutdown: Arc::new(Notify::new()),
                interactive_pause_tty: false,
            },
            move |_, _| {
                let c = Arc::clone(&unlimited_ref);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    HostWaveOutcome::Failed
                }
            },
        )
        .await;

        assert_eq!(unlimited_count.load(Ordering::SeqCst), 4);
        assert_eq!(unlimited_outcome.stopped_wave, None);
        assert_eq!(unlimited_outcome.failed, 4);
    }

    #[tokio::test]
    async fn pre_failed_hosts_respect_wave_failure_limit() {
        let wave_with_prefail = vec![WaveGroup {
            wave: 1,
            items: vec!["h2", "h3"],
            pre_failed: 1,
        }];

        let (tx, _rx) = EventBus::channel();
        let strict_started = Arc::new(AtomicUsize::new(0));
        let strict_ref = Arc::clone(&strict_started);
        let strict_outcome = run_waves(
            wave_with_prefail.clone(),
            WaveRunnerConfig {
                policy: base_policy(),
                events: tx,
                control_rx: None,
                shutdown: Arc::new(Notify::new()),
                interactive_pause_tty: false,
            },
            move |_, _| {
                let s = Arc::clone(&strict_ref);
                async move {
                    s.fetch_add(1, Ordering::SeqCst);
                    HostWaveOutcome::Ok
                }
            },
        )
        .await;

        assert_eq!(strict_started.load(Ordering::SeqCst), 0);
        assert_eq!(strict_outcome.aborted_hosts, 2);
        assert_eq!(
            strict_outcome.stopped_wave,
            Some(StoppedWave {
                wave: 1,
                failed: 1,
                rolled_back: 0,
                max_failures: 0,
            })
        );

        let (tx2, _rx2) = EventBus::channel();
        let mut unlimited = base_policy();
        unlimited.max_failures = None;
        let ffa_started = Arc::new(AtomicUsize::new(0));
        let ffa_ref = Arc::clone(&ffa_started);
        let ffa_outcome = run_waves(
            wave_with_prefail,
            WaveRunnerConfig {
                policy: unlimited,
                events: tx2,
                control_rx: None,
                shutdown: Arc::new(Notify::new()),
                interactive_pause_tty: false,
            },
            move |_, _| {
                let s = Arc::clone(&ffa_ref);
                async move {
                    s.fetch_add(1, Ordering::SeqCst);
                    HostWaveOutcome::Ok
                }
            },
        )
        .await;

        assert_eq!(ffa_started.load(Ordering::SeqCst), 2);
        assert_eq!(ffa_outcome.ok, 2);
        assert_eq!(ffa_outcome.failed, 1);
        assert_eq!(ffa_outcome.stopped_wave, None);
    }

    #[tokio::test]
    async fn continue_wave_stops_again_on_next_failure() {
        let (tx, mut rx) = EventBus::channel();
        let (ctrl_tx, ctrl_rx) = mpsc::channel(16);
        let mut policy = base_policy();
        policy.concurrency = 1;
        policy.max_failures = Some(1);

        let waves = vec![group(1, vec!["h1", "h2", "h3", "h4"])];

        let driver = tokio::spawn(async move {
            let mut stops = 0usize;
            while let Some(env) = rx.recv().await {
                if matches!(
                    env.event,
                    PlutoEvent::WaveState {
                        wave: 1,
                        status: WaveStatus::Stopped,
                        ..
                    }
                ) {
                    stops += 1;
                    if stops == 1 {
                        let _ = ctrl_tx.send(ControlMsg::ContinueWave { wave: 1 }).await;
                    } else {
                        let _ = ctrl_tx.send(ControlMsg::AbortRemaining).await;
                    }
                }
            }
            stops
        });

        let started = Arc::new(Mutex::new(Vec::new()));
        let started_ref = Arc::clone(&started);

        let outcome = run_waves(
            waves,
            WaveRunnerConfig {
                policy,
                events: tx,
                control_rx: Some(ctrl_rx),
                shutdown: Arc::new(Notify::new()),
                interactive_pause_tty: false,
            },
            move |host, _| {
                let s = Arc::clone(&started_ref);
                async move {
                    s.lock().unwrap().push(host);
                    HostWaveOutcome::Failed
                }
            },
        )
        .await;

        let stops = driver.await.unwrap();
        assert_eq!(stops, 2);
        assert_eq!(started.lock().unwrap().as_slice(), &["h1", "h2", "h3"]);
        assert_eq!(outcome.aborted_hosts, 1);
        assert_eq!(
            outcome.stopped_wave,
            Some(StoppedWave {
                wave: 1,
                failed: 3,
                rolled_back: 0,
                max_failures: 1,
            })
        );
    }

    #[tokio::test]
    async fn control_continue_pause_resume_and_abort() {
        let (tx, mut rx) = EventBus::channel();
        let (ctrl_tx, ctrl_rx) = mpsc::channel(16);
        let mut policy = base_policy();
        policy.pause_between_waves = true;

        let waves = vec![
            group(0, vec!["c1"]),
            group(1, vec!["b1"]),
            group(2, vec!["b2"]),
        ];

        let ctrl_driver = tokio::spawn(async move {
            while let Some(env) = rx.recv().await {
                match env.event {
                    PlutoEvent::WaveState {
                        wave: 0,
                        status: WaveStatus::Stopped,
                        ..
                    } => {
                        let _ = ctrl_tx.send(ControlMsg::ContinueWave { wave: 0 }).await;
                    }
                    PlutoEvent::WaveState {
                        wave: 1,
                        status: WaveStatus::Paused,
                        ..
                    } => {
                        let _ = ctrl_tx.send(ControlMsg::AdvancePausedWave).await;
                    }
                    PlutoEvent::WaveState {
                        wave: 2,
                        status: WaveStatus::Paused,
                        ..
                    } => {
                        let _ = ctrl_tx.send(ControlMsg::AbortRemaining).await;
                    }
                    _ => {}
                }
            }
        });

        let outcome = run_waves(
            waves,
            WaveRunnerConfig {
                policy,
                events: tx,
                control_rx: Some(ctrl_rx),
                shutdown: Arc::new(Notify::new()),
                interactive_pause_tty: false,
            },
            |host, _| async move {
                if host == "c1" {
                    HostWaveOutcome::Failed
                } else {
                    HostWaveOutcome::Ok
                }
            },
        )
        .await;

        let _ = ctrl_driver.await;
        assert_eq!(outcome.ok, 1);
        assert_eq!(outcome.failed, 1);
        assert!(outcome.aborted);
        assert_eq!(outcome.stopped_wave, None);
    }

    #[tokio::test]
    async fn control_pause_and_resume_in_wave() {
        let (tx, mut rx) = EventBus::channel();
        let (ctrl_tx, ctrl_rx) = mpsc::channel(8);
        let mut policy = base_policy();
        policy.concurrency = 1;

        let waves = vec![group(0, vec!["a", "b"])];

        let driver = tokio::spawn(async move {
            while let Some(env) = rx.recv().await {
                if matches!(
                    env.event,
                    PlutoEvent::WaveState {
                        wave: 0,
                        status: WaveStatus::Active,
                        ok: 0,
                        ..
                    }
                ) {
                    let _ = ctrl_tx.send(ControlMsg::PauseWaves).await;
                } else if matches!(
                    env.event,
                    PlutoEvent::WaveState {
                        wave: 0,
                        status: WaveStatus::Paused,
                        ..
                    }
                ) {
                    let _ = ctrl_tx.send(ControlMsg::ResumeWaves).await;
                }
            }
        });

        let outcome = run_waves(
            waves,
            WaveRunnerConfig {
                policy,
                events: tx,
                control_rx: Some(ctrl_rx),
                shutdown: Arc::new(Notify::new()),
                interactive_pause_tty: false,
            },
            |_, _| async move {
                tokio::time::sleep(Duration::from_millis(10)).await;
                HostWaveOutcome::Ok
            },
        )
        .await;

        let _ = driver.await;
        assert_eq!(outcome.ok, 2);
        assert!(!outcome.aborted);
    }

    #[tokio::test]
    async fn shutdown_stops_queued_work_after_in_flight_settles() {
        let (tx, _rx) = EventBus::channel();
        let mut policy = base_policy();
        policy.concurrency = 1;
        let shutdown = Arc::new(Notify::new());
        let shut_clone = Arc::clone(&shutdown);
        let waves = vec![group(0, vec!["h1", "h2"]), group(1, vec!["h3"])];

        let outcome = run_waves(
            waves,
            WaveRunnerConfig {
                policy,
                events: tx,
                control_rx: None,
                shutdown,
                interactive_pause_tty: false,
            },
            move |_, _| {
                let s = Arc::clone(&shut_clone);
                async move {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    s.notify_waiters();
                    HostWaveOutcome::Ok
                }
            },
        )
        .await;

        assert!(outcome.interrupted);
        assert_eq!(outcome.ok, 1);
    }

    #[tokio::test]
    async fn in_flight_transfer_peer_aborts_before_activation_and_emits_stopping() {
        let (tx, mut rx) = EventBus::channel();
        let mut policy = base_policy();
        policy.concurrency = 3;
        policy.max_failures = Some(0);

        let waves = vec![group(1, vec!["h1", "h2", "h3"])];

        let peer_in_transfer = Arc::new(Notify::new());
        let peer_in_transfer_ref = Arc::clone(&peer_in_transfer);
        let release_h3_transfer = Arc::new(Notify::new());
        let release_h3_ref = Arc::clone(&release_h3_transfer);
        let activated = Arc::new(Mutex::new(Vec::new()));
        let activated_ref = Arc::clone(&activated);

        let outcome = run_waves(
            waves,
            WaveRunnerConfig {
                policy,
                events: tx,
                control_rx: None,
                shutdown: Arc::new(Notify::new()),
                interactive_pause_tty: false,
            },
            move |host, mut gate| {
                let peer_ready = Arc::clone(&peer_in_transfer_ref);
                let release_h3 = Arc::clone(&release_h3_ref);
                let act = Arc::clone(&activated_ref);
                async move {
                    match host {
                        "h1" => {
                            peer_ready.notified().await;
                            act.lock().unwrap().push(host);
                            release_h3.notify_waiters();
                            HostWaveOutcome::Failed
                        }
                        "h2" => {
                            peer_ready.notify_one();
                            tokio::select! {
                                biased;
                                () = gate.wait_until_halted() => return HostWaveOutcome::Aborted,
                                () = tokio::time::sleep(Duration::from_secs(10)) => {}
                            }
                            if !gate.wait_for_activation_clearance().await {
                                return HostWaveOutcome::Aborted;
                            }
                            act.lock().unwrap().push(host);
                            HostWaveOutcome::Ok
                        }
                        _ => {
                            release_h3.notified().await;
                            tokio::time::sleep(Duration::from_millis(20)).await;
                            if !gate.wait_for_activation_clearance().await {
                                return HostWaveOutcome::Aborted;
                            }
                            act.lock().unwrap().push(host);
                            HostWaveOutcome::Ok
                        }
                    }
                }
            },
        )
        .await;

        assert_eq!(activated.lock().unwrap().as_slice(), &["h1"]);
        assert_eq!(outcome.failed, 1);
        assert_eq!(outcome.ok, 0);
        assert_eq!(outcome.aborted_hosts, 2);
        assert_eq!(
            outcome.stopped_wave,
            Some(StoppedWave {
                wave: 1,
                failed: 1,
                rolled_back: 0,
                max_failures: 0,
            })
        );

        let mut saw_stopping = false;
        let mut saw_stopped = false;
        while let Some(env) = rx.recv().await {
            if matches!(
                env.event,
                PlutoEvent::WaveState {
                    wave: 1,
                    status: WaveStatus::Stopping,
                    ..
                }
            ) {
                saw_stopping = true;
            }
            if matches!(
                env.event,
                PlutoEvent::WaveState {
                    wave: 1,
                    status: WaveStatus::Stopped,
                    ..
                }
            ) {
                saw_stopped = true;
            }
        }
        assert!(saw_stopping);
        assert!(saw_stopped);
    }

    #[tokio::test]
    async fn continue_wave_requeues_aborted_in_flight_hosts() {
        let (tx, mut rx) = EventBus::channel();
        let (ctrl_tx, ctrl_rx) = mpsc::channel(8);
        let mut policy = base_policy();
        policy.concurrency = 2;
        policy.max_failures = Some(0);

        let waves = vec![group(1, vec!["h1", "h2", "h3"])];

        let driver = tokio::spawn(async move {
            while let Some(env) = rx.recv().await {
                if matches!(
                    env.event,
                    PlutoEvent::WaveState {
                        wave: 1,
                        status: WaveStatus::Stopped,
                        ..
                    }
                ) {
                    let _ = ctrl_tx.send(ControlMsg::ContinueWave { wave: 1 }).await;
                }
            }
        });

        let h2_in_transfer = Arc::new(Notify::new());
        let h2_in_transfer_ref = Arc::clone(&h2_in_transfer);
        let h2_attempts = Arc::new(AtomicUsize::new(0));
        let h2_attempts_ref = Arc::clone(&h2_attempts);
        let completed = Arc::new(Mutex::new(Vec::new()));
        let completed_ref = Arc::clone(&completed);

        let outcome = run_waves(
            waves,
            WaveRunnerConfig {
                policy,
                events: tx,
                control_rx: Some(ctrl_rx),
                shutdown: Arc::new(Notify::new()),
                interactive_pause_tty: false,
            },
            move |host, mut gate| {
                let notify = Arc::clone(&h2_in_transfer_ref);
                let attempts = Arc::clone(&h2_attempts_ref);
                let done = Arc::clone(&completed_ref);
                async move {
                    match host {
                        "h1" => {
                            notify.notified().await;
                            HostWaveOutcome::Failed
                        }
                        "h2" => {
                            if attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                                notify.notify_one();
                                tokio::select! {
                                    biased;
                                    () = gate.wait_until_halted() => return HostWaveOutcome::Aborted,
                                    () = tokio::time::sleep(Duration::from_secs(10)) => {}
                                }
                            }
                            if !gate.wait_for_activation_clearance().await {
                                return HostWaveOutcome::Aborted;
                            }
                            done.lock().unwrap().push(host);
                            HostWaveOutcome::Ok
                        }
                        _ => {
                            done.lock().unwrap().push(host);
                            HostWaveOutcome::Ok
                        }
                    }
                }
            },
        )
        .await;

        let _ = driver.await;
        assert_eq!(outcome.failed, 1);
        assert_eq!(outcome.ok, 2);
        assert_eq!(outcome.aborted_hosts, 0);
        assert_eq!(outcome.stopped_wave, None);
        let mut ran = completed.lock().unwrap().clone();
        ran.sort();
        assert_eq!(ran, vec!["h2", "h3"]);
    }

    #[tokio::test]
    async fn wave_gate_pauses_peer_between_transfer_and_activation_until_resumed() {
        let (tx, _rx) = EventBus::channel();
        let (ctrl_tx, ctrl_rx) = mpsc::channel(8);
        let mut policy = base_policy();
        policy.concurrency = 2;

        let waves = vec![group(1, vec!["h1"])];

        let entered_gate = Arc::new(Notify::new());
        let entered_gate_ref = Arc::clone(&entered_gate);
        let activated = Arc::new(AtomicUsize::new(0));
        let activated_ref = Arc::clone(&activated);

        let driver_activated = Arc::clone(&activated);
        let driver = tokio::spawn(async move {
            ctrl_tx.send(ControlMsg::PauseWaves).await.unwrap();
            entered_gate.notified().await;
            tokio::time::sleep(Duration::from_millis(25)).await;
            assert_eq!(driver_activated.load(Ordering::SeqCst), 0);
            ctrl_tx.send(ControlMsg::ResumeWaves).await.unwrap();
        });

        let outcome = run_waves(
            waves,
            WaveRunnerConfig {
                policy,
                events: tx,
                control_rx: Some(ctrl_rx),
                shutdown: Arc::new(Notify::new()),
                interactive_pause_tty: false,
            },
            move |_, mut gate| {
                let entered = Arc::clone(&entered_gate_ref);
                let act = Arc::clone(&activated_ref);
                async move {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    entered.notify_one();
                    if !gate.wait_for_activation_clearance().await {
                        return HostWaveOutcome::Aborted;
                    }
                    act.fetch_add(1, Ordering::SeqCst);
                    HostWaveOutcome::Ok
                }
            },
        )
        .await;

        driver.await.unwrap();
        assert_eq!(activated.load(Ordering::SeqCst), 1);
        assert_eq!(outcome.ok, 1);
    }

    #[tokio::test]
    async fn pause_at_wave_end_and_advance_runs_next_wave_without_stalling() {
        let (tx, mut rx) = EventBus::channel();
        let (ctrl_tx, ctrl_rx) = mpsc::channel(8);
        let waves = vec![group(0, vec!["c1"]), group(1, vec!["w1"])];

        let driver = tokio::spawn(async move {
            while let Some(env) = rx.recv().await {
                match env.event {
                    PlutoEvent::WaveState {
                        wave: 0,
                        status: WaveStatus::Active,
                        ok: 0,
                        ..
                    } => {
                        let _ = ctrl_tx.send(ControlMsg::PauseWaves).await;
                    }
                    PlutoEvent::WaveState {
                        wave: 1,
                        status: WaveStatus::Paused,
                        ..
                    } => {
                        let _ = ctrl_tx.send(ControlMsg::AdvancePausedWave).await;
                    }
                    _ => {}
                }
            }
        });

        let outcome = tokio::time::timeout(
            Duration::from_secs(2),
            run_waves(
                waves,
                WaveRunnerConfig {
                    policy: base_policy(),
                    events: tx,
                    control_rx: Some(ctrl_rx),
                    shutdown: Arc::new(Notify::new()),
                    interactive_pause_tty: false,
                },
                |_, _| async move {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    HostWaveOutcome::Ok
                },
            ),
        )
        .await
        .expect("wave 1 should not stall after AdvancePausedWave");

        driver.await.unwrap();
        assert_eq!(outcome.ok, 2);
        assert!(!outcome.aborted);
    }

    #[tokio::test]
    async fn continue_wave_after_pre_failed_stop_runs_remaining_hosts() {
        let (tx, mut rx) = EventBus::channel();
        let (ctrl_tx, ctrl_rx) = mpsc::channel(8);
        let waves = vec![WaveGroup {
            wave: 1,
            items: vec!["h2", "h3"],
            pre_failed: 1,
        }];

        let driver = tokio::spawn(async move {
            while let Some(env) = rx.recv().await {
                if matches!(
                    env.event,
                    PlutoEvent::WaveState {
                        wave: 1,
                        status: WaveStatus::Stopped,
                        failed: 1,
                        ..
                    }
                ) {
                    let _ = ctrl_tx.send(ControlMsg::ContinueWave { wave: 1 }).await;
                }
            }
        });

        let outcome = run_waves(
            waves,
            WaveRunnerConfig {
                policy: base_policy(),
                events: tx,
                control_rx: Some(ctrl_rx),
                shutdown: Arc::new(Notify::new()),
                interactive_pause_tty: false,
            },
            |_, _| async move { HostWaveOutcome::Ok },
        )
        .await;

        driver.await.unwrap();
        assert_eq!(outcome.ok, 2);
        assert_eq!(outcome.failed, 1);
        assert_eq!(outcome.aborted_hosts, 0);
        assert_eq!(outcome.stopped_wave, None);
    }
}
