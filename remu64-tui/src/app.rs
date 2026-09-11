use anyhow::Result;
use crossterm::{
    event::{self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEventKind},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use ratatui::{Terminal, prelude::*, widgets::ListState};
use std::io;
use std::time::{Duration, Instant};
use tracing::{debug, info};

use crate::protocol_server::ProtocolServer;
use crate::tracer;
use crate::ui;
use crate::{VmSetupProvider, tracer::Snapshots};
use remu64::memory::MemoryTrait;
use remu64::{CowMemory, Engine};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Panel {
    Instructions,
    CpuState,
    Stack,
    Controls,
    Log,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatusMessage {
    ConfigReloaded,
    ConfigError(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Goto {
    Line(usize),
    End,
}

/// Everything needed to resume a run from instruction `instruction_index`
/// without replaying from zero.
///
/// The TUI lets the user seek anywhere in a trace of up to a million
/// instructions, and the only way to show the state at instruction 700,000 is
/// to have executed 700,000 instructions. Snapshots are taken every
/// `snapshot_interval` instructions so a seek re-executes at most that many
/// rather than all of them; `Snapshots::find_optimal_start` picks the latest one
/// at or before the target.
///
/// `logs` is carried along rather than recomputed because hook output is not a
/// function of CPU state — a hook that logged on the way past instruction 12
/// will not log again when the seek resumes from instruction 700,000, so a
/// snapshot that dropped the log would silently lose everything before it.
///
/// `pub(crate)` deliberately: this is the seek machinery's own bookkeeping, and
/// its `engine` field would hand a consumer a mutable clone of the emulator
/// mid-run with no defined contract about what may be done to it.
#[derive(Clone)]
pub(crate) struct Snapshot<M: MemoryTrait + Clone, H: Clone> {
    pub engine: Engine<CowMemory<M>>,
    pub config: crate::VmConfig<H>,
    pub instruction_index: usize,
    pub logs: Vec<(usize, String)>,
}

pub struct AppState {
    pub selected_panel: Panel,
    pub instruction_scroll: usize,
    pub stack_scroll: usize,
    pub instruction_list_state: ListState,
    pub goto_target: Option<Goto>,

    // Status message system
    pub status_message: Option<StatusMessage>,
    pub status_message_expires: Option<Instant>,

    // Command mode
    pub command_input: Option<String>,

    /// Skips the user has toggled with `s` this session, overriding the config
    /// file's own list.
    ///
    /// Session state and not config state, deliberately: the provider rebuilds
    /// [`crate::VmConfig`] from the TOML on every frame, so anything written
    /// into that struct is erased by the next redraw. These are folded on top
    /// of it by [`tracer::apply_skip_overrides`] each time, which is what makes
    /// `s` survive a hot reload of the file it is overriding.
    pub skip_overrides: crate::tracer::SkipOverrides,
}

impl AppState {
    pub fn current_trace_index(&self) -> usize {
        self.instruction_list_state.selected().unwrap_or(0)
    }

    pub fn set_status_message(&mut self, message: StatusMessage, duration: Option<Duration>) {
        self.status_message = Some(message);
        self.status_message_expires = duration.map(|d| Instant::now() + d);
    }

    pub fn update_status_message(&mut self) -> bool {
        if let Some(expires) = self.status_message_expires
            && Instant::now() >= expires
        {
            self.status_message = None;
            self.status_message_expires = None;
            return true; // Message was cleared
        }
        false
    }

    pub fn get_current_status_message(&self) -> Option<&StatusMessage> {
        self.status_message.as_ref()
    }
}

/// How long the inner event loop may block in
/// [`crossterm::event::poll`](event::poll) before coming round again.
///
/// One number with three requirements on it, which is why it is a function
/// with a name rather than an expression in the loop:
///
/// 1. **A seek in progress must not wait at all.** `goto_target` makes the
///    *outer* frame loop the stepper — each frame advances the run by at most
///    one `snapshot_interval` and redraws — so blocking here would not idle the
///    process, it would stall the seek. `Duration::ZERO` is correct, and it is
///    the only case in which it is.
/// 2. **Serving `remu64-protocol` sets a latency floor.** The `else` arm of the
///    poll is where [`ProtocolServer::process_requests`] runs, so this timeout
///    is the worst case a remote memory read waits before anyone looks at the
///    socket. [`PROTOCOL_POLL_INTERVAL`] is short enough that the wait is
///    invisible next to a TCP round trip and long enough that the process
///    sleeps between requests instead of spinning.
/// 3. **An idle terminal must sleep.** With no seek and no listener the `else`
///    arm only expires a status message and asks the provider whether the
///    config file changed. Neither is urgent on a human scale, and the config
///    watcher already debounces by 50 ms, so [`IDLE_POLL_INTERVAL`] adds
///    nothing a user can perceive to a hot reload.
///
/// Before this task both arms were `Duration::ZERO`, with
/// `from_millis(10)` commented out beside them. A zero timeout makes
/// `event::poll` a non-blocking *test* rather than a wait, so the loop did a
/// few microseconds of work and went straight round again — **a core spun for
/// as long as the TUI was open**, whether or not anything was being traced.
pub(crate) fn poll_timeout(goto_pending: bool, serving_protocol: bool) -> Duration {
    if goto_pending {
        Duration::ZERO
    } else if serving_protocol {
        PROTOCOL_POLL_INTERVAL
    } else {
        IDLE_POLL_INTERVAL
    }
}

/// Worst-case delay before a request arriving on the `remu64-protocol` socket
/// is looked at. See [`poll_timeout`].
pub(crate) const PROTOCOL_POLL_INTERVAL: Duration = Duration::from_millis(2);

/// Worst-case delay before an idle TUI notices a config-file change or expires
/// a status message. See [`poll_timeout`].
pub(crate) const IDLE_POLL_INTERVAL: Duration = Duration::from_millis(100);

pub struct App {
    state: AppState,
    config: crate::TuiConfig,
    protocol_server: Option<ProtocolServer>,
}

impl App {
    pub fn new(config: crate::TuiConfig) -> Result<Self> {
        let mut instruction_list_state = ListState::default();
        instruction_list_state.select(Some(0));

        let state = AppState {
            selected_panel: Panel::Instructions,
            instruction_scroll: 0,
            stack_scroll: 0,
            instruction_list_state,
            goto_target: None,
            status_message: None,
            status_message_expires: None,
            command_input: None,
            skip_overrides: crate::tracer::SkipOverrides::new(),
        };

        let protocol_server = if let Some(port) = config.tcp_port {
            Some(ProtocolServer::new(port)?)
        } else {
            None
        };

        Ok(App {
            state,
            config,
            protocol_server,
        })
    }

    pub fn run_with_provider<P: VmSetupProvider>(&mut self, setup_provider: P) -> Result<()> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
        let backend = CrosstermBackend::new(stdout);
        let mut terminal = Terminal::new(backend)?;

        let result = self.run_app_with_provider(&mut terminal, setup_provider);

        disable_raw_mode()?;
        execute!(
            terminal.backend_mut(),
            LeaveAlternateScreen,
            DisableMouseCapture
        )?;
        terminal.show_cursor()?;

        result
    }

    fn run_app_with_provider<P: VmSetupProvider>(
        &mut self,
        terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
        mut setup_provider: P,
    ) -> Result<()> {
        info!("Starting TUI main loop");

        // Create backend and hooks once
        let (vm_memory, mut symbolizer) = setup_provider.create_backend()?;
        let memory = CowMemory::new(vm_memory);

        // Snapshots at regular intervals for fast seeking
        let mut snapshots = Snapshots::new();

        loop {
            let mut current_idx = self.state.current_trace_index();

            // Create fresh engine and setup for each frame - only time we call setup_engine
            let mut engine = Engine::new_memory(remu64::EngineMode::Mode64, memory.clone());
            let mut config = setup_provider.setup_engine(&mut engine)?;
            // The file first, then this session's `s` presses on top of it.
            // Every frame, because `setup_engine` hands back a struct freshly
            // built from the TOML and would otherwise drop them.
            config.instruction_actions = tracer::apply_skip_overrides(
                &config.instruction_actions,
                &self.state.skip_overrides,
            );
            // The run's own budget, taken from the config the provider just
            // built — which for the minidump provider is the config file, read
            // afresh on every frame. Read out here because `config` is about to
            // move into the start point.
            let budget = config.max_instructions;

            let start_point = Snapshot {
                engine,
                config,
                instruction_index: 0,
                logs: Vec::new(),
            };

            // Handle goto operations: advance by snapshot_interval each frame for responsive UI
            if let Some(ref goto_target) = self.state.goto_target {
                let target_max = match goto_target {
                    Goto::End => budget,
                    Goto::Line(target_line) => (*target_line + 1).min(budget),
                };

                // Clamp max_instructions to last snapshot + snapshot_interval for incremental progress
                let incremental_max = snapshots
                    .snapshots_map
                    .last_key_value()
                    .map(|(i, _)| *i)
                    .unwrap_or(0)
                    + self.config.snapshot_interval;
                let max_instructions = target_max.min(incremental_max);

                let pre_pass_result = tracer::TraceRunner {
                    start_point: start_point.clone(),
                    capture_idx_memory: None,
                    capture_inst_range: None,
                    snapshots: &mut snapshots,
                    snapshot_interval: self.config.snapshot_interval,
                    max_instructions,
                }
                .run()?;

                let total_instructions = pre_pass_result.snapshot.instruction_index;
                debug!(
                    "Goto pre-pass completed: {} total instructions (target was {})",
                    total_instructions, max_instructions
                );

                // Check completion conditions
                let mut is_complete =
                    total_instructions < max_instructions || total_instructions >= budget;

                if let Goto::Line(_) = goto_target {
                    is_complete |= total_instructions >= target_max;
                }

                if is_complete {
                    // We've reached the target or end - stop the goto operation
                    let last_instruction = total_instructions.saturating_sub(1);
                    current_idx = match goto_target {
                        Goto::End => last_instruction,
                        Goto::Line(target_line) => (*target_line).min(last_instruction),
                    };
                    debug!("Reached target at instruction: {}", current_idx);
                    self.state.goto_target = None;
                } else {
                    // Continue incrementally
                    current_idx = total_instructions;
                    debug!(
                        "Continuing incremental goto, now at instruction: {}",
                        current_idx
                    );
                }

                self.state.instruction_list_state.select(Some(current_idx));
            }

            // Calculate dynamic capture range based on terminal size and current position
            let terminal_size = terminal.size()?;
            let instruction_area_height = terminal_size.height
                .saturating_sub(3) // Header
                .saturating_sub(2) // Borders
                * 70
                / 100; // Instructions panel is 70% of the main area
            let visible_instructions = (instruction_area_height as usize).max(10);
            let buffer = 50; // Buffer around visible area

            // Calculate range around current position
            let start = current_idx.saturating_sub(buffer);
            let end = current_idx + visible_instructions + buffer;

            let max_instructions = budget.min(end);
            let trace_result = tracer::TraceRunner {
                start_point,
                capture_idx_memory: Some(current_idx),
                capture_inst_range: Some((start, end)),
                snapshots: &mut snapshots,
                snapshot_interval: self.config.snapshot_interval,
                max_instructions,
            }
            .run()?;

            // Ensure current trace index is within bounds
            if current_idx >= trace_result.snapshot.instruction_index {
                self.state
                    .instruction_list_state
                    .select(Some(trace_result.snapshot.instruction_index - 1));
            }

            debug!(
                "Generated trace with {} sparse entries from {} total instructions",
                trace_result.entries.len(),
                trace_result.snapshot.instruction_index + 1
            );

            terminal.draw(|f| {
                ui::draw(
                    f,
                    &mut self.state,
                    &trace_result,
                    &memory,
                    &mut symbolizer,
                    setup_provider.display_name(),
                )
            })?;

            // Set the most recent snapshot from the trace result
            // snapshots.most_recent = Some(trace_result.snapshot);

            let mut event = None;
            loop {
                let timeout = poll_timeout(
                    self.state.goto_target.is_some(),
                    self.protocol_server.is_some(),
                );
                if event::poll(timeout)? {
                    while event::poll(std::time::Duration::ZERO)? {
                        match event::read()? {
                            Event::Mouse(_mouse_event) => {
                                // ignore mouse events for now
                            }
                            other => {
                                event = Some(other);
                                break;
                            }
                        }
                    }
                    break;
                } else {
                    // Check if status message expired and needs redraw
                    if self.state.update_status_message() {
                        break;
                    }
                    // Process protocol server requests
                    if let Some(ref mut server) = self.protocol_server {
                        server.process_requests(&trace_result.memory_snapshot);
                    }
                    // debug!("frame");

                    // Continue to next frame if goto operation is still active
                    if self.state.goto_target.is_some() {
                        break;
                    }

                    // Check for reload signal from provider during polling timeout
                    match setup_provider.check_reload_signal() {
                        Ok(true) => {
                            snapshots.clear();
                            info!(
                                "Config reload signal received - breaking poll loop for immediate redraw"
                            );
                            self.state.set_status_message(
                                StatusMessage::ConfigReloaded,
                                Some(Duration::from_secs(1)),
                            );
                            break;
                        }
                        Ok(false) => {
                            // No reload signal, continue polling
                        }
                        Err(e) => {
                            debug!("Reload signal check error: {}", e);
                            self.state.set_status_message(
                                StatusMessage::ConfigError(e.to_string()),
                                None,
                            );
                            break;
                        }
                    }
                }
            }

            if let Some(Event::Key(key)) = event
                && key.kind == KeyEventKind::Press
            {
                debug!("Key pressed: {:?}", key.code);

                // Try handling command input
                if self.handle_command_mode_input(key.code) {
                    continue;
                }

                // Interrupt goto operation on any key press
                if self.state.goto_target.is_some() {
                    debug!("Interrupting goto operation");
                    self.state.goto_target = None;
                }

                match key.code {
                    KeyCode::Char('q') => {
                        info!("User requested quit");
                        break;
                    }
                    KeyCode::Up | KeyCode::Char('k') => {
                        debug!("Up key - calling handle_up");
                        self.handle_up();
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        debug!("Down key - calling handle_down");
                        self.handle_down();
                    }
                    KeyCode::PageUp | KeyCode::Char('u') => {
                        debug!("PageUp key - calling handle_page_up");
                        self.handle_page_up();
                    }
                    KeyCode::PageDown | KeyCode::Char('d') => {
                        debug!("PageDown key - calling handle_page_down");
                        self.handle_page_down();
                    }
                    KeyCode::Tab => {
                        debug!("Tab key - switching panel");
                        self.next_panel();
                    }
                    KeyCode::BackTab => {
                        debug!("BackTab key - switching panel backward");
                        self.prev_panel();
                    }
                    KeyCode::Char('r') => {
                        info!("Reset requested");
                        self.reset();
                    }
                    KeyCode::Char('g') => {
                        debug!("'g' key - go to beginning");
                        self.handle_go_to_beginning();
                    }
                    KeyCode::Char('G') => {
                        debug!("'G' key - go to end");
                        self.handle_go_to_end();
                    }
                    KeyCode::Char('s') => {
                        let index = self.state.current_trace_index();
                        // Toggle against what the run *did*, not against the
                        // override map: the config file has a say too, and an
                        // index with no override is skipped or not according to
                        // the file. Reading it back off the trace entry is also
                        // the only answer that agrees with what the user can
                        // see, since that flag is what the instruction panel
                        // greys out.
                        let currently_skipped = trace_result
                            .get_entry(index)
                            .map(|entry| entry.was_skipped)
                            .unwrap_or(false);
                        debug!(
                            "'s' key - instruction {index} skip: {currently_skipped} -> {}",
                            !currently_skipped
                        );
                        self.state.skip_overrides.insert(index, !currently_skipped);
                        // Skipping changes what executes, so every snapshot
                        // taken under the old list is now a state the run no
                        // longer passes through. Same reasoning as a config
                        // reload, and the same remedy.
                        snapshots.clear();
                    }
                    KeyCode::Char(':') => {
                        debug!("':' key - enter command mode");
                        self.state.command_input = Some(String::new());
                    }
                    _ => {
                        debug!("Unhandled key: {:?}", key.code);
                    }
                }
            }
        }

        Ok(())
    }

    fn handle_up(&mut self) {
        match self.state.selected_panel {
            Panel::Instructions => {
                let current_idx = self.state.current_trace_index();
                if current_idx > 0 {
                    let new_idx = current_idx - 1;
                    self.state.instruction_list_state.select(Some(new_idx));
                    debug!("Moved to instruction index: {}", new_idx);
                }
            }
            Panel::Stack => {
                if self.state.stack_scroll > 0 {
                    self.state.stack_scroll -= 1;
                    debug!("Stack scroll up to: {}", self.state.stack_scroll);
                }
            }
            _ => {
                debug!(
                    "Up key pressed but not handled for panel: {:?}",
                    self.state.selected_panel
                );
            }
        }
    }

    fn handle_down(&mut self) {
        match self.state.selected_panel {
            Panel::Instructions => {
                let new_idx = self.state.current_trace_index() + 1;
                self.state.instruction_list_state.select(Some(new_idx));
            }
            Panel::Stack => {
                self.state.stack_scroll += 1;
            }
            _ => {}
        }
    }

    fn handle_page_up(&mut self) {
        match self.state.selected_panel {
            Panel::Instructions => {
                let new_idx = self.state.current_trace_index().saturating_sub(10);
                self.state.instruction_list_state.select(Some(new_idx));
            }
            Panel::Stack => {
                self.state.stack_scroll = self.state.stack_scroll.saturating_sub(10);
            }
            _ => {}
        }
    }

    fn handle_page_down(&mut self) {
        match self.state.selected_panel {
            Panel::Instructions => {
                let new_idx = self.state.current_trace_index() + 10;
                self.state.instruction_list_state.select(Some(new_idx));
            }
            Panel::Stack => {
                self.state.stack_scroll += 10;
            }
            _ => {}
        }
    }

    fn next_panel(&mut self) {
        self.state.selected_panel = match self.state.selected_panel {
            Panel::Instructions => Panel::CpuState,
            Panel::CpuState => Panel::Stack,
            Panel::Stack => Panel::Log,
            Panel::Log => Panel::Controls,
            Panel::Controls => Panel::Instructions,
        };
    }

    fn prev_panel(&mut self) {
        self.state.selected_panel = match self.state.selected_panel {
            Panel::Instructions => Panel::Controls,
            Panel::CpuState => Panel::Instructions,
            Panel::Stack => Panel::CpuState,
            Panel::Log => Panel::Stack,
            Panel::Controls => Panel::Log,
        };
    }

    fn reset(&mut self) {
        self.state.instruction_list_state.select(Some(0));
        self.state.instruction_scroll = 0;
        self.state.stack_scroll = 0;
        self.state.goto_target = None;
    }

    fn handle_go_to_beginning(&mut self) {
        match self.state.selected_panel {
            Panel::Instructions => {
                self.state.instruction_list_state.select(Some(0));
                debug!("Moved to first instruction");
            }
            Panel::Stack => {
                self.state.stack_scroll = 0;
                debug!("Moved to top of stack");
            }
            _ => {
                debug!(
                    "'g' key pressed but not handled for panel: {:?}",
                    self.state.selected_panel
                );
            }
        }
    }

    fn handle_go_to_end(&mut self) {
        match self.state.selected_panel {
            Panel::Instructions => {
                // Set goto target to end of trace
                self.state.goto_target = Some(Goto::End);
                debug!("Set goto target to end - will trace to function completion");
            }
            Panel::Stack => {
                // Move to a reasonable "end" position for stack view
                self.state.stack_scroll = 100; // Will get clamped by UI bounds
                debug!("Moved to bottom of stack view");
            }
            _ => {
                debug!(
                    "'G' key pressed but not handled for panel: {:?}",
                    self.state.selected_panel
                );
            }
        }
    }

    fn handle_command_mode_input(&mut self, key_code: KeyCode) -> bool {
        if key_code == KeyCode::Enter
            && let Some(command) = self.state.command_input.take()
        {
            debug!("Executing command: {}", command);
            self.execute_command(&command);
            return true;
        }
        let Some(command) = &mut self.state.command_input else {
            return false;
        };
        match key_code {
            KeyCode::Esc => {
                debug!("Exiting command mode");
                self.state.command_input = None;
            }
            KeyCode::Backspace => {
                command.pop();
            }
            KeyCode::Char(c) => {
                command.push(c);
            }
            _ => {
                // Ignore other keys in command mode
            }
        }
        true
    }

    fn execute_command(&mut self, command: &str) {
        debug!("Command received: '{}'", command);

        let trimmed = command.trim();

        if trimmed.is_empty() {
            return;
        }

        if let Some(stripped) = trimmed.strip_prefix('+') {
            if let Ok(offset) = stripped.parse::<usize>() {
                let current_idx = self.state.current_trace_index();
                let target_line = current_idx + offset;
                self.state.goto_target = Some(Goto::Line(target_line));
            }
        } else if let Some(stripped) = trimmed.strip_prefix('-') {
            if let Ok(offset) = stripped.parse::<usize>() {
                let current_idx = self.state.current_trace_index();
                let target_line = current_idx.saturating_sub(offset);
                self.state.goto_target = Some(Goto::Line(target_line));
            }
        } else if let Ok(line_num) = trimmed.parse::<usize>() {
            self.state.goto_target = Some(Goto::Line(line_num));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An idle TUI must not spin a core.
    ///
    /// Red before this task: `App::run_app_with_provider`'s inner loop computed
    /// its `event::poll` timeout as `Duration::ZERO` in *both* arms of an
    /// `if`, with `from_millis(10)` commented out beside it — the author's own
    /// diagnosis, left in the source. A zero timeout makes `event::poll` a
    /// non-blocking test, so the loop ran a few microseconds of work and went
    /// straight round again for as long as the terminal was open.
    ///
    /// The assertion is on the *sign*, not on the constant: any blocking wait
    /// at all is the difference between a busy-poll and a sleep, and pinning
    /// the exact millisecond count here would make the test a restatement of
    /// the code rather than a statement about its behaviour.
    #[test]
    fn an_idle_loop_with_nothing_to_serve_blocks_rather_than_spinning() {
        assert!(
            poll_timeout(false, false) > Duration::ZERO,
            "a zero timeout makes event::poll non-blocking, so the loop spins a \
             core for as long as the TUI is open"
        );
    }

    /// Serving `remu64-protocol` still must not spin.
    ///
    /// The `else` arm of the poll is where `ProtocolServer::process_requests`
    /// is called, so this timeout is the worst-case latency a remote memory
    /// read pays — which is why it is shorter than the idle one rather than
    /// equal to it. It is still a real wait: the reason the loop was spinning
    /// was never that the protocol needed it to.
    #[test]
    fn serving_the_protocol_shortens_the_wait_without_removing_it() {
        let serving = poll_timeout(false, true);
        let idle = poll_timeout(false, false);

        assert!(
            serving > Duration::ZERO,
            "a remote-memory listener is not a reason to busy-poll"
        );
        assert!(
            serving < idle,
            "servicing requests every {serving:?} is the point of the shorter \
             wait; it must not be the same as the idle {idle:?}"
        );
    }

    /// A seek in progress is the one case that genuinely wants to come round
    /// immediately.
    ///
    /// `goto_target` makes the *outer* frame loop the stepper: each frame
    /// advances the run by at most one `snapshot_interval` and then redraws, so
    /// blocking in `event::poll` here would not idle the process, it would stall
    /// the seek. This case was already correct, and it is asserted so that a
    /// later attempt to quiet the loop cannot quietly slow seeking down.
    #[test]
    fn a_seek_in_progress_does_not_wait_at_all() {
        assert_eq!(
            poll_timeout(true, false),
            Duration::ZERO,
            "with a goto pending the loop must fall through to the next frame"
        );
        assert_eq!(
            poll_timeout(true, true),
            Duration::ZERO,
            "and a protocol listener does not change that"
        );
    }
}
