use iced_x86::{
    Decoder, DecoderOptions, Formatter as _, FormatterOutput, FormatterTextKind, IntelFormatter,
};
use ratatui::{
    Frame,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, List, ListItem, Paragraph, Wrap},
};
use rdex::symbolizer::Symbolizer;
use remu64::{CowMemory, Register, memory::MemoryTrait};

use crate::app::{AppState, Panel, StatusMessage};
use crate::tracer::{TraceResult, TracerHook};

pub fn draw<M: MemoryTrait + Clone, S: Symbolizer, H: TracerHook<M> + Clone>(
    f: &mut Frame,
    state: &mut AppState,
    trace_result: &TraceResult<M, H>,
    memory: &CowMemory<M>,
    symbolizer: &mut S,
    display_name: &str,
) {
    let chunks = if state.command_input.is_some() {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(1),
                Constraint::Min(0),
                Constraint::Length(1),
            ])
            .split(f.area())
    } else {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(0)])
            .split(f.area())
    };

    // Header
    draw_header(f, chunks[0], display_name, trace_result, state);

    // Main content area.
    //
    // The right column holds nothing elastic: the CPU panel is a fixed
    // [`CPU_PANEL_WIDTH`] of register names and hex, and the Controls panel is
    // a fixed list of key bindings. The instruction list is the only panel that
    // can use more room, so the right column is sized to what it needs and the
    // left takes the rest — rather than a half each, which at 120 columns left
    // the Controls panel nine columns wide with every line in it truncated.
    // On a 200-column terminal this widens the disassembly from 100 to 119.
    let main_content_area = chunks[1];
    let right_width = CPU_PANEL_WIDTH + controls_min_width();
    if main_content_area.width < INSTRUCTIONS_MIN_WIDTH + right_width {
        draw_too_narrow(f, main_content_area, INSTRUCTIONS_MIN_WIDTH + right_width);
        if let Some(command) = &state.command_input {
            draw_command_bar(f, chunks[2], command);
        }
        return;
    }
    let main_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Min(0), Constraint::Length(right_width)])
        .split(main_content_area);

    let right_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(12), Constraint::Min(0)])
        .split(main_chunks[1]);

    // Split the lower right area between stack and log panes
    let stack_log_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(30), Constraint::Percentage(70)])
        .split(right_chunks[1]);

    let right_top_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(CPU_PANEL_WIDTH), Constraint::Min(0)])
        .split(right_chunks[0]);

    // Draw panels
    draw_instructions(f, main_chunks[0], state, memory, symbolizer, trace_result);
    draw_cpu_state(f, right_top_chunks[0], state, trace_result);
    draw_controls(f, right_top_chunks[1], state);
    draw_stack(
        f,
        stack_log_chunks[0],
        state,
        trace_result,
        memory,
        symbolizer,
    );
    draw_log(f, stack_log_chunks[1], state, trace_result);

    // Draw command bar if in command mode.
    //
    // The binding that decides *whether* to draw it is the one the bar is drawn
    // from. It used to be two: this `is_some()` and, three frames down in
    // `draw_command_bar`, an `unwrap()` on the same field — reachable by the
    // only keystroke that sets it, `:`. Not a live panic, because nothing
    // between the two touches `command_input`; but `state` is `&mut` and passed
    // to four other panels on the way, so nothing but reading the code said so.
    if let Some(command) = &state.command_input {
        draw_command_bar(f, chunks[2], command);
    }
}

fn draw_header<M: MemoryTrait + Clone, H: Clone>(
    f: &mut Frame,
    area: Rect,
    display_name: &str,
    trace_result: &TraceResult<M, H>,
    state: &AppState,
) {
    let mut status_parts = Vec::new();

    // Add timing and performance information
    let duration_ms = trace_result.trace_duration.as_millis();
    let time_str = if duration_ms < 1000 {
        format!("{}ms", duration_ms)
    } else {
        format!("{:.2}s", trace_result.trace_duration.as_secs_f64())
    };

    // Include sparse capture info
    let sparse_info = format!(
        "{}/{} entries",
        trace_result.entries.len(),
        trace_result.snapshot.instruction_index
    );
    status_parts.push(format!("Trace: {} ({})", time_str, sparse_info));

    // Add other status messages
    if let Some(status_msg) = state.get_current_status_message() {
        let msg_text = match status_msg {
            StatusMessage::ConfigReloaded => "Config reloaded",
            StatusMessage::ConfigError(err) => err,
        };
        status_parts.push(msg_text.to_string());
    } else if let Some(error) = &trace_result.error_message {
        status_parts.push(format!("Error: {}", error));
    } else if trace_result.truncated_by_budget() {
        // The trace the user is looking at is a prefix of the function, not the
        // whole of it, and nothing else on screen would say so: the run ends
        // without an error because a run longer than its budget has not gone
        // wrong. Naming the setting is the point — the number is editable, and
        // "the function was longer than 1000000 instructions" is otherwise
        // indistinguishable from "the function ended here".
        status_parts.push(format!(
            "TRUNCATED at tracing.max_instructions = {}",
            trace_result.snapshot.config.max_instructions
        ));
    }

    let status = if status_parts.is_empty() {
        "".to_string()
    } else {
        format!(" | {}", status_parts.join(" | "))
    };

    let title = format!("remu64-tui | {}{status}", display_name,);

    let header_style = if trace_result.error_message.is_some() {
        Style::default().fg(Color::White).bg(Color::Red)
    } else if trace_result.truncated_by_budget() {
        Style::default().fg(Color::Black).bg(Color::Yellow)
    } else if let Some(status_msg) = state.get_current_status_message() {
        match status_msg {
            StatusMessage::ConfigReloaded => Style::default().fg(Color::White).bg(Color::DarkGray),
            StatusMessage::ConfigError(_) => Style::default().fg(Color::White).bg(Color::Red),
        }
    } else {
        Style::default().fg(Color::White).bg(Color::DarkGray)
    };

    let header = Paragraph::new(title).style(header_style);

    f.render_widget(header, area);
}

fn draw_instructions<M: MemoryTrait + Clone, S: Symbolizer, H: Clone>(
    f: &mut Frame,
    area: Rect,
    state: &mut AppState,
    memory: &CowMemory<M>,
    symbolizer: &mut S,
    trace_result: &TraceResult<M, H>,
) {
    let selected = state.selected_panel == Panel::Instructions;
    let border_style = if selected {
        Style::default().fg(Color::Yellow)
    } else {
        Style::default()
    };

    // Calculate the range of instructions to display
    let current_index = state.current_trace_index();
    let visible_height = area.height.saturating_sub(2) as usize; // Account for borders
    let start_index = current_index.saturating_sub(visible_height / 2);
    let end_index = (start_index + visible_height).min(trace_result.snapshot.instruction_index);

    let instructions: Vec<ListItem> = (start_index..end_index)
        .map(|index| {
            if let Some(entry) = trace_result.get_entry(index) {
                // We have trace data for this instruction
                let mut instruction_spans = vec![];

                // Add instruction index column
                let index_color = if entry.was_skipped {
                    Color::DarkGray
                } else {
                    Color::Gray
                };
                instruction_spans.push(Span::styled(
                    format!("{:4}: ", index),
                    Style::default().fg(index_color),
                ));

                // Add address column
                let addr_color = if entry.was_skipped {
                    Color::DarkGray
                } else {
                    Color::Cyan
                };
                instruction_spans.push(Span::styled(
                    format!("0x{:08x}: ", entry.address),
                    Style::default().fg(addr_color),
                ));

                // Add disassembled instruction (fixed width for alignment)
                let colored_instruction =
                    disassemble_instruction(memory, entry.address, entry.size);

                // Calculate the total length of the disassembly text
                let disasm_text: String = colored_instruction
                    .iter()
                    .map(|span| span.content.as_ref())
                    .collect();

                // Add the colored instruction spans, applying grey-out if skipped
                if entry.was_skipped {
                    // Override colors for skipped instructions
                    for span in colored_instruction {
                        instruction_spans.push(Span::styled(
                            span.content.to_string(),
                            Style::default().fg(Color::DarkGray),
                        ));
                    }
                } else {
                    instruction_spans.extend(colored_instruction);
                }

                // Pad to fixed width (40 chars) for alignment
                let padding_needed =
                    40_i32.saturating_sub(disasm_text.len() as i32).max(0) as usize;
                if padding_needed > 0 {
                    instruction_spans.push(Span::raw(" ".repeat(padding_needed)));
                }

                // Add symbol/module+offset column at the end with different colors
                instruction_spans.push(Span::raw(" "));

                match symbolizer.resolve_address(memory, entry.address) {
                    Some(resolved_symbol) => {
                        if let Some(symbol_name) = &resolved_symbol.symbol.name {
                            // We have a specific symbol
                            if entry.was_skipped {
                                // Grey out everything for skipped instructions
                                instruction_spans.push(Span::styled(
                                    format!("{}!{}", resolved_symbol.symbol.module, symbol_name),
                                    Style::default().fg(Color::DarkGray),
                                ));
                                if resolved_symbol.offset > 0 {
                                    instruction_spans.push(Span::styled(
                                        format!("+0x{:x}", resolved_symbol.offset),
                                        Style::default().fg(Color::DarkGray),
                                    ));
                                }
                            } else {
                                // Normal coloring for active instructions - module in cyan, symbol in yellow
                                instruction_spans.push(Span::styled(
                                    resolved_symbol.symbol.module.clone(),
                                    Style::default().fg(Color::Magenta),
                                ));
                                instruction_spans
                                    .push(Span::styled("!".to_string(), Style::default()));
                                instruction_spans.push(Span::styled(
                                    symbol_name.clone(),
                                    Style::default().fg(Color::Yellow),
                                ));

                                if resolved_symbol.offset > 0 {
                                    instruction_spans.push(Span::raw(format!(
                                        "+0x{:x}",
                                        resolved_symbol.offset
                                    )));
                                }
                            }
                        } else {
                            // We have a module but no specific symbol
                            if entry.was_skipped {
                                instruction_spans.push(Span::styled(
                                    format!(
                                        "{}+0x{:x}",
                                        resolved_symbol.symbol.module, resolved_symbol.offset
                                    ),
                                    Style::default().fg(Color::DarkGray),
                                ));
                            } else {
                                instruction_spans.push(Span::styled(
                                    resolved_symbol.symbol.module.clone(),
                                    Style::default().fg(Color::Magenta),
                                ));
                                instruction_spans
                                    .push(Span::raw(format!("+0x{:x}", resolved_symbol.offset)));
                            }
                        }
                    }
                    None => {
                        // No symbol information available
                        let addr_str = format!("+0x{:x}", entry.address);
                        if entry.was_skipped {
                            instruction_spans
                                .push(Span::styled(addr_str, Style::default().fg(Color::DarkGray)));
                        } else {
                            instruction_spans
                                .push(Span::styled(addr_str, Style::default().fg(Color::Cyan)));
                        }
                    }
                }

                ListItem::new(Line::from(instruction_spans))
            } else {
                // No trace data available for this instruction - show placeholder
                let instruction_spans = vec![
                    Span::styled(
                        format!("{:4}: ", index),
                        Style::default().fg(Color::DarkGray),
                    ),
                    Span::styled("????????: ", Style::default().fg(Color::DarkGray)),
                    Span::styled(
                        "[trace data not available]",
                        Style::default()
                            .fg(Color::DarkGray)
                            .add_modifier(Modifier::ITALIC),
                    ),
                ];
                ListItem::new(Line::from(instruction_spans))
            }
        })
        .collect();

    let list = List::new(instructions)
        .block(
            Block::default()
                .title("Instructions")
                .borders(Borders::ALL)
                .border_style(border_style),
        )
        .highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("");

    // Adjust list state to reflect the local index within the visible range
    // ratatui 0.30 made ListState `Copy`, so this is a copy, not a clone.
    let mut local_list_state = state.instruction_list_state;
    if current_index >= start_index && current_index < end_index {
        local_list_state.select(Some(current_index - start_index));
    } else {
        local_list_state.select(None);
    }

    f.render_stateful_widget(list, area, &mut local_list_state);
}

fn draw_stack<M: MemoryTrait + Clone, S: Symbolizer, H: Clone>(
    f: &mut Frame,
    area: Rect,
    state: &mut AppState,
    trace_result: &TraceResult<M, H>,
    memory: &CowMemory<M>,
    symbolizer: &mut S,
) {
    let selected = state.selected_panel == Panel::Stack;
    let border_style = if selected {
        Style::default().fg(Color::Yellow)
    } else {
        Style::default()
    };

    // Get current CPU state to find stack pointer
    let stack_content = if let Some(current_entry) =
        trace_result.get_entry(state.current_trace_index())
    {
        let width = 8;
        let rsp = current_entry.cpu_state.read_reg(Register::RSP);
        let start = rsp.saturating_sub(5 * width);

        // Calculate how many stack entries we can display based on available height
        let available_height = area.height.saturating_sub(2) as usize; // Subtract borders
        let num_entries = available_height.max(1);

        // Read real stack data from memory snapshot
        let mut lines = Vec::new();
        let memory_snapshot = &trace_result.memory_snapshot;

        for i in 0..num_entries {
            let addr = start + i as u64 * width;
            let is_current_rsp = addr == rsp;
            let mut buffer = [0u8; 8];
            match memory_snapshot.read(addr, &mut buffer) {
                Ok(_) => {
                    let mut hex_spans = Vec::new();
                    for (i, b) in buffer.iter().enumerate() {
                        if i > 0 {
                            hex_spans.push(Span::raw(" "));
                        }
                        let hex_color = if *b == 0 {
                            Color::DarkGray
                        } else {
                            Color::Reset
                        };
                        hex_spans.push(Span::styled(
                            format!("{:02x}", b),
                            Style::default().fg(hex_color),
                        ));
                    }

                    let mut current_addr = u64::from_le_bytes(buffer);
                    let mut value_chain = vec![current_addr];

                    while value_chain.len() < 3 && current_addr != 0 {
                        // Check if this address resolves to a symbol with a name
                        if let Some(resolved_symbol) =
                            symbolizer.resolve_address(memory_snapshot, current_addr)
                            && resolved_symbol.symbol.name.is_some()
                        {
                            // Stop chain following when we find a named symbol
                            break;
                        }

                        if let Ok(dereferenced) = memory_snapshot.read_u64(current_addr) {
                            value_chain.push(dereferenced);
                            current_addr = dereferenced;
                        } else {
                            break;
                        }
                    }

                    let address_style = if is_current_rsp {
                        Style::default()
                            .fg(Color::Yellow)
                            .add_modifier(Modifier::BOLD)
                    } else {
                        Style::default().fg(Color::Cyan)
                    };

                    let mut line_spans = vec![
                        if is_current_rsp {
                            Span::styled(
                                ">",
                                Style::default()
                                    .fg(Color::Yellow)
                                    .add_modifier(Modifier::BOLD),
                            )
                        } else {
                            Span::raw(" ")
                        },
                        Span::styled(format!("0x{:016x}: ", addr), address_style),
                    ];
                    line_spans.extend(hex_spans);
                    line_spans.push(Span::raw(" "));

                    for (i, &chain_value) in value_chain.iter().enumerate() {
                        // Try to resolve the address to a symbol if it's not zero
                        let mut sym_spans = vec![];
                        if chain_value != 0
                            && let Some(resolved_symbol) =
                                symbolizer.resolve_address(memory, chain_value)
                            && let Some(symbol_name) = &resolved_symbol.symbol.name
                        {
                            sym_spans.push(Span::raw(" ("));
                            sym_spans.push(Span::styled(
                                resolved_symbol.symbol.module.clone(),
                                Style::default().fg(Color::Magenta),
                            ));
                            sym_spans.push(Span::styled("!".to_string(), Style::default()));
                            sym_spans.push(Span::styled(
                                symbol_name.clone(),
                                Style::default().fg(Color::Yellow),
                            ));
                            if resolved_symbol.offset > 0 {
                                sym_spans
                                    .push(Span::raw(format!("+0x{:x}", resolved_symbol.offset)));
                            }
                            sym_spans.push(Span::raw(")"));
                        }
                        if i > 0 {
                            line_spans.push(Span::raw(" -> "));
                        }

                        let color = if chain_value == 0 {
                            // null
                            Color::DarkGray
                        } else if i < value_chain.len() - 1 || !sym_spans.is_empty() {
                            // points to valid data or symbol
                            Color::Green
                        } else {
                            Color::Blue
                        };

                        line_spans.push(Span::styled(
                            format!("0x{:016x}", chain_value),
                            Style::default().fg(color),
                        ));

                        line_spans.extend(sym_spans);
                    }

                    lines.push(Line::from(line_spans));
                }
                Err(_) => {
                    let address_style = if is_current_rsp {
                        Style::default()
                            .fg(Color::Yellow)
                            .add_modifier(Modifier::BOLD)
                    } else {
                        Style::default().fg(Color::Cyan)
                    };

                    lines.push(Line::from(vec![
                        if is_current_rsp {
                            Span::styled(
                                ">",
                                Style::default()
                                    .fg(Color::Yellow)
                                    .add_modifier(Modifier::BOLD),
                            )
                        } else {
                            Span::raw(" ")
                        },
                        Span::styled(format!("0x{:016x}: ", addr), address_style),
                        Span::styled(
                            "-- -- -- -- -- -- -- --",
                            Style::default().fg(Color::DarkGray),
                        ),
                        Span::styled(" (unmapped)", Style::default().fg(Color::Red)),
                    ]));
                }
            }
        }
        lines
    } else {
        vec![Line::from("No stack data available")]
    };

    let paragraph = Paragraph::new(stack_content).block(
        Block::default()
            .title("Stack")
            .borders(Borders::ALL)
            .border_style(border_style),
    );

    f.render_widget(paragraph, area);
}

fn draw_cpu_state<M: MemoryTrait + Clone, H: Clone>(
    f: &mut Frame,
    area: Rect,
    state: &AppState,
    trace_result: &TraceResult<M, H>,
) {
    let selected = state.selected_panel == Panel::CpuState;
    let border_style = if selected {
        Style::default().fg(Color::Yellow)
    } else {
        Style::default()
    };

    let cpu_content = if let Some(current_entry) =
        trace_result.get_entry(state.current_trace_index())
    {
        let cpu = &current_entry.cpu_state;
        // Get next CPU state for comparison (from next instruction)
        let next_cpu = trace_result
            .get_entry(state.current_trace_index() + 1)
            .map(|entry| &entry.cpu_state);

        let create_reg_span = |reg: Register, name: &str, spacing: &str| -> Vec<Span<'static>> {
            let value = cpu.read_reg(reg);
            let next_value = next_cpu.map(|next| next.read_reg(reg));
            let name_style = Style::default().fg(Color::Green);

            let mut spans = vec![
                Span::styled(format!("{}: ", name), name_style),
                Span::styled("0x", Style::default()),
            ];

            if let Some(next_val) = next_value {
                let current_hex = format!("{:016x}", value);
                let next_hex = format!("{:016x}", next_val);

                // Compare each hex digit and highlight ones that will change
                for (cur_char, next_char) in current_hex.chars().zip(next_hex.chars()) {
                    let digit_style = if cur_char != next_char {
                        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
                    } else {
                        Style::default()
                    };
                    spans.push(Span::styled(cur_char.to_string(), digit_style));
                }
            } else {
                // No next value, show all digits in default style
                spans.push(Span::styled(format!("{:016x}", value), Style::default()));
            }

            spans.push(Span::raw(spacing.to_owned()));
            spans
        };

        let reg_pairs = [
            (Register::RAX, "RAX", Register::RCX, "RCX"),
            (Register::RDX, "RDX", Register::RBX, "RBX"),
            (Register::RSP, "RSP", Register::RBP, "RBP"),
            (Register::RSI, "RSI", Register::RDI, "RDI"),
            (Register::R8, "R8 ", Register::R9, "R9 "),
            (Register::R10, "R10", Register::R11, "R11"),
            (Register::R12, "R12", Register::R13, "R13"),
            (Register::R14, "R14", Register::R15, "R15"),
        ];

        let mut lines: Vec<Line> = reg_pairs
            .iter()
            .map(|(reg1, name1, reg2, name2)| {
                let mut spans = create_reg_span(*reg1, name1, "  ");
                spans.extend(create_reg_span(*reg2, name2, ""));
                Line::from(spans)
            })
            .collect();

        lines.push(Line::from(""));

        // RIP and RFLAGS with digit-level diffing
        let create_special_reg_line = |name: &str, value: u64, next_value: Option<u64>| {
            let name_style = Style::default().fg(Color::Yellow);
            let mut spans = vec![
                Span::styled(format!("{}: ", name), name_style),
                Span::styled("0x", Style::default()),
            ];

            if let Some(next_val) = next_value {
                let current_hex = format!("{:016x}", value);
                let next_hex = format!("{:016x}", next_val);

                // Compare each hex digit and highlight ones that will change
                for (cur_char, next_char) in current_hex.chars().zip(next_hex.chars()) {
                    let digit_style = if cur_char != next_char {
                        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
                    } else {
                        Style::default()
                    };
                    spans.push(Span::styled(cur_char.to_string(), digit_style));
                }
            } else {
                // No next value, show all digits in default style
                spans.push(Span::styled(format!("{:016x}", value), Style::default()));
            }

            Line::from(spans)
        };

        lines.extend([
            create_special_reg_line("RIP", cpu.rip, next_cpu.map(|next| next.rip)),
            create_special_reg_line(
                "RFLAGS",
                cpu.rflags.bits(),
                next_cpu.map(|next| next.rflags.bits()),
            ),
        ]);

        lines
    } else {
        vec![Line::from("No CPU state available")]
    };

    let paragraph = Paragraph::new(cpu_content)
        .block(
            Block::default()
                .title("CPU State")
                .borders(Borders::ALL)
                .border_style(border_style),
        )
        .wrap(Wrap { trim: true });

    f.render_widget(paragraph, area);
}

/// The widest control line, plus the two border columns, is the narrowest the
/// Controls panel can be and still say what it says.
///
/// Derived from [`control_lines`] rather than written down, because the failure
/// this fixes is a panel that renders every line truncated while every test
/// passes — and a hand-written 30 would go stale the first time a key is added.
fn controls_min_width() -> u16 {
    let widest = control_lines()
        .iter()
        .map(|line| line.width())
        .max()
        .unwrap_or(0);
    u16::try_from(widest).unwrap_or(u16::MAX).saturating_add(2)
}

fn control_lines() -> Vec<Line<'static>> {
    vec![
        Line::from(vec![
            Span::styled("↑/↓, j/k: ", Style::default().fg(Color::Cyan)),
            Span::raw("Navigate Trace"),
        ]),
        Line::from(vec![
            Span::styled("PgUp/PgDn, u/d: ", Style::default().fg(Color::Cyan)),
            Span::raw("Page Up/Down"),
        ]),
        Line::from(vec![
            Span::styled("g/G: ", Style::default().fg(Color::Cyan)),
            Span::raw("Go to Start/End"),
        ]),
        Line::from(vec![
            Span::styled("Tab: ", Style::default().fg(Color::Cyan)),
            Span::raw("Switch Panel"),
        ]),
        Line::from(vec![
            Span::styled("s: ", Style::default().fg(Color::Cyan)),
            Span::raw("Toggle Skip"),
        ]),
        Line::from(vec![
            Span::styled("r: ", Style::default().fg(Color::Cyan)),
            Span::raw("Reset"),
        ]),
        Line::from(vec![
            Span::styled("q: ", Style::default().fg(Color::Cyan)),
            Span::raw("Quit"),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled("Config: ", Style::default().fg(Color::Green)),
            Span::raw("Hot-reloadable"),
        ]),
    ]
}

fn draw_controls(f: &mut Frame, area: Rect, state: &AppState) {
    let selected = state.selected_panel == Panel::Controls;
    let border_style = if selected {
        Style::default().fg(Color::Yellow)
    } else {
        Style::default()
    };

    let paragraph = Paragraph::new(control_lines()).block(
        Block::default()
            .title("Controls")
            .borders(Borders::ALL)
            .border_style(border_style),
    );

    f.render_widget(paragraph, area);
}

/// The CPU panel's register names and hex columns do not reflow, so its width
/// is a property of its content and not of the terminal.
const CPU_PANEL_WIDTH: u16 = 51;

/// The narrowest the disassembly is worth showing: an address, the bytes and a
/// short mnemonic. Below this the layout refuses rather than truncating.
const INSTRUCTIONS_MIN_WIDTH: u16 = 30;

/// Say the terminal is too narrow, rather than rendering panels that can only
/// lie about their contents.
///
/// The number is derived from the panels' own contents (see
/// [`controls_min_width`]), so it is the real requirement and not a guess a
/// reader would have to trust.
fn draw_too_narrow(f: &mut Frame, area: Rect, needed: u16) {
    let text = vec![
        Line::from(Span::styled(
            "terminal too narrow",
            Style::default().fg(Color::Yellow),
        )),
        Line::from(""),
        Line::from(format!(
            "this layout needs {needed} columns and has {}. Widen the terminal, or run with a smaller font.",
            area.width
        )),
    ];
    f.render_widget(
        Paragraph::new(text).block(Block::default().borders(Borders::ALL)),
        area,
    );
}

fn draw_command_bar(f: &mut Frame, area: Rect, command: &str) {
    let command_text = format!(":{command}");
    let command_paragraph =
        Paragraph::new(command_text).style(Style::default().fg(Color::White).bg(Color::Black));

    f.render_widget(command_paragraph, area);
}

/// Disassemble instruction and return colored spans for UI
fn disassemble_instruction(
    memory: &dyn MemoryTrait,
    address: u64,
    size: usize,
) -> Vec<Span<'static>> {
    let mut instruction_bytes = vec![0; size];
    match memory.read(address, &mut instruction_bytes) {
        Ok(_) => {
            // Disassemble the instruction
            let mut decoder =
                Decoder::with_ip(64, &instruction_bytes, address, DecoderOptions::NONE);

            if let Some(instruction) = decoder.iter().next() {
                let mut formatter = IntelFormatter::new();
                let mut output = ColoredFormatterOutput::new();
                formatter.format(&instruction, &mut output);
                output.into_spans()
            } else {
                vec![Span::styled(
                    format!("invalid @ 0x{:x}", address),
                    Style::default().fg(Color::Red),
                )]
            }
        }
        Err(_) => vec![Span::styled(
            format!("unmapped @ 0x{:x}", address),
            Style::default().fg(Color::Red),
        )],
    }
}
struct ColoredFormatterOutput {
    spans: Vec<Span<'static>>,
}

impl ColoredFormatterOutput {
    fn new() -> Self {
        Self { spans: Vec::new() }
    }

    fn into_spans(self) -> Vec<Span<'static>> {
        self.spans
    }
}

impl FormatterOutput for ColoredFormatterOutput {
    fn write(&mut self, text: &str, kind: FormatterTextKind) {
        let style = match kind {
            FormatterTextKind::Directive => Style::default().fg(Color::Cyan), // Prefixes like "rep"
            FormatterTextKind::Prefix => Style::default().fg(Color::Cyan), // Instruction prefixes
            FormatterTextKind::Mnemonic => Style::default().fg(Color::Yellow), // Instruction mnemonic
            FormatterTextKind::Keyword => Style::default().fg(Color::Magenta), // Keywords like "ptr", "byte"
            FormatterTextKind::Operator => Style::default().fg(Color::White), // Operators like +, -, *
            FormatterTextKind::Punctuation => Style::default().fg(Color::White), // Punctuation like [, ], ,
            FormatterTextKind::Number => Style::default().fg(Color::Green), // Numbers and addresses
            FormatterTextKind::Register => Style::default().fg(Color::Blue), // Register names
            FormatterTextKind::SelectorValue => Style::default().fg(Color::Green), // Selector values
            FormatterTextKind::LabelAddress => Style::default().fg(Color::Green), // Label addresses
            FormatterTextKind::FunctionAddress => Style::default().fg(Color::Green), // Function addresses
            FormatterTextKind::Data => Style::default().fg(Color::Green), // Data references
            FormatterTextKind::Label => Style::default().fg(Color::Green), // Labels
            FormatterTextKind::Function => Style::default().fg(Color::Green), // Function names
            _ => Style::default(),                                        // Default for other types
        };

        self.spans.push(Span::styled(text.to_owned(), style));
    }
}

fn draw_log<M: MemoryTrait + Clone, H: TracerHook<M> + Clone>(
    f: &mut Frame,
    area: Rect,
    state: &AppState,
    trace_result: &TraceResult<M, H>,
) {
    let selected = state.selected_panel == Panel::Log;
    let border_style = if selected {
        Style::default().fg(Color::Yellow)
    } else {
        Style::default()
    };

    let current_index = state.current_trace_index();
    let log_messages = &trace_result.snapshot.logs;

    // Filter log messages to show only those up to the current instruction
    let relevant_logs: Vec<&(usize, String)> = log_messages
        .iter()
        .filter(|(instruction_idx, _)| *instruction_idx <= current_index)
        .collect();

    let available_height = area.height.saturating_sub(2) as usize; // Account for borders
    let start_idx = relevant_logs.len().saturating_sub(available_height);
    let visible_logs = &relevant_logs[start_idx..];

    let log_lines: Vec<Line> = visible_logs
        .iter()
        .map(|(instruction_idx, message)| {
            let line_spans = vec![
                Span::styled(
                    format!("{:4}: ", instruction_idx),
                    Style::default().fg(Color::Gray),
                ),
                Span::styled(message.clone(), Style::default().fg(Color::White)),
            ];
            Line::from(line_spans)
        })
        .collect();

    let paragraph = Paragraph::new(log_lines)
        .block(
            Block::default()
                .title("Log")
                .borders(Borders::ALL)
                .border_style(border_style),
        )
        .wrap(Wrap { trim: false });

    f.render_widget(paragraph, area);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::{Goto, Panel};
    use crate::test_support::{NoSymbolizer, Ram};
    use crate::tracer::{InstructionActions, Snapshots, TraceRunner};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use ratatui::widgets::ListState;
    use remu64::hooks::NoHooks;
    use remu64::memory::MemoryRegion;
    use remu64::{CowMemory, Engine, EngineMode, memory::Permission};

    const BASE: u64 = 0x0001_4000_0000;
    const NOPS: usize = 0x100;

    fn app_state() -> AppState {
        let mut instruction_list_state = ListState::default();
        instruction_list_state.select(Some(0));
        AppState {
            selected_panel: Panel::Instructions,
            instruction_scroll: 0,
            stack_scroll: 0,
            instruction_list_state,
            goto_target: None::<Goto>,
            status_message: None,
            status_message_expires: None,
            command_input: None,
            skip_overrides: Default::default(),
        }
    }

    /// Render one full frame into `ratatui`'s in-memory backend and hand back
    /// what a terminal would have shown, one string per row.
    ///
    /// This is how a terminal is tested here: `TestBackend` ships with the
    /// `ratatui` this workspace already pins, needs no terminal and no new
    /// dependency, and asserting on the rendered cells rather than on the
    /// widget tree means a panel that is built but never laid out still fails.
    fn render(state: &mut AppState) -> Vec<String> {
        render_at(state, 200, 44)
    }

    /// The same, at a chosen terminal size, because the layout is a function of
    /// the width and two of the tests below are about exactly that.
    fn render_at(state: &mut AppState, width: u16, height: u16) -> Vec<String> {
        let mut backing = Ram(MemoryRegion::new(BASE, NOPS, Permission::ALL));
        backing.write_code(BASE, &vec![0x90u8; NOPS]).unwrap();
        let memory = CowMemory::new(backing);

        let mut engine = Engine::new_memory(EngineMode::Mode64, memory.clone());
        engine.cpu.rip = BASE;

        let start_point = crate::app::Snapshot {
            engine,
            config: crate::VmConfig {
                until_address: 0,
                instruction_actions: InstructionActions::new(),
                max_instructions: 8,
                hooks: NoHooks,
            },
            instruction_index: 0,
            logs: Vec::new(),
        };

        let mut snapshots = Snapshots::new();
        let trace_result = TraceRunner {
            start_point,
            capture_idx_memory: Some(0),
            capture_inst_range: Some((0, 8)),
            snapshots: &mut snapshots,
            snapshot_interval: 1000,
            max_instructions: 8,
        }
        .run()
        .expect("the trace runner itself does not fail");

        let mut symbolizer = NoSymbolizer;
        let mut terminal =
            Terminal::new(TestBackend::new(width, height)).expect("TestBackend needs no terminal");
        terminal
            .draw(|f| {
                draw(
                    f,
                    state,
                    &trace_result,
                    &memory,
                    &mut symbolizer,
                    "fixture.dmp @ 0x140000000",
                )
            })
            .expect("a frame renders");

        let buffer = terminal.backend().buffer().clone();
        (0..buffer.area.height)
            .map(|y| {
                (0..buffer.area.width)
                    .map(|x| buffer[(x, y)].symbol())
                    .collect::<String>()
            })
            .collect()
    }

    /// The Controls panel lists every key the event loop acts on.
    ///
    /// Red when written: `s` had just become a working key — task 93 wired it
    /// to the session skip overrides — and the on-screen help still listed only
    /// the six it had before. A key that does something and is documented
    /// nowhere is indistinguishable from one that does nothing, which is what
    /// `s` had been since `TODO_REFACTOR.md` was written.
    ///
    /// The list is checked against the panel's own rendered text rather than
    /// against a list in this test, so a key added to the loop and not to the
    /// panel fails here rather than being noticed by a user.
    #[test]
    fn the_controls_panel_lists_every_key_that_does_something() {
        let screen = render(&mut app_state()).join("\n");

        for (key, what) in [
            ("j/k", "navigate"),
            ("u/d", "page"),
            ("g/G", "seek"),
            ("Tab", "switch panel"),
            ("s: ", "toggle skip"),
            ("r: ", "reset"),
            ("q: ", "quit"),
        ] {
            assert!(
                screen.contains(key),
                "the Controls panel does not mention `{key}` ({what}), so the key \
                 is indistinguishable from one that does nothing:\n{screen}"
            );
        }
    }

    /// Every control line renders whole at 120 columns.
    ///
    /// Red before the layout change: the main area was split into halves, so
    /// the right half was 60 columns, the CPU panel took a fixed 51 of them,
    /// and the Controls panel got nine. Every line in it truncated, and the
    /// test above passed anyway because at 200 columns there was room. A panel
    /// whose contents are cut off is worse than one that is absent — it looks
    /// like documentation and is not.
    ///
    /// Asserted against the panel's own lines rather than against strings
    /// written here, so a control added later is covered without editing this.
    #[test]
    fn every_control_line_renders_whole_at_120_columns() {
        let screen = render_at(&mut app_state(), 120, 44).join(
            "
",
        );
        for line in control_lines() {
            let text: String = line
                .spans
                .iter()
                .map(|span| span.content.as_ref())
                .collect();
            if text.is_empty() {
                continue;
            }
            assert!(
                screen.contains(&text),
                "the Controls panel renders `{text}` truncated at 120 columns, where the panel is {} wide and needs {}:
{screen}",
                120 - (120 / 2) - CPU_PANEL_WIDTH,
                controls_min_width()
            );
        }
    }

    /// Below the width the panels actually need, the layout says so.
    ///
    /// The alternative is what this replaced: render every panel anyway, each
    /// one cut off at a width it cannot say anything in. The number in the
    /// message is derived from the panels' own contents, so it is the real
    /// requirement rather than a figure a reader would have to trust.
    #[test]
    fn a_terminal_below_the_minimum_is_told_the_number() {
        let needed = INSTRUCTIONS_MIN_WIDTH + CPU_PANEL_WIDTH + controls_min_width();
        let width = needed - 1;
        let screen = render_at(&mut app_state(), width, 44).join(
            "
",
        );
        assert!(
            screen.contains("terminal too narrow"),
            "at {width} columns, one below the {needed} this layout needs, the panels were rendered anyway:
{screen}"
        );
        assert!(
            screen.contains(&needed.to_string()) && screen.contains(&width.to_string()),
            "the refusal must name both the requirement and what the terminal has, or it is not actionable:
{screen}"
        );
    }

    /// The header names the session, and the command bar shows what is being
    /// typed into it.
    ///
    /// A characterization test rather than a fix: both worked already. It is
    /// here because `draw_command_bar` took its text from an `unwrap()` on
    /// `AppState::command_input` guarded by a *separate* `is_some()` four
    /// frames up, which task 93 collapsed into one binding — and the only way
    /// to know that collapse changed nothing a user sees is to render it.
    #[test]
    fn the_header_and_the_command_bar_render_what_the_user_typed() {
        let mut state = app_state();
        state.command_input = Some("+250".to_string());
        let screen = render(&mut state);

        assert!(
            screen[0].contains("fixture.dmp @ 0x140000000"),
            "the header must name the session it is showing: {}",
            screen[0]
        );
        let last = screen.last().expect("the frame has rows");
        assert!(
            last.contains(":+250"),
            "the command bar must echo the keystrokes that reached it: {last}"
        );
    }
}
