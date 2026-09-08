//! The human-readable execution trace: one coloured line per instruction, on
//! its way to a terminal.
//!
//! This is the *reading* trace, and it is deliberately not the recording one.
//! [`remu64::trace`] produces a [`Trace`](remu64::Trace) — a replayable delta
//! stream a program consumes — while everything here formats bytes for a
//! person and throws them away. A caller who wants to analyse a run
//! afterwards wants that one; a caller watching a run wants this one.
//!
//! Only [`InstructionTracer::trace_instruction`] is wired into a run, from
//! [`ExecutionHooks::on_code`](crate::ExecutionHooks). The `trace_*` methods
//! for memory, calls and returns exist and are called by nothing — see their
//! docs.

use crate::symbolizer::Symbolizer;
use anyhow::Result;
use colored::*;
use iced_x86::{
    Decoder, DecoderOptions, Formatter, FormatterOutput, FormatterTextKind, Instruction,
    IntelFormatter,
};
use remu64::{Engine, EngineMode, Register, memory::MemoryTrait};
use std::io::Write;

/// The `iced-x86` decoder bitness for an [`EngineMode`].
///
/// Exists so that the number is *derived* at the point of use rather than
/// written down. A disassembler that is not the engine's own decode loop has to
/// be told a bitness, and there is exactly one right answer — the mode the
/// engine is executing in — so any form that lets a caller supply a different
/// one is a form in which `rdex` can go back to reading `40` as a REX prefix in
/// a guest where it is `INC EAX`. `Mode16` answers 16 for completeness; nothing
/// in `rdex` puts an engine in it, and [`remu64::EngineMode::Mode16`]'s own
/// documentation says why.
fn decoder_bitness(mode: EngineMode) -> u32 {
    match mode {
        EngineMode::Mode16 => 16,
        EngineMode::Mode32 => 32,
        EngineMode::Mode64 => 64,
    }
}

struct ColorFormatterOutput {
    result: String,
}

impl ColorFormatterOutput {
    fn new() -> Self {
        Self {
            result: String::new(),
        }
    }

    fn clear(&mut self) {
        self.result.clear();
    }

    fn get_result(&self) -> &str {
        &self.result
    }
}

impl FormatterOutput for ColorFormatterOutput {
    fn write(&mut self, text: &str, kind: FormatterTextKind) {
        let colored_text = match kind {
            FormatterTextKind::Directive | FormatterTextKind::Keyword => text.bright_yellow(),
            FormatterTextKind::Prefix | FormatterTextKind::Mnemonic => text.red().bold(),
            FormatterTextKind::Register => text.bright_green(),
            FormatterTextKind::Number => text.bright_cyan(),
            FormatterTextKind::Punctuation => text.white(),
            FormatterTextKind::Text => text.white(),
            _ => text.normal(),
        };
        self.result.push_str(&colored_text.to_string());
    }
}

/// Formats each executed instruction to a writer, with ANSI colour and an
/// optional symbol for the address.
///
/// Owns its output sink and its `iced-x86` formatter, because a formatter is
/// expensive to build and a trace builds one line per instruction.
pub struct InstructionTracer {
    formatter: IntelFormatter,
    enabled: bool,
    full_trace: bool,
    instruction_count: usize,
    output: Box<dyn Write>,
    formatter_output: ColorFormatterOutput,
}

impl InstructionTracer {
    /// A tracer writing to this process's stdout.
    ///
    /// `enabled` is a runtime switch rather than a construction choice: a
    /// tracer is built and installed unconditionally by
    /// [`FunctionExecutor`](crate::FunctionExecutor), and turning it off is
    /// how a run avoids paying for the formatting.
    pub fn new(enabled: bool) -> Self {
        InstructionTracer {
            formatter: IntelFormatter::new(),
            enabled,
            full_trace: false,
            instruction_count: 0,
            output: Box::new(std::io::stdout()),
            formatter_output: ColorFormatterOutput::new(),
        }
    }

    /// The same tracer writing somewhere other than stdout — a file, or a
    /// buffer a test can assert on.
    ///
    /// **Nothing in this workspace calls it**, so the colour question it
    /// raises has never been answered: the output is written with ANSI escape
    /// codes unconditionally (`colored` decides by looking at *stdout*, not at
    /// this sink), so a caller redirecting to a file gets escapes in it.
    pub fn new_with_output(enabled: bool, output: Box<dyn Write>) -> Self {
        InstructionTracer {
            formatter: IntelFormatter::new(),
            enabled,
            full_trace: false,
            instruction_count: 0,
            output,
            formatter_output: ColorFormatterOutput::new(),
        }
    }

    /// Whether tracing is on. Callers check this before assembling anything
    /// expensive to hand to [`trace_instruction`](Self::trace_instruction),
    /// which is why it is worth asking rather than just calling.
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Turn tracing on or off mid-run. The instruction counter keeps its
    /// value across the gap, so it counts *traced* instructions and not
    /// executed ones.
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    /// Add a three-line dump of all sixteen general-purpose registers under
    /// each traced instruction.
    ///
    /// Independent of [`set_enabled`](Self::set_enabled) and subordinate to
    /// it: full trace with tracing off prints nothing.
    pub fn set_full_trace(&mut self, full_trace: bool) {
        self.full_trace = full_trace;
    }

    /// Whether the register dump is on. Nothing in this workspace asks.
    pub fn is_full_trace_enabled(&self) -> bool {
        self.full_trace
    }

    /// Print one instruction: index, address, raw bytes, disassembly, and the
    /// symbol for `rip` if a symbolizer can name one.
    ///
    /// `instruction_bytes` comes from the caller rather than being read here,
    /// because the caller is
    /// [`ExecutionHooks::on_code`](crate::ExecutionHooks) and the engine has
    /// already told it the decoded length — re-reading would risk disagreeing
    /// with the bytes actually executed.
    ///
    /// **Disassembly follows the engine's mode**, taken from
    /// [`Engine::mode`] on the engine handed in rather than from a parameter
    /// or a literal. It was a literal `64` until task 78, so every line of a
    /// trace of a 32-bit guest — which
    /// [`execute_win32_function`](crate::FunctionExecutor::execute_win32_function)
    /// is the whole path to — was disassembled under long-mode rules, where
    /// `40`-`4F` is a REX prefix rather than `INC`/`DEC r32`. The bitness is
    /// read from the engine and not accepted from the caller precisely so that
    /// there is no argument a caller can get wrong.
    ///
    /// The *length* of the line's byte column was never at risk here, and this
    /// is the one place in `rdex` where that is true: the bytes come from the
    /// caller, who got them and their count from the engine's own decode, so a
    /// misreading here could rename the instruction but never resize it.
    /// [`ExecutionController::format_instruction_error`](crate::ExecutionController::format_instruction_error)
    /// decodes a window and takes the length from its own decoder, and there
    /// the same bug moved the length as well.
    pub fn trace_instruction<M: MemoryTrait>(
        &mut self,
        rip: u64,
        instruction_bytes: &[u8],
        engine: &Engine<M>,
        symbolizer: Option<&mut (dyn Symbolizer + '_)>,
    ) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }

        self.instruction_count += 1;

        // Decode the instruction, at the bitness the engine is executing it at.
        let mut decoder = Decoder::with_ip(
            decoder_bitness(engine.mode()),
            instruction_bytes,
            rip,
            DecoderOptions::NONE,
        );
        let mut instruction = Instruction::default();
        decoder.decode_out(&mut instruction);

        // Get instruction length and actual bytes
        let hex_bytes = instruction_bytes
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<Vec<_>>()
            .join(" ");

        // Format the disassembly with colors
        self.formatter_output.clear();
        self.formatter
            .format(&instruction, &mut self.formatter_output);

        // Create a plain text version for proper width formatting
        let mut plain = String::new();
        self.formatter.format(&instruction, &mut plain);
        let pad = 32usize.saturating_sub(plain.len() + (hex_bytes.len().saturating_sub(26)));

        let colored_disasm = format!(
            "{}{}",
            self.formatter_output.get_result().trim(),
            " ".repeat(pad)
        );

        // Get register values
        let rax = engine.reg_read(Register::RAX);
        let rcx = engine.reg_read(Register::RCX);
        let rdx = engine.reg_read(Register::RDX);
        let rbx = engine.reg_read(Register::RBX);
        let rsp = engine.reg_read(Register::RSP);
        let rbp = engine.reg_read(Register::RBP);
        let rsi = engine.reg_read(Register::RSI);
        let rdi = engine.reg_read(Register::RDI);
        let r8 = engine.reg_read(Register::R8);
        let r9 = engine.reg_read(Register::R9);
        let r10 = engine.reg_read(Register::R10);
        let r11 = engine.reg_read(Register::R11);
        let r12 = engine.reg_read(Register::R12);
        let r13 = engine.reg_read(Register::R13);
        let r14 = engine.reg_read(Register::R14);
        let r15 = engine.reg_read(Register::R15);

        // Try to get symbol information for the current instruction address
        let resolved_symbol = symbolizer.and_then(|s| s.resolve_address(&engine.memory, rip));

        // Format the symbol information (no address since it's shown separately)
        let symbol_str = match resolved_symbol {
            Some(resolved) => {
                let symbol_module = resolved.symbol.module.green();
                match &resolved.symbol.name {
                    Some(name) => {
                        let symbol_display = format!("{}!{}", symbol_module, name.bright_cyan());
                        if resolved.offset == 0 {
                            symbol_display
                        } else {
                            format!("{}+0x{:x}", symbol_display, resolved.offset)
                        }
                    }
                    None => {
                        // Module + offset from the symbolizer
                        format!("{}+0x{:x}", symbol_module, resolved.offset)
                    }
                }
            }
            None => String::new(),
        };

        if self.full_trace {
            // Full trace mode - show all registers
            writeln!(
                self.output,
                "{} 0x{:016x} {:26} {} {}",
                format!("[{:06}]", self.instruction_count).bright_black(),
                rip,
                hex_bytes.bright_magenta(),
                colored_disasm,
                symbol_str
            )?;

            // Show all general-purpose registers in a compact format
            writeln!(
                self.output,
                "         RAX={:016x} RCX={:016x} RDX={:016x} RBX={:016x}",
                rax, rcx, rdx, rbx
            )?;
            writeln!(
                self.output,
                "         RSP={:016x} RBP={:016x} RSI={:016x} RDI={:016x}",
                rsp, rbp, rsi, rdi
            )?;
            writeln!(
                self.output,
                "         R8 ={:016x} R9 ={:016x} R10={:016x} R11={:016x}",
                r8, r9, r10, r11
            )?;
            writeln!(
                self.output,
                "         R12={:016x} R13={:016x} R14={:016x} R15={:016x}",
                r12, r13, r14, r15
            )?;

            // Show XMM and YMM registers
            // for i in 0..16 {
            //     let xmm_reg = match i {
            //         0 => Register::XMM0, 1 => Register::XMM1, 2 => Register::XMM2, 3 => Register::XMM3,
            //         4 => Register::XMM4, 5 => Register::XMM5, 6 => Register::XMM6, 7 => Register::XMM7,
            //         8 => Register::XMM8, 9 => Register::XMM9, 10 => Register::XMM10, 11 => Register::XMM11,
            //         12 => Register::XMM12, 13 => Register::XMM13, 14 => Register::XMM14, 15 => Register::XMM15,
            //         _ => unreachable!(),
            //     };
            //     let ymm_reg = match i {
            //         0 => Register::YMM0, 1 => Register::YMM1, 2 => Register::YMM2, 3 => Register::YMM3,
            //         4 => Register::YMM4, 5 => Register::YMM5, 6 => Register::YMM6, 7 => Register::YMM7,
            //         8 => Register::YMM8, 9 => Register::YMM9, 10 => Register::YMM10, 11 => Register::YMM11,
            //         12 => Register::YMM12, 13 => Register::YMM13, 14 => Register::YMM14, 15 => Register::YMM15,
            //         _ => unreachable!(),
            //     };
            //     let xmm_val = engine.cpu.read_xmm(xmm_reg);
            //     let ymm_val = engine.cpu.read_ymm(ymm_reg);
            //     writeln!(self.output, "         XMM{:<2}={:032x} YMM{:<2}={:032x}{:032x}", i, xmm_val, i, ymm_val[1], ymm_val[0])?;
            // }
        } else {
            // Collect only the registers that are actually used by this instruction
            let mut seen_registers = std::collections::HashSet::new();
            let mut used_registers = Vec::new();

            // Check each operand to see which registers are involved
            for i in 0..instruction.op_count() {
                let reg = instruction.op_register(i);

                let reg_info = match reg {
                    iced_x86::Register::RAX => Some(("RAX", rax)),
                    iced_x86::Register::RCX => Some(("RCX", rcx)),
                    iced_x86::Register::RDX => Some(("RDX", rdx)),
                    iced_x86::Register::RBX => Some(("RBX", rbx)),
                    iced_x86::Register::RSP => Some(("RSP", rsp)),
                    iced_x86::Register::RBP => Some(("RBP", rbp)),
                    iced_x86::Register::RSI => Some(("RSI", rsi)),
                    iced_x86::Register::RDI => Some(("RDI", rdi)),
                    iced_x86::Register::R8 => Some(("R8", r8)),
                    iced_x86::Register::R9 => Some(("R9", r9)),
                    iced_x86::Register::R10 => Some(("R10", r10)),
                    iced_x86::Register::R11 => Some(("R11", r11)),
                    iced_x86::Register::R12 => Some(("R12", r12)),
                    iced_x86::Register::R13 => Some(("R13", r13)),
                    iced_x86::Register::R14 => Some(("R14", r14)),
                    iced_x86::Register::R15 => Some(("R15", r15)),
                    _ => None,
                };

                if let Some((name, value)) = reg_info
                    && seen_registers.insert(reg)
                {
                    used_registers
                        .push(format!("{}={:016x}", name, value).bright_blue().to_string());
                }
            }

            // Standard trace mode - show instruction with only the registers it uses
            let register_display = if used_registers.is_empty() {
                String::new()
            } else {
                format!(" \t {}", used_registers.join(" "))
            };

            writeln!(
                self.output,
                "{} 0x{:016x} {:26} {} {}{}",
                format!("[{:06}]", self.instruction_count).bright_black(),
                rip,
                hex_bytes.bright_magenta(),
                colored_disasm,
                symbol_str,
                register_display
            )?;
        }

        Ok(())
    }

    /// Print one data access.
    ///
    /// **Called by nothing.** `ExecutionHooks` implements
    /// [`on_code`](crate::ExecutionHooks) and the fault hooks but not
    /// `on_mem_read`/`on_mem_write` for tracing purposes, so no run reaches
    /// this. Wiring it up would need a decision this signature has already
    /// half-made and got wrong for the purpose: it takes `Option<u64>` rather
    /// than the bytes, so an access wider than eight bytes — every SSE/AVX
    /// load and store — has no honest way to report its value.
    pub fn trace_memory_access(
        &mut self,
        address: u64,
        is_write: bool,
        value: Option<u64>,
    ) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }

        let access_type = if is_write {
            "WRITE".red()
        } else {
            "READ".blue()
        };

        match value {
            Some(val) => {
                writeln!(
                    self.output,
                    "{} {} @ 0x{:016x}: {}",
                    "[MEMORY]".bright_black(),
                    access_type,
                    address,
                    format!("0x{:x}", val).bright_white()
                )?;
            }
            None => {
                writeln!(
                    self.output,
                    "{} {} @ 0x{:016x}",
                    "[MEMORY]".bright_black(),
                    access_type,
                    address
                )?;
            }
        }

        Ok(())
    }

    /// Print a `[CALL] from → to` line. **Called by nothing** — no hook in
    /// this crate classifies a control transfer, so call depth never appears
    /// in a trace.
    pub fn trace_call(&mut self, from: u64, to: u64) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }

        writeln!(
            self.output,
            "{} from {} to {}",
            "[CALL]".bright_black(),
            format!("0x{:016x}", from).yellow(),
            format!("0x{:016x}", to).green().bold()
        )?;

        Ok(())
    }

    /// Print a `[RETURN]` line with RAX. **Called by nothing**, and it names
    /// RAX in its output, so it would be wrong for a 32-bit callee returning
    /// in EDX:EAX or on the x87 stack — see
    /// [`Win32CallOutcome`](crate::executor::Win32CallOutcome).
    pub fn trace_return(&mut self, address: u64, return_value: u64) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }

        writeln!(
            self.output,
            "{} to {}, {}",
            "[RETURN]".bright_black(),
            format!("0x{:016x}", address).yellow(),
            format!("RAX=0x{:016x}", return_value).bright_blue()
        )?;

        Ok(())
    }

    /// Instructions *traced* so far, which equals instructions executed only
    /// if tracing was on for the whole run. `ExecutionHooks` keeps its own
    /// unconditional count for the other case.
    pub fn get_instruction_count(&self) -> usize {
        self.instruction_count
    }

    /// Zero the instruction counter, so a reused tracer numbers the next run
    /// from one. **Called by nothing** —
    /// [`FunctionExecutor::reset_for_reuse`](crate::FunctionExecutor::reset_for_reuse)
    /// rebuilds the guest's memory and stack but leaves the tracer alone — so
    /// a reused executor numbers its second run continuing from the first.
    pub fn reset(&mut self) {
        self.instruction_count = 0;
    }
}
