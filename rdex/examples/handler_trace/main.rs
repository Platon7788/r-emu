//! `handler_trace` — take a VM handler out of a minidump, run it with known
//! inputs, and write the state delta to a file.
//!
//! ```text
//! cargo run -p rdex --example handler_trace -- \
//!     --dump crash.dmp \
//!     --start 0x7ff6a1c31240 --stop 0x7ff6a1c31268 \
//!     --set rsi=0x1c0004100 --set rbx=0x1c0004000 \
//!     --write 0x1c0004100=2a00000000000000 \
//!     --out handler.trace
//! ```
//!
//! The trace it writes is `remu64::trace::Trace::to_bytes`, which
//! `Trace::from_bytes` reads back; `remu64/tests/vm_handler_inference.rs` is a
//! worked example of a consumer that infers a handler's semantics from nothing
//! else.
//!
//! # Where this lives, and what was rejected
//!
//! An `examples/` program, and the choice was between three.
//!
//! * **A second `[[bin]]`.** `rdex` already installs one binary called `rdex`.
//!   A second one is a second name on everyone's `PATH`, a second thing to
//!   document and version, and it ships to every consumer of the crate whether
//!   or not they ever devirtualize anything. The cost is permanent and the
//!   benefit — being on `PATH` — is the part `cargo run --example` already
//!   covers for the people who need it.
//! * **A subcommand on `rdex`'s own `main.rs`.** `rdex`'s command line is
//!   positional today: `rdex [flags] <minidump> [function-address] [args…]`.
//!   Introducing subcommands to host a second verb renames every existing
//!   invocation — `rdex dump.dmp 0x1000 42` becomes `rdex call dump.dmp 0x1000
//!   42` — which is a breaking change to the one shipped interface, paid for by
//!   a verb that has nothing to do with calling a function. Worth doing when
//!   there is a third verb; not worth doing for the second.
//! * **An `examples/` program, which is this.** It compiles under `cargo
//!   clippy --workspace --all-targets`, it costs nothing at install time, and
//!   `cargo run -p rdex --example handler_trace -- …` is a real command line.
//!   Its one weakness is that examples are compiled and never *run*, so a
//!   program that only lived here would rot exactly like a feature nobody
//!   builds. That is why the loop itself is in `handler_loop.rs` next door and
//!   `rdex/tests/handler_trace_loop.rs` — which writes its own minidump —
//!   executes it on every `cargo test`. This file is the command line and
//!   nothing else.
//!
//! No dependency was added for any of it: `clap` and `anyhow` are already
//! `rdex` dependencies, and the trace format is hand-written inside `remu64`,
//! which still has exactly three.
//!
//! # Exit codes
//!
//! `0` when the run reached the stop address, `1` when the tool refused or
//! failed, and `2` when the run produced a trace that is only a prefix of the
//! handler — a fault, or the instruction cap. `2` still writes the trace: a
//! partial record is often what you want to look at, and the distinction a
//! consumer cannot recover from the bytes is printed and exited on instead.

//! A crate-level lint on `lib.rs` does not reach an example target: this is a
//! separate crate root and needs its own attribute.
#![deny(unsafe_code)]
#![warn(missing_docs)]

use anyhow::{Context, Result};
use clap::Parser;
use remu64::Register;
use std::path::PathBuf;

#[path = "handler_loop.rs"]
mod handler_loop;

use handler_loop::{HandlerRun, run};

/// Take a handler out of a minidump, run it with known inputs, and write the
/// per-instruction state delta to a file.
#[derive(Parser)]
#[command(name = "handler_trace")]
#[command(
    about = "Trace a VM handler out of a minidump into a remu64 trace file",
    long_about = None
)]
struct Cli {
    /// The minidump to take the world from. It must contain the memory at
    /// --start; a MiniDumpNormal dump does not.
    #[arg(long)]
    dump: PathBuf,

    /// Where the handler starts. Decimal, or hex with a `0x` prefix.
    #[arg(long, value_parser = parse_u64)]
    start: u64,

    /// How it ends: execution stops *before* the instruction at this address.
    /// One past the handler's last byte, or the return sentinel.
    #[arg(long, value_parser = parse_u64)]
    stop: u64,

    /// Give up after this many instructions. 0 means no cap, which is only
    /// safe when --stop is certainly reachable.
    #[arg(long, default_value_t = 10_000)]
    max_instructions: usize,

    /// Which captured thread's registers to start from. Defaults to the dump's
    /// first thread.
    #[arg(long)]
    thread: Option<u32>,

    /// An input register, as `NAME=VALUE` — `--set rsi=0x1c0004100`. Repeatable,
    /// applied in order after the thread context.
    #[arg(long = "set", value_name = "REG=VALUE", value_parser = parse_register_input)]
    register_inputs: Vec<(Register, u64)>,

    /// An input in memory, as `ADDR=HEXBYTES` — `--write 0x1c0004100=2a00000000000000`.
    /// Repeatable. Lands in the copy-on-write overlay; the dump file is never
    /// touched.
    #[arg(long = "write", value_name = "ADDR=HEX", value_parser = parse_memory_input)]
    memory_inputs: Vec<(u64, Vec<u8>)>,

    /// Where to write the trace. Omit to run the handler and print the summary
    /// without keeping the bytes.
    #[arg(long)]
    out: Option<PathBuf>,
}

/// Parse a decimal or `0x`-prefixed hexadecimal integer.
fn parse_u64(text: &str) -> Result<u64, String> {
    let text = text.trim();
    let parsed = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => text.parse::<u64>(),
    };
    parsed.map_err(|e| format!("{text:?} is not a number: {e}"))
}

/// The 64-bit general-purpose registers, plus the stack and frame pointers, by
/// the names a disassembly prints.
///
/// Deliberately short. `remu64::Register` has no `FromStr` and inventing one
/// here for every sub-register width would let `--set al=1` look like it worked
/// while writing a full 64 bits, which is a wrong answer that runs.
const REGISTER_NAMES: [(&str, Register); 16] = [
    ("rax", Register::RAX),
    ("rcx", Register::RCX),
    ("rdx", Register::RDX),
    ("rbx", Register::RBX),
    ("rsp", Register::RSP),
    ("rbp", Register::RBP),
    ("rsi", Register::RSI),
    ("rdi", Register::RDI),
    ("r8", Register::R8),
    ("r9", Register::R9),
    ("r10", Register::R10),
    ("r11", Register::R11),
    ("r12", Register::R12),
    ("r13", Register::R13),
    ("r14", Register::R14),
    ("r15", Register::R15),
];

/// Parse `--set NAME=VALUE`.
fn parse_register_input(text: &str) -> Result<(Register, u64), String> {
    let (name, value) = text
        .split_once('=')
        .ok_or_else(|| format!("expected NAME=VALUE, got {text:?}"))?;
    let name = name.trim().to_ascii_lowercase();
    let register = REGISTER_NAMES
        .iter()
        .find(|(candidate, _)| *candidate == name)
        .map(|(_, register)| *register)
        .ok_or_else(|| {
            format!(
                "{name:?} is not one of the registers this tool sets ({})",
                REGISTER_NAMES
                    .iter()
                    .map(|(candidate, _)| *candidate)
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })?;
    Ok((register, parse_u64(value)?))
}

/// Parse `--write ADDR=HEXBYTES`.
fn parse_memory_input(text: &str) -> Result<(u64, Vec<u8>), String> {
    let (address, hex) = text
        .split_once('=')
        .ok_or_else(|| format!("expected ADDR=HEXBYTES, got {text:?}"))?;
    let address = parse_u64(address)?;
    let hex = hex.trim();
    if hex.is_empty() || hex.len() % 2 != 0 {
        return Err(format!(
            "{hex:?} is not a whole number of hex bytes — write them in memory order, two \
             characters each"
        ));
    }
    let bytes = (0..hex.len() / 2)
        .map(|i| {
            u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
                .map_err(|e| format!("{hex:?} is not hexadecimal: {e}"))
        })
        .collect::<Result<Vec<u8>, String>>()?;
    Ok((address, bytes))
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    let request = HandlerRun {
        dump: cli.dump,
        start: cli.start,
        stop: cli.stop,
        max_instructions: cli.max_instructions,
        thread: cli.thread,
        register_inputs: cli.register_inputs,
        memory_inputs: cli.memory_inputs,
    };

    let result = run(&request)?;

    println!(
        "dump: {} captured range(s), {} bytes; protections {}",
        result.census.regions,
        result.census.bytes,
        if result.census.protections_are_synthetic {
            "GUESSED (no MemoryInfoListStream: every page was assumed read/write/execute)"
        } else {
            "read from the dump"
        }
    );
    println!(
        "thread {}: ran from {:#x} to {:#x}",
        result.thread_id, request.start, request.stop
    );
    println!(
        "trace: {} instruction(s), {} memory access(es), {} unattributed",
        result.trace.deltas.len(),
        result.trace.access_count(),
        result.trace.unattributed_accesses
    );
    println!("outcome: {}", result.outcome);

    if let Some(path) = &cli.out {
        let bytes = result
            .trace
            .to_bytes()
            .context("failed to serialize the trace")?;
        std::fs::write(path, &bytes)
            .with_context(|| format!("failed to write the trace to {path:?}"))?;
        println!("wrote {} bytes to {}", bytes.len(), path.display());
    }

    if !result.outcome.reached_stop() {
        // Printed above as well; repeated on stderr and turned into an exit
        // code because the serialized trace cannot say it and a script reading
        // only the file would take a prefix for the whole handler.
        eprintln!("this trace is not the whole handler: {}", result.outcome);
        std::process::exit(2);
    }

    Ok(())
}
