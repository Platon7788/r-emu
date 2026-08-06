//! Differential-fuzzing correctness oracle for remu64.
//!
//! # Why this exists
//!
//! remu64's regression tests are hand-written from the Intel SDM by the same
//! person who wrote the implementation. That is a single source of truth
//! checking itself, and it has already failed at least once in exactly the way
//! you would predict: a wrong ADC carry-out survived a full suite of passing
//! tests because the test author and the implementation author shared a
//! misreading (see `adc_carry_out_test.rs`).
//!
//! This harness removes the shared blind spot structurally rather than one
//! instruction at a time. It generates machine states, runs the *same* encoded
//! instruction on remu64 and on an independent reference, and compares
//! registers, flags and memory. No one has to have thought of the failing case
//! in advance.
//!
//! # The reference
//!
//! The host CPU — see `oracle.rs` for the mechanism and its limits. The
//! obvious alternative was Unicorn Engine, which remu64's own docs name as its
//! API model. It builds in this environment, but it is another software
//! emulator with its own flag-accuracy bugs, so as an authority on "what does
//! x86 actually do" it is strictly weaker than the silicon, and it would put
//! CMake and a C toolchain on the critical path of `cargo test`. The hardware
//! oracle needs neither.
//!
//! # Determinism and cost
//!
//! Seeded SplitMix64, no wall-clock input, so a failure reproduces exactly.
//! Each instruction draws from its own name-derived stream, so adding a case
//! never perturbs the values another case sees. Defaults are sized to stay
//! inside a normal `cargo test`; to fuzz harder:
//!
//! ```text
//! REMU64_DIFF_ITERS=200000 REMU64_DIFF_SEED=12345 cargo test -p remu64 --test differential
//! ```
//!
//! # Coverage
//!
//! Covered: the 64-bit-mode integer core — ADC/SBB/ADD/SUB/CMP/NEG/INC/DEC,
//! AND/OR/XOR/TEST/NOT, the shift and rotate family including RCL/RCR and
//! SHLD/SHRD, bit tests and scans, MUL/IMUL, and the flag-preserving moves —
//! at 8/16/32/64-bit operand sizes. See `cases.rs`.
//!
//! Not covered, and why:
//!
//! - **32-bit and 16-bit mode.** The oracle runs in this process, which is a
//!   64-bit process. Instructions valid only outside long mode — AAA, AAS,
//!   DAA, DAS, AAM, AAD, the legacy PUSHA/POPA/BOUND forms — cannot be reached
//!   at all, which is a real gap given that the AAA/AAS 16-bit-vs-8-bit
//!   adjustment bug fixed in `29c78cd` lives precisely there. Closing it means
//!   an out-of-process i686 helper, or wiring Unicorn in as a second `Oracle`
//!   backend for the 32-bit cases only.
//! - **Faulting instructions.** DIV/IDIV can raise #DE, which inside the JIT
//!   stub would kill the test process rather than produce a comparison.
//! - **SSE/AVX/x87.** The stub saves no vector or FPU state.
//! - **Memory operands beyond the scratch stack**, and RIP-relative
//!   addressing, which cannot name the same byte in both engines.
//! - **Instructions that read host state the emulator deliberately does not
//!   model** — RDTSC/RDTSCP, CPUID, RDRAND. These are not merely hard to
//!   compare, they are *wrong* to compare: since `cb5bfdd` remu64's TSC is a
//!   deterministic emulated counter precisely so that traces reproduce, while
//!   the host's is a free-running clock. The two are supposed to disagree, so
//!   an oracle case for them would report a divergence on every iteration and
//!   be silenced by whoever hit it next. Do not add one. If the TSC ever needs
//!   testing, it needs a state-machine test (does it advance monotonically by
//!   the documented step?), not a hardware comparison.
//!
//! None of the above can leak into the covered cases by accident: each
//! comparison executes exactly one instruction, the one `cases.rs` names, so
//! nothing nondeterministic runs "nearby" and perturbs a result.

// The oracle allocates its RWX stub page through VirtualAlloc and executes it
// in-process, so it is x86-64 Windows only. Elsewhere this target compiles to
// nothing rather than failing the build.
#![cfg(all(windows, target_arch = "x86_64"))]

mod cases;
mod oracle;
mod remu;
mod state;

use iced_x86::code_asm::{CodeAssembler, IcedError};
use iced_x86::{Decoder, DecoderOptions, Formatter, NasmFormatter};

use oracle::{NativeOracle, STACK_HI, STACK_LO};
use state::{ARITH_FLAGS, GPR_NAMES, Rng, X86State, gen_state};

const DEFAULT_ITERS: usize = 256;
const DEFAULT_SEED: u64 = 0x5EED_0000_C0FF_EE01;

// Individual flag bits, for per-case "which of these does the SDM actually
// define" masks.
pub const CF: u64 = 0x001;
pub const PF: u64 = 0x004;
pub const AF: u64 = 0x010;
pub const ZF: u64 = 0x040;
pub const SF: u64 = 0x080;
pub const OF: u64 = 0x800;

/// One instruction to fuzz.
pub struct Case {
    pub name: &'static str,
    pub insn: Vec<u8>,
    /// Flags the SDM defines for this instruction. Bits left out are
    /// architecturally undefined: hardware produces *some* value for them, but
    /// no emulator is wrong for producing a different one, so comparing them
    /// would generate noise instead of findings.
    pub flags: u64,
    /// Operand width, in bits, for the CL-count shift forms. The SDM leaves CF
    /// undefined once the masked count reaches the operand width, and the
    /// count is only known per-draw, so CF drops out of the comparison for
    /// exactly the draws that overshoot.
    pub cf_width: Option<u64>,
    /// Upper bound on the generated CL, for instructions whose *result* — not
    /// just its flags — the SDM leaves undefined past a certain count. Only
    /// SHLD/SHRD on 16-bit operands need this: their count is masked to 5 bits,
    /// which can exceed the 16-bit operand width.
    pub cl_limit: Option<u64>,
}

impl Case {
    pub fn new(name: &'static str, insn: Vec<u8>) -> Self {
        Self {
            name,
            insn,
            flags: ARITH_FLAGS,
            cf_width: None,
            cl_limit: None,
        }
    }

    /// Restrict the comparison to the flags this instruction actually defines.
    pub fn defined(mut self, flags: u64) -> Self {
        self.flags = flags;
        self
    }

    /// Mark this as a shift whose count comes from CL, over an operand of
    /// `width` bits.
    pub fn cl_shift(mut self, width: u64) -> Self {
        self.cf_width = Some(width);
        self
    }

    /// Keep the generated CL at or below `max`.
    pub fn cl_max(mut self, max: u64) -> Self {
        self.cl_limit = Some(max);
        self
    }

    /// Flags worth comparing for one particular input.
    fn flags_for(&self, input: &X86State) -> u64 {
        match self.cf_width {
            Some(width) => {
                let mask = if width == 64 { 0x3F } else { 0x1F };
                let count = input.gpr[1] & 0xFF & mask;
                if count >= width {
                    self.flags & !CF
                } else {
                    self.flags
                }
            }
            None => self.flags,
        }
    }
}

/// Assemble a single instruction at address 0. Non-RIP-relative only — see the
/// module header.
pub fn asm(f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
    let mut a = CodeAssembler::new(64).expect("assembler init");
    f(&mut a).expect("encode instruction under test");
    a.assemble(0).expect("assemble instruction under test")
}

fn disasm(bytes: &[u8]) -> String {
    let mut decoder = Decoder::with_ip(64, bytes, 0, DecoderOptions::NONE);
    let mut formatter = NasmFormatter::new();
    let mut out = String::new();
    formatter.format(&decoder.decode(), &mut out);
    out
}

/// Mix a case name into the base seed so each instruction gets an independent
/// stream and adding a case cannot shift another case's inputs.
fn seed_for(base: u64, name: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in name.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    base ^ h
}

/// Read a `0x`-or-decimal override, and *fail loudly* on a malformed one.
/// Silently falling back to the default would let `REMU64_DIFF_SEED=0xdeadbeef`
/// re-run the default seed while appearing to explore new inputs — a fuzz run
/// that lies about its coverage is worse than no fuzz run.
fn env_num(key: &str, default: u64) -> u64 {
    let Ok(raw) = std::env::var(key) else {
        return default;
    };
    let text = raw.trim();
    let parsed = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => text.parse::<u64>(),
    };
    parsed.unwrap_or_else(|e| panic!("{key}={raw:?} is not a valid number: {e}"))
}

pub struct Harness {
    oracle: NativeOracle,
    seed: u64,
    iters: usize,
    failures: Vec<String>,
    comparisons: usize,
}

impl Harness {
    pub fn new() -> Self {
        Self {
            oracle: NativeOracle::new(),
            seed: env_num("REMU64_DIFF_SEED", DEFAULT_SEED),
            iters: env_num("REMU64_DIFF_ITERS", DEFAULT_ITERS as u64) as usize,
            failures: Vec::new(),
            comparisons: 0,
        }
    }

    pub fn run_all(&mut self, cases: Vec<Case>) {
        for case in cases {
            self.run_case(&case);
        }
    }

    fn run_case(&mut self, case: &Case) {
        self.oracle
            .compile(&case.insn)
            .unwrap_or_else(|e| panic!("failed to JIT stub for {}: {e}", case.name));

        let data_base = self.oracle.data_base();
        let rsp = self.oracle.stack_pointer();
        let mut rng = Rng::new(seed_for(self.seed, case.name));
        let mut reported = false;

        for iter in 0..self.iters {
            let mut input = gen_state(&mut rng, rsp);
            if let Some(max) = case.cl_limit {
                let cl = (input.gpr[1] & 0xFF) % (max + 1);
                input.gpr[1] = (input.gpr[1] & !0xFF) | cl;
            }

            // Fresh, non-uniform stack bytes each iteration so a stray write
            // into the scratch stack shows up as a difference instead of
            // landing on a value that happened to already be there.
            let mut stack = vec![0u8; STACK_HI - STACK_LO];
            for chunk in stack.chunks_mut(8) {
                chunk.copy_from_slice(&rng.next_u64().to_le_bytes()[..chunk.len()]);
            }

            let (native, native_stack) = self.oracle.run(&input, &stack);
            let (emulated, emulated_stack) = match remu::run(&case.insn, &input, data_base, &stack)
            {
                Ok(result) => result,
                Err(e) => {
                    if !reported {
                        reported = true;
                        self.failures.push(format!(
                            "{} ({}): remu64 refused to execute at iter {iter}: {e:?}\n{}",
                            case.name,
                            disasm(&case.insn),
                            describe_input(&input)
                        ));
                    }
                    continue;
                }
            };
            self.comparisons += 1;

            let diff = compare(
                case.flags_for(&input),
                &native,
                &emulated,
                &native_stack,
                &emulated_stack,
            );
            // One report per instruction: the first counterexample is the one
            // worth debugging, and the rest are almost always the same bug.
            if let Some(diff) = diff
                && !reported
            {
                reported = true;
                self.failures.push(format!(
                    "{} ({}) diverged at iter {iter} [seed {:#x}]\n{}{}",
                    case.name,
                    disasm(&case.insn),
                    self.seed,
                    describe_input(&input),
                    diff
                ));
            }
        }
    }

    pub fn finish(self) {
        if !self.failures.is_empty() {
            panic!(
                "\n{} instruction(s) diverged from the hardware over {} comparisons:\n\n{}\n",
                self.failures.len(),
                self.comparisons,
                self.failures.join("\n")
            );
        }
        assert!(self.comparisons > 0, "harness ran no comparisons");
    }
}

fn describe_input(input: &X86State) -> String {
    let mut s = String::from("  in : flags=");
    s.push_str(&input.flag_names());
    for (i, name) in GPR_NAMES.iter().enumerate() {
        if i == state::RSP_INDEX {
            continue;
        }
        s.push_str(&format!(" {name}={:#x}", input.gpr[i]));
    }
    s.push('\n');
    s
}

fn compare(
    defined: u64,
    native: &X86State,
    emulated: &X86State,
    native_stack: &[u8],
    emulated_stack: &[u8],
) -> Option<String> {
    let mut lines = Vec::new();

    for i in 0..16 {
        if native.gpr[i] != emulated.gpr[i] {
            lines.push(format!(
                "  {:>3}: hardware={:#018x}  remu64={:#018x}",
                GPR_NAMES[i], native.gpr[i], emulated.gpr[i]
            ));
        }
    }

    let native_flags = native.rflags & defined;
    let emulated_flags = emulated.rflags & defined;
    if native_flags != emulated_flags {
        let n = X86State {
            rflags: native_flags,
            ..X86State::zeroed()
        };
        let e = X86State {
            rflags: emulated_flags,
            ..X86State::zeroed()
        };
        lines.push(format!(
            "  flags: hardware={}  remu64={}  (comparing {})",
            n.flag_names(),
            e.flag_names(),
            X86State {
                rflags: defined,
                ..X86State::zeroed()
            }
            .flag_names()
        ));
    }

    // Whatever the instruction wrote to the scratch stack must match byte for
    // byte. For the current batch nothing writes memory, so this asserts that
    // neither engine scribbles where it should not.
    if let Some(offset) = (0..native_stack.len()).find(|&i| native_stack[i] != emulated_stack[i]) {
        lines.push(format!(
            "  stack+{:#x}: hardware={:#04x}  remu64={:#04x}",
            STACK_LO + offset,
            native_stack[offset],
            emulated_stack[offset]
        ));
    }

    if lines.is_empty() {
        None
    } else {
        Some(lines.join("\n") + "\n")
    }
}

/// The stub is intricate enough that it needs its own test: if the
/// save/load/capture scaffolding were wrong, every comparison below it would
/// be meaningless. NOP touches nothing, so the state must survive it exactly.
#[test]
fn oracle_stub_round_trips_state_through_a_nop() {
    let mut oracle = NativeOracle::new();
    oracle.compile(&[0x90]).unwrap();

    let rsp = oracle.stack_pointer();
    let mut rng = Rng::new(0xA5A5_1234);
    let stack = vec![0u8; STACK_HI - STACK_LO];

    for _ in 0..64 {
        let input = gen_state(&mut rng, rsp);
        let (out, _) = oracle.run(&input, &stack);
        for i in 0..16 {
            assert_eq!(
                out.gpr[i], input.gpr[i],
                "nop must not change {}",
                GPR_NAMES[i]
            );
        }
        assert_eq!(
            out.rflags & ARITH_FLAGS,
            input.rflags & ARITH_FLAGS,
            "nop must not change flags"
        );
    }
}

/// And the other half of the scaffolding: the stub must actually *observe* a
/// result, not silently hand back the input. `stc` sets CF and nothing else.
#[test]
fn oracle_stub_observes_an_effect() {
    let mut oracle = NativeOracle::new();
    oracle.compile(&[0xF9]).unwrap(); // stc

    let mut input = X86State::zeroed();
    input.gpr[state::RSP_INDEX] = oracle.stack_pointer();
    let (out, _) = oracle.run(&input, &vec![0u8; STACK_HI - STACK_LO]);

    assert_eq!(
        out.rflags & CF,
        CF,
        "stc must set CF on the hardware oracle"
    );
}
