//! Sampling the encoding space, because every other instrument here starts
//! from a list.
//!
//! # The gap
//!
//! `isa_surface.expected` enumerates the encodings. The rosters enumerate the
//! cases. `census.rs` counts rows *in that enumeration* and says which of them
//! an oracle case stands behind. Every one of those asks a question **about the
//! list**, and this project's first rule is that a list is never the authority.
//!
//! There is one method that does not begin with one. Generate bytes, decode
//! them, execute them on the host and in remu64 from one input state, and
//! compare. It reaches encodings nobody wrote a case for, *including encodings
//! `isa_surface.expected` does not claim*, because nothing about it consults
//! either file.
//!
//! It is also the strongest available strengthening of the decode argument, and
//! it is worth saying exactly what it adds. The oracle already catches an
//! `iced-x86` decode error on every **covered** encoding, because both engines
//! are handed the same bytes and the host decodes with real silicon. What it
//! cannot catch is a wrong decode of bytes **no case ever produces**. That is
//! what sampling closes, and it closes it without importing a second
//! disassembler's opinion about what those bytes mean — the host's opinion is
//! its own execution.
//!
//! # The rule this file must not break
//!
//! **remu64's answer is never derived from the host's.** Not to normalise a
//! divergence, not to decide an undefined flag, not to pick which bits to
//! compare. Everything below either shapes the *input* — which is handed to
//! both engines identically — or narrows the comparison on a ground that is
//! stated up front and is the same whichever way the two answers came out. A
//! sampler that adjusted the engine to match what it had just measured would
//! make the engine agree by construction, which is the one failure this whole
//! method exists to prevent.
//!
//! And: **this file reports divergences, it does not fix them.** The instrument
//! and the fixes it motivates are deliberately not written by the same pass.
//!
//! # What is reused rather than rebuilt
//!
//! * **The fault net.** `veh.rs`, armed by [`NativeOracle::run`] around every
//!   stub call. A sampler faults constantly and would otherwise be a sequence
//!   of process deaths. `alignment_rule.rs` has its own copy of the same
//!   mechanism for its own population; this file uses the oracle's, because it
//!   needs the whole save/load/execute/capture stub and not just "did it
//!   fault".
//! * **`gen_state`** (`state.rs`), so a sampled input is drawn from the same
//!   structured distribution every roster draws from, and `remu::run`, so
//!   remu64 is driven exactly as every case drives it.
//! * **The census exemptions** (`census::exemptions`). Many encodings are
//!   deliberately not compared and the reasons are strong: `XGETBV` compares
//!   two invented constants, `BSWAP r16` is architecturally undefined,
//!   `SLDT`/`SMSW` agree today only by coincidence, far transfers take the test
//!   process down, `RDTSC` and `CPUID` answer for different machines. A sampler
//!   that rediscovered those as "divergences" would be noise, so it consults
//!   the existing predicates rather than growing a second list of them.
//!
//! # The four things that bite, in the order they bit
//!
//! 1. **Most random bytes are not instructions, and most that are will fault.**
//!    [`the_encoding_space_is_sampled`] prints a yield table for exactly that
//!    reason: a sampler whose yield is one per cent is measuring almost nothing
//!    and has to say so rather than report a large denominator. Two byte
//!    streams are drawn side by side — uniform bytes and a prefix-shaped
//!    stream — and their yields are reported separately, because the uniform
//!    number is the honest measurement of the byte space and the structured one
//!    is the honest measurement of what this instrument can actually compare.
//! 2. **Privileged and process-ending encodings must never execute.**
//!    [`REFUSALS`] filters them *before* either engine is asked, from what iced
//!    says the instruction is, and every refusal carries the reason it exists.
//!    The report lists them by count.
//! 3. **Determinism.** `REMU64_DIFF_SEED`, like everything else here, so a
//!    divergence in the report reproduces from the report alone.
//! 4. **Non-termination.** A `REP` prefix with a drawn `RCX` is billions of
//!    iterations; it is refused. remu64's own `MAX_STEPS` backstop and the
//!    stop-address check cover the rest.
//!
//! # What the comparison narrows, and on what ground
//!
//! Three narrowings, all decided before a run and none of them from the host's
//! answer:
//!
//! * **Architecturally undefined flags.** A per-case `Case::defined` mask is
//!   what the rosters use, and a sampler has no case. `Instruction::
//!   rflags_undefined()` is iced's SDM-derived table of which flags an encoding
//!   leaves undefined, and the comparison drops exactly those. It is the same
//!   crate the engine decodes with rather than a second opinion about
//!   semantics, and its hazard is stated plainly: a wrong entry in that table
//!   hides a divergence here. It cannot *manufacture* one.
//! * **MXCSR.** Not compared at all. `mxcsr_sticky.rs` is the per-family
//!   authority on which families remu64 models the sticky exception bits for,
//!   and a sampler has no family; comparing them would flood the report with
//!   the known-unmodelled families that file already records.
//! * **x87 and MMX state.** Not transferred by this oracle, so an encoding that
//!   writes only those would be "compared" on registers it does not touch and
//!   counted as an agreement it did not earn. Both are refused.
//!
//! # What a sample costs, and what a default run measures
//!
//! One `CodeAssembler` pass over the ~900-byte stub, one host call, one fresh
//! `Engine` with two mapped pages, one emulated instruction: **~55 microseconds**
//! on the host this was written on, so the default 24,000 draws are about 1.4
//! seconds and sit inside `cargo test` rather than beside it.
//! `REMU64_FUZZ_SAMPLES` raises the budget; at 1,000,000 a run is about a
//! minute, which is the shape to use when asking whether a class is still live.
//!
//! A default run: **87.7 %** of uniform draws decode and **58.3 %** reach a
//! two-sided comparison; the shaped stream decodes 43.5 % and compares 19.9 %,
//! which is the price of reaching the VEX and three-byte maps at all. 334
//! distinct mnemonics are compared; at 2,000,000 draws, 662. Both are
//! measurements of this tree rather than interpolations -- the 1,000,000-draw
//! figure this line used to carry (~645) was taken before task 108 and is not
//! restated here, because nobody has re-run that budget since.
//!
//! Those four figures moved when task 108 closed the address-size defect below:
//! 58.2/19.3/326 became 58.3/19.9/334 because the sixty-six draws a default run
//! spent on that class stopped being refusals and became comparisons. It is a
//! small rise and it is the *reason* it rose that is worth the sentence.
//!
//! # What the first runs found
//!
//! Four of them were about **this file**, and each is now a refusal with the
//! measurement in its reason: a RIP-relative `LEA` (which has no memory access
//! for the aimer to see), a `BTS` whose register bit offset addressed a page
//! outside the window, `SAL` being a mnemonic of its own so the count-dependent
//! CF rule missed it, and — the one that mattered — a sampled `LFS` that
//! *permanently changed this process's FS selector*, after which every
//! subsequent `PUSH FS` reported a divergence against a selector read before
//! the change.
//!
//! Three were about the engine, and all three went into [`KNOWN_FINDINGS`] with
//! the place each is already argued. Across **5,000,000 draws over five seeds**,
//! nothing else: no state divergence, no panic, no encoding the host refused and
//! remu64 ran, outside those three.
//!
//! **Two remain.** Task 108 fixed the third — the address-size override — and
//! deleted its entry, which is what closing a class looks like here. The
//! sampler is how the fix was proved: the sixty-six refusals a default run used
//! to produce became sixty-six agreements against the processor, and the
//! `reached_by` ratchet below went red on the commit before the entry was
//! removed, which is the order those two steps have to happen in.

use std::collections::BTreeMap;
use std::panic::AssertUnwindSafe;

use iced_x86::{
    Code, CodeSize, Decoder, DecoderError, DecoderOptions, FlowControl, Instruction,
    InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register as IcedReg, RflagsBits,
    UsedMemory, UsedRegister,
};

use crate::oracle::{NativeOracle, STACK_HI, STACK_LO};
use crate::remu;
use crate::state::{ARITH_FLAGS, DF, GPR_NAMES, LaneKind, Rng, X86State, gen_state};

// ---------------------------------------------------------------------------
// Budget and seed
// ---------------------------------------------------------------------------

/// How many samples a default run draws, split evenly between the two streams.
///
/// Sized from the measured per-sample cost printed by the test itself, to keep
/// this file inside a normal `cargo test` rather than beside it. Raise it with
/// `REMU64_FUZZ_SAMPLES`; the floors below are floors on what a *default* run
/// must still reach.
const DEFAULT_SAMPLES: usize = 24_000;

/// The override. Deliberately not `REMU64_DIFF_ITERS`: that number is pinned by
/// eleven reach tallies on `Harness` and lowering it is not free, whereas this
/// one is a budget and nothing else reads it.
const SAMPLES_ENV: &str = "REMU64_FUZZ_SAMPLES";

/// Bytes drawn per sample. Fifteen is the longest legal x86 instruction, so
/// sixteen means the decoder is never short of input and a `NoMoreBytes` is a
/// statement about the bytes rather than about the buffer.
const DRAW_LEN: usize = 16;

// ---------------------------------------------------------------------------
// The shared window a memory operand is aimed into
// ---------------------------------------------------------------------------

/// Where an aimed memory operand is pointed, as offsets into the data page both
/// engines share. Four slots, because the widest instruction with more than one
/// memory access this file admits is a string move with two.
///
/// All four are 128-byte aligned. That is a scope decision and not an accident:
/// an aligned-move `#GP` is `alignment_rule.rs`'s question, asked there over
/// the whole 1,026-encoding population at five displacements, and re-asking it
/// from a fuzzer would trade that file's completeness for noise.
const AIM_SLOTS: [u64; 4] = [0x800, 0x880, 0x900, 0x980];

/// The window every memory access a sample makes has to land inside, as offsets
/// into the data page.
///
/// It is the compared scratch-stack window (`STACK_LO..STACK_HI`) pulled in by
/// 32 bytes at each end, so a push below `RSP` and a 64-byte access at the last
/// aim slot both stay inside. **The check is what makes the comparison mean
/// anything**: remu64 maps exactly one page here and the host has the whole
/// process, so an access outside the window would be a disagreement about what
/// is mapped rather than about what the instruction does.
const SAFE_LO: u64 = STACK_LO as u64 + 0x20;
const SAFE_HI: u64 = STACK_HI as u64 - 0x20;

/// The widest single memory access a sample may make. Anything above it cannot
/// be fitted into the window above, and everything above it in practice is the
/// state-save family, which is refused by name as well.
const MAX_ACCESS: u64 = 64;

/// `RSP`'s slot in [`X86State::gpr`], which `gen_state` pins to the oracle's
/// scratch stack and this file must not move.
const RSP_SLOT: usize = 4;

// ---------------------------------------------------------------------------
// The filter
// ---------------------------------------------------------------------------

/// One class of encoding this file refuses to execute, and why.
///
/// The shape is `census::Exemption`'s on purpose: a refusal with no recorded
/// reason is an allowlist, and an allowlist beside a generated artefact is this
/// tree's most-repeated defect. The report prints every label with its count,
/// so a filter that quietly swallowed the population would be visible as a
/// count rather than invisible as a smaller denominator.
struct Refusal {
    label: &'static str,
    reason: &'static str,
    /// The instruction, and iced's list of every register it touches with the
    /// access it makes. The second argument is there for exactly one rule --
    /// "writes a segment register" -- and it is a slice rather than a name
    /// because the fifth spelling of that load is what got past a list.
    applies: fn(&Instruction, &[UsedRegister]) -> bool,
}

/// Every class refused before execution.
///
/// The census exemptions are consulted *first* and separately (see
/// [`census_exemption`]), so nothing here repeats `CPUID`, `RDTSC`, `SGDT`,
/// `SLDT`, `SMSW`, `XGETBV`, the MMX operand family, the segment-register
/// loads, the far transfers, `BSWAP r16`, `INT3`/`INT`/`SYSCALL` or `INTO`.
/// What is here is what a *sampler* needs and a census does not: the encodings
/// that would end the process, run forever, or be compared on state this oracle
/// does not carry.
static REFUSALS: &[Refusal] = &[
    Refusal {
        label: "control flow leaves the instruction",
        reason: "remu64 is stopped at the byte after the blob and the host's stub \
                 simply continues into its capture, so the two only ever mean the \
                 same thing for an instruction whose successor is the next one. A \
                 branch, a call, a return, an interrupt or a `UD` leaves the stub's \
                 own control flow, and for the host that means leaving the armed \
                 window the fault net is scoped to.",
        applies: |inst, _| inst.flow_control() != FlowControl::Next,
    },
    Refusal {
        label: "privileged or IOPL-gated",
        reason: "iced's own classification: every CPL=0 instruction plus IN, INS, \
                 OUT, OUTS, CLI and STI. HLT stops the processor, MOV CR/DR and the \
                 descriptor-table loads rewrite the machine this test process is \
                 running on, and the port instructions address real hardware. All \
                 of them raise #GP from user mode in practice, but the point of \
                 refusing them is the case where one does not.",
        applies: |inst, _| inst.is_privileged(),
    },
    Refusal {
        label: "a repeat with a drawn count",
        reason: "REP/REPE/REPNE with a drawn RCX is up to 2^64 iterations of a \
                 memory operation, on both sides. Bounding it by constraining RCX \
                 would be a different instrument -- `strings.rs` is that instrument \
                 and it bounds the count on purpose -- so a sample carrying a \
                 repeat prefix is refused rather than shaped.",
        applies: |inst, _| {
            inst.has_rep_prefix() || inst.has_repe_prefix() || inst.has_repne_prefix()
        },
    },
    Refusal {
        label: "saves or restores a register region",
        reason: "FXSAVE, XSAVE, XRSTOR and their relatives address 512 bytes or \
                 more, which does not fit the aimed window, and XRSTOR loads \
                 whatever the drawn page holds into the x87 control word and MXCSR \
                 -- an unmasked exception left behind there fires inside a later, \
                 unrelated sample and is reported as that sample's answer. \
                 `xsave.rs` compares this family deliberately, with a region it \
                 controls.",
        applies: |inst, _| inst.is_save_restore_instruction(),
    },
    Refusal {
        label: "x87",
        reason: "this oracle transfers no x87 register state: the stub issues \
                 FNINIT so both engines start from the same empty FPU, and nothing \
                 reads the FPU back. A sampled x87 encoding would therefore be \
                 compared on the registers it does not write and counted as an \
                 agreement it did not earn, which is worse than not sampling it. \
                 `x87.rs` compares the family through sequences that spill to \
                 memory, which is the way round that works.",
        applies: |inst, _| is_x87(inst),
    },
    Refusal {
        label: "an MM register",
        reason: "MMX's eight registers are the x87 registers' significands, and this oracle transfers no x87 state: the stub's FNINIT empties the tags but leaves the host's register contents, so a sampled MMX instruction reads whatever this process left in MM0-MM7 on the host and zero in remu64, and the MM result it writes is never read back. Measured: the first sample run after MMX computed reported 17 such divergences, every one an input the two sides did not share. `mmx.rs` compares the family with the MM registers built from XMM first and the x87 state read back through FNSTENV.",
        applies: |inst, _| {
            (0..inst.op_count())
                .any(|i| inst.op_kind(i) == OpKind::Register && inst.op_register(i).is_mm())
        },
    },
    Refusal {
        label: "nondeterministic result",
        reason: "RDRAND, RDSEED and RDPID answer from a hardware entropy source or \
                 from which processor the thread happens to be on. There is no \
                 input that makes the two engines agree, which is the RDTSC \
                 argument one instruction class along.",
        applies: |inst, _| {
            matches!(
                inst.mnemonic(),
                Mnemonic::Rdrand | Mnemonic::Rdseed | Mnemonic::Rdpid
            )
        },
    },
    Refusal {
        label: "rewrites this thread's own machine state",
        reason: "WRFSBASE and WRGSBASE move the base of the segment that holds this \
                 thread's TEB, which is what the stub's own return path is compiled \
                 against; CLZERO, MOVDIR64B and the ENQCMD pair write or enqueue a \
                 64-byte line from an implicit pointer; the MONITOR/MWAIT, UMONITOR/ \
                 UMWAIT and TPAUSE family blocks until a deadline drawn from a \
                 register. None of them is privileged, so `is_privileged` does not \
                 catch them, and each would end or stall the run rather than \
                 produce an answer.",
        applies: |inst, _| {
            matches!(
                inst.mnemonic(),
                Mnemonic::Wrfsbase
                    | Mnemonic::Wrgsbase
                    | Mnemonic::Rdfsbase
                    | Mnemonic::Rdgsbase
                    | Mnemonic::Clzero
                    | Mnemonic::Movdir64b
                    | Mnemonic::Enqcmd
                    | Mnemonic::Enqcmds
                    | Mnemonic::Monitor
                    | Mnemonic::Mwait
                    | Mnemonic::Monitorx
                    | Mnemonic::Mwaitx
                    | Mnemonic::Umonitor
                    | Mnemonic::Umwait
                    | Mnemonic::Tpause
            )
        },
    },
    Refusal {
        label: "shadow-stack",
        reason: "the CET instructions read and write a shadow stack this process \
                 may or may not have, and WRSS writes *through* it. Whether they \
                 are a #UD or an effect depends on a control register no test here \
                 sets, which makes them the SLDT/SMSW case -- an answer that is a \
                 coincidence of the host's configuration -- with a write attached.",
        applies: |inst, _| {
            matches!(
                inst.mnemonic(),
                Mnemonic::Wrssd
                    | Mnemonic::Wrssq
                    | Mnemonic::Wrussd
                    | Mnemonic::Wrussq
                    | Mnemonic::Incsspd
                    | Mnemonic::Incsspq
                    | Mnemonic::Rdsspd
                    | Mnemonic::Rdsspq
                    | Mnemonic::Rstorssp
                    | Mnemonic::Saveprevssp
                    | Mnemonic::Setssbsy
                    | Mnemonic::Clrssbsy
            )
        },
    },
    Refusal {
        label: "loads RFLAGS from drawn memory",
        reason: "POPF pops whatever the drawn stack window holds into RFLAGS, TF \
                 and NT included. A set TF single-steps the *rest of the host's \
                 stub*, which raises an exception the fault net then reports as \
                 this sample's answer; remu64 has no trap machinery at all, so the \
                 two would differ about the harness rather than about POPF. \
                 `cases.rs` compares the flag transfer with a value it controls.",
        applies: |inst, _| {
            matches!(
                inst.mnemonic(),
                Mnemonic::Popfq | Mnemonic::Popfd | Mnemonic::Popf
            )
        },
    },
    Refusal {
        label: "moves the stack pointer further than the window",
        reason: "ENTER builds a frame of a drawn size below RSP. The host has 64 \
                 KiB of committed dispatch headroom under the shared page (see \
                 `oracle::DISPATCH_HEADROOM`) and remu64 maps one page, so a frame \
                 that leaves the window is a disagreement about what is mapped \
                 rather than about the instruction. Anything moving RSP by more \
                 than the window's own margin is refused for the same reason.",
        applies: |inst, _| inst.stack_pointer_increment().unsigned_abs() as u64 > MAX_ACCESS,
    },
    Refusal {
        label: "writes a segment register",
        reason: "LFS, LGS, LSS, LDS and LES load a selector out of drawn memory, \
                 and a load the descriptor tables happen to *accept* is not \
                 confined to the sample: it changes the segment for the rest of \
                 the process. Measured, and this is how the rule came to exist. \
                 A sampled LFS left this process's FS at 0x52 instead of 0x53 -- \
                 the same descriptor at a different RPL, which CPL 3 is allowed \
                 to load -- and from that draw on, every PUSH FS the sampler \
                 reached reported a divergence against the selector \
                 `oracle::host_selectors` had read before the change. The \
                 census's segment-load exemption covers `MOV Sreg, r/m` and \
                 `POP Sreg`, which are the first two spellings of this load; \
                 these five are the third and no list had them, so the rule asks \
                 iced's register-access metadata instead of a name and a sixth \
                 spelling is covered too. GS would not have been survivable: it \
                 holds this thread's TEB.",
        applies: |_, regs| {
            regs.iter().any(|r| {
                r.register().is_segment_register()
                    && matches!(
                        r.access(),
                        OpAccess::Write
                            | OpAccess::CondWrite
                            | OpAccess::ReadWrite
                            | OpAccess::ReadCondWrite
                    )
            })
        },
    },
    Refusal {
        label: "a RIP-relative operand",
        reason: "the instruction is executed at a different address in each engine, so a RIP-relative displacement does not name the same byte -- `oracle.rs`'s standing exclusion, applied here to the whole instruction rather than to each access. It has to be the whole instruction: LEA computes an address without accessing memory, so it has no access to check, and a RIP-relative LEA was the first thing this sampler reported about itself.",
        applies: |inst, _| inst.is_ip_rel_memory_operand(),
    },
    Refusal {
        label: "an approximation with no bit-exact answer",
        reason: "RCPPS, RCPSS, RSQRTPS and RSQRTSS, and their VEX forms, are defined by the SDM only to a relative error bound of less than 1.5 * 2^-12 -- the manual says the exact result is implementation-dependent and may differ between implementations and between processor generations. A bit-exact comparison of them measures which silicon this is, not whether remu64 is right. `floats.rs` compares the family against the bound through `Case::approx`, which is where a per-instruction tolerance can be argued; a sampler has no per-instruction anything.",
        applies: |inst, _| {
            matches!(
                inst.mnemonic(),
                Mnemonic::Rcpps
                    | Mnemonic::Rcpss
                    | Mnemonic::Rsqrtps
                    | Mnemonic::Rsqrtss
                    | Mnemonic::Vrcpps
                    | Mnemonic::Vrcpss
                    | Mnemonic::Vrsqrtps
                    | Mnemonic::Vrsqrtss
            )
        },
    },
    Refusal {
        label: "a bit string addressed by a register offset",
        reason: "BT, BTS, BTR and BTC with a memory bit base and a *register* \
                 bit offset do not access the byte the effective address names. \
                 The SDM makes the offset a signed value that selects a word \
                 anywhere in memory -- the access is at `base + (offset DIV 32) \
                 * 4` -- so a drawn offset of 0x8000 reads a page past the \
                 aimed window, which the host has committed and remu64 does not \
                 map. That is a disagreement about what is mapped rather than \
                 about the instruction, and it is the one the sampler found \
                 about itself on its second run. The immediate-offset forms are \
                 bounded by the operand width and are not refused; \
                 `bt_family_memory_test.rs` covers the register forms with a \
                 region it controls.",
        applies: |inst, _| {
            matches!(
                inst.mnemonic(),
                Mnemonic::Bt | Mnemonic::Bts | Mnemonic::Btr | Mnemonic::Btc
            ) && inst.op0_kind() == OpKind::Memory
                && inst.op1_kind() == OpKind::Register
        },
    },
    Refusal {
        label: "an implicit operand the aimer cannot express",
        reason: "XLAT reads DS:[RBX+AL], an address built from two registers of \
                 different widths with no displacement slot, which the aimer below \
                 has no way to point at the shared window. `xlat_test.rs` covers \
                 it hand-written.",
        applies: |inst, _| inst.mnemonic() == Mnemonic::Xlatb,
    },
];

/// Whether this encoding is x87, by its opcode rather than by a list of eighty
/// mnemonics.
///
/// The one-byte opcodes `D8`-`DF` are the ESC range and in 64-bit mode every
/// one of them is x87; `9B` is `WAIT`/`FWAIT`, which is x87's serialising
/// partner and shares its state. Nothing else in the 64-bit map is.
fn is_x87(inst: &Instruction) -> bool {
    let op = inst.code().op_code();
    match op.op_code_len() {
        // `D8 /0` and the rest of the ModRM-dispatched forms.
        1 => matches!(op.op_code(), 0xD8..=0xDF | 0x9B),
        // `D9 C0` and the rest of the forms whose second byte is part of the
        // opcode rather than a ModRM byte -- `FLD ST(i)` among them, which is
        // how this arm came to exist.
        2 => matches!(op.op_code() >> 8, 0xD8..=0xDF),
        _ => false,
    }
}

/// The census exemption covering this `Code`, if there is one.
///
/// Reused rather than restated: `census::exemptions` collects the entries from
/// the module that owns each fact, every one of them carries the sentence that
/// argues it, and `census.rs` already holds them down with three ratchets — no
/// exemption may be dead, no two may overlap, and the total is capped. A second
/// list here would be a second thing to keep true.
fn census_exemption(code: Code) -> Option<&'static str> {
    crate::census::exemptions()
        .into_iter()
        .find(|e| (e.covers)(code))
        .map(|e| e.label)
}

// ---------------------------------------------------------------------------
// Aiming a drawn memory operand at the shared window
// ---------------------------------------------------------------------------

/// `reg`'s slot in [`X86State::gpr`], or `None` if it is not a general-purpose
/// register at all.
fn gpr_slot(reg: IcedReg) -> Option<usize> {
    let full = reg.full_register();
    full.is_gpr64()
        .then(|| full.number() - IcedReg::RAX.number())
}

/// The address one access computes from one state, exactly as the hardware
/// would.
fn effective_address(state: &X86State, um: &UsedMemory) -> u64 {
    let mut ea = um.displacement();
    if let Some(i) = gpr_slot(um.base()) {
        ea = ea.wrapping_add(state.gpr[i]);
    }
    if let Some(i) = gpr_slot(um.index()) {
        ea = ea.wrapping_add(state.gpr[i].wrapping_mul(um.scale() as u64));
    }
    match um.address_size() {
        CodeSize::Code32 => ea & 0xFFFF_FFFF,
        CodeSize::Code16 => ea & 0xFFFF,
        _ => ea,
    }
}

/// Point every memory access this instruction makes at the shared window, by
/// rewriting the *input state* — which is then handed to both engines
/// identically, so nothing here can make one agree with the other.
///
/// Returns the label of a refusal when the operand cannot be aimed. Those
/// labels are counted in the report beside the pre-execution ones, because an
/// operand shape this file cannot point at the window is exactly as much of a
/// hole in the sample as an encoding it declines to run.
fn aim(mems: &[UsedMemory], state: &mut X86State, data_base: u64) -> Result<(), &'static str> {
    let mut assigned: BTreeMap<usize, ()> = BTreeMap::new();
    let mut next_slot = 0usize;

    for um in mems {
        if matches!(um.segment(), IcedReg::FS | IcedReg::GS) {
            // remu64 keeps every segment base at zero and this thread's FS and
            // GS bases are real addresses, so the two engines would not be
            // naming the same byte. The oracle excludes segment *bases* for the
            // same reason it seeds the selectors: see `remu::run`.
            return Err("an FS- or GS-relative operand");
        }
        if matches!(um.base(), IcedReg::RIP | IcedReg::EIP) {
            // The instruction sits at a different address in each engine, so a
            // RIP-relative displacement does not name the same byte. This is
            // `oracle.rs`'s standing exclusion, not a new one.
            return Err("a RIP-relative operand");
        }
        if um.index().is_vector_register() {
            return Err("a VSIB index (a gather or a scatter)");
        }

        let base = gpr_slot(um.base());
        if let Some(i) = gpr_slot(um.index()) {
            if Some(i) == base {
                return Err("one register used as both base and index");
            }
            if i == RSP_SLOT {
                return Err("the stack pointer used as an index");
            }
            state.gpr[i] = 0;
        }

        let Some(b) = base else {
            // `[disp32]`, a `moffs`, or `[index*scale + disp]`: no base register
            // to put the window's address into.
            return Err("no base register to aim");
        };
        if b == RSP_SLOT {
            // The implicit stack access. `gen_state` already pinned RSP to the
            // window and moving it would break every push and pop; the range
            // check below decides whether this particular access fits.
            continue;
        }
        if assigned.insert(b, ()).is_some() {
            // A second access through a base already aimed. Its displacement
            // may differ, so the range check below is what says whether it
            // landed anywhere usable.
            continue;
        }

        let target = data_base + AIM_SLOTS[next_slot.min(AIM_SLOTS.len() - 1)];
        next_slot += 1;
        let want = target.wrapping_sub(um.displacement());
        state.gpr[b] = match um.address_size() {
            CodeSize::Code32 => want & 0xFFFF_FFFF,
            CodeSize::Code16 => return Err("a 16-bit address size"),
            _ => want,
        };
    }

    // Aiming is a best effort; this is the check. Every access, including the
    // ones through RSP and the ones sharing an already-aimed base, has to land
    // wholly inside the window both engines map and compare.
    for um in mems {
        let size = (um.memory_size().size() as u64).max(1);
        if size > MAX_ACCESS {
            return Err("a memory access wider than the window");
        }
        let ea = effective_address(state, um);
        if ea < data_base + SAFE_LO || ea + size > data_base + SAFE_HI {
            return Err("an access that could not be aimed into the window");
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The comparison
// ---------------------------------------------------------------------------

/// iced's undefined-flag mask, translated into RFLAGS bit positions.
///
/// The translation is a table and not a computation because the two numbering
/// schemes are unrelated: `RflagsBits::CF` is `0x10` and `RFLAGS.CF` is `0x1`.
fn undefined_rflags(inst: &Instruction) -> u64 {
    let undef = inst.rflags_undefined();
    let mut mask = 0u64;
    for (iced_bit, rflag) in [
        (RflagsBits::CF, 0x001u64),
        (RflagsBits::PF, 0x004),
        (RflagsBits::AF, 0x010),
        (RflagsBits::ZF, 0x040),
        (RflagsBits::SF, 0x080),
        (RflagsBits::DF, 0x400),
        (RflagsBits::OF, 0x800),
    ] {
        if undef & iced_bit != 0 {
            mask |= rflag;
        }
    }
    mask
}

/// The shift and rotate family, whose undefined flags depend on the **count**
/// and not only on the encoding.
///
/// `Instruction::rflags_undefined` is a property of the `Code`, so it cannot
/// express "CF is undefined when the count reaches the operand width". The
/// rosters express it per draw in `Case::flags_for`, out of `Case::cl_shift`
/// and `Case::of_by_count`, and this is the same rule read off the same two
/// SDM sentences rather than a second opinion:
///
/// * SHL/SHR/SAR: *"the CF flag contains the value of the last bit shifted out
///   of the destination operand; it is undefined for SHL and SHR instructions
///   where the count is greater than or equal to the size in bits of the
///   destination operand."*
/// * ROL/ROR/RCL/RCR: *"the OF flag is defined only for the 1-bit rotates; it
///   is undefined in all other cases"*, and the same sentence for the shifts.
///
/// The count is taken from the **input**, which both engines were handed, so
/// nothing here is derived from either answer. The masking convention —
/// `& 0x1F`, or `& 0x3F` at 64 bits, with no further `mod 9` for the narrow
/// `RCL`/`RCR` forms — is `Case::flags_for`'s, deliberately, so the sampler
/// and the rosters cannot drift into disagreeing about which draws compare OF.
fn count_dependent_undefined(inst: &Instruction, state: &X86State) -> u64 {
    const CF: u64 = 0x001;
    const OF: u64 = 0x800;
    // `SAL` is `SHL`'s undocumented `/6` alias and iced gives it a mnemonic of
    // its own, so leaving it out here silently un-narrowed CF for exactly the
    // encodings a sampler reaches and a hand-written roster never spells. That
    // is what the first deep run reported.
    let shift = matches!(
        inst.mnemonic(),
        Mnemonic::Shl
            | Mnemonic::Sal
            | Mnemonic::Shr
            | Mnemonic::Sar
            | Mnemonic::Shld
            | Mnemonic::Shrd
    );
    let rotate = matches!(
        inst.mnemonic(),
        Mnemonic::Rol | Mnemonic::Ror | Mnemonic::Rcl | Mnemonic::Rcr
    );
    if !shift && !rotate {
        return 0;
    }
    let (Some(width), Some(count)) = (operand_width_bits(inst), shift_count(inst, state)) else {
        return 0;
    };
    let masked = count & if width == 64 { 0x3F } else { 0x1F };
    let mut undefined = 0;
    if masked > 1 {
        undefined |= OF;
    }
    if shift && masked >= width {
        undefined |= CF;
    }
    undefined
}

/// The width in bits of the operand a shift or rotate acts on.
fn operand_width_bits(inst: &Instruction) -> Option<u64> {
    match inst.op0_kind() {
        OpKind::Register => Some(inst.op0_register().size() as u64 * 8),
        OpKind::Memory => Some(inst.memory_size().size() as u64 * 8),
        _ => None,
    }
}

/// The count a shift or rotate was given, from its last operand: an immediate
/// written into the encoding, or CL out of the input state.
fn shift_count(inst: &Instruction, state: &X86State) -> Option<u64> {
    let last = inst.op_count().checked_sub(1)?;
    match inst.op_kind(last) {
        OpKind::Immediate8 => Some(inst.immediate8() as u64),
        OpKind::Register if inst.op_register(last) == IcedReg::CL => Some(state.gpr[1] & 0xFF),
        _ => None,
    }
}

/// The one refusal that cannot be made before the state is drawn.
///
/// `SHLD`/`SHRD` with a count past the operand width do not merely leave a flag
/// undefined: the SDM says *"if the count operand is greater than the operand
/// size, the result in the destination operand is undefined"*. There is no mask
/// that rescues that, because what is undefined is the register, so the draw is
/// refused rather than compared. `shift_cond_forms.rs` keeps the count inside
/// the width with `Case::cl_max` and compares the rest.
fn refused_for_this_input(inst: &Instruction, state: &X86State) -> Option<&'static str> {
    if !matches!(inst.mnemonic(), Mnemonic::Shld | Mnemonic::Shrd) {
        return None;
    }
    let (width, count) = (operand_width_bits(inst)?, shift_count(inst, state)?);
    let masked = count & if width == 64 { 0x3F } else { 0x1F };
    (masked > width)
        .then_some("a double shift past the operand width, whose result the SDM leaves undefined")
}

/// Every way one sample's two answers differed, reduced to the fields that
/// actually differ.
fn differences(
    inst: &Instruction,
    input: &X86State,
    host: (&X86State, &[u8]),
    emu: (&X86State, &[u8]),
    end_rip: u64,
    insn_len: usize,
) -> Vec<String> {
    let (host, host_stack) = host;
    let (emu, emu_stack) = emu;
    let mut lines = Vec::new();

    let expected_end = remu::CODE_BASE + insn_len as u64;
    if end_rip != expected_end {
        lines.push(format!(
            "  rip : remu64 stopped at {end_rip:#x}, one past the blob is {expected_end:#x}"
        ));
    }

    // `i` indexes `gpr` on both sides and `GPR_NAMES` in lockstep, which is
    // three slices and not one.
    #[allow(clippy::needless_range_loop)]
    for i in 0..16 {
        if host.gpr[i] != emu.gpr[i] {
            lines.push(format!(
                "  {:>3}: host={:#018x}  remu64={:#018x}",
                GPR_NAMES[i], host.gpr[i], emu.gpr[i]
            ));
        }
    }
    for i in 0..16 {
        if host.xmm[i] != emu.xmm[i] {
            lines.push(format!(
                "  xmm{i:<2}: host={:#034x}  remu64={:#034x}",
                host.xmm[i], emu.xmm[i]
            ));
        }
        if host.ymm_hi[i] != emu.ymm_hi[i] {
            lines.push(format!(
                "  ymm{i:<2}h: host={:#034x}  remu64={:#034x}",
                host.ymm_hi[i], emu.ymm_hi[i]
            ));
        }
    }

    let undefined = undefined_rflags(inst) | count_dependent_undefined(inst, input);
    let compared = (ARITH_FLAGS | DF) & !undefined;
    if host.rflags & compared != emu.rflags & compared {
        lines.push(format!(
            "  flags: host={}  remu64={}  (compared mask {compared:#05x}, undefined here {undefined:#05x})",
            host.flag_names(),
            emu.flag_names(),
        ));
    }

    for (off, (a, b)) in host_stack.iter().zip(emu_stack).enumerate() {
        if a != b {
            lines.push(format!(
                "  mem[{:#06x}]: host={a:#04x}  remu64={b:#04x}",
                STACK_LO + off
            ));
            if lines.len() > 24 {
                lines.push("  ... further memory bytes elided".to_string());
                break;
            }
        }
    }
    lines
}

// ---------------------------------------------------------------------------
// Drawing bytes
// ---------------------------------------------------------------------------

/// The two byte streams, drawn side by side so the report can say what each one
/// yields rather than averaging them into a number that describes neither.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Stream {
    /// Sixteen uniform bytes. The honest measurement of the byte space, and the
    /// only stream whose yield is a statement about x86 rather than about this
    /// file's generator.
    Uniform,
    /// A drawn prefix run, an optional REX, an optional escape, and uniform
    /// bytes after them. It reaches the VEX and three-byte maps, which uniform
    /// bytes reach at a rate the report makes visible.
    Shaped,
}

const STREAMS: [Stream; 2] = [Stream::Uniform, Stream::Shaped];

fn draw_bytes(rng: &mut Rng, stream: Stream) -> [u8; DRAW_LEN] {
    let mut bytes = [0u8; DRAW_LEN];
    for chunk in bytes.chunks_mut(8) {
        chunk.copy_from_slice(&rng.next_u64().to_le_bytes());
    }
    if stream == Stream::Uniform {
        return bytes;
    }

    let mut at = 0usize;
    // Legacy prefixes, at most three so that the opcode is still inside the
    // draw.
    while at < 3 {
        match rng.below(10) {
            0 => bytes[at] = 0x66,
            1 => bytes[at] = 0xF3,
            2 => bytes[at] = 0xF2,
            3 => bytes[at] = 0x67,
            _ => break,
        }
        at += 1;
    }
    // REX, which is what puts the extended registers and the 64-bit operand
    // size into the stream at all.
    if rng.below(2) == 0 {
        bytes[at] = 0x40 | rng.below(16) as u8;
        at += 1;
    }
    // An opcode map. Uniform bytes reach `0F 38` about once in 65,000 draws,
    // which is not a sample of the map so much as a rumour about it.
    match rng.below(8) {
        0..=1 => {
            bytes[at] = 0x0F;
            at += 1;
        }
        2 => {
            bytes[at] = 0x0F;
            bytes[at + 1] = 0x38;
            at += 2;
        }
        3 => {
            bytes[at] = 0x0F;
            bytes[at + 1] = 0x3A;
            at += 2;
        }
        // The VEX maps, and the one place this generator does more than name a
        // byte. A uniform byte after `C4` names a legal opcode map (`mmmmm` of
        // 1, 2 or 3) three times in thirty-two, so drawing the prefix and
        // leaving the rest to chance reaches the three-byte VEX form about
        // once in four hundred draws -- which is a rumour about the map rather
        // than a sample of it. The map field is drawn from the legal three
        // here; every other field of both forms stays uniform.
        4 => {
            bytes[at] = 0xC5;
            at += 1;
        }
        5 => {
            bytes[at] = 0xC4;
            bytes[at + 1] = (bytes[at + 1] & 0xE0) | (1 + rng.below(3) as u8);
            at += 2;
        }
        _ => {}
    }
    let _ = at;
    bytes
}

// ---------------------------------------------------------------------------
// One sample's fate
// ---------------------------------------------------------------------------

/// What happened to one draw. Every arm is counted; the report is the tally.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Fate {
    /// iced could not make an instruction of the bytes.
    NotDecoded,
    /// Refused before execution. The string is the [`Refusal`] label, the
    /// census exemption's label, or the aimer's.
    Refused,
    /// Both engines ran it to completion and agreed on everything compared.
    Agreed,
    /// Both engines ran it and did not agree. **A finding.**
    Diverged,
    /// The host faulted and remu64 refused too. Not a comparison of semantics,
    /// but not a hole either: the two agree that the instruction does not run.
    BothRefused,
    /// The host faulted and remu64 ran it to completion. **A finding**, though
    /// one whose triage needs the exception code: a `#UD` here is usually a
    /// CPU feature this host does not have and remu64 implements anyway.
    HostOnlyFault,
    /// The host ran it and remu64 answered `UnsupportedInstruction` or
    /// `InvalidInstruction`. Not a divergence: it is the census's question,
    /// measured from the other direction.
    NotImplemented,
    /// The host ran it and remu64 refused for some other reason. **A finding.**
    RemuOnlyRefusal,
    /// remu64 panicked. **A finding**, and the loudest kind: nothing decoded
    /// from guest bytes should reach a panicking accessor.
    RemuPanicked,
}

/// Everything one run learned, so the assertions and the report read the same
/// numbers.
#[derive(Default)]
struct Tally {
    per_stream: BTreeMap<(Stream, Fate), usize>,
    refusals: BTreeMap<&'static str, usize>,
    /// Exception code -> how many `HostOnlyFault`s carried it.
    host_only_codes: BTreeMap<u32, usize>,
    /// The reduced findings, capped so a broken engine does not produce a
    /// megabyte of output nobody reads. The count is not capped.
    findings: Vec<String>,
    finding_counts: BTreeMap<&'static str, usize>,
    /// Per [`KNOWN_FINDINGS`] label: how many samples matched it, and the first
    /// one reduced. The example is kept because a known class that started
    /// matching something *else* would otherwise be invisible.
    known: BTreeMap<&'static str, (usize, String)>,
    /// Findings no [`KnownFinding`] claimed. The number the run asserts on.
    unclassified: usize,
    /// Distinct mnemonics that reached a full two-sided comparison, which is
    /// the one number that says how much of the ISA this actually touched.
    compared_mnemonics: std::collections::BTreeSet<String>,
}

impl Stream {
    fn name(self) -> &'static str {
        match self {
            Stream::Uniform => "uniform",
            Stream::Shaped => "shaped ",
        }
    }
}

const FATES: [(Fate, &str); 9] = [
    (Fate::NotDecoded, "not an instruction"),
    (Fate::Refused, "refused before execution"),
    (Fate::Agreed, "executed both sides, agreed"),
    (Fate::Diverged, "executed both sides, DIVERGED"),
    (Fate::BothRefused, "both refused"),
    (Fate::HostOnlyFault, "host faulted, remu64 ran it"),
    (Fate::NotImplemented, "host ran it, remu64 unimplemented"),
    (Fate::RemuOnlyRefusal, "host ran it, remu64 REFUSED"),
    (Fate::RemuPanicked, "remu64 PANICKED"),
];

/// What one sample's two answers were, at the moment a finding is classified.
#[derive(Clone, Copy)]
enum Finding<'a> {
    /// The host refused and remu64 ran it. Carries the exception code.
    HostOnlyFault(u32),
    /// The host ran it and remu64 refused. Carries the error.
    ///
    /// The payload is what a [`KnownFinding`] predicate discriminates on when
    /// the mnemonic is not enough — the address-size entry matched
    /// `UnmappedMemory`/`PermissionDenied` and nothing else, so that one defect
    /// could be claimed without claiming every refusal of the same encoding.
    /// That entry is gone (task 108 fixed it) and no current predicate reads
    /// the error, hence the `expect`: the day this compiles without it is the
    /// day another entry needed the distinction, which is the point of keeping
    /// the field rather than the point of removing it. The error text itself is
    /// not lost meanwhile — the reduced report prints it beside the bytes.
    #[expect(
        dead_code,
        reason = "read by KnownFinding predicates; none of the two current entries needs it"
    )]
    RemuOnlyRefusal(&'a remu64::EmulatorError),
    /// Both ran it and the compared state differs.
    Diverged,
    /// remu64 panicked.
    Panicked,
}

/// A divergence this wave measured and **did not fix**, because fixing what an
/// instrument finds in the same pass that builds the instrument is how an
/// instrument comes to agree with itself.
///
/// This is not an allowlist of things that may go wrong. It is the opposite
/// shape, and the difference is the `reason` field: every entry names a
/// divergence that is already written down somewhere else in this tree, with
/// the citation, so the entry is a pointer into an existing argument rather
/// than a new exception to one. A finding that matches none of them fails the
/// run.
///
/// "Divergence" and not "defect", because the entries are not all the same
/// animal and the type should not pretend they are. Of the three the first runs
/// found, one was a place remu64 answered differently from the hardware and the
/// hardware was right — that one is **gone**, fixed by task 108 and deleted
/// from this table. The two left are a deliberate engine decision
/// (`LDMXCSR`) and a place the architecture declines to specify an answer at
/// all (the dot products), and neither is waiting to be fixed.
///
/// Removing an entry is how a fix is recorded. Adding one is a claim that the
/// defect is known, and the claim has to carry the place it is known *at*.
struct KnownFinding {
    label: &'static str,
    reason: &'static str,
    matches: fn(&Instruction, Finding<'_>) -> bool,
    /// How often this class fires, in hits per million draws, **measured**.
    ///
    /// It decides whether a run that reached the class zero times is evidence
    /// about the entry or evidence about the draw, and the point of writing it
    /// as a rate is that the budget then decides, rather than a person. A run
    /// of `budget` draws expects `budget * rate / 1e6` hits; above
    /// [`REACH_IS_A_RATCHET_ABOVE`] a zero is a fact about the predicate and is
    /// asserted, below it a zero is a coin flip and is printed.
    ///
    /// This field used to be a `bool` named `reached_by_a_default_run`, and
    /// exactly one entry set it -- the address-size class, at ~66 per 24,000
    /// draws. Task 108 fixed that defect and deleted the entry, which left the
    /// assertion loop iterating over nothing: a ratchet that cannot fail,
    /// which is a defect this project has a name for. As a rate the same
    /// machinery still bites, just at the budget the deep runs already use.
    ///
    /// Each rate is the **lowest** of the runs that measured it, because the
    /// number decides when a zero stops being forgiven and erring low errs
    /// toward the note rather than toward a flaky assertion. `LDMXCSR`: 19 per
    /// million (19 hits in the 1,000,000-draw run at `REMU64_DIFF_SEED=7`, task
    /// 106) against 33.5 (67 hits in 2,000,000 at the default seed, task 108).
    /// The dot products: 1.5 per million (3 hits in 2,000,000, task 108)
    /// against 2.6 (13 across 5,000,000 over five seeds, task 106).
    hits_per_million: f64,
}

/// The expected number of hits above which "this run reached the class zero
/// times" stops being luck.
///
/// Twenty, and the number is doing arithmetic rather than taste: the draws are
/// independent, so a class with an expectation of 20 is missed entirely with
/// probability about `e^-20`, or two in a billion runs. A flaky ratchet is
/// worse than none -- it teaches the next reader to re-run until green -- and
/// this is where that stops being a risk. It also says what a deep run is
/// *for*: at the default 24,000 draws neither entry below is asserted, and at
/// `REMU64_FUZZ_SAMPLES=2000000` the `LDMXCSR` entry is.
const REACH_IS_A_RATCHET_ABOVE: f64 = 20.0;

static KNOWN_FINDINGS: &[KnownFinding] = &[
    KnownFinding {
        label: "LDMXCSR masks a reserved MXCSR the hardware refuses",
        reason: "LDMXCSR raises #GP for any bit outside MXCSR_MASK, which on this host is 0x0000_FFFF -- measured by `remu64/tests/mxcsr_mask_test.rs`, which executes a real FXSAVE64 to read the mask rather than asserting a constant. remu64 loads the value through the same constant but *masks* rather than refusing. That is a decision and not an oversight, and it is argued where the code is: see the paragraph headed 'The reserved bits are a #GP, not a mask' on `xrstor_mxcsr` in `remu64/src/engine/instructions/system.rs`, which says why XRSTOR faults and why LDMXCSR and FXRSTOR do not, which task 108 re-examined against this sampler's measurement and reaffirmed, and which names the one measurement that would overturn it. `tests/mxcsr_test.rs`'s `ldmxcsr_drops_the_reserved_upper_bits` pins the behaviour by name.",
        matches: ldmxcsr_accepts_what_the_hardware_refuses,
        hits_per_million: 19.0,
    },
    KnownFinding {
        label: "the dot products' NaN propagation is not architecturally pinned",
        reason: "The SDM settles this one and settles it as *unspecified*: the DPPS and DPPD entries both say the NaN forwarding rules of Vol. 1 table 4-7 'do not cover horizontal prioritization of NaNs', that horizontal propagation of NaNs to the destination and their positioning there 'is implementation dependent', and that all the architecture promises is that at least one NaN reaches the destination. The intermediate adds are exactly that horizontal step, so which source NaN survives is not an architectural fact and two answers can both be right. remu64 follows the SDM's pseudocode; this silicon does not, for both members of the family. `dot_product` in `remu64/src/engine/instructions/sse_conversion.rs` carries the reproduction for each, the differential rows in `vex_vector_forms.rs` and `final_forms.rs` constrain their draws so they compare the arithmetic rather than the payload, and `tests/dpps_test.rs` holds the exact cases. A sampler has no per-family constraint to apply, so it reaches the NaN operands the rosters shape away -- eight DPPS, three VDPPS and two DPPD divergences in five million draws, every one of them two different NaN payloads rather than two different numbers. The predicate is the four mnemonics rather than 'a NaN reached the tree', so a DP divergence on ordinary numbers would be hidden here; the constrained rosters above are what still compare that, bit for bit.",
        matches: the_dot_product_tree_is_unpinned,
        hits_per_million: 1.5,
    },
];

/// See [`KNOWN_FINDINGS`].
fn the_dot_product_tree_is_unpinned(inst: &Instruction, finding: Finding<'_>) -> bool {
    matches!(
        inst.mnemonic(),
        Mnemonic::Dpps | Mnemonic::Dppd | Mnemonic::Vdpps | Mnemonic::Vdppd
    ) && matches!(finding, Finding::Diverged)
}

/// See [`KNOWN_FINDINGS`].
fn ldmxcsr_accepts_what_the_hardware_refuses(inst: &Instruction, finding: Finding<'_>) -> bool {
    matches!(inst.mnemonic(), Mnemonic::Ldmxcsr | Mnemonic::Vldmxcsr)
        && matches!(finding, Finding::HostOnlyFault(0xC000_0005))
}

/// How many reduced findings the report prints in full.
const FINDINGS_SHOWN: usize = 40;

// ---------------------------------------------------------------------------
// The run
// ---------------------------------------------------------------------------

struct Sampler {
    oracle: NativeOracle,
    factory: InstructionInfoFactory,
    tally: Tally,
}

impl Sampler {
    fn new() -> Self {
        Sampler {
            oracle: NativeOracle::new(),
            factory: InstructionInfoFactory::new(),
            tally: Tally::default(),
        }
    }

    fn note(&mut self, stream: Stream, fate: Fate) {
        *self.tally.per_stream.entry((stream, fate)).or_default() += 1;
    }

    fn refuse(&mut self, stream: Stream, label: &'static str) {
        self.note(stream, Fate::Refused);
        *self.tally.refusals.entry(label).or_default() += 1;
    }

    /// File one finding: against a [`KnownFinding`] if one claims it, and into
    /// the report's unclassified list if none does.
    fn record(
        &mut self,
        kind: &'static str,
        inst: &Instruction,
        finding: Finding<'_>,
        detail: String,
    ) {
        *self.tally.finding_counts.entry(kind).or_default() += 1;
        if let Some(known) = KNOWN_FINDINGS.iter().find(|k| (k.matches)(inst, finding)) {
            let entry = self.tally.known.entry(known.label).or_insert((0, detail));
            entry.0 += 1;
            return;
        }
        self.tally.unclassified += 1;
        if self.tally.findings.len() < FINDINGS_SHOWN {
            self.tally.findings.push(detail);
        }
    }

    fn sample(&mut self, rng: &mut Rng, stream: Stream, seed: u64, index: usize) {
        let bytes = draw_bytes(rng, stream);

        let mut decoder = Decoder::with_ip(64, &bytes, remu::CODE_BASE, DecoderOptions::NONE);
        let inst = decoder.decode();
        if decoder.last_error() != DecoderError::None || inst.code() == Code::INVALID {
            self.note(stream, Fate::NotDecoded);
            return;
        }
        let insn = &bytes[..inst.len()];

        // iced's account of everything this encoding touches, taken once and
        // owned, because the factory borrows itself out and the filter, the
        // aimer and the reducer all want it.
        let (mems, regs) = {
            let info = self.factory.info(&inst);
            (info.used_memory().to_vec(), info.used_registers().to_vec())
        };

        if let Some(label) = census_exemption(inst.code()) {
            self.refuse(stream, label);
            return;
        }
        if let Some(rule) = REFUSALS.iter().find(|r| (r.applies)(&inst, &regs)) {
            self.refuse(stream, rule.label);
            return;
        }

        let data_base = self.oracle.data_base();

        // The lane width and kind a sample's vector operands are shaped
        // around. Rotated rather than fixed: a sampler that only ever drew
        // byte lanes would never hand a float instruction a NaN, and
        // `gen_xmm_float` has no format below 32 bits to draw one from.
        let kind = if index.is_multiple_of(2) {
            LaneKind::Int
        } else {
            LaneKind::Float
        };
        let lanes = match (kind, index % 6) {
            (LaneKind::Float, 1) => 64,
            (LaneKind::Float, _) => 32,
            (LaneKind::Int, 0) => 8,
            (LaneKind::Int, 2) => 16,
            (LaneKind::Int, _) => 32,
        };
        let mut state = gen_state(rng, self.oracle.stack_pointer(), lanes, kind, true);
        let mut stack = vec![0u8; STACK_HI - STACK_LO];
        for chunk in stack.chunks_mut(8) {
            let v = rng.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }

        if let Err(label) = aim(&mems, &mut state, data_base) {
            self.refuse(stream, label);
            return;
        }
        if let Some(label) = refused_for_this_input(&inst, &state) {
            self.refuse(stream, label);
            return;
        }

        // --- the host. `compile` can refuse bytes the assembler will not take;
        // that is a limit of the harness and is counted as one.
        if self.oracle.compile(insn, true).is_err() {
            self.refuse(stream, "the stub assembler would not take the bytes");
            return;
        }
        let (host_out, host_stack) = self.oracle.run(&state, &stack);
        let host_fault = self.oracle.last_fault();

        // --- remu64, from the same state. `catch_unwind` because a panic here
        // is a finding rather than an end to the run: the engine is
        // `forbid(unsafe_code)` so the unwind is clean, and CLAUDE.md's rule
        // about keeping panicking accessors off decoded input is exactly what a
        // caught panic would be evidence against.
        let emulated = std::panic::catch_unwind(AssertUnwindSafe(|| {
            remu::run(insn, &state, data_base, &stack, true)
        }));

        let reduced = |what: &str| reduce(seed, index, stream, insn, &inst, &state, what);

        match (host_fault, emulated) {
            (_, Err(_)) => {
                self.note(stream, Fate::RemuPanicked);
                self.record(
                    "remu64 panicked",
                    &inst,
                    Finding::Panicked,
                    reduced("remu64 panicked"),
                );
            }
            (Some(fault), Ok(Ok(_))) => {
                self.note(stream, Fate::HostOnlyFault);
                *self.tally.host_only_codes.entry(fault.code).or_default() += 1;
                self.record(
                    "host faulted, remu64 ran it",
                    &inst,
                    Finding::HostOnlyFault(fault.code),
                    reduced(&format!(
                        "the host raised {:#010x} -- {} -- and remu64 ran the instruction to completion",
                        fault.code,
                        fault.name()
                    )),
                );
            }
            (Some(_), Ok(Err(_))) => self.note(stream, Fate::BothRefused),
            (None, Ok(Err(err))) => {
                if matches!(
                    err,
                    remu64::EmulatorError::UnsupportedInstruction(_)
                        | remu64::EmulatorError::InvalidInstruction(_)
                ) {
                    self.note(stream, Fate::NotImplemented);
                } else {
                    self.note(stream, Fate::RemuOnlyRefusal);
                    self.record(
                        "host ran it, remu64 refused",
                        &inst,
                        Finding::RemuOnlyRefusal(&err),
                        reduced(&format!("the host ran it; remu64 answered {err:?}")),
                    );
                }
            }
            (None, Ok(Ok((emu_out, emu_stack, end_rip)))) => {
                self.tally
                    .compared_mnemonics
                    .insert(format!("{:?}", inst.mnemonic()));
                let lines = differences(
                    &inst,
                    &state,
                    (&host_out, &host_stack),
                    (&emu_out, &emu_stack),
                    end_rip,
                    insn.len(),
                );
                if lines.is_empty() {
                    self.note(stream, Fate::Agreed);
                } else {
                    self.note(stream, Fate::Diverged);
                    self.record(
                        "executed both sides and diverged",
                        &inst,
                        Finding::Diverged,
                        format!("{}\n{}", reduced("both engines ran it"), lines.join("\n")),
                    );
                }
            }
        }
    }
}

/// One finding, reduced to what somebody could act on: the bytes, the decode,
/// the seed and index that reproduce it, and the input registers the
/// instruction actually reads.
///
/// The input is *not* dumped whole. Sixteen GPRs, sixteen 256-bit vectors and a
/// 3 KiB stack per finding is a dump nobody reads, and a finding nobody can act
/// on is not a finding.
fn reduce(
    seed: u64,
    index: usize,
    stream: Stream,
    insn: &[u8],
    inst: &Instruction,
    state: &X86State,
    what: &str,
) -> String {
    let hex: Vec<String> = insn.iter().map(|b| format!("{b:02x}")).collect();
    let mut used: Vec<String> = Vec::new();
    let mut factory = InstructionInfoFactory::new();
    for reg in factory.info(inst).used_registers() {
        if !matches!(
            reg.access(),
            OpAccess::Read | OpAccess::CondRead | OpAccess::ReadWrite | OpAccess::ReadCondWrite
        ) {
            continue;
        }
        if let Some(slot) = gpr_slot(reg.register()) {
            let line = format!("{}={:#018x}", GPR_NAMES[slot], state.gpr[slot]);
            if !used.contains(&line) {
                used.push(line);
            }
        } else if reg.register().is_vector_register() {
            // `full_register()` of any vector register is its ZMM, so one
            // subtraction covers XMM, YMM and ZMM alike.
            let idx = reg.register().full_register().number() - IcedReg::ZMM0.number();
            if idx < 16 {
                let line = format!(
                    "xmm{idx}={:#034x} ymm{idx}h={:#034x}",
                    state.xmm[idx], state.ymm_hi[idx]
                );
                if !used.contains(&line) {
                    used.push(line);
                }
            }
        }
    }
    format!(
        "{}\n  bytes : {}\n  decode: {inst}  [{:?}]\n  repro : REMU64_DIFF_SEED={seed} stream={} index={index}\n  flags : {}\n  reads : {}",
        what,
        hex.join(" "),
        inst.code(),
        stream.name().trim(),
        state.flag_names(),
        if used.is_empty() {
            "-".to_string()
        } else {
            used.join("  ")
        }
    )
}

// ---------------------------------------------------------------------------
// The ratchets
// ---------------------------------------------------------------------------

/// How many of a default run's draws must reach a **two-sided comparison** —
/// both engines executing the instruction to completion.
///
/// This is the yield floor, and it is the number the whole instrument stands or
/// falls on. A sampler that decoded everything and compared nothing would sail
/// past a count of samples drawn; only this one notices. Read off the test's own
/// report, never guessed.
const COMPARED_FLOOR: usize = 1_400;

/// How many *distinct mnemonics* reached a two-sided comparison.
///
/// The companion to the floor above and a different question: a run that
/// compared fourteen hundred `nop`s would satisfy the first and not this one.
const MNEMONIC_FLOOR: usize = 90;

/// How many draws decoded into an instruction at all, across both streams.
const DECODED_FLOOR: usize = 14_000;

/// Break `text` into lines of at most `width` characters on word boundaries.
///
/// The citation on a [`KnownFinding`] is a paragraph and the report prints it,
/// because an entry whose reason nobody reads is the allowlist the type exists
/// not to be.
fn wrapped(text: &str, width: usize) -> Vec<String> {
    let mut lines = vec![String::new()];
    for word in text.split_whitespace() {
        let last = lines.last_mut().expect("seeded with one line");
        if last.is_empty() {
            last.push_str(word);
        } else if last.len() + 1 + word.len() <= width {
            last.push(' ');
            last.push_str(word);
        } else {
            lines.push(word.to_string());
        }
    }
    lines
}

// ---------------------------------------------------------------------------

/// Draw bytes, decode them, run them on both engines, and report.
#[test]
fn the_encoding_space_is_sampled() {
    if std::env::var_os(crate::census::CENSUS_CHILD_ENV).is_some() {
        // The census re-runs this binary to collect which cases reach which
        // encoding. This file registers no case and contributes no census row,
        // so running it there would double a sweep's cost for nothing.
        return;
    }
    if !std::arch::is_x86_feature_detected!("avx") {
        assert!(
            std::env::var("REMU64_REQUIRE_AVX").as_deref() != Ok("1"),
            "REMU64_REQUIRE_AVX=1 but this host reports no AVX: the sampler transfers 256 bits per vector register through the stub's VMOVUPS, so it cannot run here and nothing was sampled"
        );
        eprintln!("skipping the encoding sampler: this host has no AVX");
        return;
    }

    let seed = crate::env_num("REMU64_DIFF_SEED", crate::DEFAULT_SEED);
    let budget = crate::env_num(SAMPLES_ENV, DEFAULT_SAMPLES as u64) as usize;
    let per_stream = budget / STREAMS.len();

    let mut sampler = Sampler::new();
    let started = std::time::Instant::now();
    for stream in STREAMS {
        // A stream of its own, so raising the budget of one does not shift what
        // the other draws — the same reason `seed_for` exists for cases.
        let mut rng = Rng::new(crate::seed_for(seed, stream.name()));
        for index in 0..per_stream {
            sampler.sample(&mut rng, stream, seed, index);
        }
    }
    let elapsed = started.elapsed();

    // ---- the yield table.
    let tally = &sampler.tally;
    let count =
        |stream: Stream, fate: Fate| tally.per_stream.get(&(stream, fate)).copied().unwrap_or(0);
    println!(
        "\nEncoding-space sample: {budget} draws, seed {seed}, {:.1} s ({:.0} us per draw)",
        elapsed.as_secs_f64(),
        elapsed.as_secs_f64() * 1e6 / budget.max(1) as f64
    );
    println!("  {:<38} {:>9} {:>9}", "", "uniform", "shaped");
    for (fate, label) in FATES {
        let row: Vec<usize> = STREAMS.iter().map(|s| count(*s, fate)).collect();
        if row.iter().all(|n| *n == 0) {
            continue;
        }
        println!("  {label:<38} {:>9} {:>9}", row[0], row[1]);
    }
    for stream in STREAMS {
        let drawn = per_stream.max(1);
        let decoded = drawn - count(stream, Fate::NotDecoded);
        let compared = count(stream, Fate::Agreed) + count(stream, Fate::Diverged);
        println!(
            "  {} yield: {:.1}% decoded, {:.1}% compared on both sides",
            stream.name(),
            100.0 * decoded as f64 / drawn as f64,
            100.0 * compared as f64 / drawn as f64,
        );
    }

    // ---- what the filter refused, and why. Printed as counts so a filter that
    // grew to swallow the population is visible rather than merely absent.
    println!("\n  refused before execution, by reason:");
    let mut refusals: Vec<(&&str, &usize)> = tally.refusals.iter().collect();
    refusals.sort_by_key(|(label, n)| (std::cmp::Reverse(**n), **label));
    for (label, n) in refusals {
        println!("    {n:>7}  {label}");
    }
    println!(
        "\n  {} distinct mnemonics reached a two-sided comparison",
        tally.compared_mnemonics.len()
    );
    if !tally.host_only_codes.is_empty() {
        println!("  host-only faults, by exception code:");
        for (code, n) in &tally.host_only_codes {
            println!("    {n:>7}  {code:#010x}");
        }
    }

    // ---- the findings, known ones first so the unclassified list reads as
    // what it is: everything nobody has written down yet.
    if !tally.finding_counts.is_empty() {
        println!("\n  findings, by what happened:");
        for (kind, n) in &tally.finding_counts {
            println!("    {n:>7}  {kind}");
        }
    }
    if !tally.known.is_empty() {
        println!("\n  already written down, with the place it is written:");
        for (label, (n, example)) in &tally.known {
            println!("    {n:>7}  {label}");
            let reason = KNOWN_FINDINGS
                .iter()
                .find(|k| k.label == *label)
                .map(|k| k.reason)
                .unwrap_or_default();
            for line in wrapped(reason, 72) {
                println!("        {line}");
            }
            for line in example.lines() {
                println!("      {line}");
            }
        }
    }
    println!(
        "\n  findings nobody has written down: {}",
        tally.unclassified
    );
    for finding in &tally.findings {
        println!("{finding}\n");
    }
    if tally.unclassified > tally.findings.len() {
        println!(
            "  ... {} further unclassified finding(s) not printed",
            tally.unclassified - tally.findings.len()
        );
    }

    // ---- the ratchets. Floors on what was measured first, so a run that
    // stopped measuring fails here rather than passing on an empty comparison.
    let decoded: usize = STREAMS
        .iter()
        .map(|s| per_stream - count(*s, Fate::NotDecoded))
        .sum();
    let compared: usize = STREAMS
        .iter()
        .map(|s| count(*s, Fate::Agreed) + count(*s, Fate::Diverged))
        .sum();

    if budget == DEFAULT_SAMPLES {
        assert!(
            decoded >= DECODED_FLOOR,
            "only {decoded} of {budget} draws decoded into an instruction, below the floor of {DECODED_FLOOR}"
        );
        assert!(
            compared >= COMPARED_FLOOR,
            "only {compared} of {budget} draws reached a two-sided comparison, below the floor of {COMPARED_FLOOR}. A sampler that compares nothing passes every other check in this file, which is why this floor is the one that matters"
        );
        assert!(
            sampler.tally.compared_mnemonics.len() >= MNEMONIC_FLOOR,
            "only {} distinct mnemonics reached a two-sided comparison, below the floor of {MNEMONIC_FLOOR}; the yield may be intact while the variety is gone",
            sampler.tally.compared_mnemonics.len()
        );
    }

    let panics = STREAMS
        .iter()
        .map(|s| count(*s, Fate::RemuPanicked))
        .sum::<usize>();
    assert_eq!(
        panics, 0,
        "remu64 panicked on {panics} sampled encoding(s). Nothing decoded from guest bytes may reach a panicking accessor -- see CLAUDE.md's two register lanes -- so a panic here is a defect in the engine rather than in the sample. The reduced findings above name the bytes and the seed"
    );

    // The zero-cap, and the whole ratchet. Everything the run found either
    // matched a [`KnownFinding`] -- which carries the place the defect is
    // already argued -- or it did not, and the ones that did not are what this
    // file exists to surface.
    assert_eq!(
        tally.unclassified, 0,
        "the sampler found {} divergence(s) no KNOWN_FINDINGS entry claims. Each is reduced above with the bytes, the decode, the input registers and the seed that reproduces it. **Do not silence one by adding an entry**: an entry is a pointer at an argument that already exists somewhere in this tree, so a new class means either a defect to fix in its own wave or an argument to write down first",
        tally.unclassified
    );

    // A known class that stopped matching anything is either a fix nobody
    // recorded or a predicate that quietly stopped working, and the two look
    // identical from here -- so the run says which entries were reached rather
    // than leaving a dead one to pass forever.
    //
    // Whether that is an assertion or a note is decided by this run's budget
    // against the entry's measured rate, not by a flag: see
    // `KnownFinding::hits_per_million` and `REACH_IS_A_RATCHET_ABOVE`.
    for known in KNOWN_FINDINGS {
        let expected = budget as f64 * known.hits_per_million / 1e6;
        let reached = tally.known.contains_key(known.label);
        if expected >= REACH_IS_A_RATCHET_ABOVE {
            assert!(
                reached,
                "no sample matched the known finding '{}', which this run's {budget} draws expect to reach about {expected:.0} times at its measured rate of {} per million. If the defect is fixed, delete the entry and say so; if the predicate stopped matching, that is the failure this check is for",
                known.label, known.hits_per_million
            );
        } else if !reached {
            println!(
                "  note: this run did not reach '{}' -- {budget} draws expect only {expected:.1} hits at {} per million, so a zero here is the draw and not the entry. Raise REMU64_FUZZ_SAMPLES past {:.0} to make it a ratchet",
                known.label,
                known.hits_per_million,
                REACH_IS_A_RATCHET_ABOVE * 1e6 / known.hits_per_million
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The aimer's contract, checked on an instruction whose shape is known
    /// rather than drawn: after aiming, the access lands in the window.
    #[test]
    fn an_aimed_operand_lands_in_the_shared_window() {
        // `mov rax, [rbx+0x7fff0000]` -- a displacement far larger than the
        // page, so an aimer that ignored it would miss by a mile.
        let bytes = [0x48u8, 0x8B, 0x83, 0x00, 0x00, 0xFF, 0x7F];
        let mut decoder = Decoder::with_ip(64, &bytes, remu::CODE_BASE, DecoderOptions::NONE);
        let inst = decoder.decode();
        assert_eq!(decoder.last_error(), DecoderError::None);

        let mut factory = InstructionInfoFactory::new();
        let mems: Vec<UsedMemory> = factory.info(&inst).used_memory().to_vec();
        assert_eq!(mems.len(), 1, "one access");

        let data_base = 0x2000_0000u64;
        let mut state = X86State::zeroed();
        state.gpr[RSP_SLOT] = data_base + 0xC00;
        aim(&mems, &mut state, data_base).expect("this shape is aimable");

        let ea = effective_address(&state, &mems[0]);
        assert_eq!(ea, data_base + AIM_SLOTS[0]);
        assert!(ea >= data_base + SAFE_LO && ea + 8 <= data_base + SAFE_HI);
    }

    /// And its refusal, which is the half that keeps the process alive: an
    /// operand with no base register cannot be pointed anywhere.
    #[test]
    fn an_unaimable_operand_is_refused() {
        // `mov rax, [0x12345678]` -- absolute, no base.
        let bytes = [0x48u8, 0x8B, 0x04, 0x25, 0x78, 0x56, 0x34, 0x12];
        let mut decoder = Decoder::with_ip(64, &bytes, remu::CODE_BASE, DecoderOptions::NONE);
        let inst = decoder.decode();
        assert_eq!(decoder.last_error(), DecoderError::None);

        let mut factory = InstructionInfoFactory::new();
        let mems: Vec<UsedMemory> = factory.info(&inst).used_memory().to_vec();
        let mut state = X86State::zeroed();
        assert!(aim(&mems, &mut state, 0x2000_0000).is_err());
    }

    /// The filter catches what it claims to, asked of the bytes rather than of
    /// the table. Each of these is one of the four things the brief said would
    /// bite.
    #[test]
    fn the_filter_refuses_what_would_end_or_stall_the_run() {
        for (bytes, what) in [
            (vec![0xF4u8], "hlt"),
            (vec![0xCD, 0x40], "int 0x40"),
            (vec![0xCC], "int3"),
            (vec![0x0F, 0xA2], "cpuid"),
            (vec![0x0F, 0x31], "rdtsc"),
            (vec![0xF3, 0x48, 0xA5], "rep movsq"),
            (vec![0xEB, 0x00], "jmp short"),
            (vec![0xFF, 0x18], "call far [rax]"),
            (vec![0x0F, 0x22, 0xC0], "mov cr0, rax"),
            (vec![0x8E, 0xD8], "mov ds, eax"),
            (vec![0x0F, 0xAE, 0x00], "fxsave [rax]"),
            (vec![0xD9, 0xC0], "fld st(0)"),
            (vec![0x0F, 0xC7, 0xF0], "rdrand eax"),
            (vec![0x9D], "popfq"),
            (vec![0xC8, 0x00, 0x10, 0x00], "enter 0x1000, 0"),
            (vec![0xD7], "xlatb"),
            (vec![0x0F, 0x01, 0xD0], "xgetbv"),
            // The two the deep runs found, both of which reached execution
            // before their rule existed.
            (vec![0x0F, 0xB4, 0x00], "lfs eax, [rax]"),
            (vec![0x48, 0x0F, 0xAB, 0x08], "bts [rax], rcx"),
        ] {
            let mut decoder = Decoder::with_ip(64, &bytes, remu::CODE_BASE, DecoderOptions::NONE);
            let inst = decoder.decode();
            assert_eq!(decoder.last_error(), DecoderError::None, "{what} decodes");
            let regs = InstructionInfoFactory::new()
                .info(&inst)
                .used_registers()
                .to_vec();
            let refused = census_exemption(inst.code()).is_some()
                || REFUSALS.iter().any(|r| (r.applies)(&inst, &regs));
            assert!(refused, "{what} ({:?}) reached execution", inst.code());
        }
    }

    /// And it refuses only what it claims to: an ordinary arithmetic
    /// instruction must survive the filter, or the sampler measures nothing
    /// while every other assertion above stays green.
    #[test]
    fn the_filter_admits_an_ordinary_instruction() {
        for (bytes, what) in [
            (vec![0x48u8, 0x01, 0xD8], "add rax, rbx"),
            (vec![0x48, 0x0F, 0xAF, 0xC3], "imul rax, rbx"),
            (vec![0x66, 0x0F, 0xFE, 0xC1], "paddd xmm0, xmm1"),
            (vec![0xC5, 0xF8, 0x58, 0xC1], "vaddps xmm0, xmm0, xmm1"),
            (vec![0x48, 0x8B, 0x03], "mov rax, [rbx]"),
            (vec![0x50], "push rax"),
        ] {
            let mut decoder = Decoder::with_ip(64, &bytes, remu::CODE_BASE, DecoderOptions::NONE);
            let inst = decoder.decode();
            assert_eq!(decoder.last_error(), DecoderError::None, "{what} decodes");
            assert!(
                census_exemption(inst.code()).is_none(),
                "{what} is census-exempt"
            );
            let regs = InstructionInfoFactory::new()
                .info(&inst)
                .used_registers()
                .to_vec();
            let hit = REFUSALS.iter().find(|r| (r.applies)(&inst, &regs));
            assert!(
                hit.is_none(),
                "{what} was refused as {:?}",
                hit.map(|r| r.label)
            );
        }
    }

    /// Every *known finding* carries the place its defect is already argued,
    /// which is the whole difference between this mechanism and an allowlist.
    #[test]
    fn every_known_finding_names_where_it_is_written_down() {
        for known in KNOWN_FINDINGS {
            assert!(
                known.reason.len() > 200,
                "{}'s reason is a label, not a citation",
                known.label
            );
            assert!(
                known.reason.contains(".rs") || known.reason.contains(".md"),
                "{}'s reason names no file this tree already argues it in, so it is an exception rather than a pointer",
                known.label
            );
        }
    }

    /// Every refusal carries a reason, and none of them is dead.
    ///
    /// The first half is the property `census::Exemption` exists for: a refusal
    /// with no recorded reason is an allowlist. The second is the one a
    /// hand-written filter loses first -- a rule that stopped matching anything
    /// keeps passing forever.
    #[test]
    fn every_refusal_has_a_reason() {
        for rule in REFUSALS {
            assert!(
                rule.reason.len() > 80,
                "{}'s reason is a label, not an argument",
                rule.label
            );
        }
    }

    /// The undefined-flag translation, which is a table between two unrelated
    /// numbering schemes and is therefore exactly the sort of thing that is
    /// silently transposed.
    #[test]
    fn the_undefined_flag_mask_is_translated_and_not_copied() {
        // `shl rax, cl` leaves OF and AF undefined per the SDM, and iced says
        // so. In RFLAGS those are 0x800 and 0x010; in iced's numbering they are
        // 0x001 and 0x008, so a copied mask would name CF and AF instead.
        let bytes = [0x48u8, 0xD3, 0xE0];
        let mut decoder = Decoder::with_ip(64, &bytes, remu::CODE_BASE, DecoderOptions::NONE);
        let inst = decoder.decode();
        assert_eq!(decoder.last_error(), DecoderError::None);
        assert_eq!(undefined_rflags(&inst) & 0x800, 0x800, "OF is undefined");
        assert_eq!(undefined_rflags(&inst) & 0x010, 0x010, "AF is undefined");
        assert_eq!(undefined_rflags(&inst) & 0x001, 0, "CF is not");

        // And an instruction the SDM pins entirely leaves the mask empty.
        let bytes = [0x48u8, 0x01, 0xD8]; // add rax, rbx
        let mut decoder = Decoder::with_ip(64, &bytes, remu::CODE_BASE, DecoderOptions::NONE);
        let inst = decoder.decode();
        assert_eq!(undefined_rflags(&inst), 0);
    }

    /// The shaped stream reaches the maps the uniform one does not. Asserted
    /// rather than asserted-in-prose, because "it reaches VEX" is the whole
    /// argument for the stream existing.
    #[test]
    fn the_shaped_stream_reaches_the_vex_map() {
        let mut rng = Rng::new(1);
        let mut vex = 0;
        for _ in 0..2_000 {
            let bytes = draw_bytes(&mut rng, Stream::Shaped);
            let mut decoder = Decoder::with_ip(64, &bytes, remu::CODE_BASE, DecoderOptions::NONE);
            let inst = decoder.decode();
            if decoder.last_error() == DecoderError::None
                && format!("{:?}", inst.code()).starts_with("VEX_")
            {
                vex += 1;
            }
        }
        assert!(
            vex > 20,
            "only {vex} of 2,000 shaped draws reached the VEX map"
        );
    }
}
