//! **The tail** — the 233 `CODE64` rows the census still called uncovered when
//! the five family waves before this one had finished, and the wave that
//! finishes `CODE64` by *deciding* as much as by covering.
//!
//! The ALU, shift/`CMOV`, EVEX, BMI and vector-VEX batches each took a uniform
//! family and closed it. What was left is not a family: it is `MOV`'s
//! accumulator-and-absolute forms, the twenty-four fence aliases, the
//! bit-string instructions at the widths nothing had run, `DIV` and `IDIV`, the
//! sixteen-bit corners of the stack, the SSE store directions, the `PINSR`/
//! `PEXTR` forms with a 64-bit register operand, `XLAT`, `LAHF` — and a
//! substantial minority for which **no differential case can be written at
//! all**.
//!
//! So the deliverable this file is measured against is P1.12's, not a count:
//!
//! > every one of the 233 is either oracle-covered or carries a named in-tree
//! > exemption.
//!
//! The exemptions this file owns are at the bottom, with their arguments. An
//! exemption here says *a case cannot be written*, never "it is hard" and never
//! "we did not"; the [`Exemption`](crate::census::Exemption) type carries the
//! reason string into the census's own report, and `census.rs`'s two ceilings
//! are what stop one being widened afterwards without anybody deciding to.
//!
//! # `DIV` and `IDIV`, which are the reason this file has a constraint in it
//!
//! They were exempt as "faults inside the stub" until the review took that
//! apart: `INT3` faults on **every** input and nothing can stop it, while a
//! divide faults on a divisor of zero or a quotient that does not fit — two
//! conditions the harness can rule out before either engine sees the state.
//! [`DivPlan`] is that constraint and its header carries the argument in full.
//! The eight `CODE64` rows below are what it buys, and what it does *not* buy
//! is stated there too: the faulting inputs themselves stay out, and remu64's
//! `#DE` path stays hand-written.
//!
//! # The traps this batch actually has, and where each is answered
//!
//! 1. **The `moffs` forms carry a full 64-bit absolute address and have no
//!    ModRM at all.** `A1 <8 bytes>` is `MOV EAX, moffs32`; `8B 04 25 <4
//!    bytes>` is `MOV EAX, [disp32]`, a different encoding that reads the same
//!    byte. An implementation reaching for a ModRM operand would read the
//!    first byte of the *address* as one. So the address has to be a real one
//!    both engines map — [`Harness::data_base`](crate::Harness::data_base)
//!    supplies it, the 64-bit counterpart of the `mode32_data_base` that
//!    `decode.rs` already uses for the absolute-`disp32` cases — and
//!    [`verify_moffs`] pins that the encoding really is the ModRM-less one, by
//!    the displacement *size* rather than by the mnemonic.
//!
//! 2. **`MOVSX` and `MOVZX` differ only in the fill.** A source whose top bit
//!    is clear cannot tell them apart at all: both produce the same answer. The
//!    drawn rows would reach a set top bit on essentially every run, but
//!    "essentially" is what [`the_narrowing_moves_fill_differently`]'s second
//!    half removes — each of its six sequences ORs [`SIGN_BITS`] into the
//!    source first, so bit 7 and bit 15 are set on **every** draw and the two
//!    fills disagree on every draw.
//!
//! 3. **`MOVSXD r16, r/m16` and `MOVSXD r32, r/m32` do not sign-extend at
//!    all** — they are `MOV` with a wrong-looking opcode. The gap list's own
//!    header names them as architecturally distinct rather than another operand
//!    form, and the sign-forced sequences are what separate them from a handler
//!    that extended anyway: `movsxd ebx, ecx` on a negative ECX must leave
//!    RBX's upper half **zero**, not all-ones.
//!
//! 4. **`XCHG` with a memory operand is implicitly `LOCK`ed; with two
//!    registers it is not.** Nothing in this harness observes a lock — one
//!    thread, one core, no contention — so [`xchg_forms`] uses register
//!    operands and this sentence is the whole of what the batch claims about
//!    the lock, which is nothing.
//!
//! 5. **`BTC`/`BTR`/`BTS` with a *memory* operand address a bit string**, whose
//!    offset can exceed the operand size and be negative, moving the effective
//!    address. `bt_family_memory_test.rs` covers the negative-offset floor
//!    shift by hand and the review confirmed it. The rows this file closes are
//!    the *register* forms, where the offset is masked modulo the operand size
//!    instead — so the immediates below are deliberately **larger than the
//!    operand** ([`BIT_OFFSET_16`], [`BIT_OFFSET_32`], [`BIT_OFFSET_64`]), which
//!    is the property the register forms have and the memory forms do not.
//!
//! 6. **`FXSAVE`/`FXRSTOR`'s 512-byte image** is x87 state and belongs with the
//!    rest of it; those four rows are closed in `x87.rs`, beside the argument
//!    about what does and does not cross the oracle boundary.
//!
//! # `CLD` and `STD` are the first rows in this suite that write DF
//!
//! Every other case in this directory takes DF as an input and has to give it
//! back unchanged, which is why `compare` folds DF into the comparison mask
//! unconditionally. These two write it, and the same unconditional line is
//! exactly the check they want — so the comment above it in `main.rs` was
//! corrected rather than the comparison changed.
//!
//! # Naming
//!
//! `seed_for` derives a case's whole RNG stream from its name, so two cases
//! sharing a name draw identical inputs and the second buys nothing. Four such
//! collisions have been found on this branch.
//! [`no_two_cases_in_this_file_share_a_name`] checks this file against itself;
//! the cross-file half is held by every name here naming its operands
//! explicitly in a shape no other roster uses.

#![cfg(test)]

use std::collections::BTreeSet;

use iced_x86::code_asm::*;
use iced_x86::{Code, Decoder, DecoderOptions, OpKind, Register as IcedRegister};

use crate::avx::host_has_avx;
use crate::mode32::host_supports_mode32;
use crate::stack32::verify_codes32;
use crate::{
    AF, BRANCH_NOT_TAKEN, BRANCH_TAKEN, CF, Case, DivPlan, Harness, OF, PF, SF, X87_DST, X87_SRC_A,
    X87_SRC_B, ZF, asm, asm32,
};

// ---------------------------------------------------------------------------
// Shared constants.
// ---------------------------------------------------------------------------

/// Every flag the harness knows about. What an instruction that writes no flag
/// must leave alone — and, for the ones that write *one*, the mask that says
/// the other five are architecturally unaffected rather than undefined.
const ALL: u64 = CF | PF | AF | ZF | SF | OF;

/// The scratch slot most memory operands here address: sixteen-byte aligned,
/// well inside the compared window, and refilled with fresh noise every draw.
const MEM_A: i32 = X87_SRC_A;

/// A second aligned slot, for the cases that read one place and write another.
const MEM_B: i32 = X87_SRC_B;

/// A third, for a destination that must not overlap either source.
const MEM_D: i32 = X87_DST;

/// Deliberately **not** sixteen-byte aligned: the unaligned SSE moves must not
/// need it, an implementation that quietly aligned the address down would read
/// the wrong sixteen bytes — and, since the alignment `#GP` exists in the
/// engine, an implementation that applied the `A` forms' check to the whole
/// family would refuse an encoding the hardware runs. These rows are what says
/// it does not.
const MEM_UNALIGNED: i32 = X87_SRC_A + 1;

/// Every flag but `AF`, for a sequence whose **scaffolding** was the last thing
/// to write the flags and whose subject must not have touched them since.
///
/// Three rosters here are that shape: the sign-forced narrowing moves behind an
/// `or ecx, mask`, and the `LOOP`/`JrCXZ` sequences behind an `and rcx, r11`.
/// In both the last writer is a logical, and the SDM leaves `AF` undefined for
/// the logic family and pins the other five — so five flags are a real
/// preservation check on the instruction under test and one is noise.
///
/// All three said [`defined(0)`](Case::defined) before, which compared none of
/// them, beside a comment claiming `ALL` applied. `MOVSX`, `MOVZX`, `MOVSXD`,
/// `LOOP` and `JrCXZ` write no flags; an implementation that routed any of them
/// through a helper that did would have passed every one of these rows.
const LOGIC_SCAFFOLD: u64 = CF | PF | ZF | SF | OF;

/// `data_base + 0x510`: **sixteen-byte aligned and deliberately not
/// thirty-two-byte aligned**, and where the legacy `A` forms address.
///
/// The narrowest address `MOVAPS`/`MOVAPD`/`MOVDQA` are allowed to name.
/// [`MEM_A`], [`MEM_B`] and [`MEM_D`] are all 32-byte aligned — an accident of
/// where the x87 operand slots landed — so an engine that required 32 bytes of
/// a 128-bit form would run green through every one of them. `faults.rs` owns
/// the direction where these forms must refuse; this is the direction where
/// they must not, and it is the only address in this file that can tell the
/// two apart. See `vex_vector_forms.rs`'s `MIN_ALIGNED_SRC` for the VEX half.
const MEM_HALF: i32 = X87_SRC_A + 16;

/// Offset from the entry RSP that the RSP-based stack operands use. Far enough
/// above the pushes below RSP that the two cannot overlap.
const STACK_SLOT: i32 = 0x40;

/// Bit 7 and bit 15 set. OR-ed into a `MOVSX`/`MOVZX` source so the sign bit of
/// **both** an 8-bit and a 16-bit operand is set on every draw. See trap 2.
const SIGN_BITS: u32 = 0x8080;

/// Bit 15 and bit 31 set, for the `MOVSXD` sources: those forms are 16 and 32
/// bits wide, so the bits that decide whether a handler wrongly extended are
/// higher up than [`SIGN_BITS`] reaches.
const WIDE_SIGN_BITS: u32 = 0x8000_8000u32;

/// A `BT`-family immediate **larger than the 16-bit operand** it is applied to:
/// `19 & 15` is 3. An implementation that did not mask would address bit 19 of
/// a 16-bit register, which does not exist.
const BIT_OFFSET_16: u32 = 19;

/// The same for a 32-bit operand: `37 & 31` is 5.
const BIT_OFFSET_32: u32 = 37;

/// And for a 64-bit one: `70 & 63` is 6.
const BIT_OFFSET_64: u32 = 70;

/// A legal `MXCSR` image that is **not** the one the harness installs: the
/// architectural default `0x1F80` with four sticky exception flags set. The
/// same constant, chosen for the same three reasons, `vex_vector_forms.rs`
/// uses for `VLDMXCSR` — every bit inside this host's `MXCSR_MASK`, every
/// exception mask still set, and the `MXCSR_MODE` bits `compare` requires back
/// unchanged left at the default.
const MXCSR_IMAGE: i32 = 0x1FB5;

/// `RCX` masked down to bit 32 and bit 0, so the four shapes that separate a
/// 64-bit counter from a 32-bit one all appear.
///
/// `counters32.rs` masks to bit 16 and bit 0 because the distinction *there* is
/// ECX against CX. Here it is **RCX against ECX**, one width up, so the shape
/// that matters is a counter whose low thirty-two bits are zero while the
/// register is not — which a drawn RCX essentially never is.
const COUNTER_SHAPE_64: u64 = 0x0000_0001_0000_0001;

/// Index of RBX in a generated state — the divisor of every divide below, and
/// the implicit pointer of `XLAT` and of the memory `POP`s.
const RBX: usize = 3;

/// Index of RBP — `LEAVE`'s implicit frame pointer.
const RBP: usize = 5;

// ---------------------------------------------------------------------------
// The roster type.
// ---------------------------------------------------------------------------

/// One roster entry: a case and the `Code` its bytes claim to be.
///
/// The claim is checked — [`the_roster_covers_the_encodings_it_claims`] decodes
/// every blob back and asserts its last instruction is what the entry says. A
/// roster whose whole subject is *which encoding ran* is worth nothing if
/// nobody checks which encoding ran, and this batch is more exposed to that
/// than most: `movq xmm0, xmm1` and `movq [mem], xmm0` are two different
/// opcodes, `mov cl, bl` assembles as `88` and not `8A`, and `xchg eax, eax` is
/// not `XCHG` at all.
struct Form {
    case: Case,
    code: Code,
}

fn form(case: Case, code: Code) -> Form {
    Form { case, code }
}

/// Run a roster. Every case in this file goes through here or through
/// [`run_wide`].
fn run(forms: Vec<Form>) {
    let mut h = Harness::new();
    h.run_all(forms.into_iter().map(|f| f.case).collect());
    h.finish();
}

/// The same, for a roster whose cases are `.wide()` and therefore need the
/// host's AVX for the stub's own 256-bit transfer — exactly as every
/// `.wide()` case in `avx.rs` and `legacy_sse_wide.rs` does. The instruction
/// under test is legacy SSE and would run on an SSE2 host; the harness that
/// proves it left bits 255:128 alone would not.
fn run_wide(forms: Vec<Form>) {
    if !host_has_avx() {
        return;
    }
    run(forms);
}

/// `[rsp + disp]` as ModRM + SIB + `disp32`, for an opcode whose `/r` field is
/// `reg` — and `[esp + disp]` when the same bytes are read as 32-bit code,
/// which is what the `CODE32` roster at the bottom of this file relies on.
///
/// Hand-built rather than assembled because most of this section's opcodes have
/// no `code_asm` spelling at all — there is no `a.prefetchreserved5(..)` — and
/// because building the ModRM byte here is what makes the `/r` digit visible in
/// the roster beside the `Code` it selects.
fn stack_operand(reg: u8, disp: i32) -> Vec<u8> {
    // mod=10 (disp32), rm=100 (SIB follows); SIB = base RSP, no index, scale 1.
    let mut out = vec![0x84 | (reg << 3), 0x24];
    out.extend_from_slice(&disp.to_le_bytes());
    out
}

/// An opcode followed by an `[rsp + disp]` operand.
fn at_stack(opcode: &[u8], reg: u8, disp: i32) -> Vec<u8> {
    let mut out = opcode.to_vec();
    out.extend(stack_operand(reg, disp));
    out
}

// ---------------------------------------------------------------------------
// 1. The fences and their ModRM aliases.
// ---------------------------------------------------------------------------

/// `LFENCE`, `MFENCE` and `SFENCE`, **and the seven ModRM aliases each**.
///
/// Twenty-four rows and three instructions. `0F AE E8` through `0F AE EF` all
/// decode as `LFENCE` because the encoding's `r/m` field is ignored, and the
/// same for `F0`-`F7` and `F8`-`FF`. That is worth saying in the file rather
/// than letting the count be read as twenty-four instructions: closing one
/// alias closes its siblings for free, and the gap list's own header discounts
/// them before sizing any work.
///
/// What the cases assert is that a fence changes **nothing**: every register,
/// every flag, and every byte of the scratch page has to come back as it went
/// in, on both engines. That is not a trivial claim about a decoder that has to
/// route eight distinct `Code` variants to one handler, which is why every one
/// of the twenty-four is here rather than one per mnemonic.
#[test]
fn the_fences_and_their_aliases_change_nothing() {
    run(fence_forms());
}

/// `0F AE E8` and its seven `r/m`-field aliases, in ModRM order.
const LFENCE_CODES: [Code; 8] = [
    Code::Lfence,
    Code::Lfence_E9,
    Code::Lfence_EA,
    Code::Lfence_EB,
    Code::Lfence_EC,
    Code::Lfence_ED,
    Code::Lfence_EE,
    Code::Lfence_EF,
];

/// `0F AE F0` and its seven aliases.
const MFENCE_CODES: [Code; 8] = [
    Code::Mfence,
    Code::Mfence_F1,
    Code::Mfence_F2,
    Code::Mfence_F3,
    Code::Mfence_F4,
    Code::Mfence_F5,
    Code::Mfence_F6,
    Code::Mfence_F7,
];

/// `0F AE F8` and its seven aliases.
const SFENCE_CODES: [Code; 8] = [
    Code::Sfence,
    Code::Sfence_F9,
    Code::Sfence_FA,
    Code::Sfence_FB,
    Code::Sfence_FC,
    Code::Sfence_FD,
    Code::Sfence_FE,
    Code::Sfence_FF,
];

fn fence_forms() -> Vec<Form> {
    let mut out = Vec::new();
    for (mnemonic, base, codes) in [
        ("lfence", 0xE8u8, LFENCE_CODES),
        ("mfence", 0xF0, MFENCE_CODES),
        ("sfence", 0xF8, SFENCE_CODES),
    ] {
        for (i, code) in codes.into_iter().enumerate() {
            let modrm = base + i as u8;
            out.push(form(
                Case::new(
                    format!("{mnemonic} 0F AE {modrm:02X}"),
                    vec![0x0F, 0xAE, modrm],
                )
                .defined(ALL),
                code,
            ));
        }
    }
    out
}

// ---------------------------------------------------------------------------
// 2. The prefetch hints, the cache-line flushes and the multi-byte NOPs.
// ---------------------------------------------------------------------------

/// The hint instructions, which are the other end of the same idea as the
/// fences: they have an *address* operand and still change no architectural
/// state.
///
/// `PREFETCH`/`PREFETCHW` (`0F 0D /0` and `/1`) and `PREFETCHNTA`/`T0`/`T1`/
/// `T2` (`0F 18 /0`-`/3`) are the documented ones; `0F 0D /3`-`/7` are the five
/// reserved encodings iced names `Prefetchreserved3`-`7`, which the hardware
/// executes as no-ops and remu64 dispatches. `0F 0D /2` (`PREFETCHWT1`) and
/// `0F 18 /6`-`/7` (`PREFETCHIT0`/`IT1`) are **not** here: `isa_surface.expected`
/// does not classify them at all, so running one would make the census's
/// "executed something the surface file does not claim" partition non-empty,
/// which is a real disagreement between two measurements rather than coverage.
///
/// `CLFLUSH` and `CLFLUSHOPT` write no architectural state either, and the
/// scratch-page comparison is what says so.
///
/// The multi-byte `NOP`s take a ModRM operand for the same reason — an
/// instruction that computes an address and then does nothing with it. `NOPW`
/// (`66 90`) and `NOPQ` (`48 90`) are the `XCHG`-with-accumulator encodings
/// that are architecturally no-ops, and are the two that would go wrong if a
/// handler reached the exchange: `48 90` naming RAX twice is still nothing,
/// but a handler that wrote it back at 64 bits would be visible if it were not.
/// `PAUSE` (`F3 90`) is the third.
#[test]
fn the_hints_and_nops_change_nothing() {
    run(hint_forms());
}

fn hint_forms() -> Vec<Form> {
    let mut out = Vec::new();
    for (name, opcode, reg, code) in [
        (
            "prefetch [rsp]",
            &[0x0Fu8, 0x0D][..],
            0u8,
            Code::Prefetch_m8,
        ),
        ("prefetchw [rsp]", &[0x0F, 0x0D], 1, Code::Prefetchw_m8),
        (
            "prefetchreserved3 [rsp]",
            &[0x0F, 0x0D],
            3,
            Code::Prefetchreserved3_m8,
        ),
        (
            "prefetchreserved4 [rsp]",
            &[0x0F, 0x0D],
            4,
            Code::Prefetchreserved4_m8,
        ),
        (
            "prefetchreserved5 [rsp]",
            &[0x0F, 0x0D],
            5,
            Code::Prefetchreserved5_m8,
        ),
        (
            "prefetchreserved6 [rsp]",
            &[0x0F, 0x0D],
            6,
            Code::Prefetchreserved6_m8,
        ),
        (
            "prefetchreserved7 [rsp]",
            &[0x0F, 0x0D],
            7,
            Code::Prefetchreserved7_m8,
        ),
        ("prefetchnta [rsp]", &[0x0F, 0x18], 0, Code::Prefetchnta_m8),
        ("prefetcht0 [rsp]", &[0x0F, 0x18], 1, Code::Prefetcht0_m8),
        ("prefetcht1 [rsp]", &[0x0F, 0x18], 2, Code::Prefetcht1_m8),
        ("prefetcht2 [rsp]", &[0x0F, 0x18], 3, Code::Prefetcht2_m8),
        ("clflush [rsp]", &[0x0F, 0xAE], 7, Code::Clflush_m8),
        ("nop dword [rsp]", &[0x0F, 0x1F], 0, Code::Nop_rm32),
    ] {
        out.push(form(
            Case::new(name, at_stack(opcode, reg, MEM_A)).defined(ALL),
            code,
        ));
    }

    let mut clflushopt = vec![0x66u8];
    clflushopt.extend(at_stack(&[0x0F, 0xAE], 7, MEM_A));
    out.push(form(
        Case::new("clflushopt [rsp]", clflushopt).defined(ALL),
        Code::Clflushopt_m8,
    ));

    let mut nop16 = vec![0x66u8];
    nop16.extend(at_stack(&[0x0F, 0x1F], 0, MEM_A));
    out.push(form(
        Case::new("nop word [rsp]", nop16).defined(ALL),
        Code::Nop_rm16,
    ));

    let mut nop64 = vec![0x48u8];
    nop64.extend(at_stack(&[0x0F, 0x1F], 0, MEM_A));
    out.push(form(
        Case::new("nop qword [rsp]", nop64).defined(ALL),
        Code::Nop_rm64,
    ));

    out.push(form(
        Case::new("nopw (66 90)", vec![0x66, 0x90]).defined(ALL),
        Code::Nopw,
    ));
    out.push(form(
        Case::new("nopq (48 90)", vec![0x48, 0x90]).defined(ALL),
        Code::Nopq,
    ));
    out.push(form(
        Case::new("pause", vec![0xF3, 0x90]).defined(ALL),
        Code::Pause,
    ));
    out
}

// ---------------------------------------------------------------------------
// 3. The flag instructions.
// ---------------------------------------------------------------------------

/// `CLC`, `STC`, `CMC`, `CLD`, `STD` and `LAHF`.
///
/// Every one declares [`ALL`] six arithmetic flags defined, and that is the
/// case rather than a default: `CLC` clears CF and **leaves the other five
/// alone**, which is a claim about five bits an implementation could easily
/// clobber, and a narrower mask would delete it. `gen_state` draws all six into
/// every input, so both engines start from the same distinctive set.
///
/// `CMC` is the one that needs CF to arrive in both states to mean anything,
/// and it does: CF is drawn.
///
/// `CLD` and `STD` write DF, which no other case in this suite does. `compare`
/// folds DF into the mask for every case unconditionally, so these two are
/// compared on it without any change to the comparison — see the module header.
///
/// `LAHF` writes no flag at all; it *reads* five of them into AH, in a layout
/// (`SF ZF 0 AF 0 PF 1 CF`) whose two constant bits are as much of the answer
/// as the five variable ones.
#[test]
fn the_flag_instructions() {
    run(flag_forms());
}

fn flag_forms() -> Vec<Form> {
    vec![
        form(Case::new("clc", vec![0xF8]).defined(ALL), Code::Clc),
        form(Case::new("stc", vec![0xF9]).defined(ALL), Code::Stc),
        form(Case::new("cmc", vec![0xF5]).defined(ALL), Code::Cmc),
        form(Case::new("cld", vec![0xFC]).defined(ALL), Code::Cld),
        form(Case::new("std", vec![0xFD]).defined(ALL), Code::Std),
        form(Case::new("lahf", vec![0x9F]).defined(ALL), Code::Lahf),
    ]
}

// ---------------------------------------------------------------------------
// 4. The accumulator sign-extensions.
// ---------------------------------------------------------------------------

/// `CBW`, `CWDE`, `CDQE` and `CWD`, `CDQ`, `CQO`.
///
/// Two families that look like one. The first three widen the accumulator in
/// place — AL into AX, AX into EAX, EAX into RAX — and the second three fill a
/// *second* register with the sign: AX into DX, EAX into EDX, RAX into RDX.
/// Every one of the six is a different pair of widths, and five of them have a
/// write-back rule on top: `CWDE` writes EAX and must therefore zero bits
/// 63:32, while `CBW` writes AX and must leave them exactly as drawn.
///
/// None writes a flag, so all six declare [`ALL`] defined and the comparison
/// says the flags survived.
#[test]
fn the_accumulator_sign_extensions() {
    run(sign_extension_forms());
}

fn sign_extension_forms() -> Vec<Form> {
    vec![
        form(Case::new("cbw", vec![0x66, 0x98]).defined(ALL), Code::Cbw),
        form(Case::new("cwde", vec![0x98]).defined(ALL), Code::Cwde),
        form(Case::new("cdqe", vec![0x48, 0x98]).defined(ALL), Code::Cdqe),
        form(Case::new("cwd", vec![0x66, 0x99]).defined(ALL), Code::Cwd),
        form(Case::new("cdq", vec![0x99]).defined(ALL), Code::Cdq),
        form(Case::new("cqo", vec![0x48, 0x99]).defined(ALL), Code::Cqo),
    ]
}

// ---------------------------------------------------------------------------
// 5. `MOV`: the absolute-address forms.
// ---------------------------------------------------------------------------

/// The eight `moffs` encodings — `MOV AL, moffs8` through `MOV moffs64, RAX`.
///
/// See trap 1 in the module header for what makes them their own shape. The
/// address is [`Harness::data_base`](crate::Harness::data_base) plus
/// [`MEM_A`]'s offset from the entry RSP, which is a byte inside the compared
/// scratch window in both engines; it is drawn noise on every iteration, so the
/// loads read a real operand and the stores are checked by the byte-for-byte
/// page comparison.
///
/// Four loads and four stores, because the direction is the whole difference
/// between `A0`/`A1` and `A2`/`A3` and an implementation that read the ModRM
/// `reg` field to decide it has no ModRM field to read.
#[test]
fn the_absolute_accumulator_moves() {
    let mut h = Harness::new();
    let abs = h.data_base() + (crate::STACK_OFF as i64 + MEM_A as i64) as u64;
    h.run_all(moffs_forms(abs).into_iter().map(|f| f.case).collect());
    h.finish();
}

/// The roster [`the_absolute_accumulator_moves`] runs, and the assertions'
/// view of it.
///
/// `abs` is a parameter rather than a constant because the oracle's data page
/// is placed at run time by a search for the first free low allocation, so the
/// address is not known until a `Harness` exists. The *encoding* does not
/// depend on its value, which is why the whole-file assertions can build this
/// roster at [`SELF_CHECK_ABS`] and still be checking the bytes that run.
fn moffs_forms(abs: u64) -> Vec<Form> {
    let mut out = Vec::new();
    for (name, prefix, opcode, code) in [
        ("mov al, [moffs8]", &[][..], 0xA0u8, Code::Mov_AL_moffs8),
        ("mov ax, [moffs16]", &[0x66][..], 0xA1, Code::Mov_AX_moffs16),
        ("mov eax, [moffs32]", &[][..], 0xA1, Code::Mov_EAX_moffs32),
        (
            "mov rax, [moffs64]",
            &[0x48][..],
            0xA1,
            Code::Mov_RAX_moffs64,
        ),
        ("mov [moffs8], al", &[][..], 0xA2, Code::Mov_moffs8_AL),
        ("mov [moffs16], ax", &[0x66][..], 0xA3, Code::Mov_moffs16_AX),
        ("mov [moffs32], eax", &[][..], 0xA3, Code::Mov_moffs32_EAX),
        (
            "mov [moffs64], rax",
            &[0x48][..],
            0xA3,
            Code::Mov_moffs64_RAX,
        ),
    ] {
        let mut bytes = prefix.to_vec();
        bytes.push(opcode);
        bytes.extend_from_slice(&abs.to_le_bytes());
        verify_moffs(&bytes, name, code, abs);
        out.push(form(Case::new(name, bytes).defined(ALL), code));
    }
    out
}

/// Pin that a `moffs` blob really is the ModRM-less absolute form.
///
/// The discriminator is the **displacement size**, not the mnemonic and not the
/// address: `MOV EAX, [disp32]` assembles as `8B 04 25 <4 bytes>`, names the
/// same byte, reads the same value, and would agree with the hardware while
/// testing an encoding these cases are not about. Its displacement is four
/// bytes and has a ModRM; a `moffs` operand's is eight and has none. So the
/// assertion is on the eight, and on there being no base and no index register
/// for those eight bytes to have been added to.
///
/// The same shape of check `decode.rs`'s `verify_absolute_operand` makes one
/// bitness down, where the confusion runs the other way: there a `disp32` case
/// has to be kept from sliding into the accumulator short form, and here the
/// short form is the subject.
fn verify_moffs(bytes: &[u8], name: &str, code: Code, abs: u64) {
    let mut decoder = Decoder::with_ip(64, bytes, 0x1000, DecoderOptions::NONE);
    let insn = decoder.decode();
    assert_eq!(
        insn.code(),
        code,
        "{name}: {bytes:02x?} decodes as {:?}, not the encoding it claims",
        insn.code()
    );
    assert_eq!(
        insn.len(),
        bytes.len(),
        "{name}: {bytes:02x?} has bytes left over after the instruction"
    );
    assert_eq!(
        insn.memory_displ_size(),
        8,
        "{name}: a moffs operand carries a full 64-bit address; a four-byte \
         displacement means this assembled as the ModRM disp32 form instead, \
         which is a different encoding that reads the same byte"
    );
    assert_eq!(
        insn.memory_base(),
        IcedRegister::None,
        "{name}: a moffs operand has no base register"
    );
    assert_eq!(
        insn.memory_index(),
        IcedRegister::None,
        "{name}: a moffs operand has no index register"
    );
    assert_eq!(
        insn.memory_displacement64(),
        abs,
        "{name}: the displacement must name the address both engines map"
    );
    let mem_op = u32::from(insn.op0_kind() != OpKind::Memory);
    assert_eq!(
        insn.op_kind(mem_op),
        OpKind::Memory,
        "{name}: one of the two operands has to be the memory one"
    );
}

/// The address the whole-file assertions build the `moffs` roster at.
///
/// Any value works — the encoding is eight bytes of address whatever they hold
/// — and this one is shaped like a real answer (inside the low window
/// `oracle::alloc_low` searches, at [`MEM_A`]'s offset from a page's entry RSP)
/// so that a reader is not misled into thinking the roster runs here.
const SELF_CHECK_ABS: u64 = 0x2000_0000 + 0x500;

// ---------------------------------------------------------------------------
// 6. `MOV`: the narrow immediate and register-to-register forms.
// ---------------------------------------------------------------------------

/// `MOV r8, imm8`, `MOV r16, imm16`, `MOV r/m8, imm8`, and the `8A`/`8B` load
/// direction at 8 and 16 bits.
///
/// The two directions are different opcodes, not a ModRM field: `88` stores a
/// register into `r/m` and `8A` loads one out of it, and `mov cl, bl` assembles
/// as the first. So the load rows take a **memory** source, which is the only
/// spelling that cannot be confused with the store, and the store row
/// (`Mov_rm8_imm8`) takes a memory destination so the page comparison decides
/// it rather than a register.
///
/// The write-back rule is the other half: a 16-bit or 8-bit destination leaves
/// the bits above it exactly as drawn, where a 32-bit one would zero them.
#[test]
fn the_narrow_moves() {
    run(narrow_move_forms());
}

fn narrow_move_forms() -> Vec<Form> {
    vec![
        form(
            Case::new("mov cl, imm8", asm(|a| a.mov(cl, 0xB7u32))).defined(ALL),
            Code::Mov_r8_imm8,
        ),
        form(
            Case::new("mov cx, imm16", asm(|a| a.mov(cx, 0x9C4Du32))).defined(ALL),
            Code::Mov_r16_imm16,
        ),
        form(
            Case::new(
                "mov byte [rsp], imm8",
                asm(|a| a.mov(byte_ptr(rsp + MEM_A), 0x5Au32)),
            )
            .defined(ALL),
            Code::Mov_rm8_imm8,
        ),
        form(
            Case::new(
                "mov cl, byte [rsp]",
                asm(|a| a.mov(cl, byte_ptr(rsp + MEM_A))),
            )
            .defined(ALL),
            Code::Mov_r8_rm8,
        ),
        form(
            Case::new(
                "mov cx, word [rsp]",
                asm(|a| a.mov(cx, word_ptr(rsp + MEM_A))),
            )
            .defined(ALL),
            Code::Mov_r16_rm16,
        ),
    ]
}

// ---------------------------------------------------------------------------
// 7. `MOVSX`, `MOVZX` and `MOVSXD`.
// ---------------------------------------------------------------------------

/// The narrowing moves, and the sequences that make the fill observable.
///
/// Six `Code` rows — `MOVSX` and `MOVZX` each from an 8-bit source into 16
/// bits, from a 16-bit source into 16 bits, and from a 16-bit source into 32
/// bits — plus the two `MOVSXD` forms that do not extend at all.
///
/// **A source whose top bit is clear cannot separate `MOVSX` from `MOVZX`.**
/// The drawn rows would reach a set top bit on essentially every run, and
/// "essentially" is what the second half removes: each sign-forced row ORs
/// [`SIGN_BITS`] (or [`WIDE_SIGN_BITS`] for the `MOVSXD` widths) into the source
/// register first, so the sign bit is set on **every** draw and the two fills
/// disagree on every draw. Those are the cases Rule 4 names.
///
/// `MOVSXD r16, r/m16` and `MOVSXD r32, r/m32` are on the gap list's
/// architecturally-distinct list rather than among the operand forms, and the
/// sign-forced rows are why: `movsxd ebx, ecx` with bit 31 of ECX set must
/// leave RBX's upper half **zero**. A handler that treated `63` as "sign-extend
/// to 64 bits" regardless of operand size fails there and passes everywhere
/// else.
#[test]
fn the_narrowing_moves_fill_differently() {
    run(narrowing_forms());
}

fn narrowing_forms() -> Vec<Form> {
    let plain: [(&str, Vec<u8>, Code); 8] = [
        (
            "movsx bx, cl",
            asm(|a| a.movsx(bx, cl)),
            Code::Movsx_r16_rm8,
        ),
        (
            "movsx bx, cx",
            asm(|a| a.movsx(bx, cx)),
            Code::Movsx_r16_rm16,
        ),
        (
            "movsx ebx, cx",
            asm(|a| a.movsx(ebx, cx)),
            Code::Movsx_r32_rm16,
        ),
        (
            "movzx bx, cl",
            asm(|a| a.movzx(bx, cl)),
            Code::Movzx_r16_rm8,
        ),
        (
            "movzx bx, cx",
            asm(|a| a.movzx(bx, cx)),
            Code::Movzx_r16_rm16,
        ),
        (
            "movzx ebx, cx",
            asm(|a| a.movzx(ebx, cx)),
            Code::Movzx_r32_rm16,
        ),
        (
            "movsxd bx, cx",
            asm(|a| a.movsxd(bx, cx)),
            Code::Movsxd_r16_rm16,
        ),
        (
            "movsxd ebx, ecx",
            asm(|a| a.movsxd(ebx, ecx)),
            Code::Movsxd_r32_rm32,
        ),
    ];

    let mut out = Vec::new();
    for (name, bytes, code) in plain {
        out.push(form(Case::new(name, bytes).defined(ALL), code));
    }

    // The sign-forced half. `or ecx, imm` sets the source's top bit before the
    // instruction reads it, on every draw rather than on 255 in 256 of them.
    for (name, mask, build) in [
        (
            "sign-forced movsx bx, cl",
            SIGN_BITS,
            &(|a: &mut CodeAssembler| a.movsx(bx, cl)) as &dyn Fn(&mut CodeAssembler) -> _,
        ),
        ("sign-forced movsx bx, cx", SIGN_BITS, &|a| a.movsx(bx, cx)),
        ("sign-forced movsx ebx, cx", SIGN_BITS, &|a| {
            a.movsx(ebx, cx)
        }),
        ("sign-forced movzx bx, cl", SIGN_BITS, &|a| a.movzx(bx, cl)),
        ("sign-forced movzx bx, cx", SIGN_BITS, &|a| a.movzx(bx, cx)),
        ("sign-forced movzx ebx, cx", SIGN_BITS, &|a| {
            a.movzx(ebx, cx)
        }),
        ("sign-forced movsxd bx, cx", WIDE_SIGN_BITS, &|a| {
            a.movsxd(bx, cx)
        }),
        ("sign-forced movsxd ebx, ecx", WIDE_SIGN_BITS, &|a| {
            a.movsxd(ebx, ecx)
        }),
    ] {
        let bytes = asm(|a| {
            a.or(ecx, mask as i32)?;
            build(a)
        });
        // The subject is the *last* instruction; the `or` is scaffolding whose
        // own row is covered elsewhere. The comment here used to say
        // "`defined(ALL)` still applies: the `or` writes the flags and the
        // instruction under test must not" — and the code said `defined(0)`,
        // which compares none of them and therefore checks exactly nothing
        // about the instruction under test not writing flags. The comment had
        // the right idea and the wrong mask: `OR` is a logical, so the SDM
        // leaves **AF** undefined after it and the other five are pinned. That
        // is [`LOGIC_SCAFFOLD`], and it is what these rows now compare.
        let code = last_code(&bytes, name);
        out.push(form(Case::new(name, bytes).defined(LOGIC_SCAFFOLD), code));
    }
    out
}

/// The `Code` of the last instruction in a blob, for the sequence rows whose
/// subject is their final instruction.
fn last_code(bytes: &[u8], name: &str) -> Code {
    let mut decoder = Decoder::with_ip(64, bytes, 0x1000, DecoderOptions::NONE);
    let mut last = None;
    while decoder.can_decode() {
        last = Some(decoder.decode());
    }
    last.unwrap_or_else(|| panic!("{name}: assembled to nothing"))
        .code()
}

// ---------------------------------------------------------------------------
// 8. `DIV` and `IDIV`.
// ---------------------------------------------------------------------------

/// The eight divide rows, under the constraint that makes `#DE` architecturally
/// impossible.
///
/// See [`DivPlan`] for the whole argument and for what the constraint removes.
/// The divisor is always RBX, which `gen_state` draws independently of the
/// RDX:RAX dividend, and every flag is left out of the comparison because the
/// SDM leaves all six undefined for both instructions.
///
/// The four widths are four different pairs of implicit registers — AX into
/// AL/AH for the 8-bit form, DX:AX into AX/DX, EDX:EAX into EAX/EDX with a
/// 32-bit write-back that zeroes bits 63:32, RDX:RAX into RAX/RDX — and getting
/// the quotient and the remainder the right way round is exactly what a
/// hand-written expected column cannot check for you.
#[test]
fn the_divides() {
    run(divide_forms());
}

fn divide_forms() -> Vec<Form> {
    let mut out = Vec::new();
    for (name, bytes, code, width, signed) in [
        ("div bl", asm(|a| a.div(bl)), Code::Div_rm8, 8u32, false),
        ("div bx", asm(|a| a.div(bx)), Code::Div_rm16, 16, false),
        ("div ebx", asm(|a| a.div(ebx)), Code::Div_rm32, 32, false),
        ("div rbx", asm(|a| a.div(rbx)), Code::Div_rm64, 64, false),
        ("idiv bl", asm(|a| a.idiv(bl)), Code::Idiv_rm8, 8, true),
        ("idiv bx", asm(|a| a.idiv(bx)), Code::Idiv_rm16, 16, true),
        ("idiv ebx", asm(|a| a.idiv(ebx)), Code::Idiv_rm32, 32, true),
        ("idiv rbx", asm(|a| a.idiv(rbx)), Code::Idiv_rm64, 64, true),
    ] {
        out.push(form(
            Case::new(name, bytes).defined(0).divides(DivPlan {
                width,
                divisor: RBX,
                signed,
            }),
            code,
        ));
    }
    out
}

// ---------------------------------------------------------------------------
// 9. The three-operand `IMUL`s.
// ---------------------------------------------------------------------------

/// `IMUL r16, r/m16, imm16`, `IMUL r16, r/m16, imm8`, `IMUL r32, r/m32, imm8`
/// and `IMUL r64, r/m64, imm32`.
///
/// The `imm8` forms **sign-extend** their immediate to the operand size, which
/// is the whole difference between `6B` and `69` and the reason a positive
/// immediate would test nothing: `0xB4` as an `imm8` is `-76`, and an
/// implementation that zero-extended it would multiply by 180.
///
/// CF and OF are the only flags the SDM defines — both set when the full
/// product does not fit in the destination — and SF, ZF, AF and PF are
/// undefined, so they stay out.
#[test]
fn the_three_operand_multiplies() {
    run(imul_forms());
}

fn imul_forms() -> Vec<Form> {
    vec![
        form(
            Case::new("imul bx, cx, imm16", asm(|a| a.imul_3(bx, cx, 0x9C4Du32))).defined(CF | OF),
            Code::Imul_r16_rm16_imm16,
        ),
        form(
            Case::new("imul bx, cx, imm8", asm(|a| a.imul_3(bx, cx, -76i32))).defined(CF | OF),
            Code::Imul_r16_rm16_imm8,
        ),
        form(
            Case::new("imul ebx, ecx, imm8", asm(|a| a.imul_3(ebx, ecx, -76i32))).defined(CF | OF),
            Code::Imul_r32_rm32_imm8,
        ),
        form(
            Case::new(
                "imul rbx, rcx, imm32",
                asm(|a| a.imul_3(rbx, rcx, -0x5A4B3C2Di32)),
            )
            .defined(CF | OF),
            Code::Imul_r64_rm64_imm32,
        ),
    ]
}

// ---------------------------------------------------------------------------
// 10. The bit-test family at the widths nothing had run.
// ---------------------------------------------------------------------------

/// `BT`, `BTC`, `BTR` and `BTS` — the thirteen rows the census still called
/// uncovered.
///
/// Every one has a **register** destination, which is the case: with a register
/// operand the bit offset is taken modulo the operand size, and the immediates
/// here are deliberately larger than the operand so an implementation that did
/// not mask addresses a bit that does not exist. See trap 5 for why this is
/// pointedly not the memory bit-string behaviour `bt_family_memory_test.rs`
/// already pins.
///
/// CF is the answer — the value of the selected bit *before* the operation —
/// and ZF is unaffected, so both are compared; OF, SF, AF and PF are undefined
/// and are not.
///
/// The register-source rows (`BTC`/`BTR`/`BTS r/m16, r16`) take their offset
/// from a drawn BX, so the whole masked range is reached rather than one fixed
/// bit.
#[test]
fn the_bit_test_family() {
    run(bit_test_forms());
}

/// A bit offset narrowed into `-0x40 ..= 0x3F` — eight bytes either side of the
/// memory operand — for the three rows whose destination is memory.
///
/// `0x7F` then `-0x40` rather than a mask alone because **the sign matters**: a
/// negative offset walks the effective address *backwards*, which is the half of
/// the bit-string rule an implementation that reached for a logical shift
/// instead of an arithmetic one gets wrong, and a mask can only produce
/// non-negative offsets. Bounded because the offset is otherwise a full drawn
/// register, which would name an address neither engine maps — and on the
/// hardware side an unmapped address is not a failed comparison but an access
/// violation inside the stub, which takes the test process down.
const BIT_STRING_SPAN: i32 = 0x7F;
/// The bias that turns that span into a signed one.
const BIT_STRING_BIAS: i32 = 0x40;

fn bit_test_forms() -> Vec<Form> {
    let defined = CF | ZF;
    vec![
        form(
            Case::new("bt cx, 19", asm(|a| a.bt(cx, BIT_OFFSET_16))).defined(defined),
            Code::Bt_rm16_imm8,
        ),
        form(
            Case::new("bt ecx, 37", asm(|a| a.bt(ecx, BIT_OFFSET_32))).defined(defined),
            Code::Bt_rm32_imm8,
        ),
        form(
            Case::new("btc cx, 19", asm(|a| a.btc(cx, BIT_OFFSET_16))).defined(defined),
            Code::Btc_rm16_imm8,
        ),
        form(
            Case::new("btc ecx, 37", asm(|a| a.btc(ecx, BIT_OFFSET_32))).defined(defined),
            Code::Btc_rm32_imm8,
        ),
        form(
            Case::new("btc rcx, 70", asm(|a| a.btc(rcx, BIT_OFFSET_64))).defined(defined),
            Code::Btc_rm64_imm8,
        ),
        form(
            Case::new("btc cx, bx", asm(|a| a.btc(cx, bx))).defined(defined),
            Code::Btc_rm16_r16,
        ),
        form(
            Case::new("btr cx, 19", asm(|a| a.btr(cx, BIT_OFFSET_16))).defined(defined),
            Code::Btr_rm16_imm8,
        ),
        form(
            Case::new("btr ecx, 37", asm(|a| a.btr(ecx, BIT_OFFSET_32))).defined(defined),
            Code::Btr_rm32_imm8,
        ),
        form(
            Case::new("btr rcx, 70", asm(|a| a.btr(rcx, BIT_OFFSET_64))).defined(defined),
            Code::Btr_rm64_imm8,
        ),
        form(
            Case::new("btr cx, bx", asm(|a| a.btr(cx, bx))).defined(defined),
            Code::Btr_rm16_r16,
        ),
        form(
            Case::new("bts cx, 19", asm(|a| a.bts(cx, BIT_OFFSET_16))).defined(defined),
            Code::Bts_rm16_imm8,
        ),
        form(
            Case::new("bts rcx, 70", asm(|a| a.bts(rcx, BIT_OFFSET_64))).defined(defined),
            Code::Bts_rm64_imm8,
        ),
        form(
            Case::new("bts cx, bx", asm(|a| a.bts(cx, bx))).defined(defined),
            Code::Bts_rm16_r16,
        ),
        // The **memory** destination with a register offset, which trap 5
        // above records as deliberately absent from this roster and which no
        // case in this directory has ever built. That exemption is the one
        // shape this task exists to distrust: the register forms mask the
        // offset modulo the operand size, the memory forms do not, so the rows
        // that are here test the *opposite* of the rule the missing rows would
        // test. `bt_family_memory_test.rs` covers the negative-offset floor
        // shift by hand, and a hand-written test is exactly what this project's
        // conventions say an instruction is not "done" on.
        //
        // The preamble narrows RCX into `-0x40 ..= 0x3F`, so the byte
        // displacement `offset >> 3` lands in `-8 ..= 7` and the address walks
        // both ways inside the compared scratch window. `SUB` is the last thing
        // to write the flags before the subject; `BT` then replaces CF and
        // leaves ZF alone, which is the same `CF | ZF` the register rows carry.
        form(
            Case::new(
                "bt [rbx], rcx (bit string)",
                asm(|a| {
                    a.and(rcx, BIT_STRING_SPAN)?;
                    a.sub(rcx, BIT_STRING_BIAS)?;
                    a.bt(qword_ptr(rbx), rcx)
                }),
            )
            .defined(defined)
            .pointing(RBX, MEM_D),
            Code::Bt_rm64_r64,
        ),
        form(
            Case::new(
                "bts [rbx], rcx (bit string)",
                asm(|a| {
                    a.and(rcx, BIT_STRING_SPAN)?;
                    a.sub(rcx, BIT_STRING_BIAS)?;
                    a.bts(qword_ptr(rbx), rcx)
                }),
            )
            .defined(defined)
            .pointing(RBX, MEM_D),
            Code::Bts_rm64_r64,
        ),
        form(
            Case::new(
                "btc [rbx], rcx (bit string)",
                asm(|a| {
                    a.and(rcx, BIT_STRING_SPAN)?;
                    a.sub(rcx, BIT_STRING_BIAS)?;
                    a.btc(qword_ptr(rbx), rcx)
                }),
            )
            .defined(defined)
            .pointing(RBX, MEM_D),
            Code::Btc_rm64_r64,
        ),
    ]
}

// ---------------------------------------------------------------------------
// 11. `XCHG`, `XADD` and `CMPXCHG`.
// ---------------------------------------------------------------------------

/// The read-modify-write family at the widths and forms that were still open.
///
/// `XCHG r16, AX`, `XCHG r32, EAX` and `XCHG r64, RAX` are the one-byte
/// `90+r` encodings, and the middle one carries a rule the other two do not:
/// a 32-bit exchange zeroes bits 63:32 of **both** registers. `XCHG r/m16, r16`
/// is the general `87` form. All four are register-to-register, so none is
/// implicitly locked — see trap 4.
///
/// `CMPXCHG` needs its comparand to match sometimes and differ sometimes, or
/// half of it is never tested. The 16-bit register row gets that for free:
/// `gen_state` deliberately *relates* RAX and RBX, so `cmpxchg bx, cx` — which
/// compares AX against BX — reaches equality on a substantial fraction of
/// draws. The two wide memory rows do not, so each appears twice: once alone,
/// where the comparand is drawn noise and the compare essentially always fails,
/// and once behind a two-instruction preamble that stores the comparand into
/// the memory operand first, where it always succeeds.
///
/// `CMPXCHG8B`/`CMPXCHG16B` affect ZF and nothing else — and "nothing else"
/// is the SDM's *unaffected*, not its *undefined*: "the CF, PF, AF, SF, and OF
/// flags are unaffected". Those five are therefore pinned by preservation and
/// belong in the comparison, which is why these four rows say `ALL` rather than
/// the `defined(ZF)` they used to. `defined(ZF)` read the sentence as licence to
/// stop comparing five flags the architecture guarantees, and a handler that
/// reached for the shared arithmetic flag update — which is what every other
/// compare in this engine does — would have rewritten all five and passed.
/// Measured on the host, entering `cmpxchg8b` with all six flags set: CF, PF,
/// AF, SF and OF came out set on both the matching and the mismatching draw,
/// and only ZF moved. `CMPXCHG r/m16, r16` sets the whole arithmetic set from
/// its comparison, and keeps the default.
///
/// The two `CMPXCHG16B` rows are **not** here: they are
/// [`the_wide_compare_exchange`], behind this host's `CX16` bit.
#[test]
fn the_exchange_family() {
    run(xchg_forms());
}

/// How many `CMPXCHG16B` cases skipped for lack of the host feature. Same
/// reasoning as `AVX_SKIPPED` in `avx.rs`: a skip that leaves no trace is a run
/// that verified nothing and said so nowhere.
static CX16_SKIPPED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Whether this host can execute `CMPXCHG16B` at all.
///
/// The wave that wrote these rows left them ungated on the argument that
/// anything with AVX has `CX16`. That is true of silicon and false of a
/// **virtual machine**, where `CX16` can be masked out of the guest's CPUID
/// while AVX is passed through — and there the missing bit is not a skipped
/// case but `#UD` inside the stub, which takes the whole test binary down. The
/// failure is loud, and it is also uninformative: cargo reports a process that
/// died, not an instruction this host cannot run. The gate is what turns it
/// back into a sentence.
fn host_has_cmpxchg16b() -> bool {
    cx16_check(
        std::arch::is_x86_feature_detected!("cmpxchg16b"),
        std::env::var("REMU64_REQUIRE_CMPXCHG16B").as_deref() == Ok("1"),
    )
}

/// The decision behind the above, taking its inputs as arguments so the
/// strict-mode panic path can be exercised on a host that *has* the feature —
/// there is otherwise no way to prove that path works. Mirrors `adx_check` in
/// `cases.rs`.
fn cx16_check(present: bool, strict: bool) -> bool {
    if present {
        return true;
    }
    CX16_SKIPPED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if strict {
        panic!(
            "REMU64_REQUIRE_CMPXCHG16B=1 but this host reports no CX16 support: \
             the CMPXCHG16B comparisons in this test did not run, so it verified \
             nothing"
        );
    }
    eprintln!("skipping: this host has no CX16, so those cases cannot run");
    false
}

#[cfg(test)]
mod cx16_check_tests {
    use super::*;

    /// The gate answers yes when the feature is present, whatever strict mode
    /// says, and no when it is absent and strict mode is off.
    #[test]
    fn the_gate_follows_the_feature_bit() {
        assert!(cx16_check(true, false));
        assert!(cx16_check(true, true));
        assert!(!cx16_check(false, false));
    }

    /// And strict mode turns an absent feature into a failure rather than a
    /// silent skip — which is the whole point of the variable.
    #[test]
    fn strict_mode_refuses_to_skip() {
        let caught = std::panic::catch_unwind(|| cx16_check(false, true));
        assert!(caught.is_err(), "strict mode must panic rather than skip");
    }
}

/// The 128-bit compare-exchange, behind its own CPUID bit.
///
/// Its own test rather than two rows inside [`the_exchange_family`] so that a
/// host without `CX16` loses two cases instead of the whole exchange roster.
/// See [`host_has_cmpxchg16b`] for why the bit is asked about at all.
#[test]
fn the_wide_compare_exchange() {
    if !host_has_cmpxchg16b() {
        return;
    }
    run(cmpxchg16b_forms());
}

fn xchg_forms() -> Vec<Form> {
    vec![
        form(
            Case::new("xchg cx, ax", asm(|a| a.xchg(cx, ax))).defined(ALL),
            Code::Xchg_r16_AX,
        ),
        form(
            Case::new("xchg ecx, eax", asm(|a| a.xchg(ecx, eax))).defined(ALL),
            Code::Xchg_r32_EAX,
        ),
        form(
            Case::new("xchg rcx, rax", asm(|a| a.xchg(rcx, rax))).defined(ALL),
            Code::Xchg_r64_RAX,
        ),
        form(
            Case::new("xchg bx, cx", asm(|a| a.xchg(bx, cx))).defined(ALL),
            Code::Xchg_rm16_r16,
        ),
        form(
            Case::new("xadd bx, cx", asm(|a| a.xadd(bx, cx))),
            Code::Xadd_rm16_r16,
        ),
        // The read-modify-write trio with a **memory destination whose address
        // register is the other operand**. This is the arrangement in which the
        // order of the two writes stops being a private detail of the handler:
        // write SRC first and the address register is gone before the store is
        // aimed, so a handler that recomputes the effective address writes to
        // wherever the old memory contents happen to point. Hardware resolves
        // the address once, up front, and `b26880b` is the commit whose fix had
        // to say so in both directions — SRC first for a register destination,
        // DEST first for a memory one — with nothing in this directory able to
        // check the memory half.
        //
        // Measured on the host, with RBX pointing at a cell holding 0x10:
        //   xadd    [rbx], rbx  ->  rbx = 0x10,  cell = addr + 0x10
        //   xchg    [rbx], rbx  ->  rbx = 0xAB,  cell = addr
        //   cmpxchg [rbx], rbx  (RAX = 0, cell = 0x10) -> RAX = 0x10, cell
        //                       unchanged, RBX unchanged, ZF clear
        //
        // Trap 4 above is still the whole of what these claim about the
        // implicit `LOCK` on a memory `XCHG`, which is nothing: one thread, one
        // core, nothing here observes a lock. What they claim is the address.
        form(
            Case::new("xadd [rbx], rbx", asm(|a| a.xadd(qword_ptr(rbx), rbx))).pointing(RBX, MEM_D),
            Code::Xadd_rm64_r64,
        ),
        form(
            Case::new("xchg [rbx], rbx", asm(|a| a.xchg(qword_ptr(rbx), rbx)))
                .defined(ALL)
                .pointing(RBX, MEM_D),
            Code::Xchg_rm64_r64,
        ),
        form(
            Case::new(
                "cmpxchg [rbx], rbx (mismatching)",
                asm(|a| a.cmpxchg(qword_ptr(rbx), rbx)),
            )
            .pointing(RBX, MEM_D),
            Code::Cmpxchg_rm64_r64,
        ),
        // And the same with the comparand planted, so the equal branch is taken
        // on every draw instead of essentially never — the same two-row shape,
        // and for the same reason, as the `CMPXCHG8B` pair below.
        form(
            Case::new(
                "cmpxchg [rbx], rbx (matching)",
                asm(|a| {
                    a.mov(qword_ptr(rbx), rax)?;
                    a.cmpxchg(qword_ptr(rbx), rbx)
                }),
            )
            .pointing(RBX, MEM_D),
            Code::Cmpxchg_rm64_r64,
        ),
        form(
            Case::new("cmpxchg bx, cx", asm(|a| a.cmpxchg(bx, cx))),
            Code::Cmpxchg_rm16_r16,
        ),
        form(
            Case::new(
                "cmpxchg8b [rsp] (mismatching)",
                asm(|a| a.cmpxchg8b(qword_ptr(rsp + MEM_A))),
            )
            .defined(ALL),
            Code::Cmpxchg8b_m64,
        ),
        form(
            Case::new(
                "cmpxchg8b [rsp] (matching)",
                asm(|a| {
                    a.mov(dword_ptr(rsp + MEM_A), eax)?;
                    a.mov(dword_ptr(rsp + MEM_A + 4), edx)?;
                    a.cmpxchg8b(qword_ptr(rsp + MEM_A))
                }),
            )
            .defined(ALL),
            Code::Cmpxchg8b_m64,
        ),
    ]
}

fn cmpxchg16b_forms() -> Vec<Form> {
    vec![
        form(
            Case::new(
                "cmpxchg16b [rsp] (mismatching)",
                asm(|a| a.cmpxchg16b(xmmword_ptr(rsp + MEM_A))),
            )
            .defined(ALL),
            Code::Cmpxchg16b_m128,
        ),
        form(
            Case::new(
                "cmpxchg16b [rsp] (matching)",
                asm(|a| {
                    a.mov(qword_ptr(rsp + MEM_A), rax)?;
                    a.mov(qword_ptr(rsp + MEM_A + 8), rdx)?;
                    a.cmpxchg16b(xmmword_ptr(rsp + MEM_A))
                }),
            )
            .defined(ALL),
            Code::Cmpxchg16b_m128,
        ),
    ]
}

// ---------------------------------------------------------------------------
// 12. The stack forms.
// ---------------------------------------------------------------------------

/// `PUSH`/`POP` at the widths and operand kinds nothing had run, and the frame
/// pair.
///
/// The sixteen-bit stack forms are on the gap list's architecturally-distinct
/// list, and they are: in 64-bit mode a `66`-prefixed push moves RSP by **two**
/// and writes two bytes, leaving the stack pointer at an odd alignment that
/// nothing else in this suite produces. The scratch-page comparison is what
/// decides how many bytes moved, and RSP itself is what decides how far.
///
/// `PUSH r/m` and `POP r/m` are the `FF /6` and `8F /0` forms with a memory
/// operand rather than a register, which is a different address computation
/// entirely. Two of them use **RBX** as the base — pointed at the scratch page
/// by [`Case::pointing`](crate::Case::pointing) — and one uses RSP, which is
/// the interesting one: for `POP` with an RSP-based memory operand the
/// architecture computes the address from the stack pointer *after* the pop has
/// incremented it, and getting that wrong moves the store eight bytes.
///
/// `LEAVE` needs a frame pointer that points somewhere real, so RBP is aimed at
/// the scratch page the same way.
///
/// # `ENTER` at three nesting levels, because one of them was invisible
///
/// The batch that wrote these rows used `imm8 = 0` in both, and the review
/// found what that hid: `execute_enter` refused **every** other level with
/// `UnsupportedInstruction`, so two rows counted oracle-covered while
/// thirty-one of each one's thirty-two immediates were a live refusal nothing
/// could see. That is the `VPBROADCAST` failure mode — "covered" meaning "one
/// input works" — reproduced inside the wave written to close it.
///
/// The fix was to implement the nesting rather than to document the refusal;
/// it is about fifteen lines of `control_flow.rs` and the SDM specifies it
/// exactly. **Three levels per width, and each is a different code path:**
///
/// * **0** — push the frame pointer, take it, subtract the immediate. No
///   display at all.
/// * **1** — the display's copy loop runs `level - 1` times, so at 1 it does
///   not run, and yet the new frame pointer is still pushed a second time. A
///   level-1 row alone would not see the loop; without a level-1 row, an
///   implementation that pushed the second copy only above 1 would pass.
/// * **3** — the copy loop runs twice, reading two saved frame pointers through
///   the **caller's** RBP and pushing each. Which is why `ENTER`'s rows aim RBP
///   at the scratch page the way `LEAVE`'s do: at any level above 1 it is a
///   memory operand, and the bytes it reads are drawn noise both engines were
///   handed.
///
/// Both widths run all three. The `66`-prefixed form walks **BP** rather than
/// RBP down the display, and the hardware is what settled that its addresses
/// are still formed from the full register — the level-3 `enterw` row is that
/// measurement.
///
/// None of these writes a flag.
#[test]
fn the_stack_forms() {
    run(stack_forms());
}

fn stack_forms() -> Vec<Form> {
    vec![
        form(
            Case::new("push cx", asm(|a| a.push(cx))).defined(ALL),
            Code::Push_r16,
        ),
        form(
            Case::new("pop cx", asm(|a| a.pop(cx))).defined(ALL),
            Code::Pop_r16,
        ),
        form(
            Case::new(
                "push word [rsp+0x40]",
                asm(|a| a.push(word_ptr(rsp + STACK_SLOT))),
            )
            .defined(ALL),
            Code::Push_rm16,
        ),
        form(
            Case::new("pop word [rbx]", asm(|a| a.pop(word_ptr(rbx))))
                .defined(ALL)
                .pointing(RBX, MEM_D),
            Code::Pop_rm16,
        ),
        form(
            Case::new(
                "push qword [rsp+0x40]",
                asm(|a| a.push(qword_ptr(rsp + STACK_SLOT))),
            )
            .defined(ALL),
            Code::Push_rm64,
        ),
        form(
            Case::new("pop qword [rbx]", asm(|a| a.pop(qword_ptr(rbx))))
                .defined(ALL)
                .pointing(RBX, MEM_D),
            Code::Pop_rm64,
        ),
        form(
            Case::new(
                "pop qword [rsp+0x40]",
                asm(|a| a.pop(qword_ptr(rsp + STACK_SLOT))),
            )
            .defined(ALL),
            Code::Pop_rm64,
        ),
        form(
            Case::new("push imm16", vec![0x66, 0x68, 0x4D, 0x9C]).defined(ALL),
            Code::Push_imm16,
        ),
        form(
            Case::new("pushq imm8", vec![0x6A, 0xB4]).defined(ALL),
            Code::Pushq_imm8,
        ),
        form(
            Case::new("pushw imm8", vec![0x66, 0x6A, 0xB4]).defined(ALL),
            Code::Pushw_imm8,
        ),
        form(
            Case::new("leaveq", vec![0xC9])
                .defined(ALL)
                .pointing(RBP, MEM_D),
            Code::Leaveq,
        ),
        // **This case covers the row and cannot cover one of its two rules**,
        // which is worth saying beside it rather than leaving to be
        // rediscovered. `LEAVE` copies `(E/R)SP <- (E/R)BP` at the
        // **stack-address** size and pops at the **operand** size, and remu64
        // used one width for both — a shipped bug this case was green through
        // for its whole life. `pointing` puts RBP at a fixed offset from the
        // entry RSP inside a data region `VirtualAlloc` hands back 64 KiB
        // aligned, so RSP and RBP agree on every bit above bit 15 and a 16-bit
        // and a 64-bit copy give the same answer on every draw. Separating them
        // needs RBP and RSP in different 64 KiB blocks, which sends the wrong
        // behaviour to an address the stub has not mapped — an access violation
        // that takes the test process down, the same wall `oracle.rs`'s "faults
        // inside the stub" exemption names. So the rule is pinned by hand, in
        // `tests/enter_leave_operand_size_test.rs`, where the wrong answer can
        // be arranged to be a value instead of a fault.
        form(
            Case::new("leavew", vec![0x66, 0xC9])
                .defined(ALL)
                .pointing(RBP, MEM_D),
            Code::Leavew,
        ),
        form(
            Case::new("enterq 0x20, 0", vec![0xC8, 0x20, 0x00, 0x00]).defined(ALL),
            Code::Enterq_imm16_imm8,
        ),
        form(
            Case::new("enterw 0x20, 0", vec![0x66, 0xC8, 0x20, 0x00, 0x00]).defined(ALL),
            Code::Enterw_imm16_imm8,
        ),
        form(
            Case::new("enterq 0x20, 1", vec![0xC8, 0x20, 0x00, 0x01])
                .defined(ALL)
                .pointing(RBP, MEM_D),
            Code::Enterq_imm16_imm8,
        ),
        form(
            Case::new("enterq 0x20, 3", vec![0xC8, 0x20, 0x00, 0x03])
                .defined(ALL)
                .pointing(RBP, MEM_D),
            Code::Enterq_imm16_imm8,
        ),
        form(
            Case::new("enterw 0x20, 1", vec![0x66, 0xC8, 0x20, 0x00, 0x01])
                .defined(ALL)
                .pointing(RBP, MEM_D),
            Code::Enterw_imm16_imm8,
        ),
        form(
            Case::new("enterw 0x20, 3", vec![0x66, 0xC8, 0x20, 0x00, 0x03])
                .defined(ALL)
                .pointing(RBP, MEM_D),
            Code::Enterw_imm16_imm8,
        ),
    ]
}

// ---------------------------------------------------------------------------
// 13. The counter branches, in 64-bit mode.
// ---------------------------------------------------------------------------

/// `LOOP`, `LOOPE`, `LOOPNE`, `JRCXZ` and `JECXZ` — the 64-bit twins of what
/// `counters32.rs` runs one mode down.
///
/// A bare `E2` counts in **RCX** here and a `67`-prefixed one counts in ECX, so
/// the two widths this file has to separate are one step up from that file's
/// ECX-against-CX. The shape that separates them is a counter whose low
/// thirty-two bits are zero while the register is not, and a drawn RCX
/// essentially never is — so each sequence masks the drawn counter down to
/// [`COUNTER_SHAPE_64`], bit 32 and bit 0:
///
/// ```text
///     mov  r11, 0x1_0000_0001
///     and  rcx, r11
///     cmp  rax, rbx            ; LOOPE/LOOPNE only
///     [67] <loop or jrcxz> taken
///     mov  r15, NOT_TAKEN
///     jmp  end
/// taken:
///     mov  r15, TAKEN
/// end:
/// ```
///
/// The counter is still *drawn* — the mask keeps two of its bits rather than
/// replacing them — and each of the four shapes appears on roughly a quarter of
/// draws. `0x1_0000_0000` is the one that matters: `JRCXZ` must not branch on
/// it and `JECXZ` must, and `LOOP` must leave `0xFFFF_FFFF` behind rather than
/// `0x1_FFFF_FFFF`.
///
/// The `cmp` is there for `LOOPE`/`LOOPNE` and only for them: the `AND` that
/// shapes the counter also writes ZF, and a ZF derived from the counter would
/// correlate the flag those two read with the count they test. `counters32.rs`
/// makes the same argument and installs the same independent comparison.
///
/// R15 is the harness's witness register, so a disagreement is reported as a branch
/// disagreement and the harness refuses a case whose draws only ever went one
/// way.
#[test]
fn the_counter_branches() {
    run(counter_forms());
}

/// Assemble the module's counter sequence around one branch instruction.
///
/// `prefix67` is emitted as a raw byte rather than encoded, because `code_asm`
/// has no width-selecting spelling of `LOOP`. Inserting it there is safe for
/// the displacement — every byte at or after the insertion point moves
/// together, the branch target included — and the roster's decode check is what
/// verifies the result rather than trusting it.
fn counter_sequence(
    prefix67: bool,
    reads_zf: bool,
    branch: impl FnOnce(&mut CodeAssembler, CodeLabel) -> Result<(), IcedError>,
) -> Vec<u8> {
    asm(|a| {
        let mut taken = a.create_label();
        let mut end = a.create_label();

        a.mov(r11, COUNTER_SHAPE_64)?;
        a.and(rcx, r11)?;
        if reads_zf {
            a.cmp(rax, rbx)?;
        }
        if prefix67 {
            a.db(&[0x67])?;
        }
        branch(a, taken)?;
        a.mov(r15, BRANCH_NOT_TAKEN)?;
        a.jmp(end)?;
        a.set_label(&mut taken)?;
        a.mov(r15, BRANCH_TAKEN)?;
        a.set_label(&mut end)?;
        a.zero_bytes()
    })
}

fn counter_forms() -> Vec<Form> {
    let mut out = Vec::new();
    for (name, code, prefix67, reads_zf, build) in [
        (
            "loop rcx",
            Code::Loop_rel8_64_RCX,
            false,
            false,
            &(|a: &mut CodeAssembler, l: CodeLabel| a.loop_(l))
                as &dyn Fn(&mut CodeAssembler, CodeLabel) -> Result<(), IcedError>,
        ),
        (
            "loop ecx (67)",
            Code::Loop_rel8_64_ECX,
            true,
            false,
            &|a, l| a.loop_(l),
        ),
        (
            "loope rcx",
            Code::Loope_rel8_64_RCX,
            false,
            true,
            &|a, l| a.loope(l),
        ),
        (
            "loope ecx (67)",
            Code::Loope_rel8_64_ECX,
            true,
            true,
            &|a, l| a.loope(l),
        ),
        (
            "loopne rcx",
            Code::Loopne_rel8_64_RCX,
            false,
            true,
            &|a, l| a.loopne(l),
        ),
        (
            "loopne ecx (67)",
            Code::Loopne_rel8_64_ECX,
            true,
            true,
            &|a, l| a.loopne(l),
        ),
        ("jrcxz", Code::Jrcxz_rel8_64, false, false, &|a, l| {
            a.jrcxz(l)
        }),
        ("jecxz (67)", Code::Jecxz_rel8_64, true, false, &|a, l| {
            a.jrcxz(l)
        }),
    ] {
        let bytes = counter_sequence(prefix67, reads_zf, build);
        out.push(form(
            Case::new(name, bytes).branch().defined(LOGIC_SCAFFOLD),
            code,
        ));
    }
    out
}

// ---------------------------------------------------------------------------
// 14. `JMP rel32`.
// ---------------------------------------------------------------------------

/// The near jump with a 32-bit displacement, which `code_asm` will never emit
/// on its own: asked to jump five bytes forward it picks the `rel8` form, whose
/// row is already covered.
///
/// Two cases, because a displacement of zero and a displacement that skips
/// something are different claims. The first is the whole blob — a `rel32` of
/// zero has to fall through to the next byte, and an implementation that added
/// the displacement before advancing past the instruction would land five bytes
/// short. The second skips a `mov ecx, imm32`, so a jump that did not happen is
/// visible in ECX rather than only in the stop address.
#[test]
fn the_near_jump_with_a_wide_displacement() {
    run(near_jump_forms());
}

fn near_jump_forms() -> Vec<Form> {
    vec![
        form(
            Case::new("jmp rel32 +0", vec![0xE9, 0x00, 0x00, 0x00, 0x00]).defined(ALL),
            Code::Jmp_rel32_64,
        ),
        form(
            Case::new(
                "jmp rel32 over mov ecx",
                vec![0xE9, 0x05, 0x00, 0x00, 0x00, 0xB9, 0xEF, 0xBE, 0xAD, 0xDE],
            )
            .defined(ALL),
            Code::Jmp_rel32_64,
        ),
    ]
}

// ---------------------------------------------------------------------------
// 15. The odds and ends.
// ---------------------------------------------------------------------------

/// `LEA` at the two truncating widths, `LZCNT`/`TZCNT` at sixteen bits, `NOT
/// r/m16`, and `XLAT`.
///
/// `LEA r16, m` and `LEA r32, m` compute the full 64-bit effective address and
/// then **truncate it to the operand size** — they are on the gap list's
/// architecturally-distinct list for that reason, and the address they compute
/// here is the oracle's data page, which both engines are handed the same value
/// for.
///
/// `LZCNT`/`TZCNT r16` are the width the 32- and 64-bit rows in `cases.rs` do
/// not reach. They are not gated on a CPUID bit, exactly as those rows are not:
/// without the feature `F3 0F BD` decodes as `BSR` and gives a different answer,
/// which would be a red case rather than a dead process. That is the existing
/// precedent in this directory rather than a new decision, and it is stated
/// here rather than assumed.
///
/// `XLAT` reads `DS:[RBX + AL]` and names neither operand, so RBX is aimed at
/// the scratch page by [`Case::pointing`](crate::Case::pointing) — the same
/// mechanism `MASKMOVDQU` needs, and for the same reason: a drawn RBX names an
/// address neither engine maps, and on the hardware side that is not a failed
/// comparison but an access violation inside the stub. AL is drawn over the
/// whole byte range, and 256 bytes from [`MEM_A`] is still inside the compared
/// window.
#[test]
fn the_odds_and_ends() {
    run(odds_and_ends_forms());
}

fn odds_and_ends_forms() -> Vec<Form> {
    vec![
        form(
            Case::new(
                "lea bx, [rsp+0x40]",
                asm(|a| a.lea(bx, word_ptr(rsp + STACK_SLOT))),
            )
            .defined(ALL),
            Code::Lea_r16_m,
        ),
        form(
            Case::new(
                "lea ebx, [rsp+0x40]",
                asm(|a| a.lea(ebx, dword_ptr(rsp + STACK_SLOT))),
            )
            .defined(ALL),
            Code::Lea_r32_m,
        ),
        form(
            Case::new("lzcnt bx, cx", asm(|a| a.lzcnt(bx, cx))).defined(CF | ZF),
            Code::Lzcnt_r16_rm16,
        ),
        form(
            Case::new("tzcnt bx, cx", asm(|a| a.tzcnt(bx, cx))).defined(CF | ZF),
            Code::Tzcnt_r16_rm16,
        ),
        form(
            Case::new("not bx", asm(|a| a.not(bx))).defined(ALL),
            Code::Not_rm16,
        ),
        form(
            Case::new("xlat", vec![0xD7])
                .defined(ALL)
                .pointing(RBX, MEM_A),
            Code::Xlat_m8,
        ),
        // The three rows X9 promoted from scaffolding to subject. None was in
        // the original gap batch — the census called all three covered — and
        // all three were covered only *inside somebody else's blob*, which
        // X9's twin rule declines to lean a `CODE32` row on. A case's own blob
        // here closes a `CODE64` solo row and its `CODE32` twin at once, which
        // is a better outcome than a second `CODE32` case would have been.
        form(
            // `66 C7 /0 iw`, written out because the assembler prefers the
            // shorter `B8+r` form and that is `Mov_r16_imm16`, a different row.
            Case::new("mov bx, imm16 (C7 /0)", vec![0x66, 0xC7, 0xC3, 0x0D, 0xF0]).defined(ALL),
            Code::Mov_rm16_imm16,
        ),
        form(
            Case::new("pushfw alone", vec![0x66, 0x9C]).defined(ALL),
            Code::Pushfw,
        ),
        // `FWAIT`, alone. It checks for a pending unmasked x87 exception and
        // there is never one here, so what a case compares is that both engines
        // did nothing at all — which is the whole content of the row, and is
        // not what `x87.rs` tests, where every `9B` is folded into a sequence
        // whose subject is the instruction after it.
        form(Case::new("fwait", vec![0x9B]).defined(ALL), Code::Wait),
    ]
}

// ---------------------------------------------------------------------------
// 16. The SSE data-transfer directions.
// ---------------------------------------------------------------------------

/// The store direction of the aligned and unaligned packed moves, the
/// `MOVD`/`MOVQ` transfers between an XMM register and a GPR, and the two
/// `MOVQ` forms that move sixty-four bits between XMM registers or memory.
///
/// Every case is `.wide()`, which is not decoration here: these are **legacy**
/// SSE encodings, so the ones that write an XMM register must leave bits
/// 255:128 of the corresponding YMM exactly as they found them, and the ones
/// that write memory must leave the register alone entirely.
/// `legacy_sse_wide.rs` argues that mechanism at length and this is one more
/// family under it.
///
/// The `U` rows use a **deliberately unaligned** address ([`MEM_UNALIGNED`]),
/// which is the whole difference between `MOVDQU` and `MOVDQA`: an
/// implementation that aligned the address down would read the wrong sixteen
/// bytes, and one that raised the `A` forms' `#GP` here would refuse an
/// encoding the hardware runs. Neither could be seen from an aligned address.
///
/// The `A` rows use [`MEM_HALF`] — 16-byte aligned and **not** 32-byte
/// aligned. That is the other half of the same argument, added when the
/// alignment `#GP` was implemented: `faults.rs` says these encodings refuse a
/// misaligned operand, and something has to say they still *accept* the
/// narrowest one they are allowed to name. Every other aligned slot in this
/// file is 32-byte aligned, so an engine that demanded 32 bytes of a 128-bit
/// form would have passed all of them.
///
/// `MOVQ xmm, xmm/m64` (`F3 0F 7E`) **zeroes bits 127:64** of its destination
/// while `MOVQ xmm/m64, xmm` (`66 0F D6`) is a store that zeroes nothing —
/// which is why both directions are here rather than one standing for the pair.
#[test]
fn the_sse_transfer_directions() {
    run_wide(sse_transfer_forms());
}

fn sse_transfer_forms() -> Vec<Form> {
    vec![
        form(
            Case::new(
                "movaps [rsp], xmm0",
                asm(|a| a.movaps(xmmword_ptr(rsp + MEM_HALF), xmm0)),
            )
            .defined(ALL)
            .wide(),
            Code::Movaps_xmmm128_xmm,
        ),
        form(
            Case::new(
                "movapd [rsp], xmm0",
                asm(|a| a.movapd(xmmword_ptr(rsp + MEM_HALF), xmm0)),
            )
            .defined(ALL)
            .wide(),
            Code::Movapd_xmmm128_xmm,
        ),
        form(
            Case::new(
                "movdqa [rsp], xmm0",
                asm(|a| a.movdqa(xmmword_ptr(rsp + MEM_HALF), xmm0)),
            )
            .defined(ALL)
            .wide(),
            Code::Movdqa_xmmm128_xmm,
        ),
        // The load direction of the same three. `sse_move_128` asks for the
        // alignment separately on its load arm and on its store arm, so the
        // store rows above pin one literal and these pin the other; without
        // them a requirement of 32 on the load path alone would be green
        // everywhere.
        //
        // The `Code` rows themselves were already covered, and by their
        // *register* shape: `floats.rs`'s `movaps` case is `movaps xmm0, xmm1`,
        // which is the same `Movaps_xmm_xmmm128` because the r/m operand
        // covers both. So these three add no row to the census — what they add
        // is the memory shape of a row whose register shape stood for it.
        form(
            Case::packed(
                "movaps xmm0, [rsp]",
                32,
                asm(|a| a.movaps(xmm0, xmmword_ptr(rsp + MEM_HALF))),
            )
            .defined(ALL)
            .wide(),
            Code::Movaps_xmm_xmmm128,
        ),
        form(
            Case::packed(
                "movapd xmm0, [rsp]",
                32,
                asm(|a| a.movapd(xmm0, xmmword_ptr(rsp + MEM_HALF))),
            )
            .defined(ALL)
            .wide(),
            Code::Movapd_xmm_xmmm128,
        ),
        form(
            Case::packed(
                "movdqa xmm0, [rsp]",
                32,
                asm(|a| a.movdqa(xmm0, xmmword_ptr(rsp + MEM_HALF))),
            )
            .defined(ALL)
            .wide(),
            Code::Movdqa_xmm_xmmm128,
        ),
        form(
            Case::new(
                "movups [rsp], xmm0",
                asm(|a| a.movups(xmmword_ptr(rsp + MEM_UNALIGNED), xmm0)),
            )
            .defined(ALL)
            .wide(),
            Code::Movups_xmmm128_xmm,
        ),
        form(
            Case::new(
                "movupd [rsp], xmm0",
                asm(|a| a.movupd(xmmword_ptr(rsp + MEM_UNALIGNED), xmm0)),
            )
            .defined(ALL)
            .wide(),
            Code::Movupd_xmmm128_xmm,
        ),
        form(
            Case::new(
                "movdqu [rsp], xmm0",
                asm(|a| a.movdqu(xmmword_ptr(rsp + MEM_UNALIGNED), xmm0)),
            )
            .defined(ALL)
            .wide(),
            Code::Movdqu_xmmm128_xmm,
        ),
        form(
            Case::new(
                "movdqu xmm0, [rsp]",
                asm(|a| a.movdqu(xmm0, xmmword_ptr(rsp + MEM_UNALIGNED))),
            )
            .defined(ALL)
            .wide(),
            Code::Movdqu_xmm_xmmm128,
        ),
        form(
            Case::new("movd ecx, xmm0", asm(|a| a.movd(ecx, xmm0)))
                .defined(ALL)
                .wide(),
            Code::Movd_rm32_xmm,
        ),
        form(
            Case::new("movd xmm0, ecx", asm(|a| a.movd(xmm0, ecx)))
                .defined(ALL)
                .wide(),
            Code::Movd_xmm_rm32,
        ),
        form(
            Case::new("movq rcx, xmm0", asm(|a| a.movq(rcx, xmm0)))
                .defined(ALL)
                .wide(),
            Code::Movq_rm64_xmm,
        ),
        form(
            Case::new("movq xmm0, rcx", asm(|a| a.movq(xmm0, rcx)))
                .defined(ALL)
                .wide(),
            Code::Movq_xmm_rm64,
        ),
        form(
            Case::new("movq xmm0, xmm1", asm(|a| a.movq(xmm0, xmm1)))
                .defined(ALL)
                .wide(),
            Code::Movq_xmm_xmmm64,
        ),
        form(
            Case::new(
                "movq [rsp], xmm0",
                asm(|a| a.movq(qword_ptr(rsp + MEM_A), xmm0)),
            )
            .defined(ALL)
            .wide(),
            Code::Movq_xmmm64_xmm,
        ),
    ]
}

// ---------------------------------------------------------------------------
// 17. The element insert and extract forms with a 64-bit register operand.
// ---------------------------------------------------------------------------

/// `PEXTRW`, `PEXTRB`, `EXTRACTPS`, `PINSRB`, `PINSRW`, `PINSRD` and `PINSRQ`.
///
/// Two families in one section, and the rows that were still open are mostly
/// the ones with a **64-bit** register operand — which is the interesting half:
/// an extraction into a 32-bit register zero-extends by itself, so an
/// implementation that merged the element into the low half by hand passes
/// every `r32` row and fails the `r64` one.
///
/// `PEXTRW` has two encodings and both are here: `66 0F C5` writes a register
/// only, and `66 0F 3A 15` writes a register **or** memory. They extract the
/// same word and they are not the same instruction.
///
/// Each row uses a different element index, so a handler that read the
/// immediate's low bits with the wrong mask lands on a different element in
/// each and cannot agree with the hardware in all of them at once. Every one is
/// `.wide()`, for the legacy-SSE reason section 16 gives.
#[test]
fn the_element_transfers() {
    run_wide(element_transfer_forms());
}

fn element_transfer_forms() -> Vec<Form> {
    vec![
        form(
            Case::new("pextrw ecx, xmm0, 3", asm(|a| a.pextrw(ecx, xmm0, 3u32)))
                .defined(ALL)
                .wide(),
            Code::Pextrw_r32_xmm_imm8,
        ),
        form(
            Case::new(
                "pextrw rcx, xmm0, 5 (0F C5)",
                vec![0x66, 0x48, 0x0F, 0xC5, 0xC8, 0x05],
            )
            .defined(ALL)
            .wide(),
            Code::Pextrw_r64_xmm_imm8,
        ),
        form(
            Case::new(
                "pextrw rcx, xmm0, 6 (0F 3A 15)",
                vec![0x66, 0x48, 0x0F, 0x3A, 0x15, 0xC1, 0x06],
            )
            .defined(ALL)
            .wide(),
            Code::Pextrw_r64m16_xmm_imm8,
        ),
        form(
            Case::new(
                "pextrb rcx, xmm0, 11",
                vec![0x66, 0x48, 0x0F, 0x3A, 0x14, 0xC1, 0x0B],
            )
            .defined(ALL)
            .wide(),
            Code::Pextrb_r64m8_xmm_imm8,
        ),
        form(
            Case::new(
                "extractps rcx, xmm0, 2",
                vec![0x66, 0x48, 0x0F, 0x3A, 0x17, 0xC1, 0x02],
            )
            .defined(ALL)
            .wide(),
            Code::Extractps_r64m32_xmm_imm8,
        ),
        form(
            Case::new("pinsrb xmm0, ecx, 11", asm(|a| a.pinsrb(xmm0, ecx, 11u32)))
                .defined(ALL)
                .wide(),
            Code::Pinsrb_xmm_r32m8_imm8,
        ),
        form(
            Case::new(
                "pinsrb xmm0, rcx, 13",
                vec![0x66, 0x48, 0x0F, 0x3A, 0x20, 0xC1, 0x0D],
            )
            .defined(ALL)
            .wide(),
            Code::Pinsrb_xmm_r64m8_imm8,
        ),
        form(
            Case::new("pinsrw xmm0, ecx, 3", asm(|a| a.pinsrw(xmm0, ecx, 3u32)))
                .defined(ALL)
                .wide(),
            Code::Pinsrw_xmm_r32m16_imm8,
        ),
        form(
            Case::new(
                "pinsrw xmm0, rcx, 5",
                vec![0x66, 0x48, 0x0F, 0xC4, 0xC1, 0x05],
            )
            .defined(ALL)
            .wide(),
            Code::Pinsrw_xmm_r64m16_imm8,
        ),
        form(
            Case::new("pinsrd xmm0, ecx, 2", asm(|a| a.pinsrd(xmm0, ecx, 2u32)))
                .defined(ALL)
                .wide(),
            Code::Pinsrd_xmm_rm32_imm8,
        ),
        form(
            Case::new("pinsrq xmm0, rcx, 1", asm(|a| a.pinsrq(xmm0, rcx, 1u32)))
                .defined(ALL)
                .wide(),
            Code::Pinsrq_xmm_rm64_imm8,
        ),
    ]
}

// ---------------------------------------------------------------------------
// 18. The legacy dot products, `PCMPISTRM`, and MXCSR.
// ---------------------------------------------------------------------------

/// `DPPS` and `DPPD` in their legacy two-operand encodings — the VEX ones
/// `vex_vector_forms.rs` closed, with the destination doubling as the first
/// source.
///
/// The immediate is two independent four-bit fields, the high nibble selecting
/// which element products enter the sum and the low nibble which destination
/// elements receive it. Neither field is all-ones or all-zeros here, so an
/// implementation that ignored either half is separated from one that did not.
///
/// **`DPPS` is bounded and `DPPD` is not, and that asymmetry is measured rather
/// than tidy.** `DPPS` sums four products in an order the SDM does not pin, so
/// a draw that overflows or produces a NaN compares this silicon's summation
/// tree rather than the architecture — the argument `Case::bounded_float_lanes`
/// carries, now with the probe that settles what the asymmetry *is*: this host
/// splits the destination into its **low 64-bit half and its high half**,
/// writing `Temp2 + Temp3` into one and `Temp3 + Temp2` into the other, which
/// are two different NaNs whenever the two half-sums are. The SDM writes one
/// `Temp4` everywhere, remu64 does too, and it is the silicon that deviates —
/// so the bound on this row is not a hole, it is a refusal to pin remu64 to a
/// deviation. That is the third independent confirmation of the asymmetry and
/// the first that reads the payloads directly rather than inferring it from
/// rounding; the numbers are on `Case::bounded_float_lanes`, and they justify
/// the constraint on the VEX row in `vex_vector_forms.rs` for the same reason. `DPPD` has one multiply pair and one add, each an ordinary IEEE
/// operation whose NaN rule x86 fixes, so there is nothing to exempt; the wave
/// before this one found that constraining it there hid a live bug in
/// `dot_product`, and leaving it unconstrained here is what keeps the legacy
/// row as strong as the VEX one.
#[test]
fn the_legacy_dot_products() {
    run_wide(dot_product_forms());
}

fn dot_product_forms() -> Vec<Form> {
    vec![
        form(
            Case::float(
                "dpps xmm imm 0x7D",
                32,
                asm(|a| a.dpps(xmm0, xmm1, 0x7Du32)),
            )
            .wide()
            .bounded_float_lanes(),
            Code::Dpps_xmm_xmmm128_imm8,
        ),
        form(
            Case::float(
                "dppd xmm imm 0x31",
                64,
                asm(|a| a.dppd(xmm0, xmm1, 0x31u32)),
            )
            .wide(),
            Code::Dppd_xmm_xmmm128_imm8,
        ),
    ]
}

/// `PCMPISTRM` — the implicit-length string comparison whose result is a
/// **mask** in XMM0 rather than an index in ECX.
///
/// `strings.rs` covers `PCMPISTRI` over all four aggregation functions and both
/// polarities, and `PCMPESTRM` at two immediates; this row is the one member of
/// the family the census still called uncovered. The immediate is `0x0C`: byte
/// elements, equal-ordered aggregation, no polarity inversion — the aggregation
/// that makes it a substring search, and the one whose mask is least like a
/// per-element compare.
#[test]
fn the_implicit_length_mask_compare() {
    run_wide(implicit_length_mask_forms());
}

/// One row, but a `*_forms()` function like every other roster in this file
/// rather than a case written out at the call site.
///
/// It was written out twice — once here and once in [`every_form`] — and the
/// review caught what that costs: the self-check decoded the copy while the
/// test ran the original, so editing either one silently stopped checking the
/// other. One function, both callers.
fn implicit_length_mask_forms() -> Vec<Form> {
    vec![form(
        Case::new(
            "pcmpistrm xmm0, xmm1, 0x0C",
            asm(|a| a.pcmpistrm(xmm0, xmm1, 0x0Cu32)),
        )
        .wide(),
        Code::Pcmpistrm_xmm_xmmm128_imm8,
    )]
}

/// `LDMXCSR` and `STMXCSR`, the legacy encodings of the pair
/// `vex_vector_forms.rs` covers under VEX.
///
/// `STMXCSR` is a case's whole blob: the harness installs `input.mxcsr` into
/// both engines before every draw, so the four bytes it writes are pinned, and
/// the page comparison decides both the value and that it wrote four bytes and
/// not eight.
///
/// `LDMXCSR` cannot be. A solo one would load MXCSR out of the scratch page's
/// RNG noise, and a reserved bit set there is `#GP` on the host and a dead test
/// process; and remu64's MXCSR is not part of the compared state, so a load
/// nothing observes would compare nothing anyway. So its row is a sequence —
/// write [`MXCSR_IMAGE`], load it, store it — and the store is what puts the
/// loaded value into the comparison. The same shape, for the same reasons, that
/// file uses for `VLDMXCSR`.
#[test]
fn the_mxcsr_transfers() {
    run(mxcsr_forms());
}

fn mxcsr_forms() -> Vec<Form> {
    vec![
        form(
            Case::new("stmxcsr [rsp]", asm(|a| a.stmxcsr(dword_ptr(rsp + MEM_D)))).defined(ALL),
            Code::Stmxcsr_m32,
        ),
        form(
            Case::new(
                "ldmxcsr [rsp] then stmxcsr",
                asm(|a| {
                    a.mov(dword_ptr(rsp + MEM_B), MXCSR_IMAGE)?;
                    a.ldmxcsr(dword_ptr(rsp + MEM_B))?;
                    a.stmxcsr(dword_ptr(rsp + MEM_D))
                }),
            )
            .defined(ALL),
            Code::Ldmxcsr_m32,
        ),
    ]
}

// ---------------------------------------------------------------------------
// 19. Reading a segment register.
// ---------------------------------------------------------------------------

/// `PUSH FS`/`GS` and `MOV r/m, Sreg` — the **read** direction of the segment
/// registers, which needs no segment model on either side.
///
/// # Why these are cases and the write direction is an exemption
///
/// The wave before this one exempted all fourteen rows on one sentence: that
/// there is no way to hand both engines the same selector. For a *load* that
/// is true and the exemption below still says so. For a **store** it was
/// measurably false, and this roster is what the measurement turned into: the
/// host's selectors are process constants a user-mode thread cannot change,
/// [`oracle::host_selectors`](crate::oracle::host_selectors) reads them out of
/// the segment registers themselves, and `remu.rs` seeds remu64 with what it
/// read before every 64-bit draw. Neither engine executes a selector load; the
/// value is an **input**, handed to both sides the way `Harness::data_base`
/// hands both sides the address of the shared page.
///
/// Nothing here hard-codes `0x53`. Pinning remu64 to a number this host
/// happens to use is exactly what the `SLDT`/`SMSW` exemption in `oracle.rs`
/// refuses to do, and a case that read the selector at runtime and then
/// compared it against a literal would be that same defect wearing a
/// measurement.
///
/// # What is therefore under test, none of which anything else in the tree runs
///
/// * **`PUSH FS` moves RSP by 8 and zero-extends**, writing six bytes of zero
///   above the selector. The scratch page is refilled with fresh noise every
///   draw, so a two-byte push into an eight-byte slot leaves six bytes of that
///   noise behind and the page comparison names them.
/// * **`66`-prefixed `PUSH FS` moves RSP by 2**, and by two rather than eight
///   is what RSP itself decides.
/// * **`MOV r/m16, Sreg` stores two bytes** — at every operand size, including
///   the `REX.W` form, because the SDM fixes a *memory* destination at 16 bits
///   whatever the operand size says. An implementation that took the operand
///   size from the encoding rather than from the operand kind writes four or
///   eight bytes into a page that is compared byte for byte.
///
/// # The one form deliberately not here
///
/// `MOV r32, Sreg` and `MOV r64, Sreg` with a **register** destination. The SDM
/// says the two high-order bytes are implementation-dependent — "for the
/// Pentium 4, Intel Xeon, and P6 family processors, the two high-order bytes
/// are filled with zeros; for earlier 32-bit IA-32 processors, the two high
/// order bytes are undefined" — so a register-destination case would pin
/// remu64 to this silicon's choice, which is the `BSWAP r16` argument in the
/// exemption list below. Both `Code` variants are covered here through their
/// memory destination, where the width the architecture pins is two bytes.
#[test]
fn the_segment_reads() {
    run(segment_read_forms());
}

/// `8C /r` storing `sreg` into the scratch slot, at the operand size `rex_w`
/// and `prefix_66` select.
///
/// Hand-built rather than assembled because the point of three of these four
/// rows is *which* operand-size encoding of `8C` they are — the three
/// `Code` variants differ by a prefix byte and nothing else — and an assembler
/// that chose a prefix for us would be choosing the row's subject.
/// `the_roster_covers_the_encodings_it_claims` decodes every one of them back
/// and is what checks the claim.
fn segment_store(prefix_66: bool, rex_w: bool, sreg: u8) -> Vec<u8> {
    let mut bytes = Vec::new();
    if prefix_66 {
        bytes.push(0x66);
    }
    if rex_w {
        bytes.push(0x48);
    }
    bytes.push(0x8C);
    // mod=10 (disp32), reg=sreg, rm=100 (a SIB follows); SIB base=RSP, no index.
    bytes.push(0x80 | (sreg << 3) | 0b100);
    bytes.push(0x24);
    bytes.extend_from_slice(&MEM_D.to_le_bytes());
    bytes
}

fn segment_read_forms() -> Vec<Form> {
    // The `reg` field of `8C /r`: ES=0, CS=1, SS=2, DS=3, FS=4, GS=5. Spread
    // across the rows below so that four of the six segment registers are read
    // rather than only FS — they are one `Code` variant however many are used,
    // and a handler that decoded the field wrongly would still pass a roster
    // that only ever named one. (DS is read by the hand-built register row,
    // whose ModRM byte carries the field directly.)
    const ES: u8 = 0;
    const CS: u8 = 1;
    const FS: u8 = 4;

    vec![
        form(
            Case::new("push fs", vec![0x0F, 0xA0]).defined(ALL),
            Code::Pushq_FS,
        ),
        form(
            Case::new("push gs", vec![0x0F, 0xA8]).defined(ALL),
            Code::Pushq_GS,
        ),
        form(
            Case::new("pushw fs", vec![0x66, 0x0F, 0xA0]).defined(ALL),
            Code::Pushw_FS,
        ),
        form(
            Case::new("pushw gs", vec![0x66, 0x0F, 0xA8]).defined(ALL),
            Code::Pushw_GS,
        ),
        form(
            // The register destination the architecture does pin: a 16-bit one,
            // which leaves RCX's upper 48 bits alone. `reg`=DS, `rm`=CX.
            Case::new("mov cx, ds", vec![0x66, 0x8C, 0xD9]).defined(ALL),
            Code::Mov_rm16_Sreg,
        ),
        form(
            Case::new("mov word [rsp+MEM_D], fs", segment_store(true, false, FS)).defined(ALL),
            Code::Mov_rm16_Sreg,
        ),
        form(
            Case::new(
                "mov word [rsp+MEM_D], es (32-bit form)",
                segment_store(false, false, ES),
            )
            .defined(ALL),
            Code::Mov_r32m16_Sreg,
        ),
        form(
            Case::new(
                "mov word [rsp+MEM_D], cs (REX.W form)",
                segment_store(false, true, CS),
            )
            .defined(ALL),
            Code::Mov_r64m16_Sreg,
        ),
    ]
}

// ---------------------------------------------------------------------------
// The exemptions this file owns.
// ---------------------------------------------------------------------------

/// The classes for which **no differential case can be written**, and the
/// argument for each.
///
/// They live here rather than in `census.rs` because this is the wave that
/// decided them and the file that has to be read beside them, which is the
/// rule the census's own header sets: an exemption's reason belongs in the
/// module that owns the fact.
///
/// Each moves the `CODE64` exempt ceiling, deliberately, and the ceiling's own
/// doc comment records by how much and why. Three things hold them down, all
/// checked by `census.rs`: every one must capture at least one live row, no two
/// may capture the same row, and none may capture a row this suite
/// demonstrably executes.
pub(crate) const ORACLE_EXEMPTIONS: &[crate::census::Exemption] = &[
    crate::census::Exemption {
        label: "segment-register loads",
        reason: "`MOV Sreg, r/m`, `POP FS`/`GS`/`ES`/`SS`/`DS` and -- since \
                 task 113 gave them a dispatch arm -- `LFS`/`LGS`/`LSS` LOAD a \
                 selector, and this oracle has nowhere to observe the load. \
                 The stub transfers GPRs, XMM/YMM, RFLAGS and MXCSR and no \
                 segment register at all, and `X86State` has no field for one, \
                 so the only thing a case could compare is the stack pointer \
                 the pop moved -- the instruction's side effect, with its \
                 actual effect invisible. Making the effect visible is a change \
                 to the state transfer and to `compare`, which is the same \
                 boundary the `BSWAP r16` exemption below draws, not a case. \
                 The `DivPlan` answer to 'a drawn value faults' -- constrain it \
                 after the draw -- does not rescue this: the selectors this \
                 process may load are a handful of platform constants rather \
                 than a subset of a drawn range, so the input would be a \
                 hard-coded host number of exactly the kind oracle.rs's \
                 SLDT/SMSW exemption refuses; and for GS a load of any \
                 selector, valid ones included, zeroes the GS base that holds \
                 this thread's TEB, which is the flat model the stub's own \
                 return depends on. The READ direction is not here and is not \
                 exempt: `PUSH FS`/`GS` and `MOV r/m, Sreg` need no load on \
                 either side, and `the_segment_reads` above covers all seven \
                 CODE64 rows of it by seeding remu64 with the selectors \
                 `oracle::host_selectors` reads off this machine. The CODE32 \
                 read rows are in the gap list, where a case that is merely \
                 unwritten belongs. The three far-pointer loads are here \
                 for a reason that is measured rather than argued, and it is \
                 the strongest of the three: `encoding_fuzz.rs`'s 'writes a \
                 segment register' refusal exists BECAUSE a sampled `LFS` was \
                 executed on this host and left the test process's own FS at \
                 0x52 instead of 0x53, after which every `PUSH FS` the sampler \
                 reached reported a false divergence against the selector \
                 `oracle::host_selectors` had already read. With GS the \
                 process would not have survived, and `LSS` replaces the stack \
                 segment the stub returns through. \
                 `tests/segment_load_test.rs` checks all three instead and \
                 says at the top that it is the whole of the check that \
                 exists. See main.rs, 'Segment registers'.",
        covers: loads_a_segment_register,
    },
    crate::census::Exemption {
        label: "far transfers",
        reason: "a far CALL, JMP or RET loads CS from memory or from the stack. \
                 The oracle's stub runs in-process on a flat 64-bit code \
                 segment and its Mode32 excursion returns through a `retf` that \
                 depends on that: a far transfer to a drawn selector is `#GP` \
                 inside the stub and takes the test process down, and one to a \
                 *valid* selector would leave the segment the harness's own \
                 control flow is written for. remu64's side has no second half \
                 either -- it has no descriptor table to load from. Same root \
                 cause as the segment-register exemption above, at the \
                 control-flow end of it. See main.rs, 'Far transfers'.",
        covers: is_a_far_transfer,
    },
    crate::census::Exemption {
        label: "architecturally undefined result",
        reason: "`BSWAP r16`'s result is undefined per the SDM -- the manual \
                 says so in as many words -- and remu64 declines to produce \
                 one: `execute_bswap` in misc.rs switches on the register size \
                 and returns `InvalidOperand` for anything that is not 4 or 8 \
                 bytes, which is why the surface file calls the row `Executes` \
                 (a handler ran, to its own error). So a case would compare a \
                 refusal against a number. Nor could it compare the number if \
                 remu64 produced one: the harness holds every GPR to bit-for-bit \
                 equality and `Case::defined` covers flags only, so the case \
                 would pin remu64 to whatever this silicon happens to leave \
                 behind -- the one thing CLAUDE.md's 'follow the SDM rather than \
                 the host' rule forbids -- and holding a register out is a \
                 change to `compare` rather than a case. The 32- and 64-bit \
                 forms, whose results the SDM does define, are covered by \
                 cases.rs's `bswap r32` and `bswap r64`.",
        covers: has_an_undefined_result,
    },
];

/// `MOV Sreg, r/m` and `POP` of a segment register — the forms that **load** a
/// selector, and only those.
///
/// A list rather than a predicate over the mnemonic, because the class is small
/// enough to audit and a pattern would quietly grow: `Mov_Sreg_rm16` and
/// `Mov_rm16_Sreg` are a transposition apart, and one of them is covered by
/// [`the_segment_reads`] while the other is exempt.
///
/// **The read direction is deliberately absent.** `PUSH FS`/`GS` and
/// `MOV r/m, Sreg` were on this list until the review measured the reason
/// false for them; the seven `CODE64` rows are cases now and the fourteen
/// `CODE32` rows are gap-list rows. Adding either back here would exempt a row
/// this file executes, which `census.rs` refuses outright.
const SEGMENT_REGISTER_LOADS: &[Code] = &[
    Code::Mov_Sreg_rm16,
    Code::Mov_Sreg_r32m16,
    Code::Mov_Sreg_r64m16,
    Code::Popq_FS,
    Code::Popq_GS,
    Code::Popw_FS,
    Code::Popw_GS,
    // The CODE32 members of the same family. Named here rather than left to a
    // pattern for the reason above, and named at all because an exemption is a
    // predicate over `Code` and applies at both bitnesses: leaving these out
    // would exempt `POP FS` in 64-bit mode and not in 32-bit, which is not a
    // decision anybody made. There is no `POP CS`.
    Code::Popd_FS,
    Code::Popd_GS,
    Code::Popd_ES,
    Code::Popd_SS,
    Code::Popd_DS,
    Code::Popw_ES,
    Code::Popw_SS,
    Code::Popw_DS,
    // The third spelling, added by task 113 when 4B.6 gave it a dispatch arm.
    // Nine rows at CODE64 and six at CODE32 (there is no 64-bit destination at
    // bitness 32), and they are exempt for a *stronger* reason than the two
    // spellings above rather than the same one: the sampler measured what
    // executing one on the host costs. See the exemption's own text.
    Code::Lfs_r16_m1616,
    Code::Lfs_r32_m1632,
    Code::Lfs_r64_m1664,
    Code::Lgs_r16_m1616,
    Code::Lgs_r32_m1632,
    Code::Lgs_r64_m1664,
    Code::Lss_r16_m1616,
    Code::Lss_r32_m1632,
    Code::Lss_r64_m1664,
];

fn loads_a_segment_register(code: Code) -> bool {
    SEGMENT_REGISTER_LOADS.contains(&code)
}

/// The far transfers: an indirect far `CALL` or `JMP`, and every width of far
/// `RET`.
const FAR_TRANSFERS: &[Code] = &[
    Code::Call_m1616,
    Code::Call_m1632,
    Code::Call_m1664,
    Code::Jmp_m1616,
    Code::Jmp_m1632,
    Code::Jmp_m1664,
    Code::Retfw,
    Code::Retfd,
    Code::Retfq,
    Code::Retfw_imm16,
    Code::Retfd_imm16,
    Code::Retfq_imm16,
    // The direct far forms, which exist only outside 64-bit mode. Same
    // argument, and named for the same reason the CODE32 segment forms above
    // are.
    Code::Call_ptr1616,
    Code::Call_ptr1632,
    Code::Jmp_ptr1616,
    Code::Jmp_ptr1632,
];

fn is_a_far_transfer(code: Code) -> bool {
    FAR_TRANSFERS.contains(&code)
}

/// The one encoding whose *result* the architecture declines to define.
fn has_an_undefined_result(code: Code) -> bool {
    code == Code::Bswap_r16
}

// ---------------------------------------------------------------------------
// The assertions that make the rest of this file mean anything.
// ---------------------------------------------------------------------------

/// The union of every roster in this file.
///
/// A function rather than a constant because each roster is built by running
/// the assembler, and a `const` cannot.
fn every_form() -> Vec<Form> {
    let mut all = Vec::new();
    all.extend(fence_forms());
    all.extend(hint_forms());
    all.extend(flag_forms());
    all.extend(sign_extension_forms());
    all.extend(moffs_forms(SELF_CHECK_ABS));
    all.extend(narrow_move_forms());
    all.extend(narrowing_forms());
    all.extend(divide_forms());
    all.extend(imul_forms());
    all.extend(bit_test_forms());
    all.extend(xchg_forms());
    all.extend(cmpxchg16b_forms());
    all.extend(stack_forms());
    all.extend(counter_forms());
    all.extend(near_jump_forms());
    all.extend(odds_and_ends_forms());
    all.extend(sse_transfer_forms());
    all.extend(element_transfer_forms());
    all.extend(dot_product_forms());
    all.extend(mxcsr_forms());
    all.extend(segment_read_forms());
    all.extend(implicit_length_mask_forms());
    all
}

/// Every case above assembles to the encoding it names, and its bytes decode
/// with nothing left over.
///
/// The claim is that the encoding is **in** the blob, exactly once, and that
/// the whole blob decodes. It is deliberately not "the last instruction is the
/// claim", which is what `bmi_forms.rs` asserts: three of this file's rosters
/// have their subject in the *middle* of a sequence and could not be checked
/// that way at all — a counter branch sits between the mask that shapes its
/// counter and the two arms that record which way it went, `LDMXCSR` sits
/// between the write that gives it a legal image and the store that makes the
/// load observable, and `JMP rel32` sits before the instruction it has to skip.
/// Requiring the claim to appear **once** is what keeps that from being a
/// weaker check than the last-instruction one: it still refuses a blob that
/// does not contain the encoding at all, and it additionally refuses one where
/// two instructions could each be the subject.
///
/// It matters more here than in most rosters. `mov cl, bl` assembles as `88`
/// and the row wants `8A`; `movq xmm0, xmm1` and `movq [mem], xmm0` are two
/// different opcodes with two different zeroing rules; `imul bx, cx, 0xB4` is
/// the `imm16` form and not the `imm8` one, because `0xB4` does not fit in a
/// signed byte; `xchg eax, eax` is not `XCHG` at all; and a dozen rows are
/// hand-built bytes with a `REX.W` that has to land in the right place.
#[test]
fn the_roster_covers_the_encodings_it_claims() {
    let mut wrong = Vec::new();
    for form in every_form() {
        let bytes = &form.case.insn;
        let mut decoder = Decoder::with_ip(64, bytes, 0x1000, DecoderOptions::NONE);
        let mut codes = Vec::new();
        let mut consumed = 0usize;
        while decoder.can_decode() {
            let inst = decoder.decode();
            consumed += inst.len();
            codes.push(inst.code());
        }
        if consumed != bytes.len() {
            wrong.push(format!(
                "  {}: {} bytes assembled but {consumed} decoded",
                form.case.name,
                bytes.len(),
            ));
            continue;
        }
        match codes.iter().filter(|c| **c == form.code).count() {
            1 => {}
            0 => wrong.push(format!(
                "  {}: claims {:?}, which is nowhere in {:?}",
                form.case.name, form.code, codes
            )),
            n => wrong.push(format!(
                "  {}: claims {:?}, which appears {n} times in {:?} — so which one the case is about is not decided by the roster",
                form.case.name, form.code, codes
            )),
        }
    }
    assert!(
        wrong.is_empty(),
        "\n{} case(s) in final_forms.rs do not assemble to the encoding they \
         name:\n{}\n",
        wrong.len(),
        wrong.join("\n")
    );
}

/// The number of distinct `CODE64` encodings this file claims, asserted rather
/// than described.
///
/// The batch is the closable half of a census gap list, and a roster that
/// quietly lost a row would leave that row uncovered while every test here
/// still passed. The census's covered floor is the real ratchet; this catches
/// the loss by name and in this file rather than as a number nobody can
/// attribute.
#[test]
fn the_roster_claims_the_encodings_the_batch_is_defined_by() {
    let claimed: BTreeSet<Code> = every_form().into_iter().map(|f| f.code).collect();
    assert_eq!(
        claimed.len(),
        ROSTER_ENCODINGS,
        "this file is the closable half of the census's final CODE64 gap \
         batch; it now claims {} distinct encodings",
        claimed.len()
    );
}

/// How many distinct `CODE64` encodings [`every_form`] claims.
///
/// Measured from the roster rather than derived from the gap list, and asserted
/// so that a row going missing is a named failure here as well as a number in
/// the census.
///
/// 166 when the batch landed; **173** after `the_segment_reads` closed the read
/// direction of the segment registers, which the wave before it had exempted.
///
/// **176 after X9.** `Mov_rm16_imm16`, `Pushfw` and `Wait` were already
/// *covered* — the three of them only ever inside somebody else's sequence —
/// and X9's twin rule is what named them: a `CODE32` row may not lean on a
/// scaffolding-only `CODE64` twin, so the census listed all three as residue.
/// A case's own blob closes the `CODE64` solo row and the `CODE32` twin row
/// together, which is why they are here rather than in `mode32_forms.rs`.
///
/// **179 with the alignment `#GP`.** `Movaps_xmm_xmmm128`,
/// `Movapd_xmm_xmmm128` and `Movdqa_xmm_xmmm128` — the **load** direction of
/// the three aligned packed moves — joined section 16 when the engine started
/// raising the alignment fault. `sse_move_128` asks for the alignment
/// separately on its load arm and on its store arm, and until these rows
/// existed only the store arm had a case saying the requirement is 16 and not
/// 32.
///
/// This number went up and the **census's** did not, which is worth saying
/// because it is the shape of a claim that would otherwise be wrong: all three
/// `Code` rows were already covered by their register shape (`floats.rs`'s
/// `movaps xmm0, xmm1` is `Movaps_xmm_xmmm128`), so what these rows add is the
/// memory shape, not a census row. `ROSTER_ENCODINGS` counts what *this file*
/// claims.
///
/// **182 with the self-addressed read-modify-writes.** `Xadd_rm64_r64`,
/// `Xchg_rm64_r64` and `Cmpxchg_rm64_r64` joined [`xchg_forms`] as
/// `[rbx], rbx` — a memory destination addressed through the register that is
/// also the source operand. Two of the three were already *covered* by their
/// register shape, so the census's number does not move for them either; what
/// these rows add is the one arrangement in which the order of the family's two
/// writes is observable, which is what `b26880b` turned out to be about.
///
/// **185 with the bit-string rows.** `Bt_rm64_r64`, `Bts_rm64_r64` and
/// `Btc_rm64_r64` joined [`bit_test_forms`] with a *memory* destination and a
/// signed register offset — the form trap 5 above had exempted, and the only
/// form in which the BT family's address arithmetic exists at all. All three
/// `Code` rows were already covered by their register shape in `cases.rs`, so
/// the census does not move; what these add is the bit string.
const ROSTER_ENCODINGS: usize = 185;

/// No two cases in this file share a name.
///
/// `seed_for` derives a case's entire RNG stream from its name, so two cases
/// with one name draw the identical input sequence: the second buys nothing and
/// a divergence line cannot say which of the two produced it. Not hypothetical
/// — `avx.rs` carried one name in four separate tests and `packed.rs` had
/// `pminud` twice, both found by the waves that tripped over them.
///
/// The two `CMPXCHG` pairs are why this is not merely a formality here: they
/// are the same instruction twice, distinguished only by their preamble, and
/// the obvious name for both is the same string.
#[test]
fn no_two_cases_in_this_file_share_a_name() {
    let mut seen = BTreeSet::new();
    let mut repeated = Vec::new();
    for name in every_form()
        .into_iter()
        .map(|f| f.case.name)
        .chain(mode32_roster().names)
    {
        if !seen.insert(name.clone()) {
            repeated.push(name);
        }
    }
    assert!(
        repeated.is_empty(),
        "these case names appear more than once, so they share an RNG stream: \
         {repeated:?}"
    );
}

// ---------------------------------------------------------------------------
// 19. The `CODE32` twins.
// ---------------------------------------------------------------------------

/// One `CODE32` roster, verified at bitness 32 as it is built.
///
/// `Roster32::raw` is the whole mechanism: it decodes the bytes **as 32-bit
/// code** and asserts the encoding before the case exists, so a row that
/// assembles to something else is a failure at construction rather than a
/// green comparison of the wrong instruction. That matters more in this mode
/// than in the other: `98` is `CWDE` here and `CWDE` there, but `66 98` is
/// `CBW` in both and `48 98` is nothing at all, and the whole point of a
/// `CODE32` twin is that remu64 reached it through a different iced table.
#[derive(Default)]
struct Roster32 {
    cases: Vec<Case>,
    codes: BTreeSet<Code>,
    names: Vec<String>,
}

impl Roster32 {
    fn raw(
        &mut self,
        name: impl Into<String>,
        code: Code,
        bytes: Vec<u8>,
        decorate: impl FnOnce(Case) -> Case,
    ) {
        let name = name.into();
        verify_codes32(&bytes, &name, &[code]);
        self.codes.insert(code);
        self.names.push(name.clone());
        self.cases.push(decorate(Case::mode32(name, bytes)));
    }
}

/// The 55 `CODE32` twins this batch has: the divides, the flag instructions,
/// the accumulator sign-extensions, the fences and their aliases, the `NOP`s,
/// `NOT`, `XCHG` and `XLAT`.
///
/// # What this buys, and what it does not
///
/// Not the arithmetic and not the flags: the handlers do not branch on
/// `EngineMode`, they take their operand size from the decoded instruction, and
/// the 64-bit rosters above run every one of them against the silicon.
/// `shift_cond32.rs` makes that argument at length and it is the same argument
/// here. What is *not* shared is the decode — remu64 decodes at bitness 32
/// through a different iced table, where `98` and `99` mean one width up from
/// what they mean with a `REX.W`, and where the 24 fence aliases have to be
/// routed to the same three handlers all over again — and the dispatch, which
/// is reached with eight GPRs out of a state `narrow_to_mode32` builds.
///
/// # Why the divides are here and not only in 64-bit mode
///
/// Because [`Case::divides`](crate::Case::divides) claims to be honoured in
/// **both** modes, and a builder that silently did nothing in one of them is
/// the defect `Case::cl_max` refuses loudly rather than one this file should
/// ship. These six rows are what makes that claim testable: without them the
/// Mode32 arm of the constraint would never run, and its `#DE`-cannot-happen
/// property would be an assertion rather than a measurement. `run_mode32_case`
/// applies it after the narrowing, so what it writes stays inside the subset a
/// compatibility-mode excursion can carry.
///
/// # Not here
///
/// The rest of this file. The `moffs` forms need a 64-bit absolute address the
/// mode has no room for; the SSE and `PINSR`/`PEXTR` rows would need the
/// excursion to carry XMM state it does carry but at half the register file,
/// which is a wider change than this batch; `LOOP`/`JECXZ` at `CODE32` are
/// already `counters32.rs`'s subject and adding a second roster for them would
/// be two case names for one encoding. Those are decisions about scope, not
/// exemptions: the `CODE32` gap list is **1,838** rows long and is the next
/// planner's, not this batch's. (It said 1,879 here, which was 1,824 plus the
/// 55 rows this roster covers -- the count from before this file existed.
/// 1,824 was the measurement when the file landed; the review's segment-read
/// change then moved 14 `CODE32` rows out of an exemption and into the list,
/// which is the 1,838. `census.rs`'s `GAP_LIST_HEADER` and the census's own
/// printed report are where the number is measured.)
#[test]
fn the_final_forms_at_bitness_32() {
    if !host_supports_mode32() {
        return;
    }
    let r = mode32_roster();
    let mut h = Harness::new();
    h.run_all(r.cases);
    h.finish();
}

/// The roster [`the_final_forms_at_bitness_32`] runs. Split out so the
/// whole-file assertions can see what it claims — and building it is itself an
/// assertion, because `Roster32::raw` verifies every row's encoding as it goes.
fn mode32_roster() -> Roster32 {
    let mut r = Roster32::default();

    // The fences and their seven aliases each, which are the same three
    // handlers reached through twenty-four decoder rows in a second table.
    for (mnemonic, base, codes) in [
        ("lfence", 0xE8u8, LFENCE_CODES),
        ("mfence", 0xF0, MFENCE_CODES),
        ("sfence", 0xF8, SFENCE_CODES),
    ] {
        for (i, code) in codes.into_iter().enumerate() {
            let modrm = base + i as u8;
            r.raw(
                format!("{mnemonic} 0F AE {modrm:02X} (mode32)"),
                code,
                vec![0x0F, 0xAE, modrm],
                |c| c.defined(ALL),
            );
        }
    }

    // The no-ops. `90` is `NOPD` here where it is `NOPD` in 64-bit mode too,
    // but `66 90` is `NOPW` in both and there is no `NOPQ` at all.
    r.raw("nopd (mode32)", Code::Nopd, vec![0x90], |c| c.defined(ALL));
    r.raw("nopw (mode32)", Code::Nopw, vec![0x66, 0x90], |c| {
        c.defined(ALL)
    });
    r.raw("pause (mode32)", Code::Pause, vec![0xF3, 0x90], |c| {
        c.defined(ALL)
    });
    r.raw(
        "nop dword [esp] (mode32)",
        Code::Nop_rm32,
        at_stack(&[0x0F, 0x1F], 0, MEM_A),
        |c| c.defined(ALL),
    );
    let mut nop16 = vec![0x66u8];
    nop16.extend(at_stack(&[0x0F, 0x1F], 0, MEM_A));
    r.raw("nop word [esp] (mode32)", Code::Nop_rm16, nop16, |c| {
        c.defined(ALL)
    });

    // The flag instructions, including `SAHF`, whose 64-bit row is already
    // covered and whose 32-bit one was not.
    for (name, code, byte) in [
        ("clc", Code::Clc, 0xF8u8),
        ("stc", Code::Stc, 0xF9),
        ("cmc", Code::Cmc, 0xF5),
        ("cld", Code::Cld, 0xFC),
        ("std", Code::Std, 0xFD),
        ("lahf", Code::Lahf, 0x9F),
        ("sahf", Code::Sahf, 0x9E),
    ] {
        r.raw(format!("{name} (mode32)"), code, vec![byte], |c| {
            c.defined(ALL)
        });
    }

    // The accumulator sign-extensions this mode has. Four and not six: `CDQE`
    // and `CQO` are `REX.W` forms and do not exist here.
    for (name, code, bytes) in [
        ("cbw", Code::Cbw, vec![0x66u8, 0x98]),
        ("cwde", Code::Cwde, vec![0x98]),
        ("cwd", Code::Cwd, vec![0x66, 0x99]),
        ("cdq", Code::Cdq, vec![0x99]),
    ] {
        r.raw(format!("{name} (mode32)"), code, bytes, |c| c.defined(ALL));
    }

    // `NOT` at all three widths, none of which had a 32-bit case.
    r.raw(
        "not bl (mode32)",
        Code::Not_rm8,
        asm32(|a| a.not(bl)),
        |c| c.defined(ALL),
    );
    r.raw(
        "not bx (mode32)",
        Code::Not_rm16,
        asm32(|a| a.not(bx)),
        |c| c.defined(ALL),
    );
    r.raw(
        "not ebx (mode32)",
        Code::Not_rm32,
        asm32(|a| a.not(ebx)),
        |c| c.defined(ALL),
    );

    // `XCHG`, at every width and in both encodings. Register operands, so none
    // is implicitly locked — see trap 4.
    r.raw(
        "xchg cx, ax (mode32)",
        Code::Xchg_r16_AX,
        asm32(|a| a.xchg(cx, ax)),
        |c| c.defined(ALL),
    );
    r.raw(
        "xchg ecx, eax (mode32)",
        Code::Xchg_r32_EAX,
        asm32(|a| a.xchg(ecx, eax)),
        |c| c.defined(ALL),
    );
    r.raw(
        "xchg bl, cl (mode32)",
        Code::Xchg_rm8_r8,
        asm32(|a| a.xchg(bl, cl)),
        |c| c.defined(ALL),
    );
    r.raw(
        "xchg bx, cx (mode32)",
        Code::Xchg_rm16_r16,
        asm32(|a| a.xchg(bx, cx)),
        |c| c.defined(ALL),
    );
    r.raw(
        "xchg ebx, ecx (mode32)",
        Code::Xchg_rm32_r32,
        asm32(|a| a.xchg(ebx, ecx)),
        |c| c.defined(ALL),
    );

    // `XLAT`, through the same implicit pointer its 64-bit row uses.
    r.raw("xlat (mode32)", Code::Xlat_m8, vec![0xD7], |c| {
        c.defined(ALL).pointing(RBX, MEM_A)
    });

    // And the divides, which are why this roster exists at all.
    for (name, bytes, code, width, signed) in [
        ("div bl", asm32(|a| a.div(bl)), Code::Div_rm8, 8u32, false),
        ("div bx", asm32(|a| a.div(bx)), Code::Div_rm16, 16, false),
        ("div ebx", asm32(|a| a.div(ebx)), Code::Div_rm32, 32, false),
        ("idiv bl", asm32(|a| a.idiv(bl)), Code::Idiv_rm8, 8, true),
        ("idiv bx", asm32(|a| a.idiv(bx)), Code::Idiv_rm16, 16, true),
        (
            "idiv ebx",
            asm32(|a| a.idiv(ebx)),
            Code::Idiv_rm32,
            32,
            true,
        ),
    ] {
        // `defined(0)` is correct here and is the only such row in this file
        // whose subject is a real instruction: the SDM's flag line for `DIV` and
        // `IDIV` is "the CF, OF, SF, ZF, AF, and PF flags are undefined" — all
        // six, with no preservation clause — so there is nothing to compare.
        r.raw(format!("{name} (mode32)"), code, bytes, |c| {
            c.defined(0).divides(DivPlan {
                width,
                divisor: RBX,
                signed,
            })
        });
    }

    r
}

/// The 55 `CODE32` rows this batch is defined by, and no fewer.
///
/// Runs on every host, gate or no gate: the rows are *built* without executing
/// anything, so a machine that cannot enter compatibility mode still checks
/// that the roster is the size it says and that every row assembles, at bitness
/// 32, to the encoding it names.
#[test]
fn the_mode32_roster_claims_the_encodings_it_is_defined_by() {
    let claimed = mode32_roster().codes;
    assert_eq!(
        claimed.len(),
        MODE32_ROSTER_ENCODINGS,
        "this file's CODE32 half is a 55-row batch; it now claims {} distinct \
         encodings",
        claimed.len()
    );
}

/// How many distinct `CODE32` encodings [`mode32_roster`] claims.
const MODE32_ROSTER_ENCODINGS: usize = 55;
