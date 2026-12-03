//! The `Code`-keyed expectation file: what remu64 does with every encoding it
//! claims, measured by execution and compared against a checked-in file **in
//! both directions**.
//!
//! # Why this exists
//!
//! Nine waves of instruction work each began by *probing*, because a
//! hand-written list of what was missing was wrong five times out of five —
//! qualitatively, not marginally ("56 missing" against a measured 130; "the
//! whole x87 1B list is missing" when all of it was present and what was
//! actually absent was `WAIT`, which killed twelve instructions and which no
//! list named). And every wave's gap list decayed the moment the next wave
//! landed, because it lived in a comment that nothing checked.
//!
//! This file turns "what is missing" into a checked fact. Implement something
//! and `isa_surface.expected` must change in the same commit; stop dispatching
//! something and it must change too. Neither direction can happen silently,
//! which is the property the comments never had.
//!
//! # How an encoding is classified
//!
//! Never by reading `engine.rs`. Each `Code` is built **generically from its
//! own [`OpCodeInfo::op_kinds`]**, encoded with iced, decoded back to confirm a
//! one-instruction round trip, written into emulator memory and *executed*.
//! Four outcomes:
//!
//! * [`Class::Executes`] — the instruction ran to completion, or the handler it
//!   reached returned an error of its own (a bad operand, an unmapped address,
//!   a divide by zero). **A handler ran; that is all this file claims.** It is
//!   deliberately not a correctness claim — correctness is the differential
//!   oracle's job, and P1.12 keeps the two separate on purpose.
//! * [`Class::RefusedByGuard`] — `engine/evex.rs`'s `guard` refused it, naming
//!   the EVEX feature the handler does not model. The reason it produces *is*
//!   the expectation, which is why this design needs no allowlist.
//! * [`Class::NoArm`] — dispatch reached the single fall-through arm of
//!   `execute_instruction`'s `Mnemonic` match. That arm's payload is exactly
//!   `format!("{mnemonic:?}")` and no handler formats that string, so an
//!   `UnsupportedInstruction` carrying exactly the mnemonic's debug name
//!   identifies the fall-through and nothing else. `cpuid_honesty_test.rs`
//!   documents the argument at length; this file relies on the same fact.
//! * [`Class::DecoderRejects`] — the encoding could not be built, encoded, or
//!   round-tripped. Nothing about remu64 is claimed for those; the line records
//!   *why* so that a change in iced's tables shows up as a diff rather than as
//!   a silently shrinking denominator.
//!
//! # The claimed set
//!
//! The whole `Code` space is ~4,800 variants and most of it — XOP, 3DNow!,
//! AMX, SVM, VMX, SGX, Padlock, Cyrix, KNC — is something remu64 has never
//! claimed. A file listing all of it is noise nobody maintains, so this one
//! lists the *claimed set* of `docs/plans/production.md` P1.12: legal in the
//! mode, legal at CPL 3, and in a family remu64 advertises or in the baseline.
//!
//! **Every term is computed from iced's own metadata plus remu64's own live
//! CPUID.** There is no hand-written family list:
//!
//! 1. `op_code().is_instruction()` — drops `INVALID`, `db`/`dw`/`dd`/`dq` and
//!    the other pseudo-entries.
//! 2. `op_code().mode64()` / `mode32()` — legal in the mode being swept.
//! 3. `!code.is_privileged()` — legal at CPL 3. iced's flag covers both the
//!    CPL-0 instructions (`HLT`, `LGDT`, `WRMSR`, `SWAPGS`, `VMXON`, …) and the
//!    IOPL ones (`IN`, `OUT`, `CLI`, `STI`), which is exactly P1.12's rule.
//! 4. `code.encoding()` is `Legacy`, `VEX` or `EVEX`. This one predicate drops
//!    XOP, 3DNow! and KNC/MVEX wholesale — the three families remu64's decode
//!    path has never had a reason to consider — without naming a single
//!    mnemonic.
//! 5. Every one of `code.cpuid_features()` is claimed, where a feature is
//!    claimed if it is architecturally unconditional in the mode (`Baseline`)
//!    or if **remu64's own CPUID, executed in the engine, sets the bit that
//!    advertises it**. That last part is what makes the set *grow by itself*:
//!    the day P1.8 lands AES-NI and sets CPUID.(01H):ECX bit 25, ~30 `Code`
//!    lines appear in this file with no edit to this source. `FEATURE` lines in
//!    the expected file record that computation so it is reviewable rather than
//!    buried here.
//!
//! ## The two exceptions, named and argued
//!
//! Rule 5 would exclude two families that remu64 *does* have a deliberate
//! answer for, and P1.12 names both. They are the only written-down inclusions
//! in this file:
//!
//! * **MMX.** CPUID.(01H):EDX bit 23 is deliberately clear — there are no MM
//!   registers — but "refuse honestly" is a finished answer, not an absent one,
//!   and P1.13 is an open decision about whether to implement or to document.
//!   Recording all of MMX here is what makes that decision visible and what
//!   stops the 51-of-60 figure in `docs/plans/production.md` going stale.
//! * **Every `EVEX` encoding.** remu64 does not advertise AVX-512, but P1.6
//!   made EVEX a *design decision* rather than an omission: an EVEX encoding
//!   carrying nothing a VEX handler cannot model is executed on purpose, and
//!   one carrying an opmask, a broadcast, embedded rounding, SAE, a mask
//!   operand or a ZMM register is refused on purpose, naming the feature. Both
//!   halves are decisions that must not drift, so both are recorded. The rule
//!   is structural — `encoding() == EncodingKind::EVEX` — not a list of the
//!   fourteen `AVX512_*` feature names, which would rot the moment iced added a
//!   fifteenth.
//!
//! ## The canonical form, and what it does not probe
//!
//! Each `Code` is built once, in its plainest form: registers rather than
//! memory wherever the operand kind allows either, no opmask, no broadcast, no
//! embedded rounding, immediates of zero. That is deliberate — this file
//! measures **which encodings reach a handler**, one line per `Code`, and the
//! plain form is the one a compiler emits most. It is not a substitute for the
//! differential oracle (which checks the *answers*) nor for
//! `evex_guard_test.rs` (which checks the guard across the feature dimension a
//! single canonical build cannot reach).
//!
//! ### The second shape, and the `SHAPE` section that measures it
//!
//! "Registers rather than memory wherever the operand kind allows either" is
//! the sentence with teeth, so it is worth spelling out. A great many `Code`
//! variants name an operand kind that is *either* — `r32_or_mem`,
//! `xmm_or_mem`, `r64_or_mem`, and everything whose `Code` name carries an
//! `rm32`, `rm64`, `r32m8`, `r32m16`, `r64m16` … . `build` resolves every one
//! of those to a **register** (`K::r32_or_mem => reg(IcedReg::ECX)` and its
//! siblings), and for the whole life of this file that was the only shape it
//! measured.
//!
//! **What that cost, measured rather than imagined.** `PEXTRW m16, xmm, imm8`
//! — the SSE4.1 `66 0F 3A 15` encoding, `Pextrw_r32m16_xmm_imm8` — returned
//! `UnsupportedInstruction` for its entire life, because `execute_pextrw`'s
//! match had no memory arm. This file recorded that `Code` as `Executes` the
//! whole time and was not lying: it had built the *register* shape, which works.
//! The gap was found in P1.7d only because the differential oracle was pointed
//! at the memory shape, and the fix left `isa_surface.expected` **byte
//! identical** — the demonstration that this file could not see it.
//!
//! So the `SHAPE64`/`SHAPE32` lines exist. Every claimed `Code` with a dual
//! operand kind is now built a second time with its `r/m` slot as `[rax]` /
//! `[eax]`, encoded, round-tripped and executed, exactly like the first.
//!
//! **Two things had to be decided, and both are visible in the file.**
//!
//! *A difference, not a column.* A second classification on every line would
//! add 5,808 lines to a 7,520-line file in order to say "the same" 5,755 times,
//! and the file's whole value is that a human can diff it. So a `SHAPE` line
//! appears only where the two shapes **differ** — 53 lines when the section
//! landed, 13 once the twenty EVEX shift-by-immediate encodings below were
//! fixed, and the file itself is the number that stays current — and the
//! `SHAPECOUNT` lines pin the denominator so the section cannot shrink to
//! nothing and read as good news. Both directions still fail loudly: a memory
//! form that starts refusing adds a line, one that starts working removes one.
//!
//! *One distinction finer than `Class`.* [`Class::Executes`] folds "a handler
//! ran" and "a handler refused this operand with an error of its own" into one
//! word — and `PEXTRW m16` was in the *second* of those, so a `SHAPE` section
//! written in this file's four classes would have recorded `Executes ->
//! Executes` for it and shown nothing at all. [`ShapeOutcome`] separates them.
//!
//! **It found a second live one immediately.** Forty of the section's first 53
//! lines were `EVEX_Vps{r,l}{l,a}{w,d,q}` and `VPS{L,R}LDQ` reading
//! `Runs -> Refuses` — twenty encodings at each bitness — whose memory *source*
//! form reached `execute_vex_shift`, which read the source with
//! `convert_register(inst.op_register(1))` and got `Register::None`. Only EVEX
//! could reach it: the legacy and VEX shift-by-immediate forms encode their
//! *destination* in `r/m`, and only the EVEX ones move it to `vvvv` and allow
//! `xmm2/m128` as the source. Those forty lines are gone because the handler
//! now reads that slot through `avx2_integer.rs`'s `read_vector_source`; what
//! keeps them gone is `differential/evex_forms.rs`'s `MEM_SOURCE_ROSTER`
//! against hardware and `evex_guard_test.rs`'s
//! `an_evex_shift_by_immediate_reads_its_memory_source` against the VEX
//! sibling, because a line disappearing from this file only says a handler
//! stopped refusing — never that it started being right.
//!
//! **What it still cannot see**, stated so it is not read as more than it is:
//!
//! * *A wrong answer.* `Runs -> Runs` means both shapes reached a handler that
//!   did not refuse, not that either computed the right thing. Correctness is
//!   the differential oracle's job, and the oracle runs both shapes of ~120 of
//!   the 3,009 dual-shaped `CODE64` encodings — ~100 when the section landed,
//!   plus the twenty EVEX shift-by-immediate rows above, and only on a host
//!   with AVX-512VL — so the answer of most memory forms is still unmeasured by
//!   the oracle. This section closes the *dispatch* half of that gap and not
//!   the answer half. `tests/shape_equivalence.rs` is the instrument that
//!   attacks the answer half without a host, in both directions. Where the
//!   `r/m` slot is a pure **source**, the two shapes fed identical bits must
//!   reach identical state. Where it is a **destination** — the 384 `CODE64`
//!   and 300 `CODE32` rows with `r/m` at operand 0, which that file's first
//!   version could not compare — the answer is read out of the register on one
//!   side and out of the operand's bytes on the other, and the memory shape is
//!   required to have written nothing outside them. remu64 is its own
//!   reference for both, which is exactly as strong as that sounds: it is not
//!   hardware, and a bug both shapes share is invisible to it.
//! * *Two refusals with different words.* The comparison is on the outcome, not
//!   on the message, so a shape refused for one reason and the other shape
//!   refused for a different one is silent. Measured: the only encodings in
//!   that state today are MMX's, whose two shapes name `MM0` and `MM1` in the
//!   same refusal — noise, not a finding — and MMX is recorded wholesale
//!   already.
//! * *A third shape.* An `r/m` slot has more forms than `[rax]` — RIP-relative,
//!   SIB with an index, a displacement — and a handler that reads the operand
//!   through the engine's shared address computation cannot tell them apart,
//!   which is why one memory form is enough here and why the ones that *are*
//!   different (`decode.rs`, `page_boundary_test.rs`) are tested where the
//!   difference lives. That sentence is no longer an assumption:
//!   `shape_equivalence.rs` runs three memory spellings against each other for
//!   a source and four for a destination — the fourth landing across a mapped
//!   region boundary, unaligned — and an injected index-scale bug and an
//!   injected region-crossing write bug each show red there and nowhere else in
//!   the tree.
//!
//! Building from `Code` also sidesteps the trap `docs/plans/production.md`
//! records against `CodeAssembler`: the assembler silently drops an opmask and
//! emits the VEX form unless `set_prefer_vex(false)` is called, so an EVEX
//! roster built that way is a VEX roster wearing an EVEX name. `Encoder` driven
//! from an explicit `Code` cannot do that — the `Code` *is* the encoding — and
//! the round-trip check below would catch it if it did.
//!
//! ## Why `Mode32` is in the same file
//!
//! Both modes are swept, tagged `CODE64` and `CODE32`, into one file rather
//! than two. Three reasons, and the first is the one that decides it:
//!
//! * **A 64-bit-only sweep is blind to a third of the 32-bit surface.**
//!   `AAA`, `AAS`, `DAA`, `DAS`, `AAM`, `AAD`, `PUSHAD`/`POPAD`, `BOUND`,
//!   `INTO` and `ARPL` have no 64-bit encoding at all, so nothing in a
//!   `CODE64` list can ever record them. `docs/research/2026-09-02-real-binary-coverage.md`
//!   found the 32-bit gaps concentrated in x87 and MMX — families whose 32-bit
//!   and 64-bit encodings are *different* `Code`s — and 43 `SysWOW64` binaries
//!   are the corpus that motivates Phase 3.
//! * The claimed set is computed per mode from `mode32()`/`mode64()`, so the
//!   second sweep costs one predicate and one more pass, not a second design.
//! * One file means one regeneration and one diff. A 32-bit change that also
//!   moves a 64-bit line shows both in the same place, which is what a reviewer
//!   needs to see.
//!
//! The engine is `EngineMode::Mode32` for that sweep, and the round-trip check
//! decodes at 32-bit — the same guard `differential/mode32.rs` exists for. A
//! 32-bit probe assembled or decoded at 64-bit would be a 64-bit test wearing a
//! 32-bit name, which is the shape this project keeps removing.
//!
//! # Regenerating
//!
//! ```text
//! REMU64_ISA_SURFACE_BLESS=1 cargo test -p remu64 --test isa_surface
//! ```
//!
//! Review the diff. Every line in it should be a line the commit meant to move.

use iced_x86::{
    Code, CpuidFeature, Decoder, DecoderError, DecoderOptions, Encoder, EncodingKind, Instruction,
    OpCodeOperandKind, OpKind, Register as IcedReg,
};
use remu64::memory::MemoryTrait;
use remu64::{EmulatorError, Engine, EngineMode, Permission, Register};
use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;

/// Where the probe's single instruction is written and executed from.
const CODE_BASE: u64 = 0x1_0000;
/// A mapped, readable/writable/executable playground every memory operand
/// points into, so a page fault can never be mistaken for a dispatch failure.
const SCRATCH: u64 = 0x2_0000;
const SCRATCH_LEN: usize = 0x1_0000;
/// The value every general-purpose register is seeded with: the middle of
/// `SCRATCH`, so `[reg]`, `[reg+disp]` and `[reg-disp]` all land inside it.
const SCRATCH_MID: u64 = SCRATCH + 0x8000;

// ---------------------------------------------------------------------------
// CPUID: which feature families does remu64 advertise, right now?
// ---------------------------------------------------------------------------

/// Which CPUID output register a feature bit lives in.
///
/// `Eax` exists for one leaf: CPUID.(0DH,1):EAX, the XSAVE family's own
/// variant word (XSAVEOPT, XSAVEC, XGETBV(ECX=1), XSAVES). Every other feature
/// word remu64's `execute_cpuid` answers is an EBX, ECX or EDX one — a family
/// advertised in some further EAX word, CPUID.(07H,1):EAX's `AVX_VNNI` for
/// instance, needs its leaf adding to [`Advertised::measure`], not a new
/// variant here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Word {
    Eax,
    Ebx,
    Ecx,
    Edx,
}

impl Word {
    fn name(self) -> &'static str {
        match self {
            Word::Eax => "EAX",
            Word::Ebx => "EBX",
            Word::Ecx => "ECX",
            Word::Edx => "EDX",
        }
    }
}

/// Where a feature is claimed from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    /// Architecturally unconditional: the 8086/186/286/386/486 integer core and
    /// long mode itself. No CPUID bit gates these — `CPUID` cannot report the
    /// absence of `MOV` — so they are claimed without asking.
    Baseline,
    /// Gated by a CPUID feature bit. Claimed iff remu64's own CPUID sets it.
    Bit {
        leaf: u32,
        subleaf: u32,
        word: Word,
        bit: u32,
    },
    /// A feature this file has no CPUID mapping for. Not claimed.
    ///
    /// This is the *default*, and it is what keeps the claimed set from
    /// swallowing SSE4a, AMX, Padlock, Cyrix, SGX, KL and the rest without
    /// naming any of them. The cost is the one direction this file cannot check
    /// by itself: if remu64 ever advertises a family whose feature is not
    /// mapped below, the claimed set will not grow. The `FEATURE` section of
    /// the expected file exists to make that visible — a family sitting at
    /// `unclaimed [unmapped]` while its CPUID bit is being turned on is a line
    /// the reviewer of that commit sees.
    Unmapped,
}

/// The CPUID bit that advertises each feature, per the SDM and AMD's APM.
///
/// **This is a table of architectural facts, not a statement about remu64.**
/// It says where `AVX2` is advertised, not whether remu64 advertises it; the
/// answer to the second question is read out of the engine by [`Advertised`].
/// That separation is the whole point — the same table produces a different
/// claimed set the moment `execute_cpuid` changes, with no edit here.
///
/// Only the words remu64 answers are worth mapping: leaves 1, 7 and
/// 0x80000001. A feature outside them falls to [`Source::Unmapped`] and is not
/// claimed, which is the intended answer for every family remu64 has never had.
fn source_of(feature: CpuidFeature) -> Source {
    use CpuidFeature as F;
    let bit = |leaf: u32, word: Word, bit: u32| Source::Bit {
        leaf,
        subleaf: 0,
        word,
        bit,
    };
    match feature {
        // The unconditional core. `INTEL8086` through `INTEL486` are iced's
        // names for the integer instructions every x86 has had since that part;
        // `X64` is long mode's own additions (`MOVSXD`, the REX forms);
        // `MULTIBYTENOP` is `0F 1F`, architectural since the P6; `PAUSE` is
        // `F3 90`, which executes as `NOP` on a part that predates it and so
        // never needed a bit. None of these can be absent on a CPU that is
        // running 64-bit code at all.
        F::INTEL8086 | F::INTEL186 | F::INTEL286 | F::INTEL386 | F::INTEL486 => Source::Baseline,
        F::X64 | F::MULTIBYTENOP | F::PAUSE => Source::Baseline,
        // `CPUID` itself, and `RDPMC`, whose availability at CPL 3 is a CR4 bit
        // (`CR4.PCE`) rather than a CPUID one.
        F::CPUID | F::RDPMC => Source::Baseline,

        // CPUID.(01H):EDX
        F::FPU | F::FPU287 | F::FPU387 => bit(1, Word::Edx, 0),
        F::TSC => bit(1, Word::Edx, 4),
        F::MSR => bit(1, Word::Edx, 5),
        F::CX8 => bit(1, Word::Edx, 8),
        F::SEP => bit(1, Word::Edx, 11),
        F::CMOV => bit(1, Word::Edx, 15),
        F::CLFSH => bit(1, Word::Edx, 19),
        F::MMX => bit(1, Word::Edx, 23),
        F::FXSR => bit(1, Word::Edx, 24),
        F::SSE => bit(1, Word::Edx, 25),
        F::SSE2 => bit(1, Word::Edx, 26),

        // CPUID.(01H):ECX
        F::SSE3 => bit(1, Word::Ecx, 0),
        F::PCLMULQDQ => bit(1, Word::Ecx, 1),
        F::MONITOR => bit(1, Word::Ecx, 3),
        F::SSSE3 => bit(1, Word::Ecx, 9),
        F::FMA => bit(1, Word::Ecx, 12),
        F::CMPXCHG16B => bit(1, Word::Ecx, 13),
        F::SSE4_1 => bit(1, Word::Ecx, 19),
        F::SSE4_2 => bit(1, Word::Ecx, 20),
        F::MOVBE => bit(1, Word::Ecx, 22),
        F::POPCNT => bit(1, Word::Ecx, 23),
        F::AES => bit(1, Word::Ecx, 25),
        F::XSAVE => bit(1, Word::Ecx, 26),
        // The one feature this file maps outside leaves 1, 7 and 0x80000001:
        // the XSAVE family enumerates its own variants in
        // CPUID.(0DH,1):EAX — XSAVEOPT at bit 0, XSAVEC at bit 1, XSAVES at
        // bit 3 — and that word is a feature bitmap in exactly the sense the
        // others are. XSAVEOPT and XSAVES stay `Unmapped`, which is the
        // correct answer for them either way: remu64 dispatches neither.
        F::XSAVEC => Source::Bit {
            leaf: 0x0D,
            subleaf: 1,
            word: Word::Eax,
            bit: 1,
        },
        F::AVX => bit(1, Word::Ecx, 28),
        F::F16C => bit(1, Word::Ecx, 29),
        F::RDRAND => bit(1, Word::Ecx, 30),

        // CPUID.(07H,0):EBX
        F::FSGSBASE => bit(7, Word::Ebx, 0),
        F::BMI1 => bit(7, Word::Ebx, 3),
        F::HLE => bit(7, Word::Ebx, 4),
        F::AVX2 => bit(7, Word::Ebx, 5),
        F::BMI2 => bit(7, Word::Ebx, 8),
        F::INVPCID => bit(7, Word::Ebx, 10),
        F::RTM => bit(7, Word::Ebx, 11),
        F::MPX => bit(7, Word::Ebx, 14),
        F::RDSEED => bit(7, Word::Ebx, 18),
        F::ADX => bit(7, Word::Ebx, 19),
        F::CLFLUSHOPT => bit(7, Word::Ebx, 23),
        F::CLWB => bit(7, Word::Ebx, 24),
        F::SHA => bit(7, Word::Ebx, 29),

        // CPUID.(07H,0):ECX
        F::PREFETCHWT1 => bit(7, Word::Ecx, 0),
        F::GFNI => bit(7, Word::Ecx, 8),
        F::VAES => bit(7, Word::Ecx, 9),
        F::VPCLMULQDQ => bit(7, Word::Ecx, 10),
        F::WAITPKG => bit(7, Word::Ecx, 5),
        F::RDPID => bit(7, Word::Ecx, 22),
        F::CLDEMOTE => bit(7, Word::Ecx, 25),
        F::MOVDIRI => bit(7, Word::Ecx, 27),
        F::MOVDIR64B => bit(7, Word::Ecx, 28),
        F::ENQCMD => bit(7, Word::Ecx, 29),

        // CPUID.(07H,0):EDX
        F::SERIALIZE => bit(7, Word::Edx, 14),
        F::TSXLDTRK => bit(7, Word::Edx, 16),
        F::CET_IBT => bit(7, Word::Edx, 20),

        // CPUID.(80000001H):ECX / EDX
        F::LZCNT => bit(0x8000_0001, Word::Ecx, 5),
        F::PREFETCHW => bit(0x8000_0001, Word::Ecx, 8),
        F::SYSCALL => bit(0x8000_0001, Word::Edx, 11),
        F::RDTSCP => bit(0x8000_0001, Word::Edx, 27),

        _ => Source::Unmapped,
    }
}

/// remu64's own CPUID words, read by executing `CPUID` in the engine.
///
/// Read rather than copied on purpose: a second copy of the constants in
/// `execute_cpuid` is a copy that drifts, and drift is what this whole file
/// exists to remove.
struct Advertised {
    words: BTreeMap<(u32, u32), (u32, u32, u32, u32)>,
}

impl Advertised {
    fn measure() -> Self {
        let mut words = BTreeMap::new();
        for (leaf, subleaf) in [(1u32, 0u32), (7, 0), (0x0D, 1), (0x8000_0001, 0)] {
            words.insert((leaf, subleaf), cpuid(leaf, subleaf));
        }
        Advertised { words }
    }

    fn has(&self, leaf: u32, subleaf: u32, word: Word, bit: u32) -> bool {
        let Some(&(a, b, c, d)) = self.words.get(&(leaf, subleaf)) else {
            panic!("CPUID leaf {leaf:#x} subleaf {subleaf} was never measured");
        };
        let value = match word {
            Word::Eax => a,
            Word::Ebx => b,
            Word::Ecx => c,
            Word::Edx => d,
        };
        value & (1u32 << bit) != 0
    }

    /// Is this feature in a family remu64 advertises, or in the baseline?
    fn claims(&self, feature: CpuidFeature) -> bool {
        match source_of(feature) {
            Source::Baseline => true,
            Source::Bit {
                leaf,
                subleaf,
                word,
                bit,
            } => self.has(leaf, subleaf, word, bit),
            Source::Unmapped => false,
        }
    }

    /// The `FEATURE` line for the expected file: the derivation, written down.
    fn describe(&self, feature: CpuidFeature) -> String {
        match source_of(feature) {
            Source::Baseline => "claimed [baseline]".to_string(),
            Source::Bit {
                leaf,
                subleaf,
                word,
                bit,
            } => {
                let set = self.has(leaf, subleaf, word, bit);
                let where_ = if subleaf == 0 && leaf != 7 {
                    format!("CPUID.({leaf:08X}H):{} bit {bit}", word.name())
                } else {
                    format!("CPUID.({leaf:08X}H,{subleaf}):{} bit {bit}", word.name())
                };
                if set {
                    format!("claimed [{where_} set]")
                } else {
                    format!("unclaimed [{where_} clear]")
                }
            }
            Source::Unmapped => "unclaimed [unmapped]".to_string(),
        }
    }
}

fn cpuid(leaf: u32, subleaf: u32) -> (u32, u32, u32, u32) {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine
        .memory
        .map(CODE_BASE, 0x1000, Permission::ALL)
        .unwrap();
    engine.memory.write(CODE_BASE, &[0x0F, 0xA2]).unwrap(); // cpuid
    engine.reg_write(Register::RAX, leaf as u64);
    engine.reg_write(Register::RCX, subleaf as u64);
    engine.emu_start(CODE_BASE, 0, 0, 1).unwrap();
    (
        engine.reg_read(Register::RAX) as u32,
        engine.reg_read(Register::RBX) as u32,
        engine.reg_read(Register::RCX) as u32,
        engine.reg_read(Register::RDX) as u32,
    )
}

// ---------------------------------------------------------------------------
// The claimed set
// ---------------------------------------------------------------------------

/// The mode being swept. Also the `CODE64` / `CODE32` tag on each line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Sweep {
    Bits64,
    Bits32,
}

impl Sweep {
    fn tag(self) -> &'static str {
        match self {
            Sweep::Bits64 => "CODE64",
            Sweep::Bits32 => "CODE32",
        }
    }
    /// The tag the second-shape lines carry, one per mode for the same reason
    /// the `CODE` lines are: the same bytes are a different encoding at the two
    /// bitnesses.
    fn shape_tag(self) -> &'static str {
        match self {
            Sweep::Bits64 => "SHAPE64",
            Sweep::Bits32 => "SHAPE32",
        }
    }
    fn count_tag(self) -> &'static str {
        match self {
            Sweep::Bits64 => "SHAPECOUNT64",
            Sweep::Bits32 => "SHAPECOUNT32",
        }
    }
    fn bitness(self) -> u32 {
        match self {
            Sweep::Bits64 => 64,
            Sweep::Bits32 => 32,
        }
    }
    fn engine_mode(self) -> EngineMode {
        match self {
            Sweep::Bits64 => EngineMode::Mode64,
            Sweep::Bits32 => EngineMode::Mode32,
        }
    }
}

/// Rules 1-4 of the claimed set: everything that does not depend on CPUID.
///
/// Kept separate from rule 5 because the `FEATURE` roster is taken over exactly
/// this population — the features that *could* matter — rather than over all of
/// `CpuidFeature`, most of which names a family no encoding in scope mentions.
fn in_universe(code: Code, sweep: Sweep) -> bool {
    let op = code.op_code();
    if !op.is_instruction() {
        return false;
    }
    let legal_here = match sweep {
        Sweep::Bits64 => op.mode64(),
        Sweep::Bits32 => op.mode32(),
    };
    if !legal_here {
        return false;
    }
    if code.is_privileged() {
        return false;
    }
    matches!(
        code.encoding(),
        EncodingKind::Legacy | EncodingKind::VEX | EncodingKind::EVEX
    )
}

/// Rule 5 plus the two named exceptions. See the module docs for the argument.
fn is_claimed(code: Code, sweep: Sweep, advertised: &Advertised) -> bool {
    if !in_universe(code, sweep) {
        return false;
    }
    // Named exception 2: every EVEX encoding, because P1.6 made both halves of
    // remu64's answer to EVEX — run the plain form, refuse the featured one —
    // a decision rather than an omission, and a decision must not drift.
    if code.encoding() == EncodingKind::EVEX {
        return true;
    }
    code.cpuid_features().iter().all(|&f| {
        // Named exception 1: MMX, whose CPUID bit is deliberately clear and
        // whose disposition is P1.13's open decision.
        f == CpuidFeature::MMX || advertised.claims(f)
    })
}

// ---------------------------------------------------------------------------
// Building one canonical encoding of a Code from its own OpCodeInfo
// ---------------------------------------------------------------------------

/// Which of an encoding's two operand shapes to build.
///
/// Only [`Shape::Reg`] can be built for every `Code`; [`Shape::Mem`] differs
/// from it exactly for the encodings [`has_dual_shape`] is true of, and is
/// identical to it for the rest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shape {
    /// The canonical form: a register wherever the operand kind allows either.
    Reg,
    /// The same encoding with its `r/m` slot as `[rax]` / `[eax]` instead.
    Mem,
}

impl Shape {
    fn tag(self) -> &'static str {
        match self {
            Shape::Reg => "reg",
            Shape::Mem => "mem",
        }
    }
}

/// The operand kinds that admit *both* a register and a memory operand.
///
/// Taken from iced's own [`OpCodeOperandKind`] — the twelve `*_or_mem` variants
/// are a contiguous block of that enum — and not from `Code` names. A name-based
/// rule would have to guess at `rm32`, `r32m16`, `xmmm64`, `mmm32`, `k1m8`,
/// `bnd_or_mem` and whatever iced spells differently next; the operand-kind
/// table is the thing iced's encoder itself reads.
///
/// Everything else is single-shaped by construction: `mem`, `mem_offs`,
/// `mem_vsib*`, `sibmem` and the implicit string/`XLAT` operands are memory
/// only, and `*_reg`, `*_rm`, `*_vvvv`, `*_is4`, `sti_opcode`, the fixed
/// registers and the immediates are registers or literals only.
fn dual_shaped(kind: OpCodeOperandKind) -> bool {
    use OpCodeOperandKind as K;
    matches!(
        kind,
        K::r8_or_mem
            | K::r16_or_mem
            | K::r32_or_mem
            | K::r32_or_mem_mpx
            | K::r64_or_mem
            | K::r64_or_mem_mpx
            | K::mm_or_mem
            | K::xmm_or_mem
            | K::ymm_or_mem
            | K::zmm_or_mem
            | K::bnd_or_mem_mpx
            | K::k_or_mem
    )
}

/// Whether this `Code` has a second operand shape at all.
fn has_dual_shape(code: Code) -> bool {
    code.op_code().op_kinds().iter().copied().any(dual_shaped)
}

/// Build the plainest legal instance of `code` from `op_kinds()`.
///
/// Returns `None` when this file has no way to express an operand kind — which,
/// for anything in the claimed set, should never happen, and
/// `every_claimed_code_is_buildable` fails if it does. The `Option` exists so a
/// future iced adding an operand kind produces a named failure rather than a
/// wrong classification.
fn build(code: Code, sweep: Sweep, shape: Shape) -> Option<Instruction> {
    use OpCodeOperandKind as K;

    let op = code.op_code();
    let mut inst = Instruction::default();
    inst.set_code(code);

    let bits64 = sweep == Sweep::Bits64;
    // The base register for every ordinary memory operand. Its width has to
    // match the address size the encoder will pick for the mode, or the encoder
    // emits an address-size prefix that changes the encoding under test.
    let mem_base = if bits64 { IcedReg::RAX } else { IcedReg::EAX };

    let set_mem = |inst: &mut Instruction, i: u32, index: IcedReg| {
        inst.set_op_kind(i, OpKind::Memory);
        inst.set_memory_base(mem_base);
        inst.set_memory_index(index);
        inst.set_memory_index_scale(1);
        inst.set_memory_displ_size(0);
        inst.set_memory_displacement64(0);
    };

    // A second `imm8` operand is a different `OpKind` in iced (`ENTER
    // imm16, imm8`), so the builder has to know whether an immediate has
    // already been placed.
    let mut immediates = 0u32;

    for (index, &kind) in op.op_kinds().iter().enumerate() {
        let i = index as u32;
        // The second shape, and the only place the two builds differ: the one
        // slot whose operand kind allows either becomes `[rax]` / `[eax]`,
        // pointing into the same mapped scratch page every other memory operand
        // here points into.
        if shape == Shape::Mem && dual_shaped(kind) {
            set_mem(&mut inst, i, IcedReg::None);
            continue;
        }
        let mut reg = |r: IcedReg| {
            inst.set_op_kind(i, OpKind::Register);
            inst.set_op_register(i, r);
        };
        match kind {
            K::None => {}

            // ---- registers, by class and by modrm slot ----
            //
            // Every slot gets a *different* register number: `reg` takes 0,
            // `rm`/`or_mem` takes 1, `vvvv` takes 2, `is4`/`is5` takes 3. That
            // is not cosmetic. `OpCodeInfo::requires_unique_dest_reg_num` is
            // true for the AVX-512 FP16 complex-multiply family and the
            // gathers, whose destination may not appear in any other operand —
            // give two slots the same XMM and iced's *decoder* answers
            // `InvalidInstruction`, and the encoding silently becomes a
            // `DecoderRejects` line rather than the measurement it should be.
            // Sixteen encodings were misrecorded that way before this rule.
            K::r8_reg => reg(IcedReg::AL),
            K::r8_or_mem => reg(IcedReg::CL),
            K::r8_opcode => reg(IcedReg::CL),
            K::r16_reg | K::r16_reg_mem => reg(IcedReg::AX),
            K::r16_or_mem => reg(IcedReg::CX),
            K::r16_rm => reg(IcedReg::CX),
            K::r16_opcode => reg(IcedReg::DX),
            K::r32_reg | K::r32_reg_mem => reg(IcedReg::EAX),
            K::r32_or_mem | K::r32_or_mem_mpx => reg(IcedReg::ECX),
            K::r32_rm => reg(IcedReg::ECX),
            K::r32_opcode => reg(IcedReg::EDX),
            K::r32_vvvv => reg(IcedReg::EBX),
            K::r64_reg | K::r64_reg_mem => reg(IcedReg::RAX),
            K::r64_or_mem | K::r64_or_mem_mpx => reg(IcedReg::RCX),
            K::r64_rm => reg(IcedReg::RCX),
            K::r64_opcode => reg(IcedReg::RDX),
            K::r64_vvvv => reg(IcedReg::RBX),
            K::mm_reg => reg(IcedReg::MM0),
            K::mm_rm | K::mm_or_mem => reg(IcedReg::MM1),
            K::xmm_reg => reg(IcedReg::XMM0),
            K::xmm_rm | K::xmm_or_mem => reg(IcedReg::XMM1),
            // `xmmp3_vvvv` / `zmmp3_vvvv` name the *first* of the four
            // consecutive source registers AVX512_4FMAPS reads, so the one
            // written here stands for the block `n`..`n+3`.
            K::xmm_vvvv | K::xmmp3_vvvv => reg(IcedReg::XMM2),
            K::xmm_is4 | K::xmm_is5 => reg(IcedReg::XMM3),
            K::ymm_reg => reg(IcedReg::YMM0),
            K::ymm_rm | K::ymm_or_mem => reg(IcedReg::YMM1),
            K::ymm_vvvv => reg(IcedReg::YMM2),
            K::ymm_is4 | K::ymm_is5 => reg(IcedReg::YMM3),
            K::zmm_reg => reg(IcedReg::ZMM0),
            K::zmm_rm | K::zmm_or_mem => reg(IcedReg::ZMM1),
            K::zmm_vvvv | K::zmmp3_vvvv => reg(IcedReg::ZMM2),
            K::tmm_reg => reg(IcedReg::TMM0),
            K::tmm_rm => reg(IcedReg::TMM1),
            K::tmm_vvvv => reg(IcedReg::TMM2),
            K::bnd_reg | K::bnd_or_mem_mpx => reg(IcedReg::BND0),
            K::cr_reg => reg(IcedReg::CR0),
            K::dr_reg => reg(IcedReg::DR0),
            K::tr_reg => reg(IcedReg::TR3),
            // `kp1_reg` is a mask-register *pair* and must be even-numbered.
            K::k_reg | K::kp1_reg => reg(IcedReg::K2),
            K::k_rm | K::k_or_mem => reg(IcedReg::K3),
            K::k_vvvv => reg(IcedReg::K4),
            // `MOV Sreg, r/m16` on CS is illegal; DS is always safe.
            K::seg_reg => reg(IcedReg::DS),
            K::es => reg(IcedReg::ES),
            K::cs => reg(IcedReg::CS),
            K::ss => reg(IcedReg::SS),
            K::ds => reg(IcedReg::DS),
            K::fs => reg(IcedReg::FS),
            K::gs => reg(IcedReg::GS),
            K::al => reg(IcedReg::AL),
            K::cl => reg(IcedReg::CL),
            K::ax => reg(IcedReg::AX),
            K::dx => reg(IcedReg::DX),
            K::eax => reg(IcedReg::EAX),
            K::rax => reg(IcedReg::RAX),
            K::st0 => reg(IcedReg::ST0),
            K::sti_opcode => reg(IcedReg::ST1),

            // ---- memory ----
            K::mem | K::mem_mpx | K::mem_mib | K::sibmem => set_mem(&mut inst, i, IcedReg::None),
            K::mem_vsib32x | K::mem_vsib64x => set_mem(&mut inst, i, IcedReg::XMM1),
            K::mem_vsib32y | K::mem_vsib64y => set_mem(&mut inst, i, IcedReg::YMM1),
            K::mem_vsib32z | K::mem_vsib64z => set_mem(&mut inst, i, IcedReg::ZMM1),
            // `moffs`: an absolute address with no base and no index.
            K::mem_offs => {
                inst.set_op_kind(i, OpKind::Memory);
                inst.set_memory_base(IcedReg::None);
                inst.set_memory_index(IcedReg::None);
                inst.set_memory_index_scale(1);
                inst.set_memory_displ_size(if bits64 { 8 } else { 4 });
                inst.set_memory_displacement64(SCRATCH_MID);
            }
            K::seg_rSI => inst.set_op_kind(
                i,
                if bits64 {
                    OpKind::MemorySegRSI
                } else {
                    OpKind::MemorySegESI
                },
            ),
            K::seg_rDI => inst.set_op_kind(
                i,
                if bits64 {
                    OpKind::MemorySegRDI
                } else {
                    OpKind::MemorySegEDI
                },
            ),
            K::es_rDI => inst.set_op_kind(
                i,
                if bits64 {
                    OpKind::MemoryESRDI
                } else {
                    OpKind::MemoryESEDI
                },
            ),
            // XLAT, whose operand the encoder insists is exactly `[rbx+al]`.
            K::seg_rBX_al => {
                inst.set_op_kind(i, OpKind::Memory);
                inst.set_memory_base(if bits64 { IcedReg::RBX } else { IcedReg::EBX });
                inst.set_memory_index(IcedReg::AL);
                inst.set_memory_index_scale(1);
                inst.set_memory_displ_size(0);
                inst.set_memory_displacement64(0);
            }

            // ---- immediates ----
            K::imm8 | K::imm4_m2z if immediates > 0 => {
                inst.set_op_kind(i, OpKind::Immediate8_2nd);
                inst.set_immediate8_2nd(0);
            }
            K::imm8 | K::imm4_m2z => {
                inst.set_op_kind(i, OpKind::Immediate8);
                inst.set_immediate8(0);
            }
            K::imm8_const_1 => {
                inst.set_op_kind(i, OpKind::Immediate8);
                inst.set_immediate8(1);
            }
            K::imm8sex16 => {
                inst.set_op_kind(i, OpKind::Immediate8to16);
                inst.set_immediate8to16(0);
            }
            K::imm8sex32 => {
                inst.set_op_kind(i, OpKind::Immediate8to32);
                inst.set_immediate8to32(0);
            }
            K::imm8sex64 => {
                inst.set_op_kind(i, OpKind::Immediate8to64);
                inst.set_immediate8to64(0);
            }
            K::imm16 => {
                inst.set_op_kind(i, OpKind::Immediate16);
                inst.set_immediate16(0);
            }
            K::imm32 => {
                inst.set_op_kind(i, OpKind::Immediate32);
                inst.set_immediate32(0);
            }
            K::imm32sex64 => {
                inst.set_op_kind(i, OpKind::Immediate32to64);
                inst.set_immediate32to64(0);
            }
            K::imm64 => {
                inst.set_op_kind(i, OpKind::Immediate64);
                inst.set_immediate64(0);
            }

            // ---- branches ----
            // Every branch targets `CODE_BASE` — mapped and executable, so a
            // taken branch cannot fault. Where it lands does not matter: the
            // sweep executes exactly one instruction and then stops.
            K::br16_1 | K::br16_2 | K::xbegin_2 | K::brdisp_2 => {
                inst.set_op_kind(i, OpKind::NearBranch16);
                inst.set_near_branch16(CODE_BASE as u16);
            }
            K::br32_1 | K::br32_4 | K::xbegin_4 | K::brdisp_4 => {
                inst.set_op_kind(i, OpKind::NearBranch32);
                inst.set_near_branch32(CODE_BASE as u32);
            }
            K::br64_1 | K::br64_4 => {
                inst.set_op_kind(i, OpKind::NearBranch64);
                inst.set_near_branch64(CODE_BASE);
            }
            K::farbr2_2 => {
                inst.set_op_kind(i, OpKind::FarBranch16);
                inst.set_far_branch16(CODE_BASE as u16);
                inst.set_far_branch_selector(0x33);
            }
            K::farbr4_2 => {
                inst.set_op_kind(i, OpKind::FarBranch32);
                inst.set_far_branch32(CODE_BASE as u32);
                inst.set_far_branch_selector(0x33);
            }

            // A kind this file cannot express. Never reached for the claimed
            // set today; `every_claimed_code_is_buildable` is what says so.
            _ => return None,
        }
        if matches!(
            kind,
            K::imm8
                | K::imm4_m2z
                | K::imm8_const_1
                | K::imm8sex16
                | K::imm8sex32
                | K::imm8sex64
                | K::imm16
                | K::imm32
                | K::imm32sex64
                | K::imm64
        ) {
            immediates += 1;
        }
    }

    // A handful of EVEX encodings — the gathers, the scatters and the gather
    // prefetches — cannot be encoded with `k0` at all, because the opmask says
    // which elements to touch and `k0` would mean "none". `OpCodeInfo` says
    // which those are, so this stays derived rather than becoming a list of
    // gather mnemonics. They are the one place the canonical form is not the
    // plainest one; it is the plainest one that *exists*.
    if op.require_op_mask_register() {
        inst.set_op_mask(IcedReg::K1);
    }

    Some(inst)
}

// ---------------------------------------------------------------------------
// Classification
// ---------------------------------------------------------------------------

/// The marker that identifies `engine/evex.rs`'s refusal, and the two
/// delimiters that bracket the part of its message this file keys on.
///
/// # How much of the message is the expectation
///
/// The guard's error reads
///
/// ```text
/// Vaddps: this EVEX encoding carries an EVEX opmask register (k1-k7), which
/// remu64's handler for Vaddps does not model; refusing rather than executing
/// it as if the field were absent
/// ```
///
/// Keying on the whole sentence would make this file fail on a typo fix, which
/// is churn with no signal. Keying on nothing — recording a bare
/// `RefusedByGuard` — would let the guard's reason drift silently, and the
/// reason is the entire reason there is no allowlist here: `EvexFeature`'s
/// per-feature granularity is the design (`VPCMPEQB` models the mask
/// *destination* and not a write-mask *on* it, so one form runs and the other
/// refuses), and a bare marker cannot tell those two apart.
///
/// So the key is exactly the **feature list the guard names** — the text
/// between "carries " and ", which remu64" — and nothing else. Rewording the
/// frame is free; renaming a feature, adding one to a refusal, or dropping one
/// fails this file and names the encodings it moved.
///
/// If the frame ever changes so that the feature list cannot be found, that is
/// a single named failure (`guard_message_shape`), not six hundred mismatched
/// lines.
const GUARD_MARK: &str = "this EVEX encoding carries ";
const GUARD_TAIL: &str = ", which remu64";

#[derive(Debug, Clone, PartialEq, Eq)]
enum Class {
    Executes,
    RefusedByGuard(String),
    NoArm,
    DecoderRejects(&'static str),
}

impl fmt::Display for Class {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Class::Executes => write!(f, "Executes"),
            Class::RefusedByGuard(why) => write!(f, "RefusedByGuard [{why}]"),
            Class::NoArm => write!(f, "NoArm"),
            Class::DecoderRejects(why) => write!(f, "DecoderRejects [{why}]"),
        }
    }
}

/// What one operand *shape* of an encoding does, in the one place this file's
/// four classes are too coarse.
///
/// [`Class::Executes`] deliberately folds "the handler ran" and "the handler
/// refused this operand with an error of its own" into one word, and for the
/// canonical shape that costs nothing worth a line: the only claimed encodings
/// it hides are MMX's, whose refusal is P1.13's open decision and is recorded
/// wholesale already. For the *second* shape it would hide the entire finding —
/// `PEXTRW m16` refused with a message of its own, and so do the twenty EVEX
/// shift-by-immediate encodings below. So the shape section separates them:
/// [`Runs`](ShapeOutcome::Runs) is a handler that ran, and
/// [`Refuses`](ShapeOutcome::Refuses) is a handler that ran and said no.
///
/// The guard's feature list and a `DecoderRejects` reason are *not* repeated
/// here — the `CODE` line already carries the first, and the second is a fact
/// about iced's tables — so that a shape line stays one short sentence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShapeOutcome {
    /// A handler ran to completion, or to an error that is not a refusal (a
    /// fault, a divide by zero — outcomes that depend on the data, not on
    /// whether this shape is modelled).
    Runs,
    /// A handler ran and returned an `UnsupportedInstruction` of its own. This
    /// is the class `PEXTRW m16, xmm, imm8` was in for its whole life.
    Refuses,
    /// `engine/evex.rs`'s guard refused it.
    RefusedByGuard,
    /// The dispatch match's single fall-through arm.
    NoArm,
    /// This shape could not be built, encoded or round-tripped — usually
    /// because the memory form of these bytes is a *different* `Code`.
    Unbuildable(&'static str),
}

impl fmt::Display for ShapeOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ShapeOutcome::Runs => write!(f, "Runs"),
            ShapeOutcome::Refuses => write!(f, "Refuses"),
            ShapeOutcome::RefusedByGuard => write!(f, "RefusedByGuard"),
            ShapeOutcome::NoArm => write!(f, "NoArm"),
            ShapeOutcome::Unbuildable(why) => write!(f, "Unbuildable [{why}]"),
        }
    }
}

/// The reusable half of the probe: one engine, rewound between encodings.
///
/// A fresh `Engine` per `Code` would be tidier but the sweep is ~5,000
/// encodings and this keeps it in the seconds. Nothing survives a rewind that
/// could change a *classification*: the code page is rewritten, the scratch
/// page is not read for anything the classification depends on, and every
/// register is reseeded.
struct Probe {
    engine: Engine<remu64::OwnedMemory<0x1000>, 0x1000>,
}

impl Probe {
    fn new(sweep: Sweep) -> Self {
        let mut engine = Engine::new(sweep.engine_mode());
        engine
            .memory
            .map(CODE_BASE, 0x1000, Permission::ALL)
            .unwrap();
        engine
            .memory
            .map(SCRATCH, SCRATCH_LEN, Permission::ALL)
            .unwrap();
        Probe { engine }
    }

    /// The `UnsupportedInstruction` message this encoding produced, or `None`.
    ///
    /// `None` is every other outcome — it ran to the end, or it faulted, or it
    /// divided by zero — because all of those mean a handler ran, which is the
    /// only thing this file's [`Class::Executes`] claims. The two callers below
    /// differ only in how finely they read the `Some` case.
    fn refusal(&mut self, bytes: &[u8]) -> Option<String> {
        // Wipe the code page so a shorter encoding cannot execute the tail of a
        // longer one if the engine ever ran past the instruction under test.
        self.engine
            .memory
            .write(CODE_BASE, &[0x90u8; 0x40])
            .unwrap();
        self.engine.memory.write(CODE_BASE, bytes).unwrap();
        for reg in [
            Register::RAX,
            Register::RBX,
            Register::RCX,
            Register::RDX,
            Register::RSI,
            Register::RDI,
            Register::RBP,
            Register::R8,
            Register::R9,
            Register::R10,
            Register::R11,
            Register::R12,
            Register::R13,
            Register::R14,
            Register::R15,
        ] {
            self.engine.reg_write(reg, SCRATCH_MID);
        }
        self.engine
            .reg_write(Register::RSP, SCRATCH + SCRATCH_LEN as u64 - 0x100);
        // The direct far branches this file builds carry selector 0x33 (see
        // `K::farbr*`). Start every probe on that CS, so those transfers keep
        // the selector — a same-width transfer that runs to the end — rather
        // than reaching `FarTransferChangesCodeWidth` for a selector nothing
        // named. Either outcome is `Executes` here (a handler ran); this
        // keeps the surface's own far jumps on the path that completes.
        self.engine.cpu.segments.cs.selector = 0x33;

        match self.engine.emu_start(CODE_BASE, 0, 0, 1) {
            Err(EmulatorError::UnsupportedInstruction(what)) => Some(what),
            _ => None,
        }
    }

    fn run(&mut self, bytes: &[u8], mnemonic: iced_x86::Mnemonic) -> Class {
        match self.refusal(bytes) {
            None => Class::Executes,
            Some(what) => {
                if what == format!("{mnemonic:?}") {
                    // The single fall-through arm of the dispatch match, whose
                    // payload is exactly `format!("{mnemonic:?}")`. No handler
                    // formats that string.
                    Class::NoArm
                } else if let Some(why) = guard_reason(&what) {
                    Class::RefusedByGuard(why)
                } else {
                    // A handler's own "I do not model this operand" refusal —
                    // an MM register, say. A handler ran, which is all this
                    // file claims for `Executes`.
                    Class::Executes
                }
            }
        }
    }

    /// The same execution, read one distinction finer: a handler's own refusal
    /// is [`ShapeOutcome::Refuses`] here rather than being folded into
    /// "a handler ran". See [`ShapeOutcome`] for why the shape section needs
    /// that and the `CODE` lines do not.
    fn outcome(&mut self, bytes: &[u8], mnemonic: iced_x86::Mnemonic) -> ShapeOutcome {
        match self.refusal(bytes) {
            None => ShapeOutcome::Runs,
            Some(what) if what == format!("{mnemonic:?}") => ShapeOutcome::NoArm,
            Some(what) if guard_reason(&what).is_some() => ShapeOutcome::RefusedByGuard,
            Some(_) => ShapeOutcome::Refuses,
        }
    }
}

/// The feature list out of a guard refusal, or `None` if this is not one.
fn guard_reason(message: &str) -> Option<String> {
    let start = message.find(GUARD_MARK)? + GUARD_MARK.len();
    let rest = &message[start..];
    let end = rest.find(GUARD_TAIL)?;
    Some(rest[..end].to_string())
}

/// Build, encode and round-trip one shape of one `Code`, or say why not.
///
/// Everything up to the point of execution, shared by the `CODE` lines (which
/// probe [`Shape::Reg`]) and the `SHAPE` lines (which probe both). The `Err` is
/// the same reason string a [`Class::DecoderRejects`] line records.
fn encoded(
    code: Code,
    sweep: Sweep,
    shape: Shape,
) -> Result<(Vec<u8>, iced_x86::Mnemonic), &'static str> {
    let op = code.op_code();
    let Some(inst) = build(code, sweep, shape) else {
        return Err("unbuildable operand kind");
    };

    let mut encoder = Encoder::new(sweep.bitness());
    if encoder.encode(&inst, CODE_BASE).is_err() {
        return Err("encode");
    }
    let bytes = encoder.take_buffer();
    if bytes.is_empty() || bytes.len() > 0x20 {
        return Err("encode");
    }

    // The round trip. Without it a mis-built operand silently probes a
    // different instruction than the line claims — the exact silent-wrong-test
    // shape rule 4 of Phase 0 exists to catch. The decoder is configured
    // exactly as `engine.rs`'s is (`DecoderOptions::NONE`), so
    // `DecoderRejects` means precisely "the engine's own decoder does not
    // produce this `Code` from these bytes" — `Jmp_rel16`, for instance, whose
    // `66` prefix Intel's decoder ignores on a near branch in 64-bit mode.
    let mut decoder = Decoder::with_ip(sweep.bitness(), &bytes, CODE_BASE, DecoderOptions::NONE);
    let mut decoded = Vec::new();
    let mut consumed = 0usize;
    while consumed < bytes.len() {
        let inst = decoder.decode();
        if decoder.last_error() != DecoderError::None {
            return Err("decode");
        }
        consumed += inst.len();
        decoded.push(inst);
        if decoded.len() > 2 {
            break;
        }
    }
    // `FSTENV`, `FSAVE`, `FSTSW`, `FCLEX` and the other waiting x87 forms are
    // one `Code` to iced's *encoder*, which folds the leading `9B` in, and two
    // instructions to its *decoder*, which always splits `WAIT` off. remu64
    // decodes with that same decoder, so it never sees these `Code`s at all: it
    // sees `Fwait` and then the `FN` sibling, each of which has its own line in
    // this file. Recorded under its own reason rather than as a bare round-trip
    // failure, because the fact is about iced's tables and not about remu64 —
    // and because `WAIT` having no arm is exactly the bug P1.3 found.
    if op.fwait() && decoded.len() == 2 && decoded[0].mnemonic() == iced_x86::Mnemonic::Wait {
        return Err("FWAIT prefix, decoded as two instructions");
    }
    if decoded.len() != 1 || consumed != bytes.len() {
        return Err("multiple instructions");
    }
    if decoded.last().unwrap().code() != code {
        return Err("round trip");
    }

    let mnemonic = decoded[0].mnemonic();
    Ok((bytes, mnemonic))
}

/// Build, encode, round-trip and execute the canonical shape of one `Code`.
fn classify(code: Code, sweep: Sweep, probe: &mut Probe) -> Class {
    match encoded(code, sweep, Shape::Reg) {
        Err(why) => Class::DecoderRejects(why),
        Ok((bytes, mnemonic)) => probe.run(&bytes, mnemonic),
    }
}

/// The same, for either shape, in the finer vocabulary the shape section needs.
fn shape_outcome(code: Code, sweep: Sweep, shape: Shape, probe: &mut Probe) -> ShapeOutcome {
    match encoded(code, sweep, shape) {
        Err(why) => ShapeOutcome::Unbuildable(why),
        Ok((bytes, mnemonic)) => probe.outcome(&bytes, mnemonic),
    }
}

// ---------------------------------------------------------------------------
// The file
// ---------------------------------------------------------------------------

fn expected_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("isa_surface.expected")
}

const HEADER: &str = "\
# remu64's ISA surface, measured by execution. Generated -- do not hand-edit.
#
#   REMU64_ISA_SURFACE_BLESS=1 cargo test -p remu64 --test isa_surface
#
# FEATURE <name> <claimed|unclaimed> [where the claim comes from]
#     How the claimed set was computed. A family is claimed when remu64's own
#     CPUID -- executed in the engine, not copied from engine/instructions/
#     system.rs -- sets the bit that advertises it, or when it is
#     architecturally unconditional. `unmapped` means this file knows no CPUID
#     bit for the family, which is the default and is why XOP, SSE4a, AMX,
#     Padlock and the rest are absent below without being named anywhere.
#
#     Two things are claimed by a written-down rule instead of by CPUID, both
#     argued in tests/isa_surface.rs and both named by P1.12:
#       * MMX -- CPUID.(01H):EDX bit 23 is deliberately clear, and P1.13 is the
#         open decision about whether to implement or to document.
#       * every EVEX encoding -- *regardless* of the AVX512_* lines below, which
#         are unmapped because remu64 answers no AVX-512 CPUID bit at all. P1.6
#         made running the plain form and refusing the featured one a decision,
#         and a decision must not drift.
#
# CODE64/CODE32 <Code> <Classification> [reason]
#     Executes           -- a handler ran, to completion or to its own error.
#     RefusedByGuard [f] -- engine/evex.rs refused it, naming feature list f.
#     NoArm              -- the dispatch match's single fall-through arm.
#     DecoderRejects [w] -- could not be built, encoded or round-tripped.
#
#     One operand shape each: the canonical build resolves every `r/m` slot to
#     a register. The SHAPE lines below are the other half.
#
# SHAPECOUNT64/SHAPECOUNT32 dual-shaped|both-shapes-probed <n>
#     How many claimed encodings have a second operand shape at all (an operand
#     kind in iced's `*_or_mem` block), and how many of those were successfully
#     built, encoded and round-tripped in *both* shapes. The SHAPE section below
#     lists only differences, so these two lines are its denominator; without
#     them the section could shrink to nothing and read as good news.
#
# SHAPE64/SHAPE32 <Code> <with a register> -> <with memory>
#     One line per encoding whose *second* operand shape -- the same encoding
#     with its `r/m` slot as [rax]/[eax] -- does something different from the
#     canonical one. Silence means the two shapes behave alike.
#
#     Runs              -- a handler ran (to the end, or to a fault or a divide
#                          by zero, which depend on the data and not on whether
#                          the shape is modelled).
#     Refuses           -- a handler ran and returned an UnsupportedInstruction
#                          of its own. `PEXTRW m16, xmm, imm8` was in this class
#                          for its entire life while its CODE line said
#                          `Executes`, which is why this vocabulary is one
#                          distinction finer than the one above.
#     RefusedByGuard    -- engine/evex.rs's guard refused it (the CODE line
#                          above carries the feature list).
#     NoArm             -- the dispatch match's fall-through arm.
#     Unbuildable [w]   -- this shape could not be built, encoded or
#                          round-tripped; usually the memory form of those bytes
#                          is a different `Code` entirely.
#
# Adding a dispatch arm, removing one, or changing a guard's reason all move
# lines here, and the test fails until this file moves with them in the same
# commit. That is the whole point of it.
";

/// The measured surface, as the lines that belong in the file.
fn measure() -> Vec<String> {
    let advertised = Advertised::measure();
    let mut lines = Vec::new();

    // The FEATURE roster, over every feature any in-universe encoding mentions.
    let mut features: BTreeMap<String, CpuidFeature> = BTreeMap::new();
    for code in Code::values() {
        if !in_universe(code, Sweep::Bits64) && !in_universe(code, Sweep::Bits32) {
            continue;
        }
        for &f in code.cpuid_features() {
            features.insert(format!("{f:?}"), f);
        }
    }
    for (name, &f) in &features {
        lines.push(format!("FEATURE {name} {}", advertised.describe(f)));
    }

    for sweep in [Sweep::Bits64, Sweep::Bits32] {
        let mut probe = Probe::new(sweep);
        let mut dual = 0usize;
        let mut probed = 0usize;
        let mut shape_lines = Vec::new();
        for code in Code::values() {
            if !is_claimed(code, sweep, &advertised) {
                continue;
            }
            let class = classify(code, sweep, &mut probe);
            lines.push(format!("{} {code:?} {class}", sweep.tag()));

            if !has_dual_shape(code) {
                continue;
            }
            dual += 1;
            let with_reg = shape_outcome(code, sweep, Shape::Reg, &mut probe);
            let with_mem = shape_outcome(code, sweep, Shape::Mem, &mut probe);
            if !matches!(with_reg, ShapeOutcome::Unbuildable(_))
                && !matches!(with_mem, ShapeOutcome::Unbuildable(_))
            {
                probed += 1;
            }
            // Only the differences get a line. See "The second shape" in the
            // module docs for why this file records a difference rather than a
            // second full column, and for what that choice cannot see.
            if with_reg != with_mem {
                shape_lines.push(format!(
                    "{} {code:?} {} -> {}",
                    sweep.shape_tag(),
                    with_reg,
                    with_mem
                ));
            }
        }
        // The denominator, pinned. A difference-only section cannot show how
        // many encodings it looked at, and a denominator that can shrink in
        // silence is the defect this whole file exists against: these two lines
        // move when iced's tables change or when the claimed set does, and a
        // reviewer sees the movement beside the differences it explains.
        lines.push(format!("{} dual-shaped {dual}", sweep.count_tag()));
        lines.push(format!("{} both-shapes-probed {probed}", sweep.count_tag()));
        lines.extend(shape_lines);
    }

    lines
}

fn parse(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim_end();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut it = line.splitn(3, ' ');
        let (Some(tag), Some(key)) = (it.next(), it.next()) else {
            panic!("malformed line in isa_surface.expected: {line}");
        };
        let value = it.next().unwrap_or("").to_string();
        out.insert(format!("{tag} {key}"), value);
    }
    out
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// Everything in the claimed set has to be expressible, or the file's
/// denominator is quietly wrong.
#[test]
fn every_claimed_code_is_buildable() {
    let advertised = Advertised::measure();
    let mut bad = Vec::new();
    for sweep in [Sweep::Bits64, Sweep::Bits32] {
        for code in Code::values() {
            if !is_claimed(code, sweep, &advertised) {
                continue;
            }
            // Both shapes, because `build` has to express the operand kinds of
            // either. They differ only in the `r/m` slot, so a kind this file
            // cannot express fails in both -- but asserting it over both is
            // what keeps that true as the builder changes.
            for shape in [Shape::Reg, Shape::Mem] {
                if build(code, sweep, shape).is_none() {
                    bad.push(format!("{} {code:?} ({})", sweep.tag(), shape.tag()));
                }
            }
        }
    }
    assert!(
        bad.is_empty(),
        "isa_surface.rs cannot build an operand kind used by {} claimed encoding(s); \
         add the kind to `build` rather than letting them classify as DecoderRejects:\n  {}",
        bad.len(),
        bad.join("\n  ")
    );
}

/// The guard's message still has the shape `guard_reason` reads.
///
/// Checked against a live refusal rather than against a literal, so this fails
/// when `engine/evex.rs` is reworded in a way that breaks the key — one named
/// failure instead of hundreds of mismatched lines.
#[test]
fn guard_message_shape() {
    // EVEX.512 vaddps zmm0, zmm1, zmm2 -- a ZMM operand, which no handler models.
    let mut probe = Probe::new(Sweep::Bits64);
    let inst = build(
        Code::EVEX_Vaddps_zmm_k1z_zmm_zmmm512b32_er,
        Sweep::Bits64,
        Shape::Reg,
    )
    .expect("the canonical EVEX.512 VADDPS must be buildable");
    let mut encoder = Encoder::new(64);
    encoder.encode(&inst, CODE_BASE).unwrap();
    let bytes = encoder.take_buffer();
    let class = probe.run(&bytes, iced_x86::Mnemonic::Vaddps);
    match class {
        // Only that a feature list came back at all. *Which* features the guard
        // names is the expected file's business, not this test's — keeping the
        // two apart is what lets a wording change fail in exactly one place,
        // with a diff that says which encodings it moved.
        Class::RefusedByGuard(why) => assert!(
            !why.is_empty(),
            "the guard refused, but the feature list between {GUARD_MARK:?} and \
             {GUARD_TAIL:?} is empty"
        ),
        other => panic!(
            "EVEX.512 VADDPS classified as {other}, not a guard refusal. Either the guard \
             changed, or `guard_reason`'s markers ({GUARD_MARK:?} / {GUARD_TAIL:?}) no longer \
             appear in engine/evex.rs's message and every refusal is being misread."
        ),
    }
}

/// The floor on how many rows a regeneration may write.
///
/// **7,507** — 3,787 `CODE64`, 3,564 `CODE32`, 139 `FEATURE` and 17 shape rows,
/// counted from the file itself. It is a floor on the *bless*, not on the
/// comparison: the comparison is already protected by the file it compares
/// against, and it is only the write that can replace that file with a smaller
/// truth than the one it had.
///
/// **It sits on the measurement, and it used to sit 507 below it.** The
/// argument for the headroom was "room under it for a deliberate contraction of
/// the claimed set" — but 507 rows is not headroom for a deliberate anything.
/// The EVEX wave that added `evex_forms.rs` was 500 rows: a bless that lost
/// every one of them, and with them every AVX-512 claim this engine makes,
/// would have been written at a floor of 7,000 and caught by nothing
/// afterwards, because the file it overwrites is the thing that would have
/// caught it. A deliberate contraction is exactly the case the assertion below
/// already has a protocol for — *"lower the floor in the same commit and say
/// why"* — which is this project's rule for every other ratchet and costs one
/// line in the commit that meant it. **Raise this in the same commit that
/// legitimately grows the claimed set**; the bless prints the number it wrote.
const BLESS_FLOOR: usize = 7507;

/// The file, in both directions.
#[test]
fn isa_surface_matches_the_expectation_file() {
    let path = expected_path();
    let lines = measure();

    if std::env::var_os("REMU64_ISA_SURFACE_BLESS").is_some() {
        // The floor on what may be written, and it is here rather than beside
        // the comparison because this is the one path that *replaces* the
        // authority instead of being checked against it.
        //
        // Everything downstream reads this file as the claimed set — this
        // test's own comparison, `tests/differential/census.rs`'s three
        // populations, `tests/shape_equivalence.rs`'s sweep. A bless that
        // measured nothing writes an empty file, and the very next run compares
        // empty against empty and reports `ok`; so does the census, whose
        // populations are then all zero and whose ceilings are upper bounds. A
        // regeneration is the only moment at which "measured nothing" cannot be
        // caught by anything else, because the thing that would have caught it
        // is what is being overwritten.
        assert!(
            lines.len() >= BLESS_FLOOR,
            "refusing to regenerate {}: this run measured only {} rows, below \
             the floor of {BLESS_FLOOR}. The file is the authority every other \
             instrument reads, and a bless is the one write nothing else \
             checks. If the claimed set really did shrink this far, lower the \
             floor in the same commit and say why.",
            path.display(),
            lines.len()
        );
        let mut out = String::from(HEADER);
        for line in &lines {
            out.push_str(line);
            out.push('\n');
        }
        std::fs::write(&path, out).expect("could not write isa_surface.expected");
        eprintln!("blessed {} lines into {}", lines.len(), path.display());
        return;
    }

    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "cannot read {}: {e}\nGenerate it with \
             REMU64_ISA_SURFACE_BLESS=1 cargo test -p remu64 --test isa_surface",
            path.display()
        )
    });
    let expected = parse(&text);
    let actual = parse(&lines.join("\n"));

    let mut appeared = Vec::new();
    let mut vanished = Vec::new();
    let mut changed = Vec::new();
    for (key, value) in &actual {
        match expected.get(key) {
            None => appeared.push(format!("{key} {value}")),
            Some(old) if old != value => changed.push(format!("{key}: {old}  ->  {value}")),
            Some(_) => {}
        }
    }
    for key in expected.keys() {
        if !actual.contains_key(key) {
            vanished.push(format!("{key} {}", expected[key]));
        }
    }

    if appeared.is_empty() && vanished.is_empty() && changed.is_empty() {
        return;
    }

    let mut msg = String::new();
    msg.push_str(
        "\nremu64's measured ISA surface no longer matches tests/isa_surface.expected.\n\n\
         This is not a bug in this test. The file records, per encoding, what the engine \n\
         actually does -- and something changed what it does. If the change was intended, \n\
         regenerate the file and commit it *in the same commit as the change*:\n\n    \
         REMU64_ISA_SURFACE_BLESS=1 cargo test -p remu64 --test isa_surface\n\n\
         then read the diff: every line in it should be a line you meant to move.\n",
    );
    let mut section = |title: &str, rows: &[String]| {
        if rows.is_empty() {
            return;
        }
        msg.push_str(&format!("\n{title} ({}):\n", rows.len()));
        for row in rows.iter().take(40) {
            msg.push_str("    ");
            msg.push_str(row);
            msg.push('\n');
        }
        if rows.len() > 40 {
            msg.push_str(&format!("    ... and {} more\n", rows.len() - 40));
        }
    };
    section(
        "CLASSIFICATION CHANGED -- the engine now answers these differently",
        &changed,
    );
    section(
        "IN THE ENGINE, NOT IN THE FILE -- newly in the claimed set",
        &appeared,
    );
    section(
        "IN THE FILE, NOT IN THE ENGINE -- dropped out of the claimed set",
        &vanished,
    );
    panic!("{msg}");
}

// ---------------------------------------------------------------------------
// A refused data access
// ---------------------------------------------------------------------------

/// What a layout makes of the operand page and of the stack page.
#[derive(Clone, Copy, Debug)]
struct Layout {
    name: &'static str,
    data: Option<Permission>,
    stack: Option<Permission>,
    /// How many bytes of the operand, and of the stack below RSP, are still on
    /// a mapped page before an absent one begins. Zero: not cut.
    cut: u64,
}

/// An instruction whose data access is refused has changed nothing: not a
/// register, not a flag, not RIP, not a byte of memory. That is what makes
/// resuming at RIP, after repairing the page, correct.
///
/// The host oracle (`scalar_accesses_at_a_guard_page`) proves this against the
/// hardware for a hand-picked roster. This asks every claimed encoding, in both
/// operand shapes, and includes refusals by the stack, which cannot be asked of
/// the host at all.
#[test]
fn a_refused_data_access_changes_nothing() {
    const STACK: u64 = 0x8_0000;
    const PAGE: usize = 0x1000;
    let rw = Permission::READ | Permission::WRITE;
    let mut layouts = vec![
        Layout {
            name: "nothing mapped",
            data: None,
            stack: None,
            cut: 0,
        },
        Layout {
            name: "no data",
            data: None,
            stack: Some(rw),
            cut: 0,
        },
        Layout {
            name: "no stack",
            data: Some(rw),
            stack: None,
            cut: 0,
        },
        Layout {
            name: "read-only",
            data: Some(Permission::READ),
            stack: Some(Permission::READ),
            cut: 0,
        },
    ];
    layouts.extend([2, 6, 12, 28, 60, 100, 300].map(|cut| Layout {
        name: "cut by a page edge",
        data: Some(rw),
        stack: Some(rw),
        cut,
    }));
    let advertised = Advertised::measure();
    let mut refused = 0usize;
    let mut torn: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for sweep in [Sweep::Bits64, Sweep::Bits32] {
        for code in Code::values().filter(|&c| is_claimed(c, sweep, &advertised)) {
            for shape in [Shape::Reg, Shape::Mem] {
                let Ok((bytes, mnemonic)) = encoded(code, sweep, shape) else {
                    continue;
                };
                // A gather clears the part of its mask past its elements before
                // the first load (SDM, MASK[MAXVL-1:..] := 0), so that part
                // starts clear. Every other instruction starts full, which
                // catches one that zeroes its destination too early.
                let seed = if format!("{mnemonic:?}").contains("gather") {
                    [u128::from(u64::MAX), 0]
                } else {
                    [u128::MAX; 2]
                };
                for &layout in &layouts {
                    let mut engine: Engine<remu64::OwnedMemory<0x1000>, 0x1000> =
                        Engine::new(sweep.engine_mode());
                    let memory = &mut engine.memory;
                    memory.map(CODE_BASE, PAGE, Permission::ALL).unwrap();
                    if let Some(p) = layout.data {
                        memory.map(SCRATCH_MID - PAGE as u64, 2 * PAGE, p).unwrap();
                    }
                    if let Some(p) = layout.stack {
                        memory.map(STACK - PAGE as u64, 2 * PAGE, p).unwrap();
                    }
                    memory.write(CODE_BASE, &bytes).unwrap();
                    for reg in 0..16 {
                        engine.cpu.regs[reg] = if layout.cut == 0 {
                            SCRATCH_MID
                        } else {
                            SCRATCH_MID + PAGE as u64 - layout.cut
                        };
                    }
                    engine.cpu.regs[4] = if layout.cut == 0 {
                        STACK
                    } else {
                        STACK - PAGE as u64 + layout.cut
                    };
                    for ymm in engine.cpu.ymm_regs.iter_mut().take(16) {
                        // Every mask element exactly full, so masked forms access.
                        *ymm = seed;
                    }
                    engine.cpu.segments.cs.selector = 0x33;
                    engine.cpu.rip = CODE_BASE;
                    let before = format!("{:?}", engine.cpu);
                    let result = engine.emu_start(CODE_BASE, 0, 0, 1);
                    let Err(
                        EmulatorError::UnmappedMemory { kind, .. }
                        | EmulatorError::PermissionDenied { kind, .. },
                    ) = result
                    else {
                        continue;
                    };
                    if kind == remu64::AccessKind::Fetch {
                        continue;
                    }
                    refused += 1;
                    let after = format!("{:?}", engine.cpu);
                    let mut what = Vec::new();
                    if engine.cpu.rip != CODE_BASE {
                        what.push("rip");
                    }
                    if after != before {
                        let mut rewound = engine.cpu.clone();
                        rewound.rip = CODE_BASE;
                        if format!("{rewound:?}") != before {
                            what.push("cpu");
                        }
                    }
                    for (at, mapped) in [(SCRATCH_MID, layout.data), (STACK, layout.stack)] {
                        if mapped.is_some() {
                            let mut page = vec![0u8; 2 * PAGE];
                            engine.memory.read(at - PAGE as u64, &mut page).unwrap();
                            if page.iter().any(|&b| b != 0) {
                                what.push("memory");
                            }
                        }
                    }
                    if !what.is_empty() {
                        torn.entry(format!("{} {code:?} {}", sweep.tag(), what.join("+")))
                            .or_default()
                            .push(format!("{} {} ({kind:?})", layout.name, layout.cut));
                    }
                }
            }
        }
    }
    println!(
        "refused data accesses: {refused}, encodings that changed state: {}",
        torn.len()
    );
    for (row, layouts) in &torn {
        println!("  {row}: {}", layouts.join(", "));
    }
    assert!(
        refused > 5_000,
        "only {refused} refusals; the layouts are not refusing"
    );
    // These push several words, and the ones that fit are stored before the one
    // that does not. They lie below ESP, which has not moved, and a restart
    // stores the same words again.
    let stored_below_esp = [
        "CODE32 Call_ptr1616 memory",
        "CODE32 Call_ptr1632 memory",
        "CODE32 Pushad memory",
        "CODE32 Pushaw memory",
    ];
    assert_eq!(
        torn.keys().map(String::as_str).collect::<Vec<_>>(),
        stored_below_esp,
        "the encodings that change state before a refused access moved"
    );
}
