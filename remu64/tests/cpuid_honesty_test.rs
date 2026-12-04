//! Every CPUID feature bit remu64 advertises must have somewhere to dispatch to.
//!
//! The standing rule: do not advertise an instruction-set bit via CPUID until
//! the instructions it promises are implemented, because detection-based code
//! believes CPUID and then executes the instruction unconditionally. The
//! concrete failure this rule exists for: leaf 1 EDX bit 11 (SEP) used to be
//! set while neither SYSENTER nor SYSEXIT had a dispatch arm, and on 32-bit
//! Windows SYSENTER *is* the system-call gateway.
//!
//! # How "is this mnemonic dispatched?" is decided
//!
//! Not by reading a second copy of the list — a copy drifts, and a copy is what
//! made the old "pruned to what has somewhere to dispatch to" comment false.
//! Each probe here is a real encoding, assembled with the same crate the engine
//! decodes with, written into emulator memory and **executed**. `engine.rs`'s
//! `Mnemonic` match has exactly one fall-through arm, and it produces
//! `EmulatorError::UnsupportedInstruction` whose payload is the bare
//! `{mnemonic:?}` — no handler formats that string, so it identifies the
//! fall-through and nothing else. Any other outcome (Ok, a fault, a bad-operand
//! error) means dispatch reached a handler, which is the only claim CPUID makes.
//!
//! The check runs in both directions:
//!
//! * [`advertised_bits_dispatch_what_they_promise`] — the advertised words come
//!   from *running* CPUID in the engine, so the table is checked against live
//!   behaviour, not against a copy of the constants. Every set bit must have a
//!   row (a newly-set bit with no row fails), and every instruction a set row
//!   promises must dispatch.
//! * [`deliberately_cleared_bits_stay_cleared_until_their_instructions_land`] —
//!   the rows for bits that were cleared *because* of this rule assert the
//!   instructions are still missing. Implementing SYSENTER without setting SEP
//!   fails this, which is how "turn the bit back on in the same commit" is
//!   enforced rather than merely requested.
//!
//! What this cannot catch: a bit whose promised instruction set is only
//! *partially* dispatched. SSE and SSE2 each promise dozens of
//! instructions and each still has real gaps — the MMX-register interop
//! (CVTPI2PS/CVTPS2PI/CVTTPS2PI, CVTPI2PD/CVTPD2PI/CVTTPD2PI, MOVDQ2Q/MOVQ2DQ,
//! MASKMOVQ, MOVNTQ, PSHUFW) still lacks dispatch arms. The AVX store
//! VMASKMOVDQU now executes in both guest modes; this does not certify all AVX semantics. (SSE3, SSSE3, SSE4.1,
//! AVX2, BMI1, BMI2 and — as of P1.10, and unlike every earlier revision of
//! this paragraph, which named the whole of it as missing — FMA have none
//! left; the P1.5 probe measured that. SSE3 was on that list *wrongly* until
//! Task 15: `FISTTP` is an SSE3 instruction and had no arm, which is exactly
//! the defect this paragraph describes, sitting inside the sentence that
//! denies it. See the SSE3 row below.) Those names are carried here rather
//! than replaced by a pointer, deliberately: this file's whole subject is a
//! *set bit* promising an instruction that is not there, and that argument is
//! abstract until a name makes it concrete. But they are not a source — every
//! one was re-derived from `tests/isa_surface.expected`, where a `NoArm` line
//! **is** the definition of "no dispatch arm", and that file is what a reader
//! should check them against rather than trusting this paragraph. The probes
//! below
//! are the defining members of each set, not its
//! closure, and `tests/differential/{packed,avx,x87,main}.rs` carry the
//! measured gap lists in full. The
//! examples named here used to be SQRTPS, ADDPD and MOVNTDQA, then
//! VEXTRACTF128, VPERM2F128, VPMADDWD and the VPMOVSX/VPMOVZX family, then
//! VCVTPS2PD, VHADDPS, VMOVMSKPS, VCMPSS, VBLENDPS, VROUNDPS and VPTEST, and
//! then PADDSB and the rest of the saturating family, PSLLDQ, VMOVD/VMOVQ,
//! VPCMPISTRI and VPEXTRB/VPINSRB — every one of which the SSE/SSE2 and AVX
//! waves have since closed. **A list of gaps goes stale twice over**:
//! once when the gaps are filled, and once when it is read as the list. The
//! gaps are found by probing and not by reading this paragraph. Clearing those
//! bits is not an option — they are the x86-64 baseline — so the gaps are
//! follow-up work, and the table's job for them is to notice if the *bit* ever
//! outruns the family entirely. Known single-instruction gaps under a set bit
//! are noted inline.

use iced_x86::code_asm::*;
use iced_x86::{Decoder, DecoderOptions, Mnemonic};
use remu64::{EmulatorError, Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};

/// Which of CPUID's four output registers a bit lives in.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Reg {
    /// Only leaf 0x0D subleaf 1 puts a feature *bitmap* in EAX; everywhere
    /// else this file looks, EAX is a maximum-leaf or version word.
    Eax,
    Ebx,
    Ecx,
    Edx,
}

/// Assembles one probe instruction. A plain `fn` pointer rather than a closure
/// so the table stays a `const`-shaped array of data.
type Probe = fn(&mut CodeAssembler) -> Result<(), IcedError>;

/// What a set bit promises the emulated program.
enum Promise {
    /// Instructions that must dispatch while the bit is set. Not necessarily
    /// the whole feature — see the module note on partially-covered families.
    Instructions(&'static [(&'static str, Probe)]),
    /// The bit promises a processor *capability*, not an opcode: paging, MSRs,
    /// interrupt routing, thermal management. No user-mode instruction can
    /// execute it, so the "detection code dies on a missing instruction"
    /// failure mode does not exist for it. The string says why.
    Capability(&'static str),
}

struct Row {
    leaf: u32,
    subleaf: u32,
    reg: Reg,
    bit: u32,
    feature: &'static str,
    promise: Promise,
}

/// Rows deliberately cleared under this rule: `(leaf, reg, bit)`.
///
/// Their probes must keep failing to dispatch. When one starts working, this
/// test fails and tells you to set the bit and delete the entry — in the same
/// commit, which is the whole point.
const DELIBERATELY_CLEARED: &[(u32, Reg, u32)] = &[
    (0x1, Reg::Edx, 5),  // MSR: RDMSR/WRMSR
    (0x1, Reg::Edx, 11), // SEP: SYSENTER/SYSEXIT
    (0x1, Reg::Edx, 23), // MMX
    (0x7, Reg::Ebx, 0),  // FSGSBASE
    (0x7, Reg::Ebx, 18), // RDSEED
];

/// A scratch address held in RAX for every memory-operand probe: mapped,
/// writable and 64-byte aligned, so FXSAVE/XSAVE's alignment rules are met and
/// an alignment fault cannot be mistaken for a dispatch failure.
const SCRATCH: u64 = 0x3000;
const CODE: u64 = 0x2000;

fn table() -> Vec<Row> {
    use Promise::{Capability, Instructions};

    // Capability wordings shared by several bits.
    const PAGING: &str = "paging/TLB capability; no instruction to execute";
    const PLATFORM: &str = "platform/uarch capability; no instruction to execute";
    const MSR_ONLY: &str = "reachable only through MSRs, which CPUID.1:EDX.MSR no longer advertises; no instruction to execute";

    vec![
        // ---------------------------------------------------------------
        // Leaf 1, EDX
        // ---------------------------------------------------------------
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Edx,
            bit: 0,
            feature: "FPU (x87 on chip)",
            promise: Instructions(&[
                ("fld1", |a| a.fld1()),
                ("fabs", |a| a.fabs()),
                ("fstp st1", |a| a.fstp(st1)),
            ]),
        },
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Edx,
            bit: 1,
            feature: "VME",
            promise: Capability(PLATFORM),
        },
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Edx,
            bit: 2,
            feature: "DE (debugging extensions)",
            promise: Capability(PLATFORM),
        },
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Edx,
            bit: 3,
            feature: "PSE",
            promise: Capability(PAGING),
        },
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Edx,
            bit: 4,
            feature: "TSC",
            promise: Instructions(&[("rdtsc", |a| a.rdtsc())]),
        },
        // Cleared. RDMSR/WRMSR have no dispatch arm. Privileged, so a user-mode
        // believer would #GP on real hardware too — the bit is false, which is
        // reason enough.
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Edx,
            bit: 5,
            feature: "MSR (RDMSR/WRMSR)",
            promise: Instructions(&[("rdmsr", |a| a.rdmsr()), ("wrmsr", |a| a.wrmsr())]),
        },
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Edx,
            bit: 6,
            feature: "PAE",
            promise: Capability(PAGING),
        },
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Edx,
            bit: 7,
            feature: "MCE",
            promise: Capability(PLATFORM),
        },
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Edx,
            bit: 8,
            feature: "CX8 (CMPXCHG8B)",
            promise: Instructions(&[("cmpxchg8b [rax]", |a| a.cmpxchg8b(qword_ptr(rax)))]),
        },
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Edx,
            bit: 9,
            feature: "APIC",
            promise: Capability(PLATFORM),
        },
        // Cleared. The confirmed counter-example this test exists for.
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Edx,
            bit: 11,
            feature: "SEP (SYSENTER/SYSEXIT)",
            promise: Instructions(&[("sysenter", |a| a.sysenter()), ("sysexit", |a| a.sysexit())]),
        },
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Edx,
            bit: 12,
            feature: "MTRR",
            promise: Capability(MSR_ONLY),
        },
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Edx,
            bit: 13,
            feature: "PGE",
            promise: Capability(PAGING),
        },
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Edx,
            bit: 14,
            feature: "MCA",
            promise: Capability(MSR_ONLY),
        },
        // This bit promises two families, not one: CMOVcc, and — because FPU
        // is also set — the whole of FCMOVcc. The FCMOV half is probed
        // explicitly, and it is the reason this row is worth more than its
        // integer half suggests. FCMOVcc had no dispatch arm for a long time
        // and this test could not see it, because CMOVcc itself dispatches and
        // the row asked only about CMOVcc: a row that probes the dominant
        // reading of a bit and stops cannot report the other reading's absence.
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Edx,
            bit: 15,
            feature: "CMOV (with FPU: FCMOVcc too)",
            promise: Instructions(&[
                ("cmove eax, ecx", |a| a.cmove(eax, ecx)),
                ("cmovb eax, ecx", |a| a.cmovb(eax, ecx)),
                ("fcmove st(0), st(1)", |a| a.fcmove(st0, st1)),
                ("fcmovnu st(0), st(1)", |a| a.fcmovnu(st0, st1)),
            ]),
        },
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Edx,
            bit: 16,
            feature: "PAT",
            promise: Capability(PAGING),
        },
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Edx,
            bit: 17,
            feature: "PSE-36",
            promise: Capability(PAGING),
        },
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Edx,
            bit: 19,
            feature: "CLFSH (CLFLUSH)",
            promise: Instructions(&[("clflush [rax]", |a| a.clflush(byte_ptr(rax)))]),
        },
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Edx,
            bit: 21,
            feature: "DS (debug store)",
            promise: Capability(MSR_ONLY),
        },
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Edx,
            bit: 22,
            feature: "ACPI (thermal/clock control)",
            promise: Capability(MSR_ONLY),
        },
        // Cleared: no MM registers and no MMX dispatch anywhere.
        //
        // The probes have to be MMX-*exclusive* mnemonics. `paddb mm0, mm1`
        // would look dispatched: `Mnemonic::Paddb` is shared with the SSE2
        // form, so the arm exists and the handler rejects the operand with
        // "Unsupported register: MM0" instead of falling through. That is the
        // methodological edge of this file — it answers "does this mnemonic
        // have an arm", which is the question CPUID's promise turns on, so a
        // feature whose mnemonics are shared needs a mnemonic only it uses.
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Edx,
            bit: 23,
            feature: "MMX",
            promise: Instructions(&[
                ("emms", |a| a.emms()),
                ("pshufw mm0, mm1, 0", |a| a.pshufw(mm0, mm1, 0)),
                ("movntq [rax], mm0", |a| a.movntq(ptr(rax), mm0)),
            ]),
        },
        // P1.15: this line named a gap that `isa_surface.expected` says is
        // closed. Rewritten to point at the generated file instead of
        // repeating it, because a hand-carried gap list beside a generated
        // artefact is this tree's most-repeated defect and this one had gone
        // stale in six places at once.
        // All four of FXSAVE, FXSAVE64, FXRSTOR and FXRSTOR64 dispatch.
        // `isa_surface.expected` is the authority; grep it for `Fxrstor64`.
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Edx,
            bit: 24,
            feature: "FXSR (FXSAVE/FXRSTOR)",
            promise: Instructions(&[
                ("fxsave [rax]", |a| a.fxsave(ptr(rax))),
                ("fxrstor [rax]", |a| a.fxrstor(ptr(rax))),
            ]),
        },
        // P1.15: this line named a gap that `isa_surface.expected` says is
        // closed. Rewritten to point at the generated file instead of
        // repeating it, because a hand-carried gap list beside a generated
        // artefact is this tree's most-repeated defect and this one had gone
        // stale in six places at once.
        // The nine this named -- SQRTPS/SQRTSS, MAXPS/MINPS, ANDNPS, RCPPS,
        // RSQRTPS, MOVMSKPS, MOVNTPS -- all Execute now. What SSE still lacks
        // is the MMX-interop half the module note lists, and only that.
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Edx,
            bit: 25,
            feature: "SSE",
            promise: Instructions(&[
                ("movaps xmm0, xmm1", |a| a.movaps(xmm0, xmm1)),
                ("addps xmm0, xmm1", |a| a.addps(xmm0, xmm1)),
                ("shufps xmm0, xmm1, 0", |a| a.shufps(xmm0, xmm1, 0)),
                ("ldmxcsr [rax]", |a| a.ldmxcsr(dword_ptr(rax))),
            ]),
        },
        // P1.15: this line named a gap that `isa_surface.expected` says is
        // closed. Rewritten to point at the generated file instead of
        // repeating it, because a hand-carried gap list beside a generated
        // artefact is this tree's most-repeated defect and this one had gone
        // stale in six places at once.
        // Every one this named -- ADDPD/MULPD/SUBPD/DIVPD, SQRTPD,
        // COMISD/UCOMISD, ANDPD/XORPD, MOVHPD/MOVLPD, CVTPD2DQ -- Executes.
        // SSE2's remaining hole is the MMX-interop conversions, per the
        // module note.
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Edx,
            bit: 26,
            feature: "SSE2",
            promise: Instructions(&[
                ("movdqa xmm0, xmm1", |a| a.movdqa(xmm0, xmm1)),
                ("paddb xmm0, xmm1", |a| a.paddb(xmm0, xmm1)),
                ("pshufd xmm0, xmm1, 0", |a| a.pshufd(xmm0, xmm1, 0)),
                ("cvtsi2sd xmm0, ecx", |a| a.cvtsi2sd(xmm0, ecx)),
            ]),
        },
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Edx,
            bit: 27,
            feature: "SS (self snoop)",
            promise: Capability(PLATFORM),
        },
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Edx,
            bit: 28,
            feature: "HTT (max APIC IDs valid)",
            promise: Capability(PLATFORM),
        },
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Edx,
            bit: 29,
            feature: "TM (thermal monitor)",
            promise: Capability(MSR_ONLY),
        },
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Edx,
            bit: 31,
            feature: "PBE (pending break enable)",
            promise: Capability(PLATFORM),
        },
        // ---------------------------------------------------------------
        // Leaf 1, ECX
        // ---------------------------------------------------------------
        // Set by wave 3C.4, and not before: SSE3 was cleared under this rule
        // while none of its nine instructions had a dispatch arm, and the bit
        // and the arms moved in the same change. All nine are named here rather
        // than a representative few, because the family is small enough for the
        // whole of it to be the promise — and because the two `*DUP` mnemonics
        // differ by one letter, so a row naming only one of them would let the
        // other go missing.
        //
        // **And that argument was still not enough.** "All nine" meant all
        // nine *vector* instructions, and SSE3 does not stop at the vector
        // unit: `FISTTP` is an SSE3 instruction too — the x87 store that
        // truncates without a control-word round trip, which is why SSE3
        // introduced it — and it had no dispatch arm in any of its three
        // widths. So CPUID.(01H):ECX bit 0 was lying for as long as it has been
        // set, and this test could not see it, because the promise it checked
        // was a hand-written subset of the family and `FISTTP` was outside the
        // subset. Task 15 implemented it and named it here. That is the lesson
        // this project keeps re-learning: *a list of defining members beside a
        // rule about the whole family is not the rule*, and the shortfall is
        // invisible from inside the list.
        //
        // (`MONITOR`/`MWAIT` arrived with the same processor generation but are
        // **not** this bit's promise — they have their own feature bit,
        // CPUID.(01H):ECX bit 3, which this engine leaves clear. They belong to
        // that row if it is ever set, not to this one.)
        //
        // All three widths of `FISTTP` are named, because they are three
        // separate `Code` variants behind one mnemonic and a handler matching
        // only two of them would still satisfy a row naming one.
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Ecx,
            bit: 0,
            feature: "SSE3",
            promise: Instructions(&[
                ("haddps xmm0, xmm1", |a| a.haddps(xmm0, xmm1)),
                ("haddpd xmm0, xmm1", |a| a.haddpd(xmm0, xmm1)),
                ("hsubps xmm0, xmm1", |a| a.hsubps(xmm0, xmm1)),
                ("hsubpd xmm0, xmm1", |a| a.hsubpd(xmm0, xmm1)),
                ("addsubps xmm0, xmm1", |a| a.addsubps(xmm0, xmm1)),
                ("addsubpd xmm0, xmm1", |a| a.addsubpd(xmm0, xmm1)),
                ("movddup xmm0, xmm1", |a| a.movddup(xmm0, xmm1)),
                ("movshdup xmm0, xmm1", |a| a.movshdup(xmm0, xmm1)),
                ("movsldup xmm0, xmm1", |a| a.movsldup(xmm0, xmm1)),
                // LDDQU is SSE3's tenth instruction and already dispatched
                // before this wave; it is named so the row is the family
                // rather than the part of it that happened to be new.
                ("lddqu xmm0, [rax]", |a| a.lddqu(xmm0, xmmword_ptr(rax))),
                // And the eleventh, twelfth and thirteenth: the x87 half of
                // SSE3, missing from this row until Task 15. See the note
                // above — this is the omission that let the bit lie.
                ("fisttp word [rax]", |a| a.fisttp(word_ptr(rax))),
                ("fisttp dword [rax]", |a| a.fisttp(dword_ptr(rax))),
                ("fisttp qword [rax]", |a| a.fisttp(qword_ptr(rax))),
            ]),
        },
        // Set by P1.8, and not before. The narrowest promise in this word, and
        // the one place a short row would still have been wrong: the bit
        // promises the legacy `PCLMULQDQ`, and — because CPUID.1:ECX.AVX is
        // also set — the VEX.128 `VPCLMULQDQ` alongside it, so both are named.
        // They are genuinely two dispatch arms, not one mnemonic seen twice:
        // `iced_x86` decodes them as `Pclmulqdq` and `Vpclmulqdq`, and the
        // engine's match has an arm for each. The **256-bit** form is not this
        // bit's promise at all — that is CPUID.(07H,0):ECX bit 10, which has
        // its own row below.
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Ecx,
            bit: 1,
            feature: "PCLMULQDQ",
            promise: Instructions(&[
                ("pclmulqdq xmm0, xmm1, 0x11", |a| {
                    a.pclmulqdq(xmm0, xmm1, 0x11)
                }),
                ("pclmulqdq xmm0, [rax], 0x00", |a| {
                    a.pclmulqdq(xmm0, xmmword_ptr(rax), 0x00)
                }),
                ("vpclmulqdq xmm0, xmm1, xmm2, 0x11", |a| {
                    a.vpclmulqdq(xmm0, xmm1, xmm2, 0x11)
                }),
            ]),
        },
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Ecx,
            bit: 9,
            feature: "SSSE3",
            promise: Instructions(&[
                ("pshufb xmm0, xmm1", |a| a.pshufb(xmm0, xmm1)),
                ("palignr xmm0, xmm1, 1", |a| a.palignr(xmm0, xmm1, 1)),
                ("phaddw xmm0, xmm1", |a| a.phaddw(xmm0, xmm1)),
                ("psignb xmm0, xmm1", |a| a.psignb(xmm0, xmm1)),
                ("pmaddubsw xmm0, xmm1", |a| a.pmaddubsw(xmm0, xmm1)),
                ("pabsb xmm0, xmm1", |a| a.pabsb(xmm0, xmm1)),
                ("pmulhrsw xmm0, xmm1", |a| a.pmulhrsw(xmm0, xmm1)),
            ]),
        },
        // Set by P1.10, and not before. The bit was clear while none of the
        // family's 96 encodings had a dispatch arm — the module note above
        // used to name "the whole of FMA" as the largest such gap — and the
        // bit and the arms moved in the same change.
        //
        // **All sixty mnemonics are named**, not a representative few, and
        // that is the point rather than thoroughness for its own sake. What a
        // partial family would look like here is a row listing `vfmadd213sd`
        // and passing while `vfnmsub231ps` fell through — and `xtask
        // coverage` says the scalar double forms are precisely the ones
        // shipped code uses, so a short row would have named exactly the
        // encodings that were going to work anyway and none of the ones a
        // gap would hide in. Sixty rows is what "the bit promises the family"
        // costs.
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Ecx,
            bit: 12,
            feature: "FMA",
            promise: Instructions(&[
                ("vfmadd132ps xmm0, xmm1, xmm2", |a| {
                    a.vfmadd132ps(xmm0, xmm1, xmm2)
                }),
                ("vfmadd132pd xmm0, xmm1, xmm2", |a| {
                    a.vfmadd132pd(xmm0, xmm1, xmm2)
                }),
                ("vfmadd132ss xmm0, xmm1, xmm2", |a| {
                    a.vfmadd132ss(xmm0, xmm1, xmm2)
                }),
                ("vfmadd132sd xmm0, xmm1, xmm2", |a| {
                    a.vfmadd132sd(xmm0, xmm1, xmm2)
                }),
                ("vfmadd213ps xmm0, xmm1, xmm2", |a| {
                    a.vfmadd213ps(xmm0, xmm1, xmm2)
                }),
                ("vfmadd213pd xmm0, xmm1, xmm2", |a| {
                    a.vfmadd213pd(xmm0, xmm1, xmm2)
                }),
                ("vfmadd213ss xmm0, xmm1, xmm2", |a| {
                    a.vfmadd213ss(xmm0, xmm1, xmm2)
                }),
                ("vfmadd213sd xmm0, xmm1, xmm2", |a| {
                    a.vfmadd213sd(xmm0, xmm1, xmm2)
                }),
                ("vfmadd231ps xmm0, xmm1, xmm2", |a| {
                    a.vfmadd231ps(xmm0, xmm1, xmm2)
                }),
                ("vfmadd231pd xmm0, xmm1, xmm2", |a| {
                    a.vfmadd231pd(xmm0, xmm1, xmm2)
                }),
                ("vfmadd231ss xmm0, xmm1, xmm2", |a| {
                    a.vfmadd231ss(xmm0, xmm1, xmm2)
                }),
                ("vfmadd231sd xmm0, xmm1, xmm2", |a| {
                    a.vfmadd231sd(xmm0, xmm1, xmm2)
                }),
                ("vfmsub132ps xmm0, xmm1, xmm2", |a| {
                    a.vfmsub132ps(xmm0, xmm1, xmm2)
                }),
                ("vfmsub132pd xmm0, xmm1, xmm2", |a| {
                    a.vfmsub132pd(xmm0, xmm1, xmm2)
                }),
                ("vfmsub132ss xmm0, xmm1, xmm2", |a| {
                    a.vfmsub132ss(xmm0, xmm1, xmm2)
                }),
                ("vfmsub132sd xmm0, xmm1, xmm2", |a| {
                    a.vfmsub132sd(xmm0, xmm1, xmm2)
                }),
                ("vfmsub213ps xmm0, xmm1, xmm2", |a| {
                    a.vfmsub213ps(xmm0, xmm1, xmm2)
                }),
                ("vfmsub213pd xmm0, xmm1, xmm2", |a| {
                    a.vfmsub213pd(xmm0, xmm1, xmm2)
                }),
                ("vfmsub213ss xmm0, xmm1, xmm2", |a| {
                    a.vfmsub213ss(xmm0, xmm1, xmm2)
                }),
                ("vfmsub213sd xmm0, xmm1, xmm2", |a| {
                    a.vfmsub213sd(xmm0, xmm1, xmm2)
                }),
                ("vfmsub231ps xmm0, xmm1, xmm2", |a| {
                    a.vfmsub231ps(xmm0, xmm1, xmm2)
                }),
                ("vfmsub231pd xmm0, xmm1, xmm2", |a| {
                    a.vfmsub231pd(xmm0, xmm1, xmm2)
                }),
                ("vfmsub231ss xmm0, xmm1, xmm2", |a| {
                    a.vfmsub231ss(xmm0, xmm1, xmm2)
                }),
                ("vfmsub231sd xmm0, xmm1, xmm2", |a| {
                    a.vfmsub231sd(xmm0, xmm1, xmm2)
                }),
                ("vfnmadd132ps xmm0, xmm1, xmm2", |a| {
                    a.vfnmadd132ps(xmm0, xmm1, xmm2)
                }),
                ("vfnmadd132pd xmm0, xmm1, xmm2", |a| {
                    a.vfnmadd132pd(xmm0, xmm1, xmm2)
                }),
                ("vfnmadd132ss xmm0, xmm1, xmm2", |a| {
                    a.vfnmadd132ss(xmm0, xmm1, xmm2)
                }),
                ("vfnmadd132sd xmm0, xmm1, xmm2", |a| {
                    a.vfnmadd132sd(xmm0, xmm1, xmm2)
                }),
                ("vfnmadd213ps xmm0, xmm1, xmm2", |a| {
                    a.vfnmadd213ps(xmm0, xmm1, xmm2)
                }),
                ("vfnmadd213pd xmm0, xmm1, xmm2", |a| {
                    a.vfnmadd213pd(xmm0, xmm1, xmm2)
                }),
                ("vfnmadd213ss xmm0, xmm1, xmm2", |a| {
                    a.vfnmadd213ss(xmm0, xmm1, xmm2)
                }),
                ("vfnmadd213sd xmm0, xmm1, xmm2", |a| {
                    a.vfnmadd213sd(xmm0, xmm1, xmm2)
                }),
                ("vfnmadd231ps xmm0, xmm1, xmm2", |a| {
                    a.vfnmadd231ps(xmm0, xmm1, xmm2)
                }),
                ("vfnmadd231pd xmm0, xmm1, xmm2", |a| {
                    a.vfnmadd231pd(xmm0, xmm1, xmm2)
                }),
                ("vfnmadd231ss xmm0, xmm1, xmm2", |a| {
                    a.vfnmadd231ss(xmm0, xmm1, xmm2)
                }),
                ("vfnmadd231sd xmm0, xmm1, xmm2", |a| {
                    a.vfnmadd231sd(xmm0, xmm1, xmm2)
                }),
                ("vfnmsub132ps xmm0, xmm1, xmm2", |a| {
                    a.vfnmsub132ps(xmm0, xmm1, xmm2)
                }),
                ("vfnmsub132pd xmm0, xmm1, xmm2", |a| {
                    a.vfnmsub132pd(xmm0, xmm1, xmm2)
                }),
                ("vfnmsub132ss xmm0, xmm1, xmm2", |a| {
                    a.vfnmsub132ss(xmm0, xmm1, xmm2)
                }),
                ("vfnmsub132sd xmm0, xmm1, xmm2", |a| {
                    a.vfnmsub132sd(xmm0, xmm1, xmm2)
                }),
                ("vfnmsub213ps xmm0, xmm1, xmm2", |a| {
                    a.vfnmsub213ps(xmm0, xmm1, xmm2)
                }),
                ("vfnmsub213pd xmm0, xmm1, xmm2", |a| {
                    a.vfnmsub213pd(xmm0, xmm1, xmm2)
                }),
                ("vfnmsub213ss xmm0, xmm1, xmm2", |a| {
                    a.vfnmsub213ss(xmm0, xmm1, xmm2)
                }),
                ("vfnmsub213sd xmm0, xmm1, xmm2", |a| {
                    a.vfnmsub213sd(xmm0, xmm1, xmm2)
                }),
                ("vfnmsub231ps xmm0, xmm1, xmm2", |a| {
                    a.vfnmsub231ps(xmm0, xmm1, xmm2)
                }),
                ("vfnmsub231pd xmm0, xmm1, xmm2", |a| {
                    a.vfnmsub231pd(xmm0, xmm1, xmm2)
                }),
                ("vfnmsub231ss xmm0, xmm1, xmm2", |a| {
                    a.vfnmsub231ss(xmm0, xmm1, xmm2)
                }),
                ("vfnmsub231sd xmm0, xmm1, xmm2", |a| {
                    a.vfnmsub231sd(xmm0, xmm1, xmm2)
                }),
                ("vfmaddsub132ps xmm0, xmm1, xmm2", |a| {
                    a.vfmaddsub132ps(xmm0, xmm1, xmm2)
                }),
                ("vfmaddsub132pd xmm0, xmm1, xmm2", |a| {
                    a.vfmaddsub132pd(xmm0, xmm1, xmm2)
                }),
                ("vfmaddsub213ps xmm0, xmm1, xmm2", |a| {
                    a.vfmaddsub213ps(xmm0, xmm1, xmm2)
                }),
                ("vfmaddsub213pd xmm0, xmm1, xmm2", |a| {
                    a.vfmaddsub213pd(xmm0, xmm1, xmm2)
                }),
                ("vfmaddsub231ps xmm0, xmm1, xmm2", |a| {
                    a.vfmaddsub231ps(xmm0, xmm1, xmm2)
                }),
                ("vfmaddsub231pd xmm0, xmm1, xmm2", |a| {
                    a.vfmaddsub231pd(xmm0, xmm1, xmm2)
                }),
                ("vfmsubadd132ps xmm0, xmm1, xmm2", |a| {
                    a.vfmsubadd132ps(xmm0, xmm1, xmm2)
                }),
                ("vfmsubadd132pd xmm0, xmm1, xmm2", |a| {
                    a.vfmsubadd132pd(xmm0, xmm1, xmm2)
                }),
                ("vfmsubadd213ps xmm0, xmm1, xmm2", |a| {
                    a.vfmsubadd213ps(xmm0, xmm1, xmm2)
                }),
                ("vfmsubadd213pd xmm0, xmm1, xmm2", |a| {
                    a.vfmsubadd213pd(xmm0, xmm1, xmm2)
                }),
                ("vfmsubadd231ps xmm0, xmm1, xmm2", |a| {
                    a.vfmsubadd231ps(xmm0, xmm1, xmm2)
                }),
                ("vfmsubadd231pd xmm0, xmm1, xmm2", |a| {
                    a.vfmsubadd231pd(xmm0, xmm1, xmm2)
                }),
            ]),
        },
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Ecx,
            bit: 13,
            feature: "CMPXCHG16B",
            promise: Instructions(&[("cmpxchg16b [rax]", |a| a.cmpxchg16b(xmmword_ptr(rax)))]),
        },
        // P1.15: this line named a gap that `isa_surface.expected` says is
        // closed. Rewritten to point at the generated file instead of
        // repeating it, because a hand-carried gap list beside a generated
        // artefact is this tree's most-repeated defect and this one had gone
        // stale in six places at once.
        // `Movntdqa_xmm_m128` Executes. The SSE4.1 rows this file still
        // classifies as absent are named in the module note, not here.
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Ecx,
            bit: 19,
            feature: "SSE4.1",
            promise: Instructions(&[
                ("pmulld xmm0, xmm1", |a| a.pmulld(xmm0, xmm1)),
                ("ptest xmm0, xmm1", |a| a.ptest(xmm0, xmm1)),
                ("roundps xmm0, xmm1, 0", |a| a.roundps(xmm0, xmm1, 0)),
                ("blendps xmm0, xmm1, 0", |a| a.blendps(xmm0, xmm1, 0)),
                ("pmovsxbw xmm0, xmm1", |a| a.pmovsxbw(xmm0, xmm1)),
                ("insertps xmm0, xmm1, 0", |a| a.insertps(xmm0, xmm1, 0)),
                ("phminposuw xmm0, xmm1", |a| a.phminposuw(xmm0, xmm1)),
                ("mpsadbw xmm0, xmm1, 0", |a| a.mpsadbw(xmm0, xmm1, 0)),
            ]),
        },
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Ecx,
            bit: 20,
            feature: "SSE4.2",
            promise: Instructions(&[
                ("pcmpistri xmm0, xmm1, 0", |a| a.pcmpistri(xmm0, xmm1, 0)),
                ("pcmpistrm xmm0, xmm1, 0", |a| a.pcmpistrm(xmm0, xmm1, 0)),
                ("pcmpestri xmm0, xmm1, 0", |a| a.pcmpestri(xmm0, xmm1, 0)),
                ("pcmpestrm xmm0, xmm1, 0", |a| a.pcmpestrm(xmm0, xmm1, 0)),
                ("pcmpgtq xmm0, xmm1", |a| a.pcmpgtq(xmm0, xmm1)),
                ("crc32 eax, ecx", |a| a.crc32(eax, ecx)),
            ]),
        },
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Ecx,
            bit: 22,
            feature: "MOVBE",
            promise: Instructions(&[
                ("movbe ax,m16", |a| a.movbe(ax, word_ptr(rbx))),
                ("movbe eax,m32", |a| a.movbe(eax, dword_ptr(rbx))),
                ("movbe rax,m64", |a| a.movbe(rax, qword_ptr(rbx))),
                ("movbe m16,ax", |a| a.movbe(word_ptr(rbx), ax)),
                ("movbe m32,eax", |a| a.movbe(dword_ptr(rbx), eax)),
                ("movbe m64,rax", |a| a.movbe(qword_ptr(rbx), rax)),
            ]),
        },
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Ecx,
            bit: 23,
            feature: "POPCNT",
            promise: Instructions(&[("popcnt eax, ecx", |a| a.popcnt(eax, ecx))]),
        },
        // Set by P1.8b, and not before. Six mnemonics, and all six are named
        // rather than one standing in for the family: AES-NI is used as a unit
        // — a single round of an unrolled AES-128 encryption issues nine
        // `AESENC` and one `AESENCLAST` in the same basic block, and any key
        // schedule computed at run time issues `AESKEYGENASSIST` before either
        // — so a row naming a subset would let the bit be true of an engine
        // that stops partway through the first block it meets.
        //
        // The VEX.128 forms are named here too, and they belong to *this*
        // bit: CPUID.1:ECX.AVX is set, and AVX plus this bit is what promises
        // them. This row first named only `VAESENC` for all six of them, on
        // the argument that they share the `execute_vex_*` plumbing and so are
        // not six independent claims the way the legacy six are. **That
        // argument was wrong, and a review proved it by mutation**: commenting
        // out the `Mnemonic::Vaesimc` and `Mnemonic::Vaeskeygenassist` arms in
        // `engine.rs` left this test green with bit 25 still set. Two of the
        // six do not share `VAESENC`'s plumbing at all — `VAESIMC` goes
        // through `execute_vex_unop` and `VAESKEYGENASSIST` through
        // `execute_vex_unop_imm` — and, decisively, *every* one of the six has
        // its own dispatch arm, and a missing dispatch arm is the only thing
        // this test measures. Shared plumbing behind an arm is not a reason to
        // skip probing the arm.
        //
        // The first fix kept that argument for the other three rounds, and the
        // whole-branch review knocked that down too: commenting out
        // `Mnemonic::Vaesenclast` failed only through the **VAES** row below,
        // never through this one, so this bit's guard on those three was an
        // accident of what the bit-9 row happens to contain. Narrow that row —
        // or drop it, which is what un-advertising AVX-512 would rightly do —
        // and bit 25 silently over-promises three instructions. So all six are
        // named here, at the width *this* bit promises them.
        //
        // The **256-bit** forms are not this bit's promise at all — that is
        // CPUID.(07H,0):ECX bit 9, which has its own row below.
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Ecx,
            bit: 25,
            feature: "AES (AES-NI)",
            promise: Instructions(&[
                ("aesenc xmm0, xmm1", |a| a.aesenc(xmm0, xmm1)),
                ("aesenclast xmm0, xmm1", |a| a.aesenclast(xmm0, xmm1)),
                ("aesdec xmm0, xmm1", |a| a.aesdec(xmm0, xmm1)),
                ("aesdeclast xmm0, xmm1", |a| a.aesdeclast(xmm0, xmm1)),
                ("aesimc xmm0, xmm1", |a| a.aesimc(xmm0, xmm1)),
                ("aesenc xmm0, [rax]", |a| a.aesenc(xmm0, xmmword_ptr(rax))),
                ("aeskeygenassist xmm0, xmm1, 0x1b", |a| {
                    a.aeskeygenassist(xmm0, xmm1, 0x1b)
                }),
                ("vaesenc xmm0, xmm1, xmm2", |a| a.vaesenc(xmm0, xmm1, xmm2)),
                ("vaesenclast xmm0, xmm1, xmm2", |a| {
                    a.vaesenclast(xmm0, xmm1, xmm2)
                }),
                ("vaesdec xmm0, xmm1, xmm2", |a| a.vaesdec(xmm0, xmm1, xmm2)),
                ("vaesdeclast xmm0, xmm1, xmm2", |a| {
                    a.vaesdeclast(xmm0, xmm1, xmm2)
                }),
                ("vaesimc xmm0, xmm1", |a| a.vaesimc(xmm0, xmm1)),
                ("vaeskeygenassist xmm0, xmm1, 0x1b", |a| {
                    a.vaeskeygenassist(xmm0, xmm1, 0x1b)
                }),
            ]),
        },
        // Set by P1.14, and only once all four user-mode instructions it
        // promises dispatched *and* leaf 0x0D answered honestly — the leaf is
        // the only architecturally sanctioned way to size the save area, and
        // while it answered zeros a believer allocated 0 bytes and had 832
        // written over it. The fifth instruction the bit promises, XSETBV, is
        // CPL-0 and cannot appear in a user-mode trace, which is why it is not
        // probed — the same rule that exempts SYSRET below.
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Ecx,
            bit: 26,
            feature: "XSAVE",
            promise: Instructions(&[
                ("xsave [rax]", |a| a.xsave(ptr(rax))),
                ("xsave64 [rax]", |a| a.xsave64(ptr(rax))),
                ("xrstor [rax]", |a| a.xrstor(ptr(rax))),
                ("xrstor64 [rax]", |a| a.xrstor64(ptr(rax))),
            ]),
        },
        // The XSAVE family's own feature word. Only XSAVEC is claimed: it is
        // what conditions XRSTOR's acceptance of a compacted image ("#GP if
        // XCOMP_BV[63] = 1 and CPUID.(0DH,1):EAX.XSAVEC = 0"), and this
        // engine has produced and consumed compacted images since before the
        // leaf answered at all. XSAVEOPT (bit 0) and XSAVES (bit 3) are left
        // clear and have no arm.
        Row {
            leaf: 0x0D,
            subleaf: 1,
            reg: Reg::Eax,
            bit: 1,
            feature: "XSAVEC",
            promise: Instructions(&[
                ("xsavec [rax]", |a| a.xsavec(ptr(rax))),
                ("xsavec64 [rax]", |a| a.xsavec64(ptr(rax))),
            ]),
        },
        // OSXSAVE's user-mode promise is XGETBV. XSETBV is CPL0-only and
        // cannot appear in a user-mode trace, which is why it is not probed.
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Ecx,
            bit: 27,
            feature: "OSXSAVE (XGETBV)",
            promise: Instructions(&[("xgetbv", |a| a.xgetbv())]),
        },
        // P1.15: this line named a gap that `isa_surface.expected` says is
        // closed. Rewritten to point at the generated file instead of
        // repeating it, because a hand-carried gap list beside a generated
        // artefact is this tree's most-repeated defect and this one had gone
        // stale in six places at once.
        // VEXTRACTF128, VPERM2F128, VADDSD/VADDSS, VMOVSS/VMOVSD, VROUNDPS,
        // VBLENDPS and VCVTPS2PD all Execute. See the module note for remaining gaps.
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Ecx,
            bit: 28,
            feature: "AVX",
            promise: Instructions(&[
                ("vaddps ymm0, ymm1, ymm2", |a| a.vaddps(ymm0, ymm1, ymm2)),
                ("vmovaps ymm0, ymm1", |a| a.vmovaps(ymm0, ymm1)),
                ("vxorps ymm0, ymm1, ymm2", |a| a.vxorps(ymm0, ymm1, ymm2)),
                ("vcmpps ymm0, ymm1, ymm2, 0", |a| {
                    a.vcmpps(ymm0, ymm1, ymm2, 0)
                }),
                ("vinsertf128 ymm0, ymm1, xmm2, 0", |a| {
                    a.vinsertf128(ymm0, ymm1, xmm2, 0)
                }),
                ("vphminposuw xmm0, xmm1", |a| a.vphminposuw(xmm0, xmm1)),
                ("vpermilps xmm0, xmm1, 0x1b", |a| {
                    a.vpermilps(xmm0, xmm1, 0x1bu32)
                }),
                ("vpermilpd ymm0, ymm1, ymm2", |a| {
                    a.vpermilpd(ymm0, ymm1, ymm2)
                }),
                ("vtestps ymm0, ymm1", |a| a.vtestps(ymm0, ymm1)),
                ("vtestpd xmm0, xmm1", |a| a.vtestpd(xmm0, xmm1)),
                ("vzeroupper", |a| a.vzeroupper()),
            ]),
        },
        Row {
            leaf: 1,
            subleaf: 0,
            reg: Reg::Ecx,
            bit: 29,
            feature: "F16C",
            promise: Instructions(&[
                ("vcvtph2ps xmm0, xmm1", |a| a.vcvtph2ps(xmm0, xmm1)),
                ("vcvtph2ps ymm0, xmm1", |a| a.vcvtph2ps(ymm0, xmm1)),
                ("vcvtph2ps xmm0, m64", |a| a.vcvtph2ps(xmm0, qword_ptr(rax))),
                ("vcvtph2ps ymm0, m128", |a| {
                    a.vcvtph2ps(ymm0, xmmword_ptr(rax))
                }),
                ("vcvtps2ph xmm0, xmm1, 0", |a| a.vcvtps2ph(xmm0, xmm1, 0)),
                ("vcvtps2ph xmm0, ymm1, 0", |a| a.vcvtps2ph(xmm0, ymm1, 0)),
                ("vcvtps2ph m64, xmm1, 0", |a| {
                    a.vcvtps2ph(qword_ptr(rax), xmm1, 0)
                }),
                ("vcvtps2ph m128, ymm1, 0", |a| {
                    a.vcvtps2ph(xmmword_ptr(rax), ymm1, 0)
                }),
            ]),
        },
        // ---------------------------------------------------------------
        // Leaf 7 subleaf 0, EBX
        // ---------------------------------------------------------------
        // Cleared: RDFSBASE/WRFSBASE/RDGSBASE/WRGSBASE have no dispatch arm.
        Row {
            leaf: 7,
            subleaf: 0,
            reg: Reg::Ebx,
            bit: 0,
            feature: "FSGSBASE",
            promise: Instructions(&[("rdfsbase eax", |a| a.rdfsbase(eax))]),
        },
        Row {
            leaf: 7,
            subleaf: 0,
            reg: Reg::Ebx,
            bit: 1,
            feature: "IA32_TSC_ADJUST MSR",
            promise: Capability(MSR_ONLY),
        },
        Row {
            leaf: 7,
            subleaf: 0,
            reg: Reg::Ebx,
            bit: 3,
            feature: "BMI1",
            promise: Instructions(&[
                ("andn eax, ecx, edx", |a| a.andn(eax, ecx, edx)),
                ("bextr eax, ecx, edx", |a| a.bextr(eax, ecx, edx)),
                ("blsi eax, ecx", |a| a.blsi(eax, ecx)),
                ("blsmsk eax, ecx", |a| a.blsmsk(eax, ecx)),
                ("blsr eax, ecx", |a| a.blsr(eax, ecx)),
                ("tzcnt eax, ecx", |a| a.tzcnt(eax, ecx)),
            ]),
        },
        // P1.15: this line named a gap that `isa_surface.expected` says is
        // closed. Rewritten to point at the generated file instead of
        // repeating it, because a hand-carried gap list beside a generated
        // artefact is this tree's most-repeated defect and this one had gone
        // stale in six places at once.
        // The VEX.256 forms this named -- VPMOVSXBW, VPHADDW, VPMADDWD,
        // VPMADDUBSW and VMPSADBW on ymm -- all Execute.
        Row {
            leaf: 7,
            subleaf: 0,
            reg: Reg::Ebx,
            bit: 5,
            feature: "AVX2",
            promise: Instructions(&[
                ("vpaddb ymm0, ymm1, ymm2", |a| a.vpaddb(ymm0, ymm1, ymm2)),
                ("vpermd ymm0, ymm1, ymm2", |a| a.vpermd(ymm0, ymm1, ymm2)),
                ("vpbroadcastb ymm0, xmm1", |a| a.vpbroadcastb(ymm0, xmm1)),
                ("vpsllvd ymm0, ymm1, ymm2", |a| a.vpsllvd(ymm0, ymm1, ymm2)),
                ("vperm2i128 ymm0, ymm1, ymm2, 0", |a| {
                    a.vperm2i128(ymm0, ymm1, ymm2, 0)
                }),
                ("vextracti128 xmm0, ymm1, 0", |a| {
                    a.vextracti128(xmm0, ymm1, 0)
                }),
                ("vpblendd ymm0, ymm1, ymm2, 0", |a| {
                    a.vpblendd(ymm0, ymm1, ymm2, 0)
                }),
            ]),
        },
        Row {
            leaf: 7,
            subleaf: 0,
            reg: Reg::Ebx,
            bit: 7,
            feature: "SMEP",
            promise: Capability(PAGING),
        },
        Row {
            leaf: 7,
            subleaf: 0,
            reg: Reg::Ebx,
            bit: 8,
            feature: "BMI2",
            promise: Instructions(&[
                ("bzhi eax, ecx, edx", |a| a.bzhi(eax, ecx, edx)),
                ("mulx eax, ecx, edx", |a| a.mulx(eax, ecx, edx)),
                ("pdep eax, ecx, edx", |a| a.pdep(eax, ecx, edx)),
                ("pext eax, ecx, edx", |a| a.pext(eax, ecx, edx)),
                ("rorx eax, ecx, 1", |a| a.rorx(eax, ecx, 1)),
                ("sarx eax, ecx, edx", |a| a.sarx(eax, ecx, edx)),
                ("shlx eax, ecx, edx", |a| a.shlx(eax, ecx, edx)),
                ("shrx eax, ecx, edx", |a| a.shrx(eax, ecx, edx)),
            ]),
        },
        // ERMS is a performance promise about instructions that must already
        // exist; it is listed as an instruction row because those must dispatch.
        Row {
            leaf: 7,
            subleaf: 0,
            reg: Reg::Ebx,
            bit: 9,
            feature: "ERMS (fast REP MOVSB/STOSB)",
            promise: Instructions(&[("movsb", |a| a.movsb()), ("stosb", |a| a.stosb())]),
        },
        Row {
            leaf: 7,
            subleaf: 0,
            reg: Reg::Ebx,
            bit: 6,
            feature: "x87 data pointer only on an exception",
            promise: Capability("a statement about what FNSTENV stores, not an opcode"),
        },
        Row {
            leaf: 7,
            subleaf: 0,
            reg: Reg::Ebx,
            bit: 13,
            feature: "deprecates FPU CS/DS",
            promise: Capability("a statement about what FNSTENV stores, not an opcode"),
        },
        // Cleared: RDSEED has no dispatch arm.
        Row {
            leaf: 7,
            subleaf: 0,
            reg: Reg::Ebx,
            bit: 18,
            feature: "RDSEED",
            promise: Instructions(&[("rdseed eax", |a| a.rdseed(eax))]),
        },
        // Set by P1.9, and not before. The bit promises two instructions in
        // two operand sizes each, and all four are named rather than one
        // standing in for the family: `Adcx_r32_rm32` and `Adcx_r64_rm64` are
        // separate `Code` variants that reach the same arm, but the arm is
        // reached through `Mnemonic::Adcx` either way. The memory-source forms
        // share those same two `Code` variants, so they are not separate
        // promises.
        //
        // **What the two 64-bit probes do not do**, corrected here after the
        // whole-branch review measured it: this row once said they guarded
        // against "an engine that refused the 64-bit form on operand size".
        // They cannot. `dispatches()` below reports a miss only when the error
        // text equals the bare `{mnemonic:?}` of the fall-through arm, so an
        // arm that is reached and *then* rejects the operand size reads as
        // dispatched — deleting `execute_adx`'s `8 => u64::MAX` size arm
        // leaves this whole test green. That is not a hole in the tree,
        // because `adx_test.rs` turns six of seven red on the same mutation;
        // it is a hole in this row's reasoning, and the two probes are kept
        // because they cost nothing and would catch a genuinely absent arm,
        // not because they prove what the old comment claimed.
        Row {
            leaf: 7,
            subleaf: 0,
            reg: Reg::Ebx,
            bit: 19,
            feature: "ADX (ADCX/ADOX)",
            promise: Instructions(&[
                ("adcx eax, ecx", |a| a.adcx(eax, ecx)),
                ("adcx rax, rcx", |a| a.adcx(rax, rcx)),
                ("adox eax, ecx", |a| a.adox(eax, ecx)),
                ("adox rax, rcx", |a| a.adox(rax, rcx)),
            ]),
        },
        Row {
            leaf: 7,
            subleaf: 0,
            reg: Reg::Ebx,
            bit: 20,
            feature: "SMAP",
            promise: Capability(PAGING),
        },
        Row {
            leaf: 7,
            subleaf: 0,
            reg: Reg::Ebx,
            bit: 23,
            feature: "CLFLUSHOPT",
            promise: Instructions(&[("clflushopt [rax]", |a| a.clflushopt(byte_ptr(rax)))]),
        },
        Row {
            leaf: 7,
            subleaf: 0,
            reg: Reg::Ebx,
            bit: 25,
            feature: "Intel Processor Trace",
            promise: Capability(MSR_ONLY),
        },
        // Set by P1.8b, and not before. One bit promising seven distinct
        // mnemonics, so all seven are named: SHA-NI is a family a detecting
        // program uses as a unit — a SHA-256 compression loop issues
        // `SHA256MSG1`, `SHA256MSG2` and `SHA256RNDS2` in the same basic block
        // — so a row naming a subset would let the bit be true of an engine
        // that stops partway through the first block it meets. Each is its own
        // `Mnemonic` and its own dispatch arm; none is shared with anything
        // outside this bit.
        Row {
            leaf: 7,
            subleaf: 0,
            reg: Reg::Ebx,
            bit: 29,
            feature: "SHA (SHA-1/SHA-256 round primitives)",
            promise: Instructions(&[
                ("sha1msg1 xmm1, xmm2", |a| a.sha1msg1(xmm1, xmm2)),
                ("sha1msg2 xmm1, xmm2", |a| a.sha1msg2(xmm1, xmm2)),
                ("sha1nexte xmm1, xmm2", |a| a.sha1nexte(xmm1, xmm2)),
                ("sha1rnds4 xmm1, xmm2, 3", |a| a.sha1rnds4(xmm1, xmm2, 3)),
                ("sha256msg1 xmm1, xmm2", |a| a.sha256msg1(xmm1, xmm2)),
                ("sha256msg2 xmm1, xmm2", |a| a.sha256msg2(xmm1, xmm2)),
                // The implicit third source is XMM0, which is why the explicit
                // operands here are XMM1 and XMM2: a probe written
                // `sha256rnds2 xmm0, xmm1` would still dispatch, but it would
                // be the one shape in which reading the wrong register is
                // invisible.
                ("sha256rnds2 xmm1, xmm2", |a| a.sha256rnds2(xmm1, xmm2)),
            ]),
        },
        // ---------------------------------------------------------------
        // Leaf 7 subleaf 0, ECX
        // ---------------------------------------------------------------
        // This word was zero until P1.8 and carries exactly two bits, each the
        // 256-bit half of a family whose 128-bit half is a separate bit in
        // CPUID.1:ECX. Both separations are real in hardware — a part can have
        // the 128-bit forms and not the 256-bit ones — so each is its own
        // claim. (With AVX-512 either bit would additionally promise the ZMM
        // forms; remu64 advertises no AVX-512 anywhere, and
        // `src/engine/evex.rs` refuses a 512-bit operand before dispatch, so no
        // set bit here promises them.)
        //
        // VAES, set by P1.8b: four mnemonics on `ymm`, and all four are named.
        // `VAESIMC` and `VAESKEYGENASSIST` are deliberately absent — they have
        // no 256-bit encoding at all, so this bit does not promise them and a
        // probe for one would be asserting something about `CPUID.1:ECX.AES`
        // in the wrong row. The bit is set only because all four dispatch *and*
        // because this host executes them, which is what
        // `tests/differential/aes.rs` needs to prove them against silicon.
        Row {
            leaf: 7,
            subleaf: 0,
            reg: Reg::Ecx,
            bit: 9,
            feature: "VAES (256-bit AES rounds)",
            promise: Instructions(&[
                ("vaesenc ymm0, ymm1, ymm2", |a| a.vaesenc(ymm0, ymm1, ymm2)),
                ("vaesenclast ymm0, ymm1, ymm2", |a| {
                    a.vaesenclast(ymm0, ymm1, ymm2)
                }),
                ("vaesdec ymm0, ymm1, ymm2", |a| a.vaesdec(ymm0, ymm1, ymm2)),
                ("vaesdeclast ymm0, ymm1, [rax]", |a| {
                    a.vaesdeclast(ymm0, ymm1, ymmword_ptr(rax))
                }),
            ]),
        },
        Row {
            leaf: 7,
            subleaf: 0,
            reg: Reg::Ecx,
            bit: 10,
            feature: "VPCLMULQDQ (256-bit carry-less multiply)",
            promise: Instructions(&[
                ("vpclmulqdq ymm0, ymm1, ymm2, 0x11", |a| {
                    a.vpclmulqdq(ymm0, ymm1, ymm2, 0x11)
                }),
                ("vpclmulqdq ymm0, ymm1, [rax], 0x00", |a| {
                    a.vpclmulqdq(ymm0, ymm1, ymmword_ptr(rax), 0x00)
                }),
            ]),
        },
        // ---------------------------------------------------------------
        // Leaf 0x80000001, ECX
        // ---------------------------------------------------------------
        Row {
            leaf: 0x8000_0001,
            subleaf: 0,
            reg: Reg::Ecx,
            bit: 0,
            feature: "LAHF/SAHF in 64-bit mode",
            promise: Instructions(&[("lahf", |a| a.lahf()), ("sahf", |a| a.sahf())]),
        },
        Row {
            leaf: 0x8000_0001,
            subleaf: 0,
            reg: Reg::Ecx,
            bit: 5,
            feature: "LZCNT / ABM",
            promise: Instructions(&[
                ("lzcnt eax, ecx", |a| a.lzcnt(eax, ecx)),
                ("popcnt eax, ecx", |a| a.popcnt(eax, ecx)),
            ]),
        },
        // The two vendors read this bit differently — Intel as PREFETCHW
        // alone, AMD as 3DNowPrefetch, meaning PREFETCH *and* PREFETCHW — and
        // this engine's vendor string is neither, so both readings are probed
        // and both are backed. See `execute_prefetch` for why the ambiguity is
        // resolved towards dispatching.
        Row {
            leaf: 0x8000_0001,
            subleaf: 0,
            reg: Reg::Ecx,
            bit: 8,
            feature: "PREFETCHW (AMD: PREFETCH too)",
            promise: Instructions(&[
                ("prefetchw [rax]", |a| a.prefetchw(byte_ptr(rax))),
                ("prefetch [rax]", |a| a.prefetch(byte_ptr(rax))),
            ]),
        },
        // ---------------------------------------------------------------
        // Leaf 0x80000001, EDX
        // ---------------------------------------------------------------
        // SYSRET is CPL0-only and cannot appear in a user-mode trace, so only
        // the user-mode half is probed.
        Row {
            leaf: 0x8000_0001,
            subleaf: 0,
            reg: Reg::Edx,
            bit: 11,
            feature: "SYSCALL/SYSRET",
            promise: Instructions(&[("syscall", |a| a.syscall())]),
        },
        Row {
            leaf: 0x8000_0001,
            subleaf: 0,
            reg: Reg::Edx,
            bit: 20,
            feature: "XD/NX bit",
            promise: Capability(PAGING),
        },
        Row {
            leaf: 0x8000_0001,
            subleaf: 0,
            reg: Reg::Edx,
            bit: 26,
            feature: "1-GByte pages",
            promise: Capability(PAGING),
        },
        Row {
            leaf: 0x8000_0001,
            subleaf: 0,
            reg: Reg::Edx,
            bit: 27,
            feature: "RDTSCP",
            promise: Instructions(&[("rdtscp", |a| a.rdtscp())]),
        },
        Row {
            leaf: 0x8000_0001,
            subleaf: 0,
            reg: Reg::Edx,
            bit: 29,
            feature: "Long Mode (Intel 64)",
            promise: Capability("an operating-mode capability; the engine is in 64-bit mode"),
        },
    ]
}

/// Run CPUID in the engine and return `(eax, ebx, ecx, edx)` — the live
/// advertised words, not a copy of the constants in `system.rs`.
fn cpuid(leaf: u32, subleaf: u32) -> (u32, u32, u32, u32) {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine.memory.write(CODE, &[0x0F, 0xA2]).unwrap(); // cpuid
    engine.reg_write(Register::RAX, leaf as u64);
    engine.reg_write(Register::RCX, subleaf as u64);
    engine.emu_start(CODE, 0, 0, 1).unwrap();
    (
        engine.reg_read(Register::RAX) as u32,
        engine.reg_read(Register::RBX) as u32,
        engine.reg_read(Register::RCX) as u32,
        engine.reg_read(Register::RDX) as u32,
    )
}

fn word(leaf: u32, subleaf: u32, reg: Reg) -> u32 {
    let (a, b, c, d) = cpuid(leaf, subleaf);
    match reg {
        Reg::Eax => a,
        Reg::Ebx => b,
        Reg::Ecx => c,
        Reg::Edx => d,
    }
}

fn assemble(probe: Probe, label: &str) -> Vec<u8> {
    let mut a = CodeAssembler::new(64).unwrap();
    probe(&mut a).unwrap_or_else(|e| panic!("probe `{label}` failed to assemble: {e}"));
    a.assemble(CODE)
        .unwrap_or_else(|e| panic!("probe `{label}` failed to encode: {e}"))
}

/// Decode the probe's bytes back with the same decoder the engine uses, so a
/// mistyped encoding is caught here rather than silently probing the wrong
/// instruction.
fn decode(bytes: &[u8], label: &str) -> Mnemonic {
    let mut decoder = Decoder::with_ip(64, bytes, CODE, DecoderOptions::NONE);
    let inst = decoder.decode();
    assert_ne!(
        inst.mnemonic(),
        Mnemonic::INVALID,
        "probe `{label}` does not decode as a valid 64-bit instruction"
    );
    assert_eq!(
        inst.len(),
        bytes.len(),
        "probe `{label}` assembled to more than one instruction"
    );
    inst.mnemonic()
}

/// Does `engine.rs`'s `Mnemonic` match have an arm for this instruction?
///
/// The one fall-through arm formats the bare `{mnemonic:?}` and no handler
/// formats that exact string, so an `UnsupportedInstruction` carrying exactly
/// the mnemonic's debug name means the match fell through and nothing else.
/// Every other outcome — success, a memory fault, a bad-operand error — means
/// a handler ran, which is all CPUID claims.
fn dispatches(probe: Probe, label: &str) -> bool {
    let bytes = assemble(probe, label);
    let mnemonic = decode(&bytes, label);

    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine.memory.map(SCRATCH, 0x1000, Permission::ALL).unwrap();
    engine.memory.write(CODE, &bytes).unwrap();
    // Every memory-operand probe addresses [rax]; keep it mapped and aligned so
    // an alignment or page fault can never be read as a dispatch failure.
    engine.reg_write(Register::RAX, SCRATCH);
    engine.reg_write(Register::RSP, SCRATCH + 0x800);

    match engine.emu_start(CODE, 0, 0, 1) {
        Err(EmulatorError::UnsupportedInstruction(what)) => what != format!("{mnemonic:?}"),
        _ => true,
    }
}

/// The forward direction: nothing is advertised that has nowhere to dispatch to.
///
/// Fails on: setting a feature bit whose instructions have no dispatch arm, and
/// on setting *any* new bit without classifying it in the table above.
#[test]
fn advertised_bits_dispatch_what_they_promise() {
    let rows = table();
    let mut classified = 0usize;
    let mut summary = Vec::new();

    for row in &rows {
        if word(row.leaf, row.subleaf, row.reg) & (1u32 << row.bit) == 0 {
            continue;
        }
        classified += 1;
        match &row.promise {
            Promise::Capability(why) => summary.push(format!(
                "leaf {:#x} {:?} bit {} {} — capability: {why}",
                row.leaf, row.reg, row.bit, row.feature
            )),
            Promise::Instructions(probes) => {
                summary.push(format!(
                    "leaf {:#x} {:?} bit {} {} — {} instruction probe(s)",
                    row.leaf,
                    row.reg,
                    row.bit,
                    row.feature,
                    probes.len()
                ));
                for (label, probe) in *probes {
                    assert!(
                        dispatches(*probe, label),
                        "CPUID leaf {:#x} {:?} bit {} advertises {} but `{label}` has no \
                         dispatch arm in engine.rs. Either implement it or clear the bit — \
                         detection-based code believes CPUID.",
                        row.leaf,
                        row.reg,
                        row.bit,
                        row.feature
                    );
                }
            }
        }
    }

    // The other half: every set bit must be accounted for. Without this, adding
    // a bit and no row would pass silently.
    let mut unclassified = Vec::new();
    let mut set_bits = 0usize;
    // Only the words that are feature *bitmaps*. Leaf 1's EBX is brand index /
    // CLFLUSH line size / topology — bit-scanning it would be nonsense; it is
    // pinned separately by `leaf1_ebx_is_topology_not_features`.
    let words: &[(u32, u32, &[Reg])] = &[
        (1, 0, &[Reg::Ecx, Reg::Edx]),
        (7, 0, &[Reg::Ebx, Reg::Ecx, Reg::Edx]),
        // Leaf 0x0D subleaf 1 EAX is the XSAVE family's own feature word —
        // XSAVEOPT, XSAVEC, XGETBV(ECX=1), XSAVES — and it promises
        // instructions exactly as leaf 1 does. Its other three registers are
        // sizes and a supervisor-component bitmap, not opcode promises.
        (0x0D, 1, &[Reg::Eax]),
        (0x8000_0001, 0, &[Reg::Ecx, Reg::Edx]),
    ];
    for (leaf, subleaf, regs) in words.iter().copied() {
        for reg in regs.iter().copied() {
            let w = word(leaf, subleaf, reg);
            for bit in 0..32u32 {
                if w & (1 << bit) == 0 {
                    continue;
                }
                set_bits += 1;
                if !rows
                    .iter()
                    .any(|r| r.leaf == leaf && r.subleaf == subleaf && r.reg == reg && r.bit == bit)
                {
                    unclassified.push(format!("leaf {leaf:#x} {reg:?} bit {bit}"));
                }
            }
        }
    }
    assert!(
        unclassified.is_empty(),
        "CPUID advertises bits with no row in this test's table: {}.\nAdd a row naming the \
         feature, the instructions it promises, and whether they dispatch.\nClassified so \
         far:\n  {}",
        unclassified.join(", "),
        summary.join("\n  ")
    );
    assert_eq!(
        classified, set_bits,
        "every advertised bit must be classified exactly once"
    );
}

/// Leaf 1 EBX carries no feature bits, only brand index / CLFLUSH line size /
/// max logical IDs / initial APIC ID. Pinned so a future edit that starts
/// treating it as a feature word has to notice this test.
#[test]
fn leaf1_ebx_is_topology_not_features() {
    let (_, leaf1_ebx, _, _) = cpuid(1, 0);
    assert_eq!(
        leaf1_ebx, 0x0004_0800,
        "leaf 1 EBX is brand/CLFLUSH-size/APIC topology, not feature flags; \
         if this changed, check nothing feature-shaped moved into it"
    );
}

/// The reverse direction, and the reason this file is worth more than a
/// re-assertion of today's constants: the bits cleared *because* the rule bit
/// must stay cleared only as long as the reason holds.
///
/// Fails on: implementing SYSENTER (or RDMSR, or XSAVE, ...) and leaving the
/// CPUID bit off. The failure message is the instruction to turn it back on,
/// which is how "in the same commit" gets enforced.
#[test]
fn deliberately_cleared_bits_stay_cleared_until_their_instructions_land() {
    for row in &table() {
        if !DELIBERATELY_CLEARED
            .iter()
            .any(|(leaf, reg, bit)| *leaf == row.leaf && *reg == row.reg && *bit == row.bit)
        {
            continue;
        }

        assert_eq!(
            word(row.leaf, row.subleaf, row.reg) & (1u32 << row.bit),
            0,
            "leaf {:#x} {:?} bit {} ({}) is listed as deliberately cleared but CPUID sets it",
            row.leaf,
            row.reg,
            row.bit,
            row.feature
        );

        let Promise::Instructions(probes) = &row.promise else {
            panic!(
                "a deliberately cleared bit must name the instructions that keep it cleared: {}",
                row.feature
            );
        };

        let landed: Vec<&str> = probes
            .iter()
            .filter(|(label, probe)| dispatches(*probe, label))
            .map(|(label, _)| *label)
            .collect();
        assert!(
            landed.is_empty(),
            "leaf {:#x} {:?} bit {} ({}) is cleared because its instructions had no dispatch \
             arm, but {:?} now dispatch(es). Set the bit in system.rs and drop this row from \
             DELIBERATELY_CLEARED — in the same commit, so CPUID never lags the engine.",
            row.leaf,
            row.reg,
            row.bit,
            row.feature,
            landed
        );
    }
}

/// **Every leaf the table reads has to be inside the maximum `CPUID` reports**,
/// or none of the rows above means anything.
///
/// The SDM's rule for an input above the maximum is not "return zeros": the
/// processor returns *the highest basic leaf's* data. So if the maximum ever
/// came down past leaf 7 or leaf `0x0D`, `word(7, 0, Ebx)` would go on
/// returning a perfectly plausible 32-bit number — a different leaf's — and
/// every row over it would keep passing while measuring the wrong register.
/// That is the failure this file is least able to notice from the inside, and
/// until P1.15 nothing checked it. `docs/ROADMAP.md` 3C.8 lowered both maxima,
/// which is exactly the kind of change that could have walked past a row.
///
/// The bound is derived from the table rather than written down, so a row added
/// over a new leaf carries its own requirement.
#[test]
fn every_leaf_the_table_reads_is_within_the_reported_maximum() {
    let basic_max = cpuid(0, 0).0;
    let extended_max = cpuid(0x8000_0000, 0).0;

    for row in table() {
        let (max, which) = if row.leaf >= 0x8000_0000 {
            (extended_max, "CPUID.(80000000H):EAX")
        } else {
            (basic_max, "CPUID.(0):EAX")
        };
        assert!(
            row.leaf <= max,
            "the table reads leaf {:#x} for {}, but {which} reports a maximum of {max:#x}; \
             above the maximum a processor answers with the highest leaf's data, so this row \
             would be measuring a different register and still passing",
            row.leaf,
            row.feature
        );
    }

    assert!(
        extended_max >= 0x8000_0000,
        "the extended maximum must at least name itself"
    );
}
