use super::x87::{MXCSR_MASK, X87_LEGACY_CONTROL_AREA, X87_LEGACY_REGISTER_AREA, XMM_REGISTERS};
use crate::engine::ExecutionContext;
use crate::error::{EmulatorError, Result};
use crate::memory::MemoryTrait;
use crate::{HookManager, Register};
use iced_x86::{Instruction, OpKind, Register as IcedRegister};

/// `XCR0` as this engine models it: x87 (bit 0), SSE (bit 1) and `YMM_Hi128`
/// (bit 2) — state components 0, 1 and 2, which are exactly the ones remu64
/// holds and exactly the ones `CPUID.(01H):ECX` advertises (SSE, AVX; no
/// AVX-512, and `evex.rs` refuses a 512-bit operand before dispatch).
///
/// **It is an invented constant, not the host's, and nothing here claims
/// otherwise.** `XGETBV` on the machine this was written on answers `0xFF` —
/// that OS has enabled AVX-512 and MPX state as well — and reporting the
/// host's value would promise components this engine does not hold. It is a
/// *constant* because nothing can change it: `XSETBV` is CPL-0 and has no
/// dispatch arm, so no guest can write `XCR0`.
///
/// Every reader of it is here: `XGETBV`, `CPUID` leaf `0x0D`, and the RFBM
/// masking in `XSAVE`/`XSAVEC`/`XRSTOR`. That single source is what makes the
/// three agree — the area size leaf `0x0D` reports is the size the handlers
/// write, because both are derived from this one value rather than written
/// down twice.
pub(crate) const XCR0: u64 = X_COMPONENT_X87 | X_COMPONENT_SSE | X_COMPONENT_YMM_HI128;

/// State component 0: the x87 FPU state, in the legacy region.
pub(crate) const X_COMPONENT_X87: u64 = 1 << 0;
/// State component 1: MXCSR and the low 128 bits of XMM0-XMM15, also in the
/// legacy region.
pub(crate) const X_COMPONENT_SSE: u64 = 1 << 1;
/// State component 2: bits 255:128 of YMM0-YMM15, in the extended region.
pub(crate) const X_COMPONENT_YMM_HI128: u64 = 1 << 2;

/// `XSTATE_BV`, the first eight bytes of the 64-byte XSAVE header.
const XSTATE_BV_OFFSET: u64 = 512;
/// `XCOMP_BV`, the next eight.
const XCOMP_BV_OFFSET: u64 = 520;
/// Bit 63 of `XCOMP_BV`: this image is in the compacted format.
const XCOMP_BV_COMPACTED: u64 = 1 << 63;
/// The 48 reserved bytes that close the header — which **no instruction in
/// this family writes**; see [`ExecutionContext::execute_xsave`].
const XSAVE_HEADER_RESERVED_OFFSET: u64 = 528;
const XSAVE_HEADER_RESERVED_SIZE: usize = 48;

/// Where state component 2 (`YMM_Hi128`) begins, and how long it is.
///
/// **Measured, not derived.** `CPUID.(0DH,2)` on this host answers
/// `EAX = 0x0000_0100` (256 bytes) and `EBX = 0x0000_0240` (offset 576) —
/// the standard format's fixed position for the first extended component,
/// immediately after the header. `tests/xsave_area_test.rs` re-measures it
/// there rather than trusting this comment.
///
/// The *compacted* format puts it at 576 too, and that is a fact about this
/// [`XCR0`] rather than a coincidence to lean on unexamined: compaction packs
/// the components named in `XCOMP_BV` in ascending order from 576, components
/// 0 and 1 live in the legacy region and take no room there, and component 2
/// is therefore always the first extended component and never padded
/// (`CPUID.(0DH,2):ECX` bit 1, "64-byte aligned", reads 0). So one offset
/// serves `XSAVE`, `XSAVEC` and `XRSTOR` alike. Adding a component between 2
/// and the legacy region is impossible; adding one *above* 2 would need its
/// own offset but would not move this one.
const YMM_HI128_OFFSET: u64 = 576;
const YMM_HI128_SIZE: usize = 256;

/// The size of the whole save area for [`XCR0`], in either format: the
/// 512-byte legacy region, the 64-byte header, and component 2's 256 bytes.
///
/// This is what `CPUID.(0DH,0):EBX`/`ECX` and `CPUID.(0DH,1):EBX` report, and
/// it is computed from the same two numbers the handlers write with — so a
/// guest that sizes its buffer from `CPUID` and then executes `XSAVE` cannot
/// have a byte written past the end of it. `tests/xsave_area_test.rs` asserts
/// exactly that, because "consistent by construction" is a claim that stops
/// being true the first time someone edits one of the two.
pub(crate) const XSAVE_AREA_SIZE: u32 = YMM_HI128_OFFSET as u32 + YMM_HI128_SIZE as u32;

/// The sixteen YMM registers in the order state component 2 lays them out —
/// the same register order, and the same 16-byte stride, that component 1 uses
/// for their low halves.
const YMM_REGISTERS: [Register; 16] = [
    Register::YMM0,
    Register::YMM1,
    Register::YMM2,
    Register::YMM3,
    Register::YMM4,
    Register::YMM5,
    Register::YMM6,
    Register::YMM7,
    Register::YMM8,
    Register::YMM9,
    Register::YMM10,
    Register::YMM11,
    Register::YMM12,
    Register::YMM13,
    Register::YMM14,
    Register::YMM15,
];

impl<H: HookManager<M, PS>, M: MemoryTrait<PS>, const PS: u64> ExecutionContext<'_, H, M, PS> {
    pub(crate) fn execute_cpuid(&mut self, _inst: &Instruction) -> Result<()> {
        // CPUID: CPU Identification
        // Input: EAX = function number, ECX = sub-function (for some functions)
        // Output: EAX, EBX, ECX, EDX with CPU information

        let function = self.engine.cpu.read_reg(Register::RAX) as u32;
        let sub_function = self.engine.cpu.read_reg(Register::RCX) as u32;

        let (eax, ebx, ecx, edx) = match function {
            // Basic CPUID Information
            0x00 => {
                // Maximum input value for basic CPUID information
                // Vendor ID string, EBX:EDX:ECX order per the real CPUID
                // convention (e.g. "GenuineIntel" = EBX "Genu" EDX "ineI"
                // ECX "ntel"). "RemuEmulator" — an honest, real-format
                // vendor ID rather than the previous "AMDEmu64Rust", which
                // (besides being a joke string) had EDX/ECX swapped
                // relative to how hardware actually orders the chunks.
                //
                // **The maximum was 0x16 and is now 0x0D**, the highest leaf
                // that answers anything (ROADMAP 3C.8). A guest reads this
                // number to decide which leaves are worth executing, so
                // claiming 0x16 over leaves 0x0E-0x16 that all answer zeros
                // is the same shape as a feature bit over a missing handler:
                // it invites software to trust a zero. Leaf 0x0D is exactly
                // the leaf that became load-bearing the moment XSAVE was
                // advertised, and lowering the ceiling to it is the smallest
                // claim that is wholly true.
                //
                // The leaves at or below 0x0D that still answer zeros do so
                // *in the encoding the SDM gives zero*: leaf 2 all-zero
                // descriptors, leaf 4 with EAX[4:0]=0 ("no more cache
                // levels"), leaf 5 (no MONITOR/MWAIT — and CPUID.1:ECX bit 3
                // is clear to match), leaf 6 (no thermal/power management),
                // leaf 0x0B (no topology levels enumerated). Those are "there
                // is nothing here", not "here is a wrong number". Leaf 0x0D
                // was the one where zero meant "allocate zero bytes", and it
                // is answered below.
                (
                    0x0D,       // Maximum supported standard level
                    0x756d6552, // "Remu"
                    0x726f7461, // "ator"
                    0x6c756d45, // "Emul"
                )
            }
            // Processor Info and Feature Bits
            0x01 => {
                // EAX: Version Information (Family, Model, Stepping)
                // EBX: Brand Index, CLFLUSH line size, Max IDs, Initial APIC ID
                // ECX/EDX: Feature flags
                //
                // These used to be hardcoded real-CPU bitmasks claiming ~20
                // features (AVX, SSE4.1/4.2, FMA, AES-NI, ...) this engine did
                // not dispatch *at the time*. Each of those four has since
                // landed and each waited for its own bit, which is the process
                // working rather than a reason to stop naming them. The
                // concrete failure mode: MSVC's CRT
                // startup (`__isa_available_init`) checks OSXSAVE+AVX here
                // and then unconditionally executes XGETBV, which used to
                // have nowhere to dispatch to.
                //
                // The rule these words follow: a bit that promises an
                // *instruction* stays clear until `engine.rs`'s `Mnemonic`
                // match dispatches it, because detection-based code that
                // believes the bit then dies on an unsupported instruction.
                // Bits that promise only a *capability* no user-mode
                // instruction can observe (PAE, MTRR, PGE, APIC, ...) are
                // left alone — nothing executes them. `engine.rs`'s match is
                // the source of truth, and `tests/cpuid_honesty_test.rs`
                // enforces the rule in both directions: every set bit needs a
                // row in its table, every instruction a set bit promises has
                // to survive being executed, and every bit cleared here has
                // to *stay* unimplemented until someone turns it back on.
                //
                // ECX — nothing is cleared here any more. Left set: SSE3,
                // PCLMULQDQ, SSSE3, FMA, CMPXCHG16B, SSE4.1, SSE4.2, POPCNT,
                // AES, XSAVE, OSXSAVE and AVX.
                //
                //   bit 26 XSAVE — set by P1.14, and it was clear for two
                //     concrete reasons that both had to go first. `XSAVE`,
                //     `XSAVE64`, `XRSTOR` and `XRSTOR64` had no dispatch arm
                //     (only `XGETBV`, which is OSXSAVE's promise, and
                //     `XSAVEC64`/`XRSTOR64`); and leaf 0x0D — the *only*
                //     architecturally sanctioned way for software to size the
                //     save area — answered zeros, so a believer allocated
                //     0 bytes and had 576 written over it. All four now
                //     dispatch, and leaf 0x0D answers below with sizes
                //     derived from the same constants the handlers write
                //     with. `XSETBV` is the fifth instruction this bit
                //     promises and it is CPL-0, so it cannot appear in a
                //     user-mode trace and is out of the claimed set by the
                //     same "not privileged" rule that exempts SYSRET; XCR0 is
                //     therefore fixed and unwritable (see `XCR0`).
                //
                //   bit 25 AES — set by P1.8b, the last piece of P1.8, and not
                //     before all six of its instructions dispatched:
                //     `AESENC`, `AESENCLAST`, `AESDEC`, `AESDECLAST`, `AESIMC`
                //     and `AESKEYGENASSIST`. Like PCLMULQDQ below, this bit
                //     promises two encodings of each — the legacy form and,
                //     because CPUID.1:ECX.AVX is also set, the VEX.128 form —
                //     and all twelve arms landed together. The **256-bit**
                //     forms are a different bit: CPUID.(07H,0):ECX bit 9,
                //     below. See engine/instructions/aes.rs.
                //
                //   bit 1 PCLMULQDQ — set by P1.8, and, like FMA and SSE3
                //     below, not before the instruction it promises
                //     dispatched. This bit is the narrowest promise in the
                //     word: one mnemonic, `PCLMULQDQ xmm, xmm/m128, imm8`,
                //     plus — because CPUID.1:ECX.AVX is also set — its VEX.128
                //     form `VPCLMULQDQ xmm, xmm, xmm/m128, imm8`. Both
                //     dispatch; the 256-bit form is a *different* bit, and it
                //     is CPUID.(07H,0):ECX bit 10 below that promises it.
                //
                //   bit 12 FMA — set by P1.10, and, like SSE3 below, not
                //     before every instruction it promises dispatched. That
                //     is what decided the scope of the work rather than the
                //     other way round: FMA appears in shipped binaries as
                //     about sixteen encodings, but the bit promises all
                //     ninety-six, so implementing the sixteen and setting the
                //     bit would have been the exact dishonesty these words
                //     exist to prevent — and leaving the bit clear would have
                //     kept the whole family outside `isa_surface.expected`'s
                //     claimed set, where nothing measures it. The family is
                //     uniform enough for the other eighty to cost a table row
                //     each; see engine/instructions/fma.rs.
                //
                //   bit 0 SSE3 — set here for the first time, and only after
                //     all nine of its instructions had a dispatch arm:
                //     HADDPS/HADDPD/HSUBPS/HSUBPD, ADDSUBPS/ADDSUBPD and
                //     MOVDDUP/MOVSHDUP/MOVSLDUP. It was correctly clear before
                //     that, and the SSE3 row in tests/cpuid_honesty_test.rs is
                //     what keeps the two moving together from here.
                //
                // EDX — cleared relative to a real CPU's word:
                //   bit 5 MSR — RDMSR/WRMSR have no dispatch arm. Both are
                //     CPL0-only, so a user-mode believer #GPs on real
                //     hardware too; the bit is cleared because it is false,
                //     not because it is dangerous. Turn it back on with
                //     RDMSR/WRMSR (which need an MSR model).
                //   bit 11 SEP — SYSENTER/SYSEXIT have no dispatch arm, and
                //     this is the one that bites: on 32-bit Windows SYSENTER
                //     *is* the system-call gateway, so code that sees the bit
                //     takes the fast path and dies on it. Cleared, the
                //     fallback is `int 2Eh`, which does dispatch. Turn it
                //     back on with SYSENTER/SYSEXIT.
                //   bit 23 MMX — no MM registers/MMX dispatch anywhere (see
                //     tests/differential/main.rs's own note).
                (
                    0x000906EA,    // Version info
                    0x00040800,    // Brand/Cache info
                    0x1E983203,    // ECX
                    0xBF6BF3DFu32, // EDX
                )
            }
            // Cache and TLB Information
            0x02 => {
                // Return zeros for simplicity
                (0, 0, 0, 0)
            }
            // Extended Features
            0x07 if sub_function == 0 => {
                // EAX: Maximum sub-leaves
                // EBX, ECX, EDX: Extended feature flags
                // EBX keeps TSC_ADJUST, BMI1, AVX2, SMEP, BMI2, ERMS,
                // "deprecates FPU CS/DS", ADX, SMAP, CLFLUSHOPT, Processor
                // Trace and SHA.
                // AVX2 (bit 5) is now backed — the full VEX.256 integer roster
                // is implemented (see engine/instructions/avx2_integer.rs).
                // Still dropped, as none are dispatched: FSGSBASE, HLE/RTM,
                // INVPCID, MPX and RDSEED.
                //
                // Two bits joined this word in P1.9/P1.8b, each with its whole
                // family in the same change:
                //
                //   bit 19 ADX — `ADCX` and `ADOX`, in all four of their
                //     encodings. The broadest single finding left in the
                //     measured sample by value rather than by breadth: they
                //     are in 3 of 59 binaries, but 2,055 of the sites are in
                //     `bcryptprimitives.dll` alone, roughly four times all of
                //     AES and VAES there, because they are the bignum inner
                //     loop of every RSA and ECC routine in it. See
                //     `engine/instructions/arithmetic.rs`'s `execute_adx` for
                //     the flag discipline that is their entire reason to
                //     exist.
                //   bit 29 SHA — the seven SHA-1/SHA-256 round primitives, in
                //     `engine/instructions/sha.rs`. Set only because all seven
                //     dispatch *and* because this project's build host
                //     executes them, which is what lets
                //     `tests/differential/packed.rs` prove them against
                //     silicon rather than against a second reading of the
                //     manual.
                //
                // Of the bits that stay set, the instruction-promising ones are
                // BMI1, BMI2, AVX2, ERMS (REP MOVSB/STOSB), CLFLUSHOPT, ADX
                // and SHA, all dispatched. TSC_ADJUST (bit 1), SMEP (7),
                // "deprecates FPU CS/DS" (13), SMAP (20) and Processor Trace
                // (25) promise no instruction at all. TSC_ADJUST and Processor
                // Trace are reached only through MSRs, which CPUID.1:EDX.MSR
                // no longer advertises and `engine.rs` cannot execute — they
                // are inert rather than false, so they are left set; a
                // user-mode believer goes looking for an MSR interface, not
                // for an opcode.
                //
                // ECX was zero until P1.8, and now carries exactly two bits,
                // both of them the 256-bit half of a family whose 128-bit half
                // lives in CPUID.1:ECX:
                //
                //   bit 9 VAES — the **256-bit** AES rounds, `VAESENC`,
                //     `VAESENCLAST`, `VAESDEC` and `VAESDECLAST` on `ymm`.
                //     (`VAESIMC` and `VAESKEYGENASSIST` have no 256-bit form
                //     at all, so this bit does not promise one.) Separate from
                //     CPUID.1:ECX.AES for the same real reason bit 10 is
                //     separate from CPUID.1:ECX.PCLMULQDQ — hardware exists
                //     with the 128-bit forms and not these — so it is a
                //     separate claim, and it is set only because the YMM forms
                //     dispatch *and* because this project's build host
                //     executes them: `CPUID.(07H,0):ECX` bit 9 read back 1
                //     here and a real `vaesenc ymm` was assembled and run with
                //     unequal 128-bit lanes before the scope of the work was
                //     decided. That is what lets `tests/differential/aes.rs`
                //     prove the 256-bit forms against silicon rather than
                //     against a second reading of the manual. (With AVX-512
                //     the same bit would also promise the ZMM forms; remu64
                //     advertises no AVX-512, and `evex.rs` refuses a 512-bit
                //     operand before dispatch, so nothing here promises them.)
                //
                //   bit 10 VPCLMULQDQ — the **256-bit** carry-less multiply,
                //     `VPCLMULQDQ ymm, ymm, ymm/m256, imm8`. It is a separate
                //     bit from CPUID.1:ECX.PCLMULQDQ for a real reason —
                //     hardware exists that has the 128-bit forms and not this
                //     one — so setting it is a separate claim, and it is set
                //     here only because the YMM form dispatches *and* because
                //     this project's build host executes it, which is what
                //     lets `tests/differential/clmul.rs` prove it against
                //     silicon rather than against a second reading of the
                //     manual. (With AVX-512 the same bit would also promise
                //     the ZMM form; remu64 advertises no AVX-512, and
                //     `evex.rs` refuses a 512-bit operand before dispatch, so
                //     nothing here promises it.)
                (
                    0,          // Max sub-leaves
                    0x229823AA, // Extended features EBX
                    0x00000600, // Extended features ECX
                    0x00000000, // Extended features EDX
                )
            }
            // Processor Extended State Enumeration.
            //
            // This whole leaf answered zeros until P1.14, while
            // CPUID.(01H):ECX bit 26 was clear — which was consistent, and
            // was the reason the bit had to stay clear. It is the only
            // architecturally sanctioned way for software to size an XSAVE
            // area: `EBX` here is the number a guest passes to its allocator
            // before executing XSAVE, so a zero is not a missing answer, it
            // is a 0-byte buffer with 832 bytes written over it.
            //
            // Every number below is derived from `XCR0` and the component
            // constants the handlers themselves use, so the leaf cannot
            // promise a component the handlers drop or a size they exceed —
            // which is the defect one level down that made this item exist.
            0x0D if sub_function == 0 => {
                // EDX:EAX — the components XCR0 may enable, i.e. the ones
                // this engine implements: x87, SSE, YMM_Hi128.
                // EBX — the save-area size for the components currently
                // enabled in XCR0; ECX — the size for every component
                // supported whether enabled or not. XCR0 is fixed here (no
                // XSETBV), so the two are the same number.
                (
                    XCR0 as u32,
                    XSAVE_AREA_SIZE,
                    XSAVE_AREA_SIZE,
                    (XCR0 >> 32) as u32,
                )
            }
            0x0D if sub_function == 1 => {
                // EAX bit 0 XSAVEOPT, bit 1 XSAVEC, bit 2 XGETBV with ECX=1,
                // bit 3 XSAVES/XRSTORS.
                //
                // Only XSAVEC is claimed, and it is claimed because both its
                // encodings dispatch — and because XRSTOR's acceptance of a
                // compacted image is conditioned on exactly this bit
                // ("#GP if XCOMP_BV[63] = 1 and CPUID.(0DH,1):EAX.XSAVEC =
                // 0"). `XSAVEC64` has produced compacted images in this
                // engine since long before this leaf answered, and
                // `XRSTOR64` has consumed them; leaving the bit clear would
                // have said, one level up, that the pair cannot work.
                //
                // XSAVEOPT is not claimed: it saves only components whose
                // XINUSE bit is set, and this engine reports XINUSE as
                // all-ones (see `execute_xsave`), so an XSAVEOPT here would
                // be an XSAVE with a different name — which is legal, but
                // there is no arm for it and this file does not advertise
                // what does not dispatch. XSAVES/XRSTORS are supervisor
                // instructions over IA32_XSS, which this engine has no model
                // for; ECX and EDX, the supervisor component bitmap, are
                // zero to match.
                //
                // EBX is the size of the *compacted* area for the enabled
                // components. At this XCR0 the compacted and standard layouts
                // coincide (see `YMM_HI128_OFFSET`), so it is the same size
                // again — and it being the same is a measured property of
                // this component set, not an assumption: leaf 0x0D subleaf 1
                // EBX on the host answers 0x0A00 against subleaf 0's 0x0A80,
                // because *that* CPU has components the compaction actually
                // squeezes.
                (0b10, XSAVE_AREA_SIZE, 0, 0)
            }
            0x0D if sub_function == 2 => {
                // EAX size, EBX offset, ECX bit 0 = "used by XSAVES only"
                // (0: this is user state), bit 1 = "must be 64-byte aligned
                // in a compacted area" (0), EDX reserved.
                //
                // Measured on this host, which answers exactly this pair:
                // CPUID.(0DH,2) EAX = 0x0000_0100, EBX = 0x0000_0240.
                (YMM_HI128_SIZE as u32, YMM_HI128_OFFSET as u32, 0, 0)
            }
            // Subleaves 3 and up fall through to zeros, and zero is the right
            // answer rather than a gap: subleaf n describes component n, XCR0
            // above names no component past 2, and the SDM's rule for a
            // component a processor does not support is that its subleaf
            // returns zero in all four registers.

            // Extended CPUID Information
            0x80000000 => {
                // Maximum extended function supported.
                //
                // **Was 0x80000008 and is now 0x80000004**, for the same
                // reason the basic maximum came down to 0x0D: 0x80000004 is
                // the last leaf that answers anything (the third quarter of
                // the brand string). 0x80000005 and 0x80000006 answering zero
                // would be readable as "no L1/L2 cache information", but
                // 0x80000008 returning zero says the processor has **zero
                // physical and zero linear address bits**, which is not a
                // "not enumerated" encoding — it is a wrong number, and
                // allocators and address-canonicalisation checks read it.
                (0x80000004u32, 0, 0, 0)
            }
            // Extended Processor Info and Feature Bits
            0x80000001 => {
                // Extended feature flags.
                //
                // ECX: LAHF/SAHF in 64-bit mode (bit 0), LZCNT/ABM (5) and
                // PREFETCHW (8) — LAHF, SAHF, LZCNT, POPCNT and PREFETCHW all
                // dispatch. (AMD's reading of bit 8 also covers plain PREFETCH,
                // which does not dispatch; Intel's, which this follows, is
                // PREFETCHW alone. PREFETCH is a hint, so a believer loses
                // nothing but the hint — but see cpuid_honesty_test.rs.)
                //
                // EDX: SYSCALL/SYSRET (bit 11), XD/NX (20), 1-GByte pages (26),
                // RDTSCP (27) and Long Mode (29). SYSCALL and RDTSCP dispatch;
                // SYSRET is CPL0-only and cannot appear in a user-mode trace.
                // NX, 1-GByte pages and Long Mode are paging/mode capabilities,
                // not instructions.
                (
                    0,          // Reserved
                    0,          // Reserved
                    0x00000121, // Extended feature flags ECX
                    0x2C100800, // Extended feature flags EDX
                )
            }
            // Processor Brand String (Part 1)
            0x80000002 => {
                // "AMD64 Emulator  "
                (0x34444d41, 0x6d452036, 0x74616c75, 0x2020726f)
            }
            // Processor Brand String (Part 2)
            0x80000003 => {
                // "in Pure Rust    "
                (0x50206e69, 0x20657275, 0x74737552, 0x20202020)
            }
            // Processor Brand String (Part 3)
            0x80000004 => {
                // "                "
                (0x20202020, 0x20202020, 0x20202020, 0x20202020)
            }
            _ => {
                // Unknown function, return zeros
                (0, 0, 0, 0)
            }
        };

        // CPUID writes EAX/EBX/ECX/EDX, and in 64-bit mode any write to a
        // 32-bit register name architecturally zero-extends into the full
        // 64-bit register — writing through the 32-bit register name (rather
        // than OR-ing into the old RAX/RBX/RCX/RDX) is what gets that for
        // free; see `CpuState::try_write_reg`'s EAX/EBX/ECX/EDX arms.
        self.engine.cpu.write_reg(Register::EAX, eax as u64);
        self.engine.cpu.write_reg(Register::EBX, ebx as u64);
        self.engine.cpu.write_reg(Register::ECX, ecx as u64);
        self.engine.cpu.write_reg(Register::EDX, edx as u64);

        Ok(())
    }

    /// XGETBV: read an extended control register (XCR) into EDX:EAX.
    ///
    /// CPUID.1:ECX advertises OSXSAVE (bit 27) and AVX (bit 28), and MSVC's
    /// CRT startup (`__isa_available_init`) checks exactly that pair and then
    /// unconditionally runs XGETBV — unprivileged, so it needs no CPL check,
    /// unlike XSETBV which is CPL0-only and essentially never appears in a
    /// user-mode trace, which is why only this half is implemented.
    ///
    /// ECX selects the XCR; only XCR0 (ECX=0) is architecturally defined here,
    /// so any other index is the real #GP a real CPU raises for an
    /// unsupported/reserved index, not a made-up answer. The value itself is
    /// the [`XCR0`] constant — the same one `CPUID` leaf `0x0D` enumerates and
    /// the XSAVE family masks its request against, so what a guest is told
    /// here, what it is told to allocate, and what the handlers write cannot
    /// disagree.
    pub(crate) fn execute_xgetbv(&mut self, _inst: &Instruction) -> Result<()> {
        let xcr = self.engine.cpu.read_reg(Register::RCX) as u32;
        if xcr != 0 {
            return Err(EmulatorError::FaultsInUserMode(format!(
                "XGETBV with unsupported XCR index {xcr} (#GP)"
            )));
        }

        let xcr0: u64 = XCR0;
        let rax =
            (self.engine.cpu.read_reg(Register::RAX) & 0xFFFFFFFF00000000) | (xcr0 & 0xFFFFFFFF);
        let rdx = (self.engine.cpu.read_reg(Register::RDX) & 0xFFFFFFFF00000000) | (xcr0 >> 32);

        self.engine.cpu.write_reg(Register::RAX, rax);
        self.engine.cpu.write_reg(Register::RDX, rdx);

        Ok(())
    }

    pub(crate) fn execute_rdtsc(&mut self, _inst: &Instruction) -> Result<()> {
        // RDTSC: Read Time-Stamp Counter
        // Returns the current value of the processor's time-stamp counter in EDX:EAX

        // Reads an emulated counter, NOT the host clock. This used to
        // return `SystemTime::now()` in nanoseconds, which made any trace
        // that branches on the TSC nondeterministic — the same input took
        // a different path run to run. It also reported implausibly huge
        // deltas between consecutive reads, which is exactly what an
        // anti-debug timing check treats as "being single-stepped".
        // See `CpuState::tsc` / `TSC_TICKS_PER_READ`.
        let tsc = self.engine.cpu.tsc;
        self.engine.cpu.tsc = tsc.wrapping_add(crate::cpu::TSC_TICKS_PER_READ);

        // Split into EDX:EAX (high:low 32-bit parts)
        let eax = tsc as u32 as u64;
        let edx = (tsc >> 32) as u32 as u64;

        // Write through the 32-bit register names so the write
        // zero-extends into the full 64-bit register, as it architecturally
        // must in 64-bit mode — see the matching CPUID fix above.
        self.engine.cpu.write_reg(Register::EAX, eax);
        self.engine.cpu.write_reg(Register::EDX, edx);

        Ok(())
    }

    pub(crate) fn execute_rdtscp(&mut self, _inst: &Instruction) -> Result<()> {
        // RDTSCP: Read Time-Stamp Counter and Processor ID
        // Like RDTSC but also returns processor ID in ECX

        // First do the same as RDTSC
        self.execute_rdtsc(_inst)?;

        // Additionally, set ECX to processor ID (we'll use 0 for simplicity).
        // Zero-extend via the 32-bit register name, same as EAX/EDX above.
        self.engine.cpu.write_reg(Register::ECX, 0u64);

        Ok(())
    }

    pub(crate) fn execute_int(&mut self, inst: &Instruction) -> Result<()> {
        // INT: Software Interrupt
        let intno = self.read_operand(inst, 0)?;

        // Call interrupt hook
        self.hooks.on_interrupt(self.engine, intno, inst.len())?;

        // In a real system, this would trigger an interrupt handler
        // For emulation, we just call the hook and continue
        // The hook implementation can decide what to do (e.g., emulate syscalls)

        Ok(())
    }

    pub(crate) fn execute_int3(&mut self, inst: &Instruction) -> Result<()> {
        // INT3: Breakpoint (single-byte INT 3)
        // Call interrupt hook with interrupt number 3
        self.hooks.on_interrupt(self.engine, 3, inst.len())?;

        // INT3 is typically used for debugging breakpoints
        // The debugger/hook can decide how to handle it

        Ok(())
    }

    pub(crate) fn execute_syscall(&mut self, inst: &Instruction) -> Result<()> {
        // SYSCALL: Fast System Call
        // In x86-64, SYSCALL is used for system calls instead of INT 0x80

        // Save return address (next instruction) in RCX
        let return_addr = inst.next_ip();
        self.engine.cpu.write_reg(Register::RCX, return_addr);

        // Save RFLAGS in R11 (masked according to IA32_FMASK MSR, but we'll save all for simplicity)
        let rflags = self.engine.cpu.rflags.bits();
        self.engine.cpu.write_reg(Register::R11, rflags);

        // The syscall number is typically in RAX, parameters in RDI, RSI, RDX, R10, R8, R9
        // Call the interrupt hook with a special interrupt number for SYSCALL (e.g., 0x80 for Linux compatibility)
        // The actual syscall number is in RAX, so the hook can read it from there
        self.hooks.on_interrupt(self.engine, 0x80, inst.len())?;

        // Note: The actual kernel entry point would be loaded from MSR registers
        // For emulation purposes, the hook handles the syscall and we continue

        Ok(())
    }

    pub(crate) fn execute_mfence(&mut self, _inst: &Instruction) -> Result<()> {
        // MFENCE: Memory Fence
        // Serializes all load and store operations that occurred prior to the MFENCE instruction
        // In emulation, this is essentially a no-op since we're single-threaded
        // But for completeness, we could flush any pending memory operations here

        // In a real CPU, this ensures:
        // - All loads and stores before the fence are globally visible before any after
        // - Used for strong memory ordering guarantees

        Ok(())
    }

    pub(crate) fn execute_sfence(&mut self, _inst: &Instruction) -> Result<()> {
        // SFENCE: Store Fence
        // Serializes all store operations that occurred prior to the SFENCE instruction
        // Stores before SFENCE are guaranteed to be globally visible before stores after

        // In emulation, this is a no-op since we execute instructions sequentially
        // In real hardware, ensures store ordering for weakly-ordered memory types

        Ok(())
    }

    pub(crate) fn execute_lfence(&mut self, _inst: &Instruction) -> Result<()> {
        // LFENCE: Load Fence
        // Serializes all load operations that occurred prior to the LFENCE instruction
        // Loads before LFENCE are guaranteed to be globally visible before loads after

        // In emulation, this is a no-op since we execute instructions sequentially
        // In real hardware, ensures load ordering and can prevent speculative execution

        Ok(())
    }

    pub(crate) fn execute_clflush(&mut self, inst: &Instruction) -> Result<()> {
        // CLFLUSH: Cache Line Flush
        // Flushes the cache line containing the linear address from all levels of the processor cache hierarchy
        // CLFLUSHOPT is an optimized version but functionally the same for emulation

        // In real hardware, this instruction:
        // 1. Invalidates the cache line from all processor caches
        // 2. Writes back modified data to memory if the cache line is dirty
        // 3. Does not affect the TLBs

        // Get the memory address to flush
        // CLFLUSH takes a memory operand (m8)
        if inst.op_count() != 1 {
            return Err(EmulatorError::InvalidArgument(
                "CLFLUSH requires exactly one operand".to_string(),
            ));
        }

        // Calculate the effective address
        let _address = match inst.op_kind(0) {
            OpKind::Memory => {
                // Calculate effective address from memory operand
                let mut addr;
                if inst.memory_base() == IcedRegister::RIP {
                    // RIP-relative addressing
                    addr = inst.memory_displacement64();
                } else {
                    // Standard addressing: disp + base + index*scale
                    addr = inst.memory_displacement64();
                    if inst.memory_base() != IcedRegister::None {
                        let base_reg = self.convert_register(inst.memory_base())?;
                        addr = addr.wrapping_add(self.engine.cpu.try_read_reg(base_reg)?);
                    }
                    if inst.memory_index() != IcedRegister::None {
                        let index_reg = self.convert_register(inst.memory_index())?;
                        let index_value = self.engine.cpu.try_read_reg(index_reg)?;
                        let scale = inst.memory_index_scale() as u64;
                        addr = addr.wrapping_add(index_value.wrapping_mul(scale));
                    }
                }
                addr
            }
            _ => return Err(EmulatorError::InvalidOperand),
        };

        // In emulation, we don't have actual CPU caches to flush
        // This is effectively a no-op for correctness of execution
        // Real implementations would interact with the cache subsystem here

        // CLFLUSH does not affect RFLAGS
        Ok(())
    }

    pub(crate) fn execute_fnstcw(&mut self, inst: &Instruction) -> Result<()> {
        // FNSTCW: Store x87 FPU Control Word
        // Stores the current value of the FPU control word to the specified memory location
        // Format: FNSTCW m16

        if inst.op_count() != 1 {
            return Err(EmulatorError::UnsupportedInstruction(
                "FNSTCW requires exactly 1 operand".to_string(),
            ));
        }

        match inst.op_kind(0) {
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 0)?;

                let fpu_control_word = self.engine.cpu.fpu.control_word;

                // Store as 16-bit value
                self.write_memory_sized(addr, fpu_control_word as u64, 2)?;
                Ok(())
            }
            _ => Err(EmulatorError::UnsupportedInstruction(
                "FNSTCW requires memory operand".to_string(),
            )),
        }
    }

    pub(crate) fn execute_ldmxcsr(&mut self, inst: &Instruction) -> Result<()> {
        // LDMXCSR m32: load the SSE control/status register from memory.
        // Keep only the bits MXCSR_MASK reports as implemented; the reserved
        // upper bits are held at zero (a real CPU #GPs if any is set, but a
        // functional emulator has no reason to fault a benign nonzero-reserved
        // image). It is the same constant FXSAVE and XSAVEC64 write at offset
        // 28, so what this engine reports and what it accepts cannot drift
        // apart.
        if inst.op_count() != 1 || inst.op_kind(0) != OpKind::Memory {
            return Err(EmulatorError::UnsupportedInstruction(
                "LDMXCSR requires a single memory operand".to_string(),
            ));
        }
        let addr = self.calculate_memory_address(inst, 0)?;
        let value = self.read_memory_32(addr)?;
        self.engine.cpu.mxcsr = value & MXCSR_MASK;
        Ok(())
    }

    pub(crate) fn execute_stmxcsr(&mut self, inst: &Instruction) -> Result<()> {
        // STMXCSR: Store SSE Control and Status Register (MXCSR)
        // Stores the current value of the MXCSR register to the specified memory location
        // Format: STMXCSR m32

        if inst.op_count() != 1 {
            return Err(EmulatorError::UnsupportedInstruction(
                "STMXCSR requires exactly 1 operand".to_string(),
            ));
        }

        match inst.op_kind(0) {
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 0)?;
                // Store the live MXCSR (bits: 0-5 exception flags, 6 DAZ,
                // 7-12 masks, 13-14 rounding control, 15 FTZ).
                let mxcsr_value = self.engine.cpu.mxcsr;
                self.write_memory_sized(addr, mxcsr_value as u64, 4)?;
                Ok(())
            }
            _ => Err(EmulatorError::UnsupportedInstruction(
                "STMXCSR requires memory operand".to_string(),
            )),
        }
    }

    pub(crate) fn execute_rdsspq(&mut self, inst: &Instruction) -> Result<()> {
        // RDSSPQ: Read Shadow Stack Pointer (64-bit)
        // CET (Control-flow Enforcement Technology) instruction
        // Reads the current shadow stack pointer and stores it in the destination register
        // Format: RDSSPQ reg64

        if inst.op_count() != 1 {
            return Err(EmulatorError::UnsupportedInstruction(
                "RDSSPQ requires exactly 1 operand".to_string(),
            ));
        }

        match inst.op_kind(0) {
            OpKind::Register => {
                let dst_reg = self.convert_register(inst.op_register(0))?;

                // In emulation, we don't have a real shadow stack
                // For compatibility, we'll return a reasonable dummy value
                // Typically this would be close to but separate from the main stack
                let rsp = self.engine.cpu.read_reg(Register::RSP);
                let shadow_stack_ptr = rsp.wrapping_add(0x10000); // Offset from main stack

                self.engine.cpu.try_write_reg(dst_reg, shadow_stack_ptr)?;
                Ok(())
            }
            _ => Err(EmulatorError::UnsupportedInstruction(
                "RDSSPQ requires register operand".to_string(),
            )),
        }
    }

    pub(crate) fn execute_endbr64(&mut self, _inst: &Instruction) -> Result<()> {
        // ENDBR64: End Branch 64-bit
        // CET (Control-flow Enforcement Technology) instruction
        // This is a landing pad instruction for indirect branches and calls
        // In emulation, this is effectively a no-op since we don't enforce CET
        // The instruction serves as a valid target for indirect control flow transfers

        // No registers or flags are affected by this instruction
        // It simply marks a valid landing point for indirect jumps/calls

        Ok(())
    }

    pub(crate) fn execute_kmovd(&mut self, inst: &Instruction) -> Result<()> {
        // KMOVD: Move 32-bit mask register value
        // Format: KMOVD r32, k
        //         KMOVD k, r32
        //         KMOVD k, m32
        //         KMOVD m32, k

        if inst.op_count() != 2 {
            return Err(EmulatorError::UnsupportedInstruction(
                "KMOVD requires exactly 2 operands".to_string(),
            ));
        }

        // Determine direction based on operand types
        match (inst.op_kind(0), inst.op_kind(1)) {
            // KMOVD r32, k - Move from mask register to general register
            (OpKind::Register, OpKind::Register) => {
                let dst_iced_reg = inst.op_register(0);
                let src_iced_reg = inst.op_register(1);

                // Check if source is mask register and destination is general register
                if src_iced_reg.is_k() {
                    let src_reg = self.convert_register(src_iced_reg)?;
                    let dst_reg = self.convert_register(dst_iced_reg)?;

                    // Read from mask register (K0-K7)
                    let mask_value = self.engine.cpu.try_read_reg(src_reg)?;

                    // Write to general register (only lower 32 bits for KMOVD)
                    // Zero-extend to 64 bits for 64-bit registers
                    let value_32 = (mask_value & 0xFFFFFFFF) as u32;
                    self.engine.cpu.try_write_reg(dst_reg, value_32 as u64)?;
                } else if dst_iced_reg.is_k() {
                    // KMOVD k, r32 - Move from general register to mask register
                    let dst_reg = self.convert_register(dst_iced_reg)?;
                    let src_reg = self.convert_register(src_iced_reg)?;

                    // Read from general register (only lower 32 bits)
                    let src_value = self.engine.cpu.try_read_reg(src_reg)?;
                    let value_32 = (src_value & 0xFFFFFFFF) as u32;

                    // Write to mask register
                    self.engine.cpu.try_write_reg(dst_reg, value_32 as u64)?;
                } else {
                    return Err(EmulatorError::UnsupportedInstruction(
                        "KMOVD requires one operand to be a mask register".to_string(),
                    ));
                }
            }
            // KMOVD k, m32 - Move from memory to mask register
            (OpKind::Register, OpKind::Memory) => {
                let dst_iced_reg = inst.op_register(0);
                if !dst_iced_reg.is_k() {
                    return Err(EmulatorError::UnsupportedInstruction(
                        "KMOVD destination must be a mask register for memory source".to_string(),
                    ));
                }

                let dst_reg = self.convert_register(dst_iced_reg)?;
                let addr = self.calculate_memory_address(inst, 1)?;

                // Read 32-bit value from memory
                let value = self.read_memory_32(addr)? as u64;

                // Write to mask register
                self.engine.cpu.try_write_reg(dst_reg, value)?;
            }
            // KMOVD m32, k - Move from mask register to memory
            (OpKind::Memory, OpKind::Register) => {
                let src_iced_reg = inst.op_register(1);
                if !src_iced_reg.is_k() {
                    return Err(EmulatorError::UnsupportedInstruction(
                        "KMOVD source must be a mask register for memory destination".to_string(),
                    ));
                }

                let src_reg = self.convert_register(src_iced_reg)?;
                let addr = self.calculate_memory_address(inst, 0)?;

                // Read from mask register (only lower 32 bits)
                let mask_value = self.engine.cpu.try_read_reg(src_reg)?;
                let value_32 = (mask_value & 0xFFFFFFFF) as u32;

                // Write to memory
                self.write_memory_sized(addr, value_32 as u64, 4)?;
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Unsupported KMOVD operand combination".to_string(),
                ));
            }
        }

        Ok(())
    }

    /// The request mask an XSAVE-family instruction acts on: `EDX:EAX`
    /// narrowed to the components [`XCR0`] enables (`RFBM` in the SDM's
    /// pseudo-code).
    ///
    /// Masking rather than faulting is the architectural behaviour, and it is
    /// the honest one: a guest that asks for AVX-512 state gets a header
    /// saying components 5, 6 and 7 are **not present**, rather than 1,600
    /// bytes of invention or an error for a request hardware answers happily.
    fn xsave_request_mask(&mut self) -> u64 {
        let eax = self.engine.cpu.read_reg(Register::RAX) as u32;
        let edx = self.engine.cpu.read_reg(Register::RDX) as u32;
        (((edx as u64) << 32) | eax as u64) & XCR0
    }

    /// The memory operand every member of the family takes, named so the error
    /// says which instruction wanted it.
    fn xsave_area_address(&mut self, inst: &Instruction, name: &str) -> Result<u64> {
        if inst.op_count() != 1 || inst.op_kind(0) != OpKind::Memory {
            return Err(EmulatorError::UnsupportedInstruction(format!(
                "{name} requires memory operand"
            )));
        }
        self.calculate_memory_address(inst, 0)
    }

    /// Component 0 (x87) into the legacy region: bytes 0-23 and 32-159, and
    /// only those.
    ///
    /// Two writes rather than one, because the eight bytes between the ranges
    /// are MXCSR and MXCSR_MASK and they belong to **component 1**. A request
    /// for component 0 alone must not touch them — that is the whole point of
    /// a component mask, and it is what a naive "just call FXSAVE" gets wrong.
    /// The bytes themselves come from `store_x87_legacy_state`, the same
    /// function `FXSAVE` uses: one layout, one implementation, because two
    /// implementations of one layout drift apart and this pair already had.
    fn xsave_store_component_0(&mut self, addr: u64) -> Result<()> {
        let mut image = [0u8; 512];
        self.store_x87_legacy_state(&mut image);
        self.mem_write_with_hooks(addr, &image[X87_LEGACY_CONTROL_AREA])?;
        self.mem_write_with_hooks(
            addr + X87_LEGACY_REGISTER_AREA.start as u64,
            &image[X87_LEGACY_REGISTER_AREA],
        )
    }

    /// Component 1 (SSE): MXCSR and MXCSR_MASK at 24/28, XMM0-XMM15 from 160.
    ///
    /// This writes the **low 128 bits only**. Bits 255:128 of the same
    /// sixteen registers are component 2, 256 bytes away at
    /// [`YMM_HI128_OFFSET`], and a guest that requests component 1 without
    /// component 2 must get exactly the low halves — which is also why
    /// `XRSTOR`'s component 1 uses the legacy XMM write.
    fn xsave_store_component_1(&mut self, addr: u64) -> Result<()> {
        let mxcsr = self.engine.cpu.mxcsr;
        self.write_memory_sized(addr + 24, mxcsr as u64, 4)?;
        // The same constant FXSAVE writes to the same four bytes of the same
        // layout; see `MXCSR_MASK`, which was settled by executing FXSAVE.
        self.write_memory_sized(addr + 28, MXCSR_MASK as u64, 4)?;
        for (i, xmm_reg) in XMM_REGISTERS.into_iter().enumerate() {
            let xmm_value = self.engine.cpu.try_read_xmm(xmm_reg)?;
            self.write_memory_128(addr + 160 + (i as u64 * 16), xmm_value)?;
        }
        Ok(())
    }

    /// Component 2 (`YMM_Hi128`): bits 255:128 of YMM0-YMM15, sixteen bytes
    /// each, at [`YMM_HI128_OFFSET`].
    ///
    /// One contiguous 256-byte write, so a memory hook sees the component the
    /// way the instruction writes it rather than as sixteen unrelated stores.
    fn xsave_store_component_2(&mut self, addr: u64) -> Result<()> {
        let mut image = [0u8; YMM_HI128_SIZE];
        for (i, ymm_reg) in YMM_REGISTERS.into_iter().enumerate() {
            let high = self.engine.cpu.try_read_ymm(ymm_reg)?[1];
            image[i * 16..i * 16 + 16].copy_from_slice(&high.to_le_bytes());
        }
        self.mem_write_with_hooks(addr + YMM_HI128_OFFSET, &image)
    }

    /// Every component `rfbm` asks for, at the offsets both formats agree on.
    ///
    /// See [`YMM_HI128_OFFSET`] for why "both formats agree" is a fact about
    /// this `XCR0` rather than a convenient assumption.
    fn xsave_store_components(&mut self, addr: u64, rfbm: u64) -> Result<()> {
        if rfbm & X_COMPONENT_X87 != 0 {
            self.xsave_store_component_0(addr)?;
        }
        if rfbm & X_COMPONENT_SSE != 0 {
            self.xsave_store_component_1(addr)?;
        }
        if rfbm & X_COMPONENT_YMM_HI128 != 0 {
            self.xsave_store_component_2(addr)?;
        }
        Ok(())
    }

    /// XSAVE / XSAVE64: save the components `EDX:EAX` asks for, in the
    /// **standard** format, and record in `XSTATE_BV` exactly what was
    /// written.
    ///
    /// XSAVE64 differs from XSAVE only in the width of the FIP/FDP fields of
    /// the legacy region, which this engine writes as zero either way — the
    /// same reason `FXSAVE` and `FXSAVE64` share a handler.
    ///
    /// # What this writes, and what it deliberately does not
    ///
    /// The SDM's pseudo-code is
    /// `XSTATE_BV ← (OLD_BV AND NOT RFBM) OR (XINUSE AND RFBM)`, and **nothing
    /// else in the header is written at all** — not `XCOMP_BV`, not the 48
    /// reserved bytes at 528. That was measured rather than read: a real
    /// `XSAVE64` with `RFBM = 3` over a header filled with `0xA5` left
    /// `XCOMP_BV` and all 48 reserved bytes at `0xA5`, and turned an
    /// `XSTATE_BV` of `0xA5A5_A5A5_A5A5_A5A5` into `…A5A7` — the merge, not an
    /// overwrite. This handler does the same, which is why a guest that means
    /// to produce a standard-format image must zero the header first, exactly
    /// as it must on silicon.
    ///
    /// # `XINUSE`: this engine reports every component in use
    ///
    /// `XINUSE[i]` is the processor's tracking of whether component `i` has
    /// left its initial configuration; a component whose bit is 0 may be
    /// omitted from the image, and `XSTATE_BV[i]` then reads 0. **remu64 does
    /// not track it and reports `XINUSE` as all-ones**: every requested
    /// component is written and its bit is set. That is architecturally
    /// permitted — the SDM is explicit that `XINUSE[i]` may be 1 even when the
    /// component is in its initial configuration — and it is the safe
    /// direction, because the header then never claims a component is initial
    /// when the bytes were simply not written. It is also what this host does
    /// for component 0: measured, a `FNINIT` immediately followed by `XSAVE64`
    /// still came back with `XSTATE_BV` bit 0 **set**.
    ///
    /// The consequence a reader needs: a clear bit in an image remu64 produced
    /// means "you did not ask for it", never "it happened to be initial".
    ///
    /// # The differential oracle does not cover this family yet, and what it
    /// would take
    ///
    /// **This is costed work not done, not an impossibility, and saying so is
    /// the point of the paragraph.** Setting `CPUID.(01H):ECX` bit 26 brought
    /// seven `CODE64` rows into `isa_surface.expected`'s claimed set with no
    /// case behind any of them, which is the first time since P1.12 that the
    /// `CODE64` gap list has not been empty. That is the honest cost of the
    /// bit, and the gap list is where it is recorded.
    ///
    /// `differential/x87.rs`'s `the_legacy_save_area` already does the hard
    /// half for `FXSAVE`/`FXRSTOR`: a `fill; save; erase; fninit; restore;
    /// save; erase` round trip whose sequence *builds* the state it saves, so
    /// nothing has to cross the oracle boundary, and whose erasures are
    /// bisected rather than assumed. Three of the four fields that look
    /// incomparable are already handled there — FIP[31:0] is erased (FOP,
    /// FDP and FDS turned out to be comparable and are compared), the ST slots
    /// are exact because the sequence loads them from drawn `m64fp` values,
    /// and `MXCSR_MASK` is compared rather than erased, which is what makes
    /// that case agree with `tests/mxcsr_mask_test.rs` instead of restating
    /// it.
    ///
    /// What is left is genuinely this family's own, and it is two things:
    ///
    /// * **`XSTATE_BV`.** The host computes it from *its* `XINUSE`, and this
    ///   engine reports `XINUSE` as all-ones (above). A case would have to
    ///   write a known value into the field between the save and the restore —
    ///   which also makes the restore well-defined — and would need the same
    ///   bisection discipline to establish that nothing else in the header
    ///   diverges. The sixteen XMM and sixteen YMM slots also have to be *set*
    ///   by the sequence rather than inherited, since the oracle seeds only
    ///   the drawn pair and the rest of the host's register file is whatever
    ///   its stub was handed.
    /// * **`XGETBV` is the one that cannot be written.** The host's `XCR0` is
    ///   whatever its OS enabled — `0xFF` on this machine — and remu64's is an
    ///   invented `0x7` (see [`XCR0`]). A case would pin remu64's constant to
    ///   this host's, which is exactly what the `SLDT`/`SMSW` exemption in
    ///   `differential/census.rs` refuses. That row wants a named exemption,
    ///   not a case.
    ///
    /// What the host *is* used for here already is the part that is a fact
    /// rather than a comparison: the offsets, the sizes and which header bytes
    /// the instructions write are measured from silicon in
    /// `tests/xsave_area_test.rs`, the same way `MXCSR_MASK` was settled, and
    /// the semantics are covered end to end in `tests/xsave_state_test.rs`.
    pub(crate) fn execute_xsave(&mut self, inst: &Instruction) -> Result<()> {
        let addr = self.xsave_area_address(inst, "XSAVE")?;
        let rfbm = self.xsave_request_mask();
        self.xsave_store_components(addr, rfbm)?;

        let old_bv = self.read_memory_64(addr + XSTATE_BV_OFFSET)?;
        // (OLD_BV AND NOT RFBM) OR (XINUSE AND RFBM), with XINUSE all-ones.
        self.write_memory_sized(addr + XSTATE_BV_OFFSET, old_bv | rfbm, 8)?;
        Ok(())
    }

    /// XSAVEC / XSAVEC64: the same components in the **compacted** format.
    ///
    /// The compacted format differs from the standard one in the header, not
    /// in where these three components sit: `XCOMP_BV` bit 63 is set and its
    /// low bits name the components the extended region has room for, while
    /// `XSTATE_BV` is written outright rather than merged. Both were measured
    /// on this host — a real `XSAVEC64` with `RFBM = 7` wrote
    /// `XSTATE_BV = 0x7` and `XCOMP_BV = 0x8000_0000_0000_0007` over a header
    /// filled with `0xA5` and, like `XSAVE`, **left all 48 reserved bytes at
    /// `0xA5`**. This handler used to zero those 48 bytes, which is 48 bytes
    /// of a guest's buffer the instruction does not touch.
    ///
    /// `XSAVEC` also drops components that are in their initial configuration
    /// (`TO_BE_SAVED ← RFBM AND XINUSE`); as for `XSAVE` above, remu64's
    /// `XINUSE` is all-ones, so `TO_BE_SAVED` is `RFBM`.
    pub(crate) fn execute_xsavec(&mut self, inst: &Instruction) -> Result<()> {
        let addr = self.xsave_area_address(inst, "XSAVEC")?;
        let rfbm = self.xsave_request_mask();
        self.xsave_store_components(addr, rfbm)?;

        self.write_memory_sized(addr + XSTATE_BV_OFFSET, rfbm, 8)?;
        self.write_memory_sized(addr + XCOMP_BV_OFFSET, XCOMP_BV_COMPACTED | rfbm, 8)?;
        Ok(())
    }

    /// Component 1 (SSE) out of the legacy region.
    ///
    /// The XMM writes go through the **legacy** path, which leaves bits
    /// 255:128 alone: component 1 is the low halves and component 2 is the
    /// upper ones, and restoring one must not disturb the other. When both are
    /// requested, component 2's restore below supplies the upper halves.
    fn xrstor_load_component_1(&mut self, addr: u64) -> Result<()> {
        let mxcsr = self.read_memory_32(addr + 24)?;
        self.engine.cpu.mxcsr = mxcsr & MXCSR_MASK;
        for (i, xmm_reg) in XMM_REGISTERS.into_iter().enumerate() {
            let xmm_value = self.read_memory_128(addr + 160 + (i as u64 * 16))?;
            self.engine.cpu.try_write_xmm_legacy(xmm_reg, xmm_value)?;
        }
        Ok(())
    }

    /// The SSE component's initial configuration (SDM Vol. 1 Table 13-1):
    /// MXCSR `0x1F80` and every XMM register zero — again through the legacy
    /// write, so component 2 is untouched.
    fn xrstor_init_component_1(&mut self) -> Result<()> {
        self.engine.cpu.mxcsr = 0x1F80;
        for xmm_reg in XMM_REGISTERS {
            self.engine.cpu.try_write_xmm_legacy(xmm_reg, 0)?;
        }
        Ok(())
    }

    /// Component 2 (`YMM_Hi128`) back into bits 255:128 of YMM0-YMM15.
    fn xrstor_load_component_2(&mut self, addr: u64) -> Result<()> {
        let mut image = [0u8; YMM_HI128_SIZE];
        self.mem_read_with_hooks(addr + YMM_HI128_OFFSET, &mut image)?;
        for (i, ymm_reg) in YMM_REGISTERS.into_iter().enumerate() {
            let high = u128::from_le_bytes(
                image[i * 16..i * 16 + 16]
                    .try_into()
                    .expect("sixteen bytes"),
            );
            let mut value = self.engine.cpu.try_read_ymm(ymm_reg)?;
            value[1] = high;
            self.engine.cpu.try_write_ymm(ymm_reg, value)?;
        }
        Ok(())
    }

    /// The AVX component's initial configuration: bits 255:128 of every YMM
    /// register **zeroed**, the low halves left alone.
    ///
    /// Not "left as they were". A component whose RFBM bit is set and whose
    /// XSTATE_BV bit is clear is loaded with its initial configuration, and
    /// getting that backwards is invisible until a guest depends on it: an
    /// image saved by a program that had not used AVX carries a clear bit 2,
    /// and a restore that skipped it would leave whatever the *interrupting*
    /// code had put in the upper halves.
    fn xrstor_init_component_2(&mut self) -> Result<()> {
        for ymm_reg in YMM_REGISTERS {
            let mut value = self.engine.cpu.try_read_ymm(ymm_reg)?;
            value[1] = 0;
            self.engine.cpu.try_write_ymm(ymm_reg, value)?;
        }
        Ok(())
    }

    /// XRSTOR / XRSTOR64: restore the components `EDX:EAX` asks for from an
    /// image in either format.
    ///
    /// # The two rules that make the format safe
    ///
    /// * **A component requested with its `XSTATE_BV` bit clear is loaded with
    ///   its initial configuration**, not skipped. Real images take that path
    ///   routinely, because `XSAVEC` clears the bit of any component that was
    ///   already initial.
    /// * **A component not requested is not touched at all**, whatever the
    ///   header says.
    ///
    /// # The refusals
    ///
    /// Every one of these is a `#GP` on silicon, and every one of them is a
    /// case where continuing would mean loading registers out of bytes whose
    /// meaning this engine does not know. They are the loud half of the
    /// bargain the rest of this file makes: components 0, 1 and 2 are
    /// implemented, and an image that describes anything else is refused
    /// rather than half-applied.
    ///
    /// * `XSTATE_BV` naming a component outside [`XCR0`] — e.g. an AVX-512
    ///   image handed to an engine that holds no AVX-512 state.
    /// * a compacted `XCOMP_BV` naming a component outside [`XCR0`], which
    ///   would also move every following component's offset.
    /// * `XSTATE_BV` naming a component the compacted image has no room for
    ///   (`XSTATE_BV AND NOT XCOMP_BV`).
    /// * a standard-format image (`XCOMP_BV[63] = 0`) whose `XCOMP_BV` is not
    ///   zero, and any image whose 48 reserved header bytes are not zero.
    ///   Both are the SDM's "bytes 63:8 of the header must be zero" and both
    ///   are reachable: neither `XSAVE` nor `XSAVEC` writes those bytes (see
    ///   [`Self::execute_xsave`]), so an image built in a buffer that was
    ///   never zeroed is malformed on silicon too.
    pub(crate) fn execute_xrstor(&mut self, inst: &Instruction) -> Result<()> {
        let addr = self.xsave_area_address(inst, "XRSTOR")?;
        let rfbm = self.xsave_request_mask();

        let xstate_bv = self.read_memory_64(addr + XSTATE_BV_OFFSET)?;
        let xcomp_bv = self.read_memory_64(addr + XCOMP_BV_OFFSET)?;
        let compacted = xcomp_bv & XCOMP_BV_COMPACTED != 0;

        let mut reserved = [0u8; XSAVE_HEADER_RESERVED_SIZE];
        self.mem_read_with_hooks(addr + XSAVE_HEADER_RESERVED_OFFSET, &mut reserved)?;
        if reserved.iter().any(|&b| b != 0) {
            return Err(EmulatorError::FaultsInUserMode(
                "XRSTOR with a non-zero reserved field in the XSAVE header (#GP)".to_string(),
            ));
        }
        if !compacted && xcomp_bv != 0 {
            return Err(EmulatorError::FaultsInUserMode(format!(
                "XRSTOR with XCOMP_BV = {xcomp_bv:#018x} in a standard-format image, which \
                 requires zero (#GP)"
            )));
        }
        if compacted && (xcomp_bv & !XCOMP_BV_COMPACTED) & !XCR0 != 0 {
            return Err(EmulatorError::FaultsInUserMode(format!(
                "XRSTOR of a compacted image whose XCOMP_BV = {xcomp_bv:#018x} names state \
                 components outside XCR0 = {XCR0:#x}, which this engine does not model (#GP)"
            )));
        }
        if xstate_bv & !XCR0 != 0 {
            return Err(EmulatorError::FaultsInUserMode(format!(
                "XRSTOR of an image whose XSTATE_BV = {xstate_bv:#018x} names state components \
                 outside XCR0 = {XCR0:#x}, which this engine does not model (#GP)"
            )));
        }
        if compacted && xstate_bv & !xcomp_bv != 0 {
            return Err(EmulatorError::FaultsInUserMode(format!(
                "XRSTOR of a compacted image whose XSTATE_BV = {xstate_bv:#018x} names a \
                 component XCOMP_BV = {xcomp_bv:#018x} left no room for (#GP)"
            )));
        }

        if rfbm & X_COMPONENT_X87 != 0 {
            if xstate_bv & X_COMPONENT_X87 != 0 {
                // Only the two ranges component 0 owns: the eight bytes
                // skipped between them are MXCSR and MXCSR_MASK, which an
                // x87-only restore must not read and must not apply.
                let mut image = [0u8; 512];
                self.mem_read_with_hooks(addr, &mut image[X87_LEGACY_CONTROL_AREA])?;
                self.mem_read_with_hooks(
                    addr + X87_LEGACY_REGISTER_AREA.start as u64,
                    &mut image[X87_LEGACY_REGISTER_AREA],
                )?;
                self.load_x87_legacy_state(&image);
            } else {
                self.initialize_x87_state();
            }
        }

        if rfbm & X_COMPONENT_SSE != 0 {
            if xstate_bv & X_COMPONENT_SSE != 0 {
                self.xrstor_load_component_1(addr)?;
            } else {
                self.xrstor_init_component_1()?;
            }
        }

        if rfbm & X_COMPONENT_YMM_HI128 != 0 {
            if xstate_bv & X_COMPONENT_YMM_HI128 != 0 {
                self.xrstor_load_component_2(addr)?;
            } else {
                self.xrstor_init_component_2()?;
            }
        }

        Ok(())
    }
}
