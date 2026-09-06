//! The CPU state of a thread captured in a minidump, and how to install it
//! into a [`remu64::Engine`].
//!
//! A dump records each thread's `CONTEXT_AMD64` — the architectural register
//! file at the moment the dump was taken. Until now `rdex` read only
//! `MINIDUMP_THREAD::teb` and threw the rest away, so a dumped thread could not
//! be resumed from where it actually was. [`ThreadContext`] is the recovered
//! state, and [`apply_thread_context`] puts it back into an engine.

use anyhow::{Result, bail};
use minidump::{MinidumpContext, MinidumpRawContext};
use remu64::memory::MemoryTrait;
use remu64::{Engine, Flags, Register};

/// The general-purpose registers in x86-64 **encoding** order — the order the
/// ModRM `reg` field numbers them (RAX=0, RCX=1, RDX=2, RBX=3, RSP=4, RBP=5,
/// RSI=6, RDI=7, R8..R15).
///
/// `remu64`'s own [`Register`] enum is declared in a different order
/// (RAX, RBX, RCX, RDX, ...), so an index into [`ThreadContext::gpr`] is *not*
/// a `Register` discriminant. This one table is the only mapping between the
/// two, and both the reader in [`ThreadContext::from_minidump_context`] and the
/// writer in [`apply_thread_context`] go through it, so the two cannot drift
/// apart.
pub const GPR_ENCODING_ORDER: [Register; 16] = [
    Register::RAX,
    Register::RCX,
    Register::RDX,
    Register::RBX,
    Register::RSP,
    Register::RBP,
    Register::RSI,
    Register::RDI,
    Register::R8,
    Register::R9,
    Register::R10,
    Register::R11,
    Register::R12,
    Register::R13,
    Register::R14,
    Register::R15,
];

/// Index of RSP within [`ThreadContext::gpr`] / [`GPR_ENCODING_ORDER`].
const GPR_RSP: usize = 4;

/// The XMM registers, `XMM0` first, in the order `CONTEXT_AMD64` stores them.
const XMM_REGISTERS: [Register; 16] = [
    Register::XMM0,
    Register::XMM1,
    Register::XMM2,
    Register::XMM3,
    Register::XMM4,
    Register::XMM5,
    Register::XMM6,
    Register::XMM7,
    Register::XMM8,
    Register::XMM9,
    Register::XMM10,
    Register::XMM11,
    Register::XMM12,
    Register::XMM13,
    Register::XMM14,
    Register::XMM15,
];

/// The architectural state of one thread, recovered from a minidump's
/// `CONTEXT_AMD64`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadContext {
    /// The dump's thread identifier.
    pub thread_id: u32,
    /// Instruction pointer.
    pub rip: u64,
    /// The 16 general-purpose registers, indexed in x86-64 encoding order —
    /// see [`GPR_ENCODING_ORDER`]. RSP lives here at index 4; the
    /// [`rsp`](Self::rsp) accessor reads it from this array rather than
    /// duplicating it into a field of its own, so there is exactly one stack
    /// pointer in the struct and it cannot disagree with itself.
    pub gpr: [u64; 16],
    /// RFLAGS, as the dump recorded it (32 bits in `CONTEXT_AMD64::eflags`,
    /// zero-extended).
    pub rflags: u64,
    /// XMM0..XMM15.
    pub xmm: [u128; 16],
    /// The SSE control/status register.
    pub mxcsr: u32,
    /// Linear address of the thread's TEB. On x86-64 Windows this is the GS
    /// segment base.
    pub teb: u64,
}

impl ThreadContext {
    /// The stack pointer. See [`ThreadContext::gpr`] for why this is an
    /// accessor and not a field.
    pub fn rsp(&self) -> u64 {
        self.gpr[GPR_RSP]
    }

    /// Build a [`ThreadContext`] from a parsed minidump CPU context.
    ///
    /// Returns an error for any non-x86-64 context flavour rather than
    /// producing a zeroed context: a caller that asked for thread state and
    /// silently got zeroes would go on to emulate a thread that never existed.
    pub fn from_minidump_context(
        thread_id: u32,
        teb: u64,
        context: &MinidumpContext,
    ) -> Result<Self> {
        let raw = match &context.raw {
            MinidumpRawContext::Amd64(raw) => raw,
            other => bail!(
                "minidump thread {thread_id} has a {} CPU context; rdex emulates x86-64 only",
                raw_context_arch_name(other)
            ),
        };

        let gpr = [
            raw.rax, raw.rcx, raw.rdx, raw.rbx, raw.rsp, raw.rbp, raw.rsi, raw.rdi, raw.r8, raw.r9,
            raw.r10, raw.r11, raw.r12, raw.r13, raw.r14, raw.r15,
        ];

        // `CONTEXT_AMD64::float_save` is 512 raw bytes that the SDM lays out as
        // an FXSAVE image (`XMM_SAVE_AREA32`). The XMM registers live *there*,
        // not in `vector_register` — that field is the XSAVE/AVX extension area
        // and holds the YMM high halves, which a plain CONTEXT does not fill
        // in. Reading XMM out of `vector_register` is the obvious-looking
        // mistake and yields zeroes on every real dump.
        let (xmm, fxsave_mxcsr) = read_fxsave(&raw.float_save);

        Ok(ThreadContext {
            thread_id,
            rip: raw.rip,
            gpr,
            rflags: u64::from(raw.eflags),
            xmm,
            // `CONTEXT_AMD64` carries MXCSR twice: once as its own `mx_csr`
            // field and once inside the FXSAVE image. Windows fills both and
            // they agree; the FXSAVE copy is the architectural one, so prefer
            // it and fall back to the CONTEXT field if it reads as zero (some
            // dump writers leave the save area blank).
            mxcsr: if fxsave_mxcsr != 0 {
                fxsave_mxcsr
            } else {
                raw.mx_csr
            },
            teb,
        })
    }
}

/// Pull the XMM register file and MXCSR out of the 512-byte
/// `CONTEXT_AMD64::float_save` blob, which the SDM lays out as an FXSAVE image.
///
/// Returns `([u128; 16], u32)` — the sixteen XMM registers and MXCSR — because
/// those are the only two things [`ThreadContext`] carries. An earlier version
/// built a whole `XMM_SAVE_AREA32` here, which read as a faithful decode of the
/// save area but was not one: eleven of its thirteen fields were never looked
/// at, and `reserved4` was hardcoded to zeroes rather than read. Returning the
/// two values actually used claims exactly the fidelity this has. Should the
/// x87 stack or the FPU control/status words ever be needed, widen the tuple
/// (or introduce a struct then) — the offsets are all in the same table.
///
/// The layout is fixed by the SDM and is decoded by hand: `minidump-common`
/// derives `Pread` for `XMM_SAVE_AREA32`, but the `minidump` crate re-exports
/// only `scroll::Endian` and not the `Pread` trait, so the derived reader is
/// not reachable without a direct dependency on `scroll`. Both values sit at
/// fixed offsets inside a fixed-size array, so this cannot fail.
fn read_fxsave(bytes: &[u8; 512]) -> ([u128; 16], u32) {
    /// Byte offset of `xmm_registers` in an FXSAVE image (SDM Vol. 1, table
    /// "Non-64-bit-Mode Layout of the FXSAVE Area"): 32 bytes of control/status
    /// fields followed by the eight 16-byte x87 slots.
    const XMM_OFFSET: usize = 160;
    /// Byte offset of `mx_csr`.
    const MXCSR_OFFSET: usize = 24;

    let mut xmm_registers = [0u128; 16];
    for (i, slot) in xmm_registers.iter_mut().enumerate() {
        let o = XMM_OFFSET + i * 16;
        *slot = u128::from_le_bytes(bytes[o..o + 16].try_into().unwrap());
    }

    let mx_csr = u32::from_le_bytes(bytes[MXCSR_OFFSET..MXCSR_OFFSET + 4].try_into().unwrap());

    (xmm_registers, mx_csr)
}

/// A human-readable name for a non-AMD64 context flavour, for error messages.
fn raw_context_arch_name(raw: &MinidumpRawContext) -> &'static str {
    match raw {
        MinidumpRawContext::X86(_) => "x86",
        MinidumpRawContext::Amd64(_) => "x86-64",
        MinidumpRawContext::Arm(_) => "ARM",
        MinidumpRawContext::Arm64(_) => "ARM64",
        MinidumpRawContext::OldArm64(_) => "ARM64 (old Breakpad format)",
        MinidumpRawContext::Ppc(_) => "PowerPC",
        MinidumpRawContext::Ppc64(_) => "PowerPC64",
        MinidumpRawContext::Sparc(_) => "SPARC",
        MinidumpRawContext::Mips(_) => "MIPS",
    }
}

/// Install `context` into `engine`: the 16 GPRs, RIP, RFLAGS, XMM0..15, MXCSR,
/// and the GS base (which on x86-64 Windows is the TEB pointer).
///
/// Every register named here is a literal in source, so the panicking
/// `reg_write`/`xmm_write` accessors are the right ones — nothing in this
/// function takes a register from decoded or guest input.
///
/// # Divergence from the SDM, deliberate
///
/// RFLAGS is written through [`Flags::from_bits_truncate`] and then forced to
/// include `RESERVED1` (bit 1). The SDM hardwires bit 1 to 1, and the reserved
/// bits above the architectural flags read as zero; truncating drops any junk a
/// dump writer left in the undefined bits rather than smuggling it into the
/// emulated flag state.
pub fn apply_thread_context<M: MemoryTrait<PS>, const PS: u64>(
    engine: &mut Engine<M, PS>,
    context: &ThreadContext,
) {
    for (index, &reg) in GPR_ENCODING_ORDER.iter().enumerate() {
        engine.reg_write(reg, context.gpr[index]);
    }

    engine.reg_write(Register::RIP, context.rip);

    engine.cpu.rflags = Flags::from_bits_truncate(context.rflags) | Flags::RESERVED1;

    for (index, &reg) in XMM_REGISTERS.iter().enumerate() {
        engine.xmm_write(reg, context.xmm[index]);
    }

    engine.cpu.mxcsr = context.mxcsr;

    // On x86-64 Windows the TEB is reached through GS, not FS.
    //
    // **This is a second place that decides which segment holds the TEB**, and
    // Stage 6.1 did not route it through `get_architecture` — recorded here
    // rather than left to be discovered. It cannot be routed yet and the reason
    // is structural: a [`ThreadContext`] can only be built from an AMD64
    // `CONTEXT`, because `MinidumpLoader::get_thread_context` refuses every
    // other processor architecture by name, so there is no 32-bit thread
    // context in existence for this to be wrong about. Stage 6.4 builds one,
    // and this line has to gain the branch in the same commit — applying a
    // 32-bit context would otherwise silently move the guest's TEB from FS
    // (where `VMContext::new` put it) to GS, and every TEB read afterwards
    // would resolve against a base of zero.
    engine.set_gs_base(context.teb);
}

#[cfg(test)]
mod tests {
    use super::*;
    use minidump::format as md;
    use remu64::{CpuState, EngineMode, OwnedMemory};

    /// Build a `CONTEXT_AMD64` with recognisable values in every field the
    /// loader is supposed to recover.
    ///
    /// MXCSR is `0x9fc0` in both places a dump can carry it, and deliberately
    /// **not** `CpuState::default()`'s `0x1f80`: it is that value plus FTZ
    /// (bit 15) and DAZ (bit 6), the flush-to-zero pair a `/fp:fast` build
    /// leaves behind. With the default here, every MXCSR assertion below would
    /// pass against an `apply_thread_context` that never writes MXCSR at all,
    /// because a fresh engine already holds it.
    fn sample_raw() -> md::CONTEXT_AMD64 {
        let mut raw = md::CONTEXT_AMD64 {
            context_flags: md::ContextFlagsAmd64::CONTEXT_AMD64_ALL.bits(),
            rax: 0x1111_1111_1111_1111,
            rcx: 0x2222_2222_2222_2222,
            rdx: 0x3333_3333_3333_3333,
            rbx: 0x4444_4444_4444_4444,
            rsp: 0x5555_5555_5555_5000,
            rbp: 0x6666_6666_6666_6666,
            rsi: 0x7777_7777_7777_7777,
            rdi: 0x8888_8888_8888_8888,
            r8: 0x0808_0808_0808_0808,
            r9: 0x0909_0909_0909_0909,
            r10: 0x0a0a_0a0a_0a0a_0a0a,
            r11: 0x0b0b_0b0b_0b0b_0b0b,
            r12: 0x0c0c_0c0c_0c0c_0c0c,
            r13: 0x0d0d_0d0d_0d0d_0d0d,
            r14: 0x0e0e_0e0e_0e0e_0e0e,
            r15: 0x0f0f_0f0f_0f0f_0f0f,
            rip: 0x7ff6_1234_5678,
            // CF | PF | ZF, plus the hardwired bit 1.
            eflags: 0x0000_0047,
            mx_csr: 0x9fc0,
            ..Default::default()
        };

        // Lay out an FXSAVE image inside float_save: MXCSR at 24, XMM at 160.
        raw.float_save[24..28].copy_from_slice(&0x9fc0u32.to_le_bytes());
        for i in 0..16 {
            let value = ((i as u128) + 1) * 0x0001_0002_0003_0004_0005_0006_0007_0008;
            raw.float_save[160 + i * 16..160 + (i + 1) * 16].copy_from_slice(&value.to_le_bytes());
        }
        raw
    }

    #[test]
    fn amd64_context_round_trips_into_thread_context() {
        let raw = sample_raw();
        let ctx = MinidumpContext::from_raw(MinidumpRawContext::Amd64(raw));
        let tc = ThreadContext::from_minidump_context(7, 0xdead_0000, &ctx).unwrap();

        assert_eq!(tc.thread_id, 7);
        assert_eq!(tc.rip, 0x7ff6_1234_5678);
        assert_eq!(tc.teb, 0xdead_0000);
        assert_eq!(tc.rflags, 0x47);
        assert_eq!(tc.mxcsr, 0x9fc0);

        // Encoding order: RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8..
        assert_eq!(tc.gpr[0], 0x1111_1111_1111_1111);
        assert_eq!(tc.gpr[1], 0x2222_2222_2222_2222);
        assert_eq!(tc.gpr[2], 0x3333_3333_3333_3333);
        assert_eq!(tc.gpr[3], 0x4444_4444_4444_4444);
        assert_eq!(tc.gpr[4], 0x5555_5555_5555_5000);
        assert_eq!(tc.rsp(), 0x5555_5555_5555_5000);
        assert_eq!(tc.gpr[7], 0x8888_8888_8888_8888);
        assert_eq!(tc.gpr[8], 0x0808_0808_0808_0808);
        assert_eq!(tc.gpr[15], 0x0f0f_0f0f_0f0f_0f0f);

        for i in 0..16 {
            let expected = ((i as u128) + 1) * 0x0001_0002_0003_0004_0005_0006_0007_0008;
            assert_eq!(tc.xmm[i], expected, "xmm{i}");
        }
    }

    #[test]
    fn xmm_comes_from_the_fxsave_area_not_the_xstate_area() {
        let mut raw = sample_raw();
        // Poison the XSAVE extension area. A reader that mistakes it for the
        // XMM file would pick these up.
        raw.vector_register = [0xbadd_badd_badd_badd_badd_badd_badd_badd; 26];
        let ctx = MinidumpContext::from_raw(MinidumpRawContext::Amd64(raw));
        let tc = ThreadContext::from_minidump_context(1, 0, &ctx).unwrap();

        for i in 0..16 {
            let expected = ((i as u128) + 1) * 0x0001_0002_0003_0004_0005_0006_0007_0008;
            assert_eq!(tc.xmm[i], expected, "xmm{i} must come from float_save");
        }
    }

    #[test]
    fn mxcsr_falls_back_to_the_context_field_when_fxsave_is_blank() {
        let mut raw = sample_raw();
        raw.float_save[24..28].copy_from_slice(&0u32.to_le_bytes());
        // Distinct from the fixture's `0x9fc0` FXSAVE copy (now blanked) so the
        // recovered value can only have come from the context field.
        raw.mx_csr = 0x9f80;
        let ctx = MinidumpContext::from_raw(MinidumpRawContext::Amd64(raw));
        let tc = ThreadContext::from_minidump_context(1, 0, &ctx).unwrap();
        assert_eq!(tc.mxcsr, 0x9f80);
    }

    /// A non-AMD64 context is an error, and the error **names the architecture
    /// it actually got**.
    ///
    /// The whole message is asserted, not a substring of it, because a
    /// substring assertion here cannot fail. This test used to say
    /// `text.contains("x86")` — which the message satisfies through its own
    /// trailing "rdex emulates x86-64 only", whatever `raw_context_arch_name`
    /// returned. Emptying the `X86` arm to `""` left it green. It was a test
    /// that could not fail on the function it was written to check, which is
    /// why two mutants lived in that function through a whole mutation run.
    #[test]
    fn a_non_amd64_context_is_an_error_naming_the_architecture_it_got() {
        let ctx = MinidumpContext::from_raw(MinidumpRawContext::X86(Default::default()));
        let err = ThreadContext::from_minidump_context(3, 0, &ctx).unwrap_err();
        assert_eq!(
            err.to_string(),
            "minidump thread 3 has a x86 CPU context; rdex emulates x86-64 only"
        );
    }

    /// And a *different* architecture is named differently.
    ///
    /// One architecture on its own cannot distinguish "reports what it got"
    /// from "reports a constant", and a constant is exactly what a mutant makes
    /// of this function. ARM64 is chosen because its name shares no substring
    /// with the rest of the message.
    #[test]
    fn a_second_architecture_is_named_differently_from_the_first() {
        let ctx = MinidumpContext::from_raw(MinidumpRawContext::Arm64(Default::default()));
        let err = ThreadContext::from_minidump_context(7, 0, &ctx).unwrap_err();
        assert_eq!(
            err.to_string(),
            "minidump thread 7 has a ARM64 CPU context; rdex emulates x86-64 only"
        );
    }

    #[test]
    fn applying_a_context_sets_engine_state() {
        let raw = sample_raw();
        let ctx = MinidumpContext::from_raw(MinidumpRawContext::Amd64(raw));
        let tc = ThreadContext::from_minidump_context(9, 0x7ff7_0000_0000, &ctx).unwrap();

        let mut engine: Engine<OwnedMemory> =
            Engine::new_memory(EngineMode::Mode64, OwnedMemory::new());
        apply_thread_context(&mut engine, &tc);

        assert_eq!(engine.reg_read(Register::RIP), 0x7ff6_1234_5678);
        assert_eq!(engine.reg_read(Register::RSP), 0x5555_5555_5555_5000);
        assert_eq!(engine.reg_read(Register::RAX), 0x1111_1111_1111_1111);
        assert_eq!(engine.reg_read(Register::RCX), 0x2222_2222_2222_2222);
        assert_eq!(engine.reg_read(Register::RDX), 0x3333_3333_3333_3333);
        assert_eq!(engine.reg_read(Register::RBX), 0x4444_4444_4444_4444);
        assert_eq!(engine.reg_read(Register::RBP), 0x6666_6666_6666_6666);
        assert_eq!(engine.reg_read(Register::RSI), 0x7777_7777_7777_7777);
        assert_eq!(engine.reg_read(Register::RDI), 0x8888_8888_8888_8888);
        assert_eq!(engine.reg_read(Register::R8), 0x0808_0808_0808_0808);
        assert_eq!(engine.reg_read(Register::R15), 0x0f0f_0f0f_0f0f_0f0f);

        assert_eq!(engine.xmm_read(Register::XMM0), tc.xmm[0]);
        assert_eq!(engine.xmm_read(Register::XMM15), tc.xmm[15]);

        // Only load-bearing because the fixture's MXCSR is not the value a
        // fresh engine already holds — see `sample_raw`. Asserted rather than
        // assumed, so moving either constant to match the other is caught
        // instead of quietly hollowing this test out.
        assert_ne!(
            tc.mxcsr,
            CpuState::default().mxcsr,
            "the fixture's MXCSR must differ from the engine's default, or the next \
             assertion holds whether or not `apply_thread_context` writes MXCSR"
        );
        assert_eq!(engine.cpu.mxcsr, 0x9fc0);
        assert_eq!(engine.cpu.segments.gs.base, 0x7ff7_0000_0000);

        let flags = engine.flags_read();
        assert!(flags.contains(Flags::CF));
        assert!(flags.contains(Flags::PF));
        assert!(flags.contains(Flags::ZF));
        // SDM: bit 1 is hardwired to 1.
        assert!(flags.contains(Flags::RESERVED1));
        assert!(!flags.contains(Flags::SF));
    }
}
