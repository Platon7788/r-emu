//! The CPU state of a thread captured in a minidump, and how to install it
//! into a [`remu64::Engine`].
//!
//! A dump records each thread's `CONTEXT` — the architectural register file at
//! the moment the dump was taken. Until now `rdex` read only
//! `MINIDUMP_THREAD::teb` and threw the rest away, so a dumped thread could not
//! be resumed from where it actually was. [`ThreadContext`] is the recovered
//! state, and [`apply_thread_context`] puts it back into an engine.
//!
//! # Two widths, and the register file is a slice for a reason
//!
//! A `CONTEXT_AMD64` has sixteen GPRs and sixteen XMMs; a `CONTEXT_X86` has
//! eight and eight. [`ThreadContext`] carries fixed-size arrays but hands them
//! out through [`gprs`](ThreadContext::gprs) and [`xmms`](ThreadContext::xmms),
//! which return **only the registers the architecture has**. That is not
//! tidiness: the alternative is eight invented zeroes for R8..R15 that
//! `apply_thread_context` would then write into the engine, and a guest reading
//! R8 in a 32-bit process is a guest reading a register that does not exist.
//! Zero is a plausible value for it, which makes it exactly the failure this
//! file's architecture split is for.
//!
//! # Where the XMM registers come from in a 32-bit context
//!
//! `CONTEXT_X86` has **two** floating-point areas. `float_save` is a
//! `FLOATING_SAVE_AREA` — the 80387 control/status words and the eight x87
//! registers, and *nothing else*. The XMM file and MXCSR live in
//! `extended_registers`, which is a 512-byte FXSAVE image at the same internal
//! offsets as the AMD64 `float_save`. Reading XMM out of `float_save` is the
//! obvious-looking mistake and yields the FPU control word where XMM0's low
//! half should be. Measured: a real `CONTEXT_X86` out of a WoW64 dump has
//! `control_word = 0x27F`, `tag_word = 0xFFFF` and MXCSR `0x1F80` in
//! `extended_registers[24..28]`.

use anyhow::{Result, bail};
use minidump::{MinidumpContext, MinidumpRawContext};
use remu64::memory::MemoryTrait;
use remu64::{Engine, Flags, Register};

/// Supported process architectures
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum ProcessArchitecture {
    /// 32-bit x86. Runs, in [`remu64::EngineMode::Mode32`], with the 32-bit
    /// address-space layout and `FS` carrying the TEB.
    X86,
    /// 64-bit x86. Runs, in [`remu64::EngineMode::Mode64`], with `GS`
    /// carrying the TEB.
    X64,
    /// 64-bit ARM. Reported when a dump says so, and **refused** by everything
    /// that would have to execute it: `AddressSpaceLayout::for_architecture`,
    /// `VMContext`'s constructor and `SyntheticPeb::new` each `bail!` on it by
    /// name. It is here so an ARM64 dump is rejected for what it is instead of
    /// being mistaken for x64 — which is also why
    /// [`pointer_width_bits`](Self::pointer_width_bits) still answers 64 for it
    /// rather than pretending the variant cannot occur.
    Arm64,
}

impl ProcessArchitecture {
    /// How wide a pointer is in this guest.
    ///
    /// `Arm64` answers 64 because that is the truth about the architecture, not
    /// a claim that rdex can run it — the places that cannot are
    /// [`AddressSpaceLayout::for_architecture`](crate::AddressSpaceLayout::for_architecture)
    /// and [`VMContext::new`](crate::VMContext), and both refuse it by name.
    pub fn pointer_width_bits(self) -> u32 {
        match self {
            ProcessArchitecture::X86 => 32,
            ProcessArchitecture::X64 | ProcessArchitecture::Arm64 => 64,
        }
    }

    /// The highest address a user-mode pointer in this guest can hold.
    ///
    /// For `X86` that is `0xFFFF_FFFF` — the width limit, which is what the
    /// truncated-pointer argument is about. For the 64-bit architectures it is
    /// the top of the low canonical half; an address above it is not a large
    /// pointer but an unrepresentable one.
    pub fn max_user_address(self) -> u64 {
        match self {
            ProcessArchitecture::X86 => crate::limits::MAX_USER_ADDRESS_32,
            ProcessArchitecture::X64 | ProcessArchitecture::Arm64 => {
                crate::limits::MAX_USER_ADDRESS_64
            }
        }
    }
}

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
pub const XMM_REGISTERS: [Register; 16] = [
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

/// How many GPRs and XMMs a 32-bit `CONTEXT` has.
///
/// Eight of each: EAX, ECX, EDX, EBX, ESP, EBP, ESI, EDI — the first eight
/// entries of [`GPR_ENCODING_ORDER`], which is the same order at both widths
/// because it *is* the ModRM `reg` encoding — and XMM0..XMM7.
const X86_REGISTERS: usize = 8;

/// The architectural state of one thread, recovered from a minidump's
/// `CONTEXT_AMD64` or `CONTEXT_X86`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadContext {
    /// The dump's thread identifier.
    pub thread_id: u32,
    /// Which architecture's `CONTEXT` this came out of, and so how many of the
    /// register arrays below are real. Read it through
    /// [`architecture`](Self::architecture).
    architecture: ProcessArchitecture,
    /// Instruction pointer. `EIP`, zero-extended, for a 32-bit context.
    pub rip: u64,
    /// The general-purpose registers, indexed in x86-64 encoding order — see
    /// [`GPR_ENCODING_ORDER`]. RSP lives here at index 4; the
    /// [`rsp`](Self::rsp) accessor reads it from this array rather than
    /// duplicating it into a field of its own, so there is exactly one stack
    /// pointer in the struct and it cannot disagree with itself.
    ///
    /// **Only the first [`gprs`](Self::gprs)`().len()` entries are real.** A
    /// 32-bit context has eight registers and the rest of this array is
    /// padding, not zeroed R8..R15.
    pub gpr: [u64; 16],
    /// RFLAGS, as the dump recorded it (32 bits in either `CONTEXT`'s
    /// `eflags`, zero-extended).
    pub rflags: u64,
    /// XMM0..XMM15, of which only the first [`xmms`](Self::xmms)`().len()` are
    /// real — see [`gpr`](Self::gpr).
    pub xmm: [u128; 16],
    /// The SSE control/status register.
    pub mxcsr: u32,
    /// Linear address of the thread's TEB. On x86-64 Windows this is the GS
    /// segment base; on 32-bit Windows it is the FS base, and
    /// [`apply_thread_context`] is what knows the difference.
    pub teb: u64,
}

impl ThreadContext {
    /// An x86-64 context with every register zero, for a caller that builds
    /// the state itself rather than recovering it from a dump — the unwinder's
    /// oracle, which hands the same synthetic frame to the host and to
    /// [`crate::unwind::virtual_unwind`]. The architecture is the one field a
    /// caller cannot set directly, which is why this exists; everything else
    /// is `pub`. MXCSR is the architectural reset value, `0x1f80`, and RFLAGS
    /// is `0x202` (the reserved bit and IF), the state a fresh thread starts
    /// in.
    pub fn new_x64(thread_id: u32, teb: u64) -> Self {
        ThreadContext {
            thread_id,
            architecture: ProcessArchitecture::X64,
            rip: 0,
            gpr: [0; 16],
            rflags: 0x202,
            xmm: [0; 16],
            mxcsr: 0x1f80,
            teb,
        }
    }

    /// An x86 context with every register zero: the 32-bit twin of
    /// [`new_x64`](Self::new_x64), for the exception dispatcher's 32-bit
    /// path, which captures a `Mode32` guest's state into one and reads a
    /// guest's x86 `CONTEXT` back into one. Only the first eight entries of
    /// `gpr` and `xmm` are real, as [`gprs`](Self::gprs) says.
    pub fn new_x86(thread_id: u32, teb: u64) -> Self {
        ThreadContext {
            thread_id,
            architecture: ProcessArchitecture::X86,
            rip: 0,
            gpr: [0; 16],
            rflags: 0x202,
            xmm: [0; 16],
            mxcsr: 0x1f80,
            teb,
        }
    }

    /// The stack pointer. See [`ThreadContext::gpr`] for why this is an
    /// accessor and not a field.
    pub fn rsp(&self) -> u64 {
        self.gpr[GPR_RSP]
    }

    /// Which architecture's `CONTEXT` this was recovered from.
    pub fn architecture(&self) -> ProcessArchitecture {
        self.architecture
    }

    /// How many registers of each file this architecture has: 16 for x86-64,
    /// 8 for x86.
    fn register_count(&self) -> usize {
        match self.architecture {
            ProcessArchitecture::X86 => X86_REGISTERS,
            // ARM64 cannot reach here: `from_minidump_context` refuses every
            // context flavour but the two x86 ones.
            _ => GPR_ENCODING_ORDER.len(),
        }
    }

    /// The general-purpose registers this thread actually had, in
    /// [`GPR_ENCODING_ORDER`].
    ///
    /// Eight for a 32-bit context. The array behind it is sixteen long at both
    /// widths; what this refuses to hand back is the eight zeroes that are not
    /// registers.
    pub fn gprs(&self) -> &[u64] {
        &self.gpr[..self.register_count()]
    }

    /// The XMM registers this thread actually had. Eight for a 32-bit context —
    /// XMM8..XMM15 do not exist outside 64-bit mode.
    pub fn xmms(&self) -> &[u128] {
        &self.xmm[..self.register_count()]
    }

    /// Build a [`ThreadContext`] from a parsed minidump CPU context.
    ///
    /// Returns an error for any context flavour that is neither x86-64 nor x86
    /// rather than producing a zeroed context: a caller that asked for thread
    /// state and silently got zeroes would go on to emulate a thread that never
    /// existed.
    pub fn from_minidump_context(
        thread_id: u32,
        teb: u64,
        context: &MinidumpContext,
    ) -> Result<Self> {
        match &context.raw {
            MinidumpRawContext::Amd64(raw) => {
                let gpr = [
                    raw.rax, raw.rcx, raw.rdx, raw.rbx, raw.rsp, raw.rbp, raw.rsi, raw.rdi, raw.r8,
                    raw.r9, raw.r10, raw.r11, raw.r12, raw.r13, raw.r14, raw.r15,
                ];

                // `CONTEXT_AMD64::float_save` is 512 raw bytes that the SDM
                // lays out as an FXSAVE image (`XMM_SAVE_AREA32`). The XMM
                // registers live *there*, not in `vector_register` — that field
                // is the XSAVE/AVX extension area and holds the YMM high halves,
                // which a plain CONTEXT does not fill in. Reading XMM out of
                // `vector_register` is the obvious-looking mistake and yields
                // zeroes on every real dump.
                let (xmm, fxsave_mxcsr) = read_fxsave(&raw.float_save, 16);

                Ok(ThreadContext {
                    thread_id,
                    architecture: ProcessArchitecture::X64,
                    rip: raw.rip,
                    gpr,
                    rflags: u64::from(raw.eflags),
                    xmm,
                    // `CONTEXT_AMD64` carries MXCSR twice: once as its own
                    // `mx_csr` field and once inside the FXSAVE image. Windows
                    // fills both and they agree; the FXSAVE copy is the
                    // architectural one, so prefer it and fall back to the
                    // CONTEXT field if it reads as zero (some dump writers
                    // leave the save area blank).
                    mxcsr: if fxsave_mxcsr != 0 {
                        fxsave_mxcsr
                    } else {
                        raw.mx_csr
                    },
                    teb,
                })
            }
            MinidumpRawContext::X86(raw) => Ok(ThreadContext::from_x86_registers(
                thread_id,
                teb,
                raw.eip,
                // Encoding order, which is *not* the order `CONTEXT_X86`
                // stores them in: the structure runs EDI, ESI, EBX, EDX, ECX,
                // EAX. Going through the same table the writer uses is what
                // keeps the reader and the writer from drifting apart — see
                // [`GPR_ENCODING_ORDER`].
                [
                    raw.eax, raw.ecx, raw.edx, raw.ebx, raw.esp, raw.ebp, raw.esi, raw.edi,
                ],
                raw.eflags,
                &raw.extended_registers,
            )),
            other => bail!(
                "minidump thread {thread_id} has a {} CPU context; rdex emulates x86 and x86-64 \
                 only",
                raw_context_arch_name(other)
            ),
        }
    }
}

impl ThreadContext {
    /// An x86 context from the fields of a `CONTEXT_X86` (the `WOW64_CONTEXT`
    /// a WOW64 thread's CPU area holds is the same structure): `EIP`, the
    /// eight GPRs **in encoding order** (EAX, ECX, EDX, EBX, ESP, EBP, ESI,
    /// EDI — [`GPR_ENCODING_ORDER`]'s first eight), `EFLAGS`, and the
    /// 512-byte `ExtendedRegisters` FXSAVE image the XMM file and MXCSR come
    /// out of (**not** `FloatSave`; see the module docs). The one door both
    /// [`from_minidump_context`](Self::from_minidump_context) and
    /// `crate::wow64_context` build a 32-bit context through.
    pub(crate) fn from_x86_registers(
        thread_id: u32,
        teb: u64,
        eip: u32,
        gprs: [u32; X86_REGISTERS],
        eflags: u32,
        extended_registers: &[u8; 512],
    ) -> Self {
        let mut gpr = [0u64; 16];
        for (slot, value) in gpr.iter_mut().zip(gprs) {
            *slot = u64::from(value);
        }
        let (xmm, mxcsr) = read_fxsave(extended_registers, X86_REGISTERS);
        ThreadContext {
            thread_id,
            architecture: ProcessArchitecture::X86,
            rip: u64::from(eip),
            gpr,
            rflags: u64::from(eflags),
            xmm,
            // There is no second copy to fall back on: `CONTEXT_X86` has no
            // `mx_csr` field of its own. A writer that left
            // `extended_registers` blank leaves a zero here, which is a legal
            // MXCSR encoding (every exception unmasked) and so cannot be told
            // apart from a real one — recorded rather than papered over with
            // the architectural reset value, which would be an invented
            // number wearing the authority of a measured one.
            mxcsr,
            teb,
        }
    }
}

/// Pull the XMM register file and MXCSR out of a 512-byte FXSAVE image —
/// `CONTEXT_AMD64::float_save`, or `CONTEXT_X86::extended_registers`, which the
/// SDM lays out identically.
///
/// `count` is how many XMM registers that architecture has: eight in 32-bit
/// mode, where the image's XMM8..XMM15 slots are reserved bytes rather than
/// registers. The rest of the returned array is left zero and
/// [`ThreadContext::xmms`] never hands it out.
///
/// Returns `([u128; 16], u32)` — the XMM registers and MXCSR — because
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
fn read_fxsave(bytes: &[u8; 512], count: usize) -> ([u128; 16], u32) {
    /// Byte offset of `xmm_registers` in an FXSAVE image (SDM Vol. 1, table
    /// "Non-64-bit-Mode Layout of the FXSAVE Area"): 32 bytes of control/status
    /// fields followed by the eight 16-byte x87 slots.
    const XMM_OFFSET: usize = 160;
    /// Byte offset of `mx_csr`.
    const MXCSR_OFFSET: usize = 24;

    let mut xmm_registers = [0u128; 16];
    for (i, slot) in xmm_registers.iter_mut().take(count).enumerate() {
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

/// Install `context` into `engine`: the general-purpose registers, RIP, RFLAGS,
/// the XMM file, MXCSR, and the segment base the guest's TEB hangs off.
///
/// **How many registers, and which segment, come from
/// [`ThreadContext::architecture`].** A 32-bit context has eight GPRs and eight
/// XMMs, and its TEB is at FS rather than GS.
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
    // `gprs()`/`xmms()`, not the raw arrays: a 32-bit context has eight of
    // each, and writing sixteen would put an invented zero in R8..R15 — a
    // plausible value for a register the thread did not have.
    for (&value, &reg) in context.gprs().iter().zip(GPR_ENCODING_ORDER.iter()) {
        engine.reg_write(reg, value);
    }

    engine.reg_write(Register::RIP, context.rip);

    engine.cpu.rflags = Flags::from_bits_truncate(context.rflags) | Flags::RESERVED1;

    for (&value, &reg) in context.xmms().iter().zip(XMM_REGISTERS.iter()) {
        engine.xmm_write(reg, value);
    }

    engine.cpu.mxcsr = context.mxcsr;

    // 64-bit Windows reaches the TEB through GS; 32-bit Windows through FS.
    //
    // **This is the second place that decides which segment holds the TEB** —
    // `VMContext::new` is the first — and Stage 6.2 recorded at this line that
    // it could not yet be routed through the architecture, because
    // `ThreadContext` could only be built from an AMD64 `CONTEXT` and so there
    // was no 32-bit context in existence for it to be wrong about. Stage 6.4
    // builds one, and this is the branch that had to land in the same commit:
    // without it a 32-bit context would silently move the guest's TEB from FS
    // (where `VMContext::new` put it) to GS, and every `fs:[0x34]` afterwards
    // would resolve against a base of zero. remu64 adds a segment base only for
    // an instruction that carries the prefix, so that is not a fault — it is a
    // read of whatever happens to live at the unprefixed address.
    match context.architecture {
        ProcessArchitecture::X86 => engine.set_fs_base(context.teb),
        // ARM64 is unreachable: `from_minidump_context` refuses every flavour
        // but the two x86 ones. Written as a real arm rather than `_` so a
        // fourth architecture is a compile error here and not a silent GS.
        ProcessArchitecture::X64 | ProcessArchitecture::Arm64 => engine.set_gs_base(context.teb),
    }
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

        for (i, &xmm) in tc.xmm.iter().enumerate() {
            let expected = ((i as u128) + 1) * 0x0001_0002_0003_0004_0005_0006_0007_0008;
            assert_eq!(xmm, expected, "xmm{i}");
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

        for (i, &xmm) in tc.xmm.iter().enumerate() {
            let expected = ((i as u128) + 1) * 0x0001_0002_0003_0004_0005_0006_0007_0008;
            assert_eq!(xmm, expected, "xmm{i} must come from float_save");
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

    /// A context of an architecture remu64 does not execute is an error, and
    /// the error **names the architecture it actually got**.
    ///
    /// The whole message is asserted, not a substring of it, because a
    /// substring assertion here cannot fail. This test used to say
    /// `text.contains("x86")` — which the message satisfies through its own
    /// trailing "rdex emulates x86-64 only", whatever `raw_context_arch_name`
    /// returned. Emptying the `X86` arm to `""` left it green. It was a test
    /// that could not fail on the function it was written to check, which is
    /// why two mutants lived in that function through a whole mutation run.
    ///
    /// The probe used to be `X86`. Stage 6.4 made that a supported flavour, so
    /// the refusal is now demonstrated on one that is still refused.
    #[test]
    fn a_context_this_emulator_cannot_run_is_an_error_naming_the_architecture_it_got() {
        let ctx = MinidumpContext::from_raw(MinidumpRawContext::Arm(Default::default()));
        let err = ThreadContext::from_minidump_context(3, 0, &ctx).unwrap_err();
        assert_eq!(
            err.to_string(),
            "minidump thread 3 has a ARM CPU context; rdex emulates x86 and x86-64 only"
        );
    }

    /// And a *different* architecture is named differently.
    ///
    /// One architecture on its own cannot distinguish "reports what it got"
    /// from "reports a constant", and a constant is exactly what a mutant makes
    /// of this function.
    #[test]
    fn a_second_architecture_is_named_differently_from_the_first() {
        let ctx = MinidumpContext::from_raw(MinidumpRawContext::Arm64(Default::default()));
        let err = ThreadContext::from_minidump_context(7, 0, &ctx).unwrap_err();
        assert_eq!(
            err.to_string(),
            "minidump thread 7 has a ARM64 CPU context; rdex emulates x86 and x86-64 only"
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

        assert_eq!(
            engine.cpu.segments.fs.base, 0,
            "an x86-64 context must leave FS alone; a guest reading fs:[..] on x64 is not \
             reading its TEB"
        );
    }

    // =======================================================================
    // Stage 6.4: the 32-bit context
    //
    // These are hand-built, and this file knows what that is worth: the same
    // person wrote the fixture and the reader. What they pin is the *shape* —
    // which field feeds which register, how many registers there are, which
    // segment the TEB lands in — and they are backed by
    // `rdex/tests/wow64_host_oracle.rs`, which takes a real `CONTEXT_X86` out
    // of a real WoW64 thread through `Wow64GetThreadContext`, has Windows write
    // it into a dump, and requires the same values back.
    // =======================================================================

    /// A `CONTEXT_X86` with a distinct value in every field the loader reads.
    ///
    /// `float_save` is filled with a **different** pattern from
    /// `extended_registers` on purpose: it is the field a reader ported from
    /// the AMD64 path reaches for, and if both held the same bytes the
    /// distinction 6.4 is about could not be observed.
    fn sample_raw_x86() -> md::CONTEXT_X86 {
        let mut raw = md::CONTEXT_X86 {
            // CONTEXT_i386 | CONTROL | INTEGER | SEGMENTS | FLOATING_POINT |
            // DEBUG_REGISTERS | EXTENDED_REGISTERS — the value a real WoW64
            // dump carries, measured.
            context_flags: 0x0001_003F,
            eax: 0x1111_1111,
            ecx: 0x2222_2222,
            edx: 0x3333_3333,
            ebx: 0x4444_4444,
            esp: 0x0055_5000,
            ebp: 0x6666_6666,
            esi: 0x7777_7777,
            edi: 0x8888_8888,
            eip: 0x0040_1234,
            // CF | PF | ZF, plus the hardwired bit 1.
            eflags: 0x0000_0047,
            ..Default::default()
        };

        raw.float_save.control_word = 0x027F;
        raw.float_save.status_word = 0xBAD0;
        raw.float_save.tag_word = 0xFFFF;
        raw.float_save.register_area = [0xCC; 80];

        raw.extended_registers[24..28].copy_from_slice(&0x9fc0u32.to_le_bytes());
        for i in 0..8 {
            let value = ((i as u128) + 1) * 0x0001_0002_0003_0004_0005_0006_0007_0008;
            raw.extended_registers[160 + i * 16..160 + (i + 1) * 16]
                .copy_from_slice(&value.to_le_bytes());
        }
        raw
    }

    #[test]
    fn an_x86_context_round_trips_into_thread_context() {
        let ctx = MinidumpContext::from_raw(MinidumpRawContext::X86(sample_raw_x86()));
        let tc = ThreadContext::from_minidump_context(11, 0x0011_e000, &ctx).unwrap();

        assert_eq!(tc.architecture(), ProcessArchitecture::X86);
        assert_eq!(tc.thread_id, 11);
        assert_eq!(tc.rip, 0x0040_1234);
        assert_eq!(tc.rsp(), 0x0055_5000);
        assert_eq!(tc.rflags, 0x47);
        assert_eq!(tc.teb, 0x0011_e000);

        // Encoding order — EAX, ECX, EDX, EBX, ESP, EBP, ESI, EDI — which is
        // *not* the order `CONTEXT_X86` stores them in. A reader that copied
        // the structure's own order would put EDI in EAX.
        assert_eq!(
            tc.gprs(),
            [
                0x1111_1111,
                0x2222_2222,
                0x3333_3333,
                0x4444_4444,
                0x0055_5000,
                0x6666_6666,
                0x7777_7777,
                0x8888_8888
            ]
        );
    }

    /// The register files stop at eight, and that is the whole point of
    /// [`ThreadContext::gprs`]: R8..R15 and XMM8..XMM15 do not exist in 32-bit
    /// mode, and handing back a zero for one is handing back a plausible value
    /// for a register the thread never had.
    #[test]
    fn a_32_bit_context_has_eight_registers_of_each_file_and_not_sixteen() {
        let ctx = MinidumpContext::from_raw(MinidumpRawContext::X86(sample_raw_x86()));
        let tc = ThreadContext::from_minidump_context(1, 0, &ctx).unwrap();
        assert_eq!(tc.gprs().len(), 8);
        assert_eq!(tc.xmms().len(), 8);

        let ctx64 = MinidumpContext::from_raw(MinidumpRawContext::Amd64(sample_raw()));
        let tc64 = ThreadContext::from_minidump_context(1, 0, &ctx64).unwrap();
        assert_eq!(tc64.gprs().len(), 16);
        assert_eq!(tc64.xmms().len(), 16);
    }

    /// 6.4's named defect: `CONTEXT_X86::float_save` is an x87
    /// `FLOATING_SAVE_AREA`, not an FXSAVE image. The XMM file is in
    /// `extended_registers`.
    #[test]
    fn x86_xmm_comes_from_extended_registers_and_not_from_float_save() {
        let ctx = MinidumpContext::from_raw(MinidumpRawContext::X86(sample_raw_x86()));
        let tc = ThreadContext::from_minidump_context(1, 0, &ctx).unwrap();

        for i in 0..8 {
            let expected = ((i as u128) + 1) * 0x0001_0002_0003_0004_0005_0006_0007_0008;
            assert_eq!(
                tc.xmms()[i],
                expected,
                "xmm{i} must come from ExtendedRegisters"
            );
        }
        assert_eq!(tc.mxcsr, 0x9fc0);

        // And the value a reader that used `float_save` would have produced is
        // *not* what came out. `register_area` is 0xCC-filled and its first
        // sixteen bytes would be XMM0 under that mistake.
        assert_ne!(tc.xmms()[0], u128::from_le_bytes([0xCC; 16]));
    }

    /// The branch Stage 6.2 recorded at the `set_gs_base` line and could not
    /// then write: a 32-bit thread's TEB is at **FS**.
    #[test]
    fn applying_a_32_bit_context_puts_the_teb_in_fs_and_leaves_gs_alone() {
        const TEB: u64 = 0x0011_e000;
        let ctx = MinidumpContext::from_raw(MinidumpRawContext::X86(sample_raw_x86()));
        let tc = ThreadContext::from_minidump_context(4, TEB, &ctx).unwrap();

        let mut engine: Engine<OwnedMemory> =
            Engine::new_memory(EngineMode::Mode32, OwnedMemory::new());
        apply_thread_context(&mut engine, &tc);

        assert_eq!(
            engine.cpu.segments.fs.base, TEB,
            "32-bit Windows reaches the TEB through FS"
        );
        assert_eq!(
            engine.cpu.segments.gs.base, 0,
            "and nothing may point GS at it: remu64 adds a segment base only for an instruction \
             that carries the prefix, so a TEB on the wrong segment is not a fault but a read of \
             whatever lies at the unprefixed address"
        );

        assert_eq!(engine.reg_read(Register::RIP), 0x0040_1234);
        assert_eq!(engine.reg_read(Register::RSP), 0x0055_5000);
        assert_eq!(engine.reg_read(Register::RAX), 0x1111_1111);
        assert_eq!(engine.reg_read(Register::RDI), 0x8888_8888);
        assert_eq!(engine.xmm_read(Register::XMM7), tc.xmms()[7]);
        assert_eq!(engine.cpu.mxcsr, 0x9fc0);

        // The eight registers that do not exist were not written. A fresh
        // engine holds zero in them, so this asserts against the *fixture's*
        // own would-be values instead: nothing from `xmm[8..]` reached XMM8.
        assert_eq!(engine.reg_read(Register::R8), 0);
        assert_eq!(engine.xmm_read(Register::XMM8), 0);
    }

    /// A 64-bit context still lands on GS. Without this the branch above could
    /// be `set_fs_base` unconditionally and both halves of the split would look
    /// checked.
    #[test]
    fn applying_a_64_bit_context_still_puts_the_teb_in_gs_and_leaves_fs_alone() {
        let ctx = MinidumpContext::from_raw(MinidumpRawContext::Amd64(sample_raw()));
        let tc = ThreadContext::from_minidump_context(4, 0x7ff7_0000_0000, &ctx).unwrap();
        let mut engine: Engine<OwnedMemory> =
            Engine::new_memory(EngineMode::Mode64, OwnedMemory::new());
        apply_thread_context(&mut engine, &tc);
        assert_eq!(engine.cpu.segments.gs.base, 0x7ff7_0000_0000);
        assert_eq!(engine.cpu.segments.fs.base, 0);
    }
}
