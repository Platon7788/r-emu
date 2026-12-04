//! The guest's `CONTEXT` — `winnt.h`'s 1232-byte AMD64 layout, read out of
//! and written into guest memory for the four shims of [`super::unwind`]
//! that take one: `RtlCaptureContext` writes one, `RtlRestoreContext` loads
//! one, `RtlVirtualUnwind` rewrites the registers of one, `RtlUnwindEx` uses
//! one as its working record — and, since hardening wave 5 task 3, for the
//! exception dispatcher in [`super::exceptions`], which writes the context
//! at the fault into guest memory for every handler it calls and loads it
//! back when one says continue.
//!
//! # The layout
//!
//! Stated once, here, as offsets from the record's start. The test that
//! pins them is not a copy of this table: `tests/unwind_host_oracle.rs`
//! runs the host's own `RtlCaptureContext` on a hand-built stub and this
//! crate's shim on the same stub, and compares the two records byte for
//! byte — so an offset that disagrees with `winnt.h` is red against the
//! host, not against a constant written by the same hand.
//!
//! ```text
//! 0x000  P1Home … P6Home          six DWORD64s the kernel uses; untouched here
//! 0x030  ContextFlags             DWORD
//! 0x034  MxCsr                    DWORD
//! 0x038  SegCs SegDs SegEs SegFs SegGs SegSs   six WORDs
//! 0x044  EFlags                   DWORD
//! 0x048  Dr0 Dr1 Dr2 Dr3 Dr6 Dr7  untouched here
//! 0x078  Rax Rcx Rdx Rbx Rsp Rbp Rsi Rdi R8 … R15   encoding order
//! 0x0f8  Rip
//! 0x100  FltSave                  the 512-byte FXSAVE image:
//!          0x100 ControlWord  0x102 StatusWord  0x104 TagWord (abridged)
//!          0x106 ErrorOpcode  0x108 ErrorOffset (FIP, 32-bit)  0x10c ErrorSelector
//!          0x110 DataOffset (FDP, 32-bit)  0x118 MxCsr  0x11c MxCsr_Mask
//!          0x120 FloatRegisters[8]  0x1a0 XmmRegisters[16]  0x2a0 Reserved4[96]
//! 0x300  VectorRegister[26], VectorControl, DebugControl, LastBranch…  untouched
//! 0x4d0  end
//! ```
//!
//! # What a capture writes, measured
//!
//! The host's `RtlCaptureContext`, run on a stub that set every register to
//! a known value and the flags to `0xad7` (2026-09-18, this host), wrote
//! `ContextFlags = 0x10000f` — `CONTEXT_FULL | CONTEXT_SEGMENTS`, not the
//! `CONTEXT_FULL` the brief assumed — the segment selectors of a 64-bit
//! user-mode thread (`CS 0x33`, `DS/ES/GS/SS 0x2b`, `FS 0x53`), EFlags as
//! set, every GPR as it was **including `Rax`** and the volatiles, `Rcx` as
//! its own argument (the record's address), `Rsp` as the caller's stack
//! pointer *after* the call returns and `Rip` as the return address, the
//! whole FXSAVE image (FCW `0x27f`, FSW 0, abridged tag 0, MXCSR and its
//! mask `0xffff`, the eight ST slots, all sixteen XMMs) — and left
//! `P1Home … P6Home`, `Dr0 … Dr7` and everything from `Reserved4` on as they
//! were. [`write_captured`] writes exactly that set and no more, so a
//! record the guest pre-filled keeps its other bytes on both sides.
//!
//! # What a restore loads
//!
//! [`apply`] loads what `ContextFlags` says: the control set (`Rsp`, `Rip`,
//! `EFlags`), the integer set (the other fourteen GPRs), the floating-point
//! set (`MxCsr` and the sixteen XMMs). The x87 half of `FltSave` is
//! [`apply_x87`]'s, for a thread that continues in a record from guest memory
//! (a handler's continue and `RtlRestoreContext`, both measured);
//! an unwind leaves the x87 state as it is. The segment set is not loadable in
//! user mode — the host ignores it there — and the debug set is not
//! modelled. Measured in `tests/unwind_host_oracle.rs` with a full record
//! and with a control-only one.
//!
//! # The x86 layout
//!
//! Since hardening wave 5 task 6 the 32-bit dispatcher writes and reads
//! `winnt.h`'s 716-byte x86 `CONTEXT`, stated once here and pinned in
//! `tests/seh32_host_oracle.rs` against the slots a real 32-bit process's
//! own `RtlCaptureContext` wrote its sentinels to (2026-09-18):
//!
//! ```text
//! 0x000  ContextFlags             DWORD
//! 0x004  Dr0 Dr1 Dr2 Dr3 Dr6 Dr7  untouched here
//! 0x01c  FloatSave                FLOATING_SAVE_AREA, 112 bytes: FNSAVE image
//! 0x08c  SegGs SegFs SegEs SegDs  four DWORDs
//! 0x09c  Edi Esi Ebx Edx Ecx Eax  the integer set, in this order
//! 0x0b4  Ebp
//! 0x0b8  Eip
//! 0x0bc  SegCs
//! 0x0c0  EFlags
//! 0x0c4  Esp
//! 0x0c8  SegSs
//! 0x0cc  ExtendedRegisters[512]   the FXSAVE image: MxCsr at +0x18, Xmm0 at +0xa0
//! 0x2cc  end
//! ```
//!
//! The x86 capture writes `ContextFlags = 0x10007` (`CONTEXT_FULL`:
//! control, integer, segments — no floating-point) and stops at
//! `ExtendedRegisters`; a hardware exception's or `RaiseException`'s
//! context carries `0x1007f` (`CONTEXT_ALL | CONTEXT_XSTATE`). Both
//! measured on the same host the same day. [`write_full_x86`] writes the
//! control, integer and segment sets plus the FXSAVE image's `MxCsr` and
//! the eight XMMs, and both copies of the x87 state when the flags name
//! them; [`apply_x86`] loads the sets the flags select, as
//! [`apply`] does for x64.

use remu64::memory::MemoryTrait;
use remu64::{Flags, Register, Result};

use crate::syscall::GuestEngine;
use crate::thread_context::{GPR_ENCODING_ORDER, ThreadContext, XMM_REGISTERS};

/// Load the x87 state a thread continues with from the `CONTEXT` at
/// `address`, if its `flags` select it: what `NtContinue` does with the record
/// a handler left. On x86 the FXSAVE image in `ExtendedRegisters` is what
/// counts, and an edit to `FloatSave` alone is ignored (both measured
/// 2026-12-04).
pub fn apply_x87(engine: &mut GuestEngine, address: u64, flags: u32, x86: bool) -> Result<()> {
    let (set, offset) = if x86 {
        (CONTEXT32_EXTENDED, CONTEXT32_EXTENDED_REGISTERS)
    } else {
        (CONTEXT_FLOATING_POINT, CONTEXT_FLT_SAVE)
    };
    if flags & set != set {
        return Ok(());
    }
    let at = address.checked_add(offset).ok_or_else(|| {
        remu64::EmulatorError::HookError(format!(
            "the CONTEXT at {address:#x} runs past the end of the address space at offset {offset:#x}"
        ))
    })?;
    let mut image = [0u8; 512];
    engine.memory.read(at, &mut image[..0xa0])?;
    engine.cpu.fpu.load_fxsave(&image, false);
    Ok(())
}

/// `sizeof(CONTEXT)` on AMD64.
pub const CONTEXT_SIZE: u64 = 0x4d0;
/// `CONTEXT.ContextFlags`.
pub const CONTEXT_FLAGS: u64 = 0x30;
/// `CONTEXT.MxCsr` (the copy outside `FltSave`).
pub const CONTEXT_MXCSR: u64 = 0x34;
/// `CONTEXT.SegCs`; `SegDs`, `SegEs`, `SegFs`, `SegGs`, `SegSs` follow, two
/// bytes each.
pub const CONTEXT_SEG_CS: u64 = 0x38;
/// `CONTEXT.EFlags`.
pub const CONTEXT_EFLAGS: u64 = 0x44;
/// `CONTEXT.Rax`; the sixteen GPRs follow in encoding order, eight bytes each.
pub const CONTEXT_RAX: u64 = 0x78;
/// `CONTEXT.Rsp`.
pub const CONTEXT_RSP: u64 = CONTEXT_RAX + 4 * 8;
/// `CONTEXT.Rip`.
pub const CONTEXT_RIP: u64 = 0xf8;
/// `CONTEXT.FltSave`: the 512-byte FXSAVE image.
pub const CONTEXT_FLT_SAVE: u64 = 0x100;
/// `FltSave.MxCsr`.
pub const CONTEXT_FLT_SAVE_MXCSR: u64 = CONTEXT_FLT_SAVE + 0x18;
/// `FltSave.MxCsr_Mask`.
pub const CONTEXT_FLT_SAVE_MXCSR_MASK: u64 = CONTEXT_FLT_SAVE + 0x1c;
/// `FltSave.FloatRegisters[0]`; eight 16-byte slots.
pub const CONTEXT_ST0: u64 = CONTEXT_FLT_SAVE + 0x20;
/// `FltSave.XmmRegisters[0]`; sixteen 16-byte slots.
pub const CONTEXT_XMM0: u64 = CONTEXT_FLT_SAVE + 0xa0;
/// One past `Xmm15`, where the bytes a capture leaves alone begin.
pub const CONTEXT_XMM_END: u64 = CONTEXT_XMM0 + 16 * 16;

/// `CONTEXT_AMD64`, the architecture bit every flag set carries.
pub const CONTEXT_AMD64: u32 = 0x0010_0000;
/// `CONTEXT_CONTROL`: `SegSs`, `Rsp`, `SegCs`, `Rip`, `EFlags`.
pub const CONTEXT_CONTROL: u32 = CONTEXT_AMD64 | 0x1;
/// `CONTEXT_INTEGER`: the other fourteen GPRs.
pub const CONTEXT_INTEGER: u32 = CONTEXT_AMD64 | 0x2;
/// `CONTEXT_SEGMENTS`: `SegDs`, `SegEs`, `SegFs`, `SegGs`.
pub const CONTEXT_SEGMENTS: u32 = CONTEXT_AMD64 | 0x4;
/// `CONTEXT_FLOATING_POINT`: `FltSave`, so `MxCsr` and the XMMs.
pub const CONTEXT_FLOATING_POINT: u32 = CONTEXT_AMD64 | 0x8;
/// `CONTEXT_FULL`.
pub const CONTEXT_FULL: u32 = CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_FLOATING_POINT;
/// What the host's `RtlCaptureContext` writes into `ContextFlags`:
/// `CONTEXT_FULL | CONTEXT_SEGMENTS` (`0x10000f`), measured 2026-09-18.
pub const CAPTURED_CONTEXT_FLAGS: u32 = CONTEXT_FULL | CONTEXT_SEGMENTS;

/// The segment selectors of a 64-bit user-mode thread, in the order the
/// record stores them: `CS`, `DS`, `ES`, `FS`, `GS`, `SS`. Read from the
/// engine, whose x64 selectors [`crate::VMContext::new`] sets to the values
/// the host's capture reported.
const SEGMENT_REGISTERS: [Register; 6] = [
    Register::CS,
    Register::DS,
    Register::ES,
    Register::FS,
    Register::GS,
    Register::SS,
];

/// A `CONTEXT` read out of guest memory: its flags and the registers the
/// shims act on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestContext {
    /// `ContextFlags` as the record carries it.
    pub flags: u32,
    /// The GPRs, `Rip`, `EFlags`, the XMMs and `MxCsr`.
    pub registers: ThreadContext,
}

/// Read the record at `address`. Every field is read whatever the flags say;
/// [`apply`] is what honours them.
pub fn read(memory: &dyn MemoryTrait, address: u64) -> Result<GuestContext> {
    let at = |offset: u64| -> Result<u64> {
        address.checked_add(offset).ok_or_else(|| {
            remu64::EmulatorError::HookError(format!(
                "the CONTEXT at {address:#x} runs past the end of the address space at offset {offset:#x}"
            ))
        })
    };
    let flags = memory.read_u32(at(CONTEXT_FLAGS)?)?;
    let mut registers = ThreadContext::new_x64(0, 0);
    for (index, slot) in registers.gpr.iter_mut().enumerate() {
        *slot = memory.read_u64(at(CONTEXT_RAX + index as u64 * 8)?)?;
    }
    registers.rip = memory.read_u64(at(CONTEXT_RIP)?)?;
    registers.rflags = u64::from(memory.read_u32(at(CONTEXT_EFLAGS)?)?);
    registers.mxcsr = memory.read_u32(at(CONTEXT_MXCSR)?)?;
    for (index, slot) in registers.xmm.iter_mut().enumerate() {
        let mut bytes = [0u8; 16];
        memory.read(at(CONTEXT_XMM0 + index as u64 * 16)?, &mut bytes)?;
        *slot = u128::from_le_bytes(bytes);
    }
    Ok(GuestContext { flags, registers })
}

/// Write the sixteen GPRs, `Rip` and the sixteen XMMs of `registers` into
/// the record at `address`, leaving every other byte as it is — what
/// `RtlVirtualUnwind` does to the record it is handed.
pub fn write_registers(
    memory: &mut dyn MemoryTrait,
    address: u64,
    registers: &ThreadContext,
) -> Result<()> {
    let at = |offset: u64| -> Result<u64> {
        address.checked_add(offset).ok_or_else(|| {
            remu64::EmulatorError::HookError(format!(
                "the CONTEXT at {address:#x} runs past the end of the address space at offset {offset:#x}"
            ))
        })
    };
    for (index, value) in registers.gpr.iter().enumerate() {
        memory.write_u64(at(CONTEXT_RAX + index as u64 * 8)?, *value)?;
    }
    memory.write_u64(at(CONTEXT_RIP)?, registers.rip)?;
    for (index, value) in registers.xmm.iter().enumerate() {
        memory.write(at(CONTEXT_XMM0 + index as u64 * 16)?, &value.to_le_bytes())?;
    }
    Ok(())
}

/// Write the record `RtlCaptureContext` writes, out of the engine's state,
/// with `Rip` and `Rsp` overridden to the values the caller names — the
/// caller's return address and its stack pointer after the call, which the
/// engine does not hold once the trampoline has been entered. Everything
/// else is the engine's: the module docs list what is written and what is
/// left alone, both measured.
pub fn write_captured(engine: &mut GuestEngine, address: u64, rip: u64, rsp: u64) -> Result<()> {
    let mut registers = capture(engine)?;
    registers.rip = rip;
    registers.gpr[GPR_RSP] = rsp;
    write_full(engine, address, &registers, CAPTURED_CONTEXT_FLAGS)
}

/// Index of RSP in [`ThreadContext::gpr`].
const GPR_RSP: usize = 4;

/// The engine's registers as a [`ThreadContext`]: every GPR, `Rip`, the
/// flags, `MxCsr` and the sixteen XMMs as the engine holds them right now.
/// What `RtlCaptureContext` would capture with `Rip` and `Rsp` left as they
/// are, and what the exception dispatcher hands a handler as the context at
/// the fault once `Rip` is put back on the faulting instruction.
pub fn capture(engine: &GuestEngine) -> Result<ThreadContext> {
    let mut context = ThreadContext::new_x64(0, 0);
    for (slot, reg) in context.gpr.iter_mut().zip(GPR_ENCODING_ORDER) {
        *slot = engine.try_reg_read(reg)?;
    }
    context.rip = engine.try_reg_read(Register::RIP)?;
    context.rflags = engine.cpu.rflags.bits();
    context.mxcsr = engine.cpu.mxcsr;
    for (slot, reg) in context.xmm.iter_mut().zip(XMM_REGISTERS) {
        *slot = engine.try_xmm_read(reg)?;
    }
    Ok(context)
}

/// Write the capture's set of fields — the module docs' list — with the
/// GPRs, `Rip`, the flags, `MxCsr` and the XMMs taken from `registers` and
/// `ContextFlags` set to `flags`; the segment selectors and the x87 half of
/// the FXSAVE image come from the engine, which holds the only copy of
/// either. The exception dispatcher writes the context at a fault with
/// this, from the registers it captured when the fault was raised.
pub fn write_full(
    engine: &mut GuestEngine,
    address: u64,
    registers: &ThreadContext,
    flags: u32,
) -> Result<()> {
    let at = |offset: u64| -> Result<u64> {
        address.checked_add(offset).ok_or_else(|| {
            remu64::EmulatorError::HookError(format!(
                "the CONTEXT at {address:#x} runs past the end of the address space at offset {offset:#x}"
            ))
        })
    };
    let gpr = registers.gpr;
    let rip = registers.rip;
    let mut segments = [0u16; 6];
    for (slot, reg) in segments.iter_mut().zip(SEGMENT_REGISTERS) {
        *slot = engine.try_reg_read(reg)? as u16;
    }
    let rflags = registers.rflags as u32;
    let mxcsr = registers.mxcsr;
    let xmm = registers.xmm;
    let mut flt_save = [0u8; 512];
    // The kernel's image has 32 bits of FIP and a selector (measured).
    engine.cpu.fpu.store_fxsave(&mut flt_save, false);
    let mxcsr_at = (CONTEXT_FLT_SAVE_MXCSR - CONTEXT_FLT_SAVE) as usize;
    let mask_at = (CONTEXT_FLT_SAVE_MXCSR_MASK - CONTEXT_FLT_SAVE) as usize;
    flt_save[mxcsr_at..mxcsr_at + 4].copy_from_slice(&mxcsr.to_le_bytes());
    flt_save[mask_at..mask_at + 4].copy_from_slice(&engine.cpu.mxcsr_mask().to_le_bytes());

    let memory = &mut engine.memory;
    memory.write_u32(at(CONTEXT_FLAGS)?, flags)?;
    memory.write_u32(at(CONTEXT_MXCSR)?, mxcsr)?;
    for (index, selector) in segments.iter().enumerate() {
        memory.write_u16(at(CONTEXT_SEG_CS + index as u64 * 2)?, *selector)?;
    }
    memory.write_u32(at(CONTEXT_EFLAGS)?, rflags)?;
    for (index, value) in gpr.iter().enumerate() {
        memory.write_u64(at(CONTEXT_RAX + index as u64 * 8)?, *value)?;
    }
    memory.write_u64(at(CONTEXT_RIP)?, rip)?;
    let st_end = (CONTEXT_XMM0 - CONTEXT_FLT_SAVE) as usize;
    memory.write(at(CONTEXT_FLT_SAVE)?, &flt_save[..st_end])?;
    for (index, value) in xmm.iter().enumerate() {
        memory.write(at(CONTEXT_XMM0 + index as u64 * 16)?, &value.to_le_bytes())?;
    }
    Ok(())
}

/// Load `context` into the engine, honouring its flags: the control set
/// (`Rsp`, `Rip`, `EFlags`), the integer set (the other GPRs) and the
/// floating-point set (`MxCsr`, the XMMs) each load only when their flag is
/// set, as `RtlRestoreContext` reads it. **One artifact is modelled because
/// it was measured** (2026-09-18, `tests/unwind_host_oracle.rs`): a record
/// without `CONTEXT_INTEGER` lands with `rax = 0` on the host — neither the
/// record's `Rax` nor the register's previous value; the host's own scratch
/// use of `rax` shows through when the integer set is not loaded — and so
/// it does here. The caller refuses a record that selects none of the three
/// sets before reaching this.
pub fn apply(engine: &mut GuestEngine, context: &GuestContext) -> Result<()> {
    let registers = &context.registers;
    let flags = context.flags;
    let wants = |set: u32| flags & set == set;
    if wants(CONTEXT_INTEGER) {
        for (index, reg) in GPR_ENCODING_ORDER.iter().enumerate() {
            if *reg == Register::RSP {
                continue;
            }
            engine.try_reg_write(*reg, registers.gpr[index])?;
        }
    } else {
        engine.try_reg_write(Register::RAX, 0)?;
    }
    if wants(CONTEXT_CONTROL) {
        engine.try_reg_write(Register::RSP, registers.rsp())?;
        engine.try_reg_write(Register::RIP, registers.rip)?;
        engine.cpu.rflags = Flags::from_bits_truncate(registers.rflags) | Flags::RESERVED1;
    }
    if wants(CONTEXT_FLOATING_POINT) {
        engine.cpu.mxcsr = registers.mxcsr;
        for (index, reg) in XMM_REGISTERS.iter().enumerate() {
            engine.try_xmm_write(*reg, registers.xmm[index])?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The x86 CONTEXT
// ---------------------------------------------------------------------------

/// `sizeof(CONTEXT)` on x86: 716 bytes.
pub const CONTEXT32_SIZE: u64 = 0x2cc;
/// `CONTEXT.ContextFlags`.
pub const CONTEXT32_FLAGS: u64 = 0x00;
/// `CONTEXT.SegGs`; `SegFs`, `SegEs`, `SegDs` follow, four bytes each.
pub const CONTEXT32_SEG_GS: u64 = 0x8c;
/// `CONTEXT.Edi`; the integer set runs `Edi, Esi, Ebx, Edx, Ecx, Eax`.
pub const CONTEXT32_EDI: u64 = 0x9c;
/// `CONTEXT.Esi`.
pub const CONTEXT32_ESI: u64 = 0xa0;
/// `CONTEXT.Ebx`.
pub const CONTEXT32_EBX: u64 = 0xa4;
/// `CONTEXT.Edx`.
pub const CONTEXT32_EDX: u64 = 0xa8;
/// `CONTEXT.Ecx`.
pub const CONTEXT32_ECX: u64 = 0xac;
/// `CONTEXT.Eax`.
pub const CONTEXT32_EAX: u64 = 0xb0;
/// `CONTEXT.Ebp`, the first of the control set.
pub const CONTEXT32_EBP: u64 = 0xb4;
/// `CONTEXT.Eip`.
pub const CONTEXT32_EIP: u64 = 0xb8;
/// `CONTEXT.SegCs`.
pub const CONTEXT32_SEG_CS: u64 = 0xbc;
/// `CONTEXT.EFlags`.
pub const CONTEXT32_EFLAGS: u64 = 0xc0;
/// `CONTEXT.Esp`.
pub const CONTEXT32_ESP: u64 = 0xc4;
/// `CONTEXT.SegSs`.
pub const CONTEXT32_SEG_SS: u64 = 0xc8;
/// `CONTEXT.FloatSave`: the 112-byte `FLOATING_SAVE_AREA`.
pub const CONTEXT32_FLOAT_SAVE: u64 = 0x1c;
/// `CONTEXT.ExtendedRegisters`: the 512-byte FXSAVE image.
pub const CONTEXT32_EXTENDED_REGISTERS: u64 = 0xcc;
/// `ExtendedRegisters`' `MxCsr`.
pub const CONTEXT32_MXCSR: u64 = CONTEXT32_EXTENDED_REGISTERS + 0x18;
/// `ExtendedRegisters`' `Xmm0`; eight 16-byte slots.
pub const CONTEXT32_XMM0: u64 = CONTEXT32_EXTENDED_REGISTERS + 0xa0;

/// `CONTEXT_i386`, the architecture bit every x86 flag set carries.
pub const CONTEXT_I386: u32 = 0x0001_0000;
/// `CONTEXT_CONTROL` on x86: `Ebp`, `Eip`, `SegCs`, `EFlags`, `Esp`, `SegSs`.
pub const CONTEXT32_CONTROL: u32 = CONTEXT_I386 | 0x1;
/// `CONTEXT_INTEGER` on x86: `Edi` … `Eax`.
pub const CONTEXT32_INTEGER: u32 = CONTEXT_I386 | 0x2;
/// `CONTEXT_SEGMENTS` on x86: `SegGs`, `SegFs`, `SegEs`, `SegDs`.
pub const CONTEXT32_SEGMENTS: u32 = CONTEXT_I386 | 0x4;
/// `CONTEXT_FLOATING_POINT` on x86: `FloatSave`.
pub const CONTEXT32_FLOATING_POINT: u32 = CONTEXT_I386 | 0x8;
/// `CONTEXT_EXTENDED_REGISTERS` on x86: `ExtendedRegisters`.
pub const CONTEXT32_EXTENDED: u32 = CONTEXT_I386 | 0x20;
/// `CONTEXT_FULL` on x86: control, integer, segments (`0x10007`) — what
/// the host's x86 `RtlCaptureContext` writes into `ContextFlags`, measured
/// 2026-09-18 in `tests/seh32_host_oracle.rs`.
pub const CAPTURED_CONTEXT32_FLAGS: u32 =
    CONTEXT32_CONTROL | CONTEXT32_INTEGER | CONTEXT32_SEGMENTS;
/// `ContextFlags` of the context the x86 dispatcher hands a handler for a
/// hardware exception **and** for `RaiseException`: `CONTEXT_ALL |
/// CONTEXT_XSTATE` (`0x1007f`). Measured the same day on the same host, on
/// every case of `tests/seh32_host_oracle.rs`; one value where x64 has two.
/// The `CONTEXT_XSTATE` bit is written as the host writes it, though no
/// `CONTEXT_EX` follows the record here.
pub const EXCEPTION_CONTEXT32_FLAGS: u32 = 0x0001_007f;

/// How many GPRs and XMMs an x86 context has.
const X86_REGISTERS: usize = 8;

/// The x86 integer set's slots, in the record's order, as indexes into
/// [`ThreadContext::gpr`] (encoding order: `EAX 0, ECX 1, EDX 2, EBX 3,
/// ESP 4, EBP 5, ESI 6, EDI 7`).
const CONTEXT32_INTEGER_SLOTS: [(u64, usize); 6] = [
    (CONTEXT32_EDI, 7),
    (CONTEXT32_ESI, 6),
    (CONTEXT32_EBX, 3),
    (CONTEXT32_EDX, 2),
    (CONTEXT32_ECX, 1),
    (CONTEXT32_EAX, 0),
];

/// Index of EBP in [`ThreadContext::gpr`].
const GPR_EBP: usize = 5;

/// The x86 segment slots and their registers, in the record's order.
const CONTEXT32_SEGMENT_SLOTS: [(u64, Register); 6] = [
    (CONTEXT32_SEG_GS, Register::GS),
    (CONTEXT32_SEG_GS + 4, Register::FS),
    (CONTEXT32_SEG_GS + 8, Register::ES),
    (CONTEXT32_SEG_GS + 12, Register::DS),
    (CONTEXT32_SEG_CS, Register::CS),
    (CONTEXT32_SEG_SS, Register::SS),
];

fn context32_field(address: u64) -> impl Fn(u64) -> Result<u64> {
    move |offset: u64| {
        address.checked_add(offset).ok_or_else(|| {
            remu64::EmulatorError::HookError(format!(
                "the x86 CONTEXT at {address:#x} runs past the end of the address space at offset {offset:#x}"
            ))
        })
    }
}

/// The engine's registers as a [`ThreadContext`] for a 32-bit guest: the
/// eight GPRs, `Eip`, the flags, `MxCsr` and the eight XMMs.
pub fn capture_x86(engine: &GuestEngine) -> Result<ThreadContext> {
    let mut context = ThreadContext::new_x86(0, 0);
    for (slot, reg) in context
        .gpr
        .iter_mut()
        .zip(GPR_ENCODING_ORDER)
        .take(X86_REGISTERS)
    {
        *slot = engine.try_reg_read(reg)? & 0xFFFF_FFFF;
    }
    context.rip = engine.try_reg_read(Register::RIP)? & 0xFFFF_FFFF;
    context.rflags = engine.cpu.rflags.bits() & 0xFFFF_FFFF;
    context.mxcsr = engine.cpu.mxcsr;
    for (slot, reg) in context
        .xmm
        .iter_mut()
        .zip(XMM_REGISTERS)
        .take(X86_REGISTERS)
    {
        *slot = engine.try_xmm_read(reg)?;
    }
    Ok(context)
}

/// Read the x86 record at `address`: the eight GPRs, `Eip`, `EFlags`,
/// `MxCsr` and the eight XMMs, whatever the flags say; [`apply_x86`] is
/// what honours them.
pub fn read_x86(memory: &dyn MemoryTrait, address: u64) -> Result<GuestContext> {
    let at = context32_field(address);
    let flags = memory.read_u32(at(CONTEXT32_FLAGS)?)?;
    let mut registers = ThreadContext::new_x86(0, 0);
    for (offset, index) in CONTEXT32_INTEGER_SLOTS {
        registers.gpr[index] = u64::from(memory.read_u32(at(offset)?)?);
    }
    registers.gpr[GPR_EBP] = u64::from(memory.read_u32(at(CONTEXT32_EBP)?)?);
    registers.gpr[GPR_RSP] = u64::from(memory.read_u32(at(CONTEXT32_ESP)?)?);
    registers.rip = u64::from(memory.read_u32(at(CONTEXT32_EIP)?)?);
    registers.rflags = u64::from(memory.read_u32(at(CONTEXT32_EFLAGS)?)?);
    registers.mxcsr = memory.read_u32(at(CONTEXT32_MXCSR)?)?;
    for (index, slot) in registers.xmm.iter_mut().enumerate().take(X86_REGISTERS) {
        let mut bytes = [0u8; 16];
        memory.read(at(CONTEXT32_XMM0 + index as u64 * 16)?, &mut bytes)?;
        *slot = u128::from_le_bytes(bytes);
    }
    Ok(GuestContext { flags, registers })
}

/// Write the x86 record at `address` with `ContextFlags = flags`: the
/// control, integer and segment sets from `registers` and the engine's
/// selectors, and the FXSAVE image's `MxCsr` and eight XMMs. The x87 state goes
/// into `FloatSave` and into the FXSAVE image when `flags` name those sets, as a
/// fault's do and a capture's do not. `Dr0..Dr7` and the rest of
/// `ExtendedRegisters` are left as they are.
pub fn write_full_x86(
    engine: &mut GuestEngine,
    address: u64,
    registers: &ThreadContext,
    flags: u32,
) -> Result<()> {
    let at = context32_field(address);
    let mut selectors = [0u16; 6];
    for (slot, (_, reg)) in selectors.iter_mut().zip(CONTEXT32_SEGMENT_SLOTS) {
        *slot = engine.try_reg_read(reg)? as u16;
    }
    let fpu = &engine.cpu.fpu;
    let mut image = [0u8; 512];
    fpu.store_fxsave(&mut image, false);
    // `FLOATING_SAVE_AREA`: FCW, FSW and the full tag word in a dword each,
    // FIP, three dwords that are not tracked, then the registers packed.
    let mut float_save = [0u8; 112];
    float_save[0..2].copy_from_slice(&image[0..2]);
    float_save[4..6].copy_from_slice(&image[2..4]);
    float_save[8..10].copy_from_slice(&fpu.tag_word.to_le_bytes());
    float_save[12..16].copy_from_slice(&image[8..12]);
    for i in 0..8 {
        float_save[28 + i * 10..][..10].copy_from_slice(&image[32 + i * 16..][..10]);
    }
    let memory = &mut engine.memory;
    memory.write_u32(at(CONTEXT32_FLAGS)?, flags)?;
    if flags & CONTEXT32_FLOATING_POINT == CONTEXT32_FLOATING_POINT {
        memory.write(at(CONTEXT32_FLOAT_SAVE)?, &float_save)?;
    }
    if flags & CONTEXT32_EXTENDED == CONTEXT32_EXTENDED {
        memory.write(at(CONTEXT32_EXTENDED_REGISTERS)?, &image[..24])?;
        memory.write(at(CONTEXT32_EXTENDED_REGISTERS + 32)?, &image[32..160])?;
    }
    for (selector, (offset, _)) in selectors.iter().zip(CONTEXT32_SEGMENT_SLOTS) {
        memory.write_u32(at(offset)?, u32::from(*selector))?;
    }
    for (offset, index) in CONTEXT32_INTEGER_SLOTS {
        memory.write_u32(at(offset)?, registers.gpr[index] as u32)?;
    }
    memory.write_u32(at(CONTEXT32_EBP)?, registers.gpr[GPR_EBP] as u32)?;
    memory.write_u32(at(CONTEXT32_EIP)?, registers.rip as u32)?;
    memory.write_u32(at(CONTEXT32_EFLAGS)?, registers.rflags as u32)?;
    memory.write_u32(at(CONTEXT32_ESP)?, registers.gpr[GPR_RSP] as u32)?;
    memory.write_u32(at(CONTEXT32_MXCSR)?, registers.mxcsr)?;
    for (index, value) in registers.xmm.iter().enumerate().take(X86_REGISTERS) {
        memory.write(
            at(CONTEXT32_XMM0 + index as u64 * 16)?,
            &value.to_le_bytes(),
        )?;
    }
    Ok(())
}

/// Load an x86 `context` into the engine, honouring its flags: the control
/// set (`Ebp`, `Eip`, `EFlags`, `Esp`), the integer set (the other six
/// GPRs) and the extended set (`MxCsr`, the eight XMMs) each load only when
/// their flag is set. The segment set is not loadable in user mode and the
/// debug set is not modelled, as for x64; the x87 state is [`apply_x87`]'s.
pub fn apply_x86(engine: &mut GuestEngine, context: &GuestContext) -> Result<()> {
    let registers = &context.registers;
    let flags = context.flags;
    let wants = |set: u32| flags & set == set;
    if wants(CONTEXT32_INTEGER) {
        for (_, index) in CONTEXT32_INTEGER_SLOTS {
            engine.try_reg_write(
                GPR_ENCODING_ORDER[index],
                registers.gpr[index] & 0xFFFF_FFFF,
            )?;
        }
    }
    if wants(CONTEXT32_CONTROL) {
        engine.try_reg_write(Register::RBP, registers.gpr[GPR_EBP] & 0xFFFF_FFFF)?;
        engine.try_reg_write(Register::RSP, registers.rsp() & 0xFFFF_FFFF)?;
        engine.try_reg_write(Register::RIP, registers.rip & 0xFFFF_FFFF)?;
        engine.cpu.rflags =
            Flags::from_bits_truncate(registers.rflags & 0xFFFF_FFFF) | Flags::RESERVED1;
    }
    if wants(CONTEXT32_EXTENDED) {
        engine.cpu.mxcsr = registers.mxcsr;
        for (index, reg) in XMM_REGISTERS.iter().enumerate().take(X86_REGISTERS) {
            engine.try_xmm_write(*reg, registers.xmm[index])?;
        }
    }
    Ok(())
}

// The two groups below were `#[test]`s until wave 6 task HYG. Every operand in
// them is a `const`, so nothing about them needed a test binary to run: they
// are arithmetic the compiler can do, and now does, on every build of this
// crate — including a consumer's, where this crate's tests never run.

// The x86 offsets are `winnt.h`'s: the six integer slots are contiguous from
// `Edi`, `Ebp` follows `Eax`, `Eip` follows `Ebp`, the control set ends at
// `ExtendedRegisters`, and the record is 716 bytes. The host oracle pins the
// same facts against a real capture; these pin the arithmetic between the
// constants, so a typo in one is not two typos that agree.
const _: () = assert!(CONTEXT32_SEG_GS == 0x1c + 112);
const _: () = assert!(CONTEXT32_SEG_GS + 16 == CONTEXT32_EDI);
const _: () = assert!(CONTEXT32_EDI + 20 == CONTEXT32_EAX);
const _: () = assert!(CONTEXT32_EAX + 4 == CONTEXT32_EBP);
const _: () = assert!(CONTEXT32_EBP + 4 == CONTEXT32_EIP);
const _: () = assert!(CONTEXT32_ESP + 8 == CONTEXT32_EXTENDED_REGISTERS);
const _: () = assert!(CONTEXT32_EXTENDED_REGISTERS + 512 == CONTEXT32_SIZE);
const _: () = assert!(CONTEXT32_SIZE == 716);
const _: () = assert!(CAPTURED_CONTEXT32_FLAGS == 0x0001_0007);
const _: () = assert!(
    EXCEPTION_CONTEXT32_FLAGS
        == CAPTURED_CONTEXT32_FLAGS | CONTEXT32_FLOATING_POINT | 0x10 | CONTEXT32_EXTENDED | 0x40
);

// The x64 offsets are `winnt.h`'s: the sixteen GPRs sit at `0x78` in encoding
// order so `Rsp` is the fifth, `Rip` follows `R15`, and the XMMs sit `0xa0`
// into the FXSAVE image. Same division of labour as above — the host oracle
// checks these against a real capture, these check them against each other.
const _: () = assert!(CONTEXT_RSP == 0x98);
const _: () = assert!(CONTEXT_RAX + 16 * 8 == CONTEXT_RIP);
const _: () = assert!(CONTEXT_RIP + 8 == CONTEXT_FLT_SAVE);
const _: () = assert!(CONTEXT_XMM0 == 0x1a0);
const _: () = assert!(CONTEXT_XMM0 + 15 * 16 == 0x290);
const _: () = assert!(CONTEXT_XMM_END == 0x2a0);
const _: () = assert!(CONTEXT_FLT_SAVE + 512 == 0x300);
const _: () = assert!(CONTEXT_SIZE == 1232);
const _: () = assert!(CAPTURED_CONTEXT_FLAGS == 0x0010_000f);
const _: () = assert!(CONTEXT_FULL == 0x0010_000b);
