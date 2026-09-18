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
//!          0x106 ErrorOpcode  0x108 ErrorOffset (FIP, 64-bit)
//!          0x110 DataOffset (FDP, 64-bit)  0x118 MxCsr  0x11c MxCsr_Mask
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
//! set (`MxCsr` and the sixteen XMMs). The segment set is not loadable in
//! user mode — the host ignores it there — and the debug set is not
//! modelled. Measured in `tests/unwind_host_oracle.rs` with a full record
//! and with a control-only one.

use remu64::memory::MemoryTrait;
use remu64::{Flags, Register, Result};

use crate::syscall::GuestEngine;
use crate::thread_context::{GPR_ENCODING_ORDER, ThreadContext, XMM_REGISTERS};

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

/// `MXCSR_MASK` as the host's FXSAVE reports it: the sixteen defined bits.
/// `remu64` measured the same value on this CPU for its own `FXSAVE`
/// (`remu64/tests/mxcsr_mask_test.rs`), and the capture writes it into the
/// image's mask slot as the host's capture does.
const MXCSR_MASK: u32 = 0x0000_ffff;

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
    // The FXSAVE image's x87 half, as `remu64`'s own FXSAVE writes it: FCW,
    // FSW with TOP folded in, the abridged tag (one bit per physical
    // register, set when its two-bit tag is not "empty"), FOP/FIP/FDP zero,
    // and the eight ST slots in stack order, each 10 bytes plus padding.
    let fpu = &engine.cpu.fpu;
    let mut abridged_tag = 0u8;
    for i in 0..8u16 {
        if (fpu.tag_word >> (i * 2)) & 0b11 != remu64::cpu::FPU_TAG_EMPTY {
            abridged_tag |= 1 << i;
        }
    }
    let mut flt_save = [0u8; 0x20];
    flt_save[0..2].copy_from_slice(&fpu.control_word.to_le_bytes());
    flt_save[2..4].copy_from_slice(&fpu.status_word_with_top().to_le_bytes());
    flt_save[4] = abridged_tag;
    let mxcsr_at = (CONTEXT_FLT_SAVE_MXCSR - CONTEXT_FLT_SAVE) as usize;
    let mask_at = (CONTEXT_FLT_SAVE_MXCSR_MASK - CONTEXT_FLT_SAVE) as usize;
    flt_save[mxcsr_at..mxcsr_at + 4].copy_from_slice(&mxcsr.to_le_bytes());
    flt_save[mask_at..mask_at + 4].copy_from_slice(&MXCSR_MASK.to_le_bytes());
    let mut st = [[0u8; 16]; 8];
    for (index, slot) in st.iter_mut().enumerate() {
        slot[..10].copy_from_slice(&fpu.read_st(index as u8).to_bytes());
    }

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
    memory.write(at(CONTEXT_FLT_SAVE)?, &flt_save)?;
    for (index, slot) in st.iter().enumerate() {
        memory.write(at(CONTEXT_ST0 + index as u64 * 16)?, slot)?;
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    /// The offsets are `winnt.h`'s: the sixteen GPRs sit at `0x78` in
    /// encoding order so `Rsp` is the fifth, `Rip` follows `R15`, and the
    /// XMMs sit `0xa0` into the FXSAVE image. The host oracle pins the same
    /// facts against a real capture; this pins the arithmetic between the
    /// constants so a typo in one is not two typos that agree.
    #[test]
    fn the_offsets_are_consistent_with_each_other() {
        assert_eq!(CONTEXT_RSP, 0x98);
        assert_eq!(CONTEXT_RAX + 16 * 8, CONTEXT_RIP);
        assert_eq!(CONTEXT_RIP + 8, CONTEXT_FLT_SAVE);
        assert_eq!(CONTEXT_XMM0, 0x1a0);
        assert_eq!(CONTEXT_XMM0 + 15 * 16, 0x290);
        assert_eq!(CONTEXT_XMM_END, 0x2a0);
        assert_eq!(CONTEXT_FLT_SAVE + 512, 0x300);
        assert_eq!(CONTEXT_SIZE, 1232);
        assert_eq!(CAPTURED_CONTEXT_FLAGS, 0x0010_000f);
        assert_eq!(CONTEXT_FULL, 0x0010_000b);
    }
}
