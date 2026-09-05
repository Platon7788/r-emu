//! remu64 contains no `unsafe`, and this is how it stays that way.
//!
//! The emulator's whole job is to be the safe place to run someone else's
//! machine code: guest memory is a `Vec` behind a bounds-checked trait, guest
//! registers are an array, and a decoded operand that names something absurd
//! returns `Err` rather than indexing. That is not an accident of the current
//! implementation, it is the property the project sells. `forbid` rather than
//! `deny` because there is nothing here to grant an exception to today, and the
//! honest time to argue for the first one is in review of the change that wants
//! it, not silently at the call site.
//!
//! This binds the library only. The integration tests under `tests/` are
//! separate crates and use `unsafe` heavily on purpose: the differential oracle
//! JITs a stub and jumps into it, and several suites call host intrinsics to
//! get a second opinion. That is the point of them.
//!
//! # What this emulator does not model
//!
//! Three things are absent by decision rather than by accident. **Two of the
//! three fail loudly and the third does not**, and the difference is the most
//! important thing on this page. MMX and the descriptor queries halt the guest
//! with [`EmulatorError::UnsupportedInstruction`], so a caller sees the absence
//! instead of a wrong answer. `Mode16` returns `Ok(())` and reads the wrong
//! address — which is exactly why it carries the loudest warning of the three,
//! and why it is spelled out below rather than merely listed. They are here at
//! all because a limitation recorded only in a plan file is one the next reader
//! does not find.
//!
//! **MMX.** There is no `MM` register file. [`CpuState`] holds no `MM` state,
//! `CPUID.(01H):EDX` bit 23 is clear — executed, not asserted — and every
//! encoding with an `MM` operand that reaches a handler is refused with
//! [`EmulatorError::UnsupportedInstruction`]. The refusal and the CPUID answer
//! agree, which is the property that matters: a guest that asks whether MMX is
//! available is told no, and a guest that uses it anyway halts instead of
//! computing something. Implementing MMX means aliasing the registers onto the
//! x87 stack, its tag-word interaction, ~100 handlers, and — because this crate
//! does not advertise what it cannot do — setting the CPUID bit, which claims all
//! 102 encodings at once. Measured against the 43-binary `SysWOW64` sample, that
//! would be bought for **one** site: a linear disassembly of 32.3 M instructions
//! reports 6,798 sites across the 86 MM-operand encodings it finds — 6,856 if
//! the 58 `FEMMS`, which is 3DNow! rather than MMX, are counted with them — of
//! which 6,236 are one data blob inside `WindowsCodecs.dll` and exactly one
//! survives an export-anchored decode.
//!
//! The refusal is pinned by execution, not by inspection:
//! `tests/mmx_refusal_test.rs` builds every MM-operand encoding iced can
//! produce, in both the register and the memory operand shape, runs each one and
//! asserts the error variant. `tests/isa_surface.expected` cannot stand in for
//! that — by its own definition an MM row classifies as "a handler ran", which
//! is true whether the handler refused the operand or computed with it.
//!
//! **Descriptor queries.** `LAR`, `LSL`, `VERR`, `VERW` and `STR` halt the guest.
//! There is no GDT or LDT to walk — see
//! [`DescriptorTableRegister`](cpu::DescriptorTableRegister), which carries the
//! argument — and answering them from an empty table would turn a loud stop into
//! a quiet wrong branch. `SGDT`, `SIDT`, `SLDT` and `SMSW` *do* execute, from
//! fixed values on [`CpuState`] that a caller can overwrite: `cr0` from a
//! plausible constant, and `gdtr`/`idtr` from zero, which is honest about there
//! being no table rather than impersonating some particular host. They read a
//! register rather than query a table, and nothing about their answers is
//! claimed beyond being settable.
//!
//! **Real-mode segmentation.** [`EngineMode::Mode16`] decodes 16-bit code with a
//! 2-byte stack slot and 16-bit addresses, on a **flat address space**. Loading
//! a segment register sets its selector and not its base, and no base is added
//! to a reference without an explicit segment prefix, so `DS:[BX]` is `BX`.
//! **No error is raised**: the run returns `Ok(())` and the guest reads a byte
//! from somewhere else. That is the one absence on this page a caller cannot
//! see, so it is the one to read twice. See [`EngineMode`] for why, and do not
//! use `Mode16` to emulate a real-mode machine.
//!
//! `tests/mode16_semantics_test.rs` runs that exact program and pins the wrong
//! answer on purpose, so the limitation cannot stop being documented by quietly
//! stopping being true; the day segmentation is built, that file says which
//! assertion to delete.
#![forbid(unsafe_code)]

pub mod cpu;
pub mod engine;
pub mod error;
pub mod hooks;
pub mod memory;

pub use cpu::{CpuState, Flags, Register};
pub use engine::{Engine, EngineMode};
pub use error::{AccessKind, EmulatorError, Result};
pub use hooks::{FaultOutcome, HookAction, HookManager, HookType, PortInOutcome};
pub use memory::{CowMemory, MemoryRegion, OwnedMemory, Permission};

pub const VERSION_MAJOR: u32 = 0;
pub const VERSION_MINOR: u32 = 1;
pub const VERSION_PATCH: u32 = 0;

/// Default page size - must be a power of 2.
pub const DEFAULT_PAGE_SIZE: u64 = 0x1000;
