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
//! important thing on this page. The descriptor queries and the extended state
//! this engine does not hold both halt the guest — with
//! [`EmulatorError::UnsupportedInstruction`] or, for a malformed or
//! over-ambitious XSAVE image, [`EmulatorError::FaultsInUserMode`] — so a
//! caller sees the absence instead of a wrong answer. `Mode16` returns `Ok(())`
//! and reads the wrong address — which is exactly why it carries the loudest
//! warning of the three, and why it is spelled out below rather than merely
//! listed. They are here at all because a limitation recorded only in a plan
//! file is one the next reader does not find.
//!
//! **MMX is modelled** (task MMX, 2026-12). `MMi` is the significand of
//! physical x87 register `Ri` ([`cpu::FpuState::mm_read`]), so there is no
//! second register file and every save format and trace delta that carries the
//! x87 registers carries MMX too; every MMX instruction except `EMMS` puts the
//! x87 unit in its MMX state (TOP 0, every register in use), as the host does.
//! `CPUID.(01H):EDX` bit 23 is set. Every MMX encoding is held to the hardware
//! by the differential oracle (`tests/differential/mmx.rs`) and to its SSE twin
//! (`tests/mmx_refusal_test.rs`). `FEMMS` and 3DNow!, which are AMD's and not
//! MMX, are refused with [`EmulatorError::UnsupportedInstruction`], and that
//! file pins the refusal by executing every one of them.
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
//! **Extended processor state beyond x87, SSE and AVX.** `XSAVE`, `XSAVE64`,
//! `XSAVEC`, `XSAVEC64`, `XRSTOR`, `XRSTOR64` and `XGETBV` all execute, over
//! state components 0 (x87), 1 (SSE) and 2 (`YMM_Hi128`) — the three this
//! engine actually holds. `XCR0` is **a fixed invented constant, `0x7`**, not
//! the host's: `XSETBV` is CPL-0 and has no dispatch arm, so no guest can
//! change it, and `XGETBV` and `CPUID` leaf `0x0D` report that same constant
//! rather than impersonating whatever the machine underneath happened to
//! enable. A request for any other component is masked out of the save — the
//! header then truthfully says it is not present — and an `XRSTOR` handed an
//! image whose header *claims* one is refused with
//! [`EmulatorError::FaultsInUserMode`], which is the `#GP` real hardware
//! raises, rather than being restored three components' worth and called done.
//! `XSAVEOPT`, `XSAVES` and `XRSTORS` have no arm and no CPUID bit;
//! `FDP`/`FOP` are saved as zero, because the engine tracks no x87 data pointer
//! or opcode. A processor saves them once an unmasked x87 exception is pending.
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
// Every public item carries a doc comment, and this is what keeps it that way:
// `cargo xtask gate` runs clippy with `-D warnings`, so a new `pub` item with
// nothing to say about itself fails the gate rather than accumulating quietly.
// The one blanket exemption is `Register`'s variant list, which says at the
// enum why 148 restatements of the architecture's own register names would be
// worse than none.
#![warn(missing_docs)]
// A dependency this crate declares and never uses is a compile error (task
// DEPS, fix round 1). The instrument that found rdex's dead `memmap2` was
// rustc's own `unused_crate_dependencies` lint on the library target, and
// `cargo udeps` missed it because a test used the crate. Denying the lint here
// makes both clippy steps of the gate enforce it. `not(test)`: the unit-test
// build of this target also receives every dev-dependency, which the library
// is not supposed to use.
#![cfg_attr(not(test), deny(unused_crate_dependencies))]

pub mod budget;
pub mod cpu;
pub mod engine;
pub mod error;
pub mod f80;
pub mod hooks;
pub mod insn_census;
pub mod memory;
pub mod trace;

pub use budget::{Budget, BudgetResource, BudgetSpent};
pub use cpu::{CpuState, Flags, Register};
pub use engine::{
    Engine, EngineMode, EngineStats, MaskedSimdRunError, RepEntryWriteback, RepReadFaultFlags,
    RunStop, ShaMemoryAlignment,
};
pub use error::{AccessKind, EmulatorError, FarReturnDetail, FarTransferDetail, Result};
pub use f80::{Class, F80};
pub use hooks::{
    CpuidOutcome, CpuidResult, DescriptorTable, DescriptorTableOutcome, FaultOutcome, HookAction,
    HookManager, PortInOutcome, SystemRegister, SystemRegisterOutcome, TscOutcome, TscRead,
    XcrOutcome,
};
pub use memory::{
    CowMemory, MaterializedRun, MemoryRegion, OwnedMemory, Permission, PermissionSpan,
};
pub use trace::{
    AccessDirection, DeltaRecorder, InstructionDelta, MemoryAccess, StateWrite, Trace,
};

/// Default page size - must be a power of 2.
///
/// The default for the `PS` const generic on [`Engine`] and
/// [`memory::MemoryTrait`]. It is a parameter rather than a constant because
/// [`CowMemory`] copies whole pages and has to agree with its base about how
/// big one is; nothing in this workspace uses any other value, so a non-default
/// `PS` is exercised only where a caller chooses one.
pub const DEFAULT_PAGE_SIZE: u64 = 0x1000;
