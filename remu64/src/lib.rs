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
