use std::fmt;

/// What the guest (or the engine on its behalf) was trying to do to memory
/// when a fault was raised.
///
/// A bare address cannot tell a failed load from a failed store from a failed
/// instruction fetch, and those want different repairs: mapping a data page,
/// making a page writable, and mapping code are three different consumer
/// decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccessKind {
    /// A data read.
    Read,
    /// A data write.
    Write,
    /// An instruction fetch by the engine's decoder.
    ///
    /// [`MemoryTrait`](crate::memory::MemoryTrait) cannot produce this: from
    /// inside memory a fetch is just a read. The engine's fetch path is what
    /// labels it, either by constructing the error itself or by rewriting the
    /// kind of one that came back from `read` (see
    /// [`EmulatorError::with_access_kind`]).
    Fetch,
}

impl fmt::Display for AccessKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            AccessKind::Read => "read",
            AccessKind::Write => "write",
            AccessKind::Fetch => "fetch",
        })
    }
}

#[derive(Debug)]
pub enum EmulatorError {
    InvalidAddress(u64),
    /// Nothing is mapped at `address`. `size` is how many bytes the access
    /// still wanted from there, and `kind` is what it was trying to do.
    UnmappedMemory {
        address: u64,
        size: usize,
        kind: AccessKind,
    },
    /// Something *is* mapped at `address`, but not with the permission `kind`
    /// needs. `size` is how many bytes the access still wanted from there.
    PermissionDenied {
        address: u64,
        size: usize,
        kind: AccessKind,
    },
    InvalidInstruction(u64),
    UnsupportedInstruction(String),
    /// The guest executed an instruction that raises an exception on real
    /// hardware at the privilege level this engine models, and the engine does
    /// not deliver guest exceptions.
    ///
    /// Distinct from [`EmulatorError::UnsupportedInstruction`] on purpose, and
    /// the distinction is the whole point of the variant: "remu64 has not
    /// implemented this" and "the guest ran something that would have faulted"
    /// are different findings for whoever is reading a trace. The second one
    /// usually means the trace is on a path a correctly-initialised run would
    /// never have taken, so implementing the instruction as a no-op to keep the
    /// trace moving would hide the very thing worth knowing.
    FaultsInUserMode(String),
    InvalidRegister(String),
    /// The engine's internal "unwind out of this instruction and end the run
    /// cleanly" signal, raised when a hook answers a fault with
    /// [`FaultOutcome::Stop`](crate::hooks::FaultOutcome::Stop) or
    /// [`PortInOutcome::Stop`](crate::hooks::PortInOutcome::Stop).
    ///
    /// A fault reaches the engine from deep inside an instruction, where the
    /// only way to abandon what is in flight is to fail out of it. This variant
    /// is that failure, and `step` absorbs it: it **never escapes a run**, which
    /// ends `Ok(())` with [`Engine::stop_requested`](crate::Engine::stop_requested)
    /// set.
    ///
    /// A hook may raise it by hand and will get that clean ending — but it is
    /// not interchangeable with the `Stop` outcome. `Stop` is answered *at* the
    /// call site, so the engine can still fix up guest state before unwinding;
    /// the raw sentinel unwinds immediately. The difference is observable at
    /// `on_invalid`'s decode-time arm, where `Stop` restores RIP to the
    /// faulting bytes and the sentinel leaves it past them. Prefer the outcome.
    EmulationStopped,
    HookError(String),
    InvalidArgument(String),
    OutOfMemory,
    DivisionByZero,
    DivisionOverflow,
    InvalidOperand,
    UnsupportedOperandType,
    InvalidOpcode,
    UnalignedMemoryAccess(u64),
    InternalError(String),
}

impl fmt::Display for EmulatorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EmulatorError::InvalidAddress(addr) => write!(f, "Invalid memory address: {:#x}", addr),
            EmulatorError::UnmappedMemory {
                address,
                size,
                kind,
            } => {
                write!(
                    f,
                    "Memory not mapped for {}-byte {} at address: {:#x}",
                    size, kind, address
                )
            }
            EmulatorError::PermissionDenied {
                address,
                size,
                kind,
            } => {
                write!(
                    f,
                    "Permission denied for {}-byte {} at address: {:#x}",
                    size, kind, address
                )
            }
            EmulatorError::InvalidInstruction(addr) => {
                write!(f, "Invalid instruction at address: {:#x}", addr)
            }
            EmulatorError::UnsupportedInstruction(instr) => {
                write!(f, "Unsupported instruction: {}", instr)
            }
            EmulatorError::FaultsInUserMode(what) => {
                write!(f, "Faults on real hardware in user mode: {}", what)
            }
            EmulatorError::InvalidRegister(reg) => write!(f, "Invalid register: {}", reg),
            EmulatorError::EmulationStopped => write!(f, "Emulation stopped"),
            EmulatorError::HookError(msg) => write!(f, "Hook error: {}", msg),
            EmulatorError::InvalidArgument(msg) => write!(f, "Invalid argument: {}", msg),
            EmulatorError::OutOfMemory => write!(f, "Out of memory"),
            EmulatorError::DivisionByZero => write!(f, "Division by zero"),
            EmulatorError::DivisionOverflow => write!(f, "Division overflow"),
            EmulatorError::InvalidOperand => write!(f, "Invalid operand"),
            EmulatorError::UnsupportedOperandType => write!(f, "Unsupported operand type"),
            EmulatorError::InvalidOpcode => write!(f, "Invalid opcode (UD2 instruction)"),
            EmulatorError::UnalignedMemoryAccess(addr) => {
                write!(f, "Unaligned memory access at address: {:#x}", addr)
            }
            EmulatorError::InternalError(msg) => write!(f, "Internal error: {}", msg),
        }
    }
}

impl EmulatorError {
    /// Relabel a memory fault's [`AccessKind`], keeping its address and size.
    ///
    /// Only [`EmulatorError::UnmappedMemory`] and
    /// [`EmulatorError::PermissionDenied`] carry a kind; every other variant
    /// passes through untouched.
    ///
    /// This exists for the engine's instruction-fetch path.
    /// [`MemoryTrait::read`](crate::memory::MemoryTrait::read) has no way to
    /// know that a particular read is really a fetch, so it always reports
    /// [`AccessKind::Read`]; where the fetch path forwards such an error it
    /// rewrites the kind to [`AccessKind::Fetch`] on the way out.
    #[must_use]
    pub fn with_access_kind(self, kind: AccessKind) -> Self {
        match self {
            EmulatorError::UnmappedMemory { address, size, .. } => EmulatorError::UnmappedMemory {
                address,
                size,
                kind,
            },
            EmulatorError::PermissionDenied { address, size, .. } => {
                EmulatorError::PermissionDenied {
                    address,
                    size,
                    kind,
                }
            }
            other => other,
        }
    }
}

impl std::error::Error for EmulatorError {}

pub type Result<T> = std::result::Result<T, EmulatorError>;
