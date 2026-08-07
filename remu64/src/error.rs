use std::fmt;

#[derive(Debug)]
pub enum EmulatorError {
    InvalidAddress(u64),
    UnmappedMemory(u64),
    PermissionDenied(u64),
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
            EmulatorError::UnmappedMemory(addr) => {
                write!(f, "Memory not mapped at address: {:#x}", addr)
            }
            EmulatorError::PermissionDenied(addr) => {
                write!(f, "Permission denied for operation at address: {:#x}", addr)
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

impl std::error::Error for EmulatorError {}

pub type Result<T> = std::result::Result<T, EmulatorError>;
