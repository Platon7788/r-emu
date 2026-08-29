//! Kernel transitions: what happens when dumped code executes `SYSCALL`.
//!
//! # The bug this module exists to fix
//!
//! remu64's `SYSCALL` sets RCX to the return address and R11 to RFLAGS — which
//! is what the hardware does — and then calls
//! [`HookManager::on_interrupt`](remu64::HookManager::on_interrupt) with
//! interrupt number `0x80`. A hook manager that does not implement
//! `on_interrupt` therefore makes `SYSCALL` a **silent no-op**: the guest walks
//! on to the next instruction carrying whatever RAX happened to hold, and a
//! function that allocates or queries the kernel returns a confidently wrong
//! answer instead of failing.
//!
//! Everything here is built so that cannot happen again. A syscall number with
//! no binding is an error naming the number, never a plausible-looking
//! `STATUS_SUCCESS`.
//!
//! # Why numbers are not baked in
//!
//! Windows system-call numbers are not a stable interface. `NtProtectVirtualMemory`
//! is `0x50` on one build and `0x52` on the next, and there is nothing in a
//! minidump that pins the mapping down. Shipping a table of guesses would
//! reintroduce exactly the failure mode above — a wrong answer that looks like a
//! right one — so this module ships **no** default bindings. A caller who knows
//! the target build binds the numbers it cares about with
//! [`WindowsEnvironment::bind_syscall`](crate::winapi::WindowsEnvironment::bind_syscall).
//!
//! This is also why the *emulated-import* trampoline in [`crate::winapi`] is
//! the part that matters for real work: dumped user-mode code calls
//! `HeapAlloc`, not `NtAllocateVirtualMemory`.

use crate::fastcall::CallingConvention;
use crate::process_trait::VmMemory;
use remu64::memory::{CowMemory, MemoryTrait};
use remu64::{Engine, Register, Result};

/// The engine every rdex guest runs on: a copy-on-write overlay over whatever
/// read-only image the [`ProcessTrait`](crate::ProcessTrait) handed us.
///
/// The API layer is written against this concrete type rather than a generic
/// `M: MemoryTrait` so that handlers can be stored as boxed closures — a trait
/// object cannot be generic over the memory it runs on.
pub type GuestEngine = Engine<CowMemory<VmMemory>>;

/// The 32-bit status code an NT system service returns.
///
/// Placed in RAX zero-extended to 64 bits, which is what the `SYSCALL` return
/// path does on real hardware.
pub type NtStatus = u32;

pub const STATUS_SUCCESS: NtStatus = 0x0000_0000;
pub const STATUS_UNSUCCESSFUL: NtStatus = 0xC000_0001;
pub const STATUS_NOT_IMPLEMENTED: NtStatus = 0xC000_0002;
pub const STATUS_INVALID_PARAMETER: NtStatus = 0xC000_000D;
pub const STATUS_NO_MEMORY: NtStatus = 0xC000_0017;
pub const STATUS_INVALID_PAGE_PROTECTION: NtStatus = 0xC000_03E6;

/// The integer argument registers a system service reads, in argument order.
///
/// `SYSCALL` clobbers RCX with the return address before the kernel sees it,
/// which is precisely why the NT system-call convention moves the first
/// argument to **R10**: the user-mode stub is `mov r10, rcx; syscall; ret`.
/// Arguments two through four keep the Microsoft x64 registers, and argument
/// five onwards stays at `[RSP+0x28]` because the stub was itself `call`ed and
/// so RSP still points at an ordinary Win64 frame.
pub const SYSCALL_REGISTERS: [Register; 4] =
    [Register::R10, Register::RDX, Register::R8, Register::R9];

/// Which register table an incoming call's arguments travel in.
///
/// The stack half of the layout is identical for both — 8-byte slots starting
/// at `[RSP+0x28]`, above the return address and the 32-byte shadow space — so
/// only the first four arguments differ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallAbi {
    /// The Microsoft x64 calling convention: RCX, RDX, R8, R9 / XMM0-XMM3.
    /// What an emulated import is called with.
    Fastcall,
    /// The NT system-service convention: R10, RDX, R8, R9.
    Syscall,
}

impl CallAbi {
    /// The four integer argument registers, indexed by argument *position*.
    pub fn integer_registers(self) -> &'static [Register; 4] {
        match self {
            CallAbi::Fastcall => &CallingConvention::INTEGER_REGISTERS,
            CallAbi::Syscall => &SYSCALL_REGISTERS,
        }
    }
}

/// Read integer argument `index` of a call whose entry RSP was `entry_rsp`.
///
/// Both the register and the stack path can fail on input the guest chose — a
/// register class mismatch, or a stack slot on a page the dump never captured —
/// so this is fallible all the way down and uses
/// [`Engine::try_reg_read`](remu64::Engine::try_reg_read) rather than the
/// panicking accessor.
pub fn integer_argument(
    engine: &mut GuestEngine,
    abi: CallAbi,
    entry_rsp: u64,
    index: usize,
) -> Result<u64> {
    match abi.integer_registers().get(index) {
        Some(&register) => engine.try_reg_read(register),
        None => {
            let offset = CallingConvention::FIRST_STACK_ARG_OFFSET
                + 8 * (index - CallingConvention::INTEGER_REGISTERS.len()) as u64;
            engine.memory.read_u64(entry_rsp + offset)
        }
    }
}

/// Read floating-point argument `index`, which travels in XMM0-XMM3 by
/// position under both conventions (a system service never takes one, but the
/// accessor is here so an emulated import can).
pub fn float_argument(engine: &mut GuestEngine, entry_rsp: u64, index: usize) -> Result<f64> {
    match CallingConvention::SSE_REGISTERS.get(index) {
        Some(&register) => Ok(f64::from_bits(engine.try_xmm_read(register)? as u64)),
        None => Ok(f64::from_bits(integer_argument(
            engine,
            CallAbi::Fastcall,
            entry_rsp,
            index,
        )?)),
    }
}

/// Services a `SYSCALL` executed by the guest.
///
/// The implementor is handed the syscall number that was in RAX and the engine
/// it happened on; the arguments are read out of [`SYSCALL_REGISTERS`] and the
/// stack with [`integer_argument`]. The returned value is written to RAX
/// zero-extended, and is expected to be [`NtStatus`]-shaped.
///
/// Returning `Err` ends the run with that error, which is the correct answer for
/// a number nothing knows how to service: see the module docs for why silence
/// is not an option here.
pub trait SyscallDispatcher {
    fn dispatch_syscall(&mut self, engine: &mut GuestEngine, number: u64) -> Result<u64>;
}
