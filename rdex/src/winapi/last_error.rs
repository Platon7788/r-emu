//! `GetLastError` / `SetLastError`, backed by the TEB field they really use.
//!
//! `TEB.LastErrorValue` is a `ULONG` at offset `0x68` on x64 (after the 56-byte
//! `NT_TIB`, `EnvironmentPointer`, `ClientId`, `ActiveRpcHandle`,
//! `ThreadLocalStoragePointer` and `ProcessEnvironmentBlock`). Keeping the value
//! there rather than in a host-side field is the same argument as for TLS: a
//! good deal of real code reads `gs:[0x68]` inline instead of calling
//! `GetLastError`, and the two must not disagree.

use remu64::Result;
use remu64::memory::MemoryTrait;

use crate::syscall::GuestEngine;

/// Offset of `TEB.LastErrorValue` on x64.
pub const TEB_LAST_ERROR_OFFSET: u64 = 0x68;

/// Read `TEB.LastErrorValue`.
pub fn get(engine: &GuestEngine, teb: u64) -> Result<u32> {
    engine.memory.read_u32(teb + TEB_LAST_ERROR_OFFSET)
}

/// Write `TEB.LastErrorValue`. The field is 32 bits wide, so the high half of a
/// 64-bit argument register is dropped exactly as `SetLastError`'s `DWORD`
/// parameter drops it.
pub fn set(engine: &mut GuestEngine, teb: u64, value: u32) -> Result<()> {
    engine.memory.write_u32(teb + TEB_LAST_ERROR_OFFSET, value)
}
