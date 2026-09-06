//! `GetLastError` / `SetLastError`, backed by the TEB field they really use.
//!
//! `TEB.LastErrorValue` is a `ULONG`, at offset `0x68` on x64 (after the 56-byte
//! `NT_TIB`, `EnvironmentPointer`, `ClientId`, `ActiveRpcHandle`,
//! `ThreadLocalStoragePointer` and `ProcessEnvironmentBlock`) and at `0x34` on
//! x86, where every one of those fields is half as wide. Keeping the value
//! there rather than in a host-side field is the same argument as for TLS: a
//! good deal of real code reads `gs:[0x68]` — or, in a 32-bit process,
//! `fs:[0x34]` — inline instead of calling `GetLastError`, and the two must not
//! disagree.
//!
//! **Which offset is used is not a default.** The caller passes a
//! [`TebLayout`], because a 32-bit TEB has a live `ULONG` at `+0x68` as well:
//! reading it returns a number, the guest branches on it, and nothing reports a
//! problem. That is the failure Stage 6.3 exists to remove.

use remu64::Result;
use remu64::memory::MemoryTrait;

use super::teb::TebLayout;
use crate::syscall::GuestEngine;

/// Read `TEB.LastErrorValue`.
pub fn get(engine: &GuestEngine, layout: &TebLayout, teb: u64) -> Result<u32> {
    engine.memory.read_u32(layout.last_error(teb))
}

/// Write `TEB.LastErrorValue`. The field is 32 bits wide at both widths, so the
/// high half of a 64-bit argument register is dropped exactly as
/// `SetLastError`'s `DWORD` parameter drops it.
pub fn set(engine: &mut GuestEngine, layout: &TebLayout, teb: u64, value: u32) -> Result<()> {
    engine.memory.write_u32(layout.last_error(teb), value)
}
