//! The bytes of the instruction being dispatched, as the engine fetched them
//! (task C5, `openspec/changes/engine-speed-tiers`).
//!
//! A hook that wants the bytes of the instruction it is called for used to read
//! them back from memory. rdex's probe did that on every step, and on a
//! copy-on-write memory over a shared backing that re-read was about 45 ns of a
//! 190 ns step (measured 2026-12-09, `rdex/benches/emulate_step.recorded`).
//! The engine already holds those bytes: it fetched them, through `on_fetch`
//! and the fault hooks, to decode the instruction. This keeps a copy for the
//! hooks to ask for, keyed by address.
//!
//! What the answer is, and when there is one:
//! - The bytes are the ones the decoder read, so they are the bytes that run.
//!   Where a read of memory and the fetch can differ (an `on_fetch` hook that
//!   supplies bytes, a 16- or 32-bit IP that wraps inside the instruction) the
//!   fetch is the one that executed.
//! - Set just before `on_code`, and cleared when the next step begins, so a
//!   hook in that window (`on_code`, the memory and fault hooks of the
//!   instruction's execution) can ask. Bytes the instruction then overwrites
//!   are still answered as they were fetched.
//! - Cleared when a nested run begins and when it ends: the outer hook that
//!   asks after a nested run gets `None` rather than another run's bytes.
//! - Not guest state. A clone of the engine starts with none, as its decode
//!   cache starts empty, and restoring the CPU does not touch it.

use super::MAX_INSTRUCTION_LEN;

#[derive(Default)]
pub(super) struct Dispatched {
    ip: Option<u64>,
    len: u8,
    bytes: [u8; MAX_INSTRUCTION_LEN],
}

impl Clone for Dispatched {
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl Dispatched {
    /// `head` is the front of the decode buffer and `len` the instruction's
    /// length, at most `MAX_INSTRUCTION_LEN`. The whole head is copied, a
    /// fixed-size move, rather than `len` bytes: a copy of a variable length is
    /// a call to `memcpy`, and on the plain engine's step that was 1.6 ns of
    /// 27 (`cargo xtask bench`, 2026-12-09). Bytes past `len` are never answered.
    #[inline(always)]
    pub(super) fn set(&mut self, ip: u64, head: &[u8; MAX_INSTRUCTION_LEN], len: usize) {
        self.bytes = *head;
        self.len = len.min(MAX_INSTRUCTION_LEN) as u8;
        self.ip = Some(ip);
    }

    #[inline(always)]
    pub(super) fn clear(&mut self) {
        self.ip = None;
    }

    pub(super) fn get(&self, ip: u64) -> Option<&[u8]> {
        (self.ip == Some(ip)).then(|| &self.bytes[..usize::from(self.len)])
    }
}

impl<M: crate::memory::MemoryTrait<PS>, const PS: u64> super::Engine<M, PS> {
    /// The bytes of the instruction at `address`, exactly as this engine
    /// fetched and decoded them, while that instruction is being dispatched.
    ///
    /// `Some` from just before [`HookManager::on_code`] for `address` until the
    /// next step begins, so `on_code` and the memory and fault hooks of the
    /// instruction's execution can ask. `None` at any other time, for any other
    /// address, and after a nested run (a hook that runs the engine again):
    /// read memory then, as before. The length is the instruction's, at most
    /// 15. These are the bytes that executed: where an `on_fetch` hook supplied
    /// them, or a 16- or 32-bit IP wrapped inside the instruction, a read of
    /// memory at `address` would answer differently, and this does not. Bytes
    /// the instruction itself then overwrites are answered as fetched.
    ///
    /// [`HookManager::on_code`]: crate::hooks::HookManager::on_code
    pub fn instruction_bytes(&self, address: u64) -> Option<&[u8]> {
        self.dispatched.get(address)
    }
}
