//! Thread-local storage, kept where Windows keeps it.
//!
//! The values themselves live in **guest memory**, in the TEB's `TlsSlots`
//! array — at `TEB+0x1480` on x64 and `TEB+0xE10` on x86 — not in a host-side
//! table. That matters: a great deal of real code never calls `TlsGetValue` at
//! all and instead inlines `mov rax, gs:[0x1480 + 8*index]` (or, in a 32-bit
//! process, `mov eax, fs:[0xE10 + 4*index]`), which the CPU emulates directly.
//! If the values lived on the host those two paths would disagree, and the
//! inlined one — the one you find in optimised and obfuscated code — would read
//! zeroes.
//!
//! **Both the base and the stride come from a [`TebLayout`]**, because both
//! move with the architecture and getting either wrong is silent. A 64-bit read
//! of a 32-bit slot returns slot `i` with slot `i+1` in its high half; a
//! 64-bit *stride* over a 32-bit array reads every other slot and walks off the
//! end of the array at index 32.
//!
//! Only the index bookkeeping for `TlsAlloc`/`TlsFree` is host-side, because
//! that is bookkeeping the kernel does in the PEB's `TlsBitmap` and there is
//! nothing useful for the guest to read there.

use remu64::{EmulatorError, Result};

use super::teb::TebLayout;
use crate::syscall::GuestEngine;

/// `TLS_MINIMUM_AVAILABLE`: the number of slots in `TEB.TlsSlots` itself,
/// before the expansion array at `TEB.TlsExpansionSlots` is involved.
pub const TLS_MINIMUM_AVAILABLE: u32 = 64;

/// `TLS_OUT_OF_INDEXES`, the failure return of `TlsAlloc`.
pub const TLS_OUT_OF_INDEXES: u64 = 0xFFFF_FFFF;

/// Which of the TEB's 64 slots have been handed out by `TlsAlloc`.
///
/// This tracks *allocation*, not contents. A slot's value is read and written
/// straight out of guest memory by [`slot_address`] — see the module docs.
#[derive(Debug, Default, Clone)]
pub struct TlsSlots {
    /// Bit `i` set means index `i` is allocated.
    allocated: u64,
}

impl TlsSlots {
    /// An empty table with all 64 indices free.
    ///
    /// 64 rather than Windows' 1088 because only the TEB's inline
    /// `TlsSlots[64]` array is modelled; the expansion slots a real
    /// `TlsAlloc` falls back to are a separate allocation this layer does not
    /// make.
    pub fn new() -> Self {
        Self::default()
    }

    /// Claim the lowest free index, or `None` when all 64 are taken.
    ///
    /// The expansion array is deliberately not implemented: see
    /// [`slot_address`].
    pub fn alloc(&mut self) -> Option<u32> {
        let index = self.allocated.trailing_ones();
        if index >= TLS_MINIMUM_AVAILABLE {
            return None;
        }
        self.allocated |= 1 << index;
        Some(index)
    }

    /// Release an index. `false` for an index that was never allocated, which
    /// is what `TlsFree` reports as failure.
    pub fn free(&mut self, index: u32) -> bool {
        if index >= TLS_MINIMUM_AVAILABLE || self.allocated & (1 << index) == 0 {
            return false;
        }
        self.allocated &= !(1 << index);
        true
    }

    /// Whether `TlsAlloc` has handed `index` out.
    pub fn is_allocated(&self, index: u32) -> bool {
        index < TLS_MINIMUM_AVAILABLE && self.allocated & (1 << index) != 0
    }
}

/// Address of slot `index` inside `teb`, at the stride `layout`'s architecture
/// uses.
///
/// Indices at or above [`TLS_MINIMUM_AVAILABLE`] live in the array pointed to
/// by `TEB.TlsExpansionSlots`, which the kernel allocates lazily and which a
/// dump may or may not have captured. Rather than guess — or, worse, invent a
/// pointer — those fail loudly naming the index.
pub fn slot_address(layout: &TebLayout, teb: u64, index: u32) -> Result<u64> {
    if index >= TLS_MINIMUM_AVAILABLE {
        return Err(EmulatorError::HookError(format!(
            "TLS index {} is in the expansion array (TEB.TlsExpansionSlots), which this \
             environment does not emulate; only indices 0..{} are backed",
            index, TLS_MINIMUM_AVAILABLE
        )));
    }
    Ok(layout.tls_slot(teb, index))
}

/// Read a slot straight out of the TEB, at the guest's pointer width.
///
/// A slot that was never written reads as whatever the TEB page holds, which
/// for a freshly zeroed TEB is `0` — the value Windows guarantees for an
/// untouched slot. If the TEB page is not mapped this fails rather than
/// substituting a zero, because "the dump did not capture the TEB" and "the
/// slot is empty" are different findings.
///
/// A 32-bit slot is returned zero-extended, which is what the guest's own
/// `mov eax, fs:[..]` leaves in RAX.
pub fn get(engine: &GuestEngine, layout: &TebLayout, teb: u64, index: u32) -> Result<u64> {
    super::teb::read_pointer(engine, layout, slot_address(layout, teb, index)?)
}

/// Write a slot straight into the TEB, at the guest's pointer width.
///
/// A 32-bit slot takes the low half of `value`, exactly as the guest's own
/// `mov fs:[..], eax` would: `TlsSetValue`'s parameter is an `LPVOID`, and a
/// pointer that does not fit in one has already gone wrong somewhere else.
pub fn set(
    engine: &mut GuestEngine,
    layout: &TebLayout,
    teb: u64,
    index: u32,
    value: u64,
) -> Result<()> {
    let address = slot_address(layout, teb, index)?;
    super::teb::write_pointer(engine, layout, address, value)
}
