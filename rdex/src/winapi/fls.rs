//! Fibre-local storage: TLS with a destructor, in an emulator with one fibre.
//!
//! `FlsSetValue` and `FlsGetValue` rank 7th and 9th by *depth* over the 43,371
//! entry points `remu64-coverage --imports` walks — 4,444 and 3,638 of them
//! reach one within three calls — because the UCRT keeps its per-thread state
//! there and every function that touches `errno`, a locale, or a stream leads
//! to it. Twenty-seven and nineteen binaries in the sample import them.
//!
//! # Where the values live, and why it is not the TEB
//!
//! [`tls`](super::tls) keeps its values in guest memory on purpose: real code
//! inlines `mov rax, gs:[0x1480 + 8*i]` and the two paths must not disagree.
//! FLS is the opposite case and gets the opposite answer. Its values live in
//! an array `ntdll` allocates and hangs off `TEB.FlsData`, whose layout is
//! undocumented and has changed between Windows versions (the Windows 10
//! rewrite moved it from a `PVOID*` to a chunked structure with its own
//! bitmap). Nothing inlines a read through it, because nothing can. So the
//! values live host-side here, and the honest reason is that reproducing a
//! layout nobody documents would be a guess dressed as fidelity — and a guest
//! that walked our invented array would get a confidently wrong answer, which
//! is the failure this layer exists to remove.
//!
//! # What the host says, measured rather than looked up
//!
//! Every rule below came from calling the real `Fls*` on a Windows host, and
//! two of them are not in the documentation:
//!
//! * **Index 0 is invalid.** `FlsGetValue(0)` returns `NULL` and sets
//!   `ERROR_INVALID_PARAMETER`; so do `FlsSetValue(0, …)` and `FlsFree(0)`.
//!   `FlsAlloc` never hands it out.
//! * **The accepted range is 1 to 4,079**, found by bisection rather than
//!   assumed — and it is not the `FLS_MAXIMUM_AVAILABLE` of 128 the SDK header
//!   declares. That first reading of the probe output said there was no upper
//!   bound at all, because it stopped at index 305; the oracle case written
//!   from it failed on the first run against the real thing, which is the
//!   whole reason the expectations in this tree come from the host at run time
//!   rather than from a note taken once.
//! * **Every index in that range is accepted by `FlsGetValue`/`FlsSetValue`,
//!   whether or not `FlsAlloc` handed it out** — including one that was just
//!   freed. Only `FlsFree` consults the allocation bitmap, and it is the one
//!   call that answers `FALSE` with `ERROR_INVALID_PARAMETER` for an index
//!   nobody allocated.
//! * **`FlsAlloc` exhausts** after 4,079 indices with `FLS_OUT_OF_INDEXES` and
//!   `ERROR_NOT_ENOUGH_MEMORY` — not `ERROR_INVALID_PARAMETER`, which is what
//!   the range check reports.
//! * **`FlsGetValue` sets the last error to zero on success.** It is one of
//!   the few Win32 functions that writes `ERROR_SUCCESS` on the success path,
//!   and a guest that reads the last error after it sees `0`, not whatever it
//!   had set. `FlsSetValue` and a successful `FlsFree` leave it alone.
//!
//! # The callback
//!
//! `FlsAlloc` takes a destructor that Windows runs at fibre and thread exit
//! **and inside `FlsFree`**, for every fibre whose slot holds a non-`NULL`
//! value. This environment cannot run it: a handler services a trampoline in
//! the middle of the guest's own call, and re-entering the engine to call back
//! into guest code from there is not something this layer does. So `FlsFree`
//! on a slot that has both a callback and a live value **fails the run naming
//! the callback**, rather than quietly skipping a destructor the guest
//! registered and believes ran. Nothing else about a callback slot is
//! special — allocating, reading and writing it all work.

use std::collections::{HashMap, HashSet};

/// `FLS_OUT_OF_INDEXES`, the failure return of `FlsAlloc`.
pub const FLS_OUT_OF_INDEXES: u64 = 0xFFFF_FFFF;

/// The one index below the range that the host rejects outright.
pub const FLS_RESERVED_INDEX: u32 = 0;

/// The first index above the range. Bisected on a live host: 4,079 is
/// accepted and 4,080 is `ERROR_INVALID_PARAMETER`.
///
/// The SDK's `FLS_MAXIMUM_AVAILABLE` is 128 and is not this number. The
/// oracle re-bisects the host on every run rather than trusting either.
pub const FLS_MAXIMUM_AVAILABLE: u32 = 4080;

/// Fibre-local storage for the single fibre this environment has.
///
/// `values` is separate from `callbacks` because the host keeps them separate:
/// a freed index still reads and writes, but its callback is gone.
#[derive(Debug, Default, Clone)]
pub struct FlsSlots {
    values: HashMap<u32, u64>,
    callbacks: HashMap<u32, u64>,
    /// Indices below `next` that `FlsFree` has taken back. Freeing one twice
    /// is the `FALSE` + `ERROR_INVALID_PARAMETER` the host gives, and without
    /// this set the second free would look like the first.
    freed: HashSet<u32>,
    /// The next index `FlsAlloc` will consider. Which index a slot allocator
    /// picks is policy, not contract — the host's first `FlsAlloc` in a CRT
    /// process returns 5 because the CRT took 1-4 — so this counts up from 1
    /// and the oracle does not pin it, exactly as it does not pin `TlsAlloc`'s
    /// choice.
    next: u32,
}

impl FlsSlots {
    /// An empty slot table whose first [`alloc`](Self::alloc) hands out
    /// [`FLS_RESERVED_INDEX`] + 1 — index 0 is reserved by Windows and never
    /// allocated.
    pub fn new() -> Self {
        Self {
            values: HashMap::new(),
            callbacks: HashMap::new(),
            freed: HashSet::new(),
            next: FLS_RESERVED_INDEX + 1,
        }
    }

    /// Whether `index` is one `FlsGetValue`/`FlsSetValue` will accept.
    pub fn is_valid_index(index: u32) -> bool {
        index > FLS_RESERVED_INDEX && index < FLS_MAXIMUM_AVAILABLE
    }

    /// Claim an index and remember its destructor, or `None` when the range is
    /// exhausted — which the host reports as `FLS_OUT_OF_INDEXES` with
    /// `ERROR_NOT_ENOUGH_MEMORY`, a different code from the one an
    /// out-of-range *index* gets.
    pub fn alloc(&mut self, callback: u64) -> Option<u32> {
        let index = self.next;
        if !Self::is_valid_index(index) {
            return None;
        }
        self.next += 1;
        if callback != 0 {
            self.callbacks.insert(index, callback);
        }
        self.values.insert(index, 0);
        Some(index)
    }

    /// Whether `FlsAlloc` handed `index` out and `FlsFree` has not taken it
    /// back. This is the only question `FlsFree` asks that the value accessors
    /// do not.
    pub fn is_allocated(&self, index: u32) -> bool {
        Self::is_valid_index(index) && index < self.next && !self.freed.contains(&index)
    }

    /// The destructor registered for `index`, if any.
    pub fn callback(&self, index: u32) -> Option<u64> {
        self.callbacks.get(&index).copied()
    }

    /// Release an index. `false` when it was never allocated or is already
    /// free, which is the `FALSE` + `ERROR_INVALID_PARAMETER` the host gives.
    pub fn free(&mut self, index: u32) -> bool {
        if !self.is_allocated(index) {
            return false;
        }
        self.freed.insert(index);
        self.callbacks.remove(&index);
        self.values.insert(index, 0);
        true
    }

    /// A slot's value. An index that was never written reads as `0`, which is
    /// what the host guarantees for a fresh slot.
    pub fn get(&self, index: u32) -> u64 {
        self.values.get(&index).copied().unwrap_or(0)
    }

    /// Write a slot. Accepts any index but zero, exactly as the host does.
    pub fn set(&mut self, index: u32, value: u64) {
        self.values.insert(index, value);
    }
}

// ---------------------------------------------------------------------------
// The handlers.
// ---------------------------------------------------------------------------

use remu64::Result;

use super::ApiCall;

/// `ERROR_INVALID_PARAMETER`, which is what all three accessors report for an
/// index outside the range and what `FlsFree` reports for an index nobody
/// allocated.
pub const ERROR_INVALID_PARAMETER: u32 = 87;

/// `ERROR_NOT_ENOUGH_MEMORY`, which is what an exhausted `FlsAlloc` reports —
/// measured, and deliberately not the same code as an out-of-range index.
pub const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;

/// `DWORD FlsAlloc(PFLS_CALLBACK_FUNCTION lpCallback)`.
pub fn alloc(call: &mut ApiCall<'_>) -> Result<u64> {
    let callback = call.arg(0)?;
    match call.state_mut().fls.alloc(callback) {
        Some(index) => Ok(u64::from(index)),
        None => {
            call.set_last_error(ERROR_NOT_ENOUGH_MEMORY)?;
            Ok(FLS_OUT_OF_INDEXES)
        }
    }
}

/// `PVOID FlsGetValue(DWORD dwFlsIndex)`.
///
/// Sets the last error to **zero** on success. That is not tidiness: it is
/// what the host does, measured, and it is one of the few Win32 functions that
/// writes `ERROR_SUCCESS` on a path that succeeded. A guest that reads the last
/// error afterwards sees `0`, and a shim that left the previous value there
/// would hand it a stale failure.
pub fn get_value(call: &mut ApiCall<'_>) -> Result<u64> {
    let index = call.arg_u32(0)?;
    if !FlsSlots::is_valid_index(index) {
        call.set_last_error(ERROR_INVALID_PARAMETER)?;
        return Ok(0);
    }
    let value = call.state().fls.get(index);
    call.set_last_error(0)?;
    Ok(value)
}

/// `PVOID FlsGetValue2(DWORD dwFlsIndex)`: the value, and the last error stays.
pub fn get_value2(call: &mut ApiCall<'_>) -> Result<u64> {
    let index = call.arg_u32(0)?;
    Ok(if FlsSlots::is_valid_index(index) {
        call.state().fls.get(index)
    } else {
        0
    })
}

/// `BOOL FlsSetValue(DWORD dwFlsIndex, PVOID lpFlsData)`.
///
/// Leaves the last error alone on success — also measured, and deliberately
/// unlike its sibling above.
pub fn set_value(call: &mut ApiCall<'_>) -> Result<u64> {
    let index = call.arg_u32(0)?;
    let value = call.arg(1)?;
    if !FlsSlots::is_valid_index(index) {
        call.set_last_error(ERROR_INVALID_PARAMETER)?;
        return Ok(0);
    }
    call.state_mut().fls.set(index, value);
    Ok(1)
}

/// `BOOL FlsFree(DWORD dwFlsIndex)`.
pub fn free(call: &mut ApiCall<'_>) -> Result<u64> {
    let index = call.arg_u32(0)?;
    if !call.state().fls.is_allocated(index) {
        call.set_last_error(ERROR_INVALID_PARAMETER)?;
        return Ok(0);
    }
    if let Some(callback) = call.state().fls.callback(index) {
        let value = call.state().fls.get(index);
        if value != 0 {
            return Err(call.fail(format!(
                "FLS index {} has the destructor {:#x} registered and holds {:#x}. Windows calls \
                 that destructor from inside FlsFree, and this environment cannot call back into \
                 guest code from an API handler — so completing the free would silently skip a \
                 function the guest registered and believes ran",
                index, callback, value
            )));
        }
    }
    Ok(call.state_mut().fls.free(index) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_accepted_range_is_the_one_bisected_on_the_host() {
        assert!(!FlsSlots::is_valid_index(0));
        for index in [1u32, 2, 127, 128, 129, 305, 4078, FLS_MAXIMUM_AVAILABLE - 1] {
            assert!(FlsSlots::is_valid_index(index), "index {index}");
        }
        for index in [FLS_MAXIMUM_AVAILABLE, 4081, 60_000, u32::MAX] {
            assert!(!FlsSlots::is_valid_index(index), "index {index}");
        }
    }

    #[test]
    fn alloc_runs_out_at_the_ceiling_rather_than_wrapping() {
        let mut slots = FlsSlots::new();
        let mut handed_out = 0u32;
        while slots.alloc(0).is_some() {
            handed_out += 1;
            assert!(handed_out < FLS_MAXIMUM_AVAILABLE, "alloc never ran out");
        }
        assert_eq!(
            handed_out,
            FLS_MAXIMUM_AVAILABLE - 1,
            "indices 1..{} inclusive, which is what the host hands out",
            FLS_MAXIMUM_AVAILABLE - 1
        );
        assert!(slots.alloc(0).is_none(), "and it stays exhausted");
    }

    #[test]
    fn a_freed_index_still_reads_and_writes_but_cannot_be_freed_again() {
        let mut slots = FlsSlots::new();
        let index = slots.alloc(0).unwrap();
        slots.set(index, 0x1234);
        assert!(slots.free(index));
        // The host's answer: get/set keep working, free does not.
        assert_eq!(slots.get(index), 0);
        slots.set(index, 0x5678);
        assert_eq!(slots.get(index), 0x5678);
        assert!(!slots.free(index));
    }

    #[test]
    fn an_index_nobody_allocated_is_readable_and_not_freeable() {
        let mut slots = FlsSlots::new();
        assert_eq!(slots.get(305), 0);
        slots.set(305, 7);
        assert_eq!(slots.get(305), 7);
        assert!(!slots.is_allocated(305));
        assert!(!slots.free(305));
    }

    #[test]
    fn alloc_never_hands_out_the_reserved_index() {
        let mut slots = FlsSlots::new();
        for _ in 0..64 {
            assert_ne!(slots.alloc(0).unwrap(), FLS_RESERVED_INDEX);
        }
    }

    #[test]
    fn a_callback_is_remembered_until_the_slot_is_freed() {
        let mut slots = FlsSlots::new();
        let plain = slots.alloc(0).unwrap();
        let hooked = slots.alloc(0x1_4000_1000).unwrap();
        assert_eq!(slots.callback(plain), None);
        assert_eq!(slots.callback(hooked), Some(0x1_4000_1000));
        slots.free(hooked);
        assert_eq!(slots.callback(hooked), None);
    }
}
