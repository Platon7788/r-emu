//! An opt-in policy for pages the dump never captured.
//!
//! A minidump holds only the pages the writer chose to capture. Reading
//! anything else is an [`EmulatorError::UnmappedMemory`] and the run ends —
//! which is right by default, because the alternative is to invent data. But
//! for pages that were simply never dirtied, zeroes are usually what the real
//! process would have seen, and refusing to continue costs more than it buys.
//!
//! [`ZeroPageFiller`] is that trade, made explicitly:
//!
//! - **Off by default.** [`ZeroPageFiller::new`] is disabled; you have to say
//!   [`enabled`](ZeroPageFiller::enabled) to turn it on.
//! - **Visible when on.** Every page it invents is recorded and readable back
//!   through [`synthesized_pages`](ZeroPageFiller::synthesized_pages). This is
//!   a documented lie about the process image, and an analysis whose result
//!   rests on invented zeroes has to be able to find that out.
//!
//! [`EmulatorError::UnmappedMemory`]: remu64::EmulatorError::UnmappedMemory

use remu64::memory::MemoryTrait;
use remu64::{AccessKind, Engine, HookManager, Permission, Result};

/// Fills never-captured pages with zeroes, on request, and keeps a record of
/// every page it invented.
///
/// Use it directly as a [`HookManager`] when nothing else needs to hook the
/// run, or delegate to [`fill_page`](Self::fill_page) from another
/// `HookManager`'s `on_mem_fault` when you already have one — see
/// [the module docs](self) and the note on composition below.
///
/// # Why a fault responder and not a `MinidumpMemory` behaviour
///
/// The fill is implemented as an `on_mem_fault` hook rather than inside
/// [`MinidumpMemory`](crate::MinidumpMemory) for three reasons:
///
/// 1. `MinidumpMemory` borrows its bytes straight out of the mmap'd dump
///    (`MemoryRegionRef<'a>` over `&'a [u8]`). It owns no storage, so it has
///    nowhere to put a synthesized page — `map` on it is an error by
///    construction, and rightly so.
/// 2. The engine already runs over a
///    [`CowMemory`](remu64::CowMemory) overlay on top of the dump. That overlay
///    is exactly the place for pages that are not in the dump, and it is
///    already discarded by a reset, so a synthesized page does not leak into
///    the next call.
/// 3. Keeping it in a hook keeps the policy at the edge, where a caller opts
///    in, instead of baking "invent data" into the memory type that every
///    consumer of a dump goes through.
///
/// # Composition
///
/// `HookManager` is one trait implemented once per type, so a consumer that
/// already has its own `HookManager` cannot also install this one. Such a
/// consumer should hold a `ZeroPageFiller` and call
/// [`fill_page`](Self::fill_page) from its own `on_mem_fault`, forwarding the
/// return value.
pub struct ZeroPageFiller {
    enabled: bool,
    synthesized: Vec<(u64, usize)>,
}

impl Default for ZeroPageFiller {
    fn default() -> Self {
        Self::new()
    }
}

impl ZeroPageFiller {
    /// A filler that is **disabled**. Nothing is synthesized until
    /// [`enabled(true)`](Self::enabled) is called.
    pub fn new() -> Self {
        Self {
            enabled: false,
            synthesized: Vec::new(),
        }
    }

    /// Turn the policy on or off. Returns `self` so it can be chained onto
    /// [`new`](Self::new).
    pub fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Turn the policy on or off in place.
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    /// Whether the policy is currently on.
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Every page this filler invented, as `(page_base, size)`, in the order
    /// they were synthesized.
    ///
    /// These addresses were **not** in the dump. Any emulation result that
    /// depends on reading them depends on data that never existed in the
    /// process, and should be reported as such.
    pub fn synthesized_pages(&self) -> &[(u64, usize)] {
        &self.synthesized
    }

    /// Forget the record of synthesized pages. Call this alongside a
    /// `CowMemory` reset, which discards the pages themselves.
    pub fn clear(&mut self) {
        self.synthesized.clear();
    }

    /// Map a zeroed page covering `address` into `engine`'s memory, and record
    /// it.
    ///
    /// Returns `Ok(true)` if a page was mapped (the caller's `on_mem_fault`
    /// should return this so the engine retries the access), `Ok(false)` if the
    /// policy is off or the page could not be mapped.
    ///
    /// `address` comes from a guest access, so it is page-aligned here before
    /// it reaches [`MemoryTrait::map`] — that function asserts alignment and
    /// would otherwise panic on a guest-chosen address.
    ///
    /// A failed `map` is reported as "not handled" rather than propagated: the
    /// usual reason is that the range overlaps something already mapped, in
    /// which case the original fault is the more informative error. Per the
    /// [`on_mem_fault`](HookManager::on_mem_fault) contract the engine retries
    /// at most once, so returning `true` without having mapped anything would
    /// end the run with a confusing second fault instead of the first.
    pub fn fill_page<M: MemoryTrait<PS>, const PS: u64>(
        &mut self,
        engine: &mut Engine<M, PS>,
        address: u64,
    ) -> Result<bool> {
        if !self.enabled {
            return Ok(false);
        }

        let page_base = address & !(PS - 1);
        let size = PS as usize;

        // A dump page that was never captured stands in for ordinary committed
        // memory, so it is readable and writable but never executable: nothing
        // justifies inventing code.
        match engine
            .memory
            .map(page_base, size, Permission::READ | Permission::WRITE)
        {
            Ok(()) => {
                self.synthesized.push((page_base, size));
                Ok(true)
            }
            Err(_) => Ok(false),
        }
    }
}

impl<M: MemoryTrait<PS>, const PS: u64> HookManager<M, PS> for ZeroPageFiller {
    /// Service a miss by mapping a zeroed page.
    ///
    /// All three access kinds are served the same way — the page is mapped
    /// `READ | WRITE`. A *fetch* miss is deliberately included but the page is
    /// still not made executable: paging in a zero page and calling it code
    /// would turn "the dump did not capture this function" into a run of
    /// `add [rax], al`, which is worse than the fault. The retry therefore
    /// fails on the executability check, and the caller learns the code was
    /// missing rather than silently executing zeroes.
    fn on_mem_fault(
        &mut self,
        engine: &mut Engine<M, PS>,
        _kind: AccessKind,
        address: u64,
        _size: usize,
    ) -> Result<bool> {
        self.fill_page(engine, address)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use remu64::{EngineMode, OwnedMemory};

    fn engine() -> Engine<OwnedMemory> {
        Engine::new_memory(EngineMode::Mode64, OwnedMemory::new())
    }

    #[test]
    fn a_new_filler_is_off() {
        let filler = ZeroPageFiller::new();
        assert!(!filler.is_enabled());
        assert!(filler.synthesized_pages().is_empty());
    }

    #[test]
    fn a_disabled_filler_declines_the_fault_and_records_nothing() {
        let mut engine = engine();
        let mut filler = ZeroPageFiller::new();

        let handled =
            HookManager::on_mem_fault(&mut filler, &mut engine, AccessKind::Read, 0x1_4000, 8)
                .unwrap();

        assert!(!handled);
        assert!(filler.synthesized_pages().is_empty());
        // Nothing was mapped, so the read still fails.
        let mut buf = [0u8; 8];
        assert!(engine.memory.read(0x1_4000, &mut buf).is_err());
    }

    #[test]
    fn an_enabled_filler_maps_zeroes_and_records_the_page() {
        let mut engine = engine();
        let mut filler = ZeroPageFiller::new().enabled(true);

        // A mid-page address: the fill must align it down before mapping.
        let handled =
            HookManager::on_mem_fault(&mut filler, &mut engine, AccessKind::Read, 0x1_4abc, 8)
                .unwrap();

        assert!(handled);
        assert_eq!(filler.synthesized_pages(), &[(0x1_4000, 0x1000)]);

        let mut buf = [0xffu8; 8];
        engine.memory.read(0x1_4abc, &mut buf).unwrap();
        assert_eq!(buf, [0u8; 8], "a synthesized page must read as zeroes");
    }

    #[test]
    fn a_synthesized_page_is_writable_but_not_executable() {
        let mut engine = engine();
        let mut filler = ZeroPageFiller::new().enabled(true);
        filler.fill_page(&mut engine, 0x2_0000).unwrap();

        engine.memory.write(0x2_0000, &[1, 2, 3, 4]).unwrap();
        let perms = engine.memory.permissions(0x2_0000).unwrap();
        assert!(perms.contains(Permission::READ));
        assert!(perms.contains(Permission::WRITE));
        assert!(
            !perms.contains(Permission::EXEC),
            "invented pages must never be executable"
        );
    }

    #[test]
    fn an_overlapping_fill_declines_rather_than_erroring() {
        let mut engine = engine();
        engine
            .memory
            .map(0x3_0000, 0x1000, Permission::READ)
            .unwrap();

        let mut filler = ZeroPageFiller::new().enabled(true);
        let handled = filler.fill_page(&mut engine, 0x3_0800).unwrap();

        assert!(!handled, "the page is already mapped; do not claim a fix");
        assert!(filler.synthesized_pages().is_empty());
    }

    #[test]
    fn clear_forgets_the_record() {
        let mut engine = engine();
        let mut filler = ZeroPageFiller::new().enabled(true);
        filler.fill_page(&mut engine, 0x4_0000).unwrap();
        assert_eq!(filler.synthesized_pages().len(), 1);

        filler.clear();
        assert!(filler.synthesized_pages().is_empty());
    }
}
