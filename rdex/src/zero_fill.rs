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
//! - **Never over real bytes.** A synthesized page must not shadow bytes the
//!   dump actually captured. That check cannot be left to the memory backing —
//!   see [`captured_ranges`](ZeroPageFiller::captured_ranges) — so a caller
//!   working over a dump has to hand the filler the captured ranges.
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
    /// Pages refused because they overlap a captured range — see
    /// [`declined_pages`](ZeroPageFiller::declined_pages).
    declined: Vec<u64>,
    /// Byte ranges `[start, end)` the dump really captured, sorted and
    /// coalesced. A page overlapping any of these is never synthesized.
    captured: Vec<(u64, u64)>,
}

/// Sort `ranges` by start and merge everything that touches or overlaps, so an
/// intersection query is one binary search.
///
/// Empty ranges are dropped: they cannot be intersected and would break the
/// `end <= start` invariant the search relies on.
fn coalesce(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    ranges.retain(|&(start, end)| start < end);
    ranges.sort_unstable();

    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        match merged.last_mut() {
            // Sorted by start, so `start >= last.0`; overlapping or adjacent
            // when it has not yet passed the running end.
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    merged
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
            declined: Vec::new(),
            captured: Vec::new(),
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

    /// Tell the filler which byte ranges `[start, end)` the dump really
    /// captured, so it never invents a page on top of them. Returns `self` so
    /// it can be chained onto [`new`](Self::new).
    ///
    /// Pass [`MinidumpMemory::memory_ranges`](crate::MinidumpMemory::memory_ranges)
    /// straight in.
    ///
    /// # Why this cannot be left to the memory backing
    ///
    /// [`CowMemory::map`](remu64::CowMemory) does check for an overlap with its
    /// read-only base, but it does so by reading **one byte at each page base**
    /// and never samples inside the page. Two real cases slip through it:
    ///
    /// 1. A dump short of `MiniDumpWithFullMemory` — say
    ///    `MiniDumpWithIndirectlyReferencedMemory`, which captures arbitrary
    ///    windows around register values — holds ranges that are not
    ///    page-aligned. A region at `0x2_0800` of length `0x200` is invisible to
    ///    a probe at `0x2_0000`, so the fill would map the page, the overlay
    ///    would win every subsequent read, and the dump's real bytes would come
    ///    back as zeroes for the rest of the run.
    /// 2. The probe treats *any* error as "nothing there", including a
    ///    `PermissionDenied`. A captured region that is `PAGE_NOACCESS`,
    ///    execute-only, or a guard page therefore fails to register as an
    ///    overlap even when it is perfectly page-aligned.
    ///
    /// Both shadow real data silently, which is the one thing this type exists
    /// not to do. A filler with **no** captured ranges falls back on the
    /// backing's own probe and inherits both holes; over a dump, supply them.
    pub fn captured_ranges_from(mut self, ranges: impl IntoIterator<Item = (u64, u64)>) -> Self {
        self.set_captured_ranges(ranges);
        self
    }

    /// Set the captured ranges in place, replacing any already held. See
    /// [`captured_ranges_from`](Self::captured_ranges_from).
    pub fn set_captured_ranges(&mut self, ranges: impl IntoIterator<Item = (u64, u64)>) {
        self.captured = coalesce(ranges.into_iter().collect());
    }

    /// The captured ranges this filler will refuse to invent over, sorted and
    /// coalesced.
    ///
    /// Empty means *nothing was supplied*, not *the dump captured nothing* —
    /// and an empty list is exactly the configuration that can shadow real
    /// bytes. See [`captured_ranges_from`](Self::captured_ranges_from).
    pub fn captured_ranges(&self) -> &[(u64, u64)] {
        &self.captured
    }

    /// Whether `[start, end)` touches any range the dump captured.
    fn intersects_captured(&self, start: u64, end: u64) -> bool {
        // `captured` is coalesced, so the first range that has not already
        // ended at or before `start` is the only candidate.
        let idx = self.captured.partition_point(|&(_, e)| e <= start);
        self.captured.get(idx).is_some_and(|&(s, _)| s < end)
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

    /// Page bases the filler **refused** to invent because the page overlaps a
    /// captured range, in the order they were refused.
    ///
    /// A refusal is a fault the fill deliberately did not service: the run will
    /// have died on it unless the dump's own bytes covered the access. It is
    /// recorded because the alternative — mapping zeroes over captured data —
    /// is silent corruption, and because a caller seeing an
    /// `UnmappedMemory` at an address listed here knows the fill was not the
    /// missing piece.
    pub fn declined_pages(&self) -> &[u64] {
        &self.declined
    }

    /// Forget the record of synthesized and declined pages. Call this alongside
    /// a `CowMemory` reset, which discards the pages themselves.
    ///
    /// The captured ranges are configuration, not a record, and survive.
    pub fn clear(&mut self) {
        self.synthesized.clear();
        self.declined.clear();
    }

    /// Map zeroed pages covering the whole of `[address, address + size)` into
    /// `engine`'s memory, and record every page invented.
    ///
    /// `address` and `size` are the pair an
    /// [`on_mem_fault`](HookManager::on_mem_fault) was handed: the first byte
    /// that could not be satisfied and how many bytes the access still wanted
    /// from there. **Both matter.** The engine retries the faulting access
    /// *exactly once*, so a fill that repaired only the page containing
    /// `address` would leave an access straddling a page boundary — a `movdqu`
    /// at `page_end - 8`, an ordinary 8-byte stack read — to fault again on the
    /// next page and die anyway, having invented a page that did not help.
    ///
    /// Returns `Ok(true)` if at least one page was mapped, which is the value
    /// the caller's `on_mem_fault` should return so the engine retries.
    /// `Ok(false)` means nothing changed — the policy is off, or every page in
    /// the range was refused or already backed — and the original fault, which
    /// names the first unsatisfiable byte, is the better error to surface.
    ///
    /// A page is refused, and recorded in [`declined_pages`](Self::declined_pages),
    /// when it overlaps a range the dump captured: mapping there would shadow
    /// real bytes with zeroes for the rest of the run. See
    /// [`captured_ranges_from`](Self::captured_ranges_from) for why the memory
    /// backing cannot be trusted to catch that itself.
    ///
    /// A page whose `map` fails is skipped rather than propagated. The only way
    /// `map` fails here is an overlap with something already mapped, so the page
    /// is already backed and there is nothing to invent.
    ///
    /// # A partial repair can surface an error naming a different address
    ///
    /// When a straddling access is only partly repaired — one page mapped, the
    /// next declined — the engine's single retry runs the access again and
    /// faults somewhere new, so the error the caller finally sees need not name
    /// the address this hook was given. Over a
    /// [`CowMemory`](remu64::memory::CowMemory) *write* it need not even name
    /// the offending byte: that backing copies a whole page before writing to
    /// it, and when the byte the copy trips over lies outside the access it
    /// reports the access base instead. Both are correct and both fail safe,
    /// but neither address should be matched against the one passed in here.
    /// [`declined_pages`](Self::declined_pages) is the reliable record of which
    /// pages this policy refused.
    ///
    /// Addresses come from a guest access, so every page base is aligned here
    /// before it reaches [`MemoryTrait::map`] — that function asserts alignment
    /// and would otherwise panic on a guest-chosen address.
    pub fn fill_page<M: MemoryTrait<PS>, const PS: u64>(
        &mut self,
        engine: &mut Engine<M, PS>,
        address: u64,
        size: usize,
    ) -> Result<bool> {
        if !self.enabled {
            return Ok(false);
        }

        // The last byte the access wanted. A zero-size fault still names one
        // page — the one holding `address` — rather than none.
        let last_byte = address.saturating_add(size.saturating_sub(1) as u64);
        let first_page = address & !(PS - 1);
        let last_page = last_byte & !(PS - 1);

        let mut mapped_any = false;
        let mut page_base = first_page;
        // The top page of the address space has no `page_base + PS`; a region
        // that would wrap is not one `map` can express, so the walk stops there
        // rather than overflowing back to zero.
        while let Some(page_end) = page_base.checked_add(PS) {
            if self.intersects_captured(page_base, page_end) {
                self.declined.push(page_base);
            } else if engine
                .memory
                // A dump page that was never captured stands in for ordinary
                // committed memory, so it is readable and writable but never
                // executable: nothing justifies inventing code.
                .map(page_base, PS as usize, Permission::READ | Permission::WRITE)
                .is_ok()
            {
                self.synthesized.push((page_base, PS as usize));
                mapped_any = true;
            }

            if page_base == last_page {
                break;
            }
            page_base = page_end;
        }

        Ok(mapped_any)
    }
}

impl<M: MemoryTrait<PS>, const PS: u64> HookManager<M, PS> for ZeroPageFiller {
    /// Service a miss by mapping zeroed pages over the whole of the remaining
    /// access.
    ///
    /// All three access kinds are served the same way — the pages are mapped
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
        size: usize,
    ) -> Result<bool> {
        self.fill_page(engine, address, size)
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
    fn a_fault_straddling_two_pages_fills_both() {
        let mut engine = engine();
        let mut filler = ZeroPageFiller::new().enabled(true);

        // 16 bytes from 8 before a page boundary: the classic `movdqu` case.
        let address = 0x9_0000 - 8;
        let handled =
            HookManager::on_mem_fault(&mut filler, &mut engine, AccessKind::Read, address, 16)
                .unwrap();

        assert!(handled);
        assert_eq!(
            filler.synthesized_pages(),
            &[(0x8_f000, 0x1000), (0x9_0000, 0x1000)],
            "the fault's size spans two pages; both must be invented"
        );

        // The whole access — not just its first page — now reads back.
        let mut buf = [0xffu8; 16];
        engine.memory.read(address, &mut buf).unwrap();
        assert_eq!(buf, [0u8; 16]);
    }

    #[test]
    fn a_fault_spanning_many_pages_fills_all_of_them() {
        let mut engine = engine();
        let mut filler = ZeroPageFiller::new().enabled(true);

        // Three pages' worth, starting mid-page.
        filler.fill_page(&mut engine, 0xa_0800, 0x2000).unwrap();

        assert_eq!(
            filler.synthesized_pages(),
            &[(0xa_0000, 0x1000), (0xa_1000, 0x1000), (0xa_2000, 0x1000)]
        );
    }

    #[test]
    fn a_zero_sized_fault_still_fills_the_page_holding_the_address() {
        let mut engine = engine();
        let mut filler = ZeroPageFiller::new().enabled(true);

        assert!(filler.fill_page(&mut engine, 0xb_0040, 0).unwrap());
        assert_eq!(filler.synthesized_pages(), &[(0xb_0000, 0x1000)]);
    }

    #[test]
    fn a_page_overlapping_a_captured_range_is_refused_and_recorded() {
        let mut engine = engine();
        // A triage dump's window: not page-aligned, and entirely inside the
        // page the fault would otherwise invent.
        let mut filler = ZeroPageFiller::new()
            .enabled(true)
            .captured_ranges_from([(0x2_0800, 0x2_0a00)]);

        let handled = filler.fill_page(&mut engine, 0x2_0010, 8).unwrap();

        assert!(!handled, "mapping here would shadow captured bytes");
        assert!(filler.synthesized_pages().is_empty());
        assert_eq!(filler.declined_pages(), &[0x2_0000]);
    }

    #[test]
    fn a_straddling_fault_fills_the_free_page_and_refuses_the_captured_one() {
        let mut engine = engine();
        let mut filler = ZeroPageFiller::new()
            .enabled(true)
            .captured_ranges_from([(0x9_0800, 0x9_0a00)]);

        let handled = filler.fill_page(&mut engine, 0x9_0000 - 8, 16).unwrap();

        assert!(
            handled,
            "the first page was invented, so a retry is worth it"
        );
        assert_eq!(filler.synthesized_pages(), &[(0x8_f000, 0x1000)]);
        assert_eq!(filler.declined_pages(), &[0x9_0000]);
    }

    #[test]
    fn captured_ranges_are_sorted_and_coalesced() {
        let filler = ZeroPageFiller::new().captured_ranges_from([
            (0x3000, 0x4000),
            (0x1000, 0x2000),
            (0x2000, 0x2800), // adjacent to the previous one
            (0x5000, 0x5000), // empty: dropped
        ]);

        assert_eq!(
            filler.captured_ranges(),
            &[(0x1000, 0x2800), (0x3000, 0x4000)]
        );
    }

    #[test]
    fn the_captured_check_looks_at_the_whole_page_not_one_byte() {
        // Every corner: a range ending exactly at the page base does not
        // intersect it, one starting exactly at the page end does not either,
        // and anything inside does.
        let filler = ZeroPageFiller::new()
            .enabled(true)
            .captured_ranges_from([(0x1_0000, 0x1_1000)]);

        assert!(!filler.intersects_captured(0xf000, 0x1_0000));
        assert!(!filler.intersects_captured(0x1_1000, 0x1_2000));
        assert!(filler.intersects_captured(0x1_0fff, 0x1_1fff));
        assert!(filler.intersects_captured(0x0, 0x2_0000));
    }

    #[test]
    fn a_synthesized_page_is_writable_but_not_executable() {
        let mut engine = engine();
        let mut filler = ZeroPageFiller::new().enabled(true);
        filler.fill_page(&mut engine, 0x2_0000, 8).unwrap();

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
        let handled = filler.fill_page(&mut engine, 0x3_0800, 8).unwrap();

        assert!(!handled, "the page is already mapped; do not claim a fix");
        assert!(filler.synthesized_pages().is_empty());
    }

    #[test]
    fn clear_forgets_the_records_but_keeps_the_captured_ranges() {
        let mut engine = engine();
        let mut filler = ZeroPageFiller::new()
            .enabled(true)
            .captured_ranges_from([(0x5_0800, 0x5_0a00)]);
        filler.fill_page(&mut engine, 0x4_0000, 8).unwrap();
        filler.fill_page(&mut engine, 0x5_0000, 8).unwrap();
        assert_eq!(filler.synthesized_pages().len(), 1);
        assert_eq!(filler.declined_pages().len(), 1);

        filler.clear();
        assert!(filler.synthesized_pages().is_empty());
        assert!(filler.declined_pages().is_empty());
        assert_eq!(
            filler.captured_ranges(),
            &[(0x5_0800, 0x5_0a00)],
            "the ranges are configuration, not a record of this run"
        );
    }
}
