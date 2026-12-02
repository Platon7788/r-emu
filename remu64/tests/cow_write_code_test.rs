//! `CowMemory::write_code`'s multi-region walk.
//!
//! `write_code` is the permission-bypassing writer that seeds guest memory: it
//! is how a consumer plants code into pages the guest may only execute, and it
//! deliberately ignores the `WRITE` bit that `write` enforces. It walks the
//! access one region at a time, because an access can span several.
//!
//! Stage 2's mutation run found that **its second loop iteration was never
//! taken by any test**. Every existing call wrote inside a single region, so
//! eight mutants lived in that walk without anything noticing: the `access_end`
//! the fault restatement is measured against, the page-boundary mask, the
//! `region_offset`/`available` arithmetic, and the two advances at the bottom
//! of the loop. This file takes the walk.
//!
//! Reaching a second iteration needs the access to *end* one region and
//! continue into another, which happens in three different shapes, and they are
//! not interchangeable:
//!
//! - across a page boundary, where the next page has to be copied in;
//! - across the boundary between two separately-mapped overlay regions with no
//!   base behind them at all, where the mask decides whether `copy_page` is
//!   called and `copy_page` on a page the base does not have *fails*;
//! - off the end of a short region, where the walk stops and has to report how
//!   much of the access is still unsatisfied.
//!
//! Guest `write` validates the whole access before committing bytes. The
//! final test keeps the same first-unavailable-byte diagnostic for both
//! writers, but only `write_code` may commit a prefix before a later fault.
//!
//! # Two mutants of the mask that this file used to say no test could kill
//!
//! It said so, at length, and it was wrong. The argument that stood here was
//! that mutating `PS - 1` to `PS + 1` or to `PS / 1` — turning the mask from
//! `!0xFFF` into `!0x1001` or `!0x1000` — leaves `page_addr` "either exactly
//! right or one page lower, and never outside the region that covers the true
//! page", so the answer could only ever be falsely *negative*: a redundant
//! `copy_page` call that short-circuits on its own key lookup.
//!
//! The premise is the flaw. "Never outside the region that covers the true
//! page" assumes there *is* such a region. When the true page is not in the
//! overlay yet — the ordinary case, one iteration before it gets copied in —
//! the page one lower may be, because the previous iteration just put it there.
//! `page_already_in_overlay` then comes back **true** for a page nothing
//! covers, `copy_page` is skipped, and `find_region_mut` returns `None`: the
//! write fails with `UnmappedMemory` over a base that holds every byte of it.
//!
//! Both mutations clear bit 12, so the aliasing happens only where the second
//! page has bit 12 set — pages `0x3000`, `0x5000`, `0x7000` and so on. The
//! fixture below pins its boundary at `0x2000`, whose bit 12 is clear, which is
//! why every test here agreed with both mutants. The 2026-09-07 mutation run of
//! `memory.rs` reported both of them surviving again;
//! [`a_write_across_a_page_boundary_works_at_every_page_pair`] takes the same
//! boundary at four page pairs instead of one and kills them both.
//!
//! The lesson is narrower than "the argument was sloppy": it was an argument
//! about the *code* checked against a fixture that could not have contradicted
//! it, written into a doc comment where nothing re-ran it.

#[path = "common/atomic_write_batch.rs"]
mod atomic_write_batch;
#[path = "common/materialize.rs"]
mod coupled_fixture;

use remu64::memory::{
    CowMemory, MemoryRegion, MemoryRegionMut, MemoryRegionRef, MemoryTrait, OwnedMemory, Permission,
};
use remu64::{AccessKind, EmulatorError};

const PAGE: u64 = 0x1000;
const BASE: u64 = 0x1000;
const SECOND: u64 = BASE + PAGE;

/// A `CowMemory` over a base holding `[BASE, BASE + 2 * PAGE)` at `perms`.
fn over_base(perms: Permission) -> CowMemory<OwnedMemory> {
    let mut base = OwnedMemory::new();
    base.map(BASE, 2 * PAGE as usize, perms).unwrap();
    CowMemory::new(base)
}

/// A `CowMemory` with **one two-page region** in the overlay and nothing in the
/// base — the shape a consumer building a guest from scratch produces.
///
/// One region of two pages, not two of one, and the difference is the whole
/// point of the test that uses it. `copy_page` short-circuits on
/// `overlay.contains_key(page_addr)`, an exact key lookup, so where every page
/// is its own region it answers correctly no matter what `write_code` computed
/// first — and `write_code`'s own page check is then dead weight that cannot be
/// observed. A region *spanning* two pages has no key at the second page, so
/// the exact lookup says no; only `write_code`'s range-and-contains check knows
/// the page is covered, and it is the mask that decides which page it asks
/// about.
fn overlay_only(perms: Permission) -> CowMemory<OwnedMemory> {
    let mut memory = CowMemory::new(OwnedMemory::new());
    memory.map(BASE, PAGE as usize, perms).unwrap();
    memory.map(SECOND, PAGE as usize, perms).unwrap();
    memory
}

/// Where [`ShortBase`]'s one region ends: halfway into its page.
const SHORT_END: u64 = BASE + 0x800;

/// A base whose single region ends *inside* a page.
///
/// [`OwnedMemory::map`] insists on a page-aligned size and `unmap` on a
/// page-aligned address, so no combination of them produces a region that stops
/// mid-page — yet that is the ordinary shape of a minidump memory descriptor,
/// and it is the only way `write_code`'s walk reaches its `find_region_mut`
/// arm: the page *is* in the overlay, so no copy is attempted, and the region
/// in it simply does not reach the address being written.
struct ShortBase {
    region: MemoryRegion,
}

impl ShortBase {
    fn new() -> Self {
        Self {
            region: MemoryRegion::new(
                BASE,
                (SHORT_END - BASE) as usize,
                Permission::READ | Permission::WRITE,
            ),
        }
    }
}

impl MemoryTrait for ShortBase {
    fn materialize_run(
        &self,
        address: u64,
        data: &mut [u8],
    ) -> remu64::Result<remu64::MaterializedRun> {
        coupled_fixture::stable_fixture_run(self, &[&self.region], address, data)
    }

    fn find_region(&self, addr: u64) -> Option<MemoryRegionRef<'_>> {
        self.region.contains(addr).then(|| self.region.as_ref())
    }

    fn find_region_mut(&mut self, addr: u64) -> Option<MemoryRegionMut<'_>> {
        if self.region.contains(addr) {
            Some(self.region.as_mut())
        } else {
            None
        }
    }

    fn permissions(&self, addr: u64) -> remu64::Result<Permission> {
        self.find_region(addr)
            .map(|r| r.permissions)
            .ok_or(EmulatorError::UnmappedMemory {
                address: addr,
                size: 1,
                kind: AccessKind::Read,
            })
    }

    fn map(&mut self, _addr: u64, _size: usize, _perms: Permission) -> remu64::Result<()> {
        Err(EmulatorError::InvalidArgument("read-only base".into()))
    }

    fn unmap(&mut self, _addr: u64, _size: usize) -> remu64::Result<()> {
        Err(EmulatorError::InvalidArgument("read-only base".into()))
    }

    fn protect(&mut self, _addr: u64, _size: usize, _perms: Permission) -> remu64::Result<()> {
        Err(EmulatorError::InvalidArgument("read-only base".into()))
    }
}

fn read_back<M: MemoryTrait>(memory: &CowMemory<M>, addr: u64, len: usize) -> Vec<u8> {
    let mut got = vec![0u8; len];
    memory.read(addr, &mut got).unwrap();
    got
}

/// Eight bytes straddling a page boundary land in both pages, in order.
///
/// This is the plainest second iteration there is, and the arithmetic at the
/// bottom of the loop has nowhere to hide: `available` is measured from the
/// first region's end, `to_copy` from what is left of `data`, and both
/// advances have to move by exactly `to_copy`. Every wrong version of those
/// either indexes outside the region, indexes outside `data`, or never
/// terminates.
#[test]
fn a_write_across_a_page_boundary_lands_in_both_pages() {
    let mut memory = over_base(Permission::READ | Permission::WRITE);

    let payload: [u8; 8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let start = SECOND - 4;
    memory.write_code(start, &payload).unwrap();

    assert_eq!(
        read_back(&memory, start, payload.len()),
        payload,
        "a write spanning two pages must arrive whole and in order; each page is a separate \
         overlay region, so this is the loop's second iteration doing its half"
    );

    // The bytes on either side of the access are untouched. A walk that
    // advanced by the wrong amount would land the second half somewhere else
    // in the page it belongs to, which reading only the payload back cannot
    // see.
    assert_eq!(
        read_back(&memory, start - 4, 4),
        [0u8; 4],
        "nothing below the access may be written"
    );
    assert_eq!(
        read_back(&memory, start + payload.len() as u64, 8),
        [0u8; 8],
        "nothing above the access may be written either: a second half written at the wrong \
         offset within its page shows up here"
    );
}

/// The same crossing, taken at four different page pairs.
///
/// The test above fixes the boundary at `0x2000`, and one boundary cannot
/// decide anything about a mask: `0x2000` has bit 12 clear, so `& !0xFFF`,
/// `& !0x1000` and `& !0x1001` all return `0x2000` for it and every wrong mask
/// agrees with the right one. At `0x3000` they part company — both wrong masks
/// clear bit 12 and answer `0x2000`, the page the previous iteration has just
/// copied into the overlay, so `page_already_in_overlay` says *true* about a
/// page nothing covers, `copy_page` never runs, and the write fails with
/// `UnmappedMemory` even though the base holds the whole access.
///
/// So the boundary is walked at four consecutive page pairs, alternating which
/// side of it carries bit 12. Nothing here is contorted for the mask: it is the
/// test above with its one address replaced by a range, which is what it should
/// have been.
#[test]
fn a_write_across_a_page_boundary_works_at_every_page_pair() {
    for first in [PAGE, 2 * PAGE, 3 * PAGE, 4 * PAGE] {
        let second = first + PAGE;

        let mut base = OwnedMemory::new();
        base.map(
            first,
            2 * PAGE as usize,
            Permission::READ | Permission::WRITE,
        )
        .unwrap();
        let mut memory = CowMemory::new(base);

        let payload: [u8; 8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let start = second - 4;
        memory.write_code(start, &payload).unwrap_or_else(|err| {
            panic!(
                "a write across the boundary at {second:#x} is backed end to end by the base, \
                 so it must not fault: {err:?}"
            )
        });

        assert_eq!(
            read_back(&memory, start, payload.len()),
            payload,
            "both halves must arrive across the boundary at {second:#x}"
        );
    }
}

/// The same walk with no base at all, over pages that exist only in the
/// overlay — and over a region that is not writable, which `write_code` is
/// supposed to ignore.
///
/// This is the shape that makes the page-boundary mask observable. The mask
/// decides `page_already_in_overlay`, which decides whether `copy_page` runs;
/// and `copy_page` asks the *base* for the page, so with nothing in the base it
/// fails. A mask that computes anything other than the page containing
/// `current_addr` therefore turns this write into an `UnmappedMemory` error,
/// where over a base-backed page it would merely have done redundant work.
#[test]
fn a_write_across_two_overlay_regions_needs_no_base_and_no_write_permission() {
    let mut memory = overlay_only(Permission::READ);

    let payload: [u8; 8] = [0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe];
    let start = SECOND - 4;
    memory.write_code(start, &payload).expect(
        "write_code exists to seed pages the guest may not write, and it must not consult the \
         base for a page the overlay already has",
    );

    assert_eq!(
        read_back(&memory, start, payload.len()),
        payload,
        "both halves must arrive even though neither page is backed by anything"
    );
}

/// A write that *starts* in the second page of a multi-page overlay region.
///
/// This is what the page-boundary mask is for, and the only shape in which it
/// is observable at all.
///
/// `write_code` asks whether the page is already covered before calling
/// `copy_page`, and `copy_page` asks the same question again — but with an
/// exact key lookup, `overlay.contains_key(page_addr)`, which finds only a
/// region that *starts* at that page. A region mapped across two pages is
/// keyed at the first, so for the second page the two questions disagree:
/// `write_code`'s range-and-contains says covered, `copy_page`'s key lookup
/// says not, and `copy_page` then asks the base for a page the base does not
/// have and fails.
///
/// Every wrong mask makes `write_code`'s answer *falsely negative*, which
/// everywhere else is harmless — a redundant `copy_page` call that
/// short-circuits on its own key lookup. Here it is the difference between
/// writing the bytes and returning `UnmappedMemory`.
#[test]
fn a_write_starting_in_the_second_page_of_one_overlay_region_needs_no_base() {
    let mut memory = CowMemory::new(OwnedMemory::new());
    // One region, two pages, keyed at the first — so the second page has no
    // key of its own.
    memory
        .map(BASE, 2 * PAGE as usize, Permission::READ)
        .unwrap();

    let payload: [u8; 4] = [0x0f, 0x1e, 0x2d, 0x3c];
    memory.write_code(SECOND + 0x10, &payload).expect(
        "the second page of a two-page overlay region is covered, so no page copy is owed and \
         the empty base must never be consulted",
    );

    assert_eq!(read_back(&memory, SECOND + 0x10, payload.len()), payload);
}

/// A write that runs off the end of the mapped area reports the bytes still
/// wanted, not the whole access.
///
/// The walk gets one iteration in, writes what the first page holds, and then
/// finds nothing at the next page. The error names that page and the
/// **remainder** — a consumer that maps `[address, address + size)` has fixed
/// exactly what is left, which is the contract every fault in this crate is
/// stated to.
#[test]
fn a_write_running_off_the_end_reports_the_remaining_bytes() {
    let mut memory = CowMemory::new(OwnedMemory::new());
    memory.map(BASE, PAGE as usize, Permission::READ).unwrap();

    let payload = [0xAAu8; 16];
    let start = SECOND - 8;

    match memory.write_code(start, &payload) {
        Err(EmulatorError::UnmappedMemory {
            address,
            size,
            kind,
        }) => {
            assert_eq!(
                (address, size, kind),
                (SECOND, 8, AccessKind::Write),
                "the fault must name the first unsatisfied byte and how many are still wanted \
                 from there — 8 of the 16, because the first page took the other 8"
            );
        }
        other => panic!("expected an unmapped-memory fault past the mapping, got {other:?}"),
    }

    // The half that could be written was written. `write_code` is not
    // transactional, and the fault's size is only meaningful if the bytes
    // before it really did land.
    assert_eq!(
        read_back(&memory, start, 8),
        [0xAAu8; 8],
        "the bytes the first region could take must be there; the reported remainder counts \
         from where the walk actually stopped"
    );
}

/// A write that stops mid-page, because the region under it is shorter than the
/// page it lives in.
///
/// Distinct from the test above: there the walk stops at a page boundary, so
/// the next iteration's `copy_page` is what fails. Here the overlay region ends
/// *inside* its page, so `page_already_in_overlay` is true, `copy_page` never
/// runs, and it is `find_region_mut` that comes back empty. That is a different
/// arm reporting the same remainder, and it was the one no test reached.
#[test]
fn a_write_off_the_end_of_a_short_region_reports_the_remaining_bytes() {
    let mut memory: CowMemory<ShortBase> = CowMemory::new(ShortBase::new());

    let payload = [0x5Cu8; 16];
    let start = SHORT_END - 8;

    match memory.write_code(start, &payload) {
        Err(EmulatorError::UnmappedMemory {
            address,
            size,
            kind,
        }) => {
            assert_eq!(
                (address, size, kind),
                (SHORT_END, 8, AccessKind::Write),
                "a region that ends mid-page stops the walk there, and the remainder is \
                 counted from that address"
            );
        }
        other => panic!("expected an unmapped-memory fault past the short region, got {other:?}"),
    }

    assert_eq!(
        read_back(&memory, start, 8),
        [0x5Cu8; 8],
        "the bytes the short region could take must be there"
    );
}

/// The same short region, written through `write` rather than `write_code`.
///
/// `write` and `write_code` walk the access with the same loop; the difference
/// between them is one permission check. That makes the fault this arm reports
/// two separate pieces of code, and only `write_code`'s was ever asserted —
/// the 2026-09-07 mutation run of `memory.rs` found `write`'s remainder
/// (`data.len() - offset`) surviving as `data.len() + offset`, which for this
/// access reports 24 bytes still wanted out of an access of 16.
///
/// The payload is the whole point of the assertion. A consumer's
/// `on_mem_fault` maps `[address, address + size)` and retries once, so a size
/// larger than the access asks it to map memory nobody requested, and a size
/// smaller leaves the retry to fault again at the same place.
#[test]
fn a_plain_write_off_the_end_of_a_short_region_reports_the_remaining_bytes() {
    let mut memory: CowMemory<ShortBase> = CowMemory::new(ShortBase::new());

    let payload = [0x3Bu8; 16];
    let start = SHORT_END - 8;

    match memory.write(start, &payload) {
        Err(EmulatorError::UnmappedMemory {
            address,
            size,
            kind,
        }) => {
            assert_eq!(
                (address, size, kind),
                (SHORT_END, 8, AccessKind::Write),
                "the walk stops where the region does, and the remainder is the 8 bytes it \
                 never took — not the 16 the caller asked for, and not the 24 an addition \
                 would produce"
            );
        }
        other => panic!("expected an unmapped-memory fault past the short region, got {other:?}"),
    }

    assert_eq!(
        read_back(&memory, start, 8),
        [0u8; 8],
        "a guest store that cannot finish must not commit its prefix"
    );
}
