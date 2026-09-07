//! `CowMemory`'s two walks at page zero, where their arithmetic has no slack.
//!
//! Both of the loops below compute a length by subtracting the address they are
//! standing on from the address they are walking to — `chunk_end -
//! current_addr` in [`CowMemory::read`]'s base-fallback arm, `region.end() -
//! probe` in `copy_page`'s partial-page probe. Every fixture in this crate puts
//! its first page at `0x1000` or above, and at those addresses the subtraction
//! is one of several expressions that happen to agree: `a - b`, `a / b` and
//! `a % b` all produce a step that is at least one byte and never longer than
//! what is really there, so a walk built out of any of them stops in the same
//! place and only the number of iterations differs.
//!
//! At `probe == 0` they stop agreeing, and not subtly: division by zero is a
//! panic, and a panic out of `read` is not a fault a consumer can handle. The
//! 2026-09-07 mutation run of `memory.rs` found both lines surviving the whole
//! suite for exactly this reason — nothing had ever asked either walk about
//! page zero.
//!
//! Page zero is not an exotic address for `CowMemory`. It is generic over its
//! base, the base decides what is mapped, and a guest reading through a null
//! pointer arrives here with `addr == 0` whether or not anything is mapped
//! there. The contract for that read is [`EmulatorError::UnmappedMemory`] — the
//! error a fault hook can repair — and a division-by-zero panic instead of it
//! takes the choice away from the consumer entirely.
//!
//! Each test therefore takes the same walk at a handful of page addresses with
//! zero among them, so it is a statement about the walk rather than about one
//! magic constant.

use remu64::memory::{CowMemory, MemoryTrait, OwnedMemory, Permission};
use remu64::{AccessKind, EmulatorError};

const PAGE: u64 = 0x1000;

/// The page addresses every test below walks, `0` first.
const PAGES: [u64; 4] = [0, PAGE, 2 * PAGE, 3 * PAGE];

/// A read that no overlay covers is served from the base, and the length of
/// the chunk it asks for is measured from the address being read.
///
/// Two shapes at each page, because they leave the loop by different doors:
/// the bytes are there and come back, or they are not and the walk reports the
/// fault. `chunk_end` is `read_end` in both — there is no overlay region ahead
/// to stop at — so both take the arm whose chunk length is computed, and at
/// page zero both are the division.
#[test]
fn a_base_backed_read_walks_from_any_page_including_zero() {
    for page in PAGES {
        let pattern: Vec<u8> = (0..16u8).map(|i| i ^ 0x5A).collect();

        let mut base: OwnedMemory = OwnedMemory::new();
        base.map(page, PAGE as usize, Permission::READ | Permission::WRITE)
            .unwrap();
        base.write(page, &pattern).unwrap();
        let memory = CowMemory::new(base);

        let mut got = vec![0u8; pattern.len()];
        memory.read(page, &mut got).unwrap_or_else(|err| {
            panic!("a read of a base-backed page at {page:#x} must succeed, got {err:?}")
        });
        assert_eq!(
            got, pattern,
            "the base's bytes must come back whole from page {page:#x}"
        );
    }
}

/// The same walk with nothing mapped anywhere: a null-pointer read is a fault,
/// not a panic.
///
/// The fault names the first unsatisfiable byte and the bytes still wanted from
/// there, which for an access that fails at its own base address is the access
/// itself. That is what a consumer's `on_mem_fault` maps.
#[test]
fn a_read_of_nothing_at_any_page_including_zero_reports_the_whole_access() {
    for page in PAGES {
        let memory: CowMemory<OwnedMemory> = CowMemory::new(OwnedMemory::new());

        let mut got = [0u8; 8];
        match memory.read(page, &mut got) {
            Err(EmulatorError::UnmappedMemory {
                address,
                size,
                kind,
            }) => assert_eq!(
                (address, size, kind),
                (page, got.len(), AccessKind::Read),
                "an unmapped read at {page:#x} must name its own address and length"
            ),
            other => panic!("expected an unmapped-memory fault at {page:#x}, got {other:?}"),
        }
    }
}

/// A write onto a base page that is mapped but unreadable reports
/// `PermissionDenied`, at page zero as anywhere else.
///
/// This is the only shape that reaches `copy_page`'s *slow* path. The fast path
/// copies the whole page in one call, so the probe loop — and the
/// `region.end() - probe` step inside it — runs only when that call fails,
/// which needs a page the base has and will not read out.
///
/// The error must stay a `PermissionDenied` and not degrade into
/// `UnmappedMemory`: the page exists, so mapping over it would shadow a live
/// base region, and only `on_prot_fault` can repair it.
#[test]
fn a_write_to_an_unreadable_base_page_reports_permission_denied_from_any_page() {
    for page in PAGES {
        let mut base: OwnedMemory = OwnedMemory::new();
        base.map(page, PAGE as usize, Permission::WRITE).unwrap();
        let mut memory = CowMemory::new(base);

        let payload = [0xAAu8; 4];
        match memory.write(page, &payload) {
            Err(EmulatorError::PermissionDenied {
                address,
                size,
                kind,
            }) => assert_eq!(
                (address, size, kind),
                (page, payload.len(), AccessKind::Write),
                "an unreadable base page at {page:#x} must refuse the copy by permission"
            ),
            other => panic!("expected a permission fault at {page:#x}, got {other:?}"),
        }
    }
}
