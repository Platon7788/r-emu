//! `protect()` and `unmap()` on a sub-range of a mapped region.
//!
//! A request that covers only part of a region must split it, so the
//! requested pages take the new permissions (or go away) while the rest of
//! the region keeps the permissions and data it already had.

use remu64::memory::{CowMemory, MemoryTrait, OwnedMemory, Permission};

const PAGE: u64 = 0x1000;

fn owned_with_region(addr: u64, size: usize, perms: Permission) -> OwnedMemory {
    let mut memory = OwnedMemory::new();
    memory.map(addr, size, perms).unwrap();
    memory
}

/// (start, end, permission bits) of every region, in address order.
fn layout(memory: &OwnedMemory) -> Vec<(u64, u64, u32)> {
    let mut out: Vec<_> = memory
        .regions()
        .map(|r| (r.start(), r.end(), r.permissions.bits()))
        .collect();
    out.sort_by_key(|&(start, _, _)| start);
    out
}

fn cow_layout<T: MemoryTrait>(memory: &CowMemory<T>) -> Vec<(u64, u64, u32)> {
    let mut out: Vec<_> = memory
        .overlay_regions()
        .map(|r| (r.start(), r.end(), r.permissions.bits()))
        .collect();
    out.sort_by_key(|&(start, _, _)| start);
    out
}

#[test]
fn protect_middle_of_region_splits_into_three() {
    let rw = Permission::READ | Permission::WRITE;
    let mut memory = owned_with_region(0x1000, 0x5000, rw);

    memory.protect(0x2000, 0x2000, Permission::READ).unwrap();

    assert_eq!(
        layout(&memory),
        vec![
            (0x1000, 0x2000, rw.bits()),
            (0x2000, 0x4000, Permission::READ.bits()),
            (0x4000, 0x6000, rw.bits()),
        ]
    );
}

#[test]
fn protect_at_region_start_splits_into_two() {
    let rw = Permission::READ | Permission::WRITE;
    let mut memory = owned_with_region(0x1000, 0x3000, rw);

    memory
        .protect(0x1000, PAGE as usize, Permission::READ)
        .unwrap();

    assert_eq!(
        layout(&memory),
        vec![
            (0x1000, 0x2000, Permission::READ.bits()),
            (0x2000, 0x4000, rw.bits()),
        ]
    );
}

#[test]
fn protect_at_region_end_splits_into_two() {
    let rw = Permission::READ | Permission::WRITE;
    let mut memory = owned_with_region(0x1000, 0x3000, rw);

    memory
        .protect(0x3000, PAGE as usize, Permission::READ)
        .unwrap();

    assert_eq!(
        layout(&memory),
        vec![
            (0x1000, 0x3000, rw.bits()),
            (0x3000, 0x4000, Permission::READ.bits()),
        ]
    );
}

#[test]
fn protect_whole_region_leaves_nothing_over() {
    let rw = Permission::READ | Permission::WRITE;
    let mut memory = owned_with_region(0x1000, 0x2000, rw);

    memory.protect(0x1000, 0x2000, Permission::EXEC).unwrap();

    assert_eq!(
        layout(&memory),
        vec![(0x1000, 0x3000, Permission::EXEC.bits())]
    );
}

#[test]
fn protect_spanning_two_regions_splits_each() {
    let rw = Permission::READ | Permission::WRITE;
    let mut memory = OwnedMemory::new();
    memory.map(0x1000, 0x2000, rw).unwrap();
    memory.map(0x3000, 0x2000, rw).unwrap();

    // Covers the tail of the first region and the head of the second.
    memory.protect(0x2000, 0x2000, Permission::READ).unwrap();

    assert_eq!(
        layout(&memory),
        vec![
            (0x1000, 0x2000, rw.bits()),
            (0x2000, 0x3000, Permission::READ.bits()),
            (0x3000, 0x4000, Permission::READ.bits()),
            (0x4000, 0x5000, rw.bits()),
        ]
    );
}

#[test]
fn protect_preserves_data_on_both_sides_of_the_split() {
    let rw = Permission::READ | Permission::WRITE;
    let mut memory = owned_with_region(0x1000, 0x3000, rw);
    for page in 0..3u64 {
        memory
            .write_u8(0x1000 + page * PAGE, 0xA0 + page as u8)
            .unwrap();
    }

    memory
        .protect(0x2000, PAGE as usize, Permission::READ)
        .unwrap();

    assert_eq!(memory.read_u8(0x1000).unwrap(), 0xA0);
    assert_eq!(memory.read_u8(0x2000).unwrap(), 0xA1);
    assert_eq!(memory.read_u8(0x3000).unwrap(), 0xA2);
    // The narrowed middle page really is read-only now.
    assert!(memory.write_u8(0x2000, 0xFF).is_err());
    // ...and its neighbours are still writable.
    memory.write_u8(0x1000, 0xFF).unwrap();
    memory.write_u8(0x3000, 0xFF).unwrap();
}

#[test]
fn protect_on_unmapped_range_still_errors() {
    let mut memory = owned_with_region(0x1000, PAGE as usize, Permission::READ);
    assert!(
        memory
            .protect(0x9000, PAGE as usize, Permission::WRITE)
            .is_err()
    );
}

#[test]
fn unmap_middle_of_region_leaves_both_neighbours() {
    let rw = Permission::READ | Permission::WRITE;
    let mut memory = owned_with_region(0x1000, 0x5000, rw);
    memory.write_u8(0x1000, 0xAA).unwrap();
    memory.write_u8(0x5000, 0xBB).unwrap();

    memory.unmap(0x2000, 0x2000).unwrap();

    assert_eq!(
        layout(&memory),
        vec![(0x1000, 0x2000, rw.bits()), (0x4000, 0x6000, rw.bits())]
    );
    assert_eq!(memory.read_u8(0x1000).unwrap(), 0xAA);
    assert_eq!(memory.read_u8(0x5000).unwrap(), 0xBB);
    assert!(memory.read_u8(0x2000).is_err());
    assert!(memory.read_u8(0x3fff).is_err());
}

#[test]
fn unmap_at_region_start_keeps_the_tail() {
    let rw = Permission::READ | Permission::WRITE;
    let mut memory = owned_with_region(0x1000, 0x3000, rw);

    memory.unmap(0x1000, PAGE as usize).unwrap();

    assert_eq!(layout(&memory), vec![(0x2000, 0x4000, rw.bits())]);
    assert!(memory.read_u8(0x1000).is_err());
    assert!(memory.read_u8(0x2000).is_ok());
}

#[test]
fn unmap_at_region_end_keeps_the_head() {
    let rw = Permission::READ | Permission::WRITE;
    let mut memory = owned_with_region(0x1000, 0x3000, rw);

    memory.unmap(0x3000, PAGE as usize).unwrap();

    assert_eq!(layout(&memory), vec![(0x1000, 0x3000, rw.bits())]);
    assert!(memory.read_u8(0x2fff).is_ok());
    assert!(memory.read_u8(0x3000).is_err());
}

#[test]
fn unmap_whole_region_removes_it() {
    let rw = Permission::READ | Permission::WRITE;
    let mut memory = owned_with_region(0x1000, 0x2000, rw);

    memory.unmap(0x1000, 0x2000).unwrap();

    assert!(layout(&memory).is_empty());
}

#[test]
fn unmap_spanning_two_regions_clips_both() {
    let rw = Permission::READ | Permission::WRITE;
    let mut memory = OwnedMemory::new();
    memory.map(0x1000, 0x2000, rw).unwrap();
    memory.map(0x3000, 0x2000, rw).unwrap();

    memory.unmap(0x2000, 0x2000).unwrap();

    assert_eq!(
        layout(&memory),
        vec![(0x1000, 0x2000, rw.bits()), (0x4000, 0x5000, rw.bits())]
    );
}

#[test]
fn unmap_range_wider_than_the_region_removes_it() {
    let rw = Permission::READ | Permission::WRITE;
    let mut memory = owned_with_region(0x2000, PAGE as usize, rw);

    memory.unmap(0x1000, 0x3000).unwrap();

    assert!(layout(&memory).is_empty());
}

#[test]
fn unmap_on_unmapped_range_still_errors() {
    let mut memory = owned_with_region(0x1000, PAGE as usize, Permission::READ);
    assert!(memory.unmap(0x9000, PAGE as usize).is_err());
}

#[test]
fn remapping_an_unmapped_sub_range_succeeds() {
    let rw = Permission::READ | Permission::WRITE;
    let mut memory = owned_with_region(0x1000, 0x3000, rw);
    memory.unmap(0x2000, PAGE as usize).unwrap();

    // The hole is genuinely free, not still claimed by the original region.
    memory.map(0x2000, PAGE as usize, Permission::EXEC).unwrap();

    assert_eq!(
        layout(&memory),
        vec![
            (0x1000, 0x2000, rw.bits()),
            (0x2000, 0x3000, Permission::EXEC.bits()),
            (0x3000, 0x4000, rw.bits()),
        ]
    );
}

#[test]
fn cow_protect_middle_of_overlay_region_splits_into_three() {
    let rw = Permission::READ | Permission::WRITE;
    let mut cow = CowMemory::new(OwnedMemory::new());
    cow.map(0x1000, 0x5000, rw).unwrap();

    cow.protect(0x2000, 0x2000, Permission::READ).unwrap();

    assert_eq!(
        cow_layout(&cow),
        vec![
            (0x1000, 0x2000, rw.bits()),
            (0x2000, 0x4000, Permission::READ.bits()),
            (0x4000, 0x6000, rw.bits()),
        ]
    );
    assert!(cow.write_u8(0x2000, 1).is_err());
    cow.write_u8(0x1000, 1).unwrap();
    cow.write_u8(0x4000, 1).unwrap();
}

#[test]
fn cow_unmap_middle_of_overlay_region_leaves_both_neighbours() {
    let rw = Permission::READ | Permission::WRITE;
    let mut cow = CowMemory::new(OwnedMemory::new());
    cow.map(0x1000, 0x5000, rw).unwrap();
    cow.write_u8(0x1000, 0xAA).unwrap();
    cow.write_u8(0x5000, 0xBB).unwrap();

    cow.unmap(0x2000, 0x2000).unwrap();

    assert_eq!(
        cow_layout(&cow),
        vec![(0x1000, 0x2000, rw.bits()), (0x4000, 0x6000, rw.bits())]
    );
    assert_eq!(cow.read_u8(0x1000).unwrap(), 0xAA);
    assert_eq!(cow.read_u8(0x5000).unwrap(), 0xBB);
    assert!(cow.read_u8(0x2000).is_err());
}

// ---------------------------------------------------------------------------
// The alignment preconditions the three mapping operations assert on
// ---------------------------------------------------------------------------
//
// `map`, `unmap` and `protect` all begin with `assert_valid_region`, which
// insists on a page-aligned address, a non-zero size, and a page-aligned size.
// A mutation run deleted all three assertions at once and nothing failed —
// these were the whole file's, and very nearly the whole workspace's, missing
// `#[should_panic]` tests. They are load-bearing: `rdex`'s `ZeroPageFiller`
// documents this assert as the reason it aligns a guest-chosen address before
// it ever reaches `map`.
//
// One test per assertion, and each names the operation it goes through, so all
// three of the `operation` labels are covered too.

#[test]
#[should_panic(expected = "map() addr must be page-aligned")]
fn map_refuses_an_address_that_is_not_page_aligned() {
    let mut memory: OwnedMemory = OwnedMemory::new();
    let _ = memory.map(PAGE + 1, PAGE as usize, Permission::READ);
}

#[test]
#[should_panic(expected = "unmap() size must be page-aligned")]
fn unmap_refuses_a_size_that_is_not_page_aligned() {
    let mut memory = owned_with_region(PAGE, PAGE as usize, Permission::READ);
    let _ = memory.unmap(PAGE, 1);
}

#[test]
#[should_panic(expected = "protect() size must > 0")]
fn protect_refuses_a_zero_size() {
    let mut memory = owned_with_region(PAGE, PAGE as usize, Permission::READ);
    let _ = memory.protect(PAGE, 0, Permission::ALL);
}
