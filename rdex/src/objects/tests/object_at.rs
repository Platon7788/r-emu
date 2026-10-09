//! `Census::object_at` (task FACTS20): the order the census keeps its
//! objects in, each object's extent, and the lookup over them — a hit at a
//! start, inside, at the last byte, a miss at the end and in a gap, and the
//! innermost object where extents overlap.

use super::*;

/// One object: a global at `global` (one vptr, so its extent is its vptr
/// word), and in a busy block of `0x40` bytes at `obj` an owner with two
/// vptrs (its extent is the block) holding a member at `obj + 0x20` (its
/// extent is its vptr word, inside the owner's).
#[test]
fn the_census_keeps_its_objects_in_start_order_and_object_at_finds_the_innermost() {
    let primary = 0x10_0000u64;
    let second = 0x10_0010u64;
    let member = 0x10_0100u64;
    let global = 0x20_0000u64;
    let obj = 0x40_0000u64;
    let mut bytes = vec![0u8; 0x40];
    bytes[0..8].copy_from_slice(&primary.to_le_bytes());
    bytes[0x10..0x18].copy_from_slice(&second.to_le_bytes());
    bytes[0x20..0x28].copy_from_slice(&member.to_le_bytes());
    bytes[0x28] = 1;
    let mut image = vec![0u8; 0x40];
    image[0..8].copy_from_slice(&member.to_le_bytes());
    image[8] = 1;
    // Listed out of address order: the census's order is its own.
    let regions = [(obj, bytes.as_slice()), (global, image.as_slice())];
    let mut prepared = Prepared::from_heads(vec![
        head(primary, primary, 0, 2),
        head(second, primary, 0x10, 2),
        head(member, member, 0, 1),
    ]);
    prepared
        .spans
        .push(ImageSpan::new(global, global + 0x1000, false, true));
    let walked = heaps(vec![block(obj, 0x40, BlockState::Busy)]);
    let census = run_certified(&regions, &walked, &prepared, &OwnedMemory::new());

    // The order: ascending by (start, width).
    let shape: Vec<(u64, u64, &str, &str)> = census
        .objects
        .iter()
        .map(|o| (o.start, o.end, o.location.name(), o.extent.name()))
        .collect();
    assert_eq!(
        shape,
        vec![
            (global, global + 8, "global", "vptrs"),
            (obj, obj + 0x40, "heap", "block"),
            (obj + 0x20, obj + 0x28, "embedded", "vptrs"),
        ],
        "{:?}",
        census.objects
    );
    assert!(census.objects.is_sorted_by_key(|o| (o.start, o.width)));

    let at = |addr: u64| census.object_at(addr).map(|o| o.start);
    // The global: a hit at its start and at its last byte, a miss at its end.
    assert_eq!(at(global), Some(global));
    assert_eq!(at(global + 7), Some(global));
    assert_eq!(at(global + 8), None, "its end, and the gap after it");
    assert_eq!(at(global - 1), None, "below every object");
    assert_eq!(at(obj - 1), None, "the gap before the block");
    // The owner: its start, inside it, its last byte, its end.
    assert_eq!(at(obj), Some(obj));
    assert_eq!(at(obj + 0x10), Some(obj), "its second vptr");
    assert_eq!(at(obj + 0x3f), Some(obj), "the block's last byte");
    assert_eq!(at(obj + 0x40), None, "the block's end");
    // The member inside it: the innermost object answers, and past the
    // member's extent the owner does again.
    assert_eq!(at(obj + 0x20), Some(obj + 0x20));
    assert_eq!(at(obj + 0x27), Some(obj + 0x20));
    assert_eq!(at(obj + 0x28), Some(obj));
    assert_eq!(at(0), None);
    assert_eq!(at(u64::MAX), None);
}

/// A hand-made object `[start, end)` of `width`, for the index alone.
fn object(width: u8, start: u64, end: u64) -> ReportedObject {
    ReportedObject {
        width,
        start,
        state: ObjectState::Live,
        tier: ObjectTier::Candidate,
        location: ObjectLocation::Heap,
        class_vftable: 0,
        exactness: ClassExactness::AtLeast,
        proofs: Vec::new(),
        lifecycle: None,
        end,
        extent: ObjectExtent::Vptrs,
    }
}

fn census_of(objects: Vec<ReportedObject>) -> Census {
    Census {
        status: CensusStatus::Ok,
        candidates: 0,
        unverified: 0,
        objects,
        words: Vec::new(),
        refusals: Vec::new(),
        undecided: Vec::new(),
        type_descriptors: Vec::new(),
        seed_steps: 0,
        types_open: Vec::new(),
        stack_bases: BTreeMap::new(),
        index: ObjectIndex::default(),
    }
    .indexed()
}

/// Every overlap shape the documented rule decides: nesting three deep, two
/// widths at one start (the narrower, first in the census's order, wins),
/// a partial overlap (the later start wins where both hold the address), and
/// two objects that touch (the end is exclusive).
#[test]
fn overlapping_objects_answer_the_greatest_start_then_the_census_order() {
    let census = census_of(vec![
        object(8, 0x1000, 0x1100),
        object(8, 0x1010, 0x1080),
        object(4, 0x1020, 0x1028),
        object(8, 0x1020, 0x1030),
        object(8, 0x2000, 0x2010),
        object(8, 0x2008, 0x2020),
        object(8, 0x2020, 0x2028),
    ]);
    let at = |addr: u64| census.object_at(addr).map(|o| (o.start, o.width));
    assert_eq!(at(0x0fff), None);
    assert_eq!(at(0x1000), Some((0x1000, 8)));
    assert_eq!(at(0x100f), Some((0x1000, 8)));
    assert_eq!(at(0x1010), Some((0x1010, 8)));
    assert_eq!(
        at(0x1020),
        Some((0x1020, 4)),
        "two widths at one start: the first in order"
    );
    assert_eq!(at(0x1027), Some((0x1020, 4)));
    assert_eq!(
        at(0x1028),
        Some((0x1020, 8)),
        "past the 4-byte one, the 8-byte one at that start"
    );
    assert_eq!(at(0x102f), Some((0x1020, 8)));
    assert_eq!(at(0x1030), Some((0x1010, 8)), "back to the middle one");
    assert_eq!(at(0x1080), Some((0x1000, 8)), "back to the outermost");
    assert_eq!(at(0x10ff), Some((0x1000, 8)));
    assert_eq!(at(0x1100), None);
    assert_eq!(at(0x1fff), None, "a gap");
    assert_eq!(at(0x2007), Some((0x2000, 8)));
    assert_eq!(
        at(0x2008),
        Some((0x2008, 8)),
        "a partial overlap: the later start"
    );
    assert_eq!(at(0x200f), Some((0x2008, 8)));
    assert_eq!(at(0x201f), Some((0x2008, 8)));
    assert_eq!(
        at(0x2020),
        Some((0x2020, 8)),
        "touching: the end is exclusive"
    );
    assert_eq!(at(0x2028), None);
    // The index is disjoint and ascending, and a census with no object
    // answers nothing.
    assert!(
        census
            .index
            .segments
            .windows(2)
            .all(|w| w[0].1 <= w[1].0 && w[0].0 < w[0].1)
    );
    assert_eq!(census_of(Vec::new()).object_at(0x1000), None);
}

/// A caller that edits `objects` after the census gets, at worst, a miss:
/// never an object that does not hold the address.
#[test]
fn an_edited_object_list_never_answers_an_object_that_does_not_hold_the_address() {
    let mut census = census_of(vec![object(8, 0x1000, 0x1010), object(8, 0x2000, 0x2010)]);
    census.objects.remove(0);
    assert_eq!(census.object_at(0x1000), None);
    assert_eq!(census.object_at(0x2000), None);
}

// The FACTS20 mutation sweep's survivors in the index and the lookup: each
// test below names the mutant it was written against.

/// An object whose extent is empty (`start == end`, which only a hand-made
/// object can have) is in no segment: it neither answers at its start nor
/// hides the object around it. Against `<` with `<=` in `ObjectIndex::of`,
/// under which it opened at its start and, closed before it opened, never
/// left the active set, naming itself from there to the container's end.
#[test]
fn an_empty_extent_is_in_no_segment_and_hides_nothing() {
    let census = census_of(vec![object(8, 0x1000, 0x2000), object(8, 0x1800, 0x1800)]);
    assert_eq!(census.index.segments, vec![(0x1000, 0x2000, 0)]);
    let at = |addr: u64| census.object_at(addr).map(|o| o.start);
    assert_eq!(at(0x17ff), Some(0x1000));
    assert_eq!(at(0x1800), Some(0x1000));
    assert_eq!(at(0x1fff), Some(0x1000));
}

/// Adjacent segments name different objects: where a boundary inside an
/// object changes nothing (an earlier-starting object ends inside a later
/// one), the two pieces are one segment. Against the merge guard
/// `last.1 == at && last.2 == index` replaced with `false`, and its
/// `last.1 == at` with `!=`, under which every boundary cut a segment.
#[test]
fn a_boundary_that_changes_no_answer_cuts_no_segment() {
    let census = census_of(vec![object(8, 0x1000, 0x1100), object(8, 0x1080, 0x1200)]);
    assert_eq!(
        census.index.segments,
        vec![(0x1000, 0x1080, 0), (0x1080, 0x1200, 1)],
        "0x1100, where the first ends inside the second, is not a cut"
    );
    let census = census_of(vec![
        object(8, 0x2000, 0x2010),
        object(8, 0x2008, 0x2020),
        object(8, 0x1000, 0x1100),
        object(8, 0x0800, 0x1050),
    ]);
    assert!(
        census
            .index
            .segments
            .windows(2)
            .all(|w| !(w[0].1 == w[1].0 && w[0].2 == w[1].2)),
        "{:?}",
        census.index.segments
    );
}

/// A segment is `[from, to)`: the index names nothing at a segment's end
/// when a gap follows it. Against `<` with `<=` in `ObjectIndex::at`, which
/// `object_at`'s own check hides for an unedited census (the object named
/// ends there too) and an edited one shows.
#[test]
fn a_segment_does_not_hold_its_end() {
    let census = census_of(vec![object(8, 0x1000, 0x1010), object(8, 0x2000, 0x2010)]);
    assert_eq!(census.index.at(0x100f), Some(0));
    assert_eq!(census.index.at(0x1010), None);
    assert_eq!(census.index.at(0x2010), None);
    // An extent widened after indexing still answers only inside the
    // segment the index was built with.
    let mut census = census;
    census.objects[0].end = 0x1800;
    assert_eq!(census.object_at(0x1010), None);
}

/// `object_at` answers only an object that holds the address, also when
/// the list was edited after indexing: an extent shrunk to `0x1008` is a
/// miss at `0x1008`, its new end, and still a hit below it. Against `<`
/// with `<=` in `Census::object_at`.
#[test]
fn an_extent_shrunk_after_indexing_is_a_miss_at_its_new_end() {
    let mut census = census_of(vec![object(8, 0x1000, 0x1010)]);
    census.objects[0].end = 0x1008;
    assert_eq!(census.object_at(0x1007).map(|o| o.start), Some(0x1000));
    assert_eq!(census.object_at(0x1008), None);
}
