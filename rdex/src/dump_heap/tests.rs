//! The heap walker over synthetic heaps built as plain data (task K1).
//!
//! A [`Model`] is a heap described as data: its width, its key, its blocks
//! (size, state, unused bytes) and where an uncommitted range sits. It is
//! laid out into [`Synthetic`] memory exactly as the NT heap lays one out
//! (the offsets are the layout table's), with a TEB, a PEB and an `ntdll`
//! whose data holds the heap list. The walk must give back the model; a
//! structured fault (a checksum, a size, a back-link, a cycle) must be a
//! refusal that names it, with every block before it still reported and
//! nothing after it guessed.

use proptest::prelude::*;

use super::layout::{NT_26200_X64, NT_26200_X86, NtLayout, USERDATA_SIGNATURE};
use super::mem::Synthetic;
use super::nt::{Entry, encode};
use super::{
    BlockState, Discovery, DumpHeaps, HeapGapKind, HeapRefusalReason, HeapWidth, InternalKind,
    walk_bytes,
};

/// What a block of the model is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Busy, with this many unused bytes past the user's.
    Busy(u8),
    Free,
    /// The heap's own block (flag 0x08).
    Allocator,
}

#[derive(Debug, Clone)]
struct ModelBlock {
    units: u16,
    kind: Kind,
}

/// A structured fault, applied to block `at` (modulo the block count).
#[derive(Debug, Clone, Copy)]
enum Fault {
    /// Its checksum byte is off by one.
    Checksum(usize),
    /// Its `PreviousSize` is off by one.
    PreviousSize(usize),
    /// Its size runs past the segment.
    Oversize(usize),
    /// Its header is captured as zeros.
    Zeroed(usize),
}

#[derive(Debug, Clone)]
struct Model {
    width: HeapWidth,
    key: [u8; 8],
    blocks: Vec<ModelBlock>,
    /// An uncommitted range of this many pages after block `.0`.
    ucr: Option<(usize, u64)>,
    fault: Option<Fault>,
    /// Make the segment list a cycle that never returns to its head.
    cyclic_segments: bool,
}

const HEAP32: u64 = 0x0100_0000;
const HEAP64: u64 = 0x0000_0200_0000_0000;
const NTDLL32: u64 = 0x7700_0000;
const NTDLL64: u64 = 0x0000_7ffe_0000_0000;
const TEB32: u64 = 0x0030_0000;
const TEB64: u64 = 0x0000_00e0_0000_0000;
const UCR_PAGE32: u64 = 0x0200_0000;
const UCR_PAGE64: u64 = 0x0000_0300_0000_0000;

fn layout_of(width: HeapWidth) -> &'static NtLayout {
    match width {
        HeapWidth::Bits32 => &NT_26200_X86,
        HeapWidth::Bits64 => &NT_26200_X64,
    }
}

fn put_ptr(memory: &mut Synthetic, layout: &NtLayout, at: u64, value: u64) {
    if layout.ptr == 8 {
        memory.write(at, &value.to_le_bytes());
    } else {
        memory.write(at, &(value as u32).to_le_bytes());
    }
}

/// What laying a model out produced: the memory, the TEB, the modules,
/// and the expected blocks `(address, user_address, user_size, state)`.
struct Laid {
    memory: Synthetic,
    teb: u64,
    modules: Vec<(String, u64, u64)>,
    expected: Vec<(u64, u64, u64, BlockState)>,
    base: u64,
    /// Whether an uncommitted range was laid out.
    has_ucr: bool,
}

/// Where a model's structures go: the heap, `ntdll`, the TEB, the PEB and
/// the page holding the uncommitted-range descriptor.
#[derive(Debug, Clone, Copy)]
struct Addresses {
    heap: u64,
    ntdll: u64,
    teb: u64,
    peb: u64,
    ucr_page: u64,
}

fn addresses(width: HeapWidth) -> Addresses {
    match width {
        HeapWidth::Bits32 => Addresses {
            heap: HEAP32,
            ntdll: NTDLL32,
            teb: TEB32,
            peb: TEB32 + 0x10000,
            ucr_page: UCR_PAGE32,
        },
        HeapWidth::Bits64 => Addresses {
            heap: HEAP64,
            ntdll: NTDLL64,
            teb: TEB64,
            peb: TEB64 + 0x10000,
            ucr_page: UCR_PAGE64,
        },
    }
}

fn lay_out(model: &Model) -> Laid {
    lay_out_at(model, addresses(model.width))
}

fn lay_out_at(model: &Model, place: Addresses) -> Laid {
    let layout = layout_of(model.width);
    let g = layout.granularity;
    let (base, ntdll, teb, ucr_page) = (place.heap, place.ntdll, place.teb, place.ucr_page);
    let mut memory = Synthetic::default();
    let first = base + layout.heap_size.div_ceil(g) * g;
    // Where every block starts, and the uncommitted range.
    let mut starts = Vec::new();
    let mut at = first;
    let mut ucr: Option<(u64, u64)> = None;
    for (i, block) in model.blocks.iter().enumerate() {
        starts.push(at);
        at += u64::from(block.units) * g;
        if let Some((after, pages)) = model.ucr
            && after % model.blocks.len() == i
            && i + 1 < model.blocks.len()
        {
            let start = at;
            let end = start + pages * 0x1000;
            ucr = Some((start, end));
            at = end;
        }
    }
    let last = at;
    // The heap's memory, minus the uncommitted range.
    match ucr {
        Some((start, end)) => {
            memory.map(base, vec![0; (start - base) as usize]);
            memory.map(end, vec![0; (last - end) as usize]);
        }
        None => memory.map(base, vec![0; (last - base) as usize]),
    }
    // The _HEAP.
    memory.write(
        base + layout.signature,
        &super::layout::HEAP_SIGNATURE.to_le_bytes(),
    );
    memory.write(
        base + layout.segment_signature,
        &super::layout::SEGMENT_SIGNATURE.to_le_bytes(),
    );
    put_ptr(&mut memory, layout, base + layout.segment_heap, base);
    put_ptr(&mut memory, layout, base + layout.segment_base, base);
    put_ptr(
        &mut memory,
        layout,
        base + layout.segment_first_entry,
        first,
    );
    put_ptr(
        &mut memory,
        layout,
        base + layout.segment_last_valid_entry,
        last,
    );
    memory.write(
        base + layout.encode_flag_mask,
        &super::layout::ENCODE_HEADERS.to_le_bytes(),
    );
    memory.write(base + layout.encoding + layout.entry_code, &model.key);
    // The segment list: the heap is its own first segment.
    let head = base + layout.segment_list;
    let node = base + layout.segment_list_entry;
    if model.cyclic_segments {
        // head -> node -> node -> ...: never back to the head.
        put_ptr(&mut memory, layout, head, node);
        put_ptr(&mut memory, layout, head + layout.ptr, node);
        put_ptr(&mut memory, layout, node, node);
        put_ptr(&mut memory, layout, node + layout.ptr, head);
    } else {
        put_ptr(&mut memory, layout, head, node);
        put_ptr(&mut memory, layout, head + layout.ptr, node);
        put_ptr(&mut memory, layout, node, head);
        put_ptr(&mut memory, layout, node + layout.ptr, head);
    }
    // The segment's uncommitted ranges: an empty list, or one descriptor.
    let ucr_head = base + layout.segment_ucr_list;
    match ucr {
        Some((start, end)) => {
            memory.map(ucr_page, vec![0; 0x1000]);
            let link = ucr_page + layout.ucr_segment_entry;
            put_ptr(&mut memory, layout, ucr_head, link);
            put_ptr(&mut memory, layout, ucr_head + layout.ptr, link);
            put_ptr(&mut memory, layout, link, ucr_head);
            put_ptr(&mut memory, layout, link + layout.ptr, ucr_head);
            put_ptr(&mut memory, layout, ucr_page + layout.ucr_address, start);
            put_ptr(&mut memory, layout, ucr_page + layout.ucr_size, end - start);
        }
        None => {
            put_ptr(&mut memory, layout, ucr_head, ucr_head);
            put_ptr(&mut memory, layout, ucr_head + layout.ptr, ucr_head);
        }
    }
    // An empty virtual-block list.
    let virtual_head = base + layout.virtual_allocd_blocks;
    put_ptr(&mut memory, layout, virtual_head, virtual_head);
    put_ptr(&mut memory, layout, virtual_head + layout.ptr, virtual_head);
    // The blocks.
    let mut expected = Vec::new();
    let mut previous: Option<u16> = None;
    for (i, (block, &start)) in model.blocks.iter().zip(&starts).enumerate() {
        let (flags, unused) = match block.kind {
            Kind::Busy(unused) => (1, unused),
            Kind::Free => (0, 0),
            Kind::Allocator => (9, 1),
        };
        let mut entry = Entry {
            size: block.units,
            flags,
            small_tag: 0,
            previous_size: previous.unwrap_or(0),
            segment_offset: 0,
            unused,
        };
        let after_ucr = ucr.is_some_and(|(_, end)| end == start);
        if after_ucr {
            entry.previous_size = 0x77;
        }
        let size = u64::from(block.units) * g;
        let mut raw = encode(entry, Some(model.key));
        let fault_here = |k: usize| k % model.blocks.len() == i;
        match model.fault {
            Some(Fault::Checksum(k)) if fault_here(k) => raw[3] ^= 1,
            Some(Fault::PreviousSize(k)) if fault_here(k) && i > 0 && !after_ucr => {
                entry.previous_size = entry.previous_size.wrapping_add(1);
                raw = encode(entry, Some(model.key));
            }
            Some(Fault::Oversize(k)) if fault_here(k) => {
                entry.size = entry.size.saturating_add(0x7000);
                raw = encode(entry, Some(model.key));
            }
            Some(Fault::Zeroed(k)) if fault_here(k) => raw = [0; 8],
            _ => {}
        }
        memory.write(start + layout.entry_code, &raw);
        let (user_address, user_size, state) = match block.kind {
            Kind::Busy(unused) => (start + g, size - u64::from(unused), BlockState::Busy),
            Kind::Free => (start + 2 * g, size - 2 * g, BlockState::Free),
            Kind::Allocator => (
                start + g,
                size - g,
                BlockState::Internal(InternalKind::Allocator),
            ),
        };
        expected.push((start, user_address, user_size, state));
        previous = Some(block.units);
    }
    // TEB, PEB, ntdll with the heap list in its writable section.
    let peb = place.peb;
    memory.map(teb, vec![0; 0x1000]);
    memory.map(peb, vec![0; 0x1000]);
    let (self_at, peb_at, heap_at) = if layout.ptr == 8 {
        (0x30, 0x60, 0x30)
    } else {
        (0x18, 0x30, 0x18)
    };
    put_ptr(&mut memory, layout, teb + self_at, teb);
    put_ptr(&mut memory, layout, teb + peb_at, peb);
    put_ptr(&mut memory, layout, peb + heap_at, base);
    memory.map(ntdll, vec![0; 0x3000]);
    memory.write(ntdll, b"MZ");
    memory.write(ntdll + 0x3c, &0x80u32.to_le_bytes());
    memory.write(ntdll + 0x80, b"PE\0\0");
    let machine: u16 = if layout.ptr == 8 { 0x8664 } else { 0x014c };
    memory.write(ntdll + 0x84, &machine.to_le_bytes());
    memory.write(ntdll + 0x86, &1u16.to_le_bytes());
    let optional: u16 = if layout.ptr == 8 { 0xf0 } else { 0xe0 };
    memory.write(ntdll + 0x94, &optional.to_le_bytes());
    let section = ntdll + 0x98 + u64::from(optional);
    memory.write(section, b".data\0\0\0");
    memory.write(section + 8, &0x1000u32.to_le_bytes());
    memory.write(section + 12, &0x2000u32.to_le_bytes());
    memory.write(section + 36, &0xC000_0040u32.to_le_bytes());
    let list_head = ntdll + 0x2100;
    let descriptor = ntdll + 0x2200;
    put_ptr(&mut memory, layout, list_head, descriptor);
    put_ptr(&mut memory, layout, list_head + layout.ptr, descriptor);
    put_ptr(&mut memory, layout, descriptor, list_head);
    put_ptr(&mut memory, layout, descriptor + layout.ptr, list_head);
    put_ptr(&mut memory, layout, descriptor + 2 * layout.ptr, base);
    Laid {
        memory,
        teb,
        modules: vec![(
            "C:\\Windows\\System32\\ntdll.dll".to_string(),
            ntdll,
            0x3000,
        )],
        expected,
        base,
        has_ucr: ucr.is_some(),
    }
}

fn walk(laid: &Laid) -> DumpHeaps {
    walk_bytes(&laid.memory, Some(laid.teb), &laid.modules)
}

fn reported(heaps: &DumpHeaps, base: u64) -> Vec<(u64, u64, u64, BlockState)> {
    let heap = heaps
        .heaps
        .iter()
        .find(|h| h.base == base)
        .expect("the model's heap is found");
    heap.blocks
        .iter()
        .map(|b| (b.address, b.user_address, b.user_size, b.state))
        .collect()
}

fn model_block(g_units_max: u16) -> impl Strategy<Value = ModelBlock> {
    (2u16..g_units_max, 0u8..3, 0u8..=255).prop_map(|(units, kind, unused)| {
        let kind = match kind {
            0 => Kind::Busy(8 + unused % 8),
            1 => Kind::Free,
            _ => Kind::Allocator,
        };
        ModelBlock { units, kind }
    })
}

fn model(fault: bool) -> impl Strategy<Value = Model> {
    (
        prop_oneof![Just(HeapWidth::Bits32), Just(HeapWidth::Bits64)],
        any::<[u8; 8]>(),
        prop::collection::vec(model_block(64), 1..40),
        prop::option::of((0usize..40, 1u64..4)),
        0usize..40,
        0u8..4,
    )
        .prop_map(move |(width, key, blocks, ucr, at, which)| Model {
            width,
            key,
            blocks,
            ucr,
            fault: fault.then_some(match which {
                0 => Fault::Checksum(at),
                1 => Fault::PreviousSize(at),
                2 => Fault::Oversize(at),
                _ => Fault::Zeroed(at),
            }),
            cyclic_segments: false,
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// A well-formed heap walks back to exactly its model.
    #[test]
    fn a_synthetic_heap_walks_back_to_its_model(model in model(false)) {
        let laid = lay_out(&model);
        let heaps = walk(&laid);
        let heap = heaps.heaps.iter().find(|h| h.base == laid.base).expect("found");
        prop_assert_eq!(heap.discovery, Discovery::HeapList);
        prop_assert_eq!(heaps.heaps.len(), 1, "only the modelled heap");
        prop_assert!(heap.refusals.is_empty(), "refusals: {:?}", heap.refusals);
        prop_assert_eq!(reported(&heaps, laid.base), laid.expected.clone());
        let uncommitted = heap.gaps.iter().filter(|g| g.kind == HeapGapKind::Uncommitted).count();
        prop_assert_eq!(uncommitted, usize::from(laid.has_ucr));
    }

    /// A structured fault is a refusal that names it; every block before it
    /// is reported as modelled, and no block the model does not have is
    /// reported busy or free.
    #[test]
    fn a_fault_is_refused_by_name_and_nothing_after_it_is_guessed(model in model(true)) {
        let laid = lay_out(&model);
        let heaps = walk(&laid);
        let heap = heaps.heaps.iter().find(|h| h.base == laid.base).expect("found");
        let got = reported(&heaps, laid.base);
        for block in &got {
            prop_assert!(laid.expected.contains(block), "a block the model does not have: {:?}", block);
        }
        // The blocks before the faulty one are all there.
        let faulty = match model.fault.expect("a fault") {
            Fault::Checksum(k) | Fault::PreviousSize(k) | Fault::Oversize(k) | Fault::Zeroed(k) => k % model.blocks.len(),
        };
        for expected in &laid.expected[..faulty] {
            prop_assert!(got.contains(expected), "a block before the fault is missing: {:?}", expected);
        }
        // A fault that changed the bytes is named (a previous-size fault on
        // the first block, or right after the uncommitted range, changes
        // nothing the walk checks).
        if got.len() < laid.expected.len() {
            prop_assert!(!heap.refusals.is_empty());
        }
        for refusal in &heap.refusals {
            prop_assert!(matches!(
                refusal.reason,
                HeapRefusalReason::HeaderChecksum
                    | HeapRefusalReason::PreviousSizeMismatch
                    | HeapRefusalReason::BlockPastSegmentEnd
                    | HeapRefusalReason::ZeroFilled
            ) || (faulty == 0 && refusal.reason == HeapRefusalReason::UnknownLayout), "an unexpected refusal: {:?}", refusal);
        }
    }
}

fn plain(width: HeapWidth) -> Model {
    Model {
        width,
        key: [0x5a, 0xa5, 0x3c, 0xc3, 0x11, 0x22, 0x33, 0x44],
        blocks: vec![
            ModelBlock {
                units: 4,
                kind: Kind::Busy(8),
            },
            ModelBlock {
                units: 6,
                kind: Kind::Free,
            },
            ModelBlock {
                units: 3,
                kind: Kind::Busy(12),
            },
        ],
        ucr: None,
        fault: None,
        cyclic_segments: false,
    }
}

#[test]
fn a_segment_list_that_never_returns_is_refused_and_bounded() {
    for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
        let mut model = plain(width);
        model.cyclic_segments = true;
        let laid = lay_out(&model);
        let heaps = walk(&laid);
        let heap = heaps
            .heaps
            .iter()
            .find(|h| h.base == laid.base)
            .expect("found");
        assert!(
            heap.refusals
                .iter()
                .any(|r| r.reason == HeapRefusalReason::ListBroken),
            "{:?}",
            heap.refusals
        );
    }
}

#[test]
fn a_heap_whose_signature_is_elsewhere_is_an_unknown_layout_not_a_walk() {
    for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
        let mut laid = lay_out(&plain(width));
        let layout = layout_of(width);
        // Another build's layout: the signature moved by one pointer.
        laid.memory.write(laid.base + layout.signature, &[0; 4]);
        laid.memory.write(
            laid.base + layout.signature + layout.ptr,
            &super::layout::HEAP_SIGNATURE.to_le_bytes(),
        );
        let heaps = walk(&laid);
        let heap = heaps.heaps.iter().find(|h| h.base == laid.base);
        // The list no longer validates, so the heap comes from the PEB.
        let heap = heap.expect("the process heap is still named by the PEB");
        assert!(heap.blocks.is_empty());
        assert_eq!(heap.layout, None);
        assert!(
            heap.refusals
                .iter()
                .any(|r| r.reason == HeapRefusalReason::UnknownLayout)
        );
    }
}

#[test]
fn a_heap_captured_as_zeros_is_zero_filled_not_unknown() {
    let mut laid = lay_out(&plain(HeapWidth::Bits32));
    let size = NT_26200_X86.heap_size as usize;
    laid.memory.write(laid.base, &vec![0; size]);
    let heaps = walk(&laid);
    let heap = heaps
        .heaps
        .iter()
        .find(|h| h.base == laid.base)
        .expect("named by the PEB");
    assert!(
        heap.refusals
            .iter()
            .any(|r| r.reason == HeapRefusalReason::ZeroFilled)
    );
    assert!(heap.blocks.is_empty());
}

#[test]
fn block_at_finds_the_block_and_its_heap() {
    let laid = lay_out(&plain(HeapWidth::Bits64));
    let heaps = walk(&laid);
    for &(address, user, _, state) in &laid.expected {
        let (heap, block) = heaps.block_at(user).expect("a block");
        assert_eq!(heap.base, laid.base);
        assert_eq!((block.address, block.state), (address, state));
    }
    assert!(heaps.block_at(laid.base - 1).is_none());
}

#[test]
fn the_world_of_a_teb_is_read_from_its_self_pointer() {
    // A WOW64 pair: TEB64, and the TEB32 0x2000 above it.
    let mut memory = Synthetic::default();
    let teb64 = 0x0050_0000u64;
    let teb32 = teb64 + 0x2000;
    memory.map(teb64, vec![0; 0x3000]);
    memory.write(teb64 + 0x30, &teb64.to_le_bytes());
    memory.write(teb64 + 0x60, &0x0060_0000u64.to_le_bytes());
    memory.write(teb32 + 0x18, &(teb32 as u32).to_le_bytes());
    memory.write(teb32 + 0x30, &0x0061_0000u32.to_le_bytes());
    for given in [teb64, teb32] {
        let worlds = super::discover::worlds(&memory, given);
        assert_eq!(worlds.len(), 2, "from {given:#x}");
        assert_eq!(
            (worlds[0].width, worlds[0].peb),
            (HeapWidth::Bits32, 0x0061_0000)
        );
        assert_eq!(
            (worlds[1].width, worlds[1].peb),
            (HeapWidth::Bits64, 0x0060_0000)
        );
    }
}

/// The LFH key: the one most subsegments yield.
mod lfh_key {
    use super::super::lfh::{Sub, derive_key};
    use super::*;

    fn sub(layout: &'static NtLayout, user_blocks: u64, count: u16, units: u16, key: u32) -> Sub {
        let lfh = 0x0123_0000u64;
        let mut s = Sub {
            heap: 0,
            block: 0,
            layout,
            user_blocks,
            container_end: u64::MAX,
            subsegment: 0,
            lfh,
            block_units: units,
            block_count: count,
            encoded: 0,
        };
        let offsets =
            (s.first_offset() as u32) | (((u64::from(units) * layout.granularity) as u32) << 16);
        s.encoded = offsets ^ key ^ (user_blocks as u32) ^ (lfh as u32);
        s
    }

    #[test]
    fn the_key_most_subsegments_yield_is_found_and_a_dissenter_does_not_block_it() {
        let key = 0xdead_beef;
        let mut subs: Vec<Sub> = (0..6)
            .map(|i| {
                sub(
                    &NT_26200_X86,
                    0x0200_0000 + i * 0x1_0000,
                    20 + i as u16,
                    3 + i as u16,
                    key,
                )
            })
            .collect();
        assert_eq!(derive_key(&subs), Some((key, 6)));
        subs[2].encoded ^= 0x10; // one subsegment's first offset is not the rule's
        assert_eq!(derive_key(&subs), Some((key, 5)));
    }

    #[test]
    fn a_tie_of_two_and_two_is_not_a_key_and_one_subsegment_is_its_own_key() {
        let at = |i: u64, key| sub(&NT_26200_X64, 0x0200_0000 + i * 0x1_0000, 30, 4, key);
        let tie = [at(0, 1), at(1, 1), at(2, 2), at(3, 2)];
        assert_eq!(derive_key(&tie), None);
        assert_eq!(derive_key(&[at(0, 7)]), Some((7, 1)));
        // One subsegment yields a key, the other none (a stride no u16
        // holds): one vote of two is not agreement.
        let mut wide = at(1, 7);
        wide.block_units = 0x2000;
        assert_eq!(derive_key(&[at(0, 7), wide]), None);
    }

    #[test]
    fn a_tie_is_not_a_key() {
        let a = sub(&NT_26200_X64, 0x0200_0000, 30, 4, 0x1111_1111);
        let b = sub(&NT_26200_X64, 0x0300_0000, 30, 4, 0x2222_2222);
        assert_eq!(derive_key(&[a, b]), None);
        assert_eq!(derive_key(&[]), None);
    }

    #[test]
    fn the_user_data_signature_is_the_one_the_heap_writes() {
        assert_eq!(USERDATA_SIGNATURE, 0xF0E0_D0C0);
    }
}

/// The fuzz target's seeds for the heap branch of `minidump_streams`
/// (selector 6): a synthetic heap of each width laid out in one region at
/// the oracle's base, preceded by the TEB's and `ntdll`'s offsets. Written
/// by `RDEX_WRITE_HEAP_SEEDS=1`; otherwise the test checks that the committed
/// seeds are what it would write and that each walks to its model.
#[test]
fn the_heap_seeds_of_the_streams_fuzz_target_walk_to_their_models() {
    const BASE: u64 = 0x1000_0000; // fuzz_oracles::secondary::HEAP_REGION_BASE
    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fuzz_seeds")
        .join("minidump_streams");
    for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
        let mut model = plain(width);
        model.ucr = Some((1, 1));
        let place = Addresses {
            teb: BASE,
            peb: BASE + 0x1000,
            ntdll: BASE + 0x2000,
            ucr_page: BASE + 0x5000,
            heap: BASE + 0x8000,
        };
        let laid = lay_out_at(&model, place);
        // One region: every synthetic region copied in at its offset.
        let (last_start, last_bytes) = laid.memory.regions.iter().next_back().expect("regions");
        let size = (last_start + last_bytes.len() as u64 - BASE) as usize;
        let mut region = vec![0u8; size];
        let mut uncommitted = Vec::new();
        let mut previous_end = BASE;
        for (&start, bytes) in &laid.memory.regions {
            let offset = (start - BASE) as usize;
            region[offset..offset + bytes.len()].copy_from_slice(bytes);
            if start > previous_end && previous_end >= place.heap {
                uncommitted.push((previous_end, start));
            }
            previous_end = start + bytes.len() as u64;
        }
        let mut seed = Vec::new();
        seed.push(6u8);
        seed.extend_from_slice(&((place.teb - BASE) as u16).to_le_bytes());
        seed.extend_from_slice(&((place.ntdll - BASE) as u16).to_le_bytes());
        seed.extend_from_slice(&region);
        let name = match width {
            HeapWidth::Bits32 => "heap-x86.bin",
            HeapWidth::Bits64 => "heap-x64.bin",
        };
        let path = directory.join(name);
        if std::env::var("RDEX_WRITE_HEAP_SEEDS").as_deref() == Ok("1") {
            std::fs::write(&path, &seed).expect("writing the seed");
        }
        let committed = std::fs::read(&path).unwrap_or_else(|e| {
            panic!(
                "{}: {e}; write it with RDEX_WRITE_HEAP_SEEDS=1",
                path.display()
            )
        });
        assert_eq!(committed, seed, "{name} is not what the generator writes");
        // The one region, as the oracle maps it, walks to the model: the
        // uncommitted range is captured (as zeros) in one region, which the
        // heap's own descriptor still names.
        let regions = [(BASE, &region[..])];
        let modules = [(
            "C:\\Windows\\System32\\ntdll.dll".to_string(),
            place.ntdll,
            0x3000,
        )];
        let heaps = super::walk_regions(&regions, Some(place.teb), &modules);
        assert_eq!(reported(&heaps, laid.base), laid.expected, "{name}");
        let _ = uncommitted;
    }
}

/// The heap-list search, piece by piece (closing the mutation sweep's
/// survivors in `discover.rs`).
mod heap_list {
    use super::*;

    fn ntdll_of(width: HeapWidth) -> u64 {
        match width {
            HeapWidth::Bits32 => NTDLL32,
            HeapWidth::Bits64 => NTDLL64,
        }
    }

    /// The `.data` section header `lay_out` writes.
    fn section_header(width: HeapWidth) -> u64 {
        let optional = if width == HeapWidth::Bits64 {
            0xf0
        } else {
            0xe0
        };
        ntdll_of(width) + 0x98 + optional
    }

    /// Append a second descriptor naming `heap` after the first.
    fn second_descriptor(laid: &mut Laid, width: HeapWidth, heap: u64) {
        let layout = layout_of(width);
        let ntdll = ntdll_of(width);
        let (head, first, second) = (ntdll + 0x2100, ntdll + 0x2200, ntdll + 0x2300);
        put_ptr(&mut laid.memory, layout, head + layout.ptr, second);
        put_ptr(&mut laid.memory, layout, first, second);
        put_ptr(&mut laid.memory, layout, second, head);
        put_ptr(&mut laid.memory, layout, second + layout.ptr, first);
        put_ptr(&mut laid.memory, layout, second + 2 * layout.ptr, heap);
    }

    fn found(heaps: &DumpHeaps, base: u64) -> Option<&super::super::Heap> {
        heaps.heaps.iter().find(|h| h.base == base)
    }

    #[test]
    fn a_list_naming_one_thing_that_is_no_heap_is_not_the_heap_list() {
        for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
            let mut laid = lay_out(&plain(width));
            let junk = ntdll_of(width) + 0x2800;
            laid.memory.write(junk, &[0xab; 0x40]);
            second_descriptor(&mut laid, width, junk);
            let heaps = walk(&laid);
            assert!(
                heaps
                    .refusals
                    .iter()
                    .any(|(w, r)| *w == width && r.reason == HeapRefusalReason::HeapListNotFound),
                "{:?}",
                heaps.refusals
            );
            assert_eq!(
                found(&heaps, laid.base).map(|h| h.discovery),
                Some(Discovery::ProcessHeap)
            );
            assert!(found(&heaps, junk).is_none());
            assert_eq!(heaps.heaps.len(), 1);
        }
    }

    #[test]
    fn a_listed_heap_captured_as_zeros_keeps_the_list_and_is_refused_zero_filled() {
        for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
            let mut laid = lay_out(&plain(width));
            let zeroed = ntdll_of(width) + 0x2800;
            second_descriptor(&mut laid, width, zeroed);
            let heaps = walk(&laid);
            assert_eq!(
                found(&heaps, laid.base).map(|h| h.discovery),
                Some(Discovery::HeapList)
            );
            let heap = found(&heaps, zeroed).expect("the zeroed heap is on the list");
            assert_eq!(heap.discovery, Discovery::HeapList);
            assert!(
                heap.refusals
                    .iter()
                    .any(|r| r.reason == HeapRefusalReason::ZeroFilled)
            );
        }
    }

    #[test]
    fn a_list_head_in_the_last_two_words_of_the_section_is_found() {
        for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
            let mut laid = lay_out(&plain(width));
            let layout = layout_of(width);
            let ntdll = ntdll_of(width);
            let (old, descriptor) = (ntdll + 0x2100, ntdll + 0x2200);
            let head = ntdll + 0x3000 - 2 * layout.ptr;
            put_ptr(&mut laid.memory, layout, old, 0);
            put_ptr(&mut laid.memory, layout, old + layout.ptr, 0);
            put_ptr(&mut laid.memory, layout, head, descriptor);
            put_ptr(&mut laid.memory, layout, head + layout.ptr, descriptor);
            put_ptr(&mut laid.memory, layout, descriptor, head);
            put_ptr(&mut laid.memory, layout, descriptor + layout.ptr, head);
            let heaps = walk(&laid);
            assert_eq!(
                found(&heaps, laid.base).map(|h| h.discovery),
                Some(Discovery::HeapList)
            );
        }
    }

    #[test]
    fn a_list_in_a_section_that_is_not_writable_is_not_searched() {
        for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
            let mut laid = lay_out(&plain(width));
            laid.memory
                .write(section_header(width) + 36, &0x4000_0040u32.to_le_bytes());
            let heaps = walk(&laid);
            assert_eq!(
                found(&heaps, laid.base).map(|h| h.discovery),
                Some(Discovery::ProcessHeap)
            );
        }
    }

    #[test]
    fn the_list_in_the_second_section_is_found() {
        for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
            let mut laid = lay_out(&plain(width));
            let first = section_header(width);
            let mut header = [0u8; 40];
            assert!(super::super::mem::HeapBytes::read_into(
                &laid.memory,
                first,
                &mut header
            ));
            // The writable section moves to the second header; the first
            // names the headers' page, read-only.
            laid.memory.write(first + 40, &header);
            laid.memory.write(first + 12, &0u32.to_le_bytes());
            laid.memory.write(first + 36, &0x4000_0040u32.to_le_bytes());
            laid.memory
                .write(ntdll_of(width) + 0x86, &2u16.to_le_bytes());
            let heaps = walk(&laid);
            assert_eq!(
                found(&heaps, laid.base).map(|h| h.discovery),
                Some(Discovery::HeapList)
            );
        }
    }

    /// Two section headers naming one range are one search of it: the list
    /// is found once, not twice (which would be `HeapListAmbiguous`).
    #[test]
    fn two_headers_naming_one_section_search_it_once() {
        for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
            let mut laid = lay_out(&plain(width));
            let first = section_header(width);
            let mut header = [0u8; 40];
            assert!(super::super::mem::HeapBytes::read_into(
                &laid.memory,
                first,
                &mut header
            ));
            laid.memory.write(first + 40, &header);
            laid.memory
                .write(ntdll_of(width) + 0x86, &2u16.to_le_bytes());
            let heaps = walk(&laid);
            assert_eq!(
                found(&heaps, laid.base).map(|h| h.discovery),
                Some(Discovery::HeapList),
                "{width:?}: {:?}",
                heaps.refusals
            );
        }
    }

    #[test]
    fn a_process_heap_the_dump_does_not_carry_is_refused_not_captured() {
        for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
            let mut laid = lay_out(&plain(width));
            let layout = layout_of(width);
            let (teb, heap_at) = if layout.ptr == 8 {
                (TEB64, 0x30)
            } else {
                (TEB32, 0x18)
            };
            let missing = 0x5000_0000u64;
            put_ptr(&mut laid.memory, layout, teb + 0x10000 + heap_at, missing);
            let heaps = walk(&laid);
            let heap = found(&heaps, missing).expect("named by the PEB");
            assert!(
                heap.refusals
                    .iter()
                    .any(|r| r.reason == HeapRefusalReason::NotCaptured),
                "{:?}",
                heap.refusals
            );
        }
    }
}

/// Every refusal has its own sentence, and `blocks()` is every block.
#[test]
fn every_refusal_reason_says_what_it_is_and_blocks_lists_every_block() {
    use HeapRefusalReason::*;
    let reasons = [
        UnknownLayout,
        AmbiguousLayout,
        NotCaptured,
        ZeroFilled,
        HeaderChecksum,
        BlockSizeZero,
        UnusedBytesInvalid,
        BlockPastSegmentEnd,
        PreviousSizeMismatch,
        ListBroken,
        LimitReached,
        SegmentInvalid,
        VirtualBlockInvalid,
        SubsegmentInvalid,
        LfhKeyNotProven,
        UnsupportedHeapKind,
        NoProcessEnvironment,
        HeapListAmbiguous,
        HeapListNotFound,
        UnknownFrontEnd,
        HeapKeyNotProven,
        VsChunkInvalid,
        RangeInvalid,
        LargeTreeEncoded,
    ];
    let sentences: std::collections::BTreeSet<String> =
        reasons.iter().map(|r| r.to_string()).collect();
    assert_eq!(sentences.len(), reasons.len());
    assert!(sentences.iter().all(|s| s.len() > 20));
    let refusal = super::HeapRefusal {
        at: Some(0x10),
        reason: ZeroFilled,
    };
    assert_eq!(refusal.to_string(), format!("at 0x10: {ZeroFilled}"));
    let laid = lay_out(&plain(HeapWidth::Bits64));
    let heaps = walk(&laid);
    let total: usize = heaps.heaps.iter().map(|h| h.blocks.len()).sum();
    assert_eq!(heaps.blocks().count(), total);
    assert!(total >= 3);
}

/// An NT heap with one LFH subsegment laid out as plain data in its first
/// block (the heap's own, flag 0x08): its user blocks, `_HEAP_SUBSEGMENT`,
/// local segment info, local data and `_LFH_HEAP` (closing the mutation
/// sweep's survivors in `lfh.rs`).
mod nt_lfh {
    use super::*;

    const META32: u64 = 0x0300_0000;
    const META64: u64 = 0x0000_0400_0000_0000;
    const KEY: u32 = 0x5eed_1234;
    const COUNT: u64 = 12;
    const UNITS: u16 = 4;

    /// What to break.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Break {
        Nothing,
        LowFragHeap,
        BitmapSize,
        BackPointer,
        Buffer,
        Header,
    }

    /// The laid heap and the LFH blocks it should report:
    /// `(user_address, user_size, state)`.
    fn laid(width: HeapWidth, fault: Break) -> (Laid, Vec<(u64, u64, BlockState)>, u64) {
        let layout = layout_of(width);
        let g = layout.granularity;
        let stride = u64::from(UNITS) * g;
        let word = layout.ptr;
        let bitmap = COUNT.div_ceil(8).div_ceil(word) * word;
        let first = (layout.ud_bitmap_data + bitmap).div_ceil(g) * g;
        let container_units = ((first + COUNT * stride) / g + 2) as u16;
        let model = Model {
            width,
            key: [0x5a, 0xa5, 0x3c, 0xc3, 0x11, 0x22, 0x33, 0x44],
            blocks: vec![
                ModelBlock {
                    units: container_units,
                    kind: Kind::Allocator,
                },
                ModelBlock {
                    units: 4,
                    kind: Kind::Busy(8),
                },
            ],
            ucr: None,
            fault: None,
            cyclic_segments: false,
        };
        let mut laid = lay_out(&model);
        let base = laid.base;
        let ud = laid.expected[0].1;
        let meta = if layout.ptr == 8 { META64 } else { META32 };
        laid.memory.map(meta, vec![0; 0x1000]);
        let (lfh, ss, li, ld) = (meta, meta + 0x100, meta + 0x200, meta + 0x300);
        let m = &mut laid.memory;
        put_ptr(m, layout, base + layout.front_end_heap, lfh);
        m.write(base + layout.front_end_heap_type, &[2]);
        put_ptr(m, layout, lfh + layout.lfh_heap, base);
        put_ptr(m, layout, ud + layout.ud_sub_segment, ss);
        m.write(ud + layout.ud_signature, &USERDATA_SIGNATURE.to_le_bytes());
        let size = if fault == Break::BitmapSize {
            COUNT + 1
        } else {
            COUNT
        };
        put_ptr(m, layout, ud + layout.ud_bitmap_size, size);
        let buffer = ud + layout.ud_bitmap_data + if fault == Break::Buffer { 8 } else { 0 };
        put_ptr(m, layout, ud + layout.ud_bitmap_buffer, buffer);
        let offsets = (first as u32) | ((stride as u32) << 16);
        let encoded = offsets ^ (ud as u32) ^ (lfh as u32) ^ KEY;
        m.write(ud + layout.ud_encoded_offsets, &encoded.to_le_bytes());
        let back = if fault == Break::BackPointer {
            ud + 8
        } else {
            ud
        };
        put_ptr(m, layout, ss + layout.ss_user_blocks, back);
        put_ptr(m, layout, ss + layout.ss_local_info, li);
        put_ptr(m, layout, li + layout.lsi_local_data, ld);
        let low = if fault == Break::LowFragHeap {
            lfh + 0x10
        } else {
            lfh
        };
        put_ptr(m, layout, ld + layout.ld_low_frag_heap, low);
        m.write(ss + layout.ss_block_size, &UNITS.to_le_bytes());
        m.write(ss + layout.ss_block_count, &(COUNT as u16).to_le_bytes());
        // Blocks 0, 2, 3, 7 busy; 3 with 5 bytes past the header unused.
        let busy = [0u64, 2, 3, 7];
        let mut bits = 0u16;
        for &b in &busy {
            bits |= 1 << b;
        }
        m.write(ud + layout.ud_bitmap_data, &bits.to_le_bytes());
        let header = g;
        let mut expected = Vec::new();
        for i in 0..COUNT {
            let block = ud + first + i * stride;
            let is_busy = busy.contains(&i);
            let unused = if i == 3 {
                header - layout.entry_code + 5
            } else {
                header - layout.entry_code
            };
            let mark = if fault == Break::Header && i == 7 {
                0
            } else {
                0x80
            };
            m.write(block + layout.entry_code + 7, &[mark | unused as u8]);
            let (user, state) = if is_busy {
                (stride - unused, BlockState::Busy)
            } else {
                (stride - header, BlockState::Free)
            };
            expected.push((block + header, user, state));
        }
        (laid, expected, ss)
    }

    fn lfh_blocks(heaps: &DumpHeaps, base: u64) -> Vec<(u64, u64, BlockState)> {
        let heap = heaps.heaps.iter().find(|h| h.base == base).expect("found");
        heap.blocks
            .iter()
            .filter(|b| matches!(b.origin, super::super::BlockOrigin::Lfh { .. }))
            .map(|b| (b.user_address, b.user_size, b.state))
            .collect()
    }

    #[test]
    fn an_lfh_subsegment_walks_back_to_its_model_with_one_subsegment_s_key() {
        for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
            let (laid, expected, _) = laid(width, Break::Nothing);
            let heaps = walk(&laid);
            assert_eq!(lfh_blocks(&heaps, laid.base), expected, "{width:?}");
            let heap = heaps
                .heaps
                .iter()
                .find(|h| h.base == laid.base)
                .expect("found");
            assert!(heap.refusals.is_empty(), "{:?}", heap.refusals);
            assert_eq!(
                heap.blocks[0].state,
                BlockState::Internal(InternalKind::LfhSubsegment)
            );
        }
    }

    #[test]
    fn a_subsegment_failing_any_back_pointer_or_count_is_refused_and_not_walked() {
        for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
            for fault in [
                Break::LowFragHeap,
                Break::BitmapSize,
                Break::BackPointer,
                Break::Buffer,
                Break::Header,
            ] {
                let (laid, _, ss) = laid(width, fault);
                let heaps = walk(&laid);
                assert!(lfh_blocks(&heaps, laid.base).is_empty(), "{width:?}");
                let heap = heaps
                    .heaps
                    .iter()
                    .find(|h| h.base == laid.base)
                    .expect("found");
                assert!(
                    heap.refusals
                        .iter()
                        .any(|r| r.reason == HeapRefusalReason::SubsegmentInvalid
                            && r.at == Some(ss)),
                    "{width:?}: {:?}",
                    heap.refusals
                );
                assert_eq!(
                    heap.blocks[0].state,
                    BlockState::Internal(InternalKind::Allocator)
                );
            }
        }
    }

    /// An LFH key that cannot be proven refuses the LFH heap of that
    /// world, and only it: a second heap without a front end (found by
    /// the scan) carries no refusal.
    #[test]
    fn an_unproven_lfh_key_refuses_the_lfh_heap_and_no_other() {
        for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
            let layout = layout_of(width);
            let (mut laid, _, ss) = laid(width, Break::Nothing);
            // A block size no u16 stride holds: no subsegment yields a key.
            laid.memory
                .write(ss + layout.ss_block_size, &0x2000u16.to_le_bytes());
            let other = match width {
                HeapWidth::Bits32 => 0x0600_0000u64,
                HeapWidth::Bits64 => 0x0000_0500_0000_0000,
            };
            let second = lay_out_at(
                &plain(width),
                Addresses {
                    heap: other,
                    ntdll: other + 0x10_0000,
                    teb: other + 0x20_0000,
                    peb: other + 0x30_0000,
                    ucr_page: other + 0x40_0000,
                },
            );
            let region = second.memory.regions[&other].clone();
            laid.memory.map(other, region);
            let heaps = walk(&laid);
            let lfh = heaps
                .heaps
                .iter()
                .find(|h| h.base == laid.base)
                .expect("found");
            assert!(
                lfh.refusals
                    .iter()
                    .any(|r| r.reason == HeapRefusalReason::LfhKeyNotProven),
                "{width:?}: {:?}",
                lfh.refusals
            );
            let plain_heap = heaps
                .heaps
                .iter()
                .find(|h| h.base == other)
                .expect("scanned");
            assert_eq!(plain_heap.discovery, Discovery::SignatureScan);
            assert!(plain_heap.refusals.is_empty(), "{:?}", plain_heap.refusals);
        }
    }

    #[test]
    fn layout_family_names_are_stable() {
        use super::super::LayoutFamily;
        assert_eq!(LayoutFamily::Nt26200.name(), "nt-10.0.26200");
        assert_eq!(LayoutFamily::Segment26200.name(), "segment-10.0.26200");
    }
}

/// The NT walker's edges (closing the mutation sweep's survivors in
/// `nt.rs`): each field the layout validation reads, an unencoded heap,
/// a second segment that is not one, and every way a list node ends.
mod nt_edges {
    use super::*;

    const META32: u64 = 0x0300_0000;
    const META64: u64 = 0x0000_0400_0000_0000;

    fn meta(width: HeapWidth) -> u64 {
        if width == HeapWidth::Bits64 {
            META64
        } else {
            META32
        }
    }

    fn heap_of(heaps: &DumpHeaps, base: u64) -> &super::super::Heap {
        heaps.heaps.iter().find(|h| h.base == base).expect("found")
    }

    #[test]
    fn each_field_the_layout_check_reads_is_needed() {
        for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
            let layout = layout_of(width);
            let base = lay_out(&plain(width)).base;
            let first = base + layout.heap_size.div_ceil(layout.granularity) * layout.granularity;
            let breaks: [(u64, u64); 6] = [
                (layout.signature, 0x1234),
                (layout.segment_signature, 0x1234),
                (layout.segment_heap, base + 0x10),
                (layout.segment_base, base + 0x10),
                // FirstEntry at or below the heap, or at LastValidEntry.
                (layout.segment_first_entry, base),
                (layout.segment_first_entry, base + 0x1000_0000),
            ];
            for (offset, value) in breaks {
                let mut laid = lay_out(&plain(width));
                if offset == layout.signature || offset == layout.segment_signature {
                    laid.memory
                        .write(base + offset, &(value as u32).to_le_bytes());
                } else {
                    put_ptr(&mut laid.memory, layout, base + offset, value);
                }
                let heaps = walk(&laid);
                let heap = heap_of(&heaps, base);
                assert!(heap.blocks.is_empty(), "{width:?} {offset:#x}");
                assert!(
                    heap.refusals
                        .iter()
                        .any(|r| r.reason == HeapRefusalReason::UnknownLayout),
                    "{width:?} {offset:#x}: {:?}",
                    heap.refusals
                );
            }
            // A first header of size zero, its checksum good: not a layout.
            let mut laid = lay_out(&plain(width));
            let zero = Entry {
                size: 0,
                flags: 1,
                small_tag: 0,
                previous_size: 0,
                segment_offset: 0,
                unused: 8,
            };
            let key = plain(width).key;
            laid.memory
                .write(first + layout.entry_code, &encode(zero, Some(key)));
            let heaps = walk(&laid);
            let heap = heap_of(&heaps, base);
            assert!(
                heap.refusals
                    .iter()
                    .any(|r| r.reason == HeapRefusalReason::UnknownLayout)
            );
        }
    }

    #[test]
    fn an_unencoded_heap_walks_with_its_headers_as_they_are() {
        for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
            let layout = layout_of(width);
            let model = plain(width);
            let mut laid = lay_out(&model);
            laid.memory
                .write(laid.base + layout.encode_flag_mask, &0u32.to_le_bytes());
            for &(address, ..) in &laid.expected.clone() {
                let at = address + layout.entry_code;
                let mut raw = [0u8; 8];
                assert!(super::super::mem::HeapBytes::read_into(
                    &laid.memory,
                    at,
                    &mut raw
                ));
                for (b, k) in raw.iter_mut().zip(model.key) {
                    *b ^= k;
                }
                raw[3] = 0x77; // a tag index, not a checksum, when unencoded
                laid.memory.write(at, &raw);
            }
            let heaps = walk(&laid);
            assert_eq!(reported(&heaps, laid.base), laid.expected, "{width:?}");
        }
    }

    /// A second segment on the heap's list, at the meta page, with the
    /// fields given; its first block range is `[first, last)`.
    fn with_second_segment(
        width: HeapWidth,
        signature: u32,
        owner_is_heap: bool,
        first: impl Fn(u64, u64) -> (u64, u64),
    ) -> (Laid, u64) {
        let layout = layout_of(width);
        let mut laid = lay_out(&plain(width));
        let base = laid.base;
        let seg = meta(width);
        laid.memory.map(seg, vec![0; 0x1000]);
        let m = &mut laid.memory;
        m.write(seg + layout.segment_signature, &signature.to_le_bytes());
        put_ptr(
            m,
            layout,
            seg + layout.segment_heap,
            if owner_is_heap { base } else { seg },
        );
        let (f, l) = first(seg, base);
        put_ptr(m, layout, seg + layout.segment_first_entry, f);
        put_ptr(m, layout, seg + layout.segment_last_valid_entry, l);
        let ucr = seg + layout.segment_ucr_list;
        put_ptr(m, layout, ucr, ucr);
        put_ptr(m, layout, ucr + layout.ptr, ucr);
        let head = base + layout.segment_list;
        let node1 = base + layout.segment_list_entry;
        let node2 = seg + layout.segment_list_entry;
        put_ptr(m, layout, node1, node2);
        put_ptr(m, layout, node2, head);
        put_ptr(m, layout, node2 + layout.ptr, node1);
        put_ptr(m, layout, head + layout.ptr, node2);
        // Two busy blocks filling 0x40 bytes from `f`, when it is the
        // segment's own range.
        let g = layout.granularity;
        let units = (0x20 / g) as u16;
        let key = plain(width).key;
        if f >= seg && f + 0x40 <= seg + 0x1000 {
            for (k, at) in [f, f + 0x20].into_iter().enumerate() {
                let entry = Entry {
                    size: units,
                    flags: 1,
                    small_tag: 0,
                    previous_size: if k == 0 { 0 } else { units },
                    segment_offset: 1,
                    unused: 8,
                };
                m.write(at + layout.entry_code, &encode(entry, Some(key)));
            }
        }
        (laid, seg)
    }

    #[test]
    fn a_second_segment_that_is_not_the_heap_s_is_refused_by_name() {
        for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
            let sig = super::super::layout::SEGMENT_SIGNATURE;
            let own = |seg: u64, _| (seg + 0x100, seg + 0x140);
            let cases: Vec<(Laid, u64)> = vec![
                with_second_segment(width, sig, false, own),
                with_second_segment(width, 0x1234, true, own),
                with_second_segment(width, sig, true, |seg, _| (seg - 0x10, seg + 0x100)),
                with_second_segment(width, sig, true, |seg, _| (seg + 0x100, seg + 0x100)),
            ];
            for (n, (laid, seg)) in cases.into_iter().enumerate() {
                let heaps = walk(&laid);
                let heap = heap_of(&heaps, laid.base);
                assert!(
                    heap.refusals
                        .iter()
                        .any(|r| r.reason == HeapRefusalReason::SegmentInvalid && r.at == Some(seg)),
                    "{width:?} case {n}: {:?}",
                    heap.refusals
                );
                assert_eq!(heap.segments.len(), 1, "{width:?} case {n}");
            }
            // A valid second segment is walked; a third whose blocks are the
            // second's range is refused (no byte walked twice).
            let layout = layout_of(width);
            let (mut laid, seg) = with_second_segment(width, sig, true, own);
            let seg3 = seg + 0x80;
            let m = &mut laid.memory;
            m.write(seg3 + layout.segment_signature, &sig.to_le_bytes());
            put_ptr(m, layout, seg3 + layout.segment_heap, laid.base);
            put_ptr(m, layout, seg3 + layout.segment_first_entry, seg + 0x100);
            put_ptr(
                m,
                layout,
                seg3 + layout.segment_last_valid_entry,
                seg + 0x140,
            );
            let ucr = seg3 + layout.segment_ucr_list;
            put_ptr(m, layout, ucr, ucr);
            put_ptr(m, layout, ucr + layout.ptr, ucr);
            let head = laid.base + layout.segment_list;
            let node2 = seg + layout.segment_list_entry;
            let node3 = seg3 + layout.segment_list_entry;
            put_ptr(m, layout, node2, node3);
            put_ptr(m, layout, node3, head);
            put_ptr(m, layout, node3 + layout.ptr, node2);
            put_ptr(m, layout, head + layout.ptr, node3);
            let heaps = walk(&laid);
            let heap = heap_of(&heaps, laid.base);
            assert_eq!(heap.segments.len(), 2, "{width:?}: {:?}", heap.refusals);
            assert!(heap.blocks.iter().any(|b| b.address == seg + 0x100));
            assert!(
                heap.refusals
                    .iter()
                    .any(|r| r.reason == HeapRefusalReason::SegmentInvalid && r.at == Some(seg3)),
                "{width:?}: {:?}",
                heap.refusals
            );
        }
    }

    #[test]
    fn a_list_node_ends_as_zero_filled_not_captured_or_broken() {
        for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
            let layout = layout_of(width);
            for (next, back_is_previous, expected) in [
                (0u64, false, HeapRefusalReason::ZeroFilled),
                (0, true, HeapRefusalReason::NotCaptured),
                (1, false, HeapRefusalReason::ListBroken),
            ] {
                let mut laid = lay_out(&plain(width));
                let base = laid.base;
                let node = meta(width) + 0x500;
                laid.memory.map(meta(width), vec![0; 0x1000]);
                let node1 = base + layout.segment_list_entry;
                let next = if next == 1 {
                    base + layout.segment_list
                } else {
                    0
                };
                put_ptr(&mut laid.memory, layout, node1, node);
                put_ptr(&mut laid.memory, layout, node, next);
                put_ptr(
                    &mut laid.memory,
                    layout,
                    node + layout.ptr,
                    if back_is_previous { node1 } else { 0 },
                );
                let heaps = walk(&laid);
                let heap = heap_of(&heaps, base);
                assert!(
                    heap.refusals.iter().any(|r| r.reason == expected),
                    "{width:?} {expected:?}: {:?}",
                    heap.refusals
                );
            }
        }
    }
}

/// A plain NT heap of `width` laid out at `base`: its one region, to map
/// beside another synthetic heap (the scan finds it).
pub(crate) fn nt_heap_region(width: HeapWidth, base: u64) -> (u64, Vec<u8>) {
    let laid = lay_out_at(
        &plain(width),
        Addresses {
            heap: base,
            ntdll: base + 0x10_0000,
            teb: base + 0x20_0000,
            peb: base + 0x30_0000,
            ucr_page: base + 0x40_0000,
        },
    );
    (base, laid.memory.regions[&base].clone())
}

/// Several NT LFH subsegments in one heap, each in its own container block,
/// with what each one encodes chosen by the test (closing the sweep's
/// survivors in `lfh.rs`: the decoded offsets' checks, the budget and its
/// refund, the unused-bytes edge).
mod nt_lfh_multi {
    use super::*;

    const META32: u64 = 0x0300_0000;
    const META64: u64 = 0x0000_0400_0000_0000;
    const KEY: u32 = 0x0bad_cafe;
    const UNITS: u16 = 4;

    /// One subsegment: its block count, and the offsets it encodes when
    /// not the true ones (`(first, stride)`), and whether block 1's header
    /// lacks the LFH mark.
    #[derive(Clone, Copy)]
    struct SubSpec {
        count: u64,
        encodes: Option<(u64, u64)>,
        unmarked: bool,
    }

    fn spec(count: u64) -> SubSpec {
        SubSpec {
            count,
            encodes: None,
            unmarked: false,
        }
    }

    /// The laid heap and each subsegment's `(subsegment, user blocks,
    /// first, stride)`.
    fn laid(width: HeapWidth, subs: &[SubSpec]) -> (Laid, Vec<(u64, u64, u64, u64)>) {
        let layout = layout_of(width);
        let g = layout.granularity;
        let stride = u64::from(UNITS) * g;
        let first_of = |count: u64| {
            let word = layout.ptr;
            let bitmap = count.div_ceil(8).div_ceil(word) * word;
            (layout.ud_bitmap_data + bitmap).div_ceil(g) * g
        };
        let mut blocks: Vec<ModelBlock> = subs
            .iter()
            .map(|s| ModelBlock {
                units: ((first_of(s.count) + s.count * stride) / g + 2) as u16,
                kind: Kind::Allocator,
            })
            .collect();
        blocks.push(ModelBlock {
            units: 4,
            kind: Kind::Busy(8),
        });
        let model = Model {
            width,
            key: [0x5a, 0xa5, 0x3c, 0xc3, 0x11, 0x22, 0x33, 0x44],
            blocks,
            ucr: None,
            fault: None,
            cyclic_segments: false,
        };
        let mut laid = lay_out(&model);
        let base = laid.base;
        let meta = if layout.ptr == 8 { META64 } else { META32 };
        laid.memory.map(meta, vec![0; 0x2000]);
        let lfh = meta;
        let m = &mut laid.memory;
        put_ptr(m, layout, base + layout.front_end_heap, lfh);
        m.write(base + layout.front_end_heap_type, &[2]);
        put_ptr(m, layout, lfh + layout.lfh_heap, base);
        let mut out = Vec::new();
        for (j, s) in subs.iter().enumerate() {
            let ud = laid.expected[j].1;
            let (ss, li, ld) = (
                meta + 0x100 + 0x100 * j as u64,
                meta + 0x1000 + 0x80 * j as u64,
                meta + 0x1800 + 0x80 * j as u64,
            );
            let first = first_of(s.count);
            put_ptr(m, layout, ud + layout.ud_sub_segment, ss);
            m.write(ud + layout.ud_signature, &USERDATA_SIGNATURE.to_le_bytes());
            put_ptr(m, layout, ud + layout.ud_bitmap_size, s.count);
            put_ptr(
                m,
                layout,
                ud + layout.ud_bitmap_buffer,
                ud + layout.ud_bitmap_data,
            );
            let (ef, es) = s.encodes.unwrap_or((first, stride));
            let offsets = (ef as u32) | ((es as u32) << 16);
            m.write(
                ud + layout.ud_encoded_offsets,
                &(offsets ^ (ud as u32) ^ (lfh as u32) ^ KEY).to_le_bytes(),
            );
            put_ptr(m, layout, ss + layout.ss_user_blocks, ud);
            put_ptr(m, layout, ss + layout.ss_local_info, li);
            put_ptr(m, layout, li + layout.lsi_local_data, ld);
            put_ptr(m, layout, ld + layout.ld_low_frag_heap, lfh);
            m.write(ss + layout.ss_block_size, &UNITS.to_le_bytes());
            m.write(ss + layout.ss_block_count, &(s.count as u16).to_le_bytes());
            // Every block busy, header - entry_code unused (the minimum).
            for b in 0..s.count {
                let byte = ud + layout.ud_bitmap_data + b / 8;
                let mut cur = [0u8];
                assert!(super::super::mem::HeapBytes::read_into(m, byte, &mut cur));
                m.write(byte, &[cur[0] | 1 << (b % 8)]);
                let block = ud + first + b * stride;
                let mark = if s.unmarked && b == 1 { 0 } else { 0x80 };
                m.write(
                    block + layout.entry_code + 7,
                    &[mark | (g - layout.entry_code) as u8],
                );
            }
            // Where the encoded offsets would put the blocks carries the
            // LFH mark too, so only the offsets' own checks can refuse them.
            if let Some((ef, es)) = s.encodes {
                for b in 0..s.count {
                    let at = ud + ef + b * es + layout.entry_code + 7;
                    let mut probe = [0u8];
                    if es > 0 && super::super::mem::HeapBytes::read_into(m, at, &mut probe) {
                        m.write(at, &[0x80 | (g - layout.entry_code) as u8]);
                    }
                }
            }
            out.push((ss, ud, first, stride));
        }
        (laid, out)
    }

    fn lfh_count(heaps: &DumpHeaps, base: u64, subsegment: u64) -> usize {
        heaps
            .heaps
            .iter()
            .find(|h| h.base == base)
            .expect("found")
            .blocks
            .iter()
            .filter(|b| b.origin == super::super::BlockOrigin::Lfh { subsegment })
            .count()
    }

    fn refused_at(heaps: &DumpHeaps, base: u64, reason: HeapRefusalReason, at: u64) -> bool {
        heaps
            .heaps
            .iter()
            .find(|h| h.base == base)
            .expect("found")
            .refusals
            .iter()
            .any(|r| r.reason == reason && r.at == Some(at))
    }

    #[test]
    fn a_subsegment_whose_offsets_the_key_does_not_place_is_refused() {
        for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
            let layout = layout_of(width);
            let stride = u64::from(UNITS) * layout.granularity;
            // Two agree on the key; the third encodes another stride, a
            // first offset inside the header and bitmap, or more blocks
            // than its container holds.
            for third in [
                // A smaller stride: only the stride check refuses it.
                SubSpec {
                    count: 9,
                    encodes: Some((0x40, stride - layout.granularity)),
                    unmarked: false,
                },
                SubSpec {
                    count: 9,
                    encodes: Some((layout.ud_bitmap_data, stride)),
                    unmarked: false,
                },
                SubSpec {
                    count: 9,
                    encodes: Some((0x40, stride * 64)),
                    unmarked: false,
                },
            ] {
                let (laid, subs) = laid(width, &[spec(12), spec(20), third]);
                let heaps = walk(&laid);
                assert_eq!(lfh_count(&heaps, laid.base, subs[0].0), 12, "{width:?}");
                assert_eq!(lfh_count(&heaps, laid.base, subs[1].0), 20);
                assert_eq!(lfh_count(&heaps, laid.base, subs[2].0), 0);
                assert!(
                    refused_at(
                        &heaps,
                        laid.base,
                        HeapRefusalReason::SubsegmentInvalid,
                        subs[2].0
                    ),
                    "{width:?}"
                );
            }
        }
    }

    #[test]
    fn a_subsegment_running_past_its_container_is_refused() {
        for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
            // Its count says more blocks than the container holds; the
            // bytes past the container carry the LFH mark, so only the
            // end check can refuse it.
            let (mut laid, subs) = laid(width, &[spec(12), spec(20)]);
            let layout = layout_of(width);
            let (ss, ud, first, stride) = subs[1];
            let count = 60u64;
            laid.memory
                .write(ss + layout.ss_block_count, &(count as u16).to_le_bytes());
            put_ptr(&mut laid.memory, layout, ud + layout.ud_bitmap_size, count);
            let first_now = {
                let word = layout.ptr;
                let bitmap = count.div_ceil(8).div_ceil(word) * word;
                (layout.ud_bitmap_data + bitmap).div_ceil(layout.granularity) * layout.granularity
            };
            let _ = first;
            // The key must still be the others': re-encode with the true
            // offsets of a 60-block subsegment.
            let offsets = (first_now as u32) | ((stride as u32) << 16);
            let lfh = if layout.ptr == 8 { META64 } else { META32 };
            laid.memory.write(
                ud + layout.ud_encoded_offsets,
                &(offsets ^ (ud as u32) ^ (lfh as u32) ^ KEY).to_le_bytes(),
            );
            for b in 0..count {
                let block = ud + first_now + b * stride;
                let mut probe = [0u8];
                if super::super::mem::HeapBytes::read_into(
                    &laid.memory,
                    block + layout.entry_code + 7,
                    &mut probe,
                ) {
                    laid.memory.write(
                        block + layout.entry_code + 7,
                        &[0x80 | (layout.granularity - layout.entry_code) as u8],
                    );
                }
            }
            let heaps = walk(&laid);
            assert_eq!(lfh_count(&heaps, laid.base, ss), 0, "{width:?}");
            assert!(
                refused_at(&heaps, laid.base, HeapRefusalReason::SubsegmentInvalid, ss),
                "{width:?}"
            );
        }
    }

    #[test]
    fn a_whole_block_of_unused_bytes_is_an_empty_allocation_and_one_more_is_not() {
        for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
            let layout = layout_of(width);
            for (extra, ok) in [(0u64, true), (1, false)] {
                let (mut laid, subs) = laid(width, &[spec(12), spec(20)]);
                let (ss, ud, first, stride) = subs[0];
                let block = ud + first;
                let unused = stride + extra;
                laid.memory
                    .write(block + layout.entry_code + 7, &[0x80 | unused as u8]);
                let heaps = walk(&laid);
                let heap = heaps
                    .heaps
                    .iter()
                    .find(|h| h.base == laid.base)
                    .expect("found");
                if ok {
                    assert!(
                        heap.blocks
                            .iter()
                            .any(|b| b.address == block && b.user_size == 0),
                        "{width:?}"
                    );
                } else {
                    assert_eq!(lfh_count(&heaps, laid.base, ss), 0);
                    assert!(
                        refused_at(&heaps, laid.base, HeapRefusalReason::UnusedBytesInvalid, ss),
                        "{width:?}"
                    );
                }
            }
        }
    }

    /// The budget: never exceeded with LFH blocks in the walk, and what a
    /// refused subsegment took is given back for the next one.
    #[test]
    fn the_budget_holds_with_lfh_blocks_and_a_refused_subsegment_gives_its_share_back() {
        for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
            let (first_laid, subs) = laid(width, &[spec(12), spec(20), spec(9)]);
            let full = walk(&first_laid).blocks().count();
            for budget in [0usize, 2, 4, 10, 20, full - 1, full] {
                let heaps = crate::dump_heap::walk_bytes_with_budget(
                    &first_laid.memory,
                    Some(first_laid.teb),
                    &first_laid.modules,
                    budget,
                );
                assert!(heaps.blocks().count() <= budget, "{width:?} {budget}");
            }
            // The first subsegment fails at its second block; the budget is
            // exactly what the rest needs.
            let mut specs = [spec(12), spec(20), spec(9)];
            specs[0].unmarked = true;
            let (laid, subs2) = laid(width, &specs);
            let needed = walk(&laid).blocks().count();
            let heaps = crate::dump_heap::walk_bytes_with_budget(
                &laid.memory,
                Some(laid.teb),
                &laid.modules,
                needed,
            );
            assert_eq!(lfh_count(&heaps, laid.base, subs2[1].0), 20, "{width:?}");
            assert_eq!(lfh_count(&heaps, laid.base, subs2[2].0), 9, "{width:?}");
            let _ = subs;
        }
    }
}

/// `MAX_HEAPS` heaps are walked whole; one more is a `LimitReached`, and
/// the walk keeps `MAX_HEAPS` of them.
#[test]
fn the_heap_ceiling_is_inclusive() {
    use crate::limits::MAX_HEAPS;
    let region = |i: u64| nt_heap_region(HeapWidth::Bits64, 0x0000_0600_0000_0000 + i * 0x10_0000);
    let mut memory = Synthetic::default();
    for i in 0..MAX_HEAPS as u64 {
        let (base, bytes) = region(i);
        memory.map(base, bytes);
    }
    let heaps = walk_bytes(&memory, None, &[]);
    assert_eq!(heaps.heaps.len(), MAX_HEAPS);
    assert!(
        !heaps
            .refusals
            .iter()
            .any(|(_, r)| r.reason == HeapRefusalReason::LimitReached)
    );
    let (base, bytes) = region(MAX_HEAPS as u64);
    memory.map(base, bytes);
    let heaps = walk_bytes(&memory, None, &[]);
    assert_eq!(heaps.heaps.len(), MAX_HEAPS);
    assert!(
        heaps
            .refusals
            .iter()
            .any(|(_, r)| r.reason == HeapRefusalReason::LimitReached)
    );
}

/// Virtual blocks, markers, the unused-bytes edge, an empty uncommitted
/// range, a hole and a zeroed header (closing the sweep's survivors in
/// `nt.rs`).
mod nt_more {
    use super::*;

    const META32: u64 = 0x0300_0000;
    const META64: u64 = 0x0000_0400_0000_0000;

    fn meta(width: HeapWidth) -> u64 {
        if width == HeapWidth::Bits64 {
            META64
        } else {
            META32
        }
    }

    fn heap_of(heaps: &DumpHeaps, base: u64) -> &super::super::Heap {
        heaps.heaps.iter().find(|h| h.base == base).expect("found")
    }

    /// Re-encode block `index` of `laid` with `entry`.
    fn rewrite(laid: &mut Laid, width: HeapWidth, index: usize, entry: Entry) {
        let layout = layout_of(width);
        let at = laid.expected[index].0 + layout.entry_code;
        laid.memory
            .write(at, &encode(entry, Some(plain(width).key)));
    }

    /// One virtual block on the heap's list: its `CommitSize`, and its busy
    /// header's size field (the unused bytes) and flags.
    fn with_virtual(width: HeapWidth, commit: u64, unused: u16, flags: u8) -> (Laid, u64) {
        let layout = layout_of(width);
        let mut laid = lay_out(&plain(width));
        let vae = meta(width) + 0x100;
        laid.memory.map(meta(width), vec![0; 0x1000]);
        let head = laid.base + layout.virtual_allocd_blocks;
        let m = &mut laid.memory;
        // Two alike, so a budget of one fewer than the walk needs can show
        // whether each one is counted.
        let second = vae + 0x100;
        put_ptr(m, layout, head, vae);
        put_ptr(m, layout, head + layout.ptr, second);
        put_ptr(m, layout, vae, second);
        put_ptr(m, layout, vae + layout.ptr, head);
        put_ptr(m, layout, second, head);
        put_ptr(m, layout, second + layout.ptr, vae);
        let entry = Entry {
            size: unused,
            flags,
            small_tag: 0,
            previous_size: 0,
            segment_offset: 0,
            unused: 0,
        };
        for at in [vae, second] {
            put_ptr(m, layout, at + layout.vae_commit_size, commit);
            m.write(
                at + layout.vae_busy_block + layout.entry_code,
                &encode(entry, Some(plain(width).key)),
            );
        }
        (laid, vae)
    }

    #[test]
    fn a_virtual_block_is_its_commit_less_its_unused_bytes_and_nothing_else_is_one() {
        for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
            let layout = layout_of(width);
            let vae_size = layout.vae_size as u16;
            let (laid, vae) = with_virtual(width, 0x10_1000, vae_size + 0x123, 0x09);
            let heaps = walk(&laid);
            let block = heap_of(&heaps, laid.base)
                .blocks
                .iter()
                .find(|b| b.address == vae)
                .expect("the virtual block");
            assert_eq!(
                (
                    block.user_address,
                    block.user_size,
                    block.block_size,
                    block.state
                ),
                (
                    vae + layout.vae_size,
                    0x10_1000 - u64::from(vae_size) - 0x123,
                    0x10_1000,
                    BlockState::Busy
                )
            );
            // Not busy, or an unused count below its own header: refused.
            for (unused, flags) in [(vae_size + 0x123, 0x08u8), (vae_size - 1, 0x09)] {
                let (laid, vae) = with_virtual(width, 0x10_1000, unused, flags);
                let heaps = walk(&laid);
                let heap = heap_of(&heaps, laid.base);
                assert!(!heap.blocks.iter().any(|b| b.address == vae));
                assert!(heap.refusals.iter().any(|r| r.reason
                    == HeapRefusalReason::VirtualBlockInvalid
                    && r.at == Some(vae)));
            }
            // The budget counts a virtual block.
            let (laid, vae) = with_virtual(width, 0x10_1000, vae_size, 0x09);
            let full = walk(&laid).blocks().count();
            let heaps = crate::dump_heap::walk_bytes_with_budget(
                &laid.memory,
                Some(laid.teb),
                &laid.modules,
                full - 1,
            );
            assert!(heaps.blocks().count() < full);
            let heaps = crate::dump_heap::walk_bytes_with_budget(
                &laid.memory,
                Some(laid.teb),
                &laid.modules,
                full,
            );
            assert!(
                heap_of(&heaps, laid.base)
                    .blocks
                    .iter()
                    .any(|b| b.address == vae)
            );
        }
    }

    #[test]
    fn a_marker_s_size_and_a_block_of_only_unused_bytes() {
        for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
            let layout = layout_of(width);
            let g = layout.granularity;
            // Block 0 (4 units, busy): a marker (unused 3), then all unused.
            let mut laid = lay_out(&plain(width));
            let entry = |unused: u8| Entry {
                size: 4,
                flags: 1,
                small_tag: 0,
                previous_size: 0,
                segment_offset: 0,
                unused,
            };
            rewrite(&mut laid, width, 0, entry(3));
            let heaps = walk(&laid);
            let block = heap_of(&heaps, laid.base)
                .blocks
                .iter()
                .find(|b| b.address == laid.expected[0].0)
                .expect("block 0");
            assert_eq!(
                (block.state, block.user_size),
                (BlockState::Internal(InternalKind::Marker), 4 * g - g)
            );
            for (unused, ok) in [(4 * g, true), (4 * g + 1, false)] {
                let mut laid = lay_out(&plain(width));
                rewrite(&mut laid, width, 0, entry(unused as u8));
                let heaps = walk(&laid);
                let heap = heap_of(&heaps, laid.base);
                if ok {
                    assert!(heap.blocks.iter().any(|b| b.address == laid.expected[0].0
                        && b.user_size == 0
                        && b.state == BlockState::Busy));
                } else {
                    assert!(
                        heap.refusals
                            .iter()
                            .any(|r| r.reason == HeapRefusalReason::UnusedBytesInvalid)
                    );
                }
            }
        }
    }

    #[test]
    fn an_empty_uncommitted_range_is_no_range() {
        for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
            let layout = layout_of(width);
            let mut laid = lay_out(&plain(width));
            // A descriptor of size 0 at the second block's start.
            let ucr = meta(width) + 0x200;
            laid.memory.map(meta(width), vec![0; 0x1000]);
            let head = laid.base + layout.segment_ucr_list;
            let link = ucr + layout.ucr_segment_entry;
            let m = &mut laid.memory;
            put_ptr(m, layout, head, link);
            put_ptr(m, layout, head + layout.ptr, link);
            put_ptr(m, layout, link, head);
            put_ptr(m, layout, link + layout.ptr, head);
            put_ptr(m, layout, ucr + layout.ucr_address, laid.expected[1].0);
            put_ptr(m, layout, ucr + layout.ucr_size, 0);
            let heaps = walk(&laid);
            assert_eq!(reported(&heaps, laid.base), laid.expected, "{width:?}");
            assert!(heap_of(&heaps, laid.base).gaps.is_empty());
        }
    }

    #[test]
    fn a_hole_is_not_captured_and_a_zeroed_header_is_zero_filled() {
        for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
            let layout = layout_of(width);
            // Zeros where block 1's header is.
            let mut laid = lay_out(&plain(width));
            let at = laid.expected[1].0 + layout.entry_code;
            laid.memory.write(at, &[0; 8]);
            let heaps = walk(&laid);
            let heap = heap_of(&heaps, laid.base);
            assert!(
                heap.refusals
                    .iter()
                    .any(|r| r.reason == HeapRefusalReason::ZeroFilled
                        && r.at == Some(laid.expected[1].0))
            );
            assert!(
                heap.gaps
                    .iter()
                    .any(|g| g.kind == HeapGapKind::Unwalkable(HeapRefusalReason::ZeroFilled))
            );
            // A wrong checksum there instead.
            let mut laid = lay_out(&plain(width));
            let mut raw = [0u8; 8];
            assert!(super::super::mem::HeapBytes::read_into(
                &laid.memory,
                at,
                &mut raw
            ));
            raw[3] ^= 1;
            laid.memory.write(at, &raw);
            let heaps = walk(&laid);
            assert!(
                heap_of(&heaps, laid.base)
                    .refusals
                    .iter()
                    .any(|r| r.reason == HeapRefusalReason::HeaderChecksum)
            );
            // The heap's bytes end before block 1: a hole, not captured.
            let mut laid = lay_out(&plain(width));
            let (start, bytes) = laid
                .memory
                .regions
                .iter()
                .find(|(s, _)| **s == laid.base)
                .map(|(s, b)| (*s, b.clone()))
                .expect("region");
            let keep = (laid.expected[1].0 - start) as usize;
            laid.memory.regions.insert(start, bytes[..keep].to_vec());
            let heaps = walk(&laid);
            let heap = heap_of(&heaps, laid.base);
            assert!(
                heap.gaps
                    .iter()
                    .any(|g| g.start == laid.expected[1].0 && g.kind == HeapGapKind::NotCaptured),
                "{width:?}: {:?}",
                heap.gaps
            );
        }
    }
}
