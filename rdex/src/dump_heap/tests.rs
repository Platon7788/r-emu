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

use super::layout::{NT_26100_X64, NT_26100_X86, NtLayout, USERDATA_SIGNATURE};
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
        HeapWidth::Bits32 => &NT_26100_X86,
        HeapWidth::Bits64 => &NT_26100_X64,
    }
}

/// Map a captured PE prefix carrying a fixture's measured identity.
pub(super) fn map_ntdll_identity(memory: &mut Synthetic, base: u64, width: HeapWidth) {
    memory.map(base, vec![0; 0x200]);
    memory.write(base, b"MZ");
    memory.write(base + 0x3c, &0x80u32.to_le_bytes());
    memory.write(base + 0x80, b"PE\0\0");
    let (machine, stamp) = match width {
        HeapWidth::Bits32 => (0x14cu16, 0x0197_3ebfu32),
        HeapWidth::Bits64 => (0x8664u16, 0x5ffc_11ebu32),
    };
    memory.write(base + 0x84, &machine.to_le_bytes());
    memory.write(base + 0x88, &stamp.to_le_bytes());
}
fn measured_identity(width: HeapWidth) -> (u32, u64) {
    match width {
        HeapWidth::Bits32 => (0x0197_3ebf, 0x1bf000),
        HeapWidth::Bits64 => (0x5ffc_11eb, 0x267000),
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
    expected: Vec<(u64, Option<u64>, Option<u64>, BlockState)>,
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
            Kind::Busy(unused) => (
                Some(start + g),
                Some(size - u64::from(unused)),
                BlockState::Busy,
            ),
            Kind::Free => (Some(start + 2 * g), Some(size - 2 * g), BlockState::Free),
            Kind::Allocator => (None, None, BlockState::Internal(InternalKind::Allocator)),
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
    let stamp: u32 = if layout.ptr == 8 {
        0x5ffc_11eb
    } else {
        0x0197_3ebf
    };
    memory.write(ntdll + 0x88, &stamp.to_le_bytes());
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
            if layout.ptr == 8 { 0x267000 } else { 0x1bf000 },
        )],
        expected,
        base,
        has_ucr: ucr.is_some(),
    }
}

fn walk(laid: &Laid) -> DumpHeaps {
    walk_bytes(&laid.memory, Some(laid.teb), &laid.modules)
}

fn reported(heaps: &DumpHeaps, base: u64) -> Vec<(u64, Option<u64>, Option<u64>, BlockState)> {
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
            ) || (faulty == 0 && refusal.reason == HeapRefusalReason::HeadInvalid), "an unexpected refusal: {:?}", refusal);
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
                .any(|r| r.reason == HeapRefusalReason::HeadInvalid)
        );
    }
}

#[test]
fn a_heap_captured_as_zeros_is_zero_filled_not_unknown() {
    let mut laid = lay_out(&plain(HeapWidth::Bits32));
    let size = NT_26100_X86.heap_size as usize;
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
        let (heap, block) = heaps.block_at(user.unwrap_or(address)).expect("a block");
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

/// Task PEB-TEB64 fix round 1 (M5): the heap walk decides a TEB's width by
/// the one rule `teb_worlds` holds, so a page naming itself at both widths'
/// `NtTib.Self` is no world, not the 32-bit one.
#[test]
fn a_teb_naming_itself_at_both_widths_is_no_world() {
    let mut memory = Synthetic::default();
    let teb = 0x0050_0000u64;
    memory.map(teb, vec![0; 0x1000]);
    memory.write(teb + 0x18, &(teb as u32).to_le_bytes());
    memory.write(teb + 0x30, &teb.to_le_bytes());
    memory.write(teb + 0x60, &0x0060_0000u64.to_le_bytes());
    assert!(super::discover::worlds(&memory, teb).is_empty());
}

/// The LFH key: the one most subsegments yield.
mod lfh_key {
    use super::super::lfh::{Sub, derive_key};
    use super::*;

    fn sub(layout: &'static NtLayout, user_blocks: u64, count: u16, units: u16, key: u32) -> Sub {
        let lfh = 0x0123_0000u64;
        let mut s = Sub {
            heap: 0,
            heap_base: 0,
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
                    &NT_26100_X86,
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
        let at = |i: u64, key| sub(&NT_26100_X64, 0x0200_0000 + i * 0x1_0000, 30, 4, key);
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
        let a = sub(&NT_26100_X64, 0x0200_0000, 30, 4, 0x1111_1111);
        let b = sub(&NT_26100_X64, 0x0300_0000, 30, 4, 0x2222_2222);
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
            measured_identity(width).1,
        )];
        let heaps = super::walk_regions(
            &regions,
            Some(place.teb),
            &modules,
            super::HOST_NTDLL,
            measured_identity(width).0,
        );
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

/// Every refusal reason, one of each (the match below fails to compile when
/// a reason is added and not listed).
pub(super) fn every_reason() -> Vec<HeapRefusalReason> {
    use HeapRefusalReason::*;
    let all = vec![
        UnknownLayout {
            major: 10,
            minor: 0,
            build: 22621,
            ntdll_timestamp: Some(0x1234_5678),
            ntdll_size_of_image: None,
        },
        AmbiguousLayout,
        HeadInvalid,
        UnencodedHeap,
        NotCaptured,
        ZeroFilled,
        HeaderChecksum,
        BlockSizeZero,
        UnusedBytesInvalid,
        BlockPastSegmentEnd,
        PreviousSizeMismatch,
        ListBroken,
        LimitReached {
            limit: super::HeapLimit::Blocks,
            reached: 7,
        },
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
        RangeOverlap,
    ];
    for reason in &all {
        match reason {
            UnknownLayout { .. }
            | AmbiguousLayout
            | HeadInvalid
            | UnencodedHeap
            | NotCaptured
            | ZeroFilled
            | HeaderChecksum
            | BlockSizeZero
            | UnusedBytesInvalid
            | BlockPastSegmentEnd
            | PreviousSizeMismatch
            | ListBroken
            | LimitReached { .. }
            | SegmentInvalid
            | VirtualBlockInvalid
            | SubsegmentInvalid
            | LfhKeyNotProven
            | UnsupportedHeapKind
            | NoProcessEnvironment
            | HeapListAmbiguous
            | HeapListNotFound
            | UnknownFrontEnd
            | HeapKeyNotProven
            | VsChunkInvalid
            | RangeInvalid
            | LargeTreeEncoded
            | RangeOverlap => {}
        }
    }
    all
}

/// Every refusal has its own sentence and its own registered code, in code
/// order (`PE0140`..`PE0166`), and `blocks()` is every block.
#[test]
fn every_refusal_reason_says_what_it_is_has_a_registered_code_and_blocks_lists_every_block() {
    use HeapRefusalReason::*;
    let reasons = every_reason();
    let sentences: std::collections::BTreeSet<String> =
        reasons.iter().map(|r| r.to_string()).collect();
    assert_eq!(sentences.len(), reasons.len());
    assert!(sentences.iter().all(|s| s.len() > 20));
    // One code each, ascending from PE0140 with no gap, each in the
    // registry under a `heap-` name.
    for (i, reason) in reasons.iter().enumerate() {
        let code = reason.code();
        assert_eq!(code, format!("PE{:04}", 140 + i), "{reason:?}");
        let entry = crate::diagnostics::REGISTRY
            .iter()
            .find(|e| e.code == code)
            .unwrap_or_else(|| panic!("{code} is not in the registry"));
        assert!(entry.name.starts_with("heap-"), "{}", entry.name);
    }
    // The build and the ceiling are in the sentence.
    assert!(reasons[0].to_string().contains("10.0.22621"));
    assert!(reasons[0].to_string().contains("0x12345678"));
    let limit = LimitReached {
        limit: super::HeapLimit::ListNodes,
        reached: 9,
    };
    assert!(limit.to_string().contains("MAX_HEAP_LIST_NODES"));
    assert!(limit.to_string().contains('9'));
    let refusal = super::HeapRefusal::new(Some(0x10), ZeroFilled);
    assert_eq!(refusal.to_string(), format!("PE0145 at 0x10: {ZeroFilled}"));
    assert_eq!(
        super::HeapGapKind::Unwalkable(HeaderChecksum).code(),
        Some("PE0146")
    );
    assert_eq!(super::HeapGapKind::Uncommitted.code(), None);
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
        /// Block 5's `SubSegmentCode` is off by one bit.
        Code,
        /// No free slot carries the bare mark: every free slot's unused
        /// field says 0x88, so a one-vote key lacks its second proof.
        NoBareMark,
    }

    /// The `SubSegmentCode` of the block at `block` in user blocks `ud` of
    /// heap `base` (see `lfh.rs`).
    pub(super) fn subsegment_code(
        layout: &NtLayout,
        base: u64,
        ud: u64,
        block: u64,
        key: u32,
    ) -> u32 {
        let shift = layout.granularity.trailing_zeros();
        ((((block - ud) >> shift) as u32) << 16) ^ ((block >> shift) as u32) ^ (base as u32) ^ key
    }

    /// The laid heap and the LFH blocks it should report:
    /// `(user_address, user_size, state)`.
    #[allow(clippy::type_complexity)]
    fn laid(
        width: HeapWidth,
        fault: Break,
    ) -> (Laid, Vec<(Option<u64>, Option<u64>, BlockState)>, u64) {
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
        let ud = laid.expected[0].0 + layout.granularity;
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
            // A free slot's unused field is the bare mark (measured).
            let field = if is_busy || fault == Break::NoBareMark {
                mark | unused as u8
            } else {
                mark
            };
            m.write(block + layout.entry_code + 7, &[field]);
            let mut code = subsegment_code(layout, base, ud, block, KEY);
            if fault == Break::Code && i == 5 {
                code ^= 1;
            }
            m.write(block + layout.entry_code, &code.to_le_bytes());
            let (user, state) = if is_busy {
                (stride - unused, BlockState::Busy)
            } else {
                (stride - header, BlockState::Free)
            };
            expected.push((Some(block + header), Some(user), state));
        }
        (laid, expected, ss)
    }

    fn lfh_blocks(heaps: &DumpHeaps, base: u64) -> Vec<(Option<u64>, Option<u64>, BlockState)> {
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
                Break::Code,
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
                // A container whose back-pointers hold is the subsegment's,
                // whatever else fails (review minor); one whose back-pointers
                // fail stays the heap's own block.
                let back_pointers_hold = !matches!(
                    fault,
                    Break::LowFragHeap | Break::BackPointer | Break::Buffer
                );
                let container = &heap.blocks[0];
                if back_pointers_hold {
                    assert_eq!(
                        container.state,
                        BlockState::Internal(InternalKind::LfhSubsegment)
                    );
                } else {
                    assert_eq!(
                        container.state,
                        BlockState::Internal(InternalKind::Allocator)
                    );
                }
                assert_eq!((container.user_address, container.user_size), (None, None));
            }
        }
    }

    /// One subsegment is one vote, and its second proof is its own blocks:
    /// every block's `SubSegmentCode` decodes under the key (K1 fix round
    /// 2). A subsegment none of whose free slots carries the bare mark walks;
    /// one whose codes do not hold leaves the key unproven.
    #[test]
    fn a_one_vote_lfh_key_stands_on_its_blocks_codes() {
        for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
            let (busy, expected, _) = laid(width, Break::NoBareMark);
            let heaps = walk(&busy);
            assert_eq!(lfh_blocks(&heaps, busy.base), expected, "{width:?}");
            let (laid, _, ss) = laid(width, Break::Code);
            let heaps = walk(&laid);
            assert!(lfh_blocks(&heaps, laid.base).is_empty(), "{width:?}");
            let heap = heaps
                .heaps
                .iter()
                .find(|h| h.base == laid.base)
                .expect("found");
            for (reason, at) in [
                (HeapRefusalReason::LfhKeyNotProven, None),
                (HeapRefusalReason::SubsegmentInvalid, Some(ss)),
            ] {
                assert!(
                    heap.refusals
                        .iter()
                        .any(|r| r.reason == reason && r.at == at),
                    "{width:?}: {:?}",
                    heap.refusals
                );
            }
            // The budget the staged blocks took is given back: the walk
            // reports exactly the back end's blocks.
            assert_eq!(heaps.blocks().count(), heap.blocks.len());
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

    /// An `_LFH_HEAP` that does not name its heap back is refused at its
    /// own address, before any subsegment is looked at.
    #[test]
    fn a_front_end_that_does_not_name_its_heap_is_refused_at_itself() {
        for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
            let layout = layout_of(width);
            let (mut laid, _, _) = laid(width, Break::Nothing);
            let lfh = if layout.ptr == 8 { META64 } else { META32 };
            put_ptr(
                &mut laid.memory,
                layout,
                lfh + layout.lfh_heap,
                laid.base + 0x10,
            );
            let heaps = walk(&laid);
            let heap = heaps
                .heaps
                .iter()
                .find(|h| h.base == laid.base)
                .expect("found");
            assert!(
                heap.refusals
                    .iter()
                    .any(|r| r.reason == HeapRefusalReason::SubsegmentInvalid && r.at == Some(lfh)),
                "{width:?}: {:?}",
                heap.refusals
            );
            assert!(lfh_blocks(&heaps, laid.base).is_empty());
        }
    }

    #[test]
    fn layout_family_names_are_stable() {
        use super::super::LayoutFamily;
        assert_eq!(LayoutFamily::Nt26100.name(), "nt-10.0.26100");
        assert_eq!(LayoutFamily::Segment26100.name(), "segment-10.0.26100");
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
                        .any(|r| r.reason == HeapRefusalReason::HeadInvalid),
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
                    .any(|r| r.reason == HeapRefusalReason::HeadInvalid)
            );
        }
    }

    /// An NT heap whose headers are not encoded is refused by name, not
    /// walked: no checksum proves its headers and no witness covers one
    /// (review I1). It is still a heap: on the heap list, of kind `Nt`.
    #[test]
    fn an_unencoded_heap_is_refused_by_name_and_keeps_the_heap_list() {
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
            let heap = heap_of(&heaps, laid.base);
            assert!(heap.blocks.is_empty(), "{width:?}");
            assert_eq!(heap.kind, super::super::HeapKind::Nt);
            assert_eq!(heap.discovery, Discovery::HeapList);
            assert_eq!(
                heap.refusals.iter().map(|r| r.reason).collect::<Vec<_>>(),
                vec![HeapRefusalReason::UnencodedHeap]
            );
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
            // second's range is refused as an overlap (no byte walked twice).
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
                    .any(|r| r.reason == HeapRefusalReason::RangeOverlap && r.at == Some(seg3)),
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
            let ud = laid.expected[j].0 + g;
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
                let code = super::nt_lfh::subsegment_code(layout, base, ud, block, KEY);
                m.write(block + layout.entry_code, &code.to_le_bytes());
            }
            // Where the encoded offsets would put the blocks carries the
            // LFH mark too, so only the offsets' own checks can refuse them.
            if let Some((ef, es)) = s.encodes {
                for b in 0..s.count {
                    let at = ud + ef + b * es + layout.entry_code + 7;
                    let mut probe = [0u8];
                    if es > 0 && super::super::mem::HeapBytes::read_into(m, at, &mut probe) {
                        m.write(at, &[0x80 | (g - layout.entry_code) as u8]);
                        let block = ud + ef + b * es;
                        let code = super::nt_lfh::subsegment_code(layout, base, ud, block, KEY);
                        m.write(block + layout.entry_code, &code.to_le_bytes());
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

    /// Two subsegments agreeing are a key without a second proof: every
    /// block of both is busy (no free slot carries the bare mark) and both
    /// walk. A units count of zero is no subsegment.
    #[test]
    fn two_votes_are_a_key_and_a_zero_block_size_is_no_subsegment() {
        for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
            let layout = layout_of(width);
            let (two, subs) = laid(width, &[spec(12), spec(20)]);
            let heaps = walk(&two);
            assert_eq!(lfh_count(&heaps, two.base, subs[0].0), 12, "{width:?}");
            assert_eq!(lfh_count(&heaps, two.base, subs[1].0), 20, "{width:?}");
            let heap = heaps
                .heaps
                .iter()
                .find(|h| h.base == two.base)
                .expect("found");
            assert!(heap.refusals.is_empty(), "{width:?}: {:?}", heap.refusals);
            for (units, count) in [(0u16, 12u16), (4, 0)] {
                let (mut laid, subs) = laid(width, &[spec(12), spec(20), spec(9)]);
                let ss = subs[2].0;
                laid.memory
                    .write(ss + layout.ss_block_size, &units.to_le_bytes());
                laid.memory
                    .write(ss + layout.ss_block_count, &count.to_le_bytes());
                put_ptr(
                    &mut laid.memory,
                    layout,
                    subs[2].1 + layout.ud_bitmap_size,
                    u64::from(count),
                );
                let heaps = walk(&laid);
                assert_eq!(
                    lfh_count(&heaps, laid.base, ss),
                    0,
                    "{width:?} {units} {count}"
                );
                assert!(refused_at(
                    &heaps,
                    laid.base,
                    HeapRefusalReason::SubsegmentInvalid,
                    ss
                ));
            }
        }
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
                            .any(|b| b.address == block && b.user_size == Some(0)),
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

    /// A freed block on the subsegment's `DelayFreeList`: its busy bit is
    /// still set, its header already says free.
    #[test]
    fn a_delayed_free_is_a_free_block_and_its_subsegment_is_walked() {
        for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
            let layout = layout_of(width);
            let (mut laid, subs) = laid(width, &[spec(12), spec(20)]);
            let (ss, ud, first, stride) = subs[0];
            let before = lfh_count(&walk(&laid), laid.base, ss);
            let block = ud + first;
            let state = |heaps: &DumpHeaps| {
                let (_, found) = heaps.blocks().find(|(_, b)| b.address == block)?;
                Some((found.state, found.user_size))
            };
            assert!(matches!(state(&walk(&laid)), Some((BlockState::Busy, _))));
            laid.memory.write(block + layout.entry_code + 7, &[0x80]);
            let heaps = walk(&laid);
            assert_eq!(lfh_count(&heaps, laid.base, ss), before, "{width:?}");
            let free = (BlockState::Free, Some(stride - layout.granularity));
            assert_eq!(state(&heaps), Some(free), "{width:?}");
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

/// The heap ceiling is inclusive: as many heaps as it allows are walked
/// whole; one more is `LimitReached` naming the ceiling and the count, and
/// the walk keeps that many. Through the options' own limit (a small one),
/// whose default is `MAX_HEAPS`.
#[test]
fn the_heap_ceiling_is_inclusive_and_set_by_the_options() {
    use super::{HeapLimit, HeapWalkLimits, walk_bytes_with_limits};
    use crate::limits::MAX_HEAPS;
    assert_eq!(HeapWalkLimits::new().max_heaps(), MAX_HEAPS);
    let cap = 8usize;
    let limits = HeapWalkLimits::new().with_max_heaps(cap);
    let region = |i: u64| nt_heap_region(HeapWidth::Bits64, 0x0000_0600_0000_0000 + i * 0x10_0000);
    let ntdll = [("ntdll.dll".to_string(), NTDLL64, 0x267000)];
    let mut memory = Synthetic::default();
    map_ntdll_identity(&mut memory, NTDLL64, HeapWidth::Bits64);
    for i in 0..cap as u64 {
        let (base, bytes) = region(i);
        memory.map(base, bytes);
    }
    let heaps = walk_bytes_with_limits(&memory, None, &ntdll, &limits);
    assert_eq!(heaps.heaps.len(), cap);
    assert!(
        !heaps
            .refusals
            .iter()
            .any(|(_, r)| matches!(r.reason, HeapRefusalReason::LimitReached { .. }))
    );
    let (base, bytes) = region(cap as u64);
    memory.map(base, bytes);
    let heaps = walk_bytes_with_limits(&memory, None, &ntdll, &limits);
    assert_eq!(heaps.heaps.len(), cap);
    assert!(heaps.refusals.iter().any(|(_, r)| r.reason
        == HeapRefusalReason::LimitReached {
            limit: HeapLimit::Heaps,
            reached: cap as u64,
        }));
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
        // whether each one is counted; the second far enough away that the
        // two ranges do not overlap (each is claimed).
        let second = meta(width) + 0x20_0000 + 0x100;
        m.map(meta(width) + 0x20_0000, vec![0; 0x1000]);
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
                    Some(vae + layout.vae_size),
                    Some(0x10_1000 - u64::from(vae_size) - 0x123),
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
            // A virtual block inside another's committed range is refused,
            // not reported over the same bytes.
            let (laid, vae) = with_virtual(width, 0x40_0000, vae_size, 0x09);
            let heaps = walk(&laid);
            let heap = heap_of(&heaps, laid.base);
            let second = vae + 0x20_0000;
            assert!(heap.blocks.iter().any(|b| b.address == vae));
            assert!(!heap.blocks.iter().any(|b| b.address == second));
            assert!(
                heap.refusals
                    .iter()
                    .any(|r| r.reason == HeapRefusalReason::RangeOverlap && r.at == Some(second))
            );
            // The budget counts a virtual block.
            let (laid, vae) = with_virtual(width, 0x10_1000, vae_size, 0x09);
            let full = walk(&laid).blocks().count();
            let heaps = crate::dump_heap::walk_bytes_with_budget(
                &laid.memory,
                Some(laid.teb),
                &laid.modules,
                full - 1,
            );
            assert_eq!(heaps.blocks().count(), full - 1);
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
            // Not before an uncommitted range or the segment's end: no
            // marker, an impossible count (review minor).
            rewrite(&mut laid, width, 0, entry(3));
            let heaps = walk(&laid);
            let heap = heap_of(&heaps, laid.base);
            assert!(
                !heap.blocks.iter().any(|b| b.address == laid.expected[0].0),
                "block 0"
            );
            assert!(
                heap.refusals
                    .iter()
                    .any(|r| r.reason == HeapRefusalReason::UnusedBytesInvalid
                        && r.at == Some(laid.expected[0].0))
            );
            // The last block of the segment (3 units after block 1's 6): a
            // marker, with no program range.
            let mut laid = lay_out(&plain(width));
            let last = Entry {
                size: 3,
                previous_size: 6,
                ..entry(3)
            };
            rewrite(&mut laid, width, 2, last);
            let heaps = walk(&laid);
            let block = heap_of(&heaps, laid.base)
                .blocks
                .iter()
                .find(|b| b.address == laid.expected[2].0)
                .expect("block 2");
            assert_eq!(
                (block.state, block.user_address, block.user_size),
                (BlockState::Internal(InternalKind::Marker), None, None)
            );
            for (unused, ok) in [(4 * g, true), (4 * g + 1, false)] {
                let mut laid = lay_out(&plain(width));
                rewrite(&mut laid, width, 0, entry(unused as u8));
                let heaps = walk(&laid);
                let heap = heap_of(&heaps, laid.base);
                if ok {
                    assert!(heap.blocks.iter().any(|b| b.address == laid.expected[0].0
                        && b.user_size == Some(0)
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
            assert!(
                heap_of(&heaps, laid.base)
                    .gaps
                    .iter()
                    .all(|g| g.kind == HeapGapKind::SegmentHeader)
            );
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

/// The facade of K1 fix round 1: what a byte is (`place_at`), the order of
/// `blocks()` and the rule under an overlap, the dump's memory list as the
/// truth for `NotCaptured`, the build gate, every thread's TEB, the limits
/// in the options, and the probe inside the heap-list search.
mod facade {
    use super::super::mem::HeapBytes;
    use super::super::{
        BlockOrigin, BlockProof, Discovery, FrontEnd, Heap, HeapBlock, HeapGap, HeapKind,
        HeapLimit, HeapPlace, HeapRefusal, HeapSegment, HeapWalkLimits, LayoutFamily,
        walk_bytes_as,
    };
    use super::*;
    use crate::cancel::{CancelProbe, Checkpoint};

    fn heap_of(heaps: &DumpHeaps, base: u64) -> &super::super::Heap {
        heaps.heaps.iter().find(|h| h.base == base).expect("found")
    }

    /// A heap as data, for the lookups' own tests.
    fn heap(base: u64, blocks: Vec<HeapBlock>) -> Heap {
        Heap {
            base,
            width: HeapWidth::Bits64,
            kind: HeapKind::Nt,
            front_end: FrontEnd::None,
            discovery: Discovery::HeapList,
            layout: Some(LayoutFamily::Nt26100),
            segments: Vec::new(),
            blocks,
            gaps: Vec::new(),
            refusals: Vec::new(),
            crt_debug_blocks: Vec::new(),
        }
    }

    fn busy(address: u64, size: u64) -> HeapBlock {
        HeapBlock {
            address,
            user_address: Some(address + 16),
            user_size: Some(size - 16),
            block_size: size,
            state: BlockState::Busy,
            origin: BlockOrigin::Backend { segment: 0 },
            proof: BlockProof::HeaderChecksum,
        }
    }

    #[test]
    fn place_at_answers_a_block_a_gap_a_refused_heap_or_outside() {
        for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
            let mut model = plain(width);
            model.ucr = Some((0, 1));
            let laid = lay_out(&model);
            let heaps = walk(&laid);
            let heap = heap_of(&heaps, laid.base);
            // The heap's own header up to its first block.
            match heaps.place_at(laid.base) {
                HeapPlace::Gap(h, gap) => {
                    assert_eq!(h.base, laid.base);
                    assert_eq!(gap.kind, HeapGapKind::SegmentHeader);
                    assert_eq!(gap.end, heap.segments[0].first_block);
                }
                other => panic!("{width:?}: {other:?}"),
            }
            // Every block, at its first and last byte.
            for block in &heap.blocks {
                for at in [block.address, block.end() - 1] {
                    match heaps.place_at(at) {
                        HeapPlace::Block(_, found) => assert_eq!(found, block),
                        other => panic!("{width:?} {at:#x}: {other:?}"),
                    }
                }
            }
            // The uncommitted range after block 0.
            let ucr_start = heap.blocks[0].end();
            assert!(matches!(
                heaps.place_at(ucr_start),
                HeapPlace::Gap(
                    _,
                    HeapGap {
                        kind: HeapGapKind::Uncommitted,
                        ..
                    }
                )
            ));
            assert_eq!(heaps.place_at(laid.base - 1), HeapPlace::Outside);
            assert_eq!(heaps.place_at(heap.segments[0].end), HeapPlace::Outside);
            // Every byte of the segment is a block or a gap.
            let segment = heap.segments[0];
            for at in (segment.base..segment.end).step_by(4) {
                assert!(
                    matches!(
                        heaps.place_at(at),
                        HeapPlace::Block(..) | HeapPlace::Gap(..)
                    ),
                    "{width:?} {at:#x}"
                );
            }
        }
    }

    /// A heap refused before any segment is proven is its base address and
    /// nothing more; inside a segment with no block or gap, the refusal is
    /// the heap's last one at or below the address, else its first.
    #[test]
    fn place_at_names_the_refusal_of_a_heap_it_could_not_finish() {
        let mut laid = lay_out(&plain(HeapWidth::Bits64));
        let layout = layout_of(HeapWidth::Bits64);
        laid.memory.write(laid.base + layout.signature, &[0; 4]);
        let heaps = walk(&laid);
        match heaps.place_at(laid.base) {
            HeapPlace::RefusedHeap(h, refusal) => {
                assert_eq!(h.base, laid.base);
                assert_eq!(refusal.reason, HeapRefusalReason::HeadInvalid);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(heaps.place_at(laid.base + 1), HeapPlace::Outside);
        // By hand: a segment with refusals and nothing walked in it.
        let mut h = heap(0x1000, Vec::new());
        h.segments.push(HeapSegment {
            base: 0x1000,
            first_block: 0x1000,
            end: 0x2000,
        });
        h.refusals = vec![
            HeapRefusal::new(Some(0x1800), HeapRefusalReason::ListBroken),
            HeapRefusal::new(Some(0x1100), HeapRefusalReason::NotCaptured),
        ];
        let heaps = DumpHeaps::from_parts(vec![h], Vec::new());
        let reason = |at: u64| match heaps.place_at(at) {
            HeapPlace::RefusedHeap(_, refusal) => Some(refusal.reason),
            _ => None,
        };
        assert_eq!(reason(0x1900), Some(HeapRefusalReason::ListBroken));
        assert_eq!(reason(0x1200), Some(HeapRefusalReason::NotCaptured));
        assert_eq!(reason(0x1050), Some(HeapRefusalReason::ListBroken));
        assert_eq!(reason(0x2000), None);
    }

    /// `blocks()` is ascending by address across every heap, a container
    /// before the blocks inside it; and under an overlap (which a walk never
    /// gives, but an edited value could) the entry starting last at or
    /// before the address answers, the later heap on a tie.
    #[test]
    fn blocks_ascend_across_heaps_and_an_overlap_has_one_deterministic_answer() {
        let mut container = busy(0x1000, 0x400);
        container.state = BlockState::Internal(InternalKind::LfhSubsegment);
        container.user_address = None;
        container.user_size = None;
        let mut inside = busy(0x1100, 0x40);
        inside.origin = BlockOrigin::Lfh { subsegment: 0x9000 };
        let a = heap(0x8000, vec![container, inside, busy(0x5000, 0x100)]);
        let b = heap(0x9000, vec![busy(0x3000, 0x100)]);
        let heaps = DumpHeaps::from_parts(vec![a, b], Vec::new());
        let order: Vec<u64> = heaps.blocks().map(|(_, b)| b.address).collect();
        assert_eq!(order, vec![0x1000, 0x1100, 0x3000, 0x5000]);
        // Inside the LFH block: it; in the container's tail: the container.
        assert!(matches!(heaps.place_at(0x1120), HeapPlace::Block(_, b) if b.address == 0x1100));
        assert!(matches!(heaps.place_at(0x1300), HeapPlace::Block(_, b) if b.address == 0x1000));
        assert_eq!(heaps.block_at(0x1300).map(|(_, b)| b.address), Some(0x1000));
        // An overlap: 0x2000..0x3000 in heap 0, 0x2800..0x2900 in heap 1.
        let a = heap(0x8000, vec![busy(0x2000, 0x1000)]);
        let b = heap(0x9000, vec![busy(0x2800, 0x100)]);
        let heaps = DumpHeaps::from_parts(vec![a, b], Vec::new());
        assert!(matches!(heaps.place_at(0x2850), HeapPlace::Block(h, _) if h.base == 0x9000));
        assert!(matches!(heaps.place_at(0x2100), HeapPlace::Block(h, _) if h.base == 0x8000));
        // Past the later block, the earlier one is hidden: the rule says so.
        assert_eq!(heaps.place_at(0x2a00), HeapPlace::Outside);
        // A tie: the later heap.
        let a = heap(0x8000, vec![busy(0x2000, 0x100)]);
        let b = heap(0x9000, vec![busy(0x2000, 0x100)]);
        let heaps = DumpHeaps::from_parts(vec![a, b], Vec::new());
        assert!(matches!(heaps.place_at(0x2010), HeapPlace::Block(h, _) if h.base == 0x9000));
    }

    /// The memory list is the truth for "is this byte in the dump": a
    /// `NotCaptured` gap is exactly a range it does not carry, and the
    /// captured rest of what the walk lost its place in is
    /// `Unwalkable(NotCaptured)` (VectRE condition f).
    #[test]
    fn not_captured_is_exactly_what_the_dump_lacks() {
        for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
            let mut laid = lay_out(&plain(width));
            let g = layout_of(width).granularity;
            let hole = laid.expected[1].0;
            let (start, bytes) = laid
                .memory
                .regions
                .iter()
                .find(|(s, _)| **s == laid.base)
                .map(|(s, b)| (*s, b.clone()))
                .expect("region");
            let cut = (hole - start) as usize;
            laid.memory.regions.insert(start, bytes[..cut].to_vec());
            laid.memory
                .map(hole + 2 * g, bytes[cut + 2 * g as usize..].to_vec());
            let heaps = walk(&laid);
            let heap = heap_of(&heaps, laid.base);
            let end = heap.segments[0].end;
            let kinds: Vec<(u64, u64, HeapGapKind)> = heap
                .gaps
                .iter()
                .filter(|g| g.kind != HeapGapKind::SegmentHeader)
                .map(|g| (g.start, g.end, g.kind))
                .collect();
            assert_eq!(
                kinds,
                vec![
                    (hole, hole + 2 * g, HeapGapKind::NotCaptured),
                    (
                        hole + 2 * g,
                        end,
                        HeapGapKind::Unwalkable(HeapRefusalReason::NotCaptured)
                    ),
                ],
                "{width:?}"
            );
            // And the other way: every byte the memory list lacks inside the
            // segment is in that gap.
            for at in heap.segments[0].base..end {
                let carried = laid.memory.bytes_from(at).is_some();
                let named = heap
                    .gaps
                    .iter()
                    .any(|g| g.kind == HeapGapKind::NotCaptured && g.start <= at && at < g.end);
                assert_eq!(carried, !named, "{width:?} {at:#x}");
            }
        }
    }

    #[test]
    fn a_gap_is_split_on_the_captured_ranges() {
        use super::super::discover::split_on_capture;
        let spans = [(0x100, 0x100), (0x300, 0x100)];
        let gap = |start, end, kind| HeapGap { start, end, kind };
        let lost = HeapGapKind::Unwalkable(HeapRefusalReason::NotCaptured);
        let checksum = HeapGapKind::Unwalkable(HeapRefusalReason::HeaderChecksum);
        let out = split_on_capture(
            vec![
                gap(0x80, 0x480, HeapGapKind::NotCaptured),
                gap(0x150, 0x350, checksum),
                gap(0x10, 0x20, HeapGapKind::Uncommitted),
            ],
            &spans,
        );
        assert_eq!(
            out,
            vec![
                gap(0x80, 0x100, HeapGapKind::NotCaptured),
                gap(0x100, 0x200, lost),
                gap(0x200, 0x300, HeapGapKind::NotCaptured),
                gap(0x300, 0x400, lost),
                gap(0x400, 0x480, HeapGapKind::NotCaptured),
                gap(0x150, 0x200, checksum),
                gap(0x200, 0x300, HeapGapKind::NotCaptured),
                gap(0x300, 0x350, checksum),
                gap(0x10, 0x20, HeapGapKind::Uncommitted),
            ]
        );
        // Two touching spans are one captured stretch.
        let out = split_on_capture(
            vec![gap(0x100, 0x300, HeapGapKind::NotCaptured)],
            &[(0x100, 0x100), (0x200, 0x100)],
        );
        assert_eq!(out, vec![gap(0x100, 0x300, lost)]);
    }

    fn walk_as(laid: &Laid, version: Option<[u16; 4]>, timestamp: Option<u32>) -> DumpHeaps {
        let never = Checkpoint::never();
        walk_bytes_as(
            &laid.memory,
            &[laid.teb],
            &laid.modules,
            version,
            timestamp,
            &HeapWalkLimits::new(),
            &never,
        )
        .expect("no probe")
    }

    /// The build gate (review I4, VectRE condition c): another build of
    /// `ntdll` is refused by name before a byte of its heaps is read, and
    /// the refusal names it; a dump that records no version is judged by
    /// its timestamp.
    #[test]
    fn a_build_no_table_is_accepted_for_is_refused_by_name() {
        for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
            let laid = lay_out(&plain(width));
            let other = walk_as(&laid, Some([10, 0, 22621, 4317]), Some(0x1234_5678));
            let unknown = HeapRefusalReason::UnknownLayout {
                major: 10,
                minor: 0,
                build: 22621,
                ntdll_timestamp: Some(0x1234_5678),
                ntdll_size_of_image: Some(measured_identity(width).1 as u32),
            };
            let heap = heap_of(&other, laid.base);
            let size = Some(measured_identity(width).1 as u32);
            assert_eq!(heap.refusals[0].ntdll_size_of_image(), size);
            assert!(
                heap.refusals[0]
                    .to_string()
                    .contains(&format!("SizeOfImage {:#x}", measured_identity(width).1))
            );
            assert_eq!(heap.kind, HeapKind::Unknown);
            assert_eq!(heap.layout, None);
            assert!(heap.blocks.is_empty() && heap.gaps.is_empty());
            assert_eq!(
                heap.refusals.iter().map(|r| r.reason).collect::<Vec<_>>(),
                vec![unknown]
            );
            assert!(other.refusals.iter().any(|(w, r)| *w == width
                && r.reason == unknown
                && r.ntdll_size_of_image() == size));
            assert_eq!(other.heaps.len(), 1, "no scan of an unknown build");
            // The writer's major and minor are not compared: dbghelp says
            // 6.2 for the same file.
            let six_two = walk_as(&laid, Some([6, 2, 26100, 7920]), None);
            assert_eq!(reported(&six_two, laid.base), laid.expected);
            // No version: the measured timestamps, and no other.
            let by_stamp = walk_as(&laid, None, Some(measured_identity(width).0));
            assert_eq!(reported(&by_stamp, laid.base), laid.expected);
            let unknown_stamp = walk_as(&laid, None, Some(0x0BAD_0BAD));
            assert_eq!(
                heap_of(&unknown_stamp, laid.base).refusals[0].reason,
                HeapRefusalReason::UnknownLayout {
                    major: 0,
                    minor: 0,
                    build: 0,
                    ntdll_timestamp: Some(0x0BAD_0BAD),
                    ntdll_size_of_image: Some(measured_identity(width).1 as u32),
                }
            );
        }
        // Every accepted build has its measured timestamps.
        for accepted in super::super::layout::ACCEPTED {
            assert!(accepted.timestamp != 0 && accepted.size_of_image != 0);
        }
    }

    /// The first thread's TEB need not be the one that validates: every
    /// thread is tried in order.
    #[test]
    fn every_thread_s_teb_is_tried() {
        for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
            let laid = lay_out(&plain(width));
            let never = Checkpoint::never();
            let tebs = [0x0000_0000_0dea_d000u64, laid.teb + 0x10, laid.teb];
            let heaps = walk_bytes_as(
                &laid.memory,
                &tebs,
                &laid.modules,
                Some(super::super::HOST_NTDLL),
                None,
                &HeapWalkLimits::new(),
                &never,
            )
            .expect("no probe");
            assert_eq!(heap_of(&heaps, laid.base).discovery, Discovery::HeapList);
            assert!(heaps.refusals.is_empty(), "{:?}", heaps.refusals);
        }
    }

    /// The image-section and list-search ceilings are refusals that name
    /// themselves and the count, never a search in part.
    #[test]
    fn the_list_search_ceilings_name_themselves() {
        for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
            let ntdll = match width {
                HeapWidth::Bits32 => NTDLL32,
                HeapWidth::Bits64 => NTDLL64,
            };
            let mut laid = lay_out(&plain(width));
            laid.memory.write(ntdll + 0x86, &97u16.to_le_bytes());
            let heaps = walk(&laid);
            let reached = HeapRefusalReason::LimitReached {
                limit: HeapLimit::ImageSections,
                reached: 97,
            };
            assert!(
                heaps.refusals.iter().any(|(_, r)| r.reason == reached),
                "{:?}",
                heaps.refusals
            );
            assert_eq!(heap_of(&heaps, laid.base).discovery, Discovery::ProcessHeap);
            // Exactly the ceiling: searched (the other headers are zeros).
            let mut laid = lay_out(&plain(width));
            laid.memory.write(ntdll + 0x86, &96u16.to_le_bytes());
            let heaps = walk(&laid);
            assert_eq!(heap_of(&heaps, laid.base).discovery, Discovery::HeapList);
            // The list head is 0x100 into a 0x1000-byte section.
            let laid = lay_out(&plain(width));
            let limits = HeapWalkLimits::new().with_max_list_search_bytes(0x40);
            let heaps = super::super::walk_bytes_with_limits(
                &laid.memory,
                Some(laid.teb),
                &laid.modules,
                &limits,
            );
            let reached = HeapRefusalReason::LimitReached {
                limit: HeapLimit::ListSearchBytes,
                reached: 0x1000,
            };
            assert!(
                heaps.refusals.iter().any(|(_, r)| r.reason == reached),
                "{:?}",
                heaps.refusals
            );
        }
    }

    /// The heap-list search asks the probe as it goes (review minor): a
    /// larger writable section means more polls, and a probe answering
    /// `true` at any of them is a cancel, never a part of a walk.
    #[test]
    fn the_heap_list_search_asks_the_probe_and_a_cancel_is_never_partial() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let polls = |laid: &Laid, stop_at: usize| -> (usize, bool) {
            let count = Arc::new(AtomicUsize::new(0));
            let seen = count.clone();
            let probe: CancelProbe =
                Arc::new(move || seen.fetch_add(1, Ordering::SeqCst) + 1 >= stop_at);
            let checkpoint = Checkpoint::new(Some(&probe));
            let result = walk_bytes_as(
                &laid.memory,
                &[laid.teb],
                &laid.modules,
                Some(super::super::HOST_NTDLL),
                None,
                &HeapWalkLimits::new(),
                &checkpoint,
            );
            (count.load(Ordering::SeqCst), result.is_err())
        };
        let width = HeapWidth::Bits32;
        let small = lay_out(&plain(width));
        let (few, cancelled) = polls(&small, usize::MAX);
        assert!(!cancelled);
        // The same heap with a 1 MiB `.data`: the search alone polls more.
        let mut large = lay_out(&plain(width));
        let mut image = large.memory.regions[&NTDLL32].clone();
        image.resize(0x10_3000, 0);
        large.memory.regions.insert(NTDLL32, image);
        let optional = 0xe0u64;
        let section = NTDLL32 + 0x98 + optional;
        large.memory.write(section + 8, &0x10_1000u32.to_le_bytes());
        // Captured section prefix may grow; listed binary identity stays fixed.
        let (many, cancelled) = polls(&large, usize::MAX);
        assert!(!cancelled);
        assert!(many > few + 50, "{few} polls, then {many}");
        for stop_at in 1..=many {
            let (_, cancelled) = polls(&large, stop_at);
            assert!(
                cancelled,
                "a probe answering true at poll {stop_at} of {many}"
            );
        }
    }

    /// Each ceiling of `HeapWalkLimits` is its own, read back as set, with
    /// the `rdex::limits` defaults; a list's cap is the smaller of its own
    /// ceiling and the list-node one, named for the one that binds.
    #[test]
    fn the_limits_read_back_and_a_list_cap_names_the_binding_ceiling() {
        use crate::limits::*;
        let d = HeapWalkLimits::new();
        assert_eq!(
            (
                d.max_heaps(),
                d.max_segments(),
                d.max_list_nodes(),
                d.max_blocks(),
                d.max_list_search_bytes(),
                d.max_lfh_key_candidates(),
            ),
            (
                MAX_HEAPS,
                MAX_HEAP_SEGMENTS,
                MAX_HEAP_LIST_NODES,
                MAX_HEAP_BLOCKS,
                MAX_HEAP_LIST_SEARCH_BYTES,
                MAX_LFH_KEY_CANDIDATES,
            )
        );
        assert_eq!(HeapWalkLimits::default(), d);
        let l = HeapWalkLimits::new()
            .with_max_heaps(3)
            .with_max_segments(5)
            .with_max_list_nodes(7)
            .with_max_blocks(11)
            .with_max_list_search_bytes(13)
            .with_max_lfh_key_candidates(17);
        assert_eq!(
            (
                l.max_heaps(),
                l.max_segments(),
                l.max_list_nodes(),
                l.max_blocks(),
                l.max_list_search_bytes(),
                l.max_lfh_key_candidates(),
            ),
            (3, 5, 7, 11, 13, 17)
        );
        assert_eq!(l.list_cap(HeapLimit::Heaps), (HeapLimit::Heaps, 3));
        assert_eq!(l.list_cap(HeapLimit::Segments), (HeapLimit::Segments, 5));
        assert_eq!(l.list_cap(HeapLimit::ListNodes), (HeapLimit::ListNodes, 7));
        let tight = l.with_max_list_nodes(4);
        assert_eq!(
            tight.list_cap(HeapLimit::Segments),
            (HeapLimit::ListNodes, 4)
        );
        assert_eq!(tight.list_cap(HeapLimit::Heaps), (HeapLimit::Heaps, 3));
        // Through a walk: a segment ceiling of one stops a heap's second
        // segment by name.
        for name in [
            (HeapLimit::Heaps, "MAX_HEAPS"),
            (HeapLimit::Segments, "MAX_HEAP_SEGMENTS"),
            (HeapLimit::ListNodes, "MAX_HEAP_LIST_NODES"),
            (HeapLimit::Blocks, "MAX_HEAP_BLOCKS"),
            (HeapLimit::ListSearchBytes, "MAX_HEAP_LIST_SEARCH_BYTES"),
            (HeapLimit::LfhKeyCandidates, "MAX_LFH_KEY_CANDIDATES"),
            (HeapLimit::ImageSections, "MAX_HEAP_IMAGE_SECTIONS"),
        ] {
            assert_eq!(name.0.name(), name.1);
        }
    }

    /// A segment list longer than the options' segment ceiling stops there,
    /// naming it.
    #[test]
    fn the_segment_ceiling_of_the_options_stops_the_segment_list() {
        for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
            let laid = lay_out(&plain(width));
            let limits = HeapWalkLimits::new().with_max_segments(0);
            let heaps = super::super::walk_bytes_with_limits(
                &laid.memory,
                Some(laid.teb),
                &laid.modules,
                &limits,
            );
            let heap = heap_of(&heaps, laid.base);
            assert!(heap.blocks.is_empty());
            assert!(
                heap.refusals.iter().any(|r| r.reason
                    == HeapRefusalReason::LimitReached {
                        limit: HeapLimit::Segments,
                        reached: 0,
                    }),
                "{width:?}: {:?}",
                heap.refusals
            );
        }
    }

    /// The options hold what they were given: the probe (which their
    /// checkpoint asks), the limits, and a `ReadOptions`' probe.
    #[test]
    fn the_options_hold_their_probe_and_limits() {
        use super::super::HeapWalkOptions;
        use crate::cancel::ReadOptions;
        use std::sync::Arc;
        let none = HeapWalkOptions::new();
        assert!(none.cancel().is_none());
        assert_eq!(*none.limits(), HeapWalkLimits::new());
        assert!(none.checkpoint().check().is_ok());
        let probe: CancelProbe = Arc::new(|| true);
        let limits = HeapWalkLimits::new().with_max_blocks(9);
        let both = HeapWalkOptions::new()
            .with_cancel(probe.clone())
            .with_limits(limits);
        assert!(both.cancel().is_some_and(|p| p()));
        assert_eq!(*both.limits(), limits);
        assert!(both.checkpoint().check().is_err());
        let from = HeapWalkOptions::from(&ReadOptions::new().with_cancel(probe));
        assert!(from.cancel().is_some_and(|p| p()));
        assert!(
            HeapWalkOptions::from(&ReadOptions::new())
                .cancel()
                .is_none()
        );
        assert!(format!("{both:?}").contains("HeapWalkOptions"));
    }

    /// A gap's end is not the gap's, and a heap whose segments lie away from
    /// its base (a segment heap's) answers nothing at its base: only a heap
    /// with no proven segment is its base address.
    #[test]
    fn a_gap_ends_where_it_says_and_a_walked_heap_has_no_base_extent() {
        let mut h = heap(0x1000, Vec::new());
        h.kind = HeapKind::Segment;
        h.segments.push(HeapSegment {
            base: 0x5000,
            first_block: 0x5000,
            end: 0x6000,
        });
        h.gaps.push(HeapGap {
            start: 0x5000,
            end: 0x6000,
            kind: HeapGapKind::FreePages,
        });
        h.refusals.push(HeapRefusal::new(
            Some(0x5800),
            HeapRefusalReason::ListBroken,
        ));
        let heaps = DumpHeaps::from_parts(vec![h], Vec::new());
        assert!(matches!(heaps.place_at(0x5fff), HeapPlace::Gap(..)));
        assert_eq!(heaps.place_at(0x6000), HeapPlace::Outside);
        assert_eq!(heaps.place_at(0x1000), HeapPlace::Outside);
    }

    /// The last fallback for a world's `ntdll` is a record whose machine the
    /// dump does not carry, never one whose header names another machine:
    /// an ARM64 `ntdll` of build 26100 is not read as the x64 tables'
    /// (K1 fix round 2).
    #[test]
    fn an_ntdll_of_another_machine_is_never_the_fallback() {
        use super::super::ModuleRecord;
        let laid = lay_out(&plain(HeapWidth::Bits32));
        let mut memory = laid.memory.clone();
        let arm64 = 0x7800_0000u64;
        memory.map(arm64, vec![0; 0x200]);
        memory.write(arm64, b"MZ");
        memory.write(arm64 + 0x3c, &0x80u32.to_le_bytes());
        memory.write(arm64 + 0x80, b"PE\0\0");
        memory.write(arm64 + 0x84, &0xAA64u16.to_le_bytes());
        let record = |base: u64| ModuleRecord {
            path: "C:\\Windows\\System32\\ntdll.dll".to_string(),
            base,
            size: 0x1bf000,
            version: Some([10, 0, 26100, 7920]),
            timestamp: Some(0x0197_3ebf),
        };
        let never = Checkpoint::never();
        let walk = |modules: &[ModuleRecord]| {
            super::super::discover::walk_all(&memory, &[], modules, &HeapWalkLimits::new(), &never)
                .expect("no probe")
        };
        let found = |heaps: &DumpHeaps| heaps.heaps.iter().any(|h| h.base == laid.base);
        // Only an ARM64 ntdll: no build for either world, nothing scanned.
        assert!(!found(&walk(&[record(arm64)])));
        // A record the dump does not carry (no machine to read) is the
        // fallback.
        assert!(found(&walk(&[record(arm64), record(0x6600_0000)])));
    }

    /// Unknown identities refuse even inside a measured build; version text
    /// cannot turn a different binary into a measured layout.
    #[test]
    fn an_unmeasured_identity_is_refused_without_a_revision_note() {
        for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
            let laid = lay_out(&plain(width));
            let later = walk_as(&laid, Some([10, 0, 26100, 8037]), Some(0x1111_2222));
            assert!(reported(&later, laid.base).is_empty());
            assert!(matches!(
                heap_of(&later, laid.base).refusals[0].reason,
                HeapRefusalReason::UnknownLayout {
                    ntdll_timestamp: Some(0x1111_2222),
                    ..
                }
            ));
            assert!(later.notes.is_empty());
            let measured = walk_as(
                &laid,
                Some([10, 0, 26100, 8037]),
                Some(measured_identity(width).0),
            );
            assert_eq!(reported(&measured, laid.base), laid.expected);
            assert!(measured.notes.is_empty());
        }
    }

    /// The heap ceiling in a WOW64 dump: the heaps are ordered by world
    /// before the ceiling cuts, and each world that lost heaps says so
    /// (K1 fix round 2).
    #[test]
    fn the_heap_ceiling_cuts_after_the_worlds_are_ordered_and_names_each_world() {
        use super::super::{HeapLimit, walk_bytes_with_limits};
        let ntdll = [
            ("ntdll.dll".to_string(), NTDLL32, 0x1bf000),
            ("ntdll.dll".to_string(), NTDLL64, 0x267000),
        ];
        let mut memory = Synthetic::default();
        map_ntdll_identity(&mut memory, NTDLL32, HeapWidth::Bits32);
        map_ntdll_identity(&mut memory, NTDLL64, HeapWidth::Bits64);
        // 64-bit heaps at lower addresses than the 32-bit ones, so the scan
        // meets them first.
        for i in 0..3u64 {
            let (base, bytes) = nt_heap_region(HeapWidth::Bits64, 0x0100_0000 + i * 0x10_0000);
            memory.map(base, bytes);
            let (base, bytes) = nt_heap_region(HeapWidth::Bits32, 0x4000_0000 + i * 0x10_0000);
            memory.map(base, bytes);
        }
        let count = |heaps: &DumpHeaps, width: HeapWidth| {
            heaps.heaps.iter().filter(|h| h.width == width).count()
        };
        let limits = HeapWalkLimits::new().with_max_heaps(4);
        let heaps = walk_bytes_with_limits(&memory, None, &ntdll, &limits);
        assert_eq!(count(&heaps, HeapWidth::Bits32), 3);
        assert_eq!(count(&heaps, HeapWidth::Bits64), 1);
        let reached = |w: HeapWidth| {
            heaps.refusals.iter().any(|(width, r)| {
                *width == w
                    && r.reason
                        == HeapRefusalReason::LimitReached {
                            limit: HeapLimit::Heaps,
                            reached: 4,
                        }
            })
        };
        assert!(reached(HeapWidth::Bits64), "{:?}", heaps.refusals);
        assert!(!reached(HeapWidth::Bits32), "{:?}", heaps.refusals);
        // A ceiling that cuts into the 32-bit world: both worlds lost heaps.
        let limits = HeapWalkLimits::new().with_max_heaps(2);
        let heaps = walk_bytes_with_limits(&memory, None, &ntdll, &limits);
        assert_eq!(count(&heaps, HeapWidth::Bits32), 2);
        assert_eq!(count(&heaps, HeapWidth::Bits64), 0);
        let worlds: Vec<HeapWidth> = heaps
            .refusals
            .iter()
            .filter(|(_, r)| matches!(r.reason, HeapRefusalReason::LimitReached { .. }))
            .map(|(w, _)| *w)
            .collect();
        assert_eq!(worlds, vec![HeapWidth::Bits32, HeapWidth::Bits64]);
    }

    /// `UnknownLayout`'s sentence says whether the dump recorded a version,
    /// whatever the timestamp (K1 fix round 2).
    #[test]
    fn the_unknown_layout_sentence_follows_the_recorded_version() {
        let unknown = |major, build, ntdll_timestamp| HeapRefusalReason::UnknownLayout {
            major,
            minor: 0,
            build,
            ntdll_timestamp,
            ntdll_size_of_image: None,
        };
        let versioned = unknown(10, 22621, None).to_string();
        assert!(versioned.contains("10.0.22621"), "{versioned}");
        assert!(!versioned.contains("no version"), "{versioned}");
        let stamped = unknown(0, 0, Some(0x0BAD_0BAD)).to_string();
        assert!(stamped.contains("no version"), "{stamped}");
        assert!(stamped.contains("0x0bad0bad"), "{stamped}");
        assert!(!stamped.contains("0.0.0"), "{stamped}");
        let both = unknown(10, 22621, Some(0x1234_5678)).to_string();
        assert!(
            both.contains("10.0.22621") && both.contains("0x12345678"),
            "{both}"
        );
        let neither = unknown(0, 0, None).to_string();
        assert!(
            neither.contains("no version") && neither.contains("no ntdll"),
            "{neither}"
        );
    }

    /// Each world needs its own exact identity; a missing world never
    /// borrows the other world's binary.
    #[test]
    fn each_world_is_judged_only_by_its_own_ntdll_identity() {
        use super::super::ModuleRecord;
        let laid = lay_out(&plain(HeapWidth::Bits32));
        let mut memory = laid.memory.clone();
        // A 64-bit ntdll's header, mapped.
        let x64 = 0x7800_0000u64;
        memory.map(x64, vec![0; 0x200]);
        memory.write(x64, b"MZ");
        memory.write(x64 + 0x3c, &0x80u32.to_le_bytes());
        memory.write(x64 + 0x80, b"PE\0\0");
        memory.write(x64 + 0x84, &0x8664u16.to_le_bytes());
        let record = |base: u64, build: u16| ModuleRecord {
            path: "C:\\Windows\\System32\\ntdll.dll".to_string(),
            base,
            size: if base == NTDLL32 { 0x1bf000 } else { 0x267000 },
            version: Some([10, 0, build, 1]),
            timestamp: Some(if build != 26100 {
                0x1234_5678
            } else if base == NTDLL32 {
                0x0197_3ebf
            } else {
                0x5ffc_11eb
            }),
        };
        let walk = |modules: &[ModuleRecord]| {
            let never = Checkpoint::never();
            super::super::discover::walk_all(&memory, &[], modules, &HeapWalkLimits::new(), &never)
                .expect("no probe")
        };
        let found = |heaps: &DumpHeaps| heaps.heaps.iter().any(|h| h.base == laid.base);
        // The x86 ntdll accepted, the x64 one not: the 32-bit scan runs.
        let own = walk(&[record(x64, 22621), record(NTDLL32, 26100)]);
        assert!(found(&own), "{:?}", own.refusals);
        // The x86 ntdll of another build: no 32-bit scan.
        let other_build = walk(&[record(x64, 26100), record(NTDLL32, 22621)]);
        assert!(!found(&other_build));
        // No x86 ntdll listed (one unmapped, so no machine; one x64): the
        // 32-bit world refuses: neither record proves its identity.
        let fallback = walk(&[record(0x6600_0000, 22621), record(x64, 26100)]);
        assert!(!found(&fallback), "{:?}", fallback.refusals);
    }

    /// `DumpHeaps` is shared between threads (VectRE condition): pinned
    /// here as well as in `cancel_latency.rs`.
    #[test]
    fn dump_heaps_is_send_and_sync() {
        fn shared<T: Send + Sync + 'static>() {}
        shared::<DumpHeaps>();
        shared::<super::super::HeapWalkOptions>();
    }

    /// The serialised form is the two public fields; the lookups come back
    /// on the way in.
    #[cfg(feature = "serde")]
    #[test]
    fn a_deserialised_walk_answers_its_lookups() {
        let laid = lay_out(&plain(HeapWidth::Bits64));
        let heaps = walk(&laid);
        let text = serde_json::to_string(&heaps).expect("serialise");
        assert!(
            !text.contains("leaves") && !text.contains("refusal_index"),
            "{text}"
        );
        let back: DumpHeaps = serde_json::from_str(&text).expect("deserialise");
        assert_eq!(back, heaps);
        for (_, block) in heaps.blocks() {
            assert!(matches!(back.place_at(block.address), HeapPlace::Block(_, b) if b == block));
        }
    }
}

/// The listed binary's identity, not its fixed version alone, chooses a table.
mod identity_contract {
    #[test]
    fn identity_contract_existing_family_discriminants_stay_stable() {
        use super::super::LayoutFamily;
        assert_eq!(LayoutFamily::Nt26100 as u8, 0);
        assert_eq!(LayoutFamily::Segment26100 as u8, 1);
        assert_eq!(LayoutFamily::Nt26100Expanded as u8, 2);
    }

    use super::super::{HeapWalkLimits, ModuleRecord};
    use super::*;
    use crate::cancel::Checkpoint;

    fn walk_identity(
        laid: &Laid,
        version: Option<[u16; 4]>,
        timestamp: Option<u32>,
        size: u64,
    ) -> DumpHeaps {
        let modules: Vec<ModuleRecord> = laid
            .modules
            .iter()
            .map(|(path, base, _)| ModuleRecord {
                path: path.clone(),
                base: *base,
                size,
                version,
                timestamp,
            })
            .collect();
        super::super::discover::walk_all(
            &laid.memory,
            &[laid.teb],
            &modules,
            &HeapWalkLimits::new(),
            &Checkpoint::never(),
        )
        .expect("no cancellation")
    }

    fn original(width: HeapWidth) -> (u32, u64) {
        match width {
            HeapWidth::Bits32 => (0x0197_3ebf, 0x1bf000),
            HeapWidth::Bits64 => (0x5ffc_11eb, 0x267000),
        }
    }

    #[test]
    fn identity_contract_same_build_unknown_stamp_never_walks() {
        for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
            let laid = lay_out(&plain(width));
            let (_, size) = original(width);
            let out = walk_identity(&laid, Some([10, 0, 26100, 7920]), Some(0x1234_5678), size);
            assert!(
                reported(&out, laid.base).is_empty(),
                "an unknown binary was walked"
            );
            assert!(out.heaps.iter().any(|h| {
                h.refusals
                    .iter()
                    .any(|r| matches!(r.reason, HeapRefusalReason::UnknownLayout { .. }))
            }));
        }
    }

    #[test]
    fn identity_contract_known_stamp_wrong_size_never_walks() {
        for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
            let laid = lay_out(&plain(width));
            let (stamp, size) = original(width);
            let out = walk_identity(&laid, None, Some(stamp), size + 0x1000);
            assert!(
                reported(&out, laid.base).is_empty(),
                "timestamp alone admitted a different image size"
            );
        }
    }

    #[test]
    fn identity_contract_known_binary_does_not_depend_on_version_text() {
        for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
            let laid = lay_out(&plain(width));
            let (stamp, size) = original(width);
            let out = walk_identity(&laid, Some([6, 2, 26100, 65535]), Some(stamp), size);
            assert_eq!(reported(&out, laid.base), laid.expected);
            assert!(
                out.notes.is_empty(),
                "a known binary was treated as an unmeasured layout"
            );
        }
    }

    #[test]
    fn identity_contract_live_binary_selects_expanded_table() {
        for (width, stamp, size) in [
            (HeapWidth::Bits32, 0xd194_7208, 0x1c4000),
            (HeapWidth::Bits64, 0x6715_6ed3, 0x26c000),
            (HeapWidth::Bits32, 0x1778_28de, 0x1c4000),
            (HeapWidth::Bits64, 0xa2b8_4216, 0x26c000),
        ] {
            let laid = lay_out(&plain(width));
            let out = walk_identity(&laid, Some([10, 0, 26100, 9818]), Some(stamp), size);
            let heap = out.heaps.iter().find(|h| h.base == laid.base).unwrap();
            assert_eq!(
                heap.layout.map(|l| l.name()),
                Some("nt-10.0.26100-expanded")
            );
            assert_eq!(reported(&out, laid.base), laid.expected);
        }
    }

    #[test]
    fn identity_contract_other_width_cannot_supply_its_neighbor() {
        let laid = lay_out(&plain(HeapWidth::Bits32));
        let out = walk_identity(
            &laid,
            Some([10, 0, 26100, 7920]),
            Some(0x5ffc_11eb),
            0x267000,
        );
        assert!(
            reported(&out, laid.base).is_empty(),
            "x64 identity admitted x86 table"
        );
    }
}

#[cfg(feature = "serde")]
#[test]
fn published_refusal_wire_preserves_size_absence_zero_and_all_other_reasons() {
    use super::HeapRefusal;
    for size in [None, Some(0u32), Some(0x267000)] {
        let mut source = serde_json::json!({"at":17,"reason":{"UnknownLayout":{
            "major":10,"minor":0,"build":22621,"ntdll_timestamp":19
        }}});
        if let Some(size) = size {
            source["reason"]["UnknownLayout"]["ntdll_size_of_image"] = size.into();
        }
        let value: HeapRefusal = serde_json::from_value(source.clone()).unwrap();
        assert_eq!(value.ntdll_size_of_image(), size);
        assert_eq!(value.code(), "PE0140");
        let super::HeapRefusalReason::UnknownLayout {
            ntdll_size_of_image,
            ..
        } = value.reason
        else {
            panic!("wrong refusal");
        };
        assert_eq!(ntdll_size_of_image, size);
        assert!(value.reason.to_string().contains("SizeOfImage"));
        source["reason"]["UnknownLayout"]["ntdll_size_of_image"] = serde_json::json!(size);
        assert_eq!(serde_json::to_value(value).unwrap(), source);
    }
    for reason in every_reason() {
        let value = HeapRefusal::new(Some(9), reason);
        let encoded = serde_json::to_value(value).unwrap();
        if !matches!(reason, super::HeapRefusalReason::UnknownLayout { .. }) {
            assert_eq!(encoded["reason"], serde_json::to_value(reason).unwrap());
        }
        let back: HeapRefusal = serde_json::from_value(encoded).unwrap();
        assert_eq!(back, value);
    }
}
