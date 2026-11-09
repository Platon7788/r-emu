//! The segment heap walker and the CRT refinement over synthetic heaps
//! built as plain data (task K1).
//!
//! A [`SegModel`] is a 64-bit segment heap described as data: its keys,
//! one page segment whose descriptors hold a VS subsegment (its chunks), a
//! few LFH subsegments (their busy bitmaps and delay-free lists), a block
//! of its own and free pages, and a large block on the tree. It is laid out
//! into [`Synthetic`] memory with the offsets of `segment::x64`, and the
//! walk must give the model back.

use proptest::prelude::*;

use super::mem::Synthetic;
use super::segment::x64;
use super::{
    BlockOrigin, BlockState, CrtBlockUse, DumpHeaps, HeapGapKind, HeapKind, HeapRefusalReason,
    InternalKind, walk_bytes,
};

const BASE: u64 = 0x0000_0100_0000_0000;
const SEGMENT: u64 = 0x0000_0100_0010_0000;
/// ctx1's page segment (64 KiB units): free after its header, so the heap
/// key has two votes and a broken VS chain does not leave it unproven.
const SEGMENT2: u64 = 0x0000_0100_0100_0000;
const LARGE_NODE: u64 = BASE + 0x800;
const PAGE: u64 = 0x1000;

#[derive(Debug, Clone)]
struct Chunk {
    units: u16,
    allocated: bool,
    skip: bool,
    unused: u16,
}

#[derive(Debug, Clone)]
struct Lfh {
    block_size: u16,
    count: u16,
    busy: Vec<bool>,
    unused: Vec<u16>,
    /// Indices of busy blocks on the delay-free list, in list order.
    delayed: Vec<u16>,
}

#[derive(Debug, Clone)]
struct SegModel {
    heap_key: u64,
    lfh_key: u32,
    chunks: Vec<Chunk>,
    lfhs: Vec<Lfh>,
    block_unused: u32,
    large: bool,
}

fn put64(m: &mut Synthetic, at: u64, v: u64) {
    m.write(at, &v.to_le_bytes());
}

/// `(address, user_address, user_size, state)` the walk should report busy
/// or free.
type Expected = Vec<(u64, Option<u64>, Option<u64>, BlockState)>;

fn lay_out(model: &SegModel) -> (Synthetic, Expected) {
    let mut m = Synthetic::default();
    super::tests::map_ntdll_identity(&mut m, 0x0000_7ff0_0000_0000, super::HeapWidth::Bits64);
    m.map(BASE, vec![0; 0x1000]);
    m.map(SEGMENT, vec![0; 0x10_0000]);
    let mut expected = Vec::new();
    m.write(
        BASE + 0x10,
        &super::layout::SEGMENT_HEAP_SIGNATURE.to_le_bytes(),
    );
    let ctx0 = BASE + x64::SEG_CONTEXTS;
    let ctx1 = ctx0 + x64::SEG_CONTEXT_SIZE;
    for (ctx, shift, first) in [(ctx0, 12u8, 2u8), (ctx1, 16, 1)] {
        m.write(ctx + x64::CTX_UNIT_SHIFT, &[shift]);
        m.write(ctx + x64::CTX_FIRST_DESCRIPTOR, &[first]);
        put64(&mut m, ctx + x64::CTX_HEAP, BASE);
        let head = ctx + x64::CTX_SEGMENT_LIST;
        put64(&mut m, head, head);
        put64(&mut m, head + 8, head);
    }
    // ctx1's one segment: its header page, then free to its end.
    let head1 = ctx1 + x64::CTX_SEGMENT_LIST;
    m.map(SEGMENT2, vec![0; 0x1000]);
    put64(&mut m, head1, SEGMENT2);
    put64(&mut m, head1 + 8, SEGMENT2);
    put64(&mut m, SEGMENT2, head1);
    put64(&mut m, SEGMENT2 + 8, head1);
    put64(
        &mut m,
        SEGMENT2 + x64::PAGE_SEGMENT_SIGNATURE,
        SEGMENT2 ^ ctx1 ^ model.heap_key,
    );
    m.write(
        SEGMENT2 + x64::DESCRIPTOR_SIZE + x64::DESCRIPTOR_UNIT_SIZE,
        &[255],
    );
    // ctx0's one segment.
    let head = ctx0 + x64::CTX_SEGMENT_LIST;
    put64(&mut m, head, SEGMENT);
    put64(&mut m, head + 8, SEGMENT);
    put64(&mut m, SEGMENT, head);
    put64(&mut m, SEGMENT + 8, head);
    put64(
        &mut m,
        SEGMENT + x64::PAGE_SEGMENT_SIGNATURE,
        SEGMENT ^ ctx0 ^ model.heap_key,
    );
    let descriptor = |i: u64| SEGMENT + i * x64::DESCRIPTOR_SIZE;
    let set_range = |m: &mut Synthetic, i: u64, flags: u8, units: u8, unused: u32| {
        m.write(descriptor(i) + x64::DESCRIPTOR_RANGE_FLAGS, &[flags]);
        m.write(descriptor(i) + x64::DESCRIPTOR_UNIT_SIZE, &[units]);
        m.write(
            descriptor(i) + x64::DESCRIPTOR_UNUSED_BYTES,
            &unused.to_le_bytes(),
        );
    };
    // Descriptor 2: a VS subsegment of 4 pages.
    let vs = SEGMENT + 2 * PAGE;
    set_range(&mut m, 2, 0x0f, 4, 0);
    let first_chunk = vs + 0x30;
    let area = 4 * PAGE - 0x30;
    m.write(
        vs + x64::VS_SUBSEGMENT_SIZE_FIELD,
        &((area / 16) as u16).to_le_bytes(),
    );
    let mut at = first_chunk;
    let mut previous = 0u64;
    let mut chunks = model.chunks.clone();
    // The last chunk takes what is left of the area.
    let used: u64 = chunks.iter().map(|c| u64::from(c.units) * 16).sum();
    chunks.push(Chunk {
        units: ((area - used) / 16) as u16,
        allocated: false,
        skip: false,
        unused: 0,
    });
    for chunk in &chunks {
        let units = u64::from(chunk.units);
        let bits = (units << 16) | (previous << 32) | (u64::from(chunk.allocated) << 48);
        put64(&mut m, at, bits ^ at ^ model.heap_key);
        let size = units * 16;
        if chunk.allocated {
            let mut chunk_bits = 0u32;
            if chunk.skip {
                chunk_bits |= 1 << 9;
            }
            if chunk.unused > 0 {
                chunk_bits |= 1 << 8;
                m.write(at + size - 2, &chunk.unused.to_le_bytes());
            }
            m.write(at + x64::VS_ALLOCATED_BITS, &chunk_bits.to_le_bytes());
            let state = if chunk.skip {
                BlockState::Internal(InternalKind::Allocator)
            } else {
                BlockState::Busy
            };
            let user = if chunk.skip {
                size - 16
            } else {
                size - 16 - u64::from(chunk.unused)
            };
            if !chunk.skip {
                expected.push((at, Some(at + 16), Some(user), state));
            }
        } else {
            expected.push((at, None, None, BlockState::Free));
        }
        previous = units;
        at += size;
    }
    // Descriptors 6..: one-page LFH subsegments.
    let mut i = 6u64;
    for lfh in &model.lfhs {
        let range = SEGMENT + i * PAGE;
        set_range(&mut m, i, 0x0b, 1, 0);
        let count = u64::from(lfh.count);
        let first = (x64::LFH_BLOCK_BITMAP + count.div_ceil(32) * 8).div_ceil(16) * 16;
        let offsets = u32::from(lfh.block_size) | ((first as u32) << 16);
        m.write(range + x64::LFH_BLOCK_COUNT, &lfh.count.to_le_bytes());
        m.write(
            range + x64::LFH_BLOCK_OFFSETS,
            &(offsets ^ model.lfh_key ^ ((range >> 12) as u32)).to_le_bytes(),
        );
        let mut words = vec![0u64; count.div_ceil(32) as usize];
        for b in 0..count {
            let block = range + first + b * u64::from(lfh.block_size);
            let busy = lfh.busy[b as usize];
            let unused = lfh.unused[b as usize];
            if busy {
                words[(b / 32) as usize] |= 1 << (b % 32);
                if unused > 0 {
                    words[(b / 32) as usize] |= 1 << (32 + b % 32);
                    m.write(block + u64::from(lfh.block_size) - 2, &unused.to_le_bytes());
                }
            }
            let delayed = lfh.delayed.contains(&(b as u16));
            let size = u64::from(lfh.block_size);
            if busy && !delayed {
                expected.push((
                    block,
                    Some(block),
                    Some(size - u64::from(unused)),
                    BlockState::Busy,
                ));
            } else {
                expected.push((block, None, None, BlockState::Free));
            }
        }
        for (w, word) in words.iter().enumerate() {
            put64(&mut m, range + x64::LFH_BLOCK_BITMAP + w as u64 * 8, *word);
        }
        // The delay-free list: indices + 1 through each block's first u16.
        let head = lfh.delayed.first().map_or(0, |&b| b + 1);
        m.write(range + x64::LFH_STATE, &head.to_le_bytes());
        m.write(
            range + x64::LFH_DELAY_FREE_COUNT,
            &(lfh.delayed.len() as u16).to_le_bytes(),
        );
        for (k, &b) in lfh.delayed.iter().enumerate() {
            let next = lfh.delayed.get(k + 1).map_or(0, |&n| n + 1);
            let block = range + first + u64::from(b) * u64::from(lfh.block_size);
            m.write(block, &next.to_le_bytes());
        }
        i += 1;
    }
    // A block of its own, three pages, then free pages to the end.
    let block = SEGMENT + i * PAGE;
    set_range(&mut m, i, 0x03, 3, model.block_unused);
    expected.push((
        block,
        Some(block),
        Some(3 * PAGE - u64::from(model.block_unused)),
        BlockState::Busy,
    ));
    i += 3;
    set_range(&mut m, i, 0x00, (256 - i) as u8, 0);
    // The large-block tree: one node, or none.
    if model.large {
        put64(&mut m, BASE + x64::LARGE_ROOT, LARGE_NODE);
        put64(
            &mut m,
            LARGE_NODE + x64::LARGE_VIRTUAL_ADDRESS,
            0x0000_0200_0000_0000 | 0x123,
        );
        put64(&mut m, LARGE_NODE + x64::LARGE_PAGES, 0x40 << 12);
        let large = 0x0000_0200_0000_0000;
        expected.push((
            large,
            Some(large),
            Some(0x40 * PAGE - 0x123),
            BlockState::Busy,
        ));
    }
    expected.sort_by_key(|e| e.0);
    (m, expected)
}

/// Exact original identity supplied by the explicitly mapped PE prefix.
fn ntdll() -> Vec<(String, u64, u64)> {
    vec![("ntdll.dll".to_string(), 0x0000_7ff0_0000_0000, 0x267000)]
}

fn walked(memory: &Synthetic) -> DumpHeaps {
    walk_bytes(memory, None, &ntdll())
}

fn reported(heaps: &DumpHeaps) -> Expected {
    let heap = heaps
        .heaps
        .iter()
        .find(|h| h.base == BASE)
        .expect("the segment heap is found by the scan");
    let mut out: Expected = heap
        .blocks
        .iter()
        .filter(|b| matches!(b.state, BlockState::Busy | BlockState::Free))
        .map(|b| (b.address, b.user_address, b.user_size, b.state))
        .collect();
    out.sort_by_key(|e| e.0);
    out
}

/// Four one-page LFH subsegments of different shapes. The first (16-byte
/// blocks, as many as fit) is tight on both sides, and that is what pins the
/// key: with only loose subsegments the key is ambiguous and refused
/// (`LfhKeyNotProven`), which a real heap's dozens of shapes never leave it.
/// Some blocks busy, a few with unused bytes, block 0 on the delay list.
fn lfhs(busy_seed: u64) -> Vec<Lfh> {
    [(0x10u16, 248u16), (0x30, 80), (0x50, 48), (0x100, 15)]
        .iter()
        .enumerate()
        .map(|(n, &(block_size, count))| {
            let busy: Vec<bool> = (0..count)
                .map(|b| (busy_seed >> ((b as u64 + n as u64) % 64)) & 1 == 1 || b == 0)
                .collect();
            let unused: Vec<u16> = (0..count)
                .map(|b| {
                    if busy[b as usize] && b % 3 == 1 {
                        (b % 7) + 1
                    } else {
                        0
                    }
                })
                .collect();
            Lfh {
                block_size,
                count,
                delayed: vec![0],
                busy,
                unused,
            }
        })
        .collect()
}

fn model(chunks: Vec<Chunk>, heap_key: u64, lfh_key: u32, seed: u64) -> SegModel {
    SegModel {
        heap_key,
        lfh_key,
        chunks,
        lfhs: lfhs(seed),
        block_unused: 0x123,
        large: true,
    }
}

fn chunk() -> impl Strategy<Value = Chunk> {
    (2u16..40, any::<bool>(), 0u8..8, 0u16..12).prop_map(|(units, allocated, skip, unused)| Chunk {
        units,
        allocated,
        skip: allocated && skip == 0,
        unused: if allocated { unused } else { 0 },
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// A synthetic segment heap walks back to its model: VS chunks, LFH
    /// blocks (delay-freed ones free), its own block, the large block.
    #[test]
    fn a_synthetic_segment_heap_walks_back_to_its_model(
        chunks in prop::collection::vec(chunk(), 1..30),
        heap_key in any::<u64>(),
        lfh_key in any::<u32>(),
        seed in any::<u64>(),
    ) {
        let model = model(chunks, heap_key, lfh_key, seed);
        let (memory, expected) = lay_out(&model);
        let heaps = walked(&memory);
        let heap = heaps.heaps.iter().find(|h| h.base == BASE).expect("found");
        prop_assert_eq!(heap.kind, HeapKind::Segment);
        prop_assert!(heap.refusals.is_empty(), "refusals: {:?}", heap.refusals);
        prop_assert_eq!(reported(&heaps), expected);
        prop_assert!(heap.gaps.iter().any(|g| g.kind == HeapGapKind::FreePages));
    }
}

#[test]
fn a_vs_chunk_that_does_not_chain_is_refused_and_nothing_after_it_is_reported() {
    let chunks = vec![
        Chunk {
            units: 4,
            allocated: true,
            skip: false,
            unused: 3,
        },
        Chunk {
            units: 6,
            allocated: true,
            skip: false,
            unused: 0,
        },
        Chunk {
            units: 5,
            allocated: false,
            skip: false,
            unused: 0,
        },
    ];
    let model = model(chunks, 0x1122_3344_5566_7788, 0xdead_beef, 0x5555);
    let (mut memory, _) = lay_out(&model);
    // The second chunk's previous size, off by one.
    let second = SEGMENT + 2 * PAGE + 0x30 + 4 * 16;
    let bits = (6u64 << 16) | (5u64 << 32) | (1 << 48);
    put64(&mut memory, second, bits ^ second ^ model.heap_key);
    let heaps = walked(&memory);
    let heap = heaps.heaps.iter().find(|h| h.base == BASE).expect("found");
    assert!(
        heap.refusals
            .iter()
            .any(|r| r.reason == HeapRefusalReason::VsChunkInvalid && r.at == Some(second))
    );
    assert!(
        !heap
            .blocks
            .iter()
            .any(|b| matches!(b.origin, BlockOrigin::Vs { .. }) && b.address >= second)
    );
    assert!(
        heap.blocks
            .iter()
            .any(|b| matches!(b.origin, BlockOrigin::Vs { .. }) && b.address < second)
    );
}

/// Take ctx1's segment off its list: the world's heap key then has the one
/// vote of ctx0's segment.
fn without_the_second_vote(memory: &mut Synthetic) {
    let head1 = BASE + x64::SEG_CONTEXTS + x64::SEG_CONTEXT_SIZE + x64::CTX_SEGMENT_LIST;
    put64(memory, head1, head1);
    put64(memory, head1 + 8, head1);
}

/// One page segment is one vote: its key stands only when a VS subsegment
/// chains under it to its end (review I2). Here the one segment's signature
/// is wrong, so the key it yields decodes no VS chunk, and nothing of the
/// heap is reported (it is not guessed with that key).
#[test]
fn a_one_vote_heap_key_without_a_chained_vs_subsegment_is_not_proven() {
    let model = model(vec![], 0x0102_0304_0506_0708, 0x0bad_f00d, 1);
    let (mut memory, _) = lay_out(&model);
    without_the_second_vote(&mut memory);
    put64(&mut memory, SEGMENT + x64::PAGE_SEGMENT_SIGNATURE, 0x4242);
    let heaps = walked(&memory);
    let heap = heaps.heaps.iter().find(|h| h.base == BASE).expect("found");
    assert!(
        heap.refusals
            .iter()
            .any(|r| r.reason == HeapRefusalReason::HeapKeyNotProven),
        "{:?}",
        heap.refusals
    );
    assert!(heap.blocks.is_empty(), "{:?}", heap.blocks.first());
    assert!(heap.segments.is_empty());
    // And the same one vote with its signature right walks: the VS
    // subsegment chains, which is the second proof.
    let (mut memory, expected) = lay_out(&model);
    without_the_second_vote(&mut memory);
    assert_eq!(reported(&walked(&memory)), expected);
}

#[test]
fn an_encoded_large_tree_is_refused_by_name() {
    let model = model(vec![], 7, 9, 3);
    let (mut memory, _) = lay_out(&model);
    put64(&mut memory, BASE + x64::LARGE_ENCODED, 1);
    let heaps = walked(&memory);
    let heap = heaps.heaps.iter().find(|h| h.base == BASE).expect("found");
    assert!(
        heap.refusals
            .iter()
            .any(|r| r.reason == HeapRefusalReason::LargeTreeEncoded)
    );
    assert!(!heap.blocks.iter().any(|b| b.origin == BlockOrigin::Large));
}

#[test]
fn a_delay_free_list_that_disagrees_with_its_count_refuses_the_subsegment() {
    let model = model(vec![], 11, 13, u64::MAX);
    let (mut memory, _) = lay_out(&model);
    let range = SEGMENT + 6 * PAGE;
    memory.write(range + x64::LFH_DELAY_FREE_COUNT, &2u16.to_le_bytes());
    let heaps = walked(&memory);
    let heap = heaps.heaps.iter().find(|h| h.base == BASE).expect("found");
    assert!(
        heap.refusals
            .iter()
            .any(|r| r.reason == HeapRefusalReason::ListBroken && r.at == Some(range))
    );
    assert!(
        !heap
            .blocks
            .iter()
            .any(|b| b.origin == BlockOrigin::Lfh { subsegment: range })
    );
}

/// The CRT refinement: a busy block whose bytes are a `_CrtMemBlockHeader`
/// with both no-man's-land gaps is refined; one gap byte off, it is not.
#[test]
fn a_crt_debug_block_is_recognised_only_with_both_gaps() {
    for intact in [true, false] {
        let mut model = model(vec![], 21, 23, 5);
        model.block_unused = 0x123;
        let (mut memory, _) = lay_out(&model);
        // The block of its own: 3 pages less 0x123 unused bytes, at the
        // first page after the LFH subsegments.
        let block = SEGMENT + 10 * PAGE;
        let user_size = 3 * PAGE - 0x123;
        let data = user_size - 0x30 - 4;
        memory.write(block + 0x18, &77u32.to_le_bytes()); // line
        memory.write(block + 0x1c, &(4u32 | (9 << 16)).to_le_bytes()); // client, subtype 9
        put64(&mut memory, block + 0x20, data);
        memory.write(block + 0x28, &1234u32.to_le_bytes());
        memory.write(block + 0x2c, &[0xfd; 4]);
        memory.write(
            block + 0x30 + data,
            &[0xfd, 0xfd, 0xfd, if intact { 0xfd } else { 0xfc }],
        );
        let heaps = walked(&memory);
        let heap = heaps.heaps.iter().find(|h| h.base == BASE).expect("found");
        if intact {
            assert_eq!(
                heap.crt_debug_blocks.len(),
                1,
                "{:?}",
                heap.crt_debug_blocks
            );
            let crt = heap.crt_debug_blocks[0];
            assert_eq!(
                (
                    crt.block,
                    crt.user_address,
                    crt.user_size,
                    crt.block_use,
                    crt.subtype,
                    crt.request,
                    crt.line
                ),
                (block, block + 0x30, data, CrtBlockUse::Client, 9, 1234, 77)
            );
            // One allocation, one heap block: the link both ways (VectRE
            // condition d).
            let (owner, heap_block) = heaps.block_of(&crt).expect("its heap block");
            assert_eq!((owner.base, heap_block.address), (BASE, block));
            assert_eq!(heap.block(block), Some(heap_block));
            assert_eq!(heap.crt_debug_block(heap_block), Some(&crt));
            let other = heap
                .blocks
                .iter()
                .find(|b| b.address != block)
                .expect("another");
            assert_eq!(heap.crt_debug_block(other), None);
        } else {
            assert!(heap.crt_debug_blocks.is_empty());
        }
    }
}

/// With only loose LFH subsegments several keys fit every one of them: the
/// walk refuses the key rather than pick one.
#[test]
fn an_lfh_key_that_several_values_satisfy_is_refused() {
    let mut model = model(vec![], 31, 0x1357_9bdf, 0xffff);
    model.lfhs.remove(0); // the tight 16-byte subsegment
    let (memory, _) = lay_out(&model);
    let heaps = walked(&memory);
    let heap = heaps.heaps.iter().find(|h| h.base == BASE).expect("found");
    assert!(
        heap.refusals
            .iter()
            .any(|r| r.reason == HeapRefusalReason::LfhKeyNotProven)
    );
    assert!(
        !heap
            .blocks
            .iter()
            .any(|b| matches!(b.origin, BlockOrigin::Lfh { .. }))
    );
}

/// Every block use the CRT writes, an empty allocation (`malloc(0)`: the
/// header and the two gaps fill the block exactly), and a free block that
/// carries the same bytes: only a busy block is refined.
#[test]
fn every_crt_block_use_an_empty_allocation_and_only_busy_blocks() {
    let block = SEGMENT + 10 * PAGE;
    let write_header = |memory: &mut Synthetic, user_size: u64, block_use: u32| -> u64 {
        let data = user_size - 0x30 - 4;
        memory.write(block + 0x1c, &block_use.to_le_bytes());
        put64(memory, block + 0x20, data);
        memory.write(block + 0x2c, &[0xfd; 4]);
        memory.write(block + 0x30 + data, &[0xfd; 4]);
        data
    };
    for (raw, expected) in [
        (0u32, CrtBlockUse::Free),
        (1, CrtBlockUse::Normal),
        (2, CrtBlockUse::Crt),
        (3, CrtBlockUse::Ignore),
        (4, CrtBlockUse::Client),
    ] {
        let model = model(vec![], 41, 43, 7);
        let (mut memory, _) = lay_out(&model);
        let data = write_header(&mut memory, 3 * PAGE - 0x123, raw);
        let heaps = walked(&memory);
        let heap = heaps.heaps.iter().find(|h| h.base == BASE).expect("found");
        assert_eq!(heap.crt_debug_blocks.len(), 1);
        assert_eq!(heap.crt_debug_blocks[0].block_use, expected);
        assert_eq!(heap.crt_debug_blocks[0].user_size, data);
    }
    // An unknown use is not a CRT block.
    let model_ = model(vec![], 41, 43, 7);
    let (mut memory, _) = lay_out(&model_);
    write_header(&mut memory, 3 * PAGE - 0x123, 5);
    let heaps = walked(&memory);
    let heap = heaps.heaps.iter().find(|h| h.base == BASE).expect("found");
    assert!(heap.crt_debug_blocks.is_empty());
    // malloc(0): the block's user size is exactly header plus both gaps.
    let mut empty = model(vec![], 41, 43, 7);
    empty.block_unused = (3 * PAGE - 0x34) as u32;
    let (mut memory, _) = lay_out(&empty);
    let data = write_header(&mut memory, 0x34, 1);
    assert_eq!(data, 0);
    let heaps = walked(&memory);
    let heap = heaps.heaps.iter().find(|h| h.base == BASE).expect("found");
    assert_eq!(heap.crt_debug_blocks.len(), 1, "malloc(0) is a CRT block");
    assert_eq!(heap.crt_debug_blocks[0].user_size, 0);
    // Smaller than a header and its gaps: not one.
    let mut tiny = model(vec![], 41, 43, 7);
    tiny.block_unused = (3 * PAGE - 0x20) as u32;
    let (memory, _) = lay_out(&tiny);
    let heaps = walked(&memory);
    let heap = heaps.heaps.iter().find(|h| h.base == BASE).expect("found");
    assert!(heap.crt_debug_blocks.is_empty());
}

/// The same bytes in a free VS chunk are not a CRT block.
#[test]
fn a_free_chunk_holding_crt_bytes_is_not_refined() {
    let chunks = vec![Chunk {
        units: 8,
        allocated: false,
        skip: false,
        unused: 0,
    }];
    let model = model(chunks, 51, 53, 9);
    let (mut memory, _) = lay_out(&model);
    let user = SEGMENT + 2 * PAGE + 0x30 + 16;
    let size = 8 * 16 - 16;
    let data = size - 0x30 - 4;
    memory.write(user + 0x1c, &1u32.to_le_bytes());
    put64(&mut memory, user + 0x20, data);
    memory.write(user + 0x2c, &[0xfd; 4]);
    memory.write(user + 0x30 + data, &[0xfd; 4]);
    let heaps = walked(&memory);
    let heap = heaps.heaps.iter().find(|h| h.base == BASE).expect("found");
    assert!(
        heap.blocks
            .iter()
            .any(|b| b.address == user - 16 && b.state == BlockState::Free)
    );
    assert!(heap.crt_debug_blocks.is_empty());
}

/// The segment heap walker's edges (closing the mutation sweep's survivors
/// in `segment.rs`): every check of a context, a range, a VS chunk, an LFH
/// delay-free list and a large block, the keys' derivations, and the block
/// budget.
mod edges {
    use super::*;
    use crate::dump_heap::segment::{LfhKey, LfhRange, derive_heap_key, derive_lfh_key_capped};

    const HEAP_KEY: u64 = 0x0123_4567_89ab_cdef;
    const LFH_KEY: u32 = 0x2468_ace0;
    const VS: u64 = SEGMENT + 2 * PAGE;
    const FIRST_CHUNK: u64 = VS + 0x30;
    const LFH0: u64 = SEGMENT + 6 * PAGE;
    const FREE: u64 = SEGMENT + 13 * PAGE;

    fn descriptor(i: u64) -> u64 {
        SEGMENT + i * x64::DESCRIPTOR_SIZE
    }

    fn base_model() -> SegModel {
        model(
            vec![
                Chunk {
                    units: 4,
                    allocated: true,
                    skip: false,
                    unused: 0,
                },
                Chunk {
                    units: 6,
                    allocated: true,
                    skip: false,
                    unused: 2,
                },
            ],
            HEAP_KEY,
            LFH_KEY,
            0x1234_5678_9abc_def0,
        )
    }

    fn heap(heaps: &DumpHeaps) -> &crate::dump_heap::Heap {
        heaps.heaps.iter().find(|h| h.base == BASE).expect("found")
    }

    fn refused(heaps: &DumpHeaps, reason: HeapRefusalReason, at: Option<u64>) -> bool {
        heap(heaps)
            .refusals
            .iter()
            .any(|r| r.reason == reason && (at.is_none() || r.at == at))
    }

    fn chunk_header(
        m: &mut Synthetic,
        at: u64,
        units: u64,
        previous: u64,
        allocated: u64,
        top: u64,
    ) {
        let bits = (units << 16) | (previous << 32) | (allocated << 48) | (top << 56);
        put64(m, at, bits ^ at ^ HEAP_KEY);
    }

    #[test]
    fn the_segments_ranges_and_gaps_are_where_the_descriptors_put_them() {
        let (memory, _) = lay_out(&base_model());
        let heaps = walked(&memory);
        let h = heap(&heaps);
        // ctx0's segment, then ctx1's (the second vote for the heap key).
        assert_eq!(h.segments.len(), 2);
        let second = h.segments[1];
        assert_eq!(
            (second.base, second.first_block, second.end),
            (SEGMENT2, SEGMENT2 + 0x1_0000, SEGMENT2 + 256 * 0x1_0000)
        );
        // Each page segment's descriptors are its header.
        for (base, first) in [
            (SEGMENT, SEGMENT + 2 * PAGE),
            (SEGMENT2, SEGMENT2 + 0x1_0000),
        ] {
            assert!(
                h.gaps
                    .iter()
                    .any(|g| (g.start, g.end, g.kind) == (base, first, HeapGapKind::SegmentHeader))
            );
        }
        let s = h.segments[0];
        assert_eq!(
            (s.base, s.first_block, s.end),
            (SEGMENT, SEGMENT + 2 * PAGE, SEGMENT + 256 * PAGE)
        );
        let at = |a: u64| h.blocks.iter().find(|b| b.address == a).expect("a block");
        assert_eq!(
            at(VS).state,
            BlockState::Internal(InternalKind::VsSubsegment)
        );
        assert_eq!(at(VS).block_size, 4 * PAGE);
        assert_eq!(
            at(LFH0).state,
            BlockState::Internal(InternalKind::LfhSubsegment)
        );
        assert!(
            h.gaps.iter().any(|g| (g.start, g.end, g.kind)
                == (FREE, SEGMENT + 256 * PAGE, HeapGapKind::FreePages))
        );
        // The same range allocated but not committed is uncommitted, not free.
        let (mut memory, _) = lay_out(&base_model());
        memory.write(descriptor(13) + x64::DESCRIPTOR_RANGE_FLAGS, &[0x02]);
        let heaps = walked(&memory);
        assert!(
            heap(&heaps).gaps.iter().any(|g| (g.start, g.end, g.kind)
                == (FREE, SEGMENT + 256 * PAGE, HeapGapKind::Uncommitted))
        );
    }

    #[test]
    fn a_context_not_this_heap_s_or_with_an_impossible_unit_is_a_head_that_does_not_hold() {
        for (offset, bytes) in [
            (x64::CTX_HEAP, (BASE + 8).to_le_bytes().to_vec()),
            (x64::CTX_UNIT_SHIFT, vec![25]),
            (x64::CTX_UNIT_SHIFT, vec![11]),
        ] {
            let (mut memory, _) = lay_out(&base_model());
            memory.write(BASE + x64::SEG_CONTEXTS + offset, &bytes);
            let heaps = walked(&memory);
            assert!(
                refused(&heaps, HeapRefusalReason::HeadInvalid, Some(BASE)),
                "{offset:#x}"
            );
            assert!(heap(&heaps).blocks.is_empty());
        }
    }

    /// A page segment whose range another already holds is a range overlap
    /// (K1 fix round 2: it was `SegmentInvalid`), refused whole.
    #[test]
    fn a_page_segment_inside_another_is_a_range_overlap() {
        let (mut memory, _) = lay_out(&base_model());
        // ctx1's segment moved inside ctx0's (its free pages), its
        // signature right for ctx1.
        let ctx1 = BASE + x64::SEG_CONTEXTS + x64::SEG_CONTEXT_SIZE;
        let head1 = ctx1 + x64::CTX_SEGMENT_LIST;
        let inner = SEGMENT + 0x8_0000;
        put64(&mut memory, head1, inner);
        put64(&mut memory, head1 + 8, inner);
        put64(&mut memory, inner, head1);
        put64(&mut memory, inner + 8, head1);
        put64(
            &mut memory,
            inner + x64::PAGE_SEGMENT_SIGNATURE,
            inner ^ ctx1 ^ HEAP_KEY,
        );
        let heaps = walked(&memory);
        assert!(
            refused(&heaps, HeapRefusalReason::RangeOverlap, Some(inner)),
            "{:?}",
            heap(&heaps).refusals
        );
        assert_eq!(heap(&heaps).segments.len(), 1);
    }

    #[test]
    fn two_segments_that_disagree_on_the_key_refuse_it_on_this_heap_only() {
        let (mut memory, _) = lay_out(&base_model());
        super::without_the_second_vote(&mut memory);
        let second = SEGMENT + 0x10_0000;
        memory.map(second, vec![0; 0x1000]);
        let ctx0 = BASE + x64::SEG_CONTEXTS;
        let head = ctx0 + x64::CTX_SEGMENT_LIST;
        put64(&mut memory, SEGMENT, second);
        put64(&mut memory, second, head);
        put64(&mut memory, second + 8, SEGMENT);
        put64(&mut memory, head + 8, second);
        put64(
            &mut memory,
            second + x64::PAGE_SEGMENT_SIGNATURE,
            second ^ ctx0 ^ (HEAP_KEY + 1),
        );
        // An NT heap of the same world, found by the scan, stays clean.
        let nt = crate::dump_heap::tests::nt_heap_region(
            crate::dump_heap::HeapWidth::Bits64,
            0x0000_0200_0000_0000,
        );
        memory.map(nt.0, nt.1);
        let heaps = walked(&memory);
        assert!(refused(&heaps, HeapRefusalReason::HeapKeyNotProven, None));
        let other = heaps
            .heaps
            .iter()
            .find(|h| h.base == 0x0000_0200_0000_0000)
            .expect("the NT heap");
        assert!(other.refusals.is_empty(), "{:?}", other.refusals);
    }

    #[test]
    fn a_range_that_does_not_start_or_does_not_fit_is_invalid() {
        for (offset, value) in [
            (x64::DESCRIPTOR_UNIT_OFFSET, 1u8),
            (x64::DESCRIPTOR_UNIT_SIZE, 0),
            (x64::DESCRIPTOR_UNIT_SIZE, 250),
        ] {
            let (mut memory, _) = lay_out(&base_model());
            memory.write(descriptor(13) + offset, &[value]);
            let heaps = walked(&memory);
            assert!(
                refused(
                    &heaps,
                    HeapRefusalReason::RangeInvalid,
                    Some(descriptor(13))
                ),
                "{offset:#x} {value}"
            );
            assert!(heap(&heaps).gaps.iter().any(|g| g.start == FREE
                && g.kind == HeapGapKind::Unwalkable(HeapRefusalReason::RangeInvalid)));
        }
    }

    #[test]
    fn an_lfh_subsegment_of_no_blocks_is_invalid() {
        let (mut memory, _) = lay_out(&base_model());
        memory.write(LFH0 + x64::LFH_BLOCK_COUNT, &0u16.to_le_bytes());
        let heaps = walked(&memory);
        assert!(refused(
            &heaps,
            HeapRefusalReason::SubsegmentInvalid,
            Some(LFH0)
        ));
    }

    #[test]
    fn every_vs_chunk_check_refuses_by_name() {
        // The VS subsegment's Size past its range.
        let (mut memory, _) = lay_out(&base_model());
        memory.write(
            VS + x64::VS_SUBSEGMENT_SIZE_FIELD,
            &((4 * PAGE / 16) as u16).to_le_bytes(),
        );
        let heaps = walked(&memory);
        assert!(refused(
            &heaps,
            HeapRefusalReason::SubsegmentInvalid,
            Some(VS)
        ));
        // The first chunk: allocated 2, a top byte set, size 0, past the end.
        for (units, allocated, top) in [(4u64, 2u64, 0u64), (4, 1, 1), (0, 1, 0), (0x500, 1, 0)] {
            let (mut memory, _) = lay_out(&base_model());
            chunk_header(&mut memory, FIRST_CHUNK, units, 0, allocated, top);
            let heaps = walked(&memory);
            assert!(
                refused(&heaps, HeapRefusalReason::VsChunkInvalid, Some(FIRST_CHUNK)),
                "{units} {allocated} {top}"
            );
            assert!(
                !heap(&heaps)
                    .blocks
                    .iter()
                    .any(|b| matches!(b.origin, BlockOrigin::Vs { .. }))
            );
        }
        // Unused bytes: all of the chunk past its header is allowed, one more is not.
        for (unused, ok) in [(0x30u16, true), (0x31, false)] {
            let (mut memory, _) = lay_out(&base_model());
            memory.write(FIRST_CHUNK + 0x40 - 2, &unused.to_le_bytes());
            memory.write(
                FIRST_CHUNK + x64::VS_ALLOCATED_BITS,
                &(1u32 << 8).to_le_bytes(),
            );
            let heaps = walked(&memory);
            let h = heap(&heaps);
            if ok {
                assert!(
                    h.blocks
                        .iter()
                        .any(|b| b.user_address == Some(FIRST_CHUNK + 16) && b.user_size == Some(0))
                );
            } else {
                assert!(refused(
                    &heaps,
                    HeapRefusalReason::UnusedBytesInvalid,
                    Some(FIRST_CHUNK)
                ));
            }
        }
    }

    #[test]
    fn every_delay_free_list_check_refuses_by_name() {
        // Index past the count; a delayed block not busy; a block twice.
        let first = (x64::LFH_BLOCK_BITMAP + 8 * 8).div_ceil(16) * 16; // 248 blocks: 8 words
        for (head, next_of_zero) in [(250u16, 0u16), (1, 1)] {
            let (mut memory, _) = lay_out(&base_model());
            memory.write(LFH0 + x64::LFH_STATE, &head.to_le_bytes());
            memory.write(LFH0 + first, &next_of_zero.to_le_bytes());
            let heaps = walked(&memory);
            assert!(
                refused(&heaps, HeapRefusalReason::ListBroken, Some(LFH0)),
                "{head} {next_of_zero}"
            );
        }
        let (mut memory, _) = lay_out(&base_model());
        // Clear block 0's busy bit: it is still on the list.
        let mut word = [0u8; 8];
        assert!(crate::dump_heap::mem::HeapBytes::read_into(
            &memory,
            LFH0 + x64::LFH_BLOCK_BITMAP,
            &mut word
        ));
        word[0] &= !1;
        memory.write(LFH0 + x64::LFH_BLOCK_BITMAP, &word);
        let heaps = walked(&memory);
        assert!(refused(&heaps, HeapRefusalReason::ListBroken, Some(LFH0)));
        // Unused bytes: a whole block is allowed, one more is not.
        for (unused, ok) in [(0x10u16, true), (0x11, false)] {
            let (mut memory, _) = lay_out(&base_model());
            // Block 1 (busy in this seed? make it so), with its unused bit.
            let mut word = [0u8; 8];
            assert!(crate::dump_heap::mem::HeapBytes::read_into(
                &memory,
                LFH0 + x64::LFH_BLOCK_BITMAP,
                &mut word
            ));
            let mut w = u64::from_le_bytes(word);
            w |= 1 << 1;
            w |= 1 << 33;
            put64(&mut memory, LFH0 + x64::LFH_BLOCK_BITMAP, w);
            let block = LFH0 + first + 0x10;
            memory.write(block + 0x10 - 2, &unused.to_le_bytes());
            let heaps = walked(&memory);
            if ok {
                assert!(
                    heap(&heaps)
                        .blocks
                        .iter()
                        .any(|b| b.user_address == Some(block)
                            && b.user_size == Some(0)
                            && b.state == BlockState::Busy)
                );
            } else {
                assert!(refused(
                    &heaps,
                    HeapRefusalReason::UnusedBytesInvalid,
                    Some(block)
                ));
            }
        }
    }

    #[test]
    fn every_large_block_check_refuses_by_name() {
        let address = 0x0000_0200_0000_0000u64;
        for (va, pages, ok) in [
            (address | 0x123, 0u64, false),
            (address | 0x123, 0x40 << 12, true),
            (0x123, 0x40 << 12, false),
            (address | 0xffff, 0x1 << 12, false),
            (address | 0x1000, 0x1 << 12, true),
        ] {
            let (mut memory, _) = lay_out(&base_model());
            put64(&mut memory, LARGE_NODE + x64::LARGE_VIRTUAL_ADDRESS, va);
            put64(&mut memory, LARGE_NODE + x64::LARGE_PAGES, pages);
            let heaps = walked(&memory);
            let has = heap(&heaps)
                .blocks
                .iter()
                .any(|b| b.origin == BlockOrigin::Large);
            assert_eq!(has, ok, "{va:#x} {pages:#x}");
            if !ok {
                assert!(refused(
                    &heaps,
                    HeapRefusalReason::VirtualBlockInvalid,
                    Some(LARGE_NODE)
                ));
            }
        }
        // A node that is its own child, and a node another structure owns.
        for node_left in [LARGE_NODE, 0] {
            let (mut memory, _) = lay_out(&base_model());
            if node_left == 0 {
                put64(&mut memory, BASE + x64::LARGE_ROOT, SEGMENT);
            } else {
                put64(&mut memory, LARGE_NODE, node_left);
            }
            let heaps = walked(&memory);
            assert!(
                refused(&heaps, HeapRefusalReason::ListBroken, None),
                "{node_left:#x}"
            );
        }
    }

    #[test]
    fn the_keys_derivations_hold_their_edges() {
        assert_eq!(derive_heap_key(&[5]), Some((5, 1)));
        assert_eq!(derive_heap_key(&[5, 6]), None);
        assert_eq!(derive_heap_key(&[5, 5, 6]), Some((5, 2)));
        assert_eq!(derive_heap_key(&[5, 5, 6, 6]), None);
        assert_eq!(derive_heap_key(&[]), None);
        // A tight subsegment: 248 blocks of 16 bytes in a page; two of them
        // admit one key, one alone proves nothing (review I2).
        let never = crate::cancel::Checkpoint::never();
        let tight = LfhRange::for_test(0x1000_0000, PAGE, 248, 0);
        let twin = LfhRange::for_test(0x2000_0000, PAGE, 248, 0);
        let count = tight.candidate_count();
        assert!(count >= 1);
        let key = (0x80u32 << 16) | 0x10;
        let derive = |ranges: &[LfhRange], cap| {
            derive_lfh_key_capped(ranges, cap, &never).expect("no probe")
        };
        assert_eq!(derive(&[tight, twin], count), LfhKey::Proven(key));
        assert_eq!(derive(&[tight], count), LfhKey::NotProven);
        assert_eq!(derive(&[tight, twin], count - 1), LfhKey::Capped(count));
        assert_eq!(derive(&[], count), LfhKey::NotProven);
    }

    /// `candidate_count` is the number of `candidates`, and the candidates
    /// are exactly the keys the subsegment admits.
    #[test]
    fn the_candidates_are_exactly_what_a_subsegment_admits() {
        for (bytes, count) in [
            (PAGE, 1u64),
            (PAGE, 7),
            (PAGE, 50),
            (PAGE, 248),
            (2 * PAGE, 3),
        ] {
            let range = LfhRange::for_test(0x1000_0000, bytes, count, 0x55aa_33cc);
            let candidates = range.candidates();
            assert_eq!(
                range.candidate_count(),
                candidates.len() as u64,
                "{bytes:#x} {count}"
            );
            let set: std::collections::BTreeSet<u32> = candidates.iter().copied().collect();
            assert_eq!(set.len(), candidates.len());
            let mut admitted = 0u64;
            for size in (16..=bytes).step_by(16) {
                for first in (0..=bytes).step_by(16) {
                    let key = 0x55aa_33cc ^ ((first as u32) << 16 | size as u32);
                    if range.admits(key) {
                        admitted += 1;
                        assert!(
                            set.contains(&key),
                            "{bytes:#x} {count}: {first:#x} {size:#x}"
                        );
                    }
                }
            }
            assert_eq!(admitted, candidates.len() as u64);
        }
    }

    /// The block budget: however small, the walk never reports more blocks
    /// than it, and says `LimitReached` when it stopped short.
    #[test]
    fn the_block_budget_is_never_exceeded_and_reaching_it_is_said() {
        let (memory, _) = lay_out(&base_model());
        let full = walked(&memory).blocks().count();
        assert!(full > 300);
        for budget in [0usize, 1, 2, 3, 5, 9, 40, 300, full - 1, full] {
            let heaps = crate::dump_heap::walk_bytes_with_budget(&memory, None, &ntdll(), budget);
            let n = heaps.blocks().count();
            assert!(n <= budget, "{budget}: {n}");
            let limited = heaps
                .heaps
                .iter()
                .flat_map(|h| &h.refusals)
                .any(|r| matches!(r.reason, HeapRefusalReason::LimitReached { .. }));
            assert_eq!(limited, budget < full, "{budget}");
        }
    }

    /// `RangeFlags` is read only as a value measured on this host (review
    /// I3): `0x00`/`0x01` free, `0x02` uncommitted; any other is an
    /// unwalkable range, and the descriptors after it still tile.
    #[test]
    fn a_range_flag_never_measured_is_an_unwalkable_range() {
        let end = SEGMENT + 256 * PAGE;
        for (flags, kind) in [
            (0x00u8, HeapGapKind::FreePages),
            (0x01, HeapGapKind::FreePages),
            (0x02, HeapGapKind::Uncommitted),
            (
                0x04,
                HeapGapKind::Unwalkable(HeapRefusalReason::RangeInvalid),
            ),
            (
                0x07,
                HeapGapKind::Unwalkable(HeapRefusalReason::RangeInvalid),
            ),
            (
                0x83,
                HeapGapKind::Unwalkable(HeapRefusalReason::RangeInvalid),
            ),
        ] {
            let (mut memory, _) = lay_out(&base_model());
            memory.write(descriptor(13) + x64::DESCRIPTOR_RANGE_FLAGS, &[flags]);
            let heaps = walked(&memory);
            assert!(
                heap(&heaps)
                    .gaps
                    .iter()
                    .any(|g| (g.start, g.end, g.kind) == (FREE, end, kind)),
                "{flags:#x}: {:?}",
                heap(&heaps).gaps
            );
            let invalid = refused(
                &heaps,
                HeapRefusalReason::RangeInvalid,
                Some(descriptor(13)),
            );
            assert_eq!(invalid, flags > 0x02, "{flags:#x}");
        }
        // Mid-segment: the block of its own at 10..13 with an unknown flag;
        // the free pages after it are still read.
        let (mut memory, _) = lay_out(&base_model());
        memory.write(descriptor(10) + x64::DESCRIPTOR_RANGE_FLAGS, &[0x07]);
        let heaps = walked(&memory);
        let gaps: Vec<(u64, u64, HeapGapKind)> = heap(&heaps)
            .gaps
            .iter()
            .map(|g| (g.start, g.end, g.kind))
            .collect();
        assert!(gaps.contains(&(
            SEGMENT + 10 * PAGE,
            FREE,
            HeapGapKind::Unwalkable(HeapRefusalReason::RangeInvalid)
        )));
        assert!(gaps.contains(&(FREE, end, HeapGapKind::FreePages)));
        assert!(
            !heap(&heaps)
                .blocks
                .iter()
                .any(|b| b.address == SEGMENT + 10 * PAGE)
        );
    }

    /// An address in a VS subsegment past its last chunk (a real
    /// subsegment's tail, measured: chunks end a page before the range)
    /// is the container's, even when the last chunk is the heap's own
    /// (internal) one (review minor).
    #[test]
    fn the_tail_of_a_vs_subsegment_is_its_container() {
        let (mut memory, _) = lay_out(&base_model());
        let filler = FIRST_CHUNK + (4 + 6) * 16;
        chunk_header(&mut memory, filler, 16, 6, 1, 0);
        memory.write(filler + x64::VS_ALLOCATED_BITS, &(1u32 << 9).to_le_bytes());
        memory.write(VS + x64::VS_SUBSEGMENT_SIZE_FIELD, &26u16.to_le_bytes());
        let heaps = walked(&memory);
        let last = heap(&heaps)
            .blocks
            .iter()
            .find(|b| b.address == filler)
            .expect("the skipped chunk");
        assert_eq!(last.state, BlockState::Internal(InternalKind::Allocator));
        let tail = filler + 16 * 16 + 0x100;
        for found in [
            heaps.block_at(tail).map(|(_, b)| *b),
            match heaps.place_at(tail) {
                crate::dump_heap::HeapPlace::Block(_, b) => Some(*b),
                _ => None,
            },
        ] {
            let found = found.expect("the container");
            assert_eq!(found.address, VS);
            assert_eq!(
                found.state,
                BlockState::Internal(InternalKind::VsSubsegment)
            );
        }
        // Inside the skipped chunk: the chunk.
        assert_eq!(
            heaps.block_at(filler + 0x20).map(|(_, b)| b.address),
            Some(filler)
        );
    }

    /// A large block whose range is a page segment's is refused, not
    /// reported twice over the same bytes.
    #[test]
    fn a_large_block_over_a_page_segment_is_a_range_overlap() {
        let mut model = base_model();
        model.large = true;
        let (mut memory, _) = lay_out(&model);
        put64(
            &mut memory,
            LARGE_NODE + x64::LARGE_VIRTUAL_ADDRESS,
            SEGMENT | 0x10,
        );
        let heaps = walked(&memory);
        assert!(refused(
            &heaps,
            HeapRefusalReason::RangeOverlap,
            Some(LARGE_NODE)
        ));
        assert!(
            !heap(&heaps)
                .blocks
                .iter()
                .any(|b| b.origin == BlockOrigin::Large)
        );
    }

    /// The options' LFH-candidate ceiling, reached, is said with the
    /// candidates the most constrained subsegment admits.
    #[test]
    fn the_lfh_candidate_ceiling_is_said_by_name() {
        let (memory, _) = lay_out(&base_model());
        let limits = crate::dump_heap::HeapWalkLimits::new().with_max_lfh_key_candidates(0);
        let heaps = crate::dump_heap::walk_bytes_with_limits(&memory, None, &ntdll(), &limits);
        let reached = heap(&heaps).refusals.iter().find_map(|r| match r.reason {
            HeapRefusalReason::LimitReached {
                limit: crate::dump_heap::HeapLimit::LfhKeyCandidates,
                reached,
            } => Some((r.at, reached)),
            _ => None,
        });
        assert!(
            matches!(reached, Some((Some(LFH0), n)) if n >= 1),
            "{reached:?}"
        );
        assert!(
            !heap(&heaps)
                .blocks
                .iter()
                .any(|b| b.proof == crate::dump_heap::BlockProof::SegmentLfhBitmap)
        );
    }

    /// The LFH key search asks the probe between candidates (review
    /// minor).
    #[test]
    fn the_lfh_key_search_asks_the_probe() {
        use std::sync::Arc;
        let loose = LfhRange::for_test(0x1000_0000, PAGE, 1, 0);
        // A twin that rejects nearly every candidate of the first: the search
        // runs through them all.
        let twin = LfhRange::for_test(0x2000_0000, PAGE, 1, 0x7fff_0008);
        assert!(loose.candidate_count() > 1000);
        let probe: crate::cancel::CancelProbe = Arc::new(|| true);
        let checkpoint = crate::cancel::Checkpoint::new(Some(&probe));
        assert!(derive_lfh_key_capped(&[loose, twin], u64::MAX, &checkpoint).is_err());
        let never = crate::cancel::Checkpoint::never();
        assert_eq!(
            derive_lfh_key_capped(&[loose, twin], u64::MAX, &never),
            Ok(LfhKey::NotProven),
            "the twin admits none of the first's keys"
        );
    }
}

/// A hole in a VS subsegment, and the large-block tree under a budget
/// (closing the sweep's last survivors in `segment.rs`).
mod more {
    use super::*;

    const HEAP_KEY: u64 = 0x0fed_cba9_8765_4321;
    const VS: u64 = SEGMENT + 2 * PAGE;

    fn base_model() -> SegModel {
        model(
            vec![
                Chunk {
                    units: 4,
                    allocated: true,
                    skip: false,
                    unused: 0,
                },
                Chunk {
                    units: 6,
                    allocated: true,
                    skip: false,
                    unused: 2,
                },
            ],
            HEAP_KEY,
            0x1357_2468,
            0x0f0f_0f0f_0f0f_0f0f,
        )
    }

    fn heap(heaps: &DumpHeaps) -> &crate::dump_heap::Heap {
        heaps.heaps.iter().find(|h| h.base == BASE).expect("found")
    }

    #[test]
    fn a_vs_chunk_the_dump_does_not_carry_is_a_hole_not_an_unwalkable_range() {
        let (mut memory, _) = lay_out(&base_model());
        // Cut the segment's region where the second chunk's header is.
        let second = VS + 0x30 + 4 * 16;
        let whole = memory.regions.remove(&SEGMENT).expect("the segment");
        let cut = (second - SEGMENT) as usize;
        memory.map(SEGMENT, whole[..cut].to_vec());
        memory.map(second + 16, whole[cut + 16..].to_vec());
        let heaps = walked(&memory);
        let h = heap(&heaps);
        assert!(
            h.refusals
                .iter()
                .any(|r| r.reason == HeapRefusalReason::NotCaptured && r.at == Some(second)),
            "{:?}",
            h.refusals
        );
        assert!(
            h.gaps
                .iter()
                .any(|g| g.start == second && g.kind == HeapGapKind::NotCaptured),
            "{:?}",
            h.gaps
        );
    }

    /// A delay-free list naming a block past the subsegment's count is
    /// broken even when the bitmap's spare bits there are set.
    #[test]
    fn a_delayed_index_past_the_blocks_is_refused_whatever_the_spare_bits_say() {
        let (mut memory, _) = lay_out(&base_model());
        // The last subsegment: 15 blocks of 0x100; index 16 is bit 16 of its
        // one bitmap word, and its block would lie in the zeroed page after
        // the subsegment, so the list would end there.
        let lfh0 = SEGMENT + 9 * PAGE;
        let word = lfh0 + x64::LFH_BLOCK_BITMAP;
        let mut bytes = [0u8; 8];
        assert!(crate::dump_heap::mem::HeapBytes::read_into(
            &memory, word, &mut bytes
        ));
        let value = u64::from_le_bytes(bytes) | (1 << 16);
        put64(&mut memory, word, value);
        memory.write(lfh0 + x64::LFH_STATE, &17u16.to_le_bytes());
        let heaps = walked(&memory);
        assert!(
            heap(&heaps)
                .refusals
                .iter()
                .any(|r| r.reason == HeapRefusalReason::ListBroken && r.at == Some(lfh0))
        );
    }

    #[test]
    fn each_large_block_is_counted_in_the_budget() {
        let (mut memory, _) = lay_out(&base_model());
        // A second node, the first's left child.
        let second = LARGE_NODE + 0x100;
        put64(&mut memory, LARGE_NODE, second);
        put64(
            &mut memory,
            second + x64::LARGE_VIRTUAL_ADDRESS,
            0x0000_0300_0000_0000 | 0x10,
        );
        put64(&mut memory, second + x64::LARGE_PAGES, 0x10 << 12);
        let full = walked(&memory).blocks().count();
        let large = |heaps: &DumpHeaps| {
            heap(heaps)
                .blocks
                .iter()
                .filter(|b| b.origin == BlockOrigin::Large)
                .count()
        };
        assert_eq!(large(&walked(&memory)), 2);
        let heaps = crate::dump_heap::walk_bytes_with_budget(&memory, None, &ntdll(), full - 1);
        assert_eq!(large(&heaps), 1);
        assert!(
            heap(&heaps)
                .refusals
                .iter()
                .any(|r| matches!(r.reason, HeapRefusalReason::LimitReached { .. }))
        );
        // The tree's node ceiling: one node is walked, the second is the
        // ceiling, named with the count.
        let limits = crate::dump_heap::HeapWalkLimits::new().with_max_list_nodes(1);
        let heaps = crate::dump_heap::walk_bytes_with_limits(&memory, None, &ntdll(), &limits);
        assert_eq!(large(&heaps), 1);
        assert!(heap(&heaps).refusals.iter().any(|r| r.reason
            == HeapRefusalReason::LimitReached {
                limit: crate::dump_heap::HeapLimit::ListNodes,
                reached: 1,
            }
            && r.at == Some(second)));
    }
}
