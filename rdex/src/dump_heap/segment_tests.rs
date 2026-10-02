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

/// `(user_address, user_size, state)` the walk should report busy or free.
type Expected = Vec<(u64, u64, BlockState)>;

fn lay_out(model: &SegModel) -> (Synthetic, Expected) {
    let mut m = Synthetic::default();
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
                expected.push((at + 16, user, state));
            }
        } else {
            expected.push((at + 16, size - 16, BlockState::Free));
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
                expected.push((block, size - u64::from(unused), BlockState::Busy));
            } else {
                expected.push((block, size, BlockState::Free));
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
        3 * PAGE - u64::from(model.block_unused),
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
        expected.push((0x0000_0200_0000_0000, 0x40 * PAGE - 0x123, BlockState::Busy));
    }
    expected.sort_by_key(|e| e.0);
    (m, expected)
}

fn walked(memory: &Synthetic) -> DumpHeaps {
    walk_bytes(memory, None, &[])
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
        .map(|b| (b.user_address, b.user_size, b.state))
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

#[test]
fn a_segment_whose_signature_disagrees_is_refused_and_the_key_is_not_guessed() {
    let model = model(vec![], 0x0102_0304_0506_0708, 0x0bad_f00d, 1);
    let (mut memory, _) = lay_out(&model);
    // A second segment heap's segment cannot vote; here the one segment's
    // signature is simply wrong, and one vote is still a key — so the walk
    // must refuse the VS chunks it cannot decode rather than report them.
    put64(&mut memory, SEGMENT + x64::PAGE_SEGMENT_SIGNATURE, 0x4242);
    let heaps = walked(&memory);
    let heap = heaps.heaps.iter().find(|h| h.base == BASE).expect("found");
    assert!(
        heap.refusals
            .iter()
            .any(|r| r.reason == HeapRefusalReason::VsChunkInvalid)
    );
    assert!(
        !heap
            .blocks
            .iter()
            .any(|b| matches!(b.origin, BlockOrigin::Vs { .. }))
    );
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
            .any(|b| b.user_address == user && b.state == BlockState::Free)
    );
    assert!(heap.crt_debug_blocks.is_empty());
}
