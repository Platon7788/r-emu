//! The CRT debug heap (task K1, step 5): a busy block that holds a debug
//! CRT allocation (`_CrtMemBlockHeader`, `ucrtbased.dll`'s `malloc`) is
//! refined to the program's own user range.
//!
//! The header is recognised, never assumed: the four no-man's-land bytes
//! after it and the four after the user data are `0xFD`, the recorded
//! `_data_size` fills the heap block exactly (header, data, trailing gap),
//! and `_block_use`'s low half is one of the CRT's block types. A block that
//! fails any of these stays the heap block it is.

use super::mem::Reader;
use super::{BlockState, CrtBlockUse, CrtDebugBlock, Heap, HeapWidth};

/// `no_mans_land_size`.
const GAP: u64 = 4;
/// The no-man's-land fill.
const GAP_FILL: [u8; 4] = [0xfd; 4];

/// `_CrtMemBlockHeader`'s field offsets and size at a pointer width.
struct Header {
    line: u64,
    block_use: u64,
    data_size: u64,
    request: u64,
    gap: u64,
    size: u64,
}

const X86: Header = Header {
    line: 0x0c,
    block_use: 0x10,
    data_size: 0x14,
    request: 0x18,
    gap: 0x1c,
    size: 0x20,
};

const X64: Header = Header {
    line: 0x18,
    block_use: 0x1c,
    data_size: 0x20,
    request: 0x28,
    gap: 0x2c,
    size: 0x30,
};

/// Every busy block of `heap` that holds a debug CRT allocation.
pub(crate) fn refine(r: &Reader<'_>, heap: &mut Heap) {
    let header = match heap.width {
        HeapWidth::Bits32 => &X86,
        HeapWidth::Bits64 => &X64,
    };
    let mut found = Vec::new();
    for block in &heap.blocks {
        let (BlockState::Busy, Some(at), Some(user_size)) =
            (block.state, block.user_address, block.user_size)
        else {
            continue;
        };
        if user_size < header.size + GAP {
            continue;
        }
        let Some(bytes) = r.slice(at, header.size) else {
            continue;
        };
        let field = |offset: u64, len: usize| &bytes[offset as usize..offset as usize + len];
        if field(header.gap, 4) != GAP_FILL {
            continue;
        }
        let data_size = if header.size == X64.size {
            u64::from_le_bytes(field(header.data_size, 8).try_into().unwrap_or([0; 8]))
        } else {
            u64::from(u32::from_le_bytes(
                field(header.data_size, 4).try_into().unwrap_or([0; 4]),
            ))
        };
        // `_data_size` is the dump's word: one near `u64::MAX` must not wrap
        // into a match (fuzz finding `heap-crt-data-size-overflows`).
        if header
            .size
            .checked_add(data_size)
            .and_then(|n| n.checked_add(GAP))
            != Some(user_size)
        {
            continue;
        }
        // In range now: `header.size + data_size` is below the block's size.
        let Some(trailer) = at
            .checked_add(header.size + data_size)
            .and_then(|end| r.read::<4>(end))
        else {
            continue;
        };
        if trailer != GAP_FILL {
            continue;
        }
        let word = |offset: u64| u32::from_le_bytes(field(offset, 4).try_into().unwrap_or([0; 4]));
        let raw_use = word(header.block_use);
        let kind = match raw_use & 0xffff {
            0 => CrtBlockUse::Free,
            1 => CrtBlockUse::Normal,
            2 => CrtBlockUse::Crt,
            3 => CrtBlockUse::Ignore,
            4 => CrtBlockUse::Client,
            _ => continue,
        };
        found.push(CrtDebugBlock {
            block: block.address,
            user_address: at + header.size,
            user_size: data_size,
            block_use: kind,
            subtype: (raw_use >> 16) as u16,
            request: word(header.request),
            line: word(header.line),
        });
    }
    heap.crt_debug_blocks = found;
}
