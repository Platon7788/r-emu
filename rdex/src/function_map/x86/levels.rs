//! The containment index's two stores. `Chains`: per decode entry, the owners
//! with a strong instruction starting there, as a linked chain in a chunked
//! arena; no sort, search or merge. `Spans`: two-level sorted arrays, a large
//! base and a small delta. A round's spans are merged into the delta; the
//! delta is merged into the base only once it exceeds an eighth of the base,
//! so a late round that adds a few spans moves O(delta) words rather than the
//! whole index, and every element is copied O(log N) times over a whole
//! build. Queries read both levels; no answer depends on which level holds a
//! span. A merge into the base builds the new base beside the old one, so for
//! its duration the spans are held up to twice, each charged once to the
//! relation-entry bound. `Pool`: the owners' immutable arrays (C1c lever 3).

use crate::cancel::{self, Checkpoint, Stride};

/// Items per pool block: a full block is never moved or copied.
pub(super) const POOL_BLOCK: usize = 1 << 16;
/// The first pool block's initial capacity; it doubles up to POOL_BLOCK.
const FIRST_POOL_BLOCK: usize = 1 << 8;

/// Where an owner's array lies in a pool: its block, its first item there
/// and its length.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub(super) struct Slice {
    block: u32,
    start: u32,
    len: u32,
}

/// Immutable arrays of owners in blocks (C1c lever 3), in place of one heap
/// block per array: each array lies in one block; only the first block
/// grows, by doubling up to POOL_BLOCK; past it, a new block of POOL_BLOCK
/// items, or of exactly an array's items when it is larger. A block's tail
/// left too short for the next array stays unused.
#[derive(Default)]
pub(super) struct Pool<T> {
    blocks: Vec<Vec<T>>,
}
impl<T: Copy> Pool<T> {
    /// The growth room for `n` more items needs, as `(capacity, in place)`
    /// of the block they go to: `None` when the last block has room.
    pub fn growth(&self, n: usize) -> Option<(usize, bool)> {
        if n == 0 {
            return None;
        }
        match self.blocks.as_slice() {
            [.., last] if last.capacity() - last.len() >= n => None,
            [] => Some((FIRST_POOL_BLOCK.max(n), false)),
            [only] if only.capacity() < POOL_BLOCK && only.len() + n <= POOL_BLOCK => Some((
                (only.capacity() * 2).max(only.len() + n).min(POOL_BLOCK),
                true,
            )),
            _ => Some((POOL_BLOCK.max(n), false)),
        }
    }
    /// The last block's capacity, which an in-place growth copies.
    pub fn last_capacity(&self) -> usize {
        self.blocks.last().map_or(0, Vec::capacity)
    }
    /// Make the room `growth` foretold for `n` items.
    pub fn grow(&mut self, n: usize) {
        match self.growth(n) {
            None => {}
            Some((capacity, true)) => {
                let only = &mut self.blocks[0];
                only.reserve_exact(capacity - only.len());
            }
            Some((capacity, false)) => self.blocks.push(Vec::with_capacity(capacity)),
        }
    }
    /// Store `items` in the room made for them.
    pub fn push(&mut self, items: &[T]) -> Slice {
        debug_assert!(self.growth(items.len()).is_none());
        let blocks = self.blocks.len();
        let Some(block) = self.blocks.last_mut() else {
            return Slice::default();
        };
        let start = block.len();
        block.extend_from_slice(items);
        // Unreachable: blocks, positions and lengths are bounded by the
        // relation-entry bound's rows, far below 2^32.
        let index = |n: usize| u32::try_from(n).expect("relation-entry bounded pool");
        Slice {
            block: index(blocks - 1),
            start: index(start),
            len: index(items.len()),
        }
    }
    /// Where the next array begins in the last block, for `push_item` and
    /// `close`.
    pub fn open(&self) -> usize {
        self.blocks.last().map_or(0, Vec::len)
    }
    /// Store one more item of the array begun at `open`, in the room made
    /// for it.
    pub fn push_item(&mut self, item: T) {
        if let Some(block) = self.blocks.last_mut() {
            debug_assert!(block.len() < block.capacity());
            block.push(item);
        }
    }
    /// The array begun at `start` (`open`) and pushed since.
    pub fn close(&self, start: usize) -> Slice {
        let blocks = self.blocks.len();
        let end = self.open();
        // Unreachable: as `push`'s.
        let index = |n: usize| u32::try_from(n).expect("relation-entry bounded pool");
        Slice {
            block: index(blocks.saturating_sub(1)),
            start: index(start),
            len: index(end - start),
        }
    }
    /// The items of `slice`.
    pub fn get(&self, slice: Slice) -> &[T] {
        if slice.len == 0 {
            return &[];
        }
        let start = slice.start as usize;
        &self.blocks[slice.block as usize][start..start + slice.len as usize]
    }
    /// The blocks' own capacities, for the tests.
    #[cfg(test)]
    #[cfg(rdex_x86_lab)]
    pub fn capacities(&self) -> Vec<usize> {
        self.blocks.iter().map(Vec::capacity).collect()
    }
}
const CHAIN_CHUNK: usize = 1 << 16;
/// The first chunk's initial capacity (8 KiB of rows). It grows by doubling
/// to exactly CHAIN_CHUNK, as the decode cache's first chunk does, so a
/// small image never pays for a whole 512 KiB chunk.
const FIRST_CHAIN_CHUNK: usize = 1 << 10;
const NONE: u32 = u32::MAX;

/// Head slots per head chunk: the decode cache's entry chunk, so the heads
/// of a chunk of entries are one block that is never moved or copied.
pub(super) const HEAD_CHUNK: usize = 1 << 16;

/// Owners by instruction start, keyed by decode entry id. Per entry id held
/// by the decode cache, a 4-byte chain head, in fixed chunks of
/// `HEAD_CHUNK` heads (C1c part 1): bounded like that cache, by the
/// distinct addresses decoded. Only the first chunk ever grows, by
/// doubling up to `HEAD_CHUNK`, so a small image never pays for a whole
/// one. The instruction's length is the decode entry's own (`Facts::len`).
/// Per strong instruction of a retained owner, one 8-byte `(owner, next)`
/// row, charged to the relation-entry bound by the caller.
#[derive(Default)]
pub(super) struct Chains {
    heads: Vec<Vec<u32>>,
    rows: Vec<Vec<(u32, u32)>>,
    len: usize,
}
impl Chains {
    /// The head chunks' capacities once `grow(bound)` has run: what the
    /// first chunk grows to (twice its capacity, at least the bound, at
    /// most `HEAD_CHUNK`), and how many further chunks of `HEAD_CHUNK`.
    fn grown(&self, bound: usize) -> (usize, usize) {
        let first = self.heads.first().map_or(0, Vec::capacity);
        let first = if bound <= first {
            first
        } else {
            bound.max(first * 2).min(HEAD_CHUNK)
        };
        (first, bound.div_ceil(HEAD_CHUNK).max(1) - 1)
    }
    /// The head blocks held: per chunk its capacity, as `(first chunk,
    /// further chunks)`.
    pub fn head_blocks(&self) -> (usize, usize) {
        (
            self.heads.first().map_or(0, Vec::capacity),
            self.heads.len().saturating_sub(1),
        )
    }
    /// The head blocks held once `grow(bound)` has run, and the first
    /// chunk's old capacity when that growth copies it (else 0).
    pub fn head_blocks_after(&self, bound: usize) -> ((usize, usize), usize) {
        let (first, more) = self.grown(bound);
        let old = self.heads.first().map_or(0, Vec::capacity);
        let more = more.max(self.heads.len().saturating_sub(1));
        ((first, more), if first != old { old } else { 0 })
    }
    /// Make a head for every entry id below `bound` (the decode cache's
    /// entry count), as `head_blocks_after` foretells: the first chunk
    /// doubles, every further chunk is one new block.
    pub fn grow(&mut self, bound: usize) {
        let ((first, more), _) = self.head_blocks_after(bound);
        if first == 0 {
            return;
        }
        if self.heads.is_empty() {
            self.heads.push(Vec::new());
        }
        let head = &mut self.heads[0];
        if head.capacity() != first {
            head.reserve_exact(first - head.len());
        }
        let in_first = bound.min(HEAD_CHUNK);
        if head.len() < in_first {
            head.resize(in_first, NONE);
        }
        while self.heads.len() < more + 1 {
            self.heads.push(vec![NONE; HEAD_CHUNK]);
        }
    }
    /// The head of entry `id`, `NONE` past the heads made.
    fn head(&self, id: usize) -> u32 {
        self.heads
            .get(id / HEAD_CHUNK)
            .and_then(|chunk| chunk.get(id % HEAD_CHUNK))
            .copied()
            .unwrap_or(NONE)
    }
    /// The head blocks' own capacities, for the tests.
    #[cfg(test)]
    #[cfg(rdex_x86_lab)]
    pub fn capacities(&self) -> Vec<usize> {
        self.heads.iter().map(Vec::capacity).collect()
    }
    /// Add `owner`'s strong instruction at entry `id`, whose head was made
    /// by `grow`; true when no owner had one there before.
    pub fn link(&mut self, id: usize, owner: u32) -> bool {
        let row = self.len;
        if row == 0 {
            self.rows.push(Vec::with_capacity(FIRST_CHAIN_CHUNK));
        } else if row.is_multiple_of(CHAIN_CHUNK) {
            self.rows.push(Vec::with_capacity(CHAIN_CHUNK));
        }
        let slot = &mut self.heads[id / HEAD_CHUNK][id % HEAD_CHUNK];
        let head = *slot;
        // Unreachable: rows are charged one each to MAX_X86_RELATION_ENTRIES
        // (70,000,000) before they are linked, far below 2^32 - 1.
        *slot = u32::try_from(row).expect("relation-entry bounded rows");
        self.rows[row / CHAIN_CHUNK].push((owner, head));
        self.len += 1;
        head == NONE
    }
    /// The owners at entry `id`, newest first; `step` is asked before each
    /// one and stops the scan by returning false.
    pub fn owners(&self, id: usize, mut step: impl FnMut(u32) -> bool) -> bool {
        let mut at = self.head(id);
        while at != NONE {
            let (owner, next) = self.rows[at as usize / CHAIN_CHUNK][at as usize % CHAIN_CHUNK];
            if !step(owner) {
                return false;
            }
            at = next;
        }
        true
    }
    pub fn take(&mut self) -> Self {
        std::mem::take(self)
    }
}

/// A slice's piece between two asks where a whole slice is copied or read:
/// a memcpy of 192 KiB, or the standard sort of this many spans (about a
/// millisecond).
const PIECE: usize = 1 << 14;

/// The stride of every pass over a level or a staged list: without one, each
/// such pass is a stretch without an ask that grows with the relation entries
/// (task X86-DUMP-BOUNDS fix round 5).
fn level_stride<'c, 'p>(checkpoint: &'c Checkpoint<'p>) -> Stride<'c, 'p> {
    checkpoint.stride(cancel::PER_ITEM)
}

/// `a` and `b`, each sorted, as one sorted list; `None` on a cancel.
fn merge_under(a: &[Span], b: &[Span], checkpoint: &Checkpoint<'_>) -> Option<Vec<Span>> {
    let mut out = checkpoint.heavy_list(Vec::with_capacity(a.len() + b.len()));
    let mut stride = level_stride(checkpoint);
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        if stride.tick() {
            return None;
        }
        if a[i] <= b[j] {
            out.push(a[i]);
            i += 1;
        } else {
            out.push(b[j]);
            j += 1;
        }
    }
    for tail in [&a[i..], &b[j..]] {
        for piece in tail.chunks(PIECE) {
            if stride.tick_by(piece.len() as u32) {
                return None;
            }
            out.extend_from_slice(piece);
        }
    }
    Some(out.into_inner())
}

/// Byte `level` of a row, most significant first, in the rows' sort order.
fn row_byte(row: &Span, level: usize) -> usize {
    let word = [row.0, row.1, row.2][level / 4];
    (word >> (24 - 8 * (level % 4))) as usize & 0xff
}

/// Byte `level` of a 32-bit key, most significant first.
pub(super) fn key_byte(key: u32, level: usize) -> usize {
    (key >> (24 - 8 * level)) as usize & 0xff
}

/// A list's key as the partition reads it: how many byte levels it has, the
/// byte at a level, and the standard sort a short stretch goes to.
struct Keys<B, S> {
    levels: usize,
    byte: B,
    short: S,
}

/// `rows` as `sort_unstable` leaves them, under the checkpoint; false on a
/// cancel, `rows` then in no promised order. Equal rows are equal tuples, so
/// every correct sort leaves the same list. In place, as the standard sort
/// is: it takes no memory the retained-bytes count does not know of, as a
/// merge sort's second list would. One call of the standard sort cannot ask,
/// and these lists hold up to a sync's relation entries, so a list longer
/// than `PIECE` is first split by its leading bytes: a most-significant-byte
/// radix partition of at most twelve levels, each linear whatever the rows
/// hold. A call with no probe has nothing to ask, so it takes the standard
/// sort whole.
pub(super) fn sort_rows_under(rows: &mut [Span], checkpoint: &Checkpoint<'_>) -> bool {
    if !checkpoint.has_probe() {
        rows.sort_unstable();
        return true;
    }
    let keys = Keys {
        levels: 12,
        byte: row_byte,
        short: <[Span]>::sort_unstable,
    };
    sort_level(rows, 0, &keys, &mut level_stride(checkpoint))
}

/// `values` as `sort_unstable_by_key(key)` leaves them, under the checkpoint,
/// as [`sort_rows_under`] sorts rows; false on a cancel, `values` then in no
/// promised order. **Two values of one key must be the same value**, so that
/// every correct sort leaves the same list: a list of ids, sorted by itself
/// or by a node's address, which only that node has. At most four levels.
pub(super) fn sort_ids_under<T: Copy>(
    values: &mut [T],
    key: impl Fn(T) -> u32,
    checkpoint: &Checkpoint<'_>,
) -> bool {
    if !checkpoint.has_probe() {
        values.sort_unstable_by_key(|&id| key(id));
        return true;
    }
    let keys = Keys {
        levels: 4,
        byte: |&id: &T, level: usize| key_byte(key(id), level),
        short: |short: &mut [T]| short.sort_unstable_by_key(|&id| key(id)),
    };
    sort_level(values, 0, &keys, &mut level_stride(checkpoint))
}

/// `rows` by a key of `levels` bytes, as `short` sorts a short stretch, under
/// the checkpoint, as [`sort_rows_under`] sorts rows; false on a cancel.
/// `byte` reads the key most significant first, and `short` must order by
/// the same key. **No two rows may have one key and differ.**
pub(super) fn sort_keyed_under<T: Copy>(
    rows: &mut [T],
    levels: usize,
    byte: impl Fn(&T, usize) -> usize,
    short: impl Fn(&mut [T]),
    checkpoint: &Checkpoint<'_>,
) -> bool {
    if !checkpoint.has_probe() {
        short(rows);
        return true;
    }
    let keys = Keys {
        levels,
        byte,
        short,
    };
    sort_level(rows, 0, &keys, &mut level_stride(checkpoint))
}

/// `ids` sorted and without repeats, as `sort_unstable` and `dedup` leave
/// them, under the checkpoint; false on a cancel, `ids` then partial.
pub(super) fn sort_dedup_ids_under(ids: &mut Vec<u32>, checkpoint: &Checkpoint<'_>) -> bool {
    sort_ids_under(ids, |id| id, checkpoint)
        && cancel::dedup_by_key_under(ids, |&id| id, checkpoint)
}

/// The first level at or after `level` where `rows` differ, `keys.levels`
/// when they are all one key. One pass at most, and it stops as soon as a
/// row differs at `level` itself: the common case, for lists whose leading
/// bytes vary. Without it a list sharing its leading bytes pays a count and
/// a placing pass for each of them, and one row repeated pays both at every
/// level. `None` on a cancel.
fn first_varying<T: Copy, B: Fn(&T, usize) -> usize, S>(
    rows: &[T],
    level: usize,
    keys: &Keys<B, S>,
    stride: &mut Stride<'_, '_>,
) -> Option<usize> {
    let first = rows[0];
    let mut varying = keys.levels;
    for piece in rows.chunks(PIECE) {
        if stride.tick_by(piece.len() as u32) {
            return None;
        }
        for row in piece {
            if let Some(at) =
                (level..varying).find(|&at| (keys.byte)(row, at) != (keys.byte)(&first, at))
            {
                varying = at;
                if varying == level {
                    return Some(varying);
                }
            }
        }
    }
    Some(varying)
}

fn sort_level<T: Copy, B: Fn(&T, usize) -> usize, S: Fn(&mut [T])>(
    rows: &mut [T],
    level: usize,
    keys: &Keys<B, S>,
    stride: &mut Stride<'_, '_>,
) -> bool {
    if rows.len() <= PIECE {
        if stride.tick_by(rows.len() as u32) {
            return false;
        }
        (keys.short)(rows);
        return true;
    }
    let Some(level) = first_varying(rows, level, keys, stride) else {
        return false;
    };
    // Every byte was equal: these are one row, repeated.
    if level == keys.levels {
        return true;
    }
    let mut starts = [0usize; 257];
    for piece in rows.chunks(PIECE) {
        if stride.tick_by(piece.len() as u32) {
            return false;
        }
        for row in piece {
            starts[(keys.byte)(row, level) + 1] += 1;
        }
    }
    for byte in 0..256 {
        starts[byte + 1] += starts[byte];
    }
    let mut heads = starts;
    for byte in 0..256 {
        while heads[byte] < starts[byte + 1] {
            if stride.tick() {
                return false;
            }
            let home = (keys.byte)(&rows[heads[byte]], level);
            if home != byte {
                rows.swap(heads[byte], heads[home]);
            }
            heads[home] += 1;
        }
    }
    (0..256).all(|byte| {
        sort_level(
            &mut rows[starts[byte]..starts[byte + 1]],
            level + 1,
            keys,
            stride,
        )
    })
}

/// `(lo, hi, owner)`: an owner's span, 12 bytes.
pub(super) type Span = (u32, u32, u32);
/// A sorted level of `(lo, hi, owner)` spans and its prefix maximum of `hi`.
#[derive(Default)]
struct Level {
    spans: Vec<(u32, u32, u32)>,
    max_hi: Vec<u32>,
}
impl Level {
    /// What its two lists hold.
    fn bytes(&self) -> u64 {
        (self.spans.capacity() * std::mem::size_of::<Span>()
            + self.max_hi.capacity() * std::mem::size_of::<u32>()) as u64
    }
    /// `None` on a cancel.
    fn under(spans: Vec<Span>, checkpoint: &Checkpoint<'_>) -> Option<Self> {
        let spans = checkpoint.heavy_list(spans);
        let mut max_hi = checkpoint.heavy_list(Vec::with_capacity(spans.len()));
        let mut stride = level_stride(checkpoint);
        let mut hi = 0;
        for piece in spans.chunks(PIECE) {
            if stride.tick_by(piece.len() as u32) {
                return None;
            }
            max_hi.extend(piece.iter().map(|&(_, end, _)| {
                hi = hi.max(end);
                hi
            }));
        }
        Some(Self {
            spans: spans.into_inner(),
            max_hi: max_hi.into_inner(),
        })
    }
}
/// Owner spans for containment lookups. Each level keeps its own prefix
/// maximum, recomputed only when that level changes: the delta on every
/// addition, the base only when the delta is merged into it.
#[derive(Default)]
pub(super) struct Spans {
    base: Level,
    delta: Level,
}
impl Spans {
    /// Add spans sorted by `(lo, hi, owner)`; false on a cancel. What a level
    /// replaces is released, not dropped: the old base is as long as the
    /// index. A span's weight covers one old list beside the new one, not
    /// every old list a growing base leaves behind it, so an add settles
    /// before it returns. The lists an add makes are paid for by that weight,
    /// not admitted one by one, so after a cancel, which can leave the old
    /// ones queued, it makes none.
    pub fn add(&mut self, new: &[Span], checkpoint: &Checkpoint<'_>) -> bool {
        if new.is_empty() {
            return true;
        }
        if checkpoint.was_cancelled() {
            return false;
        }
        let Some(delta) = merge_under(&self.delta.spans, new, checkpoint) else {
            return false;
        };
        let delta = checkpoint.heavy_list(delta);
        if delta.len().saturating_mul(8) > self.base.spans.len() {
            let Some(base) = merge_under(&self.base.spans, &delta, checkpoint) else {
                return false;
            };
            let Some(base) = Level::under(base, checkpoint) else {
                return false;
            };
            let old = (
                std::mem::replace(&mut self.base, base),
                std::mem::take(&mut self.delta),
            );
            let bytes = old.0.bytes() + old.1.bytes();
            checkpoint.release_weighed(old, bytes);
        } else {
            let Some(delta) = Level::under(delta.into_inner(), checkpoint) else {
                return false;
            };
            let old = std::mem::replace(&mut self.delta, delta);
            let bytes = old.bytes();
            checkpoint.release_weighed(old, bytes);
        }
        checkpoint.settle_frees();
        true
    }
    /// Visit, from both levels, every span with `lo <= target` whose level
    /// prefix maximum still exceeds `target`, until `visit` returns false.
    pub fn covering(&self, target: u32, mut visit: impl FnMut(u32, u32) -> bool) {
        for level in [&self.base, &self.delta] {
            let mut i = level.spans.partition_point(|&(lo, _, _)| lo <= target);
            while i > 0 {
                i -= 1;
                if level.max_hi[i] <= target {
                    break;
                }
                let (_, hi, owner) = level.spans[i];
                if !visit(owner, hi) {
                    return;
                }
            }
        }
    }
    pub fn take(&mut self) -> [Vec<Span>; 2] {
        [
            std::mem::take(&mut self.base).spans,
            std::mem::take(&mut self.delta).spans,
        ]
    }
}

#[cfg(test)]
mod ask_tests {
    use super::*;
    use crate::cancel::CancelProbe;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn counting() -> (CancelProbe, Arc<AtomicUsize>) {
        let asks = Arc::new(AtomicUsize::new(0));
        let seen = asks.clone();
        let probe: CancelProbe = Arc::new(move || {
            seen.fetch_add(1, Ordering::Relaxed);
            false
        });
        (probe, asks)
    }

    fn random_rows(n: usize, mask: u32) -> Vec<Span> {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            (z ^ (z >> 31)) as u32
        };
        (0..n)
            .map(|_| (next() & mask, next() & mask, next() & mask))
            .collect()
    }

    /// Task X86-DUMP-BOUNDS fix round 5: the sort of a long list is the
    /// standard sort's list, on every shape a radix partition could get wrong
    /// (rows equal to a late byte, one row repeated, sorted either way), and
    /// no stretch of it passes a piece without an ask.
    #[test]
    fn the_row_sort_is_the_standard_sort_with_an_ask_a_piece() {
        let n = 5 * PIECE + 17;
        let same_lo: Vec<Span> = random_rows(n, u32::MAX)
            .into_iter()
            .map(|(_, hi, owner)| (0x1000, hi, owner))
            .collect();
        let same_lo_hi: Vec<Span> = random_rows(n, 0xffff)
            .into_iter()
            .map(|(_, _, owner)| (0x1000, 0x1001, owner))
            .collect();
        let ascending: Vec<Span> = (0..n as u32).map(|at| (at, at + 1, 7)).collect();
        let descending: Vec<Span> = ascending.iter().rev().copied().collect();
        for rows in [
            random_rows(n, u32::MAX),
            random_rows(n, 0xff),
            random_rows(n, 3),
            same_lo,
            same_lo_hi,
            vec![(5, 6, 7); n],
            ascending,
            descending,
            random_rows(PIECE, u32::MAX),
            Vec::new(),
        ] {
            let (probe, asks) = counting();
            let checkpoint = Checkpoint::new(Some(&probe));
            let mut want = rows.clone();
            want.sort_unstable();
            let mut got = rows;
            assert!(sort_rows_under(&mut got, &checkpoint));
            assert_eq!(got, want);
            assert!(asks.load(Ordering::Relaxed) >= want.len() / PIECE);
        }
    }

    /// One row repeated is the shape whose every level is a whole pass: the
    /// passes ask, not only the standard sort at their ends.
    #[test]
    fn every_pass_of_the_row_sort_asks() {
        let (probe, asks) = counting();
        let checkpoint = Checkpoint::new(Some(&probe));
        let mut rows = vec![(5, 6, 7); 8 * PIECE];
        assert!(sort_rows_under(&mut rows, &checkpoint));
        // One pass finds that no level varies; it asks once a piece.
        let asks = asks.load(Ordering::Relaxed);
        assert_eq!(asks, 8, "{asks} asks");
    }

    /// Task X86-DUMP-BOUNDS fix round 6: a list sharing its leading bytes,
    /// which a level at a time would count and place eleven times, is one
    /// pass to find its last byte varies, then one level.
    #[test]
    fn the_levels_every_row_shares_cost_one_pass() {
        let (probe, asks) = counting();
        let checkpoint = Checkpoint::new(Some(&probe));
        let mut rows: Vec<Span> = (0..8 * PIECE as u32).map(|at| (5, 6, at % 256)).collect();
        let mut want = rows.clone();
        want.sort_unstable();
        assert!(sort_rows_under(&mut rows, &checkpoint));
        assert_eq!(rows, want);
        let asks = asks.load(Ordering::Relaxed);
        // A scan and a count at a piece an ask, placing at a stride an ask,
        // and the 256 short sorts: every level at a time is about 1,500.
        assert!(asks <= 300, "{asks} asks");
    }

    /// Task X86-DUMP-BOUNDS fix round 6, review finding 1: a span's weight
    /// covers one old list, not all a growing base leaves behind it, so an
    /// add that replaced a long level does not return before the reaper has
    /// freed it. The reaper is held until the add waits for it.
    #[test]
    fn an_add_that_replaces_a_long_level_waits_for_its_free() {
        let go = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let waits = Arc::new(AtomicUsize::new(0));
        let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (seen, release, on) = (waits.clone(), go.clone(), armed.clone());
        let probe: CancelProbe = Arc::new(move || {
            // The adds before it wait on a live reaper: not what is asked.
            if cancel::asked_by_a_wait() && on.load(Ordering::Acquire) {
                seen.fetch_add(1, Ordering::Relaxed);
                release.store(true, Ordering::Release);
            }
            false
        });
        let checkpoint = Checkpoint::new(Some(&probe));
        // A base, then a delta past the inline line that stays one; the next
        // add replaces the delta alone, so no list of its own settles for it.
        let rows: Vec<Span> = (0..41 * PIECE as u32).map(|at| (at, at + 1, 1)).collect();
        let mut spans = Spans::default();
        assert!(spans.add(&rows, &checkpoint));
        let more: Vec<Span> = (0..5 * PIECE as u32).map(|at| (at, at + 2, 2)).collect();
        assert!(spans.add(&more, &checkpoint));
        cancel::stall_reaper(go.clone());
        armed.store(true, Ordering::Release);
        assert!(spans.add(&[(7, 8, 3)], &checkpoint));
        assert!(
            waits.load(Ordering::Relaxed) > 0,
            "it returned with the old level queued"
        );
        assert!(go.load(Ordering::Acquire));
    }

    /// Fix round 7, review finding 1: the lists an add makes are admitted by
    /// nobody, so a cancel seen in one add's wait is what stops the next. The
    /// old level is still the reaper's.
    #[test]
    fn an_add_after_a_cancel_in_a_wait_makes_nothing() {
        let (probe, _) = counting();
        let live = Checkpoint::new(Some(&probe));
        let rows: Vec<Span> = (0..41 * PIECE as u32).map(|at| (at, at + 1, 1)).collect();
        let mut spans = Spans::default();
        assert!(spans.add(&rows, &live));
        let more: Vec<Span> = (0..5 * PIECE as u32).map(|at| (at, at + 2, 2)).collect();
        assert!(spans.add(&more, &live));
        let go = Arc::new(std::sync::atomic::AtomicBool::new(false));
        cancel::stall_reaper(go.clone());
        let waits: CancelProbe = Arc::new(cancel::asked_by_a_wait);
        let checkpoint = Checkpoint::new(Some(&waits));
        spans.add(&[(7, 8, 3)], &checkpoint);
        assert!(checkpoint.was_cancelled(), "no wait, no cancel in one");
        let (base, delta) = (spans.base.spans.len(), spans.delta.spans.len());
        assert!(!spans.add(&[(9, 10, 4)], &checkpoint));
        assert_eq!(
            (spans.base.spans.len(), spans.delta.spans.len()),
            (base, delta)
        );
        go.store(true, Ordering::Release);
        // A short add has no stride of its own to stop it.
        let mut short = Spans::default();
        assert!(short.add(&[(1, 2, 3)], &live));
        assert!(!short.add(&[(4, 5, 6)], &checkpoint));
        assert_eq!(short.delta.spans.len() + short.base.spans.len(), 1);
    }

    /// Fix round 6, review finding 4: the list of one is a list.
    #[test]
    fn a_singleton_and_an_empty_list_sort() {
        let (probe, _) = counting();
        let checkpoint = Checkpoint::new(Some(&probe));
        let mut one = vec![(1, 2, 3)];
        assert!(sort_rows_under(&mut one, &checkpoint));
        assert_eq!(one, [(1, 2, 3)]);
        let mut id = vec![9u32];
        assert!(sort_ids_under(&mut id, |id| id, &checkpoint));
        assert_eq!(id, [9]);
        let mut empty: Vec<u32> = Vec::new();
        assert!(sort_dedup_ids_under(&mut empty, &checkpoint));
        assert!(empty.is_empty());
    }

    /// Fix round 6: the id sorts are the standard sort, by themselves and by
    /// an indirect key, on the shapes a partition could get wrong, with a
    /// probe and without one.
    #[test]
    fn the_id_sort_is_the_standard_sort() {
        let n = 5 * PIECE as u32 + 17;
        let address = |id: u32| 0x0040_0000 + id.wrapping_mul(0x9e37) % 0x0100_0000 * 64 + id % 64;
        let twice: Vec<u32> = (0..n).chain((0..n).rev()).collect();
        let shuffled: Vec<u32> = (0..n).map(|i| i.wrapping_mul(2_654_435_761)).collect();
        for ids in [
            twice,
            shuffled,
            vec![7; n as usize],
            (0..n).collect(),
            Vec::new(),
        ] {
            let (probe, asks) = counting();
            let checkpoint = Checkpoint::new(Some(&probe));
            let never = Checkpoint::never();
            let mut want = ids.clone();
            want.sort_unstable();
            want.dedup();
            let mut got = ids.clone();
            assert!(sort_dedup_ids_under(&mut got, &checkpoint));
            assert_eq!(got, want);
            assert!(asks.load(Ordering::Relaxed) >= want.len() / PIECE);
            let mut plain = ids.clone();
            assert!(sort_dedup_ids_under(&mut plain, &never));
            assert_eq!(plain, want);
            let mut by_address = ids.clone();
            by_address.sort_unstable_by_key(|&id| (address(id), id));
            let mut got = ids;
            assert!(sort_ids_under(&mut got, address, &checkpoint));
            let keys = |list: &[u32]| list.iter().map(|&id| address(id)).collect::<Vec<_>>();
            assert_eq!(keys(&got), keys(&by_address));
        }
    }

    #[test]
    fn a_cancelled_id_sort_stops() {
        let probe: CancelProbe = Arc::new(|| true);
        let checkpoint = Checkpoint::new(Some(&probe));
        let mut ids: Vec<u32> = (0..2 * PIECE as u32).rev().collect();
        assert!(!sort_ids_under(&mut ids, |id| id, &checkpoint));
    }

    #[test]
    fn a_cancelled_row_sort_stops() {
        let probe: CancelProbe = Arc::new(|| true);
        let checkpoint = Checkpoint::new(Some(&probe));
        let mut rows = random_rows(2 * PIECE, u32::MAX);
        assert!(!sort_rows_under(&mut rows, &checkpoint));
    }

    /// A level is rebuilt whole when it changes, so an add asks through the
    /// merge and through the prefix maximum, and answers as it did.
    #[test]
    fn adding_to_the_levels_asks_through_the_whole_list() {
        let n = 4 * PIECE;
        let (probe, asks) = counting();
        let checkpoint = Checkpoint::new(Some(&probe));
        let mut first: Vec<Span> = (0..n as u32).map(|at| (2 * at, 2 * at + 1, at)).collect();
        first.sort_unstable();
        let mut spans = Spans::default();
        assert!(spans.add(&first, &checkpoint));
        // Empty level on the other side: tails, delta then base, then two
        // prefix maxima' worth of pieces.
        let once = asks.load(Ordering::Relaxed);
        assert!(once >= 3 * n / PIECE, "{once} asks");
        // Interleaved rows: the merge's own loop.
        let second: Vec<Span> = (0..n as u32)
            .map(|at| (2 * at + 1, 2 * at + 2, at))
            .collect();
        assert!(spans.add(&second, &checkpoint));
        let twice = asks.load(Ordering::Relaxed) - once;
        assert!(twice >= 2 * n / cancel::PER_ITEM as usize, "{twice} asks");
        let mut owners = Vec::new();
        spans.covering(11, |owner, hi| {
            owners.push((owner, hi));
            true
        });
        assert_eq!(owners, [(5, 12)]);
        let probe: CancelProbe = Arc::new(|| true);
        let cancelled = Checkpoint::new(Some(&probe));
        assert!(!Spans::default().add(&first, &cancelled));
    }
}

#[cfg(test)]
#[cfg(rdex_x86_lab)]
mod tests {
    use super::*;
    /// Review finding 8: the chain arena's first chunk starts small and
    /// doubles to a whole chunk, as the decode cache's does.
    #[test]
    fn the_first_chain_chunk_grows_from_a_small_capacity() {
        let mut chains = Chains::default();
        chains.grow(5);
        chains.link(0, 7);
        assert!(chains.rows[0].capacity() <= FIRST_CHAIN_CHUNK);
        for n in 1..=CHAIN_CHUNK as u32 {
            chains.link(n as usize % 5, n);
        }
        assert_eq!(chains.rows[0].capacity(), CHAIN_CHUNK);
        assert_eq!(chains.rows.len(), 2);
        let mut seen = 0;
        assert!(chains.owners(0, |_| {
            seen += 1;
            true
        }));
        assert_eq!(seen, CHAIN_CHUNK / 5 + 1);
    }
    /// C1c part 1: the heads live in fixed chunks of `HEAD_CHUNK`, as
    /// `head_blocks_after` foretells. Only the first chunk grows, by
    /// doubling up to a whole chunk; every further chunk is one new block,
    /// so no head is copied once the first chunk is whole, and every entry
    /// below the bound has a head.
    #[test]
    fn the_head_chunks_grow_as_foretold() {
        let mut chains = Chains::default();
        let mut copies = 0;
        let mut copied = 0;
        for bound in (1..300_000).step_by(997).chain([300_000, 300_001]) {
            let ((first, more), old) = chains.head_blocks_after(bound);
            let before = chains.capacities();
            chains.grow(bound);
            let now = chains.capacities();
            assert_eq!(now[0], first, "bound {bound}");
            assert_eq!(now.len() - 1, more, "bound {bound}");
            assert!(now[1..].iter().all(|&c| c == HEAD_CHUNK));
            assert_eq!(chains.head_blocks(), (first, more));
            assert!(now.iter().sum::<usize>() >= bound);
            if old != 0 {
                assert_eq!(before[0], old);
                assert!(first >= 2 * old || first == HEAD_CHUNK);
                copies += 1;
                copied += old;
            }
            assert_eq!(chains.head(bound - 1), NONE);
        }
        assert!(copies <= 8, "{copies} copies");
        assert!(copied < 2 * HEAD_CHUNK, "{copied} heads copied");
        assert!(chains.link(300_000, 1));
        assert!(!chains.link(300_000, 2));
        assert_eq!(chains.head(300_001), NONE);
    }
    #[test]
    fn chains_and_levels_answer_as_one_index() {
        let mut chains = Chains::default();
        chains.grow(30);
        // Eight owners at entry 10 in one round, a ninth in a later one,
        // across an arena chunk boundary.
        for owner in 1..=8 {
            assert_eq!(chains.link(10, owner), owner == 1);
        }
        for n in 0..CHAIN_CHUNK as u32 {
            chains.link(20 + n as usize % 7, 100 + n);
        }
        assert!(!chains.link(10, 9));
        assert!(chains.owners(9, |_| false) && chains.owners(1 << 20, |_| false));
        let mut seen = Vec::new();
        assert!(chains.owners(10, |owner| {
            seen.push(owner);
            true
        }));
        seen.sort_unstable();
        assert_eq!(seen, (1..=9).collect::<Vec<_>>());
        let mut steps = 0;
        assert!(!chains.owners(10, |owner| {
            steps += 1;
            owner != 9
        }));
        assert_eq!(steps, 1, "newest first, and a refusal stops the scan");
        let mut spans = Spans::default();
        let never = Checkpoint::never();
        assert!(spans.add(&[(0, 100, 7)], &never));
        for n in 0..20 {
            assert!(spans.add(&[(200 + n, 201 + n, n)], &never));
        }
        let mut seen = Vec::new();
        spans.covering(50, |owner, _| {
            seen.push(owner);
            true
        });
        assert_eq!(seen, vec![7]);
        seen.clear();
        spans.covering(205, |owner, hi| {
            if 205 < hi {
                seen.push(owner);
            }
            true
        });
        assert_eq!(seen, vec![5]);
    }
}
