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

fn merge<T: Copy + Ord>(a: &[T], b: &[T]) -> Vec<T> {
    let mut out = Vec::with_capacity(a.len() + b.len());
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        if a[i] <= b[j] {
            out.push(a[i]);
            i += 1;
        } else {
            out.push(b[j]);
            j += 1;
        }
    }
    out.extend_from_slice(&a[i..]);
    out.extend_from_slice(&b[j..]);
    out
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
    fn new(spans: Vec<(u32, u32, u32)>) -> Self {
        let mut hi = 0;
        let max_hi = spans
            .iter()
            .map(|&(_, end, _)| {
                hi = hi.max(end);
                hi
            })
            .collect();
        Self { spans, max_hi }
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
    /// Add spans sorted by `(lo, hi, owner)`.
    pub fn add(&mut self, new: &[(u32, u32, u32)]) {
        if new.is_empty() {
            return;
        }
        let delta = merge(&self.delta.spans, new);
        if delta.len().saturating_mul(8) > self.base.spans.len() {
            let base = merge(&self.base.spans, &delta);
            self.base = Level::new(base);
            self.delta = Level::default();
        } else {
            self.delta = Level::new(delta);
        }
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
        spans.add(&[(0, 100, 7)]);
        for n in 0..20 {
            spans.add(&[(200 + n, 201 + n, n)]);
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
