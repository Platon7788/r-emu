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
//! relation-entry bound.

/// Rows per arena chunk: a full chunk is never moved or copied.
const CHAIN_CHUNK: usize = 1 << 16;
/// The first chunk's initial capacity (8 KiB of rows). It grows by doubling
/// to exactly CHAIN_CHUNK, as the decode cache's first chunk does, so a
/// small image never pays for a whole 512 KiB chunk.
const FIRST_CHAIN_CHUNK: usize = 1 << 10;
const NONE: u32 = u32::MAX;

/// Owners by instruction start, keyed by decode entry id. Per entry id held
/// by the decode cache, a 4-byte chain head and the instruction's length (1
/// byte): bounded like that cache, by the distinct addresses decoded. Per
/// strong instruction of a retained owner, one 8-byte `(owner, next)` row,
/// charged to the relation-entry bound by the caller.
#[derive(Default)]
pub(super) struct Chains {
    heads: Vec<u32>,
    lens: Vec<u8>,
    rows: Vec<Vec<(u32, u32)>>,
    len: usize,
}
impl Chains {
    /// The head slots held (C1 part 2): 5 bytes each, a head and a length.
    pub fn heads_capacity(&self) -> usize {
        self.heads.capacity().max(self.lens.capacity())
    }
    /// The head slots held once `link(id, id_bound, ..)` has grown them:
    /// the bound, or twice the capacity when that is more (C1b part 1), so
    /// the two arrays sized to the whole decode cache are copied O(log N)
    /// times over a build, not at every sync that links past their end.
    pub fn heads_after(&self, id: usize, id_bound: usize) -> usize {
        if self.heads.len() <= id {
            Self::grown_to(self.heads_capacity(), id, id_bound)
        } else {
            self.heads_capacity()
        }
    }
    fn grown_to(capacity: usize, id: usize, id_bound: usize) -> usize {
        let to = id_bound.max(id + 1);
        if to <= capacity {
            capacity
        } else {
            to.max(capacity * 2)
        }
    }
    /// The head and length arrays' own capacities, for the tests.
    #[cfg(test)]
    pub fn capacities(&self) -> (usize, usize) {
        (self.heads.capacity(), self.lens.capacity())
    }
    /// The length of the instruction at a present entry.
    pub fn len_at(&self, id: usize) -> u8 {
        self.lens[id]
    }
    /// Add `owner`'s strong instruction of `len` bytes at entry `id`; true
    /// when no owner had one there before. `id_bound` is the decode cache's
    /// entry count, to which the head array grows.
    pub fn link(&mut self, id: usize, id_bound: usize, owner: u32, len: u8) -> bool {
        if self.heads.len() <= id {
            // Capacity grown as `heads_after` foretells; the length only
            // to the bound.
            let to = id_bound.max(id + 1);
            let capacity = Self::grown_to(self.heads_capacity(), id, id_bound);
            self.heads.reserve_exact(capacity - self.heads.len());
            self.lens.reserve_exact(capacity - self.lens.len());
            self.heads.resize(to, NONE);
            self.lens.resize(to, 0);
        }
        let row = self.len;
        if row == 0 {
            self.rows.push(Vec::with_capacity(FIRST_CHAIN_CHUNK));
        } else if row.is_multiple_of(CHAIN_CHUNK) {
            self.rows.push(Vec::with_capacity(CHAIN_CHUNK));
        }
        let head = self.heads[id];
        self.rows[row / CHAIN_CHUNK].push((owner, head));
        self.len += 1;
        // Unreachable: rows are charged one each to MAX_X86_RELATION_ENTRIES
        // (70,000,000) before they are linked, far below 2^32 - 1.
        self.heads[id] = u32::try_from(row).expect("relation-entry bounded rows");
        self.lens[id] = len;
        head == NONE
    }
    /// The owners at entry `id`, newest first; `step` is asked before each
    /// one and stops the scan by returning false.
    pub fn owners(&self, id: usize, mut step: impl FnMut(u32) -> bool) -> bool {
        let mut at = self.heads.get(id).copied().unwrap_or(NONE);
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
mod tests {
    use super::*;
    /// Review finding 8: the chain arena's first chunk starts small and
    /// doubles to a whole chunk, as the decode cache's does.
    #[test]
    fn the_first_chain_chunk_grows_from_a_small_capacity() {
        let mut chains = Chains::default();
        chains.link(0, 1, 7, 1);
        assert!(chains.rows[0].capacity() <= FIRST_CHAIN_CHUNK);
        for n in 1..=CHAIN_CHUNK as u32 {
            chains.link(n as usize % 5, 5, n, 1);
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
    /// C1b part 1: the head arrays grow to the bound or twice their
    /// capacity, whichever is more, exactly as `heads_after` foretells, so
    /// a build linking past their end k times copies them O(log k) times.
    #[test]
    fn the_head_arrays_grow_by_doubling_as_foretold() {
        let mut chains = Chains::default();
        let mut grew = 0;
        for id in 0..100_000 {
            let before = chains.heads_capacity();
            let foretold = chains.heads_after(id, id + 1);
            chains.link(id, id + 1, 1, 1);
            let (heads, lens) = chains.capacities();
            assert_eq!((heads, lens), (foretold, foretold), "entry {id}");
            if foretold != before {
                grew += 1;
                assert!(foretold >= 2 * before, "entry {id}: {before} -> {foretold}");
            }
        }
        assert!(grew <= 18, "{grew} growths");
        // A bound past twice the capacity is reached in one growth.
        let foretold = chains.heads_after(1 << 20, 1 << 21);
        chains.link(1 << 20, 1 << 21, 1, 1);
        assert_eq!(chains.capacities(), (foretold, foretold));
        assert_eq!(foretold, 1 << 21);
    }
    #[test]
    fn chains_and_levels_answer_as_one_index() {
        let mut chains = Chains::default();
        // Eight owners at entry 10 in one round, a ninth in a later one,
        // across an arena chunk boundary.
        for owner in 1..=8 {
            assert_eq!(chains.link(10, 4, owner, 3), owner == 1);
        }
        for n in 0..CHAIN_CHUNK as u32 {
            chains.link(20 + n as usize % 7, 0, 100 + n, 1);
        }
        assert!(!chains.link(10, 0, 9, 3));
        assert!(chains.owners(9, |_| false) && chains.owners(1 << 20, |_| false));
        assert_eq!(chains.len_at(10), 3);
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
